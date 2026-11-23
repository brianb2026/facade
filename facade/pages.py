"""Stages 3 and 4: fetch a page's HTML (no JavaScript is run) and compare it with the real outlet's page."""
from __future__ import annotations

import hashlib
import re
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin

import tldextract

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
SOCIAL_REFERER = "https://www.facebook.com/"
MAX_BYTES = 2_000_000
PARKED = re.compile(r"domain (is|may be) for sale|buy this domain|parked (free|domain)|this domain is parked|"
                    r"sedoparking|afternic|hugedomains|dan\.com|domain parking", re.I)
_extract = tldextract.TLDExtract(suffix_list_urls=())


def proxy_configured() -> bool:
    """True when HTTPS_PROXY/HTTP_PROXY is set; aiohttp sessions with trust_env=True then go through it."""
    p = urllib.request.getproxies()
    return bool(p.get("https") or p.get("http"))


@dataclass
class Page:
    url: str
    status: int = 0
    final_url: str = ""
    chain: list[str] = field(default_factory=list)  # every URL visited, first to last
    title: str = ""
    tags: list[str] = field(default_factory=list)
    classes: set[str] = field(default_factory=set)
    words: list[str] = field(default_factory=list)
    icon_href: str = ""
    icon: str = ""       # first 16 hex of the favicon's SHA-256
    error: str = ""

    @property
    def parked(self) -> bool:
        return bool(PARKED.search(self.title + " " + " ".join(self.words[:400])))

    @property
    def empty(self) -> bool:
        return len(self.words) < 20


class _Parse(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.classes, self.words, self.title, self.icon = [], set(), [], "", ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append(tag)
        self.classes.update((a.get("class") or "").split())
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        if tag == "title":
            self._in_title = True
        if tag == "link" and "icon" in (a.get("rel") or "").lower().split() and not self.icon:
            self.icon = a.get("href") or ""

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.words += re.findall(r"\w+", data.lower())


def parse(page: Page, html: str) -> Page:
    p = _Parse()
    try:
        p.feed(html)
    except Exception:  # html.parser copes with most broken HTML; keep whatever was read before it gave up
        pass
    page.tags, page.classes, page.words, page.title = p.tags[:5000], p.classes, p.words[:20000], " ".join(p.title.split())
    page.icon_href = p.icon
    return page


async def fetch(session, url: str, referer: str | None = None) -> Page:
    page = Page(url)
    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9,de;q=0.8,fr;q=0.7"}
    if referer:
        headers["Referer"] = referer
    try:
        async with session.get(url, headers=headers, max_redirects=10) as resp:
            page.status = resp.status
            page.chain = [str(h.url) for h in resp.history] + [str(resp.url)]
            page.final_url = str(resp.url)
            raw = await resp.content.read(MAX_BYTES)
            parse(page, raw.decode(resp.charset or "utf-8", errors="replace"))
        icon_url = urljoin(page.final_url, page.icon_href or "/favicon.ico")
        async with session.get(icon_url, headers=headers) as resp:
            if resp.status == 200:
                page.icon = hashlib.sha256(await resp.content.read(MAX_BYTES)).hexdigest()[:16]
    except Exception as e:  # unreachable sites are common; record why and move on
        page.error = f"{type(e).__name__}: {e}"[:200]
    return page


def shingles(seq: list[str], n: int) -> set[tuple]:
    return {tuple(seq[i:i + n]) for i in range(max(len(seq) - n + 1, 1))} if seq else set()


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def similarity(a: Page, b: Page) -> dict:
    """How much page a looks like page b, each measure 0..1."""
    return {
        "layout": round(jaccard(shingles(a.tags, 4), shingles(b.tags, 4)), 2),
        "styles": round(jaccard(a.classes, b.classes), 2),
        "text": round(jaccard(shingles(a.words, 5), shingles(b.words, 5)), 2),
        "icon": bool(a.icon) and a.icon == b.icon,
    }


def registrable(url: str) -> str:
    return _extract(url).top_domain_under_public_suffix
