"""Stages 3 and 4: fetch a page's HTML (no JavaScript is run) and compare it with the real outlet's page."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin

import aiohttp
import tldextract
from aiohttp_socks import ProxyConnector
from yarl import URL

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
SOCIAL_REFERER = "https://www.facebook.com/"
MAX_BYTES = 2_000_000
PARKED = re.compile(r"domain (is|may be) for sale|\.\w+ is for sale|buy this domain|parked (free|domain)|"
                    r"this domain is parked|sedoparking|afternic|hugedomains|dan\.com|domain parking|domain (auction|reserved)|"
                    r"parked at|\.\w+ for sale", re.I)
# Domain marketplaces and registrar landers: a page that ends up here is a name for sale, not a site.
MARKETPLACES = {"sedo.com", "hugedomains.com", "atom.com", "dan.com", "afternic.com", "godaddy.com", "undeveloped.com",
                "brandbucket.com", "buydomains.com", "efty.com", "squadhelp.com", "spaceship.com", "namecheap.com",
                "sav.com", "porkbun.com", "dynadot.com", "epik.com", "bodis.com", "parkingcrew.net", "above.com",
                "domainmarket.com", "perfectdomain.com", "namebright.com"}
# Tracking and ad IDs: the same ID on two sites means the same account runs both.
TRACKERS = [
    ("ga", re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12})\b")),   # Google Analytics
    ("gtm", re.compile(r"\b(GTM-[A-Z0-9]{5,8})\b")),                     # Google Tag Manager
    ("adsense", re.compile(r"\b(ca-pub-\d{10,20})\b")),                  # Google AdSense
    ("ym", re.compile(r"(?:ym\(\s*|mc\.yandex\.ru/watch/)(\d{5,10})")),  # Yandex Metrika
    ("fb", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})")),  # Facebook Pixel
]
_extract = tldextract.TLDExtract(suffix_list_urls=())


# CopyCop's sites published AI rewrites with the prompt or the model's reply still in them (Recorded Future, 2024)
AI_LEFTOVERS = re.compile(r"\bas an ai (language )?model\b|\brewrite (this|the following) article\b|\bhere is the rewritten\b|"
                          r"\bi cannot fulfill (this|your) request\b|\bmy knowledge cutoff\b|\bin a (cynical|conservative|sarcastic) tone\b|"
                          r"\btone (towards|toward) the (democrats|republicans|liberals|us government)\b")
NEWS_SCHEMA = re.compile(r'"@type"\s*:\s*\[?\s*"(NewsArticle|ReportageNewsArticle|AnalysisNewsArticle|NewsMediaOrganization)"')
ARTICLE_LINK = re.compile(r'href="[^"#?]*?/(?:20\d\d/\d\d?/|[a-z0-9]+(?:-[a-z0-9]+){4,}(?:\.html?)?/?")', re.I)
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"  # answers with the address a request came from
WARP_PORT = 40000  # Cloudflare WARP's local SOCKS5 proxy in proxy mode (its default port)
WARP = f"socks5://127.0.0.1:{WARP_PORT}"


def env_proxy() -> str:
    """The HTTPS_PROXY/HTTP_PROXY environment variable, if set."""
    p = urllib.request.getproxies()
    return p.get("https") or p.get("http") or ""


def warp_running() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", WARP_PORT), timeout=0.3):
            return True
    except OSError:
        return False


def pick_proxy(saved: str = "") -> tuple[str, str]:
    """(proxy URL, where it came from): the dashboard's setting, else HTTPS_PROXY, else WARP if it is running."""
    if saved:
        return saved, "dashboard"
    if env := env_proxy():
        return env, "HTTPS_PROXY"
    if warp_running():
        return WARP, "Cloudflare WARP, found automatically"
    return "", ""


BLOCK_PRIVATE = True  # tests turn this off to fetch from their own local servers


class PrivateAddress(Exception):
    pass


async def public_only(url: URL) -> None:
    """Refuses a suspect URL that points into this machine or its network. A fake site controls its own DNS and
    redirects, so it could otherwise make FACADE request pages from localhost, the router or other local services."""
    host = (url.host or "").lower().rstrip(".")
    if not BLOCK_PRIVATE:
        return
    if "." not in host or host.endswith((".localhost", ".local", ".internal", ".home.arpa", ".lan")):
        raise PrivateAddress(f"{host or 'no host'} is a local name")
    try:
        ips = [ipaddress.ip_address(host)]
    except ValueError:
        from . import enrich  # its DNS-over-HTTPS, as in triage, so the lookup doesn't go to your own resolver
        async with aiohttp.ClientSession() as direct:
            ips = [ipaddress.ip_address(a) for t in ("A", "AAAA") for a in await enrich.dns(direct, host, t)]
    # shortcut: the proxy looks the name up again, so a site that changes its DNS between the two lookups
    # (DNS rebinding) gets through; pin the checked address in the connector if that is ever seen.
    bad = next((ip for ip in ips if not ip.is_global), None)
    if bad:
        raise PrivateAddress(f"{host} points to a private address ({bad})")


async def _check_start(session, ctx, params) -> None:
    await public_only(params.url)


async def _check_redirect(session, ctx, params) -> None:
    loc = params.response.headers.get("Location") or params.response.headers.get("URI")
    if loc:
        await public_only(params.url.join(URL(loc)))


def suspect_session(proxy: str, timeout: int = 30) -> aiohttp.ClientSession:
    """A session for suspect sites. With a proxy, every request and its DNS lookup (rdns) go through it.
    Every request and redirect must go to a public address."""
    connector = ProxyConnector.from_url(proxy, rdns=True) if proxy else None
    guard = aiohttp.TraceConfig()
    guard.on_request_start.append(_check_start)
    guard.on_request_redirect.append(_check_redirect)
    return aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=timeout),
                                 trace_configs=[guard])


async def outside_address(session) -> str:
    async with session.get(TRACE) as resp:
        resp.raise_for_status()
        text = await resp.text()
    return next((ln[3:] for ln in text.splitlines() if ln.startswith("ip=")), "")


async def check_proxy(session, proxy: str) -> dict:
    """Your own outside address and the one sites see through the proxy; they must differ."""
    own = await outside_address(session)
    try:
        async with suspect_session(proxy, timeout=20) as via:
            seen = await outside_address(via)
    except Exception as e:
        return {"ok": False, "own": own, "message": f"The proxy did not work: {type(e).__name__}: {e}"[:200]}
    ok = bool(seen) and seen != own
    return {"ok": ok, "own": own, "proxy": seen,
            "message": f"Sites will see {seen}, not your address {own}." if ok
            else f"Sites would still see your own address {own}: this proxy does not hide it."}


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
    icon: str = ""       # the favicon's SHA-256, as urlscan's hash: search uses it
    trackers: list[str] = field(default_factory=list)  # e.g. ["ga:UA-1234-1", "ym:987654"]
    og_type: str = ""    # <meta property="og:type">: "article" on article pages
    schema: list[str] = field(default_factory=list)  # schema.org news types in the page's JSON-LD
    article_links: int = 0  # links that look like articles: dated paths or long headline slugs
    error: str = ""

    def news_markers(self) -> list[str]:
        """What makes this page look like a news site; two or more and it is one."""
        out = [f"{self.tags.count(t)} <{t}> tags" for t in ("article", "time") if self.tags.count(t) >= 10]  # blogs show a few
        if self.og_type == "article":
            out.append("og:type article")
        if self.schema:
            out.append("schema.org " + ", ".join(self.schema))
        if self.article_links >= 15:
            out.append(f"{self.article_links} article links")
        return out

    def ai_leftover(self) -> str:
        """An AI chatbot's instructions or refusal left in the text, as in CopyCop's rewritten articles."""
        m = AI_LEFTOVERS.search(" ".join(self.words))
        return m.group(0) if m else ""

    @property
    def template(self) -> str:
        """Hash of the page's first 400 tags: two sites built from the same page share it."""
        return hashlib.sha1(" ".join(self.tags[:400]).encode()).hexdigest()[:16] if len(self.tags) >= 30 else ""

    @property
    def parked(self) -> bool:
        return (bool(PARKED.search(self.title + " " + " ".join(self.words[:400])))
                or bool(re.search(r"\bfor sale\b|出售", self.title, re.I))  # "time.coffee - For Sale", "aigov.cc 出售"
                or any(registrable(u) in MARKETPLACES for u in self.chain))

    @property
    def empty(self) -> bool:
        return len(self.words) < 20


class _Parse(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.classes, self.words, self.title, self.icon, self.og_type = [], set(), [], "", "", ""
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
        if tag == "meta" and a.get("property") == "og:type":
            self.og_type = (a.get("content") or "").strip().lower()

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
    page.icon_href, page.og_type = p.icon, p.og_type
    page.schema = sorted(set(NEWS_SCHEMA.findall(html)))
    page.article_links = len(set(ARTICLE_LINK.findall(html)))
    page.trackers = sorted({f"{kind}:{m}" for kind, rx in TRACKERS for m in rx.findall(html)})
    return page


async def read_body(resp, limit: int = MAX_BYTES) -> bytes:
    """The body up to limit bytes. content.read(n) only returns what has arrived so far, which cut slow pages short."""
    buf = bytearray()
    async for chunk in resp.content.iter_chunked(65536):
        buf += chunk
        if len(buf) >= limit:
            break
    return bytes(buf[:limit])


async def fetch(session, url: str, referer: str | None = None) -> Page:
    page = Page(url)
    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9,de;q=0.8,fr;q=0.7"}
    if referer:
        headers["Referer"] = referer
    # ssl=False: only HTML is read and nothing in it is trusted; fake sites often have broken certificate chains
    try:
        async with session.get(url, headers=headers, max_redirects=10, ssl=False) as resp:
            page.status = resp.status
            page.chain = [str(h.url) for h in resp.history] + [str(resp.url)]
            page.final_url = str(resp.url)
            raw = await read_body(resp)
            parse(page, raw.decode(resp.charset or "utf-8", errors="replace"))
    except Exception as e:  # unreachable sites are common; record why and move on
        page.error = f"{type(e).__name__}: {e}"[:200]
        return page
    icon_url = urljoin(page.final_url, page.icon_href or "/favicon.ico")
    if icon_url.startswith("http"):  # pages often set href="data:," to have no icon
        try:  # a missing icon must not fail a page that loaded
            async with session.get(icon_url, headers=headers, ssl=False) as resp:
                if resp.status == 200:
                    page.icon = hashlib.sha256(await read_body(resp)).hexdigest()
        except Exception:
            pass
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
