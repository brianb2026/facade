"""Evidence an analyst can show: a copied-article diff, a Wayback Machine copy, and a screenshot.

- Article diff: the suspect article next to the real outlet's article at the same path (or a URL you give),
  paragraph by paragraph. Doppelganger copied real articles and rewrote parts; the rewritten parts stand out.
- Wayback Machine: asks archive.org to save the page, so the evidence outlives a takedown. Only on your click:
  it publishes the URL to the public archive.
- Screenshot: your installed Chrome, headless, through the same proxy as triage, with JavaScript off so the
  suspect page's scripts never run on this machine.
"""
from __future__ import annotations

import asyncio
import difflib
import json
import os
import re
import shutil
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from . import pages

WAYBACK = "https://web.archive.org/save/"
CHROMES = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
           "/Applications/Chromium.app/Contents/MacOS/Chromium",
           "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
           "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
SAFE_NAME = re.compile(r"^[a-z0-9.-]+$")
NO_SCRIPTS = {"profile": {"default_content_setting_values": {"javascript": 2}}}  # 2 = block


class _Paragraphs(HTMLParser):
    """Text of each <p>, heading and list item, in order."""
    BLOCKS = {"p", "h1", "h2", "h3", "li", "blockquote"}
    SKIP = {"script", "style", "noscript", "nav", "footer", "header", "form"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.cur, self.depth, self.skip = [], [], 0, 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BLOCKS:
            self.depth += 1

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip = max(self.skip - 1, 0)
        elif tag in self.BLOCKS and self.depth:
            self.depth -= 1
            text = " ".join(" ".join(self.cur).split())
            if len(text) >= 40:  # captions, bylines and buttons are short; article paragraphs are not
                self.out.append(text)
            self.cur = []

    def handle_data(self, data):
        if self.depth and not self.skip:
            self.cur.append(data)


def paragraphs(html: str) -> list[str]:
    p = _Paragraphs()
    try:
        p.feed(html)
    except Exception:
        pass
    return list(dict.fromkeys(p.out))


def compare(real: list[str], suspect: list[str]) -> dict:
    """Paragraph-level diff: same, changed (with the words that differ), added by the suspect, or left out."""
    rows = []
    sm = difflib.SequenceMatcher(a=real, b=suspect, autojunk=False)
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            rows += [{"op": "same", "real": a, "suspect": a} for a in real[i1:i2]]
            continue
        a, b = real[i1:i2], suspect[j1:j2]
        for k in range(max(len(a), len(b))):
            ra, sb = (a[k] if k < len(a) else ""), (b[k] if k < len(b) else "")
            if ra and sb and difflib.SequenceMatcher(a=ra, b=sb).ratio() >= 0.5:
                rows.append({"op": "changed", "real": ra, "suspect": sb, "words": _word_diff(ra, sb)})
            else:
                if ra:
                    rows.append({"op": "left out", "real": ra, "suspect": ""})
                if sb:
                    rows.append({"op": "added", "real": "", "suspect": sb})
    same = sum(r["op"] in ("same", "changed") for r in rows)
    return {"rows": rows, "copied": round(same / len(suspect), 2) if suspect else 0.0,
            "changed": sum(r["op"] == "changed" for r in rows), "added": sum(r["op"] == "added" for r in rows)}


def _word_diff(a: str, b: str) -> list[list[str]]:
    """[[op, text]]: op is "=", "-" (only in the real article) or "+" (only in the suspect)."""
    wa, wb = a.split(), b.split()
    out = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(a=wa, b=wb, autojunk=False).get_opcodes():
        if op == "equal":
            out.append(["=", " ".join(wa[i1:i2])])
        else:
            if i2 > i1:
                out.append(["-", " ".join(wa[i1:i2])])
            if j2 > j1:
                out.append(["+", " ".join(wb[j1:j2])])
    return out


async def get_html(session, url: str) -> tuple[str, str]:
    """(final URL, HTML) with the same browser headers and limits as triage."""
    async with session.get(url, headers={"User-Agent": pages.UA}, max_redirects=10, ssl=False) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status} from {url}")
        raw = await pages.read_body(resp)
        return str(resp.url), raw.decode(resp.charset or "utf-8", errors="replace")


async def article_diff(direct, suspect, suspect_url: str, real_url: str) -> dict:
    """The suspect page through the proxy, the real one directly, compared paragraph by paragraph."""
    (s_final, s_html), (r_final, r_html) = await asyncio.gather(get_html(suspect, suspect_url), get_html(direct, real_url))
    out = compare(paragraphs(r_html), paragraphs(s_html))
    return {"suspect_url": s_final, "real_url": r_final, **out}


def same_path(suspect_url: str, real_domain: str) -> str:
    """The real outlet's page at the suspect's path: clones mirror the outlet's URLs."""
    u = urlsplit(suspect_url)
    return f"https://{real_domain}{u.path or '/'}" + (f"?{u.query}" if u.query else "")


async def wayback(session, url: str) -> str:
    """Asks the Wayback Machine to save the page; returns the archived copy's address."""
    async with session.get(WAYBACK + url, allow_redirects=True, timeout=180) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Wayback Machine answered HTTP {resp.status}")
        loc = resp.headers.get("Content-Location")
        saved = f"https://web.archive.org{loc}" if loc and loc.startswith("/") else str(resp.url)
        if not saved.startswith("https://web.archive.org/"):  # it becomes a link in the dashboard and reports
            raise RuntimeError(f"unexpected answer from the Wayback Machine: {saved[:100]}")
        return saved


def chrome() -> str:
    for path in [os.environ.get("FACADE_CHROME", "")] + CHROMES:
        if path and Path(path).exists():
            return path
    return shutil.which("google-chrome") or shutil.which("chromium") or ""


async def screenshot(url: str, out: Path, proxy: str, timeout: int = 60) -> Path:
    """A 1280-wide PNG of the page, taken through the proxy with JavaScript off."""
    exe = chrome()
    if not exe:
        raise RuntimeError("no Chrome, Chromium, Brave or Edge found (set FACADE_CHROME to its path)")
    if not proxy:
        raise RuntimeError("screenshots go through the proxy like page fetches; set one or start WARP")
    if "@" in proxy:
        raise RuntimeError("Chrome can't use a proxy with a login; use one without, such as WARP")
    host = urlsplit(proxy).hostname or ""
    with tempfile.TemporaryDirectory() as profile:  # a throwaway profile: no cookies or history of yours
        # JavaScript off through the profile: the --blink-settings switch stops headless screenshots altogether
        (Path(profile) / "Default").mkdir()
        (Path(profile) / "Default" / "Preferences").write_text(json.dumps(NO_SCRIPTS))
        proc = await asyncio.create_subprocess_exec(
            exe, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars",
            f"--user-data-dir={profile}", f"--proxy-server={proxy}",
            "--proxy-bypass-list=<-loopback>",  # Chrome skips the proxy for localhost unless told: the page can't reach this machine
            f"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {host}",  # every DNS lookup goes through the proxy
            "--window-size=1280,1600", f"--screenshot={out}", url,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(proc.wait(), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise RuntimeError(f"Chrome took over {timeout} s")
    if not out.exists():
        raise RuntimeError("Chrome made no screenshot (the page may not load through the proxy)")
    return out
