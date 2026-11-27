"""Public Telegram channels, read from their web preview (t.me/s/<channel>): no account, no login.

Every few minutes each watched channel's latest posts are read; posts linking to a candidate domain are kept
in the same posts table as Bluesky, so share counts, spread and coordination cover both.
"""
from __future__ import annotations

import asyncio
import html
import re
from urllib.parse import urlsplit

import aiohttp

from . import activity, spread, store

PREVIEW = "https://t.me/s/{}"
EVERY = 300  # seconds between reads of the channel list
# Until you save your own list: large public Russian state-media and war-blogger channels that post links.
# Public reporting (DFRLab, Viginum, ISD) traced Doppelganger and Pravda-network links through channels like these.
STARTER = ["rian_ru", "tass_agency", "readovkanews", "SolovievLive", "rybar", "intelslava", "infodefenseen", "mod_russia"]
CHANNEL = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")  # Telegram's public username rules
# shortcut: regexes over Telegram's own preview markup, which has been stable for years; use an HTML parser if it changes.
_POST = re.compile(r'data-post="([^"/]+/\d+)"')
_TEXT = re.compile(r'js-message_text[^>]*>(.*?)</div>', re.S)
_TIME = re.compile(r'<time datetime="([^"]+)"')
_HREF = re.compile(r'href="(https?://[^"]+)"')
_TITLE = re.compile(r'tgme_channel_info_header_title"[^>]*>(?:<span[^>]*>)?([^<]+)')


def parse_channel(markup: str) -> tuple[str, list[dict]]:
    """(channel title, posts): each post {id, text, links, at}."""
    title = _TITLE.search(markup)
    parts = _POST.split(markup)
    posts = []
    for post_id, body in zip(parts[1::2], parts[2::2]):
        text = _TEXT.search(body)
        when = _TIME.search(body)
        links = [html.unescape(u) for u in _HREF.findall(body)]
        words = html.unescape(re.sub(r"<br\s*/?>", "\n", re.sub(r"<(?!br)[^>]+>", "", text.group(1)))) if text else ""
        posts.append({
            "id": post_id,
            "text": "\n".join(line.strip() for line in words.splitlines() if line.strip()),
            "links": list(dict.fromkeys(u for u in links if (urlsplit(u).hostname or "") not in ("t.me", "telegram.org"))),
            "at": when.group(1) if when else "",
        })
    return (html.unescape(title.group(1)).strip() if title else ""), posts


class Telegram:
    def __init__(self, db):
        self.db = db
        self.stats = {"channels": 0, "posts": 0, "matches": 0}
        self.state = "stopped"
        self.expanded: dict[str, str] = {}
        self.wake = asyncio.Event()  # a saved channel list is read now, not after the 5-minute wait

    def channels(self) -> list[str]:
        saved = store.get_setting(self.db, "telegram_channels", None)
        return STARTER if saved is None else saved.split()

    def set_channels(self, text: str) -> list[str]:
        """Accepts @name, t.me/name or name; keeps valid public usernames only."""
        names = [re.sub(r"^(https?://)?(t\.me/(s/)?)?@?", "", w).strip("/") for w in text.replace(",", " ").split()]
        keep = list(dict.fromkeys(n for n in names if CHANNEL.match(n)))
        store.set_setting(self.db, "telegram_channels", " ".join(keep))
        self.wake.set()
        return keep

    async def read(self, session, channel: str, watched: set[str]) -> None:
        async with session.get(PREVIEW.format(channel)) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            title, posts = parse_channel(await resp.text())
        account = f"tg:{channel.lower()}"
        if store.account_handle(self.db, account) is None:
            store.add_account(self.db, "telegram", account, channel, title, None, None, None, None)
        for p in posts:
            self.stats["posts"] += 1
            for url in p["links"]:
                if (urlsplit(url).hostname or "").removeprefix("www.") in spread.SHORTENERS:
                    url = await spread.expand(session, url, self.expanded)
                reg = spread.registrable(url)
                if reg in watched and store.add_post(self.db, "telegram", f"https://t.me/{p['id']}", account, url, reg,
                                                     p["text"][:1000], p["at"], p["at"]):
                    self.stats["matches"] += 1
                    activity.add("share", f"Telegram: @{channel} linked to {reg}: “{p['text'][:80]}”")

    async def run(self) -> None:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30),
                                         headers={"User-Agent": "Mozilla/5.0 (facade-telegram)"}) as session:
            while True:
                channels = self.channels()
                self.stats["channels"] = len(channels)
                if not channels:
                    self.state = "no channels yet: add some under Spread"
                else:
                    bs = spread.Bluesky(self.db)
                    bs.refresh_watch()  # the same watch list as Bluesky: every candidate not owned by an outlet
                    for i, ch in enumerate(channels):
                        self.state = f"reading @{ch} ({i + 1} of {len(channels)})"
                        try:
                            await self.read(session, ch, bs.watched)
                        except Exception as e:  # a renamed or private channel must not stop the others
                            activity.add("error", f"Telegram @{ch}: {type(e).__name__}: {e}"[:200])
                        await asyncio.sleep(2)  # be gentle with t.me
                    self.state = f"read {len(channels)} channel{'s' if len(channels) != 1 else ''}; next read in {EVERY // 60} min"
                    activity.add("share", f"Telegram: read {len(channels)} channels, {self.stats['matches']} links to candidates so far")
                try:
                    await asyncio.wait_for(self.wake.wait(), EVERY)
                except asyncio.TimeoutError:
                    pass
                self.wake.clear()
