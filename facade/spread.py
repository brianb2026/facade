"""Phase 4: who shares links to the candidate sites, and do they act together?

The Bluesky watcher reads the public Jetstream feed (no account), keeps every post that links to a candidate
domain (expanding URL shorteners without visiting the target), and looks up the public profile of each account
that shares one. Coordination: accounts that repeatedly post the same link within a minute of each other, or
post near-identical text, are linked; accounts created close together strengthen the link.
"""
from __future__ import annotations

import asyncio
import collections
import json
import logging
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import aiohttp
import tldextract

from . import activity, store

log = logging.getLogger("facade.spread")
JETSTREAM = "wss://jetstream2.us-east.bsky.network/subscribe?wantedCollections=app.bsky.feed.post"
PROFILE = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
SEARCH = "https://api.bsky.app/xrpc/app.bsky.feed.searchPosts"  # public.api.bsky.app refuses search; this needs no login
BACKFILL_PAGES = 5   # of 100 posts per host name: the newest 500 is plenty for a fake site
SHORTENERS = {"bit.ly", "bitly.com", "t.co", "tinyurl.com", "ow.ly", "buff.ly", "dlvr.it", "is.gd", "rebrand.ly",
              "cutt.ly", "t.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "trib.al", "ift.tt", "wp.me", "s.id",
              "bl.ink", "shorturl.com", "v.gd", "qr.ae"}
WINDOW = 60          # seconds: two accounts posting the same link this close together are "co-sharing"
MIN_COSHARES = 2     # times a pair must co-share, or post near-identical text, before it counts (once can be chance)
NEW_ACCOUNT_DAYS = 30
_extract = tldextract.TLDExtract(suffix_list_urls=())


def registrable(url: str) -> str:
    try:
        return _extract(urlsplit(url).hostname or "").top_domain_under_public_suffix
    except ValueError:
        return ""


def links(record: dict) -> list[str]:
    """Every URL a Bluesky post links to: annotations in the text and link cards (also inside quote posts)."""
    out = [f["uri"] for fc in record.get("facets") or [] for f in fc.get("features") or [] if f.get("uri")]
    embed = record.get("embed") or {}
    for e in (embed, embed.get("media") or {}):
        if (e.get("external") or {}).get("uri"):
            out.append(e["external"]["uri"])
    return list(dict.fromkeys(u for u in out if u.startswith(("http://", "https://"))))


async def expand(session, url: str, cache: dict, hops: int = 4) -> str:
    """Follows a shortener's redirects only while they lead to another shortener; never requests the target."""
    if url in cache:
        return cache[url]
    final = url
    for _ in range(hops):
        if (urlsplit(final).hostname or "").removeprefix("www.") not in SHORTENERS:
            break
        try:
            async with session.head(final, allow_redirects=False) as resp:
                nxt = resp.headers.get("Location")
            if not nxt:
                break
            final = nxt if nxt.startswith("http") else final
        except Exception:  # a dead short link is common; keep what we have
            break
    cache[url] = final
    return final


async def backfill(session, db, domain: str) -> int:
    """Older public posts linking to a domain, from Bluesky's search: the live feed only sees posts made while it runs.
    Returns how many were new."""
    new = 0
    for host in (domain, f"www.{domain}"):
        cursor = None
        for _ in range(BACKFILL_PAGES):
            params = {"q": "*", "domain": host, "limit": 100, "sort": "latest", **({"cursor": cursor} if cursor else {})}
            async with session.get(SEARCH, params=params) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Bluesky search answered HTTP {resp.status}")
                data = await resp.json()
            for p in data.get("posts") or []:
                record, author = p.get("record") or {}, p.get("author") or {}
                did, seen = author.get("did") or p["uri"].split("/")[2], p.get("indexedAt") or record.get("createdAt") or ""
                url = next((u for u in links(record) if registrable(u) == domain), f"https://{host}/")
                if store.add_post(db, "bluesky", p["uri"], did, url, domain, (record.get("text") or "")[:1000],
                                  record.get("createdAt") or seen, seen):
                    new += 1
                    if store.account_handle(db, did) is None:  # search gives the basic profile; no follower counts
                        store.add_account(db, "bluesky", did, author.get("handle", ""), author.get("displayName", ""),
                                          author.get("createdAt"), None, None, None)
            cursor = data.get("cursor")
            if not cursor:
                break
    db.commit()
    return new


class Bluesky:
    def __init__(self, db, extra_watch: set[str] | None = None):
        self.db = db
        self.extra_watch = extra_watch or set()   # e.g. real outlets, for a test run
        self.watched: set[str] = set()
        self.expanded: dict[str, str] = {}
        self.profiles_pending: set[str] = set()
        self.stats = {"posts": 0, "with_links": 0, "matches": 0, "expanded": 0}
        self.state = "stopped"

    def refresh_watch(self) -> None:
        rows = self.db.execute("SELECT c.registrable FROM candidates c LEFT JOIN triage t USING (registrable) "
                               "WHERE t.stage IS NULL OR t.stage != 'owned'")
        self.watched = {r[0] for r in rows} | self.extra_watch

    async def handle(self, session, ev: dict) -> None:
        commit = ev.get("commit") or {}
        if ev.get("kind") != "commit" or commit.get("operation") != "create":
            return
        self.stats["posts"] += 1
        record = commit.get("record") or {}
        urls = links(record)
        if not urls:
            return
        self.stats["with_links"] += 1
        for url in urls:
            if (urlsplit(url).hostname or "").removeprefix("www.") in SHORTENERS:
                url = await expand(session, url, self.expanded)
                self.stats["expanded"] += 1
            reg = registrable(url)
            if reg not in self.watched:
                continue
            did = ev["did"]
            post_id = f"at://{did}/app.bsky.feed.post/{commit.get('rkey')}"
            seen = datetime.fromtimestamp(ev["time_us"] / 1e6, timezone.utc).isoformat(timespec="seconds")
            new = store.add_post(self.db, "bluesky", post_id, did, url, reg, (record.get("text") or "")[:1000],
                                 record.get("createdAt") or seen, seen)
            if new:
                self.stats["matches"] += 1
                handle = store.account_handle(self.db, did)
                activity.add("share", f"Bluesky: {('@' + handle) if handle else did} linked to {reg}: “{(record.get('text') or '')[:80]}”")
                if handle is None and did not in self.profiles_pending:
                    self.profiles_pending.add(did)
                    asyncio.create_task(self.profile(session, did))

    async def profile(self, session, did: str) -> None:
        try:
            async with session.get(PROFILE, params={"actor": did}) as resp:
                if resp.status != 200:
                    return
                p = await resp.json()
            store.add_account(self.db, "bluesky", did, p.get("handle", ""), p.get("displayName", ""),
                              p.get("createdAt"), p.get("followersCount"), p.get("followsCount"), p.get("postsCount"))
            self.db.commit()
        except Exception as e:  # profiles are extra detail; the post is already stored
            log.warning("profile %s: %s", did, e)
        finally:
            self.profiles_pending.discard(did)

    async def run(self) -> None:
        backoff = 5
        headers = {"User-Agent": "facade-spread"}
        async with aiohttp.ClientSession(headers=headers, timeout=aiohttp.ClientTimeout(total=None, sock_read=90)) as session:
            while True:
                cursor = store.get_setting(self.db, "bluesky_cursor")
                url = JETSTREAM + (f"&cursor={cursor}" if cursor else "")
                self.refresh_watch()
                try:
                    self.state = "connecting"
                    async with session.ws_connect(url, heartbeat=30) as ws:
                        self.state = f"reading Bluesky, watching {len(self.watched):,} domains"
                        activity.add("share", f"Bluesky: reading the public feed for links to {len(self.watched):,} candidate domains"
                                              + (" (resuming where it stopped)" if cursor else ""))
                        backoff, last_save = 5, time.monotonic()
                        async for msg in ws:
                            if msg.type != aiohttp.WSMsgType.TEXT:
                                break
                            ev = json.loads(msg.data)
                            await self.handle(session, ev)
                            if time.monotonic() - last_save > 10:  # resume point and fresh watch list every 10 s
                                store.set_setting(self.db, "bluesky_cursor", str(ev.get("time_us", "")))
                                self.refresh_watch()
                                last_save = time.monotonic()
                except asyncio.CancelledError:
                    self.state = "stopped"
                    activity.add("share", "Bluesky: stopped")
                    raise
                except Exception as e:  # dropped connections happen; reconnect and resume from the cursor
                    activity.add("error", f"Bluesky: {type(e).__name__}: {e}; reconnecting in {backoff} s"[:200])
                self.state = f"reconnecting in {backoff} s"
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 300)


# ---- coordination

def _words(text: str) -> set[tuple]:
    w = re.findall(r"\w+", re.sub(r"https?://\S+", "", text.lower()))
    return {tuple(w[i:i + 3]) for i in range(max(len(w) - 2, 1))} if w else set()


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def coordination(posts: list[dict], accounts: dict[str, dict]) -> dict:
    """Links between accounts that share the same links together. Returns edges, networks and per-account signals."""
    by_link = collections.defaultdict(list)
    for p in posts:
        by_link[p["url"].split("#")[0].rstrip("/")].append(p)
    pair = collections.defaultdict(lambda: {"coshares": 0, "same_text": 0, "gaps": []})
    for group in by_link.values():
        group.sort(key=lambda p: p["seen_at"])
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                gap = _ts(b["seen_at"]) - _ts(a["seen_at"])
                if gap > WINDOW:
                    break
                if a["account"] == b["account"]:
                    continue
                key = tuple(sorted((a["account"], b["account"])))
                pair[key]["coshares"] += 1
                pair[key]["gaps"].append(gap)
                wa, wb = _words(a["text"]), _words(b["text"])
                if wa and wb and len(wa & wb) / len(wa | wb) >= 0.8:
                    pair[key]["same_text"] += 1
    edges = []
    for (a, b), s in pair.items():
        # Once can be chance for both: 15% of real news shares just repeat the headline from the share button.
        if s["coshares"] < MIN_COSHARES and s["same_text"] < MIN_COSHARES:
            continue
        why = [f"posted the same link within {WINDOW} s, {s['coshares']} time{'s' if s['coshares'] > 1 else ''} "
               f"(median gap {sorted(s['gaps'])[len(s['gaps']) // 2]:.0f} s)"]
        if s["same_text"]:
            why.append(f"near-identical text {s['same_text']} time{'s' if s['same_text'] > 1 else ''}")
        ca, cb = (accounts.get(x, {}).get("created_at") for x in (a, b))
        created_close = bool(ca and cb and abs(_ts(ca) - _ts(cb)) <= 7 * 86400)
        if created_close:
            why.append("accounts created within a week of each other")
        edges.append({"a": a, "b": b, "coshares": s["coshares"], "same_text": s["same_text"], "why": why,
                      "weight": s["coshares"] + 2 * s["same_text"] + created_close})
    # networks: connected accounts
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for e in edges:
        parent[find(e["a"])] = find(e["b"])
    nets = collections.defaultdict(set)
    for x in parent:
        nets[find(x)].add(x)
    first_share = {}
    for p in posts:
        first_share[p["account"]] = min(first_share.get(p["account"], p["seen_at"]), p["seen_at"])
    signals = {}
    for acc, first in first_share.items():
        created = accounts.get(acc, {}).get("created_at")
        age = (_ts(first) - _ts(created)) / 86400 if created else None
        signals[acc] = {"new_account": age is not None and age <= NEW_ACCOUNT_DAYS, "age_days": None if age is None else round(age)}
    return {"edges": sorted(edges, key=lambda e: -e["weight"]),
            "networks": sorted((sorted(n) for n in nets.values()), key=len, reverse=True), "signals": signals}


def spread_report(db, domains: list[str]) -> dict:
    posts = store.posts_for(db, domains)
    accounts = store.accounts_for(db, {p["account"] for p in posts})
    co = coordination(posts, accounts)
    return {"domains": domains, "posts": posts, "accounts": accounts, **co}
