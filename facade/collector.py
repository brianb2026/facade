"""The always-on collector: follow every current CT log, screen each certificate's names, store candidates."""
from __future__ import annotations

import asyncio
import collections
import logging
import time

import aiohttp

from . import activity, ct, store
from .names import PASS_SCORE, Screen

log = logging.getLogger("facade.collector")
IDLE = 10  # seconds between tree-size checks once a log is caught up


class Collector:
    def __init__(self, db, screen: Screen | None = None):
        self.db = db
        self.screen = screen or Screen()
        self.stats = {"entries": 0, "names": 0, "candidates": 0, "errors": 0}
        self.logs: dict[str, dict] = {}                   # per-log progress for the dashboard
        self.recent_names = collections.deque(maxlen=14)  # a sample of names going by

    def process(self, log_name: str, entries: list[ct.Entry | None]) -> None:
        for e in entries:
            self.stats["entries"] += 1
            if e is None:
                continue
            names = set(e.names)
            if any(self.screen.owns(n) for n in names):  # a certificate that also covers spiegel.de is Spiegel's own
                continue
            for name in names:
                self.stats["names"] += 1
                if self.stats["names"] % 97 == 0:
                    self.recent_names.append(name)
                hit = self.screen.check(name)
                if hit["score"] >= PASS_SCORE:
                    self.stats["candidates"] += 1
                    new = store.add_candidate(self.db, hit, e.issuer, log_name, e.timestamp.isoformat(timespec="seconds"))
                    if new:
                        top = hit["evidence"][0]
                        activity.add("hit", f"{hit['domain']} looks like {top['real']} ({top['why']}, score {hit['score']}) "
                                            f"· {e.issuer} certificate in {log_name}")

    async def step(self, session, lg: ct.Log) -> bool:
        """Read one batch from a log. Returns False when the log is caught up."""
        st = self.logs.setdefault(lg.url, {"name": lg.name, "tiled": lg.tiled, "size": 0, "next": 0, "read": 0, "error": ""})
        size = st["size"] = await ct.tree_size(session, lg)
        pos = store.get_position(self.db, lg.url)
        if pos is None:  # first time: start at the head, history is for the backtest
            pos = size
        st["next"], st["error"] = pos, ""
        if pos >= size:
            store.set_position(self.db, lg.url, pos)
            self.db.commit()
            return False
        nxt, entries = await ct.fetch(session, lg, pos, size)
        self.process(lg.name, entries)
        store.set_position(self.db, lg.url, nxt)
        self.db.commit()  # commit per batch: a crash loses at most one batch, which is re-read on restart
        st["next"], st["read"] = nxt, st["read"] + len(entries)
        return True

    async def follow(self, session, lg: ct.Log) -> None:
        backoff = IDLE
        while True:
            try:
                busy = await self.step(session, lg)
                backoff = IDLE
            except Exception as e:  # network errors and bad responses: wait and try again, keep other logs going
                self.stats["errors"] += 1
                log.warning("%s: %s", lg.name, e)
                retry_after = (getattr(e, "headers", None) or {}).get("Retry-After", "")  # sent with 429s
                busy, backoff = False, int(retry_after) if retry_after.isdigit() else min(backoff * 2, 300)
                st = self.logs.setdefault(lg.url, {"name": lg.name, "tiled": lg.tiled, "size": 0, "next": 0, "read": 0})
                msg = f"{getattr(e, 'status', '') or type(e).__name__} {getattr(e, 'message', '') or e}".strip()[:90]
                if msg != st.get("error"):
                    activity.add("error", f"{lg.name}: {msg}; retrying in {backoff} s")
                st["error"] = f"{msg} (retry in {backoff} s)"
            if not busy:
                await asyncio.sleep(backoff)

    async def report(self, every: int = 60) -> None:
        last, t = dict(self.stats), time.monotonic()
        while True:
            await asyncio.sleep(every)
            now = time.monotonic()
            rate = {k: (self.stats[k] - last[k]) / (now - t) for k in self.stats}
            log.info("%.0f certs/s, %.0f names/s, %d candidates, %d errors so far",
                     rate["entries"], rate["names"], self.stats["candidates"], self.stats["errors"])
            last, t = dict(self.stats), now

    async def run(self, only: list[str] | None = None) -> None:
        timeout = aiohttp.ClientTimeout(total=60)
        headers = {"User-Agent": "facade-collector"}
        activity.add("collector", "downloading the list of Certificate Transparency logs from Google")
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            async with session.get(ct.LOG_LIST) as resp:
                resp.raise_for_status()
                logs = ct.current_logs(await resp.json())
            if only:
                logs = [lg for lg in logs if any(o.lower() in lg.name.lower() for o in only)]
            if not logs:
                raise RuntimeError("no CT logs match")
            log.info("following %d logs: %s", len(logs), ", ".join(lg.name for lg in logs))
            activity.add("collector", f"following {len(logs)} logs ({sum(lg.tiled for lg in logs)} tiled, "
                                      f"{sum(not lg.tiled for lg in logs)} classic); screening every new certificate")
            try:
                await asyncio.gather(self.report(), *(self.follow(session, lg) for lg in logs))
            finally:
                activity.add("collector", "stopped")
