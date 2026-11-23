"""The always-on collector: follow every current CT log, screen each certificate's names, store candidates."""
from __future__ import annotations

import asyncio
import logging
import time

import aiohttp

from . import ct, store
from .names import PASS_SCORE, Screen

log = logging.getLogger("facade.collector")
IDLE = 10  # seconds between tree-size checks once a log is caught up


class Collector:
    def __init__(self, db, screen: Screen | None = None):
        self.db = db
        self.screen = screen or Screen()
        self.stats = {"entries": 0, "names": 0, "candidates": 0, "errors": 0}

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
                hit = self.screen.check(name)
                if hit["score"] >= PASS_SCORE:
                    self.stats["candidates"] += 1
                    store.add_candidate(self.db, hit, e.issuer, log_name, e.timestamp.isoformat(timespec="seconds"))

    async def step(self, session, lg: ct.Log) -> bool:
        """Read one batch from a log. Returns False when the log is caught up."""
        size = await ct.tree_size(session, lg)
        pos = store.get_position(self.db, lg.url)
        if pos is None:  # first time: start at the head, history is for the backtest
            pos = size
        if pos >= size:
            store.set_position(self.db, lg.url, pos)
            self.db.commit()
            return False
        nxt, entries = await ct.fetch(session, lg, pos, size)
        self.process(lg.name, entries)
        store.set_position(self.db, lg.url, nxt)
        self.db.commit()  # commit per batch: a crash loses at most one batch, which is re-read on restart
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
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            async with session.get(ct.LOG_LIST) as resp:
                resp.raise_for_status()
                logs = ct.current_logs(await resp.json())
            if only:
                logs = [lg for lg in logs if any(o.lower() in lg.name.lower() for o in only)]
            if not logs:
                raise SystemExit("no CT logs match")
            log.info("following %d logs: %s", len(logs), ", ".join(lg.name for lg in logs))
            await asyncio.gather(self.report(), *(self.follow(session, lg) for lg in logs))
