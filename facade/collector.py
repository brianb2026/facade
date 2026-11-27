"""The always-on collector: follow every current CT log, screen each certificate's names, store candidates.

The main process downloads and saves; parsing certificates and screening names (the CPU-heavy part) runs in
worker processes, one per spare core. Each log downloads several batches at once while it is behind, and
halves that window when the log answers 429 Too Many Requests.
"""
from __future__ import annotations

import asyncio
import collections
import concurrent.futures
import logging
import os
import time

import aiohttp

from . import activity, ct, store
from .names import PASS_SCORE, Screen

log = logging.getLogger("facade.collector")
IDLE = 10         # seconds between tree-size checks once a log is caught up
MAX_WINDOW = 16   # most batches in flight per log
SAMPLE = 97       # keep 1 in this many names for the dashboard's "names going by"
DEFAULT_WORKERS = max(1, min(8, (os.cpu_count() or 2) - 2))

_screen: Screen | None = None  # one per worker process


def _init_worker() -> None:
    global _screen
    _screen = Screen()


def screen_batch(tiled: bool, body: bytes, skip: int, screen: Screen | None = None) -> dict:
    """Parse one downloaded batch and screen its names. Runs in a worker process; returns only what is needed."""
    screen = screen or _screen
    entries = ct.parse_raw(tiled, body, skip)
    out = {"entries": len(entries), "names": 0, "sample": [], "hits": []}
    for e in entries:
        if e is None:
            continue
        names = set(e.names)
        if any(screen.owns(n) for n in names):  # a certificate that also covers spiegel.de is Spiegel's own
            continue
        for name in names:
            out["names"] += 1
            if out["names"] % SAMPLE == 0:
                out["sample"].append(name)
            hit = screen.check(name)
            if hit["score"] >= PASS_SCORE:
                out["hits"].append((hit, e.issuer, e.timestamp.isoformat(timespec="seconds")))
    return out


class Collector:
    def __init__(self, db, screen: Screen | None = None, workers: int = DEFAULT_WORKERS):
        self.db = db
        self.screen = screen or Screen()
        self.workers = workers  # 0: screen in this process (tests)
        self.pool: concurrent.futures.ProcessPoolExecutor | None = None
        self.stats = {"entries": 0, "names": 0, "candidates": 0, "errors": 0}
        self.logs: dict[str, dict] = {}                   # per-log progress for the dashboard
        self.recent_names = collections.deque(maxlen=14)  # a sample of names going by

    async def screen_raw(self, lg: ct.Log, body: bytes, skip: int) -> dict:
        if self.pool:
            return await asyncio.get_running_loop().run_in_executor(self.pool, screen_batch, lg.tiled, body, skip)
        return screen_batch(lg.tiled, body, skip, self.screen)

    def save(self, lg: ct.Log, result: dict) -> None:
        self.stats["entries"] += result["entries"]
        self.stats["names"] += result["names"]
        self.recent_names.extend(result["sample"])
        for hit, issuer, seen in result["hits"]:
            self.stats["candidates"] += 1
            if store.add_candidate(self.db, hit, issuer, lg.name, seen):
                top = hit["evidence"][0]
                activity.add("hit", f"{hit['domain']} looks like {top['real'] or top['imitates']} ({top['why']}, score {hit['score']}) "
                                    f"· {issuer} certificate in {lg.name}")

    def state(self, lg: ct.Log) -> dict:
        return self.logs.setdefault(lg.url, {"name": lg.name, "tiled": lg.tiled, "size": 0, "next": 0, "read": 0,
                                             "error": "", "window": 1, "batch": ct.TILE})

    async def step(self, session, lg: ct.Log) -> bool:
        """Download and screen one window of batches from a log. Returns False when the log is caught up."""
        st = self.state(lg)
        size = st["size"] = await ct.tree_size(session, lg)
        pos = store.get_position(self.db, lg.url)
        if pos is None:  # first time: start at the head, history is for the backtest
            pos = size
        st["next"], st["error"] = pos, ""
        if pos >= size:
            store.set_position(self.db, lg.url, pos)
            self.db.commit()
            return False

        if lg.tiled:  # the first tile may be partial; the rest start on tile boundaries
            starts = [pos] + [(pos // ct.TILE + i) * ct.TILE for i in range(1, st["window"])]
        else:
            starts = [pos + i * st["batch"] for i in range(st["window"])]
        starts = [s for s in starts if s < size]
        bodies = await asyncio.gather(*(ct.fetch_raw(session, lg, s, size, st["batch"]) for s in starts),
                                      return_exceptions=True)
        results = await asyncio.gather(*(self.screen_raw(lg, *b) for b in bodies if not isinstance(b, BaseException)),
                                       return_exceptions=True)

        # Save the batches that line up from pos onward; anything after a gap or failure is fetched again.
        nxt, results, failure = pos, iter(results), None
        for s, body in zip(starts, bodies):
            if isinstance(body, BaseException):
                failure = body
                break
            result = next(results)
            if isinstance(result, BaseException):
                failure = result
                break
            if s != nxt:
                break
            self.save(lg, result)
            got = result["entries"]
            if not lg.tiled and got < st["batch"] and s + got < size:
                st["batch"] = max(got, 1)  # this log returns smaller batches than asked: ask for that size
            nxt = s + got
            if got == 0:
                break
        store.set_position(self.db, lg.url, nxt)
        self.db.commit()  # a crash loses at most one window, which is re-read on restart
        st["next"], st["read"] = nxt, st["read"] + (nxt - pos)

        if failure is not None:
            if getattr(failure, "status", None) == 429:
                st["window"] = max(1, st["window"] // 2)
            raise failure
        if size - nxt > len(starts) * st["batch"]:  # still behind and nothing refused: try one more batch
            st["window"] = min(MAX_WINDOW, st["window"] + 1)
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
                st = self.state(lg)
                msg = f"{getattr(e, 'status', '') or type(e).__name__} {getattr(e, 'message', '') or e}".strip()[:90]
                if msg != st.get("error"):
                    activity.add("error", f"{lg.name}: {msg}; retrying in {backoff} s"
                                 + (f" with {st['window']} batch{'es' if st['window'] > 1 else ''} at a time"
                                    if getattr(e, "status", None) == 429 else ""))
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
        connector = aiohttp.TCPConnector(limit=200, limit_per_host=MAX_WINDOW)
        async with aiohttp.ClientSession(timeout=timeout, headers=headers, connector=connector) as session:
            async with session.get(ct.LOG_LIST) as resp:
                resp.raise_for_status()
                logs = ct.current_logs(await resp.json())
            if only:
                logs = [lg for lg in logs if any(o.lower() in lg.name.lower() for o in only)]
            if not logs:
                raise RuntimeError("no CT logs match")
            if self.workers:
                self.pool = concurrent.futures.ProcessPoolExecutor(self.workers, initializer=_init_worker)
            log.info("following %d logs: %s", len(logs), ", ".join(lg.name for lg in logs))
            activity.add("collector", f"following {len(logs)} logs ({sum(lg.tiled for lg in logs)} tiled, "
                                      f"{sum(not lg.tiled for lg in logs)} classic) with "
                                      f"{self.workers or 1} screening process{'es' if self.workers != 1 else ''}")
            try:
                await asyncio.gather(self.report(), *(self.follow(session, lg) for lg in logs))
            finally:
                if self.pool:
                    self.pool.shutdown(wait=False, cancel_futures=True)
                    self.pool = None
                activity.add("collector", "stopped")
