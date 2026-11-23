"""Stages 2-4 for each candidate: enrich, fetch, compare, and a total score where every point is evidence."""
from __future__ import annotations

import asyncio
import logging

import aiohttp

from . import activity, enrich, pages, store

log = logging.getLogger("facade.triage")
ANALYST_SCORE = 60  # total needed to reach the analyst's queue


def score(cand: dict, info: dict, real_ns: list[str], fetching: bool,
          direct: pages.Page | None = None, social: pages.Page | None = None, ref: pages.Page | None = None):
    """Returns (stage, total, evidence lines). Pure, so the scoring can be tested without the network."""
    top = cand["evidence"][0]
    ev = [{"points": cand["score"], "why": f"Name: {top['why']} ({top['real']})"}]

    def done(stage):
        return stage, sum(e["points"] for e in ev), ev

    if not info["ips"]:
        return done("no-dns")
    if info["ns"] and info["ns"] == real_ns:
        ev.append({"points": -cand["score"], "why": f"Same name servers as {top['real']}: owned by the outlet"})
        return done("owned")
    age = enrich.days_between(info.get("registered"), cand["first_seen"])
    if age is not None and 0 <= age <= 7:
        ev.append({"points": 10, "why": f"Registered {age} days before its first certificate"})
    elif age is not None and 0 <= age <= 30:
        ev.append({"points": 6, "why": f"Registered {age} days before its first certificate"})
    if not fetching:
        return done("waiting-for-proxy")
    if direct.error and social.error:
        return done("fetch-failed")
    page = social if not social.error and len(social.words) >= len(direct.words) else direct
    if page.status >= 400:
        return done("fetch-failed")
    if page.parked or page.empty:
        ev.append({"points": 0, "why": "Parked or empty page"})
        return done("parked")

    if ref and not ref.error:
        sim = pages.similarity(page, ref)
        content = [
            (round(15 * sim["styles"]), f"Shares {sim['styles']:.0%} of {top['real']}'s style classes"),
            (round(10 * sim["layout"]), f"Page structure {sim['layout']:.0%} like {top['real']}"),
            (round(5 * sim["text"]), f"Shares {sim['text']:.0%} of {top['real']}'s text"),
            (5 if sim["icon"] else 0, f"Same site icon as {top['real']}"),
            (5 if top["imitates"].lower() in page.title.lower() else 0, f"Title names {top['imitates']}: “{page.title[:60]}”"),
        ]
        budget = 35
        for pts, why in sorted(content, reverse=True):
            pts = min(pts, budget)
            if pts > 0:
                ev.append({"points": pts, "why": why})
                budget -= pts

    behavior = []
    if not direct.error and not social.error:
        same_place = pages.registrable(direct.final_url) == pages.registrable(social.final_url)
        same_text = pages.jaccard(pages.shingles(direct.words, 5), pages.shingles(social.words, 5)) >= 0.5
        if not same_place or (not same_text and max(len(direct.words), len(social.words)) > 100):
            behavior.append((8, "Cloaked: visitors from social media see a different page than direct visitors"))
    hops = {pages.registrable(u) for u in page.chain} - {cand["registrable"], pages.registrable(page.final_url)}
    if hops:
        behavior.append((4, f"Redirects through {len(hops)} other domain{'s' if len(hops) > 1 else ''}: {', '.join(sorted(hops))}"))
    budget = 10
    for pts, why in behavior:
        if min(pts, budget) > 0:
            ev.append({"points": min(pts, budget), "why": why})
            budget -= min(pts, budget)

    stage, total, ev = done("compared")
    return ("analyst" if total >= ANALYST_SCORE else stage), total, ev


def page_url(domain: str) -> str:
    return f"https://{domain}/"


class Triage:
    def __init__(self, db, direct: bool = False, proxy: str = ""):
        self.db, self.direct = db, direct
        self.proxy = proxy or pages.env_proxy()  # suspect pages go through this; DNS, RDAP and real outlets don't
        self.refs: dict[str, tuple[list[str], pages.Page]] = {}  # real domain -> (name servers, home page)
        self.state = "stopped"

    @property
    def fetching(self) -> bool:
        return self.direct or bool(self.proxy)

    @staticmethod
    def session() -> aiohttp.ClientSession:
        # rdap.org answers 403 to aiohttp's default User-Agent; page fetches send a browser's own.
        return aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), headers={"User-Agent": "facade-triage"})

    async def reference(self, session, real: str) -> tuple[list[str], pages.Page]:
        if real not in self.refs:  # the real outlet is legitimate, so it is fetched directly
            activity.add("triage", f"fetching the real site {real} to compare clones against")
            ns = sorted(await enrich.dns(session, real, "NS"))
            self.refs[real] = (ns, await pages.fetch(session, page_url(real)))  # redirects to www. where needed
        return self.refs[real]

    async def one(self, session, cand: dict) -> None:
        reg, name = cand["registrable"], cand["name"].removeprefix("*.")
        say = lambda text: activity.add("triage", f"{reg}: {text}")  # noqa: E731
        say("looking up DNS, name servers, hosting network and registration")
        info = await enrich.enrich(session, reg)
        say(f"resolves to {', '.join(info['ips'][:3]) or 'nothing'}"
            + (f" on {info['asn']}" if info["asn"] else "")
            + (f"; registered {info['registered']} with {info['registrar'] or 'unknown registrar'}" if info.get("registered") else ""))
        real_ns, ref = await self.reference(session, cand["evidence"][0]["real"])
        direct = social = None
        if self.fetching and info["ips"]:
            how = "through the proxy" if self.proxy else "directly from this machine"
            direct = await pages.fetch(session, page_url(name), proxy=self.proxy)
            say(f"fetched {how}: {_describe(direct)}")
            social = await pages.fetch(session, page_url(name), referer=pages.SOCIAL_REFERER, proxy=self.proxy)
            say(f"fetched again as a visitor from Facebook: {_describe(social)}")
        elif info["ips"]:
            say("page not fetched: no proxy set (it waits until you set one)")
        stage, total, ev = score(cand, info, real_ns, self.fetching, direct, social, ref)
        page = social or direct
        details = {**info, "final_url": page.final_url if page else None, "chain": page.chain if page else [],
                   "title": page.title if page else None, "error": page.error if page else None}
        store.save_triage(self.db, reg, stage, total, ev, details)
        self.db.commit()
        say(f"result: {stage}, score {total}")
        log.info("%-8s %3d %s", stage, total, reg)

    async def check_now(self, registrable: str) -> None:
        """Triage one candidate right away (the dashboard's Re-check button)."""
        [cand] = store.candidates(self.db, registrable=registrable, limit=1)
        async with self.session() as session:
            await self.one(session, cand)

    async def run(self, once: bool = False, limit: int = 200, workers: int = 8) -> None:
        sem = asyncio.Semaphore(workers)
        try:
            await self._loop(sem, once, limit)
        finally:
            self.state = "stopped"

    async def _loop(self, sem, once: bool, limit: int) -> None:
        async with self.session() as session:
            while True:
                rows = store.pending(self.db, limit, fetching=self.fetching)
                if rows:
                    self.state = f"checking {len(rows)} candidates"
                    activity.add("triage", f"checking {len(rows)} candidates")

                async def guarded(c):
                    async with sem:
                        try:
                            await self.one(session, c)
                        except Exception as e:  # one bad candidate must not stop the queue; it is retried later
                            log.warning("%s: %s", c["registrable"], e)
                            activity.add("error", f"{c['registrable']}: triage failed ({type(e).__name__}: {e})"[:200])

                await asyncio.gather(*(guarded(c) for c in rows))
                if once:
                    return
                self.state = "idle: queue empty, looking again every 60 s"
                await asyncio.sleep(60)


def _describe(p: pages.Page) -> str:
    if p.error:
        return f"failed ({p.error[:80]})"
    hops = f", via {len(p.chain) - 1} redirect{'s' if len(p.chain) > 2 else ''}" if len(p.chain) > 1 else ""
    return f"HTTP {p.status}, {len(p.words):,} words, title “{p.title[:60]}”{hops}"
