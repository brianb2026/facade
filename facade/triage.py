"""Stages 2-4 for each candidate: enrich, fetch, compare, and a total score where every point is evidence."""
from __future__ import annotations

import asyncio
import logging

import aiohttp

from . import enrich, pages, store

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
    def __init__(self, db, direct: bool = False):
        self.db, self.direct = db, direct
        self.refs: dict[str, tuple[list[str], pages.Page]] = {}  # real domain -> (name servers, home page)

    async def reference(self, plain, real: str) -> tuple[list[str], pages.Page]:
        if real not in self.refs:  # the real outlet is legitimate, so it is fetched directly
            ns = sorted(await enrich.dns(plain, real, "NS"))
            self.refs[real] = (ns, await pages.fetch(plain, page_url(real)))  # redirects to www. where needed
        return self.refs[real]

    async def one(self, plain, suspect, cand: dict) -> None:
        name = cand["name"].removeprefix("*.")
        info = await enrich.enrich(plain, cand["registrable"])
        real_ns, ref = await self.reference(plain, cand["evidence"][0]["real"])
        fetching = self.direct or pages.proxy_configured()
        direct = social = None
        if fetching and info["ips"]:
            direct = await pages.fetch(suspect, page_url(name))
            social = await pages.fetch(suspect, page_url(name), referer=pages.SOCIAL_REFERER)
        stage, total, ev = score(cand, info, real_ns, fetching, direct, social, ref)
        page = social or direct
        details = {**info, "final_url": page.final_url if page else None, "chain": page.chain if page else [],
                   "title": page.title if page else None, "error": page.error if page else None}
        store.save_triage(self.db, cand["registrable"], stage, total, ev, details)
        self.db.commit()
        log.info("%-8s %3d %s", stage, total, cand["registrable"])

    async def run(self, once: bool = False, limit: int = 200, workers: int = 8) -> None:
        timeout = aiohttp.ClientTimeout(total=30)
        sem = asyncio.Semaphore(workers)
        # trust_env makes suspect fetches use HTTPS_PROXY; DNS, RDAP and real outlets go out directly.
        # rdap.org answers 403 to aiohttp's default User-Agent
        async with aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": "facade-triage"}) as plain, \
                aiohttp.ClientSession(timeout=timeout, trust_env=True) as suspect:
            while True:
                rows = store.pending(self.db, limit)

                async def guarded(c):
                    async with sem:
                        try:
                            await self.one(plain, suspect, c)
                        except Exception as e:  # one bad candidate must not stop the queue; it is retried later
                            log.warning("%s: %s", c["registrable"], e)

                await asyncio.gather(*(guarded(c) for c in rows))
                if once:
                    return
                await asyncio.sleep(60)
