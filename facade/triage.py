"""Stages 2-4 for each candidate: enrich, fetch, compare, and a total score where every point is evidence."""
from __future__ import annotations

import asyncio
import logging
import re
import time

import aiohttp

from . import activity, campaigns, enrich, pages, store
from .names import Screen

log = logging.getLogger("facade.triage")
ANALYST_SCORE = 60  # total needed to reach the analyst's queue
# Brand-protection registrars: companies use them to hold their names; fraudsters never pay for them
BRAND_REGISTRARS = ("markmonitor", "csc corporate", "corporation service company", "com laude", "safenames", "nameshield",
                    "lexsynergy", "ip twins", "brandshelter", "authentic web", "corsearch", "comlaude")
# news words in a title; the broader NEWS_WORDS (globe, star, record…) name other businesses too
TITLE_NEWS = {"news", "times", "herald", "chronicle", "gazette", "tribune", "daily", "journal", "observer", "courier",
              "dispatch", "reporter", "inquirer", "sentinel", "telegraph", "newspaper", "nachrichten", "zeitung", "новини", "новости", "noticias", "notizie", "actualité", "actualités",
                                "nouvelles", "wiadomości", "zprávy", "haber", "nyheter", "uutiset", "ziņas", "pravda", "правда",
                                "вести", "известия", "breaking", "headlines", "magazine", "magazin", "tv"}
GOV_WORDS = re.compile(r"\b(government|department|ministry|agency|federal|bureau|administration|official website|"
                       r"office of|city of|county|state of|gov)\b", re.I)


def score(cand: dict, info: dict, real_ns: list[str], fetching: bool,
          direct: pages.Page | None = None, social: pages.Page | None = None, ref: pages.Page | None = None,
          home: str = ""):
    """Returns (stage, total, evidence lines). Pure, so the scoring can be tested without the network.
    home: the imitated outlet's own domain that both visits ended on, if they did."""
    top = cand["evidence"][0]
    ev = [{"points": cand["score"], "why": f"Name: {top['why']}" + (f" ({top['real']})" if top["real"] else "")}]

    def done(stage):
        return stage, sum(e["points"] for e in ev), ev

    if not info["ips"]:
        return done("no-dns")
    if info["ns"] and info["ns"] == real_ns:
        ev.append({"points": -cand["score"], "why": f"Same name servers as {top['real']}: owned by the outlet"})
        return done("owned")
    brand = next((b for b in BRAND_REGISTRARS if b in (info.get("registrar") or "").lower()), "")
    if brand:
        ev.append({"points": -cand["score"], "why": f"Registered through {info['registrar']}, a brand-protection registrar: "
                                                     "a company holding its own name, not a fake site"})
        return done("owned")
    age = enrich.days_between(info.get("registered"), cand["first_seen"])
    if top.get("kind") == "invented" and age is not None and age > 365:
        ev.append({"points": -cand["score"], "why": f"Registered {age} days before this certificate: an established site, not a new outlet"})
        return done("established")
    if age is not None and 0 <= age <= 7:
        ev.append({"points": 10, "why": f"Registered {age} days before its first certificate"})
    elif age is not None and 0 <= age <= 30:
        ev.append({"points": 6, "why": f"Registered {age} days before its first certificate"})
    if not fetching:
        return done("waiting-for-proxy")
    if direct.error and social.error:
        return done("fetch-failed")
    if home:  # a defensive registration; a clone that cloaks would show social visitors something else
        ev.append({"points": -sum(e["points"] for e in ev), "why": f"Every visitor is sent to {home}: owned by the outlet"})
        return done("owned")
    page = social if not social.error and len(social.words) >= len(direct.words) else direct
    if page.status >= 400:
        return done("fetch-failed")
    if page.parked or page.empty:
        ev.append({"points": 0, "why": "Parked or empty page"})
        return done("parked")

    title_words = set(re.findall(r"\w+", page.title.lower()))
    markers = page.news_markers()
    news_like = len(markers) >= 2 or (len(markers) == 1 and bool(title_words & TITLE_NEWS))
    # short outlet names (Time, Bild, RFI) are everyday words or other firms' names, so they prove nothing in a title
    names_it = len(top["imitates"]) >= 6 and top["imitates"].lower() in page.title.lower()
    gov_like = top.get("kind") == "gov" and bool(GOV_WORDS.search(page.title + " " + " ".join(page.words[:300])))
    leftover = page.ai_leftover()
    if not (news_like or names_it or gov_like or leftover) and len(page.words) >= 50:
        ev.append({"points": -cand["score"], "why": f"Not a news or government site: “{page.title[:60]}” (no articles, "
                                                     "no news words in the title, doesn't name the outlet)"})
        return done("unrelated")
    if leftover:
        ev.append({"points": 25, "why": f"AI rewriting instructions left in the text: “{leftover}” (as on CopyCop's sites)"})
    if news_like:
        ev.append({"points": 10, "why": "Looks like a news site: " + ", ".join(markers or ["news words in the title"])})
        if age is not None and 0 <= age <= 30 and page.article_links >= 20:
            ev.append({"points": 10, "why": f"A domain registered {age} days earlier already shows {page.article_links} articles"})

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
        copied = 35 - budget
        if age is not None and age > 365 and len(ref.words) >= 200 and copied < 10 and not leftover:
            ev.append({"points": -sum(e["points"] for e in ev),
                       "why": f"Registered {age // 365} years earlier and doesn't copy {top['real']}: a different, established site"})
            return done("established")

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
        self.saved_proxy = proxy  # set in the dashboard; otherwise HTTPS_PROXY, otherwise WARP when it runs
        self.refresh_proxy()
        self.refs: dict[str, tuple[list[str], pages.Page]] = {}  # real domain -> (name servers, home page)
        self.screen = Screen()
        self.state = "stopped"

    def home(self, cand: dict, *visits: pages.Page | None) -> str:
        """The imitated outlet's own domain, when every visit ended there."""
        ends = {pages.registrable(p.final_url) for p in visits if p and not p.error and p.status < 400}
        if len(ends) != 1 or len(visits) != sum(1 for p in visits if p and not p.error and p.status < 400):
            return ""
        end = ends.pop()
        return end if cand["evidence"][0]["imitates"] in self.screen.owners(end) else ""

    def refresh_proxy(self) -> None:
        self.proxy, self.proxy_source = pages.pick_proxy(self.saved_proxy)

    @property
    def fetching(self) -> bool:
        return self.direct or bool(self.proxy)

    @staticmethod
    def session() -> aiohttp.ClientSession:
        """For DNS, RDAP and the real outlets, which are fetched directly. Suspect pages use pages.suspect_session."""
        # rdap.org answers 403 to aiohttp's default User-Agent; page fetches send a browser's own.
        return aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), headers={"User-Agent": "facade-triage"})

    async def reference(self, session, real: str) -> tuple[list[str], pages.Page]:
        if real not in self.refs:  # the real outlet is legitimate, so it is fetched directly
            activity.add("triage", f"fetching the real site {real} to compare clones against")
            ns = sorted(await enrich.dns(session, real, "NS"))
            self.refs[real] = (ns, await pages.fetch(session, page_url(real)))  # redirects to www. where needed
        return self.refs[real]

    async def one(self, session, suspect, cand: dict) -> None:
        reg, name = cand["registrable"], cand["name"].removeprefix("*.")
        say = lambda text: activity.add("triage", f"{reg}: {text}")  # noqa: E731
        say("looking up DNS, name servers, hosting network and registration")
        info = await enrich.enrich(session, reg)
        say(f"resolves to {', '.join(info['ips'][:3]) or 'nothing'}"
            + (f" on {info['asn']}" if info["asn"] else "")
            + (f"; registered {info['registered']} with {info['registrar'] or 'unknown registrar'}" if info.get("registered") else ""))
        real = cand["evidence"][0]["real"]
        real_ns, ref = await self.reference(session, real) if real else ([], None)
        direct = social = None
        if self.fetching and info["ips"]:
            how = f"through {self.proxy_source}" if self.proxy else "directly from this machine"
            direct = await pages.fetch(suspect, page_url(name))
            say(f"fetched {how}: {_describe(direct)}")
            social = await pages.fetch(suspect, page_url(name), referer=pages.SOCIAL_REFERER)
            say(f"fetched again as a visitor from Facebook: {_describe(social)}")
        elif info["ips"]:
            say("page not fetched: no proxy (it waits until there is one)")
        stage, total, ev = score(cand, info, real_ns, self.fetching, direct, social, ref, self.home(cand, direct, social))
        page = social or direct
        details = {**info, "final_url": page.final_url if page else None, "chain": page.chain if page else [],
                   "title": page.title if page else None, "error": (page.error or (f"HTTP {page.status}" if page.status >= 400 else None)) if page else None,
                   "icon": page.icon if page else None, "trackers": page.trackers if page else [],
                   "template": page.template if page else None}
        store.save_triage(self.db, reg, stage, total, ev, details)
        self.db.commit()
        say(f"result: {stage}, score {total}")
        if stage == "analyst":
            activity.add("hit", f"{reg} reached the analyst stage (score {total}): it's in the Review tab")
            activity.notify(f"{reg} needs your eyes: score {total}")
        log.info("%-8s %3d %s", stage, total, reg)

    async def check_now(self, registrable: str) -> None:
        """Triage one candidate right away (the dashboard's Re-check button)."""
        [cand] = store.candidates(self.db, registrable=registrable, limit=1)
        self.refresh_proxy()
        async with self.session() as session, pages.suspect_session(self.proxy) as suspect:
            await self.one(session, suspect, cand)

    async def run(self, once: bool = False, limit: int = 200, workers: int = 32) -> None:
        """Works through the queue and stops when every candidate has been checked."""
        sem = asyncio.Semaphore(workers)
        self.state = "starting"
        try:
            await self._loop(sem, once, limit)
            s = campaigns.recluster(self.db)  # new results may link domains into campaigns
            activity.add("triage", f"grouped {s['in_campaigns']} domains into {s['campaigns']} campaign"
                                   f"{'s' if s['campaigns'] != 1 else ''} ({s['links']} links)")
        finally:
            if not self.state.startswith("finished"):
                self.state = "stopped"

    async def _loop(self, sem, once: bool, limit: int) -> None:
        tried: set[str] = set()  # a candidate that failed this run stays untriaged; don't loop on it
        async with self.session() as session:
            while True:
                self.refresh_proxy()  # pick up WARP or a new proxy between passes
                rows = [r for r in store.pending(self.db, limit + len(tried), fetching=self.fetching)
                        if r["registrable"] not in tried][:limit]
                if not rows:
                    self.state = f"finished {time.strftime('%H:%M')}: every candidate checked"
                    activity.add("triage", "every candidate checked; triage starts again when new ones arrive")
                    return
                self.state = f"checking {len(rows)} candidate{'s' if len(rows) != 1 else ''}"
                activity.add("triage", f"checking {len(rows)} candidate{'s' if len(rows) != 1 else ''}"
                             + (f", pages through {self.proxy_source}" if self.proxy else ""))
                tried.update(r["registrable"] for r in rows)

                async def guarded(c, suspect):
                    async with sem:
                        try:
                            await self.one(session, suspect, c)
                        except Exception as e:  # one bad candidate must not stop the queue; it is retried later
                            log.warning("%s: %s", c["registrable"], e)
                            activity.add("error", f"{c['registrable']}: triage failed ({type(e).__name__}: {e})"[:200])

                async with pages.suspect_session(self.proxy) as suspect:
                    await asyncio.gather(*(guarded(c, suspect) for c in rows))
                if once:
                    return


def _describe(p: pages.Page) -> str:
    if p.error:
        return f"failed ({p.error[:80]})"
    hops = f", via {len(p.chain) - 1} redirect{'s' if len(p.chain) > 2 else ''}" if len(p.chain) > 1 else ""
    return f"HTTP {p.status}, {len(p.words):,} words, title “{p.title[:60]}”{hops}"
