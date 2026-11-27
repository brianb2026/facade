"""Start from known campaigns: paste indicators from public reporting, and FACADE pivots to related domains.

Seeds are added as candidates and triaged. Then each pivot looks for more domains run the same way:
- crt.sh: other names on the seed's certificates (operators often put several fake sites on one certificate)
- urlscan.io: pages on the seed's non-CDN addresses (now and in past scans), with its site icon or tracking IDs
Every domain found becomes a candidate saying where it came from; triage and campaign linking do the rest.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import activity, backtest, campaigns, hunt, store
from .names import Screen, _registrable

URLSCAN = "https://urlscan.io/api/v1/search/"
SEED_POINTS, PIVOT_POINTS = 30, 20
MAX_IPS = 3       # addresses per seed to search: past the first few they are mostly shared hosting
SHARED = 20       # a search matching more sites than this is shared hosting or a common template: say nothing


def _evidence(screen: Screen, domain: str, points: int, why: str, kind: str) -> list[dict]:
    """The seed or pivot reason first; if the name also imitates a watched outlet, keep that outlet as the target."""
    hit = screen.check(domain)["evidence"]
    if hit:
        return [{**hit[0], "points": points, "why": f"{why}; {hit[0]['why']}"}] + hit[1:]
    return [{"points": points, "why": why, "imitates": "a known campaign's domain", "kind": kind, "real": ""}]


def add(db, screen: Screen, domain: str, points: int, why: str, kind: str) -> bool:
    """Stores a seed or pivot as a candidate; False when FACADE already has it or the outlet owns it."""
    reg = _registrable(domain)
    if not reg or screen.owns(reg) or store.candidates(db, registrable=reg, limit=1):
        return False
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    store.add_candidate(db, {"registrable": reg, "domain": reg, "score": points,
                             "evidence": _evidence(screen, reg, points, why, kind)}, "", kind, now)
    db.commit()
    return True


async def urlscan(session, query: str) -> list[dict]:
    """The page records of public urlscan.io scans matching the query (no API key needed for search)."""
    async with session.get(URLSCAN, params={"q": query, "size": 100}) as resp:
        if resp.status == 429:
            raise RuntimeError("urlscan.io rate limit reached; try again in a few minutes")
        if resp.status != 200:
            return []
        return [r.get("page") or {} for r in (await resp.json()).get("results", [])]


def _apexes(pages: list[dict]) -> list[str]:
    """The sites a search found; none when there are so many that the shared value can't be one operator's."""
    sites = list(dict.fromkeys(p.get("apexDomain") or _registrable(p.get("domain") or "") for p in pages))
    if len(sites) > SHARED:
        activity.add("triage", f"pivot: skipped a search matching {len(sites)}+ sites (shared hosting or a common template)")
        return []
    return sites


async def pivot(session, db, screen: Screen, domain: str) -> list[str]:
    """Adds the domains found from one seed; returns them."""
    found: list[str] = []

    def keep(d: str, how: str) -> None:
        if d and d != domain and add(db, screen, d, PIVOT_POINTS, f"found from {domain} via {how}", "pivot"):
            found.append(d)
            activity.add("triage", f"pivot: {d} found from {domain} via {how}")

    try:  # crt.sh is slow and blocking; run it off the event loop
        for cert in await asyncio.to_thread(backtest.crtsh_certs, domain):
            for name in cert["names"]:
                keep(_registrable(name.removeprefix("*.")), f"the same certificate (crt.sh {cert['id']})")
    except Exception as e:  # crt.sh is often overloaded; urlscan may still find something
        activity.add("error", f"pivot {domain}: crt.sh failed ({type(e).__name__})")

    row = (store.candidates(db, registrable=domain, limit=1) or [{}])[0]
    feats = campaigns.features({**row, "registrable": domain}) if row.get("details") else set()
    ips = [v for k, v in feats if k == "ip"]
    try:
        for p in await urlscan(session, f"page.domain:{domain}"):  # past scans remember addresses a dead site used
            asn = (p.get("asn") or "").split(" ")[0]
            if p.get("ip") and asn not in campaigns.CDN_ASNS and asn not in campaigns.PARKING_ASNS and p["ip"] not in ips:
                ips.append(p["ip"])
        searches = [(f'ip:"{ip}"', f"the same address {ip}") for ip in ips[:MAX_IPS]]
        searches += [(f"hash:{v}", "the same site icon") for k, v in feats if k == "icon"]
        searches += [(f'"{v.split(":", 1)[1]}"', f"the same tracking ID {v.split(':', 1)[1]}") for k, v in feats if k == "tracker"]
        for query, how in searches:
            for d in _apexes(await urlscan(session, query)):
                keep(d, f"{how} (urlscan.io)")
            await asyncio.sleep(2)  # urlscan's keyless search allows only a few queries a minute
    except Exception as e:
        activity.add("error", f"pivot {domain}: {type(e).__name__}: {e}"[:200])
    return found


async def run(db, screen: Screen, triage, text: str, source: str, go_further: bool = True) -> dict:
    """Seeds from pasted text, triage, pivots, triage of what the pivots found, then campaign linking."""
    indicators = hunt.parse(text)
    hosts = [v if k == "domain" else urlsplit(v).hostname or "" for k, v in indicators if k in ("domain", "url")]
    domains = list(dict.fromkeys(d for d in map(_registrable, hosts) if d))
    seeds = [d for d in domains if add(db, screen, d, SEED_POINTS, f"listed in {source}", "seed")]
    activity.add("triage", f"seeds: {len(seeds)} new domains from {source}"
                 + (f" ({len(domains) - len(seeds)} already known)" if len(domains) > len(seeds) else ""))
    for d in seeds:
        await triage.check_now(d)
    found: list[str] = []
    if go_further:
        async with triage.session() as session:
            for d in seeds:
                found += await pivot(session, db, screen, d)
            for k, v in indicators:  # addresses, icons and tracking IDs pasted directly are searched too
                how = {"ip": (f'ip:"{v}"', f"the address {v}"), "hash": (f"hash:{v}", "the site icon"),
                       "tracker": (f'"{v}"', f"tracking ID {v}")}.get(k)
                if how:
                    for d in _apexes(await urlscan(session, how[0])):
                        if add(db, screen, d, PIVOT_POINTS, f"found via {how[1]} from {source} (urlscan.io)", "pivot"):
                            found.append(d)
        for d in found:
            await triage.check_now(d)
    s = campaigns.recluster(db)
    activity.add("triage", f"seeds done: {len(seeds)} seeds, {len(found)} found by pivoting; "
                           f"{s['in_campaigns']} domains now in {s['campaigns']} campaigns")
    return {"seeds": seeds, "found": found, "known": [d for d in domains if d not in seeds]}
