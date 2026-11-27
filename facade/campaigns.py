"""Phase 3: link candidates that share infrastructure, group them into campaigns with stable IDs.

Two domains are linked by the values they share (an address, name servers, a tracking ID, a page template…).
Each shared value counts by how rare it is among all candidates: sharing one of 300 addresses means far more
than sharing Cloudflare. Linked domains form a campaign. IDs (FCD-2026-001) survive reclustering; merges and
splits are recorded.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import math
from datetime import datetime, timezone

import tldextract

LINK = 3.0         # total weight two domains need to be linked
MAX_RARITY = 3.0   # cap on the rarity factor (log of how rare a value is)
RENEWAL_OVERLAP = 0.5  # share of the smaller domain's renewal days that must coincide to count at all
MAX_RENEWALS = 1.5     # most that shared renewal days can add to a link
MIN_MEMBERS = 2
NO_PAGE = ("parked", "fetch-failed", "no-dns", "waiting-for-proxy", "owned", "unrelated")  # stages whose page isn't the owner's
# Free CAs issue millions of certificates a day and big registrars hold millions of names: these alone are coincidence.
WEAK = {"firstday", "registrar", "asn"}
MAX_SHARE = 0.10   # a value on more than this share of domains (or 25, if more) says nothing about ownership
# How much each kind of shared value says about a common owner, before rarity.
KIND_WEIGHT = {
    "tracker": 1.5,    # same analytics or ad account
    "redirect": 1.2,   # pass through or land on the same other domain
    "ip": 1.0,
    "ns": 1.0,         # the same pair of name servers (Cloudflare assigns pairs per account)
    "template": 0.6,   # built from the same page (also true of two clones of one outlet)
    "icon": 0.6,
    "regday": 0.5,     # registered the same day with the same registrar
    "cert": 2.0,       # named on the same certificate
    "firstday": 0.8,   # first certificate the same day from the same issuer: domains set up in one batch
    "certday": 0.3,    # a certificate the same day from the same issuer (batch setup, renewals by one machine)
    "asn": 0.2,
    "registrar": 0.2,
}
# Shared hosting and CDNs: one address there serves thousands of unrelated sites.
CDN_ASNS = {"AS13335", "AS16509", "AS14618", "AS15169", "AS396982", "AS54113", "AS20940", "AS16625", "AS8075",
            "AS209242", "AS60068", "AS13238", "AS24429", "AS37963", "AS45102",  # Alibaba
            "AS58182", "AS2635"}  # Wix, Automattic (WordPress.com): site builders host millions of unrelated sites
# Parking and default DNS: thousands of unrelated domains sit on these, so sharing them says nothing.
PARKING_ASNS = {"AS61969", "AS47846", "AS40034", "AS133618"}  # Team Internet (ParkingCrew), Sedo, Bodis, Trellian (Above.com)
PARKING_NETS = [ipaddress.ip_network(n) for n in (
    "3.33.130.190/32", "15.197.148.33/32",   # GoDaddy parking and forwarding
    "185.53.176.0/22",                       # Team Internet (ParkingCrew), so it holds even when the network lookup fails
)]
SHARED_NS = ("domaincontrol.com", "registrar-servers.com", "foundationdns.", "awsdns-", "azure-dns.",
             "googledomains.com", "dns-parking.com", "parkingcrew.net", "bodis.com", "sedoparking.com", "above.com",
             "wixdns.net", "squarespacedns.com", "name-services.com", "dnsowl.com", "afternic.com", "fabulous.com",
             "dyna-ns.net", "worldnic.com", "rzone.de", "vercel-dns.com", "loopia.se", "spaceship.net", "abovedomains.com",
             "atom.com", "namebrightdns.com", "ui-dns.", "dnspod.net", "dns-parking", "hostinger", "wedos.", "hugedomainsdns.com",
             "ns-ncloud.com", "abovedomains.com", "sedo.com", "hichina.com", "timeweb.ru")  # registrar and host defaults
WHY = {
    "cert": "on the same certificate (crt.sh {v})", "tracker": "same tracking ID {v}", "redirect": "both go through {v}", "ip": "same address {v}",
    "ns": "same name servers {v}", "template": "same page template", "icon": "same site icon",
    "regday": "registered the same day with the same registrar ({v})", "certday": "certificate the same day from {v}",
    "firstday": "first certificate the same day from {v}",
    "asn": "same network {v}", "registrar": "same registrar {v}",
}
_extract = tldextract.TLDExtract(suffix_list_urls=())


def features(row: dict) -> set[tuple[str, str]]:
    """The (kind, value) pairs that could tie a candidate to others."""
    d, out = row.get("details") or {}, set()
    asn = (d.get("asn") or "").split(" ")[0]
    # A parked page's hosting belongs to the parking service, not to whoever registered the name.
    shared_hosting = asn in CDN_ASNS or asn in PARKING_ASNS or row.get("stage") == "parked"
    for ip in d.get("ips") or []:
        if not shared_hosting and not _parked_ip(ip):
            out.add(("ip", ip))
    if d.get("ns") and row.get("stage") != "parked" and not any(p in n for n in d["ns"] for p in SHARED_NS):
        out.add(("ns", " ".join(d["ns"])))
    if d.get("asn") and not shared_hosting:
        out.add(("asn", d["asn"]))
    if d.get("registrar"):
        out.add(("registrar", d["registrar"]))
        if d.get("registered"):
            out.add(("regday", f"{d['registrar']}, {d['registered']}"))
    # What a page shows only says something about its owner when the page is the owner's: not a parking or
    # marketplace page, and not a CDN's error page (Cloudflare's 522 page shares one template everywhere).
    if row.get("stage") not in NO_PAGE:
        out.update(("tracker", t) for t in d.get("trackers") or [])
        out.update((key, d[key]) for key in ("icon", "template") if d.get(key))
        hops = {_extract(u).top_domain_under_public_suffix for u in d.get("chain") or []} - {row["registrable"], ""}
        out.update(("redirect", h) for h in hops)
    if row.get("issuer") and row.get("first_seen"):
        out.add(("firstday", f"{row['issuer']}, {row['first_seen'][:10]}"))
    out.update(row.get("extra") or ())  # e.g. certificate history from crt.sh in the campaign backtest
    return out


def _parked_ip(ip: str) -> bool:
    try:
        return any(ipaddress.ip_address(ip) in net for net in PARKING_NETS)
    except ValueError:
        return False


def link_graph(rows: list[dict]) -> tuple[dict[tuple[str, str], dict], dict[str, set]]:
    """Edges between candidates: {(a, b): {"weight", "shared": [{kind, value, why, weight}]}}."""
    feats = {r["registrable"]: features(r) for r in rows}
    holders: dict[tuple, list[str]] = collections.defaultdict(list)
    for dom, fs in feats.items():
        for f in fs:
            holders[f].append(dom)
    n = len(feats)
    cap = max(25, MAX_SHARE * n)
    pair_shared: dict[tuple[str, str], list] = collections.defaultdict(list)
    for (kind, value), doms in holders.items():
        if len(doms) < 2 or len(doms) > cap:
            continue
        # Rarity counts, but capped: in a big database almost everything looks rare, and one weak kind of
        # evidence (a shared day, a registrar) must never be enough on its own.
        w = KIND_WEIGHT[kind] * min(math.log((n + 1) / len(doms)), MAX_RARITY)
        doms = sorted(doms)
        for i, a in enumerate(doms):
            for b in doms[i + 1:]:
                pair_shared[(a, b)].append({"kind": kind, "value": value, "weight": round(w, 2),
                                            "why": WHY[kind].format(v=value)})
    # Renewal days only mean "one machine renews both" when most of them coincide. Busy domains with hundreds of
    # certificates share some days with any other busy domain by chance (the control group showed exactly that).
    renewals = {d: sum(1 for k, _ in fs if k == "certday") for d, fs in feats.items()}
    edges = {}
    for pair, shared in pair_shared.items():
        days = [s for s in shared if s["kind"] == "certday"]
        if days:
            if len(days) < RENEWAL_OVERLAP * min(renewals[pair[0]], renewals[pair[1]]):
                shared = [s for s in shared if s["kind"] != "certday"]
            else:
                scale = min(1.0, MAX_RENEWALS / sum(s["weight"] for s in days))
                for s in days:
                    s["weight"] = round(s["weight"] * scale, 2)
        total = sum(s["weight"] for s in shared)
        if total >= LINK and any(s["kind"] not in WEAK for s in shared):
            edges[pair] = {"weight": round(total, 2), "shared": sorted(shared, key=lambda s: -s["weight"])}
    return edges, feats


def components(nodes, edges) -> list[set[str]]:
    # shortcut: connected components; switch to Leiden (igraph) if components grow into loosely joined giants.
    parent = {n: n for n in nodes}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for a, b in edges:
        parent[find(a)] = find(b)
    groups = collections.defaultdict(set)
    for n in nodes:
        groups[find(n)].add(n)
    return [g for g in groups.values() if len(g) >= MIN_MEMBERS]


def assign_ids(groups: list[set[str]], old: dict[str, str], created: dict[str, str], year: int) -> tuple[dict, list]:
    """Keeps IDs stable across runs. Returns ({domain: id}, [(id, kind, detail)] events)."""
    taken, members, events = set(), {}, []
    next_n = 1 + max([int(c.rsplit("-", 1)[1]) for c in created if c.startswith(f"FCD-{year}-")] or [0])
    for g in sorted(groups, key=lambda g: (-len(g), min(g))):
        votes = collections.Counter(old[d] for d in g if d in old)
        ranked = sorted(votes, key=lambda c: (-votes[c], created.get(c, ""), c))
        cid = next((c for c in ranked if c not in taken), None)
        if cid is None:
            cid = f"FCD-{year}-{next_n:03d}"
            next_n += 1
            split_from = ranked[0] if ranked else None
            events.append((cid, "created", f"split from {split_from}" if split_from else f"{len(g)} domains"))
        for other in ranked:
            if other != cid and other not in taken and all(old.get(d) != other for d in old if d not in g):
                events.append((cid, "merged", f"{other} joined this campaign"))
                events.append((other, "merged into", cid))
                taken.add(other)
        added = sorted(d for d in g if old.get(d) != cid)
        if added and cid in created:
            events.append((cid, "grew", ", ".join(added[:10]) + (f" and {len(added) - 10} more" if len(added) > 10 else "")))
        taken.add(cid)
        members.update(dict.fromkeys(g, cid))
    for cid in set(old.values()) - taken:
        events.append((cid, "dissolved", "its domains no longer share enough infrastructure"))
    return members, events


def recluster(db) -> dict:
    """Rebuilds links and campaigns from every triaged candidate. Returns a short summary."""
    from . import store
    rows = [r for r in store.candidates(db, limit=1_000_000)
            if r["details"] and r["stage"] != "owned" and r["verdict"] != "false-positive"]  # an analyst ruled it out
    edges, feats = link_graph(rows)
    groups = components(feats, edges)
    old = dict(db.execute("SELECT registrable, campaign FROM campaign_members"))
    created = dict(db.execute("SELECT id, created FROM campaigns"))
    now = datetime.now(timezone.utc)
    members, events = assign_ids(groups, old, created, now.year)
    stamp = now.isoformat(timespec="seconds")
    with db:
        db.execute("DELETE FROM campaign_members")
        db.executemany("INSERT INTO campaign_members VALUES (?, ?)", members.items())
        db.execute("DELETE FROM campaign_edges")
        db.executemany("INSERT INTO campaign_edges VALUES (?, ?, ?, ?)",
                       [(a, b, e["weight"], json.dumps(e["shared"])) for (a, b), e in edges.items()])
        for cid in set(members.values()):
            db.execute("INSERT INTO campaigns (id, created) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET status = 'active'",
                       (cid, stamp))
        gone = [cid for cid, kind, _ in events if kind in ("merged into", "dissolved")]
        db.executemany("UPDATE campaigns SET status = ? WHERE id = ?",
                       [("merged" if any(c == cid and k == "merged into" for c, k, _ in events) else "dissolved", cid)
                        for cid in gone])
        db.executemany("INSERT INTO campaign_events VALUES (?, ?, ?, ?)", [(stamp, c, k, d) for c, k, d in events])
    return {"candidates": len(rows), "links": len(edges), "campaigns": len(set(members.values())),
            "in_campaigns": len(members), "events": len(events)}


def campaign_list(db) -> list[dict]:
    from . import store
    rows = {r["registrable"]: r for r in store.candidates(db, limit=1_000_000)}
    out = []
    for cid, created in db.execute("SELECT id, created FROM campaigns WHERE status = 'active' ORDER BY id"):
        doms = [d for (d,) in db.execute("SELECT registrable FROM campaign_members WHERE campaign = ?", (cid,))]
        ms = [rows[d] for d in doms if d in rows]
        if not ms:
            continue
        out.append({
            "id": cid, "created": created, "size": len(ms),
            "imitates": sorted({m["evidence"][0]["real"] or m["evidence"][0]["imitates"] for m in ms}),
            "first_seen": min(m["first_seen"] for m in ms), "last_seen": max(m["last_seen"] for m in ms),
            "top_score": max((m["total"] if m["total"] is not None else m["score"]) for m in ms),
            "confirmed": sum(m["verdict"] == "confirmed" for m in ms),
        })
    return out


def campaign_detail(db, cid: str) -> dict | None:
    from . import store
    doms = [d for (d,) in db.execute("SELECT registrable FROM campaign_members WHERE campaign = ?", (cid,))]
    if not doms:
        return None
    rows = {r["registrable"]: r for r in store.candidates(db, limit=1_000_000)}
    members = [rows[d] for d in sorted(doms) if d in rows]
    marks = ",".join("?" * len(doms))
    edges = [{"a": a, "b": b, "weight": w, "shared": json.loads(s)} for a, b, w, s in db.execute(
        f"SELECT a, b, weight, shared FROM campaign_edges WHERE a IN ({marks}) AND b IN ({marks}) ORDER BY weight DESC",
        (*doms, *doms))]
    events = [dict(zip(("at", "kind", "detail"), e)) for e in db.execute(
        "SELECT at, kind, detail FROM campaign_events WHERE campaign = ? ORDER BY at", (cid,))]
    return {"id": cid, "members": members, "edges": edges, "events": events, "queries": hunting_queries(members, edges)}


def hunting_queries(members: list[dict], edges: list[dict]) -> list[dict]:
    """Searches that re-find this campaign's infrastructure elsewhere, so other analysts can reuse the work."""
    from urllib.parse import quote
    shared = collections.defaultdict(set)
    for e in edges:
        for s in e["shared"]:
            shared[s["kind"]].add(s["value"])
    out = []

    def urlscan(label, q):
        out.append({"where": "urlscan.io", "what": label, "query": q, "url": "https://urlscan.io/search/#" + quote(q)})
    if shared["ip"]:
        urlscan("pages on the campaign's addresses", " OR ".join(f'ip:"{v}"' for v in sorted(shared["ip"])))
    if shared["icon"]:
        urlscan("pages with the campaign's site icon", " OR ".join(f"hash:{v}" for v in sorted(shared["icon"])))
    for t in sorted(shared["tracker"]):
        urlscan(f"pages with tracking ID {t.split(':', 1)[1]}", f'"{t.split(":", 1)[1]}"')
    urlscan("scans of every member", " OR ".join(f"domain:{m['registrable']}" for m in members))
    for v in sorted(shared["redirect"]):
        urlscan(f"pages that go through {v}", f"domain:{v}")
    tlds = sorted({m["registrable"].split(".", 1)[1] for m in members if "." in m["registrable"]})
    outlets = sorted({m["evidence"][0]["real"].split(".")[0] for m in members if m["evidence"][0]["real"]}) or ["made-up outlets"]
    out.append({"where": "FACADE", "what": "names to watch for",
                "query": f"names of {', '.join(outlets)} on .{', .'.join(tlds)}", "url": ""})
    return out
