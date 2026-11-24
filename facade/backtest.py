"""Backtest the name screen on published campaign domains.

Recall: how many impersonations of watched outlets the screen flags.
Lead time: days between a domain's first certificate in CT (via crt.sh) and its public report.
"""
from __future__ import annotations

import csv
import json
import statistics
import time
import urllib.request
from datetime import date
from pathlib import Path

from .names import DATA, PASS_SCORE, Screen

CACHE = DATA / "crtsh.json"  # certificates per domain from crt.sh; committed, so the backtest reruns offline
CAMPAIGN_START = "2022-01-01"  # Doppelganger began in 2022: older certificates belonged to earlier owners


def crtsh_certs(domain: str, retries: int = 3) -> list[dict]:
    """Every certificate crt.sh knows for the domain: issuer, issue date, names, id."""
    url = f"https://crt.sh/?q={domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "facade-backtest"})
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                entries = json.load(r)
            return [{"id": e["id"], "not_before": e["not_before"][:19],
                     "issuer": _issuer_org(e.get("issuer_name", "")),
                     "names": sorted(set(e.get("name_value", "").lower().split()))} for e in entries]
        except Exception:  # crt.sh often answers 502/timeouts under load: back off and retry
            if attempt == retries:
                raise
            time.sleep(10 * attempt)


def _issuer_org(dn: str) -> str:
    return next((p[2:] for p in dn.split(", ") if p.startswith("O=")), dn)


def certs(domains: list[str], offline: bool = False, cache: Path = CACHE) -> dict[str, list[dict]]:
    known = json.loads(cache.read_text()) if cache.exists() else {}
    for d in domains:
        if d in known or offline:
            continue
        try:
            found = crtsh_certs(d)
        except Exception as e:
            print(f"  crt.sh failed for {d}: {e}; rerun later to fill it in")
            continue
        if not found:  # crt.sh answers [] under load too, so an empty answer is not proof of no certificate
            print(f"  crt.sh found no certificate for {d}; rerun later to check again")
            continue
        known[d] = found
        cache.write_text(json.dumps(known, indent=1, sort_keys=True) + "\n")  # save as we go
    return known


def first_seen(domains: list[str], offline: bool = False, reported: dict | None = None) -> dict[str, str | None]:
    """Earliest certificate per domain issued in the campaign years (and before its report, when given)."""
    out = {}
    for d, cs in certs(domains, offline).items():
        end = (reported or {}).get(d, "9999")
        dates = [c["not_before"][:10] for c in cs if CAMPAIGN_START <= c["not_before"][:10] <= end]
        out[d] = min(dates) if dates else None
    return out


def run(truth_path: Path = DATA / "ground_truth.csv", offline: bool = False,
        background: Path | None = None, screen: Screen | None = None) -> dict:
    screen = screen or Screen()
    rows = list(csv.DictReader(open(truth_path, newline="", encoding="utf-8")))
    seen = first_seen([r["domain"] for r in rows], offline=offline, reported={r["domain"]: r["reported"] for r in rows})

    out = []
    for r in rows:
        res = screen.check(r["domain"])
        target = r["imitates_domain"]
        scope = "original brand" if not target else ("watched" if target in screen.owned else "not watched")
        first = seen.get(r["domain"])
        lead = (date.fromisoformat(r["reported"]) - date.fromisoformat(first)).days if first else None
        out.append({**r, "scope": scope, "score": res["score"], "flagged": res["score"] >= PASS_SCORE,
                    "why": res["evidence"][0]["why"] if res["evidence"] else "", "first_cert": first, "lead_days": lead})

    watched = [o for o in out if o["scope"] == "watched"]
    caught = [o for o in watched if o["flagged"]]
    leads = [o["lead_days"] for o in caught if o["lead_days"] is not None]
    summary = {
        "watched_impersonations": len(watched),
        "flagged": len(caught),
        "recall": len(caught) / len(watched) if watched else None,
        "median_lead_days": statistics.median(leads) if leads else None,
        "missed": [o["domain"] for o in watched if not o["flagged"]],
        "not_watched": [o["domain"] for o in out if o["scope"] == "not watched"],
        "original_brand_flagged": [o["domain"] for o in out if o["scope"] == "original brand" and o["flagged"]],
    }
    if background:
        names = [ln.strip() for ln in open(background, encoding="utf-8") if ln.strip()]
        hits = [screen.check(n) for n in names]
        hits = [h for h in hits if h["score"] >= PASS_SCORE]
        summary["background_total"] = len(names)
        summary["background_flagged"] = len(hits)
        summary["background_examples"] = [(h["domain"], h["evidence"][0]["imitates"], h["evidence"][0]["why"]) for h in hits[:15]]
    return {"rows": out, "summary": summary}


def print_report(result: dict) -> None:
    rows, s = result["rows"], result["summary"]
    print(f"{'domain':24} {'scope':15} {'score':>5}  {'first cert':10} {'days early':>10}  why")
    for o in sorted(rows, key=lambda o: (o["scope"], -o["score"])):
        lead = "" if o["lead_days"] is None else str(o["lead_days"])
        print(f"{o['domain']:24} {o['scope']:15} {o['score']:>5}  {o['first_cert'] or '':10} {lead:>10}  {o['why']}")
    print()
    if s["recall"] is not None:
        print(f"Recall on watched outlets: {s['flagged']}/{s['watched_impersonations']} ({s['recall']:.0%})")
    if s["median_lead_days"] is not None:
        print(f"Median days between first certificate and the reported date (the DOJ seizure for this set): {s['median_lead_days']}")
    print(f"Missed: {', '.join(s['missed']) or 'none'}")
    print(f"Imitates an outlet not on the watchlist: {', '.join(s['not_watched']) or 'none'}")
    print(f"Original-brand sites flagged by coincidence: {', '.join(s['original_brand_flagged']) or 'none'}")
    if "background_total" in s:
        print(f"Background: {s['background_flagged']:,} of {s['background_total']:,} names flagged "
              f"({s['background_flagged'] / max(s['background_total'], 1):.2%})")
        for d, imitates, why in s["background_examples"]:
            print(f"  {d:32} {imitates:32} {why}")


def certificate_rows(certs_by_domain: dict[str, list[dict]], until: dict[str, str] | None = None) -> list[dict]:
    """Candidates described only by their certificate history: which certificates, issued on which days."""
    rows = []
    for dom, cs in certs_by_domain.items():
        end = (until or {}).get(dom, "9999")
        kept = [c for c in cs if CAMPAIGN_START <= c["not_before"][:10] <= end]
        extra = set()
        if kept:  # the first certificate is a batch signal of its own; later days are renewals
            first = min(kept, key=lambda c: c["not_before"])
            extra.add(("firstday", f"{first['issuer']}, {first['not_before'][:10]}"))
            extra |= {("certday", f"{c['issuer']}, {c['not_before'][:10]}") for c in kept
                      if c["not_before"][:10] != first["not_before"][:10]}
        extra |= {("cert", str(c["id"])) for c in kept}
        rows.append({"registrable": dom, "details": {}, "extra": extra})
    return rows


def campaign_backtest(truth_path: Path = DATA / "ground_truth.csv", background: Path = DATA / "crtsh_background.json",
                      seeds: tuple[str, ...] = ("spiegel.agency", "fox-news.top", "rrn.media")) -> dict:
    """Do the DOJ domains link into few campaigns on certificate history alone, and how often do unrelated
    lookalike domains link by chance under the same rules? Certificates after the seizure are left out."""
    from . import campaigns
    truth = {r["domain"]: r["reported"] for r in csv.DictReader(open(truth_path, newline="", encoding="utf-8"))}
    doj = {d: cs for d, cs in certs(list(truth), offline=True).items() if d in truth}
    rows = certificate_rows(doj, until=truth)
    edges, feats = campaigns.link_graph(rows)
    groups = sorted(campaigns.components(feats, edges), key=len, reverse=True)
    grouped = set().union(*groups) if groups else set()
    reached = set().union(*(g for g in groups if g & set(seeds)), set(seeds) & set(doj))

    bg = json.loads(background.read_text()) if background.exists() else {}
    bg_rows = certificate_rows(bg)
    bg_edges, bg_feats = campaigns.link_graph(bg_rows)
    bg_groups = campaigns.components(bg_feats, bg_edges)
    return {
        "doj_domains": len(doj), "campaigns": len(groups), "sizes": [len(g) for g in groups],
        "in_campaigns": len(grouped), "alone": sorted(set(doj) - grouped),
        "seeds": list(seeds), "reached_from_seeds": len(reached),
        "groups": [sorted(g) for g in groups],
        "background_domains": len(bg), "background_links": len(bg_edges),
        "background_in_campaigns": sum(len(g) for g in bg_groups),
    }
