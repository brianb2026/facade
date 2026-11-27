"""Phase 6: a finished-intelligence draft from a campaign or one domain, for the analyst to edit and sign off.

Judgments use the US intelligence community's estimative language (ICD 203): a likelihood word and a stated
confidence, each derived from the evidence FACADE holds. Tactics are listed only when their evidence is present.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from . import campaigns, spread, store
from .campaigns import CDN_ASNS, _parked_ip
from .names import target

# Verified against DISARMFoundation/DISARMframeworks generated_pages/techniques_index.md and MITRE ATT&CK.
TACTICS = {
    "news_site": ("DISARM", "T0098.001", "Create Inauthentic News Sites"),
    "news_persona": ("DISARM", "T0097.202", "News Outlet Persona"),
    "impersonated": ("DISARM", "T0143.003", "Impersonated Persona"),
    "lookalike": ("DISARM", "T0149.003", "Lookalike Domain"),
    "redirect": ("DISARM", "T0149.004", "Redirecting Domain Asset"),
    "crosspost": ("DISARM", "T0119", "Cross-Posting"),
    "bulk_accounts": ("DISARM", "T0150.008", "Bulk Created Asset"),
    "domains": ("ATT&CK", "T1583.001", "Acquire Infrastructure: Domains"),
    "link_target": ("ATT&CK", "T1608.005", "Stage Capabilities: Link Target"),
    "social_accounts": ("ATT&CK", "T1585.001", "Establish Accounts: Social Media Accounts"),
}
STRONG_LINKS = {"cert", "tracker", "redirect"}  # kinds of shared evidence that point to one operator


def defang(value: str) -> str:
    return value.replace("http", "hxxp", 1).replace(".", "[.]")


def gather(db, target: str) -> dict | None:
    """Everything a report needs about a campaign ID or a single candidate domain."""
    if target.upper().startswith("FCD-"):
        detail = campaigns.campaign_detail(db, target.upper())
        if not detail:
            return None
        members, edges, events, cid = detail["members"], detail["edges"], detail["events"], detail["id"]
    else:
        members = store.candidates(db, registrable=target.lower(), limit=1)
        if not members:
            return None
        edges, events, cid = [], [], None
    domains = [m["registrable"] for m in members]
    return {"target": cid or domains[0], "campaign": cid, "members": members, "edges": edges, "events": events,
            "spread": spread.spread_report(db, domains),
            "preserved": {d: store.evidence_for(db, d) for d in domains}}


def indicators(g: dict) -> list[dict]:
    """Indicators of the operation: its domains, hosting addresses, redirect domains, tracking IDs, icons, shared links."""
    out, seen = [], set()

    def add(kind, value, first, note):
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            out.append({"type": kind, "value": value, "first_seen": first, "note": note})
    for m in g["members"]:
        d = m["details"] or {}
        add("domain", m["registrable"], m["first_seen"], f"imitates {m['evidence'][0]['real'] or m['evidence'][0]['imitates']}")
        asn = (d.get("asn") or "").split(" ")[0]
        for ip in d.get("ips") or []:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if asn not in CDN_ASNS and not _parked_ip(ip):  # a CDN or parking address would block innocent sites
                add("ipv4" if "." in ip else "ipv6", ip, m["first_seen"], f"hosted {defang(m['registrable'])}")
        for t in d.get("trackers") or []:
            add("tracker", t.split(":", 1)[1], m["first_seen"], f"{t.split(':')[0]} ID on {defang(m['registrable'])}")
        if d.get("icon") and len(d["icon"]) == 64:
            add("sha256", d["icon"], m["first_seen"], f"site icon of {defang(m['registrable'])}")
    for e in g["edges"]:
        for s in e["shared"]:
            if s["kind"] == "redirect":
                add("domain", s["value"], None, f"redirect hop shared by {defang(e['a'])} and {defang(e['b'])}")
    for p in g["spread"]["posts"]:
        add("url", p["url"], p["seen_at"], "link shared on Bluesky")
    return out


def _judgments(g: dict) -> list[str]:
    members = g["members"]
    confirmed = [m for m in members if m["verdict"] == "confirmed"]
    analyst = [m for m in members if (m["total"] or 0) >= 60]
    outlets = sorted({target(m["evidence"][0]) for m in members})
    n = len(members)
    if confirmed and len(confirmed) == n:
        j1 = f"We assess with high confidence that the {n} domain{'s' if n > 1 else ''} in this report almost certainly impersonate {', '.join(outlets)}; an analyst confirmed each one."
    elif analyst:
        j1 = (f"We assess with moderate confidence that these domains very likely impersonate {', '.join(outlets)}: "
              f"{len(analyst)} of {n} copy the real site's name and page closely enough to score 60 or more"
              f"{f', and {len(confirmed)} were confirmed by an analyst' if confirmed else ''}.")
    else:
        j1 = (f"We assess with low confidence that these domains may impersonate {', '.join(outlets)}: the evidence is "
              "mostly their names; their pages were not shown to copy the real outlet.")
    out = [j1]
    if g["campaign"]:
        kinds = {s["kind"] for e in g["edges"] for s in e["shared"]}
        strong = sorted(kinds & STRONG_LINKS)
        if strong:
            out.append(f"We assess with moderate confidence that the domains are very likely run by one operator: they share "
                       f"{', '.join({'cert': 'certificates', 'tracker': 'tracking or ad accounts', 'redirect': 'redirect infrastructure'}[k] for k in strong)}, "
                       "which unrelated sites rarely do.")
        else:
            out.append("We assess with low confidence that the domains are likely run by one operator: they share hosting, "
                       "name servers or setup timing, which is suggestive but can occur between unrelated sites.")
    nets = g["spread"]["networks"]
    if nets:
        size = sum(len(x) for x in nets)
        out.append(f"We assess with low confidence that a coordinated network of {size} Bluesky accounts likely amplified "
                   "these sites: they repeatedly posted the same links within a minute of each other or with near-identical text.")
    elif g["spread"]["posts"]:
        out.append("Bluesky posts linked to these sites, but we found no sign of coordination between the accounts.")
    out.append("We do not attribute this activity to a named actor; the evidence here describes infrastructure and behaviour, not who is behind it.")
    return out


def _tactics(g: dict) -> list[tuple]:
    keys = ["impersonated", "lookalike", "domains"]
    if any(m["evidence"][0].get("kind", "news") == "news" for m in g["members"]):
        keys = ["news_site", "news_persona"] + keys
    if any((m["details"] or {}).get("chain") and len(m["details"]["chain"]) > 1 for m in g["members"]) or \
            any(s["kind"] == "redirect" for e in g["edges"] for s in e["shared"]):
        keys += ["redirect", "link_target"]
    if g["spread"]["networks"]:
        keys.append("crosspost")
        if any("accounts created within a week of each other" in w for e in g["spread"]["edges"] for w in e["why"]):
            keys.append("bulk_accounts")
    if any(s["new_account"] for s in g["spread"]["signals"].values()):
        keys.append("social_accounts")
    return [TACTICS[k] for k in keys]


def draft(g: dict) -> str:
    """The report as Markdown. Every judgment is a starting point for the analyst, not a conclusion."""
    members, sp = g["members"], g["spread"]
    outlets = sorted({m["evidence"][0]["imitates"] for m in members})
    now = datetime.now(timezone.utc)
    title = f"{g['target']}: fake copies of {', '.join(outlets)}" if g["campaign"] else f"{g['target']}: a fake copy of {outlets[0]}"
    first = min(m["first_seen"] for m in members)[:10]
    L = [f"# {title}", "",
         f"**TLP:AMBER** (change before sharing more widely) · Draft prepared {now:%d %B %Y} by FACADE · "
         "**Status: DRAFT. Review every judgment before sharing.**", "",
         "## Bottom line up front", "",
         f"Since {first}, {len(members)} domain{'s' if len(members) > 1 else ''} imitating {', '.join(outlets)} "
         f"{'have' if len(members) > 1 else 'has'} appeared in Certificate Transparency logs"
         + (f", linked into one campaign by shared infrastructure" if g["campaign"] else "") + "."
         + (f" {len(sp['posts'])} public Bluesky posts linked to {'them' if len(members) > 1 else 'it'}." if sp["posts"] else "")
         + " See the key judgments for what we assess and how confident we are.", "",
         "## Key judgments", ""]
    L += [f"{i}. {j}" for i, j in enumerate(_judgments(g), 1)]
    L += ["", "## Alternative explanations considered", "",
          "- **The outlet's own defensive registration.** Domains with the same name servers as the real outlet, or "
          "certificates that also cover its real domain, were excluded automatically; the domains here showed neither.",
          "- **Independent copycats, parody or fan sites.** "
          + ("Shared rare infrastructure between the domains makes unrelated operators less likely." if g["campaign"]
             else "Not ruled out for a single domain; check the page content and who registered it."),
          "- **Coincidental shared hosting.** Big CDNs, parking services and shared DNS providers do not count as links; "
          "the remaining shared values are rare among all candidates FACADE has seen.", "",
          "## Evidence", "", "### Domains", "",
          "| Domain | Imitates | First certificate | Registered | Registrar | Stage | Score | Verdict |",
          "|---|---|---|---|---|---|---:|---|"]
    for m in members:
        d = m["details"] or {}
        L.append(f"| {defang(m['registrable'])} | {m['evidence'][0]['real'] or m['evidence'][0]['imitates']} | {m['first_seen'][:10]} | "
                 f"{d.get('registered') or '?'} | {d.get('registrar') or '?'} | {m['stage'] or 'untriaged'} | "
                 f"{m['total'] if m['total'] is not None else m['score']} | {m['verdict'] or ''} |")
    for m in members:
        L += ["", f"**{defang(m['registrable'])}**: why it scored", ""]
        L += [f"- {e['points']:+d} {e['why']}" for e in (m["triage_evidence"] or m["evidence"][:1])]
    kept = [(d, e) for d, es in g.get("preserved", {}).items() for e in es]
    if kept:
        L += ["", "### Preserved copies", "", "Taken while the sites were up, so the evidence outlives a takedown "
              "(addresses are defanged: replace [.] with . to open them).", ""]
        L += [f"- {defang(d)}: " + (f"Wayback Machine copy, {e['at']} UTC: {e['value']}" if e["kind"] == "wayback"
                                    else f"screenshot {e['value']}, {e['at']} UTC (in FACADE's screens folder)") for d, e in kept]
    if g["edges"]:
        L += ["", "### Why the domains are linked", ""]
        for e in g["edges"][:25]:
            L.append(f"- {defang(e['a'])} and {defang(e['b'])} (weight {e['weight']}): "
                     + "; ".join(s["why"] for s in e["shared"][:6]))
    timeline = sorted([(m["first_seen"][:10], f"first certificate for {defang(m['registrable'])}") for m in members] +
                      [((m["details"] or {}).get("registered"), f"{defang(m['registrable'])} registered") for m in members
                       if (m["details"] or {}).get("registered")] +
                      [(p["seen_at"][:10], f"first Bluesky post linking to {defang(p['registrable'])}")
                       for p in {p["registrable"]: p for p in reversed(sp["posts"])}.values()])
    L += ["", "### Timeline", ""] + [f"- {d}: {what}" for d, what in timeline]
    if sp["posts"]:
        L += ["", "### Spread on Bluesky and Telegram", "",
              f"{len(sp['posts'])} posts by {len({p['account'] for p in sp['posts']})} accounts; "
              f"{len(sp['networks'])} coordinated network{'s' if len(sp['networks']) != 1 else ''}."]
        for e in sp["edges"][:10]:
            L.append(f"- Two accounts: {'; '.join(e['why'])}")
    L += ["", "## Tactics", "", "| Framework | ID | Technique |", "|---|---|---|"]
    L += [f"| {f} | {i} | {name} |" for f, i, name in _tactics(g)]
    L += ["", "## Indicators", "", "Defanged. Machine-readable versions: STIX 2.1, MISP, CSV and a DNS blocklist "
          "(Export files). Addresses on big CDNs and parking services are left out.", "",
          "| Type | Value | First seen | Note |", "|---|---|---|---|"]
    L += [f"| {i['type']} | {defang(i['value'])} | {(i['first_seen'] or '')[:10]} | {i['note']} |" for i in indicators(g)]
    L += ["", "## Gaps and limitations", "",
          "- Pages were read as HTML without running JavaScript, so content loaded by scripts was not seen.",
          "- Spread was watched on Bluesky and the Telegram channels the analyst listed; Facebook, X and ads were not.",
          "- Registration records are often redacted; historical DNS and hosting data were not available.",
          "- FACADE sees a domain only once it gets an HTTPS certificate; sites without one were not found.", "",
          "## Method", "",
          "FACADE screens every new certificate in public Certificate Transparency logs for names that imitate "
          "watched outlets and agencies, checks DNS, registration and hosting, fetches candidate pages through a "
          "proxy and compares them with the real outlet, links candidates that share rare infrastructure, and "
          "watches Bluesky for posts linking to them. Every score is a list of evidence lines shown above.", ""]
    md = "\n".join(L)
    # Last pass: every live indicator is defanged wherever it appears (notes, evidence, timeline); longest first,
    # so a URL is defanged whole before the domain inside it.
    live = {i["value"] for i in indicators(g) if i["type"] in ("domain", "ipv4", "ipv6", "url")}
    for v in sorted(live, key=len, reverse=True):
        md = md.replace(v, defang(v))
    return md


def load(db, target: str) -> dict | None:
    """The saved report if there is one, else a fresh draft."""
    row = db.execute("SELECT markdown, updated FROM reports WHERE target = ?", (target,)).fetchone()
    if row:
        return {"target": target, "markdown": row[0], "updated": row[1], "saved": True}
    g = gather(db, target)
    return {"target": g["target"], "markdown": draft(g), "updated": None, "saved": False} if g else None


def save(db, target: str, markdown: str) -> None:
    db.execute("INSERT INTO reports (target, markdown) VALUES (?, ?) ON CONFLICT(target) DO UPDATE SET "
               "markdown = excluded.markdown, updated = datetime('now')", (target, markdown))
    db.commit()
