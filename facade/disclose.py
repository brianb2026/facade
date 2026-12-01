"""Disclosure: who to report each domain to, a prepared message for the analyst to send, and takedown timing.

FACADE sends nothing on its own: Send all (facade.mail) sends through your Gmail only when you press it and confirm
the list. When you confirm a domain it finds contacts (registrar and host abuse desks from RDAP, the impersonated
outlet's security contact), drafts the message, records when you mark it sent, and checks hourly whether the
domain is gone (a registry hold, or it no longer resolves) without visiting the site.
"""
from __future__ import annotations

import csv
from datetime import datetime
from urllib.parse import quote

from . import enrich, names
from .names import DATA
from .report import defang

SAFE_BROWSING = "https://safebrowsing.google.com/safebrowsing/report_phish/?url="
IP_RDAP = "https://rdap.org/ip/"
HOLD = {"client hold", "server hold", "clienthold", "serverhold"}


def abuse_emails(rdap: dict) -> list[str]:
    """Email addresses of every entity with the abuse role, at any depth of an RDAP answer."""
    out = []

    def walk(entities):
        for e in entities or []:
            if "abuse" in [r.lower() for r in e.get("roles", [])]:
                for v in (e.get("vcardArray") or [None, []])[1]:
                    if v[0] == "email" and v[3] not in out:
                        out.append(v[3])
            walk(e.get("entities"))
    walk(rdap.get("entities"))
    return out


async def _json(session, url: str) -> dict | None:
    async with session.get(url) as resp:
        return await resp.json(content_type=None) if resp.status == 200 else None


async def contacts(session, member: dict) -> dict[str, str]:
    """{target: contact} for registrar, host, outlet and Safe Browsing. Missing ones are left out."""
    domain, d, ev = member["registrable"], member["details"] or {}, member["evidence"][0]
    out = {}
    try:
        data = await _json(session, await enrich.rdap_url(session, domain))
        if data and abuse_emails(data):
            out["registrar"] = abuse_emails(data)[0]
    except Exception:  # registries go down; the other contacts still help
        pass
    for ip in (d.get("ips") or [])[:1]:
        try:
            data = await _json(session, IP_RDAP + ip)
            if data and abuse_emails(data):
                out["host"] = abuse_emails(data)[0]
        except Exception:
            pass
    real = ev["real"]
    if not real:  # a made-up outlet or a seed: no real outlet to warn
        pass
    elif real.endswith(".gov"):
        with open(DATA / "dotgov-federal.csv", newline="", encoding="utf-8") as f:
            out.update({"outlet": r["Security contact email"] for r in csv.DictReader(f)
                        if r["Domain name"].lower() == real and r["Security contact email"].strip() not in ("", "(blank)")})
    else:
        try:  # the real outlet is legitimate, so its security.txt is fetched directly
            async with session.get(f"https://{real}/.well-known/security.txt") as resp:
                text = await resp.text() if resp.status == 200 else ""
            contact = next((ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.lower().startswith("contact:")), "")
            if contact:
                out["outlet"] = contact.removeprefix("mailto:")
        except Exception:
            pass
    out["safebrowsing"] = SAFE_BROWSING + quote(f"https://{member['name'].removeprefix('*.')}/", safe="")
    return out


def message(target: str, member: dict, name: str = "") -> str:
    """The text to send, written for the recipient, signed with name (the one from `facade mail setup`).
    Indicators are defanged. Without a name it ends with [your name], for you to fill in."""
    dom, ev = defang(member["registrable"]), member["evidence"][0]
    lines = [e["why"] for e in (member["triage_evidence"] or member["evidence"][:1])]
    d = member["details"] or {}
    facts = [f"- Domain: {dom}", f"- Imitates: {names.target(ev)}", f"- First certificate: {member['first_seen'][:10]}"]
    if d.get("ips"):
        facts.append(f"- Address: {', '.join(defang(i) for i in d['ips'][:3])}")
    if d.get("registered"):
        facts.append(f"- Registered: {d['registered']} ({d.get('registrar') or 'registrar unknown'})")
    evidence = "\n".join(f"- {w.replace(member['registrable'], dom)}" for w in lines)
    if target == "outlet":
        subject = f"A domain imitating {ev['imitates']}: {dom}"
        body = (f"Hello,\n\nWe found a domain that appears to impersonate {ev['imitates']}. You may want to warn readers or "
                f"report it yourselves.\n\n{chr(10).join(facts)}\n\nWhy we believe it imitates you:\n{evidence}\n\n"
                f"Indicators are defanged ([.] instead of .).\n\nRegards,\n{name or '[your name]'}")
    else:
        role = "registrar" if target == "registrar" else "hosting provider"
        subject = f"Abuse report: {dom} " + (f"impersonates {ev['imitates']}" if ev["real"] else "is a fake news outlet")
        what = (f"impersonate the news or government site {ev['real']}" if ev["real"]
                else "be a fake news outlet, set up")
        body = (f"Hello,\n\nAs the {role} for the domain below, please investigate it: it appears to {what} to mislead readers.\n\n{chr(10).join(facts)}\n\nEvidence:\n{evidence}\n\n"
                "Indicators are defanged ([.] instead of .). Please let us know what action you take.\n\n"
                f"Regards,\n{name or '[your name]'}")
    return f"Subject: {subject}\n\n{body}"


async def check(session, domain: str) -> tuple[bool, str]:
    """(still up, why): a registry hold, a seizure or no address means the site is down. The site itself is never visited."""
    try:
        data = await _json(session, await enrich.rdap_url(session, domain))
    except Exception:
        data = None
    status = {s.lower() for s in (data or {}).get("status", [])}
    if status & HOLD:
        return False, "registry hold (" + ", ".join(sorted(status & HOLD)) + ")"
    seized = [ns for ns in await enrich.dns(session, domain, "NS", retries=1) if "seized" in ns]
    if seized:  # seized domains still resolve, to a banner, e.g. ns1.fbi.seized.gov
        return False, f"seized (name servers moved to {seized[0]})"
    if not await enrich.dns(session, domain, "A", retries=1):
        return False, "no longer resolves"
    return True, "resolves"


async def prepare(session, db, member: dict) -> None:
    """Looks up and stores a domain's contacts, once."""
    if not status(db, member["registrable"])["contacts"]:
        save_contacts(db, member["registrable"], await contacts(session, member))


# ---- storage

def save_contacts(db, domain: str, found: dict[str, str]) -> None:
    db.executemany("INSERT INTO disclosures (registrable, target, contact) VALUES (?, ?, ?) "
                   "ON CONFLICT(registrable, target) DO UPDATE SET contact = excluded.contact",
                   [(domain, t, c) for t, c in found.items()])
    db.commit()


def mark_sent(db, domain: str, target: str) -> bool:
    cur = db.execute("UPDATE disclosures SET status = 'sent', sent_at = datetime('now') WHERE registrable = ? AND target = ? "
                     "AND status != 'sent'", (domain, target))
    db.commit()
    return cur.rowcount == 1


def record_check(db, domain: str, up: bool, reason: str) -> None:
    db.execute("""INSERT INTO takedowns (registrable, checked_at, up, down_at, reason)
                  VALUES (?, datetime('now'), ?, CASE WHEN ? THEN NULL ELSE datetime('now') END, ?)
                  ON CONFLICT(registrable) DO UPDATE SET checked_at = excluded.checked_at, up = excluded.up,
                  reason = excluded.reason,
                  down_at = CASE WHEN excluded.up THEN NULL ELSE coalesce(takedowns.down_at, excluded.down_at) END""",
               (domain, up, up, reason))
    db.commit()


def status(db, domain: str) -> dict:
    rows = [dict(r) for r in db.execute("SELECT target, contact, status, sent_at FROM disclosures WHERE registrable = ? "
                                        "ORDER BY target", (domain,))]
    t = db.execute("SELECT * FROM takedowns WHERE registrable = ?", (domain,)).fetchone()
    t = dict(t) if t else None
    first_sent = min((r["sent_at"] for r in rows if r["sent_at"]), default=None)
    hours = None
    if t and t["down_at"] and first_sent:
        span = datetime.fromisoformat(t["down_at"]) - datetime.fromisoformat(first_sent)
        hours = round(span.total_seconds() / 3600, 1)
    return {"contacts": rows, "takedown": t, "first_sent": first_sent, "hours_to_takedown": hours}


def due(db) -> list[str]:
    """Domains reported (at least one message sent) that are not known to be down."""
    return [r[0] for r in db.execute("""SELECT DISTINCT d.registrable FROM disclosures d LEFT JOIN takedowns t USING (registrable)
                                        WHERE d.status = 'sent' AND (t.up IS NULL OR t.up = 1)""")]
