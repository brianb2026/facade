"""A demo database: one made-up campaign shaped like Doppelganger, so you can see every screen before a real hit.

Everything in it is invented. The domains are ones the DOJ seized in 2024 (public, no longer live), the addresses
come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), and the accounts are fake.
"""
from __future__ import annotations

from pathlib import Path

from . import campaigns, store

NOTE = "(demo data)"


def _ev(real: str, name: str, why: str, points: int) -> list[dict]:
    return [{"points": points, "why": why, "imitates": name, "kind": "news", "real": real}]


def build(path: Path) -> Path:
    path.unlink(missing_ok=True)
    db = store.connect(path)
    shared = {"trackers": ["ym:91234567"], "icon": "d3" * 32, "registrar": "Demo Registrar", "asn": "AS64500 DEMO-HOSTING",
              "ns": ["ns1.demo-dns.example", "ns2.demo-dns.example"]}
    clones = [  # domain, real outlet, name, how the name imitates it, address, registered, first certificate
        ("spiegel.ltd", "spiegel.de", "Der Spiegel", "same name on a different domain", "203.0.113.10", "2026-11-18", "2026-11-19T08:12:00+00:00"),
        ("lemonde.ltd", "lemonde.fr", "Le Monde", "same name on a different domain", "203.0.113.11", "2026-11-18", "2026-11-19T08:14:00+00:00"),
        ("bild.work", "bild.de", "Bild", "same name on a different domain", "203.0.113.12", "2026-11-19", "2026-11-20T02:40:00+00:00"),
        ("faz.ltd", "faz.net", "Frankfurter Allgemeine", "same name on a different domain", "203.0.113.13", "2026-11-20", "2026-11-21T11:02:00+00:00"),
    ]
    for dom, real, name, why, ip, registered, seen in clones:
        store.add_candidate(db, {"registrable": dom, "domain": dom, "score": 30, "evidence": _ev(real, name, why, 30)},
                            "Let's Encrypt", "demo", seen)
        store.save_triage(db, dom, "analyst", 78, [
            {"points": 30, "why": f"Name: {why} ({real})"},
            {"points": 10, "why": "Registered 1 days before its first certificate"},
            {"points": 15, "why": f"Shares 84% of {real}'s style classes"},
            {"points": 10, "why": f"Page structure 91% like {real}"},
            {"points": 5, "why": f"Same site icon as {real}"},
            {"points": 8, "why": "Cloaked: visitors from social media see a different page than direct visitors"},
        ], {**shared, "ips": [ip], "registered": registered, "title": f"{name} {NOTE}",
            "final_url": f"https://{dom}/politik/article-{len(dom)}.html",
            "chain": [f"https://{dom}/", "https://hop-demo.top/r", f"https://{dom}/politik/article-{len(dom)}.html"]})
    # a made-up outlet on the same hosting, and background noise that shouldn't link
    store.add_candidate(db, {"registrable": "dcweekly.org", "domain": "dcweekly.org", "score": 15, "evidence": [
        {"points": 15, "why": "made-up outlet name (dc + weekly)", "imitates": "a made-up news outlet", "kind": "invented", "real": ""}]},
        "Let's Encrypt", "demo", "2026-11-21T15:30:00+00:00")
    store.save_triage(db, "dcweekly.org", "compared", 25, [
        {"points": 15, "why": "Name: made-up outlet name (dc + weekly)"},
        {"points": 10, "why": "Registered 2 days before its first certificate"}],
        {**shared, "ips": ["203.0.113.14"], "registered": "2026-11-19", "title": f"DC Weekly {NOTE}", "final_url": "https://dcweekly.org/"})
    for i in range(30):
        dom = f"news-site-{i}.com"
        store.add_candidate(db, {"registrable": dom, "domain": dom, "score": 18,
                                 "evidence": _ev("zeit.de", "Die Zeit", "name plus extra words", 18)},
                            "Sectigo", "demo", f"2026-11-{10 + i % 15:02d}T00:00:00+00:00")
        store.save_triage(db, dom, "compared", 18, [{"points": 18, "why": "Name: name plus extra words (zeit.de)"}],
                          {"ips": [f"198.51.100.{i}"], "asn": f"AS{65000 + i} OTHER", "ns": [f"ns.host{i}.example"],
                           "registrar": f"Registrar {i}", "title": f"Unrelated site {i} {NOTE}"})
    # Bluesky shares by a small coordinated network
    for n, (acct, created) in enumerate([("did:plc:demo-a", "2026-11-15T00:00:00Z"), ("did:plc:demo-b", "2026-11-16T00:00:00Z"),
                                         ("did:plc:demo-c", "2026-11-16T12:00:00Z")]):
        store.add_account(db, "bluesky", acct, f"demo-account-{n}.bsky.social", f"Demo account {n}", created, 3, 40, 12)
        for k, dom in enumerate(["spiegel.ltd", "lemonde.ltd", "bild.work"]):
            at = f"2026-11-22T10:{k * 5:02d}:{n * 9:02d}+00:00"
            store.add_post(db, "bluesky", f"at://{acct}/app.bsky.feed.post/demo{k}", acct,
                           f"https://{dom}/politik/article-{len(dom)}.html", dom,
                           f"Read what they don't want you to know {NOTE}", at, at)
    db.commit()
    campaigns.recluster(db)
    return path
