import asyncio

from facade import disclose, enrich, store

EV = [{"points": 30, "why": "same name on a different domain", "imitates": "Department of the Treasury", "real": "irs.gov", "kind": "gov"}]
RDAP = {"status": ["client transfer prohibited"], "entities": [{"roles": ["registrar"], "entities": [
    {"roles": ["abuse"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "abuse@registrar.example"]]]}]}]}


def member():
    return {"registrable": "irs-gov.top", "name": "www.irs-gov.top", "first_seen": "2026-11-20T10:00:00+00:00", "evidence": EV,
            "triage_evidence": [{"points": 25, "why": "Name: agency name with “gov” added (irs.gov)"},
                                {"points": 10, "why": "Registered 1 days before its first certificate"}],
            "details": {"ips": ["203.0.113.9"], "registered": "2026-11-19", "registrar": "Example Registrar"}}


def test_abuse_contacts_message_and_safe_browsing(monkeypatch):
    async def fake_json(session, url):
        return RDAP if "domain" in url else {"entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@host.example"]]]}]}

    async def fake_url(session, domain):
        return f"https://rdap.example/domain/{domain}"
    monkeypatch.setattr(disclose, "_json", fake_json)
    monkeypatch.setattr(enrich, "rdap_url", fake_url)
    found = asyncio.run(disclose.contacts(None, member()))
    assert found["registrar"] == "abuse@registrar.example" and found["host"] == "abuse@host.example"
    assert "@" in found["outlet"]                                    # irs.gov's security contact from CISA's list
    assert found["safebrowsing"].endswith("https%3A%2F%2Fwww.irs-gov.top%2F")
    msg = disclose.message("registrar", member())
    assert msg.startswith("Subject: Abuse report: irs-gov[.]top impersonates Department of the Treasury")
    assert "irs-gov.top" not in msg and "203[.]0[.]113[.]9" in msg and "(irs.gov)" in msg  # real site stays readable
    assert "[your name]" in disclose.message("outlet", member())


def test_takedown_is_timed_from_the_first_report(tmp_path, monkeypatch):
    db = store.connect(tmp_path / "t.db")
    disclose.save_contacts(db, "irs-gov.top", {"registrar": "abuse@registrar.example", "host": "abuse@host.example"})
    assert disclose.due(db) == []                                    # nothing sent yet
    assert disclose.mark_sent(db, "irs-gov.top", "registrar") and not disclose.mark_sent(db, "irs-gov.top", "registrar")
    db.execute("UPDATE disclosures SET sent_at = '2026-11-25 08:00:00' WHERE target = 'registrar'")
    assert disclose.due(db) == ["irs-gov.top"]

    async def held(session, url):
        return {"status": ["client hold"]}

    async def fake_url(session, domain):
        return "https://rdap.example/x"
    monkeypatch.setattr(disclose, "_json", held)
    monkeypatch.setattr(enrich, "rdap_url", fake_url)
    up, why = asyncio.run(disclose.check(None, "irs-gov.top"))
    assert (up, why) == (False, "registry hold (client hold)")
    disclose.record_check(db, "irs-gov.top", up, why)
    db.execute("UPDATE takedowns SET down_at = '2026-11-25 14:30:00'")
    s = disclose.status(db, "irs-gov.top")
    assert s["hours_to_takedown"] == 6.5 and disclose.due(db) == []
    disclose.record_check(db, "irs-gov.top", False, why)             # still down: keeps the first down time
    assert disclose.status(db, "irs-gov.top")["takedown"]["down_at"] == "2026-11-25 14:30:00"


def test_seized_domain_counts_as_down_even_though_it_resolves(monkeypatch):
    async def no_hold(session, url):
        return {"status": ["server delete prohibited"]}

    async def fake_url(session, domain):
        return "https://rdap.example/x"

    async def fake_dns(session, name, rtype, retries=0):
        return ["ns1.fbi.seized.gov", "ns2.fbi.seized.gov"] if rtype == "NS" else ["172.67.219.213"]
    monkeypatch.setattr(disclose, "_json", no_hold)
    monkeypatch.setattr(enrich, "rdap_url", fake_url)
    monkeypatch.setattr(enrich, "dns", fake_dns)
    assert asyncio.run(disclose.check(None, "50statesoflie.media")) == (False, "seized (name servers moved to ns1.fbi.seized.gov)")


def test_blank_cisa_contact_is_skipped(monkeypatch):
    async def nothing(session, url):
        return None
    monkeypatch.setattr(disclose, "_json", nothing)
    monkeypatch.setattr(enrich, "rdap_url", nothing)
    m = {**member(), "evidence": [{**EV[0], "real": "arc.gov"}], "details": {}}
    assert "outlet" not in asyncio.run(disclose.contacts(None, m))   # arc.gov's contact is "(blank)" in CISA's list
