import json

import aiohttp
import asyncio

from aiohttp.test_utils import TestClient, TestServer

from cryptography.hazmat.primitives.asymmetric import ec

from facade import app as facade_app, disclose, labeler, pages, spread, store
from facade.collector import Collector

CAND = {"registrable": "lemonde.ltd", "domain": "www.lemonde.ltd", "score": 30,
        "evidence": [{"points": 30, "why": "same name on a different domain", "imitates": "Le Monde", "real": "lemonde.fr"}]}
POST = {"X-Facade": "1"}


def run(tmp_path, monkeypatch, check):
    db_path = tmp_path / "t.db"
    db = store.connect(db_path)
    store.add_candidate(db, CAND, "Test CA", "Test log", "2026-11-23T10:00:00+00:00")
    db.commit()

    async def fake_run(self, only=None):  # no network in tests
        await asyncio.sleep(3600)
    monkeypatch.setattr(Collector, "run", fake_run)
    monkeypatch.setattr(pages, "warp_running", lambda: False)  # same result whether or not WARP runs here
    monkeypatch.setattr(facade_app, "REPORTS", tmp_path / "reports")

    async def fake_contacts(session, member):
        return {"registrar": "abuse@registrar.example", "safebrowsing": "https://safebrowsing.example/"}
    monkeypatch.setattr(disclose, "contacts", fake_contacts)

    async def no_search(session, db, domain):  # Bluesky search is network
        return 0
    monkeypatch.setattr(spread, "backfill", no_search)

    async def go():
        async with TestClient(TestServer(facade_app.make_app(db_path)), headers=POST) as client:  # as the page sends
            await check(client)
    asyncio.run(go())


def test_dashboard_api(tmp_path, monkeypatch):
    async def check(c):
        r = await c.get("/")
        assert r.status == 200 and "FACADE" in await r.text()
        assert r.headers["Cache-Control"] == "no-cache"  # an updated page is never hidden behind a cached one
        [row] = await (await c.get("/api/candidates")).json()
        assert row["registrable"] == "lemonde.ltd" and row["stage"] is None

        assert (await c.post("/api/label", json={"domain": "lemonde.ltd", "verdict": "confirmed", "note": "clone"}, headers=POST)).status == 200
        assert (await (await c.get("/api/candidates")).json())[0]["verdict"] == "confirmed"
        for _ in range(50):  # confirming prepares the report and contacts in the background
            [conf] = await (await c.get("/api/confirmed")).json()
            if conf["contacts"]:
                break
            await asyncio.sleep(0.05)
        assert conf["registrable"] == "lemonde.ltd" and (conf["contacts"], conf["sent"]) == (2, 0)
        assert (tmp_path / "reports" / "lemonde.ltd" / "report.md").exists()
        assert (await c.post("/api/label", json={"domain": "lemonde.ltd", "verdict": "maybe"}, headers=POST)).status == 400
        assert (await c.post("/api/label", json={"domain": "nope.com", "verdict": "confirmed"}, headers=POST)).status == 404

        s = await (await c.post("/api/collector/start", json={}, headers=POST)).json()
        assert s["collector"]["running"]
        s = await (await c.post("/api/collector/stop", json={}, headers=POST)).json()
        await asyncio.sleep(0)
        assert not (await (await c.get("/api/status")).json())["collector"]["running"]

        [hit, miss] = await (await c.get("/api/screen", params={"names": "fox-news.top github.com"})).json()
        assert hit["score"] >= 15 and miss["score"] == 0
        bt = await (await c.get("/api/backtest")).json()
        assert bt["summary"]["watched_impersonations"] == 12
    run(tmp_path, monkeypatch, check)


def test_proxy_recheck_related_and_activity(tmp_path, monkeypatch):
    checked = []

    async def fake_check(self, registrable):
        checked.append(registrable)
    monkeypatch.setattr(facade_app.Triage, "check_now", fake_check)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)

    async def check(c):
        s = await (await c.get("/api/status")).json()
        assert s["proxy"] == {"url": "", "saved": "", "source": ""}
        assert (await c.post("/api/proxy", json={"url": "ftp://x:1"}, headers=POST)).status == 400
        s = await (await c.post("/api/proxy", json={"url": "http://me:secret@127.0.0.1:8888"}, headers=POST)).json()
        assert s["proxy"]["url"] == "http://127.0.0.1:8888" and s["proxy"]["source"] == "dashboard"  # login hidden
        assert any("proxy set to http://127.0.0.1:8888" in e["text"] for e in s["activity"])

        assert (await c.post("/api/recheck", json={"domain": "nope.com"}, headers=POST)).status == 404
        assert (await c.post("/api/recheck", json={"domain": "lemonde.ltd"}, headers=POST)).status == 200
        await asyncio.sleep(0.01)
        assert checked == ["lemonde.ltd"]
        assert await (await c.get("/api/related", params={"domain": "lemonde.ltd"})).json() == []
    run(tmp_path, monkeypatch, check)


def test_proxy_order(monkeypatch):
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(pages, "warp_running", lambda: False)
    assert pages.pick_proxy("") == ("", "")
    monkeypatch.setattr(pages, "warp_running", lambda: True)
    assert pages.pick_proxy("") == ("socks5://127.0.0.1:40000", "Cloudflare WARP, found automatically")
    monkeypatch.setenv("HTTPS_PROXY", "http://env:3128")
    assert pages.pick_proxy("") == ("http://env:3128", "HTTPS_PROXY")
    assert pages.pick_proxy("socks5://mine:1080") == ("socks5://mine:1080", "dashboard")


def test_triage_stops_when_queue_is_done(tmp_path, monkeypatch):
    db = store.connect(tmp_path / "t.db")
    store.add_candidate(db, CAND, "CA", "log", "2026-11-23T10:00:00+00:00")
    store.add_candidate(db, {**CAND, "registrable": "broken.top", "domain": "broken.top"}, "CA", "log", "2026-11-23T10:00:00+00:00")
    seen = []

    async def fake_one(self, session, suspect, cand):
        seen.append(cand["registrable"])
        if cand["registrable"] == "broken.top":
            raise RuntimeError("boom")  # stays untriaged: must not make triage loop forever
        store.save_triage(self.db, cand["registrable"], "compared", 30, [], {})
    monkeypatch.setattr(facade_app.Triage, "one", fake_one)
    monkeypatch.setattr(pages, "warp_running", lambda: False)
    t = facade_app.Triage(db)
    asyncio.run(asyncio.wait_for(t.run(), 5))
    assert sorted(seen) == ["broken.top", "lemonde.ltd"] and t.state.startswith("finished")


def test_related_and_waiting_for_proxy_retry(tmp_path):
    db = store.connect(tmp_path / "t.db")
    for name in ("a.top", "b.top", "c.top"):
        store.add_candidate(db, {**CAND, "registrable": name, "domain": name}, "CA", "log", "2026-11-23T10:00:00+00:00")
    store.save_triage(db, "a.top", "waiting-for-proxy", 30, [], {"ips": ["203.0.113.5"], "ns": ["ns1.x"]})
    store.save_triage(db, "b.top", "compared", 30, [], {"ips": ["203.0.113.5", "203.0.113.6"], "ns": ["ns9.y"]})
    store.save_triage(db, "c.top", "compared", 30, [], {"ips": ["198.51.100.1"], "ns": ["ns1.x"]})
    assert sorted((r["registrable"], r["via"]) for r in store.related(db, "a.top")) == [
        ("b.top", "same address 203.0.113.5"), ("c.top", "same name servers")]
    # waiting-for-proxy is retried at once when pages can be fetched, not after 6 hours
    assert store.pending(db, 10, fetching=False) == []
    assert [r["registrable"] for r in store.pending(db, 10, fetching=True)] == ["a.top"]


def test_dashboard_refuses_cross_site_and_other_hosts(tmp_path, monkeypatch):
    async def check(c):
        no_header = {"X-Facade": ""}  # what another website's page can send
        assert (await c.post("/api/collector/start", json={}, headers=no_header)).status == 403
        assert (await c.get("/api/disclosure?target=lemonde.ltd", headers=no_header)).status == 403  # GETs too
        assert (await c.get("/api/backtest", headers=no_header)).status == 403
        assert (await c.get("/", headers=no_header)).status == 200  # the page itself loads
        assert (await c.get("/api/screenshot?domain=lemonde.ltd", headers=no_header)).status == 404  # <img> allowed
        assert (await c.get("/api/status", headers={"Host": "evil.example"})).status == 403  # DNS rebinding
        assert not (await (await c.get("/api/status")).json())["collector"]["running"]
    run(tmp_path, monkeypatch, check)


def test_bluesky_control_and_spread_endpoints(tmp_path, monkeypatch):
    async def fake_bsky(self):  # no network in tests
        await asyncio.sleep(3600)
    monkeypatch.setattr(facade_app.spread.Bluesky, "run", fake_bsky)

    async def check(c):
        s = await (await c.post("/api/bluesky/start", json={}, headers=POST)).json()
        assert s["bluesky"]["running"]
        await c.post("/api/bluesky/stop", json={}, headers=POST)
        assert await (await c.get("/api/shares")).json() == []
        r = await (await c.get("/api/spread", params={"domain": "lemonde.ltd"})).json()
        assert r["posts"] == [] and r["networks"] == []
        assert (await c.get("/api/spread")).status == 404
    run(tmp_path, monkeypatch, check)


def test_server_starts_in_a_thread_on_a_free_port(tmp_path):
    import urllib.request
    url, loop, runner = facade_app.start_in_thread(tmp_path / "t.db")
    try:
        assert url.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(url, timeout=5) as r:
            assert b"FACADE" in r.read()
        status = urllib.request.Request(url + "api/status", headers=POST)
        with urllib.request.urlopen(status, timeout=5) as r:  # touches the database from the server thread
            assert json.loads(r.read())["collector"]["running"] is False
    finally:
        asyncio.run_coroutine_threadsafe(runner.cleanup(), loop).result(timeout=10)


def test_run_switch_starts_triage_by_itself_and_new_endpoints(tmp_path, monkeypatch):
    from facade import spread, telegram
    from facade.triage import Triage
    started = []

    async def idle(self, *a, **k):
        await asyncio.sleep(3600)

    async def fake_triage(self, *a, **k):
        started.append("triage")
    monkeypatch.setattr(spread.Bluesky, "run", idle)
    monkeypatch.setattr(telegram.Telegram, "run", idle)
    monkeypatch.setattr(Triage, "run", fake_triage)
    monkeypatch.setattr(facade_app, "AUTO_EVERY", 0.05)

    async def check(c):
        s = await (await c.post("/api/all/start", headers=POST)).json()
        assert s["running_all"] and s["collector"]["running"] and s["telegram"]["running"]
        await asyncio.sleep(0.3)
        assert started == ["triage"]            # the untriaged candidate started triage without a click
        s = await (await c.post("/api/all/stop", headers=POST)).json()
        assert not s["running_all"] and not s["collector"]["running"]
        r = await (await c.post("/api/telegram/channels", json={"channels": "@one_chan t.me/two_chan !!"}, headers=POST)).json()
        assert r["channels"] == ["one_chan", "two_chan"]
        assert (await (await c.get("/api/summary")).json())["candidates"] >= 0
        assert await (await c.get("/api/review")).json() == []      # untriaged: nothing to review yet
        assert (await c.post("/api/seeds", json={"text": "nothing here"}, headers=POST)).status == 400
        assert (await c.post("/api/evidence/wayback", json={"domain": "unknown.example"}, headers=POST)).status == 404
        assert (await c.get("/api/screenshot?domain=../etc/passwd")).status == 404
    run(tmp_path, monkeypatch, check)


def test_dashboard_serves_the_labeler_once_set_up(tmp_path, monkeypatch):
    import socket
    with socket.socket() as sock:  # a free port, so a real labeler on 8090 doesn't matter
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    monkeypatch.setattr(facade_app, "LABELER_PORT", port)
    did = "did:plc:abcdefghijklmnopqrstuvwx"
    monkeypatch.setattr(labeler, "KEYCHAIN", False)  # a key file in tmp_path, not your Keychain
    labeler.save_key(did, labeler.key_path(tmp_path / "t.db"), ec.generate_private_key(ec.SECP256K1()))
    store.set_setting(store.connect(tmp_path / "t.db"), "labeler_did", did)

    async def check(c):
        lab = (await (await c.get("/api/status")).json())["labeler"]
        assert (lab["did"], lab["serving"], lab["labeled"], lab["error"]) == (did, True, 0, None)
        async with aiohttp.ClientSession() as s, s.get(f"http://127.0.0.1:{port}/") as r:
            assert did in await r.text()  # the public side answers on its own port
    run(tmp_path, monkeypatch, check)


def test_send_all_endpoints(tmp_path, monkeypatch):
    async def check(c):
        assert (await (await c.get("/api/status")).json())["mail"] == {"from": "", "name": "", "ready": False}
        box = await (await c.get("/api/mail/outbox")).json()
        assert box["account"]["ready"] is False and box["items"] == []
        r = await c.post("/api/mail/send", json={"items": [{"domain": "lemonde.ltd", "target": "registrar"}]})
        assert r.status == 409 and "mail setup" in await r.text()  # nothing goes out before setup
        r = await c.post("/api/mail/send", json={"items": []}, headers={"X-Facade": ""})
        assert r.status == 403  # and never from another website
        [d] = await (await c.get("/api/disclosure?target=lemonde.ltd")).json()
        assert all(m.endswith("Regards,\n[your name]") for m in d["messages"].values())  # no name yet
        store.set_setting(store.connect(tmp_path / "t.db"), "mail_name", "Darwin")
        [d] = await (await c.get("/api/disclosure?target=lemonde.ltd")).json()
        assert d["messages"] and all(m.endswith("Regards,\nDarwin") for m in d["messages"].values())
    run(tmp_path, monkeypatch, check)


def test_open_folder_exports_first_and_says_where(tmp_path, monkeypatch):
    import subprocess
    opened = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kw: opened.append(args) or subprocess.CompletedProcess(args, 0, "", ""))

    async def check(c):
        r = await c.post("/api/report/open", json={"target": "lemonde.ltd"})  # never exported: it exports, then opens
        out = await r.json()
        assert r.status == 200 and out["folder"].endswith("reports/lemonde.ltd")
        assert opened == [["open", out["folder"]]] and (tmp_path / "reports" / "lemonde.ltd" / "report.md").exists()
        for bad in ("nope.example", "../..", ""):
            assert (await c.post("/api/report/open", json={"target": bad})).status == 404
        assert len(opened) == 1
    run(tmp_path, monkeypatch, check)
