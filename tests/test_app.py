import asyncio

from aiohttp.test_utils import TestClient, TestServer

from facade import app as facade_app, store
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

    async def go():
        async with TestClient(TestServer(facade_app.make_app(db_path))) as client:
            await check(client)
    asyncio.run(go())


def test_dashboard_api(tmp_path, monkeypatch):
    async def check(c):
        r = await c.get("/")
        assert r.status == 200 and "FACADE" in await r.text()
        [row] = await (await c.get("/api/candidates")).json()
        assert row["registrable"] == "lemonde.ltd" and row["stage"] is None

        assert (await c.post("/api/label", json={"domain": "lemonde.ltd", "verdict": "confirmed", "note": "clone"}, headers=POST)).status == 200
        assert (await (await c.get("/api/candidates")).json())[0]["verdict"] == "confirmed"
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
        assert (await c.post("/api/proxy", json={"url": "socks5://x:1"}, headers=POST)).status == 400
        s = await (await c.post("/api/proxy", json={"url": "http://me:secret@127.0.0.1:8888"}, headers=POST)).json()
        assert s["proxy"]["url"] == "http://127.0.0.1:8888" and s["proxy"]["source"] == "dashboard"  # login hidden
        assert any("proxy set to http://127.0.0.1:8888" in e["text"] for e in s["activity"])

        assert (await c.post("/api/recheck", json={"domain": "nope.com"}, headers=POST)).status == 404
        assert (await c.post("/api/recheck", json={"domain": "lemonde.ltd"}, headers=POST)).status == 200
        await asyncio.sleep(0.01)
        assert checked == ["lemonde.ltd"]
        assert await (await c.get("/api/related", params={"domain": "lemonde.ltd"})).json() == []
    run(tmp_path, monkeypatch, check)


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
        assert (await c.post("/api/collector/start", json={})).status == 403             # no X-Facade header
        assert (await c.get("/api/status", headers={"Host": "evil.example"})).status == 403  # DNS rebinding
        assert not (await (await c.get("/api/status")).json())["collector"]["running"]
    run(tmp_path, monkeypatch, check)
