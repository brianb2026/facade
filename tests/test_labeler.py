import asyncio

import pytest
from aiohttp import WSMsgType
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from facade import labeler, store

DID = "did:plc:testlabeler"
POST_URI = "at://did:plc:sharer/app.bsky.feed.post/abc"


def test_dag_cbor_sorts_keys_by_length_then_bytes():
    assert labeler.cbor({"bb": [True, None], "a": 1}) == bytes.fromhex("a2616101626262" "82f5f6")
    assert labeler.cbor({"c": -1, "bb": 1, "a": b"\x01"}) == bytes.fromhex("a3" "6161" "4101" "6163" "20" "626262" "01")
    assert labeler.cbor(1000) == bytes.fromhex("1903e8") and labeler.cbor("é") == bytes.fromhex("62c3a9")


def test_signature_verifies_with_the_published_key(tmp_path):
    key = labeler.load_key(tmp_path / "k.pem")
    assert (tmp_path / "k.pem").stat().st_mode & 0o777 == 0o600
    assert labeler.did_key(key).startswith("did:key:zQ3s")  # how every secp256k1 did:key begins
    label = {"ver": 1, "src": DID, "uri": POST_URI, "val": labeler.VAL, "cts": labeler.now()}
    for _ in range(20):  # about half of raw signatures are high-S; all must come out low-S and still verify
        sig = labeler.sign(key, label)
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        assert len(sig) == 64 and s <= labeler.ORDER // 2
        key.public_key().verify(encode_dss_signature(r, s), labeler.cbor(label), ec.ECDSA(hashes.SHA256()))


def _db(tmp_path):
    db = store.connect(tmp_path / "t.db")
    store.add_candidate(db, {"registrable": "lemonde.ltd", "domain": "lemonde.ltd", "score": 30, "evidence": []},
                        "", "test", "2026-11-23T10:00:00+00:00")
    store.add_post(db, "bluesky", POST_URI, "did:plc:sharer", "https://lemonde.ltd/a", "lemonde.ltd", "look",
                   "2026-11-23T10:00:00Z", "2026-11-23T10:00:01Z")
    store.add_post(db, "telegram", "tg/1", "chan", "https://lemonde.ltd/a", "lemonde.ltd", "look",
                   "2026-11-23T10:00:00Z", "2026-11-23T10:00:01Z")
    db.commit()
    store.set_setting(db, "labeler_did", DID)
    return db


def test_only_confirmed_domains_are_labeled_and_unconfirming_withdraws(tmp_path):
    db, key = _db(tmp_path), labeler.load_key(tmp_path / "k.pem")
    assert labeler.sync(db, key, DID) == (0, 0)  # not confirmed yet: nothing labeled
    store.set_verdict(db, "lemonde.ltd", "confirmed")
    assert labeler.sync(db, key, DID) == (1, 0)  # the Bluesky post, not the Telegram one
    assert labeler.sync(db, key, DID) == (0, 0)  # already labeled
    store.set_verdict(db, "lemonde.ltd", "false-positive")
    assert labeler.sync(db, key, DID) == (0, 1)
    rows = db.execute("SELECT uri, neg FROM labels ORDER BY seq").fetchall()
    assert [tuple(r) for r in rows] == [(POST_URI, 0), (POST_URI, 1)]


def test_query_and_subscribe(tmp_path):
    db, key_path = _db(tmp_path), tmp_path / "k.pem"
    store.set_verdict(db, "lemonde.ltd", "confirmed")
    labeler.sync(db, labeler.load_key(key_path), DID)
    row = db.execute("SELECT * FROM labels").fetchone()

    async def go():
        async with TestClient(TestServer(labeler.make_app(tmp_path / "t.db", key_path))) as c:
            body = await (await c.get("/xrpc/com.atproto.label.queryLabels",
                                      params={"uriPatterns": "at://did:plc:sharer/*"})).json()
            [lab] = body["labels"]
            assert (lab["uri"], lab["val"], lab["src"], lab["ver"]) == (POST_URI, "fake-outlet", DID, 1)
            assert "neg" not in lab and len(lab["sig"]["$bytes"]) == 86  # 64 bytes, base64 without padding
            miss = await c.get("/xrpc/com.atproto.label.queryLabels", params={"uriPatterns": "at://did:plc:other_*"})
            assert (await miss.json())["labels"] == []  # _ is literal, not a wildcard
            assert (await c.get("/xrpc/com.atproto.label.queryLabels")).status == 400

            ws = await c.ws_connect("/xrpc/com.atproto.label.subscribeLabels?cursor=0")
            msg = await ws.receive(timeout=5)
            assert msg.type == WSMsgType.BINARY
            assert msg.data == labeler.cbor({"op": 1, "t": "#labels"}) + labeler.cbor(
                {"seq": row["seq"], "labels": [{**labeler.unsigned(row), "sig": row["sig"]}]})
            await ws.close()

            ws = await c.ws_connect("/xrpc/com.atproto.label.subscribeLabels?cursor=99")
            msg = await ws.receive(timeout=5)
            assert msg.data.startswith(labeler.cbor({"op": -1})) and b"FutureCursor" in msg.data
            await ws.close()
    asyncio.run(go())


def test_serve_needs_setup_and_setup_needs_a_public_https_endpoint(tmp_path):
    store.connect(tmp_path / "t.db")
    with pytest.raises(RuntimeError, match="setup"):
        labeler.make_app(tmp_path / "t.db", tmp_path / "k.pem")
    for bad in ("http://labels.example.com", "https://labels.example.com/xrpc", "labels.example.com"):
        with pytest.raises(ValueError):
            asyncio.run(labeler.setup(None, tmp_path / "k.pem", "x.bsky.social", bad))


def test_check_reports_each_step_from_outside(tmp_path, monkeypatch):
    from aiohttp import web
    db, key_path = _db(tmp_path), tmp_path / "k.pem"
    good_key = labeler.did_key(labeler.load_key(key_path))
    async def plc(_):
        return web.json_response({"verificationMethods": {"atproto_label": good_key},
                                  "services": {"atproto_labeler": {"endpoint": "https://wrong.example"}}})

    async def page(_):
        return web.Response(text=f"FACADE labeler {DID}: 1 labels published.")

    async def services(_):
        return web.json_response({"views": []})
    outside = web.Application()  # stands in for plc.directory, the public endpoint and Bluesky's app view
    outside.router.add_get(f"/{DID}/data", plc)
    outside.router.add_get("/", page)
    outside.router.add_get("/xrpc/app.bsky.labeler.getServices", services)

    async def go():
        async with TestServer(outside) as srv:
            base = str(srv.make_url("")).rstrip("/")
            monkeypatch.setattr(labeler, "PLC", base)
            monkeypatch.setattr(labeler, "APPVIEW", base)
            store.set_setting(db, "labeler_endpoint", base)
            return await labeler.check(db, key_path)
    oks = [ok for ok, _ in asyncio.run(go())]
    assert oks == [True, False, True, False]  # right key, wrong endpoint in the identity, reachable, not listed yet
    store.set_setting(db, "labeler_did", "")
    assert asyncio.run(labeler.check(db, key_path))[0][0] is False


def test_backfill_stores_older_posts_once(tmp_path, monkeypatch):
    import aiohttp
    from aiohttp import web
    from facade import spread
    db = _db(tmp_path)
    post = {"uri": "at://did:plc:old/app.bsky.feed.post/1", "indexedAt": "2026-11-20T10:00:00Z",
            "author": {"did": "did:plc:old", "handle": "old.bsky.social", "createdAt": "2026-11-01T00:00:00Z"},
            "record": {"text": "read this", "createdAt": "2026-11-20T09:59:00Z",
                       "embed": {"$type": "app.bsky.embed.external", "external": {"uri": "https://lemonde.ltd/x"}}}}

    async def search(req):  # Bluesky's search: one post on the bare domain, none on www.
        return web.json_response({"posts": [post] if req.query["domain"] == "lemonde.ltd" else []})
    app = web.Application()
    app.router.add_get("/", search)

    async def go():
        async with TestServer(app) as srv, aiohttp.ClientSession() as s:
            monkeypatch.setattr(spread, "SEARCH", str(srv.make_url("/")))
            return await spread.backfill(s, db, "lemonde.ltd"), await spread.backfill(s, db, "lemonde.ltd")
    assert asyncio.run(go()) == (1, 0)
    row = db.execute("SELECT url, created_at FROM posts WHERE post_id = ?", (post["uri"],)).fetchone()
    assert tuple(row) == ("https://lemonde.ltd/x", "2026-11-20T09:59:00Z")
    assert store.account_handle(db, "did:plc:old") == "old.bsky.social"
