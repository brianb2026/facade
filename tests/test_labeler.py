import asyncio

import pytest
from aiohttp import WSMsgType
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from facade import labeler, store

DID = "did:plc:abcdefghijklmnopqrstuvwx"  # did:plc IDs are 24 base32 letters
POST_URI = "at://did:plc:sharer/app.bsky.feed.post/abc"


@pytest.fixture(autouse=True)
def key_in_a_file(monkeypatch):  # tests never touch your Keychain; the Keychain path has its own tests below
    monkeypatch.setattr(labeler, "KEYCHAIN", False)


def _key(tmp_path, did=DID):
    key = ec.generate_private_key(ec.SECP256K1())
    labeler.save_key(did, tmp_path / "k.pem", key)
    return key


def test_dag_cbor_sorts_keys_by_length_then_bytes():
    assert labeler.cbor({"bb": [True, None], "a": 1}) == bytes.fromhex("a2616101626262" "82f5f6")
    assert labeler.cbor({"c": -1, "bb": 1, "a": b"\x01"}) == bytes.fromhex("a3" "6161" "4101" "6163" "20" "626262" "01")
    assert labeler.cbor(1000) == bytes.fromhex("1903e8") and labeler.cbor("é") == bytes.fromhex("62c3a9")


def test_signature_verifies_with_the_published_key(tmp_path):
    key = _key(tmp_path)
    assert (tmp_path / "k.pem").stat().st_mode & 0o777 == 0o600
    (tmp_path / "k.pem").chmod(0o644)  # e.g. restored from a backup
    assert labeler.read_key(DID, tmp_path / "k.pem").private_numbers() == key.private_numbers()
    assert (tmp_path / "k.pem").stat().st_mode & 0o777 == 0o600
    assert labeler.read_key("did:plc:x; rm -rf ~", tmp_path / "k.pem") is None  # only real DIDs are looked up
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
    db, key = _db(tmp_path), _key(tmp_path)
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
    labeler.sync(db, _key(tmp_path), DID)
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
            for bad in ("-1", "9" * 30, "abc"):
                r = await c.get("/xrpc/com.atproto.label.queryLabels", params={"uriPatterns": "*", "cursor": bad})
                assert r.status == 400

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

            ws = await c.ws_connect("/xrpc/com.atproto.label.subscribeLabels?cursor=%C2%B2")  # "²" is not a cursor
            await ws.close()
            labeler.MAX_STREAMS = 1  # a second open stream is refused
            try:
                held = await c.ws_connect("/xrpc/com.atproto.label.subscribeLabels")
                r = await c.get("/xrpc/com.atproto.label.subscribeLabels", headers={
                    "Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
                assert r.status == 503
                await held.close()
            finally:
                labeler.MAX_STREAMS = 50
    asyncio.run(go())


def test_serve_needs_setup_and_setup_needs_a_public_https_endpoint(tmp_path):
    db = store.connect(tmp_path / "t.db")
    with pytest.raises(RuntimeError, match="setup"):
        labeler.make_app(tmp_path / "t.db", tmp_path / "k.pem")
    store.set_setting(db, "labeler_did", DID)  # set up, but this machine has no key for it
    with pytest.raises(RuntimeError, match="new-key"):
        labeler.make_app(tmp_path / "t.db", tmp_path / "k.pem")
    for bad in ("http://labels.example.com", "https://labels.example.com/xrpc", "labels.example.com"):
        with pytest.raises(ValueError):
            asyncio.run(labeler.setup(None, tmp_path / "k.pem", "x.bsky.social", bad))


def test_check_reports_each_step_from_outside(tmp_path, monkeypatch):
    from aiohttp import web
    db, key_path = _db(tmp_path), tmp_path / "k.pem"
    good_key = labeler.did_key(_key(tmp_path))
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


ME = "did:plc:" + "labelertest" + "a" * 13  # 24 letters
CURRENT = {"verificationMethods": {"atproto": "did:key:zExisting"},
           "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": "https://pds.example"}}}


def _setup(tmp_path, monkeypatch, db, new_key=False, fail_submit=False) -> list:
    """Runs setup against a stand-in Bluesky server and PLC directory; returns the calls it received."""
    import builtins
    import getpass
    import json as _json
    from aiohttp import web
    calls = []

    async def xrpc(req):
        method, raw = req.match_info["method"], await req.read()
        body = _json.loads(raw) if raw else None
        calls.append((method, body, req.headers.get("Authorization")))
        if method == "com.atproto.server.createSession":
            if "authFactorToken" not in body:
                return web.json_response({"error": "AuthFactorTokenRequired", "message": "check email"}, status=401)
            return web.json_response({"did": ME, "accessJwt": "jwt"})
        if method == "com.atproto.identity.signPlcOperation":
            return web.json_response({"operation": {"signed": True, **body}})
        if method == "com.atproto.identity.submitPlcOperation" and fail_submit:
            return web.json_response({"error": "InvalidRequest", "message": "rejected"}, status=400)
        return web.Response()  # requestPlcOperationSignature and submitPlcOperation answer with no body

    async def plc(_):
        return web.json_response(CURRENT)
    app = web.Application()
    app.router.add_post("/xrpc/{method}", xrpc)
    app.router.add_get(f"/{ME}/data", plc)
    answers = iter(["111111", "222222"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "hunter2")
    monkeypatch.setattr(builtins, "input", lambda prompt: next(answers))

    async def go():
        async with TestServer(app) as srv:
            base = str(srv.make_url("")).rstrip("/")
            monkeypatch.setattr(labeler, "PLC", base)
            return await labeler.setup(db, tmp_path / "k.pem", "facade@example.com", "https://labels.example.com/",
                                       base, new_key)
    assert asyncio.run(go()) == ME
    return calls


def test_setup_runs_every_step_against_stand_in_servers(tmp_path, monkeypatch):
    """The whole setup conversation: login (by email) with an emailed sign-in code, the declaration record, the
    identity change merged with what's there, the key saved, and the password never stored."""
    db = store.connect(tmp_path / "t.db")
    calls = _setup(tmp_path, monkeypatch, db)
    names = [c[0] for c in calls]
    assert names == ["com.atproto.server.createSession", "com.atproto.server.createSession", "com.atproto.repo.putRecord",
                     "com.atproto.identity.requestPlcOperationSignature", "com.atproto.identity.signPlcOperation",
                     "com.atproto.identity.submitPlcOperation"]
    assert calls[0][1]["identifier"] == "facade@example.com"
    assert calls[1][1]["authFactorToken"] == "111111" and all(c[2] == "Bearer jwt" for c in calls[2:])
    record = calls[2][1]["record"]
    assert record["$type"] == "app.bsky.labeler.service" and record["policies"]["labelValues"] == [labeler.VAL]
    assert calls[3][1] is None  # this procedure takes no body
    sign = calls[4][1]
    key = labeler.read_key(ME, tmp_path / "k.pem")
    assert sign["token"] == "222222"
    assert sign["verificationMethods"] == {"atproto": "did:key:zExisting", "atproto_label": labeler.did_key(key)}
    assert sign["services"]["atproto_pds"] == CURRENT["services"]["atproto_pds"]
    assert sign["services"]["atproto_labeler"] == {"type": "AtprotoLabeler", "endpoint": "https://labels.example.com"}
    assert calls[5][1] == {"operation": {"signed": True, **sign}}
    assert store.get_setting(db, "labeler_endpoint") == "https://labels.example.com"
    dump = "\n".join(db.iterdump())
    assert "hunter2" not in dump and "jwt" not in dump  # the password and session are never stored
    again = _setup(tmp_path, monkeypatch, db)  # running setup again keeps the same key
    assert again[4][1]["verificationMethods"]["atproto_label"] == labeler.did_key(key)
    with pytest.raises(ValueError, match="password"):
        asyncio.run(labeler.setup(db, tmp_path / "k.pem", "x", "https://labels.example.com", "http://pds.example"))


def test_new_key_replaces_the_old_one_only_once_bluesky_accepts_it(tmp_path, monkeypatch):
    db = store.connect(tmp_path / "t.db")
    old = _key(tmp_path, ME)
    with pytest.raises(RuntimeError, match="rejected"):
        _setup(tmp_path, monkeypatch, db, new_key=True, fail_submit=True)
    assert labeler.read_key(ME, tmp_path / "k.pem").private_numbers() == old.private_numbers()  # still works
    calls = _setup(tmp_path, monkeypatch, db, new_key=True)
    new = labeler.read_key(ME, tmp_path / "k.pem")
    assert new.private_numbers() != old.private_numbers()
    assert calls[4][1]["verificationMethods"]["atproto_label"] == labeler.did_key(new)


def fake_security(monkeypatch) -> tuple[dict, list]:
    """Stands in for /usr/bin/security: a dict for a vault, and every argument list it was called with."""
    import subprocess
    from facade import keychain
    vault, argvs = {}, []

    def security(*args, stdin=None):
        argvs.append(args)
        if args[0] == "-i":
            words = stdin.split()
            vault[(words[words.index("-s") + 1], words[words.index("-a") + 1])] = words[words.index("-w") + 1]
            return subprocess.CompletedProcess(args, 0, "", "")
        found = vault.get((args[args.index("-s") + 1], args[args.index("-a") + 1]))
        return subprocess.CompletedProcess(args, 0 if found else 44, (found or "") + "\n", "")
    monkeypatch.setattr(keychain, "_security", security)
    return vault, argvs


def test_keychain_keeps_the_key_out_of_files_and_process_lists(tmp_path, monkeypatch):
    """On a Mac the key goes to the Keychain through `security`, with the secret on stdin, never in arguments.
    A key file from before is moved in and deleted."""
    vault, argvs = fake_security(monkeypatch)
    path = tmp_path / "labeler-key.pem"
    old = _key(tmp_path, DID)  # a key file from before the Keychain
    (tmp_path / "k.pem").rename(path)
    monkeypatch.setattr(labeler, "KEYCHAIN", True)
    moved = labeler.read_key(DID, path)
    assert moved.private_numbers() == old.private_numbers() and not path.exists()
    assert labeler.read_key(DID, path).private_numbers() == old.private_numbers()  # now from the Keychain
    secret = format(old.private_numbers().private_value, "064x")
    assert bytes.fromhex(vault[(labeler.SERVICE, DID)]).decode() == secret
    assert not any(secret in " ".join(a) or secret.encode().hex() in " ".join(a) for a in argvs)  # never in `ps`
    assert labeler.key_home(path) == "your macOS Keychain"
