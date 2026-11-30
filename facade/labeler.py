"""Bluesky labeler: puts a warning on public posts that link to a site you confirmed as a fake outlet.

People who subscribe to the labeler in the Bluesky app see the warning on those posts. Only domains you confirmed
are labeled, so a person checked every one, and changing a verdict away from confirmed withdraws its labels.

- `facade labeler setup` (once): makes a signing key, declares the account as a labeler, and adds the key and this
  server's public address to the account's identity. You type the password and the emailed code yourself.
  On a Mac the key lives in your login Keychain, never in a file; `setup --new-key` replaces it.
- `facade labeler check`: each thing Bluesky needs, checked from outside the way Bluesky sees it.
- `facade labeler serve`: signs labels as matching posts arrive, and serves them where Bluesky reads them
  (com.atproto.label.queryLabels and subscribeLabels). Nothing else of FACADE is reachable through it.
"""
from __future__ import annotations

import asyncio
import base64
import getpass
import json
import logging
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from . import store

log = logging.getLogger("facade.labeler")
VAL = "fake-outlet"
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # of the secp256k1 curve
PLC = "https://plc.directory"            # where did:plc identities live
APPVIEW = "https://public.api.bsky.app"  # what the Bluesky app reads
SYNC_EVERY = 10  # seconds between looks for newly confirmed domains and new posts linking to them
MAX_STREAMS = 50  # open subscribeLabels connections; Bluesky needs one, so more is someone hammering the server
MAX_SEQ = 2**63 - 1  # SQLite's largest integer
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
KEYCHAIN = sys.platform == "darwin"  # elsewhere (a Linux server) the key is a file only you can read
KEYCHAIN_FILE = ""                   # "" is your login keychain; tests use a throwaway one
SERVICE = "facade-labeler-key"
DID = re.compile(r"did:plc:[a-z2-7]{24}")
POLICIES = {"labelValues": [VAL], "labelValueDefinitions": [{
    "identifier": VAL, "severity": "alert", "blurs": "none", "defaultSetting": "warn", "adultOnly": False,
    "locales": [{"lang": "en", "name": "Links to a fake news site",
                 "description": "This post links to a site that copies the name and look of a real news outlet or "
                                "government site. FACADE found it in public certificate logs, and a person checked "
                                "it before it was labeled. Sharing it does not mean the poster knew."}]}]}


def cbor(v) -> bytes:
    """DAG-CBOR, the encoding atproto signs: shortest lengths, map keys sorted by length, then bytes."""
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << 8 * size:
                return bytes([major << 5 | extra]) + n.to_bytes(size, "big")
        raise ValueError("number too large for CBOR")
    if v is None or isinstance(v, bool):
        return {None: b"\xf6", True: b"\xf5", False: b"\xf4"}[v]
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(map(cbor, v))
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: (len(k.encode()), k.encode()))
        return head(5, len(v)) + b"".join(cbor(k) + cbor(v[k]) for k in keys)
    raise TypeError(f"can't encode {type(v).__name__} as DAG-CBOR")


def key_path(db_path) -> Path:
    return Path(db_path).with_name("labeler-key.pem")  # off a Mac only; git ignores it


def key_home(path: Path) -> str:
    return "your macOS Keychain" if KEYCHAIN else str(path)


def _security(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["security", *args], input=stdin, capture_output=True, text=True, timeout=30)


def read_key(did: str, path: Path) -> ec.EllipticCurvePrivateKey | None:
    """The labeler's signing key for this account, or None. Whoever has it can sign labels as your labeler."""
    if not DID.fullmatch(did):
        return None
    if KEYCHAIN:
        r = _security("find-generic-password", "-s", SERVICE, "-a", did, "-w", *filter(None, [KEYCHAIN_FILE]))
        if r.returncode == 0:
            return ec.derive_private_key(int(r.stdout.strip(), 16), ec.SECP256K1())
        if not path.exists():
            return None
        key = serialization.load_pem_private_key(path.read_bytes(), None)  # from before the Keychain: move it there
        save_key(did, path, key)
        path.unlink()
        return key
    if not path.exists():
        return None
    if path.stat().st_mode & 0o077:  # copied or restored with looser permissions: only you may read it
        path.chmod(0o600)
    return serialization.load_pem_private_key(path.read_bytes(), None)


def save_key(did: str, path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    if not DID.fullmatch(did):
        raise ValueError(f"not a did:plc: {did!r}")
    if KEYCHAIN:
        secret = format(key.private_numbers().private_value, "064x")
        where = f' "{KEYCHAIN_FILE}"' if KEYCHAIN_FILE else ""
        # the secret goes in on stdin: as an argument, any program on this Mac could read it from the process list
        _security("-i", stdin=f"add-generic-password -U -s {SERVICE} -a {did} -w {secret}{where}\n")
        back = read_key(did, Path("/nonexistent"))
        if not back or back.private_numbers() != key.private_numbers():
            raise RuntimeError("couldn't save the signing key in the Keychain (is it locked?)")
        return
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:  # only you can read it
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    os.replace(tmp, path)


def did_key(key: ec.EllipticCurvePrivateKey) -> str:
    """The public key as atproto writes it: did:key, multibase base58btc, secp256k1 multicodec."""
    data = b"\xe7\x01" + key.public_key().public_bytes(serialization.Encoding.X962,
                                                       serialization.PublicFormat.CompressedPoint)
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "did:key:z" + "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def sign(key: ec.EllipticCurvePrivateKey, label: dict) -> bytes:
    """64-byte r||s over the DAG-CBOR label without its sig; atproto accepts only the low-S form."""
    r, s = decode_dss_signature(key.sign(cbor(label), ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + min(s, ORDER - s).to_bytes(32, "big")


def unsigned(row) -> dict:
    return {"ver": 1, "src": row["src"], "uri": row["uri"], "val": row["val"], "cts": row["cts"],
            **({"neg": True} if row["neg"] else {})}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def active(db, did: str) -> set[str]:
    """Post URIs whose latest label from this labeler is a warning, not a withdrawal."""
    return {r[0] for r in db.execute("SELECT uri FROM labels WHERE neg = 0 AND seq IN (SELECT max(seq) FROM labels "
                                     "WHERE src = ? AND val = ? GROUP BY uri)", (did, VAL))}


def status(db) -> dict:
    did = store.get_setting(db, "labeler_did")
    return {"did": did, "endpoint": store.get_setting(db, "labeler_endpoint"), "labeled": len(active(db, did)) if did else 0}


def sync(db, key, did: str) -> tuple[int, int]:
    """Labels every Bluesky post linking to a confirmed domain; withdraws labels whose domain is no longer confirmed.
    Returns (labeled, withdrawn)."""
    want = {r[0] for r in db.execute("SELECT p.post_id FROM posts p JOIN verdicts v USING (registrable) "
                                     "WHERE v.verdict = 'confirmed' AND p.platform = 'bluesky'")}
    on = active(db, did)
    changes = [(u, 0) for u in sorted(want - on)] + [(u, 1) for u in sorted(on - want)]
    for uri, neg in changes:
        row = {"src": did, "uri": uri, "val": VAL, "neg": neg, "cts": now()}
        db.execute("INSERT INTO labels (src, uri, val, neg, cts, sig) VALUES (:src, :uri, :val, :neg, :cts, :sig)",
                   {**row, "sig": sign(key, unsigned(row))})
    db.commit()
    return len(want - on), len(on - want)


def make_app(db_path, key_path: Path) -> web.Application:
    """The public side: read-only label endpoints, plus a loop that keeps the labels in step with your verdicts."""
    db = store.connect(db_path)
    did = store.get_setting(db, "labeler_did")
    if not did:
        raise RuntimeError("no labeler account yet: run `facade labeler setup` first")
    key = read_key(did, key_path)
    if not key:
        raise RuntimeError(f"no signing key for {did} in {key_home(key_path)}: run `facade labeler setup --new-key`")
    app = web.Application()
    streams = set()

    async def index(_):
        n = db.execute("SELECT count(*) FROM labels WHERE src = ?", (did,)).fetchone()[0]
        return web.Response(text=f"FACADE labeler {did}: {n} labels published. Labels: /xrpc/com.atproto.label.*\n")

    async def query(req):
        patterns = req.query.getall("uriPatterns", [])[:20]
        try:
            limit, after = min(max(int(req.query.get("limit", 50)), 1), 250), int(req.query.get("cursor", 0))
        except ValueError:
            raise web.HTTPBadRequest(text="limit and cursor must be numbers")
        if not 0 <= after <= MAX_SEQ:
            raise web.HTTPBadRequest(text="cursor out of range")
        if not patterns:
            raise web.HTTPBadRequest(text="give at least one uriPatterns")
        if did not in req.query.getall("sources", [did]):
            return web.json_response({"labels": []})
        match, args = [], []
        for p in patterns:  # a trailing * matches any URI starting with the rest
            if p.endswith("*"):
                match.append("uri LIKE ? ESCAPE '\\'")
                args.append(p[:-1].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
            else:
                match.append("uri = ?")
                args.append(p)
        rows = db.execute(f"SELECT * FROM labels WHERE src = ? AND seq > ? AND ({' OR '.join(match)}) "
                          "ORDER BY seq LIMIT ?", (did, after, *args, limit)).fetchall()
        out = {"labels": [{**unsigned(r), "sig": {"$bytes": base64.b64encode(r["sig"]).decode().rstrip("=")}}
                          for r in rows]}
        return web.json_response({**out, "cursor": str(rows[-1]["seq"])} if len(rows) == limit else out)

    async def subscribe(req):
        """Every label from the cursor on, then new ones as they're signed; one #labels frame per label."""
        if len(streams) >= MAX_STREAMS:
            raise web.HTTPServiceUnavailable(text="too many open label streams")
        ws = web.WebSocketResponse(heartbeat=30, max_msg_size=4096)  # clients never need to send us anything big
        await ws.prepare(req)
        top = db.execute("SELECT coalesce(max(seq), 0) FROM labels").fetchone()[0]
        cursor = req.query.get("cursor", "")
        last = int(cursor) if cursor.isascii() and cursor.isdigit() else top  # no cursor: only labels from now on
        if last > top:
            await ws.send_bytes(cbor({"op": -1}) + cbor({"error": "FutureCursor", "message": "cursor is ahead of the stream"}))
            await ws.close()
            return ws
        streams.add(ws)
        try:
            while not ws.closed:
                rows = db.execute("SELECT * FROM labels WHERE src = ? AND seq > ? ORDER BY seq LIMIT 500",
                                  (did, last)).fetchall()
                for r in rows:
                    await ws.send_bytes(cbor({"op": 1, "t": "#labels"})
                                        + cbor({"seq": r["seq"], "labels": [{**unsigned(r), "sig": r["sig"]}]}))
                    last = r["seq"]
                if not rows:
                    try:  # waiting on the socket, not sleeping, so a closed connection ends this loop
                        msg = await ws.receive(timeout=2)
                    except asyncio.TimeoutError:
                        continue
                    if msg.type in (web.WSMsgType.CLOSE, web.WSMsgType.CLOSING, web.WSMsgType.CLOSED,
                                    web.WSMsgType.ERROR):
                        break
        except ConnectionResetError:
            pass
        finally:
            streams.discard(ws)
        return ws

    async def keep_synced(_app):
        async def loop():
            while True:
                try:
                    added, withdrawn = sync(db, key, did)
                    if added or withdrawn:
                        log.info("labeled %d posts, withdrew %d labels", added, withdrawn)
                except Exception as e:  # keep serving what's signed; try again next round
                    log.error("label sync failed: %s: %s", type(e).__name__, e)
                await asyncio.sleep(SYNC_EVERY)
        task = asyncio.create_task(loop())
        yield
        task.cancel()

    app.cleanup_ctx.append(keep_synced)
    app.router.add_get("/", index)
    app.router.add_get("/xrpc/com.atproto.label.queryLabels", query)
    app.router.add_get("/xrpc/com.atproto.label.subscribeLabels", subscribe)
    return app


async def setup(db, key_path: Path, handle: str, endpoint: str, pds: str = "https://bsky.social",
                new_key: bool = False) -> str:
    """Makes the account a labeler: its declaration record, and the signing key and endpoint in its DID document."""
    u = urlsplit(endpoint)
    if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.query:
        raise ValueError("the endpoint must be a public https:// address with no path, e.g. https://labels.example.com")
    p = urlsplit(pds)
    if p.scheme != "https" and not (p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost")):
        raise ValueError("the account server must be https://: your password is sent to it")
    async with aiohttp.ClientSession() as s:
        async def xrpc(method: str, body: dict | None = None, token: str = "") -> dict:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            async with s.post(f"{pds}/xrpc/{method}", json=body, headers=headers) as r:  # json=None sends no body
                text = await r.text()
                data = json.loads(text) if text else {}
                if r.status != 200:
                    raise RuntimeError(f"{method}: {data.get('error', r.status)}: {data.get('message', '')}")
                return data

        login = {"identifier": handle, "password": getpass.getpass(
            f"Main Bluesky password for {handle} (app passwords can't change identity; not stored): ")}
        try:
            sess = await xrpc("com.atproto.server.createSession", login)
        except RuntimeError as e:
            if "AuthFactorTokenRequired" not in str(e):
                raise
            sess = await xrpc("com.atproto.server.createSession",
                              {**login, "authFactorToken": input("Code from Bluesky's sign-in email: ").strip()})
        did, token = sess["did"], sess["accessJwt"]
        if not DID.fullmatch(did):
            raise RuntimeError(f"{did}: only did:plc accounts (ordinary Bluesky accounts) can be set up here")
        key = (None if new_key else read_key(did, key_path)) or ec.generate_private_key(ec.SECP256K1())
        await xrpc("com.atproto.repo.putRecord", {"repo": did, "collection": "app.bsky.labeler.service", "rkey": "self",
                                                  "record": {"$type": "app.bsky.labeler.service",
                                                             "policies": POLICIES, "createdAt": now()}}, token)
        async with s.get(f"{PLC}/{did}/data") as r:
            r.raise_for_status()
            current = await r.json(content_type=None)
        await xrpc("com.atproto.identity.requestPlcOperationSignature", None, token)
        code = input("Bluesky emailed a code to confirm the identity change; type it here: ").strip()
        op = await xrpc("com.atproto.identity.signPlcOperation", {
            "token": code,  # rotation keys and handle are left as they are
            "verificationMethods": {**current["verificationMethods"], "atproto_label": did_key(key)},
            "services": {**current["services"], "atproto_labeler": {"type": "AtprotoLabeler",
                                                                    "endpoint": endpoint.rstrip("/")}}}, token)
        await xrpc("com.atproto.identity.submitPlcOperation", {"operation": op["operation"]}, token)
    save_key(did, key_path, key)  # only now: if any step failed, the key Bluesky knows is still the stored one
    store.set_setting(db, "labeler_did", did)
    store.set_setting(db, "labeler_endpoint", endpoint.rstrip("/"))
    return did


async def check(db, key_path: Path) -> list[tuple[bool, str]]:
    """Is the labeler live? (ok, what was checked) for each step, from outside, the way Bluesky sees it."""
    did, endpoint = store.get_setting(db, "labeler_did"), store.get_setting(db, "labeler_endpoint")
    if not did:
        return [(False, "not set up: run `facade labeler setup`")]
    key = read_key(did, key_path)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
        async def get(url: str, **kw) -> tuple[int, str]:
            try:
                async with s.get(url, **kw) as r:
                    return r.status, await r.text()
            except Exception as e:  # unreachable is an answer too
                return 0, f"{type(e).__name__}: {e}"
        code, text = await get(f"{PLC}/{did}/data")
        doc = json.loads(text) if code == 200 else {}
        served = (doc.get("services") or {}).get("atproto_labeler") or {}
        page_code, page = await get(endpoint + "/")
        code, text = await get(f"{APPVIEW}/xrpc/app.bsky.labeler.getServices", params={"dids": did})
        views = json.loads(text).get("views") if code == 200 else []
    return [
        (bool(key) and (doc.get("verificationMethods") or {}).get("atproto_label") == did_key(key),
         f"{did}'s identity has the signing key in {key_home(key_path)}"
         + ("" if key else " (no key there: run setup --new-key)")),
        (served.get("endpoint") == endpoint, f"its identity sends Bluesky to {endpoint}"
         + (f" (it says {served.get('endpoint')})" if served.get("endpoint") not in (None, endpoint) else "")),
        (page_code == 200 and did in page, f"{endpoint} reaches this labeler"
         + ("" if page_code == 200 else f" (got {page_code or page})"[:200])),
        (bool(views), "Bluesky lists the account as a labeler, so people can subscribe to it"),
    ]
