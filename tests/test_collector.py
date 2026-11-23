import asyncio
import base64
import datetime as dt
import json

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from facade import activity, ct, store
from facade.collector import Collector

TS = 1_780_000_000_000  # ms


def cert(*names: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
         .sign(key, hashes.SHA256()))
    return c.public_bytes(Encoding.DER)


def vec(b: bytes, n: int) -> bytes:
    return len(b).to_bytes(n, "big") + b


def timestamped(der: bytes, precert: bool) -> bytes:
    body = (b"\0" * 32 + vec(b"tbs", 3)) if precert else vec(der, 3)
    return TS.to_bytes(8, "big") + (1 if precert else 0).to_bytes(2, "big") + body + vec(b"", 2)


def tile_leaf(der: bytes, precert: bool = False) -> bytes:
    return timestamped(der, precert) + (vec(der, 3) if precert else b"") + vec(b"\0" * 32, 2)


def rfc6962_item(der: bytes, precert: bool = False) -> dict:
    leaf = b"\0\0" + timestamped(der, precert)
    extra = vec(der, 3) + vec(b"", 3) if precert else vec(b"", 3)
    return {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": base64.b64encode(extra).decode()}


def test_window_grows_while_behind_and_halves_on_429(tmp_path):
    leaf = tile_leaf(cert("example.org"))
    full, refused = leaf * 256, []
    size = 256 * 40 + 10

    async def checkpoint(_):
        return web.Response(text=f"example.org/log\n{size}\nAAAA\n\n")

    async def tile(req):
        path = req.match_info["path"]
        if path == "030" and not refused:  # one tile is refused once
            refused.append(path)
            return web.Response(status=429, headers={"Retry-After": "0"})
        return web.Response(body=leaf * 10 if path.endswith(".p/10") else full)

    app = web.Application()
    app.router.add_get("/log/checkpoint", checkpoint)
    app.router.add_get("/log/tile/data/{path:.+}", tile)

    async def run():
        async with TestServer(app) as server, aiohttp.ClientSession() as session:
            db = store.connect(tmp_path / "t.db")
            col = Collector(db, workers=0)
            lg = ct.Log("Busy", str(server.make_url("/log/")), True)
            store.set_position(db, lg.url, 0)
            windows, saw_429 = [], False
            for _ in range(50):
                try:
                    if not await col.step(session, lg):
                        break
                except aiohttp.ClientResponseError as e:
                    saw_429 = e.status == 429
                    windows.append(("429", col.logs[lg.url]["window"]))
                    continue
                windows.append(col.logs[lg.url]["window"])
            return store.get_position(db, lg.url), windows, saw_429, col.stats["entries"]

    pos, windows, saw_429, entries = asyncio.run(run())
    assert pos == size and entries == size  # every entry read exactly once, nothing skipped after the refusal
    assert saw_429 and windows[:4] == [2, 3, 4, 5]
    i = next(i for i, w in enumerate(windows) if isinstance(w, tuple))
    assert windows[i][1] == windows[i - 1] // 2  # halved on the 429


def test_tile_path():
    assert ct.tile_path(5) == "tile/data/005"
    assert ct.tile_path(1000) == "tile/data/x001/000"
    assert ct.tile_path(1234067, 12) == "tile/data/x001/x234/067.p/12"


def test_parse_tile_and_rfc6962():
    a, b = cert("fox-news.top", "www.fox-news.top"), cert("example.org")
    entries = ct.parse_tile(tile_leaf(a) + tile_leaf(b, precert=True) + tile_leaf(b"not a cert"))
    assert [e.names if e else None for e in entries] == [["fox-news.top", "www.fox-news.top"], ["example.org"], None]
    assert entries[0].issuer == "Test CA"
    assert entries[0].timestamp == dt.datetime.fromtimestamp(TS / 1000, dt.timezone.utc)
    assert ct.parse_rfc6962(rfc6962_item(b, precert=True)).names == ["example.org"]
    assert ct.parse_rfc6962(rfc6962_item(a)).names == ["fox-news.top", "www.fox-news.top"]


def test_current_logs_picks_shards_by_date():
    lst = {"operators": [{"logs": [
        {"description": "Old", "url": "https://a/", "state": {"usable": {}},
         "temporal_interval": {"start_inclusive": "2025-01-01T00:00:00Z", "end_exclusive": "2026-01-01T00:00:00Z"}},
        {"description": "Now", "url": "https://b", "state": {"usable": {}},
         "temporal_interval": {"start_inclusive": "2026-07-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}},
        {"description": "Retired", "url": "https://c/", "state": {"retired": {}}},
    ], "tiled_logs": [
        {"description": "Tiled", "monitoring_url": "https://d/x/", "state": {"qualified": {}},
         "temporal_interval": {"start_inclusive": "2027-01-01T00:00:00Z", "end_exclusive": "2027-07-01T00:00:00Z"}},
    ]}]}
    logs = ct.current_logs(lst, now=dt.datetime(2026, 11, 23, tzinfo=dt.timezone.utc))
    assert [(lg.name, lg.url, lg.tiled) for lg in logs] == [("Now", "https://b/", False), ("Tiled", "https://d/x/", True)]


def test_collector_reads_both_kinds_of_log(tmp_path):
    tile = tile_leaf(cert("www.fox-news.top")) + tile_leaf(cert("github.com")) + tile_leaf(cert("washingtonpost.pm"), True)
    items = [rfc6962_item(cert("lemonde.ltd")), rfc6962_item(cert("example.com"))]

    async def get_entries(req):
        start, end = int(req.query["start"]), int(req.query["end"])
        return web.json_response({"entries": items[start:min(end + 1, start + 1)]})  # serve one at a time, like a capped log

    def serve(make):
        async def handler(_):
            return make()
        return handler

    app = web.Application()
    app.router.add_get("/tiled/checkpoint", serve(lambda: web.Response(text="example.org/log\n3\nAAAA\n\n— sig\n")))
    app.router.add_get("/tiled/tile/data/000.p/3", serve(lambda: web.Response(body=tile)))
    app.router.add_get("/classic/ct/v1/get-sth", serve(lambda: web.json_response({"tree_size": 2})))
    app.router.add_get("/classic/ct/v1/get-entries", get_entries)

    async def run():
        async with TestServer(app) as server, aiohttp.ClientSession() as session:
            db = store.connect(tmp_path / "t.db")
            col = Collector(db)
            for lg in (ct.Log("Tiled", str(server.make_url("/tiled/")), True),
                       ct.Log("Classic", str(server.make_url("/classic/")), False)):
                assert await col.step(session, lg) is False     # first run starts at the head
                store.set_position(db, lg.url, 0)               # rewind to read the fake entries
                while await col.step(session, lg):
                    pass
                assert store.get_position(db, lg.url) == (3 if lg.tiled else 2)
            return db, col

    db, col = asyncio.run(run())
    found = {c["registrable"]: c for c in store.candidates(db)}
    assert set(found) == {"fox-news.top", "washingtonpost.pm", "lemonde.ltd"}
    assert found["fox-news.top"]["name"] == "www.fox-news.top"
    assert found["washingtonpost.pm"]["log"] == "Tiled" and found["lemonde.ltd"]["issuer"] == "Test CA"
    assert col.stats["entries"] == 5
    hits = [e["text"] for e in activity.recent() if e["kind"] == "hit"]
    assert any(t.startswith("www.fox-news.top looks like foxnews.com") for t in hits)
    assert sorted((v["name"], v["read"], v["next"], v["size"]) for v in col.logs.values()) == [
        ("Classic", 2, 2, 2), ("Tiled", 3, 3, 3)]
    json.dumps(store.candidates(db))  # rows are plain JSON for the CLI and, later, the app
