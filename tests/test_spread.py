import asyncio
import json

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer

from facade import spread, store

EV = [{"points": 30, "why": "same name on a different domain", "imitates": "Le Monde", "real": "lemonde.fr"}]


def test_links_from_text_cards_and_quote_posts():
    record = {
        "text": "look",
        "facets": [{"features": [{"$type": "app.bsky.richtext.facet#link", "uri": "https://lemonde.ltd/a"}]},
                   {"features": [{"$type": "app.bsky.richtext.facet#mention", "did": "did:plc:x"}]}],
        "embed": {"$type": "app.bsky.embed.recordWithMedia",
                  "media": {"$type": "app.bsky.embed.external", "external": {"uri": "https://bit.ly/abc"}}},
    }
    assert spread.links(record) == ["https://lemonde.ltd/a", "https://bit.ly/abc"]
    assert spread.links({"embed": {"$type": "app.bsky.embed.external", "external": {"uri": "https://x.top/"}}}) == ["https://x.top/"]
    assert spread.links({"text": "no links"}) == []


def test_shortener_is_followed_but_the_target_is_never_requested(monkeypatch):
    hits = []

    async def hop(req):
        hits.append(req.path)
        target = {"/s1": str(req.url.with_path("/s2")), "/s2": "https://lemonde.ltd/fake-article"}[req.path]
        return web.Response(status=301, headers={"Location": target})

    app = web.Application()
    app.router.add_route("*", "/{p}", hop)

    async def run():
        async with TestServer(app) as server, aiohttp.ClientSession() as s:
            monkeypatch.setattr(spread, "SHORTENERS", {"localhost"})
            url = str(server.make_url("/s1")).replace("127.0.0.1", "localhost")
            return await spread.expand(s, url, {})

    assert asyncio.run(run()) == "https://lemonde.ltd/fake-article"
    assert hits == ["/s1", "/s2"]  # both hops on the shortener; lemonde.ltd itself was never contacted


def post(account, seconds, url="https://lemonde.ltd/a", text="Breaking: shocking news about Europe today"):
    return {"account": account, "url": url, "seen_at": f"2026-11-24T10:{seconds // 60:02d}:{seconds % 60:02d}+00:00",
            "text": text, "registrable": "lemonde.ltd"}


def test_coordination_links_repeat_co_sharers_only():
    posts = [post("did:a", 0), post("did:b", 20), post("did:a", 300, "https://lemonde.ltd/b"),
             post("did:b", 330, "https://lemonde.ltd/b"),                       # a and b co-share twice
             post("did:c", 600, "https://lemonde.ltd/c", "my own words here"),
             post("did:d", 640, "https://lemonde.ltd/c", "something else entirely"),  # c and d only once
             post("did:e", 0, text="Breaking: shocking news about Europe today"),  # e: same link and text as a and b,
             post("did:e", 300, "https://lemonde.ltd/b", "Breaking: shocking news about Europe today"),  # twice
             # f and g: one shared article with the share button's headline text, as in real news traffic: not enough
             post("did:f", 900, "https://lemonde.ltd/h", "Mayor wins rent freeze lawsuit www.x.com/2026/..."),
             post("did:g", 904, "https://lemonde.ltd/h", "Mayor wins rent freeze lawsuit www.x.com/2026/...")]
    accounts = {"did:a": {"created_at": "2026-11-20T00:00:00Z"}, "did:b": {"created_at": "2026-11-22T00:00:00Z"},
                "did:c": {"created_at": "2019-01-01T00:00:00Z"}}
    r = spread.coordination(posts, accounts)
    pairs = {(e["a"], e["b"]): e for e in r["edges"]}
    assert set(pairs) == {("did:a", "did:b"), ("did:a", "did:e"), ("did:b", "did:e")}
    ab = pairs[("did:a", "did:b")]
    assert ab["coshares"] == 2 and "accounts created within a week of each other" in ab["why"]
    assert r["networks"] == [["did:a", "did:b", "did:e"]]
    assert r["signals"]["did:a"]["new_account"] and not r["signals"]["did:c"]["new_account"]


def test_watcher_end_to_end(tmp_path, monkeypatch):
    db = store.connect(tmp_path / "t.db")
    store.add_candidate(db, {"registrable": "lemonde.ltd", "domain": "lemonde.ltd", "score": 30, "evidence": EV},
                        "CA", "log", "2026-11-24T09:00:00+00:00")
    db.commit()

    def event(did, rkey, uri, t):
        return {"did": did, "time_us": t, "kind": "commit", "commit": {"operation": "create", "rkey": rkey, "record": {
            "text": "read this", "createdAt": "2026-11-24T10:00:00Z",
            "embed": {"$type": "app.bsky.embed.external", "external": {"uri": uri}}}}}

    events = [event("did:plc:a", "1", "https://lemonde.ltd/x", 1795600000000000),
              event("did:plc:b", "2", "https://example.org/", 1795600001000000),           # not a candidate
              {"did": "did:plc:c", "time_us": 1795600002000000, "kind": "identity"}]       # not a post

    async def jetstream(req):
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        for ev in events:
            await ws.send_str(json.dumps(ev))
        await asyncio.sleep(5)
        return ws

    async def profile(req):
        return web.json_response({"handle": "news-bot-1.bsky.social", "displayName": "News", "createdAt": "2026-11-23T00:00:00Z",
                                  "followersCount": 3, "followsCount": 500, "postsCount": 40})

    app = web.Application()
    app.router.add_get("/subscribe", jetstream)
    app.router.add_get("/profile", profile)

    async def run():
        async with TestServer(app) as server:
            monkeypatch.setattr(spread, "JETSTREAM", str(server.make_url("/subscribe")).replace("http", "ws") + "?x=1")
            monkeypatch.setattr(spread, "PROFILE", str(server.make_url("/profile")))
            bsky = spread.Bluesky(db)
            task = asyncio.create_task(bsky.run())
            for _ in range(100):
                await asyncio.sleep(0.05)
                if store.account_handle(db, "did:plc:a"):
                    break
            task.cancel()
            return bsky.stats

    stats = asyncio.run(run())
    assert stats["posts"] == 2 and stats["with_links"] == 2 and stats["matches"] == 1
    r = spread.spread_report(db, ["lemonde.ltd"])
    assert [p["url"] for p in r["posts"]] == ["https://lemonde.ltd/x"]
    assert r["accounts"]["did:plc:a"]["handle"] == "news-bot-1.bsky.social"
    assert store.share_counts(db)[0]["posts"] == 1
