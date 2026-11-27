import asyncio

from aiohttp import web
from aiohttp.test_utils import TestServer

from facade import spread, store, telegram

# Trimmed from a real t.me/s/ preview page: the parts FACADE reads.
PAGE = """<div class="tgme_channel_info_header_title"><span dir="auto">Demo &amp; News</span></div>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message" data-post="demonews/41">
<div class="tgme_widget_message_text js-message_text" dir="auto">Read this: <a href="https://lemonde.ltd/a/1" target="_blank">lemonde.ltd</a><br/>
<b>Shocking</b> &#39;news&#39;</div>
<a class="tgme_widget_message_date" href="https://t.me/demonews/41"><time datetime="2026-11-25T10:00:00+00:00">10:00</time></a></div></div>
<div class="tgme_widget_message" data-post="demonews/42"><div class="tgme_widget_message_text js-message_text">no links here</div>
<a href="https://t.me/demonews/42"><time datetime="2026-11-25T10:05:00+00:00">10:05</time></a></div>"""


def test_parse_channel():
    title, posts = telegram.parse_channel(PAGE)
    assert title == "Demo & News" and [p["id"] for p in posts] == ["demonews/41", "demonews/42"]
    assert posts[0]["links"] == ["https://lemonde.ltd/a/1"] and posts[1]["links"] == []   # links to t.me itself are skipped
    assert posts[0]["text"] == "Read this: lemonde.ltd\nShocking 'news'" and posts[0]["at"] == "2026-11-25T10:00:00+00:00"


def test_channel_names_and_reading(tmp_path, monkeypatch):
    db = store.connect(tmp_path / "t.db")
    tg = telegram.Telegram(db)
    assert tg.channels() == telegram.STARTER  # watches something before you save a list
    assert tg.set_channels("@demonews, https://t.me/s/other_chan t.me/x bad!name") == ["demonews", "other_chan"]
    assert tg.wake.is_set()  # a saved list is read now
    assert tg.set_channels("") == [] and tg.channels() == []  # an emptied list stays empty

    async def go():
        app = web.Application()
        async def preview(req):
            return web.Response(text=PAGE, content_type="text/html")
        app.router.add_get("/s/{ch}", preview)
        async with TestServer(app) as srv:
            monkeypatch.setattr(telegram, "PREVIEW", str(srv.make_url("/s/")) + "{}")
            import aiohttp
            async with aiohttp.ClientSession() as s:
                await tg.read(s, "demonews", {"lemonde.ltd"})
                await tg.read(s, "demonews", {"lemonde.ltd"})   # read again: no duplicate
    asyncio.run(go())
    [post] = store.posts_for(db, ["lemonde.ltd"])
    assert post["platform"] == "telegram" and post["post_id"] == "https://t.me/demonews/41" and post["account"] == "tg:demonews"
    assert store.account_handle(db, "tg:demonews") == "demonews" and tg.stats["matches"] == 1
    assert spread.spread_report(db, ["lemonde.ltd"])["posts"][0]["handle"] == "demonews"
