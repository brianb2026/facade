import asyncio

from aiohttp import web
from aiohttp.test_utils import TestServer

from facade import pages
from tests.socks5 import serve


def test_suspect_pages_go_through_the_socks_proxy():
    seen = []

    async def page(_):
        return web.Response(text="<html><head><title>Fake outlet</title></head><body>" + "word " * 40 + "</body></html>",
                            content_type="text/html")

    app = web.Application()
    app.router.add_get("/", page)

    async def run():
        socks, port = await serve(seen=seen)
        async with socks, TestServer(app) as site:
            url = str(site.make_url("/")).replace("127.0.0.1", "localhost")  # a name, so rdns sends it to the proxy
            async with pages.suspect_session(f"socks5://127.0.0.1:{port}") as s:
                return await pages.fetch(s, url)

    p = asyncio.run(run())
    assert p.error == "" and p.status == 200 and p.title == "Fake outlet"
    assert ("localhost", int(p.url.rsplit(":", 1)[1].strip("/"))) in seen  # the proxy, not us, looked up the name


def test_check_proxy_reports_a_proxy_that_does_not_hide_you(monkeypatch):
    """A proxy on this machine leaves with your own address: the check must say so."""
    async def trace(_):
        return web.Response(text="fl=1\nip=198.51.100.7\nts=1\n")

    app = web.Application()
    app.router.add_get("/cdn-cgi/trace", trace)

    async def run():
        socks, port = await serve()
        async with socks, TestServer(app) as site:
            monkeypatch.setattr(pages, "TRACE", str(site.make_url("/cdn-cgi/trace")))
            async with pages.suspect_session("") as plain:
                ok = await pages.check_proxy(plain, f"socks5://127.0.0.1:{port}")
                dead = await pages.check_proxy(plain, "socks5://127.0.0.1:9")
            return ok, dead

    same, dead = asyncio.run(run())
    assert not same["ok"] and "does not hide it" in same["message"]
    assert not dead["ok"] and dead["message"].startswith("The proxy did not work")
