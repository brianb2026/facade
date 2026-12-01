import asyncio

from aiohttp import web
from aiohttp.test_utils import TestServer

from facade import pages
from tests.socks5 import serve


def test_suspect_pages_go_through_the_socks_proxy(monkeypatch):
    monkeypatch.setattr(pages, "BLOCK_PRIVATE", False)  # the test site and proxy run on this machine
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
    monkeypatch.setattr(pages, "BLOCK_PRIVATE", False)  # the test site and proxy run on this machine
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


def test_suspect_fetches_refuse_private_addresses(monkeypatch):
    """A fake site controls its DNS and redirects: neither may lead FACADE into this machine or its network."""
    async def dns(session, name, rtype, retries=0):
        return {("router.example", "A"): ["192.168.1.1"], ("ok.example", "A"): ["93.184.215.14"]}.get((name, rtype), [])
    from facade import enrich
    monkeypatch.setattr(enrich, "dns", dns)

    async def refused(url):
        try:
            await pages.public_only(pages.URL(url))
        except pages.PrivateAddress:
            return True
        return False
    for url in ("http://127.0.0.1:8080/api/status", "http://[::1]/", "http://10.0.0.5/", "http://169.254.169.254/",
                "http://localhost:8080/", "http://printer.local/", "http://intranet/", "http://router.example/"):
        assert asyncio.run(refused(url)), url
    for url in ("https://ok.example/", "http://93.184.215.14/"):
        assert not asyncio.run(refused(url)), url

    async def redirect(_):  # a public page that redirects to this machine
        raise web.HTTPFound("http://127.0.0.1:8080/api/status")

    real, calls = pages.public_only, []

    async def first_free(url):  # the local test site itself is let through; everything after is checked
        calls.append(str(url))
        if len(calls) > 1:
            await real(url)
    monkeypatch.setattr(pages, "public_only", first_free)

    async def go():
        app = web.Application()
        app.router.add_get("/", redirect)
        async with TestServer(app) as site, pages.suspect_session("") as s:
            return await pages.fetch(s, str(site.make_url("/")))
    page = asyncio.run(go())
    assert "PrivateAddress" in page.error and "127.0.0.1" in page.error
