import asyncio

import aiohttp

from aiohttp import web
from aiohttp.test_utils import TestServer

from facade import enrich, pages, store, triage

NAV = '<header class="lm-header lm-nav"><a class="lm-logo">Le Monde</a><ul class="lm-menu"><li>International</li>' \
      '<li>Politique</li><li>Économie</li></ul></header>'
REAL = f'<html><head><title>Le Monde.fr - Actualités</title><link rel="icon" href="/favicon.ico"></head><body>{NAV}' \
       '<main class="lm-main"><article class="lm-article"><h1 class="lm-title">Une vraie nouvelle</h1>' \
       '<p class="lm-body">' + "Le texte d'un article réel sur la politique européenne. " * 30 + '</p></article></main></body></html>'
CLONE = REAL.replace("Une vraie nouvelle", "Une fausse nouvelle").replace("réel", "inventé")
BLANK = "<html><head><title></title></head><body></body></html>"
PARKED = "<html><head><title>lemonde.ltd</title></head><body>This domain is for sale! Buy this domain today.</body></html>"


def page(html: str, url="https://x/") -> pages.Page:
    p = pages.parse(pages.Page(url, status=200, final_url=url, chain=[url]), html)
    p.icon = "abc"
    return p


def test_parse_and_similarity():
    real, clone, blank = page(REAL), page(CLONE), page(BLANK)
    assert real.title == "Le Monde.fr - Actualités" and real.icon_href == "/favicon.ico"
    assert {"lm-header", "lm-article"} <= real.classes
    sim = pages.similarity(clone, real)
    assert sim["styles"] == 1.0 and sim["layout"] == 1.0 and sim["icon"] and 0.2 < sim["text"] < 1
    assert pages.similarity(blank, real)["styles"] == 0.0
    assert page(PARKED).parked and blank.empty and not real.parked


def test_parse_rdap():
    data = {"events": [{"eventAction": "registration", "eventDate": "2024-06-01T10:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                            ["fn", {}, "text", "Example Registrar"]]]}]}
    assert enrich.parse_rdap(data) == {"registered": "2024-06-01", "registrar": "Example Registrar"}
    assert enrich.parse_rdap({}) == {"registered": None, "registrar": None}


CAND = {"registrable": "lemonde.ltd", "score": 30, "first_seen": "2024-06-03T08:00:00+00:00",
        "evidence": [{"points": 30, "why": "same name on a different domain", "imitates": "Le Monde", "real": "lemonde.fr"}]}
INFO = {"ips": ["203.0.113.5"], "ns": ["ns1.bad.example"], "registered": "2024-06-01"}


def test_score_stages():
    assert triage.score(CAND, {**INFO, "ips": []}, [], True)[0] == "no-dns"
    stage, total, _ = triage.score(CAND, {**INFO, "ns": ["ns1.lemonde.fr"]}, ["ns1.lemonde.fr"], True)
    assert (stage, total) == ("owned", 0)
    stage, total, ev = triage.score(CAND, INFO, ["ns1.lemonde.fr"], False)
    assert (stage, total) == ("waiting-for-proxy", 40) and "Registered 2 days" in ev[1]["why"]
    assert triage.score(CAND, INFO, [], True, page(PARKED), page(PARKED), page(REAL))[0] == "parked"


def test_score_clone_reaches_analyst():
    stage, total, ev = triage.score(CAND, INFO, [], True, page(BLANK), page(CLONE), page(REAL))
    whys = " | ".join(e["why"] for e in ev)
    assert stage == "analyst" and total == 30 + 10 + 35 + 8, whys
    assert "Cloaked" in whys and "style classes" in whys
    # an unrelated site on the lookalike name stays out of the analyst queue
    other = page("<html><head><title>Bakery</title></head><body class='b'>" + "fresh bread daily " * 50 + "</body></html>")
    stage, total, ev = triage.score(CAND, INFO, [], True, other, other, page(REAL))
    assert (stage, total) == ("unrelated", 10) and "Not a news" in ev[-1]["why"]


ARTICLES = "".join(f'<article><time>2026-11-2{i % 9}</time><a href="/politik/minister-lies-about-the-war-{i}.html">h</a></article>'
                   for i in range(25))
NEWS = f"<html><head><title>DC Weekly</title></head><body>{ARTICLES}" + "<p>" + "a local story about the city council " * 20 + "</p></body></html>"
MADE_UP = {"registrable": "dcweekly.org", "score": 15, "first_seen": "2024-06-03T08:00:00+00:00",
           "evidence": [{"points": 15, "why": "made-up outlet name (dc + weekly)", "imitates": "a made-up news outlet", "kind": "invented", "real": ""}]}


def test_news_sites_new_and_full_and_ai_leftovers():
    news = page(NEWS)
    assert len(news.news_markers()) == 3 and news.article_links == 25
    stage, total, ev = triage.score(MADE_UP, INFO, [], True, news, news)
    assert (stage, total) == ("compared", 15 + 10 + 10 + 10), [e["why"] for e in ev]  # name, new, news site, new and full
    leftover = page(NEWS.replace("a local story", "As an AI language model, I rewrite this article in a conservative tone. A story"))
    stage, total, ev = triage.score(MADE_UP, INFO, [], True, leftover, leftover)
    assert stage == "analyst" and total == 70 and "AI rewriting" in ev[2]["why"]


def test_brand_registrar_and_old_different_site():
    assert triage.score(CAND, {**INFO, "registrar": "CSC Corporate Domains, Inc."}, [], True)[:2] == ("owned", 0)
    old = {**INFO, "registered": "2010-01-01"}  # an old site of the same name that doesn't copy the outlet
    stage, total, ev = triage.score(CAND, old, [], True, page(NEWS), page(NEWS), page(REAL))
    assert (stage, total) == ("established", 0) and "established site" in ev[-1]["why"]
    assert triage.score(CAND, old, [], True, page(CLONE), page(CLONE), page(REAL))[0] != "established"  # an old domain turned clone


def test_triage_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(pages, "BLOCK_PRIVATE", False)  # the "suspect" sites are local test servers
    dns_answers = {("lemonde.ltd", "A"): (1, "203.0.113.5"), ("lemonde.ltd", "NS"): (2, "ns1.bad.example."),
                   ("lemonde.fr", "NS"): (2, "ns1.lemonde.fr."),
                   ("5.113.0.203.origin.asn.cymru.com", "TXT"): (16, '"64500 | 203.0.113.0/24 | ZZ | x | x"'),
                   ("AS64500.asn.cymru.com", "TXT"): (16, '"64500 | ZZ | x | x | EXAMPLE-NET - Example"')}

    async def doh(req):
        hit = dns_answers.get((req.query["name"], req.query["type"]))
        return web.json_response({"Status": 0, "Answer": [{"type": hit[0], "data": hit[1]}] if hit else []})

    rdap_calls = []

    async def bootstrap(req):  # IANA's list: .ltd is served by our fake registry
        return web.json_response({"services": [[["ltd"], [str(req.url.with_path("/registry/"))]]]})

    async def rdap(req):
        rdap_calls.append(req.path)
        if len(rdap_calls) == 1:  # the registry rate-limits the first lookup
            return web.Response(status=429, headers={"Retry-After": "0"})
        return web.json_response({"events": [{"eventAction": "registration", "eventDate": "2024-06-01T00:00:00Z"}]})

    async def site(req):
        domain = req.match_info["domain"]
        if domain == "lemonde.fr":
            return web.Response(text=REAL, content_type="text/html")
        social = "facebook" in req.headers.get("Referer", "")
        return web.Response(text=CLONE if social else BLANK, content_type="text/html")

    async def icon(req):
        return web.Response(body=b"same-icon")

    app = web.Application()
    app.router.add_get("/dns", doh)
    app.router.add_get("/rdap/{domain}", rdap)
    app.router.add_get("/registry/domain/{domain}", rdap)
    app.router.add_get("/bootstrap.json", bootstrap)
    app.router.add_get("/site/{domain}/", site)
    app.router.add_get("/favicon.ico", icon)

    db = store.connect(tmp_path / "t.db")
    store.add_candidate(db, {"registrable": "lemonde.ltd", "domain": "www.lemonde.ltd", "score": 30,
                             "evidence": CAND["evidence"]}, "Test CA", "Test log", "2024-06-03T08:00:00+00:00")

    async def run():
        async with TestServer(app) as server:
            monkeypatch.setattr(enrich, "DOH", str(server.make_url("/dns")))
            monkeypatch.setattr(enrich, "RDAP", str(server.make_url("/rdap/")))
            monkeypatch.setattr(enrich, "BOOTSTRAP", str(server.make_url("/bootstrap.json")))
            monkeypatch.setattr(pages, "warp_running", lambda: False)  # a real WARP can't reach this test server
            monkeypatch.setattr(enrich, "_bootstrap", None)
            monkeypatch.setattr(triage, "page_url", lambda d: str(server.make_url(f"/site/{d.removeprefix('www.')}/")))
            await triage.Triage(db, direct=True).run(once=True)

    asyncio.run(run())
    [row] = store.candidates(db)
    assert row["stage"] == "analyst" and row["total"] == 83, row["triage_evidence"]
    assert rdap_calls == ["/registry/domain/lemonde.ltd"] * 2  # straight to the registry, retried once after 429
    assert row["details"]["asn"] == "AS64500 EXAMPLE-NET" and row["details"]["registered"] == "2024-06-01"
    assert store.pending(db, 10) == []
    assert store.set_verdict(db, "lemonde.ltd", "confirmed")
    p = store.precision(db)
    assert p["stages"] == {"analyst": 1} and p["precision"] == 1.0


def test_fetch_survives_a_data_icon_and_records_http_errors():
    async def page(req):
        return web.Response(text='<html><head><link rel="icon" href="data:,"><title>t</title></head><body>hi</body></html>',
                            content_type="text/html")

    async def go():
        app = web.Application()
        app.router.add_get("/", page)
        async def gone(req):
            return web.Response(status=404)
        app.router.add_get("/gone", gone)
        async with TestServer(app) as srv, aiohttp.ClientSession() as s:
            ok = await pages.fetch(s, str(srv.make_url("/")))
            gone = await pages.fetch(s, str(srv.make_url("/gone")))
        return ok, gone
    ok, gone = asyncio.run(go())
    assert ok.error == "" and ok.title == "t" and ok.icon == ""
    assert gone.error == "" and gone.status == 404


def test_redirect_to_the_outlet_means_owned_but_cloaking_does_not():
    real = page(REAL, "https://www.lemonde.fr/")
    stage, total, ev = triage.score(CAND, INFO, [], True, real, real, page(REAL), home="lemonde.fr")
    assert (stage, total) == ("owned", 0) and "sent to lemonde.fr" in ev[-1]["why"]
    t = triage.Triage.__new__(triage.Triage)
    t.screen = __import__("facade.names", fromlist=["Screen"]).Screen()
    clone = page(CLONE, "https://lemonde.ltd/")
    assert t.home(CAND, real, real) == "lemonde.fr"
    assert t.home(CAND, real, clone) == ""          # social visitors see the clone: cloaking, not ownership
    assert t.home(CAND, page(REAL, "https://www.spiegel.de/"), page(REAL, "https://www.spiegel.de/")) == ""  # someone else's site


def test_made_up_outlet_registered_long_ago_is_established():
    cand = {**CAND, "registrable": "texastribune.org", "score": 15,
            "evidence": [{"points": 15, "why": "made-up outlet name (texas + tribune)", "imitates": "a made-up news outlet",
                          "kind": "invented", "real": ""}]}
    stage, total, ev = triage.score(cand, {**INFO, "registered": "2009-06-01"}, [], True)
    assert (stage, total) == ("established", 0) and ev[0]["why"] == "Name: made-up outlet name (texas + tribune)"
    assert triage.score(cand, INFO, [], False)[0] == "waiting-for-proxy"  # a new one carries on


def test_marketplace_redirect_and_for_sale_title_are_parked():
    p = page("<html><head><title>Domain Details Page</title></head><body>" + "words " * 200 + "</body></html>")
    p.chain = ["https://anews.eu/", "https://sedo.com/search/details/?domain=anews.eu"]
    assert p.parked
    assert page("<html><head><title>time.coffee - For Sale</title></head><body>x</body></html>").parked


def test_slow_pages_are_read_to_the_end():
    big = "<html><head><title>t</title></head><body>" + "<p>word</p>" * 20000 + "</body></html>"

    async def slow(req):
        resp = web.StreamResponse(headers={"Content-Type": "text/html"})
        await resp.prepare(req)
        for i in range(0, len(big), 4096):  # arrives in pieces, like a page through a proxy
            await resp.write(big[i:i + 4096].encode())
            await asyncio.sleep(0.001)
        return resp

    async def go():
        app = web.Application()
        app.router.add_get("/", slow)
        async with TestServer(app) as srv, aiohttp.ClientSession() as s:
            return await pages.fetch(s, str(srv.make_url("/")))
    assert asyncio.run(go()).words.count("word") == 20000


def test_dns_falls_back_when_the_first_resolver_is_down(monkeypatch):
    async def doh(req):
        return web.json_response({"Status": 0, "Answer": [{"type": 1, "data": "203.0.113.5"}]})
    app = web.Application()
    app.router.add_get("/resolve", doh)

    async def run():
        async with TestServer(app) as server, aiohttp.ClientSession() as session:
            monkeypatch.setattr(enrich, "DOH", "http://127.0.0.1:9/dns-query")  # nothing listens on port 9
            monkeypatch.setattr(enrich, "DOH_BACKUP", str(server.make_url("/resolve")))
            monkeypatch.setattr(enrich, "_doh_down_until", 0.0)
            assert await enrich.dns(session, "x.example", "A") == ["203.0.113.5"]
            assert enrich._doh_down_until > 0  # the next lookups skip the dead resolver
    asyncio.run(run())
