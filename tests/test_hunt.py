from facade import hunt, store

EV = [{"points": 30, "why": "same name on a different domain", "imitates": "Le Monde", "real": "lemonde.fr"}]


def test_parse_reads_defanged_report_text():
    text = """IOCs: hxxps://lemonde[.]ltd/article?id=1, spiegel(.)agency and 203.0.113[.]5
    Google Analytics UA-1234567-1, icon AB""" + "cd" * 31 + """ (see report.pdf, e.g. page 3)"""
    got = hunt.parse(text)
    assert ("url", "https://lemonde.ltd/article?id=1") in got
    assert ("domain", "spiegel.agency") in got and ("ip", "203.0.113.5") in got
    assert ("tracker", "UA-1234567-1") in got and ("hash", "ab" + "cd" * 31) in got
    assert not any(v in ("report.pdf", "e.g") for _, v in got)


def test_sweep_finds_candidates_infrastructure_redirects_and_posts(tmp_path):
    db = store.connect(tmp_path / "t.db")
    for dom, details in [("lemonde.ltd", {"ips": ["203.0.113.5"], "trackers": ["ga:UA-1234567-1"], "icon": "ab" * 32,
                                          "chain": ["https://lemonde.ltd/", "https://hop-redirect.top/x"]}),
                         ("other.top", {"ips": ["198.51.100.1"]})]:
        store.add_candidate(db, {"registrable": dom, "domain": "www." + dom, "score": 30, "evidence": EV}, "CA", "log", "2026-11-25T10:00:00+00:00")
        store.save_triage(db, dom, "compared", 40, [], details)
    store.add_post(db, "bluesky", "at://did:x/app.bsky.feed.post/1", "did:x", "https://lemonde.ltd/a", "lemonde.ltd", "t", "2026-11-25", "2026-11-25")
    db.commit()
    res = {r["value"]: r["matches"] for r in hunt.sweep(db, "lemonde[.]ltd 203.0.113.5 UA-1234567-1 " + "ab" * 32 + " hop-redirect.top nothing-here.top")}
    assert [m["why"] for m in res["lemonde.ltd"]] == ["is a candidate", "shared on Bluesky: 1 posts by 1 accounts"]
    assert [m["domain"] for m in res["203.0.113.5"]] == ["lemonde.ltd"]
    assert res["UA-1234567-1"][0]["why"] == "carries this tracking ID"
    assert res["ab" * 32][0]["why"] == "has this site icon"
    assert res["hop-redirect.top"][0] == {**res["hop-redirect.top"][0], "domain": "lemonde.ltd", "why": "redirects through hop-redirect.top"}
    assert res["nothing-here.top"] == []
