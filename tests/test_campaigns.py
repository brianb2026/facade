from facade import campaigns, store


def row(dom, **details):
    return {"registrable": dom, "issuer": "", "first_seen": "", "details": details}


def background(n=40):
    """Unrelated candidates, so rarity weights behave as they would on real data."""
    return [row(f"bg{i}.com", ips=[f"198.51.100.{i}"], ns=[f"ns{i}.host{i}.net"]) for i in range(n)]


def test_links_need_rare_shared_infrastructure():
    rows = background() + [
        row("a.top", trackers=["ga:UA-111-1"], ips=["203.0.113.1"]),
        row("b.top", trackers=["ga:UA-111-1"], ips=["203.0.113.2"]),                   # same analytics account
        row("c.top", ips=["104.16.1.1"], asn="AS13335 CLOUDFLARENET"),
        row("d.top", ips=["104.16.1.1"], asn="AS13335 CLOUDFLARENET"),                  # same Cloudflare address
        row("e.top", ips=["203.0.113.9"], ns=["ns1.evil.example", "ns2.evil.example"]),
        row("f.top", ips=["203.0.113.9"], ns=["ns1.evil.example", "ns2.evil.example"]),  # same address and NS
        row("g.top", registrar="GoDaddy"), row("h.top", registrar="GoDaddy"),           # same registrar only
    ]
    edges, feats = campaigns.link_graph(rows)
    assert set(edges) == {("a.top", "b.top"), ("e.top", "f.top")}
    assert edges[("a.top", "b.top")]["shared"][0]["why"] == "same tracking ID ga:UA-111-1"
    groups = campaigns.components(feats, edges)
    assert sorted(sorted(g) for g in groups) == [["a.top", "b.top"], ["e.top", "f.top"]]


def test_values_on_too_many_domains_mean_nothing():
    rows = [row(f"p{i}.top", ns=["ns1.parking.example", "ns2.parking.example"]) for i in range(30)]
    assert campaigns.link_graph(rows)[0] == {}


def test_ids_stay_stable_through_growth_merge_split_and_dissolve():
    created = {}
    m1, ev1 = campaigns.assign_ids([{"a", "b"}, {"c", "d"}], {}, created, 2026)
    assert m1 == {"a": "FCD-2026-001", "b": "FCD-2026-001", "c": "FCD-2026-002", "d": "FCD-2026-002"}
    created = {"FCD-2026-001": "1", "FCD-2026-002": "2"}

    m2, ev2 = campaigns.assign_ids([{"a", "b", "e"}, {"c", "d"}], m1, created, 2026)   # grows, keeps its ID
    assert m2["e"] == "FCD-2026-001" and ("FCD-2026-001", "grew", "e") in ev2

    m3, ev3 = campaigns.assign_ids([{"a", "b", "e", "c", "d"}], m2, created, 2026)     # merge: the larger one stays
    assert set(m3.values()) == {"FCD-2026-001"} and ("FCD-2026-002", "merged into", "FCD-2026-001") in ev3

    m4, ev4 = campaigns.assign_ids([{"a", "b", "e"}, {"c", "d"}], m3, created, 2026)   # split: new ID for the part
    assert m4["a"] == "FCD-2026-001" and m4["c"] == "FCD-2026-003"
    assert ("FCD-2026-003", "created", "split from FCD-2026-001") in ev4

    m5, ev5 = campaigns.assign_ids([{"a", "b", "e"}], m4, created | {"FCD-2026-003": "3"}, 2026)
    assert ("FCD-2026-003", "dissolved", "its domains no longer share enough infrastructure") in ev5


def test_recluster_end_to_end(tmp_path):
    db = store.connect(tmp_path / "t.db")
    ev = [{"points": 30, "why": "same name on a different domain", "imitates": "Le Monde", "real": "lemonde.fr"}]
    for i, (dom, details) in enumerate([("lemonde.ltd", {"ips": ["203.0.113.5"], "trackers": ["ym:12345678"], "icon": "ab" * 32}),
                                        ("lemonde.agency", {"ips": ["203.0.113.6"], "trackers": ["ym:12345678"], "icon": "ab" * 32}),
                                        ("other.top", {"ips": ["198.51.100.1"]})] + [(f"bg{i}.com", {"ips": [f"192.0.2.{i}"]}) for i in range(20)]):
        store.add_candidate(db, {"registrable": dom, "domain": dom, "score": 30, "evidence": ev}, "CA", "log", "2026-11-24T10:00:00+00:00")
        store.save_triage(db, dom, "compared", 40, [], details)
    db.commit()
    summary = campaigns.recluster(db)
    assert summary["campaigns"] == 1 and summary["in_campaigns"] == 2
    [c] = campaigns.campaign_list(db)
    assert c["id"].startswith("FCD-") and c["size"] == 2 and c["imitates"] == ["lemonde.fr"]
    d = campaigns.campaign_detail(db, c["id"])
    assert [m["registrable"] for m in d["members"]] == ["lemonde.agency", "lemonde.ltd"]
    assert {s["kind"] for s in d["edges"][0]["shared"]} >= {"tracker", "icon"}
    assert any(q["query"] == '"12345678"' for q in d["queries"]) and any("hash:" in q["query"] for q in d["queries"])
    assert store.candidates(db, registrable="lemonde.ltd")[0]["campaign"] == c["id"]
    assert campaigns.recluster(db)["campaigns"] == 1 and campaigns.campaign_list(db)[0]["id"] == c["id"]  # stable
    store.set_verdict(db, "lemonde.agency", "false-positive")
    assert campaigns.recluster(db)["campaigns"] == 0                                       # ruled out: no campaign


def test_parking_and_shared_dns_do_not_link():
    rows = background() + [
        {**row("p1.top", ips=["3.33.130.190"], registrar="GoDaddy"), "stage": "fetch-failed"},
        {**row("p2.top", ips=["3.33.130.190"], registrar="GoDaddy"), "stage": "fetch-failed"},   # GoDaddy parking
        row("t1.top", ips=["185.53.177.31"]),  # network lookup failed: the address range still marks it
        row("t2.top", ips=["185.53.177.31"], asn="AS61969 TEAMINTERNET-AS"),                      # parking network
        row("n1.top", ns=["blue.foundationdns.com", "blue.foundationdns.net"]),
        row("n2.top", ns=["blue.foundationdns.com", "blue.foundationdns.net"]),                   # Cloudflare enterprise
        {**row("k1.top", ips=["203.0.113.40"], ns=["a.x", "b.x"]), "stage": "parked"},
        {**row("k2.top", ips=["203.0.113.40"], ns=["a.x", "b.x"]), "stage": "parked"},            # parked pages
        {**row("i1.top", icon="ab" * 32), "stage": "parked"},
        {**row("i2.top", icon="ab" * 32), "stage": "parked"},                                     # parking page's icon
        row("d1.top", ns=["ns1.dyna-ns.net", "ns2.dyna-ns.net"]),
        row("d2.top", ns=["ns1.dyna-ns.net", "ns2.dyna-ns.net"]),                                 # Dynadot default
    ]
    assert campaigns.link_graph(rows)[0] == {}


def test_certificate_batches_link_but_lone_shared_days_do_not():
    from facade import backtest

    def cert(i, day, issuer="Let's Encrypt"):
        return {"id": i, "not_before": f"{day}T10:00:00", "issuer": issuer, "names": []}
    certs = {
        # set up together: first certificate the same day, renewed together twice
        "a.ltd": [cert(1, "2023-02-27"), cert(2, "2023-05-28"), cert(3, "2023-08-26")],
        "b.ltd": [cert(4, "2023-02-27"), cert(5, "2023-05-28"), cert(6, "2023-08-26")],
        # first certificate the same day only: not enough alone
        "c.ltd": [cert(7, "2023-03-10")], "d.ltd": [cert(8, "2023-03-10")],
        # on one certificate together
        "e.ltd": [cert(9, "2023-04-01", "Sectigo")], "f.ltd": [cert(9, "2023-04-01", "Sectigo")],
        # after the seizure: ignored
        "g.ltd": [cert(10, "2025-01-01")], "h.ltd": [cert(11, "2025-01-01")],
    }
    certs |= {f"bg{i}.com": [cert(100 + i, f"2023-{1 + i % 12:02d}-{1 + i % 27:02d}", f"CA {i}")] for i in range(30)}
    rows = backtest.certificate_rows(certs, until={"g.ltd": "2024-09-04", "h.ltd": "2024-09-04"})
    edges, feats = campaigns.link_graph(rows)
    assert {("a.ltd", "b.ltd"), ("e.ltd", "f.ltd")} <= set(edges)
    assert ("c.ltd", "d.ltd") not in edges and ("g.ltd", "h.ltd") not in edges
    assert edges[("e.ltd", "f.ltd")]["shared"][0]["kind"] == "cert"


def test_busy_domains_sharing_some_renewal_days_do_not_link():
    from facade import backtest

    def cert(i, day):
        return {"id": i, "not_before": f"{day}T10:00:00", "issuer": "Let's Encrypt", "names": []}
    days = [f"2025-{m:02d}-{d:02d}" for m in range(1, 13) for d in range(1, 29)]
    busy = {"x.com": [cert(i, day) for i, day in enumerate(days[::2])],          # 168 renewal days
            "y.com": [cert(1000 + i, day) for i, day in enumerate(days[::3])]}   # 112 days, 56 shared by chance
    busy |= {f"bg{i}.com": [cert(5000 + i, f"2024-{1 + i % 12:02d}-{1 + i % 27:02d}")] for i in range(30)}
    edges, _ = campaigns.link_graph(backtest.certificate_rows(busy))
    assert ("x.com", "y.com") not in edges


def test_coincidences_alone_do_not_link_and_error_pages_say_nothing():
    rows = background() + [
        {**row("w1.top", registrar="Big Registrar"), "issuer": "ZeroSSL", "first_seen": "2026-11-24T01:00:00"},
        {**row("w2.top", registrar="Big Registrar"), "issuer": "ZeroSSL", "first_seen": "2026-11-24T09:00:00"},  # same day + registrar
        {**row("e1.top", template="cf522", icon="ef" * 32), "stage": "fetch-failed"},
        {**row("e2.top", template="cf522", icon="ef" * 32), "stage": "fetch-failed"},                         # Cloudflare's 522 page
    ]
    assert campaigns.link_graph(rows)[0] == {}
