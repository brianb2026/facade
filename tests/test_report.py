import json

import stix2

from facade import campaigns, exports, report, store

EV = lambda real, name: [{"points": 30, "why": "same name on a different domain", "imitates": name, "real": real, "kind": "news"}]  # noqa: E731


def make_db(tmp_path):
    db = store.connect(tmp_path / "t.db")
    for dom, real, name in [("lemonde.ltd", "lemonde.fr", "Le Monde"), ("spiegel.ltd", "spiegel.de", "Der Spiegel")]:
        store.add_candidate(db, {"registrable": dom, "domain": dom, "score": 30, "evidence": EV(real, name)},
                            "Let's Encrypt", "log", "2026-11-20T10:00:00+00:00")
        store.save_triage(db, dom, "analyst", 75, [{"points": 30, "why": "Name: same name"}, {"points": 35, "why": "copies layout"}],
                          {"ips": ["203.0.113.5", "104.16.0.1"], "asn": "AS64500 EXAMPLE", "ns": ["ns1.x.example", "ns2.x.example"],
                           "trackers": ["ym:12345678"], "icon": "ab" * 32, "registrar": "Demo", "registered": "2026-11-19",
                           "chain": [f"https://{dom}/", "https://hop-redirect.top/r", f"https://{dom}/a"]})
    for i in range(20):
        store.add_candidate(db, {"registrable": f"bg{i}.com", "domain": f"bg{i}.com", "score": 18, "evidence": EV("x.fr", "X")},
                            "CA", "log", "2026-11-01T00:00:00+00:00")
        store.save_triage(db, f"bg{i}.com", "compared", 20, [], {"ips": [f"198.51.100.{i}"]})
    store.set_verdict(db, "lemonde.ltd", "confirmed")
    db.commit()
    campaigns.recluster(db)
    return db


def test_draft_has_every_section_with_evidence_based_judgments(tmp_path):
    db = make_db(tmp_path)
    [c] = campaigns.campaign_list(db)
    md = report.load(db, c["id"])["markdown"]
    for heading in ("## Bottom line up front", "## Key judgments", "## Alternative explanations considered", "## Evidence",
                    "## Tactics", "## Indicators", "## Gaps and limitations"):
        assert heading in md
    assert "moderate confidence that these domains very likely impersonate" in md      # analyst-stage, 1 of 2 confirmed
    assert "very likely run by one operator" in md and "tracking or ad accounts" in md  # shared tracker is strong
    assert "T0098.001" in md and "T1583.001" in md and "T0149.004" in md               # redirect evidence present
    assert "T0119" not in md                                                           # no coordinated network: not listed
    assert "lemonde[.]ltd" in md and "lemonde.ltd" not in md.split("## Indicators")[1]  # indicators are defanged
    assert "104[.]16[.]0[.]1" in md                     # (shared-hosting filter keys on the recorded ASN, not this address)
    report.save(db, c["id"], md + "\nAnalyst note.")
    assert report.load(db, c["id"])["markdown"].endswith("Analyst note.") and report.load(db, c["id"])["saved"]


def test_exports_are_valid_and_land_in_the_report_folder(tmp_path):
    db = make_db(tmp_path)
    [c] = campaigns.campaign_list(db)
    g = report.gather(db, c["id"])
    bundle = exports.stix(g, "test")
    parsed = stix2.parse(json.dumps(bundle), allow_custom=False)            # the official library accepts it
    kinds = [o.type for o in parsed.objects]
    assert kinds.count("campaign") == 1 and kinds.count("indicator") >= 3 and "relationship" in kinds
    assert any(o.pattern == "[domain-name:value = 'lemonde.ltd']" for o in parsed.objects if o.type == "indicator")
    assert exports.stix(g, "test")["objects"][2]["id"] == bundle["objects"][2]["id"]  # stable IDs
    ev = exports.misp(g, "test")["Event"]
    assert {"domain", "ip-dst", "sha256", "text"} <= {a["type"] for a in ev["Attribute"]}
    assert "lemonde[.]ltd" in exports.ioc_csv(g) and "*.spiegel.ltd CNAME ." in exports.rpz(g)
    assert "lemonde.ltd" not in exports.ioc_csv(g) and "spiegel.ltd" not in exports.ioc_csv(g)  # notes too
    out = exports.export_all(db, c["id"], tmp_path / "reports")
    assert out["files"] == ["blocklist.rpz", "indicators.csv", "misp.json", "report.md", "stix.json"]
    assert (tmp_path / "reports" / c["id"] / "report.md").read_text().startswith(f"# {c['id']}")
    single = report.load(db, "spiegel.ltd")["markdown"]
    assert single.startswith("# spiegel[.]ltd: a fake copy of Der Spiegel")  # even the title is defanged
    stix2.parse(json.dumps(exports.stix(report.gather(db, "spiegel.ltd"), "one")), allow_custom=False)
