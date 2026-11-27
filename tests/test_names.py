import pytest

from facade import backtest
from facade.names import PASS_SCORE, Screen, normalize, osa_distance


@pytest.fixture(scope="module")
def screen():
    return Screen()


def test_osa_distance():
    assert osa_distance("spiegel", "spiegel") == 0
    assert osa_distance("spiegel", "spiege1") == 1
    assert osa_distance("spiegel", "sipegel") == 1  # adjacent swap is one edit
    assert osa_distance("spiegel", "spgl") == 3      # capped at limit + 1


def test_normalize_decodes_punycode():
    fake = "spіegel.de".encode("idna").decode()  # Cyrillic "і"
    assert fake.startswith("xn--")
    assert normalize(f"*.{fake.upper()}.") == "spіegel.de"


@pytest.mark.parametrize("name, imitates, why", [
    ("washingtonpost.pm", "The Washington Post", "same name on a different domain"),
    ("fox-news.top", "Fox News", "same name with different hyphens"),
    ("tonline.shop", "t-online", "same name with different hyphens"),
    ("pravda-ua.com", "Ukrainska Pravda", "name plus extra words"),
    ("washington-post-today.com", "The Washington Post", "name plus extra words"),
    ("spіegel.ltd".encode("idna").decode(), "Der Spiegel", "same name spelled with lookalike characters"),
    ("washingtonpots.com", "The Washington Post", "one-character typo"),
    ("lemonde.fr.news-today.com", "Le Monde", "real domain used as a subdomain of an unrelated domain"),
    ("www.irs.gov.refund-check.com", "Department of the Treasury", "real domain used as a subdomain of an unrelated domain"),
    ("irs-gov.com", "Department of the Treasury", "agency name with “gov” added"),
    ("irsgov-refund.com", "Department of the Treasury", "agency name with “gov” added"),
    # common-word outlets still pass on an exact copy, the Doppelganger pattern (forward.pw, spiegel.agency)
    ("forward.pw", "The Forward", "same name on a different domain"),
    ("spiegel.agency", "Der Spiegel", "same name on a different domain"),
])
def test_flags_impersonations(screen, name, imitates, why):
    r = screen.check(name)
    assert r["score"] >= PASS_SCORE
    assert any(e["imitates"] == imitates and e["why"] == why for e in r["evidence"]), r


@pytest.mark.parametrize("name", [
    "spiegel.de", "www.spiegel.de", "abcnews.go.com", "irs.gov",  # owned by the target
    "energy-news.com", "github.com", "localhost",                  # unrelated or not a public domain
    # false alarms seen in the live stream: agency names that are plain words, outlet names inside other words,
    # chance two-letter typos, digit swaps in short names
    "example.com", "notify.sscscaffolding.com", "weather.skupien.it", "eaglepointresort.com",
    "movingforwardpropertysolutions.com", "forward.promomed.ru", "holistico.info", "marane.de", "www.le0.cc",
    # second live round: common-word outlets with extra words, two-letter names, words one letter from a name,
    # and gov-tech names that start with "gov"
    "focus-studienteilnehmer.de", "fast-forward-sales.com", "spiegel-der-gesundheit.at", "www.developpeur.fr.nf",
    "s01vl9919311.fr.net", "bonline.nl", "online.yt", "govcapital.com", "govrec.app", "gov-go.com",
    # third round: Microsoft's security proxy, and another country's site that starts like a watched one
    "nws.noaa.gov.mcas-gov.ms", "admin-mcas-df.ms", "websitebuilder.service.justice.gov.uk.example.com",
])
def test_leaves_alone(screen, name):
    assert screen.check(name)["score"] < PASS_SCORE


def test_backtest_offline(tmp_path, screen, monkeypatch):
    truth = tmp_path / "truth.csv"
    truth.write_text("domain,imitates_domain,reported,source\n"
                     "bild.work,bild.de,2024-09-04,t\n"
                     "rrn.media,,2024-09-04,t\n"
                     "rbk.media,rbc.ru,2024-09-04,t\n")
    monkeypatch.setattr(backtest, "first_seen", lambda domains, offline, reported: {"bild.work": "2024-06-06"})
    s = backtest.run(truth, offline=True, screen=screen)["summary"]
    assert (s["watched_impersonations"], s["flagged"], s["median_lead_days"]) == (1, 1, 90)
    assert s["not_watched"] == ["rbk.media"]
    assert s["original_brand_flagged"] == []


@pytest.mark.parametrize("name, made_of", [
    ("dcweekly.org", "dc + weekly"), ("thelondonchronicle.com", "london + chronicle"), ("boston-times.com", "boston + times"),
    ("chicagodailynews.com", "chicago + daily news"), ("times-of-london.net", "times + london"),
    ("news-fr.org", "news + fr"), ("hamburgzeitung.com", "hamburg + zeitung"),
])
def test_flags_made_up_outlets(screen, name, made_of):
    r = screen.check(name)
    assert r["score"] == PASS_SCORE and r["evidence"][0]["kind"] == "invented" and made_of in r["evidence"][0]["why"]


@pytest.mark.parametrize("name", ["weatherpost.com", "presspass.com", "kyivpost.com", "theatlantic.com", "newsletter.com", "post-it.com"])
def test_made_up_outlet_rule_leaves_alone(screen, name):
    assert all(e["kind"] != "invented" for e in screen.check(name)["evidence"])
