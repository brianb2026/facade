import asyncio

from facade import backtest, seeds, store
from facade.names import Screen


class FakeTriage:
    def __init__(self):
        self.checked = []

    async def check_now(self, domain):
        self.checked.append(domain)

    @staticmethod
    def session():
        import aiohttp
        return aiohttp.ClientSession()


def test_seeds_pivot_through_certificates_and_urlscan(tmp_path, monkeypatch):
    db = store.connect(tmp_path / "t.db")
    monkeypatch.setattr(backtest, "crtsh_certs", lambda d: [{"id": 7, "names": [d, "www." + d, "sister-site.top", "*.spiegel.de"]}]
                        if d == "rrn.media" else [])
    queries = []

    async def fake_urlscan(session, q):
        queries.append(q)
        return [{"apexDomain": "found-by-ip.top", "ip": "198.51.100.9", "asn": "AS64500"}] if q.startswith(("ip:", "page.domain:")) else []
    monkeypatch.setattr(seeds, "urlscan", fake_urlscan)
    monkeypatch.setattr(seeds.asyncio, "sleep", lambda s: asyncio.sleep(0))
    t = FakeTriage()
    out = asyncio.run(seeds.run(db, Screen(), t, "hxxps://rrn[.]media/news and spiegel[.]ltd", "test report"))
    assert out["seeds"] == ["rrn.media", "spiegel.ltd"]
    assert set(out["found"]) == {"sister-site.top", "found-by-ip.top"}         # spiegel.de is the outlet's own: never added
    assert 'ip:"198.51.100.9"' in queries and t.checked[:2] == ["rrn.media", "spiegel.ltd"]
    [seed] = store.candidates(db, registrable="spiegel.ltd")
    assert seed["evidence"][0]["real"] == "spiegel.de" and seed["evidence"][0]["why"].startswith("listed in test report")
    [found] = store.candidates(db, registrable="sister-site.top")
    assert found["evidence"][0]["kind"] == "pivot" and "same certificate (crt.sh 7)" in found["evidence"][0]["why"]
    assert asyncio.run(seeds.run(db, Screen(), t, "rrn.media", "again", go_further=False))["known"] == ["rrn.media"]


def test_a_search_matching_many_sites_adds_none():
    assert seeds._apexes([{"apexDomain": f"site{i}.com"} for i in range(seeds.SHARED + 1)]) == []
    assert seeds._apexes([{"domain": "www.a.com"}, {"apexDomain": "b.org"}]) == ["a.com", "b.org"]
