import asyncio
from pathlib import Path

import pytest

from facade import demo, evidence, store

REAL = "<html><body><nav><p>Menu menu menu menu menu menu menu menu menu menu</p></nav>" + "".join(
    f"<p>Paragraph {i} of the real article says something long enough to count as text.</p>" for i in range(5)) + "</body></html>"
FAKE = REAL.replace("Paragraph 2 of the real article says something", "Paragraph 2 of the real article says the opposite thing") \
           .replace("</body>", "<p>An added paragraph that the real outlet never published anywhere.</p></body>")


def test_article_diff_finds_rewritten_and_added_paragraphs():
    real, fake = evidence.paragraphs(REAL), evidence.paragraphs(FAKE)
    assert len(real) == 5                                   # navigation text is skipped
    d = evidence.compare(real, fake)
    assert (d["changed"], d["added"]) == (1, 1) and d["copied"] == round(5 / 6, 2)
    [changed] = [r for r in d["rows"] if r["op"] == "changed"]
    assert ["-", "something"] in changed["words"] and ["+", "the opposite thing"] in changed["words"]
    assert evidence.same_path("https://spiegel.ltd/politik/a.html?x=1", "spiegel.de") == "https://spiegel.de/politik/a.html?x=1"


def test_screenshot_needs_a_proxy_without_a_login(tmp_path):
    with pytest.raises(RuntimeError, match="proxy"):
        asyncio.run(evidence.screenshot("https://x.example/", tmp_path / "x.png", ""))
    if evidence.chrome():
        with pytest.raises(RuntimeError, match="login"):
            asyncio.run(evidence.screenshot("https://x.example/", tmp_path / "x.png", "http://u:p@127.0.0.1:1"))


def test_demo_review_and_summary(tmp_path):
    db = store.connect(demo.build(Path(tmp_path / "demo.db")))
    queue = store.review(db)
    assert [r["registrable"] for r in queue if r["review_reason"] == "reached the analyst stage"] == \
        ["bild.work", "faz.ltd", "lemonde.ltd", "spiegel.ltd"] or len(queue) == 5
    assert any(r["registrable"] == "dcweekly.org" and "campaign" in r["review_reason"] for r in queue)
    store.set_verdict(db, "spiegel.ltd", "confirmed")
    assert "spiegel.ltd" not in [r["registrable"] for r in store.review(db)]   # decided: leaves the queue
    s = store.summary(db, hours=24 * 365 * 5)
    assert s["candidates"] == 35 and s["to_review"] == 4
    store.add_evidence(db, "lemonde.ltd", "wayback", "https://web.archive.org/web/1/https://lemonde.ltd/")
    assert store.evidence_for(db, "lemonde.ltd")[0]["kind"] == "wayback"
