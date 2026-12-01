"""SQLite working state: candidates found by the screen, and how far each CT log has been read."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS candidates (
    registrable TEXT PRIMARY KEY,
    name        TEXT NOT NULL,     -- first full name seen, e.g. www.fox-news.top
    score       INTEGER NOT NULL,
    evidence    TEXT NOT NULL,     -- JSON list from Screen.check
    issuer      TEXT,
    log         TEXT,
    first_seen  TEXT NOT NULL,     -- CT timestamp of the first certificate seen, UTC ISO
    last_seen   TEXT NOT NULL,
    certs       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS candidates_by_time ON candidates(first_seen);
CREATE TABLE IF NOT EXISTS positions (log TEXT PRIMARY KEY, next_index INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS triage (
    registrable TEXT PRIMARY KEY,
    stage       TEXT NOT NULL,     -- no-dns, owned, established, unrelated, waiting-for-proxy, fetch-failed, parked, compared, analyst
    total       INTEGER NOT NULL,
    evidence    TEXT NOT NULL,     -- JSON list of {points, why}
    details     TEXT NOT NULL,     -- JSON: addresses, name servers, network, registration, page
    checked     TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS verdicts (
    registrable TEXT PRIMARY KEY,
    verdict     TEXT NOT NULL CHECK (verdict IN ('new', 'investigating', 'confirmed', 'false-positive')),
    note        TEXT NOT NULL DEFAULT '',
    at          TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaigns (id TEXT PRIMARY KEY, created TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active');
CREATE TABLE IF NOT EXISTS campaign_members (registrable TEXT PRIMARY KEY, campaign TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaign_events (at TEXT NOT NULL, campaign TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS posts (
    post_id    TEXT PRIMARY KEY,   -- at://did/app.bsky.feed.post/rkey
    platform   TEXT NOT NULL,
    account    TEXT NOT NULL,      -- Bluesky DID
    url        TEXT NOT NULL,      -- the link, after expanding shorteners
    registrable TEXT NOT NULL,
    text       TEXT NOT NULL,
    created_at TEXT NOT NULL,      -- what the post says
    seen_at    TEXT NOT NULL       -- when it reached the public feed
);
CREATE INDEX IF NOT EXISTS posts_by_domain ON posts(registrable, seen_at);
CREATE TABLE IF NOT EXISTS accounts (
    account TEXT PRIMARY KEY, platform TEXT NOT NULL, handle TEXT NOT NULL, display_name TEXT NOT NULL,
    created_at TEXT, followers INTEGER, follows INTEGER, posts INTEGER, fetched_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS reports (target TEXT PRIMARY KEY, markdown TEXT NOT NULL,
                                    updated TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS disclosures (
    registrable TEXT NOT NULL, target TEXT NOT NULL,   -- registrar, host, outlet, safebrowsing
    contact TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'prepared', sent_at TEXT,
    PRIMARY KEY (registrable, target)
);
CREATE TABLE IF NOT EXISTS takedowns (
    registrable TEXT PRIMARY KEY, checked_at TEXT NOT NULL, up INTEGER NOT NULL, down_at TEXT, reason TEXT
);
CREATE TABLE IF NOT EXISTS evidence (        -- preserved evidence: a Wayback Machine copy, a screenshot file
    registrable TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (registrable, kind, value)
);
CREATE TABLE IF NOT EXISTS campaign_edges (a TEXT NOT NULL, b TEXT NOT NULL, weight REAL NOT NULL,
                                           shared TEXT NOT NULL, PRIMARY KEY (a, b));
CREATE TABLE IF NOT EXISTS labels (          -- signed Bluesky labels, in the order the labeler published them
    seq INTEGER PRIMARY KEY AUTOINCREMENT, src TEXT NOT NULL, uri TEXT NOT NULL, val TEXT NOT NULL,
    neg INTEGER NOT NULL DEFAULT 0, cts TEXT NOT NULL, sig BLOB NOT NULL
);
"""
RETRY = ("no-dns", "waiting-for-proxy", "fetch-failed")  # stages worth checking again later
RETRY_AFTER = "-6 hours"


def connect(path: Path | str) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")  # the app can read while the collector writes
    db.executescript(SCHEMA)
    return db


def get_position(db: sqlite3.Connection, log: str) -> int | None:
    row = db.execute("SELECT next_index FROM positions WHERE log = ?", (log,)).fetchone()
    return row[0] if row else None


def set_position(db: sqlite3.Connection, log: str, index: int) -> None:
    db.execute("INSERT INTO positions VALUES (?, ?) ON CONFLICT(log) DO UPDATE SET next_index = excluded.next_index",
               (log, index))


def get_setting(db: sqlite3.Connection, key: str, default: str = "") -> str:
    row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_setting(db: sqlite3.Connection, key: str, value: str) -> None:
    db.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
    db.commit()


def add_candidate(db: sqlite3.Connection, hit: dict, issuer: str, log: str, seen: str) -> bool:
    """Stores or updates a candidate; True when the domain is new."""
    return db.execute("""
        INSERT INTO candidates (registrable, name, score, evidence, issuer, log, first_seen, last_seen)
        VALUES (:registrable, :domain, :score, :evidence, :issuer, :log, :seen, :seen)
        ON CONFLICT(registrable) DO UPDATE SET
            last_seen = max(last_seen, excluded.last_seen),
            first_seen = min(first_seen, excluded.first_seen),
            certs = certs + 1,
            name = CASE WHEN excluded.score > score THEN excluded.name ELSE name END,
            evidence = CASE WHEN excluded.score > score THEN excluded.evidence ELSE evidence END,
            score = max(score, excluded.score)
        RETURNING certs
    """, {**hit, "evidence": json.dumps(hit["evidence"], ensure_ascii=False), "issuer": issuer, "log": log,
          "seen": seen}).fetchone()[0] == 1


def candidates(db: sqlite3.Connection, min_score: int = 0, limit: int = 50, stage: str | None = None,
               registrable: str | None = None) -> list[dict]:
    """Candidates newest first, with their triage result and verdict when they have one.
    min_score applies to the triage total once there is one, else to the name score."""
    rows = db.execute("""
        SELECT c.*, t.stage, t.total, t.evidence AS triage_evidence, t.details, t.checked, v.verdict, v.note,
               m.campaign
        FROM candidates c LEFT JOIN triage t USING (registrable) LEFT JOIN verdicts v USING (registrable)
             LEFT JOIN campaign_members m USING (registrable)
        WHERE coalesce(t.total, c.score) >= ? AND (? IS NULL OR t.stage = ?) AND (? IS NULL OR c.registrable = ?)
        ORDER BY c.first_seen DESC LIMIT ?""", (min_score, stage, stage, registrable, registrable, limit))
    out = []
    for r in rows:
        row = {**dict(r), "evidence": json.loads(r["evidence"])}
        for k in ("triage_evidence", "details"):
            row[k] = json.loads(row[k]) if row[k] else None
        out.append(row)
    return out


REVIEW_SKIP = ("owned", "established", "unrelated", "parked", "no-dns", "waiting-for-proxy", "fetch-failed")


def review(db: sqlite3.Connection, limit: int = 100) -> list[dict]:
    """The "needs your eyes" queue: candidates worth a person's look that nobody has decided on yet."""
    sizes = dict(db.execute("SELECT campaign, count(*) FROM campaign_members GROUP BY campaign"))
    out = []
    for r in candidates(db, limit=1_000_000):
        if r["verdict"] in ("confirmed", "false-positive") or not r["stage"] or r["stage"] in REVIEW_SKIP:
            continue
        kind, d = r["evidence"][0].get("kind"), r["details"] or {}
        new = any("Registered" in e["why"] and "days before" in e["why"] for e in r["triage_evidence"] or [])
        reason = ("reached the analyst stage" if r["stage"] == "analyst"
                  else f"in campaign {r['campaign']} with {sizes[r['campaign']]} domains" if sizes.get(r["campaign"], 0) >= 3
                  else "a made-up outlet name on a newly registered domain" if kind == "invented" and new
                  else "from a seed or pivot, and its page loads" if kind in ("seed", "pivot")
                  else "newly registered and scores 40 or more" if new and r["total"] >= 40 and d.get("title") is not None
                  else "")
        if reason:
            out.append({**r, "review_reason": reason})
    return sorted(out, key=lambda r: -r["total"])[:limit]


def confirmed(db: sqlite3.Connection) -> list[dict]:
    """Every domain you confirmed, newest first, with how far its reporting has got."""
    at = dict(db.execute("SELECT registrable, at FROM verdicts WHERE verdict = 'confirmed'"))
    sent = {r[0]: (r[1], r[2]) for r in db.execute(
        "SELECT registrable, count(*), sum(status = 'sent') FROM disclosures GROUP BY registrable")}
    down = dict(db.execute("SELECT registrable, down_at FROM takedowns WHERE up = 0"))
    posts = dict(db.execute("SELECT registrable, count(*) FROM posts WHERE platform = 'bluesky' GROUP BY 1"))
    labeled = dict(db.execute("SELECT p.registrable, count(*) FROM posts p JOIN labels l ON l.uri = p.post_id WHERE l.neg = 0 "
                              "AND l.seq IN (SELECT max(seq) FROM labels GROUP BY src, uri, val) GROUP BY 1"))
    rows = [{**r, "confirmed_at": at[d], "contacts": sent.get(d, (0, 0))[0], "sent": sent.get(d, (0, 0))[1],
             "down_at": down.get(d), "posts": posts.get(d, 0), "labeled": labeled.get(d, 0)}
            for d in at for r in candidates(db, registrable=d, limit=1)]
    return sorted(rows, key=lambda r: r["confirmed_at"], reverse=True)


def summary(db: sqlite3.Connection, hours: int = 24) -> dict:
    """What happened in the last day, for the Live tab."""
    since = f"-{hours} hours"
    one = lambda q: db.execute(q, (since,)).fetchone()[0]  # noqa: E731
    return {
        "hours": hours,
        "candidates": one("SELECT count(*) FROM candidates WHERE first_seen >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)"),
        "triaged": one("SELECT count(*) FROM triage WHERE checked >= datetime('now', ?)"),
        "analyst": one("SELECT count(*) FROM triage WHERE stage = 'analyst' AND checked >= datetime('now', ?)"),
        "campaigns": one("SELECT count(*) FROM campaigns WHERE created >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)"),
        "shares": one("SELECT count(*) FROM posts WHERE seen_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)"),
        "takedowns": one("SELECT count(*) FROM takedowns WHERE down_at >= datetime('now', ?)"),
        "to_review": len(review(db)),
    }


def pending(db: sqlite3.Connection, limit: int, fetching: bool = False) -> list[dict]:
    """Candidates never triaged (highest name score first), then ones in a retry stage checked over 6 hours ago.
    Once pages can be fetched, everything waiting for a proxy is due at once."""
    rows = db.execute(f"""
        SELECT c.* FROM candidates c LEFT JOIN triage t USING (registrable)
        WHERE t.registrable IS NULL
           OR (t.stage = 'waiting-for-proxy' AND ?)
           OR (t.stage IN ({",".join("?" * len(RETRY))}) AND t.checked < datetime('now', ?))
        ORDER BY t.registrable IS NOT NULL, c.score DESC, c.first_seen LIMIT ?""", (fetching, *RETRY, RETRY_AFTER, limit))
    return [{**dict(r), "evidence": json.loads(r["evidence"])} for r in rows]


def related(db: sqlite3.Connection, registrable: str, limit: int = 30) -> list[dict]:
    """Other candidates on the same address or the same set of name servers."""
    rows = db.execute("""
        SELECT t2.registrable, 'same address ' || a.value AS via
        FROM triage t1, json_each(t1.details, '$.ips') a, triage t2, json_each(t2.details, '$.ips') b
        WHERE t1.registrable = :r AND t2.registrable != :r AND a.value = b.value
        UNION
        SELECT t2.registrable, 'same name servers' FROM triage t1, triage t2
        WHERE t1.registrable = :r AND t2.registrable != :r AND json_array_length(t1.details, '$.ns') > 0
          AND json_extract(t1.details, '$.ns') = json_extract(t2.details, '$.ns')
        LIMIT :n""", {"r": registrable, "n": limit})
    return [dict(r) for r in rows]


def save_triage(db, registrable: str, stage: str, total: int, evidence: list, details: dict) -> None:
    db.execute("""INSERT INTO triage (registrable, stage, total, evidence, details) VALUES (?, ?, ?, ?, ?)
                  ON CONFLICT(registrable) DO UPDATE SET stage = excluded.stage, total = excluded.total,
                  evidence = excluded.evidence, details = excluded.details, checked = datetime('now')""",
               (registrable, stage, total, json.dumps(evidence, ensure_ascii=False), json.dumps(details, ensure_ascii=False)))


def set_verdict(db, registrable: str, verdict: str, note: str = "") -> bool:
    if not db.execute("SELECT 1 FROM candidates WHERE registrable = ?", (registrable,)).fetchone():
        return False
    db.execute("""INSERT INTO verdicts (registrable, verdict, note) VALUES (?, ?, ?)
                  ON CONFLICT(registrable) DO UPDATE SET verdict = excluded.verdict, note = excluded.note,
                  at = datetime('now')""", (registrable, verdict, note))
    db.commit()
    return True


def precision(db) -> dict:
    """Stage counts, and among analyst-queue candidates you labeled: how many were real impersonations."""
    stages = dict(db.execute("SELECT coalesce(t.stage, 'untriaged'), count(*) FROM candidates c "
                             "LEFT JOIN triage t USING (registrable) GROUP BY 1").fetchall())
    labeled = dict(db.execute("SELECT v.verdict, count(*) FROM triage t JOIN verdicts v USING (registrable) "
                              "WHERE t.stage = 'analyst' AND v.verdict IN ('confirmed', 'false-positive') "
                              "GROUP BY 1").fetchall())
    yes, no = labeled.get("confirmed", 0), labeled.get("false-positive", 0)
    return {"stages": stages, "confirmed": yes, "false_positive": no,
            "precision": yes / (yes + no) if yes + no else None}


def add_evidence(db, registrable: str, kind: str, value: str) -> None:
    db.execute("INSERT OR REPLACE INTO evidence (registrable, kind, value) VALUES (?, ?, ?)", (registrable, kind, value))
    db.commit()


def evidence_for(db, registrable: str) -> list[dict]:
    return [dict(r) for r in db.execute("SELECT kind, value, at FROM evidence WHERE registrable = ? ORDER BY at DESC",
                                        (registrable,))]


def add_post(db, platform, post_id, account, url, registrable, text, created_at, seen_at) -> bool:
    """Stores a public post that links to a candidate; True when it is new."""
    cur = db.execute("INSERT OR IGNORE INTO posts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (post_id, platform, account, url, registrable, text, created_at, seen_at))
    db.commit()
    return cur.rowcount == 1


def account_handle(db, account: str) -> str | None:
    row = db.execute("SELECT handle FROM accounts WHERE account = ?", (account,)).fetchone()
    return row[0] if row else None


def add_account(db, platform, account, handle, display_name, created_at, followers, follows, posts) -> None:
    db.execute("INSERT OR REPLACE INTO accounts (account, platform, handle, display_name, created_at, followers, follows, posts) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (account, platform, handle, display_name, created_at, followers, follows, posts))


def posts_for(db, domains: list[str], limit: int = 5000) -> list[dict]:
    marks = ",".join("?" * len(domains))
    rows = db.execute(f"SELECT p.*, a.handle FROM posts p LEFT JOIN accounts a USING (account) "
                      f"WHERE p.registrable IN ({marks}) ORDER BY p.seen_at LIMIT ?", (*domains, limit))
    return [dict(r) for r in rows]


def accounts_for(db, ids) -> dict[str, dict]:
    ids = list(ids)
    if not ids:
        return {}
    rows = db.execute(f"SELECT * FROM accounts WHERE account IN ({','.join('?' * len(ids))})", ids)
    return {r["account"]: dict(r) for r in rows}


def share_counts(db) -> list[dict]:
    """Domains with posts: how many posts and accounts, newest first."""
    rows = db.execute("""SELECT p.registrable, count(*) AS posts, count(DISTINCT p.account) AS accounts,
                                min(p.seen_at) AS first, max(p.seen_at) AS last, m.campaign
                         FROM posts p LEFT JOIN campaign_members m USING (registrable)
                         GROUP BY p.registrable ORDER BY last DESC""")
    return [dict(r) for r in rows]
