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
    stage       TEXT NOT NULL,     -- no-dns, owned, waiting-for-proxy, fetch-failed, parked, compared, analyst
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


def add_candidate(db: sqlite3.Connection, hit: dict, issuer: str, log: str, seen: str) -> None:
    db.execute("""
        INSERT INTO candidates (registrable, name, score, evidence, issuer, log, first_seen, last_seen)
        VALUES (:registrable, :domain, :score, :evidence, :issuer, :log, :seen, :seen)
        ON CONFLICT(registrable) DO UPDATE SET
            last_seen = max(last_seen, excluded.last_seen),
            first_seen = min(first_seen, excluded.first_seen),
            certs = certs + 1,
            name = CASE WHEN excluded.score > score THEN excluded.name ELSE name END,
            evidence = CASE WHEN excluded.score > score THEN excluded.evidence ELSE evidence END,
            score = max(score, excluded.score)
    """, {**hit, "evidence": json.dumps(hit["evidence"], ensure_ascii=False), "issuer": issuer, "log": log, "seen": seen})


def candidates(db: sqlite3.Connection, min_score: int = 0, limit: int = 50, stage: str | None = None) -> list[dict]:
    """Candidates newest first, with their triage result and verdict when they have one.
    min_score applies to the triage total once there is one, else to the name score."""
    rows = db.execute("""
        SELECT c.*, t.stage, t.total, t.evidence AS triage_evidence, t.details, v.verdict, v.note
        FROM candidates c LEFT JOIN triage t USING (registrable) LEFT JOIN verdicts v USING (registrable)
        WHERE coalesce(t.total, c.score) >= ? AND (? IS NULL OR t.stage = ?)
        ORDER BY c.first_seen DESC LIMIT ?""", (min_score, stage, stage, limit))
    out = []
    for r in rows:
        row = {**dict(r), "evidence": json.loads(r["evidence"])}
        for k in ("triage_evidence", "details"):
            row[k] = json.loads(row[k]) if row[k] else None
        out.append(row)
    return out


def pending(db: sqlite3.Connection, limit: int) -> list[dict]:
    """Candidates never triaged, then ones in a retry stage last checked over 6 hours ago."""
    rows = db.execute(f"""
        SELECT c.* FROM candidates c LEFT JOIN triage t USING (registrable)
        WHERE t.registrable IS NULL
           OR (t.stage IN ({",".join("?" * len(RETRY))}) AND t.checked < datetime('now', ?))
        ORDER BY t.registrable IS NOT NULL, c.first_seen LIMIT ?""", (*RETRY, RETRY_AFTER, limit))
    return [{**dict(r), "evidence": json.loads(r["evidence"])} for r in rows]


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
