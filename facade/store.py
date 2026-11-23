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
"""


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


def candidates(db: sqlite3.Connection, min_score: int = 0, limit: int = 50) -> list[dict]:
    rows = db.execute("SELECT * FROM candidates WHERE score >= ? ORDER BY first_seen DESC LIMIT ?", (min_score, limit))
    return [{**dict(r), "evidence": json.loads(r["evidence"])} for r in rows]
