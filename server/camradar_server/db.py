"""SQLite storage. One file, no separate database server needed."""

from __future__ import annotations

import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  REAL NOT NULL,
    last_seen   REAL
);
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY,
    agent_id    INTEGER NOT NULL REFERENCES agents(id),
    ts          REAL NOT NULL,
    subnet      TEXT,
    devices_found     INTEGER,
    suspected_cameras INTEGER,
    high INTEGER, medium INTEGER, low INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
    agent_id    INTEGER NOT NULL REFERENCES agents(id),
    key         TEXT NOT NULL,           -- MAC, or ip:<addr> if MAC unknown
    mac         TEXT,
    ip          TEXT,
    vendor      TEXT,
    hostname    TEXT,
    score       INTEGER,
    level       TEXT,
    reasons     TEXT,                    -- JSON list
    open_ports  TEXT,                    -- JSON list
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    last_scan_id INTEGER,
    blocked     INTEGER NOT NULL DEFAULT 0,
    label       TEXT,
    PRIMARY KEY (agent_id, key)
);
CREATE TABLE IF NOT EXISTS commands (
    id          INTEGER PRIMARY KEY,
    agent_id    INTEGER NOT NULL REFERENCES agents(id),
    action      TEXT NOT NULL,           -- block / unblock
    mac         TEXT NOT NULL,
    status      TEXT NOT NULL,           -- pending / sent / done / failed
    message     TEXT,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_agent_ts ON scans(agent_id, ts);
"""


class Database:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self.lock = threading.Lock()

    def query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def execute(self, sql: str, args: tuple = ()) -> int:
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur.lastrowid
