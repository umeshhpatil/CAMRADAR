"""Storage: SQLite by default, or Postgres when DATABASE_URL is set.

SQLite needs nothing extra and suits a VPS or a host with a persistent disk.
Postgres (e.g. Neon's free plan) is for hosts whose disk is wiped on restart,
such as Render's free web services.
"""

from __future__ import annotations

import sqlite3
import threading

# {pk} and {real} are filled in per database.
SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id          {pk},
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  {real} NOT NULL,
    last_seen   {real}
);
CREATE TABLE IF NOT EXISTS scans (
    id          {pk},
    agent_id    INTEGER NOT NULL REFERENCES agents(id),
    ts          {real} NOT NULL,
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
    first_seen  {real} NOT NULL,
    last_seen   {real} NOT NULL,
    last_scan_id INTEGER,
    blocked     INTEGER NOT NULL DEFAULT 0,
    label       TEXT,
    PRIMARY KEY (agent_id, key)
);
CREATE TABLE IF NOT EXISTS commands (
    id          {pk},
    agent_id    INTEGER NOT NULL REFERENCES agents(id),
    action      TEXT NOT NULL,           -- block / unblock
    mac         TEXT NOT NULL,
    status      TEXT NOT NULL,           -- pending / sent / done / failed
    message     TEXT,
    created_at  {real} NOT NULL,
    updated_at  {real} NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_agent_ts ON scans(agent_id, ts);
"""

# Columns added after the first release; added to existing databases on startup.
MIGRATIONS = {
    "scans": {"recorders": "INTEGER DEFAULT 0", "recorder_channels": "INTEGER DEFAULT 0"},
    "devices": {"model": "TEXT", "firmware": "TEXT", "device_type": "TEXT",
                "channels": "INTEGER", "role": "TEXT",
                "analog_inputs": "INTEGER", "ip_capacity": "INTEGER"},
}

# INSERTs into these tables return the new row's id.
_ID_TABLES = ("agents", "scans", "commands")


class Database:
    def __init__(self, path_or_url: str):
        self.lock = threading.Lock()
        self.url = path_or_url
        self.postgres = path_or_url.startswith(("postgres://", "postgresql://"))
        self._connect()
        pk, real = (("BIGSERIAL PRIMARY KEY", "DOUBLE PRECISION") if self.postgres
                    else ("INTEGER PRIMARY KEY", "REAL"))
        for stmt in SCHEMA.format(pk=pk, real=real).split(";"):
            if stmt.strip():
                self._run(stmt)
        for table, cols in MIGRATIONS.items():
            have = self.columns(table)
            for col, typ in cols.items():
                if col not in have:
                    self._run(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")

    # ------------------------------------------------------------ connection

    def _connect(self) -> None:
        if self.postgres:
            import psycopg
            from psycopg.rows import dict_row
            self.conn = psycopg.connect(self.url, autocommit=True, row_factory=dict_row)
        else:
            self.conn = sqlite3.connect(self.url, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON")

    def _run(self, sql: str, args: tuple = (), fetch: bool = False):
        """Run one statement. Returns rows if fetch, else the new id (if any)."""
        returning = False
        if self.postgres:
            sql = sql.replace("?", "%s")
            words = sql.split()
            if (len(words) > 2 and words[0].upper() == "INSERT"
                    and words[2].split("(")[0] in _ID_TABLES):
                sql += " RETURNING id"
                returning = True
        with self.lock:
            try:
                return self._exec(sql, args, fetch, returning)
            except Exception as e:
                # Serverless Postgres (e.g. Neon) closes idle connections when it
                # suspends; reconnect once and retry.
                if not self.postgres or not _is_connection_error(e):
                    raise
                self._connect()
                return self._exec(sql, args, fetch, returning)

    def _exec(self, sql, args, fetch, returning):
        cur = self.conn.execute(sql, args)
        if fetch:
            return cur.fetchall()
        if returning:
            return cur.fetchone()["id"]
        if not self.postgres:
            self.conn.commit()
            return cur.lastrowid
        return None

    # ------------------------------------------------------------ public API

    def query(self, sql: str, args: tuple = ()) -> list:
        return self._run(sql, args, fetch=True)

    def one(self, sql: str, args: tuple = ()):
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def execute(self, sql: str, args: tuple = ()) -> int | None:
        return self._run(sql, args)

    def columns(self, table: str) -> set[str]:
        if self.postgres:
            rows = self.query("SELECT column_name FROM information_schema.columns "
                              "WHERE table_name = ?", (table,))
            return {r["column_name"] for r in rows}
        return {r[1] for r in self.query(f"PRAGMA table_info({table})")}


def _is_connection_error(e: Exception) -> bool:
    try:
        import psycopg
    except ImportError:
        return False
    return isinstance(e, (psycopg.OperationalError, psycopg.InterfaceError))
