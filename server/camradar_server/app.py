"""camradar cloud server: stores agent scan results, serves the dashboard,
queues block/unblock commands for agents.

Environment:
  CAMRADAR_ADMIN_TOKEN   required; the dashboard password
  DATABASE_URL           optional Postgres URL (e.g. Neon); used instead of SQLite
  CAMRADAR_DB            SQLite path (default camradar.db)
  CAMRADAR_ALERT_WEBHOOK optional URL; receives a POST when a new camera appears
                         (body has both "text" and "content", so Slack- and
                         Discord-style webhooks both work)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.request
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .db import Database

log = logging.getLogger("camradar.server")
STATIC = Path(__file__).parent / "static"


# ---------------------------------------------------------------- models

class Device(BaseModel):
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    score: int = 0
    level: str | None = None
    reasons: list[str] = Field(default_factory=list)
    open_ports: list[int] = Field(default_factory=list)
    model: str | None = None
    firmware: str | None = None
    device_type: str | None = None
    channels: int | None = None
    analog_inputs: int | None = None
    ip_capacity: int | None = None
    role: str | None = None


class Summary(BaseModel):
    devices_found: int
    suspected_cameras: int
    high: int = 0
    medium: int = 0
    low: int = 0
    recorders: int = 0
    recorder_channels: int = 0


class ScanReport(BaseModel):
    subnet: str | None = None
    summary: Summary
    devices: list[Device]


class NewAgent(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class CommandResult(BaseModel):
    ok: bool
    message: str = ""


class Label(BaseModel):
    label: str = Field(max_length=64)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    return authorization[7:]


# ---------------------------------------------------------------- app factory

def create_app(db_path: str | None = None, admin_token: str | None = None,
               alert_webhook: str | None = None) -> FastAPI:
    admin_token = admin_token or os.environ.get("CAMRADAR_ADMIN_TOKEN")
    if not admin_token:
        raise RuntimeError("set CAMRADAR_ADMIN_TOKEN")
    alert_webhook = alert_webhook if alert_webhook is not None else os.environ.get("CAMRADAR_ALERT_WEBHOOK")
    db = Database(db_path or os.environ.get("DATABASE_URL")
                  or os.environ.get("CAMRADAR_DB", "camradar.db"))

    # Agents check in every ~20 s. Keep what those check-ins need in memory so
    # they don't touch the database: a serverless Postgres (Neon free plan) can
    # then suspend between scans and stay within its free compute hours.
    agent_cache: dict[str, dict] = {}   # token hash -> agent row
    last_seen: dict[int, float] = {}    # agent id -> time of last check-in
    has_pending: set[int] = {r["agent_id"] for r in db.query(
        "SELECT DISTINCT agent_id FROM commands WHERE status = 'pending'")}
    app = FastAPI(title="camradar")
    app.state.db = db

    # Slow down password guessing: 10 wrong admin tokens per IP per 10 minutes.
    failures: dict[str, list[float]] = {}

    def require_admin(request: Request, authorization: str | None = Header(None)) -> None:
        ip = request.client.host if request.client else "?"
        now = time.time()
        recent = [t for t in failures.get(ip, []) if now - t < 600]
        if len(recent) >= 10:
            raise HTTPException(429, "too many failed sign-ins; try again in 10 minutes")
        if not hmac.compare_digest(_bearer(authorization).encode(), admin_token.encode()):
            failures[ip] = recent + [now]
            raise HTTPException(401, "bad admin token")
        failures.pop(ip, None)

    def require_agent(authorization: str | None = Header(None)):
        h = _hash(_bearer(authorization))
        row = agent_cache.get(h)
        if row is None:
            found = db.one("SELECT id, name FROM agents WHERE token_hash = ?", (h,))
            if not found:
                raise HTTPException(401, "unknown agent token")
            row = agent_cache[h] = dict(found)
        last_seen[row["id"]] = time.time()
        return row

    def send_alert(agent_name: str, cams: list[Device]) -> None:
        if not alert_webhook or not cams:
            return
        lines = [f"camradar [{agent_name}]: {len(cams)} new camera(s) detected"]
        lines += [f"- {c.ip} {c.mac or ''} {c.vendor or 'unknown vendor'} ({c.level}, score {c.score})"
                  for c in cams]
        body = json.dumps({"text": "\n".join(lines), "content": "\n".join(lines)}).encode()
        try:
            urllib.request.urlopen(urllib.request.Request(
                alert_webhook, data=body, headers={"Content-Type": "application/json",
                                                   "User-Agent": "camradar-server"}), timeout=10)
        except OSError as e:
            log.warning("alert webhook failed: %s", e)

    # ------------------------------------------------------------ dashboard

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    # ------------------------------------------------------------ admin API

    @app.post("/api/agents", dependencies=[Depends(require_admin)])
    def create_agent(body: NewAgent):
        token = secrets.token_urlsafe(32)
        agent_id = db.execute("INSERT INTO agents (name, token_hash, created_at) VALUES (?, ?, ?)",
                              (body.name, _hash(token), time.time()))
        return {"id": agent_id, "name": body.name, "token": token,
                "note": "save this token now; it is not shown again"}

    @app.delete("/api/agents/{agent_id}", dependencies=[Depends(require_admin)])
    def delete_agent(agent_id: int):
        for h, a in list(agent_cache.items()):
            if a["id"] == agent_id:
                del agent_cache[h]
        last_seen.pop(agent_id, None)
        has_pending.discard(agent_id)
        for table in ("commands", "devices", "scans"):
            db.execute(f"DELETE FROM {table} WHERE agent_id = ?", (agent_id,))
        db.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
        return {"ok": True}

    @app.get("/api/overview", dependencies=[Depends(require_admin)])
    def overview():
        out = []
        for a in db.query("SELECT * FROM agents ORDER BY id"):
            scan = db.one("SELECT * FROM scans WHERE agent_id = ? ORDER BY ts DESC LIMIT 1", (a["id"],))
            devices = []
            if scan:
                for d in db.query(
                        "SELECT * FROM devices WHERE agent_id = ? AND (last_scan_id = ? OR blocked = 1) "
                        "ORDER BY score DESC, ip", (a["id"], scan["id"])):
                    dd = dict(d)
                    dd["reasons"] = json.loads(d["reasons"] or "[]")
                    dd["open_ports"] = json.loads(d["open_ports"] or "[]")
                    dd["is_new"] = d["first_seen"] >= scan["ts"] and d["level"] is not None
                    dd["online"] = d["last_scan_id"] == scan["id"]
                    devices.append(dd)
            commands = [dict(c) for c in db.query(
                "SELECT * FROM commands WHERE agent_id = ? ORDER BY id DESC LIMIT 10", (a["id"],))]
            out.append({
                "id": a["id"], "name": a["name"],
                "last_seen": max(a["last_seen"] or 0, last_seen.get(a["id"], 0)) or None,
                "latest_scan": dict(scan) if scan else None,
                "devices": devices, "commands": commands,
            })
        return out

    @app.get("/api/agents/{agent_id}/history", dependencies=[Depends(require_admin)])
    def history(agent_id: int, limit: int = 200):
        rows = db.query("SELECT ts, devices_found, suspected_cameras, high, medium, low FROM scans "
                        "WHERE agent_id = ? ORDER BY ts DESC LIMIT ?", (agent_id, limit))
        return [dict(r) for r in reversed(rows)]

    def _queue(agent_id: int, mac: str, action: str):
        if not db.one("SELECT 1 FROM agents WHERE id = ?", (agent_id,)):
            raise HTTPException(404, "no such agent")
        mac = mac.upper()
        if not db.one("SELECT 1 FROM devices WHERE agent_id = ? AND mac = ?", (agent_id, mac)):
            raise HTTPException(404, "device not seen by this agent")
        now = time.time()
        cid = db.execute("INSERT INTO commands (agent_id, action, mac, status, created_at, updated_at) "
                         "VALUES (?, ?, ?, 'pending', ?, ?)", (agent_id, action, mac, now, now))
        has_pending.add(agent_id)
        return {"command_id": cid, "status": "pending"}

    @app.post("/api/agents/{agent_id}/devices/{mac}/block", dependencies=[Depends(require_admin)])
    def block(agent_id: int, mac: str):
        return _queue(agent_id, mac, "block")

    @app.post("/api/agents/{agent_id}/devices/{mac}/unblock", dependencies=[Depends(require_admin)])
    def unblock(agent_id: int, mac: str):
        return _queue(agent_id, mac, "unblock")

    @app.put("/api/agents/{agent_id}/devices/{key}/label", dependencies=[Depends(require_admin)])
    def set_label(agent_id: int, key: str, body: Label):
        db.execute("UPDATE devices SET label = ? WHERE agent_id = ? AND key = ?",
                   (body.label or None, agent_id, key.upper() if ":" in key and not key.startswith("ip:") else key))
        return {"ok": True}

    # ------------------------------------------------------------ agent API

    @app.post("/api/agent/scans")
    def report(body: ScanReport, agent=Depends(require_agent)):
        now = time.time()
        db.execute("UPDATE agents SET last_seen = ? WHERE id = ?", (now, agent["id"]))
        s = body.summary
        scan_id = db.execute(
            "INSERT INTO scans (agent_id, ts, subnet, devices_found, suspected_cameras, high, medium, low, "
            "recorders, recorder_channels) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (agent["id"], now, body.subnet, s.devices_found, s.suspected_cameras, s.high, s.medium, s.low,
             s.recorders, s.recorder_channels))
        new_cams: list[Device] = []
        for d in body.devices:
            key = d.mac.upper() if d.mac else f"ip:{d.ip}"
            existing = db.one("SELECT level FROM devices WHERE agent_id = ? AND key = ?", (agent["id"], key))
            if existing is None:
                db.execute(
                    "INSERT INTO devices (agent_id, key, mac, ip, vendor, hostname, score, level, reasons, "
                    "open_ports, first_seen, last_seen, last_scan_id, model, firmware, device_type, channels, role, "
                    "analog_inputs, ip_capacity) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (agent["id"], key, d.mac.upper() if d.mac else None, d.ip, d.vendor, d.hostname,
                     d.score, d.level, json.dumps(d.reasons), json.dumps(d.open_ports), now, now, scan_id,
                     d.model, d.firmware, d.device_type, d.channels, d.role, d.analog_inputs, d.ip_capacity))
                if d.level:
                    new_cams.append(d)
            else:
                db.execute(
                    "UPDATE devices SET ip=?, vendor=?, hostname=?, score=?, level=?, reasons=?, open_ports=?, "
                    "last_seen=?, last_scan_id=?, model=?, firmware=?, device_type=?, channels=?, role=?, "
                    "analog_inputs=?, ip_capacity=? "
                    "WHERE agent_id=? AND key=?",
                    (d.ip, d.vendor, d.hostname, d.score, d.level, json.dumps(d.reasons),
                     json.dumps(d.open_ports), now, scan_id, d.model, d.firmware, d.device_type,
                     d.channels, d.role, d.analog_inputs, d.ip_capacity, agent["id"], key))
        send_alert(agent["name"], new_cams)
        return {"scan_id": scan_id, "new_cameras": len(new_cams)}

    @app.get("/api/agent/commands")
    def pending_commands(agent=Depends(require_agent)):
        if agent["id"] not in has_pending:
            return []
        has_pending.discard(agent["id"])
        rows = db.query("SELECT id, action, mac FROM commands WHERE agent_id = ? AND status = 'pending' "
                        "ORDER BY id", (agent["id"],))
        for r in rows:
            db.execute("UPDATE commands SET status='sent', updated_at=? WHERE id=?", (time.time(), r["id"]))
        return [dict(r) for r in rows]

    @app.post("/api/agent/commands/{cmd_id}")
    def command_result(cmd_id: int, body: CommandResult, agent=Depends(require_agent)):
        cmd = db.one("SELECT * FROM commands WHERE id = ? AND agent_id = ?", (cmd_id, agent["id"]))
        if not cmd:
            raise HTTPException(404, "no such command")
        db.execute("UPDATE commands SET status=?, message=?, updated_at=? WHERE id=?",
                   ("done" if body.ok else "failed", body.message[:500], time.time(), cmd_id))
        if body.ok:
            db.execute("UPDATE devices SET blocked = ? WHERE agent_id = ? AND mac = ?",
                       (1 if cmd["action"] == "block" else 0, agent["id"], cmd["mac"]))
        return {"ok": True}

    return app


def _app_from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO)
    return create_app()
