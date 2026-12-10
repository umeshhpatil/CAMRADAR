import os
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

from camradar_server.app import create_app

ADMIN = {"Authorization": "Bearer admin-secret"}

SCAN = {
    "subnet": "192.168.1.0/24",
    "summary": {"devices_found": 3, "suspected_cameras": 2, "high": 1, "medium": 1, "low": 0},
    "devices": [
        {"ip": "192.168.1.42", "mac": "44:19:B6:00:00:01", "vendor": "Hikvision", "score": 100,
         "level": "HIGH", "reasons": ["camera brand"], "open_ports": [80, 554]},
        {"ip": "192.168.1.80", "mac": "00:11:22:33:44:55", "vendor": None, "score": 55,
         "level": "MEDIUM", "reasons": ["RTSP"], "open_ports": [554]},
        {"ip": "192.168.1.10", "mac": "00:11:22:33:44:66", "vendor": "Apple", "score": 0,
         "level": None, "reasons": [], "open_ports": []},
    ],
}


PG_URL = os.environ.get("CAMRADAR_TEST_PG_URL")  # e.g. postgresql://postgres:pw@localhost/camradar


def _reset_pg():
    import psycopg
    with psycopg.connect(PG_URL, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS commands, devices, scans, agents CASCADE")


@pytest.fixture(params=["sqlite", "postgres"])
def db_target(request, tmp_path):
    if request.param == "sqlite":
        return str(tmp_path / "t.db")
    if not PG_URL:
        pytest.skip("set CAMRADAR_TEST_PG_URL to also test Postgres")
    _reset_pg()
    return PG_URL


@pytest.fixture
def client(db_target):
    app = create_app(db_target, "admin-secret", alert_webhook="")
    return TestClient(app)


def make_agent(client):
    r = client.post("/api/agents", json={"name": "Home"}, headers=ADMIN)
    assert r.status_code == 200
    return r.json()["id"], {"Authorization": f"Bearer {r.json()['token']}"}


def test_auth_required(client):
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/api/agent/scans", json=SCAN).status_code == 401
    assert client.post("/api/agent/scans", json=SCAN,
                       headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_admin_guessing_is_rate_limited(client):
    bad = {"Authorization": "Bearer guess"}
    codes = [client.get("/api/overview", headers=bad).status_code for _ in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429
    # even the right token is refused from that IP until the window passes
    assert client.get("/api/overview", headers=ADMIN).status_code == 429


def test_dashboard_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "camradar" in r.text


def test_scan_report_and_overview(client):
    aid, agent = make_agent(client)
    r = client.post("/api/agent/scans", json=SCAN, headers=agent)
    assert r.json()["new_cameras"] == 2

    ov = client.get("/api/overview", headers=ADMIN).json()
    assert ov[0]["latest_scan"]["suspected_cameras"] == 2
    cams = [d for d in ov[0]["devices"] if d["level"]]
    assert len(cams) == 2 and all(d["is_new"] for d in cams)

    # second identical scan: nothing new
    assert client.post("/api/agent/scans", json=SCAN, headers=agent).json()["new_cameras"] == 0
    ov = client.get("/api/overview", headers=ADMIN).json()
    assert not any(d["is_new"] for d in ov[0]["devices"])

    hist = client.get(f"/api/agents/{aid}/history", headers=ADMIN).json()
    assert [h["suspected_cameras"] for h in hist] == [2, 2]


def test_block_flow(client):
    aid, agent = make_agent(client)
    client.post("/api/agent/scans", json=SCAN, headers=agent)

    # can't block a device the agent never reported
    assert client.post(f"/api/agents/{aid}/devices/AA:AA:AA:AA:AA:AA/block",
                       headers=ADMIN).status_code == 404

    r = client.post(f"/api/agents/{aid}/devices/44:19:b6:00:00:01/block", headers=ADMIN)
    cid = r.json()["command_id"]

    cmds = client.get("/api/agent/commands", headers=agent).json()
    assert cmds == [{"id": cid, "action": "block", "mac": "44:19:B6:00:00:01"}]
    assert client.get("/api/agent/commands", headers=agent).json() == []  # delivered once

    client.post(f"/api/agent/commands/{cid}", json={"ok": True, "message": "blocked"}, headers=agent)
    dev = next(d for d in client.get("/api/overview", headers=ADMIN).json()[0]["devices"]
               if d["mac"] == "44:19:B6:00:00:01")
    assert dev["blocked"] == 1


def test_model_and_role_reach_dashboard(client):
    _, agent = make_agent(client)
    scan = {**SCAN, "summary": {**SCAN["summary"], "recorders": 1, "recorder_channels": 8}}
    scan["devices"] = [dict(SCAN["devices"][0], model="DS-7608NI-K2", device_type="recorder", channels=8),
                       dict(SCAN["devices"][2], role="this computer")]
    client.post("/api/agent/scans", json=scan, headers=agent)
    ov = client.get("/api/overview", headers=ADMIN).json()[0]
    assert ov["latest_scan"]["recorder_channels"] == 8
    nvr = next(d for d in ov["devices"] if d["model"])
    assert nvr["device_type"] == "recorder" and nvr["channels"] == 8
    assert any(d["role"] == "this computer" for d in ov["devices"])


def test_agent_checkins_do_not_touch_database(client):
    """Idle polling must not wake the database (keeps Neon's free tier happy)."""
    aid, agent = make_agent(client)
    client.post("/api/agent/scans", json=SCAN, headers=agent)
    db = client.app.state.db
    calls = []
    real_run = db._run
    db._run = lambda *a, **k: calls.append(a[0]) or real_run(*a, **k)
    for _ in range(5):
        assert client.get("/api/agent/commands", headers=agent).json() == []
    assert calls == []
    # a queued command is still delivered
    client.post(f"/api/agents/{aid}/devices/44:19:B6:00:00:01/block", headers=ADMIN)
    assert len(client.get("/api/agent/commands", headers=agent).json()) == 1
    db._run = real_run


def test_pending_commands_survive_restart(db_target):
    c1 = TestClient(create_app(db_target, "admin-secret", alert_webhook=""))
    aid, agent = make_agent(c1)
    c1.post("/api/agent/scans", json=SCAN, headers=agent)
    c1.post(f"/api/agents/{aid}/devices/44:19:B6:00:00:01/block", headers=ADMIN)
    c2 = TestClient(create_app(db_target, "admin-secret", alert_webhook=""))  # server restarted
    assert len(c2.get("/api/agent/commands", headers=agent).json()) == 1
    ov = c2.get("/api/overview", headers=ADMIN).json()[0]
    assert ov["latest_scan"]["suspected_cameras"] == 2


@pytest.mark.skipif(not PG_URL, reason="set CAMRADAR_TEST_PG_URL")
def test_reconnects_after_postgres_drops_connection():
    import psycopg
    from camradar_server.db import Database
    _reset_pg()
    db = Database(PG_URL)
    with psycopg.connect(PG_URL, autocommit=True) as c:  # what Neon does on suspend
        c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                  "WHERE datname = current_database() AND pid <> pg_backend_pid()")
    assert db.query("SELECT count(*) AS n FROM agents")[0]["n"] == 0


def test_agent_cannot_ack_other_agents_command(client):
    aid1, agent1 = make_agent(client)
    _, agent2 = make_agent(client)
    client.post("/api/agent/scans", json=SCAN, headers=agent1)
    cid = client.post(f"/api/agents/{aid1}/devices/44:19:B6:00:00:01/block",
                      headers=ADMIN).json()["command_id"]
    r = client.post(f"/api/agent/commands/{cid}", json={"ok": True}, headers=agent2)
    assert r.status_code == 404


def test_agent_end_to_end_against_live_server(tmp_path, monkeypatch):
    """Run the real agent `run --once` loop against a real server, with the
    network scan replaced by fixed results (the cloud has no LAN to scan)."""
    import camradar_agent.__main__ as agent_main

    app = create_app(str(tmp_path / "e2e.db"), "admin-secret", alert_webhook="")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    try:
        c = TestClient(app)
        aid, agent_hdr = make_agent(c)
        token = agent_hdr["Authorization"][7:]

        monkeypatch.setattr(agent_main, "do_scan", lambda subnet: SCAN)
        monkeypatch.setattr(agent_main, "protected_macs", lambda: set())
        argv = ["run", "--server", "http://127.0.0.1:8765", "--token", token, "--once"]
        agent_main.main(argv)
        assert c.get("/api/overview", headers=ADMIN).json()[0]["latest_scan"]["suspected_cameras"] == 2

        c.post(f"/api/agents/{aid}/devices/44:19:B6:00:00:01/block", headers=ADMIN)
        agent_main.main(argv)  # picks up the command, dry-run blocks it, acks
        ov = c.get("/api/overview", headers=ADMIN).json()[0]
        assert ov["commands"][0]["status"] == "done"
        assert ov["commands"][0]["message"].startswith("[dry-run]")
    finally:
        server.should_exit = True
        t.join(timeout=5)
