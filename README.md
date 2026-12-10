# CAMRADAR

Find and count the IP/Wi‑Fi cameras on **your own** network, see them on a cloud
dashboard, get alerted when a new one appears, and block their internet access
from the dashboard.

![Dashboard with sample data](docs/dashboard.png)

```
 your network                                cloud
┌────────────────────────────┐           ┌──────────────────────┐
│  Raspberry Pi / laptop     │  HTTPS    │  CAMRADAR server     │
│  camradar_agent            │──────────▶│  dashboard + API     │
│  · scans the LAN           │  results  │  · camera count      │
│  · scores each device      │◀──────────│  · history, alerts   │
│  · applies block rules     │  commands │  · block / unblock   │
└────────────────────────────┘           └──────────────────────┘
```

The agent has to run **on the network you want to check**. A cloud server can't
see devices inside your home or office network, so it only stores results and
sends commands.

## How detection works

For every device on the subnet the agent collects evidence and adds up a score:

| Evidence | Points |
|---|---|
| Reports a camera / NVR / doorbell model number over SADP (see below) | +50 |
| Answers ONVIF WS‑Discovery as a video transmitter | +45 |
| MAC vendor is a camera maker (Hikvision, Dahua, Axis, Reolink, Wyze…) | +40 |
| RTSP server responds to `OPTIONS` | +40 |
| Web page mentions camera/DVR/NVR keywords | +30 |
| Camera ports open (554, 8554, 8000, 37777, 34567, 8899) | +15 |
| Hostname contains cam / ipc / nvr / dvr / doorbell | +15 |
| MAC vendor is a generic IoT chip maker (Tuya, Espressif…) | +10 |

**HIGH** ≥ 70, **MEDIUM** ≥ 40, **LOW** ≥ 20. The camera count is the number of
devices with any level.

The report also labels your **router** and **this computer** (the machine running
the scan), so they aren't mistaken for unknown devices.

### Model lookup (no login needed)

Hikvision devices, and the HiLook, EZVIZ and Prama lines built on them, answer
**SADP**, the discovery protocol Hikvision's own SADP Tool uses (UDP 37020). The
reply includes the model number and firmware version, without a password. From the
model number:

| Model starts with | Device | Channels |
|---|---|---|
| `DS-2CD`, `DS-2DE`, `IPC-` … | camera | – |
| `DS-76xx`, `DS-77xx`, `iDS-72xx`, `DS-96xx` | NVR/DVR recorder | the two digits after the series, e.g. DS-76**08** = 8 |
| `NVR-1xx`, `NVR-2xx` (HiLook) | NVR recorder | e.g. NVR-1**04** = 4 |
| `DS-KV`, `DS-KB` | video doorbell / intercom | – |

When a recorder is found, the report says how many camera channels it has.
Cameras wired into a recorder don't appear on the network themselves, so the real
camera count may be higher than the number of devices. If the Hikvision SADP Tool
is open on the same computer it holds port 37020, and model lookup may find fewer
devices; close it before scanning.

### What it can't see

- Cameras on a different network (a neighbour's Wi‑Fi, a separate guest network)
- Wired camera systems where cameras sit behind an NVR on its own network. The NVR
  usually shows up as **one** device even with 8 or 16 cameras behind it.
- Cameras that only record to an SD card and never join a network
- Cameras that are switched off

So the count is reliable for IP/Wi‑Fi cameras on your network, and a lower bound
for everything else.

## 1. Run the server (cloud)

### Option A: Render + Neon (free)

Render's free web services wipe their disk on every restart, so the data goes in
a free Postgres database from Neon instead.

1. **Database:** sign up at https://neon.com (free, no card), create a project,
   and copy its **connection string** (`postgresql://...neon.tech/neondb?sslmode=require`).
2. **Password:** make a dashboard password, e.g. `openssl rand -hex 24`.
3. **Server:** sign up at https://render.com with GitHub, click
   **New → Blueprint**, pick this repository, and click **Apply**. Paste the
   password as `CAMRADAR_ADMIN_TOKEN` and the Neon string as `DATABASE_URL`.
4. Open the `https://camradar-xxxx.onrender.com` URL once the deploy finishes.

How it stays inside the free limits:
- Render free services sleep after 15 minutes without traffic. The agent checks
  in every 20 seconds, which keeps the dashboard awake. That uses about 744 of
  the 750 free instance hours a month, so don't run a second free Render service
  in the same workspace. If the service does sleep, the agent's next check-in
  wakes it in about a minute.
- Agent check-ins are answered from memory. The database is only used for scans
  (every 15 minutes) and while you have the dashboard open, so Neon can
  suspend in between and stay within its free compute hours. Keep `--interval`
  at 15 or more.

To use a paid Render instance with a disk instead, see the comment at the top of
`render.yaml`.

### Option B: any Docker host

Railway, Fly.io, a VPS, or your own machine. The image listens on `$PORT`
(default 8000) and keeps its database in `/data`; mount a volume there.

```bash
cd server
docker build -t camradar-server .
docker run -d -p 8000:8000 -v camradar-data:/data \
  -e CAMRADAR_ADMIN_TOKEN='choose-a-long-random-password' \
  camradar-server
```

Without Docker:

```bash
cd server
pip install -r requirements.txt
CAMRADAR_ADMIN_TOKEN='choose-a-long-random-password' \
  uvicorn camradar_server.app:_app_from_env --factory --host 0.0.0.0 --port 8000
```

On your own VPS, put it behind HTTPS before exposing it to the internet (Caddy or
nginx). Render, Railway and Fly.io provide HTTPS for you. After 10 wrong admin
tokens from one IP, sign-in is blocked for that IP for 10 minutes.

| Variable | Meaning |
|---|---|
| `CAMRADAR_ADMIN_TOKEN` | **Required.** Dashboard password. |
| `DATABASE_URL` | Optional Postgres connection string (Neon, Supabase, any Postgres). Used instead of SQLite. |
| `CAMRADAR_DB` | SQLite file path (default `camradar.db`, `/data/camradar.db` in Docker). |
| `CAMRADAR_ALERT_WEBHOOK` | Optional. URL that gets a POST when a new camera appears. Works with Slack and Discord incoming webhooks. |

Open the server URL, sign in with the admin token, click **+ Add agent**, and
copy the agent token.

## 2. Run the agent (on your network)

Python 3.9+, no extra packages needed.

```bash
git clone https://github.com/umeshhpatil/CAMRADAR.git
cd CAMRADAR/agent
python3 -m camradar_agent update-oui     # optional: full MAC vendor database
python3 -m camradar_agent scan           # one-off scan, prints the count
```

Report to the dashboard every 15 minutes:

```bash
python3 -m camradar_agent run --server https://your-server --token AGENT_TOKEN
```

### Keep it running in the background (laptop, desktop or Raspberry Pi)

Install it as a service that starts on boot and restarts if it crashes:

```bash
sudo ./deploy/install-agent.sh --server https://your-server --token AGENT_TOKEN
```

Run this from the repository folder. Then:

| | |
|---|---|
| Watch the log | `journalctl -u camradar-agent -f` |
| Stop / start | `sudo systemctl stop camradar-agent` / `start` |
| Remove | `sudo ./deploy/install-agent.sh --uninstall` |

The token is stored in `/etc/camradar-agent.env`, readable only by root. After
`git pull`, run `sudo systemctl restart camradar-agent` to use the new code.

On a laptop, the agent only scans while the laptop is awake. To keep scanning
with the lid closed, set `HandleLidSwitch=ignore` in `/etc/systemd/logind.conf`
and reboot. A Raspberry Pi (a Pi Zero 2 W is enough) or any old PC left on is
the better long-term home.

Options: `--subnet 192.168.0.0/24`, `--interval 15` (minutes), `--all` (on
`scan`: list every device), `--json`.

## 3. Blocking (optional, your own network only)

Clicking **Block** in the dashboard queues a command; the agent applies it.

- By default the agent runs in **dry‑run** mode: it reports the firewall rule it
  *would* add, so you can add it on your router yourself.
- If the agent runs **on your Linux router/gateway** (OpenWrt, a Pi acting as the
  gateway), start it with `--block-backend nftables --wan-iface <your WAN interface>`
  and run it as root. It then adds an nftables rule tagged `camradar:<MAC>`.
- `--block-mode internet` (default): the device still works on your LAN but can't
  reach the internet, which stops cloud upload and remote viewing.
  `--block-mode full` drops everything the router forwards for it.
- The agent refuses to block your gateway or itself.
- Blocking doesn't stop a camera recording to its own SD card.

Only scan and block devices on networks you own or administer. Scanning other
people's networks, or interfering with their devices, may be illegal where you
live. CAMRADAR deliberately has no RF jamming or Wi‑Fi deauthentication
features.

## Development

```bash
pip install -r server/requirements.txt httpx pytest
python3 -m pytest
```

To also run the server tests against Postgres:

```bash
docker run -d --name pg -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=camradar -p 5432:5432 postgres:16-alpine
CAMRADAR_TEST_PG_URL=postgresql://postgres:pw@localhost:5432/camradar python3 -m pytest
```

The tests cover the scoring, blocker input validation, the server API (auth,
scan reports, new-camera detection, the block command queue), and an end-to-end
run of the real agent loop against a live server with a fixed scan result.
