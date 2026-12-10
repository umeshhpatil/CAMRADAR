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

### Option A: Render (recommended, a few clicks)

The repo includes a `render.yaml` Blueprint.

1. Sign up at https://render.com with your GitHub account.
2. Click **New → Blueprint**, pick this repository, and click **Apply**.
3. When it asks for `CAMRADAR_ADMIN_TOKEN`, paste a long random password. One way
   to make one: `openssl rand -hex 24`. Keep it somewhere safe; it's your
   dashboard login.
4. Wait for the first deploy, then open the `https://camradar-xxxx.onrender.com`
   URL Render shows.

It uses a paid instance, because only paid instances get a persistent disk (scan
history lives in `/data`). Every push to `main` redeploys automatically.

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

To keep it running on a Raspberry Pi, see `deploy/camradar-agent.service`.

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

The tests cover the scoring, blocker input validation, the server API (auth,
scan reports, new-camera detection, the block command queue), and an end-to-end
run of the real agent loop against a live server with a fixed scan result.
