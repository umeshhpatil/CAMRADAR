#!/usr/bin/env bash
# Install the CAMRADAR agent as a background service that starts on boot.
# Works on Ubuntu/Debian laptops and desktops, and on Raspberry Pi OS.
#
#   sudo ./deploy/install-agent.sh --server https://your-app.onrender.com --token AGENT_TOKEN
#   sudo ./deploy/install-agent.sh --uninstall
#
# Options:
#   --interval N     minutes between scans (default 15)
#   --subnet CIDR    e.g. 192.168.1.0/24 (default: detected)
#   --dry-run        print what would be written, change nothing
set -euo pipefail

SERVICE=camradar-agent
UNIT=/etc/systemd/system/$SERVICE.service
ENVFILE=/etc/$SERVICE.env
AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../agent" && pwd)"

server="" token="" interval=15 subnet="" dry=0 uninstall=0
while [ $# -gt 0 ]; do
  case "$1" in
    --server) server="$2"; shift 2 ;;
    --token) token="$2"; shift 2 ;;
    --interval) interval="$2"; shift 2 ;;
    --subnet) subnet="$2"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "$uninstall" = 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
  systemctl disable --now "$SERVICE" 2>/dev/null || true
  rm -f "$UNIT" "$ENVFILE"
  systemctl daemon-reload
  echo "CAMRADAR agent removed."
  exit 0
fi

[ -n "$server" ] && [ -n "$token" ] || { echo "need --server and --token (see --help)" >&2; exit 2; }
case "$server" in http://*|https://*) ;; *) echo "--server must start with https://" >&2; exit 2 ;; esac
case "$interval" in ''|*[!0-9]*) echo "--interval must be a number of minutes" >&2; exit 2 ;; esac
case "$token" in *[!A-Za-z0-9_-]*) echo "token has unexpected characters; copy it again" >&2; exit 2 ;; esac

PYTHON="$(command -v python3 || true)"
[ -n "$PYTHON" ] || { echo "python3 not found: sudo apt install python3" >&2; exit 1; }
[ -f "$AGENT_DIR/camradar_agent/__main__.py" ] || { echo "agent not found in $AGENT_DIR" >&2; exit 1; }

extra=""
[ -n "$subnet" ] && extra="--subnet $subnet"

env_content="CAMRADAR_SERVER=$server
CAMRADAR_TOKEN=$token
CAMRADAR_INTERVAL=$interval
CAMRADAR_EXTRA=$extra"

unit_content="[Unit]
Description=CAMRADAR camera detection agent
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$ENVFILE
WorkingDirectory=$AGENT_DIR
ExecStart=$PYTHON -m camradar_agent run --server \${CAMRADAR_SERVER} --token \${CAMRADAR_TOKEN} --interval \${CAMRADAR_INTERVAL} \$CAMRADAR_EXTRA
Restart=always
RestartSec=30
# Runs as root so it can read the full ARP table and bind the SADP port.
# It only listens/probes on your LAN; blocking stays in dry-run mode.

[Install]
WantedBy=multi-user.target"

if [ "$dry" = 1 ]; then
  echo "--- would write $ENVFILE (mode 600):"; echo "${env_content//$token/<token>}"
  echo "--- would write $UNIT:"; echo "$unit_content"
  exit 0
fi

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
umask 077
printf '%s\n' "$env_content" > "$ENVFILE"
chmod 600 "$ENVFILE"
umask 022
printf '%s\n' "$unit_content" > "$UNIT"
systemctl daemon-reload
systemctl enable --now "$SERVICE"
sleep 2
systemctl --no-pager --lines=5 status "$SERVICE" || true
echo
echo "Installed. It starts automatically on boot."
echo "  Live log:   journalctl -u $SERVICE -f"
echo "  Stop:       sudo systemctl stop $SERVICE"
echo "  Remove:     sudo $0 --uninstall"
