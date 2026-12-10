"""camradar agent CLI.

  python -m camradar_agent scan                 # one scan, print results
  python -m camradar_agent run --server URL --token TOKEN
                                                # scan every N minutes, report to
                                                # the cloud server, run block commands
  python -m camradar_agent update-oui           # download full IEEE vendor list
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import sys
import time
import urllib.error
import urllib.request

from .blocker import Blocker, BlockError
from .discovery import guess_subnet, local_ip, read_arp_table, scan_network
from .scoring import assess, summarize
from .vendors import update_oui_file

log = logging.getLogger("camradar")


def do_scan(subnet: str | None) -> dict:
    net = ipaddress.ip_network(subnet, strict=False) if subnet else guess_subnet()
    log.info("scanning %s ...", net)
    assessments = [assess(h) for h in scan_network(net)]
    return {
        "subnet": str(net),
        "summary": summarize(assessments),
        "devices": [a.to_dict() for a in assessments],
    }


def print_report(result: dict, show_all: bool = False) -> None:
    s = result["summary"]
    print(f"\nScan of {result['subnet']}: {s['devices_found']} devices found")
    rec = s.get("recorders", 0)
    direct = s["suspected_cameras"] - rec
    print(f"Camera devices on the network: {s['suspected_cameras']}  "
          f"(high {s['high']}, medium {s['medium']}, low {s['low']})")
    if rec:
        print(f"  - {direct} camera(s) connected directly to the network")
        print(f"  - {rec} recorder(s) (NVR/DVR) with {s.get('recorder_channels') or '?'} camera inputs in total")
        print("    Cameras plugged into a recorder don't appear on the network. Up to that many")
        print("    more cameras may be connected; the recorder's own screen shows which are in use.")
    print()
    rows = sorted(result["devices"], key=lambda d: -d["score"])
    for d in rows:
        if not d["level"] and not show_all:
            continue
        tag = f"[{d['level'] or '-'}]".ljust(9)
        name = d["vendor"] or "unknown vendor"
        if d.get("model"):
            name = f"{d['model']} ({name})"
        if d.get("role"):
            name = f"[{d['role']}] {name}"
        print(f"  {tag}{d['ip']:<16}{(d['mac'] or '?'):<19}{name[:60]}")
        for r in d["reasons"]:
            print(f"           - {r}")
    if s["suspected_cameras"] == 0:
        print("  No cameras detected on this network.")
    print("\nNote: cameras on other networks, wired NVR systems and SD-card-only "
          "cameras may not appear.\n")


# ---------------------------------------------------------------- server comms

class ServerClient:
    def __init__(self, base_url: str, token: str):
        self.base = base_url.rstrip("/")
        self.token = token

    def _req(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "User-Agent": "camradar-agent",
        })
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read() or b"null")

    def report(self, result: dict):
        return self._req("POST", "/api/agent/scans", result)

    def commands(self) -> list[dict]:
        return self._req("GET", "/api/agent/commands")

    def ack(self, cmd_id: int, ok: bool, message: str):
        return self._req("POST", f"/api/agent/commands/{cmd_id}",
                         {"ok": ok, "message": message})


def protected_macs() -> set[str]:
    """Never block the gateway or this agent's own interface."""
    arp = read_arp_table()
    macs = set()
    try:
        gw = str(next(guess_subnet().hosts()))  # usually x.x.x.1
        if gw in arp:
            macs.add(arp[gw])
    except StopIteration:
        pass
    try:
        with open("/proc/net/route") as f:
            for line in list(f)[1:]:
                parts = line.split()
                if parts[1] == "00000000":
                    gw_hex = parts[2]
                    gw_ip = ".".join(str(int(gw_hex[i:i + 2], 16)) for i in (6, 4, 2, 0))
                    if gw_ip in arp:
                        macs.add(arp[gw_ip])
    except (OSError, IndexError, ValueError):
        pass
    return macs


def run_commands(client: ServerClient, blocker: Blocker) -> None:
    for cmd in client.commands():
        try:
            msg = blocker.apply(cmd["action"], cmd["mac"])
            client.ack(cmd["id"], True, msg)
            log.info("command %s: %s", cmd["id"], msg)
        except BlockError as e:
            client.ack(cmd["id"], False, str(e))
            log.warning("command %s failed: %s", cmd["id"], e)


def run_loop(args) -> None:
    client = ServerClient(args.server, args.token)
    blocker = Blocker(args.block_backend, args.block_mode, args.wan_iface, protected_macs())
    log.info("agent on %s, reporting to %s every %d min (block backend: %s)",
             local_ip(), args.server, args.interval, args.block_backend)
    next_scan = 0.0
    while True:
        try:
            if time.time() >= next_scan:
                result = do_scan(args.subnet)
                client.report(result)
                log.info("reported: %s", result["summary"])
                next_scan = time.time() + args.interval * 60
            run_commands(client, blocker)
        except (urllib.error.URLError, OSError) as e:
            log.warning("server unreachable: %s", e)
        if args.once:
            return
        time.sleep(args.poll)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="camradar_agent")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan once and print the camera count")
    s.add_argument("--subnet", help="e.g. 192.168.1.0/24 (default: your /24)")
    s.add_argument("--all", action="store_true", help="also list non-camera devices")
    s.add_argument("--json", action="store_true", help="print raw JSON")

    r = sub.add_parser("run", help="scan on a schedule and report to the server")
    r.add_argument("--server", required=True)
    r.add_argument("--token", required=True)
    r.add_argument("--subnet")
    r.add_argument("--interval", type=int, default=15, help="minutes between scans")
    r.add_argument("--poll", type=int, default=20, help="seconds between command checks")
    r.add_argument("--block-backend", choices=["dry-run", "nftables"], default="dry-run")
    r.add_argument("--block-mode", choices=["internet", "full"], default="internet")
    r.add_argument("--wan-iface", default="wan")
    r.add_argument("--once", action="store_true", help="one cycle then exit")

    sub.add_parser("update-oui", help="download the full IEEE MAC vendor list")

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    if args.cmd == "scan":
        result = do_scan(args.subnet)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print_report(result, args.all)
    elif args.cmd == "run":
        run_loop(args)
    elif args.cmd == "update-oui":
        print(f"saved {update_oui_file()} vendor prefixes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
