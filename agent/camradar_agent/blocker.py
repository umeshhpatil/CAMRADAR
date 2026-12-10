"""Block or unblock a device on YOUR OWN network.

Only meaningful when the agent runs on the device that routes your traffic
(a Linux router, OpenWrt box, or a Pi set up as the gateway). On any other
machine, use the default `dry-run` backend: it prints the rule you would add
on your router.

Modes:
  internet  - device keeps working on the LAN but cannot reach the internet
              (stops cloud upload / remote viewing)
  full      - drop everything the router forwards for it

Note: blocking does not stop a camera recording to its own SD card.
"""

from __future__ import annotations

import re
import subprocess

TABLE = "camradar"
_MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


class BlockError(Exception):
    pass


def _check_mac(mac: str) -> str:
    mac = mac.upper().replace("-", ":")
    if not _MAC_RE.match(mac):
        raise BlockError(f"invalid MAC address: {mac!r}")
    return mac


def _rule(mac: str, mode: str, wan_iface: str) -> str:
    if mode == "internet":
        return f'ether saddr {mac} oifname "{wan_iface}" drop'
    if mode == "full":
        return f"ether saddr {mac} drop"
    raise BlockError(f"unknown mode: {mode!r}")


def nft_script(mac: str, mode: str = "internet", wan_iface: str = "wan") -> str:
    """nft script (fed to `nft -f -`) that adds a block rule for one MAC."""
    mac = _check_mac(mac)
    if not re.match(r"^[A-Za-z0-9_.-]{1,15}$", wan_iface):
        raise BlockError(f"invalid interface name: {wan_iface!r}")
    return (
        f"table inet {TABLE} {{\n"
        f"  chain forward {{ type filter hook forward priority -10; policy accept; }}\n"
        f"}}\n"
        f'add rule inet {TABLE} forward {_rule(mac, mode, wan_iface)} comment "camradar:{mac}"\n'
    )


class Blocker:
    def __init__(self, backend: str = "dry-run", mode: str = "internet",
                 wan_iface: str = "wan", protected_macs: set[str] | None = None):
        if backend not in ("dry-run", "nftables"):
            raise BlockError(f"unknown backend: {backend!r}")
        self.backend = backend
        self.mode = mode
        self.wan_iface = wan_iface
        self.protected = {m.upper() for m in (protected_macs or set())}

    def apply(self, action: str, mac: str) -> str:
        mac = _check_mac(mac)
        if mac in self.protected:
            raise BlockError(f"{mac} is protected (gateway or this agent); refusing")
        if action not in ("block", "unblock"):
            raise BlockError(f"unknown action: {action!r}")
        if self.backend == "dry-run":
            if action == "unblock":
                return f"[dry-run] would remove nft rules tagged camradar:{mac}"
            return "[dry-run] would run `nft -f -` with:\n" + nft_script(mac, self.mode, self.wan_iface)
        if action == "unblock":
            return self._unblock_nft(mac)
        res = subprocess.run(["nft", "-f", "-"], input=nft_script(mac, self.mode, self.wan_iface),
                             capture_output=True, text=True)
        if res.returncode != 0:
            raise BlockError(f"nft failed: {res.stderr.strip()}")
        return f"blocked {mac} ({self.mode})"

    def _unblock_nft(self, mac: str) -> str:
        out = subprocess.run(["nft", "-a", "list", "chain", "inet", TABLE, "forward"],
                             capture_output=True, text=True)
        removed = 0
        for line in out.stdout.splitlines():
            if f"camradar:{mac}" in line:
                m = re.search(r"# handle (\d+)", line)
                if m:
                    subprocess.run(["nft", "delete", "rule", "inet", TABLE, "forward",
                                    "handle", m.group(1)], capture_output=True)
                    removed += 1
        return f"unblocked {mac} ({removed} rule(s) removed)"
