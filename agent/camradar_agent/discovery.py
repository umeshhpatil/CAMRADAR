"""Host discovery and camera fingerprinting on the local network.

Standard library only, so it runs on a stock Raspberry Pi without root:
  * ping sweep of the local subnet (fills the kernel ARP table)
  * read MAC addresses from /proc/net/arp (Linux) or `arp -a` (macOS/Windows)
  * TCP probes of camera ports, an RTSP OPTIONS request, an HTTP banner check
  * ONVIF WS-Discovery multicast probe
"""

from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import socket
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

CAMERA_PORTS = {
    554: "rtsp",
    8554: "rtsp-alt",
    37777: "dahua",
    34567: "xmeye-dvr",
    8000: "hikvision-sdk",
    8899: "onvif-alt",
}
WEB_PORTS = [80, 8080, 443]

HTTP_CAMERA_KEYWORDS = [
    "hikvision", "dahua", "ipcam", "ip camera", "network camera", "webcam",
    "dvr", "nvr", "netsurveillance", "web service", "onvif", "reolink",
    "amcrest", "axis", "foscam", "doc/page/login.asp",
]


@dataclass
class Host:
    ip: str
    mac: str | None = None
    hostname: str | None = None
    open_ports: list[int] = field(default_factory=list)
    rtsp: bool = False
    onvif: bool = False
    http_hits: list[str] = field(default_factory=list)
    model: str | None = None
    firmware: str | None = None
    device_type: str = "unknown"
    channels: int | None = None
    analog_inputs: int | None = None
    ip_capacity: int | None = None
    role: str | None = None  # "router" / "this computer"


# ---------------------------------------------------------------- subnet

def local_ip() -> str:
    """IP of the interface used for the default route (no packets sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    finally:
        s.close()


def guess_subnet() -> ipaddress.IPv4Network:
    return ipaddress.ip_network(f"{local_ip()}/24", strict=False)


def default_gateway() -> str | None:
    """IP of the default gateway (your router), if it can be found."""
    try:
        with open("/proc/net/route") as f:
            for line in list(f)[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    g = parts[2]
                    return ".".join(str(int(g[i:i + 2], 16)) for i in (6, 4, 2, 0))
    except (OSError, ValueError):
        pass
    for cmd in (["route", "-n", "get", "default"], ["ip", "route", "show", "default"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        m = re.search(r"(?:gateway:|via)\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    return None


def own_mac(ip: str) -> str | None:
    """MAC of this computer's interface that has `ip` (Linux only)."""
    try:
        out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True,
                             text=True, timeout=5).stdout
        for line in out.splitlines():
            if f" {ip}/" in line:
                iface = line.split()[1]
                with open(f"/sys/class/net/{iface}/address") as f:
                    return f.read().strip().upper()
    except (OSError, subprocess.TimeoutExpired, IndexError):
        pass
    return None


# ---------------------------------------------------------------- discovery

def _tcp_alive(ip: str, timeout: float = 0.5) -> bool:
    """Host is up if any common port accepts OR actively refuses a connection."""
    for port in (80, 554, 443, 22, 8080):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            return True
        except OSError:
            continue
    return False


_HAVE_PING = shutil.which("ping") is not None


def _ping(ip: str, timeout: float = 1.0) -> bool:
    if not _HAVE_PING:
        return _tcp_alive(ip)
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout + 2).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


_MAC_RE = re.compile(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}")


def read_arp_table() -> dict[str, str]:
    """ip -> MAC from the OS neighbour table."""
    table: dict[str, str] = {}
    try:
        with open("/proc/net/arp") as f:
            next(f)
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                    table[parts[0]] = parts[3].upper()
        return table
    except OSError:
        pass
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return table
    for line in out.splitlines():
        ip_m = re.search(r"\(?(\d+\.\d+\.\d+\.\d+)\)?", line)
        mac_m = _MAC_RE.search(line)
        if ip_m and mac_m:
            mac = ":".join(p.zfill(2) for p in re.split("[:-]", mac_m.group(0))).upper()
            table[ip_m.group(1)] = mac
    return table


def discover_hosts(subnet: ipaddress.IPv4Network, workers: int = 64) -> dict[str, Host]:
    ips = [str(ip) for ip in subnet.hosts()]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        alive = {ip for ip, up in zip(ips, ex.map(_ping, ips)) if up}
    arp = read_arp_table()
    hosts: dict[str, Host] = {}
    # Devices that ignore ping still show up in ARP after the sweep.
    for ip in alive | {ip for ip in arp if ipaddress.ip_address(ip) in subnet}:
        hosts[ip] = Host(ip=ip, mac=arp.get(ip))
    return hosts


# ---------------------------------------------------------------- probes

def tcp_open(ip: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def rtsp_probe(ip: str, port: int = 554, timeout: float = 2.0) -> bool:
    req = f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: camradar\r\n\r\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(req.encode())
            return s.recv(256).startswith(b"RTSP/1.0")
    except OSError:
        return False


def http_banner_hits(ip: str, port: int, timeout: float = 2.0) -> list[str]:
    if port == 443:
        return []  # skip TLS: certificate handling adds little here
    req = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: camradar\r\n\r\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(req.encode())
            data = b""
            while len(data) < 16384:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return []
    text = data.decode("latin-1").lower()
    return [k for k in HTTP_CAMERA_KEYWORDS if k in text]


WS_DISCOVERY_PROBE = """<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<e:Header><w:MessageID>uuid:{msg_id}</w:MessageID>
<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>
</e:Envelope>"""


def onvif_discover(timeout: float = 3.0) -> set[str]:
    """IPs that answer an ONVIF WS-Discovery probe for video transmitters."""
    found: set[str] = set()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(timeout)
    try:
        sock.sendto(WS_DISCOVERY_PROBE.format(msg_id=uuid.uuid4()).encode(),
                    ("239.255.255.250", 3702))
        while True:
            data, (ip, _) = sock.recvfrom(65535)
            if b"NetworkVideoTransmitter" in data or b"onvif" in data.lower():
                found.add(ip)
    except OSError:  # includes socket.timeout
        pass
    finally:
        sock.close()
    return found


def fingerprint(host: Host) -> Host:
    for port in list(CAMERA_PORTS) + WEB_PORTS:
        if tcp_open(host.ip, port):
            host.open_ports.append(port)
    for port in (554, 8554):
        if port in host.open_ports and rtsp_probe(host.ip, port):
            host.rtsp = True
            break
    for port in (80, 8080):
        if port in host.open_ports:
            host.http_hits.extend(h for h in http_banner_hits(host.ip, port)
                                  if h not in host.http_hits)
    try:
        host.hostname = socket.gethostbyaddr(host.ip)[0]
    except OSError:
        pass
    return host


def scan_network(subnet: ipaddress.IPv4Network | None = None, workers: int = 32) -> list[Host]:
    from .models import sadp_discover

    subnet = subnet or guess_subnet()
    hosts = discover_hosts(subnet)
    onvif_ips = onvif_discover()
    sadp = sadp_discover()
    for ip in onvif_ips | set(sadp):
        if ip not in hosts and ipaddress.ip_address(ip) in subnet:
            hosts[ip] = Host(ip=ip, mac=read_arp_table().get(ip))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(fingerprint, hosts.values()))

    me, gw = local_ip(), default_gateway()
    for h in results:
        h.onvif = h.ip in onvif_ips
        info = sadp.get(h.ip)
        if info:
            h.model, h.firmware = info.model, info.firmware
            h.device_type, h.channels = info.device_type, info.channels
            h.analog_inputs, h.ip_capacity = info.analog_inputs, info.ip_capacity
            h.mac = h.mac or info.mac
        if h.ip == me:
            h.role = "this computer"
            h.mac = h.mac or own_mac(me)
        elif h.ip == gw:
            h.role = "router"
    return sorted(results, key=lambda h: ipaddress.ip_address(h.ip))
