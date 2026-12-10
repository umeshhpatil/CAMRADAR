"""Device model lookup without logging in.

Hikvision devices (and the HiLook / EZVIZ / Prama lines built on them) answer
SADP, a discovery protocol on UDP 37020. Hikvision's own SADP Tool uses it to
list devices on a LAN. The reply includes the model number, firmware version
and MAC, and no password is needed.

The model number then tells us whether it is a camera or a recorder:
  DS-2CD..., DS-2DE..., IPC-...         -> camera
  DS-76xx, DS-77xx, DS-96xx, NVR-...    -> NVR/DVR; the two digits after the
                                           series usually give the channel count
                                           (DS-7608 = 8 channels)
"""

from __future__ import annotations

import re
import socket
import struct
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass

SADP_GROUP = "239.255.255.250"
SADP_PORT = 37020


@dataclass
class ModelInfo:
    ip: str
    mac: str | None
    model: str | None
    firmware: str | None = None
    device_type: str = "unknown"   # camera / recorder / doorbell / unknown
    channels: int | None = None    # recorders: camera inputs, from the model number
    analog_inputs: int | None = None   # recorders: coax camera inputs (SADP)
    ip_capacity: int | None = None     # recorders: max IP cameras it can take (SADP)


def classify_model(model: str | None) -> tuple[str, int | None]:
    """Return (device_type, channels) from a Hikvision-family model number."""
    if not model:
        return "unknown", None
    m = model.strip().upper()
    if re.match(r"^(DS-2(CD|DE|DF|DY|TD|XS|SE|XM|CV)|IPC-|CS-C|CS-H|CS-B|PCI-)", m):
        return "camera", None
    if re.match(r"^DS-K(V|B|D)", m):
        return "doorbell", None
    rec = re.match(r"^I?DS-([789])\d(\d{2})", m)
    if rec:
        return "recorder", int(rec.group(2)) or None
    rec = re.match(r"^(NVR|DVR)-\d(\d{2})", m)  # HiLook: NVR-104 = 4ch, NVR-216 = 16ch
    if rec:
        return "recorder", int(rec.group(2)) or None
    if re.match(r"^(DS-NVR|I?DS-9|NVR-|DVR-)", m):
        return "recorder", None
    return "unknown", None


def _text(root: ET.Element, *names: str) -> str | None:
    for n in names:
        el = root.find(n)
        if el is not None and el.text and el.text.strip():
            return el.text.strip()
    return None


def parse_sadp_reply(data: bytes) -> ModelInfo | None:
    try:
        root = ET.fromstring(data.decode("utf-8", errors="replace").strip())
    except ET.ParseError:
        return None
    if root.tag != "ProbeMatch":
        return None
    ip = _text(root, "IPv4Address")
    if not ip:
        return None
    model = _text(root, "DeviceDescription", "DeviceType")
    mac = _text(root, "MAC")
    if mac:
        mac = mac.upper().replace("-", ":")
    dtype, channels = classify_model(model)
    # Recorders also report analog inputs and IP-camera capacity. These are
    # what the recorder CAN take, not how many cameras are plugged in.
    def num(tag: str) -> int | None:
        v = _text(root, tag)
        return int(v) if v and v.isdigit() else None
    analog, digital = num("AnalogChannelNum"), num("DigitalChannelNum")
    if (analog or digital) and dtype == "unknown":
        dtype = "recorder"
    if dtype != "recorder":
        return ModelInfo(ip=ip, mac=mac, model=model, firmware=_text(root, "SoftwareVersion"),
                         device_type=dtype)
    if channels is None:  # model number didn't say; fall back to what it reports
        channels = analog or digital or None
    return ModelInfo(ip=ip, mac=mac, model=model, firmware=_text(root, "SoftwareVersion"),
                     device_type=dtype, channels=channels,
                     analog_inputs=analog or None, ip_capacity=digital or None)


def recorder_kind(model: str | None, analog_inputs: int | None) -> str:
    """'DVR' (analog/coax cameras) or 'NVR' (IP cameras)."""
    m = (model or "").upper()
    if analog_inputs or re.search(r"-?\d{3,4}(HQHI|HUHI|HGHI|HTHI|HQ|HU|HG)", m) or m.startswith("DVR"):
        return "DVR"
    return "NVR"


def sadp_probe_packet() -> bytes:
    return (f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{str(uuid.uuid4()).upper()}'
            f"</Uuid><Types>inquiry</Types></Probe>").encode()


def sadp_discover(timeout: float = 3.0) -> dict[str, ModelInfo]:
    """ip -> ModelInfo for every device that answers a SADP inquiry."""
    found: dict[str, ModelInfo] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        # Devices reply to the multicast group, so listen on the SADP port.
        # If it's taken (e.g. the Hikvision SADP Tool is open), fall back to
        # any port and catch unicast replies only.
        try:
            sock.bind(("", SADP_PORT))
            mreq = struct.pack("4s4s", socket.inet_aton(SADP_GROUP), socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            sock.bind(("", 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(timeout)
        sock.sendto(sadp_probe_packet(), (SADP_GROUP, SADP_PORT))
        while True:
            data, _ = sock.recvfrom(65535)
            info = parse_sadp_reply(data)
            if info:
                found[info.ip] = info
    except OSError:  # includes socket.timeout
        pass
    finally:
        sock.close()
    return found
