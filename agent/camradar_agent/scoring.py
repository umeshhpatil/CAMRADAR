"""Turn raw probe results into a camera confidence score and a count."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .discovery import CAMERA_PORTS, Host
from .models import recorder_kind
from .vendors import classify_vendor, lookup_vendor

HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"


@dataclass
class Assessment:
    ip: str
    mac: str | None
    vendor: str | None
    hostname: str | None
    score: int
    level: str | None  # HIGH / MEDIUM / LOW, or None if not a camera
    reasons: list[str]
    open_ports: list[int]
    model: str | None = None
    firmware: str | None = None
    device_type: str = "unknown"
    channels: int | None = None
    analog_inputs: int | None = None
    ip_capacity: int | None = None
    role: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def recorder_description(host) -> str:
    kind = recorder_kind(host.model, host.analog_inputs)
    parts = []
    if host.analog_inputs:
        parts.append(f"{host.analog_inputs} coax camera inputs")
    elif host.channels:
        parts.append(f"{host.channels} camera inputs")
    if host.ip_capacity:
        parts.append(f"room for up to {host.ip_capacity} IP cameras")
    text = f"{kind} recorder"
    if parts:
        text += ": " + ", ".join(parts)
    return text + "; capacity, not cameras connected"


def assess(host: Host) -> Assessment:
    score = 0
    reasons: list[str] = []
    vendor = lookup_vendor(host.mac) if host.mac else None
    kind = classify_vendor(vendor)

    if kind == "camera":
        score += 40
        reasons.append(f"camera brand: {vendor}")
    elif kind == "mixed":
        score += 10
        reasons.append(f"IoT vendor: {vendor}")

    if host.model:
        if host.device_type == "recorder":
            score += 50
            reasons.append(f"model {host.model} ({recorder_description(host)})")
        elif host.device_type in ("camera", "doorbell"):
            score += 50
            what = "camera" if host.device_type == "camera" else "video doorbell/intercom"
            reasons.append(f"model {host.model} ({what})")
        else:
            score += 25
            reasons.append(f"Hikvision-family device, model {host.model}")

    if host.onvif:
        score += 45
        reasons.append("answers ONVIF video discovery")
    if host.rtsp:
        score += 40
        reasons.append("RTSP streaming server responds")

    cam_ports = [p for p in host.open_ports if p in CAMERA_PORTS]
    if cam_ports and not host.rtsp:
        score += 15
        reasons.append("camera ports open: " + ", ".join(map(str, cam_ports)))

    if host.http_hits:
        score += 30
        reasons.append("web page mentions: " + ", ".join(host.http_hits[:4]))

    name = (host.hostname or "").lower()
    if any(k in name for k in ("cam", "ipc", "nvr", "dvr", "doorbell")):
        score += 15
        reasons.append(f"hostname looks like a camera: {host.hostname}")

    score = min(score, 100)
    level = HIGH if score >= 70 else MEDIUM if score >= 40 else LOW if score >= 20 else None
    return Assessment(host.ip, host.mac, vendor, host.hostname, score, level,
                      reasons, sorted(host.open_ports), host.model, host.firmware,
                      host.device_type, host.channels, host.analog_inputs,
                      host.ip_capacity, host.role)


def summarize(assessments: list[Assessment]) -> dict:
    cams = [a for a in assessments if a.level]
    return {
        "devices_found": len(assessments),
        "suspected_cameras": len(cams),
        "high": sum(a.level == HIGH for a in cams),
        "medium": sum(a.level == MEDIUM for a in cams),
        "low": sum(a.level == LOW for a in cams),
        "recorders": sum(a.device_type == "recorder" for a in cams),
        # Cameras wired into an NVR/DVR don't appear on the network themselves.
        "recorder_channels": sum(a.channels or 0 for a in cams if a.device_type == "recorder"),
    }
