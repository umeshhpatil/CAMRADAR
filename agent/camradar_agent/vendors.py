"""MAC vendor lookup and camera-brand classification.

Two sources:
  1. A small built-in seed list of OUI prefixes for well-known camera makers.
  2. The full IEEE OUI registry (optional, much more complete). Download it with
     `python -m camradar_agent update-oui`, which saves oui.csv next to this file.

Vendor names are then matched against keyword lists to decide whether the maker
sells mostly cameras (strong signal) or makes cameras among many other things
(weak signal).
"""

from __future__ import annotations

import csv
import os
import urllib.request
from functools import lru_cache

OUI_CSV_PATH = os.path.join(os.path.dirname(__file__), "oui.csv")
IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Seed list. Not exhaustive: these vendors own many more prefixes.
# Run `update-oui` for full coverage.
SEED_OUIS = {
    "44:19:B6": "Hangzhou Hikvision Digital Technology",
    "28:57:BE": "Hangzhou Hikvision Digital Technology",
    "C0:56:E3": "Hangzhou Hikvision Digital Technology",
    "BC:AD:28": "Hangzhou Hikvision Digital Technology",
    "4C:BD:8F": "Hangzhou Hikvision Digital Technology",
    "3C:EF:8C": "Zhejiang Dahua Technology",
    "90:02:A9": "Zhejiang Dahua Technology",
    "E0:50:8B": "Zhejiang Dahua Technology",
    "00:40:8C": "Axis Communications",
    "AC:CC:8E": "Axis Communications",
    "B8:A4:4F": "Axis Communications",
    "2C:AA:8E": "Wyze Labs",
    "7C:78:B2": "Wyze Labs",
    "EC:71:DB": "Reolink Innovation",
}

# Makers whose network devices are almost always cameras / NVRs / doorbells.
CAMERA_BRANDS = [
    "hikvision", "dahua", "axis communications", "hanwha", "samsung techwin",
    "uniview", "zhejiang uniview", "vivotek", "reolink", "wyze", "amcrest",
    "foscam", "arlo", "lorex", "swann", "geovision", "mobotix", "avigilon",
    "bosch security", "pelco", "hangzhou ezviz", "ezviz", "annke", "tiandy",
    "milesight", "ubiquiti",  # ubiquiti is mixed, but UniFi Protect is common
    "ring llc", "blink", "eufy", "imou", "yi technology", "kami", "tapo",
]

# Makers of generic IoT chips/modules or many device types: weak evidence.
MIXED_BRANDS = [
    "tuya", "espressif", "xiaomi", "tp-link", "realtek", "hisilicon",
    "ingenic", "fn-link", "shenzhen", "beken", "anker", "google", "amazon",
]


def normalize_mac(mac: str) -> str:
    mac = mac.strip().upper().replace("-", ":")
    return mac


def oui_of(mac: str) -> str:
    return normalize_mac(mac)[:8]


@lru_cache(maxsize=1)
def _load_ieee() -> dict[str, str]:
    table: dict[str, str] = {}
    if not os.path.exists(OUI_CSV_PATH):
        return table
    with open(OUI_CSV_PATH, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        next(reader, None)  # header: Registry,Assignment,Organization Name,...
        for row in reader:
            if len(row) < 3 or len(row[1]) != 6:
                continue
            a = row[1].upper()
            table[f"{a[0:2]}:{a[2:4]}:{a[4:6]}"] = row[2].strip()
    return table


def lookup_vendor(mac: str) -> str | None:
    prefix = oui_of(mac)
    # Locally administered (randomized) MACs have no real vendor.
    try:
        if int(prefix[:2], 16) & 0x02:
            return None
    except ValueError:
        return None
    return _load_ieee().get(prefix) or SEED_OUIS.get(prefix)


def classify_vendor(vendor: str | None) -> str:
    """Return 'camera', 'mixed' or 'other'."""
    if not vendor:
        return "other"
    v = vendor.lower()
    if any(k in v for k in CAMERA_BRANDS):
        return "camera"
    if any(k in v for k in MIXED_BRANDS):
        return "mixed"
    return "other"


def update_oui_file(url: str = IEEE_OUI_URL, path: str = OUI_CSV_PATH) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": "camradar-agent"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    with open(path, "wb") as f:
        f.write(data)
    _load_ieee.cache_clear()
    return len(_load_ieee())
