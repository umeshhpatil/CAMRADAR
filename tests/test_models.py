import sqlite3

import pytest

from camradar_agent.discovery import Host
from camradar_agent.models import classify_model, parse_sadp_reply, sadp_probe_packet
from camradar_agent.scoring import assess, summarize


@pytest.mark.parametrize("model,expected", [
    ("DS-2CD1043G0-I", ("camera", None)),
    ("DS-2DE4425IW-DE", ("camera", None)),
    ("IPC-B140H", ("camera", None)),
    ("DS-7608NI-K2", ("recorder", 8)),
    ("DS-7104NI-Q1/M", ("recorder", 4)),
    ("iDS-7216HQHI-M1/S", ("recorder", 16)),
    ("DS-9632NI-I8", ("recorder", 32)),
    ("NVR-104MH-C", ("recorder", 4)),
    ("NVR-216MH-C/16P", ("recorder", 16)),
    ("DS-KV6113-WPE1", ("doorbell", None)),
    ("SOMETHING-ELSE", ("unknown", None)),
    (None, ("unknown", None)),
])
def test_classify_model(model, expected):
    assert classify_model(model) == expected


CAMERA_REPLY = b"""<?xml version="1.0" encoding="UTF-8"?>
<ProbeMatch><Uuid>ABC</Uuid><Types>inquiry</Types>
<DeviceType>139</DeviceType><DeviceDescription>DS-2CD1043G0-I</DeviceDescription>
<DeviceSN>DS-2CD1043G0-I20230101AAWRJ00000000</DeviceSN><CommandPort>8000</CommandPort>
<HttpPort>80</HttpPort><MAC>24-b1-05-0e-32-47</MAC><IPv4Address>192.168.1.51</IPv4Address>
<SoftwareVersion>V5.7.3build 220112</SoftwareVersion><Activated>true</Activated></ProbeMatch>"""

NVR_REPLY = b"""<ProbeMatch><Uuid>X</Uuid><Types>inquiry</Types>
<DeviceDescription>DS-7608NI-K2</DeviceDescription><MAC>44-19-b6-00-00-09</MAC>
<IPv4Address>192.168.1.60</IPv4Address><DigitalChannelNum>8</DigitalChannelNum>
<AnalogChannelNum>0</AnalogChannelNum></ProbeMatch>"""


def test_parse_camera_reply():
    info = parse_sadp_reply(CAMERA_REPLY)
    assert info.ip == "192.168.1.51"
    assert info.mac == "24:B1:05:0E:32:47"
    assert info.model == "DS-2CD1043G0-I"
    assert info.device_type == "camera" and info.channels is None
    assert info.firmware.startswith("V5.7.3")


def test_parse_nvr_reply_uses_reported_channels():
    info = parse_sadp_reply(NVR_REPLY)
    assert info.device_type == "recorder" and info.channels == 8


# Real-world case: hybrid Turbo HD DVR reporting 8 analog inputs + 12 IP capacity.
# The camera inputs are 8 (from the model), not 20.
DVR_REPLY = b"""<ProbeMatch><Uuid>Y</Uuid><Types>inquiry</Types>
<DeviceDescription>iDS-7208HUHI-M1/FA</DeviceDescription><MAC>24-b1-05-0e-32-47</MAC>
<IPv4Address>192.168.1.51</IPv4Address><AnalogChannelNum>8</AnalogChannelNum>
<DigitalChannelNum>12</DigitalChannelNum></ProbeMatch>"""


def test_hybrid_dvr_is_not_counted_as_20_channels():
    info = parse_sadp_reply(DVR_REPLY)
    assert (info.device_type, info.channels, info.analog_inputs, info.ip_capacity) == ("recorder", 8, 8, 12)
    h = Host(ip=info.ip, mac=info.mac, model=info.model, device_type=info.device_type,
             channels=info.channels, analog_inputs=info.analog_inputs, ip_capacity=info.ip_capacity)
    a = assess(h)
    reason = next(r for r in a.reasons if r.startswith("model"))
    assert "DVR recorder: 8 coax camera inputs, room for up to 12 IP cameras" in reason
    assert "capacity, not cameras connected" in reason
    assert summarize([a])["recorder_channels"] == 8


def test_recorder_without_model_digits_falls_back_to_reported():
    info = parse_sadp_reply(b"""<ProbeMatch><DeviceDescription>DS-NVR-PRO</DeviceDescription>
      <IPv4Address>10.0.0.5</IPv4Address><DigitalChannelNum>16</DigitalChannelNum></ProbeMatch>""")
    assert info.device_type == "recorder" and info.channels == 16 and info.ip_capacity == 16


@pytest.mark.parametrize("junk", [b"", b"not xml", b"<Probe><Uuid>x</Uuid></Probe>",
                                  b"<ProbeMatch><Uuid>x</Uuid></ProbeMatch>"])
def test_parse_ignores_junk(junk):
    assert parse_sadp_reply(junk) is None


def test_probe_packet_is_valid_xml():
    assert b"<Types>inquiry</Types>" in sadp_probe_packet()


def test_recorder_counts_in_summary():
    nvr = Host(ip="192.168.1.60", mac="44:19:B6:00:00:09", model="DS-7608NI-K2",
               device_type="recorder", channels=8)
    cam = Host(ip="192.168.1.51", mac="24:B1:05:0E:32:47", model="DS-2CD1043G0-I",
               device_type="camera", rtsp=True)
    a = [assess(nvr), assess(cam)]
    assert all(x.level == "HIGH" for x in a)
    assert any("NVR recorder: 8 camera inputs" in r for r in a[0].reasons)
    s = summarize(a)
    assert s["recorders"] == 1 and s["recorder_channels"] == 8


def test_router_and_own_computer_keep_roles():
    a = assess(Host(ip="192.168.1.1", mac="4C:AE:1C:3C:83:E9", role="router"))
    assert a.role == "router" and a.level is None


def test_old_database_is_upgraded(tmp_path):
    from camradar_server.db import Database
    path = str(tmp_path / "old.db")
    con = sqlite3.connect(path)
    con.executescript("""
      CREATE TABLE scans (id INTEGER PRIMARY KEY, agent_id INTEGER, ts REAL, subnet TEXT,
        devices_found INTEGER, suspected_cameras INTEGER, high INTEGER, medium INTEGER, low INTEGER);
      CREATE TABLE devices (agent_id INTEGER, key TEXT, mac TEXT, ip TEXT, vendor TEXT, hostname TEXT,
        score INTEGER, level TEXT, reasons TEXT, open_ports TEXT, first_seen REAL, last_seen REAL,
        last_scan_id INTEGER, blocked INTEGER DEFAULT 0, label TEXT, PRIMARY KEY (agent_id, key));
    """)
    con.close()
    db = Database(path)
    cols = {r[1] for r in db.query("PRAGMA table_info(devices)")}
    assert {"model", "device_type", "channels", "role"} <= cols
    assert "recorder_channels" in {r[1] for r in db.query("PRAGMA table_info(scans)")}
