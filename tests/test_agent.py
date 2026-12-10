import pytest

from camradar_agent.blocker import Blocker, BlockError, nft_script
from camradar_agent.discovery import Host
from camradar_agent.scoring import assess, summarize
from camradar_agent.vendors import classify_vendor, lookup_vendor


def test_vendor_lookup_seed_list():
    assert "Hikvision" in lookup_vendor("44:19:b6:12:34:56")
    assert lookup_vendor("44-19-B6-12-34-56") is not None


def test_randomized_mac_has_no_vendor():
    # second hex digit 2/6/A/E = locally administered (phones randomize like this)
    assert lookup_vendor("DA:A1:19:00:00:01") is None


def test_classify_vendor():
    assert classify_vendor("Hangzhou Hikvision Digital Technology") == "camera"
    assert classify_vendor("Espressif Inc.") == "mixed"
    assert classify_vendor("Apple, Inc.") == "other"
    assert classify_vendor(None) == "other"


def test_hikvision_with_rtsp_and_onvif_is_high():
    h = Host(ip="192.168.1.42", mac="44:19:B6:00:00:01", open_ports=[80, 554, 8000],
             rtsp=True, onvif=True)
    a = assess(h)
    assert a.level == "HIGH" and a.score == 100


def test_unknown_device_with_rtsp_only_is_medium():
    a = assess(Host(ip="192.168.1.80", mac="00:11:22:33:44:55", open_ports=[554], rtsp=True))
    assert a.level == "MEDIUM"


def test_laptop_is_not_a_camera():
    a = assess(Host(ip="192.168.1.10", mac="00:11:22:33:44:66", open_ports=[]))
    assert a.level is None


def test_iot_chip_with_camera_port_is_low():
    a = assess(Host(ip="192.168.1.90", mac="00:11:22:33:44:77", open_ports=[8000]))
    assert a.level is None  # 15 points alone is below LOW threshold
    a = assess(Host(ip="192.168.1.90", mac="00:11:22:33:44:77", open_ports=[8000],
                    hostname="garage-cam.lan"))
    assert a.level == "LOW"


def test_summary_counts():
    hosts = [
        Host(ip="1.1.1.1", mac="44:19:B6:00:00:01", rtsp=True, onvif=True),
        Host(ip="1.1.1.2", mac="00:11:22:33:44:55", rtsp=True),
        Host(ip="1.1.1.3", mac="00:11:22:33:44:66"),
    ]
    s = summarize([assess(h) for h in hosts])
    assert s == {"devices_found": 3, "suspected_cameras": 2, "high": 1, "medium": 1, "low": 0,
                 "recorders": 0, "recorder_channels": 0}


def test_nft_script_internet_mode():
    s = nft_script("aa:bb:cc:dd:ee:ff", "internet", "eth0")
    assert 'ether saddr AA:BB:CC:DD:EE:FF oifname "eth0" drop' in s
    assert 'comment "camradar:AA:BB:CC:DD:EE:FF"' in s


@pytest.mark.parametrize("mac", ["not-a-mac", "AA:BB:CC:DD:EE", "AA:BB:CC:DD:EE:FF; rm -rf /"])
def test_blocker_rejects_bad_mac(mac):
    with pytest.raises(BlockError):
        Blocker().apply("block", mac)


def test_blocker_rejects_bad_interface():
    with pytest.raises(BlockError):
        nft_script("AA:BB:CC:DD:EE:FF", "internet", 'eth0"; drop')


def test_blocker_refuses_protected_mac():
    b = Blocker(protected_macs={"aa:bb:cc:dd:ee:ff"})
    with pytest.raises(BlockError, match="protected"):
        b.apply("block", "AA:BB:CC:DD:EE:FF")


def test_dry_run_does_not_execute():
    out = Blocker().apply("block", "AA:BB:CC:DD:EE:FF")
    assert out.startswith("[dry-run]")
