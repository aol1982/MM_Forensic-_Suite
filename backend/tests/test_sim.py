import asyncio

from app.models import DeviceInfo
from app.sim_scanner import (
    SimHistory, SimScan, analyze_sim, compare_with_previous, luhn_ok, parse_sim, snapshot,
)

IMEI_OK = "490154203237518"
ICCID_OK = "8952140061234567893"


def _luhn_fix(base: str) -> str:
    for d in range(10):
        if luhn_ok(base + str(d)):
            return base + str(d)
    raise AssertionError


def test_luhn():
    assert luhn_ok(IMEI_OK)
    assert not luhn_ok("490154203237519")
    assert not luhn_ok("12ab")


def test_parse_physical_and_esim():
    iccid = _luhn_fix("895214006123456789")
    values = {
        "InternationalMobileEquipmentIdentity": IMEI_OK,
        "BasebandVersion": "5.00.01",
        "SIMStatus": "kCTSIMSupportSIMStatusReady",
        "CarrierBundleInfoArray": [
            {"CFBundleIdentifier": "com.apple.Claro_hn", "MCC": "708", "MNC": "001",
             "IntegratedCircuitCardIdentity": iccid, "IMSI": "708001234567890"},
            {"CFBundleIdentifier": "com.apple.Tigo", "Kind": "eSIM", "MCC": "708", "MNC": "002"},
        ],
    }
    info = parse_sim(values, {"CellularTelephonyCapability": True})
    assert info.has_cellular is True
    assert info.imei == IMEI_OK
    assert len(info.lines) == 2
    assert info.lines[0].iccid == iccid and info.lines[0].carrier == "Claro hn"
    assert info.lines[1].kind == "esim"
    assert not [f for f in analyze_sim(info, {}) if f.severity == "warning"]


def test_wifi_only_has_no_cellular():
    info = parse_sim({}, {}, "iPad12,1")
    assert info.has_cellular is False
    f = analyze_sim(info, {}, "iPad12,1")
    assert any("no expone módem" in x.title for x in f)


def test_invalid_imei_and_imsi_mismatch():
    info = parse_sim({"InternationalMobileEquipmentIdentity": "123456789012345",
                      "CarrierBundleInfoArray": [{"CFBundleIdentifier": "com.apple.X", "MCC": "708",
                                                  "IMSI": "310150123456789"}]})
    titles = " | ".join(f.title for f in analyze_sim(info, {}))
    assert "IMEI con formato" in titles and "IMSI no coincide" in titles


def test_cellular_profile_flagged():
    info = parse_sim({"BasebandVersion": "1"})
    profiles = {"ProfileMetadata": {"x.apn": {"PayloadDisplayName": "APN Datos", "PayloadOrganization": "Z"}}}
    assert any("red celular" in f.title for f in analyze_sim(info, profiles))


def test_history_changes_detected():
    a = parse_sim({"InternationalMobileEquipmentIdentity": IMEI_OK,
                   "CarrierBundleInfoArray": [{"CFBundleIdentifier": "c.A", "IntegratedCircuitCardIdentity": ICCID_OK}]})
    b = parse_sim({"InternationalMobileEquipmentIdentity": IMEI_OK,
                   "CarrierBundleInfoArray": [{"CFBundleIdentifier": "c.B", "IntegratedCircuitCardIdentity": "8952140061234567000"}]})
    same = compare_with_previous(snapshot(a), snapshot(a))
    assert same[0].severity == "clean"
    diff = compare_with_previous(snapshot(b), snapshot(a))
    assert any("Cambió la SIM" in f.title for f in diff)
    assert "8952140061234567893" not in str(snapshot(a))  # nunca se guarda completo


class FakeSvc:
    def __init__(self, udid):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        pass

    async def sim_values(self):
        return {"lockdown": {"InternationalMobileEquipmentIdentity": IMEI_OK, "BasebandVersion": "1",
                             "IntegratedCircuitCardIdentity": ICCID_OK}, "mobilegestalt": {}}

    async def profiles(self):
        return {"ProfileMetadata": {}}


def test_scan_twice_uses_history(tmp_path):
    async def progress(*_):
        pass

    dev = DeviceInfo(udid="U1", connection="usb", trust_state="trusted")
    first = asyncio.run(SimScan("U1", tmp_path, FakeSvc, device=dev).run(progress))
    assert first.status == "finished" and first.kind == "sim"
    assert any("Primera auditoría" in f.title for f in first.findings)
    second = asyncio.run(SimScan("U1", tmp_path, FakeSvc, device=dev).run(progress))
    assert any(f.severity == "clean" for f in second.findings)
    assert len(SimHistory(tmp_path).load("U1")) == 2


def _ipv4_frame(src, dst, proto, sport, dport):
    import socket
    import struct

    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + struct.pack("!HH", sport, dport) + b"\x00" * 16


def test_traffic_parse_and_summary():
    from app.traffic_scanner import parse_frame, summarize

    p = parse_frame(_ipv4_frame("10.0.0.5", "93.184.216.34", 6, 50000, 443))
    assert p["dst"] == "93.184.216.34" and p["dport"] == 443 and p["proto"] == "tcp"
    assert parse_frame(b"\x00" * 10) is None
    p["app"], p["ts"] = "Safari", 1.0
    q = dict(p, dst="10.0.0.5", src="93.184.216.34", sport=443, dport=50000, ts=2.0)
    flows = summarize([p, q, dict(p, dst="192.168.1.9", ts=3.0)])
    assert list(flows) == ["93.184.216.34"] and flows["93.184.216.34"]["packets"] == 2


def test_traffic_scan_requires_authorization(tmp_path):
    from app.traffic_scanner import TrafficScan

    class Svc:
        def __init__(self, u):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        async def capture_packets(self, seconds, tick):
            yield _ipv4_frame("10.0.0.5", "93.184.216.34", 6, 5, 8080), "Mail"

    async def progress(*_):
        pass

    r = asyncio.run(TrafficScan("U", tmp_path, Svc, authorized=False).run(progress))
    assert r.status == "failed"
    r = asyncio.run(TrafficScan("U", tmp_path, Svc, authorized=True).run(progress))
    assert r.status == "finished"
    assert any("1 dirección" in f.title for f in r.findings) and any("poco habituales" in f.title for f in r.findings)
