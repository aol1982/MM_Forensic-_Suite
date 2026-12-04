"""Escaneo rápido con servicios simulados (no requiere dispositivo ni red)."""
import asyncio
import io
import tarfile
from datetime import datetime, timezone

from app.iocs import IocChecker
from app.quick_scan import QuickScan, analyze_apps, classify_app, crash_process_name
from app.shutdown_log import parse_shutdown_log

SHUTDOWN_LOG = """\
remaining client pid: 120 (/usr/libexec/backboardd)
remaining client pid: 411 (/private/var/db/com.apple.xpc.roleaccountd.staging/roleaccountd)
SIGTERM: [1717000000]
remaining client pid: 88 (/System/Library/PrivateFrameworks/X.framework/xd)
remaining client pid: 912 (/private/var/mobile/Library/odd/helper)
SIGTERM: [1717500000]
"""


class FakeIocs(IocChecker):
    def load(self, update: bool = True) -> None:
        self.loaded, self.count, self.status = True, 3, "3 indicadores cargados"

    def _check(self, method, value):
        bad = {"check_process": {"roleaccountd", "bh"}, "check_app_id": {"com.spy.agent"}}
        return {"value": value, "campaign": "Prueba"} if value in bad.get(method, set()) else None


def _sysdiagnose() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = SHUTDOWN_LOG.encode()
        info = tarfile.TarInfo("sysdiagnose_2026/system_logs.logarchive/Extra/shutdown.log")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class FakeServices:
    def __init__(self, udid):
        self.udid = udid

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        pass

    async def installed_apps(self):
        return {
            "com.whatsapp.WhatsApp": {"SignerIdentity": "Apple iPhone OS Application Signing", "CFBundleDisplayName": "WhatsApp"},
            "com.acme.corp": {"SignerIdentity": "iPhone Distribution: ACME Corp", "ProfileValidated": True},
            "com.spy.agent": {"SignerIdentity": "iPhone Distribution: X"},
            "com.apple.mobilesafari": {"ApplicationType": "System"},
        }

    async def profiles(self):
        return {
            "OrderedIdentifiers": ["com.acme.vpn"],
            "ProfileMetadata": {"com.acme.vpn": {"PayloadDisplayName": "VPN ACME", "PayloadRemovalDisallowed": True}},
            "ProfileManifest": {"com.acme.vpn": {"IsActive": True}},
        }

    async def cloud_configuration(self):
        return {"IsSupervised": False}

    async def crash_entries(self):
        now = datetime.now(timezone.utc).isoformat()
        return [
            {"path": "/bh-2026-11-01-101010.ips", "size": 100, "modified": now},
            {"path": "/SpringBoard-2026-11-02-101010.ips", "size": 100, "modified": now},
            {"path": "/DiagnosticLogs/sysdiagnose/sysdiagnose_2026.tar.gz", "size": 1000, "modified": now},
        ]

    async def read_crash_file(self, path):
        return _sysdiagnose()


def test_classify_app_origins():
    assert classify_app("a", {"SignerIdentity": "Apple iPhone OS Application Signing"}).origin == "app_store"
    assert classify_app("a", {"SignerIdentity": "iPhone Distribution: X"}).origin == "enterprise"
    assert classify_app("a", {"SignerIdentity": "Apple Development: Y"}).origin == "developer"
    assert classify_app("a", {"Entitlements": {"get-task-allow": True}}).origin == "developer"
    assert classify_app("com.apple.x", {}).origin == "system"
    assert classify_app("a", {}).origin == "unknown"


def test_clean_apps_produce_clean_finding():
    _, findings = analyze_apps({"x": {"iTunesMetadata": b"..."}}, FakeIocs())
    assert [f.severity for f in findings] == ["clean"]


def test_crash_process_name():
    assert crash_process_name("/Retired/stagingd-2026-01-01-000000.ips") == "stagingd"
    assert crash_process_name("/log.txt") is None


def test_shutdown_parser():
    a = parse_shutdown_log(SHUTDOWN_LOG)
    assert a.reboots == 2
    assert [e.process for e in a.suspicious] == ["roleaccountd"]
    assert [e.path for e in a.unusual] == ["/private/var/mobile/Library/odd/helper"]


def test_full_quick_scan(tmp_path):
    events = []

    async def progress(report, percent, message):
        events.append(percent)

    scan = QuickScan("UDID", tmp_path, FakeServices, iocs=FakeIocs(), update_iocs=False)
    report = asyncio.run(scan.run(progress))

    assert report.status == "finished"
    assert events[-1] == 100
    assert all(s.status == "done" for s in report.steps)
    titles = " | ".join(f.title for f in report.findings)
    assert "com.spy.agent" in titles                      # app IoC -> crítico
    assert "ACME" in titles                               # app empresarial -> advertencia
    assert "VPN ACME" in titles                           # perfil -> advertencia
    assert "bh" in titles                                 # fallo de proceso IoC -> crítico
    assert "roleaccountd" in titles                       # shutdown.log -> crítico
    assert report.verdict == "critical"
    assert report.summary["critical"] >= 3
    assert len(report.artifacts) == 1                     # sysdiagnose guardado con SHA-256
    assert (tmp_path / "reports" / f"{report.scan_id}.json").exists()
