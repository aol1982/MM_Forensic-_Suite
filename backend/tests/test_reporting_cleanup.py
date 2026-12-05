import hashlib
import json

from app.cleanup import list_targets, secure_delete
from app.models import AppRecord, DeviceInfo, Finding, ScanReport, StepStatus
from app.reporting import export_report


def _report() -> ScanReport:
    return ScanReport(
        scan_id="abc123",
        udid="00008030-000518E401E8C02E",
        device=DeviceInfo(udid="00008030-000518E401E8C02E", device_class="iPad", product_type="iPad12,1",
                          marketing_name="iPad (9.ª generación)", os_name="iPadOS", os_version="27.2.1",
                          build_version="24B156", device_name="iPad de prueba"),
        started_at="2026-12-04T20:00:00+00:00",
        finished_at="2026-12-04T20:01:00+00:00",
        status="finished",
        ioc_status="11494 indicadores cargados",
        steps=[StepStatus(id="apps", label="Aplicaciones instaladas", status="done", detail="35 apps")],
        findings=[
            Finding(severity="critical", category="apps", title="App con IoC: com.spy.agent",
                    detail="Coincide con un indicador… «Pegasus» — prueba ✓", evidence={"bundle_id": "com.spy.agent"}),
            Finding(severity="clean", category="profiles", title="Sin perfiles", detail="Nada <raro> & limpio"),
        ],
        apps=[AppRecord(bundle_id="com.whatsapp.WhatsApp", name="WhatsApp", origin="app_store",
                        signer="Apple iPhone OS Application Signing")],
        artifacts={"/tmp/sysdiagnose.tar.gz": "f" * 64},
    )


def test_export_pdf_json_and_manifest(tmp_path):
    result = export_report(_report(), tmp_path, examiner="Perito Uno", case_number="EXP-2026-01", notes="Prueba")
    files = result["files"]
    pdf = files["pdf"]["path"]
    js = files["json"]["path"]

    with open(pdf, "rb") as fh:
        data = fh.read()
    assert data.startswith(b"%PDF") and len(data) > 2000
    assert hashlib.sha256(data).hexdigest() == files["pdf"]["sha256"]

    doc = json.loads(open(js, encoding="utf-8").read())
    assert doc["examination"]["case_number"] == "EXP-2026-01"
    assert doc["report"]["verdict"] == "critical"

    manifest = open(files["manifest"]["path"], encoding="utf-8").read().splitlines()
    assert manifest[0].startswith(files["json"]["sha256"]) and manifest[0].endswith(".json")
    assert manifest[1].startswith(files["pdf"]["sha256"]) and manifest[1].endswith(".pdf")


def test_secure_delete_removes_everything(tmp_path):
    target = tmp_path / "deep" / "scan1"
    (target / "decrypted" / "aa").mkdir(parents=True)
    (target / "decrypted" / "aa" / "file.db").write_bytes(b"secreto" * 50000)
    (target / "backup.bin").write_bytes(b"x" * 1000)
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "scan1.json").write_text("{}")

    found = list_targets(tmp_path)
    assert [t.scan_id for t in found] == ["scan1"] and found[0].files == 2

    events = []
    result = secure_delete(target, lambda d, t, m: events.append((d, t)))
    assert not target.exists()
    assert result["files"] == 2 and not result["errors"]
    assert events[-1][0] == events[-1][1]
    assert (tmp_path / "reports" / "scan1.json").exists()  # los informes no se borran
