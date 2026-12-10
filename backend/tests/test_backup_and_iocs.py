"""Inventario de indicadores, lector de la copia descifrada, análisis adicional e informe."""
import asyncio
import json
import plistlib
import sqlite3

import pytest

from app.advanced import analyze_backup
from app.backup_reader import BackupReader, BackupReaderError, list_mvt_results, read_mvt_module
from app.deep_extraction import DeepExtraction
from app.ioc_sources import describe_stix_file, scan_sources, summarize
from app.reporting import build_pdf, export_report
from test_deep_extraction import FakeBackupServices, fake_mvt
from test_quick_scan import FakeIocs


def _stix(path, indicators):
    objects = [{"type": "malware", "name": "Pegasus"}]
    objects += [{"type": "indicator", "pattern": p} for p in indicators]
    path.write_text(json.dumps({"type": "bundle", "objects": objects}))


def test_scan_sources_describes_stix_files(tmp_path):
    _stix(tmp_path / "pegasus.stix2", ["[domain-name:value='evil.example']", "[file:name='bh']",
                                        "[domain-name:value='bad.example']"])
    (tmp_path / "notas.json").write_text('{"hola": 1}')  # no es STIX: se ignora
    sources = scan_sources(folders=[tmp_path])
    assert len(sources) == 1
    src = sources[0]
    assert src.name == "pegasus.stix2" and src.indicators == 3
    assert src.types == {"domain-name": 2, "file": 1} and src.campaigns == ["Pegasus"]
    assert len(src.sha256) == 64
    assert "3 indicadores en 1 fichero" in summarize(sources)
    assert describe_stix_file(tmp_path / "notas.json") is None


def test_summarize_without_sources():
    assert "Sin indicadores" in summarize([])


@pytest.fixture
def backup(tmp_path):
    root = tmp_path / "decrypted"
    root.mkdir()
    conn = sqlite3.connect(root / "Manifest.db")
    conn.execute("create table Files(fileID text, domain text, relativePath text, flags int, file blob)")
    conn.executemany("insert into Files values(?,?,?,?,NULL)", [
        ("aa11bb22cc33", "HomeDomain", "Library/SMS/sms.db", 1),
        ("bb22cc33dd44", "AppDomain-com.opa334.TrollStore", "Library/x", 1),
        ("cc33dd44ee55", "HomeDomain", "Library/Prefs.plist", 1),
        ("dd44ee55ff66", "HomeDomain", "Library", 2),
    ])
    conn.commit()
    conn.close()
    (root / "aa").mkdir()
    db = sqlite3.connect(root / "aa" / "aa11bb22cc33")
    db.execute("create table message(ROWID integer, text text, data blob)")
    db.execute("insert into message values(1, 'hola', x'0102')")
    db.commit()
    db.close()
    (root / "cc").mkdir()
    (root / "cc" / "cc33dd44ee55").write_bytes(plistlib.dumps({"Nombre": "iPad", "Valor": 3}, fmt=plistlib.FMT_BINARY))
    results = tmp_path / "mvt_results"
    results.mkdir()
    return root, results


def test_reader_lists_and_reads(backup):
    root, _ = backup
    reader = BackupReader(root)
    assert reader.stats() == {"files": 3, "domains": 2}
    assert {d["domain"] for d in reader.domains()} == {"HomeDomain", "AppDomain-com.opa334.TrollStore"}
    page = reader.files(domain="HomeDomain", query="SMS")
    assert page["total"] == 1 and page["items"][0]["path"] == "Library/SMS/sms.db"
    assert reader.quick_views()[0]["label"].startswith("Mensajes")

    info = reader.info("aa11bb22cc33")
    assert info["kind"] == "sqlite" and info["tables"] == [{"name": "message", "rows": 1}]
    rows = reader.sqlite_rows("aa11bb22cc33", "message")
    assert rows["rows"][0][:2] == [1, "hola"] and rows["rows"][0][2].startswith("<2 bytes")
    assert reader.info("cc33dd44ee55")["plist"] == {"Nombre": "iPad", "Valor": 3}


def test_reader_rejects_unsafe_input(backup):
    root, _ = backup
    reader = BackupReader(root)
    for bad in ("../../etc/passwd", "aa/../../x", "zz", ""):
        with pytest.raises(BackupReaderError):
            reader.file_path(bad)
    with pytest.raises(BackupReaderError):
        reader.sqlite_rows("aa11bb22cc33", 'message"; DROP TABLE message; --')
    with pytest.raises(BackupReaderError):
        reader.info(None, "../Manifest.db")
    with pytest.raises(BackupReaderError):
        BackupReader(root / "no_existe")


def test_reader_does_not_modify_files(backup):
    root, _ = backup
    path = root / "aa" / "aa11bb22cc33"
    before = path.read_bytes()
    BackupReader(root).sqlite_rows("aa11bb22cc33", "message")
    assert path.read_bytes() == before
    assert not list(root.glob("**/*-journal")) and not list(root.glob("**/*-wal"))


def test_mvt_results_listing(backup):
    _, results = backup
    (results / "sms.json").write_text(json.dumps([{"text": "a"}, {"text": "b", "x": 1}]))
    (results / "sms_detected.json").write_text(json.dumps([{"text": "b"}]))
    assert list_mvt_results(results) == [{"module": "sms", "records": 2, "detected": 1}]
    page = read_mvt_module(results, "sms")
    assert page["columns"] == ["text", "x"] and page["total"] == 2
    with pytest.raises(BackupReaderError):
        read_mvt_module(results, "../etc")


def test_advanced_analysis_flags_jailbreak_and_permissions(backup):
    root, results = backup
    (results / "tcc.json").write_text(json.dumps([
        {"service": "kTCCServiceAccessibility", "client": "com.evil.app", "auth_value": "allowed"},
        {"service": "kTCCServiceMicrophone", "client": "net.whatsapp.WhatsApp", "auth_value": 2},
        {"service": "kTCCServiceCamera", "client": "com.apple.camera", "auth_value": 2},
        {"service": "kTCCServiceAccessibility", "client": "com.other", "auth_value": "denied"},
    ]))
    findings = analyze_backup(root, results)
    by_title = {f.title: f for f in findings}
    jb = by_title["Posibles rastros de jailbreak o de instaladores de apps no firmadas"]
    assert jb.severity == "warning" and "TrollStore" in jb.evidence
    risky = by_title["Apps con permisos poco habituales en iOS"]
    assert list(risky.evidence.values()) == [["com.evil.app"]]
    granted = by_title["Permisos sensibles concedidos a apps de terceros"]
    assert granted.severity == "info" and granted.evidence == {"Micrófono": ["net.whatsapp.WhatsApp"]}


def test_advanced_analysis_clean_backup(tmp_path):
    root = tmp_path / "decrypted"
    root.mkdir()
    conn = sqlite3.connect(root / "Manifest.db")
    conn.execute("create table Files(fileID text, domain text, relativePath text, flags int, file blob)")
    conn.execute("insert into Files values('aa11bb22cc33','HomeDomain','Library/x',1,NULL)")
    conn.commit()
    conn.close()
    findings = analyze_backup(root, tmp_path / "nada")
    assert any(f.severity == "clean" and f.category == "integrity" for f in findings)
    assert not any(f.severity in ("warning", "critical") for f in findings)


class IocsWithSources(FakeIocs):
    def __init__(self, sources, note):
        super().__init__()
        self.sources, self.update_note = sources, note


def _deep(tmp_path, iocs):
    runner = fake_mvt(False)
    job = DeepExtraction("UDID", tmp_path, lambda u: FakeBackupServices(u), iocs=iocs, command_runner=runner)
    job.size_settle_seconds = 0
    job.skip_sysdiagnose.set()

    async def progress(*a):
        pass

    return asyncio.run(job.run(progress))


def test_deep_records_indicator_sources(tmp_path):
    _stix(tmp_path / "pegasus.stix2", ["[domain-name:value='evil.example']"])
    sources = scan_sources(folders=[tmp_path])
    report = _deep(tmp_path / "w", IocsWithSources(sources, "Indicadores actualizados desde el repositorio público de mvt"))
    assert report.status == "finished"
    assert [s.name for s in report.ioc_sources] == ["pegasus.stix2"]
    assert "1 indicadores" in report.ioc_status and report.ioc_update.startswith("Indicadores actualizados")
    assert not any(f.category == "iocs" and f.severity == "warning" for f in report.findings)
    assert [s.id for s in report.steps][0] == "iocs" and report.steps[0].status == "done"


def test_deep_warns_without_indicators(tmp_path, monkeypatch):
    monkeypatch.setattr("app.deep_extraction.scan_sources", lambda *a, **k: [])
    report = _deep(tmp_path, IocsWithSources([], ""))
    assert any(f.category == "iocs" and f.severity == "warning" for f in report.findings)
    assert report.steps[0].status == "error"


def test_report_lists_indicators(tmp_path):
    _stix(tmp_path / "pegasus.stix2", ["[domain-name:value='evil.example']"])
    report = _deep(tmp_path / "w", IocsWithSources(scan_sources(folders=[tmp_path]), "ok"))
    result = export_report(report, tmp_path / "out", examiner="Perito", case_number="C-1")
    data = json.loads(open(result["files"]["json"]["path"], encoding="utf-8").read())
    assert data["report"]["ioc_sources"][0]["name"] == "pegasus.stix2"
    assert data["report"]["ioc_sources"][0]["sha256"] == report.ioc_sources[0].sha256
    pdf = open(result["files"]["pdf"]["path"], "rb").read()
    assert pdf.startswith(b"%PDF") and len(pdf) > 2000


def test_network_history(tmp_path):
    import hashlib
    import sqlite3

    from app.advanced import network_history
    from app.backup_reader import BackupReader

    root = tmp_path / "dec"
    fid = "ab" + "c" * 38
    (root / "ab").mkdir(parents=True)
    db = sqlite3.connect(root / "ab" / fid)
    db.executescript("""
    CREATE TABLE ZPROCESS(Z_PK INTEGER PRIMARY KEY, ZPROCNAME TEXT, ZBUNDLENAME TEXT, ZFIRSTTIMESTAMP REAL, ZTIMESTAMP REAL);
    CREATE TABLE ZLIVEUSAGE(Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INT, ZWIFIIN REAL, ZWIFIOUT REAL, ZWWANIN REAL, ZWWANOUT REAL);
    INSERT INTO ZPROCESS VALUES (1,'Safari','com.apple.mobilesafari',700000000,760000000),(2,'x','com.x',700000000,700000001);
    INSERT INTO ZLIVEUSAGE VALUES (1,1,100,50,10,5),(2,1,10,0,0,0),(3,2,1,1,1,1);
    """)
    db.commit()
    db.close()
    m = sqlite3.connect(root / "Manifest.db")
    m.execute("CREATE TABLE Files(fileID TEXT, domain TEXT, relativePath TEXT, flags INT, file BLOB)")
    m.execute("INSERT INTO Files VALUES (?,?,?,?,NULL)", (fid, "WirelessDomain", "Library/Databases/DataUsage.sqlite", 1))
    m.commit()
    m.close()
    found = network_history(BackupReader(root), tmp_path / "out")
    assert "2 procesos" in found[0].title
    top = found[0].evidence["mayor_uso"][0]
    assert "Wi-Fi 160 B" in top and "celular 15 B" in top
    assert hashlib.sha256((tmp_path / "out" / "historial_uso_de_red.csv").read_bytes()).hexdigest() == found[0].evidence["sha256"]
