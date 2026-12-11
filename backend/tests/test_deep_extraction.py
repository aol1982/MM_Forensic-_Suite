"""Extracción profunda con servicios y mvt simulados (no requiere dispositivo ni red)."""
import asyncio
import io
import json
import tarfile

from app.deep_extraction import DeepExtraction, DeepExtractionError, disk_requirements, parse_mvt_results
from app.models import DeviceInfo
from test_quick_scan import SHUTDOWN_LOG, FakeIocs


class FakeBackupServices:
    instances = []

    def __init__(self, udid, will_encrypt=False):
        self.udid = udid
        self.will_encrypt = will_encrypt
        self.passwords = []
        self.crash_calls = 0
        FakeBackupServices.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        pass

    async def backup_will_encrypt(self):
        return self.will_encrypt

    async def change_backup_password(self, backup_dir, old="", new=""):
        self.passwords.append((old, new))

    async def create_backup(self, backup_dir, progress):
        for p in (10, 55, 100):
            progress(p)
        target = backup_dir / self.udid
        target.mkdir(parents=True, exist_ok=True)
        return target

    async def crash_entries(self, flush=False):
        self.crash_calls += 1
        if self.crash_calls == 1:
            return []  # línea base: sin sysdiagnose
        return [{"path": "/DiagnosticLogs/sysdiagnose/sysdiagnose_new.tar.gz", "size": 10, "modified": "2026-12-04"}]

    async def pull_crash_file(self, path, dest_dir):
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / "sysdiagnose_new.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = SHUTDOWN_LOG.encode()
            info = tarfile.TarInfo("sysdiagnose/system_logs.logarchive/Extra/shutdown.log")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        dest.write_bytes(buf.getvalue())
        return dest


def fake_mvt(detected: bool):
    calls = []

    async def runner(cmd, env, on_line):
        calls.append((cmd, env))
        if "decrypt-backup" in cmd:
            cmd_path = cmd[cmd.index("-d") + 1]
            from pathlib import Path

            Path(cmd_path).mkdir(parents=True, exist_ok=True)
            on_line("Decrypting backup")
        else:
            from pathlib import Path

            out = Path(cmd[cmd.index("--output") + 1])
            (out / "safari_history.json").write_text("[]")
            (out / "sms.json").write_text("[]")
            if detected:
                (out / "sms_detected.json").write_text(json.dumps([{"url": "https://evil.example", "matched_indicator": "evil.example"}]))
            on_line("Running module SafariHistory")
            on_line("Running module SMS")
            on_line("MVT produced 0 CRITICAL alerts.")
        return 0

    runner.calls = calls
    return runner


def _run(tmp_path, will_encrypt=False, password=None, detected=False):
    FakeBackupServices.instances.clear()
    runner = fake_mvt(detected)

    def factory(udid):
        return FakeBackupServices(udid, will_encrypt=will_encrypt)

    job = DeepExtraction("UDID", tmp_path, factory, password=password, iocs=FakeIocs(), command_runner=runner)
    job.size_settle_seconds = 0
    events = []

    async def progress(report, pct, msg):
        events.append(pct)

    report = asyncio.run(job.run(progress))
    return report, runner, events


def test_deep_with_temporary_password(tmp_path):
    report, runner, events = _run(tmp_path)
    assert report.status == "finished", report.error
    svc = FakeBackupServices.instances[0]
    # contraseña temporal activada y luego retirada (con una conexión nueva)
    calls = [c for inst in FakeBackupServices.instances for c in inst.passwords]
    assert calls[0][0] == "" and calls[0][1]
    assert calls[1] == (calls[0][1], "")
    assert len(FakeBackupServices.instances) >= 2
    # la contraseña solo viaja por variable de entorno al descifrar
    decrypt_cmd, decrypt_env = runner.calls[0]
    assert decrypt_env["MVT_IOS_BACKUP_PASSWORD"] == calls[0][1]
    assert calls[0][1] not in " ".join(decrypt_cmd)
    assert "MVT_IOS_BACKUP_PASSWORD" not in runner.calls[1][1]
    assert report.mvt_modules == ["safari_history", "sms"]
    assert any("roleaccountd" in f.title for f in report.findings)  # shutdown.log del sysdiagnose
    assert len(report.artifacts) == 1
    assert events[-1] == 100 and events == sorted(events)


def test_deep_existing_password_is_not_changed(tmp_path):
    report, runner, _ = _run(tmp_path, will_encrypt=True, password="secreto", detected=True)
    assert report.status == "finished"
    assert all(inst.passwords == [] for inst in FakeBackupServices.instances)
    assert runner.calls[0][1]["MVT_IOS_BACKUP_PASSWORD"] == "secreto"
    assert report.verdict == "critical"
    assert any(f.category == "mvt" and f.severity == "critical" for f in report.findings)
    assert "secreto" not in report.model_dump_json()


def test_deep_existing_password_required(tmp_path):
    report, _, _ = _run(tmp_path, will_encrypt=True, password=None)
    assert report.status == "failed"
    assert "contraseña" in report.error


def test_parse_mvt_results_clean(tmp_path):
    (tmp_path / "a.json").write_text("[]")
    findings, modules = parse_mvt_results(tmp_path)
    assert modules == ["a"] and findings[0].severity == "clean"


def test_disk_requirements():
    dev = DeviceInfo(udid="u", disk_total=64_000_000_000, disk_free=31_000_000_000)
    assert disk_requirements(120_000_000_000, dev) is None
    assert "insuficiente" in disk_requirements(20_000_000_000, dev)


def test_mvt_alert_summary_without_detected_files(tmp_path):
    runner_calls = []

    async def runner(cmd, env, on_line):
        from pathlib import Path

        runner_calls.append(cmd)
        if "decrypt-backup" in cmd:
            Path(cmd[cmd.index("-d") + 1]).mkdir(parents=True, exist_ok=True)
        else:
            out = Path(cmd[cmd.index("--output") + 1])
            (out / "sms.json").write_text("[]")
            on_line("MVT produced 2 HIGH alerts.")
        return 0

    job = DeepExtraction("UDID", tmp_path, lambda u: FakeBackupServices(u), iocs=FakeIocs(), command_runner=runner)
    job.size_settle_seconds = 0
    job.skip_sysdiagnose.set()

    async def progress(*a):
        pass

    report = asyncio.run(job.run(progress))
    assert report.verdict == "critical"
    assert any("alta o crítica" in f.title for f in report.findings)


class FlakyRemoval(FakeBackupServices):
    """Falla al retirar el cifrado las primeras veces (el equipo cierra la conexión)."""
    failures_left = 0

    async def change_backup_password(self, backup_dir, old="", new=""):
        if old and not new and FlakyRemoval.failures_left > 0:
            FlakyRemoval.failures_left -= 1
            raise ConnectionError("Connection was terminated abruptly")
        await super().change_backup_password(backup_dir, old, new)


def _run_flaky(tmp_path, failures):
    FakeBackupServices.instances.clear()
    FlakyRemoval.failures_left = failures
    job = DeepExtraction("UDID", tmp_path, lambda u: FlakyRemoval(u), iocs=FakeIocs(), command_runner=fake_mvt(False))
    job.size_settle_seconds = 0
    job.retry_wait = 0

    async def progress(*a):
        pass

    return asyncio.run(job.run(progress))


def test_removal_is_retried_with_new_connection(tmp_path):
    report = _run_flaky(tmp_path, failures=2)
    restore = next(s for s in report.steps if s.id == "restore")
    assert restore.status == "done"
    assert not any("Contraseña de respaldo temporal" in f.title for f in report.findings)
    assert not report.notes


def test_removal_failure_leaves_the_password_in_the_report(tmp_path):
    report = _run_flaky(tmp_path, failures=99)
    restore = next(s for s in report.steps if s.id == "restore")
    assert restore.status == "error"
    assert any("Contraseña de respaldo temporal" in f.title for f in report.findings)
    assert len([f for f in report.findings if "Contraseña de respaldo temporal" in f.title]) == 1
    assert report.notes and "contraseña" in report.notes[0]


def test_components_only_device_and_sim(tmp_path):
    import asyncio as _a

    class Svc(FakeBackupServices):
        async def sim_values(self):
            return {"lockdown": {}, "mobilegestalt": {}}

    async def progress(*_):
        pass

    job = DeepExtraction("UDID", tmp_path, lambda u: Svc(u), iocs=FakeIocs(),
                         command_runner=fake_mvt(False), components=["device", "sim"])
    report = _a.run(job.run(progress))
    status = {s.id: s.status for s in report.steps}
    assert status["backup"] == "skipped" and status["mvt"] == "skipped" and status["sysdiagnose"] == "skipped"
    assert status["device"] == "done" and status["sim"] == "done"
    assert report.sim is not None


def test_components_mvt_forces_backup(tmp_path):
    job = DeepExtraction("UDID", tmp_path, lambda u: FakeBackupServices(u), iocs=FakeIocs(),
                         command_runner=fake_mvt(False), components=["mvt"])
    assert "backup" in job.components and "analysis" not in job.components


def test_components_empty_rejected(tmp_path):
    import pytest

    with pytest.raises(DeepExtractionError):
        DeepExtraction("UDID", tmp_path, lambda u: FakeBackupServices(u), components=["nada"])


def test_half_rule_and_destination(tmp_path):
    import pytest

    from app.deep_extraction import exceeds_half, needed_bytes, validate_destination
    from app.models import DeviceInfo

    dev = DeviceInfo(udid="U", disk_total=100 * 10**9, disk_free=60 * 10**9)  # usados 40 GB -> 88 GB
    assert needed_bytes(dev) == int(40e9 * 2.2)
    assert exceeds_half(200 * 10**9, dev) is False  # 88 < 100
    assert exceeds_half(150 * 10**9, dev) is True   # 88 > 75
    assert exceeds_half(None, dev) is False
    dest = validate_destination(str(tmp_path / "externo" / "x"))
    assert dest.is_dir()
    with pytest.raises(DeepExtractionError):
        validate_destination("relativa/ruta")


def test_storage_dir_is_used_and_cleanup_sees_it(tmp_path):
    from app.cleanup import list_targets, register_storage_base

    work, ext = tmp_path / "work", tmp_path / "ext"
    job = DeepExtraction("U", work, lambda u: FakeBackupServices(u), iocs=FakeIocs(),
                         command_runner=fake_mvt(False), storage_dir=ext)
    assert str(job.root).startswith(str(ext)) and job.report.output_dir == str(job.root)
    job.root.mkdir(parents=True)
    (job.root / "f").write_text("x")
    register_storage_base(work, ext)
    assert any(t.path == job.root for t in list_targets(work))


def test_decode_step_runs_ileapp_on_decrypted_copy(tmp_path):
    from tests.test_android_deep import fake_leapp

    FakeBackupServices.instances.clear()
    mvt = fake_mvt(False)

    async def runner(cmd, env, on_line):
        code = await mvt(cmd, env, on_line)
        if "decrypt-backup" in cmd:
            from pathlib import Path
            (Path(cmd[cmd.index("-d") + 1]) / "Manifest.db").write_bytes(b"SQLite format 3\x00")
        return code

    calls = []
    job = DeepExtraction("UDID", tmp_path, lambda u: FakeBackupServices(u), password="clave", iocs=FakeIocs(),
                         command_runner=runner, components=["decode", "sysdiagnose"], leapp_runner=fake_leapp(calls))
    job.size_settle_seconds = 0
    assert "backup" in job.components  # la decodificación trabaja sobre la copia descifrada

    async def progress(report, pct, msg):
        pass

    report = asyncio.run(job.run(progress))
    assert report.status == "finished", report.error
    assert {s.id: s.status for s in report.steps}["decode"] == "done"
    tool, input_type, inputs = calls[0]
    assert (tool, input_type) == ("ileapp", "itunes") and inputs == [job.root / "decrypted"]
    assert report.leapp[0].tool == "iLEAPP" and report.decoded[0].records == 7
    assert report.leapp[0].source == "copia de seguridad" and report.leapp[0].report_dir.endswith("iLEAPP_copia")
    # segunda pasada sobre el sysdiagnose obtenido
    assert [(c[0], c[1]) for c in calls] == [("ileapp", "itunes"), ("ileapp", "gz")]
    assert calls[1][2][0].name.endswith(".tar.gz") and report.leapp[1].source == "sysdiagnose"
    assert any(f.category == "decodificacion" for f in report.findings)
    assert "clave" not in report.model_dump_json()


def test_weights_sum_100():
    from app.deep_extraction import STEPS, WEIGHTS
    assert sum(WEIGHTS.values()) == 100 and set(WEIGHTS) == {s for s, _ in STEPS}
