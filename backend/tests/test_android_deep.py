import asyncio
import csv

import pytest

from app.adb_client import AdbResult, validate_pull, validate_serial
from app.android_deep import AndroidDeepError, AndroidDeepExtraction, needed_bytes, parse_df_used
from tests.test_android import FakeClient, FakeIocs

DF = "Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/fuse  115000000 2000000 113000000   2% /storage/emulated\n"


class DeepClient(FakeClient):
    def __init__(self, root_ok=False):
        super().__init__()
        self.pulls = []
        self.root_ok = root_ok

    async def shell(self, serial, *args, timeout=None):
        if args[:2] == ("ls", "-1"):
            return AdbResult(0, "Android\nDCIM\nDownload\n")
        if args[0] == "df":
            return AdbResult(0, DF)
        if args[:3] == ("pm", "list", "packages") and "-3" in args and "-f" in args:
            return AdbResult(0, "package:/data/app/~~a==/com.whatsapp-1/base.apk=com.whatsapp  installer=com.android.vending\n")
        return await super().shell(serial, *args, timeout=timeout)

    async def pull(self, serial, remote, local, timeout=0):
        validate_serial(serial)
        validate_pull(remote)
        self.pulls.append(remote)
        if remote.endswith(".apk"):
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(b"apk")
        else:
            local.mkdir(parents=True, exist_ok=True)
            (local / "archivo.jpg").write_bytes(b"jpg-" + remote.encode())
        return AdbResult(0, "1 file pulled")

    async def bugreport(self, serial, dest_zip, timeout=0):
        dest_zip.parent.mkdir(parents=True, exist_ok=True)
        dest_zip.write_bytes(b"PK")
        return AdbResult(0, "")

    async def root_id(self, serial):
        return "uid=0(root)" if self.root_ok else None


async def _noop(*a):
    pass


def run(job):
    return asyncio.run(job.run(_noop))


def test_parse_df_and_need():
    assert parse_df_used(DF) == 2000000 * 1024
    assert needed_bytes(1000, ["analysis"]) == 0
    assert needed_bytes(1000, ["storage"]) == 1100


def test_requires_authorization(tmp_path):
    with pytest.raises(AndroidDeepError):
        AndroidDeepExtraction("ABC123", tmp_path, DeepClient(), components=["storage"])
    with pytest.raises(AndroidDeepError):
        AndroidDeepExtraction("ABC123", tmp_path, DeepClient(), components=["chats"], authorized=True)
    with pytest.raises(AndroidDeepError):
        AndroidDeepExtraction("ABC123", tmp_path, DeepClient(), components=["nada"], authorized=True)


def test_full_extraction(tmp_path, monkeypatch):
    import app.android_deep as mod
    monkeypatch.setattr(mod.AndroidScan, "__init__", _patched_scan_init(mod.AndroidScan.__init__))
    client = DeepClient()
    dest = tmp_path / "externo"
    calls = []
    job = AndroidDeepExtraction("ABC123", tmp_path / "trabajo", client, authorized=True, chats_authorized=True,
                                storage_dir=dest, device_meta={"manufacturer": "samsung", "model": "SM-S918B"},
                                leapp_runner=fake_leapp(calls))
    rep = run(job)
    assert rep.status == "finished", rep.error
    assert rep.kind == "android_deep"
    assert rep.device.marketing_name == "Samsung SM-S918B"
    states = {s.id: s.status for s in rep.steps}
    assert states["analysis"] == "done" and states["bugreport"] == "done" and states["storage"] == "done"
    assert states["apks"] == "done" and states["chats"] == "skipped" and states["hashes"] == "done"
    assert states["decode"] == "done" and rep.leapp[0].tool == "ALEAPP" and rep.decoded[0].records == 7
    assert calls == [("aleapp", "fs", [dest / "android_deep" / rep.scan_id / "evidencia"])]
    # Android/data no se toca; solo Android/media
    assert "/sdcard/Android/media" in client.pulls and "/sdcard/Android" not in client.pulls
    assert "/sdcard/DCIM" in client.pulls
    root = dest / "android_deep" / rep.scan_id
    rows = list(csv.DictReader(open(root / "hashes.csv", encoding="utf-8")))
    paths = {r["ruta"] for r in rows}
    assert "evidencia/apks/com.whatsapp.apk" in paths
    assert any(p.startswith("evidencia/bugreport/bugreport-") for p in paths)
    assert not any(p.startswith("decodificacion/") for p in paths)  # las huellas son de la evidencia
    assert all(len(r["sha256"]) == 64 for r in rows)
    assert (tmp_path / "trabajo" / "reports" / f"{rep.scan_id}.json").exists()


def test_selected_components_only(tmp_path, monkeypatch):
    client = DeepClient()
    job = AndroidDeepExtraction("ABC123", tmp_path, client, components=["apks"], authorized=True)
    rep = run(job)
    states = {s.id: s.status for s in rep.steps}
    assert states == {"analysis": "skipped", "bugreport": "skipped", "storage": "skipped",
                      "apks": "done", "chats": "skipped", "hashes": "done", "decode": "skipped"}
    assert all(p.endswith(".apk") for p in client.pulls)


def fake_leapp(calls, fail=None):
    from app.leapp import LeappOutcome
    from app.models import DecodedArtifact, LeappRun

    async def runner(tool, input_type, inputs, out_base, on_progress=None, folder=None, source=None):
        calls.append((tool, input_type, inputs))
        if fail:
            raise fail
        if on_progress:
            on_progress(1.0, "fin")
        name = {"ileapp": "iLEAPP", "aleapp": "ALEAPP"}[tool]
        rep = out_base / (folder or name)
        rep.mkdir(parents=True)
        (rep / "index.html").write_text("x")
        return LeappOutcome(
            run=LeappRun(tool=name, version="2026.5.0", input_type=input_type, source=source, report_dir=str(rep),
                         index_html=str(rep / "index.html"), artifacts=1, records=7, modules_total=10,
                         modules_with_data=1, sums_file=str(rep / "SHA256SUMS.txt"), sums_sha256="a" * 64),
            decoded=[DecodedArtifact(tool=name, category="Chats", name="WhatsApp - Mensajes", records=7)],
            artifacts={str(rep / "SHA256SUMS.txt"): "a" * 64})
    return runner


def test_decode_unavailable_or_failed(tmp_path):
    from app.leapp import LeappError, LeappUnavailable
    job = AndroidDeepExtraction("ABC123", tmp_path / "a", DeepClient(), components=["apks", "decode"], authorized=True,
                                leapp_runner=fake_leapp([], LeappUnavailable("ALEAPP no está incluido")))
    rep = run(job)
    assert rep.status == "finished" and {s.id: s.status for s in rep.steps}["decode"] == "skipped"
    job = AndroidDeepExtraction("ABC123", tmp_path / "b", DeepClient(), components=["apks", "decode"], authorized=True,
                                leapp_runner=fake_leapp([], LeappError("falló")))
    rep = run(job)
    assert rep.status == "finished" and {s.id: s.status for s in rep.steps}["decode"] == "error"
    assert any(f.category == "decodificacion" and f.severity == "warning" for f in rep.findings)


def _patched_scan_init(orig):
    def init(self, *a, **kw):
        kw["update_iocs"] = False
        orig(self, *a, **kw)
        self.iocs = FakeIocs()
    return init


def test_pull_allowlist():
    from app.adb_client import AdbError
    for ok in ["/sdcard/DCIM", "/storage/emulated/0/Android/media", "/data/app/~~x==/com.a-1/base.apk"]:
        validate_pull(ok)
    for bad in ["/data/data/com.whatsapp", "/sdcard/../data", "/data/app/x/lib.so", "/system/app/x.apk", "/"]:
        with pytest.raises(AdbError):
            validate_pull(bad)
