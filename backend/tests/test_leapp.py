import json
import sys

import pytest

from app import leapp


def test_command_per_tool(tmp_path):
    exe = tmp_path / "x"
    cmd = leapp.command("ileapp", exe, "itunes", [tmp_path / "copia"], tmp_path / "out", "iLEAPP")
    assert cmd[:3] == [str(exe), "-t", "itunes"] and "-tz" in cmd and "America/Tegucigalpa" in cmd and "--hash" in cmd
    cmd = leapp.command("aleapp", exe, "fs", [tmp_path / "ev"], tmp_path / "out", "ALEAPP")
    assert "-tz" not in cmd and "--custom_output_folder" in cmd
    # la contraseña de la copia nunca va en la línea de órdenes
    assert not any("password" in c for c in cmd)
    with pytest.raises(leapp.LeappError):
        leapp.command("aleapp", exe, "itunes", [tmp_path], tmp_path, "ALEAPP")
    with pytest.raises(leapp.LeappError):
        leapp.command("ileapp", exe, "raw", [tmp_path], tmp_path, "iLEAPP")


def test_clean_env_restores_library_paths(monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/_MEI123")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/usr/lib/original")
    monkeypatch.setenv("APPDIR", "/tmp/.mount_suite")
    monkeypatch.setenv("APPIMAGE", "/x/suite.AppImage")
    env = leapp.clean_env()
    assert env["LD_LIBRARY_PATH"] == "/usr/lib/original" and "LD_LIBRARY_PATH_ORIG" not in env
    assert "APPDIR" not in env and "APPIMAGE" not in env and env["APPIMAGE_EXTRACT_AND_RUN"] == "1"
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert "LD_LIBRARY_PATH" not in leapp.clean_env()


def test_find_tool(tmp_path, monkeypatch):
    monkeypatch.delenv("MMFS_ILEAPP", raising=False)
    monkeypatch.setenv("MMFS_LEAPP_DIR", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path / "vacio"))
    assert leapp.find_tool("ileapp") is None
    assert leapp.availability()["ileapp"]["available"] is False
    folder = tmp_path / "ileapp"
    folder.mkdir()
    (folder / "ileapp.AppImage").write_text("x")
    assert leapp.find_tool("ileapp") == folder / "ileapp.AppImage"
    assert leapp.availability()["ileapp"]["version"] == leapp.VERSION
    with pytest.raises(leapp.LeappError):
        leapp.find_tool("otra")


def test_summarize_reads_lava_and_signs(tmp_path):
    rep = tmp_path / "iLEAPP"
    (rep / "_HTML").mkdir(parents=True)
    (rep / "index.html").write_text("<html></html>")
    (rep / "_HTML" / "a.html").write_text("a")
    (rep / "_lava_artifacts.db").write_bytes(b"db")
    (rep / "_lava_data.lava").write_text(json.dumps({
        "parser_info": {"leapp_version": "2026.5.0"}, "lava_db_name": "_lava_artifacts.db",
        "modules": [{"module_status": "Complete"}, {"module_status": "No files found"}],
        "artifacts": {"Chats": [{"name": "WhatsApp - Mensajes", "record_count": 40, "source_path": "x/ChatStorage.sqlite"}],
                      "Ubicaciones": [{"artifact_key": "routined", "record_count": 3}]},
    }))
    out = leapp.summarize("ileapp", "itunes", rep)
    assert out.run.artifacts == 2 and out.run.records == 43
    assert out.run.modules_total == 2 and out.run.modules_with_data == 1
    assert [d.name for d in out.decoded] == ["WhatsApp - Mensajes", "routined"]
    sums = (rep / "SHA256SUMS.txt").read_text().splitlines()
    assert len(sums) == 4 and any(line.endswith("  _HTML/a.html") for line in sums)
    assert out.artifacts[str(rep / "SHA256SUMS.txt")] == out.run.sums_sha256 == leapp.sha256_file(rep / "SHA256SUMS.txt")
    assert leapp.top_summary(out.decoded) == "Chats: 40; Ubicaciones: 3"
    f = leapp.finding(out)
    assert f.category == "decodificacion" and "hora de Honduras" in f.detail


def test_run_unavailable(tmp_path, monkeypatch):
    import asyncio
    monkeypatch.delenv("MMFS_ALEAPP", raising=False)
    monkeypatch.setenv("MMFS_LEAPP_DIR", str(tmp_path / "nada"))
    monkeypatch.setenv("PATH", str(tmp_path / "vacio"))
    with pytest.raises(leapp.LeappUnavailable):
        asyncio.run(leapp.run("aleapp", "fs", [tmp_path], tmp_path / "out"))


def test_linux_appimage_is_unpacked_once_and_verified(tmp_path, monkeypatch):
    import gzip
    import hashlib
    if not sys.platform.startswith("linux"):
        return
    monkeypatch.delenv("MMFS_ALEAPP", raising=False)
    monkeypatch.setenv("MMFS_LEAPP_DIR", str(tmp_path / "leapp"))
    monkeypatch.setenv("FE_WORK_DIR", str(tmp_path / "trabajo"))
    folder = tmp_path / "leapp" / "aleapp"
    folder.mkdir(parents=True)
    payload = b"#!/bin/sh\necho ALEAPP prueba\n"
    with gzip.open(folder / "aleapp.AppImage.gz", "wb") as fh:
        fh.write(payload)
    (folder / "SHA256SUMS.txt").write_text(f"{hashlib.sha256(payload).hexdigest()}  aleapp.AppImage\n")
    assert leapp.find_tool("aleapp") == folder / "aleapp.AppImage.gz"      # sin preparar: solo se localiza
    ready = leapp.find_tool("aleapp", prepare=True)
    assert ready == tmp_path / "trabajo" / "leapp" / leapp.VERSION / "aleapp.AppImage"
    assert ready.read_bytes() == payload and ready.stat().st_mode & 0o111
    assert leapp.find_tool("aleapp") == ready
    # una huella que no coincide impide usar la herramienta
    ready.unlink()
    (folder / "SHA256SUMS.txt").write_text("0" * 64 + "  aleapp.AppImage\n")
    with pytest.raises(leapp.LeappError):
        leapp.find_tool("aleapp", prepare=True)
    assert not ready.exists()
