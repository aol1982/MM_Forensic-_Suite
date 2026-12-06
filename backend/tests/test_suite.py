"""Pruebas de MM Forensic Suite: catálogo de módulos y ejecución completa sobre datos simulados."""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.suite import (MODULE_IDS, SuitePipeline, SuiteRequest, case_info, module_availability, safe_label,
                       summarize_cert_ue, verify_log_chain)

BACKEND = Path(__file__).resolve().parent.parent
SIM = Path(__file__).resolve().parent / "simulados"


def test_catalogo_en_orden_y_con_proveedores():
    mods = module_availability()
    assert [m["id"] for m in mods] == MODULE_IDS
    assert MODULE_IDS[:3] == ["auditoria", "adquisicion", "sysdiagnose"]
    assert MODULE_IDS[-1] == "informe"
    provs = " ".join(m["provider"] for m in mods)
    for p in ("Amnistía", "Mandiant", "CERT-UE", "iOS Info Extrac"):
        assert p in provs


def test_seleccion_respeta_el_orden_del_catalogo(tmp_path):
    req = SuiteRequest(modules=["informe", "procesamiento", "mvt"], case_dir=str(tmp_path / "c"), case_number="X")
    job = SuitePipeline("udid", tmp_path, None, req)
    assert job.modules == ["procesamiento", "mvt", "informe"]
    assert [s.id for s in job.report.steps] == job.modules
    assert job.report.kind == "suite"


def test_etiqueta_segura():
    assert safe_label("iPad de Ana P.") == "iPad_de_Ana_P"
    assert safe_label("") == "Equipo"


def test_cert_ue_filtra_servicio_de_apple(tmp_path):
    pd = tmp_path
    (pd / "ps_everywhere.jsonl").write_text(
        '{"message": "/private/var/db/com.apple.xpc.roleaccountd.staging/exec/1.xpc/com.apple.NRD.UpdateBrainService"}\n'
        '{"message": "/sbin/launchd"}\n', encoding="utf-8")
    (pd / "mobileinstallation.jsonl").write_text('{"datetime": "x", "message": "Installing com.apple.Maps"}\n',
                                                 encoding="utf-8")
    findings, detail = summarize_cert_ue(pd)
    assert findings[0].severity == "clean"
    assert "rutas inusuales: 0" in detail
    (pd / "mobileinstallation.jsonl").write_text('{"datetime": "x", "message": "Installing com.geozilla.family"}\n',
                                                 encoding="utf-8")
    findings, _ = summarize_cert_ue(pd)
    assert any("rastreo" in f.title for f in findings)


@pytest.fixture
def caso_simulado(tmp_path):
    copia = tmp_path / "copia"
    env = {**os.environ, "PYTHONPATH": str(BACKEND)}
    subprocess.run([sys.executable, str(SIM / "crear_copia_simulada.py"), str(copia)], check=True, env=env,
                   capture_output=True)
    caso = tmp_path / "Caso"
    run = lambda *a: subprocess.run([sys.executable, "main.py", "--forense", *a], cwd=BACKEND, check=True,
                                    env=env, capture_output=True, text=True)
    run("nuevo-caso", str(caso), "--numero", "PRUEBA-1", "--perito", "Perito", "--titular", "Titular",
        "--autorizacion", "Prueba")
    backup = next(p for p in copia.rglob("Manifest.db")).parent
    run("importar", str(caso), "--equipo", "iPhone_Prueba", "--copia", str(backup))
    subprocess.run([sys.executable, str(SIM / "crear_extras_simulados.py"), str(caso), "iPhone_Prueba"],
                   check=True, env=env, capture_output=True, cwd=BACKEND)
    return caso


def test_ejecucion_sin_equipo_sobre_caso_simulado(caso_simulado, tmp_path):
    info = case_info(str(caso_simulado))
    assert info["exists"] and "iPhone_Prueba" in info["devices"]
    req = SuiteRequest(modules=["procesamiento", "registro_unificado", "cert_ue", "verificacion", "informe"],
                       case_dir=str(caso_simulado), device_label="iPhone_Prueba")
    job = SuitePipeline("SIMULADO", tmp_path / "work", None, req)
    events = []

    async def progress(rep, pct, msg):
        events.append(pct)

    rep = asyncio.run(job.run(progress))
    st = {s.id: s for s in rep.steps}
    assert rep.status == "finished"
    assert st["procesamiento"].status == "done", st["procesamiento"].detail
    assert st["registro_unificado"].status == "done"
    assert st["verificacion"].status == "done", st["verificacion"].detail
    assert st["informe"].status == "done", st["informe"].detail
    assert st["cert_ue"].status in ("done", "error")  # el sysdiagnose simulado es mínimo
    assert events == sorted(events) and max(events) <= 99
    ok, n = verify_log_chain(caso_simulado / "bitacora.log")
    assert ok and n > 5
    assert any(f.category == "integrity" and f.severity == "clean" for f in rep.findings)
    assert list((caso_simulado / "Resultados" / "Informe").rglob("informe_*.pdf"))
