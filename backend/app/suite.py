"""MM Forensic Suite: orquestador de módulos.

Cada módulo es una etapa independiente que se puede ejecutar sola o en conjunto. «Extracción profunda»
ejecuta todos en orden. Los módulos de terceros (MVT de Amnistía Internacional, lector de Registro
Unificado de Mandiant, kit sysdiagnose del CERT-UE) van incluidos en la suite.

Todo queda en la carpeta del caso (Indicios intactos, Trabajo, Resultados) y en su bitácora encadenada.
La contraseña de la copia cifrada nunca se escribe en disco ni en los registros.

Copyright (c) 2026 Alfredo Molina, MM Consulting. Todos los derechos reservados.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, Field

from .models import DeviceInfo, Finding, ScanReport, StepStatus
from .quick_scan import QuickScan, _now

log = logging.getLogger("engine.suite")
ProgressCallback = Callable[[ScanReport, int, str], Awaitable[None]]

PERITO = "[COMPLETAR]"  # el nombre del perito lo escribe el usuario en el formulario

# ------------------------------------------------------------------ catálogo de módulos
# (id, etiqueta, proveedor, descripción, peso en la barra de progreso)
MODULES: list[dict] = [
    {"id": "auditoria", "label": "Auditoría rápida", "provider": "MM Forensic Suite · iOS Info Extrac",
     "description": "Apps instaladas y su origen, perfiles, MDM, certificados y registros de fallos contra indicadores de compromiso. Solo lectura.",
     "weight": 4},
    {"id": "adquisicion", "label": "Adquisición forense", "provider": "MM Forensic Suite · pymobiledevice3",
     "description": "Copia de seguridad completa y cifrada, multimedia, registros de fallos, datos del equipo, apps y perfiles; hashes MD5/SHA-256 y bitácora encadenada.",
     "weight": 34},
    {"id": "sysdiagnose", "label": "Sysdiagnose", "provider": "Apple (iOS) · pymobiledevice3",
     "description": "Diagnóstico completo del sistema. Se dispara con los botones del equipo; se puede omitir.",
     "weight": 10},
    {"id": "procesamiento", "label": "Análisis de artefactos", "provider": "MM Forensic Suite",
     "description": "Mensajes, llamadas, contactos, fotos, Safari, notas, calendario, cuentas, permisos (TCC), PowerLog, redes Wi-Fi, procesos, reinicios, uso de datos y registros borrados.",
     "weight": 16},
    {"id": "registro_unificado", "label": "Registro unificado (conexiones)", "provider": "Mandiant · macos-UnifiedLogs",
     "description": "Lee el registro unificado del sysdiagnose (también de iOS más nuevo que la computadora) y extrae las conexiones de red por app.",
     "weight": 6},
    {"id": "mvt", "label": "Spyware y stalkerware (MVT)", "provider": "Amnistía Internacional · MVT",
     "description": "Compara la copia con los indicadores públicos de Pegasus, Predator, stalkerware y otros; revisión de jailbreak y permisos de riesgo.",
     "weight": 12},
    {"id": "decodificacion", "label": "Decodificación ampliada (iLEAPP)", "provider": "Alexis Brignoni y colaboradores · iLEAPP",
     "description": "Decodifica cientos de artefactos de la copia y del sysdiagnose: mensajería y redes sociales, ubicaciones, uso de apps, Biome/KnowledgeC, fotos, salud, redes y más. Informe HTML, TSV y base LAVA.",
     "weight": 12},
    {"id": "cert_ue", "label": "Validación cruzada CERT-UE", "provider": "CERT-UE · sysdiagnose (EC-DIGIT-CSIRC)",
     "description": "Segundo análisis independiente del sysdiagnose: procesos ocultos, procesos en rutas inusuales, instalaciones y reinicios.",
     "weight": 6},
    {"id": "red_vivo", "label": "Captura de red en vivo", "provider": "MM Forensic Suite · pymobiledevice3",
     "description": "Registra durante los minutos indicados todas las conexiones del equipo por cable, con el proceso que las genera (pcapng).",
     "weight": 6},
    {"id": "verificacion", "label": "Verificación de integridad", "provider": "MM Forensic Suite",
     "description": "Recalcula los hashes de todos los indicios y verifica la cadena de la bitácora.",
     "weight": 3},
    {"id": "informe", "label": "Informe pericial", "provider": "MM Forensic Suite",
     "description": "Paquete para dictamen con hashes y hallazgos, informe técnico en PDF y, si el flujo de n8n está configurado, el dictamen en Word con membrete.",
     "weight": 3},
]
MODULE_IDS = [m["id"] for m in MODULES]
NEEDS_DEVICE = {"auditoria", "adquisicion", "sysdiagnose", "red_vivo"}
ANALIZADOR_RU = "Conexiones en registros del sistema"
SYSDIAGNOSE_MINUTES = 20
TRACKING_HINTS = ("geozilla", "familio", "life360", "tracksolid", "syrus", "callapp", "mspy", "flexispy",
                  "eyezy", "cocospy", "spyic", "hoverwatch", "xnspy", "thetruthspy", "clevguard", "kidsguard")


class SuiteRequest(BaseModel):
    modules: list[str] = Field(default_factory=lambda: list(MODULE_IDS))
    case_dir: str
    case_number: str = ""
    examiner: str = PERITO
    owner: str = ""
    authorization: str = "Autorización expresa del titular"
    description: str = ""
    device_label: str | None = None
    password: str | None = Field(default=None, description="Contraseña de la copia cifrada (no se guarda)")
    network_minutes: int = 10


def default_cases_dir() -> Path:
    return Path.home() / "Documents" / "MM Forensic Suite" / "Casos"


def safe_label(text: str) -> str:
    s = re.sub(r"[^0-9A-Za-zÁÉÍÓÚÑáéíóúñ_-]+", "_", (text or "").strip()).strip("_")
    return s[:60] or "Equipo"


def engine_command(flag: str, *args: str) -> list[str]:
    """Ejecuta una herramienta incluida a través del propio motor (también empaquetado)."""
    if getattr(sys, "frozen", False):
        return [sys.executable, flag, *args]
    main_py = Path(__file__).resolve().parent.parent / "main.py"
    return [sys.executable, str(main_py), flag, *args]


def unifiedlog_reader() -> Path | None:
    from forense.parsers import red
    p = red._buscar_lector_mandiant()
    return p if p.is_file() else None


def module_availability() -> list[dict]:
    """Catálogo con la disponibilidad real de cada herramienta en esta instalación."""
    import importlib.util

    from . import leapp

    ileapp = leapp.availability()["ileapp"]
    avail = {
        "decodificacion": ileapp["available"],
        "mvt": importlib.util.find_spec("mvt") is not None,
        "cert_ue": importlib.util.find_spec("sysdiagnose") is not None,
        "registro_unificado": unifiedlog_reader() is not None or sys.platform == "darwin",
    }
    notes = {
        "registro_unificado": "" if unifiedlog_reader() else "Sin lector de Mandiant: se intentará con «log» de macOS.",
        "decodificacion": ileapp.get("note", ""),
        "mvt": "" if avail["mvt"] else "MVT no está instalado en este motor.",
        "cert_ue": "" if avail["cert_ue"] else "El kit del CERT-UE no está instalado en este motor.",
    }
    out = []
    for m in MODULES:
        out.append({k: v for k, v in m.items() if k != "weight"} |
                   {"available": avail.get(m["id"], True), "note": notes.get(m["id"], ""),
                    "needs_device": m["id"] in NEEDS_DEVICE})
    return out


def case_info(case_dir: str) -> dict:
    p = Path(case_dir).expanduser()
    j = p / "caso.json"
    if not j.is_file():
        return {"exists": False, "case_dir": str(p)}
    d = json.loads(j.read_text(encoding="utf-8"))
    equipos = {}
    for eq, v in (d.get("equipos") or {}).items():
        ind = p / "Indicios" / eq
        equipos[eq] = {
            "adquirido": "adquisicion" in v,
            "procesado": "procesamiento" in v,
            "sysdiagnose": bool(list((ind / "sysdiagnose").glob("*.tar.gz"))) if (ind / "sysdiagnose").is_dir() else False,
            "udid": ((v.get("adquisicion") or {}).get("equipo") or {}).get("UniqueDeviceID"),
        }
    return {"exists": True, "case_dir": str(p), "case_number": d.get("numero"), "owner": d.get("titular"),
            "examiner": d.get("perito"), "authorization": d.get("autorizacion"), "devices": equipos}


class SuiteError(Exception):
    pass


class SuitePipeline:
    def __init__(self, udid: str, work_dir: Path, services_factory: Callable[[str], Any], req: SuiteRequest,
                 device: DeviceInfo | None = None) -> None:
        modules = [m for m in MODULE_IDS if m in set(req.modules)]
        if not modules:
            raise SuiteError("Seleccione al menos un módulo")
        self.req = req
        self.modules = modules
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12], kind="suite", udid=udid, device=device, started_at=_now(),
            steps=[StepStatus(id=m["id"], label=m["label"]) for m in MODULES if m["id"] in modules],
        )
        self.work_dir = work_dir
        self.services_factory = services_factory
        self.device = device
        self.udid = udid
        self.skip_sysdiagnose = asyncio.Event()
        self._progress: ProgressCallback | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._max_pct = 0
        self._last_emit = 0.0
        self.caso = None
        self.equipo = safe_label(req.device_label or (device.device_name if device else "") or udid[-8:])
        self.report.output_dir = str(Path(req.case_dir).expanduser())
        self._acquired_now = False
        self._ru_done = False

    # ------------------------------------------------------------- progreso
    def _weights(self) -> dict[str, int]:
        w = {m["id"]: m["weight"] for m in MODULES if m["id"] in self.modules}
        tot = sum(w.values()) or 1
        return {k: v * 100 / tot for k, v in w.items()}

    def _base(self, step_id: str) -> float:
        w = self._weights()
        acc = 0.0
        for m in self.modules:
            if m == step_id:
                return acc
            acc += w[m]
        return acc

    def _step(self, step_id: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == step_id)

    async def _emit(self, step_id: str, fraction: float, message: str) -> None:
        pct = int(self._base(step_id) + self._weights()[step_id] * max(0.0, min(fraction, 1.0)))
        self._max_pct = max(self._max_pct, min(pct, 99))
        if self._progress:
            await self._progress(self.report, self._max_pct, message)

    def _emit_threadsafe(self, step_id: str, fraction: float, message: str) -> None:
        now = time.monotonic()
        if now - self._last_emit < 0.4 and fraction < 1:
            return
        self._last_emit = now
        if self._loop:
            asyncio.run_coroutine_threadsafe(self._emit(step_id, fraction, message), self._loop)

    def _printer(self, step_id: str, fraction: float = 0.3):
        def p(*args, **_kw):
            msg = " ".join(str(a) for a in args).strip()
            if msg:
                log.info(msg)
                self._emit_threadsafe(step_id, fraction, msg.splitlines()[0][:160])
        return p

    # ------------------------------------------------------------- caso
    def _open_case(self):
        from forense.caso import Caso

        root = Path(self.req.case_dir).expanduser()
        if (root / "caso.json").is_file():
            self.caso = Caso(root)
        else:
            if not self.req.case_number.strip():
                raise SuiteError("Indique el número o nombre del caso")
            root.mkdir(parents=True, exist_ok=True)
            self.caso = Caso.crear(root, self.req.case_number.strip(), self.req.examiner or PERITO,
                                   self.req.owner or "[titular]", self.req.authorization, self.req.description)
            log.info("Caso creado en %s", root)
        self.report.output_dir = str(self.caso.raiz)
        self.caso.log("MM Forensic Suite: inicio de ejecución", equipo=self.equipo, modulos=self.modules,
                      udid=self.udid, id_ejecucion=self.report.scan_id)

    def _have_backup(self) -> bool:
        from forense import backup
        try:
            backup.localizar(self.caso.indicios(self.equipo))
            return True
        except Exception:  # noqa: BLE001
            return False

    def _sysdiag_archives(self) -> list[Path]:
        d = self.caso.indicios(self.equipo) / "sysdiagnose"
        return sorted(d.glob("*.tar.gz")) if d.is_dir() else []

    # ------------------------------------------------------------- ejecución
    async def run(self, progress: ProgressCallback) -> ScanReport:
        self._progress = progress
        self._loop = asyncio.get_running_loop()
        r = self.report
        try:
            await asyncio.to_thread(self._open_case)
            handlers = {
                "auditoria": self._auditoria, "adquisicion": self._adquisicion, "sysdiagnose": self._sysdiagnose,
                "procesamiento": self._procesamiento, "registro_unificado": self._registro_unificado,
                "mvt": self._mvt, "decodificacion": self._decodificacion, "cert_ue": self._cert_ue,
                "red_vivo": self._red_vivo,
                "verificacion": self._verificacion, "informe": self._informe,
            }
            for mid in self.modules:
                st = self._step(mid)
                if st.status == "skipped":
                    continue
                st.status = "running"
                await self._emit(mid, 0, f"{st.label}…")
                try:
                    await handlers[mid](st)
                    if st.status == "running":
                        st.status = "done"
                except Exception as exc:  # noqa: BLE001 - un módulo que falla no detiene los demás
                    st.status, st.detail = "error", str(exc)[:300]
                    log.exception("Módulo %s falló", mid)
                    r.findings.append(Finding(severity="warning", category="sistema",
                                              title=f"El módulo «{st.label}» no terminó",
                                              detail=str(exc)[:1500], evidence={"modulo": mid}))
                    try:
                        self.caso.log("Módulo con error", modulo=mid, error=str(exc)[:500])
                    except Exception:  # noqa: BLE001
                        pass
                await self._emit(mid, 1, f"{st.label}: {st.status}")
            r.status = "finished"
        except Exception as exc:  # noqa: BLE001
            r.status, r.error = "failed", str(exc)
            log.exception("Ejecución de la suite fallida")
        finally:
            r.finished_at = _now()
            if self.caso:
                try:
                    self.caso.log("MM Forensic Suite: fin de ejecución", id_ejecucion=r.scan_id,
                                  estado=r.status, pasos={s.id: s.status for s in r.steps},
                                  hallazgos=r.summary)
                except Exception:  # noqa: BLE001
                    pass
            self._save()
        return r

    def _save(self) -> None:
        try:
            d = self.work_dir / "reports"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{self.report.scan_id}.json").write_text(self.report.model_dump_json(indent=2), encoding="utf-8")
        except OSError:
            pass

    # ------------------------------------------------------------- módulos
    async def _auditoria(self, st: StepStatus) -> None:
        qs = QuickScan(self.udid, self.work_dir, self.services_factory, device=self.device)

        async def prog(_rep, pct, msg):
            await self._emit("auditoria", pct / 100, msg)

        rep = await qs.run(prog)
        r = self.report
        r.apps, r.profiles, r.crashes = rep.apps, rep.profiles, rep.crashes
        r.findings += rep.findings
        r.ioc_status = rep.ioc_status
        for k in ("ioc_update", "ioc_sources"):
            if hasattr(rep, k):
                setattr(r, k, getattr(rep, k))
        st.detail = f"{len(rep.apps)} apps · {len(rep.profiles)} perfiles · {len(rep.crashes)} fallos"
        if rep.status == "failed":
            raise SuiteError(rep.error or "La auditoría rápida falló")
        self.caso.log("Auditoría rápida (iOS Info Extrac)", equipo=self.equipo, apps=len(rep.apps),
                      perfiles=len(rep.profiles), fallos=len(rep.crashes), hallazgos=rep.summary)

    async def _adquisicion(self, st: StepStatus) -> None:
        if not self.req.password:
            raise SuiteError("La adquisición necesita la contraseña de la copia cifrada")
        from forense import adquisicion_ios as aq

        aq.print = self._printer("adquisicion", 0.35)  # los mensajes de ForenseApple van a la interfaz
        reg = await asyncio.to_thread(aq.adquirir, self.caso, self.equipo, self.req.password, True, True, False,
                                      True, self.udid)
        self._acquired_now = True
        h = self.caso.datos["equipos"][self.equipo]["hashes"]
        st.detail = f"{h['archivos']:,} archivos · SHA-256 índice {h['hashes_csv_sha256'][:16]}…"
        self.report.artifacts[str(self.caso.indicios(self.equipo) / "hashes.csv")] = h["hashes_csv_sha256"]
        self.report.findings.append(Finding(
            severity="info", category="forense", title="Adquisición forense completada",
            detail=f"{h['archivos']:,} archivos ({h['bytes']:,} bytes) preservados con MD5 y SHA-256. "
                   f"Pasos: {'; '.join(reg.get('pasos', []))}.",
            evidence={"hashes_csv_sha256": h["hashes_csv_sha256"], "carpeta": str(self.caso.indicios(self.equipo))}))

    async def _sysdiagnose(self, st: StepStatus) -> None:
        from forense import adquisicion_ios as aq

        sdir = self.caso.indicios(self.equipo) / "sysdiagnose"
        sdir.mkdir(parents=True, exist_ok=True)
        before = {p.name for p in sdir.iterdir()}
        cmd = aq.PMD + ["crash", "sysdiagnose", str(sdir), "--timeout", str(SYSDIAGNOSE_MINUTES * 60),
                        "--udid", self.udid]
        self.caso.log("Sysdiagnose solicitado", equipo=self.equipo)
        st.detail = "Esperando la combinación de botones en el equipo"
        await self._emit("sysdiagnose", 0.05, "Pulse a la vez los dos botones de volumen y el superior 1 s")
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT)
        t0 = time.monotonic()
        while proc.returncode is None:
            if self.skip_sysdiagnose.is_set():
                proc.terminate()
                await proc.wait()
                st.status, st.detail = "skipped", "Omitido por el usuario"
                self.caso.log("Sysdiagnose omitido por el usuario", equipo=self.equipo)
                return
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                frac = min(0.9, (time.monotonic() - t0) / (SYSDIAGNOSE_MINUTES * 60))
                self._emit_threadsafe("sysdiagnose", frac, "Generando el sysdiagnose en el equipo…")
        out = (await proc.stdout.read()).decode("utf-8", "replace") if proc.stdout else ""
        new = sorted(p.name for p in sdir.iterdir() if p.name not in before)
        previos = sorted(set(re.findall(r"IN_PROGRESS_sysdiagnose_([0-9._-]+)", out)))
        if previos:
            self.report.findings.append(Finding(
                severity="info", category="sysdiagnose",
                title="Intentos previos de sysdiagnose incompletos en el equipo",
                detail="La combinación de botones se presionó en estas fechas sin completar el diagnóstico: "
                       + ", ".join(previos) + ". Conviene preguntarlo al titular.",
                evidence={"fechas": previos}))
        if proc.returncode != 0 or not new:
            raise SuiteError("No se obtuvo el sysdiagnose (no se presionaron los botones a tiempo o el equipo se desconectó)")
        await asyncio.to_thread(self.caso.calcular_hashes, self.equipo)
        self.caso.log("Sysdiagnose obtenido", equipo=self.equipo, archivos=new, intentos_previos=previos)
        for n in new:
            self.report.artifacts[str(sdir / n)] = ""
        st.detail = ", ".join(new)

    def _decrypt_if_needed(self) -> Path:
        """Copia descifrada en Trabajo/fs (la crea si no existe)."""
        from forense import backup

        t = self.caso.trabajo(self.equipo)
        if (t / "fs").is_dir() and (t / "Manifest_descifrado.db").exists() and not self._acquired_now:
            return t / "fs"
        dir_b = backup.localizar(self.caso.indicios(self.equipo))
        info = backup.leer_info(dir_b)
        if info["cifrada"] and not self.req.password:
            raise SuiteError("Se necesita la contraseña de la copia cifrada para descifrarla")
        fs, _info, n = backup.reconstruir(dir_b, t, clave=self.req.password if info["cifrada"] else None)
        self.caso.log("Copia reconstruida", equipo=self.equipo, archivos=n)
        return fs

    async def _procesamiento(self, st: StepStatus) -> None:
        if not self._have_backup():
            raise SuiteError("No hay copia adquirida de este equipo en el caso (ejecute la adquisición)")
        from forense import procesador

        t = self.caso.trabajo(self.equipo)
        reusar = (t / "fs").is_dir() and not self._acquired_now
        omitir = () if "registro_unificado" in self.modules else (ANALIZADOR_RU,)
        prog = self._printer("procesamiento", 0.5)
        resumen = await asyncio.to_thread(procesador.procesar, self.caso, self.equipo, self.req.password, True,
                                          prog, reusar, omitir)
        if "registro_unificado" in self.modules:
            rs = self._step("registro_unificado")
            rs.status, rs.detail = "done", f"{resumen.get(ANALIZADOR_RU, 0)} conexiones (incluido en el análisis)"
            self._ru_done = True
        tot = sum(v for v in resumen.values() if isinstance(v, int))
        errs = {k: v for k, v in resumen.items() if isinstance(v, str)}
        st.detail = f"{tot:,} registros en {len(resumen)} analizadores" + (f" · {len(errs)} con error" if errs else "")
        self.report.notes.append("Análisis de artefactos: " + "; ".join(f"{k}: {v}" for k, v in resumen.items()))
        self.report.findings += self._alerts_from_db()

    async def _registro_unificado(self, st: StepStatus) -> None:
        if self._ru_done:  # ya se ejecutó dentro del análisis de artefactos
            st.status = "done"
            return
        if not self._sysdiag_archives():
            raise SuiteError("No hay sysdiagnose en el caso para este equipo")
        n = await asyncio.to_thread(self._run_unified_only)
        st.detail = f"{n} conexiones"
        self.report.findings += [f for f in self._alerts_from_db() if f.category == "red"]

    def _run_unified_only(self) -> int:
        from forense import db
        from forense.parsers import red
        from forense.parsers.comun import Contexto

        con = db.abrir(self.caso.db_path)
        if not con.execute("SELECT 1 FROM equipos WHERE id=?", (self.equipo,)).fetchone():
            con.execute("INSERT INTO equipos(id, nombre) VALUES(?, ?)", (self.equipo, self.equipo))
        con.execute("DELETE FROM artefactos WHERE equipo=? AND subtipo LIKE 'Conexión registrada por iOS%'", (self.equipo,))
        w = db.Escritor(con, self.equipo)
        ctx = Contexto(self.caso, self.equipo, self.caso.trabajo(self.equipo) / "fs", w)
        n = red.analizar_logs_sysdiagnose(ctx)
        w.flush()
        db.reconstruir_busqueda(con)
        con.close()
        ctx.cerrar()
        for a in ctx.avisos:
            self.report.notes.append(f"Registro unificado: {a}")
        return n

    def _alerts_from_db(self) -> list[Finding]:
        """Convierte las alertas automáticas del análisis en hallazgos para revisión."""
        out: list[Finding] = []
        p = self.caso.db_path
        if not Path(p).exists():
            return out
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            rows = con.execute(
                "SELECT categoria, subtipo, json_extract(extra,'$.alerta') a, count(*), group_concat(DISTINCT titulo) "
                "FROM artefactos WHERE equipo=? AND json_extract(extra,'$.alerta') IS NOT NULL "
                "AND json_extract(extra,'$.alerta')!='' GROUP BY 1,2,3", (self.equipo,)).fetchall()
            revisar = con.execute(
                "SELECT titulo FROM artefactos WHERE equipo=? AND json_extract(extra,'$.revisar') IS NOT NULL",
                (self.equipo,)).fetchall()
        except sqlite3.Error:
            rows, revisar = [], []
        finally:
            con.close()
        for cat, sub, alerta, n, titulos in rows:
            out.append(Finding(severity="warning", category="red" if cat == "red" else "forense",
                               title=f"{sub}: {alerta} ({n})",
                               detail=f"Revisar en el visor: {str(titulos)[:600]}",
                               evidence={"categoria": cat, "subtipo": sub, "alerta": alerta, "registros": n}))
        if revisar:
            out.append(Finding(severity="info", category="forense",
                               title=f"{len(revisar)} permisos sensibles concedidos a apps de terceros",
                               detail="; ".join(t[0] for t in revisar[:40]),
                               evidence={"total": len(revisar)}))
        return out

    # ------------------------------------------------------------- MVT
    def _build_mvt_copy(self) -> Path:
        """Copia sin cifrar con formato iTunes. Si la copia original no está cifrada, MVT la lee tal cual
        (solo lectura); si lo está, se arma con enlaces duros desde la copia descifrada."""
        from forense import backup

        cached = getattr(self, "_plain_copy", None)
        if cached is not None and cached.is_dir():
            return cached  # ya armada en esta ejecución (la usan MVT e iLEAPP)
        self._plain_copy = self._build_plain_copy(backup)
        return self._plain_copy

    def _build_plain_copy(self, backup) -> Path:

        orig = backup.localizar(self.caso.indicios(self.equipo))
        if not backup.leer_info(orig)["cifrada"]:
            return orig
        t = self.caso.trabajo(self.equipo)
        fs = self._decrypt_if_needed()
        dst = t / "copia_para_mvt"
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True)
        shutil.copy2(t / "Manifest_descifrado.db", dst / "Manifest.db")
        for n in ("Info.plist", "Status.plist"):
            if (orig / n).exists():
                shutil.copy2(orig / n, dst / n)
        mp = plistlib.loads((orig / "Manifest.plist").read_bytes())
        mp["IsEncrypted"] = False
        for k in ("BackupKeyBag", "ManifestKey"):
            mp.pop(k, None)
        (dst / "Manifest.plist").write_bytes(plistlib.dumps(mp))
        con = sqlite3.connect(dst / "Manifest.db")
        ok = 0
        for fid, dom, rel in con.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags = 1"):
            src = fs / dom / rel
            if not src.is_file():
                continue
            d = dst / fid[:2]
            d.mkdir(exist_ok=True)
            try:
                os.link(src, d / fid)
            except OSError:
                shutil.copy2(src, d / fid)
            ok += 1
        con.close()
        self.caso.log("Copia sin cifrar para MVT armada (enlaces, sin duplicar)", equipo=self.equipo, archivos=ok)
        return dst

    async def _run(self, cmd: list[str], step_id: str, env: dict | None = None,
                   on_line: Callable[[str], None] | None = None) -> tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT,
                                                    env={**os.environ, **(env or {})})
        tail: list[str] = []
        assert proc.stdout
        async for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip()
            if not line:
                continue
            tail = (tail + [line])[-200:]
            if on_line:
                on_line(line)
        return await proc.wait(), "\n".join(tail)

    async def _decodificacion(self, st: StepStatus) -> None:
        """iLEAPP sobre la copia sin cifrar y sobre el sysdiagnose del caso."""
        if not self._have_backup() and not self._sysdiag_archives():
            raise SuiteError("No hay copia ni sysdiagnose de este equipo en el caso (ejecute la adquisición)")
        from . import leapp

        passes: list[tuple[str, Path, str, str]] = []
        if self._have_backup():
            await self._emit("decodificacion", 0.02, "Preparando la copia para iLEAPP…")
            passes.append(("itunes", await asyncio.to_thread(self._build_mvt_copy), "iLEAPP_copia", "copia de seguridad"))
        archives = self._sysdiag_archives()
        if archives:
            passes.append(("gz", archives[-1], "iLEAPP_sysdiagnose", "sysdiagnose"))
        out_base = self.caso.trabajo(self.equipo) / "decodificacion"
        done: list[str] = []
        errors: list[str] = []
        for i, (input_type, source, folder, label) in enumerate(passes):
            lo, hi = 0.05 + 0.9 * i / len(passes), 0.05 + 0.9 * (i + 1) / len(passes)

            def on_progress(f: float, m: str, lo: float = lo, hi: float = hi, label: str = label) -> None:
                self._emit_threadsafe("decodificacion", lo + f * (hi - lo), f"{m} · {label}")

            try:
                outcome = await leapp.run("ileapp", input_type, [source], out_base, on_progress,
                                          folder=folder, source=label)
            except leapp.LeappUnavailable as exc:
                st.status, st.detail = "skipped", str(exc)
                return
            except leapp.LeappError as exc:
                errors.append(f"{label}: {exc}")
                continue
            run = outcome.run
            self.report.findings.append(leapp.finding(outcome))
            self.report.decoded += outcome.decoded
            self.report.leapp.append(run)
            self.report.artifacts.update(outcome.artifacts)
            self.caso.log("Decodificación ampliada con iLEAPP", equipo=self.equipo, entrada=label,
                          version=run.version, artefactos=run.artifacts, registros=run.records,
                          carpeta=run.report_dir, sha256_de_sha256sums=run.sums_sha256)
            self.report.notes.append(f"Informe de iLEAPP ({label}): {run.index_html or run.report_dir}")
            done.append(f"{label}: {run.artifacts:,} artefactos, {run.records:,} registros")
        if errors and not done:
            raise SuiteError("; ".join(errors)[:600])
        for e in errors:
            self.report.findings.append(Finding(severity="warning", category="decodificacion",
                                                title="La decodificación ampliada no se completó", detail=e[:1500]))
        st.detail = " · ".join(done)

    async def _mvt(self, st: StepStatus) -> None:
        if not self._have_backup():
            raise SuiteError("No hay copia adquirida de este equipo en el caso (ejecute la adquisición)")
        from .advanced import analyze_backup
        from .deep_extraction import mvt_command, parse_mvt_results

        await self._emit("mvt", 0.05, "Actualizando indicadores de compromiso…")
        code, _ = await self._run(mvt_command("download-iocs"), "mvt")
        if code != 0:
            self.report.notes.append("MVT: no se pudieron actualizar los indicadores; se usan los disponibles.")
        await self._emit("mvt", 0.15, "Preparando la copia para MVT…")
        copia = await asyncio.to_thread(self._build_mvt_copy)
        res = self.caso.trabajo(self.equipo) / "mvt_resultados"
        if res.exists():
            shutil.rmtree(res)
        res.mkdir(parents=True)

        def on_line(line: str) -> None:
            m = re.search(r"Running module (\w+)", line)
            if m:
                self._emit_threadsafe("mvt", 0.5, f"MVT: módulo {m.group(1)}")

        await self._emit("mvt", 0.2, "MVT analizando la copia…")
        code, tail = await self._run(mvt_command("check-backup", "--output", str(res), str(copia)), "mvt",
                                     on_line=on_line)
        if code != 0 and not list(res.glob("*.json")):
            raise SuiteError(f"MVT terminó con código {code}: {tail[-400:]}")
        findings, modules = parse_mvt_results(res)
        for f in findings:
            if f.severity == "critical":
                f.severity = "warning"
                f.detail += (" Cada coincidencia debe revisarse en la fuente primaria antes de concluir "
                             "(p. ej. la dirección real de un mensaje en sms.db: is_from_me).")
        self.report.findings += findings
        self.report.mvt_modules = modules
        try:
            self.report.findings += await asyncio.to_thread(analyze_backup, copia, res)
        except Exception as exc:  # noqa: BLE001
            self.report.notes.append(f"Análisis adicional de la copia no disponible: {exc}")
        det = sum(1 for _ in res.glob("*_detected.json"))
        n_ioc = re.search(r"Loaded a total of (\d+)", tail)
        self.caso.log("Análisis con MVT (Amnistía Internacional)", equipo=self.equipo, modulos=len(modules),
                      modulos_con_detecciones=det, indicadores=int(n_ioc.group(1)) if n_ioc else None,
                      carpeta=str(res))
        st.detail = f"{len(modules)} módulos · {det} con coincidencias"
        self.report.notes.append(f"Resultados de MVT: {res}")

    # ------------------------------------------------------------- CERT-UE
    async def _cert_ue(self, st: StepStatus) -> None:
        arch = self._sysdiag_archives()
        if not arch:
            raise SuiteError("No hay sysdiagnose en el caso para este equipo")
        cases = self.caso.trabajo(self.equipo) / "cert_ue_sysdiagnose"
        if cases.exists():
            shutil.rmtree(cases)
        cases.mkdir(parents=True)
        cid = safe_label(self.equipo).lower()
        env = {"SYSDIAGNOSE_CASES_PATH": str(cases)}
        steps = [(["-c", cid, "create", str(arch[-1])], 0.1, "Creando el caso del CERT-UE…"),
                 (["-c", cid, "parse", "all"], 0.45, "CERT-UE: analizadores de lectura…"),
                 (["-c", cid, "analyse", "all"], 0.8, "CERT-UE: análisis…")]
        for args, frac, msg in steps:
            await self._emit("cert_ue", frac, msg)
            code, tail = await self._run(engine_command("--saf", *args), "cert_ue", env=env)
            if code != 0 and args[2] == "create":
                raise SuiteError(f"El kit del CERT-UE no pudo crear el caso: {tail[-400:]}")
        pd = cases / cid / "parsed_data"
        findings, detail = await asyncio.to_thread(summarize_cert_ue, pd)
        self.report.findings += findings
        st.detail = detail
        self.caso.log("Validación cruzada con el kit sysdiagnose del CERT-UE", equipo=self.equipo,
                      carpeta=str(cases), resumen=detail)

    # ------------------------------------------------------------- red, integridad, informe
    async def _red_vivo(self, st: StepStatus) -> None:
        minutes = max(1, int(self.req.network_minutes or 10))
        from forense import captura_red

        captura_red.print = self._printer("red_vivo", 0.5)
        reg = await asyncio.to_thread(captura_red.capturar, self.caso, self.equipo, minutes, self.udid, None)
        st.detail = f"{minutes} min · {reg.get('archivo', '') if isinstance(reg, dict) else ''}"
        self.report.findings.append(Finding(
            severity="info", category="red", title=f"Captura de red en vivo de {minutes} minutos",
            detail="Archivo pcapng en Indicios con su hash. Se analiza en «Análisis de artefactos» (capturas de red).",
            evidence=reg if isinstance(reg, dict) else {}))

    async def _verificacion(self, st: StepStatus) -> None:
        res = await asyncio.to_thread(self.caso.verificar_hashes, self.equipo)
        chain_ok, n_lines = await asyncio.to_thread(verify_log_chain, self.caso.raiz / "bitacora.log")
        if res is None:
            raise SuiteError("No hay índice de hashes de este equipo en el caso")
        bad = len(res["alterados"]) + len(res["faltantes"])
        st.detail = f"{res['correctos']:,} correctos · {bad} con problema · bitácora {'íntegra' if chain_ok else 'ALTERADA'}"
        self.report.findings.append(Finding(
            severity="clean" if not bad and chain_ok else "critical", category="integrity",
            title="Integridad verificada" if not bad and chain_ok else "Problemas de integridad",
            detail=f"Hashes: {res['correctos']:,} correctos, {len(res['alterados'])} alterados, "
                   f"{len(res['faltantes'])} faltantes. Bitácora: {n_lines} registros, cadena "
                   f"{'íntegra' if chain_ok else 'rota'}.",
            evidence={"alterados": res["alterados"][:50], "faltantes": res["faltantes"][:50]}))

    async def _informe(self, st: StepStatus) -> None:
        from forense import dictamen

        out = self.caso.raiz / "Resultados" / "Informe"
        out.mkdir(parents=True, exist_ok=True)
        prog = self._printer("informe", 0.4)
        hecho = []
        try:
            res = await asyncio.to_thread(dictamen.generar, self.caso, None, "informe", None, False, prog)
            hecho.append("dictamen en Word (n8n)")
            if isinstance(res, dict):
                self.report.notes.append("Dictamen: " + json.dumps(res, ensure_ascii=False, default=str)[:400])
        except Exception as exc:  # noqa: BLE001 - sin n8n queda el paquete y el PDF técnico
            try:
                paquete = await asyncio.to_thread(dictamen.armar_paquete, self.caso, None, False, prog)
                ruta = out / f"Paquete_dictamen_{self.report.scan_id}.json"
                ruta.write_text(json.dumps(paquete, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
                from forense.caso import hash_archivo

                md5, sha = hash_archivo(ruta)
                self.caso.log("Paquete para dictamen generado", archivo=ruta.name, sha256=sha, md5=md5)
                hecho.append("paquete para dictamen")
            except Exception as exc2:  # noqa: BLE001
                self.report.notes.append(f"No se pudo armar el paquete para dictamen: {exc2}")
            self.report.notes.append(f"Dictamen en Word no generado (flujo n8n no disponible): {str(exc)[:200]}")
        try:
            from .reporting import export_report

            self.report.finished_at = _now()
            meta = await asyncio.to_thread(export_report, self.report, out, self.req.examiner,
                                           self.caso.datos.get("numero"), None)
            hecho.append("informe técnico PDF")
            self.report.notes.append(f"Informe técnico: {meta.get('directory', out) if isinstance(meta, dict) else out}")
        except Exception as exc:  # noqa: BLE001
            self.report.notes.append(f"Informe técnico PDF no generado: {exc}")
        st.detail = ", ".join(hecho) or "sin documentos"
        if not hecho:
            raise SuiteError("No se generó ningún documento")


# ------------------------------------------------------------------ utilidades
def verify_log_chain(path: Path) -> tuple[bool, int]:
    import hashlib

    if not path.is_file():
        return False, 0
    prev = "0" * 64
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            return False, len(lines)
        if rec.get("previo") != prev:
            return False, len(lines)
        prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
    return True, len(lines)


KNOWN_BENIGN_PATHS = ("com.apple.NRD.UpdateBrainService",)
UNUSUAL_PATH_RE = re.compile(r"^/(private/)?(var/(db|tmp|root)|tmp)/")


def summarize_cert_ue(pd: Path) -> tuple[list[Finding], str]:
    """Resume los resultados del kit del CERT-UE en hallazgos, filtrando falsos positivos conocidos."""
    findings: list[Finding] = []
    parts = []
    # procesos ocultos (ps / psthread / taskinfo)
    pm = pd / "ps_matrix.txt"
    if pm.is_file():
        raros = []
        for line in pm.read_text(encoding="utf-8", errors="replace").splitlines()[3:]:
            cols = [c.strip() for c in line.split("|")]
            if len(cols) < 6:
                continue
            vals = [v for v in re.split(r"\s*!=\s*", cols[3]) if v != "None"]
            if len(set(vals)) > 1 or cols[3].count("None") > 1:
                cmd = cols[2]
                if not re.search(r"(/bin/ps|\(ps\)|jetsam_priority|vm_stat|taskinfo|sysdiagnose)", cmd):
                    raros.append(cmd[:120])
        parts.append(f"procesos ocultos: {len(raros)}")
        if raros:
            findings.append(Finding(severity="warning", category="certue",
                                    title=f"{len(raros)} procesos con discrepancias entre fuentes (posible ocultamiento)",
                                    detail="; ".join(raros[:20]), evidence={"procesos": raros[:50]}))
    # rutas inusuales
    pe = pd / "ps_everywhere.jsonl"
    if pe.is_file():
        unusual = set()
        for line in pe.open(encoding="utf-8", errors="replace"):
            try:
                msg = json.loads(line).get("message") or ""
            except ValueError:
                continue
            if UNUSUAL_PATH_RE.match(msg) and not any(b in msg for b in KNOWN_BENIGN_PATHS):
                unusual.add(msg[:160])
        parts.append(f"rutas inusuales: {len(unusual)}")
        if unusual:
            findings.append(Finding(severity="warning", category="certue",
                                    title=f"{len(unusual)} procesos ejecutados desde rutas inusuales",
                                    detail="; ".join(sorted(unusual)[:15]),
                                    evidence={"rutas": sorted(unusual)[:50]}))
    # instalaciones de apps de rastreo
    mi = pd / "mobileinstallation.jsonl"
    if mi.is_file():
        hits = []
        for line in mi.open(encoding="utf-8", errors="replace"):
            low = line.lower()
            if any(k in low for k in TRACKING_HINTS):
                try:
                    e = json.loads(line)
                    hits.append(f"{e.get('datetime', '')} {str(e.get('message', ''))[:140]}")
                except ValueError:
                    pass
        parts.append(f"instalaciones de apps de rastreo: {len(hits)}")
        if hits:
            findings.append(Finding(severity="warning", category="certue",
                                    title="Registros de instalación o desinstalación de apps de rastreo",
                                    detail="; ".join(hits[:15]), evidence={"registros": hits[:50]}))
    sl = pd / "shutdownlogs.jsonl"
    if sl.is_file():
        parts.append(f"registros de reinicio: {sum(1 for _ in sl.open(encoding='utf-8', errors='replace'))}")
    if not findings:
        findings.append(Finding(severity="clean", category="certue",
                                title="La validación cruzada del CERT-UE no encontró indicadores",
                                detail="Sin procesos ocultos, sin ejecuciones desde rutas inusuales (salvo servicios de "
                                       "Apple conocidos) y sin instalaciones de apps de rastreo en el sysdiagnose.",
                                evidence={"carpeta": str(pd)}))
    return findings, " · ".join(parts) or "sin resultados"
