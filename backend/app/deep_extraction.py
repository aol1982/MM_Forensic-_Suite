"""Extracción profunda: copia de seguridad cifrada + mvt-ios + sysdiagnose.

Flujo:
  1. Preparar        -> comprueba el cifrado de respaldos; si no hay contraseña,
                        activa una temporal (el equipo puede pedir su código).
  2. Copia cifrada   -> Mobilebackup2 con progreso.
  3. Restaurar       -> si la contraseña era temporal, se quita del equipo de inmediato.
  4. Descifrar       -> mvt-ios decrypt-backup (contraseña por variable de entorno).
  5. Analizar        -> mvt-ios check-backup contra los IoC descargados.
  6. Sysdiagnose     -> el usuario lo genera con los botones del equipo; se copia,
                        se calcula su SHA-256 y se analiza shutdown.log. Se puede omitir.

La contraseña del usuario nunca se escribe en disco ni en los registros.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import sys
import tarfile
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from .advanced import analyze_backup
from .ioc_sources import scan_sources, summarize
from .iocs import IocChecker
from .models import DeviceInfo, Finding, ScanReport, StepStatus
from .quick_scan import _now, analyze_apps, analyze_crashes, analyze_profiles, analyze_shutdown

log = logging.getLogger("engine.deep")

ProgressCallback = Callable[[ScanReport, int, str], Awaitable[None]]

STEPS = [
    ("iocs", "Indicadores de compromiso"),
    ("prepare", "Preparar cifrado"),
    ("backup", "Copia de seguridad cifrada"),
    ("restore", "Restaurar configuración"),
    ("decrypt", "Descifrar copia"),
    ("mvt", "Análisis mvt-ios"),
    ("device", "Apps, perfiles y registros del equipo"),
    ("analysis", "Análisis adicional de la copia"),
    ("sim", "SIM física y eSIM"),
    ("sysdiagnose", "Sysdiagnose y shutdown.log"),
    ("decode", "Decodificación ampliada (iLEAPP)"),
]

# Qué se puede elegir extraer. «backup» (copia cifrada y descifrada) es requisito de mvt y del análisis.
COMPONENTS = ["backup", "mvt", "analysis", "device", "sim", "sysdiagnose", "decode"]
COMPONENT_STEPS = {
    "backup": ["prepare", "backup", "restore", "decrypt"],
    "mvt": ["mvt"], "analysis": ["analysis"], "device": ["device"],
    "sim": ["sim"], "sysdiagnose": ["sysdiagnose"], "decode": ["decode"],
}

# Peso de cada paso en la barra de progreso global (suma 100).
WEIGHTS = {"iocs": 2, "prepare": 3, "backup": 40, "restore": 2, "decrypt": 10, "mvt": 15,
           "device": 4, "analysis": 5, "sim": 2, "sysdiagnose": 9, "decode": 8}
SYSDIAGNOSE_TIMEOUT = 15 * 60
MVT_MODULE_RE = re.compile(r"Running module", re.I)
MVT_ALERTS_RE = re.compile(r"MVT produced (\d+) (CRITICAL|HIGH|MEDIUM|LOW) alerts?", re.I)


class DeepExtractionError(Exception):
    pass


def mvt_command(*args: str) -> list[str]:
    """Ejecuta mvt-ios a través del propio motor (funciona también empaquetado con PyInstaller)."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--mvt-ios", *args]
    main_py = Path(__file__).resolve().parent.parent / "main.py"
    return [sys.executable, str(main_py), "--mvt-ios", *args]


def parse_mvt_results(results_dir: Path) -> tuple[list[Finding], list[str]]:
    """Convierte los ficheros *_detected.json de mvt en hallazgos críticos."""
    findings: list[Finding] = []
    modules = sorted(p.stem for p in results_dir.glob("*.json") if not p.stem.endswith("_detected"))
    for detected in sorted(results_dir.glob("*_detected.json")):
        module = detected.stem[: -len("_detected")]
        try:
            records = json.loads(detected.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not records:
            continue
        if isinstance(records, dict):
            records = [records]
        sample = [
            {k: v for k, v in r.items() if k in ("matched_indicator", "url", "domain", "process_name",
                                                   "proc_name", "name", "bundle_id", "isodate", "timestamp")}
            or r
            for r in records[:5]
            if isinstance(r, dict)
        ]
        findings.append(Finding(
            severity="critical", category="mvt",
            title=f"mvt detectó {len(records)} coincidencia(s) en el módulo {module}",
            detail="Registros del equipo coinciden con indicadores de compromiso publicados. "
                   "Revisa el fichero completo en la carpeta de resultados.",
            evidence={"module": module, "count": len(records), "file": str(detected), "sample": sample},
        ))
    if not findings:
        findings.append(Finding(
            severity="clean", category="mvt",
            title="mvt-ios no encontró coincidencias con indicadores",
            detail=f"{len(modules)} módulos analizados sobre la copia de seguridad descifrada.",
            evidence={"modules": len(modules)},
        ))
    return findings, modules


def _extract_shutdown_from_tar(path: Path) -> str | None:
    with tarfile.open(path, mode="r:*") as tar:
        for member in tar:
            if member.isfile() and member.name.endswith("shutdown.log"):
                fh = tar.extractfile(member)
                return fh.read().decode("utf-8", errors="replace") if fh else None
    return None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class DeepExtraction:
    def __init__(self, udid: str, work_dir: Path, services_factory: Callable[[str], Any],
                 password: str | None = None, iocs: IocChecker | None = None,
                 device: DeviceInfo | None = None, components: list[str] | None = None,
                 storage_dir: Path | None = None,
                 command_runner: Callable[..., Awaitable[int]] | None = None,
                 leapp_runner: Callable[..., Awaitable[Any]] | None = None) -> None:
        self.leapp_run = leapp_runner
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12],
            kind="deep",
            udid=udid,
            device=device,
            started_at=_now(),
            steps=[StepStatus(id=i, label=l) for i, l in STEPS],
        )
        chosen = set(COMPONENTS if not components else components) & set(COMPONENTS)
        if chosen & {"mvt", "analysis", "decode"}:
            chosen.add("backup")  # todos trabajan sobre la copia descifrada
        if not chosen:
            raise DeepExtractionError("Selecciona al menos un elemento para extraer")
        self.components = chosen
        self.need_backup = "backup" in chosen
        self.root = (storage_dir or work_dir) / "deep" / self.report.scan_id
        self.report.output_dir = str(self.root)
        self.work_dir = work_dir
        self.services_factory = services_factory
        self._user_password = password
        self.iocs = iocs or IocChecker()
        self.run_command = command_runner or self._run_command
        self.skip_sysdiagnose = asyncio.Event()
        self._progress: ProgressCallback | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._last_emit = 0.0
        self._max_pct = 0
        self._mvt_alerts: dict[str, int] = {}
        self._mvt_ioc_lines: list[str] = []
        self.retry_wait = 3.0
        self.size_settle_seconds = 5.0

    # ---------------------------------------------------------- utilidades
    def _step(self, step_id: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == step_id)

    def _base_percent(self, step_id: str) -> int:
        total = 0
        for sid, _ in STEPS:
            if sid == step_id:
                return total
            total += WEIGHTS[sid]
        return total

    async def _emit(self, step_id: str, fraction: float, message: str) -> None:
        pct = self._base_percent(step_id) + int(WEIGHTS[step_id] * max(0.0, min(fraction, 1.0)))
        pct = min(pct, 99)
        if pct < self._max_pct:
            return  # aviso atrasado de un paso anterior: la barra nunca retrocede
        self._max_pct = pct
        if self._progress:
            await self._progress(self.report, pct, message)

    def _emit_threadsafe(self, step_id: str, fraction: float, message: str) -> None:
        now = time.monotonic()
        if now - self._last_emit < 1.0 and fraction < 1.0:
            return
        self._last_emit = now
        coro = self._emit(step_id, fraction, message)
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self._loop and running is not None:
            running.create_task(coro)
        elif self._loop is not None:
            asyncio.run_coroutine_threadsafe(coro, self._loop)

    def _skip(self, step_id: str) -> None:
        st = self._step(step_id)
        st.status, st.detail = "skipped", "No seleccionado para esta extracción"

    async def _sim_step(self, svc: Any) -> None:
        from .sim_scanner import SimHistory, analyze_sim, compare_with_previous, parse_sim, snapshot

        r = self.report
        st = await self._begin("sim", "Leyendo SIM física y eSIM…")
        try:
            data = await svc.sim_values()
            product = r.device.product_type if r.device else None
            r.sim = parse_sim(data.get("lockdown") or {}, data.get("mobilegestalt") or {}, product)
            profiles: dict = {}
            try:
                profiles = await svc.profiles()
            except Exception:
                pass
            r.findings += analyze_sim(r.sim, profiles, product)
            if r.sim.has_cellular:
                history = SimHistory(self.work_dir)
                previous = history.load(r.udid)
                current = snapshot(r.sim)
                if previous:
                    r.findings += compare_with_previous(current, previous[-1])
                history.append(r.udid, current)
            st.status = "done"
            st.detail = f"{len(r.sim.lines)} línea(s)" if r.sim.has_cellular else "Sin módem celular"
        except Exception as exc:
            st.status, st.detail = "error", str(exc)
            log.warning("No se pudo analizar la SIM: %s", exc)

    async def _begin(self, step_id: str, message: str) -> StepStatus:
        st = self._step(step_id)
        st.status = "running"
        await self._emit(step_id, 0, message)
        return st

    async def _run_command(self, cmd: list[str], env: dict[str, str], on_line: Callable[[str], None]) -> int:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env,
        )
        assert proc.stdout is not None
        async for raw in proc.stdout:
            on_line(raw.decode("utf-8", errors="replace").rstrip())
        return await proc.wait()

    # ------------------------------------------------------------- ejecución
    async def run(self, progress: ProgressCallback) -> ScanReport:
        self._progress = progress
        self._loop = asyncio.get_running_loop()
        r = self.report
        temp_password: str | None = None
        password_active_on_device = False

        try:
            self.root.mkdir(parents=True, exist_ok=True)
            backup_dir = self.root / "backup"
            decrypted_dir = self.root / "decrypted"
            results_dir = self.root / "mvt_results"

            # 0. Indicadores de compromiso -----------------------------------
            await self._iocs_step(await self._begin("iocs", "Cargando y actualizando indicadores de compromiso…"))

            if not self.need_backup:
                for sid in COMPONENT_STEPS["backup"]:
                    self._skip(sid)
            if "mvt" not in self.components:
                self._skip("mvt")
            async with self.services_factory(r.udid) as svc:
                if self.need_backup:
                    # 1. Preparar cifrado ------------------------------------------
                    st = await self._begin("prepare", "Comprobando el cifrado de respaldos…")
                    will_encrypt = await svc.backup_will_encrypt()
                    if will_encrypt:
                        if not self._user_password:
                            raise DeepExtractionError(
                                "El equipo ya tiene una contraseña de respaldo: introdúcela para continuar"
                            )
                        password = self._user_password
                        st.detail = "Se usa la contraseña de respaldo existente"
                    else:
                        temp_password = secrets.token_urlsafe(18)
                        await self._emit("prepare", 0.5, "Activando cifrado temporal (el equipo puede pedir su código)…")
                        await svc.change_backup_password(backup_dir, old="", new=temp_password)
                        password_active_on_device = True
                        password = temp_password
                        st.detail = "Cifrado temporal activado"
                    st.status = "done"

                    # 2. Copia de seguridad ----------------------------------------
                    st = await self._begin("backup", "Creando copia de seguridad cifrada…")

                    def on_backup(value: Any) -> None:
                        try:
                            pct = float(value)
                        except (TypeError, ValueError):
                            return
                        frac = pct / 100 if pct > 1 else pct
                        self._emit_threadsafe("backup", frac, f"Creando copia de seguridad cifrada… {int(frac * 100)}%")

                    backup_path = await svc.create_backup(backup_dir, on_backup)
                    st.status, st.detail = "done", str(backup_path)

                    # 3. Restaurar --------------------------------------------------
                    st = await self._begin("restore", "Retirando el cifrado temporal del equipo…")
                    if temp_password:
                        failure = await self._remove_password(temp_password)
                        if failure is None:
                            password_active_on_device = False
                            st.status, st.detail = "done", "Cifrado temporal retirado"
                        else:
                            st.status, st.detail = "error", str(failure)
                            log.error("No se pudo retirar el cifrado temporal todavía: %s", failure)
                    else:
                        st.status, st.detail = "skipped", "La contraseña del propietario no se modifica"


                    # 4. Descifrar --------------------------------------------------
                    st = await self._begin("decrypt", "Descifrando la copia de seguridad…")
                    env = {**os.environ, "COLUMNS": "240", "MVT_IOS_BACKUP_PASSWORD": password}
                    code = await self.run_command(
                        mvt_command("decrypt-backup", "-d", str(decrypted_dir), str(backup_path)),
                        env, lambda line: self._mvt_line("decrypt", line),
                    )
                    if code != 0 or not decrypted_dir.exists():
                        raise DeepExtractionError(
                            "No se pudo descifrar la copia: la contraseña de respaldo no coincide. "
                            "Suele ocurrir cuando el equipo conserva una contraseña de respaldo de una "
                            "ejecución anterior interrumpida. Retírala en el equipo (Ajustes › General › "
                            "Transferir o restablecer › Restablecer › Restablecer todos los ajustes; no "
                            "borra datos) y repite la extracción."
                        )
                    st.status = "done"

                    if "mvt" in self.components:
                        # 5. mvt check-backup ------------------------------------------
                        st = await self._begin("mvt", "Analizando la copia con mvt-ios…")
                        self._mvt_modules_seen = 0
                        results_dir.mkdir(parents=True, exist_ok=True)
                        env_check = {k: v for k, v in env.items() if k != "MVT_IOS_BACKUP_PASSWORD"}
                        code = await self.run_command(
                            mvt_command("check-backup", "--output", str(results_dir), str(decrypted_dir)),
                            env_check, lambda line: self._mvt_line("mvt", line),
                        )
                        found, modules = parse_mvt_results(results_dir)
                        serious = {k: v for k, v in self._mvt_alerts.items() if k in ("CRITICAL", "HIGH") and v}
                        if serious and not any(f.severity == "critical" for f in found):
                            found = [f for f in found if f.severity != "clean"]
                            found.append(Finding(
                                severity="critical", category="mvt",
                                title="mvt-ios generó alertas de severidad alta o crítica",
                                detail="Revisa los ficheros de la carpeta de resultados de mvt para ver el detalle.",
                                evidence={"alerts": self._mvt_alerts, "results_dir": str(results_dir)},
                            ))
                        elif self._mvt_alerts:
                            found.append(Finding(
                                severity="info", category="mvt", title="Resumen de alertas de mvt-ios",
                                detail=", ".join(f"{v} {k}" for k, v in sorted(self._mvt_alerts.items())),
                                evidence={"alerts": self._mvt_alerts},
                            ))
                        r.findings += found
                        r.mvt_modules = modules
                        st.status = "done" if code == 0 else "error"
                        st.detail = f"{len(modules)} módulos" + ("" if code == 0 else f" (mvt terminó con código {code})")

                        if self._mvt_ioc_lines:
                            r.notes.append("mvt informó sobre los indicadores: " + " | ".join(self._mvt_ioc_lines))

                # Sysdiagnose existentes antes de pedir uno nuevo (para reconocer el nuevo después).
                sysdiag_baseline = (
                    {e["path"] for e in await self._safe_crash_entries(svc)}
                    if "sysdiagnose" in self.components else set()
                )

                # 6. Apps, perfiles y registros del equipo ----------------------
                if "device" in self.components:
                    await self._device_step(svc)
                else:
                    self._skip("device")

                # 7. Análisis adicional de la copia -----------------------------
                if "analysis" in self.components:
                    await self._analysis_step(decrypted_dir, results_dir)
                else:
                    self._skip("analysis")

                # 8. SIM física y eSIM -------------------------------------------
                if "sim" in self.components:
                    await self._sim_step(svc)
                else:
                    self._skip("sim")

                # 9. Sysdiagnose -----------------------------------------------
                if "sysdiagnose" in self.components:
                    await self._sysdiagnose_step(svc, sysdiag_baseline)
                else:
                    self._skip("sysdiagnose")

                # 10. Decodificación ampliada (al final: ya no necesita el equipo conectado) ----
                if "decode" in self.components:
                    await self._decode_step(decrypted_dir)
                else:
                    self._skip("decode")

            r.status = "finished"
        except Exception as exc:
            log.exception("Extracción profunda fallida")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        finally:
            if password_active_on_device and temp_password:
                await self._emergency_remove_password(temp_password)

        r.findings.append(Finding(
            severity="info", category="backup", title="Datos sensibles en esta computadora",
            detail="La copia descifrada contiene mensajes, historial y otros datos personales. "
                   "Elimínala con la Limpieza segura cuando termines la revisión.",
            evidence={"output_dir": r.output_dir},
        ))
        r.finished_at = _now()
        self._save()
        await progress(r, 100, "Extracción completada" if r.status == "finished" else "Extracción con errores")
        return r

    async def _decode_step(self, decrypted_dir: Path) -> None:
        """iLEAPP sobre la copia descifrada y, si lo hay, sobre el sysdiagnose."""
        from . import leapp

        r = self.report
        st = await self._begin("decode", "Decodificando artefactos con iLEAPP…")
        if not (decrypted_dir / "Manifest.db").exists():
            st.status, st.detail = "skipped", "No hay copia descifrada que decodificar"
            return
        sysdiag = sorted((self.root / "sysdiagnose").glob("*.tar.gz")) if (self.root / "sysdiagnose").is_dir() else []
        passes = [("itunes", decrypted_dir, "iLEAPP_copia", "copia de seguridad")]
        passes += [("gz", sysdiag[-1], "iLEAPP_sysdiagnose", "sysdiagnose")] if sysdiag else []
        runner = self.leapp_run or leapp.run
        out_base = self.root / "decodificacion"
        done: list[str] = []
        for i, (input_type, source, folder, label) in enumerate(passes):
            lo, hi = i / len(passes), (i + 1) / len(passes)

            def on_progress(f: float, m: str, lo: float = lo, hi: float = hi, label: str = label) -> None:
                self._emit_threadsafe("decode", (lo + f * (hi - lo)) * 0.97, f"{m} · {label}")

            try:
                outcome = await runner("ileapp", input_type, [source], out_base, on_progress,
                                       folder=folder, source=label)
            except leapp.LeappUnavailable as exc:
                st.status, st.detail = "skipped", str(exc)
                return
            except Exception as exc:
                log.warning("iLEAPP falló (%s): %s", label, exc)
                r.findings.append(Finding(severity="warning", category="decodificacion",
                                          title=f"La decodificación ampliada no se completó ({label})",
                                          detail=str(exc)))
                continue
            r.findings.append(leapp.finding(outcome))
            r.decoded += outcome.decoded
            r.leapp.append(outcome.run)
            r.artifacts.update(outcome.artifacts)
            done.append(f"{label}: {outcome.run.artifacts:,} artefactos, {outcome.run.records:,} registros")
        if done:
            st.status, st.detail = "done", " · ".join(done)
        else:
            st.status, st.detail = "error", "iLEAPP no pudo decodificar la evidencia"

    async def _iocs_step(self, st: StepStatus) -> None:
        """Carga (y actualiza) los indicadores y deja constancia de cuáles se usaron."""
        r = self.report
        try:
            await asyncio.to_thread(self.iocs.load, True)
        except Exception as exc:
            log.warning("No se pudieron cargar los indicadores: %s", exc)
        sources = list(getattr(self.iocs, "sources", None) or [])
        if not sources:
            sources = await asyncio.to_thread(scan_sources)
        r.ioc_sources = sources
        r.ioc_status = summarize(sources)
        r.ioc_update = getattr(self.iocs, "update_note", "") or ""
        st.detail = r.ioc_status
        if not sources:
            st.status = "error"
            r.findings.append(Finding(
                severity="warning", category="iocs", title="Sin indicadores de compromiso disponibles",
                detail="No se encontraron ficheros de indicadores en este equipo. Sin ellos el análisis de mvt "
                       "no puede detectar amenazas conocidas. Conecta el equipo a internet y repite la extracción.",
            ))
            return
        st.status = "done"
        if r.ioc_update.startswith("No se pudo"):
            r.findings.append(Finding(
                severity="info", category="iocs", title="Indicadores no actualizados",
                detail=f"{r.ioc_update}. Última fecha de los ficheros locales: "
                       f"{max(s.modified for s in sources)[:10]}.",
            ))

    async def _device_step(self, svc: Any) -> None:
        """Mismas comprobaciones del escaneo rápido, integradas en la extracción profunda."""
        r = self.report
        st = await self._begin("device", "Revisando apps, perfiles y registros del equipo…")
        done, failed = [], []

        try:
            r.apps, found = analyze_apps(await svc.installed_apps(), self.iocs)
            r.findings += found
            done.append(f"{len(r.apps)} apps")
        except Exception as exc:
            failed.append("apps")
            log.warning("No se pudieron revisar las apps: %s", exc)

        try:
            profiles = await svc.profiles()
            try:
                cloud = await svc.cloud_configuration()
            except Exception:
                cloud = {}
            r.profiles, found = analyze_profiles(profiles, cloud, self.iocs)
            r.findings += found
            done.append(f"{len(r.profiles)} perfiles")
        except Exception as exc:
            failed.append("perfiles")
            log.warning("No se pudieron revisar los perfiles: %s", exc)

        try:
            r.crashes, found = analyze_crashes(await svc.crash_entries(), self.iocs)
            r.findings += found
            done.append(f"{len(r.crashes)} informes de fallos")
        except Exception as exc:
            failed.append("registros de fallos")
            log.warning("No se pudieron revisar los registros de fallos: %s", exc)

        if failed and not done:
            st.status, st.detail = "error", "No se pudo leer: " + ", ".join(failed)
        else:
            st.status = "done"
            st.detail = ", ".join(done) + (f" (sin acceso a: {', '.join(failed)})" if failed else "")

    async def _analysis_step(self, decrypted_dir: Path, results_dir: Path) -> None:
        st = await self._begin("analysis", "Buscando rastros de jailbreak y permisos inusuales…")
        try:
            found = await asyncio.to_thread(analyze_backup, decrypted_dir, results_dir)
            self.report.findings += found
            st.status, st.detail = "done", f"{len(found)} comprobaciones"
        except Exception as exc:
            st.status, st.detail = "error", str(exc)
            log.warning("El análisis adicional falló: %s", exc)

    async def _safe_crash_entries(self, svc: Any, flush: bool = False) -> list[dict]:
        try:
            return await svc.crash_entries(flush=flush)
        except Exception as exc:
            log.warning("No se pudieron listar los registros de diagnóstico: %s", exc)
            return []

    def _mvt_line(self, step_id: str, line: str) -> None:
        if not line:
            return
        if step_id == "decrypt":
            # mvt escribe varias líneas por archivo descifrado: solo se cuentan.
            if "Decrypted file" in line:
                self._decrypted_files = getattr(self, "_decrypted_files", 0) + 1
                n = self._decrypted_files
                self._emit_threadsafe("decrypt", min(n / 40000, 0.95), f"Descifrando la copia… {n:,} archivos")
                if n % 5000 == 0:
                    log.info("mvt: %s archivos descifrados", f"{n:,}")
                return
            if re.search(r"WARNING|ERROR|CRITICAL|Traceback|Failed|Unable", line):
                log.warning("mvt: %s", line[-300:])
            return

        if step_id == "mvt" and re.search(r"indicators?", line, re.I) and len(self._mvt_ioc_lines) < 6:
            self._mvt_ioc_lines.append(re.sub(r"\s+", " ", line)[-160:])
        m = MVT_ALERTS_RE.search(line)
        if m:
            self._mvt_alerts[m.group(2).upper()] = int(m.group(1))
        if re.search(r"WARNING|ERROR|CRITICAL|Traceback|detected|Running module|Loaded|MVT produced", line, re.I):
            level = logging.WARNING if re.search(r"WARNING|ERROR|CRITICAL|Traceback", line) else logging.INFO
            log.log(level, "mvt: %s", line[-300:])
        if step_id == "mvt" and MVT_MODULE_RE.search(line):
            self._mvt_modules_seen = getattr(self, "_mvt_modules_seen", 0) + 1
            frac = min(self._mvt_modules_seen / 45, 0.95)  # ~45 módulos en un respaldo iOS
            self._emit_threadsafe("mvt", frac, f"Analizando con mvt-ios… ({self._mvt_modules_seen} módulos)")

    async def _sysdiagnose_step(self, svc: Any, baseline: set[str]) -> None:
        st = await self._begin(
            "sysdiagnose",
            "Genera un sysdiagnose: pulsa a la vez ambos botones de volumen y el botón superior "
            "durante 1 segundo. El equipo vibrará o hará una captura. Puede tardar hasta 10 minutos.",
        )
        st.detail = "Esperando que el equipo genere el sysdiagnose…"
        deadline = time.monotonic() + SYSDIAGNOSE_TIMEOUT
        archive: dict | None = None
        while time.monotonic() < deadline and not self.skip_sysdiagnose.is_set():
            entries = await self._safe_crash_entries(svc, flush=True)
            new = [e for e in entries if e["path"] not in baseline and "sysdiagnose" in e["path"]
                   and e["path"].endswith((".tar.gz", ".tgz"))]
            if new:
                archive = max(new, key=lambda e: e.get("modified") or "")
                break
            elapsed = SYSDIAGNOSE_TIMEOUT - (deadline - time.monotonic())
            await self._emit("sysdiagnose", min(elapsed / SYSDIAGNOSE_TIMEOUT, 0.6),
                             "Esperando el sysdiagnose del equipo (pulsa los botones de volumen + superior)…")
            try:
                await asyncio.wait_for(self.skip_sysdiagnose.wait(), timeout=10)
            except asyncio.TimeoutError:
                pass

        if archive is None:
            st.status = "skipped"
            st.detail = "Omitido por el usuario" if self.skip_sysdiagnose.is_set() else "No se generó a tiempo"
            self.report.findings.append(Finding(
                severity="info", category="sysdiagnose", title="Sysdiagnose no analizado",
                detail="Sin sysdiagnose no se revisa shutdown.log. Puedes repetir la extracción para incluirlo.",
            ))
            return

        # El archivo aparece antes de terminar de escribirse: se espera a que su tamaño se estabilice.
        await self._emit("sysdiagnose", 0.7, "Copiando el sysdiagnose…")
        size = -1
        for _ in range(30):
            current = next((e.get("size") for e in await self._safe_crash_entries(svc) if e["path"] == archive["path"]), None)
            if current and current == size:
                break
            size = current or -1
            await asyncio.sleep(self.size_settle_seconds)

        local = await svc.pull_crash_file(archive["path"], self.root / "sysdiagnose")
        self.report.artifacts[str(local)] = await asyncio.to_thread(_sha256, local)
        await self._emit("sysdiagnose", 0.9, "Analizando shutdown.log…")
        text = await asyncio.to_thread(_extract_shutdown_from_tar, local)
        if text is None:
            st.status, st.detail = "done", "El sysdiagnose no contiene shutdown.log"
            return
        if not self.iocs.loaded:
            await asyncio.to_thread(self.iocs.load, False)
        self.report.findings += analyze_shutdown(text, self.iocs, archive["path"])
        st.status, st.detail = "done", f"Analizado {local.name}"

    async def _remove_password(self, temp_password: str, attempts: int = 3) -> Exception | None:
        """Retira el cifrado temporal con una conexión nueva (la del respaldo la cierra el equipo).

        Devuelve None si lo consiguió, o el último error tras agotar los intentos.
        """
        last: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                async with self.services_factory(self.report.udid) as svc:
                    await svc.change_backup_password(self.root / "backup", old=temp_password, new="")
                log.info("Cifrado temporal retirado del equipo")
                return None
            except Exception as exc:
                last = exc
                log.warning("Intento %d/%d de retirar el cifrado temporal falló: %s", attempt, attempts, exc)
                if attempt < attempts:
                    await asyncio.sleep(self.retry_wait * attempt)
        return last

    async def _emergency_remove_password(self, temp_password: str) -> None:
        """Último intento de retirar el cifrado temporal si algo falló a mitad."""
        failure = await self._remove_password(temp_password)
        if failure is None:
            log.info("Cifrado temporal retirado tras el error")
            return
        log.error("No se pudo retirar el cifrado temporal: %s", failure)
        self.report.notes.append(
            "El equipo quedó con una contraseña de respaldo temporal. Retírala desde Finder "
            "(Ubicaciones › equipo › desmarcar «Encriptar respaldo local») usando esta contraseña: "
            f"{temp_password}"
        )
        self.report.findings.append(Finding(
            severity="warning", category="backup", title="Contraseña de respaldo temporal sin retirar",
            detail="No se pudo desactivar el cifrado temporal. La contraseña está en las notas del informe.",
        ))

    def _save(self) -> None:
        try:
            reports = self.work_dir / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / f"{self.report.scan_id}.json").write_text(
                self.report.model_dump_json(indent=2), encoding="utf-8"
            )
        except OSError as exc:
            log.warning("No se pudo guardar el informe: %s", exc)


HALF = 0.5
NEED_FACTOR = 2.2  # copia + versión descifrada


def needed_bytes(device: DeviceInfo | None) -> int | None:
    if device is None or device.disk_total is None or device.disk_free is None:
        return None
    return int((device.disk_total - device.disk_free) * NEED_FACTOR)


def exceeds_half(host_free: int | None, device: DeviceInfo | None) -> bool:
    """True si la extracción ocuparía más de la mitad del espacio libre de la carpeta predeterminada."""
    need = needed_bytes(device)
    return bool(need is not None and host_free is not None and need > host_free * HALF)


def validate_destination(path: str) -> Path:
    p = Path(path).expanduser()
    if not p.is_absolute():
        raise DeepExtractionError("La carpeta de destino debe ser una ruta absoluta")
    try:
        p.mkdir(parents=True, exist_ok=True)
        probe = p / ".mmfs_write_test"
        probe.write_text("ok")
        probe.unlink()
    except OSError as exc:
        raise DeepExtractionError(f"No se puede escribir en la carpeta de destino: {exc}") from exc
    return p


def disk_requirements(host_free: int | None, device: DeviceInfo | None) -> str | None:
    """Mensaje de error si no hay espacio para la copia + su versión descifrada."""
    if host_free is None or device is None or device.disk_total is None or device.disk_free is None:
        return None
    used = device.disk_total - device.disk_free
    needed = int(used * 2.2)
    if host_free < needed:
        gb = 1000**3
        return (f"Espacio insuficiente: se necesitan unos {needed / gb:.0f} GB libres "
                f"(copia + descifrado) y hay {host_free / gb:.0f} GB.")
    return None


__all__ = ["DeepExtraction", "DeepExtractionError", "disk_requirements", "exceeds_half", "needed_bytes",
           "validate_destination", "mvt_command", "parse_mvt_results"]
