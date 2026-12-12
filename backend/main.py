"""Motor de MM Forensic Suite (sidecar de la interfaz de escritorio).
Copyright (c) 2026 Alfredo Molina, MM Consulting. Todos los derechos reservados.

Uso:
    python main.py                     # puerto libre, token aleatorio o FE_TOKEN
    python main.py --port 8765         # puerto fijo (desarrollo)
    python main.py --parent-watch      # termina si la interfaz se cierra (lo usa Tauri)
    python main.py --tunneld           # modo auxiliar elevado para iOS 17+
    python main.py --mvt-ios ARGS...   # ejecuta mvt-ios (lo usa la extracción profunda)
    python main.py --saf ARGS...       # kit sysdiagnose del CERT-UE (validación cruzada)
    python main.py _pmd ARGS...        # pymobiledevice3 (lo usa el módulo forense)
    python main.py --forense ARGS...   # línea de comandos del módulo forense
    python main.py --selfcheck         # comprueba que todas las dependencias cargan

Al arrancar imprime en stdout una única línea que la interfaz lee:
    FORENSIC_ENGINE_READY {"port": 51234, "token": "...", "version": "0.1.0"}
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import socket
import subprocess
import shutil
import sys
import threading
from pathlib import Path
from contextlib import asynccontextmanager

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from starlette.applications import Starlette

from app import __version__
from app.backup_reader import BackupReader, BackupReaderError, list_mvt_results, read_mvt_module
from app.config import ALLOWED_ORIGINS, Settings, default_reports_dir
from app.device_scanner import DeviceScanner, DeviceScannerError
from app.cleanup import disk_encryption_status, list_targets, register_storage_base, secure_delete, storage_bases
from app.deep_extraction import (
    DeepExtraction, DeepExtractionError, disk_requirements, exceeds_half, needed_bytes, validate_destination,
)
from app.device_services import DeviceServices
from app.elevation import TunnelManager, run_tunneld_blocking
from app.host_env import collect_host_environment
from app.models import (
    ActionResult,
    BackupEncryptionStatus,
    CleanupRequest,
    DeepExtractionRequest,
    DeviceInfo,
    ExportRequest,
    HostEnvironment,
    RevealRequest,
    ScanReport,
    TrustState,
    TunnelStatus,
)
from app.quick_scan import QuickScan
from app.sim_scanner import SimScan
from app.traffic_scanner import TrafficScan
from app.adb_client import AdbClient, AdbError, validate_serial
from app.android_scanner import AndroidChatsScan, AndroidScan
from app.android_deep import AndroidDeepError, AndroidDeepExtraction, free_bytes, needed_bytes as android_needed_bytes, parse_df_used
from app.suite import (SuiteError, SuitePipeline, SuiteRequest, case_info, default_cases_dir,
                       module_availability)
from app.reporting import export_report
from app.security import build_token_dependency, verify_ws_token
from app.ws_manager import ConnectionManager, WebSocketLogHandler

READY_PREFIX = "FORENSIC_ENGINE_READY"
log = logging.getLogger("engine")


def create_app(settings: Settings) -> FastAPI:
    manager = ConnectionManager()
    scanner = DeviceScanner(poll_interval=settings.poll_interval)
    tunnel = TunnelManager(log_dir=settings.work_dir)
    require_token = build_token_dependency(settings.token)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        loop = asyncio.get_running_loop()
        ws_handler = WebSocketLogHandler(manager, loop)
        ws_handler.setFormatter(logging.Formatter("%(message)s"))
        logging.getLogger("engine").addHandler(ws_handler)

        async def emit(event: str, payload: dict) -> None:
            await manager.broadcast(event, payload)

        watcher = asyncio.create_task(scanner.watch(emit), name="usb-watch")
        log.info("Motor forense %s listo", __version__)
        try:
            yield
        finally:
            watcher.cancel()
            await tunnel.stop()
            logging.getLogger("engine").removeHandler(ws_handler)

    app = FastAPI(title="MM Forensic Suite – Motor", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.state.settings = settings
    app.state.scanner = scanner

    # ------------------------------------------------------------- públicos
    @app.get("/api/health")
    async def health() -> dict:
        return {"status": "ok", "version": __version__}

    # ------------------------------------------------------------ protegidos
    auth = [Depends(require_token)]

    @app.get("/api/host", response_model=HostEnvironment, dependencies=auth)
    async def host_environment() -> HostEnvironment:
        return await asyncio.to_thread(collect_host_environment, settings)

    @app.get("/api/devices", response_model=list[DeviceInfo], dependencies=auth)
    async def list_devices() -> list[DeviceInfo]:
        return await scanner.list_devices()

    @app.get("/api/devices/{udid}", response_model=DeviceInfo, dependencies=auth)
    async def get_device(udid: str, refresh: bool = False) -> DeviceInfo:
        try:
            return await scanner.get_device(udid, refresh=refresh)
        except DeviceScannerError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/api/devices/{udid}/pair", response_model=ActionResult, dependencies=auth)
    async def pair_device(udid: str) -> ActionResult:
        try:
            info = await scanner.pair(udid)
        except DeviceScannerError as exc:
            raise HTTPException(404, str(exc)) from exc
        await manager.broadcast("device_updated", info.model_dump(mode="json"))
        messages = {
            "trusted": "Equipo emparejado correctamente",
            "pending_trust": "Toca «Confiar» en la pantalla del equipo e introduce el código",
            "locked": "Desbloquea el equipo con su código y vuelve a intentarlo",
            "denied": "Se tocó «No confiar». Desconecta y vuelve a conectar el cable para reintentar",
        }
        return ActionResult(
            ok=info.trust_state.value == "trusted",
            message=messages.get(info.trust_state.value, info.error or "No se pudo emparejar"),
            device=info,
        )

    # -------------------------------------------------------------- escaneos
    scans: dict[str, ScanReport] = {}
    running: dict[str, asyncio.Task] = {}  # udid -> tarea en curso

    deep_jobs: dict[str, DeepExtraction] = {}

    async def _trusted_device(udid: str) -> DeviceInfo:
        if udid in running and not running[udid].done():
            raise HTTPException(409, "Ya hay un análisis en curso para este equipo")
        try:
            device = await scanner.get_device(udid)
        except DeviceScannerError as exc:
            raise HTTPException(404, str(exc)) from exc
        if device.trust_state != TrustState.TRUSTED:
            raise HTTPException(409, "El equipo debe estar emparejado antes de analizarlo")
        return device

    @app.post("/api/devices/{udid}/quick-scan", response_model=ScanReport, dependencies=auth)
    async def start_quick_scan(udid: str) -> ScanReport:
        device = await _trusted_device(udid)
        scan = QuickScan(udid, settings.work_dir, DeviceServices, device=device)
        scans[scan.report.scan_id] = scan.report

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id,
                "udid": report.udid,
                "percent": percent,
                "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("Escaneo rápido iniciado (%s)", scan.report.scan_id)
            report = await scan.run(progress)
            s = report.summary
            log.info(
                "Escaneo rápido terminado: %d críticos, %d advertencias",
                s["critical"], s["warning"],
            )
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))

        running[udid] = asyncio.create_task(runner(), name=f"quick-scan-{udid}")
        return scan.report

    android_meta: dict[str, dict] = {}

    async def _android_entry(client: AdbClient, serial: str) -> dict:
        try:
            validate_serial(serial)
        except AdbError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not client.available:
            raise HTTPException(503, "No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación o define MMFS_ADB.")
        try:
            listed = {d["serial"]: d for d in await client.devices()}
        except AdbError as exc:
            raise HTTPException(503, str(exc)) from exc
        entry = listed.get(serial)
        if not entry:
            raise HTTPException(404, "El equipo Android no está conectado")
        if entry["state"] != "device":
            raise HTTPException(409, f"El equipo está en estado «{entry['state']}»: desbloquéalo y acepta la depuración USB")
        return entry

    @app.get("/api/android/devices", dependencies=auth)
    async def android_devices() -> dict:
        """Equipos Android conectados, con marca, fabricante, modelo y versión (en caché por número de serie)."""
        client = AdbClient()
        if not client.available:
            return {"adb": None, "devices": [], "error": "No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación o define MMFS_ADB."}
        try:
            devices = await client.devices()
            for d in devices:
                if d["state"] == "device" and d["serial"] not in android_meta:
                    android_meta[d["serial"]] = await client.describe(d["serial"])
                d.update({k: v for k, v in android_meta.get(d["serial"], {}).items() if v})
            return {"adb": client.adb_path, "version": await client.version(), "devices": devices, "error": None}
        except AdbError as exc:
            return {"adb": client.adb_path, "devices": [], "error": str(exc)}

    @app.get("/api/android/{serial}/storage", dependencies=auth)
    async def android_storage(serial: str, components: str = "") -> dict:
        """Espacio usado en el equipo y espacio necesario para la extracción profunda."""
        client = AdbClient()
        await _android_entry(client, serial)
        try:
            used = parse_df_used((await client.shell(serial, "df", "/sdcard", timeout=20)).stdout)
        except AdbError:
            used = None
        comps = [c for c in components.split(",") if c] or ["analysis", "bugreport", "storage", "apks"]
        default_dir = settings.work_dir
        return {"used_bytes": used, "needed_bytes": android_needed_bytes(used, comps),
                "default_dir": str(default_dir), "host_free": free_bytes(default_dir)}

    @app.post("/api/android/{serial}/deep-extraction", response_model=ScanReport, dependencies=auth)
    async def start_android_deep(serial: str, body: dict) -> ScanReport:
        """Extracción profunda Android. Cuerpo: components, authorized, chats_authorized, destination, accept_default."""
        if body.get("authorized") is not True:
            raise HTTPException(400, "Falta la autorización expresa del propietario")
        client = AdbClient()
        entry = await _android_entry(client, serial)
        components = [c for c in (body.get("components") or []) if isinstance(c, str)]
        try:
            used = parse_df_used((await client.shell(serial, "df", "/sdcard", timeout=20)).stdout)
        except AdbError:
            used = None
        need = android_needed_bytes(used, components or ["analysis", "bugreport", "storage", "apks"]) or 0
        storage_dir: Path | None = None
        destination = body.get("destination")
        if destination:
            try:
                storage_dir = validate_destination(str(destination))
            except DeepExtractionError as exc:
                raise HTTPException(400, str(exc)) from exc
            free = free_bytes(storage_dir)
        else:
            free = free_bytes(settings.work_dir)
            if free is not None and need > free * 0.5 and body.get("accept_default") is not True:
                raise HTTPException(409, (
                    f"La extracción ocuparía unos {need / 1e9:.0f} GB, más de la mitad del espacio libre "
                    f"({free / 1e9:.0f} GB). Elige una carpeta de destino con más espacio "
                    "(por ejemplo un disco externo) o confirma usar la carpeta predeterminada."))
        if free is not None and need > free:
            raise HTTPException(507, f"No hay espacio suficiente: se necesitan unos {need / 1e9:.1f} GB y hay {free / 1e9:.1f} GB libres.")
        if not android_meta.get(serial):
            android_meta[serial] = await client.describe(serial)
        try:
            job = AndroidDeepExtraction(
                serial, settings.work_dir, client, components=components or None, storage_dir=storage_dir,
                authorized=True, chats_authorized=body.get("chats_authorized") is True,
                wireless=entry["wireless"], device_meta=android_meta.get(serial),
            )
        except AndroidDeepError as exc:
            raise HTTPException(400, str(exc)) from exc
        if storage_dir:
            register_storage_base(settings.work_dir, storage_dir)
        scans[job.report.scan_id] = job.report

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id, "udid": report.udid, "kind": report.kind,
                "percent": percent, "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("Extracción profunda Android iniciada (%s)", job.report.scan_id)
            report = await job.run(progress)
            log.info("Extracción profunda Android terminada: %s", report.status)
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))

        running[job.report.udid] = asyncio.create_task(runner(), name=f"android-deep-{serial}")
        return job.report

    @app.post("/api/android/{serial}/scan", response_model=ScanReport, dependencies=auth)
    async def start_android_scan(serial: str) -> ScanReport:
        try:
            validate_serial(serial)
        except AdbError as exc:
            raise HTTPException(400, str(exc)) from exc
        client = AdbClient()
        if not client.available:
            raise HTTPException(503, "No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación o define MMFS_ADB.")
        try:
            listed = {d["serial"]: d for d in await client.devices()}
        except AdbError as exc:
            raise HTTPException(503, str(exc)) from exc
        entry = listed.get(serial)
        if not entry:
            raise HTTPException(404, "El equipo Android no está conectado")
        if entry["state"] != "device":
            raise HTTPException(409, f"El equipo está en estado «{entry['state']}»: desbloquéalo y acepta la depuración USB")
        scan = AndroidScan(serial, settings.work_dir, client, wireless=entry["wireless"])
        scans[scan.report.scan_id] = scan.report

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id, "udid": report.udid, "kind": report.kind,
                "percent": percent, "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("Análisis Android iniciado (%s)", scan.report.scan_id)
            report = await scan.run(progress)
            log.info("Análisis Android terminado: %d hallazgos", len(report.findings))
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))

        running[scan.report.udid] = asyncio.create_task(runner(), name=f"android-{serial}")
        return scan.report

    @app.post("/api/android/{serial}/chats", response_model=ScanReport, dependencies=auth)
    async def start_android_chats(serial: str, body: dict) -> ScanReport:
        """Extrae chats de WhatsApp de un Android con root. Exige `authorized: true` del propietario."""
        try:
            validate_serial(serial)
        except AdbError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.get("authorized") is not True:
            raise HTTPException(400, "Falta la autorización expresa del propietario")
        client = AdbClient()
        if not client.available:
            raise HTTPException(503, "No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación o define MMFS_ADB.")
        try:
            listed = {d["serial"]: d for d in await client.devices()}
        except AdbError as exc:
            raise HTTPException(503, str(exc)) from exc
        entry = listed.get(serial)
        if not entry or entry["state"] != "device":
            raise HTTPException(409, "El equipo Android no está listo (conéctalo y autoriza la depuración USB)")
        scan = AndroidChatsScan(serial, settings.work_dir, client, authorized=True, wireless=entry["wireless"])
        scans[scan.report.scan_id] = scan.report

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id, "udid": report.udid, "kind": report.kind,
                "percent": percent, "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("Extracción de chats Android iniciada (%s)", scan.report.scan_id)
            report = await scan.run(progress)
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))

        running[scan.report.udid] = asyncio.create_task(runner(), name=f"android-chats-{serial}")
        return scan.report

    @app.post("/api/devices/{udid}/traffic-scan", response_model=ScanReport, dependencies=auth)
    async def start_traffic_scan(udid: str, body: dict) -> ScanReport:
        """Captura en vivo de IP de destino por USB. Exige `authorized: true` y limita la duración a 10 min."""
        if body.get("authorized") is not True:
            raise HTTPException(400, "Falta la autorización expresa del propietario")
        device = await _trusted_device(udid)
        try:
            seconds = int(body.get("seconds", 120))
        except (TypeError, ValueError):
            raise HTTPException(400, "Duración no válida") from None
        scan = TrafficScan(udid, settings.work_dir, DeviceServices, seconds=seconds, device=device, authorized=True)
        scans[scan.report.scan_id] = scan.report

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id, "udid": report.udid, "kind": report.kind,
                "percent": percent, "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            report = await scan.run(progress)
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))

        running[udid] = asyncio.create_task(runner(), name=f"traffic-{udid}")
        return scan.report

    @app.post("/api/devices/{udid}/sim-scan", response_model=ScanReport, dependencies=auth)
    async def start_sim_scan(udid: str) -> ScanReport:
        device = await _trusted_device(udid)
        scan = SimScan(udid, settings.work_dir, DeviceServices, device=device)
        scans[scan.report.scan_id] = scan.report

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id,
                "udid": report.udid,
                "kind": report.kind,
                "percent": percent,
                "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("Análisis de SIM/eSIM iniciado (%s)", scan.report.scan_id)
            report = await scan.run(progress)
            log.info("Análisis de SIM/eSIM terminado: %d hallazgos", len(report.findings))
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))

        running[udid] = asyncio.create_task(runner(), name=f"sim-scan-{udid}")
        return scan.report

    @app.get("/api/devices/{udid}/backup-encryption", response_model=BackupEncryptionStatus, dependencies=auth)
    async def backup_encryption(udid: str) -> BackupEncryptionStatus:
        device = await _trusted_device(udid)
        async with DeviceServices(udid) as svc:
            will_encrypt = await svc.backup_will_encrypt()
        host = await asyncio.to_thread(collect_host_environment, settings)
        used = (device.disk_total - device.disk_free) if device.disk_total and device.disk_free else None
        return BackupEncryptionStatus(udid=udid, will_encrypt=will_encrypt,
                                      host_disk_free=host.disk_free, device_used=used,
                                      needed_bytes=needed_bytes(device), default_dir=str(settings.work_dir))

    @app.get("/api/storage/free", dependencies=auth)
    async def storage_free(path: str) -> dict:
        """Espacio libre de una carpeta (para elegir el destino de una extracción)."""
        p = Path(path).expanduser()
        if not p.is_absolute():
            raise HTTPException(400, "La ruta debe ser absoluta")
        probe = p
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        try:
            return {"path": str(p), "free": shutil.disk_usage(probe).free}
        except OSError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/devices/{udid}/deep-extraction", response_model=ScanReport, dependencies=auth)
    async def start_deep_extraction(udid: str, body: DeepExtractionRequest) -> ScanReport:
        device = await _trusted_device(udid)
        host = await asyncio.to_thread(collect_host_environment, settings)
        wants_backup = not body.components or bool(set(body.components) & {"backup", "mvt", "analysis"})
        storage_dir: Path | None = None
        free = host.disk_free
        if body.destination:
            try:
                storage_dir = validate_destination(body.destination)
            except DeepExtractionError as exc:
                raise HTTPException(400, str(exc)) from exc
            free = shutil.disk_usage(storage_dir).free
        elif wants_backup and exceeds_half(host.disk_free, device) and not body.accept_default:
            need = needed_bytes(device) or 0
            raise HTTPException(409, (
                f"La extracción ocuparía unos {need / 1e9:.0f} GB, más de la mitad del espacio libre "
                f"({(host.disk_free or 0) / 1e9:.0f} GB). Elige una carpeta de destino con más espacio "
                "(por ejemplo un disco externo) o confirma usar la carpeta predeterminada."))
        problem = disk_requirements(free, device) if wants_backup else None
        if problem:
            raise HTTPException(507, problem)

        try:
            job = DeepExtraction(udid, settings.work_dir, DeviceServices, password=body.password, device=device,
                                 components=body.components, storage_dir=storage_dir)
            if storage_dir:
                register_storage_base(settings.work_dir, storage_dir)
        except DeepExtractionError as exc:
            raise HTTPException(400, str(exc)) from exc
        scans[job.report.scan_id] = job.report
        deep_jobs[job.report.scan_id] = job

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id,
                "udid": report.udid,
                "kind": report.kind,
                "percent": percent,
                "message": message,
                "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("Extracción profunda iniciada (%s)", job.report.scan_id)
            report = await job.run(progress)
            s = report.summary
            log.info("Extracción profunda terminada: %d críticos, %d advertencias", s["critical"], s["warning"])
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))
            deep_jobs.pop(report.scan_id, None)

        running[udid] = asyncio.create_task(runner(), name=f"deep-{udid}")
        return job.report

    # ------------------------------------------------------------ MM Forensic Suite
    suite_jobs: dict[str, SuitePipeline] = {}
    viewers: dict[str, str] = {}

    @app.get("/api/suite/modules", dependencies=auth)
    async def suite_modules() -> dict:
        return {"modules": await asyncio.to_thread(module_availability),
                "default_cases_dir": str(default_cases_dir())}

    @app.post("/api/suite/case-info", dependencies=auth)
    async def suite_case_info(body: RevealRequest) -> dict:
        return await asyncio.to_thread(case_info, body.path)

    @app.post("/api/devices/{udid}/suite", response_model=ScanReport, dependencies=auth)
    async def start_suite(udid: str, body: SuiteRequest) -> ScanReport:
        needs = any(m in body.modules for m in ("auditoria", "adquisicion", "sysdiagnose", "red_vivo"))
        if needs:
            device = await _trusted_device(udid)
        else:
            if udid in running and not running[udid].done():
                raise HTTPException(409, "Ya hay un análisis en curso para este equipo")
            try:  # análisis de un caso ya adquirido: el equipo puede no estar conectado
                device = await scanner.get_device(udid)
            except Exception:  # noqa: BLE001
                device = None
        if "adquisicion" in body.modules:
            if not body.password:
                raise HTTPException(400, "La adquisición necesita la contraseña de la copia cifrada")
            host = await asyncio.to_thread(collect_host_environment, settings)
            problem = disk_requirements(host.disk_free, device)
            if problem:
                raise HTTPException(507, problem)
        try:
            job = SuitePipeline(udid, settings.work_dir, DeviceServices, body, device=device)
        except SuiteError as exc:
            raise HTTPException(400, str(exc)) from exc
        scans[job.report.scan_id] = job.report
        suite_jobs[job.report.scan_id] = job

        async def progress(report: ScanReport, percent: int, message: str) -> None:
            await manager.broadcast("scan_progress", {
                "scan_id": report.scan_id, "udid": report.udid, "kind": report.kind, "percent": percent,
                "message": message, "steps": [st.model_dump() for st in report.steps],
            })

        async def runner() -> None:
            log.info("MM Forensic Suite: %s (%s)", ", ".join(job.modules), job.report.scan_id)
            report = await job.run(progress)
            s = report.summary
            log.info("Ejecución terminada: %d críticos, %d advertencias", s["critical"], s["warning"])
            await manager.broadcast("scan_finished", report.model_dump(mode="json"))
            suite_jobs.pop(report.scan_id, None)

        running[udid] = asyncio.create_task(runner(), name=f"suite-{udid}")
        return job.report

    @app.post("/api/suite/viewer", dependencies=auth)
    async def open_viewer(body: RevealRequest) -> dict:
        """Abre el visor del caso (mensajes, fotos, línea de tiempo, mapa, red, informe) en el navegador."""
        root = str(Path(body.path).expanduser().resolve())
        if not (Path(root) / "caso.json").is_file():
            raise HTTPException(404, "La carpeta no es un caso de MM Forensic Suite")
        url = viewers.get(root)
        if not url:
            from werkzeug.serving import make_server
            from forense.visor.app import crear_app

            visor = crear_app(root)
            server = make_server("127.0.0.1", 0, visor, threaded=True)
            url = f"http://127.0.0.1:{server.server_port}/?token={visor.config['TOKEN']}"
            threading.Thread(target=server.serve_forever, daemon=True, name="visor").start()
            viewers[root] = url
        import webbrowser

        webbrowser.open(url)
        return {"url": url}

    @app.post("/api/scans/{scan_id}/skip-sysdiagnose", dependencies=auth)
    async def skip_sysdiagnose(scan_id: str) -> dict:
        job = deep_jobs.get(scan_id) or suite_jobs.get(scan_id)
        if job is None:
            raise HTTPException(404, "Extracción no encontrada o ya terminada")
        job.skip_sysdiagnose.set()
        return {"ok": True}

    def _load_report(scan_id: str) -> ScanReport:
        if scan_id in scans:
            return scans[scan_id]
        path = settings.work_dir / "reports" / f"{scan_id}.json"
        if not path.is_file() or path.parent != (settings.work_dir / "reports"):
            raise HTTPException(404, "Escaneo no encontrado")
        return ScanReport.model_validate_json(path.read_text(encoding="utf-8"))

    @app.get("/api/scans", dependencies=auth)
    async def list_scans() -> list[dict]:
        out = []
        for path in sorted((settings.work_dir / "reports").glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                r = ScanReport.model_validate_json(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            out.append({
                "scan_id": r.scan_id, "kind": r.kind, "udid": r.udid, "status": r.status,
                "device": r.device.marketing_name if r.device else None,
                "started_at": r.started_at, "finished_at": r.finished_at,
                "verdict": r.verdict, "summary": r.summary,
            })
        return out

    @app.get("/api/scans/{scan_id}", response_model=ScanReport, dependencies=auth)
    async def get_scan(scan_id: str) -> ScanReport:
        return _load_report(scan_id)

    exported_dirs: set[Path] = set()

    @app.get("/api/export/default-dir", dependencies=auth)
    async def export_default_dir() -> dict:
        return {"directory": str(default_reports_dir())}

    @app.post("/api/scans/{scan_id}/export", dependencies=auth)
    async def export_scan(scan_id: str, body: ExportRequest) -> dict:
        report = _load_report(scan_id)
        if report.status == "running":
            raise HTTPException(409, "El análisis aún no ha terminado")
        out_root = Path(body.directory).expanduser() if body.directory else default_reports_dir()
        if not out_root.is_absolute():
            raise HTTPException(400, "La carpeta de destino debe ser una ruta absoluta")
        try:
            out_root.mkdir(parents=True, exist_ok=True)
            probe = out_root / ".escritura_prueba"
            probe.write_text("ok")
            probe.unlink()
        except OSError as exc:
            raise HTTPException(400, f"No se puede escribir en esa carpeta: {exc}")
        result = await asyncio.to_thread(
            export_report, report, out_root, body.examiner, body.case_number, body.notes,
        )
        exported_dirs.add(Path(result["directory"]).resolve())
        log.info("Informe exportado: %s", result["directory"])
        return result

    @app.post("/api/reveal", dependencies=auth)
    async def reveal(body: RevealRequest) -> dict:
        """Muestra un fichero o carpeta de trabajo o de informes exportados en el gestor de archivos."""
        target = Path(body.path).resolve()
        roots = [settings.work_dir.resolve(), *exported_dirs]
        roots += [b.resolve() for b in storage_bases(settings.work_dir)]
        roots += [Path(r.output_dir).resolve() for r in scans.values() if r.output_dir]
        if not target.exists() or not any(root in (target, *target.parents) for root in roots):
            raise HTTPException(400, "Ruta fuera de las carpetas de la aplicación")
        if sys.platform == "darwin":
            cmd = ["open", "-R", str(target)]
        elif sys.platform == "win32":
            cmd = ["explorer", f"/select,{target}"]
        else:
            cmd = ["xdg-open", str(target if target.is_dir() else target.parent)]
        await asyncio.to_thread(subprocess.Popen, cmd)
        return {"ok": True}

    @app.get("/api/leapp", dependencies=auth)
    async def leapp_status() -> dict:
        """Disponibilidad de iLEAPP y ALEAPP en esta instalación."""
        from app import leapp

        return await asyncio.to_thread(leapp.availability)

    @app.post("/api/scans/{scan_id}/open-decoded", dependencies=auth)
    async def open_decoded(scan_id: str, body: dict) -> dict:
        """Abre el informe de iLEAPP/ALEAPP de un análisis (la ruta sale del propio informe, no del cliente)."""
        report = _load_report(scan_id)
        try:
            entry = report.leapp[int(body.get("index", 0))]
        except (IndexError, TypeError, ValueError) as exc:
            raise HTTPException(404, "Este análisis no tiene informe de decodificación") from exc
        folder = Path(entry.report_dir)
        index = Path(entry.index_html) if entry.index_html else None
        if body.get("reveal") or index is None or not index.is_file():
            target = folder
            if not target.is_dir():
                raise HTTPException(404, "La carpeta del informe ya no existe")
            cmd = {"darwin": ["open", str(target)], "win32": ["explorer", str(target)]}.get(sys.platform, ["xdg-open", str(target)])
        else:
            if index.name != "index.html" or index.parent != folder:
                raise HTTPException(400, "Informe no válido")
            if sys.platform == "win32":
                await asyncio.to_thread(os.startfile, str(index))  # type: ignore[attr-defined]
                return {"ok": True}
            cmd = ["open", str(index)] if sys.platform == "darwin" else ["xdg-open", str(index)]
        await asyncio.to_thread(subprocess.Popen, cmd)
        return {"ok": True}

    # ------------------------------------------------- explorador de la copia
    def _reader(scan_id: str) -> tuple[BackupReader, Path]:
        if scan_id in deep_jobs:
            raise HTTPException(409, "La extracción sigue en curso")
        report = _load_report(scan_id)
        if report.kind != "deep" or not report.output_dir:
            raise HTTPException(400, "Solo las extracciones profundas tienen copia que explorar")
        root = Path(report.output_dir)
        try:
            return BackupReader(root / "decrypted"), root / "mvt_results"
        except BackupReaderError as exc:
            raise HTTPException(404, str(exc))

    def _explore(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except BackupReaderError as exc:
            raise HTTPException(400, str(exc))

    @app.get("/api/scans/{scan_id}/explore/summary", dependencies=auth)
    async def explore_summary(scan_id: str) -> dict:
        reader, results = _reader(scan_id)
        return await asyncio.to_thread(lambda: {
            "stats": reader.stats(), "domains": reader.domains(), "quick": reader.quick_views(),
            "mvt": list_mvt_results(results) if results.is_dir() else [],
        })

    @app.get("/api/scans/{scan_id}/explore/files", dependencies=auth)
    async def explore_files(scan_id: str, domain: str | None = None, q: str | None = None,
                            offset: int = 0, limit: int = 200) -> dict:
        reader, _ = _reader(scan_id)
        return await asyncio.to_thread(_explore, reader.files, domain, q, offset, limit)

    @app.get("/api/scans/{scan_id}/explore/file", dependencies=auth)
    async def explore_file(scan_id: str, file_id: str | None = None, root_file: str | None = None) -> dict:
        reader, _ = _reader(scan_id)
        return await asyncio.to_thread(_explore, reader.info, file_id, root_file)

    @app.get("/api/scans/{scan_id}/explore/table", dependencies=auth)
    async def explore_table(scan_id: str, name: str, file_id: str | None = None, root_file: str | None = None,
                            offset: int = 0, limit: int = 100) -> dict:
        reader, _ = _reader(scan_id)
        return await asyncio.to_thread(_explore, reader.sqlite_rows, file_id, name, offset, limit, root_file)

    @app.get("/api/scans/{scan_id}/explore/mvt/{module}", dependencies=auth)
    async def explore_mvt(scan_id: str, module: str, offset: int = 0, limit: int = 100) -> dict:
        _, results = _reader(scan_id)
        return await asyncio.to_thread(_explore, read_mvt_module, results, module, offset, limit)

    # ---------------------------------------------------------- limpieza segura
    cleanup_task: dict[str, asyncio.Task] = {}

    @app.get("/api/cleanup", dependencies=auth)
    async def cleanup_targets() -> dict:
        targets = await asyncio.to_thread(list_targets, settings.work_dir)
        busy = {t.report.scan_id for t in deep_jobs.values()}
        return {
            "work_dir": str(settings.work_dir),
            "encryption": await asyncio.to_thread(disk_encryption_status),
            "targets": [
                {"scan_id": t.scan_id, "path": str(t.path), "size": t.size, "files": t.files,
                 "created": t.created, "kind": t.path.parent.name, "in_use": t.scan_id in busy}
                for t in targets
            ],
        }

    @app.post("/api/cleanup", dependencies=auth)
    async def start_cleanup(body: CleanupRequest) -> dict:
        if "current" in cleanup_task and not cleanup_task["current"].done():
            raise HTTPException(409, "Ya hay una limpieza en curso")
        targets = {t.scan_id: t for t in await asyncio.to_thread(list_targets, settings.work_dir)}
        busy = {t.report.scan_id for t in deep_jobs.values()}
        selected = [targets[i] for i in body.scan_ids if i in targets and i not in busy]
        if not selected:
            raise HTTPException(400, "No hay nada que limpiar con esa selección")
        total = sum(t.size for t in selected) or 1
        loop = asyncio.get_running_loop()

        async def runner() -> None:
            results, base = [], 0
            last = [0.0]
            for t in selected:
                def progress(done: int, _total: int, message: str, offset: int = base, name: str = t.scan_id) -> None:
                    now = loop.time()
                    if now - last[0] < 0.5 and done < _total:
                        return
                    last[0] = now
                    pct = int((offset + done) / total * 100)
                    asyncio.run_coroutine_threadsafe(manager.broadcast(
                        "cleanup_progress", {"percent": min(pct, 99), "message": f"{name}: {message}"}), loop)

                results.append(await asyncio.to_thread(secure_delete, t.path, progress))
                base += t.size
            await manager.broadcast("cleanup_finished", {"results": results})

        cleanup_task["current"] = asyncio.create_task(runner(), name="cleanup")
        log.info("Limpieza segura iniciada: %d carpeta(s)", len(selected))
        return {"started": [t.scan_id for t in selected]}

    @app.get("/api/tunnel", response_model=TunnelStatus, dependencies=auth)
    async def tunnel_status() -> TunnelStatus:
        return await tunnel.status()

    @app.post("/api/tunnel/start", response_model=TunnelStatus, dependencies=auth)
    async def tunnel_start() -> TunnelStatus:
        await manager.broadcast("tunnel_starting", None)
        try:
            st = await tunnel.start()
        except Exception as exc:
            log.error("Fallo al iniciar el túnel: %s", exc)
            st = TunnelStatus(running=False, detail=str(exc))
        await manager.broadcast("tunnel_status", st.model_dump(mode="json"))
        return st

    @app.post("/api/shutdown", dependencies=auth)
    async def shutdown() -> dict:
        log.info("Cierre solicitado por la interfaz")
        asyncio.get_running_loop().call_later(0.3, os._exit, 0)
        return {"status": "bye"}

    # -------------------------------------------------------------- WebSocket
    @app.websocket("/ws")
    async def events(websocket: WebSocket) -> None:
        if not await verify_ws_token(websocket, settings.token):
            return
        await manager.connect(websocket)
        try:
            await websocket.send_json({
                "type": "hello",
                "ts": 0,
                "payload": {
                    "version": __version__,
                    "devices": [d.model_dump(mode="json") for d in await scanner.list_devices()],
                },
            })
            while True:
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json({"type": "pong", "ts": 0, "payload": None})
        except WebSocketDisconnect:
            pass
        finally:
            await manager.disconnect(websocket)

    return app


def as_plain_asgi(app: FastAPI):
    """Sirve la app sin la capa de telemetría nativa de FastAPI.

    Algunas combinaciones recientes de FastAPI y opentelemetry-api fallan en
    cada petición (TypeError en get_logger). El motor no usa telemetría, así
    que se ejecuta directamente la pila de Starlette (middlewares + rutas).
    """

    async def asgi(scope, receive, send):
        await Starlette.__call__(app, scope, receive, send)

    return asgi


def _watch_parent() -> None:
    """Si la interfaz muere, stdin se cierra: el motor termina para no quedar huérfano."""

    def reader() -> None:
        try:
            while sys.stdin.readline():
                pass
        except Exception:
            pass
        os._exit(0)

    threading.Thread(target=reader, name="parent-watch", daemon=True).start()


def _bind_socket(host: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform != "win32":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(128)
    sock.set_inheritable(True)
    return sock


def run_mvt_ios(args: list[str]) -> None:
    """Ejecuta la CLI de mvt-ios dentro del motor (sirve también en el binario empaquetado)."""
    try:
        from mvt.ios.cli import cli
    except ImportError:
        from mvt.ios import cli

    sys.argv = ["mvt-ios", *args]
    cli()


def configure_tls() -> None:
    """Apunta OpenSSL al almacén de certificados raíz de certifi.

    El binario empaquetado no ve los certificados del sistema; sin esto fallan las
    descargas de mvt (indicadores de compromiso actualizados, lista de sufijos).
    """
    try:
        import certifi
    except ImportError:
        return
    bundle = certifi.where()
    if os.path.exists(bundle):
        for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
            os.environ.setdefault(var, bundle)


def configure_offline_suffix_list() -> None:
    """Hace que tldextract use su lista de sufijos incluida, sin descargarla.

    mvt consulta tldextract muchas veces; si la descarga de publicsuffix.org no responde,
    cada consulta espera el tiempo de espera completo y el análisis tarda horas.
    """
    try:
        import tldextract
        from tldextract import tldextract as impl

        offline = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        impl.TLD_EXTRACTOR = offline
        impl.extract = offline
        tldextract.extract = offline
    except Exception:  # noqa: BLE001 - si falla, mvt seguirá con su comportamiento normal
        pass


def selfcheck() -> int:
    """Importa las dependencias críticas; sirve para validar el binario empaquetado."""
    import importlib

    modules = [
        "cryptography.hazmat.bindings._rust",
        "pymobiledevice3.usbmux",
        "pymobiledevice3.lockdown",
        "pymobiledevice3.services.installation_proxy",
        "pymobiledevice3.services.mobilebackup2",
        "pymobiledevice3.services.afc",
        "pymobiledevice3.services.crash_reports",
        "pymobiledevice3.services.mobile_config",
        "pymobiledevice3.services.pcapd",
        "pymobiledevice3.__main__",
        "mvt.common.indicators",
        "mvt.common.updates",
        "mvt.ios.cli",
        "reportlab.platypus",
        "app.device_scanner",
        "app.deep_extraction",
        "app.reporting",
        "app.sim_scanner",
        "app.traffic_scanner",
        "app.adb_client",
        "app.android_scanner", "app.android_deep", "app.leapp",
        "app.messaging",
        "app.suite",
        "forense.adquisicion_ios",
        "forense.procesador",
        "forense.visor.app",
        "forense.dictamen",
        "iphone_backup_decrypt",
        "docx",
        "sysdiagnose.__main__",
    ]
    failed = 0
    configure_tls()
    configure_offline_suffix_list()
    import ssl

    roots = ssl.create_default_context().cert_store_stats().get("x509_ca", 0)
    if roots:
        print(f"ok      certificados raíz ({roots})")
    else:
        failed += 1
        print("FALLO   certificados raíz: el almacén está vacío")
    try:
        import tldextract
    except ImportError:  # las versiones recientes de mvt ya no usan tldextract
        tldextract = None
        print("ok      lista de sufijos sin conexión (no se usa)")
    try:
        if tldextract is None:
            raise StopIteration
        suffix = tldextract.extract("www.ejemplo.co.uk").suffix
        if suffix == "co.uk":
            print("ok      lista de sufijos sin conexión")
        else:
            failed += 1
            print(f"FALLO   lista de sufijos: se esperaba co.uk y salió {suffix!r}")
    except StopIteration:
        pass
    except Exception as exc:  # noqa: BLE001
        failed += 1
        print(f"FALLO   lista de sufijos: {exc}")
    from app.suite import unifiedlog_reader

    lector = unifiedlog_reader()
    print(f"{'ok' if lector else 'aviso'}   lector de registro unificado (Mandiant): {lector or 'no incluido'}")
    for name in modules:
        try:
            importlib.import_module(name)
            print(f"ok      {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FALLO   {name}: {exc}")
    return 1 if failed else 0



def _magic_stub_if_needed() -> None:
    """python-magic necesita libmagic; en Windows no existe y su importación se queda en un bucle.

    Solo lo usan los analizadores «coverage» y «file_stats» del kit del CERT-UE. Se registra un
    módulo sustituto para que el resto del kit cargue; esos dos analizadores fallan con un mensaje
    claro y el kit sigue con los demás.
    """
    import types

    if sys.platform != "win32":
        try:
            import magic  # noqa: F401
            return
        except Exception:
            pass

    def _no_disponible(*_a, **_k):
        raise RuntimeError("libmagic no está disponible en este sistema (analizadores coverage y file_stats)")

    stub = types.ModuleType("magic")
    stub.Magic = _no_disponible
    stub.from_file = _no_disponible
    stub.from_buffer = _no_disponible
    stub.MagicException = RuntimeError
    sys.modules["magic"] = stub

def leapp_check() -> int:
    """Comprueba que iLEAPP y ALEAPP incluidos arrancan en este sistema (lo usa la compilación)."""
    from app import leapp

    failed = 0
    for tool, name in leapp.TOOLS.items():
        try:
            print(f"{name}: {asyncio.run(leapp.tool_version(tool))}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"{name}: ERROR {exc}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    configure_tls()
    configure_offline_suffix_list()
    if argv[:1] == ["--selfcheck"]:
        sys.exit(selfcheck())
    if argv[:1] == ["--leapp-check"]:
        sys.exit(leapp_check())
    if argv[:1] == ["--mvt-ios"]:
        run_mvt_ios(argv[1:])
        return
    if argv[:1] == ["--saf"]:
        _magic_stub_if_needed()
        from sysdiagnose.__main__ import main as saf

        sys.argv = ["saf", *argv[1:]]
        saf()
        return
    if argv[:1] in (["_pmd"], ["--forense"]):
        from forense.__main__ import main as forense_main

        sys.exit(forense_main(argv if argv[0] == "_pmd" else argv[1:]))

    parser = argparse.ArgumentParser(description="Motor forense iOS/iPadOS")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--parent-watch", action="store_true")
    parser.add_argument("--tunneld", action="store_true", help="modo auxiliar elevado (iOS 17+)")
    args = parser.parse_args(argv)

    if args.tunneld:
        run_tunneld_blocking()
        return

    settings = Settings(port=args.port)
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,  # stdout queda reservado para la línea READY
    )
    settings.ensure_dirs()

    sock = _bind_socket(settings.host, settings.port)
    port = sock.getsockname()[1]
    print(f"{READY_PREFIX} " + json.dumps({"port": port, "token": settings.token, "version": __version__}), flush=True)

    if args.parent_watch:
        _watch_parent()

    config = uvicorn.Config(as_plain_asgi(create_app(settings)), log_level="warning", access_log=False)
    server = uvicorn.Server(config)
    asyncio.run(server.serve(sockets=[sock]))


if __name__ == "__main__":
    # Necesario para PyInstaller en Windows/macOS cuando hay subprocesos.
    import multiprocessing

    multiprocessing.freeze_support()
    main()
