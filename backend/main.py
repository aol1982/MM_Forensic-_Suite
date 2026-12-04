"""Motor forense local (sidecar de la interfaz de escritorio).

Uso:
    python main.py                     # puerto libre, token aleatorio o FE_TOKEN
    python main.py --port 8765         # puerto fijo (desarrollo)
    python main.py --parent-watch      # termina si la interfaz se cierra (lo usa Tauri)
    python main.py --tunneld           # modo auxiliar elevado para iOS 17+
    python main.py --mvt-ios ARGS...   # ejecuta mvt-ios (lo usa la extracción profunda)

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
import sys
import threading
from contextlib import asynccontextmanager

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from starlette.applications import Starlette

from app import __version__
from app.config import ALLOWED_ORIGINS, Settings
from app.device_scanner import DeviceScanner, DeviceScannerError
from app.deep_extraction import DeepExtraction, disk_requirements
from app.device_services import DeviceServices
from app.elevation import TunnelManager, run_tunneld_blocking
from app.host_env import collect_host_environment
from app.models import (
    ActionResult,
    BackupEncryptionStatus,
    DeepExtractionRequest,
    DeviceInfo,
    HostEnvironment,
    ScanReport,
    TrustState,
    TunnelStatus,
)
from app.quick_scan import QuickScan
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

    app = FastAPI(title="iOS Info Extrac – Motor forense", version=__version__, lifespan=lifespan)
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

    @app.get("/api/devices/{udid}/backup-encryption", response_model=BackupEncryptionStatus, dependencies=auth)
    async def backup_encryption(udid: str) -> BackupEncryptionStatus:
        device = await _trusted_device(udid)
        async with DeviceServices(udid) as svc:
            will_encrypt = await svc.backup_will_encrypt()
        host = await asyncio.to_thread(collect_host_environment, settings)
        used = (device.disk_total - device.disk_free) if device.disk_total and device.disk_free else None
        return BackupEncryptionStatus(udid=udid, will_encrypt=will_encrypt,
                                      host_disk_free=host.disk_free, device_used=used)

    @app.post("/api/devices/{udid}/deep-extraction", response_model=ScanReport, dependencies=auth)
    async def start_deep_extraction(udid: str, body: DeepExtractionRequest) -> ScanReport:
        device = await _trusted_device(udid)
        host = await asyncio.to_thread(collect_host_environment, settings)
        problem = disk_requirements(host.disk_free, device)
        if problem:
            raise HTTPException(507, problem)

        job = DeepExtraction(udid, settings.work_dir, DeviceServices, password=body.password, device=device)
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

    @app.post("/api/scans/{scan_id}/skip-sysdiagnose", dependencies=auth)
    async def skip_sysdiagnose(scan_id: str) -> dict:
        job = deep_jobs.get(scan_id)
        if job is None:
            raise HTTPException(404, "Extracción no encontrada o ya terminada")
        job.skip_sysdiagnose.set()
        return {"ok": True}

    @app.get("/api/scans/{scan_id}", response_model=ScanReport, dependencies=auth)
    async def get_scan(scan_id: str) -> ScanReport:
        if scan_id not in scans:
            raise HTTPException(404, "Escaneo no encontrado")
        return scans[scan_id]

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


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--mvt-ios"]:
        run_mvt_ios(argv[1:])
        return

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
