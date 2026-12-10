"""Acceso a los servicios del dispositivo usados en los escaneos.

Aísla las llamadas a pymobiledevice3 en una sola clase para que el análisis
(quick_scan.py) pueda probarse con datos simulados y para absorber cambios de
API entre versiones de la librería. Todas las operaciones son de solo lectura.
"""
from __future__ import annotations

import asyncio

import logging
import posixpath
from datetime import datetime
from pathlib import Path
from typing import Any

from .device_scanner import _call, _get_value, create_using_usbmux

log = logging.getLogger("engine.services")

CRASH_SERVICE = "com.apple.crashreportcopymobile"
APP_ATTRIBUTES = [
    "CFBundleIdentifier",
    "CFBundleDisplayName",
    "CFBundleName",
    "CFBundleShortVersionString",
    "ApplicationType",
    "SignerIdentity",
    "ProfileValidated",
    "iTunesMetadata",
    "IsAppClip",
    "Entitlements",
]


class DeviceServices:
    def __init__(self, udid: str) -> None:
        self.udid = udid
        self.lockdown: Any = None
        self._afc: Any = None

    async def __aenter__(self) -> "DeviceServices":
        self.lockdown = await _call(create_using_usbmux, serial=self.udid, autopair=False)
        if not getattr(self.lockdown, "paired", True):
            raise RuntimeError("El equipo no está emparejado con esta computadora")
        return self

    async def __aexit__(self, *exc: Any) -> None:
        for obj in (self._afc, self.lockdown):
            close = getattr(obj, "close", None)
            if close:
                try:
                    await _call(close)
                except Exception:
                    pass

    # -------------------------------------------------------------- apps
    async def installed_apps(self) -> dict[str, dict]:
        from pymobiledevice3.services.installation_proxy import InstallationProxyService

        svc = InstallationProxyService(lockdown=self.lockdown)
        try:
            apps = await _call(svc.get_apps, application_type="Any", calculate_sizes=False)
        except TypeError:
            apps = await _call(svc.get_apps)
        if isinstance(apps, list):  # algunas versiones devuelven lista
            apps = {a.get("CFBundleIdentifier", str(i)): a for i, a in enumerate(apps)}
        return dict(apps or {})

    # ------------------------------------------------------------ SIM / eSIM
    async def sim_values(self) -> dict:
        """Valores de lockdown y MobileGestalt relacionados con módem, SIM y eSIM."""
        from .sim_scanner import MOBILEGESTALT_KEYS, SIM_KEY_RE

        values: dict = {}
        try:
            values = dict(getattr(self.lockdown, "all_values", None) or {})
        except Exception as exc:
            log.warning("No se pudieron leer los valores del equipo: %s", exc)
        product_type = values.get("ProductType")
        related = {k: v for k, v in values.items() if SIM_KEY_RE.search(str(k))}

        gestalt: dict = {}
        try:
            from pymobiledevice3.services.diagnostics import DiagnosticsService

            diag = DiagnosticsService(lockdown=self.lockdown)
            result = await _call(diag.mobilegestalt, keys=MOBILEGESTALT_KEYS)
            if isinstance(result, dict):
                gestalt = {k: v for k, v in result.items() if v is not None and k != "MobileGestaltDeprecated"}
        except Exception as exc:  # iOS 17.4+ restringe MobileGestalt
            log.info("MobileGestalt no disponible para la SIM: %s", exc)
        return {"lockdown": related, "mobilegestalt": gestalt, "product_type": product_type}

    # ------------------------------------------------- captura de tráfico
    async def capture_packets(self, seconds: int, tick: Any = None):
        """Genera (bytes, app) de los paquetes que ve pcapd durante `seconds`. Solo metadatos útiles."""
        import time as _t

        from pymobiledevice3.services.pcapd import PcapdService

        svc = PcapdService(self.lockdown)
        deadline = _t.monotonic() + seconds
        start, count, last_tick = _t.monotonic(), 0, 0.0
        stream = svc.watch()

        def unpack(pkt: Any) -> tuple[bytes, str | None]:
            app = None
            for name in ("comm", "procname", "process_name", "process"):
                v = getattr(pkt, name, None)
                if isinstance(v, str) and v:
                    app = v
                    break
            data = getattr(pkt, "data", None)
            raw = bytes(data) if isinstance(data, (bytes, bytearray)) else bytes(pkt)
            return raw, app

        if hasattr(stream, "__aiter__"):
            it = stream.__aiter__()
            while _t.monotonic() < deadline:
                try:
                    pkt = await asyncio.wait_for(it.__anext__(), max(0.1, deadline - _t.monotonic()))
                except (asyncio.TimeoutError, StopAsyncIteration):
                    break
                count += 1
                yield unpack(pkt)
                if tick and _t.monotonic() - last_tick > 2:
                    last_tick = _t.monotonic()
                    await tick(count, last_tick - start)
        else:
            it = iter(stream)
            sentinel = object()
            while _t.monotonic() < deadline:
                pkt = await asyncio.to_thread(next, it, sentinel)
                if pkt is sentinel:
                    break
                count += 1
                yield unpack(pkt)
                if tick and _t.monotonic() - last_tick > 2:
                    last_tick = _t.monotonic()
                    await tick(count, last_tick - start)

    # ---------------------------------------------------------- perfiles
    async def profiles(self) -> dict:
        from pymobiledevice3.services.mobile_config import MobileConfigService

        svc = MobileConfigService(lockdown=self.lockdown)
        return dict(await _call(svc.get_profile_list) or {})

    async def cloud_configuration(self) -> dict:
        from pymobiledevice3.services.mobile_config import MobileConfigService

        svc = MobileConfigService(lockdown=self.lockdown)
        return dict(await _call(svc.get_cloud_configuration) or {})

    # ------------------------------------------------- registros de fallos
    async def flush_crash_reports(self) -> None:
        """Mueve los informes y sysdiagnose pendientes a la carpeta compartida (no borra nada)."""
        try:
            from pymobiledevice3.services.crash_reports import CrashReportsManager

            manager = CrashReportsManager(self.lockdown)
            flush = getattr(manager, "flush", None)
            if flush:
                await _call(flush)
        except Exception as exc:
            log.debug("flush de informes de fallos no disponible: %s", exc)

    async def _crash_afc(self) -> Any:
        if self._afc is None:
            await self.flush_crash_reports()
            from pymobiledevice3.services.afc import AfcService

            self._afc = AfcService(self.lockdown, service_name=CRASH_SERVICE)
        return self._afc

    async def crash_entries(self, max_entries: int = 3000, max_depth: int = 4, flush: bool = False) -> list[dict]:
        afc = await self._crash_afc()
        if flush:
            await self.flush_crash_reports()
        out: list[dict] = []
        stack: list[tuple[str, int]] = [("/", 0)]
        while stack and len(out) < max_entries:
            path, depth = stack.pop()
            try:
                names = await _call(afc.listdir, path)
            except Exception:
                continue
            for name in names:
                if name in (".", ".."):
                    continue
                full = posixpath.join(path, name)
                try:
                    st = await _call(afc.stat, full)
                except Exception:
                    st = {}
                is_dir = str(st.get("st_ifmt", "")).endswith("S_IFDIR")
                if is_dir:
                    if depth < max_depth:
                        stack.append((full, depth + 1))
                    continue
                mtime = st.get("st_mtime")
                out.append({
                    "path": full,
                    "size": _int(st.get("st_size")),
                    "modified": mtime.isoformat() if isinstance(mtime, datetime) else (str(mtime) if mtime else None),
                })
        return out

    async def pull_crash_file(self, path: str, dest_dir: Path) -> Path:
        """Copia un fichero grande (p. ej. un sysdiagnose) sin cargarlo entero en memoria."""
        afc = await self._crash_afc()
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / posixpath.basename(path)
        pull = getattr(afc, "pull", None)
        if pull is not None:
            try:
                await _call(pull, path, str(dest_dir))
                if dest.exists():
                    return dest
            except Exception as exc:
                log.debug("afc.pull falló, se usa lectura directa: %s", exc)
        dest.write_bytes(await _call(afc.get_file_contents, path))
        return dest

    # ------------------------------------------------------ copia de seguridad
    async def backup_will_encrypt(self) -> bool | None:
        value = await _get_value(self.lockdown, "com.apple.mobile.backup", "WillEncrypt")
        return bool(value) if value is not None else None

    def _backup_service(self) -> Any:
        from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service

        return Mobilebackup2Service(self.lockdown)

    async def change_backup_password(self, backup_dir: Path, old: str = "", new: str = "") -> None:
        """Activa (old="" new=x), cambia o desactiva (old=x new="") el cifrado de respaldos."""
        backup_dir.mkdir(parents=True, exist_ok=True)
        svc = self._backup_service()
        await _call(svc.change_password, backup_directory=str(backup_dir), old=old, new=new)

    async def create_backup(self, backup_dir: Path, progress: Any) -> Path:
        backup_dir.mkdir(parents=True, exist_ok=True)
        svc = self._backup_service()
        await _call(svc.backup, full=True, backup_directory=str(backup_dir), progress_callback=progress)
        target = backup_dir / self.udid
        return target if target.exists() else backup_dir

    async def read_crash_file(self, path: str) -> bytes:
        afc = await self._crash_afc()
        return await _call(afc.get_file_contents, path)


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
