"""Acceso a los servicios del dispositivo usados en los escaneos.

Aísla las llamadas a pymobiledevice3 en una sola clase para que el análisis
(quick_scan.py) pueda probarse con datos simulados y para absorber cambios de
API entre versiones de la librería. Todas las operaciones son de solo lectura.
"""
from __future__ import annotations

import logging
import posixpath
from datetime import datetime
from typing import Any

from .device_scanner import _call, create_using_usbmux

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
    async def _crash_afc(self) -> Any:
        if self._afc is None:
            # Mueve los informes pendientes a la carpeta compartida (no borra nada).
            try:
                from pymobiledevice3.services.crash_reports import CrashReportsManager

                manager = CrashReportsManager(self.lockdown)
                flush = getattr(manager, "flush", None)
                if flush:
                    await _call(flush)
            except Exception as exc:
                log.debug("flush de informes de fallos no disponible: %s", exc)

            from pymobiledevice3.services.afc import AfcService

            self._afc = AfcService(self.lockdown, service_name=CRASH_SERVICE)
        return self._afc

    async def crash_entries(self, max_entries: int = 3000, max_depth: int = 4) -> list[dict]:
        afc = await self._crash_afc()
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

    async def read_crash_file(self, path: str) -> bytes:
        afc = await self._crash_afc()
        return await _call(afc.get_file_contents, path)


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
