"""Verificación del sistema operativo anfitrión antes de conectar un equipo.

Comprueba lo que cada plataforma necesita para hablar con un iPhone/iPad:
  * macOS   -> usbmuxd nativo (socket /var/run/usbmuxd)
  * Linux   -> daemon usbmuxd activo + libimobiledevice + reglas udev
  * Windows -> "Apple Mobile Device Service" (Apple Mobile Device Support) en ejecución
"""
from __future__ import annotations

import ctypes
import os
import platform
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from . import __version__
from .config import TUNNELD_HOST, TUNNELD_PORT, Settings
from .models import HostCheck, HostEnvironment

MIN_FREE_BYTES = 64 * 1000**3  # un backup completo puede superar fácilmente 64 GB


def is_admin() -> bool:
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return os.geteuid() == 0


def _run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str]:
    try:
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, str(exc)


def _port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _human(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1000 or unit == "TB":
            return f"{size:.1f} {unit}"
        size /= 1000  # base decimal, como Finder y la interfaz
    return f"{n} B"


# ---------------------------------------------------------------- por plataforma
def _checks_macos() -> list[HostCheck]:
    sock = Path("/var/run/usbmuxd")
    ok = sock.exists()
    return [
        HostCheck(
            id="usbmuxd",
            label="usbmuxd (nativo de macOS)",
            status="ok" if ok else "error",
            detail="Socket /var/run/usbmuxd disponible" if ok else "No se encontró /var/run/usbmuxd",
            remediation=None if ok else "Reinicia el Mac o ejecuta: sudo launchctl kickstart -k system/com.apple.usbmuxd",
        )
    ]


def _checks_linux() -> list[HostCheck]:
    checks: list[HostCheck] = []

    sock = Path("/var/run/usbmuxd")
    binary = shutil.which("usbmuxd")
    active = False
    if shutil.which("systemctl"):
        code, out = _run(["systemctl", "is-active", "usbmuxd"])
        active = code == 0 and out.strip() == "active"
    running = sock.exists() or active
    if running:
        status, detail, fix = "ok", "Daemon usbmuxd en ejecución", None
    elif binary:
        status, detail = "warning", "usbmuxd instalado pero inactivo (se activa al conectar un equipo)"
        fix = "Conecta el equipo o ejecuta: sudo systemctl start usbmuxd"
    else:
        status, detail = "error", "usbmuxd no está instalado"
        fix = "Debian/Ubuntu: sudo apt install usbmuxd libimobiledevice-utils · Fedora: sudo dnf install usbmuxd libimobiledevice-utils"
    checks.append(HostCheck(id="usbmuxd", label="Daemon usbmuxd", status=status, detail=detail, remediation=fix))

    has_lib = shutil.which("idevice_id") is not None
    checks.append(
        HostCheck(
            id="libimobiledevice",
            label="libimobiledevice",
            status="ok" if has_lib else "warning",
            detail="Utilidades libimobiledevice presentes" if has_lib else "No se encontró idevice_id",
            remediation=None if has_lib else "Instala libimobiledevice-utils (útil para diagnóstico y emparejamiento)",
        )
    )

    rules = list(Path("/usr/lib/udev/rules.d").glob("*usbmuxd*")) + list(Path("/lib/udev/rules.d").glob("*usbmuxd*"))
    checks.append(
        HostCheck(
            id="udev",
            label="Reglas udev de Apple",
            status="ok" if rules else "warning",
            detail="Reglas udev instaladas" if rules else "No se encontraron reglas udev de usbmuxd",
            remediation=None if rules else "Reinstala el paquete usbmuxd para que el equipo se detecte sin root",
        )
    )
    return checks


def _checks_windows() -> list[HostCheck]:
    code, out = _run(["sc", "query", "Apple Mobile Device Service"])
    installed = code == 0 or "STATE" in out
    running = "RUNNING" in out
    port = _port_open("127.0.0.1", 27015)  # puerto TCP de usbmux en Windows

    if running or port:
        status, detail, fix = "ok", "Apple Mobile Device Service en ejecución", None
    elif installed:
        status, detail = "error", "El servicio está instalado pero detenido"
        fix = "Ejecuta como administrador: sc start \"Apple Mobile Device Service\""
    else:
        status, detail = "error", "Faltan los drivers USB de Apple (Apple Mobile Device Support)"
        fix = "Instala iTunes (versión de apple.com) o la app Dispositivos Apple desde Microsoft Store y reinicia"
    return [HostCheck(id="amds", label="Apple Mobile Device Support", status=status, detail=detail, remediation=fix)]


# ---------------------------------------------------------------------- común
def _check_pymobiledevice3() -> HostCheck:
    from .device_scanner import PMD_AVAILABLE, PMD_IMPORT_ERROR

    return HostCheck(
        id="pymobiledevice3",
        label="Motor pymobiledevice3",
        status="ok" if PMD_AVAILABLE else "error",
        detail="Librería cargada" if PMD_AVAILABLE else f"No se pudo cargar: {PMD_IMPORT_ERROR}",
        remediation=None if PMD_AVAILABLE else "pip install -r backend/requirements.txt",
    )


def _check_mvt() -> HostCheck:
    try:
        import mvt  # noqa: F401

        version = getattr(mvt, "__version__", None)
        if version is None:
            from mvt.common.version import MVT_VERSION as version  # type: ignore
        return HostCheck(id="mvt", label="Mobile Verification Toolkit", status="ok", detail=f"mvt {version}")
    except Exception as exc:
        return HostCheck(
            id="mvt",
            label="Mobile Verification Toolkit",
            status="warning",
            detail=f"mvt no disponible ({exc})",
            remediation="Necesario solo para la extracción profunda: pip install mvt",
        )


def _check_admin(admin: bool) -> HostCheck:
    if admin:
        return HostCheck(id="admin", label="Privilegios", status="ok", detail="El motor corre con privilegios elevados")
    return HostCheck(
        id="admin",
        label="Privilegios",
        status="info",
        detail="El motor corre sin privilegios (recomendado). Solo el túnel RemoteXPC se eleva bajo demanda.",
    )


def _check_tunneld() -> HostCheck:
    running = _port_open(TUNNELD_HOST, TUNNELD_PORT)
    return HostCheck(
        id="tunneld",
        label="Túnel RemoteXPC (iOS 17+)",
        status="ok" if running else "info",
        detail="tunneld activo en 127.0.0.1:49151" if running else "Inactivo; se inicia cuando un equipo con iOS 17+ lo necesita",
        remediation=None,
    )


def _check_disk(work_dir: Path) -> tuple[HostCheck, int | None, int | None]:
    try:
        usage = shutil.disk_usage(work_dir)
    except OSError as exc:
        return HostCheck(id="disk", label="Espacio en disco", status="warning", detail=str(exc)), None, None
    status = "ok" if usage.free >= MIN_FREE_BYTES else "warning"
    detail = f"{_human(usage.free)} libres de {_human(usage.total)} en {work_dir}"
    fix = None if status == "ok" else f"Se recomiendan al menos {_human(MIN_FREE_BYTES)} libres para backups completos"
    return HostCheck(id="disk", label="Espacio en disco (equipo)", status=status, detail=detail, remediation=fix), usage.free, usage.total


def collect_host_environment(settings: Settings) -> HostEnvironment:
    settings.ensure_dirs()
    admin = is_admin()

    if sys.platform == "darwin":
        os_name, os_version = "macOS", platform.mac_ver()[0]
        checks = _checks_macos()
    elif sys.platform == "win32":
        os_name, os_version = "Windows", platform.version()
        checks = _checks_windows()
    else:
        os_name = "Linux"
        try:
            os_version = platform.freedesktop_os_release().get("PRETTY_NAME", platform.release())
        except (OSError, AttributeError):
            os_version = platform.release()
        checks = _checks_linux()

    disk_check, free, total = _check_disk(settings.work_dir)
    checks += [_check_pymobiledevice3(), _check_mvt(), _check_admin(admin), _check_tunneld(), disk_check]

    return HostEnvironment(
        os=os_name,
        os_version=os_version,
        arch=platform.machine(),
        is_admin=admin,
        python=platform.python_version(),
        engine_version=__version__,
        frozen=bool(getattr(sys, "frozen", False)),
        work_dir=str(settings.work_dir),
        disk_free=free,
        disk_total=total,
        checks=checks,
    )
