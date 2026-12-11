"""Cliente ADB de solo lectura.

Ejecuta `adb` siempre con una lista de argumentos (sin intérprete de comandos) y con
tiempo límite, y valida el número de serie. Solo se aceptan órdenes de consulta.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("engine.adb")

SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,64}$")
DEFAULT_TIMEOUT = 60
MAX_OUTPUT = 20 * 1024 * 1024

# Órdenes de `adb shell` permitidas (primer término). Nada que escriba, instale o borre.
READ_ONLY_SHELL = {
    "getprop", "pm", "dumpsys", "settings", "getenforce", "id", "which", "ls", "df", "cat",
    "uname", "date", "wm", "ip",
}
# Subórdenes de `pm` permitidas
READ_ONLY_PM = {"list", "path", "dump"}
# `ls`/`cat` limitados a rutas informativas
SAFE_PATH_RE = re.compile(r"^/(proc/(version|meminfo|cpuinfo|net/(tcp|tcp6|udp|udp6))|system/(bin|xbin)/su|sbin/su|system/app/Superuser\.apk)$")


# `ls` de la raíz del almacenamiento compartido (para la extracción profunda)
SDCARD_ROOT_RE = re.compile(r"^/(sdcard|storage/emulated/0)/?$")
# Lo que la extracción profunda puede copiar con `adb pull` (solo lectura en el equipo):
# almacenamiento compartido y paquetes APK de las apps instaladas.
PULL_RE = re.compile(r"^/(sdcard|storage/emulated/0)(/[^\x00]*)?$|^/data/app/[A-Za-z0-9._~=+\-/]+\.apk$")


def validate_pull(remote: str) -> str:
    if not PULL_RE.match(remote or "") or "/../" in f"{remote}/" or remote.endswith("/.."):
        raise AdbError("Ruta no permitida para la copia")
    return remote


# Ficheros que el módulo de mensajería puede copiar con root (lista cerrada, sin comodines).
ROOT_COPY_RE = re.compile(
    r"^/data/data/(com\.whatsapp|com\.whatsapp\.w4b)/databases/(msgstore|wa)\.db(-wal|-shm)?$"
)


class AdbError(Exception):
    pass


@dataclass
class AdbResult:
    code: int
    stdout: str
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.code == 0


ADB_NAME = "adb.exe" if sys.platform == "win32" else "adb"
NOT_FOUND = ("No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación "
             "o define MMFS_ADB con la ruta de adb.")


def _usable(path: Path) -> bool:
    return path.is_file() and (sys.platform == "win32" or os.access(path, os.X_OK))


def _bundled_copy(folder: Path) -> Path | None:
    """Si el adb incluido perdió el permiso de ejecución (p. ej. al copiarlo), usa una copia
    ejecutable en la carpeta de trabajo del usuario. No modifica la carpeta de instalación."""
    src = folder / ADB_NAME
    if not src.is_file():
        return None
    from .config import default_work_dir

    base = Path(os.environ.get("FE_WORK_DIR") or default_work_dir()) / "platform-tools"
    try:
        base.mkdir(parents=True, exist_ok=True)
        for item in folder.iterdir():
            if item.is_file():
                dest = base / item.name
                if not dest.exists() or dest.stat().st_size != item.stat().st_size:
                    shutil.copy2(item, dest)
                dest.chmod(0o755)
    except OSError as exc:  # pragma: no cover - depende del sistema de archivos
        log.warning("No se pudo preparar la copia de adb: %s", exc)
        return None
    dest = base / ADB_NAME
    return dest if _usable(dest) else None


def bundled_platform_tools() -> Path | None:
    """Carpeta platform-tools que trae el instalador (la indica la app al lanzar el motor)."""
    folder = os.environ.get("MMFS_PLATFORM_TOOLS")
    if folder and (Path(folder) / ADB_NAME).is_file():
        return Path(folder)
    # Ejecución del binario empaquetado sin la app (pruebas): buscar junto al ejecutable.
    exe = Path(sys.executable).resolve().parent
    for cand in (exe / "platform-tools", exe.parent / "Resources" / "platform-tools",
                 exe.parent / "lib" / "mm-forensic-suite" / "platform-tools"):
        if (cand / ADB_NAME).is_file():
            return cand
    return None


def find_adb() -> str | None:
    """Busca adb. Orden: el incluido en el instalador, MMFS_ADB, PATH y carpetas del SDK."""
    bundled = bundled_platform_tools()
    if bundled:
        adb = bundled / ADB_NAME
        if _usable(adb):
            return str(adb)
        copy = _bundled_copy(bundled)
        if copy:
            return str(copy)
    explicit = os.environ.get("MMFS_ADB")
    candidates: list[str] = [explicit] if explicit else []
    found = shutil.which("adb")
    if found:
        candidates.append(found)
    home = Path.home()
    folders = [
        home / "Library/Android/sdk/platform-tools", home / "Android/Sdk/platform-tools",
        home / "AppData/Local/Android/Sdk/platform-tools", home / "platform-tools",
        Path("/opt/homebrew/bin"), Path("/usr/local/bin"),
        Path("C:/Program Files/platform-tools"), Path("platform-tools"),
    ]
    candidates += [str(folder / ADB_NAME) for folder in folders]
    for c in candidates:
        if c and _usable(Path(c)):
            return c
    return None


def validate_serial(serial: str) -> str:
    if not SERIAL_RE.match(serial or ""):
        raise AdbError("Número de serie no válido")
    return serial


def validate_shell(args: list[str]) -> None:
    if not args or args[0] not in READ_ONLY_SHELL:
        raise AdbError(f"Orden no permitida (solo lectura): {args[:1]}")
    if args[0] == "pm" and (len(args) < 2 or args[1] not in READ_ONLY_PM):
        raise AdbError("Subcomando de pm no permitido")
    if args[0] == "settings" and (len(args) < 2 or args[1] not in ("get", "list")):
        raise AdbError("settings solo admite get/list")
    if args[0] == "dumpsys" and any(a.startswith("-") and a not in ("-l",) for a in args[1:2]):
        raise AdbError("Opción de dumpsys no permitida")
    if args[0] == "ip" and args[1:] not in (["-o", "addr"], ["-o", "route"], ["-o", "neigh"], ["route", "show", "table", "all"]):
        raise AdbError("ip solo admite consultas de direcciones, rutas y vecinos")
    if args[0] in ("ls", "cat", "which"):
        paths = [a for a in args[1:] if not a.startswith("-")]
        if args[0] == "ls" and paths and all(SDCARD_ROOT_RE.match(p) for p in paths):
            return
        if args[0] != "which" and not all(SAFE_PATH_RE.match(p) for p in paths):
            raise AdbError("Ruta no permitida")
        if args[0] == "which" and not all(re.fullmatch(r"[a-z0-9_]+", p) for p in paths):
            raise AdbError("Argumento no permitido")


class AdbClient:
    def __init__(self, adb_path: str | None = None, timeout: int = DEFAULT_TIMEOUT) -> None:
        self.adb_path = adb_path or find_adb()
        self.timeout = timeout

    @property
    def available(self) -> bool:
        return bool(self.adb_path)

    async def _exec(self, *args: str, timeout: int | None = None) -> AdbResult:
        if not self.adb_path:
            raise AdbError(NOT_FOUND)
        proc = await asyncio.create_subprocess_exec(
            self.adb_path, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout or self.timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise AdbError(f"adb superó el tiempo límite ({timeout or self.timeout} s)") from None
        return AdbResult(proc.returncode or 0, out[:MAX_OUTPUT].decode("utf-8", "replace"),
                         err[:65536].decode("utf-8", "replace"))

    async def devices(self) -> list[dict]:
        res = await self._exec("devices", "-l", timeout=20)
        return parse_devices(res.stdout)

    async def shell(self, serial: str, *args: str, timeout: int | None = None) -> AdbResult:
        validate_serial(serial)
        validate_shell(list(args))
        return await self._exec("-s", serial, "shell", *args, timeout=timeout)

    async def root_id(self, serial: str) -> str | None:
        """Devuelve la salida de `su -c id` si el shell obtiene root; None si no hay root."""
        validate_serial(serial)
        try:
            res = await self._exec("-s", serial, "shell", "su", "-c", "id", timeout=30)
        except AdbError:
            return None
        return res.stdout.strip() if res.ok and "uid=0" in res.stdout else None

    async def copy_root_file(self, serial: str, remote: str, dest: Path, timeout: int = 600) -> bool:
        """Copia un fichero de la lista cerrada con `su -c cat`. False si no existe o está vacío."""
        validate_serial(serial)
        if not ROOT_COPY_RE.match(remote):
            raise AdbError("Ruta no permitida para la copia con root")
        if not self.adb_path:
            raise AdbError("No se encontró adb.")
        dest.parent.mkdir(parents=True, exist_ok=True)
        proc = await asyncio.create_subprocess_exec(
            self.adb_path, "-s", serial, "exec-out", "su", "-c", f"cat {remote}",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        total = 0
        try:
            async def pump() -> None:
                nonlocal total
                assert proc.stdout is not None
                with open(dest, "wb") as fh:
                    while chunk := await proc.stdout.read(1 << 20):
                        fh.write(chunk)
                        total += len(chunk)

            await asyncio.wait_for(asyncio.gather(pump(), proc.wait()), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise AdbError("La copia superó el tiempo límite") from None
        if total == 0:
            dest.unlink(missing_ok=True)
            return False
        return True

    async def pull(self, serial: str, remote: str, local: Path, timeout: int = 4 * 3600) -> AdbResult:
        """Copia un fichero o carpeta del equipo (lista cerrada de rutas), conservando fechas (-a)."""
        validate_serial(serial)
        validate_pull(remote)
        local.parent.mkdir(parents=True, exist_ok=True)
        return await self._exec("-s", serial, "pull", "-a", remote, str(local), timeout=timeout)

    async def bugreport(self, serial: str, dest_zip: Path, timeout: int = 1800) -> AdbResult:
        """Genera el informe de errores del sistema (registros, dumpsys, estado) en un .zip."""
        validate_serial(serial)
        dest_zip.parent.mkdir(parents=True, exist_ok=True)
        return await self._exec("-s", serial, "bugreport", str(dest_zip), timeout=timeout)

    async def describe(self, serial: str) -> dict:
        """Marca, fabricante, modelo y versión de Android (getprop, solo lectura)."""
        out: dict[str, str | None] = {}
        for key, prop in (("manufacturer", "ro.product.manufacturer"), ("brand", "ro.product.brand"),
                          ("model", "ro.product.model"), ("android_version", "ro.build.version.release")):
            try:
                val = (await self.shell(serial, "getprop", prop, timeout=10)).stdout.strip()
            except AdbError:
                val = ""
            out[key] = val or None
        return out

    async def version(self) -> str:
        res = await self._exec("version", timeout=10)
        return res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""


def parse_devices(text: str) -> list[dict]:
    out: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("List of", "*")):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        if state not in ("device", "unauthorized", "offline", "recovery", "sideload", "no"):
            continue
        extra = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
        out.append({
            "serial": serial,
            "state": "unauthorized" if state == "unauthorized" else ("no permissions" if state == "no" else state),
            "model": extra.get("model"), "product": extra.get("product"), "device": extra.get("device"),
            "wireless": bool(re.match(r"^[\d.]+:\d+$", serial)) or "_adb-tls-connect" in serial,
        })
    return out
