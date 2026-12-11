"""Limpieza segura de copias de seguridad y evidencias temporales.

Cada fichero se sobrescribe con datos aleatorios, se trunca, se renombra y se
elimina. Limitación importante: en discos SSD y en sistemas de archivos con
copia en escritura (APFS, Btrfs) la sobrescritura no garantiza que los bloques
originales desaparezcan físicamente. La protección efectiva en esos casos es el
cifrado completo del disco (FileVault, BitLocker, LUKS), cuyo estado se informa.
"""
from __future__ import annotations

import logging
import os
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

log = logging.getLogger("engine.cleanup")

CHUNK = 1024 * 1024
ProgressFn = Callable[[int, int, str], None]  # bytes_hechos, bytes_totales, mensaje


@dataclass
class CleanupTarget:
    scan_id: str
    path: Path
    size: int
    files: int
    created: float


def dir_stats(path: Path) -> tuple[int, int]:
    size = files = 0
    for root, _, names in os.walk(path):
        for n in names:
            try:
                size += (Path(root) / n).lstat().st_size
                files += 1
            except OSError:
                pass
    return size, files


STORAGE_REGISTRY = "storage_bases.json"


def register_storage_base(work_dir: Path, base: Path) -> None:
    """Recuerda una carpeta de destino elegida por el usuario para que la limpieza segura la encuentre."""
    import json

    path = work_dir / STORAGE_REGISTRY
    try:
        known = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    except (OSError, ValueError):
        known = []
    if str(base) not in known:
        known.append(str(base))
        work_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(known, indent=2), encoding="utf-8")


def storage_bases(work_dir: Path) -> list[Path]:
    """Carpetas de destino elegidas por el usuario para sus extracciones."""
    import json

    try:
        return [Path(p) for p in json.loads((work_dir / STORAGE_REGISTRY).read_text(encoding="utf-8"))]
    except (OSError, ValueError):
        return []


def _extra_bases(work_dir: Path) -> list[Path]:
    return [base / sub for base in storage_bases(work_dir) for sub in ("deep", "android_deep")]


def list_targets(work_dir: Path) -> list[CleanupTarget]:
    """Extracciones profundas y evidencias de escaneos que siguen en disco."""
    targets: list[CleanupTarget] = []
    for base in (work_dir / "deep", work_dir / "android_deep", work_dir / "evidence", *_extra_bases(work_dir)):
        if not base.is_dir():
            continue
        for d in sorted(base.iterdir()):
            if d.is_dir():
                size, files = dir_stats(d)
                targets.append(CleanupTarget(d.name, d, size, files, d.stat().st_mtime))
    return targets


def disk_encryption_status() -> dict:
    """Estado del cifrado de disco, cuando puede consultarse sin privilegios."""
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["fdesetup", "status"], capture_output=True, text=True, timeout=5).stdout
            return {"name": "FileVault", "enabled": "On" in out, "detail": out.strip()}
        if sys.platform == "win32":
            ps = "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus"
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True,
                                 text=True, timeout=10, creationflags=0x08000000).stdout.strip()
            if out:
                return {"name": "BitLocker", "enabled": out in ("On", "1"), "detail": out}
            return {"name": "BitLocker", "enabled": None, "detail": "Requiere permisos de administrador para consultar"}
        out = subprocess.run(["lsblk", "-o", "TYPE"], capture_output=True, text=True, timeout=5).stdout
        return {"name": "LUKS", "enabled": "crypt" in out, "detail": ""}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"name": "", "enabled": None, "detail": str(exc)}


def _wipe_file(path: Path, on_bytes: Callable[[int], None]) -> None:
    try:
        size = path.lstat().st_size
        if path.is_symlink():
            path.unlink()
            return
        os.chmod(path, 0o600)
        with open(path, "r+b", buffering=0) as fh:
            remaining = size
            while remaining > 0:
                n = min(CHUNK, remaining)
                fh.write(secrets.token_bytes(n))
                remaining -= n
                on_bytes(n)
            fh.flush()
            os.fsync(fh.fileno())
            fh.truncate(0)
        anon = path.with_name(secrets.token_hex(8))
        path.rename(anon)
        anon.unlink()
    except FileNotFoundError:
        pass


def secure_delete(path: Path, progress: ProgressFn | None = None) -> dict:
    """Sobrescribe y elimina todo el contenido de `path` (fichero o carpeta)."""
    total, files = dir_stats(path) if path.is_dir() else (path.stat().st_size, 1)
    done = 0
    wiped = 0
    errors: list[str] = []

    def on_bytes(n: int) -> None:
        nonlocal done
        done += n
        if progress:
            progress(done, total, f"Sobrescribiendo… {wiped:,}/{files:,} archivos")

    paths = [path] if path.is_file() else [Path(r) / n for r, _, names in os.walk(path) for n in names]
    for p in paths:
        try:
            _wipe_file(p, on_bytes)
            wiped += 1
        except OSError as exc:
            errors.append(f"{p}: {exc}")
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        errors.append(f"No se pudo eliminar {path}")
    if progress:
        progress(total, total, "Limpieza completada")
    log.info("Limpieza segura: %d archivos, %d bytes, %d errores", wiped, total, len(errors))
    return {"path": str(path), "files": wiped, "bytes": total, "errors": errors[:20]}
