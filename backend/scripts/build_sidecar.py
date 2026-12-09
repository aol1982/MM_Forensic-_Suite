"""Compila el motor con PyInstaller y lo copia como sidecar de Tauri.

Tauri exige el sufijo del target triple de Rust en el nombre del binario:
    frontend/src-tauri/binaries/forensic-engine-x86_64-pc-windows-msvc.exe
    frontend/src-tauri/binaries/forensic-engine-aarch64-apple-darwin
    frontend/src-tauri/binaries/forensic-engine-x86_64-unknown-linux-gnu

Uso (desde /backend, con el entorno virtual activo):
    python scripts/build_sidecar.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
BINARIES = BACKEND.parent / "frontend" / "src-tauri" / "binaries"


def target_triple() -> str:
    try:
        out = subprocess.check_output(["rustc", "-vV"], text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"No se encontró rustc para obtener el target triple: {exc}")
    for line in out.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    sys.exit("rustc -vV no informó el target triple")


LIMITE_S = int(os.environ.get("MMFS_PYI_TIMEOUT", "1500"))


def run_pyinstaller() -> None:
    """Ejecuta PyInstaller; si se pasa del límite, vuelca las pilas de Python (py-spy) y falla."""
    proc = subprocess.Popen(
        [sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm", "forensic_engine.spec"],
        cwd=BACKEND,
    )
    try:
        code = proc.wait(timeout=LIMITE_S)
    except subprocess.TimeoutExpired:
        print(f"PyInstaller no terminó en {LIMITE_S} s; volcado de pilas:", flush=True)
        if shutil.which("py-spy"):
            subprocess.call(["py-spy", "dump", "--subprocesses", "--pid", str(proc.pid)])
        proc.kill()
        sys.exit("PyInstaller quedó bloqueado")
    if code:
        sys.exit(code)


def main() -> None:
    triple = target_triple()
    run_pyinstaller()
    ext = ".exe" if sys.platform == "win32" else ""
    built = BACKEND / "dist" / f"forensic-engine{ext}"
    BINARIES.mkdir(parents=True, exist_ok=True)
    dest = BINARIES / f"forensic-engine-{triple}{ext}"
    shutil.copy2(built, dest)
    print(f"Sidecar listo: {dest}")


if __name__ == "__main__":
    main()
