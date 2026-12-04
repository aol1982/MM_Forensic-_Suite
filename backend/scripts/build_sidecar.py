"""Compila el motor con PyInstaller y lo copia como sidecar de Tauri.

Tauri exige el sufijo del target triple de Rust en el nombre del binario:
    frontend/src-tauri/binaries/forensic-engine-x86_64-pc-windows-msvc.exe
    frontend/src-tauri/binaries/forensic-engine-aarch64-apple-darwin
    frontend/src-tauri/binaries/forensic-engine-x86_64-unknown-linux-gnu

Uso (desde /backend, con el entorno virtual activo):
    python scripts/build_sidecar.py
"""
from __future__ import annotations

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


def main() -> None:
    triple = target_triple()
    subprocess.check_call(
        [sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm", "forensic_engine.spec"],
        cwd=BACKEND,
    )
    ext = ".exe" if sys.platform == "win32" else ""
    built = BACKEND / "dist" / f"forensic-engine{ext}"
    BINARIES.mkdir(parents=True, exist_ok=True)
    dest = BINARIES / f"forensic-engine-{triple}{ext}"
    shutil.copy2(built, dest)
    print(f"Sidecar listo: {dest}")


if __name__ == "__main__":
    main()
