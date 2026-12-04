"""Crea un sidecar de desarrollo que ejecuta main.py con el Python del entorno virtual.

Evita recompilar con PyInstaller en cada cambio: Tauri lanza este envoltorio
como si fuera el binario final, y los cambios en el motor se aplican al
reiniciar la app.

Uso (macOS / Linux, desde /backend con el entorno virtual activo):
    python scripts/dev_sidecar.py
    cd ../frontend && npm run tauri dev

En Windows Tauri exige un .exe real: usa scripts/build_sidecar.py.
"""
from __future__ import annotations

import stat
import sys
from pathlib import Path

from build_sidecar import BINARIES, BACKEND, target_triple


def main() -> None:
    if sys.platform == "win32":
        sys.exit("En Windows usa: python scripts/build_sidecar.py")

    python = Path(sys.executable).absolute()
    main_py = (BACKEND / "main.py").resolve()
    dest = BINARIES / f"forensic-engine-{target_triple()}"
    BINARIES.mkdir(parents=True, exist_ok=True)
    dest.write_text(f'#!/bin/sh\nexec "{python}" "{main_py}" "$@"\n', encoding="utf-8")
    dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Sidecar de desarrollo listo: {dest}")


if __name__ == "__main__":
    main()
