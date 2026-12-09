"""Configuración del motor forense."""
from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path

# Orígenes desde los que la interfaz de escritorio puede llamar al motor.
ALLOWED_ORIGINS = [
    "tauri://localhost",          # macOS / Linux (Tauri v2)
    "http://tauri.localhost",     # Windows (Tauri v2)
    "https://tauri.localhost",
    "http://localhost:1420",      # Vite en desarrollo
    "http://127.0.0.1:1420",
]

TUNNELD_HOST = "127.0.0.1"
TUNNELD_PORT = 49151  # puerto por defecto de `pymobiledevice3 remote tunneld`


def default_work_dir() -> Path:
    """Carpeta de trabajo para backups y extracciones temporales."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "MMForensicSuite" / "work"


def default_reports_dir() -> Path:
    """Carpeta visible para el usuario donde se guardan los informes exportados."""
    return Path.home() / "Documents" / "MM Forensic Suite" / "Informes"


@dataclass
class Settings:
    host: str = "127.0.0.1"
    port: int = 0  # 0 = puerto libre asignado por el sistema
    token: str = field(default_factory=lambda: os.environ.get("FE_TOKEN") or secrets.token_urlsafe(32))
    work_dir: Path = field(default_factory=lambda: Path(os.environ.get("FE_WORK_DIR", default_work_dir())))
    poll_interval: float = 1.0
    log_level: str = os.environ.get("FE_LOG_LEVEL", "INFO")

    def ensure_dirs(self) -> None:
        self.work_dir.mkdir(parents=True, exist_ok=True)
