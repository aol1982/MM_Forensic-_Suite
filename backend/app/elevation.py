"""Túnel RemoteXPC para iOS/iPadOS 17+ con elevación de privilegios por plataforma.

Desde iOS 17 los servicios de desarrollador y varios de diagnóstico viajan por
un túnel (RemoteXPC / QUIC sobre una interfaz de red virtual). Crear esa
interfaz exige privilegios de administrador, así que:

  * La interfaz y el motor principal corren SIN privilegios.
  * Solo un proceso auxiliar `tunneld` se eleva, bajo demanda y con el diálogo
    nativo del sistema:
        macOS   -> osascript "... with administrator privileges"
        Linux   -> pkexec (polkit)
        Windows -> PowerShell Start-Process -Verb RunAs (UAC)
  * El motor consulta tunneld en 127.0.0.1:49151, que es como pymobiledevice3
    localiza los túneles activos.
"""
from __future__ import annotations

import asyncio
import json
import logging
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .config import TUNNELD_HOST, TUNNELD_PORT
from .host_env import is_admin
from .models import TunnelStatus

log = logging.getLogger("engine.tunnel")


def tunneld_command() -> list[str]:
    """Comando que arranca tunneld usando el mismo motor (empaquetado o en desarrollo)."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--tunneld"]
    main_py = Path(__file__).resolve().parent.parent / "main.py"
    return [sys.executable, str(main_py), "--tunneld"]


def run_tunneld_blocking() -> None:
    """Punto de entrada del modo `--tunneld` (ya elevado)."""
    from pymobiledevice3.__main__ import main as pmd_main

    sys.argv = ["pymobiledevice3", "remote", "tunneld", "--host", TUNNELD_HOST, "--port", str(TUNNELD_PORT)]
    pmd_main()


class TunnelManager:
    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None

    async def status(self) -> TunnelStatus:
        return await asyncio.to_thread(self._status_sync)

    def _status_sync(self) -> TunnelStatus:
        url = f"http://{TUNNELD_HOST}:{TUNNELD_PORT}/"
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                data = json.loads(resp.read().decode() or "{}")
            tunnels = data if isinstance(data, dict) else {}
            return TunnelStatus(running=True, tunnels=tunnels, detail=f"{len(tunnels)} túnel(es) activo(s)")
        except (urllib.error.URLError, OSError, ValueError):
            return TunnelStatus(running=False, detail="tunneld no está en ejecución")

    async def start(self, wait_seconds: float = 45.0) -> TunnelStatus:
        current = await self.status()
        if current.running:
            return current

        cmd = tunneld_command()
        log.info("Solicitando elevación para iniciar tunneld")
        await asyncio.to_thread(self._spawn_elevated, cmd)

        # El usuario debe aceptar el diálogo del sistema: se espera con margen.
        deadline = asyncio.get_running_loop().time() + wait_seconds
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(1.0)
            st = await self.status()
            if st.running:
                log.info("tunneld activo")
                return st
            if self._proc is not None and self._proc.poll() not in (None, 0):
                break
        return TunnelStatus(running=False, detail="No se pudo iniciar tunneld (¿se canceló la autorización?)")

    def _spawn_elevated(self, cmd: list[str]) -> None:
        if is_admin():
            self._proc = subprocess.Popen(cmd, **_detached_kwargs())
            return

        if sys.platform == "darwin":
            shell_cmd = " ".join(shlex.quote(c) for c in cmd) + " >/dev/null 2>&1 &"
            script = f"do shell script {json.dumps(shell_cmd)} with administrator privileges"
            self._proc = subprocess.Popen(["osascript", "-e", script])
        elif sys.platform == "win32":
            exe, args = cmd[0], cmd[1:]
            arg_list = ",".join(_ps_quote(a) for a in args) or "''"
            ps = (
                f"Start-Process -FilePath {_ps_quote(exe)} -ArgumentList {arg_list} "
                f"-Verb RunAs -WindowStyle Hidden"
            )
            self._proc = subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], **_detached_kwargs()
            )
        else:
            pkexec = shutil.which("pkexec")
            if not pkexec:
                raise RuntimeError("pkexec no disponible: ejecuta tunneld manualmente con sudo")
            self._proc = subprocess.Popen([pkexec, *cmd], **_detached_kwargs())

    async def stop(self) -> None:
        """Termina el proceso lanzador. tunneld elevado sigue vivo hasta cerrar sesión o detenerlo."""
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _detached_kwargs() -> dict:
    if sys.platform == "win32":
        return {"creationflags": 0x00000008 | 0x08000000}  # DETACHED_PROCESS | CREATE_NO_WINDOW
    return {"start_new_session": True, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
