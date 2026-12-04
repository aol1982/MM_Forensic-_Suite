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
import socket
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
    def __init__(self, log_dir: Path | None = None) -> None:
        self._proc: subprocess.Popen | None = None
        self.log_file = (log_dir or Path.home()) / "tunneld.log"

    def _log_tail(self, lines: int = 6) -> str:
        try:
            text = self.log_file.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        except OSError:
            return ""
        return " | ".join(text[-lines:])

    async def status(self) -> TunnelStatus:
        return await asyncio.to_thread(self._status_sync)

    def _status_sync(self) -> TunnelStatus:
        # tunneld está activo si su puerto acepta conexiones; la ruta que lista
        # los túneles cambia entre versiones de pymobiledevice3, así que se prueban varias.
        try:
            socket.create_connection((TUNNELD_HOST, TUNNELD_PORT), timeout=1.0).close()
        except OSError:
            return TunnelStatus(running=False, detail="tunneld no está en ejecución")

        for path in ("/", "/list", "/tunnels"):
            url = f"http://{TUNNELD_HOST}:{TUNNELD_PORT}{path}"
            try:
                with urllib.request.urlopen(url, timeout=2.0) as resp:
                    data = json.loads(resp.read().decode() or "{}")
            except (urllib.error.URLError, OSError, ValueError):
                continue
            if isinstance(data, dict):
                active = {k: v for k, v in data.items() if v}
                return TunnelStatus(
                    running=True,
                    tunnels=data,
                    detail=f"tunneld activo · {len(active)} equipo(s) con túnel",
                )
        return TunnelStatus(running=True, detail="tunneld activo en 127.0.0.1:49151")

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
        tail = self._log_tail()
        if tail:
            log.error("tunneld no arrancó. Últimas líneas de %s: %s", self.log_file, tail)
            return TunnelStatus(running=False, detail=f"tunneld no arrancó: {tail}")
        return TunnelStatus(running=False, detail="No se pudo iniciar tunneld (¿se canceló la autorización?)")

    def _spawn_elevated(self, cmd: list[str]) -> None:
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.log_file.unlink()
        except OSError:
            pass
        log.info("Salida de tunneld en %s", self.log_file)

        if is_admin():
            self._proc = subprocess.Popen(cmd, **_detached_kwargs(self.log_file))
            return

        if sys.platform == "darwin":
            shell_cmd = (
                " ".join(shlex.quote(c) for c in cmd)
                + f" >{shlex.quote(str(self.log_file))} 2>&1 &"
            )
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
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], **_detached_kwargs(self.log_file)
            )
        else:
            pkexec = shutil.which("pkexec")
            if not pkexec:
                raise RuntimeError("pkexec no disponible: ejecuta tunneld manualmente con sudo")
            self._proc = subprocess.Popen([pkexec, *cmd], **_detached_kwargs(self.log_file))

    async def stop(self) -> None:
        """Termina el proceso lanzador. tunneld elevado sigue vivo hasta cerrar sesión o detenerlo."""
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _detached_kwargs(log_file: Path) -> dict:
    out = open(log_file, "ab")  # noqa: SIM115 - el proceso hijo hereda el descriptor
    if sys.platform == "win32":
        # DETACHED_PROCESS | CREATE_NO_WINDOW
        return {"creationflags": 0x00000008 | 0x08000000, "stdout": out, "stderr": subprocess.STDOUT}
    return {"start_new_session": True, "stdout": out, "stderr": subprocess.STDOUT}
