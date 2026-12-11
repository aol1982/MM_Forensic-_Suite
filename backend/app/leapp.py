"""Decodificación ampliada de artefactos con iLEAPP (iOS) y ALEAPP (Android).

Ambas herramientas son de Alexis Brignoni y colaboradores (licencia MIT). La suite incluye sus
binarios oficiales (versión fijada, huella SHA-256 verificada al compilar) y los ejecuta como
procesos aparte sobre la evidencia ya adquirida:

  - iLEAPP sobre la copia de seguridad sin cifrar (formato iTunes) o una carpeta de sistema de archivos.
  - ALEAPP sobre la carpeta de evidencia Android (almacenamiento, bugreport, bases de apps con root).

Su informe completo (HTML, TSV, base LAVA) queda en la carpeta del caso; la suite resume los
artefactos encontrados en su propio informe, con horas de Honduras y huellas de cada archivo generado.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import DecodedArtifact, Finding, LeappRun

log = logging.getLogger("engine.leapp")

VERSION = "2026.5.0"
TIMEZONE = "America/Tegucigalpa"
TOOLS = {"ileapp": "iLEAPP", "aleapp": "ALEAPP"}
INPUT_TYPES = {"fs", "tar", "zip", "gz", "itunes", "file"}
PROGRESS_RE = re.compile(r"^\[(\d+)/(\d+)\]")
TIMEOUT = 8 * 3600


class LeappError(Exception):
    pass


class LeappUnavailable(LeappError):
    """La herramienta no viene en esta instalación (no es un fallo del análisis)."""


@dataclass
class LeappOutcome:
    run: LeappRun
    decoded: list[DecodedArtifact] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)


# ------------------------------------------------------------------- localización
def _bundle_dirs() -> list[Path]:
    """Carpetas donde puede estar la carpeta `leapp` que trae el instalador."""
    out: list[Path] = []
    env = os.environ.get("MMFS_LEAPP_DIR")
    if env:
        out.append(Path(env))
    exe = Path(sys.executable).resolve().parent
    out += [exe / "leapp", exe.parent / "Resources" / "leapp", exe.parent / "lib" / "mm-forensic-suite" / "leapp"]
    return out


def _work_base() -> Path:
    from .config import default_work_dir

    return Path(os.environ.get("FE_WORK_DIR") or default_work_dir())


def _expected_sha(folder: Path, filename: str) -> str | None:
    sums = folder / "SHA256SUMS.txt"
    if not sums.is_file():
        return None
    for line in sums.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename:
            return parts[0].lower()
    return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _prepare_macos_app(tool: str, dmg: Path) -> Path | None:
    """Instala la app oficial desde su .dmg en la carpeta de trabajo (una sola vez) y devuelve el ejecutable."""
    name = TOOLS[tool]
    dest = _work_base() / "leapp" / VERSION / f"{name}.app"
    exe = dest / "Contents" / "MacOS" / tool
    if exe.is_file():
        return exe
    expected = _expected_sha(dmg.parent, dmg.name)
    if expected and sha256_file(dmg) != expected:
        raise LeappError(f"La huella de {dmg.name} no coincide con la publicada: no se usará")
    dest.parent.mkdir(parents=True, exist_ok=True)
    mount = Path(tempfile.mkdtemp(prefix="mmfs-leapp-"))
    try:
        subprocess.run(["hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", str(mount),
                        str(dmg)], check=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
        apps = list(mount.glob("*.app"))
        if not apps:
            raise LeappError(f"{dmg.name} no contiene la aplicación esperada")
        tmp = dest.with_name(dest.name + ".parcial")
        shutil.rmtree(tmp, ignore_errors=True)
        subprocess.run(["ditto", str(apps[0]), str(tmp)], check=True, capture_output=True, timeout=900)
        shutil.rmtree(dest, ignore_errors=True)
        tmp.rename(dest)  # la app solo aparece en su sitio cuando la copia terminó
    except (subprocess.SubprocessError, OSError) as exc:
        raise LeappError(f"No se pudo preparar {name}: {exc}") from exc
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", str(mount)], capture_output=True, timeout=120)
        shutil.rmtree(mount, ignore_errors=True)
    if not exe.is_file():
        found = list((dest / "Contents" / "MacOS").glob("*"))
        exe = found[0] if found else exe
    return exe if exe.is_file() else None


def _prepare_linux_appimage(tool: str, gz: Path) -> Path | None:
    """Descomprime el AppImage oficial en la carpeta de trabajo (una sola vez), comprobando su huella.

    En Linux va comprimido dentro del instalador para que el empaquetado no lo trate como un
    ejecutable propio y lo altere."""
    import gzip

    dest = _work_base() / "leapp" / VERSION / f"{tool}.AppImage"
    if dest.is_file() and os.access(dest, os.X_OK):
        return dest
    expected = _expected_sha(gz.parent, dest.name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".parcial")
    digest = hashlib.sha256()
    try:
        with gzip.open(gz, "rb") as src, open(tmp, "wb") as out:
            while chunk := src.read(1 << 20):
                digest.update(chunk)
                out.write(chunk)
    except (OSError, EOFError) as exc:
        tmp.unlink(missing_ok=True)
        raise LeappError(f"No se pudo preparar {TOOLS[tool]}: {exc}") from exc
    if expected and digest.hexdigest() != expected:
        tmp.unlink(missing_ok=True)
        raise LeappError(f"La huella de {gz.name} no coincide con la publicada: no se usará")
    tmp.chmod(0o755)
    tmp.replace(dest)
    return dest


def find_tool(tool: str, prepare: bool = False) -> Path | None:
    """Ejecutable de iLEAPP/ALEAPP. Con prepare=True deja lista la herramienta si viene empaquetada
    (app de macOS dentro de su .dmg, AppImage comprimido en Linux)."""
    if tool not in TOOLS:
        raise LeappError(f"Herramienta desconocida: {tool}")
    explicit = os.environ.get(f"MMFS_{tool.upper()}")
    if explicit and Path(explicit).is_file():
        return Path(explicit)
    for base in _bundle_dirs():
        folder = base / tool
        if not folder.is_dir():
            continue
        for cand in (folder / f"{tool}.exe", folder / f"{tool}.AppImage", folder / tool):
            if cand.is_file():
                return cand
        gz = folder / f"{tool}.AppImage.gz"
        if gz.is_file() and sys.platform.startswith("linux"):
            ready = _work_base() / "leapp" / VERSION / f"{tool}.AppImage"
            if ready.is_file() and os.access(ready, os.X_OK):
                return ready
            return _prepare_linux_appimage(tool, gz) if prepare else gz
        dmgs = sorted(folder.glob("*.dmg"))
        if dmgs and sys.platform == "darwin":
            installed = _work_base() / "leapp" / VERSION / f"{TOOLS[tool]}.app" / "Contents" / "MacOS" / tool
            if installed.is_file():
                return installed
            return _prepare_macos_app(tool, dmgs[0]) if prepare else dmgs[0]
    found = shutil.which(tool)
    return Path(found) if found else None


def availability() -> dict[str, dict]:
    out = {}
    for tool, name in TOOLS.items():
        try:
            path = find_tool(tool)
        except LeappError as exc:
            out[tool] = {"name": name, "available": False, "note": str(exc)}
            continue
        out[tool] = {"name": name, "available": path is not None, "version": VERSION if path else None,
                     "note": "" if path else f"{name} no está incluido en esta instalación."}
    return out


# ------------------------------------------------------------------- ejecución
def command(tool: str, exe: Path, input_type: str, inputs: list[Path], out_base: Path, folder_name: str) -> list[str]:
    if input_type not in INPUT_TYPES or (tool == "aleapp" and input_type in ("itunes", "file")):
        raise LeappError(f"Tipo de entrada no válido: {input_type}")
    cmd = [str(exe), "-t", input_type, "-i", *[str(p) for p in inputs], "-o", str(out_base),
           "--custom_output_folder", folder_name, "--hash"]
    if tool == "ileapp":
        cmd += ["-tz", TIMEZONE]  # ALEAPP no tiene esta opción: sus horas quedan en UTC
    return cmd


def clean_env() -> dict[str, str]:
    """Entorno para el proceso hijo: sin las rutas de bibliotecas del motor empaquetado ni las
    variables de un AppImage contenedor, que romperían el arranque de otra aplicación empaquetada."""
    env = dict(os.environ)
    for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"):
        orig = env.pop(f"{var}_ORIG", None)
        if orig is not None:
            env[var] = orig
        elif getattr(sys, "frozen", False):
            env.pop(var, None)
    for var in ("APPDIR", "APPIMAGE", "ARGV0", "OWD", "_MEIPASS2", "_PYI_ARCHIVE_FILE", "_PYI_APPLICATION_HOME_DIR",
                "_PYI_PARENT_PROCESS_LEVEL", "_PYI_SPLASH_IPC", "PYTHONHOME", "PYTHONPATH"):
        env.pop(var, None)
    env.update(APPIMAGE_EXTRACT_AND_RUN="1", PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    return env


async def tool_version(tool: str) -> str:
    """Ejecuta `--version` (prepara la app de macOS si hace falta). Sirve de comprobación de arranque."""
    exe = await asyncio.to_thread(find_tool, tool, True)
    if exe is None:
        raise LeappUnavailable(f"{TOOLS[tool]} no está incluido en esta instalación")
    proc = await asyncio.create_subprocess_exec(str(exe), "--version", stdin=asyncio.subprocess.DEVNULL,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                env=clean_env())
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=300)
    text = out.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise LeappError(f"{TOOLS[tool]} no arranca ({proc.returncode}): {text[-300:]}")
    return text.splitlines()[-1] if text else ""


async def run(tool: str, input_type: str, inputs: list[Path], out_base: Path,
              on_progress: Callable[[float, str], None] | None = None, timeout: int = TIMEOUT,
              folder: str | None = None, source: str | None = None) -> LeappOutcome:
    """Ejecuta iLEAPP/ALEAPP y devuelve el resumen. Lanza LeappError si no está o si falla.

    `folder` es el nombre de la carpeta del informe dentro de `out_base` y `source` una descripción
    breve de la entrada (p. ej. «copia de seguridad», «sysdiagnose») para el informe de la suite."""
    name = TOOLS.get(tool, tool)
    exe = await asyncio.to_thread(find_tool, tool, True)
    if exe is None:
        raise LeappUnavailable(f"{name} no está incluido en esta instalación")
    for p in inputs:
        if not p.exists():
            raise LeappError(f"No existe la entrada para {name}: {p}")
    out_base.mkdir(parents=True, exist_ok=True)
    stem = re.sub(r"[^A-Za-z0-9_.-]", "_", folder or name)
    folder = stem
    n = 1
    while (out_base / folder).exists():
        n += 1
        folder = f"{stem}_{n}"
    cmd = command(tool, exe, input_type, inputs, out_base, folder)
    log.info("%s: %s", name, " ".join(cmd))
    # Sin entrada estándar: la herramienta nunca debe quedarse esperando una respuesta por teclado.
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=asyncio.subprocess.DEVNULL,
                                                stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.STDOUT, env=clean_env())
    tail: list[str] = []

    async def pump() -> None:
        assert proc.stdout
        async for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip()
            if not line:
                continue
            tail.append(line)
            del tail[:-40]
            m = PROGRESS_RE.match(line)
            if m and on_progress:
                done, total = int(m.group(1)), max(int(m.group(2)), 1)
                on_progress(done / total, f"{name}: {done:,} de {total:,} módulos")

    try:
        await asyncio.wait_for(asyncio.gather(pump(), proc.wait()), timeout=timeout)
    except asyncio.TimeoutError as exc:
        proc.kill()
        raise LeappError(f"{name} superó el tiempo máximo de {timeout // 3600} h") from exc
    report_dir = out_base / folder
    if proc.returncode != 0 or not report_dir.is_dir():
        raise LeappError(f"{name} terminó con error ({proc.returncode}): " + " | ".join(tail[-5:]))
    outcome = await asyncio.to_thread(summarize, tool, input_type, report_dir)
    outcome.run.source = source
    return outcome


def summarize(tool: str, input_type: str, report_dir: Path) -> LeappOutcome:
    """Lee el resumen LAVA del informe y firma con SHA-256 todos los archivos generados."""
    name = TOOLS.get(tool, tool)
    lava = report_dir / "_lava_data.lava"
    data: dict = {}
    if lava.is_file():
        try:
            data = json.loads(lava.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log.warning("No se pudo leer %s: %s", lava, exc)
    decoded: list[DecodedArtifact] = []
    for category, items in (data.get("artifacts") or {}).items():
        for it in items or []:
            decoded.append(DecodedArtifact(
                tool=name, category=str(category), name=str(it.get("name") or it.get("artifact_key") or "?"),
                records=int(it.get("record_count") or 0), source=it.get("source_path"),
            ))
    decoded.sort(key=lambda d: (d.category.lower(), d.name.lower()))
    modules = data.get("modules") or []
    with_data = sum(1 for m in modules if m.get("module_status") == "Complete")
    sums = report_dir / "SHA256SUMS.txt"
    lines = []
    for path in sorted(report_dir.rglob("*")):
        if path.is_file() and path != sums:
            lines.append(f"{sha256_file(path)}  {path.relative_to(report_dir).as_posix()}")
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sums_sha = sha256_file(sums)
    index = report_dir / "index.html"
    db = report_dir / (data.get("lava_db_name") or "_lava_artifacts.db")
    leapp_run = LeappRun(
        tool=name, version=(data.get("parser_info") or {}).get("leapp_version") or VERSION, input_type=input_type,
        report_dir=str(report_dir), index_html=str(index) if index.is_file() else None,
        lava_db=str(db) if db.is_file() else None, artifacts=len(decoded),
        records=sum(d.records for d in decoded), modules_total=len(modules), modules_with_data=with_data,
        sums_file=str(sums), sums_sha256=sums_sha,
    )
    artifacts = {str(sums): sums_sha}
    if db.is_file():
        artifacts[str(db)] = sha256_file(db)
    return LeappOutcome(run=leapp_run, decoded=decoded, artifacts=artifacts)


def top_summary(decoded: list[DecodedArtifact], limit: int = 12) -> str:
    """Texto breve: categorías con más registros."""
    by_cat: dict[str, int] = {}
    for d in decoded:
        by_cat[d.category] = by_cat.get(d.category, 0) + d.records
    parts = sorted(by_cat.items(), key=lambda kv: -kv[1])[:limit]
    return "; ".join(f"{c}: {n:,}" for c, n in parts)


def finding(outcome: LeappOutcome) -> Finding:
    """Hallazgo informativo con el resumen de una ejecución de iLEAPP o ALEAPP."""
    run = outcome.run
    hours = "hora de Honduras" if run.tool == "iLEAPP" else "UTC"
    what = f" ({run.source})" if run.source else ""
    return Finding(
        severity="info", category="decodificacion",
        title=f"Decodificación ampliada con {run.tool} {run.version or ''}".strip() + what,
        detail=f"{run.artifacts:,} artefactos con datos ({run.records:,} registros) de {run.modules_total:,} módulos "
               f"ejecutados. Categorías con más registros: {top_summary(outcome.decoded) or 'ninguna'}. "
               f"El informe completo (HTML, TSV y base LAVA) está en la carpeta indicada; sus horas están en {hours}. "
               "Lo que la herramienta decodifica debe verificarse en la fuente antes de usarlo como conclusión.",
        evidence={"informe": run.report_dir, "indice": run.index_html, "sha256sums": run.sums_file,
                  "sha256_de_sha256sums": run.sums_sha256},
    )
