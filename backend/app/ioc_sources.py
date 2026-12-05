"""Inventario de los indicadores de compromiso (STIX2) que mvt tiene en este equipo.

Sirve para dejar constancia, en el informe, de contra qué se comparó el análisis:
qué ficheros, cuántos indicadores, de qué tipo, de qué campañas y con qué huella.
No depende de la API interna de mvt: lee directamente los ficheros .stix2/.json.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import IocSource

log = logging.getLogger("engine.iocs")

PATTERN_TYPE_RE = re.compile(r"^\s*\[\s*([A-Za-z0-9\-]+):")
CAMPAIGN_TYPES = {"malware", "campaign", "intrusion-set", "threat-actor", "tool"}
MAX_FILES = 200
MAX_DEPTH = 3


def candidate_folders() -> list[Path]:
    """Carpetas donde mvt guarda los indicadores descargados."""
    found: list[Path] = []
    try:
        from mvt.common.updates import IndicatorsUpdates  # type: ignore

        folder = getattr(IndicatorsUpdates(), "indicators_folder", None)
        if folder:
            found.append(Path(str(folder)))
    except Exception:
        pass

    home = Path.home()
    found += [
        home / ".local" / "share" / "mvt",
        home / "Library" / "Application Support" / "mvt",
        home / ".mvt",
    ]
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        found.append(Path(xdg) / "mvt")
    if sys.platform == "win32":
        for var in ("LOCALAPPDATA", "APPDATA"):
            if os.environ.get(var):
                found.append(Path(os.environ[var]) / "mvt")

    seen: set[str] = set()
    unique: list[Path] = []
    for p in found:
        key = str(p)
        if key not in seen and p.is_dir():
            seen.add(key)
            unique.append(p)
    return unique


def _walk(folder: Path, depth: int = 0):
    if depth > MAX_DEPTH:
        return
    try:
        entries = sorted(folder.iterdir())
    except OSError:
        return
    for entry in entries:
        if entry.is_dir():
            yield from _walk(entry, depth + 1)
        elif entry.suffix.lower() in (".stix2", ".json"):
            yield entry


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def describe_stix_file(path: Path) -> IocSource | None:
    """Devuelve la descripción del fichero si es un paquete STIX2; si no, None."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    objects = data.get("objects") if isinstance(data, dict) else None
    if not isinstance(objects, list):
        return None

    types: dict[str, int] = {}
    campaigns: list[str] = []
    indicators = 0
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        kind = obj.get("type")
        if kind == "indicator":
            indicators += 1
            m = PATTERN_TYPE_RE.match(str(obj.get("pattern", "")))
            label = m.group(1) if m else "otro"
            types[label] = types.get(label, 0) + 1
        elif kind in CAMPAIGN_TYPES:
            name = obj.get("name")
            if name and name not in campaigns:
                campaigns.append(str(name))
    if not indicators:
        return None

    stat = path.stat()
    return IocSource(
        name=path.name,
        path=str(path),
        sha256=_sha256(path),
        size=stat.st_size,
        modified=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
        indicators=indicators,
        types=dict(sorted(types.items(), key=lambda kv: -kv[1])),
        campaigns=campaigns[:20],
    )


def scan_sources(folders: list[Path] | None = None, extra_files: list[Path] | None = None) -> list[IocSource]:
    """Lista los paquetes STIX2 de indicadores disponibles en las carpetas de mvt."""
    files: list[Path] = []
    for folder in folders if folders is not None else candidate_folders():
        files += list(_walk(folder))
    for item in os.environ.get("MVT_STIX2", "").split(os.pathsep):
        if item.strip():
            files.append(Path(item.strip()))
    files += extra_files or []

    sources: list[IocSource] = []
    seen: set[str] = set()
    for path in files[:MAX_FILES]:
        try:
            key = str(path.resolve())
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        described = describe_stix_file(path)
        if described:
            sources.append(described)
    return sources


def summarize(sources: list[IocSource]) -> str:
    if not sources:
        return "Sin indicadores de compromiso disponibles"
    total = sum(s.indicators for s in sources)
    newest = max(s.modified for s in sources)
    return f"{total:,} indicadores en {len(sources)} fichero(s); el más reciente: {newest[:10]}"


def as_dicts(sources: list[Any]) -> list[dict]:
    return [s.model_dump() for s in sources]
