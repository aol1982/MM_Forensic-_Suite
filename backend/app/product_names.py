"""Traducción de identificadores `ProductType` (p. ej. iPhone16,1) a nombre comercial.

La tabla vive en product_names.json para poder actualizarla sin tocar código
cuando Apple publique modelos nuevos.
"""
from __future__ import annotations

import json
import re
import sys
from functools import lru_cache
from pathlib import Path


def _data_path() -> Path:
    # Dentro del ejecutable de PyInstaller los datos están en sys._MEIPASS/app
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / "app" / "product_names.json"


@lru_cache(maxsize=1)
def _table() -> dict[str, str]:
    with _data_path().open(encoding="utf-8") as fh:
        return json.load(fh)


_FAMILY_RE = re.compile(r"^(iPhone|iPad|iPod)\d+,\d+$")


def device_family(product_type: str | None) -> str:
    """Devuelve 'iPhone', 'iPad', 'iPod' o 'unknown' a partir del ProductType."""
    if not product_type:
        return "unknown"
    match = _FAMILY_RE.match(product_type)
    return match.group(1) if match else "unknown"


def marketing_name(product_type: str | None) -> str | None:
    if not product_type:
        return None
    name = _table().get(product_type)
    if name:
        return name
    family = device_family(product_type)
    # Modelo aún no registrado: se muestra la familia con el identificador crudo.
    return f"{family} ({product_type})" if family != "unknown" else product_type
