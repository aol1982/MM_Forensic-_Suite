"""Indicadores de compromiso (IoC) mantenidos por Amnistía Internacional, Citizen Lab y otros.

Se reutiliza el cargador de `mvt`, que descarga y actualiza los ficheros STIX2
públicos (Pegasus, Predator, stalkerware, etc.). Si mvt no está instalado o no
hay red para actualizar, el escaneo continúa y el informe lo indica.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger("engine.iocs")


class IocChecker:
    def __init__(self) -> None:
        self._indicators: Any = None
        self.loaded = False
        self.count = 0
        self.status = "Indicadores no cargados"
        self.update_note = ""
        self.sources: list = []

    def load(self, update: bool = True) -> None:
        try:
            from mvt.common.indicators import Indicators
        except Exception as exc:
            self.status = f"mvt no disponible: {exc}"
            log.warning(self.status)
            return

        if update:
            try:
                from mvt.common.updates import IndicatorsUpdates

                IndicatorsUpdates().update()
                self.update_note = "Indicadores actualizados desde el repositorio público de mvt"
                log.info("Indicadores IoC actualizados")
            except Exception as exc:
                self.update_note = f"No se pudo actualizar; se usaron los indicadores locales ({exc})"
                log.warning("No se pudieron actualizar los IoC (se usan los locales): %s", exc)
        else:
            self.update_note = "Sin actualización (se usaron los indicadores locales)"

        try:
            indicators = Indicators(log=logging.getLogger("engine.mvt"))
            indicators.load_indicators_files([], load_default=True)
        except Exception as exc:
            self.status = f"No se pudieron cargar los IoC: {exc}"
            log.warning(self.status)
            return

        try:
            from .ioc_sources import scan_sources

            self.sources = scan_sources()
        except Exception as exc:  # el inventario no debe impedir el análisis
            log.warning("No se pudo inventariar los indicadores: %s", exc)
        self._indicators = indicators
        self.count = int(getattr(indicators, "total_ioc_count", 0) or 0)
        self.loaded = True
        self.status = f"{self.count} indicadores cargados" if self.count else "Indicadores cargados"
        log.info(self.status)

    # Cada método devuelve None o un dict con el indicador que coincidió.
    def check_process(self, name: str | None) -> dict | None:
        return self._check("check_process", name)

    def check_app_id(self, bundle_id: str | None) -> dict | None:
        return self._check("check_app_id", bundle_id)

    def check_profile(self, profile_uuid: str | None) -> dict | None:
        return self._check("check_profile", profile_uuid)

    def check_file_path(self, path: str | None) -> dict | None:
        return self._check("check_file_path", path)

    def _check(self, method: str, value: str | None) -> dict | None:
        if not value or self._indicators is None:
            return None
        fn = getattr(self._indicators, method, None)
        if fn is None:
            return None
        try:
            hit = fn(value)
        except Exception:
            return None
        if not hit:
            return None
        if isinstance(hit, dict):
            return {
                "value": hit.get("value", value),
                "type": hit.get("type"),
                "campaign": hit.get("name"),
                "source": hit.get("stix2_file_name"),
            }
        return {"value": value}
