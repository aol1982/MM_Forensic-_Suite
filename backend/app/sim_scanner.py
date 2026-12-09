"""Análisis de la SIM física y de las eSIM de un iPhone o iPad.

Lee por USB (solo lectura) los datos de módem y línea que expone el equipo, valida
los identificadores, los compara con auditorías previas del mismo equipo y revisa los
perfiles de configuración de red celular. No requiere la copia de seguridad.

Importante: iOS no publica la lista completa de planes eSIM ni los desvíos de
llamadas. Por eso el informe incluye una lista de verificaciones manuales. Los
nombres de las claves cambian entre versiones de iOS; el análisis tolera su
ausencia y conserva los valores originales en el informe.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .models import DeviceInfo, Finding, ScanReport, SimInfo, SimLine, StepStatus

log = logging.getLogger("engine.sim")

SIM_KEY_RE = re.compile(
    r"SIM|ICCID|IMSI|IMEI|MEID|EID\b|eUICC|Baseband|Carrier|PhoneNumber|Cellular|"
    r"MobileSubscriber|Telephony|CTSIM|GID1|GID2|Roaming|MobileEquipment|IntegratedCircuit",
    re.I,
)
# Claves de MobileGestalt relacionadas (en iOS recientes puede negarse el acceso).
MOBILEGESTALT_KEYS = [
    "InternationalMobileEquipmentIdentity", "InternationalMobileEquipmentIdentity2",
    "MobileEquipmentIdentifier", "SIMStatus", "SIMStatus2", "SIMTrayStatus",
    "CellularTelephonyCapability", "TelephonyCapability", "BasebandFirmwareVersion",
    "BasebandSerialNumber", "BasebandChipId",
]
CELLULAR_PROFILE_RE = re.compile(r"\bapn\b|cellular|celular|carrier|operadora|esim|mobiledata|datos m", re.I)
EID_RE = re.compile(r"^89\d{30}$")
MAX_HISTORY = 20

MANUAL_CHECKS = {
    "Desvíos de llamadas": "Desde el teléfono marca *#21# (desvío incondicional), *#67# (ocupado), *#61# (sin "
                           "respuesta) y *#62# (sin cobertura). Para anular todos: ##002#. Los códigos pueden "
                           "variar según la operadora.",
    "PIN de la SIM": "Ajustes › Datos móviles › PIN de la SIM: debe estar activado en una línea física.",
    "Planes eSIM y líneas": "Ajustes › Datos móviles: revisa cada plan y elimina las líneas que no reconozcas.",
    "Reenvío de mensajes": "Ajustes › Apps › Mensajes › Reenvío de mensajes de texto: ningún equipo desconocido.",
    "Operadora": "Pide a la operadora el historial de cambios de SIM, portabilidad y desvíos, y que active la "
                 "protección contra cambio de SIM.",
}


# ------------------------------------------------------------------ utilidades
def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) != len(number) or len(digits) < 8:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask(value: str | None) -> str:
    if not value:
        return ""
    return value if len(value) <= 8 else f"{value[:4]}…{value[-4:]}"


def _hash(value: str | None) -> str:
    return hashlib.sha256((value or "").encode()).hexdigest() if value else ""


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes {value[:12].hex()}>"
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _first(values: dict, *names: str) -> str | None:
    lowered = {k.lower(): v for k, v in values.items()}
    for name in names:
        found = _text(lowered.get(name.lower()))
        if found:
            return found
    return None


def _pick(entry: dict, *fragments: str) -> str | None:
    """Valor de la primera clave del diccionario que contenga alguno de los fragmentos."""
    for key, value in entry.items():
        if any(fragment.lower() in str(key).lower() for fragment in fragments):
            found = _text(value) if not isinstance(value, (dict, list)) else None
            if found:
                return found
    return None


def _carrier_from_bundle(bundle: str | None) -> str | None:
    if not bundle:
        return None
    tail = bundle.rsplit(".", 1)[-1]
    return tail.replace("_", " ") or None


# ------------------------------------------------------------------- lectura
def parse_sim(values: dict, mobilegestalt: dict | None = None, product_type: str | None = None) -> SimInfo:
    """Convierte los valores leídos del equipo en un SimInfo normalizado."""
    mg = mobilegestalt or {}
    merged = {**{k: v for k, v in mg.items() if v is not None}, **values}
    info = SimInfo(raw=_jsonable({"lockdown": values, "mobilegestalt": mg}))

    info.imei = _first(merged, "InternationalMobileEquipmentIdentity", "IMEI")
    info.imei2 = _first(merged, "InternationalMobileEquipmentIdentity2", "IMEI2")
    info.meid = _first(merged, "MobileEquipmentIdentifier", "MEID")
    info.baseband_version = _first(merged, "BasebandVersion", "BasebandFirmwareVersion")
    info.baseband_serial = _first(merged, "BasebandSerialNumber")
    info.sim_status = _first(merged, "SIMStatus")
    info.sim_tray_status = _first(merged, "SIMTrayStatus")

    for value in _walk_strings(merged):
        if EID_RE.match(value):
            info.eid = value
            break

    lines: list[SimLine] = []
    bundles = merged.get("CarrierBundleInfoArray")
    if isinstance(bundles, list):
        for i, entry in enumerate(e for e in bundles if isinstance(e, dict)):
            bundle = _pick(entry, "CFBundleIdentifier", "BundleIdentifier")
            blob = json.dumps(_jsonable(entry)).lower()
            kind = "esim" if re.search(r"esim|embedded|euicc", blob) else "unknown"
            lines.append(SimLine(
                slot=f"Línea {i + 1}", kind=kind,
                iccid=_pick(entry, "IntegratedCircuitCardIdentity", "ICCID"),
                imsi=_pick(entry, "IMSI", "InternationalMobileSubscriberIdentity"),
                phone_number=_pick(entry, "PhoneNumber", "MSISDN"),
                carrier=_pick(entry, "CarrierName", "OperatorName") or _carrier_from_bundle(bundle),
                carrier_bundle=bundle,
                mcc=_pick(entry, "MCC", "CountryCode"), mnc=_pick(entry, "MNC", "NetworkCode"),
                gid1=_pick(entry, "GID1"),
                status=_pick(entry, "SIMStatus", "Status"),
            ))

    # Valores sueltos (línea 1 y línea 2) cuando no hay lista de operadoras.
    for n, suffix in ((1, ""), (2, "2")):
        iccid = _first(merged, f"IntegratedCircuitCardIdentity{suffix}", f"ICCID{suffix}")
        imsi = _first(merged, f"InternationalMobileSubscriberIdentity{suffix}", f"IMSI{suffix}")
        number = _first(merged, f"PhoneNumber{suffix}")
        if not (iccid or imsi or number):
            continue
        known = next((ln for ln in lines if (iccid and ln.iccid == iccid) or (imsi and ln.imsi == imsi)), None)
        if known:
            known.iccid, known.imsi, known.phone_number = (
                known.iccid or iccid, known.imsi or imsi, known.phone_number or number)
            continue
        lines.append(SimLine(
            slot=f"Línea {n}", iccid=iccid, imsi=imsi, phone_number=number,
            mcc=_first(merged, f"MobileSubscriberCountryCode{suffix}") or (imsi[:3] if imsi else None),
            mnc=_first(merged, f"MobileSubscriberNetworkCode{suffix}"),
            gid1=_first(merged, f"SIMGID{n}"), status=_first(merged, f"SIMStatus{suffix}"),
        ))

    info.lines = lines
    signals = [info.imei, info.imei2, info.meid, info.baseband_version, info.sim_status, *[ln.iccid for ln in lines]]
    capability = _first(merged, "CellularTelephonyCapability", "TelephonyCapability")
    if capability and capability.lower() in ("false", "0", "no"):
        info.has_cellular = False
    else:
        info.has_cellular = any(signals) or (capability or "").lower() in ("true", "1", "yes")
    return info


def _walk_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _walk_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _walk_strings(v)


# ------------------------------------------------------------------ historial
def snapshot(info: SimInfo) -> dict:
    return {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "imei": {"hash": _hash(info.imei), "masked": mask(info.imei)},
        "eid": {"hash": _hash(info.eid), "masked": mask(info.eid)},
        "baseband": info.baseband_version or "",
        "lines": [
            {"iccid": {"hash": _hash(ln.iccid), "masked": mask(ln.iccid)},
             "number": {"hash": _hash(ln.phone_number), "masked": mask(ln.phone_number)},
             "carrier": ln.carrier or "", "kind": ln.kind}
            for ln in info.lines
        ],
    }


class SimHistory:
    """Instantáneas anteriores de cada equipo (solo huellas y valores enmascarados)."""

    def __init__(self, work_dir: Path) -> None:
        self.dir = work_dir / "sim_history"

    def _path(self, udid: str) -> Path:
        return self.dir / f"{re.sub(r'[^A-Za-z0-9_-]', '_', udid)}.json"

    def load(self, udid: str) -> list[dict]:
        try:
            data = json.loads(self._path(udid).read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def append(self, udid: str, snap: dict) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            history = (self.load(udid) + [snap])[-MAX_HISTORY:]
            self._path(udid).write_text(json.dumps(history, indent=2), encoding="utf-8")
        except OSError as exc:
            log.warning("No se pudo guardar el historial de SIM: %s", exc)


def compare_with_previous(current: dict, previous: dict) -> list[Finding]:
    when = previous.get("date", "")[:10] or "una auditoría anterior"
    findings: list[Finding] = []

    def changed(key: str) -> bool:
        a, b = (current.get(key) or {}).get("hash"), (previous.get(key) or {}).get("hash")
        return bool(a and b and a != b)

    if changed("imei"):
        findings.append(Finding(
            severity="warning", category="sim", title="El IMEI cambió respecto a la auditoría anterior",
            detail=f"El IMEI de un mismo equipo no debería cambiar. Anterior ({when}): "
                   f"{previous['imei']['masked']}; actual: {current['imei']['masked']}. Puede deberse a un "
                   "cambio de placa o a un equipo distinto con el mismo identificador: verifica.",
        ))
    if changed("eid"):
        findings.append(Finding(
            severity="warning", category="sim", title="El identificador eUICC (EID) cambió",
            detail=f"Anterior ({when}): {previous['eid']['masked']}; actual: {current['eid']['masked']}. "
                   "Es el chip que guarda las eSIM; cambia si se sustituyó la placa.",
        ))

    old = {ln["iccid"]["hash"]: ln for ln in previous.get("lines", []) if ln.get("iccid", {}).get("hash")}
    new = {ln["iccid"]["hash"]: ln for ln in current.get("lines", []) if ln.get("iccid", {}).get("hash")}
    added, removed = set(new) - set(old), set(old) - set(new)
    if added or removed:
        findings.append(Finding(
            severity="warning", category="sim", title="Cambió la SIM o las eSIM desde la auditoría anterior",
            detail=f"Comparado con {when}. Un cambio puede ser legítimo (cambio de línea o de operadora) o "
                   "indicar un cambio de SIM no autorizado (SIM swap): confírmalo con el titular y la operadora.",
            evidence={
                "nuevas": [new[h]["iccid"]["masked"] + f" ({new[h]['carrier'] or 'operadora desconocida'})" for h in added],
                "retiradas": [old[h]["iccid"]["masked"] + f" ({old[h]['carrier'] or 'operadora desconocida'})" for h in removed],
            },
        ))
    old_numbers = {ln["number"]["hash"] for ln in previous.get("lines", []) if ln.get("number", {}).get("hash")}
    new_numbers = {ln["number"]["hash"] for ln in current.get("lines", []) if ln.get("number", {}).get("hash")}
    if old_numbers and new_numbers and old_numbers != new_numbers:
        findings.append(Finding(
            severity="info", category="sim", title="Cambió algún número de teléfono",
            detail=f"Los números asociados a las líneas no coinciden con los de {when}.",
        ))
    if not findings:
        findings.append(Finding(
            severity="clean", category="sim", title="SIM y eSIM sin cambios desde la auditoría anterior",
            detail=f"IMEI, EID y tarjetas coinciden con lo registrado el {when}.",
        ))
    return findings


# ------------------------------------------------------------------- análisis
def analyze_sim(info: SimInfo, profiles: dict | None, product_type: str | None = None) -> list[Finding]:
    findings: list[Finding] = []

    if not info.has_cellular:
        findings.append(Finding(
            severity="info", category="sim", title="El equipo no expone módem celular ni SIM",
            detail="No se leyó IMEI, banda base ni SIM. Es lo esperado en un modelo solo Wi-Fi"
                   + (f" ({product_type})" if product_type else "")
                   + "; si el equipo debería tener línea, desbloquéalo, acepta la confianza y repite el análisis.",
        ))
    else:
        for label, value, size in (("IMEI", info.imei, 15), ("IMEI 2", info.imei2, 15)):
            if value and not (len(value) == size and luhn_ok(value)):
                findings.append(Finding(
                    severity="warning", category="sim", title=f"{label} con formato o dígito de control inválido",
                    detail="Un IMEI real tiene 15 dígitos y un dígito de control válido. Puede indicar un IMEI "
                           "alterado o un dato incompleto; verifícalo en Ajustes › General › Información.",
                    evidence={"valor": value},
                ))
        for ln in info.lines:
            if ln.iccid and not (len(ln.iccid) in (19, 20) and luhn_ok(ln.iccid)):
                findings.append(Finding(
                    severity="info", category="sim", title=f"ICCID de la {ln.slot.lower()} con formato inusual",
                    detail="Normalmente tiene 19 o 20 dígitos con dígito de control válido. Compáralo con el "
                           "impreso en la SIM o con el que informa la operadora.",
                    evidence={"valor": ln.iccid},
                ))
            if ln.imsi and ln.mcc and not ln.imsi.startswith(ln.mcc):
                findings.append(Finding(
                    severity="warning", category="sim", title=f"El IMSI no coincide con el MCC de la {ln.slot.lower()}",
                    detail="Los primeros dígitos del IMSI deben ser el código de país de la red (MCC). "
                           "La discrepancia puede indicar una configuración de operadora manipulada.",
                    evidence={"imsi": mask(ln.imsi), "mcc": ln.mcc},
                ))
        status = (info.sim_status or "").lower()
        if status and "ready" not in status:
            findings.append(Finding(
                severity="info", category="sim", title="Estado de la SIM distinto de «lista»",
                detail=f"El equipo informa: {info.sim_status}. Puede significar sin SIM, bloqueada por PIN o en "
                       "transición.",
            ))
        if info.lines:
            kinds = ", ".join(f"{ln.slot}: {ln.carrier or 'operadora desconocida'} ({ln.kind})" for ln in info.lines)
            findings.append(Finding(
                severity="info", category="sim", title=f"{len(info.lines)} línea(s) celular(es) detectada(s)",
                detail=kinds,
            ))
        if not info.lines:
            findings.append(Finding(
                severity="info", category="sim", title="No se leyeron datos de línea",
                detail="Hay módem, pero iOS no entregó datos de la SIM (sin SIM, bloqueada o dato restringido).",
            ))

    metadata = (profiles or {}).get("ProfileMetadata") or {}
    suspicious = []
    for ident, meta in metadata.items():
        text = " ".join(str(x) for x in (ident, meta.get("PayloadDisplayName"), meta.get("PayloadOrganization"),
                                         meta.get("PayloadDescription")) if x)
        if CELLULAR_PROFILE_RE.search(text):
            suspicious.append({"identificador": ident, "nombre": meta.get("PayloadDisplayName"),
                               "organización": meta.get("PayloadOrganization")})
    if suspicious:
        findings.append(Finding(
            severity="warning", category="sim", title="Perfil con ajustes de red celular instalado",
            detail="Un perfil puede fijar el APN, un proxy o los ajustes de operadora y redirigir el tráfico de "
                   "datos móviles. Confirma que lo instaló la operadora o el propietario.",
            evidence={"perfiles": suspicious},
        ))

    findings.append(Finding(
        severity="info", category="sim", title="Verificaciones manuales recomendadas",
        detail="iOS no permite leer por USB los desvíos de llamadas, el PIN ni la lista completa de planes eSIM. "
               "Revísalos en el equipo y con la operadora.",
        evidence=MANUAL_CHECKS,
    ))
    return findings


# --------------------------------------------------------------------- escaneo
STEPS = [
    ("device", "Leer módem, SIM y eSIM"),
    ("profiles", "Revisar perfiles de red celular"),
    ("history", "Comparar con auditorías anteriores"),
]
ProgressCallback = Callable[[ScanReport, int, str], Any]


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class SimScan:
    def __init__(self, udid: str, work_dir: Path, services_factory: Callable[[str], Any],
                 device: DeviceInfo | None = None) -> None:
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12], kind="sim", udid=udid, device=device, started_at=_now(),
            steps=[StepStatus(id=i, label=l) for i, l in STEPS],
        )
        self.work_dir = work_dir
        self.services_factory = services_factory
        self.history = SimHistory(work_dir)

    def _step(self, step_id: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == step_id)

    async def run(self, progress: ProgressCallback) -> ScanReport:
        r = self.report
        total = len(STEPS)

        async def begin(i: int, step_id: str, msg: str) -> StepStatus:
            st = self._step(step_id)
            st.status = "running"
            await progress(r, int(i / total * 100), msg)
            return st

        try:
            product = r.device.product_type if r.device else None
            async with self.services_factory(r.udid) as svc:
                st = await begin(0, "device", "Leyendo datos del módem y de la SIM…")
                data = await svc.sim_values()
                r.sim = parse_sim(data.get("lockdown") or {}, data.get("mobilegestalt") or {},
                                  product or data.get("product_type"))
                st.status = "done"
                st.detail = (f"{len(r.sim.lines)} línea(s)" if r.sim.has_cellular else "Sin módem celular")

                st = await begin(1, "profiles", "Revisando perfiles de configuración…")
                profiles: dict = {}
                try:
                    profiles = await svc.profiles()
                    st.status, st.detail = "done", f"{len(profiles.get('ProfileMetadata') or {})} perfiles"
                except Exception as exc:
                    st.status, st.detail = "error", str(exc)
                    log.warning("No se pudieron leer los perfiles: %s", exc)

            st = await begin(2, "history", "Comparando con auditorías anteriores…")
            r.findings += analyze_sim(r.sim, profiles, product or None)
            current = snapshot(r.sim)
            previous = self.history.load(r.udid)
            if r.sim.has_cellular:
                if previous:
                    r.findings += compare_with_previous(current, previous[-1])
                    st.detail = f"Comparado con {previous[-1].get('date', '')[:10]}"
                else:
                    r.findings.append(Finding(
                        severity="info", category="sim", title="Primera auditoría de SIM de este equipo",
                        detail="Se guardó una referencia (huellas y valores enmascarados). Las próximas auditorías "
                               "avisarán si cambia el IMEI, el EID, la SIM o las eSIM.",
                    ))
                    st.detail = "Sin auditorías previas"
                self.history.append(r.udid, current)
                r.sim.history = previous[-5:]
            else:
                st.status, st.detail = "skipped", "Sin módem celular"
            if st.status == "running":
                st.status = "done"

            r.status = "finished"
        except Exception as exc:
            log.exception("Análisis de SIM fallido")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        r.finished_at = _now()
        self._save()
        await progress(r, 100, "Análisis de SIM completado" if r.status == "finished" else "Análisis con errores")
        return r

    def _save(self) -> None:
        try:
            reports = self.work_dir / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / f"{self.report.scan_id}.json").write_text(
                self.report.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            log.warning("No se pudo guardar el informe: %s", exc)


async def _noop(*_: Any) -> None:
    await asyncio.sleep(0)
