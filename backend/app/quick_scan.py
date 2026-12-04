"""Escaneo rápido: configuración y accesos en segundo plano.

Pasos (todos de solo lectura sobre el dispositivo):
  1. Indicadores IoC (mvt)          -> carga/actualiza Pegasus, Predator, stalkerware...
  2. Aplicaciones instaladas        -> App Store / empresarial / desarrollo (sideload)
  3. Perfiles, MDM y supervisión    -> perfiles de configuración y gestión remota
  4. Registros de fallos            -> procesos con nombre de IoC
  5. shutdown.log                   -> procesos que corren desde rutas anómalas

El resultado es un ScanReport con hallazgos clasificados en
critical / warning / info / clean.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import re
import tarfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from .iocs import IocChecker
from .models import AppRecord, CrashRecord, DeviceInfo, Finding, ProfileRecord, ScanReport, StepStatus
from .shutdown_log import parse_shutdown_log

log = logging.getLogger("engine.scan")

ProgressCallback = Callable[[ScanReport, int, str], Awaitable[None]]

STEPS = [
    ("iocs", "Indicadores de compromiso"),
    ("apps", "Aplicaciones instaladas"),
    ("profiles", "Perfiles, MDM y supervisión"),
    ("crashes", "Registros de fallos"),
    ("shutdown", "shutdown.log"),
]

APP_STORE_SIGNER = "Apple iPhone OS Application Signing"
MAX_SYSDIAGNOSE_BYTES = 600 * 1000**2
CRASH_SUFFIXES = (".ips", ".crash", ".panic", ".ips.synced")
_CRASH_NAME_RE = re.compile(r"^(?P<proc>.+?)[-_](?:\d{4}-\d{2}-\d{2}|\d{4}_\d{2}_\d{2})")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ análisis
def classify_app(bundle_id: str, info: dict) -> AppRecord:
    """Determina el origen de una app a partir de su firma y metadatos."""
    signer = info.get("SignerIdentity") or None
    app_type = info.get("ApplicationType")
    entitlements = info.get("Entitlements") or {}
    name = info.get("CFBundleDisplayName") or info.get("CFBundleName")
    version = info.get("CFBundleShortVersionString")

    if app_type == "System" or bundle_id.startswith("com.apple."):
        origin = "system"
    elif signer == APP_STORE_SIGNER or info.get("iTunesMetadata"):
        origin = "app_store"
    elif entitlements.get("get-task-allow") or (signer and re.search(r"iPhone Developer|Apple Development", signer)):
        origin = "developer"
    elif signer and "Distribution" in signer:
        origin = "enterprise"
    elif info.get("ProfileValidated"):
        origin = "enterprise"
    else:
        origin = "unknown"

    return AppRecord(bundle_id=bundle_id, name=name, version=version, origin=origin, signer=signer)


def analyze_apps(apps: dict[str, dict], iocs: IocChecker) -> tuple[list[AppRecord], list[Finding]]:
    records: list[AppRecord] = []
    findings: list[Finding] = []
    for bundle_id, info in sorted(apps.items()):
        rec = classify_app(bundle_id, info)
        rec.ioc = iocs.check_app_id(bundle_id)
        records.append(rec)
        label = f"{rec.name or bundle_id} ({bundle_id})"
        if rec.ioc:
            findings.append(Finding(
                severity="critical", category="apps",
                title=f"App vinculada a un indicador de compromiso: {label}",
                detail="El identificador coincide con un IoC publicado (spyware o stalkerware).",
                evidence={"bundle_id": bundle_id, "ioc": rec.ioc, "signer": rec.signer},
            ))
        elif rec.origin == "enterprise":
            findings.append(Finding(
                severity="warning", category="apps",
                title=f"App con firma empresarial o ad-hoc: {label}",
                detail="Instalada fuera de la App Store con un certificado de distribución. Es habitual en "
                       "apps corporativas, pero también es la vía usada por stalkerware. Verifica que el "
                       "propietario la reconozca.",
                evidence={"bundle_id": bundle_id, "signer": rec.signer, "version": rec.version},
            ))
        elif rec.origin == "developer":
            findings.append(Finding(
                severity="warning", category="apps",
                title=f"App de desarrollo / sideload: {label}",
                detail="Firmada con un certificado de desarrollador. No proviene de la App Store.",
                evidence={"bundle_id": bundle_id, "signer": rec.signer, "version": rec.version},
            ))

    counts = {k: sum(1 for r in records if r.origin == k) for k in ("app_store", "enterprise", "developer", "system", "unknown")}
    if not any(f.category == "apps" for f in findings):
        findings.append(Finding(
            severity="clean", category="apps",
            title="Todas las apps de usuario provienen de la App Store",
            detail=f"{counts['app_store']} apps de la App Store, {counts['system']} del sistema.",
            evidence=counts,
        ))
    else:
        findings.append(Finding(
            severity="info", category="apps", title="Resumen de aplicaciones",
            detail=f"{counts['app_store']} App Store · {counts['enterprise']} empresariales · "
                   f"{counts['developer']} desarrollo · {counts['system']} sistema · {counts['unknown']} sin clasificar",
            evidence=counts,
        ))
    return records, findings


def analyze_profiles(profile_list: dict, cloud: dict, iocs: IocChecker) -> tuple[list[ProfileRecord], list[Finding]]:
    metadata: dict = profile_list.get("ProfileMetadata") or {}
    manifest: dict = profile_list.get("ProfileManifest") or {}
    identifiers = profile_list.get("OrderedIdentifiers") or list(metadata)

    records: list[ProfileRecord] = []
    findings: list[Finding] = []
    for ident in identifiers:
        meta = metadata.get(ident) or {}
        rec = ProfileRecord(
            identifier=ident,
            name=meta.get("PayloadDisplayName"),
            organization=meta.get("PayloadOrganization"),
            description=meta.get("PayloadDescription"),
            uuid=meta.get("PayloadUUID"),
            removal_disallowed=bool(meta.get("PayloadRemovalDisallowed")),
            active=(manifest.get(ident) or {}).get("IsActive"),
        )
        records.append(rec)
        ioc = iocs.check_profile(rec.uuid) or iocs.check_profile(ident)
        label = rec.name or ident
        if ioc:
            findings.append(Finding(
                severity="critical", category="profiles",
                title=f"Perfil vinculado a un indicador de compromiso: {label}",
                detail="El perfil coincide con un IoC publicado.",
                evidence={**rec.model_dump(), "ioc": ioc},
            ))
        else:
            extra = " No puede eliminarse desde el equipo." if rec.removal_disallowed else ""
            findings.append(Finding(
                severity="warning", category="profiles",
                title=f"Perfil de configuración instalado: {label}",
                detail="Los perfiles pueden instalar certificados raíz, VPN, proxies o restricciones. "
                       f"Confirma con el propietario que lo instaló a sabiendas.{extra}",
                evidence=rec.model_dump(),
            ))

    supervised = bool(cloud.get("IsSupervised"))
    mdm_url = cloud.get("ConfigurationURL") or cloud.get("MDMServerURL")
    org = cloud.get("OrganizationName")
    if supervised:
        findings.append(Finding(
            severity="warning", category="mdm", title="Equipo supervisado",
            detail="La supervisión permite a una organización aplicar controles amplios y silenciosos. "
                   "Es normal en equipos corporativos o escolares; no lo es en uno personal.",
            evidence={"organization": org, "IsSupervised": True},
        ))
    if mdm_url or cloud.get("IsMDMUnremovable"):
        findings.append(Finding(
            severity="warning", category="mdm",
            title=f"Inscrito en gestión remota (MDM){f': {org}' if org else ''}",
            detail="El equipo está inscrito en un servidor MDM que puede instalar apps, perfiles y "
                   "certificados de forma remota.",
            evidence={"organization": org, "configuration_url": mdm_url,
                      "unremovable": bool(cloud.get("IsMDMUnremovable"))},
        ))

    if not records and not supervised and not mdm_url:
        findings.append(Finding(
            severity="clean", category="profiles",
            title="Sin perfiles de configuración ni gestión remota",
            detail="No hay perfiles instalados, el equipo no está supervisado ni inscrito en MDM.",
        ))

    findings.append(Finding(
        severity="info", category="certificates",
        title="Certificados raíz",
        detail=("Los certificados raíz de confianza adicionales solo pueden instalarse mediante perfiles; "
                f"{'revisa los perfiles listados arriba' if records else 'no hay perfiles, por lo que no hay certificados raíz añadidos por el usuario'}. "
                "La Extracción profunda inspecciona el contenido completo de cada perfil."),
    ))
    return records, findings


def crash_process_name(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    if not name.endswith(CRASH_SUFFIXES):
        return None
    m = _CRASH_NAME_RE.match(name)
    return m.group("proc") if m else name.split(".", 1)[0]


def analyze_crashes(entries: list[dict], iocs: IocChecker, recent_days: int = 30) -> tuple[list[CrashRecord], list[Finding]]:
    records: list[CrashRecord] = []
    findings: list[Finding] = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=recent_days)
    recent = 0

    for e in entries:
        proc = crash_process_name(e["path"])
        if proc is None:
            continue
        rec = CrashRecord(path=e["path"], process=proc, size=e.get("size"), modified=e.get("modified"))
        rec.ioc = iocs.check_process(proc)
        records.append(rec)
        try:
            if rec.modified and datetime.fromisoformat(rec.modified).replace(tzinfo=timezone.utc) >= cutoff:
                recent += 1
        except ValueError:
            pass
        if rec.ioc:
            findings.append(Finding(
                severity="critical", category="crashes",
                title=f"Fallo de un proceso asociado a spyware: {proc}",
                detail="Existe un informe de fallo de un proceso cuyo nombre coincide con un IoC publicado.",
                evidence={"path": rec.path, "modified": rec.modified, "ioc": rec.ioc},
            ))

    if not any(f.severity == "critical" for f in findings):
        findings.append(Finding(
            severity="clean", category="crashes",
            title="Registros de fallos sin coincidencias con IoC",
            detail=f"{len(records)} informes revisados ({recent} de los últimos {recent_days} días).",
            evidence={"total": len(records), "recent": recent},
        ))
    records.sort(key=lambda r: r.modified or "", reverse=True)
    return records, findings


def analyze_shutdown(text: str, iocs: IocChecker, source: str) -> list[Finding]:
    analysis = parse_shutdown_log(text)
    findings: list[Finding] = []
    for e in analysis.suspicious + analysis.unusual:
        ioc = iocs.check_process(e.process) or iocs.check_file_path(e.path)
        if ioc:
            sev, title = "critical", f"Proceso de spyware conocido en shutdown.log: {e.process}"
        elif e in analysis.suspicious:
            sev, title = "critical", f"Proceso ejecutado desde una ruta anómala: {e.path}"
        else:
            sev, title = "warning", f"Proceso fuera de las rutas habituales: {e.path}"
        findings.append(Finding(
            severity=sev, category="shutdown", title=title,
            detail="El proceso seguía activo durante un reinicio. Las rutas /private/var/db y "
                   "/private/var/tmp son una huella conocida de Pegasus y otros implantes.",
            evidence={"path": e.path, "pid": e.pid, "reboot_ts": e.reboot_ts, "ioc": ioc, "source": source},
        ))
    if not findings:
        findings.append(Finding(
            severity="clean", category="shutdown", title="shutdown.log sin anomalías",
            detail=f"{analysis.reboots} reinicios registrados; ningún proceso desde rutas anómalas.",
            evidence={"reboots": analysis.reboots, "processes": len(analysis.entries), "source": source},
        ))
    return findings


def _extract_shutdown_log(archive: bytes) -> str | None:
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tar:
        for member in tar.getmembers():
            if member.isfile() and member.name.endswith("shutdown.log"):
                fh = tar.extractfile(member)
                return fh.read().decode("utf-8", errors="replace") if fh else None
    return None


# ------------------------------------------------------------------ ejecución
class QuickScan:
    def __init__(self, udid: str, work_dir: Path, services_factory: Callable[[str], Any],
                 iocs: IocChecker | None = None, device: DeviceInfo | None = None,
                 update_iocs: bool = True) -> None:
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12],
            udid=udid,
            device=device,
            started_at=_now(),
            steps=[StepStatus(id=i, label=l) for i, l in STEPS],
        )
        self.work_dir = work_dir
        self.services_factory = services_factory
        self.iocs = iocs or IocChecker()
        self.update_iocs = update_iocs

    @property
    def evidence_dir(self) -> Path:
        return self.work_dir / "evidence" / self.report.scan_id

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
            st = await begin(0, "iocs", "Cargando indicadores de compromiso…")
            await asyncio.to_thread(self.iocs.load, self.update_iocs)
            r.ioc_status = self.iocs.status
            st.status, st.detail = ("done" if self.iocs.loaded else "error"), self.iocs.status
            if not self.iocs.loaded:
                r.findings.append(Finding(
                    severity="warning", category="iocs", title="Indicadores IoC no disponibles",
                    detail=f"{self.iocs.status}. El análisis heurístico continúa, pero sin comparar contra "
                           "indicadores publicados.",
                ))

            async with self.services_factory(r.udid) as svc:
                st = await begin(1, "apps", "Listando aplicaciones instaladas…")
                r.apps, found = analyze_apps(await svc.installed_apps(), self.iocs)
                r.findings += found
                st.status, st.detail = "done", f"{len(r.apps)} apps"

                st = await begin(2, "profiles", "Revisando perfiles, MDM y supervisión…")
                try:
                    profiles = await svc.profiles()
                    try:
                        cloud = await svc.cloud_configuration()
                    except Exception as exc:
                        log.warning("Configuración de nube no disponible: %s", exc)
                        cloud = {}
                    r.profiles, found = analyze_profiles(profiles, cloud, self.iocs)
                    r.findings += found
                    st.status, st.detail = "done", f"{len(r.profiles)} perfiles"
                except Exception as exc:
                    st.status, st.detail = "error", str(exc)
                    log.warning("No se pudieron leer los perfiles: %s", exc)

                st = await begin(3, "crashes", "Analizando registros de fallos…")
                entries: list[dict] = []
                try:
                    entries = await svc.crash_entries()
                    r.crashes, found = analyze_crashes(entries, self.iocs)
                    r.findings += found
                    st.status, st.detail = "done", f"{len(r.crashes)} informes"
                except Exception as exc:
                    st.status, st.detail = "error", str(exc)
                    log.warning("No se pudieron leer los registros de fallos: %s", exc)

                st = await begin(4, "shutdown", "Buscando shutdown.log en sysdiagnose existentes…")
                await self._shutdown_step(svc, entries, st)

            r.status = "finished"
        except Exception as exc:
            log.exception("Escaneo rápido fallido")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        r.finished_at = _now()
        self._save()
        await progress(r, 100, "Escaneo completado" if r.status == "finished" else "Escaneo con errores")
        return r

    async def _shutdown_step(self, svc: Any, entries: list[dict], st: StepStatus) -> None:
        archives = sorted(
            (e for e in entries if "sysdiagnose" in e["path"] and e["path"].endswith((".tar.gz", ".tgz"))),
            key=lambda e: e.get("modified") or "", reverse=True,
        )
        if not archives:
            st.status = "skipped"
            st.detail = "No hay sysdiagnose en el equipo; se obtiene en la Extracción profunda"
            self.report.findings.append(Finding(
                severity="info", category="shutdown", title="shutdown.log pendiente",
                detail="shutdown.log forma parte de un sysdiagnose y el equipo no tiene ninguno guardado. "
                       "La Extracción profunda lo genera y lo analiza.",
            ))
            return

        latest = archives[0]
        if (latest.get("size") or 0) > MAX_SYSDIAGNOSE_BYTES:
            st.status, st.detail = "skipped", "sysdiagnose demasiado grande para el escaneo rápido"
            return

        data = await svc.read_crash_file(latest["path"])
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        local = self.evidence_dir / Path(latest["path"]).name
        local.write_bytes(data)
        self.report.artifacts[str(local)] = hashlib.sha256(data).hexdigest()

        text = await asyncio.to_thread(_extract_shutdown_log, data)
        if text is None:
            st.status, st.detail = "skipped", "El sysdiagnose no contiene shutdown.log"
            return
        self.report.findings += analyze_shutdown(text, self.iocs, latest["path"])
        st.status, st.detail = "done", f"Analizado desde {Path(latest['path']).name}"

    def _save(self) -> None:
        try:
            reports = self.work_dir / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / f"{self.report.scan_id}.json").write_text(
                self.report.model_dump_json(indent=2), encoding="utf-8"
            )
        except OSError as exc:
            log.warning("No se pudo guardar el informe: %s", exc)
