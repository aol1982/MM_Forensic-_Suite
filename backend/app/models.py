"""Esquemas de datos expuestos por la API."""
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, computed_field


class TrustState(str, Enum):
    TRUSTED = "trusted"              # emparejado: acceso completo a lockdown
    PENDING_TRUST = "pending_trust"  # el diálogo "¿Confiar en esta computadora?" está en pantalla
    LOCKED = "locked"                # hay que desbloquear el equipo con el código
    DENIED = "denied"                # el usuario tocó "No confiar"
    NOT_PAIRED = "not_paired"        # aún no se ha solicitado el emparejamiento
    ERROR = "error"


DeviceClass = Literal["iPhone", "iPad", "iPod", "unknown"]


class DeviceInfo(BaseModel):
    udid: str
    connection: str = "USB"
    device_class: DeviceClass = "unknown"
    product_type: str | None = None
    marketing_name: str | None = None
    os_name: str | None = None          # "iOS" o "iPadOS"
    os_version: str | None = None
    build_version: str | None = None
    device_name: str | None = None
    trust_state: TrustState = TrustState.NOT_PAIRED
    battery_level: int | None = None
    battery_charging: bool | None = None
    lockdown_mode: bool | None = Field(default=None, description="None = no se pudo determinar")
    disk_total: int | None = None
    disk_free: int | None = None
    requires_tunnel: bool = False       # iOS/iPadOS 17+ necesita túnel RemoteXPC para servicios de desarrollador
    error: str | None = None


CheckStatus = Literal["ok", "warning", "error", "info"]


class HostCheck(BaseModel):
    id: str
    label: str
    status: CheckStatus
    detail: str
    remediation: str | None = None


class HostEnvironment(BaseModel):
    os: str
    os_version: str
    arch: str
    is_admin: bool
    python: str
    engine_version: str
    frozen: bool
    work_dir: str
    disk_free: int | None
    disk_total: int | None
    checks: list[HostCheck]


class TunnelStatus(BaseModel):
    running: bool
    tunnels: dict = Field(default_factory=dict)
    detail: str = ""


class ActionResult(BaseModel):
    ok: bool
    message: str
    device: DeviceInfo | None = None


# ------------------------------------------------------------------ escaneos
Severity = Literal["critical", "warning", "info", "clean"]


class Finding(BaseModel):
    severity: Severity
    category: Literal[
        "apps", "profiles", "mdm", "certificates", "crashes", "shutdown", "iocs",
        "backup", "mvt", "sysdiagnose", "integrity", "permissions", "sim",
        "forense", "red", "certue", "sistema", "android", "decodificacion",
    ]
    title: str
    detail: str
    evidence: dict = Field(default_factory=dict)


class AppRecord(BaseModel):
    bundle_id: str
    name: str | None = None
    version: str | None = None
    origin: Literal["app_store", "enterprise", "developer", "system", "unknown"]
    signer: str | None = None
    ioc: dict | None = None


class ProfileRecord(BaseModel):
    identifier: str
    name: str | None = None
    organization: str | None = None
    description: str | None = None
    uuid: str | None = None
    removal_disallowed: bool = False
    active: bool | None = None


class CrashRecord(BaseModel):
    path: str
    process: str
    size: int | None = None
    modified: str | None = None
    ioc: dict | None = None


class StepStatus(BaseModel):
    id: str
    label: str
    status: Literal["pending", "running", "done", "skipped", "error"] = "pending"
    detail: str = ""


class SimLine(BaseModel):
    """Una línea celular del equipo: SIM física o eSIM."""
    slot: str = "Desconocida"
    kind: Literal["physical", "esim", "unknown"] = "unknown"
    iccid: str | None = None
    imsi: str | None = None
    phone_number: str | None = None
    carrier: str | None = None
    carrier_bundle: str | None = None
    mcc: str | None = None
    mnc: str | None = None
    gid1: str | None = None
    status: str | None = None


class SimInfo(BaseModel):
    has_cellular: bool | None = None
    imei: str | None = None
    imei2: str | None = None
    meid: str | None = None
    eid: str | None = None
    baseband_version: str | None = None
    baseband_serial: str | None = None
    sim_status: str | None = None
    sim_tray_status: str | None = None
    lines: list[SimLine] = Field(default_factory=list)
    raw: dict = Field(default_factory=dict, description="Valores originales leídos del equipo")
    history: list[dict] = Field(default_factory=list, description="Auditorías previas del mismo equipo")


class AndroidInfo(BaseModel):
    serial: str
    model: str | None = None
    manufacturer: str | None = None
    android_version: str | None = None
    sdk: str | None = None
    security_patch: str | None = None
    build_fingerprint: str | None = None
    verified_boot: str | None = None
    selinux: str | None = None
    encryption: str | None = None
    wireless: bool = False
    sim_state: str | None = None
    operator: str | None = None
    accessibility_services: list[str] = Field(default_factory=list)
    notification_listeners: list[str] = Field(default_factory=list)
    device_admins: list[str] = Field(default_factory=list)
    settings: dict = Field(default_factory=dict)


class MessagingSummary(BaseModel):
    app: str
    source: str
    source_sha256: str
    chats: int = 0
    messages: int = 0
    deleted: int = 0
    first: str = ""
    last: str = ""
    top_chats: list[dict] = Field(default_factory=list)
    csv_path: str = ""
    csv_sha256: str = ""


class IocSource(BaseModel):
    """Paquete STIX2 de indicadores contra el que se comparó el análisis."""
    name: str
    path: str = ""
    sha256: str = ""
    size: int = 0
    modified: str = ""
    indicators: int = 0
    types: dict[str, int] = Field(default_factory=dict)
    campaigns: list[str] = Field(default_factory=list)


class DecodedArtifact(BaseModel):
    """Artefacto decodificado por iLEAPP o ALEAPP (resumen; el detalle queda en su informe)."""
    tool: str
    category: str
    name: str
    records: int = 0
    source: str | None = None


class LeappRun(BaseModel):
    """Ejecución de iLEAPP o ALEAPP sobre la evidencia."""
    tool: str
    version: str | None = None
    input_type: str
    source: str | None = None
    report_dir: str
    index_html: str | None = None
    lava_db: str | None = None
    artifacts: int = 0
    records: int = 0
    modules_total: int = 0
    modules_with_data: int = 0
    sums_file: str | None = None
    sums_sha256: str | None = None


class ScanReport(BaseModel):
    scan_id: str
    kind: Literal["quick", "deep", "sim", "suite", "android", "android_deep", "traffic"] = "quick"
    udid: str
    device: DeviceInfo | None = None
    started_at: str
    finished_at: str | None = None
    status: Literal["running", "finished", "failed"] = "running"
    error: str | None = None
    ioc_status: str = ""
    ioc_sources: list[IocSource] = Field(default_factory=list)
    ioc_update: str = ""
    sim: SimInfo | None = None
    android: AndroidInfo | None = None
    messaging: list[MessagingSummary] = Field(default_factory=list)
    decoded: list[DecodedArtifact] = Field(default_factory=list)
    leapp: list[LeappRun] = Field(default_factory=list)
    steps: list[StepStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    apps: list[AppRecord] = Field(default_factory=list)
    profiles: list[ProfileRecord] = Field(default_factory=list)
    crashes: list[CrashRecord] = Field(default_factory=list)
    artifacts: dict[str, str] = Field(default_factory=dict, description="ruta local -> SHA-256")
    mvt_modules: list[str] = Field(default_factory=list)
    output_dir: str | None = None
    notes: list[str] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def summary(self) -> dict[str, int]:
        counts = {"critical": 0, "warning": 0, "info": 0, "clean": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    @computed_field  # type: ignore[prop-decorator]
    @property
    def verdict(self) -> Severity:
        s = self.summary
        if s["critical"]:
            return "critical"
        if s["warning"]:
            return "warning"
        return "clean"


class DeepExtractionRequest(BaseModel):
    password: str | None = Field(default=None, description="Contraseña de respaldo existente del equipo")
    components: list[str] | None = Field(
        default=None,
        description="Elementos a extraer: backup, mvt, analysis, device, sim, sysdiagnose. Vacío = todo",
    )
    destination: str | None = Field(default=None, description="Carpeta absoluta donde guardar la extracción")
    accept_default: bool = Field(default=False, description="Aceptar la carpeta predeterminada aunque supere el 50 % del espacio libre")


class BackupEncryptionStatus(BaseModel):
    udid: str
    will_encrypt: bool | None
    host_disk_free: int | None = None
    device_used: int | None = None
    needed_bytes: int | None = None
    default_dir: str | None = None


class ExportRequest(BaseModel):
    directory: str | None = Field(default=None, description="Carpeta de destino (por defecto, Documentos)")
    examiner: str | None = None
    case_number: str | None = None
    notes: str | None = None


class CleanupRequest(BaseModel):
    scan_ids: list[str]


class RevealRequest(BaseModel):
    path: str
