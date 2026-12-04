"""Esquemas de datos expuestos por la API."""
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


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
