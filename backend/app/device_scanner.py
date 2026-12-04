"""Detección e inventario de iPhone / iPad conectados por USB.

Se apoya en `pymobiledevice3`:
  * usbmux  -> lista de equipos visibles para usbmuxd / Apple Mobile Device Service
  * lockdown -> identidad, emparejamiento ("Confiar en esta computadora") y valores del sistema

Todas las llamadas a pymobiledevice3 son bloqueantes (o asíncronas según la
versión instalada); `_call` las adapta para no bloquear el bucle de FastAPI.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
import time
from functools import lru_cache
from typing import Any, Awaitable, Callable

from .models import DeviceInfo, TrustState
from .product_names import device_family, marketing_name

log = logging.getLogger("engine.devices")

try:  # pragma: no cover - depende del entorno
    from pymobiledevice3 import usbmux
    from pymobiledevice3 import exceptions as pmd_exc
    from pymobiledevice3.lockdown import create_using_usbmux

    PMD_AVAILABLE = True
    PMD_IMPORT_ERROR: str | None = None
except Exception as exc:  # pragma: no cover
    usbmux = None
    pmd_exc = None
    create_using_usbmux = None
    PMD_AVAILABLE = False
    PMD_IMPORT_ERROR = str(exc)


@lru_cache(maxsize=None)
def _exc(name: str) -> type[BaseException]:
    """Obtiene una excepción de pymobiledevice3 aunque cambie entre versiones."""
    cls = getattr(pmd_exc, name, None) if pmd_exc else None
    return cls if isinstance(cls, type) else type(f"_Missing{name}", (Exception,), {})


async def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Ejecuta funciones de pymobiledevice3 sean síncronas o asíncronas."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args, **kwargs)
    result = await asyncio.to_thread(fn, *args, **kwargs)
    if inspect.isawaitable(result):
        return await result
    return result


# Dominios de lockdown en los que se busca el estado del Modo de Aislamiento.
# Apple no documenta esta clave; se prueban en orden y, si ninguna responde,
# el estado se informa como "no determinado" en lugar de suponer un valor.
LOCKDOWN_MODE_PROBES: list[tuple[str | None, str]] = [
    (None, "LockdownModeEnabled"),
    ("com.apple.security.lockdownmode", "Enabled"),
]

EventCallback = Callable[[str, dict], Awaitable[None]]


class DeviceScannerError(Exception):
    pass


class DeviceScanner:
    def __init__(self, poll_interval: float = 1.0, autopair: bool = True) -> None:
        self.poll_interval = poll_interval
        self.autopair = autopair
        self._devices: dict[str, DeviceInfo] = {}
        self._last_refresh: dict[str, float] = {}
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ API
    @property
    def available(self) -> bool:
        return PMD_AVAILABLE

    async def list_devices(self) -> list[DeviceInfo]:
        async with self._lock:
            return list(self._devices.values())

    async def get_device(self, udid: str, refresh: bool = False) -> DeviceInfo:
        if refresh or udid not in self._devices:
            mux = await self._find_mux(udid)
            if mux is None:
                raise DeviceScannerError(f"Dispositivo {udid} no conectado")
            info = await self._read_device(mux.serial, self._conn_type(mux))
            async with self._lock:
                self._devices[udid] = info
        return self._devices[udid]

    async def pair(self, udid: str) -> DeviceInfo:
        """Solicita el emparejamiento: muestra "¿Confiar en esta computadora?" en el equipo."""
        self._require_pmd()
        mux = await self._find_mux(udid)
        if mux is None:
            raise DeviceScannerError(f"Dispositivo {udid} no conectado")
        info = await self._read_device(mux.serial, self._conn_type(mux), force_pair=True)
        async with self._lock:
            self._devices[udid] = info
        return info

    async def watch(self, emit: EventCallback) -> None:
        """Bucle de vigilancia USB. Emite device_attached / device_detached / device_updated."""
        if not PMD_AVAILABLE:
            log.error("pymobiledevice3 no disponible: %s", PMD_IMPORT_ERROR)
            return
        log.info("Vigilancia USB iniciada (cada %.1fs)", self.poll_interval)
        while True:
            try:
                await self._tick(emit)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # usbmuxd caído, driver ausente, etc.
                log.warning("Error consultando usbmux: %s", exc)
                await emit("usbmux_error", {"message": str(exc)})
                await asyncio.sleep(max(self.poll_interval, 3.0))
                continue
            await asyncio.sleep(self.poll_interval)

    # ------------------------------------------------------------ internals
    def _require_pmd(self) -> None:
        if not PMD_AVAILABLE:
            raise DeviceScannerError(f"pymobiledevice3 no disponible: {PMD_IMPORT_ERROR}")

    @staticmethod
    def _conn_type(mux: Any) -> str:
        return str(getattr(mux, "connection_type", "USB") or "USB")

    async def _usb_devices(self) -> list[Any]:
        devices = await _call(usbmux.list_devices)
        # Solo USB: las conexiones por Wi-Fi quedan fuera del alcance de la auditoría.
        return [d for d in devices if self._conn_type(d).upper() == "USB"]

    async def _find_mux(self, udid: str) -> Any | None:
        self._require_pmd()
        for d in await self._usb_devices():
            if d.serial == udid:
                return d
        return None

    async def _tick(self, emit: EventCallback) -> None:
        current = {d.serial: d for d in await self._usb_devices()}
        known = set(self._devices)

        for udid in current.keys() - known:
            log.info("Dispositivo conectado: %s", udid)
            info = await self._read_device(udid, self._conn_type(current[udid]))
            async with self._lock:
                self._devices[udid] = info
            self._last_refresh[udid] = time.monotonic()
            await emit("device_attached", info.model_dump(mode="json"))

        for udid in known - current.keys():
            log.info("Dispositivo desconectado: %s", udid)
            async with self._lock:
                self._devices.pop(udid, None)
            self._last_refresh.pop(udid, None)
            await emit("device_detached", {"udid": udid})

        # Re-lectura periódica: detecta cuándo el usuario toca "Confiar" o desbloquea,
        # y mantiene al día batería y espacio.
        now = time.monotonic()
        for udid in current.keys() & known:
            prev = self._devices.get(udid)
            if prev is None or prev.trust_state == TrustState.DENIED:
                continue  # tras "No confiar" solo se reintenta a petición del usuario
            interval = 2.0 if prev.trust_state != TrustState.TRUSTED else 30.0
            if now - self._last_refresh.get(udid, 0) < interval:
                continue
            self._last_refresh[udid] = now
            info = await self._read_device(udid, self._conn_type(current[udid]))
            if info != prev:
                async with self._lock:
                    self._devices[udid] = info
                await emit("device_updated", info.model_dump(mode="json"))

    async def _read_device(self, udid: str, connection: str, force_pair: bool = False) -> DeviceInfo:
        info = DeviceInfo(udid=udid, connection=connection)
        lockdown = None
        try:
            lockdown = await _call(create_using_usbmux, serial=udid, autopair=self.autopair or force_pair)
            if force_pair and not getattr(lockdown, "paired", True):
                await _call(lockdown.pair)
            paired = bool(getattr(lockdown, "paired", True))
            info.trust_state = TrustState.TRUSTED if paired else TrustState.NOT_PAIRED
            await self._fill_identity(lockdown, info)
            if paired:
                await self._fill_extended(lockdown, info)
        except _exc("PairingDialogResponsePendingError"):
            info.trust_state = TrustState.PENDING_TRUST
        except _exc("PasswordRequiredError"):
            info.trust_state = TrustState.LOCKED
        except _exc("UserDeniedPairingError"):
            info.trust_state = TrustState.DENIED
        except _exc("NotPairedError"):
            info.trust_state = TrustState.NOT_PAIRED
        except Exception as exc:
            log.warning("No se pudo leer %s: %s", udid, exc)
            info.trust_state = TrustState.ERROR
            info.error = str(exc)
        finally:
            await self._close(lockdown)

        if info.product_type is None:
            await self._fill_identity_unpaired(info)
        return info

    async def _fill_identity_unpaired(self, info: DeviceInfo) -> None:
        """Sin emparejar, lockdown aún entrega modelo y versión: suficiente para la tarjeta."""
        lockdown = None
        try:
            lockdown = await _call(create_using_usbmux, serial=info.udid, autopair=False)
            await self._fill_identity(lockdown, info)
        except Exception as exc:
            log.debug("Lectura básica sin emparejar falló para %s: %s", info.udid, exc)
        finally:
            await self._close(lockdown)

    async def _fill_identity(self, lockdown: Any, info: DeviceInfo) -> None:
        values: dict = {}
        try:
            values = dict(getattr(lockdown, "all_values", None) or {})
        except Exception:
            pass
        if not values:
            values = dict(getattr(lockdown, "short_info", None) or {})

        info.product_type = values.get("ProductType") or getattr(lockdown, "product_type", None)
        info.os_version = values.get("ProductVersion") or getattr(lockdown, "product_version", None)
        info.build_version = values.get("BuildVersion")
        info.device_name = values.get("DeviceName")

        device_class = values.get("DeviceClass") or device_family(info.product_type)
        info.device_class = device_class if device_class in ("iPhone", "iPad", "iPod") else "unknown"
        info.marketing_name = marketing_name(info.product_type)

        major = _major_version(info.os_version)
        if info.device_class == "iPad" and (major is None or major >= 13):
            info.os_name = "iPadOS"
        elif info.device_class != "unknown":
            info.os_name = "iOS"
        info.requires_tunnel = major is not None and major >= 17

    async def _fill_extended(self, lockdown: Any, info: DeviceInfo) -> None:
        battery = await _get_value(lockdown, "com.apple.mobile.battery")
        if isinstance(battery, dict):
            level = battery.get("BatteryCurrentCapacity")
            info.battery_level = int(level) if level is not None else None
            charging = battery.get("BatteryIsCharging")
            info.battery_charging = bool(charging) if charging is not None else None

        disk = await _get_value(lockdown, "com.apple.disk_usage")
        if isinstance(disk, dict):
            info.disk_total = disk.get("TotalDataCapacity") or disk.get("TotalDiskCapacity")
            info.disk_free = disk.get("TotalDataAvailable") or disk.get("AmountDataAvailable")

        for domain, key in LOCKDOWN_MODE_PROBES:
            value = await _get_value(lockdown, domain, key)
            if isinstance(value, bool):
                info.lockdown_mode = value
                break

    @staticmethod
    async def _close(lockdown: Any) -> None:
        if lockdown is None:
            return
        close = getattr(lockdown, "close", None)
        if close:
            try:
                await _call(close)
            except Exception:
                pass


async def _get_value(lockdown: Any, domain: str | None = None, key: str | None = None) -> Any:
    try:
        return await _call(lockdown.get_value, domain=domain, key=key)
    except Exception:
        return None


def _major_version(version: str | None) -> int | None:
    if not version:
        return None
    try:
        return int(version.split(".")[0])
    except ValueError:
        return None
