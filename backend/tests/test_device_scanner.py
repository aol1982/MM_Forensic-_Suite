"""Pruebas del escáner con un lockdown simulado (no requiere dispositivo)."""
import asyncio

import pytest

from app import device_scanner as ds
from app.models import TrustState


class FakeLockdown:
    paired = True
    all_values = {
        "ProductType": "iPad14,8",
        "ProductVersion": "17.5.1",
        "BuildVersion": "21F90",
        "DeviceName": "iPad de prueba",
        "DeviceClass": "iPad",
    }

    def get_value(self, domain=None, key=None):
        if domain == "com.apple.mobile.battery":
            return {"BatteryCurrentCapacity": 81, "BatteryIsCharging": True}
        if domain == "com.apple.disk_usage":
            return {"TotalDataCapacity": 128_000_000_000, "TotalDataAvailable": 40_000_000_000}
        if key == "LockdownModeEnabled":
            return False
        return None

    def close(self):
        pass


@pytest.fixture
def scanner(monkeypatch):
    monkeypatch.setattr(ds, "create_using_usbmux", lambda **kw: FakeLockdown())
    return ds.DeviceScanner()


def test_reads_ipad_details(scanner):
    info = asyncio.run(scanner._read_device("UDID-1", "USB"))
    assert info.trust_state == TrustState.TRUSTED
    assert info.device_class == "iPad"
    assert info.os_name == "iPadOS"
    assert info.marketing_name == 'iPad Air 11" (M2)'
    assert info.requires_tunnel is True
    assert info.battery_level == 81 and info.battery_charging is True
    assert info.disk_free == 40_000_000_000
    assert info.lockdown_mode is False


def test_pending_trust_state(monkeypatch):
    pending = ds._exc("PairingDialogResponsePendingError")

    def fake_create(**kw):
        if kw.get("autopair"):
            raise pending()
        lk = FakeLockdown()
        lk.paired = False
        return lk

    monkeypatch.setattr(ds, "create_using_usbmux", fake_create)
    info = asyncio.run(ds.DeviceScanner()._read_device("UDID-2", "USB"))
    assert info.trust_state == TrustState.PENDING_TRUST
    assert info.product_type == "iPad14,8"  # se obtiene igual sin emparejar
