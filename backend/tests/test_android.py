import asyncio

import pytest

from app.adb_client import AdbClient, AdbError, AdbResult, parse_devices, validate_serial, validate_shell
from app.android_scanner import (
    AndroidScan, parse_component_list, parse_device_admins, parse_packages,
)


class FakeIocs:
    loaded = True
    status = "ok"
    sources: list = []
    update_note = ""

    def load(self, update=True):
        pass

    def check_app_id(self, pkg):
        return {"name": "stalkerware"} if pkg == "com.bad.app" else None


PROPS = {
    "ro.product.model": "Pixel 7", "ro.product.manufacturer": "Google", "ro.build.version.release": "14",
    "ro.build.version.sdk": "34", "ro.build.version.security_patch": "2023-01-05",
    "ro.boot.verifiedbootstate": "orange", "ro.crypto.state": "encrypted", "ro.build.tags": "release-keys",
    "ro.debuggable": "0", "gsm.sim.state": "READY", "gsm.operator.alpha": "Claro",
    "gsm.operator.numeric": "70801", "gsm.sim.operator.numeric": "70801",
}
PKGS = """package:/system/app/Chrome/Chrome.apk=com.android.chrome  installer=null
package:/data/app/x/base.apk=com.spy.monitor.tool  installer=null
package:/data/app/y/base.apk=com.bad.app  installer=null
package:/data/app/z/base.apk=com.whatsapp  installer=com.android.vending
"""


class FakeClient(AdbClient):
    def __init__(self):
        super().__init__("/fake/adb")
        self.calls = []

    async def shell(self, serial, *args, timeout=None):
        validate_serial(serial)
        validate_shell(list(args))
        self.calls.append(args)
        if args[0] == "getprop" and len(args) == 2:
            return AdbResult(0, PROPS.get(args[1], "") + "\n")
        if args[0] == "getenforce":
            return AdbResult(0, "Permissive\n")
        if args[0] == "id":
            return AdbResult(0, "uid=2000(shell)\n")
        if args[:3] == ("pm", "list", "packages") and "-3" in args:
            return AdbResult(0, "package:com.spy.monitor.tool\npackage:com.bad.app\npackage:com.whatsapp\n")
        if args[:3] == ("pm", "list", "packages"):
            return AdbResult(0, PKGS)
        if args[0] == "settings" and args[3] == "enabled_accessibility_services":
            return AdbResult(0, "com.spy.monitor.tool/.Svc:com.android.talkback/.T\n")
        if args[0] == "settings" and args[3] == "enabled_notification_listeners":
            return AdbResult(0, "null\n")
        if args[0] == "settings" and args[3] == "http_proxy":
            return AdbResult(0, "10.0.0.9:8080\n")
        if args[0] == "dumpsys":
            return AdbResult(0, "Admin ComponentInfo{com.bad.app/com.bad.app.Admin}\n")
        if args[0] == "ls":
            return AdbResult(1, "No such file or directory\n")
        return AdbResult(0, "null\n")


def test_parsers():
    assert parse_packages(PKGS)["com.whatsapp"]["installer"] == "com.android.vending"
    assert parse_packages(PKGS)["com.android.chrome"]["installer"] is None
    assert parse_component_list("a/.B:c/.D") == ["a/.B", "c/.D"] and parse_component_list("null") == []
    assert parse_device_admins("Admin ComponentInfo{x.y/x.y.A}") == ["x.y/x.y.A"]
    assert parse_devices("List of devices attached\nS1\tdevice model:P\n")[0]["serial"] == "S1"


def test_safety_rules():
    for bad in (["rm", "-rf", "/"], ["pm", "uninstall", "x"], ["settings", "put", "a", "b", "c"], ["cat", "/data/x"], ["sh"]):
        with pytest.raises(AdbError):
            validate_shell(bad)
    for serial in ("a;rm -rf /", "$(id)", "", "a b"):
        with pytest.raises(AdbError):
            validate_serial(serial)
    validate_serial("192.168.1.5:5555")


def test_full_scan(tmp_path):
    async def progress(*_):
        pass

    scan = AndroidScan("SER1", tmp_path, FakeClient(), iocs=FakeIocs())
    r = asyncio.run(scan.run(progress))
    assert r.status == "finished", r.error
    titles = " | ".join(f.title for f in r.findings)
    assert "Arranque verificado" in titles
    assert "SELinux" in titles
    assert "Parche de seguridad antiguo" in titles
    assert "Proxy HTTP" in titles
    assert "accesibilidad de una app de terceros" in titles
    assert "Administrador del dispositivo" in titles
    assert any(f.severity == "critical" and "com.bad.app" in f.title for f in r.findings)
    assert any("vigilancia" in f.title for f in r.findings)
    assert r.artifacts and all(len(h) == 64 for h in r.artifacts.values())
    assert r.started_at.endswith("-06:00")
    assert r.udid == "android:SER1" and r.android.model == "Pixel 7"
    # nunca se ejecuta nada fuera de la lista de solo lectura
    assert all(c[0] in {"getprop", "getenforce", "id", "pm", "settings", "dumpsys", "ls"} for c in scan.client.calls)


def test_no_adb(tmp_path):
    class NoAdb(AdbClient):
        def __init__(self):
            self.adb_path = None
            self.timeout = 1

    async def progress(*_):
        pass

    r = asyncio.run(AndroidScan("S", tmp_path, NoAdb(), iocs=FakeIocs()).run(progress))
    assert r.status == "failed" and "adb" in r.error
