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
        if args[0] == "cat" and args[1] == "/proc/net/tcp":
            return AdbResult(0, "  sl  local rem st\n   0: 0A00000A:D2F2 22DC1F5D:01BB 01 00000000:00000000 00:00000000 00000000 10123 0 2\n")
        if args[:4] == ("pm", "list", "packages", "-U"):
            return AdbResult(0, "package:com.bad.app uid:10123\n")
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
    assert any("dirección(es) IP pública" in f.title and "93.31.220.34" in str(f.evidence) for f in r.findings)
    assert r.artifacts and all(len(h) == 64 for h in r.artifacts.values())
    assert r.started_at.endswith("-06:00")
    assert r.udid == "android:SER1" and r.android.model == "Pixel 7"
    # nunca se ejecuta nada fuera de la lista de solo lectura
    assert all(c[0] in {"getprop", "getenforce", "id", "pm", "settings", "dumpsys", "ls", "cat"} for c in scan.client.calls)


def test_no_adb(tmp_path):
    class NoAdb(AdbClient):
        def __init__(self):
            self.adb_path = None
            self.timeout = 1

    async def progress(*_):
        pass

    r = asyncio.run(AndroidScan("S", tmp_path, NoAdb(), iocs=FakeIocs()).run(progress))
    assert r.status == "failed" and "adb" in r.error


def _make_msgstore(path):
    import sqlite3

    db = sqlite3.connect(path)
    db.executescript("""
    CREATE TABLE jid(_id INTEGER PRIMARY KEY, raw_string TEXT);
    CREATE TABLE chat(_id INTEGER PRIMARY KEY, jid_row_id INT, subject TEXT);
    CREATE TABLE message(_id INTEGER PRIMARY KEY, chat_row_id INT, from_me INT, timestamp INT, text_data TEXT, message_type INT);
    INSERT INTO jid VALUES (1,'50499999999@s.whatsapp.net'),(2,'120363@g.us');
    INSERT INTO chat VALUES (1,1,NULL),(2,2,'Familia');
    INSERT INTO message VALUES (1,1,1,1765000000000,'hola',0),(2,1,0,1765000100000,'qué tal',0),(3,2,0,1765000200000,NULL,15);
    """)
    db.commit()
    db.close()


def test_whatsapp_analysis(tmp_path):
    from app.messaging import analyze_whatsapp

    src = tmp_path / "msgstore.db"
    _make_msgstore(src)
    before = src.read_bytes()
    s = analyze_whatsapp(src, tmp_path / "out")
    assert (s.chats, s.messages, s.deleted) == (2, 3, 1)
    assert s.top_chats[0]["messages"] == 2 and len(s.csv_sha256) == 64
    assert "-06:00" in s.first
    assert src.read_bytes() == before  # el original no se modifica


def test_root_copy_allowlist():
    from app.adb_client import ROOT_COPY_RE

    assert ROOT_COPY_RE.match("/data/data/com.whatsapp/databases/msgstore.db")
    for bad in ("/data/data/com.whatsapp/databases/../../x", "/data/data/com.x/databases/msgstore.db",
                "/data/data/com.whatsapp/databases/msgstore.db; id", "/etc/passwd"):
        assert not ROOT_COPY_RE.match(bad)


class RootClient(FakeClient):
    async def root_id(self, serial):
        return "uid=0(root)"

    async def copy_root_file(self, serial, remote, dest, timeout=600):
        if remote.endswith("/com.whatsapp/databases/msgstore.db") or remote.endswith("whatsapp/databases/msgstore.db"):
            _make_msgstore(dest if dest.parent.mkdir(parents=True, exist_ok=True) is None else dest)
            return True
        return False


def test_chats_scan_needs_authorization_and_root(tmp_path):
    from app.android_scanner import AndroidChatsScan

    async def progress(*_):
        pass

    r = asyncio.run(AndroidChatsScan("S", tmp_path, RootClient(), authorized=False).run(progress))
    assert r.status == "failed" and "autorización" in r.error

    r = asyncio.run(AndroidChatsScan("S", tmp_path, RootClient(), authorized=True).run(progress))
    assert r.status == "finished" and r.messaging[0].messages == 3

    class NoRoot(RootClient):
        async def root_id(self, serial):
            return None

    r = asyncio.run(AndroidChatsScan("S", tmp_path, NoRoot(), authorized=True).run(progress))
    assert r.status == "finished" and not r.messaging and any("root" in f.title for f in r.findings)


def test_proc_net_parsing_and_ips():
    from app.android_scanner import is_private_ip, parse_proc_net

    text = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10123 0 1
   1: 0A00000A:D2F2 0101A8C0:01BB 01 00000000:00000000 00:00000000 00000000 10123 0 2
   2: 0A00000A:D2F3 22DC1F5D:01BB 01 00000000:00000000 00:00000000 00000000 10200 0 3
"""
    s = parse_proc_net(text, "tcp")
    assert s[0]["local_ip"] == "127.0.0.1" and s[0]["local_port"] == 5555 and s[0]["state"] == "ESCUCHA"
    assert s[1]["remote_ip"] == "192.168.1.1" and s[1]["remote_port"] == 443
    assert s[2]["remote_ip"] == "93.31.220.34" and not is_private_ip(s[2]["remote_ip"])
    assert is_private_ip("10.0.0.1") and is_private_ip("fe80::1")


def test_ip_command_restricted():
    from app.adb_client import validate_shell

    validate_shell(["ip", "-o", "addr"])
    for bad in (["ip", "route", "add", "1.1.1.1"], ["ip", "link", "set", "down"]):
        with pytest.raises(AdbError):
            validate_shell(bad)


def test_find_adb_prefers_bundled(tmp_path, monkeypatch):
    from app import adb_client
    pt = tmp_path / "platform-tools"
    pt.mkdir()
    adb = pt / adb_client.ADB_NAME
    adb.write_text("#!/bin/sh\necho ok\n")
    adb.chmod(0o755)
    other = tmp_path / "otro"
    other.mkdir()
    (other / adb_client.ADB_NAME).write_text("x")
    (other / adb_client.ADB_NAME).chmod(0o755)
    monkeypatch.setenv("MMFS_PLATFORM_TOOLS", str(pt))
    monkeypatch.setenv("MMFS_ADB", str(other / adb_client.ADB_NAME))
    assert adb_client.find_adb() == str(adb)


def test_find_adb_copies_when_not_executable(tmp_path, monkeypatch):
    import sys
    from app import adb_client
    if sys.platform == "win32":
        return
    pt = tmp_path / "instalado" / "platform-tools"
    pt.mkdir(parents=True)
    (pt / "adb").write_text("#!/bin/sh\n")
    (pt / "adb").chmod(0o644)
    (pt / "otro.bin").write_text("x")
    work = tmp_path / "trabajo"
    monkeypatch.setenv("MMFS_PLATFORM_TOOLS", str(pt))
    monkeypatch.setenv("FE_WORK_DIR", str(work))
    found = adb_client.find_adb()
    assert found == str(work / "platform-tools" / "adb")
    assert (work / "platform-tools" / "otro.bin").exists()
    assert (pt / "adb").stat().st_mode & 0o111 == 0  # la instalación no se toca
