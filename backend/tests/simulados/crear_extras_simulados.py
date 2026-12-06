# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Agrega a un caso de prueba indicios simulados que normalmente salen del equipo conectado:
registros de fallos, un sysdiagnose con shutdown.log y una captura de red pcapng con el proceso
de cada paquete (como la que produce «capturar-red»).

    python3 pruebas/crear_extras_simulados.py /ruta/Caso_Prueba iPhone_Ana
"""

import io
import json
import socket
import struct
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forense.caso import Caso  # noqa: E402

YO = "192.168.1.45"
GW = "192.168.1.1"


def ts(f):
    return datetime.strptime(f, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + 6 * 3600


# ---------------------------------------------------------------- paquetes
def _cs(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src, dst, proto, l4):
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack(">H", _cs(h)) + h[12:]
    return b"\xbe\xef" * 6 + b"\x08\x00" + h + l4


def tcp(sp, dp, flags, datos=b"", seq=1000, ack=0):
    return struct.pack(">HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + datos


def udp(sp, dp, datos):
    return struct.pack(">HHHH", sp, dp, 8 + len(datos), 0) + datos


def dns_nombre(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def dns(qid, nombre, ip=None):
    if ip is None:
        return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + dns_nombre(nombre) + struct.pack(">HH", 1, 1)
    q = dns_nombre(nombre) + struct.pack(">HH", 1, 1)
    a = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0) + q + a


def client_hello(sni):
    ext_sni = struct.pack(">HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni.encode()
    cuerpo = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext_sni)) + ext_sni
    hs = b"\x01" + struct.pack(">I", len(cuerpo))[1:] + cuerpo
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


# ---------------------------------------------------------------- pcapng
def _bloque(tipo, cuerpo):
    cuerpo += b"\0" * ((4 - len(cuerpo) % 4) % 4)
    ln = 12 + len(cuerpo)
    return struct.pack("<II", tipo, ln) + cuerpo + struct.pack("<I", ln)


def _opt(code, val):
    return struct.pack("<HH", code, len(val)) + val + b"\0" * ((4 - len(val) % 4) % 4)


def pcapng(paquetes):
    out = _bloque(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += _bloque(1, struct.pack("<HHI", 1, 0, 0))
    for t, pid, proc, datos in paquetes:
        us = int(t * 1e6)
        com = f"PID: {pid}, ProcName: {proc}, EPID: {pid}, EProcName: {proc}, SVC: 0".encode()
        cuerpo = struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(datos), len(datos))
        cuerpo += datos + b"\0" * ((4 - len(datos) % 4) % 4) + _opt(1, com) + _opt(0, b"")
        out += _bloque(6, cuerpo)
    return out


def captura():
    p = []
    t = ts("2026-12-05 09:30:00")
    # Tracksolid: DNS + HTTPS
    p.append((t, 412, "Tracksolid Pro", ipv4(YO, GW, 17, udp(53001, 53, dns(7, "api.tracksolidpro.com")))))
    p.append((t + .05, 412, "Tracksolid Pro", ipv4(GW, YO, 17, udp(53, 53001, dns(7, "api.tracksolidpro.com", "47.254.10.20")))))
    p.append((t + .1, 412, "Tracksolid Pro", ipv4(YO, "47.254.10.20", 6, tcp(50111, 443, 0x02))))
    p.append((t + .2, 412, "Tracksolid Pro", ipv4("47.254.10.20", YO, 6, tcp(443, 50111, 0x12))))
    p.append((t + .3, 412, "Tracksolid Pro", ipv4(YO, "47.254.10.20", 6, tcp(50111, 443, 0x18, client_hello("api.tracksolidpro.com")))))
    for k in range(6):
        p.append((t + 1 + k, 412, "Tracksolid Pro", ipv4(YO, "47.254.10.20", 6, tcp(50111, 443, 0x18, b"\x17\x03\x03" + b"x" * 900))))
    # WhatsApp
    p.append((t + 3, 233, "WhatsApp", ipv4(YO, "157.240.19.53", 6, tcp(50200, 5222, 0x02))))
    p.append((t + 3.1, 233, "WhatsApp", ipv4("157.240.19.53", YO, 6, tcp(5222, 50200, 0x12))))
    p.append((t + 3.2, 233, "WhatsApp", ipv4(YO, "157.240.19.53", 6, tcp(50200, 5222, 0x18, client_hello("g.whatsapp.net")))))
    p.append((t + 4, 233, "WhatsApp", ipv4("157.240.19.53", YO, 6, tcp(5222, 50200, 0x18, b"y" * 1200))))
    # GeoZilla por HTTP sin cifrar
    p.append((t + 10, 518, "GeoZilla", ipv4(YO, "34.120.5.9", 6, tcp(50300, 80, 0x02))))
    p.append((t + 10.2, 518, "GeoZilla", ipv4(YO, "34.120.5.9", 6, tcp(50300, 80, 0x18,
              b"POST /v1/location HTTP/1.1\r\nHost: api.geozilla.com\r\nContent-Type: application/json\r\n\r\n{\"lat\":14.09}"))))
    # Conexión entrante desde Internet al puerto 5900 (VNC)
    p.append((t + 20, 0, "kernel_task", ipv4("185.220.101.7", YO, 6, tcp(41234, 5900, 0x02))))
    # TeamViewer saliente
    p.append((t + 30, 640, "TeamViewer", ipv4(YO, "217.146.9.10", 6, tcp(50400, 5938, 0x02))))
    p.append((t + 30.2, 640, "TeamViewer", ipv4("217.146.9.10", YO, 6, tcp(5938, 50400, 0x12))))
    # Hik-Connect (cámaras)
    p.append((t + 40, 777, "HikConnect", ipv4(YO, "52.29.16.200", 6, tcp(50500, 443, 0x02))))
    p.append((t + 40.3, 777, "HikConnect", ipv4(YO, "52.29.16.200", 6, tcp(50500, 443, 0x18, client_hello("api.hik-connect.com")))))
    return pcapng(p)


def main(ruta, equipo):
    caso = Caso(ruta)
    base = caso.indicios(equipo)
    # Registros de fallos
    fdir = base / "fallos"
    fdir.mkdir(exist_ok=True)
    (fdir / "Tracksolid Pro-2026-11-04-101500.ips").write_text(json.dumps(
        {"app_name": "Tracksolid Pro", "timestamp": "2026-11-04 10:15:00.00 -0600", "bug_type": "309",
         "bundleID": "com.jimi.tracksolidpro"}) + "\n" + json.dumps({"procPath": "/private/var/containers/Bundle/Application/AB12/Tracksolid Pro.app/Tracksolid Pro"}))
    (fdir / "bh-2026-11-21-030000.ips").write_text(json.dumps(
        {"app_name": "bh", "timestamp": "2026-11-21 03:00:00.00 -0600", "bug_type": "109"}) + "\n" +
        json.dumps({"procPath": "/private/var/db/com.apple.xpc.roleaccountd.staging/bh"}))
    # sysdiagnose con shutdown.log
    sdir = base / "sysdiagnose"
    sdir.mkdir(exist_ok=True)
    log = ("remaining client pid: 1021 (/System/Library/PrivateFrameworks/AssistantServices.framework/assistantd)\n"
           f"SIGTERM: [{int(ts('2026-11-10 22:00:00'))}]\n"
           "remaining client pid: 4410 (/private/var/db/com.apple.xpc.roleaccountd.staging/bh)\n"
           f"SIGTERM: [{int(ts('2026-11-21 03:05:00'))}]\n"
           f"SIGTERM: [{int(ts('2026-12-01 07:00:00'))}]\n").encode()
    tgz = sdir / "sysdiagnose_2026.12.05_09-00-00-0600_iPhone-OS_iPhone_22G86.tar.gz"
    with tarfile.open(tgz, "w:gz") as t:
        info = tarfile.TarInfo("sysdiagnose_2026.12.05/system_logs.logarchive/Extra/shutdown.log")
        info.size = len(log)
        t.addfile(info, io.BytesIO(log))
    # Captura de red
    rdir = base / "red"
    rdir.mkdir(exist_ok=True)
    cap = rdir / "captura_20261205_093000.pcapng"
    cap.write_bytes(captura())
    for f in (*fdir.iterdir(), tgz):
        caso.agregar_hash(equipo, f)
    _, sha = caso.agregar_hash(equipo, cap)
    caso.datos["equipos"][equipo].setdefault("capturas_red", []).append(
        {"archivo": cap.name, "inicio_local": "05/12/2026 09:30:00", "fin_local": "05/12/2026 09:31:00",
         "bytes": cap.stat().st_size, "sha256": sha})
    caso.guardar()
    print("Extras simulados agregados: fallos, sysdiagnose y captura de red")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
