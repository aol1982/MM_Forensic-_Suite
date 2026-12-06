# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Conexiones de red del iPhone, de tres fuentes:

1. Capturas en vivo (pcapng de pcapd): cada conexión entrante y saliente con el proceso que la hizo,
   IP y puerto, nombre del servidor (DNS, SNI de TLS o Host de HTTP), bytes y duración.
2. DataUsage.sqlite de la copia: historial de qué apps y procesos usaron Wi-Fi o datos móviles y cuánto.
3. Registros del sysdiagnose (solo en macOS, con la herramienta «log» del sistema): conexiones que
   el propio iOS anotó, con la app que las abrió.
"""

import datetime as dt
import ipaddress
import json
import re
import shutil
import socket
import struct
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from .comun import cocoa, columnas, col
from .otros import alerta_app

PUERTOS_ALERTA = {5938: "TeamViewer", 7070: "AnyDesk", 6568: "AnyDesk", 3389: "Escritorio remoto (RDP)",
                  5900: "VNC", 5901: "VNC", 22: "SSH", 23: "Telnet", 1194: "OpenVPN", 51820: "WireGuard",
                  4444: "puerto típico de puertas traseras", 8291: "Winbox (MikroTik)", 1723: "PPTP"}
DOMINIOS_ALERTA = {
    "rastreo / stalkerware": ["tracksolid", "jimi", "life360", "geozilla", "mspy", "flexispy", "spyzie", "hoverwatch",
                              "cocospy", "eyezy", "umobix", "xnspy", "clevguard", "kidsguard", "spyic", "minspy",
                              "thetruthspy", "spyera", "mobile-spy", "highster", "familytime", "findmykids"],
    "acceso remoto": ["teamviewer", "anydesk", "airdroid", "splashtop", "rustdesk", "remotedesktop", "logmein"],
    "cámaras / NVR": ["hik-connect", "hikvision", "ezviz", "dahua", "imou", "p2p"],
}


def alerta_dominio(nombre):
    n = (nombre or "").lower()
    for cat, claves in DOMINIOS_ALERTA.items():
        if any(k in n for k in claves):
            return cat
    return None


# ------------------------------------------------------------------ lectura de pcapng
def leer_pcapng(ruta):
    """Genera (segundos_unix, comentario, datos_del_paquete) de un archivo pcapng."""
    with open(ruta, "rb") as f:
        d = f.read()
    i, e = 0, "<"
    resol = {}
    nif = 0
    while i + 12 <= len(d):
        tipo = struct.unpack(e + "I", d[i:i + 4])[0]
        if tipo == 0x0A0D0D0A:
            e = "<" if d[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            nif = 0
        largo = struct.unpack(e + "I", d[i + 4:i + 8])[0]
        if largo < 12 or i + largo > len(d):
            break
        cuerpo = d[i + 8:i + largo - 4]
        if tipo == 1:  # descripción de interfaz
            r = 1e-6
            j = 8
            while j + 4 <= len(cuerpo):
                code, ln = struct.unpack(e + "HH", cuerpo[j:j + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = cuerpo[j + 4]
                    r = 2 ** -(v & 0x7F) if v & 0x80 else 10 ** -v
                j += 4 + ((ln + 3) & ~3)
            resol[nif] = r
            nif += 1
        elif tipo == 6:  # paquete
            ifid, th, tl, cap, _ = struct.unpack(e + "IIIII", cuerpo[:20])
            datos = cuerpo[20:20 + cap]
            j = 20 + ((cap + 3) & ~3)
            comentario = ""
            while j + 4 <= len(cuerpo):
                code, ln = struct.unpack(e + "HH", cuerpo[j:j + 4])
                if code == 0:
                    break
                if code == 1:
                    comentario = cuerpo[j + 4:j + 4 + ln].decode("utf-8", errors="replace")
                j += 4 + ((ln + 3) & ~3)
            ts = ((th << 32) | tl) * resol.get(ifid, 1e-6)
            yield ts, comentario, datos
        i += largo


def _proceso(com):
    m = re.search(r"ProcName:\s*([^,]*)", com)
    me = re.search(r"EProcName:\s*([^,]*)", com)
    p = (m.group(1).strip() if m else "") or "(desconocido)"
    ep = me.group(1).strip() if me else ""
    return p, (ep if ep and ep != p else None)


def _ip(datos):
    """Devuelve (version, proto, src, dst, payload_capa4) o None. Admite cabecera Ethernet o IP cruda."""
    off = 14 if len(datos) > 14 and datos[12:14] in (b"\x08\x00", b"\x86\xdd") else 0
    if len(datos) <= off:
        return None
    v = datos[off] >> 4
    if v == 4 and len(datos) >= off + 20:
        ihl = (datos[off] & 0x0F) * 4
        proto = datos[off + 9]
        return 4, proto, socket.inet_ntop(socket.AF_INET, datos[off + 12:off + 16]), \
            socket.inet_ntop(socket.AF_INET, datos[off + 16:off + 20]), datos[off + ihl:]
    if v == 6 and len(datos) >= off + 40:
        nh = datos[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, datos[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, datos[off + 24:off + 40])
        p = off + 40
        while nh in (0, 43, 60) and p + 2 <= len(datos):  # cabeceras de extensión
            nh, p = datos[p], p + (datos[p + 1] + 1) * 8
        return 6, nh, src, dst, datos[p:]
    return None


def _dns_nombre(m, i, prof=0):
    partes = []
    while i < len(m) and prof < 20:
        ln = m[i]
        if ln == 0:
            return ".".join(partes), i + 1
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | m[i + 1]
            nombre, _ = _dns_nombre(m, ptr, prof + 1)
            partes.append(nombre)
            return ".".join(p for p in partes if p), i + 2
        partes.append(m[i + 1:i + 1 + ln].decode("ascii", errors="replace"))
        i += 1 + ln
    return ".".join(partes), i


def _dns(m):
    """(es_respuesta, pregunta, [(tipo, valor)])"""
    if len(m) < 12:
        return None
    flags, qd, an = struct.unpack(">HHH", m[2:8])
    i = 12
    pregunta = None
    for _ in range(qd):
        pregunta, i = _dns_nombre(m, i)
        i += 4
    respuestas = []
    for _ in range(an):
        if i >= len(m):
            break
        _, i = _dns_nombre(m, i)
        if i + 10 > len(m):
            break
        t, _, _, rl = struct.unpack(">HHIH", m[i:i + 10])
        i += 10
        rd = m[i:i + rl]
        if t == 1 and rl == 4:
            respuestas.append(("A", socket.inet_ntop(socket.AF_INET, rd)))
        elif t == 28 and rl == 16:
            respuestas.append(("AAAA", socket.inet_ntop(socket.AF_INET6, rd)))
        elif t == 5:
            respuestas.append(("CNAME", _dns_nombre(m, i)[0]))
        i += rl
    return bool(flags & 0x8000), pregunta, respuestas


def _sni(p):
    """Nombre del servidor en un ClientHello de TLS."""
    try:
        if len(p) < 43 or p[0] != 0x16 or p[5] != 0x01:
            return None
        i = 43
        i += 1 + p[i]                                   # session id
        i += 2 + struct.unpack(">H", p[i:i + 2])[0]     # cipher suites
        i += 1 + p[i]                                   # compresión
        fin = i + 2 + struct.unpack(">H", p[i:i + 2])[0]
        i += 2
        while i + 4 <= fin and i + 4 <= len(p):
            t, ln = struct.unpack(">HH", p[i:i + 4])
            if t == 0:
                n = struct.unpack(">H", p[i + 7:i + 9])[0]
                return p[i + 9:i + 9 + n].decode("ascii", errors="replace")
            i += 4 + ln
    except (IndexError, struct.error):
        return None
    return None


def _http_host(p):
    if p[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"CONN", b"DELE", b"OPTI", b"PATC"):
        m = re.search(rb"\r\nHost:\s*([^\r\n]+)", p[:4096], re.I)
        if m:
            return m.group(1).decode("ascii", errors="replace").strip()
    return None


def _es_local(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local or a.is_loopback
    except ValueError:
        return False


def analizar_capturas(ctx):
    rdir = ctx.caso.indicios(ctx.equipo) / "red"
    if not rdir.exists():
        return 0
    total = 0
    for archivo in sorted(rdir.glob("*.pcap*")):
        fid = ctx.fuente(archivo)
        paquetes = list(leer_pcapng(archivo))
        if not paquetes:
            ctx.aviso(f"{archivo.name}: sin paquetes legibles")
            continue
        # Direcciones del propio equipo: la más frecuente de cada familia (+ enlace local)
        cuenta = {4: Counter(), 6: Counter()}
        dec = []
        for ts, com, datos in paquetes:
            r = _ip(datos)
            dec.append(r)
            if r:
                cuenta[r[0]][r[2]] += 1
                cuenta[r[0]][r[3]] += 1
        propias = {c.most_common(1)[0][0] for c in cuenta.values() if c}
        propias |= {ip for c in cuenta.values() for ip in c if ip.startswith("fe80") or ip.startswith("127.")}

        ip_nombre = defaultdict(set)
        consultas = []
        flujos = {}
        for (ts, com, datos), r in zip(paquetes, dec):
            if not r:
                continue
            ver, proto, src, dst, l4 = r
            proc, eproc = _proceso(com)
            if proto not in (6, 17) or len(l4) < 8:
                continue
            sp, dp = struct.unpack(">HH", l4[:4])
            if proto == 6:
                off = (l4[12] >> 4) * 4 if len(l4) > 12 else 20
                flags = l4[13] if len(l4) > 13 else 0
                pay = l4[off:]
            else:
                flags, pay = 0, l4[8:]
            # DNS
            if proto == 17 and 53 in (sp, dp):
                d = _dns(pay)
                if d:
                    resp, preg, ans = d
                    if resp:
                        for t, v in ans:
                            if t in ("A", "AAAA") and preg:
                                ip_nombre[v].add(preg)
                        consultas.append((ts, proc, preg, [v for _, v in ans]))
                continue
            saliente_pkt = src in propias or (dst not in propias and _es_local(src) and not _es_local(dst))
            if saliente_pkt:
                lip, lport, rip, rport = src, sp, dst, dp
            else:
                lip, lport, rip, rport = dst, dp, src, sp
            k = (proto, lip, lport, rip, rport)
            fl = flujos.get(k)
            if fl is None:
                if proto == 6 and flags & 0x02 and not flags & 0x10:  # SYN inicial
                    dirc = "saliente" if saliente_pkt else "entrante"
                elif proto == 6:
                    dirc = "saliente" if rport < lport else "entrante"   # flujo ya iniciado antes de la captura
                else:
                    dirc = "saliente" if saliente_pkt else "entrante"
                fl = flujos[k] = {"ini": ts, "fin": ts, "dir": dirc, "proc": Counter(), "eproc": Counter(),
                                  "tx": 0, "rx": 0, "ptx": 0, "prx": 0, "sni": None, "host": None}
            fl["fin"] = max(fl["fin"], ts)
            fl["proc"][proc] += 1
            if eproc:
                fl["eproc"][eproc] += 1
            if saliente_pkt:
                fl["tx"] += len(datos)
                fl["ptx"] += 1
            else:
                fl["rx"] += len(datos)
                fl["prx"] += 1
            if pay and not fl["sni"]:
                fl["sni"] = _sni(pay)
            if pay and not fl["host"]:
                fl["host"] = _http_host(pay)

        for (proto, lip, lport, rip, rport), fl in sorted(flujos.items(), key=lambda x: x[1]["ini"]):
            proc = fl["proc"].most_common(1)[0][0] if fl["proc"] else "(desconocido)"
            eproc = fl["eproc"].most_common(1)[0][0] if fl["eproc"] else None
            nombres = sorted(ip_nombre.get(rip, []))
            host = fl["sni"] or fl["host"] or (nombres[0] if nombres else None) or rip
            p_txt = {6: "TCP", 17: "UDP"}[proto]
            alertas = []
            if rport in PUERTOS_ALERTA:
                alertas.append(f"puerto {rport} ({PUERTOS_ALERTA[rport]})")
            if fl["dir"] == "entrante" and not _es_local(rip):
                alertas.append("conexión entrante desde Internet")
            for n in [host] + nombres + [proc, eproc or ""]:
                a = alerta_dominio(n) or alerta_app(n)
                if a:
                    alertas.append(a)
                    break
            quien = proc + (f" (por {eproc})" if eproc else "")
            ctx.w.add(categoria="red", subtipo=f"Conexión {p_txt} {fl['dir']}", fecha=fl["ini"], titulo=host,
                      contenido=f"{quien} {'→' if fl['dir'] == 'saliente' else '←'} {host} [{rip}:{rport}/{p_txt}]",
                      remitente=proc if fl["dir"] == "saliente" else rip,
                      destinatario=host if fl["dir"] == "saliente" else proc,
                      conversacion=rip, direccion=fl["dir"], duracion=round(fl["fin"] - fl["ini"], 3),
                      fuente_id=fid, registro=f"{archivo.name}:{p_txt} {lip}:{lport}↔{rip}:{rport}",
                      extra={"proceso": proc, "proceso_efectivo": eproc, "ip_remota": rip, "puerto_remoto": rport,
                             "ip_local": lip, "puerto_local": lport, "protocolo": p_txt, "sni": fl["sni"],
                             "http_host": fl["host"], "nombres_dns": nombres, "bytes_enviados": fl["tx"],
                             "bytes_recibidos": fl["rx"], "paquetes_enviados": fl["ptx"], "paquetes_recibidos": fl["prx"],
                             "captura": archivo.name, "alerta": "; ".join(dict.fromkeys(alertas)) or None})
            total += 1
        for ts, proc, preg, resp in consultas:
            ctx.w.add(categoria="red", subtipo="Consulta DNS", fecha=ts, titulo=preg or "(sin nombre)",
                      contenido=", ".join(resp) or "(sin respuesta)", remitente=proc, direccion="saliente",
                      fuente_id=fid, registro=f"{archivo.name}:DNS",
                      extra={"proceso": proc, "respuestas": resp, "alerta": alerta_dominio(preg)})
            total += 1
    return total


# ------------------------------------------------------------------ historial de uso de datos
def analizar_uso_datos(ctx):
    n = 0
    for dom, rel in (("WirelessDomain", "Library/Databases/DataUsage.sqlite"),
                     ("HomeDomain", "Library/Databases/DataUsage.sqlite")):
        p = ctx.fs / dom / rel
        if not p.exists():
            continue
        fid = ctx.fuente(p)
        con = ctx.sqlite(p)
        cp, cl = columnas(con, "ZPROCESS"), columnas(con, "ZLIVEUSAGE")
        if not cp or not cl:
            con.close()
            continue
        # Las columnas de Wi-Fi no existen en todas las versiones de iOS (p. ej. iPadOS 26).
        def suma(c, alias):
            return f"SUM(l.{c}) AS {alias}" if c in cl else f"NULL AS {alias}"
        sql = f"""SELECT p.Z_PK, {col(cp, 'p.ZPROCNAME')}, {col(cp, 'p.ZBUNDLENAME')}, {col(cp, 'p.ZFIRSTTIMESTAMP')},
                         {col(cp, 'p.ZTIMESTAMP', 'ultimo_p')},
                         MIN(l.ZTIMESTAMP) AS primero_l, MAX(l.ZTIMESTAMP) AS ultimo_l,
                         {suma('ZWIFIIN', 'wifi_in')}, {suma('ZWIFIOUT', 'wifi_out')},
                         {suma('ZWWANIN', 'movil_in')}, {suma('ZWWANOUT', 'movil_out')}, COUNT(l.Z_PK) AS registros
                  FROM ZPROCESS p LEFT JOIN ZLIVEUSAGE l ON l.ZHASPROCESS = p.Z_PK GROUP BY p.Z_PK"""
        for r in con.execute(sql):
            nombre = r["ZBUNDLENAME"] or r["ZPROCNAME"] or "(proceso)"
            tot = sum((r[k] or 0) for k in ("wifi_in", "wifi_out", "movil_in", "movil_out"))
            ultimo = cocoa(r["ultimo_l"] or r["ultimo_p"])
            ctx.w.add(categoria="red", subtipo="Uso de datos por app (histórico)", fecha=ultimo,
                      titulo=nombre, contenido=(f"Wi-Fi ↓{_mb(r['wifi_in'])} ↑{_mb(r['wifi_out'])} · "
                                                f"Datos móviles ↓{_mb(r['movil_in'])} ↑{_mb(r['movil_out'])}"),
                      remitente=r["ZPROCNAME"], fuente_id=fid, registro=f"ZPROCESS:{r['Z_PK']}",
                      extra={"proceso": r["ZPROCNAME"], "bundle": r["ZBUNDLENAME"],
                             "primer_uso": cocoa(r["ZFIRSTTIMESTAMP"] or r["primero_l"]), "ultimo_uso": ultimo,
                             "bytes_totales": tot, "registros": r["registros"],
                             "alerta": alerta_app(nombre) or alerta_dominio(nombre)})
            n += 1
        con.close()
        ctx.bases.append((p, fid, {}))
    return n


def _mb(v):
    v = v or 0
    return f"{v / 1e6:.1f} MB" if v >= 1e5 else f"{v / 1e3:.0f} KB"


# ------------------------------------------------------------------ registros del sysdiagnose (macOS)
PATRON_NW = re.compile(r"\[C[\d.]+\s+([^\s\]]+?):(\d+)\s+(tcp|udp|quic)\b[^\]]*\]\s+(start|ready|cancelled|failed)")


def _buscar_lector_mandiant():
    """unifiedlog_iterator (Mandiant): variable MMFS_UNIFIEDLOG, junto al motor empaquetado, carpeta bin del
    proyecto o el PATH."""
    import os, sys
    nombre = "unifiedlog_iterator" + (".exe" if os.name == "nt" else "")
    candidatos = [os.environ.get("MMFS_UNIFIEDLOG", ""),
                  str(Path(sys.executable).resolve().parent / nombre),
                  str(Path(__file__).resolve().parents[2] / "bin" / nombre),
                  str(Path.home() / "Desktop" / "ForenseApple" / "herramientas" / "bin" / nombre),
                  shutil.which(nombre) or ""]
    for c in candidatos:
        if c and Path(c).is_file():
            return Path(c)
    return Path(candidatos[1])


LECTOR_MANDIANT = _buscar_lector_mandiant()


def _apps_por_contenedor(sd):
    """Relaciona la carpeta de cada app (…/Bundle/Application/<UUID>/) con su identificador, usando el spindump."""
    mapa = {}
    for f in sd.rglob("spindump*.txt"):
        ruta = None
        for linea in f.open(encoding="utf-8", errors="replace"):
            if linea.startswith("Path:"):
                ruta = linea.split(":", 1)[1].strip()
            elif linea.startswith("Identifier:") and ruta:
                m = re.search(r"/Bundle/Application/([0-9A-F-]{36})/", ruta)
                if m:
                    mapa[m.group(1)] = linea.split(":", 1)[1].strip()
                ruta = None
    return mapa


def _eventos_log_nativo(ctx, arch):
    """Con la herramienta «log» de macOS. Devuelve None si no puede leer el archivo."""
    if not shutil.which("log"):
        return None
    try:
        r = subprocess.run(["log", "show", "--archive", str(arch), "--style", "ndjson", "--info",
                            "--predicate", 'subsystem == "com.apple.network" AND eventMessage CONTAINS "Hostname"'],
                           capture_output=True, text=True, timeout=1800)
    except Exception as e:
        ctx.aviso(f"log show: {e}")
        return None
    if r.returncode != 0:
        ctx.aviso(f"log show ({arch.name}) código {r.returncode}: {r.stderr.strip()[-300:]}")
        return None
    def gen():
        for linea in r.stdout.splitlines():
            try:
                ev = json.loads(linea)
            except json.JSONDecodeError:
                continue
            try:
                ts = dt.datetime.strptime(ev["timestamp"][:26] + ev["timestamp"][-5:], "%Y-%m-%d %H:%M:%S.%f%z").timestamp()
            except Exception:
                ts = None
            yield ev.get("eventMessage", ""), ev.get("processImagePath", ""), ts
    return gen()


def _eventos_mandiant(ctx, arch):
    """Con el lector de Mandiant (macos-UnifiedLogs), que también lee archivos de iOS más nuevos que la Mac."""
    if not LECTOR_MANDIANT.exists():
        return None
    try:
        p = subprocess.Popen([str(LECTOR_MANDIANT), "--mode", "log-archive", "--input", str(arch), "--format", "jsonl"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    except Exception as e:
        ctx.aviso(f"Lector de Mandiant: {e}")
        return None
    def gen():
        for linea in p.stdout:
            if '"com.apple.network"' not in linea:
                continue
            try:
                ev = json.loads(linea)
            except json.JSONDecodeError:
                continue
            if ev.get("subsystem") != "com.apple.network":
                continue
            msg = ev.get("message") or ""
            try:
                ts = float(ev.get("time")) / 1e9
            except (TypeError, ValueError):
                ts = None
            yield msg, ev.get("process", ""), ts
        p.wait()
    return gen()


def analizar_logs_sysdiagnose(ctx):
    from .actividad import extraer_sysdiagnose
    sd = extraer_sysdiagnose(ctx)
    if not sd:
        return 0
    apps = _apps_por_contenedor(sd)
    n = 0
    vistos = set()
    for arch in sd.rglob("*.logarchive"):
        eventos, lector = _eventos_log_nativo(ctx, arch), "log de macOS"
        if eventos is None:
            eventos, lector = _eventos_mandiant(ctx, arch), "lector de Mandiant (macos-UnifiedLogs)"
        if eventos is None:
            ctx.aviso("No se pudo leer el registro unificado: ni «log» de esta Mac ni el lector de Mandiant "
                      "(el lector viene incluido en MM Forensic Suite; reinstale la suite si falta)")
            continue
        for msg, ruta_proc, ts in eventos:
            m = PATRON_NW.search(msg)
            if not m:
                continue
            host, puerto, proto, estado = m.groups()
            # Cada conexión aparece al iniciar y/o al cerrarse (iOS 27 registra el cierre): se cuenta una vez.
            cid = re.match(r"\[(C[\d.]+)", msg)
            clave = (ruta_proc, cid.group(1) if cid else None, host, puerto)
            if cid and clave in vistos:
                continue
            vistos.add(clave)
            host = re.sub(r"^Hostname#", "", host)
            oculto = bool(re.fullmatch(r"[0-9a-f]{8}", host)) and "Hostname#" in msg
            bundle = re.search(r"bundle id: ([\w.\-]+)", msg)
            cont = re.search(r"/Bundle/Application/([0-9A-F-]{36})/", ruta_proc or "")
            app = bundle.group(1) if bundle else (apps.get(cont.group(1)) if cont else None)
            proc = Path(ruta_proc or "").name or "(proceso)"
            destino = f"servidor oculto por iOS ({host})" if oculto else host
            ctx.w.add(categoria="red", subtipo=f"Conexión registrada por iOS ({proto.upper()})", fecha=ts,
                      titulo=destino, contenido=f"{app or proc} → {destino}:{puerto}/{proto}", remitente=app or proc,
                      destinatario=host, direccion="saliente", registro=f"{arch.name}",
                      extra={"proceso": proc, "ruta_proceso": ruta_proc, "bundle": app, "puerto_remoto": int(puerto),
                             "nombre_oculto_por_ios": oculto, "lector": lector, "estado": estado, "mensaje": msg[:500],
                             "alerta": (None if oculto else alerta_dominio(host)) or alerta_app(app or "") or
                             (f"puerto {puerto} ({PUERTOS_ALERTA[int(puerto)]})" if int(puerto) in PUERTOS_ALERTA else None)})
            n += 1
        ctx.caso.log("Registro unificado leído", equipo=ctx.equipo, archivo=arch.name, lector=lector, conexiones=n)
    return n
