# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Analizadores de archivos del sysdiagnose que NO dependen del registro unificado (logarchive):

  · Permisos de privacidad (TCC.db): qué apps tienen acceso a micrófono, cámara, contactos, fotos…
  · PowerLog (.PLSQL): uso de apps en pantalla, ubicación, cámara, bloqueo/desbloqueo, red por proceso,
    motivos de arranque y apagado. Sus horas se corrigen con la tabla de desfase del propio PowerLog.
  · Redes Wi-Fi (com.apple.wifi-private-mac-networks.plist): redes conocidas con fechas de alta,
    última conexión y última desconexión.
  · Procesos en ejecución (ps.txt) al momento del sysdiagnose.
"""

import bisect
import datetime as dt
import plistlib
import re
from pathlib import Path

from .actividad import extraer_sysdiagnose, RUTAS_SOSPECHOSAS
from .otros import alerta_app

UTC = dt.timezone.utc

SERVICIOS_TCC = {
    "kTCCServiceMicrophone": "Micrófono", "kTCCServiceCamera": "Cámara", "kTCCServiceAddressBook": "Contactos",
    "kTCCServicePhotos": "Fotos", "kTCCServicePhotosAdd": "Fotos (solo agregar)", "kTCCServiceCalendar": "Calendario",
    "kTCCServiceReminders": "Recordatorios", "kTCCServiceMediaLibrary": "Biblioteca multimedia",
    "kTCCServiceMotion": "Movimiento y actividad física", "kTCCServiceBluetoothAlways": "Bluetooth",
    "kTCCServiceSpeechRecognition": "Reconocimiento de voz", "kTCCServiceUserTracking": "Rastreo entre apps",
    "kTCCServiceWillow": "Casa (HomeKit)", "kTCCServiceFaceID": "Face ID", "kTCCServiceUbiquity": "iCloud Drive",
    "kTCCServiceLiverpool": "iCloud (CloudKit)", "kTCCServiceKeyboardNetwork": "Red desde el teclado",
    "kTCCServiceFocusStatus": "Estado de concentración", "kTCCServiceNearbyInteraction": "Interacción cercana",
    "kTCCServiceExposureNotification": "Notificaciones de exposición", "kTCCServiceSensorKitLocationMetrics": "Métricas de ubicación",
    "kTCCServiceContactsFull": "Contactos (completo)", "kTCCServiceContactsLimited": "Contactos (limitado)",
}
SENSIBLES = {"Micrófono", "Cámara", "Contactos", "Contactos (completo)", "Fotos", "Biblioteca multimedia",
             "Calendario", "Rastreo entre apps", "Reconocimiento de voz", "Bluetooth", "Métricas de ubicación"}
ESTADO_TCC = {0: "Denegado", 1: "Desconocido", 2: "Permitido", 3: "Limitado"}


def _carpeta(ctx):
    sd = extraer_sysdiagnose(ctx)
    if not sd:
        return []
    return sorted(p for p in sd.iterdir() if p.is_dir() and p.name.startswith("sysdiagnose"))


def _hora_sysdiagnose(carpeta):
    m = re.search(r"(\d{4})\.(\d\d)\.(\d\d)_(\d\d)-(\d\d)-(\d\d)([-+]\d{4})", carpeta.name)
    if not m:
        return None
    y, mo, d, h, mi, s, z = m.groups()
    tz = dt.timezone(dt.timedelta(hours=int(z[:3]), minutes=int(z[0] + z[3:])))
    return dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=tz).timestamp()


def _es_apple(b):
    return (b or "").startswith("com.apple.")


def _alerta(texto):
    """Alerta por nombre de app, sin marcar componentes del propio sistema de Apple (p. ej. Tiempo en pantalla)."""
    t = (texto or "").strip()
    if t.startswith(("com.apple.", "/System/", "/usr/", "/sbin/", "/Applications/", "/private/var/containers/Bundle/Application/")) \
            or re.match(r"^(ScreenTime|Screen\b|com\.apple)", t):
        return None
    return alerta_app(t)


# ------------------------------------------------------------------ TCC
def analizar_tcc(ctx):
    n = 0
    for c in _carpeta(ctx):
        for p in c.rglob("TCC.db"):
            fid = ctx.fuente(p)
            con = ctx.sqlite(p)
            for r in con.execute("SELECT service, client, client_type, auth_value, auth_reason, last_modified FROM access"):
                serv = SERVICIOS_TCC.get(r["service"], r["service"].replace("kTCCService", ""))
                estado = ESTADO_TCC.get(r["auth_value"], str(r["auth_value"]))
                cliente = r["client"]
                revisar = (estado in ("Permitido", "Limitado") and serv in SENSIBLES and not _es_apple(cliente))
                ctx.w.add(categoria="configuracion", subtipo="Permiso de privacidad (TCC)",
                          fecha=r["last_modified"] or None, titulo=f"{cliente} · {serv}",
                          contenido=f"{serv}: {estado}", remitente=cliente, fuente_id=fid,
                          registro=f"TCC.access:{r['service']}:{cliente}",
                          extra={"servicio": r["service"], "estado": estado, "auth_reason": r["auth_reason"],
                                 "revisar": "app de terceros con acceso sensible" if revisar else None,
                                 "alerta": _alerta(cliente)})
                n += 1
            con.close()
    return n


# ------------------------------------------------------------------ PowerLog
class _Reloj:
    """El PowerLog guarda las horas con el reloj interno; la tabla TimeOffset da el desfase a la hora real."""

    def __init__(self, con):
        try:
            filas = con.execute("SELECT timestamp, system FROM PLStorageOperator_EventForward_TimeOffset "
                                "ORDER BY timestamp").fetchall()
        except Exception:
            filas = []
        self.t = [f[0] for f in filas]
        self.o = [f[1] or 0 for f in filas]

    def __call__(self, ts):
        if ts is None:
            return None
        if not self.t:
            return ts
        i = bisect.bisect_right(self.t, ts) - 1
        return ts + self.o[max(i, 0)]


def _tabla(con, nombre):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (nombre,)).fetchone() is not None


def _min(s):
    s = s or 0
    return f"{s / 60:.1f} min" if s < 3600 else f"{s / 3600:.2f} h"


def analizar_powerlog(ctx):
    n = 0
    for c in _carpeta(ctx):
        for p in sorted(c.rglob("*.PLSQL")):
            fid = ctx.fuente(p)
            con = ctx.sqlite(p)
            h = _Reloj(con)

            def add(**kw):
                nonlocal n
                ctx.w.add(fuente_id=fid, **kw)
                n += 1

            if _tabla(con, "PLAppTimeService_Aggregate_AppRunTime"):
                for r in con.execute("SELECT ID, timestamp, timeInterval, BundleID, ScreenOnTime, BackgroundTime, "
                                     "BackgroundLocationTime, BackgroundAudioPlayingTime "
                                     "FROM PLAppTimeService_Aggregate_AppRunTime"):
                    b = r["BundleID"] or "(desconocida)"
                    if (r["ScreenOnTime"] or 0) > 0:
                        add(categoria="actividad", subtipo="Uso de app en pantalla (PowerLog)", fecha=h(r["timestamp"]),
                            titulo=b, contenido=f"En pantalla {_min(r['ScreenOnTime'])} en un intervalo de {_min(r['timeInterval'])}",
                            remitente=b, duracion=r["ScreenOnTime"], registro=f"AppRunTime:{r['ID']}",
                            extra={"segundo_plano_s": r["BackgroundTime"], "alerta": _alerta(b)})
                    if (r["BackgroundLocationTime"] or 0) > 0:
                        add(categoria="actividad", subtipo="Ubicación en segundo plano (PowerLog)", fecha=h(r["timestamp"]),
                            titulo=b, contenido=f"Usó la ubicación en segundo plano {_min(r['BackgroundLocationTime'])}",
                            remitente=b, duracion=r["BackgroundLocationTime"], registro=f"AppRunTime:{r['ID']}:loc",
                            extra={"alerta": _alerta(b),
                                   "revisar": None if _es_apple(b) else "app de terceros con ubicación en segundo plano"})

            if _tabla(con, "PLLocationAgent_EventForward_ClientStatus"):
                for r in con.execute("SELECT ID, timestamp, timestampEnd, BundleId, Client, Executable, InUseLevel, Type "
                                     "FROM PLLocationAgent_EventForward_ClientStatus"):
                    quien = r["BundleId"] or r["Client"] or r["Executable"] or "(desconocido)"
                    ini, fin = h(r["timestamp"]), h(r["timestampEnd"])
                    add(categoria="actividad", subtipo="Uso de ubicación (PowerLog)", fecha=ini, titulo=quien,
                        contenido=f"{r['Type'] or 'Ubicación'}" + (f" · {fin - ini:.0f} s" if ini and fin else ""),
                        remitente=quien, duracion=(fin - ini) if ini and fin else None,
                        registro=f"LocationClientStatus:{r['ID']}",
                        extra={"cliente": r["Client"], "ejecutable": r["Executable"], "nivel_uso": r["InUseLevel"],
                               "alerta": _alerta(quien)})

            if _tabla(con, "PLCameraAgent_EventForward_Camera"):
                for r in con.execute("SELECT ID, timestamp, BundleId, CameraType FROM PLCameraAgent_EventForward_Camera"):
                    quien = r["BundleId"] or "(sin app indicada)"
                    add(categoria="actividad", subtipo="Uso de cámara (PowerLog)", fecha=h(r["timestamp"]), titulo=quien,
                        contenido=f"Cámara tipo {r['CameraType']}", remitente=r["BundleId"],
                        registro=f"Camera:{r['ID']}", extra={"alerta": _alerta(quien)})

            if _tabla(con, "PLAudioAgent_EventPoint_AudioApp"):
                for r in con.execute("SELECT ID, timestamp, ApplicationName, AssertionName, Operation, AudioRoute "
                                     "FROM PLAudioAgent_EventPoint_AudioApp"):
                    quien = r["ApplicationName"] or "(sin app indicada)"
                    add(categoria="actividad", subtipo="Audio (PowerLog)", fecha=h(r["timestamp"]), titulo=quien,
                        contenido=f"{r['Operation'] or ''} · salida: {r['AudioRoute'] or '?'}", remitente=r["ApplicationName"],
                        registro=f"AudioApp:{r['ID']}", extra={"asercion": r["AssertionName"]})

            if _tabla(con, "PLSpringBoardAgent_EventForward_SBLock"):
                for r in con.execute("SELECT ID, timestamp, Locked FROM PLSpringBoardAgent_EventForward_SBLock"):
                    txt = "Pantalla bloqueada" if r["Locked"] else "Pantalla desbloqueada"
                    add(categoria="actividad", subtipo="Bloqueo/desbloqueo (PowerLog)", fecha=h(r["timestamp"]),
                        titulo=txt, contenido=txt, registro=f"SBLock:{r['ID']}")

            if _tabla(con, "PLProcessNetworkAgent_EventInterval_UsageDiff"):
                for r in con.execute("SELECT ID, timestamp, timestampEnd, BundleName, ProcessName, WifiIn, WifiOut, "
                                     "CellIn, CellOut FROM PLProcessNetworkAgent_EventInterval_UsageDiff"):
                    quien = r["BundleName"] or r["ProcessName"] or "(proceso)"
                    add(categoria="red", subtipo="Uso de red por proceso (PowerLog)", fecha=h(r["timestamp"]), titulo=quien,
                        contenido=(f"Wi-Fi ↓{r['WifiIn'] or 0} ↑{r['WifiOut'] or 0} · "
                                   f"Móvil ↓{r['CellIn'] or 0} ↑{r['CellOut'] or 0}"),
                        remitente=r["ProcessName"], registro=f"UsageDiff:{r['ID']}",
                        extra={"bundle": r["BundleName"], "alerta": _alerta(quien)})

            for t in [x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                                "AND name LIKE 'ConfigMetrics_DeviceConfig%'")]:
                cols = {x[1] for x in con.execute(f'PRAGMA table_info("{t}")')}
                if not {"BootReason", "ShutdownReason"} <= cols:
                    continue
                for r in con.execute(f'SELECT ID, timestamp, BootReason, ShutdownReason, Build FROM "{t}"'):
                    add(categoria="actividad", subtipo="Arranque del equipo (PowerLog)", fecha=h(r["timestamp"]),
                        titulo=f"Arranque: {r['BootReason']}", contenido=f"Motivo de arranque {r['BootReason']} · "
                        f"motivo del apagado previo {r['ShutdownReason']} · iOS {r['Build']}",
                        registro=f"{t}:{r['ID']}")
            con.close()
    return n


# ------------------------------------------------------------------ Wi-Fi
def _ts(v):
    if isinstance(v, dt.datetime):
        return (v if v.tzinfo else v.replace(tzinfo=UTC)).timestamp()
    return None


def analizar_wifi_sysdiagnose(ctx):
    n = 0
    for c in _carpeta(ctx):
        for p in c.rglob("com.apple.wifi-private-mac-networks.plist"):
            try:
                d = plistlib.loads(p.read_bytes())
            except Exception as e:
                ctx.aviso(f"{p.name}: {e}")
                continue
            fid = ctx.fuente(p)
            for r in d.get("List of scanned networks with private mac", []) if isinstance(d, dict) else []:
                ssid = r.get("SSID_STR") or r.get("SSID") or "(sin nombre)"
                if isinstance(ssid, bytes):
                    ssid = ssid.decode("utf-8", "replace")
                ssid = ssid.strip()
                extra = {"bssid": r.get("BSSID"), "conocida": r.get("PresentInKnownNetworks"),
                         "agregada": str(r.get("addedAt") or ""), "ultima_conexion": str(r.get("lastJoined") or ""),
                         "ultima_desconexion": str(r.get("LinkDownTimestamp") or ""),
                         "red_de_casa": r.get("NetworkOfInterestHomeState") == 1, "portal_cautivo": r.get("CaptiveNetwork")}
                eventos = [("Red Wi-Fi agregada", r.get("addedAt")), ("Última conexión a la red Wi-Fi", r.get("lastJoined")),
                           ("Última desconexión de la red Wi-Fi", r.get("LinkDownTimestamp"))]
                registrados = 0
                for sub, f in eventos:
                    if _ts(f):
                        ctx.w.add(categoria="wifi", subtipo=sub, fecha=_ts(f), titulo=ssid,
                                  contenido=f"BSSID {r.get('BSSID') or '?'}", fuente_id=fid,
                                  registro=f"{p.name}:{ssid}:{sub}", extra=extra)
                        n += 1
                        registrados += 1
                if not registrados:
                    ctx.w.add(categoria="wifi", subtipo="Red Wi-Fi conocida (sin fechas)", fecha=None, titulo=ssid,
                              contenido=f"BSSID {r.get('BSSID') or '?'}", fuente_id=fid, registro=f"{p.name}:{ssid}",
                              extra=extra)
                    n += 1
    return n


# ------------------------------------------------------------------ procesos
def analizar_procesos(ctx):
    n = 0
    for c in _carpeta(ctx):
        p = c / "ps.txt"
        if not p.exists():
            continue
        fid = ctx.fuente(p)
        hora = _hora_sysdiagnose(c)
        lineas = p.read_text(encoding="utf-8", errors="replace").splitlines()
        for linea in lineas[1:]:
            partes = linea.split(None, 17)
            if len(partes) < 18:
                continue
            usuario, pid, ppid, inicio, cmd = partes[0], partes[3], partes[4], partes[15], partes[17]
            ruta = cmd.split(" ")[0]
            sosp = ruta.startswith(RUTAS_SOSPECHOSAS)
            ctx.w.add(categoria="actividad", subtipo="Proceso en ejecución (ps.txt)", fecha=hora,
                      titulo=Path(ruta).name or ruta, contenido=cmd, remitente=usuario, fuente_id=fid,
                      registro=f"ps.txt pid {pid}",
                      extra={"pid": pid, "ppid": ppid, "usuario": usuario, "iniciado": inicio,
                             "alerta": "proceso desde ruta inusual (posible spyware)" if sosp else _alerta(ruta)})
            n += 1
    return n
