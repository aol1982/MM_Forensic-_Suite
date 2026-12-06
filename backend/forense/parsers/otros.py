# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Safari, Notas, Calendario, Cuentas, redes Wi-Fi, apps instaladas, perfiles y MDM."""

import gzip
import json
import plistlib

from .comun import cocoa, columnas, tablas, col

# Apps que conviene revisar en casos de vigilancia o acceso indebido (lista editable).
APPS_VIGILADAS = {
    "rastreo / localización": ["tracksolid", "syrus", "geozilla", "life360", "findmykids", "familo", "glympse",
                               "gps tracker", "trackview", "spyzie", "familytime", "zoemob", "mspy", "eyezy",
                               "flexispy", "cocospy", "hoverwatch", "umobix", "xnspy", "clevguard", "kidsguard"],
    "control parental": ["qustodio", "bark", "norton family", "kaspersky safe kids", "screentime", "ourpact",
                         "net nanny", "mmguardian", "famisafe"],
    "acceso remoto": ["teamviewer", "anydesk", "splashtop", "rustdesk", "chrome remote", "vnc", "airdroid"],
    "identificación de llamadas": ["callapp", "truecaller", "hiya", "showcaller", "eyecon"],
}


def alerta_app(texto):
    t = (texto or "").lower()
    for cat, claves in APPS_VIGILADAS.items():
        for k in claves:
            if k in t:
                return cat
    return None


def analizar_safari(ctx):
    p = ctx.fs / "HomeDomain" / "Library/Safari/History.db"
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    n = 0
    cv = columnas(con, "history_visits")
    for r in con.execute(f"""SELECT v.id, v.visit_time, {col(cv, 'v.title')}, {col(cv, 'v.load_successful')},
                             i.url, i.visit_count FROM history_visits v JOIN history_items i ON i.id = v.history_item
                             ORDER BY v.visit_time"""):
        ctx.w.add(categoria="navegacion", subtipo="Safari", fecha=cocoa(r["visit_time"]), titulo=r["title"] or r["url"],
                  contenido=r["url"], fuente_id=fid, registro=f"history_visits:{r['id']}",
                  extra={"visitas_totales": r["visit_count"], "cargada": r["load_successful"]})
        n += 1
    if "history_tombstones" in tablas(con):
        ct = columnas(con, "history_tombstones")
        for r in con.execute(f"""SELECT id, {col(ct, 'start_time')}, {col(ct, 'end_time')}, {col(ct, 'url')}
                                 FROM history_tombstones"""):
            ctx.w.add(categoria="navegacion", subtipo="Safari · historial borrado por el usuario",
                      fecha=cocoa(r["start_time"]), titulo=r["url"] or "(rango de historial borrado)",
                      contenido=r["url"] or "Se borró el historial de este periodo", fuente_id=fid,
                      registro=f"history_tombstones:{r['id']}", eliminado=1,
                      extra={"borrado_desde": cocoa(r["start_time"]), "borrado_hasta": cocoa(r["end_time"])})
            n += 1
    con.close()
    ctx.bases.append((p, fid, {"history_items": "url"}))
    return n


# --- Notas: el cuerpo viene comprimido con gzip y codificado en protobuf
def _varint(b, i):
    v = s = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << s
        s += 7
        if not c & 0x80:
            return v, i


def _campo(b, num):
    i = 0
    while i < len(b):
        k, i = _varint(b, i)
        f, t = k >> 3, k & 7
        if t == 0:
            v, i = _varint(b, i)
        elif t == 2:
            ln, i = _varint(b, i)
            v = b[i:i + ln]
            i += ln
            if f == num:
                return v
        elif t == 1:
            i += 8
        elif t == 5:
            i += 4
        else:
            return None
    return None


def texto_nota(blob):
    try:
        d = gzip.decompress(blob)
        doc = _campo(d, 2)
        nota = _campo(doc, 3) if doc else None
        txt = _campo(nota, 2) if nota else None
        return txt.decode("utf-8", errors="replace") if txt else None
    except Exception:
        return None


def analizar_notas(ctx):
    p = ctx.fs / "AppDomainGroup-group.com.apple.notes" / "NoteStore.sqlite"
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    c = columnas(con, "ZICCLOUDSYNCINGOBJECT")
    if "ZNOTEDATA" not in c:
        con.close()
        return 0
    fecha_c = "ZCREATIONDATE3" if "ZCREATIONDATE3" in c else ("ZCREATIONDATE1" if "ZCREATIONDATE1" in c else "NULL")
    fecha_m = "ZMODIFICATIONDATE1" if "ZMODIFICATIONDATE1" in c else "NULL"
    papelera = set()
    if {"ZFOLDERTYPE", "ZFOLDER"} <= c:
        papelera = {r[0] for r in con.execute("SELECT Z_PK FROM ZICCLOUDSYNCINGOBJECT WHERE ZFOLDERTYPE = 1")}
    carpeta = "o.ZFOLDER" if "ZFOLDER" in c else "NULL"
    n = 0
    for r in con.execute(f"""SELECT o.Z_PK, {col(c, 'o.ZTITLE1')}, {col(c, 'o.ZSNIPPET')}, o.{fecha_c} AS creada,
                             o.{fecha_m} AS modificada, {col(c, 'o.ZMARKEDFORDELETION')},
                             {col(c, 'o.ZISPASSWORDPROTECTED')}, {carpeta} AS carpeta, d.ZDATA
                             FROM ZICCLOUDSYNCINGOBJECT o LEFT JOIN ZICNOTEDATA d ON d.Z_PK = o.ZNOTEDATA
                             WHERE o.ZNOTEDATA IS NOT NULL"""):
        protegida = bool(r["ZISPASSWORDPROTECTED"])
        cuerpo = None if protegida else texto_nota(r["ZDATA"]) if r["ZDATA"] else None
        ctx.w.add(categoria="notas", subtipo="Nota protegida" if protegida else "Nota", fecha=cocoa(r["modificada"]),
                  titulo=r["ZTITLE1"] or "(sin título)", contenido=cuerpo or r["ZSNIPPET"] or "",
                  fuente_id=fid, registro=f"ZICCLOUDSYNCINGOBJECT:{r['Z_PK']}",
                  eliminado=1 if (r["ZMARKEDFORDELETION"] or r["carpeta"] in papelera) else 0,
                  extra={"creada": cocoa(r["creada"]), "protegida": protegida,
                         "en_eliminados_recientemente": r["carpeta"] in papelera})
        n += 1
    con.close()
    ctx.bases.append((p, fid, {}))
    return n


def analizar_calendario(ctx):
    p = ctx.fs / "HomeDomain" / "Library/Calendar/Calendar.sqlitedb"
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    c = columnas(con, "CalendarItem")
    tb = tablas(con)
    loc = "LEFT JOIN Location l ON l.ROWID = ci.location_id" if "Location" in tb and "location_id" in c else ""
    loc_col = "l.title AS lugar" if loc else "NULL AS lugar"
    n = 0
    for r in con.execute(f"""SELECT ci.ROWID, {col(c, 'ci.summary')}, {col(c, 'ci.description')},
                             {col(c, 'ci.start_date')}, {col(c, 'ci.end_date')}, {loc_col} FROM CalendarItem ci {loc}"""):
        ctx.w.add(categoria="calendario", subtipo="Evento", fecha=cocoa(r["start_date"]), titulo=r["summary"] or "(evento)",
                  contenido=" — ".join(x for x in (r["lugar"], r["description"]) if x), fuente_id=fid,
                  registro=f"CalendarItem:{r['ROWID']}", extra={"fin": cocoa(r["end_date"]), "lugar": r["lugar"]})
        n += 1
    con.close()
    ctx.bases.append((p, fid, {}))
    return n


def analizar_cuentas(ctx):
    p = ctx.fs / "HomeDomain" / "Library/Accounts/Accounts3.sqlite"
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    c = columnas(con, "ZACCOUNT")
    tb = tablas(con)
    join = "LEFT JOIN ZACCOUNTTYPE t ON t.Z_PK = a.ZACCOUNTTYPE" if "ZACCOUNTTYPE" in tb and "ZACCOUNTTYPE" in c else ""
    tcol = "t.ZACCOUNTTYPEDESCRIPTION AS tipo" if join else "NULL AS tipo"
    n = 0
    for r in con.execute(f"""SELECT a.Z_PK, {col(c, 'a.ZUSERNAME')}, {col(c, 'a.ZACCOUNTDESCRIPTION')},
                             {col(c, 'a.ZDATE')}, {tcol} FROM ZACCOUNT a {join}"""):
        if not (r["ZUSERNAME"] or r["ZACCOUNTDESCRIPTION"]):
            continue
        ctx.w.add(categoria="cuentas", subtipo=r["tipo"] or "Cuenta", fecha=cocoa(r["ZDATE"]),
                  titulo=r["ZACCOUNTDESCRIPTION"] or r["tipo"] or "Cuenta", contenido=r["ZUSERNAME"] or "",
                  fuente_id=fid, registro=f"ZACCOUNT:{r['Z_PK']}")
        n += 1
    con.close()
    ctx.bases.append((p, fid, {}))
    return n


def analizar_wifi(ctx):
    n = 0
    base = ctx.fs / "SystemPreferencesDomain" / "SystemConfiguration"
    for nombre in ("com.apple.wifi.plist", "com.apple.wifi-networks.plist", "com.apple.wifi.known-networks.plist"):
        p = base / nombre
        if not p.exists():
            continue
        try:
            d = plistlib.loads(p.read_bytes())
        except Exception:
            continue
        fid = ctx.fuente(p)
        redes = d.get("List of known networks") if isinstance(d, dict) else None
        if redes is None and isinstance(d, dict):
            redes = list(d.values())
        for r in redes or []:
            if not isinstance(r, dict):
                continue
            ssid = r.get("SSID_STR") or r.get("SSID")
            if isinstance(ssid, bytes):
                ssid = ssid.decode("utf-8", errors="replace")
            ult = r.get("lastJoined") or r.get("JoinedByUserAt") or r.get("lastAutoJoined") or r.get("AddedAt")
            fecha = ult.timestamp() if hasattr(ult, "timestamp") else None
            ctx.w.add(categoria="wifi", subtipo="Red conocida", fecha=fecha, titulo=ssid or "(sin nombre)",
                      contenido=str(r.get("BSSID") or ""), fuente_id=fid, registro=f"{nombre}:{ssid}",
                      extra={k: str(v) for k, v in r.items() if k in ("BSSID", "SecurityMode", "AddedAt", "lastJoined",
                                                                      "lastAutoJoined", "JoinedByUserAt")})
            n += 1
    return n


def analizar_apps(ctx, info_backup):
    n = 0
    idir = ctx.caso.indicios(ctx.equipo) / "info"
    apps = {}
    pj = idir / "apps.json"
    if pj.exists():
        try:
            apps = json.loads(pj.read_text(encoding="utf-8"))
        except Exception:
            apps = {}
    fid = ctx.fuente(pj) if pj.exists() else None
    if isinstance(apps, dict) and apps:
        for bid, a in apps.items():
            nombre = a.get("CFBundleDisplayName") or a.get("CFBundleName") or bid
            alerta = alerta_app(f"{bid} {nombre}")
            ctx.w.add(categoria="apps", subtipo=a.get("ApplicationType", "App"), titulo=nombre, contenido=bid,
                      fuente_id=fid, registro=f"apps.json:{bid}",
                      extra={"version": a.get("CFBundleShortVersionString"), "firmante": a.get("SignerIdentity"),
                             "ruta": a.get("Path"), "alerta": alerta})
            n += 1
    else:
        for bid in info_backup.get("apps", []) or info_backup.get("apps_instaladas", []):
            alerta = alerta_app(bid)
            ctx.w.add(categoria="apps", subtipo="App (según copia)", titulo=bid, contenido=bid,
                      registro=f"Manifest.plist:{bid}", extra={"alerta": alerta})
            n += 1
    pp = idir / "perfiles.json"
    if pp.exists():
        try:
            perf = json.loads(pp.read_text(encoding="utf-8"))
            fidp = ctx.fuente(pp)
            lista = perf.get("ProfileMetadata", perf) if isinstance(perf, dict) else perf
            if isinstance(lista, dict):
                for ident, meta in lista.items():
                    ctx.w.add(categoria="configuracion", subtipo="Perfil instalado", titulo=meta.get("PayloadDisplayName", ident)
                              if isinstance(meta, dict) else ident, contenido=json.dumps(meta, ensure_ascii=False, default=str)[:2000],
                              fuente_id=fidp, registro=f"perfiles.json:{ident}", extra={"alerta": "perfil de configuración"})
                    n += 1
        except Exception as e:
            ctx.aviso(f"Perfiles: {e}")
    cp = ctx.fs / "SystemPreferencesDomain" / "ConfigurationProfiles"
    if not cp.exists():
        cp = ctx.fs / "HomeDomain" / "Library/ConfigurationProfiles"
    if cp.exists():
        for f in sorted(cp.rglob("*.plist")):
            try:
                d = plistlib.loads(f.read_bytes())
            except Exception:
                continue
            fidc = ctx.fuente(f)
            resumen = {k: str(v)[:300] for k, v in d.items()} if isinstance(d, dict) else {}
            al = None
            if f.name.startswith(("CloudConfigurationDetails", "MDM", "ProfileTruth")):
                al = "MDM / supervisión"
            ctx.w.add(categoria="configuracion", subtipo="Configuración", titulo=f.name,
                      contenido=json.dumps(resumen, ensure_ascii=False)[:3000], fuente_id=fidc,
                      registro=f"plist:{f.name}", extra={"alerta": al})
            n += 1
    return n
