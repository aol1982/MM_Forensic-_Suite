# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Historial de llamadas y contactos."""

from .comun import cocoa, columnas, col

LLAMADAS = ("HomeDomain", "Library/CallHistoryDB/CallHistory.storedata")
CONTACTOS = ("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb")
TIPO_LLAMADA = {1: "Teléfono", 8: "FaceTime video", 16: "FaceTime audio"}
PROP = {3: "teléfono", 4: "correo", 5: "dirección", 22: "web", 46: "red social"}


def _txt(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return v


def analizar_llamadas(ctx):
    p = ctx.fs / LLAMADAS[0] / LLAMADAS[1]
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    c = columnas(con, "ZCALLRECORD")
    n = 0
    for r in con.execute(f"""SELECT Z_PK, ZADDRESS, ZDATE, {col(c, 'ZDURATION')}, {col(c, 'ZORIGINATED')},
                             {col(c, 'ZANSWERED')}, {col(c, 'ZCALLTYPE')}, {col(c, 'ZSERVICE_PROVIDER')},
                             {col(c, 'ZNAME')}, {col(c, 'ZLOCATION')}, {col(c, 'ZISO_COUNTRY_CODE')}
                             FROM ZCALLRECORD ORDER BY ZDATE"""):
        num = _txt(r["ZADDRESS"]) or "(oculto)"
        sal = bool(r["ZORIGINATED"])
        prov = r["ZSERVICE_PROVIDER"] or ""
        tipo = TIPO_LLAMADA.get(r["ZCALLTYPE"], "App")
        if prov and "apple" not in prov.lower() and tipo == "App":
            tipo = prov.split(".")[-1]
        estado = "contestada" if r["ZANSWERED"] or (r["ZDURATION"] or 0) > 0 else ("no contestada" if not sal else "sin respuesta")
        ctx.w.add(categoria="llamadas", subtipo=tipo, fecha=cocoa(r["ZDATE"]),
                  titulo=r["ZNAME"] or num, contenido=f"Llamada {'saliente' if sal else 'entrante'} {estado}",
                  remitente="Propietario" if sal else num, destinatario=num if sal else "Propietario",
                  conversacion=num, direccion="saliente" if sal else "entrante", duracion=r["ZDURATION"],
                  fuente_id=fid, registro=f"ZCALLRECORD:{r['Z_PK']}",
                  extra={"servicio": prov, "estado": estado, "ubicacion": r["ZLOCATION"], "pais": r["ZISO_COUNTRY_CODE"]})
        n += 1
    con.close()
    ctx.bases.append((p, fid, {}))
    return n


def analizar_contactos(ctx):
    p = ctx.fs / CONTACTOS[0] / CONTACTOS[1]
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    c = columnas(con, "ABPerson")
    etiquetas = {}
    try:
        etiquetas = {r[0]: r[1] for r in con.execute("SELECT ROWID, value FROM ABMultiValueLabel")}
    except Exception:
        pass
    valores = {}
    for r in con.execute("SELECT record_id, property, label, value FROM ABMultiValue"):
        if r["value"] is None:
            continue
        et = (etiquetas.get(r["label"]) or "").replace("_$!<", "").replace(">!$_", "")
        valores.setdefault(r["record_id"], []).append(
            {"tipo": PROP.get(r["property"], str(r["property"])), "etiqueta": et, "valor": _txt(r["value"])})
    n = 0
    for r in con.execute(f"""SELECT ROWID, {col(c, 'First')}, {col(c, 'Middle')}, {col(c, 'Last')},
                             {col(c, 'Organization')}, {col(c, 'Note')}, {col(c, 'CreationDate')},
                             {col(c, 'ModificationDate')} FROM ABPerson"""):
        nombre = " ".join(x for x in (r["First"], r["Middle"], r["Last"]) if x) or r["Organization"] or "(sin nombre)"
        v = valores.get(r["ROWID"], [])
        tels = [x["valor"] for x in v if x["tipo"] == "teléfono"]
        ctx.w.add(categoria="contactos", subtipo="contacto", fecha=cocoa(r["CreationDate"]), titulo=nombre,
                  contenido="; ".join(f"{x['tipo']} {x['etiqueta']}: {x['valor']}".replace("  ", " ") for x in v),
                  remitente=", ".join(tels), fuente_id=fid, registro=f"ABPerson:{r['ROWID']}",
                  extra={"organizacion": r["Organization"], "nota": r["Note"], "valores": v,
                         "modificado": cocoa(r["ModificationDate"])})
        n += 1
    con.close()
    ctx.bases.append((p, fid, {}))
    return n
