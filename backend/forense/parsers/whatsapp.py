# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""WhatsApp y WhatsApp Business: ChatStorage.sqlite en el grupo de la app."""

from .comun import cocoa, columnas, tablas, col

DOMINIOS = [("AppDomainGroup-group.net.whatsapp.WhatsApp.shared", "WhatsApp"),
            ("AppDomainGroup-group.net.whatsapp.WhatsAppSMB.shared", "WhatsApp Business")]

TIPOS = {0: "texto", 1: "imagen", 2: "video", 3: "audio", 4: "contacto", 5: "ubicación", 6: "sistema (grupo)",
         7: "enlace", 8: "documento", 10: "sistema", 11: "GIF", 14: "mensaje eliminado", 15: "sticker",
         38: "imagen de una sola vista", 39: "video de una sola vista", 46: "encuesta", 59: "llamada"}


def _nombres(ctx, dom):
    nombres = {}
    p = ctx.fs / dom / "ContactsV2.sqlite"
    if p.exists():
        try:
            c = ctx.sqlite(p)
            cc = columnas(c, "ZWAADDRESSBOOKCONTACT")
            if {"ZWHATSAPPID", "ZFULLNAME"} <= cc:
                for r in c.execute("SELECT ZWHATSAPPID, ZFULLNAME FROM ZWAADDRESSBOOKCONTACT"):
                    if r[0] and r[1]:
                        nombres[r[0] if "@" in r[0] else r[0] + "@s.whatsapp.net"] = r[1]
            c.close()
        except Exception as e:
            ctx.aviso(f"WhatsApp: no se pudieron leer contactos ({e})")
    return nombres


def analizar(ctx):
    total = 0
    for dom, app in DOMINIOS:
        p = ctx.fs / dom / "ChatStorage.sqlite"
        if not p.exists():
            continue
        fid = ctx.fuente(p)
        con = ctx.sqlite(p)
        tb = tablas(con)
        cm = columnas(con, "ZWAMESSAGE")
        cs = columnas(con, "ZWACHATSESSION")
        nombres = _nombres(ctx, dom)
        sesiones = {}
        for r in con.execute(f"SELECT Z_PK, ZCONTACTJID, {col(cs, 'ZPARTNERNAME')}, {col(cs, 'ZSESSIONTYPE')} "
                             "FROM ZWACHATSESSION"):
            sesiones[r[0]] = {"jid": r[1], "nombre": r[2] or nombres.get(r[1]) or r[1], "grupo": r[3] == 1}
            if r[1] and r[2]:
                nombres.setdefault(r[1], r[2])
        miembros = {}
        if "ZWAGROUPMEMBER" in tb:
            cg = columnas(con, "ZWAGROUPMEMBER")
            for r in con.execute(f"SELECT Z_PK, ZMEMBERJID, {col(cg, 'ZCONTACTNAME')} FROM ZWAGROUPMEMBER"):
                miembros[r[0]] = r[2] or nombres.get(r[1]) or r[1]
        medios = {}
        if "ZWAMEDIAITEM" in tb:
            ci = columnas(con, "ZWAMEDIAITEM")
            for r in con.execute(f"""SELECT Z_PK, {col(ci, 'ZMESSAGE')}, {col(ci, 'ZMEDIALOCALPATH')},
                                     {col(ci, 'ZLATITUDE')}, {col(ci, 'ZLONGITUDE')}, {col(ci, 'ZTITLE')},
                                     {col(ci, 'ZFILESIZE')}, {col(ci, 'ZMOVIEDURATION')} FROM ZWAMEDIAITEM"""):
                medios[r["Z_PK"]] = dict(r)
        sql = f"""SELECT Z_PK, {col(cm, 'ZTEXT')}, {col(cm, 'ZMESSAGEDATE')}, {col(cm, 'ZSENTDATE')},
                         {col(cm, 'ZISFROMME')}, {col(cm, 'ZCHATSESSION')}, {col(cm, 'ZFROMJID')}, {col(cm, 'ZTOJID')},
                         {col(cm, 'ZMESSAGETYPE')}, {col(cm, 'ZGROUPMEMBER')}, {col(cm, 'ZMEDIAITEM')},
                         {col(cm, 'ZPUSHNAME')}, {col(cm, 'ZMESSAGESTATUS')}, {col(cm, 'ZSTARRED')}
                  FROM ZWAMESSAGE ORDER BY ZMESSAGEDATE"""
        for r in con.execute(sql):
            s = sesiones.get(r["ZCHATSESSION"], {"jid": "(desconocido)", "nombre": "(desconocido)", "grupo": False})
            propio = bool(r["ZISFROMME"])
            if propio:
                rem = "Propietario"
            elif s["grupo"]:
                rem = miembros.get(r["ZGROUPMEMBER"]) or r["ZPUSHNAME"] or r["ZFROMJID"] or "(miembro)"
            else:
                rem = s["nombre"]
            tipo = TIPOS.get(r["ZMESSAGETYPE"], f"tipo {r['ZMESSAGETYPE']}")
            m = medios.get(r["ZMEDIAITEM"]) if r["ZMEDIAITEM"] else None
            archivo, lat, lon, extra = None, None, None, {"chat": s["nombre"], "tipo": tipo, "app": app}
            if s["grupo"]:
                extra["grupo"] = True
            if r["ZSTARRED"]:
                extra["destacado"] = True
            if m:
                if m.get("ZMEDIALOCALPATH"):
                    for cand in (ctx.fs / dom / "Message" / m["ZMEDIALOCALPATH"], ctx.fs / dom / m["ZMEDIALOCALPATH"]):
                        if cand.exists():
                            archivo = ctx.rel(cand)
                            break
                    extra["medio"] = m["ZMEDIALOCALPATH"]
                if m.get("ZLATITUDE") and m.get("ZLONGITUDE"):
                    lat, lon = m["ZLATITUDE"], m["ZLONGITUDE"]
                if m.get("ZTITLE"):
                    extra["titulo_medio"] = m["ZTITLE"]
            texto = r["ZTEXT"] or (f"[{tipo}]" if r["ZMESSAGETYPE"] not in (0, None) else "")
            ctx.w.add(categoria="whatsapp", subtipo=f"{app} · {tipo}", fecha=cocoa(r["ZMESSAGEDATE"]),
                      titulo=s["nombre"], contenido=texto, remitente=rem,
                      destinatario=s["nombre"] if propio else "Propietario",
                      conversacion=f"{app}:{s['jid']}", direccion="saliente" if propio else "entrante",
                      latitud=lat, longitud=lon, archivo=archivo, fuente_id=fid,
                      registro=f"ZWAMESSAGE:{r['Z_PK']}", eliminado=1 if r["ZMESSAGETYPE"] == 14 else 0,
                      extra=extra)
            total += 1
        con.close()
        ctx.bases.append((p, fid, {"ZWAMESSAGE": "ZTEXT"}))
    return total
