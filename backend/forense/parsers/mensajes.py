# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""iMessage y SMS: HomeDomain/Library/SMS/sms.db"""

from .comun import cocoa, columnas, tablas, col

RUTA = ("HomeDomain", "Library/SMS/sms.db")


def texto_attributed(blob):
    """Desde iOS 16 el texto puede venir solo en attributedBody (typedstream)."""
    if not blob:
        return None
    try:
        partes = bytes(blob).split(b"NSString", 1)
        if len(partes) < 2:
            return None
        t = partes[1][5:]
        if t[0] == 0x81:
            n = int.from_bytes(t[1:3], "little")
            t = t[3:3 + n]
        elif t[0] == 0x82:
            n = int.from_bytes(t[1:5], "little")
            t = t[5:5 + n]
        else:
            n = t[0]
            t = t[1:1 + n]
        return t.decode("utf-8", errors="replace")
    except Exception:
        return None


def ruta_adjunto(ctx, nombre):
    if not nombre:
        return None
    n = nombre
    for pref in ("~/", "/var/mobile/", "/private/var/mobile/"):
        if n.startswith(pref):
            n = n[len(pref):]
            break
    for dom in ("MediaDomain", "HomeDomain"):
        p = ctx.fs / dom / n
        if p.exists():
            return ctx.rel(p)
    return None


def analizar(ctx):
    p = ctx.fs / RUTA[0] / RUTA[1]
    if not p.exists():
        return 0
    fid = ctx.fuente(p)
    con = ctx.sqlite(p)
    tb = tablas(con)
    cm = columnas(con, "message")
    borrados = {}
    if "chat_recoverable_message_join" in tb:
        for r in con.execute("SELECT message_id, delete_date FROM chat_recoverable_message_join"):
            borrados[r[0]] = cocoa(r[1])

    adj = {}
    if "message_attachment_join" in tb:
        for r in con.execute("""SELECT j.message_id, a.filename, a.mime_type, a.transfer_name, a.total_bytes
                                FROM message_attachment_join j JOIN attachment a ON a.ROWID=j.attachment_id"""):
            adj.setdefault(r[0], []).append(dict(r))

    sql = f"""
      SELECT m.ROWID AS rid, m.text, {col(cm, 'm.attributedBody')}, m.date, {col(cm, 'm.date_read')},
             {col(cm, 'm.date_delivered')}, {col(cm, 'm.date_edited')}, {col(cm, 'm.date_retracted')},
             m.is_from_me, {col(cm, 'm.service')}, {col(cm, 'm.is_read')},
             h.id AS handle, c.chat_identifier, c.display_name
      FROM message m
      LEFT JOIN handle h ON h.ROWID = m.handle_id
      LEFT JOIN chat_message_join cmj ON cmj.message_id = m.ROWID
      LEFT JOIN chat c ON c.ROWID = cmj.chat_id
      ORDER BY m.date"""
    n = 0
    for r in con.execute(sql):
        texto = r["text"] or texto_attributed(r["attributedBody"])
        conv = r["chat_identifier"] or r["handle"] or "(desconocido)"
        nombre_conv = r["display_name"] or conv
        propio = bool(r["is_from_me"])
        adjuntos = adj.get(r["rid"], [])
        archivo = None
        lista_adj = []
        for a in adjuntos:
            rp = ruta_adjunto(ctx, a["filename"])
            lista_adj.append({"nombre": a["transfer_name"], "tipo": a["mime_type"], "bytes": a["total_bytes"],
                              "archivo": rp})
            if rp and not archivo:
                archivo = rp
        extra = {"chat": nombre_conv, "leido": cocoa(r["date_read"]), "entregado": cocoa(r["date_delivered"])}
        if lista_adj:
            extra["adjuntos"] = lista_adj
        if r["date_edited"]:
            extra["editado"] = cocoa(r["date_edited"])
        if r["date_retracted"]:
            extra["anulado_envio"] = cocoa(r["date_retracted"])
        eliminado = 0
        if r["rid"] in borrados:
            eliminado = 1
            extra["borrado_el"] = borrados[r["rid"]]
        ctx.w.add(categoria="mensajes", subtipo=r["service"] or "SMS", fecha=cocoa(r["date"]),
                  titulo=nombre_conv, contenido=texto or ("[adjunto]" if lista_adj else ""),
                  remitente="Propietario" if propio else (r["handle"] or conv),
                  destinatario=(r["handle"] or conv) if propio else "Propietario",
                  conversacion=conv, direccion="saliente" if propio else "entrante",
                  archivo=archivo, fuente_id=fid, registro=f"message:{r['rid']}", eliminado=eliminado, extra=extra)
        n += 1
    con.close()
    ctx.bases.append((p, fid, {"message": "text"}))
    return n
