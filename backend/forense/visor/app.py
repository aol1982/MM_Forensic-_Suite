# ForenseApple — Copyright © 2026 Alfredo Molina, MM Consulting. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Visor local de análisis (Flask). Se abre en http://127.0.0.1:5050 y no necesita internet.

Funciona en solo lectura sobre la base del caso; lo único que escribe son los marcadores
del perito y el informe de hallazgos.
"""

import datetime as dt
import hashlib
import json
import secrets
import shutil
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from flask import Flask, abort, g, jsonify, redirect, render_template, request, send_file, url_for

from .. import __version__, COPYRIGHT, AUTOR, db
from ..caso import Caso, ZONA_LOCAL, ahora, hash_archivo

CATEGORIAS = [
    ("mensajes", "Mensajes", "💬"), ("whatsapp", "WhatsApp", "🟢"), ("llamadas", "Llamadas", "📞"),
    ("contactos", "Contactos", "👤"), ("fotos", "Fotos y videos", "🖼"), ("navegacion", "Navegación", "🌐"),
    ("notas", "Notas", "📝"), ("calendario", "Calendario", "📅"), ("cuentas", "Cuentas", "🔑"),
    ("wifi", "Redes Wi-Fi", "📶"), ("red", "Conexiones de red", "🛰"), ("actividad", "Actividad del sistema", "🧩"),
    ("apps", "Apps", "📱"), ("configuracion", "Perfiles y MDM", "⚙️"), ("recuperado", "Recuperados", "♻️"),
]
NOMBRE_CAT = {c: n for c, n, _ in CATEGORIAS}
POR_PAGINA = 200
EXT_IMG = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".heif", ".bmp", ".tif", ".tiff")
EXT_VID = (".mov", ".mp4", ".m4v", ".3gp")
EXT_AUD = (".m4a", ".mp3", ".aac", ".opus", ".ogg", ".amr", ".caf", ".wav")


HOSTS_LOCALES = {"127.0.0.1", "localhost", "::1"}


def _iguales(a, b):
    return secrets.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def _proteger(app, token):
    """Solo quien abrió el visor desde la suite puede usarlo.

    - El token llega una vez en la URL y se cambia por una cookie HttpOnly y SameSite=Strict.
    - Se rechaza cualquier nombre de servidor que no sea local (ataques de «DNS rebinding»).
    - Los POST deben venir de la propia página del visor (sin escrituras desde otros sitios).
    """
    cookie = "visor_" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]

    @app.before_request
    def verificar():
        if urlsplit("//" + request.host).hostname not in HOSTS_LOCALES:
            abort(400)
        entregado = request.args.get("token")
        if entregado is not None:
            if not _iguales(entregado, token):
                abort(403)
            resto = [(k, v) for k, v in request.args.items(multi=True) if k != "token"]
            respuesta = redirect(request.path + ("?" + urlencode(resto) if resto else ""))
            respuesta.set_cookie(cookie, token, httponly=True, samesite="Strict")
            return respuesta
        if not _iguales(request.cookies.get(cookie, ""), token):
            abort(403)
        if request.method == "POST":
            origen = request.headers.get("Origin")
            if origen and origen != f"{request.scheme}://{request.host}":
                abort(403)
        return None


def crear_app(ruta_caso, token=None):
    caso = Caso(ruta_caso)
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["CASO"] = caso
    app.config["TOKEN"] = token or secrets.token_urlsafe(32)
    _proteger(app, app.config["TOKEN"])
    cache = caso.raiz / "Trabajo" / "_miniaturas"
    cache.mkdir(parents=True, exist_ok=True)

    def con():
        if "con" not in g:
            g.con = db.abrir(caso.db_path)
        return g.con

    @app.teardown_appcontext
    def cerrar(_):
        c = g.pop("con", None)
        if c:
            c.close()

    # ---------- filtros de plantilla
    @app.template_filter("fecha")
    def f_fecha(v, seg=True):
        if v in (None, ""):
            return ""
        try:
            t = dt.datetime.fromtimestamp(float(v), dt.timezone.utc).astimezone(ZONA_LOCAL)
            return t.strftime("%d/%m/%Y %H:%M:%S" if seg else "%d/%m/%Y %H:%M")
        except Exception:
            return str(v)

    @app.template_filter("dur")
    def f_dur(v):
        if not v:
            return "0:00"
        v = int(v)
        return f"{v // 3600}:{v % 3600 // 60:02d}:{v % 60:02d}" if v >= 3600 else f"{v // 60}:{v % 60:02d}"

    @app.template_filter("extra")
    def f_extra(v):
        try:
            return json.loads(v) if v else {}
        except Exception:
            return {}

    @app.template_filter("tipo_archivo")
    def f_tipo(rel):
        r = (rel or "").lower()
        return "img" if r.endswith(EXT_IMG) else "vid" if r.endswith(EXT_VID) else "aud" if r.endswith(EXT_AUD) else "otro"

    @app.context_processor
    def globales():
        conteo = {r[0]: r[1] for r in con().execute("SELECT categoria, COUNT(*) FROM artefactos GROUP BY categoria")}
        marc = con().execute("SELECT COUNT(*) FROM marcadores").fetchone()[0]
        return {"caso": caso.datos, "CATEGORIAS": CATEGORIAS, "NOMBRE_CAT": NOMBRE_CAT, "conteo": conteo,
                "n_marcadores": marc, "version": __version__,
                "COPYRIGHT": COPYRIGHT, "AUTOR": AUTOR}

    def marcados(ids):
        if not ids:
            return {}
        q = ",".join("?" * len(ids))
        return {r[0]: dict(r) for r in con().execute(f"SELECT * FROM marcadores WHERE artefacto_id IN ({q})", list(ids))}

    def filtros_sql(args, base="1=1", params=None):
        where, p = [base], list(params or [])
        if args.get("q"):
            where.append("a.id IN (SELECT rowid FROM busqueda WHERE busqueda MATCH ?)")
            p.append(_fts(args["q"]))
        for clave, op in (("desde", ">="), ("hasta", "<=")):
            v = args.get(clave)
            if v:
                try:
                    t = dt.datetime.strptime(v, "%Y-%m-%d").replace(tzinfo=ZONA_LOCAL)
                    if clave == "hasta":
                        t += dt.timedelta(days=1)
                    where.append(f"a.fecha {op} ?")
                    p.append(t.timestamp())
                except ValueError:
                    pass
        if args.get("eliminados"):
            where.append("a.eliminado = 1")
        if args.get("equipo"):
            where.append("a.equipo = ?")
            p.append(args["equipo"])
        return " AND ".join(where), p

    # ---------- páginas
    @app.route("/")
    def panel():
        equipos = [dict(r) for r in con().execute("SELECT * FROM equipos")]
        rango = con().execute("SELECT MIN(fecha), MAX(fecha) FROM artefactos WHERE fecha > 946684800").fetchone()
        alertas = [dict(r) for r in con().execute(
            "SELECT * FROM artefactos WHERE json_extract(extra,'$.alerta') IS NOT NULL "
            "AND categoria IN ('apps','configuracion','red','actividad') ORDER BY categoria, fecha LIMIT 200")]
        elim = {r[0]: r[1] for r in con().execute(
            "SELECT categoria, COUNT(*) FROM artefactos WHERE eliminado=1 GROUP BY categoria")}
        ok_bit, n_bit = caso.verificar_bitacora()
        return render_template("panel.html", equipos=equipos, rango=rango, alertas=alertas, elim=elim,
                               ok_bit=ok_bit, n_bit=n_bit, datos_eq=caso.datos.get("equipos", {}))

    @app.route("/chats/<cat>")
    def chats(cat):
        if cat not in ("mensajes", "whatsapp"):
            abort(404)
        w, p = filtros_sql(request.args, "a.categoria = ?", [cat])
        filas = con().execute(f"""SELECT a.conversacion, MAX(a.titulo) AS titulo, COUNT(*) AS n, MAX(a.fecha) AS ultima,
                                  MIN(a.fecha) AS primera, SUM(a.eliminado) AS elim
                                  FROM artefactos a WHERE {w} GROUP BY a.conversacion ORDER BY ultima DESC""", p).fetchall()
        return render_template("chats.html", cat=cat, filas=filas, args=request.args)

    @app.route("/chat/<cat>")
    def chat(cat):
        conv = request.args.get("conv", "")
        w, p = filtros_sql(request.args, "a.categoria = ? AND a.conversacion = ?", [cat, conv])
        msgs = [dict(r) for r in con().execute(f"SELECT a.* FROM artefactos a WHERE {w} ORDER BY a.fecha, a.id", p)]
        titulo = msgs[0]["titulo"] if msgs else conv
        return render_template("chat.html", cat=cat, conv=conv, msgs=msgs, titulo=titulo,
                               marc=marcados([m["id"] for m in msgs]), args=request.args)

    @app.route("/lista/<cat>")
    def lista(cat):
        if cat not in NOMBRE_CAT:
            abort(404)
        pag = max(1, int(request.args.get("p", 1)))
        w, p = filtros_sql(request.args, "a.categoria = ?", [cat])
        total = con().execute(f"SELECT COUNT(*) FROM artefactos a WHERE {w}", p).fetchone()[0]
        orden = "a.titulo" if cat in ("contactos", "apps", "configuracion") else "a.fecha DESC"
        filas = [dict(r) for r in con().execute(
            f"SELECT a.* FROM artefactos a WHERE {w} ORDER BY {orden} LIMIT ? OFFSET ?", p + [POR_PAGINA, (pag - 1) * POR_PAGINA])]
        return render_template("lista.html", cat=cat, filas=filas, total=total, pag=pag, por=POR_PAGINA,
                               marc=marcados([f["id"] for f in filas]), args=request.args)

    @app.route("/linea")
    def linea():
        pag = max(1, int(request.args.get("p", 1)))
        cats = request.args.getlist("c") or [c for c, _, _ in CATEGORIAS if c not in ("contactos", "apps", "configuracion")]
        q = ",".join("?" * len(cats))
        w, p = filtros_sql(request.args, f"a.categoria IN ({q}) AND a.fecha IS NOT NULL", cats)
        total = con().execute(f"SELECT COUNT(*) FROM artefactos a WHERE {w}", p).fetchone()[0]
        filas = [dict(r) for r in con().execute(
            f"SELECT a.* FROM artefactos a WHERE {w} ORDER BY a.fecha LIMIT ? OFFSET ?", p + [POR_PAGINA, (pag - 1) * POR_PAGINA])]
        return render_template("linea.html", filas=filas, total=total, pag=pag, por=POR_PAGINA, cats=cats,
                               marc=marcados([f["id"] for f in filas]), args=request.args)

    @app.route("/buscar")
    def buscar():
        q = request.args.get("q", "").strip()
        filas, total = [], 0
        if q:
            w, p = filtros_sql(request.args)
            total = con().execute(f"SELECT COUNT(*) FROM artefactos a WHERE {w}", p).fetchone()[0]
            filas = [dict(r) for r in con().execute(
                f"SELECT a.* FROM artefactos a WHERE {w} ORDER BY a.fecha DESC LIMIT 500", p)]
        return render_template("buscar.html", filas=filas, total=total, q=q,
                               marc=marcados([f["id"] for f in filas]), args=request.args)

    @app.route("/galeria")
    def galeria():
        pag = max(1, int(request.args.get("p", 1)))
        w, p = filtros_sql(request.args, "a.archivo IS NOT NULL AND a.categoria IN ('fotos','mensajes','whatsapp')")
        tipo = request.args.get("tipo", "")
        if tipo == "gps":
            w += " AND a.latitud IS NOT NULL"
        total = con().execute(f"SELECT COUNT(*) FROM artefactos a WHERE {w}", p).fetchone()[0]
        filas = [dict(r) for r in con().execute(
            f"SELECT a.* FROM artefactos a WHERE {w} ORDER BY a.fecha DESC LIMIT 120 OFFSET ?", p + [(pag - 1) * 120])]
        return render_template("galeria.html", filas=filas, total=total, pag=pag, por=120,
                               marc=marcados([f["id"] for f in filas]), args=request.args)

    @app.route("/mapa")
    def mapa():
        w, p = filtros_sql(request.args, "a.latitud IS NOT NULL AND a.longitud IS NOT NULL")
        pts = [{"id": r["id"], "lat": r["latitud"], "lon": r["longitud"], "t": f_fecha(r["fecha"]),
                "cat": NOMBRE_CAT.get(r["categoria"], r["categoria"]), "tit": r["titulo"] or ""}
               for r in con().execute(f"SELECT a.* FROM artefactos a WHERE {w} ORDER BY a.fecha", p)]
        return render_template("mapa.html", pts=pts, args=request.args)

    @app.route("/red")
    def red():
        w, p = filtros_sql(request.args, "a.categoria = 'red'")
        base = f"FROM artefactos a WHERE {w}"
        conx = f"{base} AND a.subtipo LIKE 'Conexión%'"
        resumen = con().execute(f"""SELECT COUNT(*) AS n, SUM(a.direccion='entrante') AS entrantes,
            COUNT(DISTINCT json_extract(a.extra,'$.ip_remota')) AS ips, MIN(a.fecha) AS ini, MAX(a.fecha) AS fin,
            SUM(json_extract(a.extra,'$.bytes_enviados')) AS tx, SUM(json_extract(a.extra,'$.bytes_recibidos')) AS rx
            {conx}""", p).fetchone()
        procesos = con().execute(f"""SELECT COALESCE(json_extract(a.extra,'$.proceso'), a.remitente) AS proc, COUNT(*) AS n,
            COUNT(DISTINCT a.titulo) AS destinos, SUM(json_extract(a.extra,'$.bytes_enviados')) AS tx,
            SUM(json_extract(a.extra,'$.bytes_recibidos')) AS rx, MIN(a.fecha) AS ini, MAX(a.fecha) AS fin
            {conx} GROUP BY proc ORDER BY n DESC LIMIT 60""", p).fetchall()
        destinos = con().execute(f"""SELECT a.titulo AS host, GROUP_CONCAT(DISTINCT json_extract(a.extra,'$.ip_remota')) AS ips,
            GROUP_CONCAT(DISTINCT json_extract(a.extra,'$.puerto_remoto')) AS puertos,
            GROUP_CONCAT(DISTINCT COALESCE(json_extract(a.extra,'$.proceso'), a.remitente)) AS procs, COUNT(*) AS n,
            SUM(json_extract(a.extra,'$.bytes_enviados')) AS tx, SUM(json_extract(a.extra,'$.bytes_recibidos')) AS rx,
            MIN(a.fecha) AS ini, MAX(a.fecha) AS fin, MAX(json_extract(a.extra,'$.alerta')) AS alerta
            {conx} GROUP BY a.titulo ORDER BY (alerta IS NULL), n DESC LIMIT 150""", p).fetchall()
        entrantes = [dict(r) for r in con().execute(f"SELECT a.* {conx} AND a.direccion='entrante' ORDER BY a.fecha LIMIT 200", p)]
        alertas = [dict(r) for r in con().execute(
            f"SELECT a.* {base} AND json_extract(a.extra,'$.alerta') IS NOT NULL ORDER BY a.fecha LIMIT 300", p)]
        uso = [dict(r) for r in con().execute(
            f"SELECT a.* {base} AND a.subtipo LIKE 'Uso de datos%' ORDER BY json_extract(a.extra,'$.bytes_totales') DESC LIMIT 100", p)]
        ids = [x["id"] for x in entrantes + alertas + uso]
        return render_template("red.html", resumen=resumen, procesos=procesos, destinos=destinos, entrantes=entrantes,
                               alertas=alertas, uso=uso, marc=marcados(ids), args=request.args,
                               capturas=[c for e in caso.datos.get("equipos", {}).values() for c in e.get("capturas_red", [])])

    @app.template_filter("bytes")
    def f_bytes(v):
        v = v or 0
        for u in ("B", "KB", "MB", "GB"):
            if v < 1024 or u == "GB":
                return f"{v:.0f} {u}" if u == "B" else f"{v:.1f} {u}"
            v /= 1024

    @app.route("/artefacto/<int:aid>")
    def artefacto(aid):
        a = con().execute("SELECT * FROM artefactos WHERE id=?", (aid,)).fetchone()
        if not a:
            abort(404)
        f = con().execute("SELECT * FROM fuentes WHERE id=?", (a["fuente_id"],)).fetchone() if a["fuente_id"] else None
        sha_arch = None
        if a["archivo"]:
            pa = (caso.raiz / a["archivo"])
            if pa.exists():
                sha_arch = hash_archivo(pa)
        return render_template("artefacto.html", a=dict(a), f=dict(f) if f else None, sha_arch=sha_arch,
                               marc=marcados([aid]))

    @app.route("/marcar", methods=["POST"])
    def marcar():
        if not request.is_json:
            abort(415)
        d = request.get_json(silent=True)
        try:
            aid = int(d["id"])
        except (TypeError, KeyError, ValueError):
            abort(400)
        if d.get("quitar"):
            con().execute("DELETE FROM marcadores WHERE artefacto_id=?", (aid,))
        else:
            u, _ = ahora()
            con().execute("INSERT OR REPLACE INTO marcadores VALUES(?,?,?,?)",
                          (aid, d.get("etiqueta") or "Hallazgo", d.get("nota") or "", u.isoformat()))
        con().commit()
        return jsonify(ok=True)

    @app.route("/marcadores")
    def marcadores():
        filas = [dict(r) for r in con().execute(
            """SELECT a.*, m.etiqueta, m.nota, m.fecha AS fecha_marca FROM marcadores m
               JOIN artefactos a ON a.id = m.artefacto_id ORDER BY m.etiqueta, a.fecha""")]
        return render_template("marcadores.html", filas=filas)

    def _datos_informe():
        filas = [dict(r) for r in con().execute(
            """SELECT a.*, m.etiqueta, m.nota, f.ruta AS f_ruta, f.sha256 AS f_sha, f.md5 AS f_md5
               FROM marcadores m JOIN artefactos a ON a.id = m.artefacto_id
               LEFT JOIN fuentes f ON f.id = a.fuente_id ORDER BY m.etiqueta, a.fecha""")]
        for f in filas:
            if f["archivo"] and (caso.raiz / f["archivo"]).exists():
                f["a_md5"], f["a_sha"] = hash_archivo(caso.raiz / f["archivo"])
        grupos = {}
        for f in filas:
            grupos.setdefault(f["etiqueta"], []).append(f)
        equipos = [dict(r) for r in con().execute("SELECT * FROM equipos")]
        return grupos, equipos, len(filas)

    @app.route("/informe")
    def informe():
        grupos, equipos, n = _datos_informe()
        u, l = ahora()
        html = render_template("informe.html", grupos=grupos, equipos=equipos, n=n,
                               generado=l.strftime("%d/%m/%Y %H:%M:%S"), datos_eq=caso.datos.get("equipos", {}),
                               para_archivo=request.args.get("guardar") == "1")
        if request.args.get("guardar") == "1":
            ruta = caso.resultados / f"Informe_hallazgos_{l.strftime('%Y%m%d_%H%M%S')}.html"
            ruta.write_text(html, encoding="utf-8")
            sha = hashlib.sha256(html.encode("utf-8")).hexdigest()
            caso.log("Informe de hallazgos guardado", archivo=ruta.name, hallazgos=n, sha256=sha)
            return render_template("guardado.html", ruta=ruta, sha=sha, n=n)
        return html

    @app.route("/acta")
    def acta():
        equipos = [dict(r) for r in con().execute("SELECT * FROM equipos")]
        bit = []
        p = caso.raiz / "bitacora.log"
        if p.exists():
            bit = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
        return render_template("acta.html", equipos=equipos, datos_eq=caso.datos.get("equipos", {}), bitacora=bit)

    @app.route("/archivo/<path:rel>")
    def archivo(rel):
        p = (caso.raiz / rel).resolve()
        if not p.is_relative_to(caso.raiz) or not p.is_file():
            abort(404)
        if request.args.get("mini") and p.suffix.lower() in (".heic", ".heif"):
            # Chrome no muestra HEIC: en macOS se convierte con «sips» a una miniatura JPEG
            dst = cache / (hashlib.sha1(str(p).encode()).hexdigest() + ".jpg")
            if not dst.exists() and shutil.which("sips"):  # macOS
                subprocess.run(["sips", "-s", "format", "jpeg", "-Z", "800", str(p), "--out", str(dst)],
                               capture_output=True)
            if not dst.exists():  # Windows y Linux: pillow-heif
                try:
                    import pillow_heif
                    from PIL import Image
                    pillow_heif.register_heif_opener()
                    with Image.open(p) as im:
                        im.thumbnail((800, 800))
                        im.convert("RGB").save(dst, "JPEG", quality=85)
                except Exception:
                    pass
            if dst.exists():
                return send_file(dst)
        return send_file(p, as_attachment=bool(request.args.get("descargar")))

    return app


def _fts(q):
    """Convierte la búsqueda del usuario en una consulta FTS5 segura (cada palabra como prefijo)."""
    partes = [x.replace('"', "") for x in q.split() if x.strip()]
    return " ".join(f'"{x}"*' for x in partes) or '""'


def ejecutar(ruta_caso, puerto=5050, abrir=True):
    app = crear_app(ruta_caso)
    url = f"http://127.0.0.1:{puerto}/?token={app.config['TOKEN']}"
    if abrir:
        import threading
        import webbrowser
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"Visor en {url}  (Ctrl+C para cerrar)")
    app.run(host="127.0.0.1", port=puerto, debug=False)
