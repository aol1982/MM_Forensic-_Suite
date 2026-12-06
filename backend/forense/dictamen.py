# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Puente con el flujo de dictámenes de n8n.

1. Arma el «paquete para dictamen» del caso: equipos, hashes, verificación de integridad, hallazgos marcados en
   el visor, indicadores automáticos y la bitácora. Lo guarda en Resultados/Dictamen con su SHA-256.
2. Lo envía al flujo 4 de n8n (webhook dictamenes/forense) con el mismo token que usa el comando «caso» de la Mac
   (~/.pericia/config). n8n verifica la huella, lo une con la ficha del caso (juzgado, expediente, delitos,
   puntos de pericia) y devuelve el texto del dictamen o del informe.
3. Genera el .docx con el formato del perito (portada, membrete y pie) y, si hay LibreOffice, el PDF.
Cada paso queda en la bitácora con las huellas de los archivos generados.
"""

import datetime as dt
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__, NOMBRE
from .caso import ZONA_LOCAL, ahora, hash_archivo

FORMATO = "forenseapple/paquete-dictamen"
PLANTILLA = Path(__file__).resolve().parent.parent / "plantillas" / "Plantilla_Dictamen.docx"
CONF = Path(os.environ.get("PERICIA_CONFIG", Path.home() / ".pericia" / "config"))
IMAGENES = {".png", ".jpg", ".jpeg", ".heic", ".heif"}
MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
         "noviembre", "diciembre"]


# ------------------------------------------------------------------ configuración compartida con «caso»
def config():
    c = {"N8N_URL": "https://n8n.mmconsulting.hn"}
    if CONF.exists():
        for linea in CONF.read_text(encoding="utf-8").splitlines():
            if "=" in linea and not linea.strip().startswith("#"):
                k, v = linea.split("=", 1)
                c[k.strip()] = v.strip().strip('"').strip("'")
    c.update({k: v for k, v in os.environ.items() if k.startswith("N8N_")})
    return c


def _local(ts):
    if ts is None:
        return None
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc).astimezone(ZONA_LOCAL).strftime("%d/%m/%Y %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _nombre_comercial(producto):
    """iPhone14,5 → iPhone 13 (lista de Apple incluida en la herramienta)."""
    if not producto:
        return None
    try:
        tabla = json.loads((Path(__file__).resolve().parent / "product_names.json").read_text(encoding="utf-8"))
        return tabla.get(producto)
    except (OSError, ValueError):
        return None


def _mvt(caso, equipos, registros):
    """Resultados del Mobile Verification Toolkit (Amnesty International), si se corrió sobre la copia."""
    res = []
    for eq in equipos:
        d = caso.raiz / "Trabajo" / eq / "mvt_resultados"
        if not d.is_dir():
            continue
        info = {}
        try:
            info = json.loads((d / "info.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        colecciones = []
        log = d / "command.log"
        if log.exists():
            for m in re.finditer(r'Extracted (\d+) indicators for collection with name "([^"]+)"', log.read_text(encoding="utf-8", errors="replace")):
                if m.group(2) not in [c["nombre"] for c in colecciones]:  # MVT las lee una vez por módulo
                    colecciones.append({"nombre": m.group(2), "indicadores": int(m.group(1))})
        detecciones = []
        for f in sorted(d.glob("*_detected.json")):
            try:
                filas = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for x in filas if isinstance(filas, list) else []:
                ind = x.get("matched_indicator") or {}
                fecha = x.get("isodate") or x.get("date_isodate") or x.get("last_seen_isodate") or x.get("timestamp_isodate")
                detecciones.append({
                    "modulo": f.name.replace("_detected.json", ""), "indicador": ind.get("value"), "nombre": ind.get("name"),
                    "lista": (ind.get("stix2_file_name") or "").split("_")[-1].replace(".stix2", "") or None,
                    "fuente_lista": ind.get("stix2_file_name"),
                    "registro": (f"ROWID {x['ROWID']}" if "ROWID" in x else x.get("registrable_domain") or x.get("domain")),
                    "texto": (x.get("text") or "")[:300] or None, "fecha_utc": fecha,
                    "interaccion_usuario": x.get("had_user_interaction")})
        res.append({"equipo": eq, "version": info.get("mvt_version"), "fecha": info.get("date"),
                    "colecciones": colecciones, "detecciones": detecciones,
                    "info_json_sha256": hash_archivo(d / "info.json")[1] if (d / "info.json").exists() else None,
                    "registros_bitacora": [{"local": r.get("local"), "accion": r.get("accion"), "detalle": r.get("detalle")}
                                           for r in registros if (r.get("detalle") or {}).get("equipo") in (eq, None)]})
    return res


def _version(paquete):
    try:
        from importlib.metadata import version
        return version(paquete)
    except Exception:
        return None


def _resumen_detalle(d, n=220):
    if not isinstance(d, dict):
        return str(d or "")[:n]
    partes = []
    for k, v in d.items():
        if k in ("resumen", "copia", "origen") and isinstance(v, (dict, str)) and len(str(v)) > 80:
            v = "…"
        partes.append(f"{k}: {v}")
    t = "; ".join(partes)
    return t if len(t) <= n else t[: n - 1] + "…"


# ------------------------------------------------------------------ 1. paquete
def armar_paquete(caso, codigo=None, verificar=True, progreso=print):
    """Reúne todo lo que el dictamen necesita, sin tocar los indicios."""
    if not caso.db_path.exists():
        raise RuntimeError("El caso aún no está procesado: ejecute primero «procesar».")
    con = sqlite3.connect(caso.db_path)
    con.row_factory = sqlite3.Row
    datos_eq = caso.datos.get("equipos", {})

    equipos = []
    for e in con.execute("SELECT * FROM equipos ORDER BY id"):
        e = dict(e)
        extra = json.loads(e.get("extra") or "{}") if e.get("extra") else {}
        de = datos_eq.get(e["id"], {})
        proc = de.get("procesamiento", {})
        item = {
            "id": e["id"], "nombre": e.get("nombre"), "modelo": " ".join(x for x in (_nombre_comercial(e.get("producto")),
                                             f"(modelo {e['modelo']})" if e.get("modelo") else None) if x) or None, "producto": e.get("producto"),
            "ios": e.get("ios"), "serie": e.get("serie"), "udid": e.get("udid"), "imei": e.get("imei"),
            "numero": e.get("numero"), "fecha_backup": e.get("fecha_backup"), "cifrada": extra.get("cifrada"),
            "adquisicion": de.get("adquisicion", {}), "hashes": de.get("hashes", {}),
            "capturas_red": de.get("capturas_red", []), "resumen": proc.get("resumen", {}), "avisos": proc.get("avisos", []),
        }
        if verificar and (caso.raiz / "Indicios" / e["id"] / "hashes.csv").exists():
            progreso(f"  Verificando las huellas de los indicios de {e['id']}…")
            item["verificacion"] = caso.verificar_hashes(e["id"])
        equipos.append(item)

    conteos = [dict(r) for r in con.execute(
        "SELECT equipo, categoria, COUNT(*) AS registros, SUM(COALESCE(eliminado,0)) AS eliminados "
        "FROM artefactos GROUP BY equipo, categoria ORDER BY equipo, registros DESC")]

    hallazgos = []
    filas = con.execute(
        """SELECT a.*, m.etiqueta, m.nota, f.ruta AS f_ruta, f.sha256 AS f_sha, f.md5 AS f_md5
           FROM marcadores m JOIN artefactos a ON a.id = m.artefacto_id
           LEFT JOIN fuentes f ON f.id = a.fuente_id ORDER BY m.etiqueta, a.fecha""").fetchall()
    for i, a in enumerate(filas, 1):
        a = dict(a)
        h = {"n": i, "artefacto_id": a["id"], "etiqueta": a["etiqueta"], "nota": a["nota"], "equipo": a["equipo"],
             "categoria": a["categoria"], "subtipo": a["subtipo"], "fecha_local": _local(a["fecha"]),
             "titulo": a["titulo"], "contenido": (a["contenido"] or "")[:1500], "remitente": a["remitente"],
             "destinatario": a["destinatario"], "direccion": a["direccion"], "eliminado": bool(a["eliminado"]),
             "latitud": a["latitud"], "longitud": a["longitud"], "fuente": a["f_ruta"], "fuente_md5": a["f_md5"],
             "fuente_sha256": a["f_sha"], "registro": a["registro"], "archivo": a["archivo"]}
        if a["archivo"] and (caso.raiz / a["archivo"]).is_file():
            h["archivo_md5"], h["archivo_sha256"] = hash_archivo(caso.raiz / a["archivo"])
        hallazgos.append(h)

    alertas = {}
    for a in con.execute("SELECT equipo, categoria, titulo, fecha, extra FROM artefactos "
                         "WHERE extra LIKE '%\"alerta\"%' ORDER BY fecha"):
        try:
            al = json.loads(a["extra"] or "{}").get("alerta")
        except ValueError:
            al = None
        if not al:
            continue
        k = (a["equipo"], a["categoria"], al, a["titulo"])
        x = alertas.setdefault(k, {"equipo": a["equipo"], "categoria": a["categoria"], "alerta": al,
                                   "elemento": a["titulo"], "veces": 0, "primera_local": None, "ultima_local": None})
        x["veces"] += 1
        if a["fecha"]:
            x["primera_local"] = x["primera_local"] or _local(a["fecha"])
            x["ultima_local"] = _local(a["fecha"])
    con.close()

    capturas = []
    for h in hallazgos:
        if h.get("archivo") and Path(h["archivo"]).suffix.lower() in IMAGENES and h.get("archivo_sha256"):
            capturas.append({"archivo": h["archivo"], "sha256": h["archivo_sha256"], "hallazgo_n": h["n"],
                             "leyenda": f"{h['titulo'] or Path(h['archivo']).name}{' · ' + h['fecha_local'] if h.get('fecha_local') else ''}"})
    dir_cap = caso.resultados / "Capturas"
    if dir_cap.is_dir():
        for f in sorted(dir_cap.iterdir()):
            if f.is_file() and f.suffix.lower() in IMAGENES:
                capturas.append({"archivo": str(f.relative_to(caso.raiz)), "sha256": hash_archivo(f)[1],
                                 "leyenda": re.sub(r"[_]+", " ", f.stem).strip()})

    ok, lineas = caso.verificar_bitacora()
    bit = []
    p = caso.raiz / "bitacora.log"
    if p.exists():
        for ln in p.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                r = json.loads(ln)
                bit.append({"local": r.get("local"), "accion": r.get("accion"), "detalle": _resumen_detalle(r.get("detalle"), 140)})

    u, l = ahora()
    d = caso.datos
    complementarios = [r for r in (json.loads(x) for x in (p.read_text(encoding="utf-8").splitlines() if p.exists() else []) if x.strip())
                       if any(k in (r.get("accion") or "") for k in ("MVT", "Registro unificado"))]
    return {
        "formato": FORMATO, "version": 1,
        "generado_utc": u.isoformat(timespec="seconds"), "generado_local": l.strftime("%d/%m/%Y %H:%M:%S"),
        "codigo_n8n": codigo,
        "herramienta": {"nombre": NOMBRE, "version": __version__, "python": platform.python_version(),
                        "sqlite": sqlite3.sqlite_version, "pymobiledevice3": _version("pymobiledevice3"),
                        "iphone_backup_decrypt": _version("iphone_backup_decrypt"),
                        "sistema": f"{platform.system()} {platform.release()} ({platform.machine()})"},
        "caso": {k: d.get(k) for k in ("numero", "perito", "titular", "autorizacion", "descripcion", "creado_local")}
                | {"carpeta": caso.raiz.name},
        "equipos": equipos, "conteos": conteos, "hallazgos": hallazgos,
        "alertas": sorted(alertas.values(), key=lambda x: (x["alerta"], -x["veces"])),
        "capturas": capturas,
        "mvt": _mvt(caso, [e["id"] for e in equipos], complementarios),
        "integridad": {"bitacora_ok": ok, "bitacora_lineas": lineas if ok else None,
                       "bitacora_linea_rota": None if ok else lineas},
        "bitacora": bit,
    }


# ------------------------------------------------------------------ 2. envío a n8n
def enviar(paquete_json, sha256, codigo, tipo="dictamen", timeout=180):
    c = config()
    token = c.get("N8N_TOKEN")
    if not token or token.startswith("COMPLETAR"):
        raise RuntimeError(f"Falta N8N_TOKEN en {CONF} (el mismo de la credencial «Token de la Mac» en n8n).")
    url = c["N8N_URL"].rstrip("/") + "/webhook/dictamenes/forense"
    cuerpo = json.dumps({"codigo": codigo, "tipo": tipo, "sha256": sha256, "paquete_json": paquete_json},
                        ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=cuerpo, method="POST",
                                 headers={"Content-Type": "application/json", "X-Pericia-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        texto = e.read().decode("utf-8", "replace")
        try:
            msg = json.loads(texto).get("error") or texto
        except ValueError:
            msg = texto
        raise RuntimeError(f"n8n respondió {e.code}: {msg[:400]}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"No se pudo conectar con n8n ({url}): {e.reason}")


# ------------------------------------------------------------------ 3. documento Word
AZUL = "1F3864"
MARCA = re.compile(r"(\[(?:COMPLETAR|REVISAR|VERIFICAR)[^\]]*\])")


def _docx():
    try:
        import docx  # noqa: F401
        return docx
    except ImportError:
        raise RuntimeError("Falta python-docx. Instálelo con:  .venv/bin/pip install python-docx")


def _fuente(run, tam, negrita=None, color=None, cursiva=None):
    from docx.shared import Pt, RGBColor
    from docx.oxml.ns import qn
    run.font.name = "Century"
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = rpr.makeelement(qn("w:rFonts"), {})
        rpr.insert(0, rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), "Century")
    run.font.size = Pt(tam)
    if negrita is not None:
        run.bold = negrita
    if cursiva is not None:
        run.italic = cursiva
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def _texto(par, texto, tam=10, color=None, negrita_base=False, cursiva=None):
    """Escribe texto con **negritas** y resalta en amarillo [COMPLETAR], [REVISAR] y [VERIFICAR]."""
    from docx.enum.text import WD_COLOR_INDEX
    lineas = str(texto).split("\n")
    for li, linea in enumerate(lineas):
        for j, trozo in enumerate(linea.split("**")):
            negrita = negrita_base or (j % 2 == 1)
            for pieza in MARCA.split(trozo):
                if not pieza:
                    continue
                r = par.add_run(pieza)
                _fuente(r, tam, negrita, color, cursiva)
                if MARCA.fullmatch(pieza):
                    r.font.highlight_color = WD_COLOR_INDEX.YELLOW
        if li < len(lineas) - 1:
            par.add_run().add_break()


def _formato(par, alin=None, antes=0, despues=4, sangria=None, colgante=None):
    from docx.shared import Pt, Cm
    pf = par.paragraph_format
    if alin is not None:
        par.alignment = alin
    pf.space_before, pf.space_after, pf.line_spacing = Pt(antes), Pt(despues), 1.08
    if sangria is not None:
        pf.left_indent = Cm(sangria)
    if colgante is not None:
        pf.first_line_indent = Cm(-colgante)


def _sombra(celda, color):
    from docx.oxml.ns import qn
    tcpr = celda._tc.get_or_add_tcPr()
    shd = tcpr.makeelement(qn("w:shd"), {qn("w:val"): "clear", qn("w:color"): "auto", qn("w:fill"): color})
    tcpr.append(shd)


def _tabla(doc, encabezado, filas, anchos):
    from docx.shared import Cm
    from docx.oxml.ns import qn
    from docx.enum.table import WD_TABLE_ALIGNMENT
    total = 17.5
    anchos = anchos or [total / len(encabezado)] * len(encabezado)
    esc = total / sum(anchos)
    anchos = [a * esc for a in anchos]
    t = doc.add_table(rows=1, cols=len(encabezado))
    try:
        t.style = doc.styles["Table Grid"]
    except KeyError:
        pass
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, col in enumerate(t.columns):
        col.width = Cm(anchos[i])
    tblpr = t._tbl.tblPr
    lay = tblpr.makeelement(qn("w:tblLayout"), {qn("w:type"): "fixed"})
    tblpr.append(lay)
    fila_enc = t.rows[0]
    trpr = fila_enc._tr.get_or_add_trPr()
    trpr.append(trpr.makeelement(qn("w:tblHeader"), {qn("w:val"): "true"}))
    for i, txt in enumerate(encabezado):
        c = fila_enc.cells[i]
        c.width = Cm(anchos[i])
        _sombra(c, AZUL)
        par = c.paragraphs[0]
        _formato(par, despues=0)
        _texto(par, txt, 7.5, "FFFFFF", True)
    for f in filas:
        cel = t.add_row().cells
        for i, txt in enumerate(f):
            cel[i].width = Cm(anchos[i])
            par = cel[i].paragraphs[0]
            _formato(par, despues=0)
            _texto(par, "" if txt is None else txt, 7.5)
    doc.add_paragraph().paragraph_format.space_after = 0
    return t


def _nivel(par, nivel):
    from docx.oxml.ns import qn
    ppr = par._p.get_or_add_pPr()
    ppr.append(ppr.makeelement(qn("w:outlineLvl"), {qn("w:val"): str(nivel)}))


def _campo(par, tipo, texto=None):
    from docx.oxml.ns import qn
    r = par.add_run()
    fc = r._r.makeelement(qn("w:fldChar"), {qn("w:fldCharType"): tipo})
    r._r.append(fc)
    if texto:
        r2 = par.add_run()
        it = r2._r.makeelement(qn("w:instrText"), {qn("xml:space"): "preserve"})
        it.text = texto
        r2._r.append(it)


def _indice(doc, entradas, paginas):
    """Índice como campo TOC de Word, ya lleno (con números de página si se pudieron calcular).
    En Word: clic derecho › Actualizar campo, si después se edita el documento."""
    from docx.shared import Cm
    from docx.enum.text import WD_TAB_ALIGNMENT, WD_TAB_LEADER, WD_BREAK
    if not entradas:
        return
    for i, (nivel, texto) in enumerate(entradas):
        par = doc.add_paragraph()
        _formato(par, despues=2 if nivel == "h1" else 0, antes=4 if nivel == "h1" else 0,
                 sangria=0 if nivel == "h1" else 0.6)
        par.paragraph_format.tab_stops.add_tab_stop(Cm(17.3), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
        if i == 0:
            _campo(par, "begin", ' TOC \\o "1-2" \\h \\z \\u ')
            _campo(par, "separate")
        _texto(par, texto, 10 if nivel == "h1" else 9.5, negrita_base=(nivel == "h1"))
        pag = paginas.get(texto)
        if pag:
            r = par.add_run("\t" + str(pag)); _fuente(r, 10 if nivel == "h1" else 9.5)
        if i == len(entradas) - 1:
            _campo(par, "end")
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def _capturas(doc, capturas, base):
    from docx.shared import Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH as A
    import io
    for c in capturas:
        ruta = Path(base) / c["archivo"] if base else None
        par = doc.add_paragraph()
        _formato(par, A.CENTER, antes=8, despues=2)
        par.paragraph_format.keep_with_next = True
        if ruta and ruta.is_file():
            try:
                from PIL import Image
                try:
                    import pillow_heif
                    pillow_heif.register_heif_opener()
                except ImportError:
                    pass
                im = Image.open(ruta)
                ancho, alto = im.size
                esc = min(15.0 / ancho, 15.0 / alto)
                w = ancho * esc
                datos = io.BytesIO()
                if ruta.suffix.lower() in (".heic", ".heif"):
                    im.convert("RGB").save(datos, "JPEG", quality=92)
                else:
                    datos.write(ruta.read_bytes())
                datos.seek(0)
                par.add_run().add_picture(datos, width=Cm(w))
            except Exception as e:  # imagen dañada o formato no legible
                _texto(par, f"[REVISAR: no se pudo insertar la imagen {c['archivo']}: {e}]", 9)
        else:
            _texto(par, f"[REVISAR: no se encuentra la imagen {c['archivo']}]", 9)
        pie = doc.add_paragraph()
        _formato(pie, A.CENTER, despues=8)
        _texto(pie, f"**{c.get('figura', '')}.** {c.get('leyenda', '')}\n{c['archivo']} · SHA-256 {c['sha256']}", 8)


def _paginas_titulos(pdf, titulos):
    """Página de cada título en el PDF (después del índice). Necesita pypdf; si no está, no numera."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return {}
    norm = lambda t: re.sub(r"\s+", "", t or "").lower()
    textos = [norm(p.extract_text()) for p in PdfReader(str(pdf)).pages]
    if not titulos:
        return {}
    ultimo = norm(titulos[-1])
    fin_indice = next((i for i, t in enumerate(textos) if ultimo in t), 0)
    res, desde = {}, fin_indice + 1
    for t in titulos:
        k = norm(t)
        for i in range(desde, len(textos)):
            if k in textos[i]:
                res[t] = i + 1
                desde = i
                break
    return res


def _portada_una_linea(doc, qn, ancho_pt=470.0, maximo=14.0, minimo=9.0):
    """Ajusta los datos de la portada (cuadro de texto) para que cada dato quede en una sola línea:
    quita la sangría y reduce la letra según la longitud del texto (Century: ~0,53 em por carácter)."""
    for caja in doc.element.body.iter(qn("w:txbxContent")):
        for p in caja.iter(qn("w:p")):
            texto = "".join(t.text or "" for t in p.iter(qn("w:t")))
            if len(texto.strip()) < 25:
                continue
            ppr = p.find(qn("w:pPr"))
            if ppr is not None:
                for ind in ppr.findall(qn("w:ind")):
                    ppr.remove(ind)
            tam = max(minimo, min(maximo, int(2 * ancho_pt / (0.53 * len(texto))) / 2))
            for r in p.iter(qn("w:r")):
                rpr = r.find(qn("w:rPr"))
                if rpr is None:
                    continue
                for etq in ("w:sz", "w:szCs"):
                    e = rpr.find(qn(etq))
                    if e is not None:
                        e.set(qn("w:val"), str(int(tam * 2)))


def generar_docx(respuesta, destino, plantilla=PLANTILLA, folios=None, base=None, paginas=None):
    docx = _docx()
    from docx.enum.text import WD_ALIGN_PARAGRAPH as A
    from docx.shared import Cm
    from docx.oxml.ns import qn
    if not Path(plantilla).exists():
        raise RuntimeError(f"No se encuentra la plantilla con el membrete: {plantilla}")
    doc = docx.Document(str(plantilla))
    por = respuesta.get("portada", {})
    _, l = ahora()
    vals = {"{DIA}": por.get("dia", str(l.day)), "{MES}": por.get("mes", MESES[l.month - 1]),
            "{ANIO}": por.get("anio", str(l.year)), "{DESTINATARIO}": por.get("destinatario", "[COMPLETAR]"),
            "{REFERENCIA}": por.get("referencia", ""), "{CALIDAD}": por.get("calidad", " Privado"),
            "{PERITO}": por.get("perito", "Octavio Alfredo Montes Molina"), "{FOLIOS}": str(folios or "[COMPLETAR]"),
            "{IMPRESO}": l.strftime("%d/%m/%Y")}
    partes = [doc.element.body]
    for s in doc.sections:
        for parte in (s.header, s.footer, s.first_page_header, s.first_page_footer, s.even_page_header, s.even_page_footer):
            partes.append(parte._element)
    for raiz in partes:
        for t in raiz.iter(qn("w:t")):
            if t.text and "{" in t.text:
                for k, v in vals.items():
                    t.text = t.text.replace(k, v)
    _portada_una_linea(doc, qn)

    for b in respuesta["bloques"]:
        tipo, x = b["t"], b.get("x", "")
        if tipo == "tabla":
            _tabla(doc, b["encabezado"], b["filas"], b.get("anchos"))
            continue
        par = doc.add_paragraph()
        if tipo == "fecha":
            _formato(par, A.RIGHT, despues=6); _texto(par, x, 10)
        elif tipo == "titulo":
            _formato(par, A.CENTER, antes=6, despues=2); _texto(par, x, 12, AZUL, True)
        elif tipo == "subtitulo":
            _formato(par, A.CENTER, despues=10); _texto(par, x, 10, cursiva=True)
        elif tipo == "destino":
            _formato(par, A.LEFT, despues=10); _texto(par, x, 10)
        elif tipo == "h1":
            _formato(par, A.LEFT, antes=12, despues=6); _texto(par, x, 12, AZUL, True)
            par.paragraph_format.keep_with_next = True
            _nivel(par, 0)
        elif tipo == "h2":
            _formato(par, A.LEFT, antes=6, despues=3); _texto(par, x, 10.5, AZUL, True)
            par.paragraph_format.keep_with_next = True
            _nivel(par, 1)
        elif tipo == "cita":
            _formato(par, A.JUSTIFY, despues=4, sangria=1.0); _texto(par, x, 9.5, cursiva=True)
            par.paragraph_format.right_indent = Cm(0.5)
        elif tipo == "indice":
            _formato(par, A.LEFT, antes=6, despues=8); _texto(par, x, 12, AZUL, True)
            entradas = [(b2["t"], b2["x"]) for b2 in respuesta["bloques"] if b2["t"] in ("h1", "h2")]
            _indice(doc, entradas, paginas or {})
        elif tipo == "capturas":
            par._p.getparent().remove(par._p)
            _capturas(doc, b.get("capturas", []), base)
        elif tipo == "li":
            alin = A.LEFT if re.search(r"[0-9a-f]{32}", x) else A.JUSTIFY
            _formato(par, alin, despues=2, sangria=0.6, colgante=0.4); _texto(par, "•  " + x, 10)
        elif tipo == "num":
            _formato(par, A.JUSTIFY, despues=2, sangria=0.6, colgante=0.6); _texto(par, x, 10)
        elif tipo == "firma":
            _formato(par, A.CENTER, antes=36, despues=0); _texto(par, "________________________________________", 10)
            nombre, cargo, pie = (x.split("\n") + ["", "", ""])[:3]
            for txt, tam, neg in ((nombre, 10, True), (cargo, 9, False), (pie, 8, False)):
                q = doc.add_paragraph(); _formato(q, A.CENTER, despues=2 if txt == pie else 0); _texto(q, txt, tam, negrita_base=neg)
        else:
            _formato(par, A.JUSTIFY, despues=4); _texto(par, x, 10)
    doc.core_properties.title = "Dictamen pericial informático" if respuesta.get("tipo") != "informe" else "Informe técnico pericial"
    doc.core_properties.author = por.get("perito", "Octavio Alfredo Montes Molina")
    doc.core_properties.comments = f"Generado con {NOMBRE} {__version__} y el flujo de dictámenes · paquete SHA-256 {respuesta.get('sha256_verificado', '')}"
    doc.save(str(destino))
    return destino


def _soffice():
    for c in (shutil.which("soffice"), shutil.which("libreoffice"),
              "/Applications/LibreOffice.app/Contents/MacOS/soffice",
              r"C:\Program Files\LibreOffice\program\soffice.exe"):
        if c and Path(c).exists():
            return c
    return None


def a_pdf(docx_path):
    so = _soffice()
    if not so:
        return None
    subprocess.run([so, "--headless", "--convert-to", "pdf", "--outdir", str(docx_path.parent), str(docx_path)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
    pdf = docx_path.with_suffix(".pdf")
    return pdf if pdf.exists() else None


def _paginas(pdf):
    try:
        datos = pdf.read_bytes()
        return len(re.findall(rb"/Type\s*/Page[^s]", datos)) or None
    except OSError:
        return None


# ------------------------------------------------------------------ orquestación
def generar(caso, codigo=None, tipo="dictamen", respuesta_json=None, verificar=True, progreso=print):
    """Arma el paquete, lo envía a n8n (o usa una respuesta guardada) y genera el documento."""
    salida = caso.resultados / "Dictamen"
    salida.mkdir(parents=True, exist_ok=True)
    _, l = ahora()
    marca = l.strftime("%Y%m%d_%H%M%S")
    num = re.sub(r"[^0-9A-Za-z_-]+", "_", str(caso.datos.get("numero") or "caso"))

    if respuesta_json:
        respuesta = json.loads(Path(respuesta_json).read_text(encoding="utf-8"))
        progreso(f"Usando la respuesta guardada {Path(respuesta_json).name}")
    else:
        progreso("Armando el paquete para el dictamen…")
        paquete = armar_paquete(caso, codigo, verificar=verificar, progreso=progreso)
        texto = json.dumps(paquete, ensure_ascii=False, indent=1)
        ruta_p = salida / f"Paquete_{num}_{marca}.json"
        ruta_p.write_text(texto, encoding="utf-8")
        md5, sha = hash_archivo(ruta_p)
        caso.log("Paquete para dictamen generado", archivo=ruta_p.name, sha256=sha, md5=md5, codigo_n8n=codigo,
                 hallazgos=len(paquete["hallazgos"]), indicadores=len(paquete["alertas"]))
        progreso(f"  {ruta_p.name}\n  SHA-256 {sha}\n  Hallazgos: {len(paquete['hallazgos'])} · Indicadores: {len(paquete['alertas'])}")
        progreso(f"Enviando a n8n ({config()['N8N_URL']})…")
        respuesta = enviar(texto, sha, codigo, tipo)
        if not respuesta.get("ok"):
            raise RuntimeError(respuesta.get("error") or "n8n no pudo redactar el documento")
        if respuesta.get("sha256_verificado") != sha:
            raise RuntimeError("n8n devolvió una huella distinta a la del paquete enviado")
        ruta_r = salida / f"Respuesta_n8n_{num}_{marca}.json"
        ruta_r.write_text(json.dumps(respuesta, ensure_ascii=False, indent=1), encoding="utf-8")
        caso.log("Texto del dictamen recibido de n8n", codigo_n8n=respuesta.get("codigo"),
                 caso_registrado=respuesta.get("caso_registrado"), sha256_paquete=sha,
                 respuesta=ruta_r.name, respuesta_sha256=hash_archivo(ruta_r)[1])

    prefijo = "Informe_Tecnico" if respuesta.get("tipo") == "informe" else "Dictamen_Pericial"
    ruta_d = salida / f"{prefijo}_{num}_{marca}.docx"
    ruta_md = ruta_d.with_suffix(".md")
    ruta_md.write_text(respuesta.get("markdown", ""), encoding="utf-8")
    progreso("Generando el documento con su formato…")
    generar_docx(respuesta, ruta_d, base=caso.raiz)
    pdf = a_pdf(ruta_d)
    if pdf:
        folios = _paginas(pdf)
        titulos = [b["x"] for b in respuesta["bloques"] if b["t"] in ("h1", "h2")]
        pags = _paginas_titulos(pdf, titulos) if any(b["t"] == "indice" for b in respuesta["bloques"]) else {}
        if folios or pags:
            generar_docx(respuesta, ruta_d, folios=folios, base=caso.raiz, paginas=pags)
            pdf = a_pdf(ruta_d)
    archivos = {p.name: hash_archivo(p)[1] for p in (ruta_d, ruta_md, pdf) if p}
    caso.log("Borrador de dictamen generado", tipo=respuesta.get("tipo"), codigo_n8n=respuesta.get("codigo"),
             archivos=archivos, completar=respuesta.get("contadores", {}).get("completar"),
             revisar=respuesta.get("contadores", {}).get("revisar"))
    return {"docx": ruta_d, "pdf": pdf, "md": ruta_md, "respuesta": respuesta, "hashes": archivos}
