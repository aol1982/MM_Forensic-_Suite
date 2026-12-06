# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Fotos y videos: Photos.sqlite (fecha, GPS, papelera, app que la guardó) y EXIF de los archivos."""

import datetime as dt
from pathlib import Path

from .comun import cocoa, columnas, tablas, col

RUTA = ("CameraRollDomain", "Media/PhotoData/Photos.sqlite")
EXT_IMG = {".jpg", ".jpeg", ".png", ".heic", ".heif", ".gif", ".webp", ".tif", ".tiff", ".dng"}
EXT_VID = {".mov", ".mp4", ".m4v", ".3gp"}


def exif(ruta):
    """Fecha de captura, GPS y cámara desde EXIF (Pillow; HEIC requiere pillow-heif)."""
    try:
        from PIL import Image, ExifTags
        try:
            import pillow_heif  # noqa
            pillow_heif.register_heif_opener()
        except Exception:
            pass
        with Image.open(ruta) as im:
            ex = im.getexif()
            if not ex:
                return {}
            d = {}
            base = {ExifTags.TAGS.get(k, k): v for k, v in ex.items()}
            sub = ex.get_ifd(0x8769)
            base.update({ExifTags.TAGS.get(k, k): v for k, v in sub.items()})
            for k in ("Make", "Model", "Software", "DateTimeOriginal", "DateTime", "OffsetTimeOriginal"):
                if k in base:
                    d[k] = str(base[k])
            gps = ex.get_ifd(0x8825)
            if gps and 2 in gps and 4 in gps:
                def dec(v, ref):
                    g = float(v[0]) + float(v[1]) / 60 + float(v[2]) / 3600
                    return -g if ref in ("S", "W") else g
                d["lat"] = dec(gps[2], gps.get(1, "N"))
                d["lon"] = dec(gps[4], gps.get(3, "E"))
            return d
    except Exception:
        return {}


def _fecha_exif(d):
    s = d.get("DateTimeOriginal") or d.get("DateTime")
    if not s:
        return None
    try:
        t = dt.datetime.strptime(s[:19], "%Y:%m:%d %H:%M:%S")
        off = d.get("OffsetTimeOriginal")
        if off and len(off) >= 6:
            sg = -1 if off[0] == "-" else 1
            tz = dt.timezone(sg * dt.timedelta(hours=int(off[1:3]), minutes=int(off[4:6])))
        else:
            tz = dt.timezone(dt.timedelta(hours=-6))  # se asume hora de Honduras si no hay zona
        return t.replace(tzinfo=tz).timestamp()
    except Exception:
        return None


def analizar(ctx):
    n = 0
    vistos = set()
    activos = None  # (directorio, archivo) de Photos.sqlite, para detectar miniaturas huérfanas
    p = ctx.fs / RUTA[0] / RUTA[1]
    if p.exists():
        fid = ctx.fuente(p)
        con = ctx.sqlite(p)
        tb = tablas(con)
        t = "ZASSET" if "ZASSET" in tb else ("ZGENERICASSET" if "ZGENERICASSET" in tb else None)
        if t:
            c = columnas(con, t)
            ca = columnas(con, "ZADDITIONALASSETATTRIBUTES")
            join, extra_cols = "", "NULL AS orig, NULL AS app, NULL AS zona"
            if ca:
                fk = "ZASSET" if "ZASSET" in ca else None
                if fk:
                    join = f"LEFT JOIN ZADDITIONALASSETATTRIBUTES aa ON aa.{fk} = a.Z_PK"
                    extra_cols = (f"{col(ca, 'aa.ZORIGINALFILENAME', 'orig')}, "
                                  f"{col(ca, 'aa.ZIMPORTEDBYBUNDLEIDENTIFIER', 'app')}, "
                                  f"{col(ca, 'aa.ZTIMEZONENAME', 'zona')}")
            sql = f"""SELECT a.Z_PK, {col(c, 'a.ZDIRECTORY')}, {col(c, 'a.ZFILENAME')}, {col(c, 'a.ZDATECREATED')},
                             {col(c, 'a.ZMODIFICATIONDATE')}, {col(c, 'a.ZADDEDDATE')}, {col(c, 'a.ZLATITUDE')},
                             {col(c, 'a.ZLONGITUDE')}, {col(c, 'a.ZKIND')}, {col(c, 'a.ZTRASHEDSTATE')},
                             {col(c, 'a.ZTRASHEDDATE')}, {col(c, 'a.ZHIDDEN')}, {col(c, 'a.ZFAVORITE')},
                             {col(c, 'a.ZUUID')}, {extra_cols}
                      FROM {t} a {join} ORDER BY a.ZDATECREATED"""
            activos = set()
            for r in con.execute(sql):
                activos.add((str(r["ZDIRECTORY"]), str(r["ZFILENAME"])))
                rel = f"Media/{r['ZDIRECTORY']}/{r['ZFILENAME']}" if r["ZDIRECTORY"] else None
                archivo = None
                for cand in ([ctx.fs / "CameraRollDomain" / rel,
                              ctx.caso.indicios(ctx.equipo) / "multimedia" / str(r["ZDIRECTORY"]) / str(r["ZFILENAME"])]
                             if rel else []):
                    if cand.exists():
                        archivo = ctx.rel(cand)
                        vistos.add(cand.resolve())
                        break
                lat, lon = r["ZLATITUDE"], r["ZLONGITUDE"]
                if lat in (None, -180, -180.0) or lon in (None, -180, -180.0) or (lat == 0 and lon == 0):
                    lat = lon = None
                video = r["ZKIND"] == 1
                papelera = (r["ZTRASHEDSTATE"] or 0) == 1
                ex = {"directorio": r["ZDIRECTORY"], "nombre_original": r["orig"], "guardada_por_app": r["app"],
                      "zona_horaria": r["zona"], "modificado": cocoa(r["ZMODIFICATIONDATE"]),
                      "agregado": cocoa(r["ZADDEDDATE"]), "oculta": bool(r["ZHIDDEN"]), "favorita": bool(r["ZFAVORITE"]),
                      "uuid": r["ZUUID"], "en_disco": bool(archivo)}
                if papelera:
                    ex["en_papelera_desde"] = cocoa(r["ZTRASHEDDATE"])
                ctx.w.add(categoria="fotos", subtipo="video" if video else "imagen", fecha=cocoa(r["ZDATECREATED"]),
                          titulo=r["ZFILENAME"], contenido=" ".join(x for x in (r["orig"], r["app"]) if x),
                          latitud=lat, longitud=lon, archivo=archivo, fuente_id=fid, registro=f"{t}:{r['Z_PK']}",
                          eliminado=1 if papelera else 0, extra=ex)
                n += 1
        con.close()
        ctx.bases.append((p, fid, {}))

    # Miniaturas huérfanas: iOS guarda miniaturas en PhotoData/Thumbnails/V2/<directorio>/<archivo>/;
    # si el original ya no figura en Photos.sqlite, la miniatura es rastro de una foto borrada.
    tdir = ctx.fs / "CameraRollDomain" / "Media/PhotoData/Thumbnails/V2"
    if activos is not None and tdir.exists():
        usados = set()
        for f in sorted(tdir.rglob("*")):
            if not f.is_file() or f.suffix.lower() not in (".jpg", ".jpeg", ".heic"):
                continue
            original = f.parent.name
            directorio = str(f.parent.parent.relative_to(tdir))
            if (directorio, original) in activos or (directorio, original) in usados:
                continue
            usados.add((directorio, original))
            ctx.w.add(categoria="fotos", subtipo="miniatura de foto borrada", fecha=f.stat().st_mtime,
                      titulo=original, contenido=f"Miniatura sin original en la fototeca: {directorio}/{original}",
                      archivo=ctx.rel(f), registro=f"miniatura:{f.relative_to(tdir)}", eliminado=1,
                      extra={"directorio": directorio, "original": original,
                             "nota": "La fecha es la de modificación de la miniatura en la copia"})
            n += 1

    # Archivos de DCIM obtenidos por AFC que no figuran en Photos.sqlite
    mdir = ctx.caso.indicios(ctx.equipo) / "multimedia"
    if mdir.exists():
        for f in sorted(mdir.rglob("*")):
            ext = f.suffix.lower()
            if not f.is_file() or ext not in EXT_IMG | EXT_VID or f.resolve() in vistos:
                continue
            d = exif(f) if ext in EXT_IMG else {}
            fecha = _fecha_exif(d) or f.stat().st_mtime
            ctx.w.add(categoria="fotos", subtipo="video" if ext in EXT_VID else "imagen", fecha=fecha,
                      titulo=f.name, contenido=" ".join(str(d.get(k, "")) for k in ("Make", "Model", "Software")).strip(),
                      latitud=d.get("lat"), longitud=d.get("lon"), archivo=ctx.rel(f),
                      registro=f"archivo:{f.relative_to(mdir)}", extra={"exif": d, "origen": "multimedia AFC"})
            n += 1
    return n
