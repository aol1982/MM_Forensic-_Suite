# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Procesamiento: descifra/reconstruye la copia y ejecuta todos los analizadores."""

import json
import traceback

from . import backup, db
from .parsers import ANALIZADORES, otros, recuperacion
from .parsers.comun import Contexto


def procesar_red(caso, equipo, progreso=print):
    """Analiza solo las capturas de red (sin volver a descifrar la copia)."""
    from .parsers import red
    con = db.abrir(caso.db_path)
    con.execute("DELETE FROM artefactos WHERE equipo=? AND categoria='red' AND registro LIKE 'captura_%'", (equipo,))
    if not con.execute("SELECT 1 FROM equipos WHERE id=?", (equipo,)).fetchone():
        con.execute("INSERT INTO equipos(id, nombre) VALUES(?, ?)", (equipo, equipo))
    w = db.Escritor(con, equipo)
    ctx = Contexto(caso, equipo, caso.trabajo(equipo) / "fs", w)
    k = red.analizar_capturas(ctx)
    w.flush()
    db.reconstruir_busqueda(con)
    con.close()
    ctx.cerrar()
    caso.log("Análisis de capturas de red", equipo=equipo, conexiones=k)
    progreso(f"   Capturas de red: {k}")
    return {"Capturas de red": k}


def procesar(caso, equipo, clave=None, recuperar=True, progreso=print, reusar=False, omitir=()):
    dir_b = backup.localizar(caso.indicios(equipo))
    info = backup.leer_info(dir_b)
    progreso(f"Copia encontrada: {dir_b.name} · {'cifrada' if info['cifrada'] else 'sin cifrar'} · "
             f"{info.get('producto')} iOS {info.get('ios')}")
    caso.log("Inicio de procesamiento", equipo=equipo, copia=str(dir_b), cifrada=info["cifrada"])

    t = caso.trabajo(equipo)
    if reusar and (t / "fs").is_dir() and (t / "archivos.csv").exists():
        # Reutiliza la copia ya descifrada en Trabajo (los indicios originales no se tocan).
        fs = t / "fs"
        with open(t / "archivos.csv", encoding="utf-8") as f:
            narch = max(sum(1 for _ in f) - 1, 0)
        progreso(f"Se reutiliza la copia ya descifrada en Trabajo ({narch} archivos)")
        caso.log("Copia descifrada reutilizada", equipo=equipo, archivos=narch)
    else:
        progreso("Descifrando y reconstruyendo archivos (puede tardar varios minutos)…")
        fs, info, narch = backup.reconstruir(dir_b, t, clave=clave,
                                             progreso=lambda n, t: progreso(f"   {n}/{t} archivos"))
        progreso(f"   {narch} archivos reconstruidos")
        caso.log("Copia reconstruida", equipo=equipo, archivos=narch)

    con = db.abrir(caso.db_path)
    db.borrar_equipo(con, equipo)
    ld = {}
    li = caso.indicios(equipo) / "info" / "lockdown_info.json"
    if li.exists():
        ld = json.loads(li.read_text(encoding="utf-8"))
    con.execute("""INSERT OR REPLACE INTO equipos(id,nombre,modelo,producto,ios,serie,udid,imei,numero,fecha_backup,extra)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (equipo, info.get("nombre") or ld.get("DeviceName"), ld.get("ModelNumber"), info.get("producto"),
                 info.get("ios"), info.get("serie"), info.get("udid"),
                 info.get("imei") or ld.get("InternationalMobileEquipmentIdentity"),
                 info.get("numero") or ld.get("PhoneNumber"), info.get("fecha_backup"),
                 json.dumps({"imei2": info.get("imei2"), "cifrada": info["cifrada"]}, ensure_ascii=False)))
    w = db.Escritor(con, equipo)
    ctx = Contexto(caso, equipo, fs, w)
    resumen = {}
    pasos = [p for p in ANALIZADORES if p[0] not in omitir] + [("Apps, perfiles y MDM", lambda c: otros.analizar_apps(c, info))]
    if recuperar:
        pasos.append(("Recuperación de borrados", recuperacion.analizar))
    for nombre, fn in pasos:
        try:
            k = fn(ctx)
            w.flush()
            resumen[nombre] = k
            progreso(f"   {nombre}: {k}")
        except Exception as e:
            w.flush()
            resumen[nombre] = f"error: {e}"
            ctx.aviso(f"{nombre}: {e}")
            progreso(f"   {nombre}: ERROR {e}")
            traceback.print_exc()
    db.reconstruir_busqueda(con)
    con.close()
    ctx.cerrar()
    caso.datos["equipos"].setdefault(equipo, {})["procesamiento"] = {"resumen": resumen, "avisos": ctx.avisos,
                                                                     "archivos_reconstruidos": narch}
    caso.guardar()
    caso.log("Fin de procesamiento", equipo=equipo, resumen=resumen)
    return resumen
