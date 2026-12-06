# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Rastros de actividad del sistema: registros de fallos (qué procesos corrían y cuándo) y shutdown.log
del sysdiagnose (procesos que seguían activos en cada reinicio; método publicado por Kaspersky para
detectar spyware como Pegasus)."""

import datetime as dt
import json
import re
import tarfile
from pathlib import Path

RUTAS_SOSPECHOSAS = ("/private/var/db/", "/private/var/tmp/", "/private/var/root/", "/var/db/", "/tmp/")


def extraer_sysdiagnose(ctx):
    """Descomprime el sysdiagnose (si existe) en Trabajo y devuelve su carpeta."""
    sdir = ctx.caso.indicios(ctx.equipo) / "sysdiagnose"
    archivos = sorted(sdir.rglob("*.tar.gz")) if sdir.exists() else []
    if not archivos:
        return None
    destino = ctx.caso.trabajo(ctx.equipo) / "sysdiagnose_extraido"
    if destino.exists() and any(destino.iterdir()):
        return destino
    destino.mkdir(parents=True, exist_ok=True)
    for a in archivos:
        try:
            with tarfile.open(a) as t:
                try:
                    t.extractall(destino, filter="data")
                except TypeError:  # Python < 3.12
                    seguros = [m for m in t.getmembers()
                               if not m.name.startswith("/") and ".." not in Path(m.name).parts]
                    t.extractall(destino, members=seguros)
        except Exception as e:
            ctx.aviso(f"No se pudo descomprimir {a.name}: {e}")
    return destino


def _fecha_ips(s):
    for fmt in ("%Y-%m-%d %H:%M:%S.%f %z", "%Y-%m-%d %H:%M:%S %z", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            t = dt.datetime.strptime(s.strip(), fmt)
            if not t.tzinfo:
                t = t.replace(tzinfo=dt.timezone(dt.timedelta(hours=-6)))
            return t.timestamp()
        except ValueError:
            continue
    return None


def analizar_fallos(ctx):
    n = 0
    carpetas = [ctx.caso.indicios(ctx.equipo) / "fallos"]
    sd = extraer_sysdiagnose(ctx)
    if sd:
        carpetas += [p for p in sd.rglob("crashes_and_spins") if p.is_dir()]
    for base in carpetas:
        if not base.exists():
            continue
        for f in sorted(base.rglob("*")):
            if not f.is_file() or f.suffix.lower() not in (".ips", ".crash", ".synced"):
                continue
            try:
                txt = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            proc = fecha = tipo = bundle = None
            primera = txt.split("\n", 1)[0]
            try:
                h = json.loads(primera)
                proc = h.get("app_name") or h.get("name") or h.get("procName")
                fecha = _fecha_ips(h.get("timestamp", ""))
                tipo = h.get("bug_type")
                bundle = h.get("bundleID")
            except (json.JSONDecodeError, AttributeError):
                m = re.search(r"^Process:\s+(.+?)\s*\[", txt, re.M)
                proc = m.group(1) if m else None
                m = re.search(r"^Date/Time:\s+(.+)$", txt, re.M)
                fecha = _fecha_ips(m.group(1)) if m else None
            ruta = None
            m = re.search(r'"procPath"\s*:\s*"([^"]+)"', txt) or re.search(r"^Path:\s+(.+)$", txt, re.M)
            if m:
                ruta = m.group(1)
            alerta = "ruta de ejecución inusual" if ruta and ruta.startswith(RUTAS_SOSPECHOSAS) else None
            ctx.w.add(categoria="actividad", subtipo=f"Registro de fallo (tipo {tipo})" if tipo else "Registro de fallo",
                      fecha=fecha or f.stat().st_mtime, titulo=proc or f.stem, contenido=ruta or f.name,
                      archivo=ctx.rel(f), registro=f"fallo:{f.name}",
                      extra={"proceso": proc, "bundle": bundle, "ruta": ruta, "alerta": alerta})
            n += 1
    return n


def analizar_shutdown(ctx):
    sd = extraer_sysdiagnose(ctx)
    if not sd:
        return 0
    n = 0
    for f in sorted(sd.rglob("shutdown*.log")):  # shutdown.log o shutdown.0.log según la versión de iOS
        fid = ctx.fuente(f)
        pendientes = []
        for linea in f.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.search(r"remaining client pid:\s*(\d+)\s*\((.+)\)", linea)
            if m:
                # En iOS recientes la ruta termina en /<UUID> del binario: se separa para mostrar el proceso.
                ruta = re.sub(r"/[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$", "", m.group(2))
                pendientes.append((m.group(1), ruta))
                continue
            m = re.search(r"SIGTERM:\s*\[(\d+)\]", linea)
            if m:
                ts = int(m.group(1))
                for pid, ruta in pendientes:
                    alerta = "proceso desde ruta inusual (posible spyware)" if ruta.startswith(RUTAS_SOSPECHOSAS) else None
                    ctx.w.add(categoria="actividad", subtipo="Reinicio · proceso activo (shutdown.log)", fecha=ts,
                              titulo=Path(ruta).name, contenido=ruta, fuente_id=fid, registro=f"shutdown.log pid {pid}",
                              extra={"pid": pid, "alerta": alerta})
                    n += 1
                if not pendientes:
                    ctx.w.add(categoria="actividad", subtipo="Reinicio del equipo (shutdown.log)", fecha=ts,
                              titulo="Reinicio", contenido="Apagado/reinicio sin procesos pendientes", fuente_id=fid,
                              registro="shutdown.log")
                    n += 1
                pendientes = []
    return n
