# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Estructura del caso, bitácora y cadena de custodia (hashes MD5 y SHA-256).

Estructura de carpetas de un caso:

    Caso_<id>/
        caso.json                 datos del caso, perito y autorización
        bitacora.log              cada acción con fecha y hora (UTC y local)
        Indicios/<equipo>/        lo extraído del equipo, nunca se modifica
            info/                 datos del equipo, apps, perfiles
            backup/               copia de seguridad (cifrada) tal como sale del equipo
            multimedia/           DCIM y demás medios por AFC
            fallos/               registros de fallos (crash reports)
            sysdiagnose/          archivo sysdiagnose
            hashes.csv            MD5 y SHA-256 de cada archivo
        Trabajo/<equipo>/         copias de trabajo (backup descifrado y reconstruido)
        Resultados/               caso.db, acta, informe de hallazgos
"""

import csv
import datetime as dt
import hashlib
import json
import os
import platform
import getpass
from pathlib import Path

from . import __version__

ZONA_LOCAL = dt.timezone(dt.timedelta(hours=-6), "UTC-6")  # Honduras


def ahora():
    u = dt.datetime.now(dt.timezone.utc)
    return u, u.astimezone(ZONA_LOCAL)


def hash_archivo(ruta, bloque=1 << 20):
    md5, sha = hashlib.md5(), hashlib.sha256()
    with open(ruta, "rb") as f:
        while True:
            b = f.read(bloque)
            if not b:
                break
            md5.update(b)
            sha.update(b)
    return md5.hexdigest(), sha.hexdigest()


class Caso:
    def __init__(self, raiz):
        self.raiz = Path(raiz).resolve()
        self.json = self.raiz / "caso.json"
        if not self.json.exists():
            raise FileNotFoundError(f"No es una carpeta de caso: {self.raiz}")
        self.datos = json.loads(self.json.read_text(encoding="utf-8"))
        self._base = json.loads(json.dumps(self.datos))  # copia de lo leído, para fusionar al guardar

    # ---------- creación
    @classmethod
    def crear(cls, raiz, numero, perito, titular, autorizacion, descripcion=""):
        raiz = Path(raiz).resolve()
        for sub in ("Indicios", "Trabajo", "Resultados"):
            (raiz / sub).mkdir(parents=True, exist_ok=True)
        u, l = ahora()
        datos = {
            "numero": numero,
            "perito": perito,
            "titular": titular,
            "autorizacion": autorizacion,
            "descripcion": descripcion,
            "creado_utc": u.isoformat(),
            "creado_local": l.isoformat(),
            "herramienta": f"MM Forensic Suite {__version__}",
            "equipos": {},
        }
        (raiz / "caso.json").write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
        c = cls(raiz)
        c.log("Caso creado", numero=numero, perito=perito, titular=titular, autorizacion=autorizacion)
        return c

    def guardar(self):
        """Guarda caso.json sin pisar lo que otro proceso (p. ej. el procesamiento) haya escrito
        mientras tanto: solo se escriben las claves que este proceso cambió."""
        en_disco = json.loads(self.json.read_text(encoding="utf-8")) if self.json.exists() else {}
        base = getattr(self, "_base", {})
        for k, v in self.datos.items():
            if k != "equipos" and v != base.get(k):
                en_disco[k] = v
        eq_d = en_disco.setdefault("equipos", {})
        eq_b = base.get("equipos", {})
        for eq, campos in self.datos.get("equipos", {}).items():
            d = eq_d.setdefault(eq, {})
            for k, v in campos.items():
                if v != eq_b.get(eq, {}).get(k):
                    d[k] = v
        self.json.write_text(json.dumps(en_disco, ensure_ascii=False, indent=2), encoding="utf-8")
        self.datos = en_disco
        self._base = json.loads(json.dumps(en_disco))

    # ---------- rutas
    def indicios(self, equipo):
        p = self.raiz / "Indicios" / equipo
        p.mkdir(parents=True, exist_ok=True)
        return p

    def trabajo(self, equipo):
        p = self.raiz / "Trabajo" / equipo
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def resultados(self):
        p = self.raiz / "Resultados"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def db_path(self):
        return self.resultados / "caso.db"

    # ---------- bitácora: cada línea lleva el hash de la anterior (encadenada)
    def log(self, accion, **detalle):
        ruta = self.raiz / "bitacora.log"
        previo = "0" * 64
        if ruta.exists():
            lineas = ruta.read_text(encoding="utf-8").strip().splitlines()
            if lineas:
                previo = hashlib.sha256(lineas[-1].encode("utf-8")).hexdigest()
        u, l = ahora()
        reg = {
            "utc": u.isoformat(timespec="seconds"),
            "local": l.strftime("%d/%m/%Y %H:%M:%S"),
            "accion": accion,
            "detalle": detalle,
            "usuario": getpass.getuser(),
            "equipo_perito": platform.node(),
            "previo": previo,
        }
        with open(ruta, "a", encoding="utf-8") as f:
            f.write(json.dumps(reg, ensure_ascii=False) + "\n")
        return reg

    def verificar_bitacora(self):
        ruta = self.raiz / "bitacora.log"
        if not ruta.exists():
            return True, 0
        lineas = ruta.read_text(encoding="utf-8").strip().splitlines()
        previo = "0" * 64
        for i, ln in enumerate(lineas):
            if json.loads(ln).get("previo") != previo:
                return False, i + 1
            previo = hashlib.sha256(ln.encode("utf-8")).hexdigest()
        return True, len(lineas)

    # ---------- hashes de indicios
    def calcular_hashes(self, equipo, progreso=None):
        base = self.indicios(equipo)
        salida = base / "hashes.csv"
        archivos = sorted(p for p in base.rglob("*") if p.is_file() and p.name != "hashes.csv")
        filas = []
        for i, p in enumerate(archivos, 1):
            md5, sha = hash_archivo(p)
            filas.append([str(p.relative_to(base)), p.stat().st_size, md5, sha])
            if progreso:
                progreso(i, len(archivos))
        with open(salida, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["archivo", "bytes", "md5", "sha256"])
            w.writerows(filas)
        md5_csv, sha_csv = hash_archivo(salida)
        self.datos["equipos"].setdefault(equipo, {})["hashes"] = {
            "archivos": len(filas),
            "bytes": sum(f[1] for f in filas),
            "hashes_csv_sha256": sha_csv,
            "hashes_csv_md5": md5_csv,
        }
        self.guardar()
        self.log("Hashes calculados", equipo=equipo, archivos=len(filas), hashes_csv_sha256=sha_csv)
        return salida, sha_csv

    def agregar_hash(self, equipo, ruta):
        """Agrega un archivo nuevo de indicios (p. ej. una captura de red) a hashes.csv sin recalcular todo."""
        base = self.indicios(equipo)
        salida = base / "hashes.csv"
        ruta = Path(ruta)
        md5, sha = hash_archivo(ruta)
        nuevo = not salida.exists()
        with open(salida, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if nuevo:
                w.writerow(["archivo", "bytes", "md5", "sha256"])
            w.writerow([str(ruta.relative_to(base)), ruta.stat().st_size, md5, sha])
        md5_csv, sha_csv = hash_archivo(salida)
        h = self.datos["equipos"].setdefault(equipo, {}).setdefault("hashes", {"archivos": 0, "bytes": 0})
        h["archivos"] = h.get("archivos", 0) + 1
        h["bytes"] = h.get("bytes", 0) + ruta.stat().st_size
        h["hashes_csv_sha256"], h["hashes_csv_md5"] = sha_csv, md5_csv
        self.guardar()
        self.log("Hash de indicio agregado", equipo=equipo, archivo=ruta.name, sha256=sha, hashes_csv_sha256=sha_csv)
        return md5, sha

    def verificar_hashes(self, equipo):
        base = self.indicios(equipo)
        ruta = base / "hashes.csv"
        if not ruta.exists():
            return None
        malos, faltan, ok = [], [], 0
        with open(ruta, encoding="utf-8") as f:
            for fila in csv.DictReader(f):
                p = base / fila["archivo"]
                if not p.exists():
                    faltan.append(fila["archivo"])
                    continue
                _, sha = hash_archivo(p)
                if sha != fila["sha256"]:
                    malos.append(fila["archivo"])
                else:
                    ok += 1
        self.log("Verificación de hashes", equipo=equipo, correctos=ok, alterados=len(malos), faltantes=len(faltan))
        return {"correctos": ok, "alterados": malos, "faltantes": faltan}
