# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Utilidades comunes de los analizadores."""

import shutil
import sqlite3
import tempfile
from pathlib import Path

from ..caso import hash_archivo

COCOA = 978307200  # 2001-01-01 en segundos Unix


def cocoa(v):
    """Fecha de Apple (segundos o nanosegundos desde 2001) a segundos Unix."""
    if v is None or v == "" or v == 0:
        return None
    try:
        v = float(v)
    except (TypeError, ValueError):
        return None
    if v > 1e11:  # nanosegundos (sms.db desde iOS 11)
        v = v / 1e9
    return v + COCOA


class Contexto:
    """Lo que necesita cada analizador: el sistema de archivos reconstruido, el caso y el escritor."""

    def __init__(self, caso, equipo, fs, escritor):
        self.caso, self.equipo, self.fs, self.w = caso, equipo, Path(fs), escritor
        self.tmp = Path(tempfile.mkdtemp(prefix="fa_sqlite_"))
        self.avisos = []
        self.bases = []  # (ruta, fuente_id, tablas_texto) para la recuperación de borrados

    def rel(self, p):
        """Ruta relativa a la carpeta del caso (para servir archivos en el visor)."""
        try:
            return str(Path(p).resolve().relative_to(self.caso.raiz))
        except ValueError:
            return str(p)

    def fuente(self, p):
        md5, sha = hash_archivo(p)
        return self.w.fuente(self.rel(p), md5, sha, Path(p).stat().st_size)

    def sqlite(self, p):
        """Abre una copia temporal de la base (con su -wal y -shm, para no perder registros recientes)."""
        p = Path(p)
        dst = self.tmp / f"{len(list(self.tmp.iterdir()))}_{p.name}"
        shutil.copy2(p, dst)
        for suf in ("-wal", "-shm"):
            s = Path(str(p) + suf)
            if s.exists():
                shutil.copy2(s, Path(str(dst) + suf))
        con = sqlite3.connect(dst)
        con.row_factory = sqlite3.Row
        return con

    def aviso(self, txt):
        self.avisos.append(txt)

    def cerrar(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def columnas(con, tabla):
    try:
        return {r[1] for r in con.execute(f"PRAGMA table_info({tabla})")}
    except sqlite3.Error:
        return set()


def tablas(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def col(cols, nombre, alias=None, defecto="NULL"):
    """Expresión SQL para una columna que puede no existir según la versión de iOS."""
    alias = alias or nombre.split(".")[-1]
    base = nombre.split(".")[-1]
    return f"{nombre} AS {alias}" if base in cols else f"{defecto} AS {alias}"
