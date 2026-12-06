# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Base de datos del caso: todos los artefactos normalizados en una tabla, con búsqueda de texto completo."""

import json
import sqlite3

ESQUEMA = """
CREATE TABLE IF NOT EXISTS equipos (
    id TEXT PRIMARY KEY, nombre TEXT, modelo TEXT, producto TEXT, ios TEXT,
    serie TEXT, udid TEXT, imei TEXT, numero TEXT, fecha_backup TEXT, extra TEXT
);
CREATE TABLE IF NOT EXISTS fuentes (
    id INTEGER PRIMARY KEY, equipo TEXT, ruta TEXT, md5 TEXT, sha256 TEXT, bytes INTEGER,
    UNIQUE(equipo, ruta)
);
CREATE TABLE IF NOT EXISTS artefactos (
    id INTEGER PRIMARY KEY,
    equipo TEXT,
    categoria TEXT,          -- mensajes, whatsapp, llamadas, contactos, fotos, navegacion, notas, calendario, apps, recuperado
    subtipo TEXT,            -- iMessage, SMS, FaceTime, imagen, video, ...
    fecha REAL,              -- segundos Unix UTC (NULL si no aplica)
    titulo TEXT,
    contenido TEXT,
    remitente TEXT,
    destinatario TEXT,
    conversacion TEXT,       -- identificador de conversación (chat) para agrupar
    direccion TEXT,          -- entrante / saliente
    duracion REAL,
    latitud REAL,
    longitud REAL,
    archivo TEXT,            -- ruta relativa a la carpeta del caso (adjunto, foto)
    fuente_id INTEGER,       -- base de datos de origen
    registro TEXT,           -- tabla y fila de origen, p. ej. message:1523
    eliminado INTEGER DEFAULT 0,
    extra TEXT
);
CREATE INDEX IF NOT EXISTS ix_art_cat ON artefactos(categoria);
CREATE INDEX IF NOT EXISTS ix_art_fecha ON artefactos(fecha);
CREATE INDEX IF NOT EXISTS ix_art_conv ON artefactos(categoria, conversacion);
CREATE VIRTUAL TABLE IF NOT EXISTS busqueda USING fts5(
    titulo, contenido, remitente, destinatario, content='artefactos', content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);
CREATE TABLE IF NOT EXISTS marcadores (
    artefacto_id INTEGER PRIMARY KEY, etiqueta TEXT, nota TEXT, fecha TEXT
);
"""

CAMPOS = ("equipo", "categoria", "subtipo", "fecha", "titulo", "contenido", "remitente", "destinatario",
          "conversacion", "direccion", "duracion", "latitud", "longitud", "archivo", "fuente_id",
          "registro", "eliminado", "extra")


def abrir(ruta):
    con = sqlite3.connect(ruta)
    con.row_factory = sqlite3.Row
    con.executescript(ESQUEMA)
    return con


class Escritor:
    """Inserta artefactos por lotes."""

    def __init__(self, con, equipo):
        self.con, self.equipo, self.lote, self.total = con, equipo, [], 0

    def fuente(self, ruta, md5, sha256, tam):
        self.con.execute("INSERT OR IGNORE INTO fuentes(equipo,ruta,md5,sha256,bytes) VALUES(?,?,?,?,?)",
                         (self.equipo, ruta, md5, sha256, tam))
        return self.con.execute("SELECT id FROM fuentes WHERE equipo=? AND ruta=?", (self.equipo, ruta)).fetchone()[0]

    def add(self, **a):
        a["equipo"] = self.equipo
        if isinstance(a.get("extra"), (dict, list)):
            a["extra"] = json.dumps(a["extra"], ensure_ascii=False, default=str)
        self.lote.append(tuple(a.get(c) for c in CAMPOS))
        if len(self.lote) >= 2000:
            self.flush()

    def flush(self):
        if self.lote:
            self.con.executemany(
                f"INSERT INTO artefactos({','.join(CAMPOS)}) VALUES({','.join('?' * len(CAMPOS))})", self.lote)
            self.total += len(self.lote)
            self.lote = []
        self.con.commit()


def reconstruir_busqueda(con):
    con.execute("INSERT INTO busqueda(busqueda) VALUES('rebuild')")
    con.commit()


def borrar_equipo(con, equipo):
    con.execute("DELETE FROM artefactos WHERE equipo=?", (equipo,))
    con.execute("DELETE FROM fuentes WHERE equipo=?", (equipo,))
    con.execute("DELETE FROM equipos WHERE id=?", (equipo,))
    con.commit()
