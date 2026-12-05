"""Lectura de solo lectura de una copia de seguridad iOS ya descifrada.

La copia descifrada por mvt conserva la estructura de iTunes/Finder: un índice
`Manifest.db` (tabla Files: fileID, domain, relativePath, flags) y los ficheros
guardados como `<2 primeros caracteres del fileID>/<fileID>`.

Nada de lo que se lee aquí se modifica: las bases SQLite se abren en modo
inmutable y los ficheros se leen solo bajo la carpeta de la copia.
"""
from __future__ import annotations

import json
import plistlib
import re
import sqlite3
from contextlib import closing
from datetime import date, datetime
from pathlib import Path
from typing import Any

FILE_ID_RE = re.compile(r"^[0-9a-fA-F]{8,64}$")
SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_CELL = 400
MAX_PLIST_NODES = 4000
TEXT_PREVIEW_BYTES = 20_000

# Ubicaciones conocidas: etiqueta -> (dominio, ruta relativa o fragmento)
QUICK_VIEWS: list[tuple[str, str, str]] = [
    ("Mensajes (SMS/iMessage)", "HomeDomain", "Library/SMS/sms.db"),
    ("Contactos", "HomeDomain", "Library/AddressBook/AddressBook.sqlitedb"),
    ("Historial de llamadas", "HomeDomain", "Library/CallHistoryDB/CallHistory.storedata"),
    ("Historial de Safari", "HomeDomain", "Library/Safari/History.db"),
    ("Calendario", "HomeDomain", "Library/Calendar/Calendar.sqlitedb"),
    ("Notas", "AppDomainGroup-group.com.apple.notes", "NoteStore.sqlite"),
    ("WhatsApp", "AppDomainGroup-group.net.whatsapp.WhatsApp.shared", "ChatStorage.sqlite"),
    ("Permisos de privacidad (TCC)", "HomeDomain", "Library/TCC/TCC.db"),
    ("Redes Wi-Fi conocidas", "SystemPreferencesDomain", "SystemConfiguration/com.apple.wifi.plist"),
    ("Apps instaladas (Info)", "", "Manifest.plist"),
]


class BackupReaderError(Exception):
    pass


def _jsonable(value: Any, depth: int = 0) -> Any:
    if isinstance(value, bytes):
        head = value[:16].hex()
        return f"<{len(value)} bytes {head}{'…' if len(value) > 16 else ''}>"
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, str):
        return value if len(value) <= MAX_CELL else value[:MAX_CELL] + "…"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if depth > 12:
        return "<profundidad máxima>"
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, depth + 1) for v in value]
    return str(value)


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


class BackupReader:
    def __init__(self, decrypted_dir: Path) -> None:
        self.root = Path(decrypted_dir)
        self.manifest = self.root / "Manifest.db"
        if not self.root.is_dir() or not self.manifest.is_file():
            raise BackupReaderError("La copia descifrada no está disponible (¿ya se hizo la limpieza segura?)")

    # ------------------------------------------------------------------ índice
    def _manifest_conn(self) -> sqlite3.Connection:
        return _open_readonly(self.manifest)

    def domains(self) -> list[dict]:
        with closing(self._manifest_conn()) as conn:
            rows = conn.execute(
                "SELECT domain, COUNT(*) FROM Files WHERE flags = 1 GROUP BY domain ORDER BY domain"
            ).fetchall()
        return [{"domain": d, "files": n} for d, n in rows]

    def stats(self) -> dict:
        with closing(self._manifest_conn()) as conn:
            files = conn.execute("SELECT COUNT(*) FROM Files WHERE flags = 1").fetchone()[0]
            domains = conn.execute("SELECT COUNT(DISTINCT domain) FROM Files").fetchone()[0]
        return {"files": files, "domains": domains}

    def files(self, domain: str | None = None, query: str | None = None,
              offset: int = 0, limit: int = 200) -> dict:
        where, params = ["flags = 1"], []
        if domain:
            where.append("domain = ?")
            params.append(domain)
        if query:
            where.append("(relativePath LIKE ? OR domain LIKE ?)")
            like = f"%{query}%"
            params += [like, like]
        clause = " AND ".join(where)
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with closing(self._manifest_conn()) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM Files WHERE {clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT fileID, domain, relativePath FROM Files WHERE {clause} "
                "ORDER BY domain, relativePath LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        items = []
        for file_id, dom, rel in rows:
            path = self.file_path(file_id, must_exist=False)
            items.append({
                "file_id": file_id, "domain": dom, "path": rel,
                "size": path.stat().st_size if path and path.is_file() else None,
            })
        return {"total": total, "offset": offset, "items": items}

    def find(self, domain: str, relative_path: str) -> dict | None:
        with closing(self._manifest_conn()) as conn:
            if domain:
                row = conn.execute(
                    "SELECT fileID, domain, relativePath FROM Files WHERE domain = ? AND relativePath LIKE ? "
                    "AND flags = 1 LIMIT 1", (domain, f"%{relative_path}"),
                ).fetchone()
            else:
                row = None
        if not row:
            return None
        path = self.file_path(row[0], must_exist=False)
        return {"file_id": row[0], "domain": row[1], "path": row[2],
                "size": path.stat().st_size if path and path.is_file() else None}

    def quick_views(self) -> list[dict]:
        views = []
        for label, domain, rel in QUICK_VIEWS:
            if not domain:
                path = self.root / rel
                if path.is_file():
                    views.append({"label": label, "file_id": None, "domain": "", "path": rel,
                                  "size": path.stat().st_size, "plist_root": rel})
                continue
            found = self.find(domain, rel)
            if found and found["size"] is not None:
                views.append({"label": label, **found})
        return views

    # ----------------------------------------------------------------- ficheros
    def file_path(self, file_id: str, must_exist: bool = True) -> Path | None:
        if not FILE_ID_RE.match(file_id or ""):
            raise BackupReaderError("Identificador de archivo no válido")
        path = self.root / file_id[:2] / file_id
        try:
            resolved = path.resolve()
            resolved.relative_to(self.root.resolve())
        except (ValueError, OSError):
            raise BackupReaderError("Ruta fuera de la copia")
        if must_exist and not resolved.is_file():
            raise BackupReaderError("El archivo no existe en la copia")
        return resolved

    def _resolve(self, file_id: str | None, root_file: str | None = None) -> Path:
        if root_file:
            if root_file not in ("Manifest.plist", "Info.plist", "Status.plist"):
                raise BackupReaderError("Archivo raíz no permitido")
            path = self.root / root_file
            if not path.is_file():
                raise BackupReaderError("El archivo no existe en la copia")
            return path
        assert file_id is not None
        return self.file_path(file_id)  # type: ignore[return-value]

    def info(self, file_id: str | None, root_file: str | None = None) -> dict:
        path = self._resolve(file_id, root_file)
        with path.open("rb") as fh:
            head = fh.read(64)
        kind = detect_kind(head)
        result: dict[str, Any] = {
            "file_id": file_id, "root_file": root_file, "kind": kind,
            "size": path.stat().st_size, "local_path": str(path),
        }
        if kind == "sqlite":
            result["tables"] = self.sqlite_tables(file_id, root_file)
        elif kind == "text":
            result["text"] = path.read_bytes()[:TEXT_PREVIEW_BYTES].decode("utf-8", errors="replace")
        elif kind == "plist":
            result["plist"] = self.plist(file_id, root_file)
        return result

    # ------------------------------------------------------------------- SQLite
    def sqlite_tables(self, file_id: str | None, root_file: str | None = None) -> list[dict]:
        path = self._resolve(file_id, root_file)
        try:
            with closing(_open_readonly(path)) as conn:
                names = [r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table','view') "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
                tables = []
                for name in names:
                    try:
                        count = conn.execute(f"SELECT COUNT(*) FROM {_quote(name)}").fetchone()[0]
                    except sqlite3.DatabaseError:
                        count = None
                    tables.append({"name": name, "rows": count})
        except sqlite3.DatabaseError as exc:
            raise BackupReaderError(f"No se pudo abrir la base de datos: {exc}")
        return tables

    def sqlite_rows(self, file_id: str | None, table: str, offset: int = 0, limit: int = 100,
                    root_file: str | None = None) -> dict:
        path = self._resolve(file_id, root_file)
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        try:
            with closing(_open_readonly(path)) as conn:
                valid = {r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
                if table not in valid:
                    raise BackupReaderError("Tabla no encontrada")
                cur = conn.execute(f"SELECT * FROM {_quote(table)} LIMIT ? OFFSET ?", (limit, offset))
                columns = [d[0] for d in cur.description or []]
                rows = [[_jsonable(v) for v in row] for row in cur.fetchall()]
                total = conn.execute(f"SELECT COUNT(*) FROM {_quote(table)}").fetchone()[0]
        except sqlite3.DatabaseError as exc:
            raise BackupReaderError(f"No se pudo leer la tabla: {exc}")
        return {"table": table, "columns": columns, "rows": rows, "total": total, "offset": offset}

    # -------------------------------------------------------------------- plist
    def plist(self, file_id: str | None, root_file: str | None = None) -> Any:
        path = self._resolve(file_id, root_file)
        try:
            with path.open("rb") as fh:
                data = plistlib.load(fh)
        except Exception as exc:
            raise BackupReaderError(f"No se pudo leer el plist: {exc}")
        return _truncate_tree(_jsonable(data))


def _truncate_tree(value: Any) -> Any:
    budget = [MAX_PLIST_NODES]

    def walk(v: Any) -> Any:
        budget[0] -= 1
        if budget[0] < 0:
            return "…"
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    return walk(value)


def _open_readonly(path: Path) -> sqlite3.Connection:
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
    return conn


def detect_kind(head: bytes) -> str:
    if head.startswith(SQLITE_MAGIC):
        return "sqlite"
    if head.startswith(b"bplist"):
        return "plist"
    if head.lstrip().startswith(b"<?xml") and b"plist" in head:
        return "plist"
    if head[:3] == b"\xff\xd8\xff":
        return "image"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image"
    if head and all(b in (9, 10, 13) or 32 <= b < 127 or b >= 0xC2 for b in head):
        return "text"
    return "binary"


def list_mvt_results(results_dir: Path) -> list[dict]:
    """Módulos de mvt con su número de registros y coincidencias."""
    out = []
    for path in sorted(results_dir.glob("*.json")):
        if path.stem.endswith("_detected"):
            continue
        detected = results_dir / f"{path.stem}_detected.json"
        out.append({
            "module": path.stem,
            "records": _count_json(path),
            "detected": _count_json(detected) if detected.is_file() else 0,
        })
    return out


def _count_json(path: Path) -> int:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    return len(data) if isinstance(data, list) else (1 if data else 0)


def read_mvt_module(results_dir: Path, module: str, offset: int = 0, limit: int = 100) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", module):
        raise BackupReaderError("Módulo no válido")
    path = results_dir / f"{module}.json"
    if not path.is_file():
        raise BackupReaderError("Módulo no encontrado")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupReaderError(f"No se pudo leer el resultado: {exc}")
    records = data if isinstance(data, list) else [data]
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    page = records[offset: offset + limit]
    columns: list[str] = []
    for rec in page:
        if isinstance(rec, dict):
            for key in rec:
                if key not in columns:
                    columns.append(key)
    rows = [[_jsonable(rec.get(c)) if isinstance(rec, dict) else _jsonable(rec) for c in columns] for rec in page]
    return {"module": module, "columns": columns, "rows": rows, "total": len(records), "offset": offset}
