"""Análisis de mensajería (WhatsApp para Android) sobre bases SQLite ya copiadas.

Abre siempre una copia de trabajo en modo de solo lectura. Soporta el esquema nuevo
(`message`, `chat`, `jid`) y el antiguo (`messages`). No descifra copias `.crypt14/15`:
requieren la clave del propietario.
"""
from __future__ import annotations

import csv
import hashlib
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import MessagingSummary

HONDURAS = timezone(timedelta(hours=-6))
TIPOS = {0: "texto", 1: "imagen", 2: "audio", 3: "video", 4: "contacto", 5: "ubicación", 7: "sistema",
         8: "llamada", 9: "documento", 10: "llamada perdida", 11: "sistema", 13: "GIF", 14: "contacto",
         15: "mensaje eliminado", 16: "ubicación en vivo", 20: "sticker", 66: "encuesta"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ts(ms: int | None) -> str:
    if not ms:
        return ""
    try:
        return datetime.fromtimestamp(ms / 1000, HONDURAS).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return ""


def _cols(db: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {r[1] for r in db.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return set()


def _open_copy(src: Path) -> tuple[sqlite3.Connection, Path]:
    """Abre una copia temporal (con su -wal/-shm) en solo lectura; el original no se toca."""
    tmp = Path(tempfile.mkdtemp(prefix="mmfs_msg_"))
    for suffix in ("", "-wal", "-shm"):
        part = src.with_name(src.name + suffix)
        if part.exists():
            shutil.copy2(part, tmp / part.name)
    db = sqlite3.connect(f"file:{tmp / src.name}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db, tmp


def analyze_whatsapp(db_path: Path, out_dir: Path, app: str = "WhatsApp", limit_chats: int = 15) -> MessagingSummary:
    """Resume la base y exporta los mensajes a un CSV firmado con SHA-256."""
    out_dir.mkdir(parents=True, exist_ok=True)
    db, tmp = _open_copy(db_path)
    try:
        if not _cols(db, "message") and not _cols(db, "messages"):
            raise ValueError("La base no tiene tablas de mensajes de WhatsApp (¿está cifrada o es otra base?)")
        modern = bool(_cols(db, "message"))
        rows: list[tuple] = []
        if modern:
            mc = _cols(db, "message")
            text = "m.text_data" if "text_data" in mc else "NULL"
            q = f"""SELECT m._id, COALESCE(j.raw_string, '') AS chat, m.from_me, m.timestamp, {text} AS body,
                           m.message_type AS mtype, COALESCE(c.subject, '') AS subject
                    FROM message m LEFT JOIN chat c ON c._id = m.chat_row_id
                    LEFT JOIN jid j ON j._id = c.jid_row_id ORDER BY m.timestamp"""
            rows = [tuple(r) for r in db.execute(q)]
        else:
            q = """SELECT _id, key_remote_jid, key_from_me, timestamp, data, media_wa_type, '' FROM messages ORDER BY timestamp"""
            rows = [tuple(r) for r in db.execute(q)]

        csv_path = out_dir / f"{app.replace(' ', '_')}_mensajes.csv"
        chats: dict[str, dict] = {}
        deleted = 0
        with open(csv_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "chat", "grupo", "enviado_por_el_titular", "fecha_UTC-06:00", "tipo", "texto"])
            for _id, chat, from_me, ts, body, mtype, subject in rows:
                tipo = TIPOS.get(mtype, str(mtype))
                if mtype == 15:
                    deleted += 1
                w.writerow([_id, chat, subject, int(bool(from_me)), _ts(ts), tipo, body or ""])
                c = chats.setdefault(chat, {"chat": chat, "name": subject, "messages": 0, "first": ts, "last": ts})
                c["messages"] += 1
                c["first"] = min(c["first"] or ts or 0, ts or c["first"] or 0) if ts else c["first"]
                c["last"] = max(c["last"] or 0, ts or 0)
        top = sorted(chats.values(), key=lambda c: c["messages"], reverse=True)[:limit_chats]
        stamps = [r[3] for r in rows if r[3]]
        return MessagingSummary(
            app=app, source=db_path.name, source_sha256=sha256_file(db_path),
            chats=len(chats), messages=len(rows), deleted=deleted,
            first=_ts(min(stamps)) if stamps else "", last=_ts(max(stamps)) if stamps else "",
            top_chats=[{"chat": c["chat"], "name": c["name"], "messages": c["messages"],
                        "last": _ts(c["last"])} for c in top],
            csv_path=str(csv_path), csv_sha256=sha256_file(csv_path),
        )
    finally:
        db.close()
        shutil.rmtree(tmp, ignore_errors=True)
