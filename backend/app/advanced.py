"""Análisis adicional de la copia descifrada, más allá de los módulos de mvt.

  - Rastros de jailbreak o de instaladores de apps sin firmar de Apple.
  - Permisos de privacidad concedidos a apps que no son de Apple.
  - Inventario de lo extraído (dominios y ficheros).

Son comprobaciones heurísticas: una advertencia pide revisión manual y no
equivale a un compromiso confirmado.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from .backup_reader import BackupReader, BackupReaderError, _open_readonly
from .models import Finding

log = logging.getLogger("engine.advanced")

JAILBREAK_BUNDLES = {
    "com.saurik.Cydia": "Cydia",
    "org.coolstar.SileoStore": "Sileo",
    "xyz.willy.Zebra": "Zebra",
    "science.xnu.undecimus": "unc0ver",
    "in.palera.palera1n": "palera1n",
    "org.coolstar.electra1131": "Electra",
    "com.opa334.TrollStore": "TrollStore",
    "com.opa334.Dopamine": "Dopamine",
    "com.opa334.trollstorehelper": "TrollStore",
    "ai.cydia.Installer": "Installer",
    "com.tigisoftware.Filza": "Filza",
    "com.checkra.checkra1n": "checkra1n",
}
JAILBREAK_PATH_RE = re.compile(r"(Cydia|Sileo|Zebra|palera1n|unc0ver|checkra1n|TrollStore|Dopamine|/var/jb)", re.I)

# Permisos que en iOS no debería tener una app normal.
RISKY_TCC = {
    "kTCCServiceAccessibility": "Accesibilidad (control de la pantalla y lo que se escribe)",
    "kTCCServiceListenEvent": "Monitorizar pulsaciones y eventos",
    "kTCCServiceScreenCapture": "Grabar la pantalla",
    "kTCCServiceSystemPolicyAllFiles": "Acceso a todos los archivos",
}
SENSITIVE_TCC = {
    "kTCCServiceMicrophone": "Micrófono",
    "kTCCServiceCamera": "Cámara",
    "kTCCServiceAddressBook": "Contactos",
    "kTCCServiceCalendar": "Calendario",
    "kTCCServicePhotos": "Fotos",
    "kTCCServiceBluetoothAlways": "Bluetooth",
    "kTCCServiceLiverpool": "Ubicación",
    "kTCCServiceFaceID": "Face ID",
}


def _is_allowed(value: object) -> bool:
    return str(value).strip().lower() in ("allowed", "2", "limited", "3")


def check_jailbreak(reader: BackupReader) -> list[Finding]:
    hits: dict[str, set[str]] = {}
    try:
        from contextlib import closing

        with closing(_open_readonly(reader.manifest)) as conn:
            for (domain,) in conn.execute("SELECT DISTINCT domain FROM Files WHERE domain LIKE 'AppDomain%'"):
                bundle = re.sub(r"^AppDomain(?:Group|Plugin)?-(?:group\.)?", "", domain)
                for known, label in JAILBREAK_BUNDLES.items():
                    if bundle.lower() == known.lower():
                        hits.setdefault(label, set()).add(f"dominio {domain}")
            for domain, rel in conn.execute("SELECT domain, relativePath FROM Files WHERE flags = 1"):
                text = f"{domain}/{rel}"
                m = JAILBREAK_PATH_RE.search(text)
                if m and not domain.startswith("AppDomain-com.apple"):
                    hits.setdefault(m.group(1), set()).add(text[:160])
    except Exception as exc:  # sqlite3.DatabaseError u otros
        log.warning("No se pudo comprobar rastros de jailbreak: %s", exc)
        return []

    if not hits:
        return [Finding(
            severity="clean", category="integrity", title="Sin rastros de jailbreak en la copia",
            detail="No se encontraron apps ni rutas de Cydia, Sileo, palera1n, unc0ver, checkra1n, "
                   "Dopamine ni TrollStore.",
        )]
    return [Finding(
        severity="warning", category="integrity",
        title="Posibles rastros de jailbreak o de instaladores de apps no firmadas",
        detail="Un equipo con jailbreak o con TrollStore pierde protecciones del sistema y puede ejecutar "
               "código que Apple no revisó. Confirma con el propietario si fue intencional.",
        evidence={name: sorted(items)[:10] for name, items in hits.items()},
    )]


def check_tcc(results_dir: Path) -> list[Finding]:
    path = results_dir / "tcc.json"
    if not path.is_file():
        return []
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(records, list):
        return []

    risky: dict[str, set[str]] = {}
    granted: dict[str, set[str]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        client = str(rec.get("client") or "")
        service = str(rec.get("service") or "")
        if not client or client.startswith("com.apple.") or not _is_allowed(rec.get("auth_value")):
            continue
        if service in RISKY_TCC:
            risky.setdefault(RISKY_TCC[service], set()).add(client)
        elif service in SENSITIVE_TCC:
            granted.setdefault(SENSITIVE_TCC[service], set()).add(client)

    findings: list[Finding] = []
    if risky:
        findings.append(Finding(
            severity="warning", category="permissions",
            title="Apps con permisos poco habituales en iOS",
            detail="Estos permisos casi nunca los necesita una app normal en iPhone o iPad. Revisa cada app.",
            evidence={k: sorted(v) for k, v in risky.items()},
        ))
    if granted:
        findings.append(Finding(
            severity="info", category="permissions",
            title="Permisos sensibles concedidos a apps de terceros",
            detail="Lista para revisión manual: cualquier app que no reconozcas o que no necesite ese acceso "
                   "merece atención.",
            evidence={k: sorted(v) for k, v in sorted(granted.items())},
        ))
    return findings


def network_history(reader: BackupReader, out_dir: Path) -> list[Finding]:
    """Historial de uso de red por proceso/app (DataUsage.sqlite). No contiene IP: iOS no las guarda."""
    import csv
    import hashlib
    import sqlite3
    from contextlib import closing
    from datetime import datetime, timedelta, timezone

    hn = timezone(timedelta(hours=-6))
    entry = reader.find("WirelessDomain", "Library/Databases/DataUsage.sqlite") or \
        reader.find("WirelessDomain", "Library/Databases/netusage.sqlite")
    if not entry:
        return [Finding(severity="info", category="backup", title="Sin historial de uso de red en la copia",
                        detail="No se encontró DataUsage.sqlite ni netusage.sqlite.")]
    path = reader.file_path(entry["file_id"], must_exist=False)
    if not path or not path.is_file():
        return []

    def ts(v: float | None) -> str:
        try:
            return datetime.fromtimestamp(float(v) + 978307200, hn).isoformat(timespec="seconds") if v else ""
        except (OverflowError, OSError, ValueError, TypeError):
            return ""

    rows: list[list] = []
    with closing(sqlite3.connect(f"file:{path.as_posix()}?mode=ro&immutable=1", uri=True)) as conn:
        pc = {r[1] for r in conn.execute("PRAGMA table_info(ZPROCESS)")}
        lc = {r[1] for r in conn.execute("PRAGMA table_info(ZLIVEUSAGE)")}
        if "ZPROCNAME" not in pc:
            return [Finding(severity="info", category="backup", title="Historial de red con formato no reconocido",
                            detail="La tabla ZPROCESS no tiene las columnas esperadas.")]
        cols = [c for c in ("ZWIFIIN", "ZWIFIOUT", "ZWWANIN", "ZWWANOUT") if c in lc]
        sums = ", ".join(f"COALESCE(SUM(l.{c}),0)" for c in cols) or "0"
        first = "p.ZFIRSTTIMESTAMP" if "ZFIRSTTIMESTAMP" in pc else "NULL"
        last = "p.ZTIMESTAMP" if "ZTIMESTAMP" in pc else "NULL"
        bundle = "p.ZBUNDLENAME" if "ZBUNDLENAME" in pc else "NULL"
        join = "LEFT JOIN ZLIVEUSAGE l ON l.ZHASPROCESS = p.Z_PK" if cols else ""
        q = f"SELECT p.ZPROCNAME, {bundle}, {first}, {last}, {sums} FROM ZPROCESS p {join} GROUP BY p.Z_PK"
        for r in conn.execute(q):
            vals = list(r[4:]) + [0] * (4 - len(cols))
            wifi = (vals[0] or 0) + (vals[1] or 0) if len(cols) >= 2 else 0
            wwan = (vals[2] or 0) + (vals[3] or 0) if len(cols) >= 4 else 0
            rows.append([r[0] or "", r[1] or "", ts(r[2]), ts(r[3]), int(wifi), int(wwan)])
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "historial_uso_de_red.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["proceso", "app", "primera_vez_UTC-06:00", "ultima_vez_UTC-06:00", "bytes_wifi", "bytes_celular"])
        w.writerows(sorted(rows, key=lambda x: x[4] + x[5], reverse=True))
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    top = sorted(rows, key=lambda x: x[4] + x[5], reverse=True)[:10]
    return [Finding(
        severity="info", category="backup", title=f"Historial de uso de red: {len(rows)} procesos/apps",
        detail="Quién usó la red, cuándo y cuántos bytes por Wi-Fi y datos móviles. iOS no guarda las direcciones IP "
               "de destino en la copia; para verlas hace falta una captura en vivo o el sysdiagnose. "
               f"CSV completo en {csv_path} (SHA-256 {digest}).",
        evidence={"mayor_uso": [f"{r[1] or r[0]}: Wi-Fi {r[4]:,} B, celular {r[5]:,} B (último {r[3]})" for r in top],
                  "csv": str(csv_path), "sha256": digest},
    )]


def analyze_backup(decrypted_dir: Path, results_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        reader = BackupReader(decrypted_dir)
    except BackupReaderError as exc:
        return [Finding(severity="info", category="backup", title="Análisis adicional omitido", detail=str(exc))]

    try:
        stats = reader.stats()
        findings.append(Finding(
            severity="info", category="backup", title="Contenido de la copia analizada",
            detail=f"{stats['files']:,} archivos en {stats['domains']:,} dominios (apps y áreas del sistema).",
            evidence=stats,
        ))
    except Exception as exc:
        log.warning("No se pudo leer el índice de la copia: %s", exc)
    findings += check_jailbreak(reader)
    findings += check_tcc(results_dir)
    try:
        findings += network_history(reader, results_dir.parent)
    except Exception as exc:
        log.warning("No se pudo leer el historial de red: %s", exc)
    return findings
