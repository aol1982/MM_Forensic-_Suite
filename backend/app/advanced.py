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
    return findings
