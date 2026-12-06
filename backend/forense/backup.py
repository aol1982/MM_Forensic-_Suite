# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Apertura de la copia de seguridad de iOS: descifrado (si está cifrada) y reconstrucción
del sistema de archivos lógico en Trabajo/<equipo>/fs/<dominio>/<ruta relativa>.

La copia original en Indicios nunca se modifica; todo se escribe en Trabajo.
"""

import csv
import datetime as dt
import os
import plistlib
import shutil
import sqlite3
from pathlib import Path


class ErrorBackup(Exception):
    pass


def localizar(indicios_equipo):
    """Devuelve la carpeta que contiene Manifest.plist dentro de Indicios/<equipo>/backup."""
    base = Path(indicios_equipo) / "backup"
    if (base / "Manifest.plist").exists():
        return base
    candidatos = [p.parent for p in base.rglob("Manifest.plist")]
    if not candidatos:
        raise ErrorBackup(f"No se encontró ninguna copia (Manifest.plist) en {base}")
    return sorted(candidatos)[0]


def leer_info(dir_backup):
    dir_backup = Path(dir_backup)
    manifest = plistlib.loads((dir_backup / "Manifest.plist").read_bytes())
    info = {}
    if (dir_backup / "Info.plist").exists():
        info = plistlib.loads((dir_backup / "Info.plist").read_bytes())
    lockdown = manifest.get("Lockdown", {})
    return {
        "cifrada": bool(manifest.get("IsEncrypted")),
        "nombre": info.get("Device Name") or lockdown.get("DeviceName"),
        "producto": info.get("Product Type") or lockdown.get("ProductType"),
        "ios": info.get("Product Version") or lockdown.get("ProductVersion"),
        "serie": info.get("Serial Number") or lockdown.get("SerialNumber"),
        "udid": info.get("Unique Identifier") or lockdown.get("UniqueDeviceID"),
        "imei": info.get("IMEI"),
        "imei2": info.get("IMEI 2"),
        "numero": info.get("Phone Number"),
        "fecha_backup": str(info.get("Last Backup Date") or manifest.get("Date") or ""),
        "apps": sorted((manifest.get("Applications") or {}).keys()),
        "apps_instaladas": info.get("Installed Applications", []),
    }


def _meta_mbfile(blob):
    """Metadatos de un archivo a partir del blob NSKeyedArchiver del Manifest.db."""
    try:
        p = plistlib.loads(blob)
        objs = p["$objects"]
        top = objs[p["$top"]["root"].data if hasattr(p["$top"]["root"], "data") else 1]
        return {
            "bytes": top.get("Size"),
            "modificado": top.get("LastModified"),
            "creado": top.get("Birth"),
            "cambio_estado": top.get("LastStatusChange"),
            "clase_proteccion": top.get("ProtectionClass"),
        }
    except Exception:
        return {}


def _ts(v):
    if v is None:
        return ""
    try:
        return dt.datetime.fromtimestamp(int(v), dt.timezone.utc).isoformat()
    except Exception:
        return ""


def reconstruir(dir_backup, destino, clave=None, progreso=None):
    """Descifra/reconstruye la copia en `destino`/fs y escribe `destino`/archivos.csv con el índice.
    Devuelve la ruta de fs."""
    dir_backup, destino = Path(dir_backup), Path(destino)
    fs = destino / "fs"
    if fs.exists():
        shutil.rmtree(fs)
    fs.mkdir(parents=True)
    info = leer_info(dir_backup)
    indice = []

    if info["cifrada"]:
        if not clave:
            raise ErrorBackup("La copia está cifrada: indique la contraseña de la copia (--clave-backup).")
        try:
            from iphone_backup_decrypt import EncryptedBackup
        except ImportError:
            raise ErrorBackup("Falta el módulo iphone_backup_decrypt: pip3 install -r requirements.txt")
        eb = EncryptedBackup(backup_directory=str(dir_backup), passphrase=clave)
        try:
            eb.test_decryption()
        except Exception as e:
            raise ErrorBackup(f"La contraseña de la copia no es correcta o la copia está dañada: {e}")
        eb.save_manifest_file(str(destino / "Manifest_descifrado.db"))

        def cb(*, n, total_files, file_id, relative_path, domain, file_plist, output_filename, **kw):
            indice.append([domain, relative_path, file_id, getattr(file_plist, "filesize", ""),
                           _ts(getattr(file_plist, "mtime", None)), _ts(getattr(file_plist, "created", None))])
            if progreso and n % 200 == 0:
                progreso(n, total_files)
            return True

        eb.extract_files(relative_paths_like="%", domain_like="%", output_folder=str(fs),
                         preserve_folders=True, domain_subfolders=True, filter_callback=cb)
        manifest_db = destino / "Manifest_descifrado.db"
    else:
        manifest_db = dir_backup / "Manifest.db"
        shutil.copy2(manifest_db, destino / "Manifest_copia.db")
        con = sqlite3.connect(f"file:{destino / 'Manifest_copia.db'}?mode=ro", uri=True)
        filas = con.execute("SELECT fileID, domain, relativePath, flags, file FROM Files").fetchall()
        total = len(filas)
        for n, (fid, dom, rel, flags, blob) in enumerate(filas):
            if flags != 1:  # 1 = archivo, 2 = carpeta, 4 = enlace
                continue
            src = dir_backup / fid[:2] / fid
            if not src.exists():
                src = dir_backup / fid
            if not src.exists():
                continue
            dst = fs / dom / rel
            if not str(dst.resolve()).startswith(str(fs.resolve())):
                continue  # ruta maliciosa
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            m = _meta_mbfile(blob) if blob else {}
            mod = m.get("modificado")
            if mod:
                try:
                    os.utime(dst, (mod, mod))
                except Exception:
                    pass
            indice.append([dom, rel, fid, m.get("bytes", ""), _ts(mod), _ts(m.get("creado"))])
            if progreso and n % 200 == 0:
                progreso(n, total)
        con.close()

    with open(destino / "archivos.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["dominio", "ruta", "file_id", "bytes", "modificado_utc", "creado_utc"])
        w.writerows(indice)
    return fs, info, len(indice)


def buscar(fs, dominio, ruta):
    """Ruta en disco de un archivo del backup reconstruido, o None."""
    p = Path(fs) / dominio / ruta
    return p if p.exists() else None


def buscar_dominio_like(fs, prefijo, ruta):
    """Primer dominio que empiece por `prefijo` y contenga `ruta`."""
    fs = Path(fs)
    for d in sorted(fs.glob(prefijo + "*")):
        p = d / ruta
        if p.exists():
            return p
    return None
