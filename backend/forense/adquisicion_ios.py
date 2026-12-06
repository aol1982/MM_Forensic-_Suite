# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Adquisición de iPhone/iPad por cable con pymobiledevice3 (macOS).

Requisitos: el equipo desbloqueado con el código que entrega el titular, conectado por cable,
y la confianza aceptada en el equipo ("Confiar en este ordenador"). Nada de esto evade la
seguridad del equipo: todo lo hace el propio iOS a petición del titular.

Pasos:
  1. Datos del equipo (lockdown), apps instaladas y perfiles de configuración/MDM.
  2. Copia de seguridad completa y CIFRADA (el cifrado hace que iOS incluya llavero,
     Salud, historial de Safari, contraseñas Wi-Fi y más datos que en una copia sin cifrar).
  3. Multimedia por AFC (DCIM, descargas, grabaciones).
  4. Registros de fallos (crash reports), útiles para detectar spyware.
  5. Sysdiagnose (opcional; se dispara manualmente en el equipo).
  6. Hashes MD5/SHA-256 de todo lo extraído.
"""

import json
import shlex
import subprocess
import sys
import time
from pathlib import Path

from .caso import ahora

# En el ejecutable independiente (PyInstaller) pymobiledevice3 se invoca a través del propio ejecutable.
PMD = [sys.executable, "_pmd"] if getattr(sys, "frozen", False) else [sys.executable, "-m", "pymobiledevice3"]
MEDIOS_AFC = ["DCIM", "Downloads", "Recordings", "Books"]


class ErrorAdquisicion(Exception):
    pass


def _ejecutar(caso, equipo, nombre, args, ocultar=None, timeout=None, salida_json=False, permitir_error=False):
    """Ejecuta un comando de pymobiledevice3, guarda su salida y lo anota en la bitácora."""
    cmd = PMD + args
    visible = " ".join(shlex.quote(a if a != ocultar else "********") for a in cmd[2:])
    dir_cmd = caso.indicios(equipo) / "info" / "comandos"
    dir_cmd.mkdir(parents=True, exist_ok=True)
    u0, _ = ahora()
    t0 = time.time()
    print(f"  → {visible}")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise ErrorAdquisicion("No se encontró pymobiledevice3. Instálelo con: pip3 install -r requirements.txt")
    except subprocess.TimeoutExpired:
        raise ErrorAdquisicion(f"El comando «{nombre}» excedió el tiempo máximo")
    dur = round(time.time() - t0, 1)
    (dir_cmd / f"{nombre}.txt").write_text(
        f"$ {visible}\n# inicio UTC: {u0.isoformat()}  duración: {dur} s  código: {r.returncode}\n\n"
        f"--- stdout ---\n{r.stdout}\n--- stderr ---\n{r.stderr}\n", encoding="utf-8")
    caso.log(f"Comando: {nombre}", equipo=equipo, comando=visible, codigo=r.returncode, segundos=dur)
    if r.returncode != 0 and not permitir_error:
        raise ErrorAdquisicion(f"Falló «{nombre}» (código {r.returncode}):\n{r.stderr.strip()[-1500:]}")
    if salida_json:
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return None
    return r


def listar_equipos():
    r = subprocess.run(PMD + ["usbmux", "list"], capture_output=True, text=True)
    if r.returncode != 0:
        raise ErrorAdquisicion(r.stderr.strip() or "No se pudo consultar usbmux")
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return []


def adquirir(caso, equipo, clave_backup, multimedia=True, fallos=True, sysdiagnose=False,
             restaurar_cifrado=False, udid=None):
    """Adquisición completa. `clave_backup` es la contraseña de la copia cifrada:
    si el equipo no tiene cifrado activo, se activa con esta clave; si ya lo tiene,
    debe ser la clave que el titular configuró."""
    base = caso.indicios(equipo)
    info_dir = base / "info"
    info_dir.mkdir(parents=True, exist_ok=True)
    sel = ["--udid", udid] if udid else []
    u_ini, l_ini = ahora()
    reg = {"inicio_utc": u_ini.isoformat(), "inicio_local": l_ini.strftime("%d/%m/%Y %H:%M:%S"), "pasos": []}
    caso.log("Inicio de adquisición iOS", equipo=equipo)

    # 1. Datos del equipo
    print("1/6 Datos del equipo (acepte «Confiar» en el equipo si lo solicita)…")
    info = _ejecutar(caso, equipo, "lockdown_info", ["lockdown", "info"] + sel, salida_json=True)
    if not info:
        raise ErrorAdquisicion("No se obtuvieron los datos del equipo. ¿Está desbloqueado y con la confianza aceptada?")
    (info_dir / "lockdown_info.json").write_text(json.dumps(info, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    resumen = {k: info.get(k) for k in ("DeviceName", "ProductType", "ProductVersion", "BuildVersion", "SerialNumber",
                                        "UniqueDeviceID", "InternationalMobileEquipmentIdentity",
                                        "InternationalMobileEquipmentIdentity2", "PhoneNumber", "ModelNumber",
                                        "WiFiAddress", "BluetoothAddress", "TimeZone")}
    reg["equipo"] = resumen
    reg["pasos"].append("Datos del equipo")

    apps = _ejecutar(caso, equipo, "apps_list", ["apps", "list"] + sel, salida_json=True, permitir_error=True)
    if apps is not None:
        (info_dir / "apps.json").write_text(json.dumps(apps, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        reg["pasos"].append(f"Lista de aplicaciones ({len(apps)})")
    perf = _ejecutar(caso, equipo, "profile_list", ["profile", "list"] + sel, salida_json=True, permitir_error=True)
    if perf is not None:
        (info_dir / "perfiles.json").write_text(json.dumps(perf, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        reg["pasos"].append("Perfiles de configuración y MDM")

    # 2. Copia cifrada
    print("2/6 Copia de seguridad cifrada (el equipo pedirá el código de desbloqueo)…")
    bdir = base / "backup"
    bdir.mkdir(exist_ok=True)
    estado = _ejecutar(caso, equipo, "backup_cifrado_estado", ["backup2", "encryption", "--backup-directory", str(bdir)] + sel)
    activado_por_perito = False
    if estado.stdout.strip().lower().startswith("off"):
        _ejecutar(caso, equipo, "backup_cifrado_activar",
                  ["backup2", "encryption", "--backup-directory", str(bdir), "on", clave_backup] + sel, ocultar=clave_backup)
        activado_por_perito = True
        caso.log("Cifrado de copia activado por el perito", equipo=equipo)
    else:
        caso.log("El equipo ya tenía el cifrado de copia activo; se usa la clave del titular", equipo=equipo)
    _ejecutar(caso, equipo, "backup_completo", ["backup2", "backup", "--full", str(bdir)] + sel, timeout=None)
    reg["pasos"].append("Copia de seguridad completa y cifrada")
    reg["cifrado_activado_por_perito"] = activado_por_perito

    # 3. Multimedia
    if multimedia:
        print("3/6 Multimedia por AFC…")
        mdir = base / "multimedia"
        mdir.mkdir(exist_ok=True)
        for m in MEDIOS_AFC:
            _ejecutar(caso, equipo, f"afc_{m}", ["afc", "pull", m, str(mdir / m), "--ignore-errors"] + sel, permitir_error=True)
        reg["pasos"].append("Multimedia (" + ", ".join(MEDIOS_AFC) + ")")

    # 4. Fallos
    if fallos:
        print("4/6 Registros de fallos…")
        fdir = base / "fallos"
        fdir.mkdir(exist_ok=True)
        _ejecutar(caso, equipo, "crash_pull", ["crash", "pull", str(fdir)] + sel, permitir_error=True)
        reg["pasos"].append("Registros de fallos")

    # 5. Sysdiagnose
    if sysdiagnose:
        print("5/6 Sysdiagnose: mantenga presionados a la vez ambos botones de volumen y el lateral "
              "por 1–1.5 s; el equipo vibrará. La generación tarda unos 10 minutos.")
        sdir = base / "sysdiagnose"
        sdir.mkdir(exist_ok=True)
        _ejecutar(caso, equipo, "sysdiagnose", ["crash", "sysdiagnose", str(sdir), "--timeout", "1800"] + sel,
                  permitir_error=True)
        reg["pasos"].append("Sysdiagnose")

    if restaurar_cifrado and activado_por_perito:
        _ejecutar(caso, equipo, "backup_cifrado_desactivar",
                  ["backup2", "encryption", "--backup-directory", str(bdir), "off", clave_backup] + sel,
                  ocultar=clave_backup, permitir_error=True)
        reg["pasos"].append("Cifrado de copia devuelto a su estado original (desactivado)")

    # 6. Hashes
    print("6/6 Calculando MD5 y SHA-256 de lo extraído…")
    caso.calcular_hashes(equipo)
    u_fin, l_fin = ahora()
    reg["fin_utc"] = u_fin.isoformat()
    reg["fin_local"] = l_fin.strftime("%d/%m/%Y %H:%M:%S")
    caso.datos["equipos"].setdefault(equipo, {})["adquisicion"] = reg
    caso.guardar()
    caso.log("Fin de adquisición iOS", equipo=equipo)
    return reg


def solo_sysdiagnose(caso, equipo, udid=None, minutos=20):
    """Repite únicamente el sysdiagnose de un equipo ya extraído (por ejemplo, si no se presionaron
    los botones a tiempo). No toca la copia ni la multimedia; al terminar recalcula los hashes."""
    sel = ["--udid", udid] if udid else []
    sdir = caso.indicios(equipo) / "sysdiagnose"
    sdir.mkdir(parents=True, exist_ok=True)
    previos = {p.name for p in sdir.iterdir()}
    n = 1 + sum(1 for p in (caso.indicios(equipo) / "info" / "comandos").glob("sysdiagnose_reintento*"))
    nombre = f"sysdiagnose_reintento_{n}"
    caso.log("Reintento de sysdiagnose", equipo=equipo, intento=n)
    print("Sysdiagnose: mantenga presionados a la vez AMBOS botones de volumen y el botón superior "
          "por 1 a 1.5 s; el equipo vibrará. La generación tarda unos 10 minutos.")
    r = _ejecutar(caso, equipo, nombre, ["crash", "sysdiagnose", str(sdir), "--timeout", str(int(minutos * 60))] + sel,
                  permitir_error=True)
    nuevos = sorted(p.name for p in sdir.iterdir() if p.name not in previos)
    ok = r.returncode == 0 and bool(nuevos)
    caso.log("Resultado del reintento de sysdiagnose", equipo=equipo, correcto=ok, archivos=nuevos)
    if ok:
        print("Calculando MD5 y SHA-256…")
        caso.calcular_hashes(equipo)
        adq = caso.datos["equipos"].setdefault(equipo, {}).setdefault("adquisicion", {"pasos": []})
        adq.setdefault("pasos", []).append(f"Sysdiagnose (reintento {n})")
        caso.guardar()
    return ok, nuevos


def importar_backup(caso, equipo, origen):
    """Para una copia ya hecha con Finder/iTunes: la copia a Indicios y calcula hashes."""
    import shutil
    origen = Path(origen)
    if not (origen / "Manifest.plist").exists():
        raise ErrorAdquisicion("La carpeta no contiene Manifest.plist: no parece una copia de iPhone")
    destino = caso.indicios(equipo) / "backup" / origen.name
    if destino.exists():
        raise ErrorAdquisicion(f"Ya existe {destino}")
    caso.log("Importación de copia existente", equipo=equipo, origen=str(origen))
    shutil.copytree(origen, destino)
    u, l = ahora()
    caso.datos["equipos"].setdefault(equipo, {})["adquisicion"] = {
        "inicio_utc": u.isoformat(), "inicio_local": l.strftime("%d/%m/%Y %H:%M:%S"),
        "pasos": [f"Importación de copia existente desde {origen}"], "importada": True}
    caso.guardar()
    caso.calcular_hashes(equipo)
