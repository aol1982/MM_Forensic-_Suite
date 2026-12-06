# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Captura en vivo del tráfico de red del iPhone por cable (servicio pcapd de iOS).

iOS entrega cada paquete con el nombre y el PID del proceso que lo envía o recibe, así que se sabe
qué app hizo cada conexión. Captura Wi-Fi y datos móviles mientras el equipo está conectado a la Mac.
No necesita instalar nada en el teléfono ni evadir su seguridad: requiere la confianza del equipo
(«Confiar en este ordenador»), que da el titular.

El archivo resultante es pcapng estándar (se abre también en Wireshark) y queda en
Indicios/<equipo>/red/ con su MD5 y SHA-256 agregados a hashes.csv.
"""

import signal
import subprocess
import time

from .adquisicion_ios import PMD, ErrorAdquisicion
from .caso import ahora


def capturar(caso, equipo, minutos, udid=None, proceso=None):
    rdir = caso.indicios(equipo) / "red"
    rdir.mkdir(parents=True, exist_ok=True)
    u0, l0 = ahora()
    salida = rdir / f"captura_{l0.strftime('%Y%m%d_%H%M%S')}.pcapng"
    cmd = PMD + ["pcap", "--out", str(salida)]
    if udid:
        cmd += ["--udid", udid]
    if proceso:
        cmd += ["--process", proceso]
    caso.log("Inicio de captura de red", equipo=equipo, archivo=salida.name, minutos=minutos,
             comando=" ".join(cmd[2:]))
    print(f"Capturando el tráfico del equipo por {minutos} min → {salida.name}")
    print("Mantenga el equipo conectado y desbloqueado. Ctrl+C termina antes de tiempo.")
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    except FileNotFoundError:
        raise ErrorAdquisicion("No se encontró pymobiledevice3")
    fin = time.time() + minutos * 60
    interrumpido = False
    try:
        while time.time() < fin:
            if p.poll() is not None:
                break
            restante = int(fin - time.time())
            print(f"  {restante // 60:02d}:{restante % 60:02d} restantes · "
                  f"{salida.stat().st_size / 1e6 if salida.exists() else 0:.1f} MB capturados", end="\r", flush=True)
            time.sleep(5)
    except KeyboardInterrupt:
        interrumpido = True
    print()
    if p.poll() is None:
        p.send_signal(signal.SIGINT)  # cierra el archivo correctamente
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.terminate()
            p.wait(timeout=10)
    err = (p.stderr.read() if p.stderr else "") or ""
    u1, l1 = ahora()
    if not salida.exists() or salida.stat().st_size == 0:
        caso.log("Captura de red fallida", equipo=equipo, error=err[-800:])
        raise ErrorAdquisicion(f"No se capturó tráfico. {err.strip()[-800:]}")
    md5, sha = caso.agregar_hash(equipo, salida)
    reg = {"archivo": salida.name, "inicio_local": l0.strftime("%d/%m/%Y %H:%M:%S"),
           "fin_local": l1.strftime("%d/%m/%Y %H:%M:%S"), "inicio_utc": u0.isoformat(), "fin_utc": u1.isoformat(),
           "bytes": salida.stat().st_size, "md5": md5, "sha256": sha, "interrumpida": interrumpido}
    caso.datos["equipos"].setdefault(equipo, {}).setdefault("capturas_red", []).append(reg)
    caso.guardar()
    caso.log("Fin de captura de red", equipo=equipo, archivo=salida.name, bytes=reg["bytes"], sha256=sha)
    return reg
