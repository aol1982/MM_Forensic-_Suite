# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Línea de comandos de ForenseApple.

  python3 -m forense nuevo-caso   CARPETA --numero N --perito "..." --titular "..." --autorizacion "..."
  python3 -m forense gui                              (panel gráfico; es lo que abre el acceso directo)
  python3 -m forense equipos                          (lista los iPhone conectados)
  python3 -m forense adquirir     CARPETA --equipo iPhone1 [--sysdiagnose] [--restaurar-cifrado]
  python3 -m forense importar     CARPETA --equipo iPhone1 --copia RUTA_COPIA_FINDER
  python3 -m forense procesar     CARPETA --equipo iPhone1
  python3 -m forense visor        CARPETA
  python3 -m forense verificar    CARPETA --equipo iPhone1
"""

import argparse
import getpass
import os
import sys

from . import __version__, COPYRIGHT


def _clave(args, confirmar=False):
    if getattr(args, "clave_backup", None):
        return args.clave_backup
    if os.environ.get("FORENSE_CLAVE"):  # la consola gráfica la entrega por entorno, no por la línea de comandos
        return os.environ["FORENSE_CLAVE"]
    c = getpass.getpass("Contraseña de la copia cifrada: ")
    if confirmar:
        if c != getpass.getpass("Repítala: "):
            sys.exit("Las contraseñas no coinciden.")
    return c


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["_pmd"]:  # puente interno hacia pymobiledevice3 (ejecutable independiente)
        from pymobiledevice3.__main__ import main as pmd
        sys.argv = ["pymobiledevice3"] + argv[1:]
        return pmd()
    if not argv or argv[:1] in (["menu"], ["gui"]):
        sys.exit("La interfaz gráfica es MM Forensic Suite. Use los subcomandos (forense --help) para la línea de comandos.")
    p = argparse.ArgumentParser(prog="forense", description=f"MM Forensic Suite {__version__} (módulo forense): extracción y análisis de iPhone/iPad",
                                epilog=f"{COPYRIGHT} Uso exclusivo del titular (ver LICENCIA.txt).")
    p.add_argument("--version", action="version", version=f"MM Forensic Suite {__version__} · {COPYRIGHT}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("nuevo-caso", help="Crea la carpeta del caso")
    s.add_argument("carpeta")
    s.add_argument("--numero", required=True)
    s.add_argument("--perito", required=True)
    s.add_argument("--titular", required=True, help="Titular del equipo que autoriza")
    s.add_argument("--autorizacion", required=True, help="Documento o referencia de la autorización")
    s.add_argument("--descripcion", default="")

    sub.add_parser("equipos", help="Lista los equipos conectados por cable")

    s = sub.add_parser("adquirir", help="Extrae un iPhone/iPad conectado")
    s.add_argument("carpeta")
    s.add_argument("--equipo", required=True, help="Nombre corto del equipo en el caso, p. ej. iPhone_Ana")
    s.add_argument("--udid", help="Si hay varios equipos conectados")
    s.add_argument("--clave-backup", help="Contraseña de la copia cifrada (si no se indica, se pide)")
    s.add_argument("--sin-multimedia", action="store_true")
    s.add_argument("--sin-fallos", action="store_true")
    s.add_argument("--sysdiagnose", action="store_true", help="Incluye sysdiagnose (se dispara con los botones)")
    s.add_argument("--restaurar-cifrado", action="store_true",
                   help="Si el perito activó el cifrado, lo desactiva al terminar para devolver el equipo como estaba")

    s = sub.add_parser("sysdiagnose", help="Repite solo el sysdiagnose de un equipo ya extraído")
    s.add_argument("carpeta")
    s.add_argument("--equipo", required=True)
    s.add_argument("--udid")
    s.add_argument("--minutos", type=float, default=20, help="Tiempo máximo de espera (por defecto 20)")

    s = sub.add_parser("capturar-red", help="Registra en vivo las conexiones entrantes y salientes del equipo")
    s.add_argument("carpeta")
    s.add_argument("--equipo", required=True)
    s.add_argument("--minutos", type=float, default=30, help="Duración de la captura (por defecto 30)")
    s.add_argument("--udid")
    s.add_argument("--proceso", help="Solo el tráfico de un proceso (nombre o PID)")

    s = sub.add_parser("importar", help="Importa una copia hecha con Finder/iTunes")
    s.add_argument("carpeta")
    s.add_argument("--equipo", required=True)
    s.add_argument("--copia", required=True)

    s = sub.add_parser("procesar", help="Descifra la copia y analiza los artefactos")
    s.add_argument("carpeta")
    s.add_argument("--equipo", required=True)
    s.add_argument("--clave-backup")
    s.add_argument("--sin-recuperacion", action="store_true", help="No busca registros borrados")
    s.add_argument("--solo-red", action="store_true", help="Solo analiza las capturas de red (sin copia)")
    s.add_argument("--reusar-copia", action="store_true",
                   help="Usa la copia ya descifrada en Trabajo (no pide la contraseña ni vuelve a descifrar)")

    s = sub.add_parser("visor", help="Abre el visor en el navegador")
    s.add_argument("carpeta")
    s.add_argument("--puerto", type=int, default=5050)
    s.add_argument("--no-abrir", action="store_true")

    s = sub.add_parser("verificar", help="Verifica los hashes de los indicios y la bitácora")
    s.add_argument("carpeta")
    s.add_argument("--equipo", required=True)

    s = sub.add_parser("dictamen", help="Redacta el dictamen o el informe con el flujo de n8n y genera el Word con el membrete")
    s.add_argument("carpeta")
    s.add_argument("--codigo", help="Código del caso en el flujo de dictámenes (p. ej. 2026-012). Sin él, los datos del juzgado quedan [COMPLETAR]")
    s.add_argument("--tipo", choices=["dictamen", "informe"], default="dictamen")
    s.add_argument("--sin-verificar", action="store_true", help="No recalcula las huellas de los indicios (más rápido)")
    s.add_argument("--respuesta", help="Regenera el Word desde una respuesta de n8n ya guardada (sin conexión)")

    a = p.parse_args(argv)
    from .caso import Caso

    if a.cmd == "nuevo-caso":
        c = Caso.crear(a.carpeta, a.numero, a.perito, a.titular, a.autorizacion, a.descripcion)
        print(f"Caso creado en {c.raiz}")
    elif a.cmd == "equipos":
        from .adquisicion_ios import listar_equipos, ErrorAdquisicion
        try:
            eqs = listar_equipos()
        except ErrorAdquisicion as e:
            sys.exit(f"No se pudo consultar los equipos: {e}")
        if not eqs:
            print("No hay equipos conectados (revise el cable y que el equipo esté desbloqueado).")
        for e in eqs:
            print(f"- {e.get('DeviceName', '')}  {e.get('ProductType', '')}  iOS {e.get('ProductVersion', '')}  "
                  f"UDID {e.get('UniqueDeviceID') or e.get('Identifier', '')}  {e.get('ConnectionType', '')}")
    elif a.cmd == "adquirir":
        from .adquisicion_ios import adquirir, ErrorAdquisicion
        c = Caso(a.carpeta)
        clave = _clave(a, confirmar=True)
        try:
            reg = adquirir(c, a.equipo, clave, multimedia=not a.sin_multimedia, fallos=not a.sin_fallos,
                           sysdiagnose=a.sysdiagnose, restaurar_cifrado=a.restaurar_cifrado, udid=a.udid)
        except ErrorAdquisicion as e:
            c.log("Adquisición interrumpida", equipo=a.equipo, error=str(e))
            sys.exit(f"ERROR: {e}")
        print("Adquisición terminada:", "; ".join(reg["pasos"]))
        print(f"SHA-256 de hashes.csv: {c.datos['equipos'][a.equipo]['hashes']['hashes_csv_sha256']}")
        print("Guarde la contraseña de la copia: se necesita para procesarla.")
    elif a.cmd == "sysdiagnose":
        from .adquisicion_ios import solo_sysdiagnose
        c = Caso(a.carpeta)
        ok, nuevos = solo_sysdiagnose(c, a.equipo, udid=a.udid, minutos=a.minutos)
        if not ok:
            sys.exit("No se obtuvo el sysdiagnose. Revise que el equipo siga conectado y desbloqueado, y repita.")
        print("Sysdiagnose obtenido:", ", ".join(nuevos))
        print(f"SHA-256 de hashes.csv: {c.datos['equipos'][a.equipo]['hashes']['hashes_csv_sha256']}")
    elif a.cmd == "capturar-red":
        from .captura_red import capturar
        from .adquisicion_ios import ErrorAdquisicion
        c = Caso(a.carpeta)
        try:
            reg = capturar(c, a.equipo, a.minutos, udid=a.udid, proceso=a.proceso)
        except ErrorAdquisicion as e:
            sys.exit(f"ERROR: {e}")
        print(f"Captura guardada: {reg['archivo']} ({reg['bytes'] / 1e6:.1f} MB)")
        print(f"SHA-256: {reg['sha256']}")
        print("Ejecute «procesar» para analizar las conexiones (o «procesar --solo-red» si ya procesó la copia).")
    elif a.cmd == "importar":
        from .adquisicion_ios import importar_backup
        c = Caso(a.carpeta)
        importar_backup(c, a.equipo, a.copia)
        print("Copia importada y hasheada.")
    elif a.cmd == "procesar":
        from .procesador import procesar, procesar_red
        from .backup import localizar, leer_info
        c = Caso(a.carpeta)
        if a.solo_red:
            r = procesar_red(c, a.equipo)
        else:
            info = leer_info(localizar(c.indicios(a.equipo)))
            reusar = a.reusar_copia and (c.trabajo(a.equipo) / "fs").is_dir()
            clave = _clave(a) if info["cifrada"] and not reusar else None
            r = procesar(c, a.equipo, clave, recuperar=not a.sin_recuperacion, reusar=reusar)
        print("\nResumen:")
        for k, v in r.items():
            print(f"  {k}: {v}")
        print(f"\nAbra el visor con:  python3 -m forense visor \"{c.raiz}\"")
    elif a.cmd == "visor":
        from .visor.app import ejecutar
        ejecutar(a.carpeta, a.puerto, abrir=not a.no_abrir)
    elif a.cmd == "dictamen":
        from .dictamen import generar
        c = Caso(a.carpeta)
        try:
            r = generar(c, a.codigo, a.tipo, respuesta_json=a.respuesta, verificar=not a.sin_verificar)
        except RuntimeError as e:
            sys.exit(f"ERROR: {e}")
        k = r["respuesta"].get("contadores", {})
        print(f"\nDocumento: {r['docx']}")
        if r["pdf"]:
            print(f"PDF:       {r['pdf']}")
        print(f"Por completar: {k.get('completar', 0)} · Por revisar: {k.get('revisar', 0)} (resaltados en amarillo)")
        for x in r["respuesta"].get("pendientes", []):
            print("  Pendiente:", x)
    elif a.cmd == "verificar":
        c = Caso(a.carpeta)
        r = c.verificar_hashes(a.equipo)
        ok, n = c.verificar_bitacora()
        if r is None:
            print("No hay hashes.csv para ese equipo.")
        else:
            print(f"Archivos correctos: {r['correctos']}  alterados: {len(r['alterados'])}  faltantes: {len(r['faltantes'])}")
            for x in r["alterados"]:
                print("  ALTERADO:", x)
            for x in r["faltantes"]:
                print("  FALTA:", x)
        print(f"Bitácora: {'íntegra' if ok else 'ALTERADA en la línea ' + str(n)} ({n} registros)")


if __name__ == "__main__":
    main()
