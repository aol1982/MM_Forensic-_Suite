# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Recorre todas las páginas del visor sobre un caso y marca algunos hallazgos de prueba.

    python3 pruebas/probar_visor.py /ruta/Caso_Prueba
"""

import sqlite3
import sys

from forense.visor.app import crear_app


def main(ruta):
    app = crear_app(ruta)
    c = app.test_client()
    con = sqlite3.connect(f"{ruta}/Resultados/caso.db")
    mk = [r[0] for r in con.execute(
        "select id from artefactos where contenido like 'Ya instal%' or contenido like 'Le dejé%' "
        "or titulo='IMG_0102.JPG' or contenido like 'Claves%' order by fecha")]
    for i, a in enumerate(mk):
        r = c.post("/marcar", json={"id": a, "etiqueta": "Acceso del técnico a dispositivos" if i < 2 else "Ubicación y credenciales",
                                    "nota": "Hallazgo de prueba"})
        assert r.status_code == 200
    conv = con.execute("select conversacion from artefactos where categoria='mensajes' limit 1").fetchone()[0]
    rutas = ["/", "/chats/mensajes", "/chats/whatsapp", f"/chat/mensajes?conv={conv}",
             "/chat/whatsapp?conv=WhatsApp:50488776655@s.whatsapp.net", "/lista/llamadas", "/lista/recuperado",
             "/lista/recuperado?p=2", "/lista/apps", "/lista/contactos", "/lista/fotos", "/lista/notas", "/lista/configuracion",
             "/lista/wifi", "/lista/cuentas", "/lista/navegacion", "/lista/calendario", "/linea",
             "/linea?desde=2026-11-03&hasta=2026-11-06", "/buscar?q=router", "/buscar?q=instal", "/galeria",
             "/galeria?tipo=gps", "/mapa", f"/artefacto/{mk[0]}", "/marcadores", "/informe", "/acta",
             "/lista/mensajes?eliminados=1", "/red", "/red?q=tracksolid", "/lista/red", "/lista/actividad", "/lista/fotos?eliminados=1"]
    fallos = 0
    for r in rutas:
        resp = c.get(r)
        if resp.status_code != 200:
            fallos += 1
        print(resp.status_code, r, len(resp.data))
    print("FALLOS:", fallos)
    return fallos


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1]) else 0)
