# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Analizadores de artefactos de iOS. Para Android se agregará un paquete hermano con la misma interfaz:
cada analizador recibe un Contexto y escribe artefactos normalizados en la base del caso."""

from . import mensajes, whatsapp, llamadas_contactos, fotos, otros, recuperacion, actividad, red, sysdiag

ANALIZADORES = [
    ("Mensajes (iMessage/SMS)", mensajes.analizar),
    ("WhatsApp", whatsapp.analizar),
    ("Llamadas", llamadas_contactos.analizar_llamadas),
    ("Contactos", llamadas_contactos.analizar_contactos),
    ("Fotos y videos", fotos.analizar),
    ("Navegación Safari", otros.analizar_safari),
    ("Notas", otros.analizar_notas),
    ("Calendario", otros.analizar_calendario),
    ("Cuentas", otros.analizar_cuentas),
    ("Redes Wi-Fi", otros.analizar_wifi),
    ("Registros de fallos", actividad.analizar_fallos),
    ("Reinicios (shutdown.log)", actividad.analizar_shutdown),
    ("Uso de datos por app", red.analizar_uso_datos),
    ("Capturas de red", red.analizar_capturas),
    ("Conexiones en registros del sistema", red.analizar_logs_sysdiagnose),
    ("Permisos de privacidad (TCC)", sysdiag.analizar_tcc),
    ("PowerLog: uso de apps, ubicación, cámara y bloqueo", sysdiag.analizar_powerlog),
    ("Redes Wi-Fi (sysdiagnose)", sysdiag.analizar_wifi_sysdiagnose),
    ("Procesos en ejecución (ps.txt)", sysdiag.analizar_procesos),
]
