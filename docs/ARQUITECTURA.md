# Arquitectura de MM Forensic Suite: comunicación interfaz ↔ motor y privilegios

## Procesos

```
┌──────────────────────────── Computadora del auditor ─────────────────────────────┐
│                                                                                   │
│  ┌──────────────┐   invoke / eventos   ┌────────────────┐                         │
│  │ React (UI)   │◀────────────────────▶│ Tauri (Rust)   │                         │
│  │ WebView      │                      │ proceso nativo │                         │
│  └──────┬───────┘                      └───────┬────────┘                         │
│         │ HTTP + WebSocket                     │ spawn sidecar                    │
│         │ 127.0.0.1:<puerto aleatorio>         │ env FE_TOKEN, stdin abierto      │
│         ▼                                      ▼                                  │
│  ┌──────────────────────────────────────────────────────┐   sin privilegios       │
│  │ forensic-engine (Python, PyInstaller)                │                         │
│  │ FastAPI · pymobiledevice3 · mvt                      │                         │
│  └───────────────┬──────────────────────────┬───────────┘                         │
│                  │ usbmux                   │ HTTP 127.0.0.1:49151                │
│                  ▼                          ▼                                     │
│     usbmuxd / Apple Mobile Device     tunneld (forensic-engine --tunneld)         │
│     Service                            ELEVADO solo para iOS 17+                  │
└──────────────────┬────────────────────────────────┬──────────────────────────────┘
                   │ USB                            │ túnel RemoteXPC (QUIC/TCP)
                   ▼                                ▼
               iPhone / iPad ───────────────────────┘
```

## Secuencia de arranque

1. Tauri genera un token aleatorio de 64 caracteres.
2. Lanza `binaries/forensic-engine-<target-triple>` con `--parent-watch` y `FE_TOKEN` en el entorno (no como argumento, para que no aparezca en `ps`).
3. El motor abre un socket en `127.0.0.1:0`; el sistema asigna un puerto libre y así no hay conflictos.
4. El motor escribe en stdout: `FORENSIC_ENGINE_READY {"port":51234,"token":"…","version":"0.1.0"}`. Los logs van a stderr para no mezclarse.
5. Rust lee esa línea, guarda puerto y token, y emite `engine://ready`.
6. React llama a `engine_status`, comprueba `/api/health` y abre `ws://127.0.0.1:<puerto>/ws?token=…`.
7. Al cerrar la ventana, Rust mata el sidecar. Si Rust se cae, el motor detecta el cierre de stdin y termina solo; así no quedan procesos huérfanos con acceso al dispositivo.

## Seguridad del canal local

- Solo escucha en `127.0.0.1`, nunca en `0.0.0.0`.
- Puerto aleatorio por sesión.
- Token obligatorio en cada petición (`Authorization: Bearer`) y en el WebSocket (query `token`, porque los navegadores no permiten cabeceras en WS). Se compara en tiempo constante.
- CORS limitado a los orígenes de Tauri (`tauri://localhost`, `http(s)://tauri.localhost`) y al servidor de Vite en desarrollo.
- CSP de la ventana: `connect-src` permite solo `127.0.0.1`.
- El sidecar se lanza desde Rust; la capacidad `shell` **no** se expone a JavaScript.

### Visor del caso (`backend/forense/visor`)

El visor se abre en el navegador del sistema, en `127.0.0.1` y en un puerto aleatorio, y muestra todo el contenido del caso. Por eso tiene sus propias protecciones:

- Cada visor tiene un token aleatorio. Llega una sola vez en la URL que abre la suite y se cambia por una cookie `HttpOnly` y `SameSite=Strict`; la dirección queda sin el token.
- Sin esa cookie, toda petición recibe 403.
- Solo acepta los nombres de servidor `127.0.0.1`, `localhost` y `::1`. Así se bloquea el ataque de *DNS rebinding*, con el que una página externa podría leer el caso.
- Los marcadores del perito (`POST /marcar`) solo se aceptan como JSON y desde la propia página del visor, nunca desde otro sitio.
- Los archivos se entregan solo si están dentro de la carpeta del caso: la ruta se compara por componentes (`is_relative_to`), no por el inicio del texto, para no servir una carpeta hermana como `Caso10` desde `Caso1`.

## Privilegios y túnel RemoteXPC (iOS / iPadOS 17+)

Desde iOS 17, Apple traslada los servicios de desarrollador y parte de los de diagnóstico a RemoteXPC sobre una interfaz de red virtual (utun/TUN/Wintun). Crear esa interfaz requiere privilegios de administrador.

Principio: **mínimo privilegio**. La interfaz y el motor corren como usuario normal; solo un proceso auxiliar, `tunneld`, se eleva bajo demanda cuando el usuario pulsa «Iniciar túnel».

| SO | Mecanismo | Diálogo que ve el usuario |
|---|---|---|
| macOS | `osascript -e 'do shell script "…" with administrator privileges'` | Contraseña / Touch ID del sistema |
| Linux | `pkexec <motor> --tunneld` (polkit) | Diálogo de autenticación del escritorio |
| Windows | `Start-Process -Verb RunAs` (PowerShell) | UAC |

El auxiliar es el mismo binario del motor en modo `--tunneld`, que ejecuta `pymobiledevice3 remote tunneld` en `127.0.0.1:49151`. pymobiledevice3 descubre los túneles consultando ese puerto, así que el motor sin privilegios puede usarlos sin elevarse.

Para producción conviene endurecerlo así:

- **macOS**: sustituir `osascript` por un *privileged helper* con `SMAppService` (macOS 13+), firmado con la misma Team ID, para que el usuario autorice una sola vez.
- **Linux**: instalar una política polkit propia (`/usr/share/polkit-1/actions/com.iosinfoextrac.tunneld.policy`) que limite la acción al binario empaquetado.
- **Windows**: registrar `tunneld` como servicio de Windows en el instalador MSI/NSIS, que ya corre elevado, para que el UAC aparezca una sola vez al instalar.

## Estados de confianza del dispositivo

| `trust_state` | Significado | Acción en la interfaz |
|---|---|---|
| `not_paired` | No se ha pedido emparejar | Botón «Solicitar confianza» |
| `locked` | Equipo bloqueado con código | Paso 1 del asistente |
| `pending_trust` | Diálogo «¿Confiar?» en pantalla | Paso 2; se consulta cada 2 s |
| `denied` | Se tocó «No confiar» | Instrucciones para restablecer y reintentar |
| `trusted` | Emparejado | Habilita escaneo y extracción |
| `error` | Fallo de comunicación | Muestra el error |

## Drivers por plataforma

- **macOS**: `usbmuxd` es parte del sistema (`/var/run/usbmuxd`).
- **Linux**: el daemon `usbmuxd` lo activa udev al conectar el equipo; se comprueban el socket, `systemctl is-active usbmuxd`, `idevice_id` y las reglas udev.
- **Windows**: se consulta el servicio `Apple Mobile Device Service` (`sc query`) y el puerto TCP 27015. Si falta, la interfaz muestra cómo instalar Apple Mobile Device Support.

## Orquestador de módulos (`backend/app/suite.py`)

`POST /api/devices/{udid}/suite` recibe la lista de módulos y los datos del caso, y `SuitePipeline` los ejecuta **siempre en el orden del catálogo** (auditoría → adquisición → sysdiagnose → procesamiento → registro unificado → MVT → CERT-UE → red en vivo → verificación → informe), sin importar el orden en que se marquen. Cada módulo:

- anota inicio y fin en la bitácora encadenada del caso (`forense.caso.Caso.log`);
- emite `scan_progress` por WebSocket con un progreso ponderado por la duración típica del módulo;
- convierte sus resultados en `Finding` del mismo modelo que el escaneo rápido, para que la interfaz los muestre igual.

Los módulos de terceros se ejecutan como subprocesos del mismo binario congelado:

| Módulo | Invocación |
|---|---|
| pymobiledevice3 | `forensic-engine _pmd …` |
| Kit CERT-UE | `forensic-engine --saf -c <id> create/parse/analyse …` con `SYSDIAGNOSE_CASES_PATH` en `Trabajo/` |
| MVT | `forensic-engine --mvt-ios download-iocs` y `check-backup`, sobre una copia sin cifrar armada con enlaces duros (o la original si no está cifrada) |
| Mandiant | `unifiedlog_iterator` (binario externo de Tauri, junto a `forensic-engine`; `MMFS_UNIFIEDLOG` para otra ruta) |

Si no hay equipo conectado, el udid `sin-equipo` permite ejecutar solo los módulos que no lo necesitan.
