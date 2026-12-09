# iOS Info Extrac

Aplicación de escritorio para **macOS, Linux y Windows** que realiza auditorías forenses locales de **iPhone (iOS)** e **iPad (iPadOS)** en busca de indicadores de compromiso (spyware tipo Pegasus, stalkerware, perfiles y certificados no autorizados).

> Uso exclusivo con **autorización expresa del propietario** del dispositivo.

| Capa | Tecnología |
|---|---|
| Interfaz | Tauri v2 · React 18 · TypeScript · Tailwind CSS v4 |
| Motor forense | Python 3.11+ · FastAPI · WebSockets · empaquetado con PyInstaller como *sidecar* |
| iOS / iPadOS | `pymobiledevice3` (USB, lockdown, RemoteXPC) · `mvt` (Mobile Verification Toolkit) |

## Estructura

```
.
├── backend/                     Motor forense (Python)
│   ├── main.py                  API HTTP + WebSocket, arranque del sidecar
│   ├── app/
│   │   ├── device_scanner.py    Detección USB, identificación iPhone/iPad, emparejamiento
│   │   ├── host_env.py          Verificación del SO anfitrión (usbmuxd / Apple Mobile Device Support)
│   │   ├── elevation.py         Túnel RemoteXPC (iOS 17+) con elevación por plataforma
│   │   ├── security.py          Token compartido interfaz ↔ motor
│   │   ├── ws_manager.py        Difusión de eventos y logs en tiempo real
│   │   ├── models.py            Esquemas Pydantic
│   │   ├── product_names.py     ProductType → nombre comercial
│   │   └── product_names.json
│   ├── tests/
│   ├── scripts/build_sidecar.py Compila con PyInstaller y copia el binario a Tauri
│   ├── forensic_engine.spec
│   └── requirements*.txt
├── frontend/                    Interfaz de escritorio
│   ├── src/                     React (pantalla de conexión)
│   │   ├── hooks/useEngine.ts   Conexión al motor, WebSocket, estado global
│   │   ├── lib/engine.ts        Cliente HTTP/WS + puente con Tauri
│   │   └── components/          Header, HostPanel, DeviceCard, TrustWizard, LiveLog…
│   └── src-tauri/               Proceso nativo (Rust): lanza y supervisa el sidecar
└── docs/ARQUITECTURA.md         IPC, seguridad y elevación de privilegios
```

## Requisitos por sistema

| SO | Requisito |
|---|---|
| macOS 12+ | Nada adicional (usbmuxd viene con el sistema). Xcode CLT para compilar. |
| Linux | `usbmuxd`, `libimobiledevice-utils`, `policykit-1` (pkexec). Debian/Ubuntu: `sudo apt install usbmuxd libimobiledevice-utils policykit-1` |
| Windows 10/11 | **Apple Mobile Device Support**: instala iTunes (versión de apple.com) o la app *Dispositivos Apple* de Microsoft Store. WebView2 (incluido en Windows 11). |

Para compilar: Python 3.11+, Node.js 20+, Rust estable ([prerrequisitos de Tauri](https://v2.tauri.app/start/prerequisites/)).

## Puesta en marcha (desarrollo)

```bash
# 1. Motor
cd backend
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest

# 2. Sidecar de desarrollo (macOS/Linux): envoltorio que ejecuta main.py
python scripts/dev_sidecar.py
#    Para instaladores o en Windows: python scripts/build_sidecar.py

# 3. Interfaz
cd ../frontend
npm install
npm run tauri dev
```

### Mac con procesador Intel

Homebrew ya no da soporte a Intel: instala Python y Node con los instaladores oficiales de python.org y nodejs.org, y Rust con rustup. Las versiones recientes de `cryptography` no publican binarios para Intel, así que evita que pip intente compilarla:

```bash
pip install --only-binary=cryptography -r requirements-dev.txt
```

### Iterar en el motor sin recompilar el sidecar

```bash
# Terminal 1
cd backend && FE_TOKEN=dev-token python main.py --port 8765

# Terminal 2 (el archivo del sidecar debe existir: ejecuta antes scripts/dev_sidecar.py)
cd frontend && cp .env.example .env
FE_EXTERNAL_ENGINE=1 npm run tauri dev      # o solo `npm run dev` para verla en el navegador
```

## Instaladores

Los instaladores para macOS (Intel y Apple Silicon), Windows y Linux se generan en GitHub Actions (`.github/workflows/instaladores.yml`) al subir una etiqueta `vX.Y.Z`, o a mano desde la pestaña Actions. Instrucciones de instalación, de compilación local y de publicación de versiones: [docs/INSTALACION.md](docs/INSTALACION.md).

## API del motor

Todas las rutas (salvo `/api/health`) exigen `Authorization: Bearer <token>`.

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/api/health` | Estado y versión |
| GET | `/api/host` | Verificación del SO anfitrión, drivers, disco libre |
| GET | `/api/devices` | Equipos conectados por USB |
| GET | `/api/devices/{udid}?refresh=true` | Ficha completa de un equipo |
| POST | `/api/devices/{udid}/pair` | Lanza «¿Confiar en esta computadora?» |
| POST | `/api/devices/{udid}/quick-scan` | Inicia el escaneo rápido (progreso por WebSocket) |
| GET | `/api/devices/{udid}/backup-encryption` | Indica si el equipo ya tiene contraseña de respaldo y el espacio disponible |
| POST | `/api/devices/{udid}/deep-extraction` | Inicia la extracción profunda (`{"password": …}` si el equipo ya tiene una) |
| POST | `/api/scans/{scan_id}/skip-sysdiagnose` | Omite la espera del sysdiagnose |
| GET | `/api/scans` | Lista de informes guardados |
| GET | `/api/scans/{scan_id}` | Informe de un escaneo |
| POST | `/api/scans/{scan_id}/export` | Exporta PDF + JSON + manifiesto SHA-256 (`examiner`, `case_number`, `notes`) |
| POST | `/api/reveal` | Muestra un fichero de la carpeta de trabajo en Finder / Explorador |
| GET | `/api/cleanup` | Copias y evidencias en disco, con tamaños y estado del cifrado de disco |
| POST | `/api/cleanup` | Limpieza segura de las carpetas indicadas (`scan_ids`) |
| GET | `/api/tunnel` | Estado del túnel RemoteXPC |
| POST | `/api/tunnel/start` | Inicia tunneld con elevación (iOS 17+) |
| POST | `/api/shutdown` | Cierre ordenado |
| WS | `/ws?token=…` | Eventos: `hello`, `device_attached`, `device_updated`, `device_detached`, `usbmux_error`, `scan_progress`, `scan_finished`, `cleanup_progress`, `cleanup_finished`, `tunnel_status`, `log` |

## Hoja de ruta

- [x] Pantalla de conexión y detección automática
- [x] Escaneo rápido: apps (sideload / empresariales), perfiles de configuración, MDM, supervisión, registros de fallos contra IoC y `shutdown.log` (si existe un sysdiagnose en el equipo)
- [x] Extracción profunda: backup cifrado, descifrado y `mvt-ios check-backup` con IoC actualizados, sysdiagnose con `shutdown.log`
- [x] Dashboard por severidad, informe PDF/JSON con SHA-256 y limpieza segura

## Escaneo rápido

Todo el acceso al dispositivo es de solo lectura. Pasos:

1. **Indicadores IoC**: `mvt` descarga y carga los indicadores públicos (Amnistía Internacional, Citizen Lab y otros). Sin red se usan los ya descargados; si no hay ninguno, el informe lo indica y el análisis continúa con heurísticas.
2. **Aplicaciones**: se clasifican por firma en App Store, empresarial/ad-hoc, desarrollo (sideload) o sistema, y se comparan con IoC de identificadores de apps.
3. **Perfiles, MDM y supervisión**: perfiles instalados, perfiles no eliminables, inscripción MDM y supervisión.
4. **Registros de fallos**: nombres de proceso comparados con IoC (procesos conocidos de Pegasus y otros).
5. **shutdown.log**: si el equipo guarda un sysdiagnose, se copia (con SHA-256), se extrae `shutdown.log` y se buscan procesos ejecutados desde rutas anómalas como `/private/var/db` o `/private/var/tmp`.

Cada informe se guarda en JSON en `<carpeta de trabajo>/reports/<scan_id>.json`, y la evidencia copiada en `<carpeta de trabajo>/evidence/<scan_id>/`.

## Extracción profunda

1. **Preparar cifrado**: si el equipo no tiene contraseña de respaldo se activa una temporal aleatoria; si ya la tiene, se pide al usuario y no se modifica. El equipo puede pedir su código de desbloqueo.
2. **Copia de seguridad cifrada** completa con Mobilebackup2, con progreso en tiempo real.
3. **Restaurar**: la contraseña temporal se retira en cuanto termina la copia, también si algo falla. Si no pudiera retirarse, el informe explica cómo hacerlo desde Finder.
4. **Descifrar** con `mvt-ios decrypt-backup`. La contraseña viaja solo por variable de entorno al proceso de mvt; no se escribe en disco, en registros ni en el informe.
5. **Analizar** con `mvt-ios check-backup`. Cada `*_detected.json` se convierte en un hallazgo crítico.
6. **Sysdiagnose**: la app pide pulsar los dos botones de volumen y el superior; detecta el archivo nuevo, lo copia con SHA-256 y analiza `shutdown.log`. Se puede omitir.

Todo queda en `<carpeta de trabajo>/deep/<scan_id>/` (`backup/`, `decrypted/`, `mvt_results/`, `sysdiagnose/`). La copia descifrada contiene datos personales: hay que borrarla al terminar (Limpieza segura, próximo módulo).

## Informes y limpieza

**Exportar informe** genera en `<carpeta de trabajo>/exports/<scan_id>/` un PDF para el expediente, un JSON con todos los datos y un fichero `.sha256` (formato `sha256sum`) con la huella de ambos. El PDF incluye la huella del JSON y de cada evidencia copiada (sysdiagnose), además del perito, el número de caso y las observaciones.

Para verificar la integridad más adelante:

```bash
cd <carpeta del informe> && shasum -a 256 -c informe_<scan_id>.sha256      # macOS
sha256sum -c informe_<scan_id>.sha256                                       # Linux
```

**Limpieza segura** sobrescribe con datos aleatorios, trunca, renombra y elimina las copias de seguridad (también las descifradas) y las evidencias temporales. Los informes y las exportaciones se conservan. En SSD y APFS la sobrescritura no garantiza el borrado físico de los bloques; por eso la app informa del estado de FileVault / BitLocker / LUKS, que es la protección efectiva.

## Pendiente de validar con dispositivo real

- **Modo de Aislamiento**: Apple no documenta la clave de lockdown. `LOCKDOWN_MODE_PROBES` en `device_scanner.py` prueba las candidatas conocidas y, si ninguna responde, la interfaz muestra «No determinado».
- La API de `pymobiledevice3` cambia entre versiones mayores; `_call()` acepta funciones síncronas y asíncronas, pero conviene fijar la versión probada en `requirements.txt`.

## Verificación profunda, informes y explorador

- **Indicadores usados:** el informe (PDF y JSON) lista cada fichero STIX2 de indicadores con su número de indicadores, tipos, campañas, fecha y SHA-256, y si se pudieron actualizar.
- **Análisis adicional** de la copia descifrada, además de los 13+ módulos de mvt: rastros de jailbreak o de TrollStore, permisos de privacidad poco habituales o sensibles concedidos a apps de terceros, y las comprobaciones de apps, perfiles y registros del equipo. Son heurísticas: una advertencia pide revisión manual, no confirma un compromiso.
- **Dónde se guardan los informes:** por defecto en `Documentos/iOS Info Extrac/Informes/<ID>`; al exportar se puede elegir otra carpeta.
- **Explorador de la copia (solo lectura):** vistas rápidas (mensajes, contactos, llamadas, Safari, Wi-Fi…), búsqueda de archivos por dominio, tablas de cualquier base SQLite, plist y resultados de mvt. Contiene datos personales: usa la Limpieza segura al terminar.

## Módulo SIM / eSIM y extracción selectiva

- **Análisis SIM / eSIM** (botón propio, o como parte de la extracción profunda): lee por USB IMEI, EID del eUICC,
  banda base y las líneas (SIM física y eSIM), valida los dígitos de control (Luhn), contrasta IMSI y MCC, revisa
  perfiles de red celular y compara con la auditoría anterior del mismo equipo para avisar de cambios de SIM o de
  IMEI. El historial local guarda solo huellas SHA-256 y valores enmascarados. Los desvíos de llamadas, el PIN y la
  lista completa de planes eSIM no se pueden leer por USB: el informe incluye la lista de comprobaciones manuales.
  Un equipo solo Wi-Fi (p. ej. iPad12,1) informa «sin módem celular».
- **Extracción selectiva**: el diálogo de extracción profunda permite elegir todo o por separado: copia y descifrado,
  mvt, jailbreak/permisos, apps y perfiles, SIM/eSIM y sysdiagnose. mvt y el análisis de la copia requieren la copia.
  API: `POST /api/devices/{udid}/sim-scan` y `components` en `/deep-extraction`.

## Autoría y términos de uso

© 2026 **Alfredo Molina, MM Consulting**. Todos los derechos reservados. El uso de la aplicación queda bajo la responsabilidad del usuario, que debe contar con la autorización del propietario del dispositivo y cumplir la normativa aplicable. Consulta los términos completos en [LICENSE](LICENSE).
