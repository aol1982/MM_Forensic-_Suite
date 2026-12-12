# MM Forensic Suite

Suite de escritorio para **macOS, Windows y Linux** de extracción y análisis forense de **dispositivos iOS y Android** (iPhone, iPad y teléfonos o tabletas Android). Detecta spyware como Pegasus, stalkerware e indicadores de compromiso. Reúne en una sola aplicación, con una sola interfaz y una sola carpeta de caso, las herramientas propias del perito (antes *iOS Info Extrac* y *ForenseApple*) y las de terceros que se usan en la práctica pericial: MVT de Amnistía Internacional, el kit sysdiagnose del CERT-UE, el lector de registro unificado de Mandiant, e iLEAPP y ALEAPP.

La pantalla principal reconoce cualquier dispositivo conectado por USB, sea iOS o Android, con su marca, modelo y versión del sistema. Los módulos de la tabla de abajo son los de iOS; los de Android se describen en [Módulo Android](#módulo-android-adb-solo-lectura) y [Pantalla inicial](#pantalla-inicial-cualquier-dispositivo).

Autor: **Alfredo Molina** · MM Consulting.

> Uso exclusivo con **autorización expresa del titular** del equipo. La suite no evade códigos de bloqueo ni mecanismos de seguridad: el equipo se desbloquea con el código que proporciona su titular.

## Cómo se trabaja

En la pantalla principal, con el equipo conectado por USB:

| Botón | Qué hace |
|---|---|
| **Extracción profunda** | Ejecuta **todos los módulos en conjunto**, en orden, sobre una misma carpeta de caso, y termina con el informe. |
| **Módulos…** | Permite **elegir cada módulo por separado** (por ejemplo, solo MVT o solo la validación del CERT-UE sobre un caso ya adquirido). |
| **Escaneo rápido** | La auditoría rápida de siempre (de solo lectura, sin copia de seguridad). |
| **Abrir caso** | Trabaja sobre un caso ya adquirido **sin equipo conectado**: reprocesar, MVT, CERT-UE, verificación e informe. |

Al terminar, los resultados se ven por severidad en la misma pantalla, con la pestaña **Módulos ejecutados**, el botón **Abrir visor** (explorador del caso en el navegador) y **Carpeta del caso**.

## Módulos (iOS)

| # | Módulo | Proveedor | Necesita equipo |
|---|---|---|---|
| 1 | Auditoría rápida (apps, perfiles, MDM, certificados, registros de fallos contra IoC) | MM Forensic Suite · iOS Info Extrac | Sí |
| 2 | Adquisición forense (copia cifrada, multimedia, fallos, datos del equipo, hashes MD5/SHA-256, bitácora encadenada) | MM Forensic Suite · pymobiledevice3 | Sí |
| 3 | Sysdiagnose (con los botones del equipo; se puede omitir) | Apple · pymobiledevice3 | Sí |
| 4 | Análisis de artefactos (mensajes, llamadas, contactos, fotos, Safari, TCC, PowerLog, Wi-Fi, procesos, reinicios, uso de datos) | MM Forensic Suite | No |
| 5 | Registro unificado: conexiones y eventos del logarchive (funciona con iOS 27 aunque la Mac sea más antigua) | Mandiant macos-UnifiedLogs | No |
| 6 | Búsqueda de spyware con indicadores públicos | Amnistía Internacional · MVT | No |
| 7 | Decodificación ampliada de la copia y del sysdiagnose (mensajería, redes sociales, ubicaciones, uso de apps, Biome/KnowledgeC y cientos de artefactos más) | Alexis Brignoni y colaboradores · iLEAPP | No |
| 8 | Validación cruzada del sysdiagnose (procesos ocultos, instalaciones, TCC, reinicios) | CERT-UE · EC-DIGIT-CSIRC | No |
| 9 | Captura de red en vivo (pcapng con el proceso que genera cada conexión) | MM Forensic Suite · pymobiledevice3 | Sí |
| 10 | Verificación de integridad (hashes de indicios y cadena de la bitácora) | MM Forensic Suite | No |
| 11 | Informe (dictamen por n8n si está configurado; siempre PDF de resultados) | MM Forensic Suite | No |

Todas las detecciones de herramientas de terceros se presentan como **advertencia para revisar en la fuente**: la suite no da por confirmado un compromiso sin verificación del perito.

## Carpeta de caso

```
<Caso>/
├── caso.json          Datos del caso y pasos completados
├── bitacora.log       Bitácora encadenada (cada línea con el SHA-256 de la anterior)
├── Indicios/<equipo>/ Lo adquirido del equipo (nunca se modifica)
├── Trabajo/<equipo>/  Copia descifrada, base de análisis, MVT, CERT-UE, registro unificado
└── Resultados/        Informe, hashes.csv, anexos
```

Por defecto los casos se crean en `Documentos/MM Forensic Suite/Casos`. La contraseña de la copia cifrada se usa solo en memoria: no se escribe en disco, en la bitácora ni en el informe.

## Arquitectura

| Capa | Tecnología |
|---|---|
| Interfaz | Tauri v2 · React 18 · TypeScript · Tailwind CSS v4 |
| Motor forense | Python 3.11+ · FastAPI · WebSockets · PyInstaller (*sidecar* `forensic-engine`) |
| Paquete forense | `backend/forense` (caso, adquisición, procesador, analizadores, visor Flask, dictamen) |
| Orquestador | `backend/app/suite.py` (módulos, orden, progreso ponderado, bitácora) |
| Terceros incluidos | pymobiledevice3 · MVT · kit sysdiagnose del CERT-UE · `unifiedlog_iterator` de Mandiant (binario aparte) |

```
backend/
├── main.py              API HTTP + WebSocket; modos --saf (CERT-UE), --forense, _pmd
├── app/suite.py         Orquestador de módulos
├── app/…                Escaneo rápido, extracción, informes, limpieza, túnel RemoteXPC
├── forense/             Motor de ForenseApple integrado
├── plantillas/          Plantilla del dictamen
└── tests/
frontend/
├── src/components/SuiteDialog.tsx   Selección de módulos y datos del caso
└── src-tauri/                       Proceso nativo; lanza forensic-engine
```

Más detalle en [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md).

## API de la suite

Todas las rutas (salvo `/api/health`) exigen `Authorization: Bearer <token>`. Además de las rutas de iOS Info Extrac (`/api/devices`, `/quick-scan`, `/deep-extraction`, `/api/scans`, `/api/cleanup`, `/api/tunnel`…):

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/api/suite/modules` | Catálogo de módulos con proveedor y disponibilidad |
| POST | `/api/suite/case-info` | Estado de una carpeta de caso (equipos adquiridos, pasos hechos) |
| POST | `/api/devices/{udid}/suite` | Ejecuta los módulos elegidos (`sin-equipo` para casos sin equipo conectado) |
| POST | `/api/suite/viewer` | Abre el visor del caso en el navegador |
| POST | `/api/scans/{scan_id}/skip-sysdiagnose` | Omite la espera del sysdiagnose |

## Desarrollo

```bash
cd backend
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install --prefer-binary -r requirements-dev.txt     # Mac Intel: --only-binary=cryptography
pytest
python scripts/dev_sidecar.py                           # o build_sidecar.py para instaladores

cd ../frontend
npm install
npm run tauri dev
```

Para el registro unificado en desarrollo, compila `unifiedlog_iterator` (ver `.github/workflows/instaladores.yml`) y define `MMFS_UNIFIEDLOG=/ruta/al/binario`.

## Instaladores

Se generan en GitHub Actions (`.github/workflows/instaladores.yml`) para macOS Apple Silicon, macOS Intel, Windows y Linux, al subir una etiqueta `vX.Y.Z` o a mano desde Actions. Instalación: [docs/INSTALACION.md](docs/INSTALACION.md).

## Temas y carpeta de destino

- **Temas**: el botón «Tema» de la cabecera ofrece MM Consulting (los colores originales), Grafito, Océano, Bosque,
  Claro y Alto contraste. Se recuerda la elección.
- **Carpeta de destino**: si la extracción profunda necesita más del 50 % del espacio libre de la carpeta
  predeterminada, el diálogo pide elegir otra carpeta (p. ej. un disco externo) y muestra su espacio libre; también
  puede aceptarse la predeterminada si cabe. La limpieza segura reconoce las carpetas elegidas.

## Módulo SIM / eSIM y extracción selectiva

- **Análisis SIM / eSIM** (botón propio, o dentro de la extracción profunda): lee por USB IMEI, EID del eUICC, banda
  base y las líneas (SIM física y eSIM), valida los dígitos de control, contrasta IMSI y MCC, revisa perfiles de red
  celular y compara con la auditoría anterior del mismo equipo para avisar de cambios de SIM o de IMEI. El historial
  local guarda solo huellas SHA-256 y valores enmascarados. Los desvíos de llamadas, el PIN y la lista completa de
  planes eSIM no se leen por USB: el informe incluye las comprobaciones manuales. Un equipo solo Wi-Fi informa
  «sin módem celular».
- **Extracción selectiva**: el diálogo de extracción profunda permite elegir todo o por separado (copia y descifrado,
  mvt, jailbreak/permisos, apps y perfiles, SIM/eSIM, sysdiagnose). API: `POST /api/devices/{udid}/sim-scan` y
  `components` en `/deep-extraction`.

**Historial de red en iPhone/iPad.** La extracción profunda exporta el uso de red por proceso/app (`DataUsage.sqlite`:
primera y última vez, bytes por Wi-Fi y datos móviles) a un CSV con SHA-256. iOS **no guarda las direcciones IP de
destino** en la copia ni en ningún historial accesible; para ver IP hace falta una captura en vivo (servicio `pcapd`)
o el sysdiagnose.

**Captura de IP en vivo (iPhone/iPad).** El botón «Captura de IP» registra por USB (servicio `pcapd`, 1 a 10 min, solo
metadatos, con autorización del propietario) a qué IP públicas se conecta el equipo, por app y puerto. Es una captura en
vivo, no un historial; aún no se ha probado con un equipo real.

## Módulo Android (ADB, solo lectura)

Reescritura en Python del extractor ADB: no usa intérprete de comandos, valida el número de serie, solo permite órdenes
de consulta (lista blanca), aplica tiempo límite y guarda la salida cruda de cada consulta con SHA-256 y hora de
Honduras (UTC-06:00). Revisa seguridad del sistema (arranque verificado, SELinux, cifrado, parche, root), apps
(IoC, orígenes desconocidos, señales de vigilancia), servicios de accesibilidad, acceso a notificaciones,
administradores del dispositivo, proxy/DNS/depuración y estado de la SIM. Los instaladores incluyen `adb` (Android Platform-Tools oficiales), el controlador USB de Google en Windows y
la regla udev en Linux (`.deb`), así que no hay que instalar ni configurar nada; ver `docs/INSTALACION.md`. Incluye una instantánea de conexiones activas (`/proc/net`, solo lectura): IP públicas con su app, conexiones entrantes a puertos abiertos y puertos en escucha. Sin root no puede leer los chats de otras apps. Con root y **autorización expresa del propietario**, el botón
«Chats (root)» copia en solo lectura las bases de WhatsApp y WhatsApp Business (lista cerrada de ficheros, `su -c cat`),
las firma con SHA-256 y exporta los mensajes a un CSV (hora de Honduras). Telegram y Signal no se analizan: Signal cifra
su base con una clave del almacén seguro del sistema. API: `POST /api/android/{serial}/chats`. API: `GET /api/android/devices`, `POST /api/android/{serial}/scan`.

## Pantalla inicial: cualquier dispositivo

Al abrir la suite se pide conectar el equipo. Se detectan a la vez iPhone/iPad (usbmux) y teléfonos o tabletas
Android (ADB), con su **marca**, modelo y versión del sistema (Samsung, Xiaomi, Motorola, Huawei, Google…). Al
seleccionar un equipo aparecen solo las acciones de su tipo:

- **Apple:** escaneo rápido, SIM/eSIM, captura de IP, módulos y extracción profunda.
- **Android:** análisis rápido, chats (root) y **extracción profunda**, con componentes seleccionables: análisis
  forense, informe de errores del sistema (`adb bugreport`), almacenamiento compartido (fotos, descargas,
  multimedia de apps, con fechas conservadas), APK de las apps del usuario y chats de WhatsApp (root). Se puede
  elegir la carpeta de destino (aviso si supera el 50 % del espacio libre) y al final se calcula SHA-256 y MD5 de
  cada fichero (`hashes.csv`). Solo lectura: `adb pull` sobre una lista cerrada de rutas.

Varios equipos pueden trabajar al mismo tiempo: cada uno tiene su propio progreso e informe.
API: `GET /api/android/{serial}/storage`, `POST /api/android/{serial}/deep-extraction`.

## Decodificación ampliada (iLEAPP y ALEAPP)

Los instaladores incluyen los binarios oficiales de **iLEAPP** (iOS) y **ALEAPP** (Android), de Alexis Brignoni y
colaboradores (licencia MIT), en una versión fijada cuya huella SHA-256 se comprueba al compilar
(`frontend/src-tauri/resources/leapp/SHA256SUMS.txt`). La suite los ejecuta como procesos aparte sobre la evidencia
ya adquirida; no hablan con el equipo.

- **iOS:** sobre la copia de seguridad ya descifrada (la contraseña nunca se pasa a la herramienta) y, en una segunda
  pasada, sobre el sysdiagnose. Está en la extracción profunda (componente «Decodificación ampliada») y como módulo
  de la suite por casos; en un caso el informe queda en `Trabajo/<equipo>/decodificacion/`.
- **Android:** sobre la carpeta `evidencia/` de la extracción profunda (informe de errores, almacenamiento
  compartido, bases de apps obtenidas con root), **después** de calcular `hashes.csv`. El informe queda en
  `decodificacion/`, fuera de la evidencia.
- Cada informe (HTML navegable, TSV y base LAVA en SQLite) lleva un `SHA256SUMS.txt` con la huella de todos sus
  archivos. La suite resume los artefactos por categoría en su pestaña «Artefactos decodificados» y en el PDF.
- iLEAPP escribe las horas en hora de Honduras (UTC-06:00); ALEAPP no permite elegir zona y las deja en UTC.
- Lo que estas herramientas decodifican es un punto de partida: cada dato que se use como conclusión debe
  verificarse en la fuente (el archivo de origen aparece junto a cada artefacto).

En macOS se incluye el `.dmg` oficial sin modificar y en Linux el AppImage oficial comprimido: la primera vez que
se usa, la suite comprueba su huella y deja la herramienta lista en su carpeta de trabajo. API: `GET /api/leapp`, `POST /api/scans/{id}/open-decoded`.
Comprobación de arranque: `forensic-engine --leapp-check`.

## Autoría, licencia y terceros

© 2026 **Alfredo Molina**, MM Consulting.

MM Forensic Suite es **software libre**: se puede usar, estudiar, modificar y redistribuir según los términos de la [Licencia Pública General de GNU, versión 3 o posterior (GPL-3.0-or-later)](LICENSE). Quien distribuya la suite, original o modificada, debe hacerlo con la misma licencia, ofrecer el código fuente y conservar el aviso de autoría. Se entrega **sin ninguna garantía**: un resultado sin hallazgos no prueba que el dispositivo esté libre de compromiso.

Los componentes de terceros conservan sus propias licencias: [docs/AVISO_TERCEROS.md](docs/AVISO_TERCEROS.md).

### Uso responsable

Este aviso no es una condición de la licencia, pero sí una obligación legal y ética de quien usa la suite:

- Úsela solo sobre dispositivos propios o con la **autorización expresa de su titular**. Analizar el teléfono de otra persona sin su consentimiento puede ser delito.
- Quien la usa responde de cumplir la legislación aplicable, incluida la de protección de datos y privacidad, y de custodiar la información que extraiga, guarde o exporte.
- El módulo MVT, por su propia licencia (MVT License 1.1), solo puede usarse con el consentimiento de la persona cuyo equipo se analiza.
