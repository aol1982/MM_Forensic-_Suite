# Instalación

MM Forensic Suite se distribuye como aplicación de escritorio para **macOS**, **Windows** y **Linux**. No hace falta instalar Python, Node ni Rust: el motor forense, MVT, el kit del CERT-UE y el lector de registro unificado de Mandiant van incluidos.

## Descargar

En GitHub, abre **Releases** y descarga el instalador de tu sistema. Si una compilación aún no se publicó como Release, está en **Actions › Instaladores › (última ejecución) › Artifacts**.

| Sistema | Archivo |
|---|---|
| macOS con Apple Silicon (M1–M4) | `MM Forensic Suite_x.y.z_aarch64.dmg` |
| macOS con Intel | `MM Forensic Suite_x.y.z_x64.dmg` |
| Windows 10/11 | `MM Forensic Suite_x.y.z_x64-setup.exe` o `.msi` |
| Linux (Debian/Ubuntu) | `mm-forensic-suite_x.y.z_amd64.deb` |
| Linux (otras) | `MM Forensic Suite_x.y.z_amd64.AppImage` |

Para saber qué Mac tienes: menú  › Acerca de esta Mac › «Chip» (Apple M…) o «Procesador» (Intel).

## macOS

1. Abre el `.dmg` y arrastra **MM Forensic Suite** a **Aplicaciones**.
2. La app no está firmada con un certificado de Apple, así que la primera vez macOS la bloquea. Abre la Terminal y ejecuta:
   ```bash
   xattr -cr "/Applications/MM Forensic Suite.app"
   ```
   Después ábrela normalmente. Alternativa: Ajustes del Sistema › Privacidad y seguridad › «Abrir igualmente».
3. No necesita drivers: macOS ya incluye `usbmuxd`, y el instalador trae su propio `adb` para Android.

## Windows

1. Instala **Apple Mobile Device Support**: la app *Dispositivos Apple* de Microsoft Store o iTunes descargado de apple.com. Sin esto Windows no ve el iPhone/iPad.
2. Ejecuta el instalador `.exe` (o `.msi`). Si aparece SmartScreen, pulsa **Más información › Ejecutar de todas formas** (la app no está firmada).
3. El túnel de iOS 17+ pedirá permisos de administrador (UAC) cuando se use.
4. El instalador `.exe` (recomendado) y el `.msi` piden permisos de administrador una vez: instalan la suite para todos los usuarios y registran el **controlador USB de Google para Android**. Muchos fabricantes (Samsung, Huawei, Xiaomi…) usan su propio controlador: si el teléfono no aparece en el módulo Android, instala el del fabricante.

## Linux

```bash
# Debian / Ubuntu
sudo apt install ./mm-forensic-suite_*_amd64.deb      # instala también usbmuxd y libimobiledevice

# AppImage (cualquier distribución)
chmod +x "MM Forensic Suite_"*.AppImage && ./"MM Forensic Suite_"*.AppImage
```
Con AppImage instala aparte `usbmuxd` y `libimobiledevice-utils` desde tu gestor de paquetes. El paquete `.deb` instala además una regla udev para que el usuario con sesión abierta use ADB sin ser root; con AppImage, si el teléfono aparece como «no permissions», instala el paquete `android-sdk-platform-tools-common` (o equivalente) de tu distribución.

## Android: ADB incluido

Todos los instaladores traen las **Android SDK Platform-Tools** oficiales de Google dentro de la carpeta de la aplicación. La suite usa ese `adb` siempre, sin instalar el SDK ni modificar el `PATH` ni otras variables del sistema: al arrancar, la app le indica al motor la ruta de `adb` mediante variables de entorno propias de su proceso (`MMFS_PLATFORM_TOOLS`, `MMFS_ADB`, `PATH`). Si en algún caso hay que usar otro `adb`, se puede borrar o renombrar la carpeta `platform-tools` de la aplicación; entonces la suite lo busca en el `PATH` y en las carpetas habituales del SDK.

## Decodificación ampliada: iLEAPP y ALEAPP incluidos

Los instaladores traen los binarios oficiales de iLEAPP (iOS) y ALEAPP (Android), sin modificar. Por eso cada instalador pesa entre 150 y 180 MB más. No hay que instalar Python ni nada adicional.

- **macOS:** van como los `.dmg` oficiales dentro de la app. La primera vez que se usa la decodificación, la suite comprueba la huella del `.dmg` e instala la herramienta en su carpeta de trabajo.
- **Linux:** van como los AppImage oficiales, comprimidos. La primera vez que se usan, la suite los descomprime en su carpeta de trabajo comprobando la huella. Necesitan glibc 2.35 o posterior (Ubuntu 22.04, Debian 12 o más recientes).
- **Windows:** van como `ileapp.exe` y `aleapp.exe` portables.

Si una herramienta no puede arrancar en el equipo, el paso de decodificación lo indica y el resto de la extracción no se ve afectado.

## Casos

Los casos de la suite se crean por defecto en `Documentos/MM Forensic Suite/Casos/<caso>` (se puede elegir otra carpeta). Los informes del escaneo rápido se exportan a `Documentos/MM Forensic Suite/Informes`.

Si instalaste antes *iOS Info Extrac* o usas *ForenseApple*, siguen funcionando: la suite es una aplicación aparte y puede abrir los casos de ForenseApple con **Abrir caso**.

## Datos que guarda la app

| Sistema | Carpeta de trabajo (informes, copias, evidencias) |
|---|---|
| macOS | `~/Library/Application Support/MMForensicSuite/work` |
| Windows | `%LOCALAPPDATA%\MMForensicSuite\work` |
| Linux | `~/.local/share/MMForensicSuite/work` |

Las extracciones profundas dejan una copia **descifrada** con datos personales del equipo analizado. Elimínala al terminar la revisión.

## Compilar los instaladores tú mismo

Cada sistema compila sus propios instaladores (no hay compilación cruzada). En el equipo de destino, con Python 3.11+, Node 20+ y Rust:

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install --prefer-binary -r requirements-dev.txt     # Mac Intel: --only-binary=cryptography
python scripts/build_sidecar.py
cd ../frontend
npm install
npm run tauri build      # el lector de Mandiant se compila antes: ver el paso en .github/workflows/instaladores.yml
```

Los instaladores quedan en `frontend/src-tauri/target/release/bundle/`.

## Publicar una versión nueva

1. Sube la versión en `frontend/package.json`, `frontend/src-tauri/tauri.conf.json`, `frontend/src-tauri/Cargo.toml` y `backend/app/__init__.py`.
2. Crea y sube la etiqueta:
   ```bash
   git tag v1.0.1 && git push origin v1.0.1
   ```
3. GitHub Actions compila las cuatro variantes y crea un **borrador de Release**. Revísalo y pulsa *Publish*.
