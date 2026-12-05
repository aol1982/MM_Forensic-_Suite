# Instalación

iOS Info Extrac se distribuye como aplicación de escritorio para **macOS**, **Windows** y **Linux**. No hace falta instalar Python ni Node: el motor forense va incluido.

## Descargar

En GitHub, abre **Releases** y descarga el instalador de tu sistema. Si una compilación aún no se publicó como Release, está en **Actions › Instaladores › (última ejecución) › Artifacts**.

| Sistema | Archivo |
|---|---|
| macOS con Apple Silicon (M1–M4) | `iOS Info Extrac_x.y.z_aarch64.dmg` |
| macOS con Intel | `iOS Info Extrac_x.y.z_x64.dmg` |
| Windows 10/11 | `iOS Info Extrac_x.y.z_x64-setup.exe` o `.msi` |
| Linux (Debian/Ubuntu) | `ios-info-extrac_x.y.z_amd64.deb` |
| Linux (otras) | `iOS Info Extrac_x.y.z_amd64.AppImage` |

Para saber qué Mac tienes: menú  › Acerca de esta Mac › «Chip» (Apple M…) o «Procesador» (Intel).

## macOS

1. Abre el `.dmg` y arrastra **iOS Info Extrac** a **Aplicaciones**.
2. La app no está firmada con un certificado de Apple, así que la primera vez macOS la bloquea. Abre la Terminal y ejecuta:
   ```bash
   xattr -cr "/Applications/iOS Info Extrac.app"
   ```
   Después ábrela normalmente. Alternativa: Ajustes del Sistema › Privacidad y seguridad › «Abrir igualmente».
3. No necesita drivers: macOS ya incluye `usbmuxd`.

## Windows

1. Instala **Apple Mobile Device Support**: la app *Dispositivos Apple* de Microsoft Store o iTunes descargado de apple.com. Sin esto Windows no ve el iPhone/iPad.
2. Ejecuta el instalador `.exe` (o `.msi`). Si aparece SmartScreen, pulsa **Más información › Ejecutar de todas formas** (la app no está firmada).
3. El túnel de iOS 17+ pedirá permisos de administrador (UAC) cuando se use.

## Linux

```bash
# Debian / Ubuntu
sudo apt install ./ios-info-extrac_*_amd64.deb      # instala también usbmuxd y libimobiledevice

# AppImage (cualquier distribución)
chmod +x "iOS Info Extrac_"*.AppImage && ./"iOS Info Extrac_"*.AppImage
```
Con AppImage instala aparte `usbmuxd` y `libimobiledevice-utils` desde tu gestor de paquetes.

## Datos que guarda la app

| Sistema | Carpeta de trabajo (informes, copias, evidencias) |
|---|---|
| macOS | `~/Library/Application Support/iOSInfoExtrac/work` |
| Windows | `%LOCALAPPDATA%\iOSInfoExtrac\work` |
| Linux | `~/.local/share/iOSInfoExtrac/work` |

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
npm run tauri build
```

Los instaladores quedan en `frontend/src-tauri/target/release/bundle/`.

## Publicar una versión nueva

1. Sube la versión en `frontend/package.json`, `frontend/src-tauri/tauri.conf.json`, `frontend/src-tauri/Cargo.toml` y `backend/app/__init__.py`.
2. Crea y sube la etiqueta:
   ```bash
   git tag v0.2.4 && git push origin v0.2.4
   ```
3. GitHub Actions compila las cuatro variantes y crea un **borrador de Release**. Revísalo y pulsa *Publish*.
