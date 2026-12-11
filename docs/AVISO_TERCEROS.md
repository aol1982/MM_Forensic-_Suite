# Aviso de componentes de terceros

MM Forensic Suite incluye en sus instaladores los componentes siguientes. Cada uno se rige por su propia licencia; nada en el archivo [LICENSE](../LICENSE) de la suite las modifica ni las restringe. El código fuente de cada componente está disponible en el enlace indicado, en la versión o commit que se fija en `backend/requirements.txt` y en `.github/workflows/instaladores.yml`.

## Herramientas forenses

| Componente | Autor | Licencia | Uso en la suite | Fuente |
|---|---|---|---|---|
| pymobiledevice3 | doronz88 y colaboradores | GPL-3.0-or-later | Comunicación con el equipo: lockdown, copia de seguridad, AFC, sysdiagnose, captura de red, túnel RemoteXPC | https://github.com/doronz88/pymobiledevice3 |
| Mobile Verification Toolkit (MVT) 2.6.0 | Amnesty International Security Lab | MVT License 1.1 | Búsqueda de spyware con indicadores públicos (`mvt-ios`) | https://github.com/mvt-project/mvt |
| sysdiagnose (Sysdiagnose Analysis Framework) | EC-DIGIT-CSIRC (CERT-UE) | EUPL-1.2 | Validación cruzada del sysdiagnose (`saf`); commit `3d56db1687560f81261dc51694edc4f95bb7d9c9` | https://github.com/EC-DIGIT-CSIRC/sysdiagnose |
| macos-UnifiedLogs (`unifiedlog_iterator`) | Mandiant (Google) | Apache-2.0 | Lectura del registro unificado (logarchive); commit `8d543d98acdee2ecb6aecdad7044b304f8378ec6` | https://github.com/mandiant/macos-UnifiedLogs |
| iphone_backup_decrypt 0.12 | James Sharkey | MIT | Descifrado de la copia de seguridad cifrada | https://github.com/jsharkey13/iphone_backup_decrypt |
| Android SDK Platform-Tools (`adb`) | Google / Android Open Source Project | Apache-2.0 y demás licencias listadas en el `NOTICE.txt` que acompaña a `adb` | Comunicación con teléfonos Android (módulo Android); se descarga de dl.google.com al compilar | https://developer.android.com/tools/releases/platform-tools |
| Google USB Driver (solo Windows) | Google | Términos del Android SDK | Controlador USB para ADB en Windows; se registra con `pnputil` al instalar | https://developer.android.com/studio/run/win-usb |
| iLEAPP 2026.5.0 (iOS Logs, Events, And Plists Parser) | Alexis Brignoni y colaboradores | MIT | Decodificación ampliada de artefactos de iOS; binario oficial sin modificar, con huella SHA-256 verificada al compilar | https://github.com/abrignoni/iLEAPP |
| ALEAPP 2026.5.0 (Android Logs Events And Protobuf Parser) | Alexis Brignoni y colaboradores | MIT | Decodificación ampliada de artefactos de Android; binario oficial sin modificar, con huella SHA-256 verificada al compilar | https://github.com/abrignoni/ALEAPP |
| Indicadores de compromiso (STIX2) | Amnistía Internacional, Citizen Lab, Echap y otros | Las de cada fuente | Se descargan en cada análisis; no van en el instalador | https://github.com/mvt-project/mvt-indicators |

## Bibliotecas

| Componente | Licencia |
|---|---|
| Tauri v2 | MIT / Apache-2.0 |
| React, Vite, Tailwind CSS | MIT |
| FastAPI, Pydantic | MIT |
| Uvicorn, Flask, pypdf, pillow-heif | BSD-3-Clause |
| ReportLab | BSD |
| python-docx | MIT |
| Pillow | MIT-CMU (HPND) |
| cryptography | Apache-2.0 o BSD-3-Clause |
| matplotlib | Licencia de matplotlib (estilo PSF) |
| PyInstaller (bootloader) | GPL-2.0 con excepción para el bootloader |

## Notas

- **MVT License 1.1** solo permite usar MVT con el consentimiento de la persona cuyo equipo se analiza. La suite exige la confirmación de la autorización del titular antes de ejecutar cualquier módulo.
- **pymobiledevice3 es GPL-3.0.** Usar la suite internamente no plantea obligaciones adicionales. Si se **distribuyen** los instaladores a terceros, hay que ofrecer también el código fuente correspondiente en los términos de la GPL. Si se quiere distribuir la suite con otra licencia, conviene revisarlo antes con un abogado.
- **EUPL-1.2** y **Apache-2.0** exigen conservar sus avisos de copyright y licencia, que van con este archivo y dentro de los paquetes de cada componente.
- **Platform-Tools y Google USB Driver** se descargan de los servidores de Google durante la compilación y se incluyen sin modificar. Sus binarios están sujetos a los términos del Android SDK; si se van a **distribuir** los instaladores a terceros, conviene revisar esos términos.
- **iLEAPP y ALEAPP** se distribuyen como los publican sus autores (Copyright (c) 2020 Alexis Brignoni, licencia MIT). Cada binario incluye a su vez bibliotecas de terceros con sus propios avisos: en Windows van en la carpeta `LICENSES` junto al ejecutable; en macOS y Linux, dentro de la aplicación de cada herramienta.
