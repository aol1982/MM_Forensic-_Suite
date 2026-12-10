; Pasos adicionales del instalador NSIS de MM Forensic Suite.
!include x64.nsh

!macro NSIS_HOOK_POSTINSTALL
  IfFileExists "$INSTDIR\usb_driver\android_winusb.inf" 0 mmfs_sin_driver
    DetailPrint "Registrando el controlador USB de Android (Google)..."
    ${DisableX64FSRedirection}
    nsExec::ExecToLog '"$SYSDIR\pnputil.exe" /add-driver "$INSTDIR\usb_driver\android_winusb.inf" /install'
    Pop $0
    ${EnableX64FSRedirection}
    DetailPrint "pnputil terminó con el código $0"
  mmfs_sin_driver:
!macroend
