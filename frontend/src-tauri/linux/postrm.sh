#!/bin/sh
# Recarga las reglas udev para que el acceso ADB funcione sin reiniciar.
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules >/dev/null 2>&1 || true
  udevadm trigger --subsystem-match=usb >/dev/null 2>&1 || true
fi
exit 0
