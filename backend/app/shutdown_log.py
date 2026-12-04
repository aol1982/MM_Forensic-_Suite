"""Análisis de shutdown.log (incluido en sysdiagnose).

Durante cada reinicio, iOS registra los procesos que siguen vivos y retrasan el
apagado ("remaining client pid"). Procesos que corren desde rutas inusuales
(/private/var/db, /private/var/tmp, ...) son una huella conocida de spyware
como Pegasus, Reign o Predator.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CLIENT_RE = re.compile(r"remaining client pid:\s*(\d+)\s*\((.+?)\)\s*$")
SIGTERM_RE = re.compile(r"SIGTERM:\s*\[(\d+)\]")

# Prefijos donde viven binarios legítimos del sistema y de apps instaladas.
TRUSTED_PREFIXES = (
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/Applications/",
    "/Developer/",
    "/private/var/containers/Bundle/Application/",
    "/var/containers/Bundle/Application/",
    "/private/preboot/",
    "/Library/Apple/",
)

# Rutas donde no debería haber ejecutables en un equipo sin modificar.
SUSPICIOUS_PREFIXES = (
    "/private/var/db/",
    "/private/var/tmp/",
    "/private/var/root/",
    "/var/db/",
    "/var/tmp/",
    "/tmp/",
)


@dataclass
class ShutdownEntry:
    pid: int
    path: str
    reboot_ts: int | None

    @property
    def process(self) -> str:
        return self.path.rstrip("/").rsplit("/", 1)[-1]


@dataclass
class ShutdownAnalysis:
    reboots: int = 0
    entries: list[ShutdownEntry] = field(default_factory=list)
    suspicious: list[ShutdownEntry] = field(default_factory=list)
    unusual: list[ShutdownEntry] = field(default_factory=list)


def parse_shutdown_log(text: str) -> ShutdownAnalysis:
    result = ShutdownAnalysis()
    pending: list[ShutdownEntry] = []
    for line in text.splitlines():
        line = line.strip()
        m = CLIENT_RE.search(line)
        if m:
            pending.append(ShutdownEntry(pid=int(m.group(1)), path=m.group(2).strip(), reboot_ts=None))
            continue
        m = SIGTERM_RE.search(line)
        if m:
            ts = int(m.group(1))
            for e in pending:
                e.reboot_ts = ts
            result.entries.extend(pending)
            pending = []
            result.reboots += 1
    result.entries.extend(pending)  # registro truncado sin SIGTERM final

    seen: set[str] = set()
    for e in result.entries:
        if e.path in seen:
            continue
        seen.add(e.path)
        if e.path.startswith(SUSPICIOUS_PREFIXES):
            result.suspicious.append(e)
        elif not e.path.startswith(TRUSTED_PREFIXES):
            result.unusual.append(e)
    return result
