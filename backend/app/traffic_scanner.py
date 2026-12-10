"""Captura de tráfico de un iPhone/iPad por USB (servicio pcapd) y resumen de direcciones IP.

Registra solo metadatos de cada paquete (IP y puerto de destino, protocolo, app si iOS la informa y
hora); no guarda el contenido. Es una captura en vivo durante unos minutos: no existe historial de IP
en iOS. El tráfico cifrado solo deja ver destino y puerto.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .models import DeviceInfo, Finding, ScanReport, StepStatus

log = logging.getLogger("engine.traffic")
HONDURAS = timezone(timedelta(hours=-6))
STEPS = [("capture", "Capturar tráfico por USB"), ("analyze", "Resumir conexiones e IP")]
MAX_SECONDS = 600
ProgressCallback = Callable[[ScanReport, int, str], Any]


def _now() -> str:
    return datetime.now(HONDURAS).isoformat(timespec="seconds")


def is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast


def parse_frame(raw: bytes) -> dict | None:
    """Ethernet (o IP directo) -> {src, dst, proto, sport, dport}. None si no es IPv4/IPv6 TCP/UDP."""
    if len(raw) < 20:
        return None
    off = 0
    if len(raw) >= 14 and raw[12:14] in (b"\x08\x00", b"\x86\xdd"):
        ethertype = struct.unpack("!H", raw[12:14])[0]
        off = 14
        if ethertype == 0x8100 and len(raw) >= 18:  # VLAN
            ethertype = struct.unpack("!H", raw[16:18])[0]
            off = 18
    else:
        ethertype = 0x0800 if raw[0] >> 4 == 4 else 0x86DD if raw[0] >> 4 == 6 else 0
    try:
        if ethertype == 0x0800:
            ihl = (raw[off] & 0x0F) * 4
            proto = raw[off + 9]
            src, dst = str(ipaddress.IPv4Address(raw[off + 12:off + 16])), str(ipaddress.IPv4Address(raw[off + 16:off + 20]))
            l4 = off + ihl
        elif ethertype == 0x86DD:
            proto = raw[off + 6]
            src, dst = str(ipaddress.IPv6Address(raw[off + 8:off + 24])), str(ipaddress.IPv6Address(raw[off + 24:off + 40]))
            l4 = off + 40
        else:
            return None
        if proto not in (6, 17) or len(raw) < l4 + 4:
            return None
        sport, dport = struct.unpack("!HH", raw[l4:l4 + 4])
    except (ValueError, IndexError, struct.error):
        return None
    return {"src": src, "dst": dst, "proto": "tcp" if proto == 6 else "udp", "sport": sport, "dport": dport}


def summarize(packets: list[dict]) -> dict[str, dict]:
    """Agrupa por IP remota pública: {ip: {"apps": set, "ports": set, "packets": n, "first": ts, "last": ts}}."""
    flows: dict[str, dict] = {}
    for p in packets:
        # el dispositivo es la dirección privada; la remota es la pública
        remote, rport = (p["dst"], p["dport"]) if not is_private(p["dst"]) else (p["src"], p["sport"])
        if is_private(remote):
            continue
        f = flows.setdefault(remote, {"apps": set(), "ports": set(), "packets": 0, "first": p["ts"], "last": p["ts"]})
        f["apps"].add(p.get("app") or "desconocida")
        f["ports"].add(f"{p['proto']}/{rport}")
        f["packets"] += 1
        f["first"], f["last"] = min(f["first"], p["ts"]), max(f["last"], p["ts"])
    return flows


class TrafficScan:
    def __init__(self, udid: str, work_dir: Path, services_factory: Callable[[str], Any],
                 seconds: int = 120, device: DeviceInfo | None = None, authorized: bool = False) -> None:
        self.seconds = max(10, min(int(seconds), MAX_SECONDS))
        self.authorized = authorized
        self.work_dir = work_dir
        self.services_factory = services_factory
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12], kind="traffic", udid=udid, device=device, started_at=_now(),
            steps=[StepStatus(id=i, label=l) for i, l in STEPS],
        )

    def _step(self, sid: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == sid)

    async def run(self, progress: ProgressCallback) -> ScanReport:
        r = self.report
        try:
            if not self.authorized:
                raise ValueError("Falta la autorización expresa del propietario para capturar tráfico")
            st = self._step("capture")
            st.status = "running"
            await progress(r, 5, f"Capturando tráfico durante {self.seconds} s… usa el equipo con normalidad")
            packets: list[dict] = []
            async with self.services_factory(r.udid) as svc:
                async def tick(n: int, elapsed: float) -> None:
                    await progress(r, 5 + int(min(elapsed / self.seconds, 1) * 85), f"{n} paquetes capturados")

                async for raw, app in svc.capture_packets(self.seconds, tick):
                    p = parse_frame(raw)
                    if p:
                        p["app"], p["ts"] = app, time.time()
                        packets.append(p)
            st.status, st.detail = "done", f"{len(packets)} paquetes TCP/UDP"

            st = self._step("analyze")
            st.status = "running"
            flows = summarize(packets)
            if not packets:
                r.findings.append(Finding(
                    severity="info", category="red", title="No se capturó tráfico",
                    detail="Sin paquetes durante la captura: el equipo estaba inactivo o iOS no ofreció el servicio "
                           "(iOS 17+ puede requerir el túnel RemoteXPC)."))
            else:
                evidence = {ip: {"apps": sorted(f["apps"]), "puertos": sorted(f["ports"])[:12], "paquetes": f["packets"],
                                 "primero": datetime.fromtimestamp(f["first"], HONDURAS).isoformat(timespec="seconds"),
                                 "ultimo": datetime.fromtimestamp(f["last"], HONDURAS).isoformat(timespec="seconds")}
                            for ip, f in sorted(flows.items(), key=lambda kv: -kv[1]["packets"])[:200]}
                r.findings.append(Finding(
                    severity="info", category="red", title=f"{len(flows)} dirección(es) IP pública(s) contactada(s) en {self.seconds} s",
                    detail="Captura en vivo (no histórico), sin contenido; hora UTC-06:00. Una IP no prueba por sí sola "
                           "nada: consulta su propietario. El tráfico cifrado muestra solo destino y puerto.",
                    evidence=evidence))
                odd = [ip for ip, f in flows.items() if any(not q.endswith(("/443", "/80", "/53", "/5223", "/853", "/123")) for q in f["ports"])]
                if odd:
                    r.findings.append(Finding(
                        severity="warning", category="red", title="Conexiones a puertos poco habituales",
                        detail="Destinos fuera de los puertos típicos (443, 80, 53, 5223, 853, 123). Revisa app y propietario de la IP.",
                        evidence={ip: sorted(flows[ip]["ports"])[:8] for ip in odd[:50]}))
            st.status = "done"
            r.status = "finished"
        except Exception as exc:
            log.exception("Captura de tráfico fallida")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        r.finished_at = _now()
        try:
            d = self.work_dir / "reports"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{r.scan_id}.json").write_text(r.model_dump_json(indent=2), encoding="utf-8")
        except OSError:
            pass
        await progress(r, 100, "Captura completada" if r.status == "finished" else "Captura con errores")
        return r


async def _noop() -> None:
    await asyncio.sleep(0)
