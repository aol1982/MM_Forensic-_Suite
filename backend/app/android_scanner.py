"""Análisis forense de solo lectura de un teléfono o tableta Android por ADB.

Reescritura en Python del extractor ADB: sin intérprete de comandos, con tiempo límite,
con lista blanca de órdenes de consulta, con hora de Honduras (UTC-06:00) y con la salida
cruda de cada consulta guardada y firmada con SHA-256.

Ausencia de hallazgos no equivale a que el equipo esté libre de compromiso: ADB sin root
solo ve lo que Android expone al usuario de shell.
"""
from __future__ import annotations

import hashlib
import logging
import re
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .adb_client import AdbClient, AdbError
from .iocs import IocChecker
from .models import AndroidInfo, AppRecord, DeviceInfo, Finding, ScanReport, StepStatus

log = logging.getLogger("engine.android")

HONDURAS = timezone(timedelta(hours=-6))
STEPS = [
    ("iocs", "Indicadores de compromiso"),
    ("device", "Datos del equipo y seguridad"),
    ("apps", "Aplicaciones instaladas"),
    ("controls", "Accesibilidad, administradores y notificaciones"),
    ("network", "Red, proxy y depuración"),
    ("connections", "Conexiones y direcciones IP"),
    ("sim", "SIM y operadora"),
]
ProgressCallback = Callable[[ScanReport, int, str], Any]

STORE_INSTALLERS = {
    "com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia", "com.huawei.appmarket",
    "com.xiaomi.mipicks", "com.heytap.market", "com.oppo.market", "com.vivo.appstore",
}
PACKAGE_RE = re.compile(r"^package:(?P<path>.+?)=(?P<pkg>[A-Za-z0-9_.]+)(?:\s+installer=(?P<inst>\S+))?\s*$")
# Señales genéricas (no son prueba): nombres de paquete típicos de aplicaciones de vigilancia.
SPY_NAME_RE = re.compile(r"spy|stealth|keylog|snoop|trackview|monitor(?:ing)?|hidden|cerberus|mspy|flexispy", re.I)
ROOT_PACKAGES = {"com.topjohnwu.magisk", "eu.chainfire.supersu", "com.koushikdutta.superuser",
                 "com.noshufou.android.su", "me.weishu.kernelsu"}
ROOT_PATHS = ["/system/bin/su", "/system/xbin/su", "/sbin/su"]
SENSITIVE_CAPABILITY_HINTS = ("accessibility",)
PATCH_MAX_AGE_DAYS = 365


def _now() -> str:
    return datetime.now(HONDURAS).isoformat(timespec="seconds")


def clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return None if value in ("", "null", "unknown", "[]") else value


def parse_component_list(raw: str | None) -> list[str]:
    """`pkg/cls:pkg2/cls2` -> ['pkg/cls', 'pkg2/cls2']."""
    value = clean(raw)
    return [c for c in (value.split(":") if value else []) if c]


def component_package(component: str) -> str:
    return component.split("/", 1)[0]


def parse_packages(text: str) -> dict[str, dict]:
    pkgs: dict[str, dict] = {}
    for line in text.splitlines():
        m = PACKAGE_RE.match(line.strip())
        if m:
            inst = m.group("inst")
            pkgs[m.group("pkg")] = {"path": m.group("path"), "installer": None if inst in (None, "null") else inst}
    return pkgs


def parse_device_admins(text: str) -> list[str]:
    return sorted({m.group(1) for m in re.finditer(r"ComponentInfo\{([^}/\s]+/[^}\s]+)\}", text)})


TCP_STATES = {"01": "ESTABLECIDA", "02": "SYN_ENVIADO", "06": "TIME_WAIT", "07": "CERRADA", "08": "CLOSE_WAIT", "0A": "ESCUCHA"}


def _hex_ip(h: str) -> str:
    import ipaddress

    raw = bytes.fromhex(h)
    # /proc/net guarda cada palabra de 32 bits en orden del procesador (little-endian)
    fixed = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(fixed))


def parse_proc_net(text: str, proto: str) -> list[dict]:
    out: list[dict] = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 8 or ":" not in f[1] or ":" not in f[2]:
            continue
        try:
            lip, lport = f[1].split(":")
            rip, rport = f[2].split(":")
            state = TCP_STATES.get(f[3].upper(), f[3]) if proto.startswith("tcp") else (
                "ESTABLECIDA" if f[3] == "01" else "SIN_CONEXIÓN")
            out.append({"proto": proto, "local_ip": _hex_ip(lip), "local_port": int(lport, 16),
                        "remote_ip": _hex_ip(rip), "remote_port": int(rport, 16), "state": state, "uid": int(f[7])})
        except (ValueError, IndexError):
            continue
    return out


def is_private_ip(ip: str) -> bool:
    import ipaddress

    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast


def parse_patch_date(value: str | None) -> date | None:
    try:
        return datetime.strptime((value or "")[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


class AndroidScan:
    def __init__(self, serial: str, work_dir: Path, client: AdbClient | None = None,
                 iocs: IocChecker | None = None, update_iocs: bool = True, wireless: bool = False) -> None:
        self.client = client or AdbClient()
        self.work_dir = work_dir
        self.iocs = iocs or IocChecker()
        self.update_iocs = update_iocs
        self.serial = serial
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12], kind="android", udid=f"android:{serial}",
            device=DeviceInfo(udid=serial, connection="Wi-Fi" if wireless else "USB", os_name="Android"),
            started_at=_now(), steps=[StepStatus(id=i, label=l) for i, l in STEPS],
            android=AndroidInfo(serial=serial, wireless=wireless),
        )
        self.third_party: set[str] = set()
        self.packages: dict[str, dict] = {}

    # ---------------------------------------------------------------- utilidades
    @property
    def evidence_dir(self) -> Path:
        return self.work_dir / "android" / self.report.scan_id

    def _step(self, step_id: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == step_id)

    async def _q(self, name: str, *args: str, timeout: int | None = None) -> str:
        """Ejecuta una consulta de solo lectura y guarda su salida cruda con SHA-256."""
        res = await self.client.shell(self.serial, *args, timeout=timeout)
        text = res.stdout
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        path = self.evidence_dir / f"{name}.txt"
        header = f"# {_now()} (UTC-06:00)\n# adb -s {self.serial} shell {' '.join(args)}\n# código {res.code}\n"
        path.write_text(header + text, encoding="utf-8")
        self.report.artifacts[str(path)] = hashlib.sha256((header + text).encode("utf-8")).hexdigest()
        return text

    async def _prop(self, key: str) -> str | None:
        try:
            return clean((await self.client.shell(self.serial, "getprop", key, timeout=15)).stdout)
        except AdbError:
            return None

    # ----------------------------------------------------------------------- run
    async def run(self, progress: ProgressCallback) -> ScanReport:
        r = self.report
        total = len(STEPS)

        async def begin(i: int, sid: str, msg: str) -> StepStatus:
            st = self._step(sid)
            st.status = "running"
            await progress(r, int(i / total * 100), msg)
            return st

        try:
            if not self.client.available:
                raise AdbError("No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación o define MMFS_ADB.")
            st = await begin(0, "iocs", "Cargando indicadores de compromiso…")
            import asyncio

            await asyncio.to_thread(self.iocs.load, self.update_iocs)
            r.ioc_status, r.ioc_sources, r.ioc_update = self.iocs.status, list(self.iocs.sources), self.iocs.update_note
            st.status, st.detail = ("done" if self.iocs.loaded else "error"), self.iocs.status

            for i, (sid, msg, fn) in enumerate([
                ("device", "Leyendo datos del equipo…", self._device),
                ("apps", "Listando aplicaciones…", self._apps),
                ("controls", "Revisando permisos especiales…", self._controls),
                ("network", "Revisando red y depuración…", self._network),
                ("connections", "Leyendo conexiones de red activas…", self._connections),
                ("sim", "Leyendo estado de la SIM…", self._sim),
            ], start=1):
                st = await begin(i, sid, msg)
                try:
                    detail = await fn()
                    st.status, st.detail = "done", detail or ""
                except AdbError as exc:
                    st.status, st.detail = "error", str(exc)
                    r.findings.append(Finding(severity="warning", category="android",
                                              title=f"No se pudo completar: {st.label}", detail=str(exc)))
                    if sid == "device":
                        raise
            r.findings.append(Finding(
                severity="info", category="android", title="Alcance de la revisión por ADB",
                detail="Sin root, ADB solo muestra lo que Android expone al usuario de shell: no incluye mensajes, "
                       "contenido de otras apps ni certificados instalados por el usuario. Revisa manualmente "
                       "Ajustes › Seguridad (certificados, administradores) y Google Play Protect. "
                       "No se encontraron indicadores de compromiso en las fuentes analizadas solo si no hay "
                       "hallazgos críticos; no equivale a garantía de que el equipo esté limpio.",
            ))
            r.status = "finished"
        except Exception as exc:
            log.exception("Análisis Android fallido")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        r.finished_at = _now()
        self._save()
        await progress(r, 100, "Análisis Android completado" if r.status == "finished" else "Análisis con errores")
        return r

    # --------------------------------------------------------------------- pasos
    async def _device(self) -> str:
        a, r = self.report.android, self.report
        assert a is not None
        a.model = await self._prop("ro.product.model")
        a.manufacturer = await self._prop("ro.product.manufacturer")
        a.android_version = await self._prop("ro.build.version.release")
        a.sdk = await self._prop("ro.build.version.sdk")
        a.security_patch = await self._prop("ro.build.version.security_patch")
        a.build_fingerprint = await self._prop("ro.build.fingerprint")
        a.verified_boot = await self._prop("ro.boot.verifiedbootstate")
        a.encryption = await self._prop("ro.crypto.state")
        tags = await self._prop("ro.build.tags")
        debuggable = await self._prop("ro.debuggable")
        a.selinux = clean(await self._q("selinux", "getenforce", timeout=15))
        uid = await self._q("id", "id", timeout=15)
        await self._q("getprop_completo", "getprop")
        if r.device:
            r.device.os_version = a.android_version
            r.device.device_name = a.model
            r.device.marketing_name = f"{a.manufacturer or ''} {a.model or ''}".strip() or None
            r.device.product_type = a.model

        F = r.findings
        if a.verified_boot and a.verified_boot != "green":
            F.append(Finding(severity="warning", category="android", title="Arranque verificado no está en verde",
                             detail=f"Estado: {a.verified_boot}. «orange» indica bootloader desbloqueado; «yellow» o "
                                    "«red», un sistema modificado. Verifica si el propietario desbloqueó el equipo.",
                             evidence={"ro.boot.verifiedbootstate": a.verified_boot}))
        if a.selinux and a.selinux.lower() != "enforcing":
            F.append(Finding(severity="warning", category="android", title="SELinux no está en modo Enforcing",
                             detail=f"Estado: {a.selinux}. Un sistema sin SELinux estricto es más fácil de comprometer."))
        if debuggable == "1" or (tags and "test-keys" in tags):
            F.append(Finding(severity="warning", category="android", title="Compilación depurable o con claves de prueba",
                             detail="El sistema no es una compilación de producción firmada por el fabricante.",
                             evidence={"ro.debuggable": debuggable, "ro.build.tags": tags}))
        if a.encryption and a.encryption != "encrypted":
            F.append(Finding(severity="warning", category="android", title="Almacenamiento sin cifrar",
                             detail=f"ro.crypto.state = {a.encryption}."))
        if uid and "uid=0" in uid:
            F.append(Finding(severity="warning", category="android", title="ADB funciona como root",
                             detail="El shell tiene privilegios de superusuario (adbd root o equipo con root)."))
        patch = parse_patch_date(a.security_patch)
        if patch and (datetime.now(HONDURAS).date() - patch).days > PATCH_MAX_AGE_DAYS:
            F.append(Finding(severity="warning", category="android", title="Parche de seguridad antiguo",
                             detail=f"Último parche: {a.security_patch}. Sin actualizaciones hay vulnerabilidades conocidas "
                                    "sin corregir."))
        elif not patch:
            F.append(Finding(severity="info", category="android", title="No se pudo leer el parche de seguridad", detail=""))
        for path in ROOT_PATHS:
            try:
                found = clean(await self._q("su_" + path.strip("/").replace("/", "_"), "ls", path, timeout=15))
            except AdbError:
                found = None
            if found and "No such file" not in found and "not found" not in found.lower():
                F.append(Finding(severity="warning", category="android", title="Binario «su» presente (root)",
                                 detail=f"Existe {path}. Un equipo con root es más fácil de comprometer.",
                                 evidence={"ruta": path}))
                break
        return f"{a.manufacturer or '?'} {a.model or '?'} · Android {a.android_version or '?'}"

    async def _apps(self) -> str:
        r = self.report
        text = await self._q("paquetes", "pm", "list", "packages", "-f", "-i", timeout=120)
        self.packages = parse_packages(text)
        tp = await self._q("paquetes_terceros", "pm", "list", "packages", "-3", timeout=60)
        self.third_party = {ln.split(":", 1)[1].strip() for ln in tp.splitlines() if ln.startswith("package:")}
        if not self.packages:
            r.findings.append(Finding(severity="warning", category="apps", title="No se obtuvo la lista de aplicaciones",
                                      detail="pm no devolvió paquetes (¿equipo bloqueado o sin autorizar ADB?)."))
            return "0 apps"
        for pkg, info in sorted(self.packages.items()):
            system = pkg not in self.third_party
            inst = info["installer"]
            origin = "system" if system else ("app_store" if inst in STORE_INSTALLERS else "unknown")
            ioc = self.iocs.check_app_id(pkg)
            rec = AppRecord(bundle_id=pkg, name=pkg, version=None, origin=origin, signer=inst, ioc=ioc)
            r.apps.append(rec)
            if ioc:
                r.findings.append(Finding(severity="critical", category="apps",
                                          title=f"Aplicación vinculada a un indicador de compromiso: {pkg}",
                                          detail="El paquete coincide con un IoC publicado.",
                                          evidence={**rec.model_dump(), "ioc": ioc}))
            elif not system and pkg in ROOT_PACKAGES:
                r.findings.append(Finding(severity="warning", category="apps", title=f"Herramienta de root instalada: {pkg}",
                                          detail="Magisk, SuperSU y similares indican un equipo con root.",
                                          evidence=rec.model_dump()))
            elif not system and SPY_NAME_RE.search(pkg):
                r.findings.append(Finding(severity="warning", category="apps",
                                          title=f"Nombre de paquete asociado a vigilancia: {pkg}",
                                          detail="Es solo una señal por el nombre. Revisa la app en el equipo y con el propietario.",
                                          evidence=rec.model_dump()))
        sideloaded = [a.bundle_id for a in r.apps if a.origin == "unknown"]
        if sideloaded:
            r.findings.append(Finding(
                severity="info", category="apps", title=f"{len(sideloaded)} app(s) instalada(s) fuera de una tienda",
                detail="Instaladas desde un APK, ADB u otro instalador. No implica daño, pero conviene confirmarlas con "
                       "el propietario.", evidence={"paquetes": sideloaded[:100]}))
        return f"{len(self.packages)} apps ({len(self.third_party)} de terceros)"

    async def _controls(self) -> str:
        a, r = self.report.android, self.report
        assert a is not None
        a.accessibility_services = parse_component_list(
            await self._q("accesibilidad", "settings", "get", "secure", "enabled_accessibility_services", timeout=20))
        a.notification_listeners = parse_component_list(
            await self._q("escuchas_notificaciones", "settings", "get", "secure", "enabled_notification_listeners", timeout=20))
        try:
            a.device_admins = parse_device_admins(await self._q("administradores", "dumpsys", "device_policy", timeout=60))
        except AdbError as exc:
            log.warning("No se pudo leer device_policy: %s", exc)

        def non_system(components: list[str]) -> list[str]:
            return [c for c in components if component_package(c) in self.third_party]

        for title, comps, why in (
            ("Servicio de accesibilidad de una app de terceros activo", non_system(a.accessibility_services),
             "Los servicios de accesibilidad pueden leer la pantalla y registrar lo que se escribe; es la técnica "
             "habitual del stalkerware y los troyanos bancarios."),
            ("Acceso a notificaciones concedido a una app de terceros", non_system(a.notification_listeners),
             "Puede leer mensajes y códigos de verificación que llegan como notificación."),
            ("Administrador del dispositivo de una app de terceros", non_system(a.device_admins),
             "Impide desinstalar la app con normalidad y permite bloquear o borrar el equipo."),
        ):
            if comps:
                ioc = next((self.iocs.check_app_id(component_package(c)) for c in comps if self.iocs.check_app_id(component_package(c))), None)
                r.findings.append(Finding(severity="critical" if ioc else "warning", category="permissions",
                                          title=title, detail=why, evidence={"componentes": comps, **({"ioc": ioc} if ioc else {})}))
        return (f"{len(a.accessibility_services)} accesibilidad · {len(a.notification_listeners)} notificaciones · "
                f"{len(a.device_admins)} administradores")

    async def _network(self) -> str:
        a, r = self.report.android, self.report
        assert a is not None
        keys = [("global", "http_proxy"), ("global", "global_http_proxy_host"), ("global", "private_dns_mode"),
                ("global", "private_dns_specifier"), ("global", "adb_enabled"), ("global", "development_settings_enabled"),
                ("global", "adb_wifi_enabled"), ("secure", "install_non_market_apps")]
        for scope, key in keys:
            a.settings[key] = clean(await self._q(f"ajuste_{key}", "settings", "get", scope, key, timeout=15))
        proxy = a.settings.get("http_proxy") or a.settings.get("global_http_proxy_host")
        if proxy and proxy != ":0":
            r.findings.append(Finding(severity="warning", category="red", title="Proxy HTTP configurado en el equipo",
                                      detail="Un proxy puede desviar el tráfico web. Confirma que lo configuró el propietario.",
                                      evidence={"proxy": proxy}))
        if a.settings.get("private_dns_mode") == "hostname":
            r.findings.append(Finding(severity="info", category="red", title="DNS privado personalizado",
                                      detail="El equipo usa un servidor DNS fijo; confirma que es el esperado.",
                                      evidence={"servidor": a.settings.get("private_dns_specifier")}))
        if a.settings.get("adb_enabled") == "1" and not a.wireless:
            r.findings.append(Finding(severity="info", category="android", title="Depuración USB activada",
                                      detail="Es necesaria para este análisis; desactívala al terminar."))
        if a.settings.get("adb_wifi_enabled") == "1":
            r.findings.append(Finding(severity="warning", category="red", title="Depuración inalámbrica activada",
                                      detail="Permite conectarse al equipo por Wi-Fi; desactívala si no la usas."))
        if a.settings.get("install_non_market_apps") == "1":
            r.findings.append(Finding(severity="info", category="android", title="Instalación desde orígenes desconocidos permitida",
                                      detail="Ajuste global heredado; en Android reciente se concede por app."))
        return "ajustes revisados"

    async def _connections(self) -> str:
        """Instantánea de conexiones TCP/UDP y puertos en escucha, con la app dueña de cada una."""
        a, r = self.report.android, self.report
        assert a is not None
        socks: list[dict] = []
        for proto in ("tcp", "tcp6", "udp", "udp6"):
            try:
                text = await self._q(f"conexiones_{proto}", "cat", f"/proc/net/{proto}", timeout=20)
            except AdbError:
                continue
            socks += parse_proc_net(text, proto)
        if not socks:
            r.findings.append(Finding(severity="info", category="red", title="No se pudo leer la tabla de conexiones",
                                      detail="Android restringe /proc/net en algunos modelos o versiones."))
            return "sin datos"
        owners: dict[int, str] = {}
        try:
            for ln in (await self._q("paquetes_uid", "pm", "list", "packages", "-U", timeout=60)).splitlines():
                m = re.match(r"package:(\S+)\s+uid:(\d+)", ln)
                if m:
                    owners.setdefault(int(m.group(2)), m.group(1))
        except AdbError:
            pass
        for s_ in socks:
            s_["app"] = owners.get(s_["uid"], f"uid {s_['uid']}")
        remote = [x for x in socks if x["state"] == "ESTABLECIDA" and not is_private_ip(x["remote_ip"])]
        listening = [x for x in socks if x["state"] == "ESCUCHA" and x["proto"].startswith("tcp")]
        inbound = [x for x in socks if x["state"] == "ESTABLECIDA" and not is_private_ip(x["remote_ip"])
                   and any(l["local_port"] == x["local_port"] for l in listening)]
        by_ip: dict[str, set[str]] = {}
        for x in remote:
            by_ip.setdefault(x["remote_ip"], set()).add(f"{x['app']}:{x['remote_port']}")
        r.findings.append(Finding(
            severity="info", category="red", title=f"{len(by_ip)} dirección(es) IP pública(s) con conexión activa",
            detail="Instantánea del momento del análisis; las conexiones cambian en segundos. Una IP no dice por sí "
                   "sola si es legítima: consulta su propietario (whois) y repite con el equipo en uso.",
            evidence={ip: sorted(v) for ip, v in sorted(by_ip.items())[:200]}))
        if inbound:
            r.findings.append(Finding(
                severity="warning", category="red", title="Conexión entrante desde una IP pública a un puerto abierto del equipo",
                detail="Un puerto del teléfono en escucha tiene un cliente externo conectado. Es raro en un teléfono "
                       "normal: identifica la app y a quién pertenece la IP.",
                evidence={"conexiones": [f"{x['remote_ip']}:{x['remote_port']} -> :{x['local_port']} ({x['app']})" for x in inbound]}))
        open_ports = sorted({(x["local_port"], x["app"]) for x in listening if x["local_ip"] in ("0.0.0.0", "::", "::0")})
        if open_ports:
            r.findings.append(Finding(
                severity="info", category="red", title=f"{len(open_ports)} puerto(s) TCP en escucha en todas las interfaces",
                detail="Servicios que aceptan conexiones de la red (p. ej. 5555 es la depuración ADB por red).",
                evidence={"puertos": [f"{p} ({app})" for p, app in open_ports]}))
        a.settings["conexiones_ip_publicas"] = str(len(by_ip))
        return f"{len(socks)} sockets · {len(by_ip)} IP públicas"

    async def _sim(self) -> str:
        a, r = self.report.android, self.report
        assert a is not None
        a.sim_state = await self._prop("gsm.sim.state")
        a.operator = await self._prop("gsm.operator.alpha")
        numeric = await self._prop("gsm.operator.numeric")
        iso = await self._prop("gsm.sim.operator.iso-country")
        sim_numeric = await self._prop("gsm.sim.operator.numeric")
        r.findings.append(Finding(
            severity="info", category="android", title="SIM y operadora",
            detail=f"Estado: {a.sim_state or 'sin datos'} · Red: {a.operator or '-'} ({numeric or '-'}) · "
                   f"País de la SIM: {iso or '-'} · MCC/MNC de la SIM: {sim_numeric or '-'}.",
            evidence={"manual": "IMEI: marcar *#06#. Desvíos: *#21#, *#67#, *#61#, *#62#; anular todos con ##002#. "
                                "Revisa en Ajustes los planes eSIM y pide a la operadora el historial de cambios de SIM."}))
        if sim_numeric and numeric and sim_numeric[:3] != numeric[:3]:
            r.findings.append(Finding(severity="info", category="android", title="Equipo en itinerancia internacional",
                                      detail="El país de la red difiere del de la SIM.",
                                      evidence={"sim": sim_numeric, "red": numeric}))
        return a.sim_state or "sin datos"

    def _save(self) -> None:
        try:
            reports = self.work_dir / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / f"{self.report.scan_id}.json").write_text(self.report.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            log.warning("No se pudo guardar el informe: %s", exc)


CHAT_APPS = [("com.whatsapp", "WhatsApp"), ("com.whatsapp.w4b", "WhatsApp Business")]
CHAT_STEPS = [
    ("root", "Comprobar acceso root"),
    ("copy", "Copiar bases de mensajes (solo lectura)"),
    ("analyze", "Analizar y exportar los chats"),
]


class AndroidChatsScan:
    """Extracción de chats de WhatsApp en un Android con root, con autorización expresa.

    Solo copia una lista cerrada de ficheros (`msgstore.db`, `wa.db` y sus -wal/-shm) con
    `su -c cat`; no modifica nada en el equipo. Cada copia y cada CSV llevan SHA-256.
    """

    def __init__(self, serial: str, work_dir: Path, client: AdbClient | None = None,
                 authorized: bool = False, wireless: bool = False) -> None:
        self.client = client or AdbClient()
        self.work_dir = work_dir
        self.serial = serial
        self.authorized = authorized
        self.report = ScanReport(
            scan_id=uuid.uuid4().hex[:12], kind="android", udid=f"android:{serial}",
            device=DeviceInfo(udid=serial, connection="Wi-Fi" if wireless else "USB", os_name="Android"),
            started_at=_now(), steps=[StepStatus(id=i, label=l) for i, l in CHAT_STEPS],
            android=AndroidInfo(serial=serial, wireless=wireless),
        )

    def _step(self, sid: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == sid)

    async def run(self, progress: ProgressCallback) -> ScanReport:
        from .messaging import analyze_whatsapp, sha256_file

        r = self.report
        evidence = self.work_dir / "android" / r.scan_id
        F = r.findings
        try:
            if not self.authorized:
                raise AdbError("Falta la autorización expresa del propietario para extraer chats")
            if not self.client.available:
                raise AdbError("No se encontró adb. El instalador de la suite lo incluye; reinstala la aplicación o define MMFS_ADB.")

            st = self._step("root")
            st.status = "running"
            await progress(r, 5, "Comprobando acceso root…")
            ident = await self.client.root_id(self.serial)
            if not ident:
                st.status, st.detail = "error", "Sin root"
                F.append(Finding(
                    severity="warning", category="android", title="El equipo no entrega acceso root",
                    detail="Sin root, Android no permite leer las bases de los chats por ADB. Opciones: analizar una "
                           "copia que ya tengas de `msgstore.db`, o usar una extracción completa hecha con otra herramienta.",
                ))
                r.status = "finished"
                r.finished_at = _now()
                for s in r.steps:
                    if s.status == "pending":
                        s.status, s.detail = "skipped", "Requiere root"
                self._save()
                await progress(r, 100, "Sin root: no se extrajeron chats")
                return r
            st.status, st.detail = "done", ident[:60]

            st = self._step("copy")
            st.status = "running"
            await progress(r, 25, "Copiando bases de mensajes…")
            copied: dict[str, list[Path]] = {}
            for pkg, label in CHAT_APPS:
                # Misma disposición que en el equipo (<paquete>/databases) para que otras
                # herramientas, como ALEAPP, reconozcan las bases.
                folder = evidence / pkg / "databases"
                for name in ("msgstore.db", "msgstore.db-wal", "msgstore.db-shm", "wa.db"):
                    dest = folder / name
                    ok = await self.client.copy_root_file(self.serial, f"/data/data/{pkg}/databases/{name}", dest)
                    if ok:
                        copied.setdefault(pkg, []).append(dest)
                        r.artifacts[str(dest)] = sha256_file(dest)
            st.status, st.detail = "done", f"{sum(len(v) for v in copied.values())} fichero(s)"
            if not copied:
                F.append(Finding(severity="info", category="android", title="No se encontraron bases de WhatsApp",
                                 detail="WhatsApp no está instalada o no tiene datos accesibles en este usuario."))

            st = self._step("analyze")
            st.status = "running"
            await progress(r, 60, "Analizando los chats…")
            for pkg, label in CHAT_APPS:
                db = evidence / pkg / "databases" / "msgstore.db"
                if pkg not in copied or not db.exists():
                    continue
                try:
                    summary = analyze_whatsapp(db, evidence / pkg, app=label)
                    r.messaging.append(summary)
                    r.artifacts[summary.csv_path] = summary.csv_sha256
                    F.append(Finding(
                        severity="info", category="android", title=f"{label}: {summary.messages} mensajes en {summary.chats} chats",
                        detail=f"Del {summary.first or '-'} al {summary.last or '-'} (UTC-06:00). "
                               f"{summary.deleted} mensajes eliminados con rastro. CSV firmado con SHA-256.",
                        evidence={"fuente": summary.source, "sha256_fuente": summary.source_sha256,
                                  "csv": summary.csv_path, "sha256_csv": summary.csv_sha256},
                    ))
                except Exception as exc:
                    F.append(Finding(severity="warning", category="android", title=f"No se pudo analizar {label}",
                                     detail=str(exc)))
            st.status = "done"
            F.append(Finding(
                severity="info", category="android", title="Alcance de la extracción de chats",
                detail="Se leyeron solo las bases de WhatsApp. Telegram y Signal no se analizan: Signal cifra su base "
                       "con una clave del almacén seguro del sistema. Los mensajes eliminados y vaciados pueden no "
                       "conservarse. Los archivos multimedia no se copiaron.",
            ))
            r.status = "finished"
        except Exception as exc:
            log.exception("Extracción de chats fallida")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        r.finished_at = _now()
        self._save()
        await progress(r, 100, "Extracción de chats completada" if r.status == "finished" else "Extracción con errores")
        return r

    def _save(self) -> None:
        try:
            reports = self.work_dir / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / f"{self.report.scan_id}.json").write_text(self.report.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            log.warning("No se pudo guardar el informe: %s", exc)
