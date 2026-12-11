"""Extracción profunda de un teléfono o tableta Android por ADB (solo lectura).

Componentes seleccionables:
  - analysis:  análisis forense del equipo (datos, seguridad, apps, permisos, red, SIM).
  - bugreport: informe de errores del sistema (registros, dumpsys, estado), equivalente al sysdiagnose.
  - storage:   almacenamiento compartido (/sdcard): fotos, videos, descargas, documentos y
               multimedia de las apps (Android/media), con fechas conservadas.
  - apks:      paquetes APK de las apps instaladas por el usuario.
  - chats:     bases de WhatsApp (solo con root y autorización expresa del propietario).
  - decode:    decodificación ampliada de todo lo anterior con ALEAPP (cientos de artefactos).
La evidencia queda en <carpeta>/evidencia; se calcula SHA-256 y MD5 de cada fichero (hashes.csv)
antes de que ninguna herramienta de decodificación la lea, y el informe de ALEAPP va aparte.

Nada se escribe ni se instala en el equipo: solo `getprop`, `pm`, `dumpsys`, `ls`, `df`,
`adb pull` sobre rutas de una lista cerrada y `adb bugreport`.
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import logging
import re
import shutil
import uuid
from pathlib import Path

from .adb_client import NOT_FOUND, AdbClient, AdbError
from .android_scanner import (
    AndroidChatsScan, AndroidScan, ProgressCallback, _now, parse_packages,
)
from .models import AndroidInfo, DeviceInfo, Finding, ScanReport, StepStatus

log = logging.getLogger("engine.android")

COMPONENTS = ["analysis", "bugreport", "storage", "apks", "chats", "decode"]
STEPS = [
    ("analysis", "Análisis forense del equipo"),
    ("bugreport", "Informe de errores del sistema (bugreport)"),
    ("storage", "Almacenamiento compartido (fotos, descargas, multimedia)"),
    ("apks", "Paquetes APK de las apps del usuario"),
    ("chats", "Chats de WhatsApp (root)"),
    ("hashes", "Huellas SHA-256 y MD5 de la evidencia"),
    ("decode", "Decodificación ampliada (ALEAPP)"),
]
# Peso de cada paso en la barra de progreso
WEIGHTS = {"analysis": 15, "bugreport": 20, "storage": 45, "apks": 10, "chats": 5, "hashes": 5, "decode": 15}
# Carpetas de /sdcard/Android que se pueden leer sin root (data y obb están protegidas desde Android 11).
ANDROID_READABLE = ["media"]
NEED_FACTOR = 1.1
BUGREPORT_MARGIN = 300 * 1024 * 1024
DF_RE = re.compile(r"^\S+\s+(\d+)\s+(\d+)\s+(\d+)", re.M)


class AndroidDeepError(Exception):
    pass


def parse_df_used(text: str) -> int | None:
    """Bytes usados según `df /sdcard` (bloques de 1 KiB)."""
    m = DF_RE.search(text)
    return int(m.group(2)) * 1024 if m else None


def needed_bytes(used: int | None, components: list[str]) -> int | None:
    if used is None:
        return None
    need = BUGREPORT_MARGIN if "bugreport" in components else 0
    if "storage" in components:
        need += int(used * NEED_FACTOR)
    return need


class AndroidDeepExtraction:
    def __init__(self, serial: str, work_dir: Path, client: AdbClient | None = None,
                 components: list[str] | None = None, storage_dir: Path | None = None,
                 authorized: bool = False, chats_authorized: bool = False, wireless: bool = False,
                 device_meta: dict | None = None, update_iocs: bool = True, leapp_runner=None) -> None:
        self.leapp_run = leapp_runner
        self.client = client or AdbClient()
        self.work_dir = work_dir
        self.serial = serial
        self.components = [c for c in COMPONENTS if c in (components or COMPONENTS)]
        if not self.components:
            raise AndroidDeepError("Selecciona al menos un componente")
        if not authorized:
            raise AndroidDeepError("Falta la autorización expresa del propietario")
        if "chats" in self.components and not chats_authorized:
            raise AndroidDeepError("Los chats requieren la autorización específica del propietario")
        self.update_iocs = update_iocs
        meta = device_meta or {}
        scan_id = uuid.uuid4().hex[:12]
        self.root = (storage_dir or work_dir) / "android_deep" / scan_id
        self.evidence = self.root / "evidencia"
        self.report = ScanReport(
            scan_id=scan_id, kind="android_deep", udid=f"android:{serial}",
            device=DeviceInfo(udid=serial, connection="Wi-Fi" if wireless else "USB", os_name="Android",
                              device_name=meta.get("model"), marketing_name=_title(meta)),
            started_at=_now(), steps=[StepStatus(id=i, label=l) for i, l in STEPS],
            android=AndroidInfo(serial=serial, wireless=wireless, model=meta.get("model"),
                                manufacturer=meta.get("manufacturer"), android_version=meta.get("android_version")),
            output_dir=str(self.root),
        )
        for st in self.report.steps:
            if st.id != "hashes" and st.id not in self.components:
                st.status, st.detail = "skipped", "No seleccionado"

    def _step(self, sid: str) -> StepStatus:
        return next(s for s in self.report.steps if s.id == sid)

    def _base(self, sid: str) -> int:
        done = 0
        for s, _ in STEPS:
            if s == sid:
                break
            if s in self.components or s == "hashes":
                done += WEIGHTS[s]
        total = sum(WEIGHTS[s] for s in WEIGHTS if s in self.components or s == "hashes")
        return int(done / total * 100)

    def _span(self, sid: str) -> int:
        total = sum(WEIGHTS[s] for s in WEIGHTS if s in self.components or s == "hashes")
        return int(WEIGHTS[sid] / total * 100)

    # ----------------------------------------------------------------------- run
    async def run(self, progress: ProgressCallback) -> ScanReport:
        r = self.report
        try:
            if not self.client.available:
                raise AdbError(NOT_FOUND)
            self.evidence.mkdir(parents=True, exist_ok=True)
            steps = [("analysis", self._analysis), ("bugreport", self._bugreport), ("storage", self._storage),
                     ("apks", self._apks), ("chats", self._chats)]
            for sid, fn in steps:
                if sid not in self.components:
                    continue
                st = self._step(sid)
                st.status = "running"
                await progress(r, self._base(sid), f"{st.label}…")
                try:
                    st.detail = await fn(progress) or ""
                    if st.status == "running":
                        st.status = "done"
                except AdbError as exc:
                    st.status, st.detail = "error", str(exc)
                    r.findings.append(Finding(severity="warning", category="android",
                                              title=f"No se pudo completar: {st.label}", detail=str(exc)))
            st = self._step("hashes")
            st.status = "running"
            await progress(r, self._base("hashes"), "Calculando huellas de la evidencia…")
            st.detail = await asyncio.to_thread(self._hashes)
            st.status = "done"
            if "decode" in self.components:
                await self._decode(progress)
            r.findings.append(Finding(
                severity="info", category="android", title="Alcance de la extracción profunda por ADB",
                detail="Se copió lo que Android permite leer por ADB al usuario de shell: almacenamiento compartido, "
                       "APK de las apps del usuario, informe de errores del sistema y, con root y autorización, las "
                       "bases de WhatsApp. Sin root no se leen los datos privados de las apps (/data/data) ni "
                       "Android/data. No se modificó el equipo. Que no haya hallazgos no garantiza que el equipo "
                       "esté libre de compromiso: no se encontraron indicadores de compromiso en las fuentes analizadas.",
            ))
            r.status = "finished"
        except Exception as exc:
            log.exception("Extracción profunda Android fallida")
            r.status, r.error = "failed", str(exc)
            for s in r.steps:
                if s.status == "running":
                    s.status, s.detail = "error", str(exc)
        r.finished_at = _now()
        self._save()
        await progress(r, 100, "Extracción profunda completada" if r.status == "finished" else "Extracción con errores")
        return r

    # --------------------------------------------------------------------- pasos
    async def _sub(self, sid: str, scan, progress: ProgressCallback) -> ScanReport:
        base, span = self._base(sid), self._span(sid)

        async def sub_progress(_rep: ScanReport, pct: int, msg: str) -> None:
            await progress(self.report, base + int(pct * span / 100), msg)

        return await scan.run(sub_progress)

    async def _analysis(self, progress: ProgressCallback) -> str:
        scan = AndroidScan(self.serial, self.evidence, self.client, update_iocs=self.update_iocs,
                           wireless=self.report.android.wireless if self.report.android else False)
        sub = await self._sub("analysis", scan, progress)
        r = self.report
        r.android = sub.android
        r.apps, r.ioc_status, r.ioc_sources, r.ioc_update = sub.apps, sub.ioc_status, sub.ioc_sources, sub.ioc_update
        r.findings.extend(f for f in sub.findings if f.title != "Alcance de la revisión por ADB")
        r.artifacts.update(sub.artifacts)
        if sub.android and r.device:
            r.device.device_name = sub.android.model or r.device.device_name
            r.device.os_version = sub.android.android_version
        if sub.status != "finished":
            raise AdbError(sub.error or "El análisis no terminó")
        return f"{len(sub.findings)} hallazgo(s), {len(sub.apps)} app(s)"

    async def _bugreport(self, _progress: ProgressCallback) -> str:
        dest = self.evidence / "bugreport" / f"bugreport-{self.serial.replace(':', '_')}.zip"
        res = await self.client.bugreport(self.serial, dest)
        if not dest.exists():
            # Algunos equipos guardan el .zip con otro nombre dentro de la carpeta indicada.
            found = sorted(dest.parent.glob("*.zip"))
            if not found:
                raise AdbError((res.stderr or res.stdout or "bugreport no generó el archivo").strip()[:300])
            dest = found[0]
        return f"{dest.name} ({dest.stat().st_size // (1024 * 1024)} MB)"

    async def _storage(self, progress: ProgressCallback) -> str:
        listing = await self.client.shell(self.serial, "ls", "-1", "/sdcard/", timeout=30)
        entries = [e.strip() for e in listing.stdout.splitlines() if e.strip() and not e.startswith("ls:")]
        targets: list[str] = []
        for e in entries:
            if e in (".", ".."):
                continue
            if e == "Android":
                targets += [f"Android/{x}" for x in ANDROID_READABLE]
            else:
                targets.append(e)
        dest_root = self.evidence / "almacenamiento"
        base, span = self._base("storage"), self._span("storage")
        ok, failed = 0, []
        for i, rel in enumerate(targets):
            await progress(self.report, base + int(i / max(len(targets), 1) * span), f"Copiando /sdcard/{rel}…")
            local = dest_root / rel
            res = await self.client.pull(self.serial, f"/sdcard/{rel}", local)
            if res.ok:
                ok += 1
            else:
                msg = (res.stderr or res.stdout).strip().splitlines()
                failed.append(f"{rel}: {msg[-1] if msg else 'error'}")
        if failed:
            self.report.findings.append(Finding(
                severity="info", category="android", title="Elementos del almacenamiento no copiados por completo",
                detail="; ".join(failed[:20]) + (" …" if len(failed) > 20 else ""),
            ))
        return f"{ok} de {len(targets)} elemento(s) copiados"

    async def _apks(self, _progress: ProgressCallback) -> str:
        res = await self.client.shell(self.serial, "pm", "list", "packages", "-3", "-f", "-i", timeout=60)
        packages = parse_packages(res.stdout)
        dest = self.evidence / "apks"
        ok = 0
        for pkg, info in sorted(packages.items()):
            path = info.get("path") or ""
            if not path.endswith(".apk"):
                continue
            try:
                out = await self.client.pull(self.serial, path, dest / f"{pkg}.apk", timeout=900)
            except AdbError:
                continue
            ok += int(out.ok)
        return f"{ok} de {len(packages)} APK copiados"

    async def _chats(self, progress: ProgressCallback) -> str:
        scan = AndroidChatsScan(self.serial, self.evidence, self.client, authorized=True)
        sub = await self._sub("chats", scan, progress)
        r = self.report
        r.messaging.extend(sub.messaging)
        r.findings.extend(f for f in sub.findings if f.title != "Alcance de la extracción de chats")
        r.artifacts.update(sub.artifacts)
        if sub.status != "finished":
            raise AdbError(sub.error or "La extracción de chats no terminó")
        root_step = next((s for s in sub.steps if s.id == "root"), None)
        if root_step and root_step.status == "error":
            self._step("chats").status = "skipped"
            return "Sin root: no se copiaron chats"
        return f"{sum(m.messages for m in sub.messaging)} mensaje(s)"

    def _hashes(self) -> str:
        out = self.root / "hashes.csv"
        count = total = 0
        with open(out, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["ruta", "bytes", "sha256", "md5"])
            for path in sorted(self.evidence.rglob("*")):
                if not path.is_file():
                    continue
                sha, md5 = hashlib.sha256(), hashlib.md5()
                with open(path, "rb") as f:
                    while chunk := f.read(1 << 20):
                        sha.update(chunk)
                        md5.update(chunk)
                size = path.stat().st_size
                w.writerow([path.relative_to(self.root).as_posix(), size, sha.hexdigest(), md5.hexdigest()])
                count += 1
                total += size
        self.report.artifacts[str(out)] = hashlib.sha256(out.read_bytes()).hexdigest()
        return f"{count} fichero(s), {total / (1024 ** 3):.2f} GB"

    async def _decode(self, progress: ProgressCallback) -> None:
        """ALEAPP sobre la carpeta de evidencia (después de calcular sus huellas)."""
        from . import leapp

        r = self.report
        st = self._step("decode")
        st.status = "running"
        base, span = self._base("decode"), self._span("decode")
        await progress(r, base, "Decodificando artefactos con ALEAPP…")
        loop = asyncio.get_running_loop()
        last = [0.0]

        def on_progress(fraction: float, message: str) -> None:
            now = loop.time()
            if now - last[0] < 1.0 and fraction < 1.0:
                return
            last[0] = now
            loop.create_task(progress(r, min(base + int(fraction * span * 0.95), 99), message))

        runner = self.leapp_run or leapp.run
        try:
            outcome = await runner("aleapp", "fs", [self.evidence], self.root / "decodificacion", on_progress)
        except leapp.LeappUnavailable as exc:
            st.status, st.detail = "skipped", str(exc)
            return
        except Exception as exc:
            st.status, st.detail = "error", str(exc)
            log.warning("ALEAPP falló: %s", exc)
            r.findings.append(Finding(severity="warning", category="decodificacion",
                                      title="La decodificación ampliada no se completó", detail=str(exc)))
            return
        r.findings.append(leapp.finding(outcome))
        r.decoded += outcome.decoded
        r.leapp.append(outcome.run)
        r.artifacts.update(outcome.artifacts)
        st.status = "done"
        st.detail = f"{outcome.run.artifacts:,} artefactos · {outcome.run.records:,} registros"

    def _save(self) -> None:
        try:
            reports = self.work_dir / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / f"{self.report.scan_id}.json").write_text(self.report.model_dump_json(indent=2), encoding="utf-8")
            if self.root.exists():
                (self.root / "informe.json").write_text(self.report.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            log.warning("No se pudo guardar el informe: %s", exc)


def _title(meta: dict) -> str | None:
    brand = (meta.get("manufacturer") or meta.get("brand") or "").strip()
    model = (meta.get("model") or "").strip()
    if brand and model and not model.lower().startswith(brand.lower()):
        return f"{brand.capitalize()} {model}"
    return model or (brand.capitalize() if brand else None)


def free_bytes(path: Path) -> int | None:
    try:
        p = path
        while not p.exists() and p != p.parent:
            p = p.parent
        return shutil.disk_usage(p).free
    except OSError:
        return None
