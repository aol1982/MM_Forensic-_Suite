"""Exportación de informes en JSON y PDF con huellas SHA-256.

Para cada escaneo se genera, en <carpeta de trabajo>/exports/<scan_id>/:
  informe_<scan_id>.json    datos completos del informe + metadatos del examen
  informe_<scan_id>.pdf     informe legible para el expediente
  informe_<scan_id>.sha256  manifiesto con la huella de ambos ficheros (formato sha256sum)

El PDF incluye la huella del JSON, de modo que ambos documentos quedan ligados.
"""
from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from . import __version__
from .models import ScanReport

SEVERITY_LABEL = {"critical": "CRÍTICO", "warning": "ADVERTENCIA", "info": "INFORMACIÓN", "clean": "LIMPIO"}
SEVERITY_ORDER = ["critical", "warning", "clean", "info"]
VERDICT_TEXT = {
    "critical": "Se encontraron indicadores de compromiso.",
    "warning": "Hay elementos que requieren revisión.",
    "clean": "Sin hallazgos de compromiso.",
    "info": "",
}
STEP_LABEL = {"pending": "pendiente", "running": "en curso", "done": "completado",
              "skipped": "omitido", "error": "error"}
ORIGIN_LABEL = {
    "app_store": "App Store", "enterprise": "Empresarial / ad-hoc", "developer": "Desarrollo",
    "system": "Sistema", "unknown": "Sin clasificar",
}

# Helvetica (fuente base del PDF) solo cubre Latin-1: se sustituyen los caracteres que no cubre.
_REPLACEMENTS = {"…": "...", "—": "-", "–": "-", "“": '"', "”": '"', "‘": "'", "’": "'",
                 "✓": "OK", "·": "-", "›": ">", "•": "-", "→": "->"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _txt(value: object) -> str:
    text = "" if value is None else str(value)
    for a, b in _REPLACEMENTS.items():
        text = text.replace(a, b)
    return escape(text.encode("latin-1", "replace").decode("latin-1"))


def build_json(report: ScanReport, meta: dict) -> dict:
    return {
        "format": "ios-info-extrac/report",
        "format_version": 1,
        "generated_at": meta["generated_at"],
        "tool": {"name": "MM Forensic Suite", "version": __version__},
        "examination": {k: meta.get(k) for k in ("examiner", "case_number", "notes")},
        "host": meta["host"],
        "report": report.model_dump(mode="json"),
    }


def build_pdf(report: ScanReport, meta: dict, json_sha256: str, dest: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    base = ParagraphStyle("base", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=base, fontSize=7.5, leading=10, textColor=colors.HexColor("#555555"))
    mono = ParagraphStyle("mono", parent=base, fontName="Courier", fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=16, leading=20, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=11, leading=14,
                        spaceBefore=10, spaceAfter=4, alignment=TA_LEFT)
    sev_hex = {"critical": "#c62839", "warning": "#b7791f", "clean": "#1f8a5b", "info": "#2b6cb0"}
    sev_colors = {k: colors.HexColor(v) for k, v in sev_hex.items()}

    d = report.device
    kind = {"deep": "Extracción profunda", "sim": "Análisis de SIM y eSIM",
            "suite": "Ejecución de MM Forensic Suite", "android": "Análisis de equipo Android (ADB)", "android_deep": "Extracción profunda de equipo Android (ADB)", "traffic": "Captura de direcciones IP"}.get(report.kind, "Escaneo rápido")
    story: list = [
        Paragraph("Informe de auditoría forense", h1),
        Paragraph(_txt(f"{kind} de dispositivo iOS/iPadOS · ID {report.scan_id}"), small),
        Spacer(1, 6),
    ]

    def kv_table(rows: list[tuple[str, object]]) -> Table:
        t = Table([[Paragraph(f"<b>{_txt(k)}</b>", base), Paragraph(_txt(v if v not in (None, "") else "-"), base)]
                   for k, v in rows], colWidths=[45 * mm, 125 * mm])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("TOPPADDING", (0, 0), (-1, -1), 3),
        ]))
        return t

    story += [Paragraph("Datos del examen", h2), kv_table([
        ("Perito / examinador", meta.get("examiner")),
        ("Número de caso", meta.get("case_number")),
        ("Inicio del análisis (UTC)", report.started_at),
        ("Fin del análisis (UTC)", report.finished_at),
        ("Informe generado (UTC)", meta["generated_at"]),
        ("Herramienta", f"MM Forensic Suite {__version__}"),
        ("Equipo del examinador", f"{meta['host']['os']} {meta['host']['os_version']} ({meta['host']['arch']})"),
        ("Indicadores IoC", report.ioc_status),
        ("Actualización de indicadores", report.ioc_update),
        ("Observaciones", meta.get("notes")),
    ])]

    story += [Paragraph("Dispositivo analizado", h2), kv_table([
        ("Modelo", f"{d.marketing_name} ({d.product_type})" if d else None),
        ("Sistema", f"{d.os_name} {d.os_version} ({d.build_version})" if d else None),
        ("Nombre", d.device_name if d else None),
        ("UDID", report.udid),
        ("Conexión", d.connection if d else None),
    ])]

    s = report.summary
    verdict_color = sev_colors.get(report.verdict, colors.black)
    verdict = Table([[
        Paragraph(f"<b>{_txt(VERDICT_TEXT.get(report.verdict, ''))}</b>",
                  ParagraphStyle("v", parent=base, textColor=verdict_color, fontSize=11, leading=14)),
        Paragraph(_txt(f"Críticos: {s['critical']}   Advertencias: {s['warning']}   Limpios: {s['clean']}"), base),
    ]], colWidths=[100 * mm, 70 * mm])
    verdict.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.8, verdict_color),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fafafa")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [Paragraph("Resultado", h2), verdict]
    if report.status == "failed":
        story.append(Paragraph(_txt(f"El análisis no se completó: {report.error}"), base))

    story.append(Paragraph("Hallazgos", h2))
    for sev in SEVERITY_ORDER:
        for f in (x for x in report.findings if x.severity == sev):
            evidence = json.dumps(f.evidence, ensure_ascii=False, indent=1)[:1200] if f.evidence else ""
            block = [
                Paragraph(f'<font color="{sev_hex[sev]}"><b>[{SEVERITY_LABEL[sev]}]</b></font> '
                          f"<b>{_txt(f.title)}</b> <font size=7 color='#888888'>({_txt(f.category)})</font>", base),
                Paragraph(_txt(f.detail), small),
            ]
            if evidence:
                block.append(Paragraph(_txt(evidence).replace("\n", "<br/>"), mono))
            block.append(Spacer(1, 5))
            story.append(KeepTogether(block))

    if report.steps:
        story += [Paragraph("Pasos del análisis", h2), kv_table(
            [(st.label, f"{STEP_LABEL.get(st.status, st.status)}{(' - ' + st.detail) if st.detail else ''}")
             for st in report.steps]
        )]

    user_apps = [a for a in report.apps if a.origin != "system"]
    if user_apps:
        rows = [[Paragraph("<b>Aplicación</b>", small), Paragraph("<b>Origen</b>", small), Paragraph("<b>Firma</b>", small)]]
        rows += [[Paragraph(_txt(f"{a.name or ''} ({a.bundle_id}) {('v' + a.version) if a.version else ''}"), small),
                  Paragraph(_txt("IoC" if a.ioc else ORIGIN_LABEL.get(a.origin, a.origin)), small),
                  Paragraph(_txt(a.signer or "-"), small)] for a in user_apps]
        t = Table(rows, colWidths=[85 * mm, 30 * mm, 55 * mm], repeatRows=1)
        t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story += [Paragraph(_txt(f"Aplicaciones de usuario ({len(user_apps)})"), h2), t]

    if report.profiles:
        story += [Paragraph("Perfiles de configuración", h2), kv_table(
            [(p.name or p.identifier, f"{p.identifier} - {p.organization or ''}") for p in report.profiles]
        )]

    if report.ioc_sources:
        total = sum(src.indicators for src in report.ioc_sources)
        story += [Paragraph(_txt(f"Indicadores de compromiso utilizados ({total:,} en {len(report.ioc_sources)} fichero(s))"), h2),
                  Paragraph("Ficheros STIX2 contra los que se comparó el análisis. La huella SHA-256 permite "
                            "demostrar exactamente qué versión se usó.", small), Spacer(1, 3)]
        for src in report.ioc_sources:
            types = ", ".join(f"{k}: {v:,}" for k, v in src.types.items()) or "-"
            campaigns = ", ".join(src.campaigns) or "-"
            story.append(KeepTogether([
                Paragraph(f"<b>{_txt(src.name)}</b> - {src.indicators:,} indicadores - "
                          f"modificado {_txt(src.modified[:10])}", base),
                Paragraph(_txt(f"Tipos: {types}"), small),
                Paragraph(_txt(f"Campañas / familias: {campaigns}"), small),
                Paragraph(_txt(f"SHA-256 {src.sha256}"), mono),
                Spacer(1, 4),
            ]))
    elif report.kind in ("deep", "suite"):
        story += [Paragraph("Indicadores de compromiso utilizados", h2),
                  Paragraph("No se pudo documentar qué indicadores se usaron en este análisis.", small)]

    an = report.android
    if an is not None:
        story.append(Paragraph("Equipo Android", h2))
        story.append(kv_table([
            ("Fabricante / modelo", f"{an.manufacturer or '-'} {an.model or ''}"),
            ("Android / SDK", f"{an.android_version or '-'} / {an.sdk or '-'}"),
            ("Parche de seguridad", an.security_patch), ("Arranque verificado", an.verified_boot),
            ("SELinux", an.selinux), ("Cifrado", an.encryption), ("Número de serie", an.serial),
            ("Conexión", "Wi-Fi" if an.wireless else "USB"),
            ("Accesibilidad", ", ".join(an.accessibility_services) or "ninguno"),
            ("Acceso a notificaciones", ", ".join(an.notification_listeners) or "ninguno"),
            ("Administradores", ", ".join(an.device_admins) or "ninguno"),
        ]))

    for m in report.messaging:
        story.append(Paragraph(_txt(f"Mensajería: {m.app}"), h2))
        story.append(kv_table([
            ("Fuente", f"{m.source} (SHA-256 {m.source_sha256})"),
            ("Mensajes / chats / eliminados", f"{m.messages} / {m.chats} / {m.deleted}"),
            ("Período (UTC-06:00)", f"{m.first} a {m.last}"),
            ("CSV exportado", f"{m.csv_path} (SHA-256 {m.csv_sha256})"),
        ]))

    for lr in report.leapp:
        zona = "hora de Honduras (UTC-06:00)" if lr.tool == "iLEAPP" else "UTC"
        story.append(Paragraph(_txt(f"Decodificación ampliada: {lr.tool} {lr.version or ''}"
                                    + (f" ({lr.source})" if lr.source else "")), h2))
        story.append(kv_table([
            ("Artefactos con datos / registros", f"{lr.artifacts:,} / {lr.records:,}"),
            ("Módulos ejecutados / con datos", f"{lr.modules_total:,} / {lr.modules_with_data:,}"),
            ("Informe completo", lr.index_html or lr.report_dir),
            ("Huellas del informe", f"{lr.sums_file} (SHA-256 {lr.sums_sha256})"),
            ("Horas del informe de la herramienta", zona),
        ]))
    if report.decoded:
        by_cat: dict[tuple[str, str], list[int]] = {}
        for d in report.decoded:
            agg = by_cat.setdefault((d.tool, d.category), [0, 0])
            agg[0] += 1
            agg[1] += d.records
        rows = [[Paragraph("<b>Herramienta</b>", small), Paragraph("<b>Categoría</b>", small),
                 Paragraph("<b>Artefactos</b>", small), Paragraph("<b>Registros</b>", small)]]
        for (tool, cat), (n, recs) in sorted(by_cat.items(), key=lambda kv: (kv[0][0], -kv[1][1])):
            rows.append([Paragraph(_txt(tool), small), Paragraph(_txt(cat), small),
                         Paragraph(f"{n:,}", small), Paragraph(f"{recs:,}", small)])
        t = Table(rows, colWidths=[25 * mm, 95 * mm, 25 * mm, 25 * mm], repeatRows=1)
        t.setStyle(TableStyle([
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef3f8")),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 2),
        ]))
        story += [Paragraph("Artefactos decodificados por categoría", h2), t, Paragraph(
            "Resumen de lo decodificado por iLEAPP/ALEAPP (Alexis Brignoni y colaboradores, licencia MIT). El detalle "
            "de cada artefacto, con su archivo de origen, está en el informe completo de la herramienta. Cada dato "
            "que se use como conclusión debe verificarse en la fuente.", small)]

    sim = report.sim
    if sim is not None:
        story.append(Paragraph("SIM física y eSIM", h2))
        story.append(kv_table([
            ("Módem celular", {True: "Sí", False: "No", None: "Sin determinar"}[sim.has_cellular]),
            ("IMEI", sim.imei), ("IMEI 2", sim.imei2), ("MEID", sim.meid),
            ("EID (eUICC)", sim.eid), ("Banda base", sim.baseband_version),
            ("Estado de la SIM", sim.sim_status), ("Bandeja SIM", sim.sim_tray_status),
        ]))
        for ln in sim.lines:
            tipo = {"physical": "SIM física", "esim": "eSIM"}.get(ln.kind, "Tipo no determinado")
            story += [Spacer(1, 4), kv_table([
                (f"{ln.slot} ({tipo})", ln.carrier or ln.carrier_bundle), ("ICCID", ln.iccid), ("IMSI", ln.imsi),
                ("Número", ln.phone_number), ("MCC / MNC", f"{ln.mcc or '-'} / {ln.mnc or '-'}"),
                ("Estado", ln.status),
            ])]
        story.append(Paragraph(
            "Los datos son los que el equipo entrega por USB. Los desvíos de llamadas, el PIN y la lista de planes "
            "eSIM se verifican en el equipo y con la operadora.", small))

    if report.mvt_modules:
        story += [Paragraph(_txt(f"Módulos de mvt-ios ejecutados ({len(report.mvt_modules)})"), h2),
                  Paragraph(_txt(", ".join(report.mvt_modules)), small)]

    story.append(Paragraph("Integridad", h2))
    integrity = [("SHA-256 del informe JSON", json_sha256)]
    integrity += [(f"SHA-256 de {Path(p).name}", h) for p, h in report.artifacts.items()]
    story.append(Table(
        [[Paragraph(f"<b>{_txt(k)}</b>", small), Paragraph(_txt(v), mono)] for k, v in integrity],
        colWidths=[55 * mm, 115 * mm],
    ))
    story += [Spacer(1, 8), Paragraph(
        "La huella SHA-256 del propio PDF figura en el fichero .sha256 que acompaña a este informe. "
        "Ausencia de hallazgos no equivale a garantía de que el dispositivo no esté comprometido.", small)]

    def footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#888888"))
        canvas.drawString(15 * mm, 10 * mm, f"MM Forensic Suite {__version__} - ID {report.scan_id} - UDID {report.udid}")
        canvas.drawRightString(195 * mm, 10 * mm, f"Página {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(dest), pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"Informe {report.scan_id}", author=meta.get("examiner") or "",
                            subject="Auditoría forense iOS/iPadOS", creator=f"MM Forensic Suite {__version__}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)


def _host_info() -> dict:
    system = platform.system()
    if system == "Darwin":
        name, version = "macOS", platform.mac_ver()[0]
    elif system == "Windows":
        name, version = "Windows", platform.version()
    else:
        name = "Linux"
        try:
            version = platform.freedesktop_os_release().get("PRETTY_NAME", platform.release())
        except (OSError, AttributeError):
            version = platform.release()
    return {"os": name, "os_version": version, "arch": platform.machine()}


def export_report(report: ScanReport, out_root: Path, examiner: str | None = None,
                  case_number: str | None = None, notes: str | None = None) -> dict:
    out_dir = out_root / report.scan_id
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "examiner": (examiner or "").strip() or None,
        "case_number": (case_number or "").strip() or None,
        "notes": (notes or "").strip() or None,
        "host": _host_info(),
    }

    json_path = out_dir / f"informe_{report.scan_id}.json"
    json_path.write_text(json.dumps(build_json(report, meta), ensure_ascii=False, indent=2), encoding="utf-8")
    json_hash = sha256_file(json_path)

    pdf_path = out_dir / f"informe_{report.scan_id}.pdf"
    build_pdf(report, meta, json_hash, pdf_path)
    pdf_hash = sha256_file(pdf_path)

    manifest = out_dir / f"informe_{report.scan_id}.sha256"
    manifest.write_text(f"{json_hash}  {json_path.name}\n{pdf_hash}  {pdf_path.name}\n", encoding="utf-8")

    return {
        "scan_id": report.scan_id,
        "directory": str(out_dir),
        "files": {
            "json": {"path": str(json_path), "sha256": json_hash},
            "pdf": {"path": str(pdf_path), "sha256": pdf_hash},
            "manifest": {"path": str(manifest)},
        },
    }
