import { useMemo, useState } from "react";
import type { AppRecord, Finding, ScanReport, Severity } from "../types";

const SEV: Record<Severity, { label: string; text: string; border: string; bg: string; dot: string }> = {
  critical: { label: "Crítico", text: "text-critical", border: "border-critical/40", bg: "bg-critical/10", dot: "bg-critical" },
  warning: { label: "Advertencia", text: "text-caution", border: "border-caution/40", bg: "bg-caution/10", dot: "bg-caution" },
  info: { label: "Información", text: "text-probe", border: "border-probe/30", bg: "bg-probe/5", dot: "bg-probe" },
  clean: { label: "Limpio", text: "text-signal", border: "border-signal/35", bg: "bg-signal/10", dot: "bg-signal" },
};

const VERDICT: Record<Severity, { title: string; body: string }> = {
  critical: {
    title: "Se encontraron indicadores de compromiso",
    body: "Hay coincidencias con indicadores publicados o huellas típicas de spyware. Conserva el equipo tal cual, no lo restablezcas y continúa con la Extracción profunda.",
  },
  warning: {
    title: "Hay elementos que requieren revisión",
    body: "No hay coincidencias con IoC, pero sí configuraciones que pueden dar acceso a terceros. Confirma cada una con el propietario.",
  },
  clean: {
    title: "Sin hallazgos",
    body: "No se encontraron indicadores de compromiso ni configuraciones de riesgo.",
  },
  info: { title: "", body: "" },
};

const ORIGIN: Record<AppRecord["origin"], string> = {
  app_store: "App Store",
  enterprise: "Empresarial / ad-hoc",
  developer: "Desarrollo",
  system: "Sistema",
  unknown: "Sin clasificar",
};

const ORDER: Severity[] = ["critical", "warning", "clean", "info"];

function FindingCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  const s = SEV[f.severity];
  const hasEvidence = Object.keys(f.evidence ?? {}).length > 0;
  return (
    <li className={`rounded-lg border ${s.border} ${s.bg} px-4 py-3`}>
      <div className="flex items-start gap-3">
        <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${s.dot}`} />
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium text-white">{f.title}</p>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-400">{f.detail}</p>
          {hasEvidence && (
            <button onClick={() => setOpen(!open)} className="mt-1.5 font-mono text-[11px] text-slate-500 hover:text-slate-300">
              {open ? "Ocultar evidencia" : "Ver evidencia"}
            </button>
          )}
          {open && (
            <pre className="selectable mt-2 max-h-56 overflow-auto rounded-md bg-ink-950/80 p-3 font-mono text-[11px] text-slate-300">
              {JSON.stringify(f.evidence, null, 2)}
            </pre>
          )}
        </div>
        <span className={`shrink-0 font-mono text-[10px] uppercase tracking-wider ${s.text}`}>{f.category}</span>
      </div>
    </li>
  );
}

type Tab = "findings" | "apps" | "profiles" | "crashes" | "modules" | "iocs" | "steps" | "sim" | "android" | "chats" | "decoded";

interface Props {
  report: ScanReport;
  onRescan: () => void;
  onExport: () => void;
  onCleanup?: () => void;
  onExplore?: () => void;
  onOpenViewer?: () => void;
  onOpenCase?: () => void;
  onOpenDecoded?: (index: number, folder: boolean) => void;
}

export function ScanResults({ report, onRescan, onExport, onCleanup, onExplore, onOpenViewer, onOpenCase, onOpenDecoded }: Props) {
  const [tab, setTab] = useState<Tab>("findings");
  const [appFilter, setAppFilter] = useState<"user" | "all">("user");
  const v = report.status === "failed" ? null : VERDICT[report.verdict];
  const vs = SEV[report.verdict];

  const grouped = useMemo(
    () => ORDER.map((sev) => [sev, report.findings.filter((f) => f.severity === sev)] as const).filter(([, l]) => l.length),
    [report.findings],
  );
  const apps = useMemo(
    () => report.apps.filter((a) => appFilter === "all" || a.origin !== "system"),
    [report.apps, appFilter],
  );

  const deep = report.kind === "deep" || report.kind === "suite";
  const suite = report.kind === "suite";
  const isSim = report.kind === "sim";
  const isAndroid = report.kind === "android" || report.kind === "android_deep";
  const tabs: { id: Tab; label: string; count?: number }[] = isAndroid
    ? [
        { id: "findings", label: "Hallazgos", count: report.findings.length },
        { id: "android", label: "Equipo" },
        ...(report.kind === "android_deep" ? [{ id: "steps" as Tab, label: "Componentes", count: report.steps.length }] : []),
        { id: "apps", label: "Aplicaciones", count: report.apps.filter((a) => a.origin !== "system").length },
        ...(report.messaging?.length ? [{ id: "chats" as Tab, label: "Mensajería", count: report.messaging.length }] : []),
      ]
    : isSim
    ? [
        { id: "findings", label: "Hallazgos", count: report.findings.length },
        { id: "sim", label: "Líneas SIM / eSIM", count: report.sim?.lines.length ?? 0 },
      ]
    : deep
    ? [
        { id: "findings", label: "Hallazgos", count: report.findings.length },
        ...(suite ? [{ id: "steps" as Tab, label: "Módulos ejecutados", count: report.steps.length }] : []),
        { id: "modules", label: "Módulos mvt", count: report.mvt_modules.length },
        { id: "iocs", label: "Indicadores usados", count: report.ioc_sources.length },
        { id: "apps", label: "Aplicaciones", count: report.apps.filter((a) => a.origin !== "system").length },
        { id: "profiles", label: "Perfiles", count: report.profiles.length },
      ]
    : [
        { id: "findings", label: "Hallazgos", count: report.findings.length },
        { id: "apps", label: "Aplicaciones", count: report.apps.filter((a) => a.origin !== "system").length },
        { id: "profiles", label: "Perfiles", count: report.profiles.length },
        { id: "crashes", label: "Registros de fallos", count: report.crashes.length },
      ];

  const decoded = report.decoded ?? [];
  const leappRuns = report.leapp ?? [];
  if (decoded.length || leappRuns.length) {
    tabs.push({ id: "decoded", label: "Artefactos decodificados", count: decoded.length });
  }
  const decodedGroups = useMemo(() => {
    const groups = new Map<string, { tool: string; category: string; records: number; items: typeof decoded }>();
    for (const d of decoded) {
      const key = `${d.tool}|${d.category}`;
      const g = groups.get(key) ?? { tool: d.tool, category: d.category, records: 0, items: [] };
      g.records += d.records;
      g.items.push(d);
      groups.set(key, g);
    }
    return [...groups.values()].sort((a, b) => b.records - a.records);
  }, [decoded]);

  return (
    <section className="panel overflow-hidden">
      <div className="flex items-center justify-between border-b border-ink-700/70 px-5 py-3">
        <h2 className="panel-title">
          {report.kind === "traffic" ? "Resultados de la captura de IP" : report.kind === "android_deep" ? "Resultados de la extracción profunda Android" : isAndroid ? "Resultados del análisis Android" : isSim ? "Resultados del análisis SIM / eSIM" : suite ? "Resultados de MM Forensic Suite" : deep ? "Resultados de la extracción profunda" : "Resultados del escaneo rápido"}
        </h2>
        <div className="flex items-center gap-3">
          <span className="font-mono text-[11px] text-slate-500">
            ID {report.scan_id} · {report.ioc_status}
          </span>
          <button className="btn-ghost !py-1 !text-xs" onClick={onRescan}>
            Repetir
          </button>
          {onOpenViewer && (
            <button className="btn-ghost !py-1 !text-xs" onClick={onOpenViewer}>
              Abrir visor
            </button>
          )}
          {(suite || report.kind === "android_deep") && onOpenCase && (
            <button className="btn-ghost !py-1 !text-xs" onClick={onOpenCase}>
              Carpeta del caso
            </button>
          )}
          {report.kind === "deep" && onExplore && (
            <button className="btn-ghost !py-1 !text-xs" onClick={onExplore}>
              Explorar copia
            </button>
          )}
          {(report.kind === "deep" || report.kind === "android_deep") && onCleanup && (
            <button className="btn-ghost !py-1 !text-xs" onClick={onCleanup}>
              Limpieza segura
            </button>
          )}
          <button className="btn-primary !py-1 !text-xs" onClick={onExport} disabled={report.status === "running"}>
            Exportar informe
          </button>
        </div>
      </div>

      <div className="space-y-4 p-5">
        {report.status === "failed" ? (
          <div className="rounded-lg border border-critical/40 bg-critical/10 p-4 text-sm text-critical">
            El escaneo no pudo completarse: <span className="selectable font-mono">{report.error}</span>
          </div>
        ) : (
          <div className={`flex items-center gap-5 rounded-xl border ${vs.border} ${vs.bg} p-4`}>
            <div className="flex-1">
              <p className={`text-base font-semibold ${vs.text}`}>{v?.title}</p>
              <p className="mt-1 text-sm text-slate-300">{v?.body}</p>
            </div>
            <div className="grid grid-cols-3 gap-2 text-center">
              {(["critical", "warning", "clean"] as Severity[]).map((s) => (
                <div key={s} className="min-w-[78px] rounded-lg border border-ink-700/60 bg-ink-900/70 px-3 py-2">
                  <p className={`font-mono text-xl font-semibold ${SEV[s].text}`}>{report.summary[s]}</p>
                  <p className="text-[10px] uppercase tracking-wider text-slate-500">{SEV[s].label}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="flex gap-1 border-b border-ink-700/60">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`-mb-px border-b-2 px-3 py-2 text-sm transition ${
                tab === t.id ? "border-probe text-white" : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              {t.label} <span className="font-mono text-xs text-slate-500">{t.count}</span>
            </button>
          ))}
        </div>

        {tab === "findings" && (
          <div className="space-y-4">
            {grouped.map(([sev, list]) => (
              <div key={sev}>
                <p className={`mb-2 font-mono text-[11px] uppercase tracking-[0.16em] ${SEV[sev].text}`}>
                  {SEV[sev].label} · {list.length}
                </p>
                <ul className="space-y-2">
                  {list.map((f, i) => (
                    <FindingCard key={`${sev}-${i}`} f={f} />
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}

        {tab === "apps" && (
          <div>
            <div className="mb-2 flex justify-end gap-2 text-xs">
              {(["user", "all"] as const).map((f) => (
                <button
                  key={f}
                  onClick={() => setAppFilter(f)}
                  className={`rounded-md px-2 py-1 ${appFilter === f ? "bg-ink-700 text-white" : "text-slate-400"}`}
                >
                  {f === "user" ? "Solo de usuario" : "Incluir sistema"}
                </button>
              ))}
            </div>
            <table className="selectable w-full text-left text-sm">
              <thead className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="py-2 font-normal">App</th>
                  <th className="py-2 font-normal">Origen</th>
                  <th className="py-2 font-normal">Firma</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-ink-700/40">
                {apps.map((a) => (
                  <tr key={a.bundle_id}>
                    <td className="py-2 pr-3">
                      <p className="text-slate-200">{a.name ?? a.bundle_id}</p>
                      <p className="font-mono text-[11px] text-slate-500">
                        {a.bundle_id}
                        {a.version ? ` · v${a.version}` : ""}
                      </p>
                    </td>
                    <td className="py-2 pr-3">
                      <span
                        className={`rounded px-1.5 py-0.5 text-xs ${
                          a.ioc
                            ? "bg-critical/15 text-critical"
                            : a.origin === "enterprise" || a.origin === "developer"
                              ? "bg-caution/15 text-caution"
                              : "bg-ink-700 text-slate-300"
                        }`}
                      >
                        {a.ioc ? "IoC" : ORIGIN[a.origin]}
                      </span>
                    </td>
                    <td className="py-2 font-mono text-[11px] text-slate-500">{a.signer ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "profiles" &&
          (report.profiles.length === 0 ? (
            <p className="text-sm text-slate-400">No hay perfiles de configuración instalados.</p>
          ) : (
            <ul className="space-y-2">
              {report.profiles.map((p) => (
                <li key={p.identifier} className="rounded-lg border border-ink-700/60 bg-ink-850/60 px-4 py-3 text-sm">
                  <p className="text-white">{p.name ?? p.identifier}</p>
                  <p className="selectable font-mono text-[11px] text-slate-500">
                    {p.identifier}
                    {p.organization ? ` · ${p.organization}` : ""}
                    {p.removal_disallowed ? " · no eliminable" : ""}
                  </p>
                  {p.description && <p className="mt-1 text-xs text-slate-400">{p.description}</p>}
                </li>
              ))}
            </ul>
          ))}

        {tab === "crashes" &&
          (report.crashes.length === 0 ? (
            <p className="text-sm text-slate-400">No hay registros de fallos en el equipo.</p>
          ) : (
            <div className="selectable max-h-80 overflow-auto font-mono text-[12px]">
              {report.crashes.map((c) => (
                <div key={c.path} className={`flex gap-3 py-0.5 ${c.ioc ? "text-critical" : "text-slate-400"}`}>
                  <span className="w-44 shrink-0 text-slate-600">{c.modified?.slice(0, 19).replace("T", " ") ?? "—"}</span>
                  <span className="w-48 shrink-0 truncate text-slate-200">{c.process}</span>
                  <span className="truncate">{c.path}</span>
                </div>
              ))}
            </div>
          ))}

        {tab === "sim" && report.sim && (
          <div className="selectable space-y-3">
            <div className="grid gap-x-6 gap-y-1 font-mono text-[12px] text-slate-300 sm:grid-cols-2">
              <span>Módem celular: {report.sim.has_cellular === null ? "—" : report.sim.has_cellular ? "sí" : "no"}</span>
              <span>IMEI: {report.sim.imei ?? "—"}</span>
              <span>IMEI 2: {report.sim.imei2 ?? "—"}</span>
              <span>MEID: {report.sim.meid ?? "—"}</span>
              <span>EID (eUICC): {report.sim.eid ?? "—"}</span>
              <span>Banda base: {report.sim.baseband_version ?? "—"}</span>
              <span>Estado SIM: {report.sim.sim_status ?? "—"}</span>
              <span>Bandeja SIM: {report.sim.sim_tray_status ?? "—"}</span>
            </div>
            {report.sim.lines.length === 0 && (
              <p className="text-sm text-slate-400">El equipo no entregó datos de ninguna línea.</p>
            )}
            {report.sim.lines.map((ln, i) => (
              <div key={i} className="rounded-lg border border-ink-700/60 bg-ink-850/60 px-4 py-3">
                <p className="text-sm text-white">
                  {ln.slot} · {ln.kind === "esim" ? "eSIM" : ln.kind === "physical" ? "SIM física" : "tipo no determinado"}
                  <span className="font-mono text-xs text-slate-500"> · {ln.carrier ?? ln.carrier_bundle ?? "operadora desconocida"}</span>
                </p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  ICCID {ln.iccid ?? "—"} · IMSI {ln.imsi ?? "—"} · Número {ln.phone_number ?? "—"} · MCC/MNC {ln.mcc ?? "—"}/{ln.mnc ?? "—"}
                </p>
              </div>
            ))}
          </div>
        )}

        {tab === "android" && report.android && (
          <div className="selectable space-y-3 font-mono text-[12px] text-slate-300">
            <div className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
              <span>Fabricante: {report.android.manufacturer ?? "—"}</span>
              <span>Modelo: {report.android.model ?? "—"}</span>
              <span>Android: {report.android.android_version ?? "—"} (SDK {report.android.sdk ?? "—"})</span>
              <span>Parche de seguridad: {report.android.security_patch ?? "—"}</span>
              <span>Arranque verificado: {report.android.verified_boot ?? "—"}</span>
              <span>SELinux: {report.android.selinux ?? "—"}</span>
              <span>Cifrado: {report.android.encryption ?? "—"}</span>
              <span>SIM: {report.android.sim_state ?? "—"} · {report.android.operator ?? "—"}</span>
              <span>Conexión: {report.android.wireless ? "Wi-Fi" : "USB"}</span>
            </div>
            {(
              [
                ["Servicios de accesibilidad", report.android.accessibility_services],
                ["Acceso a notificaciones", report.android.notification_listeners],
                ["Administradores del dispositivo", report.android.device_admins],
              ] as [string, string[]][]
            ).map(([label, list]) => (
              <div key={label}>
                <p className="text-slate-400">{label} ({list.length})</p>
                {list.map((c) => (
                  <p key={c} className="pl-3 text-slate-200">{c}</p>
                ))}
              </div>
            ))}
          </div>
        )}

        {tab === "chats" && (
          <div className="selectable space-y-4">
            {report.messaging.map((m) => (
              <div key={m.app} className="rounded-lg border border-ink-700/60 bg-ink-850/60 px-4 py-3 text-sm text-slate-300">
                <p className="text-white">
                  {m.app}: {m.messages} mensajes · {m.chats} chats · {m.deleted} eliminados
                </p>
                <p className="font-mono text-[11px] text-slate-500">
                  {m.first} → {m.last} · fuente {m.source} SHA-256 {m.source_sha256.slice(0, 16)}…
                </p>
                <p className="font-mono text-[11px] text-slate-500">CSV: {m.csv_path}</p>
                <ul className="mt-2 space-y-0.5 font-mono text-[12px]">
                  {m.top_chats.map((c) => (
                    <li key={c.chat}>
                      {c.name || c.chat} — {c.messages} mensajes (último {c.last})
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}

        {tab === "decoded" && (
          <div className="selectable space-y-4">
            {leappRuns.map((lr, i) => (
              <div key={lr.report_dir} className="rounded-lg border border-ink-700/60 bg-ink-850/60 px-4 py-3 text-sm text-slate-300">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-white">
                    {lr.tool} {lr.version ?? ""}
                    {lr.source ? ` · ${lr.source}` : ""}: {lr.artifacts.toLocaleString("es")} artefactos ·{" "}
                    {lr.records.toLocaleString("es")} registros
                  </p>
                  {onOpenDecoded && (
                    <span className="flex gap-2">
                      <button className="btn-primary !py-1 !text-xs" onClick={() => onOpenDecoded(i, false)}>
                        Abrir informe
                      </button>
                      <button className="btn-ghost !py-1 !text-xs" onClick={() => onOpenDecoded(i, true)}>
                        Carpeta
                      </button>
                    </span>
                  )}
                </div>
                <p className="mt-1 font-mono text-[11px] text-slate-500">
                  {lr.modules_with_data.toLocaleString("es")} de {lr.modules_total.toLocaleString("es")} módulos con datos · horas del
                  informe en {lr.tool === "iLEAPP" ? "hora de Honduras" : "UTC"} · SHA256SUMS {lr.sums_sha256?.slice(0, 16) ?? "—"}…
                </p>
                <p className="font-mono text-[11px] text-slate-500">{lr.report_dir}</p>
              </div>
            ))}
            {decodedGroups.map((g) => (
              <details key={`${g.tool}|${g.category}`} className="rounded-lg border border-ink-700/60 bg-ink-850/50 px-4 py-2 text-sm">
                <summary className="cursor-pointer text-slate-200">
                  {g.category}
                  <span className="ml-2 font-mono text-[11px] text-slate-500">
                    {g.tool} · {g.items.length} artefacto(s) · {g.records.toLocaleString("es")} registros
                  </span>
                </summary>
                <ul className="mt-2 space-y-1 font-mono text-[12px] text-slate-300">
                  {g.items.map((d) => (
                    <li key={`${d.name}|${d.source ?? ""}`}>
                      {d.name} — {d.records.toLocaleString("es")}
                      {d.source && <span className="block truncate text-[11px] text-slate-500">{d.source}</span>}
                    </li>
                  ))}
                </ul>
              </details>
            ))}
            {decoded.length === 0 && <p className="text-sm text-slate-400">La herramienta no encontró artefactos con datos.</p>}
            <p className="text-xs text-slate-500">
              Resumen de lo decodificado por iLEAPP/ALEAPP. El detalle está en el informe de la herramienta; cada dato que se
              use como conclusión debe verificarse en la fuente.
            </p>
          </div>
        )}

        {tab === "steps" && (
          <div className="space-y-1.5">
            {report.steps.map((st) => (
              <div key={st.id} className="flex items-start gap-3 rounded-lg border border-ink-700/60 bg-ink-850/50 px-3 py-2 text-sm">
                <span
                  className={`w-20 shrink-0 font-mono text-[11px] uppercase ${
                    st.status === "done" ? "text-signal" : st.status === "error" ? "text-critical" : "text-slate-500"
                  }`}
                >
                  {{ done: "completo", error: "error", skipped: "omitido", running: "en curso", pending: "pendiente" }[st.status]}
                </span>
                <span className="w-56 shrink-0 text-slate-200">{st.label}</span>
                <span className="selectable min-w-0 flex-1 text-xs text-slate-400">{st.detail}</span>
              </div>
            ))}
          </div>
        )}

        {tab === "modules" && (
          <div className="selectable grid gap-1 font-mono text-[12px] text-slate-400 sm:grid-cols-2 lg:grid-cols-3">
            {report.mvt_modules.length === 0 && <p>mvt no generó resultados.</p>}
            {report.mvt_modules.map((m) => (
              <span key={m}>✓ {m}</span>
            ))}
          </div>
        )}

        {tab === "iocs" &&
          (report.ioc_sources.length === 0 ? (
            <p className="text-sm text-slate-400">No se pudo documentar qué indicadores se usaron.</p>
          ) : (
            <div className="space-y-2">
              <p className="text-xs text-slate-400">
                {report.ioc_status}
                {report.ioc_update ? ` · ${report.ioc_update}` : ""}
              </p>
              {report.ioc_sources.map((s) => (
                <div key={s.sha256 || s.name} className="rounded-lg border border-ink-700/60 bg-ink-850/60 px-4 py-3">
                  <p className="text-sm text-white">
                    {s.name} <span className="font-mono text-xs text-slate-500">· {s.indicators.toLocaleString()} indicadores · {s.modified.slice(0, 10)}</span>
                  </p>
                  <p className="mt-1 text-xs text-slate-400">
                    {Object.entries(s.types).map(([k, v]) => `${k}: ${v.toLocaleString()}`).join(" · ") || "—"}
                  </p>
                  {s.campaigns.length > 0 && <p className="mt-1 text-xs text-slate-500">Campañas / familias: {s.campaigns.join(", ")}</p>}
                  <p className="selectable mt-1 break-all font-mono text-[10px] text-slate-600">SHA-256 {s.sha256}</p>
                </div>
              ))}
            </div>
          ))}

        {report.notes.length > 0 && (
          <div className="rounded-lg border border-caution/40 bg-caution/10 p-3 text-sm text-caution">
            {report.notes.map((n) => (
              <p key={n} className="selectable">{n}</p>
            ))}
          </div>
        )}

        {report.output_dir && (
          <p className="selectable truncate font-mono text-[11px] text-slate-500" title={report.output_dir}>
            Carpeta de trabajo: {report.output_dir}
          </p>
        )}

        {Object.keys(report.artifacts).length > 0 && (
          <div className="rounded-lg border border-ink-700/60 bg-ink-850/50 p-3">
            <p className="panel-title mb-1">Evidencia extraída (SHA-256)</p>
            {Object.entries(report.artifacts).map(([path, hash]) => (
              <p key={path} className="selectable truncate font-mono text-[11px] text-slate-400" title={path}>
                {hash} · {path.split("/").pop()}
              </p>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
