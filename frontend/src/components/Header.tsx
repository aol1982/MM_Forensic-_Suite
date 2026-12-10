import type { EnginePhase } from "../hooks/useEngine";
import type { HostEnvironment } from "../types";
import { StatusDot } from "./StatusDot";
import { ThemePicker } from "./ThemePicker";

const PHASE: Record<EnginePhase, { label: string; status: "ok" | "warning" | "error" | "info" }> = {
  starting: { label: "Iniciando motor", status: "info" },
  connecting: { label: "Conectando", status: "warning" },
  online: { label: "Motor en línea", status: "ok" },
  offline: { label: "Motor detenido", status: "error" },
};

interface Props {
  phase: EnginePhase;
  host: HostEnvironment | null;
  onCleanup?: () => void;
  cleanupRunning?: boolean;
}

export function Header({ phase, host, onCleanup, cleanupRunning }: Props) {
  const p = PHASE[phase];
  return (
    <header className="flex items-center justify-between border-b border-ink-700/70 px-6 py-3.5">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center overflow-hidden rounded-lg border border-probe/30 bg-white/95 p-1">
          <img src="/mm-logo.png" alt="MM" className="h-full w-full object-contain" />
        </div>
        <div>
          <h1 className="text-[15px] font-semibold tracking-tight text-white">MM Forensic Suite</h1>
          <p className="font-mono text-[11px] text-slate-500">MM Consulting · Extracción y análisis forense · iPhone / iPad / Android</p>
        </div>
      </div>

      <div className="flex items-center gap-5 font-mono text-xs text-slate-400">
        {host && (
          <span className="hidden md:inline">
            {host.os} {host.os_version} · {host.arch} · motor v{host.engine_version}
          </span>
        )}
        <ThemePicker />
        {onCleanup && (
          <button
            onClick={onCleanup}
            disabled={phase !== "online"}
            className="rounded-full border border-ink-700 px-3 py-1.5 text-slate-300 transition hover:border-critical/60 hover:text-white disabled:opacity-40"
          >
            {cleanupRunning ? "Limpiando…" : "Limpieza segura"}
          </button>
        )}
        <span className="flex items-center gap-2 rounded-full border border-ink-700 bg-ink-850 px-3 py-1.5">
          <StatusDot status={p.status} pulse={phase !== "offline"} />
          {p.label}
        </span>
      </div>
    </header>
  );
}
