import type { EnginePhase } from "../hooks/useEngine";
import type { HostEnvironment } from "../types";
import { StatusDot } from "./StatusDot";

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
        <div className="grid h-9 w-9 place-items-center rounded-lg border border-probe/40 bg-probe/10">
          <svg viewBox="0 0 24 24" className="h-5 w-5 text-probe" fill="none" stroke="currentColor" strokeWidth="1.7">
            <path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z" />
            <circle cx="11.5" cy="11.5" r="3" />
            <path d="m13.7 13.7 2.3 2.3" />
          </svg>
        </div>
        <div>
          <h1 className="text-[15px] font-semibold tracking-tight text-white">iOS Info Extrac</h1>
          <p className="font-mono text-[11px] text-slate-500">Auditoría forense local · iPhone / iPad</p>
        </div>
      </div>

      <div className="flex items-center gap-5 font-mono text-xs text-slate-400">
        {host && (
          <span className="hidden md:inline">
            {host.os} {host.os_version} · {host.arch} · motor v{host.engine_version}
          </span>
        )}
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
