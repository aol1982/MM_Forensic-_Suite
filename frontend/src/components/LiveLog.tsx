import { useEffect, useRef } from "react";
import type { LogEntry, LogLevel } from "../types";
import { formatTime } from "../lib/format";

const LEVEL: Record<LogLevel, string> = {
  debug: "text-slate-500",
  info: "text-probe",
  warning: "text-caution",
  error: "text-critical",
  success: "text-signal",
};

export function LiveLog({ logs, onClear }: { logs: LogEntry[]; onClear: () => void }) {
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => {
    end.current?.scrollIntoView({ block: "end" });
  }, [logs.length]);

  return (
    <section className="panel flex min-h-0 flex-col">
      <div className="flex items-center justify-between border-b border-ink-700/70 px-4 py-2.5">
        <h2 className="panel-title">Registro en tiempo real</h2>
        <button onClick={onClear} className="font-mono text-[11px] text-slate-500 hover:text-slate-300">
          Limpiar
        </button>
      </div>
      <div className="selectable min-h-0 flex-1 overflow-y-auto px-4 py-2 font-mono text-[12px] leading-relaxed">
        {logs.length === 0 && <p className="text-slate-600">Sin eventos todavía…</p>}
        {logs.map((l) => (
          <div key={l.id} className="flex gap-3">
            <span className="shrink-0 text-slate-600">{formatTime(l.ts)}</span>
            <span className={`w-16 shrink-0 uppercase ${LEVEL[l.level]}`}>{l.level === "warning" ? "aviso" : l.level}</span>
            <span className="w-20 shrink-0 truncate text-slate-500">{l.source}</span>
            <span className="text-slate-300">{l.message}</span>
          </div>
        ))}
        <div ref={end} />
      </div>
    </section>
  );
}
