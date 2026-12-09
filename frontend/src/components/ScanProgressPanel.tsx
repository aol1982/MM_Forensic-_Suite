import type { ScanProgress, StepStatus } from "../types";

const ICON: Record<StepStatus["status"], { mark: string; cls: string }> = {
  pending: { mark: "○", cls: "text-slate-600" },
  running: { mark: "◉", cls: "text-probe animate-pulse" },
  done: { mark: "✓", cls: "text-signal" },
  skipped: { mark: "–", cls: "text-slate-500" },
  error: { mark: "!", cls: "text-critical" },
};

interface Props {
  progress: ScanProgress;
  onSkipSysdiagnose?: (scanId: string) => void;
}

export function ScanProgressPanel({ progress, onSkipSysdiagnose }: Props) {
  const deep = progress.kind === "deep" || progress.kind === "suite";
  const suite = progress.kind === "suite";
  const waitingSysdiagnose = progress.steps.some((s) => s.id === "sysdiagnose" && s.status === "running");
  return (
    <section className="panel overflow-hidden">
      <div className="flex items-center justify-between border-b border-ink-700/70 px-5 py-3">
        <h2 className="panel-title">
          {suite ? "MM Forensic Suite en curso" : deep ? "Extracción profunda en curso" : "Escaneo rápido en curso"}
        </h2>
        <span className="font-mono text-xs text-slate-500">ID {progress.scan_id}</span>
      </div>
      <div className="space-y-4 p-5">
        <div>
          <div className="mb-2 flex items-baseline justify-between">
            <span className="max-w-[85%] text-sm text-slate-200">{progress.message}</span>
            <span className="font-mono text-sm text-probe">{progress.percent}%</span>
          </div>
          <div className="relative h-2 overflow-hidden rounded-full bg-ink-800">
            <div
              className="h-full rounded-full bg-gradient-to-r from-probe/70 to-probe transition-all duration-500"
              style={{ width: `${Math.max(progress.percent, 3)}%` }}
            />
            <div className="scan-line absolute inset-0" />
          </div>
        </div>
        {waitingSysdiagnose && (
          <div className="flex items-center justify-between gap-4 rounded-lg border border-caution/40 bg-caution/10 p-4">
            <div className="text-sm">
              <p className="font-medium text-caution">Genera el sysdiagnose en el equipo</p>
              <p className="mt-1 text-slate-300">
                Pulsa a la vez <b>los dos botones de volumen y el botón superior</b> durante 1 segundo. El equipo vibra o
                parpadea la pantalla; luego tarda unos minutos en prepararlo. La app lo detecta sola.
              </p>
            </div>
            {onSkipSysdiagnose && (
              <button className="btn-ghost shrink-0" onClick={() => onSkipSysdiagnose(progress.scan_id)}>
                Omitir
              </button>
            )}
          </div>
        )}
        <ol className={`grid gap-2 sm:grid-cols-2 lg:grid-cols-3 ${suite ? "xl:grid-cols-5" : "xl:grid-cols-6"}`}>
          {progress.steps.map((s) => (
            <li key={s.id} className="rounded-lg border border-ink-700/60 bg-ink-850/60 px-3 py-2">
              <div className="flex items-center gap-2 text-sm">
                <span className={`font-mono ${ICON[s.status].cls}`}>{ICON[s.status].mark}</span>
                <span className={s.status === "running" ? "text-white" : "text-slate-300"}>{s.label}</span>
              </div>
              {s.detail && <p className="mt-1 truncate text-[11px] text-slate-500" title={s.detail}>{s.detail}</p>}
            </li>
          ))}
        </ol>
        <p className="text-xs text-slate-500">
          {deep
            ? "No desconectes ni bloquees el equipo. La copia puede tardar de 10 a 60 minutos según la cantidad de datos."
            : "No desconectes el equipo. El escaneo es de solo lectura y no modifica el contenido del dispositivo."}
        </p>
      </div>
    </section>
  );
}
