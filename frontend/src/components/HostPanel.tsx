import type { HostEnvironment, TunnelStatus } from "../types";
import { StatusDot } from "./StatusDot";

interface Props {
  host: HostEnvironment | null;
  tunnel: TunnelStatus | null;
  tunnelBusy: boolean;
  needsTunnel: boolean;
  onRefresh: () => void;
  onStartTunnel: () => void;
}

export function HostPanel({ host, tunnel, tunnelBusy, needsTunnel, onRefresh, onStartTunnel }: Props) {
  const blocking = host?.checks.filter((c) => c.status === "error").length ?? 0;

  return (
    <section className="panel flex flex-col">
      <div className="flex items-center justify-between border-b border-ink-700/70 px-4 py-3">
        <h2 className="panel-title">Entorno del equipo anfitrión</h2>
        <button onClick={onRefresh} className="font-mono text-[11px] text-probe hover:underline">
          Reverificar
        </button>
      </div>

      {!host ? (
        <div className="space-y-2 p-4">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-9 animate-pulse rounded-md bg-ink-800" />
          ))}
        </div>
      ) : (
        <ul className="divide-y divide-ink-700/50">
          {host.checks.filter((c) => c.id !== "tunneld").map((c) => (
            <li key={c.id} className="px-4 py-2.5">
              <div className="flex items-center gap-3">
                <StatusDot status={c.status} />
                <span className="text-sm text-slate-200">{c.label}</span>
              </div>
              <p className="selectable mt-0.5 pl-[22px] text-xs text-slate-500">{c.detail}</p>
              {c.remediation && (
                <p className="selectable mt-1 ml-[22px] rounded-md border border-caution/25 bg-caution/5 px-2 py-1 font-mono text-[11px] text-caution">
                  {c.remediation}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}

      {blocking > 0 && (
        <div className="mx-4 mb-3 rounded-lg border border-critical/40 bg-critical/10 px-3 py-2 text-xs text-critical">
          {blocking} requisito(s) impiden detectar dispositivos. Corrige los puntos en rojo.
        </div>
      )}

      <div className="mt-auto border-t border-ink-700/70 p-4">
        <div className="mb-2 flex items-center gap-2">
          <StatusDot status={tunnel?.running ? "ok" : needsTunnel ? "warning" : "info"} pulse={tunnelBusy} />
          <span className="text-sm">Túnel RemoteXPC (iOS/iPadOS 17+)</span>
        </div>
        <p className="mb-3 text-xs text-slate-500">
          {tunnel?.detail ??
            "Necesario para diagnósticos avanzados en iOS 17 o superior. Requiere permisos de administrador una sola vez por sesión."}
        </p>
        <button
          className="btn-ghost w-full"
          disabled={tunnelBusy || tunnel?.running}
          onClick={onStartTunnel}
        >
          {tunnel?.running ? "Túnel activo" : tunnelBusy ? "Esperando autorización…" : "Iniciar túnel (admin)"}
        </button>
      </div>
    </section>
  );
}
