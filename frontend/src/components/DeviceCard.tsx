import type { ReactNode } from "react";
import type { DeviceInfo, TrustState } from "../types";
import { formatBytes, maskUdid } from "../lib/format";
import { StatusDot } from "./StatusDot";

const TRUST: Record<TrustState, { label: string; status: "ok" | "warning" | "error" | "info" }> = {
  trusted: { label: "Emparejado", status: "ok" },
  pending_trust: { label: "Esperando «Confiar»", status: "warning" },
  locked: { label: "Equipo bloqueado", status: "warning" },
  denied: { label: "Confianza rechazada", status: "error" },
  not_paired: { label: "Sin emparejar", status: "info" },
  error: { label: "Error de lectura", status: "error" },
};

function DeviceGlyph({ kind }: { kind: DeviceInfo["device_class"] }) {
  const tablet = kind === "iPad";
  return (
    <svg viewBox="0 0 64 64" className="h-16 w-16 text-probe" fill="none" stroke="currentColor" strokeWidth="1.6">
      {tablet ? (
        <>
          <rect x="10" y="6" width="44" height="52" rx="5" />
          <rect x="14" y="10" width="36" height="44" rx="1.5" className="fill-probe/10" />
          <circle cx="32" cy="8" r="0.9" fill="currentColor" />
        </>
      ) : (
        <>
          <rect x="19" y="4" width="26" height="56" rx="6" />
          <rect x="22" y="8" width="20" height="48" rx="3" className="fill-probe/10" />
          <rect x="28" y="10" width="8" height="2.4" rx="1.2" fill="currentColor" />
        </>
      )}
    </svg>
  );
}

function Stat({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) {
  return (
    <div className="rounded-lg border border-ink-700/60 bg-ink-850/70 px-3 py-2.5">
      <dt className="font-mono text-[10px] uppercase tracking-[0.14em] text-slate-500">{label}</dt>
      <dd className={`mt-1 text-sm font-medium ${tone ?? "text-slate-100"}`}>{value}</dd>
    </div>
  );
}

function Battery({ level, charging }: { level: number | null; charging: boolean | null }) {
  if (level == null) return <>—</>;
  const tone = level < 20 ? "bg-critical" : level < 45 ? "bg-caution" : "bg-signal";
  return (
    <span className="flex items-center gap-2">
      <span className="relative h-3 w-7 rounded-[3px] border border-slate-500 p-[1.5px]">
        <span className={`block h-full rounded-[1.5px] ${tone}`} style={{ width: `${level}%` }} />
      </span>
      {level}%{charging ? " ⚡" : ""}
    </span>
  );
}

interface Props {
  device: DeviceInfo;
  hostDiskFree: number | null;
  tunnelRunning: boolean;
  selected: boolean;
  onSelect: () => void;
}

export function DeviceCard({ device: d, hostDiskFree, tunnelRunning, selected, onSelect }: Props) {
  const trust = TRUST[d.trust_state];
  const lockdown =
    d.lockdown_mode == null ? (
      <span className="text-slate-500">No determinado</span>
    ) : d.lockdown_mode ? (
      <span className="text-signal">Activado</span>
    ) : (
      "Desactivado"
    );

  return (
    <article
      onClick={onSelect}
      className={`panel relative cursor-pointer overflow-hidden p-5 transition ${
        selected ? "border-probe/60 ring-1 ring-probe/30" : "hover:border-ink-600"
      }`}
    >
      {d.trust_state !== "trusted" && (
        <div className="absolute inset-x-0 top-0 h-px overflow-hidden">
          <div className="scan-line h-px w-full" />
        </div>
      )}

      <div className="flex items-start gap-4">
        <DeviceGlyph kind={d.device_class} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-probe/40 bg-probe/10 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-probe">
              {d.device_class === "unknown" ? "Dispositivo" : d.device_class}
            </span>
            <span className="flex items-center gap-1.5 text-xs text-slate-400">
              <StatusDot status={trust.status} pulse={d.trust_state === "pending_trust"} />
              {trust.label}
            </span>
          </div>
          <h3 className="mt-1.5 truncate text-xl font-semibold text-white">
            {d.marketing_name ?? "Identificando modelo…"}
          </h3>
          <p className="text-sm text-slate-400">
            {d.os_name ?? "iOS"} {d.os_version ?? "—"}
            {d.build_version && <span className="font-mono text-slate-500"> ({d.build_version})</span>}
            {d.device_name && <span className="text-slate-500"> · «{d.device_name}»</span>}
          </p>
          <p className="selectable mt-1 font-mono text-[11px] text-slate-500" title={d.udid}>
            UDID {maskUdid(d.udid)} · {d.product_type ?? "?"} · {d.connection}
          </p>
        </div>
      </div>

      <dl className="mt-4 grid grid-cols-2 gap-2.5 lg:grid-cols-4">
        <Stat label="Batería" value={<Battery level={d.battery_level} charging={d.battery_charging} />} />
        <Stat label="Modo de Aislamiento" value={lockdown} />
        <Stat
          label="Almacenamiento equipo"
          value={d.disk_free != null ? `${formatBytes(d.disk_free)} libres` : "—"}
        />
        <Stat
          label="Disco de esta computadora"
          value={`${formatBytes(hostDiskFree)} libres`}
          tone={hostDiskFree != null && hostDiskFree < 64e9 ? "text-caution" : undefined}
        />
      </dl>

      {d.requires_tunnel && d.trust_state === "trusted" && !tunnelRunning && (
        <p className="mt-3 rounded-lg border border-caution/30 bg-caution/5 px-3 py-2 text-xs text-caution">
          {d.os_name} {d.os_version}: para diagnósticos avanzados inicia el túnel RemoteXPC en el panel lateral.
        </p>
      )}
      {d.error && (
        <p className="selectable mt-3 rounded-lg border border-critical/30 bg-critical/5 px-3 py-2 font-mono text-xs text-critical">
          {d.error}
        </p>
      )}
    </article>
  );
}
