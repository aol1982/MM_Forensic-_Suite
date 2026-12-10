import { useCallback, useEffect, useState, type ChangeEvent } from "react";
import type { AndroidDevices } from "../types";

interface Props {
  load: () => Promise<AndroidDevices>;
  start: (serial: string) => Promise<string | null>;
  startChats: (serial: string) => Promise<string | null>;
  onClose: () => void;
}

const ESTADO: Record<string, string> = {
  device: "listo",
  unauthorized: "sin autorizar: acepta la depuración USB en el teléfono",
  offline: "sin conexión",
  "no permissions": "sin permisos",
};

export function AndroidDialog({ load, start, startChats, onClose }: Props) {
  const [data, setData] = useState<AndroidDevices | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [chatsConsent, setChatsConsent] = useState(false);

  const refresh = useCallback(() => {
    setError(null);
    load()
      .then(setData)
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
  }, [load]);

  useEffect(refresh, [refresh]);

  const run = async (serial: string, chats = false) => {
    setBusy(serial);
    const err = await (chats ? startChats(serial) : start(serial));
    setBusy(null);
    if (err) setError(err);
    else onClose();
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel w-full max-w-xl overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">Android</p>
          <h2 className="mt-1 text-lg font-semibold text-white">Análisis por ADB (solo lectura)</h2>
        </div>

        <div className="space-y-4 px-6 py-5 text-sm text-slate-300">
          <p>
            Activa en el teléfono <b className="text-white">Opciones de desarrollador › Depuración USB</b>, conéctalo por
            cable y acepta la huella de la computadora. No se instala nada ni se modifica el equipo.
          </p>

          {!data && !error && <div className="h-16 animate-pulse rounded-lg bg-ink-800" />}
          {data?.error && (
            <p className="rounded-lg border border-caution/30 bg-caution/5 p-3 text-caution">{data.error}</p>
          )}
          {data && !data.error && data.devices.length === 0 && (
            <p className="text-slate-400">No hay equipos Android conectados.</p>
          )}
          {data?.devices.map((d) => (
            <div key={d.serial} className="flex items-center justify-between rounded-lg border border-ink-700/60 bg-ink-850/60 px-4 py-3">
              <div>
                <p className="text-white">{d.model?.replace(/_/g, " ") ?? "Equipo Android"}</p>
                <p className="font-mono text-[11px] text-slate-500">
                  {d.serial} · {d.wireless ? "Wi-Fi" : "USB"} · {ESTADO[d.state] ?? d.state}
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  className="btn-ghost !py-1 !text-xs"
                  title="Requiere root y autorización específica"
                  disabled={d.state !== "device" || !consent || !chatsConsent || !!busy}
                  onClick={() => run(d.serial, true)}
                >
                  Chats (root)
                </button>
                <button className="btn-primary !py-1 !text-xs" disabled={d.state !== "device" || !consent || !!busy} onClick={() => run(d.serial)}>
                  {busy === d.serial ? "Iniciando…" : "Analizar"}
                </button>
              </div>
            </div>
          ))}

          <label className="flex cursor-pointer items-start gap-3 text-sm">
            <input
              type="checkbox"
              checked={consent}
              onChange={(e: ChangeEvent<HTMLInputElement>) => setConsent(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
            />
            <span>
              Confirmo que cuento con la <b className="text-white">autorización expresa del propietario</b> para analizar
              este equipo.
            </span>
          </label>

          <label className="flex cursor-pointer items-start gap-3 text-sm">
            <input
              type="checkbox"
              checked={chatsConsent}
              onChange={(e: ChangeEvent<HTMLInputElement>) => setChatsConsent(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
            />
            <span>
              Para <b className="text-white">extraer chats de WhatsApp</b> (solo equipos con root): el propietario
              autoriza expresamente leer sus conversaciones. Se copian las bases en solo lectura y quedan firmadas
              con SHA-256.
            </span>
          </label>

          {error && <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-critical">{error}</p>}
        </div>

        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={refresh} disabled={!!busy}>
            Buscar de nuevo
          </button>
          <button className="btn-ghost" onClick={onClose} disabled={!!busy}>
            Cerrar
          </button>
        </div>
      </div>
    </div>
  );
}
