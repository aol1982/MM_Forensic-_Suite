import { useState, type ChangeEvent } from "react";

interface Props {
  deviceName: string;
  start: (seconds: number) => Promise<string | null>;
  onClose: () => void;
}

export function TrafficDialog({ deviceName, start, onClose }: Props) {
  const [seconds, setSeconds] = useState(120);
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const go = async () => {
    setBusy(true);
    const err = await start(seconds);
    setBusy(false);
    if (err) setError(err);
    else onClose();
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel w-full max-w-lg overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">Red</p>
          <h2 className="mt-1 text-lg font-semibold text-white">Captura de direcciones IP · {deviceName}</h2>
        </div>
        <div className="space-y-4 px-6 py-5 text-sm text-slate-300">
          <p>
            Registra por USB, en vivo, a qué IP públicas se conecta el equipo, con puerto, app (si iOS la informa) y
            hora. <b className="text-white">No guarda el contenido</b>, y no existe un historial anterior: usa el equipo
            con normalidad durante la captura.
          </p>
          <label className="flex items-center gap-3">
            Duración
            <select
              value={seconds}
              onChange={(e: ChangeEvent<HTMLSelectElement>) => setSeconds(Number(e.target.value))}
              className="rounded-md border border-ink-700 bg-ink-850 px-2 py-1 text-white"
            >
              {[60, 120, 300, 600].map((s) => (
                <option key={s} value={s}>
                  {s / 60} min
                </option>
              ))}
            </select>
          </label>
          <label className="flex cursor-pointer items-start gap-3">
            <input
              type="checkbox"
              checked={consent}
              onChange={(e: ChangeEvent<HTMLInputElement>) => setConsent(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
            />
            <span>
              Confirmo la <b className="text-white">autorización expresa del propietario</b> para capturar el tráfico de
              este equipo.
            </span>
          </label>
          {error && <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-critical">{error}</p>}
        </div>
        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button className="btn-primary" onClick={go} disabled={!consent || busy}>
            {busy ? "Iniciando…" : "Iniciar captura"}
          </button>
        </div>
      </div>
    </div>
  );
}
