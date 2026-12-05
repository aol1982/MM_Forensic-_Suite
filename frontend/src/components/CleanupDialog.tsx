import { useEffect, useState, type ChangeEvent } from "react";
import type { CleanupInfo, CleanupState } from "../types";
import { formatBytes } from "../lib/format";

interface Props {
  load: () => Promise<CleanupInfo>;
  start: (scanIds: string[]) => Promise<string | null>;
  state: CleanupState;
  onClose: () => void;
}

export function CleanupDialog({ load, start, state, onClose }: Props) {
  const [info, setInfo] = useState<CleanupInfo | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [started, setStarted] = useState(false);

  const refresh = () =>
    load()
      .then((i) => {
        setInfo(i);
        setSelected(new Set(i.targets.filter((t) => !t.in_use).map((t) => t.scan_id)));
      })
      .catch((e) => setError(String(e)));

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (started && !state.running && state.results) refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.running]);

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const total = info?.targets.filter((t) => selected.has(t.scan_id)).reduce((n, t) => n + t.size, 0) ?? 0;

  const run = async () => {
    setError(null);
    const err = await start([...selected]);
    if (err) setError(err);
    else setStarted(true);
  };

  const enc = info?.encryption;

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel w-full max-w-2xl overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">Limpieza segura</p>
          <h2 className="mt-1 text-lg font-semibold text-white">Copias de seguridad y evidencias en esta computadora</h2>
        </div>

        <div className="max-h-[60vh] space-y-4 overflow-y-auto px-6 py-5 text-sm">
          {!info && !error && <div className="h-24 animate-pulse rounded-lg bg-ink-800" />}

          {info && info.targets.length === 0 && (
            <p className="rounded-lg border border-signal/30 bg-signal/10 p-4 text-signal">
              No quedan copias ni evidencias temporales. Los informes y exportaciones se conservan.
            </p>
          )}

          {info && info.targets.length > 0 && (
            <ul className="divide-y divide-ink-700/50 rounded-lg border border-ink-700/60">
              {info.targets.map((t) => (
                <li key={t.path} className="flex items-center gap-3 px-4 py-3">
                  <input
                    type="checkbox"
                    disabled={t.in_use || state.running}
                    checked={selected.has(t.scan_id)}
                    onChange={(_e: ChangeEvent<HTMLInputElement>) => toggle(t.scan_id)}
                    className="h-4 w-4 accent-[var(--color-critical)]"
                  />
                  <div className="min-w-0 flex-1">
                    <p className="text-slate-200">
                      {t.kind === "deep" ? "Extracción profunda" : "Evidencia de escaneo"} · {t.scan_id}
                      {t.in_use && <span className="ml-2 text-xs text-caution">(en uso)</span>}
                    </p>
                    <p className="text-xs text-slate-500">
                      {new Date(t.created * 1000).toLocaleString("es")} · {t.files.toLocaleString("es")} archivos
                    </p>
                  </div>
                  <span className="font-mono text-sm text-slate-300">{formatBytes(t.size)}</span>
                </li>
              ))}
            </ul>
          )}

          {enc && (
            <div
              className={`rounded-lg border p-3 text-xs ${
                enc.enabled ? "border-signal/30 bg-signal/5 text-slate-300" : "border-caution/40 bg-caution/10 text-caution"
              }`}
            >
              {enc.enabled
                ? `${enc.name} está activado: aunque el disco sea SSD, los restos de los archivos borrados quedan cifrados.`
                : `${enc.name || "El cifrado de disco"} ${enc.enabled === false ? "no está activado" : "no pudo comprobarse"}. ` +
                  "En discos SSD la sobrescritura no garantiza que los datos desaparezcan físicamente; activa el cifrado de disco para una protección completa."}
            </div>
          )}

          {(state.running || (started && state.results)) && (
            <div>
              <div className="mb-1 flex justify-between text-xs">
                <span className="truncate text-slate-300">{state.message}</span>
                <span className="font-mono text-critical">{state.percent}%</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-ink-800">
                <div className="h-full rounded-full bg-critical transition-all" style={{ width: `${state.percent}%` }} />
              </div>
            </div>
          )}

          {info && info.targets.length > 0 && !state.running && (
            <label className="flex cursor-pointer items-start gap-3">
              <input
                type="checkbox"
                checked={confirm}
                onChange={(e: ChangeEvent<HTMLInputElement>) => setConfirm(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-[var(--color-critical)]"
              />
              <span className="text-slate-300">
                Entiendo que se sobrescribirán y eliminarán <b className="text-white">{formatBytes(total)}</b> de forma
                definitiva. Los informes y las exportaciones (PDF/JSON) se conservan.
              </span>
            </label>
          )}

          {error && <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-critical">{error}</p>}
        </div>

        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={onClose}>
            {state.running ? "Seguir en segundo plano" : "Cerrar"}
          </button>
          <button
            className="btn-primary !bg-critical"
            disabled={!confirm || selected.size === 0 || state.running || !info?.targets.length}
            onClick={run}
          >
            {state.running ? "Borrando…" : "Borrar de forma segura"}
          </button>
        </div>
      </div>
    </div>
  );
}
