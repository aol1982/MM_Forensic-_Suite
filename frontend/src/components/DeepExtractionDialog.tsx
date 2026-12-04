import { useEffect, useState, type ChangeEvent } from "react";
import type { BackupEncryptionStatus, DeviceInfo } from "../types";
import { formatBytes } from "../lib/format";

interface Props {
  device: DeviceInfo;
  load: (udid: string) => Promise<BackupEncryptionStatus>;
  start: (udid: string, password?: string) => Promise<string | null>;
  onClose: () => void;
}

export function DeepExtractionDialog({ device, load, start, onClose }: Props) {
  const [status, setStatus] = useState<BackupEncryptionStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [consent, setConsent] = useState(false);

  useEffect(() => {
    load(device.udid)
      .then(setStatus)
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
  }, [device.udid, load]);

  const needsPassword = status?.will_encrypt === true;
  const canStart = !!status && consent && !busy && (!needsPassword || password.length > 0);

  const submit = async () => {
    setBusy(true);
    setError(null);
    const err = await start(device.udid, needsPassword ? password : undefined);
    setBusy(false);
    if (err) setError(err);
    else onClose();
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel w-full max-w-xl overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">Extracción profunda</p>
          <h2 className="mt-1 text-lg font-semibold text-white">
            {device.marketing_name ?? "Dispositivo"} · {device.os_name} {device.os_version}
          </h2>
        </div>

        <div className="space-y-4 px-6 py-5 text-sm text-slate-300">
          {!status && !error && <div className="h-24 animate-pulse rounded-lg bg-ink-800" />}

          {status && (
            <>
              <p>
                Se creará una <b className="text-white">copia de seguridad cifrada</b> del equipo en esta
                computadora, se descifrará y se analizará con mvt-ios. Al final podrás generar un
                <b className="text-white"> sysdiagnose</b> para revisar shutdown.log.
              </p>

              {needsPassword ? (
                <div className="space-y-2 rounded-lg border border-caution/30 bg-caution/5 p-4">
                  <p className="text-caution">
                    Este equipo ya tiene una <b>contraseña de respaldo</b>. Escríbela para poder descifrar la copia;
                    no se modificará.
                  </p>
                  <input
                    type="password"
                    autoFocus
                    value={password}
                    onChange={(e: ChangeEvent<HTMLInputElement>) => setPassword(e.target.value)}
                    placeholder="Contraseña de respaldo del equipo"
                    className="selectable w-full rounded-md border border-ink-600 bg-ink-950 px-3 py-2 text-white outline-none focus:border-probe"
                  />
                  <p className="text-xs text-slate-500">
                    Es la contraseña de «Encriptar respaldo local» en Finder o iTunes, no el código de desbloqueo.
                  </p>
                </div>
              ) : (
                <div className="rounded-lg border border-probe/30 bg-probe/5 p-4">
                  <p>
                    El equipo no tiene contraseña de respaldo. Se activará una <b className="text-white">temporal</b>
                    solo durante la copia y se retirará automáticamente al terminar.
                  </p>
                  <p className="mt-2 text-xs text-slate-400">
                    El iPad/iPhone puede pedir su <b>código de desbloqueo</b> al activar y al retirar el cifrado:
                    tenlo a mano y no desconectes el cable.
                  </p>
                </div>
              )}

              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div className="rounded-lg border border-ink-700/60 bg-ink-850/60 p-3">
                  <dt className="text-slate-500">Datos en el equipo</dt>
                  <dd className="mt-1 text-base text-white">{formatBytes(status.device_used)}</dd>
                </div>
                <div className="rounded-lg border border-ink-700/60 bg-ink-850/60 p-3">
                  <dt className="text-slate-500">Libre en esta computadora</dt>
                  <dd className="mt-1 text-base text-white">{formatBytes(status.host_disk_free)}</dd>
                </div>
              </dl>

              <label className="flex cursor-pointer items-start gap-3 text-sm">
                <input
                  type="checkbox"
                  checked={consent}
                  onChange={(e: ChangeEvent<HTMLInputElement>) => setConsent(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
                />
                <span>
                  Confirmo que cuento con la <b className="text-white">autorización expresa del propietario</b> para
                  copiar y analizar los datos de este equipo.
                </span>
              </label>
            </>
          )}

          {error && (
            <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-critical">{error}</p>
          )}
        </div>

        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button className="btn-primary" onClick={submit} disabled={!canStart}>
            {busy ? "Iniciando…" : "Iniciar extracción"}
          </button>
        </div>
      </div>
    </div>
  );
}
