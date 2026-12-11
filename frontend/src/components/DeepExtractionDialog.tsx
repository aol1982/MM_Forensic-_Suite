import { useEffect, useState, type ChangeEvent } from "react";
import type { BackupEncryptionStatus, DeviceInfo } from "../types";
import { formatBytes } from "../lib/format";

const OPTIONS: { id: string; label: string; hint: string }[] = [
  { id: "backup", label: "Copia de seguridad y descifrado", hint: "Mensajes, historial, fotos y datos de apps (la más pesada)" },
  { id: "mvt", label: "Análisis mvt-ios con indicadores", hint: "Requiere la copia" },
  { id: "analysis", label: "Jailbreak y permisos inusuales", hint: "Requiere la copia" },
  { id: "device", label: "Apps, perfiles y registros de fallos", hint: "Lectura directa del equipo" },
  { id: "sim", label: "SIM física y eSIM", hint: "IMEI, EID, líneas y cambios entre auditorías" },
  { id: "sysdiagnose", label: "Sysdiagnose y shutdown.log", hint: "Pide pulsar los botones del equipo; tarda hasta 10 minutos" },
  { id: "decode", label: "Decodificación ampliada (iLEAPP)", hint: "Cientos de artefactos de la copia y del sysdiagnose: mensajería, redes sociales, ubicaciones, uso de apps. Requiere la copia; puede tardar" },
];

interface Props {
  device: DeviceInfo;
  load: (udid: string) => Promise<BackupEncryptionStatus>;
  start: (udid: string, password?: string, components?: string[], destination?: string, acceptDefault?: boolean) => Promise<string | null>;
  getFree: (path: string) => Promise<{ path: string; free: number }>;
  /** Si la herramienta de decodificación no viene en esta instalación, el motivo. */
  decodeNote?: string;
  onClose: () => void;
}

export function DeepExtractionDialog({ device, load, start, getFree, decodeNote, onClose }: Props) {
  const [status, setStatus] = useState<BackupEncryptionStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [consent, setConsent] = useState(false);
  const [destination, setDestination] = useState("");
  const [destFree, setDestFree] = useState<number | null>(null);
  const [acceptDefault, setAcceptDefault] = useState(false);
  const [chosen, setChosen] = useState<Set<string>>(new Set(OPTIONS.map((o) => o.id)));

  useEffect(() => {
    load(device.udid)
      .then(setStatus)
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
  }, [device.udid, load]);

  const withBackup = chosen.has("backup") || chosen.has("mvt") || chosen.has("analysis") || chosen.has("decode");
  const needsPassword = status?.will_encrypt === true && withBackup;
  const need = status?.needed_bytes ?? null;
  const defFree = status?.host_disk_free ?? null;
  const overHalf = withBackup && need !== null && defFree !== null && need > defFree * 0.5;
  const destOk = destination ? destFree === null || need === null || destFree >= need : true;
  const spaceOk = !overHalf || (destination ? destOk : acceptDefault && need !== null && defFree !== null && need <= defFree);
  const canStart = !!status && consent && !busy && chosen.size > 0 && (!needsPassword || password.length > 0) && spaceOk;

  const chooseFolder = async () => {
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const picked = await open({ directory: true, multiple: false, title: "Carpeta donde guardar la extracción" });
      if (typeof picked === "string") {
        setDestination(picked);
        setDestFree(null);
        getFree(picked).then((r) => setDestFree(r.free)).catch(() => setDestFree(null));
      }
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    }
  };
  useEffect(() => {
    if (decodeNote) setChosen((prev) => (prev.has("decode") ? new Set([...prev].filter((c) => c !== "decode")) : prev));
  }, [decodeNote]);
  const selectable = OPTIONS.filter((o) => !(o.id === "decode" && decodeNote)).map((o) => o.id);
  const allChosen = selectable.every((id) => chosen.has(id));

  const toggle = (id: string) =>
    setChosen((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
        if (id === "backup") {
          next.delete("mvt");
          next.delete("analysis");
          next.delete("decode");
        }
      } else {
        next.add(id);
        if (id === "mvt" || id === "analysis" || id === "decode") next.add("backup");
      }
      return next;
    });

  const submit = async () => {
    setBusy(true);
    setError(null);
    const err = await start(device.udid, needsPassword ? password : undefined, allChosen && !decodeNote ? undefined : [...chosen], destination || undefined, acceptDefault);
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
              <div className="space-y-2 rounded-lg border border-ink-700/60 bg-ink-850/60 p-4">
                <div className="flex items-center justify-between">
                  <p className="text-white">¿Qué quieres extraer?</p>
                  <button
                    type="button"
                    className="text-xs text-probe hover:underline"
                    onClick={() => setChosen(allChosen ? new Set() : new Set(selectable))}
                  >
                    {allChosen ? "Quitar todo" : "Seleccionar todo"}
                  </button>
                </div>
                {OPTIONS.map((o) => (
                  <label key={o.id} className="flex cursor-pointer items-start gap-3">
                    <input
                      type="checkbox"
                      checked={chosen.has(o.id)}
                      disabled={o.id === "decode" && !!decodeNote}
                      onChange={() => toggle(o.id)}
                      className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
                    />
                    <span>
                      {o.label}
                      <span className="block text-xs text-slate-500">{o.id === "decode" && decodeNote ? decodeNote : o.hint}</span>
                    </span>
                  </label>
                ))}
              </div>

              {withBackup && (
                <div className={`space-y-2 rounded-lg border p-4 ${overHalf ? "border-caution/40 bg-caution/5" : "border-ink-700/60 bg-ink-850/60"}`}>
                  <p className="text-white">Dónde guardar la extracción</p>
                  <p className="text-xs text-slate-400">
                    Se necesitan unos {need !== null ? formatBytes(need) : "—"} (copia y versión descifrada). Espacio libre en la carpeta
                    predeterminada: {defFree !== null ? formatBytes(defFree) : "—"}.
                    {overHalf && " Supera el 50 % del espacio libre: elige otra carpeta (por ejemplo un disco externo)."}
                  </p>
                  <div className="flex items-center gap-2">
                    <input
                      readOnly
                      value={destination || status?.default_dir || ""}
                      className="selectable min-w-0 flex-1 rounded-md border border-ink-700 bg-ink-850 px-2 py-1 font-mono text-[11px] text-slate-300"
                    />
                    <button type="button" className="btn-ghost !py-1 !text-xs" onClick={chooseFolder}>
                      Elegir…
                    </button>
                    {destination && (
                      <button type="button" className="btn-ghost !py-1 !text-xs" onClick={() => { setDestination(""); setDestFree(null); }}>
                        Predeterminada
                      </button>
                    )}
                  </div>
                  {destination && destFree !== null && (
                    <p className={`text-xs ${destOk ? "text-signal" : "text-critical"}`}>
                      Libre en esa carpeta: {formatBytes(destFree)}{destOk ? "" : " · no alcanza"}
                    </p>
                  )}
                  {overHalf && !destination && need !== null && defFree !== null && need <= defFree && (
                    <label className="flex cursor-pointer items-start gap-2 text-xs">
                      <input type="checkbox" checked={acceptDefault} onChange={(e: ChangeEvent<HTMLInputElement>) => setAcceptDefault(e.target.checked)} className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]" />
                      <span>Usar la carpeta predeterminada de todos modos (quedará poco espacio libre).</span>
                    </label>
                  )}
                </div>
              )}

              <p>
                Con todo seleccionado se creará una <b className="text-white">copia de seguridad cifrada</b> del equipo en esta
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
