import { useEffect, useState, type ChangeEvent } from "react";
import type { AndroidDeepRequest, AndroidDevice, AndroidStorage } from "../types";
import { formatBytes } from "../lib/format";
import { androidTitle } from "./AndroidDeviceCard";

const OPTIONS = [
  { id: "analysis", label: "Análisis forense del equipo", hint: "Datos, seguridad, apps, permisos especiales, red, conexiones y SIM, con indicadores de compromiso." },
  { id: "bugreport", label: "Informe de errores del sistema (bugreport)", hint: "Registros y estado completo del sistema, equivalente al sysdiagnose de Apple. Tarda varios minutos." },
  { id: "storage", label: "Almacenamiento compartido", hint: "Fotos, videos, descargas, documentos y multimedia de las apps (incluido WhatsApp), con fechas originales." },
  { id: "apks", label: "Paquetes APK de las apps del usuario", hint: "Copia de cada app instalada por el usuario, para analizarla aparte." },
  { id: "chats", label: "Chats de WhatsApp (requiere root)", hint: "Bases de mensajes en solo lectura y exportación a CSV. Sin root se omite." },
  { id: "decode", label: "Decodificación ampliada (ALEAPP)", hint: "Decodifica cientos de artefactos de lo extraído (informe de errores, almacenamiento, bases de apps). Se ejecuta al final, después de calcular las huellas." },
];
const DEFAULT = ["analysis", "bugreport", "storage", "apks", "decode"];

interface Props {
  device: AndroidDevice;
  load: (serial: string, components: string[]) => Promise<AndroidStorage>;
  start: (serial: string, body: AndroidDeepRequest) => Promise<string | null>;
  getFree: (path: string) => Promise<{ path: string; free: number }>;
  /** Si la herramienta de decodificación no viene en esta instalación, el motivo. */
  decodeNote?: string;
  onClose: () => void;
}

export function AndroidDeepDialog({ device, load, start, getFree, decodeNote, onClose }: Props) {
  const [chosen, setChosen] = useState<Set<string>>(new Set(DEFAULT));
  const [info, setInfo] = useState<AndroidStorage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [consent, setConsent] = useState(false);
  const [chatsConsent, setChatsConsent] = useState(false);
  const [destination, setDestination] = useState("");
  const [destFree, setDestFree] = useState<number | null>(null);
  const [acceptDefault, setAcceptDefault] = useState(false);

  const key = [...chosen].sort().join(",");
  useEffect(() => {
    setInfo(null);
    load(device.serial, key ? key.split(",") : [])
      .then(setInfo)
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
  }, [device.serial, key, load]);

  const need = info?.needed_bytes ?? null;
  const defFree = info?.host_free ?? null;
  const overHalf = need !== null && defFree !== null && need > defFree * 0.5;
  const destOk = destination ? destFree === null || need === null || destFree >= need : true;
  const spaceOk = !overHalf || (destination ? destOk : acceptDefault && need !== null && defFree !== null && need <= defFree);
  const chatsOk = !chosen.has("chats") || chatsConsent;
  const canStart = !!info && consent && chatsOk && !busy && chosen.size > 0 && spaceOk;
  useEffect(() => {
    if (decodeNote) setChosen((prev) => (prev.has("decode") ? new Set([...prev].filter((c) => c !== "decode")) : prev));
  }, [decodeNote]);
  const selectable = OPTIONS.filter((o) => !(o.id === "decode" && decodeNote)).map((o) => o.id);
  const allChosen = selectable.every((id) => chosen.has(id));

  const toggle = (id: string) =>
    setChosen((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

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

  const submit = async () => {
    setBusy(true);
    setError(null);
    const err = await start(device.serial, {
      components: [...chosen],
      authorized: consent,
      chats_authorized: chosen.has("chats") && chatsConsent,
      destination: destination || undefined,
      accept_default: acceptDefault,
    });
    setBusy(false);
    if (err) setError(err);
    else onClose();
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel flex max-h-full w-full max-w-xl flex-col overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">Extracción profunda · Android</p>
          <h2 className="mt-1 text-lg font-semibold text-white">
            {androidTitle(device)} · Android {device.android_version ?? "—"}
          </h2>
        </div>

        <div className="min-h-0 space-y-4 overflow-y-auto px-6 py-5 text-sm text-slate-300">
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

          <div className="space-y-2 rounded-lg border border-ink-700/60 bg-ink-850/60 p-4">
            {!info && !error && <div className="h-10 animate-pulse rounded bg-ink-800" />}
            {info && (
              <>
                <p>
                  Ocupado en el teléfono: <b className="text-white">{formatBytes(info.used_bytes)}</b> · Espacio necesario:{" "}
                  <b className="text-white">{formatBytes(need)}</b> · Libre en la carpeta predeterminada:{" "}
                  <b className="text-white">{formatBytes(defFree)}</b>
                </p>
                {overHalf && (
                  <p className="text-caution">
                    La extracción ocuparía más de la mitad del espacio libre. Elige otra carpeta (por ejemplo un disco externo).
                  </p>
                )}
                <div className="flex items-center gap-2">
                  <input
                    readOnly
                    className="min-w-0 flex-1 rounded-md border border-ink-700 bg-ink-900 px-2 py-1.5 font-mono text-xs text-slate-300"
                    value={destination || info.default_dir}
                  />
                  <button className="btn-ghost !py-1 !text-xs" onClick={chooseFolder}>
                    Elegir carpeta…
                  </button>
                  {destination && (
                    <button className="btn-ghost !py-1 !text-xs" onClick={() => setDestination("")}>
                      Predeterminada
                    </button>
                  )}
                </div>
                {destination && destFree !== null && (
                  <p className={destOk ? "text-slate-400" : "text-critical"}>
                    Libre en esa carpeta: {formatBytes(destFree)}
                    {destOk ? "" : " · no alcanza"}
                  </p>
                )}
                {overHalf && !destination && need !== null && defFree !== null && need <= defFree && (
                  <label className="flex cursor-pointer items-start gap-3">
                    <input
                      type="checkbox"
                      checked={acceptDefault}
                      onChange={(e: ChangeEvent<HTMLInputElement>) => setAcceptDefault(e.target.checked)}
                      className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
                    />
                    <span>Usar de todos modos la carpeta predeterminada.</span>
                  </label>
                )}
              </>
            )}
          </div>

          <label className="flex cursor-pointer items-start gap-3">
            <input
              type="checkbox"
              checked={consent}
              onChange={(e: ChangeEvent<HTMLInputElement>) => setConsent(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
            />
            <span>
              Confirmo que cuento con la <b className="text-white">autorización expresa del propietario</b> para extraer
              la información de este equipo.
            </span>
          </label>
          {chosen.has("chats") && (
            <label className="flex cursor-pointer items-start gap-3">
              <input
                type="checkbox"
                checked={chatsConsent}
                onChange={(e: ChangeEvent<HTMLInputElement>) => setChatsConsent(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
              />
              <span>
                El propietario autoriza expresamente <b className="text-white">leer sus conversaciones de WhatsApp</b>.
              </span>
            </label>
          )}
          <p className="text-xs text-slate-500">
            No se instala nada ni se modifica el teléfono. Mantenlo desbloqueado y conectado durante la extracción.
          </p>

          {error && <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-critical">{error}</p>}
        </div>

        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button className="btn-primary" disabled={!canStart} onClick={submit}>
            {busy ? "Iniciando…" : "Iniciar extracción"}
          </button>
        </div>
      </div>
    </div>
  );
}
