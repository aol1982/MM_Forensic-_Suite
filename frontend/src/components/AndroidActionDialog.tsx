import { useState, type ChangeEvent } from "react";
import type { AndroidDevice } from "../types";
import { androidTitle } from "./AndroidDeviceCard";

interface Props {
  device: AndroidDevice;
  mode: "scan" | "chats";
  start: (serial: string) => Promise<string | null>;
  onClose: () => void;
}

/** Confirmación de autorización antes del análisis rápido o de la extracción de chats en Android. */
export function AndroidActionDialog({ device, mode, start, onClose }: Props) {
  const [consent, setConsent] = useState(false);
  const [chatsConsent, setChatsConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const chats = mode === "chats";

  const submit = async () => {
    setBusy(true);
    setError(null);
    const err = await start(device.serial);
    setBusy(false);
    if (err) setError(err);
    else onClose();
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel w-full max-w-lg overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">{chats ? "Chats de WhatsApp (root)" : "Análisis rápido · Android"}</p>
          <h2 className="mt-1 text-lg font-semibold text-white">{androidTitle(device)}</h2>
        </div>
        <div className="space-y-4 px-6 py-5 text-sm text-slate-300">
          <p>
            {chats
              ? "Copia en solo lectura las bases de WhatsApp y WhatsApp Business, las firma con SHA-256 y exporta los mensajes a CSV. Solo funciona si el equipo tiene root."
              : "Revisa seguridad del sistema, apps instaladas, permisos especiales, red, conexiones activas y SIM. No se instala nada ni se modifica el equipo."}
          </p>
          <label className="flex cursor-pointer items-start gap-3">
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
          {chats && (
            <label className="flex cursor-pointer items-start gap-3">
              <input
                type="checkbox"
                checked={chatsConsent}
                onChange={(e: ChangeEvent<HTMLInputElement>) => setChatsConsent(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]"
              />
              <span>
                El propietario autoriza expresamente <b className="text-white">leer sus conversaciones</b>.
              </span>
            </label>
          )}
          {error && <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-critical">{error}</p>}
        </div>
        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button className="btn-primary" disabled={!consent || (chats && !chatsConsent) || busy} onClick={submit}>
            {busy ? "Iniciando…" : chats ? "Extraer chats" : "Analizar"}
          </button>
        </div>
      </div>
    </div>
  );
}
