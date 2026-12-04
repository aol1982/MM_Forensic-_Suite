import { useState } from "react";
import type { DeviceInfo, TrustState } from "../types";

interface Step {
  title: string;
  body: string;
}

const STEPS: Step[] = [
  { title: "Desbloquea el equipo", body: "Introduce el código en la pantalla del iPhone o iPad y déjalo en la pantalla de inicio." },
  { title: "Toca «Confiar»", body: "Aparecerá «¿Confiar en esta computadora?». Toca Confiar; nunca «No confiar»." },
  { title: "Confirma con el código", body: "iOS pedirá el código del equipo para autorizar el emparejamiento." },
  { title: "Listo", body: "La tarjeta del dispositivo mostrará «Emparejado» y se habilitará el escaneo." },
];

function activeStep(state: TrustState): number {
  switch (state) {
    case "locked":
      return 0;
    case "not_paired":
    case "pending_trust":
      return 1;
    case "trusted":
      return 3;
    default:
      return 0;
  }
}

const HEADLINE: Partial<Record<TrustState, string>> = {
  locked: "El equipo está bloqueado",
  not_paired: "Este equipo aún no confía en la computadora",
  pending_trust: "Revisa la pantalla del dispositivo",
  denied: "Se rechazó la confianza",
  error: "No se pudo comunicar con el equipo",
};

export function TrustWizard({ device, onPair }: { device: DeviceInfo; onPair: () => Promise<unknown> }) {
  const [busy, setBusy] = useState(false);
  const current = activeStep(device.trust_state);
  const denied = device.trust_state === "denied";

  const run = async () => {
    setBusy(true);
    try {
      await onPair();
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel border-caution/30 p-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="panel-title text-caution">Asistente de emparejamiento</p>
          <h3 className="mt-1 text-lg font-semibold text-white">
            {HEADLINE[device.trust_state] ?? "Autoriza el acceso"}
          </h3>
          <p className="mt-1 max-w-xl text-sm text-slate-400">
            La auditoría requiere que el propietario autorice esta computadora. El emparejamiento solo da acceso de
            lectura a datos de diagnóstico y copias de seguridad; no modifica el contenido del equipo.
          </p>
        </div>
        <button className="btn-primary shrink-0" disabled={busy} onClick={run}>
          {busy ? "Solicitando…" : denied ? "Reintentar" : "Solicitar confianza"}
        </button>
      </div>

      {denied ? (
        <div className="mt-4 rounded-lg border border-critical/40 bg-critical/10 p-3 text-sm text-critical">
          Se tocó «No confiar». Desconecta y vuelve a conectar el cable. Si el aviso no reaparece, en el equipo ve a{" "}
          <span className="font-medium">Ajustes › General › Transferir o restablecer › Restablecer › Restablecer
          localización y privacidad</span> y vuelve a conectar.
        </div>
      ) : (
        <ol className="mt-5 grid gap-3 md:grid-cols-4">
          {STEPS.map((s, i) => {
            const done = i < current;
            const active = i === current;
            return (
              <li
                key={s.title}
                className={`rounded-lg border p-3 transition ${
                  active
                    ? "border-caution/50 bg-caution/5"
                    : done
                      ? "border-signal/30 bg-signal/5"
                      : "border-ink-700/60 bg-ink-850/50"
                }`}
              >
                <div className="flex items-center gap-2">
                  <span
                    className={`grid h-6 w-6 place-items-center rounded-full font-mono text-xs ${
                      done ? "bg-signal text-ink-950" : active ? "bg-caution text-ink-950" : "bg-ink-700 text-slate-400"
                    }`}
                  >
                    {done ? "✓" : i + 1}
                  </span>
                  <span className={`text-sm font-medium ${active ? "text-white" : "text-slate-300"}`}>{s.title}</span>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-400">{s.body}</p>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
