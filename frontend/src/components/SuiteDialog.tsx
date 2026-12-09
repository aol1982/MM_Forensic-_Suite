import { useEffect, useMemo, useState, type ChangeEvent } from "react";
import type {
  BackupEncryptionStatus,
  DeviceInfo,
  SuiteCaseInfo,
  SuiteCatalog,
  SuiteModule,
  SuiteRequest,
} from "../types";
import { formatBytes } from "../lib/format";

const PERITO_KEY = "mmfs.perito";
function savedExaminer(): string {
  try {
    return localStorage.getItem(PERITO_KEY) ?? "";
  } catch {
    return "";
  }
}
const STORAGE_KEY = "mmfs.ultimoCaso";

interface Props {
  /** null = trabajar sobre un caso ya adquirido, sin equipo conectado. */
  device: DeviceInfo | null;
  /** "deep" marca todos los módulos (extracción profunda); "custom" deja elegir. */
  mode: "deep" | "custom";
  loadModules: () => Promise<SuiteCatalog>;
  loadCase: (path: string) => Promise<SuiteCaseInfo>;
  loadEncryption: (udid: string) => Promise<BackupEncryptionStatus>;
  start: (udid: string, body: SuiteRequest) => Promise<string | null>;
  onClose: () => void;
}

function sanitize(text: string) {
  return text.normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/[^0-9A-Za-z_-]+/g, "_").replace(/^_+|_+$/g, "");
}

export function SuiteDialog({ device, mode, loadModules, loadCase, loadEncryption, start, onClose }: Props) {
  const [catalog, setCatalog] = useState<SuiteCatalog | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [caseDir, setCaseDir] = useState("");
  const [info, setInfo] = useState<SuiteCaseInfo | null>(null);
  const [caseNumber, setCaseNumber] = useState("");
  const [owner, setOwner] = useState("");
  const [examiner, setExaminer] = useState(savedExaminer);
  const [authorization, setAuthorization] = useState("Autorización expresa del titular");
  const [label, setLabel] = useState(device?.device_name ? sanitize(device.device_name) : "");
  const [password, setPassword] = useState("");
  const [password2, setPassword2] = useState("");
  const [minutes, setMinutes] = useState(10);
  const [enc, setEnc] = useState<BackupEncryptionStatus | null>(null);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadModules()
      .then((c) => {
        setCatalog(c);
        const usable = c.modules.filter((m) => m.available && (device || !m.needs_device)).map((m) => m.id);
        setSelected(new Set(mode === "deep" ? usable : usable.filter((id) => id !== "red_vivo")));
        let last = "";
        try {
          last = localStorage.getItem(STORAGE_KEY) ?? "";
        } catch {
          /* sin almacenamiento local */
        }
        setCaseDir(device ? `${c.default_cases_dir}/` : last || `${c.default_cases_dir}/`);
      })
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
    if (device) loadEncryption(device.udid).then(setEnc).catch(() => setEnc(null));
  }, [device, mode, loadModules, loadEncryption]);

  // Al escribir o elegir la carpeta se consulta si ya es un caso, para completar los datos.
  useEffect(() => {
    if (!caseDir.trim() || caseDir.endsWith("/")) {
      setInfo(null);
      return;
    }
    const t = setTimeout(() => {
      loadCase(caseDir.trim())
        .then((i) => {
          setInfo(i);
          if (i.exists) {
            setCaseNumber(i.case_number ?? "");
            setOwner(i.owner ?? "");
            setExaminer(i.examiner ?? savedExaminer());
            setAuthorization(i.authorization ?? "");
            const names = Object.keys(i.devices ?? {});
            if (!device && names.length && !names.includes(label)) setLabel(names[0]);
          }
        })
        .catch(() => setInfo(null));
    }, 350);
    return () => clearTimeout(t);
  }, [caseDir, loadCase, device, label]);

  const chooseFolder = async () => {
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const picked = await open({ directory: true, multiple: false, title: "Carpeta del caso" });
      if (typeof picked === "string") setCaseDir(picked);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    }
  };

  const mods = catalog?.modules ?? [];
  const groups = useMemo(() => {
    const g: Record<string, SuiteModule[]> = {
      "Equipo conectado": mods.filter((m) => m.needs_device),
      "Análisis del caso": mods.filter((m) => !m.needs_device),
    };
    return Object.entries(g);
  }, [mods]);

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const all = mods.filter((m) => m.available && (device || !m.needs_device)).map((m) => m.id);
  const acquires = selected.has("adquisicion");
  const existingDevice = !!info?.exists && !!info.devices && label in info.devices;
  const needsPassword = acquires || (!existingDevice && (selected.has("procesamiento") || selected.has("mvt")));
  const alreadyEncrypted = enc?.will_encrypt === true;
  const passwordOk = !needsPassword || (password.length >= 4 && (alreadyEncrypted || !acquires || password === password2));
  const caseOk = caseDir.trim() && !caseDir.endsWith("/") && (info?.exists || caseNumber.trim());
  const canStart = !!catalog && selected.size > 0 && !!caseOk && !!label.trim() && passwordOk && consent && !busy;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      localStorage.setItem(STORAGE_KEY, caseDir.trim());
      if (examiner.trim()) localStorage.setItem(PERITO_KEY, examiner.trim());
    } catch {
      /* sin almacenamiento local */
    }
    const err = await start(device?.udid ?? "sin-equipo", {
      modules: [...selected],
      case_dir: caseDir.trim(),
      case_number: caseNumber.trim(),
      examiner: examiner.trim(),
      owner: owner.trim(),
      authorization: authorization.trim(),
      description: "",
      device_label: label.trim(),
      password: password || null,
      network_minutes: minutes,
    });
    setBusy(false);
    if (err) setError(err);
    else onClose();
  };

  const input =
    "selectable w-full rounded-md border border-ink-600 bg-ink-950 px-3 py-2 text-sm text-white outline-none focus:border-probe";

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel flex max-h-[92vh] w-full max-w-4xl flex-col overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">{mode === "deep" ? "Extracción profunda · todos los módulos" : "Módulos de MM Forensic Suite"}</p>
          <h2 className="mt-1 text-lg font-semibold text-white">
            {device ? `${device.marketing_name ?? "Dispositivo"} · ${device.os_name} ${device.os_version}` : "Caso existente (sin equipo conectado)"}
          </h2>
        </div>

        <div className="grid min-h-0 flex-1 grid-cols-1 gap-5 overflow-y-auto px-6 py-5 text-sm text-slate-300 lg:grid-cols-[1fr_1.15fr]">
          {/* ---------------- caso */}
          <div className="space-y-3">
            <p className="panel-title">Caso</p>
            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Carpeta del caso</span>
              <div className="flex gap-2">
                <input className={input} value={caseDir} onChange={(e: ChangeEvent<HTMLInputElement>) => setCaseDir(e.target.value)} placeholder="…/Casos/Nombre del caso" />
                <button className="btn-ghost shrink-0" onClick={chooseFolder}>Elegir…</button>
              </div>
              <span className="text-[11px] text-slate-500">
                {info?.exists
                  ? `Caso existente · ${Object.keys(info.devices ?? {}).length} equipo(s) adquirido(s)`
                  : "Si la carpeta no es un caso, se crea con la estructura Indicios / Trabajo / Resultados y su bitácora."}
              </span>
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-xs text-slate-400">Número o nombre del caso</span>
                <input className={input} value={caseNumber} disabled={!!info?.exists} onChange={(e: ChangeEvent<HTMLInputElement>) => setCaseNumber(e.target.value)} />
              </label>
              <label className="space-y-1">
                <span className="text-xs text-slate-400">Titular del equipo</span>
                <input className={input} value={owner} disabled={!!info?.exists} onChange={(e: ChangeEvent<HTMLInputElement>) => setOwner(e.target.value)} />
              </label>
              <label className="space-y-1">
                <span className="text-xs text-slate-400">Perito</span>
                <input className={input} value={examiner} disabled={!!info?.exists} onChange={(e: ChangeEvent<HTMLInputElement>) => setExaminer(e.target.value)} />
              </label>
              <label className="space-y-1">
                <span className="text-xs text-slate-400">Nombre del equipo en el caso</span>
                {!device && info?.exists && info.devices && Object.keys(info.devices).length ? (
                  <select className={input} value={label} onChange={(e) => setLabel(e.target.value)}>
                    {Object.keys(info.devices).map((n) => <option key={n} value={n}>{n}</option>)}
                  </select>
                ) : (
                  <input className={input} value={label} onChange={(e: ChangeEvent<HTMLInputElement>) => setLabel(sanitize(e.target.value))} placeholder="p. ej. iPhone_de_Juan" />
                )}
              </label>
            </div>
            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Autorización</span>
              <input className={input} value={authorization} disabled={!!info?.exists} onChange={(e: ChangeEvent<HTMLInputElement>) => setAuthorization(e.target.value)} />
            </label>

            {needsPassword && (
              <div className="space-y-2 rounded-lg border border-caution/30 bg-caution/5 p-3">
                <p className="text-xs text-caution">
                  {acquires && alreadyEncrypted
                    ? "El equipo ya tiene contraseña de respaldo: escríbala (no se modificará)."
                    : acquires
                      ? "Defina una contraseña para la copia cifrada. Se activa solo durante la copia y se retira al terminar. Anótela: hace falta para volver a procesar el caso."
                      : "Contraseña de la copia cifrada del caso (para descifrarla)."}
                </p>
                <input type="password" className={input} value={password} onChange={(e: ChangeEvent<HTMLInputElement>) => setPassword(e.target.value)} placeholder="Contraseña de la copia" />
                {acquires && !alreadyEncrypted && (
                  <input type="password" className={input} value={password2} onChange={(e: ChangeEvent<HTMLInputElement>) => setPassword2(e.target.value)} placeholder="Repita la contraseña" />
                )}
                <p className="text-[11px] text-slate-500">No es el código de desbloqueo del equipo. Nunca se guarda en disco ni en la bitácora.</p>
              </div>
            )}
            {device && enc && (
              <p className="text-[11px] text-slate-500">
                Datos en el equipo: {formatBytes(enc.device_used)} · Libre en esta computadora: {formatBytes(enc.host_disk_free)}
              </p>
            )}
          </div>

          {/* ---------------- módulos */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <p className="panel-title">Módulos</p>
              <div className="flex gap-2">
                <button className="btn-ghost !px-2 !py-1 !text-xs" onClick={() => setSelected(new Set(all))}>Todos</button>
                <button className="btn-ghost !px-2 !py-1 !text-xs" onClick={() => setSelected(new Set())}>Ninguno</button>
              </div>
            </div>
            {!catalog && !error && <div className="h-40 animate-pulse rounded-lg bg-ink-800" />}
            {groups.map(([name, list]) => (
              <div key={name} className="space-y-1.5">
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">{name}</p>
                {list.map((m) => {
                  const disabled = !m.available || (m.needs_device && !device);
                  return (
                    <label
                      key={m.id}
                      className={`flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2 transition ${
                        selected.has(m.id) ? "border-probe/50 bg-probe/5" : "border-ink-700/60 bg-ink-850/50"
                      } ${disabled ? "cursor-not-allowed opacity-40" : ""}`}
                    >
                      <input type="checkbox" className="mt-1 h-4 w-4 accent-[var(--color-probe)]" disabled={disabled} checked={selected.has(m.id)} onChange={() => toggle(m.id)} />
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-baseline justify-between gap-x-2">
                          <span className="font-medium text-white">{m.label}</span>
                          <span className="font-mono text-[10px] text-slate-500">{m.provider}</span>
                        </span>
                        <span className="mt-0.5 block text-xs text-slate-400">{m.description}</span>
                        {m.id === "red_vivo" && selected.has("red_vivo") && (
                          <span className="mt-1 flex items-center gap-2 text-xs">
                            Duración
                            <input type="number" min={1} max={240} value={minutes} onChange={(e) => setMinutes(Math.max(1, Number(e.target.value) || 1))} className="w-16 rounded border border-ink-600 bg-ink-950 px-2 py-0.5 text-white" />
                            minutos
                          </span>
                        )}
                        {(m.note || (m.needs_device && !device)) && (
                          <span className="mt-0.5 block text-[11px] text-caution">{m.needs_device && !device ? "Requiere el equipo conectado." : m.note}</span>
                        )}
                      </span>
                    </label>
                  );
                })}
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-3 border-t border-ink-700/70 px-6 py-4">
          <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-300">
            <input type="checkbox" checked={consent} onChange={(e: ChangeEvent<HTMLInputElement>) => setConsent(e.target.checked)} className="mt-0.5 h-4 w-4 accent-[var(--color-probe)]" />
            <span>
              Confirmo que cuento con la <b className="text-white">autorización expresa del titular</b> y que el equipo se
              desbloquea con el código que él proporciona; no se evade ningún mecanismo de seguridad.
            </span>
          </label>
          {error && <p className="selectable rounded-lg border border-critical/40 bg-critical/10 p-3 text-sm text-critical">{error}</p>}
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-slate-500">{selected.size} de {mods.length} módulos seleccionados</span>
            <div className="flex gap-2">
              <button className="btn-ghost" onClick={onClose} disabled={busy}>Cancelar</button>
              <button className="btn-primary" onClick={submit} disabled={!canStart}>
                {busy ? "Iniciando…" : selected.size === all.length ? (device ? "Iniciar extracción profunda" : "Analizar todo el caso") : `Ejecutar ${selected.size} módulo(s)`}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
