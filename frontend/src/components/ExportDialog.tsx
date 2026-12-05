import { useEffect, useState, type ChangeEvent } from "react";
import { isTauri } from "../lib/engine";
import type { ExportResult, ScanReport } from "../types";

interface Props {
  report: ScanReport;
  exportReport: (
    scanId: string,
    meta: { directory?: string; examiner?: string; case_number?: string; notes?: string },
  ) => Promise<ExportResult>;
  getExportDir: () => Promise<string>;
  reveal: (path: string) => Promise<void>;
  onClose: () => void;
}

const STORAGE_KEY = "export.examiner";

function readExaminer(): string {
  try {
    return localStorage.getItem(STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

export function ExportDialog({ report, exportReport, getExportDir, reveal, onClose }: Props) {
  const [examiner, setExaminer] = useState(readExaminer);
  const [caseNumber, setCaseNumber] = useState("");
  const [notes, setNotes] = useState("");
  const [directory, setDirectory] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ExportResult | null>(null);

  useEffect(() => {
    getExportDir()
      .then(setDirectory)
      .catch(() => {});
  }, [getExportDir]);

  const chooseFolder = async () => {
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const picked = await open({ directory: true, multiple: false, defaultPath: directory || undefined, title: "Carpeta donde guardar el informe" });
      if (typeof picked === "string") setDirectory(picked);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    }
  };

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      try {
        localStorage.setItem(STORAGE_KEY, examiner);
      } catch {
        /* sin almacenamiento local */
      }
      setResult(await exportReport(report.scan_id, { directory, examiner, case_number: caseNumber, notes }));
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  };

  const field = "selectable w-full rounded-md border border-ink-600 bg-ink-950 px-3 py-2 text-sm text-white outline-none focus:border-probe";

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-6 backdrop-blur-sm">
      <div className="panel w-full max-w-xl overflow-hidden shadow-2xl">
        <div className="border-b border-ink-700/70 px-6 py-4">
          <p className="panel-title">Exportar informe</p>
          <h2 className="mt-1 text-lg font-semibold text-white">
            {report.kind === "deep" ? "Extracción profunda" : "Escaneo rápido"} · ID {report.scan_id}
          </h2>
        </div>

        {!result ? (
          <div className="space-y-3 px-6 py-5">
            <div className="text-xs text-slate-400">
              Carpeta donde guardar
              <div className="mt-1 flex gap-2">
                <input
                  className={`${field} font-mono text-xs`}
                  value={directory}
                  onChange={(e: ChangeEvent<HTMLInputElement>) => setDirectory(e.target.value)}
                  spellCheck={false}
                />
                {isTauri() && (
                  <button type="button" className="btn-ghost shrink-0" onClick={chooseFolder}>
                    Elegir…
                  </button>
                )}
              </div>
              <p className="mt-1 text-[11px] text-slate-500">Se crea una subcarpeta con el ID del análisis.</p>
            </div>
            <label className="block text-xs text-slate-400">
              Perito / examinador
              <input className={`${field} mt-1`} value={examiner} onChange={(e: ChangeEvent<HTMLInputElement>) => setExaminer(e.target.value)} />
            </label>
            <label className="block text-xs text-slate-400">
              Número de caso o expediente
              <input className={`${field} mt-1`} value={caseNumber} onChange={(e: ChangeEvent<HTMLInputElement>) => setCaseNumber(e.target.value)} />
            </label>
            <label className="block text-xs text-slate-400">
              Observaciones
              <textarea rows={3} className={`${field} mt-1 resize-none`} value={notes} onChange={(e: ChangeEvent<HTMLTextAreaElement>) => setNotes(e.target.value)} />
            </label>
            <p className="text-xs text-slate-500">
              Se generan un PDF, un JSON con todos los datos y un fichero .sha256 con la huella de ambos.
            </p>
          </div>
        ) : (
          <div className="space-y-3 px-6 py-5 text-sm">
            <p className="font-medium text-signal">Informe exportado</p>
            {(["pdf", "json"] as const).map((k) => (
              <div key={k} className="rounded-lg border border-ink-700/60 bg-ink-850/60 p-3">
                <p className="text-slate-200">{result.files[k].path.split(/[\\/]/).pop()}</p>
                <p className="selectable mt-1 break-all font-mono text-[11px] text-slate-400">
                  SHA-256 {result.files[k].sha256}
                </p>
              </div>
            ))}
            <p className="selectable break-all font-mono text-[11px] text-slate-500">{result.directory}</p>
          </div>
        )}

        {error && (
          <p className="selectable mx-6 mb-4 rounded-lg border border-critical/40 bg-critical/10 p-3 text-sm text-critical">{error}</p>
        )}

        <div className="flex justify-end gap-2 border-t border-ink-700/70 px-6 py-4">
          <button className="btn-ghost" onClick={onClose} disabled={busy}>
            {result ? "Cerrar" : "Cancelar"}
          </button>
          {result ? (
            <button className="btn-primary" onClick={() => reveal(result.files.pdf.path)}>
              Mostrar en la carpeta
            </button>
          ) : (
            <button className="btn-primary" onClick={submit} disabled={busy || !directory.trim()}>
              {busy ? "Generando…" : "Exportar PDF y JSON"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
