import { useCallback, useEffect, useState, type ChangeEvent } from "react";
import type { ExplorerFile, ExplorerFileInfo, ExplorerSummary, ScanReport, TablePage } from "../types";

type Get = <T>(path: string) => Promise<T>;

interface Props {
  report: ScanReport;
  get: Get;
  reveal: (path: string) => Promise<void>;
  onClose: () => void;
}

interface Target {
  file_id: string | null;
  root_file: string | null;
  title: string;
}

const PAGE = 100;

function cell(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function DataTable({ page, onPage }: { page: TablePage; onPage: (offset: number) => void }) {
  const from = page.total === 0 ? 0 : page.offset + 1;
  const to = Math.min(page.offset + PAGE, page.total);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="selectable min-h-0 flex-1 overflow-auto rounded-md border border-ink-700/60">
        <table className="w-full border-collapse text-left font-mono text-[11px]">
          <thead className="sticky top-0 bg-ink-850 text-slate-400">
            <tr>
              {page.columns.map((c) => (
                <th key={c} className="whitespace-nowrap border-b border-ink-700/60 px-2 py-1.5 font-normal">
                  {c}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="text-slate-300">
            {page.rows.map((row, i) => (
              <tr key={i} className="border-b border-ink-700/30 align-top">
                {row.map((v, j) => (
                  <td key={j} className="max-w-[320px] truncate px-2 py-1" title={cell(v)}>
                    {cell(v)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {page.rows.length === 0 && <p className="p-4 text-xs text-slate-500">Sin registros.</p>}
      </div>
      <div className="mt-2 flex items-center justify-between text-xs text-slate-400">
        <span className="font-mono">
          {from.toLocaleString()}–{to.toLocaleString()} de {page.total.toLocaleString()}
        </span>
        <div className="flex gap-2">
          <button className="btn-ghost !py-1 !text-xs" disabled={page.offset === 0} onClick={() => onPage(Math.max(0, page.offset - PAGE))}>
            Anterior
          </button>
          <button className="btn-ghost !py-1 !text-xs" disabled={page.offset + PAGE >= page.total} onClick={() => onPage(page.offset + PAGE)}>
            Siguiente
          </button>
        </div>
      </div>
    </div>
  );
}

function FileViewer({ scanId, target, get, reveal }: { scanId: string; target: Target; get: Get; reveal: (p: string) => Promise<void> }) {
  const [info, setInfo] = useState<ExplorerFileInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [table, setTable] = useState<string | null>(null);
  const [page, setPage] = useState<TablePage | null>(null);

  const idQuery = target.root_file
    ? `root_file=${encodeURIComponent(target.root_file)}`
    : `file_id=${encodeURIComponent(target.file_id ?? "")}`;

  useEffect(() => {
    setInfo(null);
    setError(null);
    setTable(null);
    setPage(null);
    get<ExplorerFileInfo>(`/api/scans/${scanId}/explore/file?${idQuery}`)
      .then((i) => {
        setInfo(i);
        if (i.tables?.length) setTable(i.tables.find((t) => (t.rows ?? 0) > 0)?.name ?? i.tables[0].name);
      })
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
  }, [scanId, idQuery, get]);

  const loadTable = useCallback(
    (name: string, offset: number) => {
      get<TablePage>(`/api/scans/${scanId}/explore/table?${idQuery}&name=${encodeURIComponent(name)}&offset=${offset}&limit=${PAGE}`)
        .then(setPage)
        .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
    },
    [scanId, idQuery, get],
  );

  useEffect(() => {
    if (table) loadTable(table, 0);
  }, [table, loadTable]);

  if (error) return <p className="selectable rounded-md border border-critical/40 bg-critical/10 p-3 text-sm text-critical">{error}</p>;
  if (!info) return <p className="text-sm text-slate-500">Leyendo…</p>;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="truncate text-sm font-medium text-white">{target.title}</p>
          <p className="font-mono text-[11px] text-slate-500">
            {info.kind} · {formatBytes(info.size)}
          </p>
        </div>
        <button className="btn-ghost !py-1 !text-xs" onClick={() => reveal(info.local_path)}>
          Mostrar en la carpeta
        </button>
      </div>

      {info.kind === "sqlite" && info.tables && (
        <>
          <div className="flex flex-wrap gap-1">
            {info.tables.map((t) => (
              <button
                key={t.name}
                onClick={() => setTable(t.name)}
                className={`rounded-md px-2 py-1 font-mono text-[11px] ${table === t.name ? "bg-probe/20 text-white" : "bg-ink-800 text-slate-400 hover:text-slate-200"}`}
              >
                {t.name} <span className="text-slate-500">{t.rows ?? "?"}</span>
              </button>
            ))}
          </div>
          {page && table && <DataTable page={page} onPage={(o) => loadTable(table, o)} />}
        </>
      )}
      {info.kind === "plist" && (
        <pre className="selectable min-h-0 flex-1 overflow-auto rounded-md bg-ink-950/80 p-3 font-mono text-[11px] text-slate-300">
          {JSON.stringify(info.plist, null, 2)}
        </pre>
      )}
      {info.kind === "text" && (
        <pre className="selectable min-h-0 flex-1 overflow-auto whitespace-pre-wrap rounded-md bg-ink-950/80 p-3 font-mono text-[11px] text-slate-300">
          {info.text}
        </pre>
      )}
      {(info.kind === "image" || info.kind === "binary") && (
        <p className="text-sm text-slate-400">
          Archivo {info.kind === "image" ? "de imagen" : "binario"}: no se muestra aquí. Ábrelo desde la carpeta.
        </p>
      )}
    </div>
  );
}

function MvtViewer({ scanId, module, get }: { scanId: string; module: string; get: Get }) {
  const [page, setPage] = useState<TablePage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(
    (offset: number) => {
      get<TablePage>(`/api/scans/${scanId}/explore/mvt/${encodeURIComponent(module)}?offset=${offset}&limit=${PAGE}`)
        .then(setPage)
        .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
    },
    [scanId, module, get],
  );
  useEffect(() => {
    setPage(null);
    setError(null);
    load(0);
  }, [load]);
  if (error) return <p className="text-sm text-critical">{error}</p>;
  if (!page) return <p className="text-sm text-slate-500">Leyendo…</p>;
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <p className="text-sm font-medium text-white">Resultado de mvt · {module}</p>
      <DataTable page={page} onPage={load} />
    </div>
  );
}

export function ExplorerDialog({ report, get, reveal, onClose }: Props) {
  const scanId = report.scan_id;
  const [summary, setSummary] = useState<ExplorerSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState<"quick" | "files" | "mvt">("quick");
  const [domain, setDomain] = useState("");
  const [query, setQuery] = useState("");
  const [files, setFiles] = useState<{ total: number; offset: number; items: ExplorerFile[] } | null>(null);
  const [target, setTarget] = useState<Target | null>(null);
  const [mvtModule, setMvtModule] = useState<string | null>(null);

  useEffect(() => {
    get<ExplorerSummary>(`/api/scans/${scanId}/explore/summary`)
      .then(setSummary)
      .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
  }, [scanId, get]);

  const loadFiles = useCallback(
    (offset: number) => {
      const params = new URLSearchParams({ offset: String(offset), limit: "200" });
      if (domain) params.set("domain", domain);
      if (query.trim()) params.set("q", query.trim());
      get<{ total: number; offset: number; items: ExplorerFile[] }>(`/api/scans/${scanId}/explore/files?${params}`)
        .then(setFiles)
        .catch((e) => setError(String(e).replace(/^Error:\s*/, "")));
    },
    [scanId, domain, query, get],
  );

  useEffect(() => {
    if (mode !== "files") return;
    const t = setTimeout(() => loadFiles(0), 250);
    return () => clearTimeout(t);
  }, [mode, loadFiles]);

  const field = "selectable w-full rounded-md border border-ink-600 bg-ink-950 px-2 py-1.5 text-xs text-white outline-none focus:border-probe";
  const tabBtn = (id: typeof mode, label: string) => (
    <button
      onClick={() => setMode(id)}
      className={`-mb-px border-b-2 px-3 py-2 text-sm ${mode === id ? "border-probe text-white" : "border-transparent text-slate-400 hover:text-slate-200"}`}
    >
      {label}
    </button>
  );

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-4 backdrop-blur-sm">
      <div className="panel flex h-[88vh] w-full max-w-6xl flex-col overflow-hidden shadow-2xl">
        <div className="flex items-center justify-between border-b border-ink-700/70 px-5 py-3">
          <div>
            <p className="panel-title">Explorador de la copia (solo lectura)</p>
            <p className="mt-0.5 text-xs text-slate-400">
              Contiene datos personales del equipo.
              {summary && ` ${summary.stats.files.toLocaleString()} archivos en ${summary.stats.domains.toLocaleString()} dominios.`}
            </p>
          </div>
          <button className="btn-ghost !py-1 !text-xs" onClick={onClose}>
            Cerrar
          </button>
        </div>

        {error && !summary ? (
          <p className="selectable m-5 rounded-lg border border-critical/40 bg-critical/10 p-3 text-sm text-critical">{error}</p>
        ) : !summary ? (
          <p className="p-5 text-sm text-slate-500">Abriendo la copia…</p>
        ) : (
          <div className="flex min-h-0 flex-1">
            <aside className="flex w-[340px] shrink-0 flex-col border-r border-ink-700/70">
              <div className="flex border-b border-ink-700/60 px-2">
                {tabBtn("quick", "Vistas rápidas")}
                {tabBtn("files", "Archivos")}
                {tabBtn("mvt", "Resultados mvt")}
              </div>
              <div className="min-h-0 flex-1 overflow-auto p-2">
                {mode === "quick" && (
                  <ul className="space-y-1">
                    {summary.quick.length === 0 && <p className="p-2 text-xs text-slate-500">No se reconocieron datos conocidos.</p>}
                    {summary.quick.map((q) => (
                      <li key={q.label}>
                        <button
                          onClick={() =>
                            setTarget({
                              file_id: q.file_id,
                              root_file: q.plist_root ?? null,
                              title: q.label ?? q.path,
                            })
                          }
                          className="w-full rounded-md px-3 py-2 text-left hover:bg-ink-800"
                        >
                          <p className="text-sm text-slate-200">{q.label}</p>
                          <p className="truncate font-mono text-[10px] text-slate-500">{q.path} · {formatBytes(q.size)}</p>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}

                {mode === "files" && (
                  <div className="space-y-2">
                    <input className={field} placeholder="Buscar por nombre o ruta…" value={query} onChange={(e: ChangeEvent<HTMLInputElement>) => setQuery(e.target.value)} />
                    <select className={field} value={domain} onChange={(e: ChangeEvent<HTMLSelectElement>) => setDomain(e.target.value)}>
                      <option value="">Todos los dominios</option>
                      {summary.domains.map((d) => (
                        <option key={d.domain} value={d.domain}>
                          {d.domain} ({d.files})
                        </option>
                      ))}
                    </select>
                    {files && (
                      <>
                        <p className="font-mono text-[10px] text-slate-500">
                          {files.total.toLocaleString()} archivos{files.total > files.items.length ? ` · mostrando ${files.items.length}` : ""}
                        </p>
                        <ul>
                          {files.items.map((f) => (
                            <li key={f.file_id}>
                              <button
                                onClick={() => setTarget({ file_id: f.file_id, root_file: null, title: f.path })}
                                className="w-full rounded px-2 py-1 text-left hover:bg-ink-800"
                              >
                                <p className="truncate font-mono text-[11px] text-slate-300">{f.path}</p>
                                <p className="truncate font-mono text-[10px] text-slate-600">{f.domain} · {formatBytes(f.size)}</p>
                              </button>
                            </li>
                          ))}
                        </ul>
                        {files.total > files.offset + files.items.length && (
                          <button className="btn-ghost w-full !py-1 !text-xs" onClick={() => loadFiles(files.offset + 200)}>
                            Siguientes 200
                          </button>
                        )}
                      </>
                    )}
                  </div>
                )}

                {mode === "mvt" && (
                  <ul className="space-y-1">
                    {summary.mvt.length === 0 && <p className="p-2 text-xs text-slate-500">No hay resultados de mvt.</p>}
                    {summary.mvt.map((m) => (
                      <li key={m.module}>
                        <button onClick={() => setMvtModule(m.module)} className="flex w-full items-center justify-between rounded-md px-3 py-2 text-left hover:bg-ink-800">
                          <span className="font-mono text-xs text-slate-200">{m.module}</span>
                          <span className={`font-mono text-[11px] ${m.detected ? "text-critical" : "text-slate-500"}`}>
                            {m.records}
                            {m.detected ? ` · ${m.detected} coincid.` : ""}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </aside>

            <section className="flex min-h-0 min-w-0 flex-1 flex-col p-4">
              {mode === "mvt" && mvtModule ? (
                <MvtViewer scanId={scanId} module={mvtModule} get={get} />
              ) : target ? (
                <FileViewer scanId={scanId} target={target} get={get} reveal={reveal} />
              ) : (
                <div className="grid flex-1 place-items-center text-center text-sm text-slate-500">
                  <p>
                    Elige una vista rápida o busca un archivo.
                    <br />
                    Las bases de datos se muestran por tablas, sin modificarlas.
                  </p>
                </div>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
