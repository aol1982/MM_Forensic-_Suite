import { useCallback, useEffect, useRef, useState } from "react";
import { EngineClient, onEngineEvent, resolveEngine, restartEngine } from "../lib/engine";
import type {
  ActionResult,
  BackupEncryptionStatus,
  CleanupInfo,
  CleanupState,
  ExportResult,
  DeviceInfo,
  EngineConnection,
  EngineEvent,
  HostEnvironment,
  LogEntry,
  LogLevel,
  ScanProgress,
  AndroidDevices,
  AndroidDeepRequest,
  AndroidStorage,
  LeappStatus,
  ScanReport,
  SuiteCaseInfo,
  SuiteCatalog,
  SuiteRequest,
  TunnelStatus,
} from "../types";

export type EnginePhase = "starting" | "connecting" | "online" | "offline";

const MAX_LOG = 400;

export function useEngine() {
  const [phase, setPhase] = useState<EnginePhase>("starting");
  const [conn, setConn] = useState<EngineConnection | null>(null);
  const [engineError, setEngineError] = useState<string | null>(null);
  const [host, setHost] = useState<HostEnvironment | null>(null);
  const [devices, setDevices] = useState<Record<string, DeviceInfo>>({});
  const [tunnel, setTunnel] = useState<TunnelStatus | null>(null);
  const [tunnelBusy, setTunnelBusy] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [scanProgress, setScanProgress] = useState<Record<string, ScanProgress>>({});
  const [scanReports, setScanReports] = useState<Record<string, ScanReport>>({});
  const [cleanup, setCleanup] = useState<CleanupState>({ running: false, percent: 0, message: "" });
  const [android, setAndroid] = useState<AndroidDevices | null>(null);

  const client = useRef<EngineClient | null>(null);
  const logId = useRef(0);

  const log = useCallback((level: LogLevel, message: string, source = "ui", ts = Date.now() / 1000) => {
    setLogs((prev) => {
      const next = [...prev, { id: ++logId.current, ts, level, source, message }];
      return next.length > MAX_LOG ? next.slice(-MAX_LOG) : next;
    });
  }, []);

  // 1) Resolver dónde está el motor (Rust lo informa al arrancar el sidecar).
  useEffect(() => {
    let disposed = false;
    const cleanups: Array<() => void> = [];

    const apply = (info: EngineConnection | null, error: string | null) => {
      if (disposed) return;
      if (info) {
        setConn(info);
        setEngineError(null);
      } else if (error) {
        setEngineError(error);
        setPhase("offline");
      }
    };

    resolveEngine()
      .then((s) => apply(s.info, s.error))
      .catch((e) => apply(null, String(e)));

    // Si el efecto ya se desmontó cuando llega el listener (StrictMode), se libera al instante.
    const keep = (unlisten: () => void) => (disposed ? unlisten() : cleanups.push(unlisten));

    onEngineEvent("engine://ready", (p) => apply(p as EngineConnection, null)).then(keep);
    onEngineEvent("engine://terminated", (code) => {
      setConn(null);
      setPhase("offline");
      setEngineError(`El motor se detuvo (código ${String(code)})`);
    }).then(keep);
    onEngineEvent("engine://error", (msg) => setEngineError(String(msg))).then(keep);
    // Los mensajes INFO del motor ya llegan por WebSocket; de stderr solo se muestran avisos y errores.
    onEngineEvent("engine://stderr", (line) => {
      const text = String(line).trim();
      if (/Traceback|Error|ERROR|CRITICAL/.test(text)) log("error", text, "motor");
      else if (/WARNING/.test(text)) log("warning", text, "motor");
    }).then(keep);

    return () => {
      disposed = true;
      cleanups.forEach((fn) => fn());
    };
  }, [log]);

  const refreshHost = useCallback(async () => {
    if (!client.current) return;
    try {
      setHost(await client.current.get<HostEnvironment>("/api/host"));
    } catch (e) {
      log("error", `No se pudo verificar el sistema anfitrión: ${String(e)}`);
    }
  }, [log]);

  const refreshTunnel = useCallback(async () => {
    if (!client.current) return;
    try {
      setTunnel(await client.current.get<TunnelStatus>("/api/tunnel"));
    } catch {
      /* el estado del túnel es informativo */
    }
  }, []);

  // 2) Con la conexión resuelta: cargar estado inicial y abrir el WebSocket.
  useEffect(() => {
    if (!conn) return;
    const c = new EngineClient(conn);
    client.current = c;
    setPhase("connecting");

    let ws: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let ping: ReturnType<typeof setInterval> | undefined;
    let closed = false;
    let attempt = 0;

    const upsert = (d: DeviceInfo) => setDevices((prev) => ({ ...prev, [d.udid]: d }));

    const handle = (ev: EngineEvent) => {
      switch (ev.type) {
        case "hello": {
          const p = ev.payload as { devices: DeviceInfo[]; version: string };
          setDevices(Object.fromEntries(p.devices.map((d) => [d.udid, d])));
          break;
        }
        case "device_attached": {
          const d = ev.payload as DeviceInfo;
          upsert(d);
          log("success", `Conectado: ${d.marketing_name ?? d.product_type ?? d.udid}`, "usb", ev.ts);
          break;
        }
        case "device_updated":
          upsert(ev.payload as DeviceInfo);
          break;
        case "device_detached": {
          const { udid } = ev.payload as { udid: string };
          setDevices((prev) => {
            const next = { ...prev };
            delete next[udid];
            return next;
          });
          log("warning", `Desconectado: ${udid}`, "usb", ev.ts);
          break;
        }
        case "usbmux_error":
          log("error", `usbmux: ${(ev.payload as { message: string }).message}`, "usb", ev.ts);
          break;
        case "scan_progress": {
          const p = ev.payload as ScanProgress;
          setScanProgress((prev) => ({ ...prev, [p.udid]: p }));
          break;
        }
        case "scan_finished": {
          const r = ev.payload as ScanReport;
          setScanReports((prev) => ({ ...prev, [r.udid]: r }));
          setScanProgress((prev) => {
            const next = { ...prev };
            delete next[r.udid];
            return next;
          });
          break;
        }
        case "cleanup_progress": {
          const p = ev.payload as { percent: number; message: string };
          setCleanup({ running: true, percent: p.percent, message: p.message });
          break;
        }
        case "cleanup_finished": {
          const p = ev.payload as { results: CleanupState["results"] };
          setCleanup({ running: false, percent: 100, message: "Limpieza completada", results: p.results });
          const errors = (p.results ?? []).reduce((n, r) => n + r.errors.length, 0);
          log(errors ? "warning" : "success", errors ? `Limpieza con ${errors} error(es)` : "Limpieza segura completada", "limpieza", ev.ts);
          break;
        }
        case "tunnel_status":
          setTunnel(ev.payload as TunnelStatus);
          break;
        case "log": {
          const p = ev.payload as { level: LogLevel; logger: string; message: string };
          log(p.level, p.message, p.logger.replace(/^engine\.?/, "") || "motor", ev.ts);
          break;
        }
      }
    };

    const open = () => {
      ws = c.openSocket();
      ws.onopen = () => {
        attempt = 0;
        setPhase("online");
        ping = setInterval(() => ws?.readyState === WebSocket.OPEN && ws.send("ping"), 20_000);
      };
      ws.onmessage = (m) => {
        try {
          handle(JSON.parse(m.data as string));
        } catch {
          /* mensaje no JSON */
        }
      };
      ws.onclose = () => {
        clearInterval(ping);
        if (closed) return;
        setPhase("connecting");
        attempt += 1;
        retry = setTimeout(open, Math.min(1000 * 2 ** attempt, 10_000));
      };
    };

    const waitHealthy = async () => {
      let lastError: unknown;
      for (let i = 0; i < 20 && !closed; i++) {
        try {
          return await c.get("/api/health");
        } catch (e) {
          lastError = e;
          await new Promise((r) => setTimeout(r, 500));
        }
      }
      throw lastError;
    };

    waitHealthy()
      .then(() => {
        log("info", `Motor forense ${conn.version} en ${conn.base_url}`, "motor");
        open();
        refreshHost();
        refreshTunnel();
      })
      .catch((e) => {
        setPhase("offline");
        setEngineError(`El motor no responde: ${String(e)}`);
      });

    return () => {
      closed = true;
      clearTimeout(retry);
      clearInterval(ping);
      ws?.close();
      client.current = null;
    };
  }, [conn, log, refreshHost, refreshTunnel]);

  const pair = useCallback(
    async (udid: string): Promise<ActionResult | null> => {
      if (!client.current) return null;
      try {
        const r = await client.current.post<ActionResult>(`/api/devices/${encodeURIComponent(udid)}/pair`);
        if (r.device) setDevices((prev) => ({ ...prev, [udid]: r.device! }));
        log(r.ok ? "success" : "warning", r.message, "lockdown");
        return r;
      } catch (e) {
        log("error", `Emparejamiento fallido: ${String(e)}`, "lockdown");
        return null;
      }
    },
    [log],
  );

  const startQuickScan = useCallback(
    async (udid: string) => {
      if (!client.current) return;
      try {
        const r = await client.current.post<ScanReport>(`/api/devices/${encodeURIComponent(udid)}/quick-scan`);
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [udid]: { scan_id: r.scan_id, udid, percent: 0, message: "Iniciando escaneo…", steps: r.steps },
        }));
      } catch (e) {
        log("error", `No se pudo iniciar el escaneo: ${String(e)}`, "escaneo");
      }
    },
    [log],
  );

  const startSimScan = useCallback(
    async (udid: string) => {
      if (!client.current) return;
      try {
        const r = await client.current.post<ScanReport>(`/api/devices/${encodeURIComponent(udid)}/sim-scan`);
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [udid]: { scan_id: r.scan_id, udid, kind: "sim", percent: 0, message: "Iniciando análisis de SIM…", steps: r.steps },
        }));
      } catch (e) {
        log("error", `No se pudo iniciar el análisis de SIM: ${String(e)}`, "sim");
      }
    },
    [log],
  );

  const getAndroidDevices = useCallback(async (): Promise<AndroidDevices> => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<AndroidDevices>("/api/android/devices");
  }, []);

  // Detección de equipos Android: ADB no avisa de conexiones, así que se consulta cada pocos segundos.
  useEffect(() => {
    if (phase !== "online") return;
    let stop = false;
    let known = new Set<string>();
    const tick = async () => {
      try {
        const data = await getAndroidDevices();
        if (stop) return;
        setAndroid(data);
        const now = new Set(data.devices.map((d) => d.serial));
        data.devices
          .filter((d) => !known.has(d.serial))
          .forEach((d) => log("success", `Conectado: ${[d.manufacturer, d.model].filter(Boolean).join(" ") || "equipo Android"} (${d.serial})`, "adb"));
        [...known].filter((s) => !now.has(s)).forEach((s) => log("warning", `Desconectado: ${s}`, "adb"));
        known = now;
      } catch {
        /* el motor puede estar reiniciándose */
      }
    };
    tick();
    const id = setInterval(tick, 4000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [phase, getAndroidDevices, log]);

  const getAndroidStorage = useCallback(async (serial: string, components: string[]): Promise<AndroidStorage> => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<AndroidStorage>(
      `/api/android/${encodeURIComponent(serial)}/storage?components=${encodeURIComponent(components.join(","))}`,
    );
  }, []);

  /** Extracción profunda de un Android. Devuelve null si arrancó, o el error. */
  const startAndroidDeep = useCallback(
    async (serial: string, body: AndroidDeepRequest): Promise<string | null> => {
      if (!client.current) return "Motor no disponible";
      try {
        const r = await client.current.post<ScanReport>(`/api/android/${encodeURIComponent(serial)}/deep-extraction`, body);
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[r.udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [r.udid]: { scan_id: r.scan_id, udid: r.udid, kind: "android_deep", percent: 0, message: "Iniciando extracción profunda…", steps: r.steps },
        }));
        log("info", "Extracción profunda Android iniciada", "android");
        return null;
      } catch (e) {
        return String(e).replace(/^Error:\s*/, "");
      }
    },
    [log],
  );

  /** Devuelve null si arrancó, o el mensaje de error. */
  const startAndroidScan = useCallback(
    async (serial: string): Promise<string | null> => {
      if (!client.current) return "Motor no disponible";
      try {
        const r = await client.current.post<ScanReport>(`/api/android/${encodeURIComponent(serial)}/scan`);
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[r.udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [r.udid]: { scan_id: r.scan_id, udid: r.udid, kind: "android", percent: 0, message: "Iniciando análisis Android…", steps: r.steps },
        }));
        log("info", "Análisis Android iniciado", "android");
        return null;
      } catch (e) {
        return String(e).replace(/^Error:\s*/, "");
      }
    },
    [log],
  );

  /** Extrae los chats de WhatsApp de un Android con root. Devuelve null si arrancó, o el error. */
  const startAndroidChats = useCallback(
    async (serial: string): Promise<string | null> => {
      if (!client.current) return "Motor no disponible";
      try {
        const r = await client.current.post<ScanReport>(`/api/android/${encodeURIComponent(serial)}/chats`, {
          authorized: true,
        });
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[r.udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [r.udid]: { scan_id: r.scan_id, udid: r.udid, kind: "android", percent: 0, message: "Iniciando extracción de chats…", steps: r.steps },
        }));
        log("info", "Extracción de chats Android iniciada", "android");
        return null;
      } catch (e) {
        return String(e).replace(/^Error:\s*/, "");
      }
    },
    [log],
  );

  /** Captura en vivo de IP de destino en un iPhone/iPad. Devuelve null si arrancó, o el error. */
  const startTrafficScan = useCallback(
    async (udid: string, seconds: number): Promise<string | null> => {
      if (!client.current) return "Motor no disponible";
      try {
        const r = await client.current.post<ScanReport>(`/api/devices/${encodeURIComponent(udid)}/traffic-scan`, {
          authorized: true,
          seconds,
        });
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [udid]: { scan_id: r.scan_id, udid, kind: "traffic", percent: 0, message: "Iniciando captura…", steps: r.steps },
        }));
        return null;
      } catch (e) {
        return String(e).replace(/^Error:\s*/, "");
      }
    },
    [],
  );

  const getStorageFree = useCallback(async (path: string) => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<{ path: string; free: number }>(`/api/storage/free?path=${encodeURIComponent(path)}`);
  }, []);

  const getBackupEncryption = useCallback(async (udid: string) => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<BackupEncryptionStatus>(`/api/devices/${encodeURIComponent(udid)}/backup-encryption`);
  }, []);

  /** Devuelve null si arrancó, o el mensaje de error para mostrarlo en el diálogo. */
  const startDeepExtraction = useCallback(
    async (udid: string, password?: string, components?: string[], destination?: string, acceptDefault?: boolean): Promise<string | null> => {
      if (!client.current) return "Motor no disponible";
      try {
        const r = await client.current.post<ScanReport>(
          `/api/devices/${encodeURIComponent(udid)}/deep-extraction`,
          { password: password || null, components: components ?? null, destination: destination || null, accept_default: !!acceptDefault },
        );
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [udid]: { scan_id: r.scan_id, udid, kind: "deep", percent: 0, message: "Iniciando extracción…", steps: r.steps },
        }));
        log("info", "Extracción profunda iniciada", "extraccion");
        return null;
      } catch (e) {
        const msg = String(e).replace(/^Error:\s*/, "");
        log("error", `No se pudo iniciar la extracción: ${msg}`, "extraccion");
        return msg;
      }
    },
    [log],
  );

  // ---------------------------------------------------------------- MM Forensic Suite
  const getSuiteModules = useCallback(async () => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<SuiteCatalog>("/api/suite/modules");
  }, []);

  const getCaseInfo = useCallback(async (path: string) => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.post<SuiteCaseInfo>("/api/suite/case-info", { path });
  }, []);

  /** Inicia los módulos elegidos. Devuelve null si arrancó o el mensaje de error. */
  const startSuite = useCallback(
    async (udid: string, body: SuiteRequest): Promise<string | null> => {
      if (!client.current) return "Motor no disponible";
      try {
        const r = await client.current.post<ScanReport>(`/api/devices/${encodeURIComponent(udid)}/suite`, body);
        setScanReports((prev) => {
          const next = { ...prev };
          delete next[udid];
          return next;
        });
        setScanProgress((prev) => ({
          ...prev,
          [udid]: { scan_id: r.scan_id, udid, kind: "suite", percent: 0, message: "Iniciando módulos…", steps: r.steps },
        }));
        log("info", `MM Forensic Suite: ${body.modules.length} módulo(s) en ${body.case_dir}`, "suite");
        return null;
      } catch (e) {
        const msg = String(e).replace(/^Error:\s*/, "");
        log("error", `No se pudo iniciar: ${msg}`, "suite");
        return msg;
      }
    },
    [log],
  );

  const openViewer = useCallback(
    async (caseDir: string) => {
      try {
        const r = await client.current?.post<{ url: string }>("/api/suite/viewer", { path: caseDir });
        if (r) log("success", `Visor del caso abierto en ${r.url.split("?")[0]}`, "visor");
      } catch (e) {
        log("error", `No se pudo abrir el visor: ${String(e)}`, "visor");
      }
    },
    [log],
  );

  const skipSysdiagnose = useCallback(
    async (scanId: string) => {
      try {
        await client.current?.post(`/api/scans/${scanId}/skip-sysdiagnose`);
        log("warning", "Sysdiagnose omitido", "extraccion");
      } catch (e) {
        log("error", String(e), "extraccion");
      }
    },
    [log],
  );

  const exportReport = useCallback(
    async (
      scanId: string,
      meta: { directory?: string; examiner?: string; case_number?: string; notes?: string },
    ) => {
      if (!client.current) throw new Error("Motor no disponible");
      const r = await client.current.post<ExportResult>(`/api/scans/${scanId}/export`, meta);
      log("success", `Informe exportado en ${r.directory}`, "informe");
      return r;
    },
    [log],
  );

  const getExportDir = useCallback(async () => {
    if (!client.current) throw new Error("Motor no disponible");
    return (await client.current.get<{ directory: string }>("/api/export/default-dir")).directory;
  }, []);

  /** Consultas de solo lectura del explorador de la copia descifrada. */
  const explorerGet = useCallback(async <T,>(path: string) => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<T>(path);
  }, []);

  const reveal = useCallback(async (path: string) => {
    await client.current?.post("/api/reveal", { path });
  }, []);

  /** Disponibilidad de iLEAPP y ALEAPP en esta instalación. */
  const getLeapp = useCallback(async (): Promise<LeappStatus> => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<LeappStatus>("/api/leapp");
  }, []);

  /** Abre el informe de iLEAPP/ALEAPP de un análisis (o su carpeta, con reveal). */
  const openDecoded = useCallback(
    async (scanId: string, index: number, revealFolder = false) => {
      try {
        await client.current?.post(`/api/scans/${scanId}/open-decoded`, { index, reveal: revealFolder });
      } catch (e) {
        log("error", String(e).replace(/^Error:\s*/, ""), "decodificación");
      }
    },
    [log],
  );

  const getCleanup = useCallback(async () => {
    if (!client.current) throw new Error("Motor no disponible");
    return client.current.get<CleanupInfo>("/api/cleanup");
  }, []);

  const startCleanup = useCallback(
    async (scanIds: string[]) => {
      if (!client.current) return "Motor no disponible";
      try {
        await client.current.post("/api/cleanup", { scan_ids: scanIds });
        setCleanup({ running: true, percent: 0, message: "Iniciando limpieza…" });
        log("warning", `Limpieza segura de ${scanIds.length} carpeta(s)`, "limpieza");
        return null;
      } catch (e) {
        return String(e).replace(/^Error:\s*/, "");
      }
    },
    [log],
  );

  const startTunnel = useCallback(async () => {
    if (!client.current) return;
    setTunnelBusy(true);
    log("info", "Solicitando permisos de administrador para el túnel RemoteXPC…", "tunel");
    try {
      const st = await client.current.post<TunnelStatus>("/api/tunnel/start");
      setTunnel(st);
      log(st.running ? "success" : "error", st.detail, "tunel");
    } catch (e) {
      log("error", String(e), "tunel");
    } finally {
      setTunnelBusy(false);
    }
  }, [log]);

  const restart = useCallback(async () => {
    setPhase("starting");
    setEngineError(null);
    await restartEngine();
  }, []);

  return {
    phase,
    engineError,
    host,
    devices: Object.values(devices),
    tunnel,
    tunnelBusy,
    logs,
    scanProgress,
    scanReports,
    startQuickScan,
    startSimScan,
    startTrafficScan,
    getAndroidDevices,
    android,
    getAndroidStorage,
    startAndroidDeep,
    startAndroidScan,
    startAndroidChats,
    getBackupEncryption,
    getStorageFree,
    exportReport,
    getExportDir,
    explorerGet,
    reveal,
    getLeapp,
    openDecoded,
    getCleanup,
    startCleanup,
    cleanup,
    startDeepExtraction,
    skipSysdiagnose,
    getSuiteModules,
    getCaseInfo,
    startSuite,
    openViewer,
    refreshHost,
    pair,
    startTunnel,
    restart,
    clearLogs: () => setLogs([]),
  };
}
