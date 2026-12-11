import { useEffect, useState } from "react";
import { useEngine } from "./hooks/useEngine";
import { Header } from "./components/Header";
import { HostPanel } from "./components/HostPanel";
import { DeviceCard } from "./components/DeviceCard";
import { TrustWizard } from "./components/TrustWizard";
import { LiveLog } from "./components/LiveLog";
import { EmptyState } from "./components/EmptyState";
import { ScanProgressPanel } from "./components/ScanProgressPanel";
import { ScanResults } from "./components/ScanResults";
import { DeepExtractionDialog } from "./components/DeepExtractionDialog";
import { ExplorerDialog } from "./components/ExplorerDialog";
import { ExportDialog } from "./components/ExportDialog";
import { CleanupDialog } from "./components/CleanupDialog";
import { SuiteDialog } from "./components/SuiteDialog";
import { AndroidDeviceCard } from "./components/AndroidDeviceCard";
import { AndroidDeepDialog } from "./components/AndroidDeepDialog";
import { AndroidActionDialog } from "./components/AndroidActionDialog";
import { TrafficDialog } from "./components/TrafficDialog";
import type { LeappStatus, ScanReport } from "./types";

const SIN_EQUIPO = "sin-equipo";

export default function App() {
  const engine = useEngine();
  const [selected, setSelected] = useState<string | null>(null);
  const [deepDialog, setDeepDialog] = useState(false);
  const [androidAction, setAndroidAction] = useState<"scan" | "chats" | "deep" | null>(null);
  const [leapp, setLeapp] = useState<LeappStatus | null>(null);
  const [trafficDialog, setTrafficDialog] = useState(false);
  const [exportDialog, setExportDialog] = useState(false);
  const [explorer, setExplorer] = useState(false);
  const [cleanupDialog, setCleanupDialog] = useState(false);
  const [suite, setSuite] = useState<{ mode: "deep" | "custom"; withDevice: boolean } | null>(null);
  const [exportReport, setExportReport] = useState<ScanReport | null>(null);

  // Todos los equipos conectados: Apple (por usbmux) y Android (por ADB). La clave de un Android es
  // «android:<serie>», la misma que usa el motor para su progreso e informes.
  const androidDevices = engine.android?.devices ?? [];
  const allIds = [...engine.devices.map((d) => d.udid), ...androidDevices.map((d) => `android:${d.serial}`)];
  const idsKey = allIds.join("|");

  // Selecciona automáticamente el primer equipo conectado y limpia al desconectar.
  useEffect(() => {
    const ids = idsKey ? idsKey.split("|") : [];
    if (selected && !ids.includes(selected)) setSelected(ids[0] ?? null);
    else if (!selected && ids.length) setSelected(ids[0]);
  }, [idsKey, selected]);

  // Herramientas de decodificación incluidas en esta instalación (iLEAPP / ALEAPP).
  const { phase, getLeapp } = engine;
  useEffect(() => {
    if (phase !== "online") return;
    getLeapp().then(setLeapp).catch(() => setLeapp(null));
  }, [phase, getLeapp]);
  const decodeNote = (tool: "ileapp" | "aleapp") => (leapp && !leapp[tool].available ? leapp[tool].note : undefined);

  const device = engine.devices.find((d) => d.udid === selected) ?? null;
  const androidDevice = androidDevices.find((d) => `android:${d.serial}` === selected) ?? null;
  const needsTunnel = engine.devices.some((d) => d.requires_tunnel);
  const ready = engine.phase === "online";
  const scanning = selected ? engine.scanProgress[selected] : undefined;
  const report = selected ? engine.scanReports[selected] : undefined;
  const canScan = device?.trust_state === "trusted" && !scanning;
  const androidReady = androidDevice?.state === "device" && !scanning;
  const total = allIds.length;
  // Ejecuciones sobre un caso ya adquirido, sin equipo conectado.
  const caseRun = engine.scanProgress[SIN_EQUIPO];
  const caseReport = engine.scanReports[SIN_EQUIPO];

  const results = (r: ScanReport) => (
    <ScanResults
      report={r}
      onExport={() => {
        setExportReport(r);
        setExportDialog(true);
      }}
      onCleanup={() => setCleanupDialog(true)}
      onExplore={() => setExplorer(true)}
      onOpenViewer={r.kind === "suite" && r.output_dir ? () => engine.openViewer(r.output_dir!) : undefined}
      onOpenCase={r.output_dir ? () => engine.reveal(r.output_dir!) : undefined}
      onOpenDecoded={(index, folder) => engine.openDecoded(r.scan_id, index, folder)}
      onRescan={() =>
        r.kind === "traffic"
          ? setTrafficDialog(true)
          : r.kind === "android"
          ? setAndroidAction("scan")
          : r.kind === "android_deep"
          ? setAndroidAction("deep")
          : r.kind === "suite"
          ? setSuite({ mode: "custom", withDevice: r.udid !== SIN_EQUIPO })
          : r.kind === "deep"
            ? setDeepDialog(true)
            : r.kind === "sim"
              ? engine.startSimScan(r.udid)
              : engine.startQuickScan(r.udid)
      }
    />
  );

  return (
    <div className="flex h-full flex-col">
      <Header
        phase={engine.phase}
        host={engine.host}
        onCleanup={() => setCleanupDialog(true)}
        cleanupRunning={engine.cleanup.running}
      />

      {engine.engineError && (
        <div className="mx-6 mt-4 flex items-center justify-between rounded-lg border border-critical/40 bg-critical/10 px-4 py-2.5 text-sm text-critical">
          <span className="selectable">{engine.engineError}</span>
          <button className="btn-ghost" onClick={engine.restart}>
            Reiniciar motor
          </button>
        </div>
      )}

      {deepDialog && device && (
        <DeepExtractionDialog
          device={device}
          load={engine.getBackupEncryption}
          start={engine.startDeepExtraction}
          getFree={engine.getStorageFree}
          decodeNote={decodeNote("ileapp")}
          onClose={() => setDeepDialog(false)}
        />
      )}

      {trafficDialog && device && (
        <TrafficDialog
          deviceName={device.device_name ?? device.udid}
          start={(s) => engine.startTrafficScan(device.udid, s)}
          onClose={() => setTrafficDialog(false)}
        />
      )}

      {androidAction === "deep" && androidDevice && (
        <AndroidDeepDialog
          device={androidDevice}
          load={engine.getAndroidStorage}
          start={engine.startAndroidDeep}
          getFree={engine.getStorageFree}
          decodeNote={decodeNote("aleapp")}
          onClose={() => setAndroidAction(null)}
        />
      )}
      {(androidAction === "scan" || androidAction === "chats") && androidDevice && (
        <AndroidActionDialog
          device={androidDevice}
          mode={androidAction}
          start={androidAction === "chats" ? engine.startAndroidChats : engine.startAndroidScan}
          onClose={() => setAndroidAction(null)}
        />
      )}

      {suite && (
        <SuiteDialog
          device={suite.withDevice ? device : null}
          mode={suite.mode}
          loadModules={engine.getSuiteModules}
          loadCase={engine.getCaseInfo}
          loadEncryption={engine.getBackupEncryption}
          start={engine.startSuite}
          onClose={() => setSuite(null)}
        />
      )}

      {exportDialog && (exportReport ?? report) && (
        <ExportDialog
          report={(exportReport ?? report)!}
          exportReport={engine.exportReport}
          getExportDir={engine.getExportDir}
          reveal={engine.reveal}
          onClose={() => {
            setExportDialog(false);
            setExportReport(null);
          }}
        />
      )}

      {explorer && report && (
        <ExplorerDialog report={report} get={engine.explorerGet} reveal={engine.reveal} onClose={() => setExplorer(false)} />
      )}

      {cleanupDialog && (
        <CleanupDialog
          load={engine.getCleanup}
          start={engine.startCleanup}
          state={engine.cleanup}
          onClose={() => setCleanupDialog(false)}
        />
      )}

      <main className="grid min-h-0 flex-1 grid-cols-[340px_1fr] gap-5 p-6">
        <aside className="min-h-0 overflow-y-auto">
          <HostPanel
            host={engine.host}
            tunnel={engine.tunnel}
            tunnelBusy={engine.tunnelBusy}
            needsTunnel={needsTunnel}
            onRefresh={engine.refreshHost}
            onStartTunnel={engine.startTunnel}
          />
        </aside>

        <div className="grid min-h-0 grid-rows-[1fr_220px] gap-5">
          <div className="min-h-0 space-y-4 overflow-y-auto pr-1">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="panel-title">
                Dispositivos conectados <span className="text-slate-600">({total})</span>
                {device && <span className="ml-2 normal-case tracking-normal text-slate-400">· Apple</span>}
                {androidDevice && <span className="ml-2 normal-case tracking-normal text-slate-400">· Android</span>}
              </h2>
              <div className="flex flex-wrap gap-2">
                {device && (
                  <>
                    <button className="btn-ghost" disabled={!canScan} onClick={() => engine.startQuickScan(device.udid)}>
                      {scanning ? `Trabajando… ${scanning.percent}%` : "Escaneo rápido"}
                    </button>
                    <button className="btn-ghost" disabled={!canScan} onClick={() => engine.startSimScan(device.udid)}>
                      Análisis SIM / eSIM
                    </button>
                    <button className="btn-ghost" disabled={!canScan} onClick={() => setTrafficDialog(true)}>
                      Captura de IP
                    </button>
                    <button className="btn-ghost" disabled={!canScan} onClick={() => setSuite({ mode: "custom", withDevice: true })}>
                      Módulos…
                    </button>
                    <button
                      className="btn-primary"
                      disabled={!canScan}
                      title="Ejecuta todos los módulos en conjunto"
                      onClick={() => setSuite({ mode: "deep", withDevice: true })}
                    >
                      Extracción profunda
                    </button>
                  </>
                )}
                {androidDevice && (
                  <>
                    <button className="btn-ghost" disabled={!androidReady} onClick={() => setAndroidAction("scan")}>
                      {scanning ? `Trabajando… ${scanning.percent}%` : "Análisis rápido"}
                    </button>
                    <button className="btn-ghost" disabled={!androidReady} title="Requiere root y autorización específica" onClick={() => setAndroidAction("chats")}>
                      Chats (root)
                    </button>
                    <button className="btn-primary" disabled={!androidReady} onClick={() => setAndroidAction("deep")}>
                      Extracción profunda
                    </button>
                  </>
                )}
                <button
                  className="btn-ghost"
                  disabled={!ready || !!caseRun}
                  title="Analizar, validar o generar el informe de un caso ya adquirido"
                  onClick={() => setSuite({ mode: "custom", withDevice: false })}
                >
                  Abrir caso
                </button>
              </div>
            </div>

            {caseRun && <ScanProgressPanel progress={caseRun} />}
            {!caseRun && caseReport && results(caseReport)}

            {total === 0 ? (
              <EmptyState ready={ready} adbError={engine.android?.error ?? null} />
            ) : (
              <>
                {engine.devices.map((d) => (
                  <DeviceCard
                    key={d.udid}
                    device={d}
                    hostDiskFree={engine.host?.disk_free ?? null}
                    tunnelRunning={!!engine.tunnel?.running}
                    selected={d.udid === selected}
                    onSelect={() => setSelected(d.udid)}
                  />
                ))}
                {androidDevices.map((d) => {
                  const id = `android:${d.serial}`;
                  return (
                    <AndroidDeviceCard
                      key={id}
                      device={d}
                      selected={id === selected}
                      busy={!!engine.scanProgress[id]}
                      onSelect={() => setSelected(id)}
                    />
                  );
                })}
                {device && device.trust_state !== "trusted" && (
                  <TrustWizard device={device} onPair={() => engine.pair(device.udid)} />
                )}
                {scanning && (
                  <ScanProgressPanel progress={scanning} onSkipSysdiagnose={device ? engine.skipSysdiagnose : undefined} />
                )}
                {!scanning && report && results(report)}
              </>
            )}
          </div>

          <LiveLog logs={engine.logs} onClear={engine.clearLogs} />
          <p className="pb-2 text-center font-mono text-[11px] text-slate-600">
            MM Forensic Suite · © 2026 Alfredo Molina, MM Consulting · Uso exclusivo con autorización del titular
          </p>
        </div>
      </main>
    </div>
  );
}
