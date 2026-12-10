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
import { AndroidDialog } from "./components/AndroidDialog";
import { TrafficDialog } from "./components/TrafficDialog";
import type { ScanReport } from "./types";

const SIN_EQUIPO = "sin-equipo";

export default function App() {
  const engine = useEngine();
  const [selected, setSelected] = useState<string | null>(null);
  const [deepDialog, setDeepDialog] = useState(false);
  const [androidDialog, setAndroidDialog] = useState(false);
  const [trafficDialog, setTrafficDialog] = useState(false);
  const [exportDialog, setExportDialog] = useState(false);
  const [explorer, setExplorer] = useState(false);
  const [cleanupDialog, setCleanupDialog] = useState(false);
  const [suite, setSuite] = useState<{ mode: "deep" | "custom"; withDevice: boolean } | null>(null);
  const [exportReport, setExportReport] = useState<ScanReport | null>(null);

  // Selecciona automáticamente el primer equipo conectado y limpia al desconectar.
  useEffect(() => {
    const ids = engine.devices.map((d) => d.udid);
    if (selected && !ids.includes(selected)) setSelected(ids[0] ?? null);
    else if (!selected && ids.length) setSelected(ids[0]);
  }, [engine.devices, selected]);

  const device = engine.devices.find((d) => d.udid === selected) ?? null;
  const needsTunnel = engine.devices.some((d) => d.requires_tunnel);
  const ready = engine.phase === "online";
  const scanning = device ? engine.scanProgress[device.udid] : undefined;
  const report = device ? engine.scanReports[device.udid] : undefined;
  const canScan = device?.trust_state === "trusted" && !scanning;
  // Ejecuciones sobre un caso ya adquirido, sin equipo conectado.
  const caseRun = engine.scanProgress[SIN_EQUIPO];
  const caseReport = engine.scanReports[SIN_EQUIPO];
  const androidKey = (o: Record<string, unknown>) => Object.keys(o).find((k) => k.startsWith("android:"));
  const androidRunKey = androidKey(engine.scanProgress);
  const androidRun = androidRunKey ? engine.scanProgress[androidRunKey] : undefined;
  const androidRepKey = androidKey(engine.scanReports);
  const androidReport = androidRepKey ? engine.scanReports[androidRepKey] : undefined;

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
      onRescan={() =>
        r.kind === "traffic"
          ? setTrafficDialog(true)
          : r.kind === "android"
          ? setAndroidDialog(true)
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

      {androidDialog && (
        <AndroidDialog load={engine.getAndroidDevices} start={engine.startAndroidScan} startChats={engine.startAndroidChats} onClose={() => setAndroidDialog(false)} />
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
            <div className="flex items-center justify-between">
              <h2 className="panel-title">
                Dispositivos conectados <span className="text-slate-600">({engine.devices.length})</span>
              </h2>
              <div className="flex gap-2">
                <button
                  className="btn-ghost"
                  disabled={!canScan}
                  onClick={() => device && engine.startQuickScan(device.udid)}
                >
                  {scanning ? `Escaneando… ${scanning.percent}%` : "Escaneo rápido"}
                </button>
                <button
                  className="btn-ghost"
                  disabled={!canScan}
                  onClick={() => device && engine.startSimScan(device.udid)}
                >
                  Análisis SIM / eSIM
                </button>
                <button className="btn-ghost" disabled={!canScan} onClick={() => setTrafficDialog(true)}>
                  Captura de IP
                </button>
                <button className="btn-ghost" disabled={!ready || !!androidRun} onClick={() => setAndroidDialog(true)}>
                  Android
                </button>
                <button
                  className="btn-ghost"
                  disabled={!ready || !!caseRun}
                  title="Analizar, validar o generar el informe de un caso ya adquirido"
                  onClick={() => setSuite({ mode: "custom", withDevice: false })}
                >
                  Abrir caso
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
              </div>
            </div>

            {androidRun && <ScanProgressPanel progress={androidRun} />}
            {!androidRun && androidReport && results(androidReport)}
            {caseRun && <ScanProgressPanel progress={caseRun} />}
            {!caseRun && caseReport && results(caseReport)}

            {engine.devices.length === 0 ? (
              <EmptyState ready={ready} />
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
                {device && device.trust_state !== "trusted" && (
                  <TrustWizard device={device} onPair={() => engine.pair(device.udid)} />
                )}
                {scanning && <ScanProgressPanel progress={scanning} onSkipSysdiagnose={engine.skipSysdiagnose} />}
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
