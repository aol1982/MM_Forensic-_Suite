export type TrustState =
  | "trusted"
  | "pending_trust"
  | "locked"
  | "denied"
  | "not_paired"
  | "error";

export interface DeviceInfo {
  udid: string;
  connection: string;
  device_class: "iPhone" | "iPad" | "iPod" | "unknown";
  product_type: string | null;
  marketing_name: string | null;
  os_name: string | null;
  os_version: string | null;
  build_version: string | null;
  device_name: string | null;
  trust_state: TrustState;
  battery_level: number | null;
  battery_charging: boolean | null;
  lockdown_mode: boolean | null;
  disk_total: number | null;
  disk_free: number | null;
  requires_tunnel: boolean;
  error: string | null;
}

export type CheckStatus = "ok" | "warning" | "error" | "info";

export interface HostCheck {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
  remediation: string | null;
}

export interface HostEnvironment {
  os: string;
  os_version: string;
  arch: string;
  is_admin: boolean;
  python: string;
  engine_version: string;
  frozen: boolean;
  work_dir: string;
  disk_free: number | null;
  disk_total: number | null;
  checks: HostCheck[];
}

export interface TunnelStatus {
  running: boolean;
  tunnels: Record<string, unknown>;
  detail: string;
}

export interface ActionResult {
  ok: boolean;
  message: string;
  device: DeviceInfo | null;
}

export interface EngineConnection {
  base_url: string;
  ws_url: string;
  token: string;
  version: string;
}

export interface EngineEvent<T = unknown> {
  type: string;
  ts: number;
  payload: T;
}

export type LogLevel = "debug" | "info" | "warning" | "error" | "success";

export interface LogEntry {
  id: number;
  ts: number;
  level: LogLevel;
  source: string;
  message: string;
}

export type Severity = "critical" | "warning" | "info" | "clean";

export interface Finding {
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  evidence: Record<string, unknown>;
}

export interface AppRecord {
  bundle_id: string;
  name: string | null;
  version: string | null;
  origin: "app_store" | "enterprise" | "developer" | "system" | "unknown";
  signer: string | null;
  ioc: Record<string, unknown> | null;
}

export interface ProfileRecord {
  identifier: string;
  name: string | null;
  organization: string | null;
  description: string | null;
  uuid: string | null;
  removal_disallowed: boolean;
  active: boolean | null;
}

export interface CrashRecord {
  path: string;
  process: string;
  size: number | null;
  modified: string | null;
  ioc: Record<string, unknown> | null;
}

export interface StepStatus {
  id: string;
  label: string;
  status: "pending" | "running" | "done" | "skipped" | "error";
  detail: string;
}

export interface ScanReport {
  scan_id: string;
  kind: "quick" | "deep";
  udid: string;
  device: DeviceInfo | null;
  started_at: string;
  finished_at: string | null;
  status: "running" | "finished" | "failed";
  error: string | null;
  ioc_status: string;
  steps: StepStatus[];
  findings: Finding[];
  apps: AppRecord[];
  profiles: ProfileRecord[];
  crashes: CrashRecord[];
  artifacts: Record<string, string>;
  mvt_modules: string[];
  output_dir: string | null;
  notes: string[];
  summary: Record<Severity, number>;
  verdict: Severity;
}

export interface ScanProgress {
  scan_id: string;
  udid: string;
  kind?: "quick" | "deep";
  percent: number;
  message: string;
  steps: StepStatus[];
}

export interface BackupEncryptionStatus {
  udid: string;
  will_encrypt: boolean | null;
  host_disk_free: number | null;
  device_used: number | null;
}

export interface ExportResult {
  scan_id: string;
  directory: string;
  files: {
    json: { path: string; sha256: string };
    pdf: { path: string; sha256: string };
    manifest: { path: string };
  };
}

export interface CleanupTarget {
  scan_id: string;
  path: string;
  size: number;
  files: number;
  created: number;
  kind: "deep" | "evidence";
  in_use: boolean;
}

export interface CleanupInfo {
  work_dir: string;
  encryption: { name: string; enabled: boolean | null; detail: string };
  targets: CleanupTarget[];
}

export interface CleanupState {
  running: boolean;
  percent: number;
  message: string;
  results?: { path: string; files: number; bytes: number; errors: string[] }[];
}
