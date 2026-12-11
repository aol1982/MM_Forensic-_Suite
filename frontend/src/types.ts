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

export interface IocSource {
  name: string;
  path: string;
  sha256: string;
  size: number;
  modified: string;
  indicators: number;
  types: Record<string, number>;
  campaigns: string[];
}

export interface ExplorerFile {
  file_id: string | null;
  domain: string;
  path: string;
  size: number | null;
  label?: string;
  plist_root?: string;
}

export interface ExplorerSummary {
  stats: { files: number; domains: number };
  domains: { domain: string; files: number }[];
  quick: ExplorerFile[];
  mvt: { module: string; records: number; detected: number }[];
}

export interface ExplorerFileInfo {
  file_id: string | null;
  root_file: string | null;
  kind: "sqlite" | "plist" | "text" | "image" | "binary";
  size: number;
  local_path: string;
  tables?: { name: string; rows: number | null }[];
  text?: string;
  plist?: unknown;
}

export interface TablePage {
  columns: string[];
  rows: unknown[][];
  total: number;
  offset: number;
}

export interface SimLine {
  slot: string;
  kind: "physical" | "esim" | "unknown";
  iccid: string | null;
  imsi: string | null;
  phone_number: string | null;
  carrier: string | null;
  carrier_bundle: string | null;
  mcc: string | null;
  mnc: string | null;
  gid1: string | null;
  status: string | null;
}

export interface SimInfo {
  has_cellular: boolean | null;
  imei: string | null;
  imei2: string | null;
  meid: string | null;
  eid: string | null;
  baseband_version: string | null;
  baseband_serial: string | null;
  sim_status: string | null;
  sim_tray_status: string | null;
  lines: SimLine[];
}

export interface MessagingSummary {
  app: string;
  source: string;
  source_sha256: string;
  chats: number;
  messages: number;
  deleted: number;
  first: string;
  last: string;
  top_chats: { chat: string; name: string; messages: number; last: string }[];
  csv_path: string;
  csv_sha256: string;
}

export interface AndroidInfo {
  serial: string;
  model: string | null;
  manufacturer: string | null;
  android_version: string | null;
  sdk: string | null;
  security_patch: string | null;
  verified_boot: string | null;
  selinux: string | null;
  encryption: string | null;
  wireless: boolean;
  sim_state: string | null;
  operator: string | null;
  accessibility_services: string[];
  notification_listeners: string[];
  device_admins: string[];
  settings: Record<string, string | null>;
}

export interface AndroidDevice {
  serial: string;
  state: string;
  model: string | null;
  product?: string | null;
  device?: string | null;
  manufacturer?: string | null;
  brand?: string | null;
  android_version?: string | null;
  wireless: boolean;
}

export interface DecodedArtifact {
  tool: string;
  category: string;
  name: string;
  records: number;
  source: string | null;
}

export interface LeappRun {
  tool: string;
  version: string | null;
  input_type: string;
  source: string | null;
  report_dir: string;
  index_html: string | null;
  lava_db: string | null;
  artifacts: number;
  records: number;
  modules_total: number;
  modules_with_data: number;
  sums_file: string | null;
  sums_sha256: string | null;
}

export interface LeappTool {
  name: string;
  available: boolean;
  version?: string | null;
  note: string;
}

export type LeappStatus = Record<"ileapp" | "aleapp", LeappTool>;

export interface AndroidStorage {
  used_bytes: number | null;
  needed_bytes: number | null;
  default_dir: string;
  host_free: number | null;
}

export interface AndroidDeepRequest {
  components: string[];
  authorized: boolean;
  chats_authorized: boolean;
  destination?: string;
  accept_default?: boolean;
}

export interface AndroidDevices {
  adb: string | null;
  version?: string;
  devices: AndroidDevice[];
  error: string | null;
}

export interface ScanReport {
  scan_id: string;
  kind: "quick" | "deep" | "sim" | "suite" | "android" | "android_deep" | "traffic";
  udid: string;
  device: DeviceInfo | null;
  started_at: string;
  finished_at: string | null;
  status: "running" | "finished" | "failed";
  error: string | null;
  ioc_status: string;
  ioc_update: string;
  ioc_sources: IocSource[];
  sim: SimInfo | null;
  android: AndroidInfo | null;
  messaging: MessagingSummary[];
  decoded?: DecodedArtifact[];
  leapp?: LeappRun[];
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
  kind?: "quick" | "deep" | "sim" | "suite" | "android" | "android_deep" | "traffic";
  percent: number;
  message: string;
  steps: StepStatus[];
}

export interface BackupEncryptionStatus {
  needed_bytes?: number | null;
  default_dir?: string | null;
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

// ------------------------------------------------------------------ MM Forensic Suite
export interface SuiteModule {
  id: string;
  label: string;
  provider: string;
  description: string;
  available: boolean;
  note: string;
  needs_device: boolean;
}

export interface SuiteCatalog {
  modules: SuiteModule[];
  default_cases_dir: string;
}

export interface SuiteCaseInfo {
  exists: boolean;
  case_dir: string;
  case_number?: string;
  owner?: string;
  examiner?: string;
  authorization?: string;
  devices?: Record<string, { adquirido: boolean; procesado: boolean; sysdiagnose: boolean; udid: string | null }>;
}

export interface SuiteRequest {
  modules: string[];
  case_dir: string;
  case_number: string;
  examiner: string;
  owner: string;
  authorization: string;
  description: string;
  device_label: string | null;
  password: string | null;
  network_minutes: number;
}
