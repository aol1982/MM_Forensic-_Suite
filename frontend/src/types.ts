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
