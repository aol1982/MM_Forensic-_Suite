export function formatBytes(n: number | null | undefined): string {
  if (n == null) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000; // los equipos de Apple informan capacidad en base decimal
    i++;
  }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString("es", { hour12: false });
}

export function maskUdid(udid: string): string {
  return udid.length > 12 ? `${udid.slice(0, 8)}…${udid.slice(-6)}` : udid;
}
