import type { CheckStatus } from "../types";

const COLORS: Record<CheckStatus, string> = {
  ok: "bg-signal shadow-[0_0_10px] shadow-signal/60",
  warning: "bg-caution shadow-[0_0_10px] shadow-caution/60",
  error: "bg-critical shadow-[0_0_10px] shadow-critical/60",
  info: "bg-probe/70",
};

export function StatusDot({ status, pulse = false }: { status: CheckStatus; pulse?: boolean }) {
  return (
    <span className="relative inline-flex h-2.5 w-2.5 shrink-0">
      {pulse && <span className={`absolute inset-0 animate-ping rounded-full opacity-60 ${COLORS[status]}`} />}
      <span className={`relative inline-flex h-2.5 w-2.5 rounded-full ${COLORS[status]}`} />
    </span>
  );
}
