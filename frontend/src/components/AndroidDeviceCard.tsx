import type { AndroidDevice } from "../types";
import { StatusDot } from "./StatusDot";

const BRANDS: Record<string, string> = {
  samsung: "Samsung", xiaomi: "Xiaomi", redmi: "Xiaomi", poco: "Xiaomi", huawei: "Huawei", honor: "HONOR",
  motorola: "Motorola", google: "Google", oneplus: "OnePlus", oppo: "OPPO", vivo: "vivo", realme: "realme",
  zte: "ZTE", tcl: "TCL", "hmd global": "Nokia (HMD)", nokia: "Nokia", sony: "Sony", lge: "LG", lg: "LG",
  tecno: "TECNO", infinix: "Infinix", itel: "itel", asus: "ASUS", lenovo: "Lenovo", alcatel: "Alcatel",
  blu: "BLU", nothing: "Nothing", fairphone: "Fairphone", ulefone: "Ulefone", doogee: "DOOGEE", umidigi: "UMIDIGI",
};

/** Nombre comercial de la marca a partir de ro.product.manufacturer / ro.product.brand. */
export function brandName(d: Pick<AndroidDevice, "manufacturer" | "brand">): string {
  const raw = (d.manufacturer || d.brand || "").trim();
  if (!raw) return "Android";
  return BRANDS[raw.toLowerCase()] ?? raw.charAt(0).toUpperCase() + raw.slice(1);
}

export function androidTitle(d: AndroidDevice): string {
  const brand = brandName(d);
  const model = (d.model || "").replace(/_/g, " ").trim();
  if (!model) return brand === "Android" ? "Equipo Android" : brand;
  return model.toLowerCase().startsWith(brand.toLowerCase()) ? model : `${brand} ${model}`;
}

const STATE: Record<string, { label: string; status: "ok" | "warning" | "error" | "info"; help?: string }> = {
  device: { label: "Listo (depuración USB autorizada)", status: "ok" },
  unauthorized: {
    label: "Esperando autorización",
    status: "warning",
    help: "Desbloquea el teléfono y acepta «¿Permitir depuración USB?» (marca «Permitir siempre desde esta computadora»).",
  },
  offline: { label: "Sin conexión", status: "error", help: "Desconecta y vuelve a conectar el cable; prueba otro puerto USB." },
  "no permissions": {
    label: "Sin permisos USB",
    status: "error",
    help: "El sistema no da acceso al USB. En Linux instala la suite con el paquete .deb (incluye la regla udev).",
  },
  recovery: { label: "Modo recuperación", status: "warning" },
  sideload: { label: "Modo sideload", status: "warning" },
};

function PhoneGlyph() {
  return (
    <svg viewBox="0 0 64 64" className="h-16 w-16 text-signal" fill="none" stroke="currentColor" strokeWidth="1.6">
      <rect x="19" y="4" width="26" height="56" rx="5" />
      <rect x="22" y="9" width="20" height="44" rx="2" className="fill-signal/10" />
      <circle cx="32" cy="56.5" r="1.3" fill="currentColor" />
    </svg>
  );
}

interface Props {
  device: AndroidDevice;
  selected: boolean;
  busy: boolean;
  onSelect: () => void;
}

export function AndroidDeviceCard({ device: d, selected, busy, onSelect }: Props) {
  const st = STATE[d.state] ?? { label: d.state, status: "info" as const };
  return (
    <article
      onClick={onSelect}
      className={`panel relative cursor-pointer overflow-hidden p-5 transition ${
        selected ? "border-probe/60 ring-1 ring-probe/30" : "hover:border-ink-600"
      }`}
    >
      <div className="flex items-start gap-4">
        <PhoneGlyph />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-signal/40 bg-signal/10 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-signal">
              Android
            </span>
            <span className="rounded border border-ink-600 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-slate-300">
              {brandName(d)}
            </span>
            <span className="flex items-center gap-1.5 text-xs text-slate-400">
              <StatusDot status={st.status} pulse={d.state === "unauthorized" || busy} />
              {busy ? "Trabajando…" : st.label}
            </span>
          </div>
          <h3 className="mt-1.5 truncate text-xl font-semibold text-white">{androidTitle(d)}</h3>
          <p className="text-sm text-slate-400">
            Android {d.android_version ?? "—"}
            {d.device && <span className="font-mono text-slate-500"> ({d.device})</span>}
          </p>
          <p className="selectable mt-1 font-mono text-[11px] text-slate-500">
            Serie {d.serial} · {d.wireless ? "Wi-Fi" : "USB"}
          </p>
        </div>
      </div>
      {st.help && (
        <p className="mt-3 rounded-lg border border-caution/30 bg-caution/5 px-3 py-2 text-xs text-caution">{st.help}</p>
      )}
    </article>
  );
}
