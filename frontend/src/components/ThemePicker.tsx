import { useEffect, useRef, useState } from "react";
import { THEMES, applyTheme, loadTheme, type ThemeId } from "../theme";

export function ThemePicker() {
  const [theme, setTheme] = useState<ThemeId>(loadTheme);
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => applyTheme(theme), [theme]);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  const current = THEMES.find((t) => t.id === theme) ?? THEMES[0];

  return (
    <div className="relative" ref={box}>
      <button
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="listbox"
        aria-expanded={open}
        className="flex items-center gap-2 rounded-full border border-ink-700 px-3 py-1.5 text-slate-300 transition hover:border-probe/60 hover:text-white"
        title="Cambiar el tema de la interfaz"
      >
        <span className="flex -space-x-1">
          {current.swatch.map((c) => (
            <span key={c} className="h-3 w-3 rounded-full border border-black/20" style={{ background: c }} />
          ))}
        </span>
        Tema
      </button>
      {open && (
        <div role="listbox" className="panel absolute right-0 z-40 mt-2 w-72 space-y-1 p-2 shadow-2xl">
          {THEMES.map((t) => (
            <button
              key={t.id}
              role="option"
              aria-selected={t.id === theme}
              onClick={() => {
                setTheme(t.id);
                setOpen(false);
              }}
              className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left transition hover:bg-ink-800 ${
                t.id === theme ? "bg-ink-800 ring-1 ring-probe/50" : ""
              }`}
            >
              <span className="flex -space-x-1.5">
                {t.swatch.map((c) => (
                  <span key={c} className="h-4 w-4 rounded-full border border-black/20" style={{ background: c }} />
                ))}
              </span>
              <span>
                <span className="block text-sm text-white">{t.label}</span>
                <span className="block text-[11px] text-slate-500">{t.hint}</span>
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
