export type ThemeId = "mm" | "grafito" | "oceano" | "bosque" | "claro" | "contraste";

export interface ThemeInfo {
  id: ThemeId;
  label: string;
  hint: string;
  /** Muestras de color: fondo, panel y acento. */
  swatch: [string, string, string];
}

export const THEMES: ThemeInfo[] = [
  { id: "mm", label: "MM Consulting", hint: "Colores originales de la suite", swatch: ["#07090d", "#111722", "#5aa9ff"] },
  { id: "grafito", label: "Grafito", hint: "Oscuro neutro con acento lila", swatch: ["#0b0b0d", "#19191d", "#c4b5fd"] },
  { id: "oceano", label: "Océano", hint: "Azul profundo", swatch: ["#04111c", "#0c2336", "#38bdf8"] },
  { id: "bosque", label: "Bosque", hint: "Verde oscuro", swatch: ["#07100c", "#10211a", "#6ee7a8"] },
  { id: "claro", label: "Claro", hint: "Fondo claro para trabajar de día o imprimir capturas", swatch: ["#edf1f7", "#ffffff", "#1f6fd1"] },
  { id: "contraste", label: "Alto contraste", hint: "Negro puro, bordes marcados", swatch: ["#000000", "#0a0a0a", "#ffd400"] },
];

const KEY = "mmfs-theme";

export function loadTheme(): ThemeId {
  try {
    const v = localStorage.getItem(KEY);
    if (v && THEMES.some((t) => t.id === v)) return v as ThemeId;
  } catch {
    /* sin almacenamiento: se usa el tema original */
  }
  return "mm";
}

export function applyTheme(id: ThemeId): void {
  if (id === "mm") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", id);
  try {
    localStorage.setItem(KEY, id);
  } catch {
    /* no crítico */
  }
}
