export type Language = "Español" | "English";
export type AppearanceTheme = "Oscuro" | "Claro" | "Violeta" | "Sin color";
export type AppearancePosition = "Derecha" | "Izquierda" | "Oculto";
export type AppearanceWidth = "Estrecho" | "Normal" | "Amplio";
export type AppearanceGreeting = "Visible" | "Oculto";
export type AppearanceSeparator = "Línea" | "Puntos" | "Espacio";
export type AppearanceFooter = "Completo" | "Compacto";
export type AppearanceTechniques = "Compacto" | "Todas";
export type AppearanceChanges = "Colapsada" | "Oculta";
export type AppearanceTmuxStatus = "Visible" | "Oculta";
export type AppearanceSections = "Planas" | "Cajas";
export type AppearancePrefs = {
  language: Language;
  theme: AppearanceTheme;
  position: AppearancePosition;
  width: AppearanceWidth;
  greeting: AppearanceGreeting;
  separator: AppearanceSeparator;
  footer: AppearanceFooter;
  techniques: AppearanceTechniques;
  changes: AppearanceChanges;
  tmuxStatus: AppearanceTmuxStatus;
  sections: AppearanceSections;
};
export const APPEARANCE_MAX_BYTES = 1024;
export const APPEARANCE_CHOICES: { [K in keyof AppearancePrefs]: readonly AppearancePrefs[K][] } = {
  language: ["Español", "English"],
  theme: ["Oscuro", "Claro", "Violeta", "Sin color"],
  position: ["Izquierda", "Derecha", "Oculto"],
  width: ["Estrecho", "Normal", "Amplio"],
  greeting: ["Visible", "Oculto"],
  separator: ["Línea", "Puntos", "Espacio"],
  footer: ["Completo", "Compacto"],
  techniques: ["Compacto", "Todas"],
  changes: ["Colapsada", "Oculta"],
  tmuxStatus: ["Visible", "Oculta"],
  sections: ["Planas", "Cajas"],
};
export const DEFAULT_APPEARANCE: AppearancePrefs = {
  language: "English",
  theme: "Oscuro",
  position: "Derecha",
  width: "Normal",
  greeting: "Visible",
  separator: "Línea",
  footer: "Completo",
  techniques: "Compacto",
  changes: "Colapsada",
  tmuxStatus: "Oculta",
  sections: "Cajas",
};
export const APPEARANCE_KEYS = Object.keys(DEFAULT_APPEARANCE) as (keyof AppearancePrefs)[];
const REQUIRED_APPEARANCE_KEYS = ["theme", "position", "width", "greeting", "separator", "footer"] as const;

export function validateAppearancePrefs(v: unknown): AppearancePrefs | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!(APPEARANCE_KEYS as readonly string[]).includes(k)) return null;
  for (const k of REQUIRED_APPEARANCE_KEYS) {
    if (!Object.hasOwn(o, k) || !(APPEARANCE_CHOICES[k] as readonly unknown[]).includes(o[k])) return null;
  }
  const out: Record<string, unknown> = {};
  for (const k of APPEARANCE_KEYS) {
    if (Object.hasOwn(o, k)) {
      if (!(APPEARANCE_CHOICES[k] as readonly unknown[]).includes(o[k])) return null;
      out[k] = o[k];
    } else out[k] = DEFAULT_APPEARANCE[k];
  }
  return out as AppearancePrefs;
}

export function parseAppearancePrefs(text: string): AppearancePrefs | null {
  try { return validateAppearancePrefs(JSON.parse(text)); } catch { return null; }
}
