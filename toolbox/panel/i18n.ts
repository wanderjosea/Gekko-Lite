import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { APPEARANCE_MAX_BYTES, parseAppearancePrefs, type Language } from "./appearance-schema.ts";

// El español es la fuente y la clave; `en-*.json` trae el inglés. El idioma vive en globalThis porque jiti
// carga este módulo una vez por extensión y todas deben ver el mismo.
export type { Language } from "./appearance-schema.ts";
const SLOT = Symbol.for("gekko.language");
const shared = globalThis as unknown as Record<symbol, Language | undefined>;
const catalog = new Map<string, string>();
const EXPECTED_CATALOGS = ["en-panel.json", "en-guard.json", "en-workspace.json"] as const;
try {
  const loaded = EXPECTED_CATALOGS.map((f) => JSON.parse(readFileSync(new URL(f, import.meta.url), "utf-8")) as unknown);
  if (loaded.every((v) => v && typeof v === "object" && !Array.isArray(v) && Object.values(v).every((text) => typeof text === "string"))) {
    for (const entries of loaded as Record<string, string>[]) for (const [es, en] of Object.entries(entries)) catalog.set(es, en);
  }
} catch { /* un catálogo ausente o dañado deja toda la interfaz en español */ }

export const language = (): Language => shared[SLOT] ?? "English";
export function setLanguage(next: Language): void { shared[SLOT] = next; }

/** Idioma guardado, para las extensiones que Pi carga antes que el guard. El guard valida el archivo entero y avisa si está mal. */
export function loadLanguage(): void {
  setLanguage("English");
  try {
    const fd = openSync(appearanceFilePath(), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || st.size > APPEARANCE_MAX_BYTES) return;
      const prefs = parseAppearancePrefs(readFileSync(fd, "utf-8"));
      if (prefs?.language) setLanguage(prefs.language);
    } finally { closeSync(fd); }
  } catch { /* Without a readable preference, Lite stays in English. */ }
}

export function appearanceFilePath(): string {
  if (process.env.GEKKO_APPEARANCE_FILE?.trim()) return process.env.GEKKO_APPEARANCE_FILE.trim();
  const xdg = process.env.XDG_CONFIG_HOME?.startsWith("/") ? process.env.XDG_CONFIG_HOME : join(homedir(), ".config");
  return join(xdg, "gekko", "appearance.json");
}

/** Texto fijo de la interfaz. Los valores van en `vars`, nunca dentro de la clave; se insertan en una sola pasada. */
export function t(es: string, vars?: Record<string, string | number>): string {
  const text = language() === "English" ? catalog.get(es) ?? es : es;
  return vars ? text.replace(/\{(\w+)\}/g, (m, k) => (Object.hasOwn(vars, k) ? String(vars[k]) : m)) : text;
}
