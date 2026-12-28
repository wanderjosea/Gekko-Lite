import { execFile, execFileSync } from "node:child_process";
import { closeSync, constants as fsConstants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  type AppearancePrefs, DEFAULT_APPEARANCE, mergeAppearancePrefs, parseAppearancePrefs, tmuxConsoleStyle, validateAppearancePrefs,
} from "../gekko-panel.ts";
import { appearanceFilePath } from "../panel/i18n.ts";
import { APPEARANCE_MAX_BYTES } from "../panel/appearance-schema.ts";

export { APPEARANCE_MAX_BYTES } from "../panel/appearance-schema.ts";
export const appearanceRuntime: { nativeThemeBeforeConsole: ExtensionContext["ui"]["theme"] | undefined } = { nativeThemeBeforeConsole: undefined };

export function loadAppearanceFile(): AppearancePrefs {
  const file = appearanceFilePath();
  let fd: number | undefined;
  try {
    fd = openSync(file, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > APPEARANCE_MAX_BYTES) throw new Error("Archivo de apariencia inválido");
    const parsed = parseAppearancePrefs(readFileSync(fd, "utf-8"));
    if (!parsed) throw new Error("Preferencias de apariencia inválidas");
    return parsed;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { ...DEFAULT_APPEARANCE };
    throw e;
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* noop */ }
  }
}

export function saveAppearanceFile(next: AppearancePrefs, original: AppearancePrefs): AppearancePrefs {
  const valid = validateAppearancePrefs(next);
  if (!valid) throw new Error("Preferencias de apariencia inválidas");
  const file = appearanceFilePath(), dir = dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!lstatSync(dir).isDirectory()) throw new Error("Directorio de preferencias inválido");
  const tmp = file + ".new";
  const fd = openSync(tmp, "wx", 0o600);
  try {
    let merged: AppearancePrefs;
    try {
      merged = mergeAppearancePrefs(loadAppearanceFile(), valid, original);
      writeFileSync(fd, JSON.stringify(merged) + "\n");
      fsyncSync(fd);
    } finally { closeSync(fd); }
    renameSync(tmp, file);
    return merged;
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* noop */ }
    throw e;
  }
}

export const displayedAppearance = (p: AppearancePrefs): AppearancePrefs => process.env.NO_COLOR ? { ...p, theme: "Sin color" } : p;

export function applyConsoleAppearance(ctx: ExtensionContext, active: AppearancePrefs): void {
  const pane = process.env.GEKKO_CONSOLE_PANE;
  if (ctx.mode !== "tui" || !ctx.hasUI || !process.env.TMUX || !pane || pane !== process.env.TMUX_PANE || !/^%\d+$/.test(pane)) return;
  if (process.env.GEKKO_TMUX_THEME === "0") return;
  const style = tmuxConsoleStyle(active.theme);
  const option = (name: string, value: string) => value ? ["set-option", "-p", "-t", pane, name, value] : ["set-option", "-pu", "-t", pane, name];
  try {
    execFileSync("tmux", [...option("window-style", style || process.env.GEKKO_CONSOLE_STYLE_BEFORE || ""), ";", ...option("window-active-style", style || process.env.GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE || ""), ";", "set-option", "status", active.tmuxStatus === "Oculta" ? "off" : "on"], { timeout: 500, stdio: "ignore" });
    if (style) {
      const theme = ctx.ui.getTheme?.(active.theme === "Claro" ? "light" : "dark");
      if (theme) {
        appearanceRuntime.nativeThemeBeforeConsole ??= ctx.ui.theme;
        ctx.ui.setTheme?.(theme);
      }
    } else if (appearanceRuntime.nativeThemeBeforeConsole) {
      ctx.ui.setTheme?.(appearanceRuntime.nativeThemeBeforeConsole);
      appearanceRuntime.nativeThemeBeforeConsole = undefined;
    }
  } catch { /* best-effort while tmux or the UI is closing */ }
}

export function applySidebarAppearance(p: AppearancePrefs, layoutChanged: boolean): void {
  if (!process.env.TMUX) return;
  const pos = p.position === "Izquierda" ? "left" : p.position === "Oculto" ? "hidden" : "right";
  const width = p.width === "Estrecho" ? "narrow" : p.width === "Amplio" ? "wide" : "normal";
  const theme = p.theme === "Claro" ? "light" : p.theme === "Violeta" ? "violet" : p.theme === "Sin color" ? "nocolor" : "dark";
  const args = [`${process.cwd()}/tools/gekko-sidebar.sh`, "--apply-prefs", pos, width, theme, layoutChanged ? "1" : "0", p.tmuxStatus === "Oculta" ? "off" : "on"];
  try { execFile("bash", args, { timeout: 5000 }, () => { /* best-effort */ }); } catch { /* best-effort */ }
}
