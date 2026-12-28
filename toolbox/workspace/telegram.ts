// Activación de Telegram por workspace (spec 085).
import {
  closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, renameSync, unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { t } from "../panel/i18n.ts";
import { validWorkspaceName } from "./base.ts";
import { checkStateSubdir } from "./egress.ts";

// La TUI y el emisor comparten esta resolución: una raíz relativa se interpreta
// desde el directorio del lanzador y siempre se vuelve canónica antes de tocar flags.
export function canonicalWorkspaceRoot(value: unknown): string | undefined {
  if (typeof value !== "string" || value.trim() === "") return;
  try {
    const root = realpathSync(resolve(value));
    return lstatSync(root).isDirectory() ? root : undefined;
  } catch { return; }
}
export function telegramEnabledPath(root: string, ws: string): string {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  return join(root, ".gekko-state", "telegram", ws);
}

function telegramStateIsPrivate(root: string): boolean {
  const uid = process.getuid?.();
  for (const dir of [join(root, ".gekko-state"), join(root, ".gekko-state", "telegram")]) {
    let fd: number;
    try { fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
    catch { return false; }
    try {
      const st = fstatSync(fd);
      if (!st.isDirectory() || (uid !== undefined && st.uid !== uid) || (st.mode & 0o777) !== 0o700) return false;
    } finally { closeSync(fd); }
  }
  return true;
}

// Ausente o inseguro equivale a apagado: el emisor no abre el socket para un workspace no habilitado.
function readTelegramFlag(root: string, ws: string): "on\n" | "off\n" | undefined {
  try {
    const path = telegramEnabledPath(root, ws);
    if (!telegramStateIsPrivate(root)) return;
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || (process.getuid?.() !== undefined && st.uid !== process.getuid!()) ||
        (st.mode & 0o777) !== 0o600 || st.size > 64) return;
      const value = readFileSync(fd, "utf-8");
      return value === "on\n" || value === "off\n" ? value : undefined;
    } finally { closeSync(fd); }
  } catch { return; }
}
export function readTelegramEnabled(root: string, ws: string): boolean {
  return readTelegramFlag(root, ws) === "on\n";
}

function fsyncTelegramDirectory(path: string): void {
  const fd = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

// Escribe el flag privado por renombre atómico; nunca sustituye un destino existente que no sea archivo regular.
export function writeTelegramEnabled(root: string, ws: string, enabled: boolean, readBack: (root: string, ws: string) => "on\n" | "off\n" | undefined = readTelegramFlag,
  rename: (oldPath: string, newPath: string) => void = renameSync, fsyncDirectory: (path: string) => void = fsyncTelegramDirectory): void {
  if (typeof enabled !== "boolean") throw new Error(`activación Telegram inválida '${String(enabled)}'`);
  const path = telegramEnabledPath(root, ws);
  checkStateSubdir(root, "telegram", true);
  try {
    const target = lstatSync(path);
    if (!target.isFile()) throw new Error(t("'{path}' no es un archivo regular: no se escribe la activación Telegram", { path }));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== "ENOENT") throw e;
  }
  const tmp = `${path}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  try {
    const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { fchmodSync(fd, 0o600); writeSync(fd, enabled ? "on\n" : "off\n"); fsyncSync(fd); }
    finally { closeSync(fd); }
    rename(tmp, path);
    fsyncDirectory(dirname(path));
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* preserve the original write error */ }
    throw e;
  }
  if (readBack(root, ws) !== (enabled ? "on\n" : "off\n")) throw new Error(t("no se pudo verificar la activación Telegram en '{path}'", { path }));
}
