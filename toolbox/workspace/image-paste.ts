// Importación cerrada de capturas del operador al workspace activo (REQ-TBX-014).
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, unlinkSync, writeFileSync,
} from "node:fs";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

import { t } from "../panel/i18n.ts";

export const IMAGE_MAX_BYTES = 16 * 1024 * 1024;
export const IMAGE_EXT_RE = /\.(?:png|jpe?g|webp|gif|bmp)$/i;
export type ImportedImage = { path: string; relativePath: string; mimeType: string };
export type ClipboardRunResult = { code: number | null; stdout: Buffer; stderr?: Buffer };
export type ClipboardRunner = (
  file: string,
  args: string[],
  opts: { env: NodeJS.ProcessEnv; timeout: number; maxBuffer: number },
) => Promise<ClipboardRunResult>;
export type ImagePasteDeps = { run?: ClipboardRunner; runtimeDir?: string; x11Dir?: string };
export type ImagePasteCommandContext = {
  mode?: string;
  hasUI?: boolean;
  ui?: {
    notify?: (message: string, level?: "info" | "warning" | "error") => void;
    pasteToEditor?: (text: string) => void;
    getEditorText?: () => string;
    setEditorText?: (text: string) => void;
  };
};

const IMAGE_TYPES = {
  "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif", "image/bmp": "bmp",
} as const;

function uid(): number {
  if (typeof process.getuid !== "function") throw new Error("GEKKO: no se pudo verificar el UID del operador");
  return process.getuid();
}

function ownedWorkspace(wsDir: string): string {
  const absolute = resolve(wsDir);
  const real = realpathSync(absolute);
  const st = lstatSync(absolute);
  if (real !== absolute || st.isSymbolicLink() || !st.isDirectory() || st.uid !== uid()) {
    throw new Error("GEKKO: workspace inválido para importar capturas");
  }
  return real;
}

function assertSafeParents(path: string, owner: number): void {
  let cur = dirname(resolve(path));
  while (true) {
    const st = lstatSync(cur);
    const writable = (st.mode & 0o022) !== 0;
    const safeShared = st.uid === 0 && (st.mode & 0o1000) !== 0;
    if (st.isSymbolicLink() || !st.isDirectory() || (st.uid !== owner && st.uid !== 0) || (writable && !safeShared)) {
      throw new Error("GEKKO: directorio padre inseguro en la captura de origen");
    }
    const parent = dirname(cur);
    if (parent === cur) return;
    cur = parent;
  }
}

function ensureDestinationDir(path: string, owner = uid()): void {
  try { mkdirSync(path, { mode: 0o755 }); }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; }
  const st = lstatSync(path);
  if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== owner || realpathSync(path) !== resolve(path)) {
    throw Object.assign(new Error("GEKKO: directorio de capturas inseguro"), { code: "EPERM" });
  }
}

export function ensureWorkspaceScreenshotDirs(wsDir: string): void {
  const ws = ownedWorkspace(wsDir), owner = uid();
  const screenshots = join(ws, "screenshots");
  ensureDestinationDir(screenshots, owner);
  for (const name of ["browser", "generated", "original"]) ensureDestinationDir(join(screenshots, name), owner);
}

export function detectImageBuffer(buffer: Buffer): { mimeType: keyof typeof IMAGE_TYPES; ext: string } | null {
  if (buffer.length < 1 || buffer.length > IMAGE_MAX_BYTES) return null;
  if (buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return { mimeType: "image/png", ext: "png" };
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return { mimeType: "image/jpeg", ext: "jpg" };
  if (buffer.length >= 12 && buffer.toString("ascii", 0, 4) === "RIFF" && buffer.toString("ascii", 8, 12) === "WEBP") {
    return { mimeType: "image/webp", ext: "webp" };
  }
  const sig = buffer.length >= 6 ? buffer.toString("ascii", 0, 6) : "";
  if (sig === "GIF87a" || sig === "GIF89a") return { mimeType: "image/gif", ext: "gif" };
  if (buffer.length >= 14 && buffer[0] === 0x42 && buffer[1] === 0x4d && buffer.readUInt32LE(2) === buffer.length) {
    return { mimeType: "image/bmp", ext: "bmp" };
  }
  return null;
}

export function validImageSlug(value: string): boolean {
  return /^[A-Za-z0-9._-]{1,40}$/.test(value);
}

function timestamp(now: Date): string {
  return now.toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
}

export function saveImageBufferToWorkspace(
  buffer: Buffer,
  wsDir: string,
  slug = "capture",
  deps: { now?: () => Date; randomHex?: () => string } = {},
): ImportedImage {
  if (!validImageSlug(slug)) throw new Error("GEKKO: slug inválido (usa 1-40 caracteres A-Z, a-z, 0-9, punto, guion o guion bajo)");
  const kind = detectImageBuffer(buffer);
  if (!kind) throw new Error("GEKKO: el contenido no es una imagen PNG/JPEG/WebP/GIF/BMP válida de hasta 16 MiB");
  const ws = ownedWorkspace(wsDir);
  const screenshots = join(ws, "screenshots"), browser = join(screenshots, "browser");
  ensureDestinationDir(screenshots);
  ensureDestinationDir(browser);
  const random = (deps.randomHex ?? (() => randomBytes(2).toString("hex")))();
  if (!/^[0-9a-f]{4}$/.test(random)) throw new Error("GEKKO: sufijo aleatorio inválido");
  const name = `${slug}_${timestamp((deps.now ?? (() => new Date()))())}_${random}.${kind.ext}`;
  const target = join(browser, name);
  const fd = openSync(target, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o644);
  try { writeFileSync(fd, buffer); } finally { closeSync(fd); }
  return { path: target, relativePath: relative(ws, target), mimeType: kind.mimeType };
}

function clipboardTemp(path: string): boolean {
  let temp: string;
  try { temp = realpathSync(tmpdir()); } catch { return false; }
  return dirname(path) === temp && /^pi-clipboard-[A-Za-z0-9_-]+\.(?:png|jpe?g|webp|gif|bmp)$/i.test(basename(path));
}

export function importImageFileToWorkspace(
  sourcePath: string,
  wsDir: string,
  slug = "capture",
  deps: { now?: () => Date; randomHex?: () => string; deleteClipboardTemp?: boolean } = {},
): ImportedImage {
  const source = resolve(sourcePath);
  const owner = uid();
  assertSafeParents(source, owner);
  const fd = openSync(source, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_CLOEXEC);
  let buffer: Buffer;
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.uid !== owner || before.size < 1 || before.size > IMAGE_MAX_BYTES) {
      throw new Error("GEKKO: captura de origen inválida, ajena o demasiado grande");
    }
    buffer = readFileSync(fd);
    const after = fstatSync(fd);
    if (after.dev !== before.dev || after.ino !== before.ino || after.size !== before.size || buffer.length !== before.size) {
      throw new Error("GEKKO: la captura cambió durante la importación");
    }
  } finally { closeSync(fd); }
  const imported = saveImageBufferToWorkspace(buffer, wsDir, slug, deps);
  if (deps.deleteClipboardTemp && clipboardTemp(source)) {
    try { unlinkSync(source); } catch { /* la importación ya quedó completa */ }
  }
  return imported;
}

function tokenPath(raw: string): string | null {
  const unescaped = raw.replace(/\\ /g, " ");
  try {
    if (unescaped.startsWith("file://")) return fileURLToPath(unescaped);
  } catch { return null; }
  if (unescaped === "~") return process.env.HOME ?? null;
  if (unescaped.startsWith("~/")) return process.env.HOME ? join(process.env.HOME, unescaped.slice(2)) : null;
  return unescaped.startsWith("/") ? unescaped : null;
}

function pathTokens(text: string): Array<{ start: number; end: number; raw: string }> {
  const out: Array<{ start: number; end: number; raw: string }> = [];
  for (let i = 0; i < text.length;) {
    if (/\s/.test(text[i])) { i++; continue; }
    const start = i, quote = text[i] === '"' || text[i] === "'" ? text[i++] : "";
    const rawStart = i;
    while (i < text.length) {
      if (quote && text[i] === quote) break;
      if (!quote && /\s/.test(text[i])) break;
      if (!quote && text[i] === "\\" && i + 1 < text.length && /\s/.test(text[i + 1])) { i += 2; continue; }
      i++;
    }
    const closed = !quote || (i < text.length && text[i] === quote);
    const raw = text.slice(rawStart, i), end = quote && closed ? ++i : i;
    const path = closed ? tokenPath(raw) : null;
    if (path && IMAGE_EXT_RE.test(path)) out.push({ start, end, raw });
    if (i === start) i++;
  }
  return out;
}

export function transformInteractiveImagePaths(opts: {
  text: string; source?: string; mode?: string; hasUI?: boolean; wsDir?: string;
  notify?: (relativePath: string) => void; warn?: (message: string) => void;
}): { action: "continue" } | { action: "transform"; text: string; imported: ImportedImage[] } {
  if (opts.source !== "interactive" || opts.mode !== "tui" || opts.hasUI !== true || !opts.wsDir || opts.text.length > 8192) {
    return { action: "continue" };
  }
  let ws: string;
  try { ws = ownedWorkspace(opts.wsDir); } catch { return { action: "continue" }; }
  const replacements: Array<{ start: number; end: number; value: string }> = [], imported: ImportedImage[] = [];
  for (const token of pathTokens(opts.text)) {
    const source = tokenPath(token.raw);
    if (!source) continue;
    try {
      const realSource = realpathSync(source);
      if (realSource === ws || realSource.startsWith(ws + sep)) continue;
      const result = importImageFileToWorkspace(source, ws, "capture", { deleteClipboardTemp: true });
      imported.push(result);
      replacements.push({ start: token.start, end: token.end, value: result.path });
      opts.notify?.(result.relativePath);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "EACCES" || code === "EPERM") opts.warn?.(t("GEKKO: no pude importar la captura ({code}); si screenshots/ es de root, reabrí el workspace para repararlo", { code }));
    }
  }
  if (replacements.length === 0) return { action: "continue" };
  let transformed = opts.text;
  for (const r of replacements.reverse()) transformed = transformed.slice(0, r.start) + r.value + transformed.slice(r.end);
  return { action: "transform", text: transformed, imported };
}

export const defaultClipboardRunner: ClipboardRunner = (file, args, opts) => new Promise((resolveRun) => {
  execFile(file, args, { env: opts.env, timeout: opts.timeout, maxBuffer: opts.maxBuffer, encoding: "buffer" }, (error, stdout, stderr) => {
    resolveRun({ code: error ? 1 : 0, stdout: Buffer.from(stdout ?? ""), stderr: Buffer.from(stderr ?? "") });
  });
});

function socketNames(dir: string, pattern: RegExp, owner?: number): string[] {
  try {
    return readdirSync(dir).filter((name) => pattern.test(name)).filter((name) => {
      const st = lstatSync(join(dir, name));
      return st.isSocket() && (owner === undefined || st.uid === owner);
    }).sort();
  } catch { return []; }
}

export function discoverWaylandDisplays(runtimeDir: string, envDisplay?: string): string[] {
  const displays = envDisplay ? [envDisplay] : [];
  for (const name of socketNames(runtimeDir, /^wayland-[A-Za-z0-9._-]+$/, uid())) if (!displays.includes(name)) displays.push(name);
  return displays;
}

export function discoverX11Displays(x11Dir: string, envDisplay?: string): string[] {
  const displays = envDisplay ? [envDisplay] : [];
  for (const name of socketNames(x11Dir, /^X\d+$/)) {
    const display = `:${name.slice(1)}`;
    if (!displays.includes(display)) displays.push(display);
  }
  return displays;
}

async function runClipboard(runner: ClipboardRunner, file: string, args: string[], env: NodeJS.ProcessEnv): Promise<Buffer | null> {
  try {
    const result = await runner(file, args, { env, timeout: 4000, maxBuffer: IMAGE_MAX_BYTES });
    return result.code === 0 && result.stdout.length <= IMAGE_MAX_BYTES ? result.stdout : null;
  } catch { return null; }
}

function uriPath(buffer: Buffer): string | null {
  for (const line of buffer.toString("utf-8").split(/\r?\n/)) {
    const value = line.trim();
    if (!value || value.startsWith("#")) continue;
    const path = tokenPath(value);
    if (path && IMAGE_EXT_RE.test(path)) return path;
  }
  return null;
}

export async function readClipboardImage(opts: {
  run?: ClipboardRunner; env?: NodeJS.ProcessEnv; runtimeDir?: string; x11Dir?: string;
} = {}): Promise<{ buffer: Buffer } | { sourcePath: string } | null> {
  const run = opts.run ?? defaultClipboardRunner, env = { ...process.env, ...(opts.env ?? {}) };
  const runtimeDir = opts.runtimeDir ?? env.XDG_RUNTIME_DIR ?? `/run/user/${uid()}`;
  const wayland = discoverWaylandDisplays(runtimeDir, env.WAYLAND_DISPLAY);
  const x11Dir = opts.x11Dir ?? "/tmp/.X11-unix";
  const displays = discoverX11Displays(x11Dir, env.DISPLAY);
  for (const display of wayland) {
    const wlEnv = { ...env, XDG_RUNTIME_DIR: runtimeDir, WAYLAND_DISPLAY: display };
    for (const type of ["image/png", "image/jpeg", "image/webp"]) {
      const data = await runClipboard(run, "wl-paste", ["--no-newline", "--type", type], wlEnv);
      if (data && detectImageBuffer(data)) return { buffer: data };
    }
  }
  for (const display of displays) {
    const xEnv = { ...env, DISPLAY: display };
    for (const type of ["image/png", "image/jpeg"]) {
      const data = await runClipboard(run, "xclip", ["-selection", "clipboard", "-t", type, "-o"], xEnv);
      if (data && detectImageBuffer(data)) return { buffer: data };
    }
    const xsel = await runClipboard(run, "xsel", ["--clipboard", "--output"], xEnv);
    if (xsel && detectImageBuffer(xsel)) return { buffer: xsel };
  }
  for (const type of ["image/png", "image/jpeg", "image/webp"]) {
    const data = await runClipboard(run, "wl-paste", ["--no-newline", "--type", type], env);
    if (data && detectImageBuffer(data)) return { buffer: data };
  }
  for (const display of wayland) {
    const data = await runClipboard(run, "wl-paste", ["--no-newline", "--type", "text/uri-list"], { ...env, XDG_RUNTIME_DIR: runtimeDir, WAYLAND_DISPLAY: display });
    const path = data && uriPath(data);
    if (path) return { sourcePath: path };
  }
  for (const display of displays) {
    const xEnv = { ...env, DISPLAY: display };
    const data = await runClipboard(run, "xclip", ["-selection", "clipboard", "-t", "text/uri-list", "-o"], xEnv);
    const path = data && uriPath(data);
    if (path) return { sourcePath: path };
    const text = await runClipboard(run, "xsel", ["--clipboard", "--output"], xEnv);
    const textPath = text && uriPath(text);
    if (textPath) return { sourcePath: textPath };
  }
  const plain = await runClipboard(run, "wl-paste", ["--no-newline"], env);
  const plainPath = plain && uriPath(plain);
  return plainPath ? { sourcePath: plainPath } : null;
}

export async function pasteClipboardImageToWorkspace(opts: {
  wsDir: string; slug?: string; run?: ClipboardRunner; env?: NodeJS.ProcessEnv; runtimeDir?: string; x11Dir?: string;
}): Promise<ImportedImage | null> {
  const found = await readClipboardImage(opts);
  if (!found) return null;
  return "buffer" in found
    ? saveImageBufferToWorkspace(found.buffer, opts.wsDir, opts.slug ?? "capture")
    : importImageFileToWorkspace(found.sourcePath, opts.wsDir, opts.slug ?? "capture", { deleteClipboardTemp: true });
}

export async function handleImagePasteCommand(
  args: string,
  ctx: ImagePasteCommandContext,
  deps: ImagePasteDeps = {},
): Promise<void> {
  const ui = ctx.ui ?? {};
  const warn = (message: string) => ui.notify?.(message, "warning");
  if (ctx.mode !== "tui" || !ctx.hasUI) { warn(t("GEKKO: /gekko-paste sólo funciona en la TUI interactiva")); return; }
  const wsDir = process.env.GEKKO_WORKSPACE_DIR;
  if (!wsDir) { warn(t("GEKKO: /gekko-paste requiere un workspace activo")); return; }
  const slug = args.trim() || "capture";
  if (!validImageSlug(slug)) { warn(t("GEKKO: slug inválido; usa 1-40 caracteres A-Z, a-z, 0-9, punto, guion o guion bajo")); return; }
  try {
    const imported = await pasteClipboardImageToWorkspace({
      wsDir, slug, run: deps.run ?? defaultClipboardRunner, runtimeDir: deps.runtimeDir, x11Dir: deps.x11Dir,
    });
    if (!imported) { warn(t("GEKKO: no encontré una imagen ni una ruta de imagen local en el portapapeles")); return; }
    const inserted = imported.path + " ";
    if (typeof ui.pasteToEditor === "function") ui.pasteToEditor(inserted);
    else if (typeof ui.setEditorText === "function") {
      const current = ui.getEditorText?.() ?? "";
      ui.setEditorText((current && !/\s$/.test(current) ? current + " " : current) + inserted);
    }
    ui.notify?.(t("GEKKO: captura importada a {path}", { path: imported.relativePath }), "info");
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    warn(t("GEKKO: no pude importar la captura del portapapeles{code}", { code: code ? ` (${code})` : "" }));
  }
}
