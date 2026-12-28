// Nombre y confinamiento del workspace, error del CLI y lectura de archivos regulares: lo que usan los demás módulos.
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync, realpathSync } from "node:fs";

export const WS_NONE = "none";

export function validWorkspaceName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$/.test(name) && !name.includes("..") && name !== WS_NONE;
}

export function workspaceDir(root: string, name: string): string {
  return join(root, "engagements", name);
}

// Falla cerrado: si la ruta no se puede resolver (no existe, sin permiso) no está confinada.
export function confined(root: string, name: string, realpath: (p: string) => string): boolean {
  try {
    const base = realpath(join(root, "engagements"));
    return realpath(workspaceDir(root, name)).startsWith(base + sep);
  } catch {
    return false;
  }
}

export type EgressMode = "scope" | "internet";

export class CliError extends Error {}

export const STALE_SETTINGS = "La configuración cambió. Revisá los valores actuales antes de confirmar.";

// ctime detecta una segunda escritura aunque se haya repuesto exactamente el contenido anterior.
export function versionOf(path: string): string | null {
  const st = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  return st ? `${st.dev}:${st.ino}:${st.ctimeNs}` : null;
}

export function rootDir(): string {
  return process.env.GEKKO_WS_ROOT || resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
}

export function requireName(name: string | undefined): string {
  if (name === undefined || !validWorkspaceName(name)) throw new CliError(`nombre de workspace inválido: '${name ?? ""}'`);
  return name;
}

// Un workspace es su directorio real: `engagements/alfa -> beta` haría pasar el scope, el modo y el contenedor de beta
// por los de alfa. Sólo el último componente; un enlace en `engagements/` (o más arriba) sigue valiendo.
export function refuseLinkedWorkspace(name: string, dir: string): void {
  let isLink: boolean;
  try {
    isLink = lstatSync(dir).isSymbolicLink();
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
    throw e;
  }
  if (isLink) throw new CliError(`el workspace '${name}' es un enlace simbólico (${dir}): reemplazalo por el directorio real`);
}

export function checkWorkspace(name: string | undefined): string {
  const valid = requireName(name);
  const root = rootDir();
  const dir = workspaceDir(root, valid);
  refuseLinkedWorkspace(valid, dir);
  if (readRegularFile(join(dir, "scope.txt")) === null) throw new CliError(`el workspace '${valid}' no existe o no tiene scope.txt (${dir})`);
  if (!confined(root, valid, realpathSync)) throw new CliError(`el workspace '${valid}' sale de engagements/ (enlace simbólico)`);
  return dir;
}

// Lee un archivo que decide modo o scope sólo si es regular: un enlace simbólico o una FIFO no se leen (null = no existe).
// O_NOFOLLOW + O_NONBLOCK + fstat sobre el descriptor abierto: sin carrera entre comprobar y leer.
export function readRegularFile(path: string, limit = Infinity): string | null {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") throw new CliError(`'${path}' es un enlace simbólico: debe ser un archivo regular`);
    throw e;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CliError(`'${path}' no es un archivo regular`);
    if (st.size > limit) throw new CliError("Archivo de configuración demasiado grande");
    return readFileSync(fd, "utf-8");
  } finally {
    closeSync(fd);
  }
}

export function readBoundedText(path: string, maxBytes: number): string | null {
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_NOCTTY); } catch { return null; }
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > maxBytes) return null;
    const buf = Buffer.alloc(info.size + 1);  // un byte de más detecta un archivo que creció tras el fstat: null, el próximo tick lo lee
    let got = 0, n: number;
    while (got < buf.length && (n = readSync(fd, buf, got, buf.length - got, null)) > 0) got += n;
    return got > info.size ? null : buf.toString("utf-8", 0, got);
  } catch { return null; } finally { closeSync(fd); }
}
