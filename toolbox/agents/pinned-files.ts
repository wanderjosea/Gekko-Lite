// Archivos de los subagentes de Gekko (spec 107): se abren segmento a segmento sin seguir enlaces y por descriptor, así
// que un cambio entre comprobar y usar no puede sacar la operación del directorio ya comprobado. Usa /proc: sólo Linux.
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, sep } from "node:path";

// El pid, y no «self»: rg y fd son procesos hijos y deben llegar al mismo descriptor.
const descriptorPath = (fd: number): string => `/proc/${process.pid}/fd/${fd}`;
const DIRECTORY = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const LEAF = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;

/** Descriptor de `path`, que debe estar en `base`: ningún tramo por debajo de `base` puede ser un enlace simbólico. */
function openBelow(base: string, path: string, createDirectories = false): number {
  const segments = relative(base, path).split(sep).filter(Boolean);
  if (segments[0] === "..") throw new Error(`GEKKO: ruta fuera de ${base}.`);
  let fd = openSync(base, DIRECTORY);
  try {
    for (const [index, segment] of segments.entries()) {
      const next = `${descriptorPath(fd)}/${segment}`;
      if (createDirectories) {
        try { mkdirSync(next); }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error; }
      }
      const child = openSync(next, createDirectories || index < segments.length - 1 ? DIRECTORY : LEAF);
      closeSync(fd);
      fd = child;
    }
    return fd;
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

/** Corre `use` sobre una ruta fijada al archivo o directorio que hay ahora en `path`. */
export async function withPinnedPath<T>(base: string, path: string, use: (pinned: string) => Promise<T>): Promise<T> {
  const fd = openBelow(base, path);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() && !info.isDirectory()) throw new Error("GEKKO: sólo se leen archivos regulares y directorios.");
    return await use(descriptorPath(fd));
  } finally { closeSync(fd); }
}

export function readPinnedFile(base: string, path: string): Buffer {
  const fd = openBelow(base, path);
  try {
    if (!fstatSync(fd).isFile()) throw new Error("GEKKO: no es un archivo regular.");
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

/** Reemplazo atómico: un enlace simbólico en el destino se rechaza y el archivo nunca queda a medias. */
export function replaceFile(base: string, path: string, content: string): void {
  const directory = openBelow(base, dirname(path), true);
  try {
    const target = join(descriptorPath(directory), basename(path));
    let mode = 0o644;
    try {
      const info = lstatSync(target);
      if (!info.isFile()) throw new Error("GEKKO: el destino no es un archivo regular.");
      mode = info.mode & 0o777;
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    const temporary = join(descriptorPath(directory), `.gekko-${randomUUID()}.tmp`);
    try {
      writeFileSync(temporary, content, { flag: "wx", mode });
      renameSync(temporary, target);
    } finally { rmSync(temporary, { force: true }); }
  } finally { closeSync(directory); }
}

const GUARD_BRIDGE = `
import json, os, sys
from pathlib import Path
tools, root, workspace = sys.argv[1:]
sys.path.insert(0, tools)
from findings_web_pkg.library_guard import load_guard
# load_guard trata un engagements/ ilegible como vacío: acá eso debe frenar la escritura.
try:
    with os.scandir(os.path.join(root, "engagements")) as entries:
        for entry in entries:
            if entry.is_dir():
                try:
                    open(os.path.join(entry.path, "scope.txt"), "rb").close()
                except FileNotFoundError:
                    pass
except FileNotFoundError:
    pass
result = load_guard(Path(root), current_workspace=workspace or None, targets=()).scan(sys.stdin.read(), library=False)
print(json.dumps({"matches": result.matches, "warnings": result.warnings}))
`;

/** Rasgos de datos de un objetivo en `text`, con las reglas del módulo de reportes. Si no puede comprobar, lanza. */
export function findTargetData(text: string, where: { toolsDir: string; root: string; workspace: string }): string[] {
  let result: { matches: [string, string][]; warnings: string[] };
  try {
    result = JSON.parse(execFileSync("python3", ["-I", "-B", "-c", GUARD_BRIDGE, where.toolsDir, where.root, where.workspace],
      { input: text, encoding: "utf8", timeout: 30_000, stdio: ["pipe", "pipe", "pipe"] })) as typeof result;
  } catch (error) {
    throw new Error(`GEKKO: no se pudo comprobar si hay datos de un objetivo; no se escribió nada (${(error as Error).message.split("\n")[0]}).`);
  }
  if (result.warnings.length > 0) throw new Error(`GEKKO: comprobación de datos incompleta; no se escribió nada (${result.warnings.join(" ")}).`);
  return result.matches.map(([kind, piece]) => `${kind}: ${piece}`);
}
