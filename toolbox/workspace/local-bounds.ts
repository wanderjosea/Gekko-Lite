// Confinamiento de LOCAL_TOOLS (read, write, edit, ls, grep, find) en modo toolbox (spec 097, AC9–AC10).
import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { GUARDED_FILES } from "./exec.ts";

export type LocalBoundsOpts = {
  wsDir?: string;
  repoRoot: string;
  allowSelfEdit: boolean;
  skipContainment: boolean;
};

export type BoundCheck = { ok: true; realPath: string } | { ok: false; reason: string };

export const SECRET_BASENAME_RE = /^(?:\.env(?:\..+)?|.*\.env|.*\.ovpn|cookies\.txt|settings\.local\.json|.*\.pem|.*\.key|id_rsa|id_ed25519|id_ecdsa|id_dsa|\.netrc|credentials\.json)$/i;
const ALLOWED_REPO_ROOT_FILES: ReadonlySet<string> = new Set(["CLAUDE.md", "AGENTS.md", "README.md", "setup.sh", "tsconfig.json"]);
const ALLOWED_REPO_SUBTREES: readonly string[] = [
  "kb", "docs", "specs", "toolbox", "tools", ".githooks",
  ".claude/agents", ".claude/rules", ".claude/skills", ".claude/tools",
];
const MAX_SYMLINK_HOPS = 40;

function stripLeadingAt(p: string): string {
  return p.startsWith("@") ? p.slice(1) : p;
}

// Resuelve symlinks incluso colgantes (dangling): si realpathSync.native falla, recorre
// los segmentos desde el ancestro existente con lstatSync + readlinkSync (máx 40 saltos).
export function resolveRealPath(rawPath: string, cwd: string): string {
  const clean = stripLeadingAt(rawPath);
  const abs = resolve(cwd, clean);
  let hops = 0;

  const walk = (target: string): string => {
    try { return realpathSync.native(target); } catch { /* continuar con walk manual */ }
    const parts = resolve(target).split("/").filter(Boolean);
    let low = 0, high = parts.length - 1;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      try { realpathSync.native("/" + parts.slice(0, mid).join("/")); low = mid; }
      catch { high = mid - 1; }
    }
    let cur = low === 0 ? "/" : realpathSync.native("/" + parts.slice(0, low).join("/"));
    const rest = parts.slice(low);
    for (let i = 0; i < rest.length; i++) {
      const seg = rest[i];
      if (seg === ".") continue;
      if (seg === "..") { cur = dirname(cur); continue; }
      const next = join(cur, seg);
      let isLink = false;
      try { isLink = lstatSync(next).isSymbolicLink(); } catch { isLink = false; }
      if (isLink) {
        if (++hops > MAX_SYMLINK_HOPS) {
          const err = new Error(`ELOOP: demasiados enlaces simbólicos al resolver '${rawPath}'`) as NodeJS.ErrnoException;
          err.code = "ELOOP";
          throw err;
        }
        const linkTarget = readlinkSync(next);
        const joined = isAbsolute(linkTarget) ? linkTarget : resolve(cur, linkTarget);
        const remaining = rest.slice(i + 1);
        return walk(remaining.length > 0 ? join(joined, ...remaining) : joined);
      }
      cur = next;
    }
    return cur;
  };

  return walk(abs);
}

function inside(p: string, root: string): boolean {
  return p === root || p.startsWith(root + "/");
}

export function isSecretName(p: string): boolean {
  return SECRET_BASENAME_RE.test(basename(p));
}

function isAllowedRepoRead(rel: string): boolean {
  if (rel === "") return false;
  if (ALLOWED_REPO_ROOT_FILES.has(rel)) return true;
  return ALLOWED_REPO_SUBTREES.some((sub) => rel === sub || rel.startsWith(sub + "/"));
}

export function checkLocalPath(
  toolName: string,
  rawPath: string,
  cwd: string,
  opts: LocalBoundsOpts,
): BoundCheck {
  let real: string;
  try { real = resolveRealPath(rawPath, cwd); }
  catch (e) {
    return { ok: false, reason: `GEKKO: no se pudo resolver la ruta '${rawPath}' (${(e as Error).message}).` };
  }
  if (opts.skipContainment) return { ok: true, realPath: real };
  const realRepo = resolveRealPath(opts.repoRoot, "/");
  const realWs = opts.wsDir ? resolveRealPath(opts.wsDir, "/") : null;
  const isWrite = toolName === "write" || toolName === "edit";

  if (isWrite) {
    if (realWs && inside(real, realWs)) {
      const rel = real === realWs ? "" : real.slice(realWs.length + 1);
      if (rel === ".gekko-onboarding" || (GUARDED_FILES as readonly string[]).includes(rel)) {
        return { ok: false, reason: `GEKKO: '${rel}' es un archivo de control protegido del workspace (no escribible en toolbox).` };
      }
      return { ok: true, realPath: real };
    }
    if (opts.allowSelfEdit && inside(real, realRepo)) {
      const rel = real === realRepo ? "" : real.slice(realRepo.length + 1);
      const top = rel.split("/")[0];
      if (top !== "engagements" && top !== ".gekko-state") return { ok: true, realPath: real };
    }
    return { ok: false, reason: `GEKKO: ${toolName} fuera del workspace activo (${rawPath}) bloqueado en modo toolbox.` };
  }

  // Lectura / búsqueda (read, ls, grep, find)
  if (isSecretName(real)) {
    return { ok: false, reason: `GEKKO: lectura de archivo sensible '${basename(real)}' bloqueada en modo toolbox.` };
  }
  if (realWs && inside(real, realWs)) return { ok: true, realPath: real };
  if (inside(real, realRepo)) {
    const rel = real === realRepo ? "" : real.slice(realRepo.length + 1);
    if (!isAllowedRepoRead(rel)) {
      return {
        ok: false,
        reason: `GEKKO: ${toolName} sobre '${rel || "."}' fuera de la lista blanca del repo bloqueado en modo toolbox (permitidos: kb/, docs/, specs/, toolbox/, tools/, .githooks/, .claude/{agents,rules,skills,tools}/ y archivos raíz documentados).`,
      };
    }
    return { ok: true, realPath: real };
  }
  return { ok: false, reason: `GEKKO: ${toolName} fuera del workspace activo y del repo (${rawPath}) bloqueado en modo toolbox.` };
}

export function extractLocalPaths(input: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of ["path", "dir", "cwd", "directory"]) {
    const v = input[k];
    if (typeof v === "string" && v !== "") out.push(v);
  }
  if (Array.isArray(input.paths)) {
    for (const v of input.paths) if (typeof v === "string" && v !== "") out.push(v);
  }
  return out.length > 0 ? out : ["."];
}

export function checkLocalToolInput(
  toolName: string,
  input: Record<string, unknown>,
  cwd: string,
  opts: LocalBoundsOpts,
): BoundCheck {
  const paths = extractLocalPaths(input);
  let last: BoundCheck;
  try { last = { ok: true, realPath: resolveRealPath(".", cwd) }; }
  catch (e) { return { ok: false, reason: `GEKKO: no se pudo resolver cwd (${(e as Error).message}).` }; }
  for (const p of paths) {
    const r = checkLocalPath(toolName, p, cwd, opts);
    if (!r.ok) return r;
    last = r;
  }
  return last;
}

// Wrappers para las 6 *Operations de Pi: revalidan el path real en el punto de uso (cierre TOCTOU).
function assertBound(toolName: string, p: string, cwd: string, opts: LocalBoundsOpts): string {
  const r = checkLocalPath(toolName, p, cwd, opts);
  if (!r.ok) throw new Error(r.reason);
  return r.realPath;
}

export function wrapReadOps<T extends { readFile: (p: string) => Promise<Buffer>; access: (p: string) => Promise<void>; detectImageMimeType?: (p: string) => Promise<string | null | undefined> }>(
  base: T,
  cwd: () => string,
  opts: () => LocalBoundsOpts,
): T {
  return {
    ...base,
    async access(p: string) { return base.access(assertBound("read", p, cwd(), opts())); },
    async readFile(p: string) { return base.readFile(assertBound("read", p, cwd(), opts())); },
    ...(base.detectImageMimeType ? { async detectImageMimeType(p: string) { return base.detectImageMimeType!(assertBound("read", p, cwd(), opts())); } } : {}),
  };
}

export function wrapWriteOps<T extends { writeFile: (p: string, c: string) => Promise<void>; mkdir: (d: string) => Promise<void> }>(
  base: T,
  cwd: () => string,
  opts: () => LocalBoundsOpts,
): T {
  return {
    ...base,
    async mkdir(d: string) { return base.mkdir(assertBound("write", d, cwd(), opts())); },
    async writeFile(p: string, c: string) { return base.writeFile(assertBound("write", p, cwd(), opts()), c); },
  };
}

export function wrapEditOps<T extends { readFile: (p: string) => Promise<Buffer>; writeFile: (p: string, c: string) => Promise<void>; access: (p: string) => Promise<void> }>(
  base: T,
  cwd: () => string,
  opts: () => LocalBoundsOpts,
): T {
  return {
    ...base,
    async access(p: string) { return base.access(assertBound("edit", p, cwd(), opts())); },
    async readFile(p: string) { return base.readFile(assertBound("edit", p, cwd(), opts())); },
    async writeFile(p: string, c: string) { return base.writeFile(assertBound("edit", p, cwd(), opts()), c); },
  };
}

export function wrapLsOps<T extends { exists: (p: string) => Promise<boolean> | boolean; stat: (p: string) => Promise<{ isDirectory: () => boolean }> | { isDirectory: () => boolean }; readdir: (p: string) => Promise<string[]> | string[] }>(
  base: T,
  cwd: () => string,
  opts: () => LocalBoundsOpts,
): T {
  return {
    ...base,
    exists(p: string) { return base.exists(assertBound("ls", p, cwd(), opts())); },
    stat(p: string) { return base.stat(assertBound("ls", p, cwd(), opts())); },
    readdir(p: string) { return base.readdir(assertBound("ls", p, cwd(), opts())); },
  };
}

export function wrapGrepOps<T extends { isDirectory: (p: string) => Promise<boolean> | boolean }>(
  base: T,
  cwd: () => string,
  opts: () => LocalBoundsOpts,
): T {
  return {
    ...base,
    isDirectory(p: string) { return base.isDirectory(assertBound("grep", p, cwd(), opts())); },
  };
}

export function wrapFindOps<T extends { exists: (p: string) => Promise<boolean> | boolean; glob: (pattern: string, searchCwd: string, options: { ignore: string[]; limit: number }) => Promise<string[]> | string[] }>(
  base: T,
  cwd: () => string,
  opts: () => LocalBoundsOpts,
): T {
  return {
    ...base,
    exists(p: string) { return base.exists(assertBound("find", p, cwd(), opts())); },
    glob(pattern: string, searchCwd: string, options: { ignore: string[]; limit: number }) {
      const checked = assertBound("find", searchCwd, cwd(), opts());
      return base.glob(pattern, checked, options);
    },
  };
}
