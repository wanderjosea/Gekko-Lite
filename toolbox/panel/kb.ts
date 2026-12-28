// Evidencia de lectura de la KB (AC07–AC08).
import { t } from "./i18n.ts";


export type KbAccessType = "read" | "search" | "list" | "error" | "truncated";
export type KbAccess = { path: string; type: KbAccessType; at: number; tool: string; agent: string; range: string | null };
export type KbLog = { accesses: KbAccess[]; since: number };
export function newKbLog(now: number): KbLog { return { accesses: [], since: now }; }

// Only read/grep/find/ls feed this. Paths are resolved against the repo and through
// symlinks (injected realpath) BEFORE attribution to kb/. A search match or a directory
// listing is NOT a read (AC07). Coverage for bash/subagents/prior context is declared, not faked.
const KB_TOOLS: Record<string, KbAccessType> = { read: "read", grep: "search", find: "search", ls: "list" };
export function kbAttribute(repoRoot: string, realpath: (p: string) => string, rawPath: string): string | null {
  let rp: string;
  try { rp = realpath(rawPath.startsWith("/") ? rawPath : `${repoRoot}/${rawPath}`); } catch { return null; }
  const kbRoot = `${repoRoot}/kb/`;
  return rp === `${repoRoot}/kb` || rp.startsWith(kbRoot) ? rp.slice(repoRoot.length + 1) : null;
}
export function recordKb(
  log: KbLog, repoRoot: string, realpath: (p: string) => string,
  tool: string, rawPath: string, at: number, agent: string,
  opts: { range?: string | null; truncated?: boolean; error?: boolean } = {},
): KbAccess | null {
  const base = KB_TOOLS[tool];
  if (!base) return null; // uninstrumented tool (bash/subagent) → caller declares it as coverage gap
  const rel = kbAttribute(repoRoot, realpath, rawPath);
  if (!rel) return null; // not under kb/
  const type: KbAccessType = opts.error ? "error" : opts.truncated ? "truncated" : base;
  const a: KbAccess = { path: rel, type, at, tool, agent, range: opts.range ?? null };
  log.accesses.push(a);
  return a;
}
// Unique files COUNT only successful reads; repeating a read does not inflate it (AC07).
// Total queries counts every access. Ranges unknown → labeled, not invented.
export function kbSummary(log: KbLog): { uniqueFilesRead: number; totalQueries: number; byType: Record<KbAccessType, number> } {
  const readFiles = new Set<string>();
  const byType = { read: 0, search: 0, list: 0, error: 0, truncated: 0 } as Record<KbAccessType, number>;
  for (const a of log.accesses) { byType[a.type]++; if (a.type === "read") readFiles.add(a.path); }
  return { uniqueFilesRead: readFiles.size, totalQueries: log.accesses.length, byType };
}
// Detalle del contador de KB (alt+k): el panel decía "kb 5 leídos" sin decir CUÁLES — un número no
// es auditable. Agrupa por archivo (una fila por .md, no una por acceso), leídos primero porque es
// lo que el operador audita, y dentro por acceso más reciente. Sólo NOMBRES: nunca contenido.
export type KbFile = { path: string; type: KbAccessType; n: number; last: number };
export function kbFiles(log: KbLog): KbFile[] {
  const m = new Map<string, KbFile>();
  for (const a of log.accesses) {
    const cur = m.get(a.path);
    if (!cur) m.set(a.path, { path: a.path, type: a.type, n: 1, last: a.at });
    else { cur.n++; if (a.at > cur.last) cur.last = a.at; if (a.type === "read") cur.type = "read"; }
  }
  return [...m.values()].sort((x, y) => (x.type === "read" ? 0 : 1) - (y.type === "read" ? 0 : 1) || y.last - x.last);
}
export const KB_SYM: Record<KbAccessType, string> = { read: "✓", search: "?", list: "·", error: "✗", truncated: "~" };
// Líneas del overlay (el guard sólo las encuadra). Puro ⇒ el gate lo prueba sin TUI.
export function kbViewLines(log: KbLog, max = 24): string[] {
  const files = kbFiles(log);
  const s = kbSummary(log);
  const hhmm = (t: number) => new Date(t).toTimeString().slice(0, 5);
  const rows = files.slice(0, max).map((f) => `   ${KB_SYM[f.type]} ${f.path}  ×${f.n}  ${hhmm(f.last)}`);
  return [
    t(" GEKKO · KB consultada en esta sesión"),
    t(" {files} archivos leídos · {queries} consultas · ✓leído ?buscado ·listado", { files: s.uniqueFilesRead, queries: s.totalQueries }),
    "",
    ...(rows.length ? rows : [t("   (todavía no se tocó ningún archivo de kb/)")]),
    ...(files.length > max ? [t("   … +{n} más", { n: files.length - max })] : []),
    "",
    t("  subagentes y contexto previo NO instrumentados — es cobertura declarada, no completa"),
    t("  q/esc cierra"),
  ];
}
// Reader verbs attributed when the agent reads the KB through a SHELL command (bash/session tool)
// instead of the file-read tool. Only these count — an edit/echo/other verb over a kb/ path is NOT a
// read, so the counter is never inflated. (`recordKb` above still ignores bash: that is the file-read
// -tool path; this is a separate, command-string evidence path — the command literally names the file.)
const SHELL_KB_VERBS: Record<string, KbAccessType> = {
  cat: "read", less: "read", more: "read", head: "read", tail: "read", bat: "read", nl: "read", view: "read", strings: "read",
  grep: "search", egrep: "search", fgrep: "search", rg: "search", ag: "search", find: "search", fd: "search",
  ls: "list", tree: "list",
};
// Record kb/ accesses performed INSIDE a shell command (the agent does `cat kb/..`/`grep .. kb/`, not
// the file-read tool, so without this the counter never moves — the bash coverage gap the operator
// asked to close). Splits on shell separators, finds each segment's leading verb (skipping sudo/env/
// timeout wrappers), and attributes every token that resolves under kb/. Best-effort + read-only:
// a path it cannot resolve to kb/ is simply not counted (honest, never invented). Returns how many
// accesses were recorded.
export function recordKbFromCommand(
  log: KbLog, repoRoot: string, realpath: (p: string) => string, command: string, at: number, agent: string,
): number {
  let n = 0;
  for (const seg of command.split(/[;&|\n\r]+/)) {
    const words = seg.trim().split(/\s+/).filter(Boolean);
    let i = 0;
    while (i < words.length && (/^(?:sudo|doas|time|timeout|nice|command)$/.test(words[i]) || /=/.test(words[i]) || (i > 0 && /^\d+$/.test(words[i])))) i++;
    const type = SHELL_KB_VERBS[(words[i] ?? "").replace(/.*\//, "")];
    if (!type) continue;
    for (const w of words.slice(i + 1)) {
      if (w.startsWith("-")) continue;
      if (!/(?:^|\/)kb(?:\/|$)/.test(w)) continue;
      const rel = kbAttribute(repoRoot, realpath, w);
      if (rel) { log.accesses.push({ path: rel, type, at, tool: "bash", agent, range: null }); n++; }
    }
  }
  return n;
}
// Explicit, honest coverage declaration — never shown as "historial completo" while gaps exist (AC08).
// bash kb-reads ARE now instrumented (via recordKbFromCommand, parsing the command); subagents and
// the model's prior context still are not.
export const KB_COVERAGE = {
  instrumented: ["read", "grep", "find", "ls", "bash (cat/grep sobre kb/)"],
  uninstrumented: ["subagentes", "contexto previo del modelo"],
} as const;
