// Bloqueo de subagentes, que correrían sin guard.
import { readdirSync } from "node:fs";
import { join } from "node:path";

// Puertas que NO dependen del modelo: lo que abren sólo se enciende desde el entorno del lanzador (se lee UNA vez al cargar,
// como GEKKO_ALLOW_DESTRUCTIVE). En modo toolbox v1 (spec 097) se bloquean todas las rutas conocidas de subagentes.

// Las tools de @tintinweb/pi-subagents 0.26.3 (registradas vía dist/index.js; entrada package.json → ./src/index.ts).
// Cada subagente arma su propio cargador de recursos y NO recibe las extensiones de `-e`: corre sin este guard (GAP-84).
export const SUBAGENT_TOOLS: ReadonlySet<string> = new Set(["Agent", "SubagentWorkflow", "get_subagent_result", "steer_subagent"]);
export const SUBAGENTS_DENY = "GEKKO: las tools de subagentes están bloqueadas: cada subagente corre SIN gekko-guard (su `bash` no pasa por scope, DoS ni límites). Hacé el trabajo vos con las tools de siempre; en modo toolbox (spec 097) los subagentes están bloqueados salvo --dangerously-skip-containment (en modo os: /gekko-agents on o GEKKO_ALLOW_SUBAGENTS=1).";

// Spec 097 (AC15): detecta menciones `@<handle>` de @tintinweb/pi-subagents (src/mention.ts:29, incluye dígitos/`_`/`-` iniciales)
// sin bloquear referencias de archivo (`@kb/README.md`, `@./x`) ni `@main`.
const MENTION_RE = /^\s*@([A-Za-z0-9_-]+)(?=\s|$)/;
export function isSubagentMention(text: string): string | null {
  const m = MENTION_RE.exec(text);
  if (!m) return null;
  const handle = m[1];
  if (handle.toLowerCase() === "main") return null;
  return handle;
}

// Detecta `/agents` de pi-subagents.
export function isAgentsCommand(text: string): boolean {
  return /^\s*\/agents(?:\s|$)/.test(text);
}

// Detecta schedules persistidos en `.pi/subagent-schedules/*.json` (dist/schedule-store.js:67).
export function findSubagentSchedules(repoRoot: string): string[] {
  try {
    return readdirSync(join(repoRoot, ".pi", "subagent-schedules")).filter((n) => n.endsWith(".json"));
  } catch {
    return [];
  }
}
