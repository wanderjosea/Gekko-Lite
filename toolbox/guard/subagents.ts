// Bloqueo de subagentes, que correrían sin guard, y la excepción de los tres de sólo archivos (spec 107).
import { readdirSync } from "node:fs";
import { join } from "node:path";

import type { LocalBoundsOpts } from "../workspace/local-bounds.ts";
import type { KbTrust } from "./kb-verified.ts";

// Puertas que NO dependen del modelo: lo que abren sólo se enciende desde el entorno del lanzador (se lee UNA vez al cargar,
// como GEKKO_ALLOW_DESTRUCTIVE). En modo toolbox v1 (spec 097) se bloquean todas las rutas conocidas de subagentes.

// Las tools de @tintinweb/pi-subagents 0.26.3 (registradas vía dist/index.js; entrada package.json → ./src/index.ts).
// Cada subagente arma su propio cargador de recursos y NO recibe las extensiones de `-e`: corre sin este guard (GAP-84).
export const SUBAGENT_TOOLS: ReadonlySet<string> = new Set(["Agent", "SubagentWorkflow", "get_subagent_result", "steer_subagent"]);
export const SUBAGENTS_DENY = "GEKKO: las tools de subagentes están bloqueadas: cada subagente corre SIN gekko-guard (su `bash` no pasa por scope, DoS ni límites). Hacé el trabajo vos con las tools de siempre; en modo toolbox el operador puede habilitar con /gekko-agents on sólo knowledge-curator, content-strategist y code-auditor, que llevan las protecciones dentro (en modo os: /gekko-agents on o GEKKO_ALLOW_SUBAGENTS=1).";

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

// Spec 107: en toolbox sólo arrancan estos tres. Sus únicas herramientas las registra toolbox/agents/*, que aplica las
// protecciones dentro del hijo; sin la extensión, pi-subagents los rechaza («zero tools») y el proveedor no los atiende.
export const FILE_SUBAGENTS = ["knowledge-curator", "content-strategist", "code-auditor"] as const;
export type FileSubagent = (typeof FILE_SUBAGENTS)[number];
const AGENT_FIELDS: ReadonlySet<string> = new Set(["prompt", "description", "subagent_type", "run_in_background"]);

/** La misma clave que el singleton del guard: Pi carga cada extensión con su propia copia de los módulos. */
export const GUARD_SINGLETON_KEY = Symbol.for("gekko.guard.singleton");

export type SubagentRun = {
  type: string;
  toolCallId: string;
  childSessionId?: string;
  revoked?: boolean;
  readonly changed: Set<string>;
};
export type SubagentHost = {
  enabled: () => boolean;
  contained: () => boolean;
  run: SubagentRun | null;
  bounds: () => LocalBoundsOpts;
  kbTrust: KbTrust;
  reportChange: (agent: string, path: string) => void;
};

export function subagentHost(): SubagentHost | undefined {
  return (globalThis as unknown as Record<symbol, { subagents?: SubagentHost } | undefined>)[GUARD_SINGLETON_KEY]?.subagents;
}

/** La sesión hija que reclamó su extensión de Gekko, mientras el operador no la haya cortado. */
export function isApprovedChild(sessionId: string): boolean {
  const host = subagentHost();
  return host !== undefined && host.enabled() && !host.run?.revoked && host.run?.childSessionId === sessionId;
}

/** Motivo para negar una tool de subagentes en toolbox con el operador habilitado, o null si puede correr. */
export function fileSubagentBlock(toolName: string, input: Record<string, unknown>, run: SubagentRun | null): string | null {
  const only = `GEKKO: en toolbox sólo \`Agent\` con ${FILE_SUBAGENTS.join(", ")}`;
  if (toolName !== "Agent") return `${only}; ${toolName} no está disponible.`;
  const extra = Object.keys(input).filter((key) => !AGENT_FIELDS.has(key));
  if (extra.length > 0) return `${only}; campos no permitidos: ${extra.join(", ")} (sólo ${[...AGENT_FIELDS].join(", ")}).`;
  if (input.run_in_background !== undefined && input.run_in_background !== false) return `${only}; sólo en primer plano (run_in_background: false).`;
  if (!(FILE_SUBAGENTS as readonly unknown[]).includes(input.subagent_type)) return `${only}; tipo no permitido: ${String(input.subagent_type)}.`;
  if (run !== null) return `${only}; de a uno: ${run.type} sigue en marcha.`;
  return null;
}
