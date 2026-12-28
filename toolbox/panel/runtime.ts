// Comando de modo, vista de detalle y estado compartido entre extensiones.
import { type Activity, newActivity } from "./activity.ts";
import type { Authorization } from "./admission.ts";
import { type GuardHealth, canOfferAggressive, strictest } from "./audit.ts";
import { type ExecRuntime, drawnTechnique, techniqueBoard } from "./exec-mode.ts";
import { t } from "./i18n.ts";
import { type KbLog, newKbLog } from "./kb.ts";
import { type Mode, type ModeState, newMode } from "./mode.ts";
import type { PolicyDuration } from "./policy.ts";
import { type Shell, type ShellRegistry, newRegistry } from "./shells.ts";
import { oneLine, redactSummary } from "./text.ts";

// Strict parse of a mode argument (the /gekko-mode command or the Alt+G toggle target): only two
// exact tokens, else null (ignored). The guard still routes it through requestMode (the single
// mutation path), so this never bypasses the authority model.
export function parseModeCommand(raw: string): Mode | null {
  const t = raw.trim().toLowerCase();
  return t === "default" || t === "aggressive" ? t : null;
}

// The fuller /gekko-panel detail view (rendered below the editor, toggled on demand): scope,
// current authorizations, destructive gate, KB coverage, own shells, and the last block reason.
// Pure + sanitized + width-clamped — AC13/AC14 hold for the detail just like the compact widget.
export type PanelDetail = {
  scope: string[]; auth: Authorization[]; destructive: boolean; lastBlock: string | null;
  shells: Shell[]; guard: GuardHealth; kb: { uniqueFilesRead: number; totalQueries: number };
  mode?: Mode; activity?: { label: string; durationMs: number }; turns?: number;
  notice?: string | null; // spec 059: aviso al operador; ausente o null = ninguna fila extra
};
// Layout compacto y agrupado (rediseño UX): encabezado (modo+guard) · estado · alcance · política
// (tablero de técnicas con símbolos ✓/?/✗) · métricas · último bloqueo. Sin el header redundante
// "── GEKKO panel ──" (el título del sidebar ya lo dice). Pure + sanitizado + clamp de ancho.
export function panelDetailLines(d: PanelDetail, now: number, width = 80): string[] {
  const mode = d.mode ?? "default";
  const g = canOfferAggressive(d.guard) ? "guard ON" : t("guard AUSENTE/FALLÓ · AGRESIVO off");
  const act = d.activity;
  const shells = d.shells.length ? d.shells.map((s) => `${s.name}[${s.state}]`).join(", ") : t("ninguna");
  const lines = [
    t("modo {mode} · {guard} · /gekko-panel para cerrar", { mode: mode === "aggressive" ? t("AGRESIVO") : "DEFAULT", guard: g }),
    t("destructivo {state} · turno {n}", { state: d.destructive ? "ON" : "OFF", n: d.turns ?? 0 }) + (act ? ` · ▸ ${act.label} · ${Math.round(act.durationMs / 1000)}s` : ""),
    `scope (${d.scope.length}): ${d.scope.length ? d.scope.slice(0, 6).join(", ") + (d.scope.length > 6 ? " …" : "") : t("fail-closed (vacío)")}`,
    `shells (${d.shells.length}): ${shells}`,
    t("técnicas · ✓auto ?pregunta ✗no:"),
    ...techniqueBoard(mode, d.auth, now).map(drawnTechnique),
    t("kb [{files}] leídos · {queries} consultas · alt+k detalle (subag. no instrum.)", { files: d.kb.uniqueFilesRead, queries: d.kb.totalQueries }),
    ...(d.notice ? [t("aviso: {text}", { text: d.notice })] : []), // spec 059: p. ej. «sin tmux en el host» cuando la regla de os no puede aplicar
    t("bloqueo: {reason}", { reason: d.lastBlock ?? "—" }),
  ];
  // LF/TAB como espacio (una entrada = una línea legible) y como nada (así los lee `redactSummary` por defecto): la más estricta
  return lines.map((l) => strictest(redactSummary(oneLine(l)), redactSummary(l))).map((l) => (l.length > width ? l.slice(0, width - 1) + "…" : l));
}

// The guard extension is the authority (mode, admission, activity, KB, last block); shell-session
// publishes verified shells here. Both import THIS module, so when Pi loads them from one resolved
// path they share this instance. If the loader isolates modules, each gets its own copy and the
// cross-extension field (shells) simply reads empty — degraded, never wrong (verified live in F4).
export type PanelRuntime = {
  mode: ModeState; activity: Activity; kb: KbLog; shells: ShellRegistry;
  lastBlock: string | null; guard: GuardHealth;
  scope: string[]; auth: Authorization[]; destructive: boolean; subagents: boolean | "files"; detailOpen: boolean; turns: number;
  counts: { ok: number; blocked: number; error: number }; // tool outcomes + blocks, for the SESIÓN card (spec 008)
  mirror: boolean; // spec 011: abrir ventana espejo por shell nueva; leer `!== false` (un singleton viejo no trae el campo)
  policyDuration?: PolicyDuration; // spec 058: duración de los toggles NUEVOS de /gekko-policy; leer con currentDuration() (un singleton viejo no trae el campo)
  exec: ExecRuntime; // spec 014: estado de la toolbox (null en os); un singleton viejo no trae el campo: leer con `rt.exec?.`
  notice?: string | null; // spec 059: aviso al operador (p. ej. sin tmux en el host en os); un singleton viejo no trae el campo
  skipContainment?: boolean; // spec 097: true sólo cuando argv trajo --dangerously-skip-containment
  configuring?: boolean; // spec 090: Alt+W en curso; shell-session cede el bloqueo y la auditoría al guard
  sanitizeUserBash?: (text: string) => string; // spec 097: callback puro publicado por gekko-guard para sanear !comando
};
export function newRuntime(now: number): PanelRuntime {
  return {
    mode: newMode(), activity: newActivity(now), kb: newKbLog(now), shells: newRegistry(),
    lastBlock: null, guard: { present: true, ok: true },
    scope: [], auth: [], destructive: false, subagents: false, detailOpen: false, turns: 0,
    counts: { ok: 0, blocked: 0, error: 0 }, mirror: true, exec: { state: null, reason: "" }, notice: null,
    skipContainment: false, configuring: false,
  };
}
// Cross-extension singleton. The guard and shell-session load as SEPARATE Pi extensions, and Pi's
// loader (jiti) evaluates this module once PER extension — a plain module-level singleton gives each
// its OWN copy, so shell-session's shells never reach the guard's widget (confirmed live in F4:
// `shells 0` while a verified tmux session existed). Pinning it on globalThis (one object per Node
// process, shared across every module instance in the same context) makes both extensions read/write
// the same runtime: the first loader creates it, the rest reuse it. Degrades to a fresh runtime if a
// loader ever isolated globalThis too — empty, never wrong.
const g = globalThis as unknown as { __gekko_panel_runtime__?: PanelRuntime };
export const runtime: PanelRuntime = (g.__gekko_panel_runtime__ ??= newRuntime(0));
