// Actividad de herramientas en curso y completadas (AC05).
import { t } from "./i18n.ts";


export type ActivityState = "idle" | "generating" | "tool-running" | "waiting" | "blocked" | "error" | "unknown";
type InFlight = { id: string; tool: string; start: number; waiting: boolean };
export type Outcome = "ok" | "blocked" | "error";
export type Activity = {
  inflight: Map<string, InFlight>; lastState: ActivityState; lastChange: number;
  completed: number;                 // only genuine completions (outcome "ok")
  lastOutcome: Outcome | null;       // last finished tool's real outcome — blocked/error are NOT "ok"
};
export function newActivity(now: number): Activity { return { inflight: new Map(), lastState: "idle", lastChange: now, completed: 0, lastOutcome: null }; }

// Backstop against a pi contract violation: every tool_execution_start SHOULD pair with an end,
// so inflight normally holds ≤ the concurrency cap (1–2 here). If an end is ever dropped the entry
// would leak forever; cap the map and evict the OLDEST (the likely-orphaned one) so it stays bounded.
// A generous cap (never hit in normal operation) means a single legitimately long-running tool
// (a listener wait, a long session_read) is NEVER false-expired — only a real pile-up is trimmed.
const INFLIGHT_CAP = 64;
export function onToolStart(a: Activity, id: string, tool: string, now: number): void {
  a.inflight.set(id, { id, tool, start: now, waiting: false });
  while (a.inflight.size > INFLIGHT_CAP) {
    let oldest: InFlight | null = null;
    for (const f of a.inflight.values()) if (!oldest || f.start < oldest.start) oldest = f;
    if (oldest) a.inflight.delete(oldest.id); else break;
  }
}
export function onToolWaiting(a: Activity, id: string): void { const f = a.inflight.get(id); if (f) f.waiting = true; }
// A call leaves in-flight on any end, but only an "ok" end is counted as completed (AC05):
// a blocked/failed call is recorded as such and never inflates the completion count.
export function onToolEnd(a: Activity, id: string, outcome: Outcome): void {
  const had = a.inflight.delete(id); // true only if a matching onToolStart ran
  a.lastOutcome = outcome;
  if (outcome === "ok" && had) a.completed += 1; // an end without a start never inflates the count
}

export function projectActivity(a: Activity, now: number): { state: ActivityState; label: string; durationMs: number; concurrent: number } {
  const n = a.inflight.size;
  if (n === 0) return { state: "idle", label: t("inactivo"), durationMs: 0, concurrent: 0 };
  // earliest in-flight drives the shown duration; a waiting call reads as "esperando resultado".
  let earliest: InFlight | null = null;
  let anyWaiting = false;
  for (const f of a.inflight.values()) { if (!earliest || f.start < earliest.start) earliest = f; if (f.waiting) anyWaiting = true; }
  const state: ActivityState = anyWaiting ? "waiting" : "tool-running";
  const label = (n > 1 ? t("{n} operaciones · ", { n }) : "") + (anyWaiting ? t("esperando resultado") : t("ejecutando {tool}", { tool: earliest!.tool }));
  return { state, label, durationMs: now - earliest!.start, concurrent: n };
}
