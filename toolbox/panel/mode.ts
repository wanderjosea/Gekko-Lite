// Autoridad del modo DEFAULT / AGGRESSIVE (AC01–AC04): sólo el operador lo cambia.


export type Mode = "default" | "aggressive";

// distinguished mode facets (spec 4.1): requested vs pending vs effective vs error.
export type ModeState = {
  effective: Mode;        // what admission actually uses right now
  requested: Mode;        // last operator request
  pending: boolean;       // a request whose apply has not resolved
  error: string | null;   // last apply failure (does NOT imply effective changed)
  revision: number;       // grows on every operator action; identifies the live state
  noticedRevision: number; // last revision already delivered to the model
};
export function newMode(): ModeState {
  return { effective: "default", requested: "default", pending: false, error: null, revision: 1, noticedRevision: 0 };
}
// New session / resume / reload starts DEFAULT; never inherits AGGRESSIVE silently (AC01).
export function resetMode(m: ModeState): void {
  m.effective = "default"; m.requested = "default"; m.pending = false; m.error = null;
  m.revision += 1; // the model must be re-told the (reset) mode
}

/**
 * The ONLY entry point that changes the mode. `apply` is the operator-driven side
 * effect (updating admission policy); its boolean return is the real result. A failed
 * apply never shows success (AC03): effective stays, error is set. Rapid successive
 * calls end in the last requested mode (AC02). Not exposed as a model tool.
 */
export function requestMode(m: ModeState, to: Mode, apply: () => boolean): void {
  m.requested = to;
  m.pending = true;
  m.revision += 1;
  let ok = false;
  try { ok = apply(); } catch { ok = false; }
  m.pending = false;
  if (ok) { m.effective = to; m.error = null; }
  else { m.error = `no se pudo aplicar modo ${to}`; } // effective unchanged — no false success
}
export function modeNotice(m: ModeState): string {
  return `[GEKKO] modo efectivo: ${m.effective.toUpperCase()}` + (m.error ? ` (último cambio falló: ${m.error})` : "");
}
// The per-turn notice to the model: returns the notice once per new revision, then null.
// A newer revision replaces an un-taken older notice (AC02: obsolete notices are dropped).
export function takeModeNotice(m: ModeState): string | null {
  if (m.noticedRevision >= m.revision) return null;
  m.noticedRevision = m.revision;
  return modeNotice(m);
}
