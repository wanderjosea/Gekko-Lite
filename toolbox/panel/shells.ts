// Registro de shells de tmux (AC09–AC12) y lugar donde vive cada una.
import { redactSummary, stripControl } from "./text.ts";

// Uniones declaradas aquí (no importadas de gekko-workspace.ts) para no crear un ciclo de módulos.
export type ExecMode = "os" | "toolbox";
// Dónde nació una shell; ausente = `os` (entradas viejas). El contenedor es el ID de 64 hex, nunca el nombre.
export type ShellPlace = { mode: ExecMode; container?: string };
export const CONTAINER_ID_RE = /^[0-9a-f]{64}$/;
export function validPlace(v: unknown): ShellPlace | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const { mode, container } = v as { mode?: unknown; container?: unknown };
  if (mode !== "os" && mode !== "toolbox") return null;
  if (container === undefined) return { mode };
  return mode === "toolbox" && typeof container === "string" && CONTAINER_ID_RE.test(container) ? { mode, container } : null;
}

// A read-only driver: it exposes NO mutating op, so "observe/refresh never mutates" (AC12)
// is guaranteed by construction. Creation/kill live in shell-session.ts, not here.
export type ShellState = "open" | "closed" | "unknown" | "error" | "stale";
export type AliveResult = boolean | { error: "timeout" | "no-exec" | "denied" };
export interface TmuxDriver {
  serverId(): string | null;            // null = tmux unavailable (binary missing) → shells "unknown"
  alive(target: string, serverId: string, serverPid?: string): AliveResult; // read-only liveness of a TARGET (session id $N, else name) on its OWN socket; when serverPid given, also require the live server's #{pid} to match (a restarted server that recycled the id is NOT our instance)
  currentProcess(target: string, serverId: string): string | null; // process WITHOUT its arguments (plan §5)
  capture(name: string, serverId: string): string;        // recent output of an OWN pane, on explicit detail only
}
export type Shell = {
  name: string; serverId: string; sessionId: string; paneId: string; piSessionId: string;
  serverPid?: string; // tmux server PID (#{pid}): per-instance discriminator so a reused id after a
                      // server restart is not shown as our open shell. Optional: when absent/"?", the
                      // refresher skips the pid check (id/name probe only) — no regression for older entries.
  owner: "gekko-session"; createdAt: number; lastInteraction: number; lastCheck: number;
  state: ShellState; process: string | null; lastValidCheck: number;
  place?: ShellPlace; // spec 014: dónde nació (ausente = os, entradas viejas); `registerShell` lo conserva tal cual
};
export type ShellRegistry = { shells: Shell[]; refreshing: boolean };
export function newRegistry(): ShellRegistry { return { shells: [], refreshing: false }; }

// Registered ONLY after verified creation (AC09/AC10): a name is not identity nor proof of ownership.
export function registerShell(reg: ShellRegistry, s: Omit<Shell, "state" | "process" | "lastCheck" | "lastValidCheck">): void {
  reg.shells.push({ ...s, state: "open", process: null, lastCheck: s.createdAt, lastValidCheck: s.createdAt });
}
export function touchShell(reg: ShellRegistry, serverId: string, name: string, at: number): void {
  const s = reg.shells.find((x) => x.serverId === serverId && x.name === name);
  if (s) s.lastInteraction = at;
}
// Same name on a different server is a different shell — never confused (AC09).
export function isOwn(reg: ShellRegistry, serverId: string, name: string): boolean {
  return reg.shells.some((s) => s.serverId === serverId && s.name === name);
}
// AC09 socket safety: a caller-supplied socket is a LABEL, never a path. `tmux -S <path>` REPLACES any
// regular file at that path with a socket — letting an agent pass an arbitrary path is a silent
// data-destruction / option-injection primitive. A valid label is a bare name ([A-Za-z0-9_@-], first
// char not '-', max 64): it contains no '/' (can't escape its dedicated dir) and no '.' (no traversal,
// and it can never spell another server's socket_path, so it never aliases the default server).
// undefined is valid (= the default/inherited server). shell-session.ts resolves a label to a path
// under a confined 0700 dir; this is the pure, gate-tested gate the wiring leans on.
const SOCKET_LABEL_RE = /^[A-Za-z0-9_@][A-Za-z0-9_@-]{0,63}$/;
export function validSocketLabel(socket?: string): boolean {
  return socket === undefined || SOCKET_LABEL_RE.test(socket);
}
// Which tmux servers a LISTING must probe. After a pi restart the ownership map is empty, so probing
// only the default server HIDES every session on a labeled socket (invisible, not merely
// unattributed). The socket dir listing is the only other evidence of a server we created; entries
// that are not valid labels are dropped (we never created them, and a non-label must never reach
// `tmux -S`). Observation only: being probed never implies ownership.
export function socketsToProbe(ownedSockets: (string | undefined)[], dirEntries: string[]): (string | undefined)[] {
  return Array.from(new Set<string | undefined>([undefined, ...ownedSockets, ...dirEntries.filter((e) => validSocketLabel(e))]));
}

// Normalized outcome of one read-only tmux probe. The guard maps raw execFile errors to these tokens;
// the pure decision below consumes them, so the identity/liveness logic is gate-testable (not live-only).
export type Probe = "ok" | "gone" | "timeout" | "denied" | "no-exec";
function probeToAlive(p: Exclude<Probe, "ok">): AliveResult {
  if (p === "no-exec") return { error: "no-exec" };
  if (p === "timeout") return { error: "timeout" };
  if (p === "denied") return { error: "denied" };
  return false; // "gone": can't find session / no server running → definitively not there
}
/**
 * Pure AliveResult from the two identity probes a live shell needs (AC09/AC11/AC12):
 *   - `has`: the has-session probe for the recorded target (session id $N, else name).
 *   - `pid`: when a server PID was recorded, whether the live #{pid} readback MATCHes it (same server
 *     instance → ours), MISMATCHes (a stranger reused the id after a restart → not ours), or itself
 *     failed; undefined when no pid was recorded (trust has-session alone).
 * A transient on EITHER probe (timeout/denied/no-exec) is PRESERVED as an error (→ unknown/stale/error
 * in nextShellState), never turned into a false "closed" — the invariant that made this worth extracting:
 * the pid check must be exactly as careful as has-session, so a transient 2nd call can't flap a live
 * shell to closed. Only a definitive "gone" or a pid MISMATCH yields `false`.
 */
export function liveShellAlive(has: Probe, pid?: "match" | "mismatch" | Exclude<Probe, "ok">): AliveResult {
  if (has !== "ok") return probeToAlive(has);
  if (pid === undefined || pid === "match") return true;
  if (pid === "mismatch") return false;           // a stranger reused our id → not our instance
  return probeToAlive(pid);                        // pid readback failed: preserve transient, "gone" → false
}

/**
 * Pure per-shell state transition from one liveness probe (AC11). Extracted so BOTH the sync
 * test driver (refreshShells) and the guard's ASYNC real-tmux refresher share one tested rule:
 *   alive → open (fresh check)   not-alive → closed (fresh check)
 *   timeout → stale if the last valid check is older than staleMs, else unknown (date kept)
 *   hard error (no-exec/denied) → error (date kept — no false success, no false date)
 */
export function nextShellState(
  cur: { state: ShellState; lastValidCheck: number }, alive: AliveResult, now: number, staleMs = 5000,
): { state: ShellState; lastValidCheck: number } {
  if (alive === true) return { state: "open", lastValidCheck: now };
  if (alive === false) return { state: "closed", lastValidCheck: now };
  if (alive.error === "timeout") return { state: now - cur.lastValidCheck >= staleMs ? "stale" : "unknown", lastValidCheck: cur.lastValidCheck };
  return { state: "error", lastValidCheck: cur.lastValidCheck };
}

/**
 * Refresh via the read-only driver (AC11). Single concurrent refresh; delegates each transition
 * to nextShellState. No tmux BINARY (serverId()===null) → everything "unknown" (not a false empty);
 * a per-socket "no server running" is NOT this case — it is handled per-shell by alive()===false →
 * closed, since each shell is probed on its own socket. `staleMs` default 5000 matches the 5s window.
 */
export function refreshShells(reg: ShellRegistry, driver: TmuxDriver, now: number, staleMs = 5000): void {
  if (reg.refreshing) return; // single concurrent query (plan §5)
  reg.refreshing = true;
  try {
    if (driver.serverId() === null) { for (const s of reg.shells) { s.state = "unknown"; s.lastCheck = now; } return; }
    for (const s of reg.shells) {
      if (s.state === "closed") continue;
      // Probe by the recorded SESSION ID ($N), never the name: if the session died and a stranger re-took
      // the name, our $N is gone → correctly seen as closed (a name is not identity, AC09/AC12). Identity
      // is always captured at registration (session_new fails otherwise); defense-in-depth, if it is ever
      // absent we mark unknown rather than NAME-probe, which would risk a false-open of a stranger.
      if (!s.sessionId || s.sessionId === "?") { s.state = "unknown"; s.lastCheck = now; continue; }
      const a = driver.alive(s.sessionId, s.serverId, s.serverPid); // probe by session id; serverPid pins the instance
      s.lastCheck = now;
      const n = nextShellState(s, a, now, staleMs);
      s.state = n.state; s.lastValidCheck = n.lastValidCheck;
      if (a === true) s.process = driver.currentProcess(s.sessionId, s.serverId); // probe process by session id (same identity as alive), never name
    }
  } finally { reg.refreshing = false; }
}
// Drop shells confirmed CLOSED at least `graceMs` ago so the registry does not grow unbounded over a
// long session (a closed session_kill or an external close is observed, then pruned). The grace keeps
// the `[closed]` transition visible for a couple of refresh cycles before it disappears; the open
// count was never affected (closed is never counted open). Returns how many were pruned.
export function pruneClosedShells(reg: ShellRegistry, now: number, graceMs = 10000): number {
  const before = reg.shells.length;
  reg.shells = reg.shells.filter((s) => !(s.state === "closed" && now - s.lastValidCheck >= graceMs));
  return before - reg.shells.length;
}
// Detail (recent output) only for an OWN shell, on explicit request, shown as untrusted local data (AC12).
export function captureOwn(reg: ShellRegistry, driver: TmuxDriver, serverId: string, name: string): string | null {
  if (!isOwn(reg, serverId, name)) return null;
  return redactSummary(stripControl(driver.capture(name, serverId), true), true); // capture on the shell's OWN socket
}

// Structured tmux op result (AC10): success is announced only when verified, never from a
// name alone. shell-session.ts uses these pure decisions so the gate can prove them tmux-free.
export type OpResult = { ok: boolean; stdout: string; stderr: string; timedOut: boolean; note: string };
// A name collision must NOT kill the existing session (AC10). If alive-check is uncertain,
// do not create. Only a confirmed-absent session proceeds to creation.
export function creationResult(alive: AliveResult): { proceed: boolean; result: OpResult | null } {
  if (alive === true)
    return { proceed: false, result: { ok: false, stdout: "", stderr: "", timedOut: false, note: "ya existe una sesión con ese nombre — no se crea ni se toca la existente" } };
  if (alive !== false)
    return { proceed: false, result: { ok: false, stdout: "", stderr: "", timedOut: alive.error === "timeout", note: `no se pudo verificar el servidor tmux (${alive.error})` } };
  return { proceed: true, result: null };
}
export function createdResult(aliveAfter: AliveResult): OpResult {
  if (aliveAfter === true) return { ok: true, stdout: "", stderr: "", timedOut: false, note: "sesión creada y verificada" };
  return { ok: false, stdout: "", stderr: "", timedOut: aliveAfter !== false && aliveAfter.error === "timeout", note: "la creación no pudo verificarse — no se declara éxito" };
}
export function killResult(aliveAfter: AliveResult): OpResult {
  if (aliveAfter === false) return { ok: true, stdout: "", stderr: "", timedOut: false, note: "sesión cerrada y verificada" };
  return { ok: false, stdout: "", stderr: "", timedOut: aliveAfter !== true && aliveAfter.error === "timeout", note: "el cierre no pudo verificarse — no se declara éxito" };
}

// Texto del modelo → argumentos de `tmux send-keys`. tmux trata un argumento que TERMINA en `;` como separador de
// comandos (también en forma argv) y desescapa `\;`: un texto como `pwd ;` hacía fallar la llamada entera con
// "unknown command: Enter", y `find . -exec rm {} \;` llegaba a la shell como `… ;` (otra orden que la escrita).
// Los `;` finales viajan cada uno como un argumento `\;` propio, que tmux entrega como la tecla `;`: lo que recibe
// la shell es byte a byte lo que escribió el modelo, y nada de su texto se interpreta como sintaxis de tmux.
export function sendKeysText(input: string): string[] {
  const tail = /;+$/.exec(input);
  if (!tail) return [input];
  const body = input.slice(0, tail.index);
  return [...(body ? [body] : []), ...Array.from(tail[0], () => "\\;")];
}
