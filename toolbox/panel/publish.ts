// Tick que arma y publica el estado del panel (spec 008 T9).
import type { PanelRuntime } from "./runtime.ts";
import { type AppearancePrefs, type FindingSummary, type PanelIndicators, type PanelState, buildPanelState, countFindings } from "./state.ts";

// The guard injects every effect through PanelIo; panelTick touches NONE of them without a TUI (AC21),
// so "no UI ⇒ nothing written, no git, no ledger read, no footer" is assertable without Pi.
export type PanelIo = {
  theme(): { appearance: string; noColor: boolean; roles: Record<string, string> };
  ledger?(): string | null;                       // raw fixture or legacy caller
  findingSummary?(): FindingSummary | null;       // bounded summary from the local findings reader
  gitRefresh(now: number): void;                  // may spawn git (non-overlapping, throttled by the impl)
  git(): { files: number; add: number; del: number } | null; // last good value
  compaction(): boolean;
  workspace(): string | null;                     // GEKKO_WORKSPACE del proceso, releído en cada tick
  reportUrl(): string | null;                     // GEKKO_REPORT_URL del proceso (spec 012); buildPanelState la valida
  execMode?(): string | null;                     // modo vigente del proceso (spec 014); opcional: sin él no hay fila ni segmento
  egressCount?(): number;                         // spec 030: entradas del scope aprobado que van al filtro de salida
  egressMode?(): string | null;                   // spec 052: modo de salida de la toolbox (`scope` | `internet`)
  prefs?(): AppearancePrefs | null;               // preferencias de apariencia vigentes
  indicators?(): PanelIndicators | null;          // indicadores operativos (IP toolbox, IP VPN, SOCKS5, PDF)
  usage(): { pct: number | null; window: number | null; model: string; branch: string };
  write(json: string): void;
  mountBar(): void;
};
export function panelTick(hasUI: boolean, io: PanelIo, rt: PanelRuntime, now: number): PanelState | null {
  if (!hasUI) return null;
  io.gitRefresh(now);
  const finding = io.findingSummary?.() ?? null;
  const led = finding === null ? (io.ledger?.() ?? null) : null;
  const u = io.usage();
  const state = buildPanelState(rt, {
    theme: io.theme(), findings: finding && finding.state !== "unavailable" ? finding.counts : led === null ? null : countFindings(led),
    findingState: finding?.state, git: io.git(),
    branch: u.branch, model: u.model, ctxPct: u.pct, ctxWindow: u.window, auto: io.compaction(), workspace: io.workspace(), reportUrl: io.reportUrl(),
    ...(io.execMode ? { execMode: io.execMode() } : {}),
    ...(io.egressCount ? { egressCount: io.egressCount() } : {}),
    ...(io.egressMode ? { egressMode: io.egressMode() } : {}),
    ...(io.prefs ? { prefs: io.prefs() } : {}),
    ...(io.indicators ? { indicators: io.indicators() } : {}),
  }, now);
  io.write(JSON.stringify(state));
  io.mountBar();
  return state;
}
// `compaction.enabled` from the first settings file that states it (.pi/settings.json, then the agent dir); default true.
export function readCompactionEnabled(read: (path: string) => string | null, agentDir?: string): boolean {
  for (const p of [".pi/settings.json", agentDir ? `${agentDir}/settings.json` : ""]) {
    if (!p) continue;
    try {
      const t = read(p), v = t === null ? undefined : (JSON.parse(t) as { compaction?: { enabled?: unknown } } | null)?.compaction?.enabled;
      if (typeof v === "boolean") return v;
    } catch { /* unreadable/corrupt → next source */ }
  }
  return true;
}
// `git diff --shortstat` → counts; "" (clean tree) → zeros; unparsable → null (card keeps its last value).
export function parseShortstat(out: string): { files: number; add: number; del: number } | null {
  const t = out.trim();
  if (!t) return { files: 0, add: 0, del: 0 };
  const m = /^(\d+) files? changed(?:, (\d+) insertions?\(\+\))?(?:, (\d+) deletions?\(-\))?$/.exec(t);
  return m ? { files: +m[1], add: +(m[2] ?? 0), del: +(m[3] ?? 0) } : null;
}
