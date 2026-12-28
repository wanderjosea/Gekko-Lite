// Barra de estado y atajos de tmux (spec 008).
import { drawnWord } from "./exec-mode.ts";
import { t } from "./i18n.ts";
import { type PanelState, egressWord } from "./state.ts";
import { cells, fit, stripControl } from "./text.ts";

// renderBar: one plain row (no SGR, so mode/guard read without color), clipped to width. Segments are kept
// by priority (guard/mode first) and dropped whole when they don't fit, so the guard never vanishes at 80 cols.
// railVisible=false adds the state the rail would have shown; with the rail up only a guard != ON repeats (AC13).
export function renderBar(state: PanelState, width: number, railVisible: boolean, extStatuses: string[] = []): string {
  const w = Math.max(1, Math.trunc(width)), b = state.bar;
  const win = b.ctxWindow === null ? "" : `/${b.ctxWindow >= 1000 ? Math.round(b.ctxWindow / 1000) + "k" : b.ctxWindow}`;
  const seg: { order: number; prio: number; text: string }[] = [];
  const add = (order: number, prio: number, text: string) => { const clean = stripControl(text); if (clean) seg.push({ order, prio, text: clean }); };
  add(0, 9, b.branch ? `⎇ ${b.branch}` : "");
  add(1, 1, drawnWord(b.mode));
  add(2, 8, b.model);
  add(3, 6, `ctx ${b.ctxPct === null ? "?" : b.ctxPct + "%"}${win}${b.auto ? " (auto)" : ""}`);
  add(4, 7, t("turno {n}", { n: b.turn }));
  if (!railVisible || b.guard !== "ON") add(5, 0, `guard ${drawnWord(b.guard)}`);
  if (state.exec) add(5.2, 2.5, `exec ${state.exec.mode === "os" ? "os" : `toolbox ${drawnWord(state.exec.state ?? "?")}`}`); // el motivo de `caída` vive en el rail: la barra no lleva texto de docker
  if (state.exec && egressWord(state.exec)) add(5.3, 2.6, `${t("salida")} ${drawnWord(egressWord(state.exec)!)}`); // spec 030; cede antes que `exec`
  if (state.indicators?.operatorBridge) add(5.4, 2.7, `SOCKS5 :${state.indicators.socks5Port ?? "?"}`);
  if (!railVisible) {
    add(5.5, 2, b.workspace ? `ws ${b.workspace}` : t("sin workspace"));
    add(6, 3, `scope ${b.scope}`);
    add(7, 4, `shells ${b.shells}`);
    add(8, 5, b.lastBlock ? t("✗ bloqueo") : ""); // a mark; the reason lives in the GUARD card
  }
  // extStatuses come from other extensions (Pi footerData): not trusted to be string[]
  (Array.isArray(extStatuses) ? extStatuses : []).forEach((s, i) => add(10 + i, 10 + i, typeof s === "string" ? s : ""));
  const SEP = " · ";
  const kept: typeof seg = [], byPrio = [...seg].sort((a, c) => a.prio - c.prio);
  let used = 0;
  for (const s of byPrio) {
    const n = cells(s.text) + (kept.length ? SEP.length : 0);
    if (used + n <= w) { kept.push(s); used += n; }
    else if (!kept.length) { s.text = fit(s.text, w); kept.push(s); used = cells(s.text); } // the top-priority segment (guard) is clipped, never dropped
  }
  // the highest-priority segment that did not fit is clipped into what is left rather than dropped
  const left = byPrio.find((s) => !kept.includes(s)), room = w - used - (kept.length ? SEP.length : 0);
  if (left && room >= 12) kept.push({ ...left, text: fit(left.text, room) });
  return kept.sort((a, c) => a.order - c.order).map((s) => s.text).join(SEP);
}

export const SIDEBAR_KEYS = ["MouseDown1Pane", "DoubleClick1Pane", "TripleClick1Pane"] as const;
// argv (no shell, no quoting) for `tmux bind-key -T root <key> if-shell -F -t = '#{@gekko_sidebar}' 'send-keys -M' <prev>`:
// inside the sidebar the click goes to the app without moving focus; elsewhere the PREVIOUS command runs
// unchanged (captured from `list-keys -T root`). prev undefined = key was unbound -> no else branch.
export function sidebarBindings(prev: Partial<Record<(typeof SIDEBAR_KEYS)[number], string>>): string[][] {
  return SIDEBAR_KEYS.map((k) => ["bind-key", "-T", "root", k, "if-shell", "-F", "-t", "=", "#{@gekko_sidebar}", "send-keys -M", ...(prev[k] ? [prev[k]!] : [])]);
}

export const NAV_KEYS = ["S-Right", "S-Left"] as const;
// argv de `bind-key -T root <tecla> if-shell -F '#{@gekko_pi}' <ventana> <previo>`: sólo en la sesión marcada la tecla
// cambia de ventana; en el resto corre el binding previo, o la misma tecla reenviada si no había.
// F2 y F3 quedan libres para Pi (F2 = panel, F3 = preferencias de apariencia).
export function navBindings(prev: Partial<Record<(typeof NAV_KEYS)[number], string>>): string[][] {
  return NAV_KEYS.map((k) => ["bind-key", "-T", "root", k, "if-shell", "-F", "#{@gekko_pi}", k === "S-Right" ? "next-window" : "previous-window", prev[k] ? prev[k]! : `send-keys ${k}`]);
}
