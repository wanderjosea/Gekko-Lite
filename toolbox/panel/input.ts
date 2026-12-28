// Teclado y ratón del panel lateral (spec 008).
import type { Hit, PanelUi } from "./rail.ts";
import { CARD_IDS, type PanelCard, type PanelState } from "./state.ts";

// Pure reducers. They only ever return PanelUi (fold state); nothing here can touch mode/scope/policy (AC14).
export type MouseEvt = { b: number; x: number; y: number; press: boolean };
const MOUSE_RE = /\x1b\[<(\d{1,3});(\d{1,5});(\d{1,5})([Mm])/y;
// Returns complete left-button events (b=0) plus the unparsed tail, to be prepended to the next chunk.
export function parseMouse(buf: string): { events: MouseEvt[]; rest: string } {
  const events: MouseEvt[] = [];
  let i = 0;
  while (i < buf.length) {
    const e = buf.indexOf("\x1b", i);
    if (e < 0) { i = buf.length; break; }
    MOUSE_RE.lastIndex = e;
    const m = MOUSE_RE.exec(buf);
    if (m) { if (+m[1] === 0) events.push({ b: 0, x: +m[2], y: +m[3], press: m[4] === "M" }); i = e + m[0].length; continue; }
    // truncated sequence at the end (a plausible prefix) -> keep for the next chunk; anything else is junk
    const tail = buf.slice(e);
    if (tail.length < 24 && /^\x1b(\[(<[\d;]*)?)?$/.test(tail)) return { events, rest: tail };
    i = e + 1;
  }
  return { events, rest: "" };
}

const isOpen = (c: PanelCard, ui: PanelUi, state: PanelState): boolean =>
  (c.pinned && state.bar.guard !== "ON") || (Object.hasOwn(ui.open, c.id) ? ui.open[c.id] : c.id !== "cambios");
const flip = (ui: PanelUi, c: PanelCard, state: PanelState): PanelUi =>
  c.pinned && state.bar.guard !== "ON" ? ui : { ...ui, open: { ...ui.open, [c.id]: !isOpen(c, ui, state) } };

// y is 1-based pane row (SGR-1006); only a header row from renderRail's hits toggles.
// Usa el estado real dibujado (h.open) para que hacer click en una tarjeta auto-colapsada siempre la abra al primer click.
export function toggleAt(state: PanelState, ui: PanelUi, hits: Hit[], y: number): PanelUi {
  const h = hits.find((k) => k.row === y - 1 && k.action === "toggle");
  const c = h && state.cards.find((k) => k.id === h.card);
  if (!c) return ui;
  if (c.pinned && state.bar.guard !== "ON") return ui;
  // Si estaba auto-colapsada en pantalla sin que el usuario la hubiera cerrado a mano, el click la abre.
  const autoCollapsed = h.open === false && !Object.hasOwn(ui.open, c.id) && isOpen(c, ui, state);
  const nextOpen = autoCollapsed ? true : !isOpen(c, ui, state);
  return { ...ui, ...(nextOpen ? { cursor: c.id } : {}), open: { ...ui.open, [c.id]: nextOpen } };
}

// key: "j" "k" "up" "down" "enter" "space" "a" "z" "1".."8"; anything else returns ui unchanged.
export function handleKey(state: PanelState, ui: PanelUi, key: string): PanelUi {
  const cs = state.cards;
  if (!cs.length) return ui;
  const cur = Math.max(0, cs.findIndex((c) => c.id === ui.cursor));
  if (key === "j" || key === "down") return { ...ui, cursor: cs[Math.min(cs.length - 1, cur + 1)].id };
  if (key === "k" || key === "up") return { ...ui, cursor: cs[Math.max(0, cur - 1)].id };
  if (key === "enter" || key === "space") return flip(ui, cs[cur], state);
  if (key === "a" || key === "z") {
    const open: Record<string, boolean> = { ...ui.open };
    for (const c of cs) if (!(c.pinned && state.bar.guard !== "ON")) open[c.id] = key === "a";
    return { ...ui, open };
  }
  if (/^[1-8]$/.test(key)) { const c = cs.find((k) => k.id === CARD_IDS[+key - 1]); return c ? flip(ui, c, state) : ui; }
  return ui;
}

// panel.ui.json: only known card ids with boolean values survive; any corruption -> defaults.
export function parseUi(text: string): PanelUi {
  try {
    const o = JSON.parse(text);
    const open: Record<string, boolean> = {};
    if (o && typeof o === "object" && o.open && typeof o.open === "object")
      for (const id of CARD_IDS) if (Object.hasOwn(o.open, id) && typeof o.open[id] === "boolean") open[id] = o.open[id];
    const cursor = typeof o?.cursor === "string" && (CARD_IDS as readonly string[]).includes(o.cursor) ? o.cursor : undefined;
    return cursor ? { open, cursor } : { open };
  } catch { return { open: {} }; }
}
export const serializeUi = (ui: PanelUi): string => JSON.stringify({ open: ui.open, ...(ui.cursor ? { cursor: ui.cursor } : {}) });
