// Dibujo del panel lateral y tema (spec 008): (estado, ancho, alto, tema) → líneas, sin E/S ni reloj.
import { drawnTechnique, drawnWord } from "./exec-mode.ts";
import { t } from "./i18n.ts";
import {
  type AppearanceTheme, DEFAULT_APPEARANCE, GUARD_LIKE, type PanelCard, type PanelRow, type PanelState, ROLE_RE, appearanceToMode,
  separatorGlyph,
} from "./state.ts";
import { cells, fit, stripControl, vlen } from "./text.ts";

// Pure: (state, width, height, theme, ui, now) → lines + hit map. No I/O, no clock read.
// theme = role name → SGR (T3's resolveTheme builds it); a value that fails ROLE_RE is ignored and
// an empty theme draws without color. The only ESC bytes ever emitted: validated theme SGR + 0/1/2/4.
export type RailTheme = Record<string, string>;
export type PanelUi = { open: Record<string, boolean>; cursor?: string }; // open[id] overrides the default (CAMBIOS starts closed)
export type Hit = { row: number; card: string; action: "toggle"; open?: boolean }; // row = 0-based index into lines
export const STALE_MS = 10_000;
export const ROW_CAP: Record<string, number> = { guard: 12, scope: 6, shells: 6, kb: 6, cambios: 3, tecnicas: 10, sesion: 8 }; // guard: incluye target/ip/vpn/socks5; kb: totales + archivos recientes; tecnicas: 9 filas
const DEFAULT_ROW_CAP = 8;
// Parte `s` por palabras en filas de hasta `w` celdas (una palabra más larga que la fila se corta);
// como mucho `max` filas, la última recortada con `…` si sobra texto.
const BLOCK_WRAP = 4;
function wrapCells(s: string, w: number, max: number): string[] {
  const out: string[] = []; let cur = "";
  for (let word of s.split(/\s+/).filter(Boolean)) {
    while (word) {
      const cand = cur ? `${cur} ${word}` : word;
      if (cells(cand) <= w) { cur = cand; word = ""; continue; }
      if (cur) { out.push(cur); cur = ""; continue; }
      let head = ""; for (const ch of word) { if (cells(head + ch) > w) break; head += ch; }
      if (!head) return out;                       // w demasiado chico para un solo carácter
      out.push(head); word = word.slice(head.length);
    }
    if (out.length > max) break;
  }
  if (cur) out.push(cur);
  return out.length > max ? [...out.slice(0, max - 1), fit(`${out[max - 1]} ${out[max]}`, w)] : out;
}

export function pairCells(width: number, left: string, right = "", minGap = 2): string {
  const w = Math.max(0, Math.trunc(width));
  if (!w) return "";
  if (!right) return fit(left, w);
  const r = fit(right, Math.max(0, w - minGap - 1));
  const l = fit(left, Math.max(0, w - cells(r) - minGap));
  const gap = Math.max(0, w - cells(l) - cells(r));
  return l + " ".repeat(gap) + r;
}

const SURFACE_HEX = {
  dark: { bg: "#141e1f", selBg: "#27391e", ink: "#e7efec" },
  light: { bg: "#edf2eb", selBg: "#d9ebbb", ink: "#14231f" },
  violet: { bg: "#1b1828", selBg: "#403154", ink: "#e7efec" },
};
export function tmuxConsoleStyle(theme: AppearanceTheme): string {
  if (theme === "Sin color") return "";
  const { bg, ink } = SURFACE_HEX[appearanceToMode(theme)];
  return `fg=${ink},bg=${bg}`;
}
export function surfaceFor(state: Pick<PanelState, "theme">, theme: RailTheme): { bg: string; selBg: string; ink: string } {
  if (state.theme.noColor || !Object.values(theme).some((v) => typeof v === "string" && ROLE_RE.test(v))) return { bg: "", selBg: "", ink: "" };
  const ap = state.theme.appearance === "light" ? "light" : state.theme.appearance === "violet" ? "violet" : "dark";
  const { bg, selBg, ink } = SURFACE_HEX[ap];
  return { bg: rgb(bg, 48), selBg: rgb(selBg, 48), ink: rgb(ink) };
}
export function paintRow(s: string, bgSgr: string, w: number): string {
  if (!bgSgr) return s;
  const pad = " ".repeat(Math.max(0, w - vlen(s)));
  return bgSgr + s.replace(/\x1b\[0m/g, `\x1b[0m${bgSgr}`) + pad + "\x1b[0m";
}

// El estado publicado es canónico en español: título, nota, resumen y filas se traducen recién al dibujar.
export function drawnCard(card: PanelCard): PanelCard {
  const count = (n: string) => ({ n });
  const draw = (s: string): string => {
    if (card.id === "guard") return s.replace(/FALLÓ|AUSENTE|AGRESIVO/g, drawnWord);
    if (card.id === "tecnicas") return s.replace(/(\d+) preguntan/g, (_, n) => t("{n} preguntan", count(n))).replace(/(\d+) bloq$/, (_, n) => t("{n} bloq", count(n)));
    if (card.id === "shells") return s.replace(/^(\d+) abiertas/, (_, n) => t("{n} abiertas", count(n)));
    if (card.id === "hallazgos") return drawnWord(s).replace(/^(\d+\/\d+) confirmados$/, (_, n) => t("{n} confirmados", count(n))).replace(/ remediados (\d+)$/, (_, n) => t(" remediados {n}", count(n)));
    if (card.id === "kb") return s.replace(/^(\d+) leídos · (\d+) consultas$/, (_, files, queries) => t("{files} leídos · {queries} consultas", { files, queries }));
    if (card.id === "sesion") return s.replace(/^sin workspace(?= · )/, drawnWord).replace(/(?<=^| · )turno (\d+)$/, (_, n) => t("turno {n}", count(n)));
    if (card.id === "cambios") return s.replace(/^(\d+) arch\b/, (_, n) => t("{n} arch", count(n)));
    return s;
  };
  return { ...card, title: drawnWord(card.title), right: draw(card.right), summary: draw(card.summary) };
}
// Los targets, shells y rutas KB son datos aunque coincidan con una palabra fija del catálogo.
function drawnRow(cardId: string, r: PanelRow): PanelRow {
  if (cardId === "shells") return { ...r, value: r.value.replace(/ · lugar \?$/, () => t(" · lugar ?")) };
  if (cardId === "tecnicas") return { ...r, label: drawnTechnique(r.label).replace(/^(\d+) preguntan · Alt\+P$/, (_, n) => t("{n} preguntan · Alt+P", { n })) };
  if (cardId === "scope") return r.label === "fail-closed (vacío)" ? { ...r, label: drawnWord(r.label) } : r;
  if (cardId === "kb" && !["archivos leídos", "consultas"].includes(r.label)) return r;
  const label = drawnWord(r.label);
  if (r.label === "target") return { ...r, label, value: r.value === "sin target" ? drawnWord(r.value) : r.value };
  if (["último bloqueo", "workspace", "visor"].includes(r.label)) return { ...r, label };
  const filtered = /^filtrada · (\d+|\?) en scope$/.exec(r.value);
  if (filtered) return { ...r, label, value: t("filtrada · {n} en scope", { n: filtered[1] }) };
  if (r.value === "pendiente · Alt+W") return { ...r, label, value: t("pendiente · Alt+W") };
  const value = r.value.split(" · ").map(drawnWord).join(" · ")
    .replace(/^AGRESIVO\b/, drawnWord).replace("(pendiente)", () => `(${t("pendiente")})`).replace(/^activo(?=:\d+$)/, drawnWord);
  return { ...r, label, value };
}

export function renderRail(
  state: PanelState, width: number, height: number, theme: RailTheme, ui: PanelUi, now: number, staleMs = STALE_MS,
  opts?: { focused?: boolean },
): { lines: string[]; hits: Hit[] } {
  const w = Math.max(1, Math.trunc(width));
  const h = Math.max(0, Math.trunc(height));
  const surf = surfaceFor(state, theme);
  const col = (role: unknown, s: string, bold = false): string => {
    const sgr = typeof role === "string" && Object.hasOwn(theme, role) && ROLE_RE.test(theme[role]) ? theme[role] : "";
    return s && (sgr || bold) ? `${bold ? "\x1b[1m" : ""}${sgr}${s}\x1b[0m` : s;
  };
  const ink = (s: string, bold = false): string => (s && (surf.ink || bold) ? `${bold ? "\x1b[1m" : ""}${surf.ink}${s}\x1b[0m` : s);
  const prefs = state.prefs ?? { ...DEFAULT_APPEARANCE, techniques: "Todas" as const, sections: "Planas" as const }; // sin prefs (panel.json heredado): estilo plano histórico
  const compactMode = prefs.techniques === "Compacto";
  const sepChar = separatorGlyph(prefs.separator);
  const age = now - state.ts;
  const stale = !(age >= 0 && age <= staleMs); // AC11: never keep showing the last guard value; a future/NaN ts is stale too
  const guardBad = state.bar.guard !== "ON";
  // GAP-68: outside the GUARD card, a title or row label reading as "guard" is drawn quoted, so a host or
  // shell named `guard  ON` cannot pass for the guard row.
  const own = (c: PanelCard, s: string): string => (c.id !== "guard" && GUARD_LIKE.test(s) ? `"${s}"` : s);
  const showChrome = h >= 20 && w >= 20;
  const padX = showChrome && w >= 24 ? 1 : 0; // margen interior de 1 celda estilo pi-b
  const cw = Math.max(1, w - padX * 2);
  const body = (c: PanelCard, wrap = true): PanelRow[] => {
    const cap = Object.hasOwn(ROW_CAP, c.id) ? ROW_CAP[c.id] : DEFAULT_ROW_CAP, n = c.rows.length, out: PanelRow[] = [];
    for (let i = 0; i < Math.min(n, cap); i++) out.push(c.rows[i]); // O(cap), never O(n) (AC12)
    if (n > cap) out.push({ glyph: "…", role: "dim", label: t("+{n} más", { n: n - cap }), value: "" });
    if (compactMode) {
      if (c.id === "guard") {
        // En estado nominal (destructivo OFF + subagentes bloqueadas), compacta a una fila; si alguno se activa, se ve en warn.
        const di = out.findIndex((r) => r.label === "destructivo" && r.value === "OFF");
        const si = out.findIndex((r) => r.label === "subagentes" && r.value === "tools bloqueadas");
        if (di >= 0 && si >= 0) {
          out.splice(Math.max(di, si), 1);
          out.splice(Math.min(di, si), 1, { glyph: "·", role: "dim", label: "controles", value: "estrictos" });
        }
        const bi0 = out.findIndex((r) => r.label === "último bloqueo" && (r.value === "—" || r.value === ""));
        if (bi0 >= 0) out.splice(bi0, 1);
      } else if (c.id === "tecnicas") {
        const askRows = out.filter((r) => r.glyph === "?");
        const nonAsk = out.filter((r) => r.glyph !== "?");
        if (askRows.length > 1) {
          out.length = 0;
          out.push(...nonAsk, { glyph: "?", role: "warn", label: `${askRows.length} preguntan · Alt+P`, value: "" });
        }
      } else if (c.id === "hallazgos") {
        const kept = out.filter((r) => r.label === "confirmado" || r.label === "visor" || r.value !== "0");
        if (kept.length > 0) { out.length = 0; out.push(...kept); }
      }
    }
    const bi = c.id === "guard" ? out.findIndex((r) => r.label === "último bloqueo") : -1;
    const drawn = out.map((r) => drawnRow(c.id, r));
    if (wrap && bi >= 0 && cw > 8 && cells(`${drawn[bi].label}  ${drawn[bi].value}`) > cw - 4) {
      const parts = wrapCells(stripControl(drawn[bi].value).replace(/^GEKKO:\s*/, ""), cw - 4, BLOCK_WRAP);
      drawn.splice(bi, 1, { ...drawn[bi], value: "" }, ...parts.map((part) => ({ glyph: "│", role: "dim", label: part, value: "" })));
    }
    if (c.id === "guard" && stale) return drawn.map((r) => (r.label === "guard" ? { ...r, glyph: "?", role: "danger", value: "?" } : r));
    return drawn;
  };
  const visibleCards = prefs.changes === "Oculta" ? state.cards.filter((c) => c.id !== "cambios") : state.cards;
  const wantOpen = (c: PanelCard): boolean => (c.pinned && guardBad) || (Object.hasOwn(ui.open, c.id) ? ui.open[c.id] : c.id !== "cambios");
  const shown = visibleCards.map((c) => ({ c, open: wantOpen(c), rows: [] as PanelRow[] }));
  for (const s of shown) s.rows = s.open ? body(s.c) : [];

  // Cabecera, separadores y pie estilo pi-b: dependen sólo del tamaño del terminal (no de qué tarjetas
  // están abiertas) para que abrir/colapsar una tarjeta nunca haga aparecer o desaparecer separadores.
  // Secciones enmarcadas: cada tarjeta suma borde superior e inferior; muy angosto → estilo plano.
  const boxed = prefs.sections === "Cajas" && cw >= 16;
  const cardChrome = boxed ? 2 : 1;
  let total = shown.reduce((n, s) => n + cardChrome + s.rows.length, 0);
  const useChrome = showChrome && (total + 3 <= h || h >= 32);
  const showGreeting = useChrome && prefs.greeting === "Visible" && h >= 26 && (h >= 34 || total + 4 <= h);
  const chromeTop = useChrome ? (showGreeting ? 3 : 2) : 0; // título + [saludo] + separador
  const chromeFoot = useChrome ? 1 : 0;
  const sepCount = shown.length > 1 ? shown.length - 1 : 0;
  let spaced = useChrome && h >= 30;
  let budget = Math.max(0, h - chromeTop - chromeFoot - (spaced ? sepCount : 0));
  // Cajas: los bordes ya separan; si no entra todo, se sacan las líneas en blanco antes de plegar tarjetas.
  if (boxed && spaced && total > budget) { spaced = false; budget = Math.max(0, h - chromeTop - chromeFoot); }

  // AC3: auto-collapse from the last card until it fits; pinned (GUARD) never yields.
  // Si el operador acaba de elegir una tarjeta (ui.cursor), las demás no fijadas ceden antes que ella.
  for (let i = shown.length - 1; i >= 0 && total > budget; i--)
    if (!shown[i].c.pinned && shown[i].open && shown[i].c.id !== ui.cursor) { total -= shown[i].rows.length; shown[i].open = false; shown[i].rows = []; }
  for (let i = shown.length - 1; i >= 0 && total > budget; i--)
    if (!shown[i].c.pinned && shown[i].open) { total -= shown[i].rows.length; shown[i].open = false; shown[i].rows = []; }
  if (total > budget) for (const s of shown) if (s.c.id === "guard" && s.open) s.rows = body(s.c, false);
  // Cajas: plegar de atrás para adelante puede dejar lugar libre; se reabren las tarjetas que entran,
  // primero la elegida (ui.cursor) y después en orden, sin pasarse del presupuesto.
  if (boxed) {
    let used = shown.reduce((n, s) => n + cardChrome + s.rows.length, 0);
    const order = [...shown.filter((s) => s.c.id === ui.cursor), ...shown.filter((s) => s.c.id !== ui.cursor)];
    for (const s of order) {
      if (s.open || !wantOpen(s.c)) continue;
      const r = body(s.c);
      if (used + r.length <= budget) { s.open = true; s.rows = r; used += r.length; }
    }
  }
  // Si ni plegando entra enmarcado, se dibuja exactamente como Planas (mismo plegado y cabecera): nunca una caja cortada.
  if (boxed && shown.reduce((n, s) => n + cardChrome + s.rows.length, 0) > budget)
    return renderRail({ ...state, prefs: { ...prefs, sections: "Planas" } }, width, height, theme, ui, now, staleMs, opts);

  const lines: string[] = [], hits: Hit[] = [];
  const margin = padX ? " " : "";
  const push = (raw: string, bgSgr = surf.bg) => lines.push(paintRow(margin ? margin + raw : raw, bgSgr, w));
  const pushRule = () => {
    const r = sepChar === " " ? "" : sepChar.repeat(cw);
    push(r ? col("border", r) : "");
  };

  if (useChrome) {
    const badge = opts?.focused ? t("En foco") : stale ? "guard ?" : "F2";
    const hdrText = pairCells(cw, "GEKKO  /  PANEL", badge, 2);
    if (stale && !opts?.focused && hdrText.endsWith(badge)) {
      const head = hdrText.slice(0, hdrText.length - badge.length);
      push(col("accent", head, true) + col("danger", badge, true));
    } else {
      push(col("accent", hdrText, true));
    }
    if (showGreeting) {
      const mode = drawnWord(stripControl(state.bar.mode));
      const sub = state.bar.workspace ? `${stripControl(state.bar.workspace)} · ${mode}` : t("Panel operativo · {mode}", { mode });
      const pct = state.bar.ctxPct;
      if (pct !== null && cw >= 28) {
        const clamped = Math.max(0, Math.min(100, Math.round(pct)));
        const ctxRole = clamped >= 90 ? "danger" : clamped >= 75 ? "warn" : "ok";
        const blocks = cw >= 38 ? Math.round((clamped / 100) * 5) : -1;
        const meter = blocks >= 0 ? `ctx ${clamped}% ${"█".repeat(blocks)}${"░".repeat(5 - blocks)}` : `ctx ${clamped}%`;
        const subFit = fit(sub, Math.max(4, cw - cells(meter) - 2));
        const sp = " ".repeat(Math.max(2, cw - cells(subFit) - cells(meter)));
        push(col("dim", subFit) + sp + col(ctxRole, meter));
      } else {
        push(col("dim", fit(sub, cw)));
      }
    }
    pushRule();
  }

  for (let idx = 0; idx < shown.length; idx++) {
    const { c, open, rows } = shown[idx];
    const head = drawnCard(c);
    const guardStale = c.id === "guard" && stale;
    const isSel = ui.cursor === c.id;
    const left = `${isSel ? "› " : ""}${open ? "▾" : "▸"} ${own(c, stripControl(head.title))}`;
    const txt = stripControl(guardStale ? "guard ?" : open ? head.right : head.summary);
    const rowBg = isSel ? (surf.selBg || surf.bg) : surf.bg;
    const noteRole = guardStale ? "danger" : isSel ? "accent" : "dim";
    if (boxed) {
      // ╭─ ▾ TÍTULO ─────── nota ─╮ : 3 + título + 1 + relleno(≥1) + [1 + nota] + 3 = cw
      const L = fit(left, cw - 8), room = cw - 8 - cells(L) - 1;
      const note = txt && room > 0 ? fit(txt, room) : "";
      const fill = cw - 7 - cells(L) - (note ? cells(note) + 1 : 0);
      const titleStr = (isSel ? "\x1b[4m" : "") + (isSel ? col("accent", L, true) : ink(L, true));
      push(col("box", "╭─ ") + titleStr + " " + col("box", "─".repeat(Math.max(1, fill))) + (note ? " " + col(noteRole, note, guardStale || isSel) : "") + col("box", " ─╮"), rowBg);
    } else {
      const L = fit(left, cw), room = cw - cells(L) - 2;
      const note = txt && room > 0 ? fit(txt, room) : "";
      const gap = Math.max(0, cw - cells(L) - cells(note));
      const titleStr = (isSel ? "\x1b[4m" : "") + (isSel ? col("accent", L, true) : ink(L, true));
      if (note) {
        const pad = " ".repeat(Math.max(2, gap));
        const padClipped = cells(L) + cells(pad) + cells(note) <= cw ? pad : " ".repeat(Math.max(0, cw - cells(L) - cells(note)));
        push(titleStr + padClipped + col(noteRole, note, guardStale || isSel), rowBg);
      } else {
        push(titleStr, rowBg);
      }
    }
    hits.push({ row: lines.length - 1, card: c.id, action: "toggle", open });
    // Contenido de una fila (glifo + etiqueta/valor) en `avail` celdas.
    const rowText = (r: PanelRow, avail: number): string => {
      const lab = own(c, stripControl(r.label));
      const val = stripControl(r.value);
      const g = fit(stripControl(r.glyph), 1);
      const innerW = avail - 2;
      if (!val) return `${col(r.role, g || " ")} ${ink(fit(lab, innerW))}`;
      const lMax = Math.max(1, Math.min(cells(lab), innerW - 4));
      const lFit = fit(lab, lMax);
      const vMax = Math.max(0, innerW - cells(lFit) - 2);
      const vFit = fit(val, vMax);
      const sp = Math.max(2, innerW - cells(lFit) - cells(vFit));
      if (cells(lFit) + sp + cells(vFit) <= innerW && lFit && vFit) {
        const valStyled = (r.role === "danger" || r.role === "warn") ? col(r.role, vFit) : ink(vFit);
        return `${col(r.role, g || " ")} ${col("dim", lFit)}${" ".repeat(sp)}${valStyled}`;
      }
      return `${col(r.role, g || " ")} ${ink(pairCells(innerW, lab, val, 2))}`;
    };
    for (const r of rows) {
      if (boxed) {
        const text = rowText(r, cw - 4);
        push(col("box", "│") + " " + text + " ".repeat(Math.max(0, cw - 4 - vlen(text))) + " " + col("box", "│"));
        continue;
      }
      if (cw < 4) { push(col(r.role, fit(stripControl(r.glyph), 1) || " ")); continue; }
      push(`  ${rowText(r, cw - 2)}`);
    }
    if (boxed) push(col("box", `╰${"─".repeat(cw - 2)}╯`));
    if (spaced && idx < shown.length - 1) { if (boxed) push(""); else pushRule(); }
  }

  if (useChrome && lines.length < h) {
    while (lines.length < h - 1) push("");
    const foot = opts?.focused
      ? (cw >= 30 ? t("↑↓  Enter ±  Esc Volver") : "↑↓ Enter Esc")
      : (cw >= 40 ? t("Alt+P Política  Alt+R Resumen  F3 Vista")
        : cw >= 32 ? t("Alt+P Pol · Alt+R Res · F3 Vista")
        : "Alt+P · Alt+R · F3");
    push(col("ok", fit(foot, cw)));
  }

  const cut = lines.slice(0, h);
  return { lines: cut, hits: hits.filter((ht) => ht.row < cut.length) };
}

// state.theme.roles (Pi's names or ours, ROLE_RE-validated) → RailTheme; per missing/invalid role the
// fallback palette of design.md §4.5 for `appearance`; noColor → {} (renderRail then emits only 0/1m).
const rgb = (h: string, layer = 38): string => `\x1b[${layer};2;${parseInt(h.slice(1, 3), 16)};${parseInt(h.slice(3, 5), 16)};${parseInt(h.slice(5, 7), 16)}m`;
export const FALLBACK_HEX: Record<"dark" | "light" | "violet", Record<string, string>> = {
  dark: { dim: "#A2B4B2", border: "#405254", accent: "#C0F425", ok: "#7FDFD4", warn: "#E3B341", danger: "#FF7B72", box: "#5FA8F5" },
  light: { dim: "#465D56", border: "#9CAD9F", accent: "#376400", ok: "#006B69", warn: "#8A4B00", danger: "#B42318", box: "#2F6FB3" },
  violet: { dim: "#A2B4B2", border: "#58526A", accent: "#DBB9FF", ok: "#92D6F0", warn: "#E3B341", danger: "#FF7B72", box: "#9A8CFF" },
};
const PI_ALIAS: Record<string, string[]> = { // our role ← names Pi's theme may publish (ours first)
  accent: ["accent"], ok: ["ok", "success"], warn: ["warn", "warning"], danger: ["danger", "error"],
  dim: ["dim", "muted"], border: ["border"], box: ["box"], // box: sólo nuestro; no hereda el border de Pi
};
export function resolveTheme(state: Pick<PanelState, "theme">): RailTheme {
  if (state.theme.noColor) return {};
  const ap = state.theme.appearance === "light" ? "light" : state.theme.appearance === "violet" ? "violet" : "dark";
  const pal = FALLBACK_HEX[ap], roles = state.theme.roles, out: RailTheme = {};
  for (const [role, hex] of Object.entries(pal)) {
    const given = PI_ALIAS[role].map((n) => (Object.hasOwn(roles, n) ? roles[n] : undefined)).find((v) => typeof v === "string" && ROLE_RE.test(v));
    out[role] = given ?? rgb(hex);
  }
  return out;
}
