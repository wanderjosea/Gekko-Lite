// Barra de atajos, resumen (Alt+R) y preferencias (F3).
import { drawnWord } from "./exec-mode.ts";
import { t } from "./i18n.ts";
import { type RailTheme, drawnCard, paintRow, pairCells, resolveTheme, surfaceFor } from "./rail.ts";
import {
  APPEARANCE_CHOICES, APPEARANCE_KEYS, type AppearancePrefs, type AppearanceTheme, DEFAULT_APPEARANCE, type PanelState, ROLE_RE,
  appearanceToMode, egressWord,
} from "./state.ts";
import { cells, fit, stripControl } from "./text.ts";

export type ShortcutAction = "panel" | "policy" | "summary" | "prefs" | "workspace";
export type ShortcutButton = { x: number; end: number; action: ShortcutAction };
export function renderShortcutsBar(
  state: PanelState, width: number, prefs: AppearancePrefs = state.prefs ?? DEFAULT_APPEARANCE,
): { line: string; buttons: ShortcutButton[] } {
  const w = Math.max(1, Math.trunc(width));
  const theme = resolveTheme(state);
  const col = (role: string, s: string, bold = false): string => {
    const sgr = Object.hasOwn(theme, role) && ROLE_RE.test(theme[role]) ? theme[role] : "";
    return s && (sgr || bold) ? `${bold ? "\x1b[1m" : ""}${sgr}${s}\x1b[0m` : s;
  };
  const workspace = !!state.bar.workspace;
  const mode = prefs.footer === "Compacto" ? "keys" : w >= (workspace ? 96 : 86) ? "full" : w >= (workspace ? 70 : 58) ? "short" : "keys";
  const items: Array<[string, string, string, ShortcutAction]> = [
    ["F2", "Panel", "Panel", "panel"],
    ["Alt+P", t("Política"), "Pol", "policy"],
    ["Alt+R", t("Resumen"), t("Res"), "summary"],
    ["F3", t("Preferencias"), t("Vista"), "prefs"],
  ];
  if (workspace) items.push(["Alt+W", "Workspace", "WS", "workspace"]);
  let hints = "";
  const buttons: ShortcutButton[] = [];
  const sep = mode === "full" ? "   " : "  ";
  for (const [key, longLabel, shortLabel, action] of items) {
    hints += hints ? sep : " ";
    const x = cells(hints);
    hints += mode === "full" ? `${key} ${longLabel}` : mode === "short" ? `${key} ${shortLabel}` : key;
    buttons.push({ x, end: cells(hints), action });
  }
  const badge = w >= 44 ? `GEKKO · ${drawnWord(stripControl(state.bar.mode))} ` : "";
  const plainLine = pairCells(w, hints, cells(hints) + cells(badge) + 2 <= w ? badge : "", 2);
  const surf = surfaceFor(state, theme);
  return { line: paintRow(col("ok", plainLine, true), surf.bg, w), buttons };
}

export function renderPanelFocusBar(state: PanelState, width: number): string {
  const w = Math.max(1, Math.trunc(width));
  const title = t("  Panel activo");
  const hint = t("↑↓ Mover   Enter Plegar   a/z Todo   F3 Vista   Esc Volver");
  const line = fit(`${title} · ${hint}`, w);
  const theme = resolveTheme(state);
  if (state.theme.noColor) return line;
  const { bg, ink } = surfaceFor(state, theme);
  const mark = line.slice(0, title.length);
  return paintRow(`\x1b[1m${theme.ok}${mark}\x1b[0m${ink}${line.slice(mark.length)}\x1b[0m`, bg, w);
}

// Unifica visualmente los modales operativos (/gekko-policy, confirmaciones exec/egress, /gekko-kb)
// con la paleta de superficie de pi-b (Oscuro / Claro / Violeta / Sin color), sin alterar el texto.
export function styleOverlayBox(
  bodyLines: string[], width: number, prefs: AppearancePrefs = DEFAULT_APPEARANCE, noColorEnv = false,
): string[] {
  const w = Math.max(16, Math.trunc(width));
  const inner = Math.max(12, w - 2);
  const effTheme: AppearanceTheme = noColorEnv ? "Sin color" : prefs.theme;
  const dummyState: PanelState = {
    v: 1, ts: 0,
    theme: { appearance: appearanceToMode(effTheme), noColor: effTheme === "Sin color", roles: {} },
    cards: [], bar: { branch: "", mode: "DEFAULT", model: "", ctxPct: null, ctxWindow: null, auto: false, turn: 0, guard: "ON", scope: 0, shells: 0, lastBlock: "", workspace: null },
  };
  const theme = resolveTheme(dummyState);
  const surf = surfaceFor(dummyState, theme);
  const noCol = dummyState.theme.noColor;
  const col = (role: string, s: string, bold = false): string => {
    if (noCol) return s;
    const sgr = Object.hasOwn(theme, role) && ROLE_RE.test(theme[role]) ? theme[role] : "";
    return s && (sgr || bold) ? `${bold ? "\x1b[1m" : ""}${sgr}${s}\x1b[0m` : s;
  };
  const edge = col("border", "│");
  const top = paintRow(col("border", "┌" + "─".repeat(inner) + "┐"), surf.bg, w);
  const bottom = paintRow(col("border", "└" + "─".repeat(inner) + "┘"), surf.bg, w);
  const titleIdx = bodyLines.findIndex((l) => l.trim().length > 0);
  const lastIdx = (() => { for (let i = bodyLines.length - 1; i >= 0; i--) if (bodyLines[i].trim().length > 0) return i; return -1; })();
  const out: string[] = [top];
  for (let i = 0; i < bodyLines.length; i++) {
    const raw = stripControl(bodyLines[i]);
    const text = fit(raw, inner);
    const pad = " ".repeat(Math.max(0, inner - cells(text)));
    const full = text + pad;
    const trimmed = raw.trimStart();
    const isSel = /^\s*› /.test(raw);
    const isTitle = i === titleIdx;
    const isFooter = i === lastIdx && i > titleIdx;
    const isWarn = trimmed.startsWith("! ") || /no disponible|unavailable|incompatible/i.test(trimmed);
    const isSection = /^(vista|view|salida de red|network egress|ejecución|execution)\b/i.test(trimmed);
    const isNote = /^(tildar =|check =|lateral:|DoS:)/i.test(trimmed);
    const rowBg = isSel && surf.selBg ? surf.selBg : surf.bg;
    let content: string;
    if (isSel) content = col("accent", full, true);
    else if (isTitle) content = col("accent", full, true);
    else if (isFooter) content = col("ok", full, true);
    else if (isWarn) content = col("warn", full, false);
    else if (isSection) content = col("ok", full, true);
    else if (isNote) content = col("dim", full, false);
    else if (/^\s*\[x\] /.test(raw)) content = col("ok", full, false);
    else content = surf.ink ? `${surf.ink}${full}\x1b[0m` : full;
    const styledInner = rowBg ? rowBg + content.replace(/\x1b\[0m/g, `\x1b[0m${rowBg}`) + "\x1b[0m" : content;
    out.push(paintRow(edge + styledInner + edge, surf.bg, w));
  }
  out.push(bottom);
  return out;
}

// The three top-level views use the same cell insets, theme roles and frame.
export const OPERATOR_OVERLAY_WIDTH = 76;
type FrameTone = "accent" | "dim" | "ok" | "warn" | "danger" | "";
type FrameRule = "top" | "divider" | "bottom";

function overlayAppearance(prefs: AppearancePrefs, noColor: boolean, roles: RailTheme): Pick<PanelState, "theme"> {
  return { theme: { appearance: appearanceToMode(prefs.theme), noColor: noColor || prefs.theme === "Sin color", roles } };
}

function operatorFrame(state: Pick<PanelState, "theme">, width: number) {
  const inner = width - 4;
  const theme = resolveTheme(state);
  const surf = surfaceFor(state, theme);
  const color = (role: FrameTone | "border", text: string, bold = false): string => {
    if (state.theme.noColor) return text;
    const sgr = role ? theme[role] ?? "" : surf.ink;
    return sgr || bold ? `${bold ? "\x1b[1m" : ""}${sgr}${text}\x1b[0m` : text;
  };
  const edge = color("border", "│");
  const glyphs = { top: ["┌", "┐"], divider: ["├", "┤"], bottom: ["└", "┘"] };
  const rule = (kind: FrameRule) => {
    const [left, right] = glyphs[kind];
    return paintRow(color("border", left + "─".repeat(inner + 2) + right), surf.bg, width);
  };
  const row = (text: string, tone: FrameTone = "", bold = false, selected = false) => {
    const visible = fit(stripControl(text), inner);
    const padding = " ".repeat(inner - cells(visible));
    const content = color(tone, " " + visible + padding + " ", bold);
    const selection = selected && surf.selBg ? surf.selBg + content + "\x1b[0m" : content;
    return paintRow(edge + selection + edge, surf.bg, width);
  };
  const pair = (left: string, right: string, tone: FrameTone = "", bold = false, selected = false) => {
    const value = fit(stripControl(right), inner);
    const columns = left ? pairCells(inner, stripControl(left), value) : " ".repeat(inner - cells(value)) + value;
    return row(columns, tone, bold, selected);
  };
  const header = (title: string, status: string) => pair(`GEKKO  /  ${title}`, status, "accent", true);
  return { inner, rule, row, pair, header };
}

export function renderPolicyOverlay(
  content: string[], width: number, prefs: AppearancePrefs = DEFAULT_APPEARANCE, noColorEnv = false, roles: RailTheme = {},
): string[] {
  const w = Math.max(1, Math.trunc(width));
  if (w < 54) return [fit(t("Ampliá a 54 columnas · Esc para volver"), w)];
  const frame = operatorFrame(overlayAppearance(prefs, noColorEnv, roles), w);
  const body = content.slice(1, -1).map((line) => stripControl(line)).filter((line) => line.trim());
  const lines = [frame.rule("top"), frame.header(t("Política"), "Alt+P"), frame.rule("divider")];
  for (let at = 0; at < body.length; at++) {
    const raw = body[at];
    const text = raw.trimStart();
    const section = /^(salida de red|network egress) \(/.test(text) ? t("red en toolbox") : /^(ejecución|execution) \(/.test(text) ? t("ejecución") : "";
    if (section && body[at + 1]) {
      const choice = body[++at].trimStart();
      const selected = choice.startsWith("› ");
      const label = t("{section} (no es una autorización)", { section });
      const value = fit(choice, frame.inner - cells(label) - 2);
      const tone = selected ? "accent" : /no disponible|unavailable|incompatible/i.test(choice) ? "warn" : "ok";
      lines.push(frame.pair(label, value, tone, selected, selected));
      continue;
    }
    const selected = text.startsWith("› ");
    const heading = /^(vista|view) \(/.test(text);
    const tone = selected ? "accent" : /^! |no disponible|unavailable|incompatible/i.test(text) ? "warn"
      : heading || /^\[x\] /.test(text) ? "ok" : /^(tildar =|check =|lateral:|DoS:)/i.test(text) ? "dim" : "";
    const isOption = selected || /^(\[[ x]\]|↻) /.test(text);
    let display = text;
    if (text.startsWith("lateral:") && cells(text) > frame.inner) {
      const note = t("lateral: fuera de scope bloqueado · tildar omite la pregunta en scope");
      display = cells(note) <= frame.inner ? note : t("lateral: fuera de scope se bloquea siempre");
    }
    lines.push(frame.row(isOption ? ` ${display}` : display, tone, selected || heading, selected));
  }
  const shortcuts = content.at(-1)?.trim() ?? "";
  const footer = cells(shortcuts) <= frame.inner ? shortcuts : t("↑↓/j/k mover · espacio/Enter · c limpia · q/Esc");
  return [...lines, frame.rule("divider"), frame.row(footer, "ok", true), frame.rule("bottom")];
}

export function renderSummaryOverlay(
  state: PanelState, width: number, height: number, prefs: AppearancePrefs = state.prefs ?? DEFAULT_APPEARANCE,
): string[] {
  const w = Math.max(1, Math.trunc(width)), h = Math.trunc(height);
  if (w < 44 || h < 17) return [fit(t("Ampliá a 44 × 17 · Esc para volver"), w)];
  const { header, pair: rowLine, rule } = operatorFrame(state, w);
  const b = state.bar, ind = state.indicators;
  const scopeCard = state.cards.find((c) => c.id === "scope");
  const techCard = state.cards.find((c) => c.id === "tecnicas");
  const kbCard = state.cards.find((c) => c.id === "kb");
  const targetTxt = b.scope === 0 ? t("sin target") : (scopeCard?.rows[0]?.label ?? "—") + (b.scope > 1 ? ` (+${b.scope - 1})` : "");
  const execTxt = state.exec ? (state.exec.mode === "os" ? "os" : `toolbox · ${drawnWord(state.exec.state ?? "?")}`) : "—";
  const egressTxt = state.exec ? drawnWord(egressWord(state.exec) ?? "—") : "—";
  const kbTxt = kbCard ? drawnCard(kbCard).summary : t("0 leídos");
  const ctxTxt = b.ctxPct === null ? t("Sin datos") : `${b.ctxPct}%${b.ctxWindow ? ` / ${b.ctxWindow}` : ""}`;
  const vpnTxt = ind?.vpnIp ?? (ind?.vpnConfigured ? t("inactiva") : "no");
  const socksTxt = ind?.socks5 === "activo" ? `${t("activo")}${ind.socks5Port ? `:${ind.socks5Port}` : ""}` : drawnWord(ind?.socks5 ?? "—");
  return [
    rule("top"),
    header(t("Resumen operativo"), "Alt+R"),
    rule("divider"),
    rowLine(t("Guard / Modo"), `${drawnWord(b.guard)} · ${drawnWord(b.mode)}`, b.guard === "ON" ? "ok" : "danger"),
    rowLine("Workspace", b.workspace ?? t("sin workspace")),
    rowLine(t("Ejecución / Salida"), `${execTxt} · ${egressTxt}`),
    rowLine("Target / Scope", `${targetTxt} (${b.scope} hosts)`),
    rowLine("IP Toolbox / VPN", `${ind?.toolboxIp ?? "—"} · ${vpnTxt}`),
    rowLine(t("SOCKS5 / Motor PDF"), `${socksTxt} · ${drawnWord(ind?.pdf ?? "—")}`),
    rowLine(t("Técnicas"), techCard ? drawnCard(techCard).right : "—"),
    rowLine("Shells / KB", `${t("{n} abiertas", { n: b.shells })} · ${kbTxt}`),
    rowLine(t("Modelo / Contexto"), `${b.model || "—"} · ${ctxTxt}`, "ok"),
    rule("divider"),
    rowLine(t("Apariencia"), `${t(prefs.theme)} · ${t(prefs.position)} · ${t(prefs.width)}`, "dim"),
    rule("divider"),
    rowLine(t("Esc Volver"), t("Alt+P Política   F3 Preferencias"), "ok", true),
    rule("bottom"),
  ];
}

export type PrefsOverlayState = { selected: number; query: string; searching: boolean; reviewing: boolean };
export type PrefsHit = { y: number; x: number; end: number; kind: "search" | "field" | "choice" | "action"; key?: keyof AppearancePrefs; value?: string; action?: "save" | "back" | "review" };
const PREF_LABELS: Record<keyof AppearancePrefs, string> = {
  language: "Idioma / Language", theme: "Tema", position: "Posición del panel", width: "Ancho del panel",
  greeting: "Saludo", separator: "Separadores", footer: "Barra inferior",
  techniques: "Densidad", changes: "Tarjeta Cambios", tmuxStatus: "Barra tmux", sections: "Secciones",
};
const PREF_DESC: Record<keyof AppearancePrefs, string> = {
  language: "Español o inglés en la TUI. Reportes lo usa si no elegiste otro ahí.",
  theme: "Cambia los colores del panel, atajos y menús.",
  position: "Oculto deja el editor a todo lo ancho. F2 abre el panel.",
  width: "El editor conserva al menos 72 columnas.",
  greeting: "Muestra el subtítulo operativo y la barra de contexto.",
  separator: "Estilo de las líneas entre secciones del panel.",
  footer: "Ajusta el texto de los atajos al pie del editor.",
  techniques: "Compacto resume técnicas pasivas y ceros; Todas muestra cada fila.",
  changes: "Oculta quita la tarjeta CAMBIOS del panel (sigue en panel.json).",
  tmuxStatus: "Oculta la barra inferior de tmux en esta sesión de Pi.",
  sections: "Cajas encierra cada sección del panel en un marco redondeado.",
};
const normEs = (s: string): string => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
export function filterAppearanceFields(query: string): (keyof AppearancePrefs)[] {
  const q = normEs(query.trim());
  if (!q) return [...APPEARANCE_KEYS];
  return APPEARANCE_KEYS.filter((k) => {
    const choices = APPEARANCE_CHOICES[k] as readonly string[];
    return normEs([PREF_LABELS[k], ...choices, t(PREF_LABELS[k]), ...choices.map((v) => t(v))].join(" ")).includes(q);
  });
}
export function renderPreferencesOverlay(
  current: AppearancePrefs, draft: AppearancePrefs, uiState: PrefsOverlayState,
  width: number, height: number, visiblePanel: boolean, noColorEnv = false, roles: RailTheme = {},
): { lines: string[]; hits: PrefsHit[] } {
  const w = Math.max(1, Math.trunc(width)), h = Math.trunc(height);
  if (w < 46 || h < 16) return { lines: [fit(t("Ampliá a 46 × 16 · Esc para volver"), w)], hits: [] };
  const frame = operatorFrame(overlayAppearance(draft, noColorEnv, draft.theme === current.theme ? roles : {}), w);
  const { inner } = frame;
  const lines: string[] = [], hits: PrefsHit[] = [];
  const line = (role: FrameTone, text: string, bold = false, selected = false) =>
    lines.push(frame.row(text, role, bold, selected));
  const pending = APPEARANCE_KEYS.filter((k) => draft[k] !== current[k]);
  lines.push(frame.rule("top"));
  const count = pending.length === 1 ? t("1 cambio") : t("{n} cambios", { n: pending.length });
  lines.push(frame.header(uiState.reviewing ? t("Revisar cambios") : (inner < 54 ? t("Preferencias") : t("Preferencias de apariencia")), pending.length ? count : t("Sin cambios")));
  if (uiState.reviewing) {
    line("dim", t("Se guarda solo la apariencia (no cambia política ni scope)."));
    lines.push(frame.rule("divider"));
    for (const k of pending) line("", pairCells(inner, t(PREF_LABELS[k]), `${t(current[k])} → ${t(draft[k])}`, 2));
  } else {
    const visible = filterAppearanceFields(uiState.query);
    const search = uiState.searching ? `/  ${uiState.query}▌` : t("/  Buscar un ajuste…");
    hits.push({ y: lines.length, x: 2, end: 2 + cells(search), kind: "search" });
    line("ok", search);
    lines.push(frame.rule("divider"));
    if (!visible.length) line("", t("Sin resultados"));
    for (const [idx, key] of visible.entries()) {
      const active = idx === uiState.selected;
      const full = t(PREF_LABELS[key]), short = full.replace(t(" del panel"), "");
      const title = inner < 54 && short !== full ? short.charAt(0).toUpperCase() + short.slice(1) : full;
      const lbl = `${active ? "▸ " : "  "}${title}${pending.includes(key) && inner >= 54 ? " *" : ""}`;
      const vals: readonly string[] = key === "theme" && noColorEnv ? ["Sin color"] : APPEARANCE_CHOICES[key];
      const opts = vals.map((v) => (v === draft[key] ? `[${t(v)}]` : inner < 54 ? t(v) : ` ${t(v)} `));
      const joined = opts.join(" ");
      let x = inner + 2 - cells(joined);
      for (const [i, opt] of opts.entries()) {
        hits.push({ y: lines.length, x, end: x + cells(opt), kind: "choice", key, value: vals[i] });
        x += cells(opt) + 1;
      }
      hits.push({ y: lines.length, x: 2, end: 2 + Math.min(cells(lbl), inner - cells(joined) - 2), kind: "field", key });
      line(active ? "accent" : "", pairCells(inner, lbl, joined, 2), active, active);
    }
    const key = visible[uiState.selected];
    const hidden = draft.position === "Oculto" ? t("Panel oculto. Elegí un lado para verlo.") : t("Lateral desde 140 cols. F2 abre el panel en overlay.");
    const desc = (key === "position" || key === "width") && !visiblePanel ? hidden
      : key === "theme" && noColorEnv ? t("NO_COLOR activo en esta terminal.")
      : (key ? t(PREF_DESC[key]) : t("Esc limpia la búsqueda."));
    line("dim", desc);
  }
  lines.push(frame.rule("divider"));
  const actions: Array<[string, "save" | "back" | "review"]> = [
    [t("Enter Guardar"), "save"],
    [uiState.reviewing ? t("Esc Volver") : uiState.searching ? t("Esc Limpiar") : t("Esc Cancelar"), "back"],
  ];
  if (pending.length && !uiState.reviewing && !uiState.searching) actions.unshift([t("R Revisar"), "review"]);
  const footer = actions.map(([label]) => label).join("   ");
  let ax = inner + 2 - cells(footer);
  for (const [label, act] of actions) {
    hits.push({ y: lines.length, x: ax, end: ax + cells(label), kind: "action", action: act });
    ax += cells(label) + 3;
  }
  lines.push(frame.pair(uiState.reviewing || inner < 62 ? "" : t("↑↓ Elegir  ←→ Cambiar"), footer, "ok", true));
  lines.push(frame.rule("bottom"));
  return { lines: lines.slice(0, h), hits: hits.filter((ht) => ht.y < h) };
}
