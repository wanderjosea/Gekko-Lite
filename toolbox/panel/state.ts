// Contrato del estado publicado en panel.json (spec 008).
import {
  APPEARANCE_CHOICES, APPEARANCE_KEYS, DEFAULT_APPEARANCE, type AppearancePrefs, type AppearanceSeparator,
  type AppearanceTheme, type AppearanceWidth, parseAppearancePrefs, validateAppearancePrefs,
} from "./appearance-schema.ts";
import { canOfferAggressive } from "./audit.ts";
import { EXEC_STATES, type EgressMode, type ExecState, plain, techniqueBoard } from "./exec-mode.ts";
import { KB_SYM, kbFiles, kbSummary } from "./kb.ts";
import type { PanelRuntime } from "./runtime.ts";
import { type ExecMode, validPlace } from "./shells.ts";
import { redactSummary, stripControl } from "./text.ts";

// The guard publishes this JSON; the sidebar treats the file as HOSTILE data (parsePanelState).
// Every string is stripControl'd at publish; render re-sanitizes (T2). Roles are ESC sequences, so
// they are validated against ROLE_RE instead of stripped.
export const PANEL_VERSION = 1;
export const ROLE_RE = /^\x1b\[(39|38;2;\d{1,3};\d{1,3};\d{1,3}|38;5;\d{1,3}|[39][0-7])m$/;
// Fixed ids = fixed keys 1-8 (HALLAZGOS keeps slot 5 whether or not it is drawn).
export const CARD_IDS = ["guard", "scope", "tecnicas", "shells", "hallazgos", "kb", "sesion", "cambios"] as const;
export type PanelRow = { glyph: string; role: string; label: string; value: string };
export type PanelCard = { id: string; title: string; right: string; summary: string; rows: PanelRow[]; pinned: boolean };
export type PanelBar = {
  branch: string; mode: string; model: string; ctxPct: number | null; ctxWindow: number | null;
  auto: boolean; turn: number; guard: string; scope: number; shells: number; lastBlock: string;
  workspace: string | null; // nombre ya saneado y de ≤31 caracteres; null = sin workspace
};
export {
  APPEARANCE_CHOICES, APPEARANCE_KEYS, DEFAULT_APPEARANCE, type AppearanceChanges, type AppearanceFooter,
  type AppearanceGreeting, type AppearancePosition, type AppearancePrefs, type AppearanceSections, type AppearanceSeparator,
  type AppearanceTechniques, type AppearanceTheme, type AppearanceTmuxStatus, type AppearanceWidth, parseAppearancePrefs,
  validateAppearancePrefs,
} from "./appearance-schema.ts";
export function mergeAppearancePrefs(base: AppearancePrefs, next: AppearancePrefs, original?: AppearancePrefs): AppearancePrefs {
  const out = { ...base };
  for (const k of APPEARANCE_KEYS) {
    if (!original || next[k] !== original[k]) (out as Record<string, string>)[k] = next[k];
  }
  return out;
}
export function appearanceToMode(theme: AppearanceTheme): "dark" | "light" | "violet" {
  return theme === "Claro" ? "light" : theme === "Violeta" ? "violet" : "dark";
}
export function separatorGlyph(style: AppearanceSeparator | undefined): string {
  return style === "Puntos" ? "·" : style === "Espacio" ? " " : "─";
}
// Ancho del panel lateral en columnas según el preset de apariencia (deja ≥72 columnas al editor).
export function dockWidthForPreset(cols: number, preset: AppearanceWidth, minCols = 140): number {
  if (!Number.isFinite(cols) || cols < minCols) return 0;
  const wide = Math.min(48, Math.max(36, cols - 73));
  const normal = Math.min(wide, 42, Math.max(36, Math.round(cols * 0.25)));
  const narrow = Math.min(34, Math.max(30, normal - 4));
  return preset === "Estrecho" ? narrow : preset === "Amplio" ? wide : normal;
}

export const TELEGRAM_STATES = ["activo", "desactivado", "sin configurar", "caído"] as const;
export type TelegramState = typeof TELEGRAM_STATES[number];
export const isTelegramState = (value: unknown): value is TelegramState => typeof value === "string" && (TELEGRAM_STATES as readonly string[]).includes(value);
export type PanelIndicators = {
  toolboxIp?: string | null;
  vpnIp?: string | null;
  vpnConfigured?: boolean;
  socks5?: "activo" | "inactivo" | null;
  socks5Port?: number | null;
  operatorBridge?: boolean;
  telegram?: TelegramState;
  pdf?: "listo" | "no instalado" | "sin podman" | null;
};
const IPV4_TXT_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const validIpv4Text = (v: unknown): string | null => (typeof v === "string" && IPV4_TXT_RE.test(v) ? v : null);
const VPN_DEV_RE = /^(?:tun|tap|wg)\d*$/i;
export function ipv4IntToStr(ip: number): string {
  return `${(ip >>> 24) & 255}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
}
// Extrae IP interna de toolbox (interfaz no-lo, no-VPN) e IP de VPN (tun*/wg*/tap*) desde parseIpAddr().
export function extractContainerNetIps(addrs: Array<{ dev: string | null; ip: number }>): { toolboxIp: string | null; vpnIp: string | null } {
  let toolboxIp: string | null = null, vpnIp: string | null = null;
  for (const a of addrs) {
    const dev = a.dev ?? "";
    if (dev === "lo" || ((a.ip >>> 24) & 255) === 127) continue;
    const ip = ipv4IntToStr(a.ip);
    if (VPN_DEV_RE.test(dev)) { if (!vpnIp) vpnIp = ip; }
    else if (!toolboxIp) toolboxIp = ip;
  }
  return { toolboxIp, vpnIp };
}

export type PanelState = {
  v: 1; ts: number;
  theme: { appearance: "dark" | "light" | "violet"; noColor: boolean; roles: Record<string, string> };
  cards: PanelCard[]; bar: PanelBar;
  exec?: { mode: ExecMode; state: ExecState | null; reason: string; egress?: EgressMode }; // spec 014 + 052; ausente = sin fila ni segmento
  prefs?: AppearancePrefs;
  indicators?: PanelIndicators;
};

// Ledger statuses = STATUSES in .claude/tools/findings.py; anything else (or a bad line) → otros.
export const FINDING_STATUSES = ["hypothesis", "triaged", "confirmed", "needs_validation", "refuted", "remediated"] as const;
export type FindingCounts = Record<(typeof FINDING_STATUSES)[number] | "otros", number>;
export type FindingSummary = { state: "ready" | "partial"; counts: FindingCounts } | { state: "unavailable" };

export function parseFindingSummary(raw: string): FindingSummary {
  const unavailable = { state: "unavailable" } as const;
  let value: { state?: unknown; counts?: Record<string, unknown> } | null;
  try { value = JSON.parse(raw); } catch { return unavailable; }
  if (!value || (value.state !== "ready" && value.state !== "partial") || !value.counts) return unavailable;
  const entries: [string, number][] = [];
  for (const key of [...FINDING_STATUSES, "otros"]) {
    const count = value.counts[key];
    if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) return unavailable;
    entries.push([key, count]);
  }
  return { state: value.state, counts: Object.fromEntries(entries) as FindingCounts };
}
// Integers only (AC18): never an id, title, target, evidence or path leaves this function.
export function countFindings(jsonl: string): FindingCounts {
  const c: FindingCounts = { hypothesis: 0, triaged: 0, confirmed: 0, needs_validation: 0, refuted: 0, remediated: 0, otros: 0 };
  for (const line of jsonl.split("\n")) {
    if (!line.trim()) continue;
    let st: unknown;
    try { st = (JSON.parse(line) as { status?: unknown } | null)?.status; } catch { c.otros++; continue; }
    const k = (FINDING_STATUSES as readonly unknown[]).includes(st) ? (st as (typeof FINDING_STATUSES)[number]) : "otros";
    c[k]++;
  }
  return c;
}

export type PanelExtras = {
  theme?: { appearance?: string; noColor?: boolean; roles?: Record<string, unknown> };
  findings?: FindingCounts | null;                  // null/undefined = no ledger source → no card
  findingState?: FindingSummary["state"];
  git?: { files: number; add: number; del: number } | null;
  workspace?: string | null;                        // null/vacío = sin workspace
  reportUrl?: string | null;                        // URL base del visor de informes (spec 012); inválida/ausente = sin fila
  execMode?: string | null;                         // os o toolbox. pending muestra el aviso sin publicar exec.
  egressCount?: number | null;                      // spec 030: entradas del scope que están en el filtro de salida; ausente = «?»
  egressMode?: string | null;                       // spec 052: modo de salida de la toolbox (`scope` | `internet`); ausente = comportamiento 030
  prefs?: AppearancePrefs | null;                   // preferencias de apariencia separadas de la vista de trabajo
  indicators?: PanelIndicators | null;              // indicadores operativos (IP toolbox, IP VPN, SOCKS5, PDF)
  branch?: string; model?: string; ctxPct?: number | null; ctxWindow?: number | null; auto?: boolean;
};
const san = (v: unknown): string => stripControl(String(v ?? ""));
const int = (v: unknown): number => (Number.isFinite(v) ? Math.max(0, Math.trunc(v as number)) : 0);
const intOrNull = (v: unknown): number | null => (Number.isFinite(v) ? Math.max(0, Math.trunc(v as number)) : null);
// Las filas llevan texto libre (último bloqueo, host de scope, nombre de shell, target de una autorización): van REDACTADAS, como
// la vista de detalle que el sidebar dibujaba antes. No dentro de `san`: taparía un modelo o una rama de 32+ caracteres en la barra.
const row = (glyph: string, role: string, label: unknown, value: unknown = ""): PanelRow =>
  ({ glyph, role, label: redactSummary(String(label ?? "")), value: redactSummary(String(value ?? "")) });
// 31 = tope del nombre de workspace: `redactSummary` taparía una corrida de 32+ caracteres en las filas.
const WORKSPACE_MAX = 31;
// Sólo `http://127.0.0.1:<puerto>/` exacto: la URL llega de una variable de entorno y se dibuja en el rail.
export function validReportUrl(v: unknown): string | null {
  if (typeof v !== "string" || !/^http:\/\/127\.0\.0\.1:\d{1,5}\/$/.test(v)) return null;
  const port = Number(/:(\d+)\//.exec(v)![1]);
  return port >= 1 && port <= 65535 ? v : null;
}
const SYM_ROLE: Record<string, string> = { "✓": "ok", "?": "warn", "✗": "danger" };

// Dónde vive la shell, para su fila: `os` (o ausente, entradas viejas) no agrega nada; un lugar mal formado se ve como `?`.
const shellPlaceText = (place: unknown): string => (place === undefined ? "" : validPlace(place)?.mode === "os" ? "" : validPlace(place)?.mode === "toolbox" ? " · toolbox" : " · lugar ?");

// Una fila por técnica, con su nombre: ✓, después ✗, después las "?" (el guard pregunta). D7 las plegaba en una fila
// `? N preguntan`; el operador lo revirtió el 2026-11-15: con tope 10 entran las nueve y se ven todas.
function techniqueCard(board: string[]): [string, string, PanelRow[]] {
  const t = board.map((l) => l.trim()), by = (g: string) => t.filter((x) => x.charAt(0) === g).map((x) => x.slice(1).trim());
  const permit = by("✓"), ask = by("?"), block = by("✗");
  const right = `${permit.length} auto · ${ask.length} preguntan${block.length ? ` · ${block.length} bloq` : ""}`;
  const summary = permit.length ? `✓ ${permit.map((x) => x.split(" ")[0]).join(", ")}` : `0 auto · ${ask.length} preguntan`;
  return [right, summary, [...permit.map((x) => row("✓", "ok", x)), ...block.map((x) => row("✗", "danger", x)), ...ask.map((x) => row("?", "warn", x))]];
}

// Modo + estado + motivo para el rail y la barra. En toolbox un estado ausente o ajeno, o un egressMode inválido, se publica `caída`.
function execView(rt: PanelRuntime, mode: unknown, egressMode?: unknown): PanelState["exec"] | undefined {
  if (mode === "os") return { mode, state: null, reason: rt.skipContainment ? "SIN CONTENCIÓN / host" : "" };
  if (mode !== "toolbox") return undefined;
  const st = rt.exec?.state, known = EXEC_STATES.includes(st as string);
  const badEgress = egressMode !== undefined && egressMode !== null && egressMode !== "scope" && egressMode !== "internet";
  const egress: EgressMode | undefined = egressMode === "scope" || egressMode === "internet" ? egressMode : undefined;
  if (badEgress) return { mode, state: "caída", reason: "GEKKO_EGRESS inválido" };
  return { mode, state: known ? (st as ExecState) : "caída", reason: known ? plain(rt.exec?.reason) : "estado sin determinar", ...(egress ? { egress } : {}) };
}
// Spec 030 + 052: en toolbox el operador ve el estado de la salida. `lista` implica filtro cargado y lateral en marcha;
// en `internet` avisa `internet` (nunca `filtrada`); en `caída` dice `sin confirmar`. En `levantando` y `os` no hay fila.
export const egressWord = (e: NonNullable<PanelState["exec"]>): "filtrada" | "internet" | "sin confirmar" | null =>
  (e.mode !== "toolbox" || e.state === "levantando" ? null : e.state !== "lista" ? "sin confirmar" : e.egress === "internet" ? "internet" : "filtrada");
const execText = (e: NonNullable<PanelState["exec"]>): string => (e.mode === "os" ? (e.reason ? e.reason : "os") : `toolbox · ${e.state ?? "?"}${e.state === "caída" && e.reason ? ` · ${e.reason}` : ""}`);

export function buildPanelState(rt: PanelRuntime, x: PanelExtras, now: number): PanelState {
  const open = rt.shells.shells.filter((s) => s.state === "open").length;
  const unk = rt.shells.shells.filter((s) => s.state === "unknown" || s.state === "error" || s.state === "stale").length;
  const kb = kbSummary(rt.kb);
  const gOk = canOfferAggressive(rt.guard);
  const guardWord = !rt.guard.present ? "AUSENTE" : !rt.guard.ok ? "FALLÓ" : "ON";
  const workspace = san(x.workspace).trim().slice(0, WORKSPACE_MAX).trim() || null; // sólo espacios = sin workspace (nunca un indicador en blanco)
  const mode = rt.mode.effective === "aggressive" ? "AGRESIVO" : "DEFAULT";
  const exec = execView(rt, x.execMode, x.egressMode);
  const card = (id: string, title: string, right: string, summary: string, rows: PanelRow[], pinned = false): PanelCard =>
    ({ id, title, right: san(right), summary: san(summary), rows, pinned });
  const ind = x.indicators ?? null;
  const targetVal = rt.scope.length === 0 ? "sin target" : rt.scope.length === 1 ? rt.scope[0] : `${rt.scope[0]} (+${rt.scope.length - 1})`;
  const indGuardRows: PanelRow[] = [];
  if (ind) {
    indGuardRows.push(row(rt.scope.length ? "▸" : "·", rt.scope.length ? "accent" : "dim", "target", targetVal));
    if (exec?.mode === "toolbox") {
      const tbIp = validIpv4Text(ind.toolboxIp);
      indGuardRows.push(row(tbIp ? "●" : "·", tbIp ? "ok" : "dim", "ip toolbox", tbIp ?? (exec.state === "lista" ? "sin datos" : "—")));
      const vpnIp = validIpv4Text(ind.vpnIp);
      const vpnTxt = vpnIp ? vpnIp : ind.vpnConfigured ? "inactiva" : "no";
      indGuardRows.push(row(vpnIp ? "●" : ind.vpnConfigured ? "?" : "·", vpnIp ? "ok" : ind.vpnConfigured ? "warn" : "dim", "ip vpn", vpnTxt));
    }
    if (ind.socks5 === "activo" || ind.socks5 === "inactivo") {
      const port = Number.isInteger(ind.socks5Port) && ind.socks5Port! > 0 && ind.socks5Port! <= 65535 ? `:${ind.socks5Port}` : "";
      indGuardRows.push(row(ind.socks5 === "activo" ? "●" : "·", ind.socks5 === "activo" ? "ok" : "dim", "socks5", ind.socks5 === "activo" ? `activo${port}` : "inactivo"));
    }
    if (isTelegramState(ind.telegram)) {
      const role = ind.telegram === "activo" ? "ok" : ind.telegram === "caído" ? "danger" : ind.telegram === "sin configurar" ? "warn" : "dim";
      const glyph = ind.telegram === "activo" ? "●" : ind.telegram === "caído" ? "✗" : ind.telegram === "sin configurar" ? "?" : "·";
      indGuardRows.push(row(glyph, role, "telegram", ind.telegram));
    }
  }
  const pdfVal = ind?.pdf === "listo" || ind?.pdf === "no instalado" || ind?.pdf === "sin podman" ? ind.pdf : null;
  const cards: PanelCard[] = [
    card("guard", "GUARD", guardWord, `guard ${guardWord} · ${mode}`, [
      row(gOk ? "●" : "✗", gOk ? "ok" : "danger", "guard", guardWord),
      row("▸", "accent", "modo", mode + (rt.mode.pending ? " (pendiente)" : "") + (rt.mode.error ? " (error)" : "")),
      row(rt.destructive ? "!" : "·", rt.destructive ? "warn" : "dim", "destructivo", rt.destructive ? "ON" : "OFF"),
      row(rt.subagents ? "!" : "·", rt.subagents ? "warn" : "dim", "subagentes", rt.subagents === "files" ? "sólo archivos" : rt.subagents ? "permitidos, SIN guard" : "tools bloqueadas"),
      ...(x.execMode === "pending" ? [row("·", "warn", "ejecución", "pendiente · Alt+W")] : []),
      ...(exec ? [row(exec.state === "caída" ? "✗" : exec.state === "levantando" ? "?" : "▸", exec.state === "caída" ? "danger" : exec.state === "levantando" ? "warn" : "accent", "ejecución", execText(exec))] : []),
      ...(exec && egressWord(exec) ? [
        exec.state !== "lista"
          ? row("✗", "danger", "salida", "sin confirmar")
          : exec.egress === "internet"
            ? row("!", "warn", "salida", "internet (LAN bloq.)")
            : row("▸", "accent", "salida", `filtrada · ${Number.isInteger(x.egressCount) && x.egressCount! >= 0 ? x.egressCount : "?"} en scope`),
      ] : []),
      ...indGuardRows,
      row("·", "dim", "último bloqueo", rt.lastBlock ?? "—"),
    ], true), // GUARD never yields (AC3)
    card("scope", "SCOPE", String(rt.scope.length), `${rt.scope.length} hosts`,
      rt.scope.length ? rt.scope.map((h) => row("·", "dim", h)) : [row("✗", "warn", "fail-closed (vacío)")]),
    card("tecnicas", "TÉCNICAS", ...techniqueCard(techniqueBoard(rt.mode.effective, rt.auth, now))),
    card("shells", "SHELLS", `${open}`, `${open} abiertas${unk ? ` · ${unk} ?` : ""}`,
      rt.shells.shells.map((s) => row(s.state === "open" ? "●" : "○", s.state === "open" ? "ok" : "warn", s.name, s.state + shellPlaceText(s.place)))),
  ];
  if (x.findingState === "unavailable") {
    cards.push(card("hallazgos", "HALLAZGOS", "indisponible", "sin recuento",
      [row("?", "warn", "no se pudo consultar el registro")]));
  } else if (x.findings) {
    const f = x.findings, reportUrl = validReportUrl(x.reportUrl);
    cards.push(card("hallazgos", "HALLAZGOS", `${f.confirmed}/${FINDING_STATUSES.reduce((n, k) => n + f[k], 0) + f.otros} confirmados`,
      `✓ ${f.confirmed}  ? ${f.hypothesis + f.triaged + f.needs_validation + f.otros}  ✗ ${f.refuted}${f.remediated ? ` remediados ${f.remediated}` : ""}`, [
        row("✓", "ok", "confirmado", int(f.confirmed)), row("?", "warn", "hipótesis", int(f.hypothesis)),
        row("?", "warn", "triaged", int(f.triaged)), row("?", "warn", "por validar", int(f.needs_validation)),
        row("✗", "danger", "refutado", int(f.refuted)), row("✓", "ok", "remediado", int(f.remediated)), row("?", "dim", "otros", int(f.otros)),
        ...(x.findingState === "partial" ? [row("?", "warn", "lectura parcial", "filas incompatibles")] : []),
        ...(reportUrl ? [row("▸", "accent", "visor", reportUrl)] : []),
      ]));
  }
  const kbEntries = kbFiles(rt.kb);
  cards.push(
    card("kb", "KB", `${kb.uniqueFilesRead}`, `${kb.uniqueFilesRead} leídos · ${kb.totalQueries} consultas`, [
      row("·", "dim", "archivos leídos", kb.uniqueFilesRead),
      row("·", "dim", "consultas", kb.totalQueries),
      ...kbEntries.slice(0, 4).map((f) => row(KB_SYM[f.type], f.type === "read" ? "ok" : f.type === "error" ? "danger" : "dim", f.path.replace(/^kb\//, ""), `×${f.n}`)),
    ]),
    card("sesion", "SESIÓN", `turno ${rt.turns}`, `${workspace ?? "sin workspace"} · turno ${rt.turns}`, [
      workspace ? row("▸", "accent", "workspace", workspace) : row("·", "dim", "sin workspace"),
      ...(pdfVal ? [row(pdfVal === "listo" ? "✓" : "?", pdfVal === "listo" ? "ok" : "warn", "motor pdf", pdfVal)] : []),
      row("✓", "ok", "herramientas ok", int(rt.counts?.ok)), row("✗", "warn", "bloqueadas", int(rt.counts?.blocked)),
      row("✗", "danger", "con error", int(rt.counts?.error))]),
    card("cambios", "CAMBIOS", x.git ? `${x.git.files} arch` : "", x.git ? `${x.git.files} arch +${x.git.add} -${x.git.del}` : "—",
      x.git ? [row("·", "dim", "archivos", int(x.git.files)), row("+", "ok", "añadidas", int(x.git.add)), row("-", "danger", "borradas", int(x.git.del))] : []),
  );
  const roles: Record<string, string> = {};
  for (const [k, v] of Object.entries(x.theme?.roles ?? {})) if (typeof v === "string" && ROLE_RE.test(v)) roles[san(k)] = v;
  const prefs = x.prefs ? validateAppearancePrefs(x.prefs) : null;
  const noColor = x.theme?.noColor === true || prefs?.theme === "Sin color";
  const appearance: "dark" | "light" | "violet" = prefs ? appearanceToMode(prefs.theme)
    : x.theme?.appearance === "light" ? "light" : x.theme?.appearance === "violet" ? "violet" : "dark";
  const cleanInd: PanelIndicators | undefined = ind ? {
    ...(ind.toolboxIp !== undefined ? { toolboxIp: validIpv4Text(ind.toolboxIp) } : {}),
    ...(ind.vpnIp !== undefined ? { vpnIp: validIpv4Text(ind.vpnIp) } : {}),
    ...(typeof ind.vpnConfigured === "boolean" ? { vpnConfigured: ind.vpnConfigured } : {}),
    ...(ind.socks5 === "activo" || ind.socks5 === "inactivo" || ind.socks5 === null ? { socks5: ind.socks5 } : {}),
    ...(Number.isInteger(ind.socks5Port) && ind.socks5Port! > 0 && ind.socks5Port! <= 65535 ? { socks5Port: ind.socks5Port } : {}),
    ...(typeof ind.operatorBridge === "boolean" ? { operatorBridge: ind.operatorBridge } : {}),
    ...(isTelegramState(ind.telegram) ? { telegram: ind.telegram } : {}),
    ...(pdfVal ? { pdf: pdfVal } : {}),
  } : undefined;
  return {
    v: PANEL_VERSION, ts: now,
    theme: { appearance, noColor, roles },
    cards,
    bar: {
      branch: san(x.branch), mode, model: san(x.model), ctxPct: intOrNull(x.ctxPct), ctxWindow: intOrNull(x.ctxWindow),
      auto: x.auto === true, turn: int(rt.turns), guard: guardWord, scope: rt.scope.length, shells: open,
      lastBlock: redactSummary(rt.lastBlock ?? ""), workspace,
    },
    ...(exec ? { exec } : {}),
    ...(prefs ? { prefs } : {}),
    ...(cleanInd ? { indicators: cleanInd } : {}),
  };
}

// Strict shape check; nothing is repaired. Unknown version or malformed → reject, the caller keeps its last good frame.
// A label that reads as the guard row once drawn: `guard` after any non-letter prefix, any case.
export const GUARD_LIKE = /^[^\p{L}\p{N}]*guard(?![\p{L}\p{N}])/iu;
export function parsePanelState(text: string): { ok: true; state: PanelState } | { ok: false; reason: string } {
  let j: any;
  try { j = JSON.parse(text); } catch { return { ok: false, reason: "JSON inválido" }; }
  const isObj = (o: unknown): o is Record<string, any> => typeof o === "object" && o !== null && !Array.isArray(o);
  const str = (o: unknown): boolean => typeof o === "string";
  if (!isObj(j)) return { ok: false, reason: "no es un objeto" };
  if (j.v !== PANEL_VERSION) return { ok: false, reason: `versión desconocida: ${san(j.v)}` };
  if (typeof j.ts !== "number" || !Number.isFinite(j.ts)) return { ok: false, reason: "ts inválido" };
  const t = j.theme;
  if (!isObj(t) || (t.appearance !== "dark" && t.appearance !== "light" && t.appearance !== "violet") || typeof t.noColor !== "boolean" || !isObj(t.roles) || !Object.values(t.roles).every(str))
    return { ok: false, reason: "theme inválido" };
  if (!Array.isArray(j.cards) || !j.cards.every((c: any) => isObj(c) && str(c.id) && str(c.title) && str(c.right) && str(c.summary) && typeof c.pinned === "boolean"
    && Array.isArray(c.rows) && c.rows.every((r: any) => isObj(r) && str(r.glyph) && str(r.role) && str(r.label) && str(r.value))))
    return { ok: false, reason: "cards inválidas" };
  const b = j.bar;
  if (!isObj(b) || !["branch", "mode", "model", "guard", "lastBlock"].every((k) => str(b[k])) || !["turn", "scope", "shells"].every((k) => Number.isFinite(b[k]))
    || ![b.ctxPct, b.ctxWindow].every((n) => n === null || Number.isFinite(n)) || typeof b.auto !== "boolean")
    return { ok: false, reason: "bar inválida" };
  // GAP-68: one GUARD card, first, pinned, and its header and row agree with the bar. A rewrite that keeps
  // the three consistent still validates: the file is a mirror, nothing authenticates its writer.
  const g = j.cards[0], gRows = g?.rows.filter((r: any) => GUARD_LIKE.test(stripControl(r.label))); // as drawn, not raw
  if (!["ON", "FALLÓ", "AUSENTE"].includes(b.guard) || g?.id !== "guard" || !g.pinned || j.cards.filter((c: any) => c.id === "guard").length !== 1
    || g.right !== b.guard || gRows.length !== 1 || gRows[0].label !== "guard" || gRows[0].value !== b.guard)
    return { ok: false, reason: "guard incoherente" };
  const e = j.exec;
  if (e !== undefined && (!isObj(e) || (e.mode !== "os" && e.mode !== "toolbox") || !(e.state === null || EXEC_STATES.includes(e.state)) || !str(e.reason)
    || (e.mode === "os") !== (e.state === null)
    || (e.egress !== undefined && (e.mode !== "toolbox" || (e.egress !== "scope" && e.egress !== "internet")))))
    return { ok: false, reason: "exec inválido" };
  if (b.workspace === undefined) b.workspace = null;
  else if (b.workspace !== null && !str(b.workspace)) return { ok: false, reason: "bar inválida" };
  if (j.prefs !== undefined && !validateAppearancePrefs(j.prefs)) return { ok: false, reason: "prefs inválidas" };
  if (j.indicators !== undefined) {
    const ind = j.indicators;
    if (!isObj(ind)) return { ok: false, reason: "indicators inválido" };
    if (ind.toolboxIp !== undefined && ind.toolboxIp !== null && !validIpv4Text(ind.toolboxIp)) return { ok: false, reason: "indicators inválido" };
    if (ind.vpnIp !== undefined && ind.vpnIp !== null && !validIpv4Text(ind.vpnIp)) return { ok: false, reason: "indicators inválido" };
    if (ind.vpnConfigured !== undefined && typeof ind.vpnConfigured !== "boolean") return { ok: false, reason: "indicators inválido" };
    if (ind.socks5 !== undefined && ind.socks5 !== null && ind.socks5 !== "activo" && ind.socks5 !== "inactivo") return { ok: false, reason: "indicators inválido" };
    if (ind.socks5Port !== undefined && ind.socks5Port !== null && !(Number.isInteger(ind.socks5Port) && ind.socks5Port > 0 && ind.socks5Port <= 65535)) return { ok: false, reason: "indicators inválido" };
    if (ind.operatorBridge !== undefined && typeof ind.operatorBridge !== "boolean") return { ok: false, reason: "indicators inválido" };
    if (ind.telegram !== undefined && !isTelegramState(ind.telegram)) return { ok: false, reason: "indicators inválido" };
    if (ind.pdf !== undefined && ind.pdf !== null && ind.pdf !== "listo" && ind.pdf !== "no instalado" && ind.pdf !== "sin podman") return { ok: false, reason: "indicators inválido" };
  }
  return { ok: true, state: j as PanelState };
}
