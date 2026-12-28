/**
 * gekko-guard — governance model-facing para el agente Pi, como hook de tools.
 *
 * Dos garantías que NO dependen de que el modelo obedezca (corren en cada tool-call,
 * el modelo no las puede saltear):
 *   tool_call   → BROKER (pipeline ordenado, deny-wins, fail-closed):
 *                   1. clases prohibidas (DoS) — sin override, ninguna autorización lo habilita.
 *                   2. acciones destructivas (outage/pérdida de datos) — bloqueadas salvo
 *                      GEKKO_ALLOW_DESTRUCTIVE=1 (la "aprobación escrita" de engagement-authorization §3).
 *                   3. scope allowlist — IPv4 o rango (CIDR / a-b / *) del comando fuera de scope → bloqueo.
 *                   4. límites de sesión — loop-guard (llamadas idénticas) + caps de calls/tokens.
 *   tool_result → FIREWALL: sanitiza+envuelve la salida del target antes de que el
 *                 modelo la vea; toda lectura de archivo (read/grep/find) va cercada, salvo un `read` de
 *                 una entrada de KB verificada por huella (spec 020), que sale como playbook del equipo. (mirror de .claude/tools/sanitize_target_content.py)
 *                 NO escanea secretos/PII: en red-team eso es loot — su lugar es el audit layer.
 *
 * Config (env): GEKKO_ALLOW_DESTRUCTIVE (off) · GEKKO_ALLOW_SUBAGENTS (off: los subagentes corren sin guard) ·
 *               GEKKO_ALLOW_SELF_EDIT (off: el modelo no escribe en el arnés) · (los tres: del entorno del lanzador, leídos una vez) · GEKKO_MAX_REPEAT (3, loop-guard; 0=off) ·
 *               GEKKO_MAX_CALLS (0=off) · GEKKO_MAX_TOKENS (0=off) ·
 *               GEKKO_KB_MANIFEST + GEKKO_KB_MANIFEST_SHA256 (manifiesto de KB y su sello; sin las dos, off) ·
 *               GEKKO_KB_FENCE=1 (apaga la lectura verificada: todo cercado como siempre).
 * NO implementado acá: compactación de contexto — pi es dueño del historial y reescribirlo
 *   arriesga partir pares tool-call/result (HTTP 400); es trabajo del runtime, no del hook.
 *
 * Las reglas puras viven en guard/*.ts; acá quedan el estado, los hooks de Pi y el cambio de modo en vivo, y se reexporta todo.
 *
 * Cargar:  pi -e gekko-guard.ts ...
 * Scope:   GEKKO_SCOPE (default ./scope.txt). Una línea por host/IP/CIDR in-scope;
 *          '#' comenta. Sin archivo → fail-closed (toda IP foránea se bloquea).
 *
 * NO es boundary de contención (corre en el proceso de Pi); eso lo da el contenedor
 * + su filtro de salida, que en modo toolbox arma Gekko (spec 030: gekko-tb-<ws> sale
 * sólo por la red de gekko-net-<ws>, que niega todo salvo scope.txt). En modo os no hay
 * filtro. La corroboración del ledger es aparte (findings.py).
 *
 * shortcut: el "target" se extrae del string del comando por regex de IPv4; es una red
 *   para modelo-cooperativo + inyección, no para un modelo que ofusca IPs — el filtro
 *   de salida del contenedor es el backstop duro (modo toolbox). Hostnames NO se gatean
 *   acá (un 'file.tar.gz' es indistinguible de un dominio en un comando) → los cubre ese filtro.
 */
// Panel = pure, Pi-free control/observability logic (spec 001). The guard is BOTH its authority
// (owns mode state + runs the mode-dependent admission stage, plan §2/§3) and its Pi-facing host:
// it renders the native panel (widget + /gekko-mode + /gekko-panel + Alt+G) through the Pi 1.5.0
// ExtensionAPI. State lives in the shared `runtime` singleton so shell-session publishes verified
// shells into the same view. Every visible string is a tested pure projection, never hand-built.
import { emitNotifyEvent, ensureNotifier, probeNotifier } from "../gekko-notify.ts";
import {
  APPEARANCE_CHOICES, APPEARANCE_KEYS, type AliveResult, type AppearancePrefs, BRUTEFORCE_DENY, CONTAINER_ID_RE, type ChangeClass,
  DEFAULT_APPEARANCE, type EgressConfirmInput, type ExecAction, type ExecConfirmInput, type ExecInput, type ExecMode, type FindingSummary,
  type Mode, OPERATOR_OVERLAY_WIDTH, POLICY_TECHNIQUES, type PanelDetail, type PanelIndicators, type PanelIo, type PanelState,
  type PanelUi, type Probe, type ShellPlace, type ShortcutButton, type TelegramState, admitChange, auditLine, authorizedFor, buildPanelState,
  canOfferAggressive, classifyChanges, containerIdentityVerdict, currentDuration, egressConfirmLines, egressRow, execConfirmLines, execRow,
  execStateAtLoad, execStepKey, extractContainerNetIps, filterAppearanceFields, handleKey, kbSummary, kbViewLines, liveShellAlive,
  mergeAppearancePrefs, newActivity, newKbLog, nextDuration, nextShellState, onToolEnd, onToolStart, oneLine,
  panelDetailLines, panelTick, parseAppearancePrefs, parseFindingSummary, parseModeCommand, parseShortstat, parseUi, policyChecked,
  policyMinsFromEnv, policyOverlayBody, policyRows, projectActivity, pruneClosedShells, readCompactionEnabled, recordKb,
  recordKbFromCommand, renderBar, renderPanelFocusBar, renderPolicyOverlay, renderPreferencesOverlay, renderRail, renderShortcutsBar,
  renderSummaryOverlay, requestMode, resetMode, resetPolicyDuration, resolveTheme, runtime, serializeUi, styleOverlayBox, takeModeNotice,
  tmuxConsoleStyle, toggleTechnique, validateAppearancePrefs, viewRows,
} from "../gekko-panel.ts";
import {
  type EgressMode, canonicalWorkspaceRoot, captureNetRecord, checkLocalToolInput, configureWorkspace, egressEntries, egressRules, egressScopeUpdate,
  hostsUpdate, netName, nftScopeMatches, opName, parseEgressMode, parseExecMode, parseIpAddr, parseLedgerCliArgv, parsePublicDns,
  pendingWorkspacePrompt, readEgressMode, readTelegramEnabled, readWorkspaceNetwork, readWorkspaceOvpn, resolvUpdate, reviewWorkspace,
  rulesetValid, scopeName, scopeWildcard, tmuxCommand, toolboxName, validWorkspaceName, workspacePromptBlock, writeEgressMode,
  writeExecMode, writeTelegramEnabled,
} from "../gekko-workspace.ts";
import {
  appendFileSync, closeSync, constants as fsConstants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync,
  renameSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { execFile, execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { basename, dirname, isAbsolute, join } from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { type OpenPrompt, type PromptMeta, operatorConfirm, startApprovalServer } from "../gekko-telegram-approval.ts";
import { COORD_TOOLS } from "./coord-format.ts";
import { containerLocalIps, containerNetIps, setContainerLocalIps, setContainerNetIps } from "./container-state.ts";
import { decide, toolboxBashBlock } from "./decide.ts";
import { processContent, scriptBodies } from "./firewall.ts";
import { harnessPaths, harnessWriteBlock, resolveThroughLinks } from "./harness.ts";
import { type KbTrust, loadKbTrust } from "./kb-verified.ts";
import { type GuardState, type Limits, checkLimits, forgetLoops, intEnv, newState, resetState } from "./limits.ts";
import { containerRuntimeBlock, coordEnvBlock, launchEnvironmentBlock, operatorToolBlock } from "./operator-tools.ts";
import { envFlag, osShellsActive, osTmuxNotice, toOsBlockNote } from "./os-shells.ts";
import { type Cidr, LOCAL_TOOLS, hostsOf, onGuardError, parseScopeLine, scanInput, scopeAdded, scopeFromHosts, scopeText } from "./scope.ts";
import { SUBAGENTS_DENY, SUBAGENT_TOOLS, findSubagentSchedules, type SubagentHost } from "./subagents.ts";
import {
  type ExecChange, type ExecDialog, type GuardExecState, type TelegramNotifier, NO_WORKSPACE_NOTE, activeWorkspace, boundedReason, changeEgressMode, changeToOs, changeToToolbox,
  checkToolbox, currentEgressMode, effectiveVpn, execDialogView, getGuardExecState, lookupContainer, netRecorder, openExecDialog,
  parseAgentsCommand, parseInternetCommand, productionTelegramNotifier, pushEgressScope, refreshContainerIps,
  remoteDurationValid, setScopeHostPairs, toolboxOff, toolboxStatusText,
} from "./exec-control.ts";
import { setLanguage, t } from "../panel/i18n.ts";
import { applyConsoleAppearance, applySidebarAppearance, displayedAppearance, loadAppearanceFile, saveAppearanceFile } from "./tui-appearance.ts";
import { registerEndpointCommand } from "./tui-endpoint.ts";
import { registerReportCommand, startReport } from "./tui-report.ts";
import { registerVpnCommand } from "./tui-vpn.ts";
import { retiredTargets, retiredTargetsPrompt } from "../workspace/target-history.ts";
import { rootDir, workspaceDir } from "../workspace/base.ts";
import { notifyBridgeNetworkChange, registerBridgeCommands, stopOwnedProcesses, type BridgeState } from "./tui-bridge.ts";

export {
  COORD_DIAG_CODES, COORD_FAIL_CLOSED_TEXT, COORD_TOOLS, formatCoordInboxBatch, formatCoordToolResult, type FormattedCoordInbox,
} from "./coord-format.ts";
export { getContainerLocalIps, getContainerNetIps, setContainerLocalIps, setContainerNetIps } from "./container-state.ts";
export { decide, matchesWildcard, namesHost, toolboxBashBlock } from "./decide.ts";
export { DELIM_CLOSE, DELIM_OPEN, KB_CLOSE, KB_OPEN, kbFlagged, processContent, sanitize, scriptBodies, wrap } from "./firewall.ts";
export {
  absolutePath, harnessPaths, type HarnessPaths, harnessWriteBlock, resolveThroughLinks, shellWriteTargets, type TargetScan,
  type WriteTarget,
} from "./harness.ts";
export { fenceNote, type KbTrust, kbVerifiedRead, kbWrap, loadKbTrust, sanitizeContent } from "./kb-verified.ts";
export { checkLimits, fingerprint, forgetLoops, type GuardState, intEnv, type Limits, newState, recordResult, resetState, tokensOf } from "./limits.ts";
export { containerRuntimeBlock, coordEnvBlock, launchEnvironmentBlock, operatorToolBlock } from "./operator-tools.ts";
export { getOsShellSwitches, osShellsActive, osTmuxNotice, setOsShellSwitches } from "./os-shells.ts";
export {
  type Cidr, collectStrings, destructiveReason, HYPHEN_HOST_IP_RE, ipIntToDotted, ipToInt, isVersionPrefix, LIST_RE, loadScope, localScope,
  maskFor, onGuardError, parseContainerIps, parseScopeLine, parseTarget, PREFIXED_HOST_IP_RE, resultPolicy, scanInput, type Scope,
  scopeAdded, shortIpv4Matches, touchesLoot,
} from "./scope.ts";
export {
  type Command, commandOf, expandBraces, globRegExp, HAS_GLOB, HOST_SHELL_TOOLS, SHELL_TOOLS, type ShellSegment, shellSegments,
} from "./shell-parse.ts";
export { SUBAGENT_TOOLS, SUBAGENTS_DENY, findSubagentSchedules, isAgentsCommand, isSubagentMention } from "./subagents.ts";

const PENDING_NOTE = "Configuración pendiente";
const WORKSPACE_TOOLS = ["read", "bash", "write", "edit", "session_new", "session_send", "session_read", "session_list", "session_kill"];
const KB_ROOT = fileURLToPath(new URL("../../kb", import.meta.url));

function writePanelFile(path: string, json: string): void {
  try {
    const slash = path.lastIndexOf("/");
    if (slash > 0) mkdirSync(path.slice(0, slash), { recursive: true });
    const tmp = `${path}.tmp`;
    writeFileSync(tmp, json + "\n");
    renameSync(tmp, path);
  } catch { /* espejo best-effort; nunca romper Pi */ }
}

export function pendingKbRead(kb: string, path: unknown, cwd: unknown): boolean {
  if (typeof path !== "string" || !/^[\w./-]+$/.test(path)) return false;
  const parts = path.replace(/^\//, "").split("/");
  if (parts.some((part) => !part || part === "." || part === "..")) return false;
  const absolute = isAbsolute(path) ? path : typeof cwd === "string" && join(cwd, path);
  if (!absolute || !absolute.startsWith(kb + "/")) return false;
  try {
    if (realpathSync(absolute) !== absolute || !lstatSync(kb).isDirectory()) return false;
    const file = lstatSync(absolute);
    return file.isFile() && file.nlink === 1;
  } catch { return false; }
}

/** Ctrl+Z en los tres formatos que manda una terminal: clásico, kitty (con mayúsculas o bloqueo numérico) y modifyOtherKeys. */
export function isCtrlZ(data: string): boolean {
  if (data === "\x1a" || data === "\x1b[27;5;122~") return true;
  const modifiers = Number(/^\x1b\[122(?::\d*)*;(\d+)(?::\d+)?u$/.exec(data)?.[1] ?? 0) - 1;
  return modifiers > 0 && (modifiers & 0b111111) === 0b100;
}

export type GuardHostState = {
  registeredApis: WeakSet<ExtensionAPI>;
  scopePath: string | null;
  scopeMtime: number;
  approvedHosts: string[];
  approvedText: string;
  state: GuardState;
  lastToolboxCheckAt: number;
  postCompactPending?: boolean;
  stopLiveTimers?: () => void;
  exec: GuardExecState;
  bridge: BridgeState;
  subagents?: SubagentHost;
};
export const POST_COMPACT_NOTE = "[GEKKO · POST-COMPACT] Contexto compactado: ejecuta findings.py list sobre el ledger activo y lee la sección '## Estado' de notes.md (créala si falta) antes del siguiente paso contra el objetivo.";
export type GuardResultBindings = {
  gs: GuardHostState;
  state: GuardState;
  limits: Limits;
  kbTrust: KbTrust;
  kbRoot: string;
  pendingNote: string;
  repoRoot: string;
  harness: ReturnType<typeof harnessPaths>;
  sessionCwd: string | undefined;
  allowDestructive: boolean;
  allowSubagents: () => boolean;
  subagents: SubagentHost;
  allowSelfEdit: boolean;
  panelForced: boolean;
  faultInject: boolean;
  scope: () => ReturnType<typeof scopeFromHosts>;
  reloadScope: (ctx: ExtensionContext) => Promise<void>;
  confirmAdmission: (ctx: ExtensionContext, toolName: string, cls: ChangeClass, reason: string, cmd: string) => Promise<boolean>;
  lastContext: () => ExtensionContext | undefined;
  render: (ctx: ExtensionContext) => void;
  pending: () => boolean;
  ready: () => boolean;
  configuring: () => boolean;
  isHostUncontainedNow: () => boolean;
  audit: (tool: string, action: string, detail: string, command: string) => void;
};
export type GuardBaseline = { scopeMtime: number; approvedHosts: string[]; approvedText: string };
const guardRepoRoot = realpathSync(fileURLToPath(new URL("../..", import.meta.url)));

export function mountGuardTuiHost(
  pi: ExtensionAPI,
  telegramNotifier: TelegramNotifier,
  gs: GuardHostState,
  computeSkipAuthorized: () => boolean,
  mountResultEnforcement: (bindings: GuardResultBindings) => void,
  prepareBaseline: (state: GuardHostState, scopePath: string, pending: boolean) => GuardBaseline,
) {
  try {
    (pi as { registerFlag?: (n: string, o: unknown) => void }).registerFlag?.("dangerously-skip-containment", {
      description: "GEKKO: ejecuta bash en el host sin contenedor (escape explícito)",
      type: "boolean",
      default: false,
    });
  } catch { /* fake Pi en selftest sin registerFlag */ }
  const isHostUncontainedNow = (): boolean => computeSkipAuthorized() && parseExecMode(process.env.GEKKO_EXEC ?? null) === "os";
  const modeAtLoad = parseExecMode(process.env.GEKKO_EXEC ?? null);
  computeSkipAuthorized();
  runtime.sanitizeUserBash = (raw: string) => processContent(raw);

  const readyPath = process.env.GEKKO_ONBOARDING_READY;
  const pendingLaunch = process.env.GEKKO_EXEC === "pending";
  const onboardingSession = pendingLaunch || process.env.GEKKO_ONBOARDING_SESSION === "1";
  const activeInstructions = onboardingSession ? readFileSync(new URL("../../docs/prompts/pi-hitl.md", import.meta.url), "utf8") : "";
  let pending = pendingLaunch || readyPath !== undefined;
  let ready = false;
  let configuring = false;
  runtime.configuring = false;
  function setWorkspaceTools(names: string[]): void {
    pi.setActiveTools(names);
    const active = pi.getActiveTools();
    if (active.length !== names.length || !names.every((name) => active.includes(name))) {
      throw new Error(t("Pi no aplicó el conjunto de herramientas solicitado"));
    }
  }

  const scopePath = process.env.GEKKO_SCOPE ?? "scope.txt";
  const baseline = prepareBaseline(gs, scopePath, pending);
  let scopeMtime = baseline.scopeMtime;
  const startText = baseline.approvedText, startHosts = baseline.approvedHosts;
  let scope = scopeFromHosts(startHosts, startText);
  setScopeHostPairs(scope.pairs, false);
  let approvedHosts = startHosts;
  let retired: string[] = [];
  let approvedText = startText;
  const allowDestructive = !pending && envFlag("GEKKO_ALLOW_DESTRUCTIVE");
  let allowSubagents = !pending && isHostUncontainedNow() && envFlag("GEKKO_ALLOW_SUBAGENTS");
  const allowSelfEdit = !pending && envFlag("GEKKO_ALLOW_SELF_EDIT");
  let allowUnguarded = allowSubagents; // lo confirmado en toolbox (sólo archivos) no abre los subagentes sin guard del modo os
  const isContained = (): boolean => !isHostUncontainedNow() && parseExecMode(process.env.GEKKO_EXEC ?? null) !== "os";
  const subagentsEnabled = (): boolean => allowSubagents && (isContained() || allowUnguarded);
  const publishSubagentState = (): void => { runtime.subagents = subagentsEnabled() && (isContained() ? "files" : true); };
  const harness = harnessPaths(); // las rutas se fijan al cargar: un cambio posterior del entorno no las mueve
  const sessionCwd = process.env.GEKKO_WORKSPACE_DIR ? resolveThroughLinks(process.env.GEKKO_WORKSPACE_DIR) : undefined; // donde nacen las shells session_*
  // Manifiesto de KB (spec 020): se carga UNA vez; ningún handler lo recarga (REQ-FW-011).
  const kbTrust = loadKbTrust({ manifest: process.env.GEKKO_KB_MANIFEST, pin: process.env.GEKKO_KB_MANIFEST_SHA256, fence: process.env.GEKKO_KB_FENCE });
  const limits: Limits = {
    maxRepeat: intEnv("GEKKO_MAX_REPEAT", 3), // loop-guard ON por defecto (bajo FP: 3 idénticas seguidas)
    maxCalls: intEnv("GEKKO_MAX_CALLS", 0),   // 0=off (opt-in; no sorprender en engagements largos)
    maxTokens: intEnv("GEKKO_MAX_TOKENS", 0), // 0=off (el campo usage de pi es best-effort)
  };
  const state = gs.state;
  const subagents: SubagentHost = (gs.subagents = {
    enabled: subagentsEnabled,
    contained: isContained,
    run: null,
    bounds: () => ({ wsDir: process.env.GEKKO_WORKSPACE_DIR || undefined, repoRoot: guardRepoRoot, allowSelfEdit: false, skipContainment: !isContained() }),
    kbTrust,
    reportChange: (agent, path) => {
      const shown = boundedReason(path); // el nombre lo elige el hijo: sin controles ni saltos de línea en la TUI
      subagents.run?.changed.add(shown);
      audit(agent, "archivo-cambiado", "subagente", shown);
      if (lastCtx?.hasUI) lastCtx.ui.notify(t("GEKKO: {agent} cambió {path}", { agent, path: shown }), "info");
    },
  });

  // ── Native panel (spec 001). State lives in the shared `runtime` singleton (gekko-panel.ts):
  // the guard owns mode/admission/activity/KB; shell-session publishes verified shells into it.
  // The admission (confirmation) stage is active when a panel is present — explicitly via
  // GEKKO_PANEL, or implicitly whenever an interactive TUI exists (ctx.hasUI). A headless
  // autonomous run (-p, no GEKKO_PANEL) keeps it OFF, so those runs stay byte-for-byte unchanged
  // (decisión del operador, REQ-ADM-013: activarla en headless es un cambio spec-first).
  const panelForced = /^(?:1|true|yes)$/i.test(process.env.GEKKO_PANEL ?? "");
  // Test-only fault seam (AC15 "fallido"): when set, the next tool_call decision throws, exercising the
  // fail-closed catch below. It can ONLY cause a block (fail-closed), never a bypass — safe like the selftest.
  const faultInject = /^(?:1|true|yes)$/i.test(process.env.GEKKO_GUARD_FAULT ?? "");
  runtime.guard = { present: true, ok: true }; // guard loaded → broker+firewall live (AC15)
  runtime.destructive = !pending && allowDestructive;
  publishSubagentState();
  runtime.notice = pending ? null : osTmuxNotice(); // spec 059 (D2): aviso visible si en os con workspace falta tmux y la regla no puede aplicar
  runtime.scope = startHosts;
  if (!pending) void pushEgressScope(); // spec 030: un lateral que quedó de otra sesión toma el scope de hoy aunque se lance en `os` (sin lateral no hace nada)
  if (pending) runtime.exec = { state: null, reason: "" };
  else if (modeAtLoad) runtime.exec = execStateAtLoad(runtime.exec, modeAtLoad, process.env.GEKKO_TOOLBOX); // nadie relee `exec` después: ni session_start ni la comprobación periódica

  // Push panel state to the TUI: pure projections → string[], no color, ≤80 cols, keyboard-reachable
  // (AC14). No-op without a TUI. Re-called on every state change (mode, activity, KB, block, toggle).
  // El sidebar externo (split tmux) escribe un heartbeat junto al archivo de estado; si su mtime es
  // reciente, el panel está desplegado → ocultamos el widget horizontal para NO duplicar modo/guard/
  // kb/shells en pantalla (el sidebar ya los muestra). Si no hay sidebar, el widget vuelve. Best-effort.
  const panelPath = process.env.GEKKO_PANEL_STATE ?? ".gekko-state/panel.json";
  function sidebarLive(): boolean {
    try { return Date.now() - statSync(panelPath + ".alive").mtimeMs < 1500; }
    catch { return false; }
  }
  // ── Spec 008 publisher state. Git runs async via execFile (no shell), never overlapping, every 5 s;
  // a failure keeps the last good value. The footer bar reads only cached values: Pi throws on any use of
  // a stale ctx, so nothing in the footer's render touches ctx.
  let gitVal: { files: number; add: number; del: number } | null = null;
  let gitBusy = false, gitAt = 0;
  let socks5Val: "activo" | "inactivo" | null = null, socks5Busy = false, socks5At = 0;
  let pdfVal: "listo" | "no instalado" | "sin podman" | null = null, pdfBusy = false, pdfAt = 0;
  let telegramProbe = { configured: false, running: false }, telegramProbeBusy = false, telegramProbeAt = 0, telegramProbeQueued = false;
  const telegramProbeCallbacks = new Set<() => void>();
  const telegramRoot = () => canonicalWorkspaceRoot(process.env.GEKKO_WS_ROOT || fileURLToPath(new URL("../..", import.meta.url)));
  const telegramIndicator = (ws: ReturnType<typeof activeWorkspace>): TelegramState => {
    const root = telegramRoot();
    if (!telegramProbe.configured) return "sin configurar";
    if (!root || !ws || !readTelegramEnabled(root, ws.name)) return "desactivado";
    return telegramProbe.running ? "activo" : "caído";
  };
  function refreshTelegramProbe(force = false, changed?: () => void): void {
    if (pending) return;
    if (changed) telegramProbeCallbacks.add(changed);
    const now = Date.now();
    if (telegramProbeBusy) { if (force) telegramProbeQueued = true; return; }
    if (!force && now - telegramProbeAt < 3000) return;
    telegramProbeBusy = true; telegramProbeAt = now;
    const repaint = () => {
      const callbacks = [...telegramProbeCallbacks];
      if (!telegramProbeQueued) telegramProbeCallbacks.clear();
      for (const callback of callbacks) callback();
    };
    void telegramNotifier.probe().then((next) => {
      const prior = telegramProbe;
      telegramProbe = { configured: next.configured === true, running: next.running === true };
      if (prior.configured !== telegramProbe.configured || prior.running !== telegramProbe.running) refreshAfterAsync();
      repaint();
    }, () => {
      const prior = telegramProbe;
      telegramProbe = { configured: prior.configured, running: false };
      if (prior.running) refreshAfterAsync();
      repaint();
    }).finally(() => {
      telegramProbeBusy = false;
      if (telegramProbeQueued) { telegramProbeQueued = false; refreshTelegramProbe(true); }
    });
  }
  function ensureTelegram(source: "activation" | "session_start", ws: NonNullable<ReturnType<typeof activeWorkspace>>, changed?: () => void, failed?: () => void): void {
    const root = telegramRoot();
    if (!root) { audit("tui", "rechazado", "telegram", `${source}: raíz de workspace inválida`); failed?.(); return; }
    void telegramNotifier.ensure({ root, ws: ws.name }).then((result) => {
      if (!result.ok) { audit("tui", "rechazado", "telegram", `${source}: notificador no disponible`); failed?.(); }
      refreshTelegramProbe(true, changed);
    }, () => { audit("tui", "rechazado", "telegram", `${source}: notificador no disponible`); failed?.(); refreshTelegramProbe(true, changed); });
  }
  const socks5Port = (): number => {
    if (gs.bridge.port) return gs.bridge.port;
    const n = Number(process.env.GEKKO_OP_SOCKS_PORT ?? 1080);
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 1080;
  };
  const pdfImageId = ((): string | null => {
    try {
      const txt = readFileSync(new URL("../../.claude/tools/findings_web_pkg/pdf_release.py", import.meta.url), "utf-8");
      return /IMAGE_ID\s*=\s*"(sha256:[0-9a-f]{64})"/.exec(txt)?.[1] ?? null;
    } catch { return null; }
  })();
  function refreshIndicatorsAsync(now: number): void {
    if (!socks5Busy && now - socks5At >= 5000) {
      socks5Busy = true; socks5At = now;
      const port = socks5Port();
      try {
        const sock = createConnection({ host: "127.0.0.1", port, timeout: 250 });
        const finish = (st: "activo" | "inactivo") => {
          if (!socks5Busy) return;
          socks5Busy = false;
          const prev = socks5Val; socks5Val = st;
          try { sock.destroy(); } catch { /* noop */ }
          if (prev !== st) refreshAfterAsync();
        };
        sock.once("connect", () => finish("activo"));
        sock.once("timeout", () => finish("inactivo"));
        sock.once("error", () => finish("inactivo"));
      } catch { socks5Busy = false; socks5Val = "inactivo"; }
    }
    if (!pdfBusy && now - pdfAt >= 15000 && pdfImageId) {
      pdfBusy = true; pdfAt = now;
      try {
        execFile("podman", ["image", "exists", pdfImageId], { timeout: 2000 }, (err) => {
          pdfBusy = false;
          const code = (err as NodeJS.ErrnoException | null)?.code;
          const next: "listo" | "no instalado" | "sin podman" = !err ? "listo" : code === "ENOENT" ? "sin podman" : "no instalado";
          const prev = pdfVal; pdfVal = next;
          if (prev !== next) refreshAfterAsync();
        });
      } catch { pdfBusy = false; }
    }
  }

  // Preferencias de apariencia separadas de la vista de trabajo (F3 / /gekko-apariencia).
  let savedAppearance: AppearancePrefs = { ...DEFAULT_APPEARANCE };
  let activeAppearance: AppearancePrefs = displayedAppearance(savedAppearance);
  let appearanceLoadFailed = false;
  try { savedAppearance = loadAppearanceFile(); activeAppearance = displayedAppearance(savedAppearance); }
  catch { appearanceLoadFailed = true; savedAppearance = { ...DEFAULT_APPEARANCE }; activeAppearance = displayedAppearance(savedAppearance); }

  setLanguage(activeAppearance.language);

  let footerMounted = false, shortcutsMounted = false, lastState: PanelState | null = null, footerRender: (() => void) | undefined, shortcutsRender: (() => void) | undefined;
  let footerData: { getExtensionStatuses(): ReadonlyMap<string, string>; getGitBranch(): string | null } | undefined;
  const ledgerPath = process.env.GEKKO_FINDINGS;
  const findingsCommand = fileURLToPath(new URL("../../.claude/tools/findings.py", import.meta.url));
  let findingSummary: FindingSummary = { state: "unavailable" };
  let findingsAt = 0, findingsBusy = false;
  function refreshFindingSummary(): FindingSummary | null {
    if (!ledgerPath) return null;
    const now = Date.now();
    if (findingsBusy || now - findingsAt < 2000) return findingSummary;
    findingsBusy = true;
    findingsAt = now;
    try {
      execFile("python3", ["-I", findingsCommand, "counts", "--ledger", ledgerPath],
        { timeout: 1500, maxBuffer: 4096 },
        (error, out) => {
          findingsBusy = false;
          findingSummary = error ? { state: "unavailable" } : parseFindingSummary(String(out));
        });
    } catch {
      findingsBusy = false;
      findingSummary = { state: "unavailable" };
    }
    return findingSummary;
  }
  const readText = (p: string): string | null => { try { return readFileSync(p, "utf-8"); } catch { return null; } };
  function publish(ctx: ExtensionContext): void {
    if (pending) {
      if (ready && ctx.hasUI && ctx.mode === "tui") {
        const state = buildPanelState(runtime, { workspace: activeWorkspace()?.name, execMode: "pending", prefs: activeAppearance }, Date.now());
        writePanelFile(panelPath, JSON.stringify(state));
      }
      return;
    }
    const io: PanelIo = {
      theme: () => {
        const roles: Record<string, string> = {};
        for (const t of ["accent", "success", "warning", "error", "muted", "dim", "border"] as const) {
          try { roles[t] = ctx.ui.theme.getFgAnsi(t); } catch { /* token missing in this theme → fallback palette */ }
        }
        const ap = activeAppearance.theme === "Claro" ? "light" : activeAppearance.theme === "Violeta" ? "violet" : activeAppearance.theme === "Oscuro" ? "dark"
          : (/light/i.test(String(ctx.ui.theme?.name ?? "")) ? "light" : "dark");
        return { appearance: ap, noColor: !!process.env.NO_COLOR || activeAppearance.theme === "Sin color", roles };
      },
      workspace: () => { const w = process.env.GEKKO_WORKSPACE?.trim(); return w && w !== "none" ? w : null; },
      reportUrl: () => process.env.GEKKO_REPORT_URL ?? null,
      execMode: () => parseExecMode(process.env.GEKKO_EXEC ?? null),
      egressCount: () => egressEntries(runtime.scope).length,
      egressMode: () => (parseExecMode(process.env.GEKKO_EXEC ?? null) === "toolbox" ? (currentEgressMode() ?? "invalid") : null),
      prefs: () => activeAppearance,
      indicators: (): PanelIndicators => {
        const ws = activeWorkspace();
        const vpnConfigured = ws ? effectiveVpn(ws.name).active : false;
        return {
          toolboxIp: containerNetIps.toolboxIp,
          vpnIp: containerNetIps.vpnIp,
          vpnConfigured,
          socks5: gs.bridge.port ? "activo" : socks5Val,
          socks5Port: socks5Port(),
          operatorBridge: !!gs.bridge.port,
          telegram: telegramIndicator(ws),
          pdf: pdfVal,
        };
      },
      findingSummary: refreshFindingSummary,
      gitRefresh: (now) => {
        refreshIndicatorsAsync(now);
        if (gitBusy || now - gitAt < 5000) return;
        gitBusy = true; gitAt = now;
        try {
          execFile("git", ["-c", "core.fsmonitor=false", "-c", "diff.autoRefreshIndex=false", "diff", "--no-ext-diff", "--no-textconv", "--shortstat"],
            { timeout: 2000, env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" } },
            (err, out) => { gitBusy = false; if (!err) gitVal = parseShortstat(String(out)) ?? gitVal; });
        } catch { gitBusy = false; }
      },
      git: () => gitVal,
      compaction: () => readCompactionEnabled(readText, process.env.PI_CODING_AGENT_DIR || `${homedir()}/.pi/agent`), // sin la variable, Pi usa ~/.pi/agent
      usage: () => {
        const u = ctx.getContextUsage();
        return { pct: u?.percent ?? null, window: u?.contextWindow ?? null, model: ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : "", branch: footerData?.getGitBranch() ?? "" };
      },
      write: (json) => writePanelFile(panelPath, json),
      mountBar: () => {
        if (!shortcutsMounted) {
          shortcutsMounted = true;
          try {
            ctx.ui.setWidget("gekko-shortcuts", (tui: { requestRender(): void }) => {
              shortcutsRender = () => tui.requestRender();
              let buttons: ShortcutButton[] = [];
              return {
                invalidate() {},
                dispose() { shortcutsMounted = false; shortcutsRender = undefined; },
                render(width: number): string[] {
                  if (!lastState) return [];
                  const r = renderShortcutsBar(lastState, width, activeAppearance);
                  buttons = r.buttons;
                  return [r.line];
                },
                handleMouse(ev: { type?: string; button?: string; x?: number }) {
                  if (ev?.type !== "click" || ev?.button !== "left" || typeof ev.x !== "number") return;
                  const hit = buttons.find((b) => ev.x! >= b.x && ev.x! < b.end);
                  if (!hit || !lastCtx) return;
                  if (hit.action === "panel") openPanelOverlay(lastCtx);
                  else if (hit.action === "policy") openPolicyView(lastCtx);
                  else if (hit.action === "workspace") void openWorkspaceView(lastCtx);
                  else if (hit.action === "summary") openSummaryView(lastCtx);
                  else if (hit.action === "prefs") openAppearanceView(lastCtx);
                  return { handled: true };
                },
              };
            }, { placement: "belowEditor" });
          } catch { shortcutsMounted = false; }
        }
        if (footerMounted) return;
        footerMounted = true;
        ctx.ui.setFooter((tui, _theme, fd) => {
          footerData = fd; footerRender = () => tui.requestRender();
          return {
            invalidate() {},
            dispose() { footerMounted = false; footerRender = undefined; footerData = undefined; },
            render(width: number): string[] {
              if (!lastState) return [];
              const ext = [...fd.getExtensionStatuses()].filter(([k]) => k !== "gekko").map(([, v]) => v);
              return [renderBar(lastState, width, sidebarLive(), ext)];
            },
          };
        });
      },
    };
    // AC21: panel.json, git, the ledger and the footer belong to the terminal UI. rpc also has hasUI (its
    // dialogs go to the client), so the test is the mode. A Pi without ctx.mode publishes nothing (fail-quiet).
    const st = panelTick(ctx.hasUI && ctx.mode === "tui", io, runtime, Date.now());
    if (st) { lastState = st; try { footerRender?.(); shortcutsRender?.(); } catch { /* tui gone */ } }
  }
  function render(ctx: ExtensionContext): void {
    publishSubagentState();
    if (!ctx.hasUI) return;
    if (pending) {
      ctx.ui.setStatus("gekko", `${t(PENDING_NOTE)} · Alt+W`);
      publish(ctx);
      return;
    }
    publish(ctx);
    const now = Date.now();
    const act = projectActivity(runtime.activity, now);
    const kb = kbSummary(runtime.kb);
    const detailArg = {
      scope: runtime.scope, auth: runtime.auth, destructive: runtime.destructive, lastBlock: runtime.lastBlock,
      shells: runtime.shells.shells, guard: runtime.guard, kb, mode: runtime.mode.effective,
      activity: { label: act.label, durationMs: act.durationMs }, turns: runtime.turns,
      notice: runtime.notice ?? null, // spec 059: aviso del tmux ausente en os (undefined en un singleton viejo)
    } as PanelDetail;
    // With the bar mounted the status lives there (AC13): no widget, no setStatus. Without it (old Pi / failed
    // mount) the same bar row is shown as the widget, so the guard state is never lost.
    if (footerMounted) {
      ctx.ui.setWidget("gekko", undefined, { placement: "aboveEditor" });
      ctx.ui.setStatus("gekko", undefined);
    } else {
      // no published state (rpc): the client still gets the guard row, built from the runtime with no I/O
      ctx.ui.setWidget("gekko", [renderBar(lastState ?? buildPanelState(runtime, {}, now), 80, sidebarLive(), [])], { placement: "aboveEditor" });
      ctx.ui.setStatus("gekko", `GEKKO ${runtime.mode.effective === "aggressive" ? t("AGRESIVO") : "DEFAULT"}`);
    }
    ctx.ui.setWidget("gekko-detail", runtime.detailOpen ? panelDetailLines(detailArg, now) : undefined, { placement: "belowEditor" });
  }

  // AC11 — live external-close detection. The tool-event handlers refresh the view on every call,
  // but an EXTERNAL close (operator kills the pane, the shell process exits) BETWEEN tool calls must
  // also surface within the 5s window. A read-only tmux driver feeds the SAME gate-tested
  // refreshShells/nextShellState the pure tests use, on an unref'd 3s timer. It only ever runs
  // `has-session`/`list-sessions`/`display-message`/`capture-pane` — never a mutating op (AC12).
  // In headless -p (no TUI) it no-ops and, being unref'd, never holds the process open.
  let lastCtx: ExtensionContext | undefined;
  // `place` = dónde nació la shell que se sondea; sin él, el modo vigente. Una shell se sondea siempre donde nació (REQ-TBX-011).
  function tmuxROAsync(args: string[], place?: ShellPlace): Promise<{ ok: boolean; out: string; err: (NodeJS.ErrnoException & { stderr?: string; signal?: string; status?: number }) | null }> {
    // ASYNC on purpose: this runs on the live timer, which shares Node's single thread with pi's TUI
    // render loop. The old execFileSync here froze the UI for ~1s per tick whenever a toolbox shell was
    // probed (each probe is a `docker exec`, ~0.5-1s to spin up). execFile keeps the event loop free.
    return new Promise((resolve) => {
      let command: { file: string; args: string[] };
      try {
        const mode = place ? place.mode : parseExecMode(process.env.GEKKO_EXEC ?? null);
        if (!mode) throw new Error("GEKKO_EXEC inválido");
        command = tmuxCommand(mode, place ? place.container : process.env.GEKKO_TOOLBOX, args);
      }
      catch (e) { resolve({ ok: false, out: "", err: e as NodeJS.ErrnoException }); return; }
      execFile(command.file, command.args, { encoding: "utf-8", timeout: 3000 }, (err, stdout, stderr) => {
        if (err) { (err as { stderr?: string }).stderr = String(stderr ?? ""); resolve({ ok: false, out: "", err: err as NodeJS.ErrnoException }); }
        else resolve({ ok: true, out: String(stdout), err: null });
      });
    });
  }
  // A shell's serverId IS its tmux socket_path, so probe each one on its OWN socket (-S). This is
  // multi-socket-correct AND removes the nested-$TMUX ambiguity (we no longer rely on the inherited
  // default socket). "?" = creation couldn't read the socket_path → fall back to the default socket.
  const sockPrefix = (serverId: string): string[] => (serverId && serverId !== "?" ? ["-S", serverId] : []);
  // El registro sabe dónde nació cada shell (por servidor + id de sesión o nombre); una entrada sin lugar es del host.
  const placeOf = (target: string, serverId: string): ShellPlace =>
    runtime.shells.shells.find((s) => s.serverId === serverId && (s.sessionId === target || s.name === target))?.place ?? { mode: "os" };
  // Map a FAILED raw tmux probe to a normalized Probe token; the pure liveShellAlive then decides.
  const toProbe = (q: { err: (NodeJS.ErrnoException & { stderr?: string; signal?: string }) | null }): Exclude<Probe, "ok"> => {
    if (q.err?.code === "ENOENT") return "no-exec";
    if (q.err?.signal === "SIGTERM" || q.err?.code === "ETIMEDOUT") return "timeout";
    if (/denied|permission/i.test(String(q.err?.stderr ?? ""))) return "denied";
    return "gone"; // "can't find session" / "no server running" → definitively not there
  };
  async function aliveAsync(target: string, serverId: string, serverPid?: string): Promise<AliveResult> {
    const place = placeOf(target, serverId);
    const r = await tmuxROAsync([...sockPrefix(serverId), "has-session", "-t", target], place);
    if (!r.ok) return liveShellAlive(toProbe(r));
    if (!serverPid || serverPid === "?") return liveShellAlive("ok");
    // Confirm the SERVER INSTANCE via #{pid}: a restarted server recycles ids, so a MATCH proves the
    // session is still ours and a MISMATCH means a stranger reused the id. A transient here is preserved
    // (never a false closed) — the pure fn enforces that symmetry.
    const p = await tmuxROAsync([...sockPrefix(serverId), "display-message", "-p", "-t", target, "#{pid}"], place);
    if (!p.ok) return liveShellAlive("ok", toProbe(p));
    return liveShellAlive("ok", p.out.trim() === serverPid ? "match" : "mismatch");
  }
  // Async twin of the pure refreshShells (same nextShellState rule, same single-concurrency flag via
  // reg.refreshing); see tmuxROAsync for why the live path must not block. Probes each live shell on its
  // own socket/place by session id (never name — a name is not identity, AC09/AC12).
  async function refreshShellsAsync(reg: typeof runtime.shells, now: number): Promise<void> {
    if (reg.refreshing) return;
    reg.refreshing = true;
    try {
      if ((await tmuxROAsync(["-V"])).err?.code === "ENOENT") { for (const s of reg.shells) { s.state = "unknown"; s.lastCheck = now; } return; } // tmux binary missing → unknown, not a false empty
      for (const s of reg.shells) {
        if (s.state === "closed") continue;
        if (!s.sessionId || s.sessionId === "?") { s.state = "unknown"; s.lastCheck = now; continue; } // identity absent → unknown, never NAME-probe (would risk a false-open of a stranger)
        const a = await aliveAsync(s.sessionId, s.serverId, s.serverPid);
        s.lastCheck = now;
        const n = nextShellState(s, a, now);
        s.state = n.state; s.lastValidCheck = n.lastValidCheck;
        if (a === true) { const r = await tmuxROAsync([...sockPrefix(s.serverId), "display-message", "-p", "-t", s.sessionId, "#{pane_current_command}"], placeOf(s.sessionId, s.serverId)); s.process = r.ok ? (r.out.trim() || null) : null; }
      }
    } finally { reg.refreshing = false; }
  }
  // Spec 014 (D4): la comprobación de la toolbox va en el mismo temporizador y ANTES del retorno temprano de las shells:
  // es justo con 0 shells cuando el estado importa para la próxima `session_new`. Sólo con TUI; nunca lanza.
  function checkToolboxLive(ctx: ExtensionContext): void {
    if (ctx.mode !== "tui") return;
    // spec 040: refresca las IPs propias del contenedor tras la comprobación (nunca lanza; se auto-gatea a toolbox+lista)
    checkToolbox().then((changed) => { if (changed) refreshAfterAsync(); void refreshContainerIps(); }, () => { /* la comprobación no lanza: no hay nada que reportar */ });
  }
  // Un resultado asíncrono no puede usar un ctx capturado antes: se redibuja con el último vivo, y uno viejo se descarta.
  function refreshAfterAsync(): void {
    const ctx = lastCtx;
    if (!ctx) return;
    try { render(ctx); } catch { lastCtx = undefined; }
  }
  function announceExec(result: ExecChange): void {
    const ctx = lastCtx;
    if (!ctx) return;
    try { if (ctx.hasUI) ctx.ui.notify(result.note, result.ok ? "info" : "warning"); render(ctx); } catch { lastCtx = undefined; }
  }
  async function refreshShellsLive(): Promise<void> {
    // This DETACHED timer must never touch a captured ctx that a /new, fork, switchSession or reload
    // may have replaced: pi throws on ANY use of a stale ctx, and an uncaught throw here (setInterval)
    // crashes the whole process. Guard the entire body; on a stale-ctx throw drop lastCtx so we stop
    // hammering the dead one — the next session_start / tool event repopulates it with a live ctx
    // (self-healing). Best-effort, like every other refresher path: never break pi.
    try {
      if (pending || !lastCtx?.hasUI) return;                // only when a TUI is watching
      checkToolboxLive(lastCtx);
      const reg = runtime.shells;
      if (reg.shells.length === 0) return;                   // nothing to refresh or prune
      const now = Date.now();
      const sig = () => reg.shells.map((s) => `${s.serverId}/${s.name}:${s.state}`).join(",");
      const before = sig();
      pruneClosedShells(reg, now);                          // drop long-closed entries (bounded registry)
      if (reg.shells.some((s) => s.state !== "closed"))
        await refreshShellsAsync(reg, now);                // probe live ones off the main thread (reuses nextShellState)
      if (lastCtx?.hasUI && sig() !== before) render(lastCtx); // re-render only on a real change (ctx may have gone stale during the await)
    } catch { lastCtx = undefined; }                        // ctx stale (post-newSession/fork/reload) → wait for a fresh one
  }
  // shortcut: two timer fires can now overlap (probes are async); reg.refreshing guards the probe and a
  // duplicate prune/checkToolbox is benign. Revisit if probes routinely exceed the 3 s interval.
  const shellTimer = setInterval(refreshShellsLive, 3000);
  if (typeof shellTimer.unref === "function") shellTimer.unref(); // never keep a headless -p run alive

  // Spec 008: republish panel.json every 2 s (theme, NO_COLOR, git, ledger, compaction, ctx %). Same shape as
  // refreshShellsLive: TUI only, unref'd, whole body guarded, a stale ctx is dropped (never reused).
  function refreshPanelLive(): void {
    if (!lastCtx?.hasUI) return;
    // The Telegram probe is best-effort telemetry: its fault must not suppress panel publication.
    try { refreshTelegramProbe(); } catch { /* preserve the live panel context */ }
    try { publish(lastCtx); } catch { lastCtx = undefined; }
  }
  const panelTimer = setInterval(refreshPanelLive, 2000);
  if (typeof panelTimer.unref === "function") panelTimer.unref();
  gs.stopLiveTimers = () => { lastCtx = undefined; clearInterval(shellTimer); clearInterval(panelTimer); };

  // The ONLY mode-change path (AC01/AC02): an operator action → requestMode (the single mutation
  // point in gekko-panel.ts). AGGRESSIVE needs a healthy guard (AC15). Admission reads the effective
  // mode live, so `apply` is trivially true; requestMode still records pending/effective/error so a
  // future real apply can fail honestly without faking success.
  function setMode(ctx: ExtensionContext, target: Mode): void {
    if (pending || configuring) return;
    if (target === "aggressive" && !canOfferAggressive(runtime.guard)) {
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: guard ausente/fallido — AGRESIVO deshabilitado"), "warning");
      return;
    }
    requestMode(runtime.mode, target, () => true);
    if (ctx.hasUI) ctx.ui.notify(t("GEKKO: modo {mode}", { mode: runtime.mode.effective.toUpperCase() }), "info");
    render(ctx);
  }

  async function openWorkspaceView(ctx: ExtensionContext): Promise<void> {
    if (ctx.mode !== "tui" || !ctx.hasUI || !activeWorkspace() || configuring || (pending && !ready)) return;
    if (pending && !runtime.guard.ok) {
      ctx.ui.notify(t("GEKKO: no se puede activar con el guard caído"), "error");
      return;
    }
    const idle = () => ctx.isIdle() && !ctx.hasPendingMessages() && !runtime.activity.inflight.size;
    if (!idle()) {
      ctx.ui.notify(t("GEKKO: espera a que termine el turno antes de configurar"), "warning");
      return;
    }
    configuring = true;
    runtime.configuring = true;
    const wasPending = pending;
    const previousText = approvedText;
    let syncFilter = true;
    let attempted = false;
    let appliedMode: ExecMode | undefined;
    try {
      const committed = await configureWorkspace(ctx.ui, idle, async (reviewedText: string, mode: ExecMode, fd: number) => {
        if (attempted) throw new Error(t("la configuración ya se intentó aplicar"));
        attempted = true;
        if (wasPending && !runtime.guard.ok) throw new Error(t("el guard no está sano"));
        if (!idle()) throw new Error(t("hay un turno o herramienta en curso"));
        if (mode !== "os" && mode !== "toolbox") throw new Error(t("modo de ejecución inválido"));
        if (wasPending && !hostsOf(reviewedText).some((line) => parseScopeLine(line) || scopeName(line) || scopeWildcard(line))) {
          throw new Error(t("la activación requiere alcance válido"));
        }
        adoptReviewedScope(reviewedText);
        const result = mode === "toolbox" ? await changeToToolbox(true, fd) : changeToOs(true);
        // Si el CLI rechazó la Toolbox antes de verificarla, no tocar ese lateral por nombre.
        syncFilter = mode === "os" || result.ok || result.filterApplied === true;
        if (!result.ok) throw new Error(result.note);
        if (!wasPending) warnBridgeSnapshot(ctx);
        // Las shells de Toolbox sobreviven al paso a OS.
        if (!wasPending && mode === "os" && reviewedText !== previousText) await pushEgressScope();
        if (wasPending) {
          if (!runtime.guard.ok) throw new Error(t("el guard no está sano"));
          if (!idle()) throw new Error(t("hay un turno o herramienta en curso"));
          setWorkspaceTools(WORKSPACE_TOOLS);
        }
        appliedMode = mode;
      }, {
        pending: wasPending, scope: approvedText, mode: parseExecMode(process.env.GEKKO_EXEC ?? null),
        egress: currentEgressMode(), toolbox: runtime.exec,
        operatorTools: !wasPending,
        recoverScope: async staged => {
          scopeMtime = 0;
          if (wasPending) adoptReviewedScope(previousText);
          else if (previousText !== staged || previousText !== approvedText) {
            adoptReviewedScope(retainedScope(previousText, hostsOf(staged)));
            if (syncFilter) await pushEgressScope();
          }
        },
      });
      if (typeof committed === "string") {
        configuring = false;
        runtime.configuring = false;
        await bridgeCommands.run(committed, committed === "proxy" ? "on" : "", ctx);
        return;
      }
      if (!committed || !appliedMode) {
        if (attempted || committed) throw new Error(t("la configuración no se confirmó"));
        return;
      }
    } catch (error) {
      if (wasPending) {
        process.env.GEKKO_EXEC = "pending";
        delete process.env.GEKKO_TOOLBOX;
        runtime.exec = { state: null, reason: "" };
        runtime.notice = null;
        try { setWorkspaceTools(["read"]); }
        catch {
          ctx.ui.notify(t("GEKKO: no se pudo restaurar la protección del workspace"), "error");
          ctx.shutdown();
          return;
        }
      }
      ctx.ui.notify(boundedReason(error instanceof Error ? error.message : String(error)), "error");
      render(ctx);
      return;
    } finally {
      configuring = false;
      runtime.configuring = false;
    }
    if (wasPending) {
      pending = false;
      delete process.env.GEKKO_ONBOARDING_READY;
      ctx.ui.setStatus("gekko", undefined);
    } else ctx.ui.notify(t("Configuración guardada"), "info");
    audit("workspace", "confirmado", wasPending ? "activación" : "configuración", appliedMode);
    void netRecorder.capture(appliedMode);
    lastCtx = ctx;
    render(ctx);
    // El lanzador no levanta Reportes en pendiente; se hace aquí si el operador no los desactivó.
    if (wasPending && process.env.GEKKO_REPORT_AFTER_SETUP === "1") {
      void startReport().then((url) => {
        ctx.ui.notify(url ? t("GEKKO: Reportes en {url}", { url }) : t("GEKKO: Reportes no se levantó; probá /gekko-report"), url ? "info" : "warning");
        if (lastCtx) render(lastCtx);
      });
    }
  }

  type Review = ReturnType<typeof reviewWorkspace>;
  function policyReview(name: string, ctx: ExtensionContext): Review | null {
    try {
      const review = reviewWorkspace(name);
      if (review.state && !review.state.active) throw new Error(t("Configuración pendiente. Revisá el workspace con Alt+W."));
      return review;
    } catch (e) {
      ctx.ui.notify(boundedReason(String(e)), "error");
      return null;
    }
  }

  function lockPolicy(review: Review) {
    const ws = activeWorkspace();
    if (!ws || ws.dir !== review.dir || ws.name !== basename(review.dir)) throw new Error(t("El workspace cambió. Abrí de nuevo la configuración."));
    return review.lock();
  }

  async function applyPolicy(review: Review, change: (fd: number) => ExecChange | Promise<ExecChange>) {
    try {
      if (pending || configuring) throw new Error(t("Configuración en curso"));
      const unlock = lockPolicy(review);
      try {
        const result = await change(unlock.fd);
        announceExec(result);
        if (result.ok) warnBridgeSnapshot();
      }
      finally { unlock(); }
    } catch (e) { announceExec({ ok: false, note: "GEKKO: " + boundedReason(String(e)) }); }
  }

  function warnBridgeSnapshot(ctx = lastCtx): void {
    if (ctx?.hasUI) notifyBridgeNetworkChange(gs.bridge, (message, level) => ctx.ui.notify(message, level));
  }

  // Interactive pre-authorization checklist (spec 001 AC04/AC14): a navigable overlay that is a VISUAL
  // EDITOR over mode + runtime.auth — the SAME state /gekko-mode and /gekko-auth drive, so it adds no
  // new security surface. Built on the documented ctx.ui.custom contract with a PLAIN Component
  // (render→lines, handleInput→keys): no internal pi-tui class is imported, so a pi component-API change
  // cannot break it. Color-independent + keyboard-navigable (AC14). No-op without an interactive TUI.
  function openPolicyView(ctx: ExtensionContext): void {
    if (!ctx.hasUI || typeof (ctx.ui as { custom?: unknown }).custom !== "function") {
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: la checklist interactiva requiere una TUI de pi"), "warning");
      return;
    }
    if (pending) { void openWorkspaceView(ctx); return; }
    if (configuring) return;
    lastCtx = ctx;
    const policyEnv = () => process.env.GEKKO_POLICY_MINS;  // se lee al usar (no al abrir): el selector es de la sesión y sale de runtime
    const duration = () => currentDuration(runtime, policyEnv());
    const clamp = (n: number, len: number) => ((n % len) + len) % len;
    const actionable = ctx.mode === "tui"; // el bloque «ejecución» sólo actúa en la TUI de Pi (REQ-TUI-028)
    ctx.ui.custom((tui: { requestRender(): void }, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => {
      let sel = 0;
      let dialog: ({ kind: "exec"; data: ExecDialog } | { kind: "egress"; data: EgressConfirmInput }) & { review: Review } | null = null;
      const execInput = (): ExecInput => ({ mode: parseExecMode(process.env.GEKKO_EXEC ?? null) ?? "os", state: runtime.exec?.state ?? null, reason: runtime.exec?.reason ?? "", workspace: activeWorkspace()?.name ?? null });
      const execRowNow = (width: number) => {
        const row = execRow(execInput(), width);
        return actionable ? row : { ...row, action: "none" as const, hint: t("el cambio de modo sólo se pide desde la TUI de Pi") };
      };
      const egressRowNow = (width: number) => {
        const ei = execInput();
        const eg = currentEgressMode();
        if (eg === null) return { label: t("salida: inválida"), action: "none" as const, hint: t("GEKKO_EGRESS inválido en el entorno") };
        const row = egressRow({ mode: ei.mode, state: ei.state, egress: eg, workspace: ei.workspace, vpn: effectiveVpn(ei.workspace).active, switching: getGuardExecState().switchingEgress }, width);
        return actionable ? row : { ...row, action: "none" as const, hint: t("el cambio de salida sólo se pide desde la TUI de Pi") };
      };
      const dialogView = (d: NonNullable<typeof dialog>, width: number) =>
        (d.kind === "exec" ? execDialogView(d.data, width) : egressConfirmLines(d.data, width));
      return {
        render(width: number): string[] {
          const rows = policyRows(runtime.mode.effective, runtime.auth, Date.now()), view = viewRows(runtime.mirror, duration());
          const inner = Math.max(12, width - 2);
          if (dialog) return styleOverlayBox(dialogView(dialog, inner).lines, width, activeAppearance, !!process.env.NO_COLOR);
          sel = clamp(sel, rows.length + view.length + 2);
          const body = policyOverlayBody(rows, view, sel, execRowNow(inner), egressRowNow(inner));
          return renderPolicyOverlay(body, width, activeAppearance, !!process.env.NO_COLOR, lastState?.theme.roles);
        },
        handleInput(data: string): void {
          if (dialog) {                                          // la confirmación manda sobre cada tecla (execStepKey)
            const step = execStepKey(data, dialogView(dialog, 70).canConfirm);
            if (step === "wait") return;
            const confirmed = dialog;
            dialog = null;
            if (step === "confirm" && ctx.mode === "tui") {
              if (confirmed.kind === "egress") {
                const target: EgressMode = confirmed.data.action === "to-internet" ? "internet" : "scope";
                void applyPolicy(confirmed.review, () => changeEgressMode(target));
              } else if (confirmed.data.action === "to-os") void applyPolicy(confirmed.review, () => changeToOs());
              else void applyPolicy(confirmed.review, fd => changeToToolbox(false, fd));
              render(ctx);
            }
            tui.requestRender(); return;
          }
          const rows = policyRows(runtime.mode.effective, runtime.auth, Date.now()), total = rows.length + viewRows(runtime.mirror, duration()).length + 2;
          if (data === "\x1b[A" || data === "\x1bOA" || data === "k") { sel = clamp(sel - 1, total); tui.requestRender(); return; }
          if (data === "\x1b[B" || data === "\x1bOB" || data === "j") { sel = clamp(sel + 1, total); tui.requestRender(); return; }
          if (data === " " || data === "\r" || data === "\n") {
            const at = clamp(sel, total);
            if (at === total - 1) {                              // ejecución: abre la confirmación; el plan (crear/arrancar/adoptar) llega asíncrono
              const row = execRowNow(70), ws = activeWorkspace();
              if (row.action === "none" || !ws) { tui.requestRender(); return; }
              const review = policyReview(ws.name, ctx);
              if (!review) return;
              const opened = openExecDialog(row.action, ws);
              dialog = { kind: "exec", data: opened, review };
              if (row.action !== "to-os") lookupContainer(ws.name).then((found) => {
                if (found.kind === "error") opened.inspectError = found.reason;
                else opened.plan = found.kind === "absent" ? "create" : found.running ? "adopt" : "start";
                if (dialog?.kind === "exec" && dialog.data === opened) tui.requestRender();
              }).catch(() => { /* ctx o TUI ya cerrados: la confirmación no puede esperar a nadie */ });
              tui.requestRender(); return;
            }
            if (at === total - 2) {                              // salida de red (spec 052): abre la confirmación dentro del overlay
              const row = egressRowNow(70), ws = activeWorkspace();
              if (row.action === "none" || !ws) { tui.requestRender(); return; }
              const review = policyReview(ws.name, ctx);
              if (!review) return;
              dialog = { kind: "egress", review, data: { action: row.action, workspace: ws.name, netContainer: netName(ws.name), vpn: effectiveVpn(ws.name).active } };
              tui.requestRender(); return;
            }
            if (at >= rows.length) {                             // vista: no es una autorización
              if (viewRows(runtime.mirror, duration())[at - rows.length]?.key === "duration") runtime.policyDuration = nextDuration(duration(), policyMinsFromEnv(policyEnv())); // sólo toggles NUEVOS: ninguna casilla ya tildada cambia su `until`
              else runtime.mirror = !(runtime.mirror !== false);
              tui.requestRender(); return;
            }
            const r = rows[at];
            if (r.key === "aggressive") setMode(ctx, runtime.mode.effective === "aggressive" ? "default" : "aggressive");
            else runtime.auth = toggleTechnique(runtime.auth, r.key as ChangeClass, Date.now(), duration());
            render(ctx); tui.requestRender(); return;
          }
          if (data === "c" || data === "C") { runtime.auth = []; render(ctx); tui.requestRender(); return; }
          if (data === "q" || data === "\x1b" || data === "\x03" || data === "\x04") { done(undefined); return; }
        },
      };
    }, { overlay: true, overlayOptions: { width: OPERATOR_OVERLAY_WIDTH, minWidth: 54, maxHeight: "100%", anchor: "center" } });
  }

  // Vista KB (alt+k / \gekko-kb): el contador del panel no decía QUÉ .md se tocaron. Sólo lista
  // NOMBRES + veces + hora — nunca contenido (leer un archivo de kb/ sigue siendo una llamada normal).
  function openKbView(ctx: ExtensionContext): void {
    if (!ctx.hasUI || typeof (ctx.ui as { custom?: unknown }).custom !== "function") {
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: la vista de KB requiere una TUI de pi"), "warning");
      return;
    }
    ctx.ui.custom((_tui: unknown, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => ({
      render(width: number): string[] {
        return styleOverlayBox(kbViewLines(runtime.kb), width, activeAppearance, !!process.env.NO_COLOR);
      },
      handleInput(data: string): void {
        if (data === "q" || data === "Q" || data === "\x1b" || data === "\x03" || data === "\x04") done(undefined);
      },
    }), { overlay: true, overlayOptions: { width: 86, minWidth: 54, maxHeight: "92%", anchor: "center" } });
  }

  // Preferencias de apariencia (F3 / /gekko-apariencia): separadas de /gekko-policy y de la vista de trabajo.
  function openAppearanceView(ctx: ExtensionContext): void {
    if (pending || configuring) return;
    if (!ctx.hasUI || typeof (ctx.ui as { custom?: unknown }).custom !== "function") {
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: las preferencias de apariencia requieren una TUI de pi"), "warning");
      return;
    }
    lastCtx = ctx;
    const before: AppearancePrefs = { ...activeAppearance };
    const noColorEnv = !!process.env.NO_COLOR;
    const draft: AppearancePrefs = { ...before };
    const uiState = { selected: 0, query: "", searching: false, reviewing: false };
    let lastHits: ReturnType<typeof renderPreferencesOverlay>["hits"] = [];

    const preview = (val: AppearancePrefs) => {
      const prev = activeAppearance;
      activeAppearance = displayedAppearance(val);
      setLanguage(activeAppearance.language);
      const layoutChanged = activeAppearance.position !== prev.position || activeAppearance.width !== prev.width;
      const themeChanged = activeAppearance.theme !== prev.theme;
      const chromeChanged = themeChanged || activeAppearance.tmuxStatus !== prev.tmuxStatus;
      if (themeChanged) applyConsoleAppearance(ctx, activeAppearance);
      publish(ctx);
      if (layoutChanged || chromeChanged) applySidebarAppearance(activeAppearance, layoutChanged);
    };

    ctx.ui.custom((tui: { requestRender(): void; terminal?: { rows?: number; columns?: number } }, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => {
      const finish = (accept: boolean) => {
        done(undefined);
        if (!accept) { preview(before); return; }
        const next: AppearancePrefs = { ...draft };
        if (noColorEnv) next.theme = savedAppearance.theme;
        if (APPEARANCE_KEYS.every((k) => next[k] === savedAppearance[k])) { preview(displayedAppearance(savedAppearance)); return; }
        try {
          savedAppearance = saveAppearanceFile(next, savedAppearance);
          preview(displayedAppearance(savedAppearance));
          ctx.ui.notify(t("GEKKO: apariencia guardada"), "info");
        } catch (err) {
          preview(before);
          const code = (err as NodeJS.ErrnoException | null)?.code;
          ctx.ui.notify(
            code === "EEXIST"
              ? t("GEKKO: hay un guardado pendiente (appearance.json.new). Revisalo antes de volver a guardar.")
              : t("GEKKO: no se pudo guardar la apariencia. Se restauró la vista anterior."),
            "error",
          );
        }
      };
      const choose = (key: keyof AppearancePrefs, val: string) => {
        uiState.selected = Math.max(0, filterAppearanceFields("").indexOf(key));
        uiState.searching = false; uiState.query = "";
        if (draft[key] === val) return;
        (draft as Record<string, string>)[key] = val;
        preview({ ...draft });
      };
      const back = () => {
        if (uiState.reviewing) uiState.reviewing = false;
        else if (uiState.searching) { uiState.searching = false; uiState.query = ""; uiState.selected = 0; }
        else finish(false);
      };
      return {
        invalidate() {},
        render(width: number): string[] {
          const rows = tui.terminal?.rows ?? 24;
          const r = renderPreferencesOverlay(before, draft, uiState, width, rows, sidebarLive(), noColorEnv, lastState?.theme.roles);
          lastHits = r.hits;
          return r.lines;
        },
        handleMouse(ev: { type?: string; button?: string; x?: number; y?: number }) {
          if (ev?.type === "click" && ev?.button === "left" && typeof ev.x === "number" && typeof ev.y === "number") {
            const hit = lastHits.find((h) => h.y === ev.y && ev.x! >= h.x && ev.x! < h.end);
            if (hit) {
              if (hit.kind === "search") uiState.searching = true;
              else if (hit.kind === "field" && hit.key) {
                const vis = filterAppearanceFields(uiState.query);
                const i = vis.indexOf(hit.key);
                if (i >= 0) uiState.selected = i;
              } else if (hit.kind === "choice" && hit.key && hit.value) choose(hit.key, hit.value);
              else if (hit.kind === "action") {
                if (hit.action === "save") { finish(true); return { handled: true }; }
                if (hit.action === "back") { back(); tui.requestRender(); return { handled: true }; }
                if (hit.action === "review") uiState.reviewing = true;
              }
              tui.requestRender();
            }
          }
          return { handled: true };
        },
        handleInput(data: string): void {
          if (data === "\x03" || data === "\x04") { finish(false); return; }
          if (data === "\x1bOR" || data === "\x1b[13~") { finish(true); return; } // F3
          if (data === "\x1b") { back(); tui.requestRender(); return; }
          if (data === "\r" || data === "\n") { finish(true); return; }
          if (uiState.reviewing) return;
          const vis = filterAppearanceFields(uiState.query);
          if (data === "\x1b[A" || data === "\x1bOA" || (!uiState.searching && data === "k")) {
            uiState.selected = Math.max(0, uiState.selected - 1);
          } else if (data === "\x1b[B" || data === "\x1bOB" || (!uiState.searching && data === "j")) {
            uiState.selected = Math.min(Math.max(0, vis.length - 1), uiState.selected + 1);
          } else if (data === "\x1b[D" || data === "\x1bOD" || data === "\x1b[C" || data === "\x1bOC" || (!uiState.searching && data === " ")) {
            const key = vis[uiState.selected];
            if (key) {
              const vals: readonly string[] = key === "theme" && noColorEnv ? ["Sin color"] : APPEARANCE_CHOICES[key];
              const dir = (data === "\x1b[D" || data === "\x1bOD") ? -1 : 1;
              choose(key, vals[(vals.indexOf(draft[key]) + dir + vals.length) % vals.length]);
            }
          } else if (!uiState.searching && data === "/") {
            uiState.searching = true;
          } else if (!uiState.searching && (data === "r" || data === "R") && APPEARANCE_KEYS.some((k) => draft[k] !== before[k])) {
            uiState.reviewing = true;
          } else if (uiState.searching) {
            if (data === "\x7f" || data === "\b") uiState.query = uiState.query.slice(0, -1);
            else if (/^[\p{L}\p{N} ._-]$/u.test(data) && uiState.query.length < 32) uiState.query += data;
            uiState.selected = 0;
          }
          tui.requestRender();
        },
      };
    }, { overlay: true, overlayOptions: { width: OPERATOR_OVERLAY_WIDTH, minWidth: 46, maxHeight: "100%", anchor: "center" } });
  }

  // Resumen operativo de sólo lectura (Alt+R / /gekko-resumen), equivalente al resumen de pi-b.
  function openSummaryView(ctx: ExtensionContext): void {
    if (pending || configuring) return;
    if (!ctx.hasUI || typeof (ctx.ui as { custom?: unknown }).custom !== "function") {
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: el resumen requiere una TUI de pi"), "warning");
      return;
    }
    lastCtx = ctx;
    publish(ctx);
    ctx.ui.custom((tui: { terminal?: { rows?: number } }, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => ({
      invalidate() {},
      render(width: number): string[] {
        const st = lastState ?? buildPanelState(runtime, { prefs: activeAppearance }, Date.now());
        return renderSummaryOverlay(st, width, tui.terminal?.rows ?? 24, activeAppearance);
      },
      handleInput(data: string): void {
        if (data === "q" || data === "Q" || data === "\x1b" || data === "\x03" || data === "\x04" || data === "\x1br" || data === "\x1bR") { done(undefined); return; }
        if (data === "\x1bOR" || data === "\x1b[13~") { done(undefined); openAppearanceView(ctx); return; } // F3
        if (data === "\x1bp" || data === "\x1bP") { done(undefined); openPolicyView(ctx); return; } // Alt+P
      },
    }), { overlay: true, overlayOptions: { width: OPERATOR_OVERLAY_WIDTH, minWidth: 44, maxHeight: "100%", anchor: "center" } });
  }

  // Panel interactivo (F2): igual que pi-b — si el panel lateral está visible, muestra solo una barra
  // de foco de 1 línea abajo y controla el lateral en vivo vía panel.ui.json; si el lateral está oculto
  // o la terminal es angosta, abre el panel completo en overlay.
  function openPanelOverlay(ctx: ExtensionContext): void {
    if (pending || configuring) return;
    if (!ctx.hasUI || typeof (ctx.ui as { custom?: unknown }).custom !== "function") {
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: el panel interactivo requiere una TUI de pi"), "warning");
      return;
    }
    lastCtx = ctx;
    publish(ctx);
    const hasSide = sidebarLive();
    const uiPath = join(dirname(panelPath), "panel.ui.json");
    let ui: PanelUi = parseUi(readText(uiPath) ?? "");
    if (!ui.cursor) ui = { ...ui, cursor: "guard" };
    const saveUi = () => { try { writeFileSync(uiPath + ".tmp", serializeUi(ui)); renameSync(uiPath + ".tmp", uiPath); } catch { /* best-effort */ } };
    saveUi();
    ctx.ui.custom((tui: { requestRender(): void; terminal?: { rows?: number } }, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => ({
      invalidate() {},
      render(width: number): string[] {
        const st = lastState ?? buildPanelState(runtime, { prefs: activeAppearance }, Date.now());
        if (hasSide && sidebarLive()) return [renderPanelFocusBar(st, width)];
        const rows = Math.max(12, Math.min((tui.terminal?.rows ?? 24) - 2, 42));
        return renderRail(st, width, rows, resolveTheme(st), ui, Date.now(), undefined, { focused: true }).lines;
      },
      handleInput(data: string): void {
        if (data === "q" || data === "Q" || data === "\x1b" || data === "\x03" || data === "\x04" || data === "\x1bOQ" || data === "\x1b[12~") { done(undefined); return; } // Esc / F2
        if (data === "\x1bOR" || data === "\x1b[13~") { done(undefined); openAppearanceView(ctx); return; } // F3
        if (data === "\x1bp" || data === "\x1bP") { done(undefined); openPolicyView(ctx); return; } // Alt+P
        if (data === "\x1br" || data === "\x1bR") { done(undefined); openSummaryView(ctx); return; } // Alt+R
        const st = lastState ?? buildPanelState(runtime, { prefs: activeAppearance }, Date.now());
        const mapped = data === "\x1b[A" || data === "\x1bOA" ? "up" : data === "\x1b[B" || data === "\x1bOB" ? "down"
          : data === "\r" || data === "\n" ? "enter" : data === " " ? "space" : data;
        const next = handleKey(st, ui, mapped);
        if (next !== ui) { ui = next; saveUi(); tui.requestRender(); }
      },
    }), {
      overlay: true,
      overlayOptions: hasSide
        ? { width: "100%", maxHeight: 2, anchor: "bottom-center" }
        : { width: 46, minWidth: 32, maxHeight: "94%", anchor: "center" },
    });
  }

  // Traza append-only de TODA decisión gateada (bloqueo, confirmación del operador, auto-aprobación
  // por casilla tildada). Sin esto, tildar una técnica borra la evidencia de lo que corrió sin
  // preguntar. Best-effort: un fallo acá nunca afecta la decisión ni rompe pi.
  const auditPath = process.env.GEKKO_AUDIT ?? ".gekko-state/decisions.jsonl";
  function audit(tool: string, action: string, cls: string, cmd: string): void {
    try {
      const slash = auditPath.lastIndexOf("/");
      if (slash > 0) mkdirSync(auditPath.slice(0, slash), { recursive: true });
      appendFileSync(auditPath, auditLine(Date.now(), runtime.mode.effective, tool, action, cls, cmd) + "\n");
    } catch { /* nunca romper pi por la traza */ }
  }

  type ApprovalPrompt = { prompt: OpenPrompt; meta: PromptMeta };
  const approvalPrompts = new Map<string, ApprovalPrompt>();
  let approvalServer: Awaited<ReturnType<typeof startApprovalServer>> | undefined;
  let approvalServerEpoch = 0, approvalLifecycle = Promise.resolve();
  const approvalPanelState = () => process.env.GEKKO_PANEL_STATE;
  const closeApprovalPrompts = () => {
    for (const { prompt } of approvalPrompts.values()) prompt.close();
    approvalPrompts.clear();
  };
  const stopApprovalServer = (): Promise<void> => {
    approvalServerEpoch++;
    closeApprovalPrompts();
    approvalLifecycle = approvalLifecycle.then(async () => {
      const server = approvalServer; approvalServer = undefined;
      if (server) await server.stop().catch(() => {});
    });
    return approvalLifecycle;
  };
  const notifyApproval = (kind: "dialog" | "resolved", id: string, meta: PromptMeta) => {
    const panel = approvalPanelState() ?? "";
    const launch = /\.([0-9]+)\.json$/.exec(panel)?.[1] ?? process.env.GEKKO_LAUNCH_ID ?? String(process.pid);
    const ws = process.env.GEKKO_WORKSPACE;
    if (ws) void emitNotifyEvent({ type: "event", launch, ws, kind, dialog: { id, ...meta } }).catch(() => {});
  };
  const startApprovalServerForTui = (ctx: ExtensionContext): Promise<void> => {
    // Every launch invalidates the preceding endpoint before deciding whether this launch is eligible.
    const panelState = approvalPanelState(), epoch = ++approvalServerEpoch;
    closeApprovalPrompts();
    approvalLifecycle = approvalLifecycle.then(async () => {
      const prior = approvalServer; approvalServer = undefined;
      if (prior) await prior.stop().catch(() => {});
      if (pending || epoch !== approvalServerEpoch || ctx.mode !== "tui" || !panelState) return;
      try {
        const server = await startApprovalServer({ panelState, revalidate: (id, technique) => {
          const open = approvalPrompts.get(id);
          const liveExec = parseExecMode(process.env.GEKKO_EXEC ?? null);
          return !!open && open.meta.technique === technique && open.meta.exec === "toolbox" && open.meta.exec === liveExec;
        } });
        if (epoch === approvalServerEpoch) approvalServer = server;
        else await server.stop().catch(() => {});
      } catch (cause) {
        // Do not advertise a remote approval path that did not start; the confirmation stays local-only.
        const code = cause instanceof Error && new Set(["parent_unsafe", "channel_unsafe", "auth_failed", "listen_failed", "rename_failed", "publish_failed", "no_runtime", "path_too_long"]).has(cause.message) ? cause.message : "start_failed";
        audit("telegram", "servidor_aprobacion_no_disponible", "telegram", `reason=${code}`);
      }
    });
    return approvalLifecycle;
  };
  pi.on("session_shutdown", (ev) => {
    gs.stopLiveTimers?.(); void stopApprovalServer();
    if (ev.reason === "quit") stopOwnedProcesses(gs.bridge);
  });
  pi.on("session_start", async (_ev, ctx) => {
    gs.postCompactPending = false;
    await startApprovalServerForTui(ctx);
    applyConsoleAppearance(ctx, activeAppearance);
    lastCtx = ctx;                                // capture a TUI ctx for the live shell refresher
    // Pi suspende su grupo entero con Ctrl+Z; bajo el lanzador `fg` no lo recupera (REQ-TUI-035). Pi quita el oyente al cambiar de sesión.
    if (ctx.mode === "tui") ctx.ui.onTerminalInput?.(data => isCtrlZ(data) ? { consume: true } : undefined);
    footerMounted = false;                        // a fresh session/ctx: mount the bar again (setFooter is idempotent)
    shortcutsMounted = false;
    if (!pending && appearanceLoadFailed && ctx.hasUI) {
      appearanceLoadFailed = false;
      ctx.ui.notify(t("GEKKO: no se pudo leer la apariencia guardada. Se usan los valores iniciales."), "warning");
    }
    refreshRetired(ctx);
    resetState(state);
    resetMode(runtime.mode);                      // new session → DEFAULT (AC01)
    allowSubagents = isHostUncontainedNow() && envFlag("GEKKO_ALLOW_SUBAGENTS");
    allowUnguarded = allowSubagents;
    subagents.run = null;
    publishSubagentState();
    if (!isHostUncontainedNow() && parseExecMode(process.env.GEKKO_EXEC ?? null) === "toolbox") {
      const scheds = findSubagentSchedules(guardRepoRoot);
      if (scheds.length > 0) {
        const msg = `hay ${scheds.length} schedule(s) activos en .pi/subagent-schedules/: en modo toolbox los subagentes están bloqueados (spec 097 AC15).`;
        runtime.exec = { state: "caída", reason: msg };
        runtime.lastBlock = `GEKKO: ${msg}`;
        if (ctx.hasUI) ctx.ui.notify(`GEKKO: ${msg}`, "error");
      }
    }
    runtime.activity = newActivity(Date.now());
    runtime.kb = newKbLog(Date.now());
    runtime.turns = 0;                            // contador de turnos por sesión (métrica)
    runtime.counts = { ok: 0, blocked: 0, error: 0 };
    runtime.shells.shells = [];                   // no shell bleed across sessions/engagements
    runtime.auth = [];                            // authorizations are per-session; never carry over
    resetPolicyDuration(runtime, process.env.GEKKO_POLICY_MINS); // el selector de duración de /gekko-policy vuelve a GEKKO_POLICY_MINS (spec 058)
    runtime.lastBlock = null;
    runtime.detailOpen = false;
    runtime.guard = { present: true, ok: true };
    runtime.notice = pending ? null : osTmuxNotice(); // spec 059: el aviso del tmux ausente se recalcula y se repite por sesión
    if (runtime.notice && ctx.hasUI) ctx.ui.notify(`GEKKO: ${t(runtime.notice)}`, "warning");
    // El scope (approvedHosts, runtime.scope) NO se re-lee acá: es la línea base aprobada del diff de reloadScope. Re-leerla
    // dejaba entrar sin confirm un host escrito por el modelo antes de un /new o resume (GAP-40).
    if (!pending) {
      const telegramWorkspace = activeWorkspace(), telegramWorkspaceRoot = telegramRoot();
      refreshTelegramProbe(true);
      if (telegramWorkspace && telegramWorkspaceRoot && readTelegramEnabled(telegramWorkspaceRoot, telegramWorkspace.name)) ensureTelegram("session_start", telegramWorkspace);
    }
    render(ctx);
    if (!pending) return;
    try {
      if (!pendingLaunch || faultInject || ready || ctx.mode !== "tui" || !ctx.hasUI || !readyPath || !isAbsolute(readyPath) || !activeWorkspace()) {
        throw new Error("no se pudo iniciar la TUI protegida");
      }
      setWorkspaceTools(["read"]);
      writeFileSync(readyPath, "ready\n", { flag: "wx", mode: 0o600 });
      ready = true;
      publish(ctx);
    } catch (error) {
      console.error(`[gekko-guard] ${boundedReason(String(error))}`);
      ctx.shutdown();
      return;
    }
    setImmediate(() => {
      void (async () => {
        try {
          const configureNow = t("Configurar ahora");
          const choice = await ctx.ui.select(t(PENDING_NOTE), [configureNow, t("Más tarde")]);
          if (choice === configureNow) await openWorkspaceView(ctx);
        } catch (error) { console.error(`[gekko-guard] ${boundedReason(String(error))}`); }
      })();
    });
  });

  pi.on("session_before_switch", () => pending || configuring ? { cancel: true } : undefined);
  pi.on("session_before_fork", () => pending || configuring ? { cancel: true } : undefined);
  pi.on("session_shutdown", (ev) => {
    void stopApprovalServer();
    lastCtx = undefined;
    if (ev.reason === "quit" || ev.reason === "reload") {
      clearInterval(shellTimer);
      clearInterval(panelTimer);
    }
    if ((pending || configuring) && ev.reason !== "quit") process.exit(1);
  });
  function openTelegramView(ctx: ExtensionContext): void {
    if (pending || configuring) return;
    const unavailable = "GEKKO: Telegram se activa sólo desde la TUI de Pi.";
    if (!ctx.hasUI || ctx.mode !== "tui" || typeof (ctx.ui as { custom?: unknown }).custom !== "function") {
      if (ctx.hasUI && typeof ctx.ui.notify === "function") ctx.ui.notify(t(unavailable), "warning");
      else console.error(unavailable);
      return;
    }
    const ws = activeWorkspace();
    if (ws && !telegramRoot()) ensureTelegram("activation", ws);
    ctx.ui.custom((tui: { requestRender(): void }, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => {
      let closed = false, error: string | null = null;
      const repaint = () => tui.requestRender();
      refreshTelegramProbe(true, repaint);
      const lines = (): string[] => {
        const root = telegramRoot();
        const state = telegramIndicator(ws);
        if (!ws) return ["GEKKO · Telegram", "", t("No hay un workspace válido: no se puede activar Telegram."), "", t("Esc/q: cerrar")];
        if (!root) return ["GEKKO · Telegram", "", t("No se pudo resolver la raíz del workspace: Telegram no se activó."), "", t("Esc/q: cerrar")];
        const enabled = readTelegramEnabled(root, ws.name);
        if (!telegramProbe.configured && !enabled) return ["GEKKO · Telegram", "", `Workspace: ${ws.name}`, t("Estado: sin configurar"), "", t("Configurá Telegram en una terminal:"), "node toolbox/gekko-notify.ts setup", "", t("Esc/q: cerrar")];
        return ["GEKKO · Telegram", "", `Workspace: ${ws.name}`, t("Estado: {state}", { state: t(state) }), ...(error ? ["", `Error: ${error}`] : []), "", enabled ? t("Enter/Espacio: Desactivar") : t("Enter/Espacio: Activar"), t("Esc/q: cerrar")];
      };
      return {
        render(width: number): string[] { return styleOverlayBox(lines(), width, activeAppearance, !!process.env.NO_COLOR); },
        handleInput(data: string): void {
          if (closed) return;
          if (data === "q" || data === "Q" || data === "\x1b" || data === "\x03" || data === "\x04") { closed = true; done(undefined); return; }
          if (data !== " " && data !== "\r" && data !== "\n") return;
          const root = telegramRoot();
          if (!ws || !root) return;
          const enabled = readTelegramEnabled(root, ws.name);
          if (!enabled && !telegramProbe.configured) return;
          try {
            writeTelegramEnabled(root, ws.name, !enabled);
            error = null;
            if (!enabled) ensureTelegram("activation", ws, repaint, () => { error = t("No se pudo iniciar el notificador."); repaint(); });
            refreshTelegramProbe(true, repaint);
            repaint();
          } catch (cause) {
            error = cause instanceof Error && cause.message ? cause.message : t("No se pudo guardar la activación de Telegram.");
            audit("tui", "rechazado", "telegram", "no se pudo guardar la activación");
            repaint();
          }
        },
      };
    }, { overlay: true, overlayOptions: { width: 72, minWidth: 48, maxHeight: "92%", anchor: "center" } });
  }

  // Tras una compactación el modelo perdió contexto: repetir una llamada ya hecha es legítimo,
  // no un loop. Se limpian las DOS memorias de loop (racha consecutiva + salidas recientes); los
  // topes de calls/tokens no se tocan.
  pi.on("session_compact", () => { forgetLoops(state); gs.postCompactPending = true; });

  // Deliver the effective mode to the MODEL once per change (AC02): the model never reads the visual
  // label — it gets an explicit system-prompt line on the next turn after any mode change/reset.
  pi.on("before_agent_start", (ev, ctx) => {
    const notice = takeModeNotice(runtime.mode);
    const ws = onboardingSession && !pending && activeWorkspace();
    if (!notice && !ws && !retired.length) return;
    let base = ev.systemPrompt ?? ctx.getSystemPrompt();
    if (ws) {
      const mode = parseExecMode(process.env.GEKKO_EXEC ?? null);
      if (mode) {
        const current = workspacePromptBlock(ws.name, ws.dir, mode, process.env.GEKKO_TOOLBOX, subagentsEnabled(), currentEgressMode() ?? "scope", osShellsActive());
        base = base.replace(pendingWorkspacePrompt(ws.name), "").trimEnd() + "\n\n" + activeInstructions + "\n\n" + current;
      }
    }
    if (retired.length) base = base.trimEnd() + "\n\n" + retiredTargetsPrompt(retired.map(h => oneLine(h)));
    return { systemPrompt: notice ? base + "\n\n" + notice : base };
  });

  // Keyboard-reachable controls (AC14). /gekko-mode [default|aggressive] sets or toggles; /gekko-panel
  // toggles the detail view; Alt+G toggles the mode. All route through setMode → requestMode.
  const commandIdle = () => runtime.activity.inflight.size === 0;
  const bridgeCommands = registerBridgeCommands(pi, {
    state: gs.bridge, pending: () => pending, configuring: () => configuring,
    refresh: () => { try { if (lastCtx) render(lastCtx); } catch { /* sesión reemplazada */ } },
    say: (message, level) => { try { lastCtx?.ui.notify(message, level); } catch { /* sesión reemplazada */ } },
  });
  registerVpnCommand(pi, {
    idle: commandIdle, pending: () => pending, configuring: () => configuring,
    refreshContainerIps, networkChanged: () => warnBridgeSnapshot(),
  });
  registerReportCommand(pi, { pending: () => pending, refresh: () => { if (lastCtx) render(lastCtx); } });
  registerEndpointCommand(pi, { idle: commandIdle, pending: () => pending, configuring: () => configuring });

  pi.registerCommand("gekko-mode", {
    description: t("GEKKO: fija o alterna el modo (default|aggressive)"),
    handler: async (args, ctx) => {
      if (pending || configuring) return;
      const parsed = parseModeCommand(args);
      setMode(ctx, parsed ?? (runtime.mode.effective === "aggressive" ? "default" : "aggressive"));
    },
  });
  pi.registerCommand("gekko-panel", {
    description: t("GEKKO: muestra/oculta el detalle (scope, auth vigentes, shells, último bloqueo)"),
    handler: async (_args, ctx) => {
      if (pending || configuring) return;
      runtime.detailOpen = !runtime.detailOpen;
      render(ctx);
    },
  });
  // Operator-only authorization intake (AC04). Populates runtime.auth so AGGRESSIVE can auto-approve
  // an authorized, attributable change, and a named brute-force approval can pass (scope.md). NEVER
  // fed by the model or by target data — only this operator-typed slash command. `*` = any target for
  // that action; a specific IPv4 must match the command's single target. Per-session (cleared on
  // session_start). DoS is never authorizable here — it is denied outright regardless.
  // log-cleanup NO está acá: es always-confirm (nunca auto, ni con auth) por integridad de evidencia.
  const AUTH_ACTIONS = new Set<ChangeClass>(["account", "password", "binary-upload", "bruteforce", "lateral", "persistence", "cred-dump", "service-control"]);
  pi.registerCommand("gekko-auth", {
    description: t("GEKKO: autoriza <account|password|binary-upload|bruteforce|lateral|persistence|cred-dump|service-control> <IPv4|*> {minutes}; sin args lista; 'clear' limpia", { minutes: "<" + t("minutos") + ">" }),
    handler: async (args, ctx) => {
      if (pending || configuring) return;
      const a = args.trim();
      const vig = () => runtime.auth.filter((x) => x.until > Date.now());
      if (a === "") { if (ctx.hasUI) ctx.ui.notify(t("GEKKO: {n} autorización(es) vigente(s)", { n: vig().length }), "info"); runtime.detailOpen = true; render(ctx); return; }
      if (a === "clear") { runtime.auth = []; if (ctx.hasUI) ctx.ui.notify(t("GEKKO: autorizaciones limpiadas"), "info"); render(ctx); return; }
      const [action, target, mins] = a.split(/\s+/);
      const minutes = Number(mins);
      if (!AUTH_ACTIONS.has(action as ChangeClass) || !target || !Number.isFinite(minutes) || minutes <= 0) {
        if (ctx.hasUI) ctx.ui.notify(t("uso: /gekko-auth <account|password|binary-upload|bruteforce|lateral|persistence|cred-dump|service-control> <IPv4|*> {minutes}", { minutes: "<" + t("minutos") + ">" }), "warning");
        return;
      }
      if (target !== "*" && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(target)) {
        if (ctx.hasUI) ctx.ui.notify(t("GEKKO: el target debe ser una IPv4 o '*'"), "warning");
        return;
      }
      runtime.auth.push({ target, action: action as ChangeClass, until: Date.now() + minutes * 60000 });
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: autorizado {action}→{target} por {minutes} min", { action, target, minutes }), "info");
      render(ctx);
    },
  });
  pi.registerShortcut("alt+g", {
    description: t("GEKKO: alterna modo DEFAULT/AGRESIVO"),
    handler: (ctx) => setMode(ctx, runtime.mode.effective === "aggressive" ? "default" : "aggressive"),
  });
  // Interactive pre-authorization checklist (AC04/AC14): open with /gekko-policy or Alt+P. Edits the
  // same mode + runtime.auth as /gekko-mode + /gekko-auth — the checkbox is just a front-end over them.
  pi.registerCommand("gekko-policy", {
    description: t("GEKKO: checklist interactiva de pre-autorización (técnicas gated + modo AGRESIVO)"),
    handler: async (_args, ctx) => openPolicyView(ctx),
  });
  pi.registerShortcut("alt+w", {
    description: t("GEKKO: configura el workspace"),
    handler: openWorkspaceView,
  });
  pi.registerShortcut("alt+p", {
    description: t("GEKKO: abre la checklist de pre-autorización"),
    handler: (ctx) => openPolicyView(ctx),
  });
  pi.registerCommand("gekko-telegram", {
    description: t("GEKKO: muestra y activa/desactiva Telegram para este workspace (sólo TUI)"),
    handler: async (_args, ctx) => openTelegramView(ctx),
  });
  pi.registerShortcut("alt+t", {
    description: t("GEKKO: abre la activación de Telegram por workspace"),
    handler: (ctx) => openTelegramView(ctx),
  });
  // Operador: modo de ejecución. `off` detiene el contenedor de ESTE workspace y deja el modo en os (AC17). Sólo en la TUI.
  pi.registerCommand("gekko-toolbox", {
    description: t("GEKKO: estado del modo de ejecución; `off` detiene el contenedor de este workspace y deja el modo en os"),
    handler: async (args, ctx) => {
      if (pending || configuring) return;
      const say = (text: string, level: "info" | "warning" | "error" = "info") => { if (ctx.hasUI) ctx.ui.notify(text, level); };
      try {
        if (ctx.mode !== "tui") { say(t("GEKKO: /gekko-toolbox sólo funciona en la TUI de Pi: el cambio de modo es del operador"), "warning"); return; }
        lastCtx = ctx;
        if (args.trim() !== "off") { say(toolboxStatusText()); return; }
        const ws = activeWorkspace();
        if (!ws) { say(t(NO_WORKSPACE_NOTE), "warning"); return; }
        const review = policyReview(ws.name, ctx);
        if (!review) return;
        let unlock: (() => void) | undefined;
        const modeBefore = process.env.GEKKO_EXEC;
        try {
          const note = await toolboxOff(async text => {
            if (!await ctx.ui.confirm("GEKKO · /gekko-toolbox off", text)) return false;
            unlock = lockPolicy(review);
            return true;
          });
          say(note);
          if (process.env.GEKKO_EXEC !== modeBefore) warnBridgeSnapshot(ctx);
        } finally { unlock?.(); }
        render(ctx);
      } catch (e) { say(t("GEKKO: /gekko-toolbox falló: {error}", { error: boundedReason((e as Error).message) }), "error"); }
    },
  });
  // Operador (spec 053): atajo directo para alternar salida `scope` ↔ `internet` sin navegar /gekko-policy. Sólo TUI.
  pi.registerCommand("gekko-internet", {
    description: t("GEKKO: alterna o fija salida a internet en la toolbox ([on|off]); pide confirmación de 1 tecla en TUI"),
    handler: async (args, ctx) => {
      if (pending || configuring) return;
      const say = (text: string, level: "info" | "warning" | "error" = "info") => { if (ctx.hasUI) ctx.ui.notify(text, level); };
      try {
        if (ctx.mode !== "tui") { say(t("GEKKO: /gekko-internet sólo funciona en la TUI de Pi: el cambio de salida es del operador"), "warning"); return; }
        lastCtx = ctx;
        const parsed = parseInternetCommand(args);
        if (parsed === "invalid") { say(t("uso: /gekko-internet [on|off]"), "warning"); return; }
        const ws = activeWorkspace();
        if (!ws) { say(t(NO_WORKSPACE_NOTE), "warning"); return; }
        if (parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox" || runtime.exec?.state !== "lista") {
          say(t("GEKKO: la toolbox debe estar lista para cambiar la salida de red"), "warning"); return;
        }
        if (getGuardExecState().switchingEgress) { say(t("GEKKO: ya se está cambiando la salida de red"), "warning"); return; }
        const cur = currentEgressMode();
        if (cur === null) { say(t("GEKKO: GEKKO_EGRESS inválido en el entorno"), "warning"); return; }
        const target: EgressMode = parsed === "toggle" ? (cur === "internet" ? "scope" : "internet") : parsed;
        if (target === cur) { say(t("GEKKO: la salida ya está en {mode}", { mode: cur === "internet" ? t("internet (LAN bloq.)") : t("sólo scope") }), "info"); return; }
        const vpn = effectiveVpn(ws.name);
        if (target === "internet" && vpn.active) {
          say(vpn.invalid ? t("GEKKO: archivo .ovpn del workspace inválido: no se activa salida 'internet'") : t("GEKKO: salida 'internet' incompatible con VPN ({source}): cambia la red desde el menú del lanzador", { source: boundedReason(vpn.source ?? "") }), "warning");
          return;
        }
        const review = policyReview(ws.name, ctx);
        if (!review) return;
        const dlg: EgressConfirmInput = { action: target === "internet" ? "to-internet" : "to-scope", workspace: ws.name, netContainer: netName(ws.name), vpn: false };
        ctx.ui.custom((_tui: unknown, _theme: unknown, _kb: unknown, done: (r: undefined) => void) => ({
          render(width: number): string[] {
            const inner = Math.max(12, width - 2);
            return styleOverlayBox(egressConfirmLines(dlg, inner).lines, width, activeAppearance, !!process.env.NO_COLOR);
          },
          handleInput(data: string): void {
            const step = execStepKey(data, egressConfirmLines(dlg, 70).canConfirm);
            if (step === "wait") return;
            done(undefined);
            if (step === "confirm" && ctx.mode === "tui") {
              void applyPolicy(review, () => changeEgressMode(target));
              render(ctx);
            }
          },
        }), { overlay: true, overlayOptions: { width: 86, minWidth: 54, maxHeight: "92%", anchor: "center" } });
      } catch (e) { say(t("GEKKO: /gekko-internet falló: {error}", { error: boundedReason((e as Error).message) }), "error"); }
    },
  });
  // Operador (REQ-BRK-008): atajo en vivo para habilitar/bloquear las tools de subagentes sin relanzar Pi. Sólo TUI.
  pi.registerCommand("gekko-agents", {
    description: t("GEKKO: habilita o bloquea las tools de subagentes en esta sesión ([on|off]); sólo TUI"),
    handler: async (args, ctx) => {
      if (pending || configuring) return;
      const say = (text: string, level: "info" | "warning" | "error" = "info") => { if (ctx.hasUI) ctx.ui.notify(text, level); };
      try {
        if (ctx.mode !== "tui" || !ctx.hasUI) { say(t("GEKKO: /gekko-agents sólo funciona en la TUI de Pi: habilitar subagentes es decisión del operador (o lanzá con GEKKO_ALLOW_SUBAGENTS=1)"), "warning"); return; }
        lastCtx = ctx;
        const parsed = parseAgentsCommand(args);
        if (parsed === "invalid") { say(t("uso: /gekko-agents [on|off]"), "warning"); return; }
        const contained = isContained();
        const target = parsed === "toggle" ? !subagentsEnabled() : parsed === "on";
        // `off` borra toda confirmación, también la que hoy no rige por el modo (confirmada en toolbox y sesión en os).
        if (target ? subagentsEnabled() : !allowSubagents) {
          const state = !target ? t("bloqueadas") : contained ? t("permitidas (sólo agentes de archivos)") : t("permitidas (SIN guard)");
          say(t("GEKKO: las tools de subagentes ya están {state}", { state }), "info");
          return;
        }
        if (target) {
          const okc = await ctx.ui.confirm(
            "GEKKO · /gekko-agents on",
            contained
              ? t("Sólo knowledge-curator (escribe en kb/), content-strategist (escribe en content/) y code-auditor (no escribe), de a uno y en primer plano. Sin shell; las protecciones de Gekko van dentro de sus herramientas.\n¿Habilitarlos en esta sesión?")
              : t("Cada subagente corre SIN gekko-guard (su bash no pasa por scope, DoS, destructivo ni límites, y en toolbox corre en el host).\n¿Habilitar las tools de subagentes en esta sesión?"),
          );
          if (!okc) { say(t("GEKKO: cancelado — las tools de subagentes siguen bloqueadas (usá /gekko-agents on cuando quieras habilitarlas)"), "info"); return; }
        }
        allowSubagents = target;
        allowUnguarded = target && !contained;
        if (!target && subagents.run) subagents.run.revoked = true;
        render(ctx);
        say(
          !target ? t("GEKKO: tools de subagentes bloqueadas de nuevo.")
            : contained ? t("GEKKO: subagentes de archivos habilitados en esta sesión. Usá /gekko-agents off para cortarlos.")
              : t("GEKKO: subagentes habilitados en esta sesión (SIN guard). Usá /gekko-agents off para bloquearlos de nuevo."),
          target ? "warning" : "info",
        );
      } catch (e) { say(t("GEKKO: /gekko-agents falló: {error}", { error: boundedReason((e as Error).message) }), "error"); }
    },
  });
  pi.registerCommand("gekko-kb", {
    description: t("GEKKO: lista los archivos de kb/ consultados en la sesión (nombres, no contenido)"),
    handler: async (_args, ctx) => openKbView(ctx),
  });
  pi.registerShortcut("alt+k", {
    description: t("GEKKO: abre el detalle de KB consultada"),
    handler: (ctx) => openKbView(ctx),
  });
  pi.registerCommand("gekko-apariencia", {
    description: t("GEKKO: abre las preferencias de apariencia del panel y barra inferior (F3)"),
    handler: async (_args, ctx) => openAppearanceView(ctx),
  });
  pi.registerShortcut("f3", {
    description: t("GEKKO: preferencias de apariencia"),
    handler: (ctx) => openAppearanceView(ctx),
  });
  pi.registerCommand("gekko-resumen", {
    description: t("GEKKO: abre el resumen operativo de sólo lectura (Alt+R)"),
    handler: async (_args, ctx) => openSummaryView(ctx),
  });
  pi.registerShortcut("alt+r", {
    description: t("GEKKO: resumen operativo"),
    handler: (ctx) => openSummaryView(ctx),
  });
  pi.registerShortcut("f2", {
    description: t("GEKKO: panel interactivo (navegar y plegar secciones)"),
    handler: (ctx) => openPanelOverlay(ctx),
  });
  // Mostrar/ocultar el panel lateral (split tmux): abierto → lo oculta; cerrado → lo abre. Corre el
  // MISMO script que el launcher (tools/gekko-sidebar.sh --toggle). Es una conveniencia
  // del operador — NO una ruta del modelo y NO toca la decisión del broker (los sondeos siguen read-only).
  pi.registerCommand("gekko-sidebar", {
    description: t("GEKKO: muestra u oculta el panel lateral a la derecha (split tmux)"),
    handler: async (_args, ctx) => {
      if (pending || configuring) return;
      if (!ctx.hasUI) return;
      if (!process.env.TMUX) { ctx.ui.notify(t("GEKKO: el panel lateral necesita tmux (lanzá con tools/pi-hitl.sh)"), "warning"); return; }
      try {
        const out = execFileSync("bash", [`${process.cwd()}/tools/gekko-sidebar.sh`, "--toggle"], { timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
        ctx.ui.notify(out === "hidden" ? t("GEKKO: panel lateral oculto (el estado sigue en la barra)") : out ? t("GEKKO: panel lateral abierto") : t("GEKKO: ventana angosta (< 140 columnas): el estado va en la barra"), "info");
      } catch { ctx.ui.notify(t("GEKKO: no pude abrir el panel lateral"), "warning"); }
    },
  });

  function retainedScope(previous: string, hosts: string[]): string {
    const kept = new Set(hosts);
    return previous.split("\n").filter(line => kept.has(line.replace(/#.*/, "").trim())).join("\n");
  }

  function adoptReviewedScope(text: string): void {
    approvedHosts = hostsOf(text);
    approvedText = text;
    gs.approvedHosts = approvedHosts;
    gs.approvedText = approvedText;
    gs.scopePath = scopePath;
    try { scopeMtime = statSync(scopePath).mtimeMs; } catch { scopeMtime = 0; }
    gs.scopeMtime = scopeMtime;
    scope = scopeFromHosts(approvedHosts, text);
    setScopeHostPairs(scope.pairs);
    runtime.scope = approvedHosts;
  }

  // Hot-reload de scope.txt GATEADO (ver scopeAdded): quitar hosts se aplica solo; AGREGAR requiere
  // al operador — confirmación en TUI, y rechazo en run headless (fail-closed). Así una escritura del
  // modelo sobre su propio allowlist no tiene efecto, venga del tool de escritura o de bash.
  function refreshRetired(ctx: ExtensionContext): void {
    const ws = activeWorkspace();
    if (!ws || pending || ws.dir !== workspaceDir(rootDir(), ws.name)) { retired = []; return; }
    try {
      const result = retiredTargets(rootDir(), ws.name, approvedHosts);
      retired = result.retired;
      if (result.fresh && ctx.hasUI) ctx.ui.notify(t("GEKKO: cambió el objetivo. El modelo revalidará flags, tickets y notas de {hosts} antes de usarlos.", { hosts: retired.map(h => oneLine(h)).join(", ") }), "warning");
    } catch (error) { console.error(`[gekko-guard] objetivos anteriores: ${oneLine(String(error))}`); }
  }

  async function reloadScope(ctx: ExtensionContext): Promise<void> {
    let mt = 0;
    try { mt = statSync(scopePath).mtimeMs; } catch { return; } // sin archivo → mantener el último scope
    if (mt === scopeMtime) return;
    scopeMtime = mt; gs.scopeMtime = mt;                        // visto: no re-preguntar en cada llamada
    const text = scopeText(scopePath), hosts = hostsOf(text);
    const added = scopeAdded(approvedHosts, hosts);
    if (added.length) {
      const shown = added.map((h) => oneLine(h)).join(", "); // líneas escritas por el modelo: sin controles en el diálogo, el panel ni stderr
      const okc = ctx.hasUI && await ctx.ui.confirm(t("GEKKO · cambio de scope"),
        t("scope.txt agrega {hosts}. El modelo NO puede ampliar su propio scope. ¿Lo autorizás vos?", { hosts: shown }));
      if (!okc) { // rechazar la ampliación no revierte una baja de la misma edición: las bajas valen solas (REQ-SCP-002)
        adoptReviewedScope(retainedScope(approvedText, hosts));
        // El archivo puede haber cambiado durante el diálogo: aplicar sus bajas ahora, sin aceptar ninguna alta nueva.
        adoptReviewedScope(retainedScope(approvedText, hostsOf(scopeText(scopePath))));
        runtime.lastBlock = `GEKKO: ampliación de scope RECHAZADA (${shown}) — sigue vigente el scope anterior, menos lo que el archivo quitó`;
        console.error(`[gekko-guard] ${runtime.lastBlock}`);
        await pushEgressScope();
        warnBridgeSnapshot(ctx);
        render(ctx);
        return;
      }
    }
    scope = scopeFromHosts(hosts, text); // los MISMOS hosts (y sus nombres) que vio el operador en el diálogo: nada se relee tras el await (REQ-SCP-004)
    approvedHosts = hosts; gs.approvedHosts = hosts;
    approvedText = text; gs.approvedText = text;
    setScopeHostPairs(scope.pairs);
    runtime.scope = hosts;
    await pushEgressScope(); // spec 030: el filtro del lateral recibe el mismo scope que acaba de quedar vigente
    warnBridgeSnapshot(ctx);
    refreshRetired(ctx);
    render(ctx);
  }

  async function confirmAdmission(ctx: ExtensionContext, toolName: string, cls: ChangeClass, reason: string, cmd: string): Promise<boolean> {
    const duration = currentDuration(runtime, process.env.GEKKO_POLICY_MINS);
    // A malformed environment value must not silently acquire the fallback duration on a remote channel:
    // preserve the local confirmation, which has no remotely advertised duration to misrepresent.
    const rawPolicyMins = process.env.GEKKO_POLICY_MINS;
    const remoteDurationIsValid = remoteDurationValid(rawPolicyMins);
    const telegramEligible = ctx.mode === "tui" && process.env.GEKKO_EXEC === "toolbox" && approvalServer !== undefined
      && remoteDurationIsValid && typeof duration === "number" && POLICY_TECHNIQUES.some((technique) => technique.key === cls);
    if (!telegramEligible) {
      const okc = await ctx.ui.confirm(t("GEKKO · modo {mode}", { mode: runtime.mode.effective.toUpperCase() }), reason);
      if (!okc) return false;
      audit(toolName, "confirmado", cls, cmd);
      return true;
    }
    const meta: PromptMeta = { technique: cls, duration, exec: "toolbox" };
    let opened: OpenPrompt | undefined, resolved = false;
    const resolveNotice = () => {
      if (!opened || resolved) return;
      resolved = true; approvalPrompts.delete(opened.id); notifyApproval("resolved", opened.id, meta);
    };
    let answer;
    try {
      answer = await operatorConfirm(ctx.ui, t("GEKKO · modo {mode}", { mode: runtime.mode.effective.toUpperCase() }), reason, meta, {
        onOpen: (prompt) => { opened = prompt; approvalPrompts.set(prompt.id, { prompt, meta }); notifyApproval("dialog", prompt.id, meta); },
      });
    } finally { resolveNotice(); }
    if (answer.channel === "telegram") {
      audit("telegram", answer.approved ? "confirmado" : "rechazado", cls,
        `user=${answer.user ?? ""} scope=${answer.scope} duration=${duration}`);
    }
    if (!answer.approved) return false;
    // Grant-only: toggleTechnique would revoke an existing grant.
    if (answer.channel === "telegram" && answer.scope === "technique" && !policyChecked(runtime.auth, cls, Date.now())) {
      runtime.auth = toggleTechnique(runtime.auth, cls, Date.now(), duration);
      render(ctx);
    }
    audit(toolName, answer.channel === "telegram" ? `confirmado:telegram:${answer.scope}` : "confirmado", cls, cmd);
    return true;
  }

  // Activity + KB observability (AC05/AC07): driven by REAL execution events. Blocked calls never
  // reach execution, so they never inflate activity or KB — only genuinely-run tools count. KB
  // records read/grep/find/ls paths that resolve under kb/ (recordKb ignores every other tool).
  pi.on("tool_execution_start", (ev, ctx) => {
    lastCtx = ctx;                                // keep the live refresher's ctx fresh
    // Un "turno" = una ronda del agente: cada vez que el modelo vuelve a actuar tras quedar inactivo
    // (inflight 0→1). `before_agent_start` NO sirve: en runs autónomos dispara una sola vez (plan §,
    // "puede no ejecutarse entre dos iteraciones"). Herramientas en paralelo de una misma generación
    // cuentan como UN turno (sólo la 1ª ve inflight vacío). Se reinicia por sesión.
    if (runtime.activity.inflight.size === 0) runtime.turns += 1;
    onToolStart(runtime.activity, ev.toolCallId, ev.toolName, Date.now());
    const args = ev.args as Record<string, unknown> | undefined;
    const p = args?.path;
    if (typeof p === "string") recordKb(runtime.kb, ctx.cwd, realpathSync, ev.toolName, p, Date.now(), "main");
    // KB leída vía shell (bash/session: `cat kb/..`, `grep .. kb/`) — el tool de lectura no se usa en
    // runs autónomos, así que sin esto el contador nunca se mueve. Parsea el string del comando.
    const cmd = args?.command ?? args?.input;
    if (typeof cmd === "string") recordKbFromCommand(runtime.kb, ctx.cwd, realpathSync, cmd, Date.now(), "main");
    render(ctx);
  });
  pi.on("tool_execution_end", (ev, ctx) => {
    onToolEnd(runtime.activity, ev.toolCallId, ev.isError ? "error" : "ok");
    const run = subagents.run;
    if (run && run.toolCallId === ev.toolCallId) {
      subagents.run = null;
      if (ctx.hasUI) ctx.ui.notify(t("GEKKO: {agent} terminó; archivos cambiados: {files}", { agent: run.type, files: [...run.changed].join(", ") || t("ninguno") }), "info");
    }
    runtime.counts[ev.isError ? "error" : "ok"] += 1; // card SESIÓN (spec 008); los bloqueos se cuentan en deny()
    render(ctx);
  });

  mountResultEnforcement({
    gs, state, limits, kbTrust, kbRoot: KB_ROOT, pendingNote: PENDING_NOTE, repoRoot: guardRepoRoot,
    harness, sessionCwd, allowDestructive, allowSubagents: subagentsEnabled, subagents, allowSelfEdit,
    panelForced, faultInject, scope: () => scope, reloadScope, confirmAdmission,
    lastContext: () => lastCtx, render,
    pending: () => pending, ready: () => ready, configuring: () => configuring,
    isHostUncontainedNow, audit,
  });
}
