/**
 * gekko-guard — punto de entrada estable de la gobernanza Pi.
 *
 * La fachada conserva la API pública histórica. La implementación se divide en:
 * - exec-control: transiciones de modo, egress y ciclo de vida de la toolbox;
 * - tui-appearance: persistencia y aplicación de preferencias visuales;
 * - tui-host: singleton, overlays, comandos, temporizadores y hooks de Pi;
 * - source-contracts: invariantes estructurales verificadas por el selftest.
 *
 * Los módulos puros preexistentes siguen siendo la única implementación de las
 * reglas de scope, firewall, límites, KB, subagentes y parsing de shell.
 */
import type { ExtensionAPI, ExtensionContext, ToolCallEvent, ToolResultEvent } from "@earendil-works/pi-coding-agent";
import { statSync } from "node:fs";
import { BRUTEFORCE_DENY, admitChange, authorizedFor, classifyChanges, mimicryNote, resetMode, runtime } from "./gekko-panel.ts";
import { checkLocalToolInput, parseExecMode, parseLedgerCliArgv } from "./gekko-workspace.ts";
import { toolboxBashBlock } from "./guard/decide.ts";
import { scriptBodies } from "./guard/firewall.ts";
import { harnessWriteBlock } from "./guard/harness.ts";
import { checkLimits, newState, recordResult, tokensOf } from "./guard/limits.ts";
import { mountGuardTuiHost, pendingKbRead, POST_COMPACT_NOTE, type GuardBaseline, type GuardHostState, type GuardResultBindings } from "./guard/tui-host.ts";
import { GUARD_SINGLETON_KEY, checkToolbox, decideWithOwnIps, getGuardExecState, productionTelegramNotifier, type TelegramNotifier } from "./guard/exec-control.ts";
import { COORD_FAIL_CLOSED_TEXT, COORD_TOOLS, formatCoordToolResult } from "./guard/coord-format.ts";
import { fenceNote, kbVerifiedRead, kbWrap, sanitizeContent } from "./guard/kb-verified.ts";
import { containerRuntimeBlock, coordEnvBlock, launchEnvironmentBlock, operatorToolBlock } from "./guard/operator-tools.ts";
import { t } from "./panel/i18n.ts";
import { LOCAL_TOOLS, hostsOf, onGuardError, resultPolicy, scanInput, scopeText } from "./guard/scope.ts";
import { SUBAGENTS_DENY, SUBAGENT_TOOLS, fileSubagentBlock, isAgentsCommand, isSubagentMention } from "./guard/subagents.ts";
import { mountProviderNotice } from "./guard/provider-notice.ts";
import { stopOwnedProcesses } from "./guard/tui-bridge.ts";

export {
  COORD_DIAG_CODES,
  COORD_FAIL_CLOSED_TEXT,
  COORD_TOOLS,
  formatCoordInboxBatch,
  formatCoordToolResult,
  type FormattedCoordInbox,
} from "./guard/coord-format.ts";
export {
  getContainerLocalIps,
  getContainerNetIps,
  setContainerLocalIps,
  setContainerNetIps,
} from "./guard/container-state.ts";
export {
  decide,
  matchesWildcard,
  namesHost,
  toolboxBashBlock,
} from "./guard/decide.ts";
export {
  DELIM_CLOSE,
  DELIM_OPEN,
  KB_CLOSE,
  KB_OPEN,
  kbFlagged,
  processContent,
  sanitize,
  scriptBodies,
  wrap,
} from "./guard/firewall.ts";
export {
  absolutePath,
  harnessPaths,
  type HarnessPaths,
  harnessWriteBlock,
  resolveThroughLinks,
  shellWriteTargets,
  type TargetScan,
  type WriteTarget,
} from "./guard/harness.ts";
export {
  fenceNote,
  type KbTrust,
  kbVerifiedRead,
  kbWrap,
  loadKbTrust,
  sanitizeContent,
} from "./guard/kb-verified.ts";
export {
  checkLimits,
  fingerprint,
  forgetLoops,
  type GuardState,
  intEnv,
  type Limits,
  newState,
  recordResult,
  resetState,
  tokensOf,
} from "./guard/limits.ts";
export {
  containerRuntimeBlock,
  coordEnvBlock,
  launchEnvironmentBlock,
  operatorToolBlock,
} from "./guard/operator-tools.ts";
export {
  getOsShellSwitches,
  osShellsActive,
  osTmuxNotice,
  setOsShellSwitches,
} from "./guard/os-shells.ts";
export {
  type Cidr,
  collectStrings,
  destructiveReason,
  HYPHEN_HOST_IP_RE,
  ipIntToDotted,
  ipToInt,
  isVersionPrefix,
  LIST_RE,
  loadScope,
  localScope,
  maskFor,
  onGuardError,
  parseContainerIps,
  parseScopeLine,
  parseTarget,
  PREFIXED_HOST_IP_RE,
  resultPolicy,
  scanInput,
  type Scope,
  scopeAdded,
  shortIpv4Matches,
  touchesLoot,
} from "./guard/scope.ts";
export {
  type Command,
  commandOf,
  expandBraces,
  globRegExp,
  HAS_GLOB,
  HOST_SHELL_TOOLS,
  SHELL_TOOLS,
  type ShellSegment,
  shellSegments,
} from "./guard/shell-parse.ts";
export {
  SUBAGENT_TOOLS,
  SUBAGENTS_DENY,
  findSubagentSchedules,
  isAgentsCommand,
  isSubagentMention,
} from "./guard/subagents.ts";
export {
  inspectClientWorkspace,
  mountProviderNotice,
  providerNoticeRecordPath,
  resolveProviderTarget,
  type ClientInspection,
  type ProviderTarget,
} from "./guard/provider-notice.ts";
export {
  type ContainerLookup,
  type ExecChange,
  type ExecDialog,
  type ExecRun,
  type ExecRunResult,
  type TelegramNotifier,
  activeWorkspace,
  changeEgressMode,
  changeToOs,
  changeToToolbox,
  checkToolbox,
  currentEgressMode,
  execDeps,
  execDialogView,
  lookupContainer,
  netRecorder,
  parseAgentsCommand,
  parseInternetCommand,
  pushEgressScope,
  decideWithOwnIps,
  refreshContainerIps,
  remoteDurationValid,
  scopeHostPairsNow,
  setScopeHostPairs,
  toolboxOff,
  toolboxStatusText,
} from "./guard/exec-control.ts";
export {
  coordPathViolations,
  execPathViolations,
} from "./guard/source-contracts.ts";
export {
  pendingKbRead,
  POST_COMPACT_NOTE,
} from "./guard/tui-host.ts";

export function getGuardSingleton(): GuardHostState {
  const global = globalThis as Record<symbol, GuardHostState | undefined>;
  const current = global[GUARD_SINGLETON_KEY];
  if (!current?.registeredApis || !current.state) {
    global[GUARD_SINGLETON_KEY] = Object.assign({
      scopePath: null, scopeMtime: 0, approvedHosts: [], approvedText: "", lastToolboxCheckAt: 0, postCompactPending: false,
    }, current, {
      registeredApis: new WeakSet<ExtensionAPI>(), state: current?.state ?? newState(),
      exec: current?.exec ?? getGuardExecState(), bridge: current?.bridge ?? {},
    });
  }
  const singleton = global[GUARD_SINGLETON_KEY]!;
  singleton.exec ??= getGuardExecState();
  singleton.bridge ??= {};
  return singleton;
}

export function resetGuardSingletonForTest(): void {
  const global = globalThis as Record<symbol, GuardHostState | undefined>;
  global[GUARD_SINGLETON_KEY]?.stopLiveTimers?.();
  if (global[GUARD_SINGLETON_KEY]?.bridge) stopOwnedProcesses(global[GUARD_SINGLETON_KEY].bridge);
  if (global[GUARD_SINGLETON_KEY]) global[GUARD_SINGLETON_KEY].postCompactPending = false;
  delete global[GUARD_SINGLETON_KEY];
  runtime.skipContainment = false;
  runtime.configuring = false;
}

function prepareScopeBaseline(singleton: GuardHostState, scopePath: string, pending: boolean): GuardBaseline {
  if (pending) return { scopeMtime: 0, approvedHosts: [], approvedText: "" };
  if (singleton.scopePath !== scopePath) {
    singleton.scopePath = scopePath;
    try { singleton.scopeMtime = statSync(scopePath).mtimeMs; } catch { singleton.scopeMtime = 0; }
    singleton.approvedText = scopeText(scopePath);
    singleton.approvedHosts = hostsOf(singleton.approvedText);
    singleton.state = newState();
    singleton.lastToolboxCheckAt = 0;
  }
  return {
    scopeMtime: singleton.scopeMtime,
    approvedHosts: singleton.approvedHosts,
    approvedText: singleton.approvedText,
  };
}

function mountResultEnforcement(pi: ExtensionAPI, bindings: GuardResultBindings): void {
  const { state, limits, kbTrust, lastContext, render } = bindings;
  // Spec 097 AC15: en toolbox, las rutas de subagente no pueden saltarse el guard.
  pi.on("input", async (ev, ctx) => {
    try {
      if (bindings.pending() || bindings.configuring() || bindings.isHostUncontainedNow()
        || parseExecMode(process.env.GEKKO_EXEC ?? null) === "os") return { action: "continue" as const };
      const text = typeof ev.text === "string" ? ev.text : "";
      const handle = isSubagentMention(text);
      if (handle !== null) {
        if (ctx.hasUI) ctx.ui.notify(t("GEKKO: mención @{handle} bloqueada en modo toolbox (los subagentes corren sin guard; spec 097 AC15).", { handle }), "warning");
        return { action: "handled" as const };
      }
      if (isAgentsCommand(text)) {
        if (ctx.hasUI) ctx.ui.notify(t("GEKKO: /agents bloqueado en modo toolbox (spec 097 AC15)."), "warning");
        return { action: "handled" as const };
      }
      return { action: "continue" as const };
    } catch {
      try { if (ctx.hasUI) ctx.ui.notify(t("GEKKO: error interno al evaluar input en modo toolbox — entrada retenida (fail-closed)."), "error"); } catch { /* ignore */ }
      return { action: "handled" as const };
    }
  });
  pi.on("user_bash", () => {
    if (!bindings.pending() && !bindings.configuring()) return;
    const reason = bindings.pending() ? "Configuración pendiente" : "Configuración en curso";
    bindings.audit("user_bash", "bloqueado", reason, "");
    return { result: { output: `GEKKO: ${reason}`, exitCode: 1, cancelled: false, truncated: false } };
  });
  pi.on("input", (ev) => bindings.pending() && (!bindings.ready() || bindings.configuring() || ev.text.trimStart().startsWith("/"))
    ? { action: "handled" as const } : undefined);

  pi.on("tool_call", async (ev: ToolCallEvent, ctx: ExtensionContext) => {
    const input = (ev.input ?? {}) as Record<string, unknown>;
    const deny = (reason: string) => {
      runtime.lastBlock = reason; runtime.counts.blocked += 1; console.error(`[gekko-guard] BLOCK ${ev.toolName}: ${reason}`);
      bindings.audit(ev.toolName, "bloqueado", reason, bindings.pending() ? "" : scanInput(input));
      render(ctx); return { block: true, reason };
    };
    // LOCAL_TOOLS = escritura/lectura del workspace propio, no acciones contra el target: no se
    // escanean deny/scope (escribir un PoC o notas que mencionen una IP o 'rm -rf' no es ejecutarlo;
    // la ejecución pasa por bash). El firewall ya los confía igual. Los límites sí aplican a todo.
    try {
      if (bindings.faultInject) throw new Error("fault-injection (GEKKO_GUARD_FAULT) — prueba de fail-closed");
      if (bindings.pending() || bindings.configuring()) {
        if (bindings.pending() && bindings.ready() && runtime.guard.ok && !bindings.configuring()
          && ev.toolName === "read" && pendingKbRead(bindings.kbRoot, input.path, ctx.cwd)) {
          const limit = checkLimits(state, ev.toolName, input, limits);
          return limit.block ? deny(limit.reason!) : undefined;
        }
        return deny(bindings.pending() ? `GEKKO: ${bindings.pendingNote}` : "GEKKO: configuración en curso");
      }
      await bindings.reloadScope(ctx); // dentro del try: si el reload falla, el guard cae fail-closed, no pasa la llamada
      const skipNow = bindings.isHostUncontainedNow();
      if (SUBAGENT_TOOLS.has(ev.toolName) && !bindings.allowSubagents()) return deny(SUBAGENTS_DENY);
      const isFileSubagentCall = SUBAGENT_TOOLS.has(ev.toolName) && bindings.subagents.contained();
      if (isFileSubagentCall) {
        if (ctx.mode !== "tui") return deny("GEKKO: en toolbox los subagentes sólo arrancan desde la TUI local.");
        const reason = fileSubagentBlock(ev.toolName, input, bindings.subagents.run);
        if (reason) return deny(reason);
      }
      if (LOCAL_TOOLS.has(ev.toolName) && !skipNow && parseExecMode(process.env.GEKKO_EXEC ?? null) === "toolbox") {
        const bound = checkLocalToolInput(ev.toolName, input, ctx.cwd ?? process.cwd(), {
          wsDir: process.env.GEKKO_WORKSPACE_DIR || undefined,
          repoRoot: bindings.repoRoot,
          allowSelfEdit: bindings.allowSelfEdit,
          skipContainment: skipNow,
        });
        if (!bound.ok) return deny(bound.reason);
      }
      if (ev.toolName === "bash" && typeof input.command === "string" && input.command.includes("findings.py") && process.env.GEKKO_WORKSPACE_DIR) {
        const lp = parseLedgerCliArgv(input.command, ctx.cwd ?? process.cwd(), process.env.GEKKO_WORKSPACE_DIR, bindings.repoRoot);
        if (lp?.kind === "reject") return deny(lp.reason);
      }
      // Spec 097 (AC13): en no-TUI (headless/RPC), revalidar checkToolbox cada <= 5000 ms antes de ejecutar bash/session_*.
      if (ctx.mode !== "tui" && !skipNow && (ev.toolName === "bash" || ev.toolName.startsWith("session_"))
        && parseExecMode(process.env.GEKKO_EXEC ?? null) === "toolbox" && runtime.exec?.state === "lista") {
        const nowMs = Date.now();
        if (nowMs - bindings.gs.lastToolboxCheckAt >= 5000) {
          bindings.gs.lastToolboxCheckAt = nowMs;
          await checkToolbox();
          if (runtime.exec?.state !== "lista") return deny(`GEKKO: toolbox caída (${runtime.exec?.reason ?? "verificación fallida"}) — ejecución bloqueada`);
        }
      }
      if (!bindings.allowSelfEdit) {
        const hostCwd = ctx.cwd ?? process.cwd();
        const sessionTool = ev.toolName === "session_new" || ev.toolName === "session_send";
        const hw = harnessWriteBlock(ev.toolName, input, bindings.harness, sessionTool && bindings.sessionCwd !== undefined ? bindings.sessionCwd : hostCwd);
        if (hw) return deny(hw);
      }
      const scope = bindings.scope();
      if (!LOCAL_TOOLS.has(ev.toolName) && !COORD_TOOLS.has(ev.toolName)) {
        const d = await decideWithOwnIps(input, scope, bindings.allowDestructive); // stages 1-3 (deny-wins)
        if (d.block) return deny(d.reason!);
        const tb = toolboxBashBlock(ev.toolName, input, scope.approved, scope.names, scope.wildcards);
        if (tb) return deny(tb);
        const rt = containerRuntimeBlock(ev.toolName, input) ?? operatorToolBlock(ev.toolName, input) ?? launchEnvironmentBlock(ev.toolName, input) ?? coordEnvBlock(ev.toolName, input);
        if (rt) return deny(rt);
        const hay = scanInput(input);
        const cmd = typeof input.command === "string" ? input.command : hay;
        if (classifyChanges(hay).includes("bruteforce") && !authorizedFor(runtime.auth, cmd, "bruteforce", Date.now()))
          return deny(BRUTEFORCE_DENY);
        const dirs = [ctx.cwd, process.cwd(), process.env.GEKKO_WORKSPACE_DIR].filter((d): d is string => typeof d === "string" && d !== "");
        if (scriptBodies(hay, dirs).some((body) => classifyChanges(body).includes("bruteforce") && !authorizedFor(runtime.auth, body, "bruteforce", Date.now())))
          return deny(BRUTEFORCE_DENY);
        if (ctx.hasUI || bindings.panelForced) {
          const adm = admitChange(runtime.mode.effective, hay, runtime.auth, Date.now(), ctx.hasUI, cmd);
          if (adm.action === "block") return deny(adm.reason);
          if (adm.action === "confirm") {
            const approved = await bindings.confirmAdmission(ctx, ev.toolName, adm.cls, adm.reason, cmd);
            if (!approved) return deny(`${adm.reason} — operador rechazó`);
          } else {
            const cls = classifyChanges(hay);
            if (cls.length) bindings.audit(ev.toolName, "auto-aprobado", cls.join("+"), cmd);
          }
        }
      }
      const l = checkLimits(state, ev.toolName, input, limits); // stage 4 (stateful: loop/caps)
      if (l.block) return deny(l.reason!);
      if (isFileSubagentCall) {
        const type = String(input.subagent_type);
        bindings.subagents.run = { type, toolCallId: ev.toolCallId, changed: new Set() };
        if (ctx.hasUI) ctx.ui.notify(t("GEKKO: subagente {agent} en marcha", { agent: type }), "info");
      }
    } catch (e) {
      const r = onGuardError(e);
      runtime.guard = r.guard;
      resetMode(runtime.mode);
      return deny(r.reason);
    }
  });

  pi.on("tool_result", (ev: ToolResultEvent) => {
    state.tokens += tokensOf((ev as { usage?: unknown }).usage);
    if (COORD_TOOLS.has(ev.toolName)) {
      let formatted: { content: Array<{ type: "text"; text: string }>; failed: boolean };
      try { formatted = formatCoordToolResult(ev.toolName, ev.content as Array<{ type?: string; text?: string }> | undefined); }
      catch { formatted = { content: [{ type: "text", text: COORD_FAIL_CLOSED_TEXT }], failed: true }; }
      if (formatted.failed) {
        runtime.guard = { present: true, ok: false };
        resetMode(runtime.mode);
        const ctx = lastContext();
        if (ctx) render(ctx);
      }
      return { content: formatted.content };
    }
    if (!LOCAL_TOOLS.has(ev.toolName)) {
      const text = (ev.content ?? []).map((part) => part?.type === "text" ? part.text ?? "" : "").join("\n");
      recordResult(state, ev.toolName, ev.input, text, limits);
    }
    const ctx = lastContext();
    let kbText: string | null = null;
    try { kbText = kbVerifiedRead(kbTrust, ev.toolName, ev.input ?? {}, ev.content, ctx?.cwd ?? process.cwd()); }
    catch { /* camino fail-closed normal */ }
    if (kbText !== null) return { content: [{ type: "text", text: kbWrap(kbText) }] };
    const policy = resultPolicy(ev.toolName, ev.input ?? {}, ctx?.cwd ?? process.cwd());
    if (policy === "pass" || !ev.content?.length) {
      if (!bindings.gs.postCompactPending) return;
      bindings.gs.postCompactPending = false;
      return {
        content: [{ type: "text", text: POST_COMPACT_NOTE }, ...((ev.content as Array<{ type: "text"; text: string }> | undefined) ?? [])],
        ...(ev.structuredContent !== undefined ? { structuredContent: ev.structuredContent } : {}),
      };
    }
    const sanitized = sanitizeContent(ev.content, policy === "fence");
    const note = policy === "fence" && !sanitized.failed ? fenceNote(ev.content) : null;
    if (note) sanitized.content.push({ type: "text", text: note });
    if (sanitized.failed) {
      runtime.guard = { present: true, ok: false };
      resetMode(runtime.mode);
      if (ctx) render(ctx);
    }
    const mimicry = mimicryNote(ev.toolName, sanitized.content);
    if (mimicry) {
      runtime.lastBlock = mimicry;
      console.error(`[gekko-guard] ${mimicry}`);
      if (ctx) render(ctx);
      sanitized.content.unshift({ type: "text", text: `[GEKKO] ${mimicry}` });
    }
    if (bindings.gs.postCompactPending) {
      bindings.gs.postCompactPending = false;
      sanitized.content.unshift({ type: "text", text: POST_COMPACT_NOTE });
    }
    return ev.structuredContent !== undefined && !sanitized.failed
      ? { content: sanitized.content, structuredContent: ev.structuredContent }
      : { content: sanitized.content };
  });
}

export function createGekkoGuard(pi: ExtensionAPI, telegramNotifier: TelegramNotifier = productionTelegramNotifier) {
  const singleton = getGuardSingleton();
  if (singleton.registeredApis.has(pi)) return;
  singleton.registeredApis.add(pi);
  singleton.stopLiveTimers?.();
  // Pi completa getFlag después de cargar la extensión: la función debe seguir viva tras /reload.
  const hasGetFlag = typeof (pi as { getFlag?: unknown }).getFlag === "function";
  singleton.exec.computeSkipAuthorized = () => {
    let authorized = runtime.skipContainment === true && !hasGetFlag;
    if (hasGetFlag) {
      try { authorized = Boolean((pi as { getFlag: (name: string) => unknown }).getFlag("dangerously-skip-containment")); }
      catch { authorized = false; }
    }
    runtime.skipContainment = authorized;
    return authorized;
  };
  singleton.exec.computeSkipAuthorized();
  mountProviderNotice(pi);
  return mountGuardTuiHost(pi, telegramNotifier, singleton, singleton.exec.computeSkipAuthorized,
    (bindings) => mountResultEnforcement(pi, bindings), prepareScopeBaseline);
}

export default function gekkoGuard(pi: ExtensionAPI) { createGekkoGuard(pi); }

if (process.env.GEKKO_GUARD_SELFTEST) void import("./gekko-guard-selftest.ts").then((m) => m.runGuardSelftest());
