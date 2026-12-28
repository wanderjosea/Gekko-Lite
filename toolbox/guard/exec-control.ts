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
  mergeAppearancePrefs, mimicryNote, newActivity, newKbLog, nextDuration, nextShellState, onToolEnd, onToolStart, oneLine,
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
import { t } from "../panel/i18n.ts";
import {
  appendFileSync, closeSync, constants as fsConstants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync,
  renameSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { execFile, execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolCallEvent, ToolResultEvent } from "@earendil-works/pi-coding-agent";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { type OpenPrompt, type PromptMeta, operatorConfirm, startApprovalServer } from "../gekko-telegram-approval.ts";
import { COORD_FAIL_CLOSED_TEXT, COORD_TOOLS, formatCoordToolResult } from "./coord-format.ts";
import { containerLocalIps, containerNetIps, setContainerLocalIps, setContainerNetIps } from "./container-state.ts";
import { decide, toolboxBashBlock } from "./decide.ts";
import { processContent, scriptBodies } from "./firewall.ts";
import { harnessPaths, harnessWriteBlock, resolveThroughLinks } from "./harness.ts";
import { fenceNote, kbVerifiedRead, kbWrap, loadKbTrust, sanitizeContent } from "./kb-verified.ts";
import { type Limits, checkLimits, forgetLoops, intEnv, newState, recordResult, resetState, tokensOf } from "./limits.ts";
import { containerRuntimeBlock, coordEnvBlock, launchEnvironmentBlock, operatorToolBlock } from "./operator-tools.ts";
import { envFlag, osShellsActive, osTmuxNotice, toOsBlockNote } from "./os-shells.ts";
import { type Cidr, LOCAL_TOOLS, hostsOf, localScope, onGuardError, parseScopeLine, resultPolicy, scanInput, scopeAdded, scopeFromHosts, scopeText } from "./scope.ts";
import { GUARD_SINGLETON_KEY, SUBAGENTS_DENY, SUBAGENT_TOOLS, findSubagentSchedules, isAgentsCommand, isSubagentMention } from "./subagents.ts";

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


export type TelegramNotifier = {
  probe: () => Promise<{ configured: boolean; running: boolean }>;
  ensure: (input: { root: string; ws: string }) => Promise<{ ok: boolean }>;
};
export const productionTelegramNotifier: TelegramNotifier = Object.freeze({ probe: probeNotifier, ensure: ensureNotifier });

// The remote channel must use the exact duration parser that initializes currentDuration.
// Normalize only leading zeroes to distinguish its fallback (60) from an explicit valid value.
export function remoteDurationValid(raw: string | undefined): boolean {
  if (raw === undefined) return true;
  const parsed = policyMinsFromEnv(raw);
  return raw.trim().replace(/^0+(?=\d)/, "") === String(parsed);
}
// ── Spec 040 (REQ-SCP-005): direcciones de interfaz del CONTENEDOR del toolbox, siempre in-scope ──
// En modo toolbox el guard corre en el HOST, así que localScope()/networkInterfaces() ve las interfaces
// del host pero NO la tun0/eth0 del contenedor donde el modelo ejecuta: un callback a la propia IP del
// contenedor (reverse shell / listener) caía fuera de scope y el operador tenía que agregarla a mano.
// Se leen del contenedor en el mismo temporizador que checkToolbox (sólo con TUI) y se suman al scope
// que ve decide. Fail-closed: si no se pueden leer, el conjunto queda vacío (una IP del contenedor se
// bloquea, nunca se asume «propia» sin leerla de una interfaz real). No ensancha el allowlist de
// objetivos: sólo agrega las direcciones del propio netns del modelo.
let refreshingIps: Promise<void> | null = null;
// Lee las interfaces del contenedor del toolbox y actualiza containerLocalIps. Mismo gateo que
// checkToolbox (modo toolbox + estado lista + id de contenedor válido); fuera de eso, o si falla,
// el conjunto queda vacío. No cambia el estado del toolbox ni su contrato de llamadas a docker.
// Dos lecturas a la vez comparten una: la segunda espera, no vacía el conjunto.
export function refreshContainerIps(): Promise<void> {
  return refreshingIps ??= readContainerIps().finally(() => { refreshingIps = null; });
}
async function readContainerIps(): Promise<void> {
  const id = process.env.GEKKO_TOOLBOX, ws = activeWorkspace();
  if (parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox" || runtime.exec?.state !== "lista"
      || id === undefined || !CONTAINER_ID_RE.test(id) || !ws) { setContainerLocalIps([]); setContainerNetIps({ toolboxIp: null, vpnIp: null }); return; }
  try {
    // Desde el lateral gekko-net-<ws>: comparte el netns del contenedor del modelo y el modelo no tiene shell en él. Dentro de
    // gekko-tb el modelo es root y podría falsear `ip` para meter cualquier dirección en el scope del guard.
    const r = await execDeps.run("docker", ["exec", netName(ws.name), "ip", "-4", "-json", "addr"], 3000);
    const parsed = r.code === 0 ? (parseIpAddr(r.out) ?? []) : [];
    setContainerLocalIps(parsed.map((a) => ({ net: a.ip, mask: 0xffffffff })));
    setContainerNetIps(extractContainerNetIps(parsed));
  } catch { setContainerLocalIps([]); setContainerNetIps({ toolboxIp: null, vpnIp: null }); }
} // devuelven CONTENIDO de archivo → siempre cercado (ver resultPolicy)

// `decide` con las direcciones propias de AHORA: la VPN puede subir o cambiar con Pi abierto. Leerlas sólo al cargar el scope
// bloqueaba el callback a la propia tun0 hasta que el operador editaba scope.txt.
export async function decideWithOwnIps(input: Record<string, unknown>, scope: ReturnType<typeof scopeFromHosts>, allowDestructive: boolean): Promise<ReturnType<typeof decide>> {
  const run = () => decide(input, { ips: [...scope.approved, ...localScope().ips, ...containerLocalIps] }, allowDestructive);
  const first = run();
  if (!first.block || !first.reason?.includes("fuera de scope") || parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox") return first;
  await refreshContainerIps();
  return run();
}

// ───────── modo de ejecución en vivo (spec 014) ─────────
// El modo de un Pi en marcha vive en memoria (GEKKO_EXEC, GEKKO_TOOLBOX y runtime.exec, siempre juntos) y sólo lo cambian
// Alt+W, el overlay de /gekko-policy y /gekko-toolbox. Ninguna tool del modelo llega a estas funciones.
export type ExecRunResult = { code: number | null; out: string; err: string; timedOut: boolean };
export type ExecRun = (file: string, args: string[], timeoutMs: number, lockFd?: number) => Promise<ExecRunResult>;
export type ExecSpawn = typeof spawn;
export type ExecChange = { ok: boolean; note: string; filterApplied?: boolean };
export type ContainerLookup = { kind: "absent" } | { kind: "found"; id: string; running: boolean } | { kind: "error"; reason: string };

const realExecRun: ExecRun = (file, args, timeoutMs, lockFd) => new Promise((resolve) => {
  if (lockFd !== undefined) {
    // El CLI comparte la descripción de archivo bloqueada durante el arranque. execFile no permite pasar fd 3.
    const child = spawn(file, args, { stdio: ["ignore", "pipe", "pipe", lockFd], timeout: timeoutMs,
      env: { ...process.env, GEKKO_CONFIG_LOCK: "3" } });
    let out = "", err = "", overflow = false;
    const collect = (text: string, data: string) => {
      if (text.length + data.length <= 1024 * 1024) return text + data;
      overflow = true;
      child.kill();
      return "";
    };
    child.stdout!.setEncoding("utf8").on("data", data => { out = collect(out, data); });
    child.stderr!.setEncoding("utf8").on("data", data => { err = collect(err, data); });
    child.once("error", e => resolve({ code: null, out: "", err: e.message, timedOut: false }));
    child.once("close", code => resolve({ code: overflow ? null : code, out, err: overflow ? "Salida excesiva del CLI" : err, timedOut: child.killed && !overflow }));
    return;
  }
  execFile(file, args, { encoding: "utf-8", timeout: timeoutMs, maxBuffer: 1024 * 1024, env: process.env }, (err, stdout, stderr) => {
    const failure = err as (NodeJS.ErrnoException & { killed?: boolean }) | null;
    const code = !failure ? 0 : failure.code === "ENOENT" ? 127 : typeof failure.code === "number" ? failure.code : null;
    resolve({ code, out: String(stdout ?? ""), err: String(stderr ?? "") || failure?.message || "", timedOut: failure?.killed === true });
  });
});
// Costura de prueba: el gate inyecta un docker/CLI falso y el arnés con docker real apunta `cli` a su copia del repo.
export const execDeps: { run: ExecRun; spawn: ExecSpawn; cli: string | null } = { run: realExecRun, spawn, cli: null };
// Spec 039 (REQ-WS-016): una línea del registro de red al cambiar de modo y tras empujar el scope al lateral. La captura es la del
// lanzador (`captureNetRecord`: host en `os`, el lateral gekko-net-<ws> en `toolbox`); la raíz es la del workspace activo. Nunca lanza.
// Costura de prueba: el selftest la cambia por un espía para que las llamadas a docker de los otros casos no cambien.
export const netRecorder: { capture: (mode: ExecMode) => Promise<boolean> } = {
  capture: async (mode) => {
    const ws = activeWorkspace(); // misma raíz que el lanzador (state_dir) y que el módulo de reportes (--root)
    return ws ? captureNetRecord(execDeps.run, process.env.GEKKO_WS_ROOT || fileURLToPath(new URL("../..", import.meta.url)), ws.name, mode) : false;
  },
};
const workspaceCli = (): string => execDeps.cli ?? `${process.cwd()}/toolbox/gekko-workspace.ts`;

export const NO_WORKSPACE_NOTE = "GEKKO: no hay workspace activo: sal de Pi y elige o crea uno en el menú del lanzador (tools/pi-hitl.sh); sin workspace no hay toolbox";
const REASON_MAX = 160;
export const boundedReason = (text: string): string => oneLine(text).trim().slice(0, REASON_MAX);
function failureReason(r: ExecRunResult, what: string): string {
  if (r.timedOut) return `${what}: plazo vencido`;
  if (r.code === 127) return `${what}: el programa no existe (¿está instalado y en el PATH?)`;
  return r.err.trim().split("\n")[0] || `${what}: terminó con código ${r.code}`;
}

// Un cambio nuevo invalida el resultado de un arranque o de una comprobación que ya iba en vuelo.
export type GuardExecState = {
  switchingEgress: boolean;
  bringingUp: boolean;
  checkingToolbox: boolean;
  execEpoch: number;
  egressQueue: Promise<unknown>;
  computeSkipAuthorized: () => boolean;
  hostsPushed: boolean;
  scopeHostPairs: [string, string][];
};
export { GUARD_SINGLETON_KEY };
export function getGuardExecState(): GuardExecState {
  const global = globalThis as Record<symbol, { exec?: GuardExecState } | undefined>;
  const holder = global[GUARD_SINGLETON_KEY] ??= {};
  return holder.exec ??= {
    switchingEgress: false, bringingUp: false, checkingToolbox: false, execEpoch: 0,
    egressQueue: Promise.resolve(), computeSkipAuthorized: () => runtime.skipContainment === true,
    hostsPushed: false, scopeHostPairs: [],
  };
}
function enqueueEgress<T>(fn: () => Promise<T>): Promise<T> {
  const state = getGuardExecState();
  const next = state.egressQueue.then(fn, fn);
  state.egressQueue = next.then(() => undefined, () => undefined);
  return next;
}
const workspaceRootForEgress = (): string => process.env.GEKKO_WS_ROOT || fileURLToPath(new URL("../..", import.meta.url));
export function currentEgressMode(): EgressMode | null { return parseEgressMode(process.env.GEKKO_EGRESS ?? null); }
export function parseInternetCommand(args: string): "toggle" | "internet" | "scope" | "invalid" {
  const word = args.trim().toLowerCase();
  if (word === "") return "toggle";
  if (word === "on" || word === "internet") return "internet";
  if (word === "off" || word === "scope") return "scope";
  return "invalid";
}
export function parseAgentsCommand(args: string): "toggle" | "on" | "off" | "invalid" {
  const word = args.trim().toLowerCase();
  if (word === "") return "toggle";
  if (word === "on" || word === "1" || word === "enable") return "on";
  if (word === "off" || word === "0" || word === "disable") return "off";
  return "invalid";
}
export function effectiveVpn(wsName: string | null): { active: boolean; source: string | null; invalid: boolean } {
  if (process.env.GEKKO_OVPN) return { active: true, source: process.env.GEKKO_OVPN, invalid: false };
  if (!wsName) return { active: false, source: null, invalid: false };
  try {
    const saved = readWorkspaceOvpn(workspaceRootForEgress(), wsName);
    return saved ? { active: true, source: saved, invalid: false } : { active: false, source: null, invalid: false };
  } catch {
    return { active: true, source: null, invalid: true };
  }
}

export function activeWorkspace(): { name: string; dir: string } | null {
  const name = process.env.GEKKO_WORKSPACE?.trim(), dir = process.env.GEKKO_WORKSPACE_DIR;
  return name && validWorkspaceName(name) && dir ? { name, dir } : null;
}

// El contenedor monta `exec`: un workspace activo legacy sin archivo hereda Toolbox (spec 097).
function ensureExecFile(dir: string, initial: ExecMode = "toolbox"): void {
  try { lstatSync(`${dir}/exec`); }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; writeExecMode(dir, initial); }
}
// Alt+W exige persistencia. El menú de políticas conserva el modo en memoria con aviso si falla el guardado.
function saveMode(dir: string, mode: ExecMode, done: string, strict = false): ExecChange {
  try { writeExecMode(dir, mode); return { ok: true, note: done }; }
  catch (e) {
    const error = `no se pudo guardar el modo: ${boundedReason((e as Error).message)}`;
    return strict ? { ok: false, note: error } : { ok: true, note: t("{done} ({error}. El próximo lanzamiento seguirá el archivo)", { done, error }) };
  }
}

export async function changeToToolbox(strict = false, lockFd?: number): Promise<ExecChange> {
  const ws = activeWorkspace();
  if (!ws) return { ok: false, note: t(NO_WORKSPACE_NOTE) };
  if (getGuardExecState().bringingUp) return { ok: false, note: t("GEKKO: ya se está levantando la toolbox") };
  getGuardExecState().bringingUp = true;
  const epoch = ++getGuardExecState().execEpoch;
  runtime.exec = { state: "levantando", reason: "" };
  process.env.GEKKO_EXEC = "toolbox";
  delete process.env.GEKKO_TOOLBOX;
  runtime.notice = osTmuxNotice(); // spec 059 (O2 del AUDITOR): el modo ya no es os — el aviso de tmux ausente no debe quedar pegado ni en levantando ni si el arranque cae
  let removePendingExecOnFailure = false;
  const stale: ExecChange = { ok: false, note: t("GEKKO: el arranque de la toolbox quedó obsoleto: el modo cambió mientras levantaba") };
  const failed = (reason: string): ExecChange => {
    if (epoch !== getGuardExecState().execEpoch) return stale;
    runtime.exec = { state: "caída", reason: boundedReason(reason) };
    const recovery = strict ? t("Revisá la configuración con Alt+W.") : t("Reintenta desde /gekko-policy o usa /gekko-toolbox off.");
    return { ok: false, note: t("GEKKO: la toolbox quedó caída ({reason}). {recovery}", { reason: runtime.exec.reason, recovery }) };
  };
  try {
    let execWasAbsent = false;
    try { lstatSync(join(ws.dir, "exec")); }
    catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; execWasAbsent = true; }
    ensureExecFile(ws.dir, "toolbox");
    removePendingExecOnFailure = execWasAbsent && process.env.GEKKO_ONBOARDING_READY !== undefined;
    let savedEgress: EgressMode = "scope";
    try {
      const net = readWorkspaceNetwork(workspaceRootForEgress(), ws.name);
      savedEgress = net.kind === "internet" ? "internet" : "scope";
    } catch (e) { return failed((e as Error).message); }
    if (savedEgress === "internet" && process.env.GEKKO_OVPN) return failed(`GEKKO_OVPN='${process.env.GEKKO_OVPN}' está definida: incompatible con salida 'internet'`);
    // Spec 030: el filtro de salida se carga con el scope APROBADO en memoria, no con el archivo (que puede traer un host rechazado).
    process.env.GEKKO_EGRESS_SCOPE = runtime.scope.join("\n");
    process.env.GEKKO_EGRESS_HOSTS = getGuardExecState().scopeHostPairs.map((p) => p.join(" ")).join("\n"); // spec 034: y los nombres, también los aprobados
    const r = await execDeps.run("node", ["--no-warnings", "--experimental-strip-types", workspaceCli(), "toolbox", ws.name], 120_000, lockFd);
    if (epoch !== getGuardExecState().execEpoch) return stale;
    const id = r.out.trim();
    if (r.code !== 0) return failed(failureReason(r, "levantar la toolbox"));
    if (!CONTAINER_ID_RE.test(id)) return failed("el CLI del lanzador no devolvió un ID de contenedor de 64 caracteres hexadecimales");
    process.env.GEKKO_TOOLBOX = id;
    process.env.GEKKO_EGRESS = savedEgress;
    runtime.exec = { state: "lista", reason: "" };
    if (!strict) void netRecorder.capture("toolbox");
    const saved = saveMode(ws.dir, "toolbox", t("GEKKO: toolbox lista ({id})", { id: id.slice(0, 12) }), strict);
    if (!saved.ok) {
      delete process.env.GEKKO_TOOLBOX;
      return { ...failed(saved.note), filterApplied: true };
    }
    removePendingExecOnFailure = false;
    return saved;
  } catch (e) {
    return failed((e as Error).message);
  } finally {
    delete process.env.GEKKO_EGRESS_SCOPE;
    delete process.env.GEKKO_EGRESS_HOSTS;
    if (removePendingExecOnFailure) try { unlinkSync(join(ws.dir, "exec")); } catch { /* best-effort rollback */ }
    if (getGuardExecState().scopeHostPairs.length > 0 && runtime.exec?.state === "lista") getGuardExecState().hostsPushed = true;
    getGuardExecState().bringingUp = false;
  }
}

// Spec 052 (AC5): alterna la salida de la toolbox en vivo entre `scope` e `internet` sin reiniciar el contenedor ni cerrar shells.
// Verifica identidad del lateral por ID desde GEKKO_TOOLBOX, rechaza laterales con VPN montada, serializa contra pushEgressScope,
// recarga y relee con rulesetValid antes de guardar en `.gekko-state/egress/<ws>`, y falla cerrado a `caída` ante incertidumbre.
export async function changeEgressMode(target: EgressMode): Promise<ExecChange> {
  const ws = activeWorkspace();
  if (!ws) return { ok: false, note: t(NO_WORKSPACE_NOTE) };
  if (target !== "scope" && target !== "internet") return { ok: false, note: t("GEKKO: modo de salida inválido") };
  if (getGuardExecState().bringingUp || runtime.exec?.state === "levantando") return { ok: false, note: t("GEKKO: la toolbox está levantando: espera a que termine") };
  if (getGuardExecState().switchingEgress) return { ok: false, note: t("GEKKO: ya se está cambiando la salida de red") };
  if (parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox" || runtime.exec?.state !== "lista")
    return { ok: false, note: t("GEKKO: la toolbox debe estar lista para cambiar la salida de red") };
  const tbId = process.env.GEKKO_TOOLBOX;
  if (tbId === undefined || !CONTAINER_ID_RE.test(tbId))
    return { ok: false, note: t("GEKKO: GEKKO_TOOLBOX no es un ID de contenedor validado: no se cambia la salida") };
  if (target === "internet" && process.env.GEKKO_OVPN)
    return { ok: false, note: t("GEKKO: GEKKO_OVPN ({path}) está definida: salida 'internet' es incompatible con VPN", { path: boundedReason(process.env.GEKKO_OVPN) }) };
  if (target === "internet") {
    const wsVpn = effectiveVpn(ws.name);
    if (wsVpn.active) {
      return { ok: false, note: wsVpn.invalid ? t("GEKKO: archivo .ovpn del workspace inválido: no se activa salida 'internet'") : t("GEKKO: el workspace tiene VPN guardada ({source}): salida 'internet' es incompatible con VPN (cambia la red desde el menú del lanzador)", { source: boundedReason(wsVpn.source ?? "") }) };
    }
  }
  let resolvArgs: string[] | null = null;
  if (target === "internet") {
    try { resolvArgs = resolvUpdate(parsePublicDns(process.env.GEKKO_DNS)); }
    catch (e) { return { ok: false, note: `GEKKO: ${boundedReason((e as Error).message)}` }; }
  }
  getGuardExecState().switchingEgress = true;
  const epoch = getGuardExecState().execEpoch;
  return enqueueEgress(async (): Promise<ExecChange> => {
    let nftInvoked = false;
    let netId = "";
    try {
      // Identidad del lateral por el ID al que el contenedor validado está unido (nunca por nombre mutable), y sin VPN montada.
      const joined = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.HostConfig.NetworkMode}}", tbId], 3000);
      if (epoch !== getGuardExecState().execEpoch) return { ok: false, note: t("GEKKO: el cambio de salida quedó obsoleto: el modo cambió en vuelo") };
      const nm = /^container:([0-9a-f]{64})$/.exec(joined.out.trim());
      if (joined.code !== 0 || !nm) {
        return { ok: false, note: t("GEKKO: no se pudo comprobar el lateral unido a {name} ({why}). El valor guardado no cambió", { name: toolboxName(ws.name), why: boundedReason(joined.code !== 0 ? failureReason(joined, "docker inspect") : t("red inesperada")) }) };
      }
      netId = nm[1];
      const netInfo = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.State.Running}} {{range .Mounts}}{{.Destination}} {{end}}", netId], 3000);
      if (epoch !== getGuardExecState().execEpoch) return { ok: false, note: t("GEKKO: el cambio de salida quedó obsoleto: el modo cambió en vuelo") };
      if (netInfo.code !== 0 || !netInfo.out.trim().startsWith("true")) {
        runtime.exec = { state: "caída", reason: boundedReason(`${netName(ws.name)} no está en marcha`) };
        return { ok: false, note: t("GEKKO: {name} no está en marcha; la toolbox pasó a caída y el valor guardado no cambió", { name: netName(ws.name) }) };
      }
      if (netInfo.out.includes("/vpn/target.ovpn")) {
        return { ok: false, note: t("GEKKO: {name} tiene VPN montada (/vpn/target.ovpn): salida 'internet' y cambio en vivo sobre VPN están bloqueados", { name: netName(ws.name) }) };
      }
      const appliedEntries = egressEntries(runtime.scope);
      const rules = egressRules(appliedEntries, null, target);
      nftInvoked = true;
      const loaded = await execDeps.run("docker", ["exec", netId, "nft", rules], 5000);
      if (epoch !== getGuardExecState().execEpoch) {
        if (target === "internet" && (loaded.code === 0 || loaded.timedOut)) {
          await execDeps.run("docker", ["exec", netId, "nft", egressRules(egressEntries(runtime.scope), null, "scope")], 5000);
        }
        return { ok: false, note: t("GEKKO: el cambio de salida quedó obsoleto: el modo cambió en vuelo") };
      }
      if (loaded.code !== 0) {
        const why = failureReason(loaded, "cargar el filtro de salida");
        if (target === "scope" || loaded.timedOut) runtime.exec = { state: "caída", reason: boundedReason(`salida sin confirmar: ${why}`) };
        return { ok: false, note: t("GEKKO: no se pudo cambiar la salida a {target} ({why}). El valor guardado no cambió", { target, why: boundedReason(why) }) };
      }
      const listed = await execDeps.run("docker", ["exec", netId, "nft", "list", "ruleset"], 5000);
      if (epoch !== getGuardExecState().execEpoch) {
        if (target === "internet") await execDeps.run("docker", ["exec", netId, "nft", egressRules(egressEntries(runtime.scope), null, "scope")], 5000);
        return { ok: false, note: t("GEKKO: el cambio de salida quedó obsoleto: el modo cambió en vuelo") };
      }
      if (!rulesetValid({ code: listed.code ?? 1, out: listed.out, err: listed.err }, false, target)) {
        const why = listed.code !== 0 ? failureReason(listed, "releer el filtro de salida") : "el filtro releído no es el esperado";
        runtime.exec = { state: "caída", reason: boundedReason(`salida sin confirmar: ${why}`) };
        return { ok: false, note: t("GEKKO: el filtro releído tras cambiar a {target} no es válido ({why}); la toolbox pasó a caída y el valor guardado no cambió", { target, why: boundedReason(why) }) };
      }
      if (resolvArgs !== null) {
        const dnsRes = await execDeps.run("docker", ["exec", netId, ...resolvArgs], 5000);
        if (epoch !== getGuardExecState().execEpoch) {
          await execDeps.run("docker", ["exec", netId, "nft", egressRules(egressEntries(runtime.scope), null, "scope")], 5000);
          return { ok: false, note: t("GEKKO: el cambio de salida quedó obsoleto: el modo cambió en vuelo") };
        }
        if (dnsRes.code !== 0) {
          const why = failureReason(dnsRes, "escribir /etc/resolv.conf");
          const rev = await execDeps.run("docker", ["exec", netId, "nft", egressRules(egressEntries(runtime.scope), null, "scope")], 5000);
          const revListed = rev.code === 0 ? await execDeps.run("docker", ["exec", netId, "nft", "list", "ruleset"], 5000) : rev;
          if (epoch === getGuardExecState().execEpoch && !rulesetValid({ code: revListed.code ?? 1, out: revListed.out, err: revListed.err }, false, "scope")) {
            runtime.exec = { state: "caída", reason: boundedReason("falló DNS y no se pudo revertir el filtro a scope") };
          }
          return { ok: false, note: t("GEKKO: no se pudo configurar DNS ({why}); no se activó salida internet", { why: boundedReason(why) }) };
        }
      }
      // Si el scope cambió mientras corrían los `docker exec`, reaplicar el conjunto `@scope` vigente antes de salir.
      const latestEntries = egressEntries(runtime.scope);
      if (JSON.stringify(latestEntries) !== JSON.stringify(appliedEntries)) {
        const sync = await execDeps.run("docker", ["exec", netId, "nft", egressScopeUpdate(latestEntries)], 5000);
        if (sync.code !== 0 && epoch === getGuardExecState().execEpoch) {
          runtime.exec = { state: "caída", reason: boundedReason("scope cambió durante el cambio de salida y no se pudo sincronizar") };
          return { ok: false, note: t("GEKKO: no se pudo sincronizar el cambio de scope en vuelo; la toolbox pasó a caída") };
        }
      }
      process.env.GEKKO_EGRESS = target;
      const okMsg = target === "internet"
        ? t("GEKKO: salida internet activa (público + DNS; LAN/privadas bloqueadas; aplica también al puente del operador)")
        : t("GEKKO: salida sólo scope activa (internet y DNS cortados)");
      try { writeEgressMode(workspaceRootForEgress(), ws.name, target); return { ok: true, note: okMsg }; }
      catch (e) { return { ok: true, note: t("{message} (no se pudo guardar la salida: {error}; el próximo lanzamiento seguirá el archivo)", { message: okMsg, error: boundedReason((e as Error).message) }) }; }
    } catch (e) {
      if (nftInvoked && epoch === getGuardExecState().execEpoch) runtime.exec = { state: "caída", reason: boundedReason((e as Error).message) };
      return { ok: false, note: t("GEKKO: no se pudo cambiar la salida a {target} ({why}). El valor guardado no cambió", { target, why: boundedReason((e as Error).message) }) };
    } finally {
      getGuardExecState().switchingEgress = false;
    }
  });
}

// Spec 030 (AC5): el filtro del lateral sigue al scope aprobado. Se manda por NOMBRE y en cualquier modo: tras volver a `os`
// el contenedor sigue arriba con sus shells, y una baja del scope tiene que alcanzarlas igual. Sin lateral, o detenido, no hay
// nada que actualizar (al volver a arrancar se carga entero). Si no se pudo actualizar, la toolbox pasa a `caída`: una baja que
// no llegó al filtro no puede seguir mostrándose como lista. Devuelve true cuando el estado cambió.
// Spec 034: los pares IP–nombre del scope APROBADO (los deja `loadScope`, que sólo corre al cargar y tras una recarga aprobada).
// `getGuardExecState().hostsPushed`: si ya se escribió un bloque, una baja tiene que vaciarlo; sin nombres antes ni ahora no se llama a docker.
export function setScopeHostPairs(pairs: [string, string][], pushed?: boolean): void {
  const state = getGuardExecState();
  state.scopeHostPairs = pairs;
  state.hostsPushed = pushed ?? state.hostsPushed;
}
export function scopeHostPairsNow(): [string, string][] { return getGuardExecState().scopeHostPairs; } // selftest: los pares vigentes

export function pushEgressScope(): Promise<boolean> {
  return enqueueEgress(async (): Promise<boolean> => {
    const ws = activeWorkspace();
    if (!ws) return false;
    const epoch = getGuardExecState().execEpoch;
    let reason = "";
    try {
      const r = await execDeps.run("docker", ["exec", netName(ws.name), "nft", egressScopeUpdate(egressEntries(runtime.scope))], 5000);
      if (r.code === 0) {
        void netRecorder.capture(parseExecMode(process.env.GEKKO_EXEC ?? null) ?? "os"); // spec 039: el túnel pudo reconectar
        // Primero el filtro (lo que contiene), después los nombres. Si /etc/hosts falla se dice, pero la toolbox NO pasa a caída.
        if (getGuardExecState().scopeHostPairs.length === 0 && !getGuardExecState().hostsPushed) return false;
        const h = await execDeps.run("docker", ["exec", netName(ws.name), ...hostsUpdate(getGuardExecState().scopeHostPairs)], 5000);
        if (h.code === 0) { getGuardExecState().hostsPushed = getGuardExecState().scopeHostPairs.length > 0; return false; }
        runtime.lastBlock = `GEKKO: los nombres del scope NO se actualizaron en /etc/hosts de ${netName(ws.name)} (${boundedReason(failureReason(h, "escribir /etc/hosts"))}); el filtro de salida sí`;
        return true;
      }
      if (!r.timedOut && r.code !== 127 && /no such container|is not running/i.test(r.err)) return false;
      reason = failureReason(r, "actualizar el filtro de salida");
    } catch (e) {
      reason = (e as Error).message;
    }
    runtime.lastBlock = `GEKKO: el filtro de salida de ${netName(ws.name)} NO se actualizó con el cambio de scope (${boundedReason(reason)})`;
    if (epoch !== getGuardExecState().execEpoch || parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox" || runtime.exec?.state !== "lista") return true;
    runtime.exec = { state: "caída", reason: boundedReason(`filtro de salida sin actualizar: ${reason}`) };
    return true;
  });
}

// El contenedor sigue arriba: las shells que ya tiene se siguen manejando por su propio lugar.
export function changeToOs(strict = false): ExecChange {
  if (!getGuardExecState().computeSkipAuthorized()) {
    return { ok: false, note: t("GEKKO: prohibido pasar a 'os' en caliente sin --dangerously-skip-containment en el lanzamiento (spec 097 AC12).") };
  }
  const ws = activeWorkspace();
  if (!ws) return { ok: false, note: t(NO_WORKSPACE_NOTE) };
  if (getGuardExecState().switchingEgress) return { ok: false, note: t("GEKKO: se está cambiando la salida de red: espera a que termine") };
  // spec 059: con tmux, pasar a OS conserva el enrutamiento por las sesiones.
  const saved = saveMode(ws.dir, "os", t("GEKKO: modo os: las shells nuevas nacen en el host y el bloqueo de bash {state}", { state: osShellsActive() ? t("sigue en pie: en os el objetivo va por session_new/session_send") : t("deja de aplicar") }), strict);
  if (!saved.ok) return saved;
  getGuardExecState().execEpoch++;
  process.env.GEKKO_EXEC = "os";
  delete process.env.GEKKO_TOOLBOX;
  runtime.exec = { state: null, reason: "" };
  runtime.notice = osTmuxNotice();
  if (!strict) void netRecorder.capture("os");
  return saved;
}

// Comprobación periódica (AC3 + spec 097 AC13 / GAP-86): `lista` sólo sigue si `inspect` devuelve el ID validado en marcha,
// el lateral `container:<netId>` está en marcha y `nft list ruleset` pasa `rulesetValid` completo. Ante deriva, marca `caída`
// e intenta `docker pause <id>` (nunca unpause automático). Devuelve true cuando el estado cambió (hay que redibujar).
export async function checkToolbox(): Promise<boolean> {
  const id = process.env.GEKKO_TOOLBOX;
  if (getGuardExecState().checkingToolbox || getGuardExecState().switchingEgress || getGuardExecState().bringingUp || parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox" || runtime.exec?.state !== "lista") return false;
  getGuardExecState().checkingToolbox = true;
  try {
    return await enqueueEgress(async (): Promise<boolean> => {
      const epoch = getGuardExecState().execEpoch;
      const down = (reason: string, pauseId?: string): boolean => {
        runtime.exec = { state: "caída", reason: boundedReason(reason) };
        runtime.lastBlock = `GEKKO: toolbox caída — ${boundedReason(reason)}`;
        if (pauseId && CONTAINER_ID_RE.test(pauseId)) {
          void execDeps.run("docker", ["pause", pauseId], 5000).catch(() => { /* best-effort */ });
        }
        return true;
      };
      if (parseExecMode(process.env.GEKKO_EXEC ?? null) !== "toolbox" || runtime.exec?.state !== "lista" || getGuardExecState().switchingEgress || getGuardExecState().bringingUp) return false;
      const expectedEntries = egressEntries(runtime.scope); // snapshot al inicio del callback en cola (N-1)
      if (id === undefined || !CONTAINER_ID_RE.test(id)) return down("GEKKO_TOOLBOX no es un ID de contenedor de 64 caracteres hexadecimales");
      const r = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.Id}} {{.State.Running}} {{.HostConfig.NetworkMode}}", id], 3000);
      if (epoch !== getGuardExecState().execEpoch || runtime.exec.state !== "lista") return false;
      if (r.code !== 0) return down(failureReason(r, "docker inspect"), id);
      const parts = r.out.trim().split(/\s+/);
      const verdict = containerIdentityVerdict(`${parts[0] ?? ""} ${parts[1] ?? ""}`, id);
      if (!verdict.ok) return down(verdict.note, id);
      const netId = /^container:([0-9a-f]{64})$/.exec(parts[2] ?? "")?.[1];
      if (!netId) return down("la toolbox no está unida a un contenedor lateral por ID validado", id);
      const ws = activeWorkspace();
      if (!ws) return false;
      const n = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.Id}} {{.State.Running}} {{range .Mounts}}{{.Destination}},{{end}}", netId], 3000);
      if (epoch !== getGuardExecState().execEpoch || runtime.exec.state !== "lista") return false;
      const nParts = n.out.trim().split(/\s+/);
      if (n.code !== 0 || nParts[0] !== netId || nParts[1] !== "true") {
        return down(`${netName(ws.name)} no está en marcha: la toolbox quedó sin red ni filtro de salida`, id);
      }
      const hasVpn = (nParts[2] ?? "").split(",").includes("/vpn/target.ovpn");
      let egressMode: EgressMode = "scope";
      try { egressMode = readEgressMode(workspaceRootForEgress(), ws.name); } catch { /* default scope */ }
      const nftRes = await execDeps.run("docker", ["exec", netId, "nft", "list", "ruleset"], 5000);
      if (epoch !== getGuardExecState().execEpoch || runtime.exec.state !== "lista") return false;
      if (!rulesetValid(nftRes, hasVpn, egressMode) || !nftScopeMatches(nftRes.out, expectedEntries)) {
        return down(`filtro nftables alterado o @scope divergente en ${netName(ws.name)}: toolbox pausada`, id);
      }
      return false;
    });
  } catch (e) {
    return runtime.exec?.state === "lista"
      ? (() => {
        const msg = boundedReason((e as Error).message);
        runtime.exec = { state: "caída", reason: msg };
        runtime.lastBlock = `GEKKO: toolbox caída — ${msg}`;
        if (id && CONTAINER_ID_RE.test(id)) void execDeps.run("docker", ["pause", id], 5000).catch(() => { /* best-effort */ });
        return true;
      })()
      : false;
  } finally {
    getGuardExecState().checkingToolbox = false;
  }
}

// `docker inspect` POR NOMBRE del contenedor de este workspace (el único que Gekko direcciona por nombre): decide crear / arrancar / adoptar.
export async function lookupContainer(ws: string): Promise<ContainerLookup> {
  if (!validWorkspaceName(ws)) return { kind: "error", reason: t("nombre de workspace inválido") };
  try {
    const r = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.Id}} {{.State.Running}}", toolboxName(ws)], 3000);
    if (r.code === 0) {
      const m = /^([0-9a-f]{64}) (true|false)$/.exec(r.out.trim());
      return m ? { kind: "found", id: m[1], running: m[2] === "true" } : { kind: "error", reason: t("docker inspect devolvió una salida inesperada") };
    }
    if (!r.timedOut && /no such (object|container)/i.test(r.err)) return { kind: "absent" };
    return { kind: "error", reason: boundedReason(failureReason(r, "docker inspect")) };
  } catch (e) {
    return { kind: "error", reason: boundedReason((e as Error).message) };
  }
}

function markShellsClosed(container: string): void {
  const now = Date.now();
  for (const s of runtime.shells.shells) if (s.place?.container === container && s.state !== "closed") { s.state = "closed"; s.lastValidCheck = now; }
}

async function lookupOpContainer(ws: string): Promise<{ id: string; running: boolean; netMode: string } | null> {
  if (!validWorkspaceName(ws)) return null;
  try {
    const r = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.Id}} {{.State.Running}} {{.HostConfig.NetworkMode}}", opName(ws)], 3000);
    if (r.code !== 0) return null;
    const m = /^([0-9a-f]{64}) (true|false) (\S+)$/.exec(r.out.trim());
    return m ? { id: m[1], running: m[2] === "true", netMode: m[3] } : null;
  } catch {
    return null;
  }
}

// `/gekko-toolbox off` (AC17; spec 051 AC7: contempla también gekko-op-<ws> unido al lateral). `confirm` es el diálogo del
// operador. Sólo se detienen contenedores de este workspace por el ID que devolvió un `inspect` nuevo, nunca uno ajeno.
export async function toolboxOff(confirm: (text: string) => Promise<boolean>): Promise<string> {
  const ws = activeWorkspace();
  if (!ws) return t(NO_WORKSPACE_NOTE);
  if (getGuardExecState().bringingUp || runtime.exec?.state === "levantando") return t("GEKKO: la toolbox está levantando: espera a que termine");
  if (getGuardExecState().switchingEgress) return t("GEKKO: se está cambiando la salida de red: espera a que termine");
  const mode = parseExecMode(process.env.GEKKO_EXEC ?? null);
  if (!mode) return t("GEKKO: GEKKO_EXEC inválido: no se cambia nada");
  const name = toolboxName(ws.name), opContainer = opName(ws.name);
  const found = await lookupContainer(ws.name);
  const opFound = await lookupOpContainer(ws.name);
  const validated = process.env.GEKKO_TOOLBOX !== undefined && CONTAINER_ID_RE.test(process.env.GEKKO_TOOLBOX) ? process.env.GEKKO_TOOLBOX : null;
  const stopOpOnly = async (whyTb: string): Promise<string | null> => {
    if (!opFound || !opFound.running) return null;
    const netInspect = await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.Id}} {{.State.Running}}", netName(ws.name)], 3000);
    const nm = netInspect.code === 0 ? /^([0-9a-f]{64}) (true|false)$/.exec(netInspect.out.trim()) : null;
    const netId = nm?.[1];
    const netRunning = nm?.[2] === "true";
    if (!netId || opFound.netMode !== `container:${netId}`) return null;
    const netMsg = netRunning ? t(" También se detiene {name}, su red: la VPN se cae.", { name: netName(ws.name) }) : "";
    const modeNote = mode === "toolbox" ? t("\nEl modo pasa a os (en memoria y guardado) y {blockNote}.", { blockNote: toOsBlockNote() }) : "";
    const accepted = await confirm(t("{why}.\nSe detiene {name} ({id}): mueren tus shells y el puente SOCKS5 del operador.{network}{mode}\n¿Continuar?", { why: whyTb, name: opContainer, id: opFound.id.slice(0, 12), network: netMsg, mode: modeNote }));
    if (!accepted) return t("GEKKO: cancelado: no cambió nada");
    if (getGuardExecState().bringingUp) return t("GEKKO: la toolbox empezó a levantar mientras se confirmaba: no se cambia nada");
    const opStopped = await execDeps.run("docker", ["stop", opFound.id], 30_000);
    if (opStopped.code !== 0) return t("GEKKO: no se pudo detener {name} ({why}): el modo no cambió", { name: opContainer, why: boundedReason(failureReason(opStopped, "docker stop")) });
    let netNote = "";
    if (netRunning) {
      const netStopped = await execDeps.run("docker", ["stop", netId], 30_000);
      if (netStopped.code !== 0) netNote = t(" {name} NO se detuvo ({why}): si lleva VPN sigue arriba; deténlo con 'docker stop {name}'.", { name: netName(ws.name), why: boundedReason(failureReason(netStopped, "docker stop")) });
    }
    if (found.kind === "found") markShellsClosed(found.id);
    const modeRes = mode === "toolbox" ? ` ${changeToOs().note}` : "";
    return t("GEKKO: {name} detenido.{network}{mode}", { name: opContainer, network: netNote, mode: modeRes });
  };
  const backToOsOnly = async (why: string, allowStopOp = false): Promise<string> => {
    if (allowStopOp) {
      const opRes = await stopOpOnly(why);
      if (opRes !== null) return opRes;
    }
    if (mode !== "toolbox") return t("GEKKO: {why}. No se detuvo nada; el modo ya es os", { why });
    const accepted = await confirm(t("{why}.\nNo se detendrá ningún contenedor.\nEl modo pasa a os (en memoria y guardado) y {blockNote}.\n¿Dejar el modo en os?", { why, blockNote: toOsBlockNote() }));
    return accepted ? t("GEKKO: {why}. No se detuvo nada. {note}", { why, note: changeToOs().note }) : t("GEKKO: cancelado: no cambió nada");
  };
  if (found.kind === "error") return backToOsOnly(t("no se pudo consultar {name} ({reason})", { name, reason: found.reason }), false);
  if (found.kind === "absent") return backToOsOnly(t("el contenedor {name} no existe", { name }), true);
  if (validated !== null && found.id !== validated) return backToOsOnly(t("{name} ({id}) no es el contenedor que esta sesión validó ({validated}): no se toca", { name, id: found.id.slice(0, 12), validated: validated.slice(0, 12) }), false);
  if (!found.running) {
    const opRes = await stopOpOnly(t("el contenedor {name} ({id}) ya está detenido", { name, id: found.id.slice(0, 12) }));
    if (opRes !== null) return opRes;
    if (mode === "os") return t("GEKKO: {name} ({id}) ya está detenido y el modo es os: nada que hacer", { name, id: found.id.slice(0, 12) });
  }
  const joined = found.running ? await execDeps.run("docker", ["inspect", "--type", "container", "--format", "{{.HostConfig.NetworkMode}}", found.id], 3000) : null;
  const netId = joined ? /^container:([0-9a-f]{64})$/.exec(joined.out.trim())?.[1] : undefined;
  const opJoined = !!(found.running && opFound && opFound.running && netId && opFound.netMode === `container:${netId}`);
  const known = runtime.shells.shells.filter((s) => s.state !== "closed" && s.place?.container === found.id).length;
  const opNotice = opJoined ? t(" También se detiene {name} ({id}): mueren tus shells y el puente SOCKS5 del operador.", { name: opContainer, id: opFound!.id.slice(0, 12) }) : "";
  const stopText = found.running
    ? t("Se detiene el contenedor {name} ({id}): mueren TODAS las shells que tiene adentro (esta sesión conoce {known}).{op} También se detiene {network}, su red: la VPN se cae.", { name, id: found.id.slice(0, 12), known, op: opNotice, network: netName(ws.name) })
    : t("El contenedor {name} ({id}) ya está detenido: no se detiene nada.", { name, id: found.id.slice(0, 12) });
  const accepted = await confirm(t("{text}\nEl modo pasa a os (en memoria y guardado) y {blockNote}.\n¿Continuar?", { text: stopText, blockNote: toOsBlockNote() }));
  if (!accepted) return t("GEKKO: cancelado: no cambió nada");
  if (getGuardExecState().bringingUp) return t("GEKKO: la toolbox empezó a levantar mientras se confirmaba: no se cambia nada");
  let extraNote = "";
  if (found.running) {
    // El lateral (y gekko-op-<ws>, si estaba unido a él) se detienen por el ID validado, nunca por nombre.
    const stopped = await execDeps.run("docker", ["stop", found.id], 30_000);
    if (stopped.code !== 0) return t("GEKKO: no se pudo detener {name} ({why}): el modo no cambió", { name, why: boundedReason(failureReason(stopped, "docker stop")) });
    if (opJoined) {
      const opStopped = await execDeps.run("docker", ["stop", opFound!.id], 30_000);
      if (opStopped.code !== 0) extraNote += t(" {name} NO se detuvo ({why}): deténlo con 'docker stop {name}'.", { name: opContainer, why: boundedReason(failureReason(opStopped, "docker stop")) });
    }
    const netStopped = netId ? await execDeps.run("docker", ["stop", netId], 30_000) : null;
    if (!netStopped || netStopped.code !== 0) extraNote += t(" {name} NO se detuvo ({why}): si lleva VPN sigue arriba; deténlo con 'docker stop {name}'.", { name: netName(ws.name), why: netStopped ? boundedReason(failureReason(netStopped, "docker stop")) : t("no se pudo saber a qué red estaba unido") });
  }
  markShellsClosed(found.id);
  if (!runtime.skipContainment && mode === "toolbox") {
    runtime.exec = { state: "caída", reason: "detenida por el operador (/gekko-toolbox off)" };
    return t("GEKKO: {name} {state}.{extra} Toolbox en estado caída (sin fallback a os: spec 097 AC12).", { name, state: found.running ? t("detenido") : t("ya estaba detenido"), extra: extraNote });
  }
  return t("GEKKO: {name} {state}.{extra} {note}", { name, state: found.running ? t("detenido") : t("ya estaba detenido"), extra: extraNote, note: changeToOs().note });
}

export function toolboxStatusText(): string {
  const mode = parseExecMode(process.env.GEKKO_EXEC ?? null) ?? t("inválido");
  const st = runtime.exec?.state;
  const reason = st === "caída" && runtime.exec.reason ? ` (${boundedReason(runtime.exec.reason)})` : "";
  const noState = t("sin estado");
  const toolboxState = mode === "toolbox" ? ` · ${st ? t(st) : noState}${reason}` : "";
  return t("GEKKO: modo de ejecución {mode}{state}. Uso: /gekko-toolbox off (detiene el contenedor de este workspace y deja el modo en os); para pasar a toolbox: /gekko-policy", { mode, state: toolboxState });
}

// Diálogo de confirmación del overlay: la confirmación pura más el error de `docker inspect` (que no es «crear»): `s` no se ofrece.
export type ExecDialog = ExecConfirmInput & { inspectError: string | null };
export function execDialogView(d: ExecDialog, width: number): { lines: string[]; canConfirm: boolean } {
  const base = execConfirmLines(d, width);
  if (d.inspectError === null) return base;
  const foot = base.lines.slice(-2);
  return { canConfirm: false, lines: [...base.lines.slice(0, -2), t("  ! no se pudo comprobar el contenedor: {error}", { error: d.inspectError }).slice(0, width), ...foot] };
}
export function openExecDialog(action: Exclude<ExecAction, "none">, ws: { name: string; dir: string }): ExecDialog {
  let realDir: string | null = null, dirIsSymlink = false, egress: EgressMode | undefined;
  try { dirIsSymlink = lstatSync(ws.dir).isSymbolicLink(); realDir = realpathSync(ws.dir); } catch { realDir = null; }
  if (action !== "to-os") { try { egress = readEgressMode(workspaceRootForEgress(), ws.name); } catch { egress = undefined; } }
  const vpnInfo = effectiveVpn(ws.name);
  const vpnLabel = !process.env.GEKKO_OVPN && vpnInfo.source ? basename(vpnInfo.source) : undefined;
  return { action, workspace: ws.name, container: toolboxName(ws.name), realDir, dirIsSymlink, vpn: vpnInfo.active, ...(vpnLabel ? { vpnLabel } : {}), plan: "unknown", inspectError: null,
    ...(egress === "internet" ? { egress } : {}),
    osBashRouting: osShellsActive(), // spec 059: la confirmación hacia os dice si el bloqueo de bash sigue en pie
    hostShells: runtime.shells.shells.filter((s) => s.state !== "closed" && (s.place?.mode ?? "os") === "os").length };
}
