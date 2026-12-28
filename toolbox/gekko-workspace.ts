// Spec 010 — workspace obligatorio al lanzar. La lógica vive en workspace/*.ts (sin imports de Pi ni de typebox);
// aquí quedan el CLI que usa tools/pi-hitl.sh y la fachada: el guard, shell-session.ts y las pruebas importan de este archivo.
import { basename, dirname, isAbsolute, join } from "node:path";
import { closeSync, constants, existsSync, fchmodSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { execFileSync, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import {
  CliError, type EgressMode, WS_NONE, checkWorkspace, confined, readBoundedText, readRegularFile, refuseLinkedWorkspace, requireName,
  rootDir, validWorkspaceName, workspaceDir,
} from "./workspace/base.ts";
import { containerClashText, dockerContainerExists, prepareScreenshotDirs, replaceNetContainers, toolboxCommand } from "./workspace/containers.ts";
import { coordCloseCli, coordLaunch, coordLaunchCli } from "./workspace/coord.ts";
import { realRun } from "./workspace/docker.ts";
import { egressEntries, egressModePath, egressScopeUpdate, writeEgressMode } from "./workspace/egress.ts";
import { EXEC_FILE, type ExecMode, hostHasTmux, readExecMode, socketDir, writeExecMode } from "./workspace/exec.ts";
import { type PickIo, TYPE_FILE, type WorkspaceType, pickFlow, resolveHost } from "./workspace/menu.ts";
import { type NetRun, captureNetRecord } from "./workspace/net-record.ts";
import {
  createPendingWorkspace, launchMode, lockWorkspace, lockWorkspaceParent, onboarding, pathPresent, readWorkspaceType, reviewWorkspace, writeScope,
} from "./workspace/onboarding.ts";
import { inspectNetConflict, opBinDirCommand, opCommand } from "./workspace/operator.ts";
import { pendingWorkspacePrompt, workspacePromptBlock } from "./workspace/prompt.ts";
import { type Target, applyScaffold, editScopeText, parseTargets, replaceScopeText, scaffoldPlan, scopeEntries } from "./workspace/targets.ts";
import {
  ovpnConflictsCommand, readLastOvpn, readWorkspaceNetwork, validateOvpnPath, writeLastOvpn, writeWorkspaceNetwork, writeWorkspaceOvpn,
} from "./workspace/vpn.ts";

export { confined, type EgressMode, readRegularFile, validWorkspaceName, workspaceDir, WS_NONE } from "./workspace/base.ts";
export {
  containerClashText, dockerContainerExists, ensureToolbox, type NetConflictResult, realToolboxFs,
  prepareScreenshotDirs, replaceNetContainers, type ToolboxFs, toolboxMountsOk, toolboxPlan,
} from "./workspace/containers.ts";
export {
  COORD_MIGRATION_HINT, COORD_NAME_RE, type CoordCliRunner, coordLaunch, type CoordLaunchResult, parseCoordLaunchReply, resolvePythonBin, writeCoordStateFile,
} from "./workspace/coord.ts";
export { realRun, type Run, type RunResult } from "./workspace/docker.ts";
export {
  egressEntries, egressEntry, egressModePath, egressRules, egressScopeUpdate, isPublicIpv4, netRunArgs, parseEgressMode,
  PRIVATE_IPV4_CIDRS, readEgressMode, type VpnRemote, writeEgressMode,
} from "./workspace/egress.ts";
export {
  cwdVerdict, EXEC_FILE, type ExecMode, GUARDED_FILES, hostHasTmux, ledgerCliOnly, netName, newSessionArgs, opName, osAttachCommand,
  parseExecMode, posixQuote, SESSIONS_DIR, SHELL_NAME_RE, socketDir, tmuxCommand, toolboxName, toolboxRunArgs, writeExecMode,
} from "./workspace/exec.ts";
export { menuGrid, pickFlow, type PickIo, type WorkspaceType } from "./workspace/menu.ts";
export {
  appendNetRecord, captureNetRecord, type IpAddr, type IpRoute, NET_RECORD_ADDRS_MAX, NET_RECORD_FILE_MAX, NET_RECORD_ROUTES_MAX,
  netRecordLine, netRecordPath, type NetRun, parseIpAddr, parseIpRoute,
} from "./workspace/net-record.ts";
export { egressRulesetOk, nftScopeMatches, scopeIntervalsEqual } from "./workspace/nft.ts";
export {
  ensureOperator, inspectNetConflict, type EnsureOpOpts, netAttachOk, OP_BIN_DEST, OP_SOCK_DEST, opBinDir, opIsolationOk, opMountsOk, opRunArgs, opSockDir, policySnapshot, realEnsureOpBinDir, rulesetValid,
} from "./workspace/operator.ts";
export { configureWorkspace, readWorkspaceType, reviewWorkspace } from "./workspace/onboarding.ts";
export { pendingWorkspacePrompt, workspacePromptBlock } from "./workspace/prompt.ts";
export {
  applyScaffold, draftText, editScopeText, hostsUpdate, parseDraft, parseTargets, replaceScopeText, scaffoldPlan, scopeEntries,
  scopeFileText, scopeLine, scopeName, scopePairs, scopeTargets, scopeWildcard, type Target,
} from "./workspace/targets.ts";
export { canonicalWorkspaceRoot, readTelegramEnabled, telegramEnabledPath, writeTelegramEnabled } from "./workspace/telegram.ts";
export {
  createToolboxBashOperations, type ExecOptions, type LedgerParsed, minimalContainerEnv, parseLedgerCliArgv,
  type ToolboxBashDeps, validContainerCwd,
} from "./workspace/bash-exec.ts";
export {
  type BoundCheck, checkLocalPath, checkLocalToolInput, extractLocalPaths, isSecretName, type LocalBoundsOpts, resolveRealPath,
  SECRET_BASENAME_RE, wrapEditOps, wrapFindOps, wrapGrepOps, wrapLsOps, wrapReadOps, wrapWriteOps,
} from "./workspace/local-bounds.ts";
export {
  DEFAULT_PUBLIC_DNS, findOvpnConflicts, formatOvpnConflictWarning, formatWorkspaceNetwork, lastOvpnPath, ovpnDevOk, ovpnModePath,
  ovpnDirectivesSafe, parseOvpnRemotes, parsePublicDns, readLastOvpn, readWorkspaceNetwork, readWorkspaceOvpn, removeWorkspaceOvpn, resolveEffectiveOvpn,
  resolvUpdate, validateOvpnPath, type WorkspaceNetwork, writeLastOvpn, writeWorkspaceNetwork, writeWorkspaceOvpn,
} from "./workspace/vpn.ts";
export {
  commentOutHitlEnvOvpn, discoverOvpnCandidates, extractNftEth0RemoteIps, reconnectWorkspaceVpn,
  type OvpCandidate, type ReconnectVpnResult,
} from "./workspace/vpn-discovery.ts";
export {
  defaultClipboardRunner, detectImageBuffer, discoverWaylandDisplays, discoverX11Displays, ensureWorkspaceScreenshotDirs, handleImagePasteCommand, IMAGE_EXT_RE, IMAGE_MAX_BYTES,
  importImageFileToWorkspace, pasteClipboardImageToWorkspace, readClipboardImage, saveImageBufferToWorkspace,
  transformInteractiveImagePaths, validImageSlug, type ClipboardRunner, type ClipboardRunResult, type ImagePasteCommandContext,
  type ImagePasteDeps, type ImportedImage,
} from "./workspace/image-paste.ts";
export {
  applyEndpointConfig, deriveKeyVar, getProviderKeyFromProcessEnv, probeOpenAiEndpoint, readEndpointsOverview,
  readProviderModels, removeEndpointConfig, resolveEndpointPaths, runEndpointsSelftest, sanitizeModelId,
  setProviderKeyInProcessEnv, stripControl, validProviderName, validateEndpointBaseUrl,
  type EndpointApplyPayload, type EndpointOverview, type EndpointPaths, type ProbeResult,
} from "./workspace/endpoints.ts";

// ───────── CLI ─────────
function lastPointer(): string {
  return join(rootDir(), ".gekko-state", "last-workspace");
}

function recordLastUsed(name: string): void {
  mkdirSync(dirname(lastPointer()), { recursive: true });
  writeFileSync(lastPointer(), name + "\n");
  const usedFile = lastUsedFile(name);
  mkdirSync(dirname(usedFile), { recursive: true });
  writeFileSync(usedFile, "");
  const now = new Date();
  utimesSync(usedFile, now, now); // reescribir un archivo vacío no garantiza mover el mtime
}

function lastUsedFile(name: string): string {
  return join(rootDir(), ".gekko-state", "last-used", name);
}

function readUsedAt(name: string): number | null {
  try {
    return statSync(lastUsedFile(name)).mtimeMs;
  } catch {
    return null;
  }
}

function readLastUsed(): string | null {
  try {
    return readFileSync(lastPointer(), "utf-8").trim() || null;
  } catch {
    return null;
  }
}

function listWorkspaces(): string[] {
  const root = rootDir();
  try {
    return readdirSync(join(root, "engagements"), { withFileTypes: true })
      .filter((e) => e.isDirectory() && validWorkspaceName(e.name) && existsSync(join(workspaceDir(root, e.name), "scope.txt")))
      .map((e) => e.name)
      .sort();
  } catch {
    return [];
  }
}

// Mejor esfuerzo: null si tmux no está; los sockets que fallan se saltan.
function countLiveShells(dir: string): number | null {
  let real: string;
  try { real = realpathSync(dir); } catch { return 0; }
  const sockDir = socketDir(process.env, tmpdir());
  let sockets: string[] = [];
  try { sockets = readdirSync(sockDir).map((f) => join(sockDir, f)); } catch { /* sin directorio de sockets: sólo el servidor por defecto */ }
  let count = 0;
  for (const prefix of [[], ...sockets.map((s) => ["-S", s])]) {
    try {
      const out = execFileSync("tmux", [...prefix, "list-sessions", "-F", "#{session_path}"], { timeout: 2000, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"] });
      count += out.split("\n").filter((p) => p === real).length;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    }
  }
  return count;
}

// Lee stdin línea a línea (TTY o pipe); el prompt va a stderr; EOF → null.
function stdinLines(): { readLine(prompt: string): Promise<string | null>; close(): void } {
  const rl = createInterface({ input: process.stdin, terminal: false });
  const queue: string[] = [];
  const waiters: ((line: string | null) => void)[] = [];
  let closed = false;
  rl.on("line", (line) => { const waiter = waiters.shift(); if (waiter) waiter(line); else queue.push(line); });
  rl.on("close", () => { closed = true; for (const waiter of waiters.splice(0)) waiter(null); });
  return {
    readLine(prompt) {
      process.stderr.write(prompt);
      if (queue.length > 0) return Promise.resolve(queue.shift()!);
      if (closed) return Promise.resolve(null);
      return new Promise((done) => waiters.push(done));
    },
    close() { rl.close(); },
  };
}

function realPickIo(lines: ReturnType<typeof stdinLines>): PickIo {
  const root = rootDir();
  const image = process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest";
  return {
    readLine: lines.readLine,
    write: (s) => process.stderr.write(s),
    list: listWorkspaces,
    color: process.env.NO_COLOR === undefined && !!process.stderr.hasColors?.(),
    readType: (name) => readWorkspaceType(root, name),
    writeType: (name, type) => {
      writeFileSync(join(checkWorkspace(name), TYPE_FILE), `${type} ${new Date().toISOString()}\n`, { flag: "wx", mode: 0o600 });
    },
    lastUsed: readLastUsed,
    liveShells: (name) => countLiveShells(workspaceDir(root, name)),
    readScope: (name) => readRegularFile(join(workspaceDir(root, name), "scope.txt")) ?? "",
    nameExists: (name) => pathPresent(workspaceDir(root, name)),
    review: reviewWorkspace,
    create: (name, type) => createPendingWorkspace(root, name, type),
    replaceScope: (name, targets) => {
      const dir = checkWorkspace(name);
      writeScope(dir, replaceScopeText(readRegularFile(join(dir, "scope.txt"))!, targets, new Date().toISOString().slice(0, 10)));
    },
    resolve: resolveHost,
    containerExists: (name) => dockerContainerExists(name),
    usedAt: readUsedAt,
    columns: () => process.stderr.columns ?? 80,
    edit: editInPrivateDir,
    editScope: (name, targets) => {
      const dir = checkWorkspace(name);
      writeScope(dir, editScopeText(readRegularFile(join(dir, "scope.txt"))!, targets, new Date().toISOString().slice(0, 10)));
    },
    execMode: (name) => readExecMode(workspaceDir(root, name)),
    readNetwork: (name) => readWorkspaceNetwork(root, name),
    setNetwork: (name, net) => {
      writeWorkspaceNetwork(root, name, net);
      if (net.kind === "vpn") writeLastOvpn(root, net.ovpn);
    },
    lastOvpn: () => readLastOvpn(root),
    validateOvpn: (wsName, rawPath) => {
      try { return { ok: true, path: validateOvpnPath(workspaceDir(root, wsName), rawPath) }; }
      catch (e) { return { ok: false, error: (e as Error).message }; }
    },
    netConflict: (name, next) => inspectNetConflict({ root, ws: name, image, next, run: realRun }),
    replaceNetContainers: (_name, ids) => replaceNetContainers(ids, realRun),
  };
}

// El borrador vive bajo .gekko-state/, no en /tmp: las IPs de un cliente no salen del repo. La salida estándar de `pick` la
// captura el lanzador, así que el editor recibe stderr como salida. $VISUAL/$EDITOR del operador, por `sh -c` (admite "nvim -u NONE").
function editInPrivateDir(draft: string): string | null {
  const state = join(rootDir(), ".gekko-state");
  mkdirSync(state, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(state, "scope-draft-"));
  try {
    const file = join(dir, "scope.txt");
    writeFileSync(file, draft, { mode: 0o600 });
    const editor = process.env.VISUAL || process.env.EDITOR || "vi";
    const result = spawnSync("sh", ["-c", `${editor} "$1"`, "sh", file], { stdio: [0, 2, 2] });
    return result.status === 0 ? readFileSync(file, "utf-8") : null;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Único punto que escribe un andamiaje: nunca dentro de un directorio que (por enlace simbólico) salga de engagements/.
function scaffoldInto(root: string, name: string, targets: Target[], mode?: ExecMode, egress?: EgressMode, ovpn?: string): { dir: string; created: string[] } {
  const dir = workspaceDir(root, name);
  refuseLinkedWorkspace(name, dir);
  const existed = existsSync(join(dir, "scope.txt"));
  if (existsSync(dir) && !confined(root, name, realpathSync)) throw new CliError(`'${name}' sale de engagements/ (enlace simbólico)`);
  const created = applyScaffold(dir, scaffoldPlan(name, targets));
  if (mode !== undefined) created.push(...applyScaffold(dir, [{ path: EXEC_FILE, content: mode + "\n" }]));
  if (!existed && readExecMode(dir) === "toolbox") {
    if (egress === "internet" && !existsSync(egressModePath(root, name))) {
      writeEgressMode(root, name, "internet");
      created.push("egress=internet");
    } else if (ovpn !== undefined) {
      writeWorkspaceOvpn(root, name, ovpn);
      created.push(`ovpn=${basename(ovpn)}`);
    }
  }
  return { dir, created };
}

// El ledger que el panel cuenta (GEKKO_FINDINGS), en el hilo de Pi: null en vez de seguir un enlace, bloquear
// ante una FIFO o leer más que el tope de findings.py; en toolbox el root del contenedor escribe ese directorio.
export const PANEL_LEDGER_MAX_BYTES = 64 * 2 ** 20;
export function readPanelLedger(path: string, maxBytes = PANEL_LEDGER_MAX_BYTES): string | null {
  return readBoundedText(path, maxBytes);
}

// Separa `--exec <os|toolbox>` y `--egress <scope|internet>` de los objetivos.
function splitCreateOptions(args: string[]): { mode: ExecMode | undefined; egress: EgressMode | undefined; ovpn: string | undefined; targetArgs: string[] } {
  let mode: ExecMode | undefined, egress: EgressMode | undefined, ovpn: string | undefined;
  const targetArgs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--exec") {
      const value = args[++i];
      if (value !== "os" && value !== "toolbox") throw new CliError(`--exec admite 'os' o 'toolbox', no '${value ?? ""}'`);
      mode = value;
    } else if (args[i] === "--egress") {
      const value = args[++i];
      if (value !== "scope" && value !== "internet") throw new CliError(`--egress admite 'scope' o 'internet', no '${value ?? ""}'`);
      egress = value;
    } else if (args[i] === "--ovpn") {
      const value = args[++i];
      if (!value) throw new CliError("--ovpn requiere una ruta absoluta a un archivo .ovpn");
      ovpn = value;
    } else {
      targetArgs.push(args[i]);
    }
  }
  if (egress === "internet" && mode !== "toolbox") throw new CliError("--egress internet sólo aplica con --exec toolbox");
  if (ovpn !== undefined && mode !== "toolbox") throw new CliError("--ovpn sólo aplica con --exec toolbox");
  if (ovpn !== undefined && egress === "internet") throw new CliError("--ovpn y --egress internet son mutuamente excluyentes");
  return { mode, egress, ovpn, targetArgs };
}

function createWorkspace(name: string | undefined, args: string[]): string {
  const valid = requireName(name);
  const { mode, egress, ovpn, targetArgs } = splitCreateOptions(args);
  const parsed = parseTargets(targetArgs.join(" "));
  if (parsed.rejected.length > 0) throw new CliError(`objetivo rechazado '${parsed.rejected[0].token}': ${parsed.rejected[0].reason}`);
  if (parsed.names.length > 0) throw new CliError(`'new' no resuelve nombres de host (${parsed.names.join(", ")}): da IPv4, CIDR o *.dominio`);
  const root = rootDir(), wsDir = workspaceDir(root, valid);
  const unlockParent = lockWorkspaceParent(wsDir);
  try {
    refuseLinkedWorkspace(valid, wsDir);
    const exists = pathPresent(wsDir);
    const unlock = exists ? lockWorkspace(wsDir) : undefined;
    try {
      const state = onboarding(root, valid);
      if (state && !state.active) throw new CliError("El workspace está pendiente. Configuralo con Alt+W.");
      if ((egress === "internet" || ovpn !== undefined) && existsSync(join(wsDir, "scope.txt"))) throw new CliError(`el workspace '${valid}' ya existe: cambia su red desde el menú del lanzador o /gekko-policy, no con 'new'`);
      const validOvpn = ovpn !== undefined ? validateOvpnPath(wsDir, ovpn) : undefined;
      if (!exists && dockerContainerExists(valid) === true) throw new CliError(containerClashText(valid));
      const { dir, created } = scaffoldInto(root, valid, parsed.targets, mode, egress, validOvpn);
      process.stderr.write(created.length > 0 ? `creado: ${created.join(", ")}\n` : "nada que crear: el andamiaje ya estaba completo\n");
      return dir;
    } finally { unlock?.(); }
  } finally { unlockParent(); }
}

// La activación desde Pi pasa su descriptor por fd 3. Revalidar el directorio y repetir flock sobre la
// misma descripción mantiene la exclusión en el hijo, incluso si termina el padre durante el arranque.
function launchLocked(ws: string | undefined, command: typeof toolboxCommand): string {
  const name = requireName(ws), dir = checkWorkspace(name);
  const inherited = command === toolboxCommand && process.env.GEKKO_CONFIG_LOCK === "3" && process.env.GEKKO_EGRESS_SCOPE !== undefined;
  const release = lockWorkspace(dir, inherited ? 3 : undefined);
  try {
    const state = onboarding(rootDir(), name);
    if (state && !state.active && !(inherited && state.decision?.startsWith("applying "))) {
      throw new CliError("Configuración pendiente. Activá el workspace con Alt+W.");
    }
    return command(name);
  } finally { release(); }
}

function flagArgs(argv: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i], value = argv[i + 1];
    if (!key?.startsWith("--") || value === undefined || value.startsWith("--")) throw new CliError(`argumentos inválidos para launch-prepare`);
    out[key.slice(2)] = value;
  }
  return out;
}

const netRun: NetRun = async (file, args, timeoutMs) => {
  const r = spawnSync(file, args, { timeout: timeoutMs, encoding: "utf-8", maxBuffer: 1024 * 1024 });
  return { code: r.status, out: r.stdout ?? "" };
};

async function launchPrepare(argv: string[]): Promise<number> {
  const f = flagArgs(argv);
  const ws = f.workspace, repoRoot = f["repo-root"], promptBase = f["prompt-base"], promptOut = f["prompt-out"];
  const coordState = f["coord-state"], provider = f.provider, model = f.model, llmUrl = f["llm-url"], modelsFile = f["models-file"];
  const hitlEnv = f["hitl-env"], ovpnFromEnvFile = f["ovpn-from-env-file"], sessionName = f["session-name"];
  const skipContainment = f["skip-containment"] ?? "0";
  const required = [ws, repoRoot, promptBase, promptOut, coordState, provider, model, llmUrl, modelsFile, hitlEnv, ovpnFromEnvFile];
  if (required.some((v) => v === undefined) || !isAbsolute(repoRoot!) || !isAbsolute(promptBase!) || !isAbsolute(promptOut!) || !isAbsolute(coordState!)) {
    throw new CliError("launch-prepare requiere todas sus rutas y parámetros explícitos");
  }
  if (required.some((v) => /[\t\r\n\0]/.test(v!)) || (sessionName !== undefined && /[\t\r\n\0]/.test(sessionName))) {
    throw new CliError("launch-prepare recibió controles no permitidos");
  }
  if (ovpnFromEnvFile !== "0" && ovpnFromEnvFile !== "1") throw new CliError("--ovpn-from-env-file debe ser 0 o 1");
  if (skipContainment !== "0" && skipContainment !== "1") throw new CliError("--skip-containment debe ser 0 o 1");

  const wsDir = ws !== WS_NONE ? checkWorkspace(ws) : "";
  const mode: ExecMode | "pending" = ws === WS_NONE ? "os" : launchMode(ws);
  if (ws === WS_NONE && skipContainment !== "1") {
    throw new CliError("GEKKO_WORKSPACE=none opera en el host sin contenedor; usá un workspace o pasá --dangerously-skip-containment explícitamente.");
  }
  if (mode === "os" && skipContainment !== "1") {
    throw new CliError(`el workspace '${ws}' está en modo 'os' (sin contenedor); pasá --dangerously-skip-containment explícitamente en el argv de pi-hitl.sh o cambialo a toolbox.`);
  }
  if (ws !== WS_NONE && mode === "toolbox" && skipContainment === "1") {
    throw new CliError(`el workspace '${ws}' está en modo 'toolbox': --dangerously-skip-containment sólo aplica a workspaces en modo 'os' o GEKKO_WORKSPACE=none.`);
  }
  if (mode === "toolbox" && skipContainment !== "1") {
    const schedDir = join(repoRoot!, ".pi", "subagent-schedules");
    let schedFiles: string[] = [];
    try { schedFiles = readdirSync(schedDir).filter((n) => n.endsWith(".json")); } catch { schedFiles = []; }
    if (schedFiles.length > 0) {
      throw new CliError(`hay ${schedFiles.length} schedule(s) activos en .pi/subagent-schedules/: en modo toolbox los subagentes están bloqueados (spec 097 AC15).`);
    }
  }
  if (ws !== WS_NONE && mode !== "pending") prepareScreenshotDirs(wsDir);
  const net = ws === WS_NONE || mode === "pending" ? { kind: "scope" as const } : readWorkspaceNetwork(rootDir(), requireName(ws));
  const egress = net.kind === "internet" ? "internet" : "scope";
  const wsOvpn = net.kind === "vpn" ? net.ovpn : "";
  const sessionDir = ws !== WS_NONE ? join(wsDir, ".pi-sessions") : (process.env.GEKKO_PI_SESSION_DIR || join(rootDir(), ".gekko-state", "pi-sessions"));
  mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
  let sessionFd: number;
  try { sessionFd = openSync(sessionDir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
  catch { throw new CliError(`'${sessionDir}' debe ser un directorio real`); }
  try { fchmodSync(sessionFd, 0o700); } finally { closeSync(sessionFd); }

  let toolboxId = "";
  const warnings: string[] = [];
  if (mode === "toolbox") {
    if (egress === "internet" && process.env.GEKKO_OVPN && ovpnFromEnvFile === "1") {
      process.stderr.write(`aviso: GEKKO_OVPN='${process.env.GEKKO_OVPN}' vino de ${hitlEnv} — ahora la VPN se guarda por workspace (tecla 'n' en el menú); quita esa línea de ${hitlEnv} para lanzar workspaces 'internet'.\n`);
    }
    toolboxId = launchLocked(ws, (name) => {
      const execPath = join(wsDir, EXEC_FILE), missingExec = readRegularFile(execPath) === null, absentExec = !pathPresent(execPath);
      if (missingExec && absentExec) {
        process.stderr.write(`notice: workspace '${name}' has no exec file; Lite now defaults it to Toolbox and requires the gekko-toolbox:latest image (build it with 'make -C toolbox build').\n`);
        writeExecMode(wsDir, "toolbox");
      }
      try { return toolboxCommand(name); }
      catch (error) { if (missingExec && absentExec) rmSync(execPath, { force: true }); throw error; }
    });
  }
  if (ws !== WS_NONE && mode !== "pending") {
    try { await captureNetRecord(netRun, rootDir(), ws, mode); } catch { /* best-effort */ }
  }
  if (mode === "toolbox" && egress !== "internet" && (process.env.GEKKO_OVPN || wsOvpn)) {
    try { const warning = ovpnConflictsCommand(ws); if (warning) warnings.push(warning); } catch { /* best-effort */ }
  }
  if (ws !== WS_NONE) {
    if (process.env.GEKKO_SCOPE && process.env.GEKKO_SCOPE !== join(wsDir, "scope.txt")) warnings.push(`GEKKO_SCOPE del entorno (${process.env.GEKKO_SCOPE}) pisado por el workspace`);
    if (process.env.GEKKO_FINDINGS && process.env.GEKKO_FINDINGS !== join(wsDir, "findings.jsonl")) warnings.push(`GEKKO_FINDINGS del entorno (${process.env.GEKKO_FINDINGS}) pisado por el workspace`);
    recordLastUsed(ws);
  }
  let scopeList: string[] = [];
  if (ws !== WS_NONE) {
    scopeList = scopeEntries(readRegularFile(join(wsDir, "scope.txt")) ?? "");
  } else {
    try { scopeList = scopeEntries(readFileSync(process.env.GEKKO_SCOPE || join(repoRoot!, "scope.txt"), "utf-8")); } catch { scopeList = []; }
  }
  const baseText = mode === "pending" ? "" : readFileSync(promptBase!, "utf-8");
  const block = mode === "pending" ? pendingWorkspacePrompt(requireName(ws))
    : ws === WS_NONE ? workspacePromptBlock(null, null)
    : workspacePromptBlock(requireName(ws), wsDir, mode, undefined, mode === "os" && /^(?:1|true|yes)$/i.test(process.env.GEKKO_ALLOW_SUBAGENTS ?? ""), egress, hostHasTmux());
  mkdirSync(dirname(promptOut!), { recursive: true });
  let promptFd: number;
  try { promptFd = openSync(promptOut!, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW, 0o600); }
  catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ELOOP") throw new CliError(`'${promptOut}' es un enlace simbólico`);
    throw e;
  }
  try {
    fchmodSync(promptFd, 0o600);
    const prompt = mode === "pending" ? block : baseText + (baseText.endsWith("\n") ? "" : "\n") + "\n" + block;
    writeFileSync(promptFd, prompt + (prompt.endsWith("\n") ? "" : "\n"));
  } finally { closeSync(promptFd); }

  if (mode !== "pending") {
    const coord = coordLaunch({
      root: rootDir(), workspace: ws!, ...(sessionName ? { name: sessionName } : {}), provider: provider!, model: model!, llmUrl: llmUrl!,
      modelsFile: modelsFile!, stateFile: coordState!,
    });
    if (coord.exitCode !== 0) {
      process.stderr.write(`${coord.error}\n`);
      return 1;
    }
    warnings.push(...coord.warnings);
  }

  const scopeDesc = scopeList.length > 0 ? scopeList.slice(0, 6).join(", ") + (scopeList.length > 6 ? ` +${scopeList.length - 6} más` : "") : "0 host → FAIL-CLOSED (editá scope.txt)";
  const records = [
    ["ws_dir", wsDir], ["exec_mode", mode], ["egress", egress], ["ws_ovpn", wsOvpn], ["toolbox_id", toolboxId],
    ["session_dir", sessionDir], ["scope_n", String(scopeList.length)], ["scope_desc", scopeDesc],
    ["skip_containment", skipContainment],
  ];
  if ([...records.map((r) => r[1]), ...warnings].some((v) => /[\t\r\n\0]/.test(v))) throw new CliError("launch-prepare no puede enmarcar una salida con controles");
  for (const [key, value] of records) process.stdout.write(`${key}\t${value}\n`);
  for (const warning of warnings) process.stdout.write(`WARN\t${warning}\n`);
  process.stdout.write("OK\t1\n");
  return 0;
}

async function runCli(argv: string[]): Promise<number> {
  const [command, name, ...rest] = argv;
  try {
    switch (command) {
      case "pick": {
        const lines = stdinLines();
        const picked = await pickFlow(realPickIo(lines)).finally(lines.close);
        if (picked === null) throw new CliError("selección abortada (fin de entrada)");
        recordLastUsed(picked);
        console.log(picked);
        return 0;
      }
      case "check": console.log(checkWorkspace(name)); return 0;
      case "new": console.log(createWorkspace(name, rest)); return 0;
      case "scope": {
        checkWorkspace(name);
        const entries = scopeEntries(readRegularFile(join(workspaceDir(rootDir(), name!), "scope.txt")) ?? "");
        if (entries.length > 0) console.log(entries.join("\n"));
        return 0;
      }
      case "prompt": {
        if (name === WS_NONE) { console.log(workspacePromptBlock(null, null)); return 0; }
        const dir = checkWorkspace(name);
        const mode = rest[0];
        if (mode === "pending" && launchMode(name) === "pending") {
          console.log(pendingWorkspacePrompt(name));
          return 0;
        }
        if (mode !== "os" && mode !== "toolbox") throw new CliError(`prompt necesita el modo ya resuelto ('os' o 'toolbox'), no '${mode ?? ""}'`);
        // spec 059 (O1 del AUDITOR): la nota de la entrada de `os` NO depende del modo con el que arranca Pi: el bloque describe ambos
        // modos y el operador puede pasar a `os` en vivo con la regla rigiendo. Se incluye sólo si el enrutamiento puede aplicar:
        // `on`/`off` lo fijan (costura de prueba) y `auto` = tmux en el host, la misma condición que el guard.
        let egressArg = "scope", osShellsArg = "auto";
        for (const a of rest.slice(1)) {
          if (a === "scope" || a === "internet") egressArg = a;
          else if (a === "on" || a === "off") osShellsArg = a;
          else throw new CliError(`prompt admite salida 'scope'/'internet' o shells de os 'on'/'off', no '${a}'`);
        }
        const osShells = osShellsArg === "auto" ? hostHasTmux() : osShellsArg === "on";
        console.log(workspacePromptBlock(requireName(name), dir, mode, undefined, mode === "os" && /^(?:1|true|yes)$/i.test(process.env.GEKKO_ALLOW_SUBAGENTS ?? ""), egressArg, osShells));
        return 0;
      }
      case "mode": console.log(launchMode(name)); return 0;
      case "egress": console.log(name === WS_NONE ? "scope" : (checkWorkspace(name), readWorkspaceNetwork(rootDir(), requireName(name)).kind === "internet" ? "internet" : "scope")); return 0;
      case "ovpn": {
        if (name === WS_NONE) { console.log(""); return 0; }
        checkWorkspace(name);
        const net = readWorkspaceNetwork(rootDir(), requireName(name));
        console.log(net.kind === "vpn" ? net.ovpn : "");
        return 0;
      }
      case "ovpn-conflicts": {
        const warn = ovpnConflictsCommand(name);
        if (warn) console.log(warn);
        return 0;
      }
      case "toolbox": console.log(launchLocked(name, toolboxCommand)); return 0;
      case "op": console.log(launchLocked(name, opCommand)); return 0;
      case "op-bin-dir": console.log(opBinDirCommand()); return 0;
      case "egress-scope": { // el texto nft que reemplaza el conjunto `scope` del filtro; argumentos = entradas IPv4/CIDR
        console.log(egressScopeUpdate(egressEntries(name === undefined ? [] : [name, ...rest])));
        return 0;
      }
      case "touch": checkWorkspace(name); recordLastUsed(name!); return 0;
      case "netrecord": { // spec 039: una línea del registro de red del modo guardado; un fallo sale 1 y el lanzador sólo avisa
        const dir = checkWorkspace(name);
        if (await captureNetRecord(netRun, rootDir(), name!, readExecMode(dir))) return 0;
        throw new CliError("no se pudo escribir el registro de red (ip o docker no respondieron, o su salida no se pudo leer)");
      }
      case "launch-prepare": return await launchPrepare([name, ...rest].filter((x): x is string => x !== undefined));
      case "coord-launch": return coordLaunchCli([name, ...rest].filter((x): x is string => x !== undefined));
      case "coord-close": return coordCloseCli([name, ...rest].filter((x): x is string => x !== undefined));
      default:
        throw new CliError("uso: gekko-workspace.ts <pick | check <nombre> | new <nombre> [--exec os|toolbox] [--egress scope|internet] [--ovpn ruta] [objetivo…] | mode <nombre|none> | egress <nombre|none> | ovpn <nombre|none> | toolbox <nombre> | op <nombre> | op-bin-dir | egress-scope [entrada…] | scope <nombre> | prompt <nombre> <os|toolbox> [scope|internet] | prompt none | touch <nombre> | netrecord <nombre> | launch-prepare … | coord-launch … | coord-close …>");
    }
  } catch (e) {
    if (!(e instanceof CliError)) throw e;
    process.stderr.write(`gekko-workspace: ${e.message}\n`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}
