// Alta inicial y configuración local desde Alt+W (090).
import { execFile, execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  closeSync, constants, existsSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, mkdtempSync, openSync,
  realpathSync, renameSync, rmSync, unlinkSync, writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { t } from "../panel/i18n.ts";
import { CliError, type EgressMode, STALE_SETTINGS, WS_NONE, checkWorkspace, readBoundedText, readRegularFile, requireName, rootDir, validWorkspaceName, versionOf, workspaceDir } from "./base.ts";
import { containerClashText, dockerContainerExists, replaceNetContainers } from "./containers.ts";
import { resolvePythonBin } from "./coord.ts";
import { type Run, realRun } from "./docker.ts";
import { checkStateSubdir, egressModePath } from "./egress.ts";
import { EXEC_FILE, type ExecMode, parseExecMode, readExecMode } from "./exec.ts";
import { type PickIo, TYPE_FILE, WorkspaceNameCollision, type WorkspaceType, resolveHost, resolveNames } from "./menu.ts";
import { inspectNetConflict } from "./operator.ts";
import { discoverOvpnCandidates } from "./vpn-discovery.ts";
import { type Target, applyScaffold, editScopeText, pairKey, parseDraft, scaffoldPlan, scopeLine, scopeName, scopeTargets, scopeWildcard, validScopeIp } from "./targets.ts";
import { type WorkspaceNetwork, ovpnModePath, readLastOvpn, readWorkspaceNetwork, validateOvpnPath, writeLastOvpn, writeWorkspaceNetwork } from "./vpn.ts";

export function readWorkspaceType(root: string, name: string): WorkspaceType | null {
  if (!validWorkspaceName(name)) return null;
  const raw = readBoundedText(join(workspaceDir(root, name), TYPE_FILE), 64);
  const match = /^(CTF|CLIENT) (\S+)\n$/.exec(raw ?? "");
  return match && new Date(match[2]).toJSON() === match[2] ? match[1] as WorkspaceType : null;
}

const ONBOARDING = ".gekko-onboarding";

export function pathPresent(path: string): boolean {
  try { lstatSync(path); return true; }
  catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
}

function onboardingIdentity(dir: string, marker: string): string {
  const { dev, ino } = lstatSync(dir, { bigint: true });
  return marker.trim() + " " + dev + ":" + ino;
}

export function onboarding(root: string, name: string) {
  const dir = workspaceDir(root, name);
  const marker = readRegularFile(join(dir, ONBOARDING), 64);
  checkStateSubdir(root, "onboarding", false);
  const path = join(root, ".gekko-state", "onboarding", name);
  const decision = readRegularFile(path, 160);
  if (marker === null && decision === null) return null;
  if (!marker || !/^[a-f0-9]{32}\n$/.test(marker)) throw new CliError("Identidad del alta inválida. Ejecución bloqueada.");
  const identity = onboardingIdentity(dir, marker);
  if (decision !== null && !["pending", "active", "applying"].some(s => decision === s + " " + identity + "\n")) {
    throw new CliError("La activación no corresponde a este workspace. Ejecución bloqueada.");
  }
  const active = decision?.startsWith("active ") === true;
  const rawMode = active ? readRegularFile(join(dir, EXEC_FILE), 64) : null;
  const mode = rawMode === null ? null : parseExecMode(rawMode);
  if (active && mode === null) throw new CliError("Falta un modo confirmado válido. Ejecución bloqueada.");
  return { path, identity, active, decision, mode };
}

export function launchMode(name: string | undefined) {
  if (name === WS_NONE) return "os";
  const dir = checkWorkspace(name);
  const state = onboarding(rootDir(), name!);
  return state ? (state.mode ?? "pending") : readExecMode(dir);
}

function saveDecision(root: string, state: NonNullable<ReturnType<typeof onboarding>>, status: "applying" | "active" | "pending") {
  checkStateSubdir(root, "onboarding", true);
  const tmp = state.path + "." + randomUUID();
  writeFileSync(tmp, status + " " + state.identity + "\n", { flag: "wx", mode: 0o600, flush: true });
  try { renameSync(tmp, state.path); }
  catch (e) { unlinkSync(tmp); throw e; }
}

// flock lives on the open file description until our descriptor closes, including after a crash.
export function lockWorkspace(dir: string, inherited?: number) {
  const fd = inherited ?? openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  if (inherited !== undefined) {
    const source = fstatSync(fd, { bigint: true }), target = lstatSync(dir, { bigint: true });
    if (!source.isDirectory() || source.dev !== target.dev || source.ino !== target.ino) throw new CliError(t("Bloqueo de workspace inválido."));
  }
  const locked = spawnSync("flock", ["-n", "3"], { stdio: ["ignore", "ignore", "ignore", fd] });
  if (locked.status === 0) return Object.assign(() => closeSync(fd), { fd });
  closeSync(fd);
  throw new CliError(locked.status === 1 ? t("Otro proceso está configurando el workspace. Reintentá.") : t("No se pudo bloquear el workspace con flock."));
}

export function lockWorkspaceParent(dir: string): () => void {
  const parent = dirname(dir);
  mkdirSync(parent, { recursive: true });
  return lockWorkspace(realpathSync(parent));
}

export function createPendingWorkspace(root: string, name: string, type: WorkspaceType): void {
  const dir = workspaceDir(root, name);
  const unlock = lockWorkspaceParent(dir);
  try {
    if (pathPresent(dir)) throw new WorkspaceNameCollision(`'${name}' ya existe.`);
    if (dockerContainerExists(name) === true) throw new WorkspaceNameCollision(containerClashText(name));
    checkStateSubdir(root, "onboarding", true);
    const decision = join(root, ".gekko-state", "onboarding", name);
    const stage = mkdtempSync(join(dirname(dir), ".gekko-alta-"));
    let decided = false;
    try {
      const marker = randomUUID().replaceAll("-", "") + "\n";
      applyScaffold(stage, scaffoldPlan(name, []));
      writeFileSync(join(stage, TYPE_FILE), `${type} ${new Date().toISOString()}\n`, { flag: "wx", mode: 0o600 });
      writeFileSync(join(stage, ONBOARDING), marker, { flag: "wx", mode: 0o600, flush: true });
      const stageFd = openSync(stage, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { fsyncSync(stageFd); }
      finally { closeSync(stageFd); }
      writeFileSync(decision, `pending ${onboardingIdentity(stage, marker)}\n`, { flag: "wx", mode: 0o600, flush: true });
      decided = true;
      // El staging es vecino del destino. mv -nT publica con rename sin reemplazar un destino aparecido entretanto.
      execFileSync("mv", ["-nT", "--", stage, dir], { stdio: "pipe" });
      if (pathPresent(stage)) throw new WorkspaceNameCollision(`'${name}' ya existe.`);
    } catch (e) {
      if (decided && pathPresent(stage)) unlinkSync(decision);
      throw e;
    } finally { rmSync(stage, { recursive: true, force: true }); }
  } finally { unlock(); }
}

type WorkspaceUI = {
  select(title: string, options: string[]): Promise<string | undefined>;
  input(title: string, placeholder?: string): Promise<string | undefined>;
  editor(title: string, prefill?: string): Promise<string | undefined>;
  notify(message: string, level: "info" | "warning" | "error"): void;
};

function workspaceSnapshot(name: string) {
  const root = rootDir(), dir = checkWorkspace(name);
  const state = onboarding(root, name);
  const text = readRegularFile(join(dir, "scope.txt"));
  if (text === null) throw new CliError(t("Falta scope.txt"));
  const mode = readRegularFile(join(dir, EXEC_FILE), 64);
  const net = readWorkspaceNetwork(root, name);
  const type = readWorkspaceType(root, name);
  const version = [
    join(dir, "scope.txt"), join(dir, EXEC_FILE), join(dir, TYPE_FILE), join(dir, ONBOARDING),
    join(root, ".gekko-state", "onboarding", name), egressModePath(root, name), ovpnModePath(root, name),
    ...(net.kind === "vpn" ? [net.ovpn] : []),
  ].map(versionOf);
  return { dir, state, text, mode, net, type, version };
}

// Capturar antes del diálogo y bloquear recién después de la decisión del operador.
export function reviewWorkspace(name: string) {
  const seen = workspaceSnapshot(name);
  return { ...seen, lock() {
    const unlock = lockWorkspace(seen.dir);
    try {
      if (JSON.stringify(workspaceSnapshot(name)) !== JSON.stringify(seen)) throw new CliError(t(STALE_SETTINGS));
      return unlock;
    } catch (e) { unlock(); throw e; }
  } };
}

export function writeScope(dir: string, text: string): void {
  const fd = openSync(join(dir, "scope.txt"), constants.O_RDWR | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) throw new CliError(t("El alcance debe ser un archivo regular sin enlaces."));
    const data = Buffer.from(text);
    writeFileSync(fd, data);
    ftruncateSync(fd, data.length);
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

type WorkspaceSession = {
  pending: boolean;
  scope: string;
  mode: ExecMode | null;
  egress: EgressMode | null;
  toolbox?: { state: string | null; reason: string };
  run?: Run;
  resolve?: PickIo["resolve"];
  recoverScope?(staged: string): Promise<void>;
  operatorTools?: boolean;
};

const safeSetting = (s: string) => s.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "?");
const displayTargets = (targets: Target[]) => targets.map(t => safeSetting(scopeLine(t))).join(", ") || t("vacío");
const networkLabel = (net: WorkspaceNetwork) => net.kind === "vpn" ? "VPN · " + safeSetting(net.ovpn)
  : net.kind === "internet" ? t("Internet (LAN bloqueada)") : t("Restringida al alcance");
const sameNetwork = (a: WorkspaceNetwork, b: WorkspaceNetwork) =>
  a.kind === b.kind && (a.kind !== "vpn" || b.kind === "vpn" && a.ovpn === b.ovpn);

async function editWorkspaceTargets(ui: WorkspaceUI, draft: Target[], resolveHostName: PickIo["resolve"]): Promise<Target[] | null> {
  const title = t("Objetivos · IPv4, CIDR, nombre o *.dominio");
  const value = draft.length
    ? await ui.editor(title, draft.map(t => safeSetting(t.ip + (t.label ? " " + t.label : ""))).join("\n"))
    : await ui.input(title + t(" · separá con comas"));
  if (value === undefined) return null;
  const parsed = parseDraft(value);
  if (parsed.rejected.length) {
    ui.notify(safeSetting(parsed.rejected.map(x => x.token + " · " + t(x.reason)).join(", ")), "error");
    return null;
  }
  const result = await resolveNames({
    resolve: resolveHostName,
    write: s => ui.notify(safeSetting(s.trim()), "warning"),
    readLine: async prompt => {
      const confirm = t("Confirmar");
      const answer = await ui.select(prompt.replace(/\s*\[s\/N\]:\s*$/, ""), [t("Cancelar"), confirm]);
      return answer === confirm ? "s" : null;
    },
  }, parsed);
  return result === "unresolved" || result === null || (!result.length && parsed.names.length) ? null : result;
}

async function chooseWorkspaceNetwork(ui: WorkspaceUI, root: string, dir: string, current: WorkspaceNetwork): Promise<WorkspaceNetwork> {
  const restricted = t("Restringida al alcance"), vpnFile = t("VPN · archivo .ovpn"), internet = t("Internet · IPv4 pública y DNS");
  const choice = await ui.select(t("Red de Toolbox"), [restricted, vpnFile, internet]);
  if (choice === restricted) return { kind: "scope" };
  if (choice === internet) return { kind: "internet" };
  if (choice === vpnFile) {
    const last = current.kind === "vpn" ? current.ovpn : readLastOvpn(root);
    const candidates = discoverOvpnCandidates({ root, ws: basename(dir), homeDir: process.env.HOME || homedir(), activeOvpn: current.kind === "vpn" ? current.ovpn : null });
    const other = t("Escribir otra ruta…"), cancel = t("Cancelar");
    const selected = candidates.length ? await ui.select(vpnFile, [...candidates.map((candidate) => candidate.label), other, cancel]) : other;
    if (!selected || selected === cancel) return current;
    const candidate = candidates.find((item) => item.label === selected);
    const path = candidate?.path ?? await ui.input(t("Ruta absoluta al .ovpn") + (last ? "\n" + t("Enter para usar {path}", { path: safeSetting(last) }) : ""));
    if (path !== undefined) {
      try { return { kind: "vpn", ovpn: validateOvpnPath(dir, path.trim() || last || "") }; }
      catch (e) { ui.notify(safeSetting((e as Error).message), "error"); }
    }
  }
  return current;
}

// El CLI valida el origen bajo su propio flock. Nunca llamarlo con el bloqueo de Alt+W tomado.
type PostgresReview = { kind: "review"; source: string; rows: number; review: string }
  | { kind: "active" | "blocked"; message: string };

async function migration(root: string, name: string, action: "status" | "check" | "activate", ...options: string[]) {
  const cli = fileURLToPath(new URL("../../.claude/tools/findings.py", import.meta.url));
  const args = ["-I", "-B", cli, "migration", action, "--root", root, "--workspace", name, ...options];
  const { stdout } = await promisify(execFile)(resolvePythonBin(), args, {
    encoding: "utf8", maxBuffer: 65536, timeout: action === "activate" ? 120000 : 15000,
  });
  return JSON.parse(stdout) as Record<string, unknown>;
}

async function reviewPostgres(root: string, name: string): Promise<PostgresReview> {
  try {
    const { state, pending } = await migration(root, name, "status");
    if (state === "ready") return { kind: "active", message: t("PostgreSQL ya está activo.") };
    if (pending === "installation" || state === "schema_incompatible") {
      return { kind: "blocked", message: t("Instalación o actualización de PostgreSQL pendiente. Revisá ./setup.sh --postgres-status.") };
    }
    if (pending === "cut" || state === "cut_inconsistent" || state === "restore_incomplete") {
      return { kind: "blocked", message: t("Migración o restauración incompleta. Revisá el estado antes de reanudarla.") };
    }
    if (state !== "migration_pending" || pending !== "workspace") {
      return { kind: "blocked", message: t("PostgreSQL no está disponible. Revisá ./setup.sh --postgres-status.") };
    }
    const { source, rows, review } = await migration(root, name, "check", "--review");
    if (typeof rows === "number" && Number.isSafeInteger(rows) && rows >= 0 &&
        typeof review === "string" && /^[a-f0-9]{64}$/.test(review) && typeof source === "string" &&
        (source === "new" && rows === 0 || /^file:[a-f0-9]{64}$/.test(source))) {
      return { kind: "review", source, rows, review };
    }
  } catch { /* La salida del CLI puede incluir rutas o datos del registro. */ }
  return { kind: "blocked", message: t("No se pudo verificar el origen de los hallazgos. Revisá el registro y reintentá desde Alt+W.") };
}

async function preparePostgres(ui: WorkspaceUI, idle: () => boolean, root: string, name: string,
  identity: string | undefined, preview: PostgresReview, step: "manual" | "after" | "combined") {
  const initial = step !== "manual";
  const notify = (message: string, level: "info" | "warning" | "error") =>
    ui.notify((initial ? t("Workspace activado. ") : "") + message, level);
  const retry = t("Volvé a Alt+W → PostgreSQL para revisar el estado.");
  const next = initial || !process.env.GEKKO_COORD_STATE
    ? t("Al reabrir el workspace se iniciará la coordinación.")
    : t("Si el buzón estaba bloqueado, usá /gekko-coord replace-session y luego /gekko-coord status para verificar active.");
  if (preview.kind !== "review") {
    if (preview.kind === "active") notify(preview.message + " " + next, "info");
    else notify(preview.message, "warning");
    return;
  }
  try {
    const { source, rows, review } = preview;
    const dir = checkWorkspace(name), version = versionOf(dir);
    if (step !== "combined") {
      const detail = source === "new" ? t("Se creará un registro vacío.") :
        t("Registros a importar · {rows}\nEl JSONL quedará como copia privada y dejará de usarse.", { rows });
      const activate = t("Activar PostgreSQL");
      const choice = await ui.select(t("PostgreSQL · {name}\nHallazgos y buzón de coordinación\n{detail}", { name, detail }), [t("Más tarde"), activate]);
      if (choice !== activate) {
        if (initial) notify(t("Podés activar PostgreSQL más tarde desde Alt+W."), "info");
        return;
      }
    }
    const state = onboarding(root, name);
    if (!idle() || rootDir() !== root || process.env.GEKKO_WORKSPACE !== name ||
        process.env.GEKKO_WORKSPACE_DIR !== dir || !version || versionOf(dir) !== version ||
        state?.identity !== identity || state && !state.active) {
      notify(t("El workspace cambió o hay un turno en curso. ") + retry, "warning");
      return;
    }
    const result = await migration(root, name, "activate", "--source", source, "--review", review);
    if (result.state !== "active" || result.source !== source || (await migration(root, name, "status")).state !== "ready") throw new Error();
    notify(t("PostgreSQL activado. ") + next, "info");
  } catch {
    notify(t("No se pudo verificar la activación de PostgreSQL. ") + retry, "error");
  }
}

export async function configureWorkspace(
  ui: WorkspaceUI, idle: () => boolean, apply: (text: string, mode: ExecMode, fd: number) => Promise<void>,
  session: WorkspaceSession,
): Promise<boolean | "browser" | "burp" | "zap" | "proxy"> {
  const name = requireName(process.env.GEKKO_WORKSPACE), root = rootDir();
  const before = reviewWorkspace(name);
  const { dir, state } = before;
  if (dir !== process.env.GEKKO_WORKSPACE_DIR || session.pending && !state || !session.pending && state && !state.active) {
    throw new CliError(t("El estado del workspace cambió. Volvé a abrirlo desde el lanzador."));
  }
  const first = !!state && !state.active;
  const postgres = ["findings-installation.json", "findings-generation.json"].some(file => existsSync(join(root, ".gekko-state", file)));
  const postgresOption = t("PostgreSQL · Hallazgos y buzón"), cancel = t("Cancelar");
  const savedMode = parseExecMode(before.mode);
  const approved = scopeTargets(session.scope);
  const original = scopeTargets(before.text);
  let targets = original, mode = first ? null : session.mode ?? savedMode ?? "toolbox";
  let net: WorkspaceNetwork = first ? { kind: "scope" } : before.net;
  const run = session.run ?? realRun;
  const nameAndType = name + " · " + (before.type ?? t("Sin clasificar"));
  const envVpn = process.env.GEKKO_OVPN?.trim();
  const executing = session.toolbox?.state === "caída" ? t("caída · {reason}", { reason: safeSetting(session.toolbox.reason) })
    : session.toolbox?.state === "levantando" ? t("levantando")
    : session.egress === "internet" ? t("Internet (LAN bloqueada)")
    : envVpn || before.net.kind === "vpn" ? t("VPN configurada") : t("Restringida al alcance");
  const current = session.pending ? t("Configuración pendiente") : session.mode === "os"
    ? t("En uso · OS · host sin filtro de red") : "Toolbox · " + executing;
  const saved = first ? (state?.decision?.startsWith("applying ") ? "\n" + t("Activación incompleta · revisá los datos antes de reintentar") : "")
    : "\n" + t("Guardado · ") + (savedMode === "toolbox" ? "Toolbox · " + networkLabel(before.net) : savedMode === "os" ? "OS" : t("modo inválido"));
  for (;;) {
    const effective: WorkspaceNetwork = envVpn ? { kind: "vpn", ovpn: envVpn } : net;
    const network = mode === "toolbox" ? networkLabel(effective) : mode === "os" ? t("Host sin filtro") : t("Solo para Toolbox");
    const saveOption = session.pending ? t("Activar") : t("Guardar");
    const browser = t("Navegador desechable"), burp = "Burp Suite", zap = "OWASP ZAP", proxy = t("Puente SOCKS5");
    const options = [
      t("Objetivos · ") + displayTargets(targets),
      t("Ejecución · ") + (mode === "os" ? "OS" : mode === "toolbox" ? "Toolbox" : t("sin elegir")),
      t("Red · ") + network,
      ...(!session.pending && postgres ? [postgresOption] : []),
      ...(session.operatorTools ? [browser, burp, zap, proxy] : []),
      saveOption,
      cancel,
    ];
    const choice = await ui.select(`Workspace · ${nameAndType}\n${current}${saved}\n` + t("Borrador"), options);
    if (!choice || choice === cancel) return false;
    if (choice === browser && session.operatorTools) return "browser";
    else if (choice === burp && session.operatorTools) return "burp";
    else if (choice === zap && session.operatorTools) return "zap";
    else if (choice === proxy && session.operatorTools) return "proxy";
    else if (choice === postgresOption && !session.pending && postgres) {
      await preparePostgres(ui, idle, root, name, state?.identity, await reviewPostgres(root, name), "manual");
    } else if (choice === options[0]) {
      targets = await editWorkspaceTargets(ui, targets, session.resolve ?? resolveHost) ?? targets;
    } else if (choice === options[1]) {
      const selected = await ui.select(t("Ejecución"), [t("Toolbox · contenedor con red controlada"), t("OS · ejecutar en el host sin filtro de red")]);
      if (selected) mode = selected.startsWith("OS") ? "os" : "toolbox";
    } else if (choice === options[2]) {
      if (mode !== "toolbox") ui.notify(t("Elegí Toolbox para configurar la red."), "info");
      else if (envVpn) ui.notify(t("GEKKO_OVPN fija la VPN de esta sesión. Quitá esa variable para cambiar la red."), "warning");
      else net = await chooseWorkspaceNetwork(ui, root, dir, net);
    } else if (choice === saveOption) {
      if (!mode || session.pending && !targets.length || targets.some(t => !scopeWildcard(t.ip) &&
        !(validScopeIp(t.ip)) && !(!session.pending && scopeName(t.ip)))) {
        ui.notify(t("Elegí modo y alcance válido antes de activar."), "warning");
        continue;
      }
      if (mode === "toolbox" && envVpn && net.kind === "internet") throw new CliError(t("VPN e Internet son incompatibles."));
      const vpn = mode === "toolbox" && effective.kind === "vpn" ? validateOvpnPath(dir, effective.ovpn) : null;
      const vpnVersion = vpn && versionOf(vpn);
      const date = new Date().toISOString().slice(0, 10);
      const text = targets === original ? before.text : editScopeText(before.text, targets, date);
      const changes = (from: Target[], to: Target[]) => {
        const prev = new Set(from.map(pairKey)), next = new Set(to.map(pairKey));
        const added = to.filter(t => !prev.has(pairKey(t))), removed = from.filter(t => !next.has(pairKey(t)));
        return [added.length ? "+ " + displayTargets(added) : "", removed.length ? "− " + displayTargets(removed) : ""].filter(Boolean);
      };
      const diffs = changes(approved, targets);
      const fileDiffs = targets === original ? [] : changes(original, targets).filter(s => !diffs.includes(s));
      const lines = [
        `${saveOption} · ${nameAndType}`, t("Alcance · ") + displayTargets(targets),
        ...(approved.length ? diffs : []), ...fileDiffs.map(s => t("Archivo ") + s),
        mode === "os" ? t("OS · los comandos se ejecutan en el host sin filtro de red.") : "Toolbox · " + network,
        t("Este cambio no autoriza acciones. Revisá el alcance y los permisos."),
      ];
      const preview = first && postgres ? await reviewPostgres(root, name) : null;
      const combined = session.pending && state?.decision?.startsWith("pending ") &&
        preview?.kind === "review" && preview.source === "new";
      if (preview) lines.push(preview.kind !== "review" ? preview.message : combined
        ? t("PostgreSQL · se prepararán un registro vacío y el buzón. La coordinación empieza al reabrir.")
        : t("PostgreSQL · se pedirá revisar el registro por separado al terminar el alta."));
      const accept = combined ? t("Confirmar y preparar PostgreSQL") : t("Confirmar");
      const defer = t("Confirmar y dejar PostgreSQL para después");
      const answer = await ui.select(lines.join("\n"), [cancel, accept, ...(combined ? [defer] : [])]);
      if (answer !== accept && !(combined && answer === defer)) return false;
      const inspect = () => inspectNetConflict({ root, ws: name, next: effective, image: process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest", run });
      const conflict = mode === "toolbox" ? inspect() : { kind: "none" as const };
      if (conflict.kind === "foreign") throw new CliError(conflict.reason);
      if (conflict.kind === "vpn-mismatch") {
        const title = t("Cambiar la VPN reemplaza {names}. Se pierden las shells de todas las sesiones y se corta la red. ¿Continuar?", { names: conflict.names.join(", ") });
        const replace = t("Reemplazar");
        if (await ui.select(title, [cancel, replace]) !== replace) return false;
      }
      const unlock = before.lock();
      let staged: string | undefined;
      try {
        if (!idle()) throw new CliError(t("Hay un turno pendiente. Volvé a intentarlo."));
        if (vpn && (!vpnVersion || versionOf(vpn) !== vpnVersion)) throw new CliError(t(STALE_SETTINGS));
        if (conflict.kind === "vpn-mismatch" && JSON.stringify(conflict) !== JSON.stringify(inspect())) throw new CliError(t(STALE_SETTINGS));
        if (first) saveDecision(root, state, "applying");
        if (conflict.kind === "vpn-mismatch") {
          const removed = replaceNetContainers(conflict.ids, run);
          if (!removed.ok) throw new CliError(removed.error);
        }
        // Un alta inicial sigue bloqueada. En un workspace activo un relanzamiento ya puede leer el archivo.
        let initial = text;
        if (!first && text !== before.text) {
          const kept = new Set(targets.map(t => t.ip));
          initial = editScopeText(before.text, original.filter(t => kept.has(t.ip)), date);
        }
        if (text !== before.text) writeScope(dir, initial);
        staged = initial;
        const scopePath = join(dir, "scope.txt");
        const version = staged !== text ? versionOf(scopePath) : null;
        if (mode === "toolbox" && !sameNetwork(net, before.net)) writeWorkspaceNetwork(root, name, net);
        await apply(text, mode, unlock.fd);
        const actual = workspaceSnapshot(name);
        if (actual.mode?.trim() !== mode || actual.text !== staged || actual.state?.identity !== state?.identity ||
            !sameNetwork(actual.net, mode === "toolbox" ? net : before.net)) throw new CliError(t(STALE_SETTINGS));
        if (staged !== text) {
          if (!version || versionOf(scopePath) !== version) throw new CliError(t(STALE_SETTINGS));
          writeScope(dir, text);
        }
        if (mode === "toolbox" && net.kind === "vpn") writeLastOvpn(root, net.ovpn);
        if (first) saveDecision(root, state, "active");
      } catch (error) {
        if (staged !== undefined) await session.recoverScope?.(staged);
        throw error;
      } finally { unlock(); }
      if (answer === defer) ui.notify(t("Workspace activado. Podés preparar PostgreSQL más tarde desde Alt+W."), "info");
      else if (preview) await preparePostgres(ui, idle, root, name, state?.identity, preview, combined ? "combined" : "after");
      else if (session.pending) ui.notify(t("Workspace activado"), "info");
      return true;
    }
  }
}
