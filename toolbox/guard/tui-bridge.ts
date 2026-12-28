import { accessSync, chmodSync, closeSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, constants } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import type { ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { t } from "../panel/i18n.ts";
import { rootDir } from "../workspace/base.ts";
import { ensureZapDir } from "../workspace/operator.ts";
import { isSecretName } from "../workspace/local-bounds.ts";
import { activeWorkspace, execDeps } from "./exec-control.ts";

const OP = fileURLToPath(new URL("../../tools/gekko-op.sh", import.meta.url));
const READY = /^socks5h:\/\/127\.0\.0\.1:(\d{1,5})$/;
const BUSY = /(?:address already in use|eaddrinuse|puerto[^\n]*ocupado)/i;

export type BridgeState = {
  child?: ChildProcess; port?: number; workspace?: string; starting?: Promise<BridgeResult>; startingWorkspace?: string;
  browsers?: Set<ChildProcess>;
  launching?: ChildProcess;
  burpDirs?: Set<string>;
  /** Aviso del puente que murió solo. Lo repone cada /reload: el `ctx` de un comando viejo lanza y tiraría Pi abajo. */
  lost?: () => void;
};
export type BridgeResult = { ok: true; port: number; reused: boolean } | { ok: false; reason: string };

export function cleanBridgeError(value: string): string {
  const lines = value.split(/\r?\n/).map(line => line.replace(/[\x00-\x1f\x7f-\x9f]/g, " ").trim()).filter(Boolean);
  return (lines.at(-1) || t("fallo de arranque sin detalle")).replace(/policy_token\s*[:=]\s*\S+/ig, "policy_token=[oculto]").slice(0, 240);
}

export function filteredOperatorEnv(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(source).filter(([name]) =>
    !isSecretName(name) && !/(?:^|_)(?:API_?KEY|KEY|TOKEN|PASSWORD|SECRET|CREDENTIALS?)(?:_|$)/i.test(name)));
}

function attemptBridge(state: BridgeState, ws: string, port: number): Promise<BridgeResult & { busy?: boolean }> {
  return new Promise(resolve => {
    const child = execDeps.spawn("bash", [OP, "socks", ws, "--port", String(port), "--watch-stdin"], {
      shell: false, stdio: ["pipe", "pipe", "pipe"], env: filteredOperatorEnv(),
    });
    state.launching = child;
    let out = "", err = "", settled = false;
    const timer = setTimeout(() => { try { child.kill("SIGTERM"); } catch { /* already gone */ } finish({ ok: false, reason: t("tiempo de arranque agotado") }); }, 120_000);
    timer.unref();
    const finish = (result: BridgeResult & { busy?: boolean }) => { if (!settled) { settled = true; clearTimeout(timer); if (state.launching === child) delete state.launching; resolve(result); } };
    child.stdout?.setEncoding("utf8"); child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", chunk => {
      out = (out + String(chunk)).slice(-4096);
      for (const line of out.split(/\r?\n/)) {
        const match = READY.exec(line.trim()), actual = Number(match?.[1]);
        if (match && state.launching === child && actual >= 1 && actual <= 65535) {
          state.child = child; state.port = actual; state.workspace = ws;
          finish({ ok: true, port: actual, reused: false });
        }
      }
    });
    child.stderr?.on("data", chunk => { err = (err + String(chunk)).slice(-8192); });
    child.once("error", error => finish({ ok: false, reason: cleanBridgeError(error.message) }));
    child.once("close", code => {
      if (state.child === child) { delete state.child; delete state.port; delete state.workspace; state.lost?.(); }
      if (!settled) finish({ ok: false, reason: cleanBridgeError(err || `exit ${code ?? "?"}`), busy: BUSY.test(err) });
    });
  });
}

export async function ensureBridge(state: BridgeState, ws: string): Promise<BridgeResult> {
  if (state.child && state.port && state.workspace === ws) return { ok: true, port: state.port, reused: true };
  if (state.child && state.workspace !== ws) stopBridge(state);
  if (state.starting) {
    if (state.startingWorkspace === ws) return state.starting;
    await state.starting;
    if (state.child) stopBridge(state);
  }
  state.startingWorkspace = ws;
  state.starting = (async () => {
    const first = await attemptBridge(state, ws, 1080);
    if (first.ok || !first.busy) return first;
    return attemptBridge(state, ws, 0);
  })();
  try { return await state.starting; } finally { delete state.starting; delete state.startingWorkspace; }
}

export function stopBridge(state: BridgeState): boolean {
  const starting = state.launching;
  if (starting) { delete state.launching; try { starting.stdin?.end(); starting.kill("SIGTERM"); } catch { /* already gone */ } }
  const child = state.child;
  if (!child) return !!starting;
  delete state.child; delete state.port; delete state.workspace;
  try { child.stdin?.end(); } catch { try { child.kill("SIGTERM"); } catch { /* already gone */ } }
  return true;
}

export function browserUrl(raw: string): string | null {
  const value = raw.trim();
  if (!value) return "";
  if (value.startsWith("-")) return null;
  try { const url = new URL(value); return url.protocol === "http:" || url.protocol === "https:" ? url.href : null; }
  catch { return null; }
}

export function burpConfig(port: number): string {
  return JSON.stringify({ project_options: { connections: { socks_proxy: {
    use_proxy: true, host: "127.0.0.1", port, dns_over_socks: true, use_user_options: false, username: "", password: "",
  } } } });
}

function executable(path: string): string | null {
  try { accessSync(path, constants.X_OK); return statSync(path).isFile() ? path : null; } catch { return null; }
}

export function findBurp(): string | null {
  const explicit = process.env.GEKKO_BURP?.trim();
  if (explicit) return executable(explicit);
  const home = homedir(), fixed = executable(join(home, "BurpSuite", "BurpSuite"));
  if (fixed) return fixed;
  try {
    for (const name of readdirSync(join(home, "BurpSuite")).filter(n => /^BurpSuite/.test(n)).sort()) {
      const found = executable(join(home, "BurpSuite", name)); if (found) return found;
    }
  } catch { /* absent */ }
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (!isAbsolute(dir)) continue;
    const found = executable(join(dir, "burpsuite")); if (found) return found;
  }
  return null;
}

export function launchBurp(state: BridgeState, file: string, port: number, failed: () => void): { config: string; child: ChildProcess } {
  const dir = mkdtempSync(join(tmpdir(), "gekko-burp-")), config = join(dir, "project-options.json");
  writeFileSync(config, burpConfig(port), { mode: 0o600, flag: "wx" }); chmodSync(config, 0o600);
  (state.burpDirs ??= new Set()).add(dir);
  const clean = () => { rmSync(dir, { recursive: true, force: true }); state.burpDirs?.delete(dir); };
  let child: ChildProcess;
  try { child = execDeps.spawn(file, [`--config-file=${config}`], { shell: false, detached: true, stdio: "ignore", env: filteredOperatorEnv() }); }
  catch (error) { clean(); throw error; }
  child.once("error", () => { clean(); failed(); }); child.once("close", code => { clean(); if (code) failed(); }); child.unref();
  return { config, child };
}

export function findZap(): string | null {
  const explicit = process.env.GEKKO_ZAP?.trim();
  if (explicit) return executable(explicit);
  const home = homedir();
  let own: string[] = [];
  try { own = readdirSync(home).filter(n => /^ZAP(?:_|$)/.test(n)).sort((a, b) => b.localeCompare(a, "en", { numeric: true })); } catch { /* sin permiso */ }
  const inPath = (process.env.PATH ?? "").split(":").filter(isAbsolute).flatMap(dir => ["zap.sh", "zaproxy"].map(n => join(dir, n)));
  for (const file of [...own.map(n => join(home, n, "zap.sh")), "/opt/zaproxy/zap.sh", ...inPath]) {
    const found = executable(file); if (found) return found;
  }
  return null;
}

/** ZAP guarda en su perfil lo que recibe por -config: se usa uno por workspace y nunca el personal (~/.ZAP). */
/** Sin Java, o con uno viejo, zap.sh lo dice en su salida; con el «headless», ZAP lo deja como última entrada de su registro. */
function zapNeedsJava(profile: string): boolean {
  const tail = (name: string) => { try { return readFileSync(join(profile, name), "utf8").trimEnd().split("\n").slice(-2).join("\n"); } catch { return ""; } };
  return /requires a minimum of Java/.test(tail("arranque.log")) || tail("zap.log").includes("headless environment");
}

export function launchZap(file: string, port: number, profile: string, failed: () => void): ChildProcess {
  const socks = Object.entries({ enabled: true, host: "127.0.0.1", port, version: 5, dns: true })
    .flatMap(([key, value]) => ["-config", `network.connection.socksProxy.${key}=${value}`]);
  const log = openSync(join(profile, "arranque.log"), "w", 0o600); // archivo y no tubería: ZAP sigue abierto al salir de Pi
  let child: ChildProcess;
  try { child = execDeps.spawn(file, ["-silent", "-dir", profile, ...socks], { shell: false, detached: true, stdio: ["ignore", log, log], env: filteredOperatorEnv() }); }
  finally { closeSync(log); }
  child.once("error", failed); child.once("close", code => { if (code) failed(); }); child.unref();
  return child;
}

export function launchBrowser(state: BridgeState, ws: string, url: string, notify: (message: string, level: "error") => void): ChildProcess {
  const child = execDeps.spawn("bash", [OP, "browser", ws, ...(url ? [url] : [])], {
    shell: false, stdio: ["ignore", "ignore", "pipe"], env: filteredOperatorEnv(),
  });
  (state.browsers ??= new Set()).add(child);
  let err = "", reported = false;
  child.stderr?.setEncoding("utf8");
  child.stderr?.on("data", chunk => { err = (err + String(chunk)).slice(-8192); });
  child.once("error", error => {
    reported = true; state.browsers?.delete(child);
    notify(t("GEKKO: navegador: {reason}", { reason: cleanBridgeError(error.message) }), "error");
  });
  child.once("close", code => {
    state.browsers?.delete(child);
    if (!reported && code !== 0) notify(t("GEKKO: navegador: {reason}", { reason: cleanBridgeError(err || `exit ${code ?? "?"}`) }), "error");
  });
  return child;
}

export function stopOwnedProcesses(state: BridgeState): void {
  stopBridge(state);
  for (const child of state.browsers ?? []) try { child.kill("SIGTERM"); } catch { /* already gone */ }
  state.browsers?.clear();
  for (const dir of state.burpDirs ?? []) rmSync(dir, { recursive: true, force: true });
  state.burpDirs?.clear();
}

export function notifyBridgeNetworkChange(state: BridgeState, notify: (message: string, level: "warning") => void): boolean {
  if (!state.child && !state.browsers?.size) return false;
  notify(t("GEKKO: cambió el scope o la red, y lo que ya está abierto sigue con los permisos anteriores. Reinicia el puente con /gekko-proxy off y on, o vuelve a abrir el navegador."), "warning");
  return true;
}

type BridgeDeps = { state: BridgeState; pending(): boolean; configuring(): boolean; refresh(): void; say(message: string, level: "info" | "warning" | "error"): void };
export type BridgeAction = "proxy" | "browser" | "burp" | "zap";

export function registerBridgeCommands(pi: ExtensionAPI, deps: BridgeDeps) {
  deps.state.lost = () => { deps.say(t("GEKKO: el puente SOCKS5 se cerró solo. Ábrelo otra vez con /gekko-proxy; Burp puede necesitar el puerto nuevo."), "warning"); deps.refresh(); };
  const notify = (ctx: ExtensionContext, message: string, level: "info" | "warning" | "error" = "info") => ctx.ui.notify(message, level);
  const eligible = (ctx: ExtensionContext): string | null => {
    if (ctx.mode !== "tui" || !ctx.hasUI) return t("GEKKO: estas herramientas sólo funcionan en la TUI local.");
    const ws = activeWorkspace();
    if (!ws || deps.pending() || deps.configuring()) return t("GEKKO: se necesita un workspace activo y configurado.");
    if (process.env.GEKKO_EXEC !== "toolbox") return t("GEKKO: en modo OS no hace falta un puente: las herramientas ya usan la red del host.");
    return null;
  };
  const run = async (action: BridgeAction, args: string, ctx: ExtensionContext): Promise<void> => {
    const denied = eligible(ctx); if (denied) { if (ctx.hasUI) notify(ctx, denied, "warning"); return; }
    const ws = activeWorkspace()!;
    if (action === "proxy" && args.trim() === "off") {
      notify(ctx, stopBridge(deps.state) ? t("GEKKO: puente SOCKS5 cerrado.") : t("GEKKO: el puente SOCKS5 ya estaba apagado.")); deps.refresh(); return;
    }
    if (action === "proxy" && args.trim() && args.trim() !== "on" && args.trim() !== "status") {
      notify(ctx, t("Uso: /gekko-proxy [on|off|status]"), "warning"); return;
    }
    if (action === "proxy" && args.trim() === "status" && !deps.state.port) { notify(ctx, t("GEKKO: puente SOCKS5 apagado.")); return; }
    if (action === "browser") {
      const url = browserUrl(args); if (url === null) { notify(ctx, t("GEKKO: la URL debe ser http:// o https:// y no puede empezar con '-'."), "warning"); return; }
      notify(ctx, t("GEKKO: abriendo navegador desechable…"));
      try { launchBrowser(deps.state, ws.name, url, deps.say); }
      catch (error) { notify(ctx, t("GEKKO: navegador: {reason}", { reason: cleanBridgeError(String(error)) }), "error"); }
      return;
    }
    const bridge = await ensureBridge(deps.state, ws.name);
    if (!bridge.ok) { deps.say(t("GEKKO: no se pudo abrir el puente: {reason}", { reason: bridge.reason }), "error"); return; }
    const address = `127.0.0.1:${bridge.port}`;
    if (action === "proxy") { deps.say(t("GEKKO: puente SOCKS5 {address} · DNS por SOCKS.", { address }), "info"); deps.refresh(); return; }
    const app = action === "burp" ? "Burp Suite" : "OWASP ZAP", file = action === "burp" ? findBurp() : findZap();
    if (!file) { deps.say(t("GEKKO: {app} no está instalado. Puente disponible en {address} · DNS por SOCKS.", { app, address }), "warning"); deps.refresh(); return; }
    let profile = "";
    const failed = () => deps.say(profile && zapNeedsJava(profile)
      ? t("GEKKO: OWASP ZAP necesita Java 17 o posterior con soporte de ventanas; aquí falta, es anterior o es el «headless». Instálalo (Fedora: java-25-openjdk; Debian/Kali: default-jre) y repite /gekko-zap. El puente sigue en {address}.", { address })
      : t("GEKKO: {app} se cerró con un error. Puente disponible en {address} · DNS por SOCKS.", { app, address }), "warning");
    try {
      if (action === "burp") launchBurp(deps.state, file, bridge.port, failed);
      else launchZap(file, bridge.port, profile = ensureZapDir(rootDir(), ws.name, process.getuid!()), failed);
      deps.say(t("GEKKO: {app} abierto con SOCKS5 {address} y DNS por SOCKS.", { app, address }), "info");
    } catch (error) { deps.say(t("GEKKO: {app} no se pudo abrir. Puente disponible en {address} · DNS por SOCKS. {reason}", { app, address, reason: cleanBridgeError(String(error)) }), "warning"); }
    deps.refresh();
  };
  pi.registerCommand("gekko-proxy", {
    description: t("GEKKO: abre, muestra o cierra el puente SOCKS5 del workspace"),
    handler: (args, ctx) => {
      if (ctx.mode !== "tui") { if (ctx.hasUI) notify(ctx, t("GEKKO: estas herramientas sólo funcionan en la TUI local."), "warning"); return; }
      return run("proxy", args, ctx);
    },
  });
  pi.registerCommand("gekko-browser", {
    description: t("GEKKO: abre un navegador desechable por la red del workspace"),
    handler: (args, ctx) => {
      if (ctx.mode !== "tui") { if (ctx.hasUI) notify(ctx, t("GEKKO: estas herramientas sólo funcionan en la TUI local."), "warning"); return; }
      return run("browser", args, ctx);
    },
  });
  pi.registerCommand("gekko-burpsuite", {
    description: t("GEKKO: abre Burp Suite con el puente SOCKS5 del workspace"),
    handler: (args, ctx) => {
      if (ctx.mode !== "tui") { if (ctx.hasUI) notify(ctx, t("GEKKO: estas herramientas sólo funcionan en la TUI local."), "warning"); return; }
      return args.trim() ? notify(ctx, t("Uso: /gekko-burpsuite"), "warning") : run("burp", "", ctx);
    },
  });
  pi.registerCommand("gekko-zap", {
    description: t("GEKKO: abre OWASP ZAP con el puente SOCKS5 del workspace"),
    handler: (args, ctx) => {
      if (ctx.mode !== "tui") { if (ctx.hasUI) notify(ctx, t("GEKKO: estas herramientas sólo funcionan en la TUI local."), "warning"); return; }
      return args.trim() ? notify(ctx, t("Uso: /gekko-zap"), "warning") : run("zap", "", ctx);
    },
  });
  return { run };
}
