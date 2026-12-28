// Red por workspace: VPN (.ovpn) bajo .gekko-state/ovpn/<ws>, conflictos entre workspaces y DNS público (spec 053).
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync, unlinkSync } from "node:fs";
import { t } from "../panel/i18n.ts";
import { CliError, type EgressMode, WS_NONE, checkWorkspace, rootDir, validWorkspaceName, workspaceDir } from "./base.ts";
import { CONTAINER_ID, type Run, type RunResult, inspectNamed, realRun } from "./docker.ts";
import { checkStateSubdir, egressModePath, isPublicIpv4, readEgressMode, writeEgressMode, writePrivateRegularFile } from "./egress.ts";
import { OVPN_DEST, netName } from "./exec.ts";

export type WorkspaceNetwork = { kind: "scope" } | { kind: "internet" } | { kind: "vpn"; ovpn: string };
const OVPN_PATH_MAX_BYTES = 4096;
const OVPN_FILE_MAX_BYTES = 256 * 1024;
const OVPN_INLINE_BLOCKS = new Set(["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "dh", "peer-fingerprint"]);
const OVPN_EXACT_DIRECTIVES = new Set([
  "client", "pull", "dev", "dev-type", "port", "rport", "lport", "local", "resolv-retry", "nobind", "bind", "float", "topology",
  "mssfix", "fragment", "sndbuf", "rcvbuf", "txqueuelen", "fast-io", "socket-flags", "keepalive", "inactive", "explicit-exit-notify",
  "server-poll-timeout", "hand-window", "tran-window", "ns-cert-type", "verify-x509-name", "peer-fingerprint", "key-direction", "auth",
  "auth-nocache", "auth-token", "static-challenge", "cipher", "comp-lzo", "compress", "allow-compression", "allow-pull-fqdn", "pull-filter",
  "ignore-unknown-option", "block-outside-dns", "block-ipv6", "dhcp-option", "register-dns", "setenv-safe", "verb", "replay-window",
  "machine-readable-output", "suppress-timestamps", "msg-window", "script-security",
]);
const OVPN_FORBIDDEN_DIRECTIVES = new Set([
  "ca", "cert", "key", "dh", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "up", "down", "plugin", "iproute",
  "pkcs11-providers", "config", "management", "log", "log-append", "status", "writepid", "chroot", "cd", "daemon", "setenv", "engine",
  "auth-user-pass", "tls-verify", "tls-export-cert", "tls-crypt-v2-verify", "route-up", "route-pre-down", "client-connect",
  "client-disconnect", "learn-address", "auth-user-pass-verify", "ifconfig-pool-persist",
]);
const OVPN_PREFIX_DIRECTIVE = /^(?:proto|remote|persist-|ifconfig|connect-|reneg-|tls-|remote-cert-|ncp-|data-ciphers|route|redirect-|ping|mute)/;
const OVPN_MTU_DIRECTIVE = /^(?:tun-mtu|tun-mtu-extra|link-mtu|mtu-disc|mtu-test)$/;

function stripOvpnComment(line: string): { ok: true; text: string } | { ok: false; reason: string } {
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (quote) {
      if (char === "\\") { i++; continue; }
      if (char === quote) quote = "";
      continue;
    }
    if (char === '"' || char === "'") quote = char;
    else if ((char === "#" || char === ";") && (i === 0 || /\s/.test(line[i - 1]))) return { ok: true, text: line.slice(0, i) };
  }
  return quote ? { ok: false, reason: t("comilla sin cerrar") } : { ok: true, text: line };
}

export function ovpnDirectivesSafe(text: string): { ok: true } | { ok: false; reason: string } {
  if (text.includes("\0")) return { ok: false, reason: t("contiene bytes NUL") };
  const rawLines = text.split("\n");
  for (let i = 0; i < rawLines.length; i++) {
    const rawNoCr = rawLines[i].endsWith("\r") ? rawLines[i].slice(0, -1) : rawLines[i];
    if (rawNoCr.includes("\r")) return { ok: false, reason: t("línea {line}: retorno de carro suelto", { line: i + 1 }) };
    if (Buffer.byteLength(rawNoCr, "utf8") > 255) {
      return { ok: false, reason: t("línea {line}: excede 255 bytes (límite de línea de OpenVPN)", { line: i + 1 }) };
    }
  }
  const lines = rawLines.map((l) => (l.endsWith("\r") ? l.slice(0, -1) : l));
  let block: { tag: string; structured: boolean; lines: string[] } | null = null;
  for (let index = 0; index < lines.length; index++) {
    if (block) {
      const raw = lines[index].trim();
      const close = `</${block.tag}>`;
      if (raw.toLowerCase() === close) {
        if (block.structured) {
          const nested = ovpnDirectivesSafe(block.lines.join("\n"));
          if (!nested.ok) return { ok: false, reason: t("bloque <connection>: {reason}", { reason: nested.reason }) };
        }
        block = null;
      } else {
        if (raw.startsWith("<")) return { ok: false, reason: t("línea {line}: cierre o bloque inválido dentro de <{tag}>", { line: index + 1, tag: block.tag }) };
        block.lines.push(lines[index]);
      }
      continue;
    }
    const clean = stripOvpnComment(lines[index]);
    if (!clean.ok) return { ok: false, reason: t("línea {line}: {reason}", { line: index + 1, reason: clean.reason }) };
    const line = clean.text.trim();
    if (!line) continue;
    const tag = /^<([A-Za-z0-9-]+)>$/.exec(line);
    if (tag) {
      const name = tag[1].toLowerCase();
      if (!OVPN_INLINE_BLOCKS.has(name) && name !== "connection") return { ok: false, reason: t("línea {line}: bloque <{tag}> no permitido", { line: index + 1, tag: name }) };
      block = { tag: name, structured: name === "connection", lines: [] };
      continue;
    }
    if (/^<\//.test(line)) return { ok: false, reason: t("línea {line}: cierre de bloque suelto", { line: index + 1 }) };
    const words = line.split(/\s+/), directive = words[0].replace(/^--/, "").toLowerCase();
    if (!directive || OVPN_FORBIDDEN_DIRECTIVES.has(directive)) return { ok: false, reason: t("línea {line}: directiva '{directive}' no permitida", { line: index + 1, directive: directive || words[0] }) };
    const allowed = OVPN_EXACT_DIRECTIVES.has(directive) || OVPN_PREFIX_DIRECTIVE.test(directive) || OVPN_MTU_DIRECTIVE.test(directive);
    if (!allowed) return { ok: false, reason: t("línea {line}: directiva '{directive}' no permitida", { line: index + 1, directive }) };
    if (directive === "script-security" && (words.length !== 2 || (words[1] !== "0" && words[1] !== "1"))) {
      return { ok: false, reason: t("línea {line}: script-security sólo admite 0 o 1", { line: index + 1 }) };
    }
    if (directive === "ignore-unknown-option") {
      const options = words.slice(1);
      if (options.length === 0 || options.some((option) => {
        const normalized = option.replace(/^--/, "").toLowerCase();
        return !/^[a-z0-9-]+$/i.test(option) || OVPN_FORBIDDEN_DIRECTIVES.has(normalized);
      })) return { ok: false, reason: t("línea {line}: ignore-unknown-option contiene una opción inválida", { line: index + 1 }) };
    }
  }
  return block ? { ok: false, reason: t("bloque <{tag}> sin cerrar", { tag: block.tag }) } : { ok: true };
}

export function ovpnModePath(root: string, ws: string): string {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  return join(root, ".gekko-state", "ovpn", ws);
}

export function lastOvpnPath(root: string): string {
  return join(root, ".gekko-state", "last-ovpn");
}

export function realOrResolved(p: string): string {
  try { return realpathSync(p); } catch {
    try { return join(realpathSync(dirname(p)), basename(p)); } catch { return resolve(p); }
  }
}

// Valida una ruta .ovpn para guardarla en un workspace: absoluta, regular (no enlace simbólico), fuera de engagements/<ws>,
// tamaño acotado, `dev tun*` y al menos un `remote`. No resuelve DNS (sirve offline al crear/editar).
export function validateOvpnPath(wsDir: string, rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) throw new CliError(t("la ruta al .ovpn está vacía"));
  if (/[\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes(":")) throw new CliError(t("ruta .ovpn inválida '{path}': no puede contener caracteres de control ni ':'", { path: trimmed.replace(/[\x00-\x1f\x7f]/g, "?") }));
  if (!isAbsolute(trimmed)) throw new CliError(t("la ruta al .ovpn '{path}' debe ser absoluta", { path: trimmed }));
  let fd: number;
  try { fd = openSync(trimmed, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") throw new CliError(t("el archivo .ovpn '{path}' no existe", { path: trimmed }));
    if (code === "ELOOP") throw new CliError(t("'{path}' es un enlace simbólico: indica la ruta real del archivo .ovpn", { path: trimmed }));
    throw new CliError(t("no se pudo abrir '{path}': {error}", { path: trimmed, error: (e as Error).message }));
  }
  let text: string;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CliError(t("'{path}' no es un archivo regular", { path: trimmed }));
    if (st.size > OVPN_FILE_MAX_BYTES) throw new CliError(t("'{path}' excede el tamaño máximo permitido ({max} B)", { path: trimmed, max: OVPN_FILE_MAX_BYTES }));
    text = readFileSync(fd, "utf-8");
  } finally { closeSync(fd); }
  const realOvpn = realOrResolved(trimmed), realWs = realOrResolved(wsDir);
  if ((realOvpn + sep).startsWith(realWs + sep)) throw new CliError(t("'{path}' está dentro del workspace, que el modelo puede escribir: muévelo fuera", { path: trimmed }));
  if (!ovpnDevOk(text)) throw new CliError(t("'{path}' no usa 'dev tun' (el filtro sólo engancha túneles tun*)", { path: trimmed }));
  if (parseOvpnRemotes(text).length === 0) throw new CliError(t("'{path}' no tiene ninguna línea 'remote'", { path: trimmed }));
  const safe = ovpnDirectivesSafe(text);
  if (!safe.ok) throw new CliError(t("'{path}' contiene una configuración OpenVPN no permitida: {reason}", { path: trimmed, reason: safe.reason }));
  return trimmed;
}

// Lee <raíz>/.gekko-state/ovpn/<ws> fallando cerrado ante enlace simbólico, FIFO, valor inválido o ruta dentro del workspace.
export function readWorkspaceOvpn(root: string, ws: string): string | null {
  const path = ovpnModePath(root, ws);
  checkStateSubdir(root, "ovpn", false);
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") throw new CliError(`'${path}' es un enlace simbólico: debe ser un archivo regular`);
    throw e;
  }
  let text: string;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CliError(`'${path}' no es un archivo regular`);
    if (st.size > OVPN_PATH_MAX_BYTES) throw new CliError(`'${path}' excede el tamaño máximo permitido (${OVPN_PATH_MAX_BYTES} B)`);
    text = readFileSync(fd, "utf-8");
  } finally { closeSync(fd); }
  const trimmed = text.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes(":") || !isAbsolute(trimmed)) {
    throw new CliError(`el archivo '${path}' no contiene una ruta absoluta válida a un .ovpn`);
  }
  const realWs = realOrResolved(workspaceDir(root, ws));
  if ((realOrResolved(trimmed) + sep).startsWith(realWs + sep)) {
    throw new CliError(`el .ovpn guardado en '${path}' cae dentro del workspace, que el modelo puede escribir`);
  }
  return trimmed;
}

export function writeWorkspaceOvpn(root: string, ws: string, ovpnPath: string): void {
  const valid = validateOvpnPath(workspaceDir(root, ws), ovpnPath);
  const path = ovpnModePath(root, ws);
  checkStateSubdir(root, "ovpn", true);
  writePrivateRegularFile(path, valid + "\n", "la ruta .ovpn del workspace");
}

export function removeWorkspaceOvpn(root: string, ws: string): void {
  const path = ovpnModePath(root, ws);
  checkStateSubdir(root, "ovpn", false);
  let st: ReturnType<typeof lstatSync>;
  try { st = lstatSync(path); }
  catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
    throw e;
  }
  if (!st.isFile()) throw new CliError(`'${path}' no es un archivo regular: no se elimina`);
  unlinkSync(path);
}

// Sugerencia best-effort para el menú interactivo al elegir `v`: nunca activa VPN por sí sola.
export function readLastOvpn(root: string): string | null {
  try {
    checkStateSubdir(root, null, false);
    const fd = openSync(lastOvpnPath(root), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || st.size > OVPN_PATH_MAX_BYTES) return null;
      const value = readFileSync(fd, "utf-8").trim();
      return value && !/[\x00-\x1f\x7f]/.test(value) && !value.includes(":") && isAbsolute(value) ? value : null;
    } finally { closeSync(fd); }
  } catch { return null; }
}

export function writeLastOvpn(root: string, ovpnPath: string): void {
  const trimmed = ovpnPath.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes(":") || !isAbsolute(trimmed)) return;
  try {
    checkStateSubdir(root, null, true);
    writePrivateRegularFile(lastOvpnPath(root), trimmed + "\n", "el último .ovpn");
  } catch { /* sugerencia best-effort: no bloquea el flujo */ }
}

// Única fuente de verdad de la red guardada de un workspace. Falla cerrado si coexisten `internet` y `.ovpn`.
export function readWorkspaceNetwork(root: string, ws: string): WorkspaceNetwork {
  const egress = readEgressMode(root, ws);
  const ovpn = readWorkspaceOvpn(root, ws);
  if (egress === "internet" && ovpn !== null) {
    throw new CliError(`configuración contradictoria en '${ws}': salida 'internet' y VPN '${ovpn}' no pueden coexistir`);
  }
  if (egress === "internet") return { kind: "internet" };
  if (ovpn !== null) return { kind: "vpn", ovpn };
  return { kind: "scope" };
}

export function writeWorkspaceNetwork(root: string, ws: string, net: WorkspaceNetwork): void {
  if (net.kind === "scope") {
    removeWorkspaceOvpn(root, ws);
    if (existsSync(egressModePath(root, ws))) writeEgressMode(root, ws, "scope");
    return;
  }
  if (net.kind === "internet") {
    removeWorkspaceOvpn(root, ws);
    writeEgressMode(root, ws, "internet");
    return;
  }
  if (net.kind === "vpn") {
    const valid = validateOvpnPath(workspaceDir(root, ws), net.ovpn);
    if (existsSync(egressModePath(root, ws))) writeEgressMode(root, ws, "scope");
    writeWorkspaceOvpn(root, ws, valid);
    return;
  }
  throw new Error(`red de workspace inválida: ${String((net as { kind?: unknown }).kind)}`);
}

// Resuelve la configuración efectiva combinando la red guardada del workspace con un GEKKO_OVPN explícito del entorno.
export function resolveEffectiveOvpn(root: string, ws: string, envOvpn?: string): { egress: EgressMode; ovpn?: string; ovpnSource: "env" | "workspace" | "none" } {
  const net = readWorkspaceNetwork(root, ws);
  const explicit = envOvpn && envOvpn.trim() !== "" ? envOvpn : undefined;
  if (net.kind === "internet") {
    if (explicit !== undefined) {
      throw new CliError(`GEKKO_OVPN='${explicit}' está definida y no se puede combinar con salida 'internet' (mutuamente excluyentes: quita GEKKO_OVPN o cambia la salida a 'scope')`);
    }
    return { egress: "internet", ovpn: undefined, ovpnSource: "none" };
  }
  if (explicit !== undefined) return { egress: "scope", ovpn: explicit, ovpnSource: "env" };
  if (net.kind === "vpn") return { egress: "scope", ovpn: net.ovpn, ovpnSource: "workspace" };
  return { egress: "scope", ovpn: undefined, ovpnSource: "none" };
}

export function formatWorkspaceNetwork(net: WorkspaceNetwork): string {
  if (net.kind === "internet") return t("internet (LAN bloq.)");
  if (net.kind === "vpn") return `VPN (${basename(net.ovpn)})`;
  return t("sólo scope");
}

// Enmienda 053: detecta si otro lateral `gekko-net-<otro>` en marcha monta el mismo archivo `.ovpn` (por ruta real).
// Sólo avisa: nunca bloquea, nunca toca otros contenedores, ignora detenidos, el propio workspace y JSON mal formado.
export function findOvpnConflicts(
  ws: string,
  ovpnPath: string,
  run: Run,
  realpathFn: (p: string) => string = realpathSync,
): string[] {
  const trimmed = ovpnPath.trim();
  if (!validWorkspaceName(ws) || !trimmed) return [];
  const safeReal = (p: string): string => { try { return realpathFn(p); } catch { return resolve(p); } };
  const targetReal = safeReal(trimmed);
  let ps: RunResult;
  try { ps = run("docker", ["ps", "-q", "--no-trunc", "--filter", "name=^/gekko-net-"]); } catch { return []; }
  if (ps.code !== 0) return [];
  const ids = ps.out.split(/\s+/).map((s) => s.trim()).filter((id) => CONTAINER_ID.test(id));
  if (ids.length === 0) return [];
  let ins: RunResult;
  try { ins = run("docker", ["inspect", "--type", "container", ...ids]); } catch { return []; }
  if (ins.code !== 0) return [];
  let parsed: unknown;
  try { parsed = JSON.parse(ins.out); } catch { return []; }
  if (!Array.isArray(parsed)) return [];
  const conflicts = new Set<string>();
  for (const item of parsed) {
    if (!item || typeof item !== "object") continue;
    const entry = item as { Name?: unknown; State?: { Running?: unknown }; Mounts?: unknown };
    if (entry.State?.Running !== true) continue;
    if (typeof entry.Name !== "string") continue;
    const m = /^\/?gekko-net-(.+)$/.exec(entry.Name);
    if (!m) continue;
    const other = m[1];
    if (!validWorkspaceName(other) || other === ws) continue;
    if (!Array.isArray(entry.Mounts)) continue;
    for (const mount of entry.Mounts) {
      if (!mount || typeof mount !== "object") continue;
      const dest = (mount as { Destination?: unknown }).Destination;
      const src = (mount as { Source?: unknown }).Source;
      if (dest === OVPN_DEST && typeof src === "string" && src.trim() !== "" && safeReal(src.trim()) === targetReal) {
        conflicts.add(other);
        break;
      }
    }
  }
  return [...conflicts].sort();
}

export function formatOvpnConflictWarning(ovpnPath: string, others: string[]): string | null {
  if (others.length === 0) return null;
  const file = basename(ovpnPath.trim());
  const label = others.length === 1
    ? `el workspace '${others[0]}'`
    : `los workspaces ${others.map((w) => `'${w}'`).join(", ")}`;
  return `mismo .ovpn (${file}) ya en uso en ${label} — los túneles se desconectarán entre sí (detén uno antes de operar)`;
}

export function ovpnConflictsCommand(ws: string | undefined): string {
  if (ws === undefined || ws === WS_NONE || !validWorkspaceName(ws)) return "";
  try {
    checkWorkspace(ws);
    const { egress, ovpn: resolved } = resolveEffectiveOvpn(rootDir(), ws, process.env.GEKKO_OVPN);
    if (egress === "internet") return "";
    let ovpn = resolved;
    if (!ovpn) {
      // Adopción de un lateral en marcha con VPN montada sin GEKKO_OVPN ni ovpn/<ws> (spec 051).
      const ownNet = inspectNamed(realRun, netName(ws));
      if (ownNet?.entry.State?.Running === true) {
        const m = (ownNet.entry.Mounts ?? []).find((x) => x.Destination === OVPN_DEST && typeof x.Source === "string" && x.Source.trim() !== "");
        if (m) ovpn = m.Source;
      }
    }
    if (!ovpn) return "";
    return formatOvpnConflictWarning(ovpn, findOvpnConflicts(ws, ovpn, realRun)) ?? "";
  } catch {
    return ""; // aviso best-effort: nunca bloquea el lanzamiento
  }
}

export const DEFAULT_PUBLIC_DNS = ["1.1.1.1", "9.9.9.9"] as const;

// GEKKO_DNS: hasta 3 resolvedores IPv4 públicos separados por espacio o coma; vacío/ausente = DEFAULT_PUBLIC_DNS.
export function parsePublicDns(envValue?: string): string[] {
  if (envValue === undefined || envValue.trim() === "") return [...DEFAULT_PUBLIC_DNS];
  const tokens = envValue.trim().split(/[\s,]+/).filter(Boolean);
  if (tokens.length > 3) throw new Error("GEKKO_DNS admite como máximo 3 servidores DNS");
  const out: string[] = [];
  for (const token of tokens) {
    if (!isPublicIpv4(token)) throw new Error(`GEKKO_DNS: '${token}' no es una IPv4 pública válida (no se permite DNS privado ni inválido)`);
    if (!out.includes(token)) out.push(token);
  }
  return out;
}

// Reescribe /etc/resolv.conf del lateral con resolvedores públicos validados; script fijo, IPs como argumentos posicionales.
const RESOLV_SCRIPT = 'for s in "$@"; do printf "nameserver %s\\n" "$s"; done > /etc/resolv.conf';
export function resolvUpdate(servers: string[]): string[] {
  if (servers.length === 0 || servers.length > 3) throw new Error("resolvUpdate requiere entre 1 y 3 servidores DNS públicos");
  for (const s of servers) if (!isPublicIpv4(s)) throw new Error(`'${s}' no es un servidor DNS IPv4 público válido`);
  return ["sh", "-c", RESOLV_SCRIPT, "_", ...servers];
}

// Las líneas `remote` de un .ovpn (con el `port` y `proto` globales como valor por defecto). El host puede ser un nombre.
export function parseOvpnRemotes(text: string): { host: string; port: number; proto: "udp" | "tcp" }[] {
  const protoOf = (word: string): "udp" | "tcp" => (word.startsWith("tcp") ? "tcp" : "udp");
  let port = 1194, proto: "udp" | "tcp" = "udp";
  const remotes: string[][] = [];
  for (const line of text.split("\n")) {
    const words = line.replace(/[#;].*/, "").trim().split(/\s+/);
    if (words[0] === "port" && words[1]) port = Number(words[1]);
    else if (words[0] === "proto" && words[1]) proto = protoOf(words[1]);
    else if (words[0] === "remote" && words[1]) remotes.push(words);
  }
  return remotes.map((w) => ({ host: w[1], port: w[2] ? Number(w[2]) : port, proto: w[3] ? protoOf(w[3]) : proto }));
}

// El filtro sólo engancha `tun*`: un túnel con otro nombre o de capa 2 (`dev tap0`, `dev htb`) quedaría sin la regla de
// salida por dispositivo. Sin línea `dev` no hay túnel que OpenVPN pueda crear: se rehúsa igual.
export function ovpnDevOk(text: string): boolean {
  const lines = text.split("\n").map((line) => line.replace(/[#;].*/, "").trim().split(/\s+/));
  const devs = lines.filter((w) => w[0] === "dev");
  return devs.length > 0 && devs.every((w) => /^tun\d*$/.test(w[1] ?? "")) && lines.every((w) => w[0] !== "dev-type" || w[1] === "tun");
}
