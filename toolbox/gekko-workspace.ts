// Spec 010 — workspace obligatorio al lanzar. Toda la lógica (nombres, objetivos, andamiaje, menú, argumentos de
// sesión tmux) vive aquí como funciones puras con E/S inyectada; abajo, un CLI mínimo que usa tools/pi-hitl.sh.
// Sin imports de Pi ni de typebox: lo importan shell-session.ts y el selftest.
import { execFileSync, spawnSync } from "node:child_process";
import { accessSync, closeSync, constants, existsSync, fchmodSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, readdirSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync, writeSync } from "node:fs";
import { lookup } from "node:dns/promises";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

export const WS_NONE = "none";

// ───────── nombre y confinamiento ─────────
export function validWorkspaceName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$/.test(name) && !name.includes("..") && name !== WS_NONE;
}

export function workspaceDir(root: string, name: string): string {
  return join(root, "engagements", name);
}

// Falla cerrado: si la ruta no se puede resolver (no existe, sin permiso) no está confinada.
export function confined(root: string, name: string, realpath: (p: string) => string): boolean {
  try {
    const base = realpath(join(root, "engagements"));
    return realpath(workspaceDir(root, name)).startsWith(base + sep);
  } catch {
    return false;
  }
}

// ───────── objetivos ─────────
export type Target = { ip: string; label?: string };
type Rejected = { token: string; reason: string };

const NAME_TOKEN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const IPV4_SHAPE = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/; // misma forma que acepta parseScopeLine del broker
// Spec 034: una línea de scope que es un FQDN exacto, en minúsculas; null si no lo es. Dos etiquetas o más, sólo letras,
// dígitos y guion (sin guion en los bordes), 253 caracteres como mucho y la última etiqueta no numérica (no es una IP).
// Regla única: la usan el lanzador (qué escribe), el guard (qué bloquea) y el paso de resolución (qué resuelve).
export function scopeName(line: string): string | null {
  const name = line.toLowerCase();
  if (name.length > 253 || !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(name)) return null;
  return /^\d+$/.test(name.slice(name.lastIndexOf(".") + 1)) ? null : name;
}
// Spec 052: wildcard de dominio `*.<fqdn>` en minúsculas, cuya base cumple `scopeName` (≥2 etiquetas, última no numérica,
// longitud total ≤253). No entra al filtro nftables ni a /etc/hosts ni abre IPv4 en decide().
export function scopeWildcard(line: string): string | null {
  const lower = line.toLowerCase();
  if (lower.length > 253 || !lower.startsWith("*.")) return null;
  const base = scopeName(lower.slice(2));
  return base === null ? null : `*.${base}`;
}
const NUMERIC_ONLY = /^[\d.\/]+$/; // sólo dígitos, puntos y barra: una IP mal escrita, nunca una etiqueta ni un nombre

// null = es IPv4/CIDR válido; si no, el motivo. Octetos 0–255 sin cero inicial, bits 0–32.
function ipv4Problem(token: string): string | null {
  const [addr, bits] = token.split("/");
  const octets = addr.split(".");
  if (octets.some((o) => o.length > 1 && o.startsWith("0"))) return "octeto con cero inicial";
  if (octets.some((o) => Number(o) > 255)) return "octeto mayor que 255";
  if (bits !== undefined && Number(bits) > 32) return "máscara CIDR mayor que 32";
  return null;
}

export function parseTargets(input: string): { targets: Target[]; names: string[]; rejected: Rejected[] } {
  const targets: Target[] = [];
  const names: string[] = [];
  const rejected: Rejected[] = [];
  let labelable = false; // el token anterior fue una IP/CIDR todavía sin etiqueta
  for (const part of input.split(/([\s,]+)/)) {
    if (part === "") continue;
    if (/^[\s,]+$/.test(part)) {
      if (part.includes(",")) labelable = false;
      continue;
    }
    if (IPV4_SHAPE.test(part)) {
      const problem = ipv4Problem(part);
      if (problem) { rejected.push({ token: part, reason: problem }); labelable = false; }
      else { targets.push({ ip: part }); labelable = true; }
    } else if (NUMERIC_ONLY.test(part)) {
      rejected.push({ token: part, reason: "parece una IP o un CIDR mal escrito" });
      labelable = false;
    } else if (part.includes(":")) {
      rejected.push({ token: part, reason: "puerto o IPv6 no soportado (sólo IPv4 o CIDR)" });
      labelable = false;
    } else if (part.includes("*")) {
      const wc = scopeWildcard(part);
      if (wc !== null) targets.push({ ip: wc });
      else rejected.push({ token: part, reason: "wildcard inválido (usa *.dominio.tld con al menos dos etiquetas)" });
      labelable = false;
    } else if (!NAME_TOKEN.test(part)) {
      rejected.push({ token: part, reason: "no es IPv4, CIDR ni un nombre válido" });
      labelable = false;
    } else if (labelable) {
      targets[targets.length - 1] = { ip: targets[targets.length - 1].ip, label: part };
      labelable = false;
    } else {
      names.push(part);
    }
  }
  return { targets, names, rejected };
}

export function scopeLine(t: Target): string {
  return t.label ? `${t.ip}  # ${t.label}` : t.ip;
}

export function scopeFileText(name: string, targets: Target[]): string {
  const header = `# ${name} — scope (allowlist). host | CIDR | host:port, uno por línea. '#' comenta.`;
  return [header, ...targets.map(scopeLine)].join("\n") + "\n";
}

function stripComment(line: string): string {
  return line.replace(/#.*/, "").trim();
}

export function scopeEntries(text: string): string[] {
  return text.split("\n").map(stripComment).filter((line) => line !== "");
}

export function replaceScopeText(oldText: string, targets: Target[], isoDate: string): string {
  const kept = oldText.replace(/\n+$/, "").split("\n").map((line) =>
    stripComment(line) === "" ? line : `# (reemplazado ${isoDate}) ${line}`);
  return [...kept, ...targets.map(scopeLine)].join("\n") + "\n";
}

// Spec 034: los pares IP–nombre de un scope.txt: líneas `IP  # etiqueta` con una IP suelta (no CIDR) y una etiqueta que es un
// FQDN exacto. Es lo único que llega a /etc/hosts del contenedor y lo que el guard bloquea por nombre en `bash`.
export function scopePairs(text: string): [string, string][] {
  const pairs: [string, string][] = [];
  for (const line of text.split("\n")) {
    const ip = stripComment(line), name = line.includes("#") ? scopeName(line.slice(line.indexOf("#") + 1).trim()) : null;
    if (name !== null && egressEntry(ip) === ip && !ip.includes("/") && !pairs.some((p) => p[0] === ip && p[1] === name)) pairs.push([ip, name]);
  }
  return pairs;
}

// Reescribe el bloque propio de /etc/hosts (líneas que terminan en la marca) y conserva el resto, que es del modelo (vhosts).
// El archivo es un montaje de Docker: se escribe sobre él, no se renombra. Los pares van como argumentos posicionales, nunca
// dentro del script, y sólo pasa lo que `egressEntry` y `scopeName` devuelven tal cual (la etiqueta la puede escribir el modelo).
const HOSTS_MARK = "# gekko-scope";
const HOSTS_SCRIPT = `keep=$(grep -v ' ${HOSTS_MARK}$' /etc/hosts); { printf '%s\\n' "$keep"; while [ $# -gt 1 ]; do printf '%s %s ${HOSTS_MARK}\\n' "$1" "$2"; shift 2; done; } > /etc/hosts`;
export function hostsUpdate(pairs: [string, string][]): string[] {
  for (const [ip, name] of pairs)
    if (egressEntry(ip) !== ip || ip.includes("/") || scopeName(name) !== name) throw new Error(`'${ip} ${name}' no es un par válido para /etc/hosts`);
  return ["sh", "-c", HOSTS_SCRIPT, "_", ...pairs.flatMap(([ip, name]) => [ip, name])];
}

// Las entradas vigentes de un scope.txt como objetivos; la etiqueta sólo si lo que sigue a '#' es un token que parseTargets aceptaría.
export function scopeTargets(text: string): Target[] {
  return text.split("\n").filter((line) => stripComment(line) !== "").map((line) => {
    const ip = stripComment(line);
    const wc = scopeWildcard(ip);
    if (wc !== null) return { ip: wc };
    const label = line.includes("#") ? line.slice(line.indexOf("#") + 1).trim() : "";
    return NAME_TOKEN.test(label) ? { ip, label } : { ip };
  });
}

export function draftText(name: string, targets: Target[]): string {
  const header = [
    `# ${name} — scope. Un objetivo por línea: IPv4, CIDR o *.dominio, con etiqueta opcional (10.0.0.5 web).`,
    "# Las líneas que empiezan con # se ignoran. Guarda y sal del editor para aplicar.",
  ];
  return [...header, ...targets.map((t) => (t.label ? `${t.ip} ${t.label}` : t.ip))].join("\n") + "\n";
}

// La coma une las líneas: una línea = un objetivo, y un nombre solo en su línea es un nombre por resolver, no la etiqueta de la IP de arriba.
export function parseDraft(text: string): ReturnType<typeof parseTargets> {
  return parseTargets(text.split("\n").map(stripComment).filter((line) => line !== "").join(","));
}

const pairKey = (t: Target): string => `${t.ip}\0${t.label ?? ""}`;

// Una línea vieja se conserva si su par IP+etiqueta sigue en `targets`; si no, queda comentada con fecha. Lo nuevo va al final, sin duplicados.
export function editScopeText(oldText: string, targets: Target[], isoDate: string): string {
  const wanted = new Set(targets.map(pairKey));
  const present = new Set<string>();
  const lines = oldText.replace(/\n+$/, "").split("\n").map((line) => {
    if (stripComment(line) === "") return line;
    const [entry] = scopeTargets(line);
    present.add(pairKey(entry));
    return wanted.has(pairKey(entry)) ? line : `# (reemplazado ${isoDate}) ${line}`;
  });
  const added = new Map(targets.filter((t) => !present.has(pairKey(t))).map((t) => [pairKey(t), t]));
  return [...lines, ...[...added.values()].map(scopeLine)].join("\n") + "\n";
}

// ───────── andamiaje (única fuente; el skill engagement-init llama al CLI `new`) ─────────
function notesText(name: string, ips: string): string {
  return `# ${name} — ${ips} — Notas de engagement

Modo VPN: <Full | Restricted>  (ver CLAUDE.md / toolbox/vpn-modes.md).
Workdir: \`engagements/${name}/\`.

## 0. Autorización (scope) — llenar ANTES de tocar el target
Regla efectiva = la más restrictiva (ver \`scope.md\`). Fuera de esto → parar y pedir.
- Activo(s):            <nombre/rol del sistema>
- IP / hostname:        <${ips} / fqdn>  (allowlist exacta, no "y relacionados")
- Puertos / protocolos: <p.ej. 80,443 tcp>
- Rutas / API en scope: <paths, endpoints; N/A si no aplica>
- Ventana temporal:     <YYYY-MM-DD HH:MM–HH:MM TZ>
- Origen permitido:     <IP/VPN desde la que se autoriza atacar>
- Cuentas autorizadas:  <usuarios/credenciales provistas; N/A>
- Técnicas EXCLUIDAS:   <brute-force salvo aprobación; DoS SIEMPRE prohibido; …>
- Límites de tasa:      <req/s, threads, lockout a respetar>

## 1. Recon
## 2. Vectores descartados (auditoría de negativos)
## 3. Foothold
## 4. Privesc
## 5. Lateral / AD
## 6. Loot / objetivo
## 7. Cleanup (revertir + documentar cada cambio en el target)
`;
}

function authorizationText(name: string): string {
  return `# ${name} — Autorización (llenar y confirmar ANTES de tocar el target)

Regla dura (\`rules/engagement-authorization.md\`): sin este archivo lleno + ventana
vigente, NO hay testing activo. Verbal/chat NO alcanza para un cliente real.

- Cliente (codename):     ${name}   (nombre real/PII fuera de todo path commiteado)
- Orden firmada (ref):    <doc/ID/fecha de la autorización escrita + firmante>
- Alcance (allowlist):    <IPs/hosts/URLs/puertos/cuentas exactos>
- Fuera de alcance:       <lo explícitamente vedado>
- Ventana de testing:     <YYYY-MM-DD HH:MM–HH:MM TZ>   (actuar solo dentro)
- Técnicas permitidas:    <…>   |  Vedadas: <brute-force salvo OK; DoS SIEMPRE no>
- Límites de tasa/lockout: <req/s, threads, umbral de lockout>
- Prod / notificación:    <acciones que requieren aviso previo al cliente>
- Contacto emergencia:    <nombre + canal para parar / incidentes>
- Retención/destrucción:  <qué se guarda, cuánto, y borrado seguro al cierre>
`;
}

function credsText(name: string): string {
  return `# ${name} — creds vault (procedencia obligatoria; NO se commitea)
| usuario | secreto | tipo | procedencia (cómo/dónde) | verificado |
|---|---|---|---|---|
`;
}

export function scaffoldPlan(name: string, targets: Target[]): { path: string; content: string | null }[] {
  const ips = targets.length > 0 ? targets.map((t) => t.ip).join(", ") : "IP por definir";
  return [
    { path: "scope.txt", content: scopeFileText(name, targets) },
    { path: "notes.md", content: notesText(name, ips) },
    { path: "AUTHORIZATION.md", content: authorizationText(name) },
    { path: "loot/creds.md", content: credsText(name) },
    { path: "scripts", content: null },
    { path: "canaries", content: null },
  ];
}

// Crea lo que falta y nunca toca un archivo existente ("wx" falla con EEXIST). Devuelve las rutas creadas.
export function applyScaffold(dir: string, plan: { path: string; content: string | null }[]): string[] {
  const created: string[] = [];
  for (const entry of plan) {
    const target = join(dir, entry.path);
    if (entry.content === null) {
      mkdirSync(target, { recursive: true });
      continue;
    }
    mkdirSync(dirname(target), { recursive: true });
    try {
      writeFileSync(target, entry.content, { flag: "wx" });
      created.push(entry.path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
  }
  return created;
}

// ───────── modo de ejecución (spec 013): dónde nacen las shells del modelo ─────────
export type ExecMode = "os" | "toolbox";
export const EXEC_FILE = "exec"; // engagements/<ws>/exec: una palabra; sin archivo = os

export function parseExecMode(text: string | null): ExecMode | null {
  if (text === null) return "os";
  const word = text.trim();
  return word === "os" || word === "toolbox" ? word : null;
}

// Guarda el modo EN EL LUGAR: el contenedor monta `exec` por inodo (REQ-TBX-007), un renombre lo dejaría viendo el viejo.
// Sin seguir enlaces: O_EXCL al crear, O_NOFOLLOW al abrir uno existente (una FIFO sin lector da ENXIO, no bloquea).
export function writeExecMode(dir: string, mode: ExecMode): void {
  if (mode !== "os" && mode !== "toolbox") throw new Error(`modo inválido '${String(mode)}': debe ser 'os' o 'toolbox'`);
  const path = join(dir, EXEC_FILE);
  const text = mode + "\n";
  let fd: number;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o644);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    try {
      fd = openSync(path, constants.O_WRONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (e2) {
      const code = (e2 as NodeJS.ErrnoException).code;
      if (code === "ELOOP" || code === "ENXIO") throw new Error(`'${path}' no es un archivo regular: no se escribe el modo`);
      throw e2;
    }
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error(`'${path}' no es un archivo regular: no se escribe el modo`);
    writeSync(fd, text, 0);
    ftruncateSync(fd, text.length);
  } finally {
    closeSync(fd);
  }
}

export function tmuxCommand(mode: ExecMode, container: string | undefined, args: string[]): { file: string; args: string[] } {
  if (mode === "os") return { file: "tmux", args };
  if (!container) throw new Error("modo toolbox sin nombre de contenedor: no se invoca tmux");
  return { file: "docker", args: ["exec", container, "tmux", ...args] };
}

// Excepción dentro de una regla de seguridad (el guard deja pasar un `bash` que nombra un host del scope sólo si es
// esto): lista blanca estricta, nada de metacaracteres de shell. `.` no cruza saltos de línea; además se rechazan.
export function ledgerCliOnly(command: string, root: string): boolean {
  if (/[;&|$`<>\\\x00-\x1f\x7f]/.test(command)) return false;
  const escapedRoot = root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^(?:python3 )?(?:\\./|${escapedRoot}/)?\\.claude/tools/findings\\.py (?:add|set|list|render)(?: .*)?$`).test(command);
}

// ───────── contenedor del workspace ─────────
const OVPN_DEST = "/vpn/target.ovpn";

export function toolboxName(ws: string): string {
  return "gekko-tb-" + ws;
}

// Dentro del workspace (escritura) el contenedor ve tres archivos que deciden modo, scope y autorización en SOLO LECTURA,
// sobre sí mismos, y el almacén de sesiones de Pi enmascarado por un tmpfs vacío.
export const SESSIONS_DIR = ".pi-sessions";
export const GUARDED_FILES = ["exec", "scope.txt", "AUTHORIZATION.md"] as const;
const SESSIONS_TMPFS_OPTIONS = "tmpfs-size=1048576,tmpfs-mode=0700"; // --mount (no --tmpfs): sólo así docker inspect lo lista en Mounts

function guardedFiles(authorization: boolean): string[] {
  return GUARDED_FILES.filter((file) => authorization || file !== "AUTHORIZATION.md");
}

// Spec 030: el contenedor del modelo NO lleva NET_ADMIN ni /dev/net/tun ni el .ovpn, y no tiene red propia: se une a la
// del lateral `net` (su ID), que es quien carga el filtro de salida y corre la VPN.
export function toolboxRunArgs(o: { name: string; image: string; root: string; wsDir: string; net: string; authorization?: boolean }): string[] {
  const tools = `${o.root}/.claude/tools`;
  for (const path of [o.wsDir, tools]) {
    if (path.includes(":")) throw new Error(`la ruta '${path}' contiene ':' y no se puede montar`);
  }
  if (o.wsDir.includes(",")) throw new Error(`la ruta '${o.wsDir}' contiene ',' y no se puede montar (--mount)`);
  return ["run", "-d", "--init", "--name", o.name, "--network", `container:${o.net}`, "--cap-drop=MKNOD",
    "-v", `${o.wsDir}:${o.wsDir}`,
    ...guardedFiles(o.authorization === true).flatMap((file) => ["-v", `${o.wsDir}/${file}:${o.wsDir}/${file}:ro`]),
    "--mount", `type=tmpfs,destination=${o.wsDir}/${SESSIONS_DIR},${SESSIONS_TMPFS_OPTIONS}`,
    "-v", `${tools}:${tools}:ro`,
    "-w", o.wsDir, o.image, "sleep", "infinity"];
}

// ───────── salida filtrada (spec 030) ─────────
// El lateral gekko-net-<ws> es el dueño de la red del workspace: bridge propio, NET_ADMIN, el filtro nftables y la VPN.
// No monta nada del workspace y el modelo no tiene shells en él.
export function netName(ws: string): string {
  return "gekko-net-" + ws;
}

// ───────── parsers de `ip -4 -json` ─────────
// Gekko-Lite no guarda registro de red (spec 039 bloque 2): estos parsers sólo alimentan las IPs propias del contenedor
// (REQ-SCP-005, gekko-guard.ts) y los indicadores del panel.
export type IpAddr = { dev: string | null; ip: number; prefix: number | null; brd: number | null };
export type IpRoute = { dst: number; prefix: number; via: number | null; dev: string };
const DEV_RE = /^[A-Za-z0-9_.-]{1,15}$/;

// La misma lectura de una IPv4 que `ipToInt` del guard (REQ-SCP-005 no cambia al usar este parser).
function ipv4Int(text: unknown): number | null {
  const m = typeof text === "string" ? /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text) : null;
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  return o.some((x) => x > 255) ? null : ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
}
const smallInt = (v: unknown, max: number): number | null => (typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max ? v : null);

// EL parser de `ip -4 -json addr` (también lo usa parseContainerIps del guard): cada addr_info `inet` con `local` IPv4.
// null ante JSON inválido o que no es una lista; un campo que no valida queda null (dev, prefijo, broadcast), nunca adivinado.
export function parseIpAddr(json: string): IpAddr[] | null {
  let data: unknown;
  try { data = JSON.parse(json); } catch { return null; }
  if (!Array.isArray(data)) return null;
  const out: IpAddr[] = [];
  for (const iface of data) {
    const info = (iface as { addr_info?: unknown } | null)?.addr_info;
    if (!Array.isArray(info)) continue;
    const name = (iface as { ifname?: unknown }).ifname;
    const dev = typeof name === "string" && DEV_RE.test(name) ? name : null;
    for (const a of info) {
      const rec = a as { family?: unknown; local?: unknown; prefixlen?: unknown; broadcast?: unknown } | null;
      const ip = rec?.family === "inet" ? ipv4Int(rec.local) : null;
      if (ip !== null) out.push({ dev, ip, prefix: smallInt(rec!.prefixlen, 32), brd: ipv4Int(rec!.broadcast) });
    }
  }
  return out;
}

// EL parser de `ip -4 -json route`: `dst` es `default`, una IPv4 o un CIDR; `gateway` opcional; `dev` obligatorio. Lo demás se descarta.
export function parseIpRoute(json: string): IpRoute[] | null {
  let data: unknown;
  try { data = JSON.parse(json); } catch { return null; }
  if (!Array.isArray(data)) return null;
  const out: IpRoute[] = [];
  for (const r of data) {
    const rec = r as { dst?: unknown; gateway?: unknown; dev?: unknown } | null;
    if (typeof rec?.dev !== "string" || !DEV_RE.test(rec.dev) || typeof rec.dst !== "string") continue;
    const [addr, bits, extra] = rec.dst === "default" ? ["0.0.0.0", "0"] : rec.dst.split("/");
    const dst = ipv4Int(addr), prefix = bits === undefined ? 32 : /^\d{1,2}$/.test(bits) ? smallInt(Number(bits), 32) : null;
    const via = rec.gateway === undefined ? null : ipv4Int(rec.gateway);
    if (dst === null || prefix === null || extra !== undefined || (rec.gateway !== undefined && via === null)) continue;
    out.push({ dst, prefix, via, dev: rec.dev });
  }
  return out;
}

export function netRunArgs(o: { name: string; image: string; ovpn?: string }): string[] {
  if (o.ovpn?.includes(":")) throw new Error(`la ruta '${o.ovpn}' contiene ':' y no se puede montar`);
  return ["run", "-d", "--init", "--name", o.name, "--cap-add=NET_ADMIN", "--cap-drop=MKNOD", "--device=/dev/net/tun",
    ...(o.ovpn ? ["-v", `${o.ovpn}:${OVPN_DEST}:ro`] : []),
    o.image, "sleep", "infinity"];
}

// Una línea de scope.txt → elemento del filtro (IPv4 o CIDR, con la dirección de red), o null si no lo es. Acepta y
// rechaza lo mismo que `parseScopeLine` del guard (el gate compara las dos reglas).
export function egressEntry(line: string): string | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(line);
  if (!m) return null;
  const octets = m.slice(1, 5).map(Number), bits = m[5] === undefined ? 32 : Number(m[5]);
  if (octets.some((o) => o > 255) || bits > 32) return null;
  const ip = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const net = bits === 0 ? 0 : (ip & ((0xffffffff << (32 - bits)) >>> 0)) >>> 0;
  return [net >>> 24, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join(".") + (bits === 32 ? "" : `/${bits}`);
}

// Líneas de scope.txt → entradas del filtro. Lo que no es IPv4/CIDR se ignora, igual que en el guard.
export function egressEntries(lines: string[]): string[] {
  return lines.map((line) => egressEntry(line.trim())).filter((entry): entry is string => entry !== null);
}

export type VpnRemote = { ip: string; port: number; proto: "udp" | "tcp"; host?: string }; // `host`: el nombre del .ovpn que resolvió a `ip`

// Los elementos van a un texto que nft interpreta: sólo pasa lo que `egressEntry` devuelve tal cual.
function scopeElements(entries: string[]): string {
  for (const entry of entries) if (egressEntry(entry) !== entry) throw new Error(`'${entry}' no es una entrada de scope válida para el filtro`);
  return entries.join(", ");
}

// El filtro entero, en una línea (argumento de `nft`): todo negado salvo loopback y el conjunto `scope`. IPv6 queda negado
// por la política (tabla inet). Con VPN el scope sólo se acepta por el túnel, y además el servidor de la VPN por eth0.
// Spec 052: con `mode === "internet"` (incompatible con VPN) se permite salida pública por eth* (!= @private) y respuestas
// `established,related` en entrada; en `mode === "scope"` (por defecto) el texto es byte a byte idéntico al de la 030.
export function egressRules(entries: string[], remotes: VpnRemote[] | null = null, mode: EgressMode = "scope"): string {
  if (mode !== "scope" && mode !== "internet") throw new Error(`modo de salida inválido '${String(mode)}' para el filtro`);
  if (mode === "internet" && remotes !== null) throw new Error("salida 'internet' no se puede combinar con VPN");
  const elements = scopeElements(entries);
  for (const r of remotes ?? []) {
    if (egressEntry(r.ip) !== r.ip || r.ip.includes("/") || !Number.isInteger(r.port) || r.port < 1 || r.port > 65535 || (r.proto !== "udp" && r.proto !== "tcp")) throw new Error("servidor de VPN inválido para el filtro");
  }
  const out = remotes ? 'oifname "tun*" ' : "", inn = remotes ? 'iifname "tun*" ' : "";
  const vpnOut = (remotes ?? []).map((r) => ` oifname "eth0" ip daddr ${r.ip} ${r.proto} dport ${r.port} accept;`).join("");
  const vpnIn = (remotes ?? []).map((r) => ` iifname "eth0" ip saddr ${r.ip} ${r.proto} sport ${r.port} accept;`).join("");
  const privSet = mode === "internet" ? ` set private { type ipv4_addr; flags interval; auto-merge; elements = { ${PRIVATE_IPV4_CIDRS.join(", ")} }; };` : "";
  const inetOut = mode === "internet" ? ' oifname "eth*" ip daddr != @private accept;' : "";
  const inetIn = mode === "internet" ? ' iifname "eth*" meta nfproto ipv4 ct state established,related accept;' : "";
  return `flush ruleset; table inet gekko { set scope { type ipv4_addr; flags interval; auto-merge;${elements ? ` elements = { ${elements} };` : ""} };${privSet}`
    + ` chain c_out { type filter hook output priority 0; policy drop; oifname "lo" accept; ${out}ip daddr @scope accept;${vpnOut}${inetOut} };`
    + ` chain c_in { type filter hook input priority 0; policy drop; iifname "lo" accept; ${inn}ip saddr @scope accept;${vpnIn}${inetIn} };`
    + ` chain c_fwd { type filter hook forward priority 0; policy drop; }; }`
    // Un socket AF_PACKET (el modelo conserva NET_RAW) entrega la trama al dispositivo sin pasar por `output`: la misma
    // regla va en el gancho de salida de cada interfaz. `tun*` se engancha solo cuando OpenVPN crea el túnel.
    + `; table netdev gekko { set scope { type ipv4_addr; flags interval; auto-merge;${elements ? ` elements = { ${elements} };` : ""} };${privSet}`
    + ` chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority 0; policy drop; oifname "eth*" ether type arp accept; ${out}ip daddr @scope accept;${vpnOut}${inetOut} }; }`;
}

// Cambio de scope con el filtro ya cargado: reemplaza el conjunto en una sola transacción, sin tocar las cadenas ni la VPN.
export function egressScopeUpdate(entries: string[]): string {
  const elements = scopeElements(entries);
  return ["inet", "netdev"].map((f) => `flush set ${f} gekko scope;${elements ? ` add element ${f} gekko scope { ${elements} };` : ""}`).join(" ");
}

// ───────── salida a internet opcional (spec 052) ─────────
// Persistencia por workspace bajo <raíz>/.gekko-state/egress/<ws> (fuera del workspace montado en el contenedor),
// default fail-closed ("scope"), validación de DNS público y rangos IPv4 privados/locales negados en modo "internet".
export type EgressMode = "scope" | "internet";

export function parseEgressMode(text: string | null): EgressMode | null {
  if (text === null) return "scope";
  const word = text.trim();
  return word === "scope" || word === "internet" ? word : null;
}

export function egressModePath(root: string, ws: string): string {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  return join(root, ".gekko-state", "egress", ws);
}

function checkStateSubdir(root: string, sub: "egress" | "ovpn" | "telegram" | null, create: boolean): void {
  const uid = process.getuid?.();
  const stateDir = join(root, ".gekko-state");
  const dirs = sub === null ? [stateDir] : [stateDir, join(stateDir, sub)];
  for (const dir of dirs) {
    if (create) {
      try { lstatSync(dir); }
      catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
        mkdirSync(dir, { mode: 0o700 });
      }
    }
    let fd: number;
    try { fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
    catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (!create && code === "ENOENT") return;
      throw new CliError(`'${dir}' debe ser un directorio real (no un enlace simbólico)`);
    }
    try {
      const st = fstatSync(fd);
      if (!st.isDirectory()) throw new CliError(`'${dir}' debe ser un directorio real (no un enlace simbólico)`);
      if (uid !== undefined && st.uid !== uid) throw new CliError(`'${dir}' no pertenece al usuario del operador`);
      if (create) fchmodSync(fd, 0o700);
    } finally { closeSync(fd); }
  }
}

function writePrivateRegularFile(path: string, text: string, label: string): void {
  let fd: number;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    try {
      fd = openSync(path, constants.O_WRONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (e2) {
      const code = (e2 as NodeJS.ErrnoException).code;
      if (code === "ELOOP" || code === "ENXIO") throw new Error(`'${path}' no es un archivo regular: no se escribe ${label}`);
      throw e2;
    }
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error(`'${path}' no es un archivo regular: no se escribe ${label}`);
    fchmodSync(fd, 0o600);
    writeSync(fd, text, 0);
    ftruncateSync(fd, text.length);
  } finally {
    closeSync(fd);
  }
}

const EGRESS_FILE_MAX_BYTES = 64;
// Fail-closed: un enlace simbólico, una FIFO, tamaño excesivo o un contenido distinto de scope/internet lanza error.
export function readEgressMode(root: string, ws: string): EgressMode {
  const path = egressModePath(root, ws);
  checkStateSubdir(root, "egress", false);
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return "scope";
    if (code === "ELOOP") throw new CliError(`'${path}' es un enlace simbólico: debe ser un archivo regular`);
    throw e;
  }
  let text: string;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CliError(`'${path}' no es un archivo regular`);
    if (st.size > EGRESS_FILE_MAX_BYTES) throw new CliError(`'${path}' excede el tamaño máximo permitido (${EGRESS_FILE_MAX_BYTES} B)`);
    text = readFileSync(fd, "utf-8");
  } finally { closeSync(fd); }
  const mode = parseEgressMode(text);
  if (mode === null) throw new CliError(`el archivo '${path}' no se entiende: debe contener 'scope' o 'internet'`);
  return mode;
}

// Guarda el modo en <raíz>/.gekko-state/egress/<ws> (0700/0600), sin seguir enlaces y sólo sobre archivo regular.
export function writeEgressMode(root: string, ws: string, mode: EgressMode): void {
  if (mode !== "scope" && mode !== "internet") throw new Error(`modo de salida inválido '${String(mode)}': debe ser 'scope' o 'internet'`);
  const path = egressModePath(root, ws);
  checkStateSubdir(root, "egress", true);
  writePrivateRegularFile(path, mode + "\n", "el modo de salida");
}

// ───────── activación Telegram por workspace (spec 085) ─────────
// La TUI y el emisor comparten esta resolución: una raíz relativa se interpreta
// desde el directorio del lanzador y siempre se vuelve canónica antes de tocar flags.
export function canonicalWorkspaceRoot(value: unknown): string | undefined {
  if (typeof value !== "string" || value.trim() === "") return;
  try {
    const root = realpathSync(resolve(value));
    return lstatSync(root).isDirectory() ? root : undefined;
  } catch { return; }
}
export function telegramEnabledPath(root: string, ws: string): string {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  return join(root, ".gekko-state", "telegram", ws);
}

function telegramStateIsPrivate(root: string): boolean {
  const uid = process.getuid?.();
  for (const dir of [join(root, ".gekko-state"), join(root, ".gekko-state", "telegram")]) {
    let fd: number;
    try { fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
    catch { return false; }
    try {
      const st = fstatSync(fd);
      if (!st.isDirectory() || (uid !== undefined && st.uid !== uid) || (st.mode & 0o777) !== 0o700) return false;
    } finally { closeSync(fd); }
  }
  return true;
}

// Ausente o inseguro equivale a apagado: el emisor no abre el socket para un workspace no habilitado.
function readTelegramFlag(root: string, ws: string): "on\n" | "off\n" | undefined {
  try {
    const path = telegramEnabledPath(root, ws);
    if (!telegramStateIsPrivate(root)) return;
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || (process.getuid?.() !== undefined && st.uid !== process.getuid!()) ||
        (st.mode & 0o777) !== 0o600 || st.size > 64) return;
      const value = readFileSync(fd, "utf-8");
      return value === "on\n" || value === "off\n" ? value : undefined;
    } finally { closeSync(fd); }
  } catch { return; }
}
export function readTelegramEnabled(root: string, ws: string): boolean {
  return readTelegramFlag(root, ws) === "on\n";
}

function fsyncTelegramDirectory(path: string): void {
  const fd = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

// Escribe el flag privado por renombre atómico; nunca sustituye un destino existente que no sea archivo regular.
export function writeTelegramEnabled(root: string, ws: string, enabled: boolean, readBack: (root: string, ws: string) => "on\n" | "off\n" | undefined = readTelegramFlag,
  rename: (oldPath: string, newPath: string) => void = renameSync, fsyncDirectory: (path: string) => void = fsyncTelegramDirectory): void {
  if (typeof enabled !== "boolean") throw new Error(`activación Telegram inválida '${String(enabled)}'`);
  const path = telegramEnabledPath(root, ws);
  checkStateSubdir(root, "telegram", true);
  try {
    const target = lstatSync(path);
    if (!target.isFile()) throw new Error(`'${path}' no es un archivo regular: no se escribe la activación Telegram`);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== "ENOENT") throw e;
  }
  const tmp = `${path}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  try {
    const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { fchmodSync(fd, 0o600); writeSync(fd, enabled ? "on\n" : "off\n"); fsyncSync(fd); }
    finally { closeSync(fd); }
    rename(tmp, path);
    fsyncDirectory(dirname(path));
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* preserve the original write error */ }
    throw e;
  }
  if (readBack(root, ws) !== (enabled ? "on\n" : "off\n")) throw new Error(`no se pudo verificar la activación Telegram en '${path}'`);
}

// ───────── red por workspace: VPN (.ovpn) bajo .gekko-state/ovpn/<ws> (spec 053) ─────────
export type WorkspaceNetwork = { kind: "scope" } | { kind: "internet" } | { kind: "vpn"; ovpn: string };
const OVPN_PATH_MAX_BYTES = 4096;
const OVPN_FILE_MAX_BYTES = 256 * 1024;

export function ovpnModePath(root: string, ws: string): string {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  return join(root, ".gekko-state", "ovpn", ws);
}

export function lastOvpnPath(root: string): string {
  return join(root, ".gekko-state", "last-ovpn");
}

function realOrResolved(p: string): string {
  try { return realpathSync(p); } catch {
    try { return join(realpathSync(dirname(p)), basename(p)); } catch { return resolve(p); }
  }
}

// Valida una ruta .ovpn para guardarla en un workspace: absoluta, regular (no enlace simbólico), fuera de engagements/<ws>,
// tamaño acotado, `dev tun*` y al menos un `remote`. No resuelve DNS (sirve offline al crear/editar).
export function validateOvpnPath(wsDir: string, rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) throw new CliError("la ruta al .ovpn está vacía");
  if (/[\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes(":")) throw new CliError(`ruta .ovpn inválida '${trimmed.replace(/[\x00-\x1f\x7f]/g, "?")}': no puede contener caracteres de control ni ':'`);
  if (!isAbsolute(trimmed)) throw new CliError(`la ruta al .ovpn '${trimmed}' debe ser absoluta`);
  let fd: number;
  try { fd = openSync(trimmed, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") throw new CliError(`el archivo .ovpn '${trimmed}' no existe`);
    if (code === "ELOOP") throw new CliError(`'${trimmed}' es un enlace simbólico: indica la ruta real del archivo .ovpn`);
    throw new CliError(`no se pudo abrir '${trimmed}': ${(e as Error).message}`);
  }
  let text: string;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CliError(`'${trimmed}' no es un archivo regular`);
    if (st.size > OVPN_FILE_MAX_BYTES) throw new CliError(`'${trimmed}' excede el tamaño máximo permitido (${OVPN_FILE_MAX_BYTES} B)`);
    text = readFileSync(fd, "utf-8");
  } finally { closeSync(fd); }
  const realOvpn = realOrResolved(trimmed), realWs = realOrResolved(wsDir);
  if ((realOvpn + sep).startsWith(realWs + sep)) throw new CliError(`'${trimmed}' está dentro del workspace, que el modelo puede escribir: muévelo fuera`);
  if (!ovpnDevOk(text)) throw new CliError(`'${trimmed}' no usa 'dev tun' (el filtro sólo engancha túneles tun*)`);
  if (parseOvpnRemotes(text).length === 0) throw new CliError(`'${trimmed}' no tiene ninguna línea 'remote'`);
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
  if (net.kind === "internet") return "internet (LAN bloq.)";
  if (net.kind === "vpn") return `VPN (${basename(net.ovpn)})`;
  return "sólo scope";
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

function ovpnConflictsCommand(ws: string | undefined): string {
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

// Rangos IPv4 privados/locales/especiales negados también en modo `internet` (salvo los que estén en scope.txt).
// RFC 5737 queda fuera para las pruebas locales de toolbox-test.sh sin depender de internet externo.
export const PRIVATE_IPV4_CIDRS = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
  "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24",
  "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
] as const;

export const DEFAULT_PUBLIC_DNS = ["1.1.1.1", "9.9.9.9"] as const;

const PRIVATE_IPV4_RANGES: readonly [number, number][] = PRIVATE_IPV4_CIDRS.map((cidr) => {
  const [addr, bitsStr] = cidr.split("/");
  const bits = Number(bitsStr);
  const net = ipv4Int(addr)!;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return [(net & mask) >>> 0, ((net & mask) | (~mask >>> 0)) >>> 0];
});

export function isPublicIpv4(ip: string): boolean {
  if (egressEntry(ip) !== ip || ip.includes("/")) return false;
  const n = ipv4Int(ip);
  if (n === null) return false;
  return !PRIVATE_IPV4_RANGES.some(([lo, hi]) => n >= lo && n <= hi);
}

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

// Parser estructural de `nft list ruleset`: separa tablas (`inet gekko`, `netdev gekko`), sets (`scope`, `private`) y
// cadenas (`c_out`, `c_in`, `c_fwd`, `c_egress`), verificando sus elementos y reglas `accept` POR CADENA Y POR TABLA.
const EXPECTED_PRIVATE_LISTED = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
  "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24",
  "192.168.0.0/16", "198.18.0.0/15",
] as const;
const INET_OUT_ACCEPT = 'oifname "eth*" ip daddr != @private accept';
const INET_IN_ACCEPT = 'iifname "eth*" meta nfproto ipv4 ct state established,related accept';
const VPN_OUT_REMOTE_RE = /^oifname "eth0" ip daddr (?:\d{1,3}\.){3}\d{1,3} (?:udp|tcp) dport \d{1,5} accept$/;
const VPN_IN_REMOTE_RE = /^iifname "eth0" ip saddr (?:\d{1,3}\.){3}\d{1,3} (?:udp|tcp) sport \d{1,5} accept$/;

type ParsedNftTable = { sets: Map<string, string[]>; chains: Map<string, string[]> };
function parseNftRuleset(out: string): Map<string, ParsedNftTable> | null {
  const tables = new Map<string, ParsedNftTable>();
  let curTable: ParsedNftTable | null = null;
  let curBlock: { kind: "set" | "chain"; lines: string[]; depth: number } | null = null;
  let tableDepth = 0;
  for (const raw of out.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (curTable === null) {
      const tm = /^table (inet|netdev) ([A-Za-z0-9_-]+) \{$/.exec(line);
      if (!tm) return null;
      const key = `${tm[1]} ${tm[2]}`;
      if (tables.has(key)) return null;
      curTable = { sets: new Map(), chains: new Map() };
      tables.set(key, curTable);
      tableDepth = 1;
      continue;
    }
    const opens = (line.match(/\{/g) ?? []).length;
    const closes = (line.match(/\}/g) ?? []).length;
    if (curBlock === null) {
      if (line === "}") { tableDepth -= 1; if (tableDepth === 0) curTable = null; continue; }
      const bm = /^(set|chain) ([A-Za-z0-9_-]+) \{(.*)$/.exec(line);
      if (!bm) return null;
      const kind = bm[1] as "set" | "chain", name = bm[2];
      const map = kind === "set" ? curTable.sets : curTable.chains;
      if (map.has(name)) return null;
      const lines: string[] = [];
      const rest = bm[3].replace(/\}\s*$/, "").trim();
      if (rest) lines.push(rest);
      const depth = opens - closes;
      map.set(name, lines);
      if (depth > 0) curBlock = { kind, lines, depth };
      continue;
    }
    const nextDepth = curBlock.depth + opens - closes;
    if (nextDepth < 0) return null;
    if (nextDepth === 0) {
      const rest = line.replace(/\}\s*$/, "").trim();
      if (rest) curBlock.lines.push(rest);
      curBlock = null;
    } else {
      curBlock.lines.push(line);
      curBlock.depth = nextDepth;
    }
  }
  return curTable === null && curBlock === null ? tables : null;
}

function privateSetComplete(lines: string[] | undefined): boolean {
  if (!lines) return false;
  const text = lines.join(" ");
  if (!/\btype ipv4_addr\b/.test(text) || !/\bflags interval\b/.test(text)) return false;
  const em = /\belements\s*=\s*\{([^}]*)\}/.exec(text);
  if (!em) return false;
  const items = new Set(em[1].split(",").map((s) => s.trim()).filter(Boolean));
  if (!EXPECTED_PRIVATE_LISTED.every((cidr) => items.has(cidr))) return false;
  return items.has("224.0.0.0/3") || (items.has("224.0.0.0/4") && items.has("240.0.0.0/4"));
}

function validateNftRuleset(out: string, vpnActive: boolean, mode: EgressMode, requireVpnRules: boolean): boolean {
  if (mode !== "scope" && mode !== "internet") return false;
  if (mode === "internet" && vpnActive) return false;
  if (/\b(?:policy accept|jump|goto)\b/.test(out)) return false;
  const tables = parseNftRuleset(out);
  if (!tables || tables.size !== 2) return false;
  const inet = tables.get("inet gekko"), netdev = tables.get("netdev gekko");
  if (!inet || !netdev) return false;
  const cOut = inet.chains.get("c_out"), cIn = inet.chains.get("c_in"), cFwd = inet.chains.get("c_fwd"), cEg = netdev.chains.get("c_egress");
  if (!cOut || !cIn || !cFwd || !cEg || inet.chains.size !== 3 || netdev.chains.size !== 1) return false;
  if (!cOut.some((l) => /hook output priority [^;]+; policy drop;/.test(l))) return false;
  if (!cIn.some((l) => /hook input priority [^;]+; policy drop;/.test(l))) return false;
  if (!cFwd.some((l) => /hook forward priority [^;]+; policy drop;/.test(l))) return false;
  if (!cEg.some((l) => /hook egress devices = \{ "eth\*", "tun\*" \} priority [^;]+; policy drop;/.test(l))) return false;
  // Ninguna regla accept en c_fwd; cada cadena acepta sólo su lista blanca estricta.
  const acceptsOf = (lines: string[]) => lines.filter((l) => /\baccept\b/.test(l));
  const outAcc = acceptsOf(cOut), inAcc = acceptsOf(cIn), fwdAcc = acceptsOf(cFwd), egAcc = acceptsOf(cEg);
  if (fwdAcc.length > 0) return false;
  const okOut = (l: string) => l === 'oifname "lo" accept'
    || (!vpnActive && l === "ip daddr @scope accept")
    || (!vpnActive && mode === "internet" && l === INET_OUT_ACCEPT)
    || (vpnActive && (l === 'oifname "tun*" ip daddr @scope accept' || VPN_OUT_REMOTE_RE.test(l)));
  const okIn = (l: string) => l === 'iifname "lo" accept'
    || (!vpnActive && l === "ip saddr @scope accept")
    || (!vpnActive && mode === "internet" && l === INET_IN_ACCEPT)
    || (vpnActive && (l === 'iifname "tun*" ip saddr @scope accept' || VPN_IN_REMOTE_RE.test(l)));
  const okEg = (l: string) => l === 'oifname "eth*" ether type arp accept'
    || (!vpnActive && l === "ip daddr @scope accept")
    || (!vpnActive && mode === "internet" && l === INET_OUT_ACCEPT)
    || (vpnActive && (l === 'oifname "tun*" ip daddr @scope accept' || VPN_OUT_REMOTE_RE.test(l)));
  if (!outAcc.every(okOut) || !inAcc.every(okIn) || !egAcc.every(okEg)) return false;
  if (requireVpnRules && vpnActive && (!outAcc.includes('oifname "tun*" ip daddr @scope accept') || !inAcc.includes('iifname "tun*" ip saddr @scope accept'))) return false;
  if (mode === "scope") return !inet.sets.has("private") && !netdev.sets.has("private");
  // En modo internet: AMBAS tablas tienen set private completo y cada cadena tiene su regla exacta.
  return privateSetComplete(inet.sets.get("private")) && privateSetComplete(netdev.sets.get("private"))
    && outAcc.includes(INET_OUT_ACCEPT) && egAcc.includes(INET_OUT_ACCEPT) && inAcc.includes(INET_IN_ACCEPT);
}

// Relectura de `nft list ruleset` usada por ensureToolbox y changeEgressMode.
export function egressRulesetOk(listedOut: string, mode: EgressMode = "scope", vpnActive = false): boolean {
  return validateNftRuleset(listedOut, vpnActive, mode, false);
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

export function toolboxPlan(state: "absent" | "stopped" | "running", mountsOk: boolean): "run" | "start" | "reuse" | "refuse" {
  if (state === "absent") return "run";
  if (!mountsOk) return "refuse";
  return state === "stopped" ? "start" : "reuse";
}

type InspectEntry = {
  Id?: string; Image?: string; NetworkSettings?: { Networks?: Record<string, unknown> };
  Config?: { Cmd?: string[] | null; Entrypoint?: string[] | null; User?: string };
  HostConfig?: {
    NetworkMode?: string; Privileged?: boolean; Init?: boolean; CapAdd?: string[]; CapDrop?: string[] | null; PidMode?: string; IpcMode?: string; UsernsMode?: string;
    Devices?: { PathOnHost: string; PathInContainer: string; CgroupPermissions: string }[]; SecurityOpt?: string[] | null; DeviceCgroupRules?: string[] | null;
    PortBindings?: Record<string, unknown> | null; PublishAllPorts?: boolean; ExtraHosts?: string[] | null; Dns?: string[] | null;
    DeviceRequests?: unknown[] | null; RestartPolicy?: { Name?: string };
  };
  State?: { Running?: boolean };
  Mounts?: { Type?: string; Source?: string; Destination?: string; RW?: boolean; Propagation?: string }[];
};
type ImageDefaults = { id: string; entrypoint: string[] | null; user: string };

function parseInspect(json: string): InspectEntry | null {
  try {
    const parsed = JSON.parse(json);
    return Array.isArray(parsed) && parsed.length === 1 && typeof parsed[0] === "object" && parsed[0] !== null ? parsed[0] : null;
  } catch {
    return null;
  }
}

// Montajes exactos: workspace (rw); exec, scope.txt y —si existe— AUTHORIZATION.md (ro) sobre sí mismos; el tmpfs que
// enmascara .pi-sessions; .claude/tools (ro) en sus mismas rutas; nada más (el .ovpn vive en el lateral, spec 030).
export function toolboxMountsOk(inspectJson: string, root: string, wsDir: string, authorization = false): boolean {
  const mounts = parseInspect(inspectJson)?.Mounts;
  if (!Array.isArray(mounts)) return false;
  const tools = `${root}/.claude/tools`;
  const rest = mounts.map((m) => `${m.Type}|${m.Source}|${m.Destination}|${m.RW}`).sort();
  const expected = [`bind|${wsDir}|${wsDir}|true`, `bind|${tools}|${tools}|false`, `tmpfs||${wsDir}/${SESSIONS_DIR}|true`,
    ...guardedFiles(authorization).map((file) => `bind|${wsDir}/${file}|${wsDir}/${file}|false`)].sort();
  return same(rest, expected);
}

const sameJson = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

// Lo común a los dos contenedores del workspace; red, capacidades de más y dispositivos los decide cada uno.
function baseIsolationOk(entry: InspectEntry, image: ImageDefaults): boolean {
  const h = entry.HostConfig;
  return entry.Image === image.id && image.id.startsWith("sha256:") && !!h
    && !(h.DeviceCgroupRules?.length) && h.Privileged === false && h.Init === true
    && same((h.CapDrop ?? []).map((cap) => cap.replace(/^CAP_/, "")), ["MKNOD"]) // sin MKNOD el root del contenedor no planta un dispositivo que el host abra
    && h.PidMode === "" && h.IpcMode === "private" && h.UsernsMode === "" && !(h.SecurityOpt?.length)
    && Object.keys(h.PortBindings ?? {}).length === 0 && h.PublishAllPorts === false
    && !(h.ExtraHosts?.length) && !(h.Dns?.length) && !(h.DeviceRequests?.length) && ["", "no"].includes(h.RestartPolicy?.Name ?? "")
    && sameJson(entry.Config?.Cmd, ["sleep", "infinity"]) && sameJson(entry.Config?.Entrypoint, image.entrypoint) && (entry.Config?.User ?? "") === image.user
    && Array.isArray(entry.Mounts) && entry.Mounts.every((m) => m.Type !== "bind" || m.Propagation === "rprivate");
}

// El contenedor del modelo: sin capacidades de más, sin dispositivos y sin red propia, unido a la del lateral `net` (ID).
// Uno creado antes de la spec 030 (NET_ADMIN, en bridge) no pasa.
function toolboxIsolationOk(entry: InspectEntry, image: ImageDefaults, net: string): boolean {
  const h = entry.HostConfig;
  return baseIsolationOk(entry, image) && !!h && CONTAINER_ID.test(net) && h.NetworkMode === `container:${net}`
    && Object.keys(entry.NetworkSettings?.Networks ?? {}).length === 0 && !(h.CapAdd?.length) && !(h.Devices?.length);
}

// El lateral: bridge por defecto, NET_ADMIN y /dev/net/tun, y como único montaje el .ovpn (sólo lectura) si se dio.
function netIsolationOk(entry: InspectEntry, image: ImageDefaults, ovpn?: string): boolean {
  const h = entry.HostConfig, mounts = entry.Mounts ?? [];
  return baseIsolationOk(entry, image) && !!h
    && same(Object.keys(entry.NetworkSettings?.Networks ?? {}), ["bridge"]) && (h.NetworkMode === "default" || h.NetworkMode === "bridge")
    && same((h.CapAdd ?? []).map((cap) => cap.replace(/^CAP_/, "")), ["NET_ADMIN"]) // docker 29 informa CAP_NET_ADMIN
    && h.Devices?.length === 1 && h.Devices[0].PathOnHost === "/dev/net/tun" && h.Devices[0].PathInContainer === "/dev/net/tun" && h.Devices[0].CgroupPermissions === "rwm"
    && (ovpn === undefined ? mounts.length === 0
      : mounts.length === 1 && mounts[0].Type === "bind" && mounts[0].Source === ovpn && mounts[0].Destination === OVPN_DEST && mounts[0].RW === false);
}

function same(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

// ───────── shells ─────────
// Nombre de sesión que se imprime en un comando de attach copiable: sólo la etiqueta de socket, sin espacios ni metacaracteres.
export const SHELL_NAME_RE = /^[A-Za-z0-9_@][A-Za-z0-9_@-]{0,63}$/;

// Ruta real aunque el último tramo aún no exista: se resuelve por el padre existente más cercano.
function realPathOrParent(path: string, realpath: (p: string) => string): string {
  try {
    return realpath(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT" || dirname(path) === path) throw e;
    return join(realPathOrParent(dirname(path), realpath), basename(path));
  }
}

// Directorio de sockets tmux, según DÓNDE nace la shell. Toolbox: siempre <ws>/.gekko-sockets (un GEKKO_TMUX_DIR heredado
// es del host y el contenedor no lo monta). OS: el heredado o <tmp>/gekko-sockets, pero NUNCA dentro del workspace
// (por ruta real): ese directorio se monta escribible en el contenedor, y con el servidor tmux del host ahí el contenedor
// ejecutaría en el host (`tmux -S <sock> run-shell`). Sin sitio seguro lanza: quien llama rehúsa el socket con etiqueta.
export function socketDir(
  env: { GEKKO_TMUX_DIR?: string; GEKKO_EXEC?: string; GEKKO_WORKSPACE_DIR?: string },
  tmp: string,
  place: ExecMode = env.GEKKO_EXEC === "toolbox" ? "toolbox" : "os",
  realpath: (p: string) => string = realpathSync,
): string {
  const wsDir = env.GEKKO_WORKSPACE_DIR;
  if (place === "toolbox") return wsDir ? join(wsDir, ".gekko-sockets") : join(tmp, "gekko-sockets");
  const wsReal = wsDir ? realPathOrParent(wsDir, realpath) : undefined;
  const outside = (dir: string) => wsReal === undefined || !(realPathOrParent(dir, realpath) + sep).startsWith(wsReal + sep);
  const candidates = [env.GEKKO_TMUX_DIR, join(tmp, "gekko-sockets")].filter((dir): dir is string => !!dir);
  const safe = candidates.find(outside);
  if (safe === undefined) throw new Error("ningún directorio de sockets queda fuera del workspace: no se crea una shell con socket propio");
  return safe;
}

export function newSessionArgs(name: string, wsDir: string | undefined): string[] {
  // IGNOREEOF=10: un Ctrl+D por reflejo en el prompt no cierra la shell (sólo bash lo lee).
  // TMOUT=0 (spec 058): bash no se cierra solo por inactividad. Límite: no pisa un `readonly TMOUT` de /etc/profile ni los timeouts remotos de ssh/evil-winrm.
  const base = ["new-session", "-d", "-s", name, "-x", "220", "-y", "50", "-e", "IGNOREEOF=10", "-e", "TMOUT=0"];
  return wsDir === undefined ? base : [...base, "-c", wsDir];
}

// Comillas simples POSIX: dentro de '…' sólo `'` necesita salida (`'\''`).
export function posixQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

// Spec 058: el comando que el operador copia para entrar a una shell de `os` (función pura, sin I/O). Siempre por NOMBRE validado
// (SHELL_NAME_RE; nunca `-t $N`: `$N` lo expandiría la shell del operador) y con coincidencia EXACTA `-t '=<name>'`: el `=` de tmux pide
// igualdad, así que `shell` no casa por prefijo con `shell1` ni el target se confunde con el id de ventana `@N`; las comillas simples son
// para que zsh no expanda `=<name>` (EQUALS: la ruta del comando). Con socket propio: `TMUX= tmux -S '<sock>' attach -t '=<name>'`
// (ruta absoluta, sin controles, entre comillas POSIX). Sin socket (servidor por defecto): `switch-client` si Pi corre dentro de tmux,
// `attach` si no. Nombre o socket que no pasan → null: no se imprime un comando que pudiera inyectar.
export function osAttachCommand(name: string, socketPath: string | undefined, inTmux: boolean): string | null {
  if (typeof name !== "string" || !SHELL_NAME_RE.test(name)) return null;
  const target = `'=${name}'`; // el `=`, dentro de las comillas: la shell no lo ve, tmux sí
  if (socketPath !== undefined) {
    // eslint-disable-next-line no-control-regex
    if (typeof socketPath !== "string" || !socketPath.startsWith("/") || /[\x00-\x1f\x7f]/.test(socketPath)) return null;
    return `TMUX= tmux -S ${posixQuote(socketPath)} attach -t ${target}`;
  }
  return inTmux ? `tmux switch-client -t ${target}` : `tmux attach -t ${target}`;
}

export function cwdVerdict(wsDirReal: string | undefined, paneCurrentPath: string): { ok: boolean; note: string } {
  if (wsDirReal === undefined || paneCurrentPath === wsDirReal) return { ok: true, note: "" };
  return { ok: false, note: `la shell arrancó en ${paneCurrentPath} y no en el workspace ${wsDirReal}` };
}

// Spec 059 (REQ-TBX-005 en `os`): ¿hay `tmux` en el host? Sin él no hay shells `session_*` posibles y el modo `os` no enruta el `bash`
// (dejó al modelo sin vía al objetivo). Sonda acotada, sin shell: `tmux -V` responde o no existe (ENOENT).
export function hostHasTmux(): boolean {
  try { execFileSync("tmux", ["-V"], { timeout: 3000, stdio: "ignore" }); return true; } catch { return false; }
}

// ───────── prompt del modelo (en inglés: el prompt base también) ─────────
// `osShells` (spec 059): el enrutamiento de `bash` a shells tmux también rige en `os` (workspace activo + tmux en el host, o
// opt-in headless). Debe decidirse con la MISMA condición que el guard; si no aplica, el texto de `os` no debe contradecirlo.
export function workspacePromptBlock(name: string | null, dir: string | null, mode: ExecMode = "os", container?: string, subagentsEnabled = false, egress: EgressMode = "scope", osShells = false): string {
  if (name === null || dir === null) {
    return `## Workspace

No workspace is set for this session. Do not create engagement directories. If the task needs one, ask the operator.
`;
  }
  const box = container ?? toolboxName(name);
  const shells = `- Where things run depends on the execution mode, and the operator can change it while Pi is open:
  - mode \`os\`: \`session_*\` shells are born on this host and start in the workspace directory. The \`bash\` tool runs at the repository root on the host, so use the absolute path or \`cd\` first.${osShells ? ` Anything that goes against a host in scope goes through \`session_new\`/\`session_send\` here too: the guard blocks a \`bash\` command that names an in-scope host in os mode, except registering findings with \`.claude/tools/findings.py\`. Keep \`bash\` for local work (repo, KB, git), and use \`write\`/\`edit\` to create or change a file that names the target.` : ""}
  - mode \`toolbox\`: \`session_*\` shells are born INSIDE the container \`${box}\` (Kali, root, its own network), in the workspace directory. The \`bash\` tool and the read tools still run on the HOST at the repository root: use \`bash\` to read the repo and the KB. Anything that goes against the target goes through a shell (\`session_new\`, then the session tools), never through \`bash\`: the guard blocks a \`bash\` command that names an in-scope host, except registering findings with \`.claude/tools/findings.py\`.
- Mode in force at launch: \`${mode}\`. The result of \`session_new\` ends with \`lugar=os\` or \`lugar=toolbox\`: where that shell was born, and where its commands run.
- If \`session_new\` fails naming a toolbox state (\`levantando\`, \`caída\`), stop and tell the operator. Do not retry elsewhere and do not move the commands to \`bash\`.
- In toolbox mode the container sees only the workspace (read-write; \`exec\`, \`scope.txt\` and \`AUTHORIZATION.md\` are read-only there, and \`.pi-sessions\` is empty) and \`.claude/tools\` (read-only): write artifacts, scripts and loot inside the workspace directory.
- The guard counts as always in scope this HOST's own addresses and, in toolbox mode, the container's own address. This does not change the authorized targets in \`scope.txt\`.
- In toolbox mode the container's network is filtered from outside and you cannot change it: only the IPv4 addresses and ranges in \`scope.txt\` are reachable. Everything else is dropped, DNS and package mirrors included: name a target by IP, by the name the operator gave it in \`scope.txt\` (\`IP  # name\`, already in \`/etc/hosts\`), or put its vhost in \`/etc/hosts\` yourself, and do not \`apt install\`/\`pip install\`/\`git clone\` from there. The VPN, when there is one, is already up and runs outside your container: do not start \`openvpn\`, and do not try to add routes, interfaces or tunnels (\`ligolo-ng\` will not work); pivot through SOCKS (\`chisel\`, \`ssh -D\`). If something you need is unreachable, stop and tell the operator: only they add a host to \`scope.txt\`.
- Toolbox network egress has two modes (the operator can switch live in \`/gekko-policy\`; incompatible with VPN): \`scope\` (default, above: only \`scope.txt\`, no DNS/internet) and \`internet\` (public IPv4 and DNS are reachable from toolbox shells, while private/LAN/Tailscale/metadata/bridge ranges stay blocked unless in \`scope.txt\`). Egress mode in force at launch: \`${egress}\`. Mode \`internet\` does NOT widen authorized scope (\`scope.md\`): use domain names and the container's default DNS (do NOT pass literal DNS server IPs like \`@1.1.1.1\` or \`-r 8.8.8.8\` — the guard still blocks literal IPv4s outside \`scope.txt\`).
- The operator attaches to a toolbox shell with \`docker exec -it ${box} tmux attach -t '=session-name'\` (the \`=\` inside the quotes asks tmux for an exact name match).`;
  return `## Workspace

The operator selected the engagement workspace \`${name}\` for this session: \`${dir}\`
- It is already scaffolded. Do NOT create another engagement tree; work inside this directory.
- Layout: \`scope.txt\` (allowlist the broker loads), \`AUTHORIZATION.md\`, \`notes.md\`, \`scripts/\`, \`canaries/\`, \`loot/\`.
${shells}
- The environment variable \`GEKKO_WORKSPACE_DIR\` holds the workspace path and is available to every command, including those run by subagents.${subagentsEnabled ? `
- Subagents run WITHOUT the guard (operator enabled them with GEKKO_ALLOW_SUBAGENTS=1): put the workspace path in their prompt.` : ""}
`;
}

export type NetConflictResult =
  | { kind: "none" }
  | { kind: "vpn-mismatch"; ids: string[]; names: string[] }
  | { kind: "foreign"; reason: string };

// ───────── menú ─────────
export type WorkspaceType = "CTF" | "CLIENT";
const TYPE_FILE = "workspace-type";

export type PickIo = {
  readLine(prompt: string): Promise<string | null>;
  write(s: string): void;
  list(): string[];
  readType(name: string): WorkspaceType | null;
  writeType(name: string, type: WorkspaceType): void;
  color?: boolean;
  lastUsed(): string | null;
  liveShells(name: string): number | null; // shells tmux vivas nacidas en ese workspace; null = sin dato
  readScope(name: string): string;
  create(name: string, targets: Target[], mode: ExecMode, egress?: EgressMode, ovpn?: string): void;
  replaceScope(name: string, targets: Target[]): void;
  resolve(host: string): Promise<string | string[] | null>; // spec 034: todas las direcciones A del nombre
  containerExists(name: string): boolean | null; // ¿existe ya gekko-tb-<nombre>? null = docker ausente o sin respuesta
  usedAt(name: string): number | null; // ms del último uso de ese workspace; null = sin registro
  columns(): number; // ancho de la terminal
  edit(draft: string): string | null; // abre el editor sobre ese texto y devuelve lo guardado; null = no corrió o salió ≠ 0
  editScope(name: string, targets: Target[]): void; // edita el scope: lo quitado se comenta, lo nuevo se añade
  // Spec 053 (opcionales para compatibilidad con stubs existentes): red por workspace y reemplazo verificado A1a.
  execMode?(name: string): ExecMode;
  readNetwork?(name: string): WorkspaceNetwork;
  setNetwork?(name: string, net: WorkspaceNetwork): void;
  lastOvpn?(): string | null;
  validateOvpn?(wsName: string, rawPath: string): { ok: true; path: string } | { ok: false; error: string };
  netConflict?(name: string, next: WorkspaceNetwork): NetConflictResult;
  replaceNetContainers?(name: string, ids: string[]): { ok: true } | { ok: false; error: string };
};

const YES = /^(s|si|sí)$/i;

type Parsed = ReturnType<typeof parseTargets>;

// Resuelve cada nombre con confirmación. null = fin de entrada; "unresolved" = un nombre no resolvió (ya avisado).
const MAX_NAME_IPS = 8;
async function resolveNames(io: PickIo, parsed: Parsed): Promise<Target[] | null | "unresolved"> {
  const targets = [...parsed.targets];
  for (const host of parsed.names) {
    const found = await io.resolve(host);
    const ips = [...new Set(found === null ? [] : typeof found === "string" ? [found] : found)];
    if (ips.length === 0) {
      io.write(`  '${host}' no resolvió; vuelve a dar los objetivos.\n`);
      return "unresolved";
    }
    // Spec 034: se ofrecen todas las direcciones del nombre, una línea de scope por cada una. Muchas direcciones suele ser un
    // CDN (direcciones compartidas con terceros): no se añade ninguna.
    if (ips.length > MAX_NAME_IPS) {
      io.write(`  '${host}' resuelve a ${ips.length} direcciones (más de ${MAX_NAME_IPS}): no se añade; da las IPs que quieras a mano.\n`);
      continue;
    }
    const answer = await io.readLine(`${host} → ${ips.join(", ")} ¿añadir? [s/N]: `);
    if (answer === null) return null;
    if (YES.test(answer.trim())) for (const ip of ips) targets.push({ ip, label: host });
  }
  return targets;
}

// Abre el editor hasta que el borrador es válido. null = fin de entrada; "failed" = el editor no corrió (se avisó);
// "unchanged" = volvió idéntico y `unchangedIsFinal` lo pedía.
async function editTargets(io: PickIo, draft: string, unchangedIsFinal: boolean): Promise<Target[] | null | "failed" | "unchanged"> {
  let text = draft;
  for (;;) {
    const saved = io.edit(text);
    if (saved === null) {
      io.write("  el editor no se pudo abrir o salió con error; no se cambió nada.\n");
      return "failed";
    }
    if (unchangedIsFinal && saved === draft) {
      io.write("  sin cambios.\n");
      return "unchanged";
    }
    const parsed = parseDraft(saved);
    for (const r of parsed.rejected) io.write(`  rechazado '${r.token}': ${r.reason}\n`);
    const resolved = parsed.rejected.length > 0 ? "unresolved" : await resolveNames(io, parsed);
    if (resolved !== "unresolved") return resolved;
    if (await io.readLine("Enter para volver al editor: ") === null) return null;
    text = saved;
  }
}

// null = fin de entrada.
async function askTargets(io: PickIo, name: string): Promise<Target[] | null> {
  for (;;) {
    const line = await io.readLine("Objetivos (IPv4, CIDR o *.dominio, 'IP etiqueta'; Enter = ninguno, e = editor): ");
    if (line === null) return null;
    if (line.trim().toLowerCase() === "e") {
      const edited = await editTargets(io, draftText(name, []), false);
      if (edited === "failed") continue;
      return edited as Target[] | null;
    }
    const parsed = parseTargets(line);
    if (parsed.rejected.length > 0) {
      for (const r of parsed.rejected) io.write(`  rechazado '${r.token}': ${r.reason}\n`);
      continue;
    }
    const resolved = await resolveNames(io, parsed);
    if (resolved !== "unresolved") return resolved;
  }
}

// null = fin de entrada.
async function askExecMode(io: PickIo): Promise<ExecMode | null> {
  for (;;) {
    const line = await io.readLine("¿Dónde nacen las shells del modelo? [Enter/o = OS (este equipo), t = toolbox (contenedor)]: ");
    if (line === null) return null;
    const choice = line.trim().toLowerCase();
    if (choice === "" || choice === "o" || choice === "os") return "os";
    if (choice === "t" || choice === "toolbox") return "toolbox";
    io.write("  responde Enter, o (os) o t (toolbox).\n");
  }
}

// null = fin de entrada. Spec 052/053: red de la toolbox (Enter/s = scope, v = VPN .ovpn, i = internet).
async function askToolboxNetwork(io: PickIo, wsName: string): Promise<WorkspaceNetwork | null> {
  for (;;) {
    const line = await io.readLine("¿Salida de red de la toolbox? [Enter/s = sólo scope, v = VPN (.ovpn), i = internet (LAN bloq.)]: ");
    if (line === null) return null;
    const choice = line.trim().toLowerCase();
    if (choice === "" || choice === "s" || choice === "scope") return { kind: "scope" };
    if (choice === "i" || choice === "internet") return { kind: "internet" };
    if (choice === "v" || choice === "vpn") {
      const suggestion = io.lastOvpn?.() ?? null;
      const prompt = suggestion ? `Ruta absoluta al .ovpn [${suggestion}]: ` : "Ruta absoluta al .ovpn: ";
      for (;;) {
        const raw = await io.readLine(prompt);
        if (raw === null) return null;
        const candidate = raw.trim() || suggestion || "";
        if (!candidate) {
          io.write("  indica una ruta absoluta al archivo .ovpn (o escribe 'q' para volver).\n");
          continue;
        }
        if (candidate.toLowerCase() === "q") break;
        const check = io.validateOvpn ? io.validateOvpn(wsName, candidate) : { ok: true as const, path: candidate };
        if (!check.ok) {
          io.write(`  .ovpn inválido: ${check.error} (vuelve a intentar o escribe 'q' para volver).\n`);
          continue;
        }
        return { kind: "vpn", ovpn: check.path };
      }
      continue;
    }
    io.write("  responde Enter, s (scope), v (VPN) o i (internet).\n");
  }
}

async function askType(io: PickIo): Promise<WorkspaceType | null> {
  io.write("Tipo de workspace\n  1) CTF       Laboratorio\n  2) CLIENT    Cliente real\n");
  for (;;) {
    const answer = await io.readLine("Elige [1/2]: ");
    if (answer === null) return null;
    const choice = answer.trim();
    if (choice === "1") return "CTF";
    if (choice === "2") return "CLIENT";
    io.write("  Elige 1 o 2.\n");
  }
}

// El ancho de las columnas se calcula antes de añadir los colores.
function colorTypes(io: PickIo, text: string): string {
  if (!io.color) return text;
  return text.replace(/\[(CTF|CLIENT|Sin clasificar)\]/g, (tag, type) =>
    `\x1b[${type === "CTF" ? 32 : type === "CLIENT" ? 33 : 90}m${tag}\x1b[0m`);
}

function showType(io: PickIo, name: string, type: WorkspaceType | null): void {
  io.write(colorTypes(io, `${name} [${type ?? "Sin clasificar"}]\n`));
  if (type === "CLIENT") io.write("  Datos de cliente. Mantené la información en privado y revisá la autorización, el alcance y las fechas acordadas.\n");
}

function assignType(io: PickIo, name: string, type: WorkspaceType): WorkspaceType | null {
  let written = false;
  try { io.writeType(name, type); written = true; } catch { /* Puede existir una clasificación previa. */ }
  const stored = io.readType(name);
  if (!written || stored !== type) io.write("  No se pudo guardar el tipo. Se conserva la información existente.\n");
  showType(io, name, stored);
  return stored;
}

async function createFlow(io: PickIo): Promise<string | null> {
  for (;;) {
    const answer = await io.readLine("Nombre: ");
    if (answer === null) return null;
    const name = answer.trim();
    if (!validWorkspaceName(name)) {
      io.write("  nombre inválido: usa letras, dígitos, '.', '_' o '-' (máx. 31, empieza con letra o dígito, sin '..' ni 'none').\n");
    } else if (io.list().includes(name)) {
      io.write(`  '${name}' ya existe.\n`);
    } else if (io.containerExists(name) === true) {
      // Antes de crear: si no, el lanzador rechaza el contenedor después y el workspace queda a medias (REQ-TBX-013).
      io.write(`  ${containerClashText(name)}.\n`);
    } else {
      const type = await askType(io);
      if (type === null) return null;
      const targets = await askTargets(io, name);
      if (targets === null) return null;
      const mode = await askExecMode(io);
      if (mode === null) return null;
      let net: WorkspaceNetwork = { kind: "scope" };
      if (mode === "toolbox") {
        const picked = await askToolboxNetwork(io, name);
        if (picked === null) return null;
        net = picked;
      }
      io.create(name, targets, mode, net.kind === "internet" ? "internet" : "scope", net.kind === "vpn" ? net.ovpn : undefined);
      assignType(io, name, type);
      return name;
    }
  }
}

async function enterExisting(io: PickIo, name: string): Promise<string | null> {
  let type = io.readType(name);
  showType(io, name, type);
  const entries = scopeEntries(io.readScope(name));
  io.write(`Scope de ${name}:\n${entries.length > 0 ? entries.map((e) => `  ${e}\n`).join("") : "  (vacío)\n"}`);
  const isToolbox = (io.execMode?.(name) ?? "os") === "toolbox";
  let curNet: WorkspaceNetwork = isToolbox ? (io.readNetwork?.(name) ?? { kind: "scope" }) : { kind: "scope" };
  if (isToolbox) io.write(`Red de ${name}: ${formatWorkspaceNetwork(curNet)}\n`);
  const prompt = "¿Mantener este scope? [Enter = sí, r = reemplazar, e = editar" + (isToolbox ? ", n = cambiar red" : "");
  for (;;) {
    const answer = await io.readLine(prompt + (type ? "]: " : ", t = asignar tipo]: "));
    if (answer === null) return null;
    const choice = answer.trim().toLowerCase();
    if (choice === "") return name;
    if (choice === "t" && !type) {
      const chosen = await askType(io);
      if (chosen === null) return null;
      type = assignType(io, name, chosen);
      continue;
    }
    if (choice === "r") {
      const targets = await askTargets(io, name);
      if (targets === null) return null;
      io.replaceScope(name, targets);
      return name;
    }
    if (choice === "e") {
      const edited = await editTargets(io, draftText(name, scopeTargets(io.readScope(name))), true);
      if (edited === null) return null;
      if (edited === "unchanged") return name;
      if (edited === "failed") continue;
      io.editScope(name, edited);
      return name;
    }
    if (isToolbox && choice === "n") {
      const nextNet = await askToolboxNetwork(io, name);
      if (nextNet === null) return null;
      const conflict = io.netConflict ? io.netConflict(name, nextNet) : { kind: "none" as const };
      if (conflict.kind === "foreign") {
        io.write(`  no se pudo cambiar la red: ${conflict.reason}\n`);
        continue;
      }
      if (conflict.kind === "vpn-mismatch") {
        const confirm = await io.readLine(`Hay contenedores de '${name}' con otra configuración de VPN (${conflict.names.join(", ")}). ¿Reemplazarlos ahora? [s/N]: `);
        if (confirm === null) return null;
        if (!YES.test(confirm.trim())) {
          io.write("  no se cambió la red ni se tocaron los contenedores.\n");
          continue;
        }
        const rm = io.replaceNetContainers ? io.replaceNetContainers(name, conflict.ids) : { ok: true as const };
        if (!rm.ok) {
          io.write(`  no se pudieron reemplazar los contenedores: ${rm.error}\n`);
          continue;
        }
      }
      io.setNetwork?.(name, nextNet);
      curNet = nextNet;
      io.write(`Red de ${name}: ${formatWorkspaceNetwork(curNet)}\n`);
      continue;
    }
    if (!type) io.write("  Opción no válida. Usa t para asignar el tipo o Enter para continuar.\n");
    else io.write(isToolbox ? "  responde Enter, r, e o n.\n" : "  responde Enter, r o e.\n");
  }
}

// Rejilla por columnas llenadas hacia abajo (como `ls`); sangría de dos espacios, ninguna línea pasa de `width`
// si cabe al menos una columna. Una sola columna cuando no caben dos.
export function menuGrid(cells: string[], width: number): string {
  if (cells.length === 0) return "";
  const columnWidth = Math.max(...cells.map((c) => c.length)) + 2;
  const columns = Math.max(1, Math.floor((width - 2) / columnWidth));
  const rows = Math.ceil(cells.length / columns);
  let out = "";
  for (let row = 0; row < rows; row++) {
    const line = cells.filter((_, i) => i % rows === row).map((c) => c.padEnd(columnWidth)).join("");
    out += `  ${line.trimEnd()}\n`;
  }
  return out;
}

// Puntero primero, después último uso descendente, después los sin registro (alfabético sin distinguir mayúsculas).
function menuOrder(io: PickIo, names: string[], pointer: string | null): string[] {
  const rank = (n: string) => (n === pointer ? 0 : io.usedAt(n) === null ? 2 : 1);
  return [...names].sort((a, b) =>
    rank(a) - rank(b)
    || (io.usedAt(b) ?? 0) - (io.usedAt(a) ?? 0)
    || a.toLowerCase().localeCompare(b.toLowerCase())
    || (a < b ? -1 : a > b ? 1 : 0));
}

export async function pickFlow(io: PickIo): Promise<string | null> {
  const names = io.list();
  const last = io.lastUsed();
  const lastListed = last !== null && names.includes(last) ? last : null;
  const suffix = new Map(names.map((n) => {
    const live = io.liveShells(n);
    return [n, ` [${io.readType(n) ?? "Sin clasificar"}]${n === lastListed ? "  (último usado)" : ""}${live !== null && live > 0 ? ` · ${live} shells vivas` : ""}`];
  }));
  const ordered = menuOrder(io, names, lastListed);
  let shown = ordered; // la última lista dibujada: contra ella se resuelve un número
  const draw = () => colorTypes(io, menuGrid(shown.map((n, i) => `${i + 1}) ${n}${suffix.get(n)}`), io.columns()));
  io.write(`Workspaces:\n${draw()}  n) nuevo\n`);
  const prompt = lastListed !== null ? `Elige [${lastListed}]: ` : "Elige: ";
  for (;;) {
    const answer = await io.readLine(prompt);
    if (answer === null) return null;
    const choice = answer.trim();
    if (choice === "" && lastListed !== null) return enterExisting(io, lastListed);
    if (names.includes(choice)) return enterExisting(io, choice);
    if (/^\d+$/.test(choice)) {
      if (Number(choice) >= 1 && Number(choice) <= shown.length) return enterExisting(io, shown[Number(choice) - 1]);
      io.write("  opción no válida.\n");
      continue;
    }
    if (choice.toLowerCase() === "n") return createFlow(io);
    const matches = choice === "" ? [] : ordered.filter((n) => n.toLowerCase().includes(choice.toLowerCase()));
    if (matches.length === 0) io.write(choice === "" ? "  opción no válida.\n" : "  sin coincidencias.\n");
    else if (matches.length === 1) return enterExisting(io, matches[0]);
    else {
      shown = matches;
      io.write(draw());
    }
  }
}

// ───────── CLI ─────────
class CliError extends Error {}

function rootDir(): string {
  return process.env.GEKKO_WS_ROOT || resolve(dirname(fileURLToPath(import.meta.url)), "..");
}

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

async function resolveHost(host: string): Promise<string[] | null> {
  try {
    return (await lookup(host, { family: 4, all: true })).map((a) => a.address);
  } catch {
    return null;
  }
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
    readType: name => {
      const raw = readBoundedText(join(workspaceDir(root, name), TYPE_FILE), 64);
      const match = /^(CTF|CLIENT) (\S+)\n$/.exec(raw ?? "");
      return match && new Date(match[2]).toJSON() === match[2] ? match[1] as WorkspaceType : null;
    },
    writeType: (name, type) => {
      writeFileSync(join(checkWorkspace(name), TYPE_FILE), `${type} ${new Date().toISOString()}\n`, { flag: "wx", mode: 0o600 });
    },
    lastUsed: readLastUsed,
    liveShells: (name) => countLiveShells(workspaceDir(root, name)),
    readScope: (name) => readRegularFile(join(workspaceDir(root, name), "scope.txt")) ?? "",
    create: (name, targets, mode, egress, ovpn) => {
      scaffoldInto(root, name, targets, mode, egress, ovpn);
      if (ovpn) writeLastOvpn(root, ovpn);
    },
    replaceScope: (name, targets) => {
      const file = join(workspaceDir(root, name), "scope.txt");
      writeFileSync(file, replaceScopeText(readFileSync(file, "utf-8"), targets, new Date().toISOString().slice(0, 10)));
    },
    resolve: resolveHost,
    containerExists: (name) => dockerContainerExists(name),
    usedAt: readUsedAt,
    columns: () => process.stderr.columns ?? 80,
    edit: editInPrivateDir,
    editScope: (name, targets) => {
      const file = join(workspaceDir(root, name), "scope.txt");
      writeFileSync(file, editScopeText(readFileSync(file, "utf-8"), targets, new Date().toISOString().slice(0, 10)));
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

function requireName(name: string | undefined): string {
  if (name === undefined || !validWorkspaceName(name)) throw new CliError(`nombre de workspace inválido: '${name ?? ""}'`);
  return name;
}

// Un workspace es su directorio real: `engagements/alfa -> beta` haría pasar el scope, el modo y el contenedor de beta
// por los de alfa. Sólo el último componente; un enlace en `engagements/` (o más arriba) sigue valiendo.
function refuseLinkedWorkspace(name: string, dir: string): void {
  let isLink: boolean;
  try {
    isLink = lstatSync(dir).isSymbolicLink();
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
    throw e;
  }
  if (isLink) throw new CliError(`el workspace '${name}' es un enlace simbólico (${dir}): reemplazalo por el directorio real`);
}

function checkWorkspace(name: string | undefined): string {
  const valid = requireName(name);
  const root = rootDir();
  const dir = workspaceDir(root, valid);
  refuseLinkedWorkspace(valid, dir);
  if (readRegularFile(join(dir, "scope.txt")) === null) throw new CliError(`el workspace '${valid}' no existe o no tiene scope.txt (${dir})`);
  if (!confined(root, valid, realpathSync)) throw new CliError(`el workspace '${valid}' sale de engagements/ (enlace simbólico)`);
  return dir;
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

// Lee un archivo que decide modo o scope sólo si es regular: un enlace simbólico o una FIFO no se leen (null = no existe).
// O_NOFOLLOW + O_NONBLOCK + fstat sobre el descriptor abierto: sin carrera entre comprobar y leer.
export function readRegularFile(path: string): string | null {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") throw new CliError(`'${path}' es un enlace simbólico: debe ser un archivo regular`);
    throw e;
  }
  try {
    if (!fstatSync(fd).isFile()) throw new CliError(`'${path}' no es un archivo regular`);
    return readFileSync(fd, "utf-8");
  } finally {
    closeSync(fd);
  }
}

// El ledger que el panel cuenta (GEKKO_FINDINGS), en el hilo de Pi: null en vez de seguir un enlace, bloquear
// ante una FIFO o leer más que el tope de findings.py; en toolbox el root del contenedor escribe ese directorio.
export const PANEL_LEDGER_MAX_BYTES = 64 * 2 ** 20;
export function readPanelLedger(path: string, maxBytes = PANEL_LEDGER_MAX_BYTES): string | null {
  return readBoundedText(path, maxBytes);
}

function readBoundedText(path: string, maxBytes: number): string | null {
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_NOCTTY); } catch { return null; }
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > maxBytes) return null;
    const buf = Buffer.alloc(info.size + 1);  // un byte de más detecta un archivo que creció tras el fstat: null, el próximo tick lo lee
    let got = 0, n: number;
    while (got < buf.length && (n = readSync(fd, buf, got, buf.length - got, null)) > 0) got += n;
    return got > info.size ? null : buf.toString("utf-8", 0, got);
  } catch { return null; } finally { closeSync(fd); }
}

// Falla si el archivo `exec` existe y no se entiende; sin archivo = os.
function readExecMode(dir: string): ExecMode {
  const mode = parseExecMode(readRegularFile(join(dir, EXEC_FILE)));
  if (mode === null) throw new CliError(`el archivo '${join(dir, EXEC_FILE)}' no se entiende: debe contener 'os' o 'toolbox'`);
  return mode;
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
  const wsDir = workspaceDir(rootDir(), valid);
  if ((egress === "internet" || ovpn !== undefined) && existsSync(join(wsDir, "scope.txt"))) throw new CliError(`el workspace '${valid}' ya existe: cambia su red desde el menú del lanzador o /gekko-policy, no con 'new'`);
  const validOvpn = ovpn !== undefined ? validateOvpnPath(wsDir, ovpn) : undefined;
  if (!existsSync(wsDir) && dockerContainerExists(valid) === true) throw new CliError(containerClashText(valid));
  const { dir, created } = scaffoldInto(rootDir(), valid, parsed.targets, mode, egress, validOvpn);
  process.stderr.write(created.length > 0 ? `creado: ${created.join(", ")}\n` : "nada que crear: el andamiaje ya estaba completo\n");
  return dir;
}

// ───────── contenedor: docker y setfacl inyectables ─────────
export type RunResult = { code: number; out: string; err: string }; // code 127 + err "ENOENT" = el programa no existe
export type Run = (file: string, args: string[]) => RunResult;

export const realRun: Run = (file, args) => {
  try {
    return { code: 0, out: execFileSync(file, args, { timeout: 120_000, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }), err: "" };
  } catch (e) {
    const failure = e as NodeJS.ErrnoException & { status?: number | null; stdout?: string; stderr?: string };
    if (failure.code === "ENOENT") return { code: 127, out: "", err: "ENOENT" };
    return { code: failure.status ?? 1, out: failure.stdout ?? "", err: (failure.stderr || failure.message || "").trim() };
  }
};

// Lo que ensureToolbox necesita saber del disco del workspace; inyectable para probar sin crear archivos.
export type ToolboxFs = {
  kind(path: string): "file" | "dir" | "other" | "missing"; // sin seguir enlaces simbólicos
  ownedSubdirs(wsDir: string, uid: number): string[];       // directorios de primer nivel del workspace que son del operador
};

export const realToolboxFs: ToolboxFs = {
  kind(path) {
    try {
      const stat = lstatSync(path);
      return stat.isFile() ? "file" : stat.isDirectory() ? "dir" : "other";
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return "missing";
      throw e;
    }
  },
  ownedSubdirs(wsDir, uid) {
    return readdirSync(wsDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && lstatSync(join(wsDir, entry.name)).uid === uid)
      .map((entry) => join(wsDir, entry.name));
  },
};

// ¿Existe ya gekko-tb-<nombre>? null = docker ausente, sin permiso o sin respuesta (REQ-TBX-013).
export function dockerContainerExists(name: string, run: Run = realRun): boolean | null {
  const r = run("docker", ["inspect", "--type", "container", toolboxName(name)]);
  return r.code === 0 ? true : /no such (object|container)/i.test(r.err) ? false : null;
}

export const containerClashText = (name: string) =>
  `ya existe el contenedor '${toolboxName(name)}' (de un workspace anterior): bórralo con 'docker rm -f ${toolboxName(name)}' o elige otro nombre`;

// `scope` = las líneas de scope.txt que entran al filtro (las que no son IPv4/CIDR se ignoran, como en el guard).
type EnsureOpts = { root: string; ws: string; image: string; ovpn?: string; scope?: string[]; hosts?: [string, string][]; egress?: EgressMode; dns?: string[]; uid: number; run: Run; fs?: ToolboxFs };

const firstLine = (text: string) => text.trim().split("\n")[0];
const CONTAINER_ID = /^[0-9a-f]{64}$/;

function requireContainerId(id: string, source: string): string {
  if (!CONTAINER_ID.test(id)) throw new CliError(`${source} no devolvió un ID de contenedor`);
  return id;
}

// `docker image inspect --format '{{.Id}}\t{{json .Config}}'`; Entrypoint y User no existen en la salida cuando la imagen no los define.
function parseImageDefaults(out: string): ImageDefaults {
  const [id = "", config = "{}"] = out.trim().split("\t");
  try {
    const parsed = JSON.parse(config) as { Entrypoint?: string[] | null; User?: string };
    return { id, entrypoint: parsed.Entrypoint ?? null, user: parsed.User ?? "" };
  } catch {
    return { id: "", entrypoint: null, user: "" };
  }
}

// Archivos que deciden modo/scope y el almacén de sesiones: docker crearía un directorio (de root) donde falte un
// archivo o el directorio, así que se exige que existan antes de crear el contenedor.
function requireGuardedPaths(wsDir: string, fs: ToolboxFs): { authorization: boolean } {
  for (const file of ["exec", "scope.txt"]) {
    if (fs.kind(join(wsDir, file)) !== "file") throw new CliError(`'${join(wsDir, file)}' debe ser un archivo regular (se monta de sólo lectura en el contenedor)`);
  }
  if (fs.kind(join(wsDir, SESSIONS_DIR)) !== "dir") throw new CliError(`falta el directorio '${join(wsDir, SESSIONS_DIR)}' (lo crea el lanzador; el contenedor lo enmascara con un tmpfs)`);
  return { authorization: fs.kind(join(wsDir, "AUTHORIZATION.md")) === "file" };
}

// `docker inspect` por nombre: la entrada y su JSON, o null si no existe. Cualquier otra falla es CliError.
function inspectNamed(run: Run, name: string): { entry: InspectEntry; raw: string } | null {
  const inspected = run("docker", ["inspect", "--type", "container", name]);
  if (inspected.code !== 0) {
    if (/no such (object|container)/i.test(inspected.err)) return null;
    throw new CliError(`docker inspect ${name} falló: ${firstLine(inspected.err)}`);
  }
  const entry = parseInspect(inspected.out);
  if (entry === null) throw new CliError(`no se entiende la salida de 'docker inspect ${name}'`);
  return { entry, raw: inspected.out };
}

// Los `remote` del .ovpn como IP:puerto. Un nombre se resuelve aquí, en el host, una vez: el filtro sólo conoce direcciones.
function vpnRemotes(ovpn: string, run: Run): VpnRemote[] {
  const text = readRegularFile(ovpn) ?? "";
  if (!ovpnDevOk(text)) throw new CliError(`GEKKO_OVPN='${ovpn}' debe usar un túnel 'dev tun' (el filtro de salida sólo cubre tun*; 'tap' u otro nombre no se admite)`);
  const parsed = parseOvpnRemotes(text);
  if (parsed.length === 0) throw new CliError(`GEKKO_OVPN='${ovpn}' no tiene ninguna línea 'remote': no se puede permitir el servidor de la VPN en el filtro`);
  const remotes: VpnRemote[] = [];
  for (const r of parsed) {
    if (!Number.isInteger(r.port) || r.port < 1 || r.port > 65535) throw new CliError(`GEKKO_OVPN: puerto inválido en 'remote ${r.host}'`);
    let ips = egressEntry(r.host) === r.host && !r.host.includes("/") ? [r.host] : [];
    if (ips.length === 0) {
      if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(r.host)) throw new CliError("GEKKO_OVPN: una línea 'remote' nombra un host inválido");
      const resolved = run("getent", ["ahostsv4", r.host]);
      ips = [...new Set(resolved.out.split("\n").map((line) => line.split(/\s+/)[0]).filter((ip) => egressEntry(ip) === ip && !ip.includes("/")))];
      if (resolved.code !== 0 || ips.length === 0) throw new CliError(`GEKKO_OVPN: no se pudo resolver el servidor de la VPN '${r.host}'`);
    }
    for (const ip of ips) remotes.push({ ip, port: r.port, proto: r.proto, ...(ips[0] === r.host ? {} : { host: r.host }) });
  }
  return remotes;
}

// Deja arriba los dos contenedores del workspace y devuelve el ID del contenedor del modelo, ya validado (todo `docker
// exec` posterior usa el ID: un contenedor reemplazado bajo Pi falla cerrado). Orden (spec 030): lateral → filtro cargado
// y releído → VPN → contenedor del modelo, que sólo existe unido a esa red. Las comprobaciones que rehúsan ocurren antes
// de crear, arrancar o detener nada.
export function ensureToolbox(o: EnsureOpts): string {
  const name = toolboxName(o.ws), net = netName(o.ws);
  const wsDir = workspaceDir(o.root, o.ws);
  const fs = o.fs ?? realToolboxFs;
  const egress: EgressMode = o.egress ?? "scope";
  if (egress !== "scope" && egress !== "internet") throw new CliError(`modo de salida inválido '${String(egress)}'`);
  if (egress === "internet" && o.ovpn !== undefined) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está definida y no se puede combinar con salida 'internet' (mutuamente excluyentes: quita GEKKO_OVPN o cambia la salida a 'scope')`);
  let resolvArgs: string[] | null = null;
  if (egress === "internet") {
    try { resolvArgs = resolvUpdate(o.dns ?? [...DEFAULT_PUBLIC_DNS]); } catch (e) { throw new CliError((e as Error).message); }
  }
  if (o.ovpn !== undefined && !isAbsolute(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' debe ser una ruta absoluta`);
  const { authorization } = requireGuardedPaths(wsDir, fs);
  const tbArgs = (netId: string) => toolboxRunArgs({ name, image: o.image, root: o.root, wsDir, net: netId, authorization });
  let netArgs: string[];
  try { tbArgs("0".repeat(64)); netArgs = netRunArgs({ name: net, image: o.image, ovpn: o.ovpn }); } catch (e) { throw new CliError((e as Error).message); }
  if (o.ovpn !== undefined && !isRegularFile(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' no es un archivo existente`);
  // El workspace está montado en escritura en el contenedor del modelo: un .ovpn ahí lo reescribe el modelo (otro
  // `remote` = una salida; un `up` = una orden en el lateral).
  const realOr = (p: string): string => { try { return realpathSync(p); } catch { return resolve(p); } };
  if (o.ovpn !== undefined && (realOr(o.ovpn) + sep).startsWith(realOr(wsDir) + sep)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está dentro del workspace, que el modelo puede escribir: muévelo fuera`);
  const entries = egressEntries(o.scope ?? []);
  const docker = o.run("docker", ["version", "--format", "{{.Server.Version}}"]);
  if (docker.code === 127) throw new CliError("docker no está instalado o no está en el PATH");
  if (docker.code !== 0) {
    throw new CliError(/permission denied/i.test(docker.err) ? "sin permiso para usar docker (¿tu usuario está en el grupo docker?)" : `docker no responde: ${firstLine(docker.err)}`);
  }
  const imageInspect = o.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", o.image]);
  if (imageInspect.code !== 0) throw new CliError(`falta la imagen ${o.image}: constrúyela con 'make -C toolbox build'`);
  const image = parseImageDefaults(imageInspect.out);
  const netSeen = inspectNamed(o.run, net), tbSeen = inspectNamed(o.run, name);
  let netId = "";
  if (netSeen !== null) {
    if (!netIsolationOk(netSeen.entry, image, o.ovpn)) throw new CliError(`ya existe un contenedor '${net}' con otros montajes o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${net}')`);
    netId = requireContainerId(netSeen.entry.Id ?? "", `docker inspect ${net}`);
  }
  const netRunning = netSeen?.entry.State?.Running === true, tbRunning = tbSeen?.entry.State?.Running === true;
  const plan = tbSeen === null ? toolboxPlan("absent", false)
    : toolboxPlan(tbRunning ? "running" : "stopped", netSeen !== null && toolboxMountsOk(tbSeen.raw, o.root, wsDir, authorization) && toolboxIsolationOk(tbSeen.entry, image, netId));
  if (plan === "refuse") throw new CliError(`ya existe un contenedor '${name}' con otros montajes, red o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${name}'; desde la spec 030 no lleva NET_ADMIN y se une a la red de '${net}')`);
  const existingId = plan === "run" ? "" : requireContainerId(tbSeen!.entry.Id ?? "", `docker inspect ${name}`);
  const remotes = o.ovpn === undefined ? null : vpnRemotes(o.ovpn, o.run);
  let rules: string;
  try { rules = egressRules(entries, remotes, egress); } catch (e) { throw new CliError((e as Error).message); }
  for (const dir of [wsDir, ...fs.ownedSubdirs(wsDir, o.uid)]) {
    const acl = o.run("setfacl", ["-m", `d:u:${o.uid}:rwx,u:${o.uid}:rwx`, dir]);
    if (acl.code !== 0) throw new CliError(`no se pudo aplicar la ACL a '${dir}' (${acl.code === 127 ? "falta setfacl" : firstLine(acl.err)})`);
  }
  if (!netRunning) {
    // La red de un lateral detenido murió con él: un contenedor del modelo que siga en marcha se detiene y vuelve a
    // arrancar DESPUÉS de cargar el filtro en la red nueva.
    if (tbRunning) {
      const stopped = o.run("docker", ["stop", existingId]);
      if (stopped.code !== 0) throw new CliError(`docker stop ${name} falló: ${firstLine(stopped.err)}`);
    }
    if (netSeen !== null) {
      const staleOp = inspectNamed(o.run, opName(o.ws));
      if (staleOp?.entry.State?.Running === true && staleOp.entry.HostConfig?.NetworkMode === `container:${netId}` && CONTAINER_ID.test(staleOp.entry.Id ?? "")) {
        const stoppedOp = o.run("docker", ["stop", staleOp.entry.Id!]);
        if (stoppedOp.code !== 0) throw new CliError(`docker stop ${opName(o.ws)} falló: ${firstLine(stoppedOp.err)}`);
      }
    }
    const up = netSeen === null ? o.run("docker", netArgs) : o.run("docker", ["start", netId]);
    if (up.code !== 0) throw new CliError(`docker ${netSeen === null ? "run" : "start"} de '${net}' falló: ${firstLine(up.err)}`);
    if (netSeen === null) netId = requireContainerId(up.out.trim(), "docker run");
  }
  const loaded = o.run("docker", ["exec", netId, "nft", rules]);
  const listed = loaded.code === 0 ? o.run("docker", ["exec", netId, "nft", "list", "ruleset"]) : loaded;
  if (listed.code !== 0 || !egressRulesetOk(listed.out, egress, o.ovpn !== undefined)) {
    if (!netRunning) o.run("docker", ["stop", netId]); // recién arrancado y sin filtro: no se deja una red abierta arriba
    else if (loaded.code === 0 && tbRunning) o.run("docker", ["stop", existingId]); // cargó pero lo releído no es el filtro: no se sabe qué rige, el modelo no sigue con red
    throw new CliError(`no se pudo cargar el filtro de salida en '${net}' (${loaded.code === 127 ? "falta nft en la imagen: reconstrúyela con 'make -C toolbox build'" : firstLine(listed.err) || "el filtro releído no es el esperado"}): sin filtro no hay toolbox`);
  }
  if (resolvArgs !== null) {
    const dnsWritten = o.run("docker", ["exec", netId, ...resolvArgs]);
    if (dnsWritten.code !== 0) {
      if (!netRunning) o.run("docker", ["stop", netId]);
      else {
        // Lateral ya en marcha: revertir a `scope` para no dejar internet abierto tras fallar; si la reversión falla, detener el lateral.
        const rev = o.run("docker", ["exec", netId, "nft", egressRules(entries, null, "scope")]);
        const revList = rev.code === 0 ? o.run("docker", ["exec", netId, "nft", "list", "ruleset"]) : rev;
        if (revList.code !== 0 || !egressRulesetOk(revList.out, "scope", false)) o.run("docker", ["stop", netId]);
      }
      throw new CliError(`no se pudo configurar /etc/resolv.conf en '${net}': ${firstLine(dnsWritten.err)}`);
    }
  }
  // Spec 034: los nombres del scope resuelven por /etc/hosts (el lateral y el contenedor del modelo comparten el archivo). Va
  // después del filtro: nombra direcciones que el filtro ya permite. Sin pares no se llama a docker.
  if (o.hosts !== undefined && o.hosts.length > 0) {
    const named = o.run("docker", ["exec", netId, ...hostsUpdate(o.hosts)]);
    if (named.code !== 0) throw new CliError(`no se pudieron escribir los nombres del scope en /etc/hosts de '${net}': ${firstLine(named.err)}`);
  }
  if (o.ovpn !== undefined && o.run("docker", ["exec", netId, "pgrep", "-x", "openvpn"]).code !== 0) {
    // OpenVPN resuelve el `remote` dentro del lateral, donde no hay DNS: se le deja el nombre ya resuelto (y validado).
    for (const r of (remotes ?? []).filter((x, i, all) => x.host !== undefined && all.findIndex((y) => y.host === x.host) === i)) {
      const pinned = o.run("docker", ["exec", netId, "sh", "-c", 'printf "%s %s\\n" "$1" "$2" >> /etc/hosts', "_", r.ip, r.host!]);
      if (pinned.code !== 0) throw new CliError(`no se pudo fijar '${r.host}' en /etc/hosts de '${net}': ${firstLine(pinned.err)}`);
    }
    const vpn = o.run("docker", ["exec", "-d", netId, "openvpn", "--config", OVPN_DEST, "--log", "/tmp/openvpn.log"]);
    if (vpn.code !== 0) throw new CliError(`no se pudo arrancar OpenVPN en '${net}': ${firstLine(vpn.err)}`);
  }
  if (plan === "reuse" && netRunning) return existingId;
  const started = plan === "run" ? o.run("docker", tbArgs(netId)) : o.run("docker", ["start", existingId]);
  if (started.code !== 0) throw new CliError(`docker ${plan === "run" ? "run" : "start"} falló: ${firstLine(started.err)}`);
  return plan === "run" ? requireContainerId(started.out.trim(), "docker run") : existingId;
}

function isRegularFile(path: string): boolean {
  try { return statSync(path).isFile(); } catch { return false; }
}

// Spec 053 (A1a): comprueba si `gekko-net-<ws>` existe con una configuración de VPN distinta a `next`.
// Sólo ofrece reemplazar contenedores verificados por `netIsolationOk` y unidos a ese `netId` por ID de 64 hex.
export function inspectNetConflict(o: { root: string; ws: string; image: string; next: WorkspaceNetwork; run: Run }): NetConflictResult {
  const net = netName(o.ws), tb = toolboxName(o.ws), op = opName(o.ws);
  let netSeen: { entry: InspectEntry; raw: string } | null;
  try { netSeen = inspectNamed(o.run, net); }
  catch { return { kind: "none" }; } // docker ausente o sin respuesta: no bloquea el menú, ensureToolbox decidirá al lanzar
  if (netSeen === null) return { kind: "none" };
  const ovpnMount = (netSeen.entry.Mounts ?? []).find((m) => m.Destination === OVPN_DEST);
  const currentOvpn = ovpnMount?.Source;
  const nextOvpn = o.next.kind === "vpn" ? o.next.ovpn : undefined;
  if (currentOvpn === undefined && nextOvpn === undefined) return { kind: "none" };
  if (currentOvpn !== undefined && nextOvpn !== undefined && realOrResolved(currentOvpn) === realOrResolved(nextOvpn)) return { kind: "none" };
  const imageInspect = o.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", o.image]);
  if (imageInspect.code !== 0) return { kind: "foreign", reason: `falta la imagen ${o.image}: constrúyela con 'make -C toolbox build'` };
  const image = parseImageDefaults(imageInspect.out);
  if (!netIsolationOk(netSeen.entry, image, currentOvpn) || !CONTAINER_ID.test(netSeen.entry.Id ?? "")) {
    return { kind: "foreign", reason: `ya existe un contenedor '${net}' con otros montajes o aislamiento/imagen distintos: no se reemplaza automáticamente (bórralo con 'docker rm -f ${net}')` };
  }
  const netId = netSeen.entry.Id!;
  const ids: string[] = [], names: string[] = [];
  for (const [cname] of [[tb], [op]]) {
    const seen = inspectNamed(o.run, cname);
    if (seen !== null && seen.entry.HostConfig?.NetworkMode === `container:${netId}` && CONTAINER_ID.test(seen.entry.Id ?? "")) {
      ids.push(seen.entry.Id!);
      names.push(cname);
    }
  }
  ids.push(netId);
  names.push(net);
  return { kind: "vpn-mismatch", ids, names };
}

export function replaceNetContainers(ids: string[], run: Run): { ok: true } | { ok: false; error: string } {
  if (ids.length === 0 || !ids.every((id) => CONTAINER_ID.test(id))) {
    return { ok: false, error: "IDs de contenedor inválidos: no se elimina nada" };
  }
  const r = run("docker", ["rm", "-f", ...ids]);
  return r.code === 0 ? { ok: true } : { ok: false, error: firstLine(r.err) || `docker rm falló (${r.code})` };
}

function toolboxCommand(ws: string | undefined): string {
  const valid = requireName(ws);
  checkWorkspace(valid);
  const { egress, ovpn } = resolveEffectiveOvpn(rootDir(), valid, process.env.GEKKO_OVPN);
  let dns: string[] | undefined;
  if (egress === "internet") {
    try { dns = parsePublicDns(process.env.GEKKO_DNS); } catch (e) { throw new CliError((e as Error).message); }
  }
  return ensureToolbox({
    root: rootDir(), ws: valid, image: process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest",
    ovpn, egress, dns, uid: process.getuid!(), run: realRun,
    // Un Pi en marcha manda su scope APROBADO (GEKKO_EGRESS_SCOPE): un host que el operador rechazó sigue en el archivo y no debe
    // entrar al filtro. El lanzador no la define: un proceso nuevo toma el archivo tal cual (REQ-SCP-002).
    scope: process.env.GEKKO_EGRESS_SCOPE !== undefined ? process.env.GEKKO_EGRESS_SCOPE.split("\n")
      : scopeEntries(readRegularFile(join(workspaceDir(rootDir(), valid), "scope.txt")) ?? ""),
    // Igual con los nombres (spec 034): un Pi en marcha manda los pares de su scope aprobado, "ip nombre" por línea.
    hosts: process.env.GEKKO_EGRESS_HOSTS !== undefined
      ? process.env.GEKKO_EGRESS_HOSTS.split("\n").filter((line) => line !== "").map((line) => line.split(" ") as [string, string])
      : scopePairs(readRegularFile(join(workspaceDir(rootDir(), valid), "scope.txt")) ?? ""),
  });
}

// ───────── acceso del operador a la red de la toolbox (spec 051, REQ-OP-004..005) ─────────
export const OP_SOCK_DEST = "/run/gekko-op";

export function opName(ws: string): string {
  return "gekko-op-" + ws;
}

export function opSockDir(root: string, ws: string): string {
  return join(root, ".gekko-state", "op-socks", ws);
}

export function opRunArgs(o: { name: string; image: string; root: string; wsDir: string; net: string; sockDir: string; authorization?: boolean }): string[] {
  if (!CONTAINER_ID.test(o.net)) throw new Error("opRunArgs necesita el ID de 64 hex del lateral de red");
  for (const p of [o.root, o.wsDir, o.sockDir]) {
    if (p.includes(":")) throw new Error(`la ruta '${p}' contiene ':' y no se puede montar`);
  }
  if (o.wsDir.includes(",")) throw new Error(`la ruta '${o.wsDir}' contiene ',' y no sirve como destino de tmpfs`);
  const tools = `${o.root}/.claude/tools`;
  return ["run", "-d", "--init", "--name", o.name, "--network", `container:${o.net}`, "--cap-drop=MKNOD",
    "-v", `${o.wsDir}:${o.wsDir}`,
    ...guardedFiles(o.authorization === true).flatMap((file) => ["-v", `${o.wsDir}/${file}:${o.wsDir}/${file}:ro`]),
    "--mount", `type=tmpfs,destination=${o.wsDir}/${SESSIONS_DIR},${SESSIONS_TMPFS_OPTIONS}`,
    "-v", `${tools}:${tools}:ro`,
    "-v", `${o.sockDir}:${OP_SOCK_DEST}`,
    "-w", o.wsDir, o.image, "sleep", "infinity"];
}

export function opMountsOk(inspectJson: string, root: string, wsDir: string, sockDir: string, authorization = false): boolean {
  const mounts = parseInspect(inspectJson)?.Mounts;
  if (!Array.isArray(mounts)) return false;
  const tools = `${root}/.claude/tools`;
  const rest = mounts.map((m) => `${m.Type}|${m.Source}|${m.Destination}|${m.RW}`).sort();
  const expected = [`bind|${wsDir}|${wsDir}|true`, `bind|${tools}|${tools}|false`, `bind|${sockDir}|${OP_SOCK_DEST}|true`,
    `tmpfs||${wsDir}/${SESSIONS_DIR}|true`,
    ...guardedFiles(authorization).map((file) => `bind|${wsDir}/${file}|${wsDir}/${file}|false`)].sort();
  return same(rest, expected);
}

export function opIsolationOk(entry: InspectEntry, image: ImageDefaults, net: string): boolean {
  return toolboxIsolationOk(entry, image, net);
}

// Al adjuntarse a un lateral YA en marcha sin repetir GEKKO_OVPN, se acepta un único montaje `:ro` en /vpn/target.ovpn
// cuyo origen en el host esté fuera del workspace (el lateral lo levantó Pi con VPN). Con `ovpn` explícito rige netIsolationOk.
export function netAttachOk(entry: InspectEntry, image: ImageDefaults, wsDir: string, ovpn?: string, realPath?: (p: string) => string): boolean {
  if (ovpn !== undefined) return netIsolationOk(entry, image, ovpn);
  if (netIsolationOk(entry, image, undefined)) return true;
  const mounts = entry.Mounts ?? [];
  if (mounts.length !== 1) return false;
  const m = mounts[0];
  if (m.Type !== "bind" || m.Destination !== OVPN_DEST || m.RW !== false || !m.Source || !isAbsolute(m.Source)) return false;
  const resolveReal = realPath ?? realpathSync;
  const toReal = (p: string) => { try { return realPathOrParent(p, resolveReal); } catch { return resolve(p); } };
  if ((toReal(m.Source) + sep).startsWith(toReal(wsDir) + sep)) return false;
  return netIsolationOk(entry, image, m.Source);
}

// Valida la forma exacta de `nft list ruleset` de la spec 030 (y 052 en modo `internet`): tablas, 4 ganchos en drop, sin
// accept extraños, con tun* bajo VPN y @private completo en ambas tablas + established,related bajo internet (sin VPN).
export function rulesetValid(listed: RunResult, vpnActive = false, mode: EgressMode = "scope"): boolean {
  return listed.code === 0 && validateNftRuleset(listed.out, vpnActive, mode, true);
}

function realEnsureOpSockDir(root: string, ws: string, uid: number): string {
  const stateDir = join(root, ".gekko-state");
  const baseDir = join(stateDir, "op-socks");
  const dir = opSockDir(root, ws);
  for (const p of [stateDir, baseDir, dir]) {
    try { lstatSync(p); }
    catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      mkdirSync(p, { mode: 0o700 });
    }
    let fd: number;
    try { fd = openSync(p, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
    catch { throw new CliError(`'${p}' debe ser un directorio real (no un enlace simbólico)`); }
    try {
      const st = fstatSync(fd);
      if (!st.isDirectory()) throw new CliError(`'${p}' debe ser un directorio real (no un enlace simbólico)`);
      if (st.uid !== uid) throw new CliError(`'${p}' no pertenece al usuario del operador`);
      fchmodSync(fd, 0o700);
    } finally { closeSync(fd); }
  }
  return dir;
}

export type EnsureOpOpts = {
  root: string; ws: string; mode: ExecMode; image: string; ovpn?: string;
  scope?: string[]; hosts?: [string, string][]; egress?: EgressMode; dns?: string[]; uid: number; run: Run;
  fs?: ToolboxFs; ensureSockDir?: (root: string, ws: string, uid: number) => string;
};

export function ensureOperator(o: EnsureOpOpts): { opId: string; netId: string; sockDir: string; vpnActive: boolean } {
  if (o.mode !== "toolbox") throw new CliError(`el workspace '${o.ws}' está en modo '${o.mode}': el acceso del operador sólo aplica en modo 'toolbox'`);
  const name = opName(o.ws), net = netName(o.ws), tb = toolboxName(o.ws);
  const wsDir = workspaceDir(o.root, o.ws);
  const fs = o.fs ?? realToolboxFs;
  const egress: EgressMode = o.egress ?? "scope";
  if (egress !== "scope" && egress !== "internet") throw new CliError(`modo de salida inválido '${String(egress)}'`);
  if (egress === "internet" && o.ovpn !== undefined) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está definida y no se puede combinar con salida 'internet' (mutuamente excluyentes: quita GEKKO_OVPN o cambia la salida a 'scope')`);
  let resolvArgs: string[] | null = null;
  if (egress === "internet") {
    try { resolvArgs = resolvUpdate(o.dns ?? [...DEFAULT_PUBLIC_DNS]); } catch (e) { throw new CliError((e as Error).message); }
  }
  if (o.ovpn !== undefined && !isAbsolute(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' debe ser una ruta absoluta`);
  const { authorization } = requireGuardedPaths(wsDir, fs);
  const sockDir = opSockDir(o.root, o.ws);
  const opArgs = (netId: string) => opRunArgs({ name, image: o.image, root: o.root, wsDir, net: netId, sockDir, authorization });
  let netArgs: string[];
  try { opArgs("0".repeat(64)); netArgs = netRunArgs({ name: net, image: o.image, ovpn: o.ovpn }); } catch (e) { throw new CliError((e as Error).message); }
  if (o.ovpn !== undefined && !isRegularFile(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' no es un archivo existente`);
  const realOr = (p: string): string => { try { return realPathOrParent(p, realpathSync); } catch { return resolve(p); } };
  if (o.ovpn !== undefined && (realOr(o.ovpn) + sep).startsWith(realOr(wsDir) + sep)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está dentro del workspace, que el modelo puede escribir: muévelo fuera`);
  // Se valida el directorio privado de sockets ANTES de llamar a docker (un enlace simbólico falla sin invocar nada).
  (o.ensureSockDir ?? realEnsureOpSockDir)(o.root, o.ws, o.uid);
  const entries = egressEntries(o.scope ?? []);
  const docker = o.run("docker", ["version", "--format", "{{.Server.Version}}"]);
  if (docker.code === 127) throw new CliError("docker no está instalado o no está en el PATH");
  if (docker.code !== 0) {
    throw new CliError(/permission denied/i.test(docker.err) ? "sin permiso para usar docker (¿tu usuario está en el grupo docker?)" : `docker no responde: ${firstLine(docker.err)}`);
  }
  const imageInspect = o.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", o.image]);
  if (imageInspect.code !== 0) throw new CliError(`falta la imagen ${o.image}: constrúyela con 'make -C toolbox build'`);
  const image = parseImageDefaults(imageInspect.out);
  const netSeen = inspectNamed(o.run, net), opSeen = inspectNamed(o.run, name);
  const netRunning = netSeen?.entry.State?.Running === true, opRunning = opSeen?.entry.State?.Running === true;
  let netId = "";
  if (netSeen !== null) {
    const netOk = netRunning ? netAttachOk(netSeen.entry, image, wsDir, o.ovpn) : netIsolationOk(netSeen.entry, image, o.ovpn);
    if (!netOk) throw new CliError(`ya existe un contenedor '${net}' con otros montajes o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${net}')`);
    netId = requireContainerId(netSeen.entry.Id ?? "", `docker inspect ${net}`);
  }
  const plan = opSeen === null ? toolboxPlan("absent", false)
    : toolboxPlan(opRunning ? "running" : "stopped", netSeen !== null && opMountsOk(opSeen.raw, o.root, wsDir, sockDir, authorization) && opIsolationOk(opSeen.entry, image, netId));
  if (plan === "refuse") throw new CliError(`ya existe un contenedor '${name}' con otros montajes, red o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${name}')`);
  const existingId = plan === "run" ? "" : requireContainerId(opSeen!.entry.Id ?? "", `docker inspect ${name}`);

  let remotes: VpnRemote[] | null = null, rules = "";
  if (!netRunning) {
    remotes = o.ovpn === undefined ? null : vpnRemotes(o.ovpn, o.run);
    try { rules = egressRules(entries, remotes, egress); } catch (e) { throw new CliError((e as Error).message); }
  }

  let vpnActive = false;
  if (netRunning) {
    // D1(a): el lateral ya está arriba (p. ej. con Pi abierto): se verifica el filtro vivo SIN pisarlo con scope.txt de disco.
    vpnActive = (netSeen!.entry.Mounts ?? []).some((m) => m.Destination === OVPN_DEST);
    if (egress === "internet" && vpnActive) throw new CliError(`el lateral '${net}' lleva VPN montada y no es compatible con salida 'internet'`);
    const listed = o.run("docker", ["exec", netId, "nft", "list", "ruleset"]);
    if (!rulesetValid(listed, vpnActive, egress)) throw new CliError(`el filtro de salida de '${net}' no está activo o no es el esperado (${firstLine(listed.err) || "reglas inválidas"}): sin filtro no hay acceso del operador`);
  }
  for (const dir of [wsDir, ...fs.ownedSubdirs(wsDir, o.uid)]) {
    const acl = o.run("setfacl", ["-m", `d:u:${o.uid}:rwx,u:${o.uid}:rwx`, dir]);
    if (acl.code !== 0) throw new CliError(`no se pudo aplicar la ACL a '${dir}' (${acl.code === 127 ? "falta setfacl" : firstLine(acl.err)})`);
  }
  if (!netRunning) {
    if (opRunning) {
      const stopped = o.run("docker", ["stop", existingId]);
      if (stopped.code !== 0) throw new CliError(`docker stop ${name} falló: ${firstLine(stopped.err)}`);
    }
    if (netSeen !== null) {
      const staleTb = inspectNamed(o.run, tb);
      if (staleTb?.entry.State?.Running === true && staleTb.entry.HostConfig?.NetworkMode === `container:${netId}` && CONTAINER_ID.test(staleTb.entry.Id ?? "")) {
        const stoppedTb = o.run("docker", ["stop", staleTb.entry.Id!]);
        if (stoppedTb.code !== 0) throw new CliError(`docker stop ${tb} falló: ${firstLine(stoppedTb.err)}`);
      }
    }
    const up = netSeen === null ? o.run("docker", netArgs) : o.run("docker", ["start", netId]);
    if (up.code !== 0) throw new CliError(`docker ${netSeen === null ? "run" : "start"} de '${net}' falló: ${firstLine(up.err)}`);
    if (netSeen === null) netId = requireContainerId(up.out.trim(), "docker run");
    vpnActive = o.ovpn !== undefined;
    const loaded = o.run("docker", ["exec", netId, "nft", rules]);
    const listed = loaded.code === 0 ? o.run("docker", ["exec", netId, "nft", "list", "ruleset"]) : loaded;
    if (!rulesetValid(listed, vpnActive, egress)) {
      o.run("docker", ["stop", netId]);
      throw new CliError(`no se pudo cargar el filtro de salida en '${net}' (${loaded.code === 127 ? "falta nft en la imagen: reconstrúyela con 'make -C toolbox build'" : firstLine(listed.err) || "el filtro releído no es el esperado"}): sin filtro no hay acceso del operador`);
    }
    if (resolvArgs !== null) {
      const dnsWritten = o.run("docker", ["exec", netId, ...resolvArgs]);
      if (dnsWritten.code !== 0) {
        o.run("docker", ["stop", netId]);
        throw new CliError(`no se pudo configurar /etc/resolv.conf en '${net}': ${firstLine(dnsWritten.err)}`);
      }
    }
    if (o.hosts !== undefined && o.hosts.length > 0) {
      const named = o.run("docker", ["exec", netId, ...hostsUpdate(o.hosts)]);
      if (named.code !== 0) throw new CliError(`no se pudieron escribir los nombres del scope en /etc/hosts de '${net}': ${firstLine(named.err)}`);
    }
    if (o.ovpn !== undefined && o.run("docker", ["exec", netId, "pgrep", "-x", "openvpn"]).code !== 0) {
      for (const r of (remotes ?? []).filter((x, i, all) => x.host !== undefined && all.findIndex((y) => y.host === x.host) === i)) {
        const pinned = o.run("docker", ["exec", netId, "sh", "-c", 'printf "%s %s\\n" "$1" "$2" >> /etc/hosts', "_", r.ip, r.host!]);
        if (pinned.code !== 0) throw new CliError(`no se pudo fijar '${r.host}' en /etc/hosts de '${net}': ${firstLine(pinned.err)}`);
      }
      const vpn = o.run("docker", ["exec", "-d", netId, "openvpn", "--config", OVPN_DEST, "--log", "/tmp/openvpn.log"]);
      if (vpn.code !== 0) throw new CliError(`no se pudo arrancar OpenVPN en '${net}': ${firstLine(vpn.err)}`);
    }
  }

  if (plan === "reuse" && netRunning) return { opId: existingId, netId, sockDir, vpnActive };
  const started = plan === "run" ? o.run("docker", opArgs(netId)) : o.run("docker", ["start", existingId]);
  if (started.code !== 0) throw new CliError(`docker ${plan === "run" ? "run" : "start"} de '${name}' falló: ${firstLine(started.err)}`);
  const opId = plan === "run" ? requireContainerId(started.out.trim(), "docker run") : existingId;
  return { opId, netId, sockDir, vpnActive };
}

function opCommand(ws: string | undefined): string {
  const valid = requireName(ws);
  const wsDir = checkWorkspace(valid);
  const mode = readExecMode(wsDir);
  const { egress, ovpn } = resolveEffectiveOvpn(rootDir(), valid, process.env.GEKKO_OVPN);
  let dns: string[] | undefined;
  if (egress === "internet") {
    try { dns = parsePublicDns(process.env.GEKKO_DNS); } catch (e) { throw new CliError((e as Error).message); }
  }
  const res = ensureOperator({
    root: rootDir(), ws: valid, mode, image: process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest",
    ovpn, egress, dns, uid: process.getuid!(), run: realRun,
    scope: scopeEntries(readRegularFile(join(wsDir, "scope.txt")) ?? ""),
    hosts: scopePairs(readRegularFile(join(wsDir, "scope.txt")) ?? ""),
  });
  return `${res.opId}\t${res.netId}\t${res.sockDir}\t${res.vpnActive ? "vpn" : "novpn"}`;
}

async function runCli(argv: string[]): Promise<number> {
  const [command, name, ...rest] = argv;
  try {
    switch (command) {
      case "pick": {
        const lines = stdinLines();
        const picked = await pickFlow(realPickIo(lines));
        lines.close();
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
        console.log(workspacePromptBlock(requireName(name), dir, mode, undefined, /^(?:1|true|yes)$/i.test(process.env.GEKKO_ALLOW_SUBAGENTS ?? ""), egressArg, osShells));
        return 0;
      }
      case "mode": console.log(name === WS_NONE ? "os" : readExecMode(checkWorkspace(name))); return 0;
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
      case "toolbox": console.log(toolboxCommand(name)); return 0;
      case "op": console.log(opCommand(name)); return 0;
      case "egress-scope": { // el texto nft que reemplaza el conjunto `scope` del filtro; argumentos = entradas IPv4/CIDR
        console.log(egressScopeUpdate(egressEntries(name === undefined ? [] : [name, ...rest])));
        return 0;
      }
      case "touch": checkWorkspace(name); recordLastUsed(name!); return 0;
      case "coord-launch": return coordLaunchCli([name, ...rest].filter((x): x is string => x !== undefined));
      case "coord-close": return coordCloseCli([name, ...rest].filter((x): x is string => x !== undefined));
      default:
        throw new CliError("uso: gekko-workspace.ts <pick | check <nombre> | new <nombre> [--exec os|toolbox] [--egress scope|internet] [--ovpn ruta] [objetivo…] | mode <nombre|none> | egress <nombre|none> | ovpn <nombre|none> | toolbox <nombre> | op <nombre> | egress-scope [entrada…] | scope <nombre> | prompt <nombre> <os|toolbox> [scope|internet] | prompt none | touch <nombre> | coord-launch … | coord-close …>");
    }
  } catch (e) {
    if (!(e instanceof CliError)) throw e;
    process.stderr.write(`gekko-workspace: ${e.message}\n`);
    return 1;
  }
}

// ───────── coordinación multimodelo (spec 073A) ─────────
export const COORD_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const COORD_REASON_RE = /^[a-z0-9_]{1,48}$/;
const CTRL_RE = /[\x00-\x1f\x7f]/g;

function isExecutableFile(p: string): boolean {
  if (!p || !isAbsolute(p) || /[\x00-\x1f\x7f]/.test(p)) return false;
  try {
    if (!statSync(p).isFile()) return false;
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function resolvePythonBin(env: NodeJS.ProcessEnv = process.env, isExec: (p: string) => boolean = isExecutableFile): string {
  const override = env.GEKKO_PYTHON;
  if (typeof override === "string" && override !== "" && isExec(override)) return override;
  const home = typeof env.HOME === "string" && env.HOME !== "" ? env.HOME : homedir();
  const venvPy = join(home, ".local", "share", "gekko", "venv", "bin", "python3");
  if (isExec(venvPy)) return venvPy;
  return "python3";
}

export function writeCoordStateFile(stateFile: string, obj: Record<string, unknown>): void {
  mkdirSync(dirname(stateFile), { recursive: true, mode: 0o700 });
  writePrivateRegularFile(stateFile, JSON.stringify(obj) + "\n", "el estado de coordinación");
}

function cleanCoordText(raw: string, maxLen = 128): string {
  return raw.replace(CTRL_RE, "").trim().slice(0, maxLen);
}

export type CoordLaunchResult =
  | { exitCode: 0; warnings: string[] }
  | { exitCode: 1; error: string };

export function parseCoordLaunchReply(
  raw: string,
  opts: { workspace: string; requestedName?: string | null; model: string },
): { result: CoordLaunchResult; fallbackState?: Record<string, unknown> } {
  const safeWs = opts.workspace === WS_NONE || validWorkspaceName(opts.workspace) ? opts.workspace : "?";
  const reqName = typeof opts.requestedName === "string" && COORD_NAME_RE.test(opts.requestedName) ? opts.requestedName : null;
  const safeModel = cleanCoordText(opts.model, 128) || "?";
  const fallback = (reason: string) => ({
    result: { exitCode: 0 as const, warnings: [`coordinación no disponible: ${reason}`] },
    fallbackState: { v: 1, state: "degraded", workspace: safeWs, reason, requested_name: reqName },
  });

  let parsed: unknown;
  try {
    const trimmed = raw.trim();
    if (!trimmed) return fallback("unavailable");
    parsed = JSON.parse(trimmed);
  } catch {
    return fallback("unavailable");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return fallback("unavailable");
  const obj = parsed as Record<string, unknown>;

  if (obj.ok === false) {
    const code = typeof obj.code === "string" && COORD_REASON_RE.test(obj.code) ? obj.code : "unavailable";
    if (code === "name_taken") {
      return {
        result: {
          exitCode: 1,
          error: `error: ya hay una sesión viva con el nombre '${reqName ?? "?"}' en el workspace '${safeWs}'; Pi no arranca.`,
        },
      };
    }
    if (code === "invalid_name") {
      return {
        result: {
          exitCode: 1,
          error: "error: GEKKO_SESSION_NAME inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31}); Pi no arranca.",
        },
      };
    }
    return fallback(code);
  }

  if (obj.ok === true) {
    if (obj.state === "not_configured") return { result: { exitCode: 0, warnings: [] } };
    if (obj.state === "degraded") {
      const reason = typeof obj.reason === "string" && COORD_REASON_RE.test(obj.reason) ? obj.reason : "unavailable";
      return {
        result: {
          exitCode: 0,
          warnings: [`coordinación no disponible: ${reason} (tablero y escrituras bloqueados hasta /gekko-coord replace-session)`],
        },
      };
    }
    if (obj.state === "active") {
      const warnings: string[] = [];
      if (Array.isArray(obj.other_provider_models)) {
        const others = obj.other_provider_models
          .filter((m): m is string => typeof m === "string")
          .map((m) => cleanCoordText(m, 128))
          .filter((m) => m.length > 0);
        if (others.length > 0) {
          warnings.push(`Provider con otro modelo activo (${others.join(", ")}; esta sesión usa ${safeModel}) — posible recarga en el servidor`);
        }
      }
      return { result: { exitCode: 0, warnings } };
    }
  }

  return fallback("unavailable");
}

function parseFlagArgs(argv: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (!tok.startsWith("--")) throw new CliError(`argumento inesperado: ${tok}`);
    const key = tok.slice(2);
    const val = argv[i + 1];
    if (val === undefined) throw new CliError(`falta valor para --${key}`);
    out[key] = val;
    i += 1;
  }
  return out;
}

export type CoordCliRunner = (file: string, args: string[]) => { code: number | null; out: string };
const defaultCoordCliRunner: CoordCliRunner = (file, args) => {
  const r = spawnSync(file, args, { encoding: "utf-8", timeout: 10000, maxBuffer: 65536 });
  return { code: r.status, out: r.stdout ?? "" };
};

export function coordLaunch(
  opts: { root: string; workspace: string; name?: string; provider: string; model: string; llmUrl: string; modelsFile: string; stateFile: string },
  run: CoordCliRunner = defaultCoordCliRunner,
  writeState: (p: string, obj: Record<string, unknown>) => void = writeCoordStateFile,
): CoordLaunchResult {
  if (opts.name !== undefined && opts.name !== "" && !COORD_NAME_RE.test(opts.name)) {
    return {
      exitCode: 1,
      error: "error: GEKKO_SESSION_NAME inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31}); Pi no arranca.",
    };
  }
  const pyArgs = [
    "-I", "-B", join(opts.root, ".claude", "tools", "coord.py"), "session-start",
    "--root", opts.root,
    "--workspace", opts.workspace,
    ...(opts.name ? ["--name", opts.name] : []),
    "--provider", opts.provider,
    "--model", opts.model,
    "--llm-url", opts.llmUrl,
    "--models-file", opts.modelsFile,
    "--state-file", opts.stateFile,
  ];
  let out = "";
  try {
    const r = run(resolvePythonBin(), pyArgs);
    out = r.out;
  } catch {
    out = "";
  }
  const { result, fallbackState } = parseCoordLaunchReply(out, {
    workspace: opts.workspace,
    requestedName: opts.name ?? null,
    model: opts.model,
  });
  if (fallbackState !== undefined) {
    try { writeState(opts.stateFile, fallbackState); } catch { /* fail-closed warning already emitted */ }
  }
  return result;
}

function coordLaunchCli(argv: string[]): number {
  const f = parseFlagArgs(argv);
  const root = f.root ?? rootDir();
  const workspace = f.workspace ?? WS_NONE;
  const stateFile = f["state-file"] ?? "";
  if (!stateFile || !isAbsolute(stateFile) || /[\x00-\x1f\x7f]/.test(stateFile)) {
    throw new CliError("coord-launch requiere --state-file absoluto válido");
  }
  const res = coordLaunch({
    root,
    workspace,
    ...(f.name !== undefined && f.name !== "" ? { name: f.name } : {}),
    provider: f.provider ?? "",
    model: f.model ?? "",
    llmUrl: f["llm-url"] ?? "",
    modelsFile: f["models-file"] ?? "",
    stateFile,
  });
  if (res.exitCode !== 0) {
    process.stderr.write(`${res.error}\n`);
    return 1;
  }
  for (const w of res.warnings) process.stdout.write(`${w}\n`);
  return 0;
}

function coordCloseCli(argv: string[]): number {
  const f = parseFlagArgs(argv);
  const root = f.root ?? rootDir();
  const stateFile = f["state-file"] ?? "";
  if (!stateFile || !isAbsolute(stateFile) || /[\x00-\x1f\x7f]/.test(stateFile)) return 0;
  try {
    defaultCoordCliRunner(resolvePythonBin(), [
      "-I", "-B", join(root, ".claude", "tools", "coord.py"), "session-close",
      "--root", root,
      "--state-file", stateFile,
    ]);
  } catch { /* best-effort idempotent close */ }
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}
