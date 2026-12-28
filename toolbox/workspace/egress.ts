// Salida filtrada (specs 030 y 052): reglas de nft a partir del scope y modo scope | internet.
// Persistencia por workspace bajo <raíz>/.gekko-state/egress/<ws> (fuera del workspace montado en el contenedor),
// default fail-closed ("scope"), validación de DNS público y rangos IPv4 privados/locales negados en modo "internet".
import { join } from "node:path";
import { closeSync, constants, fchmodSync, fstatSync, ftruncateSync, lstatSync, mkdirSync, openSync, readFileSync, fsyncSync, writeFileSync } from "node:fs";
import { CliError, type EgressMode, validWorkspaceName } from "./base.ts";
import { OVPN_DEST } from "./exec.ts";

// La misma lectura de una IPv4 que `ipToInt` del guard (REQ-SCP-005 no cambia al usar este parser).
export function ipv4Int(text: unknown): number | null {
  const m = typeof text === "string" ? /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text) : null;
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  return o.some((x) => x > 255) ? null : ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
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

export function parseEgressMode(text: string | null): EgressMode | null {
  if (text === null) return "scope";
  const word = text.trim();
  return word === "scope" || word === "internet" ? word : null;
}

export function egressModePath(root: string, ws: string): string {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  return join(root, ".gekko-state", "egress", ws);
}

export function checkStateSubdir(root: string, sub: "egress" | "ovpn" | "telegram" | "onboarding" | "targets" | null, create: boolean): void {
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

export function writePrivateRegularFile(path: string, text: string, label: string): void {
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
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) throw new Error(`'${path}' no es un archivo regular sin enlaces: no se escribe ${label}`);
    fchmodSync(fd, 0o600);
    const data = Buffer.from(text);
    writeFileSync(fd, data);
    ftruncateSync(fd, data.length);
    fsyncSync(fd);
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

// Rangos IPv4 privados/locales/especiales negados también en modo `internet` (salvo los que estén en scope.txt).
// RFC 5737 queda fuera para las pruebas locales de toolbox-test.sh sin depender de internet externo.
export const PRIVATE_IPV4_CIDRS = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
  "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24",
  "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
] as const;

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
