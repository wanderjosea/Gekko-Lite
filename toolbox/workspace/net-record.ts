// Registro de red (spec 039, REQ-WS-016).
import { join } from "node:path";
import { closeSync, constants, fstatSync, ftruncateSync, mkdirSync, openSync, writeSync } from "node:fs";
import { validWorkspaceName } from "./base.ts";
import { ipv4Int } from "./egress.ts";
import { type ExecMode, netName } from "./exec.ts";

// Qué interfaces y rutas IPv4 tiene el lado donde corren las shells del modelo: el host en modo `os`, la red del workspace
// en `toolbox` (leída del LATERAL gekko-net-<ws>: comparte el netns con el contenedor del modelo, pero en éste el modelo es
// root y puede cambiar `ip`). Una línea por captura en <raíz>/.gekko-state/net.<ws>.jsonl; el módulo de reportes la lee
// para rotular las direcciones del «Mapa». Nada sale de la salida de una shell del modelo ni de scope.txt.
export type IpAddr = { dev: string | null; ip: number; prefix: number | null; brd: number | null };
export type IpRoute = { dst: number; prefix: number; via: number | null; dev: string };
const DEV_RE = /^[A-Za-z0-9_.-]{1,15}$/;
export const NET_RECORD_ADDRS_MAX = 64, NET_RECORD_ROUTES_MAX = 256, NET_RECORD_FILE_MAX = 1024 * 1024;
const intIp = (n: number): string => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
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

// Una línea del registro, o null (ninguna línea): salida ilegible, o más direcciones o rutas que los topes.
export function netRecordLine(mode: ExecMode, addrJson: string, routeJson: string, t: Date): string | null {
  const parsed = parseIpAddr(addrJson), routes = parseIpRoute(routeJson);
  if (parsed === null || routes === null) return null;
  const addrs = parsed.filter((a) => a.dev !== null && a.prefix !== null);
  if (addrs.length > NET_RECORD_ADDRS_MAX || routes.length > NET_RECORD_ROUTES_MAX) return null;
  return JSON.stringify({
    t: t.toISOString(), mode,
    addrs: addrs.map((a) => ({ dev: a.dev, ip: intIp(a.ip), prefix: a.prefix, brd: a.brd === null ? null : intIp(a.brd) })),
    routes: routes.map((r) => ({ dst: intIp(r.dst), prefix: r.prefix, via: r.via === null ? null : intIp(r.via), dev: r.dev })),
  });
}

export function netRecordPath(root: string, ws: string): string {
  return join(root, ".gekko-state", `net.${ws}.jsonl`);
}

// Agrega la línea sin seguir enlaces y sólo a un archivo regular (0600). Pasado NET_RECORD_FILE_MAX, el archivo queda con la línea nueva sola.
export function appendNetRecord(root: string, ws: string, line: string): void {
  if (!validWorkspaceName(ws)) throw new Error(`nombre de workspace inválido: ${ws}`);
  mkdirSync(join(root, ".gekko-state"), { recursive: true, mode: 0o700 });
  const fd = openSync(netRecordPath(root, ws), constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error("el registro de red no es un archivo regular");
    if (stat.size + line.length + 1 > NET_RECORD_FILE_MAX) ftruncateSync(fd, 0);
    writeSync(fd, line + "\n");
  } finally { closeSync(fd); }
}

export type NetRun = (file: string, args: string[], timeoutMs: number) => Promise<{ code: number | null; out: string }>;
// Captura y agrega una línea. En `toolbox` lee el lateral; en `os`, el host. Devuelve si escribió; nunca lanza.
export async function captureNetRecord(run: NetRun, root: string, ws: string, mode: ExecMode, now: () => Date = () => new Date()): Promise<boolean> {
  try {
    if (!validWorkspaceName(ws)) return false;
    const ip = (what: string) => (mode === "toolbox" ? run("docker", ["exec", netName(ws), "ip", "-4", "-json", what], 3000) : run("ip", ["-4", "-json", what], 3000));
    const addr = await ip("addr"), route = await ip("route");
    if (addr.code !== 0 || route.code !== 0) return false;
    const line = netRecordLine(mode, addr.out, route.out, now());
    if (line === null) return false;
    appendNetRecord(root, ws, line);
    return true;
  } catch { return false; }
}
