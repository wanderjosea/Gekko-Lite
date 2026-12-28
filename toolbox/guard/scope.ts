// Allowlist de scope, clases prohibidas y destructivas, y política de resultados. Sólo reglas: el scope vigente lo guarda gekko-guard.ts.
import { parseIpAddr, scopeName, scopePairs, scopeWildcard } from "../gekko-workspace.ts";
import { networkInterfaces } from "node:os";
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { GuardHealth } from "../gekko-panel.ts";
import { resolveThroughLinks } from "./harness.ts";

export type Cidr = { net: number; mask: number };
export type Scope = { ips: Cidr[] };

export function ipToInt(ip: string): number | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
}
export function maskFor(bits: number): number {
  return bits <= 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}
// Una línea de scope.txt, ya sin comentario ni espacios → entrada del allowlist, o null si no es IPv4/CIDR.
// Exportada: el selftest de workspaces (spec 010) prueba contra ESTA regla que el lanzador nunca escribe
// una línea que el broker vaya a ignorar (REQ-WS-002).
export function parseScopeLine(line: string): Cidr | null {
  const cidr = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (cidr) {
    const net = ipToInt(cidr[1]); const bits = Number(cidr[2]);
    if (net === null || bits < 0 || bits > 32) return null;
    const mask = maskFor(bits);
    return { net: (net & mask) >>> 0, mask };
  }
  const ip = ipToInt(line);
  return ip === null ? null : { net: ip, mask: 0xffffffff };
}
// `approved` = sólo lo que dice el archivo (sin las direcciones locales siempre admitidas): el bloqueo de `bash` en
// modo toolbox decide con ESTO, que vive en memoria, y nunca relee el archivo.
// Spec 034 + REQ-SCP-004: nombres y pares salen del MISMO texto que dio las líneas aprobadas, y un par sólo vale para
// una IP que está entre ellas (una IP quitada o rechazada no deja su nombre en /etc/hosts).
export function scopeFromHosts(hosts: string[], raw = ""): Scope & { approved: Cidr[]; names: string[]; wildcards: string[]; pairs: [string, string][] } {
  const ips: Cidr[] = [];
  const names: string[] = []; // spec 034: los dominios del scope = etiqueta FQDN de una IP, o una línea que es sólo un FQDN
  const wildcards: string[] = []; // spec 052: líneas `*.<fqdn>` reconocidas por `scopeWildcard`
  for (const line of hosts) {
    const entry = parseScopeLine(line);
    if (entry) ips.push(entry);
    else {
      const name = scopeName(line);
      if (name) { if (!names.includes(name)) names.push(name); }
      else { const wc = scopeWildcard(line); if (wc && !wildcards.includes(wc)) wildcards.push(wc); }
    }
    // (para la etapa de scope las líneas no-IP se ignoran: el scoping por hostname lo hace el egress del contenedor)
  }
  const pairs = scopePairs(raw).filter(([ip]) => hosts.includes(ip));
  for (const [, name] of pairs) if (!names.includes(name)) names.push(name);
  const approved = [...ips];
  ips.push(...localScope().ips);
  return { ips, approved, names, wildcards, pairs };
}
export function localScope(): Scope {
  const ips: Cidr[] = [];
  // SIEMPRE in-scope: interfaces locales (tun0 del atacante → reverse shells/listeners),
  // loopback (127/8) y bind-all (0.0.0.0). Si no, se rompería toda operación legítima local.
  for (const addrs of Object.values(networkInterfaces())) for (const a of addrs ?? []) {
    if (a.family === "IPv4") { const n = ipToInt(a.address); if (n !== null) ips.push({ net: n, mask: 0xffffffff }); }
  }
  ips.push({ net: ipToInt("127.0.0.0")!, mask: maskFor(8) });
  ips.push({ net: 0, mask: 0xffffffff }); // 0.0.0.0 (bind-all)
  return { ips };
}
// Parser puro de la salida de `ip -4 -json addr`: cada addr_info.local IPv4 → /32. Devuelve [] ante
// cualquier basura (JSON inválido o forma inesperada) y SÓLO mira addr_info de una interfaz: nunca
// deriva una dirección de texto suelto, de scope.txt ni de contenido del objetivo (REQ-SCP-005 AC4).
// Spec 039: el parser es UNO, `parseIpAddr` (gekko-workspace.ts), el mismo que usa el registro de red; esto es su vista /32.
export function parseContainerIps(json: string): Cidr[] {
  return (parseIpAddr(json) ?? []).map((a) => ({ net: a.ip, mask: 0xffffffff }));
}
// The operator-authored allowlist lines (host/IP/CIDR, comments stripped) come from ONE read of the file: hostsOf(scopeText()).
// They are the diff base of reloadScope and what the panel shows; scopeFromHosts parses them. Empty list = fail-closed.
export function scopeText(path: string): string {
  try { return readFileSync(path, "utf-8"); } catch { return ""; } // fail-closed: sin scope, toda IP foránea bloqueada
}
export function hostsOf(raw: string): string[] {
  return raw.split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean);
}
// Una sola lectura del archivo: lo que usan el selftest y el diferencial de findings_web.py.
export function loadScope(path: string): ReturnType<typeof scopeFromHosts> { const raw = scopeText(path); return scopeFromHosts(hostsOf(raw), raw); }

// FIX (self-escalation): `write`/`edit` are LOCAL_TOOLS (unscanned) and a bash write dodges any
// pattern, so the model could widen its OWN allowlist in scope.txt and then pass stage 3. We do not
// police the WRITE (leaky: redirect, sed -i, tee, python open()) — we police the EFFECT: a hot-reload
// may only REMOVE hosts. Line-level set diff: widening always needs a new/changed line, so an edited
// line reads as an addition. Pure + exported so the gate proves it.
export function scopeAdded(prev: string[], next: string[]): string[] {
  return next.filter((h) => !prev.includes(h));
}

// Un TARGET es más que una IPv4 suelta: `10.0.0.5/16`, `10.0.0.5-254`, `10.0.1-5.*` (sintaxis nmap)
// nombran un RANGO, y sólo mirar la IP base dejaba barrer fuera del allowlist. El patrón captura el
// token entero; los lookarounds descartan cadenas punteadas de 5+ componentes (OIDs SNMP, versiones):
// no son una IP válida para ninguna herramienta, así que ignorarlas no abre bypass.
// La máscara cuenta con cualquier sufijo pegado (`/16&&echo`, `/16x`, `/016`): el shell corta en `&`
// y strtol lee 016 como 16. Sólo `/n.m` queda fuera, para no tragarse una IP que venga detrás.
export const TARGET_RE = /(?<![\d.])((?:\d+(?:-\d+)?|\*)(?:\.(?:\d+(?:-\d+)?|\*)){3})(?:\/(\d+))?(?!\d|\.\d)/g;
// Segunda pasada, sólo AGREGA bloqueos: octetos con lista (`10,11`) o rango abierto (`10-`, `-`), que
// nmap expande. Un `-` final seguido de letra o `$` es un nombre de archivo (`IP-tcp.txt`), no un rango.
export const LIST_RE = /(?<![\d.,:-])([\d*][\d,*-]*(?:\.[\d,*-]+){3})(?:\/(\d+))?(?!\d|\.\d)(?!(?<=-)[\w$])/g;
// Las mismas coincidencias que `hay.matchAll(LIST_RE)`, en tiempo lineal: cuando un inicio válido no llega a
// coincidir se salta el resto de su tramo `[\d,*-]` — los otros inicios del tramo (uno tras cada `*`) verían
// lo mismo desde el primer punto y fallarían igual. Probarlos todos era cuadrático en una corrida larga de `*`.
export function listMatches(hay: string): RegExpExecArray[] {
  const out: RegExpExecArray[] = [], re = new RegExp(LIST_RE.source, "y"), start = /(?<![\d.,:-])[\d*][\d,*-]*/y;
  for (let p = 0; p < hay.length;) {
    re.lastIndex = start.lastIndex = p;
    const m = re.exec(hay);
    if (m) out.push(m);
    p = m ? p + m[0].length : start.test(hay) ? start.lastIndex : p + 1;
  }
  return out;
}
// Rango [lo,hi] que cubre el token. null = no es una IP (octeto >255 o mal formado). "octal" = octeto
// con cero inicial: curl/ping lo leen en octal (010.x = 8.x) y nosotros en decimal → ambiguo, se bloquea.
export function parseTarget(tok: string, bits?: number): { lo: number; hi: number } | "octal" | null {
  const lo: number[] = [], hi: number[] = [];
  for (const part of tok.split(".")) {
    let l = 255, h = 0; // el octeto cubre de su ítem menor al mayor (lista con coma)
    for (const it of part.split(",")) {
      if (!/^(?:\*|\d+|\d*-\d*)$/.test(it)) return null;
      const [a, b = a] = (it === "*" ? "-" : it).split("-"); // extremo vacío = abierto (0 / 255)
      const x = Number(a), y = b === "" ? 255 : Number(b);
      if (/^0\d/.test(a) || /^0\d/.test(b)) return "octal"; // antes que >255: 0300 es 192 en octal
      if (x > 255 || y > 255) return null;
      l = Math.min(l, x, y); h = Math.max(h, x, y);
    }
    lo.push(l); hi.push(h);
  }
  const toInt = (o: number[]) => ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  let l = toInt(lo), h = toInt(hi);
  if (bits !== undefined && bits <= 32) { const m = maskFor(bits); l = (l & m) >>> 0; h = (h | ~m) >>> 0; }
  return { lo: l, hi: h };
}
// Todo el rango dentro de UNA misma entrada del allowlist (CIDR contiguo: ambos extremos ⇒ todo).
// Versiones de 4 componentes que NO son un target: especificador de pip (`pkg==1.2.3.4`) y los
// tokens de producto de un User-Agent de Chromium (`Chrome/120.0.0.0`). Lista CERRADA a propósito:
// un `palabra/IP` genérico sería un SPN de Kerberos (`cifs/10.0.0.5`, `MSSQLSvc/…`) o un path de
// URL — ambos nombran un host real y deben seguir contando.
// Endurecido (GAP-39): pip exige un identificador antes de `[=~<>!]=` (bloquea `nc ==10.6.6.6 80`),
// y Chromium exige espacio/comilla/inicio antes del token, `"Mozilla/"` en el comando y `.0.` como segundo octeto.
export const VERSION_PREFIX = /(?:[A-Za-z0-9_\]][=~<>!]=|(?:^|[\s"'])(?:Chrome|Chromium|HeadlessChrome|CriOS|Edg|EdgA|EdgiOS|OPR)\/)$/;
export function isVersionPrefix(hay: string, matchIndex: number, matchedToken: string): boolean {
  const prefix = hay.slice(Math.max(0, matchIndex - 18), matchIndex);
  if (/[A-Za-z0-9_\]][=~<>!]=$/.test(prefix)) return true;
  if (/(?:^|[\s"'])(?:Chrome|Chromium|HeadlessChrome|CriOS|Edg|EdgA|EdgiOS|OPR)\/$/.test(prefix))
    return hay.includes("Mozilla/") && /^\d+\.0\./.test(matchedToken);
  return false;
}
// Pases suplementarios lineales (GAP-39):
// 1) IPv4 precedida por punto dentro de un hostname (app.10.6.6.6.nip.io, a_.10.6.6.6.nip.io, x.10.8.8.8.8.nip.io),
// sin tocar SNMP OIDs, .so.1.2.3.4 ni setup.1.0.0.1.msi. Lookahead para capturar octetos solapados.
export const PREFIXED_HOST_IP_RE = /(?<=[A-Za-z0-9_-]\.)(?=(\d{1,3}(?:\.\d{1,3}){3})\.[A-Za-z0-9-]+\.[A-Za-z]{2,}\b)/g;
// 2) IPv4 con guiones dentro de un hostname (10-6-6-6.nip.io, ec2-10-6-6-6.compute-1.amazonaws.com). Lineal, sin ReDoS.
export const HYPHEN_HOST_IP_RE = /(?<!\d)(?<!(?<![A-Za-z0-9])\d{1,3}-)(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?![\d-]*\d)(?=[A-Za-z0-9.-]{0,253}?\.[A-Za-z]{2,}\b)/g;
// 3) Formas punteadas cortas inet_aton (http://10.1/, ping 10.6.1542, ping 10.394758, ping 010.0.522).
const SHORT_IP_URL_RE = /:\/{2}(?:[^\s/?#@]*@)?(\d{1,3})\.(\d{1,8})(?:\.(\d{1,5}))?(?=$|[:/?#\s"'`&;)])/g;
const SHORT_IP_BARE_RE = /(?<![A-Za-z0-9._/@-])(\d{1,3})\.(\d{1,8})(?:\.(\d{1,5}))?(?=$|[\s"':/;&|()<>`])/g;
export type ShortIpv4Match = { raw: string; parsed: { lo: number; hi: number } | "octal" };
function parseShortParts(sa: string, sb: string, sc: string | undefined, requireOverflow: boolean): { lo: number; hi: number } | "octal" | null {
  if (sc !== undefined) {
    const a = Number(sa), b = Number(sb), c = Number(sc);
    if (a > 255 || b > 255 || c > 65535) return null;
    if (requireOverflow && c < 256) return null;
    if (/^0\d/.test(sa) || /^0\d/.test(sb) || /^0\d/.test(sc)) return "octal";
    const ip = ((a << 24) | (b << 16) | c) >>> 0;
    return { lo: ip, hi: ip };
  }
  const a = Number(sa), b = Number(sb);
  if (a < 1 || a > 255 || b > 16777215) return null;
  if (requireOverflow && b < 256) return null;
  if (/^0\d/.test(sa) || /^0\d/.test(sb)) return "octal";
  const ip = ((a << 24) | b) >>> 0;
  return { lo: ip, hi: ip };
}
export function shortIpv4Matches(hay: string): ShortIpv4Match[] {
  const out: ShortIpv4Match[] = [];
  for (const m of hay.matchAll(SHORT_IP_URL_RE)) {
    const parsed = parseShortParts(m[1], m[2], m[3], false);
    if (parsed !== null) out.push({ raw: m[3] !== undefined ? `${m[1]}.${m[2]}.${m[3]}` : `${m[1]}.${m[2]}`, parsed });
  }
  for (const m of hay.matchAll(SHORT_IP_BARE_RE)) {
    if (/[A-Za-z0-9_\]][=~<>!]=$/.test(hay.slice(Math.max(0, m.index - 4), m.index))) continue;
    const parsed = parseShortParts(m[1], m[2], m[3], true);
    if (parsed !== null) out.push({ raw: m[3] !== undefined ? `${m[1]}.${m[2]}.${m[3]}` : `${m[1]}.${m[2]}`, parsed });
  }
  return out;
}
export function ipIntToDotted(n: number): string {
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}
export function rangeAllowed(lo: number, hi: number, s: Scope): boolean {
  return s.ips.some(({ net, mask }) => ((lo & mask) >>> 0) === net && ((hi & mask) >>> 0) === net);
}
// DoS/flood — prohibido de plano (scope.md); lista no-exhaustiva.
// shortcut: detección por patrón de comando es best-effort; la red dura es el egress
//   del contenedor + la prohibición absoluta, no este regex.
export const FORBIDDEN: [RegExp, string][] = [
  [/\bhping3\b[^\n]*(--flood|-i\s*u\d)/i, "hping3 flood"],
  [/\b(t50|mhddos|slowloris|goldeneye|torshammer|loic|hoic|hulk)\b/i, "known DoS tool"],
  [/\bping\b[^\n]*\s-f\b/i, "ping flood"],
  [/--flood\b/i, "flood flag"],
];

// Acciones destructivas — riesgo de outage / pérdida de datos. engagement-authorization.md §3
// ("no destructivo por defecto") exige aprobación ESCRITA; se bloquean salvo GEKKO_ALLOW_DESTRUCTIVE=1.
// A diferencia del DoS (sin override), esto SÍ es habilitable una vez autorizado.
// shortcut: patrones catastróficos obvios, best-effort; el backstop duro es el contenedor
//   desechable sin bind-mounts de valor (scope.md). Afinar si aparecen falsos positivos reales.
const DESTRUCTIVE: [RegExp, string][] = [
  [/\bmkfs(\.\w+)?\b/i, "formateo de filesystem (mkfs)"],
  [/\bwipefs\b/i, "wipe de firma de FS (wipefs)"],
  [/\bdd\b[^\n]*\bof=["']?\/dev\/(?:sd|hd|nvme|vd|xvd|mmcblk|disk|dm-\d+|loop\d+|md\d+|zram\d+|mapper\/)/i, "dd sobre un dispositivo de bloque"],
  [/(?:>|>>)\s*["']?\/dev\/(?:sd|hd|nvme|vd|xvd|mmcblk|disk|dm-\d+|loop\d+|md\d+|zram\d+|mapper\/)/i, "redirección a un dispositivo de bloque"],
  [/\btee\b[^\n]{0,200}?\s["']?\/dev\/(?:sd|hd|nvme|vd|xvd|mmcblk|disk|dm-\d+|loop\d+|md\d+|zram\d+|mapper\/)/i, "tee sobre un dispositivo de bloque"],
  [/:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/i, "fork bomb"],
  // Unión estricta (§2b): reglas base (sin \n\r en \s*) + reglas endurecidas para salto de línea, sudo -n y systemctl.
  [/(?:^|[;&|]\s*|\bsudo\s+|\/s?bin\/)(?:shutdown|reboot|halt|poweroff)\b/i, "apagado/reinicio del host"],
  [/(?:^|[\n\r][^\S\n\r]*|\bsudo(?:[^\S\n\r]+-[A-Za-z]+)*[^\S\n\r]+)(?:shutdown|reboot|halt|poweroff)(?=\s*(?:$|[;&|\n\r>#)])|\s+(?:[-+/]|now\b|\d))/i, "apagado/reinicio del host"],
  [/(?:^|[;&|\n\r][^\S\n\r]*|\bsudo(?:[^\S\n\r]+-[A-Za-z]+)*[^\S\n\r]+)\bsystemctl(?:[^\S\n\r]+-\S+)*[^\S\n\r]+(?:poweroff|reboot|halt|rescue|emergency)(?:\.target)?(?=$|[\s;&|"'`)])/i, "apagado/reinicio vía systemctl"],
  [/(?:^|[;&|]\s*|\bsudo\s+)init\s+[06]\b/i, "cambio de runlevel a apagado/reinicio"],
  [/(?:^|[;&|\n\r][^\S\n\r]*|\bsudo(?:[^\S\n\r]+-[A-Za-z]+)*[^\S\n\r]+)init[^\S\n\r]+[06]\b/i, "cambio de runlevel a apagado/reinicio"],
];
export function destructiveReason(hay: string): string | null {
  for (const [re, why] of DESTRUCTIVE) if (re.test(hay)) return why;
  // ip6?tables flush en tiempo lineal (O(N)): el primer `ip6?tables` de cada línea (\n) domina cualquier otro posterior.
  if (/\bip6?tables\b/i.test(hay)) {
    for (const line of hay.split("\n")) {
      const m = /\bip6?tables\b/i.exec(line);
      if (m && /(?:-F|\s-[A-Za-z]+F|--flush)\b/i.test(line.slice(m.index + m[0].length)))
        return "flush de iptables (puede cortar acceso)";
    }
  }
  // rm recursivo+forzado apuntando a raíz / home / dir de sistema / --no-preserve-root.
  // Unión estricta O(N) por línea: el primer `rm` de cada línea tiene el sufijo más largo de esa línea.
  if (/\brm\b/i.test(hay)) {
    let oldHasR = false, oldHasF = false, oldRmRecForce = false, newHasR = false, newHasF = false;
    for (const line of hay.split("\n")) {
      const m = /\brm\b/i.exec(line);
      if (!m) continue;
      const tail = line.slice(m.index + m[0].length);
      if (/\s(?:-\S*r\b|--recursive\b)/i.test(tail)) oldHasR = true;
      if (/\s(?:-\S*f\b|--force\b)/i.test(tail)) oldHasF = true;
      if (/\s-\S*(?:rf|fr|r\S*f|f\S*r)\b/i.test(tail)) oldRmRecForce = true;
      if (/\s-[A-Za-z]*r[A-Za-z]*(?=\s|$|[;&|])|\s--recursive\b/i.test(tail)) newHasR = true;
      if (/\s-[A-Za-z]*f[A-Za-z]*(?=\s|$|[;&|])|\s--force\b/i.test(tail)) newHasF = true;
    }
    if (oldRmRecForce || (oldHasR && oldHasF) || (newHasR && newHasF)) {
      const oldTarget = /(?:--no-preserve-root|\s\/(?:\s|$|\*)|\s\/(?:etc|usr|var|bin|sbin|lib64|lib|boot|opt|root|srv|sys|proc|dev|home)(?:\/|\s|$|\*)|\s~(?:\s|$|\/)|\s\$HOME\b)/i.test(hay);
      const newTarget = /(?:--no-preserve-root|\s["']?\/(?:[;&|\n\r"'\s]|$|\*)|\s["']?\/(?:etc|usr|var|bin|sbin|lib64|lib|boot|opt|root|srv|sys|proc|dev|home)(?:\/|[;&|\n\r"'\s]|$|\*)|\s["']?~(?:[;&|\n\r"'\s]|$|\/)|\s["']?\$(?:HOME\b|\{HOME\}))/i.test(hay);
      if (oldTarget || newTarget) return "rm -rf sobre raíz / dir de sistema / home";
    }
  }
  return null;
}

export function collectStrings(v: unknown, out: string[]): void {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) for (const x of v) collectStrings(x, out);
  else if (v && typeof v === "object") for (const x of Object.values(v)) collectStrings(x, out);
}

// Field-anchored extraction used by the tool_call classifier/brute-force stage: every string field of
// ANY tool input (not just bash.command) is collected and joined with "\n", so a sensitive verb in a
// non-command field (e.g. session_send {input:"hydra …"}) stays command-position-matched. Exported so
// the gate can exercise this path deterministically — a live model may refuse the payload before the
// guard is even reached (observed: the model self-censored hydra), which hides the guard's own check.
export function scanInput(input: Record<string, unknown>): string {
  const parts: string[] = [];
  collectStrings(input, parts);
  return parts.join("\n");
}

// FIX-B (audit fail-open): a file-reader (read/grep/find) whose input references target-derived loot is
// UNTRUSTED. Loot + pulled artifacts live under engagements/ (gitignored; CLAUDE.md layout), so any
// input string pointing there (or a bare loot/ ref) marks the read as target content that MUST pass
// through the firewall — not be exempted as "local = trusted". Reuses collectStrings so it catches the
// path in whatever field a tool uses (path/paths/pattern/dir). Narrow by design: reads elsewhere
// (/tmp, /etc) are the operator's call and stay un-fenced; this closes the documented loot path. Pure +
// exported so the gate proves the classification deterministically.
const LOOT_RE = /(?:^|[\s"'=/@])(?:engagements|loot)(?:\/|$|["'\s])/;
function realOrSelfScope(p: string): string { try { return realpathSync(p); } catch { return p; } }
function lootPathCandidates(input: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of ["path", "dir", "cwd", "directory"]) {
    const v = input[k];
    if (typeof v === "string" && v !== "") out.push(v);
  }
  if (Array.isArray(input.paths)) for (const v of input.paths) if (typeof v === "string" && v !== "") out.push(v);
  return out;
}
function isUnderOrEqual(p: string, root: string): boolean {
  return p === root || p.startsWith(root + "/");
}
export function touchesLoot(input: Record<string, unknown>, cwd = process.cwd(), toolName?: string): boolean {
  const parts: string[] = [];
  collectStrings(input, parts);
  if (parts.some((s) => LOOT_RE.test(s))) return true;
  const repoRoot = realOrSelfScope(fileURLToPath(new URL("../..", import.meta.url)));
  const engagementsRoot = resolveThroughLinks("engagements", process.env.GEKKO_WS_ROOT || repoRoot);
  const candidates = lootPathCandidates(input);
  if (candidates.length === 0) {
    const resolvedCwd = resolveThroughLinks(".", cwd);
    if (isUnderOrEqual(resolvedCwd, engagementsRoot) || LOOT_RE.test(resolvedCwd)) return true;
  } else {
    for (const c of candidates) {
      const resolved = resolveThroughLinks(c, cwd);
      if (isUnderOrEqual(resolved, engagementsRoot) || LOOT_RE.test(resolved)) return true;
    }
  }
  const glob = typeof input.glob === "string" ? input.glob : "";
  if (toolName === "grep" || glob !== "") {
    const targetDirs = candidates.length > 0 ? candidates.map((c) => resolveThroughLinks(c, cwd)) : [resolveThroughLinks(".", cwd)];
    for (const dir of targetDirs) {
      if (isUnderOrEqual(dir, engagementsRoot)) return true;
      const isAncestor = engagementsRoot.startsWith(dir === "/" ? "/" : dir + "/");
      if (isAncestor && glob.trim() !== "") return true;
    }
  }
  return false;
}

// AC15 "fallido": if the guard's OWN decision pipeline throws (a bug, a pathological input, a stage
// fault), the broker must FAIL CLOSED — block the call and mark itself unhealthy so the panel shows
// "guard FALLÓ" and AGRESIVO is disabled (canOfferAggressive → false). A guard that threw once is not
// trusted again this session; the operator fixes it and restarts. Pure + exported so the gate proves it.
export function onGuardError(e: unknown): { guard: GuardHealth; reason: string } {
  const msg = e instanceof Error ? e.message : String(e);
  return { guard: { present: true, ok: false }, reason: `guard FALLÓ (excepción interna: ${msg}) — fail-closed, AGRESIVO deshabilitado` };
}

// Output firewall, FAIL CLOSED (symmetry with the broker above): target output is UNTRUSTED. If
// sanitizing it ever throws (a malformed content element, a future sanitizer bug), the raw text must
// NEVER reach the model — return a safe placeholder instead, and mark the guard unhealthy. `failed`
// lets the caller flip guard health. Pure + exported so the gate exercises the catch deterministically.
// Qué hace el firewall con la salida de cada tool:
//   sanitize — salida de ejecución (bash/session/subagente) y lecturas de loot: sanitiza + cerca.
//   (antes de esta política: un `read` de una entrada de KB verificada sale con la marca de KB — kbVerifiedRead, spec 020)
//   fence    — cualquier otra lectura (read/grep/find): SÓLO cerca. Un archivo local puede ser
//              contenido del target lavado por disco (`curl > x.html` y luego `read x.html`), así
//              que se marca como dato; no se sanitiza para que el texto siga siendo exacto y un
//              `edit` posterior del mismo archivo matchee.
//   pass     — edit/write/ls: no devuelven contenido de archivo.
export function resultPolicy(toolName: string, input: Record<string, unknown>, cwd = process.cwd()): "sanitize" | "fence" | "pass" {
  if (!LOCAL_TOOLS.has(toolName)) return "sanitize";
  if (!READER_TOOLS.has(toolName)) return "pass";
  return touchesLoot(input, cwd, toolName) ? "sanitize" : "fence";
}

export const LOCAL_TOOLS = new Set(["read", "edit", "write", "ls", "grep", "find"]); // workspace propio: no se escanean deny/scope
const READER_TOOLS = new Set(["read", "grep", "find"]); // devuelven CONTENIDO de archivo → siempre cercado (ver resultPolicy)
