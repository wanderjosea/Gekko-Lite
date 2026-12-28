// Lectura y validación de `nft list ruleset`: decide si el filtro cargado es el esperado.
import type { EgressMode } from "./base.ts";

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

export function validateNftRuleset(out: string, vpnActive: boolean, mode: EgressMode, requireVpnRules: boolean): boolean {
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

// ── Unión de intervalos unsigned-32-bit para comparar @scope real vs scope esperado (spec 097 AC13) ──
export type IpInterval = [number, number];

function parseIpv4Uint(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  if (o.some((x) => x > 255)) return null;
  return (((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0);
}

function parseEntryToInterval(entry: string): IpInterval | null {
  const t = entry.trim();
  if (!t) return null;
  const range = /^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})$/.exec(t);
  if (range) {
    const lo = parseIpv4Uint(range[1]), hi = parseIpv4Uint(range[2]);
    if (lo === null || hi === null || lo > hi) return null;
    return [lo, hi];
  }
  const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(t);
  if (cidr) {
    const net = parseIpv4Uint(cidr[1]), bits = Number(cidr[2]);
    if (net === null || bits < 0 || bits > 32) return null;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    const lo = (net & mask) >>> 0;
    const hi = (lo | (~mask >>> 0)) >>> 0;
    return [lo, hi];
  }
  const ip = parseIpv4Uint(t);
  return ip === null ? null : [ip, ip];
}

function mergeIntervals(intervals: IpInterval[]): IpInterval[] {
  if (intervals.length === 0) return [];
  const sorted = [...intervals].sort((a, b) => (a[0] - b[0]) || (a[1] - b[1]));
  const out: IpInterval[] = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const cur = out[out.length - 1];
    const next = sorted[i];
    if (cur[1] === 0xffffffff || next[0] <= cur[1] + 1) {
      if (next[1] > cur[1]) cur[1] = next[1];
    } else {
      out.push([next[0], next[1]]);
    }
  }
  return out;
}

export function scopeIntervalsEqual(a: string[], b: string[]): boolean {
  const pa: IpInterval[] = [], pb: IpInterval[] = [];
  for (const s of a) {
    const iv = parseEntryToInterval(s);
    if (!iv) return false;
    pa.push(iv);
  }
  for (const s of b) {
    const iv = parseEntryToInterval(s);
    if (!iv) return false;
    pb.push(iv);
  }
  const ma = mergeIntervals(pa), mb = mergeIntervals(pb);
  if (ma.length !== mb.length) return false;
  for (let i = 0; i < ma.length; i++) {
    if (ma[i][0] !== mb[i][0] || ma[i][1] !== mb[i][1]) return false;
  }
  return true;
}

function extractSetElements(lines: string[] | undefined): string[] | null {
  if (!lines) return null;
  const text = lines.join(" ");
  const em = /\belements\s*=\s*\{([^}]*)\}/.exec(text);
  if (!em) return [];
  return em[1].split(",").map((s) => s.trim()).filter(Boolean);
}

// Verifica que AMBAS tablas (inet gekko y netdev gekko) contengan exactamente la misma unión de intervalos en @scope.
export function nftScopeMatches(listedOut: string, expectedEntries: string[]): boolean {
  const tables = parseNftRuleset(listedOut);
  if (!tables) return false;
  const inetElems = extractSetElements(tables.get("inet gekko")?.sets.get("scope"));
  const netdevElems = extractSetElements(tables.get("netdev gekko")?.sets.get("scope"));
  if (inetElems === null || netdevElems === null) return false;
  return scopeIntervalsEqual(inetElems, expectedEntries) && scopeIntervalsEqual(netdevElems, expectedEntries);
}
