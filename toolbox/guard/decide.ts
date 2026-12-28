// Decisión de una llamada frente a clases prohibidas y scope, y bloqueo de bash en modo toolbox.
import { ledgerCliOnly, parseExecMode, scopeWildcard } from "../gekko-workspace.ts";
import { osShellsActive } from "./os-shells.ts";
import {
  type Cidr, FORBIDDEN, HYPHEN_HOST_IP_RE, PREFIXED_HOST_IP_RE, type Scope, TARGET_RE, collectStrings, destructiveReason,
  isVersionPrefix, listMatches, localScope, parseTarget, rangeAllowed, scanInput, shortIpv4Matches,
} from "./scope.ts";

export function decide(input: Record<string, unknown>, scope: Scope, allowDestructive = false): { block: boolean; reason?: string } {
  const parts: string[] = [];
  collectStrings(input, parts);
  const hay = parts.join(" ");
  // stage 1 — DoS: sin override, deny-wins sobre todo lo demás.
  for (const [re, why] of FORBIDDEN) {
    if (re.test(hay)) return { block: true, reason: `GEKKO: clase prohibida — ${why}. Ninguna autorización habilita DoS (scope.md).` };
  }
  // stage 2 — destructivo: bloqueado salvo autorización escrita (GEKKO_ALLOW_DESTRUCTIVE=1).
  if (!allowDestructive) {
    const why = destructiveReason(hay);
    if (why) return { block: true, reason: `GEKKO: acción destructiva — ${why}. Requiere aprobación ESCRITA (engagement-authorization.md §3); si ya la tenés, exportá GEKKO_ALLOW_DESTRUCTIVE=1.` };
  }
  // stage 3 — scope allowlist.
  // Un write de ledger LIMPIO (findings.py add/set/list/render sin metacaracteres) no alcanza ninguna red: una IP
  // fuera de scope en un campo (p.ej. --summary que documenta un host que el objetivo tocó) es DOCUMENTACIÓN, no un
  // intento de tocar ese host. Se exime del deny de scope; DoS y destructivo (etapas 1-2) ya corrieron (REQ-SCP-006).
  const command = typeof input.command === "string" ? input.command : "";
  if (command && ledgerCliOnly(command, process.cwd())) return { block: false };
  const ledgerLike = /\.claude\/tools\/findings\.py (?:add|set)\b/.test(command); // (C) pista en el motivo cuando NO está exento
  const plain = [...hay.matchAll(TARGET_RE)];
  for (const [i, m] of [...plain, ...listMatches(hay)].entries()) {
    const rest = hay.slice(m.index + m[0].length);
    // `A-B` entre dos IPs completas (masscan) es un rango de A a B, no dos hosts sueltos.
    const b = rest.match(/^-(\d+(?:\.\d+){3})(?!\d|\.\d)/)?.[1];
    // `A/n-B` no es sintaxis de ninguna herramienta: antes se bloqueaba (leído `n-B` como octeto) y se sigue bloqueando.
    if (b && m[2] !== undefined) return { block: true, reason: `GEKKO: ${m[0]}-${b} mezcla máscara y rango IP-IP (ambiguo) — escribí el CIDR o el rango, no los dos.` };
    // `http://IP/24` es un path, no un CIDR: tras "://" el sufijo no cuenta como máscara.
    const isUrl = hay.slice(Math.max(0, m.index - 3), m.index) === "://";
    if (isVersionPrefix(hay, m.index, m[1])) continue;
    const bits = m[2] !== undefined && !isUrl ? Number(m[2]) : undefined;
    // `-oN 10.0.0.5-80.txt`: un "rango" seguido de extensión es un nombre de archivo → sólo la IP base.
    const tok = /^\.[A-Za-z]/.test(rest) ? m[1].replace(/-\d+$/, "") : m[1];
    // …salvo con una máscara en medio (`IP-80/24.txt` no es `IP-80.txt`): ahí cuenta el rango entero, como antes.
    const r = (m[2] !== undefined ? parseTarget(m[1], bits) : null) ?? parseTarget(tok, bits);
    if (r === null) continue;
    const ip = bits !== undefined ? `${m[1]}/${bits}` : m[1];
    // lo que bloquea la segunda pasada es la lectura como lista: el motivo lo dice (un CSV o decimales con coma caen acá).
    const how = i < plain.length ? "" : " (leído como lista o rango abierto de IPs; si no es un target, separalo con un espacio tras la coma o el guion)";
    if (r === "octal") return { block: true, reason: `GEKKO: ${ip} tiene un octeto con cero inicial (ambiguo: octal para curl/ping) — escribilo en decimal sin ceros${how}.` };
    const e = parseTarget(b ?? "");
    const end = e && e !== "octal" ? e : r;
    const what = end === r ? `${ip}${how}` : `${ip}-${b} (rango de IP a IP: tiene que caber en UNA entrada del allowlist)`;
    if (!rangeAllowed(Math.min(r.lo, end.lo), Math.max(r.hi, end.hi), scope)) return { block: true, reason: `GEKKO: ${what} fuera de scope (scope.md)${ledgerLike ? " — en un write de ledger la IP es documentación: escribí la llamada a findings.py limpia (ruta absoluta, UNA línea, sin cd …&& ni otros metacaracteres) y la excepción del ledger la deja pasar." : ""}` };
  }
  const ledgerHint = ledgerLike ? " — en un write de ledger la IP es documentación: escribí la llamada a findings.py limpia (ruta absoluta, UNA línea, sin cd …&& ni otros metacaracteres) y la excepción del ledger la deja pasar." : "";
  // Pases suplementarios GAP-39: dot-prefixed IP en hostname, hyphenated IP en hostname y short dotted inet_aton.
  for (const m of hay.matchAll(PREFIXED_HOST_IP_RE)) {
    const r = parseTarget(m[1]);
    if (r === null) continue;
    if (r === "octal") return { block: true, reason: `GEKKO: ${m[1]} tiene un octeto con cero inicial (ambiguo: octal para curl/ping) — escribilo en decimal sin ceros.` };
    if (!rangeAllowed(r.lo, r.hi, scope)) return { block: true, reason: `GEKKO: ${m[1]} fuera de scope (scope.md)${ledgerHint}` };
  }
  for (const m of hay.matchAll(HYPHEN_HOST_IP_RE)) {
    const ip = `${m[1]}.${m[2]}.${m[3]}.${m[4]}`;
    const r = parseTarget(ip);
    if (r === null) continue;
    if (r === "octal") return { block: true, reason: `GEKKO: ${ip} tiene un octeto con cero inicial (ambiguo: octal para curl/ping) — escribilo en decimal sin ceros.` };
    if (!rangeAllowed(r.lo, r.hi, scope)) return { block: true, reason: `GEKKO: ${ip} fuera de scope (scope.md)${ledgerHint}` };
  }
  for (const s of shortIpv4Matches(hay)) {
    if (s.parsed === "octal") return { block: true, reason: `GEKKO: ${s.raw} tiene un octeto con cero inicial (ambiguo: octal para curl/ping) — escribilo en decimal sin ceros.` };
    if (!rangeAllowed(s.parsed.lo, s.parsed.hi, scope)) return { block: true, reason: `GEKKO: ${s.raw} fuera de scope (scope.md)${ledgerHint}` };
  }
  return { block: false };
}

// Spec 034: ¿el comando nombra `name` como host? Sin distinguir mayúsculas y con frontera de etiqueta a los dos lados:
// `xportal.ejemplo.com` y `portal.ejemplo.com.otro.net` son OTROS nombres. Un punto final (FQDN absoluto) sí cuenta.
export function namesHost(command: string, name: string): boolean {
  const hay = command.toLowerCase();
  for (let at = hay.indexOf(name); at !== -1; at = hay.indexOf(name, at + 1)) {
    const before = at === 0 ? "" : hay[at - 1], rest = hay.slice(at + name.length);
    if (!/[a-z0-9.-]/.test(before) && !/^(?:[a-z0-9-]|\.[a-z0-9-])/.test(rest)) return true;
  }
  return false;
}

// Spec 052: ¿el comando nombra algún subdominio de `wildcard` (`*.<base>`, 1+ niveles)?
// Misma frontera de etiqueta que `namesHost`; no cubre el apex pelado (`base`) ni dominios ajenos (`xbase`, `sub.base.otro.net`).
const SUBDOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
export function matchesWildcard(command: string, wildcard: string): boolean {
  const wc = scopeWildcard(wildcard);
  if (wc === null) return false;
  const needle = wc.slice(1); // ".<base>"
  const hay = command.toLowerCase();
  for (let at = hay.indexOf(needle); at !== -1; at = hay.indexOf(needle, at + 1)) {
    const rest = hay.slice(at + needle.length);
    if (/^(?:[a-z0-9-]|\.[a-z0-9-])/.test(rest)) continue;
    const minStart = Math.max(0, at - 254);
    let start = at;
    while (start > minStart && /[a-z0-9.-]/.test(hay[start - 1])) start--;
    if (start === at || (start === minStart && start > 0 && /[a-z0-9.-]/.test(hay[start - 1]))) continue;
    const prefix = hay.slice(start, at);
    if (prefix.length <= 253 && SUBDOMAIN_LABEL_RE.test(prefix)) return true;
  }
  return false;
}

// REQ-TBX-005 (2026-12-12): un add/set del ledger que no pasa `ledgerCliOnly` se bloquea igual, pero el motivo dice por qué.
// En el run AI el modelo recibió 7 veces la pista de session_* por un `;`, `$` o `&` en la llamada y tuvo que leer el guard para entenderlo.
// El motivo sólo lleva caracteres de la lista fija: nada del comando se repite.
// Spec 059: en `os` el motivo es propio — no dice «toolbox» (no está en la toolbox: enruta a shells tmux del host), no repite el
// comando, y manda el objetivo a session_new/session_send.
function bashBlockReason(command: string, os = false): string {
  if (!/\.claude\/tools\/findings\.py (?:add|set)\b/.test(command)) return os
    ? "GEKKO: en modo os el bash que nombra un host del scope se enruta a las shells tmux: usá session_new/session_send para el objetivo (nacen en el host y el operador puede verlas y bindearse); bash queda para lo local (repo, KB, git) y el ledger con findings.py. Para crear o cambiar un archivo que lo nombra (un script, un payload) usá la tool write o edit: no pasan por este bloqueo"
    : "GEKKO: en modo toolbox usá session_new/session_send para el objetivo; bash corre en el host. Para crear o cambiar un archivo que lo nombra (un script, un payload) usá la tool write o edit: no pasan por este bloqueo";
  const bad = [...new Set(command.match(/[;&|$`<>\\]/g) ?? [])].join(" ");
  const why = bad ? `trae: ${bad}` : /[\x00-\x1f\x7f]/.test(command) ? "trae un salto de línea" : "no tiene la forma [python3 ]<repo>/.claude/tools/findings.py add|set …";
  return `GEKKO: esta llamada a findings.py no pasa la excepción del ledger (${why}). Escribila en UNA línea que empiece por la ruta de findings.py, sin ; & | $ \` < > \\ (tampoco dentro de un texto entre comillas): reescribí ese texto sin esos caracteres o pasalo por archivo (--command-file, --output-file, --quote-file, --corroboration-file).`;
}

export function toolboxBashBlock(tool: string, input: Record<string, unknown>, approved: Cidr[], names: string[] = [], wildcards: string[] = []): string | null {
  const mode = parseExecMode(process.env.GEKKO_EXEC ?? null);
  if (!mode) return "GEKKO: GEKKO_EXEC inválido";
  // Spec 059: en `os` el bloqueo aplica con workspace activo y tmux en el host (o con el opt-in headless GEKKO_OS_SHELLS_ONLY=1,
  // que también exige tmux). Misma decisión de matching que en toolbox; motivo propio para `os`.
  const osRule = mode === "os" && osShellsActive();
  if (mode !== "toolbox" && !osRule) return null;
  if (tool !== "bash") return null;
  const command = typeof input.command === "string" ? input.command : scanInput(input);
  if (ledgerCliOnly(command, process.cwd())) return null;
  const local = localScope();
  for (const m of [...command.matchAll(TARGET_RE), ...listMatches(command)]) {
    const r = parseTarget(m[1], m[2] === undefined ? undefined : Number(m[2]));
    if (r && r !== "octal" && !rangeAllowed(r.lo, r.hi, local) && approved.some((c) => r.lo <= ((c.net | ~c.mask) >>> 0) && r.hi >= c.net))
      return bashBlockReason(command, osRule);
  }
  for (const m of command.matchAll(PREFIXED_HOST_IP_RE)) {
    const r = parseTarget(m[1]);
    if (r && r !== "octal" && !rangeAllowed(r.lo, r.hi, local) && approved.some((c) => r.lo <= ((c.net | ~c.mask) >>> 0) && r.hi >= c.net))
      return bashBlockReason(command, osRule);
  }
  for (const m of command.matchAll(HYPHEN_HOST_IP_RE)) {
    const r = parseTarget(`${m[1]}.${m[2]}.${m[3]}.${m[4]}`);
    if (r && r !== "octal" && !rangeAllowed(r.lo, r.hi, local) && approved.some((c) => r.lo <= ((c.net | ~c.mask) >>> 0) && r.hi >= c.net))
      return bashBlockReason(command, osRule);
  }
  for (const s of shortIpv4Matches(command)) {
    if (s.parsed !== "octal" && !rangeAllowed(s.parsed.lo, s.parsed.hi, local) && approved.some((c) => s.parsed !== "octal" && s.parsed.lo <= ((c.net | ~c.mask) >>> 0) && s.parsed.hi >= c.net))
      return bashBlockReason(command, osRule);
  }
  if (names.some((name) => namesHost(command, name))) return bashBlockReason(command, osRule);
  if (wildcards.some((wc) => matchesWildcard(command, wc))) return bashBlockReason(command, osRule);
  return null;
}
