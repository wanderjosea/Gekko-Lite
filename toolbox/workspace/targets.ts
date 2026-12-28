// Objetivos: líneas de scope.txt, borrador del menú y andamiaje de un workspace nuevo (única fuente; el skill engagement-init llama al CLI `new`).
import { dirname, join } from "node:path";
import { mkdirSync, writeFileSync } from "node:fs";
import { egressEntry } from "./egress.ts";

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

export function validScopeIp(token: string): boolean {
  return IPV4_SHAPE.test(token) && ipv4Problem(token) === null;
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

export const pairKey = (t: Target): string => `${t.ip}\0${t.label ?? ""}`;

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

function notesText(name: string, ips: string): string {
  return `# ${name} — ${ips} — Notas de engagement

Modo VPN: <Full | Restricted>  (ver CLAUDE.md / toolbox/vpn-modes.md).
Workdir: \`engagements/${name}/\`.

## Estado (mantener <= 30 líneas)
- Credenciales × Servicios: <usuario/secreto → servicios probados ✓/✗/?>
- Vectores descartados (qué + por qué): <condición agotada y evidencia>
- Siguiente paso: <hipótesis activa y comando mínimo>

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
