// Menú de workspaces del lanzador, con E/S inyectada.
import { lookup } from "node:dns/promises";
import { t } from "../panel/i18n.ts";
import { CliError, STALE_SETTINGS, validWorkspaceName, versionOf } from "./base.ts";
import { type NetConflictResult, containerClashText } from "./containers.ts";
import type { ExecMode } from "./exec.ts";
import { type Target, draftText, parseDraft, parseTargets, scopeEntries, scopeTargets } from "./targets.ts";
import { type WorkspaceNetwork, formatWorkspaceNetwork } from "./vpn.ts";

export class WorkspaceNameCollision extends CliError {}

export type WorkspaceType = "CTF" | "CLIENT";
export const TYPE_FILE = "workspace-type";
export type WorkspaceReview = { state: { active: boolean } | null; lock(): () => void };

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
  create(name: string, type: WorkspaceType): void;
  nameExists?(name: string): boolean;
  isPending?(name: string): boolean;
  review?(name: string): WorkspaceReview;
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
export async function resolveHost(host: string): Promise<string[] | null> {
  try {
    return (await lookup(host, { family: 4, all: true })).map((a) => a.address);
  } catch {
    return null;
  }
}

export async function resolveNames(io: Pick<PickIo, "readLine" | "write" | "resolve">, parsed: Parsed): Promise<Target[] | null | "unresolved"> {
  const targets = [...parsed.targets];
  for (const host of parsed.names) {
    const found = await io.resolve(host);
    const ips = [...new Set(found === null ? [] : typeof found === "string" ? [found] : found)];
    if (ips.length === 0) {
      io.write(t("  '{host}' no resolvió; vuelve a dar los objetivos.\n", { host }));
      return "unresolved";
    }
    // Spec 034: se ofrecen todas las direcciones del nombre, una línea de scope por cada una. Muchas direcciones suele ser un
    // CDN (direcciones compartidas con terceros): no se añade ninguna.
    if (ips.length > MAX_NAME_IPS) {
      io.write(t("  '{host}' resuelve a {count} direcciones (más de {max}): no se añade; da las IPs que quieras a mano.\n", { host, count: ips.length, max: MAX_NAME_IPS }));
      continue;
    }
    const answer = await io.readLine(t("{host} → {ips} ¿añadir? [s/N]: ", { host, ips: ips.join(", ") }));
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
    } else if (io.nameExists?.(name) ?? io.list().includes(name)) {
      io.write(`  '${name}' ya existe.\n`);
    } else if (io.containerExists(name) === true) {
      // Antes de crear: si no, el lanzador rechaza el contenedor después y el workspace queda a medias (REQ-TBX-013).
      io.write(`  ${containerClashText(name)}.\n`);
    } else {
      const type = await askType(io);
      if (type === null) return null;
      try { io.create(name, type); }
      catch (e) {
        if (!(e instanceof WorkspaceNameCollision)) throw e;
        io.write(`  ${e.message}\n`);
        continue;
      }
      showType(io, name, type);
      return name;
    }
  }
}

async function enterExisting(io: PickIo, name: string): Promise<string | null> {
  let review = io.review?.(name);
  const pending = review ? !!review.state && !review.state.active : io.isPending?.(name);
  const update = <T>(apply: () => T) => {
    const unlock = review?.lock();
    try { return apply(); } finally { unlock?.(); }
  };
  let type = io.readType(name);
  showType(io, name, type);
  if (pending) return name;
  const entries = scopeEntries(io.readScope(name));
  io.write(`Scope de ${name}:\n${entries.length > 0 ? entries.map((e) => `  ${e}\n`).join("") : "  (vacío)\n"}`);
  const isToolbox = (io.execMode?.(name) ?? "toolbox") === "toolbox";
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
      type = update(() => assignType(io, name, chosen));
      review = io.review?.(name);
      continue;
    }
    if (choice === "r") {
      const targets = await askTargets(io, name);
      if (targets === null) return null;
      update(() => io.replaceScope(name, targets));
      return name;
    }
    if (choice === "e") {
      const edited = await editTargets(io, draftText(name, scopeTargets(io.readScope(name))), true);
      if (edited === null) return null;
      if (edited === "unchanged") return name;
      if (edited === "failed") continue;
      update(() => io.editScope(name, edited));
      return name;
    }
    if (isToolbox && choice === "n") {
      const nextNet = await askToolboxNetwork(io, name);
      if (nextNet === null) return null;
      const vpnVersion = nextNet.kind === "vpn" && review ? versionOf(nextNet.ovpn) : null;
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
      }
      const result = update(() => {
        if (nextNet.kind === "vpn" && review && (!vpnVersion || versionOf(nextNet.ovpn) !== vpnVersion)) throw new CliError(STALE_SETTINGS);
        if (conflict.kind === "vpn-mismatch") {
          if (JSON.stringify(conflict) !== JSON.stringify(io.netConflict?.(name, nextNet))) throw new CliError(STALE_SETTINGS);
          const rm = io.replaceNetContainers?.(name, conflict.ids);
          if (!rm?.ok) return rm?.error ?? "No se pudo verificar el reemplazo";
        }
        io.setNetwork?.(name, nextNet);
        return null;
      });
      if (result !== null) {
        io.write(`  no se pudieron reemplazar los contenedores: ${result}\n`);
        continue;
      }
      review = io.review?.(name);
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
