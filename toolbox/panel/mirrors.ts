// Espejo de shells (spec 011) y reabrir espejos (spec 058): decisiones puras; el cableado vive en shell-session.ts.
import { t } from "./i18n.ts";
import { CONTAINER_ID_RE, sendKeysText } from "./shells.ts";
import { stripControl } from "./text.ts";

export type MirrorInput = { created: boolean; inTmux: boolean; tui: boolean; enabled: boolean | undefined; socketPath: string | undefined; sessionId: string };
export function mirrorDecision(i: MirrorInput): { open: boolean; reason: string } {
  const failing = !i.created ? "creación no verificada" : !i.inTmux ? "Pi fuera de tmux" : !i.tui ? "sin TUI" : i.enabled === false ? "check destildado"
    : !i.socketPath || !i.socketPath.startsWith("/") ? "sin socket" : !/^\$\d+$/.test(i.sessionId) ? "sin id de sesión" : "";
  return { open: failing === "", reason: failing };
}
// Lista blanca: `#[…]` en un nombre se interpretaría como estilo en la barra de tmux del operador.
export function mirrorWindowName(name: string): string {
  return ("sh-" + name.replace(/[^A-Za-z0-9_-]/g, "_")).slice(0, 32);
}
// argv puro (sin shell): -S SIEMPRE (con TMUX= vacío y sin -S el cliente iría al socket por defecto), por id y sin -r.
// Con `container` (spec 014, shell de la toolbox) el cliente corre DENTRO del contenedor, por su ID de 64 hex: un tmux del host
// apuntando a un socket del contenedor no existe como argv posible. ID inválido → falla cerrado.
export function mirrorWindowArgs(name: string, socketPath: string, sessionId: string, container?: string): string[] {
  const head = ["new-window", "-d", "-P", "-F", "#{window_id}", "-n", mirrorWindowName(name), "--"];
  if (container === undefined) return [...head, "env", "TMUX=", "tmux", "-S", socketPath, "attach", "-t", sessionId];
  if (!CONTAINER_ID_RE.test(container)) throw new Error(`id de contenedor inválido: ${JSON.stringify(container)}`);
  return [...head, "docker", "exec", "-it", container, "tmux", "-S", socketPath, "attach", "-t", sessionId];
}
// Argumentos de `docker` para sacar al cliente de la ventana espejo antes de cerrarla (`kill-window` solo lo deja adjunto dentro
// del contenedor). `-s` saca a todos los clientes de esa sesión. Valida todo lo que interpola: es un argv, pero el destino cuenta.
export function mirrorDetachArgs(socketPath: string, sessionId: string, container: string): string[] {
  if (!CONTAINER_ID_RE.test(container)) throw new Error(`id de contenedor inválido: ${JSON.stringify(container)}`);
  if (!socketPath.startsWith("/")) throw new Error(`socket no absoluto: ${JSON.stringify(socketPath)}`);
  if (!/^\$\d+$/.test(sessionId)) throw new Error(`id de sesión inválido: ${JSON.stringify(sessionId)}`);
  return ["exec", container, "tmux", "-S", socketPath, "detach-client", "-s", sessionId];
}
// Ventanas espejo cuya marca (@gekko_mirror=<pid de Pi>) apunta a un Pi que ya no vive; marca vacía o no numérica no se toca.
export function staleMirrors(windows: { windowId: string; mark: string }[], alive: (pid: number) => boolean): string[] {
  return windows.filter((w) => /^\d+$/.test(w.mark) && +w.mark > 0 && !alive(+w.mark)).map((w) => w.windowId);
}
// Cada ventana espejo lleva DOS marcas: `@gekko_mirror` = pid de ESTE Pi y `@gekko_mirror_sid` = `<serverId>:<sessionId>` de su shell.
// Una shell "tiene ventana" sólo si hay una con las dos marcas de este Pi: una ventana ajena (otra marca, sin marca) no cuenta ni se toca.
export const MIRROR_LIST_FORMAT = "#{window_id}\t#{@gekko_mirror}\t#{@gekko_mirror_sid}";
export function mirrorSidMark(serverId: string, sessionId: string): string {
  return `${serverId}:${sessionId}`;
}
export type MirrorWindowRow = { windowId: string; mark: string; sid: string };
// La salida de `list-windows -a -F MIRROR_LIST_FORMAT`: una línea por ventana, tres campos; lo que no encaja se ignora (nunca se adivina).
export function parseMirrorWindows(stdout: string): MirrorWindowRow[] {
  const out: MirrorWindowRow[] = [];
  for (const line of stdout.split("\n")) {
    const parts = line.replace(/\r$/, "").split("\t");
    if (parts.length === 3 && /^@\d+$/.test(parts[0])) out.push({ windowId: parts[0], mark: parts[1], sid: parts[2] });
  }
  return out;
}
// Qué shells (por clave) necesitan ventana: las que ninguna ventana de este Pi cubre y que no se están abriendo ahora mismo.
export function mirrorsToReopen(shells: { key: string; sid: string }[], windows: MirrorWindowRow[], pid: number, opening: ReadonlySet<string> = new Set()): string[] {
  const covered = new Set(windows.filter((w) => w.mark === String(pid)).map((w) => w.sid));
  return shells.filter((s) => !covered.has(s.sid) && !opening.has(s.sid)).map((s) => s.key);
}
// El recorrido completo de /gekko-mirrors con todo lo de afuera inyectado (tmux, ours(), docker), para probarlo sin tmux ni contenedor.
// `verify` devuelve null si la shell sigue viva y es de esta corrida, o el motivo por el que no se toca; `switched` es switchVerdict(época al llamar, época ahora).
export type MirrorReopenDeps<O> = {
  inTmux: boolean; shells: O[]; pid: number; opening: ReadonlySet<string>;
  key(o: O): string; name(o: O): string; sid(o: O): string;
  verify(o: O): Promise<string | null>;
  list(): Promise<string | null>; // stdout de `list-windows -a -F MIRROR_LIST_FORMAT`, o null si tmux falló
  open(o: O): Promise<boolean>;
  switched(): { ok: boolean; note: string };
  present?(windowIds: ReadonlySet<string>): void; // las ventanas que existen: quien llama olvida las que el operador cerró
};
export type MirrorReopenResult = { opened: number; covered: number; failed: string[]; skipped: string[]; note?: string };
export async function reopenMirrorsRun<O>(d: MirrorReopenDeps<O>): Promise<MirrorReopenResult> {
  const r: MirrorReopenResult = { opened: 0, covered: 0, failed: [], skipped: [] };
  if (!d.inTmux) return { ...r, note: t("Pi no corre dentro de tmux: no hay dónde abrir ventanas espejo.") };
  if (d.shells.length === 0) return { ...r, note: t("No hay shells propias abiertas por esta corrida.") };
  const listed = await d.list();
  if (listed === null) return { ...r, note: t("No se pudieron listar las ventanas de tmux; no se abrió nada.") };
  const windows = parseMirrorWindows(listed);
  d.present?.(new Set(windows.map((w) => w.windowId)));
  const alive: O[] = [];
  for (const o of d.shells) {
    const why = await d.verify(o);
    if (why === null) alive.push(o); else r.skipped.push(`${d.name(o)} (${stripControl(why).slice(0, 120)})`);
  }
  const todo = new Set(mirrorsToReopen(alive.map((o) => ({ key: d.key(o), sid: d.sid(o) })), windows, d.pid, d.opening));
  r.covered = alive.length - todo.size;
  for (const o of alive) {
    if (!todo.has(d.key(o))) continue;
    const sw = d.switched();
    if (!sw.ok) return { ...r, note: [t(sw.note), t("Se abrieron {n} ventana(s).", { n: r.opened })].join(" ") };
    if (await d.open(o)) r.opened++; else r.failed.push(d.name(o));
  }
  return r;
}
export function mirrorReopenText(r: MirrorReopenResult): string {
  if (r.note) return r.note;
  const parts = [t("{n} ventana(s) abierta(s)", { n: r.opened }), t("{n} ya tenían ventana", { n: r.covered })];
  if (r.failed.length) parts.push(t("no se pudo abrir: {names}", { names: r.failed.join(", ") }));
  if (r.skipped.length) parts.push(t("no se tocaron (no verificadas): {names}", { names: r.skipped.join("; ") }));
  return parts.join(" · ") + ".";
}
// Un pane en copy-mode pierde el send-keys (probado) y, si el operador vuelve a entrar entre dos invocaciones de tmux, el
// texto se pierde con código 0. Por eso TODO va en UNA invocación (el servidor la ejecuta sin intercalar): hasta 3
// `if-shell` que cancelan sólo si el pane está en un modo (modos apilados: uno por cada uno), y luego el envío. Los únicos
// `;` sueltos son los de aquí, ANTES del send-keys del texto; `--` y el escape de `;` finales son REQ-TMUX-010.
// El id de pane se interpola en una cadena de comando de tmux: sólo se acepta `%<dígitos>`.
export function sendArgs(paneId: string, input: string, enter: boolean): string[] {
  if (!/^%\d+$/.test(paneId)) throw new Error(`id de pane inválido: ${JSON.stringify(paneId)}`);
  const cancelIfInMode = ["if-shell", "-F", "-t", paneId, "#{pane_in_mode}", `send-keys -t ${paneId} -X cancel`, ";"];
  return [...cancelIfInMode, ...cancelIfInMode, ...cancelIfInMode, "send-keys", "-t", paneId, "--", ...sendKeysText(input), ...(enter ? ["Enter"] : [])];
}
// Un session_new en vuelo cuando Pi cambia de sesión no puede registrar su shell ni dejar su ventana: ya es de la sesión anterior.
export function switchVerdict(epochAtCall: number, epochNow: number): { ok: boolean; note: string } {
  return epochAtCall === epochNow
    ? { ok: true, note: "" }
    : { ok: false, note: "la sesión de Pi cambió mientras se creaba la shell; no se registra ni se espeja." };
}
