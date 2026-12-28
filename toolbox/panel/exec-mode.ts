// Modo de ejecución y salida de red (specs 014 y 052): decisiones puras; el cableado vive en gekko-guard.ts.
import { type Admission, type Authorization, type ChangeClass, authorizedFor, classifyChanges, isAttributable } from "./admission.ts";
import { t } from "./i18n.ts";
import type { Mode } from "./mode.ts";
import {
  ALWAYS_CONFIRM, POLICY_TECHNIQUES, type PolicyDuration, type PolicyRow, type ViewRow, policyChecked, remainingLabel, untilFor,
} from "./policy.ts";
import { CONTAINER_ID_RE, type ExecMode, type ShellPlace } from "./shells.ts";
import { fit, stripControl } from "./text.ts";

export type ExecState = "levantando" | "lista" | "caída";
export type EgressMode = "scope" | "internet";
export type ExecRuntime = { state: ExecState | null; reason: string };
export const EXEC_STATES: readonly string[] = ["levantando", "lista", "caída"];
const REASON_MAX = 160;
// Lo que viene de docker o del disco: sin controles, sin estilo de tmux (`#[`, `#(`) y acotado.
export const plain = (s: unknown, max = REASON_MAX): string => stripControl(String(s ?? "").replace(/[\n\t]+/g, " ")).replace(/#(?=[\[(])/g, "# ").trim().slice(0, max);

// Palabras fijas que el panel publica en español: se traducen sólo al dibujar, y sólo si coinciden exactas (el resto puede ser dato).
const PANEL_WORDS = new Set([
  "HALLAZGOS", "TÉCNICAS", "SESIÓN", "CAMBIOS", "AGRESIVO", "FALLÓ", "AUSENTE", "lista", "levantando", "caída", "sin estado", "filtrada", "sin confirmar",
  "modo", "destructivo", "subagentes", "permitidos, SIN guard", "sólo archivos", "tools bloqueadas", "controles", "estrictos", "ejecución", "pendiente · Alt+W", "salida",
  "internet (LAN bloq.)", "sin target", "sin datos", "inactiva", "activo", "inactivo", "desactivado", "sin configurar", "caído", "último bloqueo",
  "SIN CONTENCIÓN / host", "GEKKO_EGRESS inválido", "estado sin determinar", "GEKKO_TOOLBOX no es un ID de contenedor de 64 caracteres hexadecimales",
  "fail-closed (vacío)", "indisponible", "sin recuento", "no se pudo consultar el registro", "confirmado", "hipótesis", "por validar", "refutado",
  "remediado", "otros", "lectura parcial", "filas incompatibles", "visor", "archivos leídos", "consultas", "sin workspace", "motor pdf", "listo",
  "no instalado", "sin podman", "herramientas ok", "bloqueadas", "con error", "archivos", "añadidas", "borradas",
]);
export const drawnWord = (word: string): string => (PANEL_WORDS.has(word) ? t(word) : word);
export const drawnTechnique = (line: string): string =>
  line.replace(/ \(obligatorio\)$/, () => " (" + t("obligatorio") + ")").replace(/ · sesión$/, () => ` · ${t("sesión")}`);

// D3/AC4: `session_new` en toolbox sólo sigue con la toolbox `lista`; nunca se crea la shell en otro lugar.
export function execSessionDecision(mode: ExecMode, exec: ExecRuntime | undefined): { ok: true } | { ok: false; note: string } {
  if (mode === "os") return { ok: true };
  const state = exec?.state ?? null;
  if (state === "lista") return { ok: true };
  const reason = plain(exec?.reason);
  return { ok: false, note: `FAIL: la toolbox está ${state ?? "sin estado"}${reason ? ` (${reason})` : ""}. No se creó la shell en ningún lado. Detente y avisa al operador: no la crees en el host ni por otra vía.` };
}

// Estado de la toolbox al cargar: sólo se inicializa uno nulo (idempotente, nunca pisa un estado ya escrito) y sólo en toolbox.
// La toolbox cuenta como `lista` si el entorno trae un ID de 64 hex; la identidad real se comprueba antes de cada `session_new`.
export function execStateAtLoad(current: ExecRuntime | undefined, mode: ExecMode, container: string | undefined): ExecRuntime {
  if (current?.state != null) return current;
  if (mode === "os") return current ?? { state: null, reason: "" };
  if (container !== undefined && CONTAINER_ID_RE.test(container)) return { state: "lista", reason: "" };
  return { state: "caída", reason: "GEKKO_TOOLBOX no es un ID de contenedor de 64 caracteres hexadecimales" };
}
// `docker inspect --type container --format '{{.Id}} {{.State.Running}}' <ID>` debe imprimir exactamente `<ID> true`: un contenedor
// que sólo se NOMBRA con un ID viejo resuelve por nombre pero imprime su propio ID.
export function containerIdentityVerdict(stdout: string, expectedId: string): { ok: true } | { ok: false; note: string } {
  const [id = "", running = "", ...extra] = stdout.trim().split(" ");
  if (id !== expectedId || extra.length > 0) return { ok: false, note: `el contenedor ${plain(expectedId, 64)} ya no es el validado al lanzar (docker inspect devolvió otro ID o una salida inesperada)` };
  if (running !== "true") return { ok: false, note: "el contenedor validado no está en marcha" };
  return { ok: true };
}
// Lugar de una shell (REQ-TBX-011): mismo modo y mismo contenedor. Un contenedor reemplazado es OTRO lugar.
export const samePlace = (a: ShellPlace, b: ShellPlace): boolean => a.mode === b.mode && a.container === b.container;
// `session_list` consulta el lugar vigente más cada lugar distinto de las shells propias, cada uno una vez.
export function placesToProbe(current: ShellPlace, owned: ShellPlace[]): ShellPlace[] {
  return [current, ...owned].reduce<ShellPlace[]>((seen, p) => (seen.some((q) => samePlace(p, q)) ? seen : [...seen, p]), []);
}
// Shells propias con ese nombre en OTRO lugar: el nombre es el asa del modelo y dos serían ambiguas.
export function otherPlaceShells<T extends { name: string; place: ShellPlace }>(shells: T[], name: string, place: ShellPlace): T[] {
  return shells.filter((s) => s.name === name && !samePlace(s.place, place));
}

export type ExecAction = "to-toolbox" | "to-os" | "retry" | "none";
export type ExecInput = { mode: ExecMode; state: ExecState | null; reason: string; workspace: string | null };
export type ExecRow = { label: string; hint: string; action: ExecAction };
// La fila única del bloque «ejecución»: qué dice y qué pide al pulsarla. `width` acota el motivo (viene de docker).
export function execRow(i: ExecInput, width = 70): ExecRow {
  const label = i.mode === "os" ? "os" : `toolbox · ${drawnWord(i.state ?? "sin estado")}${i.state === "caída" && plain(i.reason) ? ` · ${drawnWord(plain(i.reason))}` : ""}`;
  const shown = fit(label, Math.max(10, width - 6));
  if (!i.workspace) return { label: shown, action: "none", hint: t("sin workspace: sal de Pi y elige o crea uno en el menú del lanzador") };
  if (i.mode === "os") return { label: shown, action: "to-toolbox", hint: t("enter/espacio: pedir pasar a toolbox (pide confirmación)") };
  if (i.state === "lista") return { label: shown, action: "to-os", hint: t("enter/espacio: pedir volver a os (pide confirmación)") };
  if (i.state === "caída") return { label: shown, action: "retry", hint: t("enter/espacio: reintentar levantar la toolbox (sigue en toolbox); para ir a os: /gekko-toolbox off") };
  return { label: shown, action: "none", hint: t("la toolbox está levantando: espera a que termine, no hay nada que pulsar") };
}

// Lo que se sabe del contenedor al abrir la confirmación; llega asíncrono (`docker inspect`): "unknown" = aún no.
export type ContainerPlan = "unknown" | "create" | "start" | "adopt";
export type ExecConfirmInput = {
  action: Exclude<ExecAction, "none">; workspace: string; container: string;
  realDir: string | null; dirIsSymlink: boolean; vpn: boolean; plan: ContainerPlan;
  hostShells: number; // shells abiertas en el host: el cambio no las mueve ni las cierra
  egress?: EgressMode; // spec 052: opcional; ausente = sin fila nueva (mismo texto que antes)
  vpnLabel?: string; // spec 053: etiqueta opcional para VPN guardada del workspace (ej. nombre del .ovpn)
  osBashRouting?: boolean; // spec 059: con workspace+tmux (u opt-in) el bloqueo de bash sigue en pie en os; ausente = el texto viejo
};
// Texto de la confirmación y si `s` se acepta. Hacia os no hay nada asíncrono; hacia toolbox `s` espera al plan,
// a una ruta real resuelta y a que el directorio no sea un enlace.
export function execConfirmLines(i: ExecConfirmInput, width = 70): { lines: string[]; canConfirm: boolean } {
  const w = Math.max(20, width - 4), row = (k: string, v: string) => `  ${k.padEnd(11)}${fit(plain(v, 400), w - 11)}`;
  const foot = (can: boolean) => ["", can ? t("  s confirma · otra tecla cancela y no cambia nada") : t("  s no disponible · otra tecla cancela")];
  const done = (canConfirm: boolean, lines: string[]) => ({ canConfirm, lines: lines.map((l) => fit(l, width)) });
  if (i.action === "to-os") return done(true, [
    t("  Volver a os (esta sesión de Pi)"), "",
    row("workspace", i.workspace),
    t("  las shells nuevas nacen en el host"),
    i.osBashRouting === true
      ? t("  el bloqueo de `bash` sigue: en os el objetivo va por `session_*`")
      : t("  el bloqueo de `bash` contra hosts del scope deja de aplicar"),
    t("  el contenedor sigue arriba; las shells que tiene siguen donde nacieron"),
    ...foot(true)]);
  const blockers: string[] = [];
  const dirLines: string[] = [];
  if (i.dirIsSymlink) blockers.push(t("  ! el directorio del workspace es un enlace simbólico: se rehúsa"));
  if (i.realDir === null) blockers.push(t("  ! no se pudo resolver la ruta real del directorio"));
  else { // la ruta real se muestra entera (partida en filas, hasta 3): recortarla escondería adónde apunta el montaje
    const cap = 3 * (w - 11), full = plain(i.realDir, 4096), d = full.length > cap ? full.slice(0, cap - 1) + "…" : full;
    const mounts = t("se monta");
    for (let o = 0; o < d.length; o += w - 11) dirLines.push(`  ${(o === 0 ? mounts : "").padEnd(11)}${d.slice(o, o + w - 11)}`);
  }
  if (i.egress === "internet" && i.vpn) blockers.push(t("  ! GEKKO_OVPN está definida: salida 'internet' es incompatible con VPN"));
  const planText: Record<ContainerPlan, string> = {
    unknown: t("comprobando si el contenedor existe… (s no se acepta todavía)"),
    create: t("no existe: se CREARÁ"), start: t("existe detenido: se ARRANCARÁ"), adopt: t("ya está en marcha: se ADOPTARÁ (se comprueba que sea el esperado)"),
  };
  const canConfirm = blockers.length === 0 && i.plan !== "unknown";
  return done(canConfirm, [
    i.action === "retry" ? t("  Reintentar levantar la toolbox (el modo sigue en toolbox)") : t("  Pasar las shells nuevas a la toolbox"), "",
    row("workspace", i.workspace),
    row(t("contenedor"), i.container),
    ...dirLines,
    ...(i.egress !== undefined ? [row(t("salida"), i.egress === "internet" ? t("internet (público + DNS; LAN bloq.)") : t("sólo scope"))] : []),
    row("VPN", i.vpn ? (i.vpnLabel ? t("sí ({label})", { label: i.vpnLabel }) : t("sí (GEKKO_OVPN definida)")) : t("no (GEKKO_OVPN sin definir)")),
    ...(i.vpn ? [t("  ! no uses el mismo .ovpn en dos túneles a la vez: se pisan")] : []),
    row(t("estado"), planText[i.plan]),
    ...(i.hostShells > 0 ? [i.hostShells === 1
      ? t("  ! quedan {n} shell en el host: siguen activas y pueden llegar al objetivo", { n: i.hostShells })
      : t("  ! quedan {n} shells en el host: siguen activas y pueden llegar al objetivo", { n: i.hostShells })] : []),
    ...blockers,
    ...foot(canConfirm)]);
}

// Spec 052: fila y confirmación pura para alternar salida `scope` ↔ `internet` desde /gekko-policy (sólo TUI).
export type EgressAction = "to-internet" | "to-scope" | "none";
export type EgressRowInput = { mode: ExecMode; state: ExecState | null; egress: EgressMode; workspace: string | null; vpn: boolean; switching?: boolean };
export type EgressRow = { label: string; hint: string; action: EgressAction };
export function egressRow(i: EgressRowInput, width = 70): EgressRow {
  const label = i.egress === "internet" ? t("salida: internet (LAN bloq.)") : t("salida: sólo scope");
  const shown = fit(label, Math.max(10, width - 6));
  if (!i.workspace) return { label: shown, action: "none", hint: t("sin workspace: sal de Pi y elige o crea uno en el menú del lanzador") };
  if (i.mode !== "toolbox") return { label: shown, action: "none", hint: t("sólo aplica en modo toolbox (pasa primero a toolbox)") };
  if (i.switching) return { label: shown, action: "none", hint: t("cambiando la salida de red: espera a que termine") };
  if (i.state !== "lista") return { label: shown, action: "none", hint: t("la toolbox debe estar lista para cambiar la salida de red") };
  if (i.egress === "internet") return { label: shown, action: "to-scope", hint: t("enter/espacio: volver a salida sólo scope (corta internet y DNS)") };
  return { label: shown, action: "to-internet", hint: i.vpn ? t("GEKKO_OVPN definida: incompatible con salida 'internet'") : t("enter/espacio: abrir salida a internet público + DNS (pide confirmación)") };
}

export type EgressConfirmInput = { action: Exclude<EgressAction, "none">; workspace: string; netContainer: string; vpn: boolean };
export function egressConfirmLines(i: EgressConfirmInput, width = 70): { lines: string[]; canConfirm: boolean } {
  const w = Math.max(20, width - 4), row = (k: string, v: string) => `  ${k.padEnd(11)}${fit(plain(v, 400), w - 11)}`;
  const foot = (can: boolean) => ["", can ? t("  s confirma · otra tecla cancela y no cambia nada") : t("  s no disponible · otra tecla cancela")];
  const done = (canConfirm: boolean, lines: string[]) => ({ canConfirm, lines: lines.map((l) => fit(l, width)) });
  if (i.action === "to-scope") return done(true, [
    t("  Volver a salida sólo scope (spec 030)"), "",
    row("workspace", i.workspace),
    row(t("lateral"), i.netContainer),
    t("  corta internet público y DNS de inmediato para toda la red del lateral"),
    t("  aplica a las shells del modelo y al puente del operador (051)"),
    t("  las shells abiertas siguen vivas; sólo queda alcanzable scope.txt"),
    ...foot(true)]);
  const blockers: string[] = [];
  if (i.vpn) blockers.push(t("  ! GEKKO_OVPN está definida: salida 'internet' es incompatible con VPN"));
  const canConfirm = blockers.length === 0;
  return done(canConfirm, [
    t("  Abrir salida a internet público en la toolbox (spec 052)"), "",
    row("workspace", i.workspace),
    row(t("lateral"), i.netContainer),
    t("  se abre: internet público IPv4 y DNS (sin filtro contra terceros)"),
    t("  aplica a toda la red del lateral: shells del modelo y puente del operador (051)"),
    t("  bloqueado: LAN/privadas/Tailscale/metadata/bridge (salvo scope.txt) e IPv6"),
    t("  el guard sigue bloqueando IPv4 literales fuera de scope.txt; shells vivas"),
    ...blockers,
    ...foot(canConfirm)]);
}
// Teclas de la confirmación: sólo `s`/`S` confirma (y sólo si se puede); `s` sin poder confirmar espera; el resto cierra.
export function execStepKey(key: string, canConfirm: boolean): "confirm" | "wait" | "close" {
  if (key !== "s" && key !== "S") return "close";
  return canConfirm ? "confirm" : "wait";
}

// Cuerpo del overlay de /gekko-policy; `sel` indexa [...rows, ...view, (salida), (ejecución)] y la pista mostrada es la del seleccionado.
// `exec` es la fila del bloque «ejecución» (spec 014) y `egress` la de salida (spec 052): sin ellas el cuerpo es el de siempre, byte a byte.
export function policyOverlayBody(rows: PolicyRow[], view: ViewRow[], sel: number, exec?: ExecRow, egress?: EgressRow): string[] {
  const extra = [...(exec && egress ? [{ label: egress.label, checked: false, hint: egress.hint }] : []), ...(exec ? [{ label: exec.label, checked: false, hint: exec.hint }] : [])];
  const items: { label: string; checked: boolean; hint: string }[] = [...rows, ...view, ...extra];
  const line = (r: { label: string; checked: boolean; remaining?: string; cycle?: boolean }, i: number) =>
    (r.cycle ? `  ${i === sel ? "›" : " "} ↻ ${r.label}` : `  ${i === sel ? "›" : " "} ${r.checked ? "[x]" : "[ ]"} ${r.label}${r.remaining ? ` · ${r.remaining}` : ""}`);
  const base = rows.length + view.length;
  const egressIdx = exec && egress ? base : -1;
  const execIdx = exec ? (egress ? base + 1 : base) : -1;
  const egressLines = exec && egress ? ["", t("  salida de red (sólo modo toolbox · no es una autorización)"), `  ${sel === egressIdx ? "›" : " "} ${egress.label}`] : [];
  const execLines = exec ? ["", t("  ejecución (dónde nacen las shells · no es una autorización)"), `  ${sel === execIdx ? "›" : " "} ${exec.label}`] : [];
  return [
    t(" GEKKO · pre-autorización de técnicas (modo AGRESIVO)"),
    t(" tildar = pre-autorizar · el guard SIEMPRE bloquea lo no tildado"),
    "",
    ...rows.map((r, i) => line(r, i)),
    "",
    t("  vista (no es una autorización)"),
    ...view.map((r, i) => line(r, rows.length + i)),
    ...egressLines,
    ...execLines,
    "",
    `   ${items[sel].hint}`,
    "",
    t("  lateral: fuera de scope = bloqueo; tildar sólo salta la pregunta in-scope"),
    t("  DoS: siempre bloqueado (sin casilla) · el piso del guard no se mueve"),
    "",
    t("  ↑/↓ o j/k mover · espacio/enter alterna · c limpia auths · q/esc cierra"),
  ];
}

// Pure toggle of a technique's blanket pre-authorization (target "*"). Enabling adds {action,"*",
// until}; disabling drops EVERY "*" auth for that action. Returns a NEW auth list — never mutates.
// `mins` = minutos o la duración elegida (spec 058: `untilFor`, con el tope de 8 h de bruteforce en `sesion`).
// DoS is unreachable (not a ChangeClass handled here); the guard's hard-deny floor is unaffected.
export function toggleTechnique(auth: Authorization[], action: ChangeClass, now: number, mins: PolicyDuration): Authorization[] {
  const kept = auth.filter((a) => !(a.action === action && a.target === "*"));
  return policyChecked(auth, action, now) ? kept : [...kept, { target: "*", action, until: untilFor(action, mins, now) }];
}

// Per-technique disposition board for the sidebar/detail (one line each, fills vertical space —
// the operator asked to list the gated techniques downward). Each tag is derived from the SAME
// inputs admitChange uses, so it never claims an auto-approval the broker would not grant:
//   permit  = auto-runs now (brute-force with a current auth, or any gated action pre-authorized
//             while AGRESIVO) · block = brute-force without a named auth (deny-wins) · consult =
//             the guard will ask the operator first (DEFAULT, or AGRESIVO without a standing auth).
// A specific-target auth is shown as its IP(s); a blanket (*) auth shows no suffix.
const DISP_SYM = { permit: "✓", consult: "?", block: "✗" } as const;
export function techniqueBoard(mode: Mode, auth: Authorization[], now: number): string[] {
  const tickable = POLICY_TECHNIQUES.map((t) => {
    const cur = auth.filter((a) => a.action === t.key && a.until > now);
    const ok = cur.length > 0;
    const disp = t.key === "bruteforce" ? (ok ? "permit" : "block") : (mode === "aggressive" && ok) ? "permit" : "consult";
    const tgts = cur.some((a) => a.target === "*") ? "" : ok ? ` (${[...new Set(cur.map((a) => a.target))].slice(0, 2).join(",")})` : "";
    const left = ok ? ` · ${remainingLabel(Math.max(...cur.map((a) => a.until)), now)}` : ""; // spec 058: lo que le queda a la que más dura
    return `  ${DISP_SYM[disp]} ${t.key}${tgts}${left}`;
  });
  // Las clases always-confirm no son tildables → siempre "?" (nunca auto), se listan al final.
  return [...tickable, ...ALWAYS_CONFIRM.map((k) => `  ${DISP_SYM.consult} ${k} (obligatorio)`)];
}

// Un solo motivo para el deny de brute-force (handler del guard y admitChange): dice también por qué una
// autorización por IP vigente puede no alcanzar, que es el caso que confundía.
export const BRUTEFORCE_DENY = "GEKKO: brute-force sin autorización nombrada que lo cubra — rechazo en todos los modos (scope.md). Requiere aprobación nombrada y vigente (/gekko-auth). Una autorización por IP sólo cubre un comando simple; uno compuesto — con `;`, `&`, `|`, salto de línea o `$(`, también entre comillas — necesita la autorización `*`.";
function admitOne(mode: Mode, hay: string, cmd: string, auth: Authorization[], now: number, hasTUI: boolean, cls: ChangeClass): Admission {
  if (cls === "bruteforce") {
    return authorizedFor(auth, cmd, "bruteforce", now)
      ? { action: "allow", cls, reason: "brute-force con aprobación nombrada y vigente" }
      : { action: "block", cls, reason: BRUTEFORCE_DENY };
  }
  // log-cleanup: NUNCA auto, ni en AGRESIVO con auth (integridad de evidencia, engagement-authz §4).
  if (ALWAYS_CONFIRM.includes(cls)) {
    return hasTUI
      ? { action: "confirm", cls, reason: `GEKKO: ${cls} siempre requiere confirmación — la limpieza se documenta, no se auto-aprueba` }
      : { action: "block", cls, reason: `GEKKO: ${cls} requiere confirmación y no hay TUI — bloqueo explicativo` };
  }
  // FIX (confirmación infinita): exigir isAttributable mataba la casilla en la práctica — TODO comando
  // real es compuesto (&&, heredoc, pipes) y scanInput une los campos con "\n", así que una técnica
  // tildada nunca auto-aprobaba y AGRESIVO preguntaba por todo. La atribución existe para casar el
  // TARGET de la autorización: una autorización GENERAL (target "*") es el operador diciendo
  // "cualquier objetivo, esta acción" → no la necesita; una autorización por IP la sigue exigiendo
  // (una cadena compuesta mezcla hosts). Cada clase se sigue gateando por separado (peor-gana), y el
  // piso duro (DoS/destructivo/scope/brute-force/log-cleanup) no se mueve.
  const authed = (policyChecked(auth, cls, now) || isAttributable(hay)) && authorizedFor(auth, cmd, cls, now);
  if (mode === "aggressive" && authed)
    return { action: "allow", cls, reason: `GEKKO: ${cls} autorizado y vigente — AGRESIVO omite la confirmación` };
  if (hasTUI) return { action: "confirm", cls, reason: `GEKKO: ${cls} requiere confirmación del operador` };
  return { action: "block", cls, reason: `GEKKO: ${cls} requiere confirmación y no hay TUI — bloqueo explicativo` };
}

/**
 * Mode-dependent admission for the change-types. Evaluates EVERY matched class and returns the
 * most restrictive outcome (block > confirm > allow):
 *   allow   — not a regulated change-type, OR AGGRESSIVE with a current, attributable authorization.
 *   confirm — DEFAULT, or AGGRESSIVE whose auto-approval could not be verified (ask the operator).
 *   block   — brute-force without named approval; or a confirm required with no TUI (plan §3:
 *             "sin TUI no hay preguntas → bloqueo explicativo; no queda colgado").
 * Deletion / DoS / out-of-scope are NOT handled here — the guard broker blocks them BEFORE this
 * stage runs and this stage can only allow (void) or block, never resurrect a denial. `other`
 * passes here because those other stages already ran; it is not the escape hatch for a change.
 * `cmd` is the command text used for target attribution; `hay` is all input, used for matching.
 */
export function admitChange(mode: Mode, hay: string, auth: Authorization[], now: number, hasTUI: boolean, cmd: string = hay): Admission {
  const classes = classifyChanges(hay);
  if (classes.length === 0) return { action: "allow", cls: "other", reason: "" };
  const rank: Record<Admission["action"], number> = { allow: 0, confirm: 1, block: 2 };
  let worst: Admission = { action: "allow", cls: "other", reason: "" };
  for (const cls of classes) {
    const a = admitOne(mode, hay, cmd, auth, now, hasTUI, cls);
    if (rank[a.action] > rank[worst.action]) worst = a;
  }
  return worst;
}
