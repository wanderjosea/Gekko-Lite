// Preautorizaciones por técnica y su duración (spec 001 AC04/AC14, spec 058).
import type { Authorization, ChangeClass } from "./admission.ts";
import { t } from "./i18n.ts";
import type { Mode } from "./mode.ts";

// The interactive panel is a VISUAL EDITOR over the SAME mode + authorizations the guard already
// enforces — NOT a parallel policy engine. A ticked technique === a current operator Authorization
// with target "*" (exactly what `/gekko-auth <action> * <mins>` creates); AGGRESSIVE then auto-
// approves an attributable, authorized action. Invariants this preserves for free:
//   · DoS is NOT a PolicyKey → it can never be ticked, and the broker denies it outright regardless.
//   · Ticking brute-force IS the operator's named approval (scope.md); the guard still blocks it
//     deny-wins without a current auth. The checkbox RECORDS approval, it never invents it.
//   · The guard's hard denies (scope / destructive / DoS) are untouched: ticking only governs the
//     confirm-vs-proceed gate (Gate B), never the enforcement floor (Gate A).
export type PolicyKey = "aggressive" | ChangeClass;
export type PolicyRow = { key: PolicyKey; label: string; checked: boolean; hint: string; remaining?: string };

// Techniques offered as checkboxes = the AUTH-gated change classes (never "other", never DoS).
export const POLICY_TECHNIQUES: { key: ChangeClass; label: string; hint: string }[] = [
  { key: "bruteforce",    label: "fuerza bruta / password-spray (acotada)", hint: "aprobación nombrada (scope.md); el guard la bloquea deny-wins sin esto" },
  { key: "password",      label: "modificación de contraseñas",            hint: "riesgo de lockout; cliente real: aprobación ESCRITA + rollback documentado" },
  { key: "account",       label: "alta / modificación de cuentas",         hint: "persistencia; revertir y documentar al cierre" },
  { key: "binary-upload", label: "carga de binarios",                      hint: "dropear tooling; temporal, limpiar al cierre" },
  { key: "lateral",       label: "movimiento lateral (a scopes permitidos)", hint: "ejecucion en otro host in-scope; el scope lo acota, por default se pregunta" },
  { key: "persistence",     label: "persistencia (cron/servicios/tareas)",   hint: "implante temporal; revertir y documentar al cierre" },
  { key: "cred-dump",       label: "volcado de credenciales (AD/LSASS)",      hint: "secretsdump/DCSync/lsass; intrusivo, toca el DC — least-intrusive proof" },
  { key: "service-control", label: "control de servicios (stop/restart)",     hint: "riesgo de outage; aprobación ESCRITA + rollback documentado en cliente" },
];
// Clases gated que NUNCA se auto-aprueban (ni en AGRESIVO con auth): sólo confirm, jamás permit.
// log-cleanup toca la integridad de evidencia (engagement-authz §4): la limpieza se DOCUMENTA, no se
// oculta. No va en POLICY_TECHNIQUES (no es tildable) pero el guard igual la gatea y el tablero la muestra.
export const ALWAYS_CONFIRM: ChangeClass[] = ["log-cleanup"];

// A technique is "checked" when a blanket (target "*") authorization for it is CURRENT.
export function policyChecked(auth: Authorization[], action: ChangeClass, now: number): boolean {
  return auth.some((a) => a.action === action && a.target === "*" && a.until > now);
}

// El selector de /gekko-policy es una fila de VISTA (nunca un PolicyKey): sólo decide el `until` de los toggles NUEVOS.
//   · `sesion` = Number.MAX_SAFE_INTEGER: finito (JSON.stringify(Infinity) es `null`), así `until > now` sigue valiendo sin tocar
//     authorizedFor ni policyChecked; session_start vacía runtime.auth, que es lo que lo "vence".
//   · D1: `bruteforce` NUNCA dura toda la sesión: con `sesion` se topa a 8 h.
export type PolicyDuration = number | "sesion"; // minutos enteros ≥ 1, o la sesión
export const POLICY_PRESET_MINS: readonly number[] = [60, 240, 480];
export const SESSION_UNTIL = Number.MAX_SAFE_INTEGER;
export const BRUTEFORCE_MAX_MINS = 480;
// Sólo enteros ≥ 1 (el `intEnv` de los topes acepta 0 = apagado; acá 0 crearía permisos ya vencidos); cualquier otra cosa cae a 60.
export function policyMinsFromEnv(raw: string | undefined): number {
  const t = (raw ?? "").trim();
  return /^\d{1,9}$/.test(t) && Number(t) >= 1 ? Number(t) : 60;
}
// El ciclo del selector: un valor propio de GEKKO_POLICY_MINS (si no es un preset) va primero.
export function durationOptions(envMins: number): PolicyDuration[] {
  return [...(POLICY_PRESET_MINS.includes(envMins) ? [] : [envMins]), ...POLICY_PRESET_MINS, "sesion"];
}
export function nextDuration(cur: PolicyDuration, envMins: number): PolicyDuration {
  const opts = durationOptions(envMins);
  return opts[(opts.indexOf(cur) + 1) % opts.length]; // un valor ajeno al ciclo vuelve al primero
}
export function durationLabel(d: PolicyDuration): string {
  if (d === "sesion") return "sesión";
  return d > 60 && d % 60 === 0 ? `${d / 60}h` : `${d}m`;
}
export function untilFor(action: ChangeClass, d: PolicyDuration, now: number): number {
  if (d !== "sesion") return now + d * 60000;
  return action === "bruteforce" ? now + BRUTEFORCE_MAX_MINS * 60000 : SESSION_UNTIL;
}
export function remainingLabel(until: number, now: number): string {
  if (until >= SESSION_UNTIL) return "sesión";
  const m = Math.max(1, Math.ceil((until - now) / 60000));
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60), r = m % 60;
  return h > 999 ? ">999h" : r ? `${h}h${r}m` : `${h}h`;
}
// Duración vigente de ESTA sesión de Pi (un singleton viejo no trae el campo) y su reinicio en cada session_start.
export function currentDuration(rt: { policyDuration?: PolicyDuration }, env: string | undefined): PolicyDuration {
  return rt.policyDuration ?? policyMinsFromEnv(env);
}
export function resetPolicyDuration(rt: { policyDuration?: PolicyDuration }, env: string | undefined): void {
  rt.policyDuration = policyMinsFromEnv(env);
}
// Lo que le queda a la autorización general (`*`) de una técnica: la que más dura de las vigentes.
function blanketRemaining(auth: Authorization[], action: ChangeClass, now: number): string | undefined {
  const cur = auth.filter((a) => a.action === action && a.target === "*" && a.until > now);
  return cur.length ? remainingLabel(Math.max(...cur.map((a) => a.until)), now) : undefined;
}

export function policyRows(mode: Mode, auth: Authorization[], now: number): PolicyRow[] {
  return [
    { key: "aggressive", label: t("modo AGRESIVO (auto-aprueba lo tildado)"), checked: mode === "aggressive", hint: t("sin esto, cada acción regulada pide confirmación al operador") },
    ...POLICY_TECHNIQUES.map((technique) => {
      const { key, label, hint } = technique;
      const checked = policyChecked(auth, key, now), remaining = checked ? blanketRemaining(auth, key, now) : undefined;
      return { key: key as PolicyKey, label: t(label), checked, hint: t(hint), ...(remaining ? { remaining: remaining === "sesión" ? t("sesión") : remaining } : {}) };
    }),
  ];
}

// Spec 011: el check del espejo vive en el overlay pero NO es una autorización: fila propia, nunca un PolicyKey.
// Spec 058: con `duration` suma la fila del selector de duración (también de vista; `cycle` = se dibuja sin casilla).
export type ViewRow = { key: "mirror" | "duration"; label: string; checked: boolean; hint: string; cycle?: boolean };
export function viewRows(mirror: boolean | undefined, duration?: PolicyDuration): ViewRow[] {
  const rows: ViewRow[] = [{ key: "mirror", label: t("abrir una ventana por cada shell nueva"), checked: mirror !== false, hint: t("sólo afecta a las shells nuevas · no es una pre-autorización") }];
  if (duration !== undefined) rows.push({ key: "duration", cycle: true, checked: false, label: t("duración de las nuevas autorizaciones: {duration}", { duration: duration === "sesion" ? t("sesión") : durationLabel(duration) }),
    hint: t("espacio/enter alterna 60m · 4h · 8h · sesión · sólo toggles nuevos: no renueva lo ya tildado · fuerza bruta: tope 8 h · no es una autorización") });
  return rows;
}
