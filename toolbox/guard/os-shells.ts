// Interruptores de las shells en modo os, leídos una vez del entorno del lanzador.
import { hostHasTmux, parseExecMode } from "../gekko-workspace.ts";
import { t } from "../panel/i18n.ts";

export const envFlag = (name: string): boolean => /^(?:1|true|yes)$/i.test(process.env[name] ?? "");

// Spec 059 (REQ-TBX-005 en `os`): dos interruptores leídos UNA vez al cargar, como los del lanzador — el modelo no los cambia
// desde la sesión (no controla el entorno de este proceso). `GEKKO_OS_SHELLS_ONLY=1` enciende el enrutamiento de `bash` en `os`
// aun sin workspace (headless): por defecto OFF para no tocar las corridas autónomas. `hostTmux` se
// sondea al cargar: sin tmux no hay vía session_* posible y el bloqueo no aplica (decisión D2 del operador).
// El selftest inyecta valores con setOsShellSwitches (mismo truco que `execDeps` para el CLI).
const osShellSwitches = { osShellsOnly: envFlag("GEKKO_OS_SHELLS_ONLY"), hostTmux: hostHasTmux() };
export function getOsShellSwitches(): { osShellsOnly: boolean; hostTmux: boolean } { return { ...osShellSwitches }; }
export function setOsShellSwitches(patch: Partial<{ osShellsOnly: boolean; hostTmux: boolean }>): void { Object.assign(osShellSwitches, patch); }
// ¿Rige el enrutamiento cuando el modo es `os`? El modo NO se mira acá: quien llama ya exigió mode === "os" (toolboxBashBlock).
// Workspace activo = GEKKO_WORKSPACE definido y distinto de "none"; sin workspace sólo el opt-in explícito.
export function osShellsActive(env: NodeJS.ProcessEnv = process.env, sw: { osShellsOnly: boolean; hostTmux: boolean } = osShellSwitches): boolean {
  if (!sw.hostTmux) return false;
  const ws = (env.GEKKO_WORKSPACE ?? "").trim();
  return (ws !== "" && ws !== "none") || sw.osShellsOnly;
}
// Aviso al operador (D2): en `os` con workspace activo y sin tmux la regla NO aplica — que el panel lo diga, no se lo esconda.
export function osTmuxNotice(env: NodeJS.ProcessEnv = process.env, sw: { hostTmux: boolean } = osShellSwitches): string | null {
  if (parseExecMode(env.GEKKO_EXEC ?? null) !== "os" || sw.hostTmux) return null;
  const ws = (env.GEKKO_WORKSPACE ?? "").trim();
  if (ws === "" || ws === "none") return null;
  return "sin tmux en el host: en os el bash contra hosts del scope NO se enruta a shells tmux y no hay shells session_* donde bindearse: instalá tmux o lanzá en modo toolbox";
}
// Texto que ve el operador al ir de toolbox a os (spec 059): con workspace + tmux el bloqueo sigue en pie; decirlo, no prometer el cese.
export function toOsBlockNote(): string {
  return osShellsActive()
    ? t("el bloqueo de `bash` contra hosts del scope sigue en pie: en os el objetivo va por `session_*`")
    : t("el bloqueo de `bash` contra hosts del scope deja de aplicar");
}
