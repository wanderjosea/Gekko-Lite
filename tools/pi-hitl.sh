#!/usr/bin/env bash
set -euo pipefail

# Lo heredado que NO es del operador: un servidor tmux viejo (o un `tmux set-environment -g` del modelo) lo trae. Se descarta antes
# de usar nada, y otra vez tras aplicar el frame declarativo de entorno (REQ-WS-015): GEKKO_EGRESS_SCOPE le dice al CLI de workspace
# qué scope aplicar al filtro de salida; NODE_OPTIONS, BASH_ENV/ENV y PYTHONPATH/PYTHONHOME/PYTHONSTARTUP cargan código en cada
# node, bash o python que lance el lanzador; los GIT_* redirigen el repositorio que lee (manifiesto de KB, rama, estado). Lo que
# el operador exporta a propósito (GEKKO_WS_ROOT, VISUAL, EDITOR, …) no se toca. Una BASH_ENV ya corrió en la línea 1 de ESTE
# script, antes de poder descartarla: lo que se evita es que llegue a sus hijos (GAP-85).
# Spec 097: --dangerously-skip-containment se acepta EXCLUSIVAMENTE del argv directo, nunca de env/tmux/.env.
skip_containment=0
_pi_user_args=()
_saw_dd=0
for _arg in "$@"; do
  if [ "$_saw_dd" -eq 0 ] && [ "$_arg" = "--" ]; then _saw_dd=1; _pi_user_args+=("$_arg"); continue; fi
  if [ "$_saw_dd" -eq 0 ] && [ "$_arg" = "--dangerously-skip-containment" ]; then skip_containment=1; continue; fi
  _pi_user_args+=("$_arg")
done
unset _arg _saw_dd

drop_inherited() {
  unset GEKKO_EXEC GEKKO_EGRESS_SCOPE GEKKO_EGRESS_HOSTS GEKKO_EGRESS GEKKO_OVPN_SOURCE DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG \
    GEKKO_PG_ADMIN_PASSWORD GEKKO_PG_ADMIN_ROLE PGPASSWORD \
    GEKKO_ONBOARDING_READY GEKKO_ONBOARDING_SESSION GEKKO_CONFIG_LOCK \
    GEKKO_CONSOLE_PANE GEKKO_CONSOLE_STYLE_BEFORE GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE \
    GEKKO_COORD_STATE GEKKO_SESSION_ID \
    NODE_OPTIONS BASH_ENV ENV PYTHONPATH PYTHONHOME PYTHONSTARTUP \
    GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_EXEC_PATH
  local inherited
  while IFS= read -r inherited; do unset "$inherited"; done < <(compgen -e | grep '^GIT_CONFIG' || true)
}
drop_inherited

frame_error() { echo "error: $1" >&2; exit 1; }

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

# Un guard vacío, o sin su export por defecto, no frena a Pi (carga la extensión, no encuentra la función y sigue): sin el guard
# real no se lanza. El arranque pendiente comprueba además la señal del guard (REQ-WS-019).
if ! grep -q '^export default function gekkoGuard' "$repo_root/toolbox/gekko-guard.ts" 2>/dev/null; then
  echo "error: toolbox/gekko-guard.ts falta o está vacío (o no exporta gekkoGuard): Pi arrancaría sin guard. Pi no arranca." >&2
  exit 1
fi
# Comprueba cada módulo ./{guard,workspace,panel}/*.ts importado (detecta módulos ausentes) y cada módulo presente en esos subdirectorios.
while IFS= read -r rel_mod; do
  [ -n "$rel_mod" ] || continue
  if [ ! -r "$repo_root/$rel_mod" ] || ! grep -q '^export ' "$repo_root/$rel_mod" 2>/dev/null; then
    echo "error: $rel_mod falta o está vacío: Pi no arranca." >&2
    exit 1
  fi
done < <(
  {
    for f in "$repo_root"/toolbox/*.ts; do
      [ -r "$f" ] || continue
      case "$f" in *-selftest.ts|*.test.ts) continue ;; esac
      grep -hoE '"\./(guard|workspace|panel)/[a-z-]+\.ts"' "$f" 2>/dev/null | tr -d '"' | sed 's|^\./|toolbox/|' || true
    done
    for sub in guard workspace panel; do
      [ -d "$repo_root/toolbox/$sub" ] || continue
      for f in "$repo_root/toolbox/$sub"/*.ts; do
        [ -e "$f" ] || continue
        case "$f" in *-selftest.ts|*.test.ts) continue ;; esac
        printf 'toolbox/%s/%s\n' "$sub" "${f##*/}"
        [ -r "$f" ] || continue
        grep -hoE '"\./[a-z-]+\.ts"' "$f" 2>/dev/null | tr -d '"' | sed "s|^\./|toolbox/$sub/|" || true
        grep -hoE '"\.\./(guard|workspace|panel)/[a-z-]+\.ts"' "$f" 2>/dev/null | tr -d '"' | sed 's|^\.\./|toolbox/|' || true
      done
    done
  } | sort -u
)
# Las cuatro extensiones cargadas con -e deben existir cuando están en el árbol completo del repo.
if [ -r "$repo_root/toolbox/shell-session.ts" ] || [ -d "$repo_root/toolbox/workspace" ]; then
  for extension in shell-session.ts gekko-guard.ts gekko-coord.ts gekko-banner.ts; do
    if [ ! -r "$repo_root/toolbox/$extension" ]; then
      echo "error: toolbox/$extension falta o no es legible: Pi no arranca." >&2
      exit 1
    fi
  done
fi
# Pi cambia al repositorio. Resolvé antes la raíz de datos para el alta y las reaperturas.
if [[ "${GEKKO_WS_ROOT:-/}" != /* ]]; then export GEKKO_WS_ROOT="$PWD/$GEKKO_WS_ROOT"; fi
state_dir="${GEKKO_WS_ROOT:-$repo_root}/.gekko-state"

# Config local y credenciales se interpretan como datos declarativos, nunca como shell (REQ-WS-018).
_ovpn_caller="${GEKKO_OVPN:-}"
env_file="${GEKKO_HITL_ENV:-$state_dir/pi-hitl.env}"
env_out="$(python3 -I -B "$repo_root/tools/setup_profile.py" parse-env "$env_file" "${GEKKO_CRED_ENV:-}" "$state_dir/env")" || frame_error "no se pudo interpretar el entorno declarativo"
[ "${env_out##*$'\n'}" = $'OK\t1' ] || frame_error "frame de entorno sin sentinel OK"
_ovpn_from_env_file=0
while IFS=$'\t' read -r kind key value; do
  case "$kind" in
    META) [ "$key" = ovpn_from_env ] && [[ "$value" =~ ^[01]$ ]] || frame_error "META inválido en frame de entorno"; _ovpn_from_env_file="$value" ;;
    SET) [[ "$key" =~ ^GEKKO_[A-Z0-9_]+$ || "$key" = NO_COLOR ]] || frame_error "clave inválida en frame de entorno"; export "$key=$value" ;;
    OK) [ "$key" = 1 ] || frame_error "sentinel inválido en frame de entorno" ;;
    *) frame_error "registro desconocido en frame de entorno" ;;
  esac
done <<< "$env_out"
unset env_out
drop_inherited
if [ "$_ovpn_from_env_file" -eq 1 ]; then export GEKKO_OVPN_SOURCE=hitl-env
elif [ -n "$_ovpn_caller" ]; then export GEKKO_OVPN_SOURCE=caller
fi

prompt_file="$repo_root/docs/prompts/pi-hitl.md"
provider_selection=default
if [ -n "${GEKKO_PROVIDER:-}${GEKKO_MODEL:-}" ]; then provider_selection=explicit; fi
model="${GEKKO_MODEL:-}"
provider="${GEKKO_PROVIDER:-}"

# Pi config (providers, models, modealias, extensions) comes from the OPERATOR's own
# Pi config dir — PI_CODING_AGENT_DIR, default ~/.pi/agent — so `pi install` extensions
# and the hand-maintained models.json / modealias.json are actually loaded. The launcher
# does NOT override that dir and does NOT generate or overwrite models.json. Only local
# SESSION state is redirected into the gitignored repo state dir by launch-prepare.
session_dir="${GEKKO_PI_SESSION_DIR:-$state_dir/pi-sessions}"

if ! command -v pi >/dev/null 2>&1; then
  echo "error: pi is not installed (see docs/pi-hitl.md)" >&2
  exit 1
fi


if ! command -v tmux >/dev/null 2>&1; then
  echo "error: tmux is required by the shell-session extension (apt install tmux)" >&2
  exit 1
fi

# El CLI corre TypeScript: se mide la capacidad del node antes de leer models.json.
case "$(node -p 'process.features.typescript' 2>/dev/null)" in strip|transform) ;; *)
  echo "error: pi-hitl necesita un node que ejecute TypeScript (el actual: $(node --version 2>/dev/null || echo 'ausente'))." >&2
  echo "       Instalá el oficial: nvm install 22  (o nodejs.org). Después REINICIÁ LA SHELL (terminal nueva)" >&2
  echo "       y cerrá tmux (tmux kill-server): si no, sigue viendo el node viejo." >&2
  exit 1 ;;
esac

# Catch the common mistake early — otherwise pi fails at request time with an opaque
# "url invalid": pi does not interpolate ${...} in baseUrl, only in apiKey/headers.
cfg_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
if [ -f "$cfg_dir/models.json" ] && grep -qE '"baseUrl":[[:space:]]*"\$' "$cfg_dir/models.json"; then
  echo "error: $cfg_dir/models.json has a non-literal baseUrl (pi does not interpolate \$... there)." >&2
  echo "       Set baseUrl to the literal URL (the value of \$GEKKO_LLM_URL);" >&2
  echo "       apiKey CAN stay \"\$GEKKO_LLM_KEY\". See docs/pi-hitl.md." >&2
  exit 1
fi

# Pi es la única fuente del catálogo y de la disponibilidad de credenciales. El checker usa
# `auth check --no-refresh` y `--list-models --offline`: no copia el catálogo ni abre red.
provider_check="$(node --no-warnings --experimental-strip-types "$repo_root/toolbox/workspace/provider-launch.ts" \
  "$provider" "$model" "$cfg_dir/models.json" "$provider_selection")" || exit 1
launch_model=1
provider_destination=""  # sólo la que declara el proveedor elegido: la de otro sería falsa
case "$provider_check" in
  EMPTY) launch_model=0 ;;
  READY$'\t'*)
    IFS=$'\t' read -r _check_status _check_provider _check_model _check_destination <<< "$provider_check"
    [ "$_check_provider" = "$provider" ] && [ "$_check_model" = "$model" ] || frame_error "respuesta inválida del comprobador de proveedor"
    provider_destination="$_check_destination"
    ;;
  *) frame_error "respuesta inválida del comprobador de proveedor" ;;
esac
unset provider_check _check_status _check_provider _check_model _check_destination
coord_provider="$provider"; coord_model="$model"
if [ "$launch_model" = 0 ]; then coord_provider=""; coord_model=""; fi

# Workspace (spec 010): sin workspace no arranca Pi. Se resuelve ANTES del relanzamiento en tmux para que el
# menú salga en la terminal del operador. Sin terminal interactiva hay que dar GEKKO_WORKSPACE=<nombre>|none.
ws_cli() { node --no-warnings --experimental-strip-types "$repo_root/toolbox/gekko-workspace.ts" "$@"; }

ws="${GEKKO_WORKSPACE:-}"
if [ -z "$ws" ]; then
  if [ -t 0 ] && [ -t 2 ]; then
    ws="$(ws_cli pick)" || { echo "error: no se eligió workspace; Pi no arranca." >&2; exit 1; }
  else
    echo "error: falta GEKKO_WORKSPACE y no hay terminal interactiva para el menú." >&2
    echo "       Exportá GEKKO_WORKSPACE=<nombre> (un workspace de engagements/) o GEKKO_WORKSPACE=none" >&2
    echo "       (escape explícito: trabajo genérico, sin scope ni hallazgos de un engagement)." >&2
    exit 1
  fi
fi
ws_dir=""
if [ "$ws" != "none" ]; then
  ws_dir="$(ws_cli check "$ws")" || { echo "error: workspace '$ws' inválido (GEKKO_WORKSPACE); no se crea en silencio. Pi no arranca." >&2; exit 1; }
fi

# Fuera de tmux el panel lateral no puede existir: nos relanzamos dentro de una sesión nueva (lo que
# prepara la sesión del operador). Solo con terminal interactiva; GEKKO_SIDEBAR=0 lo evita.
# Pasar el intérprete resuelto al servidor existente. Nunca poner contraseñas en argv.
GEKKO_PYTHON="$(python3 -IB "$repo_root/tools/setup_onboarding.py" python)" || exit 1
export GEKKO_PYTHON
if [ -z "${TMUX:-}" ] && [ "${GEKKO_SIDEBAR:-1}" != "0" ] && [ -t 0 ] && [ -t 1 ]; then
  # si el launcher falla adentro, tmux cerraría la sesión al instante y el error no se vería: se espera un Enter
  # `env -u`: el servidor tmux no debe capturar el workspace en su entorno (lo heredaría otra ventana), ni reinyectar
  # un GEKKO_OVPN viejo capturado en el servidor tmux cuando la shell invocadora no lo definió (spec 053 AC3).
  tmux_ovpn=(-u GEKKO_OVPN)
  [ -z "$_ovpn_caller" ] || tmux_ovpn=(GEKKO_OVPN="$_ovpn_caller")
  _skip_flag=()
  [ "$skip_containment" -eq 0 ] || _skip_flag=(--dangerously-skip-containment)
  unset GEKKO_PG_PASSWORD
  exec env -u GEKKO_WORKSPACE -u GEKKO_WORKSPACE_DIR tmux new-session env -u GEKKO_COORD_STATE -u GEKKO_SESSION_ID -u GEKKO_PG_PASSWORD "${tmux_ovpn[@]}" GEKKO_HITL_ENV="$env_file" GEKKO_WORKSPACE="$ws" GEKKO_PYTHON="$GEKKO_PYTHON" \
    ${GEKKO_SESSION_NAME:+GEKKO_SESSION_NAME="$GEKKO_SESSION_NAME"} \
    GEKKO_REPORT="${GEKKO_REPORT:-1}" ${GEKKO_DNS:+GEKKO_DNS="$GEKKO_DNS"} sh -c \
    '"$@" && exit 0; rc=$?; printf "\n[pi-hitl] el launcher terminó con error %s dentro de tmux (motivo arriba). Enter para cerrar. " "$rc"; read -r _; exit "$rc"' \
    sh "$repo_root/tools/pi-hitl.sh" "${_skip_flag[@]}" "${_pi_user_args[@]}"
fi

# Coordinación multimodelo: estado de ESTE lanzamiento, calculado después del relanzamiento tmux.
mkdir -p -- "$state_dir"
for stale in "$state_dir"/coord.*.json; do
  [ -e "$stale" ] || continue
  cpid="${stale%.json}"; cpid="${cpid##*.}"
  case "$cpid" in ''|*[!0-9]*) continue ;; esac
  kill -0 "$cpid" 2>/dev/null || rm -f -- "$stale" "$stale.tmp"
done
if [ "$ws" = "none" ]; then GEKKO_COORD_STATE="$state_dir/coord.$$.json"
else GEKKO_COORD_STATE="$state_dir/coord.$ws.$$.json"; fi
export GEKKO_COORD_STATE
if [ -n "${GEKKO_SESSION_NAME:-}" ] && ! [[ "$GEKKO_SESSION_NAME" =~ ^[a-z0-9][a-z0-9_-]{0,31}$ ]]; then
  echo "error: GEKKO_SESSION_NAME inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31}); Pi no arranca." >&2
  exit 1
fi

if [[ -t 0 && -t 2 && -z ${GEKKO_PG_PASSWORD:-} && -f "$state_dir/findings-installation.json" ]] &&
    "$GEKKO_PYTHON" -IB "$repo_root/tools/setup_onboarding.py" needs-password "$state_dir"; then
  read -rsp 'Clave operativa de PostgreSQL para esta sesión (Enter para omitir) ' GEKKO_PG_PASSWORD || true
  printf '\n' >&2
  export GEKKO_PG_PASSWORD
fi

if [ "$skip_containment" -eq 1 ] && [ -t 0 ] && [ -t 2 ]; then
  printf '\n[pi-hitl] ALERTA: --dangerously-skip-containment ejecuta bash SIN contenedor, con tus privilegios del host.\n' >&2
  printf '          Escribí exactamente "host" para confirmar esta sesión (no se guarda): ' >&2
  read -r _confirm_host || { echo "error: confirmación cancelada; Pi no arranca." >&2; exit 1; }
  [ "$_confirm_host" = "host" ] || { echo "error: confirmación rechazada; Pi no arranca." >&2; exit 1; }
  unset _confirm_host
fi

generated_prompt="$state_dir/pi-hitl.prompt.$ws.md"
prep_args=(launch-prepare --workspace "$ws" --repo-root "$repo_root" --prompt-base "$prompt_file" --prompt-out "$generated_prompt"
  --coord-state "$GEKKO_COORD_STATE" --provider "$coord_provider" --model "$coord_model" --llm-url "${GEKKO_LLM_URL:-}"
  --models-file "$cfg_dir/models.json" --hitl-env "$env_file" --ovpn-from-env-file "$_ovpn_from_env_file"
  --skip-containment "$skip_containment")
[ -z "${GEKKO_SESSION_NAME:-}" ] || prep_args+=(--session-name "$GEKKO_SESSION_NAME")
prep_out="$(ws_cli "${prep_args[@]}")" || frame_error "launch-prepare falló"
[ "${prep_out##*$'\n'}" = $'OK\t1' ] || frame_error "frame de launch-prepare sin sentinel OK"
ws_dir=""; GEKKO_EXEC=""; GEKKO_EGRESS=""; ws_ovpn=""; toolbox_id=""; session_dir=""; scope_n=""; scope_desc=""
prep_warnings=()
while IFS=$'\t' read -r prep_key prep_value prep_extra; do
  [ -z "$prep_extra" ] || frame_error "registro con campos extra en frame de launch-prepare"
  case "$prep_key" in
    ws_dir) ws_dir="$prep_value" ;; exec_mode) GEKKO_EXEC="$prep_value" ;; egress) GEKKO_EGRESS="$prep_value" ;;
    ws_ovpn) ws_ovpn="$prep_value" ;; toolbox_id) toolbox_id="$prep_value" ;; session_dir) session_dir="$prep_value" ;;
    scope_n) scope_n="$prep_value" ;; scope_desc) scope_desc="$prep_value" ;; skip_containment) ;; WARN) prep_warnings+=("$prep_value") ;;
    OK) [ "$prep_value" = 1 ] || frame_error "sentinel inválido en frame de launch-prepare" ;; *) frame_error "clave desconocida en frame de launch-prepare" ;;
  esac
done <<< "$prep_out"
unset prep_out prep_args prep_key prep_value prep_extra
[[ "$GEKKO_EXEC" =~ ^(pending|os|toolbox)$ && "$GEKKO_EGRESS" =~ ^(scope|internet)$ && "$scope_n" =~ ^[0-9]+$ ]] || frame_error "valores inválidos en frame de launch-prepare"
export GEKKO_EXEC GEKKO_EGRESS
unset GEKKO_ONBOARDING_READY GEKKO_ONBOARDING_SESSION GEKKO_CONFIG_LOCK
if [ "$GEKKO_EXEC" = pending ]; then
  if [ "${#_pi_user_args[@]}" -ne 0 ] || [ ! -t 0 ] || [ ! -t 1 ]; then
    echo "error: la configuración pendiente requiere la TUI sin argumentos adicionales de Pi." >&2
    exit 1
  fi
  unset GEKKO_OVPN GEKKO_GUARD_SELFTEST GEKKO_PANEL_STATE GEKKO_TMUX_DIR GEKKO_COORD_STATE
  while IFS= read -r switch; do unset "$switch"; done < <(compgen -e | grep '^GEKKO_ALLOW_' || true)
  [[ "$cfg_dir" = /* ]] || cfg_dir="$PWD/$cfg_dir"
  if [ "${GEKKO_REPORT:-1}" = 0 ]; then unset GEKKO_REPORT_AFTER_SETUP; else export GEKKO_REPORT_AFTER_SETUP=1; fi
  export GEKKO_REPORT=0
  export GEKKO_AUDIT="$state_dir/decisions.jsonl"
fi
unset GEKKO_TOOLBOX
toolbox_name="gekko-tb-$ws"
if [ -n "$toolbox_id" ]; then
  export GEKKO_TOOLBOX="$toolbox_id"
  export GEKKO_TMUX_DIR="$ws_dir/.gekko-sockets"
fi
if [ "$ws" != "none" ]; then
  export GEKKO_WORKSPACE="$ws"
  export GEKKO_WORKSPACE_DIR="$ws_dir"
  export GEKKO_SCOPE="$ws_dir/scope.txt"
  export GEKKO_FINDINGS="$ws_dir/findings.jsonl"
else
  export GEKKO_WORKSPACE="none"
  unset GEKKO_WORKSPACE_DIR
fi

# Aviso de salida (REQ-WS-012): lo decide `docker inspect` al salir, no el modo del lanzamiento (con Pi abierto se
# puede levantar el contenedor). Sin docker, sin workspace o con docker colgado no imprime nada y no se queda esperando.
notify_running_toolbox() {
  if [ "$(type -t close_coord_session 2>/dev/null || true)" = function ]; then close_coord_session; fi
  [ "$GEKKO_EXEC" != pending ] && [ "$ws" != "none" ] && command -v docker >/dev/null 2>&1 || return 0
  local tb_up=0 op_up=0 op_name="gekko-op-$ws" net_name="gekko-net-$ws" out="" rc=0
  out="$(timeout 5 docker inspect --type container --format '{{.State.Running}}' "$toolbox_name" 2>/dev/null)" || rc=$?
  [ "$rc" -eq 124 ] && return 0
  [ "$out" = true ] && tb_up=1
  rc=0; out="$(timeout 5 docker inspect --type container --format '{{.State.Running}}' "$op_name" 2>/dev/null)" || rc=$?
  [ "$rc" -eq 124 ] && return 0
  [ "$out" = true ] && op_up=1
  if [ "$tb_up" = 1 ] && [ "$op_up" = 1 ]; then
    echo "[pi-hitl] contenedores activos: $toolbox_name, $op_name (y su red $net_name); apagar: docker rm -f $toolbox_name $op_name $net_name" >&2
  elif [ "$tb_up" = 1 ]; then
    echo "[pi-hitl] contenedor activo: $toolbox_name (y su red $net_name); apagar: docker rm -f $toolbox_name $net_name" >&2
  elif [ "$op_up" = 1 ]; then
    echo "[pi-hitl] contenedor activo: $op_name (y su red $net_name); apagar: docker rm -f $op_name $net_name" >&2
  else
    out="$(timeout 5 docker inspect --type container --format '{{.State.Running}}' "$net_name" 2>/dev/null)" || true
    [ "$out" = true ] && echo "[pi-hitl] red activa: $net_name (puede llevar VPN); apagar: docker rm -f $net_name" >&2
  fi
  return 0
}

# Derivación desde el workspace: lo que traiga el entorno para scope/hallazgos se pisa (y se avisa en el banner).
env_warnings=()
flag_on() { case "${1,,}" in 1|true|yes) return 0 ;; *) return 1 ;; esac; }
# Todo interruptor GEKKO_ALLOW_* encendido llega al guard desde el entorno heredado: el banner lo dice, sea cual sea.
while IFS= read -r switch; do
  if flag_on "${!switch}"; then env_warnings+=("$switch=${!switch} está encendido en el entorno"); fi
done < <(compgen -e | grep '^GEKKO_ALLOW_' || true)
[ -z "${GEKKO_DNS:-}" ] || env_warnings+=("GEKKO_DNS=${GEKKO_DNS} está definido en el entorno")
env_warnings+=("${prep_warnings[@]}")
# Configuración de Pi del repo que el lanzador no puso (extensiones, SYSTEM.md, mcp.json, packages): se avisa, no se rehúsa.
while IFS= read -r pi_config_note; do
  [ -z "$pi_config_note" ] || env_warnings+=("$pi_config_note")
done < <(bash "$repo_root/tools/pi-config-warnings.sh" "$repo_root")
coord_closed=0
close_coord_session() {
  [ "${coord_closed:-0}" = 1 ] && return 0
  coord_closed=1
  [ -n "${GEKKO_COORD_STATE:-}" ] || return 0
  ws_cli coord-close --root "${GEKKO_WS_ROOT:-$repo_root}" --state-file "$GEKKO_COORD_STATE" >/dev/null 2>&1 || true
  rm -f -- "$GEKKO_COORD_STATE" "${GEKKO_COORD_STATE}.tmp"
}

# Módulo de reportes: un ensure fallido sólo avisa. La URL heredada se descarta siempre: sólo vale la que confirma ensure.
unset GEKKO_REPORT_URL
pdf_note=""
if [ "$ws" != "none" ] && [ "${GEKKO_REPORT:-1}" != "0" ]; then
  # Only the interactive launcher may offer the local image, before the report server starts.
  if [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && [ -f "$repo_root/toolbox/.pdf-release/render.oci.tar" ]; then
    pdf_note="$(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 /usr/bin/python3 -IB "$repo_root/toolbox/pdf/install.py" offer)" ||
      pdf_note="No se pudo preparar la descarga con índice. Podés usar «Exportar PDF»."
  fi
  report_out="$("$GEKKO_PYTHON" "$repo_root/.claude/tools/findings_web.py" ensure 2>&1)" && report_ok=1 || report_ok=0
  if [ "$report_ok" = 1 ] && [[ "$report_out" =~ ^http://127\.0\.0\.1:[0-9]+/$ ]]; then
    export GEKKO_REPORT_URL="$report_out"
  else
    env_warnings+=("módulo de reportes no disponible: ${report_out:-ensure no devolvió una URL}")
  fi
fi

# Do NOT set PI_CODING_AGENT_DIR: let pi use its default (~/.pi/agent of the launching
# user), which is where the operator installed extensions and wrote models.json/modealias.
mkdir -p -- "$session_dir"
chmod 700 -- "$session_dir"

# El historial se guarda en el workspace aunque el perfil de Pi sea temporal.
export PI_CODING_AGENT_SESSION_DIR="$session_dir"
export PI_TELEMETRY=0
export PI_SKIP_VERSION_CHECK=1

# gekko-guard: broker (scope/DoS) + firewall en cada tool-call, in-process e
# independiente del modelo. scope.txt = allowlist de targets del engagement (fail-closed).
export GEKKO_SCOPE="${GEKKO_SCOPE:-$repo_root/scope.txt}"

# Manifiesto de KB (spec 020, REQ-FW-015): huellas de las entradas de kb/ que coinciden con HEAD, y su sello por
# entorno. Con él, un `read` de una entrada sin cambios llega como playbook del equipo; sin él, todo cercado como siempre.
kb_manifest="$state_dir/kb-manifest.$ws.json"
kb_err="$state_dir/kb-manifest.$ws.err"
mkdir -p -- "$state_dir"
kb_manifest_ok=0
if kb_pin="$(python3 -I "$repo_root/.claude/tools/kb_manifest.py" --kb "$repo_root/kb" --root "$repo_root/kb" --git-clean --out "$kb_manifest" 2>"$kb_err")"; then
  kb_manifest_ok=1
fi
kb_err_line="$(tail -n 1 -- "$kb_err" 2>/dev/null || true)"
rm -f -- "$kb_err"
if [[ "$kb_err_line" =~ ([0-9]+)\ señaladas,\ ([0-9]+)\ omitidas ]] && (( BASH_REMATCH[1] > 0 || BASH_REMATCH[2] > 0 )); then
  env_warnings+=("KB: ${BASH_REMATCH[1]} señaladas, ${BASH_REMATCH[2]} omitidas (llegan cercadas)")
fi
if (( kb_manifest_ok == 1 )) && [[ "$kb_pin" =~ ^[0-9a-f]{64}$ ]]; then
  export GEKKO_KB_MANIFEST="$kb_manifest" GEKKO_KB_MANIFEST_SHA256="$kb_pin"
else
  unset GEKKO_KB_MANIFEST GEKKO_KB_MANIFEST_SHA256
  [ -z "$kb_err_line" ] || printf '%s\n' "$kb_err_line" >&2
  echo "aviso: no pude escribir el manifiesto de KB: las lecturas de la KB llegan cercadas." >&2
fi

# Banner estilo neofetch: logo Gekko (izq) + estado de la sesión (der). A stderr, para no
# ensuciar stdout si pi corre no-interactivo con `-- <cmd>`. Color sólo si stderr es TTY.
banner() {
  local r='' bold='' line
  if [ -t 2 ]; then r=$'\033[0m'; bold=$'\033[1m'; fi
  local pv pi_path br sess ws_desc warning
  pv="$(python3 -IB "$repo_root/tools/setup_compat.py" --pi-version 2>/dev/null)" || pv=""
  pi_path="$(readlink -f -- "$(command -v pi)" 2>/dev/null || command -v pi)"; pi_path="$(printf '%s' "$pi_path" | tr -d '[:cntrl:]')"
  br="$(git -C "$repo_root" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '-')"
  sess="${session_dir/#$HOME/\~}"
  if [ "$GEKKO_EXEC" = pending ]; then
    printf 'GEKKO · %s · Configuración pendiente al iniciar · Alt+W\n' "$ws"
    return 0
  fi
  if [ "$ws" = "none" ]; then ws_desc="ninguno (GEKKO_WORKSPACE=none)"; else ws_desc="$ws"; fi
  local I=(
    "${bold}GEKKO${r}  ·  AI Red-Team  ·  modo HITL (humano en el loop)"
    "model     $([ "$launch_model" = 1 ] && printf '%s' "$model" || printf 'el predeterminado de Pi')"
    "provider  $([ "$launch_model" = 1 ] && printf '%s%s' "$provider" "${provider_destination:+ · $provider_destination}" || printf 'el que Pi tenga conectado; si no hay, usá /login')"
    "workspace ${ws_desc}"
    "shells    ${GEKKO_EXEC} (al lanzar) ${GEKKO_TOOLBOX:+$toolbox_name}"
    "scope     ${scope_desc}"
    "guard     ON · broker (scope/DoS) + firewall (output cercado)"
    "subagentes $(flag_on "${GEKKO_ALLOW_SUBAGENTS:-}" && echo 'permitidos por el operador, SIN guard' || echo 'tools bloqueadas (una mención @ en la TUI las salta, GAP-84)')"
    "session   ${sess}"
    "runtime   pi ${pv:-?} (${pi_path}) · ${br}"
  )
  if [ "$GEKKO_EXEC" = "toolbox" ]; then
    if [ "$GEKKO_EGRESS" = "internet" ]; then
      I+=("salida    internet (público + DNS${GEKKO_DNS:+ $GEKKO_DNS}; LAN bloqueada — SIN filtro de terceros en internet)")
    elif [ -n "${GEKKO_OVPN:-}" ]; then
      I+=("salida    VPN ($(basename -- "$GEKKO_OVPN")) (override GEKKO_OVPN)")
    elif [ -n "${ws_ovpn:-}" ]; then
      I+=("salida    VPN ($(basename -- "$ws_ovpn")) (workspace)")
    else
      I+=("salida    sólo scope")
    fi
  fi
  if [ "$skip_containment" -eq 1 ]; then
    I+=("ALERTA    SIN CONTENCIÓN / host (--dangerously-skip-containment)")
  fi
  [ -z "${GEKKO_REPORT_URL:-}" ] || I+=("reportes  ${GEKKO_REPORT_URL}w/${ws}/")
  [ -z "$pdf_note" ] || I+=("PDF       $pdf_note")
  for warning in "${env_warnings[@]}"; do I+=("aviso     ${warning}"); done
  # Isotipo de marca pre-renderizado a ANSI half-block (toolbox/gekko-logo.ans, generado
  # por make-logo-ans.py). Truecolor + alpha → se funde con el fondo. Sin deps externas.
  printf '\n'
  local logo_ans="$repo_root/toolbox/gekko-logo.ans"
  if [ -t 2 ] && [ -f "$logo_ans" ]; then
    while IFS= read -r line; do printf '  %s\n' "$line"; done < "$logo_ans"
    printf '\n'
  fi
  for line in "${I[@]}"; do printf '  %s\n' "$line"; done
  printf '\n'
}
# pi abre el alternate screen y tapa lo impreso antes → el banner también va a un archivo
# que toolbox/gekko-banner.ts pinta como header dentro de la TUI.
export GEKKO_BANNER_FILE="$state_dir/banner.$ws.ans"
mkdir -p -- "${GEKKO_BANNER_FILE%/*}"
{
  banner
  [ "$GEKKO_EXEC" = pending ] || [ "$scope_n" -gt 0 ] 2>/dev/null || \
    echo "[pi-hitl] WARN sin targets en $GEKKO_SCOPE → gekko-guard bloquea todo comando con IP."
} > "$GEKKO_BANNER_FILE"
cat -- "$GEKKO_BANNER_FILE" >&2

cd -- "$repo_root"

_skip_flag=()
[ "$skip_containment" -eq 0 ] || _skip_flag=(--dangerously-skip-containment)
pi_model_args=()
[ "$launch_model" = 0 ] || pi_model_args=(--provider "$provider" --model "$model")
pi_cmd=(pi
  "${pi_model_args[@]}"
  -e "$repo_root/toolbox/shell-session.ts"
  -e "$repo_root/toolbox/gekko-guard.ts"
  -e "$repo_root/toolbox/gekko-coord.ts"
  -e "$repo_root/toolbox/gekko-banner.ts"
  --append-system-prompt "$generated_prompt"
  "${_skip_flag[@]}"
  -- "${_pi_user_args[@]}")

if [ "$GEKKO_EXEC" = pending ]; then
  pi_cmd=(python3 -I "$repo_root/tools/pi-pending.py" "$state_dir" "$cfg_dir" "${pi_cmd[@]}")
fi

# Panel GEKKO fijo a la derecha (split tmux angosto, SOLO-LECTURA). Activo dentro de tmux salvo
# GEKKO_SIDEBAR=0. El guard escribe su estado en GEKKO_PANEL_STATE y el renderer lo pinta en vivo;
# lo interactivo (tildar/cambiar modo) sigue en el overlay dentro de pi (/gekko-policy · Alt+P).
sidebar="${GEKKO_SIDEBAR:-1}"
# El estado del panel es de ESTE lanzamiento (REQ-WS-009): dos Pi vivos sobre el mismo workspace publicaban en
# el mismo archivo y el rail de uno mostraba el modo y las shells del otro. `$$` vive lo que dura Pi en las dos
# rutas de abajo: con `exec` Pi hereda el pid, y dentro de tmux el lanzador espera a su hijo. Lo que dejó un lanzamiento muerto se borra acá (el pid va al final del nombre).
for stale in "$state_dir"/panel.*.json; do
  pid="${stale%.json}"; pid="${pid##*.}"
  case "$pid" in ''|*[!0-9]*) continue ;; esac
  kill -0 "$pid" 2>/dev/null || rm -f -- "$stale" "$stale.alive" "$stale.tmp"
done
if [ "$ws" = "none" ]; then panel_default="$state_dir/panel.$$.json"; else panel_default="$state_dir/panel.$ws.$$.json"; fi
export GEKKO_PANEL_STATE="${GEKKO_PANEL_STATE:-$panel_default}"
# ancho del sidebar: lo calcula gekko-sidebar.sh (25 %, 36-48 cols); GEKKO_SIDEBAR_WIDTH solo si el operador lo pisa
# pi usa teclas con modificador (Shift/Alt+Enter); sin extended-keys tmux no las pasa y pi avisa.
# Lo prendemos para el server de esta sesión (lo que recomienda la advertencia de pi), sin tocar tu
# ~/.tmux.conf. Independiente del sidebar. Opt-out: GEKKO_TMUX_KEYS=0.
if [ -n "${TMUX:-}" ] && [ "${GEKKO_TMUX_KEYS:-1}" != "0" ] && command -v tmux >/dev/null 2>&1; then
  tmux set -g extended-keys on 2>/dev/null || true
fi
tmux_ok=0
[ -n "${TMUX:-}" ] && command -v tmux >/dev/null 2>&1 && tmux_ok=1
sidebar_on=0
[ "$sidebar" != "0" ] && [ "$tmux_ok" = 1 ] && command -v node >/dev/null 2>&1 && sidebar_on=1
if [ "$tmux_ok" = 1 ]; then
  # Save pane-local overrides for the F3 preview, Sin color and launcher exit.
  if [[ "${TMUX_PANE:-}" =~ ^%[0-9]+$ ]] && [ "${GEKKO_TMUX_THEME:-1}" != "0" ]; then
    if [ "$(tmux display-message -p -t "$TMUX_PANE" '#{pane_id}' 2>/dev/null || true)" = "$TMUX_PANE" ]; then
      GEKKO_CONSOLE_STYLE_BEFORE="$(tmux show -pqv -t "$TMUX_PANE" window-style 2>/dev/null || true)"
      GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE="$(tmux show -pqv -t "$TMUX_PANE" window-active-style 2>/dev/null || true)"
      export GEKKO_CONSOLE_PANE="$TMUX_PANE" GEKKO_CONSOLE_STYLE_BEFORE GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE
    fi
  fi
  restore_console_option() {
    local option="$1" previous="$2"
    if [ -n "$previous" ]; then
      tmux set-option -p -t "$GEKKO_CONSOLE_PANE" "$option" "$previous"
    else
      tmux set-option -pu -t "$GEKKO_CONSOLE_PANE" "$option"
    fi
  }
  # Limpieza posterior a Pi, idempotente y desde una trampa: corre en la salida normal y también si cierran la sesión
  # tmux o el lanzador recibe HUP/TERM/INT (T13). Sin terminal escribir falla, así que se silencia todo y no corta con -e.
  # bash difiere la señal hasta que vuelve Pi: mientras Pi vive, la marca y los atajos siguen puestos.
  cleaned_up=0
  unset mouse_prev
  cleanup_after_pi() {
    [ "$cleaned_up" = 1 ] && return
    cleaned_up=1
    set +e
    close_coord_session
    notify_running_toolbox
    exec >/dev/null 2>&1
    if [ -n "${GEKKO_CONSOLE_PANE:-}" ]; then
      restore_console_option window-style "$GEKKO_CONSOLE_STYLE_BEFORE"
      restore_console_option window-active-style "$GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE"
    fi
    if [ "$sidebar_on" = 1 ] && [ -n "${sess:-}" ]; then
      tmux set-hook -u -t "$sess" window-resized
      tmux set-hook -u -t "$sess" window-layout-changed
      if [ -v mouse_prev ]; then
        if [ -n "$mouse_prev" ]; then tmux set -t "$sess" mouse "$mouse_prev"
        else tmux set -u -t "$sess" mouse; fi
      fi
      # restaurar el tema previo (si estaba heredado del global, -u lo desata)
      if [ "${GEKKO_TMUX_THEME:-1}" != "0" ]; then
        { [ -n "${style_prev:-}" ] && tmux set -t "$sess" status-style "$style_prev"; } || tmux set -u -t "$sess" status-style
        { [ -n "${pab_prev:-}" ] && tmux set -t "$sess" pane-active-border-style "$pab_prev"; } || tmux set -u -t "$sess" pane-active-border-style
        { [ -n "${pbd_prev:-}" ] && tmux set -t "$sess" pane-border-style "$pbd_prev"; } || tmux set -u -t "$sess" pane-border-style
        { [ -n "${status_prev:-}" ] && tmux set -t "$sess" status "$status_prev"; } || tmux set -u -t "$sess" status
      fi
      # cerrar cualquier panel GEKKO (el inicial o uno reabierto a mano, marcado @gekko_sidebar)
      for p in $(tmux list-panes -s -t "$sess" -F '#{@gekko_sidebar} #{pane_id}' | awk '$1=="1"{print $2}'); do
        tmux kill-pane -t "$p"
      done
      # devolver los bindings de mouse previos (no hace nada si queda otro sidebar en el servidor)
      "$repo_root/tools/gekko-sidebar.sh" --restore
    fi
    if [ -n "${sess:-}" ]; then
      # ventanas espejo de un Pi muerto (REQ-TMUX-014), quitar la marca y devolver los atajos del operador (REQ-TUI-025);
      # los atajos son del servidor: se devuelven aunque la sesión ya no exista
      "$repo_root/tools/gekko-sidebar.sh" --sweep-mirrors "$sess"
      tmux set-option -u -t "$sess" @gekko_pi
      "$repo_root/tools/gekko-sidebar.sh" --keys-restore
    fi
  }
  trap cleanup_after_pi EXIT
  trap 'exit 129' HUP
  trap 'exit 143' TERM
  trap 'exit 130' INT
  sess="$(tmux display-message -p '#{session_name}' 2>/dev/null || true)"
  # Atajos Shift+→/Shift+←/F3/F2 (REQ-TUI-025): sólo actúan en la sesión marcada @gekko_pi=<pid de este lanzador>. Si marcar o instalar falla,
  # Pi arranca igual (sin atajos).
  if [ -n "${sess:-}" ] && tmux set-option -t "$sess" @gekko_pi "$$" 2>/dev/null; then
    "$repo_root/tools/gekko-sidebar.sh" --keys || true
  fi
  if [ "$sidebar_on" = 1 ]; then
    rm -f "$GEKKO_PANEL_STATE" "${GEKKO_PANEL_STATE%.json}.ui.json" 2>/dev/null || true   # D12: estado y plegado frescos
    # El script pone mouse on (arrastre del borde); guardamos el valor previo para restaurarlo al salir.
    [ "${GEKKO_MOUSE:-1}" != "0" ] && [ -n "${sess:-}" ] && mouse_prev="$(tmux show -t "$sess" -v mouse 2>/dev/null || true)"
    # Tema GEKKO SOLO para esta sesión de pi (barra de estado + bordes de pane). Tu ~/.tmux.conf
    # global queda intacto; se guarda el valor previo y se restaura al salir. Opt-out: GEKKO_TMUX_THEME=0.
    style_prev=""; pab_prev=""; pbd_prev=""; status_prev=""
    if [ -n "${sess:-}" ] && [ "${GEKKO_TMUX_THEME:-1}" != "0" ]; then
      style_prev="$(tmux show -t "$sess" -v status-style 2>/dev/null || true)"
      pab_prev="$(tmux show -t "$sess" -v pane-active-border-style 2>/dev/null || true)"
      pbd_prev="$(tmux show -t "$sess" -v pane-border-style 2>/dev/null || true)"
      status_prev="$(tmux show -t "$sess" -v status 2>/dev/null || true)"
      tmux set -t "$sess" status-style 'bg=#141e1f,fg=#e7efec' 2>/dev/null || true
      tmux set -t "$sess" pane-active-border-style 'fg=#7fdfd4' 2>/dev/null || true
      tmux set -t "$sess" pane-border-style 'fg=#405254' 2>/dev/null || true
      _app_file="${XDG_CONFIG_HOME:-$HOME/.config}/gekko/appearance.json"
      if [ -f "$_app_file" ] && [ ! -L "$_app_file" ] && grep -qE '"tmuxStatus"[[:space:]]*:[[:space:]]*"Visible"' "$_app_file" 2>/dev/null; then
        tmux set -t "$sess" status on 2>/dev/null || true
      else
        tmux set -t "$sess" status off 2>/dev/null || true
      fi
      unset _app_file
    fi
    # Abre el panel con el MISMO script que /gekko-sidebar usa para reabrirlo si lo cerrás por error
    # (responsivo + hook de re-ajuste + mouse, todo adentro; idempotente).
    "$repo_root/tools/gekko-sidebar.sh" >/dev/null || echo "[pi-hitl] aviso: el panel lateral no abrió (motivo arriba); el estado queda en la barra." >&2
  fi
  # Ctrl+Z (^Z) would suspend Pi and leave the tty raw with Pi stopped (fg does not answer): turn VSUSP off, restore it after.
  susp_prev=""; [ -t 0 ] && { susp_prev="$(stty -g 2>/dev/null || true)"; stty susp undef 2>/dev/null || true; }
  set +e; "${pi_cmd[@]}"; rc=$?; set -e
  [ -n "$susp_prev" ] && stty "$susp_prev" 2>/dev/null || true
  exit "$rc"
fi
# Sin `exec`: tras Pi tiene que poder correr el aviso de salida (y close_coord_session), y el código de Pi se conserva.
trap notify_running_toolbox EXIT
set +e; "${pi_cmd[@]}"; rc=$?; set -e
exit "$rc"
