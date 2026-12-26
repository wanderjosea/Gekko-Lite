#!/usr/bin/env bash
set -euo pipefail

# Lo heredado que NO es del operador: un servidor tmux viejo (o un `tmux set-environment -g` del modelo) lo trae. Se descarta antes
# de usar nada, y otra vez tras cada archivo de entorno que se sourcea (REQ-WS-015): GEKKO_EGRESS_SCOPE le dice al CLI de workspace
# qué scope aplicar al filtro de salida; NODE_OPTIONS, BASH_ENV/ENV y PYTHONPATH/PYTHONHOME/PYTHONSTARTUP cargan código en cada
# node, bash o python que lance el lanzador; los GIT_* redirigen el repositorio que lee (manifiesto de KB, rama, estado). Lo que
# el operador exporta a propósito (GEKKO_WS_ROOT, VISUAL, EDITOR, …) no se toca. Una BASH_ENV ya corrió en la línea 1 de ESTE
# script, antes de poder descartarla: lo que se evita es que llegue a sus hijos (GAP-85).
drop_inherited() {
  unset GEKKO_EGRESS_SCOPE GEKKO_EGRESS_HOSTS GEKKO_EGRESS DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG \
    GEKKO_CONSOLE_PANE GEKKO_CONSOLE_STYLE_BEFORE GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE \
    GEKKO_COORD_STATE GEKKO_SESSION_ID \
    NODE_OPTIONS BASH_ENV ENV PYTHONPATH PYTHONHOME PYTHONSTARTUP \
    GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_EXEC_PATH
  local inherited
  while IFS= read -r inherited; do unset "$inherited"; done < <(compgen -e | grep '^GIT_CONFIG' || true)
}
drop_inherited

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
state_dir="${GEKKO_WS_ROOT:-$repo_root}/.gekko-state"

# Config de arranque LOCAL y gitignoreada (knobs NO-secretos: URL, provider, model). Se sourcea si
# existe, para que `tools/pi-hitl.sh` corra sin exports manuales. El secreto (GEKKO_LLM_KEY) vive en
# tu shell/~/.bashrc o se deriva del archivo local de clave; NUNCA se commitea. Plantilla:
# tools/pi-hitl.env.example -> copiala a .gekko-state/pi-hitl.env.
_ovpn_caller="${GEKKO_OVPN:-}"
env_file="${GEKKO_HITL_ENV:-$state_dir/pi-hitl.env}"
[ -f "$env_file" ] && { set -a; . "$env_file"; set +a; }
drop_inherited
_ovpn_from_env_file=0
[ -z "$_ovpn_caller" ] && [ -n "${GEKKO_OVPN:-}" ] && _ovpn_from_env_file=1
# Credenciales guardadas por setup.sh (.gekko-state/env, 0600, gitignored): se cargan solas, sin
# `source` manual, también dentro de la sesión tmux nueva. Solo COMPLETAN lo que falte: lo que ya
# esté exportado (tu shell o pi-hitl.env) gana, así `GEKKO_MODEL=x tools/pi-hitl.sh` sigue andando.
cred_file="${GEKKO_CRED_ENV:-$state_dir/env}"
if [ -f "$cred_file" ]; then _pre="$(export -p)"; set -a; . "$cred_file"; set +a; eval "$_pre"; unset _pre; fi
drop_inherited

prompt_file="$repo_root/docs/prompts/pi-hitl.md"
model="${GEKKO_MODEL:?falta GEKKO_MODEL (id del modelo que sirve el Provider) — corré ./setup.sh o exportalo}"
# Provider id registrado en models.json (setup.sh crea `provider`). Override con GEKKO_PROVIDER.
provider="${GEKKO_PROVIDER:-provider}"
# La key del provider de Pi; por defecto la misma GEKKO_LLM_KEY.
export GEKKO_PROVIDER_KEY="${GEKKO_PROVIDER_KEY:-${GEKKO_LLM_KEY:-}}"

# Pi config (providers, models, modealias, extensions) comes from the OPERATOR's own
# Pi config dir — PI_CODING_AGENT_DIR, default ~/.pi/agent — so `pi install` extensions
# and the hand-maintained models.json / modealias.json are actually loaded. The launcher
# does NOT override that dir and does NOT generate or overwrite models.json. Only local
# SESSION state is redirected into the gitignored repo state dir.
session_dir="${GEKKO_PI_SESSION_DIR:-$state_dir/pi-sessions}"

if ! command -v pi >/dev/null 2>&1; then
  echo "error: pi is not installed (see docs/pi-hitl.md)" >&2
  exit 1
fi

# Un guard vacío, o sin su export por defecto, no frena a Pi (carga la extensión, no encuentra la función y sigue): sin el guard
# real no se lanza. Que lance al cargarse no se detecta acá (REQ-WS-015, límite).
if ! grep -q '^export default function gekkoGuard' "$repo_root/toolbox/gekko-guard.ts" 2>/dev/null; then
  echo "error: toolbox/gekko-guard.ts falta o está vacío (o no exporta gekkoGuard): Pi arrancaría sin guard. Pi no arranca." >&2
  exit 1
fi

if ! command -v tmux >/dev/null 2>&1; then
  echo "error: tmux is required by the shell-session extension (apt install tmux)" >&2
  exit 1
fi

# GEKKO_PROVIDER_KEY stays in the environment: your ~/.pi/agent/models.json uses
# apiKey "$GEKKO_PROVIDER_KEY" and pi interpolates it at request time (never written).
# NOTE: pi does NOT interpolate baseUrl — it must be a LITERAL URL in models.json.
: "${GEKKO_LLM_URL:?falta GEKKO_LLM_URL — corré ./setup.sh una vez (lo guarda en .gekko-state/env) o exportalo}"
: "${GEKKO_LLM_KEY:?falta GEKKO_LLM_KEY — corré ./setup.sh una vez (lo guarda en .gekko-state/env) o exportalo}"

# Catch the common mistake early — otherwise pi fails at request time with an opaque
# "url invalid": pi does not interpolate ${...} in baseUrl, only in apiKey/headers.
cfg_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
if [ -f "$cfg_dir/models.json" ] && grep -qE '"baseUrl":[[:space:]]*"\$' "$cfg_dir/models.json"; then
  echo "error: $cfg_dir/models.json has a non-literal baseUrl (pi does not interpolate \$... there)." >&2
  echo "       Set baseUrl to the literal URL (the value of \$GEKKO_LLM_URL);" >&2
  echo "       apiKey CAN stay \"\$GEKKO_PROVIDER_KEY\". See docs/pi-hitl.md." >&2
  exit 1
fi

# Validate the launch model dynamically against what is registered in models.json —
# no hardcoded allowlist, so a newly added model works once it is in models.json.
# (Change the parent model inside pi with /model; subagents follow the sub-128k alias.)
if [ -f "$cfg_dir/models.json" ] && command -v python3 >/dev/null 2>&1; then
  if ! python3 -c "import json,sys;d=json.load(open('$cfg_dir/models.json'));ids=[m['id'] for p in d['providers'].values() for m in p['models']];sys.exit(0 if '$model' in ids else 1)" 2>/dev/null; then
    echo "error: model '$model' no está registrado en $cfg_dir/models.json." >&2
    echo "       Agregalo a models.json o elegí uno existente (GEKKO_MODEL)." >&2
    exit 1
  fi
fi

# Workspace (spec 010): sin workspace no arranca Pi. Se resuelve ANTES del relanzamiento en tmux para que el
# menú salga en la terminal del operador. Sin terminal interactiva hay que dar GEKKO_WORKSPACE=<nombre>|none.
# El CLI corre TypeScript: se mide la capacidad del node (el de Debian/Kali suele venir sin ella).
case "$(node -p 'process.features.typescript' 2>/dev/null)" in strip|transform) ;; *)
  echo "error: pi-hitl necesita un node que ejecute TypeScript (el actual: $(node --version 2>/dev/null || echo 'ausente'))." >&2
  echo "       Instalá el oficial: nvm install 22  (o nodejs.org). Después REINICIÁ LA SHELL (terminal nueva)" >&2
  echo "       y cerrá tmux (tmux kill-server): si no, sigue viendo el node viejo." >&2
  exit 1 ;;
esac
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
# shortcut: si ya hay un server tmux, la sesión nueva hereda SU entorno, no el de este shell — un
# export hecho después de arrancarlo no llega. Lo guardado por setup.sh sí (se relee adentro).
if [ -z "${TMUX:-}" ] && [ "${GEKKO_SIDEBAR:-1}" != "0" ] && [ -t 0 ] && [ -t 1 ]; then
  # si el launcher falla adentro, tmux cerraría la sesión al instante y el error no se vería: se espera un Enter
  # `env -u`: el servidor tmux no debe capturar el workspace en su entorno (lo heredaría otra ventana), ni reinyectar
  # un GEKKO_OVPN viejo capturado en el servidor tmux cuando la shell invocadora no lo definió (spec 053 AC3).
  tmux_ovpn=(-u GEKKO_OVPN)
  [ -z "$_ovpn_caller" ] || tmux_ovpn=(GEKKO_OVPN="$_ovpn_caller")
  exec env -u GEKKO_WORKSPACE -u GEKKO_WORKSPACE_DIR tmux new-session env -u GEKKO_COORD_STATE -u GEKKO_SESSION_ID "${tmux_ovpn[@]}" GEKKO_HITL_ENV="$env_file" GEKKO_WORKSPACE="$ws" \
    ${GEKKO_SESSION_NAME:+GEKKO_SESSION_NAME="$GEKKO_SESSION_NAME"} \
    GEKKO_REPORT="${GEKKO_REPORT:-1}" ${GEKKO_DNS:+GEKKO_DNS="$GEKKO_DNS"} sh -c \
    '"$@" && exit 0; rc=$?; printf "\n[pi-hitl] el launcher terminó con error %s dentro de tmux (motivo arriba). Enter para cerrar. " "$rc"; read -r _; exit "$rc"' \
    sh "$repo_root/tools/pi-hitl.sh" "$@"
fi

GEKKO_EXEC="$(ws_cli mode "$ws")" || exit 1
export GEKKO_EXEC
GEKKO_EGRESS="$(ws_cli egress "$ws")" || exit 1
export GEKKO_EGRESS
ws_ovpn="$(ws_cli ovpn "$ws")" || exit 1
unset GEKKO_TOOLBOX
toolbox_name="gekko-tb-$ws"
if [ "$GEKKO_EXEC" = "toolbox" ]; then
  if [ "$GEKKO_EGRESS" = "internet" ] && [ -n "${GEKKO_OVPN:-}" ] && [ "$_ovpn_from_env_file" -eq 1 ]; then
    echo "aviso: GEKKO_OVPN='$GEKKO_OVPN' vino de $env_file — ahora la VPN se guarda por workspace (tecla 'n' en el menú); quita esa línea de $env_file para lanzar workspaces 'internet'." >&2
  fi
  # El contenedor enmascara .pi-sessions con un tmpfs: el directorio tiene que existir ANTES, o dockerd lo crea de root.
  mkdir -p -- "$ws_dir/.pi-sessions"
  chmod 700 -- "$ws_dir/.pi-sessions"
  # GEKKO_TOOLBOX es el ID del contenedor ya validado: un contenedor reemplazado bajo Pi hace fallar cada `docker exec`.
  GEKKO_TOOLBOX="$(ws_cli toolbox "$ws")" || exit 1
  export GEKKO_TOOLBOX
  export GEKKO_TMUX_DIR="$ws_dir/.gekko-sockets"
fi

# Aviso de salida (REQ-WS-012): lo decide `docker inspect` al salir, no el modo del lanzamiento (con Pi abierto se
# puede levantar el contenedor). Sin docker, sin workspace o con docker colgado no imprime nada y no se queda esperando.
notify_running_toolbox() {
  if [ "$(type -t close_coord_session 2>/dev/null || true)" = function ]; then close_coord_session; fi
  [ "$ws" != "none" ] && command -v docker >/dev/null 2>&1 || return 0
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
if [ "$GEKKO_EXEC" = "toolbox" ] && [ "$GEKKO_EGRESS" != "internet" ] && [ -n "${GEKKO_OVPN:-$ws_ovpn}" ]; then
  ovpn_conflict_warn="$(ws_cli ovpn-conflicts "$ws" 2>/dev/null || true)"
  [ -z "$ovpn_conflict_warn" ] || env_warnings+=("$ovpn_conflict_warn")
fi
# Configuración de Pi del repo que el lanzador no puso (extensiones, SYSTEM.md, mcp.json, packages): se avisa, no se rehúsa.
while IFS= read -r pi_config_note; do
  [ -z "$pi_config_note" ] || env_warnings+=("$pi_config_note")
done < <(bash "$repo_root/tools/pi-config-warnings.sh" "$repo_root")
if [ "$ws" != "none" ]; then
  [ -z "${GEKKO_SCOPE:-}" ] || [ "$GEKKO_SCOPE" = "$ws_dir/scope.txt" ] || env_warnings+=("GEKKO_SCOPE del entorno ($GEKKO_SCOPE) pisado por el workspace")
  [ -z "${GEKKO_FINDINGS:-}" ] || [ "$GEKKO_FINDINGS" = "$ws_dir/findings.jsonl" ] || env_warnings+=("GEKKO_FINDINGS del entorno ($GEKKO_FINDINGS) pisado por el workspace")
  export GEKKO_WORKSPACE="$ws"
  export GEKKO_WORKSPACE_DIR="$ws_dir"
  export GEKKO_SCOPE="$ws_dir/scope.txt"
  export GEKKO_FINDINGS="$ws_dir/findings.jsonl"
  session_dir="$ws_dir/.pi-sessions"
  ws_cli touch "$ws"
else
  export GEKKO_WORKSPACE="none"
  unset GEKKO_WORKSPACE_DIR
fi

# Coordinación multimodelo (spec 073A): estado privado 0600 de ESTE lanzamiento (después del relanzamiento tmux para que $$ sea el PID real).
mkdir -p -- "$state_dir"
for stale in "$state_dir"/coord.*.json; do
  [ -e "$stale" ] || continue
  cpid="${stale%.json}"; cpid="${cpid##*.}"
  case "$cpid" in ''|*[!0-9]*) continue ;; esac
  kill -0 "$cpid" 2>/dev/null || rm -f -- "$stale" "$stale.tmp"
done
if [ "$ws" = "none" ]; then
  GEKKO_COORD_STATE="$state_dir/coord.$$.json"
else
  GEKKO_COORD_STATE="$state_dir/coord.$ws.$$.json"
fi
export GEKKO_COORD_STATE
if [ -n "${GEKKO_SESSION_NAME:-}" ] && ! [[ "$GEKKO_SESSION_NAME" =~ ^[a-z0-9][a-z0-9_-]{0,31}$ ]]; then
  echo "error: GEKKO_SESSION_NAME inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31}); Pi no arranca." >&2
  exit 1
fi
coord_warnings=""
coord_rc=0
coord_warnings="$(ws_cli coord-launch --root "$repo_root" --workspace "$ws" ${GEKKO_SESSION_NAME:+--name "$GEKKO_SESSION_NAME"} --provider "$provider" --model "$model" --llm-url "$GEKKO_LLM_URL" --models-file "$cfg_dir/models.json" --state-file "$GEKKO_COORD_STATE")" || coord_rc=$?
if [ "$coord_rc" -ne 0 ]; then
  exit 1
fi
while IFS= read -r coord_warn; do
  [ -z "$coord_warn" ] || env_warnings+=("$coord_warn")
done <<< "$coord_warnings"
coord_closed=0
close_coord_session() {
  [ "${coord_closed:-0}" = 1 ] && return 0
  coord_closed=1
  [ -n "${GEKKO_COORD_STATE:-}" ] || return 0
  ws_cli coord-close --root "$repo_root" --state-file "$GEKKO_COORD_STATE" >/dev/null 2>&1 || true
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
  report_out="$(python3 "$repo_root/.claude/tools/findings_web.py" ensure 2>&1)" && report_ok=1 || report_ok=0
  if [ "$report_ok" = 1 ] && [[ "$report_out" =~ ^http://127\.0\.0\.1:[0-9]+/$ ]]; then
    export GEKKO_REPORT_URL="$report_out"
  else
    env_warnings+=("módulo de reportes no disponible: ${report_out:-ensure no devolvió una URL}")
  fi
fi

mkdir -p -- "$session_dir"
chmod 700 -- "$session_dir"

# Do NOT set PI_CODING_AGENT_DIR: let pi use its default (~/.pi/agent of the launching
# user), which is where the operator installed extensions and wrote models.json/modealias.
export PI_CODING_AGENT_SESSION_DIR="$session_dir"
export PI_TELEMETRY=0
export PI_SKIP_VERSION_CHECK=1

# gekko-guard: broker (scope/DoS) + firewall en cada tool-call, in-process e
# independiente del modelo. scope.txt = allowlist de targets del engagement (fail-closed).
export GEKKO_SCOPE="${GEKKO_SCOPE:-$repo_root/scope.txt}"
if [ "$ws" != "none" ]; then mapfile -t scope_entries < <(ws_cli scope "$ws")
else mapfile -t scope_entries < <(grep -vE '^[[:space:]]*(#|$)' "$GEKKO_SCOPE" 2>/dev/null | sed -E 's/[[:space:]]*#.*$//' || true); fi
scope_n="${#scope_entries[@]}"

# Gekko-Lite no trae el playbook de KB verificado por hash (spec 020): sin manifiesto, toda lectura de la KB llega
# cercada como contenido no confiable (el guard deja esa vía apagada cuando faltan las dos variables).
mkdir -p -- "$state_dir"
unset GEKKO_KB_MANIFEST GEKKO_KB_MANIFEST_SHA256

# Prompt del modelo = base + bloque de workspace (ruta real, o "sin workspace"). Un archivo POR workspace:
# dos lanzamientos simultáneos de engagements distintos no se pisan el prompt (ni el banner ni el panel, abajo).
generated_prompt="$state_dir/pi-hitl.prompt.$ws.md"
mkdir -p -- "${generated_prompt%/*}"
{ cat -- "$prompt_file"; echo; ws_cli prompt "$ws" "$GEKKO_EXEC" "$GEKKO_EGRESS"; } > "$generated_prompt" \
  || { echo "error: no pude generar $generated_prompt (prompt base + bloque de workspace)." >&2; exit 1; }

# Banner estilo neofetch: logo Gekko (izq) + estado de la sesión (der). A stderr, para no
# ensuciar stdout si pi corre no-interactivo con `-- <cmd>`. Color sólo si stderr es TTY.
banner() {
  local r='' bold='' line
  if [ -t 2 ]; then r=$'\033[0m'; bold=$'\033[1m'; fi
  local pv pi_path br sess scope_desc ws_desc warning
  pv="$(python3 -IB "$repo_root/tools/setup_compat.py" --pi-version 2>/dev/null)" || pv=""
  pi_path="$(readlink -f -- "$(command -v pi)" 2>/dev/null || command -v pi)"; pi_path="$(printf '%s' "$pi_path" | tr -d '[:cntrl:]')"
  br="$(git -C "$repo_root" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '-')"
  sess="${session_dir/#$HOME/\~}"
  if [ "$scope_n" -gt 0 ]; then
    scope_desc="$(IFS=,; echo "${scope_entries[*]:0:6}" | sed 's/,/, /g')"
    [ "$scope_n" -le 6 ] || scope_desc+=" +$((scope_n - 6)) más"
  else scope_desc="0 host → FAIL-CLOSED (editá scope.txt)"; fi
  if [ "$ws" = "none" ]; then ws_desc="ninguno (GEKKO_WORKSPACE=none)"; else ws_desc="$ws"; fi
  local I=(
    "${bold}GEKKO${r}  ·  AI Red-Team  ·  modo HITL (humano en el loop)"
    "model     ${model}"
    "provider  ${provider} · ${GEKKO_LLM_URL}"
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
  [ "$scope_n" -gt 0 ] 2>/dev/null || \
    echo "[pi-hitl] WARN sin targets en $GEKKO_SCOPE → gekko-guard bloquea todo comando con IP."
} > "$GEKKO_BANNER_FILE"
cat -- "$GEKKO_BANNER_FILE" >&2

cd -- "$repo_root"

pi_cmd=(pi
  --provider "$provider"
  --model "$model"
  -e "$repo_root/toolbox/shell-session.ts"
  -e "$repo_root/toolbox/gekko-guard.ts"
  -e "$repo_root/toolbox/gekko-coord.ts"
  -e "$repo_root/toolbox/gekko-banner.ts"
  --append-system-prompt "$generated_prompt"
  -- "$@")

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
    fi
    # Abre el panel con el MISMO script que /gekko-sidebar usa para reabrirlo si lo cerrás por error
    # (responsivo + hook de re-ajuste + mouse, todo adentro; idempotente).
    "$repo_root/tools/gekko-sidebar.sh" >/dev/null || echo "[pi-hitl] aviso: el panel lateral no abrió (motivo arriba); el estado queda en la barra." >&2
  fi
  set +e; "${pi_cmd[@]}"; rc=$?; set -e
  exit "$rc"
fi
# Sin `exec`: tras Pi tiene que poder correr el aviso de salida (y close_coord_session), y el código de Pi se conserva.
trap notify_running_toolbox EXIT
set +e; "${pi_cmd[@]}"; rc=$?; set -e
exit "$rc"
