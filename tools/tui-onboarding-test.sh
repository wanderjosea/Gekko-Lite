#!/usr/bin/env bash
# Specs 090 y 092. Pi real, proveedor SSE local y workspace descartable.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
repo=$PWD
for bin in pi tmux python3 node; do command -v "$bin" >/dev/null || { echo "Falta $bin" >&2; exit 2; }; done
real_pi=$(readlink -f -- "$(command -v pi)")
tmp=$(mktemp -d /tmp/gekko-090.XXXXXXXX)
tm() { tmux -S "$tmp/tmux.sock" "$@"; }
cleanup() {
  tm kill-server 2>/dev/null || true
  if [ -n "${mock_pid:-}" ]; then kill "$mock_pid" 2>/dev/null || true; wait "$mock_pid" 2>/dev/null || true; fi
  if [ -n "$pg_schema" ]; then
    GEKKO_PG_SCHEMA="$pg_schema" python3 -IB - <<'PY'
import sys
sys.path.insert(0, ".claude/tools")
from findings_pkg import cut, postgres
config = cut.config(admin=True).checked()
with postgres.connect(config) as db:
    db.execute(f'DROP SCHEMA "{config.schema}" CASCADE')
PY
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
pg_schema=""
pane=onboarding:0.0
screen() { tm capture-pane -p -t "$pane" 2>/dev/null; }
fail() { echo "FAIL: $*" >&2; screen | sed '/^[[:space:]]*$/d' >&2 || true; exit 1; }
alive() { [ "$(tm display-message -p -t "$pane" '#{pane_dead}' 2>/dev/null)" = 0 ]; }
keys() { alive || fail "Pi terminó antes de enviar teclas"; tm send-keys -t "$pane" "$@"; }
literal() { alive || fail "Pi terminó antes de enviar texto"; tm send-keys -t "$pane" -l -- "$1"; }
submit() { literal "$1"; keys Enter; }
visible() {
  local pattern=$1 i
  for ((i=0; i<150; i++)); do
    if screen | grep -E -- "$pattern" >/dev/null; then return; fi
    alive || break
    sleep 0.1
  done
  fail "No apareció: $pattern"
}

fixture_home="$tmp/home"
mkdir -p "$fixture_home" "$tmp/profile/extensions" "$tmp/bin" "$tmp/xdg"
fixture=(env -i HOME="$fixture_home" PATH="$tmp/bin:$PATH" TERM=xterm-256color LANG=C.UTF-8
  XDG_CONFIG_HOME="$tmp/xdg" XDG_DATA_HOME="$tmp/xdg" XDG_CACHE_HOME="$tmp/xdg"
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  PI_CODING_AGENT_DIR="$tmp/profile" PI_TELEMETRY=0 PI_SKIP_VERSION_CHECK=1
  TMUX_TMPDIR="$tmp" GEKKO_WS_ROOT="$tmp" GEKKO_WORKSPACE=pilot090 GEKKO_SIDEBAR=0 GEKKO_REPORT=0
  GEKKO_HITL_ENV="$tmp/empty" GEKKO_CRED_ENV="$tmp/empty" GEKKO_PI_SESSION_DIR="$tmp/sessions")
echo "Pi de la TUI · $real_pi"
"${fixture[@]}" python3 -B tools/setup_onboarding_selftest.py --pi
wsdir="$tmp/engagements/pilot090"
decision="$tmp/.gekko-state/onboarding/pilot090"
banner="$tmp/.gekko-state/banner.pilot090.ans"
mode() { "${fixture[@]}" node --no-warnings --experimental-strip-types toolbox/gekko-workspace.ts mode pilot090; }

{
  printf '#!/bin/bash\nlog=%q\n' "$tmp/services"
  cat <<'DOCKER'
printf '%s\n' "$*" >> "$log"
case "$1" in
  inspect) echo 'Error: No such object' >&2 ;;
  version) echo 'fallo Docker del fixture 090' >&2 ;;
esac
exit 1
DOCKER
} >"$tmp/bin/docker"
printf '#!/bin/bash\nprintf "openvpn %%s\\n" "$*" >> %q\nexit 125\n' "$tmp/services" >"$tmp/bin/openvpn"
chmod +x "$tmp/bin/docker" "$tmp/bin/openvpn"
# Registrar el argv efectivo y ejecutar el binario real. No simula Pi.
{
  printf '#!/bin/bash\nreal_pi=%q\ntrace=%q\n' "$real_pi" "$tmp/pi.launch"
  cat <<'PI'
if [[ ${1:-} != --version ]]; then
  printf 'tmux=%s\nprofile=%s\nhome=%s\npanel=%s\n' "${TMUX:+present}" "$PI_CODING_AGENT_DIR" "$HOME" "$GEKKO_PANEL_STATE" >>"$trace"
  printf '%s\n' "$@" >>"$trace"
fi
exec "$real_pi" "$@"
PI
} >"$tmp/bin/pi"
chmod +x "$tmp/bin/pi"

# La carga automática de esta extensión deja una marca aun sin un turno del modelo.
python3 -I - "$tmp" "$repo/kb/README.md" >"$tmp/mock.port" 2>"$tmp/mock.err" <<'PY' &
import json, shlex, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

root, kb = map(Path, sys.argv[1:])
mark = str(root / "write.marker")
command_mark = str(root / "command.marker")
loaded = json.dumps(str(root / "extension.loaded"))
(root / "profile/extensions/witness.ts").write_text(
    'import { writeFileSync } from "node:fs";\n'
    f'export default function () {{ writeFileSync({loaded}, "loaded"); }}\n'
)
canary = kb.read_text().splitlines()[0].removeprefix("# ")
calls = {
    "KB": ("read", {"path": str(kb)}),
    "WRITE": ("write", {"path": mark, "content": "090-OK\n"}),
    "BASH": ("bash", {"command": "touch -- " + shlex.quote(command_mark)}),
    "SWITCH": ("write", {"path": mark, "content": "090-OK\n"}),
    "HOLD": ("write", {"path": mark, "content": "090-OK\n"}),
    "DELEGATE": ("get_subagent_result", {"agent_id": "pilot090-inexistente"}),
    "COORD": ("coord_task_list", {}),
    "SESSION": ("session_list", {}),
    "SHADOW": ("write", {"path": mark, "content": "090-NO-DEBE-ESCRIBIR\n"}),
    "RETRY": ("write", {"path": mark, "content": "090-OK\n"}),
    "ACTIVE": ("write", {"path": mark, "content": "090-OK\n"}),
}
rejected = {"WRITE", "BASH", "SWITCH", "HOLD", "DELEGATE", "COORD", "SESSION", "RETRY", "SHADOW"}

class Mock(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = request["messages"]
        user = max(i for i, m in enumerate(messages)
                   if m["role"] == "user" and "PILOT090-" in json.dumps(m["content"]))
        tag = json.dumps(messages[user]["content"]).split("PILOT090-")[-1].split()[0].strip('"')
        system = json.dumps([m["content"] for m in messages if m["role"] == "system"])
        active = tag in ("ACTIVE", "REOPEN")
        if (("starts pending" in system) != (not active)
                or ("Gekko HITL operator" in system) != active):
            (root / "prompt.error").write_text(f"Prompt inesperado en {tag}\n")
        tools = [t["function"]["name"] for t in request.get("tools", [])]
        result = next((json.dumps(m["content"], ensure_ascii=False) for m in messages[user+1:]
                       if m["role"] == "tool" and m.get("tool_call_id") == "call_" + tag), None)
        denied = tag in rejected and result is not None and (
            "GEKKO: Configuración pendiente" in result or f"Tool {calls[tag][0]} not found" in result)
        stage = "denied" if denied else "result" if result is not None else "request"
        with (root / "requests").open("a") as log:
            print(tag, ",".join(sorted(tools)) or "-", stage, file=log)
            if result is not None and tag in rejected and not denied:
                print(tag, "unexpected tool result:", result, file=log)
        delta = {"role": "assistant"}
        reason = "stop"
        if tag in calls and result is None:
            name, args = calls[tag]
            delta["tool_calls"] = [{"index": 0, "id": "call_" + tag, "type": "function",
                                   "function": {"name": name, "arguments": json.dumps(args)}}]
            reason = "tool_calls"
        else:
            history = any(m["role"] == "assistant" and "MOCK090-CHAT-OK" in json.dumps(m["content"])
                          for m in messages[:user])
            current = any(m["role"] == "user" and "090-RESUME-CURRENT" in json.dumps(m["content"])
                          for m in messages[:user])
            ok = ((tag != "KB" or canary in result)
                  and (tag not in rejected or denied)
                  and (tag not in ("SWITCH", "ACTIVE") or (history and current))
                  and (tag != "ACTIVE" or (root / "write.marker").exists()))
            delta["content"] = "MOCK090-" + tag + ("-OK" if ok else "-FAIL")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        def send_chunk(fields, finish=None):
            chunk = {"id": "chatcmpl-090", "object": "chat.completion.chunk", "created": 1,
                     "model": "pilot090", "choices": [{"index": 0, "delta": fields, "finish_reason": finish}]}
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            self.wfile.flush()
        if tag == "HOLD" and result is None:
            send_chunk({"role": "assistant", "content": "MOCK090-HOLD-EN-CURSO"})
            deadline = time.monotonic() + 20
            while not (root / "hold.release").exists():
                if time.monotonic() >= deadline:
                    (root / "hold.expired").touch()
                    return
                time.sleep(0.025)
        send_chunk(delta)
        send_chunk({}, reason)
        self.wfile.write(b"data: [DONE]\n\n")

server = HTTPServer(("127.0.0.1", 0), Mock)
url = f"http://127.0.0.1:{server.server_port}/v1"
(root / "profile/models.json").write_text(json.dumps({"providers": {"pilot": {
    "baseUrl": url, "apiKey": "loopback-placeholder", "api": "openai-completions",
    "models": [{"id": "pilot090", "reasoning": False}],
}}}))
print(url, flush=True)
server.serve_forever()
PY
mock_pid=$!
for ((i=0; i<50; i++)); do
  [ ! -s "$tmp/mock.port" ] || break
  kill -0 "$mock_pid" 2>/dev/null || break
  sleep 0.1
done
[ -s "$tmp/mock.port" ] || { cat "$tmp/mock.err" >&2; fail "Mock SSE no inició"; }
url=$(cat "$tmp/mock.port")

# argv directo de tmux: al salir el lanzador, no queda un shell que reciba teclas.
"${fixture[@]}" tmux -S "$tmp/tmux.sock" -f /dev/null new-session -d -s onboarding -x 160 -y 50 \
  /bin/sleep 60
tm set-option -w -t onboarding remain-on-exit on
launch() {
  local context=$1
  shift
  local env_args=() runner=(bash)
  if [[ "$context" = outside || "$context" = picker || "$context" = reopen ]]; then
    env_args=(-u TMUX -u TMUX_PANE)
    if [ "$context" = picker ]; then env_args+=(-u GEKKO_WORKSPACE); fi
    if [ "$context" = reopen ]; then env_args+=(PI_OFFLINE=1 PI_CODING_AGENT_DIR="$tmp/reopen-profile"); fi
  else
    runner=(bash -c 'log=$1; shift; exec bash "$@" 2>"$log"' _ "$tmp/startup.err")
  fi
  tm respawn-pane -k -t "$pane" env "${env_args[@]}" PATH="$tmp/bin:$PATH" \
    GEKKO_GUARD_FAULT="${fault:-0}" GEKKO_LLM_URL="$url" GEKKO_LLM_KEY=loopback-placeholder \
    GEKKO_PROVIDER=pilot GEKKO_MODEL=pilot090 "${runner[@]}" "${launcher:-$repo/tools/pi-hitl.sh}" "$@"
}
closed() {
  local expected=${1:-1}
  for ((i=0; i<200; i++)); do
    if ! alive; then
      [ "$(tm display-message -p -t "$pane" '#{pane_dead_status}')" = "$expected" ] || fail "Salida del pane distinta de $expected"
      return
    fi
    sleep 0.1
  done
  fail "Pi no cerró"
}

mkdir -p "$tmp/missing-guard/tools"
cp -- "$repo/tools/pi-hitl.sh" "$tmp/missing-guard/tools/"
launcher="$tmp/missing-guard/tools/pi-hitl.sh" launch inside
closed
grep -Fq 'toolbox/gekko-guard.ts falta' "$tmp/startup.err" ||
  { cat "$tmp/startup.err" >&2; fail "Falta diagnóstico de guard ausente"; }
[ ! -e "$tmp/pi.launch" ] && [ ! -s "$tmp/requests" ] || fail "Se abrió Pi sin guard"
echo 'PASS: el launcher rechaza un árbol sin guard'

# El hijo no publica ready y permanece vivo más que el plazo del wrapper.
{
  printf '#!/usr/bin/env python3\nfrom pathlib import Path\nimport os, select, time\n'
  printf "root = Path('%s')\n" "$tmp"
  cat <<'FAKE_PI'
(root / "timeout.pid").write_text(str(os.getpid()))
if select.select([0], [], [], 45)[0]:
    (root / "timeout.input").write_bytes(os.read(0, 4096))
    time.sleep(45)
FAKE_PI
} >"$tmp/bin/pi-no-ready"
chmod +x "$tmp/bin/pi-no-ready"
started=$SECONDS
tm respawn-pane -k -t "$pane" env PATH="$tmp/bin:$PATH" bash -c \
  'log=$1; shift; exec python3 -I "$@" 2>"$log"' _ "$tmp/timeout.err" \
  "$repo/tools/pi-pending.py" "$tmp" "$tmp/profile" "$tmp/bin/pi-no-ready"
for ((i=0; i<50; i++)); do
  [ ! -s "$tmp/timeout.pid" ] || break
  alive || break
  sleep 0.1
done
[ -s "$tmp/timeout.pid" ] || fail "No arrancó el Pi simulado sin señal"
submit 'PILOT090-TIMEOUT probe'
closed
grep -Fq 'El guard no confirmó la protección' "$tmp/timeout.err" ||
  { cat "$tmp/timeout.err" >&2; fail "El wrapper no agotó su plazo de protección"; }
[ "$((SECONDS - started))" -ge 14 ] || fail "El wrapper salió antes del plazo"
if kill -0 "$(cat "$tmp/timeout.pid")" 2>/dev/null; then fail "Quedó vivo el Pi sin señal"; fi
[ ! -e "$tmp/timeout.input" ] && [ ! -s "$tmp/requests" ] || fail "El wrapper admitió entrada sin señal"
echo 'PASS: el wrapper agota el plazo, descarta la entrada y recoge el hijo'

# Alta real en el picker. El selector puede inspeccionar nombres de contenedor, sin arrancarlos.
later() {
  visible 'Configuración pendiente'
  visible 'Configurar ahora'
  visible 'Más tarde'
  keys Down Enter
  gone 'Más tarde'
}
gone() {
  local pattern=$1 i contents
  for ((i=0; i<150; i++)); do
    alive || fail "Pi terminó esperando cerrar: $pattern"
    contents=$(screen)
    if ! grep -E -- "$pattern" <<<"$contents" >/dev/null; then return; fi
    sleep 0.1
  done
  fail "Sigue visible: $pattern"
}
launch picker
visible 'Elige:'
submit n
visible 'Nombre:'
submit pilot090
visible 'Elige \[1/2\]'
submit 1
later
if screen | grep -Eq 'Objetivos \(|¿Dónde nacen|¿Salida de red'; then fail "El alta pidió configuración"; fi
[ "$(mode)" = pending ] && grep -Eq '^[a-f0-9]{32}$' "$wsdir/.gekko-onboarding" &&
  grep -Eq '^pending ' "$decision" && [ ! -e "$wsdir/exec" ] || fail "Alta sin estado pendiente válido"
[ -z "$("${fixture[@]}" node --no-warnings --experimental-strip-types toolbox/gekko-workspace.ts scope pilot090)" ] ||
  fail "El alta escribió objetivos"
grep -Fq 'Configuración pendiente al iniciar' "$banner" || fail "Falta el banner inicial pendiente"
if grep -Ev '^inspect ' "$tmp/services" >/dev/null; then fail "El alta intentó arrancar Docker"; fi
cp "$tmp/services" "$tmp/services.after-pick"
keys C-d
closed 0
rm -f -- "$tmp/pi.launch"
echo 'PASS: alta real de dos campos y salida tras Más tarde'

launch inside -- 'PILOT090-ARGS probe'
closed
grep -Fq 'sin argumentos adicionales de Pi' "$tmp/startup.err" || { cat "$tmp/startup.err" >&2; fail "Motivo de rechazo de argumentos"; }
[ ! -e "$tmp/pi.launch" ] && [ ! -s "$tmp/requests" ] || fail "El lanzador aceptó argumentos iniciales"
echo 'PASS: se rechazan argumentos iniciales antes de abrir Pi'

fault=1 launch inside
# Solo se encola una línea inerte. El pane ejecuta el lanzador sin shell de respaldo.
if alive; then
  tm send-keys -t "$pane" -l -- 'PILOT090-FAULT probe'
  tm send-keys -t "$pane" Enter
fi
closed
grep -Eq 'Pi terminó sin confirmar la protección|El guard no confirmó la protección' "$tmp/startup.err" ||
  { cat "$tmp/startup.err" >&2; fail "Falta diagnóstico de arranque protegido"; }
grep -Fxq 'tmux=present' "$tmp/pi.launch" || { cat "$tmp/startup.err" >&2; fail "El caso de fallo no inició Pi dentro de tmux"; }
[ ! -s "$tmp/requests" ] || fail "El fallo de guard admitió un turno"
echo 'PASS: el guard defectuoso cierra Pi antes de aceptar turnos'

pending() {
  launch outside
  later
}

: >"$tmp/pi.launch"
pending
grep -Fxq 'tmux=' "$tmp/pi.launch" || fail "Pi heredó TMUX"
grep -Fxq -- '--offline' "$tmp/pi.launch" || fail "Falta --offline en Pi real"
grep -Fxq -- '--no-extensions' "$tmp/pi.launch" || fail "Falta --no-extensions en Pi real"
grep -Fq "profile=$tmp/.gekko-state/pi-pending-" "$tmp/pi.launch" || fail "Pi no usa el perfil de lanzamiento aislado"
grep -Fxq "home=$fixture_home" "$tmp/pi.launch" || fail "Pi no usa el HOME aislado"

turn() {
  submit "PILOT090-$1 ${2:-probe}"
  visible "MOCK090-$1-(OK|FAIL)"
  if ! screen | grep -Fq "MOCK090-$1-OK"; then
    cat "$tmp/requests" >&2
    fail "Respuesta inesperada para $1"
  fi
}
turn CHAT 090-RESUME-CANDIDATE
requests_before=$(wc -l <"$tmp/requests")
submit '/reload'
closed
[ "$(wc -l <"$tmp/requests")" = "$requests_before" ] || fail "La recarga llegó al proveedor"
[ ! -e "$tmp/extension.loaded" ] || fail "La recarga cargó la extensión testigo"
echo 'PASS: /reload cierra la sesión pendiente con error'

# Spec 097: sin --dangerously-skip-containment, Alt+W rechaza activar OS y mantiene el estado pendiente.
launch inside
later
keys M-w
visible 'Objetivos ·'
keys Enter
visible 'Objetivos · IPv4'
submit '192.0.2.1'
visible 'Objetivos ·'
keys Down Enter
visible 'Toolbox · contenedor'
visible 'OS · ejecutar'
keys Down Enter
visible 'Objetivos ·'
keys Down Down Down Enter
visible 'OS · los comandos se ejecutan en el host sin filtro de red'
visible '[→❯›>][[:space:]]*Cancelar'
keys Down
visible '[→❯›>][[:space:]]*Confirmar'
keys Enter
visible "prohibido pasar a 'os'.*--dangerously-skip-containment"
[ "$(mode)" = pending ] && [ ! -e "$wsdir/exec" ] || fail "OS sin escape explícito activó el workspace"
keys C-d
closed 0
: >"$wsdir/scope.txt"
sed -i 's/^applying /pending /' "$decision"
cp "$tmp/services.after-pick" "$tmp/services"
echo 'PASS: Spec 097 rechaza OS desde Alt+W sin --dangerously-skip-containment'

# Esta sesión entra desde tmux con una apariencia distinta de la predeterminada y flag explícito para probar fallback a OS en el mismo chat.
mkdir -p "$tmp/xdg/gekko"
printf '%s\n' '{"theme":"Violeta","position":"Derecha","width":"Normal","greeting":"Visible","separator":"Línea","footer":"Completo"}' >"$tmp/xdg/gekko/appearance.json"
launch inside --dangerously-skip-containment
later
turn CHAT 090-RESUME-CURRENT
turn KB
turn WRITE
turn BASH
turn DELEGATE
turn COORD
turn SESSION
turn MENTION '@agent-onboarding-probe'
# La ruta ! es entrada de Pi. No hay un intérprete de respaldo en el pane.
submit "!touch -- $tmp/user-bash.marker"
visible 'GEKKO: Configuración pendiente'
visible '\(exit 1\)'
[ ! -e "$tmp/user-bash.marker" ] || fail "Se ejecutó user-bash en pendiente"

submit '/resume'
visible 'Resume Session'
literal '090-RESUME-CANDIDATE'
if screen | grep -Fq 'No sessions in current folder'; then keys Tab; fi
visible 'PILOT090-CHAT 090-RESUME-CANDIDATE'
keys Enter
turn SWITCH

for tag in CHAT KB WRITE BASH DELEGATE COORD SESSION MENTION SWITCH; do
  grep -Fxq "$tag read request" "$tmp/requests" || fail "Herramientas anunciadas en pendiente ($tag)"
done
grep -Fxq 'KB read result' "$tmp/requests" || fail "Falta resultado de lectura KB"
for tag in WRITE BASH DELEGATE COORD SESSION SWITCH; do
  grep -Fxq "$tag read denied" "$tmp/requests" || fail "Falta rechazo efectivo ($tag)"
done
[ ! -e "$tmp/extension.loaded" ] || fail "Se cargó la extensión testigo"
cmp -s "$tmp/services" "$tmp/services.after-pick" || fail "Se llamó Docker después del alta"
[ ! -e "$tmp/write.marker" ] && [ ! -e "$tmp/command.marker" ] || fail "Side effect antes de activar"
echo 'PASS: T1/T2 pendiente, chat, KB y acciones restringidas'

# El mock ya envió texto, pero aún no termina el stream ni devuelve la llamada write.
cp -- "$wsdir/scope.txt" "$tmp/scope.before"
submit 'PILOT090-HOLD probe'
visible 'MOCK090-HOLD-EN-CURSO'
grep -Fxq 'HOLD read request' "$tmp/requests" || fail "El turno detenido no empezó restringido"
keys M-w
visible 'espera a que termine el turno antes de configurar'
if screen | grep -Eq '^[[:space:]→❯›>]*Activar[[:space:]]*$'; then fail "Se abrió la configuración con el turno en curso"; fi
cmp -s "$tmp/scope.before" "$wsdir/scope.txt" || fail "Cambió el alcance con el turno en curso"
[ ! -e "$wsdir/exec" ] && [ ! -e "$tmp/write.marker" ] || fail "Hubo efectos con el turno en curso"
[ ! -e "$tmp/hold.expired" ] || fail "El turno en curso agotó la espera del mock"
: >"$tmp/hold.release"
visible 'MOCK090-HOLD-OK'
grep -Fxq 'HOLD read denied' "$tmp/requests" || fail "Falta el rechazo de la escritura del turno en curso"
[ ! -e "$tmp/write.marker" ] || fail "El turno en curso escribió el marcador"
echo 'PASS: Alt+W rechaza un turno real en curso y su escritura sigue bloqueada'

menu() { visible 'Objetivos ·'; visible 'Ejecución ·'; visible 'Red ·'; visible 'Cancelar'; }
latest_panel() { sed -n 's/^panel=//p' "$tmp/pi.launch" | tail -1; }
panel_mode() {
  local expected=$1 path=${2:-} i
  [ -n "$path" ] || path=$(latest_panel)
  for ((i=0; i<100; i++)); do
    if python3 -I -c '
import json, sys
p = json.load(open(sys.argv[1]))
guard = next(card for card in p["cards"] if card["id"] == "guard")
assert any(row["label"] == "ejecución" and row["value"] in (("SIN CONTENCIÓN / host", "os") if sys.argv[2] == "os" else (sys.argv[2],)) for row in guard["rows"])
assert (p.get("exec") or {}).get("mode") == ("os" if sys.argv[2] == "os" else None)
' "$path" "$expected" 2>/dev/null; then return; fi
    sleep 0.1
  done
  fail "El panel no refleja $expected"
}
confirm() {
  visible '[→❯›>][[:space:]]*Cancelar'
  keys Down
  visible '[→❯›>][[:space:]]*Confirmar'
  keys Enter
}
target() {
  keys Enter
  visible 'Objetivos · IPv4'
  submit "$1"
  menu
}
choose_mode() {
  keys Down Enter
  visible 'Toolbox · contenedor'
  visible 'OS · ejecutar'
  if [ "$1" = os ]; then keys Down; fi
  keys Enter
  menu
}

panel_mode 'pendiente · Alt+W'
keys M-p
visible 'Workspace · pilot090 · CTF'
menu
target '192.0.2.77'
keys Escape
gone 'Objetivos ·'
cmp -s "$tmp/scope.before" "$wsdir/scope.txt" && [ "$(mode)" = pending ] &&
  grep -q '^pending ' "$decision" && [ ! -e "$wsdir/exec" ] || fail "Cancelar desde Alt+P cambió el workspace"

# Una segunda sesión ya abierta debe conservar su protección después de activar la primera.
main_pane=$pane
main_panel=$(latest_panel)
tm new-window -d -t onboarding -n pending-peer /bin/sleep 60
pane=onboarding:pending-peer.0
tm set-option -w -t onboarding:pending-peer remain-on-exit on
pending
peer_panel=$(latest_panel)
panel_mode 'pendiente · Alt+W' "$peer_panel"
[ "$main_panel" != "$peer_panel" ] || fail "Las dos sesiones comparten el archivo de panel"
pane=$main_pane

keys M-w
menu
target '192.0.2.1'
choose_mode toolbox
keys Down Down Down Enter
visible 'Activar · pilot090'
visible 'Toolbox · Restringida al alcance'
confirm
visible 'fallo Docker del fixture 090'
grep -q '^version' "$tmp/services" || fail "El error no llegó al Docker falso"
[ "$(mode)" = pending ] && grep -q '^applying ' "$decision" && [ ! -e "$tmp/write.marker" ] ||
  fail "El fallo de Toolbox activó el workspace"
panel_mode 'pendiente · Alt+W' "$main_panel"
turn RETRY
grep -Fxq 'RETRY read denied' "$tmp/requests" || fail "El fallo de Toolbox habilitó escritura"

keys M-w
visible 'Activación incompleta'
menu
visible 'Objetivos · 192\.0\.2\.1'
choose_mode os
keys Down Down Down Enter
visible 'Alcance · 192\.0\.2\.1'
visible 'OS · los comandos se ejecutan en el host sin filtro de red'
confirm
visible 'Workspace activado'
for option in window-style window-active-style; do
  [[ $(tm show -pqv -t "$pane" "$option") == *'bg=#1b1828'* ]] || fail "Falta el tema Violeta tras activar ($option)"
done
submit '/gekko-panel'
visible '/gekko-panel para cerrar'
visible 'destructivo OFF'
submit '/gekko-panel'
gone 'destructivo OFF'
turn ACTIVE
grep -Eq '^ACTIVE ([^ ]*,)?write(,[^ ]*)? result$' "$tmp/requests" || fail "Falta la escritura efectiva tras activar"
grep -Fxq '090-OK' "$tmp/write.marker" || fail "La marca activada no coincide"
[ ! -e "$tmp/command.marker" ] && [ ! -e "$tmp/user-bash.marker" ] || fail "Se ejecutó una solicitud anterior"
[ "$(mode)" = os ] && grep -q '^active ' "$decision" || fail "OS no se guardó"
panel_mode os "$main_panel"
keys M-w
visible 'En uso · OS'
visible 'Guardado · OS'
keys Escape
gone 'Objetivos ·'
keys M-p
visible 'ejecución \(no es una autorización\)[[:space:]]+os[[:space:]│]*$'
keys Escape
gone 'GEKKO[[:space:]]+/[[:space:]]+Política'
echo 'PASS: T8 Alt+P pendiente redirige, cancelar no activa y Toolbox fallido permite confirmar OS en el mismo chat'

pane=onboarding:pending-peer.0
turn SHADOW
grep -Fxq 'SHADOW read denied' "$tmp/requests" && grep -Fxq '090-OK' "$tmp/write.marker" ||
  fail "Una sesión pendiente ajena obtuvo permisos después de activar"
panel_mode 'pendiente · Alt+W' "$peer_panel"
keys C-d
closed 0
pane=$main_pane
echo 'PASS: T8 la segunda sesión conserva su bloqueo al activar la primera'

keys C-d
closed 0
[ -z "$(tm show -pqv -t "$pane" window-active-style)" ] || fail "Quedó el tema de Pi tras salir"
mkdir -p "$tmp/reopen-profile"
cp "$tmp/profile/models.json" "$tmp/reopen-profile/models.json"
reopen() {
  launch reopen --dangerously-skip-containment
  visible 'Escribí exactamente "host"'
  submit host
  visible 'Trust project folder\?|exec os'
  if screen | grep -Fq 'Trust project folder?'; then
    visible '→[[:space:]]+Trust[[:space:]]*$'
    keys Down Down Down Down
    visible '→[[:space:]]+Do not trust \(this session only\)'
    keys Enter
  fi
  visible 'exec os'
}
reopen
[ "$(mode)" = os ] && grep -Eq 'shells +os \(al lanzar\)' "$banner" &&
  grep -Fq '192.0.2.1' "$banner" || fail "La reapertura no refleja el modo y alcance persistidos"
panel_mode os
turn REOPEN
[ ! -e "$tmp/prompt.error" ] || { cat "$tmp/prompt.error" >&2; fail "Instrucciones del sistema en fase incorrecta"; }
echo 'PASS: T8 reapertura OS, banner, panel y prompts efectivos'

# Only the caller's disposable server. A private schema isolates this root.
if [[ ${GEKKO_PG_TEST:-} == disposable && -n ${GEKKO_PG_SOCKET:-} ]]; then
  keys C-d
  closed 0
  schema="gekko_tui_$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
  GEKKO_PG_SCHEMA="$schema" python3 -IB .claude/tools/findings.py migration init --root "$tmp"
  pg_schema=$schema
  launch picker --dangerously-skip-containment
  visible 'Elige \[pilot090\]:'
  submit n
  visible 'Nombre:'
  submit pilot092
  visible 'Elige \[1/2\]'
  submit 1
  visible 'Escribí exactamente "host"'
  submit host
  later
  testdir="$tmp/engagements/pilot092"
  keys M-w
  menu
  target '192.0.2.92'
  choose_mode os
  keys Down Down Down Enter
  visible 'Activar · pilot092'
  visible 'registro vacío'
  visible 'Confirmar y preparar PostgreSQL'
  visible 'Confirmar y dejar PostgreSQL para después'
  [ ! -e "$testdir/.gekko-cut" ] || fail "El resumen ya inició la migración"
  confirm
  visible 'PostgreSQL activado'
  [ -d "$testdir/findings.jsonl" ] && grep -q '^active ' "$tmp/.gekko-state/onboarding/pilot092" ||
    fail "Falta el registro activo tras confirmar"
  keys C-d
  closed 0
  tm set-environment -t onboarding GEKKO_WORKSPACE pilot092
  reopen
  submit '/gekko-coord status'
  visible 'estado=active'
  echo 'PASS: 092 una confirmación prepara PostgreSQL y el buzón está activo al reabrir'
fi
