#!/usr/bin/env bash
# Pruebas de proceso (P) de la spec 010: el lanzador exige y aplica un workspace. Usa un `pi` falso (vuelca
# entorno, argv, cwd y prompt) y tmux en sockets propios: nunca toca tu servidor tmux, tu config de Pi ni la red.
# Uso:  bash tools/ws-test.sh [parte]   (sin parte: todas, en paralelo)
# Sale 0 solo si todo pasa; una línea FAIL por check fallido y "N passed, M failed" al final.
set -uo pipefail
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_REAL="$(command -v python3)"
command -v tmux >/dev/null && command -v node >/dev/null && command -v python3 >/dev/null && command -v flock >/dev/null || { echo "ws-test: faltan tmux, node, python3 y/o flock" >&2; exit 2; }

# Cada parte usa su propio directorio, tmux y dobles: sin argumento corren todas a la vez y se suman.
PARTS="inicio reportes menu espejo toolbox salida red"
PART="${1:-}"
if [ -z "$PART" ]; then
  O="$(mktemp -d)"; trap 'rm -rf "$O"' EXIT
  for p in $PARTS; do bash "${BASH_SOURCE[0]}" "$p" > "$O/$p" 2>&1 & done
  wait
  for p in $PARTS; do
    grep -v '^[0-9]* passed, [0-9]* failed$' "$O/$p" | sed "s/^/[$p] /"
    grep -q '^[0-9]* passed, [0-9]* failed$' "$O/$p" || echo "0 passed, 1 failed" >> "$O/$p"   # una parte que no llegó al final es un fallo
  done
  cat "$O"/* | awk '/^[0-9]+ passed, [0-9]+ failed$/ { p += $1; f += $3 } END { print p " passed, " f " failed"; exit f > 0 }'
  exit
fi
case " $PARTS " in *" $PART "*) ;; *) echo "ws-test: parte desconocida: $PART (hay: $PARTS)" >&2; exit 2 ;; esac

W="$(realpath -- "$(mktemp -d)")"
export GEKKO_JSONL_FIXTURE_ROOT="$W"
cleanup() {
  TMUX_TMPDIR="$W/tmux" tmux kill-server 2>/dev/null
  for sock in "$W"/sockets/* "$W"/panes/*; do [ -S "$sock" ] && tmux -S "$sock" kill-server 2>/dev/null; done
  pkill -f "findings_web[.]py serve --root $W" 2>/dev/null
  [ -z "${FOREIGN_PID:-}" ] || kill "$FOREIGN_PID" 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT
PASS=0; FAIL=0
check() { # check "nombre" "expr"  (expr evaluada con eval)
  local name="$1" expr="$2"
  if eval "$expr" >/dev/null 2>&1; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL: $name"; fi
}
poll() { local n=100; while [ $n -gt 0 ]; do eval "$1" >/dev/null 2>&1 && return 0; sleep 0.1; n=$((n-1)); done; return 1; } # hasta 10 s
pcheck() { check "$1" "poll '${2//\'/\'\\\'\'}'"; }

# --- aislamiento: raíz de workspaces, tmux, config de Pi y credenciales viven en $W ---
unset VISUAL EDITOR TMUX TMUX_PANE GEKKO_WORKSPACE GEKKO_WORKSPACE_DIR GEKKO_SCOPE GEKKO_FINDINGS GEKKO_PI_SESSION_DIR GEKKO_MODEL GEKKO_PROVIDER GEKKO_PROVIDER_KEY GEKKO_REPORT_URL GEKKO_REPORT GEKKO_REPORT_PORT
mkdir -p "$W/tmux" "$W/bin" "$W/pi-run" "$W/cfg" "$W/sockets" "$W/panes"
chmod 700 "$W/tmux"
: > "$W/empty.env"
export GEKKO_WS_ROOT="$W" TMUX_TMPDIR="$W/tmux" GEKKO_TMUX_DIR="$W/sockets"
export PI_CODING_AGENT_DIR="$W/cfg" GEKKO_HITL_ENV="$W/empty.env" GEKKO_CRED_ENV="$W/empty.env"
export GEKKO_LLM_URL="http://192.0.2.1:8080/v1" GEKKO_LLM_KEY="dummy" GEKKO_SIDEBAR=0
export PATH="$W/bin:$PATH"
export GEKKO_REPORT=0   # los casos de spec 010 no levantan módulos; los de spec 012 lo piden por lanzamiento
export FAKE_PI_CATALOG="primary/model-a"
export FAKE_PI_READY_PROVIDERS="primary"
RUN="$W/pi-run"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s/docker-calls"\nexit 1\n' "$W" > "$W/bin/docker"
chmod +x "$W/bin/docker"

# pi falso: la ruta del volcado va incrustada (el servidor tmux no hereda variables de este shell).
cat > "$W/bin/pi" <<EOF
#!/bin/sh
[ "\$1" = "--version" ] && { echo "0.0.0"; exit 0; }
if [ "\$1" = "auth" ] && [ "\$2" = "check" ]; then
  provider=""
  while [ "\$#" -gt 0 ]; do [ "\$1" = "--provider" ] && { shift; provider="\$1"; }; shift; done
  if printf '%s\n' "\${FAKE_PI_READY_PROVIDERS:-}" | tr ' ' '\n' | grep -Fxq "\$provider"; then
    printf '{"status":"ready","provider":"%s","authType":"api_key"}\n' "\$provider"; exit 0
  fi
  if printf '%s\n' "\${FAKE_PI_CATALOG:-}" | tr ' ' '\n' | grep -q "^\$provider/"; then reason=credentials_not_configured; else reason=provider_not_found; fi
  printf '{"status":"not_ready","provider":"%s","reason":"%s"}\n' "\$provider" "\$reason"; exit 1
fi
if [ "\$1" = "--list-models" ]; then
  /bin/pwd -P >/dev/null 2>&1 || exit 1   # como Pi: sin carpeta actual no arranca
  search="\${2:-}"
  printf 'list\n' >> "$RUN/list-calls"
  printf 'provider  model  context  max-out  thinking  images\n'
  for item in \${FAKE_PI_CATALOG:-}; do
    p=\${item%%/*}; m=\${item#*/}
    [ "\$p" = modealias ] || printf '%s\n' "\${FAKE_PI_READY_PROVIDERS:-}" | tr ' ' '\n' | grep -Fxq "\$p" || continue
    [ -z "\$search" ] || [ "\$search" = "\$p/\$m" ] || [ "\$search" = "\$p" ] || continue
    printf '%s  %s  128K  16K  no  no\n' "\$p" "\$m"
  done
  exit 0
fi
d="$RUN"
env | sort > "\$d/env.txt"
[ -z "\${GEKKO_COORD_STATE:-}" ] || cp -- "\$GEKKO_COORD_STATE" "\$d/coord.json"
printf '%s\n' "\$@" > "\$d/argv.txt"
pwd > "\$d/cwd.txt"
prev=""
for a in "\$@"; do [ "\$prev" = "--append-system-prompt" ] && cp -- "\$a" "\$d/prompt.md"; prev="\$a"; done
touch "\$d/ran"
if [ -n "\${GEKKO_ONBOARDING_READY:-}" ]; then
  (set -C; printf 'ready\\n' > "\$GEKKO_ONBOARDING_READY") || exit 1
  sleep 0.2
fi
while [ -f "$W/hold" ] || [ -f "$W/hold.\$GEKKO_WORKSPACE" ]; do sleep 0.2; done
[ -f "$W/pi-rc" ] && exit "\$(cat "$W/pi-rc")"
exit 0
EOF
chmod +x "$W/bin/pi"

LAUNCH="$REPO/tools/pi-hitl.sh"
reset_run() { rm -rf "$RUN"; mkdir -p "$RUN"; }
ran() { [ -f "$RUN/ran" ]; }
pi_env() { sed -n "s/^$1=//p" "$RUN/env.txt"; }   # valor de una variable que vio el pi falso
pi_has() { grep -q "^$1=" "$RUN/env.txt"; }
ws_dir() { echo "$W/engagements/$1"; }
ws_new() { node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" new "$@" >/dev/null 2>&1; }
# lanza sin terminal (stdin /dev/null); stdout/stderr a $W/out y $W/err; rc en $RC
launch_plain() { reset_run; env "$@" bash "$LAUNCH" </dev/null >"$W/out" 2>"$W/err"; RC=$?; }
launch_os() { reset_run; env "$@" bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out" 2>"$W/err"; RC=$?; }

ws_new alpha --exec os 192.0.2.10 198.51.100.0/24
ws_new beta --exec os 203.0.113.7
ws_new many --exec os 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.5 192.0.2.6 192.0.2.7 192.0.2.8

# --- ayudantes de los casos interactivos: el lanzador corre en un pane de un servidor tmux dedicado y se maneja con send-keys ---
PS=0
pane_start() { # pane_start CMD...  -> servidor propio en $W/panes/pN, sesión "t"; $PSOCK = socket
  PS=$((PS+1)); PSOCK="$W/panes/p$PS"; reset_run; rm -f "$W/rc"
  tmux -S "$PSOCK" -f /dev/null new-session -d -s t -x 200 -y 50 \
    "bash '$LAUNCH' $*; echo \$? > '$W/rc'; sleep 60"
}
pane_cap() { tmux -S "$PSOCK" capture-pane -p -t t 2>/dev/null; }
pane_keys() { tmux -S "$PSOCK" send-keys -t t "$@"; }
pane_has() { pane_cap | grep -qF -- "$1"; }
pane_end() { tmux -S "$PSOCK" kill-server 2>/dev/null; }
# responde a cada pregunta del menú: espera el texto y escribe la respuesta
answer() { poll "pane_has '$1'" && pane_keys -l "$2" && pane_keys Enter && sleep 0.1; }
KS="$W/panes/k1"; KN="$W/panes/kn"; KC="$W/panes/kc"

# Docker y ACL falsos, y un workspace `boxed` en toolbox: los usan las partes toolbox, salida y red.
docker_bins() {
cat > "$W/bin/docker" <<'DOCKER'
#!/bin/bash
printf '%s\n' "$*" >> "$GEKKO_WS_ROOT/docker-calls"
TBX_ID="${TBX_ID:-$(printf 'ab%.0s' $(seq 1 32))}"
TBX_NET_ID="$(printf 'cd%.0s' $(seq 1 32))"
TBX_OP_ID="$(printf 'ef%.0s' $(seq 1 32))"
TBX_CLASH_NET_ID="$(printf '99%.0s' $(seq 1 32))"
case "$1" in
  version) [ "${TBX_DOCKER_MISSING:-0}" = 0 ] || { echo ENOENT >&2; exit 127; }; [ "${TBX_DOCKER_FAIL:-0}" = 0 ] || { echo "daemon unavailable" >&2; exit 1; }; echo 29 ;;
  image) [ "${TBX_IMAGE_MISSING:-0}" = 0 ] || exit 1; echo sha256:test ;;
  inspect)
    if [ "${4:-}" = "--format" ]; then # consulta del aviso de salida del lanzador (REQ-WS-012) o gekko-op.sh
      fmt="${5:-}"; target="${@: -1}"
      if [ "$fmt" = '{{.Id}} {{.State.Running}} {{.HostConfig.NetworkMode}}' ]; then
        case "$target" in
          gekko-op-*)  st="${OP_EXIT:-absent}"; id="$TBX_OP_ID"; nm="${OP_NET_MODE:-container:$TBX_NET_ID}" ;;
          gekko-net-*) st="${NET_EXIT:-${TBX_EXIT:-absent}}"; id="$TBX_NET_ID"; nm="bridge" ;;
          *)           st="${TBX_EXIT:-absent}"; id="$TBX_ID"; nm="container:$TBX_NET_ID" ;;
        esac
        case "$st" in
          absent) echo 'Error: No such object' >&2; exit 1 ;;
          error)  echo 'daemon timeout' >&2; exit 1 ;;
          running) echo "$id true $nm" ;;
          *) echo "$id false $nm" ;;
        esac
        exit 0
      fi
      case "$target" in
        gekko-op-*)  st="${OP_EXIT:-absent}" ;;
        gekko-net-*) st="${NET_EXIT:-absent}" ;;
        *)           st="${TBX_EXIT:-stopped}" ;;
      esac
      case "$st" in absent) exit 1 ;; hang) exec sleep 30 ;; running) echo true ;; *) echo false ;; esac
      exit 0
    fi
    # Spec 030: dos contenedores. El lateral gekko-net-<ws> acompaña al del modelo salvo que TBX_NET_STATE diga otra cosa.
    hostcfg='"Privileged":false,"Init":true,"CapDrop":["CAP_MKNOD"],"PidMode":"","IpcMode":"private","UsernsMode":"","SecurityOpt":null,"PortBindings":{},"PublishAllPorts":false,"ExtraHosts":null,"Dns":null,"DeviceRequests":null,"RestartPolicy":{"Name":"no"}'
    case "${@: -1}" in
      "$TBX_CLASH_NET_ID")
        echo "[{\"Id\":\"$TBX_CLASH_NET_ID\",\"Name\":\"/gekko-net-${TBX_OVPN_CLASH_WS:-other}\",\"State\":{\"Running\":${TBX_OVPN_CLASH_RUN:-true}},\"Mounts\":[{\"Destination\":\"/vpn/target.ovpn\",\"Source\":\"${TBX_OVPN_CLASH_PATH:-}\"}]}]"
        exit 0 ;;
      gekko-net-*)
        case "${TBX_NET_STATE:-${TBX_STATE:-absent}}" in
          absent) echo 'Error: No such object' >&2; exit 1 ;;
          stopped) net_running=false ;;
          *) net_running=true ;;
        esac
        [ "${TBX_STATE:-absent}" != stopped ] || [ -n "${TBX_NET_STATE:-}" ] || net_running=true
        echo "[{\"Id\":\"$TBX_NET_ID\",\"Image\":\"sha256:test\",\"NetworkSettings\":{\"Networks\":{\"bridge\":{}}},\"Config\":{\"Cmd\":[\"sleep\",\"infinity\"],\"Entrypoint\":null,\"User\":\"\"},\"HostConfig\":{\"NetworkMode\":\"bridge\",\"CapAdd\":[\"CAP_NET_ADMIN\"],\"Devices\":[{\"PathOnHost\":\"/dev/net/tun\",\"PathInContainer\":\"/dev/net/tun\",\"CgroupPermissions\":\"rwm\"}],$hostcfg},\"State\":{\"Running\":$net_running},\"Mounts\":[]}]"
        exit 0 ;;
      gekko-op-*)
        case "${OP_STATE:-absent}" in
          absent) echo 'Error: No such object' >&2; exit 1 ;;
          refuse) echo '[{"State":{"Running":true},"Mounts":[]}]'; exit 0 ;;
          stopped|running)
            op_running=false; [ "$OP_STATE" = running ] && op_running=true
            cname="${@: -1}"; wsname="${cname#gekko-op-}"
            ws="$GEKKO_WS_ROOT/engagements/$wsname"
            sdir="$GEKKO_WS_ROOT/.gekko-state/op-socks/$wsname"
            bdir="$GEKKO_WS_ROOT/.gekko-state/op-bin"
            ro() { printf ',{"Type":"bind","Propagation":"rprivate","Source":"%s","Destination":"%s","RW":false}' "$1" "$1"; }
            echo "[{\"Id\":\"$TBX_OP_ID\",\"Image\":\"sha256:test\",\"NetworkSettings\":{\"Networks\":{}},\"Config\":{\"Cmd\":[\"sleep\",\"infinity\"],\"Entrypoint\":null,\"User\":\"\"},\"HostConfig\":{\"NetworkMode\":\"container:$TBX_NET_ID\",\"CapAdd\":null,\"Devices\":[],$hostcfg},\"State\":{\"Running\":$op_running},\"Mounts\":[{\"Type\":\"bind\",\"Propagation\":\"rprivate\",\"Source\":\"$ws\",\"Destination\":\"$ws\",\"RW\":true}$(ro "$GEKKO_WS_ROOT/.claude/tools")$(ro "$ws/exec")$(ro "$ws/scope.txt")$(ro "$ws/AUTHORIZATION.md"),{\"Type\":\"bind\",\"Propagation\":\"rprivate\",\"Source\":\"$sdir\",\"Destination\":\"/run/gekko-op\",\"RW\":true},{\"Type\":\"bind\",\"Propagation\":\"rprivate\",\"Source\":\"$bdir\",\"Destination\":\"/usr/local/libexec/gekko-op\",\"RW\":false},{\"Type\":\"tmpfs\",\"Source\":\"\",\"Destination\":\"$ws/.pi-sessions\",\"RW\":true,\"Propagation\":\"\"}]}]"
            exit 0 ;;
        esac ;;
    esac
    case "${TBX_STATE:-absent}" in
      absent) echo 'Error: No such object' >&2; exit 1 ;;
      refuse) echo '[{"State":{"Running":true},"Mounts":[]}]' ;;
      stopped|running)
        running=false; [ "$TBX_STATE" = running ] && running=true
        cname="${@: -1}"; wsname="${cname#gekko-tb-}"
        ws="$GEKKO_WS_ROOT/engagements/$wsname"
        ro() { printf ',{"Type":"bind","Propagation":"rprivate","Source":"%s","Destination":"%s","RW":false}' "$1" "$1"; }
        echo "[{\"Id\":\"$TBX_ID\",\"Image\":\"sha256:test\",\"NetworkSettings\":{\"Networks\":{}},\"Config\":{\"Cmd\":[\"sleep\",\"infinity\"],\"Entrypoint\":null,\"User\":\"\"},\"HostConfig\":{\"NetworkMode\":\"container:$TBX_NET_ID\",\"CapAdd\":null,\"Devices\":[],$hostcfg},\"State\":{\"Running\":$running},\"Mounts\":[{\"Type\":\"bind\",\"Propagation\":\"rprivate\",\"Source\":\"$ws\",\"Destination\":\"$ws\",\"RW\":true}$(ro "$GEKKO_WS_ROOT/.claude/tools")$(ro "$ws/exec")$(ro "$ws/scope.txt")$(ro "$ws/AUTHORIZATION.md"),{\"Type\":\"tmpfs\",\"Source\":\"\",\"Destination\":\"$ws/.pi-sessions\",\"RW\":true,\"Propagation\":\"\"}]}]"
        ;;
    esac ;;
  exec) # el filtro en el lateral: cargar, releer, ¿corre openvpn?
    case " $* " in
      *" flush ruleset;"*)
        case " $* " in
          *"set private {"*) printf internet > "$GEKKO_WS_ROOT/.fake-egress-ruleset" ;;
          *'oifname "tun*"'*) printf vpn > "$GEKKO_WS_ROOT/.fake-egress-ruleset" ;;
          *) printf scope > "$GEKKO_WS_ROOT/.fake-egress-ruleset" ;;
        esac ;;
      *" list "*) [ "${TBX_FILTER_FAIL:-0}" = 0 ] || exit 1
        case "$(cat "$GEKKO_WS_ROOT/.fake-egress-ruleset" 2>/dev/null || echo scope)" in
          internet)
            printf 'table inet gekko {\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  ip daddr @scope accept\n  oifname "eth*" ip daddr != @private accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  ip saddr @scope accept\n  iifname "eth*" meta nfproto ipv4 ct state established,related accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  ip daddr @scope accept\n  oifname "eth*" ip daddr != @private accept\n }\n}\n' ;;
          vpn)
            printf 'table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  oifname "tun*" ip daddr @scope accept\n  oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  iifname "tun*" ip saddr @scope accept\n  iifname "eth0" ip saddr 203.0.113.7 udp sport 1194 accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  oifname "tun*" ip daddr @scope accept\n  oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept\n }\n}\n' ;;
          *)
            printf 'table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  ip daddr @scope accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  ip saddr @scope accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  ip daddr @scope accept\n }\n}\n' ;;
        esac ;;
      *" /usr/local/libexec/gekko-op/gekko-op "*)
        printf '%s\n' "$*" >> "$GEKKO_WS_ROOT/op-daemon-calls"
        op_bin="$GEKKO_WS_ROOT/.gekko-state/op-bin/gekko-op"
        if [ -x "$op_bin" ]; then
          shift 2
          [ "${1:-}" = "-i" ] && shift
          shift
          shift
          exec "$op_bin" "$@"
        fi
        exit 1 ;;
      *" pgrep "*) exit 1 ;;
    esac ;;
  ps)
    [ -n "${TBX_OVPN_CLASH_WS:-}" ] && echo "$TBX_CLASH_NET_ID"
    exit 0 ;;
  stop) : ;;
  run) case " $* " in *" --name gekko-net-"*) echo "$TBX_NET_ID"; exit 0 ;; *" --name gekko-op-"*) echo "$TBX_OP_ID"; exit 0 ;; esac
       [ -d "$GEKKO_WS_ROOT/engagements/${TBX_RUN_WS:-boxed}/.pi-sessions" ] && echo yes > "$GEKKO_WS_ROOT/sessions-dir-at-run"; echo "$TBX_ID" ;;
  start) echo "$2" ;;
  *) exit 1 ;;
esac
DOCKER
printf '#!/bin/sh\n[ "${TBX_ACL_FAIL:-0}" = 0 ] || exit 1\nexit 0\n' > "$W/bin/setfacl"
chmod +x "$W/bin/docker" "$W/bin/setfacl"
TBX_FAKE_ID="$(printf 'ab%.0s' $(seq 1 32))"
}
docker_double() {
docker_bins
ws_new boxed --exec toolbox 192.0.2.20
}

if [ "$PART" = reportes ] || [ "$PART" = espejo ]; then
cat > "$W/selected-python" <<'SH'
#!/bin/sh
if [ "$2" = ensure ] && [ -z "${GEKKO_PG_ADMIN_PASSWORD:-}" ]; then touch "$0.report"; fi
exec python3 "$@"
SH
chmod 700 "$W/selected-python"
fi

if [ "$PART" = inicio ]; then
# --- AC2: sin terminal y sin GEKKO_WORKSPACE ---
launch_plain
check "AC2 sin TTY ni GEKKO_WORKSPACE: sale distinto de 0" '[ "$RC" -ne 0 ]'
check "AC2 el mensaje nombra GEKKO_WORKSPACE" 'grep -q GEKKO_WORKSPACE "$W/err"'
check "AC2 Pi no arranca" '! ran'

# --- AC3: nombre existente / inexistente / inválido ---
launch_os GEKKO_WORKSPACE=alpha
check "AC3 workspace existente: arranca (rc 0, pi corrió)" '[ "$RC" -eq 0 ] && ran'
check "AC3 workspace existente: sin menú" '! grep -q "Workspaces:" "$W/err" "$W/out"'
launch_plain GEKKO_WORKSPACE=ghost
check "AC3 workspace inexistente: error y Pi no arranca" '[ "$RC" -ne 0 ] && ! ran'
check "AC3 workspace inexistente: no se crea en silencio" '[ ! -e "$(ws_dir ghost)" ]'
launch_plain GEKKO_WORKSPACE='../x'
check "AC3 nombre inválido: error y Pi no arranca" '[ "$RC" -ne 0 ] && ! ran'
check "AC3 nombre inválido: no crea nada fuera de engagements/" '[ ! -e "$W/x" ] && [ ! -e "$W/engagements/../x" ]'

# Spec 103 AC1/AC3: el catálogo y las credenciales de Pi deciden el arranque, sin red.
rm -f "$W/cfg/models.json"
launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=openai GEKKO_MODEL=gpt-fixture GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai
check "103 AC1: proveedor integrado conectado arranca sin GEKKO_LLM_* ni models.json" '[ "$RC" -eq 0 ] && ran && grep -A1 -Fx -- --provider "$RUN/argv.txt" | tail -1 | grep -Fxq openai && grep -A1 -Fx -- --model "$RUN/argv.txt" | tail -1 | grep -Fxq gpt-fixture'
check "103 AC1: el camino válido consulta el catálogo una sola vez" '[ "$(wc -l < "$RUN/list-calls")" -eq 1 ]'

launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=openai GEKKO_MODEL=gpt-fixture FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai
check "103 AC1: el banner no atribuye a un proveedor integrado la URL del propio" '[ "$RC" -eq 0 ] && ran && grep -q "provider  openai" "$W/err" && ! grep "provider  openai" "$W/err" | grep -q "192.0.2.1"'

GONE="$W/borrada"; mkdir "$GONE"; ( cd "$GONE" && rmdir "$GONE" && PATH="$W/bin:$PATH" FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai node --no-warnings --experimental-strip-types "$REPO/toolbox/workspace/provider-launch.ts" openai gpt-fixture "$W/cfg/no-existe.json" explicit ) > "$W/out" 2> "$W/err"
check "103 AC1: el comprobador funciona aunque la carpeta actual ya no exista" 'grep -q "^READY" "$W/out"'

printf '%s\n' '{"providers":{"primary":{"baseUrl":"http://user:clave-103@192.0.2.1:9/v1","models":[{"id":"model-a"}]}}}' > "$W/cfg/models.json"
launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=primary GEKKO_MODEL=model-a FAKE_PI_CATALOG=primary/model-a FAKE_PI_READY_PROVIDERS=primary
check "103 AC8: una URL con credenciales se rechaza sin mostrarlas" '[ "$RC" -ne 0 ] && ! ran && ! grep -q "clave-103" "$W/err" "$W/out"'
rm -f "$W/cfg/models.json"

launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=anthropic GEKKO_MODEL=claude-fixture GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  FAKE_PI_CATALOG="openai/gpt-fixture anthropic/claude-fixture" FAKE_PI_READY_PROVIDERS=openai
check "103 AC3: proveedor sin credencial rehúsa y dice cómo conectarlo" '[ "$RC" -ne 0 ] && ! ran && grep -q "anthropic" "$W/err" && grep -q "pi auth login anthropic" "$W/err"'

launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=openai GEKKO_MODEL=no-existe GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai
check "103 AC3: modelo desconocido rehúsa sin sustituirlo" '[ "$RC" -ne 0 ] && ! ran && grep -q "no-existe" "$W/err" && grep -q -- "--list-models openai" "$W/err"'

launch_os GEKKO_WORKSPACE=none GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  FAKE_PI_CATALOG=modealias/default FAKE_PI_READY_PROVIDERS=
check "103 AC3: sólo modealias no cuenta como proveedor conectado" '[ "$RC" -eq 0 ] && ran && ! grep -Fxq -- --provider "$RUN/argv.txt" && ! grep -Fxq -- --model "$RUN/argv.txt"'

launch_os GEKKO_WORKSPACE=none GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai
check "103 AC3: default no configurado abre Pi sin imponer provider/model" '[ "$RC" -eq 0 ] && ran && ! grep -Fxq -- --provider "$RUN/argv.txt" && ! grep -Fxq -- --model "$RUN/argv.txt"'
check "103 AC3: el banner dice que decide Pi, no que no hay proveedor" 'grep -q "provider  el que Pi tenga conectado" "$W/err" && grep -q "model     el predeterminado de Pi" "$W/err"'

launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=primary GEKKO_MODEL=model-a GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai
check "103 AC3: selección explícita ausente rehúsa" '[ "$RC" -ne 0 ] && ! ran && grep -q "primary" "$W/err"'

# S5: models.json malformado falla cerrado; un proveedor propio conserva provider/model/argv.
printf '%s\n' '{' > "$W/cfg/models.json"
launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=primary GEKKO_MODEL=otro FAKE_PI_CATALOG=primary/otro FAKE_PI_READY_PROVIDERS=primary
check "S5 models.json malformado: falla cerrado con el mensaje estable" '[ "$RC" -ne 0 ] && ! ran && grep -qF "models.json" "$W/err"'
printf '%s\n' '{"providers":{"primary":{"models":[{"id":"otro"}]}}}' > "$W/cfg/models.json"
launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=primary GEKKO_MODEL=no-registrado FAKE_PI_CATALOG=primary/otro FAKE_PI_READY_PROVIDERS=primary
check "S5 modelo no registrado: falla cerrado" '[ "$RC" -ne 0 ] && ! ran && grep -qF "no está registrado" "$W/err"'
printf '%s\n' '{"providers":{"primary":{"models":[{"id":"single'\''quote"}]}}}' > "$W/cfg/models.json"
launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=primary GEKKO_MODEL="single'quote" FAKE_PI_CATALOG="primary/single'quote" FAKE_PI_READY_PROVIDERS=primary
check "103 AC2: modelo propio con comilla viaja literalmente por argv y arranca" '[ "$RC" -eq 0 ] && ran && grep -A1 -Fx -- --provider "$RUN/argv.txt" | tail -1 | grep -Fxq primary && grep -A1 -Fx -- --model "$RUN/argv.txt" | tail -1 | grep -Fxq "single'\''quote"'
rm -f "$W/cfg/models.json"

secret103='synthetic-provider-secret-103'
launch_os GEKKO_WORKSPACE=none GEKKO_PROVIDER=openai GEKKO_MODEL=gpt-fixture GEKKO_LLM_URL= GEKKO_LLM_KEY= \
  OPENAI_API_KEY="$secret103" FAKE_PI_CATALOG=openai/gpt-fixture FAKE_PI_READY_PROVIDERS=openai
check "103 AC8: la credencial integrada llega sólo al proceso host de Pi, nunca a argv ni salida" '[ "$RC" -eq 0 ] && ran && [ "$(pi_env OPENAI_API_KEY)" = "$secret103" ] && ! grep -Fq "$secret103" "$RUN/argv.txt" "$W/out" "$W/err"'
check "103 AC8: el cliente docker no hereda credenciales de providers" 'node --no-warnings --experimental-strip-types -e "import { minimalContainerEnv } from '\''$REPO/toolbox/workspace/bash-exec.ts'\''; const e=minimalContainerEnv({OPENAI_API_KEY:'\''x'\'',ANTHROPIC_API_KEY:'\''y'\'',OPENCODE_API_KEY:'\''z'\'',OPENROUTER_API_KEY:'\''w'\''}); process.exit(Object.keys(e).some(k=>k.endsWith('\''_API_KEY'\''))?1:0)"'

# --- Spec 097: fail-closed sin --dangerously-skip-containment ---
launch_plain GEKKO_WORKSPACE=none
check "097 AC2: none sin --dangerously-skip-containment falla cerrado" '[ "$RC" -ne 0 ] && ! ran && grep -q "dangerously-skip-containment" "$W/err"'
launch_plain GEKKO_WORKSPACE=alpha
check "097 AC2: workspace os sin --dangerously-skip-containment falla cerrado" '[ "$RC" -ne 0 ] && ! ran && grep -q "dangerously-skip-containment" "$W/err"'
launch_plain GEKKO_WORKSPACE=alpha GEKKO_EXEC=os
check "097 AC2: GEKKO_EXEC=os heredado sin flag falla cerrado" '[ "$RC" -ne 0 ] && ! ran'
reset_run; env GEKKO_WORKSPACE=alpha bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "097 AC4: --dangerously-skip-containment en argv directo arranca y muestra ALERTA en banner" '[ "$RC" -eq 0 ] && ran && grep -q "SIN CONTENCI" "$W/err"'

# --- AC4: none = valores de hoy (con escape explícito 097) ---
reset_run; env GEKKO_WORKSPACE=none GEKKO_PG_ADMIN_PASSWORD=synthetic-secret GEKKO_PG_ADMIN_ROLE=provisioner PGPASSWORD=synthetic-secret bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "093 Pi y tmux no heredan las credenciales de provisión" 'ran && ! pi_has GEKKO_PG_ADMIN_PASSWORD && ! pi_has GEKKO_PG_ADMIN_ROLE && ! pi_has PGPASSWORD'
check "AC4 none: arranca" '[ "$RC" -eq 0 ] && ran'
check "AC4 none: GEKKO_WORKSPACE_DIR ausente" '! pi_has GEKKO_WORKSPACE_DIR'
check "AC4 none: GEKKO_WORKSPACE=none" '[ "$(pi_env GEKKO_WORKSPACE)" = none ]'
check "AC4 none: GEKKO_SCOPE es el de hoy (raíz del repo)" '[ "$(pi_env GEKKO_SCOPE)" = "$REPO/scope.txt" ]'
check "AC4 none: sesiones en state-dir temporal" '[ "$(pi_env PI_CODING_AGENT_SESSION_DIR)" = "$W/.gekko-state/pi-sessions" ]'
check "AC4 none: GEKKO_FINDINGS no se deriva" '! pi_has GEKKO_FINDINGS'

# --- AC12: derivación ---
mkdir -p "$W/.gekko-state" "$W/.claude/tools"
printf '{}\n' > "$W/.gekko-state/findings-installation.json"
printf 'from pathlib import Path\nPath("%s/wrong-coord").touch()\n' "$W" > "$W/.claude/tools/coord.py"
 launch_os GEKKO_WORKSPACE=alpha
check "090 coordinación usa la raíz de datos elegida y el código de la instalación" \
  '[ "$RC" -eq 0 ] && grep -q migration_pending "$RUN/coord.json" && [ ! -e "$W/wrong-coord" ]'
rm -f -- "$W/.gekko-state/findings-installation.json" "$W/.claude/tools/coord.py"
 launch_os GEKKO_WORKSPACE=alpha
X="$(ws_dir alpha)"
check "AC12 scope = X/scope.txt" '[ "$(pi_env GEKKO_SCOPE)" = "$X/scope.txt" ]'
check "AC12 hallazgos = X/findings.jsonl" '[ "$(pi_env GEKKO_FINDINGS)" = "$X/findings.jsonl" ]'
check "AC12 sesiones bajo X" '[ "$(pi_env PI_CODING_AGENT_SESSION_DIR)" = "$X/.pi-sessions" ]'
check "AC12 GEKKO_WORKSPACE = nombre" '[ "$(pi_env GEKKO_WORKSPACE)" = alpha ]'
check "AC12 GEKKO_WORKSPACE_DIR = X" '[ "$(pi_env GEKKO_WORKSPACE_DIR)" = "$X" ]'
check "AC12 el directorio de sesiones existe en X" '[ -d "$X/.pi-sessions" ]'

# --- REQ-WS-016 (spec 039): el lanzador deja una línea del registro de red; nunca impide arrancar ni imprime ---
# `ip` falso: salida de `ip -4 -json` con direcciones de documentación; IP_FAIL=1 lo hace fallar, IP_JUNK=1 imprime basura.
cat > "$W/bin/ip" <<'IPEOF'
#!/bin/sh
[ "${IP_FAIL:-}" = 1 ] && exit 1
[ "${IP_JUNK:-}" = 1 ] && { echo "no es json"; exit 0; }
case "$*" in
  *addr*) echo '[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.50","prefixlen":24,"broadcast":"192.0.2.255"}]}]' ;;
  *route*) echo '[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"},{"dst":"192.0.2.0/24","dev":"eth0"}]' ;;
esac
IPEOF
chmod +x "$W/bin/ip"
NETREC="$W/.gekko-state/net.alpha.jsonl"
rm -f "$NETREC"
launch_os GEKKO_WORKSPACE=alpha
check "WS-016 el lanzador escribe una línea del modo os en <raíz>/.gekko-state/net.<ws>.jsonl" '[ "$RC" -eq 0 ] && ran && [ "$(wc -l < "$NETREC")" = 1 ] && grep -q "\"mode\":\"os\"" "$NETREC" && grep -q "\"ip\":\"192.0.2.50\"" "$NETREC"'
check "WS-016 el registro queda con modo 0600" '[ "$(stat -c %a "$NETREC")" = 600 ]'
check "WS-016 el registro NO queda dentro del workspace (montado en la toolbox)" '[ -z "$(find "$(ws_dir alpha)" -name "net.*.jsonl")" ]'
launch_os GEKKO_WORKSPACE=alpha IP_FAIL=1
check "WS-016 con ip fallando: arranca, sin línea nueva y sin imprimir nada del registro" '[ "$RC" -eq 0 ] && ran && [ "$(wc -l < "$NETREC")" = 1 ] && ! grep -qi "registro de red\|netrecord" "$W/err"'
launch_os GEKKO_WORKSPACE=alpha IP_JUNK=1
check "WS-016 con salida basura: arranca y no escribe ninguna línea adivinada" '[ "$RC" -eq 0 ] && ran && [ "$(wc -l < "$NETREC")" = 1 ]'
echo intacto > "$W/victima"; ln -s "$W/victima" "$W/.gekko-state/net.beta.jsonl"
launch_os GEKKO_WORKSPACE=beta
check "WS-016 un enlace plantado en la ruta del registro no se sigue y no impide arrancar" '[ "$RC" -eq 0 ] && ran && [ "$(cat "$W/victima")" = intacto ]'
rm -f "$W/.gekko-state/net.beta.jsonl"
launch_os GEKKO_WORKSPACE=none
check "WS-016 none: no hay registro de red" '[ "$RC" -eq 0 ] && [ -z "$(find "$W/.gekko-state" -name "net.none.jsonl")" ]'

# --- AC14: GEKKO_SCOPE/GEKKO_FINDINGS previos se pisan y el banner avisa ---
launch_os GEKKO_WORKSPACE=alpha GEKKO_SCOPE=/elsewhere/scope.txt GEKKO_FINDINGS=/elsewhere/findings.jsonl
check "AC14 gana el workspace (scope)" '[ "$(pi_env GEKKO_SCOPE)" = "$X/scope.txt" ]'
check "AC14 gana el workspace (hallazgos)" '[ "$(pi_env GEKKO_FINDINGS)" = "$X/findings.jsonl" ]'
check "AC14 el banner avisa de GEKKO_SCOPE pisado" 'grep -q "GEKKO_SCOPE.*pisado" "$W/err"'
check "AC14 el banner avisa de GEKKO_FINDINGS pisado" 'grep -q "GEKKO_FINDINGS.*pisado" "$W/err"'
launch_os GEKKO_WORKSPACE=alpha
check "AC14 sin variables previas: sin aviso" '! grep -q "pisado" "$W/err"'

# --- AC15: banner con workspace y scope ---
launch_os GEKKO_WORKSPACE=many
check "AC15 el banner muestra el nombre del workspace" 'grep -Eq "^ +workspace +many" "$W/err"'
check "AC15 el banner lista las primeras 6 entradas" 'grep -q "192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5, 192.0.2.6 +2 más" "$W/err"'
check "AC15 la 7ma entrada no aparece" '! grep -q "192.0.2.7" "$W/err"'
launch_os GEKKO_WORKSPACE=alpha
check "AC15 con pocas entradas, sin +N más" 'grep -q "192.0.2.10, 198.51.100.0/24" "$W/err" && ! grep -q "más" "$W/err"'
launch_os GEKKO_WORKSPACE=none
check "AC15 none: el banner lo dice" 'grep -q "ninguno (GEKKO_WORKSPACE=none)" "$W/err"'

# --- REQ-WS-015: entorno heredado, interruptores y configuración de Pi ---
launch_os GEKKO_WORKSPACE=alpha NODE_OPTIONS=--max-old-space-size=123 GEKKO_EGRESS_SCOPE=203.0.113.9 GEKKO_ALLOW_DESTRUCTIVE=1 GEKKO_ALLOW_SELF_EDIT=0
check "WS-015 NODE_OPTIONS y GEKKO_EGRESS_SCOPE heredados no llegan a Pi" 'ran && ! pi_has NODE_OPTIONS && ! pi_has GEKKO_EGRESS_SCOPE'
check "WS-015 lo que el operador exporta a propósito sí llega (GEKKO_WS_ROOT)" '[ "$(pi_env GEKKO_WS_ROOT)" = "$W" ]'
check "WS-015 el banner avisa del GEKKO_ALLOW_* encendido" 'grep -Eq "^ +aviso +GEKKO_ALLOW_DESTRUCTIVE=1 está encendido" "$W/err"'
check "WS-015 un GEKKO_ALLOW_* en 0 no se avisa" '! grep -q "GEKKO_ALLOW_SELF_EDIT" "$W/err"'
check "WS-015 por defecto el banner dice que las tools de subagentes están bloqueadas (y que una mención @ las salta)" 'grep -Eq "^ +subagentes +tools bloqueadas \(una mención @" "$W/err"'
# lo heredado que redirige código o repositorio no llega a Pi ni a los hijos del lanzador, venga del entorno o de un archivo de entorno sembrado
mkdir -p "$W/pyplant"; echo "open('$W/pyplant.ran','w').write('x')" > "$W/pyplant/hashlib.py"
printf 'echo x >> "%s/bashenv.count"\n' "$W" > "$W/bashenv.sh"
printf 'export NODE_OPTIONS=--max-old-space-size=77 GIT_WORK_TREE=%s GEKKO_EGRESS_SCOPE=203.0.113.9\n' "$W/nogit" > "$W/seeded.env"
launch_os GEKKO_WORKSPACE=alpha GEKKO_HITL_ENV="$W/seeded.env" BASH_ENV="$W/bashenv.sh" PYTHONPATH="$W/pyplant" GIT_DIR="$W/no-existe" GIT_CONFIG_COUNT=1 PYTHONSTARTUP="$W/bashenv.sh"
check "WS-015 un archivo de entorno sembrado (GEKKO_HITL_ENV) no devuelve NODE_OPTIONS, GIT_WORK_TREE ni GEKKO_EGRESS_SCOPE a Pi" 'ran && ! pi_has NODE_OPTIONS && ! pi_has GIT_WORK_TREE && ! pi_has GEKKO_EGRESS_SCOPE'
check "WS-015 BASH_ENV, PYTHONPATH, PYTHONSTARTUP, GIT_DIR y GIT_CONFIG_* heredados no llegan a Pi" '! pi_has BASH_ENV && ! pi_has PYTHONPATH && ! pi_has PYTHONSTARTUP && ! pi_has GIT_DIR && ! pi_has GIT_CONFIG_COUNT'
check "WS-015 una BASH_ENV heredada sólo corre en el arranque del propio lanzador (no en sus hijos)" '[ "$(wc -l < "$W/bashenv.count")" = 1 ]'
check "WS-015 un PYTHONPATH con un hashlib.py plantado no se ejecuta en kb_manifest.py" '[ ! -e "$W/pyplant.ran" ]'
cat > "$W/bin/python3" <<EOF
#!/bin/sh
case "\$*" in
  *kb_manifest.py*)
    prev=''
    for arg in "\$@"; do [ "\$prev" = --out ] && printf '{}\n' > "\$arg"; prev="\$arg"; done
    echo 'kb_manifest: 3 entradas, 1 señaladas, 2 omitidas' >&2
    printf '%064d\n' 0
    ;;
  *) exec "$PYTHON_REAL" "\$@" ;;
esac
EOF
chmod +x "$W/bin/python3"
launch_os GEKKO_WORKSPACE=alpha
kb_warning_shown() { grep -Eq "^ +aviso +KB: 1 señaladas, 2 omitidas \(llegan cercadas\)" "$W/err"; }
check "WS-015 el banner resume entradas KB señaladas/omitidas" kb_warning_shown
rm -f -- "$W/bin/python3"
check "WS-015 con un GIT_DIR heredado el banner sigue leyendo la rama del repo" '! grep -Eq "runtime +pi .* · -$" "$W/err"'
check "WS-015 el banner nombra la ruta real de pi" 'grep -Eq "runtime +pi .*\\($W/bin/pi\\)" "$W/err"'
ESC="$(printf '\033')"; ESC_BIN="$W/bin-${ESC}[31mrojo"; mkdir -p "$ESC_BIN"; cp "$W/bin/pi" "$ESC_BIN/pi"
launch_os GEKKO_WORKSPACE=alpha PATH="$ESC_BIN:$PATH"
check "WS-015 la ruta de pi del banner no lleva caracteres de control" 'ran && ! grep -q "$ESC" "$W/err" && grep -Eq "runtime +pi .*\[31mrojo/pi" "$W/err"'
launch_os GEKKO_WORKSPACE=alpha GEKKO_ALLOW_SUBAGENTS=1
check "WS-015 con GEKKO_ALLOW_SUBAGENTS=1 el banner lo dice y avisa" 'grep -Eq "^ +subagentes +permitidos por el operador, SIN guard" "$W/err" && grep -Eq "^ +aviso +GEKKO_ALLOW_SUBAGENTS=1" "$W/err"'
# REQ-WS-018: los archivos son datos; una sustitución de comando o un enlace se rehúsan sin filtrar secretos.
printf '%s\n' 'export GEKKO_LLM_KEY=$(cat /tmp/secret-fixture)' > "$W/injected.env"
launch_os GEKKO_WORKSPACE=alpha GEKKO_HITL_ENV="$W/injected.env"
check "WS-018 sustitución de comando: falla antes de Pi, da remediación y no imprime el valor" '[ "$RC" -ne 0 ] && ! ran && grep -q "no se ejecuta shell" "$W/err" && ! grep -q "secret-fixture-value" "$W/err"'
ln -s "$W/empty.env" "$W/linked.env"
launch_os GEKKO_WORKSPACE=alpha GEKKO_HITL_ENV="$W/linked.env"
check "WS-018 pi-hitl.env enlazado: falla cerrado antes de Pi" '[ "$RC" -ne 0 ] && ! ran && grep -qF "$W/linked.env" "$W/err"'
printf '%s\n' 'export HOME=/tmp/x' > "$W/not-allowed.env"
launch_os GEKKO_WORKSPACE=alpha GEKKO_HITL_ENV="$W/not-allowed.env"
check "WS-018 variable fuera de GEKKO_*: falla cerrado y nombra sólo la clave" '[ "$RC" -ne 0 ] && ! ran && grep -q "variable '\''HOME'\'' no permitida" "$W/err"'
# un guard vacío o ausente: el lanzador no arranca Pi (en una copia del lanzador, para no tocar el guard real)
EMPTY_REPO="$W/empty-guard-repo"; mkdir -p "$EMPTY_REPO/tools" "$EMPTY_REPO/toolbox" "$EMPTY_REPO/docs/prompts"
cp "$REPO/tools/pi-hitl.sh" "$REPO/tools/setup_profile.py" "$EMPTY_REPO/tools/"; : > "$EMPTY_REPO/toolbox/gekko-guard.ts"
reset_run; env GEKKO_WORKSPACE=alpha bash "$EMPTY_REPO/tools/pi-hitl.sh" </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "WS-015 con toolbox/gekko-guard.ts vacío el lanzador rehúsa y Pi no arranca" '[ "$RC" != 0 ] && ! ran && grep -q "gekko-guard.ts falta o está vacío" "$W/err"'
rm -f "$EMPTY_REPO/toolbox/gekko-guard.ts"
reset_run; env GEKKO_WORKSPACE=alpha bash "$EMPTY_REPO/tools/pi-hitl.sh" </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "WS-015 con toolbox/gekko-guard.ts ausente también" '[ "$RC" != 0 ] && ! ran && grep -q "gekko-guard.ts falta o está vacío" "$W/err"'
printf 'x' > "$EMPTY_REPO/toolbox/gekko-guard.ts"
reset_run; env GEKKO_WORKSPACE=alpha bash "$EMPTY_REPO/tools/pi-hitl.sh" </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "WS-015 un guard de 1 byte (sin export gekkoGuard) tampoco arranca Pi" '[ "$RC" != 0 ] && ! ran && grep -q "no exporta gekkoGuard" "$W/err"'
printf 'import { decide } from "./guard/decide.ts";\nexport default function gekkoGuard() {}\n' > "$EMPTY_REPO/toolbox/gekko-guard.ts"
mkdir "$EMPTY_REPO/toolbox/guard"
for state in ausente vacío; do
  [ "$state" = ausente ] || : > "$EMPTY_REPO/toolbox/guard/decide.ts"
  reset_run; env GEKKO_WORKSPACE=alpha bash "$EMPTY_REPO/tools/pi-hitl.sh" </dev/null >"$W/out" 2>"$W/err"; RC=$?
  check "WS-015 con un módulo de guard/ $state Pi no arranca" '[ "$RC" != 0 ] && ! ran && grep -q "toolbox/guard/decide.ts falta o está vacío" "$W/err"'
done
CFG_REPO="$W/cfg-repo"; mkdir -p "$CFG_REPO/.pi"
git -C "$CFG_REPO" init -q . && echo '{"compaction":{}}' > "$CFG_REPO/.pi/settings.json" && git -C "$CFG_REPO" add -A && git -C "$CFG_REPO" -c user.name=t -c user.email=t@example.invalid commit -q -m base
check "WS-015 config de Pi sin cambios respecto de HEAD: sin avisos" '[ -z "$(bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO")" ]'
mkdir -p "$CFG_REPO/.pi/extensions"; touch "$CFG_REPO/.pi/SYSTEM.md" "$CFG_REPO/.pi/APPEND_SYSTEM.md" "$CFG_REPO/.pi/mcp.json"
CFG_OUT="$(bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO")"
check "WS-015 .pi/extensions, SYSTEM.md, APPEND_SYSTEM.md y mcp.json: una línea cada uno" '[ "$(printf "%s\n" "$CFG_OUT" | grep -c "existe: Pi lo carga")" = 4 ]'
echo '{"compaction":{},"packages":["npm:x"]}' > "$CFG_REPO/.pi/settings.json"
check "WS-015 packages nuevos en settings.json se avisan" 'bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO" | grep -q "settings.json declara packages"'
git -C "$CFG_REPO" add -A && git -C "$CFG_REPO" -c user.name=t -c user.email=t@example.invalid commit -q -m withpkg
rm -rf "$CFG_REPO/.pi/extensions" "$CFG_REPO/.pi/SYSTEM.md" "$CFG_REPO/.pi/APPEND_SYSTEM.md" "$CFG_REPO/.pi/mcp.json"; git -C "$CFG_REPO" add -A; git -C "$CFG_REPO" -c user.name=t -c user.email=t@example.invalid commit -q -m clean
check "WS-015 packages ya comprometidos en HEAD no se avisan" '[ -z "$(bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO")" ]'
echo '{"compaction":{},"packages":["npm:x"],"extensions":["./y.ts"]}' > "$CFG_REPO/.pi/settings.json"
check "WS-015 una extensión agregada sobre lo comprometido se avisa" 'bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO" | grep -q "settings.json declara extensions"'
NOGIT="$W/nogit"; mkdir -p "$NOGIT/.pi"; echo '{"extensions":["./z.ts"]}' > "$NOGIT/.pi/settings.json"
check "WS-015 fuera de git cualquier extensions/packages es de más" 'bash "$REPO/tools/pi-config-warnings.sh" "$NOGIT" | grep -q "declara extensions"'
echo 'not json' > "$NOGIT/.pi/settings.json"
check "WS-015 un settings.json ilegible se avisa" 'bash "$REPO/tools/pi-config-warnings.sh" "$NOGIT" | grep -q "no es JSON válido"'
mkdir -p "$CFG_REPO/toolbox"; echo x > "$CFG_REPO/toolbox/plantado.ts"; echo y > "$CFG_REPO/toolbox/otro.ts"
check "WS-015 archivos del arnés distintos de HEAD o sin trackear: una línea con la cuenta y los primeros nombres" '[ "$(bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO" | grep -c "3 archivos del arnés.*difieren de HEAD.*: .pi/settings.json, toolbox/otro.ts, toolbox/plantado.ts$")" = 1 ]'
mkdir -p "$CFG_REPO/toolbox"; echo x > "$CFG_REPO/toolbox/gekko-guard.ts"; : > "$CFG_REPO/toolbox/a.ts"; : > "$CFG_REPO/toolbox/b.ts"; : > "$CFG_REPO/toolbox/c.ts"
check "WS-015 si el guard difiere de HEAD se nombra aparte aunque no esté entre los tres primeros" '[ "$(bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO" | grep -cx "el guard difiere de HEAD: toolbox/gekko-guard.ts")" = 1 ]'
mkdir "$CFG_REPO/toolbox/guard"; echo x > "$CFG_REPO/toolbox/guard/decide.ts"
check "WS-015 un módulo del guard que difiere de HEAD también se nombra" 'bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO" | grep -x "el guard difiere de HEAD: toolbox/gekko-guard.ts, toolbox/guard/decide.ts" >/dev/null'
rm -rf "$CFG_REPO/toolbox"
mkdir -p "$W/cfg/extensions"; echo x > "$W/cfg/extensions/viva.ts"
check "WS-015 archivos en la carpeta de extensiones del operador (PI_CODING_AGENT_DIR) se avisan" 'bash "$REPO/tools/pi-config-warnings.sh" "$CFG_REPO" | grep "$W/cfg/extensions tiene archivos" >/dev/null'
rm -rf "$W/cfg/extensions"

# --- AC22: prompt generado ---
launch_os GEKKO_WORKSPACE=alpha
check "AC22 el prompt trae la ruta absoluta del workspace" 'grep -qF "$X" "$RUN/prompt.md"'
check "AC22 el prompt base sigue ahí" 'grep -q "Gekko HITL operator" "$RUN/prompt.md"'
check "AC22 el prompt ya no manda crear engagements/<codename>/" '! grep -q "engagements/<codename>" "$RUN/prompt.md" && ! grep -q "mkdir -p engagements" "$RUN/prompt.md"'
launch_os GEKKO_WORKSPACE=none
check "AC22 none: el prompt no nombra ningún workspace" '! grep -qF "$W/engagements" "$RUN/prompt.md" && ! grep -q "engagements/<codename>" "$RUN/prompt.md"'
fi # inicio

if [ "$PART" = reportes ]; then
# --- spec 012 (AC17-AC21): el lanzador levanta o se acopla al módulo de reportes y le dice la URL a Pi ---
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
http_code() { python3 -I -c 'import sys, urllib.request
try: print(urllib.request.urlopen(sys.argv[1], timeout=5).status)
except Exception as e: print(getattr(e, "code", 0))' "$1"; }
http_body() { python3 -I -c 'import sys, urllib.request; print(urllib.request.urlopen(sys.argv[1], timeout=5).read().decode())' "$1"; }
module_pids() { pgrep -f "findings_web[.]py serve --root $W --port"; }
stop_modules() { pkill -f "findings_web[.]py serve --root $W" 2>/dev/null; poll '! pgrep -f "findings_web[.]py serve --root $W" >/dev/null'; }
other_root="$W/other-root"; mkdir -p "$other_root/engagements"

# AC17 + AC18: sin módulo, el lanzador lo levanta; sobrevive al lanzador; el segundo arranque se acopla al mismo proceso
RP="$(free_port)"; RURL="http://127.0.0.1:$RP/"
launch_os GEKKO_WORKSPACE=alpha GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP" GEKKO_PYTHON="$W/selected-python" GEKKO_PG_ADMIN_PASSWORD=synthetic-secret
check "093 Reportes y coordinación usan el intérprete explícito sin clave administrativa" '[ -f "$W/selected-python.report" ] && [ "$(pi_env GEKKO_PYTHON)" = "$W/selected-python" ]'
check "AC17 Pi ve GEKKO_REPORT_URL con el puerto pedido" '[ "$(pi_env GEKKO_REPORT_URL)" = "$RURL" ]'
check "AC17 el banner trae la URL del workspace en una línea reportes" 'grep -Eq "^ +reportes +${RURL}w/alpha/$" "$W/err"'
check "AC17 la URL del workspace responde 200" '[ "$(http_code "${RURL}w/alpha/")" = 200 ]'
MOD_PID="$(module_pids)"
check "AC17 hay exactamente un módulo" '[ -n "$MOD_PID" ] && [ "$(echo "$MOD_PID" | wc -l)" -eq 1 ]'
check "AC18 terminado el lanzador, la URL sigue respondiendo" '[ "$(http_code "${RURL}w/alpha/")" = 200 ]'
launch_os GEKKO_WORKSPACE=beta GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP"
check "AC18 el segundo arranque deja un solo módulo, el mismo pid" '[ "$(module_pids)" = "$MOD_PID" ]'
check "AC18 Pi ve otra vez la URL" '[ "$(pi_env GEKKO_REPORT_URL)" = "$RURL" ]'
check "AC18 /w/beta/ responde 200" '[ "$(http_code "${RURL}w/beta/")" = 200 ]'

# AC19: sin workspace o con GEKKO_REPORT=0 no hay URL, ni línea reportes, ni módulo
stop_modules
RP="$(free_port)"
launch_os GEKKO_WORKSPACE=none GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP"
check "AC19 none: Pi no ve GEKKO_REPORT_URL" 'ran && ! pi_has GEKKO_REPORT_URL'
check "AC19 none: el banner no tiene línea reportes" '! grep -Eq "^ +reportes" "$W/err"'
check "AC19 none: no se levantó ningún módulo" '! module_pids'
launch_os GEKKO_WORKSPACE=alpha GEKKO_REPORT=0 GEKKO_REPORT_PORT="$RP"
check "AC19 GEKKO_REPORT=0: Pi no ve GEKKO_REPORT_URL" 'ran && ! pi_has GEKKO_REPORT_URL'
check "AC19 GEKKO_REPORT=0: el banner no tiene línea reportes" '! grep -Eq "^ +reportes" "$W/err"'
check "AC19 GEKKO_REPORT=0: no se levantó ningún módulo" '! module_pids'

# AC20: puerto ocupado por otro programa / por un módulo de otra raíz -> aviso, Pi arranca sin URL
stop_modules
RP="$(free_port)"
python3 -I -m http.server "$RP" --bind 127.0.0.1 --directory "$W/panes" >/dev/null 2>&1 & FOREIGN_PID=$!
poll "[ \"\$(http_code http://127.0.0.1:$RP/)\" != 0 ]"
launch_os GEKKO_WORKSPACE=alpha GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP"
check "AC20 puerto ajeno: el lanzador sale 0 y Pi corrió" '[ "$RC" -eq 0 ] && ran'
check "AC20 puerto ajeno: el banner trae un aviso del módulo" 'grep -Eq "^ +aviso +.*(módulo|modulo)" "$W/err"'
check "AC20 puerto ajeno: Pi no ve GEKKO_REPORT_URL" '! pi_has GEKKO_REPORT_URL'
check "AC20 puerto ajeno: el banner no publica la URL" '! grep -qF "http://127.0.0.1:$RP/" "$W/err"'
kill "$FOREIGN_PID" 2>/dev/null; wait "$FOREIGN_PID" 2>/dev/null; FOREIGN_PID=""
RP="$(free_port)"
mkdir -m 700 -p "$other_root/.gekko-state"
(umask 077; printf '%s\n' 'synthetic-other-copy-private-profile' > "$other_root/.gekko-state/profile.fixture")
other_profile_inventory() {
  find "$other_root/.gekko-state" -type f -printf '%m %P\n' | sort
  find "$other_root/.gekko-state" -type f -print0 | sort -z | xargs -0 sha256sum
}
other_profile_before="$(other_profile_inventory)"
python3 "$REPO/.claude/tools/findings_web.py" serve --root "$other_root" --port "$RP" >/dev/null 2>&1 & FOREIGN_PID=$!
poll "[ \"\$(http_code http://127.0.0.1:$RP/)\" = 200 ]"
launch_os GEKKO_WORKSPACE=alpha GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP"
check "AC20 módulo de otra raíz: el lanzador sale 0 y Pi corrió" '[ "$RC" -eq 0 ] && ran'
check "AC20 módulo de otra raíz: el banner trae un aviso del módulo" 'grep -Eq "^ +aviso +.*(módulo|modulo)" "$W/err"'
check "AC20 módulo de otra raíz: Pi no ve GEKKO_REPORT_URL" '! pi_has GEKKO_REPORT_URL'
check "AC20 otra raíz conserva el servidor y el perfil privado" 'kill -0 "$FOREIGN_PID" && [ "$(http_code http://127.0.0.1:$RP/)" = 200 ] && [ "$(other_profile_inventory)" = "$other_profile_before" ]'
check "AC20 módulo de otra raíz: el banner no publica la URL" '! grep -qF "http://127.0.0.1:$RP/" "$W/err"'
kill "$FOREIGN_PID" 2>/dev/null; wait "$FOREIGN_PID" 2>/dev/null; FOREIGN_PID=""
stop_modules

# AC21: dos arranques simultáneos con workspaces distintos sobre el mismo puerto -> un solo módulo, cada ledger aislado
RP="$(free_port)"; RURL="http://127.0.0.1:$RP/"
for name in alpha beta; do
  python3 "$REPO/.claude/tools/findings.py" add --ledger "$(ws_dir $name)/findings.jsonl" --title "CANARY-${name}-9f3a" --severity low --target 192.0.2.1 >/dev/null 2>&1
done
reset_run
env GEKKO_WORKSPACE=alpha GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP" bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out.a" 2>"$W/err.a" & PA=$!
env GEKKO_WORKSPACE=beta GEKKO_REPORT=1 GEKKO_REPORT_PORT="$RP" bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out.b" 2>"$W/err.b" & PB=$!
wait "$PA" "$PB"
check "AC21 un solo módulo tras dos arranques simultáneos" '[ "$(module_pids | wc -l)" -eq 1 ]'
check "AC21 los dos banners traen el mismo puerto" 'grep -qF "${RURL}w/alpha/" "$W/err.a" && grep -qF "${RURL}w/beta/" "$W/err.b"'
check "AC21 /w/alpha/ y /w/beta/ responden 200" '[ "$(http_code "${RURL}w/alpha/")" = 200 ] && [ "$(http_code "${RURL}w/beta/")" = 200 ]'
check "AC21 alpha muestra su canario y no el de beta" 'b="$(http_body "${RURL}w/alpha/")"; grep -q "CANARY-alpha-9f3a" <<<"$b" && ! grep -q "CANARY-beta-9f3a" <<<"$b"'
check "AC21 beta muestra su canario y no el de alpha" 'b="$(http_body "${RURL}w/beta/")"; grep -q "CANARY-beta-9f3a" <<<"$b" && ! grep -q "CANARY-alpha-9f3a" <<<"$b"'
stop_modules

# URL heredada: nunca llega a Pi
launch_os GEKKO_WORKSPACE=alpha GEKKO_REPORT=0 GEKKO_REPORT_URL=http://127.0.0.1:1/
check "Heredada: con GEKKO_REPORT=0 Pi no ve la GEKKO_REPORT_URL del entorno" 'ran && ! pi_has GEKKO_REPORT_URL'
fi # reportes

if [ "$PART" = menu ]; then
docker_bins
printf "toolbox\n" > "$(ws_dir beta)/exec"
rm -f "$W/.gekko-state/last-workspace"   # los arranques con GEKKO_WORKSPACE de arriba también lo registran
# AC1 + AC5: menú, Pi no corre hasta elegir, Enter = último usado, el último se recuerda y se descarta si ya no existe
pane_start
pcheck "AC1 aparece el menú" "pane_has 'Workspaces:'"
check "AC1 Pi no arranca mientras no se elige" '! ran'
check "AC1 sin último usado no hay opción por defecto" '! pane_has "(último usado)"'
answer "Elige:" "beta" && answer "¿Mantener este scope?" ""
pcheck "AC1 tras elegir, Pi arranca con el workspace" '[ "$(pi_env GEKKO_WORKSPACE)" = beta ]'
pane_end
NO_COLOR=1 pane_start
pcheck "AC5 el último usado se recuerda entre arranques" "pane_has 'beta [Sin clasificar]  (último usado)'"
check "067 AC3: elegir con Enter no clasifica y NO_COLOR conserva las etiquetas en texto" '[ ! -e "$(ws_dir beta)/workspace-type" ] && tmux -S "$PSOCK" capture-pane -pe -t t | grep -Fq "beta [Sin clasificar]  (último usado)"'
answer "Elige [beta]:" "" && answer "¿Mantener este scope?" ""
pcheck "AC1 Enter sin escribir elige el último usado" '[ "$(pi_env GEKKO_WORKSPACE)" = beta ]'
pane_end
# spec 033 AC1: sin puntero, lo último en usarse va primero aunque otro (alpha) le gane alfabéticamente
rm -f "$W/.gekko-state/last-workspace"
pane_start
pcheck "033 AC1 tras usar beta, el siguiente menú lo lista primero" "pane_has '1) beta'"
pcheck "033 AC1 alpha, que ordena antes, ya no es la fila 1" "! pane_has '1) alpha'"
pane_end
rm -rf "$(ws_dir beta)"
pane_start
pcheck "AC5 un último usado borrado no se ofrece" "pane_has 'Elige:' && ! pane_has 'beta'"
pane_end

# AC6: sólo dirs con scope.txt; conteo de shells vivas desde un servidor propio en GEKKO_TMUX_DIR
mkdir -p "$W/engagements/sinscope"
tmux -S "$W/sockets/live" -f /dev/null new-session -d -s shell1 -c "$(ws_dir alpha)" "sleep 120"
tmux -S "$W/sockets/live" new-session -d -s shell2 -c "$(ws_dir alpha)" "sleep 120"
pane_start
pcheck "AC6 el menú muestra el conteo de shells vivas" "pane_has 'alpha'"
check "AC6 alpha: 2 shells vivas" "poll \"pane_cap | grep -E 'alpha.*2 shells vivas'\""
check "AC6 un directorio sin scope.txt no se lista" '! pane_has sinscope'
check "AC6 un workspace sin shells no muestra conteo" '! pane_cap | grep -E "many.*shells vivas"'
pane_end
tmux -S "$W/sockets/live" kill-server 2>/dev/null; rm -f "$W/sockets/live"

# DNS sigue pidiendo confirmación en el reemplazo de un workspace activo.
for dns in resuelto rechazado; do
  ws_new "$dns" 192.0.2.50
  pane_start
  answer "Elige" "$dns" && answer "¿Mantener este scope?" "r" && answer "Objetivos" "localhost"
  pcheck "DNS $dns muestra IP" "pane_has 'localhost → 127.0.0.1'"
  check "DNS $dns no escribe antes de confirmar" '! grep -q "^127.0.0.1" "$(ws_dir "$dns")/scope.txt"'
  [ "$dns" = resuelto ] && confirm=s || confirm=n
  answer "add?" "$confirm"
  pcheck "DNS $dns arranca Pi" 'ran'
  if [ "$confirm" = s ]; then
    check "DNS confirmar escribe IP" 'grep -q "^127.0.0.1" "$(ws_dir "$dns")/scope.txt"'
  else
    check "DNS rechazar no escribe IP" '! grep -q "^127.0.0.1" "$(ws_dir "$dns")/scope.txt"'
  fi
  pane_end
done

# Spec 090 T3/T4: dos campos, reentrada protegida y recuperación.
ws_cli() { node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" "$@"; }
decision090() { printf '%s/.gekko-state/onboarding/%s\n' "$W" "$1"; }
pending_pi090() {
  ran && [ "$(pi_env GEKKO_EXEC)" = pending ] && ! pi_has GEKKO_TOOLBOX && ! pi_has GEKKO_OVPN &&
    grep -Fxq -- --no-extensions "$RUN/argv.txt" && ! grep -Fq gekko-coord.ts "$RUN/argv.txt" &&
    [ "$(cat "$W/rc")" = 0 ]
}
P090="$(ws_dir alta090)"
D090="$(decision090 alta090)"
mkdir -p "$(ws_dir previo)"
printf 'mis notas, no tocar\n' > "$(ws_dir previo)/notes.md"
SHA090="$(sha256sum "$(ws_dir previo)/notes.md")"
pane_start
answer "Elige" "n" && answer "Nombre:" "previo"
pcheck "090 T3 detecta nombre ocupado" "pane_has \"'previo' ya existe\""
answer "Nombre:" "alta090" && answer "Elige [1/2]" "2"
pcheck "090 T3 CLIENT arranca pendiente con dos campos" 'pending_pi090'
check "090 T3 aviso privado único, sin preguntas sobre configuración" '[ "$(pane_cap | grep -Fc "Datos de cliente.")" = 1 ] && ! pane_cap | grep -Eq "Objetivos \(|¿Dónde nacen|¿Salida de red"'
check "090 T3 la colisión conserva notas y no completa el directorio" '[ "$(sha256sum "$(ws_dir previo)/notes.md")" = "$SHA090" ] && [ ! -e "$(ws_dir previo)/scope.txt" ] && [ ! -e "$(decision090 previo)" ]'
check "090 T3 publica alcance vacío, marca y decisión pendiente sin exec" '[ -f "$P090/AUTHORIZATION.md" ] && [ -z "$(ws_cli scope alta090)" ] && grep -Eq "^[0-9a-f]{32}$" "$P090/.gekko-onboarding" && grep -q "^pending " "$D090" && [ ! -e "$P090/exec" ]'
pane_end
ws_new previo 192.0.2.50
check "CLI new completa el directorio previo sin pisar las notas" '[ "$(sha256sum "$(ws_dir previo)/notes.md")" = "$SHA090" ] && grep -qx "192.0.2.50" "$(ws_dir previo)/scope.txt" && [ -f "$(ws_dir previo)/AUTHORIZATION.md" ] && [ -f "$(ws_dir previo)/loot/creds.md" ] && [ -d "$(ws_dir previo)/scripts" ] && [ -d "$(ws_dir previo)/canaries" ]'

pane_start
answer "Elige" "n" && answer "Nombre:" "cancel090"
pcheck "090 T3 llega a pedir tipo antes de cancelar" "pane_has 'Elige [1/2]'"
pane_keys C-d
pcheck "090 T3 cancelar no publica ni arranca Pi" '[ -s "$W/rc" ] && [ "$(cat "$W/rc")" != 0 ] && ! ran && [ ! -e "$(ws_dir cancel090)" ] && [ ! -e "$(decision090 cancel090)" ]'
pane_end

pane_start
answer "Elige" "n" && answer "Nombre:" "race090"
pcheck "090 T3 permite probar una colisión después de preguntar el tipo" "pane_has 'Elige [1/2]'"
ws_new race090 192.0.2.90
cp "$(ws_dir race090)/scope.txt" "$W/race090.before"
answer "Elige [1/2]" "1"
pcheck "090 T3 vuelve a pedir nombre tras la colisión concurrente" "pane_has \"'race090' ya existe\""
check "090 T3 conserva el workspace CLI ganador" 'cmp "$W/race090.before" "$(ws_dir race090)/scope.txt" && [ ! -e "$(decision090 race090)" ] && [ ! -e "$(ws_dir race090)/.gekko-onboarding" ] && ! ran'
answer "Nombre:" "ctf090" && answer "Elige [1/2]" "1"
pcheck "090 T3 CTF arranca pendiente con dos campos" 'pending_pi090 && [ "$(pi_env GEKKO_WORKSPACE)" = ctf090 ]'
check "RPT-114 pendiente con GEKKO_REPORT=0: no se pide Reportes tras el alta" 'ran && ! pi_has GEKKO_REPORT_AFTER_SETUP'
pane_end

: > "$W/docker-calls"
GEKKO_EXEC=toolbox GEKKO_OVPN="$W/no-usar.ovpn" GEKKO_ALLOW_SUBAGENTS=1 GEKKO_REPORT=1 pane_start
answer "Elige" "alta090"
pcheck "090 T4 reentrada por menú sigue pendiente" 'pending_pi090 && [ "$(pi_env GEKKO_WORKSPACE)" = alta090 ] && ! pi_has GEKKO_ALLOW_SUBAGENTS'
check "RPT-114 pendiente con Reportes: queda pedido para después del alta y no se levanta aún" '[ "$(pi_env GEKKO_REPORT_AFTER_SETUP)" = 1 ] && [ "$(pi_env GEKKO_REPORT)" = 0 ] && ! pi_has GEKKO_REPORT_URL'
check "090 T4 reentrada evita el editor y Docker/VPN" '! pane_has "¿Mantener este scope?" && ! grep -Eq "^(run|start|exec) " "$W/docker-calls"'
pane_end
GEKKO_WORKSPACE=alta090 pane_start -- probe
pcheck "090 T4 rechaza argumentos iniciales antes de Pi" '[ -s "$W/rc" ] && [ "$(cat "$W/rc")" != 0 ] && pane_has "sin argumentos adicionales de Pi" && ! ran'
pane_end
launch_plain GEKKO_WORKSPACE=alta090 GEKKO_EXEC=toolbox
check "090 T4 sin TTY o con toolbox directo no hay ejecución" '[ "$RC" != 0 ] && ! ran && ! ws_cli toolbox alta090 && ! grep -Eq "^(run|start|exec) " "$W/docker-calls"'

C090="$(ws_dir copy090)"
cp -a "$P090" "$C090"
sed 's/^pending /active /' "$D090" > "$(decision090 copy090)"
printf 'toolbox\n' > "$C090/exec"
launch_plain GEKKO_WORKSPACE=copy090
check "090 T4 rechaza decisión activa copiada" '[ "$RC" != 0 ] && ! ran && grep -q "no corresponde" "$W/err"'
rm -- "$(decision090 copy090)"
GEKKO_WORKSPACE=copy090 pane_start
pcheck "090 T4 copia sin decisión sigue pendiente aun con exec" 'pending_pi090 && [ "$(pi_env GEKKO_WORKSPACE)" = copy090 ]'
pane_end
printf 'inválida\n' > "$C090/.gekko-onboarding"
launch_plain GEKKO_WORKSPACE=copy090
check "090 T4 una marca corrupta impide arrancar" '[ "$RC" != 0 ] && ! ran && grep -q "Identidad del alta inválida" "$W/err"'
rm -- "$C090/.gekko-onboarding"
ln -s "$P090/.gekko-onboarding" "$C090/.gekko-onboarding"
launch_plain GEKKO_WORKSPACE=copy090
check "090 T4 una marca enlazada impide arrancar" '[ "$RC" != 0 ] && ! ran'

# Estado de una activación interrumpida después de guardar scope y exec.
sed -i 's/^pending /applying /' "$D090"
printf '192.0.2.92\n' >> "$P090/scope.txt"
printf 'toolbox\n' > "$P090/exec"
GEKKO_WORKSPACE=alta090 pane_start
pcheck "090 T4 guardado interrumpido reabre restringido" 'pending_pi090 && grep -q "^applying " "$D090"'
check "090 T4 conserva el borrador sin arrancar recursos" 'grep -qx "192.0.2.92" "$P090/scope.txt" && ! grep -Eq "^(run|start|exec) " "$W/docker-calls"'
pane_end
cp "$D090" "$W/applying090"
printf 'active truncada\n' > "$D090"
launch_plain GEKKO_WORKSPACE=alta090
check "090 T4 decisión truncada bloquea" '[ "$RC" != 0 ] && ! ran && grep -q "no corresponde" "$W/err"'
cp "$W/applying090" "$D090"
rm -- "$P090/.gekko-onboarding"
launch_plain GEKKO_WORKSPACE=alta090
check "090 T4 decisión sin marca no degrada a legado" '[ "$RC" != 0 ] && ! ran && grep -q "Identidad del alta inválida" "$W/err"'
ws_new legacy090
launch_plain GEKKO_WORKSPACE=legacy090
check "090/097 T4 legacy sin exec usa Toolbox por defecto y avisa el upgrade" '[ "$RC" = 0 ] && ran && [ "$(pi_env GEKKO_EXEC)" = toolbox ] && grep -qx toolbox "$(ws_dir legacy090)/exec" && [ -z "$(ws_cli scope legacy090)" ] && grep -q "has no exec file; Lite now defaults it to Toolbox" "$W/err"'
ws_new legacy-no-image
launch_plain GEKKO_WORKSPACE=legacy-no-image TBX_IMAGE_MISSING=1
check "Lite upgrade: sin imagen avisa y no materializa exec" '[ "$RC" != 0 ] && ! ran && grep -q "has no exec file; Lite now defaults it to Toolbox" "$W/err" && grep -q "make -C toolbox build" "$W/err" && [ ! -e "$(ws_dir legacy-no-image)/exec" ]'

# 067: leer y asignar metadatos en el selector, sin abrir sesiones.
type_saved() {
  local file="$(ws_dir "$1")/workspace-type"
  [[ "$(stat -c %a "$file")" == 600 && "$(wc -l <"$file")" == 1 ]] &&
    grep -Eq "^$2 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$" "$file"
}
check "067 AC4: CLIENT y CTF se guardan con fecha UTC y modo privado" 'type_saved alta090 CLIENT && type_saved ctf090 CTF'
pick_type() {
  printf '%s\n' "$@" | node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" pick >"$W/picked" 2>"$W/menu" &&
    [ "$(cat "$W/picked")" = "$1" ]
}
ws_new ctf67
D67="$(ws_dir ctf67)"
printf 'FICHA-PRIVADA-067\n' >"$D67/AUTHORIZATION.md"
printf 'documento de muestra\n' >"$D67/ejemplo.txt"
(cd "$D67" && find . -type f -exec sha256sum {} +) >"$W/antes67"
check "067 AC3: nombre y ficha no clasifican, t asigna sin tocar documentos" 'pick_type ctf67 t 2 "" && grep -Fq "ctf67 [Sin clasificar]" "$W/menu" && grep -Fq "ctf67 [CLIENT]" "$W/menu" && (cd "$D67" && sha256sum -c "$W/antes67")'
cp -a "$D67" "$(ws_dir copia67)"
check "067 AC4: la copia conserva CLIENT, avisa una vez y no expone la ficha" 'pick_type copia67 "" && grep -Fq "copia67 [CLIENT]" "$W/menu" && [ "$(grep -Fc "Datos de cliente." "$W/menu")" = 1 ] && ! grep -Eq "FICHA-PRIVADA-067|t = asignar tipo|Elige \\[1/2\\]" "$W/menu"'
ws_new roto67
F67="$(ws_dir roto67)/workspace-type"
printf 'CLIENT FECHA-INVALIDA-067\n' >"$F67"
cp "$F67" "$W/tipo-antes"
check "067 AC3: conflicto con archivo inválido no lo sobrescribe ni muestra su contenido" 'pick_type roto67 t 2 "" && grep -Fq "No se pudo guardar el tipo" "$W/menu" && ! grep -Eq "FECHA-INVALIDA-067|Datos de cliente\." "$W/menu" && cmp "$F67" "$W/tipo-antes"'
printf 'CLIENT %080d\n' 0 >"$F67"
check "067 AC3: archivo excesivo queda sin clasificar" 'pick_type roto67 "" && grep -Fq "roto67 [Sin clasificar]" "$W/menu"'
rm "$F67"
ln -s "$D67/workspace-type" "$F67"
check "067 AC3: un enlace no presta la categoría ni acepta escrituras" 'pick_type roto67 t 1 "" && grep -Fq "roto67 [Sin clasificar]" "$W/menu" && grep -Fq "No se pudo guardar el tipo" "$W/menu" && [ -L "$F67" ] && cmp "$F67" "$(ws_dir copia67)/workspace-type"'

# AC11: reemplazar scope deja lo viejo como comentario fechado y no toca otros archivos
ws_new reemplazo --exec toolbox 192.0.2.60
R="$(ws_dir reemplazo)"
others() { (cd "$R" && find . -type f ! -name scope.txt ! -path './.pi-sessions/*' -exec sha256sum {} + | sort); }
OTHERS_BEFORE="$(others)"
pane_start
answer "Elige" "reemplazo" && answer "¿Mantener este scope?" "r" && answer "Objetivos" "192.0.2.61"
pcheck "AC11 Pi arranca tras reemplazar" 'ran'
check "AC11 la entrada vieja queda como comentario fechado" 'grep -Eq "^# \(reemplazado [0-9-]+\) 192.0.2.60" "$R/scope.txt"'
check "AC11 la entrada nueva es una entrada viva" 'grep -q "^192.0.2.61" "$R/scope.txt"'
check "AC11 la entrada vieja ya no es una entrada viva" '! grep -q "^192.0.2.60" "$R/scope.txt"'
check "AC11 ningún otro archivo cambia" '[ "$(others)" = "$OTHERS_BEFORE" ]'
pane_end

# T5: el selector no aplica un reemplazo sobre el cambio de otro escritor.
ws_new stale090 192.0.2.93
stale_scope="$(ws_dir stale090)/scope.txt"
pane_start
answer "Elige" "stale090" && answer "¿Mantener este scope?" "r"
pcheck "090 T5 el selector espera la edición tras leer el alcance" "pane_has 'Objetivos'"
printf '192.0.2.94  # cambio concurrente\n' >> "$stale_scope"
cp "$stale_scope" "$W/stale090.after"
answer "Objetivos" "192.0.2.95"
pcheck "090 T5 revisión obsoleta rechazada antes de Pi" '[ -s "$W/rc" ] && [ "$(cat "$W/rc")" != 0 ] && pane_has "The configuration changed" && ! ran'
check "090 T5 conserva el cambio ajeno byte a byte" 'cmp "$stale_scope" "$W/stale090.after"'
pane_end

# spec 033 AC6-AC9: scope por editor (EDITOR falso; lo que se guarda pasa por el mismo validador que la línea de objetivos)
printf '#!/bin/sh\nprintf "%%s\\n" "192.0.2.81 web" "192.0.2.82/30" >> "$1"\n' > "$W/ed-two"
printf '#!/bin/sh\nprintf "%%s\\n" "192.0.2.71" >> "$1"\n' > "$W/ed-one"
chmod +x "$W/ed-two" "$W/ed-one"
no_drafts() { ! ls -d "$W/.gekko-state/"scope-draft-* >/dev/null 2>&1; }
ws_new editnuevo
EDITOR="$W/ed-two" pane_start
answer "Elige" "editnuevo" && answer "¿Mantener este scope?" "e"
pcheck "033 AC6 editor con alcance vacío: Pi arranca con ese workspace" '[ "$(pi_env GEKKO_WORKSPACE)" = editnuevo ]'
check "033 AC6 scope.txt tiene exactamente las dos entradas del editor" '[ "$(grep -vc "^#" "$(ws_dir editnuevo)/scope.txt")" = 2 ]'
check "033 AC6 la etiqueta del borrador se escribió" 'grep -q "^192.0.2.81  # web" "$(ws_dir editnuevo)/scope.txt" && grep -q "^192.0.2.82/30" "$(ws_dir editnuevo)/scope.txt"'
check "033 AC9 no queda borrador tras editar alcance vacío" 'no_drafts'
pane_end
ws_new editviejo 192.0.2.70
V="$(ws_dir editviejo)/scope.txt"
EDITOR="$W/ed-one" pane_start
answer "Elige" "editviejo" && answer "¿Mantener este scope?" "e"
pcheck "033 AC7 editar un scope existente: Pi arranca" '[ "$(pi_env GEKKO_WORKSPACE)" = editviejo ]'
check "033 AC7 la entrada vieja sigue viva, una sola vez y sin comentar" '[ "$(grep -c "^192.0.2.70$" "$V")" = 1 ] && ! grep -q "reemplazado" "$V"'
check "033 AC7 la entrada nueva está" 'grep -q "^192.0.2.71$" "$V"'
check "033 AC9 no queda borrador tras editar" 'no_drafts'
pane_end
SHA_BEFORE="$(sha256sum "$V")"
EDITOR=true pane_start
answer "Elige" "editviejo" && answer "¿Mantener este scope?" "e"
pcheck "033 AC8 editor sin cambios: avisa" "pane_has 'sin cambios.'"
pcheck "033 AC8 editor sin cambios: Pi arranca" '[ "$(pi_env GEKKO_WORKSPACE)" = editviejo ]'
check "033 AC8 scope.txt queda byte a byte igual" '[ "$(sha256sum "$V")" = "$SHA_BEFORE" ]'
check "033 AC9 no queda borrador tras 'sin cambios'" 'no_drafts'
pane_end
EDITOR=false pane_start
answer "Elige" "editviejo" && answer "¿Mantener este scope?" "e"
pcheck "033 AC8 editor que sale 1: avisa" "pane_has 'el editor no se pudo abrir o salió con error'"
pane_keys Enter
pcheck "033 AC8 editor que sale 1: se vuelve a preguntar y Enter entra" '[ "$(pi_env GEKKO_WORKSPACE)" = editviejo ]'
check "033 AC8 editor que sale 1: scope.txt idéntico" '[ "$(sha256sum "$V")" = "$SHA_BEFORE" ]'
check "033 AC9 no queda borrador tras un editor que falla" 'no_drafts'
pane_end
if type -P vi >/dev/null; then
  ws_new editvi
  EDITOR="vi -u NONE" pane_start
  answer "Elige" "editvi" && answer "¿Mantener este scope?" "e"
  pcheck "033 AC6 vi real: el editor se abre sobre el borrador" "pane_has 'scope.txt'"
  sleep 0.5
  pane_keys -l "o10.0.0.0/24 red"; pane_keys Escape; pane_keys -l ":wq"; pane_keys Enter
  pcheck "033 AC6 vi real: la entrada llega a scope.txt" 'grep -q "^10.0.0.0/24  # red" "$(ws_dir editvi)/scope.txt"'
  check "033 AC9 no queda borrador tras vi" 'no_drafts'
  pane_end
fi

# AC13: un servidor tmux cuyo entorno ya trae otro workspace/scope no contamina este arranque
PS=$((PS+1)); PSOCK="$W/panes/p$PS"; reset_run
ws_new beta2 203.0.113.99
env GEKKO_WORKSPACE=alpha GEKKO_SCOPE=/old/scope.txt tmux -S "$PSOCK" -f /dev/null new-session -d -s seed "sleep 60"
tmux -S "$PSOCK" new-window -n w -t seed "GEKKO_WORKSPACE=beta2 bash '$LAUNCH'; sleep 60"
pcheck "AC13 Pi ve el workspace elegido, no el del servidor" '[ "$(pi_env GEKKO_WORKSPACE)" = beta2 ]'
check "AC13 Pi ve el scope del workspace elegido" '[ "$(pi_env GEKKO_SCOPE)" = "$(ws_dir beta2)/scope.txt" ]'
check "AC13 el scope viejo del servidor se avisa como pisado" 'poll "tmux -S \"$PSOCK\" capture-pane -p -t seed:w | grep -q \"GEKKO_SCOPE.*pisado\""'
tmux -S "$PSOCK" kill-server 2>/dev/null

# --- REQ-WS-009: el estado del panel es de UN lanzamiento. Dos Pi vivos sobre el mismo workspace no comparten
# archivo, y lo que dejó un lanzamiento muerto se borra al lanzar (lo de uno vivo no se toca). ---
touch "$W/hold"
reset_run; env GEKKO_WORKSPACE=alpha bash "$LAUNCH" --dangerously-skip-containment </dev/null >/dev/null 2>&1 & L1=$!
poll ran; P1="$(pi_env GEKKO_PANEL_STATE)"
DEAD="$W/.gekko-state/panel.alpha.999999999.json"; : > "$DEAD"; : > "$DEAD.alive"   # pid imposible: nunca vivo
case "$P1" in */.gekko-state/panel.alpha.*.json) : > "$P1" ;; esac                      # estado del lanzamiento vivo
reset_run; env GEKKO_WORKSPACE=alpha bash "$LAUNCH" --dangerously-skip-containment </dev/null >/dev/null 2>&1 & L2=$!
poll ran; P2="$(pi_env GEKKO_PANEL_STATE)"
check "REQ-WS-009 el archivo de panel lleva el workspace y es propio del lanzamiento" 'case "$P1" in */.gekko-state/panel.alpha.*.json) true ;; *) false ;; esac'
check "REQ-WS-009 dos Pi vivos sobre el mismo workspace publican en archivos distintos" '[ -n "$P1" ] && [ -n "$P2" ] && [ "$P1" != "$P2" ]'
check "REQ-WS-009 lo de un lanzamiento muerto se borra al lanzar" '[ ! -e "$DEAD" ] && [ ! -e "$DEAD.alive" ]'
check "REQ-WS-009 el estado de un lanzamiento vivo no se toca" 'case "$P1" in */.gekko-state/panel.alpha.*.json) [ -e "$P1" ] ;; *) false ;; esac'
rm -f "$W/hold" "$DEAD" "$DEAD.alive"; wait "$L1" "$L2" 2>/dev/null
case "$P1" in */.gekko-state/panel.alpha.*.json) rm -f "$P1" ;; esac
fi # menu

if [ "$PART" = espejo ]; then
docker_bins
printf "toolbox\n" > "$(ws_dir alpha)/exec"
printf "toolbox\n" > "$(ws_dir many)/exec"
# --- Espejo de shells (spec 011): el lanzador DENTRO de tmux espera a Pi, marca su sesión, instala los atajos
# sin prefijo y al salir barre ventanas espejo muertas y devuelve todo. Servidores propios en $W/panes. ---
ks() { tmux -S "$KS" "$@"; }
kn() { tmux -S "$KN" "$@"; }
win_of() { ks display-message -p -t "$1" '#{window_id}'; }                      # ventana activa de una sesión
client_of() { ks list-clients -t "$1" -F '#{client_name}' | head -1; }
mark_is_launcher() { [[ "$1" =~ ^[0-9]+$ ]] && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q 'pi-hitl\.sh'; }   # la marca es el pid de un lanzador vivo
press() { ks send-keys -K -c "$(client_of "$1")" "$2"; sleep 0.3; }            # tecla por la tabla root de un cliente real
reset_run; rm -f "$W/rc"; touch "$W/hold"
tmux -S "$KS" -f /dev/null new-session -d -s main -x 200 -y 50 "sleep 120"
ks new-session -d -s other -x 100 -y 30 "cat -v"
ks new-window -d -t other "sleep 120"
ks bind-key -n F2 display-message prev
KEYS_BEFORE="$(ks list-keys -T root)"
DEAD_WIN="$(ks new-window -d -P -F '#{window_id}' -t main "sleep 120")"; ks set-option -w -t "$DEAD_WIN" @gekko_mirror 999999999
LIVE_WIN="$(ks new-window -d -P -F '#{window_id}' -t main "sleep 120")"; ks set-option -w -t "$LIVE_WIN" @gekko_mirror "$$"
kn -f /dev/null new-session -d -s c1 -x 100 -y 30 "env TMUX= tmux -S '$KS' attach -t main"
kn new-session -d -s c2 -x 100 -y 30 "env TMUX= tmux -S '$KS' attach -t other"
ks new-window -t main -n w "GEKKO_WORKSPACE=alpha bash '$LAUNCH'; echo \$? > '$W/rc'; sleep 60"
pcheck "AC9 la sesión del lanzador queda marcada @gekko_pi mientras corre Pi" 'ran && mark_is_launcher "$(ks show-options -qv -t main @gekko_pi)" && [ -n "$(client_of main)" ] && [ -n "$(client_of other)" ]'
LAUNCH_WIN="$(win_of main)"
press main S-Right; AWAY1="$(win_of main)"
check "AC9 Shift+→ en la sesión marcada cambia de ventana" '[ "$AWAY1" != "$LAUNCH_WIN" ]'
press main S-Left
check "AC9 Shift+← en la sesión marcada vuelve a la ventana de Pi" '[ "$AWAY1" != "$LAUNCH_WIN" ] && [ "$(win_of main)" = "$LAUNCH_WIN" ]'
press main F3
check "AC9 F3 queda disponible para Pi sin cambiar de ventana" '[ "$(win_of main)" = "$LAUNCH_WIN" ] && ! ks list-keys -T root F3 | grep -q "@gekko_pi"'
press main F2
check "AC9 F2 conserva el binding anterior del operador sin cambiar de ventana" '[ "$(win_of main)" = "$LAUNCH_WIN" ] && ks list-keys -T root F2 | grep -qF "display-message prev"'
OTHER_WIN="$(win_of other)"
press other S-Right
check "AC9 en una sesión sin marcar la tecla NO cambia de ventana" '[ "$(win_of other)" = "$OTHER_WIN" ]'
check "AC9 en una sesión sin marcar la tecla llega intacta a la aplicación" 'poll "ks capture-pane -p -t other | grep -qF \"^[[1;2C\""'
press other F2
check "AC9 el binding previo del operador sigue como rama else (F2 sin marcar no cambia de ventana)" '[ "$(win_of other)" = "$OTHER_WIN" ] && ks list-keys -T root F2 | grep -qF "display-message prev"'
rm -f "$W/hold"
pcheck "AC9 al salir Pi el lanzador termina" '[ -f "$W/rc" ]'
check "AC9 el lanzador sale con el código de Pi (0)" '[ "$(cat "$W/rc")" = 0 ]'
check "AC9 al salir, list-keys -T root queda byte a byte como antes" '[ "$(ks list-keys -T root)" = "$KEYS_BEFORE" ]'
check "AC9 al salir la sesión ya no tiene @gekko_pi" '[ -z "$(ks show-options -qv -t main @gekko_pi)" ]'
check "AC6 al salir Pi se barre la ventana espejo de un pid muerto" '! ks list-windows -t main -F "#{window_id}" | grep -qxF "$DEAD_WIN"'
check "AC6 al salir Pi la ventana espejo de un pid vivo sigue abierta" 'ks list-windows -t main -F "#{window_id}" | grep -qxF "$LIVE_WIN"'
ks kill-server 2>/dev/null; kn kill-server 2>/dev/null

# REQ-TUI-025: un lanzador muerto con SIGKILL deja su marca; el siguiente en salir debe limpiarla y devolver los atajos.
# Tres lanzadores en un servidor propio: la sesión a (SIGKILL), b (salida normal) y c (salida normal, última).
KT="$W/panes/kt"; ws_new beta2 203.0.113.99
kt() { tmux -S "$KT" "$@"; }
launcher_session() { # launcher_session <sesión> <workspace>: lanza en segundo plano y anota su pid y su fin
  kt new-session -d -s "$1" -x 100 -y 30 "GEKKO_WORKSPACE=$2 bash '$LAUNCH' </dev/null & echo \$! > '$W/pid.$1'; wait \$!; touch '$W/done.$1'; sleep 60"
}
rm -f "$W/hold" "$W"/pid.* "$W"/done.*; touch "$W/hold.alpha" "$W/hold.many"
tmux -S "$KT" -f /dev/null new-session -d -s seed -x 100 -y 30 "sleep 120"
kt bind-key -n F2 display-message prev
KEYS_T="$(kt list-keys -T root)"
launcher_session a alpha; launcher_session b many
pcheck "TUI-025 cada sesión queda marcada con el pid de su lanzador" '[ "$(kt show-options -qv -t a @gekko_pi)" = "$(cat "$W/pid.a" 2>/dev/null)" ] && [ "$(kt show-options -qv -t b @gekko_pi)" = "$(cat "$W/pid.b" 2>/dev/null)" ] && mark_is_launcher "$(cat "$W/pid.a")" && [ "$(kt list-keys -T root)" != "$KEYS_T" ]'
rm -f "$W/hold.many"
pcheck "TUI-025 b sale normalmente" '[ -f "$W/done.b" ]'
check "TUI-025 con a vivo los atajos siguen instalados y a sigue marcada" '[ "$(kt list-keys -T root)" != "$KEYS_T" ] && [ -n "$(kt show-options -qv -t a @gekko_pi)" ] && [ -z "$(kt show-options -qv -t b @gekko_pi)" ]'
PID_A="$(cat "$W/pid.a")"; kill -9 "$PID_A"; rm -f "$W/hold.alpha"
check "TUI-025 a murió por SIGKILL y su sesión conserva la marca" '! kill -0 "$PID_A" 2>/dev/null && [ "$(kt show-options -qv -t a @gekko_pi)" = "$PID_A" ]'
launcher_session c beta2
pcheck "TUI-025 c sale normalmente" '[ -f "$W/done.c" ]'
pcheck "TUI-025 tras salir c, list-keys -T root queda byte a byte como antes" '[ "$(kt list-keys -T root)" = "$KEYS_T" ]'
check "TUI-025 la marca huérfana de a se limpió" '[ -z "$(kt show-options -qv -t a @gekko_pi)" ]'
kt kill-server 2>/dev/null; rm -f "$W/hold.alpha" "$W/hold.many" "$W"/pid.* "$W"/done.*

# T13: el lanzador limpia también cuando lo cierran de golpe (sesión tmux cerrada = SIGHUP al grupo, SIGHUP o SIGTERM
# directos). Servidor propio con otra sesión para que sobreviva; el pi falso se sostiene y se suelta después.
KG="$W/panes/kg"
kg() { tmux -S "$KG" "$@"; }
signal_case() { # signal_case <nombre> <kill-session|HUP|TERM> <rc esperado o vacío>
  local n="$1" action="$2" want="$3" pid
  rm -f "$W/hold" "$W"/pid.* "$W"/rc.*; touch "$W/hold.alpha"
  tmux -S "$KG" -f /dev/null new-session -d -s seed -x 100 -y 30 "sleep 120"
  kg bind-key -n F2 display-message prev
  local keys_before; keys_before="$(kg list-keys -T root)"
  kg new-session -d -s s -x 100 -y 30 "GEKKO_WORKSPACE=alpha bash '$LAUNCH' </dev/null & echo \$! > '$W/pid.s'; wait \$!; echo \$? > '$W/rc.s'; sleep 60"
  pcheck "T13 $n: el lanzador marca su sesión e instala los atajos" '[ "$(kg show-options -qv -t s @gekko_pi)" = "$(cat "$W/pid.s" 2>/dev/null)" ] && [ "$(kg list-keys -T root)" != "$keys_before" ]'
  pid="$(cat "$W/pid.s")"
  case "$action" in
    kill-session) kg kill-session -t s ;;
    *) kill -"$action" "$pid" ;;
  esac
  rm -f "$W/hold.alpha"
  pcheck "T13 $n: el lanzador termina" '! kill -0 "$pid" 2>/dev/null'
  pcheck "T13 $n: list-keys -T root queda byte a byte como antes" '[ "$(kg list-keys -T root)" = "$keys_before" ]'
  check "T13 $n: ninguna sesión conserva @gekko_pi" '! kg list-sessions -F "#{@gekko_pi}" | grep -q .'
  [ -z "$want" ] || check "T13 $n: sale con el código convencional $want" '[ "$(cat "$W/rc.s" 2>/dev/null)" = "$want" ]'
  kg kill-server 2>/dev/null; rm -f "$W"/pid.* "$W"/rc.*
}
signal_case "cierre de la sesión tmux" kill-session ""
signal_case "SIGTERM" TERM 143
signal_case "SIGHUP" HUP 129

# el código de Pi se propaga también dentro de tmux (antes `exec`, ahora hijo + espera)
rm -f "$W/rc"; echo 7 > "$W/pi-rc"
tmux -S "$KC" -f /dev/null new-session -d -s t -x 200 -y 50 "GEKKO_WORKSPACE=alpha bash '$LAUNCH'; echo \$? > '$W/rc'; sleep 60"
pcheck "Regresión: dentro de tmux el lanzador propaga el código de salida de Pi" '[ "$(cat "$W/rc" 2>/dev/null)" = 7 ]'
tmux -S "$KC" kill-server 2>/dev/null; rm -f "$W/pi-rc"

# Relanzamiento en tmux: lanzador FUERA de tmux con TTY (pty) -> el pi falso recibe el workspace y el
# servidor tmux (nacido del relanzamiento) NO lo guarda en su entorno global.
reset_run; touch "$W/hold"
GEKKO_PYTHON="$W/selected-python" GEKKO_PG_ADMIN_PASSWORD=synthetic-secret GEKKO_WORKSPACE=alpha GEKKO_SIDEBAR=1 GEKKO_MOUSE=0 GEKKO_TMUX_THEME=0 python3 -I - "$LAUNCH" <<'PY' >/dev/null 2>&1 &
import fcntl, os, pty, select, struct, sys, termios, time
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm"
    os.execvp("bash", ["bash", sys.argv[1]])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
end = time.time() + 40
while time.time() < end:
    ready, _, _ = select.select([fd], [], [], 0.5)
    if ready:
        try:
            if not os.read(fd, 65536):
                break
        except OSError:
            break
try:
    os.kill(pid, 9)
except ProcessLookupError:
    pass
PY
PTY_PID=$!
pcheck "Relanzamiento: el pi falso corre dentro de tmux con el workspace elegido" '[ "$(pi_env GEKKO_WORKSPACE)" = alpha ]'
check "Relanzamiento: el scope es el del workspace" '[ "$(pi_env GEKKO_SCOPE)" = "$(ws_dir alpha)/scope.txt" ]'
check "Relanzamiento: ocurrió dentro de tmux (TMUX presente)" 'pi_has TMUX'
check "093 tmux conserva el intérprete elegido y excluye la clave administrativa" '[ "$(pi_env GEKKO_PYTHON)" = "$W/selected-python" ] && ! pi_has GEKKO_PG_ADMIN_PASSWORD && ! tmux show-environment -g | grep -q "^GEKKO_PG_ADMIN_PASSWORD="'
check "Relanzamiento: el entorno GLOBAL del servidor tmux no contiene GEKKO_WORKSPACE" 'tmux show-environment -g >/dev/null 2>&1 && ! tmux show-environment -g | grep -q "^GEKKO_WORKSPACE"'
# REQ-WS-009: el rail lee el archivo que publica SU Pi, también cuando lo reabre el hook de redimensionado
# (el hook corre desde el servidor tmux, que no hereda el entorno de Pi).
PSTATE="$(pi_env GEKKO_PANEL_STATE)"
rail() { tmux list-panes -a -F "#{@gekko_sidebar} #{$1}" 2>/dev/null | sed -n 's/^1 //p' | head -1; }
pcheck "REQ-WS-009 el rail lee el mismo archivo que publica su Pi" '[ -n "$PSTATE" ] && rail pane_start_command | grep -qF "$PSTATE"'
RWIN="$(rail window_id)"
tmux kill-pane -t "$(rail pane_id)" 2>/dev/null
tmux resize-window -t "$RWIN" -x 180 -y 50 2>/dev/null
pcheck "REQ-WS-009 el rail reabierto por el redimensionado sigue leyendo ese archivo" '[ -n "$PSTATE" ] && rail pane_start_command | grep -qF "$PSTATE"'
rm -f "$W/hold"
wait "$PTY_PID" 2>/dev/null
fi # espejo

if [ "$PART" = toolbox ]; then
# Spec 013: launcher wiring with local Docker/ACL doubles.
docker_double
TBX_STATE=stopped node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" new clash 192.0.2.30 >/dev/null 2>"$W/err"; RC=$?
check "TBX-013 CLI new: con gekko-tb-<nombre> existente sale ≠ 0, no crea el workspace y dice cómo borrarlo" '[ "$RC" -ne 0 ] && [ ! -e "$(ws_dir clash)" ] && grep -q "docker rm -f gekko-tb-clash" "$W/err"'
TBX_STATE=stopped pane_start
answer "Elige" "n" && answer "Nombre:" "clash-menu090"
pcheck "090 T3 detecta contenedor del mismo nombre antes del tipo" 'pane_has "gekko-tb-clash-menu090" && ! pane_has "Elige [1/2]"'
check "090 T3 esa colisión no publica ni arranca Pi" '[ ! -e "$(ws_dir clash-menu090)" ] && [ ! -e "$(decision090 clash-menu090)" ] && ! ran'
pane_end
TBX_STATE=running ws_new boxed --exec toolbox 192.0.2.20
check "TBX-013 CLI new sobre un workspace existente con su contenedor sigue funcionando" '[ $? -eq 0 ] && [ -f "$(ws_dir boxed)/scope.txt" ]'
launch_plain GEKKO_WORKSPACE=boxed GEKKO_TMUX_DIR=/tmp/foreign-sockets TBX_EXIT=running
check "TBX launcher: toolbox exportado" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EXEC)" = toolbox ] && [ "$(pi_env GEKKO_TOOLBOX)" = "$TBX_FAKE_ID" ]'
check "TBX L6: GEKKO_TOOLBOX es el ID validado, no el nombre" '[[ "$(pi_env GEKKO_TOOLBOX)" =~ ^[0-9a-f]{64}$ ]]'
check "TBX AC6: banner y prompt explican toolbox y bash host" 'grep -Eq "shells[[:space:]]+toolbox \(al lanzar\) gekko-tb-boxed" "$W/err" && grep -q "INSIDE the container" "$RUN/prompt.md" && grep -q "bash.*HOST" "$RUN/prompt.md"'
check "TBX launcher: sockets dentro del workspace" '[ "$(pi_env GEKKO_TMUX_DIR)" = "$(ws_dir boxed)/.gekko-sockets" ]'
check "TBX launcher: contenedor creado" 'grep -q "^run .*gekko-tb-boxed" "$W/docker-calls"'
check "TBX launcher: aviso al salir" 'grep -q "apagar: docker rm -f gekko-tb-boxed gekko-net-boxed" "$W/err"'
check "030 launcher: el lateral se crea sin montar el workspace, y el contenedor del modelo se une a él sin NET_ADMIN" 'grep -q "^run .*--name gekko-net-boxed --cap-add=NET_ADMIN" "$W/docker-calls" && ! grep "^run .*--name gekko-net-boxed" "$W/docker-calls" | grep -q "engagements" && grep "^run .*--name gekko-tb-boxed" "$W/docker-calls" | grep -q -- "--network container:$(printf "cd%.0s" $(seq 1 32))" && ! grep "^run .*--name gekko-tb-boxed" "$W/docker-calls" | grep -q "NET_ADMIN\|/dev/net/tun"'
check "030 launcher: orden lateral, filtro con el scope del archivo, relectura, contenedor del modelo" '[ "$(grep -n "^run .*gekko-net-boxed\|^exec .* nft flush ruleset.*192\.0\.2\.20\|^exec .* nft list ruleset\|^run .*gekko-tb-boxed" "$W/docker-calls" | cut -d: -f1 | sort -n | tr "\n" " ")" = "$(grep -n "^run .*gekko-net-boxed\|^exec .* nft flush ruleset.*192\.0\.2\.20\|^exec .* nft list ruleset\|^run .*gekko-tb-boxed" "$W/docker-calls" | cut -d: -f1 | tr "\n" " ")" ] && [ "$(grep -c "^run .*gekko-net-boxed\|^exec .* nft flush ruleset.*192\.0\.2\.20\|^exec .* nft list ruleset\|^run .*gekko-tb-boxed" "$W/docker-calls")" = 4 ] && [ "$(grep -n "^run .*gekko-tb-boxed" "$W/docker-calls" | cut -d: -f1)" -gt "$(grep -n "nft list ruleset" "$W/docker-calls" | cut -d: -f1)" ] && [ "$(grep -n "nft flush ruleset" "$W/docker-calls" | cut -d: -f1)" -gt "$(grep -n "^run .*gekko-net-boxed" "$W/docker-calls" | cut -d: -f1)" ]'
check "TBX H2: .pi-sessions existía en el host cuando se creó el contenedor y Pi usa esa ruta" '[ -f "$W/sessions-dir-at-run" ] && [ "$(pi_env PI_CODING_AGENT_SESSION_DIR)" = "$(ws_dir boxed)/.pi-sessions" ]'
check "TBX H2/M3: run enmascara .pi-sessions con tmpfs y monta exec, scope.txt y AUTHORIZATION.md de sólo lectura" 'grep -q -- "--mount type=tmpfs,destination=$W/engagements/boxed/.pi-sessions" "$W/docker-calls" && for f in exec scope.txt AUTHORIZATION.md; do grep -q -- "-v $W/engagements/boxed/$f:$W/engagements/boxed/$f:ro" "$W/docker-calls" || exit 1; done'
check "TBX launcher: run monta workspace rw y tools ro" 'grep -q -- "-v $W/engagements/boxed:$W/engagements/boxed" "$W/docker-calls" && grep -q -- "-v $W/.claude/tools:$W/.claude/tools:ro" "$W/docker-calls"'
ws_new boxedmenu --exec toolbox 192.0.2.21
launch_plain GEKKO_WORKSPACE=boxedmenu
check "TBX modo guardado: toolbox sin preguntar" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EXEC)" = toolbox ]'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running
check "TBX contenedor running: se reutiliza sin run/start" '[ "$RC" = 0 ] && ! grep -Eq "^(run|start) " "$W/docker-calls"'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=stopped
check "TBX contenedor stopped: se inicia por ID" '[ "$RC" = 0 ] && grep -q "^start $TBX_FAKE_ID$" "$W/docker-calls"'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running GEKKO_OVPN=relativo.ovpn
check "TBX GEKKO_OVPN relativo: falla antes de Pi" '[ "$RC" != 0 ] && ! ran && grep -q "ruta absoluta" "$W/err"'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=refuse
check "TBX montajes ajenos: rehúsa y Pi no arranca" '[ "$RC" != 0 ] && ! ran && grep -q "otros montajes" "$W/err"'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=boxed TBX_FILTER_FAIL=1
check "030 filtro que no se puede releer: Pi no arranca, no se crea el contenedor del modelo y el lateral nuevo se detiene" '[ "$RC" != 0 ] && ! ran && grep -q "sin filtro no hay toolbox" "$W/err" && ! grep -q "^run .*gekko-tb-boxed" "$W/docker-calls" && grep -q "^stop $(printf "cd%.0s" $(seq 1 32))$" "$W/docker-calls"'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=boxed
check "090 T7 reintento después de filtro fallido conserva Toolbox" '[ "$RC" = 0 ] && ran && [ "$(pi_env GEKKO_EXEC)" = toolbox ] && grep -q "^run .*gekko-tb-boxed" "$W/docker-calls"'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running TBX_NET_STATE=absent
check "030 contenedor del modelo sin su lateral: rehúsa y Pi no arranca" '[ "$RC" != 0 ] && ! ran && grep -q "no se adopta" "$W/err"'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=boxed TBX_IMAGE_MISSING=1
check "TBX imagen ausente: falla antes de Pi y nombra build" '[ "$RC" != 0 ] && ! ran && grep -q "make -C toolbox build" "$W/err"'
launch_plain GEKKO_WORKSPACE=boxed TBX_ACL_FAIL=1
check "TBX ACL fallida: falla antes de Docker run y Pi" '[ "$RC" != 0 ] && ! ran && ! grep -q "^run " "$W/docker-calls"'
mkdir -p "$W/no-docker-bin"
for cmd in bash pi node tmux python3 grep head sed git dirname mkdir chmod flock; do ln -sf "$(command -v "$cmd")" "$W/no-docker-bin/$cmd"; done
reset_run; env GEKKO_WORKSPACE=boxed PATH="$W/no-docker-bin" bash "$LAUNCH" </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "TBX Docker ausente real en PATH: falla antes de Pi" '[ "$RC" != 0 ] && ! ran && grep -q "docker no está instalado" "$W/err"'
: > "$W/docker-calls"
launch_os GEKKO_WORKSPACE=alpha GEKKO_EXEC=toolbox GEKKO_TOOLBOX=foreign
check "TBX modo OS: no usa Docker y descarta entorno toolbox" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EXEC)" = os ] && ! pi_has GEKKO_TOOLBOX && ! grep -qv -- "--format" "$W/docker-calls"'
check "TBX AC6: banner y prompt explican modo OS" 'grep -Eq "shells[[:space:]]+os" "$W/err" && grep -q "born on this host" "$RUN/prompt.md"'
launch_plain GEKKO_WORKSPACE=boxed TBX_DOCKER_FAIL=1
check "TBX launcher: Docker fallido impide Pi" '[ "$RC" != 0 ] && ! ran'
printf 'invalid\n' > "$(ws_dir boxed)/exec"
launch_plain GEKKO_WORKSPACE=boxed
check "TBX launcher: modo inválido impide Pi" '[ "$RC" != 0 ] && ! ran'
rm -f "$(ws_dir boxed)/exec"; ln -s "$(ws_dir alpha)/scope.txt" "$(ws_dir boxed)/exec"
launch_plain GEKKO_WORKSPACE=boxed
check "TBX M3: exec enlace simbólico impide Pi" '[ "$RC" != 0 ] && ! ran && grep -q "enlace simbólico" "$W/err"'
rm -f "$(ws_dir boxed)/exec"; mkfifo "$(ws_dir boxed)/exec"
launch_plain GEKKO_WORKSPACE=boxed
check "TBX M3: exec FIFO impide Pi sin quedarse leyendo" '[ "$RC" != 0 ] && ! ran'
rm -f "$(ws_dir boxed)/exec"; printf 'toolbox\n' > "$(ws_dir boxed)/exec"
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running
check "TBX L9: el prompt sale del modo ya resuelto" '[ "$RC" = 0 ] && grep -q "INSIDE the container" "$RUN/prompt.md"'
fi # toolbox

if [ "$PART" = salida ]; then
docker_double
# Spec 014 (REQ-WS-011, REQ-WS-012, AC11, AC19, AC20): enlace simbólico, aviso de salida, banner, modo guardado.
ln -s "$(ws_dir beta)" "$W/engagements/linked"
launch_plain GEKKO_WORKSPACE=linked
check "WS-011 un workspace que es enlace simbólico: el lanzador falla antes de Pi y dice reemplazarlo" '[ "$RC" != 0 ] && ! ran && grep -q "enlace simbólico" "$W/err"'
rm -f "$W/engagements/linked"

# Aviso de salida FUERA de tmux (launch_plain no tiene terminal): lo decide `docker inspect` al salir, no el modo.
NOTICE='contenedor activo: gekko-tb-boxed (y su red gekko-net-boxed); apagar: docker rm -f gekko-tb-boxed gekko-net-boxed'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running TBX_EXIT=running
check "WS-012 fuera de tmux, toolbox con el contenedor en marcha: avisa" '[ "$RC" = 0 ] && grep -qF "$NOTICE" "$W/err"'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running TBX_EXIT=stopped
check "WS-012 fuera de tmux, contenedor detenido al salir: no avisa" '[ "$RC" = 0 ] && ! grep -q "contenedor activo" "$W/err"'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running TBX_EXIT=absent
check "WS-012 fuera de tmux, contenedor inexistente al salir: no avisa" '[ "$RC" = 0 ] && ! grep -q "contenedor activo" "$W/err"'
launch_os GEKKO_WORKSPACE=alpha TBX_EXIT=running
check "WS-012 fuera de tmux, lanzado en os pero con el contenedor levantado en vivo: avisa por el estado, no por el modo" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EXEC)" = os ] && grep -qF "gekko-tb-alpha (y su red gekko-net-alpha); apagar: docker rm -f gekko-tb-alpha gekko-net-alpha" "$W/err"'
: > "$W/docker-calls"
launch_os GEKKO_WORKSPACE=none TBX_EXIT=running
check "WS-012 sin workspace (none): no consulta docker ni avisa" '[ "$RC" = 0 ] && ! grep -q "contenedor activo" "$W/err" && ! grep -q -- "--format" "$W/docker-calls"'
reset_run; start=$SECONDS; env GEKKO_WORKSPACE=alpha TBX_EXIT=hang bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "WS-012 un docker colgado no cuelga la salida (plazo) ni avisa" '[ "$RC" = 0 ] && [ $((SECONDS - start)) -lt 15 ] && ! grep -q "contenedor activo" "$W/err"'
mkdir -p "$W/no-docker-bin2"
for cmd in bash pi node tmux python3 grep head sed git dirname mkdir chmod cat rm env sort tr date timeout awk uname mktemp ls id cp touch; do c="$(command -v "$cmd")" && ln -sf "$c" "$W/no-docker-bin2/$cmd"; done
reset_run; env GEKKO_WORKSPACE=alpha PATH="$W/no-docker-bin2" bash "$LAUNCH" --dangerously-skip-containment </dev/null >"$W/out" 2>"$W/err"; RC=$?
check "WS-012 sin binario docker: lanza, sale 0 y no imprime aviso ni error" '[ "$RC" = 0 ] && ran && ! grep -q "contenedor activo" "$W/err" && ! grep -v "^ *runtime \| archivos del arnés " "$W/err" | grep -qi "docker"'  # runtime trae la ruta de pi (no-docker-bin2); el aviso del arnés, archivos sin commit (Dockerfile.pi)
echo 7 > "$W/pi-rc"
launch_os GEKKO_WORKSPACE=alpha TBX_EXIT=running
check "WS-012 fuera de tmux en os (sin exec): el código de salida de Pi se conserva y el aviso sale" '[ "$RC" = 7 ] && grep -q "contenedor activo" "$W/err"'
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running TBX_EXIT=running
check "WS-012 fuera de tmux en toolbox: el código de salida de Pi se conserva" '[ "$RC" = 7 ]'
rm -f "$W/pi-rc"

# Aviso de salida DENTRO de tmux: antes lo tapaba `exec >/dev/null` de cleanup_after_pi.
tmux_notice_case() { # nombre workspace TBX_EXIT esperado(1 = debe avisar) [flag]
  NOTICE_WS="$2"; rm -f "$W/rc.n" "$W/err.n"
  tmux -S "$KC" -f /dev/null new-session -d -s n -x 200 -y 50 "GEKKO_WORKSPACE=$2 TBX_EXIT=$3 bash '$LAUNCH' ${5:-} </dev/null 2>'$W/err.n'; echo \$? > '$W/rc.n'; sleep 30"
  pcheck "WS-012 dentro de tmux ($1): el lanzador termina" '[ -f "$W/rc.n" ]'
  if [ "$4" = 1 ]; then check "WS-012 dentro de tmux ($1): avisa" 'grep -qF "contenedor activo: gekko-tb-$NOTICE_WS (y su red gekko-net-$NOTICE_WS); apagar: docker rm -f gekko-tb-$NOTICE_WS gekko-net-$NOTICE_WS" "$W/err.n"'
  else check "WS-012 dentro de tmux ($1): no avisa" '! grep -q "contenedor activo" "$W/err.n"'; fi
  tmux -S "$KC" kill-server 2>/dev/null
}
echo 7 > "$W/pi-rc"
tmux_notice_case "toolbox en marcha" boxed running 1
check "WS-012 dentro de tmux: el código de Pi se conserva junto al aviso" '[ "$(cat "$W/rc.n")" = 7 ]'
rm -f "$W/pi-rc"
tmux_notice_case "toolbox detenido" boxed stopped 0
tmux_notice_case "os con contenedor levantado en vivo" alpha running 1 --dangerously-skip-containment

# AC11: el modo guardado en `exec` (lo que escribe writeExecMode) manda en el siguiente lanzamiento, sin preguntar.
save_mode() { WM_MODULE="$REPO/toolbox/gekko-workspace.ts" WM_DIR="$(ws_dir boxed)" WM_MODE="$1" node --no-warnings --experimental-strip-types -e 'import(process.env.WM_MODULE).then((m) => m.writeExecMode(process.env.WM_DIR, process.env.WM_MODE))'; }
save_mode os
launch_os GEKKO_WORKSPACE=boxed
check "AC11 un modo guardado como os: el lanzamiento arranca en os sin preguntar ni tocar docker" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EXEC)" = os ] && ! pi_has GEKKO_TOOLBOX'
check "AC20 el banner dice que el modo es el del lanzamiento" 'grep -Eq "^ +shells +os \(al lanzar\)" "$W/err"'
save_mode toolbox
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running
check "AC11 un modo guardado como toolbox: el lanzamiento arranca en toolbox sin preguntar" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EXEC)" = toolbox ] && [[ "$(pi_env GEKKO_TOOLBOX)" =~ ^[0-9a-f]{64}$ ]] && ! grep -q "Elige" "$W/err" "$W/out"'

# T11: setup detecta deps opcionales sin instalar ni configurar Pi (--check-only).
mkdir -p "$W/setup-bin"
for cmd in node npm tmux git python3 grep head sed dirname; do ln -sf "$(command -v "$cmd")" "$W/setup-bin/$cmd"; done
GEKKO_SETUP_CHECK_ONLY=1 PATH="$W/setup-bin" /bin/bash "$REPO/setup.sh" > "$W/setup.out" 2>&1; SETUP_RC=$?
check "T11 setup: Docker/setfacl faltantes no bloquean OS y se avisan" '[ "$SETUP_RC" = 0 ] && grep -q "OS mode available; toolbox mode requires: docker setfacl" "$W/setup.out"'
ln -sf "$(command -v docker)" "$W/setup-bin/docker"
GEKKO_SETUP_CHECK_ONLY=1 PATH="$W/setup-bin" /bin/bash "$REPO/setup.sh" > "$W/setup.out" 2>&1; SETUP_RC=$?
check "T11 setup: avisa que setfacl sólo hace falta en toolbox" '[ "$SETUP_RC" = 0 ] && grep -q "toolbox mode requires: setfacl" "$W/setup.out"'

# Spec 072: copia y perfil descartables. Ni Pi ni el Provider hacen trabajo real.
setup_copy="$W/setup-copy"
setup_cfg="$W/setup-profile"
mkdir -p "$setup_copy/tools" "$setup_copy/toolbox" "$setup_copy/.claude/tools/findings_pkg" "$setup_cfg"
cp "$REPO/setup.sh" "$setup_copy/"
cp "$REPO"/tools/setup_profile.py "$REPO"/tools/setup_compat.py "$REPO"/tools/setup-capabilities.json "$setup_copy/tools/"
cp "$REPO"/tools/setup_onboarding.py "$REPO"/tools/setup-pi-lock.json "$setup_copy/tools/"
cp "$REPO/toolbox/models.json" "$setup_copy/toolbox/"
cp "$REPO"/.claude/tools/findings_pkg/*.py "$setup_copy/.claude/tools/findings_pkg/"
printf '%s\n' '#!/bin/sh' 'if [ "$1" = --version ]; then echo 1.12.0; else exit 90; fi' > "$W/setup-bin/pi"
printf '%s\n' '#!/bin/sh' 'printf 200' > "$W/setup-bin/curl"
chmod 700 "$W/setup-bin/pi" "$W/setup-bin/curl"

# REQ-CFG-003: con IUTF8 desactivado, Retroceso puede dejar el primer byte de la ñ antes del puerto.
cp -R "$setup_copy" "$W/setup-tty"
cp "$REPO/toolbox/scope.txt.example" "$W/setup-tty/toolbox/"
PATH="$W/setup-bin:$PATH" HOME="$W" PI_CODING_AGENT_DIR="$W/tty-profile" GEKKO_LLM_URL='' GEKKO_LLM_KEY=fixture GEKKO_PROVIDER_KEY=fixture GEKKO_MODEL=fixture-model \
  LC_ALL=C INPUTRC=/dev/null TERM=xterm python3 -I - "$W/setup-tty/setup.sh" > "$W/setup-tty.out" 2>&1 <<'PY'
import os, pty, select, subprocess, sys, termios
master, slave = pty.openpty()
attrs = termios.tcgetattr(slave)
attrs[0] &= ~getattr(termios, "IUTF8", 0x4000)  # Linux
attrs[6][termios.VERASE] = b"\x7f"
termios.tcsetattr(slave, termios.TCSANOW, attrs)
child = subprocess.Popen(["/bin/bash", sys.argv[1]], stdin=slave, stderr=slave)
try:
    output = b""
    while b"Own server endpoint" not in output:
        if not select.select([master], [], [], 5)[0]:
            sys.exit(1)
        output += os.read(master, 4096)
    os.write(master, "http://192.0.2.1ñ\x7f:8080/v1\n".encode())
    sys.exit(child.wait(timeout=60))
finally:
    if child.poll() is None:
        child.kill()
        child.wait()
PY
SETUP_RC=$?
check "setup: Retroceso borra el carácter completo al escribir el endpoint" '[ "$SETUP_RC" = 0 ] && grep -Fxq "export GEKKO_LLM_URL=\"$GEKKO_LLM_URL\"" "$W/setup-tty/.gekko-state/env"'

printf '%s\n' '{"providers":{"propio":{"baseUrl":"local"}}}' > "$setup_cfg/models.json"
profile_before="$(sha256sum "$setup_cfg/models.json")"
profile_setup() {
  PATH="$W/setup-bin:$PATH" PI_CODING_AGENT_DIR="$setup_cfg" GEKKO_MODEL="${GEKKO_MODEL:-fixture-custom}" GEKKO_LLM_KEY=private-fixture-token \
    GEKKO_PROVIDER_KEY=private-fixture-provider /bin/bash "$setup_copy/setup.sh" "$@"
}
profile_setup --update </dev/null > "$W/setup-cancel.out" 2>&1; SETUP_RC=$?
check "095 vista previa: incluye el Pi efectivo" 'grep -Fq "executable $W/setup-bin/pi" "$W/setup-cancel.out"'
check "072 cancelar: perfil y estado local intactos" '[ "$SETUP_RC" = 0 ] && grep -q "update cancelled" "$W/setup-cancel.out" && [ ! -e "$setup_cfg/.gekko-profile" ] && [ ! -e "$setup_copy/.gekko-state" ]'
check "072 vista previa: creación y modificación sin datos privados" 'grep -q "create settings.json" "$W/setup-cancel.out" && grep -q "modify models.json" "$W/setup-cancel.out" && ! grep -q private-fixture "$W/setup-cancel.out"'
GEKKO_MODEL=fixture-custom profile_setup --update --yes > "$W/setup-apply.out" 2>&1; SETUP_RC=$?
profile_operation="$(sed -n 's/.*recovery operation //p' "$W/setup-apply.out")"
check "072 aplicar: proveedor propio, credenciales privadas y operación recuperable" '[ "$SETUP_RC" = 0 ] && [ -n "$profile_operation" ] && grep -q propio "$setup_cfg/models.json" && [ "$(stat -c %a "$setup_copy/.gekko-state/env")" = 600 ] && ! grep -q private-fixture "$W/setup-apply.out"'
profile_receipt="$(sha256sum "$setup_cfg/.gekko-profile")"
profile_setup --update --yes > "$W/setup-repeat.out" 2>&1; SETUP_RC=$?
check "072 repetir: el perfil idéntico no crea otro recibo" '[ "$SETUP_RC" = 0 ] && [ "$(sha256sum "$setup_cfg/.gekko-profile")" = "$profile_receipt" ]'
check "072 modelo guardado y vista previa sin cambios" 'grep -q "provider/fixture-custom" "$setup_cfg/modealias.json" && grep -q "profile unchanged" "$W/setup-repeat.out"'
GEKKO_MODEL=fixture-other profile_setup --update </dev/null > "$W/setup-preview.out" 2>&1
check "072 cambio explícito solo enumera destinos afectados" 'grep -q "modify modealias.json" "$W/setup-preview.out" && ! grep -q "settings.json" "$W/setup-preview.out" && ! grep -q "subagents.json" "$W/setup-preview.out"'
profile_setup --recover-profile "$profile_operation" > "$W/setup-recover.out" 2>&1; SETUP_RC=$?
check "072 recuperar: vuelve el contenido original y se conserva la ausencia anterior" '[ "$SETUP_RC" = 0 ] && [ "$(sha256sum "$setup_cfg/models.json")" = "$profile_before" ] && [ ! -e "$setup_cfg/settings.json" ] && [ ! -e "$setup_copy/.gekko-state/env" ]'
# Simulate an edit after approval while the fake provider is answering.
printf '%s\n' '#!/bin/sh' 'echo "{}" > "$PI_CODING_AGENT_DIR/settings.json"' 'printf 200' > "$W/setup-bin/curl"
profile_setup --update --yes > "$W/setup-stale.out" 2>&1; SETUP_RC=$?
check "072 vista previa obsoleta conserva edición externa" '[ "$SETUP_RC" = 1 ] && grep -q "after the preview" "$W/setup-stale.out" && [ "$(cat "$setup_cfg/settings.json")" = "{}" ] && [ "$(sha256sum "$setup_cfg/models.json")" = "$profile_before" ] && [ ! -e "$setup_copy/.gekko-state/env" ]'
printf '%s\n' '#!/bin/sh' 'printf 200' > "$W/setup-bin/curl"
python3 "$REPO/tools/setup_profile_selftest.py" > "$W/setup-journal.out" 2>&1; SETUP_RC=$?
check "072 diario: cortes sintéticos, reversión, conflictos y contención de rutas" '[ "$SETUP_RC" = 0 ]'

setup_compat_before="$(find "$setup_copy" "$setup_cfg" -type f -print0 | sort -z | xargs -0 sha256sum)"
profile_setup --compat-check > "$W/setup-compat.out" 2>&1; SETUP_RC=$?
check "072 compatibilidad: chequeo declarado y lectura sin efectos" '[ "$SETUP_RC" = 0 ] && grep -q compatible "$W/setup-compat.out" && [ "$setup_compat_before" = "$(find "$setup_copy" "$setup_cfg" -type f -print0 | sort -z | xargs -0 sha256sum)" ]'
python3 -B "$REPO/tools/setup_compat_selftest.py" > "$W/setup-compat-matrix.out" 2>&1; SETUP_RC=$?
check "072 compatibilidad: huella, evidencia independiente y generación obsoleta" '[ "$SETUP_RC" = 0 ]'
python3 -B "$REPO/tools/setup_onboarding_selftest.py" --installer > "$W/setup-easy.out" 2>&1; SETUP_RC=$?
check "093 instalación en terminal y repetición" '[ "$SETUP_RC" = 0 ]'
fi # salida

if [ "$PART" = red ]; then
docker_double
# Spec 051/098 (T3): CLI del operador tools/gekko-op.sh (motor Go estático, shell, status, stop, falla cerrada, modo os).
OP_CLI="$REPO/tools/gekko-op.sh"
TBX_NET_FAKE_ID="$(printf 'cd%.0s' $(seq 1 32))"
TBX_OP_FAKE_ID="$(printf 'ef%.0s' $(seq 1 32))"
: > "$W/docker-calls"
env bash "$OP_CLI" shell alpha -- echo x </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op: modo os se rehúsa sin tocar docker" '[ "$OP_RC" -ne 0 ] && grep -q "modo .os." "$W/op.err" && ! grep -q "^run " "$W/docker-calls"'

: > "$W/docker-calls"
env bash "$OP_CLI" shell boxed -- echo hola </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op: arranque autónomo D1(a) crea lateral, carga/relee filtro, crea gekko-op con /run/gekko-op y ejecuta en /root por ID" '[ "$OP_RC" -eq 0 ] && grep -q "^run .*--name gekko-net-boxed" "$W/docker-calls" && grep -q "^exec .* nft flush ruleset" "$W/docker-calls" && grep -q "^exec .* nft list ruleset" "$W/docker-calls" && grep -q "^run .*--name gekko-op-boxed .*--network container:$TBX_NET_FAKE_ID .*:/run/gekko-op" "$W/docker-calls" && grep -q "^run .*--name gekko-op-boxed .*:/usr/local/libexec/gekko-op:ro" "$W/docker-calls" && ! grep "^run .*--name gekko-op-boxed" "$W/docker-calls" | grep -q "NET_ADMIN\|/dev/net/tun" && grep -q "^exec -i -w /root -e GEKKO_WORKSPACE_DIR=$(ws_dir boxed) $TBX_OP_FAKE_ID echo hola$" "$W/docker-calls"'
check "051 gekko-op: salir de la shell no detiene gekko-net ni gekko-tb ni gekko-op" '! grep -q "^stop " "$W/docker-calls"'

# Spec 096/098: policy_token por FD 3 (nunca en argv), --http-port validado, DNS explícito y subcomandos sin Go.
echo '192.0.2.20  # portal.example' >> "$(ws_dir boxed)/scope.txt"
: > "$W/op-daemon-calls"
env bash "$OP_CLI" socks boxed --dns 192.0.2.20 --port 0 </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "098 AC2: socks usa /usr/local/libexec/gekko-op/gekko-op --daemon sin python3 ni policy_token en argv" 'grep -q "/usr/local/libexec/gekko-op/gekko-op --daemon" "$W/op-daemon-calls" && ! grep -qE "python3|--policy|eyJ" "$W/op-daemon-calls"'
: > "$W/op-daemon-calls"
env bash "$OP_CLI" forward boxed 80:portal.example:80 </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "096 T3: forward rechaza puerto local privilegiado antes de tocar docker exec" '[ "$OP_RC" -ne 0 ] && [ ! -s "$W/op-daemon-calls" ]'
: > "$W/op-daemon-calls"
env bash "$OP_CLI" forward boxed 1445:portal.example:445 </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "096/098 T3: forward lanza gekko-op --daemon sin python3 ni policy_token en argv" 'grep -q "/usr/local/libexec/gekko-op/gekko-op --daemon" "$W/op-daemon-calls" && ! grep -qE "python3|--policy|eyJ" "$W/op-daemon-calls"'
mkdir -p "$W/fake-browser"; mkdir -p -m 700 "$W/rt"
printf '#!/bin/sh\nexit 0\n' > "$W/fake-browser/chromium"; chmod 700 "$W/fake-browser/chromium"
: > "$W/op-daemon-calls"
env XDG_RUNTIME_DIR="$W/rt" GEKKO_OP_BROWSER="$W/fake-browser/chromium" bash "$OP_CLI" browser boxed file:///etc/passwd </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "096 T4: browser rechaza URL no-http/s antes de tocar docker exec" '[ "$OP_RC" -ne 0 ] && [ ! -s "$W/op-daemon-calls" ]'
: > "$W/op-daemon-calls"
env XDG_RUNTIME_DIR="$W/rt" GEKKO_OP_BROWSER="$W/fake-browser/chromium" bash "$OP_CLI" browser boxed https://portal.example/ </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "096/098 T4: browser valida navegador/URL y lanza gekko-op --daemon sin python3 ni policy_token en argv" 'grep -q "/usr/local/libexec/gekko-op/gekko-op --daemon" "$W/op-daemon-calls" && ! grep -qE "python3|--policy|eyJ" "$W/op-daemon-calls"'
for bad_hp in 0 70000 abc; do
  env bash "$OP_CLI" socks boxed --port 0 --http-port "$bad_hp" </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
  check "098 AC6: --http-port $bad_hp se rechaza con salida distinta de 0" '[ "$OP_RC" -ne 0 ] && grep -q -- "--http-port" "$W/op.err"'
done
env bash "$OP_CLI" socks boxed --port 1080 --http-port 1080 </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "098 AC6: --http-port igual a --port se rechaza con salida distinta de 0" '[ "$OP_RC" -ne 0 ] && grep -q -- "--http-port" "$W/op.err"'
NO_GO_BIN="$W/no-go-bin"; mkdir -p "$NO_GO_BIN"
python3 -I -c '
import os, sys
dst, raw_path = sys.argv[1], sys.argv[2]
for d in raw_path.split(":"):
    if not d or not os.path.isdir(d):
        continue
    for name in os.listdir(d):
        if name in ("go", "gofmt"):
            continue
        out = os.path.join(dst, name)
        if not os.path.lexists(out):
            os.symlink(os.path.join(d, name), out)
' "$NO_GO_BIN" "$PATH"
env PATH="$NO_GO_BIN" NET_EXIT=running OP_EXIT=running TBX_EXIT=running bash "$OP_CLI" status boxed </dev/null >"$W/op-nogo.out" 2>"$W/op-nogo.err"; OP_NOGO_ST=$?
env PATH="$NO_GO_BIN" NET_EXIT=running OP_EXIT=running TBX_EXIT=absent bash "$OP_CLI" stop boxed </dev/null >"$W/op-nogo.out" 2>"$W/op-nogo.err"; OP_NOGO_SP=$?
env PATH="$NO_GO_BIN" bash "$OP_CLI" shell boxed -- echo sin-go </dev/null >"$W/op-nogo.out" 2>"$W/op-nogo.err"; OP_NOGO_SH=$?
check "098 AC1: status, stop y shell funcionan sin go en PATH" '! env PATH="$NO_GO_BIN" sh -c "command -v go" >/dev/null 2>&1 && [ "$OP_NOGO_ST" -eq 0 ] && [ "$OP_NOGO_SP" -eq 0 ] && [ "$OP_NOGO_SH" -eq 0 ]'
ws_new dnsinet --exec toolbox --egress internet 192.0.2.20
env bash "$OP_CLI" socks dnsinet --dns 198.51.100.10 --port 0 </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "096 T2: DNS público fuera de scope se rechaza headless con aviso de fuga" '[ "$OP_RC" -ne 0 ] && grep -q -- "--allow-public-dns" "$W/op.err"'
: > "$W/op-daemon-calls"
env bash "$OP_CLI" socks dnsinet --dns 198.51.100.10 --allow-public-dns --port 0 </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "096 T2: --allow-public-dns habilita explícitamente DNS público sin filtrar policy_token en argv" 'grep -q "/usr/local/libexec/gekko-op/gekko-op --daemon" "$W/op-daemon-calls" && ! grep -qE -- "--policy|eyJ" "$W/op-daemon-calls"'
rm -f "$W/.fake-egress-ruleset"

: > "$W/docker-calls"
env TBX_NET_STATE=running bash "$OP_CLI" shell boxed -- echo vivo </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op: con lateral ya en marcha verifica nft list ruleset sin recargar nft" '[ "$OP_RC" -eq 0 ] && grep -q "^exec $TBX_NET_FAKE_ID nft list ruleset$" "$W/docker-calls" && ! grep -q "nft flush ruleset" "$W/docker-calls"'

: > "$W/docker-calls"
env TBX_NET_STATE=running TBX_FILTER_FAIL=1 bash "$OP_CLI" shell boxed -- echo mal </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op: lateral en marcha sin filtro válido falla cerrado sin crear gekko-op" '[ "$OP_RC" -ne 0 ] && grep -q "sin filtro" "$W/op.err" && ! grep -q "^run .*gekko-op-boxed" "$W/docker-calls"'

env NET_EXIT=running OP_EXIT=running TBX_EXIT=running bash "$OP_CLI" status boxed </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op status: muestra workspace, net, op y tb" '[ "$OP_RC" -eq 0 ] && grep -q "workspace : boxed (toolbox)" "$W/op.out" && grep -q "gekko-net : en marcha" "$W/op.out" && grep -q "gekko-op  : en marcha" "$W/op.out" && grep -q "gekko-tb  : en marcha" "$W/op.out"'

: > "$W/docker-calls"
env NET_EXIT=running OP_EXIT=running TBX_EXIT=running bash "$OP_CLI" stop boxed </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op stop: detiene sólo gekko-op por ID sin tocar gekko-net ni gekko-tb" '[ "$OP_RC" -eq 0 ] && grep -q "^stop $TBX_OP_FAKE_ID$" "$W/docker-calls" && ! grep -q "^stop $TBX_NET_FAKE_ID$" "$W/docker-calls" && ! grep -q "^stop $TBX_FAKE_ID$" "$W/docker-calls"'

: > "$W/docker-calls"
env NET_EXIT=running OP_EXIT=running TBX_EXIT=running bash "$OP_CLI" stop boxed --all </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op stop --all con gekko-tb en marcha: detiene gekko-op y rehúsa detener gekko-net" '[ "$OP_RC" -ne 0 ] && grep -q "^stop $TBX_OP_FAKE_ID$" "$W/docker-calls" && ! grep -q "^stop $TBX_NET_FAKE_ID$" "$W/docker-calls" && grep -q "/gekko-toolbox off" "$W/op.err"'

: > "$W/docker-calls"
env NET_EXIT=running OP_EXIT=running TBX_EXIT=error bash "$OP_CLI" stop boxed --all </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 T7 gekko-op stop --all falla cerrado ante error de inspect de gekko-tb (no detiene gekko-net)" '[ "$OP_RC" -ne 0 ] && grep -q "^stop $TBX_OP_FAKE_ID$" "$W/docker-calls" && ! grep -q "^stop $TBX_NET_FAKE_ID$" "$W/docker-calls"'

: > "$W/docker-calls"
env NET_EXIT=running OP_EXIT=running OP_NET_MODE=bridge TBX_EXIT=absent bash "$OP_CLI" stop boxed </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 T7 gekko-op stop rehúsa detener un gekko-op no unido a gekko-net" '[ "$OP_RC" -ne 0 ] && ! grep -q "^stop " "$W/docker-calls"'

: > "$W/docker-calls"
env NET_EXIT=running OP_EXIT=running TBX_EXIT=absent bash "$OP_CLI" stop boxed --all </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op stop --all sin gekko-tb en marcha: detiene gekko-op y gekko-net por ID" '[ "$OP_RC" -eq 0 ] && grep -q "^stop $TBX_OP_FAKE_ID$" "$W/docker-calls" && grep -q "^stop $TBX_NET_FAKE_ID$" "$W/docker-calls"'

rm -rf "$(ws_dir boxed)/.pi-sessions"; ln -s /tmp "$(ws_dir boxed)/.pi-sessions"
: > "$W/docker-calls"
env GEKKO_WORKSPACE=boxed bash "$OP_CLI" shell -- echo x </dev/null >"$W/op.out" 2>"$W/op.err"; OP_RC=$?
check "051 gekko-op: .pi-sessions enlace simbólico se rehúsa antes de docker (usando GEKKO_WORKSPACE)" '[ "$OP_RC" -ne 0 ] && grep -q "enlace simbólico" "$W/op.err" && [ ! -s "$W/docker-calls" ]'
rm -f "$(ws_dir boxed)/.pi-sessions"; mkdir -p -m 700 "$(ws_dir boxed)/.pi-sessions"

# Spec 051 (T4): aviso de salida de pi-hitl.sh con gekko-op-<ws> activo (con y sin gekko-tb-<ws>).
launch_plain GEKKO_WORKSPACE=boxed TBX_STATE=running TBX_EXIT=running OP_EXIT=running
check "051 WS-012 aviso de salida con tb y op activos nombra ambos y gekko-net" '[ "$RC" = 0 ] && grep -qF "contenedores activos: gekko-tb-boxed, gekko-op-boxed (y su red gekko-net-boxed); apagar: docker rm -f gekko-tb-boxed gekko-op-boxed gekko-net-boxed" "$W/err"'
launch_os GEKKO_WORKSPACE=alpha TBX_EXIT=absent OP_EXIT=running
check "051 WS-012 aviso de salida con sólo gekko-op activo nombra gekko-op y gekko-net" '[ "$RC" = 0 ] && grep -qF "contenedor activo: gekko-op-alpha (y su red gekko-net-alpha); apagar: docker rm -f gekko-op-alpha gekko-net-alpha" "$W/err"'

# ── Spec 052 (T7): salida a internet opcional en modo toolbox y wildcards *.dominio en el lanzador ──
ws_new inetws --exec toolbox --egress internet '*.cliente.com'
check "052 CLI new --exec toolbox --egress internet '*.cliente.com' crea workspace y archivo egress" '[ $? -eq 0 ] && [ "$(cat "$W/.gekko-state/egress/inetws")" = internet ] && grep -qxF "*.cliente.com" "$(ws_dir inetws)/scope.txt"'
node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" new badeg1 --exec os --egress internet >/dev/null 2>"$W/err"; RC=$?
check "052 CLI new --exec os --egress internet falla sin crear nada" '[ "$RC" -ne 0 ] && [ ! -e "$(ws_dir badeg1)" ]'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=inetws TBX_RUN_WS=inetws
check "052 launcher internet: exporta GEKKO_EGRESS=internet, carga ruleset internet + DNS, avisa en banner y prompt" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EGRESS)" = internet ] && grep -q "set private {" "$W/docker-calls" && grep -q "/etc/resolv.conf" "$W/docker-calls" && grep -q "salida    internet (público + DNS" "$W/err" && grep -q "Egress mode in force at launch: \`internet\`" "$RUN/prompt.md"'
# Mutua exclusión con GEKKO_OVPN (AC3): rehúsa antes de llamar a docker y nombra el archivo
FAKE_OVPN="$W/lab.ovpn"
printf 'dev tun\nremote 203.0.113.7 1194 udp\n' > "$FAKE_OVPN"
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=inetws GEKKO_OVPN="$FAKE_OVPN"
check "052-AC3 launcher: internet + GEKKO_OVPN rehúsa antes de docker y Pi, nombrando el .ovpn" '[ "$RC" != 0 ] && ! ran && grep -qF "$FAKE_OVPN" "$W/err" && [ ! -s "$W/docker-calls" ]'
# GEKKO_EGRESS y DOCKER_HOST heredados del entorno se descartan; GEKKO_DNS se avisa en banner
launch_plain GEKKO_WORKSPACE=boxed GEKKO_EGRESS=internet DOCKER_HOST=tcp://192.0.2.9:2375 GEKKO_DNS=8.8.8.8
check "052-AC1/WS-015: GEKKO_EGRESS y DOCKER_HOST heredados se descartan; GEKKO_DNS se avisa en banner" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_EGRESS)" = scope ] && ! pi_has DOCKER_HOST && ! grep -q "salida    internet" "$W/err" && grep -q "GEKKO_DNS=8.8.8.8" "$W/err"'
# Archivo egress corrupto o enlace simbólico impide arrancar Pi (AC1)
printf 'abierto\n' > "$W/.gekko-state/egress/inetws"
launch_plain GEKKO_WORKSPACE=inetws
check "052-AC1 archivo egress inválido impide arrancar Pi" '[ "$RC" != 0 ] && ! ran'
rm -f "$W/.gekko-state/egress/inetws"; ln -s "$(ws_dir boxed)/scope.txt" "$W/.gekko-state/egress/inetws"
launch_plain GEKKO_WORKSPACE=inetws
check "052-AC1 archivo egress enlace simbólico impide arrancar Pi" '[ "$RC" != 0 ] && ! ran && grep -q "enlace simbólico" "$W/err"'
rm -f "$W/.gekko-state/egress/inetws"
# Wildcard y modo por CLI; cambio de red desde un workspace activo.
ws_new inetmenu --exec toolbox '*.ejemplo.org'
pane_start
answer "Elige" "inetmenu" && answer "¿Mantener este scope?" "n" && answer "¿Salida de red" "i"
pcheck "052 menú: guarda Internet desde un workspace activo" '[ "$(cat "$W/.gekko-state/egress/inetmenu")" = internet ]'
pane_keys Enter
pcheck "052 menú: aplica Internet y conserva wildcard" '[ "$(pi_env GEKKO_EGRESS)" = internet ] && grep -qxF "*.ejemplo.org" "$(ws_dir inetmenu)/scope.txt"'
pane_end

# ── Spec 053 (T5): red por workspace (scope / vpn / internet), tecla n en menú, aviso pi-hitl.env (A2a) y aislamiento tmux (AC3) ──
OVPN53="$W/htb-053.ovpn"
printf 'dev tun\nremote 203.0.113.7 1194 udp\n' > "$OVPN53"
ws_new vpnws53 --exec toolbox --ovpn "$OVPN53" 10.40.11.5
check "053 CLI new --exec toolbox --ovpn guarda .gekko-state/ovpn/<ws>" '[ $? -eq 0 ] && [ "$(cat "$W/.gekko-state/ovpn/vpnws53")" = "$OVPN53" ]'
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=vpnws53 TBX_RUN_WS=vpnws53
check "053-AC2 launcher: workspace VPN monta su .ovpn guardado sin GEKKO_OVPN y lo muestra en banner" '[ "$RC" = 0 ] && grep -q -- "-v $OVPN53:/vpn/target.ovpn:ro" "$W/docker-calls" && grep -q "salida    VPN (htb-053.ovpn) (workspace)" "$W/err"'
# gekko-op.sh status y shell usan automáticamente el .ovpn guardado del workspace sin GEKKO_OVPN
: > "$W/docker-calls"
env bash "$OP_CLI" status vpnws53 </dev/null >"$W/op53.out" 2>"$W/op53.err"; OP53_RC=$?
check "053-AC7 gekko-op status muestra la VPN guardada del workspace" '[ "$OP53_RC" -eq 0 ] && grep -q "red       : VPN (htb-053.ovpn)" "$W/op53.out"'
env bash "$OP_CLI" shell vpnws53 -- echo ok </dev/null >"$W/op53.out" 2>"$W/op53.err"; OP53_RC=$?
check "053-AC2/AC7 gekko-op shell levanta lateral con el .ovpn guardado sin GEKKO_OVPN" '[ "$OP53_RC" -eq 0 ] && grep -q -- "-v $OVPN53:/vpn/target.ovpn:ro" "$W/docker-calls"'
# A2a: si GEKKO_OVPN viene de pi-hitl.env sobre workspace internet, rechaza e indica que vino de pi-hitl.env
ENV53="$W/hitl-053.env"
printf 'export GEKKO_OVPN=%q\n' "$OVPN53" > "$ENV53"
: > "$W/docker-calls"
launch_plain GEKKO_WORKSPACE=inetmenu GEKKO_HITL_ENV="$ENV53"
check "053-A2a: GEKKO_OVPN desde pi-hitl.env sobre workspace internet falla cerrado e indica el archivo pi-hitl.env" '[ "$RC" != 0 ] && ! ran && grep -qF "$ENV53" "$W/err" && grep -q "tecla .n." "$W/err" && [ ! -s "$W/docker-calls" ]'
# Menú interactivo: tecla `n` en workspace toolbox existente cambia internet → vpn y guarda last-ovpn
pane_start
answer "Elige" "inetmenu" && answer "¿Mantener este scope?" "n" && answer "¿Salida de red" "v" && answer "Ruta absoluta al .ovpn" "$OVPN53" && answer "¿Mantener este scope?" ""
pcheck "053-AC4 menú: tecla n en workspace toolbox cambia internet → vpn y guarda ovpn + last-ovpn" '[ "$(cat "$W/.gekko-state/ovpn/inetmenu")" = "$OVPN53" ] && [ "$(cat "$W/.gekko-state/egress/inetmenu")" = scope ] && [ "$(cat "$W/.gekko-state/last-ovpn")" = "$OVPN53" ]'
pane_end
# AC3: servidor tmux con GEKKO_OVPN viejo capturado globalmente NO se hereda si la shell invocadora no tiene GEKKO_OVPN
TMUX53_DIR="$W/tmux53"; mkdir -p -m 700 "$TMUX53_DIR"
TMUX_TMPDIR="$TMUX53_DIR" tmux -f /dev/null new-session -d -s keep "sleep 60"
TMUX_TMPDIR="$TMUX53_DIR" tmux set-environment -g GEKKO_OVPN "$OVPN53"
ws_new inet53tmux --exec toolbox --egress internet '*.tm.test' >/dev/null 2>&1
PS=$((PS+1)); PSOCK="$W/panes/p$PS"; reset_run
tmux -S "$PSOCK" -f /dev/null new-session -d -s t -x 200 -y 50 \
  "env -u TMUX -u GEKKO_OVPN TMUX_TMPDIR='$TMUX53_DIR' GEKKO_SIDEBAR=1 GEKKO_WORKSPACE=inet53tmux bash '$LAUNCH'; sleep 10"
pcheck "053-AC3: tmux new-session no hereda GEKKO_OVPN viejo del servidor tmux cuando el invocador no la definió" 'ran && [ "$(pi_env GEKKO_EGRESS)" = internet ] && ! pi_has GEKKO_OVPN'
pane_end
TMUX_TMPDIR="$TMUX53_DIR" tmux kill-server 2>/dev/null || true

# Enmienda 053: aviso (nunca bloqueo) cuando otro gekko-net-<otro> en marcha monta el mismo .ovpn
launch_plain GEKKO_WORKSPACE=vpnws53 TBX_RUN_WS=vpnws53 TBX_OVPN_CLASH_WS=otrobox TBX_OVPN_CLASH_PATH="$OVPN53"
check "053-enmienda banner: mismo .ovpn en otro workspace en marcha avisa en banner sin bloquear" '[ "$RC" = 0 ] && ran && grep -Eq "^ +aviso +mismo \.ovpn \(htb-053\.ovpn\) ya en uso en el workspace '\''otrobox'\'' .*desconectarán" "$W/err"'
env TBX_OVPN_CLASH_WS=otrobox TBX_OVPN_CLASH_PATH="$OVPN53" bash "$OP_CLI" shell vpnws53 -- echo ok </dev/null >"$W/op53c.out" 2>"$W/op53c.err"; OP53C_RC=$?
check "053-enmienda gekko-op: mismo .ovpn en otro workspace en marcha avisa en stderr sin bloquear" '[ "$OP53C_RC" -eq 0 ] && grep -q "\[gekko-op\] AVISO: mismo \.ovpn (htb-053\.ovpn) ya en uso en el workspace '\''otrobox'\''" "$W/op53c.err"'
# Lateral detenido, modo scope sin VPN o modo internet → sin aviso
launch_plain GEKKO_WORKSPACE=vpnws53 TBX_RUN_WS=vpnws53 TBX_OVPN_CLASH_WS=otrobox TBX_OVPN_CLASH_PATH="$OVPN53" TBX_OVPN_CLASH_RUN=false
check "053-enmienda: otro lateral detenido no dispara aviso en banner" '[ "$RC" = 0 ] && ! grep -q "mismo \.ovpn" "$W/err"'
launch_plain GEKKO_WORKSPACE=boxed TBX_OVPN_CLASH_WS=otrobox TBX_OVPN_CLASH_PATH="$OVPN53"
check "053-enmienda: workspace scope sin VPN no dispara aviso" '[ "$RC" = 0 ] && ! grep -q "mismo \.ovpn" "$W/err"'
launch_plain GEKKO_WORKSPACE=inet53tmux TBX_RUN_WS=inet53tmux TBX_OVPN_CLASH_WS=otrobox TBX_OVPN_CLASH_PATH="$OVPN53"
check "053-enmienda: workspace internet no dispara aviso" '[ "$RC" = 0 ] && ! grep -q "mismo \.ovpn" "$W/err"'

# Spec 073A (T6): .githooks/pre-commit bloquea cambios preparados en toolbox/gekko-coord.ts y .claude/tools/coord.py sin la spec viva, y aprueba al incluirla.
PC073="$(mktemp -d "$W/precommit-073-XXXXXX")"
mkdir -p "$PC073/.githooks" "$PC073/specs" "$PC073/toolbox" "$PC073/.claude/tools"
cp "$REPO/.githooks/pre-commit" "$PC073/.githooks/pre-commit"
cp "$REPO/.githooks/trust-boundary.txt" "$PC073/.githooks/trust-boundary.txt"
chmod +x "$PC073/.githooks/pre-commit"
cp "$REPO/specs/SECURITY-GUARDRAILS-SPEC.md" "$PC073/specs/SECURITY-GUARDRAILS-SPEC.md"
printf '// base\n' > "$PC073/toolbox/gekko-coord.ts"
printf '# base\n' > "$PC073/.claude/tools/coord.py"
git -C "$PC073" init -q .
git -C "$PC073" -c user.name=t -c user.email=t@example.invalid add -A
git -C "$PC073" -c user.name=t -c user.email=t@example.invalid commit -q -m baseline
printf '// change\n' >> "$PC073/toolbox/gekko-coord.ts"
printf '# change\n' >> "$PC073/.claude/tools/coord.py"
git -C "$PC073" add toolbox/gekko-coord.ts .claude/tools/coord.py
(cd "$PC073" && bash .githooks/pre-commit >/dev/null 2>&1); PC073_BLOCK_RC=$?
check "073A-T6 pre-commit bloquea cambios preparados en gekko-coord.ts y coord.py sin SECURITY-GUARDRAILS-SPEC.md" '[ "$PC073_BLOCK_RC" -eq 1 ]'
printf '\n<!-- spec update -->\n' >> "$PC073/specs/SECURITY-GUARDRAILS-SPEC.md"
git -C "$PC073" add specs/SECURITY-GUARDRAILS-SPEC.md
(cd "$PC073" && bash .githooks/pre-commit >/dev/null 2>&1); PC073_ALLOW_RC=$?
check "073A-T6 pre-commit aprueba cambios preparados cuando SECURITY-GUARDRAILS-SPEC.md también está preparada" '[ "$PC073_ALLOW_RC" -eq 0 ]'
rm -rf "$PC073"
# Spec 099 (REQ-WS-025): tools/gekko-endpoint.sh contra un servidor /v1/models local; todo el perfil vive en $EP.
EP="$W/endpoints099"; mkdir -p -m 700 "$EP/agent" "$EP/state"
cat > "$EP/srv.py" <<'PYEOF'
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"data": [{"id": "qwen3-32b"}, {"id": "llama-8b"}]}).encode() if self.path == "/v1/models" else b"{}"
        self.send_response(200 if self.path == "/v1/models" else 404)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(s.server_address[1]))
s.serve_forever()
PYEOF
python3 -I "$EP/srv.py" "$EP/port" & EP_SRV=$!
poll '[ -s "$EP/port" ]'
EP_URL="http://127.0.0.1:$(cat "$EP/port" 2>/dev/null)/v1"
printf '%s\n' '{"providers":{"primary":{"api":"openai-completions","baseUrl":"http://127.0.0.1:9/v1","apiKey":"${GEKKO_LLM_KEY}","models":[{"id":"m0"}]}}}' > "$EP/agent/models.json"
printf '%s\n' '{"aliases":[{"id":"sub-128k","target":"primary/m0"}]}' > "$EP/agent/modealias.json"
printf '%s\n' '{"maxConcurrent":1,"maxConcurrentForeground":1,"maxSubagentDepth":0,"backgroundByDefault":false}' > "$EP/agent/subagents.json"
printf 'GEKKO_LLM_URL=http://127.0.0.1:9/v1\nGEKKO_LLM_KEY=primary-token-1\n' > "$EP/state/env"; chmod 600 "$EP/state/env"
epe() { env PI_CODING_AGENT_DIR="$EP/agent" GEKKO_CRED_ENV="$EP/state/env" GEKKO_HITL_ENV="$EP/state/pi-hitl.env" GEKKO_WS_ROOT="$EP" bash "$REPO/tools/gekko-endpoint.sh" "$@"; }
epe set x --url "$EP_URL" --api-key=abc-secret > "$W/ep.out" 2> "$W/ep.err"; EP_RC=$?
check "099-EP gekko-endpoint.sh rechaza --api-key en argv (exit 2) sin eco del valor" '[ "$EP_RC" = 2 ] && grep -q "no pases secretos por argv" "$W/ep.err" && ! grep -q abc-secret "$W/ep.out" "$W/ep.err"'
check "099-EP probe descubre modelos del servidor local" '[ "$(epe probe "$EP_URL" | sort | tr "\n" " ")" = "llama-8b qwen3-32b " ]'
epe set basalt --url "$EP_URL" --no-key --default qwen3-32b > "$W/ep.out" 2> "$W/ep.err"; EP_RC=$?
check "099-EP set --no-key autodescubre modelos, guarda 'local' 0600 y fija el predeterminado" '[ "$EP_RC" = 0 ] && grep -q "GEKKO_BASALT_KEY=.local." "$EP/state/env" && [ "$(stat -c %a "$EP/state/env")" = 600 ] && grep -q "GEKKO_PROVIDER=.basalt." "$EP/state/pi-hitl.env" && grep -q "GEKKO_MODEL=.qwen3-32b." "$EP/state/pi-hitl.env" && grep -q "GEKKO_LLM_KEY=primary-token-1" "$EP/state/env"'
printf 'tok$1_2\n' | epe set basalt --url "$EP_URL" --models qwen3-32b --prompt-key --default qwen3-32b --subagent qwen3-32b > "$W/ep.out" 2> "$W/ep.err"; EP_RC=$?
check "099-EP set --prompt-key por stdin: models.json sólo lleva \${GEKKO_BASALT_KEY}, la clave sólo en cred_env, sin eco" '[ "$EP_RC" = 0 ] && grep -qF "\${GEKKO_BASALT_KEY}" "$EP/agent/models.json" && ! grep -qF "tok\$1_2" "$EP/agent/models.json" "$W/ep.out" "$W/ep.err" && grep -qF "GEKKO_BASALT_KEY='"'"'tok\$1_2'"'"'" "$EP/state/env" && [ "$(stat -c %a "$EP/state/env")" = 600 ] && grep -q "\"basalt\"" "$EP/agent/modealias.json"'
check "099-EP default <proveedor>/<modelo> --subagent actualiza pi-hitl.env y sub-128k" 'epe default basalt/qwen3-32b --subagent >/dev/null 2>&1 && grep -q "GEKKO_MODEL=.qwen3-32b." "$EP/state/pi-hitl.env" && python3 -c "import json,sys; a=json.load(open(sys.argv[1]))[\"aliases\"]; sys.exit(0 if any(x[\"id\"]==\"sub-128k\" and x[\"target\"]==\"basalt/qwen3-32b\" for x in a) else 1)" "$EP/agent/modealias.json"'
check "099-EP doctor sobre el perfil mutado valida models.json, entorno y sub-128k" 'D="$(env GEKKO_WS_ROOT="$EP" python3 -I -B "$REPO/tools/setup_profile.py" doctor 0.0.0 "$REPO" "$EP/agent" "$EP/state/pi-hitl.env" "$EP/state/env" "$EP/state/env" 2>&1)"; grep -q "\[OK\] models.json válido" <<<"$D" && grep -q "\[OK\] archivos de entorno declarativos válidos" <<<"$D" && grep -q "\[OK\] modealias.json contiene sub-128k" <<<"$D" && grep -q "\[OK\] subagents.json fija" <<<"$D"'
check "099-EP remove --remove-key elimina el proveedor y su clave sin tocar GEKKO_LLM_*" 'epe remove basalt --remove-key >/dev/null 2>&1 && ! grep -q basalt "$EP/agent/models.json" && ! grep -q GEKKO_BASALT_KEY "$EP/state/env" && grep -q "GEKKO_LLM_KEY=primary-token-1" "$EP/state/env" && grep -q "GEKKO_LLM_URL=" "$EP/state/env"'
kill "$EP_SRV" 2>/dev/null; wait "$EP_SRV" 2>/dev/null

# Spec 099 AC3: GEKKO_OVPN_SOURCE nace sólo en el lanzador (hitl-env | caller); lo heredado se descarta.
OVPN99="$W/src-099.ovpn"; printf 'dev tun\nremote 203.0.113.7 1194 udp\n' > "$OVPN99"
HITL99="$W/hitl-099.env"; printf 'export GEKKO_OVPN=%q\n' "$OVPN99" > "$HITL99"
launch_plain GEKKO_WORKSPACE=vpnws53 GEKKO_HITL_ENV="$HITL99"
check "099-AC3 GEKKO_OVPN en pi-hitl.env exporta GEKKO_OVPN_SOURCE=hitl-env" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_OVPN_SOURCE)" = hitl-env ]'
launch_plain GEKKO_WORKSPACE=vpnws53 GEKKO_OVPN="$OVPN99"
check "099-AC3 GEKKO_OVPN del entorno del llamador exporta GEKKO_OVPN_SOURCE=caller" '[ "$RC" = 0 ] && [ "$(pi_env GEKKO_OVPN_SOURCE)" = caller ]'
launch_plain GEKKO_WORKSPACE=vpnws53 GEKKO_OVPN_SOURCE=hitl-env
check "099-AC3 GEKKO_OVPN_SOURCE inyectada sin GEKKO_OVPN se descarta en drop_inherited" '[ "$RC" = 0 ] && ! pi_has GEKKO_OVPN_SOURCE'
fi # red

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
