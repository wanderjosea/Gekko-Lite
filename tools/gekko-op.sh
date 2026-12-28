#!/usr/bin/env bash
# Acceso del operador a la red filtrada de la toolbox (spec 051/098):
#   tools/gekko-op.sh socks  <ws> [--dns IPv4] [--allow-public-dns] [--port 1080] [--http-port N] [--watch-stdin]
#   tools/gekko-op.sh forward <ws> [--dns IPv4] [--allow-public-dns] <[bind:]target:port>...
#   tools/gekko-op.sh browser <ws> [--dns IPv4] [--allow-public-dns] [--port N] [url]
#   tools/gekko-op.sh shell  <ws> [cmd...]        # shell CLI aislada en gekko-op-<ws> (cwd /root; workspace en $GEKKO_WORKSPACE_DIR)
#   tools/gekko-op.sh status <ws>                 # estado de gekko-net/gekko-op/gekko-tb y VPN
#   tools/gekko-op.sh stop   <ws> [--all]         # detiene gekko-op-<ws> (--all: también gekko-net-<ws> si gekko-tb está ausente o detenido)
set -euo pipefail

drop_inherited() {
  unset GEKKO_EGRESS_SCOPE GEKKO_EGRESS_HOSTS NODE_OPTIONS BASH_ENV ENV PYTHONPATH PYTHONHOME PYTHONSTARTUP \
    GOFLAGS GOENV GOWORK GOTOOLCHAIN GODEBUG \
    DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG \
    GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_EXEC_PATH
  local inherited
  while IFS= read -r inherited; do unset "$inherited"; done < <(compgen -e | grep '^GIT_CONFIG' || true)
}
drop_inherited

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat >&2 <<'EOF'
uso:
  tools/gekko-op.sh socks  <workspace> [--dns <ipv4>] [--allow-public-dns] [--port 1080] [--http-port <puerto>] [--watch-stdin]
  tools/gekko-op.sh forward <workspace> [--dns <ipv4>] [--allow-public-dns] <[bind_port:]target:target_port>...
  tools/gekko-op.sh browser <workspace> [--dns <ipv4>] [--allow-public-dns] [--port N] [url]
  tools/gekko-op.sh shell  <workspace> [comando...]
  tools/gekko-op.sh status <workspace>
  tools/gekko-op.sh stop   <workspace> [--all]

Si omitís <workspace>, se usa GEKKO_WORKSPACE del entorno (cuando no es 'none').
Variables opcionales: GEKKO_OVPN=/ruta/a.ovpn, GEKKO_OP_SOCKS_PORT=1080, GEKKO_TOOLBOX_IMAGE.
EOF
  exit 2
}

case "$(node -p 'process.features.typescript' 2>/dev/null || true)" in strip|transform) ;; *)
  echo "error: gekko-op necesita un node con soporte TypeScript (el actual: $(node --version 2>/dev/null || echo 'ausente'))." >&2
  exit 1 ;;
esac
ws_cli() { node --no-warnings --experimental-strip-types "$repo_root/toolbox/gekko-workspace.ts" "$@"; }

cmd="${1:-}"
[ -n "$cmd" ] || usage
shift

ws=""
payload_first=0
if [[ "$cmd" == forward || "$cmd" == browser ]] && [ $# -gt 0 ] && [[ "$1" == -* || "$1" == *:* ]]; then
  payload_first=1
elif [ "$cmd" = browser ] && [ $# -eq 0 ]; then
  payload_first=1
fi
if [ "$payload_first" -eq 0 ] && [ $# -gt 0 ] && [[ "$1" != -* ]]; then
  ws="$1"
  shift
elif [ -n "${GEKKO_WORKSPACE:-}" ] && [ "$GEKKO_WORKSPACE" != "none" ]; then
  ws="$GEKKO_WORKSPACE"
else
  usage
fi

ws_dir="$(ws_cli check "$ws")" || exit 1
mode="$(ws_cli mode "$ws")" || exit 1

ensure_op() {
  if [ "$mode" != "toolbox" ]; then
    echo "error: el workspace '$ws' está en modo '$mode': el acceso del operador sólo aplica en modo 'toolbox'." >&2
    exit 1
  fi
  if [ -L "$ws_dir/.pi-sessions" ]; then
    echo "error: '$ws_dir/.pi-sessions' es un enlace simbólico; reemplázalo por un directorio real." >&2
    exit 1
  fi
  mkdir -p -- "$ws_dir/.pi-sessions"
  chmod 700 -- "$ws_dir/.pi-sessions"
  local line
  line="$(ws_cli op "$ws")" || exit 1
  IFS=$'\t' read -r op_id net_id sock_dir vpn_state policy_token <<< "$line"
  if [[ ! "$op_id" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$net_id" =~ ^[0-9a-f]{64}$ ]] || [ -z "$sock_dir" ] || [[ ! "$policy_token" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "error: respuesta inesperada de gekko-workspace op." >&2
    exit 1
  fi
  if [ "$vpn_state" = "vpn" ]; then
    local ovpn_conflict_warn
    ovpn_conflict_warn="$(ws_cli ovpn-conflicts "$ws" 2>/dev/null || true)"
    [ -z "$ovpn_conflict_warn" ] || echo "[gekko-op] AVISO: $ovpn_conflict_warn" >&2
  fi
}

ensure_op_bin() {
  op_bin_dir="$(ws_cli op-bin-dir)" || exit 1
  bash "$repo_root/tools/gekko-op-bin.sh" "$op_bin_dir" --build-id >/dev/null || exit 1
}

confirm_dns() {
  local dns_ip="$1" allow_public="$2" verdict
  [ -n "$dns_ip" ] || return 0
  verdict="$(bash "$repo_root/tools/gekko-op-bin.sh" "$op_bin_dir" --check-dns --policy-fd 3 "$dns_ip" 3< <(printf "%s" "$policy_token"))" || exit 1
  if [ "$verdict" = public ] && [ "$allow_public" -ne 1 ]; then
    if [ ! -t 0 ]; then
      echo "error: DNS público fuera de scope puede filtrar nombres; usa TTY para confirmar o --allow-public-dns." >&2
      exit 1
    fi
    printf "[gekko-op] DNS público %s puede filtrar nombres. ¿Continuar? [s/N] " "$dns_ip" >&2
    read -r answer
    case "$answer" in s|S|si|sí|SI|SÍ) ;; *) echo "[gekko-op] cancelado." >&2; exit 1 ;; esac
  fi
}

# Distingue ausente (No such object/container) de error/timeout para fallar cerrado en stop --all.
inspect_state() {
  local cname="$1" out err rc=0
  err="$(mktemp)"
  out="$(timeout 5 docker inspect --type container --format '{{.Id}} {{.State.Running}} {{.HostConfig.NetworkMode}}' "$cname" 2>"$err")" || rc=$?
  if [ "$rc" -ne 0 ]; then
    if grep -qiE 'no such (object|container)' "$err"; then
      rm -f -- "$err"; printf 'ausente\t\t\n'
    else
      rm -f -- "$err"; printf 'error\t\t\n'
    fi
    return 0
  fi
  rm -f -- "$err"
  local id running netmode
  read -r id running netmode <<< "$out"
  if [[ ! "$id" =~ ^[0-9a-f]{64}$ ]]; then
    printf 'desconocido\t\t\n'
    return 0
  fi
  if [ "$running" = "true" ]; then printf 'en marcha\t%s\t%s\n' "$id" "$netmode"
  else printf 'detenido\t%s\t%s\n' "$id" "$netmode"; fi
}

case "$cmd" in
  socks)
    port="${GEKKO_OP_SOCKS_PORT:-1080}"
    http_port=""
    dns_ip=""; allow_public=0; watch_stdin=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --port|-p)
          [ $# -ge 2 ] || usage
          port="$2"; shift 2 ;;
        --http-port)
          [ $# -ge 2 ] || usage
          http_port="$2"; shift 2 ;;
        --dns)
          [ $# -ge 2 ] || usage
          dns_ip="$2"; shift 2 ;;
        --allow-public-dns)
          allow_public=1; shift ;;
        --watch-stdin)
          watch_stdin=1; shift ;;
        *) usage ;;
      esac
    done
    if [ -n "$http_port" ]; then
      if [[ ! "$http_port" =~ ^[1-9][0-9]*$ ]] || [ "$http_port" -gt 65535 ]; then
        echo "error: --http-port debe ser un entero decimal entre 1 y 65535." >&2
        exit 2
      fi
      if [[ "$port" =~ ^[1-9][0-9]*$ ]] && [ "$http_port" -eq "$port" ]; then
        echo "error: --http-port no puede ser igual a --port ($port)." >&2
        exit 2
      fi
    fi
    ensure_op_bin
    ensure_op
    confirm_dns "$dns_ip" "$allow_public"
    echo "[gekko-op] workspace=$ws · contenedor=gekko-op-$ws (${op_id:0:12}) · red=gekko-net-$ws · VPN=$vpn_state" >&2
    echo "[gekko-op] Burp: Settings -> Network -> Connections -> SOCKS proxy 127.0.0.1:$port (+ Do DNS lookups over SOCKS)" >&2
    [ -z "$http_port" ] || echo "[gekko-op] HTTP CONNECT: 127.0.0.1:$http_port (solo método CONNECT, misma política que SOCKS5)" >&2
    echo "[gekko-op] Ctrl-C cierra sólo el puente; gekko-net-$ws y gekko-tb-$ws siguen activos." >&2
    bridge_args=(serve --policy-fd 3 --op-id "$op_id" --sock-dir "$sock_dir" --host 127.0.0.1 --port "$port")
    [ -z "$http_port" ] || bridge_args+=(--http-port "$http_port")
    [ -z "$dns_ip" ] || bridge_args+=(--dns "$dns_ip")
    [ "$watch_stdin" -eq 0 ] || bridge_args+=(--watch-stdin)
    exec bash "$repo_root/tools/gekko-op-bin.sh" "$op_bin_dir" "${bridge_args[@]}" 3< <(printf "%s" "$policy_token")
    ;;

  forward)
    dns_ip=""; allow_public=0; specs=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --dns) [ $# -ge 2 ] || usage; dns_ip="$2"; shift 2 ;;
        --allow-public-dns) allow_public=1; shift ;;
        --*) usage ;;
        *) specs+=("$1"); shift ;;
      esac
    done
    [ ${#specs[@]} -gt 0 ] || usage
    ensure_op_bin; ensure_op; confirm_dns "$dns_ip" "$allow_public"
    args=(forward --policy-fd 3 --op-id "$op_id" --sock-dir "$sock_dir")
    [ -z "$dns_ip" ] || args+=(--dns "$dns_ip")
    exec bash "$repo_root/tools/gekko-op-bin.sh" "$op_bin_dir" "${args[@]}" -- "${specs[@]}" 3< <(printf "%s" "$policy_token")
    ;;

  browser)
    dns_ip=""; allow_public=0; port=0; url=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --dns) [ $# -ge 2 ] || usage; dns_ip="$2"; shift 2 ;;
        --allow-public-dns) allow_public=1; shift ;;
        --port) [ $# -ge 2 ] || usage; port="$2"; shift 2 ;;
        --*) usage ;;
        *) [ -z "$url" ] || usage; url="$1"; shift ;;
      esac
    done
    ensure_op_bin; ensure_op; confirm_dns "$dns_ip" "$allow_public"
    args=(browser --policy-fd 3 --op-id "$op_id" --sock-dir "$sock_dir" --workspace "$ws_dir" --port "$port")
    [ -z "$dns_ip" ] || args+=(--dns "$dns_ip")
    if [ -n "$url" ]; then exec bash "$repo_root/tools/gekko-op-bin.sh" "$op_bin_dir" "${args[@]}" -- "$url" 3< <(printf "%s" "$policy_token"); fi
    exec bash "$repo_root/tools/gekko-op-bin.sh" "$op_bin_dir" "${args[@]}" -- 3< <(printf "%s" "$policy_token")
    ;;

  shell)
    ensure_op
    echo "[gekko-op] shell aislada en gekko-op-$ws (${op_id:0:12}) · red=gekko-net-$ws · VPN=$vpn_state" >&2
    echo "[gekko-op] cwd inicial: /root (workspace montado en \$GEKKO_WORKSPACE_DIR=$ws_dir); salir no detiene gekko-net ni gekko-tb." >&2
    tty_flags=(-i)
    [ -t 0 ] && [ -t 1 ] && tty_flags=(-it)
    if [ $# -gt 0 ]; then
      [ "$1" = "--" ] && shift
      [ $# -gt 0 ] || usage
      exec docker exec "${tty_flags[@]}" -w /root -e "GEKKO_WORKSPACE_DIR=$ws_dir" "$op_id" "$@"
    fi
    exec docker exec "${tty_flags[@]}" -w /root -e "GEKKO_WORKSPACE_DIR=$ws_dir" "$op_id" bash
    ;;

  status)
    [ $# -eq 0 ] || usage
    echo "workspace : $ws ($mode)"
    if [ "$mode" = "toolbox" ]; then
      eg="$(ws_cli egress "$ws" 2>/dev/null || echo '?')"
      ov="$(ws_cli ovpn "$ws" 2>/dev/null || true)"
      if [ "$eg" = "internet" ]; then echo "red       : internet (LAN bloq.)"
      elif [ -n "${GEKKO_OVPN:-}" ]; then echo "red       : VPN ($(basename -- "$GEKKO_OVPN")) (override GEKKO_OVPN)"
      elif [ -n "$ov" ]; then echo "red       : VPN ($(basename -- "$ov"))"
      else echo "red       : sólo scope"; fi
    fi
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker    : no instalado"
      exit 0
    fi
    IFS=$'\t' read -r net_st net_id _ < <(inspect_state "gekko-net-$ws")
    IFS=$'\t' read -r op_st  op_id  _ < <(inspect_state "gekko-op-$ws")
    IFS=$'\t' read -r tb_st  tb_id  _ < <(inspect_state "gekko-tb-$ws")
    echo "gekko-net : $net_st ${net_id:+(${net_id:0:12})}"
    echo "gekko-op  : $op_st ${op_id:+(${op_id:0:12})}"
    echo "gekko-tb  : $tb_st ${tb_id:+(${tb_id:0:12})}"
    if [ "$net_st" = "en marcha" ] && [[ "$net_id" =~ ^[0-9a-f]{64}$ ]]; then
      tun_ip="$(timeout 5 docker exec "$net_id" sh -c 'ip -4 -o addr show dev tun0 2>/dev/null | awk "{print \$4}"' 2>/dev/null || true)"
      if [[ ! "$tun_ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]]; then tun_ip=""; fi
      echo "tun0      : ${tun_ip:-inactiva}"
    fi
    ;;

  stop)
    stop_all=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --all) stop_all=1; shift ;;
        *) usage ;;
      esac
    done
    command -v docker >/dev/null 2>&1 || { echo "error: docker no está instalado." >&2; exit 1; }
    IFS=$'\t' read -r net_st net_id _ < <(inspect_state "gekko-net-$ws")
    IFS=$'\t' read -r op_st  op_id  op_net < <(inspect_state "gekko-op-$ws")
    if [ "$op_st" = "en marcha" ] && [[ "$op_id" =~ ^[0-9a-f]{64}$ ]]; then
      if [ -n "$net_id" ] && [ "$op_net" != "container:$net_id" ]; then
        echo "error: gekko-op-$ws (${op_id:0:12}) no está unido a gekko-net-$ws (${net_id:0:12}): no se toca." >&2
        exit 1
      fi
      docker stop "$op_id" >/dev/null
      echo "[gekko-op] detenido gekko-op-$ws (${op_id:0:12})." >&2
    else
      echo "[gekko-op] gekko-op-$ws ya estaba $op_st." >&2
    fi
    if [ "$stop_all" -eq 1 ]; then
      IFS=$'\t' read -r tb_st _ _ < <(inspect_state "gekko-tb-$ws")
      if [ "$tb_st" != "ausente" ] && [ "$tb_st" != "detenido" ]; then
        echo "[gekko-op] gekko-tb-$ws está '$tb_st': no se detiene gekko-net-$ws (usa /gekko-toolbox off en Pi)." >&2
        exit 1
      fi
      if [ "$net_st" = "en marcha" ] && [[ "$net_id" =~ ^[0-9a-f]{64}$ ]]; then
        docker stop "$net_id" >/dev/null
        echo "[gekko-op] detenido gekko-net-$ws (${net_id:0:12})." >&2
      else
        echo "[gekko-op] gekko-net-$ws ya estaba $net_st." >&2
      fi
    fi
    ;;

  *)
    usage ;;
esac
