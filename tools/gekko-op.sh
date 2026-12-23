#!/usr/bin/env bash
# Acceso del operador a la red filtrada de la toolbox (spec 051):
#   tools/gekko-op.sh socks  <ws> [--port 1080]   # puente SOCKS5 en 127.0.0.1:<puerto> (mismo UID)
#   tools/gekko-op.sh shell  <ws> [cmd...]        # shell CLI aislada en gekko-op-<ws> (cwd /root; workspace en $GEKKO_WORKSPACE_DIR)
#   tools/gekko-op.sh status <ws>                 # estado de gekko-net/gekko-op/gekko-tb y VPN
#   tools/gekko-op.sh stop   <ws> [--all]         # detiene gekko-op-<ws> (--all: también gekko-net-<ws> si gekko-tb está ausente o detenido)
set -euo pipefail

drop_inherited() {
  unset GEKKO_EGRESS_SCOPE GEKKO_EGRESS_HOSTS NODE_OPTIONS BASH_ENV ENV PYTHONPATH PYTHONHOME PYTHONSTARTUP \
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
  tools/gekko-op.sh socks  <workspace> [--port 1080]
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
if [ $# -gt 0 ] && [[ "$1" != -* ]]; then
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
  IFS=$'\t' read -r op_id net_id sock_dir vpn_state <<< "$line"
  if [[ ! "$op_id" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$net_id" =~ ^[0-9a-f]{64}$ ]] || [ -z "$sock_dir" ]; then
    echo "error: respuesta inesperada de gekko-workspace op." >&2
    exit 1
  fi
  if [ "$vpn_state" = "vpn" ]; then
    local ovpn_conflict_warn
    ovpn_conflict_warn="$(ws_cli ovpn-conflicts "$ws" 2>/dev/null || true)"
    [ -z "$ovpn_conflict_warn" ] || echo "[gekko-op] AVISO: $ovpn_conflict_warn" >&2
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
    while [ $# -gt 0 ]; do
      case "$1" in
        --port|-p)
          [ $# -ge 2 ] || usage
          port="$2"; shift 2 ;;
        *) usage ;;
      esac
    done
    ensure_op
    echo "[gekko-op] workspace=$ws · contenedor=gekko-op-$ws (${op_id:0:12}) · red=gekko-net-$ws · VPN=$vpn_state" >&2
    echo "[gekko-op] Burp: Settings -> Network -> Connections -> SOCKS proxy 127.0.0.1:$port (+ Do DNS lookups over SOCKS)" >&2
    echo "[gekko-op] Ctrl-C cierra sólo el puente; gekko-net-$ws y gekko-tb-$ws siguen activos." >&2
    exec python3 -I "$repo_root/tools/gekko-op-socks.py" --op-id "$op_id" --sock-dir "$sock_dir" --host 127.0.0.1 --port "$port"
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
