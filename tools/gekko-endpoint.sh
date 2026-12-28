#!/usr/bin/env bash
# Gestor de endpoints LLM del operador (spec 099, REQ-WS-025):
#   tools/gekko-endpoint.sh list [--json]
#   tools/gekko-endpoint.sh probe <proveedor|url>
#   tools/gekko-endpoint.sh set <proveedor> --url <baseUrl> [--models m1,m2] [--key-var GEKKO_X_KEY] [--prompt-key|--no-key] [--default [modelo]] [--subagent [modelo]]
#   tools/gekko-endpoint.sh default <proveedor>/<modelo> [--subagent]
#   tools/gekko-endpoint.sh remove <proveedor> [--remove-key]
# La clave se pide con --prompt-key (read -s o stdin) y viaja por el FD 3: jamás por argv ni por el entorno.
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
cli=(node --no-warnings --experimental-strip-types "$repo_root/toolbox/gekko-endpoint-cli.ts")

args=()
prompt_key=0
for arg in "$@"; do
  case "$arg" in
    --api-key|--api-key=*)
      echo "error: no pases secretos por argv; usa --prompt-key" >&2
      exit 2 ;;
    --prompt-key) prompt_key=1 ;;
    *) args+=("$arg") ;;
  esac
done

if [ "$prompt_key" -eq 1 ]; then
  _key=""
  if [ -t 0 ]; then
    IFS= read -r -s -p "API key: " _key
    echo >&2
  else
    IFS= read -r _key || true
  fi
  if [ -z "$_key" ]; then
    echo "error: clave vacía" >&2
    exit 2
  fi
  "${cli[@]}" "${args[@]}" --key-fd3 3<<<"$_key"
else
  "${cli[@]}" "${args[@]}"
fi
