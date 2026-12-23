#!/usr/bin/env bash
# Manual QA only. The private suite owns the disposable store, VM, lock and
# resource scope. Never fall back to Podman on the operator's account.
set -euo pipefail
umask 077
cases=(montajes limites recursos local terminacion documento medir)
case ${1:-} in
  all) ;;
  montajes|limites|recursos|local|terminacion|documento|medir) cases=("$1") ;;
  *) echo "Uso: bash tools/pdf-test.sh {montajes|limites|recursos|local|terminacion|documento|medir|all} ARNÉS SHA256" >&2; exit 64 ;;
esac
if [[ $# != 3 || $2 != /* || ! -f $2 || -L $2 || ! -O $2 || ! $3 =~ ^[a-f0-9]{64}$ ]]; then
  echo 'Se requiere el arnés Bash privado revisado de la prueba aislada y su SHA-256.' >&2
  exit 64
fi
cd "$(dirname "$0")/.."
for phase in "${cases[@]}"; do
  [[ $(sha256sum -- "$2") == "$3  $2" ]] || { echo "El arnés cambió." >&2; exit 1; }
  echo "P $phase"
  bash "$2" "$phase"
done
