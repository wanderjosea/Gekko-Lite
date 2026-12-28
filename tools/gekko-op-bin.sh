#!/usr/bin/env bash
# Compila/cachea el motor estático de gekko-op y lo ejecuta con el lock ya cerrado.
set -euo pipefail

for _fd_path in /proc/self/fd/*; do
  _fd="${_fd_path##*/}"
  if [ "$_fd" -gt 3 ] 2>/dev/null; then eval "exec ${_fd}<&-" 2>/dev/null || true; fi
done

[ "$#" -ge 2 ] || { echo "uso: tools/gekko-op-bin.sh <op_bin_dir> <args del binario...>" >&2; exit 2; }
op_bin_dir="$1"
shift
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="$repo_root/tools/gekko-op-go"
script="$repo_root/tools/gekko-op-bin.sh"
bin="$op_bin_dir/gekko-op"
lockfile="$op_bin_dir/../op-bin.lock"
gocache="${XDG_CACHE_HOME:-$HOME/.cache}/go-build"

[ ! -L "$op_bin_dir" ] && [ -d "$op_bin_dir" ] || {
  echo "gekko-op-bin: directorio op-bin inválido: $op_bin_dir" >&2
  exit 1
}

go_version="$(GOTOOLCHAIN=local go version 3<&-)"
files=("$script")
while IFS= read -r file; do files+=("$file"); done < <(find "$source_dir" -maxdepth 1 -type f -print 3<&- | LC_ALL=C sort 3<&-)
sha="$({
  printf '%s\0' "$go_version"
  for file in "${files[@]}"; do
    printf '%s\0' "${file#"$repo_root"/}"
    command cat -- "$file"
  done
} 3<&- | sha256sum 3<&- | awk '{print $1}' 3<&-)"

(
  flock -w 60 9 || { echo "gekko-op-bin: timeout esperando el lock de compilación" >&2; exit 1; }
  current=""
  if [ -x "$bin" ]; then current="$("$bin" --build-id 2>/dev/null || true)"; fi
  if [ "$current" != "$sha" ]; then
    tmp="$op_bin_dir/.gekko-op.tmp.$$"
    trap 'rm -f -- "$tmp"' EXIT
    (
      cd -- "$source_dir"
      env -i PATH="$PATH" HOME="$HOME" GOCACHE="$gocache" GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off \
        GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false \
        -ldflags "-X main.buildID=$sha" -o "$tmp" .
    )
    chmod 0755 -- "$tmp"
    mv -f -- "$tmp" "$bin"
    trap - EXIT
  fi
  if [ "${1:-}" = selftest ]; then
    if ! test_output="$(cd -- "$source_dir" && GOTOOLCHAIN=local go test ./... 2>&1)"; then
      printf '%s\n' "$test_output" >&2
      exit 1
    fi
  fi
) 9>"$lockfile" 3<&-

exec "$bin" "$@"
