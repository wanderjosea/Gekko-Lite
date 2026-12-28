#!/usr/bin/env bash
# Gate local. Sin opciones: light + guard + ws. --full (CI y antes de un push): añade Reportes.
# --changed: sólo las suites que tocan los cambios desde la rama principal del remoto; sirve para iterar, no reemplaza el gate.
# --plan: lee rutas por stdin e imprime las suites que les tocarían, sin correr nada.
set -euo pipefail

mode="${1:-}"
case "$mode" in
  ""|--full|--changed|--plan) ;;
  *) echo "usage: tools/check.sh [--full|--changed|--plan]" >&2; exit 2 ;;
esac

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# Una ruta sin regla propia corre todo. Web omite guard: report-test ya corre los selftests de findings_web.
plan() {
  local path guard=0 ws=0 report=0
  while IFS= read -r path; do
    case "$path" in
      docs/*) ;;
      kb/*|specs/*) guard=1 ;;
      .claude/tools/findings_web_pkg/*|.claude/tools/findings_web_tests/*) ws=1 report=1 ;;
      tools/ws-test.sh) ws=1 ;;
      tools/report-test.sh) report=1 ;;
      toolbox/pdf/*) guard=1 ws=1 report=1 ;;
      toolbox/*.ts|toolbox/*.mjs) guard=1 ws=1 ;;
      *) guard=1 ws=1 report=1 ;;
    esac
  done
  printf 'light'
  [ "$guard" -eq 0 ] || printf ' guard'
  [ "$ws" -eq 0 ] || printf ' ws'
  [ "$report" -eq 0 ] || printf ' report'
  printf '\n'
}

changed_paths() {
  local base
  base="$(git merge-base HEAD "$(git rev-parse --verify -q origin/HEAD || echo origin/main)" 2>/dev/null)" || { echo "sin-base"; return; }
  git -c core.quotePath=false diff --name-only --no-renames "$base"
  git -c core.quotePath=false ls-files --others --exclude-standard
}

preflight() {
  local cmd missing="" cmds="git shellcheck node python3 tmux curl"
  case " $suites " in *" guard "*) cmds="$cmds pi" ;; esac
  for cmd in $cmds; do command -v "$cmd" >/dev/null 2>&1 || missing="$missing $cmd"; done
  [ -z "$missing" ] || { echo "check: faltan en el PATH:$missing" >&2; return 1; }
  case " $suites " in *" guard "*) ;; *) return 0 ;; esac
  node --no-warnings --experimental-strip-types -e '
    import(process.argv[1]).then((m) => m.piCoreDir()).catch((e) => { console.error("check: " + e.message); process.exit(1); });
  ' "$repo_root/toolbox/pi-core-selftest.ts"
}

light() {
  shellcheck -S warning setup.sh tools/pi-hitl.sh tools/gekko-sidebar.sh tools/gekko-op.sh tools/gekko-op-bin.sh tools/gekko-endpoint.sh tools/pi-config-warnings.sh tools/check.sh \
    .githooks/pre-commit .githooks/commit-msg .githooks/pre-push .githooks/test.sh
  python3 -I tools/i18n-check.py
  bash .githooks/test.sh
  python3 -I .claude/tools/sanitize_target_content.py --selftest
  python3 -I -B tools/setup_profile_selftest.py
  python3 -I -B tools/setup_compat_selftest.py
  python3 -I -B tools/setup_onboarding_selftest.py
  node --experimental-strip-types --test tools/ws-cli-structured.test.ts
  while IFS= read -r -d '' file; do
    node --experimental-strip-types --check "$file"
  done < <(find "$repo_root/toolbox" -type f -name '*.ts' ! -name '*.d.ts' -print0 | sort -z)
  if command -v ruff >/dev/null 2>&1; then ruff check --select E9,F63,F7,F82 .claude/tools tools
  else echo "SKIP: ruff no está instalado (CI sí lo corre)"; fi
}
guard() { cd /tmp && GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types "$repo_root/toolbox/gekko-guard.ts"; }
ws() { bash tools/ws-test.sh; }
report() { bash tools/report-test.sh; }

case "$mode" in
  --plan) plan; exit ;;
  --changed) suites="$(changed_paths | plan)" ;;
  --full) suites="light guard ws report" ;;
  *) suites="light guard ws" ;;
esac
echo "check: $suites"
preflight

logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT
trap 'trap - TERM; kill 0; exit 130' INT
failed="" pids=()
finish() { # finish <suite> <pid>
  local rc=0
  wait "$2" || rc=$?
  cat "$logs/$1"
  echo "check: $1 rc=$rc"
  [ "$rc" -eq 0 ] || failed="$failed $1"
}
# El guard mide tiempos: va a solas, después del resto. Con pocos núcleos, todo va en serie.
names=()
for suite in $suites; do
  [ "$suite" != guard ] || continue
  "$suite" >"$logs/$suite" 2>&1 &
  if [ "$(nproc)" -ge 8 ]; then names+=("$suite"); pids+=("$!"); else finish "$suite" "$!"; fi
done
for i in "${!names[@]}"; do finish "${names[$i]}" "${pids[$i]}"; done
case " $suites " in *" guard "*) guard >"$logs/guard" 2>&1 & finish guard "$!" ;; esac

[ -z "$failed" ] || { echo "check: FALLÓ:$failed" >&2; exit 1; }
if [ "$mode" = --changed ]; then
  echo "check: verde para iterar. Antes del push: tools/check.sh --full, y tools/toolbox-test.sh a solas si tocaste la contención."
fi
