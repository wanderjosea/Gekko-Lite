#!/usr/bin/env bash
# Una línea por hallazgo (stdout) sobre configuración de Pi del repo que el lanzador no puso: Pi la carga junto al guard
# mientras la carpeta esté confiada. Sólo avisa; no rehúsa (REQ-WS-015).
# Uso: tools/pi-config-warnings.sh <raíz del repo>
set -u
root="${1:?uso: pi-config-warnings.sh <raíz del repo>}"
agent_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
for entry in extensions SYSTEM.md APPEND_SYSTEM.md mcp.json; do
  if [ -e "$root/.pi/$entry" ]; then echo ".pi/$entry existe: Pi lo carga junto al guard"; fi
done
if [ -d "$agent_dir/extensions" ] && [ -n "$(ls -A -- "$agent_dir/extensions" 2>/dev/null)" ]; then
  echo "$agent_dir/extensions tiene archivos: Pi los carga junto al guard"
fi
# El arnés que se carga es el del árbol de trabajo, no el de HEAD: el operador desarrolla con el árbol sucio, así que sólo se avisa.
if git -C "$root" rev-parse --git-dir >/dev/null 2>&1; then
  changed="$({
    git -C "$root" status --porcelain --untracked-files=all -- toolbox tools .pi .githooks .claude/tools .claude/agents .claude/rules .claude/skills | sed -E 's/^.{3}//'
    git -C "$root" ls-files --others --ignored --exclude-standard -- .pi
  } 2>/dev/null | grep -v '^$' | sort -u)"
  guard="$(printf '%s\n' "$changed" | grep -Ex 'toolbox/(gekko-guard\.ts|guard/.*)' | tr '\n' ',' | sed 's/,$//; s/,/, /g')"
  if [ -n "$guard" ]; then echo "el guard difiere de HEAD: $guard"; fi
  if [ -n "$changed" ]; then
    echo "$(printf '%s\n' "$changed" | grep -c .) archivos del arnés (toolbox/ tools/ .pi/ .githooks/ .claude/) difieren de HEAD o están sin trackear: $(printf '%s\n' "$changed" | head -3 | tr '\n' ',' | sed 's/,$//; s/,/, /g')"
  fi
fi
[ -f "$root/.pi/settings.json" ] || exit 0
# lo comprometido en HEAD es la línea base; fuera de git o sin el archivo en HEAD, cualquier `packages`/`extensions` es de más
git -C "$root" show HEAD:.pi/settings.json 2>/dev/null | python3 -I -c '
import json, sys
def declared(text):
    try: data = json.loads(text)
    except ValueError: return None
    return {k: data[k] for k in ("packages", "extensions") if isinstance(data, dict) and k in data}
now = declared(open(sys.argv[1]).read())
before = declared(sys.stdin.read()) or {}
if now is None: print(".pi/settings.json no es JSON válido: no se pudo comparar con el repo")
elif now != before: print(".pi/settings.json declara " + " y ".join(sorted(k for k in now if now[k] != before.get(k))) + " distintos de los comprometidos: Pi los carga junto al guard")
' "$root/.pi/settings.json" || echo ".pi/settings.json no se pudo comparar con el repo"
