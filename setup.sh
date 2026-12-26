#!/usr/bin/env bash
# Bootstrap de Pi y del perfil Gekko HITL para esta cuenta de operador.
# Re-ejecutable. Gekko posee el provider `provider`, el alias sub-128k y subagents.json;
# guarda el estado previo en el diario privado y deja otros providers intactos.
# Perfil de pi-hitl.sh: provider `provider` + el modelo GEKKO_MODEL (obligatorio), contexto 256k
# (262144) y maxTokens 32k (32768); subagentes siempre en foreground.
set -euo pipefail

if [[ ${1:-} == --pdf-help ]]; then
  cat <<'PDF_HELP'
PDF local opcional · ejecutá Gekko como usuario normal

Equipo nuevo
  Copiá render.oci.tar junto a setup.sh y ejecutá
    ./setup.sh --pdf
  También podés indicar la ruta del archivo en un disco externo
    ./setup.sh --pdf "/ruta al archivo/render.oci.tar"
  Respondé «s» para habilitarlo o Enter para posponerlo. No necesitás
  configurar un modelo. El archivo no se descarga ni se publica.
  Si falta Podman en Kali x86_64, se comprueba primero el archivo y
  se usa sudo sólo para APT. Los paquetes pueden necesitar conexión.
  El paquete validado es podman=5.8.10+ds1-1. En Fedora 44 se necesita
  el Podman 5.8.4-1.fc44 ya instalado. No se reemplaza un binario distinto.
  Se requiere sesión local de usuario, cgroup v2 y rangos subuid/subgid.
  El asistente puede crear el almacén rootless y comprueba el resultado
  generando un PDF de ejemplo en memoria. Si falla, «Exportar PDF»
  sigue disponible para imprimir desde el navegador.

Instalación fuera del servidor
  La construcción se hace aparte, en un entorno sintético aislado. Usá sólo
  el OCI aprobado tras B, M3, M4, I2 y los controles finales. Cotejá SHA-256,
  ID completo y digest con pdf_release.py. Otra imagen exige repetir la
  validación. No cambies los pines para resolver una diferencia.
  Guardá el archivo original en toolbox/.pdf-release/render.oci.tar, sin
  enlaces, de tu UID, modo 0600 o 0400 y directorio .pdf-release 0700.
  Cuando inicies Gekko en una terminal con reportes habilitados, si falta
  la imagen, te preguntará si querés instalarla. Respondé «s» para aceptar
  o Enter para continuar sin instalar. Con la imagen presente no pregunta.
  Para instalarla manualmente con los módulos detenidos, ejecutá
    make -C toolbox build-pdf
  Sólo importa esos bytes al almacén existente de Podman local sin root.
  El almacén persistente debe existir. Podman puede recrear la carpeta
  temporal de la sesión. Ambas deben pertenecer a tu UID y no permitir
  escritura a terceros. Reservá memoria para una copia sellada del OCI.
  El instalador verifica las rutas, cgroup v2 con cpu/memory/pids y, tras la carga, ID y
  digest. No descarga, reconstruye ni activa. Cada llamada valida el binario,
  la configuración propia, FIPS desactivado y la política vacía privada
  /run/user/<uid>/gekko-pdf-policy/empty (0700 en la carpeta, 0600 en el
  archivo). La instalación y el arranque crean lo ausente en exclusiva.
  Si hay errores o cambios, detenete. No alteres FIPS ni repares enlaces.

Activación a cargo del operador
  Sólo tras los controles aprobados, desde tu sesión habitual de tmux y con
  el almacén local, hacé la primera descarga con un reporte sintético.
  Durante esa corrida registrá el ID y digest de imagen y leé en la hoja
  cgroup del proceso del motor memory.max, memory.swap.max, cpu.max y
  pids.max. Compará memoria, swap cero, cuota/período de CPU y procesos con
  536870912 bytes, 0, una CPU y 64 procesos. No los deduzcas de systemctl.
  Sin un PDF válido y los límites comprobados, mantené la descarga
  deshabilitada y usá
  «Exportar PDF» para imprimir. No uses datos de clientes en esta prueba.

Recuperación manual independiente
  Detené todos los módulos de tu UID e impedí que se relancen. Comprobá
  que terminaron los clientes que podían crear PDF. Si hay actividad,
  transición o duda, esperá el fin autónomo y volvé a comprobar. Ni el
  tiempo ni una lista vacía demuestran que un arranque pendiente terminó.
    make -C toolbox recover-pdf
  Confirmá sólo si se mantiene esa exclusión. Bajo el turno exclusivo se
  verifican /run/user/<uid> 0700 y gekko-pdf.lock regular 0600 de tu UID,
  sin enlaces. Con las mismas protecciones se listan todos los estados.
  Sólo se admite un residual detenido, con nombre exacto del listado
  gekko-pdf-[0-9a-f]{32}, ID, imagen, digest y estado verificados dos veces.
  Con marca pendiente P debe coincidir también su nombre. La marca libre L
  o ilegible no identifica al residual. Confirmá el nombre sólo si es tuyo.
  Se retira sólo ese nombre, sin fuerza. Se vuelve a comprobar la ausencia
  de contenedores PDF y de creaciones pendientes antes de retirar únicamente
  el candado bajo exclusión. Reiniciá el módulo sólo tras el éxito. Ante
  fallo o duda conservá el candado. Nunca lo borres a mano ni hagas una
  limpieza global.
PDF_HELP
  exit 0
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
setup_pdf() {
  /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 /usr/bin/python3 -IB "$repo_root/toolbox/pdf/install.py" setup "$@"
}
if [[ ${1:-} == --pdf ]]; then
  shift
  [[ ${GEKKO_SETUP_CHECK_ONLY:-} != 1 ]] || exit 0
  setup_pdf "$@"
  exit 0
fi
pi_version_required="1.12.0"
cfg_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
env_file="$repo_root/.gekko-state/env"
model="${GEKKO_MODEL:-}"

say() { printf '[gekko-setup] %s\n' "$*"; }
err() { printf '[gekko-setup] error: %s\n' "$*" >&2; }
pi_ver() { python3 -IB "$repo_root/tools/setup_compat.py" --pi-version; }
pi_path() { printf '%q' "$(command -v pi || echo ausente)"; }
revision() {
  local top sha dirty
  top="$(git -C "$repo_root" rev-parse --show-toplevel 2>/dev/null)" || top=""
  if [ "$top" != "$repo_root" ]; then say "revisión indeterminada"; return; fi
  sha="$(git -C "$repo_root" rev-parse --verify HEAD 2>/dev/null)" || { say "revisión indeterminada"; return; }
  dirty="$(GIT_OPTIONAL_LOCKS=0 git -C "$repo_root" -c core.fsmonitor=false status --porcelain 2>/dev/null)" || { say "revisión $sha; estado local sin verificar"; return; }
  if [ -n "$dirty" ]; then say "revisión $sha, con cambios locales"; else say "revisión $sha, árbol limpio"; fi
}

setup_mode=install
case "${1:-}" in
  --revision) revision; exit 0 ;;
  --check-only) export GEKKO_SETUP_CHECK_ONLY=1 ;;
  --compat-check)
    shift
    candidate="$repo_root"
    if [ "$#" -gt 0 ] && [ "$1" != --evidence ]; then candidate="$1"; shift; fi
    exec python3 -I -B "$repo_root/tools/setup_compat.py" "$repo_root" "$candidate" "$@"
    ;;
  --profile-status)
    exec python3 -I -B "$repo_root/tools/setup_profile.py" status "$cfg_dir" "$env_file" "$repo_root" -
    ;;
  --postgres-status) shift; exec python3 -I "$repo_root/.claude/tools/findings.py" migration status --root "$repo_root" "$@" ;;
  --update) setup_mode=update ;;
  --recover-profile)
    [ "$#" -eq 2 ] || { err "usá --recover-profile seguido del ID de operación"; exit 2; }
    exec python3 -I -B "$repo_root/tools/setup_profile.py" rollback "$cfg_dir" "$env_file" "$repo_root" "$2"
    ;;
  --resume-profile)
    [ "$#" -eq 2 ] || { err "usá --resume-profile seguido del ID de operación"; exit 2; }
    exec python3 -I -B "$repo_root/tools/setup_profile.py" resume "$cfg_dir" "$env_file" "$repo_root" "$2"
    ;;
  "") ;;
  *) err "opción de setup desconocida"; exit 2 ;;
esac
# Lee un valor `export KEY="..."` ya guardado, sin sourcear el archivo.
saved() { [ -f "$env_file" ] || return 0; sed -n "s/^export $1=\"\(.*\)\"\$/\1/p" "$env_file" | head -1; }

for cmd in node npm tmux git python3; do
  command -v "$cmd" >/dev/null 2>&1 || { err "falta $cmd (instalá: sudo apt install -y nodejs npm tmux git python3)"; exit 1; }
done

# Docker y ACL sólo se necesitan si el workspace usa shells dentro de toolbox.
toolbox_missing=()
command -v docker >/dev/null 2>&1 || toolbox_missing+=(docker)
command -v setfacl >/dev/null 2>&1 || toolbox_missing+=(setfacl)
if [ "${#toolbox_missing[@]}" -gt 0 ]; then
  say "modo OS disponible; modo toolbox requiere: ${toolbox_missing[*]} (no son necesarios para modo OS)"
fi

# Versiones mínimas (spec 008 AC16): el rail necesita tmux >= 3.2 y node >= 22.19.
# Solo bash (regex), sin utilidades externas; "next-3.5" cuenta como 3.5.
ver_ge() { [[ "$1" =~ ([0-9]+)\.([0-9]+) ]] || return 1; (( BASH_REMATCH[1] > $2 || (BASH_REMATCH[1] == $2 && BASH_REMATCH[2] >= $3) )); }
ver_ge "$(tmux -V 2>/dev/null)" 3 2 || { err "tmux >= 3.2 requerido; detectado '$(tmux -V 2>/dev/null)' (instalá/actualizá: sudo apt install -y tmux)"; exit 1; }
ver_ge "$(node --version 2>/dev/null)" 22 19 || { err "node >= 22.19 requerido; detectado '$(node --version 2>/dev/null)' (instalá: https://nodejs.org o nvm install 22)"; exit 1; }
# El node de Debian/Kali se compila sin soporte TypeScript: la versión alcanza pero el rail no arranca.
if [ "$(node -p 'process.features.typescript' 2>/dev/null)" = false ]; then
  no_ts_msg="este node ($(node --version)) no ejecuta TypeScript (típico del paquete de Debian/Kali); instalá el oficial: nvm install 22 (o https://nodejs.org). DESPUÉS reiniciá la shell (terminal nueva) para que el node nuevo quede primero en el PATH, cerrá tmux (tmux kill-server) y volvé a correr setup.sh"
  # Sin terminal, en check-only o sin curl no se instala nada: se informa y se corta.
  if [ "$setup_mode" = update ] || [ "${GEKKO_SETUP_CHECK_ONLY:-}" = 1 ] || [ ! -t 0 ] || ! command -v curl >/dev/null 2>&1; then err "$no_ts_msg"; exit 1; fi
  read -rp "Este node ($(node --version)) no ejecuta TypeScript. ¿Instalar el oficial con nvm (node 22) en tu usuario? [Y/n] " node_ans
  case "${node_ans:-y}" in [nN]*) err "$no_ts_msg"; exit 1 ;; esac
  export NVM_DIR="$HOME/.nvm"   # explícito: un NVM_DIR heredado de otro usuario (p. ej. /root/.nvm) rompe el instalador
  say "instalando nvm + node 22 en $NVM_DIR…"
  curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
  set +eu; . "$NVM_DIR/nvm.sh" && nvm install 22; nvm_rc=$?; set -eu   # nvm no tolera set -eu
  [ "$nvm_rc" -eq 0 ] && [ "$(node -p 'process.features.typescript' 2>/dev/null)" = strip ] || { err "la instalación de node con nvm falló; $no_ts_msg"; exit 1; }
  node_installed=1
  say "node $(node --version) instalado; sigo el setup con él"
fi
[ "${GEKKO_SETUP_CHECK_ONLY:-}" = 1 ] && { say "prerequisitos OK (check-only); instalación sin verificar"; exit 0; }

revision
compatibility="$(python3 -I -B "$repo_root/tools/setup_compat.py" "$repo_root" "$repo_root")" || {
  say "$compatibility"
  err "compatibilidad del perfil sin confirmar; activación pendiente"
  exit 1
}
pi_detected=ausente
if command -v pi >/dev/null 2>&1; then pi_detected="$(pi_ver)" || pi_detected="sin verificar"; fi
say "Pi requerido $pi_version_required · detectado $pi_detected · ejecutable $(pi_path)"
# Credenciales/modelo: shell actual → env guardado → prompt.
[ -n "${GEKKO_LLM_URL:-}" ] || GEKKO_LLM_URL="$(saved GEKKO_LLM_URL)"
[ -n "${GEKKO_LLM_URL:-}" ] || read -rp 'Provider endpoint (GEKKO_LLM_URL, http(s)://host:puerto/v1): ' GEKKO_LLM_URL
[ -n "${GEKKO_LLM_KEY:-}" ] || GEKKO_LLM_KEY="$(saved GEKKO_LLM_KEY)"
[ -n "${GEKKO_LLM_KEY:-}" ] || { read -rsp 'Provider API key (GEKKO_LLM_KEY): ' GEKKO_LLM_KEY; echo; }
# Modelo: GEKKO_MODEL en la shell, o el guardado, o prompt.
[ -n "$model" ] || model="$(saved GEKKO_MODEL)"
[ -n "$model" ] || read -rp 'Model id served by the Provider (GEKKO_MODEL): ' model
[ -n "$model" ] || { err "GEKKO_MODEL es obligatorio (id del modelo que sirve el Provider)"; exit 1; }
GEKKO_LLM_URL="${GEKKO_LLM_URL//[$'\t\r\n ']/}"   # pegado con CRLF/espacios: limpiar antes de validar y exportar
case "$GEKKO_LLM_URL" in http://*/v1|https://*/v1) ;; *) err "GEKKO_LLM_URL debe ser http(s)://host:puerto/v1"; exit 1 ;; esac

# Key que verá el provider de Pi y el chat del módulo de reportes (GEKKO_LLM_KEY nunca llega al módulo).
# Por defecto es la misma que GEKKO_LLM_KEY; si el Provider usa otra para ese fin, exportala.
[ -n "${GEKKO_PROVIDER_KEY:-}" ] || GEKKO_PROVIDER_KEY="$(saved GEKKO_PROVIDER_KEY)"
[ -n "${GEKKO_PROVIDER_KEY:-}" ] || GEKKO_PROVIDER_KEY="$GEKKO_LLM_KEY"

# models.json / modealias.json / subagents.json. La key NO se serializa (pi interpola
# ${GEKKO_PROVIDER_KEY} en runtime). Respalda y reescribe sólo si el contenido cambió.
# GEKKO_PROVIDER_KEY va explícita: guardada o tecleada es variable de shell y python3 no la hereda.
prepare_profile() {
  GEKKO_PROFILE_PREVIEW="$1" GEKKO_PROFILE_EXPECTED="${preview_id:-}" GEKKO_SETUP_COMPATIBILITY="$compatibility" GEKKO_LLM_URL="$GEKKO_LLM_URL" GEKKO_LLM_KEY="$GEKKO_LLM_KEY" GEKKO_MODEL="$model" GEKKO_PROVIDER_KEY="$GEKKO_PROVIDER_KEY" python3 -I -B - \
  "$cfg_dir/models.json" "$cfg_dir/modealias.json" "$repo_root/toolbox/models.json" "$cfg_dir/subagents.json" "$cfg_dir/settings.json" "$env_file" "$repo_root" "$pi_version_required" <<'PY'
import hashlib, json, os, re, sys
from pathlib import Path
models_path, aliases_path, catalog_path, subagents_path, settings_path, env_path, tree_root, required_pi = sys.argv[1:]
sys.path.insert(0, str(Path(tree_root) / "tools"))
sys.path.insert(0, str(Path(tree_root) / ".claude" / "tools"))
from findings_pkg.cut import profile_compatibility
from findings_pkg.io_safe import Refusal
from setup_compat import candidate, pi_version, recheck
from setup_profile import Profile, ProfileError, _state

url, model = os.environ["GEKKO_LLM_URL"], os.environ["GEKKO_MODEL"]
changes = {}
preimages = {}

def load(path, default):
    entry = _state(Path(path))
    preimages[Path(path).name] = entry
    return json.loads(bytes.fromhex(entry["data"])) if entry["exists"] else default

def write(path, data):
    changes[Path(path).name] = (json.dumps(data, indent=2) + "\n").encode()

# El catálogo sale de toolbox/models.json (fuente única): un único provider `provider` (${GEKKO_PROVIDER_KEY}).
CTX_DEFAULT, MAX_DEFAULT = 131072, 24576
CTX_MODEL, MAX_MODEL = 262144, 32768   # modelo por defecto: 256k de contexto, 32k de salida (máximo razonamiento)
def limits(mid): return (CTX_MODEL, MAX_MODEL) if mid == model else (CTX_DEFAULT, MAX_DEFAULT)
toolbox = load(catalog_path, {}).get("providers", {})
# Gekko posee `provider`; cualquier OTRO provider del usuario queda intacto.
models = load(models_path, {"providers": {}})
models.setdefault("providers", {})
for pname, pdef in toolbox.items():
    catalog = []
    for m in pdef.get("models", []):
        if isinstance(m, dict) and m.get("id"):
            e = dict(m); e["contextWindow"], e["maxTokens"] = limits(e["id"]); e.setdefault("input", ["text"])  # pi requiere input en cada modelo
            catalog.append(e)
    if not any(m["id"] == model for m in catalog):   # el modelo elegido existe en cada provider
        cw, mt = limits(model)
        catalog.append({"id": model, "contextWindow": cw, "maxTokens": mt, "reasoning": True, "input": ["text", "image"]})
    # No pisar los modelos que el usuario agregó a ESTE provider (p.ej. un modelo propio):
    # conservamos los que no están en NUESTRO catálogo (fuente única: toolbox/models.json + el elegido).
    our_ids = {m["id"] for m in catalog}
    for um in models["providers"].get(pname, {}).get("models", []):
        if isinstance(um, dict) and um.get("id") and um["id"] not in our_ids:
            catalog.append(um)
    models["providers"][pname] = {
        "baseUrl": url,                 # literal: pi NO interpola baseUrl
        "apiKey": pdef.get("apiKey", "${GEKKO_PROVIDER_KEY}"),  # placeholder, pi lo interpola
        "api": pdef.get("api", "openai-completions"),
        "compat": pdef.get("compat", {"supportsDeveloperRole": False, "supportsReasoningEffort": False}),
        "models": catalog,
    }
write(models_path, models)

# Aliases estables. Los subagentes (modealias/sub-128k) le pegan al mismo provider que la sesión principal.
# El id `sub-128k` se conserva (lo referencian los agentes) aunque ahora la ventana sea 256k.
# enforceContextWindow=False: el tope duro de modealias (chars/4) con la ventana completa rechaza
# la petición con un error que pi no reconoce como desborde, y entonces no compacta; el límite lo pone el servidor.
sub_target = f"provider/{model}"
aliases = load(aliases_path, {"aliases": []})
aliases["aliases"] = [item for item in aliases.get("aliases", []) if not isinstance(item, dict) or item.get("id") != "sub-128k"]
aliases["aliases"].append({"id": "sub-128k", "target": sub_target, "contextWindow": CTX_MODEL, "maxTokens": MAX_MODEL, "enforceContextWindow": False, "reasoning": True, "input": ["text", "image"]})
write(aliases_path, aliases)

# Un subagente a la vez junto al operador, sin anidar, SIEMPRE en foreground (backgroundByDefault=false).
# Merge para no pisar otros toggles.
subagents = load(subagents_path, {})
subagents.update({"maxConcurrent": 1, "maxConcurrentForeground": 1, "maxSubagentDepth": 0, "backgroundByDefault": False})
write(subagents_path, subagents)

# pi compacta al pasar contextWindow - reserveTokens; su defecto (16384) es menor que maxTokens (32k)
# y una respuesta larga no cabría. Merge: el resto de settings.json (paquetes, tema) queda intacto.
settings = load(settings_path, {})
settings.setdefault("compaction", {})["reserveTokens"] = MAX_MODEL
write(settings_path, settings)

values = {key: os.environ[key] for key in ("GEKKO_LLM_URL", "GEKKO_LLM_KEY", "GEKKO_MODEL", "GEKKO_PROVIDER_KEY")}
values["GEKKO_PROVIDER"] = "provider"
if any(any(ch in value for ch in '\n\r\0"$`\\') for value in values.values()):
    raise SystemExit("configuración del proveedor con caracteres no admitidos")
env = _state(Path(env_path))
preimages["gekko-env"] = env
original = bytes.fromhex(env["data"]).decode("utf-8") if env["exists"] else ""
lines = [line for line in original.splitlines()
         if not any(re.match(rf"^\s*(?:export\s+)?{name}=", line) for name in values)]
lines.extend(f'export {name}="{value}"' for name, value in values.items())
changes["gekko-env"] = ("\n".join(lines) + "\n").encode()
# Both passes use the same inputs. Only fixed destination names leave the preview.
snapshot = hashlib.sha256(json.dumps(preimages, sort_keys=True).encode()).hexdigest()
if os.environ["GEKKO_PROFILE_PREVIEW"] == "yes":
    print(snapshot)
    for name, content in changes.items():
        old = preimages[name]
        if not old["exists"]:
            print("crear", name)
        elif old["data"] != content.hex() or (name == "gekko-env" and old["mode"] != 0o600):
            print("modificar", name)
    sys.exit(0)
if pi_version() != required_pi:
    raise SystemExit("Cambió Pi antes de aplicar el perfil. Revisá type -a pi y repetí la operación.")
if os.environ["GEKKO_PROFILE_EXPECTED"] and snapshot != os.environ["GEKKO_PROFILE_EXPECTED"]:
    raise SystemExit("perfil modificado después de la vista previa, repetí la actualización")

profile = Profile(Path(models_path).parent, changes, external_targets={"gekko-env": Path(env_path)})
try:
    decision = json.loads(os.environ["GEKKO_SETUP_COMPATIBILITY"])
    with profile_compatibility(Path(tree_root), updating=True) as installation:
        fp, _ = candidate(Path(tree_root))
        check = recheck(decision, installation, fp)
        if check["state"] != "compatible":
            raise ProfileError(check["reason"])
        plan = profile.plan(changes, tree_id=tree_root, private={"gekko-env"}, preimages=preimages,
                            compatibility=decision)
        profile.apply(plan)
except (ProfileError, Refusal) as exc:
    raise SystemExit(f"perfil: {exc.code if isinstance(exc, ProfileError) else exc.kind}") from None
print(plan["operation_id"] if plan["targets"] else "")
PY
}
preview_id=""
if [ "$setup_mode" = update ]; then
  preview="$(prepare_profile yes)" || { err "no se pudo calcular la actualización"; exit 1; }
  preview_id="${preview%%$'\n'*}"
  if [ "$preview" = "$preview_id" ]; then
    say "perfil sin cambios"
  else
    say "cambios previstos en el perfil"
    printf '%s\n' "${preview#*$'\n'}"
  fi
  if [ "$pi_detected" != "$pi_version_required" ]; then
    say "instalar Pi $pi_version_required con npm global"
  else
    say "Pi sin cambios"
  fi
  if [ "$preview" != "$preview_id" ] || [ "$pi_detected" != "$pi_version_required" ]; then
    say "iniciá una sesión nueva de Pi después de aplicar"
  fi
  say "Reportes se recarga por separado"
  if [ "${2:-}" != --yes ]; then
    read -rp '¿Aplicar al perfil? [y/N] ' apply_answer || apply_answer=
    if [ "$apply_answer" != y ]; then say "actualización cancelada"; exit 0; fi
  fi
fi

# Pi fijado en la versión requerida.
if [ "$pi_detected" != "$pi_version_required" ]; then
  say "instalando @earendil-works/pi-coding-agent@$pi_version_required"
  npm install -g --ignore-scripts "@earendil-works/pi-coding-agent@$pi_version_required"
  hash -r
fi
if [ "$(pi_ver)" != "$pi_version_required" ]; then
  err "se requiere Pi $pi_version_required. Revisá $(pi_path), el orden de PATH con type -a pi y el prefijo con npm prefix -g. Perfil sin aplicar."
  exit 1
fi

# Probá el Provider con estas credenciales AHORA — atrapa el fallo #1 (URL/key equivocada
# da un error opaco recién en request-time). La key sólo viaja en el header de este curl
# local; nunca se loguea ni se escribe fuera del env 0600 de más abajo.
if command -v curl >/dev/null 2>&1; then
  hc() { curl -sS -o /dev/null -w '%{http_code}' -m 10 -H "Authorization: Bearer $1" "$GEKKO_LLM_URL/models" 2>/dev/null || echo 000; }
  say "probando Provider"
  codes="$(hc "$GEKKO_LLM_KEY")"
  [ "$GEKKO_PROVIDER_KEY" != "$GEKKO_LLM_KEY" ] && codes="$codes $(hc "$GEKKO_PROVIDER_KEY")"
  case " $codes " in
    *" 200 "*) say "Provider OK (200) con al menos una key (códigos:$codes)" ;;
    *" 000 "*) err "no se pudo conectar al Provider (timeout/DNS/VPN). ¿Host y tunnel correctos?"
               read -rp '¿Guardar config igual y continuar? [y/N] ' a; [ "$a" = y ] || exit 1 ;;
    *" 401 "*|*" 403 "*) err "el Provider rechazó la(s) key(s) (códigos:$codes) — verificá endpoint y keys"; exit 1 ;;
    *) err "el Provider respondió (códigos:$codes, esperaba 200); continúo pero verificá el endpoint" ;;
  esac
else
  say "curl ausente: salteo el health-check del Provider (se validará al lanzar pi)"
fi

if [ -L "$repo_root/.gekko-state" ]; then err "estado local enlazado"; exit 1; fi
mkdir -m 700 -p -- "$cfg_dir" "$repo_root/.gekko-state"
[ -O "$repo_root/.gekko-state" ] || { err "estado local de otro usuario"; exit 1; }
chmod 700 "$repo_root/.gekko-state"
say "Ejecutable $(pi_path) · perfil $cfg_dir"

profile_result="$(prepare_profile no)" || { err "perfil pendiente de verificación"; exit 1; }
[ -z "$profile_result" ] || say "perfil aplicado; operación de recuperación $profile_result"

[ "$(pi_ver)" = "$pi_version_required" ] || { err "perfil aplicado; falta verificar Pi $pi_version_required"; exit 1; }
say "extensiones de Pi administradas externamente; activación sin verificar"
if command -v herdr >/dev/null 2>&1; then
  say "Herdr disponible; integración administrada externamente"
else
  say "Herdr ausente; componente opcional"
fi
if [ "$setup_mode" = update ]; then
  if [ -n "$profile_result" ] || [ "$pi_detected" != "$pi_version_required" ]; then
    say "perfil actualizado; iniciá una sesión nueva para cargarlo"
  else
    say "perfil y Pi verificados sin cambios"
  fi
  exit 0
fi

python3 -m json.tool "$cfg_dir/models.json" >/dev/null
python3 -m json.tool "$cfg_dir/modealias.json" >/dev/null
say "provider (default provider/$model, ctx 262144, maxTokens 32768), alias sub-128k y subagents.json (1/1/0, foreground) guardados"

# scope.txt: allowlist del engagement (gitignored). Lo creamos SIN targets reales (la IP
# de ejemplo queda comentada) para que el archivo exista pero gekko-guard siga fail-closed
# hasta que agregues un host autorizado — no asumimos ningún target por vos.
if [ ! -e "$repo_root/scope.txt" ]; then
  sed 's/^192\.0\.2\.10$/# 192.0.2.10   <- reemplazá por tu target real y descomentá/' \
    "$repo_root/toolbox/scope.txt.example" > "$repo_root/scope.txt"
  say "creado scope.txt (0 targets → fail-closed; editá antes de atacar)"
fi

if [[ -t 0 && -t 1 && -t 2 ]]; then
  setup_pdf || say "PDF con índice pendiente. Podés reintentarlo con ./setup.sh --pdf"
fi

cat <<DONE

Perfil y versión de Pi verificados. Para lanzar:
${node_installed:+  IMPORTANTE: se instaló un node nuevo. Reiniciá la shell (terminal nueva) y corré: tmux kill-server
}  ./tools/pi-hitl.sh       # menú de workspace: elegí o creá uno (engagements/<nombre>/, con su scope.txt)
                           # sin terminal: GEKKO_WORKSPACE=<nombre> (o =none para trabajo genérico)

gekko-guard (broker scope/DoS + firewall) se carga solo en pi-hitl.sh y lee scope.txt
(fail-closed: sin un host real en scope.txt, bloquea todo comando con IP).
Logo de marca en el arranque: isotipo pre-renderizado a ANSI (toolbox/gekko-logo.ans,
regenerable con make-logo-ans.py). Se ve en terminal truecolor; si no es TTY, sólo texto.
Dentro de Pi el banner + atajos quedan como header vía toolbox/gekko-banner.ts (pi-hitl.sh
lo carga con -e; sin instalación).
Pi arranca desde la raíz del repo: el roster .pi/agents/ se descubre solo y sus
adaptadores leen los prompts canónicos en .claude/agents/. Dentro de Pi: /agents.
PDF con índice opcional con ./setup.sh --pdf. Ayuda y recuperación con ./setup.sh --pdf-help
DONE
