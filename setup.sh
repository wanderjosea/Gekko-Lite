#!/usr/bin/env bash
# Bootstrap de Pi y del perfil Gekko HITL para esta cuenta de operador.
# Re-runnable. An own OpenAI-compatible server is optional. With one, Gekko owns the provider
# `provider`, the sub-128k alias and subagents.json: provider `provider` + GEKKO_MODEL, 256k
# context (262144) and 32k maxTokens (32768). Without one, the provider is connected from Pi
# with /login or /gekko-endpoint. The previous state goes to the private journal; other
# providers stay untouched. Subagents always run in the foreground.
set -euo pipefail
unset GEKKO_PG_ADMIN_PASSWORD PGPASSWORD

if [[ ${1:-} == --pdf-help ]]; then
  cat <<'PDF_HELP'
Optional local PDF · run Gekko as a normal user

New machine
  Copy render.oci.tar next to setup.sh and run
    ./setup.sh --pdf
  You can also give the path of the file on an external disk
    ./setup.sh --pdf "/path to the file/render.oci.tar"
  Answer «s» to enable it or Enter to postpone it. You do not need to
  configure a model. The file is neither downloaded nor published.
  If Podman is missing on Kali x86_64, the file is checked first and
  sudo is used only for APT. The packages may need a connection.
  The validated package is podman=5.8.10+ds1-1. Fedora 44 needs
  Podman 5.8.4-1.fc44 already installed. A different binary is not replaced.
  A local user session, cgroup v2 and subuid/subgid ranges are required.
  The wizard can create the rootless store and checks the result by
  generating a sample PDF in memory. If it fails, «Exportar PDF»
  stays available to print from the browser.

Installing outside the server
  The build is done apart, in an isolated synthetic environment. Use only
  the OCI approved after B, M3, M4, I2 and the final controls. Compare SHA-256,
  full ID and digest with pdf_release.py. Another image means repeating the
  validation. Do not change the pins to resolve a difference.
  Keep the original file at toolbox/.pdf-release/render.oci.tar, without
  links, owned by your UID, mode 0600 or 0400 and directory .pdf-release 0700.
  When you start Gekko on a terminal with reports enabled and the image is
  missing, it asks whether to install it. Answer «s» to accept or Enter to
  continue without installing. With the image present it does not ask.
  To install it by hand with the modules stopped, run
    make -C toolbox build-pdf
  It only imports those bytes into the existing rootless local Podman store.
  The persistent store must exist. Podman can recreate the session's
  temporary folder. Both must belong to your UID and must not be writable
  by others. Reserve memory for a sealed copy of the OCI.
  The installer verifies the paths, cgroup v2 with cpu/memory/pids and, after
  the load, ID and digest. It does not download, rebuild or activate. Every
  call validates the binary, its own configuration, FIPS disabled and the
  private empty policy /run/user/<uid>/gekko-pdf-policy/empty (0700 on the
  folder, 0600 on the file). Install and start-up create what is missing,
  exclusively. On errors or changes, stop. Do not alter FIPS or repair links.

Activation by the operator
  Only after the approved controls, from your usual tmux session and with
  the local store, do the first download with a synthetic report.
  During that run record the image ID and digest and read, in the cgroup
  leaf of the engine process, memory.max, memory.swap.max, cpu.max and
  pids.max. Compare memory, zero swap, CPU quota/period and processes with
  536870912 bytes, 0, one CPU and 64 processes. Do not infer them from
  systemctl. Without a valid PDF and the limits checked, keep the download
  disabled and use «Exportar PDF» to print. Do not use client data in
  this test.

Independent manual recovery
  Stop every module of your UID and prevent them from relaunching. Check
  that the clients that could create PDFs have ended. If there is activity,
  a transition or doubt, wait for the autonomous end and check again.
  Neither time nor an empty list proves that a pending start has finished.
    make -C toolbox recover-pdf
  Confirm only if that exclusion holds. Under the exclusive turn,
  /run/user/<uid> 0700 and a regular gekko-pdf.lock 0600 of your UID,
  without links, are verified. With the same protections every state is
  listed. Only one stopped leftover is accepted, with the exact listed name
  gekko-pdf-[0-9a-f]{32}, and ID, image, digest and state verified twice.
  With a pending mark P its name must match too. The free mark L or an
  unreadable one does not identify the leftover. Confirm the name only if
  it is yours. Only that name is removed, without force. The absence of PDF
  containers and of pending creations is checked again before removing only
  the lock under exclusion. Restart the module only after success. On
  failure or doubt keep the lock. Never delete it by hand or run a global
  cleanup.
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
state_en() { case "$1" in listo) echo ready ;; omitido) echo skipped ;; *) echo "$1" ;; esac; }
err() { printf '[gekko-setup] error: %s\n' "$*" >&2; }
pi_ver() { python3 -IB "$repo_root/tools/setup_compat.py" --pi-version; }
pi_path() { printf '%q' "$(command -v pi || echo missing)"; }
revision() {
  local top sha dirty
  top="$(git -C "$repo_root" rev-parse --show-toplevel 2>/dev/null)" || top=""
  if [ "$top" != "$repo_root" ]; then say "revision undetermined"; return; fi
  sha="$(git -C "$repo_root" rev-parse --verify HEAD 2>/dev/null)" || { say "revision undetermined"; return; }
  dirty="$(GIT_OPTIONAL_LOCKS=0 git -C "$repo_root" -c core.fsmonitor=false status --porcelain 2>/dev/null)" || { say "revision $sha; local state not verified"; return; }
  if [ -n "$dirty" ]; then say "revision $sha, with local changes"; else say "revision $sha, clean tree"; fi
}

setup_mode=install
prepare_extensions=0
optional_error=0
case "${1:-}" in
  --doctor)
    state_dir="${GEKKO_WS_ROOT:-$repo_root}/.gekko-state"
    export PI_SKIP_VERSION_CHECK=1 PI_TELEMETRY=0
    exec env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP python3 -I -B "$repo_root/tools/setup_profile.py" doctor \
      "$pi_version_required" "$repo_root" "$cfg_dir" "${GEKKO_HITL_ENV:-$state_dir/pi-hitl.env}" "${GEKKO_CRED_ENV:-}" "$state_dir/env"
    ;;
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
  --postgres-status) shift; exec python3 -IB "$repo_root/tools/setup_onboarding.py" status "$@" ;;
  --update) setup_mode=update ;;
  --recover-profile)
    [ "$#" -eq 2 ] || { err "use --recover-profile followed by the operation ID"; exit 2; }
    exec python3 -I -B "$repo_root/tools/setup_profile.py" rollback "$cfg_dir" "$env_file" "$repo_root" "$2"
    ;;
  --resume-profile)
    [ "$#" -eq 2 ] || { err "use --resume-profile followed by the operation ID"; exit 2; }
    exec python3 -I -B "$repo_root/tools/setup_profile.py" resume "$cfg_dir" "$env_file" "$repo_root" "$2" "$pi_version_required"
    ;;
  "") ;;
  *) err "unknown setup option"; exit 2 ;;
esac
# Lee un valor `export KEY="..."` ya guardado, sin sourcear el archivo.
saved() { [ -f "$env_file" ] || return 0; sed -n "s/^export $1=\"\(.*\)\"\$/\1/p" "$env_file" | head -1; }

for cmd in node npm tmux git python3; do
  command -v "$cmd" >/dev/null 2>&1 || { err "$cmd is missing (install: sudo apt install -y nodejs npm tmux git python3)"; exit 1; }
done

# Docker y ACL sólo se necesitan si el workspace usa shells dentro de toolbox.
toolbox_missing=()
command -v docker >/dev/null 2>&1 || toolbox_missing+=(docker)
command -v setfacl >/dev/null 2>&1 || toolbox_missing+=(setfacl)
if [ "${#toolbox_missing[@]}" -gt 0 ]; then
  say "OS mode available; toolbox mode requires: ${toolbox_missing[*]} (not needed for OS mode)"
fi
# Go (>= 1.26) sólo se necesita para compilar el puente gráfico gekko-op.
if ! command -v go >/dev/null 2>&1; then
  say "go is missing; go >= 1.26 is required to build the gekko-op graphical bridge"
elif ! GOTOOLCHAIN=local go version 2>/dev/null | grep -Eq 'go(1\.(2[6-9]|[3-9][0-9])|[2-9]\.[0-9]+)'; then
  say "go >= 1.26 is required to build the gekko-op graphical bridge (detected: $(GOTOOLCHAIN=local go version 2>/dev/null || echo 'no version'))"
fi

# Versiones mínimas (spec 008 AC16): el rail necesita tmux >= 3.2 y node >= 22.19.
# Solo bash (regex), sin utilidades externas; "next-3.5" cuenta como 3.5.
ver_ge() { [[ "$1" =~ ([0-9]+)\.([0-9]+) ]] || return 1; (( BASH_REMATCH[1] > $2 || (BASH_REMATCH[1] == $2 && BASH_REMATCH[2] >= $3) )); }
ver_ge "$(tmux -V 2>/dev/null)" 3 2 || { err "tmux >= 3.2 required; detected '$(tmux -V 2>/dev/null)' (install/upgrade: sudo apt install -y tmux)"; exit 1; }
ver_ge "$(node --version 2>/dev/null)" 22 19 || { err "node >= 22.19 required; detected '$(node --version 2>/dev/null)' (install: https://nodejs.org or nvm install 22)"; exit 1; }
# El node de Debian/Kali se compila sin soporte TypeScript: la versión alcanza pero el rail no arranca.
if [ "$(node -p 'process.features.typescript' 2>/dev/null)" = false ]; then
  no_ts_msg="this node ($(node --version)) does not run TypeScript (typical of the Debian/Kali package); install the official one: nvm install 22 (or https://nodejs.org). THEN restart the shell (new terminal) so the new node comes first in PATH, close tmux (tmux kill-server) and run setup.sh again"
  # Sin terminal, en check-only o sin curl no se instala nada: se informa y se corta.
  if [ "$setup_mode" = update ] || [ "${GEKKO_SETUP_CHECK_ONLY:-}" = 1 ] || [ ! -t 0 ] || ! command -v curl >/dev/null 2>&1; then err "$no_ts_msg"; exit 1; fi
  read -rp "This node ($(node --version)) does not run TypeScript. Install the official one with nvm (node 22) for your user? [Y/n] " node_ans
  case "${node_ans:-y}" in [nN]*) err "$no_ts_msg"; exit 1 ;; esac
  export NVM_DIR="$HOME/.nvm"   # explícito: un NVM_DIR heredado de otro usuario (p. ej. /root/.nvm) rompe el instalador
  say "installing nvm + node 22 in $NVM_DIR…"
  curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
  set +eu; . "$NVM_DIR/nvm.sh" && nvm install 22; nvm_rc=$?; set -eu   # nvm no tolera set -eu
  [ "$nvm_rc" -eq 0 ] && [ "$(node -p 'process.features.typescript' 2>/dev/null)" = strip ] || { err "installing node with nvm failed; $no_ts_msg"; exit 1; }
  node_installed=1
  say "node $(node --version) installed; setup continues with it"
fi
[ "${GEKKO_SETUP_CHECK_ONLY:-}" = 1 ] && { say "prerequisites OK (check-only); installation not verified"; exit 0; }

revision
resume_database=0
compatibility="$(python3 -I -B "$repo_root/tools/setup_compat.py" "$repo_root" "$repo_root")" || {
  if [[ $setup_mode == install && -t 0 && -t 1 && -t 2 ]] && python3 -IB "$repo_root/tools/setup_onboarding.py" resumable; then
    resume_database=1
    say "The initial PostgreSQL installation is pending. Choose 3 or 4 to resume it."
  else
    say "$compatibility"
    err "profile compatibility not confirmed; activation pending"
    exit 1
  fi
}
pi_detected=missing
if command -v pi >/dev/null 2>&1; then pi_detected="$(pi_ver)" || pi_detected="not verified"; fi
say "Pi required $pi_version_required · detected $pi_detected · executable $(pi_path)"
# Own server (optional): current shell → saved env → prompt. An empty URL means no own server.
# Only a first install on a terminal asks: an update keeps what was saved.
[ -n "${GEKKO_LLM_URL:-}" ] || GEKKO_LLM_URL="$(LC_ALL=C saved GEKKO_LLM_URL)"
if [[ -z "$GEKKO_LLM_URL" && $setup_mode == install && -t 0 ]]; then
  say "An own server is optional. Press Enter to skip it and connect a provider from Pi with /login or /gekko-endpoint."
  # Readline deletes whole characters even when the terminal lacks IUTF8.
  LC_ALL=C.UTF-8 read -erp 'Own server endpoint, optional (GEKKO_LLM_URL, http(s)://host:port/v1): ' GEKKO_LLM_URL || GEKKO_LLM_URL=
fi
GEKKO_LLM_URL="${GEKKO_LLM_URL//[$'\t\r\n ']/}"   # pasted with CRLF/spaces: clean before validating and exporting
GEKKO_LLM_KEY="${GEKKO_LLM_KEY:-}"
GEKKO_PROVIDER_KEY="${GEKKO_PROVIDER_KEY:-}"
if [ -n "$GEKKO_LLM_URL" ]; then
  if ! LC_ALL=C.UTF-8 grep -Eq '^https?://[[:print:]]*/v1$' <<< "$GEKKO_LLM_URL"; then
    err "GEKKO_LLM_URL must be http(s)://host:port/v1, in UTF-8 and without control characters"
    exit 1
  fi
  [ -n "$GEKKO_LLM_KEY" ] || GEKKO_LLM_KEY="$(saved GEKKO_LLM_KEY)"
  [ -n "$GEKKO_LLM_KEY" ] || { read -rsp 'Provider API key (GEKKO_LLM_KEY): ' GEKKO_LLM_KEY; echo; }
  # Model: GEKKO_MODEL in the shell, or the saved one, or the prompt.
  [ -n "$model" ] || model="$(saved GEKKO_MODEL)"
  [ -n "$model" ] || read -rp 'Model id served by the Provider (GEKKO_MODEL): ' model
  [ -n "$model" ] || { err "GEKKO_MODEL is required with an own server (id of the model the Provider serves)"; exit 1; }
  # Key the Pi provider and the report module's chat see (GEKKO_LLM_KEY never reaches the module).
  # It defaults to GEKKO_LLM_KEY; export it if the Provider uses another key for that.
  [ -n "$GEKKO_PROVIDER_KEY" ] || GEKKO_PROVIDER_KEY="$(saved GEKKO_PROVIDER_KEY)"
  [ -n "$GEKKO_PROVIDER_KEY" ] || GEKKO_PROVIDER_KEY="$GEKKO_LLM_KEY"
else
  # Nothing of an own server is written: no provider entry, no alias target, no credentials file.
  GEKKO_LLM_KEY="" GEKKO_PROVIDER_KEY="" model=""
  say "no own server; connect a provider from Pi with /login or /gekko-endpoint"
fi

# models.json / modealias.json / subagents.json. The key is NOT serialized (pi interpolates
# ${GEKKO_PROVIDER_KEY} at runtime). Backs up and rewrites only when the content changed.
# GEKKO_PROVIDER_KEY is passed explicitly: saved or typed it is a shell variable python3 does not inherit.
prepare_profile() {
  GEKKO_SETUP_EXTENSIONS="$prepare_extensions" GEKKO_PROFILE_PREVIEW="$1" GEKKO_PROFILE_EXPECTED="${preview_id:-}" GEKKO_SETUP_COMPATIBILITY="$compatibility" GEKKO_LLM_URL="$GEKKO_LLM_URL" GEKKO_LLM_KEY="$GEKKO_LLM_KEY" GEKKO_MODEL="$model" GEKKO_PROVIDER_KEY="$GEKKO_PROVIDER_KEY" python3 -I -B - \
  "$cfg_dir/models.json" "$cfg_dir/modealias.json" "$repo_root/toolbox/models.json" "$cfg_dir/subagents.json" "$cfg_dir/settings.json" "$env_file" "$repo_root" "$pi_version_required" 3<&0 <<'PY'
import hashlib, json, os, re, sys
from contextlib import redirect_stdout
from pathlib import Path
models_path, aliases_path, catalog_path, subagents_path, settings_path, env_path, tree_root, required_pi = sys.argv[1:]
sys.path.insert(0, str(Path(tree_root) / "tools"))
sys.path.insert(0, str(Path(tree_root) / ".claude" / "tools"))
from findings_pkg.cut import profile_compatibility
from findings_pkg.io_safe import Refusal
from setup_compat import candidate, recheck, require_pi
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

# The catalog comes from toolbox/models.json (single source): one provider `provider` (${GEKKO_PROVIDER_KEY}).
# Without an own server (empty URL) nothing of it is written.
own_server = bool(url)
CTX_DEFAULT, MAX_DEFAULT = 131072, 24576
CTX_MODEL, MAX_MODEL = 262144, 32768   # modelo por defecto: 256k de contexto, 32k de salida (máximo razonamiento)
def limits(mid): return (CTX_MODEL, MAX_MODEL) if mid == model else (CTX_DEFAULT, MAX_DEFAULT)
toolbox = load(catalog_path, {}).get("providers", {})
# Gekko owns `provider`; any OTHER provider of the user stays untouched.
models = load(models_path, {"providers": {}}) if own_server else {"providers": {}}
models.setdefault("providers", {})
for pname, pdef in (toolbox.items() if own_server else ()):
    catalog = []
    for m in pdef.get("models", []):
        if isinstance(m, dict) and m.get("id"):
            e = dict(m); e["contextWindow"], e["maxTokens"] = limits(e["id"]); e.setdefault("input", ["text"])  # pi requires input on every model
            catalog.append(e)
    if not any(m["id"] == model for m in catalog):   # the chosen model exists in the provider
        cw, mt = limits(model)
        catalog.append({"id": model, "contextWindow": cw, "maxTokens": mt, "reasoning": True, "input": ["text", "image"]})
    # Keep the models the user added to THIS provider: everything outside OUR catalog
    # (single source: toolbox/models.json + the chosen one) is preserved.
    our_ids = {m["id"] for m in catalog}
    for um in models["providers"].get(pname, {}).get("models", []):
        if isinstance(um, dict) and um.get("id") and um["id"] not in our_ids:
            catalog.append(um)
    models["providers"][pname] = {
        "baseUrl": url,                 # literal: pi does NOT interpolate baseUrl
        "apiKey": pdef.get("apiKey", "${GEKKO_PROVIDER_KEY}"),  # placeholder, pi interpolates it
        "api": pdef.get("api", "openai-completions"),
        "compat": pdef.get("compat", {"supportsDeveloperRole": False, "supportsReasoningEffort": False}),
        "models": catalog,
    }
if own_server:
    write(models_path, models)

# Stable aliases. Subagents (modealias/sub-128k) hit the same provider as the main session.
# The id `sub-128k` is kept (agents reference it) although the window is now 256k.
# enforceContextWindow=False: modealias' hard cap (chars/4) with the full window rejects the
# request with an error pi does not see as an overflow, so it never compacts; the server sets the limit.
# The file is written even without an own server: the modealias extension does not load without it.
sub_target = f"provider/{model}"
aliases = load(aliases_path, {"aliases": []})
if own_server:
    aliases["aliases"] = [item for item in aliases.get("aliases", []) if not isinstance(item, dict) or item.get("id") != "sub-128k"]
    aliases["aliases"].append({"id": "sub-128k", "target": sub_target, "contextWindow": CTX_MODEL, "maxTokens": MAX_MODEL, "enforceContextWindow": False, "reasoning": True, "input": ["text", "image"]})
write(aliases_path, aliases)

# One subagent at a time next to the operator, no nesting, ALWAYS in the foreground
# (backgroundByDefault=false). Merged so other toggles are kept.
subagents = load(subagents_path, {})
subagents.update({"maxConcurrent": 1, "maxConcurrentForeground": 1, "maxSubagentDepth": 0, "backgroundByDefault": False})
write(subagents_path, subagents)

# pi compacts past contextWindow - reserveTokens; its default (16384) is below maxTokens (32k)
# and a long answer would not fit. Merged: the rest of settings.json (packages, theme) is kept.
# Without an own server the model's window is unknown, so Pi's default stays.
settings = load(settings_path, {})
if own_server:
    settings.setdefault("compaction", {})["reserveTokens"] = MAX_MODEL

if own_server:
    values = {key: os.environ[key] for key in ("GEKKO_LLM_URL", "GEKKO_LLM_KEY", "GEKKO_MODEL", "GEKKO_PROVIDER_KEY")}
    values["GEKKO_PROVIDER"] = "provider"
    if any(any(ch in value for ch in '\n\r\0"$`\\') for value in values.values()):
        raise SystemExit("provider configuration holds characters that are not allowed")
    env = _state(Path(env_path))
    preimages["gekko-env"] = env
    original = bytes.fromhex(env["data"]).decode("utf-8") if env["exists"] else ""
    lines = [line for line in original.splitlines()
             if not any(re.match(rf"^\s*(?:export\s+)?{name}=", line) for name in values)]
    lines.extend(f'export {name}="{value}"' for name, value in values.items())
    changes["gekko-env"] = ("\n".join(lines) + "\n").encode()
# Check the inputs before any optional downloads. Profile.plan checks them again under its lock.
snapshot = hashlib.sha256(json.dumps(preimages, sort_keys=True).encode()).hexdigest()
if os.environ["GEKKO_PROFILE_EXPECTED"] and snapshot != os.environ["GEKKO_PROFILE_EXPECTED"]:
    raise SystemExit("profile changed after the preview, repeat the update")
results = {}
if os.environ["GEKKO_SETUP_EXTENSIONS"] == "1" and os.environ["GEKKO_PROFILE_PREVIEW"] != "yes":
    from setup_onboarding import extensions
    sys.stdin = os.fdopen(3)
    try:
        with redirect_stdout(sys.stderr):
            results = extensions(Path(settings_path).parent.absolute(), settings, model or "gekko-probe")
    except (ValueError, OSError):
        raise SystemExit("invalid profile or packages. Check permissions and settings.json") from None
write(settings_path, settings)
if os.environ["GEKKO_PROFILE_PREVIEW"] == "yes":
    print(snapshot)
    for name, content in changes.items():
        old = preimages[name]
        if not old["exists"]:
            print("create", name)
        elif old["data"] != content.hex() or (name == "gekko-env" and old["mode"] != 0o600):
            print("modify", name)
    sys.exit(0)
profile = Profile(Path(models_path).parent, changes, external_targets={"gekko-env": Path(env_path)} if "gekko-env" in changes else None)
try:
    decision = json.loads(os.environ["GEKKO_SETUP_COMPATIBILITY"])
    with profile_compatibility(Path(tree_root), updating=True) as installation:
        fp, _ = candidate(Path(tree_root))
        check = recheck(decision, installation, fp)
        if check["state"] != "compatible":
            raise ProfileError(check["reason"])
        require_pi(required_pi)
        plan = profile.plan(changes, tree_id=tree_root, private={"gekko-env"}, preimages=preimages,
                            compatibility=decision)
        profile.apply(plan)
except (ProfileError, Refusal) as exc:
    raise SystemExit(f"profile: {exc.code if isinstance(exc, ProfileError) else exc.kind}") from None
if results:
    for path in (settings_path, aliases_path, subagents_path):
        if _state(Path(path))["data"] != changes[Path(path).name].hex():
            raise SystemExit("profile changed while the extensions were being checked")
print(plan["operation_id"] if plan["targets"] else "", results.get("pi-subagents", "omitido"),
      results.get("modealias", "omitido"), sep="|")
PY
}
preview_id=""
if [ "$setup_mode" = update ]; then
  preview="$(prepare_profile yes)" || { err "the update could not be computed"; exit 1; }
  preview_id="${preview%%$'\n'*}"
  if [ "$preview" = "$preview_id" ]; then
    say "profile unchanged"
  else
    say "planned profile changes"
    printf '%s\n' "${preview#*$'\n'}"
  fi
  if [ "$pi_detected" != "$pi_version_required" ]; then
    say "install Pi $pi_version_required with global npm"
  else
    say "Pi unchanged"
  fi
  if [ "$preview" != "$preview_id" ] || [ "$pi_detected" != "$pi_version_required" ]; then
    say "start a new Pi session after applying"
  fi
  say "Reports reloads separately"
  if [ "${2:-}" != --yes ]; then
    read -rp 'Apply to the profile? [y/N] ' apply_answer || apply_answer=
    if [ "$apply_answer" != y ]; then say "update cancelled"; exit 0; fi
  fi
fi

# Pi pinned to the same version as toolbox/Dockerfile.pi.
if [ "$pi_detected" != "$pi_version_required" ]; then
  say "installing @earendil-works/pi-coding-agent@$pi_version_required"
  npm install -g --ignore-scripts "@earendil-works/pi-coding-agent@$pi_version_required"
  hash -r
fi
if [ "$(pi_ver)" != "$pi_version_required" ]; then
  err "Pi $pi_version_required is required. Check $(pi_path), the PATH order with type -a pi and the prefix with npm prefix -g. Profile not applied."
  exit 1
fi

# Test the own server with these credentials NOW: it catches failure #1 (a wrong URL/key
# gives an opaque error only at request time). The key travels only in the header of this
# local curl; it is never logged nor written outside the 0600 env below.
if [ -z "$GEKKO_LLM_URL" ]; then
  :
elif command -v curl >/dev/null 2>&1; then
  hc() {
    local code
    code="$(curl -sS -o /dev/null -w '%{http_code}' -m 10 -H @- "$GEKKO_LLM_URL/models" 2>/dev/null <<<"Authorization: Bearer $1")" || code=000
    printf '%s' "$code"
  }
  say "testing the Provider"
  codes="$(hc "$GEKKO_LLM_KEY")"
  [ "$GEKKO_PROVIDER_KEY" != "$GEKKO_LLM_KEY" ] && codes="$codes $(hc "$GEKKO_PROVIDER_KEY")"
  case " $codes " in
    *" 200 "*) say "Provider OK (200) with at least one key (codes:$codes)" ;;
    *" 000 "*) err "could not connect to the Provider (timeout/DNS/VPN). Are the host and tunnel right?"
               read -rp 'Save the configuration anyway and continue? [y/N] ' a; [ "$a" = y ] || exit 1 ;;
    *" 401 "*|*" 403 "*) err "the Provider rejected the key(s) (codes:$codes): check the endpoint and the keys"; exit 1 ;;
    *) err "the Provider answered (codes:$codes, expected 200); continuing, but check the endpoint" ;;
  esac
else
  say "curl is missing: skipping the Provider health check (it is validated when pi starts)"
fi

if [ -L "$repo_root/.gekko-state" ]; then err "local state is a link"; exit 1; fi
(umask 077; mkdir -p -- "$cfg_dir" "$repo_root/.gekko-state")
chmod 700 "$cfg_dir" "$repo_root/.gekko-state"
[ -O "$repo_root/.gekko-state" ] || { err "local state belongs to another user"; exit 1; }
say "Executable $(pi_path) · profile $cfg_dir"

choice=1
if [[ $setup_mode == install && -t 0 && -t 1 && -t 2 ]]; then
  say "1) Pi only   2) Pi and extensions   3) Pi and PostgreSQL   4) Everything"
  read -rp 'Choose the components [1] ' choice || choice=1
  choice="${choice:-1}"
  case "$choice" in
    1|3) ;;
    2|4) prepare_extensions=1 ;;
    *) err "invalid option. Choose 1 to 4."; exit 2 ;;
  esac
  if [[ $choice == 3 || $choice == 4 ]]; then
    preview="$(prepare_profile yes)" || { err "the profile could not be checked"; exit 1; }
    preview_id="${preview%%$'\n'*}"
    database_python="$(python3 -IB "$repo_root/tools/setup_onboarding.py" python)"
    "$database_python" -IB "$repo_root/tools/setup_onboarding.py" database || optional_error=1
    compatibility="$(python3 -IB "$repo_root/tools/setup_compat.py" "$repo_root" "$repo_root")" || {
      err "profile not applied. Check ./setup.sh --postgres-status and resume the preparation with ./setup.sh"
      exit 1
    }
  elif [[ $resume_database == 1 ]]; then
    err "profile not applied. Resume the PostgreSQL installation first."
    exit 1
  fi
fi
applied="$(prepare_profile no)" || { err "profile pending verification. Downloads and the database are kept."; exit 1; }
IFS='|' read -r profile_result agents_result alias_result <<< "$applied"
[ -z "$profile_result" ] || say "profile applied; recovery operation $profile_result"

[ "$(pi_ver)" = "$pi_version_required" ] || { err "profile applied; Pi $pi_version_required still has to be verified"; exit 1; }
if [ "$setup_mode" = install ]; then
  say "Pi · ready ($pi_version_required)   profile · ready"
  say "pi-subagents · $(state_en "$agents_result")   modealias · $(state_en "$alias_result")"
  if [[ $agents_result == error || $alias_result == error ]]; then optional_error=1; fi
  if [[ $agents_result != listo || $alias_result != listo ]]; then
    say "To complete the extensions, run ./setup.sh again and choose 2."
  fi
  if [[ $choice == 1 || $choice == 2 ]]; then
    say "driver · skipped   PostgreSQL service · skipped   schema · skipped"
    say "To prepare the ledger, run ./setup.sh again and choose 3."
  fi
fi
if command -v herdr >/dev/null 2>&1; then
  say "Herdr available; its integration is managed externally"
else
  say "Herdr not found; optional component"
fi
if [ "$setup_mode" = update ]; then
  if [ -n "$profile_result" ] || [ "$pi_detected" != "$pi_version_required" ]; then
    say "profile updated; start a new session to load it"
  else
    say "profile and Pi verified, unchanged"
  fi
  exit 0
fi

python3 -m json.tool "$cfg_dir/modealias.json" >/dev/null
if [ -n "$GEKKO_LLM_URL" ]; then
  python3 -m json.tool "$cfg_dir/models.json" >/dev/null
  say "provider (default provider/$model, ctx 262144, maxTokens 32768), alias sub-128k and subagents.json (1/1/0, foreground) saved"
else
  say "subagents.json (1/1/0, foreground) saved; no own provider and no sub-128k alias"
  say "in Pi: /login connects a provider; /gekko-endpoint picks the session model, the default and the subagent model"
fi

# scope.txt: allowlist del engagement (gitignored). Lo creamos SIN targets reales (la IP
# de ejemplo queda comentada) para que el archivo exista pero gekko-guard siga fail-closed
# hasta que agregues un host autorizado — no asumimos ningún target por vos.
if [ ! -e "$repo_root/scope.txt" ]; then
  sed 's/^192\.0\.2\.10$/# 192.0.2.10   <- replace with your real target and uncomment/' \
    "$repo_root/toolbox/scope.txt.example" > "$repo_root/scope.txt"
  say "created scope.txt (0 targets → fail-closed; edit it before attacking)"
fi

if [[ -t 0 && -t 1 && -t 2 ]]; then
  setup_pdf || say "PDF with a table of contents pending. Retry with ./setup.sh --pdf"
fi

cat <<DONE

Profile and Pi version verified. To launch:
${node_installed:+  IMPORTANT: a new node was installed. Restart the shell (new terminal) and run: tmux kill-server
}  ./tools/pi-hitl.sh       # workspace menu: pick or create one (engagements/<name>/, with its scope.txt)
                           # without a terminal: GEKKO_WORKSPACE=<name>

gekko-guard (scope/DoS broker + firewall) loads by itself in pi-hitl.sh and reads scope.txt
(fail-closed: without a real host in scope.txt it blocks every command with an IP).
Brand logo at start-up: the mark pre-rendered to ANSI (toolbox/gekko-logo.ans, regenerated
with make-logo-ans.py). It shows on a truecolor terminal; without a TTY, text only.
Inside Pi the banner and shortcuts stay as a header through toolbox/gekko-banner.ts
(pi-hitl.sh loads it with -e; nothing to install).
Pi starts from the repo root: the .pi/agents/ roster is discovered by itself and its
adapters read the canonical prompts in .claude/agents/. /agents requires pi-subagents.
Optional PDF with a table of contents: ./setup.sh --pdf. Help and recovery: ./setup.sh --pdf-help
DONE
exit "$optional_error"
