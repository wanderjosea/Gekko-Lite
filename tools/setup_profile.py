"""Crash-resumable, per-file journal for applying a local GEKKO profile plan.

This module changes only explicitly allowlisted destinations under one profile
root. It is a file transaction helper, not a package installer.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Mapping


ENV_MAX_BYTES = 65536
ENV_KEY = re.compile(r"[A-Z][A-Z0-9_]*\Z")
ENV_ALLOWED = re.compile(r"GEKKO_[A-Z0-9_]+\Z")
ENV_IGNORED = {
    "GEKKO_EGRESS_SCOPE", "GEKKO_EGRESS", "GEKKO_EGRESS_HOSTS", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
    "GEKKO_CONSOLE_PANE", "GEKKO_CONSOLE_STYLE_BEFORE", "GEKKO_CONSOLE_ACTIVE_STYLE_BEFORE", "GEKKO_COORD_STATE",
    "GEKKO_SESSION_ID", "NODE_OPTIONS", "BASH_ENV", "ENV", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "GIT_DIR",
    "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_EXEC_PATH",
    "GEKKO_PG_ADMIN_PASSWORD", "GEKKO_PG_ADMIN_ROLE", "PGPASSWORD",
    "GEKKO_ONBOARDING_READY", "GEKKO_ONBOARDING_SESSION", "GEKKO_CONFIG_LOCK",
}
ENV_FORBIDDEN = {"GEKKO_EXEC", "GEKKO_PYTHON", "GEKKO_OVPN_SOURCE"}


class EnvError(RuntimeError):
    pass


def _env_error(path: str, line: int, message: str) -> EnvError:
    return EnvError(f"error: {path}:{line}: {message}")


def _env_key_label(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_]{1,64}", key) else "<clave inválida>"


def _read_env_file(path: str) -> str | None:
    if not path:
        return None
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise EnvError(f"error: archivo de entorno inseguro: {path}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise EnvError(f"error: archivo de entorno inseguro: {path}")
        data = os.read(fd, ENV_MAX_BYTES + 1)
        if len(data) > ENV_MAX_BYTES:
            raise EnvError(f"error: archivo de entorno demasiado grande: {path}")
    finally:
        os.close(fd)
    if b"\0" in data:
        raise EnvError(f"error: archivo de entorno contiene NUL: {path}")
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise EnvError(f"error: archivo de entorno no es UTF-8 válido: {path}") from None


def _env_value(text: str, pos: int, path: str, lineno: int) -> tuple[str, int]:
    if pos >= len(text):
        return "", pos
    quote = text[pos] if text[pos] in "'\"" else ""
    if quote:
        pos += 1
        out = []
        while pos < len(text) and text[pos] != quote:
            ch = text[pos]
            if ch in "\r\n\0":
                raise _env_error(path, lineno, "valor no permitido")
            if quote == '"' and ch in "$`":
                hint = " (no se ejecuta shell; guardá credenciales con ./setup.sh o exportalas en tu shell)"
                raise _env_error(path, lineno, f"expansión de shell no permitida{hint}")
            if quote == '"' and ch == "\\":
                pos += 1
                if pos >= len(text) or text[pos] not in '\\"':
                    raise _env_error(path, lineno, "escape no permitido entre comillas dobles")
                ch = text[pos]
            out.append(ch)
            pos += 1
        if pos >= len(text):
            raise _env_error(path, lineno, "comillas sin cerrar")
        pos += 1
        if pos < len(text) and text[pos] not in " \t":
            raise _env_error(path, lineno, "texto inesperado después del valor")
        return "".join(out), pos
    if text[pos] == "~":
        raise _env_error(path, lineno, "'~' no se expande en archivos de entorno; usá una ruta absoluta")
    out = []
    while pos < len(text) and text[pos] not in " \t":
        ch = text[pos]
        if ch == "\\":
            pos += 1
            if pos >= len(text):
                raise _env_error(path, lineno, "escape incompleto")
            ch = text[pos]
        elif ch in "'\"$`;|&<>()\r\n\0":
            hint = " (no se ejecuta shell; guardá credenciales con ./setup.sh o exportalas en tu shell)" if ch in "$`" else ""
            raise _env_error(path, lineno, f"carácter de shell no permitido{hint}")
        out.append(ch)
        pos += 1
    return "".join(out), pos


def _parse_env_text(text: str, path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        pos = len(raw) - len(raw.lstrip(" \t"))
        if pos == len(raw) or raw[pos] == "#":
            continue
        if raw.startswith("export", pos) and pos + 6 < len(raw) and raw[pos + 6] in " \t":
            pos += 6
        while True:
            while pos < len(raw) and raw[pos] in " \t":
                pos += 1
            if pos == len(raw) or raw[pos] == "#":
                break
            eq = raw.find("=", pos)
            if eq < 0 or any(ch in " \t" for ch in raw[pos:eq]):
                raise _env_error(path, lineno, "se esperaba KEY=VALUE")
            key = raw[pos:eq]
            if not ENV_KEY.fullmatch(key):
                raise _env_error(path, lineno, f"variable '{_env_key_label(key)}' no permitida en archivo de entorno (sólo GEKKO_*)")
            pos = eq + 1
            value, pos = _env_value(raw, pos, path, lineno)
            if key in ENV_FORBIDDEN:
                raise _env_error(path, lineno, f"variable '{_env_key_label(key)}' no permitida en archivo de entorno")
            ignored = key in ENV_IGNORED or key.startswith("GIT_CONFIG")
            if not ignored and key != "NO_COLOR" and not ENV_ALLOWED.fullmatch(key):
                raise _env_error(path, lineno, f"variable '{_env_key_label(key)}' no permitida en archivo de entorno (sólo GEKKO_*)")
            if not ignored:
                values[key] = value
    return values


def parse_env_files(env_path: str, cred_override: str, cred_default: str, initial: Mapping[str, str] | None = None) -> tuple[dict[str, str], bool, str]:
    inherited = dict(os.environ if initial is None else initial)
    env_values = _parse_env_text(_read_env_file(env_path) or "", env_path)
    cred_path = cred_override or env_values.get("GEKKO_CRED_ENV", "") or cred_default
    cred_values = _parse_env_text(_read_env_file(cred_path) or "", cred_path)
    merged = dict(env_values)
    for key, value in cred_values.items():
        if key not in inherited and key not in env_values:
            merged[key] = value
    ovpn_from_env = not inherited.get("GEKKO_OVPN") and bool(env_values.get("GEKKO_OVPN"))
    return merged, ovpn_from_env, cred_path


def parse_env_cli(args: list[str]) -> None:
    if len(args) != 3:
        raise SystemExit("operación parse-env inválida")
    try:
        values, ovpn_from_env, _ = parse_env_files(*args)
    except EnvError as error:
        raise SystemExit(str(error)) from None
    print(f"META\tovpn_from_env\t{int(ovpn_from_env)}")
    for key, value in values.items():
        print(f"SET\t{key}\t{value}")
    print("OK\t1")


def _version_at_least(raw: str, major: int, minor: int) -> bool:
    match = re.search(r"(\d+)\.(\d+)", raw)
    return bool(match and (int(match[1]), int(match[2])) >= (major, minor))


def doctor_cli(args: list[str]) -> None:
    if len(args) != 6:
        raise SystemExit("operación doctor inválida")
    pi_required, repo_root, cfg_dir, env_path, cred_override, cred_default = args
    failures = 0

    def report(level: str, message: str) -> None:
        nonlocal failures
        if level == "FAIL":
            failures += 1
        print(f"[{level}] {message}")

    def run(argv: list[str], env=None) -> subprocess.CompletedProcess[str] | None:
        try:
            return subprocess.run(argv, text=True, capture_output=True, timeout=10, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None

    paths = {name: shutil.which(name) for name in ("git", "tmux", "node", "python3", "npm", "pi")}
    for name in ("git", "tmux", "node", "python3", "npm", "pi"):
        report("OK" if paths[name] else "FAIL", f"{name} disponible" if paths[name] else f"falta {name}")
    tmux = run([paths["tmux"], "-V"]) if paths["tmux"] else None
    report("OK" if tmux and _version_at_least(tmux.stdout, 3, 2) else "FAIL", "tmux >= 3.2")
    node = run([paths["node"], "--version"]) if paths["node"] else None
    report("OK" if node and _version_at_least(node.stdout, 22, 19) else "FAIL", "node >= 22.19")
    node_ts = run([paths["node"], "-p", "process.features.typescript"]) if paths["node"] else None
    report("OK" if node_ts and node_ts.stdout.strip() in {"strip", "transform"} else "FAIL", "node ejecuta TypeScript")
    pi = run([paths["pi"], "--version"]) if paths["pi"] else None
    pi_version = re.search(r"\d+\.\d+\.\d+", pi.stdout if pi else "")
    report("OK" if pi_version and pi_version.group() == pi_required else "FAIL", f"Pi {pi_required}")

    guard = Path(repo_root, "toolbox", "gekko-guard.ts")
    try:
        guard_text = guard.read_text(encoding="utf-8")
        guard_ok = bool(re.search(r"^export default function gekkoGuard", guard_text, re.MULTILINE))
        for module in set(re.findall(r'"(\./guard/[a-z-]+\.ts)"', guard_text)):
            guard_ok = guard_ok and bool(re.search(r"^export ", Path(repo_root, "toolbox", module).read_text(encoding="utf-8"), re.M))
    except (OSError, UnicodeError):
        guard_ok = False
    report("OK" if guard_ok else "FAIL", "guard y módulos íntegros")

    state_dir = Path(os.environ.get("GEKKO_WS_ROOT") or repo_root, ".gekko-state")
    try:
        state = state_dir.lstat()
        safe_state = stat.S_ISDIR(state.st_mode) and not stat.S_ISLNK(state.st_mode) and state.st_uid == os.getuid()
        report("OK" if safe_state else "FAIL", ".gekko-state seguro")
        if safe_state and stat.S_IMODE(state.st_mode) != 0o700:
            report("WARN", ".gekko-state debería tener modo 0700 (chmod 700)")
    except FileNotFoundError:
        report("OK", ".gekko-state aún no existe")
    except OSError:
        report("FAIL", ".gekko-state no se pudo inspeccionar")

    try:
        parsed, _, cred_path = parse_env_files(env_path, cred_override, cred_default)
        report("OK", "archivos de entorno declarativos válidos")
    except EnvError as error:
        report("FAIL", str(error).removeprefix("error: "))
        parsed, cred_path = {}, cred_override or cred_default
    effective = dict(os.environ)
    effective.update(parsed)
    # An own server is optional: without GEKKO_LLM_URL the provider comes from Pi (/login, /gekko-endpoint).
    own_server = bool(effective.get("GEKKO_LLM_URL"))
    if own_server:
        report("OK" if re.fullmatch(r"https?://.+/v1", effective["GEKKO_LLM_URL"]) else "FAIL", "GEKKO_LLM_URL disponible y válida")
        report("OK" if effective.get("GEKKO_LLM_KEY") else "FAIL", "GEKKO_LLM_KEY disponible")
    else:
        report("OK", "sin servidor propio (proveedor desde Pi con /login o /gekko-endpoint)")
    if cred_path:
        try:
            mode = stat.S_IMODE(os.lstat(cred_path).st_mode)
            if mode != 0o600:
                report("WARN", f"archivo de credenciales debería tener modo 0600 (chmod 600 {cred_path})")
        except FileNotFoundError:
            pass
        except OSError:
            report("WARN", "no se pudieron comprobar permisos del archivo de credenciales")

    def load_json(name: str):
        try:
            return json.loads(Path(cfg_dir, name).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None

    models = load_json("models.json")
    providers = models.get("providers") if isinstance(models, dict) else None
    models_ok = (models is None and not own_server and not Path(cfg_dir, "models.json").exists()) or isinstance(providers, dict) and all(isinstance(p, dict) and isinstance(p.get("models"), list) and not (isinstance(p.get("baseUrl"), str) and p["baseUrl"].startswith("$")) for p in providers.values())
    report("OK" if models_ok else "FAIL", "models.json válido y con baseUrl literal")
    aliases = load_json("modealias.json")
    alias_items = aliases.get("aliases") if isinstance(aliases, dict) else None
    aliases_ok = isinstance(alias_items, list) and any(isinstance(a, dict) and a.get("id") == "sub-128k" for a in alias_items)
    report("OK" if aliases_ok else "FAIL" if own_server else "WARN",
           "modealias.json contiene sub-128k" if aliases_ok or own_server
           else "modealias.json sin sub-128k (elegí el modelo de subagentes en /gekko-endpoint)")
    subagents = load_json("subagents.json")
    sub_ok = isinstance(subagents, dict) and all(subagents.get(k) == v for k, v in {"maxConcurrent": 1, "maxConcurrentForeground": 1, "maxSubagentDepth": 0, "backgroundByDefault": False}.items())
    report("OK" if sub_ok else "FAIL", "subagents.json fija 1/1/0 y foreground")

    git_hooks = run([paths["git"], "-C", repo_root, "config", "core.hooksPath"]) if paths["git"] else None
    report("OK" if git_hooks and git_hooks.stdout.strip() == ".githooks" else "WARN", "core.hooksPath=.githooks")
    docker_bin = shutil.which("docker")
    if not docker_bin:
        report("FAIL", "docker ausente (requerido para el modo por defecto toolbox; spec 097)")
    else:
        report("OK", "docker disponible")
        try:
            info = subprocess.run([docker_bin, "info"], capture_output=True, text=True, timeout=5)
            report("OK" if info.returncode == 0 else "FAIL",
                   "daemon de Docker accesible" if info.returncode == 0 else "daemon de Docker inaccesible (requerido para toolbox)")
            if info.returncode == 0:
                img = subprocess.run([docker_bin, "image", "inspect", "gekko-toolbox:latest"], capture_output=True, text=True, timeout=5)
                report("OK" if img.returncode == 0 else "FAIL",
                       "imagen gekko-toolbox:latest presente" if img.returncode == 0 else "imagen gekko-toolbox:latest ausente (corré make build en toolbox/)")
        except Exception as exc:
            report("FAIL", f"no se pudo comprobar Docker: {exc}")
    report("OK" if shutil.which("setfacl") else "WARN",
           "setfacl disponible" if shutil.which("setfacl") else "setfacl ausente (opcional para modo toolbox)")
    go_bin = shutil.which("go")
    if not go_bin:
        report("WARN", "go ausente (opcional; requerido >= 1.26 para compilar el puente gráfico gekko-op)")
    else:
        try:
            go_env = dict(os.environ, GOTOOLCHAIN="local")
            go_res = subprocess.run([go_bin, "version"], capture_output=True, text=True, timeout=5, env=go_env)
            go_ver = go_res.stdout.strip()
            go_match = re.search(r"go(\d+)\.(\d+)", go_ver)
            go_ok = go_res.returncode == 0 and go_match is not None and (int(go_match.group(1)), int(go_match.group(2))) >= (1, 26)
            report("OK" if go_ok else "WARN",
                   f"go >= 1.26 disponible ({go_ver})" if go_ok else f"go >= 1.26 requerido para gekko-op (detectado: {go_ver or 'sin versión'})")
        except Exception:
            report("WARN", "no se pudo comprobar la versión de go (opcional para gekko-op)")
    pil = run([paths["python3"], "-I", "-c", "import PIL.Image, PIL.ImageDraw, PIL.ImageFont"]) if paths["python3"] else None
    report("OK" if pil and pil.returncode == 0 else "WARN", "python3 Pillow disponible (evidence_shot.py)")
    psycopg = run([paths["python3"], "-B", "-c", "import psycopg"]) if paths["python3"] else None
    report("OK" if psycopg and psycopg.returncode == 0 else "WARN", "driver psycopg disponible")
    pdf_path = Path(repo_root, "toolbox", ".pdf-release", "render.oci.tar")
    try:
        pdf_regular = stat.S_ISREG(pdf_path.lstat().st_mode)
    except OSError:
        pdf_regular = False
    report("OK" if shutil.which("podman") and pdf_regular else "WARN", "bundle PDF local disponible")
    report("OK" if shutil.which("herdr") else "WARN", "Herdr disponible")
    raise SystemExit(1 if failures else 0)


class ProfileError(RuntimeError):
    def __init__(self, code: str, paths: tuple[str, ...] = ()):
        self.code, self.paths = code, paths
        super().__init__(code)


def _json_bytes(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _atomic(path: Path, data: bytes, mode: int = 0o600, *, expected=None) -> None:
    fd, name = tempfile.mkstemp(prefix=".gekko-tmp-", dir=path.parent)
    temp = Path(name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
        if expected is not None and not _matches(path, expected):
            raise ProfileError("profile_conflict", (path.name,))
        os.replace(temp, path)
        _fsync_dir(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try: os.fsync(fd)
    finally: os.close(fd)


def _state(path: Path) -> dict:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return {"exists": False, "mode": None, "data": None}
    except OSError:
        raise ProfileError("unsafe_destination", (str(path),))
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise ProfileError("unsafe_destination", (str(path),))
        data = stream.read(8 * 2**20 + 1)
        if len(data) > 8 * 2**20:
            raise ProfileError("profile_file_too_large", (str(path),))
    return {"exists": True, "mode": stat.S_IMODE(st.st_mode), "data": data.hex()}


def _matches(path: Path, state: dict) -> bool:
    return _state(path) == state


class Profile:
    """Manage a profile using relative allowlisted targets and a durable journal."""
    def __init__(self, profile_root: str | Path, allowed_targets, *, external_targets=None):
        root = Path(profile_root).resolve(strict=True)
        if not root.is_dir() or root.stat().st_uid != os.getuid():
            raise ProfileError("unsafe_profile_root")
        allow = frozenset(str(x) for x in allowed_targets)
        if not allow or any(not x or Path(x).is_absolute() or ".." in Path(x).parts for x in allow):
            raise ProfileError("invalid_allowlist")
        self.root, self.allow = root, allow
        self.external = dict(external_targets or {})
        if self.external.keys() - allow:
            raise ProfileError("invalid_allowlist")
        self.meta = root / ".gekko-profile"
        self.lock_path = root / ".gekko-profile.lock"

    def _lock(self):
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077:
            os.close(fd); raise ProfileError("unsafe_lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def _target(self, rel: str) -> Path:
        if rel not in self.allow: raise ProfileError("target_not_allowed")
        if rel in self.external:
            path = Path(self.external[rel])
            parent = path.parent.lstat()
            if not path.is_absolute() or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o022:
                raise ProfileError("unsafe_destination", (rel,))
            return path
        path = self.root / rel
        parent = path.parent.resolve(strict=True)
        if parent != path.parent or (parent != self.root and self.root not in parent.parents):
            raise ProfileError("path_escape")
        if path.is_symlink(): raise ProfileError("unsafe_destination", (rel,))
        return path

    def _read_meta(self) -> dict:
        try:
            st = self.meta.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
                raise ProfileError("unsafe_metadata")
            obj = json.loads(self.meta.read_text())
            if not isinstance(obj, dict): raise ValueError()
            return obj
        except FileNotFoundError:
            return {"generation": 0, "receipt": None}
        except ProfileError: raise
        except Exception: raise ProfileError("invalid_metadata") from None

    def plan(self, changes: Mapping[str, bytes | None], *, tree_id: str = "local", private=(), preimages=None, compatibility=None) -> dict:
        if not isinstance(changes, Mapping) or not changes or any(k not in self.allow for k in changes):
            raise ProfileError("invalid_plan")
        fd = self._lock()
        try:
            meta = self._read_meta()
            if meta.get("receipt") and meta["receipt"].get("phase") in {"apply", "rollback"}:
                raise ProfileError("operation_pending")
            targets = []
            for rel, content in changes.items():
                if content is not None and not isinstance(content, bytes): raise ProfileError("invalid_content")
                path = self._target(rel)
                before = _state(path)
                if preimages is not None and before != preimages.get(rel):
                    raise ProfileError("stale_profile", (rel,))
                mode = before["mode"] if before["exists"] and rel not in private else 0o600
                after = ({"exists": False, "mode": None, "data": None} if content is None else
                         {"exists": True, "mode": mode, "data": content.hex()})
                if before != after:
                    targets.append({"path": rel, "before": before, "after": after})
            return {"tree_id": str(tree_id), "base_generation": int(meta["generation"]),
                    "operation_id": secrets.token_hex(16), "targets": targets,
                    "compatibility": compatibility}
        finally: os.close(fd)

    def apply(self, plan: dict, *, cut: Callable[[str, int], None] | None = None) -> int:
        fd = self._lock()
        try:
            meta = self._read_meta()
            if meta.get("receipt") and meta["receipt"].get("phase") in {"apply", "rollback"}: raise ProfileError("operation_pending")
            if plan.get("base_generation") != meta["generation"]: raise ProfileError("stale_plan")
            self._validate_plan(plan)
            if not plan["targets"]:
                return meta["generation"]
            receipt = {**plan, "generation": meta["generation"] + 1, "phase": "apply", "next": 0}
            self._publish(meta, receipt)
            if cut: cut("published", 0)
            self._advance(receipt, cut)
            return receipt["generation"]
        finally: os.close(fd)

    def recover(self, *, operation_id=None, tree_id=None, verify=None, cut: Callable[[str, int], None] | None = None) -> str:
        fd = self._lock()
        try:
            meta = self._read_meta(); receipt = meta.get("receipt")
            if not receipt: return "clean"
            if ((operation_id is not None and operation_id != receipt.get("operation_id"))
                    or (tree_id is not None and tree_id != receipt.get("tree_id"))):
                raise ProfileError("stale_receipt")
            if receipt.get("phase") == "done": return "complete"
            if receipt["phase"] == "apply":
                if verify:
                    verify(receipt.get("compatibility"))
                self._advance(receipt, cut)
            else:
                self._reverse(receipt, cut)
            current = self._read_meta().get("receipt")
            return "complete" if not current or current.get("phase") == "done" else "pending"
        finally: os.close(fd)

    def retry(self, *, cut: Callable[[str, int], None] | None = None) -> int:
        fd = self._lock()
        try:
            receipt = self._read_meta().get("receipt")
            if not receipt or receipt["phase"] != "apply": raise ProfileError("no_pending_apply")
            self._advance(receipt, cut)
            return receipt["generation"]
        finally: os.close(fd)

    def rollback(self, *, operation_id=None, tree_id=None, cut: Callable[[str, int], None] | None = None) -> int:
        fd = self._lock()
        try:
            meta = self._read_meta(); receipt = meta.get("receipt")
            if not receipt: raise ProfileError("no_pending_operation")
            # Generation receipt prevents older copies reverting later content-identical state.
            if meta["generation"] != receipt["generation"]: raise ProfileError("stale_receipt")
            if ((operation_id is not None and operation_id != receipt.get("operation_id"))
                    or (tree_id is not None and tree_id != receipt.get("tree_id"))):
                raise ProfileError("stale_receipt")
            if receipt.get("phase") == "rollback":
                self._reverse(receipt, cut)
                return self._read_meta()["generation"]
            self._preflight_reverse(receipt)
            reverse_from = receipt.get("intent", receipt["next"] - 1)
            receipt["phase"], receipt["next"] = "rollback", min(reverse_from, len(receipt["targets"]) - 1)
            self._publish(meta, receipt)
            if cut: cut("rollback_published", receipt["next"])
            self._reverse(receipt, cut)
            return self._read_meta()["generation"]
        finally: os.close(fd)

    def _validate_plan(self, plan):
        if not isinstance(plan, dict) or not isinstance(plan.get("targets"), list):
            raise ProfileError("invalid_plan")
        seen = set()
        for item in plan["targets"]:
            rel = item.get("path") if isinstance(item, dict) else None
            if rel in seen: raise ProfileError("duplicate_target")
            seen.add(rel); path = self._target(rel)
            if not _matches(path, item["before"]): raise ProfileError("stale_profile", (rel,))

    def _publish(self, meta, receipt):
        _atomic(self.meta, _json_bytes({"generation": max(meta["generation"], receipt["generation"]), "receipt": receipt}))

    def _advance(self, receipt, cut):
        for i in range(receipt["next"]):
            item = receipt["targets"][i]
            if not _matches(self._target(item["path"]), item["after"]):
                raise ProfileError("profile_conflict", (item["path"],))
        for i in range(receipt["next"], len(receipt["targets"])):
            item = receipt["targets"][i]; path = self._target(item["path"])
            before, after = item["before"], item["after"]
            if _matches(path, before):
                receipt["intent"] = i
                _atomic(self.meta, _json_bytes({"generation": receipt["generation"], "receipt": receipt}))
                if cut: cut("intent", i)
                self._write_state(path, after, before)
                if cut: cut("replaced", i)
            elif receipt.get("intent") != i or not _matches(path, after):
                raise ProfileError("profile_conflict", (item["path"],))
            else:
                _fsync_dir(path.parent)
            receipt["next"] = i + 1; receipt.pop("intent", None)
            _atomic(self.meta, _json_bytes({"generation": receipt["generation"], "receipt": receipt}))
            if cut: cut("advanced", i)
        receipt["phase"] = "done"
        _atomic(self.meta, _json_bytes({"generation": receipt["generation"], "receipt": receipt}))

    def _preflight_reverse(self, receipt):
        next_step, intent = receipt["next"], receipt.get("intent")
        for i, item in enumerate(receipt["targets"]):
            path = self._target(item["path"])
            options = (item["before"], item["after"]) if i == intent else (
                item["after"] if i < next_step else item["before"],)
            if _state(path) not in options:
                raise ProfileError("profile_conflict", (item["path"],))

    def _reverse(self, receipt, cut):
        next_step = receipt["next"]
        for i, item in enumerate(receipt["targets"]):
            path = self._target(item["path"])
            options = (item["before"], item["after"]) if i <= next_step else (item["before"],)
            if _state(path) not in options:
                raise ProfileError("profile_conflict", (item["path"],))
        for i in range(receipt["next"], -1, -1):
            item = receipt["targets"][i]; path = self._target(item["path"])
            if _matches(path, item["after"]):
                receipt["intent"] = i
                _atomic(self.meta, _json_bytes({"generation": receipt["generation"], "receipt": receipt}))
                if cut: cut("rollback_intent", i)
                self._write_state(path, item["before"], item["after"])
                if cut: cut("rollback_replaced", i)
            elif not _matches(path, item["before"]):
                raise ProfileError("profile_conflict", (item["path"],))
            else:
                _fsync_dir(path.parent)
            receipt["next"] = i - 1; receipt.pop("intent", None)
            _atomic(self.meta, _json_bytes({"generation": receipt["generation"], "receipt": receipt}))
            if cut: cut("rollback_advanced", i)
        for item in receipt["targets"]:
            if not _matches(self._target(item["path"]), item["before"]):
                raise ProfileError("profile_conflict", (item["path"],))
        _atomic(self.meta, _json_bytes({"generation": receipt["generation"] + 1, "receipt": None}))

    def _write_state(self, path, state, expected):
        if not state["exists"]:
            if not _matches(path, expected):
                raise ProfileError("profile_conflict", (path.name,))
            path.unlink()
            _fsync_dir(path.parent)
            return
        _atomic(path, bytes.fromhex(state["data"]), state["mode"], expected=expected)

# ---- spec 099: endpoint manager (single writer under Profile._lock) ----
PROVIDER_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
MODEL_ID_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}\Z")
KEY_VAR_RE = re.compile(r"GEKKO_[A-Z0-9_]{1,32}_KEY\Z")
RESERVED_KEYS = {"GEKKO_LLM_KEY": "provider", "GEKKO_PROVIDER_KEY": "provider"}
PAYLOAD_MAX = 65536
SECRET_MAX = 4096
SUBAGENT_ALIAS = "sub-128k"
_PENDING_PHASES = {"apply", "rollback"}


def _payload() -> dict:
    data = sys.stdin.buffer.read(PAYLOAD_MAX + 1)
    if len(data) > PAYLOAD_MAX:
        raise ProfileError("payload_too_large")
    try:
        obj = json.loads(data.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeDecodeError):
        raise ProfileError("invalid_payload") from None
    if not isinstance(obj, dict):
        raise ProfileError("invalid_payload")
    return obj


def _safe_parent(path: Path) -> None:
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise ProfileError("unsafe_destination", (path.name,))


def _read_safe(path: Path) -> bytes | None:
    """Read a regular, owned, single-link, non-symlink file; None if absent."""
    try:
        _safe_parent(path)
    except FileNotFoundError:
        raise ProfileError("unsafe_destination", (path.name,)) from None
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise ProfileError("unsafe_destination", (path.name,))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise ProfileError("unsafe_destination", (path.name,)) from None
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise ProfileError("unsafe_destination", (path.name,))
        data = stream.read(ENV_MAX_BYTES * 4 + 1)
    if len(data) > ENV_MAX_BYTES * 4:
        raise ProfileError("profile_file_too_large", (path.name,))
    return data


def _read_text(path: Path) -> str | None:
    data = _read_safe(path)
    if data is None:
        return None
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ProfileError("invalid_file", (path.name,)) from None


def _read_json(path: Path, default: dict) -> dict:
    text = _read_text(path)
    if text is None:
        return default
    try:
        obj = json.loads(text)
    except ValueError:
        raise ProfileError("invalid_json", (path.name,)) from None
    if not isinstance(obj, dict):
        raise ProfileError("invalid_json", (path.name,))
    return obj


def _env_serialize(value: str) -> str:
    if not isinstance(value, str) or any(c in value for c in "\r\n\0"):
        raise ProfileError("invalid_secret_chars")
    if "'" not in value:
        return f"'{value}'"
    if "$" in value or "`" in value:
        raise ProfileError("invalid_secret_chars")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _assign_re(key: str):
    return re.compile(r"[ \t]*(export[ \t]+)?" + re.escape(key) + r"[ \t]*=")


def _env_upsert(text: str, updates: Mapping[str, str]) -> str:
    lines = text.splitlines(keepends=True)
    for key, value in updates.items():
        pattern = _assign_re(key)
        hits = [i for i, line in enumerate(lines) if pattern.match(line)]
        if hits:
            i = hits[-1]
            prefix = "export " if pattern.match(lines[i]).group(1) else ""
            lines[i] = f"{prefix}{key}={_env_serialize(value)}\n"
        else:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(f"{key}={_env_serialize(value)}\n")
    return "".join(lines)


def _env_delete(text: str, key: str) -> str:
    pattern = _assign_re(key)
    return "".join(line for line in text.splitlines(keepends=True) if not pattern.match(line))


def _check_env(old: str, new: str, path: Path, changed: set[str]) -> None:
    """Revalidate with the real parser; every key outside `changed` must be untouched."""
    try:
        before = _parse_env_text(old, str(path))
        after = _parse_env_text(new, str(path))
    except EnvError:
        raise ProfileError("invalid_env", (path.name,)) from None
    keys = (before.keys() | after.keys()) - changed
    if any(before.get(k) != after.get(k) for k in keys) or len(new.encode()) > ENV_MAX_BYTES:
        raise ProfileError("invalid_env", (path.name,))


def _env_mode(path: Path) -> int:
    try:
        return stat.S_IMODE(path.lstat().st_mode) or 0o600
    except FileNotFoundError:
        return 0o600


def _norm_key_var(provider: str) -> str:
    return "GEKKO_" + provider.upper().replace("-", "_") + "_KEY"


def _validate_base_url(url) -> str:
    if not isinstance(url, str) or not re.match(r"https?://", url) or len(url) > 2048:
        raise ProfileError("invalid_base_url")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "$" in url or "\\" in url:
        raise ProfileError("invalid_base_url")
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        parts.port
    except ValueError:
        raise ProfileError("invalid_base_url") from None
    if (not parts.hostname or "@" in parts.netloc or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or "?" in url or "#" in url):
        raise ProfileError("invalid_base_url")
    return url


def _validate_models(models) -> list[dict]:
    if not isinstance(models, list) or not 1 <= len(models) <= 256:
        raise ProfileError("invalid_models")
    out, seen = [], set()
    for item in models:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not MODEL_ID_RE.fullmatch(item["id"]):
            raise ProfileError("invalid_models")
        mid = item["id"]
        if mid in seen:
            raise ProfileError("invalid_models")
        seen.add(mid)
        name = item.get("name", mid)
        if not isinstance(name, str) or not name or len(name) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in name):
            raise ProfileError("invalid_models")
        entry = {"id": mid, "name": name}
        entry["reasoning"] = item.get("reasoning", False)
        entry["input"] = item.get("input", ["text"])
        entry["cost"] = item.get("cost", {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0})
        entry["contextWindow"] = item.get("contextWindow", 131072)
        entry["maxTokens"] = item.get("maxTokens", 16384)
        if not isinstance(entry["reasoning"], bool):
            raise ProfileError("invalid_models")
        if (not isinstance(entry["input"], list) or not entry["input"]
                or any(x not in ("text", "image") for x in entry["input"])):
            raise ProfileError("invalid_models")
        cost = entry["cost"]
        if (not isinstance(cost, dict) or len(cost) > 8
                or any(not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0
                       for k, v in cost.items())):
            raise ProfileError("invalid_models")
        for k in ("contextWindow", "maxTokens"):
            if isinstance(entry[k], bool) or not isinstance(entry[k], int) or not 1 <= entry[k] <= 2**31:
                raise ProfileError("invalid_models")
        out.append(entry)
    return out


def _providers_of(models_json: dict) -> dict:
    providers = models_json.setdefault("providers", {})
    if not isinstance(providers, dict) or any(not isinstance(v, dict) for v in providers.values()):
        raise ProfileError("invalid_json", ("models.json",))
    return providers


def _ref(key_var: str) -> str:
    return "${" + key_var + "}"


def _endpoint_run(args: list[str], op: str) -> dict:
    if len(args) != 3:
        raise SystemExit("operación de endpoint inválida")
    directory, cred_env, hitl_env = args
    payload = _payload()
    profile = Profile(directory, ("models.json", "modealias.json"))
    cred, hitl = Path(cred_env), Path(hitl_env)
    for env_path in (cred, hitl):
        if not env_path.is_absolute():
            raise ProfileError("unsafe_destination", (env_path.name,))
    fd = profile._lock()
    try:
        receipt = profile._read_meta().get("receipt")
        if receipt is not None and (not isinstance(receipt, dict) or receipt.get("phase") in _PENDING_PHASES):
            raise ProfileError("operation_pending")
        return {"apply": _endpoint_apply, "remove": _endpoint_remove, "ovpn": _comment_ovpn}[op](
            profile, cred, hitl, payload)
    finally:
        os.close(fd)


def _endpoint_apply(profile: Profile, cred: Path, hitl: Path, payload: dict) -> dict:
    provider = payload.get("provider")
    if not isinstance(provider, str) or not PROVIDER_RE.fullmatch(provider):
        raise ProfileError("invalid_provider")
    # select: only the default and the subagent alias change; models.json and the key stay as they are. The caller
    # names a model that Pi already lists (its own or a built-in provider's) with the limits Pi reports for it.
    select = payload.get("select", False)
    if not isinstance(select, bool):
        raise ProfileError("invalid_payload")
    if not select:
        base_url = _validate_base_url(payload.get("baseUrl"))
        api = payload.get("api", "openai-completions")
        if not isinstance(api, str) or not re.fullmatch(r"[a-z0-9-]{1,48}", api):
            raise ProfileError("invalid_api")
    models = _validate_models(payload.get("models"))
    ids = [m["id"] for m in models]
    key_var = None if select else payload.get("keyVar") or _norm_key_var(provider)
    if not select and (not isinstance(key_var, str) or not KEY_VAR_RE.fullmatch(key_var)
                       or key_var in ENV_FORBIDDEN or key_var in ENV_IGNORED):
        raise ProfileError("invalid_key_var")
    secret = payload.get("secret")
    if secret is not None and not isinstance(secret, str):
        raise ProfileError("invalid_secret")
    if secret is not None and len(secret) > SECRET_MAX:
        raise ProfileError("invalid_secret")
    no_auth = payload.get("noAuth", False)
    set_default = payload.get("setDefault", False)
    set_sub = payload.get("setSubagent", False)
    keep_key = payload.get("keepKeyForNewUrl", False)
    if not all(isinstance(x, bool) for x in (no_auth, set_default, set_sub, keep_key)) or select and not (set_default or set_sub):
        raise ProfileError("invalid_payload")
    default_model = payload.get("defaultModel")
    if set_default and (not isinstance(default_model, str) or default_model not in ids):
        raise ProfileError("invalid_default_model")
    sub_model = payload.get("subagentModel")
    if set_sub:
        sub_model = sub_model or (default_model if isinstance(default_model, str) and default_model in ids else ids[0])
        if not isinstance(sub_model, str) or sub_model not in ids:
            raise ProfileError("invalid_default_model")
        # A default context for a model Pi reports none for would promise one it may not have.
        if select and "contextWindow" not in next(m for m in payload["models"] if m["id"] == sub_model):
            raise ProfileError("subagent_context_unknown")

    alias_path = profile.root / "modealias.json"
    writes: list[tuple[Path, bytes, int]] = [] if select else _provider_writes(
        profile.root / "models.json", cred, provider, base_url, api, models, key_var, secret, no_auth, keep_key)
    if set_default:
        hitl_old = _read_text(hitl) or ""
        updates = {"GEKKO_PROVIDER": provider, "GEKKO_MODEL": default_model}
        new_hitl = _env_upsert(hitl_old, updates)
        _check_env(hitl_old, new_hitl, hitl, set(updates))
        writes.append((hitl, new_hitl.encode(), 0o600))
    if set_sub:
        alias_json = _read_json(alias_path, {"aliases": []})
        aliases = alias_json.setdefault("aliases", [])
        if not isinstance(aliases, list) or any(not isinstance(a, dict) for a in aliases):
            raise ProfileError("invalid_json", ("modealias.json",))
        # modealias puts these fields over the target's: left stale they would promise a larger context than the model has.
        limits = next(m for m in models if m["id"] == sub_model)
        fresh = {"id": SUBAGENT_ALIAS, "provider": provider, "model": sub_model, "target": f"{provider}/{sub_model}",
                 **{k: limits[k] for k in ("contextWindow", "reasoning", "input")},
                 "maxTokens": min(limits["maxTokens"], limits["contextWindow"])}
        for a in aliases:
            if a.get("id") == SUBAGENT_ALIAS:
                a.update(fresh)
                break
        else:
            aliases.append(fresh)
        writes.append((alias_path, _json_pretty(alias_json), _env_mode(alias_path)))
    _commit(writes, env_first=True)
    return {"ok": True, "provider": provider, "keyVar": key_var, "modelsCount": len(models)}


def _provider_writes(models_path: Path, cred: Path, provider: str, base_url: str, api: str, models: list[dict], key_var: str,
                     secret: str | None, no_auth: bool, keep_key: bool) -> list[tuple[Path, bytes, int]]:
    models_json = _read_json(models_path, {"providers": {}})
    providers = _providers_of(models_json)
    existing = providers.get(provider)
    if not isinstance(existing, dict):
        # Pi answers for a provider that has a stored login with that login: under a new own URL its key would go there.
        try:
            logins = _read_json(models_path.parent / "auth.json", {})   # only the entry names are used
        except ProfileError:
            raise ProfileError("auth_unreadable") from None
        if provider in logins:
            raise ProfileError("login_name_taken")
    if key_var in RESERVED_KEYS and provider != RESERVED_KEYS[key_var] and not (
            isinstance(existing, dict) and existing.get("apiKey") == _ref(key_var)):
        raise ProfileError("reserved_key_var")
    for other, entry in providers.items():
        if other != provider and entry.get("apiKey") == _ref(key_var):
            raise ProfileError("key_var_collision", (other,))
    entry = dict(existing) if isinstance(existing, dict) else {}
    entry.update({"api": api, "baseUrl": base_url, "apiKey": _ref(key_var), "models": models})
    providers[provider] = entry
    writes: list[tuple[Path, bytes, int]] = [(models_path, _json_pretty(models_json), _env_mode(models_path))]

    cred_old = _read_text(cred)
    cred_text = cred_old or ""
    current = _parse_env_text(cred_text, str(cred)).get(key_var)
    value = secret if secret else None
    if value is None and no_auth:
        value = "local"
    if value is None and not current:
        raise ProfileError("missing_secret", (key_var,))
    # A kept key would go to whatever answers at the new URL: the operator confirms that, or gives a key for it.
    if (value is None and not keep_key and isinstance(existing, dict)
            and str(existing.get("baseUrl", "")).rstrip("/") != base_url.rstrip("/")):
        raise ProfileError("key_url_changed")
    if value is not None:
        new_cred = _env_upsert(cred_text, {key_var: value})
        _check_env(cred_text, new_cred, cred, {key_var})
        if _parse_env_text(new_cred, str(cred)).get(key_var) != value:
            raise ProfileError("invalid_env", (cred.name,))
        writes.append((cred, new_cred.encode(), 0o600))
    return writes


def _json_pretty(value) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode()


def _commit(writes, env_first: bool = False) -> None:
    # apply: env files first, JSON after, so a mid-way I/O failure never leaves models.json pointing at an unset variable.
    if env_first:
        writes = sorted(writes, key=lambda w: w[0].suffix == ".json")
    for path, data, mode in writes:
        _atomic(path, data, mode)


def _endpoint_remove(profile: Profile, cred: Path, hitl: Path, payload: dict) -> dict:
    provider = payload.get("provider")
    if not isinstance(provider, str) or not PROVIDER_RE.fullmatch(provider):
        raise ProfileError("invalid_provider")
    remove_key = payload.get("removeKey", False)
    if not isinstance(remove_key, bool):
        raise ProfileError("invalid_payload")
    models_path = profile.root / "models.json"
    models_json = _read_json(models_path, {})
    providers = _providers_of(models_json)
    if provider not in providers:
        raise ProfileError("provider_not_found")
    if len(providers) <= 1:
        raise ProfileError("last_provider")
    ref = providers.pop(provider).get("apiKey")
    writes: list[tuple[Path, bytes, int]] = [(models_path, _json_pretty(models_json), _env_mode(models_path))]
    removed = False
    match = re.fullmatch(r"\$\{(GEKKO_[A-Z0-9_]{1,32}_KEY)\}", ref) if isinstance(ref, str) else None
    if remove_key and match:
        key_var = match.group(1)
        if (key_var not in RESERVED_KEYS and not any(p.get("apiKey") == ref for p in providers.values())):
            cred_old = _read_text(cred)
            if cred_old is not None:
                new_cred = _env_delete(cred_old, key_var)
                if new_cred != cred_old:
                    _check_env(cred_old, new_cred, cred, {key_var})
                    writes.append((cred, new_cred.encode(), _env_mode(cred)))
                    removed = True
    # A default that names a removed provider would stop the next launch: Gekko goes back to its own default.
    hitl_old = _read_text(hitl)
    if hitl_old is not None and _parse_env_text(hitl_old, str(hitl)).get("GEKKO_PROVIDER") == provider:
        new_hitl = _env_delete(_env_delete(hitl_old, "GEKKO_PROVIDER"), "GEKKO_MODEL")
        _check_env(hitl_old, new_hitl, hitl, {"GEKKO_PROVIDER", "GEKKO_MODEL"})
        writes.append((hitl, new_hitl.encode(), 0o600))
    _commit(writes)
    return {"ok": True, "provider": provider, "removedKey": removed}


def _comment_ovpn(profile: Profile, cred: Path, hitl: Path, payload: dict) -> dict:
    old = _read_text(hitl)
    if old is None:
        return {"ok": True, "changed": False}
    pattern = _assign_re("GEKKO_OVPN")
    lines = old.splitlines(keepends=True)
    changed = False
    for i, line in enumerate(lines):
        if pattern.match(line):
            lines[i] = "# " + line.lstrip(" \t")
            changed = True
    if changed:
        new = "".join(lines)
        _check_env(old, new, hitl, {"GEKKO_OVPN"})
        _atomic(hitl, new.encode(), _env_mode(hitl))
    return {"ok": True, "changed": changed}


def endpoint_cli(args: list[str]) -> None:
    op = {"endpoint-apply": "apply", "endpoint-remove": "remove", "comment-hitl-ovpn": "ovpn"}[args[0]]
    try:
        print(json.dumps(_endpoint_run(args[1:], op), ensure_ascii=True))
    except ProfileError as error:
        raise SystemExit("perfil: " + " ".join((error.code, *error.paths))) from None
    except (OSError, ValueError):
        raise SystemExit("perfil: io_error") from None


def main(args: list[str]) -> None:
    if args and args[0] in {"endpoint-apply", "endpoint-remove", "comment-hitl-ovpn"}:
        endpoint_cli(args)
        return
    if args and args[0] == "parse-env":
        parse_env_cli(args[1:])
        return
    if args and args[0] == "doctor":
        doctor_cli(args[1:])
        return
    arity = 6 if args and args[0] == "resume" else 5
    if len(args) != arity or args[0] not in {"rollback", "resume", "status"}:
        raise SystemExit("operación de perfil inválida")
    action, directory, environment, tree_id, operation_id = args[:5]
    tree = Path(tree_id)
    targets = ("models.json", "modealias.json", "subagents.json", "settings.json", "gekko-env")
    sys.path.insert(0, str(tree / ".claude" / "tools"))
    sys.path.insert(0, str(tree / "tools"))
    from findings_pkg.cut import profile_compatibility
    from findings_pkg.io_safe import Refusal
    from setup_compat import candidate, recheck, require_pi

    try:
        profile = Profile(directory, targets, external_targets={"gekko-env": Path(environment)})
        if action == "status":
            meta = profile._read_meta()
            receipt = meta["receipt"] or {}
            print(json.dumps({"generation": meta["generation"], "phase": receipt.get("phase", "clean"),
                              "operation_id": receipt.get("operation_id")}))
        elif action == "rollback":
            profile.rollback(operation_id=operation_id, tree_id=tree_id)
            print("Perfil recuperado. Se conservan Pi, las descargas de extensiones, el entorno Python y PostgreSQL.")
        else:
            required_pi = args[5]
            with profile_compatibility(tree, updating=True) as installation:
                def verify(decision):
                    fp, _ = candidate(tree)
                    checked = recheck(decision, installation, fp)
                    if checked["state"] != "compatible":
                        raise ProfileError(checked["reason"])
                    require_pi(required_pi)

                result = profile.recover(operation_id=operation_id, tree_id=tree_id, verify=verify)
                print(f"estado del perfil: {result}")
    except (ProfileError, OSError, Refusal, ValueError) as error:
        code = error.code if isinstance(error, ProfileError) else error.kind if isinstance(error, Refusal) else "io_error"
        raise SystemExit(f"perfil: {code}") from None


if __name__ == "__main__":
    main(sys.argv[1:])
