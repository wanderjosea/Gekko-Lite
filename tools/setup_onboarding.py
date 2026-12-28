"""Optional local components for setup.sh. Never opens a workspace."""
from __future__ import annotations

import getpass
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
import platform
import pwd
import re
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / ".claude/tools"))
from findings_pkg import cut, io_safe, postgres


LOCK = Path(__file__).with_name("setup-pi-lock.json")
NPM = "node_modules/@tintinweb/pi-subagents"
GIT = "github.com/GoodDingo/pi-modealias"
COMMIT = "fc3091398cea7ac9e4335bd6272c1b24a4b19cfe"
SOURCES = {"pi-subagents": "npm:@tintinweb/pi-subagents@0.26.3", "modealias": f"git:{GIT}@v0.1.0"}
DIGESTS = {
    "pi-subagents": "27f37286134f83ffab3bbaae6599d2dd139359c962ebe96194ea697850780933",
    "modealias": "511b8796a50c7ff51c29511728772a3a414ab306d10aeec48cd6ed1a7c5279bb",
}


def confirm(message):
    try:
        return input(f"{message} [s/N] ").strip().lower() in ("s", "sí", "si")
    except EOFError:
        return False


def clean_env(home):
    return {"HOME": str(home), "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def verified(root, name):
    """Compare the installed contents too, including the npm dependency closure."""
    digest = hashlib.sha256()
    folders = {"modealias": root}
    if name == "pi-subagents":
        folders = {k: root / k for k in json.loads(LOCK.read_text())["packages"] if k}
    for package, folder in sorted(folders.items()):
        if not folder.is_dir() or folder.resolve() != folder.absolute():
            return False
        for file in sorted(folder.rglob("*")):
            path = file.relative_to(folder)
            if file.is_symlink():
                return False
            if path.parts[0] == ".git" or path.as_posix() == "node_modules/.package-lock.json" or file.is_dir():
                continue
            if not file.is_file() or file.stat().st_size > 8 * 2**20:
                return False
            digest.update(f"{package}/{path}\0".encode())
            digest.update(hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest() == DIGESTS[name]


def download(root, name):
    with tempfile.TemporaryDirectory() as scratch:
        def run(*args):
            return subprocess.run(args, cwd=root, env=clean_env(scratch), stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, check=True, timeout=180).stdout.strip()
        if name == "pi-subagents":
            lock = LOCK.read_bytes()
            (root / "package-lock.json").write_bytes(lock)
            (root / "package.json").write_text(json.dumps(json.loads(lock)["packages"][""]))
            run("npm", "ci", "--legacy-peer-deps", "--ignore-scripts", "--no-audit", "--no-fund")
        else:
            run("git", "-c", "core.hooksPath=/dev/null", "clone", "--depth=1", "--single-branch",
                "--branch", "v0.1.0", f"https://{GIT}.git", ".")
            if run("git", "rev-parse", "HEAD") != COMMIT:
                raise ValueError("integridad")


def destination(profile, name):
    return profile / ".gekko-extensions" / f"{name}-{SOURCES[name].rsplit('@', 1)[1]}"


def acquire(profile, name):
    root = destination(profile, name)
    root.parent.mkdir(mode=0o700, exist_ok=True)
    info = root.parent.lstat()
    if root.parent.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("directorio de extensiones inseguro")
    if not root.exists() and not root.is_symlink():
        with tempfile.TemporaryDirectory(dir=root.parent) as temp:
            stage = Path(temp) / "package"
            stage.mkdir(mode=0o700)
            download(stage, name)
            if not verified(stage, name):
                raise ValueError("integridad")
            with cut._lock(root.parent, directory=True):
                if not root.exists() and not root.is_symlink():
                    stage.rename(root)
    if not verified(root, name):
        raise ValueError("integridad")
    return root / NPM if name == "pi-subagents" else root


def source(entry):
    return entry.get("source") if isinstance(entry, dict) else entry


def probe(entries, model):
    """Query only package registration, never a model, tool or subagent."""
    # One failing extension can abort Pi before it answers either query.
    if len(entries) > 1:
        return {name for name, entry in entries.items() if name in probe({name: entry}, model)}
    if not entries:
        return set()
    with tempfile.TemporaryDirectory() as temp:
        profile = Path(temp) / "profile"
        profile.mkdir(mode=0o700)
        provider = {"api": "openai-completions", "baseUrl": "http://127.0.0.1:1/v1",
                    "apiKey": "synthetic", "models": [{"id": model}]}
        alias = {"id": "sub-128k", "target": f"provider/{model}", "contextWindow": 262144, "maxTokens": 32768}
        (profile / "settings.json").write_text(json.dumps({"packages": list(entries.values())}))
        (profile / "models.json").write_text(json.dumps({"providers": {"provider": provider}}))
        (profile / "modealias.json").write_text(json.dumps({"aliases": [alias]}))
        commands = ("get_commands", "get_available_models")
        requests = "".join(json.dumps({"id": cmd, "type": cmd}) + "\n" for cmd in commands)
        env = dict(clean_env(temp), PI_CODING_AGENT_DIR=str(profile), PI_OFFLINE="1", PI_TELEMETRY="0")
        try:
            result = subprocess.run(
                ["pi", "--offline", "--no-session", "--mode", "rpc", "--no-context-files", "--no-skills",
                 "--no-prompt-templates", "--no-themes", "--no-builtin-tools", "--provider", "provider", "--model", model],
                env=env, cwd=temp, input=requests, capture_output=True, text=True, timeout=90, check=True)
            replies = {}
            for line in result.stdout.splitlines():
                if line.startswith("{"):
                    msg = json.loads(line)
                    if msg.get("type") == "response" and msg.get("success") and msg.get("id") in commands:
                        replies[msg["id"]] = msg["data"]
            loaded = set()
            if "pi-subagents" in entries:
                origin = Path(source(entries["pi-subagents"])) / "src/index.ts"
                if any(c.get("name") == "agents" and c.get("source") == "extension"
                       and c.get("sourceInfo", {}).get("path") == str(origin)
                       for c in replies.get("get_commands", {}).get("commands", [])):
                    loaded.add("pi-subagents")
            if "modealias" in entries and any(m.get("provider") == "modealias" and m.get("id") == "sub-128k"
                                              for m in replies.get("get_available_models", {}).get("models", [])):
                loaded.add("modealias")
            return loaded
        except subprocess.TimeoutExpired:
            print(f"{next(iter(entries))} · Pi no respondió en 90 segundos. Cerrá otras sesiones y reintentá.")
            return set()
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, AttributeError, TypeError):
            return set()


def extensions(profile, settings, model):
    packages = settings.get("packages", [])
    if (profile.is_symlink() or profile.stat().st_uid != os.getuid() or profile.stat().st_mode & 0o022):
        raise ValueError("perfil inseguro")
    if not isinstance(packages, list) or not all(isinstance(source(p), str) for p in packages):
        raise ValueError("paquetes inválidos")
    results, candidates, changes = {}, {}, {}
    for name, reference in SOURCES.items():
        matches = [i for i, p in enumerate(packages)
                   if re.search(rf"(?:^|[/:])(?:pi-)?{name}(?:\.git)?(?:@[^/]+|-[v0-9.]+)?/?$", source(p))]
        if len(matches) > 1:
            print(f"{name} · error · hay varias entradas en settings.json. Revisalas y repetí ./setup.sh.")
            results[name] = "error"
            continue
        index = matches[0] if matches else None
        entry = packages[index] if matches else ""
        options = dict(entry) if isinstance(entry, dict) else {}
        local = destination(profile, name)
        target = local / NPM if name == "pi-subagents" else local
        native = profile / ("npm" if name == "pi-subagents" else f"git/{GIT}")
        try:
            registered = source(entry)
            if registered in (reference, reference.rsplit("@", 1)[0]) and verified(native, name):
                target = native / NPM if name == "pi-subagents" else native
            elif registered != str(target) or not verified(local, name):
                target = None
            if target is None or "extensions" in options:
                reason = "ausente" if not matches else "fuente, versión o filtros distintos"
                print(f"{name} · {reason}. Origen aprobado {reference}. Perfil {profile}. Sin sudo.")
                print("Se conserva la versión anterior. Recuperar el perfil no borra las descargas.")
                if not confirm("¿Preparar y habilitar este paquete, reemplazando su entrada y filtro de extensiones?"):
                    results[name] = "omitido"
                    continue
                options.pop("extensions", None)
                target = target or acquire(profile, name)
                changes[name] = (index, {**options, "source": str(target)} if options else str(target))
            candidates[name] = {**options, "source": str(target)} if options else str(target)
        except (OSError, ValueError, subprocess.SubprocessError):
            print(f"{name} · error al descargar o verificar la integridad. Revisá la conexión y repetí ./setup.sh.")
            results[name] = "error"
    if candidates:
        print("Verificando cada extensión en Pi offline. Puede llevar hasta 90 segundos por paquete.")
    loaded = probe(candidates, model)
    for name in candidates:
        results[name] = "listo" if name in loaded else "error"
        if name not in loaded:
            print(f"{name} · error de carga en Pi. Revisá el paquete y repetí ./setup.sh.")
        elif name in changes:
            index, entry = changes[name]
            if index is None:
                settings.setdefault("packages", []).append(entry)
            else:
                packages[index] = entry
    return results


def python_bin():
    for path in (Path(os.environ.get("GEKKO_PYTHON", "")), Path.home() / ".local/share/gekko/venv/bin/python3"):
        if path.is_absolute() and not re.search(r"[\x00-\x1f\x7f]", str(path)) and path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return sys.executable


def driver_ready():
    return subprocess.run([python_bin(), "-IB", "-c", "import psycopg"], env=clean_env(Path.home()),
                          capture_output=True, timeout=15).returncode == 0


def platform_version():
    try:
        os_info = platform.freedesktop_os_release()
    except OSError:
        return None
    if Path("/run/systemd/system").is_dir():
        return {("debian", "13"): "17", ("ubuntu", "24.04"): "16"}.get((os_info.get("ID"), os_info.get("VERSION_ID")))
    return None


def system(*args, sql=None):
    # Only fixed system binaries run with elevated privileges, outside the checkout.
    proc = subprocess.run(args, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                          input=sql, text=True, stdout=subprocess.PIPE if sql or args[0].endswith("pg_lsclusters") else None,
                          stderr=subprocess.DEVNULL if sql else None,
                          timeout=120 if sql else 900, check=True)
    return (proc.stdout or "").strip()


def clusters():
    tool = "/usr/bin/pg_lsclusters"
    return system(tool, "--no-header").splitlines() if Path(tool).exists() else []


def choose_cluster(rows, version):
    if len(rows) > 1:
        for i, row in enumerate(rows, 1):
            print(i, " ".join(row.split()[:4]))
        value = input("Hay varios clústeres. Elegí el número de destino (puerto 5432) ")
        if not value.isdecimal() or not 1 <= int(value) <= len(rows):
            raise ValueError("identificá un único clúster local")
        row = rows[int(value) - 1]
    else:
        row = rows[0]
    major, name, port, state, user, *_ = row.split()
    if (major != version or port != "5432" or user != "postgres" or state not in ("online", "down")
            or not re.fullmatch("[a-zA-Z0-9_]+", name)):
        raise ValueError("clúster incompatible. Verificá versión, propietario y puerto 5432 con pg_lsclusters")
    return name, state


def install_package(package):
    if os.geteuid() == 0:
        raise ValueError("ejecutá ./setup.sh como usuario normal")
    if not confirm(f"¿Instalar {package} y sus dependencias con sudo apt-get?"):
        return False
    system("/usr/bin/sudo", "--", "/usr/bin/apt-get", "install", "-y", "--", package)
    return True


def install_driver():
    venv = Path.home() / ".local/share/gekko/venv"
    if os.geteuid() == 0 or (os.environ.get("GEKKO_PYTHON") == python_bin() and python_bin() != str(venv / "bin/python3")):
        raise ValueError("instalá psycopg en tu GEKKO_PYTHON o usá el entorno de usuario sin sudo")
    if not confirm(f"¿Preparar {venv} e instalar psycopg[binary]==3.3.2 desde PyPI como usuario?"):
        return False
    cfg = venv / "pyvenv.cfg"
    if (venv.resolve() != venv or (venv / "bin").is_symlink() or cfg.is_symlink()
            or venv.exists() and (not venv.is_dir() or venv.stat().st_uid != os.getuid()
                                  or venv.stat().st_mode & 0o022 or any(venv.iterdir()) and not cfg.is_file())):
        raise ValueError("entorno de Python inseguro o ajeno. Revisá GEKKO_PYTHON y el directorio de Gekko")
    if not (venv / "bin/python3").exists():
        if not platform_version():
            raise ValueError("prepará Python con venv y Psycopg según docs/install-update.md")
        if subprocess.run(["/usr/bin/python3", "-I", "-c", "import ensurepip"], capture_output=True).returncode:
            if not install_package("python3-venv"):
                return False
        venv.mkdir(parents=True, mode=0o700, exist_ok=True)
        subprocess.run(["/usr/bin/python3", "-I", "-m", "venv", str(venv)], env=clean_env(Path.home()),
                       cwd="/", check=True, timeout=180)
    python = str(venv / "bin/python3")
    if subprocess.run([python, "-IB", "-c",
                       "import sys; sys.exit(sys.prefix == sys.base_prefix or sys.prefix != sys.argv[1])", str(venv)],
                      cwd="/", env=clean_env(Path.home()), timeout=15).returncode:
        raise ValueError("el intérprete no pertenece al entorno de Gekko")
    subprocess.run([python, "-I", "-m", "pip", "--isolated", "install", "--only-binary=:all:",
                    "--disable-pip-version-check", "psycopg[binary]==3.3.2"], cwd="/", env=clean_env(Path.home()),
                   check=True, timeout=360)
    if not driver_ready():
        raise ValueError("el intérprete de Gekko no puede importar psycopg")
    return True


def local_cluster(version):
    if not version:
        raise ValueError("la preparación automática requiere Debian 13 o Ubuntu 24.04 con systemd. Ver docs/install-update.md")
    rows = clusters()
    if not rows:
        if not install_package(f"postgresql-{version}"):
            return False
        rows = clusters()
        if not rows:
            raise ValueError("servicio ausente. Revisá pg_lsclusters antes de reintentar")
    name, status = choose_cluster(rows, version)
    if status == "down":
        if not confirm(f"¿Iniciar el clúster {version}/{name} en el puerto 5432 con sudo?"):
            return False
        system("/usr/bin/sudo", "--", "/usr/bin/pg_ctlcluster", version, name, "start")
    return name


def psql(sql, database="postgres"):
    return system("/usr/bin/sudo", "-u", "postgres", "--", "/usr/bin/psql", "-X", "-w", "-qAt",
                  "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql", "-p", "5432", "-d", database, sql=sql)


def inspect_server(config, owner):
    config.checked()
    if not postgres._IDENT.fullmatch(owner):
        raise ValueError("nombre de propietario inválido")
    # No connection strings, shell interpolation or server messages in diagnostics.
    return json.loads(psql(f"""
        SELECT json_build_object(
          'cluster', (SELECT system_identifier::text FROM pg_control_system()),
          'major', (current_setting('server_version_num')::int / 10000)::text,
          'name', current_setting('cluster_name'),
          'peer', (SELECT auth_method='peer' AND options IS NULL FROM pg_hba_file_rules
                   WHERE type='local' AND database && ARRAY['all','{config.database}']
                     AND user_name && ARRAY['all','{config.user}'] ORDER BY rule_number LIMIT 1),
          'roles', (SELECT json_object_agg(rolname, json_build_array(oid, shobj_description(oid,'pg_authid'),
                     rolcanlogin, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls
                     OR EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)))
                     FROM pg_roles r WHERE rolname IN ('{owner}','{config.user}')),
          'database', (SELECT json_build_array(oid,datdba) FROM pg_database WHERE datname='{config.database}'));
    """))


def provision_peer(root, repository, target):
    config, identity = repository.config, repository.install_id
    owner, user, db = target["owner"], config.user, config.database
    label = f"gekko-{identity}"
    progress = root / cut.STATE / "findings-provision.json"
    previous = cut._read_state(progress)
    server = inspect_server(config, owner)
    if server["cluster"] != target["cluster"] or not server["peer"]:
        raise ValueError("cambió el clúster o su autenticación")
    if not server["roles"] and not server["database"] and previous is None:
        psql(f"""BEGIN;
            CREATE ROLE "{owner}" NOLOGIN;
            COMMENT ON ROLE "{owner}" IS '{label}';
            CREATE ROLE "{user}" LOGIN;
            COMMENT ON ROLE "{user}" IS '{label}';
            COMMIT;""")
        server = inspect_server(config, owner)
    roles = server["roles"] or {}
    if (roles.get(owner, [])[1:] != [label, False, False] or roles.get(user, [])[1:] != [label, True, False]
            or server["cluster"] != target["cluster"]):
        raise ValueError("los roles locales están ocupados o cambiaron. Revisá su propietario y permisos")
    record = {"installation": identity, "cluster": target["cluster"], "owner": roles[owner][0], "role": roles[user][0]}
    if previous is not None and any(previous.get(k) != v for k, v in record.items()):
        raise ValueError("cambió la identidad de los roles")
    if not server["database"]:
        if previous and "database" in previous:
            raise ValueError("la base local registrada ya no existe")
        cut._write_state(progress, {**record, "phase": "roles"})
        print("Roles verificados. Preparando base local…")
        psql(f'CREATE DATABASE "{db}" OWNER "{owner}";')
        server = inspect_server(config, owner)
    database = server["database"]
    if (not database or database[1] != record["owner"] or target["cluster"] != server["cluster"]
            or (previous and previous.get("database", database[0]) != database[0])):
        raise ValueError("cambió el propietario o la identidad de la base")
    record["database"] = database[0]
    present = psql(f"SELECT to_regnamespace('{config.schema}') IS NOT NULL;", db)
    if present == "f":
        if previous and previous.get("phase") == "schema":
            raise ValueError("falta el esquema registrado")
        cut._write_state(progress, {**record, "phase": "database"})
        print("Base verificada. Preparando esquema…")
        statements = ["BEGIN", f'SET LOCAL ROLE "{owner}"', f'REVOKE ALL ON DATABASE "{db}" FROM PUBLIC',
                      f'GRANT CONNECT ON DATABASE "{db}" TO "{user}"', "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
                      *postgres.schema_header(config, owner, exclusive=True), *postgres.schema_objects(config),
                      f"""INSERT INTO "{config.schema}".meta VALUES ('{identity}', {postgres.SCHEMA_VERSION})""", "COMMIT"]
        psql(";\n".join(statements) + ";", db)
    elif present != "t" or not previous or previous.get("phase") not in ("database", "schema"):
        raise ValueError("ya existe otro esquema. Revisá el destino")
    cut._write_state(progress, {**record, "phase": "schema"})


def ask_password(key, label):
    if key and not os.environ.get(key):
        if not sys.stdin.isatty() or key not in ("GEKKO_PG_PASSWORD", "GEKKO_PG_ADMIN_PASSWORD"):
            raise ValueError("falta la clave de la conexión registrada")
        secret = getpass.getpass(f"Clave {label} de PostgreSQL (solo esta sesión) ")
        if not secret:
            raise ValueError("falta la clave de PostgreSQL")
        os.environ[key] = secret


@contextmanager
def checked_cursor(config):
    try:
        with postgres.connect(config) as conn, conn.cursor() as cur:
            yield cur
    except postgres.StoreError:
        raise
    except Exception as exc:
        raise postgres._query_error(exc, "read_failed") from None


def existing_database(root, config, intent):
    admin = cut.config(admin=True).checked()
    if admin.user == config.user:
        raise ValueError("usá un propietario distinto del rol operativo")
    print(f"Base existente {config.database} · {config.socket_dir}:5432 · esquema {config.schema}")
    if not confirm(f"¿Inicializar con {admin.user} y conceder acceso a {config.user}? Sin crear roles ni bases."):
        return False
    if not config.password_env and confirm("¿La conexión local requiere contraseña?"):
        ask_password("GEKKO_PG_PASSWORD", "operativa")
        config = cut.config().checked()
    ask_password(config.password_env, "operativa")
    with checked_cursor(config) as cur:
        postgres.check_runtime_role(cur, config)
        cur.execute("SELECT to_regnamespace(%s) IS NOT NULL", (config.schema,))
        exists = cur.fetchone()[0]
    if exists and not intent:
        raise ValueError("esquema ocupado. Elegí un esquema nuevo para esta raíz")
    if not exists:
        if config.password_env or confirm("¿El propietario requiere contraseña?"):
            ask_password("GEKKO_PG_ADMIN_PASSWORD", "de provisión")
            admin = cut.config(admin=True).checked()
        with checked_cursor(admin) as cur:
            cur.execute("SELECT has_database_privilege(current_database(), 'CREATE')")
            can_create = cur.fetchone()[0]
        if not can_create:
            raise ValueError("el propietario necesita CREATE sobre la base")

    def prepare(repo):
        if not exists:
            postgres.provision(config, install_id=repo.install_id, admin=admin, exclusive=True)

    cut.init(root, runtime=config, prepare=prepare, target={"admin": admin.user})
    return True


def pending(root):
    state = root / cut.STATE
    if cut._kind(state) not in ("directory", "absent"):
        raise ValueError("estado local inseguro")
    generation = cut._read_state(state / "findings-generation.json")
    if generation and generation.get("state") == "pending" and "initial" in generation:
        if "target" not in generation:
            raise ValueError("retomá la inicialización manual con findings.py migration init --root .")
        if (generation.get("root") != cut._root_key(root)
                or generation.get("target_schema") != postgres.SCHEMA_VERSION
                or not isinstance(generation["initial"], str) or not cut.HEX.fullmatch(generation["initial"])
                or not isinstance(generation["target"], dict)
                or set(generation["target"]) not in ({"admin"}, {"owner", "cluster"})):
            raise ValueError("la preparación pendiente pertenece a otra instalación")
        return generation
    return None


def configure_peer(root, intent):
    version = platform_version()
    user = pwd.getpwuid(os.getuid()).pw_name
    owner = "gekko_owner"
    if not postgres._IDENT.fullmatch(user) or user in ("postgres", "root", owner):
        raise ValueError("la cuenta local no admite el alta peer. Usá docs/install-update.md")
    if not intent and any(k in os.environ for k in ("GEKKO_PG_ROLE", "GEKKO_PG_DB", "GEKKO_PG_SCHEMA",
                                                   "GEKKO_PG_ADMIN_ROLE", "GEKKO_PG_PASSWORD")):
        raise ValueError("falta GEKKO_PG_SOCKET para la configuración indicada")
    name = local_cluster(version)
    if not name:
        return False
    config = postgres.Config("/var/run/postgresql", "gekko", user).checked()
    print(f"Clúster {version}/{name} · {config.socket_dir}:5432 · base {config.database} · esquema {config.schema}")
    print(f"Propietario sin login {owner} · rol operativo {user} por peer. Sin cambios de autenticación.")
    if not confirm("¿Usar sudo como postgres para comprobar y crear solo los recursos pendientes?"):
        return False
    server = inspect_server(config, owner)
    if server["major"] != version or server["name"] != f"{version}/{name}" or not server["peer"]:
        raise ValueError("el destino o la autenticación peer no coinciden. Verificá el clúster")
    if not intent and (server["roles"] or server["database"]):
        raise ValueError("nombre de base o rol ocupado. Configurá una base existente según docs/install-update.md")
    target = {"owner": owner, "cluster": server["cluster"]}
    cut.init(root, runtime=config, target=target, prepare=lambda repo: provision_peer(root, repo, target))
    return True


def database(root):
    states = {"controlador": "pendiente", "servicio PostgreSQL": "pendiente", "esquema": "pendiente"}
    step = "servicio PostgreSQL"
    try:
        intent = pending(root)
        known = cut._read_state(root / cut.STATE / "findings-installation.json")
        if known or intent:
            config = postgres.Config(**(known or intent)["connection"]).checked()
            for key, value in (("SOCKET", config.socket_dir), ("DB", config.database),
                               ("ROLE", config.user), ("SCHEMA", config.schema)):
                if os.environ.get("GEKKO_PG_" + key, value) != value:
                    raise ValueError("la conexión indicada no coincide con esta raíz. Revisá GEKKO_PG_*")
        else:
            config = cut.config().checked() if "GEKKO_PG_SOCKET" in os.environ else None
        if config and not (Path(config.socket_dir) / ".s.PGSQL.5432").is_socket():
            raise ValueError("servicio ausente en el socket registrado. Revisá PostgreSQL y el puerto 5432")
        step = "controlador"
        if not driver_ready():
            print("Controlador · pendiente. Falta Psycopg en el intérprete de Gekko.")
            if not install_driver():
                states[step] = "omitido"
                return 0
            python = python_bin()
            os.execv(python, [python, "-IB", __file__, "database"])
        states[step] = "listo"
        step = "servicio PostgreSQL"
        if known and not intent:
            print(f"Verificando {config.database} en {config.socket_dir}:5432 con el rol registrado.")
            ask_password(config.password_env, "operativa")
        elif config and not (intent and "cluster" in intent.get("target", {})):
            if not os.environ.get("GEKKO_PG_SOCKET"):
                raise ValueError("repetí la preparación con el GEKKO_PG_SOCKET y el propietario originales")
            states[step] = "listo"
            step = "esquema"
            if not existing_database(root, config, intent):
                states[step] = "omitido"
                return 0
        elif not configure_peer(root, intent):
            states[step] = states["esquema"] = "omitido"
            return 0
        states["servicio PostgreSQL"] = "listo"
        step = "esquema"
        cut.store(root).check(restricted=True)
        metadata = cut.compatibility_metadata(root)
        if metadata.get("state") != "ready" or metadata.get("capabilities") != cut.capabilities("postgresql"):
            raise ValueError("compatibilidad pendiente. Revisá ./setup.sh --compat-check")
        states[step] = "listo"
        print("Instalación lista. PostgreSQL no activa espacios. Continuá desde Alt+W en la TUI.")
        return 0
    except (io_safe.Refusal, postgres.StoreError, ValueError, TypeError, KeyError, EOFError, OSError, subprocess.SubprocessError) as exc:
        if isinstance(exc, postgres.StoreError):
            if exc.code == "unavailable":
                step = "servicio PostgreSQL"
            elif exc.code in ("permission", "excess_privilege", "schema_incompatible", "not_initialized", "read_failed"):
                states["servicio PostgreSQL"] = "listo"
                step = "esquema"
            reason = {"excess_privilege": "el rol operativo tiene permisos de administración o creación",
                      "unavailable": "revisá la conexión y la autenticación local",
                      "permission": "faltan permisos de lectura o escritura",
                      "read_failed": "no se pudo verificar el esquema. Revisá la base y los permisos",
                      "schema_incompatible": "versión de esquema incompatible",
                      "config_socket": "socket inválido. Usá una ruta absoluta existente"}.get(exc.code, exc.code)
        elif type(exc) is ValueError:
            reason = str(exc)
        elif isinstance(exc, io_safe.Refusal):
            reason = exc.kind
        else:
            reason = "revisá los permisos, el servicio y el destino. La preparación no se completó"
        states[step] = "error"
        print(f"PostgreSQL · error · {reason}")
        return 1
    finally:
        print("   ".join(f"{component} · {state}" for component, state in states.items()))
        if states["esquema"] != "listo":
            print("Para retomar, repetí ./setup.sh y elegí 3. Se conservan los pasos externos completados.")


def main():
    action = sys.argv[1]
    if action == "python":
        print(python_bin())
        return 0
    if action == "resumable":
        try:
            return 0 if pending(PROJECT) else 1
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1
    if action == "needs-password":
        marker = cut._read_state(Path(sys.argv[2]) / "findings-installation.json")
        return 0 if marker and marker["connection"].get("password_env") == "GEKKO_PG_PASSWORD" else 1
    if action == "status":
        python = python_bin()
        marker = cut._read_state(PROJECT / cut.STATE / "findings-installation.json")
        if marker and sys.stdin.isatty():
            ask_password(marker["connection"].get("password_env"), "operativa")
        os.execv(python, [python, "-IB", str(PROJECT / ".claude/tools/findings.py"), "migration",
                          "status", "--root", str(PROJECT), *sys.argv[2:]])
    if action == "database" and sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty():
        return database(PROJECT)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (io_safe.Refusal, ValueError, TypeError, KeyError, OSError):
        sys.exit("Verificá el estado local y la configuración de PostgreSQL.")
