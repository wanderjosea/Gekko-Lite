"""Explicit, recoverable switch from a local JSONL ledger to PostgreSQL."""
from __future__ import annotations

import ctypes
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from findings_pkg import contract, io_safe, postgres

LEDGER = "findings.jsonl"
STATE = ".gekko-state"
CUT = ".gekko-cut"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}\Z")
HEX = re.compile(r"[a-f0-9]{32}\Z")


def _refuse(code: str) -> None:
    raise io_safe.Refusal(code, f"hallazgos: {code}")


def workspace(root: Path, name: str) -> Path:
    if not NAME.fullmatch(name):
        _refuse("invalid_workspace")
    root = root.resolve(strict=True)
    parent = root / "engagements"
    path = parent / name
    if parent.is_symlink() or path.is_symlink() or not path.is_dir():
        _refuse("invalid_workspace")
    return path


def _private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    _check_private(path)


def _check_private(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        _refuse("unsafe_state")


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def _lock(path: Path, *, directory: bool = False):
    mode = (os.O_RDONLY | os.O_DIRECTORY) if directory else (os.O_RDWR | os.O_CREAT | os.O_NONBLOCK)
    fd = os.open(path, mode | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not directory and (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077):
            _refuse("unsafe_lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def _read_state(path: Path) -> dict | None:
    try:
        data, info = io_safe._read_regular(path, 8192)
    except FileNotFoundError:
        return None
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        _refuse("unsafe_state")
    try:
        result = contract.loads_exact(data.decode("utf-8"))
    except (UnicodeDecodeError, contract.ContractError):
        _refuse("invalid_state")
    if not isinstance(result, dict):
        _refuse("invalid_state")
    return result


def _write_state(path: Path, obj: dict) -> None:
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".state-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(obj, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        _sync_dir(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def config(*, admin: bool = False) -> postgres.Config:
    prefix = "GEKKO_PG_ADMIN_" if admin else "GEKKO_PG_"
    if not os.environ.get("GEKKO_PG_SOCKET"):
        _refuse("service_absent")
    return postgres.Config(
        socket_dir=os.environ["GEKKO_PG_SOCKET"],
        database=os.environ.get("GEKKO_PG_DB", "gekko"),
        user=os.environ.get(prefix + "ROLE", "gekko_admin" if admin else "gekko"),
        schema=os.environ.get("GEKKO_PG_SCHEMA", "gekko_findings"),
        password_env=prefix + "PASSWORD" if prefix + "PASSWORD" in os.environ else None,
    )


def _root_key(root: Path) -> str:
    return hashlib.sha256(os.fsencode(root.resolve(strict=True))).hexdigest()


def capabilities(backend: str) -> dict:
    pg = backend == "postgresql"
    return {"backend": backend, "row_read": 1, "row_write": int(pg),
            "schema": postgres.SCHEMA_VERSION if pg else 0, "history": 1 if pg else 0}


def compatibility_metadata(root: Path) -> dict:
    """Return only local aggregate compatibility information; do not open workspaces or connect."""
    root = root.resolve(strict=True)
    state = root / STATE
    if _kind(state) not in {"directory", "absent"}:
        _refuse("unsafe_state")
    installation = _read_state(state / "findings-installation.json")
    generation = _read_state(state / "findings-generation.json")
    if installation is None and generation is None:
        return {"state": "ready", "installation_id": _root_key(root), "generation": "jsonl",
                "capabilities": capabilities("jsonl")}
    if installation is None or generation is None or generation.get("state") != "ready":
        return {"state": "pending"}
    token, matrix = generation.get("generation"), generation.get("capabilities")
    if not isinstance(token, str) or not HEX.fullmatch(token) or not isinstance(matrix, dict):
        return {"state": "unverified"}
    return {"state": "ready", "installation_id": _install_id(root), "generation": token,
            "capabilities": matrix}


@contextmanager
def profile_compatibility(root: Path, *, updating: bool):
    """Hold the aggregate activation lock from compatibility check through profile writes."""
    root = root.resolve(strict=True)
    state = root / STATE
    _private_dir(state)
    with _lock(state / "findings.lock"):
        metadata = compatibility_metadata(root)
        if metadata["state"] != "ready":
            _refuse("compatibility_unverified")
        yield metadata


def _install_id(root: Path) -> str:
    state = _read_state(root / STATE / "findings-installation.json")
    if state is None:
        _refuse("not_initialized")
    if state.get("root") != _root_key(root) or not isinstance(state.get("id"), str) or not HEX.fullmatch(state["id"]):
        _refuse("installation_mismatch")
    return state["id"]


def init(root: Path, *, runtime: postgres.Config | None = None, prepare=None, target=None) -> None:
    active_config = (runtime or config()).checked()
    connection = asdict(active_config)
    state = root / STATE
    _private_dir(state)
    with _lock(state / "findings.lock"):
        marker = state / "findings-installation.json"
        known = _read_state(marker)
        gen_path = state / "findings-generation.json"
        generation = _read_state(gen_path)
        if known is not None and known.get("connection") != connection:
            _refuse("installation_connection_mismatch")
        # Persist intent first. A legacy marker alone cannot prove an interrupted init.
        initial = generation is None or "initial" in generation
        if initial:
            if generation is None and known is not None:
                _refuse("compatibility_unverified")
            identity = generation.get("initial") if generation else secrets.token_hex(16)
            intent = {"state": "pending", "initial": identity, "root": _root_key(root),
                      "connection": connection, "target_schema": postgres.SCHEMA_VERSION}
            if target is not None:
                intent["target"] = target
            if generation is None:
                _write_state(gen_path, intent)
            elif (not isinstance(identity, str) or not HEX.fullmatch(identity) or generation != intent
                  or (known is not None and _install_id(root) != identity)):
                _refuse("installation_mismatch")
            if known is None:
                _write_state(marker, {"id": identity, "root": intent["root"],
                                      "history_key": secrets.token_hex(32), "connection": connection})
        else:
            if prepare is not None:
                _refuse("installation_changed")
            upgrade = {"state": "pending", "upgrade": True, "target_schema": postgres.SCHEMA_VERSION}
            if generation != upgrade:
                if generation.get("state") == "pending":
                    _refuse("another_cut_pending")
                metadata = compatibility_metadata(root)
                if metadata.get("state") != "ready":
                    _refuse("compatibility_unverified")
                caps = metadata["capabilities"]
                if caps == capabilities("postgresql"):
                    store(root).check()
                    return
                if caps.get("schema") not in (1, 2) or caps != dict(capabilities("postgresql"), schema=caps["schema"]):
                    _refuse("compatibility_unverified")
                _write_state(gen_path, upgrade)
        repository = store(root)
        if prepare is None:
            postgres.provision(active_config, install_id=repository.install_id, admin=config(admin=True))
        else:
            prepare(repository)
        repository.check(restricted=prepare is not None)
        ready = {"state": "ready", "generation": secrets.token_hex(16),
                 "capabilities": capabilities("postgresql")}
        if initial:
            ready["empty_installation"] = repository.install_id
        _write_state(gen_path, ready)


def store(root: Path) -> postgres.Store:
    identity = _install_id(root)
    state = _read_state(root / STATE / "findings-installation.json")
    token = state.get("history_key") if state else None
    if not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{64}", token):
        _refuse("history_key_missing")
    connection = state.get("connection")
    if not isinstance(connection, dict):
        _refuse("invalid_state")
    try:
        configured = postgres.Config(**connection)
    except TypeError:
        _refuse("invalid_state")
    return postgres.Store(configured, install_id=identity, history_key=bytes.fromhex(token))


def root_of(ledger: Path) -> Path | None:
    ledger = ledger.absolute()
    if ledger.name != LEDGER or ledger.parent.parent.name != "engagements":
        return None
    return ledger.parent.parent.parent



def jsonl_fixture(ledger: Path) -> bool:
    """Permit legacy writers only when a test runner opts into a private temporary tree."""
    requested = os.environ.get("GEKKO_JSONL_FIXTURE_ROOT")
    if not requested:
        return False
    root = Path(requested)
    try:
        temporary = Path(tempfile.gettempdir()).resolve(strict=True)
        if root.parent != temporary or root.resolve(strict=True) != root:
            return False
        info = root.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return False
        return ledger.parent.resolve().is_relative_to(root)
    except (OSError, RuntimeError):
        return False


def binding(ledger: Path) -> tuple[postgres.Store, str] | None:
    """Return a validated active backend; migrated paths never fall back to JSONL."""
    root = root_of(ledger)
    if root is None:
        return None
    if _kind(root / STATE) not in {"directory", "absent"}:
        _refuse("unsafe_state")
    if _kind(root / STATE / "findings-installation.json") == "absent":
        if (_kind(ledger) == "directory" or os.environ.get("GEKKO_PG_SOCKET")
                or _kind(root / STATE / "findings-generation.json") != "absent"):
            _refuse("not_initialized")
        return None
    space = workspace(root, ledger.parent.name)
    kind = _kind(space / LEDGER)
    private = _kind(space / CUT)
    if kind != "directory":
        if private != "absent":
            _refuse("cut_inconsistent")
        if kind == "other" or (kind == "file" and ledger.lstat().st_nlink != 1):
            _refuse("not_regular")
        _refuse("migration_pending")
    if private != "directory":
        _refuse("cut_inconsistent")
    journal = _read_state(space / CUT / "cut.json")
    if journal is None:
        _refuse("cut_inconsistent")
    if journal.get("restore") is True and journal.get("result") == "incomplete":
        _refuse("restore_incomplete")
    generation = _read_state(root / STATE / "findings-generation.json")
    if generation is not None and generation.get("state") == "pending" and generation.get("upgrade") is True:
        _refuse("migration_pending")
    if generation is None or (generation.get("state") == "pending" and generation.get("cut") == journal.get("id")):
        _refuse("cut_inconsistent")
    try:
        repo = store(root)
        if repo.import_receipt(space.name) != (journal.get("id"), journal.get("source")):
            _refuse("cut_inconsistent")
    except postgres.StoreError as exc:
        _refuse(exc.code)
    return repo, space.name


def _source(path: Path, provenance: dict | None = None) -> tuple[str, list[dict], os.stat_result | None]:
    try:
        raw, info = io_safe._read_regular(path, io_safe.LEDGER_MAX_BYTES)
    except FileNotFoundError:
        return "new", [], None
    if info.st_nlink != 1:
        _refuse("not_regular")
    token = "file:" + hashlib.sha256(raw).hexdigest()
    evidence = {}
    if provenance is not None:
        if len(json.dumps(provenance, ensure_ascii=True)) > 7000:
            _refuse("invalid_provenance")
        evidence = provenance.get("lines")
        if provenance.get("source") != token or not isinstance(evidence, dict):
            _refuse("invalid_provenance")
        for n, entry in evidence.items():
            if (not re.fullmatch(r"[1-9][0-9]*", n) or not isinstance(entry, dict)
                    or entry.get("generation") not in ("legacy-extension", "v1")
                    or not isinstance(entry.get("evidence_sha256"), str)
                    or not re.fullmatch(r"[a-f0-9]{64}", entry["evidence_sha256"])):
                _refuse("invalid_provenance")
    rows, ids, resolved = [], set(), set()
    for n, line in enumerate(raw.split(b"\n"), 1):
        if not line.strip():
            continue
        try:
            row = contract.loads_exact(line.decode("utf-8"))
            if not isinstance(row, dict):
                raise contract.ContractError("row_type")
            if contract.VERSION_KEY in row:
                origin = evidence.get(str(n))
                if origin is None:
                    raise contract.ContractError("unverified_version_origin")
                resolved.add(str(n))
                if origin["generation"] == "v1":
                    contract.validate_v1(row)
                else:
                    row = postgres.StoredRow(row, revision=0, contract_generation=0)
            identifier = row.get("id")
            if not isinstance(identifier, str) or not identifier or identifier in ids:
                raise contract.ContractError("invalid_id")
        except (UnicodeDecodeError, contract.ContractError) as exc:
            reason = exc.code if isinstance(exc, contract.ContractError) else "invalid_utf8"
            raise io_safe.Refusal("migration_source", f"línea {n}: {reason}") from None
        rows.append(row)
        ids.add(identifier)
    if resolved != evidence.keys():
        _refuse("invalid_provenance")
    parents = {r["id"]: r["derived_from"] for r in rows if "derived_from" in r}
    checked = set()
    for child in parents:
        seen = set()
        while child in parents and child not in checked:
            if child in seen:
                _refuse("migration_cycle")
            seen.add(child)
            parent = parents[child]
            if not isinstance(parent, str) or parent not in ids:
                _refuse("migration_reference")
            child = parent
        checked.update(seen)
    return token, rows, info


def local_scope(space: Path) -> bool:
    try:
        info = (space / "scope.txt").lstat()
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def _review(root: Path, space: Path, token: str, count: int, info: os.stat_result | None) -> str:
    metadata = compatibility_metadata(root)
    if metadata.get("capabilities") != capabilities("postgresql"):
        _refuse("compatibility_unverified")
    directory = workspace(root, space.name).lstat()
    if not local_scope(space):
        _refuse("invalid_workspace")
    version = None
    if info is not None:
        current = (space / LEDGER).lstat()
        if not os.path.samestat(current, info) or current.st_ctime_ns != info.st_ctime_ns:
            _refuse("source_changed")
        version = (info.st_dev, info.st_ino, info.st_ctime_ns)
    identity = [metadata["installation_id"], metadata["generation"], space.name, directory.st_dev,
                directory.st_ino, version, token, count]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def check(root: Path, name: str, provenance: dict | None = None, *, review: bool = False) -> dict:
    space = workspace(root, name)
    if review:
        diagnostic = status(root, name)
        if diagnostic.get("pending") != "workspace":
            _refuse("not_pending" if diagnostic["state"] == "ready" else diagnostic["state"])
        if store(root).import_receipt(name) is not None:
            _refuse("cut_inconsistent")
    token, rows, info = _source(space / LEDGER, provenance)
    result = {"source": token, "rows": len(rows)}
    if review:
        result["review"] = _review(root, space, token, len(rows), info)
    return result


def _exchange(live_fd: int, archive_fd: int) -> None:
    try:
        function = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        _refuse("exchange_unavailable")
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    function.restype = ctypes.c_int
    if function(live_fd, os.fsencode(LEDGER), archive_fd, b"legacy.jsonl", 2) != 0:
        _refuse("exchange_unavailable")


def _kind(path: Path) -> str:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return "absent"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    return "other"



def _cancel_unsupported_exchange(generation, live, archive, journal, database, name) -> None:
    """Undo only a verified pre-exchange marker while both cut locks are held."""
    if ("previous_generation" not in journal or _kind(live) != "file" or _kind(archive) != "directory"
            or _source(live, journal.get("provenance"))[0] != journal["source"]
            or database.import_receipt(name) is not None):
        return
    previous = journal["previous_generation"]
    if previous is None:
        generation.unlink()
        _sync_dir(generation.parent)
    elif isinstance(previous, dict) and previous.get("state") == "ready":
        _write_state(generation, previous)


def activate(root: Path, name: str, expected: str | None, provenance: dict | None = None, *, review: str | None = None) -> dict:
    """Install the permanent barrier before publishing rows, including on retry."""
    from findings_pkg.ledger import database_snapshot

    space = workspace(root, name)
    state = root / STATE
    live, private = space / LEDGER, space / CUT
    archive, journal = private / "legacy.jsonl", private / "cut.json"
    generation = state / "findings-generation.json"
    if _kind(state) != "directory":
        _refuse("not_initialized")
    if expected is None and review is None:
        _refuse("source_changed")
    with _lock(state / "findings.lock"), _lock(space, directory=True) as space_fd:
        if not os.path.samestat(os.fstat(space_fd), workspace(root, name).lstat()):
            _refuse("source_changed")
        current = _read_state(generation)
        if current and ("initial" in current or "upgrade" in current):
            _refuse("migration_pending")
        database = store(root)
        receipt = database.import_receipt(name)
        if _kind(private) != "absent":
            _check_private(private)
        cut = _read_state(journal)
        if cut is not None and cut.get("restore") is True:
            _refuse("destination_is_restore")
        if cut is None:
            if receipt or _kind(live) not in {"file", "absent"} or (review is not None and _kind(private) != "absent"):
                _refuse("cut_inconsistent")
            cut = {"id": secrets.token_hex(16)}
        elif review is not None:
            # A repeated confirmation may only observe its own completed import.
            if cut.get("review") != review or not receipt or not current or current.get("state") != "ready":
                _refuse("source_changed")
        if not isinstance(cut.get("id"), str) or not HEX.fullmatch(cut["id"]):
            _refuse("cut_journal_mismatch")
        if current and current.get("state") == "pending" and current.get("cut") != cut["id"]:
            _refuse("another_cut_pending")
        kind = _kind(live)
        if kind == "directory":
            if (expected is not None and cut.get("source") != expected
                    or provenance is not None and provenance != cut.get("provenance")):
                _refuse("cut_journal_mismatch")
            token, rows, _ = _source(archive, cut.get("provenance"))
            if token != cut.get("source") or (receipt is not None and receipt != (cut["id"], token)):
                _refuse("cut_inconsistent")
        elif kind in ("file", "absent") and receipt is None:
            if review is not None:
                database.check()
            verified_provenance = provenance if provenance is not None else cut.get("provenance")
            token, rows, info = _source(live, verified_provenance)
            if expected is not None and token != expected:
                _refuse("source_changed")
            if review is not None:
                if review != _review(root, space, token, len(rows), info):
                    _refuse("source_changed")
                cut["review"] = review
            elif cut.get("source") != token:
                cut.pop("review", None)
            _private_dir(private)
            prepared = current is not None and current.get("state") == "pending"
            if not prepared:
                cut["previous_generation"] = current
            cut["source"] = token
            cut["provenance"] = verified_provenance
            _write_state(journal, cut)
            if token == "new":
                _write_state(generation, {"state": "pending", "cut": cut["id"]})
                os.mkdir(LEDGER, 0o700, dir_fd=space_fd)
            else:
                archive.mkdir(mode=0o700, exist_ok=True)
                _sync_dir(private)
                archive_fd = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    _write_state(generation, {"state": "pending", "cut": cut["id"]})
                    try:
                        _exchange(space_fd, archive_fd)
                    except io_safe.Refusal as exc:
                        if exc.kind == "exchange_unavailable":
                            _cancel_unsupported_exchange(generation, live, archive, cut, database, name)
                        raise
                finally:
                    os.close(archive_fd)
                verified, _, saved = _source(archive, cut.get("provenance"))
                if (verified != token or not saved or not os.path.samestat(saved, info)
                        or saved.st_mode != info.st_mode):
                    _refuse("cut_inconsistent")
        else:
            _refuse("cut_inconsistent")
        _sync_dir(space)
        _sync_dir(private)
        if receipt is None:
            database.replace_snapshot(name, rows, expected_revision=0, import_receipt=(cut["id"], token))
        if database.import_receipt(name) != (cut["id"], token):
            _refuse("cut_inconsistent")
        if not current or current.get("state") != "ready" or receipt is None:
            _write_state(generation, {"state": "ready", "generation": secrets.token_hex(16),
                                      "capabilities": capabilities("postgresql")})
        snapshot = database_snapshot(live, require_ready=True)
        if snapshot is None or snapshot[1] < 1 or (snapshot[1] == 1 and snapshot[0] != rows):
            _refuse("cut_inconsistent")
        return {"state": "active", "source": token}


def command(args) -> None:
    from findings_pkg import backup, backup_store

    try:
        root = Path(args.root).resolve(strict=True)
        provenance_path = getattr(args, "provenance", None)
        provenance = _read_state(Path(provenance_path)) if provenance_path else None
        if provenance_path and provenance is None:
            _refuse("invalid_provenance")
        if args.migration_action == "init":
            init(root)
            result = {"state": "initialized", "schema": postgres.SCHEMA_VERSION}
        elif args.migration_action == "status":
            result = status(root, args.workspace)
        elif args.migration_action == "check":
            result = check(root, args.workspace, provenance, review=args.review)
        elif args.migration_action == "backup":
            result = backup.backup(root, args.workspace, Path(args.destination))
        elif args.migration_action == "restore":
            result = backup.restore(root, args.workspace, Path(args.archive))
        else:
            result = activate(root, args.workspace, args.source, provenance, review=args.review)
    except backup_store.BackupStoreError as exc:
        _refuse(exc.code)
    except postgres.StoreError as exc:
        _refuse(exc.code)
    except OSError:
        _refuse("storage_unavailable")
    print(json.dumps(result, sort_keys=True))


def status(root: Path, name: str | None = None) -> dict:
    try:
        if _kind(root / STATE) not in {"directory", "absent"}:
            _refuse("unsafe_state")
        generation = _read_state(root / STATE / "findings-generation.json")
        if generation and generation.get("state") == "pending":
            cause = "cut" if "cut" in generation else "installation"
            return {"state": "migration_pending", "pending": cause}
        if _read_state(root / STATE / "findings-installation.json") is None:
            configured = config().checked()
            if not (Path(configured.socket_dir) / ".s.PGSQL.5432").exists():
                return {"state": "service_absent"}
        repository = store(root)
        if not (Path(repository.config.socket_dir) / ".s.PGSQL.5432").exists():
            return {"state": "service_absent"}
        if generation is None:
            return {"state": "migration_pending", "pending": "installation"}
        if compatibility_metadata(root).get("capabilities") != capabilities("postgresql"):
            return {"state": "schema_incompatible"}
        repository.check()
        if name is not None:
            from findings_pkg.ledger import database_snapshot
            path = workspace(root, name) / LEDGER
            if database_snapshot(path, require_ready=True) is None:
                _refuse("not_initialized")
        return {"state": "ready", "schema": postgres.SCHEMA_VERSION}
    except io_safe.Refusal as exc:
        if exc.kind == "migration_pending":
            return {"state": "migration_pending", "pending": "workspace"}
        return {"state": exc.kind}
    except postgres.StoreError as exc:
        return {"state": exc.code}
    except OSError:
        return {"state": "storage_unavailable"}
