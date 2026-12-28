"""Private, coordinated workspace archives and explicit isolated restoration."""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path

from findings_pkg import backup_store, contract, cut, io_safe, media, postgres

FORMAT = "gekko-workspace-backup-v1"
DATA_CAP = 128 * 2**20
MANIFEST_CAP = 4 * 2**20
EVIDENCE_CAP = io_safe.LEDGER_MAX_BYTES
CAPTURE = re.compile(r"evidencia/([0-9a-f]{64})\.(?:" +
                     "|".join(map(re.escape, io_safe.IMAGE_EXT.values())) + r")\Z")
STATE_TEMP = re.compile(r"\.state-[a-z0-9_]{8}\Z")


def _fail(code: str) -> None:
    raise io_safe.Refusal(code, f"respaldo: {code}")


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _database_id(repo: postgres.Store) -> str:
    return _hash(contract.canonical([str(Path(repo.config.socket_dir).resolve()), repo.config.database]))


def _parts(relative: str) -> tuple[str, ...]:
    if not isinstance(relative, str) or not relative or io_safe._NO_CONTROL.search(relative):
        _fail("invalid_reference")
    path = Path(relative)
    if path.is_absolute() or not path.parts or ".." in path.parts or path.as_posix() != relative:
        _fail("invalid_reference")
    return path.parts


def _references(ledger: Path, rows) -> set[str]:
    result = set()
    for row in rows:
        value = row.get("evidence")
        artifact = value.get("artifact") if isinstance(value, dict) else None
        if isinstance(artifact, str) and artifact:
            _parts(artifact)
            io_safe.refuse_control_artifact(ledger, artifact)
            if _parts(artifact)[0] in (cut.CUT, cut.STATE):
                _fail("invalid_reference")
            result.add(artifact)
        for shot in media.row_shots(row) or ():
            if shot.get("type") in io_safe.IMAGE_EXT and io_safe.SHA_RE.fullmatch(shot["sha256"]):
                result.add(f"evidencia/{media.image_name(shot['sha256'], shot['type'])}")
    gallery = media.read_gallery(ledger.parent)
    if gallery.bad or gallery.error:
        _fail("gallery_state")
    result.update(f"evidencia/{media.image_name(entry.sha256, entry.mime)}" for entry in gallery.live.values())
    result.update("/".join(parts) for parts in (io_safe.GALLERY_INDEX, io_safe.COMMENTS_PARTS)
                  if _read(ledger.parent, parts) is not None)
    return result


def _read(root: Path, parts: tuple[str, ...], cap=EVIDENCE_CAP, *, archive=False) -> tuple[bytes, int] | None:
    try:
        fd = io_safe.web_open(root, parts, os.O_RDONLY, read_owner=None if archive else 0)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if info.st_nlink != 1 or (archive and (info.st_uid != os.getuid() or info.st_mode & 0o077)):
            _fail("unsafe_archive" if archive else "unsafe_evidence")
        data = io_safe._read_all(fd, cap)
        return data, stat.S_IMODE(info.st_mode)
    finally:
        os.close(fd)


def _create(root: Path, parts: tuple[str, ...], data: bytes, mode=0o600) -> None:
    """Publish a new regular file atomically and never replace an existing name."""
    parent, uid, gid = io_safe._web_parent(root, parts, create=True)
    temp = ".respaldo-" + secrets.token_hex(12)
    try:
        fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            io_safe._hand_over(fd, uid, gid)
            io_safe._write_all(fd, data)
            os.fchmod(fd, mode & 0o777)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            rename = ctypes.CDLL(None, use_errno=True).renameat2
        except AttributeError:
            _fail("atomic_publish_unavailable")
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(parent, os.fsencode(temp), parent, os.fsencode(parts[-1]), 1) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        os.fsync(parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp, dir_fd=parent)
        os.close(parent)
    _sync_parents(root, parts)


def _sync_parents(root: Path, parts: tuple[str, ...]) -> None:
    # The parent walker may have created multiple directories.
    for count in range(len(parts) - 1, 0, -1):
        dir_fd = io_safe.web_open(root, parts[:count], os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    cut._sync_dir(root)


def _private_archive(path: Path) -> Path:
    if path.is_symlink() or not path.is_dir():
        _fail("unsafe_archive")
    info = path.lstat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        _fail("unsafe_archive")
    return path


def backup(root: Path, name: str, destination: Path) -> dict:
    space = cut.workspace(root, name)
    ledger = space / cut.LEDGER
    destination = destination.absolute()
    parent = destination.parent.resolve(strict=True)
    if destination.parent != parent or destination.is_relative_to(root) or parent.stat().st_uid != os.getuid():
        _fail("unsafe_destination")
    with cut._lock(root / cut.STATE / "findings.lock"), cut._lock(space, directory=True):
        bound = cut.binding(ledger)
        if bound is None:
            _fail("workspace_not_active")
        repo, workspace = bound
        database = backup_store.export_workspace(repo, workspace)
        rows = [contract.loads_exact(record["payload"]) for record in database["records"]]
        references = _references(ledger, rows)
        destination.mkdir(mode=0o700)
        cut._sync_dir(parent)
        evidence = {}
        for relative in sorted(references):
            opened = _read(space, _parts(relative))
            if opened is None:
                evidence[relative] = None
                continue
            data, mode = opened
            digest = _hash(data)
            capture = CAPTURE.fullmatch(relative)
            if capture and capture[1] != digest:
                evidence[relative] = None
                continue
            if not (destination / "evidence" / digest).is_file():
                _create(destination, ("evidence", digest), data)
            evidence[relative] = {"sha256": digest, "mode": mode & 0o777}
        document = {
            "format": FORMAT, "source_root": cut._root_key(root), "source_db": _database_id(repo),
            "source_key": repo.history_key.hex(), "database": database, "evidence": evidence,
        }
        serialized = contract.dumps_exact(document, ensure_ascii=True).encode("ascii")
        if len(serialized) > DATA_CAP:
            _fail("archive_too_large")
        _create(destination, ("workspace.json",), serialized)
        manifest = {"format": FORMAT, "sha256": _hash(serialized)}
        _create(destination, ("manifest.json",), json.dumps(manifest).encode("ascii"))
        return _result(document, "backed_up")


def _load_archive(path: Path) -> tuple[dict, str]:
    _private_archive(path)
    manifest = _read(path, ("manifest.json",), MANIFEST_CAP, archive=True)
    opened = _read(path, ("workspace.json",), DATA_CAP, archive=True)
    if manifest is None or opened is None:
        _fail("archive_incomplete")
    try:
        meta = contract.loads_exact(manifest[0].decode("ascii"))
        doc = contract.loads_exact(opened[0].decode("ascii"))
    except (UnicodeDecodeError, contract.ContractError):
        _fail("archive_invalid")
    digest = _hash(opened[0])
    if not isinstance(meta, dict) or meta != {"format": FORMAT, "sha256": digest}:
        _fail("manifest_mismatch")
    if (not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("database"), dict)
            or not isinstance(doc.get("evidence"), dict)):
        _fail("archive_invalid")
    for key in ("source_root", "source_db", "source_key"):
        if not isinstance(doc.get(key), str) or not io_safe.SHA_RE.fullmatch(doc[key]):
            _fail("archive_invalid")
    for rel, item in doc["evidence"].items():
        _parts(rel)
        if item is not None and (not isinstance(item, dict) or not isinstance(item.get("sha256"), str)
                                 or not io_safe.SHA_RE.fullmatch(item["sha256"])
                                 or type(item.get("mode")) is not int or not 0 <= item["mode"] <= 0o777):
            _fail("archive_invalid")
    return doc, digest


def _result(doc: dict, state: str, unavailable=()) -> dict:
    evidence = doc["evidence"]
    missing = {rel for rel, info in evidence.items() if info is None}
    return {"state": state, "revision": doc["database"]["revision"],
            "files": len(evidence), "missing": sorted(missing.union(unavailable))}


def _restore_files(path: Path, space: Path, evidence: dict) -> set[str]:
    unavailable = set()
    for relative, item in evidence.items():
        if item is None:
            continue
        parts = _parts(relative)
        if parts not in (io_safe.COMMENTS_PARTS, io_safe.GALLERY_INDEX):
            io_safe.refuse_control_artifact(space / cut.LEDGER, relative)
            if parts[0] in (cut.CUT, cut.STATE):
                _fail("invalid_reference")
        data = _read(path, ("evidence", item["sha256"]), archive=True)
        capture = CAPTURE.fullmatch(relative)
        if data is None or _hash(data[0]) != item["sha256"] or (capture and capture[1] != item["sha256"]):
            unavailable.add(relative)
            continue
        existing = _read(space, parts)
        if existing is None:
            _create(space, parts, data[0], mode=item["mode"])
        elif (_hash(existing[0]), existing[1] & 0o777) != (item["sha256"], item["mode"]):
            _fail("destination_evidence_conflict")
        else:
            _sync_parents(space, parts)
    return unavailable


def _check_new_workspace(space: Path, private: Path) -> None:
    # A crash may leave the private directory or a temp journal behind, before publication.
    if any(entry.name not in {"scope.txt", cut.CUT} for entry in os.scandir(space)):
        _fail("destination_occupied")
    scope = _read(space, ("scope.txt",))
    if scope is not None and any(line.strip() and not line.lstrip().startswith(b"#")
                                 for line in scope[0].splitlines()):
        _fail("restore_requires_empty_scope")
    cut._private_dir(private)
    _private_archive(private)
    for entry in os.scandir(private):
        info = entry.stat(follow_symlinks=False)
        if (not STATE_TEMP.fullmatch(entry.name) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077):
            _fail("destination_occupied")


def restore(root: Path, name: str, archive: Path) -> dict:
    """Restore only into a separately provisioned database and a new local workspace."""
    doc, digest = _load_archive(archive)
    space = cut.workspace(root, name)
    state = root / cut.STATE
    database = doc["database"]
    with cut._lock(state / "findings.lock"), cut._lock(space, directory=True):
        repo = cut.store(root)
        if (cut._root_key(root) == doc["source_root"] or repo.install_id == database.get("source_install")
                or _database_id(repo) == doc["source_db"]):
            _fail("destination_not_isolated")
        private = space / cut.CUT
        live = space / cut.LEDGER
        generation = state / "findings-generation.json"
        journal = private / "cut.json"
        if cut._kind(private) not in {"absent", "directory"}:
            _fail("destination_occupied")
        if private.exists():
            _private_archive(private)
        current = cut._read_state(journal)
        aggregate = cut._read_state(generation)
        if current is None:
            # Initial setup now publishes a generation before the first workspace.
            if aggregate is not None and (aggregate.get("empty_installation") != repo.install_id
                                          or aggregate.get("capabilities") != cut.capabilities("postgresql")
                                          or cut.compatibility_metadata(root)["state"] != "ready"):
                _fail("destination_occupied")
            if cut._kind(live) != "absent":
                _fail("destination_occupied")
            _check_new_workspace(space, private)
            current = {"id": secrets.token_hex(16), "source": digest, "restore": True}
            cut._write_state(journal, current)
            cut._sync_dir(space)
        if current.get("restore") is not True or current.get("source") != digest:
            _fail("destination_occupied")
        identity = current.get("id"), digest
        if not isinstance(identity[0], str) or not cut.HEX.fullmatch(identity[0]):
            _fail("archive_invalid")
        if aggregate and aggregate.get("state") == "pending" and aggregate.get("cut") != identity[0]:
            _fail("another_cut_pending")
        receipt = repo.import_receipt(name)
        if receipt is not None and receipt != identity:
            _fail("destination_occupied")
        if receipt and current.get("result") == "restored" and aggregate and aggregate.get("state") == "ready":
            _fail("destination_already_restored")
        if receipt is None:
            with postgres.connect(repo.config) as conn:
                occupied = conn.execute(f'SELECT EXISTS(SELECT 1 FROM {repo.q}.workspace_state WHERE install_id=%s)',
                                        (repo.install_id,)).fetchone()[0]
                if occupied:
                    _fail("destination_occupied")
        cut._write_state(generation, {"state": "pending", "cut": identity[0]})
        if cut._kind(live) == "absent":
            live.mkdir(mode=0o700)
            cut._sync_dir(space)
        elif cut._kind(live) != "directory":
            _fail("destination_occupied")
        cut._sync_dir(space)
        if receipt is None:
            installation_path = state / "findings-installation.json"
            installation = cut._read_state(installation_path)
            installation["history_key"] = doc["source_key"]
            cut._write_state(installation_path, installation)
            repo = cut.store(root)
        unavailable = _restore_files(archive, space, doc["evidence"])
        if receipt is None:
            backup_store.restore_isolated(database, repo, name, identity=identity)
        restored = backup_store.export_workspace(repo, name)
        expected_records = database.get("records")
        if database.get("schema") == 1 and isinstance(expected_records, list):
            expected_records = [
                {**rec, "history": [{**ev, "author_kind": None, "session_id": None, "session_name": None}
                                    for ev in rec["history"]]}
                for rec in expected_records
            ]
        if (restored.get("revision") != database.get("revision")
                or restored.get("records") != expected_records
                or restored.get("receipts") != database.get("receipts")):
            _fail("database_mismatch")
        complete = not unavailable and all(info is not None for info in doc["evidence"].values())
        result = "restored" if complete else "incomplete"
        cut._write_state(journal, {**current, "result": result})
        if complete:
            cut._write_state(generation, {"state": "ready", "generation": secrets.token_hex(16),
                                          "capabilities": cut.capabilities("postgresql")})
        return _result(doc, result, unavailable)
