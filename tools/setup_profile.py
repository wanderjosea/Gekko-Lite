"""Crash-resumable, per-file journal for applying a local GEKKO profile plan.

This module changes only explicitly allowlisted destinations under one profile
root. It is a file transaction helper, not a package installer.
"""
from __future__ import annotations

import fcntl
import json
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Callable, Mapping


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


def main(args: list[str]) -> None:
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
            print("perfil recuperado; revisar las dependencias externas por separado")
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
