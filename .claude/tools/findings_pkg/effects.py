"""Durable, idempotent publication of attachment changes after a DB commit."""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from findings_pkg import io_safe
from findings_pkg.images import GALLERY_IMAGE_MAX_BYTES, UPLOAD_MAX_FILES

_TOKEN = re.compile(r"[a-f0-9]{32}")
_IMAGE = re.compile(r"([a-f0-9]{64})\.(?:jpg|png)")
_INDEX_LIMIT = 2**20
EMPTY = "ninguno"


@dataclass(frozen=True)
class FileChange:
    target: tuple[str, str]
    before: bytes | None
    after: bytes | None


def key(data: bytes | None) -> str:
    return EMPTY if data is None else hashlib.sha256(data).hexdigest()


def _limit(parts: tuple[str, ...]) -> int:
    if parts == io_safe.COMMENTS_PARTS:
        return 2**20
    if parts == io_safe.GALLERY_INDEX:
        return _INDEX_LIMIT
    if len(parts) == 2 and parts[0] == "evidencia" and _IMAGE.fullmatch(parts[1]):
        return GALLERY_IMAGE_MAX_BYTES
    raise io_safe.Refusal("effects_inconsistent", "destino de efecto no permitido")


def read(workspace: Path, parts: tuple[str, str]) -> bytes | None:
    limit = _limit(parts)
    try:
        fd = io_safe.web_open(workspace, parts, os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        return io_safe._read_all(fd, limit)
    finally:
        os.close(fd)


def _validate(parts: tuple[str, ...], before: str, after: str) -> int:
    limit = _limit(parts)
    if any(not isinstance(value, str) or (value != EMPTY and not io_safe.SHA_RE.fullmatch(value))
           for value in (before, after)):
        raise io_safe.Refusal("effects_inconsistent", "huella de efecto inválida")
    if parts[0] == "evidencia" and parts != io_safe.GALLERY_INDEX:
        digest = parts[1].split(".", 1)[0]
        if set((before, after)) != {EMPTY, digest}:
            raise io_safe.Refusal("effects_inconsistent", "la imagen no corresponde a su huella")
    return limit


def prepare(workspace: Path, changes: list[FileChange]) -> tuple[str, dict] | None:
    """Stage only changed bytes after preflighting all destinations under the workspace lock."""
    changes = [item for item in changes if item.before != item.after]
    if not changes:
        return None
    if len(changes) > UPLOAD_MAX_FILES + 2 or len({c.target for c in changes}) != len(changes):
        raise io_safe.Refusal("effects_inconsistent", "conjunto de efectos inválido")
    effect_id = secrets.token_hex(16)
    staging = (".gekko-web", f"efecto-{effect_id}")
    entries = []
    for item in changes:
        before, after = key(item.before), key(item.after)
        limit = _validate(item.target, before, after)
        if item.after is not None and len(item.after) > limit:
            raise io_safe.Refusal("effects_inconsistent", "el efecto excede el límite del archivo")
        if read(workspace, item.target) != item.before:
            raise io_safe.Refusal("stale", "el archivo cambió antes del guardado")
        entries.append({"target": list(item.target), "before": before, "after": after})
    for ordinal, item in enumerate(changes):
        if item.after is None:
            continue
        fd = io_safe.web_open(workspace, (*staging, str(ordinal)), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            io_safe._write_all(fd, item.after)
            os.fsync(fd)
        finally:
            os.close(fd)
    if any(item.after is not None for item in changes):
        for parts in (staging, staging[:1]):
            fd = io_safe.web_open(workspace, parts, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return effect_id, {"files": entries}


def _staged(workspace: Path, parts: tuple[str, ...], limit: int, expected: str) -> bytes:
    fd = io_safe.web_open(workspace, parts, os.O_RDONLY)
    try:
        data = io_safe._read_all(fd, limit)
    finally:
        os.close(fd)
    if key(data) != expected:
        raise io_safe.Refusal("effects_inconsistent", "archivo preparado ilegible o alterado")
    return data


def _apply_file(workspace: Path, parts: tuple[str, ...], data: bytes | None, before: str, limit: int) -> None:
    directory, owner, _ = io_safe._web_parent(workspace, parts, create=data is not None)
    try:
        def check(fd):
            try:
                info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
                if not io_safe.owner_ok(info.st_uid, os.geteuid(), owner):
                    raise io_safe.Refusal("effects_inconsistent", "propietario inesperado")
            except FileNotFoundError:
                pass

        io_safe.replace_file(directory, parts[-1], data, before, limit, check=check,
                             what="el registro de adjuntos", preserve_mode=True)
        os.fsync(directory)
    finally:
        os.close(directory)



def _sync_parents(workspace: Path, parts: tuple[str, ...]) -> None:
    for count in range(len(parts) - 1, -1, -1):
        try:
            fd = io_safe.web_open(workspace, parts[:count], os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            # A satisfied deletion can have a missing parent. Sync its surviving ancestor.
            continue
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def recover(workspace: Path, repo, name: str) -> bool:
    """Finalize a committed outbox item under the workspace lock; no rewrites on conflict."""
    pending = repo.pending_effect(name)
    if pending is None:
        return False
    effect_id, obj = pending
    files = obj.get("files")
    if (not isinstance(effect_id, str) or not _TOKEN.fullmatch(effect_id)
            or not isinstance(files, list) or not 0 < len(files) <= UPLOAD_MAX_FILES + 2):
        raise io_safe.Refusal("effects_inconsistent", "efecto pendiente ilegible")
    staging = (".gekko-web", f"efecto-{effect_id}")
    actions = []
    seen = set()
    for ordinal, item in enumerate(files):
        if (not isinstance(item, dict) or not isinstance(item.get("target"), list)
                or any(not isinstance(part, str) for part in item["target"])):
            raise io_safe.Refusal("effects_inconsistent", "destino de efecto inválido")
        parts = tuple(item["target"])
        before, after = item.get("before"), item.get("after")
        limit = _validate(parts, before, after)
        if parts in seen:
            raise io_safe.Refusal("effects_inconsistent", "destino de efecto repetido")
        seen.add(parts)
        current = key(read(workspace, parts))
        if current == after:
            continue
        if current != before:
            raise io_safe.Refusal("effects_conflict", "cambió un archivo de un efecto pendiente")
        data = None if after == EMPTY else _staged(workspace, (*staging, str(ordinal)), limit, after)
        actions.append((parts, data, before, limit))
    for args in actions:
        _apply_file(workspace, *args)
    # Re-read every destination, including steps retried after a previous successful replace.
    if any(key(read(workspace, tuple(item["target"]))) != item["after"] for item in files):
        raise io_safe.Refusal("effects_conflict", "un destino no refleja el efecto comprometido")
    for item in files:
        _sync_parents(workspace, tuple(item["target"]))
    repo.finish_effect(name, effect_id)
    for ordinal, item in enumerate(files):
        if item["after"] != EMPTY:
            with contextlib.suppress(OSError, io_safe.Refusal):
                io_safe.web_unlink(workspace, (*staging, str(ordinal)))
    with contextlib.suppress(OSError, io_safe.Refusal):
        parent = io_safe.web_open(workspace, staging[:1], os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.rmdir(staging[1], dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)
    return True
