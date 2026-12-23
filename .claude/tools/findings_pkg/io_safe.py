"""Safe filesystem primitives, workspace control-file checks and shared base constants."""
from __future__ import annotations
import contextlib, errno, fcntl, hashlib, os, re, secrets, stat, time, unicodedata
from pathlib import Path

LEDGER_MAX_BYTES = 64 * 2**20  # every read takes the whole ledger; evidence.output is target-derived
FIELD_FILE_MAX_BYTES = 64 * 1024  # spec 044: a --<field>-file value (quote/command/output/corroboration) is a line or a paragraph

COMMENTS_PARTS = (".gekko-web", "comentarios.jsonl")
SHA_RE = re.compile(r"[0-9a-f]{64}")
IMAGE_EXT = {"image/png": "png", "image/jpeg": "jpg"}
GALLERY_INDEX = ("evidencia", "galeria.jsonl")


class Refusal(SystemExit):
    def __init__(self, kind: str, message: str):
        self.kind = kind
        super().__init__(message)


class OwnerRefusal(Refusal):
    """web_open's refusal of an owner. Same kind as a link or a FIFO (`not_regular`); the class lets the confirm check name the cause."""


def _read_regular(ledger: Path | str, max_bytes: int, dir_fd: int | None = None) -> tuple[bytes, os.stat_result]:
    """The ledger's bytes and stat, never through a symlink, never blocking on a FIFO, never over max_bytes."""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
        fd = os.open(ledger, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(ledger, flags)
    except OSError as error:
        if error.errno not in (errno.ELOOP, errno.ENXIO):  # ENXIO: a Unix socket swapped in
            raise
        raise Refusal("not_regular", f"{ledger} is not a regular file") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refusal("not_regular", f"{ledger} is not a regular file")
        if info.st_size > max_bytes:
            raise Refusal("too_large", f"{ledger} is larger than {max_bytes} bytes")
        chunks, wanted = [], max_bytes + 1  # one byte over the cap catches a file that grew after fstat
        while wanted > 0 and (chunk := os.read(fd, min(wanted, 1 << 20))):
            chunks.append(chunk)
            wanted -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise Refusal("too_large", f"{ledger} is larger than {max_bytes} bytes")
    return data, info


def _read_all(fd: int, max_bytes: int) -> bytes:
    chunks, offset = [], 0
    while offset <= max_bytes and (chunk := os.pread(fd, max_bytes + 1 - offset, offset)):  # one byte over the cap is enough to refuse
        chunks.append(chunk)
        offset += len(chunk)
    if offset > max_bytes:
        raise Refusal("too_large", f"el archivo de comentarios supera {max_bytes} bytes")
    return b"".join(chunks)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _blank(value) -> bool:
    """No visible text: control (Cc) and format (Cf: zero-width, bidi) characters count as nothing."""
    return not isinstance(value, str) or not "".join(
        c for c in value if unicodedata.category(c) not in ("Cc", "Cf")).strip()


def _t(value) -> str:
    """A ledger value as text: hand-written rows can hold any JSON type."""
    return "" if value is None else value if isinstance(value, str) else str(value)


_LINE_BREAKS = re.compile("[\r\n\x0b\x0c\x85\u2028\u2029]")
_NO_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _oneline(value) -> str:
    return _LINE_BREAKS.sub(" ", _t(value))


def _terminal(value) -> str:
    """Ledger text as one line the operator's terminal can show: no control (ESC, OSC 52) or format (bidi, zero-width) characters."""
    return "".join(ch for ch in _oneline(value) if unicodedata.category(ch) not in ("Cc", "Cf"))


# REQ-LED-016: files the model can write that steer or record the engagement; a quote found in one of them proves nothing.
# notes.md, loot/ and scripts/ stay legitimate: they hold what the model or the operator captured.
_CONTROL_ROOT_FILES = ("scope.txt", "authorization.md", "exec")
_CONTROL_DIRS = (".gekko-web", ".pi-sessions")


def _control_message(artifact: str) -> str:
    return (f"evidence.artifact {artifact!r} is a control file of the workspace (the ledger, scope.txt, AUTHORIZATION.md, exec, "
            f".gekko-web/, .pi-sessions/ or the gallery index), not evidence: name a file the engagement produced")


def refuse_control_artifact(ledger: Path, artifact: str) -> None:
    """Refuse, by name, a control file of the workspace as `evidence.artifact` (REQ-LED-016); case-blind, as a case-insensitive disk would be."""
    parts = tuple(part.lower() for part in Path(artifact).parts)
    if (len(parts) > 1 and parts[0] in _CONTROL_DIRS or parts in {(ledger.name.lower(),), *((name,) for name in _CONTROL_ROOT_FILES)}
            or parts == tuple(part.lower() for part in GALLERY_INDEX)):
        raise Refusal("artifact_control", f"refusing {artifact!r}: " + _control_message(artifact))


def _control_identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _control_files(ledger: Path) -> set[tuple[int, int]]:
    """(st_dev, st_ino) of the control files that exist: a hard link under another name is still the same file."""
    identities = set()
    for path in (ledger, *(ledger.parent / name for name in ("scope.txt", "AUTHORIZATION.md", "exec")),
                 ledger.parent / Path(*COMMENTS_PARTS), ledger.parent / Path(*GALLERY_INDEX)):
        with contextlib.suppress(OSError):
            identities.add(_control_identity(os.stat(path, follow_symlinks=False)))
    return identities


def owner_ok(st_uid: int, euid: int, ws_uid: int) -> bool:
    """What the module and the CLI share under a workspace may belong to the effective user or to the workspace's
    owner: the toolbox container runs as root while the module runs as the operator."""
    return st_uid in (euid, ws_uid)


def _hand_over(fd: int, ws_uid: int, ws_gid: int) -> None:
    """A root process gives what it creates to the workspace's owner, so the operator's module can read it."""
    if os.geteuid() == 0 and ws_uid != 0:
        try:
            os.fchown(fd, ws_uid, ws_gid)
        except OSError as error:
            raise Refusal("not_regular", f"cannot hand a new file over to the workspace's owner: {error.strerror}") from error


def _web_parent(workspace: Path, parts: tuple[str, ...], create: bool, read_owner: int | None = None) -> tuple[int, int, int]:
    """(fd of the directory holding parts[-1], workspace uid, workspace gid), walked by dir_fd with O_NOFOLLOW so no
    component is a followed link. Directories made here are 0700 and the workspace owner's. `read_owner`: see web_open."""
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dir_fd = os.open(workspace, directory)
    try:
        info = os.fstat(dir_fd)
        for part in parts[:-1]:
            created = False
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=dir_fd)
                    created = True
                except FileExistsError:
                    pass
            next_fd = os.open(part, directory, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
            if created:
                _hand_over(dir_fd, info.st_uid, info.st_gid)
            elif not owner_ok(uid := os.fstat(dir_fd).st_uid, os.geteuid(), info.st_uid) and uid != read_owner:
                raise OwnerRefusal("not_regular", f"{part} belongs to neither the effective user nor the workspace's owner")
        return dir_fd, info.st_uid, info.st_gid
    except BaseException:
        os.close(dir_fd)
        raise


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


def web_open(workspace: Path, parts: tuple[str, ...], flags: int, read_owner: int | None = None) -> int:
    """Open workspace/<parts> for the report module and the CLI: never through a symlink, never blocking on a FIFO,
    only a regular file (REQ-RPT-034). With O_DIRECTORY, open the directory itself. Missing directories are made 0700
    when `flags` has O_CREAT; the file is born 0600. What is created is the workspace owner's; what exists must be
    owned by the effective user or the workspace's owner. `read_owner` (spec 042, REQ-RPT-088): one more accepted owner
    of each folder and of the file, only for a read; the report module's evidence views, the --…-file readers (spec 044)
    and the confirm check (spec 045) pass 0 (the rootful toolbox)."""
    if read_owner is not None and flags & _WRITE_FLAGS:
        raise ValueError("read_owner is only for a read: no write, create, append or truncate flag")
    try:
        if flags & os.O_DIRECTORY:
            return _web_parent(workspace, (*parts, ""), bool(flags & os.O_CREAT), read_owner)[0]
        dir_fd, ws_uid, ws_gid = _web_parent(workspace, parts, bool(flags & os.O_CREAT), read_owner)
        try:
            try:  # look before opening: a planted device node, FIFO or socket is never opened (the fstat below stays for a swap after this)
                if not stat.S_ISREG(os.stat(parts[-1], dir_fd=dir_fd, follow_symlinks=False).st_mode):
                    raise Refusal("not_regular", f"{workspace / Path(*parts)} is not a regular file")
            except FileNotFoundError:
                pass
            fd, created = _open_last(dir_fd, parts[-1], flags)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise Refusal("not_regular", f"{workspace / Path(*parts)} is not a regular file")
                if created:
                    _hand_over(fd, ws_uid, ws_gid)
                elif not owner_ok(info.st_uid, os.geteuid(), ws_uid) and info.st_uid != read_owner:
                    raise OwnerRefusal("not_regular", f"{workspace / Path(*parts)} belongs to neither the effective user nor the workspace's owner")
            except BaseException:
                os.close(fd)
                if created:
                    os.unlink(parts[-1], dir_fd=dir_fd)
                raise
            return fd
        finally:
            os.close(dir_fd)
    except OSError as error:
        if error.errno not in (errno.ELOOP, errno.ENXIO, errno.ENOTDIR):  # a link, a FIFO without reader, a swapped directory
            raise
        raise Refusal("not_regular", f"{workspace / Path(*parts)} is not reachable without following a link") from error


def _open_last(dir_fd: int, name: str, flags: int) -> tuple[int, bool]:
    """(fd, whether this call created the file). O_EXCL tells a file we made from one that was there; a caller that
    passes it itself wants FileExistsError, not the existing file."""
    safe = flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
    if flags & os.O_CREAT:
        if flags & os.O_EXCL:
            return os.open(name, safe, 0o600, dir_fd=dir_fd), True
        try:
            return os.open(name, safe | os.O_EXCL, 0o600, dir_fd=dir_fd), True
        except FileExistsError:  # also a planted link: the open below meets it without O_CREAT and refuses it
            pass
    return os.open(name, safe & ~os.O_CREAT, 0o600, dir_fd=dir_fd), False


def web_unlink(workspace: Path, parts: tuple[str, ...]) -> None:
    """Remove workspace/<parts>: a link is removed as a link, its target is never touched."""
    try:
        dir_fd = _web_parent(workspace, parts, False)[0]
    except OSError as error:
        if error.errno not in (errno.ELOOP, errno.ENOTDIR):
            raise
        raise Refusal("not_regular", f"{workspace} is not reachable without following a link") from error
    try:
        os.unlink(parts[-1], dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def replace_file(dir_fd: int, name: str, data: bytes | None, expect: str, max_bytes: int, check=None,
                 lock_seconds: float = 3.0, what: str = "el archivo", preserve_mode: bool = False) -> None:
    """Replace (or, with data None, delete) `name` in the directory `dir_fd` only if it is still what the caller saw
    (`expect`: the sha256 of the whole file, or "ninguno"): flock on the directory, temp file 0600, fsync, rename in the
    same directory. `max_bytes` is the cap of the file's own reader: a current file over it is `too_large`, never the
    hash of a prefix. `check(dir_fd)` runs under the lock, after the `expect` test, before anything is written."""
    temp = f".{name}.{secrets.token_hex(4)}.tmp"
    made = False
    try:
        deadline = time.monotonic() + lock_seconds
        while True:
            try:
                fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise Refusal("stale", f"{what} está en uso por otro proceso") from None
                time.sleep(0.01)
        current = "ninguno"
        mode = 0o600
        try:
            previous = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(previous.st_mode):
                raise Refusal("not_regular", f"{name} no es un archivo regular")
            if preserve_mode:
                mode = previous.st_mode & 0o777
            current = hashlib.sha256(_read_regular(name, max_bytes, dir_fd=dir_fd)[0]).hexdigest()
        except FileNotFoundError:
            pass
        if current != expect:
            raise Refusal("stale", f"{what} cambió desde que se mostró")
        if check is not None:
            check(dir_fd)
        if data is None:
            if current != "ninguno":
                os.unlink(name, dir_fd=dir_fd)
            return
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
        made = True
        try:
            owner = os.fstat(dir_fd)
            _hand_over(fd, owner.st_uid, owner.st_gid)
            _write_all(fd, data)
            if preserve_mode:
                os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        made = False
    except OSError as error:  # the store changed under us (a link, a directory): a refusal, never a 500
        raise Refusal("not_regular", f"no se pudo guardar {what}: {error.strerror}") from error
    finally:
        if made:
            with contextlib.suppress(OSError):
                os.unlink(temp, dir_fd=dir_fd)
