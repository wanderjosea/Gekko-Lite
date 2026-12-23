"""Local PDF runtime contract. Independent of the report server."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import selectors
import signal
import stat
import subprocess
import time

PODMAN = "/usr/bin/podman"
PODMAN_SHA256 = "b1bac06f5e73ca1353738b58a2b1fd6e73d6d4a8eb67ed1dde3edf735a52e0c8"
KALI_PODMAN_SHA256 = "6e145025a2f9718a63bbc46ec2e616663abec37c7d691df09b2a89c61ad6b37d"
PODMAN_OWNER = 0
FIPS_PATH = "/proc/sys/crypto/fips_enabled"
MODULES = Path("/usr/lib/modules")
CMDLINE = Path("/proc/cmdline")
SYSTEM_FIPS = Path("/etc/system-fips")
CONFIG_HOME = Path(__file__).resolve().parents[3] / "toolbox/pdf/config"
CONFIG_SHA256 = "dc3d48ee32c220f7fd17e0a6ea969cf0e32f2762042b7705a8db646046cfd7d5"
POLICY_DIR = "gekko-pdf-policy"
POLICY_FILE = "empty"
OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
OPEN_DIR = OPEN_FILE | os.O_DIRECTORY

# Provisional diagnostic limits. Calibrate after P66-9 and real cgroup validation.
IMAGE_USER = "10001:10001"
TMP_BYTES = 32 * 2**20
MEM_BYTES = 512 * 2**20
PIDS = 64
CPU = "1"
T_PODMAN = 30


def runtime_dir(uid: int) -> Path:
    if uid <= 0:
        raise ValueError("PDF runtime requires a non-root uid")
    return Path("/run/user") / str(uid)


@contextmanager
def open_directory(path: Path):
    with ExitStack() as fds:
        fd = os.open("/", OPEN_DIR)
        fds.callback(os.close, fd)
        for component in path.parts[1:]:
            fd = os.open(component, OPEN_DIR, dir_fd=fd)
            fds.callback(os.close, fd)
        yield fd


def private_directory(fd: int, uid: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("unsafe PDF runtime directory")


class TurnBusy(Exception):
    """Another request holds this UID's PDF turn."""


@contextmanager
def turn():
    """Hold one UID-wide turn. Only an exclusive creator may initialize the recovery record."""
    uid = os.geteuid()
    name = "gekko-pdf.lock"
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with open_directory(runtime_dir(uid)) as directory:
        private_directory(directory, uid)
        try:
            fd = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            created = True
        except FileExistsError:
            fd = os.open(name, flags, dir_fd=directory)
            created = False
        try:
            def checked_lock():
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise PermissionError("unsafe PDF turn file")
                return info

            checked_lock()
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise TurnBusy from exc
            if not os.path.samestat(checked_lock(), os.stat(name, dir_fd=directory, follow_symlinks=False)):
                raise PermissionError("PDF turn file changed")
            if created:
                # The caller may reject the download before it invokes the motor.
                if os.pread(fd, 1, 0):
                    raise ManualRecovery
                write_record(fd, None)
            yield fd, created
        finally:
            os.close(fd)


def check_policy(uid: int, *, provision: bool = False) -> None:
    with open_directory(runtime_dir(uid)) as base, ExitStack() as fds:
        private_directory(base, uid)
        if provision:
            try:
                os.mkdir(POLICY_DIR, 0o700, dir_fd=base)
            except FileExistsError:
                pass
        policy = os.open(POLICY_DIR, OPEN_DIR, dir_fd=base)
        fds.callback(os.close, policy)
        private_directory(policy, uid)
        if provision:
            try:
                fd = os.open(POLICY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=policy)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        fd = os.open(POLICY_FILE, OPEN_FILE, dir_fd=policy)
        fds.callback(os.close, fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or info.st_size != 0):
            raise PermissionError("unsafe PDF mount policy")


def provision_policy() -> None:
    check_policy(os.geteuid(), provision=True)


def check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError("PDF runtime deadline exceeded")


def kali_amd64() -> bool:
    return os.uname().machine == "x86_64" and platform.freedesktop_os_release().get("ID") == "kali"


def kali_without_fips() -> bool:
    version = os.uname().release
    if not re.fullmatch(r"[0-9][0-9.]*[+-]kali[0-9]*-amd64", version):
        return False
    try:
        SYSTEM_FIPS.lstat()
    except FileNotFoundError:
        pass
    else:
        return False
    if any(arg == b"fips" or arg.startswith(b"fips=") for arg in CMDLINE.read_bytes().split()):
        return False
    with open_directory(MODULES / version) as parent:
        with os.fdopen(os.open("config", OPEN_FILE, dir_fd=parent), "rb") as config:
            info = os.fstat(config.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != PODMAN_OWNER
                    or info.st_mode & 0o022 or not 0 < info.st_size <= 2**20):
                return False
            lines = config.read(2**20 + 1).splitlines()
    # Kconfig omits CRYPTO_FIPS entirely when its DRBG prerequisite is disabled.
    drbg_off = (b"# CONFIG_CRYPTO_DRBG is not set" in lines
                and not any(line.startswith(b"CONFIG_CRYPTO_DRBG=") for line in lines))
    return (b"CONFIG_CRYPTO=y" in lines and not any(line.startswith(b"CONFIG_CRYPTO_FIPS=") for line in lines)
            and (b"# CONFIG_CRYPTO_FIPS is not set" in lines or drbg_off))


def check_fips(kali: bool) -> None:
    try:
        with open(FIPS_PATH, "rb") as fips:
            if fips.read(3) == b"0\n":
                return
    except FileNotFoundError:
        if kali and kali_without_fips():
            return
    raise PermissionError("PDF runtime requires FIPS disabled")


@contextmanager
def verified_podman(deadline: float):
    path = Path(PODMAN)
    with open_directory(path.parent) as directory, ExitStack() as fds:
        fd = os.open(path.name, OPEN_FILE, dir_fd=directory)
        fds.callback(os.close, fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != PODMAN_OWNER or info.st_nlink != 1
                or info.st_mode & 0o7022 or not info.st_mode & stat.S_IXUSR):
            raise PermissionError("unsafe PDF runtime executable")
        digest = hashlib.sha256()
        while chunk := os.read(fd, 256 * 1024):
            check_deadline(deadline)
            digest.update(chunk)
        kali = kali_amd64()
        if digest.hexdigest() != (KALI_PODMAN_SHA256 if kali else PODMAN_SHA256):
            raise PermissionError("unexpected PDF runtime SHA-256")
        check_fips(kali)
        yield fd


def run_args(name: str, image_id: str) -> tuple[str, ...]:
    if not re.fullmatch(r"gekko-pdf-(?!0{32}$)[0-9a-f]{32}", name):
        raise ValueError("invalid PDF container name")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("invalid PDF image ID")
    return (
        "run", "--rm", "-i", "--name", name, "--pull", "never",
        "--network", "none", "--ipc", "none", "--read-only", "--read-only-tmpfs=false",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={TMP_BYTES}",
        "--user", IMAGE_USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--security-opt", "mask=/run/secrets",
        "--pids-limit", str(PIDS), "--cpus", CPU, "--memory", str(MEM_BYTES),
        "--memory-swap", str(MEM_BYTES), "--ulimit", "core=0", "--log-driver", "none",
        "--timeout", str(T_PODMAN), "--no-hosts", "--http-proxy=false", image_id,
    )


def cli_env(uid: int, home: str) -> dict[str, str]:
    if not Path(home).is_absolute():
        raise ValueError("PDF runtime requires an absolute home")
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": home,
        "XDG_RUNTIME_DIR": str(runtime_dir(uid)),
        "CONTAINERS_CONF": str(CONFIG_HOME / "containers.conf"),
        "LC_ALL": "C",
        "XDG_CONFIG_HOME": str(CONFIG_HOME),
    }


def start_cli(args: tuple[str, ...], *, deadline: float,
              stdin: int = subprocess.DEVNULL, stdout: int = subprocess.PIPE,
              stopping=None) -> subprocess.Popen:
    """Start one call after r3 preflight. The caller owns I/O and the wait deadline."""
    check_running(deadline, stopping)
    uid = os.geteuid()
    environment = cli_env(uid, pwd.getpwuid(uid).pw_dir)
    check_policy(uid)
    with open_directory(CONFIG_HOME) as folder:
        with os.fdopen(os.open("containers.conf", OPEN_FILE, dir_fd=folder), "rb") as config:
            if (not stat.S_ISREG(os.fstat(config.fileno()).st_mode)
                    or hashlib.sha256(config.read(4097)).hexdigest() != CONFIG_SHA256):
                raise PermissionError("unexpected Podman configuration")
    process = None
    try:
        with verified_podman(deadline) as fd:
            check_running(deadline, stopping)
            policy = runtime_dir(uid) / POLICY_DIR / POLICY_FILE
            argv = (PODMAN, f"--default-mounts-file={policy}", *args)
            process = subprocess.Popen(argv, executable=f"/proc/self/fd/{fd}", pass_fds=(fd,),
                                       env=environment, cwd="/", shell=False, stdin=stdin,
                                       stdout=stdout, stderr=subprocess.DEVNULL)
    except (OSError, ValueError, Cancelled) as exc:
        if process is not None:
            raise CliStarted(process) from exc
        raise
    return process


class CliStarted(OSError):
    """CLI startup failed after Popen supplied its original process handle."""

    def __init__(self, process):
        super().__init__("local PDF CLI setup failed after spawn")
        self.process = process


class Unavailable(Exception):
    """The local runtime or the pinned image could not be attested."""


class ImageUnavailable(Unavailable):
    """The local store is available but the selected image could not be verified."""


class Cancelled(Exception):
    """The caller stopped the PDF operation."""


class ExcessOutput(ValueError):
    """A CLI produced more bytes than the caller's limit."""


def check_running(deadline, stopping):
    if stopping is not None and stopping():
        raise Cancelled
    check_deadline(deadline)


def transfer(process, payload, limit, deadline, stopping=None):
    """Pump both pipes without allowing a stalled writer or an unbounded reader."""
    output = bytearray()
    offset = 0
    source, target = process.stdout, process.stdin
    try:
        with selectors.DefaultSelector() as selector:
            os.set_blocking(source.fileno(), False)
            selector.register(source, selectors.EVENT_READ)
            if target is not None:
                if payload:
                    os.set_blocking(target.fileno(), False)
                    selector.register(target, selectors.EVENT_WRITE)
                else:
                    target.close()

            while selector.get_map():
                check_running(deadline, stopping)
                for key, event in selector.select(min(0.05, max(0, deadline - time.monotonic()))):
                    check_running(deadline, stopping)
                    if event == selectors.EVENT_READ:
                        try:
                            block = os.read(key.fd, min(65536, limit - len(output) + 1))
                        except BlockingIOError:
                            continue
                        if not block:
                            selector.unregister(source)
                        else:
                            output.extend(block)
                            if len(output) > limit:
                                raise ExcessOutput
                    else:
                        try:
                            written = os.write(key.fd, payload[offset:offset + 65536])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            selector.unregister(target)
                            target.close()
                            continue
                        offset += written
                        if offset == len(payload):
                            selector.unregister(target)
                            target.close()

        while True:
            check_running(deadline, stopping)
            try:
                rc = process.wait(timeout=min(0.05, max(0, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                continue
            check_deadline(deadline)
            return rc, bytes(output), offset == len(payload)
    finally:
        close_cli_pipes(process)


def close_cli_pipes(process):
    if process.stdin is not None:
        process.stdin.close()
    if process.stdout is not None:
        process.stdout.close()


def stop_cli(process, deadline):
    """Collect only the local CLI process. This does not attest container exit."""
    if process.poll() is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return False
    return True


def local_call(args, *, deadline, stopping=None):
    try:
        process = start_cli(args, deadline=deadline, stopping=stopping)
    except CliStarted as exc:
        close_cli_pipes(exc.process)
        stop_cli(exc.process, deadline)
        raise Unavailable from exc
    try:
        rc, data, _ = transfer(process, b"", 2**20, deadline - 0.05, stopping)
    except (OSError, TimeoutError, ExcessOutput, Cancelled):
        stop_cli(process, deadline)
        raise
    if rc != 0:
        if args[:2] == ("image", "inspect"):
            raise ImageUnavailable
        raise Unavailable
    return data


def validate_store(info, graph_root, run_root):
    host, store = info["host"], info["store"]
    controllers = host["cgroupControllers"]
    if (host["security"]["rootless"] is not True or host["cgroupVersion"] != "v2"
            or type(controllers) is not list or not all(isinstance(item, str) for item in controllers)
            or not {"cpu", "memory", "pids"} <= set(controllers)
            or (store["graphRoot"], store["runRoot"]) != (str(graph_root), str(run_root))):
        raise Unavailable
    if kali_amd64():
        if host["cgroupManager"] != "systemd" or host["security"]["seccompEnabled"] is not True:
            raise Unavailable
        # Rootless alone also permits a single-ID namespace. The image runs as a subordinate user.
        for key, owner, target in zip(("uidmap", "gidmap"), (os.geteuid(), os.getegid()), IMAGE_USER.split(":")):
            rows = host["idMappings"][key]
            if not isinstance(rows, list):
                raise Unavailable
            ranges = [(r["container_id"], r["host_id"], r["size"]) for r in rows]
            if (not all(type(n) is int for row in ranges for n in row) or (0, owner, 1) not in ranges
                    or not any(0 < start <= int(target) < start + size and base > 0
                               and not base <= owner < base + size for start, base, size in ranges)):
                raise Unavailable


def runtime_preflight(image_id, digest, graph_root, run_root, *, deadline, stopping=None):
    """Check the named local image and store without resolving a mutable tag."""
    if not all(re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in (image_id, digest)):
        raise Unavailable
    if not all(Path(path).is_absolute() for path in (graph_root, run_root)):
        raise Unavailable
    try:
        info = json.loads(local_call(("info", "--format", "json"), deadline=deadline, stopping=stopping))
        validate_store(info, graph_root, run_root)
        image, = json.loads(local_call(("image", "inspect", image_id), deadline=deadline, stopping=stopping))
        if image["Id"] not in (image_id, image_id[7:]) or image["Digest"] != digest:
            raise ImageUnavailable
    except (OSError, TimeoutError, ValueError, TypeError, KeyError) as exc:
        raise Unavailable from exc


class ManualRecovery(Exception):
    """The pending run cannot safely be reconciled by the module."""


FREE_RECORD = b"L" + b"0" * 32 + b"\n"
RUN_NAME = re.compile(r"gekko-pdf-(?!0{32}$)[0-9a-f]{32}")
LIST_PDF = ("ps", "--all", "--no-trunc", "--filter", "name=^gekko-pdf-", "--format", "json")
RESIDUAL_STATES = {"created", "stopped", "exited"}
ACTIVE_STATES = {"initialized", "running", "paused", "stopping", "removing", "restarting"}


def write_exact(fd, data, offset):
    if os.pwrite(fd, data, offset) != len(data):
        raise OSError("incomplete PDF turn record")


def write_record(fd, name):
    if name is None:
        # Invalidate the phase before writing the tail. Only the last byte write can enable L.
        write_exact(fd, b"!", 0)
        write_exact(fd, FREE_RECORD[1:], 1)
        os.fsync(fd)
        write_exact(fd, b"L", 0)
    else:
        if not RUN_NAME.fullmatch(name):
            raise ValueError("invalid pending PDF name")
        write_exact(fd, b"P" + name.removeprefix("gekko-pdf-").encode("ascii") + b"\n", 0)
        os.fsync(fd)


def read_record(fd, created):
    data = os.pread(fd, len(FREE_RECORD) + 1, 0)
    if data == FREE_RECORD:
        return None
    if not created and re.fullmatch(rb"P(?!0{32}\n)[0-9a-f]{32}\n", data):
        return "gekko-pdf-" + data[1:-1].decode("ascii")
    raise ManualRecovery


def list_pdf(*, deadline, stopping=None):
    listed = json.loads(local_call(LIST_PDF, deadline=deadline, stopping=stopping))
    if not isinstance(listed, list):
        raise ManualRecovery
    records = []
    for item in listed:
        names = item["Names"]
        if (not isinstance(names, list) or len(names) != 1 or not isinstance(names[0], str)
                or not RUN_NAME.fullmatch(names[0]) or not re.fullmatch(r"[0-9a-f]{64}", item["Id"])):
            raise ManualRecovery
        records.append((names[0], item["Id"], item["State"]))
    return records


def reconcile(fd, pending, image_id, digest, *, deadline, stopping=None, reaped_run=None):
    try:
        # The handle must be the same invocation, not an inferred state from inspect.
        confirmed = (pending is not None and reaped_run is not None and reaped_run.poll() is not None
                     and tuple(reaped_run.args[2:]) == run_args(pending, image_id))
        listed = list_pdf(deadline=deadline, stopping=stopping)
        if not listed:
            if pending is None:
                return
            if confirmed:
                write_record(fd, None)
                return
        if len(listed) != 1:
            raise ManualRecovery
        (name, container_id, state), = listed
        if pending is not None and pending != name:
            raise ManualRecovery
        details, = json.loads(local_call(("container", "inspect", name),
                                          deadline=deadline, stopping=stopping))
        reported = details["State"]
        if (details["Id"] != container_id or details["Name"] not in (name, "/" + name)
                or details["Image"] not in (image_id, image_id[7:]) or details["ImageDigest"] != digest):
            raise ManualRecovery
        if reported["Status"] in ACTIVE_STATES:
            raise TurnBusy
        if (not confirmed or state not in RESIDUAL_STATES or reported["Status"] != state
                or any(reported[key] is not False for key in ("Running", "Paused", "Restarting"))
                or type(reported["Pid"]) is not int or reported["Pid"] != 0):
            raise ManualRecovery
        local_call(("rm", name), deadline=deadline, stopping=stopping)
        if list_pdf(deadline=deadline, stopping=stopping):
            raise ManualRecovery
        write_record(fd, None)
    except (Unavailable, OSError, ValueError, TypeError, KeyError) as exc:
        raise ManualRecovery from exc


def attest_turn(fd, created, image_id, digest, graph_root, run_root, *, deadline, stopping=None):
    check_running(deadline, stopping)
    pending = read_record(fd, created)
    runtime_preflight(image_id, digest, graph_root, run_root, deadline=deadline, stopping=stopping)
    reconcile(fd, pending, image_id, digest, deadline=deadline, stopping=stopping)


class RunTimedOut(Exception):
    """An execution deadline or a reserved motor signal status."""


class InvalidPDF(Exception):
    """The runtime failed or did not produce one complete bounded PDF."""


class LimitsFailed(Exception):
    """The motor rejected its effective limits before reading input."""


@dataclass(frozen=True)
class RunBudget:
    checks: float
    launch: float
    transfer: float
    cleanup: float
    pdf_bytes: int

    def __post_init__(self):
        if (not all(math.isfinite(value) and value > 0
                    for value in (self.checks, self.launch, self.transfer, self.cleanup))
                or type(self.pdf_bytes) is not int or self.pdf_bytes <= 0):
            raise ValueError("invalid PDF budget")


# A negative returncode describes the local CLI, not the container process.
MOTOR_SIGNAL_STATUSES = frozenset(
    128 + sig for sig in signal.valid_signals()
    if sig not in {signal.SIGSTOP, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU, signal.SIGCONT}
)


def capped_deadline(deadline, interval):
    return min(deadline, time.monotonic() + interval)


def finish_run(fd, process, name, image_id, digest, deadline, *, forced):
    """Retire the exact run and clear its record only with positive proof."""
    killed = True
    if forced:
        close_cli_pipes(process)
        try:
            # Leave part of the reserved budget for collecting the run CLI.
            kill_deadline = (time.monotonic() + deadline) / 2
            local_call(("kill", name), deadline=kill_deadline)
        except (Unavailable, OSError, ExcessOutput):
            killed = False
    try:
        collected = stop_cli(process, deadline)
        if not killed or not collected:
            return False
        reconcile(fd, name, image_id, digest, deadline=deadline, reaped_run=process)
    except (TurnBusy, ManualRecovery, Unavailable, OSError, ValueError, TypeError, KeyError):
        return False
    return True


def check_pdf(rc, output, consumed):
    if rc == 78:
        raise LimitsFailed
    if rc in MOTOR_SIGNAL_STATUSES:
        raise RunTimedOut
    tail = output[:-2] if output.endswith(b"\r\n") else output.removesuffix(b"\n")
    if rc != 0 or not consumed or not output.startswith(b"%PDF-") or not tail.endswith(b"%%EOF"):
        raise InvalidPDF


def run_pdf(fd, created, html, image_id, digest, graph_root, run_root, *, deadline, budget, stopping=None):
    """Run after assembly under the caller's live turn, with a pre-reserved cleanup budget."""
    work = deadline - budget.cleanup
    try:
        attest_turn(fd, created, image_id, digest, graph_root, run_root,
                    deadline=capped_deadline(work, budget.checks), stopping=stopping)
    except TimeoutError as exc:
        raise Unavailable from exc
    name = "gekko-pdf-" + secrets.token_hex(16)
    args = run_args(name, image_id)
    launch = capped_deadline(work, budget.launch)
    try:
        check_running(launch, stopping)
    except TimeoutError as exc:
        raise RunTimedOut from exc
    write_record(fd, name)
    try:
        process = start_cli(args, deadline=launch, stdin=subprocess.PIPE, stopping=stopping)
    except CliStarted as exc:
        finish_run(fd, exc.process, name, image_id, digest,
                   capped_deadline(deadline, budget.cleanup), forced=True)
        raise Unavailable from exc
    except (OSError, ValueError, Cancelled) as exc:
        # The guard failed before launch, or Popen failed before returning an executable child.
        try:
            write_record(fd, None)
        except OSError:
            # Leave the conservative record outcome. Preserve the cause of this request.
            pass
        if isinstance(exc, Cancelled):
            raise
        if isinstance(exc, TimeoutError):
            raise RunTimedOut from exc
        raise Unavailable from exc

    try:
        collect_by = capped_deadline(work, budget.transfer)
        if time.monotonic() >= launch:
            raise TimeoutError("PDF CLI startup exceeded its budget")
        rc, output, consumed = transfer(process, html, budget.pdf_bytes, collect_by, stopping)
    except (TimeoutError, ExcessOutput, OSError, Cancelled) as exc:
        finish_run(fd, process, name, image_id, digest,
                   capped_deadline(deadline, budget.cleanup), forced=True)
        if isinstance(exc, Cancelled):
            raise
        if isinstance(exc, TimeoutError):
            raise RunTimedOut from exc
        raise InvalidPDF from exc

    settled = finish_run(fd, process, name, image_id, digest,
                         capped_deadline(deadline, budget.cleanup), forced=False)
    check_pdf(rc, output, consumed)
    if stopping is not None and stopping():
        raise Cancelled
    if not settled:
        raise ManualRecovery
    if time.monotonic() >= deadline:
        raise RunTimedOut
    return output
