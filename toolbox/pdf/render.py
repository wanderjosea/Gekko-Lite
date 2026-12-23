"""PDF engine checks that must pass before accepting a report on stdin."""
import ctypes
from contextlib import ExitStack
from io import BytesIO
import os
from pathlib import Path
import re
import resource
import runpy
import signal
import stat
import sys
from fractions import Fraction

# This image and the Podman invocation must carry the same reviewed limits.
MEMORY_BYTES = 512 * 2**20
CPU_COUNT = Fraction(1)
PIDS = 64
LIMITS = ("memory.max", "memory.swap.max", "cpu.max", "pids.max")
CONFIG_ERROR = 78

PROC = Path("/proc")
CGROUP = Path("/sys/fs/cgroup")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


def require(condition, message):
    if not condition:
        raise ValueError(message)


def membership(proc):
    entry = (proc / "self/cgroup").read_text(encoding="ascii").splitlines()
    require(len(entry) == 1 and entry[0].startswith("0::/"), "expected one unified cgroup membership")
    return entry[0][3:]


def read_leaf_file(fd, name, maximum):
    with os.fdopen(os.open(name, READ_FILE, dir_fd=fd), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "not a cgroup control file")
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, "unexpected cgroup control file length")
    return data.decode("ascii")


def own_leaf(proc=PROC, cgroup=CGROUP):
    path = membership(proc)
    require(path == "/" or re.fullmatch(r"/[A-Za-z0-9_.@:-]+(?:/[A-Za-z0-9_.@:-]+)*", path),
            "unexpected cgroup membership path")
    parts = Path(path).parts[1:]
    require(not set(parts) & {".", ".."} and "/./" not in path and not path.endswith("/."),
            "invalid cgroup membership")
    mounts = []
    for line in (proc / "self/mountinfo").read_text(encoding="ascii").splitlines():
        left, right = line.split(" - ", 1)
        fields = left.split()
        if fields[4] == str(cgroup):
            mounts.append((fields[3], right.split()[0]))
    require(mounts == [("/", "cgroup2")], "expected exactly one cgroup2 mount rooted in this namespace")
    with ExitStack() as cleanup:
        fd = os.open(cgroup, DIRECTORY)
        cleanup.callback(os.close, fd)
        for part in parts:
            fd = os.open(part, DIRECTORY, dir_fd=fd)
            cleanup.callback(os.close, fd)
        pid = str(os.getpid())
        require(pid in read_leaf_file(fd, "cgroup.procs", 8192).splitlines(), "current process is not in the leaf")
        values = {name: read_leaf_file(fd, name, 64).strip() for name in LIMITS}
        identity = os.fstat(fd)
        require(membership(proc) == path
                and pid in read_leaf_file(fd, "cgroup.procs", 8192).splitlines(), "cgroup membership changed")
    return {"membership": path, "device": identity.st_dev, "inode": identity.st_ino, "limits": values}


def integer(text):
    require(re.fullmatch(r"[0-9]{1,20}", text) is not None, "invalid or unlimited cgroup control")
    return int(text)


def check_limits(values):
    require(integer(values["memory.max"]) == MEMORY_BYTES, "memory.max mismatch")
    require(integer(values["memory.swap.max"]) == 0, "memory.swap.max mismatch")
    quota, period = map(integer, values["cpu.max"].split())
    require(quota > 0 and period > 0 and Fraction(quota, period) == CPU_COUNT, "cpu.max mismatch")
    require(integer(values["pids.max"]) == PIDS, "pids.max mismatch")


def protect_core():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int,) + (ctypes.c_ulong,) * 4
    prctl.restype = ctypes.c_int
    require(prctl(4, 0, 0, 0, 0) == 0, "PR_SET_DUMPABLE failed")
    dumpable = prctl(3, 0, 0, 0, 0)
    core = resource.getrlimit(resource.RLIMIT_CORE)
    require(dumpable == 0 and core == (0, 0), "core dump protection mismatch")
    return {"dumpable": dumpable, "rlimit_core": core}


# §4.4 (P66-4 y P66-9): el único tmpfs de trabajo es /tmp, la raíz es de sólo lectura y ningún montaje
# del host entra en el contenedor. Se comprueba antes de leer un byte de stdin, como los límites.
TMPFS_OPTIONS = ("rw", "noexec", "nosuid", "nodev")
TMPFS_SIZE = 32 * 2**20
KERNEL_MOUNTS = ("/proc", "/sys", "/dev/pts", "/dev/mqueue")
ARCHIVOS_DE_IMAGEN = ("/etc/hosts", "/etc/resolv.conf")


def mounts_attested(proc=PROC, root=Path("/"), home=None):
    # Linux records per-mount flags before the separator and tmpfs sizing after it.
    entries = {}
    metadata = None
    powercap = None
    for line in (proc / "self/mountinfo").read_text(encoding="ascii").splitlines():
        left, right = line.split(" - ", 1)
        before, after = left.split(), right.split()
        require(len(before) >= 6 and len(after) >= 3, "short mountinfo")
        path = before[4]
        flags = set(before[5].split(","))
        # crun may stack the same empty read-only kernel mask twice.
        if path == "/sys/devices/virtual/powercap":
            require("ro" in flags and before[3].endswith("/crun/.empty-directory"), "bad kernel mask")
            identity = before[2:6], after
            require(powercap is None or powercap == identity, "different kernel masks")
            powercap = identity
            continue
        if path in ("/etc/hostname", "/run/.containerenv", "/etc/passwd", "/etc/group"):
            # Only Podman's per-container metadata, never an arbitrary host file.
            source = re.fullmatch(r".*/(?:vfs|overlay)-containers/([0-9a-f]{64})/userdata/([^/]+)", before[3])
            require(source and source[2] == Path(path).name and metadata in (None, source[1])
                    and {"ro", "nosuid", "nodev", "noexec"} <= flags, "bad runtime metadata mount")
            metadata = source[1]
        require(path not in entries, "duplicate mount destinations")
        entries[path] = (after[0], flags, after[2].split(","))
    require("/" in entries and "ro" in entries["/"][1], "root filesystem must be read-only")
    require("/tmp" in entries, "missing tmpfs")
    kind, flags, options = entries["/tmp"]
    require(kind == "tmpfs" and set(TMPFS_OPTIONS) <= flags and not flags & {"ro", "exec", "suid", "dev"},
            "unexpected /tmp options")
    sizes = [s for s in options if s.startswith("size=")]
    require(sizes in ([f"size={TMPFS_SIZE}"], [f"size={TMPFS_SIZE // 1024}k"]), "/tmp tmpfs size mismatch")
    for path, (kind, flags, _) in entries.items():
        if path in ("/", "/tmp", "/etc/hostname", "/run/.containerenv", "/etc/passwd", "/etc/group"):
            continue
        if any(path == base or path.startswith(base + "/") for base in KERNEL_MOUNTS):
            continue
        if path in ("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"):
            require(kind in ("devtmpfs", "tmpfs"), "unexpected device")
            continue
        require(path in ("/run", "/dev", "/dev/shm") and kind == "tmpfs" and "ro" in flags,
                "unexpected work or data mount: " + path)
    for ruta in ARCHIVOS_DE_IMAGEN:
        require(ruta not in entries, f"{ruta} must be the image file, not a mount")
        archivo = root / ruta.strip("/")
        require(archivo.is_file() and not archivo.is_symlink(), f"{ruta} must be a plain image file")
    require(not os.path.lexists(root / "run/secrets"), "/run/secrets must not exist")
    hogar = Path(home) if home is not None else Path(os.environ.get("HOME", ""))
    require(hogar.is_relative_to("/tmp") and ".." not in hogar.parts, "HOME must live in the /tmp tmpfs")
    return {"mounts": len(entries), "tmpfs": "/tmp", "home": str(hogar)}


def preflight(evidence):
    evidence.update(mounts_attested())
    evidence.update(own_leaf())
    evidence.update(protect_core())
    check_limits(evidence["limits"])


def guarded_input(read_report):
    """Invoke the report reader only after the sandbox configuration is attested."""
    try:
        preflight({})
    except (OSError, ValueError, KeyError):
        return CONFIG_ERROR
    return read_report()


# Provisional until C2/M12 calibration. The outer Podman deadline is 30 seconds.
HTML_MAX_BYTES = 64 * 2**20
PDF_MAX_BYTES = 32 * 2**20
RENDER_SECONDS = 25


class PDFBuffer(BytesIO):
    def write(self, chunk):
        require(self.tell() + len(chunk) <= PDF_MAX_BYTES, "PDF too large")
        return super().write(chunk)


def paginate(document):
    # Running elements must precede the pages on which they are used.
    root = document.etree_element
    table = root.find(".//table[@class='print-wrap']")
    if table is not None:
        foot = table.find("tfoot[@class='print-foot']")
        if foot is not None:
            table.remove(foot)
            table.insert(0, foot)
    labels = {link.get("href", "")[1:]: "".join(link.itertext())
              for link in root.findall(".//nav/a") if link.get("href", "").startswith("#")}
    pages = document.render(pdf_forms=False)
    # Use the first actual destination, including rows of table-only reports.
    for page in pages.pages:
        page.bookmarks.clear()
        for key, box in page.anchors.items():
            if key in labels:
                page.bookmarks.append((1 if key.startswith("s-") else 2,
                                       labels.pop(key), box[:2], "open"))
    require(not labels, "missing PDF index destination")
    return pages


def render_report():
    raw = sys.stdin.buffer.read(HTML_MAX_BYTES + 1)
    if not raw or len(raw) > HTML_MAX_BYTES:
        return 64
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return 64
    del raw

    from weasyprint import HTML

    # Isolated Python (-I) does not put the script directory on sys.path.
    fetcher = runpy.run_path(str(Path(__file__).with_name("resources.py")))["ImageFetcher"]()
    document = HTML(string=text, media_type="print", base_url=None, url_fetcher=fetcher)
    document.base_url = None
    # A valid inline image must not double as an attachment. Preserve index anchors.
    for node in document.etree_element.iter():
        if node.tag in ("a", "link") and not node.get("href", "").startswith("#"):
            node.attrib.pop("href", None)
    with PDFBuffer() as output:
        paginate(document).write_pdf(target=output, pdf_forms=False)
        pdf = output.getvalue()
    if not pdf.startswith(b"%PDF-") or not pdf.endswith((b"%%EOF", b"%%EOF\n", b"%%EOF\r\n")):
        return 1
    if sys.stdout.buffer.write(pdf) != len(pdf):
        return 1
    sys.stdout.buffer.flush()
    return 0


def main():
    # Exit even if a library catches ordinary exceptions. C1 reserves signal statuses.
    previous = signal.signal(signal.SIGALRM, lambda signum, frame: os._exit(128 + signum))
    signal.alarm(RENDER_SECONDS)
    try:
        return guarded_input(render_report)
    except Exception:
        return 1
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    sys.exit(main())
