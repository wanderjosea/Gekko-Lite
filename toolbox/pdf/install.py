"""Operator-only setup, offline PDF image promotion and manual recovery."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".claude/tools"))
from findings_web_pkg import pdf, pdf_release as release

ARCHIVE = ROOT / "toolbox/.pdf-release/render.oci.tar"
LOCK = "gekko-pdf.lock"


def deadline():
    return time.monotonic() + 15


@contextmanager
def verified_archive(path=None):
    uid = os.geteuid()
    path = ARCHIVE if path is None else path.absolute()
    with pdf.open_directory(path.parent) as parent:
        if path == ARCHIVE:
            pdf.private_directory(parent, uid)
        with os.fdopen(os.open(path.name, pdf.OPEN_FILE, dir_fd=parent), "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != release.ARCHIVE_SIZE
                    or path == ARCHIVE and (info.st_uid != uid or stat.S_IMODE(info.st_mode) not in (0o400, 0o600))
                    or hashlib.file_digest(source, "sha256").hexdigest() != release.ARCHIVE_SHA256):
                raise pdf.ImageUnavailable
            # Allocate only after checking the pin. Seal the actual stdin against in-place changes.
            flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
            with os.fdopen(os.memfd_create("pdf-oci", flags), "w+b") as sealed:
                offset = 0
                while offset < info.st_size:
                    n = os.sendfile(sealed.fileno(), source.fileno(), offset, info.st_size - offset)
                    if not n:
                        raise pdf.ImageUnavailable
                    offset += n
                fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK
                            | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
                sealed.seek(0)
                if hashlib.file_digest(sealed, "sha256").hexdigest() != release.ARCHIVE_SHA256:
                    raise pdf.ImageUnavailable
                sealed.seek(0)
                yield sealed.fileno()


def check_store(*, end=None, initialize=False):
    """Before load the pinned image need not yet exist, unlike runtime_preflight."""
    if not all(re.fullmatch(r"sha256:[0-9a-f]{64}", pin)
               for pin in (release.IMAGE_ID, release.IMAGE_DIGEST)):
        raise pdf.Unavailable
    graph, run = release.runtime_paths()

    def check_path(path):
        if not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts:
            raise pdf.Unavailable
        with pdf.open_directory(path) as directory:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise pdf.Unavailable
    # Only the interactive setup can let Podman create the persistent store.
    if initialize:
        home = Path(pdf.pwd.getpwuid(os.geteuid()).pw_dir)
        check_path(home)
        parent = home
        for part in graph.relative_to(home).parts:
            parent /= part
            try:
                check_path(parent)
            except FileNotFoundError:
                break
    else:
        check_path(graph)
    if os.path.lexists(run):
        check_path(run)
    data = json.loads(pdf.local_call(("info", "--format", "json"), deadline=end if end is not None else deadline()))
    check_path(graph)
    check_path(run)
    pdf.validate_store(data, graph, run)
    return graph, run


def image_command(args, end, *, stdin=subprocess.DEVNULL):
    """Return the CLI status, keeping the same bounded I/O and cleanup for exists and load."""
    try:
        process = pdf.start_cli(args, stdin=stdin, deadline=end)
    except pdf.CliStarted as exc:
        pdf.close_cli_pipes(exc.process)
        pdf.stop_cli(exc.process, end)
        raise
    try:
        rc, _, _ = pdf.transfer(process, b"", 2**20, end - 1)
    except BaseException:
        pdf.stop_cli(process, end)
        raise
    return rc


@contextmanager
def installation_turn():
    with pdf.turn() as (fd, created):
        if pdf.read_record(fd, created) is not None:
            raise pdf.ManualRecovery
        yield fd, created


def store_if_missing(*, initialize=False):
    end = time.monotonic() + release.BUDGET.checks
    pdf.provision_policy()
    paths = check_store(end=end, initialize=initialize)
    # podman-image-exists(1): 1 is absence. A storage error (125) cannot authorize a load.
    rc = image_command(("image", "exists", release.IMAGE_ID), end)
    if rc not in (0, 1):
        raise pdf.Unavailable
    return paths if rc == 1 else None


def offer_install():
    if not sys.stdin.isatty() or not sys.stderr.isatty() or not ARCHIVE.is_file() or ARCHIVE.is_symlink():
        return False
    with installation_turn():
        if store_if_missing() is None:
            return False
    # Release the UID-wide turn while the operator decides.
    return consent("¿Instalar el generador de PDF con índice desde la copia local de Gekko?")


def consent(question):
    print(question, "[s/N] ", file=sys.stderr, end="", flush=True)
    try:
        answer = input()
    except EOFError:
        return False
    return answer.strip().casefold() in ("s", "sí", "si")


def load_image(archive):
    if image_command(("load",), time.monotonic() + 120, stdin=archive):
        raise pdf.ImageUnavailable


def install(*, only_if_missing=False):
    with installation_turn():
        if only_if_missing:
            paths = store_if_missing()
            if paths is None:  # another launcher completed the installation
                return False
            if pdf.list_pdf(deadline=deadline()):
                raise pdf.ManualRecovery
        with verified_archive() as archive:
            if not only_if_missing:
                pdf.provision_policy()
                paths = check_store()
            load_image(archive)
        pdf.runtime_preflight(release.IMAGE_ID, release.IMAGE_DIGEST, *paths, deadline=deadline())
        return True


def install_packages():
    apt = ["/usr/bin/sudo", "--", "/usr/bin/apt-get"]
    packages = ["podman=5.8.10+ds1-1", "uidmap", "dbus-user-session", "crun", "conmon",
                "catatonit", "passt", "containers-storage"]
    for args in (["update"], ["--no-install-recommends", "--no-remove", "-y", "install", *packages]):
        subprocess.run(apt + args, cwd="/", check=True,
                       env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"})


def smoke_test(fd, created):
    sample = b'<!doctype html><nav><a href="#s-1">Gekko</a></nav><h1 id="s-1">PDF</h1>'
    pdf.run_pdf(fd, created, sample, release.IMAGE_ID, release.IMAGE_DIGEST, *release.runtime_paths(),
                deadline=time.monotonic() + release.TOTAL_SECONDS, budget=release.BUDGET)
    print("Prueba local correcta. Se generó un PDF de ejemplo. Antes de usar datos reales, "
          "comprobá los límites de la sesión con las indicaciones de ./setup.sh --pdf-help.")


def setup(source):
    if not os.geteuid() or not sys.stdin.isatty() or not sys.stderr.isatty():
        print("Ejecutá ./setup.sh --pdf en una terminal como usuario normal.", file=sys.stderr)
        return 1
    missing = not os.path.lexists(pdf.PODMAN)
    if missing and not pdf.kali_amd64():
        print("Falta un Podman compatible. Consultá ./setup.sh --pdf-help", file=sys.stderr)
        return 1
    if missing:
        print("Falta Podman. Si aceptás, se instalarán Podman y sus dependencias con sudo y APT. "
              "La imagen de PDF se lee de un archivo local.", file=sys.stderr)
    if not consent("¿Habilitar PDF con índice y probarlo con un documento de ejemplo?"):
        return 0
    if missing:
        pdf.check_fips(kali=True)
    elif os.path.lexists(release.runtime_paths()[0]):
        with installation_turn() as turn:
            if store_if_missing() is None:
                smoke_test(*turn)
                return 0
    path = Path(source) if source else ROOT / "render.oci.tar"
    if not source and not path.exists():
        path = ARCHIVE
        if not path.exists():
            source = input("Ruta local de render.oci.tar (Enter para cancelar): ").strip()
            if not source:
                return 0
            path = Path(source)
    print("Verificando la imagen local…", file=sys.stderr, flush=True)
    with verified_archive(path) as archive:
        if missing:
            install_packages()
        with installation_turn() as turn:
            if store_if_missing(initialize=True):
                if pdf.list_pdf(deadline=deadline()):
                    raise pdf.ManualRecovery
                print("Instalando la imagen verificada…", file=sys.stderr, flush=True)
                load_image(archive)
            smoke_test(*turn)
    return 0


def residual(pending):
    listed = pdf.list_pdf(deadline=deadline())
    if not listed:
        return None
    if len(listed) != 1:
        raise pdf.ManualRecovery
    name, container_id, state = listed[0]
    if state not in ("exited", "stopped") or (pending is not None and pending != name):
        raise pdf.ManualRecovery
    details, = json.loads(pdf.local_call(("container", "inspect", name), deadline=deadline()))
    status = details["State"]
    if (details["Id"] != container_id or details["Name"] not in (name, "/" + name)
            or details["Image"] not in (release.IMAGE_ID, release.IMAGE_ID[7:])
            or details["ImageDigest"] != release.IMAGE_DIGEST or status["Status"] != state
            or any(status[k] is not False for k in ("Running", "Paused", "Restarting"))
            or any(status.get(k, False) is not False for k in ("Dead", "RemovalInProgress"))
            or type(status["Pid"]) is not int or status["Pid"] != 0):
        raise pdf.ManualRecovery
    return listed[0]


def check_lock(fd, original, *, unlink=False):
    uid = os.geteuid()
    with pdf.open_directory(pdf.runtime_dir(uid)) as directory:
        pdf.private_directory(directory, uid)
        current = os.fstat(fd)
        named = os.stat(LOCK, dir_fd=directory, follow_symlinks=False)
        if (not os.path.samestat(current, named) or current.st_ctime_ns != original.st_ctime_ns
                or not stat.S_ISREG(current.st_mode) or stat.S_IMODE(current.st_mode) != 0o600
                or current.st_uid != uid or current.st_nlink != 1):
            raise pdf.ManualRecovery
        if unlink:
            os.unlink(LOCK, dir_fd=directory)


def confirm(message, expected):
    if input(f"{message}\nPara confirmar escribí {expected} > ") != expected:
        raise pdf.ManualRecovery


def recover():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise pdf.ManualRecovery
    confirm("Todos los módulos de este UID están detenidos, sin relanzamiento ni clientes "
            "creando PDF. Ante dudas, cancelá.", "DETENIDOS")
    with pdf.turn() as (fd, created):
        original = os.fstat(fd)
        try:
            pending = pdf.read_record(fd, created)
        except pdf.ManualRecovery:
            # An unreadable marker never supplies a name or authorizes automatic cleanup.
            pending = None
        paths = check_store()
        candidate = residual(pending)
        if candidate:
            name, container_id, state = candidate
            confirm(f"Retirar sólo el residual PDF {container_id} ({state}) sin fuerza. "
                    "Confirmá sólo si sigue todo detenido y sin arranques pendientes.", name)
            pdf.runtime_preflight(release.IMAGE_ID, release.IMAGE_DIGEST, *paths, deadline=deadline())
            if residual(pending) != candidate:
                raise pdf.ManualRecovery
            check_lock(fd, original)
            pdf.local_call(("rm", name), deadline=deadline())
            if pdf.list_pdf(deadline=deadline()):
                raise pdf.ManualRecovery
        confirm("Verifiqué que los módulos siguen detenidos y que no queda ningún arranque "
                "pendiente ni incierto. Retirar sólo el candado.", "LIBERAR")
        if check_store() != paths or pdf.list_pdf(deadline=deadline()):
            raise pdf.ManualRecovery
        check_lock(fd, original, unlink=True)


def main(args):
    try:
        if args[:1] == ["setup"] and len(args) <= 2:
            return setup(args[1] if len(args) == 2 else None)
        if args == ["install"]:
            install()
            print(f"Imagen verificada {release.IMAGE_ID} {release.IMAGE_DIGEST}. "
                  "Activación pendiente. Consultá ./setup.sh --pdf-help")
        elif args == ["offer"]:
            if offer_install():
                print("Preparando el generador de PDF…", file=sys.stderr, flush=True)
                if install(only_if_missing=True):
                    print("Instalación verificada. Usá un reporte de prueba y comprobá los límites "
                          "antes de usar datos reales (./setup.sh --pdf-help).")
        elif args == ["recover"]:
            recover()
            print("Recuperación completa. Podés reiniciar el módulo.")
        else:
            print("Uso: install.py setup [archivo] | install | offer | recover", file=sys.stderr)
            return 2
    except (pdf.Unavailable, pdf.ManualRecovery, pdf.TurnBusy, OSError, ValueError, pdf.InvalidPDF,
            pdf.RunTimedOut, pdf.LimitsFailed, subprocess.CalledProcessError,
            TypeError, KeyError, EOFError, KeyboardInterrupt) as exc:
        if args == ["offer"]:
            return 1
        if args[:1] == ["setup"]:
            if isinstance(exc, pdf.ImageUnavailable):
                print("La imagen no coincide con la versión de Gekko o no pudo cargarse.", file=sys.stderr)
            elif isinstance(exc, subprocess.CalledProcessError):
                print("APT no pudo instalar los paquetes compatibles de Kali.", file=sys.stderr)
            else:
                print("No se pudo verificar el motor local. Consultá ./setup.sh --pdf-help", file=sys.stderr)
            print("Podés seguir usando «Exportar PDF» desde el navegador.", file=sys.stderr)
            return 1
        print("Operación incompleta. No actives PDF ni borres el candado. "
              "Consultá ./setup.sh --pdf-help", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
