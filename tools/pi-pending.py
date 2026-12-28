"""Forward this terminal only after Pi has installed the pending workspace guard."""

import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import sys
import tempfile
import termios
import time
import tty


def send(fd, data):
    while data:
        data = data[os.write(fd, data):]


def pending_command(command):
    # Pi 1.12.0 removes excluded tools from the registry. The guard narrows them to read before input.
    args = [command[0], "--offline", "--no-approve", "--no-extensions", "--no-skills",
            "--no-prompt-templates", "--no-context-files", "--no-themes", "--tools",
            "read,write,edit,bash,session_new,session_send,session_read,session_list,session_kill"]
    root = Path(__file__).resolve().parents[1] / "toolbox"
    trusted = {str(root / name) for name in ("shell-session.ts", "gekko-guard.ts", "gekko-banner.ts")}
    options = iter(command[1:])
    for option in options:
        if option == "--":
            break
        if option == "--dangerously-skip-containment":
            args.append(option)
            continue
        value = next(options)
        if option == "-e" and value not in trusted:
            continue
        if option not in ("--provider", "--model", "--append-system-prompt", "-e"):
            sys.exit("Argumento inesperado en el arranque protegido.")
        args.extend((option, value))
    return args


def launch(profile, command):
    ready = profile / "ready"
    pid, master = pty.fork()
    if pid == 0:
        os.environ.update(PI_CODING_AGENT_DIR=str(profile), GEKKO_ONBOARDING_SESSION="1",
                          GEKKO_ONBOARDING_READY=str(ready))
        try:
            os.execvp(command[0], command)
        except OSError:
            os._exit(127)

    def resize(*_):
        size = fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8))
        fcntl.ioctl(master, termios.TIOCSWINSZ, size)

    def stop(signum, _):
        raise SystemExit(128 + signum)

    original = termios.tcgetattr(0)
    reaped = False
    startup = bytearray()
    try:
        signal.signal(signal.SIGWINCH, resize)
        for sig in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, stop)
        resize()
        tty.setraw(0)
        deadline = time.monotonic() + 15
        protected = False
        while True:
            if not protected:
                if ready.exists() and ready.read_bytes() == b"ready\n":
                    termios.tcflush(0, termios.TCIFLUSH)
                    protected = True
                    send(1, startup)
                    startup.clear()
                elif time.monotonic() >= deadline:
                    sys.exit("El guard no confirmó la protección. Se cerró Pi.")
            readable, _, _ = select.select([master, 0] if protected else [master], [], [], None if protected else 0.05)
            for source in readable:
                try:
                    data = os.read(source, 65536)
                except OSError as error:
                    if source != master or error.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    if not protected:
                        sys.exit("Pi terminó sin confirmar la protección del workspace.")
                    if source == 0:
                        return 1
                    _, status = os.waitpid(pid, 0)
                    reaped = True
                    return os.waitstatus_to_exitcode(status)
                if protected:
                    send(1 if source == master else master, data)
                else:
                    startup.extend(data)
                    if len(startup) > 1048576:
                        sys.exit("Salida excesiva antes de confirmar el guard.")
    finally:
        try:
            termios.tcsetattr(0, termios.TCSANOW, original)
        except termios.error:
            pass  # The controlling terminal may have closed.
        os.close(master)
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


if __name__ == "__main__":
    if not os.isatty(0) or not os.isatty(1):
        sys.exit("La configuración pendiente necesita una terminal interactiva.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pi-pending-", dir=sys.argv[1]) as tmp:
        profile = Path(tmp).resolve()
        models = Path(sys.argv[2]) / "models.json"
        if models.is_file():
            shutil.copyfile(models, profile / "models.json")
        sys.exit(launch(profile, pending_command(sys.argv[3:])))
