"""Local server and child-process fixtures."""
from __future__ import annotations

import http.client
import json
import os
import signal
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

from findings_web_pkg.core import HERE


def free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def processes_with(marker: str) -> list[int]:
    """PIDs (other than ours) whose command line contains `marker`."""
    pids = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit() and int(entry.name) != os.getpid():
            try:
                if marker in (entry / "cmdline").read_bytes().decode(errors="replace"):
                    pids.append(int(entry.name))
            except OSError:
                pass
    return pids


def process_command(pid: int) -> str:
    """The command line of a process, or "" when it exited meanwhile."""
    try:
        return (Path("/proc") / str(pid) / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def kill_matching(marker: str) -> None:
    for pid in processes_with(marker):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def http_request(port: int, method: str, path: str, host: str | None = "default", extra: dict[str, str] | None = None
                 ) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        if host is not None:
            conn.putheader("Host", f"127.0.0.1:{port}" if host == "default" else host)
        for k, v in (extra or {}).items():
            conn.putheader(k, v)
        conn.putheader("Content-Length", "0")
        conn.endheaders()
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode("utf-8")
    finally:
        conn.close()


def test_server_command(root: Path, port: int, code=None, command="serve"):
    launcher = HERE.parents[1] / "tools/report-test-serve.py"
    state = root.parent / f"pdf-server-{port}"
    return [sys.executable, "-I", str(launcher), "--double-dir", str(state),
            "--tools", str(code or HERE), *(["--reload"] if code else []),
            command, "--root", str(root), "--port", str(port)]


def cmdline_server(port: int, root: Path, code: Path | None = None) -> subprocess.Popen:
    return subprocess.Popen(test_server_command(root, port, code), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def check_pdf_successor(ok, root, port, mode):
    base = root.parent / f"pdf-server-{port}"
    installs = [json.loads(line) for line in (base / "installs.jsonl").read_text().splitlines()]
    events = [json.loads(line) for line in (base / "events.jsonl").read_text().splitlines()]
    ok("REQ-RPT-110", len(installs) == 2 and all(i["runtime_root"] == str(base / "runtime") for i in installs)
       and (installs[0]["pid"] == installs[1]["pid"]) == (mode == "reload")
       and len(events) == 1 and events[0]["kind"] == "successor" and events[0]["mode"] == mode
       and not (base / "failures.jsonl").exists(),
       f"spec 066 W8: {mode} reinstala el doble una sola vez y conserva la base temporal privada")


@contextmanager
def running_server(server):
    """Stop the accept loop and close the listener even if a case fails."""
    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield worker
        finally:
            server.shutdown()
            worker.join()


def form_post_status(port: int, path: str, body: bytes) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", f"127.0.0.1:{port}")
        conn.putheader("Sec-Fetch-Site", "same-origin")
        conn.putheader("Content-Type", "application/x-www-form-urlencoded")
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        with conn.getresponse() as response:
            return response.status
    finally:
        conn.close()
