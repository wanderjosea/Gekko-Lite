"""Loopback HTTP lifecycle, updates, concurrent ensure and shutdown."""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import socketserver
import subprocess
import time
from pathlib import Path

from findings_web import base_url, is_ours, listener_uid, make_server, peer_uid, read_tcp_table, tcp_address
from findings_web_pkg.core import CODE_FILES, Ctx, HERE, UNREADABLE, code_hash, root_id

from .markup import tiles_of
from .processes import (
    check_pdf_successor, cmdline_server, free_port, http_request, process_command, processes_with,
    running_server, test_server_command,
)
from .support import make_workspace, view


def selftest_http(ok, tmp: Path) -> None:
    # ---- REQ-RPT-009
    root9 = tmp / "r9"
    make_workspace(root9, "secretws", [{"id": "F-1", "title": "CANARY9", "severity": "low"}])
    httpd = make_server(root9, 0)
    with running_server(httpd):
        _check_http(ok, root9, httpd)


def _check_http(ok, root9: Path, httpd) -> None:
    port9 = httpd.server_address[1]
    ok("REQ-RPT-009", httpd.server_address[0] == "127.0.0.1" and httpd.socket.getsockname()[0] == "127.0.0.1",
       "the server listens on 127.0.0.1")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))  # no packet is sent: only picks the outgoing address
            other = s.getsockname()[0]
        except OSError:
            other = ""
    if other and not other.startswith("127."):
        try:
            socket.create_connection((other, port9), timeout=2).close()
            refused = False
        except ConnectionRefusedError:
            refused = True
        ok("REQ-RPT-009", refused, f"another address of this machine ({other}) refuses the connection")
    else:
        print("skip: REQ-RPT-009 another-address check: this machine has no non-loopback address")
    migration = "/w/secretws/migrar"
    origin = f"http://127.0.0.1:{port9}"
    ok("REQ-RPT-009", all(http_request(port9, "POST", migration, extra=headers)[0] == 403 for headers in
       ({}, {"Origin": "null"}, {"Origin": "http://foreign.test"}, {"Origin": origin, "Sec-Fetch-Site": "cross-site"}))
       and http_request(port9, "GET", migration, host="other.test")[0] == 403
       and view(Ctx(root9, port9, False), migration, method="POST", extra={"Origin": origin})[0] == 403,
       "migration checks the local peer, Host, exact browser Origin and fetch site")
    wrong = [http_request(port9, "GET", "/", host=h) for h in ("evil.example", f"127.0.0.1:{port9 + 1}", "127.0.0.1", f"LOCALHOST.evil:{port9}")]
    nohost = http_request(port9, "GET", "/w/secretws/", host=None)
    ok("REQ-RPT-009", all(s == 403 and "secretws" not in b and "CANARY9" not in b for s, _, b in wrong + [nohost]),
       "a foreign Host (or none) gets a 403 with no workspace name and no ledger data")
    ok("REQ-RPT-009", http_request(port9, "GET", "/")[0] == 200 and http_request(port9, "GET", "/", host=f"localhost:{port9}")[0] == 403
       and http_request(port9, "GET", "/", host=f"[::1]:{port9}")[0] == 403,
       "Host 127.0.0.1:<port> is served; localhost:<port> and [::1]:<port> get the fixed 403 (another user can squat ::1)")
    tcp = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
           "   0: 0100007F:C350 0100007F:10F3 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 4 30 10 -1\n"
           "   1: 0100007F:10F3 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1001        0 112 1 0 100 4 30 10 -1\n"
           "   2: 0100007F:C351 0100007F:10F3 01 00000000:00000000 00:00000000 00000000     0        0 113 1 0 100 4 30 10 -1\n"
           "   3: 0100007F:C352 0100007F:10F3 01 00000000:00000000 00:00000000 00000000  1002        0 114 1 0 100 4 30 10 -1\n"
           "   4: 0100007F:C353 0100007F:10F4 01 00000000:00000000 00:00000000 00000000  1003        0 115 1 0 100 4 30 10 -1\n"
           "   5: 0100007F:C354 0100007F:10F3 01 00000000:00000000 00:00000000 00000000  abc        0 116 1 0 100 4 30 10 -1\n")
    lo = "127.0.0.1"
    ok("REQ-RPT-009", [peer_uid(tcp, lo, 0xC350, 0x10F3), peer_uid(tcp, lo, 0xC351, 0x10F3), peer_uid(tcp, lo, 0xC352, 0x10F3)] == [1000, 0, 1002]
       and peer_uid(tcp.splitlines()[0] + "\n" + tcp.splitlines()[2], lo, 0xC350, 0x10F3) is None and peer_uid(tcp, lo, 0xC353, 0x10F3) is None and peer_uid(tcp, lo, 0xC999, 0x10F3) is None
       and peer_uid(tcp, lo, 0xC354, 0x10F3) is None and peer_uid("", lo, 1, 2) is None and peer_uid("garbage\x00\n???", lo, 1, 2) is None,
       "peer_uid returns the uid of the matching client row, and None for absent, swapped, other-port, malformed or empty tables")
    same = lambda ip, uid: (f"   0: {tcp_address(ip, 0xC350)} {tcp_address(lo, 0x10F3)} 01 00000000:00000000 00:00000000 00000000 "
                            f"{uid:5d}        0 1 1 0 100 4 30 10 -1\n")
    both = same(lo, os.getuid()) + same("127.0.0.2", os.getuid() + 1)
    ok("REQ-RPT-009", peer_uid(both, "127.0.0.2", 0xC350, 0x10F3) == os.getuid() + 1 and peer_uid(both, lo, 0xC350, 0x10F3) == os.getuid()
       and peer_uid(same(lo, os.getuid()), "127.0.0.2", 0xC350, 0x10F3) is None,
       "peer_uid matches the client's own address: 127.0.0.2:P is never taken for the 127.0.0.1:P row of the same port")
    refused = [view(Ctx(root9, port9, False), p) for p in ("/", "/w/secretws/", "/w/secretws/f/1")]
    ok("REQ-RPT-009", all(s == 403 and "secretws" not in b and "CANARY9" not in b for s, _, b in refused),
       "a peer that is not the module's user (peer_ok false) gets a 403 with no data")
    ok("REQ-RPT-009", all(s == 403 and "x-gekko-report" not in h for (s, h, _) in refused + [view(Ctx(root9, port9, True), "/", extra={"Host": "evil"})])
       and "x-gekko-report" in view(Ctx(root9, port9, True), "/nope")[1], "the fixed 403 for a refused peer or a foreign Host does not identify the module; other responses do")

    def raw_exchange(request: bytes, source: tuple[str, int] | None = None, timeout: float = 3) -> bytes:
        with socket.socket() as c:
            c.settimeout(timeout)
            if source:
                c.bind(source)
            c.connect(("127.0.0.1", port9))
            c.sendall(request)
            data = b""
            try:
                while chunk := c.recv(65536):
                    data += chunk
            except OSError:
                pass  # a reset or a timeout is what a refused peer sees
            return data
    get_list = f"GET /w/secretws/ HTTP/1.1\r\nHost: 127.0.0.1:{port9}\r\nConnection: close\r\n\r\n".encode()
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        held.connect(("127.0.0.1", port9))
        try:
            with socket.socket() as probe127:
                probe127.bind(("127.0.0.2", held.getsockname()[1]))
                has_second_address = True
        except OSError:
            has_second_address = False
        if has_second_address:
            spoof = raw_exchange(get_list, ("127.0.0.2", held.getsockname()[1]))
            ok("REQ-RPT-009", b"CANARY9" not in spoof and b"secretws" not in spoof and (spoof == b"" or spoof.startswith(b"HTTP/1.0 403")),
               "a client bound to 127.0.0.2:P while this user holds 127.0.0.1:P is refused (closed or 403) and gets no ledger data")
            ok("REQ-RPT-009", spoof == b"", "…and it is closed at accept time: no response byte, no handler")
        else:
            print("skip: REQ-RPT-009 127.0.0.2 spoof check: this machine cannot bind 127.0.0.2")
    started = time.monotonic()
    flood = raw_exchange(f"POST / HTTP/1.1\r\nHost: 127.0.0.1:{port9}\r\nContent-Length: -1\r\n\r\n".encode() + b"x" * 1_000_000, timeout=2)
    ok("REQ-RPT-009", flood.startswith(b"HTTP/1.0 405") and time.monotonic() - started < 2,
       "Content-Length: -1 followed by 1 MB is answered within 2 s (the body drain is clamped to 0..MAX_BODY)")

    # ---- REQ-RPT-010
    led10 = root9 / "engagements" / "secretws" / "findings.jsonl"
    led10.unlink()
    fetch = lambda: http_request(port9, "GET", "/w/secretws/")[2]
    fetch_index = lambda: http_request(port9, "GET", "/")[2]
    ok("REQ-RPT-010", "Sin hallazgos" in fetch(), "no ledger file: «sin hallazgos»")
    led10.write_text(json.dumps({"id": "F-1", "title": "live-one", "severity": "low", "status": "hypothesis"}) + "\n")
    first = fetch()
    first_index = fetch_index()
    led10.write_text(json.dumps({"id": "F-1", "title": "live-one", "severity": "low", "status": "confirmed", "corroboration": "c"}) + "\n"
                     + json.dumps({"id": "F-2", "title": "live-two", "severity": "low"}) + "\n")
    second = fetch()
    second_index = fetch_index()
    ok("REQ-RPT-010", "live-one" in first and "live-two" not in first and "live-two" in second
       and tiles_of(first_index)["Confirmados"] == "0/1" and tiles_of(second_index)["Confirmados"] == "1/2",
       "an added row and a status change show on the very next load")
    led10.unlink()
    gone = fetch()
    led10.write_text(json.dumps({"id": "F-9", "title": "back-again", "severity": "low"}) + "\n")
    ok("REQ-RPT-010", "Sin hallazgos" in gone and "back-again" in fetch(), "a deleted ledger reads «sin hallazgos» and a recreated one shows again")
    led10.unlink()
    led10.mkdir()
    dir_page = http_request(port9, "GET", "/w/secretws/")
    ok("REQ-RPT-010", dir_page[0] == 200 and UNREADABLE in dir_page[2], "a ledger path that cannot be read says so instead of crashing")
    led10.rmdir()


def selftest_updates(ok, tmp: Path, servers) -> None:
    # ---- REQ-RPT-011 (from a COPY of the two files)
    code = tmp / "code"
    code.mkdir()
    for f in CODE_FILES:
        dst = code / f.relative_to(HERE)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(f, dst)
    retired = code / "findings_web_pkg" / "retired.py"  # a module that the new version deletes
    retired.write_text("")
    root11 = tmp / "r11"
    make_workspace(root11, "ws", [])
    port11 = free_port()
    proc = cmdline_server(port11, root11, code)
    servers.append(proc)
    proc.stdout.readline()
    version = lambda: http_request(port11, "GET", "/")[1]["x-gekko-report"].split(".")[1]
    post = lambda hdrs=None: http_request(port11, "POST", "/actualizar", extra=hdrs)
    v0 = version()
    s, _, b = post()
    ok("REQ-RPT-011", s == 200 and "al día" in b and "Buscar actualizaciones" in b, "POST with no changes says «al día»; every page carries the button")
    # Spec 049 AC4 / R4: CODE_FILES is the exact set of entrypoints + all *.py in both packages + every file in findings_web_pkg/static, and 1 byte changes code_hash
    expected_code_files = {
        HERE / "findings_web.py", HERE / "findings.py", HERE / "sanitize_target_content.py", HERE / "kb_manifest.py",
        *(HERE / "findings_pkg").glob("*.py"), *(HERE / "findings_web_pkg").glob("*.py"),
        *(HERE / "findings_web_pkg" / "static").iterdir(),
    }
    pkg_files = [f for f in CODE_FILES if f.parent.name in ("findings_pkg", "findings_web_pkg", "static")]
    hash_base = code_hash(tuple(code / f.relative_to(HERE) for f in CODE_FILES))
    changed_all = []
    for pf in pkg_files:
        copy_pf = code / pf.relative_to(HERE)
        orig_bytes = copy_pf.read_bytes()
        copy_pf.write_bytes(orig_bytes + b"\n")
        changed_all.append(code_hash(tuple(code / f.relative_to(HERE) for f in CODE_FILES)) != hash_base)
        copy_pf.write_bytes(orig_bytes)
    ok("REQ-RPT-011", set(CODE_FILES) == expected_code_files and len(CODE_FILES) == len(expected_code_files)
       and len(pkg_files) >= 2 and any(f.parent.name == "static" for f in pkg_files) and all(changed_all),
       f"CODE_FILES is the exact set of entrypoints + findings_pkg/*.py + findings_web_pkg/*.py + findings_web_pkg/static/* ({len(pkg_files)} pkg files) and 1 byte in any changes code_hash")

    web_copy = code / "findings_web.py"
    web_copy.write_text(web_copy.read_text() + "\n# v2\n")
    retired.unlink()
    time.sleep(1)
    idx = http_request(port11, "GET", "/")
    ok("REQ-RPT-011", version() == v0 and "código nuevo" in idx[2], "changed files + no click: still the old code, and the page warns about new code")
    s, _, _ = post({"Sec-Fetch-Site": "cross-site"})
    ok("REQ-RPT-011", s == 403 and version() == v0, "a POST from another origin gets 403 and the version does not change")
    pid_before = proc.pid
    s, _, b = post({"Sec-Fetch-Site": "same-origin"})
    expected_hash = code_hash(tuple(code / f.relative_to(HERE) for f in CODE_FILES))
    expected = expected_hash[:12]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            if version() == expected:
                break
        except OSError:
            pass
        time.sleep(0.05)
    ok("REQ-RPT-011", s == 200 and "Recarga solicitada" in b and 'content="2;url=/actualizar?' in b and b.rstrip().endswith("</html>")
       and version() == expected and proc.poll() is None and proc.pid == pid_before
       and len([p for p in processes_with(str(root11)) if "serve" in Path(f"/proc/{p}/cmdline").read_text()]) == 1,
       "a valid POST, with one module deleted by the new version, answers whole, then within 5 s the new code serves on the same port with the same single PID")
    root_tag = root_id(root11)
    serving = http_request(port11, "GET", f"/actualizar?esperada={expected_hash}&raiz={root_tag}")[2]
    stale = http_request(port11, "GET", f"/actualizar?esperada={'0' * 64}&raiz={root_tag}")[2]
    conflict = http_request(port11, "GET", f"/actualizar?esperada={expected_hash}&raiz={'0' * 16}")[2]
    ok("REQ-RPT-011", "Código local recargado" in serving and "todavía no sirve" in stale and "otra copia" in conflict,
       "reload confirmation depends on the serving code hash and the identity of the tree")
    check_pdf_successor(ok, root11, port11, "reload")
    web_copy.write_text("def broken(:\n")
    s, _, b = post({"Sec-Fetch-Site": "same-origin"})
    ok("REQ-RPT-011", s == 200 and "findings_web.py" in b and "no compila" in b and version() == expected and proc.poll() is None,
       "a change that does not compile is reported (file named) and the loaded code keeps serving")
    proc.kill()
    proc.wait()


def selftest_ensure(ok, tmp: Path, servers) -> None:
    # ---- REQ-RPT-012
    root12 = tmp / "r12"
    make_workspace(root12, "ws", [])
    ensure = lambda root, port: subprocess.Popen(test_server_command(root, port, command="ensure"),
                                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    serving = lambda root: [p for p in processes_with(str(root)) if " serve " in process_command(p)]
    port_a = free_port()
    first = ensure(root12, port_a)
    out1, err1 = first.communicate(timeout=10)
    check_pdf_successor(ok, root12, port_a, "ensure")
    pids1 = serving(root12)
    second = ensure(root12, port_a)
    out2, _ = second.communicate(timeout=10)
    ok("REQ-RPT-012", first.returncode == 0 and out1 == base_url(port_a) + "\n" and len(pids1) == 1
       and http_request(port_a, "GET", "/")[1]["x-gekko-report"].startswith(root_id(root12) + "."),
       "ensure with no module starts one detached module and prints its URL")
    ok("REQ-RPT-012", second.returncode == 0 and out2 == out1 and serving(root12) == pids1,
       "a second ensure attaches to the same process and starts nothing")
    listen_row = lambda ip, port, state, uid: (f"   0: {tcp_address(ip, port)} 00000000:0000 {state} 00000000:00000000 00:00000000 "
                                               f"00000000 {uid:>5}        0 1 1 0 100 4 30 10 -1\n")
    me = os.getuid()
    ok("REQ-RPT-012", listener_uid(listen_row("127.0.0.1", 4355, "0A", me), 4355) == me
       and listener_uid(listen_row("127.0.0.1", 4355, "0A", me + 1), 4355) == me + 1
       and listener_uid("", 4355) is None and listener_uid(listen_row("127.0.0.1", 4356, "0A", me), 4355) is None
       and listener_uid(listen_row("0.0.0.0", 4355, "0A", me), 4355) is None
       and listener_uid(listen_row("127.0.0.1", 4355, "01", me), 4355) is None
       and listener_uid(listen_row("127.0.0.1", 4355, "0A", me) + listen_row("127.0.0.1", 4355, "0A", me + 1), 4355) is None
       and listener_uid(listen_row("127.0.0.1", 4355, "0A", "x"), 4355) is None,
       "listener_uid: own uid, other uid, no listener, other port, 0.0.0.0, not LISTEN, two owners and a malformed uid")
    ok("REQ-RPT-012", listener_uid(read_tcp_table(), port_a) == me and is_ours(root12, port_a),
       "the module started by ensure listens on 127.0.0.1 as this uid, and ensure attaches to it")
    squat = socket.socket()
    squat.bind(("127.0.0.1", 0))
    squat.listen(5)
    squat_port = squat.getsockname()[1]
    real_table = read_tcp_table()
    other_uid = lambda t: t.replace(f" {me:5d} ", f" {me + 1:5d} ") if t else t
    squat_rows = "".join(l + "\n" for l in real_table.splitlines() if l.split()[1:2] == [tcp_address("127.0.0.1", squat_port)])
    ok("REQ-RPT-012", listener_uid(squat_rows, squat_port) == me and listener_uid(other_uid(squat_rows), squat_port) != me,
       "a listener owned by another uid is not 'ours' even if it answers like the module")
    squat.close()
    env_root, env_port = tmp / "r12env", free_port()
    make_workspace(env_root, "ws", [])
    env_run = subprocess.Popen(test_server_command(env_root, env_port, command="ensure"),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={**os.environ, "GEKKO_LLM_KEY": "CANARY-KEY", "GEKKO_PROVIDER_KEY": "CANARY-KEY",
                                                                                          "GEKKO_PG_ADMIN_PASSWORD": "CANARY-KEY", "GEKKO_PG_PASSWORD": "OPERATIVA"})
    env_run.communicate(timeout=10)
    env_pids = serving(env_root)
    module_env = b"".join(Path(f"/proc/{p}/environ").read_bytes() for p in env_pids)
    ok("REQ-RPT-012", env_run.returncode == 0 and len(env_pids) == 1 and b"CANARY-KEY" not in module_env and b"GEKKO_LLM_KEY" not in module_env and b"GEKKO_PROVIDER_KEY" not in module_env and b"GEKKO_PG_ADMIN" not in module_env
       and b"GEKKO_PG_PASSWORD=OPERATIVA" in module_env
       and b"PATH=" in module_env and f"XDG_CONFIG_HOME={tmp / 'xdg'}".encode() in module_env,
       "the detached module does not inherit the caller's secrets: only PATH, HOME, XDG_CONFIG_HOME, LANG, LC_*, TZ and the operational PG key")
    port_b = free_port()
    root_b = tmp / "r12b"
    make_workspace(root_b, "ws", [])
    pair = [ensure(root_b, port_b), ensure(root_b, port_b)]
    outs = [p.communicate(timeout=10) for p in pair]
    settle = time.monotonic() + 30  # the launcher that lost the bind leaves its module a moment to exit: a second module that stays is the failure
    while len(modules_b := serving(root_b)) > 1 and time.monotonic() < settle:
        time.sleep(0.05)
    ok("REQ-RPT-012", [p.returncode for p in pair] == [0, 0] and outs[0][0] == outs[1][0] == base_url(port_b) + "\n"
       and len(modules_b) == 1, f"two simultaneous ensure leave exactly one module and the same URL ({[p.returncode for p in pair]}, {outs}, {len(modules_b)} modules)")
    # A foreign listener can receive any number of probes. Waiting for a fixed count leaked its thread.
    alien = socketserver.TCPServer(("127.0.0.1", 0), socketserver.BaseRequestHandler)
    with running_server(alien) as worker:
        busy = ensure(root12, alien.server_address[1])
        busy_out, busy_err = busy.communicate(timeout=10)
    ok("REQ-RPT-012", busy.returncode == 1 and busy_out == "" and len(busy_err.strip().splitlines()) == 1
       and not worker.is_alive() and alien.fileno() == -1,
       "a port held by a foreign server: exit 1, nothing on stdout, one stderr line")
    foreign_root = ensure(tmp / "r12c", port_a)
    fo, fe = foreign_root.communicate(timeout=10)
    ok("REQ-RPT-012", foreign_root.returncode == 1 and fo == "" and len(fe.strip().splitlines()) == 1,
       "a module of another root on the port is never adopted: exit 1, nothing on stdout")
    port_s = free_port()
    root_s = tmp / "r12s"
    make_workspace(root_s, "ws", [])
    serve = cmdline_server(port_s, root_s)
    servers.append(serve)
    url = serve.stdout.readline().strip()
    dup = cmdline_server(port_s, root_s)
    _, dup_err = dup.communicate(timeout=10)
    alive_after_dup = http_request(port_s, "GET", "/")[0] == 200
    serve.send_signal(signal.SIGINT)
    try:
        serve.wait(timeout=5)
        exited = True
    except subprocess.TimeoutExpired:
        exited = False
    with socket.socket() as probe_sock:
        freed = probe_sock.connect_ex(("127.0.0.1", port_s)) != 0
    ok("REQ-RPT-012", url == base_url(port_s) and dup.returncode == 1 and len(dup_err.strip().splitlines()) == 1 and alive_after_dup
       and exited and freed, "serve prints the URL, a second serve on the port exits 1 with one line, and SIGINT frees the port")


def selftest_service(ok, tmp: Path) -> None:
    selftest_http(ok, tmp)
    servers = []
    try:
        selftest_updates(ok, tmp, servers)
        selftest_ensure(ok, tmp, servers)
    finally:
        for process in servers:
            process.kill()
            process.wait()
            process.stdout.close()
            process.stderr.close()
