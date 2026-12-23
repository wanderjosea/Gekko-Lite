#!/usr/bin/python3 -I
"""Independent tests of the PDF runtime contract with a synthetic local CLI."""
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
NAME = "gekko-pdf-" + "a" * 32
HTML = b'<!doctype html><html lang="es"><p>Solo datos sinteticos</p></html>'
PDF_SHAPE = b"%PDF-1.7\n%%EOF\n"
IMAGE_ID = "sha256:" + "a" * 64
ARGS = (
    "run", "--rm", "-i", "--name", NAME, "--pull", "never", "--network", "none",
    "--ipc", "none", "--read-only", "--read-only-tmpfs=false", "--tmpfs",
    "/tmp:rw,noexec,nosuid,nodev,size=33554432", "--user", "10001:10001",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "mask=/run/secrets",
    "--pids-limit", "64",
    "--cpus", "1", "--memory", "536870912", "--memory-swap", "536870912", "--ulimit",
    "core=0", "--log-driver", "none", "--timeout", "30", "--no-hosts", "--http-proxy=false",
    IMAGE_ID,
)


def fake_cli(control: Path, record: Path) -> int:
    args = tuple(sys.argv[4:])
    verb = args[1] if len(args) > 1 else ""
    mode = control.read_text(encoding="ascii")
    event = {"argv": args, "env": dict(os.environ), "stdin": ""}
    if mode.startswith("{"):
        index = len(record.read_bytes().splitlines()) if record.exists() else 0
        with record.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event) + "\n")
        response = json.loads(mode)["responses"][index]
        expected = f"--default-mounts-file={record.parent}/runtime/gekko-pdf-policy/empty"
        if not args or args[0] != expected or list(args[1:]) != response["args"]:
            return 64
        sys.stdout.buffer.write(response.get("body", "").encode("ascii"))
        sys.stdout.buffer.flush()
        if "stdin_sha256" in response:
            if hashlib.sha256(sys.stdin.buffer.read()).hexdigest() != response["stdin_sha256"]:
                return 64
        print(response.get("stderr", ""), end="", file=sys.stderr)
        if "stall" in response:
            time.sleep(response["stall"])
        if "cli_signal" in response:
            os.kill(os.getpid(), response["cli_signal"])
        return response.get("rc", 0)
    if verb == "run" and mode != "blocked":
        event["stdin"] = base64.b64encode(sys.stdin.buffer.read(len(HTML) + 1)).decode("ascii")
    with record.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event) + "\n")
    if mode == "blocked":
        time.sleep(30)
        return 99
    if mode == "error":
        print("SENTINELA-STDERR-SINTÉTICO", file=sys.stderr)
        return 78
    global_arg = f"--default-mounts-file={record.parent}/runtime/gekko-pdf-policy/empty"
    if not args or args[0] != global_arg:
        return 64
    if args[1:] == ("info",):
        print('{"rootless":true}')
        return 0
    if args[1:] == ("rm", NAME):
        return 0
    if args[1:] == ARGS and event["stdin"] == base64.b64encode(HTML).decode("ascii"):
        return 0
    return 64


def ok(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"ok REQ-RPT-110 {message}")


def turn_tests(pdf, runtime, blocked):
    import fcntl
    from concurrent.futures import ThreadPoolExecutor

    lock = runtime / "gekko-pdf.lock"
    other = runtime.parent / "second-root"
    other.mkdir()

    def request():
        with pdf.turn():
            raise AssertionError("unexpected admission before CLI")

    # The loser must not even start the synthetic CLI. Bound the wait if LOCK_NB regresses.
    with ThreadPoolExecutor(max_workers=1) as pool:
        with pdf.turn() as (fd, created):
            info = lock.stat()
            ok(created and info.st_mode & 0o7777 == 0o600 and os.path.samestat(info, os.fstat(fd)),
               "turno nuevo privado en la base del UID")
            blocked(lambda: pool.submit(request).result(timeout=3), "otro hilo ocupado", (pdf.TurnBusy,))
            child = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "contend", str(runtime)],
                                   cwd=other, close_fds=False, timeout=5)
            ok(child.returncode == 0, "otro proceso y raíz sin descriptor heredado ni segundo turno")

    lock.write_bytes(b"contenido sintetico")
    try:
        with pdf.turn() as (_, created):
            if created:
                raise AssertionError("existing lock recreated")
            raise TimeoutError("synthetic")
    except TimeoutError as exc:
        if str(exc) != "synthetic":
            raise

    def failed_assembly():
        with pdf.turn():
            return 409

    stale = failed_assembly()
    with pdf.turn():
        ok(stale == 409 and os.path.samestat(info, lock.stat()) and lock.read_bytes() == b"contenido sintetico",
           "éxito, excepción y retorno de fallo liberan sin sustituir ni truncar")

    saved = runtime.with_name("saved")
    runtime.rename(saved)
    blocked(request, "directorio ausente", (FileNotFoundError,))
    runtime.symlink_to(saved, target_is_directory=True)
    blocked(request, "directorio enlazado", (OSError,))
    runtime.unlink()
    saved.rename(runtime)
    runtime.chmod(0o750)
    blocked(request, "directorio no privado", (PermissionError,))
    runtime.chmod(0o700)
    with patch.object(pdf.os, "geteuid", return_value=os.geteuid() + 1):
        blocked(request, "dueño ajeno del directorio", (PermissionError,))
    target = runtime.parent / "target"
    lock.rename(target)
    lock.symlink_to(target)
    blocked(request, "candado enlazado", (OSError,))
    lock.unlink()
    os.link(target, lock)
    blocked(request, "candado con enlace duro", (PermissionError,))
    lock.unlink()
    ok(os.path.samestat(info, target.stat()) and target.read_bytes() == b"contenido sintetico",
       "destino de enlaces intacto")
    target.rename(lock)
    lock.chmod(0o640)
    blocked(request, "candado no privado", (PermissionError,))
    lock.chmod(0o600)

    real_flock = fcntl.flock
    def switch_name(fd, flags):
        real_flock(fd, flags)
        lock.rename(target)
        lock.touch(mode=0o600)

    with patch.object(fcntl, "flock", switch_name):
        blocked(request, "nombre sustituido al tomar el turno", (PermissionError,))
    ok(lock.read_bytes() == b"" and target.read_bytes() == b"contenido sintetico",
       "un cambio de identidad no toca ninguno de los dos archivos")


def contend(runtime):
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / ".claude/tools"))
    from findings_web_pkg import pdf
    target = (runtime / "gekko-pdf.lock").stat()
    for fd in Path("/proc/self/fd").iterdir():
        if fd.exists() and os.path.samestat(fd.stat(), target):
            raise AssertionError("inherited lock")
    with patch.object(pdf, "runtime_dir", return_value=runtime):
        try:
            with pdf.turn():
                raise AssertionError("concurrent admission")
        except pdf.TurnBusy:
            return


def m6_tests(pdf, call, control, record, root, expected_env):
    image = {"Id": IMAGE_ID[7:], "Digest": "sha256:" + "b" * 64, "RepoTags": ["localhost/gekko-pdf:066"]}
    graph, run = root / "graph", root / "run"
    info = {"host": {"security": {"rootless": True, "seccompEnabled": True}, "cgroupVersion": "v2",
                     "cgroupManager": "systemd",
                     "cgroupControllers": ["pids", "cpu", "memory"]},
            "store": {"graphRoot": str(graph), "runRoot": str(run)}}
    info_args = ("info", "--format", "json")
    inspect_args = ("image", "inspect", IMAGE_ID)

    def response(args, body=None, rc=0):
        return {"args": args, "body": json.dumps(body), "rc": rc, "stderr": "synthetic stderr"}

    def preload(responses):
        record.write_bytes(b"")
        control.write_text(json.dumps({"responses": responses}), encoding="utf-8")

    def check():
        pdf.runtime_preflight(IMAGE_ID, image["Digest"], graph, run, deadline=time.monotonic() + 3)

    def events():
        return [json.loads(row) for row in record.read_bytes().splitlines()]

    preload([response(info_args, info), response(inspect_args, [image]),
             {"args": ARGS, "body": PDF_SHAPE.decode()}])
    check()
    # A mutable tag can move after inspect. The only permitted launch argument stays the ID.
    image["RepoTags"] = ["localhost/changed:latest"]
    ok(call(pdf.run_args(NAME, IMAGE_ID))[0] == 0 and events()[-1]["argv"][-1] == IMAGE_ID
       and all(event["env"] == expected_env for event in events()),
       "M6: storage, rootless cgroup v2, exact ID and digest with immutable argv")

    candidates = ([dict(image, Id="c" * 64)], [{"Id": IMAGE_ID}], [dict(image, Digest="sha256:" + "d" * 64)],
                  [], [image, image])
    for candidate in candidates:
        preload([response(info_args, info), response(inspect_args, candidate)])
        try:
            check()
        except pdf.Unavailable:
            ok(len(events()) == 2 and events()[-1]["argv"][1] == "image",
               "M6: rejected local identity or digest produces zero run")
        else:
            raise AssertionError("M6 accepted an unverified local image")
    preload([response(info_args, info), response(inspect_args, [], rc=125)])
    try:
        check()
    except pdf.ImageUnavailable:
        ok(len(events()) == 2, "M6: missing image distinguished after successful local info")
    else:
        raise AssertionError("M6 did not reject missing image")
    bad_controllers = [dict(info, host=dict(info["host"], cgroupControllers=value))
                       for value in (["cpu", "pids"], {"cpu": True, "memory": True, "pids": True}, ["cpu", "memory", 1])]
    no_controller_field = dict(info, host={key: value for key, value in info["host"].items()
                                           if key != "cgroupControllers"})
    wrong_path = {"host": info["host"], "store": dict(info["store"], graphRoot=str(root / "unexpected"))}
    for candidate in (None, {}, no_controller_field, *bad_controllers, wrong_path):
        preload([response(info_args, candidate, rc=int(candidate is None))])
        try:
            check()
        except pdf.Unavailable:
            ok(len(events()) == 1, "M6: bad runtime state or path prevents inspect and run")
        else:
            raise AssertionError("M6 accepted an invalid runtime")
    preload([])
    for error in (FileNotFoundError, PermissionError):
        with patch.object(pdf, "start_cli", side_effect=error):
            try:
                check()
            except pdf.Unavailable:
                ok(not events(), "M6: missing or forbidden executable produces zero calls")
            else:
                raise AssertionError("M6 accepted a forbidden local executable")


def m8_tests(pdf, control, record, runtime):
    import fcntl
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    lock = runtime / "gekko-pdf.lock"
    graph, run = runtime.parent / "graph", runtime.parent / "run"
    digest = "sha256:" + "b" * 64
    previous = b"P" + b"a" * 32 + b"\n"
    info = {"host": {"security": {"rootless": True, "seccompEnabled": True}, "cgroupVersion": "v2",
                     "cgroupManager": "systemd",
                     "cgroupControllers": ["pids", "cpu", "memory"]},
            "store": {"graphRoot": str(graph), "runRoot": str(run)}}
    image = {"Id": IMAGE_ID, "Digest": digest}
    lookups = [("info", "--format", "json"), ("image", "inspect", IMAGE_ID)]
    container = {"Names": [NAME], "Id": "e" * 64, "State": "created"}
    detail = {"Name": NAME, "Id": container["Id"], "Image": IMAGE_ID, "ImageDigest": digest,
              "State": {"Status": "created", "Running": False, "Paused": False, "Restarting": False, "Pid": 0}}
    inspect = ("container", "inspect", NAME)
    remove = ("rm", NAME)

    def response(args, value, rc=0):
        return {"args": args, "body": json.dumps(value), "rc": rc}

    def stage(extra=(), *, with_lookups=True):
        record.write_bytes(b"")
        setup = [response(lookups[0], info), response(lookups[1], [image])] if with_lookups else []
        control.write_text(json.dumps({"responses": [*setup, *extra]}))

    def observed():
        return [tuple(json.loads(line)["argv"][1:]) for line in record.read_text().splitlines()]

    def attend(fd, created):
        pdf.attest_turn(fd, created, IMAGE_ID, digest, graph, run, deadline=time.monotonic() + 4)

    def attempt(error=None, reaped=None):
        with pdf.turn() as (fd, created):
            try:
                if reaped is None:
                    attend(fd, created)
                else:
                    pdf.reconcile(fd, pdf.read_record(fd, created), IMAGE_ID, digest,
                                  deadline=time.monotonic() + 4, reaped_run=reaped)
            except (pdf.ManualRecovery, pdf.TurnBusy) as exc:
                if type(exc) is not error:
                    raise
            else:
                if error is not None:
                    raise AssertionError("M8 unexpectedly authorized")

    malformed = (b"", b"L" + b"0" * 31, previous + b"\n", previous.upper(), b"P" + b"0" * 32 + b"\n",
                 b"L" + b"a" * 32 + b"\n", b"X" + b"a" * 32 + b"\n")
    for value in malformed:
        lock.write_bytes(value)
        stage(with_lookups=False)
        attempt(pdf.ManualRecovery)
        ok(not observed() and lock.read_bytes() == value, "M8: marca inválida intacta y cero consultas")

    # Force the O_EXCL creator to pause before flock so the no-repair behavior is deterministic.
    real_flock = fcntl.flock
    for opener_releases_first in (True, False):
        lock.unlink()
        created_ready, release_creator = Event(), Event()
        stage(with_lookups=False)

        def creator_flock(fd, flags):
            created_ready.set()
            if not release_creator.wait(timeout=3):
                raise AssertionError("creator barrier timed out")
            return real_flock(fd, flags)

        def create_then_lock():
            with pdf.turn() as (fd, created):
                assert created
                return pdf.read_record(fd, created)

        def dispatch_flock(fd, flags):
            if not created_ready.is_set():
                return creator_flock(fd, flags)
            return real_flock(fd, flags)

        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(fcntl, "flock", dispatch_flock):
            creator = pool.submit(create_then_lock)
            try:
                assert created_ready.wait(timeout=3)
                with pdf.turn() as (fd, created):
                    assert not created
                    try:
                        attend(fd, created)
                    except pdf.ManualRecovery:
                        assert not observed() and lock.read_bytes() == b""
                    else:
                        raise AssertionError("the opener inferred a free record")
                    if not opener_releases_first:
                        release_creator.set()
                        try:
                            creator.result(timeout=3)
                        except pdf.TurnBusy:
                            pass
                        else:
                            raise AssertionError("the creator retried or ignored flock")
            finally:
                release_creator.set()
            if opener_releases_first:
                assert creator.result(timeout=3) is None and lock.read_bytes() == pdf.FREE_RECORD
            else:
                attempt(pdf.ManualRecovery)
                assert lock.read_bytes() == b""
        ok(not observed(), "M8: carrera O_EXCL/flock conserva la exclusión y falla cerrada")

    list_args = pdf.LIST_PDF
    list_one = response(list_args, [container])
    list_none = response(list_args, [])
    inspect_one = response(inspect, [detail])
    rm_one = response(remove, None)
    for initial, steps, error, label in (
        (pdf.FREE_RECORD, [list_none], None, "libre sin corrida previa"),
        (previous, [list_none], pdf.ManualRecovery, "caída antes de visibilidad: lista vacía ambigua"),
        (previous, [response(list_args, [container, container])], pdf.ManualRecovery, "varios candidatos"),
        (previous, [response(list_args, [dict(container, Names=["gekko-pdf-" + "b" * 32])])],
         pdf.ManualRecovery, "residual de nombre ajeno"),
        (pdf.FREE_RECORD, [list_one, inspect_one], pdf.ManualRecovery, "residual sin marca pendiente"),
        (previous, [list_one, response(inspect, [dict(detail, ImageDigest="sha256:" + "c" * 64)])],
         pdf.ManualRecovery, "residual de imagen ajena"),
        (previous, [list_one, response(inspect, [dict(detail, State=dict(detail["State"], Status="running", Running=True))])],
         pdf.TurnBusy, "confirmación activa antes de retirar"),
        (previous, [list_one, inspect_one], pdf.ManualRecovery, "creado y PID cero no acreditan arranque terminado"),
        (previous, [response(list_args, [dict(container, State="exited")]),
                    response(inspect, [dict(detail, State=dict(detail["State"], Status="exited"))])],
         pdf.ManualRecovery, "terminado sin CLI acreditada"),
    ):
        lock.write_bytes(initial)
        stage(steps)
        attempt(error)
        expected = [*lookups, *(tuple(step["args"]) for step in steps)]
        ok(observed() == expected and lock.read_bytes() == (initial if error else pdf.FREE_RECORD), "M8: " + label)

    # Capture the handle of the exact fake CLI and reap it before any automatic removal.
    stage([response(ARGS, None)], with_lookups=False)
    old_cli = pdf.start_cli(ARGS, deadline=time.monotonic() + 4)
    old_cli.communicate(timeout=4)
    assert old_cli.returncode == 0
    for steps, error, label in (
        ([list_one, inspect_one], pdf.ManualRecovery, "misma foto con CLI aún pendiente"),
        ([list_one, inspect_one, response(remove, None, rc=125)], pdf.ManualRecovery, "cambio a activo en rm sin fuerza"),
        ([list_one, inspect_one, rm_one, list_one], pdf.ManualRecovery, "residual sigue visible tras rm"),
        ([list_one, inspect_one, rm_one, list_none], None, "retirada exacta de creado con CLI recogida"),
        ([response(list_args, [dict(container, State="exited")]),
          response(inspect, [dict(detail, State=dict(detail["State"], Status="exited"))]),
          rm_one, list_none], None, "retirada exacta de terminado con CLI recogida"),
    ):
        lock.write_bytes(previous)
        stage(steps, with_lookups=False)
        if label == "misma foto con CLI aún pendiente":
            with patch.object(old_cli, "poll", return_value=None):
                attempt(error, reaped=old_cli)
        else:
            attempt(error, reaped=old_cli)
        ok(observed() == [tuple(step["args"]) for step in steps]
           and lock.read_bytes() == (previous if error else pdf.FREE_RECORD), "M8: " + label)

    with pdf.turn() as (fd, _):
        with patch.object(pdf.os, "fsync", wraps=os.fsync) as sync:
            pdf.write_record(fd, NAME)
            ok(lock.read_bytes() == previous and sync.call_args.args == (fd,), "M8: P escrita y sincronizada")
        with patch.object(pdf.os, "pwrite", return_value=33), patch.object(pdf.os, "fsync") as sync:
            try:
                pdf.write_record(fd, NAME)
            except OSError:
                ok(not sync.called, "M8: escritura corta falla antes de habilitar lanzamiento")
            else:
                raise AssertionError("M8 accepted a partial write")
        pwrite = os.pwrite

        def short_tail(descriptor, data, offset):
            return pwrite(descriptor, data[:-1] if offset == 1 else data, offset)

        with patch.object(pdf.os, "pwrite", side_effect=short_tail):
            try:
                pdf.write_record(fd, None)
            except OSError:
                pass
            else:
                raise AssertionError("M8 accepted a partial L update")
        assert lock.read_bytes() != pdf.FREE_RECORD
    stage(with_lookups=False)
    attempt(pdf.ManualRecovery)
    ok(not observed(), "M8: escritura corta real P→L deja la marca inválida y no autoriza consultas")


def m9_tests(pdf, control, record, runtime):
    lock = runtime / "gekko-pdf.lock"
    graph, run = runtime.parent / "graph", runtime.parent / "run"
    digest = "sha256:" + "b" * 64
    info = {"host": {"security": {"rootless": True, "seccompEnabled": True}, "cgroupVersion": "v2",
                     "cgroupManager": "systemd",
                     "cgroupControllers": ["pids", "cpu", "memory"]},
            "store": {"graphRoot": str(graph), "runRoot": str(run)}}
    image = {"Id": IMAGE_ID, "Digest": digest}
    pending = b"P" + b"a" * 32 + b"\n"
    pdf_bytes = PDF_SHAPE
    kill = ("kill", NAME)
    budget = pdf.RunBudget(checks=0.75, launch=0.35, transfer=0.55, cleanup=0.65, pdf_bytes=len(pdf_bytes))

    def query(args, data):
        return {"args": args, "body": json.dumps(data)}

    ready = [query(("info", "--format", "json"), info), query(("image", "inspect", IMAGE_ID), [image]),
             query(pdf.LIST_PDF, [])]
    absent = query(pdf.LIST_PDF, [])
    good_kill = {"args": kill}
    actual_start = pdf.start_cli

    def stage(responses):
        record.write_bytes(b"")
        control.write_text(json.dumps({"responses": responses}))

    def observed():
        return [tuple(json.loads(line)["argv"][1:]) for line in record.read_text().splitlines()]

    def run_turn(*, expected=None, output=None, config=budget, payload=HTML, stopping=None,
                 start=actual_start, reset=True):
        if reset:
            lock.write_bytes(pdf.FREE_RECORD)

        def audited_start(args, **kwargs):
            if args[0] == "run":
                assert lock.read_bytes() == pending
            return start(args, **kwargs)

        started = time.monotonic()
        with patch.object(pdf.secrets, "token_hex", return_value="a" * 32), \
             patch.object(pdf, "start_cli", side_effect=audited_start), pdf.turn() as (fd, created):
            try:
                result = pdf.run_pdf(fd, created, payload, IMAGE_ID, digest, graph, run,
                                     deadline=started + 2.6, budget=config, stopping=stopping)
            except (OSError, pdf.Unavailable, pdf.ManualRecovery, pdf.InvalidPDF,
                    pdf.LimitsFailed, pdf.RunTimedOut, pdf.Cancelled) as error:
                if type(error) is not expected:
                    raise
            else:
                assert expected is None and result == output
        assert time.monotonic() < started + 2.8
        with pdf.turn():
            pass

    case = {"args": ARGS, "body": pdf_bytes.decode(), "stderr": "private sentinel"}

    lock.unlink()

    def reject_stale_pin():
        with pdf.turn() as (_, created):
            assert created
            return 409

    stage([*ready, dict(case, stdin_sha256=hashlib.sha256(HTML).hexdigest()), absent])
    stale = reject_stale_pin()
    initial = lock.read_bytes()
    ok(stale == 409 and not observed(), "M9: primer pin vencido no consulta ni lanza")
    try:
        run_turn(output=pdf_bytes, reset=False)
    except pdf.ManualRecovery as error:
        raise AssertionError(f"fresh request blocked after stale pin: marker={initial!r}, calls={observed()!r}") from error
    ok(initial == pdf.FREE_RECORD and lock.read_bytes() == pdf.FREE_RECORD
       and observed() == [("info", "--format", "json"), ("image", "inspect", IMAGE_ID), pdf.LIST_PDF, ARGS, pdf.LIST_PDF],
       "M9: primer pin vencido deja L; solicitud fresca completa una ejecución sintética")

    large_input = HTML * 7000
    large_output = b"%PDF-" + b"z" * 220000 + b"%%EOF\r\n"
    large_budget = pdf.RunBudget(0.75, 0.35, 0.75, 0.65, len(large_output))
    stage([*ready, dict(case, body=large_output.decode(), stdin_sha256=hashlib.sha256(large_input).hexdigest()), absent])
    run_turn(output=large_output, config=large_budget, payload=large_input)
    ok(lock.read_bytes() == pdf.FREE_RECORD and observed()[-1] == pdf.LIST_PDF,
       "M9: escribe y drena más de una tubería simultáneamente y admite el tope exacto")

    for result, fault, label in (
        (pdf.InvalidPDF, {"body": "%PDF-1.7\n"}, "PDF truncado"),
        (pdf.InvalidPDF, {"body": "%PDF-\n%%EOF\n\n"}, "fin adicional"),
        (pdf.InvalidPDF, {"rc": 125}, "error propio de CLI"),
        (pdf.InvalidPDF, {"cli_signal": signal.SIGTERM}, "señal de la CLI distinta de señal del motor"),
        (pdf.LimitsFailed, {"rc": 78}, "78 prevalece sobre PDF parcial"),
        (pdf.RunTimedOut, {"rc": 139}, "señal de motor reservada"),
    ):
        stage([*ready, dict(case, **fault), absent])
        run_turn(expected=result)
        ok(lock.read_bytes() == pdf.FREE_RECORD and kill not in observed(), "M9: " + label)

    stage([*ready, case, absent])
    run_turn(expected=pdf.InvalidPDF, payload=large_input)
    ok(lock.read_bytes() == pdf.FREE_RECORD, "M9: rc 0 con stdin incompleto no entrega PDF")

    for result, fault, label in (
        (pdf.InvalidPDF, {"body": pdf_bytes.decode() + "x"}, "un byte de más"),
        (pdf.RunTimedOut, {"body": "", "stall": 5}, "motor no lee stdin"),
        (pdf.RunTimedOut, {"stall": 5}, "salida completa pero CLI sin fin"),
    ):
        stage([*ready, dict(case, **fault), good_kill, absent])
        run_turn(expected=result, payload=large_input if label == "motor no lee stdin" else HTML)
        ok(observed()[-2:] == [kill, pdf.LIST_PDF] and lock.read_bytes() == pdf.FREE_RECORD, "M9: " + label)

    stage([dict(ready[0], stall=5)])
    run_turn(expected=pdf.Unavailable)
    ok(observed() == [("info", "--format", "json")] and lock.read_bytes() == pdf.FREE_RECORD,
       "M9: consulta colgada limitada sin run")

    stage([*ready, dict(case, body="", stall=5), dict(good_kill, stall=5)])
    run_turn(expected=pdf.RunTimedOut, payload=large_input)
    ok(observed()[-1] == kill and lock.read_bytes() == pending, "M9: matar colgado conserva P y libera el turno")

    stage(ready)
    run_turn(expected=pdf.ManualRecovery, reset=False)
    ok(observed() == [("info", "--format", "json"), ("image", "inspect", IMAGE_ID), pdf.LIST_PDF]
       and lock.read_bytes() == pending, "M9: segundo turno con P y lista vacía no inicia ejecución")

    stage(ready)
    run_turn(expected=pdf.Cancelled, stopping=lambda: lock.read_bytes() == pending)
    ok(ARGS not in observed() and lock.read_bytes() == pdf.FREE_RECORD,
       "M9: parada tras armar P y antes de Popen cancela sin run y devuelve L")

    stage([*ready, dict(case, body="", stall=5), good_kill, absent])
    run_turn(expected=pdf.Cancelled, stopping=lambda: ARGS in observed())
    ok(observed()[-2:] == [kill, pdf.LIST_PDF] and lock.read_bytes() == pdf.FREE_RECORD,
       "M9: parada durante transferencia conserva causa y limpia por nombre exacto")

    stage([*ready, dict(case, body="", stall=5), good_kill])
    stop = pdf.stop_cli

    def report_uncollected(proc, deadline):
        stop(proc, deadline)
        return False

    with patch.object(pdf, "stop_cli", side_effect=report_uncollected):
        run_turn(expected=pdf.RunTimedOut)
    ok(observed()[-1] == kill and lock.read_bytes() == pending, "M9: CLI no recogida nunca habilita L")

    stage(ready)
    def bad_start(args, **kwargs):
        if args[0] == "run":
            raise FileNotFoundError
        return actual_start(args, **kwargs)

    run_turn(expected=pdf.Unavailable, start=bad_start)
    ok(ARGS not in observed() and lock.read_bytes() == pdf.FREE_RECORD, "M9: fallo acreditado antes de lanzar devuelve L")
    # The real start_cli scope must carry its original handle if verification cleanup fails after Popen.
    spawned = []
    injected = False
    actual_verified = pdf.verified_podman
    actual_popen = pdf.subprocess.Popen

    @contextmanager
    def verified_exit_failure(deadline):
        with actual_verified(deadline) as binary:
            yield binary
        nonlocal injected
        if injected:
            injected = False
            raise OSError("synthetic close after spawn")

    def record_spawn(argv, **options):
        proc = actual_popen(argv, **options)
        nonlocal injected
        if argv[2] == "run":
            spawned.append(proc)
            assert proc.stdout.peek(1)  # The fixture records the run before making stdout ready.
            injected = True
        return proc

    stage([*ready, dict(case, body="ready", stall=5), dict(good_kill, rc=125)])
    with (patch.object(pdf, "verified_podman", verified_exit_failure),
          patch.object(pdf.subprocess, "Popen", side_effect=record_spawn)):
        run_turn(expected=pdf.Unavailable)
    (started_cli,) = spawned
    ok(observed()[-2:] == [ARGS, kill] and started_cli.poll() is not None and lock.read_bytes() == pending,
       "M9: fallo después de Popen recoge la CLI y conserva P sin prueba de cierre")
    stage(ready)
    run_turn(expected=pdf.ManualRecovery, reset=False)
    ok(observed()[-1] == pdf.LIST_PDF and ARGS not in observed() and lock.read_bytes() == pending,
       "M9: segundo turno sigue bloqueado tras fallo local posterior a Popen")

    stage(ready)
    with patch.object(pdf.os, "fsync", side_effect=OSError):
        run_turn(expected=OSError)
    ok(ARGS not in observed() and lock.read_bytes() == pending, "M9: fallo al sincronizar P no inicia run")

    other_args = pdf.run_args("gekko-pdf-" + "b" * 32, IMAGE_ID)
    for prior_args, correct in ((other_args, False), (ARGS, True)):
        stage([{"args": prior_args}])
        with actual_start(prior_args, deadline=time.monotonic() + 3) as prior:
            prior.communicate(timeout=3)
            assert prior.returncode == 0
        lock.write_bytes(pending)
        stage([absent])
        with pdf.turn() as (fd, _):
            try:
                pdf.reconcile(fd, NAME, IMAGE_ID, digest, deadline=time.monotonic() + 3, reaped_run=prior)
            except pdf.ManualRecovery:
                assert not correct
            else:
                assert correct
        ok(observed() == [pdf.LIST_PDF] and lock.read_bytes() == (pdf.FREE_RECORD if correct else pending),
           "M9: CLI recogida del mismo nombre acredita ausencia" if correct else
           "M9: CLI recogida de otro nombre conserva P sin rm ni run")


def engine_tests():
    import runpy
    import unittest

    for filename, cases in (
        ("pdf-resources-test.py", ("Resources",)),
        ("pdf-adapter-test.py", ("Adapter",)),
        ("pdf-mounts-test.py", ("Montajes", "Empaquetado")),
    ):
        with patch.object(sys, "path", sys.path.copy()):
            module = runpy.run_path(str(ROOT / "tools" / filename))
            for case in cases:
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(module[case])
                if not suite.countTestCases():
                    raise AssertionError(f"empty suite: {filename}")
                for test in suite:
                    result = test.run()
                    if result.errors or result.failures:
                        raise AssertionError((result.errors or result.failures)[0][1])
                    ok(result.wasSuccessful() and not result.skipped, test.id().removeprefix("<run_path>."))


def selftest():
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / ".claude/tools"))
    from findings_web_pkg import pdf

    config = ROOT / "toolbox/pdf/config"
    with tempfile.TemporaryDirectory(prefix="gekko-pdf-fake-") as work:
        root = Path(work)
        control, record, fake = (root / name for name in ("control", "calls.jsonl", "podman"))
        control.write_text("ok", encoding="ascii")
        # The replacement exists only in this temporary directory.
        fake.write_text(
            f"#!{sys.executable} -I\nimport runpy, sys\n"
            f"sys.argv[1:1] = {['fake', str(control), str(record)]!r}\n"
            f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__main__')\n",
            encoding="utf-8",
        )
        fake.chmod(0o700)
        uid = os.geteuid()
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        fips = root / "fips"
        fips.write_bytes(b"0\n")
        policy = runtime / "gekko-pdf-policy" / "empty"
        binary = fake.read_bytes()
        fixed_sha = hashlib.sha256(binary).hexdigest()
        expected_env = {
            "PATH": "/usr/bin:/bin", "HOME": work, "XDG_RUNTIME_DIR": str(runtime),
            "CONTAINERS_CONF": str(config / "containers.conf"), "LC_ALL": "C", "XDG_CONFIG_HOME": str(config),
        }
        prefix = f"--default-mounts-file={policy}"
        with ExitStack() as stack:
            stack.enter_context(patch.object(pdf, "PODMAN", str(fake)))
            stack.enter_context(patch.object(pdf, "PODMAN_OWNER", uid))
            stack.enter_context(patch.object(pdf, "PODMAN_SHA256", fixed_sha))
            stack.enter_context(patch.object(pdf, "kali_amd64", return_value=False))
            stack.enter_context(patch.object(pdf, "FIPS_PATH", str(fips)))
            stack.enter_context(patch.object(pdf, "runtime_dir", return_value=runtime))
            account = type("Account", (), {"pw_dir": work})
            stack.enter_context(patch.object(pdf.pwd, "getpwuid", return_value=account))
            with patch.dict(os.environ, {"CONTAINER_HOST": "synthetic", "DOCKER_HOST": "synthetic",
                                         "HTTPS_PROXY": "synthetic", "CONTAINERS_CONF_OVERRIDE": "synthetic"}, clear=True):
                ok(pdf.cli_env(uid, work) == expected_env, "entorno exacto aun con variables heredadas hostiles")

            def call(args, *, timeout=4, html=HTML):
                run = args[0] == "run"
                deadline = time.monotonic() + timeout
                process = pdf.start_cli(args, deadline=deadline,
                                        stdin=subprocess.PIPE if run else subprocess.DEVNULL)
                try:
                    output, _ = process.communicate(html if run else None, timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raise
                return process.returncode, output

            def blocked(action, label, errors=(OSError, ValueError, TimeoutError)):
                before = record.read_bytes() if record.exists() else b""
                try:
                    action()
                except errors:
                    after = record.read_bytes() if record.exists() else b""
                    ok(before == after, label + ": cero llamadas a la CLI")
                else:
                    raise AssertionError(f"preflight accepted: {label}")

            def query():
                return call(("info",))

            turn_tests(pdf, runtime, blocked)
            runtime.chmod(0o755)
            blocked(pdf.provision_policy, "base runtime de permisos abiertos")
            assert not policy.parent.exists()
            runtime.chmod(0o700)
            pdf.provision_policy()
            ok(policy.stat().st_mode & 0o777 == 0o600 and policy.parent.stat().st_mode & 0o777 == 0o700
               and policy.read_bytes() == b"", "provisión exclusiva de política y modos privados")
            identity = policy.stat().st_ino
            pdf.provision_policy()
            ok(policy.stat().st_ino == identity, "provisión repetida conserva la política existente")

            with patch.object(pdf, "CONFIG_HOME", runtime):
                (runtime / "containers.conf").write_text("[engine]\nremote = true\n")
                blocked(query, "M6: configuración del módulo alterada")
            args = pdf.run_args(NAME, IMAGE_ID)
            ok(args == ARGS, "argv de ejecución ordenado, máscara, límites e ID completo")
            invalid_names = ("gekko-pdf-" + "0" * 32, NAME + "\n", NAME[:-1] + "B", "--privileged")
            for name in invalid_names:
                blocked(lambda: pdf.run_args(name, IMAGE_ID), "nombre inválido")
            blocked(lambda: pdf.run_args(NAME, "localhost/gekko-pdf:066"), "etiqueta de imagen en argv")

            with patch.dict(os.environ, {"HTTPS_PROXY": "synthetic", "CONTAINER_HOST": "synthetic"}, clear=True):
                info = query()
                run = call(args)
                remove = call(("rm", NAME))
            events = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
            expected_events = [
                {"argv": [prefix, "info"], "env": expected_env, "stdin": ""},
                {"argv": [prefix, *ARGS], "env": expected_env, "stdin": base64.b64encode(HTML).decode("ascii")},
                {"argv": [prefix, "rm", NAME], "env": expected_env, "stdin": ""},
            ]
            ok(info[0] == run[0] == remove[0] == 0 and events == expected_events,
               "prefijo global en consulta, ejecución y retirada, y HTML sólo en stdin")

            pending = runtime / "gekko-pdf.lock"
            pending.write_bytes(b"P" + b"a" * 32 + b"\n")
            with patch.object(pdf, "kali_amd64", return_value=True):
                blocked(query, "Kali rechaza el binario de Fedora incluso con FIPS desactivado")
            for value in (b"1\n", b"0", b"0\n\n", b""):
                fips.write_bytes(value)
                blocked(query, "FIPS activo o malformado con marca pendiente")
            fips.unlink()
            blocked(query, "FIPS ausente")
            kernel = root / "kernel"
            kernel.mkdir()
            version = "7.2.15+kali-amd64"
            folder = kernel / version
            folder.mkdir()
            config_file = folder / "config"
            disabled = b"CONFIG_CRYPTO=y\n# CONFIG_CRYPTO_DRBG is not set\n"
            config_file.write_bytes(disabled)
            cmdline = root / "cmdline"
            cmdline.write_bytes(b"quiet\n")
            indicator = root / "system-fips"
            with (patch.multiple(pdf, PODMAN_SHA256="0" * 64, KALI_PODMAN_SHA256=fixed_sha,
                                 MODULES=kernel, CMDLINE=cmdline, SYSTEM_FIPS=indicator),
                  patch.object(pdf, "kali_amd64", return_value=True) as kali,
                  patch.object(os, "uname", return_value=type("Kernel", (), {"release": version}))):
                ok(query()[0] == 0, "Kali verificado sin sysctl y con soporte FIPS descartado")
                kali.return_value = False
                blocked(query, "binario de Kali en otra plataforma")
                kali.return_value = True
                for raw in (b"", b"CONFIG_CRYPTO=y\n", disabled + b"CONFIG_CRYPTO_FIPS=y\n",
                            disabled + b"CONFIG_CRYPTO_DRBG=y\n"):
                    config_file.write_bytes(raw)
                    blocked(query, "Kali sin prueba de kernel sin FIPS")
                config_file.write_bytes(disabled)
                config_file.chmod(0o666)
                blocked(query, "configuración del kernel escribible por terceros")
                config_file.chmod(0o644)
                indicator.touch()
                blocked(query, "Kali con marca de FIPS")
                indicator.unlink()
                cmdline.write_bytes(b"quiet fips=1")
                blocked(query, "Kali arrancado con petición FIPS")
                cmdline.write_bytes(b"quiet")
                fips.write_bytes(b"1\n")
                blocked(query, "Kali con sysctl activo")
                fips.unlink()
            with patch("builtins.open", side_effect=PermissionError):
                blocked(query, "FIPS ilegible")
            fips.write_bytes(b"0\n")
            ok(pending.read_bytes() == b"P" + b"a" * 32 + b"\n", "preflight conserva la marca pendiente")

            policy.write_bytes(b"synthetic")
            blocked(query, "política no vacía")
            blocked(pdf.provision_policy, "provisión rechaza política inválida")
            ok(policy.read_bytes() == b"synthetic", "provisión conserva política inválida para revisión")
            policy.write_bytes(b"")
            policy.chmod(0o644)
            blocked(query, "política con permisos abiertos")
            policy.chmod(0o600)
            hard = root / "hard"
            hard.hardlink_to(policy)
            blocked(query, "política con enlace duro")
            hard.unlink()
            policy.unlink()
            blocked(query, "política desaparecida en servicio")
            ok(not policy.exists(), "un fallo en servicio no reprovisiona la política")
            policy.symlink_to(fips)
            blocked(query, "política enlazada")
            policy.unlink()
            os.mkfifo(policy, 0o600)
            blocked(query, "política no regular")
            policy.unlink()
            policy.parent.rmdir()
            policy.parent.symlink_to(root, target_is_directory=True)
            blocked(query, "directorio de política enlazado")
            policy.parent.unlink()
            pdf.provision_policy()
            policy.parent.chmod(0o755)
            blocked(query, "directorio de política de permisos abiertos")
            policy.parent.chmod(0o700)
            with patch.object(pdf.os, "geteuid", return_value=uid + 1):
                blocked(query, "base runtime de otro dueño")

            fake.write_bytes(binary + b"\n# mismo falso, otros bytes\n")
            blocked(query, "binario de SHA distinto")
            fake.write_bytes(binary)
            fake.chmod(0o722)
            blocked(query, "binario escribible por otros")
            fake.chmod(0o700)
            with patch.object(pdf, "PODMAN_OWNER", uid + 1):
                blocked(query, "binario de otro dueño")
            fake.rename(root / "original")
            blocked(query, "binario ausente")
            fake.symlink_to(root / "original")
            blocked(query, "binario enlazado")
            fake.unlink()
            os.mkfifo(fake, 0o700)
            blocked(query, "binario no regular")
            fake.unlink()
            (root / "original").rename(fake)
            blocked(lambda: pdf.start_cli(("info",), deadline=time.monotonic()), "plazo vencido")

            actual_popen = subprocess.Popen
            replacement = root / "replacement"
            replacement.write_bytes(b"#!/bin/sh\nexit 99\n")
            replacement.chmod(0o700)

            def exchange(argv, **kwargs):
                fd, = kwargs["pass_fds"]
                ino = os.fstat(fd).st_ino
                assert kwargs["executable"] == f"/proc/self/fd/{fd}" and not kwargs["shell"]
                assert kwargs["cwd"] == "/" and argv[0] == str(fake)
                os.replace(replacement, fake)
                assert fake.stat().st_ino != ino
                return actual_popen(argv, **kwargs)

            with patch.object(pdf.subprocess, "Popen", side_effect=exchange):
                ok(query()[0] == 0, "la ejecución usa el descriptor verificado incluso tras sustituir el nombre")
            blocked(query, "la siguiente consulta rechaza la sustitución")
            fake.write_bytes(binary)

            for flag in ("-t", "-v", "--mount", "--device", "--privileged", "-p", "-e", "--env-file",
                         "--cap-add", "--remote", "--connection", "--url"):
                ok(call(args[:-1] + (flag, args[-1]))[0] == 64, f"rechazo del doble de la bandera {flag}")
            network = args.index("--network") + 1
            ok(call(args[:network] + ("bridge",) + args[network + 1:])[0] == 64,
               "rechazo de una red distinta de none")
            ok(call(args, html=b"incompatible")[0] == 64, "el doble rechaza HTML incompatible")
            before = record.read_bytes().count(b"\n")
            control.write_text("error", encoding="ascii")
            ok(call(args) == (78, b"") and record.read_bytes().count(b"\n") == before + 1,
               "error de la CLI: una ejecución, sin reintento ni salida parcial")
            control.write_text("blocked", encoding="ascii")
            try:
                call(args, timeout=0.5)
            except subprocess.TimeoutExpired:
                ok(True, "el doble permite detectar un bloqueo sin esperar su salida")
            else:
                raise AssertionError("the synthetic block was missed")
            m6_tests(pdf, call, control, record, root, expected_env)
            m8_tests(pdf, control, record, runtime)
            m9_tests(pdf, control, record, runtime)
    engine_tests()


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        selftest()
    elif len(sys.argv) == 3 and sys.argv[1] == "contend":
        contend(Path(sys.argv[2]))
    elif len(sys.argv) >= 4 and sys.argv[1] == "fake":
        raise SystemExit(fake_cli(Path(sys.argv[2]), Path(sys.argv[3])))
    else:
        raise SystemExit(64)
