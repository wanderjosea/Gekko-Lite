# Selftest cases of findings.py: `findings.py selftest` runs them.
#
# Not an importable module. findings.py executes this file inside its own namespace (load_selftest), because the
# cases rebind that module's globals and read its source. Every name here resolves in findings.py.
# A comment, not a docstring: a docstring here would replace that module's __doc__.
from unittest import mock
from findings_pkg import contract
from findings_pkg.branding import contrast_ratio
from findings_fixtures import SELFTEST_TEMPLATE, SELFTEST_MARCA, selftest_png, selftest_jpeg, _selftest_png_chunk, _selftest_jpeg_segment


def ok(req: str, cond: bool, desc: str) -> None:
    if not cond:
        raise AssertionError(desc)
    print(f"ok {req} {desc}")


def selftest_library_ledger(tmp: Path) -> None:
    """065a A4. Compare the CLI surface and the strict web path on synthetic ledgers."""
    import ast, io, subprocess, types
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    work = tmp / "a4"
    work.mkdir()
    ledger = work / "findings.jsonl"
    cli = [sys.executable, str(Path(__file__).resolve()), "add", "--ledger", str(ledger),
           "--title", "fixture", "--target", "local"]
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    for args, message in [
        (["--severity", "critical", "--cvss-vector", vector], ""),
        (["--severity", "low", "--cvss-vector", vector],
         "la banda del vector es critical y la severidad del hallazgo es low: escribe una justificación (cvss_justification)"),
        (["--severity", "low", "--cvss-vector", vector, "--cvss-justification", "local"], ""),
        (["--severity", "low", "--cvss", "11"], "invalid cvss '11': expected a number from 0.0 to 10.0"),
        (["--severity", "low", "--cvss", "3", "--cvss-vector", vector],
         f"invalid cvss '3': the vector {vector} scores 9.8"),
        (["--severity", "low", "--status", "confirmed"],
         "refusing to add a finding as confirmed: add it as a hypothesis and use "
         "\x60set\x60 (which demands --corroboration / --blocker / --retest / --refutation)"),
    ]:
        before = ledger.read_bytes() if ledger.exists() else b""
        run = subprocess.run(cli + args, capture_output=True, text=True)
        ok("REQ-LED-003", (run.returncode, run.stderr) == ((1, message + "\n") if message else (0, ""))
           and (ledger.read_bytes() == before if message else ledger.read_bytes().startswith(before) and bool(run.stdout)),
           f"add CLI status and stderr preserved {args!r}")

    ledger.write_bytes(b"")
    args = types.SimpleNamespace(ledger=str(ledger), title="t", severity="low", status="hypothesis", target="local",
                                 command="", artifact="", output="", repro=[], kb=[], summary="ñ")
    with mock.patch.object(_ledger, "_now", return_value="fixed"), contextlib.redirect_stdout(io.StringIO()):
        cmd_add(args)
    expected = ('{"id": "F-0001", "title": "t", "severity": "low", "status": "hypothesis", "target": "local", '
                '"evidence": {"command": "", "artifact": "", "output": ""}, "repro": [], "kb": [], '
                '"summary": "ñ", "created": "fixed", "updated": "fixed", "schema_version": 1}\n')
    ok("REQ-LED-003", ledger.read_bytes() == expected.encode(), "add preserves CLI row bytes including absent quote")

    data = dict(title="web", severity="low", target="local", artifact="proof", quote="dos  bytes")
    (work / "proof").write_bytes(b"prefix dos  bytes\nsuffix")
    def rejected(fields, kind):
        try:
            _ledger.add_row(ledger, fields, web=True)
        except Refusal as error:
            return error.kind == kind and str(work) not in str(error) and "CANARY" not in str(error)
        return False

    ledger.unlink()
    ok("REQ-LED-003", rejected(data, "missing") and not ledger.exists(), "web cannot create a missing ledger")
    ledger.write_bytes(b"CANARY\n")
    ok("REQ-LED-003", rejected(data, "corrupt") and ledger.read_bytes() == b"CANARY\n", "web refuses corrupt ledger")
    ledger.unlink()
    ledger.symlink_to(work / "proof")
    ok("REQ-LED-003", rejected(data, "not_regular") and ledger.is_symlink(), "web refuses linked ledger")
    ledger.unlink()
    os.mkfifo(ledger)
    ok("REQ-LED-003", rejected(data, "not_regular") and ledger.is_fifo(), "web refuses FIFO ledger")
    ledger.unlink()
    ledger.write_bytes(b"{}\n")
    with mock.patch.object(io_safe, "LEDGER_MAX_BYTES", 2):
        ok("REQ-LED-003", rejected(data, "too_large") and ledger.read_bytes() == b"{}\n", "web enforces ledger cap")
    ledger.write_bytes(b"")
    (work / "link").symlink_to(work / "proof")
    os.mkfifo(work / "pipe")
    for name in ("", "absent", "link", "pipe", ".", "../proof", str(work / "proof"), "proof\n"):
        ok("REQ-LED-012", rejected(dict(data, artifact=name), "artifact_unreadable") and not ledger.read_bytes(),
           f"web refuses invalid artifact {name!r}")
    with mock.patch.object(io_safe, "LEDGER_MAX_BYTES", 4):
        ok("REQ-LED-012", rejected(data, "artifact_unreadable") and not ledger.read_bytes(), "web enforces artifact cap")
    for field in ("title", "target"):
        for value in ("", "x\n", "x\u202e", "x" * 201):
            ok("REQ-LED-003", rejected(dict(data, **{field: value}), "invalid") and not ledger.read_bytes(),
               f"invalid web {field} {value[:3]!r} refused")
    for quote in ("", " ", "dos bytes", "dos  bytes\nsuffix", "dos  bytes\r", "absent"):
        ok("REQ-LED-012", rejected(dict(data, quote=quote), "quote_not_found") and not ledger.read_bytes(),
           f"web requires a single literal quote {quote!r}")
    (work / "scope.txt").write_text(data["quote"])
    os.link(work / "scope.txt", work / "alias")
    ok("REQ-LED-016", rejected(dict(data, artifact="alias"), "artifact_control") and not ledger.read_bytes(),
       "web refuses control file identity through a hard link")
    ok("REQ-LED-003", rejected(dict(data, status="confirmed"), "invalid") and not ledger.read_bytes(),
       "web cannot pass status to add")
    ok("REQ-LED-003", rejected(dict(data, cvss_vector=vector), "needs_justification") and not ledger.read_bytes(),
       "web applies the same CVSS band check")
    fid = _ledger.add_row(ledger, dict(data, cvss_vector=vector, cvss_justification="local", references=["ref"]), web=True)
    row, = _load(ledger)
    ok("REQ-LED-012", row["id"] == fid and row["status"] == "hypothesis" and row["cvss"] == 9.8
       and row["references"] == ["ref"] and row["evidence"] == dict(command="", artifact="proof", output="", quote=data["quote"]),
       "web stores exact local evidence without prematurely confirming it")

    ledger.write_bytes(b"")
    barrier = Barrier(20)
    def concurrent_add(i):
        barrier.wait(timeout=15)
        if i % 2:
            return subprocess.check_output(cli + ["--severity", "low"], text=True, timeout=30).strip()
        return _ledger.add_row(ledger, data, web=True)
    with ThreadPoolExecutor(max_workers=20) as pool:
        ids = list(pool.map(concurrent_add, range(20)))
    rows = _load(ledger)
    ok("REQ-LED-005", len(rows) == len(set(ids)) == 20 and {r["id"] for r in rows} == set(ids)
       and sum(r["title"] == "web" for r in rows) == 10, "20 mixed CLI and web adds share one ledger lock")

    tools = Path(__file__).resolve().parent
    # AC4 pins the exact caller and web flag for each ledger add.
    expected = {("findings_pkg/ledger.py", "cmd_add", False),
                ("findings_web_pkg/library_views.py", "post_hypothesis", True)}
    callers = []
    for path in [tools / "findings.py", tools / "findings_web.py", *tools.glob("findings*_pkg/*.py")]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in parents:
            if not isinstance(node, ast.Call) or getattr(node.func, "id", getattr(node.func, "attr", None)) != "add_row":
                continue
            fn = parents[node]
            while fn in parents and not isinstance(fn, ast.FunctionDef):
                fn = parents[fn]
            web = next((kw.value for kw in node.keywords if kw.arg == "web"), None)
            flag = web.value if isinstance(web, ast.Constant) and type(web.value) is bool else None
            callers.append((str(path.relative_to(tools)), getattr(fn, "name", None), flag))
    ok("REQ-LED-003", set(callers) == expected and len(callers) == len(expected),
       "add_row exactly once from cmd_add(web=False) and post_hypothesis(web=True)")


def selftest_finding_contract(tmp: Path) -> None:
    import subprocess
    versioned = {
        "schema_version": 1, "id": "F-1", "status": "triaged", "severity": "low", "title": "registro",
        "target": "fixture", "evidence": {"command": "", "artifact": None, "output": ""},
        "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z", "kb": [], "repro": [],
    }
    legacy = {k: v for k, v in versioned.items() if k != "schema_version"}
    source = tmp / "contract.jsonl"
    extension = contract.loads_exact('{"items":[9007199254740992.0,9007199254740993.0,true,1,null]}')
    _save(source, [{**legacy, "ext": extension}, {**versioned, "id": "F-2", "ext": extension}])
    set_row(source, "F-2", status="hypothesis")
    rows = _load(source)
    numbers = extension["items"]
    ok("REQ-LED-026", contract.equivalent(rows[0]["ext"], extension)
       and contract.equivalent(rows[1]["ext"], extension) and "schema_version" not in rows[0]
       and rows[1]["schema_version"] == 1 and rows[1]["status"] == "hypothesis"
       and not contract.equivalent(numbers[0], numbers[1]) and not contract.equivalent(numbers[2], numbers[3])
       and contract.canonical(contract.loads_exact("1e0")) == contract.canonical(1)
       and contract.canonical(contract.loads_exact("0.12345678901234567890123456789")) !=
       contract.canonical(contract.loads_exact("0.12345678901234567890123456790")),
       "compatible rows keep version and exact nested JSON values through an edit")
    for before, after, expected in (
        ('{}', '{"x":null}', False), ('{"x":null}', '{"x":""}', False),
        ('{"a":1,"b":[false]}', '{"b":[false],"a":1e0}', True),
        ('[1,2]', '[2,1]', False), ('false', '0', False), ('1.0', '1e0', True),
    ):
        left, right = contract.loads_exact(before), contract.loads_exact(after)
        ok("REQ-LED-026", contract.equivalent(left, right) is expected
           and (contract.canonical(left) == contract.canonical(right)) is expected,
           f"JSON equivalence distinguishes absence and types and respects list order: {before} / {after}")

    sensitive = "PRIVATE-CONTRACT-CANARY"
    for declaration in ('"schema_version":2', '"schema_version":null', '"schema_version":true',
                        '"schema_version":false', '"schema_version":1.0', '"schema_version":"1"',
                        '"schema_version":1,"schema_version":1', '"schema_version":1,"schema_version":2',
                        '"schema_version":2,"schema_version":1'):
        incompatible = '{' + declaration + ',"status":"confirmed","title":"' + sensitive + '"}'
        source.write_text(contract.dumps_exact(legacy) + "\n" + incompatible + "\n", encoding="utf-8")
        before = source.read_bytes()
        listed = subprocess.run([sys.executable, __file__, "list", "--ledger", str(source)],
                                capture_output=True, text=True)
        counts = subprocess.check_output([sys.executable, __file__, "counts", "--ledger", str(source)], text=True)
        refusal = _refusal(lambda: set_row(source, "F-1", status="hypothesis"))
        ok("REQ-LED-026", listed.returncode == 1 and "registro" in listed.stdout and "vista parcial" in listed.stderr
           and sensitive not in listed.stdout + listed.stderr + str(refusal) + counts and "line 2" in str(refusal)
           and json.loads(counts)["state"] == "partial" and json.loads(counts)["counts"]["confirmed"] == 0
           and source.read_bytes() == before, f"incompatible version blocks mutation: {declaration}")



def selftest_history_seal() -> None:
    from findings_pkg import history

    original = {"id": "F-0001", "title": "private-canary", "x-private-key": [None]}
    changed = {**original, "title": "new-canary", "x-private-key": [True], "updated": "later"}
    key = bytes.fromhex("31" * 32)
    attributes = {"installation": "fixture", "workspace": "alpha", "revision": 2, "head": 1}
    initial = history.seal(key, row=original, **attributes)
    ok("REQ-LED-027", history.changes(original, changed) == ["extensiones", "title"]
       and history.changes(original, {**original, "updated": "later"}) == []
       and all(history.seal(key, row=original, **{**attributes, name: value}) != initial
               for name, value in {"installation": "other", "workspace": "beta", "revision": 3, "head": 2}.items())
       and history.seal(key, row=changed, **attributes) != initial,
       "history labels omit values and extension names; seal binds row, revision and storage scope")




def selftest_history_continuity() -> None:
    from unittest import mock
    from findings_pkg import postgres

    repo = postgres.Store(postgres.Config("/tmp", "fixture", "fixture"), install_id="fixture", history_key=b"x" * 32)

    def event(seq, before, revision, operation, old=None, new="hypothesis", generation=1, channel="cli",
              author_kind=None, session_id=None, session_name=None):
        return (seq, None, channel, operation, '["status"]', old, new, generation, before, revision,
                author_kind, session_id, session_name)

    examples = (
        ("creation", [event(1, None, 3, "add")], 3, True),
        ("library creation", [event(1, None, 3, "library", channel="web")], 3, True),
        ("imported V1 remains legacy", [event(1, 1, 5, "edit", "hypothesis")], 5, True),
        ("revision gaps belong to a workspace", [event(1, None, 3, "add"), event(2, 3, 8, "edit", "hypothesis")], 8, True),
        ("empty imported history", [], 1, True),
        ("first event goes backwards", [event(1, 9, 2, "edit")], 2, False),
        ("first revision is not the import baseline", [event(1, 3, 5, "edit")], 5, False),
        ("creation with a predecessor", [event(1, 1, 2, "add")], 2, False),
        ("creation with an old status", [event(1, None, 2, "add", "hypothesis")], 2, False),
        ("library creation via CLI", [event(1, None, 2, "library")], 2, False),
        ("edit claims to be a creation", [event(1, None, 2, "edit")], 2, False),
        ("versioned edit lost previous status", [event(1, 1, 2, "edit")], 2, False),
        ("versioned creation lost status", [event(1, None, 2, "add", new=None)], 2, False),
        ("events share a revision", [event(1, None, 3, "add"), event(2, 3, 3, "edit", "hypothesis")], 3, False),
        ("second creation", [event(1, None, 3, "add"), event(2, 3, 4, "add", "hypothesis")], 4, False),
        ("empty history for edited row", [], 2, False),
    )
    for label, events, revision, expected in examples:
        row = postgres.StoredRow({"id": "F-0001", "status": "hypothesis"},
                                 revision=revision, contract_generation=1)
        cursor = mock.Mock()
        cursor.fetchall.return_value = events
        try:
            accepted = repo._history(cursor, "fixture", row["id"], row, len(events)) == events
        except postgres.StoreError as exc:
            assert exc.code == "history_incomplete"
            accepted = False
        ok("REQ-LED-027", accepted is expected, label)


def selftest_legacy_readonly(tmp: Path) -> None:
    import subprocess

    root = tmp / "readonly"
    directory = root / "engagements" / "fixture"
    directory.mkdir(parents=True)
    ledger = directory / "findings.jsonl"
    env = {key: value for key, value in os.environ.items() if key != "GEKKO_JSONL_FIXTURE_ROOT"}

    def call(*args, environment=env):
        return subprocess.run([sys.executable, "-I", __file__, *args], env=environment, capture_output=True, text=True)

    args = ("--ledger", str(ledger))
    add = ("add", *args, "--title", "synthetic", "--target", "fixture", "--severity", "info")
    empty = call(*add)
    missing = root / "absent" / "findings.jsonl"
    outside = call("add", "--ledger", str(missing), *add[3:])
    ok("REQ-LED-028", empty.returncode == outside.returncode == 1 and "activar PostgreSQL" in empty.stderr
       and not ledger.exists() and not missing.parent.exists(),
       "ordinary CLI adds require an active ledger and leave missing destinations absent")

    data = b'{"id":"F-0001","title":"legacy","status":"hypothesis"}\n'
    ledger.write_bytes(data)
    edit = call("set", *args, "--id", "F-0001", "--status", "triaged")
    listed = call("list", *args)
    checked = call("migration", "check", "--root", str(root), "--workspace", "fixture")
    ok("REQ-LED-028", edit.returncode == 1 and "activar PostgreSQL" in edit.stderr
       and listed.returncode == checked.returncode == 0 and json.loads(checked.stdout)["rows"] == 1
       and ledger.read_bytes() == data and set(directory.iterdir()) == {ledger},
       "ordinary CLI refuses legacy edits and preserves bytes for list and import checks")

    fixture = tmp / "private-fixture"
    fixture.mkdir(mode=0o700)
    # A nested directory, unrelated permitted root, or alias cannot opt in this ledger.
    for setting in (fixture, tmp / "unavailable"):
        denied = call(*add, environment={**env, "GEKKO_JSONL_FIXTURE_ROOT": str(setting)})
        ok("REQ-LED-028", denied.returncode == 1 and ledger.read_bytes() == data,
           "a fixture setting does not permit writes outside its authorized private tree")
    allowed = call(*add, environment={**env, "GEKKO_JSONL_FIXTURE_ROOT": str(tmp)})
    ok("REQ-LED-028", allowed.returncode == 0 and len(ledger.read_bytes().splitlines()) == 2,
       "the separate synthetic writer can opt into the private test root")


def selftest_coord_073(tmp: Path) -> None:
    """REQ-LED-029 / REQ-LED-030: unit-testable authorship, expect flag, and GEKKO_COORD_STATE checks."""
    from findings_pkg import coord as _coord, ledger as _led, postgres as _pg
    import subprocess as _sp

    # REQ-LED-029: history authorship validation rejects invalid tuples and maps legacy/no_session/web/session
    dummy_store = _pg.Store(_pg.Config(socket_dir="/tmp", database="gekko", user="gekko"),
                            install_id="i" * 32, history_key=b"\x01" * 32)
    valid_sid = "ses-" + "a" * 32
    ok("REQ-LED-029",
       dummy_store._authorship_label("cli", None, None, None) == "desconocido"
       and dummy_store._authorship_label("cli", "no_session", None, None) == "sin sesión"
       and dummy_store._authorship_label("web", "web", None, None) == "web"
       and dummy_store._authorship_label("cli", "session", valid_sid, "pi-one") == "pi-one",
       "history authorship maps legacy, no_session, web, and validated session tuples")
    bad_auth = []
    for args in (("web", "no_session", None, None), ("cli", "web", None, None),
                 ("cli", "session", None, "pi-one"), ("cli", "session", "bad", "pi-one"),
                 ("cli", "session", valid_sid, "BAD NAME"), ("web", "session", valid_sid, "pi-one")):
        try:
            dummy_store._authorship_label(*args)
            bad_auth.append(False)
        except _pg.StoreError as exc:
            bad_auth.append(exc.code == "history_incomplete")
    ok("REQ-LED-029", all(bad_auth) and len(bad_auth) == 6,
       "history authorship rejects mismatched channel or invalid session identifiers")

    # REQ-LED-030: GEKKO_COORD_STATE enforcement and list --expect CLI flag
    root = tmp / "coord073"
    ws_dir = root / "engagements" / "ws073"
    ws_dir.mkdir(parents=True)
    (ws_dir / "scope.txt").write_text("", encoding="utf-8")
    led = ws_dir / "findings.jsonl"
    row = {"id": "F-0001", "title": "t073", "severity": "low", "status": "hypothesis", "target": "lab",
           "evidence": {"command": "", "artifact": "", "output": ""}, "repro": [], "kb": [],
           "created": "2026-12-22T00:00:00Z", "updated": "2026-12-22T00:00:00Z", "schema_version": 1}
    led.write_text(json.dumps(row) + "\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("GEKKO_COORD_STATE", "GEKKO_SESSION_ID", "GEKKO_JSONL_FIXTURE_ROOT")}
    # Outside fixture root, GEKKO_COORD_STATE degraded/expired/corrupt/unsafe blocks mutations before touching ledger
    state_file = root / "coord.state.json"
    cli_path = str(Path(__file__).resolve())
    for label, obj, code in (
        ("degraded", {"v": 1, "state": "degraded", "workspace": "ws073", "reason": "unavailable", "requested_name": None}, "coord_degraded"),
        ("expired", {"v": 1, "state": "expired", "workspace": "ws073", "reason": "session_expired", "previous_session_id": valid_sid, "session_name": "s1"}, "session_expired"),
        ("wrong_ws", {"v": 1, "state": "active", "workspace": "other", "session_id": valid_sid, "session_name": "s1"}, "invalid_session"),
    ):
        _coord.write_state_file(state_file, obj)
        proc = _sp.run([sys.executable, "-I", "-B", cli_path, "add", "--ledger", str(led),
                        "--title", "x", "--severity", "low", "--target", "lab"],
                       env={**env, "GEKKO_COORD_STATE": str(state_file)}, capture_output=True, text=True, timeout=15)
        ok("REQ-LED-030", proc.returncode != 0 and code in proc.stderr,
           f"CLI mutation blocked under GEKKO_COORD_STATE {label} with {code}")
    state_file.write_text("{corrupt", encoding="utf-8")
    os.chmod(state_file, 0o600)
    corrupt_proc = _sp.run([sys.executable, "-I", "-B", cli_path, "set", "--ledger", str(led),
                            "--id", "F-0001", "--status", "triaged"],
                           env={**env, "GEKKO_COORD_STATE": str(state_file)}, capture_output=True, text=True, timeout=15)
    _coord.write_state_file(state_file, {"v": 1, "state": "not_configured", "workspace": "ws073"})
    os.chmod(state_file, 0o644)
    mode_proc = _sp.run([sys.executable, "-I", "-B", cli_path, "set", "--ledger", str(led),
                         "--id", "F-0001", "--status", "triaged"],
                        env={**env, "GEKKO_COORD_STATE": str(state_file)}, capture_output=True, text=True, timeout=15)
    bad_list = _sp.run([sys.executable, "-I", "-B", cli_path, "list", "--ledger", str(led), "--expect"],
                       env=env, capture_output=True, text=True, timeout=15)
    plain_list = _sp.run([sys.executable, "-I", "-B", cli_path, "list", "--ledger", str(led)],
                         env=env, capture_output=True, text=True, timeout=15)
    fp = _led.fingerprint(row)
    ok("REQ-LED-030", corrupt_proc.returncode != 0 and "coord_degraded" in corrupt_proc.stderr
       and mode_proc.returncode != 0 and "coord_degraded" in mode_proc.stderr
       and bad_list.returncode == 0 and fp in bad_list.stdout
       and plain_list.returncode == 0 and fp not in plain_list.stdout,
       "corrupt/world-readable GEKKO_COORD_STATE fails closed and list --expect emits row fingerprint only when requested")

    # REQ-CRD-006: deterministic board validation and monotonic counter helpers (PostgreSQL proofs live in coord_pg_selftest.py)
    ok("REQ-CRD-006",
       _coord._next_monotonic_counter(1, 0) == 1
       and _coord._next_monotonic_counter(2, 0) == 2
       and _coord._next_monotonic_counter(2, 5) == 6
       and _coord.TASK_STATUSES == ("pendiente", "en_curso", "terminada", "cancelada")
       and _coord.TERMINAL_STATUSES == ("terminada", "cancelada")
       and _coord._validate_task_id("T-0001") == "T-0001"
       and _coord._validate_claim_seq(0) == 0
       and _coord._validate_claim_seq(3) == 3,
       "monotonic counter advances past purged rows and board status/id/claim_seq contracts hold")
    bad_board = []
    for fn in (
        lambda: _coord._validate_task_id("X-1"),
        lambda: _coord._validate_status("otro"),
        lambda: _coord._validate_claim_seq(-1),
        lambda: _coord._validate_claim_seq(True),
        lambda: _coord._validate_group_ref("bad group!"),
    ):
        try:
            fn()
            bad_board.append(False)
        except _coord.CoordError:
            bad_board.append(True)
    ok("REQ-CRD-006", all(bad_board) and len(bad_board) == 5,
       "board validators reject invalid task_id, status, claim_seq, bool claim_seq, and group_ref")

    # REQ-CRD-008: deterministic mailbox validation contracts (PostgreSQL and Pi e2e proofs live in coord_pg_selftest.py)
    mb_tok = "0123456789abcdef" * 2
    mb_exact = ("ñ" * 2048)  # 4096 UTF-8 bytes
    mb_over = mb_exact + "a"  # 4097 UTF-8 bytes
    ok("REQ-CRD-008",
       _coord._validate_recipient("*") == ("broadcast", "*")
       and _coord._validate_recipient("pi-alpha") == ("direct", "pi-alpha")
       and _coord._validate_message_body(mb_exact) == mb_exact
       and len(mb_exact.encode("utf-8")) == _coord.MAX_MESSAGE_BYTES
       and _coord._validate_claim_token(mb_tok) == mb_tok
       and _coord.MAX_MESSAGES_PER_TURN == 5
       and _coord.MESSAGE_ID_RE.fullmatch("M-0001") is not None,
       "mailbox validators accept broadcast, valid direct name, 4096-byte UTF-8 body, and 32-hex claim_token")
    bad_mail = []
    for fn, expected_code in (
        (lambda: _coord._validate_recipient("BAD"), "invalid_recipient"),
        (lambda: _coord._validate_recipient(""), "invalid_recipient"),
        (lambda: _coord._validate_message_body("   \n\t "), "invalid_body"),
        (lambda: _coord._validate_message_body("abc\x00def"), "invalid_body"),
        (lambda: _coord._validate_message_body(mb_over), "message_too_large"),
        (lambda: _coord._validate_claim_token("A" * 32), "invalid_claim_token"),
        (lambda: _coord._validate_claim_token("a" * 31), "invalid_claim_token"),
    ):
        try:
            fn()
            bad_mail.append(False)
        except _coord.CoordError as exc:
            bad_mail.append(exc.code == expected_code)
    ok("REQ-CRD-008", all(bad_mail) and len(bad_mail) == 7,
       "mailbox validators reject invalid recipient, blank/nul body, 4097-byte UTF-8 body, and bad claim_token")
    # B16: explicit commit boundary classifies failed conn.commit() as indeterminate (committed=None), never committed=False
    class _BoomCommitConn:
        def __init__(self):
            self.closed = False
        def commit(self):
            raise RuntimeError("socket dropped during commit")
        def close(self):
            self.closed = True
    _bc = _BoomCommitConn()
    try:
        _coord._commit_or_indeterminate(_bc)
        _b16_raised = False
    except _coord.CoordError as _exc:
        _b16_raised = (_exc.code == "indeterminate_transport" and _exc.committed is None)
    ok("REQ-CRD-008",
       _b16_raised and _bc.closed and _coord.CoordError("unavailable").committed is False,
       "B16: _commit_or_indeterminate raises indeterminate_transport with committed=None and closes conn")


def selftest_evidence_shot(tmp: Path) -> None:
    """REQ-RPT-113: evidence_shot.py renders redacted, provenance-stamped cards with no socket and no process."""
    import hashlib as _h, socket, struct as _st, subprocess
    import evidence_shot
    from PIL import Image, ImageDraw

    work = tmp / "rpt113"
    work.mkdir()
    synthetic = {"auth": "tok_secret_demo_12345", "cookie": "sess_demo_cookie_998877",
                 "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJlX2RlbW8",
                 "ntlm": "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
                 "nt": "$NT$31d6cfe0d16ae931b73c59d7e0c089c0", "pem": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCDEMO"}
    text = (f"GET /admin HTTP/1.1\nAuthorization: Bearer {synthetic['auth']}\nProxy-Authorization: Basic {synthetic['auth']}x\n"
            f"Cookie: sid={synthetic['cookie']}\nSet-Cookie: sid={synthetic['cookie']}; Path=/\nX-Jwt: {synthetic['jwt']}\n"
            f"hash {synthetic['ntlm']} y {synthetic['nt']}\n{'-----BEGIN ' + 'PRIVATE KEY-----'}\n{synthetic['pem']}\n{'-----END ' + 'PRIVATE KEY-----'}\nHTTP/1.1 200 OK\n")
    raw = text.encode()
    src = work / "http.txt"
    src.write_bytes(raw)

    def no_net(*_a, **_k):
        raise AssertionError("socket or process opened")

    def chunks(png: bytes) -> list[bytes]:
        out, pos = [], 8
        while pos < len(png):
            size = _st.unpack(">I", png[pos:pos + 4])[0]
            out.append(png[pos + 4:pos + 8])
            pos += 12 + size
        return out

    with mock.patch.object(socket, "socket", no_net), mock.patch.object(subprocess, "Popen", no_net):
        png = evidence_shot.render_card(raw, "engagements/x/http.txt", title="Admin", highlight="GET")
        mime, width, height = validate_image(png, GALLERY_IMAGE_MAX_BYTES, 4000)
        ok("REQ-RPT-113", mime == "image/png" and width <= 2400 and height <= 4000
           and set(chunks(png)) <= {b"IHDR", b"IDAT", b"IEND", b"PLTE", b"tRNS", b"sRGB", b"gAMA"},
           "the card is a valid PNG within 2400x4000 and carries no metadata chunk (no tEXt, eXIf or iTXt)")
        sha12 = _h.sha256(raw).hexdigest()[:12]
        redacted = evidence_shot.redact_text(evidence_shot.clean_text(raw))
        ok("REQ-RPT-113", not any(v in redacted for v in synthetic.values()) and redacted.count("\n") == text.count("\n")
           and "Bearer [REDACTED]" in redacted and "sid=[REDACTED]" in redacted,
           "redaction is on by default: Authorization, Proxy-Authorization, Cookie, Set-Cookie, JWT, NTLM, $NT$ and PEM are masked and the line count is kept")
        drawn_off: list[str] = []

        def spy_off(self, xy, text_, *a, **k):
            drawn_off.append(text_)
            return real_text_off(self, xy, text_, *a, **k)

        real_text_off = ImageDraw.ImageDraw.text
        with mock.patch.object(ImageDraw.ImageDraw, "text", spy_off):
            evidence_shot.render_card(raw, "http.txt", redact=False)
        ok("REQ-RPT-113", any(synthetic["auth"] in d for d in drawn_off) and any("redact=off" in d for d in drawn_off),
           "--no-redact keeps the text as it was and the provenance bar says redact=off")
        cli = lambda *a: evidence_shot.main(list(a))
        out1, out2 = work / "on.png", work / "off.png"
        rc1 = cli("--input", str(src), "--output", str(out1), "--redact-auto")
        rc2 = cli("render", "--input", str(src), "--output", str(out2), "--no-redact", "--lines", "2:3", "--highlight", "Cookie")
        on, off = Image.open(out1), Image.open(out2)
        ok("REQ-RPT-113", rc1 == rc2 == 0 and on.size != off.size and on.size[0] <= 2400 and off.size[1] <= 4000
           and (out1.stat().st_mode & 0o777) == 0o644,
           "flags without `render` and with it both work, --lines narrows the card and the PNG is written 0644")
        drawn: list[str] = []
        real_text = ImageDraw.ImageDraw.text

        def spy(self, xy, text_, *a, **k):
            drawn.append(text_)
            return real_text(self, xy, text_, *a, **k)

        with mock.patch.object(ImageDraw.ImageDraw, "text", spy):
            evidence_shot.render_card(raw, "engagements/x/http.txt", lines="1:3", redact=True)
        ok("REQ-RPT-113", f"http.txt · sha256:{sha12} · L1-L3 · redact=on" in drawn and not any("engagements/" in d for d in drawn),
           "the provenance bar reads basename · sha256:<12 hex of the raw bytes> · L<start>-L<end> · redact=<on|off>")
        ok("REQ-RPT-113", evidence_shot.select_lines(text, "2:3")[1:3] == (2, 3) and evidence_shot.select_lines("\n".join("l" for _ in range(300)), None)[3] is True,
           "--lines is 1-based inclusive and an uncut long file is trimmed to 200 lines and says so")
        link = work / "link.txt"
        link.symlink_to(src)
        big = work / "big.txt"
        big.write_bytes(b"a" * (evidence_shot.INPUT_MAX_BYTES + 1))
        rcs = [cli("--input", str(link), "--output", str(work / "l.png")), cli("--input", str(big), "--output", str(work / "b.png"))]
        victim = work / "victim.png"
        victim.write_bytes(b"keep")
        (work / "evil.png").symlink_to(victim)
        rcs.append(cli("--input", str(src), "--output", str(work / "evil.png")))
        ok("REQ-RPT-113", rcs == [1, 1, 1] and victim.read_bytes() == b"keep" and not (work / "l.png").exists() and not (work / "b.png").exists(),
           "a symlink input (O_NOFOLLOW), an input over 256 KiB and a symlink output are refused and nothing is written")
        wide = evidence_shot.render_card(("y" * 6000 + "\n").encode() * 250, "wide.log")
        _, ww, wh = validate_image(wide, GALLERY_IMAGE_MAX_BYTES, 4000)
        ok("REQ-RPT-113", ww <= 2400 and wh <= 4000, "very long lines wrap and the card never exceeds 2400x4000")
    ok("REQ-RPT-113", evidence_shot.selftest() == 0, "evidence_shot.py selftest passes (Pillow is required, never skipped)")


def selftest_screenshot_cli(tmp: Path) -> None:
    """REQ-LED-031: `add|set --screenshot` attach 1..4 images under the row lock, or write nothing."""
    import subprocess
    import evidence_shot

    ws = tmp / "led031"
    ws.mkdir()
    ledger = ws / "findings.jsonl"
    env = {**os.environ, "GEKKO_JSONL_FIXTURE_ROOT": str(tmp)}

    def call(*args):
        return subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), *args], env=env, capture_output=True, text=True, timeout=120)

    def rows():
        return [json.loads(line) for line in ledger.read_text().splitlines()]

    def disk() -> tuple:
        folder = ws / "evidencia"
        return (sorted(p.name for p in folder.iterdir()) if folder.is_dir() else [],
                (folder / "galeria.jsonl").read_bytes() if (folder / "galeria.jsonl").exists() else b"")

    (ws / "a.png").write_bytes(selftest_png(5, 5))
    (ws / "b.png").write_bytes(selftest_png(6, 6))
    (ws / "c.png").write_bytes(selftest_png(7, 7))
    (ws / "d.png").write_bytes(selftest_png(8, 8))
    (ws / "e.png").write_bytes(selftest_png(9, 9))
    (ws / "dup.png").write_bytes(selftest_png(5, 5))
    card = evidence_shot.render_card(b"HTTP/1.1 200 OK\nAuthorization: Bearer tok_secret_demo_12345\n", "resp.txt")
    (ws / "card.png").write_bytes(card)
    (ws / "cap.txt").write_text("Pie desde archivo\n")
    (ws / "art.txt").write_text("evidence line\n")
    base = ("--ledger", str(ledger))
    first = call("add", *base, "--title", "t1", "--target", "10.0.0.5", "--severity", "low",
                 "--screenshot", "card.png", "--screenshot", "a.png", "--screenshot-caption", "Tarjeta redactada", "--screenshot-caption", "Otra")
    shots = rows()[0].get("evidence", {}).get("screenshots", []) if first.returncode == 0 else []
    index = (ws / "evidencia" / "galeria.jsonl").read_text().splitlines() if (ws / "evidencia" / "galeria.jsonl").exists() else []
    ok("REQ-LED-031", first.returncode == 0 and [x.get("via") for x in shots] == ["cli", "cli"] and [x.get("pie") for x in shots] == ["Tarjeta redactada", "Otra"]
       and len(index) == 2 and all(json.loads(line)["via"] == "cli" for line in index) and len(list((ws / "evidencia").glob("*.png"))) == 2,
       "add --screenshot attaches 1..4 images with their captions and records via=cli in the record and in the gallery index")
    second = call("add", *base, "--title", "t2", "--target", "10.0.0.5", "--severity", "low", "--screenshot", "b.png", "--screenshot-caption-file", "cap.txt")
    ok("REQ-LED-031", second.returncode == 0 and rows()[1]["evidence"]["screenshots"][0].get("pie") == "Pie desde archivo",
       "--screenshot-caption-file reads the caption from a workspace file")
    third = call("set", *base, "--id", "F-0001", "--status", "triaged", "--screenshot", "c.png")
    ok("REQ-LED-031", third.returncode == 0 and len(rows()[0]["evidence"]["screenshots"]) == 3 and rows()[0]["evidence"]["screenshots"][2]["via"] == "cli"
       and rows()[0]["evidence"]["screenshots"][2]["estado"] == "triaged",
       "set --screenshot adds the image to the row under the same lock as the status change")
    snapshot = (disk(), ledger.read_bytes())
    refusals = {
        "conflict": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "d.png", "--screenshot-caption", "a", "--screenshot-caption-file", "cap.txt"),
        "cardinality": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "d.png", "--screenshot", "e.png", "--screenshot-caption", "solo uno"),
        "orphan caption": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot-caption", "sin imagen"),
        "five files": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", *[a for n in ("a", "b", "c", "d", "e") for a in ("--screenshot", f"{n}.png")]),
        "control file": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "findings.jsonl"),
        "missing": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "nada.png"),
        "absolute": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", str(ws / "d.png")),
        "twice": call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "d.png", "--screenshot", "d.png"),
        "already attached": call("set", *base, "--id", "F-0001", "--screenshot", "a.png"),
        "same bytes": call("set", *base, "--id", "F-0001", "--screenshot", "dup.png"),
    }
    (ws / "ln.png").symlink_to(ws / "d.png")
    refusals["symlink"] = call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "ln.png")
    ok("REQ-LED-031", all(r.returncode != 0 for r in refusals.values()) and (disk(), ledger.read_bytes()) == snapshot
       and not any(str(ws) in r.stderr for r in refusals.values()),
       "conflicts, caption mismatch, orphan captions, >4 files, control files, missing, absolute, duplicate and symlink paths all refuse and write nothing")
    confirmed = call("set", *base, "--id", "F-0002", "--status", "confirmed", "--screenshot", "d.png")
    ok("REQ-LED-031", confirmed.returncode != 0 and (disk(), ledger.read_bytes()) == snapshot,
       "set --status confirmed without --quote/--corroboration refuses with 0 bytes written to evidencia/ and galeria.jsonl")
    bad = call("add", *base, "--title", "x", "--target", "t", "--severity", "low", "--screenshot", "art.txt")
    ok("REQ-LED-031", bad.returncode != 0 and (disk(), ledger.read_bytes()) == snapshot, "a file that is not an image refuses and writes nothing")


def cmd_selftest(_a) -> None:
    import tempfile, types, io, contextlib, shutil, subprocess, copy, inspect
    from unittest import mock
    tmp = Path(tempfile.mkdtemp()).resolve()
    selftest_legacy_readonly(tmp)
    selftest_coord_073(tmp)
    os.environ["GEKKO_JSONL_FIXTURE_ROOT"] = str(tmp)
    # spec 027: the brand library comes only from the environment; no case may read or write the user's real one.
    os.environ["XDG_CONFIG_HOME"], os.environ["HOME"] = str(tmp / "xdg"), str(tmp / "home")
    (tmp / "xdg").mkdir()
    (tmp / "home").mkdir()
    assert brand_root() == tmp / "xdg" and tmp in brand_root().parents, "the brand library must be inside the selftest tmp"
    selftest_library_ledger(tmp)
    selftest_finding_contract(tmp)
    selftest_evidence_shot(tmp)
    selftest_screenshot_cli(tmp)
    selftest_history_seal()
    selftest_history_continuity()
    led = tmp / "findings.jsonl"
    ns = lambda **k: types.SimpleNamespace(**k)

    # REQ-RPT-058: structural image parsing, metadata removal and contrast math.
    png = selftest_png(1, 1)
    jpeg = selftest_jpeg(1, 1)
    def image_result(data, expected=None, max_bytes=262144, max_side=2048):
        try:
            result = validate_image(data, max_bytes=max_bytes, max_side=max_side)
        except Refusal as error:
            return expected is not None and expected in str(error), str(error)
        except Exception as error:
            return False, f"{type(error).__name__}: {error}"
        return expected is None and result in (("image/png", 1, 1), ("image/jpeg", 1, 1)), repr(result)

    def image_case(label, data, expected=None, max_bytes=262144, max_side=2048):
        passed, reason = image_result(data, expected, max_bytes, max_side)
        ok("REQ-RPT-058", passed, f"validate_image {label}: {reason}")

    image_case("PNG mínimo", png)
    image_case("JPEG mínimo", jpeg)
    png_color = lambda color, depth=8: (b"\x89PNG\r\n\x1a\n" + _selftest_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, depth, color, 0, 0, 0))
                                        + _selftest_png_chunk(b"IDAT", b"\x00") + _selftest_png_chunk(b"IEND", b""))
    phys_canary = b"</title><script>LOGO-CANARY"
    png_cases = [
        ("SVG renombrado", b"<svg onload='x'>", "formato no admitido"),
        ("HTML renombrado", b"<script>x</script>", "formato no admitido"),
        ("GIF", b"GIF89a", "formato no admitido"), ("WebP", b"RIFFxxxxWEBP", "formato no admitido"),
        ("BMP", b"BMxxxx", "formato no admitido"),
        ("HTML antes de PNG", b"<script>x</script>" + png, "formato no admitido"),
        ("byte tras IEND", selftest_png(1, 1, cola=b"x"), "bytes tras IEND"),
        ("ZIP tras IEND", selftest_png(1, 1, cola=b"PK\x03\x04"), "bytes tras IEND"),
        ("sin IEND", png[:-12], "falta IEND"),
        ("IDAT antes de IHDR", selftest_png(1, 1, chunks=((b"IDAT", b"x", "before_ihdr"),)), "IHDR debe ser el primer chunk"),
        ("CRC alterado", png[:29] + bytes((png[29] ^ 1,)) + png[30:], "CRC incorrecto"),
        ("largo fuera del archivo", png[:33] + b"\xff\xff\xff\xff" + png[37:], "largo de chunk inválido"),
        ("APNG", selftest_png(1, 1, chunks=((b"acTL", b"\x00" * 8),)), "PNG animado no admitido"),
        ("lado 2049", selftest_png(2049, 1), "dimensiones fuera del límite"),
        ("pHYs con bytes libres", selftest_png(1, 1, chunks=((b"pHYs", phys_canary + b"x" * (4000 - len(phys_canary))),)), "pHYs inválido"),
        ("IHDR repetido", selftest_png(1, 1, chunks=((b"IHDR", struct.pack(">IIBBBBB", 9000, 9000, 8, 6, 0, 0, 0)),)), "IHDR repetido"),
        ("gAMA tras IDAT", selftest_png(1, 1, chunks=((b"gAMA", b"\x00\x00\xb1\x8f", "after_idat"),)), "gAMA fuera de posición"),
        ("tRNS en color 6", (b"\x89PNG\r\n\x1a\n" + _selftest_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
                              + _selftest_png_chunk(b"tRNS", b"\x00\x00") + _selftest_png_chunk(b"IDAT", b"\x00") + _selftest_png_chunk(b"IEND", b"")), "tRNS no permitido"),
        ("PLTE en color 0", (b"\x89PNG\r\n\x1a\n" + _selftest_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
                              + _selftest_png_chunk(b"PLTE", b"\x00\x00\x00") + _selftest_png_chunk(b"IDAT", b"\x00") + _selftest_png_chunk(b"IEND", b"")), "PLTE no permitido"),
        ("sobre el tope de bytes", selftest_png(1, 1, cola=b"x" * (262145 - len(png))), "supera el límite de bytes"),
    ]
    for label, data, expected in png_cases:
        image_case(label, data, expected)

    dqt = (0xdb, b"\x00" + b"\x01" * 64)
    dht = (0xc4, b"\x00" + b"\x01" + b"\x00" * 15 + b"\x00")
    sos = (0xda, b"\x01\x01\x00\x00\x3f\x00")
    app14_zero = (0xee, b"Adobe\x00d\x00\x00\x00\x00\x00")
    jpeg_cases = [
        ("DAC 0xFFCC", selftest_jpeg(1, 1, segmentos=((0xcc, b""),)), "marcador JPEG no admitido"),
        ("sin SOI", b"\x00\x00" + jpeg[2:], "formato no admitido"),
        ("segmento truncado", selftest_jpeg(1, 1)[:-2] + b"\xff\xe0\x00", "segmento JPEG truncado"),
        ("sin EOI", jpeg[:-2], "falta EOI"), ("bytes tras EOI", selftest_jpeg(1, 1, cola=b"x"), "bytes tras EOI"),
        ("cuatro componentes", selftest_jpeg(1, 1, componentes=4), "componentes JPEG no admitidos"),
        ("lado 2049", selftest_jpeg(2049, 1), "dimensiones fuera del límite"),
        ("DQT 60000 B con canario", selftest_jpeg(1, 1, segmentos=((dqt[0], b"\x00" + b"LOGO-CANARY" + b"x" * 59928),)), "DQT inválido"),
        ("DHT con suma incorrecta", selftest_jpeg(1, 1, segmentos=((0xc4, b"\x00" + b"\x02" + b"\x00" * 15 + b"\x00"),)), "DHT inválido"),
        ("FFF0", selftest_jpeg(1, 1, segmentos=((0xf0, b"html"),)), "marcador JPEG no admitido"),
        ("SOI doble", selftest_jpeg(1, 1, segmentos=(b"\xff\xd8",)), "SOI repetido"),
        ("relleno FFFF", selftest_jpeg(1, 1, segmentos=(b"\xff\xff",)), "relleno FFFF no admitido"),
        ("65 SOS", selftest_jpeg(1, 1, segmentos=tuple(sos for _ in range(64))), "más de 64 SOS"),
        ("APP14 Adobe transform 0", selftest_jpeg(1, 1, segmentos=(app14_zero,)), "RGB sin YCbCr no admitido"),
        ("17 DQT", selftest_jpeg(1, 1, segmentos=tuple(dqt for _ in range(16))), "más de 16 DQT"),
        ("33 DHT", selftest_jpeg(1, 1, segmentos=tuple(dht for _ in range(32))), "más de 32 DHT"),
        ("sobre el tope de bytes", selftest_jpeg(1, 1, cola=b"x" * (262145 - len(jpeg))), "supera el límite de bytes"),
    ]
    for label, data, expected in jpeg_cases:
        image_case(label, data, expected)

    png_metadata = selftest_png(1, 1, chunks=tuple((kind, b"</title><script>LOGO-CANARY") for kind in
        (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME", b"prVt")))
    jpeg_metadata = selftest_jpeg(1, 1, segmentos=((0xfe, b"COM-LOGO-CANARY"), (0xe1, b"Exif\x00\x00APP1-LOGO-CANARY")))
    png_clean, jpeg_clean = strip_image_metadata(png_metadata), strip_image_metadata(jpeg_metadata)
    ok("REQ-RPT-058", b"LOGO-CANARY" not in png_clean and all(tag not in png_clean for tag in (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME", b"prVt"))
       and b"IDAT\x00" in png_clean and validate_image(png_clean) == ("image/png", 1, 1)
       and strip_image_metadata(png_clean) == png_clean,
       "PNG metadata is removed by whitelist while IDAT is retained and the clean image revalidates idempotently")
    ok("REQ-RPT-058", b"LOGO-CANARY" not in jpeg_clean and b"COM" not in jpeg_clean and b"Exif" not in jpeg_clean
       and b"\x10\xff\x00\x20" in jpeg_clean and validate_image(jpeg_clean) == ("image/jpeg", 1, 1)
       and strip_image_metadata(jpeg_clean) == jpeg_clean,
       "JPEG APP and COM metadata is removed while scan data is retained and the clean image revalidates idempotently")
    import random
    rng = random.Random(0x021058)
    robust = True
    for minimum in (png, jpeg):
        for _ in range(500):
            mutations = (minimum[:rng.randrange(len(minimum))],
                         minimum[:(at := rng.randrange(len(minimum)))] + bytes((minimum[at] ^ (1 << rng.randrange(8)),)) + minimum[at + 1:])
            for candidate in mutations:
                try:
                    result = validate_image(candidate)
                    robust = robust and isinstance(result, tuple) and len(result) == 3
                except Refusal:
                    pass
                except Exception:
                    robust = False
    ok("REQ-RPT-058", robust, "2000 deterministic truncations and bit flips return only an image tuple or Refusal")
    image_sources = (inspect.getsource(validate_image), inspect.getsource(strip_image_metadata))
    ok("REQ-RPT-058", not any(token in source for source in image_sources for token in ("decompress(", "decompressobj", "eval(", "exec(", "importlib")),
       "image validation and metadata stripping never decompress or dynamically evaluate image data")

    # REQ-RPT-058 (spec 027): validate_brand rejects every malformed shape of the issuer brand before any file access.
    brand_base = {"nombre": "Empresa de prueba"}
    def brand_variant(**changes):
        return {**brand_base, **changes}
    def brand_case(label, value, expected):
        try:
            validate_brand(value)
            passed, detail = expected is None, "aceptada"
        except Refusal as error:
            passed, detail = expected is not None and str(error).startswith("Marca: " + expected), str(error)
        except Exception as error:
            passed, detail = False, f"{type(error).__name__}: {error}"
        ok("REQ-RPT-058", passed, f"marca {label}: {detail}")

    cases = [
        ("clave desconocida", brand_variant(inesperada="x"), "inesperada"),
        ("sin nombre", {"inesperada": "x"}, "inesperada"), ("sin nombre ni extra", {}, "nombre"),
        ("marca no objeto", [], "marca"), ("marca null", None, "marca"),
        # spec 027 D7: `pie` and `color` are no brand keys any more, whatever their value (an old library file is cleaned by _brand_fields, below)
        *[(f"{key} {value!r}", brand_variant(**{key: value}), key) for key, value in
          (("color", 123), ("pie", "x"), ("color", "red"), ("color", "#000000;}body{"), ("color", "#777777"), ("color", "#ffffff"),
           ("pie", {"es": "Pie", "en": "Footer"}), ("pie", {"es": "Pie\nX", "en": "Footer"}), ("pie", None), ("color", None))],
        ("nombre vacío", brand_variant(nombre=""), "nombre"),
        ("nombre largo", brand_variant(nombre="N" * 121), "nombre"),
        ("nombre salto", brand_variant(nombre="Empresa\nX"), "nombre"),
        ("nombre U2028", brand_variant(nombre="Empresa\u2028X"), "nombre"),
        ("nombre control", brand_variant(nombre="Empresa\x01X"), "nombre"),
        ("nombre de 120 caracteres", brand_variant(nombre="N" * 120), None),
        ("nombre con logo", brand_variant(logo="x"), None),
    ]
    for label, value, expected in cases:
        brand_case(label, value, expected)

    # REQ-RPT-055 (spec 027): `marca` is no longer a template key, and a planted marcas/ folder changes nothing.
    marca_old = copy.deepcopy(SELFTEST_TEMPLATE)
    marca_old["marca"] = {"nombre": "Marca de prueba", "logo": "selftest-logo"}
    try:
        validate_template("prueba", json.dumps(marca_old).encode())
        marca_msg = ""
    except Refusal as error:
        marca_msg = str(error)
    ok("REQ-RPT-055", "prueba.json" in marca_msg and "raíz.marca" in marca_msg and "clave desconocida" in marca_msg,
       f"a template carrying `marca` is rejected as an unknown key naming file and raíz.marca: {marca_msg or 'aceptada'}")
    gekko_author = copy.deepcopy(SELFTEST_TEMPLATE)
    gekko_author["textos"]["es"]["autor"] = "GEKKO propio"
    ok("REQ-RPT-055", validate_template("prueba", json.dumps(gekko_author).encode())["textos"]["es"]["autor"] == "GEKKO propio",
       "the author rule about gekko is gone with the template brand")
    with tempfile.TemporaryDirectory(dir=tmp) as temp:
        root = Path(temp) / "plantillas"
        root.mkdir()
        for builtin in BUILTIN:
            shutil.copyfile(TEMPLATES_DIR / f"{builtin}.json", root / f"{builtin}.json")
        (root / "marcas").mkdir()
        (root / "marcas" / "selftest-logo.png").write_bytes(selftest_png(1, 1))
        (root / "marca-prueba.json").write_text(json.dumps(marca_old), encoding="utf-8")
        planted, planted_errors = load_templates(root)
        plain_templates, plain_errors = load_templates()
        ok("REQ-RPT-055", set(planted) == set(BUILTIN) and any("marca-prueba.json" in e and "raíz.marca" in e for e in planted_errors)
           and all(planted[name] == plain_templates[name] for name in BUILTIN) and not plain_errors
           and all(t.marca is None for t in planted.values())
           and all(render_report([], lang, name, None, plantillas=planted) == render_report([], lang, name, None, plantillas=plain_templates)
                   for name in BUILTIN for lang in ("es", "en")),
           "a planted marcas/ folder and marca-prueba.json change no template and no rendered output")
    ok("REQ-RPT-055", {name: hashlib.sha256((TEMPLATES_DIR / f"{name}.json").read_bytes()).hexdigest() for name in BUILTIN} == {
        "tecnico": "ab40c66d5a007be04dd5f4a9e6765d37e74a19a0b50c33caabdca25087ab25d8",
        "ejecutivo": "565a93b26cdd9b99aeb66d19209359237cbd102c065c703d33c7573030737758"},
       "tecnico.json and ejecutivo.json keep their pinned sha256 (no marca data to migrate)")

    # A hand-built Marca on a template still reaches the renderers and leaves the Markdown unchanged.
    raw_logo = selftest_png(1, 1, chunks=((b"tEXt", b"LOGO-LOAD-CANARY"),))
    clean_logo = strip_image_metadata(raw_logo)
    marked = Marca("Marca de prueba", "selftest-logo", "marcas/selftest-logo.png", "image/png", clean_logo,
                   hashlib.sha256(raw_logo).hexdigest())
    marked_templates = {**plain_templates, "tecnico": plain_templates["tecnico"]._replace(marca=marked)}
    # D4 (spec 027): with a brand its name is the default author; an `autor` of the draft wins; nothing else changes and Gekko does not sign.
    def as_author(draft, name):
        return {**(draft or {}), "autor": name} if not (draft or {}).get("autor", "").strip() else draft
    rendered_equal = all(
        render_report([], lang, "tecnico", draft, plantillas=marked_templates)
        == render_report([], lang, "tecnico", as_author(draft, marked.nombre), plantillas=plain_templates)
        and "gekko" not in render_report([], lang, "tecnico", draft, plantillas=marked_templates).casefold()
        for lang in ("es", "en") for draft in (None, {"titulo": "Prueba"}, {"autor": "Autor del borrador"}, {"autor": "   "})
    )
    ok("REQ-RPT-058", marked_templates["ejecutivo"].marca is None and marked.limpio == strip_image_metadata(raw_logo)
       and b"LOGO-LOAD-CANARY" not in marked.limpio and Plantilla("prueba", "0" * 64, SELFTEST_TEMPLATE).marca is None
       and report_model([], "es", "tecnico", plantillas=marked_templates)["brand"] == marked
       and ("Autor del borrador", True) == ("Autor del borrador", "Autor del borrador" in render_report([], "es", "tecnico", {"autor": "Autor del borrador"}, plantillas=marked_templates))
       and "Marca de prueba" in render_report([], "es", "tecnico", plantillas=marked_templates) and rendered_equal,
       "a Marca placed on a template photo is the one report_model hands to the renderers: its name is the default author, a draft author wins, nothing else changes and Gekko does not sign")

    # ---- REQ-RPT-072 (spec 027): the issuer brand library, outside the repo, one file per brand
    def tree(path):
        return sorted((str(q.relative_to(path)), q.read_bytes() if q.is_file() and not q.is_symlink() else None) for q in path.rglob("*"))
    lib_png = selftest_png(1, 1, chunks=((b"tEXt", b"LIB-PNG-CANARY"),))
    lib_jpeg = selftest_jpeg(1, 1, segmentos=((0xfe, b"LIB-COM-CANARY"),))
    brand_fields = {"nombre": "Empresa Ficticia"}
    # brand_root: absolute XDG, relative XDG ignored, HOME/.config, resolved through a link
    real_cfg = tmp / "real-cfg"
    real_cfg.mkdir()
    (tmp / "link-cfg").symlink_to(real_cfg, target_is_directory=True)
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp / "link-cfg"), "HOME": str(tmp / "home")}):
        by_link = brand_root()
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "relativa/x", "HOME": str(tmp / "home")}):
        by_relative = brand_root()
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "", "HOME": str(tmp / "home")}):
        by_home = brand_root()
    ok("REQ-RPT-072", by_link == real_cfg and by_relative == by_home == tmp / "home" / ".config",
       "brand_root reads the environment on every call: an absolute XDG_CONFIG_HOME (through its link), else HOME/.config; a relative one is ignored")
    # a missing root: reading never creates it, saving creates one level 0700, a missing parent is a refusal
    fresh = tmp / "fresh"
    fresh.mkdir()
    cfg = fresh / ".config"
    empty_lib = load_brands(cfg)
    missing_parent = _refusal(lambda: save_brand(tmp / "sin-padre" / ".config", None, brand_fields, lib_png, "ninguno"))
    ok("REQ-RPT-072", empty_lib == ({}, []) and not cfg.exists() and missing_parent.kind == "not_regular"
       and "no existe la carpeta de configuración" in str(missing_parent) and not (tmp / "sin-padre").exists(),
       "load_brands on a missing folder is an empty library and creates nothing; a missing config parent is a refusal that creates nothing")
    first_id = save_brand(cfg, None, brand_fields, lib_png, "ninguno")
    modes = {str(q.relative_to(fresh)): stat.S_IMODE(q.stat().st_mode) for q in fresh.rglob("*")}
    ok("REQ-RPT-072", MARCA_ID.fullmatch(first_id) and modes == {".config": 0o700, ".config/gekko": 0o700, ".config/gekko/marcas": 0o700,
                                                                 f".config/gekko/marcas/{first_id}.json": 0o600},
       f"saving into a fresh install creates ~/.config one level 0700, gekko/ and marcas/ 0700 and the brand file 0600 ({modes})")
    brands, notices = load_brands(cfg)
    stored = (cfg / "gekko" / "marcas" / f"{first_id}.json").read_bytes()
    saved = json.loads(stored)
    mark = brands.get(first_id)
    ok("REQ-RPT-072", not notices and mark is not None and list(saved) == ["nombre", "logo"]
       and mark.limpio == strip_image_metadata(lib_png) and b"LIB-PNG-CANARY" not in stored and b"LIB-PNG-CANARY" not in mark.limpio
       and strip_image_metadata(mark.limpio) == mark.limpio and base64.b64decode(saved["logo"]) == mark.limpio
       and mark.nombre == "Empresa Ficticia" and not hasattr(mark, "pie") and not hasattr(mark, "color") and mark.mime == "image/png"
       and mark.logo == first_id and mark.archivo == f"marcas/{first_id}.json" and mark.sha256 == hashlib.sha256(stored).hexdigest(),
       "a created brand keeps normalized fields and only the clean logo (no canary, strip is idempotent); its sha256 is that of the whole file")
    # a JPEG brand; no edit (spec 027 D10: renaming is upload again and delete the old one); a deleted-and-gone id is stale; creating without a logo is invalid
    jpeg_id = save_brand(cfg, None, {"nombre": "Con JPEG"}, lib_jpeg, "ninguno")
    jpeg_mark = load_brands(cfg)[0][jpeg_id]
    before_edit = tree(cfg)
    try:
        save_brand(cfg, first_id, {**brand_fields, "nombre": "Otra Empresa"}, None, mark.sha256)
        edit_refused = False
    except ValueError:
        edit_refused = True
    gone_delete = _refusal(lambda: save_brand(cfg, "1" * 16, None, None, "a" * 64))
    no_logo = _refusal(lambda: save_brand(cfg, None, brand_fields, None, "ninguno"))
    ok("REQ-RPT-072", edit_refused and tree(cfg) == before_edit and jpeg_mark.mime == "image/jpeg" and b"LIB-COM-CANARY" not in jpeg_mark.limpio
       and gone_delete.kind == "stale" and no_logo.kind == "invalid_brand",
       "save_brand has no edit (an id with fields is a ValueError that writes nothing); a JPEG brand is stored clean; deleting an id already gone is stale; creating without a logo is invalid")
    before_bad = tree(cfg)
    bad_saves = [
        ("nombre vacío", {**brand_fields, "nombre": ""}, lib_png), ("nombre 121", {**brand_fields, "nombre": "N" * 121}, lib_png),
        ("pie válido de la 021", {**brand_fields, "pie": {"es": "x", "en": "y"}}, lib_png), ("color válido de la 021", {**brand_fields, "color": "#2b5d8c"}, lib_png),
        ("color #777777", {**brand_fields, "color": "#777777"}, lib_png), ("clave extra", {**brand_fields, "x": 1}, lib_png),
        ("logo SVG", brand_fields, b"<svg onload=alert(1)>"), ("logo GIF", brand_fields, b"GIF89a" + b"\0" * 20),
        ("logo lado 2049", brand_fields, selftest_png(2049, 1)), ("logo sobre tope", brand_fields, selftest_png(1, 1, cola=b"x" * IMAGE_MAX_BYTES)),
        ("logo vacío", brand_fields, b""),
    ]
    bad_kinds = [(label, _refusal(lambda c=c, l=l: save_brand(cfg, None, c, l, "ninguno")).kind) for label, c, l in bad_saves]
    ok("REQ-RPT-072", all(kind == "invalid_brand" or kind == "invalid_image" for _, kind in bad_kinds) and tree(cfg) == before_bad,
       f"every invalid field or logo is refused before anything is written, the library byte for byte equal ({bad_kinds})")
    stale_delete = _refusal(lambda: save_brand(cfg, jpeg_id, None, None, "b" * 64))
    still_there = (cfg / "gekko" / "marcas" / f"{jpeg_id}.json").exists()
    save_brand(cfg, jpeg_id, None, None, jpeg_mark.sha256)
    ok("REQ-RPT-072", stale_delete.kind == "stale" and still_there and not (cfg / "gekko" / "marcas" / f"{jpeg_id}.json").exists()
       and jpeg_id not in load_brands(cfg)[0] and first_id in load_brands(cfg)[0],
       "delete needs the seen fingerprint (an old one is stale and deletes nothing) and removes exactly that file")
    # the largest legal brand: a logo at the limit and a 120-character astral name
    big_logo = selftest_png(1, 1, chunks=((b"IDAT", b"\x00" * (IMAGE_MAX_BYTES - len(selftest_png(1, 1)) - 12)),))
    astral = "\U0001d538" * 120
    big_fields = {"nombre": astral}
    big_id = save_brand(cfg, None, big_fields, big_logo, "ninguno")
    big_bytes = (cfg / "gekko" / "marcas" / f"{big_id}.json").read_bytes()
    big_back = load_brands(cfg)[0].get(big_id)
    ok("REQ-RPT-072", len(big_logo) == IMAGE_MAX_BYTES and len(big_bytes) <= BRAND_FILE_MAX and BRAND_FILE_MAX == 353624
       and big_back is not None and big_back.nombre == astral and big_back.limpio == big_logo,
       f"a brand with a logo at the limit and 120-character astral name is saved and read back valid ({len(big_bytes)} of {BRAND_FILE_MAX} bytes)")
    save_brand(cfg, big_id, None, None, big_back.sha256)
    # load_brands: every broken file is a notice naming its id and never hides the others; foreign names are ignored silently
    hand = tmp / "hand"
    hand_dir = hand / "gekko" / "marcas"
    hand_dir.mkdir(parents=True)
    hand.chmod(0o700)
    good_logo = base64.b64encode(strip_image_metadata(lib_png)).decode()
    def put(ident, text):
        (hand_dir / f"{ident}.json").write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    ids = {n: f"{i:016x}" for i, n in enumerate(("bueno", "cortado", "base64", "metadatos", "claveextra", "repetida", "enlace", "fifo", "carpeta", "grande", "sinlogo", "nan", "imgcortada", "viejo", "sinnombre"), start=1)}
    put(ids["bueno"], json.dumps({"nombre": "Buena", "logo": good_logo}))
    put(ids["cortado"], json.dumps({"nombre": "Cortada", "logo": good_logo})[:30])
    put(ids["base64"], json.dumps({"nombre": "B64", "logo": "###no-base64###"}))
    put(ids["metadatos"], json.dumps({"nombre": "Meta", "logo": base64.b64encode(lib_png).decode()}))
    put(ids["claveextra"], json.dumps({"nombre": "Extra", "logo": good_logo, "x": 1}))
    put(ids["repetida"], '{"nombre": "A", "nombre": "B", "logo": "%s"}' % good_logo)
    (tmp / "afuera.json").write_text(json.dumps({"nombre": "Afuera", "logo": good_logo}))
    (hand_dir / f"{ids['enlace']}.json").symlink_to(tmp / "afuera.json")
    os.mkfifo(hand_dir / f"{ids['fifo']}.json")
    (hand_dir / f"{ids['carpeta']}.json").mkdir()
    put(ids["grande"], b"{" + b" " * BRAND_FILE_MAX + b"}")
    put(ids["sinlogo"], json.dumps({"nombre": "Sin logo"}))
    put(ids["nan"], '{"nombre": "N", "logo": "%s", "color": NaN}' % good_logo)
    put(ids["imgcortada"], json.dumps({"nombre": "Cortada", "logo": base64.b64encode(strip_image_metadata(lib_png)[:-5]).decode()}))
    # spec 027 D7: an older file with `pie`/`color` (hostile or not) is a valid brand; both keys are ignored
    put(ids["viejo"], json.dumps({"nombre": "Pálida", "logo": good_logo, "color": "#000000;}body{", "pie": {"es": "</tfoot><b>x", "en": "\u2028"}}))
    put(ids["sinnombre"], json.dumps({"nombre": "", "logo": good_logo}))
    (hand_dir / ".0000000000000099.json.abcd.tmp").write_text("temporal")
    (hand_dir / "ajeno.json").write_text("{}")
    (hand_dir / "LOGO.PNG").write_text("x")
    started = _monotonic()
    hand_brands, hand_notices = load_brands(hand)
    broken_ids = [i for n, i in ids.items() if n not in ("bueno", "viejo")]
    reason = lambda name: next(n for n in hand_notices if ids[name] in n)
    ok("REQ-RPT-072", "su logo no es válido" in reason("imgcortada")
       and not any("su logo no es válido" in reason(n) for n in ("claveextra", "sinnombre")),
       "a truncated image is blamed on the logo and a bad name or extra key names its own field")
    old_mark = hand_brands.get(ids["viejo"])
    ok("REQ-RPT-072", list(hand_brands) == [ids["bueno"], ids["viejo"]] and old_mark is not None and old_mark.nombre == "Pálida"
       and "</tfoot>" not in repr(old_mark) and "body{" not in repr(old_mark) and len(hand_notices) == len(broken_ids)
       and all(any(i in n for n in hand_notices) for i in broken_ids) and _monotonic() - started < 2
       and not any(token in " ".join(hand_notices) for token in ("tmp", "ajeno", "LOGO", "afuera", "0000000000000099")),
       f"a truncated, undecodable, metadata-carrying, extra-key, duplicate-key, link, FIFO, directory, oversize, logo-less or NaN file is a notice naming its id only; the good one and an older one with hostile pie/color load (those keys ignored); foreign names are ignored ({hand_notices})")
    # sixteen at most, counted under the lock; a hand-planted seventeenth is read as a notice
    many = tmp / "many"
    for index in range(MARCAS_MAX):
        save_brand(many if many.exists() else (many.mkdir() or many), None, {"nombre": f"M{index}"}, lib_png, "ninguno")
    before_many = tree(many)
    seventeenth = _refusal(lambda: save_brand(many, None, {"nombre": "M17"}, lib_png, "ninguno"))
    ok("REQ-RPT-072", seventeenth.kind == "invalid_brand" and tree(many) == before_many and len(load_brands(many)[0]) == MARCAS_MAX,
       "the seventeenth brand is refused under the lock and nothing is written")
    (many / "gekko" / "marcas" / ("f" * 16 + ".json")).write_bytes(stored)
    capped, cap_notices = load_brands(many)
    ok("REQ-RPT-072", len(capped) == MARCAS_MAX and len(cap_notices) == 1 and "17" in cap_notices[0],
       "17 valid files give 16 read and one notice")
    # links, FIFOs and directories are never followed or replaced; a failed replace leaves the old bytes and no temp
    guard = tmp / "guard"
    save_brand(guard, None, brand_fields, lib_png, "ninguno")
    marks_dir = guard / "gekko" / "marcas"
    guard_id = next(iter(load_brands(guard)[0]))
    guard_hash = load_brands(guard)[0][guard_id].sha256
    before_guard = tree(guard)
    real_replace = os.replace
    def failing_replace(*args, **kwargs):
        raise OSError(5, "boom")
    os.replace = failing_replace
    try:
        failed = _refusal(lambda: save_brand(guard, None, {**brand_fields, "nombre": "Nuevo"}, lib_png, "ninguno"))
    finally:
        os.replace = real_replace
    ok("REQ-RPT-072", failed.kind == "not_regular" and tree(guard) == before_guard,
       "a replace that fails midway leaves the previous brand byte for byte and no temp file")
    planted = {}
    for plant in ("enlace", "fifo", "carpeta"):
        victim = tmp / f"victima-{plant}"
        victim.write_text("INTACTO")
        target = marks_dir / ("2" * 16 + ".json")
        if plant == "enlace":
            target.symlink_to(victim)
        elif plant == "fifo":
            os.mkfifo(target)
        else:
            target.mkdir()
        planted[plant] = (_refusal(lambda: save_brand(guard, "2" * 16, None, None, "a" * 64)).kind, victim.read_text())
        target.unlink() if target.is_symlink() or plant == "fifo" else target.rmdir()
    link_root = tmp / "link-lib"
    link_root.mkdir()
    (link_root / "gekko").symlink_to(tmp / "victima-enlace", target_is_directory=True)
    through_link = _refusal(lambda: save_brand(link_root, None, brand_fields, lib_png, "ninguno"))
    link_load = load_brands(link_root)
    ok("REQ-RPT-072", all(value == ("not_regular", "INTACTO") for value in planted.values())
       and through_link.kind == "not_regular" and link_load[0] == {} and link_load[1],
       "a link, FIFO or directory planted as <id>.json is refused without touching its target; a linked gekko/ is never followed")
    # ---- spec 027 D6 (T13): the brand chosen for a report is one file of the workspace, `.gekko-web/marca-elegida` (16 hex, or empty = Gekko)
    choice_ws = tmp / "choice-ws"
    choice_ws.mkdir()
    choice_file = choice_ws / ".gekko-web" / "marca-elegida"
    choice_id = "a1b2c3d4e5f60718"
    absent_choice = read_brand_choice(choice_ws)
    ok("REQ-RPT-058", absent_choice == (None, "ninguno", "") and not (choice_ws / ".gekko-web").exists(),
       "read_brand_choice on a workspace with no choice is (None, ninguno, no notice) and creates nothing")
    save_brand_choice(choice_ws, choice_id, "ninguno")
    sha_of = lambda data: hashlib.sha256(data).hexdigest()
    ok("REQ-RPT-058", choice_file.read_bytes() == choice_id.encode() and stat.S_IMODE(choice_file.stat().st_mode) == 0o600
       and read_brand_choice(choice_ws) == (choice_id, sha_of(choice_id.encode()), "") and sorted(os.listdir(choice_file.parent)) == ["marca-elegida"],
       "a saved choice is the 16 hex only (0600, no newline), reads back with the sha256 of the file, and leaves no temp file")
    stale_choice = _refusal(lambda: save_brand_choice(choice_ws, "", "0" * 64))
    bad_choice = _refusal(lambda: save_brand_choice(choice_ws, "xyz", sha_of(choice_id.encode())))
    save_brand_choice(choice_ws, "", sha_of(choice_id.encode()))
    ok("REQ-RPT-058", stale_choice.kind == "stale" and bad_choice.kind == "invalid_brand" and choice_file.read_bytes() == b""
       and read_brand_choice(choice_ws) == ("", sha_of(b""), ""),
       "an old fingerprint is stale and a malformed id invalid (nothing written); an empty file is Gekko, chosen on purpose")
    shaped = {}
    for label, data in (("mayúsculas", choice_id.upper().encode()), ("no hex", b"zzzzzzzzzzzzzzzz"), ("15", choice_id[:-1].encode())):
        choice_file.write_bytes(data)
        shaped[label] = read_brand_choice(choice_ws)
    choice_file.write_bytes(choice_id.encode() + b"\n")  # 17 bytes: over the cap of the reader
    over = read_brand_choice(choice_ws)  # a trailing newline makes it 17 bytes: the same over-the-cap notice
    ok("REQ-RPT-058", all(v[0] is None and v[1] == sha_of(d) and "no es válida" in v[2] for (k, v), d in zip(shaped.items(), (choice_id.upper().encode(), b"zzzzzzzzzzzzzzzz", choice_id[:-1].encode())))
       and over[0] is None and over[1] == "ninguno" and "tamaño máximo" in over[2],
       "a choice file without the shape (upper case, not hex, 15 characters) is a notice with its own hash (the page can replace it); 17 bytes (a trailing newline) is a notice with ninguno")
    planted_choice = {}
    victim_choice = tmp / "victima-eleccion"
    victim_choice.write_text("INTACTO")
    for plant in ("enlace", "fifo", "carpeta"):
        choice_file.unlink() if choice_file.exists() or choice_file.is_symlink() else None
        if plant == "enlace":
            choice_file.symlink_to(victim_choice)
        elif plant == "fifo":
            os.mkfifo(choice_file)
        else:
            choice_file.mkdir()
        planted_choice[plant] = (read_brand_choice(choice_ws), _refusal(lambda: save_brand_choice(choice_ws, choice_id, "ninguno")).kind, victim_choice.read_text())
        choice_file.unlink() if plant != "carpeta" else choice_file.rmdir()
    ok("REQ-RPT-058", all(v[0][0] is None and v[0][1] == "ninguno" and v[0][2] and v[1] in ("not_regular", "stale") and v[2] == "INTACTO" for v in planted_choice.values()),
       "a link, FIFO or directory planted as marca-elegida is a notice with ninguno and a refusal to save; its target is never read or written")
    ok("REQ-RPT-058", effective_brand(None, "", None) == "" and effective_brand(None, "", {"marca": choice_id}) == choice_id
       and effective_brand("", "", {"marca": choice_id}) == "" and effective_brand(choice_id, "", {"marca": "b" * 16}) == choice_id
       and effective_brand(None, "no válida", {"marca": choice_id}) is None,
       "the effective choice is the workspace file, then the `marca` of an older draft, then Gekko; a file that is there but invalid is None")
    # a current file over the reader's cap is too_large (409), never the hash of a prefix; replace_file with data None deletes under the same check
    oversize = tmp / "oversize"
    oversize.mkdir()
    (oversize / "algo.txt").write_bytes(b"x" * 11)
    dfd = os.open(oversize, os.O_RDONLY | os.O_DIRECTORY)
    try:
        too_big = _refusal(lambda: replace_file(dfd, "algo.txt", b"nuevo", hashlib.sha256(b"x" * 10).hexdigest(), 10))
        replace_file(dfd, "algo.txt", None, hashlib.sha256(b"x" * 11).hexdigest(), 11)
        deleted_ok = not (oversize / "algo.txt").exists()
        replace_file(dfd, "nuevo.txt", b"hola", "ninguno", 10, check=lambda fd: None)
        checked = _refusal(lambda: replace_file(dfd, "otro.txt", b"x", "ninguno", 10, check=lambda fd: (_ for _ in ()).throw(Refusal("invalid", "no"))))
    finally:
        os.close(dfd)
    ok("REQ-RPT-072", too_big.kind == "too_large" and deleted_ok and (oversize / "nuevo.txt").read_bytes() == b"hola"
       and stat.S_IMODE((oversize / "nuevo.txt").stat().st_mode) == 0o600 and checked.kind == "invalid" and not (oversize / "otro.txt").exists()
       and sorted(q.name for q in oversize.iterdir()) == ["nuevo.txt"],
       "replace_file: a current file over its reader's cap is too_large, None deletes under the same check, check() runs under the lock and a refusal writes nothing")
    # the real library is never touched by the selftest
    ok("REQ-RPT-072", tmp in brand_root().parents and Path(os.environ["HOME"]) == tmp / "home" and brand_root() == tmp / "xdg",
       "the selftest runs with XDG_CONFIG_HOME and HOME inside its tmp")

    # ---- REQ-RPT-048 (spec 027): the draft's `marca` key is the id of a brand, nothing else
    draft_ok = [validate_draft(t, json.dumps({"marca": "0123456789abcdef"}).encode()) == {"marca": "0123456789abcdef"} for t in BUILTIN]
    draft_bad = {}
    for label, value in (("mayúsculas", "0123456789ABCDEF"), ("15", "0123456789abcde"), ("17", "0123456789abcdef0"), ("ruta", "../x"), ("vacío", ""),
                         ("número", 7), ("lista", ["0123456789abcdef"]), ("nulo", None), ("salto", "0123456789abcde\n")):
        draft_bad[label] = _refusal(lambda v=value: validate_draft("tecnico", json.dumps({"marca": v}).encode())).kind
    ok("REQ-RPT-048", all(draft_ok) and set(draft_bad.values()) == {"invalid_draft"} and len(draft_bad) == 9,
       f"the draft key `marca` accepts exactly a 16-hex brand id on any template and refuses every other value ({draft_bad})")

    # REQ-RPT-055: rejection matrix and safe directory loading, independent of rendering.
    builtin_templates, builtin_errors = load_templates()
    ok("REQ-RPT-055", set(builtin_templates) == set(BUILTIN) and not builtin_errors
       and all(len(t.sha256) == 64 for t in builtin_templates.values()),
       "the two built-in template files load with their byte sha256")
    template_data = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(dir=tmp) as temp:
        template_dir = Path(temp)
        for builtin in BUILTIN:
            shutil.copyfile(TEMPLATES_DIR / f"{builtin}.json", template_dir / f"{builtin}.json")
        (template_dir / "prueba.json").write_text(json.dumps(SELFTEST_TEMPLATE, ensure_ascii=False), encoding="utf-8")
        todo_template = copy.deepcopy(SELFTEST_TEMPLATE)
        todo_template["etiqueta"] = "Todo Campos"  # spec 062a (REQ-RPT-099): labels are unique; the all-fields fixture needs its own, it only adds fields to «Prueba»
        todo_findings = next(s for s in todo_template["secciones"] if "hallazgos" in s)
        todo_findings["hallazgos"] = {"tabla": ["id", "title", "severity", "target", "cvss", "cwe", "cve"],
                                         "ficha": "completa", "campos": list(_FINDING_FIELDS)}
        (template_dir / "todo.json").write_text(json.dumps(todo_template, ensure_ascii=False), encoding="utf-8")
        test_templates, test_errors = load_templates(template_dir)
        ok("REQ-RPT-055", set(test_templates) == {"tecnico", "ejecutivo", "prueba", "todo"} and not test_errors,
           "SELFTEST_TEMPLATE and the all-fields template load from data files")
        fixture = [{"id": "F-T7-A", "title": "Finding A", "severity": "high", "status": "confirmed", "corroboration": "CANARY-CORROBORATION", "target": "lab",
                    "summary": "CANARY-SUMMARY", "impact": "CANARY-IMPACT", "remediation": "CANARY-REMEDIATION", "cvss": "8.1",
                    "cvss_vector": "CANARY-VECTOR", "cvss_justification": "CANARY-JUSTIFICATION", "cwe": "CWE-79", "cve": "CVE-2024-0001",
                    "blocker": "CANARY-BLOCKER", "evidence": {"command": "CANARY-COMMAND", "artifact": "CANARY-ARTIFACT", "output": "CANARY-OUTPUT"},
                    "repro": ["CANARY-REPRO"]},
                   {"id": "F-T7-B", "title": "Finding B", "severity": "medium", "status": "triaged", "target": "lab-b"},
                   {"id": "F-T7-C", "title": "Finding C", "severity": "confirmed", "status": "confirmed", "target": "lab-c"},
                   {"id": "F-T7-D", "title": "Finding D", "severity": "low", "status": "refuted", "target": "lab-d", "corroboration": "no"},
                   {"id": "F-T7-E", "title": "Finding E", "severity": "critical", "status": "needs_validation", "target": "lab-e", "blocker": "CANARY-ONLY-BLOCKER", "corroboration": "no"},
                   {"id": "F-T7-G", "title": "Finding G", "severity": "low", "status": "hypothesis", "target": "lab-g", "corroboration": "no"},
                   {"id": "F-T7-F", "title": "Finding F", "severity": "critical", "status": "confirmed", "corroboration": "corroborated", "target": "lab-f", "kb": ["KB-CANARY"]}]
        es = render_report(fixture, "es", "prueba", {"resumen": "RESUMEN-DRAFT", "recomendaciones": "CANARY-RECOMMENDATION"}, plantillas=test_templates)
        en = render_report(fixture, "en", "prueba", {"resumen": "RESUMEN-DRAFT", "recomendaciones": "CANARY-RECOMMENDATION"}, plantillas=test_templates)
        headings = [f"## {i:02d} {title}" for i, title in enumerate(("Prioridades", "Recomendaciones", "Hallazgos y remediación", "Resumen"), 1)]
        ok("REQ-RPT-056", all(h in es for h in headings) and es.index(headings[1]) < es.index(headings[2]) < es.index(headings[3])
           and "## 01 Priorities" in en and "Security priorities" in en and "Prioridades de seguridad" in es
           and "| ID | Severidad | CWE |" in es and "CANARY-REMEDIATION" in es and "CANARY-CORROBORATION" not in es
           and "CANARY-COMMAND" not in es and "CANARY-ARTIFACT" not in es and "CANARY-OUTPUT" not in es
           and "CANARY-REPRO" not in es and "CANARY-SUMMARY" not in es and "CANARY-IMPACT" not in es,
           "AC4 prueba template changes texts, section order, table columns and selected fields visibly")
        tech = render_report(fixture, "en", "tecnico", plantillas=test_templates)
        ok("REQ-RPT-056", all(v in tech for v in ("CANARY-SUMMARY", "CANARY-IMPACT", "CANARY-REMEDIATION", "CANARY-COMMAND", "CANARY-ARTIFACT", "CANARY-OUTPUT", "CANARY-REPRO")),
           "Technical template retains the fields omitted by prueba as a control")
        todo = render_report(fixture, "en", "todo", plantillas=test_templates)
        ok("REQ-RPT-056", all(v in todo for v in ("| ID | Title | Severity | Target | CVSS | CWE | CVE |", "CANARY-SUMMARY", "CANARY-IMPACT", "CANARY-REMEDIATION", "CANARY-VECTOR", "CANARY-JUSTIFICATION", "CWE-79", "CVE-2024-0001", "CANARY-COMMAND", "CANARY-ARTIFACT", "CANARY-OUTPUT", "CANARY-REPRO"))
           and "CANARY-BLOCKER" not in todo,
           "todo renders each selected table column and reportable field; confirmed-row blocker history stays hidden")
        blocker_fields = report_fields(fixture[4], "en", ("blocker",))[2]
        ok("REQ-RPT-056", any(label == "Blocker" and value == "CANARY-ONLY-BLOCKER" for _, label, value in blocker_fields)
           and "F-T7-E" not in todo,
           "blocker is a known field for a validation-required row but that non-included row stays out of the report")
        selected_ids = {row["id"] for row in included(fixture)}
        ok("REQ-RPT-056", selected_ids == {"F-T7-A", "F-T7-F"} and all(f"{fid}" in todo for fid in selected_ids)
           and all(f"F-T7-{letter}" not in todo for letter in "BCDEG") and "KB-CANARY" not in todo,
           "all sections and fields still show only included IDs and never KB")
        original_included = included
        calls = []
        def counted_included(rows, *args):
            calls.append(rows)
            return original_included(rows, *args)
        with mock.patch("findings_pkg.report.included", side_effect=counted_included):
            report_model(fixture, "en", "todo", plantillas=test_templates)
        ok("REQ-RPT-056", calls == [fixture], "report_model calls included(rows) exactly once")
        review_notices = ("Documento sujeto a revisión", "Document subject to review")
        notices_ok = all("notice" not in DOC[lang] and not any(n in render_report(fixture, lang, name, plantillas=test_templates) for n in review_notices)
                         for lang in LABELS for name in test_templates)
        ok("REQ-RPT-056", notices_ok, "no language and no valid template produces the fixed review notice (spec 027 D8)")
        model = report_model(fixture, "en", "prueba", plantillas=test_templates)
        ok("UI", model["accent"] == "azul" and "**Critical:** 1" in en and "**Críticas:** 1" in es,
           "selected palette name and template count labels are visible in the projection")
        hostile_values = ("`", "|", "## ", "](http://x)", "![a](http://x)", "</style>", "<script>", "javascript:alert(1)", "x) Tj ET BT /F1 99 Tf (y)")
        hostile_ok = True
        line_fields = ("antetitulo", "titulo", "cliente", "autor", "periodo", "version", "clasificacion")
        for field in line_fields:
            for i, payload in enumerate(hostile_values):
                marker = f"ZQX{i}"
                hostile = f"{marker}{payload}{marker}"
                hostile_template = copy.deepcopy(SELFTEST_TEMPLATE)
                hostile_template["textos"]["en"][field] = hostile
                try:
                    hostile_valid = validate_template("hostile", json.dumps(hostile_template, ensure_ascii=False).encode())
                except Refusal:
                    hostile_ok = False
                    continue
                hostile_map = {**test_templates, "hostile": Plantilla("hostile", "0" * 64, hostile_valid)}
                output = render_report(fixture, "en", "hostile", plantillas=hostile_map)
                outside = _CODE_SPAN.sub("", output)
                outside = re.sub(r"(?ms)^(`{3,})\n.*?\n\1$", "", outside)
                expected_hostile = hostile.upper() if field == "antetitulo" else hostile
                hostile_ok = hostile_ok and marker in output and marker not in outside
        for i, payload in enumerate(hostile_values):
            marker = f"ZQXLABEL{i}"
            hostile = f"{marker}{payload}{marker}"
            allowed = hostile[0].isalpha() and all(c.isalnum() or c in _LABEL_PUNCT for c in hostile)
            for field in ("subtitulo", "section-title"):
                hostile_template = copy.deepcopy(SELFTEST_TEMPLATE)
                if field == "subtitulo":
                    hostile_template["textos"]["en"][field] = hostile
                else:
                    hostile_template["secciones"][0]["titulo"]["en"] = hostile
                try:
                    hostile_valid = validate_template("hostile", json.dumps(hostile_template, ensure_ascii=False).encode())
                    accepted = True
                except Refusal:
                    hostile_valid, accepted = None, False
                hostile_ok = hostile_ok and accepted == allowed
                if accepted:
                    hostile_map = {**test_templates, "hostile": Plantilla("hostile", "0" * 64, hostile_valid)}
                    hostile_ok = hostile_ok and marker in render_report(fixture, "en", "hostile", plantillas=hostile_map)
        for field, payload in (("titulo", "linea\nquebrada"), ("cliente", "línea\u2028hostil"), ("autor", "control\x01")):
            marker = f"ZQX-NONPRINT-{field}"
            hostile_template = copy.deepcopy(SELFTEST_TEMPLATE)
            hostile_template["textos"]["en"][field] = f"{marker}{payload}{marker}"
            try:
                validate_template("hostile", json.dumps(hostile_template, ensure_ascii=False).encode())
                hostile_ok = False
            except Refusal:
                pass
        ok("REQ-RPT-056", hostile_ok, "printable hostile template lines stay inside Markdown code spans")
        forbidden = ("eval(", "exec(", "format_map", "Template(", "importlib", ".format(")
        sources = (inspect.getsource(validate_template), inspect.getsource(load_templates), inspect.getsource(report_model), inspect.getsource(render_report))
        with mock.patch("socket.socket", side_effect=AssertionError("socket opened")):
            socket_free = load_templates(template_dir)[0].keys() == test_templates.keys() and bool(render_report(fixture, "en", "todo", plantillas=test_templates))
        ok("REQ-RPT-056", not any(token in source for source in sources for token in forbidden) and socket_free,
           "template loading and rendering use no dynamic evaluation or sockets")
    bad_templates = [
        ("json roto", b"{", "json: no es JSON válido"), ("no utf8", b"\xff", "json: no es UTF-8"),
        ("clave repetida", b'{"etiqueta":"a","etiqueta":"b"}', "json: clave repetida etiqueta"),
        ("constante", json.dumps(template_data).replace('"acento": "grafito"', '"acento": NaN').encode(), "json: constante no estándar NaN"),
        ("clave raíz", {**template_data, "aviso": "falso"}, "raíz.aviso"), ("clave kb", {**template_data, "kb": []}, "raíz.kb"),
        ("clave comentarios", {**template_data, "comentarios": []}, "raíz.comentarios"), ("clave interna", {**template_data, "__class__": "x"}, "raíz.__class__"),
        ("idioma", {**template_data, "textos": {**template_data["textos"], "fr": {}}}, "textos.fr"),
        ("etiqueta charset", {**template_data, "etiqueta": "- lista"}, "etiqueta"),
        ("rótulo control", {**template_data, "etiqueta": "Texto\nhostil"}, "etiqueta"),
        ("etiqueta larga", {**template_data, "etiqueta": "A" * 25}, "etiqueta"),
        ("texto largo", {**template_data, "textos": {**template_data["textos"], "es": {**template_data["textos"]["es"], "titulo": "x" * 121}}}, "textos.es.titulo"),
        ("texto U2028", {**template_data, "textos": {**template_data["textos"], "es": {**template_data["textos"]["es"], "titulo": "línea\u2028hostil"}}}, "textos.es.titulo"),
        ("secciones límite", {**template_data, "secciones": template_data["secciones"] * 3}, "secciones"),
        ("trece secciones", {**template_data, "secciones": template_data["secciones"] + [template_data["secciones"][0]] * 7}, "secciones"),
        ("sin hallazgos", {**template_data, "secciones": template_data["secciones"][:-2]}, "secciones"),
        ("prosa una línea", {**template_data, "secciones": [{**template_data["secciones"][0], "prosa": "titulo"}, *template_data["secciones"][1:]]}, "secciones.0.prosa"),
        ("prosa fuera borrador", {**template_data, "borrador": [k for k in template_data["borrador"] if k != "resumen"]}, "secciones.0.prosa"),
        ("campos repetidos", {**template_data, "secciones": [*template_data["secciones"][:4], {**template_data["secciones"][4], "hallazgos": {"ficha": "completa", "campos": ["impact", "impact"]}}, *template_data["secciones"][5:]]}, "secciones.4.hallazgos.campos"),
        ("campo kb", {**template_data, "secciones": [*template_data["secciones"][:4], {**template_data["secciones"][4], "hallazgos": {"ficha": "completa", "campos": ["kb"]}}, *template_data["secciones"][5:]]}, "secciones.4.hallazgos.campos"),
        ("ficha corta cvss", {**template_data, "secciones": [*template_data["secciones"][:4], {**template_data["secciones"][4], "hallazgos": {"ficha": "corta", "campos": ["cvss"]}}, *template_data["secciones"][5:]]}, "secciones.4.hallazgos.campos"),
        ("aviso plantilla", {**template_data, "secciones": [*template_data["secciones"][:4], {**template_data["secciones"][4], "aviso": "falso"}, *template_data["secciones"][5:]]}, "secciones.4.aviso"),
        ("acento", {**template_data, "acento": "#ff0000"}, "acento"), ("acento desconocido", {**template_data, "acento": "rojo"}, "acento"),
        ("notice raíz", {**template_data, "notice": "variable"}, "raíz.notice"),
    ]
    for label_, value, expected in bad_templates:
        raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
        try:
            validate_template("invalida", raw)
            refused = False
        except Refusal as e:
            refused = "invalida.json" in str(e) and expected in str(e) and "Plantilla" in str(e)
        ok("REQ-RPT-055", refused, f"invalid template {label_!r} is refused naming invalida.json and {expected}")
    for bad_name in ("A", "a.b", "a\"b", "ñ", "../x"):
        try:
            validate_template(bad_name, json.dumps(template_data).encode())
            refused = False
        except Refusal as e:
            refused = f"{bad_name}.json" in str(e) and "nombre" in str(e)
        ok("REQ-RPT-055", refused, f"invalid template name {bad_name!r} is named in the rejection")
    try:
        validate_template("invalida", b" " * (TEMPLATE_MAX_BYTES + 1))
        refused = False
    except Refusal as e:
        refused = "invalida.json" in str(e) and "archivo" in str(e)
    ok("REQ-RPT-055", refused, "oversized template rejection names invalida.json and archivo")
    with tempfile.TemporaryDirectory(dir=tmp) as temp:
        folder = Path(temp) / "templates"
        folder.mkdir()
        shutil.copyfile(TEMPLATES_DIR / "tecnico.json", folder / "tecnico.json")
        shutil.copyfile(TEMPLATES_DIR / "ejecutivo.json", folder / "ejecutivo.json")
        invalid_path = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
        invalid_path["kb"] = []
        (folder / "invalid.json").write_text(json.dumps(invalid_path), encoding="utf-8")
        _, invalid_errors = load_templates(folder)
        ok("REQ-RPT-055", any("invalid.json" in e and "raíz.kb" in e for e in invalid_errors),
           "loader preserves the invalid template filename and offending key path")
        (folder / "extra.json").write_bytes(b"{}")
        (folder / "large.json").write_bytes(b" " * (TEMPLATE_MAX_BYTES + 1))
        os.mkfifo(folder / "fifo.json")
        (folder / "link.json").symlink_to(folder / "tecnico.json")
        loaded, load_errors = load_templates(folder)
        named_bad_files = ("invalid.json", "extra.json", "large.json", "fifo.json", "link.json")
        ok("REQ-RPT-055", set(loaded) == set(BUILTIN)
           and all(any(filename in error for error in load_errors) for filename in named_bad_files)
           and all("Plantilla " in e and ":" in e for e in load_errors),
           "regular files load while malformed, oversized, linked and FIFO templates are rejected with named errors")
        for i in range(17): shutil.copyfile(TEMPLATES_DIR / "tecnico.json", folder / f"extra-{i:02}.json")
        _, overflow_errors = load_templates(folder)
        ok("REQ-RPT-055", any("máximo de 16" in e for e in overflow_errors), "the loader caps discovered templates at sixteen")
        missing, missing_errors = load_templates(folder / "absent")
        ok("REQ-RPT-055", not missing and any("falta la plantilla incorporada tecnico.json" in e for e in missing_errors), "a missing template directory reports missing built-ins")
        linked_dir = Path(temp) / "linked-dir"
        linked_dir.symlink_to(folder, target_is_directory=True)
        linked, linked_errors = load_templates(linked_dir)
        ok("REQ-RPT-055", not linked and linked_errors, "a symlink template directory is rejected")

    cli_root = tmp / "template-cli"
    cli_code = cli_root / "code"
    cli_templates = cli_code / "report-templates"
    cli_templates.mkdir(parents=True)
    shutil.copy2(Path(__file__), cli_code / "findings.py")
    shutil.copytree(Path(__file__).resolve().parent / "findings_pkg", cli_code / "findings_pkg")
    for builtin in BUILTIN:
        shutil.copyfile(TEMPLATES_DIR / f"{builtin}.json", cli_templates / f"{builtin}.json")
    prueba = json.loads((cli_templates / "tecnico.json").read_text(encoding="utf-8"))
    prueba["etiqueta"] = "Prueba"
    prueba["textos"]["es"]["antetitulo"] = "Informe de prueba"
    prueba["textos"]["en"]["antetitulo"] = "Test report"
    prueba["borrador"].remove("metodologia")
    prueba["secciones"] = [s for s in prueba["secciones"] if s.get("prosa") != "metodologia"]
    (cli_templates / "prueba.json").write_text(json.dumps(prueba, ensure_ascii=False), encoding="utf-8")
    cli_ledger = cli_root / "ledger.jsonl"
    _save(cli_ledger, [])
    cli_script = cli_code / "findings.py"
    valid_cli = subprocess.run([sys.executable, str(cli_script), "render", "--ledger", str(cli_ledger), "--tipo", "prueba", "--lang", "es"], capture_output=True, text=True)
    valid_cli_en = subprocess.run([sys.executable, str(cli_script), "render", "--ledger", str(cli_ledger), "--tipo", "prueba", "--lang", "en"], capture_output=True, text=True)
    ok("REQ-RPT-049", valid_cli.returncode == valid_cli_en.returncode == 0 and "INFORME DE PRUEBA" in valid_cli.stdout and "TEST REPORT" in valid_cli_en.stdout,
       "CLI loads a file-only template named prueba")
    bad_cli = [subprocess.run([sys.executable, str(cli_script), "render", "--ledger", str(cli_ledger), "--tipo", name], capture_output=True, text=True)
               for name in ("otro", "tecnico.json", "../x")]
    ok("REQ-RPT-049", all(p.returncode != 0 and not p.stdout and "válidas: tecnico, ejecutivo, prueba" in p.stderr for p in bad_cli),
       "CLI rejects unknown and non-slug template names without output and lists valid templates")
    draft_path = cli_root / "draft.json"
    draft_path.write_text(json.dumps({"resumen": "CLI draft"}), encoding="utf-8")
    draft_cli = subprocess.run([sys.executable, str(cli_script), "render", "--ledger", str(cli_ledger), "--tipo", "prueba", "--borrador", str(draft_path)], capture_output=True, text=True)
    draft_path.write_text(json.dumps({"metodologia": "not in prueba"}), encoding="utf-8")
    invalid_draft_cli = subprocess.run([sys.executable, str(cli_script), "render", "--ledger", str(cli_ledger), "--tipo", "prueba", "--borrador", str(draft_path)], capture_output=True, text=True)
    ok("REQ-RPT-049", draft_cli.returncode == 0 and "CLI draft" in draft_cli.stdout and invalid_draft_cli.returncode != 0 and not invalid_draft_cli.stdout,
       "CLI validates drafts against the selected template's allowed fields")
    # spec 027 D6: render --tipo takes the brand the workspace chose (file next to the ledger), with or without --borrador; the draft `marca` of before is the fallback
    cli_brand_id = save_brand(None, None, {"nombre": "Marca de la CLI"}, lib_png, "ninguno")
    (cli_root / "eleccion").mkdir()
    cli_choice_ledger = cli_root / "eleccion" / "ledger.jsonl"
    _save(cli_choice_ledger, [])
    cli_render = lambda *extra: subprocess.run([sys.executable, str(cli_script), "render", "--ledger", str(cli_choice_ledger), "--tipo", "prueba", "--lang", "en", *extra], capture_output=True, text=True)
    plain_choice = cli_render()
    save_brand_choice(cli_root / "eleccion", cli_brand_id, "ninguno")
    chosen_choice = cli_render()
    draft_path.write_text(json.dumps({"resumen": "CLI draft"}), encoding="utf-8")
    chosen_with_draft = cli_render("--borrador", str(draft_path))
    save_brand_choice(cli_root / "eleccion", "", sha_of(cli_brand_id.encode()))
    gekko_again = cli_render()
    (cli_root / "eleccion" / ".gekko-web" / "marca-elegida").unlink()
    draft_path.write_text(json.dumps({"marca": cli_brand_id}), encoding="utf-8")
    old_draft = cli_render("--borrador", str(draft_path))
    (cli_root / "eleccion" / ".gekko-web" / "marca-elegida").write_text("basura")
    broken_choice = cli_render()
    ok("REQ-RPT-049", "Marca de la CLI" not in plain_choice.stdout and "Marca de la CLI" in chosen_choice.stdout and "Marca de la CLI" in chosen_with_draft.stdout and "CLI draft" in chosen_with_draft.stdout
       and gekko_again.stdout == plain_choice.stdout and "Marca de la CLI" in old_draft.stdout and broken_choice.returncode != 0 and not broken_choice.stdout and "no es válida" in broken_choice.stderr,
       "render --tipo reads the workspace's choice with or without --borrador (empty = Gekko), falls back to the `marca` of an older draft, and an invalid choice file is a non-zero exit without output")

    def ok_unless_root(req: str, cond: bool, desc: str) -> None:
        """A case that is vacuous as root (the chown paths only run for root): say so instead of counting it."""
        if os.getuid() == 0:
            print(f"skip {req} {desc} (running as root: NOT checked)")
        else:
            ok(req, cond, desc)

    # REQ-LED-007: canonical fingerprints and compare-before-write.
    sample = {"id": "F-1", "status": "hypothesis", "title": "x"}
    ok("REQ-LED-007", fingerprint(sample) == fingerprint(dict(reversed(list(sample.items())))),
       "fingerprint ignores key order")
    ok("REQ-LED-007", fingerprint(sample) != fingerprint({**sample, "title": "y"}),
       "fingerprint changes with row content")
    stale = tmp / "stale.jsonl"
    _save(stale, [sample])
    stale_before = stale.read_bytes()
    try:
        set_row(stale, "F-1", status="triaged", expect="stale")
        stale_refusal = None
    except Refusal as error:
        stale_refusal = error.kind
    ok("REQ-LED-007", stale_refusal == "stale" and stale.read_bytes() == stale_before,
       "stale expected fingerprint refuses without writing")
    for kind, rows, fid, state, kwargs in (
            ("no_corroboration", [sample], "F-1", "confirmed", {}),
            ("no_blocker", [sample], "F-1", "needs_validation", {}),
            ("not_unique", [sample, sample], "F-1", "triaged", {}),
            ("corrupt", None, "F-1", "triaged", {})):
        target = tmp / f"{kind}.jsonl"
        target.write_bytes(b"not-json\n" if rows is None else "".join(json.dumps(r) + "\n" for r in rows).encode())
        try:
            set_row(target, fid, status=state, **kwargs)
            actual_kind = None
        except Refusal as error:
            actual_kind = error.kind
        ok("REQ-LED-003" if kind in ("no_corroboration", "no_blocker") else "REQ-LED-004" if kind == "corrupt" else "REQ-LED-006",
           actual_kind == kind, f"set refusal exposes kind {kind}")
    cli_ledger = tmp / "cli.jsonl"
    cli_ledger.write_text(json.dumps(sample) + "\n")
    cli = subprocess.run([sys.executable, __file__, "set", "--ledger", str(cli_ledger), "--id", "F-1",
                          "--status", "confirmed"], capture_output=True, text=True)
    cli_message = ("refusing to confirm F-1 on a single signal: pass --corroboration describing the independent "
                   "second signal that agrees (style.md: a single positive is a lead, corroboration makes it a finding)")
    ok("REQ-LED-003", cli.returncode == 1 and cli.stderr.strip() == cli_message,
       "CLI set retains its exit code and refusal text")
    # REQ-LED-012: `confirmed` also needs a quote that appears verbatim (ASCII whitespace runs collapsed) in the
    # row's artifact, read inside the workspace (the ledger's folder) without following a link; the sha256 of the
    # artifact that was checked is recorded. A refusal writes nothing, not even the quote or artifact of the call.
    qws = tmp / "quote-ws"
    (qws / "evidence").mkdir(parents=True)
    (qws / "evidence" / "id.txt").write_bytes(b"$ id\nuid=0(root)  gid=0(root)\n")
    (qws / "evidence" / "cap.bin").write_bytes(b"\x00\xff\x10GET /admin HTTP/1.1\r\nHost: lab\r\n\x00\xfe")
    (tmp / "quote-outside.txt").write_bytes(b"uid=0(root) gid=0(root)\n")
    (qws / "evidence" / "linked.txt").symlink_to(tmp / "quote-outside.txt")
    qled = qws / "findings.jsonl"
    qrow = {**sample, "corroboration": "second signal", "evidence": {"command": "id", "artifact": "evidence/id.txt", "output": ""}}

    def quote_try(row: dict, **kwargs):
        _save(qled, [row])
        before = qled.read_bytes()
        try:
            _, saved = set_row(qled, "F-1", status="confirmed", **kwargs)
            return None, saved, qled.read_bytes() == before
        except Refusal as error:
            return error.kind, None, qled.read_bytes() == before

    for desc, row, kwargs, want in (
            ("no quote anywhere", qrow, {}, "no_quote"),
            ("a whitespace-only quote", qrow, {"quote": " \n\t "}, "no_quote"),
            ("a quote the artifact does not contain", qrow, {"quote": "uid=1000(user)"}, "quote_not_found"),
            ("a quote with an artifact that does not exist", qrow, {"quote": "uid=0", "artifact": "evidence/missing.txt"}, "artifact_unreadable"),
            ("a quote with a blank artifact", {**qrow, "evidence": {"artifact": ""}}, {"quote": "uid=0"}, "artifact_unreadable"),
            ("an artifact that is a symlink out of the workspace", qrow, {"quote": "uid=0(root)", "artifact": "evidence/linked.txt"}, "artifact_unreadable"),
            ("an artifact path with ..", qrow, {"quote": "uid=0(root)", "artifact": "../quote-outside.txt"}, "artifact_unreadable"),
            ("an absolute artifact path", qrow, {"quote": "uid=0(root)", "artifact": str(tmp / "quote-outside.txt")}, "artifact_unreadable")):
        kind, _, unchanged = quote_try(row, **kwargs)
        ok("REQ-LED-012", kind == want and unchanged, f"confirm with {desc} is refused as {want} and writes nothing")
    kind, saved, _ = quote_try(qrow, quote="uid=0(root) gid=0(root)")
    ok("REQ-LED-012", kind is None and saved["status"] == "confirmed" and saved["evidence"]["quote"] == "uid=0(root) gid=0(root)"
       and saved["evidence"]["artifact_sha256"] == hashlib.sha256((qws / "evidence" / "id.txt").read_bytes()).hexdigest(),
       "a quote found after collapsing whitespace runs confirms, and the quote and the artifact's sha256 are recorded")
    kind, saved, _ = quote_try({**qrow, "evidence": {**qrow["evidence"], "quote": "$ id uid=0(root)"}})
    ok("REQ-LED-012", kind is None and saved["status"] == "confirmed", "a quote already on the row (spanning a newline) is checked and confirms")
    kind, saved, _ = quote_try(qrow, quote="GET /admin HTTP/1.1 Host: lab", artifact="evidence/cap.bin")
    ok("REQ-LED-012", kind is None and saved["evidence"]["artifact"] == "evidence/cap.bin"
       and saved["evidence"]["artifact_sha256"] == hashlib.sha256((qws / "evidence" / "cap.bin").read_bytes()).hexdigest(),
       "plain text inside a binary artifact (CRLF collapsed) confirms with the artifact passed in the same call")
    kind, _, _ = quote_try(qrow, quote="UID=0(ROOT)")
    ok("REQ-LED-012", kind == "quote_not_found", "the match is case-sensitive")
    _save(qled, [{**qrow, "evidence": {**qrow["evidence"], "quote": "uid=0(root)"}, "status": "confirmed"}])
    _, saved = set_row(qled, "F-1", status="remediated", retest="re-ran id after the fix: uid=1000")
    ok("REQ-LED-012", saved["status"] == "remediated", "remediated from confirmed does not re-check the quote")
    legacy = {**qrow, "status": "confirmed"}  # confirmed before the rule: no quote on the row
    _save(qled, [legacy])
    _, saved = set_row(qled, "F-1", status="confirmed", corroboration="second signal, edited", expect=fingerprint(legacy))
    ok("REQ-LED-012", saved["status"] == "confirmed" and saved["corroboration"] == "second signal, edited",
       "re-saving a row that is already confirmed (the web state form) does not re-check: legacy rows stay editable")
    _save(qled, [legacy])
    kind, _, unchanged = quote_try(legacy, quote="not in the file")
    ok("REQ-LED-012", kind == "quote_not_found" and unchanged, "an already-confirmed row given a new quote in the call is checked again")
    _save(qled, [qrow])
    qcli = subprocess.run([sys.executable, __file__, "set", "--ledger", str(qled), "--id", "F-1", "--status", "confirmed"],
                          capture_output=True, text=True)
    ok("REQ-LED-012", qcli.returncode == 1 and "--quote" in qcli.stderr and _load(qled)[0]["status"] == sample["status"],
       "CLI set without a quote exits 1 naming --quote and writes nothing")
    qcli = subprocess.run([sys.executable, __file__, "set", "--ledger", str(qled), "--id", "F-1", "--status", "confirmed",
                           "--quote", "uid=0(root)  gid=0(root)"], capture_output=True, text=True)
    ok("REQ-LED-012", qcli.returncode == 0 and _load(qled)[0]["status"] == "confirmed", "CLI set --quote confirms")
    qadd = subprocess.run([sys.executable, __file__, "add", "--ledger", str(qled), "--title", "t", "--severity", "low",
                           "--target", "lab", "--artifact", "evidence/id.txt", "--quote", "uid=0(root)"], capture_output=True, text=True)
    ok("REQ-LED-012", qadd.returncode == 0 and _load(qled)[-1]["evidence"].get("quote") == "uid=0(root)"
       and _load(qled)[-1]["status"] == "hypothesis", "add --quote stores the quote on a hypothesis")
    # REQ-LED-007: with max_bytes (the web's call) set_row never reads through a symlink, never blocks on a
    # FIFO and refuses a ledger over the cap, all before saving.
    import threading, time
    guarded = tmp / "guarded"
    guarded.mkdir()
    outside = tmp / "outside.jsonl"
    outside.write_text(json.dumps(sample) + "\n")
    outside_before = outside.read_bytes()
    linked, fifo, big = guarded / "linked.jsonl", guarded / "fifo.jsonl", guarded / "big.jsonl"
    linked.symlink_to(outside)
    os.mkfifo(fifo)
    big.write_text(json.dumps({**sample, "output": "x" * 200}) + "\n")
    big_before = big.read_bytes()
    guarded_kinds: dict[str, str] = {}

    def guarded_set(name: str, path: Path) -> None:
        try:
            set_row(path, "F-1", status="triaged", max_bytes=100)
        except Refusal as error:
            guarded_kinds[name] = error.kind

    for name, path in (("link", linked), ("fifo", fifo), ("big", big)):
        worker = threading.Thread(target=guarded_set, args=(name, path), daemon=True)
        worker.start()
        worker.join(2)
    ok("REQ-LED-007", guarded_kinds == {"link": "not_regular", "fifo": "not_regular", "big": "too_large"}
       and linked.is_symlink() and outside.read_bytes() == outside_before and big.read_bytes() == big_before,
       "set_row with max_bytes refuses a symlinked, FIFO or oversized ledger within 2 s, without following or writing")

    # REQ-RPT-008: the capped read pulls at most max_bytes + 1 from the kernel and a socket is not a regular file
    read_sizes: list[int] = []
    real_read, real_fstat = os.read, os.fstat
    big.write_bytes(b"x" * 10_000)

    def counting_read(fd, n):
        chunk = real_read(fd, n)
        read_sizes.append(len(chunk))
        return chunk

    # the file "grows after fstat": fstat reports it small, so only the read loop bounds the bytes pulled
    os.read = counting_read
    os.fstat = lambda fd: types.SimpleNamespace(st_mode=real_fstat(fd).st_mode, st_size=0)
    try:
        _read_regular(big, 100)
    except Refusal:
        pass
    finally:
        os.read, os.fstat = real_read, real_fstat
    import socket
    socket_path = guarded / "s.jsonl"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(socket_path))
        try:
            _read_regular(socket_path, 100)
            socket_kind = None
        except Refusal as error:
            socket_kind = error.kind
    ok("REQ-RPT-008", sum(read_sizes) == 101 and socket_kind == "not_regular",
       "a capped read pulls at most max_bytes + 1 bytes and a socket swapped in is not_regular")

    def add_ns(**k):
        base = dict(ledger=str(led), title="t", severity="low", status="hypothesis",
                    target="10.0.0.5", command="", artifact="", output="", repro=[], kb=[])
        return ns(**{**base, **k})

    def refusal(fn, args) -> str | None:
        try:
            fn(args)
        except SystemExit as e:
            return str(e.code)
        return None

    def rendered(show_all: bool) -> str:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_render(ns(ledger=str(led), all=show_all))
        return buf.getvalue()

    baseline = [{"id": "F-0001", "title": "baseline", "severity": "high", "status": "confirmed",
                 "corroboration": "second signal", "target": "fixture", "summary": "sum `x`", "impact": "impact",
                 "remediation": "fix", "cvss": 7.5, "cwe": "CWE-1", "cve": "CVE-2020-1234",
                 "evidence": {"command": "curl x", "artifact": "a.txt", "output": "```\noutput\n```"},
                 "repro": ["step"], "kb": ["slug"]}]
    expected = ("# Findings\n\n## `F-0001` — `baseline`\n- **Severity:** `high` · **Status:** `confirmed` · **Target:** `fixture`\n"
                "- **Summary:**\n\n```\nsum `x`\n```\n- **Impact:** `impact`\n- **Remediation:** `fix`\n- **CVSS:** `7.5`\n- **CWE:** `CWE-1`\n"
                "- **CVE:** `CVE-2020-1234`\n- **Corroboration:** `second signal`\n- **Command:** `curl x`\n- **Artifact:** `a.txt`\n"
                "- **Evidence:**\n\n````\n```\noutput\n```\n````\n- **Steps to reproduce:**\n  1. `step`\n\n")
    ok("REQ-LED-002", render_md(baseline) == expected, "render Markdown baseline remains byte-for-byte stable")
    kb_row = {**baseline[0], "kb": ["KB-CANARY-slug"]}
    kb_outputs = [render_md([kb_row], lang) for lang in LABELS] + [render_report([kb_row], lang, tipo, None, "ws") for lang in LABELS for tipo in DRAFT_FIELDS]
    ok("REQ-LED-002", all("KB-CANARY" not in out and "KB:" not in out for out in kb_outputs),
       "a row with kb set renders no KB line or value in the plain, Technical or Executive Markdown (the KB is internal)")
    # an inline value (id, title, severity, status, target, step, KB) is target data: outside its code span
    # the report must be the same skeleton whatever it holds — no HTML, image, link, autolink or forged bold
    hostile_inline = ['<img src="https://attacker.example/opened.png">', "![x](https://attacker.example/y.png)",
                      "[ok](javascript:alert(1))", "<https://attacker.example>", "lab · **Severity:** critical _em_ *i*",
                      "a ``` b ` c", "`edge`", "trail\\", "# head", "a | b", ""]
    inline_row = lambda v: {"id": v, "title": v, "severity": v, "status": v, "target": v, "repro": [v, v], "kb": [v, v]}
    hostile_md = render_md([inline_row(v) for v in hostile_inline], show_all=True)
    skeleton = _CODE_SPAN.sub("C", hostile_md)
    ok("REQ-LED-002", skeleton == _CODE_SPAN.sub("C", render_md([inline_row("v") for _ in hostile_inline], show_all=True))
       and not any(t in skeleton for t in ("<", "![", "](", "\\", "_", "*i*")) and all(v in hostile_md for v in hostile_inline),
       "hostile inline values each stay inside one code span and the report skeleton outside them does not change")
    uncorroborated = [{**baseline[0], "corroboration": ""},
                      {**baseline[0], "id": "F-0002", "corroboration": "   "}]
    ok("REQ-LED-002", all(f"F-000{i}" not in render_md(uncorroborated) for i in (1, 2))
       and all(f"F-000{i}" in render_md(uncorroborated, show_all=True) for i in (1, 2)),
       "confirmed findings without nonblank corroboration are excluded unless --all is set")
    # one blankness rule: a corroboration of only Cc/Cf characters is no corroboration for render and set_row
    invisible = [{**baseline[0], "corroboration": "​"}, {"id": "F-9", "status": "hypothesis", "title": "t"}]
    invisible_ledger = tmp / "invisible.jsonl"
    _save(invisible_ledger, invisible)
    invisible_before = invisible_ledger.read_bytes()
    try:
        set_row(invisible_ledger, "F-9", status="confirmed", corroboration="​")
        invisible_kind = None
    except Refusal as error:
        invisible_kind = error.kind
    ok("REQ-LED-002", "F-0001" not in render_md(invisible) and "F-0001" in render_md(invisible, show_all=True)
       and invisible_kind == "no_corroboration" and invisible_ledger.read_bytes() == invisible_before,
       "a zero-width corroboration is excluded from render and refused by set_row")
    # a row with a number past float range reads as a bad line, so no rewrite can turn it into `Infinity`
    huge_ledger = tmp / "huge.jsonl"
    huge_ledger.write_text(json.dumps(sample) + '\n{"id": "F-2", "cvss": 1e400}\n')
    huge_before = huge_ledger.read_bytes()
    try:
        set_row(huge_ledger, "F-1", status="triaged")
        huge_kind = None
    except Refusal as error:
        huge_kind = error.kind
    ok("REQ-LED-004", [n for n, _ in _scan(huge_ledger)[1]] == [2] and huge_kind == "corrupt"
       and huge_ledger.read_bytes() == huge_before,
       "a number that overflows to infinity is a bad line and set_row refuses without writing")
    # the report never shows the blocker of a confirmed row; the ledger keeps it
    blocked_ledger = tmp / "blocked.jsonl"
    (tmp / "blocked-proof.txt").write_text("the operator pasted the response back\nuid=0(root)\n")
    _save(blocked_ledger, [{"id": "F-1", "status": "hypothesis", "title": "t", "severity": "low"}])
    set_row(blocked_ledger, "F-1", status="needs_validation", blocker="operator pastes the response")
    set_row(blocked_ledger, "F-1", status="confirmed", corroboration="second signal",
            artifact="blocked-proof.txt", quote="uid=0(root)")
    blocked_rows = _load(blocked_ledger)
    ok("REQ-LED-002", blocked_rows[0]["blocker"] == "operator pastes the response"
       and all("operator pastes" not in render_md(blocked_rows, lang) for lang in LABELS)
       and "operator pastes" in render_md([{**blocked_rows[0], "status": "needs_validation"}], show_all=True),
       "a confirmed row keeps its blocker in the ledger but not in the report")
    # fields of one row sit side by side in the status line: their code spans must not merge
    adjacent = {**baseline[0], "severity": "`x", "status": 'a `` <img src="https://attacker.example/b.png">'}
    adjacent_md = render_md([adjacent], show_all=True)
    ok("REQ-LED-002", "<" not in _CODE_SPAN.sub("C", adjacent_md) and adjacent["status"] in adjacent_md,
       "adjacent hostile values in different fields leave no markup outside code spans")
    spanish = render_md(baseline, "es")
    expected_spanish = render_md(baseline)
    for key, english_label in LABELS["en"].items():
        expected_spanish = expected_spanish.replace(f"**{english_label}:**", f"**{LABELS['es'][key]}:**")
    ok("REQ-LED-002", spanish == expected_spanish and "F-0001" in spanish,
       "Spanish translates labels only and keeps report values")
    try:
        render_md(baseline, "fr")
        bad_language = False
    except ValueError:
        bad_language = True
    ok("REQ-LED-002", bad_language, "unsupported report language raises without emitting a report")

    baseline_ledger = tmp / "baseline.jsonl"
    _save(baseline_ledger, baseline)
    language_cli = subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(baseline_ledger), "--lang", "es"],
                                  capture_output=True, text=True)
    invalid_language_cli = subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(baseline_ledger), "--lang", "fr"],
                                          capture_output=True, text=True)
    ok("REQ-LED-002", language_cli.returncode == 0 and "**Severidad:**" in language_cli.stdout
       and invalid_language_cli.returncode != 0 and not invalid_language_cli.stdout,
       "CLI accepts Spanish and rejects unknown language without report output")

    # REQ-LED-002 (spec 019b): the report by type, with an operator draft; Technical without a draft is today's render.
    def confirmed_row(fid, severity, title, **extra):
        return {"id": fid, "status": "confirmed", "severity": severity, "title": title, "target": "10.0.0.1",
                "corroboration": "CANARY-CORR", "summary": "CANARY-SUMMARY", "remediation": "CANARY-REM",
                "repro": ["CANARY-REPRO"], "evidence": {"command": "CANARY-CMD", "artifact": "CANARY-ART",
                                                      "output": "CANARY-OUT"}, **extra}
    typed = [confirmed_row("F-0001", "high", "T`itle | pipe\n## injected", impact="Impact text"),
             confirmed_row("F-0002", "critical", "No impact"),
             {"id": "F-0003", "status": "hypothesis", "severity": "low", "title": "Not included"}]
    draft = {"titulo": "Informe X", "cliente": "acme-codename", "resumen": "RESUMEN-D", "alcance": "ALC-D",
             "metodologia": "METOD-D", "limitaciones": "LIM-D", "recomendaciones": "REC-D"}
    draft_bytes = json.dumps(draft).encode()
    technical = render_report(typed, "en", "tecnico", validate_draft("tecnico", draft_bytes), "ws-x")
    ok("REQ-LED-002", technical.splitlines()[:8] == ["`CONFIDENTIAL · DRAFT`", "", "`TECHNICAL REPORT / ws-x`", "", "# `Informe X`", "",
                                                   "Technical penetration testing report", ""]
       and "- **Prepared for:** `acme-codename`" in technical and "- **Prepared by:** `Security team`" in technical
       and "- **Assessment period:** `To be defined`" in technical and "- **Version:** `0.1 · Draft`" in technical
       and "Document subject to review" not in technical and "> " not in technical.split("## 01")[0],
       "Technical cover: classification, eyebrow, title, subtitle, 2x2 data with defaults and no review notice")
    ok("REQ-LED-002", technical.index("## 01 Executive summary") < technical.index("RESUMEN-D") < technical.index("## 02 Scope") < technical.index("ALC-D")
       < technical.index("## 03 Methodology") < technical.index("## 04 Limitations") < technical.index("## 05 Findings")
       < technical.index("**Critical:** 1 · **High:** 1 · **Medium:** 0 · **Low:** 0") < technical.index("### `F-0002`") < technical.index("### `F-0001`")
       < technical.index("## 06 Recommendations") < technical.index("REC-D"),
       "Technical numbers its sections, opens the findings with severity counts and ends with the recommendations")
    ok("REQ-LED-002", "- **Severity:** `Critical` · **Status:** `Confirmed`" in technical
       and "- **Severidad:** `Crítica` · **Estado:** `Confirmado`" in render_report(typed, "es", "tecnico", None, "ws")
       and "INFORME TÉCNICO / ws" in render_report(typed, "es", "tecnico", None, "ws")
       and "`CONFIDENCIAL · BORRADOR`" in render_report(typed, "es", "tecnico", None)
       and "- **Preparado para:** `Cliente no definido`" in render_report(typed, "es", "tecnico", None),
       "severity, status and the cover defaults are localized per language")
    body = render_md(typed, "en")
    executive = render_report(typed, "en", "ejecutivo", validate_draft("ejecutivo", json.dumps(
        {k: v for k, v in draft.items() if k != "metodologia"}).encode()))
    table = [l for l in executive.splitlines() if l.startswith("| `F-")]
    cells = [len(re.split(r"(?<!\\)\|", l)) - 2 for l in table]
    ok("REQ-LED-002", len(table) == 2 and cells == [4, 4] and executive.count("\n### ") == 2
       and "- **Critical:** 1 · **High:** 1 · **Medium:** 0 · **Low:** 0" in executive
       and "\n## injected" not in executive and "- **Impact:** `Impact text`" in executive
       and executive.index("RESUMEN-D") < executive.index("ALC-D") < executive.index("## 03 Findings by severity")
       and executive.index("## 04 Findings\n") < executive.index("LIM-D") < executive.index("REC-D")
       and "METOD-D" not in executive,
       "Executive: severity counts, one table row and one ### per included finding, hostile title stays in its span")
    ok("REQ-LED-002", not any(c in executive for c in ("CANARY-SUMMARY", "CANARY-REM", "CANARY-REPRO", "CANARY-CMD",
                                                         "CANARY-ART", "CANARY-OUT", "CANARY-CORR")),
       "Executive carries no evidence, command, artifact, repro, corroboration, summary or remediation")
    ok("REQ-LED-002", "_No hay hallazgos confirmados._" in render_report([typed[2]], "es", "ejecutivo", None)
       and "| ID |" not in render_report([typed[2]], "es", "ejecutivo", None), "Executive with nothing included says so, no table")
    for bad_tipo, bad_data, field in (
            ("ejecutivo", b'{"metodologia": "x"}', "metodologia"), ("tecnico", b'{"nope": "x"}', "nope"),
            ("tecnico", b'{"idioma": ["es"]}', "idioma"), ("tecnico", b'{"idioma": "xx"}', "idioma"),
            ("tecnico", b'{"resumen": 5}', "resumen"), ("tecnico", json.dumps({"resumen": "\u20ac" * 1366}).encode(), "resumen"),
            ("tecnico", b'{"titulo": "a\\nb"}', "titulo"), ("tecnico", b'[1]', "objeto"), ("tecnico", b'\xff', "JSON"),
            ("otro", b'{}', "otro")):
        try:
            validate_draft(bad_tipo, bad_data)
            refused = None
        except Refusal as error:
            refused = (error.kind, field in str(error))
        ok("REQ-LED-002", refused == ("invalid_draft", True), f"draft {bad_data[:24]!r} for {bad_tipo} is refused naming {field}")
    sha_a, sha_b = "a" * 64, "b" * 64
    sizes_ok = lambda tamanos, tipo="tecnico": validate_draft(tipo, json.dumps({"tamanos": tamanos}).encode()).get("tamanos")
    sizes_bad = lambda tamanos, tipo="tecnico": [error.kind for error in [_refusal(lambda: validate_draft(tipo, json.dumps({"tamanos": tamanos}).encode()))]]
    refusals = [sizes_bad({sha_a: "enorme"}), sizes_bad({sha_a: ["grande"]}), sizes_bad({sha_a.upper(): "grande"}), sizes_bad({"../x": "grande"}),
                sizes_bad({f"{i:064x}": "grande" for i in range(GALLERY_MAX_LIVE + 1)}), sizes_bad([sha_a]), sizes_bad("grande"), sizes_bad({sha_a: "grande"}, "ejecutivo")]
    ok("REQ-RPT-048", sizes_ok({sha_a: "pequeña", sha_b: "mediana"}) == {sha_a: "pequeña", sha_b: "mediana"} and sizes_ok({sha_a: "grande"}) == {sha_a: "grande"}
       and sizes_ok({f"{i:064x}": "mediana" for i in range(GALLERY_MAX_LIVE)}) is not None and sizes_ok({}) == {}
       and refusals == [["invalid_draft"]] * 8 and DRAFT_MAX_BYTES == 6 * DRAFT_MAX_KEYS * DRAFT_FIELD_MAX + DRAFT_FIELD_MAX + 100 * GALLERY_MAX_LIVE + 64 + 464 + len(PIN_KEY) + 64 + 8 and DRAFT_MAX_KEYS == 17,  # spec 063a (T3): la fórmula suma la referencia a la copia fijada; la enmienda de REQ-RPT-048 en la spec viva llega en T9
       "a draft carries `tamanos` {sha256: pequeña|mediana|grande} (at most 200) only for a template that lists `capturas`; a size outside the list, a bad hash, too many entries, a non-object or the Executive template is invalid_draft")
    # ---- spec 028 T2: the draft may reorder the template's sections (`orden`) and pick the paper (`papel`); never add or drop a section
    tecnico_keys = ["resumen", "alcance", "metodologia", "limitaciones", "hallazgos", "recomendaciones"]
    ejecutivo_keys = ["resumen", "alcance", "conteo", "hallazgos", "limitaciones", "recomendaciones"]
    multi_data = copy.deepcopy(load_templates()[0]["tecnico"].datos)
    multi_find = lambda: copy.deepcopy(next(s for s in multi_data["secciones"] if "hallazgos" in s))
    multi_data["secciones"] = [
        {"titulo": {"es": "Resumen A", "en": "Summary A"}, "prosa": "resumen"},
        {"titulo": {"es": "Hallazgos A", "en": "Findings A"}, "hallazgos": {"tabla": ["id", "title"]}},
        {"titulo": {"es": "Hallazgos B", "en": "Findings B"}, "hallazgos": {"tabla": ["id", "severity"]}},
        {"titulo": {"es": "Conteo A", "en": "Count A"}, "conteo": True},
        {"titulo": {"es": "Conteo B", "en": "Count B"}, "conteo": True},
        {"titulo": {"es": "Resumen B", "en": "Summary B"}, "prosa": "resumen"}]
    multi_json = json.dumps(multi_data).encode()
    multi = {**load_templates()[0], "multi": Plantilla("multi", "0" * 64, validate_template("multi", multi_json))}
    multi_keys = ["resumen", "hallazgos", "hallazgos-2", "conteo", "conteo-2", "resumen-2"]
    ok("REQ-RPT-048", section_keys(multi["tecnico"].datos) == tecnico_keys and section_keys(multi["ejecutivo"].datos) == ejecutivo_keys
       and section_keys(multi["multi"].datos) == multi_keys and len(set(multi_keys)) == 6,
       "section_keys: type of each section in template order, `-2`, `-3`… from the second of a type (findings, count and the same prose twice)")
    order_titles = lambda template, draft: [s["titulo"]["en"] for s in section_order(multi[template].datos, draft)]
    base_titles = order_titles("tecnico", {})
    ok("REQ-RPT-056", [s["titulo"]["en"] for s in multi["tecnico"].datos["secciones"]] == base_titles
       and order_titles("tecnico", {"orden": tecnico_keys}) == base_titles
       and order_titles("multi", {"orden": ["resumen-2", "hallazgos-2"]}) == ["Summary B", "Findings B", "Summary A", "Findings A", "Count A", "Count B"]
       and order_titles("tecnico", {"orden": list(reversed(tecnico_keys))})[0] == "Recommendations"
       and order_titles("tecnico", {"orden": list(reversed(tecnico_keys))})[-1] == "Executive summary",
       "section_order: the draft's order first, the sections it leaves out after, in the template's order; no `orden` = the template's order")
    order_rows = [r for r in typed if r.get("status") == "confirmed"]
    plain_md = render_report(order_rows, "en", "tecnico", {"resumen": "RES-O", "recomendaciones": "REC-O"})
    moved_md = render_report(order_rows, "en", "tecnico", {"resumen": "RES-O", "recomendaciones": "REC-O", "orden": ["recomendaciones", "hallazgos", "resumen", "alcance", "metodologia", "limitaciones"]})
    moved_heads = [line for line in moved_md.splitlines() if line.startswith("## ")]
    partial_md = render_report(order_rows, "en", "tecnico", {"resumen": "RES-O", "recomendaciones": "REC-O", "orden": ["recomendaciones"]})
    ok("REQ-RPT-049", moved_heads[0].startswith("## 01 ") and moved_heads[1].startswith("## 02 ") and moved_md.index("REC-O") < moved_md.index("RES-O")
       and [h[:3] for h in moved_heads] == ["## "] * len(moved_heads) and [h[3:5] for h in moved_heads] == [f"{i:02d}" for i in range(1, len(moved_heads) + 1)]
       and partial_md.index("REC-O") < partial_md.index("RES-O")
       and render_report(order_rows, "en", "tecnico", {"resumen": "RES-O", "recomendaciones": "REC-O", "orden": tecnico_keys}) == plain_md
       and render_report(order_rows, "en", "tecnico", {"resumen": "RES-O", "recomendaciones": "REC-O", "papel": "carta"}) == plain_md
       and render_report(order_rows, "en", "tecnico", {"resumen": "RES-O", "recomendaciones": "REC-O", "papel": "a4"}) == plain_md,
       "render_report: `orden` moves sections and renumbers 01…, a partial `orden` puts the rest after; the template's own order and `papel` leave the Markdown byte for byte")
    order_ledger = tmp / "order-ledger.jsonl"
    _save(order_ledger, order_rows)
    order_draft = tmp / "order-draft.json"
    order_value = {"resumen": "RES-O", "recomendaciones": "REC-O", "orden": ["recomendaciones", "hallazgos", "resumen", "alcance", "metodologia", "limitaciones"], "papel": "carta"}
    order_draft.write_text(json.dumps(order_value), encoding="utf-8")
    order_cli = subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(order_ledger), "--tipo", "tecnico", "--borrador", str(order_draft), "--lang", "en"], capture_output=True, text=True)
    ok("REQ-RPT-049", order_cli.returncode == 0 and order_cli.stdout == render_report(order_rows, "en", "tecnico", order_value),
       "CLI `render --tipo --borrador` follows the draft's `orden` and shows exactly what render_report shows")
    order_bad = {"not a list": "resumen", "ints": [1], "repeated": ["resumen", "resumen"], "foreign": ["hallazgos-2"], "unknown": ["nada"], "nested": [["resumen"]], "empty-key": [""]}
    order_refused = {name: _refusal(lambda v=value: validate_draft("tecnico", json.dumps({"orden": v}).encode(), multi)) for name, value in order_bad.items()}
    order_good = [validate_draft("tecnico", json.dumps({"orden": v}).encode(), multi)["orden"] for v in ([], ["recomendaciones"], tecnico_keys, list(reversed(tecnico_keys)))]
    ok("REQ-RPT-048", all(e.kind == "invalid_draft" and "orden" in str(e) for e in order_refused.values()) and len(order_refused) == 7
       and order_good == [[], ["recomendaciones"], tecnico_keys, list(reversed(tecnico_keys))]
       and validate_draft("multi", json.dumps({"orden": multi_keys}).encode(), multi)["orden"] == multi_keys
       and "hallazgos-2" in str(order_refused["foreign"]),
       "validate_draft: `orden` is a list of the template's own section keys without repeats (partial is fine); a non-list, numbers, a repeat or a foreign key is invalid_draft naming `orden` and the key")
    paper_ok = [validate_draft(t, json.dumps({"papel": v}).encode(), multi)["papel"] for t in ("tecnico", "ejecutivo") for v in ("a4", "carta")]
    paper_bad = [_refusal(lambda v=v: validate_draft("tecnico", json.dumps({"papel": v}).encode(), multi)) for v in ("a5", "Carta", "", 4, None, ["a4"])]
    ok("REQ-RPT-048", paper_ok == ["a4", "carta"] * 2 and all(e.kind == "invalid_draft" and "papel" in str(e) for e in paper_bad),
       "validate_draft: `papel` is a4 or carta; anything else is invalid_draft naming `papel`")
    longest = {"orden": [f"recomendaciones-{i}" for i in range(1, 13)], "papel": "carta", "marca": "0123456789abcdef",
               "tamanos": {f"{i:064x}": "mediana" for i in range(GALLERY_MAX_LIVE)}, **{f: "\u00e9" * 2048 for f in ("resumen", "alcance", "metodologia", "limitaciones", "recomendaciones")},
               **{f: "x" * 400 for f in ONE_LINE}}
    longest_bytes = len(json.dumps(longest).encode())
    ok("REQ-RPT-048", longest_bytes < DRAFT_MAX_BYTES and DRAFT_MAX_BYTES >= len(json.dumps({"orden": longest["orden"], "papel": "carta"}).encode()) + 6 * 11 * DRAFT_FIELD_MAX + 100 * GALLERY_MAX_LIVE,
       f"the DRAFT_MAX_BYTES budget holds the longest `orden` (12 keys with an ordinal) and `papel` on top of 11 fields, 200 sizes and the brand ({longest_bytes} < {DRAFT_MAX_BYTES})")
    esc_key = json.dumps({"\x1b]0;X\x07\x1b[31m": "x"}).encode()
    esc_draft = tmp / "esc-draft.json"
    esc_draft.write_bytes(esc_key)
    try:
        validate_draft("tecnico", esc_key)
        esc_msg = ""
    except Refusal as error:
        esc_msg = str(error)
    _save(tmp / "typed.jsonl", typed)
    esc_cli = subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(tmp / "typed.jsonl"), "--tipo", "tecnico",
                              "--borrador", str(esc_draft)], capture_output=True, text=True)
    ok("REQ-LED-002", esc_msg and "\x1b" not in esc_msg and "\x07" not in esc_msg and esc_cli.returncode != 0 and "\x1b" not in esc_cli.stderr,
       "a refusal naming a hostile draft key carries no control byte, also on the CLI's stderr")
    ok("REQ-LED-002", validate_draft("tecnico", json.dumps({"resumen": "\u20ac" * 1365}).encode())["resumen"] == "\u20ac" * 1365
       and render_report(typed, "en", "tecnico", validate_draft("tecnico", b"{}")) == render_report(typed, "en", "tecnico", None),
       "a draft at its 4096-byte cap is accepted and an empty draft is no draft")
    draft_file = tmp / "draft.json"
    draft_file.write_bytes(draft_bytes)
    typed_ledger = tmp / "typed.jsonl"
    _save(typed_ledger, typed)
    def run_render(*args):
        return subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(typed_ledger), *args],
                              capture_output=True, text=True)
    cli_tech = run_render("--tipo", "tecnico", "--borrador", str(draft_file), "--lang", "es", "--workspace", "ws-x")
    cli_exec = run_render("--tipo", "ejecutivo", "--workspace", "ws-x")
    ok("REQ-LED-002", cli_tech.stdout == render_report(typed, "es", "tecnico", validate_draft("tecnico", draft_bytes), "ws-x")
       and cli_exec.stdout == render_report(typed, "en", "ejecutivo", None, "ws-x") and cli_tech.returncode == cli_exec.returncode == 0,
       "render --tipo --borrador prints exactly the one projection")
    md_lines = {l for l in render_md(typed, "en").splitlines() if l and not l.startswith("#") and not l.startswith("- **Severity:**")}
    tech_lines = set(technical.splitlines())
    ok("REQ-LED-002", md_lines <= tech_lines and "CANARY-OUT" in technical and "  1. `CANARY-REPRO`" in technical,
       f"UI-r3 review: every field line of each included finding in render_md (summary, impact, corroboration, command, artifact, evidence fence, repro) is in the Technical report: missing {sorted(md_lines - tech_lines)[:3]}")
    outside_cli = subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(typed_ledger), "--tipo", "tecnico"],
                                 capture_output=True, text=True).stdout
    ok("REQ-LED-002", outside_cli.splitlines()[2] == "`TECHNICAL REPORT`" and tmp.name not in outside_cli,
       "UI-r3 review: render --tipo without --workspace names the folder only when it sits under engagements/<codename>/")
    failing = [run_render("--tipo", "otro"), run_render("--tipo", "ejecutivo", "--borrador", str(draft_file)),
               run_render("--tipo", "tecnico", "--borrador", str(tmp / "missing.json")), run_render("--tipo", "tecnico", "--all"),
               run_render("--borrador", str(draft_file))]
    ok("REQ-LED-002", all(r.returncode != 0 and not r.stdout for r in failing),
       "unknown type, invalid or missing draft, --all with --tipo, draft without --tipo exit non-zero with no report")

    with contextlib.redirect_stdout(io.StringIO()):
        cmd_add(add_ns(title="SQLi in login", severity="high", command="sqlmap -u http://10.0.0.5/login",
                       repro=["POST id=1'"], kb=["web-app-attacks"]))
        cmd_add(add_ns(title="Verbose error"))
    ok("REQ-LED-006", [r["id"] for r in _load(led)] == ["F-0001", "F-0002"], "ids are sequential")

    # §13 — confirming on a single signal is refused; a recorded corroboration is required.
    (tmp / "evidence").mkdir(exist_ok=True)  # REQ-LED-012: `confirmed` also needs a quote of the artifact it names
    (tmp / "evidence" / "dump.txt").write_text("HTTP/1.1 200 OK\nuid=0(root) gid=0(root)\n")
    before = led.read_bytes()
    msg = refusal(cmd_set, ns(ledger=str(led), id="F-0001", status="confirmed",
                              artifact="evidence/dump.txt", corroboration=None))
    ok("REQ-LED-003", msg is not None and led.read_bytes() == before,
       "set confirmed without corroboration is refused and writes nothing")

    cmd_set(ns(ledger=str(led), id="F-0001", status="confirmed", artifact="evidence/dump.txt",
               quote="uid=0(root)  gid=0(root)",
               corroboration="second signal: manual curl repro returned the same 200 + body"))
    r0 = _load(led)[0]
    ok("REQ-LED-003", r0["status"] == "confirmed" and r0["evidence"]["artifact"] == "evidence/dump.txt"
       and r0["corroboration"].startswith("second signal") and r0["updated"] >= r0["created"],
       "set confirmed with corroboration is accepted")

    out = rendered(False)
    ok("REQ-LED-002", "F-0001" in out and "F-0002" not in out, "default render is confirmed only")

    before = led.read_bytes()
    msg = refusal(cmd_set, ns(ledger=str(led), id="F-0002", status="needs_validation",
                              artifact=None, corroboration=None, blocker=None))
    ok("REQ-LED-003", msg is not None and led.read_bytes() == before,
       "set needs_validation without blocker is refused and writes nothing")

    # AC4: the same refusals hold when the call also carries new fields
    for status, extra in (("confirmed", {}), ("needs_validation", {})):
        msg = refusal(cmd_set, ns(ledger=str(led), id="F-0002", status=status, summary="sneaky",
                                  cvss="5.0", artifact=None, corroboration=None, blocker=None, **extra))
        ok("REQ-LED-003", msg is not None and led.read_bytes() == before,
           f"set {status} refused with new fields writes nothing, not even the fields")

    cmd_set(ns(ledger=str(led), id="F-0002", status="needs_validation", artifact=None, corroboration=None,
               blocker="operator must run the payload against the live target and paste the response"))
    r1 = _load(led)[1]
    ok("REQ-LED-003", r1["status"] == "needs_validation" and r1["blocker"].startswith("operator must run"),
       "set needs_validation with blocker is accepted")
    ok("REQ-LED-002", "F-0002" not in rendered(False), "needs_validation is absent from the default render")
    all_out = rendered(True)
    ok("REQ-LED-002", "F-0002" in all_out and "operator must run" in all_out, "--all shows it with its blocker")

    # AC27: add cannot mint a state that only set may reach
    before = led.read_bytes()
    for status in ("confirmed", "needs_validation"):
        msg = refusal(cmd_add, add_ns(status=status))
        ok("REQ-LED-003", msg is not None and led.read_bytes() == before,
           f"add --status {status} is refused and writes nothing")

    # AC1: the six optional fields
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_add(add_ns(title="Full", summary="s", impact="i", remediation="r",
                       cvss="7.5", cwe="CWE-89", cve="CVE-2024-12345"))
    full = _load(led)[2]
    ok("REQ-LED-001", (full["summary"], full["impact"], full["remediation"], full["cwe"], full["cve"])
       == ("s", "i", "r", "CWE-89", "CVE-2024-12345") and full["cvss"] == 7.5
       and isinstance(full["cvss"], float), "add stores the six fields (cvss as a number)")
    ok("REQ-LED-001", not {"summary", "impact", "remediation", "cvss", "cwe", "cve"} & _load(led)[1].keys(),
       "a row added without them carries none of the keys")
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_set(ns(ledger=str(led), id="F-0003", status=None, summary="s2", cvss="9", cwe="CWE-1", cve="CVE-1999-0001",
                   impact=None, remediation="r2"))
        cmd_set(ns(ledger=str(led), id="F-0002", status=None, summary="late"))
        cmd_list(ns(ledger=str(led), status=None))
    rows = _load(led)
    ok("REQ-LED-001", (rows[2]["summary"], rows[2]["cvss"], rows[2]["cwe"], rows[2]["cve"], rows[2]["remediation"],
                       rows[2]["impact"]) == ("s2", 9.0, "CWE-1", "CVE-1999-0001", "r2", "i")
       and rows[1]["summary"] == "late", "set updates the fields it is given and keeps the rest")

    bad_values = [("cvss", "11"), ("cvss", "-0.1"), ("cvss", "abc"), ("cvss", "nan"), ("cwe", "CWE-"),
                  ("cwe", "cwe-79"), ("cwe", "CWE-7x"), ("cve", "CVE-24-1234"), ("cve", "CVE-2024-123"),
                  ("cve", "CVE-2024-12x"), ("cve", "CVE-2099-12345, CVE-2099-12346")]
    before = led.read_bytes()
    add_msgs = [refusal(cmd_add, add_ns(**{field: value})) for field, value in bad_values]
    ok("REQ-LED-001", all(m is not None and f in m for m, (f, _) in zip(add_msgs, bad_values))
       and led.read_bytes() == before, "add rejects malformed cvss/cwe/cve, names the field, ledger unchanged")
    set_msgs = [refusal(cmd_set, ns(ledger=str(led), id="F-0003", status=None, summary="changed", **{field: value}))
                for field, value in bad_values]
    ok("REQ-LED-001", all(m is not None and f in m for m, (f, _) in zip(set_msgs, bad_values))
       and led.read_bytes() == before, "set rejects malformed cvss/cwe/cve, names the field, ledger unchanged")

    # AC3: the fields are projected, and a hostile value cannot break out of its fence
    cmd_set(ns(ledger=str(led), id="F-0003", status="confirmed", corroboration="second signal",
               artifact="evidence/dump.txt", quote="HTTP/1.1 200 OK",
               summary="x ```\n# not a heading\n```"))
    out = rendered(False)
    ok("REQ-LED-002", all(t in out for t in ("CWE-1", "CVE-1999-0001", "9.0", "r2")) and "````" in out,
       "render shows the six fields and widens the fence past a hostile value")

    # AC30 + corrupt lines: every command refuses with the line number, no traceback
    variants = {"broken text": b"not-json", "42": b"42", "[]": b"[]", "null": b"null", '"x"': b'"x"',
                "non-UTF-8": b'{"id":"F-0002","title":"\xff\xfe"}'}
    for name, line in variants.items():
        led.write_bytes(b'{"id":"F-0001"}\n' + line + b"\n")
        before = led.read_bytes()
        msgs = [refusal(cmd_list, ns(ledger=str(led), status=None)),
                refusal(cmd_render, ns(ledger=str(led), all=True)),
                refusal(cmd_add, add_ns()),
                refusal(cmd_set, ns(ledger=str(led), id="F-0001", status="triaged"))]
        ok("REQ-LED-004", all(m is not None and "corrupt ledger" in m and "line 2" in m for m in msgs)
           and led.read_bytes() == before, f"{name} line: list/render/add/set exit with 'corrupt ledger ... line 2'")

    # resilience: partial / hand-edited rows must not crash list or render
    _save(led, [{"id": "F-0001", "title": "x", "severity": "high", "status": "confirmed", "corroboration": "verified", "target": "t",
                 "evidence": {}}, {"id": "F-0099"}])
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_list(ns(ledger=str(led), status=None))
        cmd_render(ns(ledger=str(led), all=True))
    ok("REQ-LED-006", True, "partial rows do not crash list/render")

    _save(led, [{"id": "F-0001", "status": "hypothesis"}, {"id": "F-0001", "status": "hypothesis"}])
    before = led.read_bytes()
    msg = refusal(cmd_set, ns(ledger=str(led), id="F-0001", status="triaged", artifact=None))
    ok("REQ-LED-006", msg is not None and led.read_bytes() == before, "duplicate id makes set refuse")
    ok("REQ-LED-006", _next_id([{"id": "F-"}, {"id": "F-x"}, {"id": "F-0007"}]) == "F-0008",
       "id minting survives non-numeric F- ids")

    # untrusted output with a triple-backtick can't break out of the fence
    _save(led, [{"id": "F-0001", "title": "t", "severity": "high", "status": "confirmed", "corroboration": "verified", "target": "t",
                 "evidence": {"output": "```\n# not a heading\n```"}}])
    ok("REQ-LED-002", "````" in rendered(False), "evidence fence widens past the payload's backticks")
    ok("REQ-LED-006", not led.with_suffix(led.suffix + ".tmp").exists(), "atomic save leaves no temp file")

    # REQ-LED-006: a new ledger is 0660 only under a default ACL (toolbox workspace; 0600 would zero its mask), else 0600.
    def new_modes(acl: bool) -> list[int] | None:
        modes = []
        for mask in (0o022, 0o077):
            fresh = tmp / f"fresh-{'acl' if acl else 'plain'}-{mask:o}" / "findings.jsonl"
            fresh.parent.mkdir()
            if acl and subprocess.run(["setfacl", "-m", f"d:u:{os.getuid()}:rwx", str(fresh.parent)],
                                      capture_output=True).returncode != 0:
                return None
            previous_umask = os.umask(mask)
            try:
                _save(fresh, [{"id": "F-1", "status": "hypothesis"}])
            finally:
                os.umask(previous_umask)
            modes.append(fresh.stat().st_mode & 0o777)
        return modes
    plain = new_modes(False)
    ok("REQ-LED-006", plain == [0o600, 0o600], f"a new ledger outside a default-ACL directory is 0600 under umask 022 and 077 (got {[oct(m) for m in plain]})")
    shared = new_modes(True) if shutil.which("setfacl") else None
    if shared is None:
        print("  skip REQ-LED-006 default-ACL ledger mode NOT checked (no setfacl or no ACL support)")
    else:
        ok("REQ-LED-006", shared == [0o660, 0o660], f"a new ledger under a default ACL is 0660 under umask 022 and 077 (got {[oct(m) for m in shared]})")

    # REQ-LED-007: a rewrite keeps the ledger's permissions; invisible text is no corroboration.
    private = tmp / "private" / "findings.jsonl"
    _save(private, [{"id": "F-1", "status": "hypothesis"}])
    private.chmod(0o600)
    previous_umask = os.umask(0o022)
    try:
        set_row(private, "F-1", status="triaged")
    finally:
        os.umask(previous_umask)
    ok("REQ-LED-007", (private.stat().st_mode & 0o777) == 0o600, "set_row keeps a 0600 ledger at 0600")
    invisible_codes = []
    for invisible in ("\x01", "\u200b", "\u202e\ufeff", " \x07 "):
        invisible_ledger = tmp / "invisible.jsonl"
        invisible_ledger.write_text(json.dumps({"id": "F-1", "status": "hypothesis"}) + "\n")
        confirm = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(invisible_ledger),
                                  "--id", "F-1", "--status", "confirmed", "--corroboration", invisible],
                                 capture_output=True, text=True)
        invisible_codes.append(confirm.returncode != 0 and "corroboration" not in json.loads(invisible_ledger.read_text()))
    ok("REQ-LED-007", all(invisible_codes), "control and format characters alone are not a corroboration")

    # AC28: 20 real processes at once, none may lose its row
    conc = tmp / "conc" / "findings.jsonl"
    procs = [subprocess.Popen([sys.executable, os.path.abspath(__file__), "add", "--ledger", str(conc),
                               "--title", f"t{i}", "--severity", "low", "--target", "10.0.0.5"],
                              stdout=subprocess.DEVNULL) for i in range(20)]
    codes = [p.wait() for p in procs]
    ids = [r["id"] for r in _load(conc)]
    ok("REQ-LED-005", codes == [0] * 20 and len(ids) == 20 and len(set(ids)) == 20,
       "20 concurrent adds leave 20 rows with 20 distinct ids")

    # L1: lines the json module cannot or must not parse are bad lines, never a traceback
    hostile = {"5000-digit integer": b"1" * 5000, "nesting 100000 deep": b"[" * 100000,
               "NaN constant": b'{"status":"confirmed","cvss":NaN}', "Infinity": b'{"cvss":Infinity}',
               "-Infinity": b'{"cvss":-Infinity}'}
    for name, line in hostile.items():
        led.write_bytes(b'{"id":"F-0001"}\n' + line + b"\n")
        before = led.read_bytes()
        msgs = [refusal(cmd_list, ns(ledger=str(led), status=None)),
                refusal(cmd_render, ns(ledger=str(led), all=True)),
                refusal(cmd_add, add_ns()),
                refusal(cmd_set, ns(ledger=str(led), id="F-0001", status="triaged"))]
        ok("REQ-LED-004", all(m is not None and "corrupt ledger" in m and "line 2" in m for m in msgs)
           and led.read_bytes() == before, f"{name}: list/render/add/set exit with 'corrupt ledger ... line 2'")
    led.write_bytes(b'{"id":"F-0001"}\r\n{"id":"F-0002"}\x0b\n')
    ok("REQ-LED-004", [n for n, _ in _scan(led)[0]] == [1] and [n for n, _ in _scan(led)[1]] == [2],
       "lines split on LF only: CRLF is one line, a trailing \\x0b makes the line bad")

    # L2: the temp file is never a followed symlink; a lone surrogate round-trips
    victim = tmp / "victim.txt"
    victim.write_bytes(b"VICTIM")
    sym = tmp / "sym" / "findings.jsonl"
    sym.parent.mkdir()
    sym.with_suffix(".jsonl.tmp").symlink_to(victim)
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_add(add_ns(ledger=str(sym), title="planted"))
    ok("REQ-LED-006", victim.read_bytes() == b"VICTIM" and [r["title"] for r in _load(sym)] == ["planted"]
       and not sym.with_suffix(".jsonl.tmp").exists(), "a symlink planted at <ledger>.tmp is replaced, never followed")
    lone = tmp / "lone" / "findings.jsonl"
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_add(add_ns(ledger=str(lone), title="caf\udce9"))
        cmd_list(ns(ledger=str(lone), status=None))
        cmd_render(ns(ledger=str(lone), all=True))
    ok("REQ-LED-006", _load(lone)[0]["title"] == "caf\udce9", "a lone surrogate in a title is saved as a JSON escape and reads back identical")

    # REQ-LED-006: the CLI never reads through a link, never blocks on a FIFO and refuses a ledger over the cap
    # (a root process in the toolbox container can plant any of them at <workspace>/findings.jsonl).
    secret = tmp / "other-engagement.jsonl"
    secret.write_bytes(b'{"id":"F-0001","title":"OTHER-ENGAGEMENT-SECRET"}\n')
    linked_ledger = tmp / "cli-link" / "findings.jsonl"
    linked_ledger.parent.mkdir()
    linked_ledger.symlink_to(secret)
    fifo_ledger = tmp / "cli-fifo" / "findings.jsonl"
    fifo_ledger.parent.mkdir()
    os.mkfifo(fifo_ledger)
    big_ledger = tmp / "cli-big" / "findings.jsonl"
    big_ledger.parent.mkdir()
    big_ledger.write_bytes(b'{"id":"F-0001"}\n' * 8)
    cli_kinds = {}
    with mock.patch("findings_pkg.io_safe.LEDGER_MAX_BYTES", 64):
        for name, path in (("link", linked_ledger), ("fifo", fifo_ledger), ("big", big_ledger)):
            for verb, fn, args in (("add", cmd_add, add_ns(ledger=str(path), title="x")),
                                   ("list", cmd_list, ns(ledger=str(path), status=None)),
                                   ("render", cmd_render, ns(ledger=str(path), all=True))):
                try:
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        fn(args)
                    cli_kinds[f"{name}:{verb}"] = "OTHER-ENGAGEMENT-SECRET" in out.getvalue() and "leaked" or "read"
                except Refusal as error:
                    cli_kinds[f"{name}:{verb}"] = error.kind
    ok("REQ-LED-006", all(v == ("too_large" if k.startswith("big") else "not_regular") for k, v in cli_kinds.items())
       and linked_ledger.is_symlink() and b"OTHER-ENGAGEMENT-SECRET" in secret.read_bytes() and secret.read_bytes().count(b"\n") == 1
       and stat.S_ISFIFO(os.lstat(fifo_ledger).st_mode),
       f"CLI add/list/render refuse a symlinked, FIFO or over-cap ledger without following it or writing (got {cli_kinds})")

    # L4: blank is not corroboration or a blocker
    _save(led, [{"id": "F-0001", "status": "hypothesis"}])
    before = led.read_bytes()
    msgs = [refusal(cmd_set, ns(ledger=str(led), id="F-0001", status="confirmed", corroboration=" ")),
            refusal(cmd_set, ns(ledger=str(led), id="F-0001", status="needs_validation", blocker=" "))]
    ok("REQ-LED-003", all(m is not None for m in msgs) and led.read_bytes() == before,
       "a blank --corroboration / --blocker is refused like the empty one and writes nothing")

    # L5: wrong-typed rows do not crash list or render
    _save(led, [{"id": None, "title": ["x"], "evidence": "text", "repro": "one", "kb": [1, {"a": 2}], "severity": ["high"]}])
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_list(ns(ledger=str(led), status=None))
        cmd_render(ns(ledger=str(led), all=True))
    ok("REQ-LED-006", True, "wrong-typed id, title, evidence, repro, kb and severity do not crash list/render")

    # L6: a title / step / target cannot forge a finding heading in the projection
    forged = {"id": "F-0001", "title": "x\n## F-9999 \u2014 forged\n- **Severity:** critical \u00b7 **Status:** confirmed",
              "severity": "high", "status": "confirmed", "corroboration": "test", "target": "t\r## target-forged", "kb": ["k\u2028## kb-forged"],
              "repro": ["step\n## injected", "two\x0b## more"]}
    _save(led, [forged, {**forged, "id": "F-0002"}])
    headings = [l for l in rendered(False).splitlines() if l.startswith("## ")]
    ok("REQ-LED-002", len(headings) == 2,
       "render emits exactly one '## ' line per projected finding whatever the title, target, steps or KB hold")
    spanish_headings = [line for line in render_md([forged, {**forged, "id": "F-0002"}], "es").splitlines()
                        if line.startswith("## ")]
    ok("REQ-LED-002", len(spanish_headings) == 2,
       "Spanish render keeps a forged multiline title on one heading per finding")

    # spec 018: one rule for the narrative fields (validate_field), shared by the CLI and the web
    def field_error(name: str, value) -> tuple[str | None, str]:
        try:
            validate_field(name, value)
        except Refusal as error:
            return error.kind, str(error)
        return None, ""

    ok("REQ-LED-001", all(field_error(n, v) == (None, "") for n, v in
                          (("summary", "texto visible"), ("impact", "líneas\ndos"), ("remediation", "x"),
                           ("cwe", "CWE-89"), ("cve", "CVE-2024-12345")))
       and validate_field("summary", " a ") == " a ",
       "validate_field accepts visible text and well-formed cwe/cve and returns the value unchanged")
    invalid_cases = [("summary", ""), ("impact", "   "), ("remediation", "​"), ("summary", "‮﻿"), ("cwe", "cwe-79"),
                     ("cwe", "CWE-"), ("cve", "CVE-24-1"), ("cvss", "7.5"), ("status", "confirmed"), ("id", "F-1"),
                     ("corroboration", "x"), ("x", "x"), ("summary", 7)]
    invalid_results = [field_error(n, v) for n, v in invalid_cases]
    ok("REQ-LED-001", all(kind == "invalid" and (n in msg) for (n, _), (kind, msg) in zip(invalid_cases, invalid_results)),
       "validate_field rejects empty/invisible text, malformed cwe/cve and any other name with kind invalid naming the field")
    _save(led, [{"id": "F-0001", "title": "t", "severity": "low", "status": "hypothesis", "target": "t"}])
    empty_before = led.read_bytes()
    empty_msgs = [refusal(cmd_add, add_ns(summary="")), refusal(cmd_add, add_ns(impact="   ")),
                  refusal(cmd_set, ns(ledger=str(led), id="F-0001", status=None, summary="")),
                  refusal(cmd_set, ns(ledger=str(led), id="F-0001", status=None, remediation="​"))]
    ok("REQ-LED-001", all(m is not None for m in empty_msgs) and led.read_bytes() == empty_before,
       "add/set with an empty or invisible summary/impact/remediation exit nonzero and leave the ledger byte for byte equal")

    # spec 018: set_row(drop=) and set_fields
    fields_ledger = tmp / "fields.jsonl"
    row_a = {"id": "F-1", "title": "a", "status": "hypothesis", "summary": "old", "impact": "imp", "corroboration": "c"}
    row_b = {"id": "F-2", "title": "b", "status": "hypothesis"}
    _save(fields_ledger, [row_a, row_b])
    allowed = frozenset({"summary", "remediation", "status", "corroboration"})
    sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()

    def fields_kind(**kwargs) -> str | None:
        before_sha = sha(fields_ledger)
        try:
            kwargs.pop("call", set_fields)(fields_ledger, kwargs.pop("line", 1), kwargs.pop("changes"), kwargs.pop("expect", fingerprint(row_a)),
                                           10**6, allowed=kwargs.pop("allowed", allowed))
            return "wrote" if sha(fields_ledger) != before_sha else "no-change"
        except Refusal as error:
            return error.kind if sha(fields_ledger) == before_sha else "WROTE-AND-REFUSED"

    drop_kinds = []
    for drop, expect in ((("summary",), None), (("status",), fingerprint(row_a)), (("corroboration",), fingerprint(row_a)),
                         (("id",), fingerprint(row_a))):
        before_sha = sha(fields_ledger)
        try:
            set_row(fields_ledger, "F-1", drop=drop, expect=expect)
            drop_kinds.append("wrote")
        except Refusal as error:
            drop_kinds.append(error.kind if sha(fields_ledger) == before_sha else "WROTE-AND-REFUSED")
    ok("REQ-LED-007", drop_kinds == ["invalid"] * 4,
       "set_row(drop=) refuses without an expected fingerprint and for status, corroboration or id, writing nothing")
    ok("REQ-RPT-032", [fields_kind(changes={"impact": "x"}), fields_kind(changes={"status": "confirmed"}),
                       fields_kind(changes={"corroboration": "x"}), fields_kind(changes={"summary": "   "}),
                       fields_kind(changes={"remediation": "ok", "impact": "no"}), fields_kind(changes={"cwe": "CWE-1"})]
       == ["invalid"] * 6,
       "set_fields refuses a key outside allowed, status/corroboration even when allowed, an invalid value, and writes nothing")
    ok("REQ-RPT-032", fields_kind(changes={"summary": "x"}, line=9) == "not_unique"
       and fields_kind(changes={"summary": "x"}, line=3) == "not_unique" and fields_kind(changes={"summary": "x"}, expect="0" * 64) == "stale",
       "set_fields on a missing line is not_unique and on an old fingerprint is stale, writing nothing")
    before_rows = {r["id"]: json.dumps(r, sort_keys=True) for r in _load(fields_ledger)}
    saved_row = set_fields(fields_ledger, 1, {"remediation": "fix it", "summary": None}, fingerprint(row_a), 10**6, allowed=allowed)
    after_rows = {r["id"]: r for r in _load(fields_ledger)}
    ok("REQ-RPT-032", saved_row == after_rows["F-1"] and after_rows["F-1"]["remediation"] == "fix it"
       and "summary" not in after_rows["F-1"] and after_rows["F-1"]["impact"] == "imp" and after_rows["F-1"]["corroboration"] == "c"
       and json.dumps(after_rows["F-2"], sort_keys=True) == before_rows["F-2"] and after_rows["F-1"]["updated"],
       "set_fields writes the given fields, None drops one, nothing else on the row or on other rows changes")
    moved = tmp / "moved.jsonl"
    _save(moved, [row_a, row_b])
    set_row(moved, "F-1", status="triaged")
    moved_before = sha(moved)
    try:
        set_fields(moved, 1, {"summary": "late"}, fingerprint(row_a), 10**6, allowed=allowed)
        moved_kind = None
    except Refusal as error:
        moved_kind = error.kind
    ok("REQ-RPT-032", moved_kind == "stale" and sha(moved) == moved_before,
       "set_fields with the fingerprint of a row that another writer changed is stale and writes nothing")
    try:
        set_fields(linked, 1, {"summary": "x"}, "e", 100, allowed=allowed)
        linked_kind = None
    except Refusal as error:
        linked_kind = error.kind
    ok("REQ-RPT-032", linked_kind == "not_regular" and outside.read_bytes() == outside_before,
       "set_fields with max_bytes on a symlinked ledger is not_regular and never writes through the link")

    # spec 018: web_open / web_unlink, the only way the module touches files under a workspace
    web_root = tmp / "webfiles"
    workspace_dir = web_root / "ws"
    workspace_dir.mkdir(parents=True)
    previous_umask = os.umask(0o022)
    try:
        fd = web_open(workspace_dir, (".gekko-web", "chat", "a.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        os.write(fd, b"one\n")
        os.close(fd)
    finally:
        os.umask(previous_umask)
    web_modes = [(workspace_dir / ".gekko-web").stat().st_mode & 0o777, (workspace_dir / ".gekko-web" / "chat").stat().st_mode & 0o777,
                 (workspace_dir / ".gekko-web" / "chat" / "a.jsonl").stat().st_mode & 0o777]
    ok("REQ-RPT-034", web_modes == [0o700, 0o700, 0o600], f"web_open makes directories 0700 and the file 0600 under umask 022 (got {[oct(m) for m in web_modes]})")
    decoy = tmp / "decoy"
    decoy.mkdir()
    (decoy / "chat").mkdir()
    (decoy / "chat" / "a.jsonl").write_bytes(b"DECOY")
    link_results = []
    for name, build in (("web link", lambda w: (w / ".gekko-web").symlink_to(decoy)),
                        ("chat link", lambda w: ((w / ".gekko-web").mkdir(), (w / ".gekko-web" / "chat").symlink_to(decoy / "chat"))),
                        ("file link", lambda w: ((w / ".gekko-web" / "chat").mkdir(parents=True), (w / ".gekko-web" / "chat" / "a.jsonl").symlink_to(decoy / "chat" / "a.jsonl")))):
        victim_ws = web_root / name.replace(" ", "-")
        victim_ws.mkdir()
        build(victim_ws)
        for flags in (os.O_RDONLY, os.O_WRONLY | os.O_APPEND | os.O_CREAT):
            try:
                os.close(web_open(victim_ws, (".gekko-web", "chat", "a.jsonl"), flags))
                link_results.append("followed")
            except Refusal as error:
                link_results.append(error.kind)
    ok("REQ-RPT-034", link_results == ["not_regular"] * 6 and (decoy / "chat" / "a.jsonl").read_bytes() == b"DECOY"
       and sorted(p.name for p in (decoy / "chat").iterdir()) == ["a.jsonl"],
       "web_open never follows a link planted at .gekko-web, chat/ or the file: the target keeps its bytes")
    fifo_ws = web_root / "fifo-ws"
    (fifo_ws / ".gekko-web" / "chat").mkdir(parents=True)
    os.mkfifo(fifo_ws / ".gekko-web" / "chat" / "a.jsonl")
    fifo_result: list[str] = []

    def open_fifo() -> None:
        for flags in (os.O_RDONLY, os.O_WRONLY | os.O_APPEND | os.O_CREAT):
            try:
                os.close(web_open(fifo_ws, (".gekko-web", "chat", "a.jsonl"), flags))
                fifo_result.append("opened")
            except Refusal as error:
                fifo_result.append(error.kind)

    started = time.monotonic()
    fifo_thread = threading.Thread(target=open_fifo, daemon=True)
    fifo_thread.start()
    fifo_thread.join(2)
    ok("REQ-RPT-034", fifo_result == ["not_regular", "not_regular"] and time.monotonic() - started < 2,
       "web_open on a FIFO refuses within 2 s without blocking")
    unlink_ws = web_root / "unlink-ws"
    (unlink_ws / ".gekko-web" / "chat").mkdir(parents=True)
    (unlink_ws / ".gekko-web" / "chat" / "a.jsonl").symlink_to(decoy / "chat" / "a.jsonl")
    web_unlink(unlink_ws, (".gekko-web", "chat", "a.jsonl"))
    web_unlink(workspace_dir, (".gekko-web", "chat", "a.jsonl"))
    ok("REQ-RPT-034", not (unlink_ws / ".gekko-web" / "chat" / "a.jsonl").is_symlink() and (decoy / "chat" / "a.jsonl").read_bytes() == b"DECOY"
       and not (workspace_dir / ".gekko-web" / "chat" / "a.jsonl").exists(),
       "web_unlink removes a link as a link and a regular file as a file, never the link's target")

    # REQ-LED-007 / REQ-RPT-034 (T32): the opens that may meet a hostile device node never adopt it as a controlling terminal.
    with tempfile.TemporaryDirectory() as noctty_dir:
        seen_flags: list[int] = []
        real_open = os.open

        def recording_open(path, flags, *args, **kwargs):
            seen_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        noctty_ledger = Path(noctty_dir) / "findings.jsonl"
        noctty_ledger.write_text("")
        os.open = recording_open
        try:
            _read_regular(noctty_ledger, 100)
            os.close(web_open(Path(noctty_dir), ("chat", "x.jsonl"), os.O_RDONLY | os.O_CREAT))
        finally:
            os.open = real_open
    file_opens = [f for f in seen_flags if f & os.O_NOFOLLOW and not f & os.O_DIRECTORY]
    ok("REQ-LED-007", len(file_opens) == 2 and all(f & os.O_NOCTTY for f in file_opens),
       "_read_regular and web_open open the file with O_NOCTTY")
    # spec 019 (T1): CVSS v3.1 base score, checked against the published table and a Decimal reference of FIRST's formula
    from decimal import Decimal, ROUND_HALF_EVEN, getcontext
    import itertools
    cvss_table = [("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
                  ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "critical"), ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "high"),
                  ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"), ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"),
                  ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"), ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
                  ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "medium"), ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"),
                  ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "info"), ("AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0, "info")]

    def reference_cvss(vector: str) -> Decimal:
        """FIRST's v3.1 base formula in exact decimal arithmetic, written apart from cvss31 (no shared tables)."""
        getcontext().prec = 60
        d = Decimal
        m = dict(part.split(":") for part in vector.split("/"))
        changed = m["S"] == "C"
        weight = {"AV": {"N": d("0.85"), "A": d("0.62"), "L": d("0.55"), "P": d("0.2")}, "AC": {"L": d("0.77"), "H": d("0.44")},
                  "PR": {"N": d("0.85"), "L": d("0.68") if changed else d("0.62"), "H": d("0.5") if changed else d("0.27")},
                  "UI": {"N": d("0.85"), "R": d("0.62")}, "CIA": {"H": d("0.56"), "L": d("0.22"), "N": d(0)}}
        iss = 1 - (1 - weight["CIA"][m["C"]]) * (1 - weight["CIA"][m["I"]]) * (1 - weight["CIA"][m["A"]])
        impact = d("7.52") * (iss - d("0.029")) - d("3.25") * (iss - d("0.02")) ** 15 if changed else d("6.42") * iss
        exploit = d("8.22") * weight["AV"][m["AV"]] * weight["AC"][m["AC"]] * weight["PR"][m["PR"]] * weight["UI"][m["UI"]]
        if impact <= 0:
            return d(0)
        total = min((d("1.08") if changed else d(1)) * (impact + exploit), d(10))
        scaled = int((total * 100000).to_integral_value(ROUND_HALF_EVEN))
        return d(scaled) / d(100000) if scaled % 10000 == 0 else d(scaled // 10000 + 1) / d(10)

    def cvss_error(value) -> tuple[str | None, str]:
        try:
            cvss31(value)
        except Refusal as error:
            return error.kind, str(error)
        return None, ""

    ok("REQ-LED-008", all(cvss31("CVSS:3.1/" + v) == ("CVSS:3.1/" + v, score, band) for v, score, band in cvss_table),
       "cvss31 gives the published score and band for twelve vectors")
    metrics = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
    every_vector = ["/".join(f"{k}:{v}" for k, v in zip(metrics, combo)) for combo in itertools.product(*metrics.values())]
    mismatches = [v for v in every_vector if float(reference_cvss(v)) != cvss31("CVSS:3.1/" + v)[1]]
    ok("REQ-LED-008", len(every_vector) == 2592 and not mismatches,
       f"cvss31 matches the Decimal reference of FIRST's formula for all 2592 base vectors (first mismatch: {mismatches[:1]})")
    # Independent oracle: FIRSTdotorg/cvss-v4-calculator c5b0d409, in this order,
    # E/CR/IR/AR set to X. One byte per result in tenths, outside any live lookup.
    metrics4 = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
                "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"}
    scores4 = bytearray()
    for values in itertools.product(*metrics4.values()):
        vector = "CVSS:4.0/" + "/".join(f"{k}:{v}" for k, v in zip(metrics4, values))
        canonical, score, band = cvss_base(vector)
        expected_band = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score else "info"
        if canonical != vector or band != expected_band or score != round(score, 1):
            raise AssertionError((vector, canonical, score, band))
        scores4.append(round(10 * score))
    ok("REQ-LED-008", len(scores4) == 104976 and hashlib.sha256(scores4).hexdigest()
       == "a9ea8b73e66299c2b7755ce0bd4f4f752ad60e19e24e7a43789558f258c79afc",
       "all 104976 CVSS-B 4.0 scores match FIRST, with strict versions and correct severity bands")
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    invalid4 = [v4.replace("4.0", "4.1"), v4.replace("AC:L/AT:N", "AT:N/AC:L"), v4.replace("/AT:N", ""),
                v4.replace("/AT:N", "/AC:L"), v4.replace("UI:N", "UI:R"), v4.replace("SA:N", "SA:S"),
                v4 + "/E:X", v4 + "/", v4 + "\u200b", v4.lower(), v4 + " " * 101]
    ok("REQ-LED-008", all(field_error("cvss_vector", v)[0] == "invalid" for v in invalid4),
       "CVSS-B 4.0 rejects incomplete, reordered, repeated, unsupported or non-base metrics")
    ok("REQ-LED-008", [float(reference_cvss(v)) for v in ("AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:L")]
       == [cvss31("CVSS:3.1/" + v)[1] for v in ("AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:L")],
       "the two vectors without a published score agree with the reference")
    ok("REQ-LED-008", [roundup(x) for x in (4.02, 4.0, 4.000002, 4.00001)] == [4.1, 4.0, 4.0, 4.1],
       "roundup follows appendix A: 4.02 -> 4.1, 4.0 -> 4.0, 4.000002 -> 4.0, 4.00001 -> 4.1")
    reordered = "CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"
    ok("REQ-LED-008", cvss31(reordered) == ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
       "the same metrics in another order give the same canonical vector")
    good = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    bad_vectors = ["", good.replace("3.1", "3.0"), "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", good.removeprefix("CVSS:3.1/"),
                   good.rsplit("/", 1)[0], good + "/A:L", good.replace("AV:N", "AV:X"), good.lower(), good + "/E:F", good + "/RL:O",
                   good + "/RC:C", good + "/CR:H", good + "/MAV:N", good + " ", " " + good, good + "/", good.replace("/UI:N", "//UI:N"),
                   good + "/" + "A:H/" * 30, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/AV:N", 7, None]
    results = [cvss_error(v) for v in bad_vectors]
    ok("REQ-LED-008", all(kind == "invalid" and "cvss_vector" in msg for kind, msg in results),
       f"a vector that is not v3.1 with the eight base metrics once each is invalid and names cvss_vector (accepted: {[v for v, r in zip(bad_vectors, results) if r[0] is None]})")
    # spec 019 (T3/T4): the vector and its justification join the one field rule; set/add/set_fields derive the score
    ok("REQ-LED-001", validate_field("cvss_vector", reordered) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
       and validate_field("cvss_justification", "la ruta exige sesión") == "la ruta exige sesión"
       and [field_error(n, v)[0] for n, v in (("cvss_vector", good.replace("3.1", "3.0")), ("cvss_justification", " "), ("cvss_justification", "​"))] == ["invalid"] * 3
       and all(n in field_error(n, v)[1] for n, v in (("cvss_vector", ""), ("cvss_justification", " "))),
       "validate_field returns a canonical vector, accepts a visible justification and rejects v3.0, blanks and invisibles naming the field")
    ok("REQ-LED-007", [fields_kind(changes={"cvss_vector": good}), fields_kind(changes={"cvss": 9.8}),
                       fields_kind(changes={"cvss_justification": "x"}, allowed=frozenset({"summary"}))] == ["invalid"] * 3
       and set(EDIT_FIELDS) == {"summary", "impact", "remediation", "cwe", "cve", "cvss_vector", "cvss_justification", "references", "remediation_term"}
       and "cvss_vector" not in {"summary", "remediation"},
       "a writer whose allowed list omits cvss_vector (the chat) cannot write it, and no writer can write the bare cvss number")
    drop_vector_before = sha(fields_ledger)
    try:
        set_row(fields_ledger, "F-1", drop=("cvss_vector",), expect=fingerprint(_load(fields_ledger)[0]))
        drop_vector_kind = None
    except Refusal as error:
        drop_vector_kind = error.kind
    ok("REQ-LED-007", drop_vector_kind == "invalid" and sha(fields_ledger) == drop_vector_before,
       "set_row(drop=) still removes only the five narrative fields: the vector cannot be dropped")

    vector_ledger = tmp / "vector.jsonl"
    vector_row = {"id": "F-1", "title": "t", "severity": "high", "status": "hypothesis", "target": "t"}
    _save(vector_ledger, [vector_row, {"id": "F-2", "title": "other", "severity": "low", "status": "hypothesis"}])
    vector_ns = lambda **k: ns(ledger=str(vector_ledger), id="F-1", status=None, **k)
    before = vector_ledger.read_bytes()
    critical_msg = refusal(cmd_set, vector_ns(cvss_vector=good))
    ok("REQ-LED-008", critical_msg is not None and "justific" in critical_msg and vector_ledger.read_bytes() == before,
       "set --cvss-vector whose band differs from the severity and has no justification exits nonzero and writes nothing")
    saved_kind = None
    try:
        set_fields(vector_ledger, 1, {"cvss_vector": good}, fingerprint(vector_row), 10**6, allowed=EDIT_FIELDS)
    except Refusal as error:
        saved_kind = error.kind
    ok("REQ-LED-008", saved_kind == "needs_justification" and vector_ledger.read_bytes() == before,
       "set_fields refuses the same case as needs_justification, writing nothing")
    cmd_set(vector_ns(cvss_vector=reordered, cvss_justification="lo explota cualquiera sin sesión"))
    vector_saved = _load(vector_ledger)[0]
    ok("REQ-LED-008", vector_saved["cvss_vector"] == good and vector_saved["cvss"] == 9.8 and isinstance(vector_saved["cvss"], float)
       and vector_saved["cvss_justification"] == "lo explota cualquiera sin sesión" and vector_saved["severity"] == "high"
       and _load(vector_ledger)[1] == {"id": "F-2", "title": "other", "severity": "low", "status": "hypothesis"},
       "set --cvss-vector with a justification writes the canonical vector, the computed score as a float and the justification; the severity never changes")
    cmd_set(vector_ns(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"))
    ok("REQ-LED-008", _load(vector_ledger)[0]["cvss"] == 8.8 and _load(vector_ledger)[0]["cvss_justification"] == "lo explota cualquiera sin sesión",
       "a band that differs is accepted when the row already carries a justification, which is kept")
    before = vector_ledger.read_bytes()
    mismatch = refusal(cmd_set, vector_ns(cvss="9.0", cvss_vector=good))
    ok("REQ-LED-008", mismatch is not None and "cvss" in mismatch and vector_ledger.read_bytes() == before,
       "--cvss with a vector whose computed score differs exits nonzero naming cvss and writes nothing")
    cmd_set(vector_ns(cvss="9.8", cvss_vector=good))
    before = vector_ledger.read_bytes()
    contradiction = refusal(cmd_set, vector_ns(cvss="3.3"))
    ok("REQ-LED-008", contradiction is not None and "cvss" in contradiction and "9.8" in contradiction and vector_ledger.read_bytes() == before
       and _load(vector_ledger)[0]["cvss"] == 9.8,
       "--cvss alone on a row whose vector scores otherwise exits nonzero naming cvss and writes nothing (the score derives from the vector)")
    cmd_set(vector_ns(cvss="9.8"))
    no_vector_row = refusal(cmd_set, ns(ledger=str(vector_ledger), id="F-2", status=None, cvss="3.3"))
    ok("REQ-LED-008", no_vector_row is None and _load(vector_ledger)[1]["cvss"] == 3.3 and "cvss_vector" not in _load(vector_ledger)[1],
       "--cvss equal to the vector's score is accepted, and --cvss alone on a row without a vector still works")
    cmd_set(vector_ns(cvss_vector=v4, cve="CVE-2099-12345", reference=["CVE-2099-12346"]))
    saved4 = _load(vector_ledger)[0]
    before4 = vector_ledger.read_bytes()
    ok("REQ-LED-008", saved4["cvss_vector"] == v4 and saved4["cvss"] == 9.3 and saved4["severity"] == "high"
       and saved4["cve"] == "CVE-2099-12345" and saved4["references"] == ["CVE-2099-12346"]
       and refusal(cmd_set, vector_ns(cvss="9.8")) and refusal(cmd_set, vector_ns(cvss_vector=v4, cvss="8.0"))
       and vector_ledger.read_bytes() == before4, "changing versions recomputes the score and keeps one CVE and separate references")
    spy_calls = []

    def lock_spy(row: dict) -> None:
        probe = os.open(vector_ledger.parent, os.O_RDONLY)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            spy_calls.append("free")
        except BlockingIOError:
            spy_calls.append("held")
        finally:
            os.close(probe)

    set_row(vector_ledger, "F-2", status="triaged", check=lock_spy)
    ok("REQ-LED-007", spy_calls == ["held"], "set_row runs its check while it holds the ledger lock")
    check_before = vector_ledger.read_bytes()
    try:
        set_row(vector_ledger, "F-2", status="triaged", check=lambda row: (_ for _ in ()).throw(Refusal("x", "no")))
        check_kind = None
    except Refusal as error:
        check_kind = error.kind
    ok("REQ-LED-007", check_kind == "x" and vector_ledger.read_bytes() == check_before, "a check that refuses leaves the ledger byte for byte equal")
    add_vector = lambda **k: add_ns(ledger=str(vector_ledger), title="added", cvss_vector=good, **k)
    before = vector_ledger.read_bytes()
    add_refused = refusal(cmd_add, add_vector(severity="low"))
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_add(add_vector(severity="critical"))
        cmd_add(add_vector(severity="low", cvss_justification="sólo desde la LAN"))
    added = _load(vector_ledger)[2:]
    ok("REQ-LED-008", add_refused is not None and "justific" in add_refused
       and [(r["severity"], r["cvss"], r["cvss_vector"]) for r in added] == [("critical", 9.8, good), ("low", 9.8, good)]
       and added[1]["cvss_justification"] == "sólo desde la LAN" and vector_ledger.read_bytes().startswith(before),
       "add applies the same rule against the severity given in the call")
    cli_vector = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(vector_ledger), "--id", "F-2",
                                 "--cvss-vector", good.replace("3.1", "3.0")], capture_output=True, text=True)
    ok("REQ-LED-008", cli_vector.returncode == 1 and "cvss_vector" in cli_vector.stderr,
       "the CLI flag --cvss-vector rejects a v3.0 vector with exit 1 naming cvss_vector")
    # spec 019 (T6): the helper's owner rule, its chown on creation and its directory variant
    ok("REQ-RPT-034", [owner_ok(5, 5, 9), owner_ok(9, 0, 9), owner_ok(7, 0, 9), owner_ok(0, 5, 9), owner_ok(9, 5, 9)] == [True, True, False, False, True],
       "owner_ok accepts a file of the effective user or of the workspace's owner and nothing else")
    chown_ws = web_root / "chown-ws"
    chown_ws.mkdir()
    chown_calls: list[tuple[int, int]] = []
    real_geteuid, real_fchown = os.geteuid, os.fchown
    os.geteuid, os.fchown = (lambda: 0), (lambda fd, uid, gid: chown_calls.append((uid, gid)))
    try:
        os.close(web_open(chown_ws, (".gekko-web", "x.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT))
        again_calls = len(chown_calls)
        os.close(web_open(chown_ws, (".gekko-web", "x.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT))
    finally:
        os.geteuid, os.fchown = real_geteuid, real_fchown
    ws_info = chown_ws.stat()
    ok_unless_root("REQ-RPT-034", chown_calls[:2] == [(ws_info.st_uid, ws_info.st_gid)] * 2 and again_calls == 2 and len(chown_calls) == 2,
                   "as root, web_open hands each directory and file it creates to the workspace's owner, and only what it creates")

    def refuse_chown(fd, uid, gid):
        raise PermissionError("remapped user namespace")

    failing_ws = web_root / "chown-fails-ws"
    failing_ws.mkdir()
    os.geteuid, os.fchown = (lambda: 0), refuse_chown
    try:
        web_open(failing_ws, (".gekko-web", "x.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        chown_kind = None
    except Refusal as error:
        chown_kind = error.kind
    finally:
        os.geteuid, os.fchown = real_geteuid, real_fchown
    ok_unless_root("REQ-RPT-034", chown_kind == "not_regular" and not (failing_ws / ".gekko-web" / "x.jsonl").exists(),
                   "when the chown fails web_open refuses and leaves no file behind")
    real_fstat_owner = os.fstat
    owner_ws = web_root / "foreign-ws"
    (owner_ws / ".gekko-web").mkdir(parents=True)
    (owner_ws / ".gekko-web" / "x.jsonl").write_bytes(b"")
    os.fstat = lambda fd: (lambda info: types.SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1 if stat.S_ISREG(info.st_mode) else info.st_uid,
                                                               st_gid=info.st_gid, st_size=info.st_size))(real_fstat_owner(fd))
    try:
        web_open(owner_ws, (".gekko-web", "x.jsonl"), os.O_RDONLY)
        foreign_kind = None
    except Refusal as error:
        foreign_kind = error.kind
    finally:
        os.fstat = real_fstat_owner
    ok("REQ-RPT-034", foreign_kind == "not_regular", "web_open refuses a file owned by neither the effective user nor the workspace's owner")
    dir_ws = web_root / "dir-ws"
    dir_ws.mkdir()
    previous_umask = os.umask(0o022)
    try:
        dir_fd = web_open(dir_ws, (".gekko-web", "borradores"), os.O_RDONLY | os.O_DIRECTORY | os.O_CREAT)
    finally:
        os.umask(previous_umask)
    dir_is_directory, dir_mode = stat.S_ISDIR(os.fstat(dir_fd).st_mode), (dir_ws / ".gekko-web" / "borradores").stat().st_mode & 0o777
    os.close(dir_fd)
    link_dir_ws = web_root / "link-dir-ws"
    (link_dir_ws / ".gekko-web").mkdir(parents=True)
    (link_dir_ws / ".gekko-web" / "borradores").symlink_to(decoy)
    try:
        web_open(link_dir_ws, (".gekko-web", "borradores"), os.O_RDONLY | os.O_DIRECTORY | os.O_CREAT)
        link_dir_kind = None
    except Refusal as error:
        link_dir_kind = error.kind
    ok("REQ-RPT-034", dir_is_directory and dir_mode == 0o700 and link_dir_kind == "not_regular",
       "web_open with O_DIRECTORY returns the directory (made 0700) and never follows a link planted at it")

    # spec 019 (T5/T6): comments are an append-only file of events beside the ledger
    comment_ws = tmp / "comments-ws"
    comment_ws.mkdir()
    comment_ledger = comment_ws / "findings.jsonl"
    _save(comment_ledger, [{"id": "F-0001", "title": "a", "severity": "low", "status": "hypothesis"},
                           {"id": "F-0002", "title": "b", "severity": "low", "status": "hypothesis"},
                           {"id": "F-0003", "title": "dup", "severity": "low"}, {"id": "F-0003", "title": "dup", "severity": "low"}])
    ledger_bytes = comment_ledger.read_bytes()
    render_without_comments = render_md(_load(comment_ledger), show_all=True)
    comments_file = comments_path(comment_ledger)
    ok("REQ-LED-009", comments_file == comment_ws / ".gekko-web" / "comentarios.jsonl", "the comments live in .gekko-web/comentarios.jsonl beside the ledger")
    previous_umask = os.umask(0o022)
    try:
        first_id = comment_add(comment_ledger, "F-0001", "primer comentario con ñ", "web")
    finally:
        os.umask(previous_umask)
    first_event = json.loads(comments_file.read_text().splitlines()[0])
    ok("REQ-LED-009", re.fullmatch(r"C-[0-9a-f]{16}", first_id) and first_event == {"v": 1, "op": "add", "finding": "F-0001", "comment": first_id,
                                                                                      "text": "primer comentario con ñ", "at": first_event["at"], "via": "web", "prev": ""}
       and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", first_event["at"])
       and (comments_file.stat().st_mode & 0o777, comments_file.parent.stat().st_mode & 0o777) == (0o600, 0o700)
       and comment_ledger.read_bytes() == ledger_bytes,
       "an add writes one event line (id, finding, text, time, channel, empty prev) to a 0600 file in a 0700 directory and leaves the ledger untouched")
    snapshot = comments_file.read_bytes()
    first_line_hash = hashlib.sha256(snapshot.rstrip(b"\n")).hexdigest()
    comment_edit(comment_ledger, first_id, "primer comentario, editado", "cli")
    edit_event = json.loads(comments_file.read_text().splitlines()[1])
    ok("REQ-LED-009", edit_event["op"] == "edit" and edit_event["prev"] == first_line_hash and edit_event["via"] == "cli"
       and comments_file.read_bytes().startswith(snapshot), "an edit appends an event whose prev is the sha256 of the comment's last line; earlier bytes stay as a prefix")
    second_id = comment_add(comment_ledger, "F-0001", "segundo", "web")
    comment_add(comment_ledger, "F-0002", "de otro hallazgo", "web")
    snapshot = comments_file.read_bytes()
    visible, bad = read_comments(comment_ledger)
    ok("REQ-LED-009", not bad and [c["id"] for c in visible["F-0001"]] == [first_id, second_id] and visible["F-0001"][0]["text"] == "primer comentario, editado"
       and visible["F-0001"][0]["edited"] and not visible["F-0001"][1]["edited"] and visible["F-0001"][0]["via"] == "cli"
       and [c["text"] for c in visible["F-0002"]] == ["de otro hallazgo"],
       "the fold lists live comments per finding in creation order, marks the edited one and keeps the last channel")
    last_seen = visible["F-0001"][0]["last"]
    ok("REQ-LED-009", last_seen == hashlib.sha256(comments_file.read_bytes().split(b"\n")[1]).hexdigest(), "a comment's last is the sha256 of its latest event line")
    try:
        comment_edit(comment_ledger, first_id, "con ficha vieja", "web", expect=first_line_hash)
        stale_comment = None
    except Refusal as error:
        stale_comment = error.kind
    comment_edit(comment_ledger, first_id, "con ficha buena", "web", expect=last_seen)
    ok("REQ-LED-009", stale_comment == "stale" and comments_file.read_bytes().startswith(snapshot) and len(comments_file.read_bytes().split(b"\n")) == len(snapshot.split(b"\n")) + 1,
       "an edit anchored on an old event is stale and writes nothing; the right anchor writes one line")
    snapshot = comments_file.read_bytes()
    same_id = comment_add(comment_ledger, "F-0001", "doble envío", "web", comment_id="C-" + "ab" * 8)
    again_id = comment_add(comment_ledger, "F-0001", "doble envío", "web", comment_id="C-" + "ab" * 8)
    try:
        comment_add(comment_ledger, "F-0001", "otro texto", "web", comment_id="C-" + "ab" * 8)
        other_text_kind = None
    except Refusal as error:
        other_text_kind = error.kind
    ok("REQ-LED-009", same_id == again_id == "C-" + "ab" * 8 and comments_file.read_bytes().count(b'"C-abababababababab"') == 1 and other_text_kind == "stale"
       and comments_file.read_bytes().startswith(snapshot) and read_comments_state(comment_ledger)[2] == len(comments_file.read_bytes()),
       "an add with an id and text that already exist writes nothing (a double submit writes once); the same id with another text is stale; the state is the file's size")
    comment_delete(comment_ledger, second_id, "web")
    deleted_visible, _ = read_comments(comment_ledger)
    ok("REQ-LED-009", second_id not in [c["id"] for c in deleted_visible["F-0001"]] and second_id.encode() in comments_file.read_bytes()
       and b'"segundo"' in comments_file.read_bytes() and comment_ledger.read_bytes() == ledger_bytes,
       "a delete is a tombstone event: the comment disappears from the fold, its text stays in the file and the ledger is untouched")
    after_delete = comments_file.read_bytes()
    kinds = []
    for call in (lambda: comment_edit(comment_ledger, second_id, "x", "web"), lambda: comment_delete(comment_ledger, second_id, "web"),
                 lambda: comment_edit(comment_ledger, "C-" + "0" * 16, "x", "web"), lambda: comment_add(comment_ledger, "F-9999", "x", "web"),
                 lambda: comment_add(comment_ledger, "F-0003", "x", "web"), lambda: comment_add(comment_ledger, "F-0001", "x", "radio")):
        try:
            call()
            kinds.append(None)
        except Refusal as error:
            kinds.append(error.kind)
    ok("REQ-LED-009", kinds == ["not_found", "not_found", "not_found", "not_unique", "not_unique", "invalid"] and comments_file.read_bytes() == after_delete,
       "a deleted or unknown comment is not_found, a finding that is absent or duplicated is not_unique, an unknown channel is invalid; nothing is written")
    text_cases = ["", "   ", "\u200b", "\u202e\ufeff", " \x07 ", "x" * 8193, "é" * 4097, "lone\udc80"]
    text_kinds, text_messages = [], []
    for text in text_cases:
        try:
            comment_add(comment_ledger, "F-0001", text, "web")
            text_kinds.append(None)
        except Refusal as error:
            text_kinds.append(error.kind)
            text_messages.append(str(error))
    comment_add(comment_ledger, "F-0001", "x" * 8192, "web")
    ok("REQ-LED-009", text_kinds == ["invalid"] * len(text_cases) and all("8192" in m for m in text_messages[5:7])
       and len(comments_file.read_bytes()) > len(after_delete) and (comments_file.read_bytes().count(b"\n") == after_delete.count(b"\n") + 1),
       "a blank, invisible, over-8192-byte (UTF-8) or unencodable text is invalid naming the maximum, never trimmed; exactly 8192 bytes is accepted")
    nowhere = tmp / "comments-none"
    nowhere.mkdir()
    _save(nowhere / "findings.jsonl", [{"id": "F-1"}])
    for call in (lambda: comment_add(nowhere / "findings.jsonl", "F-1", " ", "web"), lambda: comment_edit(nowhere / "findings.jsonl", "C-" + "1" * 16, "x", "web"),
                 lambda: comment_add(nowhere / "findings.jsonl", "F-2", "x", "web")):
        try:
            call()
        except Refusal:
            pass
    ok("REQ-LED-009", not (nowhere / ".gekko-web").exists(), "a refused first operation creates neither the directory nor the file")
    before_full = comments_file.read_bytes()
    with mock.patch("findings_pkg.media.COMMENTS_MAX_BYTES", len(before_full) + 20):
        try:
            comment_add(comment_ledger, "F-0002", "no cabe en veinte bytes", "web")
            full_kind = None
        except Refusal as error:
            full_kind, full_message = error.kind, str(error)
    ok("REQ-LED-009", full_kind == "full" and str(len(before_full) + 20) in full_message and comments_file.read_bytes() == before_full,
       "a file that would pass the cap is full: refused whole, naming the maximum, never trimmed")
    # corrupt events: every variant keeps the valid comments visible, names the line and blocks any write
    good_line = comments_file.read_bytes().split(b"\n")[0]
    good_event = json.loads(good_line)
    corrupt_variants = {"broken JSON": b"{not json", "missing text": json.dumps({k: v for k, v in good_event.items() if k != "text"}).encode(),
                        "unknown op": json.dumps({**good_event, "op": "move"}).encode(),
                        "broken prev": json.dumps({**good_event, "op": "edit", "prev": "0" * 64}).encode(),
                        "unknown channel": json.dumps({**good_event, "comment": "C-" + "c" * 16, "via": "radio"}).encode(),
                        "bad id": json.dumps({**good_event, "comment": "x"}).encode(), "not an object": b"[1]", "invalid UTF-8": b"\xff\xfe"}
    corrupt_results = []
    for name, line in corrupt_variants.items():
        corrupt_ws = tmp / "comments-corrupt"
        shutil.rmtree(corrupt_ws, ignore_errors=True)
        (corrupt_ws / ".gekko-web").mkdir(parents=True)
        _save(corrupt_ws / "findings.jsonl", [{"id": "F-0001"}])
        (corrupt_ws / ".gekko-web" / "comentarios.jsonl").write_bytes(good_line + b"\n" + line + b"\n")
        seen_bytes = (corrupt_ws / ".gekko-web" / "comentarios.jsonl").read_bytes()
        shown, flagged = read_comments(corrupt_ws / "findings.jsonl")
        try:
            comment_add(corrupt_ws / "findings.jsonl", "F-0001", "x", "web")
            write_kind = None
        except Refusal as error:
            write_kind = error.kind
        corrupt_results.append((name, [n for n, _ in flagged], len(shown.get("F-0001", [])), write_kind,
                                (corrupt_ws / ".gekko-web" / "comentarios.jsonl").read_bytes() == seen_bytes))
    (corrupt_ws / ".gekko-web" / "comentarios.jsonl").write_bytes(good_line)
    unterminated = read_comments(corrupt_ws / "findings.jsonl")
    ok("REQ-LED-009", all(r[1:] == ([2], 1, "corrupt", True) for r in corrupt_results) and [n for n, _ in unterminated[1]] == [1],
       f"a broken line (JSON, field, op, prev chain, channel, id, type, UTF-8, or no final newline) is listed by number, the valid comments stay and every write is corrupt: {[r for r in corrupt_results if r[1:] != ([2], 1, 'corrupt', True)]}")
    # links are never followed
    decoy_dir = tmp / "comments-decoy"
    decoy_dir.mkdir()
    (decoy_dir / "comentarios.jsonl").write_bytes(b"DECOY")
    link_kinds = []
    for name in ("directory", "file"):
        link_ws = tmp / f"comments-link-{name}"
        link_ws.mkdir()
        _save(link_ws / "findings.jsonl", [{"id": "F-1"}])
        if name == "directory":
            (link_ws / ".gekko-web").symlink_to(decoy_dir)
        else:
            (link_ws / ".gekko-web").mkdir()
            (link_ws / ".gekko-web" / "comentarios.jsonl").symlink_to(decoy_dir / "comentarios.jsonl")
        for call in (lambda: comment_add(link_ws / "findings.jsonl", "F-1", "x", "web"), lambda: read_comments(link_ws / "findings.jsonl")):
            try:
                call()
                link_kinds.append("followed")
            except Refusal as error:
                link_kinds.append(error.kind)
    ok("REQ-LED-009", link_kinds == ["not_regular"] * 4 and (decoy_dir / "comentarios.jsonl").read_bytes() == b"DECOY" and sorted(p.name for p in decoy_dir.iterdir()) == ["comentarios.jsonl"],
       "a link at .gekko-web or at comentarios.jsonl is never followed, for writing or for reading, and its target is untouched")
    huge_ws = tmp / "comments-huge"
    (huge_ws / ".gekko-web").mkdir(parents=True)
    _save(huge_ws / "findings.jsonl", [{"id": "F-1"}])
    (huge_ws / ".gekko-web" / "comentarios.jsonl").write_bytes(b"x" * (COMMENTS_MAX_BYTES + 1))
    try:
        read_comments(huge_ws / "findings.jsonl")
        huge_kind = None
    except Refusal as error:
        huge_kind = error.kind
    ok("REQ-LED-009", huge_kind == "too_large", "a comments file over its cap is not read: too_large")
    # 20 processes at once
    race_ws = tmp / "comments-race"
    race_ws.mkdir()
    _save(race_ws / "findings.jsonl", [{"id": "F-0001"}])
    race = [subprocess.Popen([sys.executable, os.path.abspath(__file__), "comment", "add", "--ledger", str(race_ws / "findings.jsonl"),
                              "--id", "F-0001", "--text", f"c{i}"], stdout=subprocess.PIPE, text=True) for i in range(20)]
    race_ids = [proc.communicate()[0].strip() for proc in race]
    race_visible, race_bad = read_comments(race_ws / "findings.jsonl")
    ok("REQ-LED-009", all(proc.returncode == 0 for proc in race) and len(set(race_ids)) == 20 and not race_bad
       and sorted(c["text"] for c in race_visible["F-0001"]) == sorted(f"c{i}" for i in range(20)),
       "20 concurrent `comment add` processes leave 20 events, 20 distinct ids and a fold without bad lines")

    # spec 019 (T7): the CLI writes the same events with the same rule
    cli = lambda *args: subprocess.run([sys.executable, os.path.abspath(__file__), "comment", *args, "--ledger", str(comment_ledger)], capture_output=True, text=True)
    added = cli("add", "--id", "F-0002", "--text", "desde la CLI\nsegunda línea\x1b[31m")
    cli_id = added.stdout.strip()
    listed = cli("list", "--id", "F-0002")
    edited = cli("edit", "--comment", cli_id, "--text", "editado por la CLI")
    cli_listing = cli("list")
    removed = cli("delete", "--comment", cli_id)
    listing_after_delete = cli("list")
    ok("REQ-LED-010", added.returncode == 0 and re.fullmatch(r"C-[0-9a-f]{16}", cli_id) and listed.returncode == 0
       and "desde la CLI segunda línea" in listed.stdout and "\x1b" not in listed.stdout and listed.stdout.count("\n") == 2 and cli_id in listed.stdout
       and edited.returncode == 0 and "editado por la CLI" in cli_listing.stdout and removed.returncode == 0 and cli_id not in listing_after_delete.stdout
       and read_comments(comment_ledger)[0]["F-0002"][0]["text"] == "de otro hallazgo",
       "the CLI adds (printing the id), lists one control-free line per live comment, edits and deletes with the same events as the library")
    bytes_before_refusals = comments_file.read_bytes()
    cli_refusals = [cli("add", "--id", "F-0001", "--text", " "), cli("add", "--id", "F-0001", "--text", "\u200b"), cli("add", "--id", "F-0001", "--text", "x" * 8193),
                    cli("edit", "--comment", "C-" + "9" * 16, "--text", "x"), cli("delete", "--comment", "C-" + "9" * 16), cli("add", "--id", "F-9999", "--text", "x")]
    ok("REQ-LED-010", all(r.returncode == 1 and r.stdout == "" and r.stderr.strip() for r in cli_refusals)
       and "8192" in cli_refusals[2].stderr and comments_file.read_bytes() == bytes_before_refusals,
       "the CLI refuses a blank, invisible or over-long text, an unknown comment and an unknown finding with exit 1 and a message")
    # render never sees the comments (D3)
    ok("REQ-LED-010", comments_file.stat().st_size > 1000 and render_md(_load(comment_ledger), show_all=True) == render_without_comments
       and subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(comment_ledger), "--all"], capture_output=True, text=True).stdout
       == render_without_comments, "render with a comments file beside the ledger is byte for byte the render without it")
    list_cmd = lambda: subprocess.run([sys.executable, os.path.abspath(__file__), "list", "--ledger", str(comment_ledger)], capture_output=True, text=True)
    list_with = list_cmd()
    web_dir = comment_ws / ".gekko-web"
    web_dir.rename(comment_ws / ".gekko-web.off")
    try:
        list_without = list_cmd()
    finally:
        (comment_ws / ".gekko-web.off").rename(web_dir)
    ok("REQ-LED-010", list_with.returncode == 0 and list_with.stdout == list_without.stdout and list_with.stdout.count("\n") == 4
       and comments_file.exists() and "de otro hallazgo" not in list_with.stdout and "primer comentario" not in list_with.stdout,
       "list prints the same bytes with the comments file beside the ledger and without it, and none of their text")
    # spec 019 (T8): the vector and its justification are projected right after the score, as values in code spans
    with_vector = {**baseline[0], "cvss_vector": good, "cvss": 9.8, "cvss_justification": "justificación <b>"}
    vector_md = {lang: render_md([with_vector], lang) for lang in LABELS}
    ok("REQ-LED-002", "- **CVSS:** `9.8`\n- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`\n- **CVSS justification:** `justificación <b>`\n- **CWE:** `CWE-1`" in vector_md["en"]
       and "- **CVSS:** `9.8`\n- **Vector CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`\n- **Justificación CVSS:** `justificación <b>`\n- **CWE:** `CWE-1`" in vector_md["es"]
       and "<" not in _CODE_SPAN.sub("C", vector_md["en"]) and render_md(baseline) == expected,
       "render puts cvss_vector and cvss_justification right after cvss in both languages, in code spans, and a row without them renders as before")

    # T27 review: the comments-file lock, hostile files, unencodable ids, planted device nodes
    import time
    race_edit_ws = tmp / "comments-edit-race"
    race_edit_ws.mkdir()
    race_edit_ledger = race_edit_ws / "findings.jsonl"
    _save(race_edit_ledger, [{"id": "F-0001"}])
    race_cid = comment_add(race_edit_ledger, "F-0001", "base", "cli")
    # every child sleeps right after it reads the file, so without the lock they all read the same state and append the same prev
    edit_child = ("import sys, time; sys.path.insert(0, sys.argv[1]); import findings; read_all = findings._read_all\n"
                  "def slow(fd, cap):\n    data = read_all(fd, cap); time.sleep(0.05); return data\n"
                  "findings._read_all = slow; time.sleep(max(0, float(sys.argv[2]) - time.time()))\n"
                  "findings.comment_edit(findings.Path(sys.argv[3]), sys.argv[4], sys.argv[5], 'cli')")
    start_at = str(time.time() + 2.0)
    edits = [subprocess.Popen([sys.executable, "-c", edit_child, os.path.dirname(os.path.abspath(__file__)), start_at, str(race_edit_ledger), race_cid, f"e{i}"],
                              stderr=subprocess.PIPE) for i in range(12)]
    edit_codes = [proc.wait() for proc in edits]
    edit_visible, edit_bad = read_comments(race_edit_ledger)
    event_lines = comments_path(race_edit_ledger).read_bytes().split(b"\n")[:-1]
    chain_ok = all(json.loads(line)["prev"] == (hashlib.sha256(event_lines[i - 1]).hexdigest() if i else "") for i, line in enumerate(event_lines))
    ok("REQ-LED-009", edit_codes == [0] * 12 and not edit_bad and len(event_lines) == 13 and chain_ok
       and edit_visible["F-0001"][0]["text"] == json.loads(event_lines[-1])["text"],
       f"12 processes editing the same comment at once leave 13 lines without a bad one and one prev chain, each line hashing the one before (codes {edit_codes}, bad {edit_bad[:2]})")

    hostile_ws = tmp / "comments-hostile"
    (hostile_ws / ".gekko-web").mkdir(parents=True)
    _save(hostile_ws / "findings.jsonl", [{"id": "F-0001"}])
    hostile_event = {"v": 1, "op": "add", "finding": "F-\x1b]52;c;QUJD\x07\nF-9", "comment": "C-" + "5" * 16, "text": "visible", "at": "2026\x1b]52;c;QUJD\x07\nfake row\u202e",
                     "via": "cli", "prev": ""}
    (hostile_ws / ".gekko-web" / "comentarios.jsonl").write_text(json.dumps(hostile_event) + "\n")
    hostile_list = subprocess.run([sys.executable, os.path.abspath(__file__), "comment", "list", "--ledger", str(hostile_ws / "findings.jsonl")], capture_output=True, text=True)
    ok("REQ-LED-010", hostile_list.returncode == 0 and "visible" in hostile_list.stdout and hostile_list.stdout.count("\n") == 1
       and not any(c in hostile_list.stdout for c in "\x1b\x07\u202e"),
       "comment list prints one line and no control or format character from a hostile file's created time or finding id")

    surrogate_ws = tmp / "comments-surrogate"
    surrogate_ws.mkdir()
    surrogate_ledger = surrogate_ws / "findings.jsonl"
    _save(surrogate_ledger, [{"id": "F-\udc80"}])
    try:
        comment_add(surrogate_ledger, "F-\udc80", "x", "web")
        surrogate_result = "written"
    except Refusal as error:
        surrogate_result = error.kind
    except Exception as error:
        surrogate_result = type(error).__name__
    (surrogate_ws / ".gekko-web").mkdir(exist_ok=True)
    (surrogate_ws / ".gekko-web" / "comentarios.jsonl").write_text(json.dumps({**hostile_event, "finding": "F-\udc80"}) + "\n")
    ok("REQ-LED-009", surrogate_result == "invalid" and [n for n, _ in read_comments(surrogate_ledger)[1]] == [1],
       f"a finding id that is not UTF-8 encodable is refused as invalid (nothing written) and, in a hand-written file, is a bad line (got {surrogate_result})")
    clean_ws = tmp / "comments-surrogate-clean"
    clean_ws.mkdir()
    _save(clean_ws / "findings.jsonl", [{"id": "F-\udc80"}])
    try:
        comment_add(clean_ws / "findings.jsonl", "F-\udc80", "x", "web")
    except Refusal:
        pass
    ok("REQ-LED-009", not (clean_ws / ".gekko-web").exists(), "the refused comment on an unencodable id creates neither directory nor file")

    fifo_ws = tmp / "comments-fifo-spy"
    (fifo_ws / ".gekko-web").mkdir(parents=True)
    _save(fifo_ws / "findings.jsonl", [{"id": "F-1"}])
    os.mkfifo(fifo_ws / ".gekko-web" / "comentarios.jsonl")
    opened_names: list = []
    plain_open = os.open

    def naming_open(path, flags, *args, **kwargs):
        opened_names.append(path)
        return plain_open(path, flags, *args, **kwargs)

    os.open = naming_open
    try:
        read_comments(fifo_ws / "findings.jsonl")
        fifo_kind = None
    except Refusal as error:
        fifo_kind = error.kind
    finally:
        os.open = plain_open
    ok("REQ-LED-009", fifo_kind == "not_regular" and "comentarios.jsonl" not in opened_names,
       "web_open looks at an existing file with a no-follow stat and never opens a FIFO planted in its place")
    selftest_gallery(tmp)
    selftest_remediated(tmp)
    selftest_remediated_report(tmp)
    selftest_comment_images(tmp)
    selftest_report_captures(tmp)
    selftest_auditoria(tmp)
    selftest_derivacion_tecnica(tmp)
    selftest_campos_archivo(tmp)
    selftest_confirmar_root(tmp)
    selftest_spec055(tmp)
    selftest_spec056(tmp)
    selftest_spec057(tmp)
    selftest_spec062a(tmp)
    selftest_spec062b(tmp)
    selftest_spec063a(tmp)
    print("selftest OK")


def selftest_remediated(tmp: Path) -> None:
    """Spec 024 AC8: `remediated` (REQ-LED-011)."""
    import io, contextlib, subprocess, types
    ns = lambda **k: types.SimpleNamespace(**k)

    led = tmp / "remediated.jsonl"
    # REQ-LED-012: a row re-entering `confirmed` here carries an artifact and a quote it contains
    (tmp / "remediated-proof.txt").write_text("uid=0(root)\n")
    sha = lambda: hashlib.sha256(led.read_bytes()).hexdigest()

    def run(fn, **k):
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                fn(ns(ledger=str(led), **k))
            return None, out.getvalue()
        except SystemExit as e:
            return str(e.code), ""

    def setk(fid, status, **k):
        return run(cmd_set, id=fid, status=status, artifact=None, corroboration=k.pop("corroboration", None),
                   blocker=None, retest=k.pop("retest", None), **k)[0]

    def row(fid, status, **k):
        return {"id": fid, "title": fid, "severity": "high", "status": status, "target": "t",
                "evidence": {"artifact": "remediated-proof.txt", "quote": "uid=0(root)"}, **k}

    _save(led, [row("F-0001", "confirmed", corroboration="second signal"), row("F-0002", "confirmed"),
                row("F-0003", "triaged", corroboration="x"), row("F-0004", "hypothesis")])
    ok("REQ-LED-011", STATUSES[-1] == "remediated", "remediated is the last status")
    for fid, retest, rule in (("F-0001", None, "retest"), ("F-0001", "  ", "retest"), ("F-0003", "re-run, fixed", "confirmed"),
                              ("F-0004", "re-run, fixed", "confirmed"), ("F-0002", "re-run, fixed", "corroboration")):
        before = sha()
        msg = setk(fid, "remediated", retest=retest)
        ok("REQ-LED-011", msg is not None and rule in msg and sha() == before,
           f"set remediated on {fid} with retest {retest!r} is refused naming {rule} and writes nothing")
    ok("REQ-LED-011", setk("F-0001", "remediated", retest="re-ran after the patch: the payload now returns 403") is None
       and _load(led)[0]["status"] == "remediated" and _load(led)[0]["retest"].startswith("re-ran"),
       "set remediated with a retest note on a corroborated confirmed row changes the status and stores the note")
    before = sha()
    ok("REQ-LED-011", setk("F-0001", "remediated") is None and _load(led)[0]["retest"].startswith("re-ran"),
       "remediated -> remediated without a note keeps the old one")
    ok("REQ-LED-011", setk("F-0001", "confirmed") is None and _load(led)[0]["status"] == "confirmed"
       and _load(led)[0]["retest"].startswith("re-ran"), "remediated -> confirmed is allowed and the note stays as history")
    before = sha()
    ok("REQ-LED-011", setk("F-0001", "remediated") is not None and sha() == before,
       "a note from an earlier cycle does not count: re-entering remediated needs a note in the same call")
    ok("REQ-LED-011", setk("F-0001", "triaged", retest="ignored") is None and _load(led)[0]["retest"].startswith("re-ran"),
       "a retest is only written when the target status is remediated")
    before = sha()
    msg, _ = run(cmd_add, title="t", severity="low", status="remediated", target="t", command="", artifact="", output="", repro=[], kb=[])
    ok("REQ-LED-003", msg is not None and sha() == before, "add --status remediated is refused and writes nothing")
    setk("F-0002", "confirmed", corroboration="second signal")
    setk("F-0002", "remediated", retest="fixed")
    _, listed = run(cmd_list, status="remediated")
    ok("REQ-LED-011", listed.count("\n") == 1 and "F-0002" in listed, "list --status remediated filters")
    setk("F-0001", "confirmed")
    cli = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(led), "--id", "F-0002", "--status", "remediated"],
                         capture_output=True, text=True)
    cli2 = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(led), "--id", "F-0001", "--status", "remediated",
                           "--retest", "re-run: fixed"], capture_output=True, text=True)
    ok("REQ-LED-011", cli.returncode == 0 and cli2.returncode == 0 and _load(led)[0]["retest"] == "re-run: fixed",
       f"the real CLI accepts --retest ({cli.stderr!r} {cli2.stderr!r})")

    # REQ-LED-013: `refuted` carries a note of what was tested, same shape as retest but from any status and with no corroboration
    def setr(fid, status, refutation=None):
        return run(cmd_set, id=fid, status=status, artifact=None, corroboration=None, blocker=None, refutation=refutation)[0]

    _save(led, [row("F-0001", "hypothesis"), row("F-0002", "confirmed", corroboration="second signal"), row("F-0003", "triaged")])
    for note in (None, "  "):
        before = sha()
        msg = setr("F-0001", "refuted", note)
        ok("REQ-LED-013", msg is not None and "refutation" in msg and sha() == before,
           f"set refuted with refutation {note!r} is refused naming refutation and writes nothing")
    ok("REQ-LED-013", setr("F-0001", "refuted", "ran the payload twice: 403 both times, no reflection") is None
       and _load(led)[0]["status"] == "refuted" and _load(led)[0]["refutation"].startswith("ran the payload"),
       "set refuted with a note changes the status and stores it")
    ok("REQ-LED-013", setr("F-0002", "refuted", "second signal was a cached page") is None and _load(led)[1]["status"] == "refuted",
       "a confirmed row can be refuted: any previous status, no corroboration asked")
    ok("REQ-LED-013", setr("F-0001", "refuted") is None and _load(led)[0]["refutation"].startswith("ran the payload"),
       "refuted -> refuted without a note is accepted and keeps the old one")
    ok("REQ-LED-013", setr("F-0001", "triaged") is None and _load(led)[0]["status"] == "triaged" and _load(led)[0]["refutation"].startswith("ran the payload"),
       "refuted -> another status keeps the note as history")
    ok("REQ-LED-013", setr("F-0003", "hypothesis", "ignored") is None and "refutation" not in _load(led)[2],
       "a refutation is only written when the target status is refuted")
    cli = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(led), "--id", "F-0003", "--status", "refuted"],
                         capture_output=True, text=True)
    cli2 = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(led), "--id", "F-0003", "--status", "refuted",
                           "--refutation", "re-ran the exploit: patched"], capture_output=True, text=True)
    ok("REQ-LED-013", cli.returncode != 0 and cli2.returncode == 0 and _load(led)[2]["refutation"] == "re-ran the exploit: patched",
       f"the real CLI refuses refuted without --refutation and accepts it with ({cli.stderr!r} {cli2.stderr!r})")

    base = {"id": "F-0001", "title": "t", "severity": "high", "status": "refuted", "target": "t", "summary": "s", "evidence": {"command": "c", "output": "o"}}
    pairs = [(r, {**r, "refutation": "REFUTATION-CANARY"}) for r in (base, {**base, "id": "F-0002", "status": "confirmed", "corroboration": "sig"})]
    led_a, led_b = tmp / "l13-a.jsonl", tmp / "l13-b.jsonl"
    _save(led_a, [a for a, _ in pairs])
    _save(led_b, [b for _, b in pairs])
    render = lambda path, *a: subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(path), *a], capture_output=True, text=True).stdout
    ok("REQ-LED-013", render(led_a) == render(led_b) and render(led_a, "--all") == render(led_b, "--all") and render(led_a, "--all") != ""
       and "REFUTATION-CANARY" not in render(led_b, "--all"), "render and render --all are the same bytes with and without refutation on the rows")


def selftest_remediated_report(tmp: Path) -> None:
    """Spec 024 AC10/AC11 (L part): remediated rows in render and render_report."""
    import io, contextlib, subprocess

    base = {"target": "t", "evidence": {"command": "c"}}
    openrow = {**base, "id": "F-0001", "title": "OPEN-CANARY", "severity": "low", "status": "confirmed", "corroboration": "sig"}
    fixed = {**base, "id": "F-0002", "title": "FIXED-CANARY", "severity": "critical", "status": "remediated", "corroboration": "sig",
             "retest": "RETEST-CANARY", "blocker": "OLD-BLOCKER-CANARY"}
    no_note = {**base, "id": "F-0003", "title": "NONOTE-CANARY", "severity": "high", "status": "remediated", "corroboration": "sig"}
    no_corr = {**base, "id": "F-0004", "title": "NOCORR-CANARY", "severity": "high", "status": "remediated", "retest": "x"}
    stale = {**base, "id": "F-0005", "title": "STALE-CANARY", "severity": "medium", "status": "confirmed", "corroboration": "sig", "retest": "STALE-NOTE-CANARY"}
    rows = [openrow, fixed, no_note, no_corr, stale]
    ok("REQ-LED-011", [r["id"] for r in included(rows)] == ["F-0005", "F-0001", "F-0002"],
       "included: open confirmed first by severity, then remediated with corroboration and note; the rest out")
    heads = {"en": ("Remediated (1)", "Retest", "**Remediated:** 1"), "es": ("Remediados (1)", "Nueva prueba", "**Remediados:** 1")}
    for lang, (head, label, count) in heads.items():
        outs = {"plain": render_md(rows, lang), **{t: render_report(rows, lang, t, None, "ws") for t in DRAFT_FIELDS}}
        for name, out in outs.items():
            ok("REQ-LED-011", out.index("OPEN-CANARY") < out.index(head) < out.index("FIXED-CANARY") and "RETEST-CANARY" in out
               and label in out and not any(c in out for c in ("NONOTE", "NOCORR", "OLD-BLOCKER", "STALE-NOTE")),
               f"{lang}/{name}: remediated after the open ones under its heading with the note; no-note, no-corroboration, old blocker and stale note are out")
            if name != "plain":
                crit = "**Critical:** 0" if lang == "en" else "**Críticas:** 0"
                ok("REQ-LED-011", crit in out,
                   f"{lang}/{name}: the severity count leaves the remediated critical row out ({crit})")
                ok("REQ-LED-011", out.count(count) >= 1 or name == "ejecutivo" and count in out, f"{lang}/{name}: the remediated count is apart")
        ok("REQ-LED-011", count not in render_report([openrow], lang, "tecnico", None, "ws") and head.split(" (")[0] not in render_md([openrow], lang),
           f"{lang}: without remediated rows no heading and no count")
    only = render_report([fixed], "en", "tecnico", None, "ws")
    ok("REQ-LED-011", only.index(LABELS["en"]["empty"]) < only.index("Remediated (1)") < only.index("FIXED-CANARY"),
       "only remediated rows: the empty label, then the remediated block")
    led = tmp / "rem-report.jsonl"
    _save(led, rows)
    run = lambda *a: subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(led), *a], capture_output=True, text=True).stdout
    ok("REQ-LED-011", run() == render_md(rows) and run("--tipo", "ejecutivo", "--workspace", "ws") == render_report(rows, "en", "ejecutivo", None, "ws")
       and "FIXED-CANARY" in run("--all") and run("--all").index("OPEN-CANARY") < run("--all").index("Remediated (3)"),
       "render, render --all and render --tipo project the remediated block")


def selftest_comment_images(tmp: Path) -> None:
    """Spec 024 AC1-AC3 (L part): images in comments and the gallery delete that reaches them (REQ-RPT-070)."""
    import threading, shutil
    from unittest import mock
    me = sys.modules[__name__]

    def kind(fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
        except Refusal as error:
            return error.kind
        except OSError as error:
            return type(error).__name__
        return None

    counter = iter(range(70, 700))
    png = lambda: prepare_images([selftest_png(*(lambda k: (k, k))(next(counter)))])[0]
    row = {"title": "t", "severity": "low", "status": "triaged", "target": "x", "evidence": {"command": "c"}}

    def fresh(name):
        ws = tmp / f"ci-{name}"
        ws.mkdir()
        led = ws / "findings.jsonl"
        _save(led, [{"id": "F-0001", **row}, {"id": "F-0002", **row}])
        return ws, led

    def snap(ws):
        read = lambda p: p.read_bytes() if p.exists() else b""
        return (read(ws / "findings.jsonl"), read(ws / ".gekko-web" / "comentarios.jsonl"), read(ws / "evidencia" / "galeria.jsonl"),
                sorted(p.name for p in (ws / "evidencia").iterdir()) if (ws / "evidencia").exists() else [])
    cfile = lambda led: comments_path(led)
    lines = lambda led: [json.loads(l) for l in cfile(led).read_text().splitlines()]

    # --- comment_add with images
    ws, led = fresh("add")
    a, b = png(), png()
    gallery_upload(led, [a])
    plain = comment_add(led, "F-0001", "sin imagen", "web", comment_id="C-" + "0" * 16)
    ok("REQ-RPT-070", set(lines(led)[0]) == {"v", "op", "finding", "comment", "text", "at", "via", "prev"},
       "a comment without images writes the event of today: no `images` key")
    cid = comment_add(led, "F-0001", "con dos", "web", images=[b], choose=[a.sha256, a.sha256])
    event = lines(led)[1]
    shown = read_comments(led)[0]["F-0001"][1]
    ok("REQ-RPT-070", event["images"] == [a.sha256, b.sha256] and shown["images"] == [a.sha256, b.sha256]
       and (ws / "evidencia" / f"{b.sha256}.png").read_bytes() == b.data and b.sha256 in read_gallery(ws).live,
       "choosing one and uploading one: the event carries their union without repeats, the upload is stored with its alta")
    before = snap(ws)
    again = comment_add(led, "F-0001", "con dos", "web", comment_id=cid, images=[b], choose=[a.sha256])
    ok("REQ-RPT-070", again == cid and snap(ws) == before and kind(comment_add, led, "F-0001", "con dos", "web", comment_id=cid, choose=[a.sha256]) == "stale"
       and kind(comment_add, led, "F-0001", "con dos", "web", comment_id=cid) == "stale" and snap(ws) == before,
       "the same id, text and images again writes nothing; the same id with other images is stale")
    comment_edit(led, cid, "editado", "web")
    ok("REQ-RPT-070", read_comments(led)[0]["F-0001"][1]["images"] == [a.sha256, b.sha256] and "images" not in lines(led)[-1],
       "editing the text keeps the images")
    before = snap(ws)
    other_ws, other_led = fresh("other")
    foreign = png()
    gallery_upload(other_led, [foreign])
    refused = {"foreign": kind(comment_add, led, "F-0001", "x", "web", choose=[foreign.sha256]),
               "absent": kind(comment_add, led, "F-0001", "x", "web", choose=["f" * 64]),
               "blank": kind(comment_add, led, "F-0001", " ", "web", choose=[a.sha256])}
    ok("REQ-RPT-070", refused == {"foreign": "not_in_gallery", "absent": "not_in_gallery", "blank": "invalid"} and snap(ws) == before,
       f"an image of another workspace, a missing hash and a blank text with an image are refused with nothing written ({refused})")
    big = [png() for _ in range(4)]
    gallery_upload(led, big)
    many = [a.sha256, b.sha256, *(p.sha256 for p in big)]
    extra = [png() for _ in range(3)]
    gallery_upload(led, extra)
    before = snap(ws)
    ok("REQ-RPT-070", kind(comment_add, led, "F-0001", "nueve", "web", choose=[*many, *(p.sha256 for p in extra)]) == "limit" and snap(ws) == before,
       "nine images are refused with nothing written")
    ok("REQ-RPT-070", kind(comment_add, led, "F-0001", "ocho", "web", choose=[*many, *(p.sha256 for p in extra[:2])]) is None, "eight images are accepted")
    # a broken or full comments file: nothing written and the upload is not left behind
    for name, damage in (("corrupt", lambda f: f.write_bytes(f.read_bytes() + b"basura\n")), ("full", None)):
        w2, l2 = fresh(name)
        g1, new = png(), png()
        gallery_upload(l2, [g1])
        comment_add(l2, "F-0001", "uno", "web")
        if damage:
            damage(cfile(l2))
        before = snap(w2)
        if damage:
            result = kind(comment_add, l2, "F-0001", "dos", "web", images=[new], choose=[g1.sha256])
        else:
            with mock.patch("findings_pkg.media.COMMENTS_MAX_BYTES", len(cfile(l2).read_bytes()) + 10):
                result = kind(comment_add, l2, "F-0001", "dos", "web", images=[new], choose=[g1.sha256])
        ok("REQ-RPT-070", result == ("corrupt" if damage else "full") and snap(w2) == before and not (w2 / "evidencia" / f"{new.sha256}.png").exists(),
           f"a {name} comments file refuses with nothing written and without the uploaded image")
    # hostile `images` in a hand-written file are bad lines
    w3, l3 = fresh("hostile")
    (w3 / ".gekko-web").mkdir()
    base_event = {"v": 1, "op": "add", "finding": "F-0001", "text": "t", "at": "x", "via": "web", "prev": ""}
    hostile = [None, "no", [1], ["A" * 64], ["a" * 63], ["a" * 64, "a" * 64], [f"{i:064x}" for i in range(9)], [], {}]
    cfile(l3).write_text("".join(json.dumps({**base_event, "comment": f"C-{i:016x}", "images": value}) + "\n" for i, value in enumerate(hostile)))
    visible, bad = read_comments(l3)
    ok("REQ-LED-009", len(bad) == len(hostile) and not visible, f"a malformed `images` (not a list, bad or repeated hash, over 8, empty on add) is a bad line ({len(bad)} of {len(hostile)})")

    # --- gallery_delete reaches the comments
    def stamp(led):
        data = led.read_bytes()
        return delete_stamp(hashlib.sha256(data).hexdigest(), read_gallery(led.parent).digest, read_comments_state(led)[2])

    def setup(name):
        w, l = fresh(name)
        x, y = png(), png()
        gallery_upload(l, [x, y])
        set_evidence(l, "F-0001", status="triaged", choose=[x.sha256])
        c1 = comment_add(l, "F-0001", "uno", "web", choose=[x.sha256])
        c2 = comment_add(l, "F-0002", "dos", "web", choose=[x.sha256, y.sha256])
        c3 = comment_add(l, "F-0002", "tres", "web", choose=[y.sha256])
        return w, l, x, y, c1, c2, c3

    w, l, x, y, c1, c2, c3 = setup("del")
    result = gallery_delete(l, x.sha256, "png", expect=stamp(l), confirm=True)
    now = read_comments(l)[0]
    edits = [e for e in lines(l) if e["op"] == "edit"]
    baja = json.loads((w / "evidencia" / "galeria.jsonl").read_text().splitlines()[-1])
    ok("REQ-RPT-070", [e["comment"] for e in edits] == [c1, c2] and [e["text"] for e in edits] == ["uno", "dos"] and all(e["via"] == "web" for e in edits)
       and [e["images"] for e in edits] == [[], [y.sha256]] and now["F-0001"][0]["images"] == [] and now["F-0002"][0]["images"] == [y.sha256]
       and now["F-0002"][1]["images"] == [y.sha256] and baja["comentarios"] == [c1, c2] and baja["hallazgos"] == ["F-0001"]
       and not (w / "evidencia" / f"{x.sha256}.png").exists() and result["hallazgos"] == ["F-0001"] and row_shots(_load(l)[0]) == [],
       "deleting an image used by a row and two comments: the row loses it, each comment gets an `edit` with the same text and no such image, the baja names the comments")
    w, l, x, y, *_ = setup("nocomment")
    gallery_delete(l, y.sha256, "png", expect=stamp(l), confirm=True)
    w2, l2 = fresh("plain")
    z = png()
    gallery_upload(l2, [z])
    gallery_delete(l2, z.sha256, "png", expect=stamp(l2), confirm=True)
    ok("REQ-RPT-070", "comentarios" in json.loads((w / "evidencia" / "galeria.jsonl").read_text().splitlines()[-1])
       and set(json.loads((w2 / "evidencia" / "galeria.jsonl").read_text().splitlines()[-1])) == {"evento", "sha256", "at", "via", "hallazgos"},
       "a baja carries `comentarios` only when a comment used the image; without comments it has the keys of today")
    w, l, x, y, *_ = setup("stale")
    shown_stamp = stamp(l)
    comment_add(l, "F-0001", "nuevo después de mostrar", "web")
    before = snap(w)
    ok("REQ-RPT-070", kind(gallery_delete, l, x.sha256, "png", expect=shown_stamp, confirm=True) == "stale" and snap(w) == before,
       "a comment added after the gallery was shown makes the delete stale and writes nothing")
    w, l, x, y, *_ = setup("idxfull")
    with mock.patch("findings_pkg.media.GALLERY_INDEX_MAX_BYTES", len((w / "evidencia" / "galeria.jsonl").read_bytes()) + 10):
        before, expect = snap(w), stamp(l)
        refused = kind(gallery_delete, l, x.sha256, "png", expect=expect, confirm=True)
    ok("REQ-RPT-070", refused == "gallery_state" and snap(w) == before and x.sha256 in read_comments(l)[0]["F-0001"][0]["images"],
       f"a full Adjuntos index refuses before the comments change: nothing written, the comment keeps its image ({refused})")
    for name, damage in (("corrupt", lambda f: f.write_bytes(f.read_bytes() + b"basura\n")), ("full", None)):
        w, l, x, y, *_ = setup("c" + name)
        if damage:
            damage(cfile(l))
        patch = (mock.patch("findings_pkg.media.COMMENTS_MAX_BYTES", len(cfile(l).read_bytes()) + 10)
                 if not damage else contextlib.nullcontext())
        with patch:
            if damage:
                expect = delete_stamp(hashlib.sha256(l.read_bytes()).hexdigest(), read_gallery(w).digest, len(cfile(l).read_bytes()))
            else:
                expect = stamp(l)
            before = snap(w)
            result = kind(gallery_delete, l, x.sha256, "png", expect=expect, confirm=True)
        ok("REQ-RPT-070", result == "comments_state" and snap(w) == before, f"a {name} comments file refuses with `comments_state` and writes nothing")
    # injected failures: at most an unused image or a file with its baja, never a comment or row pointing at a deleted file
    def pointing_at_missing(w, l):
        files = {p.name for p in (w / "evidencia").iterdir()}
        gallery = read_gallery(w)
        refs = {h for r in _load(l) for h in [s["sha256"] for s in row_shots(r) or []]} | {h for cs in read_comments(l)[0].values() for c in cs for h in c["images"]}
        return [h for h in refs if f"{h}.png" not in files]

    for step, target in (("comments", "findings_pkg.media._comment_append"), ("ledger", "findings_pkg.ledger._save"),
                         ("index", "findings_pkg.media._append_index"), ("unlink", "findings_pkg.io_safe.web_unlink")):
        w, l, x, y, *_ = setup("f" + step)
        expect = stamp(l)
        with mock.patch(target, side_effect=OSError("inyectado")) as m_fail:
            result = kind(gallery_delete, l, x.sha256, "png", expect=expect, confirm=True)
        assert m_fail.called, f"centinela R1: {target} nunca se disparó en gallery_delete ({step})"
        ok("REQ-RPT-070", result == "OSError" and not pointing_at_missing(w, l), f"a failure at the {step} step leaves nothing pointing at a deleted file")
    # two threads x 20: delete and comment-with-image never deadlock
    w, l = fresh("race")
    images = [png() for _ in range(20)]
    gallery_upload(l, images[:4])
    gallery_upload(l, images[4:8])
    gallery_upload(l, images[8:12])
    gallery_upload(l, images[12:16])
    gallery_upload(l, images[16:])

    def deleter():
        for image in images:
            kind(gallery_delete, l, image.sha256, "png", expect=stamp(l), confirm=True)

    def commenter():
        for image in images:
            kind(comment_add, l, "F-0001", "carrera", "web", choose=[image.sha256])

    threads = [threading.Thread(target=deleter), threading.Thread(target=commenter)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    ok("REQ-RPT-070", not any(t.is_alive() for t in threads) and not pointing_at_missing(w, l),
       "a delete and a comment-with-image racing in two threads x 20 finish and leave no comment pointing at a deleted file")
    # comments with images change no deliverable
    w, l, x, y, *_ = setup("deliver")
    rows = _load(l)
    rows[0].update(status="confirmed", corroboration="sig")
    _save(l, rows)
    outputs = lambda: [render_md(_load(l), "en"), *(render_report(_load(l), lang, tipo, None, "ws") for lang in LABELS for tipo in DRAFT_FIELDS)]
    with_comments = outputs()
    shutil.rmtree(w / ".gekko-web")
    ok("REQ-RPT-070", with_comments == outputs(), "render and both reports are the same bytes with and without comments that carry images")


def selftest_gallery(tmp: Path) -> None:
    """Spec 023a: the per-workspace image gallery (REQ-RPT-059, 060, 062)."""
    import threading, subprocess
    from unittest import mock

    def kind(fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
        except Refusal as error:
            return error.kind
        except (OSError, ValueError) as error:
            return type(error).__name__
        return None

    big_jpeg = selftest_jpeg(1, 1, segmentos=tuple((0xe1, b"Exif\x00\x00GPS" + b"x" * 60000) for _ in range(5)))
    small_png = selftest_png(1, 1)

    # T1: scaffolding. O_EXCL never falls back to the existing file; stripping takes its limits as parameters.
    gw = tmp / "g-scaffold"
    gw.mkdir()
    fd = web_open(gw, ("evidencia", "x.png"), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    os.write(fd, b"first")
    os.close(fd)
    again = kind(web_open, gw, ("evidencia", "x.png"), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    ok("REQ-RPT-034", again == "FileExistsError" and (gw / "evidencia" / "x.png").read_bytes() == b"first",
       f"web_open with O_EXCL refuses a file that exists instead of opening it (got {again})")
    ok("REQ-RPT-058", len(big_jpeg) > 262144 and kind(strip_image_metadata, big_jpeg) == "ValueError",
       "strip_image_metadata keeps refusing a 300 KiB JPEG with the logo limits")
    cleaned = strip_image_metadata(big_jpeg, 5 * 2**20, 16384)
    ok("REQ-RPT-058", len(cleaned) < 1000 and validate_image(cleaned, 5 * 2**20, 16384)[0] == "image/jpeg"
       and strip_image_metadata(small_png) == small_png,
       "strip_image_metadata with the gallery limits removes the APP1 of a big capture; the defaults give the same bytes for a clean PNG")

    # T2 L-1: store, index and dedup
    def index_bytes(ws):
        try:
            return (ws / "evidencia" / "galeria.jsonl").read_bytes()
        except FileNotFoundError:
            return b""

    def tree(ws):  # names, inodes and mtimes of what the gallery keeps
        out = {}
        for item in sorted((ws / "evidencia").glob("*.*g")) if (ws / "evidencia").exists() else []:
            info = item.stat()
            out[item.name] = (info.st_ino, info.st_mtime_ns, item.read_bytes())
        return out

    ws1 = tmp / "g1"
    ws1.mkdir()
    led1 = ws1 / "findings.jsonl"
    entries = gallery_upload(led1, prepare_images([small_png, big_jpeg]))
    sha_png, sha_jpg = hashlib.sha256(small_png).hexdigest(), hashlib.sha256(big_jpeg).hexdigest()
    lines = [json.loads(line) for line in index_bytes(ws1).splitlines()]
    modes = [stat.S_IMODE((ws1 / "evidencia").stat().st_mode), stat.S_IMODE((ws1 / "evidencia" / f"{sha_png}.png").stat().st_mode),
             stat.S_IMODE((ws1 / "evidencia" / f"{sha_jpg}.jpg").stat().st_mode)]
    ok("REQ-RPT-059", (ws1 / "evidencia" / f"{sha_png}.png").read_bytes() == small_png and (ws1 / "evidencia" / f"{sha_jpg}.jpg").read_bytes() == big_jpeg
       and modes == [0o700, 0o600, 0o600] and [e.sha256 for e in entries] == [sha_png, sha_jpg]
       and [set(line) for line in lines] == [{"evento", "sha256", "type", "bytes", "metadatos", "added", "via"}] * 2
       and [(line["type"], line["bytes"], line["metadatos"], line["via"]) for line in lines]
       == [("image/png", len(small_png), False, "web"), ("image/jpeg", len(big_jpeg), True, "web")],
       f"gallery_upload writes <sha256>.png/.jpg once (0700/0600) and one alta each with exact keys, metadatos only for the JPEG with APP1 (modes {[oct(m) for m in modes]})")
    before_tree, before_index = tree(ws1), index_bytes(ws1)
    gallery_upload(led1, prepare_images([small_png]))
    race = [threading.Thread(target=gallery_upload, args=(led1, prepare_images([selftest_png(2, 2)]))) for _ in range(2)]
    [t.start() for t in race]
    [t.join() for t in race]
    after_tree, after_index = tree(ws1), index_bytes(ws1)
    live1 = read_gallery(ws1).live
    ok("REQ-RPT-059", all(after_tree[k] == v for k, v in before_tree.items()) and len(after_tree) == len(before_tree) + 1
       and after_index.startswith(before_index) and len(live1) == 3 and live1[sha_png].added == entries[0].added,
       "the same image again changes no inode, mtime or entry; two threads uploading one new image leave one file and one alta; the index only grows")
    plant = ws1 / "evidencia"
    other_png, third_png = selftest_png(3, 3), selftest_png(4, 4)
    sha_other, sha_third = hashlib.sha256(other_png).hexdigest(), hashlib.sha256(third_png).hexdigest()
    (plant / f"{sha_other}.png").write_bytes(other_png)
    planted_inode = (plant / f"{sha_other}.png").stat().st_ino
    (plant / f"{sha_third}.png").write_bytes(b"not that image")
    gallery_upload(led1, prepare_images([other_png]))
    index_before_conflict = index_bytes(ws1)
    conflict = kind(gallery_upload, led1, prepare_images([third_png]))
    ok("REQ-RPT-059", (plant / f"{sha_other}.png").stat().st_ino == planted_inode and sha_other in read_gallery(ws1).live
       and conflict == "gallery_state" and index_bytes(ws1) == index_before_conflict and (plant / f"{sha_third}.png").read_bytes() == b"not that image",
       f"a file planted without an alta is reused when its bytes match (new alta, same inode) and refused with 409 when they do not (got {conflict})")

    # T2 L-5: validation by content, before anything is written
    bad_files = {
        "SVG": b"<svg onload='x'/>", "HTML como PNG": b"<script>x</script>", "GIF": b"GIF89a", "cola tras IEND": selftest_png(1, 1, cola=b"PK\x03\x04"),
        "cola tras EOI": selftest_jpeg(1, 1, cola=b"<html>"), "CRC roto": small_png[:29] + bytes((small_png[29] ^ 1,)) + small_png[30:],
        "0 bytes": b"", "más de 5 MiB": small_png[:-12] + b"x" * (5 * 2**20) , "lado 16385": selftest_png(16385, 1), "8000 x 6251": selftest_png(8000, 6251),
    }
    results = {name: kind(prepare_images, [small_png, data, small_png]) for name, data in bad_files.items()}
    messages = []
    for data in bad_files.values():
        try:
            prepare_images([small_png, data, small_png])
        except Refusal as error:
            messages.append(str(error))
    ok("REQ-RPT-059", set(results.values()) == {"invalid_image"} and all("archivo 2 de 3" in m and "no se guardó nada" in m for m in messages) and len(messages) == len(bad_files)
       and kind(prepare_images, [small_png] * 5) == "limit" and [p.mime for p in prepare_images([small_png, selftest_jpeg(1, 1)])] == ["image/png", "image/jpeg"],
       f"prepare_images refuses SVG, HTML as PNG, GIF, tails after IEND/EOI, bad CRC, 0 bytes, over 5 MiB, side over 16384 and 50 MP (by header), naming 'archivo N de M' (got {results})")

    # T2 L-8: every read rechecks the bytes; hostile entries and index lines open nothing
    ws8 = tmp / "g8"
    ws8.mkdir()
    entry = gallery_upload(ws8 / "findings.jsonl", prepare_images([small_png]))[0]
    ok("REQ-RPT-059", read_image(ws8, entry) == small_png and read_image(ws8, entry, validate=True) == small_png, "read_image returns the stored bytes, validated")
    path8 = ws8 / "evidencia" / f"{entry.sha256}.png"
    path8.write_bytes(small_png[:-1] + b"\x00")
    flipped = kind(read_image, ws8, entry)
    path8.write_bytes(small_png)
    html_entry = Entry(hashlib.sha256(b"<html>x</html>").hexdigest(), "image/png", 14, entry.added, False)
    (ws8 / "evidencia" / f"{html_entry.sha256}.png").write_bytes(b"<html>x</html>")
    wrong_type = Entry(entry.sha256, "image/jpeg", entry.bytes, entry.added, False)
    (ws8 / "evidencia" / f"{entry.sha256}.jpg").write_bytes(small_png)
    hostile = [kind(read_image, ws8, Entry(sha, mime, 1, "x", False)) for sha, mime in
               (("../scope.txt", "image/png"), (entry.sha256.upper(), "image/png"), (entry.sha256, "text/html"), (entry.sha256, "image/svg+xml"), (None, None))]
    ok("REQ-RPT-059", flipped == "gallery_state" and kind(read_image, ws8, html_entry, validate=True) == "gallery_state"
       and kind(read_image, ws8, wrong_type, validate=True) == "gallery_state" and hostile == ["not_found"] * 5,
       f"read_image detects one changed byte, refuses HTML under its own sha256 and a PNG filed as image/jpeg, and opens nothing for a hostile entry (got {flipped}, {hostile})")
    good_line = json.dumps({"evento": "alta", "sha256": "a" * 64, "type": "image/png", "bytes": 5, "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"})
    hostile_lines = [{"evento": "alta", "sha256": "../scope.txt"}, {"evento": "alta", "sha256": "A" * 64, "type": "image/png", "bytes": 5, "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"},
                     {"evento": "alta", "sha256": "b" * 64, "type": "text/html", "bytes": 5, "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"},
                     {"evento": "alta", "sha256": "c" * 64, "type": "image/png", "bytes": "5", "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"},
                     {"evento": "alta", "sha256": "d" * 64, "type": "image/png", "bytes": 5, "metadatos": 0, "added": "2026-11-17T00:00:00Z", "via": "web"},
                     {"evento": "alta", "sha256": "e" * 64, "type": "image/png", "bytes": 5, "metadatos": False, "added": "ayer", "via": "web", "extra": 1},
                     {"evento": "baja", "sha256": "f" * 64, "at": "2026-11-17T00:00:00Z", "via": "web", "hallazgos": []}]
    ws_h = tmp / "g-hostile"
    (ws_h / "evidencia").mkdir(parents=True)
    (ws_h / "evidencia" / "galeria.jsonl").write_bytes(("\n".join([good_line, "{roto", *map(json.dumps, hostile_lines), "[]"]) + "\n").encode())
    folded = read_gallery(ws_h)
    (ws_h / "evidencia" / "galeria.jsonl").write_bytes(b"x" * (GALLERY_INDEX_MAX_BYTES + 1))
    huge = read_gallery(ws_h)
    ok("REQ-RPT-059", list(folded.live) == ["a" * 64] and [n for n, _ in folded.bad] == list(range(2, 11)) and not folded.error
       and huge.error and not huge.live and read_gallery(tmp / "g-nada") == Gallery({}, [], hashlib.sha256(b"").hexdigest(), "") and not (tmp / "g-nada").exists(),
       f"a broken or hostile index line is a bad line (good entries stay visible); an index over its cap is an error; a missing index is empty and read_gallery creates nothing (bad {[n for n, _ in folded.bad]})")

    # T3 L-3 / L-4: attach and remove under the row's own lock
    ws3 = tmp / "g3"
    ws3.mkdir()
    led3 = ws3 / "findings.jsonl"
    # REQ-LED-012: the rows that the loop moves to `confirmed` carry an artifact and a quote it contains
    (ws3 / "proof.txt").write_text("second signal: the same uid=0(root) line\n")
    # the last group is set to remediated, which only a corroborated confirmed row may become (REQ-LED-011)
    rows3 = [{"id": f"F-{i:04d}", "title": "t", "severity": "low", "status": "confirmed" if 15 < i <= 18 else st, "corroboration": "x",
              "evidence": {"command": "c", "artifact": "proof.txt", "quote": "the same uid=0(root) line"}, "created": "x", "updated": "x"}
             for i, st in enumerate(STATUSES * 3 + ["triaged"] * 4, 1)]
    _save(led3, rows3)
    img_a, img_b = prepare_images([selftest_png(21, 21)])[0], prepare_images([selftest_png(22, 22)])[0]
    gallery_upload(led3, [img_a, img_b])
    fresh = iter(range(30, 300))
    state_args = {"confirmed": {"corroboration": "segunda señal"}, "needs_validation": {"blocker": "ver X"},
                  "remediated": {"retest": "vuelto a probar: ya no responde"}, "refuted": {"refutation": "probado a mano: sin efecto"}}
    row_shots = lambda fid: [x["sha256"] for x in _load(led3)[int(fid[2:]) - 1].get("evidence", {}).get("screenshots", [])]
    done = []
    for n, st in enumerate(STATUSES):
        extra = state_args.get(st, {})
        i_id, ii_id, iii_id = f"F-{n * 3 + 1:04d}", f"F-{n * 3 + 2:04d}", f"F-{n * 3 + 3:04d}"
        files_before = sorted(p.name for p in (ws3 / "evidencia").iterdir())
        set_evidence(led3, i_id, status=st, **extra, choose=[img_a.sha256, img_b.sha256])
        ok_i = row_shots(i_id) == [img_a.sha256, img_b.sha256] and sorted(p.name for p in (ws3 / "evidencia").iterdir()) == files_before
        up = prepare_images([selftest_png(*(lambda k: (k, k))(next(fresh)))])
        set_evidence(led3, ii_id, status=st, **extra, images=up)
        ok_ii = row_shots(ii_id) == [up[0].sha256] and (ws3 / "evidencia" / f"{up[0].sha256}.png").read_bytes() == up[0].data
        up2 = prepare_images([selftest_png(*(lambda k: (k, k))(next(fresh)))])
        set_evidence(led3, iii_id, status=st, **extra, choose=[img_a.sha256, up[0].sha256], images=[*up2, img_a])
        ok_iii = row_shots(iii_id) == [img_a.sha256, up[0].sha256, up2[0].sha256]
        record = _load(led3)[int(iii_id[2:]) - 1]["evidence"]["screenshots"][2]
        done.append((st, ok_i, ok_ii, ok_iii, set(record) == {"sha256", "type", "estado", "added", "via"} and record["estado"] == st and record["via"] == "web"
                     and _load(led3)[int(iii_id[2:]) - 1]["status"] == st))
    ok("REQ-RPT-060", all(all(d[1:]) for d in done), f"set_evidence in the six statuses: choose two, upload one, both at once (union without repeats), each record with sha256/type/estado/added/via ({done})")
    live3 = read_gallery(ws3).live
    ledger_before = led3.read_bytes()
    index_before = index_bytes(ws3)
    errors = {"already": kind(set_evidence, led3, "F-0001", status="hypothesis", choose=[img_a.sha256]),
              "conflict": kind(set_evidence, led3, "F-0001", status="hypothesis", choose=[img_a.sha256], remove=[img_a.sha256]),
              "not_attached": kind(set_evidence, led3, "F-0002", status="triaged", remove=[img_a.sha256]),
              "not_in_gallery": kind(set_evidence, led3, "F-0019", status="triaged", choose=["f" * 64]),
              "malformed": kind(set_evidence, led3, "F-0019", status="triaged", choose=["../x"])}
    ok("REQ-RPT-060", errors["already"] == "already_attached" and errors["conflict"] == "conflict" and errors["not_attached"] == "not_attached"
       and errors["not_in_gallery"] == "not_in_gallery" and errors["malformed"] == "not_in_gallery" and led3.read_bytes() == ledger_before and index_bytes(ws3) == index_before,
       f"a hash already attached, choosing and removing the same one, removing one the row lacks and a missing or malformed hash are refused with nothing written ({errors})")
    nine = [prepare_images([selftest_png(*(lambda k: (k, k))(next(fresh)))])[0] for _ in range(9)]
    set_evidence(led3, "F-0020", status="triaged", images=nine[:4])
    set_evidence(led3, "F-0020", status="triaged", images=nine[4:8])
    over_row = kind(set_evidence, led3, "F-0020", status="triaged", images=nine[8:])
    ok("REQ-RPT-060", over_row == "limit" and len(row_shots("F-0020")) == 8 and not (nine[8].sha256 in {p.stem for p in (ws3 / "evidencia").iterdir()}),
       f"a ninth image on one finding is refused (limit) before its file is written (got {over_row})")
    # unattach: only that row, the gallery stays, the index gains no event
    index_before = index_bytes(ws3)
    files_before = sorted(p.name for p in (ws3 / "evidencia").iterdir())
    third_before = row_shots("F-0003")
    set_evidence(led3, "F-0001", status="hypothesis", remove=[img_a.sha256])
    ok("REQ-RPT-060", row_shots("F-0001") == [img_b.sha256] and row_shots("F-0003") == third_before and len(third_before) == 3
       and index_bytes(ws3) == index_before and sorted(p.name for p in (ws3 / "evidencia").iterdir()) == files_before,
       "removing an image takes the record out of that finding only; the file and the index stay as they were")
    # a row whose evidence is text, a broken or full index, a failing _save, a later CLI set
    _save(led3, [*_load(led3), {"id": "F-0099", "title": "t", "severity": "low", "status": "triaged", "evidence": "texto", "created": "x", "updated": "x"}])
    ledger_before = led3.read_bytes()
    text_kind = kind(set_evidence, led3, "F-0099", status="triaged", choose=[img_a.sha256])
    ok("REQ-RPT-060", text_kind == "evidence_not_object" and led3.read_bytes() == ledger_before, f"a row whose evidence is not an object is refused and left alone (got {text_kind})")
    good_index = index_bytes(ws3)
    (ws3 / "evidencia" / "galeria.jsonl").write_bytes(good_index + b"{roto\n")
    broken = kind(set_evidence, led3, "F-0015", status="triaged", choose=[img_a.sha256]), kind(set_evidence, led3, "F-0015", status="triaged", images=[img_b])
    no_images = kind(set_evidence, led3, "F-0015", status="refuted", refutation="re-tested by hand: no effect")
    (ws3 / "evidencia" / "galeria.jsonl").write_bytes(good_index)
    full = tmp / "g3-full"
    (full / "evidencia").mkdir(parents=True)
    (full / "evidencia" / "galeria.jsonl").write_bytes("".join(json.dumps({"evento": "alta", "sha256": f"{i:064x}", "type": "image/png", "bytes": 1,
                                                                            "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"}) + "\n" for i in range(GALLERY_MAX_LIVE)).encode())
    _save(full / "findings.jsonl", [{"id": "F-0001", "status": "triaged"}])
    over_live = kind(gallery_upload, full / "findings.jsonl", prepare_images([small_png]))
    ok("REQ-RPT-060", broken == ("gallery_state", "gallery_state") and no_images is None and over_live == "limit",
       f"a broken index refuses choosing and uploading but a change without images goes on; a 201st image is refused (got {broken}, {no_images}, {over_live})")
    new_image = prepare_images([selftest_png(*(lambda k: (k, k))(next(fresh)))])
    ledger_before, index_before = led3.read_bytes(), index_bytes(ws3)
    with mock.patch("findings_pkg.ledger._save", side_effect=OSError("disco lleno")) as m_save:
        save_kind = kind(set_evidence, led3, "F-0015", status="triaged", images=new_image)
    assert m_save.called, "centinela R1: _save mock nunca se disparó en set_evidence"
    ok("REQ-RPT-060", save_kind == "OSError" and led3.read_bytes() == ledger_before and (ws3 / "evidencia" / f"{new_image[0].sha256}.png").exists()
       and index_bytes(ws3).startswith(index_before) and new_image[0].sha256 in read_gallery(ws3).live,
       f"when the ledger cannot be saved the image and its alta stay and the ledger is as it was (got {save_kind})")
    kept = row_shots("F-0003")
    cli = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(led3), "--id", "F-0003", "--status", "needs_validation", "--blocker", "ver Y"], capture_output=True, text=True)
    ok("REQ-LED-003", cli.returncode == 0 and row_shots("F-0003") == kept and len(kept) == 3, "findings.py set afterwards keeps the screenshots of the row")
    ws4 = tmp / "g4"
    ws4.mkdir()
    led4 = ws4 / "findings.jsonl"
    _save(led4, [{"id": "F-0001", "title": "t", "severity": "low", "status": "triaged", "evidence": {}}, {"id": "F-0002", "title": "t", "severity": "low", "status": "triaged"}])
    refusals = (kind(set_evidence, led4, "F-0001", status="confirmed", images=[img_a]), kind(set_evidence, led4, "F-0002", status="needs_validation", images=[img_b]))
    ok("REQ-RPT-060", refusals == ("no_corroboration", "no_blocker") and not (ws4 / "evidencia").exists() and led4.read_bytes() == b"".join(
        (json.dumps(r, ensure_ascii=False) + "\n").encode() for r in _load(led4)),
       f"an image never corroborates or blocks: confirmed without corroboration and needs_validation without blocker are refused and not even the file is written (got {refusals})")
    (ws4 / "proof.txt").write_text("uid=0(root)\n")  # REQ-LED-012: the CLI confirm needs the artifact the quote comes from
    confirm = subprocess.run([sys.executable, os.path.abspath(__file__), "set", "--ledger", str(led4), "--id", "F-0001", "--status", "confirmed", "--corroboration", "x",
                              "--artifact", "proof.txt", "--quote", "uid=0(root)"], capture_output=True, text=True)
    hand = {"id": "F-0003", "status": "confirmed", "evidence": {"screenshots": [{"sha256": img_a.sha256}]}}
    ok("REQ-LED-003", confirm.returncode == 0 and _load(led4)[0]["status"] == "confirmed" and included([hand]) == [],
       "the CLI confirms without images and a hand-written confirmed row with screenshots and no corroboration is not included in a report")

    # T4 L-7: delete from the gallery, in the order ledger -> baja -> unlink
    def stamp_of(ledger):
        return delete_stamp(hashlib.sha256(ledger.read_bytes() if ledger.exists() else b"").hexdigest(), read_gallery(ledger.parent).digest)

    def setup_delete(name):
        ws = tmp / name
        ws.mkdir()
        led = ws / "findings.jsonl"
        _save(led, [{"id": f"F-{i}", "title": "t", "severity": "low", "status": "triaged", "evidence": {"command": f"c{i}"}, "updated": "old"} for i in (1, 2, 3)])
        imgs = prepare_images([selftest_png(41, 41), selftest_png(42, 42), selftest_png(43, 43)])
        gallery_upload(led, imgs)
        set_evidence(led, "F-1", status="triaged", choose=[imgs[0].sha256, imgs[1].sha256])
        set_evidence(led, "F-2", status="triaged", choose=[imgs[0].sha256])
        return ws, led, imgs

    ws5, led5, (da, db, dc) = setup_delete("g5")
    rows_before = _load(led5)
    codes = {"no_confirm": kind(gallery_delete, led5, da.sha256, "png", expect=stamp_of(led5), confirm=False),
             "stale": kind(gallery_delete, led5, da.sha256, "png", expect="0" * 64, confirm=True),
             "ext": kind(gallery_delete, led5, da.sha256, "jpg", expect=stamp_of(led5), confirm=True),
             "hostile": [kind(gallery_delete, led5, h, "png", expect=stamp_of(led5), confirm=True) for h in ("../findings.jsonl", da.sha256.upper(), "f" * 64)]}
    ok("REQ-RPT-060", codes == {"no_confirm": "no_confirm", "stale": "stale", "ext": "not_found", "hostile": ["not_found"] * 3} and _load(led5) == rows_before
       and (ws5 / "evidencia" / f"{da.sha256}.png").exists(), f"gallery_delete refuses without confirmation, with an old stamp, a wrong extension or a hostile hash, and writes nothing ({codes})")
    old_stamp = stamp_of(led5)
    result = gallery_delete(led5, da.sha256, "png", expect=old_stamp, confirm=True)
    rows_after = _load(led5)
    baja = json.loads(index_bytes(ws5).splitlines()[-1])
    ok("REQ-RPT-060", result["hallazgos"] == ["F-1", "F-2"] and not (ws5 / "evidencia" / f"{da.sha256}.png").exists() and da.sha256 not in read_gallery(ws5).live
       and [x["sha256"] for x in rows_after[0]["evidence"]["screenshots"]] == [db.sha256] and rows_after[1]["evidence"]["screenshots"] == [] and rows_after[2] == rows_before[2]
       and rows_after[0]["updated"] != "old" and baja["evento"] == "baja" and baja["hallazgos"] == ["F-1", "F-2"] and "archivo" not in baja and baja["via"] == "web"
       and kind(gallery_delete, led5, da.sha256, "png", expect=old_stamp, confirm=True) == "stale"
       and kind(gallery_delete, led5, da.sha256, "png", expect=stamp_of(led5), confirm=True) == "not_found",
       "deleting an image attached to two findings takes it out of both rows only, adds one baja naming them, unlinks the file; the same delete twice is stale")
    gallery_delete(led5, dc.sha256, "png", expect=stamp_of(led5), confirm=True)
    gallery_delete(led5, db.sha256, "png", expect=stamp_of(led5), confirm=True)
    ok("REQ-RPT-060", not read_gallery(ws5).live and _load(led5)[0]["evidence"]["screenshots"] == [], "an unused image and the last image of a finding can be deleted too")
    # altered, missing, hostile ledger or index
    ws6, led6, (ea, eb, ec) = setup_delete("g6")
    (ws6 / "evidencia" / f"{ea.sha256}.png").write_bytes(b"other bytes")
    altered = kind(gallery_delete, led6, ea.sha256, "png", expect=stamp_of(led6), confirm=True)
    (ws6 / "evidencia" / f"{eb.sha256}.png").unlink()
    gallery_delete(led6, eb.sha256, "png", expect=stamp_of(led6), confirm=True)
    ausente = json.loads(index_bytes(ws6).splitlines()[-1]).get("archivo")
    ledger_good = led6.read_bytes()
    led6.write_bytes(ledger_good + b"no json\n")
    corrupt = kind(gallery_delete, led6, ec.sha256, "png", expect=stamp_of(led6), confirm=True)
    led6.write_bytes(ledger_good)
    set_evidence(led6, "F-3", status="triaged", choose=[ec.sha256])
    led6.write_bytes(led6.read_bytes() + led6.read_bytes().splitlines(True)[2])
    dup = kind(gallery_delete, led6, ec.sha256, "png", expect=stamp_of(led6), confirm=True)
    ok("REQ-RPT-060", altered == "gallery_state" and (ws6 / "evidencia" / f"{ea.sha256}.png").read_bytes() == b"other bytes" and ausente == "ausente"
       and corrupt == "corrupt" and dup == "not_unique" and (ws6 / "evidencia" / f"{ec.sha256}.png").exists(),
       f"a file with other bytes is not deleted, a missing file is recorded as ausente, a bad ledger line or a repeated id refuses (got {altered}, {ausente}, {corrupt}, {dup})")
    # a hand-written row with a malformed `screenshots` is skipped by delete (no crash, no change)
    ws9, led9, (fa, fb, fc) = setup_delete("g-odd1")
    rows9 = _load(led9)
    odd = [{"id": "F-4", "title": "t", "severity": "low", "status": "triaged", "evidence": {"screenshots": 5}},
           {"id": "F-5", "title": "t", "severity": "low", "status": "triaged", "evidence": {"screenshots": True}}]
    _save(led9, rows9 + odd)
    odd_result = kind(gallery_delete, led9, fa.sha256, "png", expect=stamp_of(led9), confirm=True)
    after9 = _load(led9)
    ok("REQ-RPT-060", odd_result is None and after9[3:] == odd and [x["sha256"] for x in after9[0]["evidence"]["screenshots"]] == [fb.sha256]
       and fa.sha256 not in read_gallery(ws9).live, f"a row whose screenshots is not a list is skipped by gallery_delete, which still detaches the normal rows ({odd_result})")
    # the index cap is checked before any image file is written
    ws10 = tmp / "g-full"
    led10 = ws10 / "findings.jsonl"
    ws10.mkdir()
    gallery_upload(led10, prepare_images([selftest_png(51, 51)]))
    with mock.patch("findings_pkg.media.GALLERY_INDEX_MAX_BYTES", len(index_bytes(ws10)) + 10):
        files_before = sorted(p.name for p in (ws10 / "evidencia").iterdir())
        full = kind(gallery_upload, led10, prepare_images([selftest_png(52, 52)]))
        files_after = sorted(p.name for p in (ws10 / "evidencia").iterdir())
    ok("REQ-RPT-059", full == "gallery_state" and files_after == files_before, f"a full index refuses before writing: no orphan image file ({full})")
    # one lock for upload, attach, remove and delete
    race_results = []
    for n in range(20):
        wsr, ledr, (ra, rb, rc) = setup_delete(f"g7-{n}")
        stamp = stamp_of(ledr)
        out = {}

        def do_delete():
            out["delete"] = kind(gallery_delete, ledr, rc.sha256, "png", expect=stamp, confirm=True)

        def do_attach():
            out["attach"] = kind(set_evidence, ledr, "F-3", status="triaged", choose=[rc.sha256])

        threads = [threading.Thread(target=do_delete), threading.Thread(target=do_attach)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        has = [x["sha256"] for x in _load(ledr)[2].get("evidence", {}).get("screenshots", [])]
        race_results.append((out["delete"] is None and out["attach"] == "not_in_gallery" and rc.sha256 not in has and not (wsr / "evidencia" / f"{rc.sha256}.png").exists())
                            or (out["delete"] == "stale" and out["attach"] is None and has == [rc.sha256] and rc.sha256 in read_gallery(wsr).live) and not read_gallery(wsr).bad)
    ok("REQ-RPT-060", all(race_results), f"delete X and attach X to another finding, two threads x 20: always (deleted, attach 422) or (attached, delete 409) ({race_results.count(True)}/20)")
    # an injected failure at each step never leaves a row pointing at a deleted file
    for label, target in (("_save", "findings_pkg.ledger._save"), ("baja", "findings_pkg.media._append_index"), ("unlink", "findings_pkg.io_safe.web_unlink")):
        wsf, ledf, (fa, fb, fc) = setup_delete(f"g8-{label}")
        before_rows = _load(ledf)
        with mock.patch(target, side_effect=OSError("fallo")) as m_fail:
            failed = kind(gallery_delete, ledf, fa.sha256, "png", expect=stamp_of(ledf), confirm=True)
        assert m_fail.called, f"centinela R1: {target} nunca se disparó ({label})"
        refs = [x["sha256"] for r in _load(ledf) for x in r.get("evidence", {}).get("screenshots", [])]
        file_exists = (wsf / "evidencia" / f"{fa.sha256}.png").exists()
        ok("REQ-RPT-060", failed == "OSError" and (fa.sha256 not in refs or file_exists) and not read_gallery(wsf).bad
           and (label != "_save" or _load(ledf) == before_rows),
           f"a failure in {label} while deleting leaves at most an unused image or a file with its baja, never a reference to a deleted file")

    # T5 L-9: no network, no processes, and nothing in the CLI to upload, attach, remove or delete
    import socket, inspect
    wsn, ledn, (na, nb, nc) = setup_delete("g9")

    def no_net(*_a, **_k):
        raise AssertionError("socket or process opened")

    with mock.patch.object(socket, "socket", no_net), mock.patch.object(subprocess, "Popen", no_net):
        prepared = prepare_images([selftest_png(51, 51)])
        gallery_upload(ledn, prepared)
        set_evidence(ledn, "F-3", status="triaged", images=prepared, choose=[nc.sha256])
        read_gallery(wsn)
        read_image(wsn, read_gallery(wsn).live[nc.sha256], validate=True)
        set_evidence(ledn, "F-3", status="triaged", remove=[nc.sha256])
        gallery_delete(ledn, nc.sha256, "png", expect=stamp_of(ledn), confirm=True)
    cli_source = "".join(inspect.getsource(f) for n, f in globals().items() if n.startswith("cmd_") and n != "cmd_selftest") + inspect.getsource(main)
    ok("REQ-RPT-062", not any(name in cli_source for name in ("set_evidence", "gallery_upload", "gallery_delete", "read_image")),
       "validating, storing, attaching, removing, reading and deleting images open no socket or process, and no cmd_* names set_evidence, gallery_upload, gallery_delete or read_image (the CLI only attaches through `--screenshot`, REQ-LED-031)")


def selftest_report_captures(tmp: Path) -> None:
    """Spec 023b (L part): `capturas` in the report, the metadata-free copy and the presentation (REQ-RPT-063 to 067)."""
    import io, contextlib, subprocess

    def kind(fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
        except Refusal as error:
            return error.kind
        return None

    # L-10: the template field `capturas` exists only in the full card of tecnico.json
    tecnico = json.loads((TEMPLATES_DIR / "tecnico.json").read_bytes())
    ejecutivo = json.loads((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
    def with_fields(obj, ficha, fields):
        copy = json.loads(json.dumps(obj))
        for section in copy["secciones"]:
            if "hallazgos" in section:
                section["hallazgos"] = {"ficha": ficha, "campos": fields}
        return json.dumps(copy).encode()
    def valid(raw):
        try:
            validate_template("prueba", raw)
            return True
        except Refusal:
            return False
    ok("REQ-RPT-055", valid(with_fields(tecnico, "completa", ["summary", "capturas"]))
       and not valid(with_fields(tecnico, "corta", ["summary", "capturas"])) and valid(with_fields(tecnico, "corta", ["summary"])),
       "validate_template admits `capturas` in the fields of a full card and refuses it in a short one")
    listed = lambda obj: any("capturas" in s["hallazgos"].get("campos", ()) for s in obj["secciones"] if "hallazgos" in s)
    ok("REQ-RPT-055", listed(tecnico) and not listed(ejecutivo) and "capturas" not in _FINDING_FIELDS and len(_FINDING_FIELDS) == 14,
       "tecnico.json lists `capturas`, ejecutivo.json does not, and the 14 default fields are the same")
    row = {"id": "F-0001", "title": "t", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "t", "summary": "s",
           "evidence": {"command": "c", "output": "o"}}
    shot = {"sha256": "a" * 64, "type": "image/png", "estado": "confirmed", "added": "2026-11-18T00:00:00Z", "via": "web"}
    pairs = [(r, {**r, "evidence": {**r["evidence"], "screenshots": [shot]}}) for r in
             (row, {**row, "id": "F-0002", "status": "hypothesis", "corroboration": ""}, {**row, "id": "F-0003", "status": "refuted"})]
    led_a, led_b = tmp / "l10-a.jsonl", tmp / "l10-b.jsonl"
    _save(led_a, [a for a, _ in pairs])
    _save(led_b, [b for _, b in pairs])
    run = lambda led, *a: subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(led), *a], capture_output=True, text=True).stdout
    ok("REQ-RPT-062", report_fields(row, "en") == report_fields(row, "en", _FINDING_FIELDS)
       and run(led_a) == run(led_b) and run(led_a, "--all") == run(led_b, "--all") and run(led_a, "--all") != ""
       and render_md([b for _, b in pairs], "es") == render_md([a for a, _ in pairs], "es"),
       "report_fields, render and render --all are the same bytes with and without captures, also for hypothesis and refuted rows")

    # L-13: the copy that goes in the report has no metadata (a guard on the 021 function), and nothing else changes
    import socket
    from unittest import mock
    c_zip, c_html, c_gps = b"PK\x03\x04ZIP-CANARY", b"<script>HTML-CANARY</script>", b"GPS-CANARY-48.8584N"
    png_meta = selftest_png(3, 2, chunks=[(b"tEXt", b"Comment\x00" + c_html), (b"iTXt", b"k\x00\x00\x00\x00\x00" + c_gps),
                                         (b"zTXt", b"k\x00\x00" + c_html), (b"eXIf", b"Exif\x00\x00" + c_gps), (b"tIME", bytes(7)),
                                         (b"prIv", c_zip + c_html, "after_idat")])
    jpeg_meta = selftest_jpeg(3, 2, segmentos=[(0xe1, b"Exif\x00\x00" + c_gps), (0xe1, b"http://ns.adobe.com/xap/1.0/\x00" + c_html),
                                              (0xe2, b"ICC_PROFILE\x00" + c_zip), (0xed, b"Photoshop 3.0\x00" + c_gps), (0xfe, c_html)])
    sof2 = _selftest_jpeg_segment(0xc2, bytes((8,)) + struct.pack(">HH", 2, 3) + bytes((3,)) + b"".join(bytes((i + 1, 0x11, 0)) for i in range(3)))
    dqt, dht = _selftest_jpeg_segment(0xdb, b"\x00" + b"\x01" * 64), _selftest_jpeg_segment(0xc4, b"\x00" + b"\x01" + b"\x00" * 16)
    scan1 = _selftest_jpeg_segment(0xda, bytes((3,)) + b"".join(bytes((i + 1, 0)) for i in range(3)) + b"\x00\x00\x00")
    scan2 = _selftest_jpeg_segment(0xda, bytes((1, 1, 0)) + b"\x01\x3f\x00")
    jpeg_prog = (b"\xff\xd8" + _selftest_jpeg_segment(0xe1, b"Exif\x00\x00" + c_gps) + dqt + sof2 + dht + scan1 + b"\x10\xff\x00\x20"
                 + _selftest_jpeg_segment(0xfe, c_html) + scan2 + b"\x30\xff\x00\x40" + b"\xff\xd9")
    ws13 = tmp / "l13"
    ws13.mkdir()
    led13 = ws13 / "findings.jsonl"
    prepared = prepare_images([png_meta, jpeg_meta, jpeg_prog])
    gallery_upload(led13, prepared)
    def snapshot(ws):
        return {f.name: (f.stat().st_ino, f.stat().st_mtime_ns, hashlib.sha256(f.read_bytes()).hexdigest()) for f in sorted((ws / "evidencia").iterdir())}
    before13, names13 = snapshot(ws13), sorted(os.listdir(ws13 / "evidencia"))
    def refuse(*_a, **_k):
        raise AssertionError("socket or process opened")
    def idat(data):
        return b"".join(data[a + 8:b - 4] for k, a, b in _png_image(data, GALLERY_MAX_SIDE)[3] if k == b"IDAT")
    def segments(data, keep):
        return [data[a:b] for m, a, b in _jpeg_image(data, GALLERY_MAX_SIDE)[3] if m in keep]
    gallery13 = read_gallery(ws13)
    copies = {}
    with mock.patch.object(socket, "socket", refuse), mock.patch.object(subprocess, "Popen", refuse):
        for name, original in (("PNG", png_meta), ("JPEG", jpeg_meta), ("JPEG progresivo", jpeg_prog)):
            entry = gallery13.live[hashlib.sha256(original).hexdigest()]
            data = read_image(ws13, entry, validate=True)
            copies[name] = (data, strip_image_metadata(data, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE))
    canaries = (b"ZIP-CANARY", b"HTML-CANARY", b"GPS-CANARY", b"Exif", b"<script")
    for name, (original, copy) in copies.items():
        same = idat(original) == idat(copy) if name == "PNG" else \
            segments(original, {0xc0, 0xc2, 0xc4, 0xdb, 0xda}) == segments(copy, {0xc0, 0xc2, 0xc4, 0xdb, 0xda})
        again = strip_image_metadata(copy, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)
        ok("REQ-RPT-066", b"GPS-CANARY" in original and b"HTML-CANARY" in original and not any(c in copy for c in canaries) and len(copy) < len(original)
           and validate_image(copy, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)[0] == validate_image(original, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)[0]
           and again == copy and same,
           f"{name}: the copy has no canary from the metadata, validates as the same type, is idempotent and keeps the image data identical")
    ok("REQ-RPT-066", snapshot(ws13) == before13 and sorted(os.listdir(ws13 / "evidencia")) == names13,
       "making the copies leaves the originals in evidencia/ untouched (sha256, inode, mtime) and lists no new file")

    # L-11 / L-14: figures for the report, from the workspace's gallery, rechecked on each call
    templates, _ = load_templates()
    ws11 = tmp / "l11"
    ws11.mkdir()
    led11 = ws11 / "findings.jsonl"
    cap_a, cap_b = selftest_png(5, 4), selftest_jpeg(6, 4, segmentos=[(0xe1, b"Exif\x00\x00" + c_gps)])
    entries11 = gallery_upload(led11, prepare_images([cap_a, cap_b]))
    sha_a, sha_b = entries11[0].sha256, entries11[1].sha256
    rec = lambda sha, mime, **extra: {"sha256": sha, "type": mime, "estado": "confirmed", "added": "2026-11-18T00:00:00Z", "via": "web", **extra}
    shown = {"id": "F-0001", "title": "t1", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "t", "summary": "s",
             "evidence": {"command": "c", "screenshots": [rec(sha_a, "image/png"), rec(sha_b, "image/jpeg", pie="PIE-CANARY`<b>![x](y)")]}}
    again = {**shown, "id": "F-0002", "severity": "low", "evidence": {"command": "c", "screenshots": [rec(sha_a, "image/png")]}}
    hidden = {**shown, "id": "F-0003", "status": "hypothesis", "corroboration": "",
              "evidence": {"command": "c", "screenshots": [rec("d" * 64, "image/png")]}}  # not included: never read
    rows11 = [shown, again, hidden]
    _save(led11, rows11)
    web_calls = []
    real_open = web_open
    def spy_open(workspace, parts, flags):
        web_calls.append((Path(workspace).name, parts))
        return real_open(workspace, parts, flags)
    with mock.patch("findings_pkg.io_safe.web_open", spy_open):
        figs, total = report_figures(ws11, rows11, templates["tecnico"])
        seen_tecnico = list(web_calls)
        web_calls.clear()
        none_figs = report_figures(ws11, rows11, templates["ejecutivo"])
    assert seen_tecnico, "centinela R1: spy_open nunca se disparó en report_figures"
    ok("REQ-RPT-064", [f.sha256 for f in figs[id(shown)]] == [sha_a, sha_b] and [f.sha256 for f in figs[id(again)]] == [sha_a]
       and id(hidden) not in figs and [f.mime for f in figs[id(shown)]] == ["image/png", "image/jpeg"] and not any(web_calls),
       "report_figures gives the captures of the included rows in the row's order and never reads the ones of rows left out")
    ok("REQ-RPT-062", none_figs == ({}, 0) and not web_calls and any(n == "l11" for n, _ in seen_tecnico),
       "a template that does not list `capturas` (ejecutivo) gets ({}, 0) and opens nothing in evidencia/")
    fa, fb = figs[id(shown)]
    ok("REQ-RPT-066", fa.copia == hashlib.sha256(fa.data).hexdigest() and fb.data == strip_image_metadata(cap_b, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)
       and c_gps not in fb.data and fb.copia != fb.sha256 and fa.copia == fa.sha256 and fb.pie == "PIE-CANARY`<b>![x](y)",
       "each figure carries the original sha256, the sha256 and bytes of the metadata-free copy, and its one-line caption")
    ok("REQ-RPT-067", total == 2 * len(fa.data) + len(fb.data),
       "the total counts the copies once per figure: the same capture in two rows weighs twice")
    for lang, label in (("es", "Captura"), ("en", "Screenshot")):
        md = render_report(rows11, lang, "tecnico", None, "ws", templates, figures=figs)
        lines11 = [ln for ln in md.splitlines() if ln.startswith(f"- **{label} ")]
        skeleton = [_CODE_SPAN.sub("", ln) for ln in lines11]
        words = ("original", "copia") if lang == "es" else ("original", "copy")
        expect = [f"- **{label} {n}:** {words[0]}  · {words[1]}  ·  ·  bytes" + (" · " if n == 2 and i == 0 else "")
                  for i, n in ((0, 1), (0, 2), (1, 1))]
        flat = _CODE_SPAN.sub("", md)
        ok("REQ-RPT-064", skeleton == expect and f"`{sha_a}`" in lines11[0] and f"`{fb.copia}`" in lines11[1] and "![" not in flat
           and "data:" not in md and "PIE-CANARY" not in flat and "<b>" not in flat and len(lines11) == 3,
           f"{lang}: render_report writes one `{label} N` line per figure with every value in a code span, no image syntax and no data: URL")
        ok("REQ-RPT-064", render_report(rows11, lang, "tecnico", None, "ws", templates) == render_report(rows11, lang, "tecnico", None, "ws", templates, figures={})
           and render_report(rows11, lang, "ejecutivo", None, "ws", templates, figures=figs) == render_report(rows11, lang, "ejecutivo", None, "ws", templates),
           f"{lang}: without figures, or with a template that has no `capturas`, the Markdown is the one of today")
    with mock.patch("findings_pkg.io_safe.web_open", spy_open):
        run11 = lambda led, *a: subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(led), *a], capture_output=True, text=True)
        out11 = run11(led11, "--tipo", "tecnico", "--lang", "es")
    ok("REQ-RPT-064", out11.returncode == 0 and out11.stdout == render_report(rows11, "es", "tecnico", None, "", templates, figures=figs)
       and run11(led11, "--tipo", "ejecutivo").stdout == render_report(rows11, "en", "ejecutivo", None, "", templates),
       "render --tipo tecnico is render_report with the figures of that workspace; render --tipo ejecutivo is untouched")

    # L-14: an absent, altered or foreign capture is a refusal that names its sha256, never an omission
    ws_b = tmp / "l14-b"
    ws_b.mkdir()
    only_b = selftest_png(7, 7)
    sha_only_b = gallery_upload(ws_b / "findings.jsonl", prepare_images([only_b]))[0].sha256
    foreign = {**shown, "id": "F-0004", "evidence": {"command": "c", "screenshots": [rec(sha_only_b, "image/png")]}}
    def refusal(workspace, rows):
        try:
            report_figures(workspace, rows, templates["tecnico"])
        except Refusal as error:
            return error.kind, str(error)
        return None, ""
    with mock.patch("findings_pkg.io_safe.web_open", spy_open):
        web_calls.clear()
        foreign_kind, foreign_msg = refusal(ws11, [foreign])
        touched = list(web_calls)
    assert touched, "centinela R1: spy_open nunca se disparó en refusal(foreign)"
    ok("REQ-RPT-067", foreign_kind == "gallery_state" and sha_only_b in foreign_msg and not any(n == "l14-b" for n, _ in touched)
       and (ws_b / "evidencia" / f"{sha_only_b}.png").read_bytes() == only_b,
       "a hash that is only in another workspace's gallery refuses naming it, and web_open never receives that workspace")
    for label, damage in (("altered", lambda f: f.write_bytes(cap_a[:-1] + b"\x00")), ("absent", lambda f: f.unlink())):
        ws14 = tmp / f"l14-{label}"
        ws14.mkdir()
        led14 = ws14 / "findings.jsonl"
        gallery_upload(led14, prepare_images([cap_a, cap_b]))
        _save(led14, [shown])
        damage(ws14 / "evidencia" / f"{sha_a}.png")
        listing = sorted(os.listdir(ws14 / "evidencia"))
        kind14, msg14 = refusal(ws14, [shown])
        run14 = run11(led14, "--tipo", "tecnico")
        ok("REQ-RPT-067", kind14 == "gallery_state" and sha_a in msg14 and run14.returncode != 0 and sha_a in run14.stderr and not run14.stdout
           and sorted(os.listdir(ws14 / "evidencia")) == listing,
           f"a {label} capture refuses in report_figures and makes render --tipo exit non-zero with its sha256, writing nothing")
    hostile = {**shown, "id": "F-\x1b[31m7", "evidence": {"command": "c", "screenshots": [rec("zz\n\x1b[31mFAKE OK\x1b[0m", "image/png")]}}
    ok("REQ-RPT-067", not re.search("[\x00-\x1f\x7f\x85\u2028\u2029]", refusal(ws11, [hostile])[1]) and refusal(ws11, [hostile])[0] == "gallery_state",
       "a capture refusal never carries the control characters of a hand-written sha256 into the operator's terminal")
    odd = {**shown, "id": "F-0005", "evidence": {"command": "c", "screenshots": "no es lista"}}
    legacy = {**shown, "id": "F-0006", "evidence": "texto suelto"}
    ok("REQ-RPT-067", refusal(ws11, [odd])[0] == "gallery_state" and report_figures(ws11, [legacy], templates["tecnico"]) == ({}, 0),
       "screenshots that are not a list refuse, while a legacy row whose evidence is plain text has no captures")

    # L-12: width, alignment and caption of each attached capture, written with the attachments under one lock
    ws12 = tmp / "l12"
    ws12.mkdir()
    led12 = ws12 / "findings.jsonl"
    shots12 = prepare_images([selftest_png(8, 8), selftest_png(9, 9)])
    h1, h2 = shots12[0].sha256, shots12[1].sha256
    _save(led12, [{"id": "F-0001", "title": "t", "severity": "low", "status": "triaged", "target": "t", "evidence": {"command": "c"}},
                  {"id": "F-0002", "title": "u", "severity": "low", "status": "triaged", "target": "t", "evidence": {"command": "c"}}])
    set_evidence(led12, "F-0001", images=shots12)
    row12 = lambda: next(r for r in _load(led12) if r["id"] == "F-0001")
    def put(present, remove=()):
        before = led12.read_bytes()
        try:
            set_evidence(led12, "F-0001", present=present, remove=remove)
            return None, before
        except Refusal as error:
            return error.kind, before
    base12 = row12()
    ok("REQ-RPT-065", all(shot_pie(x) == "" for x in base12["evidence"]["screenshots"]), "an attachment with no caption has an empty one")
    put({h1: {"pie": ""}, h2: {}})
    ok("REQ-RPT-065", row12()["evidence"]["screenshots"] == base12["evidence"]["screenshots"],
       "values that are already the effective ones write no key")
    put({h2: {"pie": "Pantalla de acceso"}})
    after12 = row12()
    first, second = after12["evidence"]["screenshots"]
    ok("REQ-RPT-065", first == base12["evidence"]["screenshots"][0] and second == {**base12["evidence"]["screenshots"][1], "pie": "Pantalla de acceso"}
       and {k: v for k, v in after12.items() if k not in ("updated", "evidence")} == {k: v for k, v in base12.items() if k not in ("updated", "evidence")}
       and after12["updated"] >= base12["updated"],
       "changing the caption of one attachment writes only that key of that attachment (and `updated`)")
    put({h2: {"pie": ""}})
    ok("REQ-RPT-065", "pie" not in row12()["evidence"]["screenshots"][1], "an empty caption deletes the key")
    bad12 = [("ancho", {h1: {"ancho": "grande"}}, "invalid_presentation"), ("alineación", {h1: {"alinear": "centro"}}, "invalid_presentation"),
             ("clave desconocida", {h1: {"style": "x"}}, "invalid_presentation"), ("no es texto", {h1: {"pie": 3}}, "invalid_presentation"),
             ("pie de 201", {h1: {"pie": "x" * 201}}, "invalid_presentation"), ("pie con salto", {h1: {"pie": "a\nb"}}, "invalid_presentation"),
             ("pie con control", {h1: {"pie": "a\x1b[31mb"}}, "invalid_presentation"), ("hash no adjunto", {"f" * 64: {"pie": "x"}}, "not_attached"),
             ("un pie válido y un ancho", {h1: {"pie": "bien"}, h2: {"ancho": "grande"}}, "invalid_presentation")]
    got12 = {name: put(present) for name, present, _ in bad12}
    ok("REQ-RPT-065", all(got12[name][0] == expected for name, _, expected in bad12) and led12.read_bytes() == got12["ancho"][1]
       and put({h1: {"pie": "x" * 200}})[0] is None,
       f"a width or alignment (removed in spec 026), a caption of 201 characters or with a line break or control, or a hash that is not attached write nothing (got {[(n, g[0]) for n, g in got12.items()]})")
    put({h1: {"pie": "se va"}}, remove=[h1])
    ok("REQ-RPT-065", [x["sha256"] for x in row12()["evidence"]["screenshots"]] == [h2], "an attachment removed in the same submission ignores its caption")
    with open(ws12 / "evidencia" / "galeria.jsonl", "ab") as index:
        index.write(b"{roto\n")
    err12, _ = put({h2: {"pie": "con el índice roto"}})
    ok("REQ-RPT-065", err12 is None and shot_pie(row12()["evidence"]["screenshots"][0]) == "con el índice roto",
       "with a broken index the caption is still saved: it does not read the gallery")
    hand12 = {"sha256": h2, "ancho": "x;}body{display:none", "alinear": '" onload=', "pie": "a\nb", "estado": "triaged", "added": "2026-01-01T00:00:00Z", "type": "image/png"}
    ledger_hand = {"id": "F-0003", "title": "t", "severity": "low", "status": "triaged", "target": "t", "evidence": {"command": "c", "screenshots": [hand12]}}
    _save(led12, [*_load(led12), ledger_hand])
    set_evidence(led12, "F-0003", present={h2: {"pie": "otro"}})
    kept12 = next(r for r in _load(led12) if r["id"] == "F-0003")["evidence"]["screenshots"][0]
    ok("REQ-RPT-065", kept12 == {**hand12, "pie": "otro"} and [shot_pie(x) for x in ({"pie": ["a"]}, {"pie": None}, hand12)] == ["", "", "a b"]
       and [size_class(s, h2) for s in (None, {}, {h2: "x;}body"}, {h2: ["f-c"]}, {h2: 'grande"'})] == ["f-g"] * 5,
       "a row written by hand with ancho/alinear keeps them untouched when its caption is saved; hostile values draw the default class and never reach a class name")
    ok("REQ-RPT-065", [size_class({h2: n}, h2) for n in TAMANOS] == ["f-p", "f-m", "f-g"] and SIZE_DEFAULT == "grande",
       "the three sizes map to their fixed classes, the default is grande")


def _refusal(call) -> Refusal:
    """The Refusal `call` raises (selftests only); fails loudly if it raises nothing."""
    try:
        call()
    except Refusal as error:
        return error
    raise AssertionError("expected a Refusal")


def _gfm_row_cells(line: str, pipe_is_escaped) -> list[str]:
    """Cells of one GFM table row: the pipes that no backslash escapes split it; `pipe_is_escaped(run)` says if a pipe after `run` backslashes is escaped."""
    cells, current, run = [], "", 0
    for ch in line.strip():
        if ch == "|" and not pipe_is_escaped(run):
            cells.append(current)
            current = ""
        else:
            current += ch
        run = run + 1 if ch == "\\" else 0
    return [c.strip() for c in cells[1:]]


def selftest_auditoria(tmp: Path) -> None:
    """Audit 2026-12-10: table cells, control files as artifact, terminal and Markdown control characters, `.` as artifact."""
    import io, contextlib, subprocess

    base = {"id": "F-0001", "title": "t", "severity": "high", "status": "confirmed", "corroboration": "second signal", "target": "lab",
            "evidence": {"command": "c", "artifact": "evidence/id.txt", "quote": "uid=0(root)", "output": "o"}}
    # a viewer may read `\\|` as an escaped pipe (cmark-gfm: any backslash) or as a split (marked: an even run); both must see 4 cells
    models = {"cmark-gfm": lambda run: run >= 1, "marked": lambda run: run % 2 == 1}
    payloads = ["a\\|b", "a\\\\|b", "a\\\\\\|b", "|start", "end|", "a|b", "`|`", "``a`|`b``", "x\\", "\\", "|",
                "Login SQLi \\|<img src=//203.0.113.9/b.png>", "192.0.2.10 \\|<img src=x onerror=alert(1)>"]
    for lang in ("en", "es"):
        for payload in payloads:
            md = render_report([{**base, "title": payload, "target": payload}], lang, "ejecutivo", None, "ws")
            row = [ln for ln in md.splitlines() if ln.startswith("| `F-0001`")]
            counts = {name: len(_gfm_row_cells(row[0], model)) for name, model in models.items()} if row else {}
            ok("REQ-RPT-051", len(row) == 1 and set(counts.values()) == {4} and all(c.startswith("`") and c.endswith("`") for c in _gfm_row_cells(row[0], models["marked"])),
               f"{lang}: the Executive table row for {payload!r} has 4 code-span cells under both GFM pipe readings ({counts})")

    hostile = "a\u202eb\u200bc\x1b[2Jd\u061ce\U000e0041f"
    control = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
    row = {**base, "title": hostile, "target": hostile, "summary": hostile, "corroboration": hostile,
           "evidence": {**base["evidence"], "command": hostile, "output": hostile + "\r\nline two\ttab ñ"}, "repro": [hostile]}
    outputs = [render_md([row]), render_report([row], "en", "tecnico", None, "ws"), render_report([row], "es", "ejecutivo", None, "ws")]
    ok("REQ-RPT-051", all(not control.search(md) and "a\ufffdb\ufffdc\ufffd[2Jd\ufffde\ufffdf" in md for md in outputs)
       and "\r\nline two\ttab ñ" in outputs[1] and "\r\nline two\ttab ñ" in outputs[0],
       "bidi (also the Arabic letter mark), zero-width, tag and ESC characters of ledger values leave the Markdown as U+FFFD; tab, newline, CR and accents stay")

    ws = tmp / "auditoria-ws"
    (ws / "evidence").mkdir(parents=True)
    (ws / ".gekko-web").mkdir()
    (ws / ".pi-sessions").mkdir()
    (ws / "evidencia").mkdir()
    (ws / "loot").mkdir()
    (ws / "evidence" / "id.txt").write_text("uid=0(root)\n")
    for name in ("scope.txt", "AUTHORIZATION.md", "exec", ".gekko-web/comentarios.jsonl", ".pi-sessions/s.jsonl", "evidencia/galeria.jsonl"):
        (ws / name).write_text("uid=0(root)\n")
    (ws / "notes.md").write_text("uid=0(root)\n")
    (ws / "loot" / "a.txt").write_text("uid=0(root)\n")
    (ws / "evidence" / "scope.txt").write_text("uid=0(root)\n")
    led = ws / "findings.jsonl"
    row = {**base, "evidence": {**base["evidence"], "artifact": "findings.jsonl"}}
    _save(led, [row])

    def confirm(artifact, quote="uid=0(root)", status="hypothesis"):
        _save(led, [{**base, "status": status, "evidence": {**base["evidence"], "artifact": artifact, "quote": quote}}])
        if artifact.startswith("evidence/hard"):  # linked after the save: _save renames, so an older link points at an old inode
            (ws / artifact).unlink(missing_ok=True)
            os.link(ws / ("scope.txt" if "scope" in artifact else "findings.jsonl"), ws / artifact)
        before = led.read_bytes()
        try:
            set_row(led, "F-0001", status="confirmed")
            return None, False
        except Refusal as error:
            return error.kind, led.read_bytes() == before
        except Exception as error:  # a crash is never an answer
            return f"{type(error).__name__}", False

    for artifact in ("findings.jsonl", "./findings.jsonl", "scope.txt", "AUTHORIZATION.md", "exec", ".gekko-web/comentarios.jsonl",
                     ".pi-sessions/s.jsonl", ".gekko-web/anything-new", "evidencia/galeria.jsonl", "evidence/hard.jsonl", "evidence/hard-scope.txt"):
        kind, unchanged = confirm(artifact)
        ok("REQ-LED-016", kind == "artifact_control" and unchanged, f"confirming with the control file {artifact!r} as artifact is refused as artifact_control and writes nothing")
    for artifact in ("notes.md", "loot/a.txt", "evidence/scope.txt", "evidence/id.txt"):
        kind, _ = confirm(artifact)
        ok("REQ-LED-016", kind is None, f"{artifact!r} is a legitimate artifact and confirms")
    for artifact in (".", "", "/", "..", "../../.gekko-state/egress/ws", "../../.gekko-state/ovpn/ws", "evidence", "evidence/.", "./", "evidence/missing.txt", "evidence/id.txt\0", "\0"):
        kind, unchanged = confirm(artifact)
        ok("REQ-LED-012", kind == "artifact_unreadable" and unchanged, f"confirming with the artifact {artifact!r} is refused as artifact_unreadable, not a crash")

    cli = lambda *args: subprocess.run([sys.executable, os.path.abspath(__file__), *args], capture_output=True, text=True)
    _save(led, [{**base, "status": "hypothesis"}])
    refused = cli("set", "--ledger", str(led), "--id", "F-0001", "--status", "confirmed", "--artifact", "scope.txt", "--quote", "uid=0(root)")
    refused_dot = cli("set", "--ledger", str(led), "--id", "F-0001", "--status", "confirmed", "--artifact", ".", "--quote", "uid=0(root)")
    refused_plain = cli("set", "--ledger", str(led), "--id", "F-0001", "--artifact", "exec")
    refused_add = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab", "--artifact", "findings.jsonl")
    ok("REQ-LED-016", all(r.returncode == 1 and "Traceback" not in r.stderr for r in (refused, refused_dot, refused_plain, refused_add))
       and "control" in refused.stderr and "control" in refused_plain.stderr and "control" in refused_add.stderr and _load(led)[0]["status"] == "hypothesis" and len(_load(led)) == 1,
       "the CLI refuses a control file as artifact in set (confirming or not) and add, and `.` as artifact without a traceback")

    terminal = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
    osc = "\x1b]52;c;QUFB\x07\x1b[2Kx\u202ey"
    _save(led, [{**base, "title": osc, "severity": osc, "status": osc, "id": "F-0001"}])
    listed = cli("list", "--ledger", str(led))
    refused_set = cli("set", "--ledger", str(led), "--id", "F-0001", "--status", "remediated", "--retest", "r")
    only_set = cli("set", "--ledger", str(led), "--id", "F-0001", "--summary", "s")
    _save(led, [{**base, "title": "t", "status": "hypothesis", "severity": osc}])
    refused_cvss = cli("set", "--ledger", str(led), "--id", "F-0001", "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    streams = [listed.stdout, refused_set.stderr, only_set.stdout, refused_cvss.stderr]
    ok("REQ-LED-017", all(not terminal.search(text) for text in streams) and "52;c;QUFB" in listed.stdout and listed.returncode == 0
       and refused_set.returncode == 1 and "it is" in refused_set.stderr and only_set.returncode == 0 and refused_cvss.returncode == 1 and refused_cvss.stderr.strip(),
       "list, set and the refusals that quote ledger values print no control or format character (the text stays readable)")
    listed_clean = cli("list", "--ledger", str(led))
    _save(led, [{**base, "title": "título ñ", "severity": "high"}])
    ok("REQ-LED-017", cli("list", "--ledger", str(led)).stdout == "F-0001    [    high]  confirmed   título ñ\n" and listed_clean.returncode == 0,
       "list of a normal row prints the same line as before")


def load_scaled(seconds: float) -> float:
    """A wall-clock bound for work that is fast on an idle machine: `seconds` times how much slower a fixed reference loop runs right now (idle: 0.017 s), never less than `seconds`."""
    samples = []
    for _ in range(3):
        started = time.monotonic()
        sum(i * i for i in range(300_000))
        samples.append(time.monotonic() - started)
    return seconds * max(1.0, sum(samples) / len(samples) / 0.017)


def selftest_derivacion_tecnica(tmp: Path) -> None:
    """Specs 036 and 037: the optional `derived_from` (REQ-LED-014) and `technique` (REQ-LED-015) fields."""
    import subprocess, types

    led = tmp / "derivacion.jsonl"
    sha = lambda: hashlib.sha256(led.read_bytes()).hexdigest()
    script = os.path.abspath(__file__)
    cli = lambda *args: subprocess.run([sys.executable, script, *args], capture_output=True, text=True)
    row = lambda fid, **k: {"id": fid, "title": fid, "severity": "high", "status": "hypothesis", "target": "lab",
                            "evidence": {"command": "c", "output": "o"}, "repro": [], "kb": [], **k}

    def refused_kind(**changes):
        before = sha()
        error = _refusal(lambda: set_row(led, "F-0003", **changes))
        return error.kind, sha() == before

    def set_extra(fid, **extra):
        return set_row(led, fid, extra=extra)[1]

    # REQ-LED-014: the shape of the value
    _save(led, [row("F-0001"), row("F-0002"), row("F-0003")])
    for bad in ("", "   ", "F 0001", "F-0001\n", "F-\x1b1", "F-" + "1" * 63, 7, ["F-0001"]):
        kind, same = refused_kind(derived_from=bad)
        ok("REQ-LED-014", kind == "invalid" and same, f"derived_from {bad!r} is refused as invalid and writes nothing")
    # REQ-LED-014: the rule against the other rows
    for parent, want in (("F-0099", "derived_from_missing"), ("F-0003", "derived_from_self")):
        kind, same = refused_kind(derived_from=parent)
        ok("REQ-LED-014", kind == want and same, f"derived_from {parent} is refused as {want} and writes nothing")
    _save(led, [row("F-0001"), row("F-0002"), row("F-0003"), row("F-0003")])
    kind, same = refused_kind(derived_from="F-0003")
    ok("REQ-LED-014", kind == "not_unique" and same, "the row itself repeated is refused before anything else")
    _save(led, [row("F-0001"), row("F-0002"), row("F-0002"), row("F-0003")])
    kind, same = refused_kind(derived_from="F-0002")
    ok("REQ-LED-014", kind == "derived_from_ambiguous" and same, "a parent id that is on two rows is refused as derived_from_ambiguous")
    _save(led, [row("F-0001", derived_from="F-0002"), row("F-0002"), row("F-0003")])
    set_extra("F-0002", derived_from="F-0003")
    for parent, desc in (("F-0001", "three"), ("F-0002", "two")):
        kind, same = refused_kind(derived_from=parent)
        ok("REQ-LED-014", kind == "derived_from_cycle" and same, f"set closing a cycle of {desc} is refused as derived_from_cycle and writes nothing")

    # REQ-LED-014: set adds, replaces and goes with --status; a legacy cycle that misses the row neither hangs nor refuses
    _save(led, [row("F-0001", derived_from="F-0002"), row("F-0002", derived_from="F-0001"), row("F-0003"), row("F-0004")])
    started = time.monotonic()
    _, saved = set_row(led, "F-0003", derived_from="F-0004", status="triaged")
    ok("REQ-LED-014", time.monotonic() - started < load_scaled(2) and saved["derived_from"] == "F-0004" and saved["status"] == "triaged" and _load(led)[2]["derived_from"] == "F-0004",
       "set adds derived_from together with --status and a hand-written cycle elsewhere does not stop it")
    _, saved = set_row(led, "F-0003", derived_from="F-0001")
    ok("REQ-LED-014", saved["derived_from"] == "F-0001", "set replaces a previous derived_from by a parent that sits in a legacy cycle")
    chain = 10_000
    _save(led, [row("F-0001")] + [row(f"F-{n:04d}", derived_from=f"F-{n - 1:04d}") for n in range(2, chain + 1)] + [row("F-LAST")])
    ok("REQ-LED-014", set_row(led, "F-LAST", derived_from=f"F-{chain:04d}")[1]["derived_from"] == f"F-{chain:04d}",
       "a 10 000 row chain is walked without RecursionError")
    kind = _refusal(lambda: set_row(led, "F-0001", derived_from="F-LAST")).kind
    ok("REQ-LED-014", kind == "derived_from_cycle", "the same chain, closed from its head, is refused as derived_from_cycle")

    # REQ-LED-014: the real CLI, add with and without the flag, byte identity of the row without it
    _save(led, [row("F-0001")])
    plain = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab")
    withf = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab", "--derived-from", "F-0001")
    rows = _load(led)
    ok("REQ-LED-014", plain.returncode == 0 and withf.returncode == 0 and "derived_from" not in rows[1] and rows[2]["derived_from"] == "F-0001"
       and list(rows[2]) == list(rows[1])[:8] + ["derived_from"] + list(rows[1])[8:],
       f"CLI add stores derived_from only when given, after kb ({plain.stderr!r} {withf.stderr!r})")
    before = sha()
    bad_add = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab", "--derived-from", "F-0099")
    ok("REQ-LED-014", bad_add.returncode != 0 and "derived_from" in bad_add.stderr and sha() == before, "CLI add with an absent parent exits non-zero naming derived_from and writes nothing")
    _save(led, [*_load(led), row("F x")])
    before = sha()
    bad_shape = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab", "--derived-from", "F x")
    ok("REQ-LED-014", bad_shape.returncode != 0 and "derived_from" in bad_shape.stderr and sha() == before,
       "CLI add refuses a parent whose id has a space even when a hand-written row carries exactly that id")
    _save(led, _load(led)[:-1])
    good_set = cli("set", "--ledger", str(led), "--id", "F-0002", "--derived-from", "F-0003", "--status", "triaged")
    bad_set = cli("set", "--ledger", str(led), "--id", "F-0001", "--derived-from", "F-0099")
    ok("REQ-LED-014", good_set.returncode == 0 and _load(led)[1]["derived_from"] == "F-0003" and bad_set.returncode != 0
       and "derived_from" in bad_set.stderr and "derived_from" not in _load(led)[0], f"CLI set accepts a parent and refuses an absent one ({good_set.stderr!r} {bad_set.stderr!r})")

    # REQ-LED-014: under the lock. Two real processes that would close a cycle wait at the ledger's lock while the test holds it; once released, one is refused.
    # A check made on rows read before the lock would let both through.
    _save(led, [row("F-0001"), row("F-0002")])
    inode = os.stat(led.parent).st_ino
    waiters = lambda: sum(1 for line in Path("/proc/locks").read_text().splitlines() if "->" in line and f":{inode} " in line)
    holder = os.open(led.parent, os.O_RDONLY)
    fcntl.flock(holder, fcntl.LOCK_EX)
    racers = [subprocess.Popen([sys.executable, script, "set", "--ledger", str(led), "--id", a, "--derived-from", b], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
              for a, b in (("F-0001", "F-0002"), ("F-0002", "F-0001"))]
    try:
        deadline = time.monotonic() + 60  # a bound for a loaded machine, not a wait: the loop ends as soon as both are queued
        while waiters() < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        both_queued = waiters() == 2
    finally:
        os.close(holder)
    outcomes = [(racer.wait(timeout=60), racer.stderr.read()) for racer in racers]
    parents = [r.get("derived_from") for r in _load(led)]
    ok("REQ-LED-014", both_queued and sorted(code == 0 for code, _ in outcomes) == [False, True] and parents.count(None) == 1 and any("derived_from" in err for code, err in outcomes if code),
       f"two processes that would close a cycle, queued at the lock, end with one written and one refused ({[code for code, _ in outcomes]}, {parents})")

    # REQ-LED-014: `add` checks its parent under the lock too. The parent appears while the process waits for the lock: a check made on rows read before it would refuse.
    _save(led, [row("F-0001")])
    holder = os.open(led.parent, os.O_RDONLY)
    fcntl.flock(holder, fcntl.LOCK_EX)
    adder = subprocess.Popen([sys.executable, script, "add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab", "--derived-from", "F-0002"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 60
        while waiters() < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        queued = waiters() == 1
        _save(led, [row("F-0001"), row("F-0002")])
    finally:
        os.close(holder)
    add_code, add_err = adder.wait(timeout=60), adder.stderr.read()
    ok("REQ-LED-014", queued and add_code == 0 and _load(led)[-1].get("derived_from") == "F-0002",
       f"an add queued at the lock accepts a parent that appeared while it waited: its check runs on the rows read under the lock ({add_code}, {add_err!r})")

    # REQ-LED-014 / REQ-LED-015: render is the same bytes with and without the new fields
    for req, field, canary in (("REQ-LED-014", "derived_from", "DERIVED-CANARY"), ("REQ-LED-015", "technique", "technique-canary")):
        base = {"id": "F-0001", "title": "t", "severity": "high", "status": "refuted", "target": "t", "summary": "s", "evidence": {"command": "c", "output": "o"}}
        pairs = [(r, {**r, field: canary}) for r in (base, {**base, "id": "F-0002", "status": "confirmed", "corroboration": "sig"},
                                                      {**base, "id": "F-0003", "status": "remediated", "corroboration": "sig", "retest": "ok"})]
        led_a, led_b = tmp / f"{field}-a.jsonl", tmp / f"{field}-b.jsonl"
        _save(led_a, [a for a, _ in pairs])
        _save(led_b, [b for _, b in pairs])
        variants = [("render",), ("render", "--all")] + [("render", "--tipo", tipo, "--lang", lang) for tipo in ("tecnico", "ejecutivo") for lang in ("en", "es")]
        outputs = [(cli(*v, "--ledger", str(led_a)), cli(*v, "--ledger", str(led_b))) for v in variants]
        ok(req, all(x.returncode == 0 and x.stdout == y.stdout and x.stdout and canary not in y.stdout for x, y in outputs),
           f"render, render --all and both templates in en/es are the same bytes with and without {field} on the rows")

    # REQ-LED-015: the shape of the value, the writer, the CLI
    _save(led, [row("F-0001"), row("F-0002")])
    too_long = "a" * 65
    for bad in ("", "  ", "Kerberoast", "a_b", "a b", "../x", "kb/techniques/x.md", "x.md", "-x", "x-", "a--b", "a\x01b", "a\n", too_long, 3):
        before = sha()
        error = _refusal(lambda: _optional_fields(types.SimpleNamespace(technique=bad)))
        ok("REQ-LED-015", error.kind == "invalid" and "technique" in str(error.code) and sha() == before, f"technique {bad!r} is refused as invalid naming technique")
    ok("REQ-LED-015", _optional_fields(types.SimpleNamespace(technique="a" * 64)) == {"technique": "a" * 64}
       and _optional_fields(types.SimpleNamespace(technique="no-such-entry-9")) == {"technique": "no-such-entry-9"},
       "a 64 character name and a well formed name that is not in the KB are accepted")
    ok("REQ-LED-015", _optional_fields(types.SimpleNamespace()) == {}, "without the flag no key is produced")
    ok("REQ-LED-015", not {"technique", "derived_from"} & (set(FORMAT_FIELDS) | set(NARRATIVE_FIELDS) | set(EDIT_FIELDS) | set(DROPPABLE_FIELDS)),
       "neither field is droppable or editable from the web or the chat")
    plain = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab")
    with_technique = cli("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "lab", "--technique", "kerberoasting-asrep")
    rows = _load(led)
    ok("REQ-LED-015", plain.returncode == 0 and with_technique.returncode == 0 and "technique" not in rows[2] and rows[3]["technique"] == "kerberoasting-asrep",
       f"CLI add stores technique only when given ({plain.stderr!r} {with_technique.stderr!r})")
    first = cli("set", "--ledger", str(led), "--id", "F-0001", "--technique", "adcs-esc1-esc8", "--status", "triaged")
    second = cli("set", "--ledger", str(led), "--id", "F-0001", "--technique", "other-entry")
    rows = _load(led)
    ok("REQ-LED-015", first.returncode == 0 and second.returncode == 0 and rows[0]["technique"] == "other-entry" and rows[0]["status"] == "triaged",
       f"CLI set adds technique with --status and replaces it ({first.stderr!r} {second.stderr!r})")
    before = sha()
    refused = [cli(*c, "--ledger", str(led), "--technique", "Kerberoast", *extra) for c, extra in
               ((("add",), ("--title", "t", "--severity", "low", "--target", "lab")), (("set",), ("--id", "F-0001")))]
    ok("REQ-LED-015", all(r.returncode != 0 and "technique" in r.stderr for r in refused) and sha() == before,
       "CLI add and set refuse a malformed technique, naming it, and write nothing")


def selftest_campos_archivo(tmp: Path) -> None:
    """Spec 044: free-text fields read from a workspace file (--<field>-file), REQ-LED-018..023."""
    import subprocess

    ws = tmp / "ws044"
    ws.mkdir()
    led = ws / "findings.jsonl"
    sha = lambda: hashlib.sha256(led.read_bytes()).hexdigest()
    script = os.path.abspath(__file__)
    cli = lambda *args: subprocess.run([sys.executable, script, *args], capture_output=True, text=True)
    add_base = ("add", "--ledger", str(led), "--title", "t", "--severity", "low", "--target", "10.42.148.72")
    dirty = "curl http://10.42.148.72 | tee out && echo $HOME > scan.txt"  # the metacharacters the guard blocks inline

    # REQ-LED-018 (AC1): add --command-file stores the file content, identical to the inline flag
    (ws / "cmd.txt").write_text(dirty + "\n")  # trailing newline is stripped
    r_file = cli(*add_base, "--command-file", "cmd.txt")
    r_inline = cli(*add_base, "--command", dirty)
    rows = _load(led)
    ok("REQ-LED-018", r_file.returncode == 0 and r_inline.returncode == 0
       and rows[0]["evidence"]["command"] == dirty and rows[1]["evidence"]["command"] == dirty,
       f"add --command-file stores the file content verbatim, same as --command inline ({r_file.stderr!r})")

    # REQ-LED-019 (AC2): add --output-file, set --quote-file and set --corroboration-file store metacharacter content
    (ws / "out.txt").write_text(dirty)
    (ws / "art.txt").write_text("proof line: " + dirty + "\nmore\n")
    (ws / "q.txt").write_text("proof line: " + dirty)
    (ws / "corr.txt").write_text("second signal | from $another tool")
    r_out = cli(*add_base, "--output-file", "out.txt")
    fid = _load(led)[-1]["id"]
    r_set = cli("set", "--ledger", str(led), "--id", fid, "--status", "confirmed",
                "--artifact", "art.txt", "--quote-file", "q.txt", "--corroboration-file", "corr.txt")
    done = [r for r in _load(led) if r["id"] == fid][0]
    ok("REQ-LED-019", r_out.returncode == 0 and r_set.returncode == 0
       and done["evidence"]["output"] == dirty
       and done["status"] == "confirmed" and done["evidence"]["quote"] == "proof line: " + dirty
       and done["corroboration"] == "second signal | from $another tool",
       f"--output-file / --quote-file / --corroboration-file store metacharacter content ({r_out.stderr!r} {r_set.stderr!r})")

    # REQ-LED-020 (AC3): the inline flag and its -file together are refused and write nothing
    before = sha()
    both_add = cli(*add_base, "--command", "x", "--command-file", "cmd.txt")
    both_set = cli("set", "--ledger", str(led), "--id", fid, "--quote", "x", "--quote-file", "q.txt")
    ok("REQ-LED-020", both_add.returncode != 0 and "not both" in both_add.stderr
       and both_set.returncode != 0 and "not both" in both_set.stderr and sha() == before,
       "add and set refuse the inline flag together with its -file and write nothing")

    # REQ-LED-021 (AC4): a path outside the workspace, with traversal, a symlink that escapes, or a control file is refused
    (ws / "scope.txt").write_text("10.42.148.72\n")
    os.symlink("/etc/hostname", ws / "escape")
    os.symlink(str(ws / "cmd.txt"), ws / "inside")  # a link that stays inside is still never followed
    (ws / "sub").mkdir()
    bad_paths = ["", "/etc/passwd", "../cmd.txt", "sub/../../cmd.txt", "cmd.txt\0x",
                 "scope.txt", "findings.jsonl", "escape", "inside", "sub", "missing.txt"]
    refusals = [(_refusal(lambda p=p: read_field_file(led, p)), p) for p in bad_paths]
    ok("REQ-LED-021", all(isinstance(e, Refusal) for e, _ in refusals),
       f"read_field_file refuses every out-of-workspace / control / link / missing path: {[(p, e.kind) for e, p in refusals]}")
    before = sha()
    bad_cli = cli(*add_base, "--command-file", "scope.txt")  # a control file via the real CLI
    ok("REQ-LED-021", bad_cli.returncode != 0 and sha() == before,
       "CLI add with a control file as --command-file exits non-zero and writes nothing")

    # REQ-LED-023 (AC6): a value file over the cap is refused and writes nothing
    (ws / "big.txt").write_text("A" * (FIELD_FILE_MAX_BYTES + 1))
    (ws / "edge.txt").write_text("B" * FIELD_FILE_MAX_BYTES)
    over = _refusal(lambda: read_field_file(led, "big.txt"))
    at_cap = read_field_file(led, "edge.txt")
    before = sha()
    big_cli = cli(*add_base, "--command-file", "big.txt")
    ok("REQ-LED-023", over.kind == "field_file_too_large" and len(at_cap) == FIELD_FILE_MAX_BYTES
       and big_cli.returncode != 0 and sha() == before,
       "a value file over the cap is refused (one at the cap is read) and the CLI writes nothing")

    # REQ-LED-022 (AC5): a quote from a file still has to appear verbatim in the artifact to confirm
    _save(led, [{"id": "F-0001", "title": "t", "severity": "high", "status": "hypothesis", "target": "lab",
                 "evidence": {"command": "c", "artifact": "art.txt"}, "corroboration": "s", "repro": [], "kb": []}])
    (ws / "nothere.txt").write_text("a line that is NOT in the artifact | $x")
    before = sha()
    miss = cli("set", "--ledger", str(led), "--id", "F-0001", "--status", "confirmed",
               "--artifact", "art.txt", "--quote-file", "nothere.txt", "--corroboration", "s")
    miss_kept = sha() == before  # the quote not in the artifact: nothing written
    good = cli("set", "--ledger", str(led), "--id", "F-0001", "--status", "confirmed",
               "--artifact", "art.txt", "--quote-file", "q.txt", "--corroboration", "s")
    ok("REQ-LED-022", miss.returncode != 0 and miss_kept
       and good.returncode == 0 and [r for r in _load(led) if r["id"] == "F-0001"][0]["status"] == "confirmed",
       f"--quote-file is held to the same verbatim-in-artifact match as --quote (REQ-LED-012) ({miss.stderr!r} {good.stderr!r})")


def selftest_confirmar_root(tmp: Path) -> None:
    """Spec 045: `confirmed` accepts an artifact, and its folders, of uid 0 (the rootful toolbox); every other check of
    the artifact stands, and artifact_unreadable names its cause without a byte of the file (REQ-LED-012, REQ-LED-016).
    Without root the gate cannot make a file of uid 0: os.fstat is wrapped to report chosen inodes as owned by 0 or 4242."""
    if os.geteuid() == 0:
        print("skip REQ-LED-012 uid 0 cannot be told apart from the process when the selftest runs as root (NOT checked)")
        return
    canary = "CANARIO-045-CONTENIDO"
    proof = f"uid=0(root) {canary}\n"
    ws = tmp / "ws045"
    (ws / "ev" / "carpeta").mkdir(parents=True)
    (ws / "ajena").mkdir()
    led = ws / "findings.jsonl"
    outside = tmp / "fuera045.txt"
    for path in (ws / "ev" / "root.txt", ws / "ev" / "ajeno.txt", ws / "ajena" / "root.txt", ws / "ev" / "cerrado.txt", outside):
        path.write_text(proof)
    (ws / "ev" / "grande.txt").write_text(proof + "x" * 8192)
    for name in ("scope.txt", "exec", "AUTHORIZATION.md"):
        (ws / name).write_text(proof)
    os.chmod(ws / "ev" / "cerrado.txt", 0)  # the EACCES a 0600 file of root gives the operator
    os.mkfifo(ws / "ev" / "fifo")
    os.symlink("root.txt", ws / "ev" / "enlace.txt")
    os.symlink("ev", ws / "enlazada")
    os.symlink(outside, ws / "ev" / "sale.txt")
    os.symlink(tmp / "no-existe-045", ws / "ev" / "roto.txt")

    owners: dict[tuple[int, int], int] = {}
    real_fstat = os.fstat

    def fake_fstat(fd):
        info = real_fstat(fd)
        uid = owners.get((info.st_dev, info.st_ino))
        return info if uid is None else os.stat_result((*info[:4], uid, *info[5:10]))

    def mark(path: Path, uid: int) -> tuple[int, int]:
        info = os.stat(path, follow_symlinks=False)
        owners[(info.st_dev, info.st_ino)] = uid
        return info.st_dev, info.st_ino

    for path in (ws / "ev", ws / "ev" / "root.txt", ws / "ajena" / "root.txt", ws / "ev" / "cerrado.txt", ws / "ev" / "carpeta", ws / "ev" / "fifo",
                 ws / "ev" / "grande.txt", outside, ws / "scope.txt", ws / "exec", ws / "AUTHORIZATION.md"):
        mark(path, 0)
    mark(ws / "ev" / "ajeno.txt", 4242)
    mark(ws / "ajena", 4242)

    def attempt(artifact: str, quote: str = "uid=0(root)") -> tuple[str | None, str, dict | None, bool]:
        """(the refusal's kind or None when it confirmed, its message, the saved row, whether the ledger is byte for byte the same)."""
        _save(led, [{"id": "F-0001", "title": "t", "severity": "high", "status": "hypothesis", "target": "lab", "corroboration": "second signal",
                     "evidence": {"command": "c", "artifact": artifact, "quote": quote}, "repro": [], "kb": []}])
        linked = None
        if artifact.startswith("ev/duro"):  # a hard link of uid 0, made after the save (the ledger is replaced by rename)
            os.link(ws / ("scope.txt" if "scope" in artifact else "findings.jsonl"), ws / artifact)
            linked = mark(ws / artifact, 0)
        before = led.read_bytes()
        try:
            _, saved = set_row(led, "F-0001", status="confirmed")
            return None, "", saved, led.read_bytes() == before
        except Refusal as error:
            return error.kind, str(error), None, led.read_bytes() == before
        finally:
            if linked:
                (ws / artifact).unlink()
                if "scope" not in artifact:
                    del owners[linked]  # the ledger's old inode number may come back as some other file

    os.fstat = fake_fstat
    try:
        try:
            os.close(web_open(ws, ("ev", "root.txt"), os.O_RDONLY))
            plain_open = "opened"
        except Refusal as error:
            plain_open = error.kind
        kind, _, saved, _ = attempt("ev/root.txt")
        ok("REQ-LED-012", plain_open == "not_regular" and kind is None and saved["status"] == "confirmed" and saved["evidence"]["quote"] == "uid=0(root)"
           and saved["evidence"]["artifact_sha256"] == hashlib.sha256(proof.encode()).hexdigest(),
           "an artifact of uid 0 inside a folder of uid 0 (refused by a plain web_open) confirms, and its quote and the sha256 of the bytes read are saved")
        for artifact, why in (("ev/ajeno.txt", "a file of uid 4242"), ("ajena/root.txt", "a file of uid 0 inside a folder of uid 4242")):
            kind, _, _, unchanged = attempt(artifact)
            ok("REQ-LED-012", kind == "artifact_unreadable" and unchanged, f"confirming with {why} is still artifact_unreadable and writes nothing")
        for artifact, why in (("ev/enlace.txt", "a symlink to the uid-0 file"), ("enlazada/root.txt", "a uid-0 file through a linked folder"),
                              ("ev/sale.txt", "a symlink to a uid-0 file outside the workspace"), ("ev/fifo", "a FIFO of uid 0"),
                              ("ev/carpeta", "a folder of uid 0"), ("ev/../ev/root.txt", "a path with .."), ("../fuera045.txt", "a .. path out of the workspace"),
                              (str(ws / "ev" / "root.txt"), "an absolute path to the uid-0 file")):
            kind, _, _, unchanged = attempt(artifact)
            ok("REQ-LED-012", kind == "artifact_unreadable" and unchanged, f"with uid 0 accepted, {why} is still artifact_unreadable and writes nothing")
        kind, _, _, unchanged = attempt("ev/root.txt", quote="uid=1000(user)")
        ok("REQ-LED-012", kind == "quote_not_found" and unchanged, "a quote the uid-0 artifact does not contain is still quote_not_found and writes nothing")
        for artifact in ("scope.txt", "exec", "AUTHORIZATION.md", "findings.jsonl", "ev/duro-scope.txt", "ev/duro.jsonl"):
            kind, _, _, unchanged = attempt(artifact)
            ok("REQ-LED-016", kind == "artifact_control" and unchanged, f"the control file {artifact!r} of uid 0 as artifact is still artifact_control and writes nothing")

        messages = {name: attempt(artifact) for name, artifact in (
            ("missing", "ev/falta.txt"), ("missing folder", "nada/falta.txt"), ("owner", "ev/ajeno.txt"), ("folder owner", "ajena/root.txt"),
            ("permission", "ev/cerrado.txt"), ("fifo", "ev/fifo"), ("link", "ev/sale.txt"), ("dangling link", "ev/roto.txt"))}
        with mock.patch("findings_pkg.io_safe.LEDGER_MAX_BYTES", 4096):  # over the one-row ledger, under ev/grande.txt: no 64 MiB file
            messages["too large"] = attempt("ev/grande.txt")
        said = {name: message for name, (_, message, _, _) in messages.items()}
        ok("REQ-LED-012", all(kind == "artifact_unreadable" and unchanged for kind, _, _, unchanged in messages.values()),
           f"a missing, foreign, unreadable, linked or oversized artifact is artifact_unreadable and writes nothing ({ {n: m[0] for n, m in messages.items()} })")
        ok("REQ-LED-012", "does not exist" in said["missing"] and "does not exist" in said["missing folder"]
           and all("does not exist" not in said[name] for name in said if not name.startswith("missing")),
           "artifact_unreadable says `does not exist` of an absent artifact and never of one that exists")
        ok("REQ-LED-012", "owner" in said["owner"] and "owner" in said["folder owner"] and "permission" in said["permission"]
           and "not a regular file" in said["fifo"] and "not a regular file" in said["link"] and "larger than 4096 bytes" in said["too large"],
           f"artifact_unreadable names the cause: owner, read permission, not a regular file or a link, too large ({said})")
        ok("REQ-LED-012", all("missing" not in message and canary not in message and str(tmp) not in message for message in said.values())
           and said["link"].replace("ev/sale.txt", "X") == said["dangling link"].replace("ev/roto.txt", "X"),
           "no message says `missing`, holds a byte of the file or a path of the host, and a link reads the same whether its target exists or not")
    finally:
        os.fstat = real_fstat


def selftest_spec055(tmp: Path) -> None:
    """Spec 055: `references` and `remediation_term` on the ledger, and user-local templates under $XDG_CONFIG_HOME/gekko/plantillas/."""
    from unittest import mock
    import copy, subprocess

    # 1. Pure validators (REQ-LED-025)
    ok("REQ-LED-025", validate_references(["https://owasp.org/llm", "CWE-74"]) == ["https://owasp.org/llm", "CWE-74"]
       and [validate_remediation_term(v) for v in REMEDIATION_TERMS] == ["short", "medium", "long"],
       "validate_references and validate_remediation_term accept valid values")
    bad_refs = [[], [" "], ["a\nb"], ["a\u2028b"], ["a\x07b"], ["x" * (REFERENCE_MAX_CHARS + 1)], ["r"] * (REFERENCES_MAX + 1), "not-a-list", [123]]
    ref_bad = []
    for bad in bad_refs:
        try:
            validate_references(bad)
            ref_bad.append(None)
        except Refusal as err:
            ref_bad.append(err.kind)
    term_bad = []
    for bad in ("", "SHORT", "immediate", "short\n", 1, None):
        try:
            validate_remediation_term(bad)
            term_bad.append(None)
        except Refusal as err:
            term_bad.append(err.kind)
    ok("REQ-LED-025", ref_bad == ["invalid"] * len(bad_refs) and term_bad == ["invalid"] * 6,
       "invalid references (empty, >20, >512, blank, newline, control, wrong type) and remediation_term are refused as invalid")

    # 2. CLI add/set + non-regression on tecnico/ejecutivo + render_md
    ws = tmp / "ws055"
    ws.mkdir()
    led = ws / "findings.jsonl"
    proof = ws / "proof.txt"
    proof.write_text("PROOF-055\n", encoding="utf-8")
    cli = lambda *argv: subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), *argv], capture_output=True, text=True)
    added = cli("add", "--ledger", str(led), "--title", "Prompt injection", "--severity", "high", "--target", "app.test",
                "--artifact", "proof.txt", "--quote", "PROOF-055", "--summary", "Root cause", "--remediation", "Isolate tools",
                "--reference", "https://owasp.org/llm01", "--reference", "MITRE ATLAS AML.T0051", "--remediation-term", "short")
    row = _load(led)[0]
    ok("REQ-LED-025", added.returncode == 0 and row["references"] == ["https://owasp.org/llm01", "MITRE ATLAS AML.T0051"] and row["remediation_term"] == "short",
       "CLI add stores repeatable --reference and --remediation-term")
    before_bad = led.read_bytes()
    bad_cli = cli("set", "--ledger", str(led), "--id", "F-0001", "--reference", "line1\nline2")
    bad_term = cli("set", "--ledger", str(led), "--id", "F-0001", "--remediation-term", "urgent")
    ok("REQ-LED-025", bad_cli.returncode != 0 and bad_term.returncode != 0 and led.read_bytes() == before_bad,
       "CLI set refuses invalid --reference / --remediation-term and writes nothing")
    confirmed = cli("set", "--ledger", str(led), "--id", "F-0001", "--status", "confirmed", "--corroboration", "second run",
                    "--reference", "https://example.test/advisory", "--remediation-term", "medium")
    row = _load(led)[0]
    ok("REQ-LED-025", confirmed.returncode == 0 and row["references"] == ["https://example.test/advisory"] and row["remediation_term"] == "medium",
       "CLI set replaces --reference list and updates --remediation-term")

    plain_row = {k: v for k, v in row.items() if k not in ("references", "remediation_term")}
    ok("REQ-LED-025", all(render_report([row], lang, tipo, None, "ws055") == render_report([plain_row], lang, tipo, None, "ws055")
                          for tipo in BUILTIN for lang in ("en", "es"))
       and "https://example.test/advisory" in render_md([row], "en") and "Medium term" in render_md([row], "en")
       and "https://example.test/advisory" not in render_report([row], "en", "tecnico", None, "ws055"),
       "references and remediation_term never change tecnico/ejecutivo output bytes, and render_md shows them only when present")

    # 3. User-local templates under $XDG_CONFIG_HOME/gekko/plantillas/ (REQ-RPT-055, REQ-RPT-057)
    xdg = tmp / "xdg055"
    pl_dir = xdg / "gekko" / "plantillas"
    pl_dir.mkdir(parents=True)
    custom = copy.deepcopy(load_templates()[0]["tecnico"].datos)
    custom["etiqueta"] = "Examen Local"
    custom["secciones"][4]["hallazgos"]["campos"] = ["summary", "remediation", "remediation_term", "references"]
    local_bytes = json.dumps(custom, ensure_ascii=False).encode("utf-8")
    (pl_dir / "examen-local.json").write_bytes(local_bytes)
    (pl_dir / "tecnico.json").write_bytes(local_bytes)  # attempts to shadow builtin
    (pl_dir / "enlace.json").symlink_to(pl_dir / "examen-local.json")
    (pl_dir / "grande.json").write_bytes(b"{" + b" " * (TEMPLATE_MAX_BYTES + 10) + b"}")

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        loaded, errs = load_templates()
        ok("REQ-RPT-055", set(loaded) == {"tecnico", "ejecutivo", "examen-local"}
           and any("tecnico.json" in e and "reemplazar" in e for e in errs)
           and any("enlace.json" in e and "enlace" in e for e in errs)
           and any("grande.json" in e and "16384" in e for e in errs)
           and loaded["tecnico"].sha256 == hashlib.sha256((TEMPLATES_DIR / "tecnico.json").read_bytes()).hexdigest(),
           "load_templates loads valid user-local templates from XDG_CONFIG_HOME/gekko/plantillas, refuses shadowing, symlinks and >16KiB")
        rendered_local = render_report([row], "en", "examen-local", None, "ws055", loaded)
        cli_local = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "render", "--ledger", str(led),
                                    "--tipo", "examen-local", "--lang", "en", "--workspace", "ws055"],
                                   capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg)})
        ok("REQ-RPT-049", cli_local.returncode == 0 and cli_local.stdout == rendered_local
           and "https://example.test/advisory" in rendered_local and "Medium term" in rendered_local,
           "CLI render --tipo <local> loads user-local template and projects references and remediation_term")

    # Symlinked user templates directory is refused cleanly
    xdg_link = tmp / "xdg055-link"
    (xdg_link / "gekko").mkdir(parents=True)
    (xdg_link / "gekko" / "plantillas").symlink_to(pl_dir)
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_link)}):
        loaded_l, errs_l = load_templates()
        ok("REQ-RPT-055", set(loaded_l) == set(BUILTIN) and any("plantillas locales" in e for e in errs_l),
           "a symlinked user plantillas directory is rejected with a Spanish notice and loads nothing from it")


def selftest_spec056(tmp: Path) -> None:
    """Spec 056: flexible editorial sections — custom `x_*` draft keys, `cuadro` sections, `parse_editorial_table` and hostile GFM/Markdown safety."""
    import copy, subprocess
    from unittest import mock

    builtins, _ = load_templates()
    ok("REQ-RPT-055", not has_tables(builtins["tecnico"]) and not has_tables(builtins["ejecutivo"])
       and not has_tables(builtins["tecnico"].datos) and EXTRA_MAX == 6 and DRAFT_MAX_KEYS == len(DRAFT_KEYS) + EXTRA_MAX == 17,
       "built-in templates have no editorial tables and DRAFT_MAX_KEYS is 17 (11 standard + 6 x_*)")

    # 1. Template validation for x_* namespace and `cuadro` / `prosa` rules (REQ-RPT-055)
    base_tpl = copy.deepcopy(builtins["tecnico"].datos)
    max_key = "x_" + "a" * 22
    six_custom = ["x_a", "x_flags", "x_walkthrough", "x_creds_01", "x_notas_2", max_key]
    valid_tpl = copy.deepcopy(base_tpl)
    valid_tpl["borrador"] = [*DRAFT_KEYS, *six_custom]
    valid_tpl["secciones"] = [
        {"titulo": {"es": "Resumen", "en": "Summary"}, "prosa": "resumen"},
        {"titulo": {"es": "Flags", "en": "Flags"}, "cuadro": "x_flags"},
        {"titulo": {"es": "Flags bis", "en": "Flags again"}, "cuadro": "x_flags"},
        {"titulo": {"es": "Credenciales", "en": "Credentials"}, "cuadro": "x_creds_01"},
        {"titulo": {"es": "Corta", "en": "Short"}, "cuadro": "x_a"},
        {"titulo": {"es": "Recorrido", "en": "Walkthrough"}, "prosa": "x_walkthrough"},
        {"titulo": {"es": "Notas", "en": "Notes"}, "prosa": "x_notas_2"},
        {"titulo": {"es": "Larga", "en": "Long"}, "prosa": max_key},
        valid_tpl["secciones"][4],  # hallazgos
    ]
    parsed_tpl = validate_template("flex-ok", json.dumps(valid_tpl, ensure_ascii=False).encode("utf-8"))
    flex_plantilla = Plantilla("flex-ok", "0" * 64, parsed_tpl)
    ok("REQ-RPT-055", has_tables(flex_plantilla) and has_tables(parsed_tpl)
       and section_keys(parsed_tpl) == ["resumen", "x_flags", "x_flags-2", "x_creds_01", "x_a", "x_walkthrough", "x_notas_2", max_key, "hallazgos"],
       "validate_template accepts 6 x_* keys (tables + custom proses), has_tables is True and section_keys suffixes repeated cuadro keys")

    prose_only_tpl = copy.deepcopy(base_tpl)
    prose_only_tpl["borrador"] = [*base_tpl["borrador"], "x_walkthrough"]
    prose_only_tpl["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Recorrido", "en": "Walkthrough"}, "prosa": "x_walkthrough"}]
    ok("REQ-RPT-055", not has_tables(validate_template("prose-x", json.dumps(prose_only_tpl).encode())),
       "a template with only x_* prose has has_tables == False")

    bad_custom_names = ["custom", "x_", "x_" + "a" * 23, "x_con-guion", "x_con:dos", "x_Mayus", "X_abc", "x_esp a", "x_ñ"]
    for bad_key in bad_custom_names:
        cand = copy.deepcopy(base_tpl)
        cand["borrador"] = [*base_tpl["borrador"], bad_key]
        cand["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Extra", "en": "Extra"}, "prosa": bad_key}]
        err = _refusal(lambda c=cand: validate_template("bad", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and "borrador" in str(err),
           f"custom key {bad_key!r} outside x_[a-z0-9_]{{1,22}} is rejected in borrador")

    too_many_x = copy.deepcopy(valid_tpl)
    too_many_x["borrador"] = [*valid_tpl["borrador"], "x_septima"]
    too_many_x["secciones"] = [*valid_tpl["secciones"], {"titulo": {"es": "Siete", "en": "Seven"}, "prosa": "x_septima"}]
    orphan_x = copy.deepcopy(base_tpl)
    orphan_x["borrador"] = [*base_tpl["borrador"], "x_huerfana"]
    mixed_pc = copy.deepcopy(base_tpl)
    mixed_pc["borrador"] = [*base_tpl["borrador"], "x_mixta"]
    mixed_pc["secciones"] = [*base_tpl["secciones"],
                             {"titulo": {"es": "Prosa", "en": "Prose"}, "prosa": "x_mixta"},
                             {"titulo": {"es": "Cuadro", "en": "Table"}, "cuadro": "x_mixta"}]
    mixed_cp = copy.deepcopy(base_tpl)
    mixed_cp["borrador"] = [*base_tpl["borrador"], "x_mixta"]
    mixed_cp["secciones"] = [*base_tpl["secciones"],
                             {"titulo": {"es": "Cuadro", "en": "Table"}, "cuadro": "x_mixta"},
                             {"titulo": {"es": "Prosa", "en": "Prose"}, "prosa": "x_mixta"}]
    cuadro_std = copy.deepcopy(base_tpl)
    cuadro_std["secciones"] = [{"titulo": {"es": "Cuadro", "en": "Table"}, "cuadro": "resumen"}, *base_tpl["secciones"][1:]]
    cuadro_undeclared = copy.deepcopy(base_tpl)
    cuadro_undeclared["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Cuadro", "en": "Table"}, "cuadro": "x_ausente"}]
    prosa_undeclared = copy.deepcopy(base_tpl)
    prosa_undeclared["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Prosa", "en": "Prose"}, "prosa": "x_ausente"}]
    cuadro_multi = copy.deepcopy(base_tpl)
    cuadro_multi["borrador"] = [*base_tpl["borrador"], "x_flags"]
    cuadro_multi["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Mix", "en": "Mix"}, "cuadro": "x_flags", "conteo": True}]
    no_findings_x = copy.deepcopy(base_tpl)
    no_findings_x["borrador"] = [*base_tpl["borrador"], "x_flags"]
    no_findings_x["secciones"] = [{"titulo": {"es": "Flags", "en": "Flags"}, "cuadro": "x_flags"}]

    for label_bad, cand, expected_token in (
        (">6 x_* keys", too_many_x, "borrador"),
        ("orphan x_* in borrador", orphan_x, "x_huerfana"),
        ("x_* prose then cuadro", mixed_pc, ".cuadro"),
        ("x_* cuadro then prose", mixed_cp, ".prosa"),
        ("cuadro using standard prose key", cuadro_std, ".cuadro"),
        ("cuadro using undeclared x_*", cuadro_undeclared, ".cuadro"),
        ("prosa using undeclared x_*", prosa_undeclared, ".prosa"),
        ("cuadro combined with conteo", cuadro_multi, "secciones."),
        ("template without hallazgos", no_findings_x, "hallazgos"),
    ):
        err = _refusal(lambda c=cand: validate_template("bad", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and expected_token in str(err),
           f"validate_template rejects {label_bad} naming {expected_token!r} ({err})")

    # 2. parse_editorial_table unit cases & validate_draft limits (REQ-RPT-048)
    ok("REQ-RPT-048", all(parse_editorial_table(b) is None for b in ("", "   \n\r\n\t ", "\u200b\n\u202e")),
       "parse_editorial_table returns None on blank or invisible-only strings")
    ok("REQ-RPT-048", parse_editorial_table("Flag | Host | Valor\nuser.txt | 10.40.10.5 | HTB{u}") == (["Flag", "Host", "Valor"], [["user.txt", "10.40.10.5", "HTB{u}"]])
       and parse_editorial_table("\r\n | Flag | Host | \r\n | --- | ---- | \r\n\r\n | root.txt | 10.40.10.5 | \r\n") == (["Flag", "Host"], [["root.txt", "10.40.10.5"]])
       and parse_editorial_table("Col1 | Col2\n:--- | ---:\na | b") == (["Col1", "Col2"], [[":---", "---:"], ["a", "b"]])
       and parse_editorial_table("Col1 | Col2\na | b\n--- | ---") == (["Col1", "Col2"], [["a", "b"], ["---", "---"]])
       and parse_editorial_table("Ruta | Cmd\nC:\\temp\\a | echo x\\|y\\\\z\n1 | d\\|") == (["Ruta", "Cmd"], [["C:\\temp\\a", "echo x|y\\\\z"], ["1", "d|"]])
       and parse_editorial_table("A | B | C\nsolo\nu | | w") == (["A", "B", "C"], [["solo", "", ""], ["u", "", "w"]])
       and parse_editorial_table("SoloEncabezado | Dos") == (["SoloEncabezado", "Dos"], [])
       and parse_editorial_table("SoloEncabezado | Dos\n--- | ---") == (["SoloEncabezado", "Dos"], []),
       "parse_editorial_table handles pipe mode: outer pipes, CRLF, 2nd-line --- separator (no ':'), \\| escape, literal \\, short-row padding and 0-row tables")
    ok("REQ-RPT-048", parse_editorial_table("Host\tPuerto\tNota\n---\t---\t---\n10.0.0.1\t443\ta | b") == (
           ["Host", "Puerto", "Nota"], [["---", "---", "---"], ["10.0.0.1", "443", "a | b"]])
       and parse_editorial_table("\tCol2\n\tVal2") == (["", "Col2"], [["", "Val2"]])
       and parse_editorial_table("H1\u2028x | H2\nv1\u2029y | v2\rz") == (["H1 x", "H2"], [["v1 y", "v2 z"]]),
       "parse_editorial_table handles TAB mode (keeping | and 2nd-line --- as data, preserving leading empty cell) and normalizes interior U+2028/U+2029/CR via _oneline")

    max_cols_raw = " | ".join(f"C{i}" for i in range(TABLE_MAX_COLS)) + "\n" + "\n".join(" | ".join(str(i) for i in range(TABLE_MAX_COLS)) for _ in range(TABLE_MAX_ROWS))
    parsed_max = parse_editorial_table(max_cols_raw, "x_flags")
    ok("REQ-RPT-048", parsed_max is not None and len(parsed_max[0]) == TABLE_MAX_COLS and len(parsed_max[1]) == TABLE_MAX_ROWS,
       "parse_editorial_table accepts TABLE_MAX_COLS (8) columns and TABLE_MAX_ROWS (100) data rows")

    err_9cols = _refusal(lambda: parse_editorial_table(" | ".join(f"C{i}" for i in range(TABLE_MAX_COLS + 1)), "x_flags"))
    err_empty_hdr = _refusal(lambda: parse_editorial_table("| | \u200b |", "x_flags"))
    err_101rows = _refusal(lambda: parse_editorial_table("A | B\n" + "1 | 2\n" * (TABLE_MAX_ROWS + 1), "x_flags"))
    err_extra_col = _refusal(lambda: parse_editorial_table("\nFlag | Host\n\nuser.txt | 10.0.0.1 | extra\n", "x_flags"))
    ok("REQ-RPT-048", all(e.kind == "invalid_draft" and "x_flags" in str(e) for e in (err_9cols, err_empty_hdr, err_101rows, err_extra_col))
       and "4" in str(err_extra_col) and "102" in str(err_101rows),
       f"parse_editorial_table refuses >8 cols, all-empty headers, >100 rows and extra cells naming key and real line ({err_extra_col})")

    tpl_map = {**builtins, "flex-ok": flex_plantilla}
    bad_draft_err = _refusal(lambda: validate_draft("flex-ok", json.dumps({"x_flags": "A | B\n1 | 2\n1 | 2 | 3"}).encode(), tpl_map))
    ok("REQ-RPT-048", bad_draft_err.kind == "invalid_draft" and "x_flags" in str(bad_draft_err) and "3" in str(bad_draft_err),
       "validate_draft runs parse_editorial_table on cuadro keys and names key and real line on extra columns")

    worst_17 = {
        "orden": [f"{max_key}-{i}" for i in range(1, 13)],
        "papel": "carta",
        "marca": "0123456789abcdef",
        "ocultar_artefactos": True,  # spec 060: the budget also carries the artifacts toggle in the maximum draft
        "ocultar_logo": True,  # spec 061: and the issuer-logo toggle
        "tamanos": {f"{i:064x}": "mediana" for i in range(GALLERY_MAX_LIVE)},
        **{k: "\x01" * DRAFT_FIELD_MAX for k in (*DRAFT_KEYS, *six_custom)},
    }
    worst_17_bytes = len(json.dumps(worst_17).encode("utf-8"))
    valid_17 = {k: ("C1 | C2\n" + "a | b\n" * 90)[:4000] if k in ("x_flags", "x_creds_01", "x_a") else ("€" * 1365)
                for k in (*DRAFT_KEYS, *six_custom) if k not in ONE_LINE} | {k: "€" * 1365 for k in ONE_LINE} | {"ocultar_artefactos": True, "ocultar_logo": True}
    ok("REQ-RPT-048", worst_17_bytes <= DRAFT_MAX_BYTES
       and len(validate_draft("flex-ok", json.dumps(valid_17, ensure_ascii=False).encode("utf-8"), tpl_map)) == DRAFT_MAX_KEYS + 2,
       f"DRAFT_MAX_BYTES ({DRAFT_MAX_BYTES}) fits worst-case JSON escape of 17 fields + 200 sizes + orden + marca + ocultar_artefactos + ocultar_logo ({worst_17_bytes}), and validate_draft accepts 17 4096-byte fields with both toggles")
    logo_refused = [_refusal(lambda v=v: validate_draft("flex-ok", json.dumps({"ocultar_logo": v}).encode(), tpl_map)) for v in ("true", 1, 0, None, "", [True], {})]
    ok("REQ-RPT-098", all(e.kind == "invalid_draft" and "ocultar_logo" in str(e) for e in logo_refused) and len(logo_refused) == 7
       and validate_draft("tecnico", json.dumps({"ocultar_logo": True}).encode())["ocultar_logo"] is True
       and validate_draft("ejecutivo", json.dumps({"ocultar_logo": False}).encode())["ocultar_logo"] is False,
       "the draft's `ocultar_logo` is a strict JSON boolean (type(v) is bool): only true/false for any template; text, numbers, null, lists and objects are invalid_draft naming the key (spec 061)")
    art_refused = [_refusal(lambda v=v: validate_draft("flex-ok", json.dumps({"ocultar_artefactos": v}).encode(), tpl_map)) for v in ("true", 1, 0, None, "", [True], {})]
    ok("REQ-RPT-096", all(e.kind == "invalid_draft" and "ocultar_artefactos" in str(e) for e in art_refused) and len(art_refused) == 7
       and validate_draft("tecnico", json.dumps({"ocultar_artefactos": True}).encode())["ocultar_artefactos"] is True
       and validate_draft("ejecutivo", json.dumps({"ocultar_artefactos": False}).encode())["ocultar_artefactos"] is False,
       "the draft's `ocultar_artefactos` is a strict JSON boolean (type(v) is bool): only true/false for any template; text, numbers, null, lists and objects are invalid_draft naming the key (spec 060)")

    # 3. Markdown rendering, GFM pipe models (cmark-gfm & marked), empty cells, 0-row tables & hostile payloads (REQ-RPT-051, REQ-RPT-056, REQ-RPT-057)
    base_row = {"id": "F-0001", "title": "Base", "severity": "high", "status": "confirmed", "corroboration": "second signal", "target": "10.0.0.1",
                "evidence": {"command": "id", "artifact": "ev.txt", "quote": "uid=0", "output": "uid=0"}}
    empty_draft_md = render_report([base_row], "es", "flex-ok", {"x_flags": "   \n  ", "x_walkthrough": "\u200b"}, "ws", tpl_map)
    header_only_model = report_model([base_row], "es", "flex-ok", {"x_flags": "Solo A | Solo B\n--- | ---"}, "ws", tpl_map)
    header_only_md = render_report([base_row], "es", "flex-ok", {"x_flags": "Solo A | Solo B\n--- | ---"}, "ws", tpl_map)
    ok("REQ-RPT-056", "Flags" not in empty_draft_md and "Recorrido" not in empty_draft_md
       and header_only_model["sections"][0]["table"] == (["Solo A", "Solo B"], [])
       and "| `Solo A` | `Solo B` |\n|---|---|\n" in header_only_md,
       "blank editorial tables/proses are omitted, while a header-only table (0 data rows) is included in report_model and drawn")

    empty_cell_md = render_report([base_row], "en", "flex-ok", {"x_flags": "H1 | H2 | H3\nval1 | | val3\nonly1"}, "ws", tpl_map)
    ok("REQ-RPT-051", "| `H1` | `H2` | `H3` |\n|---|---|---|\n| `val1` |  | `val3` |\n| `only1` |  |  |\n" in empty_cell_md,
       "empty cells in editorial tables render as `|  |` without backticks and the separator is always module-generated")

    models = {"cmark-gfm": lambda run: run >= 1, "marked": lambda run: run % 2 == 1}
    table_payloads = [
        ("a\\|b", "c\\\\|d"),
        ("a\\\\\\|b", "|leading"),
        ("trailing\\|", "`|`"),
        ("``a`|`b``", "x\\"),
        ("<script>alert(1)</script>", "![x](https://evil.test/a.png)"),
        ("[link](https://evil.test)", "## Forged heading"),
        ("bidi\u202e\u200b\x1b[2Jend", "u2028\u2028u2029\u2029line"),
    ]
    control_re = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
    for h_pay, c_pay in table_payloads:
        # escape raw `|` that is not already `\|` when building input line so parser sees 3 columns: | H_hostile | Col2 |  |
        enc = lambda s: re.sub(r"(?<!\\)\|", r"\\|", s)
        raw_tbl = f"| {enc(h_pay)} | Col2 |  |\n| {enc(c_pay)} |  | {enc(h_pay)} |"
        draft_h = {"x_flags": raw_tbl, "x_walkthrough": f"{h_pay}\n```\n{c_pay}\n````"}
        md = render_report([base_row], "en", "flex-ok", draft_h, "ws", tpl_map)
        sec_lines = md.split("## 01 Flags\n\n", 1)[1].split("\n\n## ", 1)[0].splitlines()
        hdr_cells_m = _gfm_row_cells(sec_lines[0], models["marked"])
        hdr_cells_c = _gfm_row_cells(sec_lines[0], models["cmark-gfm"])
        row_cells_m = _gfm_row_cells(sec_lines[2], models["marked"])
        row_cells_c = _gfm_row_cells(sec_lines[2], models["cmark-gfm"])
        stripped = _CODE_SPAN.sub("", re.sub(r"(?ms)^(`{3,})\n.*?\n\1$", "", md))
        ok("REQ-RPT-051", len(sec_lines) == 3 and sec_lines[1] == "|---|---|---|"
           and len(hdr_cells_m) == len(hdr_cells_c) == 3 and len(row_cells_m) == len(row_cells_c) == 3
           and hdr_cells_m[0].startswith("`") and hdr_cells_m[0].endswith("`") and hdr_cells_m[2] == ""
           and row_cells_m[0].startswith("`") and row_cells_m[1] == "" and row_cells_m[2].startswith("`")
           and not any(tok in stripped for tok in ("<script", "![", "](", "Forged heading"))
           and not control_re.search(md),
           f"editorial table row with {h_pay!r} / {c_pay!r} keeps 3 GFM cells under cmark-gfm and marked, empty cells unquoted, and no injection or control char")

    # 4. CLI parity with XDG local template carrying x_flags + x_walkthrough + orden (REQ-RPT-049, REQ-RPT-057)
    xdg56 = tmp / "xdg056"
    pl56 = xdg56 / "gekko" / "plantillas"
    pl56.mkdir(parents=True)
    local56 = copy.deepcopy(base_tpl)
    local56["etiqueta"] = "HTB Examen"
    local56["borrador"] = [*base_tpl["borrador"], "x_flags", "x_walkthrough"]
    local56["secciones"] = [
        local56["secciones"][0],
        {"titulo": {"es": "Flags capturadas", "en": "Captured flags"}, "cuadro": "x_flags"},
        {"titulo": {"es": "Recorrido técnico", "en": "Technical walkthrough"}, "prosa": "x_walkthrough"},
        local56["secciones"][4],
    ]
    (pl56 / "htb-examen.json").write_text(json.dumps(local56, ensure_ascii=False), encoding="utf-8")
    led56 = tmp / "led056.jsonl"
    _save(led56, [base_row])
    draft56 = {"x_flags": "Flag | Host\n---\n" if False else "Flag | Host\n--- | ---\nuser.txt | 10.0.0.1",
               "x_walkthrough": "Paso 1 -> Paso 2",
               "orden": ["x_walkthrough", "x_flags", "hallazgos", "resumen"]}
    draft56_path = tmp / "draft056.json"
    draft56_path.write_text(json.dumps(draft56, ensure_ascii=False), encoding="utf-8")
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg56)}):
        loaded56, errs56 = load_templates()
        expected56 = render_report([base_row], "es", "htb-examen", draft56, "", loaded56)
    cli56 = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "render", "--ledger", str(led56),
                            "--tipo", "htb-examen", "--borrador", str(draft56_path), "--lang", "es"],
                           capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg56)})
    ok("REQ-RPT-049", not errs56 and cli56.returncode == 0 and cli56.stdout == expected56
       and "## 01 Recorrido técnico" in cli56.stdout and "## 02 Flags capturadas" in cli56.stdout,
       "CLI render --tipo --borrador renders XDG local template with reordered x_walkthrough prose and x_flags table byte for byte")

    bad_draft56_path = tmp / "draft056-bad.json"
    bad_draft56_path.write_text(json.dumps({"x_flags": "Flag | Host\nuser.txt | 10.0.0.1 | columna_extra"}, ensure_ascii=False), encoding="utf-8")
    bad_cli56 = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "render", "--ledger", str(led56),
                                "--tipo", "htb-examen", "--borrador", str(bad_draft56_path), "--lang", "es"],
                               capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg56)})
    ok("REQ-RPT-048", bad_cli56.returncode != 0 and "x_flags" in bad_cli56.stderr and bad_cli56.stdout == "",
       "CLI render --tipo --borrador fails closed (non-zero exit, empty stdout, names x_flags) on an invalid editorial table")


def selftest_spec057(tmp: Path) -> None:
    """Spec 057: dark HTB theme (`tema: oscuro`), 2-column severity grid card (`ficha: grilla`) and automatic `remediacion_plazo` section."""
    import copy, subprocess
    from unittest import mock

    builtins, _ = load_templates()
    ok("REQ-RPT-055", TEMAS == ("claro", "oscuro")
       and all(not is_dark_template(builtins[t]) and not is_dark_template(builtins[t].datos)
               and not uses_grid_card(builtins[t]) and not uses_grid_card(builtins[t].datos)
               for t in BUILTIN),
       "TEMAS is ('claro', 'oscuro') and built-in templates are light and do not use ficha: grilla")

    base_tpl = copy.deepcopy(builtins["tecnico"].datos)
    all_grid_fields = [*_FINDING_FIELDS, *_EXTRA_FINDING_FIELDS, "capturas"]
    htb_tpl = copy.deepcopy(base_tpl)
    htb_tpl["etiqueta"] = "HTB Oscuro"
    htb_tpl["tema"] = "oscuro"
    htb_tpl["acento"] = "grafito"
    htb_tpl["borrador"] = [*base_tpl["borrador"], "x_flags"]
    htb_tpl["secciones"] = [
        {"titulo": {"es": "Resumen ejecutivo", "en": "Executive summary"}, "prosa": "resumen"},
        {"titulo": {"es": "Flags capturadas", "en": "Captured flags"}, "cuadro": "x_flags"},
        {"titulo": {"es": "Conteo", "en": "Counts"}, "conteo": True},
        {"titulo": {"es": "Plan de remediación", "en": "Remediation plan"}, "remediacion_plazo": True},
        {"titulo": {"es": "Plan bis", "en": "Remediation plan 2"}, "remediacion_plazo": True},
        {"titulo": {"es": "Hallazgos", "en": "Findings"},
         "hallazgos": {"tabla": ["id", "title", "severity", "cvss"], "ficha": "grilla", "campos": all_grid_fields}},
    ]
    parsed_htb = validate_template("htb-oscuro", json.dumps(htb_tpl, ensure_ascii=False).encode("utf-8"))
    htb_plantilla = Plantilla("htb-oscuro", "0" * 64, parsed_htb)
    ok("REQ-RPT-055", is_dark_template(htb_plantilla) and is_dark_template(parsed_htb)
       and uses_grid_card(htb_plantilla) and uses_grid_card(parsed_htb)
       and lists_captures(htb_plantilla)
       and section_keys(parsed_htb) == ["resumen", "x_flags", "conteo", "remediacion_plazo", "remediacion_plazo-2", "hallazgos"],
       "validate_template accepts tema=oscuro + acento=grafito, ficha=grilla with tabla+capturas, and section_keys suffixes remediacion_plazo")

    claro_lima = copy.deepcopy(base_tpl)
    claro_lima["tema"] = "claro"
    claro_lima["acento"] = "lima"
    parsed_claro = validate_template("claro-lima", json.dumps(claro_lima, ensure_ascii=False).encode("utf-8"))
    ok("REQ-RPT-055", not is_dark_template(parsed_claro),
       "explicit tema=claro accepts non-grafito accents and is_dark_template is False")

    for ac in ACCENTS:
        if ac == "grafito":
            continue
        bad_ac = copy.deepcopy(htb_tpl)
        bad_ac["acento"] = ac
        err = _refusal(lambda c=bad_ac: validate_template("bad-ac", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and "acento" in str(err),
           f"tema=oscuro rejects non-grafito accent {ac!r} naming 'acento'")

    for bad_tema in ("neon", "OSCURO", "", 1, None, ["oscuro"]):
        cand = copy.deepcopy(base_tpl)
        cand["tema"] = bad_tema
        err = _refusal(lambda c=cand: validate_template("bad-tema", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and "tema" in str(err),
           f"validate_template rejects invalid tema {bad_tema!r} naming 'tema'")

    for bad_rem in (False, 1, "true", None, {}):
        cand = copy.deepcopy(base_tpl)
        cand["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Plan", "en": "Plan"}, "remediacion_plazo": bad_rem}]
        err = _refusal(lambda c=cand: validate_template("bad-rem", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and ".remediacion_plazo" in str(err),
           f"validate_template rejects non-True remediacion_plazo {bad_rem!r}")

    for extra_mode in ({"prosa": "resumen"}, {"conteo": True}, {"hallazgos": {"tabla": ["id"]}}):
        cand = copy.deepcopy(base_tpl)
        cand["secciones"] = [*base_tpl["secciones"], {"titulo": {"es": "Mix", "en": "Mix"}, "remediacion_plazo": True, **extra_mode}]
        err = _refusal(lambda c=cand: validate_template("bad-mix", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and "secciones." in str(err),
           f"remediacion_plazo cannot share a section with {list(extra_mode)[0]}")

    no_campos_grilla = copy.deepcopy(base_tpl)
    no_campos_grilla["secciones"][4]["hallazgos"] = {"ficha": "grilla"}
    bad_campo_grilla = copy.deepcopy(base_tpl)
    bad_campo_grilla["secciones"][4]["hallazgos"] = {"ficha": "grilla", "campos": ["summary", "unknown_field"]}
    only_rem = copy.deepcopy(base_tpl)
    only_rem["secciones"] = [{"titulo": {"es": "Plan", "en": "Plan"}, "remediacion_plazo": True}]
    for lbl, cand, tok in (
        ("grilla without campos", no_campos_grilla, ".hallazgos"),
        ("grilla with unknown campo", bad_campo_grilla, ".hallazgos.campos"),
        ("only remediacion_plazo without hallazgos", only_rem, "hallazgos"),
    ):
        err = _refusal(lambda c=cand: validate_template("bad-g", json.dumps(c, ensure_ascii=False).encode()))
        ok("REQ-RPT-055", err.kind == "invalid_template" and tok in str(err),
           f"validate_template rejects {lbl} naming {tok!r}")

    # 2. report_model & render_report: theme, grid mapping + figures, remediacion_plazo grouping/sorting/omission
    single_plan_tpl = copy.deepcopy(parsed_htb)
    single_plan_tpl["secciones"] = [s for i, s in enumerate(parsed_htb["secciones"]) if i != 4]  # keep 1 remediacion_plazo
    tpl_map = {**builtins, "htb-oscuro": Plantilla("htb-oscuro", "0" * 64, single_plan_tpl)}
    full_equiv = copy.deepcopy(single_plan_tpl)
    full_equiv["secciones"][-1]["hallazgos"]["ficha"] = "completa"
    tpl_map["htb-full"] = Plantilla("htb-full", "1" * 64, full_equiv)

    rows = [
        {"id": "F-0003", "title": "High B", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "10.0.0.3",
         "remediation_term": "short", "summary": "S3", "evidence": {"command": "id", "artifact": "a.txt", "output": "uid=0"}},
        {"id": "F-0001", "title": "Crit A", "severity": "critical", "status": "confirmed", "corroboration": "sig", "target": "10.0.0.1",
         "remediation_term": "short", "summary": "S1", "repro": ["step 1", "step 2"]},
        {"id": "F-0002", "title": "High A", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "10.0.0.2",
         "remediation_term": "short"},
        {"id": "F-0005", "title": "Low Long", "severity": "low", "status": "confirmed", "corroboration": "sig", "target": "10.0.0.5",
         "remediation_term": "long"},
        {"id": "F-0006", "title": "Info BadTerm", "severity": "info", "status": "confirmed", "corroboration": "sig", "target": "10.0.0.6",
         "remediation_term": "urgent"},
        {"id": "F-0004", "title": "Med NoTerm", "severity": "medium", "status": "confirmed", "corroboration": "sig", "target": "10.0.0.4"},
        {"id": "F-0007", "title": "Fixed Crit", "severity": "critical", "status": "remediated", "corroboration": "sig", "retest": "patched",
         "target": "10.0.0.7", "remediation_term": "short"},
        {"id": "F-0008", "title": "Hypo Crit", "severity": "critical", "status": "hypothesis", "target": "10.0.0.8",
         "remediation_term": "short"},
    ]
    fake_fig = Figure("a" * 64, "b" * 64, "image/png", b"PNG", "Pie cap")
    figs_map = {id(rows[0]): [fake_fig]}
    m_es = report_model(rows, "es", "htb-oscuro", None, "ws57", tpl_map, figs_map)
    m_en = report_model(rows, "en", "htb-oscuro", None, "ws57", tpl_map, figs_map)
    m_tech = report_model(rows, "es", "tecnico", None, "ws57", tpl_map)
    rem_sec_es = m_es["sections"][1]
    find_sec_es = m_es["sections"][2]
    ok("REQ-RPT-056", m_es["theme"] == "oscuro" and m_tech["theme"] == "claro"
       and find_sec_es["findings"] == "grid" and find_sec_es["columns"] == ["id", "title", "severity", "cvss"]
       and find_sec_es["figures"] == figs_map
       and rem_sec_es["remediation_plan"] == [
           ("Corto plazo", [("F-0001", "Crit A", "critical"), ("F-0002", "High A", "high"), ("F-0003", "High B", "high")]),
           ("Largo plazo", [("F-0005", "Low Long", "low")]),
           ("Sin plazo", [("F-0004", "Med NoTerm", "medium"), ("F-0006", "Info BadTerm", "info")]),
       ]
       and [g[0] for g in m_en["sections"][1]["remediation_plan"]] == ["Short term", "Long term", "Unscheduled"],
       "report_model maps grilla->grid with figures, sets theme, and groups open findings in short->medium->long->unscheduled (omitting empty medium and remediated/hypothesis)")

    only_fixed = [rows[6], rows[7]]
    m_no_open = report_model(only_fixed, "es", "htb-oscuro", None, "ws57", tpl_map)
    md_no_open = render_report(only_fixed, "es", "htb-oscuro", None, "ws57", tpl_map)
    ok("REQ-RPT-056", all("remediation_plan" not in s for s in m_no_open["sections"])
       and "Plan de remediación" not in md_no_open,
       "remediacion_plazo section is omitted when there are no open confirmed findings (even if remediated rows exist)")

    md_grid = render_report(rows, "es", "htb-oscuro", None, "ws57", tpl_map, figs_map)
    md_full = render_report(rows, "es", "htb-full", None, "ws57", tpl_map, figs_map)
    ok("REQ-RPT-049", md_grid == md_full
       and "### Corto plazo\n\n- `F-0001` — `Crit A` (`Crítica`)\n- `F-0002` — `High A` (`Alta`)\n- `F-0003` — `High B` (`Alta`)\n\n"
           "### Largo plazo\n\n- `F-0005` — `Low Long` (`Baja`)\n\n"
           "### Sin plazo\n\n- `F-0004` — `Med NoTerm` (`Media`)\n- `F-0006` — `Info BadTerm` (`Informativa`)\n" in md_grid
       and ("a" * 64) in md_grid,
       "render_report renders grilla identically to completa (including summary table and capture references) and emits ### groups + bullets for remediation_plan")

    # 3. Hostile GFM / control payloads in remediation_plan and grilla Markdown (REQ-RPT-051)
    hostile_row = {
        "id": "F-`<script>`",
        "title": "Inj ![x](https://evil.test/a) \n## Forged \u202e\x1b[31m",
        "severity": "sev`<img>`",
        "status": "confirmed",
        "corroboration": "second `signal`",
        "target": "10.0.0.9 | <svg>",
        "summary": "Sum ```\n# H1\n```",
        "evidence": {"command": "curl `evil`", "artifact": "ev/`a`.txt", "output": "````\nout\n````"},
        "repro": ["step `<img onerror=1>`"],
    }
    md_hostile = render_report([hostile_row], "en", "htb-oscuro", None, "ws57", tpl_map)
    stripped_md = _CODE_SPAN.sub("", re.sub(r"(?ms)^(`{3,})\n.*?\n\1$", "", md_hostile))
    ok("REQ-RPT-051", "### Unscheduled" in md_hostile
       and not any(tok in stripped_md for tok in ("<script", "<img", "<svg", "![", "](", "Forged", "# H1"))
       and not _MD_CONTROL.search(md_hostile),
       "hostile id/title/severity/fields in grilla and remediation_plan stay confined inside Markdown code spans/fences without control characters")

    # 4. CLI parity with XDG user-local dark HTB template (REQ-RPT-057)
    xdg57 = tmp / "xdg057"
    pl57 = xdg57 / "gekko" / "plantillas"
    pl57.mkdir(parents=True)
    (pl57 / "htb-oscuro.json").write_text(json.dumps(single_plan_tpl, ensure_ascii=False), encoding="utf-8")
    led57 = tmp / "led057.jsonl"
    _save(led57, rows[:6])
    draft57 = {"x_flags": "Flag | Host\nuser.txt | 10.0.0.1", "orden": ["remediacion_plazo", "x_flags", "conteo", "hallazgos", "resumen"]}
    draft57_path = tmp / "draft057.json"
    draft57_path.write_text(json.dumps(draft57, ensure_ascii=False), encoding="utf-8")
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg57)}):
        loaded57, errs57 = load_templates()
        expected57 = render_report(rows[:6], "es", "htb-oscuro", draft57, "", loaded57)
    cli57 = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "render", "--ledger", str(led57),
                            "--tipo", "htb-oscuro", "--borrador", str(draft57_path), "--lang", "es"],
                           capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg57)})
    ok("REQ-RPT-049", not errs57 and cli57.returncode == 0 and cli57.stdout == expected57
       and "## 01 Plan de remediación" in cli57.stdout,
       "CLI render --tipo --borrador renders XDG dark HTB template with reordered remediacion_plazo and grilla byte for byte")


def selftest_spec062a(tmp: Path) -> None:
    """Spec 062a T5 (REQ-RPT-099): etiqueta única en load_templates() y el origen Plantilla.local."""
    import copy, subprocess
    from unittest import mock

    builtins, _ = load_templates()
    base_tpl = copy.deepcopy(builtins["tecnico"].datos)

    def tpl(etiqueta: str) -> bytes:
        d = copy.deepcopy(base_tpl)
        d["etiqueta"] = etiqueta
        return json.dumps(d, ensure_ascii=False).encode("utf-8")

    xdg = tmp / "xdg062a"
    pl = xdg / "gekko" / "plantillas"
    pl.mkdir(parents=True)
    (pl / "rep-a.json").write_bytes(tpl("Técnico"))            # the built-in's own label
    (pl / "rep-b.json").write_bytes(tpl("técnico"))            # only the case differs
    (pl / "rep-c.json").write_bytes(tpl("  TÉCNICO "))         # the leading space fails the validator's charset, not the uniqueness
    (pl / "rep-d.json").write_bytes(tpl("Te\u0301cnico"))      # decomposed accent: also a charset rejection
    (pl / "rep-e.json").write_bytes(tpl("\uff34écnico"))       # full-width T (U+FF34): passes the charset and collides only under NFKC
    (pl / "rep-f.json").write_bytes(tpl("TÉCNICO "))           # trailing space: valid charset, collides by casefold + collapsed spaces
    (pl / "misma-a.json").write_bytes(tpl("Misma etiqueta"))
    (pl / "misma-b.json").write_bytes(tpl("misma   ETIQUETA"))
    (pl / "valida.json").write_bytes(tpl("Examen Local"))      # a different label loads normally
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        loaded, errs = load_templates()
        ok("REQ-RPT-099",
           all(any(f"{n}.json" in e and "repite la etiqueta" in e and "tecnico" in e for e in errs) for n in ("rep-a", "rep-b", "rep-e", "rep-f"))
           and any("misma-b.json" in e and "repite la etiqueta" in e and "misma-a" in e for e in errs),
           "a local that repeats an already accepted label is refused with a Spanish notice naming the file, the owner and «repite la etiqueta» "
           "— including «Ｔécnico» (full-width Ｔ, it collides only because NFKC folds it onto «Técnico») and «TÉCNICO » (trailing space)")
        ok("REQ-RPT-099",
           all(any(f"{n}.json" in e and "etiqueta:" in e and "repite" not in e for e in errs) for n in ("rep-c", "rep-d")),
           "«  TÉCNICO » (leading space) and the decomposed-accent form fall on the validator's charset clause (`etiqueta:`), not on the uniqueness")
        ok("REQ-RPT-099", set(loaded) == set(BUILTIN) | {"misma-a", "valida"},
           "two locals with one label: the first by name loads, the other is refused; a different label loads; the six rep-* files never load")
        ok("REQ-RPT-099", all(not p.local for name, p in loaded.items() if name in BUILTIN)
           and loaded["valida"].local and loaded["misma-a"].local
           and loaded["valida"].marca is None and loaded["valida"].logo_cliente is None,
           "Plantilla.local is True only for the templates of the operator's XDG folder; the repo's stay False (marca/logo_cliente untouched)")
        ok("REQ-RPT-099",
           loaded["valida"].sha256 == hashlib.sha256((pl / "valida.json").read_bytes()).hexdigest()
           and loaded["tecnico"].sha256 == hashlib.sha256((TEMPLATES_DIR / "tecnico.json").read_bytes()).hexdigest(),
           "what loads is what is on disk and the built-ins are untouched")
    led = tmp / "led062a.jsonl"
    _save(led, [])
    env = {**os.environ, "XDG_CONFIG_HOME": str(xdg)}
    cli_rep = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "render", "--ledger", str(led), "--tipo", "rep-a", "--lang", "es"], capture_output=True, text=True, env=env)
    cli_ghost = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "render", "--ledger", str(led), "--tipo", "no-existe-062a", "--lang", "es"], capture_output=True, text=True, env=env)
    ok("REQ-RPT-099", cli_rep.returncode != 0 and cli_ghost.returncode != 0
           and "plantilla desconocida o inválida" in cli_rep.stderr and "rep-a" in cli_rep.stderr and "etiqueta" in cli_rep.stderr,
           "render --tipo <refused by etiqueta> fails like a nonexistent tipo: non-zero, naming it, carrying the label notice")


_MD_INV_PUNCT = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_MD_INV_FENCE = re.compile(r"^(`{3,})(.*)$")
_MD_INV_FIG = re.compile(r"\*\*Captura \d+:\*\* original `[^`]*` \u00b7 `[^`]*`")  # the figure line the module itself writes


def _md_inv_fence(s: str):
    m = _MD_INV_FENCE.match(s)
    if not m:
        return None
    info = m.group(2)
    return (len(m.group(1)), info.strip() == "", "`" in info)  # 062b/B1 del Auditor: con backticks en el info no es valla (CommonMark), ni de apertura ni de cierre


def _md_inv_strip(line: str) -> str:
    prev = None
    while prev != line:
        prev = line
        line = re.sub(r"^(?:> |  |[-*] |\d{1,3}\. )", "", line, count=1)
    return line


def _md_inv_lines(md: str) -> list:
    """(number, line) for every line outside a fence, with the parser's own fence rule."""
    out, fence = [], 0
    for no, ln in enumerate(md.split("\n"), 1):
        s = ln.strip()
        fl = _md_inv_fence(s)
        if fl and not fl[2] and (not fence or (fl[0] >= fence and fl[1])):
            fence = 0 if fence else fl[0]
            continue
        if fence or not s:
            continue
        out.append((no, ln))
    return out


def _md_inv_outside_code(md: str) -> str:
    return "\n".join(_md_inv_strip(ln) for _, ln in _md_inv_lines(md))


def _md_inv_unescape(md: str) -> str:
    return re.sub(r"\\(.)", lambda m: m.group(1), md)


def _md_inv1(md: str, allow=()) -> list:  # no unescaped ASCII punctuation beyond what the re-emitter emits at its positions
    bad = []
    for no, ln in _md_inv_lines(md):
        if _MD_INV_FIG.fullmatch(ln.strip()) or any(pat.fullmatch(ln) for pat in allow):
            continue
        body = _md_inv_strip(ln)
        if re.fullmatch(r"[|\- \t]+", body):  # a GFM separator row of the emitted table
            continue
        if body.startswith("|") and body.endswith("|") and "|" in body[1:-1] and " " in body:
            body = body.replace("|", "")  # table pipes are emitted structure
        k = len(body) - len(body.rstrip("\\"))  # an odd trailing run is the hard-break marker the emitter writes
        if k % 2:
            body = body[:-1]
        body = re.sub(r"\*\*[^*\n]+:\*\*", "", body)  # field labels `**Rótulo:**` are emitted structure (the colon is theirs)
        body = re.sub(r"\*\*|\*", "", body)  # emphasis markers the emitter paired in this line
        body = re.sub(r"\\.", lambda m: "", body)  # every escape pair is safe
        body = _CODE_SPAN.sub("", body)  # code spans with CommonMark's equal-run rule (the `[^`]*` model hid B1 for the whole pass)
        left = [c for c in body if c in _MD_INV_PUNCT and not c.isspace()]
        if left:
            bad.append((no, left, ln))
    return bad


def _md_inv2(md: str, allow=()) -> list:  # no autolink trigger in the unescaped text outside code spans and fences
    flat = _md_inv_unescape(_CODE_SPAN.sub("", _md_inv_outside_code(md)))  # equal-run spans (B1 del Auditor)
    return re.findall(r"://|[Ww][Ww][Ww]\.|@", flat)


def _md_inv3(md: str, allow=()) -> list:  # no line that forges a heading outside fences
    return [(no, ln) for no, ln in _md_inv_lines(md)
            if not any(pat.fullmatch(ln) for pat in allow) and _md_inv_strip(ln).lstrip().startswith("#")]


def _md_inv4(md: str, allow=()) -> list:  # table cells count the same under both reader models
    models = {"cmark-gfm": lambda run: run >= 1, "marked": lambda run: run % 2 == 1}
    bad = []
    for ln in md.split("\n"):
        if ln.startswith("|") and not set(ln.strip()) <= {"|", "-", " "}:
            counts = {name: len(_gfm_row_cells(ln, model)) for name, model in models.items()}
            if len(set(counts.values())) != 1:
                bad.append((ln, counts))
    return bad


def _md_inv5(md: str, allow=()) -> list:  # no setext-able line outside fences: a line of only -, =, * or _
    bad = []
    for no, ln in _md_inv_lines(md):
        if any(pat.fullmatch(ln) for pat in allow):
            continue
        body = _md_inv_strip(ln)
        if body and set(body) <= set("-=*_ "):
            bad.append((no, ln))
    return bad


def selftest_spec062b(tmp: Path) -> None:
    """Spec 062b T2 (REQ-RPT-101/102): the closed Markdown tree, the `.md` invariants, citations and cost — none wired to a surface yet."""
    import time
    from findings_pkg import markdown_safe as mds

    sha = lambda c: (c * 32)[:64]

    # ---- the subset and the closed tree (REQ-RPT-101)
    tree = mds.parse("**b** *i* _j_ `x` snake_case SELECT * FROM")
    kinds = [(n[0]) for n in tree[0][1]]
    ok("REQ-RPT-101", tree[0][0] == "p" and "b" in kinds and "i" in kinds and "c" in kinds
           and any(n[0] == "t" and "snake_case SELECT * FROM" in n[1] for n in tree[0][1]),
       "bold, italic, code; snake_case and `SELECT * FROM` stay literal text (flanking)")
    ok("REQ-RPT-101", mds.parse("``no cierra en su línea") == [("p", [("t", "``no cierra en su línea")])]
           and all("\n" not in n[1] for blk in mds.parse("a\nb `x\ny`\n* z") for n in blk[1] if n[0] in ("t", "c")),
       "P1: a backtick that never closes is text; no t/c node carries a newline (paragraph breaks are br nodes)")
    ok("REQ-RPT-101", mds.parse("# no es un encabezado") == [("p", [("t", "# no es un encabezado")])]
           and mds.parse("x\n# y") == [("p", [("t", "x"), ("br",), ("t", "# y")])],
       "a line starting with # is always text (no heading node exists, at block or continuation level)")
    ok("REQ-RPT-101", mds.parse("```code\nx `y`\n```") == [("pre", "x `y`")]
           and mds.parse("- a\n- b")[0] == ("ul", [[("p", [("t", "a")])], [("p", [("t", "b")])]])
           and mds.parse("1. a\n2. b")[0][0] == "ol"
           and mds.parse("- a\n- b\n1. c")[0][0] == "ul" and len(mds.parse("- a\n- b\n1. c")) == 2
           and mds.parse("> q")[0] == ("quote", [("p", [("t", "q")])]),
       "fence, lists (- * and N.) and quotes build their nodes; a type change opens a second list")
    deep = mds.parse(">>> x")
    deep4 = mds.parse(">>>> x")
    def qdepth(b, acc=0):
        if b[0] == "quote":
            return max([qdepth(x, acc + 1) for x in b[1]] or [acc + 1])
        return acc
    inner4 = deep4[0]
    while inner4[0] == "quote":
        inner4 = inner4[1][0]
    ok("REQ-RPT-101", qdepth(deep[0]) == 3 and qdepth(deep4[0]) == 3
           and inner4[0] == "p" and any(n[0] == "t" and "> x" in n[1] for n in inner4[1]),
       "containers nest at most 3 levels; the fourth level is text, not another quote")
    ok("REQ-RPT-101", mds.parse("> ```\nc\n```") == [("quote", [("p", [("t", "```")])]), ("p", [("t", "c")]), ("p", [("t", "```")])]
           and all(b[0] != "table" for b in mds.parse("> | a |\n> | - |\n> | 1 |")[0][1])
           and "fig" not in str(mds.parse("- !" + "[p](captura:" + sha("a") + ")")),
       "P4 (option i): a fence, a table and a figure inside a container are paragraph text, never nodes")
    ok("REQ-RPT-101", mds.parse("-") == [("p", [("t", "-")])] and mds.parse(">") == [("p", [("t", ">")])]
           and mds.parse("- a\n  -") == [("ul", [[("p", [("t", "a"), ("br",), ("t", "  -")])]])],
       "P3: no empty item or quote nodes; bare markers stay paragraph text (an empty nested one too)")

    # ---- tables with the cuadro caps (REQ-RPT-101)
    cols = lambda n: "| " + " | ".join(f"c{i}" for i in range(n)) + " |\n|" + "|".join(" --- " for _ in range(n)) + "|"
    rows8 = "\n".join("| " + " | ".join("v" for _ in range(8)) + " |" for _ in range(100))
    rows101 = "\n".join("| " + " | ".join("v" for _ in range(8)) + " |" for _ in range(101))
    t8 = mds.parse(cols(8) + "\n" + rows8)
    ok("REQ-RPT-101", t8[0][0] == "table" and len(t8[0][1]) == 8 and len(t8[0][2]) == 100
           and mds.parse(cols(9))[0][0] == "pre" and mds.parse(cols(8) + "\n" + rows101)[0][0] == "pre"
           and mds.parse("| a | b |\n| --- | --- |\n| 1 | 2 | 3 |")[0][0] == "pre"
           and mds.parse("| a | b |\n| --- | --- |\n| 1 |")[0][2] == [["1", ""]],
       "tables: 8 columns and 100 rows pass; 9 columns, 101 rows or a row with more cells make the whole table text (pre); short rows pad")

    # ---- citations: the same tree walk (REQ-RPT-102)
    good = "![pie uno](captura:" + sha("ab") + ")"
    bads = [("pie de " + "x" * 121, "captura:" + sha("ab")), ("pie con ]", "captura:" + sha("ab")),
            ("pie", "captura:" + sha("AB")), ("pie", "captura:" + sha("ab")[:-1]), ("pie", "captura:" + "../" + "a" * 61)]
    ok("REQ-RPT-102", mds.citations(good + "\ntexto\n" + good) == [sha("ab"), sha("ab")]
           and mds.citations("![pie](captura:" + sha("cd") + ") en medio") == []
           and mds.citations("```\n![x](captura:" + sha("ee") + ")\n```") == []
           and mds.citations("- " + good) == [] and mds.citations("> " + good) == []
           and mds.citations("| " + good + " |\n| --- |\n| v |") == []
           and all(mds.citations("![" + p + "](" + c + ")") == [] for p, c in bads),
       "a citation is a top-level lone line with the exact form; inside a paragraph, fence, list, quote or cell, a 121-char or bracketed pie, uppercase or short hex and a non-hex target give no citation")
    ok("REQ-RPT-102", not any(n[0] == "fig" for n in mds.parse(good, capturas=False)[0][1]) and mds.parse(good, False) == [("p", [("t", good)])],
       "capturas=False never takes a figure — the ledger fields use it (REQ-RPT-062 untouched)")

    # ---- the `.md`: five invariants over the hostile corpus (plan §3.2)
    inv1, inv2, inv3, inv4, inv5 = _md_inv1, _md_inv2, _md_inv3, _md_inv4, _md_inv5  # the checkers are at module level: they also audit the whole `render_report` `.md` (REQ-RPT-051)

    hostile_lines = ["<script>alert(1)</script>", "<img onerror=x>", "[x](javascript:alert(1))",
                     "<https://x.example>", "![x](https://x.example)", "![x](captura:../x)",
                     "# Sección forjada", "[^1]", "&amp; &#65;", "a\u202eb\u200bc\x1b[2Je\U000e0041f\u2028",
                     "https://x.example", "www.x.example", "a@b.example", "a+@b.example", "a.@b", "a-@b", "WWW.x.example",
                     "htt" "ps://mitad-y-mitad.example", "<b>negrita cruda</b>", "a\\", "x\\", "|", "\\",
                     "a`@`<script>alert(1)</script>", "[clic](https://evil.example/x)", "![x](https://evil.example/t.png)",
                     "`a`b` y https://x.example", "`` a`` `x` y https://evil.example"]  # B1 del Auditor: span pegado que funde rachas (uno con backticks incrustados junto a texto disparado), enlace e imagen externos
    corpus = "\n\n".join([
        "\n".join(hostile_lines),
        "**" + hostile_lines[10] + "** y _" + hostile_lines[11] + "_",
        "- " + hostile_lines[10] + "\n- " + hostile_lines[12],
        "| " + hostile_lines[10] + " | " + hostile_lines[11] + " |\n| --- | --- |\n| a | b |",
        "```\nfence con " + hostile_lines[0] + "\n```",
        "```\nESC:\x1b[2j \u202e \u200b OSC52:\x07fin\n```",  # B2 del Auditor: la valla no puede devolver control ni invisibles crudos
        "a`@`<script>alert(1)</script>",
        "> " + "\n> ".join([hostile_lines[0], "https://x.example en cita"]),
        "https://x.example\n# H siguiente\n- x siguiente\n> x cita",  # URL seguida de `# H`, `- x` y `> x` en la línea siguiente
        good + "\n" + "\n".join(hostile_lines[:6]),
    ])
    md = mds.to_md(mds.parse(corpus, True), "es")
    ok("REQ-RPT-101", inv1(md) == [], f"invariante 1: sin puntuación ASCII sin escapar fuera de spans y vallas ({md.count(chr(10)) + 1} líneas)")
    ok("REQ-RPT-101", inv2(md) == [], "invariante 2: ningún disparador de autoenlace fuera de un span de código, sobre el `.md` desescapado")
    ok("REQ-RPT-101", inv3(md) == [] and "# Sección forjada" in md.replace("\\#", "#"), "invariante 3: ninguna línea forja un encabezado (la del corpus queda escapada como texto)")
    ok("REQ-RPT-101", inv4(md) == [], "invariante 4: cada línea de tabla da las mismas celdas con los dos modelos de `_gfm_row_cells`")
    ok("REQ-RPT-101", inv5(md) == [], "invariante 5: fuera de vallas, ninguna línea qued sólo por -, =, * o _ (no hay setext)")
    ok("REQ-RPT-101", not re.search(r"[\x00-\x08\x0b-\x1f\x7f\u200b\u202e\u2066\ufeff\U000e0000-\U000e007f]", md),
       "B2 del Auditor: el `.md` del corpus no devuelve ni ESC (incluido OSC 52 con BEL), ni bidi, ni invisibles crudos — tampoco dentro de la valla")
    # test del test (nota 3 del Auditor): cada invariante tiene su `.md` malo a mano
    ok("REQ-RPT-101", inv1("> a\nb <b>sin prefijo</b>") and inv2("texto https://x.example aquí")
           and inv3("# H suelta") and inv4("| a \\\\| b | c |") and inv5("---"),
       "test del test: cada comprobador marca su `.md` malo — línea sin prefijo, URL suelta, `#` suelta, celda ambigua entre lectores y línea setext")

    # ---- B5 del Auditor: marcadores sangrados al nivel superior no buclean (O4 recorta, pero las ramas deben mirar la misma línea)
    import signal
    def parse_capped(texto: str, cap: float):
        def bang(signum, frame):
            raise TimeoutError
        old_handler = signal.signal(signal.SIGALRM, bang)
        signal.setitimer(signal.ITIMER_REAL, cap)
        try:
            return mds.parse(texto, False)
        except TimeoutError:
            return None
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
    b5 = ["    > x", "    - a", "    1. a", "\t> x", "    >", "> a\n    > y"]
    arbol5 = [parse_capped(t, 1.0) for t in b5]
    ok("REQ-RPT-101", all(a is not None for a in arbol5)
           and [b[0][0] if b else "" for b in arbol5] == ["quote", "ul", "ol", "quote", "p", "quote"],
       "B5: cita y lista sangradas con 4 espacios o tabulador al nivel superior parsean en tiempo acotado y caen en la misma rama que sin sangría (el repro de 7 bytes y cinco más; con 3 espacios tampoco buclea)")
    ok("REQ-RPT-101", mds.to_md(arbol5[0], "es") == "> x" and mds.to_md(arbol5[4], "es") == "\\>"
           and mds.to_md(arbol5[1], "es") == mds.to_md(mds.parse("- a"), "es") and mds.to_md(arbol5[2], "es") == mds.to_md(mds.parse("1. a"), "es"),
       "B5: lo reemitido del sangrado es idéntico a lo de la misma línea sin sangría — la cita suelta `    >` sale escapada como texto")
    ok("REQ-RPT-101", parse_capped("   > x", 1.0) is not None and parse_capped("- a\n\n    - b", 1.0) is not None,
       "B5: con 3 espacios (ya a salvo) y una lista con ítem sangrado tras línea en blanco, tampoco hay bucle")

    # ---- ledger cut and cost (REQ-RPT-101, AC10)
    ok("REQ-RPT-101", mds.ledger_markdown("ñ" * (mds.MD_LEDGER_MAX // 2)) and not mds.ledger_markdown("ñ" * (mds.MD_LEDGER_MAX // 2 + 1))
           and mds.ledger_markdown("x" * mds.MD_LEDGER_MAX) and not mds.ledger_markdown("x" * (mds.MD_LEDGER_MAX + 1)),
       f"ledger_markdown corta en MD_LEDGER_MAX={mds.MD_LEDGER_MAX} bytes UTF-8 exactos (A6), no en caracteres")
    patho4k = ("*`[>|_" * 700)[:4096] + "\n" + ("| a | b | c | d | e | f | g | h |\n| - | - | - | - | - | - | - | - |\n" + "| x |\n" * 200)[:4096]
    patho16k = (patho4k * 5)[:mds.MD_LEDGER_MAX]
    for label, field in (("borrador 4096 B", patho4k), (f"summary {mds.MD_LEDGER_MAX} B", patho16k), ("separador 16 KB", "|\n" + " " * 16380 + "x"),  # B3 del Auditor: `|` + espacios no puede retroceder en cuadrático
                         ("sangrado 2 000 líneas", "\n".join(["    > x", "    - a", "    1. a"] * 666))):  # B5 del Auditor: marcadores sangrados en masa, con tope de tiempo
        started = time.monotonic()
        arbol_c = parse_capped(field, 2.0)
        out = mds.to_md(arbol_c, "es") if arbol_c is not None else ""
        spent = time.monotonic() - started
        ok("REQ-RPT-101", arbol_c is not None and spent < load_scaled(0.05) and len(out.encode("utf-8")) <= 64 * len(field.encode("utf-8")) + 4096,
           f"coste {label}: {spent * 1000:.1f} ms escalados y salida {len(out.encode('utf-8'))} B dentro de 64×entrada+4096")

    # ---- T3: la raiz `markdown`, su opt-in estricto, y `tamanos` sin `capturas` (REQ-RPT-055)
    import copy
    base_tpl = copy.deepcopy(load_templates()[0]["tecnico"].datos)
    md_ok_tpl = copy.deepcopy(base_tpl)
    md_ok_tpl["markdown"] = True
    parsed_md = validate_template("md-ok", json.dumps(md_ok_tpl, ensure_ascii=False).encode("utf-8"))
    ok("REQ-RPT-055", isinstance(parsed_md, dict) and parsed_md.get("markdown") is True and uses_markdown(parsed_md)
           and not uses_markdown(base_tpl) and not uses_markdown(load_templates()[0]["tecnico"]),
       "la raiz `markdown: true` se acepta y `uses_markdown` la lee; sin la clave (plantillas built-in) es falsa")
    for value in (False, 1, "true", None, [], {}):
        err = _refusal(lambda v=value: validate_template("md-malo", json.dumps({**base_tpl, "markdown": v}, ensure_ascii=False).encode("utf-8")))
        ok("REQ-RPT-055", err.kind == "invalid_template" and "markdown" in str(err),
           f"un `markdown` raiz que no es el literal {value!r} se rechaza nombrando `markdown`")
    no_caps = copy.deepcopy(md_ok_tpl)
    for seccion in no_caps["secciones"]:
        if "hallazgos" in seccion and "capturas" in seccion["hallazgos"].get("campos", ()):
            seccion["hallazgos"]["campos"] = [c for c in seccion["hallazgos"]["campos"] if c != "capturas"]
    mdtpl = branding.Plantilla("mdtpl", "0" * 64, no_caps)
    ok("REQ-RPT-055", not lists_captures(mdtpl)
           and validate_draft("mdtpl", json.dumps({"tamanos": {"0" * 64: "mediana"}}).encode(), {"mdtpl": mdtpl}).get("tamanos")
           and _refusal(lambda: validate_draft("mdtpl", json.dumps({"tamanos": {"0" * 64: "enorme"}}).encode(), {"mdtpl": mdtpl})).kind == "invalid_draft",
       "`tamanos` es valido en una plantilla con `markdown` que no lista `capturas` (y su contenido sigue validándose igual)")

    # ---- T4: `render_report` con `markdown` (REQ-RPT-101 los 11 literales y el borde A6; REQ-RPT-051 el `.md` completo)
    import copy
    base_datos = copy.deepcopy(load_templates()[0]["tecnico"].datos)
    for lg in ("es", "en"):
        vals = list(LABELS[lg].values())
        ok("REQ-RPT-101", all(vals.count(LABELS[lg][k]) == 1 for k in ("summary", "impact", "remediation")),
           f"P6 {lg}: los rótulos de `summary`, `impact` y `remediation` aparecen una sola vez en LABELS[{lg}] (el intérprete los distingue por el rótulo)")
    md_datos = copy.deepcopy(base_datos)
    md_datos["markdown"] = True
    md_datos["borrador"] = [*md_datos["borrador"], "x_tabla"]
    for _sec in md_datos["secciones"]:  # lleva `references` en la ficha para cubrir los 11 campos
        if "hallazgos" in _sec and "campos" in _sec["hallazgos"] and "references" not in _sec["hallazgos"]["campos"]:
            _sec["hallazgos"]["campos"] = [*_sec["hallazgos"]["campos"], "references"]
    md_datos["secciones"] = [*md_datos["secciones"], {"titulo": {"es": "Tabla", "en": "Table"}, "cuadro": "x_tabla"}]
    tpl_md = branding.Plantilla("md", "0" * 64, md_datos)
    ok("REQ-RPT-101", validate_template("md", json.dumps(md_datos, ensure_ascii=False).encode("utf-8")) is not None, "los `x_*` de cuadro conviven con la raiz `markdown`")
    lit_row = {"id": "F-0001", "title": "**Título**", "severity": "high", "status": "confirmed", "target": "**objetivo**",
               "corroboration": "**corro**", "cvss_justification": "**juste**",
               "references": ["**ref**"], "repro": ["**paso**"],
               "summary": "**s** <b>h</b> [x](javascript:alert(1)) www.x.example a@b.example", "impact": "**i** https://x.example", "remediation": "**r**",
               "evidence": {"command": "**comando**", "artifact": "**artefacto**", "quote": "q", "output": "**salida**"}}
    rem_row = {"id": "F-0002", "title": "t2", "severity": "low", "status": "remediated", "target": "t",
               "corroboration": "c", "retest": "**retest**", "evidence": {"command": "c", "artifact": "a", "quote": "q", "output": "o"}}
    prose = "# Sección forjada\n**prosa-md** <script>alert(1)</script> https://evil.example\nhttps://x.example\n- **x siguiente**\n> **y cita**"
    draft4 = {"resumen": prose, "x_tabla": "**h1** | **h2**\n**celda** | v"}
    out4 = render_report([lit_row, rem_row], "es", "md", draft4, "ws", {"md": tpl_md})
    literales = ["`**Título**`", "`**objetivo**`", "`**corro**`", "`**juste**`", "`**ref**`", "  1. `**paso**`",
                 "`**comando**`", "`**artefacto**`", "`**retest**`", "`**h1**`", "`**celda**`", "- **Evidencia:**\n\n```\n**salida**\n```"]
    ok("REQ-RPT-101", all(x in out4 for x in literales),
       "con `markdown`, los campos restantes (command, output, artifact, repro, corroboration, retest, cvss_justification, references, title y target) y el `cuadro` salen literales en el `.md`")
    ok("REQ-RPT-101", "`**bloqueador**`" in render_md([{**lit_row, "status": "blocked", "blocker": "**bloqueador**"}], "es", True),
       "`blocker` sólo aparece en la salida del ledger (`render_md`), donde no hay plantilla ni `markdown`: también sale literal")
    ok("REQ-RPT-101", "`**s**" not in out4 and "- **Resumen:**\n\n**s**" in out4 and "- **Impacto:**\n\n**i**" in out4 and "- **Remediación:**\n\n**r**\n" in out4
           and "**prosa\\-md**" in out4 and "<script>" not in re.sub(r"`[^`\n]*`", "", _md_inv_outside_code(out4)) and "\\# Sección forjada" in out4,
       "los tres interpretados salen como Markdown del reemisor (no envueltos en código), la prosa también, y el `<script>` y el `#` de la prosa quedan escapados o dentro de un span (nunca literales fuera de uno)")
    exact = "a" * (mds.MD_LEDGER_MAX - 6) + " **b**"
    over = exact + "z"
    out_a6 = render_report([{**lit_row, "summary": exact, "impact": None, "remediation": None},
                            {**lit_row, "id": "F-0003", "summary": over, "impact": None, "remediation": None}], "es", "md", None, "ws", {"md": tpl_md})
    ok("REQ-RPT-101", out_a6.count("- **Resumen:**") == 2 and "\n\n" + exact + "\n" in out_a6 and "`" + over + "`" in out_a6
           and not "\n\n" + over + "\n" in out_a6 and not "`" + exact + "`" in out_a6,
       "borde exacto en `.md` (A6): un `summary` de MD_LEDGER_MAX B se interpreta y uno de +1 B sale entero literal")
    heading = re.compile(r"^#{1,4} \S.*$")
    rem_hdr = tuple(re.compile(rf"^\*\*{DOC[lg]['remediated']} \(\d+\)\*\*$") for lg in ("es", "en"))
    allow = (heading, *rem_hdr)
    ok("REQ-RPT-051", not any(f(out4, allow=allow) for f in (_md_inv1, _md_inv2, _md_inv3, _md_inv4, _md_inv5))
           and all(re.fullmatch(r"#{1,4} \S.*", ln) for ln in out4.split("\n") if ln.startswith("#")),
       "enmienda REQ-RPT-051: el `.md` COMPLETO de `render_report` con corpus hostil en prosa y en los tres campos cumple las invariantes 1-5, y las únicas líneas que empiezan por `#` son los encabezados del propio reporte")
    out_off = render_report([lit_row, rem_row], "es", "tecnico", draft4, "ws")
    ok("REQ-RPT-051", "`**s** <b>h</b> [x](javascript:alert(1)) www.x.example a@b.example`" in out_off and "````" not in out_off and "\n" + "```" + "\n# Sección forjada" in out_off,
       "sin `markdown` la salida es la de hoy: los tres campos y la prosa van literales como siempre (cero-diff)")
    corta_datos = copy.deepcopy(md_datos)
    for _sec in corta_datos["secciones"]:
        if "hallazgos" in _sec:
            _sec["hallazgos"]["ficha"] = "corta"
    out_corta = render_report([lit_row], "es", "corta", None, "ws", {"corta": branding.Plantilla("corta", "0" * 64, corta_datos)})
    ok("REQ-RPT-101", "- **Impacto:**\n\n**i**" in out_corta and "`**i**" not in out_corta and "- **Resumen:**\n\n**s**" in out_corta and "- **Remediación:**\n\n**r**\n" in out_corta,
       "la `ficha` corta con `markdown`: `short_html`/`_md_short` interpreta los tres campos que muestra y nada más")

    # ---- T5: capturas citadas en la prosa (REQ-RPT-102)
    import subprocess
    ws5 = tmp / "engagements" / "citaw"
    ws5.mkdir(parents=True)
    led5 = ws5 / "findings.jsonl"
    _save(led5, [{"id": "F-0001", "title": "t", "severity": "high", "status": "confirmed", "corroboration": "c", "target": "x",
                  "evidence": {"command": "c", "artifact": "a", "quote": "q", "output": "o"}}])
    img1, img2 = prepare_images([selftest_png(120, 90), selftest_png(130, 100)])
    gallery_upload(led5, [img1, img2])
    sha1, sha2, rows5 = img1.sha256, img2.sha256, _load(led5)
    cita1 = f"![un pie](captura:{sha1})"
    figs5, total5 = report_figures(ws5, rows5, tpl_md, {"resumen": f"**intro**\n\n{cita1}\n\nfin"})
    ok("REQ-RPT-102", list(figs5.get("prosa", {})) == [sha1] and figs5["prosa"][sha1].sha256 == sha1
           and figs5["prosa"][sha1].copia == hashlib.sha256(figs5["prosa"][sha1].data).hexdigest() and total5 == len(figs5["prosa"][sha1].data),
       "`report_figures` con plantilla `markdown` lee la cita de la prosa y la pone bajo la clave `\"prosa\"` como {sha: Figure} (B4: el pie lo aporta el nodo de cada cita), con los hashes que da el propio árbol")
    figs7, total7 = report_figures(ws5, rows5, tpl_md, {"resumen": f"{cita1}\n\n![otro](captura:{sha1})"})
    ok("REQ-RPT-102", list(figs7["prosa"]) == [sha1] and total7 == 2 * len(figs7["prosa"][sha1].data),
       "la misma cita dos veces cuenta dos veces en bytes pero la copia se lee una sola vez ({sha: Figure}, B4)")
    figs_b4, total_b4 = report_figures(ws5, rows5, tpl_md, {"resumen": f"![PIE-A](captura:{sha1})", "alcance": f"![PIE-B](captura:{sha1})"})
    out_b4 = render_report(rows5, "es", "md", {"resumen": f"![PIE-A](captura:{sha1})", "alcance": f"![PIE-B](captura:{sha1})"}, "citaw", {"md": tpl_md}, figs_b4)
    ok("REQ-RPT-102", list(figs_b4["prosa"]) == [sha1] and total_b4 == 2 * len(figs_b4["prosa"][sha1].data)
           and "· `PIE-A`" in out_b4 and "· `PIE-B`" in out_b4 and out_b4.count("- **Captura 1:**") == 2,
       "B4: la misma captura citada en dos secciones con pies distintos se dibuja dos veces, cada una con su pie, y la copia se lee una sola vez")
    boom = lambda *a, **k: (_ for _ in ()).throw(AssertionError("se leyó la galería"))
    with mock.patch("findings_pkg.report.read_gallery", boom):
        r_plain = report_figures(ws5, rows5, load_templates()[0]["tecnico"], {"resumen": cita1})
        r_none = report_figures(ws5, rows5, tpl_md, {"resumen": "sin citas"})
    out_plain5 = render_report(rows5, "es", "tecnico", {"resumen": f"**intro**\n\n{cita1}\n\nfin"}, "citaw")
    ok("REQ-RPT-102", r_plain == ({}, 0) and r_none == ({}, 0)
           and f"![un pie](captura:{sha1})" in out_plain5 and "- **Captura 1:**" not in out_plain5 and "**intro**" in out_plain5,
       "una plantilla sin `markdown` con la cita en su prosa, y una con `markdown` sin citas ni capturas en las filas, no leen la galería; el `.md` de `tecnico` es el de T1: prosa literal en su valla, sin línea de ficha")
    ausente = _refusal(lambda: report_figures(ws5, rows5, tpl_md, {"resumen": f"![x](captura:{'0' * 64})"}))
    (ws5 / "evidencia" / f"{sha2}.png").write_bytes(b"alterado")
    alterada = _refusal(lambda: report_figures(ws5, rows5, tpl_md, {"resumen": f"![x](captura:{sha2})"}))
    ws6 = tmp / "citaw-otro"
    ws6.mkdir()
    led6 = ws6 / "findings.jsonl"
    _save(led6, [])
    gallery_upload(led6, [img2])
    ajena = _refusal(lambda: report_figures(ws6, [], tpl_md, {"resumen": cita1}))
    ok("REQ-RPT-102", ausente.kind == "gallery_state" and "0" * 64 in str(ausente) and alterada.kind == "gallery_state" and sha2 in str(alterada)
           and ajena.kind == "gallery_state" and sha1 in str(ajena),
       "la cita de un sha ausente, alterado o de otro workspace da `gallery_state` y nombra el sha, nunca una omisión")
    cita_row = {**rows5[0], "summary": f"mira ![p](captura:{sha1})", "impact": f"![p](captura:{sha1})", "remediation": f"![p](captura:{sha1})"}
    with mock.patch("findings_pkg.report.read_gallery", boom):
        figs8, total8 = report_figures(ws5, [cita_row], tpl_md, {})
        figs9, total9 = report_figures(ws5, [cita_row], load_templates()[0]["tecnico"], {})
    out_c = render_report([cita_row], "es", "md", None, "citaw", {"md": tpl_md}, figs8)
    ok("REQ-RPT-102", figs8 == {} and total8 == 0 and figs9 == {} and total9 == 0
           and "mira \\!\\[p\\]\\(captura\\:" in out_c and "- **Captura 1:**" not in out_c,
       "AC6: la cita en `summary`, `impact` o `remediation` sale como texto y no lee la galería, con `capturas` en la plantilla y sin ella")
    plantillas_dir = Path(os.environ["XDG_CONFIG_HOME"]) / "gekko" / "plantillas"
    plantillas_dir.mkdir(parents=True, exist_ok=True)
    md_cli_datos = {**md_datos, "etiqueta": "MD CLI"}  # la etiqueta debe ser única con las integradas (REQ-RPT-099)
    (plantillas_dir / "md5.json").write_text(json.dumps(md_cli_datos, ensure_ascii=False), encoding="utf-8")
    draft5 = {"resumen": f"**intro**\n\n{cita1}\n\nfin", "alcance": "*x*"}
    draft5_file = tmp / "draft5.json"
    draft5_file.write_bytes(json.dumps(draft5, ensure_ascii=False).encode())
    cli5 = subprocess.run([sys.executable, os.path.abspath(__file__), "render", "--ledger", str(led5), "--tipo", "md5",
                           "--borrador", str(draft5_file)], capture_output=True, text=True)
    figs_d, _ = report_figures(ws5, rows5, load_templates()[0]["md5"], draft5)
    ok("REQ-RPT-102", cli5.returncode == 0 and cli5.stdout == render_report(rows5, "en", "md5", draft5, "citaw", load_templates()[0], figs_d)
           and f"- **Screenshot 1:** original `{sha1}`" in cli5.stdout,
       "`findings.py render --tipo` con la plantilla `markdown` baja por el mismo camino: su `.md` es idéntico al de `render_report`, cita incluida")


def selftest_spec063a(tmp: Path) -> None:
    """Spec 063a (REQ-RPT-106, REQ-RPT-105): vocabulario nuevo de plantilla y copia fijada por workspace."""
    import copy as _copy
    import math as _math
    from unittest import mock as _mock
    base63 = _copy.deepcopy(load_templates()[0]["tecnico"].datos)
    _QUITAR = object()

    def val63(d: dict):
        return validate_template("prueba", json.dumps(d, ensure_ascii=False).encode("utf-8"))

    def mal63(d: dict) -> Refusal:
        return _refusal(lambda: val63(d))

    def con_colores(d: dict, **valores) -> dict:
        d = _copy.deepcopy(d)
        d["acento"] = ACCENT_PROPIO
        d["colores"] = {"lineas": "#1f6aa0", "numeros": "#767676", "franja": "#e4f3fd"}
        for clave, valor in valores.items():
            if valor is _QUITAR:
                d["colores"].pop(clave, None)
            else:
                d["colores"][clave] = valor
        return d

    # ---- T2: el vocabulario nuevo en validate_template (REQ-RPT-106, AC2)
    ok_tpl = _copy.deepcopy(base63)
    ok_tpl["acento"] = ACCENT_PROPIO
    ok_tpl["colores"] = {"lineas": "#1f6aa0", "numeros": "#767676", "franja": "#e4f3fd"}
    ok_tpl["encabezado"] = ["titulo", "cliente"]
    ok_tpl["pie"] = ["clasificacion", "pagina"]
    ok_tpl["secciones"][0]["pagina_nueva"] = True
    ok("REQ-RPT-106", val63(ok_tpl) is not None,
       "una plantilla con todas las claves nuevas válidas carga: acento propio, colores, encabezado/pie y pagina_nueva")

    hex_malos = ["#FFFFFF", "#ffffff\n", "＃１２３４５６", "#１２３４５６", "#FFF", "#ffffff00", "red", "#fff;}body{x:y}", "url(x)", 5, None]
    for valor in hex_malos:
        error = mal63(con_colores(base63, lineas=valor))
        ok("REQ-RPT-106", error.kind == "invalid_template" and "colores.lineas" in str(error),
           f"el valor {valor!r} en colores.lineas se rechaza nombrando la clave (hex ASCII de forma completa, fullmatch)")

    error = mal63({**_copy.deepcopy(base63), "acento": ACCENT_PROPIO})
    ok("REQ-RPT-106", "colores" in str(error) and error.kind == "invalid_template",
       "acento propio sin colores se rechaza nombrando colores")
    error = mal63(con_colores(base63) | {"acento": "lima"})
    ok("REQ-RPT-106", "colores" in str(error), "colores con un acento de la paleta (lima) se rechaza nombrando colores")
    error = mal63(con_colores(base63, extra="#1f6aa0"))
    ok("REQ-RPT-106", "colores.extra" in str(error), "colores con una clave de más se rechaza nombrándola")
    error = mal63(con_colores(base63, franja=_QUITAR))
    ok("REQ-RPT-106", "colores.franja" in str(error) and "falta" in str(error), "colores con una clave de menos se rechaza nombrándola")
    error = mal63(con_colores(base63) | {"tema": "oscuro"})
    ok("REQ-RPT-106", "acento" in str(error), "colores con tema oscuro cae en la regla de hoy y el error nombra acento")

    validos = {"lineas": "#919191", "numeros": "#767676", "franja": "#8a8a8a"}
    for clave, malo, minimo in (("lineas", "#989898", 3.0), ("numeros", "#777777", 4.5), ("franja", "#848484", 4.5)):
        r = contrast_ratio("#16201c", malo) if clave == "franja" else contrast_ratio(malo, "#ffffff")
        error = mal63(con_colores(base63, **{clave: malo}))
        esperado = f"contraste {_math.floor(r * 10) / 10:.1f}".replace(".", ",")
        ok("REQ-RPT-106", r < minimo and f"colores.{clave}" in str(error) and esperado in str(error) and ":1" in str(error),
           f"un color justo bajo el umbral en «{clave}» ({malo}, {r:.3f}) se rechaza: el mensaje trae {esperado} con coma, truncado a un decimal (un 4,49 nunca se lee «4,5»)")
        r_ok = contrast_ratio("#16201c", validos[clave]) if clave == "franja" else contrast_ratio(validos[clave], "#ffffff")
        ok("REQ-RPT-106", r_ok >= minimo and val63(con_colores(base63, **{clave: validos[clave]})) is not None,
           f"un color justo sobre el umbral en «{clave}» ({validos[clave]}, {r_ok:.3f}) se acepta")

    for pos_mala in (["nope", "vacio"], ["vacio"], ["vacio", "vacio", "vacio"], ["pagina", 5]):
        error = mal63({**_copy.deepcopy(base63), "encabezado": pos_mala})
        ok("REQ-RPT-106", "encabezado" in str(error), f"encabezado {pos_mala!r} se rechaza nombrando encabezado (dos valores de la lista cerrada)")
    error = mal63({**_copy.deepcopy(base63), "encabezado": ["pagina", "vacio"], "pie": ["pagina", "vacio"]})
    ok("REQ-RPT-106", "encabezado" in str(error), "\"pagina\" en dos posiciones dadas se rechaza nombrando encabezado")
    ok("REQ-RPT-106", val63({**_copy.deepcopy(base63), "encabezado": ["vacio", "pagina"], "pie": ["clasificacion", "vacio"]}) is not None,
       "\"pagina\" una sola vez entre las cuatro, con el pie explícito sin pagina, se acepta")
    error = mal63({**_copy.deepcopy(base63), "encabezado": ["pagina", "vacio"]})
    ok("REQ-RPT-106", "encabezado" in str(error),
       "CA9: encabezado [pagina, vacio] sin clave pie se rechaza nombrando encabezado, porque el pie por defecto ya lleva el número")
    ok("REQ-RPT-106", val63({**_copy.deepcopy(base63), "encabezado": ["pagina", "vacio"], "pie": ["clasificacion", "vacio"]}) is not None,
       "CA9: el mismo encabezado con un pie explícito sin pagina se acepta")

    for valor in (False, 1, "true", None):
        d = _copy.deepcopy(base63)
        d["secciones"][0]["pagina_nueva"] = valor
        ok("REQ-RPT-106", "pagina_nueva" in str(mal63(d)), f"pagina_nueva={valor!r} se rechaza (sólo el valor true)")
    ok("REQ-RPT-106", val63({**_copy.deepcopy(base63), "secciones": [{**base63["secciones"][0], "pagina_nueva": True}, *base63["secciones"][1:]]}) is not None,
       "pagina_nueva true se acepta y no cuenta como modo de sección (la sección ya tenía el suyo)")

    xdg63 = tmp / "xdg063a"
    pl63 = xdg63 / "gekko" / "plantillas"
    pl63.mkdir(parents=True)
    (pl63 / "mala63.json").write_bytes(json.dumps(con_colores(base63, lineas="#FFF"), ensure_ascii=False).encode("utf-8"))
    d_buena = _copy.deepcopy(ok_tpl)
    d_buena["etiqueta"] = "Propia Local"
    (pl63 / "buena63.json").write_bytes(json.dumps(d_buena, ensure_ascii=False).encode("utf-8"))
    with _mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg63)}):
        cargadas, avisos = load_templates()
        ok("REQ-RPT-055", any("mala63.json" in a and "colores.lineas" in a for a in avisos)
               and "buena63" in cargadas and cargadas["buena63"].datos.get("colores") == d_buena["colores"]
               and cargadas["buena63"].datos.get("encabezado") == ["titulo", "cliente"]
               and cargadas["buena63"].datos.get("pie") == ["clasificacion", "pagina"]
               and cargadas["buena63"].local,
           "el vocabulario nuevo en la carga: una local inválida (colores con «#FFF») avisa nombrando su archivo y colores.lineas, y la buena con todas las claves nuevas carga con sus claves")

    ok("REQ-RPT-052", abs(contrast_ratio("#000000", "#ffffff") - 21) < 1e-9
           and contrast_ratio("#767676", "#ffffff") >= 4.5 and contrast_ratio("#777777", "#ffffff") < 4.5,
       "contrast_ratio — la misma matemática que estaba local en el selftest web — da 21 con negro/blanco y el límite 4,5 cae entre #767676 y #777777")

    # ---- T3: almacén de copias fijadas (REQ-RPT-105, parte L de AC7)
    import stat as _stat
    import threading as _threading
    root63 = tmp / "xdg63"
    fotos63 = lambda: load_templates()[0]
    tec63, eje63 = fotos63()["tecnico"], fotos63()["ejecutivo"]
    hostiles63 = ["../x", "a/b", "0" * 63, "F" * 64, "0" * 64 + "\n", "0" * 64 + "\x00", 5, ["0" * 64]]
    for ref in hostiles63:
        datos63 = json.dumps({"resumen": "hola", PIN_KEY: ref}).encode("utf-8")
        r63 = _refusal(lambda: draft_template("tecnico", datos63, fotos63(), root63))
        e63 = _refusal(lambda: validate_draft("tecnico", datos63, fotos63()))
        ok("REQ-RPT-105", r63.kind == "invalid_draft", f"referencia hostil {ref!r}: draft_template da invalid_draft antes de abrir nada")
        ok("REQ-RPT-048", e63.kind == "invalid_draft", f"referencia hostil {ref!r}: validate_draft rechaza la misma forma")
    ok("REQ-RPT-105", not (root63 / "gekko" / "plantillas-fijadas").exists(),
       "tras las ocho referencias hostiles no existe xdg63/gekko/plantillas-fijadas")
    duplicada63 = ('{"resumen": "h", "' + PIN_KEY + '": "../x", "' + PIN_KEY + '": "' + "0" * 64 + '"}').encode("utf-8")
    ok("REQ-RPT-105", _refusal(lambda: draft_template("tecnico", duplicada63, fotos63(), root63)).kind == "pinned_missing"
           and validate_draft("tecnico", duplicada63, fotos63()) is not None,
       "la clave repetida (primera mala, segunda buena): las dos funciones usan la segunda, como json.loads")
    profunda63 = b"[" * 100000
    par63 = draft_template("tecnico", profunda63, fotos63(), root63)
    ok("REQ-RPT-105", par63 == (fotos63()["tecnico"], {}) and _refusal(lambda: validate_draft("tecnico", profunda63, fotos63())).kind == "invalid_draft",
       "100 000 corchetes: draft_template devuelve (biblioteca, {}) sin excepción, y validate_draft da invalid_draft")
    mixto63 = json.dumps({"resumen": "texto", PIN_KEY: "../x"}).encode("utf-8")
    ok("REQ-RPT-105", draft_object(mixto63) == {"resumen": "texto", PIN_KEY: "../x"}
           and _refusal(lambda: draft_template("tecnico", mixto63, fotos63(), root63)).kind == "invalid_draft",
       "CA1: draft_object devuelve el objeto entero aunque draft_template lance invalid_draft con esos mismos bytes")
    ok("REQ-RPT-105", draft_object(b"\xff") == {} and draft_object(b"[1]") == {} and draft_object(b'{"resumen": "x"') == {},
       "draft_object devuelve {} con bytes no UTF-8, con un no-objeto y con JSON cortado")
    pin_template(tec63, root63)
    arch63 = pinned_path("tecnico", tec63.sha256, root63)
    ok("REQ-RPT-105", arch63.read_bytes() == tec63.crudo
           and _stat.S_IMODE(arch63.stat().st_mode) == 0o600
           and _stat.S_IMODE((root63 / "gekko" / "plantillas-fijadas").stat().st_mode) == 0o700,
       "pin_template(tecnico) crea tecnico-<sha>.json con los bytes de crudo, en modo 0600 y carpeta 0700")
    copia63 = read_pinned(tec63, tec63.sha256, root63)
    ok("REQ-RPT-105", copia63.datos == tec63.datos and copia63.local == tec63.local
           and copia63.sha256 == tec63.sha256 and copia63.crudo == tec63.crudo,
       "read_pinned devuelve los mismos datos, la etiqueta de la biblioteca y el mismo local")
    antes63 = arch63.stat()
    pin_template(tec63, root63)
    despues63 = arch63.stat()
    ok("REQ-RPT-105", (antes63.st_ino, antes63.st_mtime_ns) == (despues63.st_ino, despues63.st_mtime_ns),
       "fijar dos veces deja el mismo inodo y el mismo st_mtime_ns (no se reescribe nunca)")
    fallos63 = []
    def fijar_eje():
        try:
            pin_template(eje63, root63)
        except BaseException as error:
            fallos63.append(error)
    hebras63 = [_threading.Thread(target=fijar_eje) for _ in range(2)]
    for hebra in hebras63:
        hebra.start()
    for hebra in hebras63:
        hebra.join()
    sobrantes63 = [n for n in os.listdir(root63 / "gekko" / "plantillas-fijadas") if n.endswith(".tmp")]
    ok("REQ-RPT-105", not fallos63 and pinned_path("ejecutivo", eje63.sha256, root63).exists() and not sobrantes63,
       "dos hebras fijando la misma plantilla a la vez: un solo archivo, ningún .tmp y ninguna excepción")
    r63 = _refusal(lambda: pin_template(tec63._replace(crudo=b""), root63))
    ok("REQ-RPT-105", r63.kind == "stale", "entry._replace(crudo=b\"\") da stale y no escribe")
    raw1 = json.dumps({**base63, "etiqueta": "Fija Uno"}, ensure_ascii=False).encode("utf-8")
    sha1_ = hashlib.sha256(raw1).hexdigest()
    entry1 = Plantilla("fija1", sha1_, validate_template("fija1", raw1), crudo=raw1)
    arch1 = pinned_path("fija1", sha1_, root63)
    fuera63 = tmp / "valida-fuera.json"
    fuera63.write_bytes(raw1)
    mutaciones63 = [("un byte cambiado", raw1[:10] + bytes([raw1[10] ^ 1]) + raw1[11:]),
                    ("truncado", raw1[:len(raw1) // 2]),
                    ("basura al final", raw1 + b"x" * 16),
                    ("los bytes de otra plantilla válida", eje63.crudo)]
    for caso, bytes63 in mutaciones63:
        arch1.write_bytes(bytes63)
        r63 = _refusal(lambda: read_pinned(entry1, sha1_, root63))
        r2_ = _refusal(lambda: pin_template(entry1, root63))
        ok("REQ-RPT-105", r63.kind == "pinned_bad" and r2_.kind == "pinned_bad" and arch1.read_bytes() == bytes63
               and str(arch1) in str(r63),
           f"plantado {caso} en el nombre de la copia: read_pinned y pin_template dan pinned_bad nombrando la ruta, y no lo reemplaza")
    arch1.unlink()
    os.symlink(fuera63, arch1)
    r63 = _refusal(lambda: read_pinned(entry1, sha1_, root63))
    r2_ = _refusal(lambda: pin_template(entry1, root63))
    ok("REQ-RPT-105", r63.kind == "pinned_bad" and r2_.kind == "pinned_bad" and fuera63.read_bytes() == raw1,
       "un enlace a un archivo válido fuera del almacén: pinned_bad sin seguirlo, y los bytes del destino no cambian")
    arch1.unlink()
    os.mkfifo(arch1)
    r63 = _refusal(lambda: read_pinned(entry1, sha1_, root63))
    ok("REQ-RPT-105", r63.kind == "pinned_bad", "una FIFO plantada en el nombre: pinned_bad sin bloquearse")
    os.unlink(arch1)
    arch1.mkdir()
    r63 = _refusal(lambda: read_pinned(entry1, sha1_, root63))
    r2_ = _refusal(lambda: pin_template(entry1, root63))
    ok("REQ-RPT-105", r63.kind == "pinned_bad" and r2_.kind == "pinned_bad" and arch1.is_dir(),
       "un directorio en el nombre: pinned_bad en lectura y en fijado, sin tocarlo")
    arch1.rmdir()
    ok("REQ-RPT-105", _refusal(lambda: read_pinned(tec63, "2" * 64, root63)).kind == "pinned_missing"
           and _refusal(lambda: read_pinned(tec63, tec63.sha256, tmp / "xdg63-sin-almacen")).kind == "pinned_missing",
       "archivo ausente y carpeta ausente: pinned_missing")
    ok("REQ-RPT-105", _refusal(lambda: read_pinned(tec63, eje63.sha256, root63)).kind == "pinned_missing",
       "la copia es del otro nombre: fijar ejecutivo y pedir técnico con su sha da pinned_missing")
    for forma, plantar in (("enlace", lambda p: os.symlink(str(tmp / "otro-lado"), str(p))),
                           ("FIFO", os.mkfifo),
                           ("archivo", lambda p: p.write_bytes(b"{}"))):
        raiz63f = tmp / f"xdg63-{forma}"
        (raiz63f / "gekko").mkdir(parents=True)
        (tmp / "otro-lado").mkdir(exist_ok=True)
        plantar(raiz63f / "gekko" / "plantillas-fijadas")
        r63 = _refusal(lambda: pin_template(entry1, raiz63f))
        ok("REQ-RPT-105", r63.kind == "not_regular" and not list((tmp / "otro-lado").glob("fija1-*")),
           f"gekko/plantillas-fijadas como {forma}: pin_template da Refusal y no crea nada a través de él")

    # ---- T4: `running` y `new_page` en el modelo (REQ-RPT-106, parte L de AC4 y AC5)
    def foto63(d: dict) -> Plantilla:
        crudo = json.dumps(d, ensure_ascii=False).encode("utf-8")
        return Plantilla("prueba", hashlib.sha256(crudo).hexdigest(), val63(d), crudo=crudo)
    sin_claves63 = foto63(base63)
    ok("REQ-RPT-106", report_model([], "es", "prueba", None, "", {"prueba": sin_claves63})["running"] is None,
       "sin las claves, running es None")
    default63 = foto63({**base63, "encabezado": list(RUNNING_DEFAULT["encabezado"]), "pie": list(RUNNING_DEFAULT["pie"])})
    ok("REQ-RPT-106", report_model([], "es", "prueba", None, "", {"prueba": default63})["running"] is None,
       "RUNNING_DEFAULT escrito a mano (listas, como trae JSON) deja running en None también (CA9)")
    raro63 = foto63({**base63, "encabezado": ["titulo", "cliente"], "pie": ["clasificacion", "pagina"]})
    texto63 = base63["textos"]["es"]
    m63 = report_model([], "es", "prueba", {"titulo": "Título del borrador", "cliente": "Clienta"}, "", {"prueba": raro63})
    ok("REQ-RPT-106", m63["running"] == {"encabezado": ["Título del borrador", "Clienta"], "pie": [texto63["clasificacion"], None]},
       "cada posición toma el valor del borrador y `pagina` es None")
    m63b = report_model([], "es", "prueba", None, "", {"prueba": raro63})
    ok("REQ-RPT-106", m63b["running"]["encabezado"][0] == texto63["titulo"],
       "si el borrador no la trae, la posición toma el valor de la plantilla")
    pag63 = _copy.deepcopy(base63)
    marcada63 = next(sp for sp in pag63["secciones"] if "hallazgos" in sp)
    marcada63["pagina_nueva"] = True
    m63c = report_model([], "es", "prueba", None, "", {"prueba": foto63(pag63)})
    con63 = [se for se in m63c["sections"] if se.get("new_page")]
    ok("REQ-RPT-106", len(con63) == 1 and con63[0]["title"] == marcada63["titulo"]["es"]
           and all(se.get("new_page") is True for se in con63),
       "new_page sale sólo en la sección marcada en su plantilla")
    pag_total63 = foto63({**base63, "encabezado": ["vacio", "autor"], "pie": ["version", "pagina"], "secciones": [dict(sp, pagina_nueva=True) if "hallazgos" in sp else sp for sp in _copy.deepcopy(base63["secciones"])]})
    ok("REQ-RPT-106", render_report([], "es", "prueba", None, "", {"prueba": sin_claves63}) == render_report([], "es", "prueba", None, "", {"prueba": pag_total63}),
       "el .md de render_report es idéntico byte a byte con y sin las claves")

    # ---- T5: el molde de colores propios (REQ-RPT-106, parte L de AC3)
    import importlib
    import subprocess as _sp63
    chrome63 = importlib.import_module("findings_web_pkg.chrome")
    colores_ok63 = {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}
    ok("REQ-RPT-106", chrome63.molde_css(colores_ok63) == ".acento-propio{--al:#1b2430;--an:#3b4a5c;--ab:#e4f3fd}",
       "molde_css devuelve exactamente las tres variables bajo .acento-propio")
    malas63 = [{**colores_ok63, "extra": "#000000"}, {"lineas": "#1b2430", "numeros": "#3b4a5c"},
               {**colores_ok63, "lineas": "#FFFFFF"}, {**colores_ok63, "franja": "#fff;}x{"}]
    fallos63 = []
    for malo in malas63:
        try:
            chrome63.molde_css(malo)
            fallos63.append(malo)
        except ValueError:
            pass
    ok("REQ-RPT-106", not fallos63,
       "molde_css lanza ValueError con una clave de más, una de menos, \"#FFFFFF\" y \"#fff;}x{\"")
    script63 = ("import sys; sys.path.insert(0, %r); import findings_web_pkg.chrome as c; "
                "ok = 0\n"
                "for malo in [({'lineas':'#1b2430','numeros':'#3b4a5c','franja':'#e4f3fd','extra':'#000000'},),"
                "({'lineas':'#1b2430','numeros':'#3b4a5c'},),"
                "({'lineas':'#FFFFFF','numeros':'#3b4a5c','franja':'#e4f3fd'},),"
                "({'lineas':'#1b2430','numeros':'#3b4a5c','franja':'#fff;}x{'},)]:\n"
                "    try:\n        c.molde_css(malo[0] if isinstance(malo, tuple) else malo)\n    except ValueError:\n        ok += 1\n"
                "print(ok)" % str(Path(__file__).resolve().parent))
    r63 = _sp63.run([sys.executable, "-O", "-c", script63], capture_output=True, text=True, timeout=60)
    ok("REQ-RPT-106", r63.returncode == 0 and r63.stdout.strip() == "4",
       "el mismo molde, corrido con `python3 -O`, rechaza las cuatro formas (los ValueError no dependen de -O)")

    # T8 · CLI: `render --borrador` dibuja con la copia fijada (REQ-RPT-105; enmienda 049)
    root8 = tmp / "cli63xdg"
    (root8 / "engagements" / "c63cli").mkdir(parents=True)
    led8 = root8 / "engagements" / "c63cli" / "findings.jsonl"
    led8.write_text(json.dumps({"id": "F-0001", "title": "t", "severity": "high", "status": "confirmed", "corroboration": "c", "summary": "s"}) + "\n", encoding="utf-8")
    moldir8 = root8 / "gekko" / "plantillas"
    moldir8.mkdir(parents=True)
    molde8 = json.loads(tec63.crudo.decode("utf-8"))
    molde8["etiqueta"] = "Molde CLI 63"
    (moldir8 / "molde63.json").write_text(json.dumps(molde8, ensure_ascii=False), encoding="utf-8")
    bib8, _ = load_templates(TEMPLATES_DIR, user_root=root8)
    tec8 = bib8["molde63"]
    pin_template(tec8, root8)
    alterada8 = dict(molde8)
    alterada8["secciones"] = [dict(x) for x in molde8["secciones"]]
    alterada8["secciones"][0]["titulo"] = {"es": "Título", "en": "ALTERED SECTION 63"}
    (moldir8 / "molde63.json").write_text(json.dumps(alterada8, ensure_ascii=False), encoding="utf-8")
    draft8 = root8 / "engagements" / "c63cli" / "borrador.json"
    draft8.write_text(json.dumps({"resumen": "R CLI", PIN_KEY: tec8.sha256}, ensure_ascii=False), encoding="utf-8")
    def render_cli8(xdg: Path, borr: Path = draft8, tipo: str = "molde63"):
        return _sp63.run([sys.executable, str(Path(__file__).resolve().parent / "findings.py"), "render",
                          "--ledger", str(led8), "--tipo", tipo, "--borrador", str(borr)],
                         capture_output=True, text=True, timeout=60, env={**os.environ, "XDG_CONFIG_HOME": str(xdg)})
    r8 = render_cli8(root8)
    copia8 = read_pinned(tec8, tec8.sha256, root8)
    esperado8 = render_report([json.loads(led8.read_text(encoding="utf-8").splitlines()[0])], "en", "molde63",
                              {"resumen": "R CLI", PIN_KEY: tec8.sha256}, "c63cli",
                              {**load_templates(TEMPLATES_DIR, user_root=root8)[0], "molde63": copia8})
    ok("REQ-RPT-105", r8.returncode == 0 and r8.stdout == esperado8 and "ALTERED SECTION 63" not in r8.stdout,
       "el CLI dibuja con la copia fijada aunque la plantilla local cambió: la salida coincide byte a byte con `render_report` con la foto")
    draft8.write_text(json.dumps({"resumen": "R CLI", PIN_KEY: "1" * 64}, ensure_ascii=False), encoding="utf-8")
    r8a = render_cli8(root8)
    ok("REQ-RPT-105", r8a.returncode != 0 and r8a.stdout == "" and "plantillas-fijadas" in r8a.stderr,
       "copia ausente: el CLI falla con `rc != 0`, stdout vacío y la ruta del almacén en stderr")
    draft8.write_text(json.dumps({"resumen": "R CLI", PIN_KEY: tec8.sha256}, ensure_ascii=False), encoding="utf-8")
    pinned_path("molde63", tec8.sha256, root8).write_bytes(tec8.crudo + b" ")
    r8b = render_cli8(root8)
    ok("REQ-RPT-105", r8b.returncode != 0 and r8b.stdout == "" and str(pinned_path("molde63", tec8.sha256, root8)) in r8b.stderr,
       "copia alterada en el almacén: el CLI también falla, stdout vacío, stderr con la ruta")
    pinned_path("molde63", tec8.sha256, root8).unlink()
    (draft8.parent / pinned_path("molde63", tec8.sha256, root8).name).write_bytes(tec8.crudo)
    r8c = render_cli8(root8)
    ok("REQ-RPT-105", r8c.returncode != 0 and r8c.stdout == "" and "plantillas-fijadas" in r8c.stderr,
       "una copia válida puesta junto al archivo `--borrador` nunca se lee: sigue dando «ausente»")
