"""Additional acceptance cases run by the opt-in PostgreSQL selftest."""
from __future__ import annotations

import hashlib
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlencode

from findings_fixtures import selftest_png
from findings_pkg import contract, cut, effects, io_safe, ledger, media, postgres
from findings_web_pkg.chat import chat_context
from findings_web_pkg.core import Ctx, read_ledger
from findings_web_tests.acceptance import cli, finding, inventory, multipart, panel_summaries
from findings_web_tests.markup import form_with
from findings_web_tests.support import make_workspace, request


def seed(root, name, rows=(), *, legacy_extension=False):
    workspace = make_workspace(root, name)
    path = workspace / cut.LEDGER
    if rows:
        path.write_text("".join(contract.dumps_exact(row) + "\n" for row in rows), encoding="utf-8")
        token = "file:" + hashlib.sha256(path.read_bytes()).hexdigest()
        declarations = {
            str(n): {"generation": "legacy-extension" if legacy_extension else "v1", "evidence_sha256": "a" * 64}
            for n, row in enumerate(rows, 1) if "schema_version" in row
        }
        proof = {"source": token, "lines": declarations} if declarations else None
    else:
        token, proof = "new", None
    checked = cut.check(root, name, proof)
    assert checked == {"rows": len(rows), "source": token}
    cut.activate(root, name, token, proof)
    return path


def refused(call, code):
    try:
        call()
    except (io_safe.Refusal, postgres.StoreError) as error:
        assert getattr(error, "kind", getattr(error, "code", None)) == code, str(error)
    else:
        raise AssertionError(f"expected {code}")


def post(ctx, form, **changes):
    body = urlencode({**form["fields"], **changes}, doseq=True).encode()
    return request(ctx, form["action"], method="POST", body=body)


def history_isolation(root, repo):
    fid = "F-0001"
    shared = finding(fid, "Equivalent visible fixture", status="confirmed", corroboration="fixture")
    first = seed(root, "history-first", [shared])
    second = seed(root, "history-second", [shared])
    with mock.patch.object(ledger, "_now", return_value=shared["updated"]):
        ledger.set_row(second, fid, extra={"summary": "private intermediary fixture"},
                       expect=ledger.fingerprint(ledger._load(second)[0]))
        ledger.set_row(second, fid, drop=("summary",), expect=ledger.fingerprint(ledger._load(second)[0]))
    assert ledger._load(first) == ledger._load(second) == [shared]
    before = inventory(root)
    history_a, history_b = (json.loads(cli("history", path, "--id", fid).stdout) for path in (first, second))
    assert history_a["events"] == [] and len(history_b["events"]) == 2
    assert inventory(root) == before
    rendered_a, rendered_b = (cli("render", path) for path in (first, second))
    assert rendered_a.returncode == rendered_b.returncode == 0 and shared["title"] in rendered_a.stdout
    assert rendered_a.stdout == rendered_b.stdout
    assert chat_context(ledger._load(first)[0], [], False) == chat_context(ledger._load(second)[0], [], False)
    assert "private intermediary fixture" not in json.dumps(history_b)

    elsewhere = make_workspace(root / "separate-root", "other")
    elsewhere.joinpath(cut.LEDGER).write_text(contract.dumps_exact(shared) + "\n", encoding="utf-8")
    for name, destination in (("same-root-alias", second.parent), ("outside-alias", elsewhere)):
        alias = first.parent.parent / name
        alias.symlink_to(destination, target_is_directory=True)
        with (mock.patch.object(repo.__class__, "history", side_effect=AssertionError("queried a forbidden destination")),
              mock.patch.object(repo.__class__, "import_receipt", side_effect=AssertionError("opened a forbidden destination"))):
            refused(lambda: ledger.cmd_history(SimpleNamespace(ledger=str(alias / cut.LEDGER), id=fid)),
                    "invalid_workspace")
        refused_cli = cli("history", alias / cut.LEDGER, "--id", fid)
        assert refused_cli.returncode == 1 and not refused_cli.stdout and "invalid_workspace" in refused_cli.stderr


def mixed_import_and_confirmation(root, repo):
    legacy = finding("F-0001", "Legacy evidence", versioned=False, x_nested={"capture": [True, None]})
    issued = finding("F-0002", "Versioned evidence", derived_from=legacy["id"],
                     x_nested=contract.loads_exact('{"exact":9007199254740993.0}'))
    for row in (legacy, issued):
        row["evidence"].update(artifact="proof.txt", quote="fixture proof")
    path = seed(root, "mixed-acceptance", [legacy, issued])
    proof = path.parent / "proof.txt"
    proof.write_text("fixture proof\n", encoding="utf-8")
    archived = path.parent / cut.CUT / "legacy.jsonl"
    assert [contract.loads_exact(line) for line in archived.read_text().splitlines()] == [legacy, issued]
    loaded = ledger._load(path)
    assert all(contract.equivalent(dict(row), expected) for row, expected in zip(loaded, (legacy, issued), strict=True))
    assert all(not repo.history(path.parent.name, row["id"])["events"] for row in loaded)

    name = path.parent.name
    ctx = Ctx(root, 4997, True)
    for index, expected in enumerate((legacy, issued), 1):
        page = f"/w/{name}/f/{index}"
        row = ledger._load(path)[index - 1]
        state = form_with(request(ctx, page)[2], "/estado")
        baseline = repo.snapshot(name)
        plain = dict(estado="confirmed", corroboracion="", bloqueo="")
        assert post(ctx, state, **plain)[0] == 422
        proof.write_text("different fixture bytes\n", encoding="utf-8")
        assert post(ctx, state, **{**plain, "corroboracion": "fixture corroboration"})[0] == 422
        assert repo.snapshot(name) == baseline
        proof.write_text("fixture proof\n", encoding="utf-8")
        assert post(ctx, state, **{**plain, "corroboracion": "fixture corroboration"})[0] == 303
        assert post(ctx, state, estado="triaged", corroboracion="", bloqueo="")[0] == 409
        current = ledger._load(path)[index - 1]
        edited = form_with(request(ctx, page, "editar=1")[2], "/editar")
        assert post(ctx, edited, accion="guardar", resumen="fixture edit")[0] == 303
        changed = ledger._load(path)[index - 1]
        assert all(contract.equivalent(current.get(key), changed.get(key))
                   for key in ("id", "schema_version", "derived_from", "evidence", "created", "x_nested"))
        assert changed["id"] == expected["id"] and changed["summary"] == "fixture edit"
        refused(lambda: ledger.set_row(path, changed["id"], expect=ledger.fingerprint(row),
                                     extra={"summary": "stale edit"}), "stale")

    ambiguous = finding("F-0001", "Historical version field that looks issued")
    collision = seed(root, "historical-collision", [ambiguous], legacy_extension=True)
    editor = form_with(request(ctx, "/w/historical-collision/f/1", "editar=1")[2], "/editar")
    assert post(ctx, editor, accion="guardar", resumen="ordinary edit", schema_version="2", generation="v1")[0] == 303
    row, = ledger._load(collision)
    assert row["schema_version"] == 1 and row.contract_generation == 0
    assert repo.history("historical-collision", row["id"])["coverage"] == "legacy"


def edit_conflicts_and_receipts(root, repo):
    name = "concurrent-acceptance"
    path = seed(root, name)
    empty, = panel_summaries(json.loads(cli("counts", path).stdout))
    assert empty["state"] == "ready" and not any(empty["counts"].values())
    start = Barrier(6)

    def add(number):
        start.wait(timeout=10)
        return ledger.add_row(path, {"title": f"Synthetic {number}", "target": "fixture", "severity": "info",
                                     "status": "hypothesis", "command": "", "output": "", "kb": [], "repro": []}, web=False)

    with ThreadPoolExecutor(max_workers=6) as executor:
        ids = sorted(executor.map(add, range(6)))
    assert ids == [f"F-{number:04d}" for number in range(1, 7)]
    ctx = Ctx(root, 4997, True)
    page = f"/w/{name}/f/1"
    editors = [form_with(request(ctx, page, "editar=1")[2], "/editar") for _ in range(2)]
    assert editors[0]["fields"]["visto"] == editors[1]["fields"]["visto"]
    assert editors[0]["fields"]["solicitud"] != editors[1]["fields"]["solicitud"]
    ordinal = ledger._load(path)[0]["id"]
    initial_revision = repo.snapshot(name)[1]
    initial_files = inventory(path.parent)
    start_edits = Barrier(2)

    def edit(pair):
        label, form = pair
        start_edits.wait(timeout=10)
        return post(ctx, form, accion="guardar", resumen=label)[0]

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(edit, zip(("first", "second"), editors))) == [303, 409]
    assert [event["operation"] for event in repo.history(name, ordinal)["events"]] == ["add", "edit"]
    saved_rows, saved_revision = repo.snapshot(name)
    assert saved_revision == initial_revision + 1 and inventory(path.parent) == initial_files
    assert saved_rows[0]["summary"] in {"first", "second"}

    state = form_with(request(ctx, page)[2], "/estado")
    fields = {key: state["fields"][key] for key in ("ficha", "visto", "solicitud")}
    fields.update(estado="triaged", corroboracion="", bloqueo="")
    first, content = multipart(fields, "fixture.png", selftest_png(2, 2))
    different, _ = multipart(fields, "fixture.png", selftest_png(3, 2))
    send = lambda body: request(ctx, state["action"], method="POST", body=body, extra=content)[0]
    assert send(first) == 303
    after = repo.snapshot(name), inventory(path.parent)
    assert send(first) == 303 and send(different) == 409
    assert (repo.snapshot(name), inventory(path.parent)) == after
    assert len(repo.history(name, ordinal)["events"]) == 3


def publication_and_service(root, repo):
    name = "readers-acceptance"
    fid = "F-0001"
    path = seed(root, name, [finding(fid, "Stale archived fixture", versioned=False, status="confirmed",
                                    target="192.0.2.1", corroboration="fixture")])
    (path.parent / "scope.txt").write_text("192.0.2.1\n", encoding="utf-8")
    ledger.set_row(path, fid, extra={"title": "Current DB fixture"}, expect=ledger.fingerprint(ledger._load(path)[0]))
    ctx = Ctx(root, 4997, True)
    base = f"/w/{name}"
    digest = read_ledger(root, name).digest
    assert "Current DB fixture" in cli("list", path).stdout and "Current DB fixture" in cli("render", path).stdout
    routes = ("/", "/cobertura", "/grafo", "/reporte", "/reporte.md")
    for route in routes:
        status, _, body = request(ctx, base + route, f"ledger={digest}")
        assert status == 200 and "Stale archived fixture" not in body and "Current DB fixture" in body, route

    delivered = root / "published-fixture.md"
    delivered.write_text(request(ctx, base + "/reporte.md", f"ledger={digest}")[2], encoding="utf-8")
    prior = delivered.read_bytes()
    marker = root / cut.STATE / "findings-installation.json"
    original = cut._read_state(marker)
    disconnected = root / "disconnected"
    disconnected.mkdir()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(disconnected / ".s.PGSQL.5432"))

    counts = json.loads(cli("counts", path).stdout)
    assert panel_summaries(counts)[0]["counts"]["confirmed"] == 1
    try:
        for override, diagnostic in (
            ({"schema": f"empty_{repo.config.schema}"}, "not_initialized"),
            ({"socket_dir": str(disconnected)}, "unavailable"),
        ):
            cut._write_state(marker, {**original, "connection": {**original["connection"], **override}})
            assert cut.status(root)["state"] == diagnostic
            assert panel_summaries(json.loads(cli("counts", path).stdout)) == [{"state": "unavailable"}]
            assert cli("list", path).returncode == cli("render", path).returncode == 1
            for route in routes:
                _, _, body = request(ctx, base + route, f"ledger={digest}")
                assert "Stale archived fixture" not in body and "Current DB fixture" not in body, route
            assert request(ctx, base + "/reporte.md", f"ledger={digest}")[0] == 409
            assert delivered.read_bytes() == prior
    finally:
        cut._write_state(marker, original)

    # The runtime-role check is part of the same stale-archive and prior-delivery fixture.
    with postgres.connect(cut.config(admin=True)) as admin:
        admin.execute(f'REVOKE SELECT ON {repo.q}.findings FROM "{repo.config.user}"')
    try:
        assert cut.status(root)["state"] == "permission"
        assert panel_summaries(json.loads(cli("counts", path).stdout)) == [{"state": "unavailable"}]
        denied = request(ctx, base + "/reporte.md", f"ledger={digest}")
        assert denied[0] == 409 and "Stale archived fixture" not in denied[2]
        assert delivered.read_bytes() == prior and original["history_key"] not in denied[2]
    finally:
        with postgres.connect(cut.config(admin=True)) as admin:
            admin.execute(f'GRANT SELECT ON {repo.q}.findings TO "{repo.config.user}"')
    assert request(ctx, base + "/reporte.md", f"ledger={digest}")[2].encode() == prior


def provisioning_rollback(root, repo):
    name = f"alternate_{repo.config.schema}"
    admin = replace(cut.config(admin=True), schema=name)
    runtime = replace(repo.config, schema=name)
    identity = "synthetic-provisioning"
    connect = postgres._connect

    class CloseBeforeCommit:
        def __init__(self, config):
            self.connection = connect(config)

        def __enter__(self):
            return self.connection.__enter__()

        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                self.connection.close()
                raise postgres.StoreError("unavailable")
            return self.connection.__exit__(exc_type, exc, tb)

    try:
        with mock.patch.object(postgres, "_connect", CloseBeforeCommit):
            refused(lambda: postgres.provision(runtime, install_id=identity, admin=admin), "unavailable")
        with connect(admin) as conn:
            assert conn.execute("SELECT to_regnamespace(%s)", (name,)).fetchone() == (None,)
        postgres.provision(runtime, install_id=identity, admin=admin)
        shadow = postgres.Store(runtime, install_id=identity, history_key=b"x" * 32)
        shadow.replace_snapshot("fixture", [finding("F-0001", "Provisioning fixture")], operation="add")
        before = shadow.snapshot("fixture")
        with connect(admin) as conn:
            conn.execute(f"DROP TABLE {shadow.q}.effects")
        with mock.patch.object(postgres, "_connect", CloseBeforeCommit):
            refused(lambda: postgres.provision(runtime, install_id=identity, admin=admin), "unavailable")
        with connect(admin) as conn:
            assert conn.execute("SELECT to_regclass(%s)", (f"{name}.effects",)).fetchone() == (None,)
        postgres.provision(runtime, install_id=identity, admin=admin)
        postgres.provision(runtime, install_id=identity, admin=admin)
        assert shadow.snapshot("fixture") == before
        assert len(shadow.history("fixture", "F-0001")["events"]) == 1
    finally:
        with connect(admin) as conn:
            conn.execute(f'DROP SCHEMA IF EXISTS "{name}" CASCADE')


def attachment_promotion_matrix(root, repo):
    image, = media.prepare_images([selftest_png(2, 2)])
    image_parts = "evidencia", media.image_name(image.sha256, image.mime)
    apply = effects._apply_file
    targets = (io_safe.COMMENTS_PARTS, io_safe.GALLERY_INDEX, image_parts)
    for index, target in enumerate(targets):
        for after in (False, True):
            name = f"effect-{index}-{'after' if after else 'before'}"
            fid = "F-0001"
            path = seed(root, name, [finding(fid, "Effect matrix")])
            with ledger.web_intention("1" * 32, {"fixture": "upload"}):
                media.set_evidence(path, fid, images=[image], expect=ledger.fingerprint(ledger._load(path)[0]))
            media.comment_add(path, fid, "synthetic comment", "web", choose=[image.sha256])
            gallery = media.read_gallery(path.parent)
            _, _, size = media.read_comments_state(path)
            stamp = media.delete_stamp(read_ledger(root, name).digest, gallery.digest, size)
            visited = []

            def interrupt(workspace, parts, *args):
                visited.append(parts)
                if parts == target and not after:
                    raise InterruptedError("synthetic conflict before promotion")
                apply(workspace, parts, *args)
                if parts == target:
                    raise InterruptedError("synthetic conflict after promotion")

            with (ledger.web_intention("2" * 32, {"fixture": "delete"}),
                  mock.patch.object(effects, "_apply_file", side_effect=interrupt)):
                refused(lambda: media.gallery_delete(path, image.sha256, "png", expect=stamp, confirm=True),
                        "effects_pending")
            assert target in visited and repo.pending_effect(name) is not None
            assert read_ledger(root, name).error
            history = repo.history(name, fid)
            assert ledger.recover_effect(path) and not ledger.recover_effect(path)
            assert repo.history(name, fid) == history and repo.pending_effect(name) is None
            assert not (path.parent.joinpath(*image_parts)).exists()
            assert not media.read_gallery(path.parent).live
            assert not media.read_comments_state(path)[0][fid][0]["images"]


def run_pg_acceptance(root, repo):
    for case in (history_isolation, mixed_import_and_confirmation, edit_conflicts_and_receipts,
                 publication_and_service, provisioning_rollback, attachment_promotion_matrix):
        case(root, repo)
        print(f"acceptance OK: {case.__name__}")
