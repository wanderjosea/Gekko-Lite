"""Opt-in integration tests against an explicitly supplied disposable PostgreSQL."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import io
import multiprocessing
import os
import signal
import subprocess
import secrets
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import ModuleType, SimpleNamespace
from unittest import mock
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))

from findings_fixtures import selftest_png
from findings_pg_acceptance import run_pg_acceptance
from findings_pg_setup_acceptance import setup_acceptance
from findings_pkg import backup, backup_store, contract, coord, cut, effects, io_safe, ledger, media, postgres
from findings_web_pkg.core import Ctx, read_ledger
from findings_web_tests.acceptance import cli, inventory
from findings_web_tests.markup import form_with
from findings_web_tests.support import request


def _crash_cut(root, name, source, point, reached):
    exchange = cut._exchange
    replace = postgres.Store.replace_snapshot
    write_state = cut._write_state

    def terminate():
        reached.set()
        signal.pause()
        os._exit(78)

    def publish(path, value):
        is_generation = path.name == "findings-generation.json"
        if point == "before_pending" and is_generation and value.get("state") == "pending":
            terminate()
        write_state(path, value)
        if is_generation and ((point == "after_pending" and value.get("state") == "pending")
                              or (point == "after_ready" and value.get("state") == "ready")):
            terminate()

    def swap(*args):
        if point == "before_exchange":
            terminate()
        exchange(*args)
        terminate()

    def write(*args, **kwargs):
        if point == "before_commit":
            connect = postgres._connect

            class KillBeforeCommit:
                def __init__(self, config):
                    self.connection = connect(config)

                def __enter__(self):
                    return self.connection.__enter__()

                def __exit__(self, exc_type, exc, tb):
                    if exc_type is None:
                        terminate()
                    return self.connection.__exit__(exc_type, exc, tb)

            postgres._connect = KillBeforeCommit
        replace(*args, **kwargs)
        terminate()

    def barrier(path, *args, **kwargs):
        if path != cut.LEDGER or kwargs.get("dir_fd") is None:
            return mkdir(path, *args, **kwargs)
        if point == "before_barrier":
            terminate()
        mkdir(path, *args, **kwargs)
        terminate()

    if point.endswith("exchange"):
        cut._exchange = swap
    elif point.endswith("barrier"):
        mkdir = os.mkdir
        os.mkdir = barrier
    elif point.endswith("commit"):
        postgres.Store.replace_snapshot = write
    else:
        cut._write_state = publish
    cut.activate(root, name, source)
    os._exit(78)


def _refused(call, expected):
    try:
        call()
    except io_safe.Refusal as exc:
        assert exc.kind == expected, exc.kind
    else:
        raise AssertionError(f"expected {expected}")



def _legacy_module():
    base = "699648e9db3cc53eb13090c7c65bde16c861411c:.claude/tools/findings_pkg/ledger.py"
    checkout = Path(__file__).resolve().parents[2]
    source = subprocess.check_output(["git", "-C", str(checkout), "show", base])
    module = ModuleType("cut_test_old_ledger")
    exec(compile(source, base, "exec"), module.__dict__)
    return module


def _old_write(module, target, waiting=None):
    real_flock = fcntl.flock

    def announce(fd, operation):
        try:
            real_flock(fd, operation | fcntl.LOCK_NB)
        except BlockingIOError:
            waiting.set()
            real_flock(fd, operation)

    patch = mock.patch.object(fcntl, "flock", side_effect=announce) if waiting else contextlib.nullcontext()
    with patch, module._locked(target):
        try:
            rows = module._load(target)
        except (io_safe.Refusal, IsADirectoryError):
            return False
        rows.append({"id": f"F-{len(rows) + 1:04d}", "status": "hypothesis"})
        module._save(target, rows)
        return True


def _interruption(ctx, module, root, name, target, token, point):
    reached, waiting = ctx.Event(), ctx.Event()
    mover = ctx.Process(target=_crash_cut, args=(root, name, token, point, reached))
    mover.start()

    def write_then_exit():
        os._exit(0 if _old_write(module, target, waiting) else 3)

    writer = ctx.Process(target=write_then_exit)
    try:
        assert reached.wait(10), point
        writer.start()
        assert waiting.wait(10), point
        mover.kill()
        mover.join(10)
        assert mover.exitcode == -signal.SIGKILL
        writer.join(10)
        assert writer.exitcode in (0, 3), (point, writer.exitcode)
        return writer.exitcode == 0
    finally:
        for process in (mover, writer):
            if process.is_alive():
                process.kill()
                process.join()


def _workspace(root, name, rows=None):
    path = root / "engagements" / name
    path.mkdir(parents=True)
    (path / "scope.txt").touch()
    if rows is not None:
        (path / cut.LEDGER).write_text("".join(contract.dumps_exact(row) + "\n" for row in rows), encoding="utf-8")
    return path / cut.LEDGER




def _unsupported_exchange(root, repository, fixture):
    name = "no-exchange"
    path = _workspace(root, name, fixture)
    token = cut.check(root, name)["source"]
    previous = cut.compatibility_metadata(root)
    preimage = path.read_bytes(), path.stat().st_ino, path.stat().st_mode

    with mock.patch.object(cut, "_exchange", side_effect=InterruptedError("before exchange")):
        try:
            cut.activate(root, name, token)
        except InterruptedError:
            pass
        else:
            raise AssertionError("expected a stop before exchange")
    assert cut.compatibility_metadata(root) == {"state": "pending"}

    with mock.patch.object(cut, "_exchange", side_effect=io_safe.Refusal("exchange_unavailable", "fixture")):
        _refused(lambda: cut.activate(root, name, token), "exchange_unavailable")
    assert cut.compatibility_metadata(root) == previous
    assert (path.read_bytes(), path.stat().st_ino, path.stat().st_mode) == preimage
    assert repository.import_receipt(name) is None
    other = _workspace(root, "after-no-exchange")
    cut.activate(root, other.parent.name, "new")
    cut.activate(root, name, token)
    assert repository.snapshot(name)[0] == fixture

    ambiguous = _workspace(root, "ambiguous-exchange", fixture)
    token = cut.check(root, ambiguous.parent.name)["source"]
    exchange = cut._exchange

    def fail_after_exchange(*args):
        exchange(*args)
        raise io_safe.Refusal("exchange_unavailable", "fixture after exchange")

    with mock.patch.object(cut, "_exchange", side_effect=fail_after_exchange):
        _refused(lambda: cut.activate(root, ambiguous.parent.name, token), "exchange_unavailable")
    assert ambiguous.is_dir() and cut.compatibility_metadata(root) == {"state": "pending"}
    assert repository.import_receipt(ambiguous.parent.name) is None
    cut.activate(root, ambiguous.parent.name, token)


def _migration_preflight(root, repository, versioned):
    baseline = {"id": "F-0001", "status": "hypothesis"}
    raw = lambda *rows: "".join(contract.dumps_exact(row) + "\n" for row in rows).encode()
    for name, contents, expected in (
        ("bad-line", raw(baseline) + b"{\n", "migration_source"),
        ("duplicate-id", raw(baseline, baseline), "migration_source"),
        ("missing-parent", raw({**baseline, "derived_from": "F-0002"}), "migration_reference"),
        ("cycle", raw({**baseline, "derived_from": "F-0001"}), "migration_cycle"),
        ("future", raw({**versioned, "schema_version": 2}), "migration_source"),
    ):
        path = _workspace(root, name)
        path.write_bytes(contents)
        token = "file:" + hashlib.sha256(contents).hexdigest()
        provenance = ({"source": token, "lines": {"1": {"generation": "v1", "evidence_sha256": "a" * 64}}}
                      if name == "future" else None)
        _refused(lambda: cut.check(root, name, provenance), expected)
        _refused(lambda: cut.activate(root, name, token, provenance), expected)
        assert path.read_bytes() == contents and repository.import_receipt(name) is None
        assert not (path.parent / cut.CUT).exists()


def _reviewed_activation(root, repository, fixture):
    name = "reviewed-new"
    path = _workspace(root, name)
    absent = cut.check(root, name, review=True)
    assert (absent["source"], absent["rows"]) == ("new", 0)

    def rejected(preview, problem="source_changed"):
        _refused(lambda: cut.activate(root, name, preview["source"], review=preview["review"]), problem)
        assert not (path.parent / cut.CUT).exists() and repository.import_receipt(name) is None

    scope = path.parent / "scope.txt"
    scope.rename(scope.with_suffix(".saved"))
    scope.symlink_to("scope.saved")
    rejected(absent, "invalid_workspace")
    assert not read_ledger(root, name).can_migrate
    scope.unlink()
    scope.with_suffix(".saved").rename(scope)
    path.write_bytes(b"")
    rejected(absent)
    _refused(lambda: cut.activate(root, name, "new"), "source_changed")
    assert not (path.parent / cut.CUT).exists()
    empty = cut.check(root, name, review=True)
    assert empty["rows"] == 0 and empty["source"].startswith("file:")
    path.chmod(0o640)
    rejected(empty)
    empty = cut.check(root, name, review=True)
    alternate = path.with_name("replacement")
    alternate.write_bytes(b"")
    alternate.chmod(0o640)
    alternate.replace(path)
    rejected(empty)
    os.link(path, alternate)
    _refused(lambda: cut.check(root, name, review=True), "not_regular")
    alternate.unlink()
    path.unlink()
    path.symlink_to(path.parent / "scope.txt")
    _refused(lambda: cut.check(root, name, review=True), "not_regular")
    path.unlink()
    path.parent.rename(path.parent.with_name("old-directory"))
    path = _workspace(root, name)
    rejected(absent)
    fresh = cut.check(root, name, review=True)
    generation = root / cut.STATE / "findings-generation.json"
    ready = cut._read_state(generation)
    cut._write_state(generation, dict(ready, generation=secrets.token_hex(16)))
    rejected(fresh)
    preview = cut.check(root, name, review=True)
    with mock.patch.object(postgres.Store, "snapshot", return_value=(fixture, 1)):
        _refused(lambda: cut.activate(root, name, "new", review=preview["review"]), "cut_inconsistent")
    assert path.is_dir() and repository.snapshot(name) == ([], 1)
    with mock.patch.object(postgres.Store, "snapshot", side_effect=postgres.StoreError("unavailable")):
        assert cut.status(root, name)["state"] == "unavailable" and read_ledger(root, name).error
    assert cut.activate(root, name, "new", review=preview["review"])["state"] == "active"
    assert read_ledger(root, name).database and read_ledger(root, name).total == 0

    name = "reviewed-legacy"
    path = _workspace(root, name, fixture)
    path.chmod(0o640)
    original = path.read_bytes(), path.stat().st_mode, path.stat().st_ino
    ctx = Ctx(root, 9999, True)
    route = f"/w/{name}/migrar"
    headers = {"Origin": "http://127.0.0.1:9999", "Content-Type": "application/x-www-form-urlencoded"}
    assert route in request(ctx, "/", query="q=reviewed-legacy")[2]

    def form():
        page = request(ctx, route)[2]
        assert "Registros a importar · <strong>1</strong>" in page and "fixture" not in page
        fields = form_with(page, route)["fields"]
        return urlencode({**fields, "confirmar": "migrar"}).encode()

    def submit():
        return request(ctx, route, method="POST", body=body, extra=headers)

    body = form()
    path.write_bytes(original[0])
    assert submit()[0] == 409 and not (path.parent / cut.CUT).exists()
    assert repository.import_receipt(name) is None and path.read_bytes() == original[0]
    body = form()
    gate = Barrier(2)

    def confirm(_):
        gate.wait(timeout=5)
        status, response, _ = submit()
        return status, response.get("location")

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(confirm, range(2))) == [(303, "/"), (303, "/")]
    index = request(ctx, "/", query="q=reviewed-legacy")[2]
    assert route not in index and 'data-k="Confirmados">0/1' in index
    assert request(ctx, route)[0] == 409
    archived = path.parent / cut.CUT / "legacy.jsonl"
    assert original == (archived.read_bytes(), archived.stat().st_mode, archived.stat().st_ino)
    assert repository.snapshot(name) == (fixture, 1)
    ledger.set_row(path, "F-0001", extra={"title": "changed"}, expect=_fp(path, "F-0001"))
    receipt = repository.import_receipt(name)
    assert submit()[0] == 303
    assert repository.import_receipt(name) == receipt and repository.snapshot(name)[1] == 2
    assert read_ledger(root, name).rows[0][1]["title"] == "changed"


def _fp(path, fid):
    return ledger.fingerprint(next(r for r in ledger._load(path) if r["id"] == fid))


def _ordered_history(root, repository, path, fid):
    ledger.set_row(path, fid, extra={"summary": "private-summary", "impact": "private-impact"}, expect=_fp(path, fid))
    ledger.set_row(path, fid, status="triaged", expect=_fp(path, fid))
    row, revision = repository.snapshot(path.parent.name)
    seen = ledger.fingerprint(row[0])
    ledger.set_row(path, fid, extra={"summary": "private-summary"}, expect=seen)
    _refused(lambda: ledger.set_row(path, fid, status="confirmed", expect=seen), "no_corroboration")
    _refused(lambda: ledger.set_row(path, fid, status="hypothesis", expect="stale"), "stale")
    _refused(lambda: ledger.set_row(path, fid, status="hypothesis"), "expect_required")
    assert repository.snapshot(path.parent.name) == (row, revision)

    # Equal timestamps still have the same deterministic order after reopening.
    with postgres.connect(cut.config(admin=True)) as admin:
        admin.execute(f"UPDATE {repository.q}.history SET occurred_at=%s WHERE install_id=%s AND workspace=%s",
                      ("2026-12-21T00:00:00+00:00", repository.install_id, path.parent.name))
    current = cut.store(root).history(path.parent.name, fid)
    assert current["coverage"] == "recorded"
    events = current["events"]
    assert [e["operation"] for e in events] == ["add", "edit", "state"]
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert events[1]["fields"] == ["impact", "summary"]
    assert (events[2]["previous_status"], events[2]["status"]) == ("hypothesis", "triaged")
    assert {e["at"] for e in events} == {"2026-12-21T00:00:00+00:00"}
    assert all(e["person"] is None and e["reason"] is None for e in events)
    assert "private-summary" not in str(current) and "private-impact" not in str(current)


def _attachment_effects(root, repository):
    name = "attachments"
    ids = ["F-0001", "F-0002", "F-0003"]
    path = _workspace(root, name, [{"id": fid, "status": "hypothesis"} for fid in ids])
    cut.activate(root, name, cut.check(root, name)["source"])
    image, = media.prepare_images([selftest_png(2, 2)])
    target = path.parent / "evidencia" / media.image_name(image.sha256, image.mime)
    with ledger.web_intention("2" * 32, {"action": "attachment", "fixture": 1}), \
            mock.patch.object(effects, "recover", side_effect=OSError("synthetic failure after commit")):
        _refused(lambda: media.set_evidence(path, ids[0], status="triaged", images=[image], expect=_fp(path, ids[0])), "effects_pending")
    assert not target.exists() and repository.pending_effect(name)
    assert repository.history(name, ids[0])["events"][0]["fields"] == ["evidence", "status"]
    assert read_ledger(root, name).error and "efectos" in read_ledger(root, name).error
    _refused(lambda: ledger._load(path, require_ready=True), "effects_pending")
    _refused(lambda: ledger.set_row(path, ids[1], status="triaged"), "effects_pending")
    pending = repository.pending_effect(name)
    target.parent.mkdir()
    unexpected = b"synthetic competing file"
    target.write_bytes(unexpected)
    _refused(lambda: ledger.recover_effect(path), "effects_conflict")
    assert target.read_bytes() == unexpected and repository.pending_effect(name) == pending
    assert len(repository.history(name, ids[0])["events"]) == 1
    target.unlink()
    apply_file = effects._apply_file

    def interrupted(*args):
        apply_file(*args)
        raise OSError("synthetic failure after promotion")

    with mock.patch.object(effects, "_apply_file", side_effect=interrupted):
        _refused(lambda: ledger.recover_effect(path), "effects_pending")
    assert target.read_bytes() == image.data
    assert image.sha256 not in media.read_gallery(path.parent).live
    assert ledger.recover_effect(path) and not ledger.recover_effect(path)
    assert image.sha256 in media.read_gallery(path.parent).live

    with ledger.web_intention("3" * 32, {"action": "attachment", "fixture": 2}):
        media.set_evidence(path, ids[1], choose=[image.sha256], expect=_fp(path, ids[1]))
    media.comment_add(path, ids[0], "comentario sintético", "web", choose=[image.sha256])
    gallery = media.read_gallery(path.parent)
    visible, _, size = media.read_comments_state(path)
    before_comment = next(iter(visible[ids[0]]))["images"]
    assert before_comment == [image.sha256]
    digest = read_ledger(root, name).digest
    stamp = media.delete_stamp(digest, gallery.digest, size)
    with ledger.web_intention("4" * 32, {"action": "attachment", "fixture": 3}), \
            mock.patch.object(effects, "recover", side_effect=OSError("synthetic failure after deletion commit")):
        _refused(lambda: media.gallery_delete(path, image.sha256, "png", expect=stamp, confirm=True), "effects_pending")
    assert target.read_bytes() == image.data
    assert all(not media.row_shots(row) for row in ledger._load(path))
    assert repository.history(name, ids[0])["events"][-1]["operation"] == "references"
    assert repository.history(name, ids[1])["events"][-1]["operation"] == "references"
    assert repository.history(name, ids[2])["events"] == []
    with mock.patch.object(effects, "_apply_file", side_effect=interrupted):
        _refused(lambda: ledger.recover_effect(path), "effects_pending")
    assert target.exists()
    assert ledger.recover_effect(path) and not ledger.recover_effect(path)
    assert not target.exists() and not media.read_gallery(path.parent).live
    assert not media.read_comments_state(path)[0][ids[0]][0]["images"]



def _web_receipts(root, repository):
    name = "web-receipts"
    fid = "F-0001"
    path = _workspace(root, name, [{"id": fid, "status": "hypothesis", "title": "fixture"}])
    cut.activate(root, name, cut.check(root, name)["source"])
    ctx = Ctx(root, 4997, True)
    detail = f"/w/{name}/f/1"

    def exercise(page, requested_form, fields, conflict):
        form = form_with(page, requested_form)
        assert form and form["fields"].get("solicitud"), requested_form
        values = {**form["fields"], **fields}

        def post(payload):
            return request(ctx, form["action"], method="POST", body=urlencode(payload, doseq=True).encode())

        before = repository.history(name, fid)["events"]
        assert post(values)[0] == 303
        saved = repository.snapshot(name)
        assert post(values)[0] == 303
        assert post({**values, **conflict})[0] == 409
        assert repository.snapshot(name) == saved
        events = repository.history(name, fid)["events"]
        assert len(events) == len(before) + 1 and events[-1]["channel"] == "web"

    exercise(request(ctx, detail)[2], "/estado",
             {"estado": "triaged", "corroboracion": "", "bloqueo": ""},
             {"estado": "hypothesis"})
    exercise(request(ctx, detail, "editar=1")[2], "/editar",
             {"accion": "guardar", "resumen": "resumen sintético"},
             {"resumen": "intención distinta"})
    assert [event["operation"] for event in repository.history(name, fid)["events"]] == ["state", "edit"]

    image, = media.prepare_images([selftest_png(2, 2)])
    with ledger.web_intention("5" * 32, {"action": "attachment", "fixture": 4}):
        media.set_evidence(path, fid, images=[image], expect=_fp(path, fid))
    exercise(request(ctx, f"/w/{name}/galeria")[2], "/borrar",
             {"confirmar": "1"}, {"confirmar": "0"})
    assert not media.row_shots(ledger._load(path)[0])


def _history_discontinuity(root, repo):
    name = "history-integrity"
    fid = "F-0001"
    path = _workspace(root, name, [{"id": fid, "status": "hypothesis"}])
    cut.activate(root, name, cut.check(root, name)["source"])
    ledger.set_row(path, fid, status="triaged", expect=_fp(path, fid))
    saved_fp = _fp(path, fid)
    assert repo.history(name, fid)["coverage"] == "legacy"
    with postgres.connect(cut.config(admin=True)) as admin:
        admin.execute(f"UPDATE {repo.q}.history SET previous_revision=9 WHERE install_id=%s AND workspace=%s",
                      (repo.install_id, name))
    try:
        repo.history(name, fid)
    except postgres.StoreError as exc:
        assert exc.code == "history_incomplete"
    else:
        raise AssertionError("impossible first revision accepted")
    _refused(lambda: ledger.set_row(path, fid, status="hypothesis", expect=saved_fp), "history_incomplete")
    with postgres.connect(cut.config(admin=True)) as admin:
        admin.execute(f"UPDATE {repo.q}.history SET previous_revision=1 WHERE install_id=%s AND workspace=%s",
                      (repo.install_id, name))
        admin.execute(f"UPDATE {repo.q}.findings SET seal=%s WHERE install_id=%s AND workspace=%s",
                      ("0" * 64, repo.install_id, name))
    _refused(lambda: ledger.set_row(path, fid, status="hypothesis", expect=saved_fp), "history_incomplete")
    assert "sello" in read_ledger(root, name).error
    # Obtain the original payload for controlled restoration of the seal only.
    with postgres.connect(cut.config(admin=True)) as admin:
        payload, revision, head = admin.execute(
            f"SELECT payload, revision, head FROM {repo.q}.findings WHERE install_id=%s AND workspace=%s",
            (repo.install_id, name)).fetchone()
        row = postgres.StoredRow(contract.loads_exact(payload), revision=revision, contract_generation=0)
        admin.execute(f"UPDATE {repo.q}.findings SET seal=%s WHERE install_id=%s AND workspace=%s",
                      (repo._seal(name, row, revision, head), repo.install_id, name))
        admin.execute(f"DELETE FROM {repo.q}.history WHERE install_id=%s AND workspace=%s",
                      (repo.install_id, name))
    _refused(lambda: ledger.set_row(path, fid, status="hypothesis", expect=saved_fp), "history_incomplete")


def _backup_restore(root, source, path):
    source_rows, revision = source.snapshot("legacy")
    source_events = source.history("legacy", "F-0001")
    data = "evidencia sintética\n".encode()
    (path.parent / "proof.txt").write_bytes(data)
    ledger.set_row(path, "F-0001", artifact="proof.txt", expect=_fp(path, "F-0001"))
    source_rows, revision = source.snapshot("legacy")
    before_query = inventory(path.parent)
    source_events = source.history("legacy", "F-0001")
    assert inventory(path.parent) == before_query
    scratch = tempfile.TemporaryDirectory(prefix="gekko-backup-selftest-")
    archive = Path(scratch.name) / "archive"
    target = Path(scratch.name) / "restore"
    db = f"gekko_restore_{secrets.token_hex(8)}"
    try:
        backed = backup.backup(root, "legacy", archive)
        assert backed["state"] == "backed_up" and backed["revision"] == revision
        ledger.set_row(path, "F-0001", extra={"title": "after archive"}, expect=_fp(path, "F-0001"))
        _refused(lambda: backup.restore(root, "legacy", archive), "destination_not_isolated")
        admin = postgres.connect(cut.config(admin=True))
        try:
            admin.autocommit = True
            admin.execute(f'CREATE DATABASE "{db}"')
            try:
                with mock.patch.dict(os.environ, {"GEKKO_PG_DB": db}):
                    path_copy = _workspace(target, "restored")
                    cut.init(target)
                    original_write = cut._write_state

                    def stop_before_journal(marker, value):
                        if marker.name == "cut.json":
                            raise InterruptedError("synthetic interruption after private directory creation")
                        original_write(marker, value)

                    with mock.patch.object(cut, "_write_state", side_effect=stop_before_journal):
                        try:
                            backup.restore(target, "restored", archive)
                        except InterruptedError:
                            pass
                        else:
                            raise AssertionError("restore interruption was not exercised")
                    assert (path_copy.parent / cut.CUT).is_dir()
                    blob = archive / "evidence" / hashlib.sha256(data).hexdigest()
                    held = blob.with_name("held-by-fixture")
                    blob.rename(held)
                    incomplete = backup.restore(target, "restored", archive)
                    assert incomplete["state"] == "incomplete" and incomplete["missing"] == ["proof.txt"]
                    _refused(lambda: ledger._load(path_copy), "restore_incomplete")
                    held.rename(blob)
                    assert backup.restore(target, "restored", archive)["state"] == "restored"
                    copy = cut.store(target)
                    assert copy.snapshot("restored") == (source_rows, revision)
                    assert copy.history_key == source.history_key
                    reopened = cli("history", path_copy, "--id", "F-0001")
                    assert reopened.returncode == 0 and contract.loads_exact(reopened.stdout) == source_events
                    assert (path_copy.parent / "proof.txt").read_bytes() == data
                    assert ledger._load(path_copy) == source_rows
                    _refused(lambda: backup.restore(target, "restored", archive), "destination_already_restored")
                    other = _workspace(target, "other")
                    _refused(lambda: backup.restore(target, "other", archive), "destination_occupied")
                    assert not (other.parent / cut.CUT).exists()
            finally:
                admin.execute(f'DROP DATABASE "{db}"')
        finally:
            admin.close()
        still_active, active_revision = source.snapshot("legacy")
        excluded = list(range(revision + 1, active_revision + 1))
        assert excluded == [revision + 1] and still_active[0]["title"] == "after archive"
        print(f"acceptance OK: restore point {revision}; newer active revisions outside the restore: {excluded}")
    finally:
        scratch.cleanup()


def _schema_upgrade_and_backups_073(root):
    import json as _json
    from findings_pkg import backup_store as _bs
    from findings_pkg import history as _hist

    schema = f"gekko_v1_mig_{secrets.token_hex(6)}"
    target_db = f"gekko_v2_iso_{secrets.token_hex(6)}"
    v1_target_db = f"gekko_v1_iso_{secrets.token_hex(6)}"
    scratch = tempfile.TemporaryDirectory(prefix="gekko-073-mig-")
    try:
        mig_root = Path(scratch.name) / "mig"
        iso_v1_root = Path(scratch.name) / "iso-v1"
        iso_v2_root = Path(scratch.name) / "iso-v2"
        v1_archive_dir = Path(scratch.name) / "archive-v1"
        v2_archive_dir = Path(scratch.name) / "archive-v2"

        admin_base = cut.config(admin=True)
        runtime_base = cut.config(admin=False)
        install_id = secrets.token_hex(16)
        hist_key = secrets.token_hex(32)
        ws = "legacy-v1"
        space = _workspace(mig_root, ws, [{"id": "F-0001", "title": "v1 row", "status": "hypothesis"}])
        (space.parent / "scope.txt").write_text("", encoding="utf-8")

        # Build a genuine v1 schema (no authorship columns, no coord_* tables).
        with postgres.connect(admin_base) as conn, conn.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{schema}" AUTHORIZATION "{admin_base.user}"')
            cur.execute(f'REVOKE ALL ON SCHEMA "{schema}" FROM PUBLIC')
            cur.execute(f'GRANT USAGE ON SCHEMA "{schema}" TO "{runtime_base.user}"')
            cur.execute(f'''CREATE TABLE "{schema}".meta (install_id text PRIMARY KEY, schema_version integer NOT NULL)''')
            cur.execute(f'INSERT INTO "{schema}".meta VALUES (%s, 1)', (install_id,))
            cur.execute(f'''CREATE TABLE "{schema}".findings (
                install_id text NOT NULL, workspace text NOT NULL, finding_id text NOT NULL,
                ordinal bigint NOT NULL, revision bigint NOT NULL, payload text NOT NULL,
                head bigint NOT NULL, seal text NOT NULL, contract_generation integer NOT NULL,
                PRIMARY KEY (install_id, workspace, finding_id),
                UNIQUE (install_id, workspace, ordinal))''')
            cur.execute(f'''CREATE TABLE "{schema}".workspace_state (
                install_id text NOT NULL, workspace text NOT NULL, revision bigint NOT NULL DEFAULT 0,
                migration_id text, source_digest text, PRIMARY KEY (install_id, workspace))''')
            cur.execute(f'''CREATE TABLE "{schema}".history (
                install_id text NOT NULL, workspace text NOT NULL, finding_id text NOT NULL,
                seq bigint NOT NULL, occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                channel text NOT NULL, operation text NOT NULL, fields text NOT NULL,
                old_status text, new_status text, generation integer NOT NULL,
                previous_revision bigint, revision bigint NOT NULL,
                PRIMARY KEY (install_id, workspace, finding_id, seq))''')
            cur.execute(f'''CREATE TABLE "{schema}".receipts (
                install_id text NOT NULL, workspace text NOT NULL, receipt_id text NOT NULL,
                payload text NOT NULL, PRIMARY KEY (install_id, workspace, receipt_id))''')
            cur.execute(f'''CREATE TABLE "{schema}".effects (
                install_id text NOT NULL, workspace text NOT NULL, effect_id text NOT NULL,
                payload text NOT NULL, PRIMARY KEY (install_id, workspace))''')
            cur.execute(f'GRANT SELECT ON "{schema}".meta TO "{runtime_base.user}"')
            for tbl in ("findings", "workspace_state", "history", "receipts", "effects"):
                cur.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON "{schema}".{tbl} TO "{runtime_base.user}"')

            # Seed one finding (rev 2) with one legacy history event (seq 1).
            row_dict = {"id": "F-0001", "title": "v1 row", "status": "triaged"}
            row_obj = postgres.StoredRow(row_dict, revision=2, contract_generation=0)
            seal_val = _hist.seal(bytes.fromhex(hist_key), installation=install_id, workspace=ws,
                                  revision=2, head=1, row=row_obj)
            cut_id = secrets.token_hex(16)
            src_token = "file:" + hashlib.sha256(space.read_bytes()).hexdigest()
            cur.execute(f'INSERT INTO "{schema}".workspace_state VALUES (%s, %s, 2, %s, %s)',
                        (install_id, ws, cut_id, src_token))
            cur.execute(f'INSERT INTO "{schema}".findings VALUES (%s, %s, %s, 0, 2, %s, 1, %s, 0)',
                        (install_id, ws, "F-0001", contract.dumps_exact(row_dict, ensure_ascii=True), seal_val))
            cur.execute(f'''INSERT INTO "{schema}".history
                VALUES (%s, %s, 'F-0001', 1, '2026-12-01T00:00:00+00:00', 'cli', 'state', '["status"]',
                        'hypothesis', 'triaged', 0, 1, 2)''',
                        (install_id, ws))

        try:
            state_dir = mig_root / cut.STATE
            state_dir.mkdir(mode=0o700, exist_ok=True)
            conn_info = {
                "socket_dir": runtime_base.socket_dir, "database": runtime_base.database,
                "user": runtime_base.user, "schema": schema, "password_env": runtime_base.password_env,
            }
            cut._write_state(state_dir / "findings-installation.json", {
                "id": install_id, "root": cut._root_key(mig_root),
                "history_key": hist_key, "connection": conn_info,
            })
            prev_gen = secrets.token_hex(16)
            cut._write_state(state_dir / "findings-generation.json", {
                "state": "ready", "generation": prev_gen,
                "capabilities": {"backend": "postgresql", "row_read": 1, "row_write": 1, "schema": 1, "history": 1},
            })
            cut_dir = space.parent / cut.CUT
            cut_dir.mkdir(mode=0o700)
            cut._write_state(cut_dir / "cut.json", {"id": cut_id, "source": src_token, "provenance": None})
            space.rename(cut_dir / "legacy.jsonl")
            space.mkdir(mode=0o700)

            with mock.patch.dict(os.environ, {"GEKKO_PG_SCHEMA": schema}):
                # Interruption 1: before SQL commit
                with mock.patch.object(postgres, "provision", side_effect=postgres.StoreError("unavailable")):
                    try:
                        cut.init(mig_root)
                    except postgres.StoreError as exc:
                        assert exc.code == "unavailable"
                    else:
                        raise AssertionError("expected provision failure")
                gen_after_fail1 = cut._read_state(state_dir / "findings-generation.json")
                assert gen_after_fail1 == {"state": "pending", "upgrade": True, "target_schema": 3}
                assert cut.compatibility_metadata(mig_root) == {"state": "pending"}
                assert cut.status(mig_root)["state"] == "migration_pending"
                _refused(lambda: cut.binding(space), "migration_pending")
                with postgres.connect(admin_base) as conn:
                    assert conn.execute(f'SELECT schema_version FROM "{schema}".meta WHERE install_id=%s',
                                        (install_id,)).fetchone() == (1,)

                # Interruption 2: after SQL commit, before publishing ready generation
                with mock.patch.object(postgres.Store, "check", side_effect=postgres.StoreError("permission")):
                    try:
                        cut.init(mig_root)
                    except postgres.StoreError as exc:
                        assert exc.code == "permission"
                    else:
                        raise AssertionError("expected post-DDL check failure")
                gen_after_fail2 = cut._read_state(state_dir / "findings-generation.json")
                assert gen_after_fail2 == {"state": "pending", "upgrade": True, "target_schema": 3}
                _refused(lambda: cut.binding(space), "migration_pending")
                with postgres.connect(admin_base) as conn:
                    assert conn.execute(f'SELECT schema_version FROM "{schema}".meta WHERE install_id=%s',
                                        (install_id,)).fetchone() == (3,)

                # Retry converges idempotently to ready schema 3
                cut.init(mig_root)
                meta_ready = cut.compatibility_metadata(mig_root)
                assert meta_ready["state"] == "ready"
                assert meta_ready["capabilities"]["schema"] == 3
                assert meta_ready["generation"] != prev_gen
                assert cut.status(mig_root, ws)["state"] == "ready"

                # Legacy event reads as desconocido with person/reason None
                repo = cut.store(mig_root)
                leg_hist = repo.history(ws, "F-0001")
                assert leg_hist["coverage"] == "legacy"
                ev0 = leg_hist["events"][0]
                assert ev0["author"] == "desconocido"
                assert ev0["session_id"] is None and ev0["session_name"] is None
                assert ev0["person"] is None and ev0["reason"] is None

                # Build authentic v1 backup archive (without authorship keys)
                v3_export = _bs.export_workspace(repo, ws)
                assert v3_export["schema"] == 3
                assert v3_export["records"][0]["history"][0]["author_kind"] is None
                v1_db = {
                    **v3_export,
                    "schema": 1,
                    "records": [
                        {**r, "history": [
                            {k: v for k, v in ev.items() if k not in ("author_kind", "session_id", "session_name")}
                            for ev in r["history"]
                        ]}
                        for r in v3_export["records"]
                    ],
                }
                v1_doc = {
                    "format": backup.FORMAT, "source_root": cut._root_key(mig_root),
                    "source_db": backup._database_id(repo), "source_key": repo.history_key.hex(),
                    "database": v1_db, "evidence": {},
                }
                v1_bytes = contract.dumps_exact(v1_doc, ensure_ascii=True).encode("ascii")
                v1_archive_dir.mkdir(mode=0o700)
                (v1_archive_dir / "workspace.json").write_bytes(v1_bytes)
                (v1_archive_dir / "workspace.json").chmod(0o600)
                (v1_archive_dir / "manifest.json").write_bytes(
                    _json.dumps({"format": backup.FORMAT, "sha256": hashlib.sha256(v1_bytes).hexdigest()}).encode("ascii")
                )
                (v1_archive_dir / "manifest.json").chmod(0o600)

                # Reject forged authorship keys inside schema 1 backup
                forged_v1 = {
                    **v1_db,
                    "records": [{**v1_db["records"][0], "history": [{**v1_db["records"][0]["history"][0], "author_kind": "session"}]}],
                }
                try:
                    _bs.restore_isolated(forged_v1, repo, "ignored", identity=("0" * 32, "0" * 64))
                except _bs.BackupStoreError as exc:
                    assert exc.code == "same_installation"
                # Restore authentic v1 archive into isolated DB and verify normalized v3 re-export
                admin_conn = postgres.connect(admin_base)
                try:
                    admin_conn.autocommit = True
                    admin_conn.execute(f'CREATE DATABASE "{v1_target_db}"')
                    admin_conn.execute(f'CREATE DATABASE "{target_db}"')
                    try:
                        with mock.patch.dict(os.environ, {"GEKKO_PG_DB": v1_target_db, "GEKKO_PG_SCHEMA": schema}):
                            _workspace(iso_v1_root, "restored-v1")
                            cut.init(iso_v1_root)
                            iso_v1_repo = cut.store(iso_v1_root)
                            try:
                                _bs.restore_isolated(forged_v1, iso_v1_repo, "bad", identity=("a" * 32, "b" * 64))
                            except _bs.BackupStoreError as exc:
                                assert exc.code == "archive_invalid"
                            else:
                                raise AssertionError("forged v1 authorship accepted")
                            assert backup.restore(iso_v1_root, "restored-v1", v1_archive_dir)["state"] == "restored"
                            iso_v1_repo = cut.store(iso_v1_root)
                            reexp = _bs.export_workspace(iso_v1_repo, "restored-v1")
                            assert reexp["schema"] == 3
                            assert reexp["records"][0]["history"] == v3_export["records"][0]["history"]
                            assert iso_v1_repo.history("restored-v1", "F-0001")["events"][0]["author"] == "desconocido"

                        # Now add mixed authorship events + live coord sessions/task + pending & uncertain mailbox deliveries
                        sess = coord.register_session(repo, ws, name="alpha1", model_tag="model-a")
                        sess_rec = coord.register_session(repo, ws, name="beta1", model_tag="model-a")
                        ledger.set_row(space, "F-0001", extra={"summary": "by-cli-none"}, expect=_fp(space, "F-0001"))
                        with ledger.web_intention("9" * 32, {"op": "test-web-073"}):
                            ledger.set_row(space, "F-0001", extra={"summary": "by-web"}, channel="web", expect=_fp(space, "F-0001"))
                        with mock.patch.dict(os.environ, {"GEKKO_SESSION_ID": sess["session_id"]}):
                            ledger.set_row(space, "F-0001", extra={"summary": "by-session"}, expect=_fp(space, "F-0001"))
                        coord.create_task(repo, ws, sess["session_id"], title="keep out of backup")
                        coord.send_message(repo, ws, sess["session_id"], to="beta1", body="pending-msg")
                        coord.send_message(repo, ws, sess["session_id"], to="beta1", body="uncertain-msg")
                        uncertain_tok = "a" * 32
                        claimed_unc = coord.claim_messages(repo, ws, sess_rec["session_id"], claim_token=uncertain_tok, limit=1)
                        assert len(claimed_unc["messages"]) == 1
                        st_src = coord.admin_status(repo, ws)
                        assert st_src["pending_deliveries"] == 1 and st_src["uncertain_deliveries"] == 1
                        # Bad authorship / web with session_id / cli with unknown session_id
                        for fn_call, expected_code in (
                            (lambda: repo.replace_snapshot(ws, [dict(ledger._load(space)[0])], channel="web", session_id=sess["session_id"]), "invalid_operation"),
                            (lambda: repo.replace_snapshot(ws, [dict(ledger._load(space)[0])], channel="cli", session_id="ses-" + "f" * 32), "invalid_session"),
                            (lambda: repo.replace_snapshot(ws, [dict(ledger._load(space)[0])], channel="cli", session_id="bad"), "invalid_session"),
                        ):
                            try:
                                fn_call()
                            except postgres.StoreError as exc:
                                assert exc.code == expected_code, exc.code
                            else:
                                raise AssertionError(f"expected {expected_code}")

                        src_hist = repo.history(ws, "F-0001")["events"]
                        assert [e["author"] for e in src_hist] == ["desconocido", "sin sesión", "web", "alpha1"]
                        assert src_hist[3]["session_id"] == sess["session_id"] and src_hist[3]["session_name"] == "alpha1"
                        assert all(e["person"] is None and e["reason"] is None for e in src_hist)

                        # Backup v3 must exclude coord_messages/coord_deliveries and restore 0 sessions/tasks/messages/deliveries
                        assert backup.backup(mig_root, ws, v2_archive_dir)["state"] == "backed_up"
                        raw_v3 = (v2_archive_dir / "workspace.json").read_text(encoding="ascii")
                        assert "coord_messages" not in raw_v3 and "coord_deliveries" not in raw_v3
                        assert "pending-msg" not in raw_v3 and "uncertain-msg" not in raw_v3
                        v3_doc = _json.loads(raw_v3)
                        assert v3_doc["database"]["schema"] == 3
                        v2_compat_db = {**v3_doc["database"], "schema": 2}
                        with mock.patch.dict(os.environ, {"GEKKO_PG_DB": target_db, "GEKKO_PG_SCHEMA": schema}):
                            _workspace(iso_v2_root, "restored-v3")
                            cut.init(iso_v2_root)
                            assert backup.restore(iso_v2_root, "restored-v3", v2_archive_dir)["state"] == "restored"
                            iso_v3_repo = cut.store(iso_v2_root)
                            assert iso_v3_repo.history("restored-v3", "F-0001")["events"] == src_hist
                            # Also verify schema 2 archive acceptance in restore_isolated
                            assert _bs.restore_isolated(v2_compat_db, iso_v3_repo, "restored-v2", identity=("c" * 32, "d" * 64)) == v2_compat_db["revision"]
                            assert iso_v3_repo.history("restored-v2", "F-0001")["events"] == src_hist
                            with postgres.connect(iso_v3_repo.config) as c2:
                                assert c2.execute(f'SELECT count(*) FROM "{schema}".coord_sessions').fetchone()[0] == 0
                                assert c2.execute(f'SELECT count(*) FROM "{schema}".coord_tasks').fetchone()[0] == 0
                                assert c2.execute(f'SELECT count(*) FROM "{schema}".coord_messages').fetchone()[0] == 0
                                assert c2.execute(f'SELECT count(*) FROM "{schema}".coord_deliveries').fetchone()[0] == 0

                        # Closing & purging in source leaves history authorship untouched and cleans closed deliveries/messages
                        coord.close_session(repo, ws, sess["session_id"])
                        coord.close_session(repo, ws, sess_rec["session_id"])
                        purged = coord.admin_purge(repo, ws)
                        assert purged["purged_sessions"] == 2
                        assert purged["purged_deliveries"] == 2
                        assert purged["purged_messages"] == 2
                        assert repo.history(ws, "F-0001")["events"] == src_hist
                        with postgres.connect(repo.config) as c_seq:
                            assert c_seq.execute(
                                f'SELECT next_message_seq FROM "{schema}".coord_workspace WHERE install_id=%s AND workspace=%s',
                                (install_id, ws),
                            ).fetchone()[0] == 3

                        # Corrupted authorship tuple in history raises history_incomplete
                        with postgres.connect(admin_base) as conn:
                            conn.execute(
                                f"UPDATE \"{schema}\".history SET author_kind='session', actor_session_id=NULL WHERE install_id=%s AND workspace=%s AND seq=4",
                                (install_id, ws),
                            )
                        try:
                            repo.history(ws, "F-0001")
                        except postgres.StoreError as exc:
                            assert exc.code == "history_incomplete"
                        else:
                            raise AssertionError("corrupt authorship tuple accepted")
                    finally:
                        admin_conn.execute(f'DROP DATABASE IF EXISTS "{v1_target_db}"')
                        admin_conn.execute(f'DROP DATABASE IF EXISTS "{target_db}"')
                finally:
                    admin_conn.close()
        finally:
            with postgres.connect(admin_base) as conn:
                conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
    finally:
        scratch.cleanup()

    # Dedicated v2 -> v3 upgrade test (durable pending -> provision -> check -> ready)
    v2_schema = f"gekko_v2_mig_{secrets.token_hex(6)}"
    v2_scratch = tempfile.TemporaryDirectory(prefix="gekko-073b-v2mig-")
    try:
        v2_root = Path(v2_scratch.name) / "v2"
        v2_install_id = secrets.token_hex(16)
        v2_hist_key = secrets.token_hex(32)
        v2_ws = "legacy-v2"
        v2_space = _workspace(v2_root, v2_ws, [{"id": "F-0001", "title": "v2 row", "status": "hypothesis"}])
        (v2_space.parent / "scope.txt").write_text("", encoding="utf-8")
        with postgres.connect(admin_base) as conn, conn.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{v2_schema}" AUTHORIZATION "{admin_base.user}"')
            cur.execute(f'REVOKE ALL ON SCHEMA "{v2_schema}" FROM PUBLIC')
            cur.execute(f'GRANT USAGE ON SCHEMA "{v2_schema}" TO "{runtime_base.user}"')
            cur.execute(f'CREATE TABLE "{v2_schema}".meta (install_id text PRIMARY KEY, schema_version integer NOT NULL)')
            cur.execute(f'INSERT INTO "{v2_schema}".meta VALUES (%s, 2)', (v2_install_id,))
            cur.execute(f'''CREATE TABLE "{v2_schema}".findings (
                install_id text NOT NULL, workspace text NOT NULL, finding_id text NOT NULL,
                ordinal bigint NOT NULL, revision bigint NOT NULL, payload text NOT NULL,
                head bigint NOT NULL, seal text NOT NULL, contract_generation integer NOT NULL,
                PRIMARY KEY (install_id, workspace, finding_id),
                UNIQUE (install_id, workspace, ordinal))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".workspace_state (
                install_id text NOT NULL, workspace text NOT NULL, revision bigint NOT NULL DEFAULT 0,
                migration_id text, source_digest text, PRIMARY KEY (install_id, workspace))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".history (
                install_id text NOT NULL, workspace text NOT NULL, finding_id text NOT NULL,
                seq bigint NOT NULL, occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                channel text NOT NULL, operation text NOT NULL, fields text NOT NULL,
                old_status text, new_status text, generation integer NOT NULL,
                previous_revision bigint, revision bigint NOT NULL,
                author_kind text, actor_session_id text, actor_session_name text,
                PRIMARY KEY (install_id, workspace, finding_id, seq))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".receipts (
                install_id text NOT NULL, workspace text NOT NULL, receipt_id text NOT NULL,
                payload text NOT NULL, PRIMARY KEY (install_id, workspace, receipt_id))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".effects (
                install_id text NOT NULL, workspace text NOT NULL, effect_id text NOT NULL,
                payload text NOT NULL, PRIMARY KEY (install_id, workspace))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".coord_sessions (
                install_id text NOT NULL, workspace text NOT NULL, session_id text NOT NULL,
                session_name text NOT NULL, server_fingerprint text, model_tag text,
                started_at timestamptz NOT NULL, heartbeat_until timestamptz NOT NULL,
                ended_at timestamptz, PRIMARY KEY (install_id, workspace, session_id))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".coord_tasks (
                install_id text NOT NULL, workspace text NOT NULL, task_id text NOT NULL,
                ordinal bigint NOT NULL, status text NOT NULL, title text NOT NULL,
                description text, note text, group_ref text,
                created_by_session_id text, created_by_name text,
                assigned_session_id text, assigned_session_name text,
                claim_seq bigint NOT NULL DEFAULT 0, lease_expires_at timestamptz,
                created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL,
                PRIMARY KEY (install_id, workspace, task_id),
                UNIQUE (install_id, workspace, ordinal))''')
            cur.execute(f'''CREATE TABLE "{v2_schema}".coord_workspace (
                install_id text NOT NULL, workspace text NOT NULL,
                next_task_ordinal bigint NOT NULL DEFAULT 1,
                next_claim_seq bigint NOT NULL DEFAULT 1,
                PRIMARY KEY (install_id, workspace))''')
            cur.execute(f'GRANT SELECT ON "{v2_schema}".meta TO "{runtime_base.user}"')
            for tbl in ("findings", "workspace_state", "history", "receipts", "effects",
                        "coord_sessions", "coord_tasks", "coord_workspace"):
                cur.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON "{v2_schema}".{tbl} TO "{runtime_base.user}"')
            cur.execute(f'INSERT INTO "{v2_schema}".coord_workspace VALUES (%s, %s, 7, 11)', (v2_install_id, v2_ws))
        try:
            v2_state = v2_root / cut.STATE
            v2_state.mkdir(mode=0o700, exist_ok=True)
            cut._write_state(v2_state / "findings-installation.json", {
                "id": v2_install_id, "root": cut._root_key(v2_root), "history_key": v2_hist_key,
                "connection": {
                    "socket_dir": runtime_base.socket_dir, "database": runtime_base.database,
                    "user": runtime_base.user, "schema": v2_schema, "password_env": runtime_base.password_env,
                },
            })
            v2_prev_gen = secrets.token_hex(16)
            cut._write_state(v2_state / "findings-generation.json", {
                "state": "ready", "generation": v2_prev_gen,
                "capabilities": {"backend": "postgresql", "row_read": 1, "row_write": 1, "schema": 2, "history": 1},
            })
            with mock.patch.dict(os.environ, {"GEKKO_PG_SCHEMA": v2_schema}):
                with mock.patch.object(postgres, "provision", side_effect=postgres.StoreError("unavailable")):
                    try:
                        cut.init(v2_root)
                    except postgres.StoreError as exc:
                        assert exc.code == "unavailable"
                    else:
                        raise AssertionError("expected provision failure on 2->3")
                assert cut._read_state(v2_state / "findings-generation.json") == {
                    "state": "pending", "upgrade": True, "target_schema": 3,
                }
                with mock.patch.object(postgres.Store, "check", side_effect=postgres.StoreError("permission")):
                    try:
                        cut.init(v2_root)
                    except postgres.StoreError as exc:
                        assert exc.code == "permission"
                    else:
                        raise AssertionError("expected post-DDL check failure on 2->3")
                assert cut._read_state(v2_state / "findings-generation.json") == {
                    "state": "pending", "upgrade": True, "target_schema": 3,
                }
                cut.init(v2_root)
                v2_ready = cut.compatibility_metadata(v2_root)
                assert v2_ready["state"] == "ready" and v2_ready["capabilities"]["schema"] == 3
                assert v2_ready["generation"] != v2_prev_gen
                cut.store(v2_root).check()
                with postgres.connect(admin_base) as conn:
                    row = conn.execute(
                        f'SELECT next_task_ordinal, next_claim_seq, next_message_seq FROM "{v2_schema}".coord_workspace WHERE install_id=%s AND workspace=%s',
                        (v2_install_id, v2_ws),
                    ).fetchone()
                    assert row == (7, 11, 1)
        finally:
            with postgres.connect(admin_base) as conn:
                conn.execute(f'DROP SCHEMA IF EXISTS "{v2_schema}" CASCADE')
    finally:
        v2_scratch.cleanup()
    print("acceptance OK: _schema_upgrade_and_backups_073")


def _expect_and_coord_state_073(root, repo):
    name = "coord-cli-073"
    path = _workspace(root, name, [{"id": "F-0001", "title": "base-title", "status": "hypothesis"}])
    cut.activate(root, name, cut.check(root, name)["source"])
    decoy_quote = "DECOY-QUOTE-SECRET-987654"
    decoy_corr = "DECOY-CORR-SECRET-123456"
    decoy_sum = "DECOY-SUMMARY-SECRET-456789"
    (path.parent / "proof.txt").write_text(f"{decoy_quote}\n", encoding="utf-8")
    qfile = path.parent / "q.txt"
    cfile = path.parent / "c.txt"
    qfile.write_bytes(f"{decoy_quote}\n".encode("utf-8"))
    cfile.write_bytes(f"{decoy_corr}\n".encode("utf-8"))
    q_before, c_before = qfile.read_bytes(), cfile.read_bytes()

    # list --expect vs plain list
    plain_list = cli("list", path)
    expect_list = cli("list", path, "--expect")
    fp_a = _fp(path, "F-0001")
    assert plain_list.returncode == 0 and fp_a not in plain_list.stdout
    assert expect_list.returncode == 0 and fp_a in expect_list.stdout

    # set without --expect fails closed, preserves --*-file byte-for-byte, no decoy leak
    no_exp = cli("set", path, "--id", "F-0001", "--status", "confirmed",
                 "--quote-file", "q.txt", "--corroboration-file", "c.txt", "--artifact", "proof.txt")
    assert no_exp.returncode != 0 and "expect_required" in no_exp.stderr
    assert decoy_quote not in no_exp.stderr and decoy_corr not in no_exp.stderr
    assert qfile.read_bytes() == q_before and cfile.read_bytes() == c_before
    assert repo.history(name, "F-0001")["events"] == []

    # A -> B -> A conflict: old fingerprint fp_a MUST be rejected as stale!
    assert cli("set", path, "--id", "F-0001", "--expect", fp_a, "--summary", decoy_sum).returncode == 0
    fp_b = _fp(path, "F-0001")
    assert fp_b != fp_a
    # Return to empty-summary (drop)
    ledger.set_row(path, "F-0001", drop=("summary",), expect=fp_b)
    fp_a2 = _fp(path, "F-0001")
    assert fp_a2 != fp_a
    events_before = repo.history(name, "F-0001")["events"]
    stale_aba = cli("set", path, "--id", "F-0001", "--expect", fp_a, "--status", "triaged",
                    "--quote-file", "q.txt", "--corroboration-file", "c.txt")
    assert stale_aba.returncode != 0 and "changed since it was displayed" in stale_aba.stderr
    assert decoy_quote not in stale_aba.stderr and decoy_corr not in stale_aba.stderr and decoy_sum not in stale_aba.stderr
    assert qfile.read_bytes() == q_before and cfile.read_bytes() == c_before
    assert repo.history(name, "F-0001")["events"] == events_before
    assert all(decoy_sum not in str(e) for e in events_before)

    # Narrative drop conflict & set_evidence require expect
    with ledger.web_intention("8" * 32, {"op": "ev-no-exp"}):
        _refused(lambda: media.set_evidence(path, "F-0001", status="triaged"), "expect_required")
    _refused(lambda: ledger.set_row(path, "F-0001", extra={"summary": "x"}), "expect_required")
    _refused(lambda: ledger.set_row(path, "F-0001", drop=("summary",), expect=fp_a), "stale")

    # Web HTTP 409 preserves edited fields in form response
    ctx = Ctx(root, 4997, True)
    edit_form = form_with(request(ctx, f"/w/{name}/f/1", "editar=1")[2], "/editar")
    # Advance row behind the web form's back
    ledger.set_row(path, "F-0001", extra={"title": "concurrent-winner"}, expect=fp_a2)
    status_code, _, body = request(
        ctx, edit_form["action"], method="POST",
        body=urlencode({**edit_form["fields"], "accion": "guardar", "resumen": "kept-in-form"}).encode(),
    )
    assert status_code == 409 and "kept-in-form" in body

    # GEKKO_COORD_STATE enforcement across CLI mutations (even while PG is healthy!)
    state_file = root / cut.STATE / "coord-test.json"
    def run_cli(env_extra, *cmd_args):
        env = {**os.environ, **env_extra}
        return subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve().parent / "findings.py"), *cmd_args],
            env=env, capture_output=True, text=True, timeout=15,
        )

    cur_fp = _fp(path, "F-0001")
    for label, content, expected_code in (
        ("degraded", {"v": 1, "state": "degraded", "workspace": name, "reason": "unavailable", "requested_name": None}, "coord_degraded"),
        ("expired", {"v": 1, "state": "expired", "workspace": name, "reason": "session_expired", "previous_session_id": "ses-" + "1" * 32, "session_name": "s1"}, "session_expired"),
        ("wrong-ws", {"v": 1, "state": "active", "workspace": "other-ws", "session_id": "ses-" + "2" * 32, "session_name": "s2"}, "invalid_session"),
    ):
        coord.write_state_file(state_file, content)
        for sub_args in (
            ("add", "--ledger", str(path), "--title", "blocked", "--severity", "low", "--target", "x"),
            ("set", "--ledger", str(path), "--id", "F-0001", "--expect", cur_fp, "--status", "triaged",
             "--quote-file", "q.txt", "--corroboration-file", "c.txt"),
            ("recover-effects", "--ledger", str(path)),
            ("comment", "add", "--ledger", str(path), "--id", "F-0001", "--text", "blocked"),
        ):
            res = run_cli({"GEKKO_COORD_STATE": str(state_file)}, *sub_args)
            assert res.returncode != 0 and expected_code in res.stderr, (label, sub_args, res.stderr)
            assert decoy_quote not in res.stderr and decoy_corr not in res.stderr
        assert qfile.read_bytes() == q_before and cfile.read_bytes() == c_before

    # Corrupt JSON and unsafe 0644 permissions block with coord_degraded
    state_file.write_text("{not-json", encoding="utf-8")
    os.chmod(state_file, 0o600)
    assert "coord_degraded" in run_cli({"GEKKO_COORD_STATE": str(state_file)}, "add", "--ledger", str(path), "--title", "x", "--severity", "low", "--target", "t").stderr
    coord.write_state_file(state_file, {"v": 1, "state": "not_configured", "workspace": name})
    os.chmod(state_file, 0o644)
    assert "coord_degraded" in run_cli({"GEKKO_COORD_STATE": str(state_file)}, "add", "--ledger", str(path), "--title", "x", "--severity", "low", "--target", "t").stderr

    # Active live session records author = session_name; closing it flips to session_expired
    sess = coord.register_session(repo, name, name="pi-one")
    coord.write_state_file(state_file, {
        "v": 1, "state": "active", "workspace": name,
        "session_id": sess["session_id"], "session_name": sess["session_name"],
    })
    assert run_cli({"GEKKO_COORD_STATE": str(state_file)}, "set", "--ledger", str(path), "--id", "F-0001",
                   "--expect", cur_fp, "--status", "triaged").returncode == 0
    # Standalone CLI without GEKKO_COORD_STATE records "sin sesión"
    env_clean = {k: v for k, v in os.environ.items() if k not in ("GEKKO_COORD_STATE", "GEKKO_SESSION_ID")}
    assert subprocess.run(
        [sys.executable, "-I", "-B", str(Path(__file__).resolve().parent / "findings.py"),
         "set", "--ledger", str(path), "--id", "F-0001", "--expect", _fp(path, "F-0001"), "--summary", "solo"],
        env=env_clean, capture_output=True, text=True, timeout=15,
    ).returncode == 0
    hist = repo.history(name, "F-0001")["events"]
    assert hist[-2]["author"] == "pi-one" and hist[-2]["session_id"] == sess["session_id"] and hist[-2]["channel"] == "cli"
    assert hist[-1]["author"] == "sin sesión" and hist[-1]["session_id"] is None and hist[-1]["channel"] == "cli"
    assert all(e["person"] is None and e["reason"] is None for e in hist)

    coord.close_session(repo, name, sess["session_id"])
    closed_res = run_cli({"GEKKO_COORD_STATE": str(state_file)}, "set", "--ledger", str(path), "--id", "F-0001",
                         "--expect", _fp(path, "F-0001"), "--summary", "after-close")
    assert closed_res.returncode != 0 and "session_expired" in closed_res.stderr

    # B8 (AC18): apply_proposal and undo_proposal on active PostgreSQL
    from findings_web_pkg.chat import append_event, apply_proposal, read_history, undo_proposal
    ws_dir = path.parent
    turn1 = {
        "v": 1, "t": "turno", "id": "turn-073-1", "hora": "2026-12-22T00:00:00Z",
        "pregunta": "Propon resumen", "respuesta": "Propuesta lista", "salida": False, "estado": "ok",
        "propuestas": [{"id": "p-073-1", "campo": "summary", "valor": "resumen propuesto 1"}],
    }
    assert append_event(ws_dir, "F-0001", turn1) == ""
    stale_fp = _fp(path, "F-0001")
    row_before = ledger._load(path)[0]
    hist_before = repo.history(name, "F-0001")["events"]
    ledger.set_row(path, "F-0001", extra={"summary": "edicion intermedia"}, expect=stale_fp)
    mid_fp = _fp(path, "F-0001")
    hist_mid = repo.history(name, "F-0001")["events"]
    assert len(hist_mid) == len(hist_before) + 1
    # Stale apply_proposal returns (409, ...) without altering row or history
    with ledger.web_intention(secrets.token_hex(16), {"action": "proposal", "id": "p-073-1", "attempt": "stale"}):
        stale_apply = apply_proposal(ws_dir, 1, row_before, read_history(ws_dir, "F-0001"), "p-073-1", stale_fp)
    assert stale_apply is not None and stale_apply[0] == 409, stale_apply
    assert _fp(path, "F-0001") == mid_fp and len(repo.history(name, "F-0001")["events"]) == len(hist_mid)
    # Current apply_proposal succeeds and logs operation="proposal", channel="web", author="web", person=None
    row_mid = ledger._load(path)[0]
    with ledger.web_intention(secrets.token_hex(16), {"action": "proposal", "id": "p-073-1", "attempt": "ok"}):
        res_apply1 = apply_proposal(ws_dir, 1, row_mid, read_history(ws_dir, "F-0001"), "p-073-1", mid_fp)
    assert res_apply1 is None, res_apply1
    hist_after_apply = repo.history(name, "F-0001")["events"]
    assert len(hist_after_apply) == len(hist_mid) + 1
    ev_prop = hist_after_apply[-1]
    assert ev_prop["operation"] == "proposal" and ev_prop["channel"] == "web" and ev_prop["author"] == "web" and ev_prop["person"] is None
    applied_fp = _fp(path, "F-0001")
    # Concurrent edit invalidates undo_proposal -> (409, ...) without altering row or history
    ledger.set_row(path, "F-0001", extra={"summary": "edicion concurrente"}, expect=applied_fp)
    after_conc_fp = _fp(path, "F-0001")
    hist_conc = repo.history(name, "F-0001")["events"]
    with ledger.web_intention(secrets.token_hex(16), {"action": "undo", "id": "p-073-1", "attempt": "stale"}):
        stale_undo = undo_proposal(ws_dir, 1, ledger._load(path)[0], read_history(ws_dir, "F-0001"), "p-073-1", after_conc_fp)
    assert stale_undo is not None and stale_undo[0] == 409, stale_undo
    assert _fp(path, "F-0001") == after_conc_fp and len(repo.history(name, "F-0001")["events"]) == len(hist_conc)
    # Second proposal: apply + undo with matching fingerprint succeeds and logs operation="undo"
    turn2 = {
        "v": 1, "t": "turno", "id": "turn-073-2", "hora": "2026-12-22T00:01:00Z",
        "pregunta": "Otra propuesta", "respuesta": "Segunda lista", "salida": False, "estado": "ok",
        "propuestas": [{"id": "p-073-2", "campo": "summary", "valor": "resumen propuesto 2"}],
    }
    assert append_event(ws_dir, "F-0001", turn2) == ""
    with ledger.web_intention(secrets.token_hex(16), {"action": "proposal", "id": "p-073-2", "attempt": "ok"}):
        assert apply_proposal(ws_dir, 1, ledger._load(path)[0], read_history(ws_dir, "F-0001"), "p-073-2", after_conc_fp) is None
    applied2_fp = _fp(path, "F-0001")
    hist_apply2 = repo.history(name, "F-0001")["events"]
    with ledger.web_intention(secrets.token_hex(16), {"action": "undo", "id": "p-073-2", "attempt": "ok"}):
        assert undo_proposal(ws_dir, 1, ledger._load(path)[0], read_history(ws_dir, "F-0001"), "p-073-2", applied2_fp) is None
    hist_after_undo = repo.history(name, "F-0001")["events"]
    assert len(hist_after_undo) == len(hist_apply2) + 1
    ev_undo = hist_after_undo[-1]
    assert ev_undo["operation"] == "undo" and ev_undo["channel"] == "web" and ev_undo["author"] == "web" and ev_undo["person"] is None
    assert ledger._load(path)[0]["summary"] == "edicion concurrente"

    print("acceptance OK: _expect_and_coord_state_073")


def _screenshots_100(root, repo):
    """REQ-LED-031 against a real PostgreSQL: `add|set --screenshot` stage the image effect, the replay key binds the bytes."""
    name = "shots-100"
    path = _workspace(root, name, [{"id": "F-0001", "title": "base", "status": "hypothesis", "severity": "low"}])
    cut.activate(root, name, cut.check(root, name)["source"])
    ws = path.parent
    first, second = media.prepare_images([selftest_png(11, 11), selftest_png(12, 12)])
    (ws / "one.png").write_bytes(selftest_png(11, 11))
    (ws / "two.png").write_bytes(selftest_png(12, 12))
    (ws / "proof.txt").write_text("HTTP/1.1 200 OK admin panel exposed\n", encoding="utf-8")
    rid = "shots100-request-0001"
    added = cli("add", path, "--request-id", rid, "--title", "con captura", "--target", "10.0.0.5", "--severity", "low",
                "--screenshot", "one.png", "--screenshot-caption", "Panel expuesto")
    assert added.returncode == 0, added.stderr
    fid = added.stdout.strip()
    rows = {row["id"]: row for row in ledger._load(path)[0]}
    shots = rows[fid]["evidence"]["screenshots"]
    assert [x["sha256"] for x in shots] == [first.sha256] and shots[0]["via"] == "cli" and shots[0]["pie"] == "Panel expuesto"
    index = (ws / "evidencia" / "galeria.jsonl").read_text(encoding="utf-8")
    assert '"via":"cli"' in index and first.sha256 in index
    # the same request-id with the same intention replays; with another image it fails closed
    replay = cli("add", path, "--request-id", rid, "--title", "con captura", "--target", "10.0.0.5", "--severity", "low",
                 "--screenshot", "one.png", "--screenshot-caption", "Panel expuesto")
    assert replay.returncode == 0 and replay.stdout.strip() == fid
    swapped = cli("add", path, "--request-id", rid, "--title", "con captura", "--target", "10.0.0.5", "--severity", "low",
                  "--screenshot", "two.png", "--screenshot-caption", "Panel expuesto")
    assert swapped.returncode != 0 and "request_key_conflict" in swapped.stderr
    assert second.sha256 not in (ws / "evidencia" / "galeria.jsonl").read_text(encoding="utf-8")
    # set --expect --screenshot
    refused = cli("set", path, "--id", fid, "--expect", _fp(path, fid), "--status", "confirmed", "--screenshot", "two.png")
    assert refused.returncode != 0 and second.sha256 not in (ws / "evidencia" / "galeria.jsonl").read_text(encoding="utf-8")
    attached = cli("set", path, "--id", fid, "--expect", _fp(path, fid), "--status", "triaged", "--screenshot", "two.png")
    assert attached.returncode == 0, attached.stderr
    shots = {row["id"]: row for row in ledger._load(path)[0]}[fid]["evidence"]["screenshots"]
    assert [x["sha256"] for x in shots] == [first.sha256, second.sha256] and shots[1]["via"] == "cli"
    ctx = Ctx(root, 4998, True)
    page = request(ctx, f"/w/{name}/f/2")[2]
    gallery = request(ctx, f"/w/{name}/galeria")[2]
    assert first.sha256[:12] in page and second.sha256[:12] in page and first.sha256[:12] in gallery
    # the technical report carries the finding only once it is confirmed
    assert "con captura" not in cli("render", path, "--tipo", "tecnico").stdout
    done = cli("set", path, "--id", fid, "--expect", _fp(path, fid), "--status", "confirmed", "--artifact", "proof.txt",
               "--quote", "admin panel exposed", "--corroboration", "captura y respuesta coinciden")
    assert done.returncode == 0, done.stderr
    assert "con captura" in cli("render", path, "--tipo", "tecnico").stdout
    print("acceptance OK: _screenshots_100")


def _run(root):
    assert cut.status(root)["state"] == "ready"
    fixture = [{"id": "F-0001", "title": "fixture", "status": "hypothesis"}]
    path = _workspace(root, "legacy", fixture)
    assert cut.status(root, "legacy").get("pending") == "workspace"
    assert read_ledger(root, "legacy").can_migrate
    generation = root / cut.STATE / "findings-generation.json"
    ready = cut._read_state(generation)
    try:
        for intent, cause in (({"initial": "a" * 32}, "installation"), ({"upgrade": True}, "installation"),
                              ({"cut": "b" * 32}, "cut")):
            cut._write_state(generation, {"state": "pending", **intent})
            assert cut.status(root, "legacy").get("pending") == cause
            pending = read_ledger(root, "legacy")
            assert not pending.can_migrate and ("--postgres-status" if cause == "installation" else "corte") in pending.error
    finally:
        cut._write_state(generation, ready)
    source = cut.check(root, "legacy")
    archived = path.parent / cut.CUT / "legacy.jsonl"
    before = path.read_bytes(), path.stat().st_mode, path.stat().st_ino
    cut.activate(root, "legacy", source["source"])
    assert path.is_dir() and before == (archived.read_bytes(), archived.stat().st_mode, archived.stat().st_ino)
    repository = cut.store(root)
    _reviewed_activation(root, repository, fixture)
    _unsupported_exchange(root, repository, fixture)
    old = ledger.fingerprint(ledger._load(path)[0])
    start = Barrier(2)

    def edit(value):
        start.wait(timeout=5)
        try:
            ledger.set_row(path, "F-0001", extra={"title": value}, expect=old)
        except io_safe.Refusal as exc:
            return exc.kind
        return "saved"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(edit, ["left", "right"])) == ["saved", "stale"]
    current = ledger._load(path)[0]
    history = repository.history("legacy", "F-0001")
    assert history["coverage"] == "legacy" and len(history["events"]) == 1
    assert history["events"][0]["fields"] == ["title"]
    assert history["events"][0]["operation"] == "edit"
    assert current["title"] in ("left", "right")
    assert read_ledger(root, "legacy").rows[0][1] == current
    cut.activate(root, "legacy", source["source"])
    assert ledger._load(path)[0] == current
    _attachment_effects(root, repository)
    _web_receipts(root, repository)
    _history_discontinuity(root, repository)

    empty = _workspace(root, "blank")
    cut.activate(root, "blank", "new")
    assert empty.is_dir() and ledger._load(empty) == []
    args = SimpleNamespace(ledger=str(empty), title="one intention", target="fixture", severity="info",
                           status="hypothesis", command="", output="", repro=[], kb=[], request_id="test-request-0001")
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
        ledger.cmd_add(args)
        ledger.cmd_add(args)
        assert out.getvalue().splitlines() == ["F-0001", "F-0001"]
        args.title = "different intention"
        try:
            ledger.cmd_add(args)
        except SystemExit as exc:
            assert "request_key_conflict" in str(exc)
        else:
            raise AssertionError("a different request reused the key")
    assert len(ledger._load(empty)) == 1 and len(repository.history("blank", "F-0001")["events"]) == 1
    _ordered_history(root, repository, empty, "F-0001")
    _migration_preflight(root, repository, dict(ledger._load(empty)[0]))
    (empty.parent / "proof.txt").write_text("prueba sintética", encoding="utf-8")
    web_fields = {"title": "desde biblioteca", "target": "fixture", "severity": "low",
                  "artifact": "proof.txt", "quote": "prueba sintética"}
    for _ in range(2):
        with ledger.web_intention("1" * 32, {"operation": "library", "fields": web_fields}):
            assert ledger.add_row(empty, web_fields, web=True) == "F-0002"
    library = repository.history("blank", "F-0002")["events"]
    assert len(library) == 1 and library[0]["channel"] == "web" and library[0]["operation"] == "library"

    legacy_extension = {**fixture[0], "schema_version": True}
    issued_v1 = dict(ledger._load(empty)[0])
    issued_v1["id"] = "F-0002"
    provenance_path = _workspace(root, "provenance", [legacy_extension, issued_v1])
    source_bytes = provenance_path.read_bytes()
    origin = "file:" + hashlib.sha256(source_bytes).hexdigest()
    proof = {
        "source": origin,
        "lines": {
            "1": {"generation": "legacy-extension", "evidence_sha256": "a" * 64},
            "2": {"generation": "v1", "evidence_sha256": "b" * 64},
        },
    }
    _refused(lambda: cut.check(root, "provenance"), "migration_source")
    _refused(lambda: cut.check(root, "provenance", {**proof, "source": "file:" + "0" * 64}), "invalid_provenance")
    _refused(lambda: cut.check(root, "provenance", {**proof, "lines": {"1": {"generation": "legacy-extension"}}}),
             "invalid_provenance")
    assert cut.check(root, "provenance", proof)["rows"] == 2
    cut.activate(root, "provenance", origin, proof)
    stored_legacy = ledger._load(provenance_path)[0]
    assert stored_legacy["schema_version"] is True and stored_legacy.contract_generation == 0
    ledger.set_row(provenance_path, stored_legacy["id"], status="triaged", expect=_fp(provenance_path, stored_legacy["id"]))
    assert repository.history("provenance", stored_legacy["id"])["events"][0]["generation"] == 0
    cut.activate(root, "provenance", origin)

    profile = root / cut.STATE / "findings-installation.json"
    original = cut._read_state(profile)
    try:
        cut._write_state(profile, {k: v for k, v in original.items() if k != "history_key"})
        _refused(lambda: ledger.set_row(path, "F-0001", status="triaged"), "history_key_missing")
    finally:
        cut._write_state(profile, original)
    assert ledger._load(path)[0] == current
    _backup_restore(root, repository, path)
    current = ledger._load(path)[0]

    ctx = multiprocessing.get_context("fork")
    old_writer = _legacy_module()
    common = ("before_pending", "after_pending", "before_commit", "after_commit", "after_ready")
    cases = [(point, fixture) for point in (*common, "before_exchange", "after_exchange")]
    cases.extend((point, None) for point in (*common, "before_barrier", "after_barrier"))
    for point, legacy in cases:
        name = point.replace("_", "-") + ("-new" if legacy is None else "-legacy")
        target = _workspace(root, name, legacy)
        token = cut.check(root, name)["source"]
        previous = cut.compatibility_metadata(root)
        allowed = point in {"before_pending", "after_pending", "before_exchange", "before_barrier"}
        assert _interruption(ctx, old_writer, root, name, target, token, point) == allowed
        assert _old_write(old_writer, target) == allowed
        committed = point in {"after_commit", "after_ready"}
        assert bool(repository.import_receipt(name)) == committed
        if allowed:
            _refused(lambda: cut.activate(root, name, token), "source_changed")
            token = cut.check(root, name)["source"]
            expected = old_writer._load(target)
            assert len(expected) == len(legacy or ()) + 2
            archive_preimage = target.read_bytes(), target.stat().st_ino, target.stat().st_mode
        else:
            assert target.is_dir()
            expected = legacy or []
            archive_preimage = None
            if not committed:
                _refused(lambda: ledger._load(target), "cut_inconsistent")
                assert read_ledger(root, name).error
        observed = cut.compatibility_metadata(root)
        if point == "before_pending":
            assert observed == previous
        elif point == "after_ready":
            assert observed["generation"] != previous["generation"]
        else:
            assert observed == {"state": "pending"}
            with contextlib.ExitStack() as stack:
                _refused(lambda: stack.enter_context(cut.profile_compatibility(root, updating=True)),
                         "compatibility_unverified")
        cut.activate(root, name, token)
        assert repository.snapshot(name)[0] == expected
        assert not _old_write(old_writer, target)
        if archive_preimage:
            original = target.parent / cut.CUT / "legacy.jsonl"
            assert (original.read_bytes(), original.stat().st_ino, original.stat().st_mode) == archive_preimage
        if expected:
            assert repository.history(name, "F-0001")["events"] == []

    active = repository.config
    if active.user != cut.config(admin=True).user:
        with postgres.connect(cut.config(admin=True)) as admin:
            admin.execute(f'REVOKE UPDATE ON "{active.schema}".findings FROM "{active.user}"')
        try:
            assert cut.status(root)["state"] == "permission"
        finally:
            with postgres.connect(cut.config(admin=True)) as admin:
                admin.execute(f'GRANT UPDATE ON "{active.schema}".findings TO "{active.user}"')
    with postgres.connect(cut.config(admin=True)) as admin:
        admin.execute(f'UPDATE "{active.schema}".meta SET schema_version=%s', (postgres.SCHEMA_VERSION + 1,))
    try:
        assert cut.status(root)["state"] == "schema_incompatible"
        try:
            cut.init(root)
        except postgres.StoreError as exc:
            assert exc.code == "schema_incompatible"
        else:
            raise AssertionError("initialization accepted a future schema")
    finally:
        with postgres.connect(cut.config(admin=True)) as admin:
            admin.execute(f'UPDATE "{active.schema}".meta SET schema_version=%s', (postgres.SCHEMA_VERSION,))
    _schema_upgrade_and_backups_073(root)
    _expect_and_coord_state_073(root, repository)
    _screenshots_100(root, repository)
    assert ledger._load(path)[0] == current
    print("PostgreSQL selftest OK: cut, interrupted cut, separate roles, receipt replay, history, schema v3, authorship and concurrent edit")


def main():
    if os.environ.get("GEKKO_PG_TEST") != "disposable":
        raise SystemExit("GEKKO_PG_TEST=disposable requiere un PostgreSQL local descartable")
    schema = "gekko_test_" + secrets.token_hex(8)
    with tempfile.TemporaryDirectory(prefix="gekko-pg-selftest-") as scratch, mock.patch.dict(os.environ, {"GEKKO_PG_SCHEMA": schema}):
        root = Path(scratch)
        cut.init(root)
        try:
            _run(root)
            run_pg_acceptance(root, cut.store(root))
            setup_acceptance()
        finally:
            # This name is unique to this process and never comes from configuration.
            with postgres.connect(cut.config(admin=True)) as conn:
                conn.execute(f'DROP SCHEMA "{schema}" CASCADE')


if __name__ == "__main__":
    main()
