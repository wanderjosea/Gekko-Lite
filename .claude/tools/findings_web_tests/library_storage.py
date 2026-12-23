"""Library snapshots, batch updates and authorized writers."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from unittest import mock

from findings import Refusal
from findings_web_pkg.core import HERE


def selftest_library_storage(ok, tmp: Path) -> None:
    """A1 storage cases; all files are synthetic and confined to the selftest temporary root."""
    try:
        from findings_pkg import library
    except ImportError:
        ok("REQ-RPT-111", False, "A1 storage API is not implemented")
        return
    from concurrent.futures import ThreadPoolExecutor

    def refused(call):
        try:
            call()
        except Refusal:
            return True
        return False

    def entry(title, **fields):
        return {"title": title, **fields}

    ok("REQ-RPT-111", library.LIBRARY_MAX == 500 and library.LIBRARY_ENTRY_MAX == 64 * 1024
       and set(library.LIBRARY_FIELDS) == {"title", "severity", "summary", "impact", "remediation", "cwe",
                                         "cvss_vector", "references", "remediation_term"},
       "065a: pin the approved entry count, byte cap and closed catalog schema")
    cfg, home = tmp / "library-xdg", tmp / "library-home"
    cfg.mkdir(); home.mkdir()
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(cfg), "HOME": str(home)}):
        ok("REQ-RPT-111", library.load_library() == ([], []) and not (cfg / "gekko" / "hallazgos").exists()
           and library._root(None) == cfg, "absent absolute-XDG store reads empty without creating directories")
        one = entry("Synthetic entry", summary="Synthetic summary", severity="low")
        ident = library.save_library_entry(one)
        path = cfg / "gekko" / "hallazgos" / f"{ident}.json"
        rows, notices = library.load_library()
        stored = json.loads(path.read_text(encoding="utf-8"))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        ok("REQ-RPT-111", re.fullmatch(r"[0-9a-f]{16}", ident) and rows == [{"id": ident, "_expect": digest, **one}]
           and notices == [] and (path.parent.stat().st_mode & 0o777) == 0o700
           and (path.stat().st_mode & 0o777) == 0o600 and "id" not in stored and "_expect" not in stored
           and "Synthetic entry" not in path.name,
           "opaque ID, closed persisted object and 0700/0600 store modes")
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "relative", "HOME": str(home)}):
            ok("REQ-RPT-111", library._root(None) == home / ".config", "relative XDG falls back to HOME/.config")

        named_root = tmp / "library-named"
        named = library.save_library_entry(entry("  Preserve title spaces  "), root=named_root)
        named_dir = named_root / "gekko" / "hallazgos"
        (named_dir / "private-secret-name.json").write_text('{"title":"not loaded"}', encoding="utf-8")
        (named_dir / f".{('a' * 16)}.json.deadbeef.tmp").write_text("temporary", encoding="utf-8")
        named_rows, named_notices = library.load_library(named_root)
        ok("REQ-RPT-111", named_rows == [{"id": named, "_expect": hashlib.sha256((named_dir / f"{named}.json").read_bytes()).hexdigest(),
                                              "title": "  Preserve title spaces  "}]
           and len(named_notices) == 1 and "1" in named_notices[0]
           and "private-secret-name" not in named_notices[0] and "deadbeef" not in named_notices[0]
           and "not loaded" not in named_notices[0],
           "unknown filenames produce only a generic count notice; exact replace_file temp names are excluded")

        invalid = (entry("x" * 201), entry("   "), entry("two\nlines"), entry("bidi\u202e"), entry("unknown", target="x"),
                   entry("bad severity", severity="urgent"), entry("bad cwe", cwe="CWE-x"),
                   entry("empty refs", references=[]), entry("control", summary="safe\u200btext"),
                   entry("bad band", severity="low", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        ok("REQ-RPT-111", all(refused(lambda v=v: library.validate_entry(v)) for v in invalid)
           and refused(lambda: library._entry_from_bytes(b'{"title":"a","title":"b"}'))
           and refused(lambda: library._entry_from_bytes(b'{"title":"a","severity":NaN}')),
           "schema rejects blank-only titles and invalid fields; controls, bounds, CVSS mismatch, duplicate keys and nonstandard JSON fail closed")
        before = len(list((cfg / "gekko" / "hallazgos").glob("*.json")))
        oversize = refused(lambda: library.save_library_entry(entry("oversized", summary="x" * library.LIBRARY_ENTRY_MAX)))
        ok("REQ-RPT-111", oversize and len(list((cfg / "gekko" / "hallazgos").glob("*.json"))) == before,
           "serialized entries over 64 KiB are rejected without a file")

        outside, linked = tmp / "library-outside", tmp / "library-link-root"
        outside.mkdir(); linked.mkdir(); (linked / "gekko").mkdir()
        (linked / "gekko" / "hallazgos").symlink_to(outside, target_is_directory=True)
        ok("REQ-RPT-111", refused(lambda: library.load_library(linked)), "unsafe directory link is refused, not treated as absent")
        loop_root = tmp / "library-loop"
        loop_root.mkdir(); (loop_root / "gekko").mkdir()
        (loop_root / "gekko" / "hallazgos").symlink_to("hallazgos", target_is_directory=True)
        ok("REQ-RPT-111", refused(lambda: library.save_library_entry(entry("No loop write"), root=loop_root)),
           "a cyclic library path fails closed before writing")
        base = cfg / "gekko" / "hallazgos"
        (base / ("a" * 16 + ".json")).write_text('{"title":"broken"', encoding="utf-8")
        os.mkfifo(base / ("b" * 16 + ".json")); (base / ("c" * 16 + ".json")).mkdir()
        (base / ("d" * 16 + ".json")).symlink_to(path)
        (base / ("e" * 16 + ".json")).write_bytes(b'{"title":"too large"}' + b" " * library.LIBRARY_ENTRY_MAX)
        (base / ("f" * 16 + ".json")).write_text('{"title":"invalid schema","target":"hidden"}', encoding="utf-8")
        rows, notices = library.load_library(cfg)
        ok("REQ-RPT-111", len(rows) == 1 and {n[:16] for n in notices} == {c * 16 for c in "abcdef"}
           and all("Synthetic summary" not in note and "hidden" not in note for note in notices),
           "corrupt schema, oversize, symlink, FIFO and directory entries skip with ID-only notices")
        with mock.patch.object(library.io_safe, "owner_ok", side_effect=(True, True, False)):
            ok("REQ-RPT-111", refused(lambda: library._read_entry(cfg, f"{ident}.json")),
               "owner mismatch on an entry read is refused by web_open")

        snapshot_root = tmp / "library-snapshot"
        first = library._directory(snapshot_root, create=True)
        stale = library._directory(snapshot_root)
        same_inode = os.fstat(first).st_ino == os.fstat(stale).st_ino
        library.io_safe.fcntl.flock(first, library.io_safe.fcntl.LOCK_EX)
        seed_name = "e" * 16 + ".json"
        seed_fd = os.open(seed_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=first)
        try:
            os.write(seed_fd, b'{"title":"Snapshot duplicate"}')
        finally:
            os.close(seed_fd)
            os.close(first)  # releases the seed writer's lock; `stale` was opened while the directory was empty
        with mock.patch.object(library, "_directory", return_value=stale):
            stale_duplicate_refused = refused(lambda: library.save_library_entry(entry("Snapshot duplicate"), root=snapshot_root))
        ok("REQ-RPT-111", same_inode and stale_duplicate_refused and len(library.load_library(snapshot_root)[0]) == 1,
           "a descriptor opened before a write gets a fresh post-lock directory snapshot for title uniqueness")

        cap_root = tmp / "library-cap"
        fd = library._directory(cap_root, create=True)
        try:
            for i in range(library.LIBRARY_MAX):
                name = f"{i:016x}.json"
                file_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
                try: os.write(file_fd, json.dumps({"title": f"Entry {i}"}).encode())
                finally: os.close(file_fd)
        finally: os.close(fd)
        old = cap_root / "gekko" / "hallazgos" / ("0" * 16 + ".json")
        edit = library.save_library_entry(entry("Edited at cap"), "0" * 16, hashlib.sha256(old.read_bytes()).hexdigest(), root=cap_root)
        no_retention = []
        with mock.patch.object(library, "_root", return_value=cap_root):
            create_blocked = refused(lambda: library.save_library_many(
                [entry("No capacity")], before_first_write=lambda entry_id: no_retention.append(entry_id)))
        ok("REQ-RPT-111", edit == "0" * 16 and create_blocked and not no_retention
           and len(list(old.parent.glob("*.json"))) == library.LIBRARY_MAX,
           "500-entry boundary blocks create under lock but permits edit at capacity")

        race_root = tmp / "library-race"
        def create_same(): return library.save_library_entry(entry("Same title"), root=race_root)
        def capture(call):
            try: return call()
            except Refusal: return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: capture(create_same), range(2)))
        ok("REQ-RPT-111", sum(value is not None for value in outcomes) == 1 and len(library.load_library(race_root)[0]) == 1,
           "concurrent equivalent titles serialize and persist one entry")

        repo_cfg = HERE.parents[1] / ".test-library-xdg"
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(repo_cfg), "HOME": str(home)}):
            ok("REQ-RPT-111", refused(lambda: library.save_library_entry(entry("No repository writes")))
               and not repo_cfg.exists(), "store resolving inside module repo is rejected before writing")


def selftest_library_batch(ok, tmp: Path) -> None:
    """A6 batch writes, the retention trail and handled rollback; synthetic files only."""
    import stat as st
    from findings_pkg import library
    from findings_web_pkg.core import NAME_RE, valid_name

    if not hasattr(library, "append_retention"):
        ok("REQ-RPT-111", False, "A6 append_retention API is not implemented")
        return

    def entry(title): return {"title": title}
    def refused(call):
        try: call()
        except Refusal as error: return error
        return None
    def record(entry_id, **changes):
        return {"entry_id": entry_id, "line": 3, "finding_id": "F-0003", "date": "2026-01-02T03:04:05Z"} | changes
    def trail_of(repo, name="synthetic"): return repo / ".gekko-state" / "biblioteca" / f"{name}.jsonl"
    trail_flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    refused_text = "No se pudo anotar de qué workspace salió esta entrada. No se guardó nada."
    orphan_literal = "No se pudo guardar la entrada. El rastro de retención puede haber quedado anotado; no se creó la entrada."

    root = tmp / "library-batch"
    fds = []
    real_replace = library.replace_file
    def tracked_replace(fd, *args, **kwargs):
        fds.append(fd)
        return real_replace(fd, *args, **kwargs)
    with mock.patch.object(library, "_root", return_value=root), \
         mock.patch.object(library, "replace_file", side_effect=tracked_replace):
        ids = library.save_library_many([(entry("Batch one"), None, "ninguno"), (entry("Batch two"), None, "ninguno")])
    rows, notices = library.load_library(root)
    ok("REQ-RPT-111", len(ids) == 2 and len({row["id"] for row in rows}) == 2 and notices == []
       and len(fds) == 2 and len(set(fds)) == 1,
       "batch writes use one locked directory descriptor")

    # The real trail helper as the callback: it gets the ID the entry will have, under the lock, before the entry exists.
    save_root, repo = tmp / "library-batch-trail", tmp / "library-batch-repo"
    repo.mkdir()
    seen_ids, locked, empty_before, opened = [], [], [], []
    real_open = library.io_safe.web_open
    def tracked_open(base, parts, flags, *args, **kwargs):
        if parts[0] == ".gekko-state":
            opened.append((base, parts, flags, args, kwargs))
        return real_open(base, parts, flags, *args, **kwargs)
    def trail(entry_id):
        seen_ids.append(entry_id)
        empty_before.append(library.load_library(save_root) == ([], []))
        other_fd = os.open(save_root / "gekko" / "hallazgos", os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                library.io_safe.fcntl.flock(other_fd, library.io_safe.fcntl.LOCK_EX | library.io_safe.fcntl.LOCK_NB)
            except BlockingIOError:
                locked.append(True)
            else:
                library.io_safe.fcntl.flock(other_fd, library.io_safe.fcntl.LOCK_UN)
                locked.append(False)
        finally:
            os.close(other_fd)
        library.append_retention(repo, "synthetic", record(entry_id))
    with mock.patch.object(library, "_root", return_value=save_root), \
         mock.patch.object(library.io_safe, "web_open", side_effect=tracked_open):
        saved = library.save_library_many([entry("From a finding")], before_first_write=trail)
    line = trail_of(repo).read_bytes()
    entry_file = save_root / "gekko" / "hallazgos" / f"{saved[0]}.json"
    ok("REQ-RPT-111", seen_ids == saved and locked == [True] and empty_before == [True]
       and line == (json.dumps(record(saved[0]), separators=(",", ":")) + "\n").encode("ascii")
       and list(json.loads(line)) == ["entry_id", "line", "finding_id", "date"]
       and opened == [(repo, (".gekko-state", "biblioteca", "synthetic.jsonl"), trail_flags, (), {})]
       and [st.S_IMODE(p.stat().st_mode) for p in (repo / ".gekko-state", trail_of(repo).parent, trail_of(repo))] == [0o700, 0o700, 0o600]
       and b"synthetic" not in entry_file.read_bytes() and json.loads(entry_file.read_bytes()) == entry("From a finding"),
       "one trail line with the assigned entry ID is appended under the lock before the entry exists, at the exact path, flags and modes; the entry names no workspace")

    with mock.patch.object(library, "_root", return_value=save_root):
        second = library.save_library_many([entry("Second from a finding")],
                                           before_first_write=lambda entry_id: library.append_retention(repo, "synthetic", record(entry_id, line=4)))
    ok("REQ-RPT-111", trail_of(repo).read_bytes() == line + (json.dumps(record(second[0], line=4), separators=(",", ":")) + "\n").encode("ascii"),
       "a second save appends after the first line without rewriting it")

    odd = record("0" * 16, finding_id="id\n\"\x00\ud800 ñ")
    library.append_retention(repo, "odd.name-1", odd)
    odd_raw = trail_of(repo, "odd.name-1").read_bytes()
    ok("REQ-RPT-111", odd_raw.isascii() and odd_raw.count(b"\n") == 1 and odd_raw.endswith(b"\n") and json.loads(odd_raw) == odd,
       "a finding ID with line breaks, quotes, NUL or a lone surrogate stays one ASCII line")

    unit_root = tmp / "library-batch-unit"
    with mock.patch.object(library, "_root", return_value=unit_root), \
         mock.patch.object(library, "save_library_many", wraps=library.save_library_many) as batch_writer:
        unit_id = library.save_library_entry(entry("Unit wrapper"))
    ok("REQ-RPT-111", batch_writer.call_count == 1 and batch_writer.call_args.args == ([(entry("Unit wrapper"), None, "ninguno")],)
       and unit_id == library.load_library(unit_root)[0][0]["id"],
       "single-entry saves delegate to the same batch API")

    read_root = tmp / "library-batch-read"
    existing_id = library.save_library_entry(entry("Existing title"), root=read_root)
    existing_file = read_root / "gekko" / "hallazgos" / f"{existing_id}.json"
    visible = next(row for row in library.load_library(read_root)[0] if row["id"] == existing_id)
    reads, real_read = [], library._read_entry
    def track_read(path, name):
        reads.append(name)
        return real_read(path, name)
    with mock.patch.object(library, "_root", return_value=read_root), \
         mock.patch.object(library, "_read_entry", side_effect=track_read):
        library.save_library_many([entry("Read snapshot")])
    ok("REQ-RPT-111", visible["_expect"] == hashlib.sha256(existing_file.read_bytes()).hexdigest()
       and reads.count(existing_file.name) == 1,
       "each title is read once under the batch lock and its digest comes from that same bytes read for A7")

    # Refusals that come before the trail: nothing is appended and nothing is saved.
    quiet_repo, called = tmp / "library-batch-quiet-repo", []
    quiet_repo.mkdir()
    def quiet_trail(entry_id):
        called.append(entry_id)
        library.append_retention(quiet_repo, "synthetic", record(entry_id))
    before = library.load_library(read_root)
    with mock.patch.object(library, "_root", return_value=read_root):
        early = [refused(lambda: library.save_library_many([entry(" existing   TITLE ")], before_first_write=quiet_trail)),
                 refused(lambda: library.save_library_many([entry("Two A"), entry("Two B")], before_first_write=quiet_trail)),
                 refused(lambda: library.save_library_many([(entry("Edited"), existing_id, visible["_expect"])], before_first_write=quiet_trail)),
                 refused(lambda: library.save_library_many([entry("Not callable")], before_first_write="trail"))]
    ok("REQ-RPT-111", [error and error.kind for error in early] == ["duplicate_title", "invalid_library", "invalid_library", "invalid_library"]
       and called == [] and not (quiet_repo / ".gekko-state").exists() and library.load_library(read_root) == before,
       "a repeated title, a batch of two, an edit or a non-callable trail refuse before any trail line or entry write")

    # A trail that cannot be appended: fixed text without the path, no entry, the planted object untouched.
    def plant_link(repo_):
        trail_of(repo_).parent.mkdir(parents=True)
        (repo_ / "elsewhere.jsonl").write_bytes(b"kept\n")
        trail_of(repo_).symlink_to(repo_ / "elsewhere.jsonl")
    def plant_dangling(repo_):
        trail_of(repo_).parent.mkdir(parents=True)
        trail_of(repo_).symlink_to(repo_ / "elsewhere.jsonl")
    def plant_fifo(repo_):
        trail_of(repo_).parent.mkdir(parents=True)
        os.mkfifo(trail_of(repo_))
    def plant_directory(repo_):
        trail_of(repo_).mkdir(parents=True)
    def plant_linked_folder(repo_):
        (repo_ / ".gekko-state").mkdir()
        (repo_ / "elsewhere").mkdir()
        trail_of(repo_).parent.symlink_to(repo_ / "elsewhere", target_is_directory=True)
    def plant_linked_state(repo_):
        (repo_ / "elsewhere" / "biblioteca").mkdir(parents=True)
        (repo_ / ".gekko-state").symlink_to(repo_ / "elsewhere", target_is_directory=True)
    for label, plant in (("symlink", plant_link), ("dangling symlink", plant_dangling), ("FIFO", plant_fifo), ("directory", plant_directory),
                         ("linked biblioteca folder", plant_linked_folder), ("linked .gekko-state", plant_linked_state)):
        planted_repo, planted_root = tmp / f"library-batch-planted-{plant.__name__}", tmp / f"library-batch-planted-{plant.__name__}-store"
        planted_repo.mkdir()
        plant(planted_repo)
        tree_before = sorted((str(p.relative_to(planted_repo)), p.lstat().st_mode, p.lstat().st_size) for p in planted_repo.rglob("*"))
        with mock.patch.object(library, "_root", return_value=planted_root):
            planted = refused(lambda: library.save_library_many(
                [entry("Planted trail")], before_first_write=lambda entry_id: library.append_retention(planted_repo, "synthetic", record(entry_id))))
        ok("REQ-RPT-111", planted is not None and planted.kind == "retention_unwritable" and str(planted) == refused_text
           and library.load_library(planted_root) == ([], [])
           and tree_before == sorted((str(p.relative_to(planted_repo)), p.lstat().st_mode, p.lstat().st_size) for p in planted_repo.rglob("*")),
           f"trail planted as {label}: fixed refusal without the path, no entry and nothing written through it")

    names = ["", ".", "..", "a/b", "../x", "none", "x" * 32, ".hidden", "a..b", "-a", "a b", "a\n", "ñandú", 7, None, "ok", "A.b_c-9", "x" * 31]
    bad_names = [name for name in names if not (isinstance(name, str) and valid_name(name))]
    bad_records = [None, [], {}, {k: v for k, v in record("0" * 16).items() if k != "date"}, record("0" * 16, workspace="synthetic"),
                   record("0" * 15), record("0" * 17), record("A" * 16), record(7), record("0" * 16 + "\n"),
                   record("0" * 16, line=0), record("0" * 16, line=-1), record("0" * 16, line=True), record("0" * 16, line="3"),
                   record("0" * 16, line=3.0), record("0" * 16, line=10 ** 10),
                   record("0" * 16, finding_id=""), record("0" * 16, finding_id="x" * 201), record("0" * 16, finding_id=3),
                   record("0" * 16, date="2026-01-02"), record("0" * 16, date="2026-01-02T03:04:05+00:00"), record("0" * 16, date="2026-13-02T03:04:05Z"),
                   record("0" * 16, date="2026-1-2T3:4:5Z"), record("0" * 16, date="2026-01-02T03:04:05Z\n"), record("0" * 16, date=None)]
    closed_repo = tmp / "library-batch-closed-repo"
    closed_repo.mkdir()
    closed = [refused(lambda: library.append_retention(closed_repo, name, record("0" * 16))) for name in bad_names] \
        + [refused(lambda: library.append_retention(closed_repo, "synthetic", bad)) for bad in bad_records]
    ok("REQ-RPT-111", library._WORKSPACE.pattern == NAME_RE.pattern and len(bad_names) == 15
       and all(error is not None and error.kind == "invalid_retention" and str(error) == refused_text for error in closed)
       and list(closed_repo.iterdir()) == [],
       "an invalid workspace name or a record outside the closed four fields is refused with a fixed text before any folder is made")

    # Short writes: completed when the system allows it, otherwise the fixed refusal; the earlier lines are never rewritten.
    short_repo = tmp / "library-batch-short-repo"
    short_repo.mkdir()
    library.append_retention(short_repo, "synthetic", record("1" * 16))
    first_line = trail_of(short_repo).read_bytes()
    real_write = os.write
    def chunked(fd, data): return real_write(fd, bytes(data)[:7])
    with mock.patch.object(library.os, "write", side_effect=chunked) as chunks:
        library.append_retention(short_repo, "synthetic", record("2" * 16))
    two_lines = trail_of(short_repo).read_bytes()
    wanted = (json.dumps(record("2" * 16), separators=(",", ":")) + "\n").encode("ascii")
    def fail_at(first_failure):
        count = 0
        def write(fd, data):
            nonlocal count
            count += 1
            if count == first_failure:
                raise OSError(28, "synthetic full disk")
            return real_write(fd, bytes(data)[:7])
        return write
    with mock.patch.object(library.os, "write", side_effect=fail_at(1)):
        nothing = refused(lambda: library.append_retention(short_repo, "synthetic", record("3" * 16)))
    untouched = trail_of(short_repo).read_bytes()
    with mock.patch.object(library.os, "write", side_effect=fail_at(2)):
        partial = refused(lambda: library.append_retention(short_repo, "synthetic", record("3" * 16)))
    after_partial = trail_of(short_repo).read_bytes()
    library.append_retention(short_repo, "synthetic", record("4" * 16))
    last = trail_of(short_repo).read_bytes().split(b"\n")
    ok("REQ-RPT-111", two_lines == first_line + wanted and chunks.call_count > 2
       and nothing is not None and nothing.kind == "retention_unwritable" and str(nothing) == refused_text and untouched == two_lines
       and partial is not None and partial.kind == "retention_orphan" and str(partial) == orphan_literal
       and after_partial == two_lines + (json.dumps(record("3" * 16), separators=(",", ":")) + "\n").encode("ascii")[:7] + b"\n"
       and json.loads(last[-2]) == record("4" * 16),
       "short writes are completed; a failed first write adds nothing; a write that fails midway leaves its closed fragment, the orphan refusal and the next record on its own line")

    orphan_root, orphan_repo = tmp / "library-batch-orphan", tmp / "library-batch-orphan-repo"
    orphan_repo.mkdir()
    orphan_ids = []
    def append_orphan(entry_id):
        orphan_ids.append(entry_id)
        library.append_retention(orphan_repo, "synthetic", record(entry_id))
    with mock.patch.object(library, "_root", return_value=orphan_root), \
         mock.patch.object(library.io_safe.os, "replace", side_effect=OSError("synthetic replacement failure")):
        orphan_error = refused(lambda: library.save_library_many(
            [(entry("Orphan record"), None, "ninguno")], before_first_write=append_orphan))
    orphan_path = trail_of(orphan_repo)
    ignore = subprocess.run(["git", "check-ignore", "--no-index", "--quiet", ".gekko-state/biblioteca/synthetic.jsonl"],
                            cwd=HERE.parents[1], check=False).returncode == 0
    ok("REQ-RPT-111", orphan_error is not None and orphan_error.kind == "retention_orphan" and str(orphan_error) == orphan_literal
       and len(orphan_ids) == 1 and orphan_path.read_bytes() == (json.dumps(record(orphan_ids[0]), separators=(",", ":")) + "\n").encode("ascii")
       and orphan_path.relative_to(orphan_repo).parts == (".gekko-state", "biblioteca", "synthetic.jsonl")
       and "engagements" not in orphan_path.parts and ignore
       and library.load_library(orphan_root) == ([], []),
       "retention append uses ignored repo-root .gekko-state/biblioteca outside engagements; completed append plus entry failure preserves the orphan and fixed refusal")

    rollback_root = tmp / "library-batch-rollback"
    replace_count = 0
    def fail_second_replace(fd, name, data, expect, max_bytes, check=None, **kwargs):
        nonlocal replace_count
        replace_count += 1
        if replace_count == 2:
            raise Refusal("not_regular", "synthetic batch write failure")
        return real_replace(fd, name, data, expect, max_bytes, check, **kwargs)
    with mock.patch.object(library, "_root", return_value=rollback_root), \
         mock.patch.object(library, "replace_file", side_effect=fail_second_replace):
        rollback_error = refused(lambda: library.save_library_many(
            [(entry("Rollback one"), None, "ninguno"), (entry("Rollback two"), None, "ninguno")]))
    ok("REQ-RPT-111", rollback_error is not None and library.load_library(rollback_root) == ([], []),
       "handled mid-batch failure rolls back every ID written by this attempt")

    partial_root = tmp / "library-batch-partial-rollback"
    known_ids = iter(("a" * 16, "b" * 16))
    def batch_token(length): return next(known_ids) if length == 8 else "c" * (length * 2)
    replace_count = 0
    def fail_second_write(fd, name, data, expect, max_bytes, check=None, **kwargs):
        nonlocal replace_count
        replace_count += 1
        if replace_count == 2:
            raise Refusal("not_regular", "synthetic batch failure")
        return real_replace(fd, name, data, expect, max_bytes, check, **kwargs)
    real_unlink = os.unlink
    def fail_rollback_unlink(name, *args, **kwargs):
        if name == "a" * 16 + ".json":
            raise PermissionError("synthetic rollback failure")
        return real_unlink(name, *args, **kwargs)
    with mock.patch.object(library, "_root", return_value=partial_root), \
         mock.patch.object(library.secrets, "token_hex", side_effect=batch_token), \
         mock.patch.object(library, "replace_file", side_effect=fail_second_write), \
         mock.patch.object(library.os, "unlink", side_effect=fail_rollback_unlink):
        partial_error = refused(lambda: library.save_library_many(
            [(entry("Partial one"), None, "ninguno"), (entry("Partial two"), None, "ninguno")]))
    partial_rows, _ = library.load_library(partial_root)
    ok("REQ-RPT-111", partial_error is not None and partial_error.kind == "library_rollback" and len(partial_rows) == 1
       and str(partial_error) == "No se pudo revertir el lote; quedan 1 entradas del lote."
       and "Partial one" not in str(partial_error),
       "partial rollback reports the exact residual entry count without hiding the surviving row")


def selftest_library_writers(ok, _tmp: Path) -> None:
    """065a: pin each web writer, including the callback inside post_save_finding. 065b: the import lot is a
    second caller of `save_library_many` and of nothing else — no ledger, no trail."""
    import ast

    expected = {"add_row": "post_hypothesis", "save_library_many": "post_save_finding",
                "append_retention": "post_save_finding", "save_library_entry": "post_entry"}
    calls = []
    for path in [HERE / "findings_web.py", *sorted((HERE / "findings_web_pkg").glob("*.py"))]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node, parent in parents.items():
            name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
            if name not in expected:
                continue
            owner = parent
            while owner in parents and not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = parents[owner]
            direct = isinstance(parent, ast.Call) and parent.func is node
            calls.append((name, path.relative_to(HERE).as_posix(), getattr(owner, "name", None), direct))
    allowed = {(name, "findings_web_pkg/library_views.py", owner, True) for name, owner in expected.items()}
    allowed.add(("save_library_many", "findings_web_pkg/library_import.py", "import_sysreptor", True))
    ok("REQ-RPT-008", len(calls) == len(allowed) and set(calls) == allowed,
       "065a/065b: each web library writer has exactly one direct reference in its authorized handler")
