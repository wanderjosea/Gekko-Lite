"""Synthetic A2 cases, standalone and included in WS."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import call, patch

from findings_pkg import io_safe
from findings_web_pkg import library_guard as guard

REQ = "REQ-RPT-094"


def selftest_library_guard(ok, tmp):
    root = tmp / "guard-a2"
    ws = root / "engagements" / "scope-fixture"
    peer = ws.with_name("other-fixture")
    ws.mkdir(parents=True)
    peer.mkdir()
    terms = ws / "terminos.txt"
    peer_terms = peer / "terminos.txt"

    def check(condition, description):
        ok(REQ, condition, "A2 " + description)

    def loader():
        return guard.load_guard(root, current_workspace=ws.name)

    initial = loader()
    check(initial.scan("Neutral text").matches == () and not initial.scan("Neutral text").warnings,
          "missing terms are empty without a warning")
    terms.write_text("# ignored comment\n\n ab \n  Équipe   Zéro  \r\n ana \n regex.*literal\n Straße\n", encoding="utf-8")
    peer_terms.write_text("Otro Equipo\n", encoding="utf-8")
    scope = ws / "scope.txt"
    (peer / "scope.txt").write_text("198.51.100.99\n", encoding="utf-8")
    scope.write_text("192.0.2.77\n*.corp.example\n198.51.100.93 # portal.test\n", encoding="utf-8")
    with patch.object(guard, "_read_terms", wraps=guard._read_terms) as read_terms, \
         patch.object(guard, "read_scope_file", wraps=guard.read_scope_file) as read_scope:
        loaded = loader()
        own = "E\u0301QUIPE\tZe\u0301ro"
        check(loaded.scan(own).terms == (("término de este workspace", own),),
              "NFC, case, flexible whitespace and original submitted spelling")
        check(loaded.scan("mañana ana2 3ana βana anaЖ regexAAliteral ignored comment ab").terms == (),
              "Unicode word boundaries, pattern syntax, comments and short lines")
        check([piece for _, piece in loaded.scan("ANA regex.*literal STRASSE").terms]
              == ["ANA", "regex.*literal", "STRASSE"], "literal punctuation and Unicode case folding")
        check(loaded.scan("Otro\nEquipo", library=False).terms
              == (("término de un workspace", "Otro\nEquipo"),),
              "KB mode includes terms without workspace identity")
        terms.write_text("New candidate\n", encoding="utf-8")
        scope.write_text("192.0.2.78\n", encoding="utf-8")
        result = loaded.scan("192.0.2.77 192.0.2.78 ANA New candidate")
        check(result.shared == (("dirección IPv4", "192.0.2.77"),)
              and result.terms == (("término de este workspace", "ANA"),)
              and read_terms.call_count == read_scope.call_count == 2,
              "two workspaces read once each across fields and rescans")
    check(loader().scan("192.0.2.78 New candidate").shared
          and loader().scan("New candidate").terms and not initial.scan("New candidate").terms,
          "next request sees fresh terms and scope")

    scope.write_text("192.0.2.77\n*.corp.example\n198.51.100.93 # portal.test\n", encoding="utf-8")
    legacy = ("scope-fixture 192.0.2.77 010.1.2.3 2001:4860::1 dc.corp.example portal.test "
              "abcdefabcdefabcdefabcdefabcdefab password=abc<script> engagements/sample")
    check(loader().scan(legacy, library=False).shared == (
        ("dirección IPv4", "192.0.2.77"), ("dirección IPv4", "010.1.2.3"),
        ("dirección IPv6", "2001:4860::1"), ("nombre de un workspace", "scope-fixture"),
        ("activo de un alcance", "dc.corp.example"), ("activo de un alcance", "portal.test"),
        ("forma de hash", "abcdefabcdefabcdefabcdefabcdefab"),
        ("credencial con valor", "password=abc<script>"), ("ruta de engagements/", "engagements/sample")),
        "legacy names, ranges, labels, wildcards, hashes, secrets and paths retain their order")
    quoted = ('password="Winter2026!"', "password: 'Winter2026!'", '"token": "abc123"')
    check(all(loader().scan(text, library=False).shared for text in quoted)
          and not loader().scan('password="<pass>" token: \'$TOKEN\' "secret": "{value}" password=""', library=False).shared,
          "quoted credential values are caught and quoted placeholders pass")
    loaded = guard.load_guard(root, targets=("https://node.example:8443/review", "[2001:db8::1]:80", "bare.example"))
    library_input = r"me@outside.local /home/person /Users/person C:\Users\person NODE.EXAMPLE bare.example <system>"
    result = loaded.scan(library_input)
    check({label for label, _ in result.library_only}
          == {"correo", "ruta de usuario", "objetivo de este workspace", "texto con forma de instrucción"}
          and sum(label == "ruta de usuario" for label, _ in result.library_only) == 3
          and loaded.scan("2001:db8::1").library_only,
          "library classes and full targets or extracted hosts")
    check(loaded.scan("https://node.example:8443/review").library_only
          == (("objetivo de este workspace", "https://node.example:8443/review"),),
          "complete target retains its submitted spelling")
    check(not loaded.scan(library_input, library=False).library_only
          and not loaded.scan("me@example.org me@sub.example me@sample.test me@sample.invalid me@sample.localhost").matches
          and not loaded.scan("xnode.example node.example2").library_only,
          "library classes excluded in KB mode and documentation emails pass")
    check(not loader().scan("node.example").library_only, "no source-target detector without caller targets")

    scoped_root = tmp / "guard-discover"
    base = scoped_root / "engagements"
    scoped = base / "real-scope"
    scoped.mkdir(parents=True)
    (scoped / "scope.txt").write_text("in-scope.example\n")
    (scoped / "terminos.txt").write_text("own synthetic\n")
    (base / "scope-alias").symlink_to(scoped, target_is_directory=True)
    scopeless = base / "scopeless"
    scopeless.mkdir()
    (scopeless / "terminos.txt").write_text("another synthetic\n")
    foreign = tmp / "outside-scope"
    foreign.mkdir()
    (foreign / "scope.txt").write_text("outside-synthetic.example\n")
    (foreign / "terminos.txt").write_text("foreign term\n")
    (base / "external-alias").symlink_to(foreign, target_is_directory=True)
    with patch.object(guard, "read_scope_file", wraps=guard.read_scope_file) as scope_reads, \
         patch.object(guard, "_read_terms", wraps=guard._read_terms) as term_reads:
        discovered = guard.load_guard(scoped_root)
        shared_text = "in-scope.example outside-synthetic.example another synthetic foreign term"
        kb_result = discovered.scan(shared_text, library=False)
        library_result = discovered.scan(shared_text)
    check(kb_result == library_result
          and kb_result.shared == (("activo de un alcance", "in-scope.example"),)
          and kb_result.terms == (("término de un workspace", "another synthetic"),)
          and not kb_result.warnings
          and sorted(read.args[1] for read in scope_reads.call_args_list) == ["real-scope", "scope-alias"]
          and sorted(read.args[1] for read in term_reads.call_args_list) == ["real-scope", "scopeless"],
          "both modes honor discover() for scopes and only open real directories for terms")
    linked_root = tmp / "guard-linked-root"
    linked_root.mkdir()
    (linked_root / "engagements").symlink_to(base, target_is_directory=True)
    with patch.object(guard, "read_scope_file", wraps=guard.read_scope_file) as scope_reads, \
         patch.object(guard, "web_open", wraps=io_safe.web_open) as term_opens:
        linked = guard.load_guard(linked_root)
    check(linked.scan(shared_text, library=False) == kb_result
          and linked.scan("scopeless", library=False).shared == (("nombre de un workspace", "scopeless"),)
          and sorted(read.args[1] for read in scope_reads.call_args_list) == ["real-scope", "scope-alias"]
          and sorted(term_opens.call_args_list, key=lambda item: item.args[1]) == [
              call(base.resolve(), (name, "terminos.txt"), os.O_RDONLY) for name in ("real-scope", "scopeless")],
          "linked engagements parent retains scope, name and term coverage without following workspace links")

    with patch.object(guard, "KB_WORKSPACES_MAX", 1), os.scandir(base) as entries:
        first_name = next(entries).name
        with_cap = guard.load_guard(scoped_root)
    for name in ("real-scope", "scopeless"):
        check(bool(with_cap.scan(name, library=False).shared) == (name == first_name)
              and bool(with_cap.scan(name).shared)
              and bool(with_cap.scan("another synthetic", library=False).terms),
              "KB counts raw directory entries toward the name limit while terms and library names stay eligible")
    many = " ".join(f"10.50.0.{n}" for n in range(1, 23))
    kb_overflow = discovered.scan(many, library=False)
    check(len(kb_overflow.matches) == 20 and kb_overflow.omitted_matches == 2
          and kb_overflow.matches[-1] == ("dirección IPv4", "10.50.0.20"),
          "public KB scan preserves the historical excerpt cap and reports the overflow")

    (scopeless / "terminos.txt").unlink()
    (scopeless / "terminos.txt").symlink_to(foreign / "terminos.txt")
    linked_term = guard.load_guard(linked_root).scan("foreign term", library=False)
    check(linked_term.warnings == (guard.TERMS_OMITTED,) and not linked_term.matches,
          "a term-file link is still omitted under a linked engagements parent")

    def confirm(contents, omitted):
        terms.write_bytes(contents)
        detected = loader().scan("CANARY Otro Equipo 192.0.2.77")
        if omitted:
            return (detected.warnings == (guard.TERMS_OMITTED,)
                    and detected.terms == (("término de un workspace", "Otro Equipo"),)
                    and detected.shared == (("dirección IPv4", "192.0.2.77"),))
        return not detected.warnings and ("término de este workspace", "CANARY") in detected.terms

    check((guard.TERMS_BYTES_MAX, guard.TERMS_COUNT_MAX, guard.TERM_LENGTH_MAX) == (16384, 256, 128),
          "fixed per-file byte, term-count and character limits")
    for delta in (-1, 0, 1):
        byte_limit = b"CANARY\n#" + b"x" * (16384 - 8 + delta)
        count_limit = b"CANARY\n" + b"abc\n" * (255 + delta)
        length_limit = ("CANARY\n" + "é" * (128 + delta)).encode()
        for axis, contents in (("bytes", byte_limit), ("count", count_limit), ("length", length_limit)):
            check(confirm(contents, delta == 1), f"{axis} at limit {delta:+d}")

    for invalid in (b"CANARY\n\xff", b"CANARY\nabc\x00def"):
        check(confirm(invalid, True), "invalid UTF-8 or control omits the entire file")
    terms.unlink()
    terms.symlink_to(peer_terms)
    check(loader().scan("CANARY").warnings == (guard.TERMS_OMITTED,), "symlink omitted")
    terms.unlink()
    os.mkfifo(terms)
    check(loader().scan("CANARY").warnings == (guard.TERMS_OMITTED,), "FIFO omitted without open")
    terms.unlink()
    with patch.object(guard, "web_open", side_effect=PermissionError("private fixture path")):
        result = loader().scan("neutral")
        check(result.warnings == (guard.TERMS_OMITTED,) and not result.matches,
              "unreadable terms expose only a fixed warning")
    terms.write_text("CANARY\n", encoding="utf-8")
    foreign = terms.stat()
    synthetic_uid = 10002

    def synthetic_fstat(fd):
        info = os.fstat(fd)
        is_foreign_terms = (info.st_dev, info.st_ino) == (foreign.st_dev, foreign.st_ino)
        return SimpleNamespace(st_mode=info.st_mode, st_gid=info.st_gid,
                               st_uid=0 if is_foreign_terms else synthetic_uid)

    owner_view = SimpleNamespace(**vars(os))
    owner_view.geteuid = lambda: synthetic_uid
    owner_view.fstat = synthetic_fstat
    with patch.object(io_safe, "os", owner_view), \
         patch.object(guard, "web_open", wraps=io_safe.web_open) as opened:
        result = loader().scan("CANARY Otro Equipo 192.0.2.77")
        check(result.warnings == (guard.TERMS_OMITTED,)
              and result.terms == (("término de un workspace", "Otro Equipo"),)
              and result.shared == (("dirección IPv4", "192.0.2.77"),)
              and sorted(opened.call_args_list, key=lambda item: item.args[1]) == [
                  call(root, ("engagements", name, "terminos.txt"), os.O_RDONLY)
                  for name in sorted((ws.name, peer.name))],
              "foreign owner omitted through regular web_open at the exact terms path")
    terms.write_text("a" * 100 + "\n", encoding="utf-8")
    check(loader().scan("A" * 100).terms == (("término de este workspace", "A" * 80),)
          and len(loader().scan(" ".join(f"/home/person{i}" for i in range(30))).matches) == 20,
          "operator excerpts capped at 80 characters and 20 hits")


if __name__ == "__main__":
    from findings_fixtures import selftest_ok

    with TemporaryDirectory() as tmp:
        selftest_library_guard(selftest_ok, Path(tmp))
