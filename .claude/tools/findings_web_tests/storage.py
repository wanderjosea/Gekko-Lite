"""File access, limits and response constraints."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import socket
import threading
from pathlib import Path
from unittest import mock

from findings_web import respond
from findings_web_pkg import core as _core, findings_views as _fviews
from findings_web_pkg.chrome import FAVICON
from findings_web_pkg.core import (
    CODE_FILES, Ctx, LEDGER_MAX_BYTES, UNREADABLE, code_hash, editable_reason, read_ledger,
)

from .support import make_workspace, state_body, view


def selftest_storage(ok, tmp: Path, ctx3: Ctx, det2: str) -> None:
    root3 = ctx3.root
    # ---- REQ-RPT-008
    ledger_hash = lambda: {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root3.glob("engagements/*/findings.jsonl"))}
    listing = lambda: sorted(str(p.relative_to(root3)) for p in root3.rglob("*"))
    (root3 / "engagements" / "ws" / "loot").mkdir()
    (root3 / "engagements" / "ws" / "loot" / "creds.md").write_text("secret")
    before = (ledger_hash(), listing())
    gets = ["/", "/w/ws/", "/w/ws/f/1", "/w/ws/f/8", "/w/ws/f/99", "/w/ws/f/1/estado", "/w/ws/reporte"]
    for g in gets:
        view(ctx3, g)
    ws_digest = read_ledger(root3, "ws").digest
    for download in ("reporte.md", "reporte.html", "reporte.imprimir"):
        respond("GET", f"/w/ws/{download}", f"ledger={ws_digest}", {"Host": f"127.0.0.1:{ctx3.port}"}, ctx3)
    hidden = ["/findings.jsonl", "/scope.txt", "/loot/creds.md", "/../scope.txt", "/w/ws/findings.jsonl", "/w/ws/scope.txt",
              "/w/ws/loot/creds.md", "/w/ws/../scope.txt", "/loot/a.txt", "/w/ws/loot/a.txt", "/actualizar", "/engagements/ws/scope.txt"]
    hidden.append("/w/ws/f/1/estado?estado=confirmed&corroboracion=x")
    ok("REQ-RPT-008", all(view(ctx3, p)[0] == 404 for p in hidden), "ledger, scope, loot, parent-dir and artifact paths answer 404")
    others = [view(ctx3, p, method=m)[0] for m in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS") for p in ("/", "/w/ws/", "/w/ws/reporte", "/w/ws/reporte.md", "/actualizar")]
    others += [view(ctx3, p, method="POST")[0] for p in ("/", "/w/ws/", "/w/ws/f/1", "/w/ws/reporte", "/w/ws/reporte.md", "/findings.jsonl")]
    ok("REQ-RPT-008", set(others) == {405}, "PUT, DELETE, PATCH, HEAD, OPTIONS and POST to another path answer 405")
    ctx3_disk = dataclasses.replace(ctx3, loaded_hash=code_hash(CODE_FILES))
    theme_post = [view(ctx3, "/tema", method="POST", extra={"Sec-Fetch-Site": "same-origin"}, body=f"tema={t}&volver=%2Fw%2Fws%2F".encode())[0]
                  for t in ("claro", "oscuro", "auto", "x")]
    ok("REQ-RPT-008", view(ctx3_disk, "/actualizar", method="POST", extra={"Sec-Fetch-Site": "same-origin"})[0] == 200
       and theme_post == [303] * 4 and (ledger_hash(), listing()) == before,
       "after every route, the update action and POST /tema every ledger sha256 and directory listing is unchanged")
    hrefs = [h for h in re.findall(r'href="([^"]*)"', det2) if not re.fullmatch(r"#i-[a-z-]+", h) and f'href="{h}"' not in FAVICON]  # the module's own inline tab icon
    ok("REQ-RPT-008", 'Artefacto: <code>loot/a.txt</code>' in det2
       and all(h in ("/", "/w/ws/kb", "/w/ws/biblioteca", "/w/ws/", "/w/ws/reporte", "/w/ws/galeria", "/w/ws/cobertura", "/w/ws/mapa", "/w/ws/grafo", "/w/ws/matriz", "#resumen", "#evidencia", "#registro", "#comentarios", "#asistente", "?salida=1#asistente", "?editar=1") for h in hrefs)
       and 'href="loot/a.txt"' not in det2,
       "the artifact path is plain text, never a link")

    root8 = tmp / "r8"
    outside = tmp / "outside-ledger.jsonl"
    outside.write_text(json.dumps({"id": "F-OUT", "title": "CANARY-OUTSIDE", "severity": "low"}) + "\n")
    make_workspace(root8, "other", [{"id": "F-OTHER", "title": "CANARY-OTHER", "severity": "low"}])
    for ws, target in (("tooutside", outside), ("toother", root8 / "engagements" / "other" / "findings.jsonl")):
        make_workspace(root8, ws)
        (root8 / "engagements" / ws / "findings.jsonl").symlink_to(target)
    make_workspace(root8, "fifo")
    os.mkfifo(root8 / "engagements" / "fifo" / "findings.jsonl")
    ctx8 = Ctx(root8, 4999, True)
    symlinked = "".join(view(ctx8, p)[2] for p in ("/", "/w/tooutside/", "/w/tooutside/f/1", "/w/toother/", "/w/toother/f/1"))
    ok("REQ-RPT-008", "CANARY-OUTSIDE" not in symlinked and "CANARY-OTHER" not in symlinked
       and UNREADABLE in view(ctx8, "/w/tooutside/")[2], "a findings.jsonl symlink is never followed: neither an outside file nor another workspace's rows appear")
    fifo_answer: list = []
    fifo_thread = threading.Thread(target=lambda: fifo_answer.append((view(ctx8, "/w/fifo/")[0], view(ctx8, "/")[0])), daemon=True)
    fifo_thread.start()
    fifo_thread.join(2)
    ok("REQ-RPT-008", fifo_answer == [(200, 200)], "a findings.jsonl that is a FIFO is not opened: the list and the index answer within 2 s")
    # the swap between the type check and the open, made deterministic: lstat reports a regular decoy
    decoy = tmp / "decoy.jsonl"
    decoy.write_text(json.dumps({"id": "F-DECOY"}) + "\n")
    outside_row = json.loads(outside.read_text())
    outside_before = outside.read_bytes()
    race_link = make_workspace(root8, "race-link") / "findings.jsonl"
    race_link.symlink_to(outside)
    race_fifo = make_workspace(root8, "race-fifo") / "findings.jsonl"
    os.mkfifo(race_fifo)
    real_lstat = os.lstat
    os.lstat = lambda p, *a, **k: real_lstat(decoy) if os.fspath(p) in (str(race_link), str(race_fifo)) else real_lstat(p, *a, **k)
    race_fifo_answer: list = []
    try:
        race_list = view(ctx8, "/w/race-link/")[2]
        race_download = view(ctx8, "/w/race-link/reporte.md", f"ledger={hashlib.sha256(outside_before).hexdigest()}")[0]
        race_post = view(ctx8, "/w/race-link/f/1/estado", method="POST",
                         body=state_body(ctx8, "race-link", 1, outside_row, estado="refuted"))[0]
        race_thread = threading.Thread(target=lambda: race_fifo_answer.append((
            view(ctx8, "/w/race-fifo/")[0],
            view(ctx8, "/w/race-fifo/f/1/estado", method="POST",
                 body=state_body(ctx8, "race-fifo", 1, outside_row, estado="refuted"))[0],
            view(ctx8, "/w/fifo/f/1/estado", method="POST",
                 body=state_body(ctx8, "fifo", 1, outside_row, estado="refuted"))[0])), daemon=True)
        race_thread.start()
        race_thread.join(2)
    finally:
        os.lstat = real_lstat
    ok("REQ-RPT-008", "CANARY-OUTSIDE" not in race_list and UNREADABLE in race_list and race_download == 409
       and race_post == 409 and race_link.is_symlink() and outside.read_bytes() == outside_before
       and race_fifo_answer == [(200, 409, 409)],
       "a findings.jsonl swapped for a symlink or a FIFO after the type check is neither followed nor read: "
       "notice, download 409, POST 409, link and target untouched, no hang (a FIFO already there: POST 409 too)")
    # a Unix socket swapped in after the type check: open() fails with ENXIO, which must read as not regular
    sock_row = {"id": "F-1", "status": "hypothesis"}
    sock_ledger = make_workspace(root8, "race-sock", [sock_row]) / "findings.jsonl"
    sock_ledger.unlink()
    sock_server = socket.socket(socket.AF_UNIX)
    sock_server.bind(str(sock_ledger))
    os.lstat = lambda p, *a, **k: real_lstat(decoy) if os.fspath(p) == str(sock_ledger) else real_lstat(p, *a, **k)
    try:
        sock_post = view(ctx8, "/w/race-sock/f/1/estado", method="POST", body=state_body(ctx8, "race-sock", 1, sock_row, estado="refuted"))[0]
        sock_reason = editable_reason(sock_ledger, sock_row, [])
    finally:
        os.lstat = real_lstat
        sock_server.close()
    ok("REQ-RPT-008", sock_post == 409 and "no es un archivo regular" in sock_reason,
       "a Unix socket swapped in after the type check is refused as not regular (POST 409, no 500)")
    capped_ledger = make_workspace(root8, "capped", [sock_row]) / "findings.jsonl"
    with mock.patch("findings_web_pkg.core.LEDGER_MAX_BYTES", 10):
        capped_reason = editable_reason(capped_ledger, sock_row, [])
    ok("REQ-RPT-008", "demasiado grande" in capped_reason and editable_reason(capped_ledger, sock_row, "") == "",
       "editable_reason reads through the cap and reports a ledger over it")
    late_row = {"id": "F-LATE", "status": "hypothesis"}
    late_target = tmp / "late-target.jsonl"
    late_target.write_text(json.dumps(late_row) + "\n")
    late_before = late_target.read_bytes()
    late_ledger = make_workspace(root8, "race-late", [late_row]) / "findings.jsonl"
    real_set_row = _fviews.set_row
    swap_hits = []

    def swapping_set_row(ledger: Path, *args, **kwargs):  # the swap lands after every check, right before set_row
        swap_hits.append(ledger)
        ledger.unlink()
        ledger.symlink_to(late_target)
        return real_set_row(ledger, *args, **kwargs)
    with mock.patch("findings_web_pkg.findings_views.set_row", swapping_set_row):
        late_post = view(ctx8, "/w/race-late/f/1/estado", method="POST",
                         body=state_body(ctx8, "race-late", 1, late_row, estado="refuted"))
    assert swap_hits, "centinela R1: swapping_set_row nunca se disparó"
    ok("REQ-RPT-008", late_post[0] == 409 and "no es un archivo regular" in late_post[2] and late_ledger.is_symlink()
       and late_target.read_bytes() == late_before,
       "a findings.jsonl swapped for a symlink right before set_row is refused by set_row without reading or writing")
    # size cap: the real 64 MiB cap on a sparse file, then a small cap for the full ledger and growth cases
    ok("REQ-RPT-008", LEDGER_MAX_BYTES == 64 * 2**20, "the ledger cap is 64 MiB")
    root_cap = tmp / "rcap"
    ctx_cap = Ctx(root_cap, 4999, True)
    sparse = make_workspace(root_cap, "sparse") / "findings.jsonl"
    with open(sparse, "wb") as sparse_file:
        sparse_file.truncate(LEDGER_MAX_BYTES + 1)
    sparse_list = view(ctx_cap, "/w/sparse/")[2]
    ok("REQ-RPT-008", "ledger demasiado grande (máx. 64 MiB)" in sparse_list and "Línea 1" not in sparse_list,
       "a ledger one byte over 64 MiB shows the size notice and no row")
    with mock.patch("findings_web_pkg.core.LEDGER_MAX_BYTES", 4096):
        big_row = {"id": "F-BIG", "title": "CANARY-BIG", "severity": "low", "status": "hypothesis",
                   "evidence": {"output": "x" * 5000}}
        big_ledger = make_workspace(root_cap, "big", [big_row]) / "findings.jsonl"
        big_before = big_ledger.read_bytes()
        big_pages = [view(ctx_cap, page_path)[2] for page_path in ("/w/big/", "/", "/w/big/reporte")]
        big_download = view(ctx_cap, "/w/big/reporte.md", f"ledger={hashlib.sha256(big_before).hexdigest()}")[0]
        big_post = view(ctx_cap, "/w/big/f/1/estado", method="POST",
                        body=state_body(ctx_cap, "big", 1, big_row, estado="refuted"))[0]
        grow_ledger = make_workspace(root_cap, "grow", [{"id": "F-GROW", "title": "CANARY-GROW"}]) / "findings.jsonl"
        grow_inode = os.stat(grow_ledger).st_ino
        real_fstat = os.fstat

        def growing_fstat(fd):  # the file grows past the cap right after its size was taken
            info = real_fstat(fd)
            if info.st_ino == grow_inode and info.st_size <= _core.LEDGER_MAX_BYTES:
                with open(grow_ledger, "ab") as grow_file:
                    grow_file.write(b"\n" + b"z" * _core.LEDGER_MAX_BYTES)
            return info
        os.fstat = growing_fstat
        try:
            grow_list = view(ctx_cap, "/w/grow/")[2]
        finally:
            os.fstat = real_fstat
    ok("REQ-RPT-008", all("ledger demasiado grande (máx. 0 MiB)" in body and "CANARY-BIG" not in body for body in big_pages)
       and big_download == 409 and big_post == 409 and big_ledger.read_bytes() == big_before,
       "a ledger over the cap: list, index and report show the size notice and no row, the download is 409 "
       "and the state POST is 409 without writing")
    ok("REQ-RPT-008", "ledger demasiado grande" in grow_list and "CANARY-GROW" not in grow_list,
       "a ledger that grows past the cap after its size was checked is refused: one byte over the cap is read, not the rest")
