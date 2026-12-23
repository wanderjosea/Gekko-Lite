"""Recorded session history in the web view."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from findings_web_pkg import analysis_data as _adata
from findings_web_pkg.analysis_data import (
    CommandReader, Deadline, ScopeIndex, UniqueCalls, as_range, asset_matches, assets_named, call_ran,
    command_coverage, command_names, commands_cell, coverage, guard_scope_range, host_map, read_scope_file,
    scope_assets, scope_block, scope_labels, scope_lines, session_notices, target_host,
)
from findings_web_pkg.chrome import CSS
from findings_web_pkg.core import Ctx, HERE

from .support import SAME_ORIGIN, file_calls, make_workspace, request


def selftest_session_commands(ok, tmp: Path) -> None:
    """Spec 032: which commands of the Pi sessions name each scope asset (AC1-AC8, AC11, AC12, AC14-AC16)."""
    stamp = "2026-12-10T04:44:13.373Z"
    entry = lambda entry_id, message, when=stamp: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": when, "message": message})
    call_entry = lambda entry_id, call_id, command, tool="bash", field="command", when=stamp: entry(
        entry_id, {"role": "assistant", "content": [{"type": "toolCall", "id": call_id, "name": tool, "arguments": {field: command}}]}, when)
    result_entry = lambda entry_id, call_id, **result: entry(entry_id, {"role": "toolResult", "toolCallId": call_id, "toolName": "bash", "content": [{"type": "text", "text": "out"}], **result})
    # the real lines Pi 1.8.0 wrote on 2026-12-10 (fake model server + a blocking extension + RPC bash), minus usage/api fields and absolute paths
    real_lines = [
        '{"type":"session","version":3,"id":"01a25e44-2229-741f-bb3e-e61ed9072b3e","timestamp":"2026-12-10T04:44:13.227Z","cwd":"/work"}',
        '{"type":"model_change","id":"75cd7997","parentId":null,"timestamp":"2026-12-10T04:44:13.297Z","provider":"fake","modelId":"fake-1"}',
        '{"type":"message","id":"ce44da4f","parentId":"b8ac54a2","timestamp":"2026-12-10T04:44:13.373Z","message":{"role":"assistant","content":[{"type":"toolCall","id":"call_1","name":"bash","arguments":{"command":"echo scan 192.0.2.10"}}],"timestamp":1796877853328,"durationMs":43}}',
        '{"type":"message","id":"6d1994e0","parentId":"ce44da4f","timestamp":"2026-12-10T04:44:13.386Z","message":{"role":"toolResult","toolCallId":"call_1","toolName":"bash","content":[{"type":"text","text":"scan 192.0.2.10\\n"}],"isError":false,"durationMs":9,"timestamp":1796877853386}}',
        '{"type":"message","id":"c1392838","parentId":"6d1994e0","timestamp":"2026-12-10T04:44:13.394Z","message":{"role":"assistant","content":[{"type":"toolCall","id":"call_2","name":"bash","arguments":{"command":"echo BLOCKME 198.51.100.7"}}],"timestamp":1796877853388,"durationMs":5}}',
        '{"type":"message","id":"7f4ad455","parentId":"c1392838","timestamp":"2026-12-10T04:44:13.394Z","message":{"role":"toolResult","toolCallId":"call_2","toolName":"bash","content":[{"type":"text","text":"GEKKO: bloqueado por prueba"}],"details":{},"isError":true,"timestamp":1796877853394}}',
        '{"type":"message","id":"7768a27a","parentId":"7f4ad455","timestamp":"2026-12-10T04:44:13.401Z","message":{"role":"assistant","content":[{"type":"toolCall","id":"call_3","name":"bash","arguments":{"command":"echo a 192.0.2.10"}},{"type":"toolCall","id":"call_4","name":"bash","arguments":{"command":"false"}}],"timestamp":1796877853395,"durationMs":6}}',
        '{"type":"message","id":"3cdd7c68","parentId":"7768a27a","timestamp":"2026-12-10T04:44:13.407Z","message":{"role":"toolResult","toolCallId":"call_3","toolName":"bash","content":[{"type":"text","text":"a 192.0.2.10\\n"}],"isError":false,"durationMs":5,"timestamp":1796877853407}}',
        '{"type":"message","id":"b0b98296","parentId":"3cdd7c68","timestamp":"2026-12-10T04:44:13.407Z","message":{"role":"toolResult","toolCallId":"call_4","toolName":"bash","content":[{"type":"text","text":"(no output)\\n\\nCommand exited with code 1"}],"isError":true,"durationMs":5,"timestamp":1796877853407}}',
        '{"type":"message","id":"a936d106","parentId":"77d31f6d","timestamp":"2026-12-10T04:44:13.420Z","message":{"role":"bashExecution","command":"echo operador 203.0.113.9","output":"operador 203.0.113.9\\n","exitCode":0,"cancelled":false,"truncated":false,"timestamp":1796877853420}}',
    ]
    real = "\n".join(real_lines).encode()

    _check_session_lines(ok, call_entry, entry, result_entry, real, stamp)

    # ---- REQ-RPT-078 / REQ-RPT-079: the whole workspace
    root = tmp / "sessions"
    sessions_of = lambda ws: root / "engagements" / ws / ".pi-sessions"

    def workspace_with(ws: str, files: dict[str, bytes | str] | None = None) -> Path:
        if not (root / "engagements" / ws).exists():
            make_workspace(root, ws, [])
        if files is not None:
            sessions_of(ws).mkdir(exist_ok=True)
            for file_name, content in files.items():
                (sessions_of(ws) / file_name).write_bytes(content if isinstance(content, bytes) else content.encode())
        return sessions_of(ws)

    count_of = lambda cov, asset: cov.touched[asset][0] if asset in cov.touched else 0
    assets = ["192.0.2.10", "198.51.100.7", "203.0.113.9", "10.9.9.9"]
    workspace_with("W", {"a.jsonl": real, "fork.jsonl": real})
    cov = command_coverage(root, "W", assets)
    ok("REQ-RPT-078", [count_of(cov, a) for a in assets] == [2, 0, 1, 0] and cov.files == 2 and cov.commands == 5 and not cov.partial,
       f"a copied (forked) session counts once, the blocked call counts for no asset, the operator's !command counts ({cov})")
    ok("REQ-RPT-078", cov.touched["192.0.2.10"][1] == datetime(2026, 12, 10, 4, 44, 13, 401000, tzinfo=timezone.utc) and cov.touched["203.0.113.9"][1] == datetime(2026, 12, 10, 4, 44, 13, 420000, tzinfo=timezone.utc),
       "the last date is the newest entry time of the commands that count, in UTC")
    workspace_with("D", {"one.jsonl": call_entry("x1", "call_1", "scan 10.0.0.5"), "two.jsonl": call_entry("y1", "call_1", "scan 10.0.0.5"),
                         "cut.jsonl": call_entry("z1", "call_7", "scan 10.0.0.6"), "orphan.jsonl": result_entry("r1", "call_7", isError=True)})
    cov = command_coverage(root, "D", ["10.0.0.5", "10.0.0.6"])
    ok("REQ-RPT-078", count_of(cov, "10.0.0.5") == 2 and count_of(cov, "10.0.0.6") == 1,
       "two different calls that share the id call_1 in two sessions count twice; an error result without durationMs in another file does not void a call; a call with no result counts")
    ok("REQ-RPT-078", count_of(command_coverage(root, "D", ["10.0.0.5"]), "10.0.0.6") == 0, "an asset not in the scope list is never reported")

    # ---- REQ-RPT-079: files that are not plain session files
    outside = tmp / "outside-session.jsonl"
    outside.write_text(call_entry("o1", "c1", "scan OUTSIDE-ASSET.test") + "\n")
    parent_line = json.dumps({"type": "session", "version": 3, "id": "s", "cwd": "/w", "parentSession": str(outside)})
    result_path_line = entry("p1", {"role": "bashExecution", "command": "echo ok", "output": "x", "fullOutputPath": str(outside), "exitCode": 0})
    folder = workspace_with("N", {"real.jsonl": parent_line + "\n" + result_path_line + "\n" + call_entry("n1", "c1", "scan 10.0.0.5") + "\n"})
    os.mkfifo(folder / "x.jsonl")
    (folder / "dir.jsonl").mkdir()
    (folder / "dir.jsonl" / "inner.jsonl").write_text(call_entry("d1", "c1", "scan DIR-ASSET.test"))
    (folder / "sub").mkdir()
    (folder / "sub" / "y.jsonl").write_text(call_entry("s1", "c1", "scan SUB-ASSET.test"))
    (folder / "link.jsonl").symlink_to(outside)
    (folder / "notes.txt").write_text(call_entry("t1", "c1", "scan TXT-ASSET.test"))
    cov = command_coverage(root, "N", ["10.0.0.5", "OUTSIDE-ASSET.test", "DIR-ASSET.test", "SUB-ASSET.test", "TXT-ASSET.test"])
    ok("REQ-RPT-079", list(cov.touched) == ["10.0.0.5"] and cov.files == 1,
       f"a FIFO, a directory, a symlink, a subdirectory and a non-.jsonl name are skipped without hanging; a parentSession or fullOutputPath inside a session is never opened ({cov})")
    flags = os.O_RDONLY | os.O_DIRECTORY
    dir_fd = os.open(folder, flags)
    try:
        refused = []
        for bad in ("x.jsonl", "link.jsonl", "dir.jsonl", "missing.jsonl"):
            try:
                _adata._read_tail(bad, 1 << 20, dir_fd)
                refused.append(False)
            except OSError:
                refused.append(True)
        ok("REQ-RPT-079", refused == [True] * 4, "the reader refuses a FIFO, a symlink, a directory and a missing name by itself, without blocking")
    finally:
        os.close(dir_fd)
    ghost = root / "engagements" / "W2"
    make_workspace(root, "W2", [])
    cov = command_coverage(root, "W2", assets)
    ok("REQ-RPT-079", not (ghost / ".pi-sessions").exists() and cov.files == 0 and cov.touched == {} and not cov.partial,
       "a workspace with no .pi-sessions has no sessions and the reader does not create the directory")
    other = tmp / "other-sessions"
    other.mkdir()
    (other / "a.jsonl").write_text(call_entry("l1", "c1", "scan 10.0.0.5"))
    make_workspace(root, "W3", [])
    (ghost.parent / "W3" / ".pi-sessions").symlink_to(other)
    ok("REQ-RPT-079", command_coverage(root, "W3", ["10.0.0.5"]).files == 0, "a .pi-sessions that is a symlink to another directory is not followed")
    ok("REQ-RPT-079", command_coverage(root, "W", ["10.0.0.5"]).touched == {} and count_of(command_coverage(root, "N", ["192.0.2.10"]), "192.0.2.10") == 0,
       "the sessions of one workspace never count for another")

    # ---- REQ-RPT-079: caps, newest first
    old_caps = (_adata.SESSIONS_FILE_MAX, _adata.SESSIONS_TOTAL_MAX, _adata.SESSIONS_FILES_MAX, _adata.SESSIONS_SCAN_MAX)
    try:
        lines = [call_entry(f"l{i}", f"c{i}", f"scan 10.0.0.{i} {'x' * 40}", when=f"2026-12-0{i}T10:00:00Z") for i in range(1, 6)]
        folder = workspace_with("T", {"big.jsonl": "\n".join(lines) + "\n"})
        size = (folder / "big.jsonl").stat().st_size
        _adata.SESSIONS_FILE_MAX = size - len(lines[0]) - 1 + 5
        cov = command_coverage(root, "T", [f"10.0.0.{i}" for i in range(1, 6)])
        ok("REQ-RPT-079", cov.partial and list(cov.touched) == [f"10.0.0.{i}" for i in range(2, 6)] and cov.touched["10.0.0.5"][1] == datetime(2026, 12, 5, 10, tzinfo=timezone.utc),
           f"a file over the per-file cap is read from its end: the cut line is dropped, the newest commands and their dates stay ({cov})")
        _adata.SESSIONS_FILE_MAX = old_caps[0]
        make_workspace(root, "T2", [])
        folder = workspace_with("T2", {f"s{i}.jsonl": call_entry(f"e{i}", "c", f"scan 10.0.1.{i}") + "\n" for i in range(1, 4)})
        for i in range(1, 4):
            os.utime(folder / f"s{i}.jsonl", ns=(i * 10**9, i * 10**9))
        each = (folder / "s1.jsonl").stat().st_size
        names = [f"10.0.1.{i}" for i in range(1, 4)]
        _adata.SESSIONS_TOTAL_MAX = each * 2
        cov = command_coverage(root, "T2", names)
        ok("REQ-RPT-079", cov.partial and list(cov.touched) == names[1:] and cov.files == 2, f"over the total cap the newest files by mtime are read first and the page is partial ({cov})")
        _adata.SESSIONS_TOTAL_MAX, _adata.SESSIONS_FILES_MAX = old_caps[1], 2
        cov = command_coverage(root, "T2", names)
        ok("REQ-RPT-079", cov.partial and list(cov.touched) == names[1:] and cov.files == 2, f"over the file-count cap the newest files are read first and the page is partial ({cov})")
        _adata.SESSIONS_FILES_MAX, _adata.SESSIONS_SCAN_MAX = old_caps[2], 2
        cov = command_coverage(root, "T2", names)
        ok("REQ-RPT-079", cov.partial and cov.files <= 2, f"a directory with more entries than the scan cap is partial ({cov})")
        _adata.SESSIONS_SCAN_MAX = old_caps[3]
        cov = command_coverage(root, "T2", names)
        ok("REQ-RPT-079", not cov.partial and cov.files == 3, "inside every cap nothing is partial")
    finally:
        _adata.SESSIONS_FILE_MAX, _adata.SESSIONS_TOTAL_MAX, _adata.SESSIONS_FILES_MAX, _adata.SESSIONS_SCAN_MAX = old_caps

    # ---- REQ-RPT-079: only integers, booleans and dates come out
    when = {"utc": "2026-12-10T04:44:13.373Z", "offset": "2026-12-10T04:44:13+02:00", "script": "<script>alert(1)</script>", "naive": "2026-12-10T04:44:13",
            "extreme": "0001-01-01T00:00:00+14:00", "long": "2026-12-10T04:44:13" + "0" * 60 + "Z", "number": 1796877853373}
    folder = workspace_with("S", {f"{k}.jsonl": call_entry(f"e-{k}", "c1", f"scan 10.{i}.0.1 MARK-CMD-CANARY", when=v) + "\n" for i, (k, v) in enumerate(when.items())})
    cov = command_coverage(root, "S", [f"10.{i}.0.1" for i in range(len(when))])
    dates = {k: cov.touched[f"10.{i}.0.1"] for i, k in enumerate(when)}
    ok("REQ-RPT-079", dates["utc"] == (1, datetime(2026, 12, 10, 4, 44, 13, 373000, tzinfo=timezone.utc)) and dates["offset"] == (1, datetime(2026, 12, 10, 2, 44, 13, tzinfo=timezone.utc))
       and all(dates[k] == (1, None) for k in ("script", "naive", "extreme", "long", "number")),
       f"a time that is unreadable, has no zone, is too long or out of range still counts the command and gives no date ({dates})")
    ok("REQ-RPT-079", type(cov.files) is int and type(cov.commands) is int and type(cov.partial) is bool
       and all(type(count) is int and (moment is None or isinstance(moment, datetime)) for count, moment in cov.touched.values()) and all(isinstance(a, str) for a in cov.touched),
       "the result holds only integers, a boolean, datetimes and the scope lines themselves")

    # ---- REQ-RPT-076: the page with three states
    ctx = Ctx(root, 4992, True)

    base = {"title": "t", "severity": "high", "target": "x"}
    make_workspace(root, "P", [{"id": "F-1", **base, "status": "hypothesis", "target": "10.0.0.5"}])
    (root / "engagements" / "P" / "scope.txt").write_text("10.0.0.5\n10.0.0.6\nshop.acme.test\n10.0.0.7\n10.0.0.8\n")
    noise = [entry("n1", {"role": "user", "content": [{"type": "text", "text": "scan 10.0.0.7 please"}]}),
             entry("n2", {"role": "toolResult", "toolCallId": "zz", "toolName": "bash", "content": [{"type": "text", "text": "MARK-OUT-CANARY 10.0.0.8"}], "isError": False, "durationMs": 1}),
             call_entry("n3", "c3", "cat notes MARK-CMD-CANARY 10.0.0.6", when="<script>alert(1)</script>")]
    workspace_with("P", {"s1.jsonl": "\n".join([call_entry("p1", "c1", "nmap 10.0.0.6", when="2026-12-09T08:00:00Z"), call_entry("p2", "c2", "nmap -sV 10.0.0.6", when="2026-12-10T09:30:00+00:00"),
                                                  call_entry("p3", "c4", "curl https://shop.acme.test/", when="2026-12-08T07:05:00Z"), call_entry("p4", "c5", "nc 10.0.0.5 22", when="2026-12-07T01:00:00Z"), *noise]) + "\n"})
    page_text = request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-076", request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)[0] == 200 and "En alcance 5 · Con hallazgos 1 · Tocados sin hallazgos 2 · Sin tocar 2" in page_text,
       "the counter reads «En alcance N · Con hallazgos A · Tocados sin hallazgos B · Sin tocar C» with A + B + C = N")
    order = [page_text.find(f'<th scope="row">{asset}</th>') for asset in ("10.0.0.7", "10.0.0.8", "10.0.0.6", "shop.acme.test", "10.0.0.5")]
    ok("REQ-RPT-076", all(i >= 0 for i in order) and order == sorted(order), f"rows come as sin tocar, tocados sin hallazgos, con hallazgos ({order})")
    cells = {asset: re.search(rf'<th scope="row">{re.escape(asset)}</th><td><span class="state [^"]*">([^<]*)</span></td><td>([^<]*)</td>', page_text) for asset in ("10.0.0.7", "10.0.0.6", "shop.acme.test", "10.0.0.5")}
    summary = {asset: (m.group(1), m.group(2)) if m else None for asset, m in cells.items()}
    ok("REQ-RPT-076", summary == {"10.0.0.7": ("Sin tocar", "—"), "10.0.0.6": ("Tocado, sin hallazgos", "3 comandos · último 2026-12-10 09:30 UTC"),
                                  "shop.acme.test": ("Tocado, sin hallazgos", "1 comando · último 2026-12-08 07:05 UTC"), "10.0.0.5": ("Con hallazgos", "1 comando · último 2026-12-07 01:00 UTC")},
       f"each asset shows its state and «N comandos · último AAAA-MM-DD HH:MM UTC» or «—» ({summary})")
    ok("REQ-RPT-076", '<th scope="col">Comandos</th>' in page_text and ">Con hallazgos</span>" in page_text and "Probado" not in page_text and "Sin probar" not in page_text,
       "the table has the column «Comandos» and the old names Probado / Sin probar are gone")
    legend = re.search(r'<p class="panel-hint cov-legend">([^<]*)</p>', page_text)
    ok("REQ-RPT-076", legend is not None and all(phrase in legend.group(1) for phrase in ("Con hallazgos:", "Tocado, sin hallazgos:", "Sin tocar:", "nombrado en un comando", "no prueba que el comando llegó al activo",
                                                                                               "lo que tecleaste fuera de Pi no se ve", "el modelo puede escribir estos archivos")),
       "the fixed legend names the three states and the limits: named in a command, not proof it arrived, what was typed outside Pi, the model can write the files")
    ok("REQ-RPT-076", 'class="notice"' not in page_text, "with sessions that hold commands the page has no notice")
    for canary in ("MARK-CMD-CANARY", "MARK-OUT-CANARY", "alert(1)", "&lt;script", "scan 10.0.0.7 please"):
        ok("REQ-RPT-079", canary not in page_text, f"{canary} from a session never reaches the HTML, raw or escaped")

    make_workspace(root, "E1", [{"id": "F-1", **base, "status": "hypothesis", "target": "10.0.0.5"}])
    make_workspace(root, "E2", [{"id": "F-1", **base, "status": "hypothesis", "target": "10.0.0.5"}])
    workspace_with("E2", {})
    make_workspace(root, "E3", [{"id": "F-1", **base, "status": "hypothesis", "target": "10.0.0.5"}])
    workspace_with("E3", {"empty.jsonl": "", "junk.jsonl": "not json\n" + json.dumps({"type": "session", "id": "s"}) + "\n"})
    for ws, has_sessions in (("E1", False), ("E2", False), ("E3", True)):
        (root / "engagements" / ws / "scope.txt").write_text("10.0.0.5\n10.0.0.6\n")
        page_text = request(ctx, f"/w/{ws}/cobertura", extra=SAME_ORIGIN)[2]
        no_sessions, no_commands = "Sin sesiones de Pi en este workspace" in page_text, "ningún comando reconocible" in page_text
        ok("REQ-RPT-076", (no_sessions, no_commands) == (not has_sessions, has_sessions) and "En alcance 2 · Con hallazgos 1 · Tocados sin hallazgos 0 · Sin tocar 1" in page_text
           and re.search(r'<th scope="row">10.0.0.5</th><td><span class="state [^"]*">Con hallazgos</span>', page_text) is not None,
           f"{ws}: {'files without a recognisable command' if has_sessions else 'no sessions'} gets its own notice, and the asset with a finding is still «Con hallazgos»")
    saved = _adata.SESSIONS_FILES_MAX
    try:
        _adata.SESSIONS_FILES_MAX = 1
        workspace_with("T3", {"a.jsonl": call_entry("a", "c", "scan 10.0.0.5"), "b.jsonl": call_entry("b", "c", "scan 10.0.0.6")})
        (root / "engagements" / "T3" / "scope.txt").write_text("10.0.0.5\n")
        partial_page = request(ctx, "/w/T3/cobertura", extra=SAME_ORIGIN)
        ok("REQ-RPT-079", partial_page[0] == 200 and "Conteo parcial" in partial_page[2], "over a read cap the page answers 200 and says «Conteo parcial»")
    finally:
        _adata.SESSIONS_FILES_MAX = saved

    # ---- REQ-RPT-079: bytes read, lines, distinct ranges and matches are bounded, not only the bytes kept
    old_limits = (_adata.SESSIONS_FILE_MAX, _adata.SESSIONS_TOTAL_MAX, _adata.SESSIONS_SCAN_MAX, _adata.SESSIONS_LISTING_MAX, _adata.SESSIONS_LINES_MAX, _adata.COMMAND_RANGES_MAX, _adata.COMMAND_MATCHES_MAX)
    try:
        _adata.SESSIONS_FILE_MAX, _adata.SESSIONS_TOTAL_MAX = 100, 250
        workspace_with("B3", {f"s{i}.jsonl": "x" * 101 for i in range(10)})
        cov = command_coverage(root, "B3", ["10.0.0.5"])
        ok("REQ-RPT-079", cov.files == 3 and cov.partial, f"the total cap counts the bytes read, not the bytes left after trimming to a line start: 10 files of 101 bytes with no newline stop at 3 ({cov})")
        _adata.SESSIONS_FILE_MAX, _adata.SESSIONS_TOTAL_MAX = old_limits[:2]
        lines = [call_entry("c1", "k1", "scan 10.0.0.1", when="2026-12-01T10:00:00Z"), call_entry("c2", "k2", "scan 10.0.0.2", when="2026-12-02T10:00:00Z"), "{}", "{}",
                 call_entry("c3", "k3", "scan 10.0.0.3", when="2026-12-03T10:00:00Z"), "{}"]
        folder = workspace_with("LN", {"big.jsonl": "\n".join(lines) + "\n", "older.jsonl": call_entry("c4", "k4", "scan 10.0.0.4") + "\n"})
        os.utime(folder / "older.jsonl", ns=(10**9, 10**9))
        lan = [f"10.0.0.{i}" for i in range(1, 5)]
        _adata.SESSIONS_LINES_MAX = 5
        cov = command_coverage(root, "LN", lan)
        ok("REQ-RPT-079", cov.partial and list(cov.touched) == ["10.0.0.2", "10.0.0.3"],
           f"the newline that ends a file does not spend a unit of the line budget: a cap of 5 lines reads 5 lines of a file of 6 ({cov})")
        _adata.SESSIONS_LINES_MAX = 4
        cov = command_coverage(root, "LN", lan)
        ok("REQ-RPT-079", cov.partial and list(cov.touched) == ["10.0.0.3"] and cov.touched["10.0.0.3"][1] == datetime(2026, 12, 3, 10, tzinfo=timezone.utc),
           f"past the line cap only the newest lines of the newest files are examined, the older file is left out, and the last date stays right ({cov})")
        _adata.SESSIONS_LINES_MAX = old_limits[4]
        cov = command_coverage(root, "LN", lan)
        ok("REQ-RPT-079", not cov.partial and list(cov.touched) == lan, "inside the line cap every command counts")
        workspace_with("RG", {"s.jsonl": call_entry("r1", "k", "nmap " + " ".join(f"10.0.0.{i}" for i in range(1, 6))) + "\n"})
        five = [f"10.0.0.{i}" for i in range(1, 6)]
        _adata.COMMAND_RANGES_MAX = 2
        cov = command_coverage(root, "RG", five)
        ok("REQ-RPT-079", cov.partial and len(cov.touched) == 2, f"past the cap of distinct ranges the rest are not examined and the page is partial ({cov})")
        _adata.COMMAND_RANGES_MAX = old_limits[5]
        cov = command_coverage(root, "RG", five)
        ok("REQ-RPT-079", not cov.partial and len(cov.touched) == 5, "inside the cap of distinct ranges every address counts")
        workspace_with("MT", {"s.jsonl": "\n".join(call_entry(f"m{i}", f"k{i}", f"nmap 10.0.0.0/24 run{i}") for i in range(4)) + "\n"})
        _adata.COMMAND_MATCHES_MAX = 3
        cov = command_coverage(root, "MT", five)
        ok("REQ-RPT-079", cov.partial and [cov.touched[a][0] for a in five] == [1] * 5, f"past the budget of command-asset matches the counting stops and the page is partial ({cov})")
        _adata.COMMAND_MATCHES_MAX = old_limits[6]
        cov = command_coverage(root, "MT", five)
        ok("REQ-RPT-079", not cov.partial and [cov.touched[a][0] for a in five] == [4] * 5, "inside the budget of matches every command counts")
        _adata.SESSIONS_SCAN_MAX = 2
        workspace_with("SC", {**{f"old{i}.txt": "" for i in range(5)}, "s.jsonl": call_entry("s1", "k", "scan 10.0.0.5") + "\n"})
        cov = command_coverage(root, "SC", five)
        ok("REQ-RPT-079", not cov.partial and cov.found == 1 and cov.files == 1 and list(cov.touched) == ["10.0.0.5"], f"only regular .jsonl entries count against the file cap, not other files ({cov})")
        _adata.SESSIONS_SCAN_MAX, _adata.SESSIONS_LISTING_MAX = old_limits[2], 3
        workspace_with("LC", {f"old{i}.txt": "" for i in range(6)})
        cov = command_coverage(root, "LC", five)
        page_text = request(ctx, "/w/LC/cobertura", extra=SAME_ORIGIN)[2]
        ok("REQ-RPT-079", cov.crowded and cov.found == 0 and "demasiadas entradas" in page_text and "Sin sesiones de Pi" not in page_text and "Conteo parcial" not in page_text,
           f"a directory with more entries than the listing limit gets its own notice, not «Sin sesiones» nor «Conteo parcial» ({cov})")
    finally:
        _adata.SESSIONS_FILE_MAX, _adata.SESSIONS_TOTAL_MAX, _adata.SESSIONS_SCAN_MAX, _adata.SESSIONS_LISTING_MAX, _adata.SESSIONS_LINES_MAX, _adata.COMMAND_RANGES_MAX, _adata.COMMAND_MATCHES_MAX = old_limits
    folder = workspace_with("UR", {"a.jsonl": call_entry("u1", "k", "scan 10.0.0.5") + "\n"})
    (folder / "a.jsonl").chmod(0)
    try:
        if not os.access(folder / "a.jsonl", os.R_OK):  # root reads anything
            cov = command_coverage(root, "UR", five)
            page_text = request(ctx, "/w/UR/cobertura", extra=SAME_ORIGIN)[2]
            ok("REQ-RPT-079", cov.found == 1 and cov.files == 0 and cov.unreadable == 1 and "no se pudieron leer" in page_text and "Sin sesiones de Pi" not in page_text,
               f"a session file that cannot be read is «sesiones que no se pudieron leer», not «Sin sesiones de Pi» ({cov})")
    finally:
        (folder / "a.jsonl").chmod(0o600)

    # ---- REQ-RPT-078 / REQ-RPT-079: the second adversarial review (2026-12-10)
    saved_calls, saved_line, saved_seconds = _adata.SESSIONS_CALLS_MAX, _adata.SESSIONS_LINE_MAX, _adata.SESSIONS_SECONDS_MAX

    class CountingPattern:
        def __init__(self, pattern: re.Pattern) -> None:
            self.pattern, self.lengths = pattern, []

        def fullmatch(self, text: str):
            self.lengths.append(len(text))
            return self.pattern.fullmatch(text)

    real_pattern, counting = _adata.LOOKS_LIKE_ADDRESS, CountingPattern(_adata.LOOKS_LIKE_ADDRESS)
    try:
        _adata.LOOKS_LIKE_ADDRESS = counting
        reader, long_address = CommandReader(), "1" * (1 << 20)
        as_range(long_address)
        found_ranges = command_names(f"curl {long_address} {'a:' * (1 << 19)} 10.0.0.5", reader)[0]
    finally:
        _adata.LOOKS_LIKE_ADDRESS = real_pattern
    ok("REQ-RPT-078", found_ranges == {(4, 167772165, 167772165)} and list(reader.known) == ["10.0.0.5"] and max(counting.lengths) == len("10.0.0.5"),
       f"a 1 MiB token made of address characters is never matched, parsed nor remembered: the pattern only ever saw {sorted(set(counting.lengths))}")
    ok("REQ-RPT-078", not hasattr(as_range, "cache_info") and as_range("10.0.0.5") == (4, 167772165, 167772165), "address parsing keeps nothing between requests: as_range has no cache of its own")

    class SweepCount:
        sweeps = 0

    class SweptDict(dict):
        def __iter__(self):
            SweepCount.sweeps += 1
            return super().__iter__()
        items = keys = values = lambda self: (_ for _ in ()).throw(AssertionError("scope swept"))

    class SweptList(list):
        def __iter__(self):
            SweepCount.sweeps += 1
            return super().__iter__()

    base = _adata.scope_index([f"10.0.{n // 256}.{n % 256}" for n in range(1000)] + ["10.9.0.0/24", "10.0.0.0/16"])
    watched = ScopeIndex(base.by_name, SweptDict(base.by_block), base.prefixes, {version: SweptList(found) for version, found in base.blocks.items()})
    answers = [assets_named(watched, {key}, set()) for key in ((4, 167772165, 167772165), (4, 167772160, 167772160 + 255), (4, 168362113, 168362113))]
    ok("REQ-RPT-078", SweepCount.sweeps == 0 and "10.0.0.5" in answers[0] and "10.0.0.0/16" in answers[0] and len(answers[1]) == 257 and answers[2] == {"10.9.0.0/24"},
       f"a command address or CIDR finds its scope lines by position and by prefix length: the scope was walked {SweepCount.sweeps} times")
    looked_up, real_touching = [], _adata.blocks_touching
    try:
        _adata.blocks_touching = lambda index, key: (looked_up.append(key), real_touching(index, key))[1]
        reader, repeated = CommandReader(), set()
        for command in ("nmap 10.0.0.5 10.0.0.6", "curl 10.0.0.5", "ping 10.0.0.6 10.0.0.7"):
            repeated |= assets_named(base, command_names(command, reader)[0], set(), reader)
    finally:
        _adata.blocks_touching = real_touching
    ok("REQ-RPT-078", len(looked_up) == 3 and len(reader.touching) == 3 and {"10.0.0.5", "10.0.0.7"} <= repeated,
       f"each address range of a visit is looked up once, however many commands name it ({len(looked_up)} lookups for 3 ranges in 5 mentions)")
    saved_ranges, saved_tokens = _adata.COMMAND_RANGES_MAX, _adata.COMMAND_TOKENS_MAX
    try:
        _adata.COMMAND_RANGES_MAX = 2
        reader = CommandReader()
        assets_named(base, command_names("nmap 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4", reader)[0], set(), reader)
        ranges_memo = len(reader.touching)
        _adata.COMMAND_RANGES_MAX, _adata.COMMAND_TOKENS_MAX = saved_ranges, 3
        reader = CommandReader()
        names = command_names("scan a1.test b2.test c3.test d4.test e5.test", reader)[1]
        url_reader = CommandReader()
        url_names = command_names("://a.test ://b.test ://c.test x.test y.test z.test", url_reader)[1]
    finally:
        _adata.COMMAND_RANGES_MAX, _adata.COMMAND_TOKENS_MAX = saved_ranges, saved_tokens
    ok("REQ-RPT-078", ranges_memo <= 2, f"the per-visit lookup memo holds at most one entry per distinct address token the cap lets through ({ranges_memo} of 2)")
    ok("REQ-RPT-078", names == {"scan", "a1.test", "b2.test"} and reader.skipped, f"past the cap of command tokens the rest of a command is not read and the reader says so ({sorted(names)})")
    ok("REQ-RPT-078", url_names == {"a.test", "b.test", "c.test"} and url_reader.skipped and url_reader.tokens_left == 0,
       f"the hosts of URLs spend the same token budget as the other tokens: three hosts leave nothing for x, y and z ({sorted(url_names)})")
    ok("REQ-RPT-078", command_names("://a ://b", CommandReader())[1] == {"a", "b"}, "URL hosts are still read when the budget allows")
    out_of_time = CommandReader(Deadline(0))
    out_of_time_tokens = CommandReader(Deadline(0))
    ok("REQ-RPT-079", command_names("a.test b.test c.test", out_of_time_tokens) == (set(), set()) and out_of_time_tokens.skipped,
       "a command is read in slices: with the deadline passed not even its first token is looked at")
    ok("REQ-RPT-079", assets_named(base, {(4, 167772165, 167772165)}, set(), out_of_time) == set() and out_of_time.skipped and out_of_time.deadline.hit and not out_of_time.touching,
       "a lookup that finds the deadline passed stops before looking anything up and the reader says so")

    # a call budget per visit: many toolCall blocks in one line do not escape the line cap
    many_calls = entry("m1", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": "bash", "arguments": {"command": f"scan 10.5.0.{n}"}} for n in range(1, 6)]},
                       "2026-12-01T10:00:00Z")
    workspace_with("N1", {"s.jsonl": many_calls + "\n"})
    pool = [f"10.5.0.{n}" for n in range(1, 6)]
    try:
        _adata.SESSIONS_CALLS_MAX = 3
        cov = command_coverage(root, "N1", pool)
    finally:
        _adata.SESSIONS_CALLS_MAX = saved_calls
    ok("REQ-RPT-079", cov.partial and not cov.timed_out and cov.commands == 3 and list(cov.touched) == pool[2:],
       f"past the cap of commands per visit the walk stops, the newest three of one line stay, and the page is partial ({cov})")
    cov = command_coverage(root, "N1", pool)
    ok("REQ-RPT-079", not cov.partial and cov.commands == 5, "inside the cap of commands every call of a line counts")

    # a line longer than the cap is skipped without parsing
    long_line = call_entry("L1", "c1", "scan 10.6.0.1 " + "x" * 400)
    workspace_with("N2", {"s.jsonl": call_entry("L0", "c0", "scan 10.6.0.2") + "\n" + long_line + "\n"})
    try:
        _adata.SESSIONS_LINE_MAX = 300
        cov = command_coverage(root, "N2", ["10.6.0.1", "10.6.0.2"])
    finally:
        _adata.SESSIONS_LINE_MAX = saved_line
    ok("REQ-RPT-079", cov.partial and list(cov.touched) == ["10.6.0.2"] and cov.commands == 1, f"a line over the line cap is not parsed (its command does not count) and the page is partial ({cov})")
    cov = command_coverage(root, "N2", ["10.6.0.1", "10.6.0.2"])
    ok("REQ-RPT-079", not cov.partial and cov.commands == 2 and _adata.SESSIONS_LINE_MAX >= 4 * 2**20, f"the real line cap ({_adata.SESSIONS_LINE_MAX} bytes) is above an image of 4.5 MiB of base64 and leaves a normal line alone")

    # the wall clock of a visit
    clock_reads = iter(range(10**6))
    stamps = [f"2026-12-0{n}T10:00:00Z" for n in range(1, 7)]
    workspace_with("N3", {"s.jsonl": "\n".join(call_entry(f"t{n}", f"k{n}", f"scan h{n}.test", when=stamps[n - 1]) for n in range(1, 7)) + "\n"})
    hosts = [f"h{n}.test" for n in range(1, 7)]
    reads_allowed = 1 + 1 + 3 * 3  # the deadline itself, the empty piece after the last newline, then per command a line, a call and its tokens
    cov = command_coverage(root, "N3", hosts, clock=lambda: 0.0 if next(clock_reads) < reads_allowed else 99.0)
    ok("REQ-RPT-079", cov.timed_out and cov.partial and cov.commands == 3 and list(cov.touched) == hosts[3:] and cov.touched["h6.test"][1] == datetime(2026, 12, 6, 10, tzinfo=timezone.utc),
       f"when the clock passes the deadline the walk stops: exactly the newest three commands count, the last date is the newest one ({cov})")
    cov = command_coverage(root, "N3", hosts, clock=lambda: 0.0)
    ok("REQ-RPT-079", not cov.timed_out and not cov.partial and cov.commands == 6, "a clock that never passes the deadline changes nothing")
    clock_reads = iter(range(10**6))
    cut_notice = session_notices(type("Ledger", (), {"error": None}), command_coverage(root, "N3", hosts, clock=lambda: 0.0 if next(clock_reads) < 5 else 99.0), "x")
    ok("REQ-RPT-079", "Se alcanzó el tiempo máximo de lectura; conteo parcial" in cut_notice and "tope de lectura" not in cut_notice and "Sin sesiones" not in cut_notice,
       "the notice for a visit that ran out of time says so and does not blame the read caps")
    try:
        _adata.SESSIONS_SECONDS_MAX = 0
        timed = {page: request(ctx, f"/w/N3/{page}", extra=SAME_ORIGIN)[2] for page in ("cobertura", "mapa")}
    finally:
        _adata.SESSIONS_SECONDS_MAX = saved_seconds
    ok("REQ-RPT-079", "Se alcanzó el tiempo máximo de lectura" in timed["cobertura"], "«Cobertura» shows the time notice when the visit runs out of time")
    ok("REQ-RPT-081", "Se alcanzó el tiempo máximo de lectura" in timed["mapa"], "«Mapa» shows the same time notice when the visit runs out of time")

    # a session directory that cannot be read is not «Sin sesiones de Pi»
    for label, mode in (("UD1", 0o400), ("UD2", 0o000)):
        folder = workspace_with(label, {"a.jsonl": call_entry("u1", "k", "scan 10.0.0.5") + "\n"})
        folder.chmod(mode)
        try:
            if not os.access(folder, os.X_OK):  # root reads anything
                cov = command_coverage(root, label, five)
                page_text = request(ctx, f"/w/{label}/cobertura", extra=SAME_ORIGIN)[2]
                ok("REQ-RPT-079", cov.unreadable >= 1 and "no se pudieron leer" in page_text and "Sin sesiones de Pi" not in page_text,
                   f"a sessions directory with mode {mode:03o} is «sesiones que no se pudieron leer», not «Sin sesiones de Pi» ({cov})")
        finally:
            folder.chmod(0o700)

    ok("REQ-RPT-054", "th:nth-child(2){width:192px}.cov-table thead th:nth-child(3){width:30%}" in CSS,
       "the coverage table gives «Tocado, sin hallazgos» a column wide enough for one line and «Comandos» its own")

    # ---- REQ-RPT-078 / REQ-RPT-079 / REQ-RPT-081: the third adversarial review (2026-12-10; one row per finding F1-F12 in specs/035-hosts-vistos-mapa/tasks.md)
    # F1: scope.txt is split, cleaned and read as the guard reads it. The expected values are what the guard's own parseScopeLine answers; the check after the table regenerates them with
    #   node --experimental-strip-types guard_table.mjs <repo>/toolbox/gekko-guard.ts < cases.json     (GUARD_TABLE_JS below is guard_table.mjs)
    guard_table = [
        ('192.0.2.10', [(3221225994, 3221225994)]),
        ('192.0.2.10\n198.51.100.0/24', [(3221225994, 3221225994), (3325256704, 3325256959)]),
        ('\x1f198.51.100.0/24', [None]),
        ('192.0.2.10\x1c198.51.100.0/24', [None]),
        ('192.0.2.10\x1d198.51.100.0/24', [None]),
        ('192.0.2.10\x1e198.51.100.0/24', [None]),
        ('192.0.2.10\x85198.51.100.0/24', [None]),
        ('192.0.2.10\u2028198.51.100.0/24', [None]),
        ('192.0.2.10\u2029198.51.100.0/24', [None]),
        ('198.51.100.9.', [None]),
        ('198.51.100.0/24.', [None]),
        ('\ufeff198.51.100.0/24', [(3325256704, 3325256959)]),
        ('010.0.0.5', [(167772165, 167772165)]),
        ('10.000.0.5', [(167772165, 167772165)]),
        ('10.0.0.5/33', [None]),
        ('10.0.0.5/0', [(0, 4294967295)]),
        ('10.0.0.5/32', [(167772165, 167772165)]),
        ('10.0.0.5/24', [(167772160, 167772415)]),
        ('10.0.0.5/024', [None]),
        ('10.0.0.5/-1', [None]),
        ('0.0.0.0/0', [(0, 4294967295)]),
        ('255.255.255.255', [(4294967295, 4294967295)]),
        ('256.0.0.1', [None]),
        ('1.2.3', [None]),
        ('1.2.3.4.5', [None]),
        ('2001:db8::1', [None]),
        ('2001:db8::/32', [None]),
        ('10.0.0.5 # comment', [(167772165, 167772165)]),
        ('10.0.0.5#comment', [(167772165, 167772165)]),
        ('#10.0.0.5', []),
        ('10.0.0.5 #a\r', [(167772165, 167772165)]),
        ('10.0.0.5#x\u202810.0.0.6', [None]),
        ('10.0.0.5#x\r10.0.0.6', [None]),
        ('10.0.0.5\r\n10.0.0.6\r\n', [(167772165, 167772165), (167772166, 167772166)]),
        ('\t10.0.0.5\t', [(167772165, 167772165)]),
        ('\xa010.0.0.5\xa0', [(167772165, 167772165)]),
        ('\u3000198.51.100.7\u3000', [(3325256711, 3325256711)]),
        ('\u180e198.51.100.7', [None]),
        ('\u200b198.51.100.7', [None]),
        ('\u200a198.51.100.7\u2009', [(3325256711, 3325256711)]),
        ('\x0b198.51.100.7\x0c', [(3325256711, 3325256711)]),
        ('10.0.0.5 10.0.0.6', [None]),
        ('10.0.0.5,10.0.0.6', [None]),
        ('10.0.0.5-10.0.0.9', [None]),
        ('10.0.0.5 - 10.0.0.9', [None]),
        ('10.0.0.5:22', [None]),
        ('http://10.0.0.5/', [None]),
        ('[::1]', [None]),
        ('shop.acme.test', [None]),
        ('shop.acme.test.', [None]),
        ('10.0.0.5/24 # net', [(167772160, 167772415)]),
        ('10.0.0.5/ 24', [None]),
        ('10. 0.0.5', [None]),
        ('\uff11\uff10.0.0.5', [None]),
        ('10.0.0.5\x00', [None]),
        ('10.0.0.5\n\n\n10.0.0.6', [(167772165, 167772165), (167772166, 167772166)]),
        (' \n#only\n', []),
        ('', []),
        ('10.0.0.5/24\n10.0.0.6\nhost\n198.51.100.9.\n\x1f1.1.1.1', [(167772160, 167772415), (167772166, 167772166), None, None, None]),
    ]
    got = [(text, [guard_scope_range(line) for line in scope_lines(text)]) for text, _ in guard_table]
    ok("REQ-RPT-078", got == guard_table, f"scope.txt is split, cleaned and read as toolbox/gekko-guard.ts does, case by case ({[repr(g[0]) for g, e in zip(got, guard_table) if g != e]})")
    GUARD_TABLE_JS = """import { readFileSync } from "node:fs";
const { parseScopeLine } = await import(process.argv[2]);
const cases = JSON.parse(readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map((text) => text.split("\\n").map((raw) => raw.replace(/#.*/, "").trim()).filter(Boolean).map((line) => {
  const e = parseScopeLine(line);
  return e ? [e.net, (e.net | (~e.mask >>> 0)) >>> 0] : null;
}))));
"""
    (tmp / "guard_table.mjs").write_text(GUARD_TABLE_JS)
    regenerated = subprocess.run(["node", "--experimental-strip-types", str(tmp / "guard_table.mjs"), str(HERE.parent.parent / "toolbox" / "gekko-guard.ts")],
                                 input=json.dumps([text for text, _ in guard_table]), capture_output=True, text=True, timeout=60,
                                 env={k: v for k, v in os.environ.items() if k != "GEKKO_GUARD_SELFTEST"})  # the guard's own selftest runs this one: importing it must not start another
    from_guard = [[None if r is None else tuple(r) for r in lines] for lines in json.loads(regenerated.stdout)] if regenerated.returncode == 0 else regenerated.stderr[-200:]
    ok("REQ-RPT-078", from_guard == [expected for _, expected in guard_table],
       "the table is what the guard answers NOW: if its rule changes (spec 034 touches parseScopeLine) this fails until the Python port and the table follow")
    # the whole FILE, through the guard's own reader (not exported: a copy of the guard that exports it, next to the real sibling modules)
    whole_dir = tmp / "whole_file"
    guard_copy = whole_dir / "guard"
    guard_copy.mkdir(parents=True)
    for sibling in (HERE.parent.parent / "toolbox").glob("*.ts"):
        if sibling.name != "gekko-guard.ts":
            (guard_copy / sibling.name).symlink_to(sibling)
    (guard_copy / "gekko-guard.ts").write_text((HERE.parent.parent / "toolbox" / "gekko-guard.ts").read_text()
                                            # the reader's name depends on the guard's version: `loadScope(path)`, or `scopeFromHosts(scopeHosts(path))` once the file is read in one place (REQ-SCP-004)
                                            + '\nexport const wholeFile = (file: string) => (typeof loadScope === "function" ? loadScope(file) : scopeFromHosts(scopeHosts(file)));\n')
    (guard_copy / "load.mjs").write_text('const { wholeFile } = await import(process.argv[2]);\n'
                                         'console.log(JSON.stringify(process.argv.slice(3).map((file) => wholeFile(file).approved.map((e) => [e.net, (e.net | (~e.mask >>> 0)) >>> 0]))));\n')
    scope_files = ["# alcance del cliente\r10.0.0.0/8\r# fin\r\n", "10.0.0.5\r\n10.0.0.0/24\r\n", "10.0.0.5 # a # b\n#c\r10.0.0.0/8 #\n", "\ufeff10.0.0.5\n",
                   "\u3000\n\xa0\n10.0.0.6\n", "10.0.0.7#x\n", "192.168.001.0/24\n010.0.5.7\n10.0.0.5/032\n", "10.0.0.5", "10.0.0.5#x\u202810.0.0.6\n10.0.0.8\u2028\n", "",
                   "host.test\n2001:db8::/32\n10.0.0.5:22\n10.0.0.5.\n10.0.0.0/33\n", "10.0.0.5\x00\n\x1c10.0.0.6\n10.0.0.9\x1c\n", "10.0.0.5\n10.0.0.5 # dup\n", "#\r#\r10.0.0.1\n10.0.0.2\r10.0.0.3\n",
                   "10.0.0.5 \t# x\r\n\r\n  172.16.0.0/12  \n"]
    for number, content in enumerate(scope_files):
        folder = whole_dir / "engagements" / f"F{number}"
        folder.mkdir(parents=True)
        (folder / "scope.txt").write_bytes(content.encode("utf-8"))
    from_page = [list(dict.fromkeys(r for a in scope_assets(read_scope_file(whole_dir, f"F{n}").text) if (r := guard_scope_range(a)) is not None)) for n in range(len(scope_files))]
    whole = subprocess.run(["node", "--experimental-strip-types", str(guard_copy / "load.mjs"), str(guard_copy / "gekko-guard.ts"), *(str(whole_dir / "engagements" / f"F{n}" / "scope.txt") for n in range(len(scope_files)))],
                           capture_output=True, text=True, timeout=60, env={k: v for k, v in os.environ.items() if k != "GEKKO_GUARD_SELFTEST"})
    from_loader = [list(dict.fromkeys(tuple(r) for r in ranges)) for ranges in json.loads(whole.stdout)] if whole.returncode == 0 else whole.stderr[-300:]
    ok("REQ-RPT-078", from_loader == from_page and len(scope_files) >= 12 and any(from_page),
       f"{len(scope_files)} whole scope.txt files (CR alone, CRLF, two #, BOM, Unicode spaces, leading zeros, U+2028, NUL, no final newline) give the guard's own file reader the same address blocks as `read_scope_file` + `scope_assets` ({from_loader if from_loader != from_page else 'equal'})")
    ok("REQ-RPT-078", [scope_block(a) for a in ("10.0.0.5.", "198.51.100.9.", "010.0.0.5", "10.0.0.0/24", "2001:db8::/32", "shop.acme.test", "10.0.0.5/33")]
       == [None, None, (4, 167772165, 167772165), (4, 167772160, 167772415), (6, int(ipaddress.ip_address("2001:db8::")), int(ipaddress.ip_address("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"))), None, None],
       "a scope line is an address block only if the guard reads it (IPv4 or IPv4/0-32, leading zeros as it reads them) or it is plain IPv6; a trailing dot or /33 makes it a name")
    workspace_with("G1", {"s.jsonl": call_entry("g1", "c1", "nmap 198.51.100.9 10.0.0.5 10.0.0.6") + "\n"})
    (root / "engagements" / "G1" / "scope.txt").write_text("198.51.100.9.\n\ufeff10.0.0.5\n010.0.0.6\n")
    guard_page = request(ctx, "/w/G1/cobertura", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-076", dict(re.findall(r'<th scope="row">([^<]+)</th><td><span class="state [^"]*">([^<]*)</span>', guard_page))
       == {"198.51.100.9.": "Sin tocar", "10.0.0.5": "Tocado, sin hallazgos", "010.0.0.6": "Tocado, sin hallazgos"} and guard_page.count("el guard no la aplica") == 1,
       "«Cobertura» does not count a command as touching a line the guard ignores (198.51.100.9. with a final dot), reads a line with a BOM or leading zeros as the guard does, and marks the ignored line")

    # spec 034: `192.0.2.10  # portal.ejemplo.com` names the line. The label rule is the launcher's (`scopePairs`), compared on whole files with the guard's own reader
    (guard_copy / "pairs.mjs").write_text('const { wholeFile } = await import(process.argv[2]);\n'
                                          'console.log(JSON.stringify(process.argv.slice(3).map((file) => wholeFile(file).pairs ?? [])));\n')
    label_files = ["192.0.2.10  # Portal.Ejemplo.COM\n192.0.2.11  # web\n10.9.0.0/24  # red.ejemplo.com\n192.0.2.12 # dc01.corp.local otra cosa\n192.0.2.10  # portal.ejemplo.com\n"
                   "192.0.2.13  # api.ejemplo.com\n999.1.1.1  # mal.ejemplo.com\n",
                   "192.0.2.10  # a.b; rm -rf /\n192.0.2.10  # $(id).ejemplo.com\n192.0.2.10  # a.b\\nc.d\n192.0.2.10 # x.y # gekko-scope\n192.0.2.10  # ok.ejemplo.com\n",
                   "010.0.0.5 # lead.ejemplo.com\r\n10.0.0.6 #\tTAB.ejemplo.com\u3000\n\ufeff10.0.0.7 # bom.ejemplo.com\n10.0.0.8 # 1.2.3.4\n10.0.0.9 # a.b.c.123\n",
                   "10.0.0.1 # x.y\n10.0.0.2 # z.y\n10.0.0.1 # w.y\n10.0.0.3 # \u212a.ejemplo.com\n10.0.0.4 # a.b\u2028c.d\n10.0.0.5#pegado.ejemplo.com\n10.0.0.6 # -mal.ejemplo.com\n",
                   "10.0.0.5 # " + "a" * 64 + ".ejemplo.com\n10.0.0.6 # " + ".".join(["a" * 60] * 5) + ".com\n10.0.0.7 #\n# 10.0.0.8 # comentado.ejemplo.com\n"]
    for number, content in enumerate(label_files):
        folder = whole_dir / "engagements" / f"L{number}"
        folder.mkdir(parents=True)
        (folder / "scope.txt").write_bytes(content.encode("utf-8"))
    from_labels = [sorted([ip, name] for ip, names in scope_labels(read_scope_file(whole_dir, f"L{n}").text).items() for name in names) for n in range(len(label_files))]
    launcher = subprocess.run(["node", "--experimental-strip-types", str(guard_copy / "pairs.mjs"), str(guard_copy / "gekko-guard.ts"),
                               *(str(whole_dir / "engagements" / f"L{n}" / "scope.txt") for n in range(len(label_files)))],
                              capture_output=True, text=True, timeout=60, env={k: v for k, v in os.environ.items() if k != "GEKKO_GUARD_SELFTEST"})
    from_launcher = [sorted(pairs) for pairs in json.loads(launcher.stdout)] if launcher.returncode == 0 else launcher.stderr[-300:]
    ok("REQ-RPT-076", from_launcher == from_labels and from_labels[0] == [["192.0.2.10", "portal.ejemplo.com"], ["192.0.2.13", "api.ejemplo.com"]] and sum(map(len, from_labels)) >= 8,
       f"{len(label_files)} scope files with labels (case, one-word label, CIDR, spaces, shell characters, leading zeros, BOM, Unicode spaces, numeric last label, U+2028, an over-long name) "
       f"give the same IP–name pairs as the guard's own reader ({from_launcher if from_launcher != from_labels else 'equal'})")
    named_row = {"id": "F-1", "title": "t", "severity": "high", "status": "hypothesis", "target": "https://Portal.Ejemplo.COM:8443/login"}
    labelled_scope = "192.0.2.10  # portal.ejemplo.com\n192.0.2.13  # api.ejemplo.com\n10.9.0.0/24  # red.ejemplo.com\n192.0.2.12\n"
    workspace_with("NM", {"s.jsonl": "\n".join(call_entry(f"n{n}", f"c{n}", command, tool="session_send", field="input") for n, command in enumerate(
        ["curl -s http://API.ejemplo.com/v1", "curl -s http://sub.api.ejemplo.com/ http://api.ejemplo.com.otro.net/ http://red.ejemplo.com/"])) + "\n"})
    (root / "engagements" / "NM" / "scope.txt").write_text(labelled_scope)
    (root / "engagements" / "NM" / "findings.jsonl").write_text(json.dumps(named_row) + "\n")
    named_assets = ["192.0.2.10", "192.0.2.13", "10.9.0.0/24", "192.0.2.12"]
    named_cov = command_coverage(root, "NM", named_assets, labels=scope_labels(labelled_scope))
    named_rows = [(1, named_row)]
    by_line, outside_rows = coverage(labelled_scope, named_rows)
    named_page = request(ctx, "/w/NM/cobertura", extra=SAME_ORIGIN)[2]
    named_states = dict(re.findall(r'<th scope="row">([^<]+)</th><td><span class="state [^"]*">([^<]*)</span>', named_page))
    ok("REQ-RPT-076", [len(hits) for _, hits in by_line] == [1, 0, 0, 0] and outside_rows == [] and coverage("192.0.2.10\n", named_rows)[1] == named_rows
       and named_states == {"192.0.2.10": "Con hallazgos", "192.0.2.13": "Tocado, sin hallazgos", "10.9.0.0/24": "Sin tocar", "192.0.2.12": "Sin tocar"},
       f"a finding aimed at the FQDN label of a scope IP is that line's, not one outside the scope; without the label it is outside ({named_states})")
    ok("REQ-RPT-078", [count_of(named_cov, a) for a in named_assets] == [0, 1, 0, 0] and count_of(command_coverage(root, "NM", named_assets), "192.0.2.13") == 0
       and count_of(host_map(root, "NM", named_assets, labels=scope_labels(labelled_scope))[0], "192.0.2.13") == 1,
       f"a command that names the label touches the line (any case); a subdomain, the label inside a longer name and the label of a CIDR line do not; «Mapa» and «Grafo» count the same ({named_cov.touched})")

    # F2: bounded reading of scope.txt, one index per visit, a scope that cannot be read is not an empty one
    saved_scope = (_adata.SCOPE_BYTES_MAX, _adata.SCOPE_LINES_MAX)
    make_workspace(root, "SC1", [], scope=False)
    (root / "engagements" / "SC1" / "scope.txt").write_text("".join(f"10.7.0.{n}\n" for n in range(1, 11)))
    try:
        _adata.SCOPE_LINES_MAX = 4
        by_lines = request(ctx, "/w/SC1/cobertura", extra=SAME_ORIGIN)[2]
        _adata.SCOPE_LINES_MAX, _adata.SCOPE_BYTES_MAX = saved_scope[1], 30
        by_bytes, by_bytes_map = request(ctx, "/w/SC1/cobertura", extra=SAME_ORIGIN)[2], request(ctx, "/w/SC1/mapa", extra=SAME_ORIGIN)[2]
    finally:
        _adata.SCOPE_BYTES_MAX, _adata.SCOPE_LINES_MAX = saved_scope
    ok("REQ-RPT-079", "En alcance ≥ 4 ·" in by_lines and "no se miraron al menos 6 líneas" in by_lines and by_lines.count('<th scope="row">10.7.0.') == 4
       and "En alcance ≥ 3 ·" in by_bytes and "no se miraron al menos 7 líneas" in by_bytes and by_bytes.count('<th scope="row">10.7.0.') == 3
       and "no se miraron al menos 7 líneas" in by_bytes_map and "En alcance ≥ 3 ·" in by_bytes_map,
       "past the line cap or the byte cap of scope.txt (the cut line is dropped) both pages say how many lines were not looked at and count the assets as «≥»")
    unreadable_scope = make_workspace(root, "SC2", [], scope=False)
    (tmp / "elsewhere-scope.txt").write_text("10.0.0.5\n")
    (unreadable_scope / "scope.txt").symlink_to(tmp / "elsewhere-scope.txt")
    make_workspace(root, "SC3", [], scope=False)
    (root / "engagements" / "SC3" / "scope.txt").write_text("# only a comment\n")
    texts = {ws: [request(ctx, f"/w/{ws}/{view}", extra=SAME_ORIGIN)[2] for view in ("cobertura", "mapa")] for ws in ("SC2", "SC3")}
    ok("REQ-RPT-079", all("No se pudo leer scope.txt" in t and "scope.txt no tiene activos" not in t and "No se leyó ningún activo" in t for t in texts["SC2"])
       and all("No se pudo leer scope.txt" not in t and "scope.txt no tiene activos" in t for t in texts["SC3"]) and all("En alcance sin leer" in t for t in texts["SC2"]),
       "a scope.txt that cannot be read (a symlink is refused) is not «scope.txt no tiene activos»; one with only comments is")
    real_index, built = _adata.scope_index, []
    try:
        _adata.scope_index = lambda lines, labels=None: (built.append(len(lines)), real_index(lines, labels))[1]
        request(ctx, "/w/P/mapa", extra=SAME_ORIGIN)
        for_map = len(built)
        request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)
    finally:
        _adata.scope_index = real_index
    ok("REQ-RPT-079", for_map == 1 and len(built) == 2, f"each visit builds the scope index once, not once per consumer ({for_map} for the map, {len(built) - for_map} for the coverage page)")

    mixed_rows = [(n, {"target": t}) for n, t in enumerate(("10.0.0.5", "http://10.0.1.9:80/x", "Shop.Acme.Test:443", "[2001:db8::5]:80", "10.0.0.7/24", "", "other.test", "fe80::1%eth0", "10.0.0.5", None, "shop.acme.test.", "10.0.0.255", "10.0.0.0", "10.0.1.0"), 1)]
    mixed_scope = "10.0.0.0/24\n10.0.1.9\nshop.acme.test\n2001:db8::/32\nother.test.\n10.0.0.5 # again\n0.0.0.0/0\nfe80::1%eth0\n"
    by_rule = [(asset, [(n, row) for n, row in mixed_rows if (host := target_host(row.get("target"))) and asset_matches(asset, host)]) for asset in dict.fromkeys(scope_lines(mixed_scope))]
    ok("REQ-RPT-076", coverage(mixed_scope, mixed_rows)[0] == by_rule and any(hits for _, hits in by_rule),
       "the finding-to-line match by dictionary and position gives exactly what asset_matches (kept as the reference rule) gives for every line against every finding")

    # F3: a partial read never prints what only a complete one can say
    make_workspace(root, "TP", [])
    workspace_with("TP", {"s.jsonl": "\n".join(call_entry(f"t{n}", f"k{n}", f"scan 10.0.0.{n}") for n in range(1, 4)) + "\n"})
    real_tail = _adata._read_tail
    try:
        _adata.SESSIONS_SECONDS_MAX = 0
        out_of_time = {view: request(ctx, f"/w/TP/{view}", extra=SAME_ORIGIN)[2] for view in ("cobertura", "mapa")}
    finally:
        _adata.SESSIONS_SECONDS_MAX = saved_seconds
    tail_hits = []
    def fail_tail(*args):
        tail_hits.append(args)
        raise OSError("denied")
    with mock.patch("findings_web_pkg.analysis_data._read_tail", fail_tail):
        cannot_open = {view: request(ctx, f"/w/TP/{view}", extra=SAME_ORIGIN)[2] for view in ("cobertura", "mapa")}
    assert tail_hits, "centinela R1: _read_tail fault injection nunca se disparó"
    ok("REQ-RPT-079", all("ningún comando reconocible" not in t and "el formato de Pi cambió" not in t and "no se llegó a leer ninguna sesión" in t for t in out_of_time.values())
       and "Sin tocar ≤ 1" in out_of_time["cobertura"] and "Tocados sin hallazgos ≥ 0" in out_of_time["cobertura"] and "Sin tocar (lectura parcial)" in out_of_time["cobertura"]
       and "Fuera del alcance ≥ 0 · Intentos no ejecutados ≥ 0" in out_of_time["mapa"] and "Ninguna dirección fuera del alcance apareció" not in out_of_time["mapa"]
       and "la lectura fue parcial" in out_of_time["mapa"] and "Sin tocar (lectura parcial)" in out_of_time["mapa"],
       "a visit that ran out of time before reading anything says so: no «ningún comando reconocible» or «el formato de Pi cambió», counters with ≥ / ≤, the states «lectura parcial», no «Ninguna dirección»")
    ok("REQ-RPT-079", all("no se pudieron leer" in t and "ningún comando reconocible" not in t and "Sin tocar (lectura parcial)" in t for t in cannot_open.values())
       and "Ninguna dirección fuera del alcance apareció" not in cannot_open["mapa"] and "Sin tocar ≤ 1" in cannot_open["cobertura"],
       "session files that cannot be opened (even as root: the reader is made to fail) leave the same partial wording, never «Ninguna dirección…» nor a plain «Sin tocar»")
    ok("REQ-RPT-079", "Sin tocar</span>" in request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)[2] and "(lectura parcial)" not in request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)[2] and "≥" not in request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)[2],
       "a complete read keeps the plain wording")

    # F8: a newer copy of a blocked call, saved without its result, does not hide the older blocked one
    blocked_old = (call_entry("b1", "c1", "curl http://198.51.100.10/") + "\n" + result_entry("b1r", "c1", isError=True)).encode()
    without_result = call_entry("b1", "c1", "curl http://198.51.100.10/").encode()
    ok("REQ-RPT-078", [(call.command[:4], ran_) for call, ran_ in UniqueCalls([without_result, blocked_old])] == [("curl", True), ("curl", False)]
       and [ran_ for _, ran_ in UniqueCalls([blocked_old, blocked_old])] == [False] and [ran_ for _, ran_ in UniqueCalls([without_result, without_result])] == [True],
       "a call saved without its result (ran, as far as the file says) does not hide a blocked copy of the same call; two copies of the same kind are still one")

    # F12 (M1): with two results for one call the first after it wins
    two_results = "\n".join([call_entry("a", "call_1", "CMD"), result_entry("b", "call_1", isError=False, durationMs=1), result_entry("c", "call_1", isError=True)])
    paired_twice = file_calls(two_results.encode())
    ok("REQ-RPT-078", len(paired_twice) == 1 and call_ran(paired_twice[0]) and paired_twice[0].result["isError"] is False,
       "two results for one call id: the earliest after the call is its result, a later one (here an error without durationMs) does not turn it into a blocked call")

    # ---- REQ-RPT-077: the page stays read-only and isolated
    tree_digest = lambda directory: {str(f.relative_to(directory)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(directory.rglob("*")) if f.is_file()}
    before_tree = tree_digest(root / "engagements" / "P")
    page_again = request(ctx, "/w/P/cobertura", extra=SAME_ORIGIN)
    ok("REQ-RPT-077", tree_digest(root / "engagements" / "P") == before_tree and ".pi-sessions/s1.jsonl" in before_tree and page_again[0] == 200 and request(ctx, "/w/P/cobertura", method="POST", extra=SAME_ORIGIN)[0] == 405,
       "requesting the page leaves every file of the workspace, the sessions included, with the same sha256, and a POST is refused with 405")
    make_workspace(root, "A", [])
    (root / "engagements" / "A" / "scope.txt").write_text("10.0.0.5\n")
    workspace_with("B", {"b.jsonl": call_entry("b1", "c1", "scan 10.0.0.5")})
    ok("REQ-RPT-077", "Sin tocar</span>" in request(ctx, "/w/A/cobertura", extra=SAME_ORIGIN)[2] and "Tocado, sin hallazgos</span>" not in request(ctx, "/w/A/cobertura", extra=SAME_ORIGIN)[2],
       "the sessions of workspace B that name an asset of workspace A do not touch it")


def _check_session_lines(ok, call_entry, entry, result_entry, real, stamp) -> None:
    # ---- REQ-RPT-078: the calls of one session file
    found = file_calls(real)
    ok("REQ-RPT-078", [c.command for c in found] == ["echo scan 192.0.2.10", "echo BLOCKME 198.51.100.7", "echo a 192.0.2.10", "false", "echo operador 203.0.113.9"],
       "a real Pi 1.8.0 session yields its four bash calls and the operator's !command (bashExecution), in order")
    ok("REQ-RPT-078", [call_ran(c) for c in found] == [True, False, True, True, True],
       "the call the extension blocked (error result without durationMs) did not run; the one that ran and failed (error with durationMs), the ok one and a !command did")
    ok("REQ-RPT-078", found[0].key == ("ce44da4f", "2026-12-10T04:44:13.373Z", "call_1") and found[4].key == ("a936d106", "2026-12-10T04:44:13.420Z", None)
       and found[4].result is not None and found[4].result["output"] == "operador 203.0.113.9\n",
       "the key of a call is (entry id, entry time, call id); a bashExecution has no call id and is its own result (spec 035: its output is what the command printed)")
    sources = [call_entry("e1", "c1", "SHELL-CMD", "session_new"), call_entry("e2", "c2", "SEND-INPUT", "session_send", "input"),
               entry("e3", {"role": "assistant", "content": [{"type": "toolCall", "id": "c3", "name": "session_new", "arguments": {"name": "NAME-CANARY", "command": "SHELL-2"}}]}),
               entry("e4", {"role": "user", "content": [{"type": "text", "text": "USER-CANARY 10.0.0.1"}]}),
               entry("e5", {"role": "assistant", "content": [{"type": "text", "text": "TEXT-CANARY"}, {"type": "toolCall", "id": "c5", "name": "read", "arguments": {"path": "READ-CANARY"}}]}),
               call_entry("e6", "c6", "GREP-CANARY", "grep", "pattern"), call_entry("e7", "c7", "SEND-AS-COMMAND", "session_send", "command"),
               entry("e8", {"role": "toolResult", "toolCallId": "c1", "toolName": "bash", "content": [{"type": "text", "text": "OUTPUT-CANARY"}], "isError": False, "durationMs": 1,
                            "nestedCalls": [{"type": "toolCall", "id": "n1", "name": "bash", "arguments": {"command": "NESTED-CANARY"}}]}),
               json.dumps({"type": "compaction", "id": "e9", "timestamp": stamp, "summary": "SUMMARY-CANARY", "message": {"role": "assistant", "content": [
                   {"type": "toolCall", "id": "c9", "name": "bash", "arguments": {"command": "COMPACT-CANARY"}}]}})]
    ok("REQ-RPT-078", [c.command for c in file_calls("\n".join(sources).encode())] == ["SHELL-CMD", "SEND-INPUT", "SHELL-2"],
       "only bash/session_new command, session_send input and bashExecution command count: not session_new.name, user or model text, read/grep, a tool result, nested calls or a compaction entry")
    twice = "\n".join([call_entry("a", "call_1", "FIRST"), call_entry("b", "call_1", "SECOND"), result_entry("c", "call_1", isError=False, durationMs=1),
                       call_entry("d", "call_2", "NO-RESULT"), result_entry("e", "call_9", isError=True)])
    paired = file_calls(twice.encode())
    ok("REQ-RPT-078", [(c.command, c.result is not None) for c in paired] == [("FIRST", False), ("SECOND", True), ("NO-RESULT", False)],
       "a result pairs by call id in file order; a call id repeated before its result leaves the first call without one; a result nobody asked for is ignored")

    # ---- REQ-RPT-079: lines that are not what they should be
    broken = ["not json", "[1]", "7", "null", '{"type":"message"}', '{"type":"message","id":"x","message":5}', '{"type":"message","id":7,"message":{"role":"bashExecution","command":"ID-CANARY"}}',
              '{"type":"message","id":"b1","message":{"role":"assistant","content":"just text"}}', '{"type":"message","id":"b2","message":{"role":"assistant","content":[5,"x",null,{"type":"toolCall"}]}}',
              '{"type":"message","id":"b3","message":{"role":"assistant","content":[{"type":"toolCall","id":"c","name":"bash","arguments":[1]}]}}',
              '{"type":"message","id":"b4","message":{"role":"assistant","content":[{"type":"toolCall","id":"c","name":"bash","arguments":{"command":5}}]}}',
              '{"type":"message","id":"b5","message":{"role":"bashExecution","command":["x"]}}', '{"type":"message","id":"b6","message":{"role":"toolResult","toolCallId":[1]}}',
              '{"type":"message","id":"b7","message":{"n":' + "9" * 5000 + "}}", "[" * 100000]
    survivors = file_calls("\n".join(broken).encode() + b"\n\xff\xfe not utf-8\n" + call_entry("g1", "c1", "GOOD-ONE").encode() + b"\n\n" + call_entry("g2", "c2", "GOOD-TWO").encode() + b"\n")
    ok("REQ-RPT-079", [c.command for c in survivors] == ["GOOD-ONE", "GOOD-TWO"],
       "a line that is not JSON or not the expected shape (wrong types, a 5000-digit integer, 100000 levels of nesting, bad bytes) is skipped and the rest of the file still counts")

    # ---- REQ-RPT-078: what «naming» an asset means
    touches = lambda asset, command: asset in assets_named(_adata.scope_index([asset]), *command_names(command, CommandReader()))
    named = {("10.0.0.5", "nmap -sV 10.0.0.5"): True, ("10.0.0.5", "curl http://10.0.0.5:8080/x"): True, ("10.0.0.5", "nc 10.0.0.5:22"): True, ("10.0.0.5", "ssh root@10.0.0.5"): True,
             ("10.0.0.5", "nmap 10.0.0.50"): False, ("10.0.0.5", "nmap 110.0.0.5 10.0.0.55"): False, ("10.0.0.5", "curl 10.0.0.5.evil.io"): False,
             ("10.0.0.0/24", "curl 10.0.0.7"): True, ("10.0.0.7", "nmap 10.0.0.0/24"): True, ("10.0.0.0/25", "nmap 10.0.0.0/24"): True, ("10.0.0.0/24", "nmap 10.0.0.9/32"): True,
             ("10.1.0.0/24", "nmap 10.0.0.0/24"): False, ("10.0.0.0/24", "curl 10.0.1.7"): False,
             ("Shop.Acme.Test", "nmap SHOP.acme.test"): True, ("shop.acme.test", "curl https://shop.acme.test/login?x=1"): True, ("shop.acme.test", "ssh admin@shop.acme.test"): True,
             ("shop.acme.test", "nc shop.acme.test:443"): True, ("shop.acme.test", "curl http://shop.acme.test.:8080/"): True, ("shop.acme.test.", "ping shop.acme.test"): True,
             ("shop.acme.test", "x --host=shop.acme.test"): True,
             ("shop.acme.test", "curl xshop.acme.test"): False, ("shop.acme.test", "curl shop.acme.test.evil.io"): False, ("shop.acme.test", "cat shop.acme.test.txt"): False,
             ("shop.acme.test", "ls salida/shop.acme.test/"): True, ("shop.acme.test", "ls out-shop.acme.test"): False,
             ("2001:db8::/32", "curl -g http://[2001:db8::5]:8443/x"): True, ("2001:db8::5", "ping6 2001:db8::5"): True, ("10.0.0.5", "curl -g http://[2001:db8::5]:80/"): False,
             ("2001:db8::5", "nmap 10.0.0.0/8"): False, ("10.0.0.5", ""): False,
             # a URL host is one address (the /n after it is a path); the user part of a URL is not the host
             ("10.10.10.5", "curl -s http://10.10.10.5/0"): True, ("10.10.10.6", "curl -s http://10.10.10.5/0"): False, ("172.16.9.9", "curl -s http://10.10.10.5/0"): False,
             ("200.0.0.5", "curl http://10.0.0.5/1"): False, ("10.0.0.5", "curl -g http://[::ffff:10.0.0.5]/0"): False, ("2001:db8::5", "curl -g http://[2001:db8::5]:80/0"): True,
             ("acme.test", "curl http://acme.test@evil.io/"): False, ("evil.io", "curl http://acme.test@evil.io/"): True, ("acme.test", "curl http://user:pw@acme.test:8443/x"): True,
             # a command CIDR counts only from /16 (IPv4) or /48 (IPv6), or when it is the very network of the scope line
             ("10.10.10.6", "sshuttle -r root@10.10.10.5 0.0.0.0/0"): False, ("10.10.10.5", "sshuttle -r root@10.10.10.5 0.0.0.0/0"): True, ("0.0.0.0/0", "ip route add 0.0.0.0/0"): True,
             ("2001:db8::5", "echo dead::beef/0"): False, ("10.0.0.7", "nmap 10.0.0.0/8"): False, ("10.0.0.0/8", "nmap 10.0.0.0/8"): True, ("10.0.0.0/8", "nmap 10.0.0.7"): True,
             ("10.0.0.7", "nmap 10.0.0.0/24"): True, ("10.0.9.9", "nmap 10.0.0.0/16"): True, ("10.1.9.9", "nmap 10.0.0.0/15"): False,
             ("2001:db8:1::5", "nmap 2001:db8:1::/48"): True, ("2001:db8:1::5", "nmap 2001:db8::/32"): False, ("2001:db8::/32", "nmap 2001:db8::/32"): True,
             # a trailing dot on a host name changes nothing; on an address the guard ignores the line, so it names no address (spec 035 review F1 reverts R8b of spec 032)
             ("10.0.0.5.", "nmap 10.0.0.5"): False, ("10.0.0.0/24.", "nmap 10.0.0.9"): False, ("shop.acme.test.", "curl shop.acme.test"): True,
             # an IPv6 address may end in "::"; a host or an address followed by a colon or dot is still that host
             ("2001:db8::", "ping6 2001:db8::"): True, ("2001:db8::/32", "ping6 2001:db8::"): True, ("shop.acme.test", "curl shop.acme.test:"): True, ("10.0.0.5", "echo 10.0.0.5."): True}
    wrong = [pair for pair, expected in named.items() if touches(*pair) is not expected]
    ok("REQ-RPT-078", not wrong, f"a command names an asset as the same IP, an IP in its CIDR, a CIDR holding its IP or overlapping it, or the same host (any case, bare, in a URL, host:port, user@host, trailing dot); parts of other names and neighbour IPs do not ({wrong})")
    reader, saved_ranges_max = CommandReader(), _adata.COMMAND_RANGES_MAX
    try:
        _adata.COMMAND_RANGES_MAX = 1
        answers = [reader.read(f"10.0.0.{n}") for n in (5, 6, 5)]
    finally:
        _adata.COMMAND_RANGES_MAX = saved_ranges_max
    ok("REQ-RPT-078", answers == [(4, 167772165, 167772165), None, (4, 167772165, 167772165)] and len(reader.known) == 1 and reader.skipped,
       "past the cap of distinct address tokens a new one is not parsed and the reader says so; one it already knows still answers")
    huge, reader = "a" * (1 << 20), CommandReader()
    ok("REQ-RPT-078", as_range(huge) is None and command_names(f"curl {huge}.test 10.0.0.5", reader)[0] == {(4, 167772165, 167772165)} and list(reader.known) == ["10.0.0.5"],
       "a token longer than any address with its prefix (49 characters) is never parsed nor remembered, and nothing outlives the visit")
    many_singles = _adata.scope_index([f"10.0.{n // 256}.{n % 256}" for n in range(1000)] + ["10.9.0.0/24", "10.9.0.128/25"])
    ok("REQ-RPT-078", len(assets_named(many_singles, {(4, 167772160, 167772160 + 255)}, set())) == 256 and assets_named(many_singles, {(4, 168362113, 168362113)}, set()) == {"10.9.0.0/24", "10.9.0.128/25"},
       "single-address scope lines are found by position (a command CIDR over 256 of them, a command address inside two nested scope CIDRs) without sweeping the scope")
    year_999 = datetime(999, 6, 1, 0, 0, tzinfo=timezone.utc)
    ok("REQ-RPT-076", commands_cell((1, year_999)) == "1 comando · último 0999-06-01 00:00 UTC", "a year below 1000 is shown with four digits")
    ok("REQ-RPT-079", file_calls(b'{"type":"message","id":"u","message":{"\\u0072ole":"bashExecution","command":"x"}}\n') == []
       and len(file_calls(call_entry("k", "c", "x").encode())) == 1, "a line without the bytes \"role\" is skipped before parsing, so an entry whose key is written with unicode escapes is not read")

    ok("REQ-RPT-078", len(command_names("curl 10.0.0.5 10.0.0.5:22 http://10.0.0.5/", CommandReader())[0]) == 1,
       "a command that names an asset several times is still one name, so it adds one command to that asset")
