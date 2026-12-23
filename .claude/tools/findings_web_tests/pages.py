"""List, detail, filters and report availability."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import socket
from pathlib import Path
from unittest import mock

from findings import STATUSES, _CODE_SPAN, render_md, render_report
from findings_web import respond
from findings_web_pkg import chrome as _chrome, findings_views as _fviews
from findings_web_pkg.chrome import CSP, CSS, VIEW_CSS, fmt_time
from findings_web_pkg.core import Ctx, SIN_CORROBORACION, _CONTROL, read_ledger, unsupported_confirmed
from findings_web_pkg.report_views import DOWNLOAD_CSS_HASH, PRINT_CSP, report_html

from .markup import foreign_svg, list_count_of, markup_problems, row_ids, strip_page_js, tiles_of, tr_of
from .support import HOSTILE, make_workspace, run_node, view


def selftest_lists(ok, tmp: Path) -> tuple[Ctx, str]:
    # ---- REQ-RPT-002
    root2 = tmp / "r2"
    fields = ("id", "title", "target", "summary", "impact", "remediation", "cwe", "cve")
    for w in ("w1", "w2"):
        row = {f: f"zq-{w}-{f}-9f3a" for f in fields}
        row.update(severity="high", status="hypothesis", evidence={"command": f"zq-{w}-cmd-9f3a", "output": f"zq-{w}-out-9f3a"})
        make_workspace(root2, w, [row])
    ctx2 = Ctx(root2, 4999, True)
    leaks = []
    for mine, other in (("w1", "w2"), ("w2", "w1")):
        pages = [view(ctx2, f"/w/{mine}/")[2], view(ctx2, f"/w/{mine}/", f"q=zq-{other}")[2],
                 view(ctx2, f"/w/{mine}/f/1")[2], view(ctx2, "/w/nope/f/1")[2]]
        leaks += [f"zq-{other}-" in p for p in pages]
    searched = view(ctx2, "/w/w1/", "q=zq-w2")[2]
    ok("REQ-RPT-002", not any(leaks) and "Sin coincidencias" in searched and not row_ids(searched, "w1"),
       "list, search for the other workspace's canary and detail never carry the other workspace's data")

    # ---- REQ-RPT-003 / 004 / 005 / 006 share a ledger of mixed rows
    root3 = tmp / "r3"
    base = {"evidence": {"command": "c", "artifact": "loot/a.txt", "output": "o"}, "repro": ["s1", "s2"], "kb": ["k1"]}
    rows3 = [
        {**base, "id": "F-0001", "title": "Low thing", "severity": "low", "status": "triaged", "target": "10.0.0.1",
         "cvss": 3.1, "cwe": "CWE-79", "cve": "CVE-2024-1111", "updated": "2026-01-01T00:00:00Z"},
        {**base, "id": "F-0002", "title": "Crit old", "severity": "critical", "status": "confirmed", "corroboration": "second signal",
         "target": "web.local", "cvss": 9.8, "cwe": "CWE-89", "updated": "2026-01-02T00:00:00Z"},
        {**base, "id": "F-0003", "title": "Crit new", "severity": "critical", "status": "confirmed",
         "target": "10.0.0.3", "updated": "2026-03-01T00:00:00Z"},
        {**base, "id": "F-0004", "title": "Info", "severity": "info", "status": "refuted", "updated": "2026-02-01T00:00:00Z"},
        {**base, "id": "F-0005", "title": "High weird", "severity": "high", "status": "weird", "updated": "2026-02-02T00:00:00Z"},
        {**base, "id": "F-0006", "title": "Bogus sev", "severity": "bogus", "status": "hypothesis", "updated": "2026-12-31T00:00:00Z"},
        {**base, "id": "F-0007", "title": "Medium nostatus", "severity": "medium", "updated": "2026-02-03T00:00:00Z"},
    ]
    ledger3 = "".join(json.dumps(r) + "\n" for r in rows3) + "this is not json\n42\n[]\nnull\n\n" \
              '{"id": "F-0008", "status": "confirmed", "cvss": NaN}\n{"id": "F-0009"}\r{"id": "F-0010"}\n'
    make_workspace(root3, "ws", ledger3)
    ctx3 = Ctx(root3, 4999, True)
    _, _, list3 = view(ctx3, "/w/ws/")
    ok("REQ-RPT-003", row_ids(list3, "ws") == [3, 2, 5, 7, 1, 4, 6],
       "list orders critical -> info (unknown severity last), then newest update first")
    row2 = tr_of(list3, 2)
    ok("REQ-RPT-003", all(s in row2 for s in ("F-0002", "critical", "Crit old", "web.local", "confirmed"))
       and "9.8" not in row2 and "CWE-89" not in row2 and "2026-01-02" in row2,
       "the five-column list integrates id with title, retains update, and leaves CVSS and CWE in the detail")
    node3 = run_node(ledger3, [])
    counts = node3["counts"]
    ok("REQ-RPT-003", list_count_of(list3) == str(sum(counts.values()))
       and tiles_of(view(ctx3, "/")[2])["Confirmados"] == f"{counts['confirmed']}/{sum(counts.values())}",
       f"the discreet list count is {sum(counts.values())}; index confirmed/total equals countFindings")
    index3 = view(ctx3, "/")[2]
    index_tiles3 = tiles_of(index3)
    ok("REQ-RPT-003", index_tiles3["Críticos"] == "2" and index_tiles3["Altos"] == "1",
       "index cards count exact severities only")
    ok("REQ-RPT-003", STATUSES == node3["statuses"], "STATUSES equals FINDING_STATUSES")

    st_weird, st_none = tr_of(list3, 5), tr_of(list3, 7)
    ok("REQ-RPT-004", "st-confirmed" not in st_weird and "confirmed" not in st_weird and "estado desconocido: «weird»" in st_weird,
       "an unknown status says so, shows its own text and never looks confirmed")
    lookalikes = [{"id": f"F-{i}", "title": f"look{i}", "severity": sv, "status": st, "corroboration": "c"}
                  for i, (sv, st) in enumerate([("high ", "confirmed "), (["high"], ["confirmed"]), ("High", "Confirmed")], 1)]
    root4 = tmp / "r4"
    make_workspace(root4, "ws", lookalikes)
    list4 = view(Ctx(root4, 4999, True), "/w/ws/")[2]
    trs4 = [tr_of(list4, n) for n in (1, 2, 3)]
    ok("REQ-RPT-004", all("estado desconocido: «" in t and "severidad desconocida: «" in t and "st-confirmed" not in t and "sev-high" not in t for t in trs4)
       and list_count_of(list4) == "3" and "«Confirmed»" in trs4[2],
       "«confirmed », [\"confirmed\"] and «Confirmed» read as unknown status and severity, carry no confirmed class and are not counted")
    ok("REQ-RPT-004", "st-confirmed" not in st_none and "sin estado" in st_none, "a row without status shows «sin estado»")
    ok("REQ-RPT-004", SIN_CORROBORACION in tr_of(list3, 3) and SIN_CORROBORACION not in tr_of(list3, 2),
       "only the confirmed row without corroboration carries «sin corroboración» in the list")
    det3, det2 = view(ctx3, "/w/ws/f/3")[2], view(ctx3, "/w/ws/f/2")[2]
    ok("REQ-RPT-004", SIN_CORROBORACION in det3 and SIN_CORROBORACION not in det2, "…and in the detail")
    ok("REQ-RPT-004", all(f"Línea {n} del ledger" in list3 for n in (8, 9, 10, 11, 13, 14)) and "this is not json" not in list3
       and list3.count("no admite altas") == 6 and "<code>invalid_json</code>" in list3 and "<code>row_type</code>" in list3,
       "one notice per bad line with its number, fixed reason and the no-add/no-render sentence")
    ok("REQ-RPT-004", len(row_ids(list3, "ws")) == 7, "valid rows are still listed next to bad lines")

    ok("REQ-RPT-005", row_ids(view(ctx3, "/w/ws/", "q=CRIT")[2], "ws") == [3, 2]
       and row_ids(view(ctx3, "/w/ws/", "q=crit")[2], "ws") == [3, 2], "search by title, case-insensitive")
    ok("REQ-RPT-005", row_ids(view(ctx3, "/w/ws/", "q=WEB.LOCAL")[2], "ws") == [2]
       and row_ids(view(ctx3, "/w/ws/", "q=cwe-79")[2], "ws") == [1]
       and row_ids(view(ctx3, "/w/ws/", "q=cve-2024-1111")[2], "ws") == [1], "search by target, CWE and CVE")
    ok("REQ-RPT-005", row_ids(view(ctx3, "/w/ws/", "sev=critical")[2], "ws") == [3, 2]
       and row_ids(view(ctx3, "/w/ws/", "q=crit&sev=low")[2], "ws") == [], "severity filter, alone and with a search")
    nomatch = view(ctx3, "/w/ws/", "q=zzzz-nothing")
    ok("REQ-RPT-005", "Sin coincidencias" in nomatch[2] and list_count_of(nomatch[2]) == list_count_of(list3)
       and list_count_of(view(ctx3, "/w/ws/", "sev=high")[2]) == list_count_of(list3),
       "no match says so and the discreet total never changes")

    # ---- REQ-RPT-015 — GET status filter, exact allowlist, and composition
    status_rows = [
        {"id": "F-S1", "title": "needle one", "target": "one", "severity": "high", "status": "hypothesis"},
        {"id": "F-S2", "title": "needle two", "target": "two", "severity": "high", "status": "needs_validation"},
        {"id": "F-S3", "title": "needle three", "target": "three", "severity": "critical", "status": "confirmed", "corroboration": "signal"},
        {"id": "F-S4", "title": "needle four", "target": "four", "severity": "medium", "status": "triaged"},
        {"id": "F-S5", "title": "needle five", "target": "five", "severity": "low", "status": "refuted"},
        {"id": "F-S6", "title": "needle unknown", "target": "six", "severity": "high", "status": "confirmed "},
        {"id": "F-S7", "title": "needle absent", "target": "seven", "severity": "high"},
        {"id": "F-S8", "title": "needle typed", "target": "eight", "severity": "high", "status": ["confirmed"]},
        {"id": "F-S9", "title": "needle case", "target": "nine", "severity": "high", "status": "CONFIRMED",
         "evidence": {"output": "needle output"}},
    ]
    root15 = tmp / "r15"
    make_workspace(root15, "ws", status_rows)
    ctx15 = Ctx(root15, 4999, True)
    def status_ids(query: str) -> list[int]:
        return row_ids(view(ctx15, "/w/ws/", query)[2], "ws")
    status_all = view(ctx15, "/w/ws/")[2]
    status_count = list_count_of(status_all)
    ok("REQ-RPT-015", status_ids("q=needle&sev=high&status=needs_validation") == [2]
       and status_ids("status=confirmed") == [3] and status_ids("status=triaged") == [4]
       and status_ids("status=refuted") == [5],
       "status, severity and search intersect; each exact known status selects only its own valid rows")
    all_status_ids = row_ids(status_all, "ws")
    ok("REQ-RPT-015", status_ids("status=hypothesis") == [1] and status_ids("status=invalid") == all_status_ids
       and status_ids("status=confirmed%20") == all_status_ids
       and status_ids("status=confirmed&status=triaged") == [3],
       "all valid statuses filter; invalid and lookalike values normalize to all; repeated values use the first parsed value")
    status_filtered = view(ctx15, "/w/ws/", "q=needle&sev=high&status=needs_validation",
                           extra={"Cookie": "gekko_tema=claro"})[2]
    ok("REQ-RPT-015", 'name="status"' in status_filtered and 'value="needs_validation" selected' in status_filtered
       and 'name="q"' in status_filtered and 'value="needle"' in status_filtered
       and 'name="sev"' in status_filtered and 'value="high" selected' in status_filtered
       and 'class="tema-claro"' in status_filtered and list_count_of(status_filtered) == status_count
       and '<div class="metric-value st-confirmed">1</div>' in status_filtered
       and all(x not in status_filtered for x in ('class="rail"', 'class="eyebrow"', 'class="page-head"'))
       and 'class="kpi-strip"' in status_filtered and 'class="kpi-link"' in status_filtered
       and "<h1>Hallazgos" in status_filtered.split("</header>", 1)[0]
       and "Crear reporte" in status_filtered.split("</header>", 1)[0]
       and all(x not in view(ctx15, "/")[2] for x in ('class="eyebrow"', 'class="page-head"')),
       "native GET filters preserve values/theme and keep the total count; the kpi-strip counts the whole ledger with no .rail/.eyebrow/.page-head and unified .top header")
    ok("REQ-RPT-015", status_ids("q=needle%20output") == [] and status_ids("q=needle&sev=high&status=hypothesis") == [1]
       and status_ids("q=needle&sev=high&status=needs_validation&other=confirmed") == [2],
       "filter searches do not inspect evidence output and ignore unrelated query parameters")

    # ---- REQ-RPT-006
    full = {"id": "F-FULL", "title": "T-full", "severity": "high", "status": "confirmed", "target": "tgt-full",
            "cvss": 8.1, "cwe": "CWE-22", "cve": "CVE-2023-0001", "summary": "sum-full", "impact": "imp-full",
            "remediation": "rem-full", "corroboration": "cor-full", "blocker": "blk-full", "repro": ["step-one", "step-two"],
            "kb": ["kb-one", "kb-two"], "created": "2026-01-01T00:00:00Z", "updated": "2026-01-02T00:00:00Z",
            "evidence": {"command": "cmd-full", "artifact": "loot/art-full.txt", "output": "out-full"}}
    mixed_raw = ('{"id": 7, "title": ["a", "b"], "evidence": "plain text evidence", "status": 5, "repro": "one string", '
                 '"severity": {"x": 1}, "kb": "kbstr", "target": "lone \\ud800 surrogate", "cvss": true}')
    root6 = tmp / "r6"
    make_workspace(root6, "ws", json.dumps(full) + "\n" + '{"id": "F-MIN"}\n' + mixed_raw + "\nbroken\n")
    make_workspace(root6, "deep", "[" * 100000 + "\n")
    ctx6 = Ctx(root6, 4999, True)
    status, _, d_full = view(ctx6, "/w/ws/f/1")
    ok("REQ-RPT-006", status == 200 and all(v in d_full for v in (
        "high", "confirmed", "T-full", "tgt-full", "8.1", "CWE-22", "CVE-2023-0001", "sum-full", "imp-full", "rem-full",
        "cor-full", "blk-full", "step-one", "step-two", "kb-one", "kb-two", "cmd-full", "loot/art-full.txt", "out-full",
        "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")), "detail shows every field of a full row")
    ok("REQ-RPT-006", "<ol><li>step-one</li><li>step-two</li></ol>" in d_full
       and '<details class="literal"><summary>Ver salida literal</summary><pre>out-full</pre></details>' in d_full,
       "steps are an ordered list and literal output is initially collapsed inside a pre")
    ok("REQ-RPT-006", view(ctx6, "/w/ws/f/2")[0] == 200 and view(ctx6, "/w/ws/f/2")[2].count("—") >= 10,
       "a row with only an id renders with «—» for every absent field")
    sm, _, mixed = view(ctx6, "/w/ws/f/3")
    ok("REQ-RPT-006", sm == 200 and "plain text evidence" in mixed and "one string" in mixed and view(ctx6, "/w/ws/")[0] == 200,
       "a row with mixed types (list title, text evidence, numeric status, text repro) does not crash list or detail")
    ok("REQ-RPT-006", all(view(ctx6, p)[0] == 404 for p in ("/w/ws/f/99", "/w/ws/f/4", "/w/ws/f/abc", "/w/ws/f/0", "/w/ws/f/01",
                                                          "/w/ws/f/", "/w/ws/f/1/x", "/w/nope/f/1", "/w/nope/")),
       "missing line, bad line, non-numeric line and unknown workspace answer 404")
    deep = view(ctx6, "/w/deep/")
    ok("REQ-RPT-006", deep[0] == 200 and "Línea 1 del ledger" in deep[2] and view(ctx6, "/w/deep/f/1")[0] == 404 and view(ctx6, "/")[0] == 200,
       "an absurdly nested ledger line is a bad-line notice instead of crashing any page")
    nested = '{"id": "F-NEST", "title": ' + "[" * 600 + "]" * 600 + ', "severity": "low"}'
    make_workspace(root6, "nest", nested + '\n{"id": "F-OK", "title": "still-here", "severity": "low"}\n')
    nest_pages = [view(ctx6, p) for p in ("/w/nest/", "/w/nest/f/1", "/w/nest/f/2", "/")]
    ok("REQ-RPT-006", all(pg[0] == 200 for pg in nest_pages) and "still-here" in nest_pages[0][2] and "F-NEST" in nest_pages[0][2],
       "a title nested 600 deep does not take the list, the detail or the index down; the other rows show")
    os.utime(root6 / "engagements" / "nest" / "findings.jsonl", (4e11, 4e11))
    ok("REQ-RPT-006", fmt_time(4e11) == "—" and view(ctx6, "/")[0] == 200 and view(ctx6, "/w/nest/")[0] == 200,
       "a ledger whose mtime is out of range shows «—» instead of crashing the index")
    real_list_row, real_detail_page = _chrome.list_row, _fviews.detail_page
    boom_hits = []
    def failing(real, marker, label):
        def wrapped(*args):
            if marker in repr(args):
                boom_hits.append(label)
                raise RuntimeError("cannot render")
            return real(*args)
        return wrapped
    make_workspace(root6, "boom", '{"id": "F-OK", "title": "fine-row"}\n{"id": "F-BOOM", "title": "x"}\n')
    with (mock.patch("findings_web_pkg.chrome.list_row", failing(real_list_row, "F-BOOM", "list_row")),
          mock.patch("findings_web_pkg.findings_views.detail_page", failing(real_detail_page, "F-BOOM", "detail_page"))):
        boom_list, boom_detail = view(ctx6, "/w/boom/"), view(ctx6, "/w/boom/f/2")
    assert set(boom_hits) == {"list_row", "detail_page"}, f"centinela R1: failing mock no se disparó: {boom_hits}"
    ok("REQ-RPT-006", boom_list[0] == 200 and "Línea 2 del ledger: no se pudo mostrar" in boom_list[2] and "fine-row" in boom_list[2]
       and boom_detail[0] == 200 and "Línea 2 del ledger" in boom_detail[2],
       "a row that cannot be rendered becomes a visible placeholder naming its line; the others show and the detail answers 200")
    make_workspace(root6, "titled", [{"id": "F-1", "title": "SECRET-TITLE-6", "severity": "low"}])
    title_tag = re.search(r"<title>(.*?)</title>", view(ctx6, "/w/titled/f/1")[2]).group(1)
    ok("REQ-RPT-006", "SECRET-TITLE-6" not in title_tag and "titled" in title_tag, "the detail page <title> is fixed text plus the workspace name")
    return ctx3, det2


def selftest_detail(ok, tmp: Path) -> None:
    # ---- REQ-RPT-016 — detail sections and persistent ledger warnings
    root16 = tmp / "r16"
    make_workspace(root16, "ws", '{"id":"F-C","title":"confirmed without signal","status":"confirmed",'
                   '"severity":"high","evidence":{"output":"<b>literal</b>\\u001b[31m"}}\n'
                   '{"id":"F-V","title":"operator blocker","status":"needs_validation","severity":"medium",'
                   '"blocker":"operator must check the value"}\n'
                   'line broken\n')
    ctx16 = Ctx(root16, 4999, True)
    confirmed16 = view(ctx16, "/w/ws/f/1")[2]
    blocked16 = view(ctx16, "/w/ws/f/2")[2]
    ok("REQ-RPT-016", all(f'href="#{section}"' in confirmed16 and f'<section id="{section}"' in confirmed16
                           for section in ("resumen", "evidencia", "registro"))
       and 'aria-label="Secciones del hallazgo"' in confirmed16
       and confirmed16.index("Confirmado sin corroboración") < confirmed16.index('<nav class="detail-nav"')
       and blocked16.index("Por validar · bloqueo") < blocked16.index('<nav class="detail-nav"')
       and '<div class="state-strip"><span class="panel-title">Estado del hallazgo</span>' in confirmed16
       and confirmed16.index('class="state-strip"') < confirmed16.index('<nav class="detail-nav"')
       and "detail-side" not in confirmed16,
       "the three native section links target real panels, while missing-corroboration/blocker warnings and .state-strip precede the tabs with no .detail-side")
    hostile_head = tmp / "r16-hostile"
    make_workspace(hostile_head, "ws", [{"id": "F-<script>1", "title": "T-<img src=x>", "target": "h<b>1", "severity": "high", "status": "hypothesis"}])
    hh_page = view(Ctx(hostile_head, 4999, True), "/w/ws/f/1")[2]
    hh_top = re.search(r'<header class="top">.*?</header>', hh_page, re.S)[0]
    ok("REQ-RPT-074", '<h1>F-&lt;script&gt;1</h1>' in hh_top and 'class="top-meta"' in hh_top and "h&lt;b&gt;1" in hh_top
       and "<script>" not in hh_top and "<b>" not in hh_top and "T-&lt;img src=x&gt;" in hh_page and "<img" not in hh_page,
       "spec 074 T2: detail .top carries escaped id and target in .top-meta; hostile title stays escaped in .detail-heading")
    ok("REQ-RPT-016", '<details class="literal"><summary>Ver salida literal</summary>' in confirmed16
       and "&lt;b&gt;literal&lt;/b&gt;�[31m" in confirmed16 and "<b>literal</b>" not in confirmed16
       and 'href="<b>' not in confirmed16 and "Ledger con líneas rotas (1): 3" in confirmed16,
       "literal output stays escaped in a closed details/pre; broken ledger lines remain explicitly visible in detail")
    ok("REQ-RPT-016", view(ctx16, "/export")[0] == 404
       and "Exportar" not in confirmed16 and "<script" not in strip_page_js(confirmed16)
       and strip_page_js(confirmed16).count('<details id="asistente"') == 1
       and strip_page_js(confirmed16).count('href="#asistente"') == 1,
       "no export destination or script is added; the only extra destination is the assistant panel of spec 018 (now a collapsible <details>)")
    ok("REQ-RPT-021", view(ctx16, "/w/ws/reporte")[0] == 200
       and "Línea 3" in view(ctx16, "/w/ws/reporte")[2]
       and view(ctx16, "/w/missing/reporte")[0] == 404,
       "report page exists for one workspace, excludes uncorroborated confirmed rows, and unknown workspaces stay 404")
    report_root = tmp / "r17"
    report_rows = [
        {"id": "F-IN", "title": "HOSTILE \" <img src=x> https://example.invalid\r\n; injected", "severity": "high",
         "status": "confirmed", "corroboration": "second signal", "target": "lab", "summary": "<script>alert(1)</script>\u200b",
         "impact": "onerror=alert(1)", "remediation": "Remediación ñ ¿ ¡ ☃ 漢 😀",
         "evidence": {"command": "echo <img src=x>\u200b", "artifact": "https://example.invalid/loot/a.txt",
                      "output": "line one\nline two <svg onload=x>"},
         "repro": ["step <script>\u202e"], "kb": ["slug <img src=x>\ufeff"]},
        {"id": "F-OUT", "title": "excluded", "severity": "low", "status": "confirmed", "target": "lab"},
        {"id": "F-H", "title": "hypothesis", "severity": "medium", "status": "hypothesis", "target": "lab"},
        {"id": "F-U", "title": "unknown state", "severity": "low", "status": "mystery", "target": "lab"},
        {"id": "F-N", "title": "no state", "severity": "low", "target": "lab"},
    ]
    make_workspace(report_root, "ws", report_rows)
    report_ctx = Ctx(report_root, 4998, True)
    report_ledger = read_ledger(report_root, "ws")
    report_page_response = view(report_ctx, "/w/ws/reporte")
    report_page_body = report_page_response[2]
    ok("REQ-RPT-021", report_ledger.digest == hashlib.sha256((report_root / "engagements/ws/findings.jsonl").read_bytes()).hexdigest()
       and "1 hallazgos incluidos de 5" in report_page_body and "F-OUT" in report_page_body
       and "F-IN" in report_page_body and "desconocido: mystery" in report_page_body and "sin estado: 1" in report_page_body,
       "report page shows included and excluded findings, digest and status counts")
    md_view = view(report_ctx, "/w/ws/reporte", "vista=md")[2]
    ok("REQ-RPT-021", "<pre>" in md_view and "idioma=en" in md_view and md_view.count("<script") == 1 and not markup_problems(md_view, script=True) and "&lt;img" in md_view,
       "document and Markdown views escape hostile text and preserve language/view links")
    sheet_part = report_page_body.split('class="preview sheet doc p-a4"', 1)[1] if 'class="preview sheet doc p-a4"' in report_page_body else ""
    before_sheet = report_page_body.split('class="paper"', 1)[0]
    ok("REQ-RPT-021", report_page_body.count('class="paper"') == 1 and "Vista previa · A4" in report_page_body and "hallazgos incluidos" in report_page_body
       and "F-IN" in sheet_part and "<iframe" not in report_page_body and "Estados del ledger" in before_sheet and 'id="procedencia"' in before_sheet and "Estados del ledger" not in sheet_part
       and '<div class="top-t">' in report_page_body and "Exportar PDF" in report_page_body.split("</header>", 1)[0] and "<pre>" in md_view and 'class="preview sheet doc"' not in md_view
       and "background:#fff" in CSS.split(".sheet{", 1)[1].split("}", 1)[0],
       "the Documento view renders report_body_for inline in a white .sheet in a region named «Vista previa · A4» (spec 029: no paper-head); Markdown view is unchanged and the ledger states sit in the provenance drawer before the sheet, outside it")
    hostile_class = {"clasificacion": "</footer><b>CLASS-INJ</b>"}
    hostile_print = report_html([r for _, r in report_ledger.rows], "es", "tecnico", hostile_class, "ws")
    print_css = hostile_print.split("<style>", 1)[1].split("</style>", 1)[0]
    print_part = print_css.split("@page", 1)[1]
    ok("REQ-RPT-024", "@page{size:A4;" in print_css and "counter(page) \" / \" counter(pages)" in print_css and "print-color-adjust:exact" in print_part
       and all(x in print_part for x in ("break-after:avoid", "break-inside:avoid", ".print-hint{display:none}", "table-footer-group")) and "table-layout:fixed" in print_css and ".doc td,.doc th{overflow-wrap:anywhere}" in print_css
       and '<tfoot class="print-foot"><tr><td>&lt;/footer&gt;&lt;b&gt;CLASS-INJ&lt;/b&gt;</td></tr></tfoot>' in hostile_print and "<b>CLASS-INJ" not in hostile_print
       and "CLASS-INJ" not in print_css and all(re.fullmatch(r'counter\(page\) " / " counter\(pages\)', c) for c in re.findall(r'(?<![-\w])content:([^;}]*)', print_css))
       and "Ctrl+P → Guardar como PDF" in hostile_print and "Encabezados y pies de página" in hostile_print
       and "Ctrl+P → Save as PDF" in report_html([], "en") and "style=" not in hostile_print and "<script" not in hostile_print,
       "the print view carries @page A4, a page counter, exact colors, no-break rules, a hint hidden in print and the classification in an escaped repeating table footer; no template value reaches the CSS")
    unsupported_rows = [{"id": "F-ZW", "title": "zw", "severity": "high", "status": "confirmed", "corroboration": "​"},
                        {"id": "F-BLK", "title": "blk", "severity": "high", "status": "confirmed",
                         "corroboration": "second signal", "blocker": "BLOCKER-CANARY"}]
    unsupported_docs = [report_html(unsupported_rows, lang) for lang in ("en", "es")]
    ok("REQ-RPT-004", unsupported_confirmed(unsupported_rows[0]) and not unsupported_confirmed(unsupported_rows[1])
       and all("F-ZW" not in doc and "F-BLK" in doc and "BLOCKER-CANARY" not in doc for doc in unsupported_docs),
       "a zero-width corroboration is unsupported, and the report hides a confirmed row's blocker and the unsupported row")
    disk_state = lambda: (hashlib.sha256((report_root / "engagements/ws/findings.jsonl").read_bytes()).hexdigest(),
                          sorted(p.name for p in (report_root / "engagements/ws").iterdir()))
    disk_before = disk_state()
    for lang in ("en", "es"):
        query = f"idioma={lang}&ledger={report_ledger.digest}"
        md_response = view(report_ctx, "/w/ws/reporte.md", query)
        html_response = view(report_ctx, "/w/ws/reporte.html", query)
        ok("REQ-RPT-022", md_response[0] == html_response[0] == 200
           and md_response[2] == render_report([r for _, r in report_ledger.rows], lang, "tecnico", None, "ws")
           and md_response[1]["content-type"] == "text/markdown; charset=utf-8"
           and md_response[1]["content-disposition"] == f'attachment; filename="ws-reporte-{lang}.md"'
           and md_response[1]["x-content-type-options"] == "nosniff"
           and md_response[1]["cache-control"] == "no-store"
           and html_response[1]["content-type"] == "text/html; charset=utf-8"
           and html_response[1]["content-disposition"] == f'attachment; filename="ws-reporte-{lang}.html"',
           f"{lang} Markdown equals the CLI projection and Markdown and HTML download with one Content-Type and safe attachment headers")
        print_raw = respond("GET", "/w/ws/reporte.imprimir", query, {"Host": f"127.0.0.1:{report_ctx.port}"}, report_ctx)
        print_headers = dict((k.lower(), v) for k, v in print_raw[1])
        ok("REQ-RPT-024", print_raw[0] == 200 and print_raw[2] == html_response[2].encode()
           and hashlib.sha256(print_raw[2]).hexdigest() == hashlib.sha256(html_response[2].encode()).hexdigest()
           and "content-disposition" not in print_headers and [k.lower() for k, _ in print_raw[1]].count("content-type") == 1
           and {k: v for k, v in print_headers.items() if k not in ("content-type", "content-security-policy")} == {k: v for k, v in html_response[1].items() if k not in ("content-type", "content-security-policy", "content-disposition")}
           and print_headers["content-security-policy"] == PRINT_CSP and f"sha256-{DOWNLOAD_CSS_HASH}" in html_response[2]
           and "script-src" not in PRINT_CSP and "frame-ancestors 'none'" in PRINT_CSP and "default-src 'none'" in PRINT_CSP
           and print_headers["content-type"] == "text/html; charset=utf-8"
           and view(report_ctx, "/w/ws/reporte.pdf", query)[0] == 404,
           f"{lang} the print view is the .html bytes served inline with the same headers (its CSP admits only the page's own style hash), and .pdf is a 404")
        kb_text = md_response[2] + html_response[2] + print_raw[2].decode() + report_page_body.split('class="paper"', 1)[1]
        ok("REQ-RPT-022", "slug" not in kb_text and "KB:" not in kb_text and "KB-" not in kb_text,
           f"{lang} Markdown, HTML, print view and the web sheet carry no KB line or value for a row with kb set (the KB is internal)")
        md_inline = "\n".join(line for line in md_response[2].splitlines()
                              if line.startswith(("#", "- ", "  ")))  # not the fenced evidence lines
        ok("REQ-RPT-022", "<img src=x>" in md_inline
           and not any(t in _CODE_SPAN.sub("C", md_inline) for t in ("<", "![", "](")),
           f"{lang} downloaded Markdown keeps the target's HTML and URLs inside code spans")
        ok("REQ-RPT-023", "<script" not in html_response[2]
           and not re.search(r'(?:href|src)="https?://', html_response[2])
           and "&lt;img" in html_response[2] and "style-src &#x27;sha256-" in html_response[2]
           and "<a " not in html_response[2] and "<img" not in html_response[2]
           and "<link" not in html_response[2] and "@import" not in html_response[2]
           and all(u.startswith("data:image/png;base64,") for u in re.findall(r"url\(([^)]*)\)", html_response[2]))
           and html_response[2] == report_html([r for _, r in report_ledger.rows], lang, "tecnico", None, "ws")
           and not _CONTROL.search(html_response[2]),
           f"{lang} standalone HTML escapes target content")
    ids = ["F-IN"]
    extracted_ids = lambda content: re.findall(r"F-[A-Z]+", content)
    md_ids = extracted_ids(render_md([r for _, r in report_ledger.rows]))
    html_ids = extracted_ids(report_html([r for _, r in report_ledger.rows], "en"))
    print_ids = extracted_ids(view(report_ctx, "/w/ws/reporte.imprimir", f"ledger={report_ledger.digest}")[2])
    rejected_methods = [respond(method, route, f"ledger={report_ledger.digest}",
                                {"Host": f"127.0.0.1:{report_ctx.port}"}, report_ctx)[0]
                        for method in ("PUT", "DELETE", "PATCH", "POST", "HEAD", "OPTIONS")
                        for route in ("/w/ws/reporte", "/w/ws/reporte.md", "/w/ws/reporte.html", "/w/ws/reporte.imprimir")]
    refused = respond("GET", "/w/ws/reporte", "", {"Host": "evil"}, report_ctx)
    disk_after = disk_state()
    ok("REQ-RPT-022", md_ids == html_ids == print_ids == ids
       and rejected_methods == [405] * 24 and refused[0] == 403 and b"F-IN" not in refused[2]
       and disk_before == disk_after,
       "formats share included ids; downloads are read-only and reject other methods and foreign Host")
    empty_root = tmp / "r17-empty"
    make_workspace(empty_root, "empty", [])
    empty_ctx = Ctx(empty_root, 4997, True)
    empty_page = view(empty_ctx, "/w/empty/reporte")[2]
    empty_ledger = read_ledger(empty_root, "empty")
    empty_download = view(empty_ctx, "/w/empty/reporte.md", f"ledger={empty_ledger.digest}")
    ok("REQ-RPT-021", "Workspace sin hallazgos" in empty_page and empty_download[0] == 200
       and empty_download[2] == render_report([], "en", "tecnico", None, "empty") and "_No confirmed findings._" in empty_download[2],
       "empty workspace differs from zero confirmed findings and still offers an empty download")
    old_digest = report_ledger.digest
    invalid_digest = view(report_ctx, "/w/ws/reporte.md", "ledger=not-a-digest")
    missing_digest = view(report_ctx, "/w/ws/reporte.html")
    malformed_file = report_root / "engagements/ws/findings.jsonl"
    valid_bytes = malformed_file.read_bytes()
    malformed_file.write_bytes(valid_bytes + b"not-json\n")
    broken_page = view(report_ctx, "/w/ws/reporte")[2]
    broken_downloads = [respond("GET", f"/w/ws/reporte.{ext}", f"ledger={old_digest}",
                                 {"Host": f"127.0.0.1:{report_ctx.port}"}, report_ctx)
                        for ext in ("md", "html", "imprimir")]
    malformed_file.write_bytes(valid_bytes)
    ok("REQ-RPT-022", invalid_digest[0] == missing_digest[0] == 409
       and "Línea 6" in broken_page and all(status == 409 and b"# Findings" not in body
                                            for status, _, body in broken_downloads),
       "missing or malformed digests and corrupt ledgers reject downloads without partial reports")
    other_ws = [{"id": "F-OTHER", "title": "OTHER-WORKSPACE-CANARY", "severity": "high",
                 "status": "confirmed", "corroboration": "ok", "target": "other"}]
    make_workspace(report_root, "other", other_ws)
    isolated = view(report_ctx, "/w/ws/reporte")[2] + view(report_ctx, "/w/ws/reporte.md", f"ledger={old_digest}")[2]
    ok("REQ-RPT-021", "OTHER-WORKSPACE-CANARY" not in isolated
       and view(report_ctx, "/w/other/reporte")[0] == 200
       and view(report_ctx, "/w/noexiste/reporte.md")[0] == 404,
       "report page and download stay within one workspace")
    socket_attempts = []
    original_connect, original_create_connection = socket.socket.connect, socket.create_connection
    try:
        socket.socket.connect = lambda _sock, address: socket_attempts.append(address)
        socket.create_connection = lambda address, *_args, **_kwargs: socket_attempts.append(address)
        for ext in ("md", "html", "imprimir"):
            respond("GET", f"/w/ws/reporte.{ext}", f"ledger={old_digest}",
                    {"Host": f"127.0.0.1:{report_ctx.port}"}, report_ctx)
    finally:
        socket.socket.connect, socket.create_connection = original_connect, original_create_connection
    ok("REQ-RPT-022", not socket_attempts,
       "report downloads do not make outbound socket connections")
    with (report_root / "engagements/ws/findings.jsonl").open("ab") as f:
        f.write(b'{"id":"F-NEW"}\n')
    stale = view(report_ctx, "/w/ws/reporte.md", f"ledger={old_digest}")
    ok("REQ-RPT-022", stale[0] == 409 and "reporte cambi" in stale[2],
       "stale ledger digest is rejected without returning a report")
    ok("REQ-RPT-016", "@media print{" in CSS and ".detail-panels section{display:block!important}" in CSS,
       "print CSS exposes every detail section regardless of the selected fragment")

    # ---- REQ-RPT-017
    font_urls = re.findall(r'url\("(data:font/woff2;base64,[A-Za-z0-9+/=]+)"\)', CSS)
    ok("REQ-RPT-017", len(font_urls) == 2 and all(base64.b64decode(u.split(",", 1)[1]).startswith(b"wOF2") for u in font_urls)
       and 'font-family:"Space Grotesk"' in CSS and 'font-family:"Michroma"' in CSS and 'font-weight:300 700' in CSS,
       "Space Grotesk and the Michroma subset are bundled as fixed WOFF2 fonts in the hashed CSS")
    ok("REQ-RPT-017", CSP.split("font-src ", 1)[-1].split(";", 1)[0] == "data:"
       and "script-src" not in CSP and "https:" not in CSP,
       "font CSP permits only data:, with no script or remote font permission")


def selftest_markup(ok, tmp: Path) -> None:
    # ---- REQ-RPT-007
    event_attributes = lambda body: [t for t in re.findall(r'<(?:[^>"]|"[^"]*")*>', body) if re.search(r"\son\w+=", re.sub(r'"[^"]*"', '""', t))]
    hostile = " ".join(HOSTILE)
    hostile_row = {f: hostile for f in ("id", "title", "severity", "status", "target", "summary", "impact", "remediation",
                                        "corroboration", "blocker", "cwe", "cve", "cvss")}
    hostile_row.update(evidence={"command": hostile, "artifact": hostile, "output": hostile}, repro=[hostile], kb=[hostile])
    root7 = tmp / "r7"
    make_workspace(root7, "ws", [hostile_row])
    ctx7 = Ctx(root7, 4999, True)
    pages7 = [view(ctx7, p, q) for p, q in (("/", ""), ("/w/ws/", ""), ("/w/ws/f/1", ""), ("/w/ws/", "q=" + hostile), ("/nope", ""))]
    bodies = "".join(p[2] for p in pages7)
    ok("REQ-RPT-007", not re.search(r"<script|<img", "".join(strip_page_js(p[2]) for p in pages7)) and not event_attributes(bodies) and foreign_svg(bodies).count("<svg ") == 4 and "\x1b" not in bodies
       and "&lt;script&gt;" in pages7[2][2],
       "hostile values in every field come out escaped: no <script, <img, event attribute or ESC byte; no <svg other than the module's own icons and gear")
    ok("REQ-RPT-007", not re.search(r"<[^>]*javascript:", "".join(p[2] for p in pages7[:3])) and 'style="' not in bodies and "�" in pages7[2][2], "ledger-derived javascript: never sits inside a tag (the echoed search box is operator input), no style attributes, controls become U+FFFD")
    csp = pages7[0][1]["content-security-policy"]
    css_in_page = re.search(r"<style>(.*?)</style>", pages7[0][2], re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(css_in_page.encode()).digest()).decode()
    ok("REQ-RPT-007", "default-src 'none'" in csp and "script" not in csp and "unsafe" not in csp and "img-src 'self' data:" in csp
       and f"style-src 'sha256-{digest}'" in csp and "form-action 'self'" in csp and "frame-ancestors 'none'" in csp,
       "CSP forbids scripts and other origins; its style hash matches the emitted CSS")
    themed7 = [view(dataclasses.replace(ctx7, loaded_hash="stale"), p, extra={"Cookie": c})
               for c in ("gekko_tema=claro", "gekko_tema=oscuro") for p in ("/", "/w/ws/", "/w/ws/f/1")]
    themed_bodies = "".join(p[2] for p in themed7)
    expected_styles = [css_in_page, css_in_page, VIEW_CSS["detail"]] * 2
    ok("REQ-RPT-007", not re.search(r"<script|<img|https?://", "".join(strip_page_js(p[2]) for p in themed7)) and not event_attributes(themed_bodies) and 'style="' not in themed_bodies
       and all(f"style-src 'sha256-{base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()}'" in p[1]["content-security-policy"]
               and re.findall(r"<style>(.*?)</style>", p[2], re.S) == [style] for p, style in zip(themed7, expected_styles, strict=True)),
       "pages rendered with each theme cookie (and with the new-code notice) keep: no script, no style attribute, no external origin, CSS equal to the hashed one")
    required = ("content-security-policy", "x-content-type-options", "referrer-policy", "cache-control", "x-gekko-report")
    errors7 = [view(ctx7, "/x"), view(ctx7, "/", method="PUT")]
    make_workspace(root7, "bidi", [{"id": "F-1", "title": "evil\u202egnp.exe\u200b\u2066\ufeff", "severity": "low"}])
    bidi = "".join(view(ctx7, p)[2] for p in ("/", "/w/bidi/", "/w/bidi/f/1"))
    ok("REQ-RPT-007", not any(c in bidi for c in "\u202e\u200b\u2066\ufeff") and "evil" in bidi,
       "invisible and bidirectional characters (U+202E, U+200B, U+2066, U+FEFF) never reach the page")
    ok("REQ-RPT-007", all(k in p[1] for p in pages7 + errors7 for k in required) and all(not re.search(r"https?://", p[2]) for p in pages7), "every response (errors included) carries the headers; no page names an external origin")
