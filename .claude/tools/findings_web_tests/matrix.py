"""Matrix display and navigation."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from findings_web_pkg import analysis_views as _aviews
from findings_web_pkg.analysis_data import SHOWN_ASSET_MAX, coverage
from findings_web_pkg.analysis_views import (
    MATRIX_BAD_TECHNIQUE, MATRIX_LINKS_MAX, MATRIX_NO_TARGET, MATRIX_NO_TECHNIQUE, kb_techniques,
    matrix_cell, matrix_ranks, technique_matrix,
)
from findings_web_pkg.core import Ctx, HERE

from .support import SAME_ORIGIN, make_workspace, request
from .timing import load_scaled


def selftest_technique_matrix(ok, tmp: Path) -> None:
    """Spec 037: «Técnica» in the detail and the «Matriz» page, scope assets x techniques (AC5-AC12)."""
    root = tmp / "matrix"
    ctx = Ctx(root, 4997, True)

    def row(n: int, status: str = "triaged", target: str = "10.0.0.7", **more) -> dict:
        return {"id": f"F-{n}", "title": f"Hallazgo {n}", "severity": "high", "status": status, "target": target, **more}

    def workspace(ws: str, rows: list | str, scope: list[str]) -> Path:
        folder = make_workspace(root, ws, rows)
        (folder / "scope.txt").write_text("\n".join(scope) + "\n")
        return folder

    plain = lambda fragment: " ".join(html.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())

    def table_of(page_text: str) -> tuple[list[str], list[tuple[str, list[str]]]]:
        table = re.search(r'<table class="mx">.*?</table>', page_text, re.S)
        if not table:
            return [], []
        head, body = table[0].split("<tbody>", 1)
        rows_html = re.findall(r"<tr>(.*?)</tr>", body, re.S)
        return re.findall(r'<th scope="col">(.*?)</th>', head, re.S), [(plain(re.search(r'<th scope="row">(.*?)</th>', r, re.S)[1]), re.findall(r"<td>(.*?)</td>", r, re.S)) for r in rows_html]

    # ---- REQ-RPT-083: the names of kb/techniques/, read without opening a file
    kb = tmp / "kb-matrix"
    kb.mkdir()
    for name in ("a-b.md", "c.md", "README.md", "Mayus.md", "a_b.md", "a b.md", "x" * 65 + ".md", ".md", "e.txt", "f.md.bak", "y" * 64 + ".md"):
        (kb / name).write_text("KB-BODY-CANARY")
    (kb / "d.md").mkdir()
    (kb / "link.md").symlink_to(kb / "c.md")
    os.mkfifo(kb / "pipe.md")
    opened, real_open = [], os.open
    try:
        os.open = lambda path, *args, **kwargs: (opened.append(str(path)), real_open(path, *args, **kwargs))[1]
        names = kb_techniques(kb)
    finally:
        os.open = real_open
    ok("REQ-RPT-083", names == (frozenset({"a-b", "c", "y" * 64}), True) and opened == [str(kb)],
       f"kb_techniques lists the regular .md files whose stem has the technique form, and opens nothing but the directory ({names}, {opened})")
    (tmp / "kb-link").symlink_to(kb)
    (tmp / "kb-file").write_text("x")
    ok("REQ-RPT-083", kb_techniques(tmp / "kb-absent") is None and kb_techniques(tmp / "kb-link") == (frozenset(), False) and kb_techniques(tmp / "kb-file") == (frozenset(), False),
       "a missing directory is «not found»; a symlink to a directory and a file are there but cannot be listed: no name, incomplete, never followed")
    big = tmp / "kb-big"
    big.mkdir()
    for n in range(_aviews.KB_SCAN_MAX + 100):
        (big / f"t{n}.md").touch()
    names_big = kb_techniques(big)
    ok("REQ-RPT-083", names_big is not None and names_big[1] is False and len(names_big[0]) <= _aviews.KB_SCAN_MAX, f"a directory of {_aviews.KB_SCAN_MAX + 100} entries is cut at {_aviews.KB_SCAN_MAX} and says it is incomplete")

    # ---- REQ-RPT-083: the aggregate
    scope_text = "10.0.0.5\n10.0.0.0/24\n"
    ledger_rows = [(1, row(1, target="10.0.0.5", technique="b-tech")), (2, row(2, target="10.0.0.5", technique="a-tech")), (3, row(3, target="Far.example:80", technique="a-tech")),
                   (4, row(4, target=7, technique="Upper")), (5, row(5, target="10.0.0.9")), (6, row(6, target="http://far.example/", technique=["x"])),
                   (7, row(7, target="", technique="<script>")), (8, row(8, target="10.0.0.5", technique=None))]
    built = technique_matrix(ledger_rows, *coverage(scope_text, ledger_rows))
    ok("REQ-RPT-083", built.rows == ("10.0.0.5", "10.0.0.0/24", "far.example", None) and built.outside == 2 and built.columns == ("a-tech", "b-tech", MATRIX_BAD_TECHNIQUE, MATRIX_NO_TECHNIQUE)
       and built.total_rows == 4 and built.shown_techniques == 2 and built.total_techniques == 2,
       f"rows: the scope lines, then the hosts outside it by first appearance, one for no readable host; columns: alphabetical, then the two fixed ones ({built.rows}, {built.columns})")
    ok("REQ-RPT-083", built.cells == {(0, "b-tech"): (1,), (0, "a-tech"): (2,), (0, MATRIX_NO_TECHNIQUE): (8,), (1, "b-tech"): (1,), (1, "a-tech"): (2,), (1, MATRIX_NO_TECHNIQUE): (5, 8),
                                      (2, "a-tech"): (3,), (2, MATRIX_BAD_TECHNIQUE): (6,), (3, MATRIX_BAD_TECHNIQUE): (4, 7)},
       f"a finding in two scope lines is in both rows; a number, a list, capitals and a tag are «técnica no válida», an absent or null field is «sin técnica» ({built.cells})")
    only = technique_matrix(ledger_rows[:2], *coverage(scope_text, ledger_rows[:2]))
    ok("REQ-RPT-083", only.columns == ("a-tech", "b-tech"), "the two fixed columns exist only when a finding is in them")
    hundreds = [(n, row(n, target=f"10.1.{n % 150 // 250}.{n % 150}", technique=f"t{n % 40:02d}")) for n in range(1, 241)]
    capped = technique_matrix(hundreds, *coverage("\n".join(f"10.1.0.{n}" for n in range(200)), hundreds))
    ok("REQ-RPT-083", len(capped.rows) == 150 and capped.total_rows == 200 and capped.shown_techniques == 30 and capped.total_techniques == 40 and len(capped.columns) == 30
       and capped.columns == tuple(sorted(capped.columns)) and not {c for c in capped.columns if c in ("t38", "t39")},
       f"{capped.total_rows} assets and {capped.total_techniques} techniques keep {len(capped.rows)} rows and the {capped.shown_techniques} techniques with most findings, in alphabetical order")

    # ---- REQ-RPT-083: one cell
    cell_of = lambda lines, row_of: matrix_cell("M", lines, row_of, matrix_ranks(row_of))
    labels = {"confirmed": "Confirmed", "remediated": "Remediated", "needs_validation": "Needs validation", "triaged": "Triaged", "hypothesis": "Hypothesis", "weird": "other status", "refuted": "Refuted"}
    order = list(labels)
    wrong = []
    for stronger, weaker in zip(order, order[1:]):
        cell = cell_of([1, 2], {1: row(1, weaker), 2: row(2, stronger)})
        if labels[stronger] not in cell or (weaker != "refuted" and labels[weaker] in cell) or "Tested and discarded" in cell or "×2" not in cell:
            wrong.append((stronger, weaker))
    ok("REQ-RPT-083", not wrong, f"the strongest status wins in the order confirmado, remediado, por validar, triado, hipótesis, otro estado, refutado ({wrong})")
    seven = {n: row(n, "triaged") for n in range(1, 8)}
    seven[7] = row(7, "confirmed")
    cell = cell_of(list(range(1, 8)), seven)
    ok("REQ-RPT-083", cell.count("<a ") == 5 and "and 2 more" in cell and "×7" in cell and 'href="/w/M/f/7"' in cell and "#evidencia" not in cell and "title=" not in cell,
       "7 findings give «×7», five links, the strongest first, and «y 2 más»")
    refuted_cell = cell_of([1, 2], {1: row(1, "refuted", refutation="probado y no reproduce"), 2: row(2, "refuted")})
    ok("REQ-RPT-083", "Tested and discarded" in refuted_cell and refuted_cell.count("#evidencia") == 2 and refuted_cell.count("no refutation note") == 1 and "×2" in refuted_cell,
       "only refuted: «Probado y descartado», each link to #evidencia, and the one without a note says so")
    odd = cell_of([3, 4], {3: {"id": "<script>" + "x" * 100}, 4: {"id": "", "status": ["x"]}})
    ok("REQ-RPT-083", cell_of([], {}) == "—" and "<script>" not in odd and "&lt;script&gt;" in odd and "line 4" in odd and "x" * 30 not in odd and "…" in odd and "other status" in odd,
       "an empty cell is «—»; an id is escaped and cut, a blank id is «línea N», a row with no usable status is «otro estado»")

    # ---- REQ-RPT-083: the page
    scope = ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.0/24"]
    findings = [row(1, "confirmed", "10.0.0.5", technique="kerberoasting-asrep", corroboration="dos señales"), row(2, "confirmed", "10.0.0.5", technique="kerberoasting-asrep", corroboration="dos señales"),
                row(3, "hypothesis", "10.0.0.6", technique="adcs-esc1-esc8"), row(4, "refuted", "10.0.0.7", technique="kerberoasting-asrep", refutation="probado y no reproduce"),
                row(5, "refuted", "10.0.0.7", technique="adcs-esc1-esc8"), row(6, "triaged", "10.0.0.5"), row(7, "triaged", "10.0.0.6", technique="kerberoast"),
                row(8, "triaged", "elsewhere.example:8080", technique="kerberoasting-asrep"), row(9, "triaged", "", technique="Bad<script>alert(1)</script>"),
                row(10, "triaged", "http://Elsewhere.example/x", technique="kerberoasting-asrep"), row(11, "triaged", "10.0.0.5", technique=5)]
    folder = workspace("M", findings, scope)
    workspace("MOTHER", [row(1, "confirmed", title="OTHER-WORKSPACE-CANARY", technique="other-canary")], ["10.0.0.5"])
    fixture_kb = tmp / "kb-page"
    fixture_kb.mkdir()
    (fixture_kb / "kerberoasting-asrep.md").write_text("x")
    (fixture_kb / "adcs-esc1-esc8.md").write_text("x")
    before = {str(f.relative_to(folder)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(folder.rglob("*")) if f.is_file()}
    real_kb = _aviews.KB_TECHNIQUES_DIR
    try:
        _aviews.KB_TECHNIQUES_DIR = fixture_kb
        started = time.monotonic()
        answer = request(ctx, "/w/M/matriz", extra=SAME_ORIGIN)
        took = time.monotonic() - started
        second = request(ctx, "/w/M/matriz", extra=SAME_ORIGIN)
        page_text = answer[2]
        headers, body_rows = table_of(page_text)
        ok("REQ-RPT-083", answer[0] == 200 and "<h1>Matriz</h1>" in page_text and "Activos 6 · Técnicas 3 · Celdas con hallazgos 14 · Probadas y descartadas 2" in page_text and took < load_scaled(3),
           f"GET /w/<ws>/matriz answers 200 with «Activos N · Técnicas T · Celdas con hallazgos C · Probadas y descartadas D» ({took:.2f} s)")
        ok("REQ-RPT-083", [plain(h) for h in headers] == ["Activo", "adcs-esc1-esc8", "kerberoast no está en la KB", "kerberoasting-asrep", MATRIX_BAD_TECHNIQUE, MATRIX_NO_TECHNIQUE]
           and [label for label, _ in body_rows] == ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.0/24", "elsewhere.example sin coincidencia en scope.txt", f"{MATRIX_NO_TARGET} sin coincidencia en scope.txt"],
           f"columns in alphabetical order with «no está en la KB» only on the name the KB does not have, and the two fixed ones last; rows: the scope in order, then the hosts outside it ({[plain(h) for h in headers]})")
        cells = {label.split(" sin coincidencia")[0]: dict(zip(headers[1:], tds)) for label, tds in body_rows}
        by_name = lambda label, column: next(c for h, c in cells[label].items() if plain(h).startswith(column))
        ok("REQ-RPT-083", "Confirmado" in by_name("10.0.0.5", "kerberoasting") and "×2" in by_name("10.0.0.5", "kerberoasting") and 'href="/w/M/f/1"' in by_name("10.0.0.5", "kerberoasting")
           and 'href="/w/M/f/2"' in by_name("10.0.0.5", "kerberoasting") and by_name("10.0.0.5", "adcs") == "—" and "Hipótesis" in by_name("10.0.0.6", "adcs")
           and "Confirmado" in by_name("10.0.0.0/24", "kerberoasting") and "×3" in by_name("10.0.0.0/24", "kerberoasting") and "×2" in by_name("10.0.0.0/24", "adcs") and "×2" in by_name("elsewhere.example", "kerberoasting"),
           "a cell says its strongest status, its count and links to each finding; a finding aimed at a network also counts in the host rows it matches; two targets of one host outside the scope are one row")
        ok("REQ-RPT-083", "Probado y descartado" in by_name("10.0.0.7", "kerberoasting") and 'href="/w/M/f/4#evidencia"' in by_name("10.0.0.7", "kerberoasting") and "sin nota de refutación" not in by_name("10.0.0.7", "kerberoasting")
           and "sin nota de refutación" in by_name("10.0.0.7", "adcs") and 'href="/w/M/f/5#evidencia"' in by_name("10.0.0.7", "adcs"), "a cell of refuted findings only reads «Probado y descartado» and links to the note, or says it has none")
        legend = re.search(r'<p class="panel-hint cov-legend">([^<]*)</p>', page_text)
        ok("REQ-RPT-083", legend is not None and all(p in legend[1] for p in ("estado más fuerte", "Probado y descartado", "no significa que el activo no sea vulnerable", "ni que no se haya probado", "es una candidata a probar", "dentro del alcance", "otro estado", "no se prueba sin ampliar el alcance", "la escribe el modelo o el operador")),
           "the fixed legend names the strongest status and every status, «Probado y descartado», what an empty cell does not mean, that a candidate is only inside the scope and who writes the technique")
        ok("REQ-RPT-083", "alert(1)" not in page_text and "Bad&lt;script" not in page_text and "Bad<script" not in page_text and "OTHER-WORKSPACE-CANARY" not in page_text and "other-canary" not in page_text and "KB-BODY-CANARY" not in page_text
           and "title=" not in re.search(r'<table class="mx">.*?</table>', page_text, re.S)[0], "a technique written by hand with a tag never reaches a heading, nothing of another workspace does, and the cells have no titles")
        ok("REQ-RPT-083", second[2] == page_text, "the same input gives the same bytes")
        after = {str(f.relative_to(folder)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(folder.rglob("*")) if f.is_file()}
        forms = re.findall(r"<form\b[^>]*>", page_text)
        ok("REQ-RPT-083", after == before and request(ctx, "/w/M/matriz", method="POST", extra=SAME_ORIGIN)[0] == 405 and forms and all(re.search(r'\saction="(/barra|/tema|/idioma|/actualizar)"', f) for f in forms) and "<script" not in page_text
           and "script-src" not in answer[1]["content-security-policy"] and answer[1] == request(ctx, "/w/M/mapa", extra=SAME_ORIGIN)[1] and request(ctx, "/w/NOPE/matriz", extra=SAME_ORIGIN)[0] == 404,
           "the page never writes (every file keeps its sha256), POST is 405, every form is the bar's, no script, the base CSP, and a missing workspace is 404")

        # the KB is the repo's, not the workspace's
        _aviews.KB_TECHNIQUES_DIR = real_kb
        (root / "kb" / "techniques").mkdir(parents=True, exist_ok=True)
        (root / "kb" / "techniques" / "workspace-only.md").write_text("x")
        workspace("MK", [row(1, technique="kerberoasting"), row(2, technique="workspace-only")], ["10.0.0.7"])
        headers_real, _ = table_of(request(ctx, "/w/MK/matriz", extra=SAME_ORIGIN)[2])
        ok("REQ-RPT-083", real_kb == HERE.parent.parent / "kb" / "techniques" and [plain(h) for h in headers_real] == ["Activo", "kerberoasting", "workspace-only no está en la KB"],
           "the KB is searched next to the module, so a kb/techniques/ inside the workspace root does not make a name known")

        # the KB cannot be read, or is cut
        _aviews.KB_TECHNIQUES_DIR = tmp / "kb-absent"
        gone = request(ctx, "/w/M/matriz", extra=SAME_ORIGIN)[2]
        ok("REQ-RPT-083", "No se encontró kb/techniques/" in gone and gone.count("no está en la KB") >= 3 and "no es válida" not in gone, "without kb/techniques/ the page says so and every column carries the mark")
        _aviews.KB_TECHNIQUES_DIR = tmp / "kb-link"
        linked = request(ctx, "/w/M/matriz", extra=SAME_ORIGIN)[2]
        ok("REQ-RPT-083", "no se pudo leer entero" in linked and "no está en la KB" not in linked.replace("«no está en la KB»", "") and "No se encontró" not in linked,
           "a kb/techniques/ that is a symlink cannot be listed: the page says so and marks no column as missing (M6)")
        _aviews.KB_TECHNIQUES_DIR = fixture_kb
        _aviews.KB_SCAN_MAX = 1
        partial = request(ctx, "/w/M/matriz", extra=SAME_ORIGIN)[2]
        _aviews.KB_SCAN_MAX = 5000
        ok("REQ-RPT-083", "ninguna técnica se marca como ausente de la KB" in partial and "<span class=\"signal-warning\">no está en la KB</span>" not in partial,
           "a cut listing of the KB says so and marks no technique as missing")
    finally:
        _aviews.KB_TECHNIQUES_DIR, _aviews.KB_SCAN_MAX = real_kb, 5000

    # ---- REQ-RPT-083: empty, broken, unreadable and capped
    workspace("ME", [], scope)  # four scope lines
    empty = request(ctx, "/w/ME/matriz", extra=SAME_ORIGIN)
    ok("REQ-RPT-083", empty[0] == 200 and "Sin hallazgos en el ledger." in empty[2] and '<table class="mx"' not in empty[2] and "Activos 4 · Técnicas 0 · Celdas con hallazgos 0 · Probadas y descartadas 0" in empty[2],
       "without findings there is a sentence and no table")
    folder_unreadable = workspace("MU", None, scope)
    (folder_unreadable / "findings.jsonl").symlink_to("/dev/null")
    unreadable = request(ctx, "/w/MU/matriz", extra=SAME_ORIGIN)
    ok("REQ-RPT-083", unreadable[0] == 200 and "Sin hallazgos en el ledger." not in unreadable[2] and 'role="alert"' in unreadable[2], "a ledger that did not read is an alert, not «Sin hallazgos»")
    workspace("MB", "not json\n" + json.dumps(row(1, technique="a-tech")) + "\n", scope)
    ok("REQ-RPT-083", "Ledger con 1 línea(s) rota(s)" in request(ctx, "/w/MB/matriz", extra=SAME_ORIGIN)[2], "a broken ledger line is a notice")
    wide = [row(n, target=f"10.1.0.{(n * 7) % 150}", technique=f"t{n % 40:02d}") for n in range(1, 241)]
    workspace("MW", wide, [f"10.1.0.{n}" for n in range(200)])
    wide_page = request(ctx, "/w/MW/matriz", extra=SAME_ORIGIN)[2]
    wide_headers, wide_rows = table_of(wide_page)
    ok("REQ-RPT-083", len(wide_headers) == 1 + 30 and len(wide_rows) == 150 and "La matriz muestra 150 de 200 activos y 30 de 40 técnicas;" in wide_page, "200 assets and 40 techniques show 150 rows, 30 columns and the notice")
    workspace("MS", [row(1, target="10.0.0.5", technique="a-tech")], [f"10.1.{n // 250}.{n % 250}" for n in range(1_100)] + ["10.0.0.5"])
    scope_page = request(ctx, "/w/MS/matriz", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-083", "la matriz usa las primeras" not in scope_page and "sin coincidencia en scope.txt" not in re.sub(r'<p class="panel-hint cov-legend">.*?</p>', "", scope_page, flags=re.S)
       and any(label == "10.0.0.5" for label in table_of(scope_page)[1] and [l for l, _ in table_of(scope_page)[1]]), "a scope of 1 101 lines is read whole: the finding aimed at the last line is in its row, not outside")

    # ---- REQ-RPT-083: hostile text
    evil = "<script>alert(1)</script>\"'&\x1b[31m‮"
    workspace("MX", [{"id": evil, "title": evil, "status": "refuted", "target": evil, "refutation": evil, "technique": evil}, {"id": "x" * 5000, "status": evil, "target": "10.0.0.7", "technique": "a-tech"},
                     {"id": 7, "status": ["x"], "target": 5, "technique": {"a": 1}}], [evil, "10.0.0.7", "z" * 5000])
    hostile = request(ctx, "/w/MX/matriz", extra=SAME_ORIGIN)
    ok("REQ-RPT-083", hostile[0] == 200 and "<script" not in hostile[2] and "\x1b" not in hostile[2] and "‮" not in hostile[2] and "alert(1)</script>" not in hostile[2] and "&lt;script&gt;alert(1)&lt;/script&gt;" in hostile[2]
       and "x" * 100 not in hostile[2] and "z" * 100 not in hostile[2], "an id, target, scope line and technique with a tag, quotes, ESC and a bidi mark come out escaped or cut, never as a heading")

    # ---- REQ-RPT-083: the same bytes in three processes, and the bar
    code = ("import sys; sys.path.insert(0, %r); import findings_web as w, hashlib; from pathlib import Path; ctx = w.Ctx(Path(%r), 4998, True); "
            "r = w.respond('GET', '/w/M/matriz', '', {'Host': '127.0.0.1:4998', 'Sec-Fetch-Site': 'same-origin'}, ctx, b'')[2]; print(hashlib.sha256(r).hexdigest())") % (str(HERE), str(root))
    digests = {seed: subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True, timeout=60).stdout.strip() for seed in ("1", "2", "3")}
    ok("REQ-RPT-083", len(set(digests.values())) == 1 and all(len(d) == 64 for d in digests.values()), f"the same page in three processes with different PYTHONHASHSEED ({digests})")
    bars = {path: request(ctx, path, extra=SAME_ORIGIN)[2] for path in ("/w/M/", "/w/M/reporte", "/w/M/galeria", "/w/M/mapa", "/w/M/grafo", "/w/M/matriz")}
    ok("REQ-RPT-076", all(b.find('href="/w/M/matriz"') > b.find('href="/w/M/grafo"') > 0 for b in bars.values()) and 'href="/w/M/matriz" aria-current="page"' in bars["/w/M/matriz"]
       and 'href="/w/M/" aria-current="page"' not in bars["/w/M/matriz"] and all('href="/w/M/matriz" aria-current' not in b for p, b in bars.items() if p != "/w/M/matriz"),
       "every page of the workspace links «Matriz» right after «Grafo»; on /matriz it is the current section and «Hallazgos» is not")

    # ---- REQ-RPT-006: «Técnica» in the detail
    workspace("MD", [row(1, technique="kerberoasting-asrep"), row(2), row(3, technique="<script>alert(1)</script>"), row(4, technique=["x"]), row(5, technique="A" * 65)], ["10.0.0.7"])
    technique_of = lambda line: re.search(r"<dt>Técnica</dt><dd>(.*?)</dd>", request(ctx, f"/w/MD/f/{line}", extra=SAME_ORIGIN)[2], re.S)[1]
    ok("REQ-RPT-006", technique_of(1) == "<code>kerberoasting-asrep</code>" and technique_of(2) == "—" and "valor no válido" in technique_of(3) and "&lt;script&gt;" in technique_of(3) and "<script" not in technique_of(3)
       and "valor no válido" in technique_of(4) and "valor no válido" in technique_of(5) and "<code>" not in technique_of(3) + technique_of(4) + technique_of(5),
       "the Registro says «Técnica» with the name, «—» without the field, and a value that does not have the form escaped with «valor no válido»")

    # ---- REQ-RPT-083: 10 000 hostile rows
    # every finding is in all 150 rows (150 spellings of one network) and a third of them in the 30 hottest techniques: the largest page the caps allow
    hostile_ledger = "".join(json.dumps(row(n, ["confirmed", "triaged", "refuted"][n % 3], f"10.0.{n % 200}.1", technique=f"t{n % 30}" if n % 3 else f"u{n % 1000}")) + "\n" for n in range(1, 10_001))
    workspace("MH", hostile_ledger, [f"10.0.0.{n}/8" for n in range(150)] + ["h" * 1000 + str(n) for n in range(4_850)])
    started = time.monotonic()
    heavy = request(ctx, "/w/MH/matriz", extra=SAME_ORIGIN)
    took_heavy = time.monotonic() - started
    ok("REQ-RPT-083", heavy[0] == 200 and took_heavy < load_scaled(3) and len(heavy[2].encode()) < 2 << 20 and re.search(r"La matriz muestra 150 de \d+ activos y 30 de 1020 técnicas;", heavy[2]) is not None
       and len(heavy[2].encode()) < 1 << 20 and heavy[2].count('href="/w/MH/f/') <= 1500 and "tope de 1500 enlaces" in heavy[2],
       f"10 000 rows x 1 020 techniques x 5 000 scope lines of 1 000 characters, every row in 150 scope lines: 200 in {took_heavy:.2f} s, {len(heavy[2].encode())} bytes (under 1 MiB, at most {MATRIX_LINKS_MAX} links)")
    print(f"    matrix timings: hostile ledger {took_heavy:.2f} s, {len(heavy[2].encode())} bytes")

    # ---- REQ-RPT-083 (M1, M4): past the row cap the rows with findings survive, the strongest first, and the counters are those of everything
    seen_rows = lambda page_text: {label for label, _ in table_of(page_text)[1]}
    workspace("MR1", [row(1, "hypothesis", "192.0.2.1", technique="a-tech"), row(2, "confirmed", "192.0.2.180", technique="a-tech"), row(3, "confirmed", "203.0.113.50", technique="a-tech")],
              [f"192.0.2.{n}" for n in range(1, 201)])
    page_r1 = request(ctx, "/w/MR1/matriz", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-083", {"192.0.2.180", "192.0.2.1"} <= {l.split(" sin coincidencia")[0] for l in seen_rows(page_r1)} and "203.0.113.50 sin coincidencia en scope.txt" in seen_rows(page_r1) and 'href="/w/MR1/f/2"' in page_r1 and 'href="/w/MR1/f/3"' in page_r1
       and "Activos 201 · Técnicas 1 · Celdas con hallazgos 3 · Probadas y descartadas 0" in page_r1,
       "200 scope lines of which three have findings: the rows with findings are shown, the confirmed one on line 180 and the one outside the scope included, and the counters are those of everything")
    workspace("MR2", [row(1, "confirmed", "203.0.113.7", technique="a-tech")], [f"198.51.100.{n}" for n in range(1, 151)])
    page_r2 = request(ctx, "/w/MR2/matriz", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-083", 'href="/w/MR2/f/1"' in page_r2 and "Celdas con hallazgos 1 " in page_r2 and "a-tech" in page_r2, "150 empty scope lines and a confirmed finding outside the scope: the finding is in the table")
    # rows cap only: 160 rows with a finding each, the 10 confirmed ones last
    rows_only = [row(n, "hypothesis", f"10.9.0.{n}", technique="a-tech") for n in range(1, 151)] + [row(n, "confirmed", f"10.9.0.{n}", technique="a-tech", corroboration="dos señales") for n in range(151, 161)]
    workspace("MR3", rows_only, [f"10.9.0.{n}" for n in range(1, 161)])
    page_r3 = request(ctx, "/w/MR3/matriz", extra=SAME_ORIGIN)[2]
    shown_r3 = seen_rows(page_r3)
    ok("REQ-RPT-083", len(shown_r3) == 150 and all(f"10.9.0.{n}" in shown_r3 for n in range(151, 161)) and "La matriz muestra 150 de 160 activos y 1 de 1 técnicas;" in page_r3
       and "10 hallazgos sólo están en filas no mostradas" in page_r3 and "en columnas no mostradas" not in page_r3 and "Activos 160 · Técnicas 1 · Celdas con hallazgos 160" in page_r3,
       "only the row cap: the strongest rows survive, the notice says how many findings are only in rows not shown, nothing is said of columns, and the counters count the 160")
    # columns cap only: 30 techniques with two hypotheses on one host, and one technique with one confirmed
    cols = [row(i, "hypothesis", "192.0.2.1", technique=f"t{i % 30:02d}") for i in range(60)] + [row(100, "confirmed", "192.0.2.1", technique="zz-confirmed", corroboration="dos señales")]
    workspace("MC1", cols, ["192.0.2.1"])
    page_c1 = request(ctx, "/w/MC1/matriz", extra=SAME_ORIGIN)[2]
    headers_c1 = [plain(h) for h in table_of(page_c1)[0]]
    ok("REQ-RPT-083", "zz-confirmed" in " ".join(headers_c1) and not any(h.startswith("t29") for h in headers_c1) and len(headers_c1) == 1 + 30 and "La matriz muestra 1 de 1 activos y 30 de 31 técnicas;" in page_c1
       and "2 hallazgos están en columnas no mostradas" in page_c1 and "filas no mostradas" not in page_c1, "only the column cap: the technique with the confirmed finding stays over one with more hypotheses; the notice counts the findings of the column left out and says nothing of rows")
    # a finding does not outweigh the others for being in two rows; and the columns that stay are not the first 30 of the alphabet
    late_names = [row(i, "hypothesis", "192.0.2.1", technique=f"z{i % 30:02d}") for i in range(60)] + [row(100, "hypothesis", "192.0.2.1", technique="a-first")]
    workspace("MC2", late_names, ["192.0.2.1"])
    headers_c2 = [plain(h) for h in table_of(request(ctx, "/w/MC2/matriz", extra=SAME_ORIGIN)[2])[0]]
    ok("REQ-RPT-083", "a-first" not in " ".join(headers_c2) and "z00" in " ".join(headers_c2), f"with the same status the techniques with most findings stay, not the first 30 of the alphabet ({headers_c2[:3]})")
    base = [row(i, "hypothesis", "192.0.2.1", technique=f"t{i % 29:02d}") for i in range(58)] + [row(200, "confirmed", "192.0.2.1", technique="zz-conf", corroboration="dos señales"), row(201, "hypothesis", "192.0.2.1", technique="zz-conf")]
    extra = [row(300, "hypothesis", "192.0.2.1", technique="a-new"), row(301, "hypothesis", "192.0.2.1", technique="a-new")]
    names_of = lambda rows_: {c for c in technique_matrix([(n, r) for n, r in enumerate(rows_, 1)], *coverage("192.0.2.1", [(n, r) for n, r in enumerate(rows_, 1)])).columns}
    ok("REQ-RPT-083", "zz-conf" in names_of(base) and "zz-conf" in names_of(base + extra), "adding hypotheses of a new technique does not push out the column that holds a confirmed finding")
    twice = [(n, row(n, "hypothesis", "10.0.0.9", technique=f"a-{n:02d}")) for n in range(1, 31)] + [(31, row(31, "hypothesis", "10.0.0.5", technique="zzz-dup"))]
    twice_matrix = technique_matrix(twice, *coverage("10.0.0.5\n10.0.0.0/24", twice))
    ok("REQ-RPT-083", "zzz-dup" not in twice_matrix.columns and "a-30" in twice_matrix.columns, "a finding that falls in two rows weighs once when the columns are chosen")

    # ---- REQ-RPT-083 (M2): a scope.txt that cannot be read is said so, and nothing is called «sin coincidencia en scope.txt»
    link_scope = workspace("MU1", [row(1, "confirmed", "192.0.2.5", technique="a-tech")], ["192.0.2.5"])
    (link_scope / "scope.txt").unlink()
    (link_scope / "scope.txt").symlink_to("real-scope")
    (link_scope / "real-scope").write_text("192.0.2.5\n")
    page_u = request(ctx, "/w/MU1/matriz", extra=SAME_ORIGIN)[2]
    without_legend = lambda text: re.sub(r'<p class="panel-hint cov-legend">.*?</p>', "", text, flags=re.S)
    ok("REQ-RPT-083", "No se pudo leer scope.txt" in page_u and 'role="alert"' in page_u and "sin coincidencia en scope.txt" not in without_legend(page_u) and "alcance sin leer" in page_u and "Activos sin leer" in page_u,
       "an unreadable scope.txt gives the alert of the other pages, no row «sin coincidencia en scope.txt» and no count")

    # ---- REQ-RPT-083 (M5): an empty cell of a row outside the scope says so; the legend does not tell to test there
    workspace("MO", [row(1, "confirmed", "10.0.0.7", technique="a-tech", corroboration="dos señales"), row(2, "hypothesis", "far.example", technique="b-tech")], ["10.0.0.7"])
    page_o = request(ctx, "/w/MO/matriz", extra=SAME_ORIGIN)[2]
    cells_o = {label.split(" sin coincidencia")[0]: tds for label, tds in table_of(page_o)[1]}
    ok("REQ-RPT-083", cells_o["far.example"][0] == "sin coincidencia" and cells_o["10.0.0.7"][1] == "—", "an empty cell in a row that no scope line names says «sin coincidencia», one inside the scope «—»")
    # ---- REQ-RPT-083 (M6): a kb/techniques/ that is there but cannot be read marks no column as missing
    _aviews.KB_TECHNIQUES_DIR = tmp / "kb-link"
    try:
        no_marks = request(ctx, "/w/M/matriz", extra=SAME_ORIGIN)[2]
    finally:
        _aviews.KB_TECHNIQUES_DIR = real_kb
    ok("REQ-RPT-083", '<span class="signal-warning">no está en la KB</span>' not in no_marks and "no se pudo leer entero" in no_marks, "a kb/techniques/ that cannot be listed marks no technique as missing")
    # ---- REQ-RPT-006 (M7): «technique»: null reads as the matrix files it
    workspace("MN", [row(1, technique=None), row(2)], ["10.0.0.7"])
    null_detail = re.search(r"<dt>Técnica</dt><dd>(.*?)</dd>", request(ctx, "/w/MN/f/1", extra=SAME_ORIGIN)[2], re.S)[1]
    ok("REQ-RPT-006", null_detail == "—", f"a null technique is «—» in the Registro, as an absent one is ({null_detail})")
    # ---- REQ-RPT-083 (M8): two long hosts that start alike look different; a host literally called like the host-less row is another row
    long_a, long_b = "h" * 70 + "-a.example", "h" * 70 + "-b.example"
    workspace("ML", [row(1, target=long_a, technique="a-tech"), row(2, target=long_b, technique="a-tech"), row(3, target="", technique="a-tech"), row(4, target=MATRIX_NO_TARGET, technique="a-tech")], ["10.0.0.7"])
    page_l = request(ctx, "/w/ML/matriz", extra=SAME_ORIGIN)[2]
    labels_l = [l for l, _ in table_of(page_l)[1]]
    ok("REQ-RPT-083", len({l for l in labels_l if l.startswith("hhhh")}) == 2 and page_l.count("<em>sin objetivo legible</em>") == 1 and sum(1 for l in labels_l if l.startswith(MATRIX_NO_TARGET)) == 2,
       f"two long hosts that start alike get different headings; the host-less row is marked and a host written like it is another row ({labels_l})")
    hidden_targets = [f"10.1.0.{n}" for n in range(1, 161)]
    workspace("MD2", [row(n, "confirmed", hidden_targets[n - 1], technique="a-tech") for n in range(1, 160)] + [row(160, "hypothesis", hidden_targets[159], technique="z-only-hidden")], hidden_targets)
    headers_hidden = table_of(request(ctx, "/w/MD2/matriz", extra=SAME_ORIGIN)[2])[0]
    ok("REQ-RPT-083", any("a-tech" in h for h in headers_hidden) and not any("z-only-hidden" in h for h in headers_hidden), f"a technique that only the rows left out have does not take a column ({headers_hidden})")
    cut_text = "h" * 53 + "…" + hashlib.sha256(long_a.encode()).hexdigest()[:6]
    workspace("ML2", [row(1, target=long_a, technique="a-tech"), row(2, target=cut_text, technique="a-tech")], ["10.0.0.7"])
    heads_l = [h for h in re.findall(r'<th scope="row">(.*?)</th>', request(ctx, "/w/ML2/matriz", extra=SAME_ORIGIN)[2].split("<tbody>", 1)[1], re.S) if h.startswith("hhhh")]
    ok("REQ-RPT-083", len(heads_l) == 2 and len(set(heads_l)) == 2 and len({re.sub(r"<[^>]+>", "", h) for h in heads_l}) == 1, f"a target written exactly like the cut text of a long one is another row with another heading ({heads_l})")
    long_lines = ["a" * 130 + "x", "a" * 130 + "y"]
    workspace("ML3", [], long_lines)
    shown_lines = re.findall(r'<th scope="row">([^<]*)</th>', request(ctx, "/w/ML3/mapa", extra=SAME_ORIGIN)[2])
    ok("REQ-RPT-076", len(shown_lines) == 2 and len(set(shown_lines)) == 2 and all(len(line) == SHOWN_ASSET_MAX for line in shown_lines), f"two scope lines that start alike are shown with different hashes ({shown_lines})")
    # ---- the pinned script and the style
