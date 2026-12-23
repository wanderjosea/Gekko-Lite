"""Consistency across the four read-only views."""
from __future__ import annotations

import html
import json
import os
import re
import time
from pathlib import Path
from unittest import mock

from findings_web import respond
from findings_web_pkg import analysis_data as _adata
from findings_web_pkg.analysis_data import (
    COVERAGE_CELL_LINKS, COVERAGE_LEGEND, COVERAGE_LINKS_MAX, COVERAGE_OUTSIDE_MAX, GUARD_IGNORES,
    ScopeRead, asset_matches, read_scope_file, scope_notices,
)
from findings_web_pkg.analysis_views import MATRIX_ROWS_MAX, graph_filter_tag
from findings_web_pkg.core import Ctx, esc

from . import timing
from .markup import forms_outside_bar
from .support import make_workspace, tree_digest
from .timing import LOAD_FACTOR_MAX, load_scaled


def selftest_four_views(ok, tmp: Path) -> None:
    """Consolidation of «Cobertura», «Mapa», «Grafo» and «Matriz»: one reading of scope.txt, the same answer for the same data, and no sentence of a complete read over a partial one."""
    root = tmp / "views"
    ctx = Ctx(root, 4991, True)
    stamp = "2026-12-10T04:44:13.373Z"
    entry = lambda entry_id, message: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": stamp, "message": message})
    call = lambda n, command, tool="bash", field="command": entry(f"c{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": tool, "arguments": {field: command}}]})
    result = lambda n, output, tool="bash", **flags: entry(f"c{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": tool, "content": [{"type": "text", "text": output}], **flags})
    ran = lambda n, command, output, tool="bash", field="command": [call(n, command, tool, field), result(n, output, tool, isError=False, durationMs=3)]
    not_run = lambda n, command: [call(n, command), result(n, "blocked", isError=True)]

    wrote_on_get: list[str] = []

    def request(path: str, method: str = "GET") -> tuple[int, dict[str, str], str]:
        before = tree_digest(root) if method == "GET" and root.exists() else None  # taken before every GET, so a first GET that writes is seen too
        status, headers, answer = respond(method, path, "", {"Host": f"127.0.0.1:{ctx.port}", "Sec-Fetch-Site": "same-origin"}, ctx, b"")
        if before is not None and tree_digest(root) != before:
            wrote_on_get.append(path)
        return status, {k.lower(): v for k, v in headers}, answer.decode("utf-8", "replace")

    def row(n: int, status: str, target: str, **more) -> dict:
        return {"id": f"F-{n}", "title": f"Hallazgo {n}", "severity": "high", "status": status, "target": target, **more}

    def workspace(ws: str, rows: list | str, scope: list[str], sessions: list[str] | None = None) -> Path:
        folder = make_workspace(root, ws, rows)
        (folder / "scope.txt").write_text("\n".join(scope) + "\n")
        if sessions is not None:
            (folder / ".pi-sessions").mkdir(exist_ok=True)
            (folder / ".pi-sessions" / "s.jsonl").write_text("\n".join(sessions) + "\n")
        return folder

    plain = lambda fragment: " ".join(html.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())
    pages = ("cobertura", "mapa", "grafo", "matriz")
    without_legend = lambda text: re.sub(r'<p class="panel-hint cov-legend">.*?</p>', "", text, flags=re.S)
    scope = (["# alcance de la prueba", "10.0.0.0/24", "shop.acme.test", "2001:db8::/32", "", "legacy.acme.test", "192.0.2.7"] + [f"10.1.{n // 250}.{n % 250}" for n in range(1_045)] + ["10.4.50.1"]
             + [f"10.2.0.{n}" for n in range(49)] + ["10.0.0.0/24"])
    findings = [row(1, "confirmed", "10.0.0.8", corroboration="dos señales", technique="kerberoasting-asrep"), row(2, "hypothesis", "https://shop.acme.test/x", derived_from="F-1", technique="kerberoasting-asrep"),
                row(3, "triaged", "[2001:db8::5]:443"), row(4, "confirmed", "10.4.50.1", corroboration="dos señales"), row(5, "triaged", "elsewhere.example:8080"),
                row(6, "refuted", "203.0.113.99", refutation="probado y no reproduce", derived_from="F-5")]
    sessions = [*ran(1, "nmap 192.0.2.7", "Nmap scan report for 192.0.2.7\n198.51.100.9 via 8.8.8.8"), *not_run(2, "curl 198.51.100.9"),
                *ran(3, "ping 192.0.2.7", "SCREEN-ONLY 203.0.113.77", tool="session_send", field="input")]
    folder = workspace("V", findings, scope, sessions)
    answers = {page: request(f"/w/V/{page}") for page in pages}
    pages_text = {page: answer[2] for page, answer in answers.items()}
    ok("REQ-RPT-076", all(answer[0] == 200 for answer in answers.values()), "the four pages answer 200 on the same workspace")

    # ---- one workspace, four pages: the same finding is in or out of the scope everywhere
    state_of = lambda text: dict((html.unescape(asset), label.replace(" (lectura parcial)", "")) for asset, label in re.findall(r'<tr><th scope="row">([^<]*)</th><td><span class="state [^"]*">([^<]*)</span>', text))
    coverage_states, graph_states = state_of(pages_text["cobertura"]), state_of(pages_text["grafo"])
    expected = {"10.0.0.0/24": "Con hallazgos", "shop.acme.test": "Con hallazgos", "2001:db8::/32": "Con hallazgos", "legacy.acme.test": "Sin tocar", "192.0.2.7": "Tocado, sin hallazgos", "10.4.50.1": "Con hallazgos"}
    ok("REQ-RPT-082", {a: coverage_states.get(a) for a in expected} == expected and {a: graph_states.get(a) for a in expected} == expected,
       f"«Cobertura» and «Grafo» give the same coverage state to the same scope line, among 1 100 lines: {({a: (coverage_states.get(a), graph_states.get(a)) for a in expected})}")

    def matrix_rows(text: str) -> dict[str, str]:
        table = re.search(r'<table class="mx">.*?</table>', text, re.S)
        return {plain(re.search(r'<th scope="row">(.*?)</th>', r, re.S)[1]): r for r in re.findall(r"<tr>(.*?)</tr>", table[0].split("<tbody>", 1)[1], re.S)} if table else {}

    mx = matrix_rows(pages_text["matriz"])
    ok("REQ-RPT-083", all(any(label.startswith(asset) for label in mx) for asset in expected if expected[asset] != "Tocado, sin hallazgos") and len(mx) <= MATRIX_ROWS_MAX,
       f"«Matriz» has a row for every scope line with findings, even past the 150 rows it can show, among 1 100 lines ({len(mx)} rows)")

    def outside_lines(page: str) -> set[int]:
        text = pages_text[page]
        if page == "cobertura":
            section = re.search(r'<section class="panel cov-out" aria-label="Fuera del alcance declarado">.*?</section>', text, re.S)
            return {int(n) for n in re.findall(r'href="/w/V/f/(\d+)"', section[0])} if section else set()
        if page == "grafo":
            table = re.search(r'<caption class="sr">Cadenas de hallazgos de V</caption>.*?</table>', text, re.S)[0]
            return {int(re.search(r'href="/w/V/f/(\d+)"', r)[1]) for r in re.findall(r"<tr>(.*?)</tr>", table, re.S)[1:] if "fuera del alcance declarado" in r}
        return {int(n) for label, r in matrix_rows(text).items() if "fuera del alcance declarado" in label for n in re.findall(r'href="/w/V/f/(\d+)', r)}

    outside = {page: outside_lines(page) for page in ("cobertura", "grafo", "matriz")}
    ok("REQ-RPT-082", outside == {"cobertura": {5, 6}, "grafo": {5, 6}, "matriz": {5, 6}},
       f"the finding at line 1 051 of the scope is inside it and the two with no scope line are outside, the same on «Cobertura», «Grafo» and «Matriz» ({outside})")
    ok("REQ-RPT-082", "fuera del alcance declarado: 10.4.50.1" not in pages_text["grafo"] and "<th scope=\"row\">10.4.50.1" in pages_text["grafo"], "the finding aimed at scope line 1 051 is not «fuera del alcance declarado» on «Grafo»")
    ok("REQ-RPT-077", all(scope_notices(read_scope_file(root, "V")) == "" and "no se miraron al menos" not in text for text in pages_text.values()), "a scope of 1 100 lines is read whole by the four pages, with no notice")

    # ---- the lines the guard ignores carry the same note on every page that lists them
    def asset_row(page: str, asset: str) -> str:
        found = re.search(r'<tr><th scope="row">%s.*?</tr>' % re.escape(esc(asset)), pages_text[page], re.S)
        return found[0] if found else ""

    wrong = [(page, asset) for page in pages for asset in ("2001:db8::/32", "legacy.acme.test") if GUARD_IGNORES not in asset_row(page, asset)]
    wrong += [(page, asset) for page in pages for asset in ("10.0.0.0/24",) if GUARD_IGNORES in asset_row(page, asset) or not asset_row(page, asset)]
    ok("REQ-RPT-082", not wrong, f"a scope line the guard ignores carries «el guard no la aplica» on all four pages, and one it applies on none ({wrong})")

    # ---- read-only, with checks that can fail
    in_bar = lambda inner: f'<aside class="sidebar">{inner}</aside>'
    ok("REQ-RPT-082", forms_outside_bar('<form method="post"><button>x</button></form>') == ['<form method="post">'] and forms_outside_bar('<FORM method="post">') == ['<FORM method="post">']
       and forms_outside_bar(in_bar('<form action="/barra" method="post"><form action="/tema"><form action="/actualizar">') + '<main><form class="x" action="/w/a/b"></main>') == ['<form class="x" action="/w/a/b">']
       and forms_outside_bar(in_bar('<form action="/tema">') + '<main><form method="post" action="/tema"></main>') == ['<form method="post" action="/tema">'],
       "the form check flags a form of the body in any letter case, whatever its action, and lets through only the sidebar's")
    probe = tmp / "digest-probe"
    (probe / "engagements" / "w").mkdir(parents=True)
    (probe / "engagements" / "w" / "a.txt").write_text("a")
    before_probe = tree_digest(probe)
    (probe / "outside.log").write_text("x")
    ok("REQ-RPT-082", set(tree_digest(probe)) - set(before_probe) == {"outside.log"}, "the tree digest sees a file written next to the workspace, not only inside it")
    (probe / "engagements" / "w" / "a.txt").chmod(0o666)
    ok("REQ-RPT-082", tree_digest(probe)["engagements/w/a.txt"] != before_probe["engagements/w/a.txt"], "the tree digest sees a change of mode")
    for page in pages:
        before = tree_digest(root)
        answer = request(f"/w/V/{page}")
        ok("REQ-RPT-082", tree_digest(root) == before and forms_outside_bar(answer[2]) == ([graph_filter_tag("V")] if page == "grafo" else []) and request(f"/w/V/{page}", "POST")[0] == 405 and tree_digest(root) == before,
           f"GET and POST on /{page} change no byte under the whole test root and the page has no form but the sidebar's (and, on «Grafo», its GET filter)")

    # ---- a scope read only in part: the same notice on the four pages, and nothing said as if it had been read whole
    _adata.SCOPE_LINES_MAX = 50
    try:
        partial = {page: request(f"/w/V/{page}")[2] for page in pages}
        notice = scope_notices(read_scope_file(root, "V"))
    finally:
        _adata.SCOPE_LINES_MAX = 10_000
    ok("REQ-RPT-077", notice and all(notice in text for text in partial.values()), "the four pages print the same «scope.txt pasa el tope de lectura» notice with the same count")
    ok("REQ-RPT-082", "fuera del alcance declarado" not in without_legend(partial["grafo"]) and "fuera del alcance declarado" not in without_legend(partial["matriz"]) and "sin activo entre las líneas leídas" in partial["grafo"]
       and "sin activo entre las líneas leídas" in partial["matriz"], "with lines of scope.txt left unread «Grafo» and «Matriz» do not say «fuera del alcance declarado» of a target an unread line may name")
    ok("REQ-RPT-083", f"Activos ≥ " in partial["matriz"] and "Activos 6 " not in partial["matriz"], "with lines unread the count of «Matriz» is a lower bound")

    # ---- a scope.txt that cannot be read: the same alert on the four pages and no row called «fuera del alcance declarado»
    blind = workspace("VS", [row(1, "confirmed", "192.0.2.5", corroboration="dos señales")], ["192.0.2.5"], sessions)
    (blind / "scope.txt").unlink()
    (blind / "scope.txt").symlink_to("real-scope")
    (blind / "real-scope").write_text("192.0.2.5\n")
    blind_pages = {page: request(f"/w/VS/{page}")[2] for page in pages}
    ok("REQ-RPT-082", all(scope_notices(ScopeRead("", 0, True)) in text for text in blind_pages.values())
       and all("fuera del alcance declarado" not in without_legend(blind_pages[p]) for p in ("grafo", "matriz")) and "alcance sin leer" in blind_pages["grafo"] and "alcance sin leer" in blind_pages["matriz"],
       "an unreadable scope.txt gives the same alert on the four pages, and «Grafo» and «Matriz» call the finding «alcance sin leer», not «fuera del alcance declarado»")

    # ---- the ledger that cannot be read, and the one with broken lines
    unreadable = workspace("VU", None, scope[:8], sessions)
    (unreadable / "findings.jsonl").symlink_to("/dev/null")
    quiet_unreadable = workspace("VQ", None, scope[:8])
    (quiet_unreadable / "findings.jsonl").symlink_to("/dev/null")
    graph_unreadable, matrix_unreadable = request("/w/VU/grafo")[2] + request("/w/VQ/grafo")[2], request("/w/VU/matriz")[2]
    ok("REQ-RPT-082", "Sin hallazgos en el ledger" not in graph_unreadable and "Hallazgos sin leer" in graph_unreadable and not re.search(r"(Hallazgos|En cadenas|Refutados) 0\b", graph_unreadable) and 'role="alert"' in graph_unreadable,
       "a ledger that did not read makes «Grafo» say so, with no «Sin hallazgos» and no zero")
    ok("REQ-RPT-083", "Sin hallazgos en el ledger" not in matrix_unreadable and "Activos sin leer" in matrix_unreadable and not re.search(r"Activos 0\b", matrix_unreadable) and 'role="alert"' in matrix_unreadable,
       "a ledger that did not read makes «Matriz» say so, with no «Sin hallazgos» and no zero")
    workspace("VB", "not json\n" + json.dumps(row(1, "triaged", "10.0.0.7")) + "\n", scope[:8], sessions)
    graph_bad, matrix_bad = request("/w/VB/grafo")[2], request("/w/VB/matriz")[2]
    ok("REQ-RPT-082", "Hallazgos ≥ 1" in graph_bad and "Activos ≥ " in matrix_bad, "with a broken ledger line the counts of «Grafo» and «Matriz» are lower bounds")

    # ---- sessions read in part: no «Sin tocar» and no «ninguna dirección» as a fact
    _adata.SESSIONS_SECONDS_MAX = 0
    try:
        late = request("/w/V/grafo")[2]
    finally:
        _adata.SESSIONS_SECONDS_MAX = 2.0
    ok("REQ-RPT-082", "Se alcanzó el tiempo máximo de lectura" in late and "Sin tocar (lectura parcial)" in late and not re.search(r'state st-needs-validation">Sin tocar</span>', late),
       "when the sessions were not read whole «Grafo» labels «Sin tocar» as partial")
    ok("REQ-RPT-082", re.search(r'state st-needs-validation">Sin tocar</span>', pages_text["grafo"]) is not None and "(lectura parcial)" not in pages_text["grafo"], "a whole read keeps the plain label")

    # ---- what Grafo draws from the map: «Intento no ejecutado», and nothing from a shell screenshot
    graph = pages_text["grafo"]
    labels = re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">([^<]*)</text>', re.search(r"<svg viewBox.*?</svg>", graph, re.S)[0])
    ok("REQ-RPT-082", any(label.startswith("198.51.100.9") and "blocked ×1" in label for label in labels) and not any("bloq" in label for label in labels) and "203.0.113.77" not in graph and "SCREEN-ONLY" not in graph,
       f"an address a command named and Pi did not run is marked «blocked ×N» (spec 039), and what a shell screenshot (session_send) printed is not a node ({labels[:3]})")


    # ---- REQ-RPT-076: the lists of «Cobertura» are bounded (spec 037 review): the findings of an asset, of the whole page and outside the scope
    worst_ledger = "".join(json.dumps(row(n, ["confirmed", "triaged", "refuted"][n % 3], f"10.0.{n % 200}.1", refutation="x")) + "\n" for n in range(1, 10_001))
    workspace("CW", worst_ledger, [f"10.{n}.0.0/8" for n in range(150)])
    started = time.monotonic()
    worst = request("/w/CW/cobertura")
    took_worst = time.monotonic() - started
    worst_links = worst[2].count('href="/w/CW/f/')
    ok("REQ-RPT-076", worst[0] == 200 and len(worst[2].encode()) < 1 << 20 and took_worst < load_scaled(3) and worst_links <= COVERAGE_LINKS_MAX and "y 9995 más" in worst[2],
       f"10 000 findings inside 150 overlapping scope lines: 200 in {took_worst:.2f} s, {len(worst[2].encode())} bytes (under 1 MiB), {worst_links} links (at most {COVERAGE_LINKS_MAX})")
    ok("REQ-RPT-076", "En alcance 150 · Con hallazgos 150 · Tocados sin hallazgos 0 · Sin tocar 0" in worst[2] and "La página lista como mucho 5 hallazgos por activo" in worst[2]
       and '<details class="literal cov-help"><summary>Cómo se lee esta página</summary><p class="panel-hint cov-legend">' in worst[2]
       and all(x not in worst[2] for x in ('class="eyebrow"', 'class="page-head"')),
       "the counters in .top-meta count all the data, the cut notice stays visible outside <details>, and the legend is folded with no .eyebrow/.page-head (spec 074 T5)")

    workspace("CP", [row(n, "triaged", f"10.1.{n % 400 // 200}.{n % 200}") for n in range(1, 2_401)], [f"10.1.{n // 200}.{n % 200}" for n in range(400)])
    spent = request("/w/CP/cobertura")[2]
    ok("REQ-RPT-076", spent.count('href="/w/CP/f/') == COVERAGE_LINKS_MAX and "sin listar" in spent and "La página lista como mucho" in spent and "Con hallazgos 400 " in spent,
       "400 assets with 6 findings each: the page spends its budget of links in row order, the last rows say «sin listar», and the counter still says 400")

    workspace("CB", [row(n, "hypothesis", "10.0.0.5") for n in range(1, 51)] + [row(51, "confirmed", "10.0.0.5")], ["10.0.0.5"])
    capped = request("/w/CB/cobertura")[2]
    ok("REQ-RPT-076", 'href="/w/CB/f/51"' in capped and capped.count('href="/w/CB/f/') == COVERAGE_CELL_LINKS and "y 46 más" in capped and "Con hallazgos 1 " in capped,
       "a confirmed finding among 50 hypotheses on one asset is listed (the strongest first), the rest is «y 46 más», and the counter still says 1 asset")

    workspace("CO", [row(n, "hypothesis", "172.16.0.1") for n in range(1, 151)] + [row(151, "confirmed", "172.16.0.1")], ["10.0.0.5"])
    outside_page = request("/w/CO/cobertura")[2]
    outside_part = outside_page[outside_page.index("Fuera del alcance declarado</h2>"):]
    ok("REQ-RPT-076", outside_part.count('href="/w/CO/f/') == COVERAGE_OUTSIDE_MAX and 'href="/w/CO/f/151"' in outside_part and "y 51 más" in outside_part,
       "the findings outside the declared scope are listed up to the cap, the confirmed one among them, with «y 51 más»")

    workspace("CE", [row(n, "hypothesis", "10.0.0.5") for n in range(1, COVERAGE_CELL_LINKS + 1)] + [row(99, "hypothesis", "172.16.0.1")], ["10.0.0.5"])
    whole = request("/w/CE/cobertura")[2]
    ok("REQ-RPT-076", "La página lista como mucho" not in whole and " más (" not in whole and "sin listar" not in whole and whole.count('href="/w/CE/f/') == COVERAGE_CELL_LINKS + 1,
       "with exactly the findings the cell takes, nothing is cut: no notice and no «y N más»")


    # ---- final review (2026-12-10): one cleaning of scope.txt (C1), the guard's reading of an address (C2), a scope or a ledger read in part (A1, A2, M1, B1, B2), the drawing keeps the strongest (M2)
    outside_heading = lambda page_text: re.search(r'<section class="panel cov-out" aria-label="([^"]*)"><h2', page_text)
    folder = workspace("K1", [row(1, "confirmed", "10.0.0.9")], ["192.0.2.10"])
    (folder / "scope.txt").write_bytes(b"# cliente\r10.0.0.0/8\r# fin\r\n#c\r10.0.0.0/8 #\n")
    cleaned_once = {page: request(f"/w/K1/{page}")[2] for page in pages}
    ok("REQ-RPT-076", "En alcance 2 · Con hallazgos 0 " in cleaned_once["cobertura"] and cleaned_once["cobertura"].count(GUARD_IGNORES) == 2,
       "a scope.txt with CR-only line ends and a second # after a CR is cleaned once: both lines are ones the guard ignores, with their note, and take no finding or address")
    workspace("K2", [row(1, "confirmed", "192.168.1.20")], ["192.168.001.0/24"])
    workspace("K3", [row(1, "confirmed", "192.168.001.30")], ["192.168.1.0/24"])
    leading_zeros = {ws: {page: request(f"/w/{ws}/{page}")[2] for page in pages} for ws in ("K2", "K3")}
    ok("REQ-RPT-076", all("Con hallazgos 1 " in texts["cobertura"] and "fuera del alcance declarado" not in without_legend(texts["cobertura"] + texts["grafo"] + texts["matriz"]) for texts in leading_zeros.values())
       and asset_matches("192.168.001.0/24", "192.168.1.20") and asset_matches("192.168.1.0/24", "192.168.001.20") and not asset_matches("10.0.0.0/255.0.0.0", "10.0.0.5"),
       "an octet with leading zeros in a scope line or in a target is read as the guard reads it, in the four pages and in the reference rule; a netmask spelling is not a line the guard applies")

    (root / "elsewhere.txt").write_text("10.0.0.5\n")
    workspace("U1", [row(1, "confirmed", "10.9.9.9", technique="a-tech"), row(2, "triaged", "10.0.0.5", technique="b-tech")], ["10.0.0.5"], ran(1, "nmap 10.0.0.5", "Nmap scan report for 10.0.0.5\nreport 8.8.8.8"))
    (root / "engagements" / "U1" / "scope.txt").unlink()
    (root / "engagements" / "U1" / "scope.txt").symlink_to(root / "elsewhere.txt")
    unread_scope = {page: request(f"/w/U1/{page}")[2] for page in pages}
    ok("REQ-RPT-077", outside_heading(unread_scope["cobertura"])[1] == "Sin línea de alcance leída" and "Fuera del alcance declarado" not in unread_scope["cobertura"].split("</header>", 1)[1].replace(COVERAGE_LEGEND, "")
       and "Visto, fuera del alcance" not in unread_scope["mapa"] and "Esta página no cambia el alcance" not in unread_scope["mapa"] and "Sin línea de alcance leída" in unread_scope["mapa"] and "Visto, sin línea de alcance leída" in unread_scope["mapa"]
       and "En alcance sin leer · Con hallazgos sin leer · Tocados sin hallazgos sin leer · Sin tocar sin leer" in unread_scope["cobertura"],
       "with scope.txt unreadable «Cobertura» and «Mapa» do not say «fuera del alcance» nor offer to add the address")
    ok("REQ-RPT-083", "<td>fuera del alcance</td>" not in unread_scope["matriz"] and "alcance sin leer" in unread_scope["matriz"], "with scope.txt unreadable the empty cells of the matrix row are «—», not «fuera del alcance»")
    _adata.SCOPE_LINES_MAX = 2
    try:
        workspace("U2", [row(1, "confirmed", "10.0.0.9")], ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"])
        skipped_scope = request("/w/U2/cobertura")[2]
    finally:
        _adata.SCOPE_LINES_MAX = 10_000
    ok("REQ-RPT-077", outside_heading(skipped_scope)[1] == "Sin línea de alcance leída" and "En alcance ≥ 2 · Con hallazgos ≥ 0" in skipped_scope, "with lines of scope.txt left out the finding no line names is not «fuera del alcance declarado» in «Cobertura»")

    workspace("L1", [row(1, "confirmed", "10.0.0.5")], ["10.0.0.5", "10.0.0.6"], ran(1, "nmap 10.0.0.5 10.0.0.6", "up"))
    (root / "engagements" / "L1" / "findings.jsonl").unlink()
    (root / "engagements" / "L1" / "findings.jsonl").symlink_to(root / "elsewhere.txt")
    no_ledger = {page: request(f"/w/L1/{page}")[2] for page in pages}
    ok("REQ-RPT-076", "Con hallazgos sin leer" in no_ledger["cobertura"] and "Con hallazgos 0" not in no_ledger["cobertura"] and "Tocado, sin hallazgos (ledger sin leer)" in no_ledger["cobertura"]
       and "Tocado, sin hallazgos (ledger sin leer)" in no_ledger["grafo"] and "Tocado, sin hallazgos (ledger sin leer)" in no_ledger["mapa"], "with the ledger unreadable no page says «sin hallazgos» or 0 findings as a fact")
    workspace("L2", row(1, "confirmed", "10.0.0.5") and json.dumps(row(1, "confirmed", "10.0.0.5")) + "\nnot json\n", ["10.0.0.5", "10.0.0.6"], ran(1, "nmap 10.0.0.6", "up"))
    broken = {page: request(f"/w/L2/{page}")[2] for page in pages}
    ok("REQ-RPT-076", all("línea(s) rota(s)" in broken[page] for page in pages) and "Con hallazgos ≥ 1" in broken["cobertura"] and "Tocado, sin hallazgos (ledger parcial)" in broken["cobertura"]
       and "Tocados sin hallazgos ≤ 1" in broken["cobertura"], "with broken ledger lines all four pages say so, and «Cobertura» counts what it read as a minimum")
    workspace("B1", [], ["10.0.0.5", "10.0.0.6"])
    ok("REQ-RPT-083", "Activos 2 " in request("/w/B1/matriz")[2] and "En alcance 2" in request("/w/B1/cobertura")[2], "without a ledger «Matriz» and «Cobertura» count the same scope lines")
    _adata.MAP_SEEN_MAX = 1
    try:
        workspace("B2", [], ["10.0.0.5", "10.0.0.6"], ran(1, "nmap 10.0.0.5", "up 8.8.8.1 8.8.8.2 8.8.8.3"))
        same_state = {page: request(f"/w/B2/{page}")[2] for page in ("cobertura", "mapa", "grafo")}
    finally:
        _adata.MAP_SEEN_MAX = 500
    ok("REQ-RPT-082", all("(lectura parcial)" not in text and 'state st-needs-validation">Sin tocar</span>' in text for text in same_state.values()),
       "when only the map caps fired, the three pages label «Sin tocar» the same: the sessions were read whole")
    workspace("M2", [row(n, "hypothesis", "10.0.0.5") for n in range(1, 601)] + [row(601, "confirmed", "10.0.0.5")], ["10.0.0.5"])
    ok("REQ-RPT-082", "F-601 · Confirmado" in request("/w/M2/grafo")[2], "600 hypotheses and a confirmed finding on one asset: the drawing and the table keep the confirmed one")

    with mock.patch.object(timing, "REFERENCE_QUIET_SECONDS", 1e-9):
        scaled_bound = load_scaled(2.0)
    ok("REQ-RPT-082", scaled_bound == 2.0 * LOAD_FACTOR_MAX, f"the load factor of a time bound is capped at {LOAD_FACTOR_MAX}: a slow machine cannot hide a regression of that size ({scaled_bound})")
    ok("REQ-RPT-082", not wrote_on_get, f"no GET of this whole selftest changed a byte, a link or a mode under the test root ({wrote_on_get[:3]})")

    # a scope.txt that is a FIFO or a directory is an unreadable scope, not an empty one
    for kind, make in (("fifo", os.mkfifo), ("directory", Path.mkdir)):
        special = root / "engagements" / f"S-{kind}"
        special.mkdir(parents=True)
        make(special / "scope.txt")
        found_special = read_scope_file(root, f"S-{kind}")
        ok("REQ-RPT-077", found_special.unreadable and found_special.text == "", f"a scope.txt that is a {kind} is read as unreadable, never as an empty scope")
