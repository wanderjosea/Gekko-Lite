"""Graph display and navigation."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

from findings_web_pkg import analysis_data as _adata, core as _core
from findings_web_pkg.analysis_data import (
    MAP_CLASSES, asset_matches, chains, coverage, layered_svg, target_host,
)
from findings_web_pkg.analysis_views import GRAPH_SEEN_MAX, graph_filter_tag
from findings_web_pkg.core import Ctx, HERE

from .markup import foreign_svg, forms_outside_bar
from .support import SAME_ORIGIN, make_workspace, request, tree_digest
from .timing import load_scaled


def selftest_exploration_graph(ok, tmp: Path) -> None:
    """Spec 036: the `derived_from` chains of the ledger and the «Grafo» page (AC6-AC14)."""
    import random
    root = tmp / "graph"
    stamp = "2026-12-10T04:44:13.373Z"
    entry = lambda entry_id, message: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": stamp, "message": message})
    ran = lambda n, command, output: [entry(f"g{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": "bash", "arguments": {"command": command}}]}),
                                      entry(f"g{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": "bash", "content": [{"type": "text", "text": output}], "isError": False, "durationMs": 3})]
    ctx = Ctx(root, 4995, True)

    def row(n: int, status: str = "triaged", target: str = "10.0.0.7", **more) -> dict:
        return {"id": f"F-{n}", "title": f"Hallazgo {n}", "severity": "high", "status": status, "target": target, **more}

    def workspace(ws: str, rows: list | str, scope: list[str], sessions: list[str] | None = None) -> Path:
        folder = make_workspace(root, ws, rows)
        (folder / "scope.txt").write_text("\n".join(scope) + "\n")
        if sessions is not None:
            (folder / ".pi-sessions").mkdir(exist_ok=True)
            (folder / ".pi-sessions" / "s.jsonl").write_text("\n".join(sessions) + "\n")
        return folder

    key = lambda n: (0, n)

    # ---- REQ-RPT-082: chains
    simple = [(n, row(n, derived_from=parent) if parent else row(n)) for n, parent in ((1, None), (2, "F-1"), (3, "F-2"), (4, "F-1"), (5, None))]
    built = chains(simple, key)
    ok("REQ-RPT-082", list(built.order) == [(1, 1), (2, 2), (3, 3), (4, 2), (5, 1)] and built.parent == {1: None, 2: 1, 3: 2, 4: 1, 5: None} and set(built.mark.values()) == {""},
       f"chains gives each finding once in preorder (a root, then its derived ones by line) with its level ({built.order})")
    hand = [(1, row(1)), (2, row(2, derived_from="F-404")), (3, {"id": "DUP", "title": "a"}), (4, {"id": "DUP", "title": "b"}), (5, row(5, derived_from="DUP")), (6, row(6, derived_from=5)),
            (7, row(7, derived_from=["F-1"])), (8, row(8, derived_from="F-8")), (9, row(9, derived_from="F-10")), (10, row(10, derived_from="F-9")), (11, row(11, derived_from="F-9")),
            (12, row(12, derived_from="F-13")), (13, row(13, derived_from="F-14")), (14, row(14, derived_from="F-12")), (15, row(15, derived_from=None)), (16, {"id": None, "title": "x"}), (17, row(17, derived_from="F-16"))]
    built = chains(hand, key)
    expected_marks = {2: "no está en el ledger", 5: "id repetido en el ledger", 6: "valor no válido", 7: "valor no válido", 8: "ciclo", 9: "ciclo", 10: "ciclo", 12: "ciclo", 13: "ciclo", 14: "ciclo", 17: "no está en el ledger"}
    ok("REQ-RPT-082", all(built.mark[n] == expected_marks.get(n, "") for n, _ in hand) and all(built.parent[n] is None for n in expected_marks) and built.parent[11] == 9 and len(built.order) == len(hand)
       and sorted(line for line, _ in built.order) == [n for n, _ in hand],
       f"a derived_from that is absent, repeated, not text, itself or in a cycle of 1, 2 or 3 makes its row a root with its mark; the child of a cycle row hangs from it ({built.mark})")
    ok("REQ-RPT-082", chains(list(reversed(hand)), key).order == built.order and chains(hand, lambda n: (-n,)).order != built.order and dict(chains(hand, lambda n: (-n,)).order) == dict(built.order),
       "the result does not depend on the order of the input rows, only on the key that sorts the roots")
    long_chain = [(n, row(n, derived_from=f"F-{n - 1}") if n > 1 else row(n)) for n in range(1, 10_001)]
    started = time.monotonic()
    built = chains(long_chain, key)
    ok("REQ-RPT-082", len(built.order) == 10_000 and built.order[-1] == (10_000, 10_000) and time.monotonic() - started < load_scaled(2), f"a chain of 10 000 is walked without recursion in {time.monotonic() - started:.2f} s")
    ring = [(n, row(n, derived_from=f"F-{n % 10_000 + 1}")) for n in range(1, 10_001)]
    started = time.monotonic()
    built = chains(ring, key)
    ok("REQ-RPT-082", len(built.order) == 10_000 and set(built.mark.values()) == {"ciclo"} and time.monotonic() - started < load_scaled(2), f"a ring of 10 000 rows is broken into 10 000 roots without recursion in {time.monotonic() - started:.2f} s")

    # ---- REQ-RPT-082: the match between a finding and an asset is the same, faster
    rng = random.Random(36)
    asset_pool = ["10.0.0.5", "10.0.0.0/24", "10.0.0.0/8", "10.0.0.1/33", "2001:db8::/32", "2001:db8::1", "::1", "shop.acme.test", "SHOP.Acme.Test", "192.168.1.1/32", "bad/x", "fe80::1%eth0", "0.0.0.0/0", "::/0", "a.b", "10.0.0.5/24", "2001:db8::1/64"]
    target_pool = ["10.0.0.5", "http://10.0.0.9/x", "10.0.0.5:22", "[2001:db8::1]:443", "2001:db8::2", "shop.acme.test", "https://SHOP.acme.test:8443/a", "", None, 5, "10.0.0.300", "10.0.0.5/24",
                   "garbage ::", "::1", "[::1]", "fe80::1%eth0", "a.b.", "ftp://[bad", "192.168.1.1", "http://user@10.0.0.5:80", "1.2.3.4", "10.0.0.77", "10.0.1.5", "2001:db8::77", "2001:db9::1"]
    random_assets = [rng.choice(asset_pool) for _ in range(2_000)]
    random_targets = [rng.choice(target_pool) for _ in range(2_000)]
    wrong = []
    for asset, target in [*zip(random_assets, random_targets), *((a, t) for a in asset_pool for t in target_pool)]:
        host = target_host(target)
        hits, _ = coverage(asset, [(1, {"target": target})])
        if bool(hits[0][1] if hits else []) != bool(host and asset_matches(asset, host)):
            wrong.append((asset, target))
    ok("REQ-RPT-082", not wrong, f"coverage() matches a target to a scope line exactly as asset_matches does, in every pair of the 031 pool and 2 000 random ones ({wrong[:3]})")
    big_scope = "\n".join([f"10.{n // 250}.{n % 250}.0/24" for n in range(70)] + [f"192.0.2.{n}" for n in range(70)] + [f"h{n}.acme.test" for n in range(60)])
    big_rows = [(n, {"target": f"10.{n % 7}.{n % 250}.{n % 200}" if n % 3 else f"http://h{n % 90}.acme.test/x"}) for n in range(1, 10_001)]
    started = time.monotonic()
    covered_big, orphans_big = coverage(big_scope, big_rows)
    took_coverage = time.monotonic() - started
    ok("REQ-RPT-082", len(covered_big) == 200 and took_coverage < load_scaled(2) and len(orphans_big) < 10_000, f"coverage() with 10 000 findings and 200 scope lines takes {took_coverage:.2f} s (it took 6.7 s)")

    # ---- REQ-RPT-082: the fixture of the page
    scope = ["10.0.0.0/24", "192.0.2.10", "shop.acme.test", "203.0.113.5"]
    findings = [row(1, "confirmed", corroboration="dos señales"), row(2, "confirmed", "10.0.0.8", corroboration="dos señales", derived_from="F-1"), row(3, "triaged", "10.0.0.9", derived_from="F-2"),
                row(4, "hypothesis", "10.0.0.10", derived_from="F-3"), row(5, "refuted", "shop.acme.test", refutation="probado y no reproduce"), row(6, "refuted", "192.0.2.10"),
                row(7, "remediated", "elsewhere.example", retest="otra vez limpio"), row(8, "triaged", "10.0.0.11", derived_from="F-404"), row(9, "triaged", "10.0.0.20", derived_from="F-10"),
                row(10, "triaged", "10.0.0.21", derived_from="F-9"), row(11, "triaged", "10.0.0.22", derived_from="F-9"), row(12, "needs_validation", "10.0.0.23", derived_from=5)]
    sessions = [*ran(1, "nmap -sn 10.0.0.0/24", "Nmap scan report for 10.0.0.7\nvia 8.8.8.8"), *ran(2, "echo hi", "gateway 172.16.0.9 via 8.8.8.8")]
    folder = workspace("G", findings, scope, sessions)
    workspace("GOTHER", [row(1, "confirmed", title="OTHER-WORKSPACE-CANARY")], ["10.0.0.5"], ran(3, "nmap 10.0.0.5", "OTHER-SESSION-CANARY 203.0.113.50"))
    before = {str(f.relative_to(folder)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(folder.rglob("*")) if f.is_file()}
    started = time.monotonic()
    answer = request(ctx, "/w/G/grafo", extra=SAME_ORIGIN)
    page_text, took = answer[2], time.monotonic() - started
    ok("REQ-RPT-082", answer[0] == 200 and "<h1>Grafo</h1>" in page_text and "Hallazgos 12 · En cadenas 6 · Refutados 2" in page_text and took < load_scaled(3), f"GET /w/<ws>/grafo answers 200 with «Hallazgos N · En cadenas M · Refutados R» ({took:.2f} s)")
    figure = re.search(r"<svg viewBox.*?</svg>", page_text, re.S)[0]
    labels = re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">([^<]*)</text>', figure)
    headings = re.findall(r'<text x="\d+" y="18" font-size="13" font-weight="700" fill="currentColor">([^<]*)</text>', figure)
    paths = re.findall(r'<path d="M[^"]*"/>', figure)
    ok("REQ-RPT-082", headings == ["Vistas fuera del alcance", "Alcance", "Nivel 1", "Nivel 2", "Nivel 3", "Nivel 4"], f"the drawing has its columns: addresses, scope, and one per level ({headings})")
    finding_labels = [label for label in labels if label.startswith("F-")]
    ok("REQ-RPT-082", len(labels) == 1 + 5 + 12 and len(finding_labels) == 12 and "F-1 · Confirmado" in labels and "F-4 · Hipótesis" in labels and "F-5 · Refutado" in labels and "F-7 · Remediado" in labels and "F-12 · Por validar" in labels
       and "8.8.8.8 — Unclassified (out of scope)" in labels and "Fuera del alcance declarado" in labels and "10.0.0.0/24" in labels and not any("172.16.0.9" in label for label in labels),
       f"a finding node says «id · Estado»; the address seen from a drawn asset is a node and the one seen from no named asset is not ({labels})")
    ok("REQ-RPT-082", len(paths) == 1 + 8 + 4, f"edges: one address to its asset, eight roots to their asset or the outside node, four derived ones to their parent ({len(paths)})")
    classes = {c for group in re.findall(r'class="([^"]*)"', figure) for c in group.split()}
    attributes = set(re.findall(r'\s([a-zA-Z-]+)=', figure))
    tags = set(re.findall(r"</?([A-Za-z][A-Za-z0-9]*)", figure))
    hrefs = re.findall(r'<a href="([^"]*)">', figure)
    ok("REQ-RPT-082", {"st-confirmed", "st-remediated", "st-refuted", "st-hypothesis", "sev-high"} <= classes and classes <= MAP_CLASSES and tags == {"svg", "title", "g", "rect", "path", "text", "a"}
       and attributes <= {"viewBox", "width", "height", "role", "aria-labelledby", "id", "class", "fill", "stroke", "stroke-opacity", "d", "x", "y", "rx", "font-size", "font-weight", "href", "fill-opacity"}
       and not re.search(r"style|\son\w+=|xmlns|http|<use|<image|<foreignObject|<script|javascript", figure, re.I) and "Hallazgo 1<" not in figure
       and len(re.findall(r"\shref=", figure)) == len(hrefs) == 12 and sorted(int(h.rsplit("/", 1)[1]) for h in hrefs) == list(range(1, 13)) and all(re.fullmatch(r"/w/G/f/\d+", h) for h in hrefs)
       and 'role="group"' in figure,
       f"the drawing uses the elements, attributes and classes of the map plus st-confirmed, st-remediated and the severity colours, no title, and each finding node is an <a href> to /w/G/f/<its line> and nothing else ({sorted(classes)})")
    cadenas = re.search(r'<table class="cov-table chains-table"><caption class="sr">Cadenas de hallazgos de G</caption>.*?</table>', page_text, re.S)
    cadena_rows = re.findall(r'<tr>(.*?)</tr>', cadenas[0], re.S) if cadenas else []
    cell_text = lambda html_row: " ".join(re.sub(r"<[^>]+>", " ", html_row).split())
    by_line = {int(re.search(r'href="/w/G/f/(\d+)', r)[1]): r for r in cadena_rows if re.search(r'href="/w/G/f/(\d+)', r)}
    ok("REQ-RPT-082", cadenas is not None and list(by_line) == [1, 2, 3, 4, 8, 9, 11, 10, 12, 6, 5, 7] and len(cadena_rows) == 12 + 1,
       f"«Cadenas de hallazgos» has each finding once in chain order: a root, then what derives from it; roots by the scope line they hang from ({list(by_line)})")
    ok("REQ-RPT-082", "10.0.0.0/24" in cell_text(by_line[1]) and "F-1" in cell_text(by_line[2]) and f'href="/w/G/f/1"' in by_line[2] and "fuera del alcance declarado" in cell_text(by_line[7])
       and "F-404" in cell_text(by_line[8]) and "no está en el ledger" in cell_text(by_line[8]) and "ciclo" in cell_text(by_line[9]) and "ciclo" in cell_text(by_line[10]) and "F-9" in cell_text(by_line[11]) and "ciclo" not in cell_text(by_line[11])
       and "valor no válido" in cell_text(by_line[12]) and 'href="/w/G/f/5#evidencia"' in by_line[5] and "sin nota de refutación" in cell_text(by_line[6]) and 'href="/w/G/f/6#evidencia"' not in by_line[6],
       "each row says its asset or «fuera del alcance declarado», what it derives from, the mark of a parent that does not resolve, and for a refuted one a link to its note or the missing-note mark")
    ok("REQ-RPT-082", [re.findall(r"<td>(\d+)</td>", by_line[n]) for n in (1, 2, 3, 4, 11)] == [["1"], ["2"], ["3"], ["4"], ["2"]], "each row has its level")
    activos = re.search(r'<table class="cov-table"><caption class="sr">Activos de G</caption>.*?</table>', page_text, re.S)
    asset_rows = {m[1]: m[2] for m in re.finditer(r'<tr><th scope="row">((?:10\.0\.0\.0/24|192\.0\.2\.10|shop\.acme\.test|203\.0\.113\.5|Fuera del alcance declarado))</th>(.*?)</tr>', activos[0], re.S)} if activos else {}
    ok("REQ-RPT-082", set(asset_rows) == {*scope, "Fuera del alcance declarado"} and "<td>5</td>" in asset_rows["10.0.0.0/24"] and "<code>8.8.8.8</code>" in asset_rows["10.0.0.0/24"] and "Con hallazgos" in asset_rows["10.0.0.0/24"]
       and "<td>0</td>" in asset_rows["203.0.113.5"] and "Sin tocar" in asset_rows["203.0.113.5"] and "<td>1</td>" in asset_rows["Fuera del alcance declarado"],
       "«Activos» has each scope line with its state, its root findings and the addresses seen from it, and one more row for what is outside the declared scope")
    table_ids = set(re.findall(r'<span class="mono">(F-\d+)</span>', cadenas[0]))
    ok("REQ-RPT-082", {label.split(" · ")[0] for label in finding_labels} == table_ids and {label for label in labels if label not in finding_labels and not label.startswith("8.8")} <= set(asset_rows) | {"Fuera del alcance declarado"}
       and page_text.count("<caption") == 2 and page_text.count('<th scope="col">') >= 10 and re.search(r'<section[^>]*aria-label="Grafo"', page_text) is not None,
       "every node of the drawing is in a table, the tables have a caption and column headers, and the drawing sits in a labelled section")
    ok("REQ-RPT-082", 'href="/w/G/mapa">Ver el mapa</a>' in page_text, "the page links to «Mapa», where the addresses seen from no named asset stay")
    legend = re.search(r'<p class="panel-hint cov-legend">([^<]*)</p>', page_text)
    ok("REQ-RPT-082", legend is not None and all(p in legend[1] for p in ("lo escribe el modelo o el operador", "no lo prueba", "la tabla es la fuente", "findings.py --derived-from")), "the fixed legend says who writes a derivation, that it proves nothing and that the table is the source")
    ok("REQ-RPT-082", '<details class="literal cov-help"><summary>Cómo se lee esta página</summary><p class="panel-hint cov-legend">' in page_text
       and 'class="page-head' not in page_text and 'class="eyebrow"' not in page_text
       and 'class="button button-secondary" href="/w/G/mapa">Ver el mapa</a>' in page_text.split("</header>", 1)[0]
       and 'class="cov-table chains-table"' in page_text,
       "spec 074 T5: graph legend is folded in a closed <details>, header moved into .top with Ver el mapa, and chains table uses .chains-table")
    for canary in ("OTHER-WORKSPACE-CANARY", "OTHER-SESSION-CANARY", "203.0.113.50", "172.16.0.9"):
        ok("REQ-RPT-082", canary not in page_text, f"{canary} never reaches the page")
    after = {str(f.relative_to(folder)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(folder.rglob("*")) if f.is_file()}
    headers = answer[1]
    ok("REQ-RPT-082", after == before and request(ctx, "/w/G/grafo", method="POST", extra=SAME_ORIGIN)[0] == 405 and forms_outside_bar(page_text) == [graph_filter_tag("G")] and "<script" not in page_text
       and "script-src" not in headers["content-security-policy"] and headers == request(ctx, "/w/G/mapa", extra=SAME_ORIGIN)[1], "the page never writes (every file of the workspace keeps its sha256), POST is 405, no form but the bar's and its GET filter, no script and the base CSP")
    ok("REQ-RPT-082", request(ctx, "/w/NOPE/grafo", extra=SAME_ORIGIN)[0] == 404, "a workspace that does not exist is a 404")

    # ---- REQ-RPT-082: one read of the sessions, and the bar
    reads, real_blobs = [], _adata.session_blobs
    try:
        _adata.session_blobs = lambda *args: (reads.append(args), real_blobs(*args))[1]
        request(ctx, "/w/G/grafo", extra=SAME_ORIGIN)
    finally:
        _adata.session_blobs = real_blobs
    ok("REQ-RPT-082", len(reads) == 1, f"one visit reads the sessions of the workspace once ({len(reads)})")
    bars = {path: request(ctx, path, extra=SAME_ORIGIN)[2] for path in ("/w/G/", "/w/G/reporte", "/w/G/galeria", "/w/G/cobertura", "/w/G/mapa", "/w/G/grafo")}
    ok("REQ-RPT-076", all(b.find('href="/w/G/mapa"') > b.find('href="/w/G/grafo"') > b.find('href="/w/G/cobertura"') > 0 for b in bars.values()) and 'href="/w/G/grafo" aria-current="page"' in bars["/w/G/grafo"]
       and 'href="/w/G/" aria-current="page"' not in bars["/w/G/grafo"] and all('href="/w/G/grafo" aria-current' not in b for p, b in bars.items() if p != "/w/G/grafo"),
       "every page of the workspace links «Grafo» after «Cobertura» and before «Mapa»; on /grafo it is the current section and «Hallazgos» is not")

    # ---- REQ-RPT-006: «Deriva de» in the detail
    counted = []
    real_read = _core.read_ledger
    with mock.patch("findings_web_pkg.core.read_ledger", lambda *args, **kwargs: (counted.append(args), real_read(*args, **kwargs))[1]):
        plain_detail = request(ctx, "/w/G/f/1", extra=SAME_ORIGIN)[2]
        plain_reads = len(counted)
        counted.clear()
        linked_detail = request(ctx, "/w/G/f/2", extra=SAME_ORIGIN)[2]
        linked_reads = len(counted)
    assert plain_reads > 0 and linked_reads > 0, f"centinela R1: read_ledger spy no se disparó ({plain_reads}, {linked_reads})"
    detail_of = lambda line: re.search(r"<dt>Deriva de</dt><dd>(.*?)</dd>", request(ctx, f"/w/G/f/{line}", extra=SAME_ORIGIN)[2], re.S)
    ok("REQ-RPT-006", detail_of(1)[1] == "—" and detail_of(2)[1] == '<a href="/w/G/f/1">F-1</a>' and linked_reads == plain_reads + 1,
       f"the Registro says «Deriva de» with a link to the parent's detail, «—» without the field, and reads the ledger once more only when the field is there ({plain_reads}, {linked_reads})")
    ok("REQ-RPT-006", "F-404" in detail_of(8)[1] and "no está en el ledger" in detail_of(8)[1] and "ciclo" in detail_of(9)[1] and "valor no válido" in detail_of(12)[1] and "<a " not in detail_of(8)[1] + detail_of(9)[1] + detail_of(12)[1],
       "a parent that is absent, in a cycle or not text is shown with its mark and no link")
    workspace("GD", [row(1, id="DUP"), row(2, id="DUP"), row(3, derived_from="DUP")], ["10.0.0.7"])
    ok("REQ-RPT-006", "id repetido en el ledger" in request(ctx, "/w/GD/f/3", extra=SAME_ORIGIN)[2], "a parent id written in two rows is shown as repeated")

    # ---- REQ-RPT-082: hostile text, escaped
    evil = "<script>alert(1)</script>\"'&\x1b[31m‮"
    workspace("GX", [{"id": evil, "title": evil, "severity": "high", "status": "refuted", "target": evil, "refutation": evil}, {"id": "F-2", "title": evil, "status": "triaged", "target": "10.0.0.7", "derived_from": evil},
                     {"id": "F-3", "title": "t", "status": evil, "target": "10.0.0.7", "derived_from": "F-2"}, {"id": "F-4", "title": "t", "status": ["x"], "target": 5, "derived_from": "x" * 5000}], [evil, "10.0.0.0/24"], ran(4, "nmap " + evil, evil))
    hostile = request(ctx, "/w/GX/grafo", extra=SAME_ORIGIN)
    ok("REQ-RPT-082", hostile[0] == 200 and "<script" not in hostile[2] and "\x1b" not in hostile[2] and "‮" not in hostile[2] and "&lt;script&gt;alert(1)&lt;/script&gt;" in hostile[2] and "alert(1)</script>" not in hostile[2]
       and "x" * 300 not in hostile[2] and "&quot;" in hostile[2], "a title, id, derived_from, target, note, status and scope line with <script>, quotes, ESC and a bidi mark come out only escaped and the controls replaced; a 5 000-character value is cut")
    hostile_labels = re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">([^<]*)</text>', hostile[2])
    ok("REQ-RPT-082", all("<" not in label for label in hostile_labels) and any(label.startswith("F-3 · otro") for label in hostile_labels) and any(label.startswith("F-4 · otro") for label in hostile_labels), f"a status that is not one of the six is «otro» in the drawing ({hostile_labels})")
    code = ("import sys; sys.path.insert(0, %r); import findings_web as w, hashlib, re; from pathlib import Path; ctx = w.Ctx(Path(%r), 4996, True); "
            "r = w.respond('GET', '/w/G/grafo', '', {'Host': '127.0.0.1:4996', 'Sec-Fetch-Site': 'same-origin'}, ctx, b'')[2].decode(); "
            "print(hashlib.sha256(re.search(r'<svg viewBox.*?</svg>', r, re.S)[0].encode()).hexdigest())") % (str(HERE), str(root))
    digests = {seed: subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True, timeout=60).stdout.strip() for seed in ("1", "2", "3")}
    ok("REQ-RPT-082", len(set(digests.values())) == 1 and all(len(d) == 64 for d in digests.values()) and digests["1"] == hashlib.sha256(figure.encode()).hexdigest(), f"the same drawing in three processes with different PYTHONHASHSEED ({digests})")

    # ---- REQ-RPT-082 (operator, 2026-12-11): a finding node says its severity and the class its CWE names, and is a link to its own page
    vuln = [row(1, severity="critical", cwe="CWE-89"), row(2, severity="medium", cwe="CWE-0078", derived_from="F-1"), row(3, severity="low", cwe="CWE-9999"),
            row(4, severity="info", cwe="CWE-79<script>alert(1)</script>"), row(5, severity="bogus<b>", cwe=["CWE-89"]), {"id": "F-6", "title": "SQLi en login", "status": "triaged", "target": "10.0.0.7"},
            row(7, severity="high", cwe="cwe-89")]
    workspace("GV", vuln, ["10.0.0.7"])
    vuln_page = request(ctx, "/w/GV/grafo", extra=SAME_ORIGIN)[2]
    vuln_figure = re.search(r"<svg viewBox.*?</svg>", vuln_page, re.S)[0]
    seconds = {int(m[0]): (m[1], m[2]) for m in re.findall(r'<a href="/w/GV/f/(\d+)"><title>[^<]*</title><g class="[^"]*">(?:(?!</a>).)*?<text x="\d+" y="\d+" class="(sev-[a-z]+)" font-size="12" fill="currentColor">([^<]*)</text></g></a>', vuln_figure, re.S)}
    ok("REQ-RPT-082", seconds == {1: ("sev-critical", "Crítica · SQLi"), 2: ("sev-medium", "Media · RCE"), 3: ("sev-low", "Baja"), 4: ("sev-info", "Info"), 5: ("sev-other", "Severidad no válida"),
                                  6: ("sev-other", "Sin severidad"), 7: ("sev-high", "Alta")}
       and "<script" not in vuln_page and "bogus" not in vuln_figure and "SQLi en login" not in vuln_figure,
       f"each finding node has a second line with its severity in its colour and, only from a well-formed CWE of the fixed map, a short class; a hostile, unknown, lower-case or listed CWE gives none and the title never shows ({seconds})")
    vuln_links = re.findall(r'<a href="([^"]*)">', vuln_figure)
    ok("REQ-RPT-082", sorted(vuln_links) == [f"/w/GV/f/{n}" for n in range(1, 8)] and all(request(ctx, link, extra=SAME_ORIGIN)[0] == 200 for link in vuln_links),
       f"each node links to the page of its own ledger line, and every link answers 200 ({vuln_links})")
    bad_links = ["javascript:alert(1)", "/w/../f/1", "/w/G/f/0", '/w/G/f/1" onload="x', "/w/G/f/1/../../x", "http://evil.example/w/G/f/1", "/w/G/f/1#x", "/w/" + "a" * 40 + "/f/1", "/w/G/f/-1", "//w/G/f/1"]
    refused = 0
    for bad in bad_links + ["/w/G/f/1"]:
        try:
            layered_svg([("N", [("x", "st-triaged", bad, "y", "sev-high" if bad != "/w/G/f/1" else "evil")])], [], "t")
        except ValueError:
            refused += 1
    ok("REQ-RPT-082", refused == len(bad_links) + 1 and '<a href="/w/G/f/7"><title>x · y</title><g class="st-triaged">' in layered_svg([("N", [("x", "st-triaged", "/w/G/f/7", "y", "sev-high")])], [], "t")
       and 'role="img"' in layered_svg([("N", [("x", "st-triaged")])], [], "t"),
       "layered_svg refuses a node link that is not /w/<valid name>/f/<line> and a second-line class outside MAP_CLASSES; a drawing without links stays role=img")

    # ---- REQ-RPT-082 (operator, 2026-12-11): the chains table has a GET filter by status, severity and text in id or title; the drawing does not change
    table_lines = lambda page_html: [int(m) for m in re.findall(r'<tr><th scope="row"><a href="/w/G/f/(\d+)">', page_html)]
    figure_of = lambda page_html: re.search(r"<svg viewBox.*?</svg>", page_html, re.S)[0]
    before_filters = tree_digest(root)
    filtered_pages = {query: request(ctx, "/w/G/grafo", query=query, extra=SAME_ORIGIN)[2] for query in ("status=triaged", "sev=high", "sev=low", "q=f-1", "q=HALLAZGO+1", "status=triaged&q=F-1",
                                                                              "status=triaged&status=confirmed", "q=", "status=&sev=")}
    ok("REQ-RPT-082", table_lines(filtered_pages["status=triaged"]) == [3, 8, 9, 11, 10] and table_lines(filtered_pages["sev=high"]) == [1, 2, 3, 4, 8, 9, 11, 10, 12, 6, 5, 7]
       and table_lines(filtered_pages["sev=low"]) == [] and "Ningún hallazgo cumple el filtro." in filtered_pages["sev=low"]
       and table_lines(filtered_pages["q=f-1"]) == [1, 11, 10, 12] == table_lines(filtered_pages["q=HALLAZGO+1"]) and table_lines(filtered_pages["status=triaged&q=F-1"]) == [11, 10]
       and table_lines(filtered_pages["status=triaged&status=confirmed"]) == [3, 8, 9, 11, 10] and "Filtro activo: la tabla muestra 5 de los 5 hallazgos que lo cumplen (12 en el ledger)." in filtered_pages["status=triaged"]
       and all(figure_of(p_) == figure for p_ in filtered_pages.values() if "<svg viewBox" in p_) and table_lines(filtered_pages["q="]) == table_lines(page_text) == table_lines(filtered_pages["status=&sev="])
       and "Filtro activo" not in filtered_pages["q="] and 'href="/w/G/grafo">Limpiar filtros</a>' in filtered_pages["status=triaged"],
       "the filter keeps chain order and narrows only the table (status, severity, text in id or title, case-insensitive, first value of a repeated key); the drawing is byte-identical; an empty filter is no filter")
    hostile_q = request(ctx, "/w/G/grafo", query="sev=%3Cscript%3E&status=x%22&q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E%E2%80%AE%1B", extra=SAME_ORIGIN)[2]
    long_q = request(ctx, "/w/G/grafo", query="q=" + "a" * 10_000 + "&sev=" + "b" * 10_000, extra=SAME_ORIGIN)[2]
    long_form = re.search(r'<form class="filters".*?</form>', long_q, re.S)[0]  # the bar's «volver» carries the whole query, escaped, as on every page
    ok("REQ-RPT-082", "<script" not in hostile_q and 'value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;' in hostile_q and "\u202e" not in hostile_q and "\x1b" not in hostile_q
       and " selected" not in re.search(r'<form class="filters".*?</form>', hostile_q, re.S)[0] and table_lines(hostile_q) == []
       and 'value="' + "a" * 200 + '"' in long_form and "a" * 201 not in long_form and "b" * 50 not in long_form and "b" * 50 not in re.search(r"<main>.*</main>", long_q, re.S)[0],
       "hostile filter values come out escaped with the controls replaced, a severity or status outside the fixed lists is no filter and is not reflected, and the text is cut to 200 characters")
    ok("REQ-RPT-082", all(forms_outside_bar(p_) == [graph_filter_tag("G")] and re.search(r'<form class="filters" method="get" action="/w/G/grafo">', p_) for p_ in [*filtered_pages.values(), hostile_q, long_q])
       and tree_digest(root) == before_filters and request(ctx, "/w/G/grafo", query="status=triaged", method="POST", extra=SAME_ORIGIN)[0] == 405,
       "the filter is the page's only form: GET to /w/<ws>/grafo; filtering writes nothing under the test root and POST stays 405")

    # ---- REQ-RPT-082: empty, caps, and the hostile ledgers
    workspace("GE", [], scope)
    empty = request(ctx, "/w/GE/grafo", extra=SAME_ORIGIN)
    ok("REQ-RPT-082", empty[0] == 200 and "Sin hallazgos en el ledger." in empty[2] and foreign_svg(empty[2]).count("<svg ") == 1 and "<svg viewBox" not in empty[2] and "Hallazgos 0 · En cadenas 0 · Refutados 0" in empty[2], "with no findings and no addresses there is no drawing, only «Sin hallazgos en el ledger.»")
    forty = [row(n, target=f"far{n}.example") for n in range(1, 41)] + [row(n, target=f"far{n - 40}.example", derived_from=f"F-{n - 40}") for n in range(41, 72)]
    workspace("GC", forty, ["10.0.0.0/24"])
    capped = request(ctx, "/w/GC/grafo", extra=SAME_ORIGIN)[2]
    capped_figure = re.search(r"<svg viewBox.*?</svg>", capped, re.S)[0]
    capped_labels = re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">(F-\d+) ·', capped_figure)
    ok("REQ-RPT-082", len(capped_labels) == 60 and "F-71" not in capped_labels and "El dibujo muestra 60 de 71 hallazgos; la tabla los tiene todos." in capped and "F-31" not in capped_labels and "F-40" not in capped_labels
       and capped.count('class="mono">F-') == 71, f"past 30 nodes in a column the drawing stops and says so, a finding whose parent was not drawn is not drawn, and the table has all ({len(capped_labels)})")
    deep = [row(n, target="10.0.0.5", derived_from=f"F-{n - 1}") if n > 1 else row(n, target="10.0.0.5") for n in range(1, 9)]
    workspace("GL", deep, ["10.0.0.5"])
    deep_page = request(ctx, "/w/GL/grafo", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-082", re.findall(r'y="18" font-size="13" font-weight="700" fill="currentColor">(Nivel \d)<', deep_page) == [f"Nivel {n}" for n in range(1, 7)] and "El dibujo muestra 6 de 8 hallazgos; la tabla los tiene todos." in deep_page,
       "a chain of 8 draws 6 levels and says so")
    many = [row(n, target="10.0.0.5") for n in range(1, 601)]
    workspace("GM", many, ["10.0.0.5"])
    many_page = request(ctx, "/w/GM/grafo", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-082", "La tabla muestra 500 de 600 hallazgos." in many_page and many_page.count('class="mono">F-') == 500 and "El dibujo muestra 30 de 600 hallazgos; la tabla muestra 500, el resto está en" in many_page
       and "la tabla los tiene todos" not in many_page, "600 findings give 500 table rows and the notice, and a drawing of 30 that does not say the table has them all")
    # G2: a finding the drawing shows is in the table even when it comes late in chain order
    late = [row(n, target="10.0.0.5") for n in range(1, 601)] + [row(601, "confirmed", "10.0.0.6", corroboration="dos señales"), row(602, "triaged", "10.0.0.6", derived_from="F-601")]
    workspace("GT", late, ["10.0.0.5", "10.0.0.6"])
    late_page = request(ctx, "/w/GT/grafo", extra=SAME_ORIGIN)[2]
    late_drawn = set(re.findall(r'font-size="12" fill="currentColor">(F-\d+) ·', re.search(r"<svg viewBox.*?</svg>", late_page, re.S)[0]))
    late_table = set(re.findall(r'class="mono">(F-\d+)</span>', late_page))
    ok("REQ-RPT-082", {"F-601", "F-602"} <= late_drawn and late_drawn <= late_table and len(late_table) == 500 and "la tabla los tiene todos" not in late_page and "La tabla muestra 500 de 602 hallazgos." in late_page,
       f"every finding the drawing shows is a row of the table, the rest fill it up to 500, and the notice does not say the table has them all ({sorted(late_drawn - late_table)})")
    workspace("GS", [row(1, target="10.0.0.5")], [f"10.1.{n // 250}.{n % 250}" for n in range(1_100)] + ["10.0.0.5"])
    scope_page = request(ctx, "/w/GS/grafo", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-082", "el grafo usa las primeras" not in scope_page and "fuera del alcance declarado" not in re.sub(r'<p class="panel-hint cov-legend">.*?</p>', "", scope_page, flags=re.S)
       and "<th scope=\"row\">10.0.0.5</th>" in scope_page, "a scope of 1 101 lines is read whole: the finding aimed at the last one is inside it")
    # G6: what the drawing shows from an asset is in the table or counted there
    many_seen = ran(7, "nmap 10.0.0.5", "\n".join(f"found 7.7.7.{n}" for n in range(1, 26)))
    workspace("GA", [row(1, target="10.0.0.5")], ["10.0.0.5"], many_seen)
    seen_page = request(ctx, "/w/GA/grafo", extra=SAME_ORIGIN)[2]
    seen_row = re.search(r'<tr><th scope="row">10\.0\.0\.5</th>.*?</tr>', seen_page, re.S)[0]
    seen_drawn = re.findall(r'font-size="12" fill="currentColor">(7\.7\.7\.\d+) — ', seen_page)
    ok("REQ-RPT-082", len(seen_drawn) == 25, f"the drawing shows the 25 addresses seen from one asset ({len(seen_drawn)})")
    ok("REQ-RPT-082", seen_row.count("<code>7.7.7.") == GRAPH_SEEN_MAX and f"y {25 - GRAPH_SEEN_MAX} más (" in seen_row and 'href="/w/GA/mapa"' in seen_row,
       "an asset that saw more addresses than the row lists says how many more and links «Mapa»")
    # G9: a confirmed finding with no corroboration and a refuted one with no note are marked in the drawing
    workspace("GW", [row(1, "confirmed", "10.0.0.5"), row(2, "refuted", "10.0.0.5"), row(3, "confirmed", "10.0.0.5", corroboration="dos señales"), row(4, "refuted", "10.0.0.5", refutation="probado")], ["10.0.0.5"])
    marked = re.findall(r'font-size="12" fill="currentColor">(F-\d+ · [^<]*)</text>', request(ctx, "/w/GW/grafo", extra=SAME_ORIGIN)[2])
    ok("REQ-RPT-082", sorted(marked) == ["F-1 · Confirmado ⚠", "F-2 · Refutado ⚠", "F-3 · Confirmado", "F-4 · Refutado"], f"a confirmed finding with no corroboration and a refuted one with no note carry a mark in the drawing ({marked})")
    hostile_ledger = []
    for n in range(1, 10_001):
        kind = n % 8
        hostile_ledger.append({"id": f"F-{n}", "title": f"t{n}", "status": "triaged", "target": f"10.{n % 5}.{n % 250}.1" if n % 5 else "x.example",
                               **({"derived_from": f"F-{n - 1}"} if kind in (1, 2) else {"derived_from": f"F-{n + 1}"} if kind == 3 else {"derived_from": 7} if kind == 4 else {"derived_from": "F-0"} if kind == 5 else {})})
    workspace("GH", "".join(json.dumps(r) + "\n" for r in hostile_ledger), [f"10.{n // 250}.{n % 250}.0/24" for n in range(200)])
    started = time.monotonic()
    answer = request(ctx, "/w/GH/grafo", extra=SAME_ORIGIN)
    took_hostile = time.monotonic() - started
    ok("REQ-RPT-082", answer[0] == 200 and "La tabla muestra 500 de 10000 hallazgos." in answer[2] and took_hostile < load_scaled(3), f"a ledger of 10 000 hand-written rows with absent, numeric and cyclic parents answers 200 in {took_hostile:.2f} s")
    workspace("GJ", "".join(json.dumps(row(n, target="10.0.0.5", **({"derived_from": f"F-{n - 1}"} if n > 1 else {}))) + "\n" for n in range(1, 10_001)), ["10.0.0.5"])
    started = time.monotonic()
    answer = request(ctx, "/w/GJ/grafo", extra=SAME_ORIGIN)
    took_chain = time.monotonic() - started
    ok("REQ-RPT-082", answer[0] == 200 and "La tabla muestra 500 de 10000 hallazgos." in answer[2] and "El dibujo muestra 6 de 10000 hallazgos" in answer[2] and took_chain < load_scaled(3), f"a chain of 10 000 findings answers 200 in {took_chain:.2f} s, without RecursionError")
    workspace("GB", "not json\n" + json.dumps(row(1)) + "\n", scope)
    ok("REQ-RPT-082", "Ledger con 1 línea(s) rota(s)" in request(ctx, "/w/GB/grafo", extra=SAME_ORIGIN)[2], "a broken ledger line is a notice, not an error")
    print(f"    graph timings: coverage {took_coverage:.2f} s · 10 000 rows {took_hostile:.2f} s · chain of 10 000 {took_chain:.2f} s")

    # ---- the style and the pinned script
