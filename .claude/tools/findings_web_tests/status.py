"""Remediation, retest and refutation display."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from findings import fingerprint
from findings_web_pkg.analysis_data import coverage
from findings_web_pkg.chrome import VIEW_CSP, VIEW_CSP_JS
from findings_web_pkg.core import Ctx, MULTIPART_BODY, body_limit, read_ledger
from findings_web_pkg.findings_views import state_ticket
from findings_web_pkg.report_views import report_body_for

from .markup import row_ids
from .support import SAME_ORIGIN, make_workspace, request, urlencode_seq


def selftest_remediated_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 024: the `remediated` status over HTTP-shaped calls (AC9, AC10/AC11 web part)."""
    root = tmp / "rem"
    base = {"title": "t", "severity": "high", "target": "x",
            "evidence": {"command": "c", "artifact": "prueba.txt", "quote": "uid=0(root)"}}  # REQ-LED-012: confirm needs a quote of the artifact
    ws_dir = make_workspace(root, "R", [
        {"id": "F-1", **base, "status": "confirmed", "corroboration": "second signal", "blocker": "OLD-BLOCKER-CANARY"},
        {"id": "F-2", **base, "status": "triaged", "corroboration": "x"},
        {"id": "F-3", **base, "status": "confirmed"},
        {"id": "F-4", **base, "status": "confirmed", "corroboration": "sig", "retest": "STALE-NOTE-CANARY"}])
    (ws_dir / "prueba.txt").write_text("$ id\nuid=0(root)\n")  # the artifact the quote of those rows comes from
    ctx = Ctx(root, 4990, True)
    ledger = ws_dir / "findings.jsonl"
    row_of = lambda n: dict(read_ledger(root, "R").rows)[n]

    def post(n, estado, raw_extra="", **fields):
        seen = fingerprint(row_of(n))
        values = {"estado": estado, "corroboracion": "", "bloqueo": "", "visto": seen, "ficha": state_ticket(ctx, "R", n, seen), **fields}
        return request(ctx, f"/w/R/f/{n}/estado", method="POST", body=urlencode(values).encode() + raw_extra.encode(), extra=SAME_ORIGIN)

    page = request(ctx, "/w/R/f/1", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-018", re.search(r'<input type="radio" name="estado" value="remediated"[^>]*> Remediado</label>', page)
       and re.search(r'<label class="need-retest">[^<]*<small>[^<]*</small>.*?<textarea name="retest"', page, re.S)
       and "#estado form:has(input[value=remediated]:checked) .need-retest{display:grid}" in page
       and "#estado .need-confirmed,#estado .need-blocked,#estado .need-retest,#estado .need-refuted{display:none}" in page,
       "the state form has the Remediado radio and the retest textarea shown only with it chosen (:has)")
    before = ledger.read_bytes()
    r_none, r_blank = post(1, "remediated"), post(1, "remediated", retest="  ")
    ok("REQ-RPT-018", r_none[0] == r_blank[0] == 422 and "nueva prueba" in r_none[2].lower() and ledger.read_bytes() == before,
       "remediated without a retest note is 422 in Spanish and writes nothing")
    from_triaged, no_corr = post(2, "remediated", retest="re-probado"), post(3, "remediated", retest="re-probado")
    ok("REQ-RPT-018", from_triaged[0] == 422 and no_corr[0] == 422 and ledger.read_bytes() == before,
       "remediated from another status or without corroboration is 422 and writes nothing")
    ok("REQ-RPT-018", post(1, "remediated", retest="x", raw_extra="&retest=y")[0] == 400 and ledger.read_bytes() == before,
       "a repeated retest is 400 and writes nothing")
    ok("REQ-RPT-018", post(4, "confirmed", retest="IGNORED")[0] == 303 and row_of(4)["retest"] == "STALE-NOTE-CANARY",
       "a retest sent with another target status is not written")
    old_body = urlencode({"estado": "triaged", "corroboracion": "", "bloqueo": "", "visto": fingerprint(row_of(2)),
                          "ficha": state_ticket(ctx, "R", 2, fingerprint(row_of(2)))}).encode()
    ok("REQ-RPT-018", request(ctx, "/w/R/f/2/estado", method="POST", body=old_body, extra=SAME_ORIGIN)[0] == 303, "a body without retest (as before) is still accepted")
    ok("REQ-RPT-018", post(1, "remediated", retest="re-ejecutado tras el parche: 403")[0] == 303 and row_of(1)["status"] == "remediated"
       and row_of(1)["retest"] == "re-ejecutado tras el parche: 403", "remediated with a note is 303 and stored")
    detail, listing = request(ctx, "/w/R/f/1", extra=SAME_ORIGIN)[2], request(ctx, "/w/R/", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-018", "Nueva prueba" in detail and "re-ejecutado tras el parche: 403" in detail and "Nueva prueba" not in request(ctx, "/w/R/f/3", extra=SAME_ORIGIN)[2]
       and "STALE-NOTE-CANARY" in request(ctx, "/w/R/f/4", extra=SAME_ORIGIN)[2], "the detail shows the retest note only on a row that has one")
    ok("REQ-RPT-018", '<span class="state st-remediated">Remediado</span>' in listing and 'value="remediated"' in listing
       and row_ids(request(ctx, "/w/R/", "status=remediated", extra=SAME_ORIGIN)[2], "R") == [1], "the list has the st-remediated badge and the filter")
    page_rep = request(ctx, "/w/R/reporte", extra=SAME_ORIGIN)[2]
    body_en = report_body_for([r for _, r in read_ledger(root, "R").rows], "en", "tecnico", None, "R")
    ok("REQ-RPT-046", "Remediated (1)" in body_en and "re-ejecutado tras el parche: 403" in body_en and "Retest" in body_en
       and "<li><b>1</b><span>Remediated</span></li>" in body_en and "OLD-BLOCKER-CANARY" not in body_en and "STALE-NOTE" not in body_en
       and body_en.index("F-4") < body_en.index("F-1"), "the HTML report has the remediated block after the open ones, the count apart and no old blocker or stale note")
    crit_rows = [{"id": "F-1", **base, "severity": "low", "status": "confirmed", "corroboration": "s"},
                 {"id": "F-2", **base, "severity": "critical", "status": "remediated", "corroboration": "s", "retest": "r"}]
    ok("REQ-RPT-046", '<li class="t-critical"><b>0</b>' in report_body_for(crit_rows, "es", "ejecutivo", None, "R")
       and '<li class="t-critical"><b>0</b>' in report_body_for(crit_rows, "en", "tecnico", None, "R"),
       "the HTML severity tiles leave the remediated critical row out")
    ok("REQ-RPT-070", body_limit("/w/C/f/1/comentario", "multipart/form-data; boundary=x") == MULTIPART_BODY,
       "a comment form with images (multipart) gets the multipart body limit")
    ok("REQ-RPT-046", post(1, "confirmed")[0] == 303 and row_of(1)["retest"] == "re-ejecutado tras el parche: 403"
       and "re-ejecutado" not in report_body_for([r for _, r in read_ledger(root, "R").rows], "en", "tecnico", None, "R"),
       "back to confirmed keeps the note in the ledger and the report shows it nowhere")

    # ---- spec 024 AC7: «Fuera del reporte»
    make_workspace(root, "O", [
        {"id": "F-<b>1", **base, "title": "sin <i>corr", "status": "confirmed"},
        {"id": "F-2", **base, "title": "sin nota", "status": "remediated", "corroboration": "sig"},
        {"id": "F-3", **base, "title": "dentro", "status": "confirmed", "corroboration": "sig"}])
    out_page = request(ctx, "/w/O/reporte", extra=SAME_ORIGIN)[2]
    block = re.search(r'<div class="fuera" id="fuera">(.*?)</div>', out_page, re.S)
    out_tab = re.search(r'<a href="#fuera">(?:<svg[^>]*><use[^>]*/></svg>)?Fuera del reporte \((\d+)\)</a>', out_page)
    ok("REQ-RPT-021", block is not None and out_tab is not None and out_tab.group(1) == "2" and "sin corroboración" in block.group(1) and "sin nota de nueva prueba" in block.group(1)
       and 'href="/w/O/f/1"' in block.group(1) and 'href="/w/O/f/2"' in block.group(1) and "F-&lt;b&gt;1" in block.group(1) and "<b>1" not in block.group(1)
       and "confirmados (o remediados)" in block.group(1) and 'class="prov"' not in out_page
       and "<ul><li>" not in out_page.replace(block.group(0), ""),
       "excluded rows go in the «Fuera del reporte (n)» tab and its panel with a line saying why, id, link and reason; no loose <ul>")
    make_workspace(root, "P", [{"id": "F-1", **base, "status": "confirmed", "corroboration": "sig"}])
    ok("REQ-RPT-021", "Fuera del reporte" not in request(ctx, "/w/P/reporte", extra=SAME_ORIGIN)[2], "with nothing excluded the details does not appear")


def selftest_refutation_coverage_web(ok, tmp: Path) -> None:
    """Spec 031: the refutation note in the state form (AC5, AC6) and the read-only coverage page (AC7-AC15)."""
    urlencode = urlencode_seq
    root = tmp / "cov"
    base = {"title": "t", "severity": "high", "target": "x"}
    make_workspace(root, "R", [
        {"id": "F-1", **base, "status": "triaged"},
        {"id": "F-2", **base, "status": "refuted", "refutation": "OLD-NOTE-CANARY"},
        {"id": "F-3", **base, "status": "refuted"},
        {"id": "F-4", **base, "status": "triaged"}])
    ctx = Ctx(root, 4991, True)
    ledger = root / "engagements" / "R" / "findings.jsonl"
    row_of = lambda n: dict(read_ledger(root, "R").rows)[n]

    def post(n, estado, raw_extra="", **fields):
        seen = fingerprint(row_of(n))
        values = {"estado": estado, "corroboracion": "", "bloqueo": "", "visto": seen, "ficha": state_ticket(ctx, "R", n, seen), **fields}
        return request(ctx, f"/w/R/f/{n}/estado", method="POST", body=urlencode(values).encode() + raw_extra.encode(), extra=SAME_ORIGIN)

    # ---- REQ-RPT-075: the refutation note in the web
    page_text = request(ctx, "/w/R/f/1", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-075", re.search(r'<label class="need-refuted">[^<]*<small>[^<]*</small>.*?<textarea name="refutacion"', page_text, re.S)
       and "#estado form:has(input[value=refuted]:checked) .need-refuted{display:grid}" in page_text
       and "#estado .need-confirmed,#estado .need-blocked,#estado .need-retest,#estado .need-refuted{display:none}" in page_text,
       "the state form has the refutacion textarea shown only with Refutado chosen (:has)")
    before = ledger.read_bytes()
    r_none, r_blank = post(1, "refuted"), post(1, "refuted", refutacion="  ")
    ok("REQ-RPT-075", r_none[0] == r_blank[0] == 422 and "nota de refutación" in r_none[2] and ledger.read_bytes() == before,
       "refuted without a note, or a blank one, is 422 in Spanish and writes nothing")
    ok("REQ-RPT-075", post(1, "refuted", refutacion="x", raw_extra="&refutacion=y")[0] == 400 and ledger.read_bytes() == before,
       "a repeated refutacion is 400 and writes nothing")
    ok("REQ-RPT-075", post(4, "hypothesis", refutacion="IGNORED")[0] == 303 and "refutation" not in row_of(4),
       "a refutacion sent with another target status is not written")
    seen_2 = fingerprint(row_of(2))
    old_body = urlencode({"estado": "triaged", "corroboracion": "", "bloqueo": "", "visto": seen_2, "ficha": state_ticket(ctx, "R", 2, seen_2)}).encode()
    ok("REQ-RPT-075", request(ctx, "/w/R/f/2/estado", method="POST", body=old_body, extra=SAME_ORIGIN)[0] == 303, "a body without refutacion is still accepted for another status")
    ok("REQ-RPT-075", post(1, "refuted", refutacion="se repitió con otra cuenta: 403")[0] == 303 and row_of(1)["status"] == "refuted"
       and row_of(1)["refutation"] == "se repitió con otra cuenta: 403", "refuted with a note is 303 and stored")
    detail = request(ctx, "/w/R/f/1", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-075", "<h2>Refutación</h2>" in detail and "se repitió con otra cuenta: 403" in detail and "<h2>Refutación</h2>" not in request(ctx, "/w/R/f/4", extra=SAME_ORIGIN)[2],
       "the detail shows the refutation note only on a row that has one")
    seen_3 = fingerprint(row_of(3))
    old_refuted = request(ctx, "/w/R/f/3", extra=SAME_ORIGIN)[2]
    resaved = post(3, "refuted")
    ok("REQ-RPT-075", "sin nota de refutación" in old_refuted and "sin nota de refutación" in request(ctx, "/w/R/", extra=SAME_ORIGIN)[2] and resaved[0] == 303
       and "sin nota de refutación" not in request(ctx, "/w/R/f/1", extra=SAME_ORIGIN)[2], "an old refuted row without a note is readable, marked, and can be saved again as refuted")
    ok("REQ-RPT-075", "sin nota de refutación" not in request(ctx, "/w/R/reporte", extra=SAME_ORIGIN)[2], "the mark is not a report gap: the report page does not list refuted rows")

    # ---- REQ-RPT-076: the pure function
    scope = "# comentario\n\n10.0.0.5  # host\n10.1.0.0/24\nAcme.COM\nAcme.COM\n  \nunused.test\n"
    mk = lambda n, target, status="hypothesis", **extra: (n, {"id": f"F-{n}", "title": f"T{n}", "target": target, "status": status, **extra})
    rows = [mk(1, "10.0.0.5"), mk(2, "10.1.0.77"), mk(3, "ACME.com"), mk(4, "https://acme.com:8443/login?x=1"), mk(5, "10.0.0.5:22"),
            mk(6, "api.acme.com"), mk(7, "DC01"), mk(8, "10.1.0.9/path", "refuted", refutation="nota"), mk(9, "[::1]:80"), mk(10, None), mk(11, ""), mk(12, "a b"), mk(13, "http://")]
    assets, orphans = coverage(scope, rows)
    found = {asset: [n for n, _ in hits] for asset, hits in assets}
    ok("REQ-RPT-076", [a for a, _ in assets] == ["10.0.0.5", "10.1.0.0/24", "Acme.COM", "unused.test"],
       "scope lines drop comments, blanks and repeated lines and keep file order")
    ok("REQ-RPT-076", found["10.0.0.5"] == [1, 5] and found["10.1.0.0/24"] == [2, 8] and found["Acme.COM"] == [3, 4] and found["unused.test"] == [],
       f"exact IP, IP in a CIDR, hostname in any case, URL and host:port targets match; api.acme.com does not match acme.com ({found})")
    ok("REQ-RPT-076", [n for n, _ in orphans] == [6, 7, 9, 10, 11, 12, 13], "targets that match nothing, odd ones included, never raise and go to the orphans")
    both, _ = coverage("10.0.0.5\n10.0.0.0/24\n", [mk(1, "10.0.0.5")])
    ok("REQ-RPT-076", [[n for n, _ in hits] for _, hits in both] == [[1], [1]], "one finding under two scope lines appears under both")
    v6_rows = [mk(1, "2001:db8::5"), mk(2, "[2001:db8::6]:8443"), mk(3, "http://[2001:db8::7]:8080/x"), mk(4, "::1"), mk(5, "[::1]:80"),
               mk(6, "Shop.Example.TEST."), mk(7, "https://shop.example.test.:443/p")]
    v6_assets, v6_orphans = coverage("2001:db8::/32\nshop.example.test\n", v6_rows)
    ok("REQ-RPT-076", [[n for n, _ in hits] for _, hits in v6_assets] == [[1, 2, 3], [6, 7]] and [n for n, _ in v6_orphans] == [4, 5],
       "bare, bracketed-with-port and URL IPv6 targets match their network, a trailing dot does not break a hostname, ::1 stays an orphan")
    ok("REQ-RPT-076", coverage("", rows)[0] == [] and coverage("# a\n  \n", rows)[0] == [] and len(coverage("", rows)[1]) == len(rows), "an empty or comment-only scope has no assets")

    # ---- REQ-RPT-076: the page
    make_workspace(root, "C", [
        {"id": "F-1", **base, "title": "hip", "target": "10.0.0.5", "status": "hypothesis"},
        {"id": "F-2", **base, "title": "ref", "target": "http://Acme.com/x", "status": "refuted", "refutation": "NOTE-CANARY"},
        {"id": "F-3", **base, "title": "fuera", "target": "172.16.0.1", "status": "confirmed"},
        {"id": "F-4", **base, "title": "refsin", "target": "10.1.0.4", "status": "refuted"}])
    (root / "engagements" / "C" / "scope.txt").write_text("unused.test\n10.0.0.5 # x\nacme.com\n10.1.0.0/24\n10.9.9.9\n")
    answer = request(ctx, "/w/C/cobertura", extra=SAME_ORIGIN)
    text_page = answer[2]
    ok("REQ-RPT-076", answer[0] == 200 and "En alcance 5 · Con hallazgos 3 · Tocados sin hallazgos 0 · Sin tocar 2" in text_page and "Sin sesiones de Pi en este workspace" in text_page,
       "the page shows the three-state counter and, with no session directory, says so")
    order = [text_page.find(x) for x in (*(f'<th scope="row">{asset}</th>' for asset in ("unused.test", "10.9.9.9", "10.0.0.5", "acme.com", "10.1.0.0/24")), "Fuera del alcance declarado", "172.16.0.1")]
    ok("REQ-RPT-076", all(i >= 0 for i in order) and order == sorted(order), f"untested assets come first, then tested ones, then the findings out of scope ({order})")
    ok("REQ-RPT-076", 'href="/w/C/f/1"' in text_page and 'href="/w/C/f/2"' in text_page and 'href="/w/C/f/3"' in text_page
       and '<span class="state st-refuted">Refutado</span>' in text_page and "NOTE-CANARY" in text_page and "sin nota de refutación" in text_page,
       "findings link to their detail with the status pill; a refuted one shows its note or «sin nota de refutación»; a hypothesis-only and a refuted-only asset are «Con hallazgos»")
    ok("REQ-RPT-076", re.search(r'<table[^>]*><caption class="sr">[^<]*</caption><thead><tr><th scope="col">', text_page) is not None
       and set(re.findall(r'<form[^>]*action="([^"]*)"', text_page)) <= {"/barra", "/tema", "/actualizar"} and "<script" not in text_page and 'href="/w/C/cobertura" aria-current="page"' in text_page
       and not re.search(r'href="/w/C/" aria-current', text_page), "accessible table, no form beyond the bar, theme and update controls, no script, «Cobertura» current in the sidebar and «Hallazgos» not")
    ok("REQ-RPT-076", 'href="/w/C/cobertura"' in request(ctx, "/w/C/", extra=SAME_ORIGIN)[2], "the sidebar of the other pages links to «Cobertura»")
    for label, scope_text in (("empty", ""), ("comments", "# a\n\n   # b\n")):
        (root / "engagements" / "C" / "scope.txt").write_text(scope_text)
        empty = request(ctx, "/w/C/cobertura", extra=SAME_ORIGIN)
        ok("REQ-RPT-076", empty[0] == 200 and "En alcance 0 · Con hallazgos 0 · Tocados sin hallazgos 0 · Sin tocar 0" in empty[2] and "scope.txt no tiene activos" in empty[2],
           f"a {label} scope.txt is N = 0 with a message and status 200")

    # ---- REQ-RPT-077: the boundary
    hostile = '<script>alert(1)</script>"\''
    make_workspace(root, "H", [{"id": "F-1", **base, "title": hostile, "target": f"10.0.0.5 {hostile}", "status": "refuted", "refutation": hostile},
                               {"id": "F-2", **base, "title": hostile, "target": hostile}])
    (root / "engagements" / "H" / "scope.txt").write_text(f"10.0.0.5\n{hostile}\n")
    hostile_page = request(ctx, "/w/H/cobertura", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-077", "<script>alert(1)" not in hostile_page and "&lt;script&gt;alert(1)&lt;/script&gt;" in hostile_page and "<script" not in hostile_page,
       "a scope line, title, target and note with HTML appear only escaped")
    ok("REQ-RPT-077", request(ctx, "/w/C/cobertura", method="POST", extra=SAME_ORIGIN)[0] == 405, "a POST to the coverage page is refused with 405")

    def tree_digest(directory: Path) -> dict[str, str]:
        return {str(f.relative_to(directory)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(directory.rglob("*")) if f.is_file()}
    before_tree = tree_digest(root / "engagements" / "H")
    request(ctx, "/w/H/cobertura", extra=SAME_ORIGIN)
    ok("REQ-RPT-077", tree_digest(root / "engagements" / "H") == before_tree and before_tree, "requesting the page leaves every file of the workspace with the same sha256")
    make_workspace(root, "A", [{"id": "F-1", **base, "title": "TITLE-A-CANARY", "target": "10.0.0.5"}])
    (root / "engagements" / "A" / "scope.txt").write_text("host-a-canary.test\n10.0.0.5\n")
    make_workspace(root, "B", [{"id": "F-1", **base, "title": "TITLE-B-CANARY", "target": "10.0.0.6"}])
    (root / "engagements" / "B" / "scope.txt").write_text("host-b-canary.test\n10.0.0.6\n")
    page_a = request(ctx, "/w/A/cobertura", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-077", "host-a-canary.test" in page_a and "TITLE-A-CANARY" in page_a and not any(c in page_a for c in ("host-b-canary", "TITLE-B-CANARY", "10.0.0.6")),
       "the page of one workspace shows no asset, title or target of another")
    outside = tmp / "outside-scope.txt"
    outside.write_text("OUTSIDE-SCOPE-CANARY.test\n")
    linked = make_workspace(root, "L", [], scope=False)
    (linked / "scope.txt").symlink_to(outside)
    ok("REQ-RPT-077", request(ctx, "/w/L/cobertura", extra=SAME_ORIGIN)[0] in (200, 404) and "OUTSIDE-SCOPE-CANARY" not in request(ctx, "/w/L/cobertura", extra=SAME_ORIGIN)[2],
       "a scope.txt that is a symlink is not read")
    gallery_headers = request(ctx, "/w/C/galeria", extra=SAME_ORIGIN)[1]
    cov_headers = request(ctx, "/w/C/cobertura", extra=SAME_ORIGIN)[1]
    drop_csp = lambda h: {k: v for k, v in h.items() if k not in ("content-security-policy", "content-length")}
    ok("REQ-RPT-077", cov_headers["content-security-policy"] == VIEW_CSP["analysis"] and gallery_headers["content-security-policy"] == VIEW_CSP_JS["base"] and drop_csp(cov_headers) == drop_csp(gallery_headers),
       "the page carries the analysis view's CSP (no script-src, it has no script) and the same other security headers as the gallery page")
