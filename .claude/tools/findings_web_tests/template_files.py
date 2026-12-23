"""References, custom template fields and editorial tables."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlencode

from findings import (
    BUILTIN, DRAFT_FIELD_MAX, DRAFT_KEYS, DRAFT_MAX_BYTES, PIN_KEY, has_tables, load_templates,
    render_report,
)
from findings_web import respond
from findings_web_pkg.chrome import CSS, ED_TABLE_CSS, KB_CSS
from findings_web_pkg.core import Ctx, DRAFT_MAX_BODY, HERE, read_ledger
from findings_web_pkg.report_views import DOWNLOAD_CSS_HASHES, download_css, print_csp, read_draft, save_draft

from .markup import form_with, markup_problems
from .support import make_workspace, urlencode_seq


def selftest_spec055_web(ok, tmp: Path) -> None:
    """Spec 055 (web): editing/displaying references and remediation_term, and serving user-local templates."""
    import copy
    from unittest import mock

    root = tmp / "web055"
    xdg = tmp / "xdg-web055"
    pl_dir = xdg / "gekko" / "plantillas"
    pl_dir.mkdir(parents=True)
    custom = copy.deepcopy(load_templates()[0]["tecnico"].datos)
    custom["etiqueta"] = "Local AI"
    custom["secciones"][4]["hallazgos"]["campos"] = ["summary", "remediation", "remediation_term", "references"]
    local_file = pl_dir / "local-ai.json"
    local_file.write_bytes(json.dumps(custom, ensure_ascii=False).encode("utf-8"))

    row = {"id": "F-1", "title": "Model leak", "severity": "high", "status": "confirmed", "corroboration": "second run",
           "target": "app.test", "summary": "Summary text", "remediation": "Fix prompt boundary",
           "evidence": {"command": "curl https://app.test", "artifact": "ev.txt", "quote": "LEAK"}}
    ws = make_workspace(root, "w055", [row])
    (ws / "ev.txt").write_text("LEAK\n", encoding="utf-8")
    ctx = Ctx(root, 4955, True)
    host = {"Host": "127.0.0.1:4955"}
    same = {**host, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}
    req = lambda path, query="": respond("GET", path, query, host, ctx, b"")
    post = lambda path, data: respond("POST", path, "", same, ctx, urlencode(data).encode())

    # 1. Edit references and remediation_term via ?editar=1 (REQ-LED-025)
    edit_html = req("/w/w055/f/1", "editar=1")[2].decode()
    form = form_with(edit_html, "/editar")
    saved = post("/w/w055/f/1/editar", {**form["fields"], "accion": "guardar",
                                        "referencias": "https://owasp.org/llm01\n<script>alert(1)</script>",
                                        "plazo": "short"})
    detail_html = req("/w/w055/f/1")[2].decode()
    ref_cell = re.search(r"<dt>Referencias externas</dt><dd>(.*?)</dd>", detail_html, re.S)[1]
    term_cell = re.search(r"<dt>Plazo de remediación</dt><dd>(.*?)</dd>", detail_html, re.S)[1]
    ok("REQ-LED-025", saved[0] == 303 and "https://owasp.org/llm01" in ref_cell and "&lt;script&gt;alert(1)&lt;/script&gt;" in ref_cell
       and "<a " not in ref_cell and term_cell == "Corto plazo" and not markup_problems(detail_html, script=True),
       "web edit saves references and remediation_term; detail shows them escaped as plain text with no external <a>")

    # Reject invalid term and blanking existing references (422, no write)
    before_bad = (ws / "findings.jsonl").read_bytes()
    form2 = form_with(req("/w/w055/f/1", "editar=1")[2].decode(), "/editar")
    bad_term = post("/w/w055/f/1/editar", {**form2["fields"], "accion": "guardar", "plazo": "urgent"})
    bad_blank = post("/w/w055/f/1/editar", {**form2["fields"], "accion": "guardar", "referencias": ""})
    ok("REQ-LED-025", bad_term[0] == 422 and bad_blank[0] == 422 and (ws / "findings.jsonl").read_bytes() == before_bad,
       "web edit rejects invalid remediation_term and clearing existing references with 422 and writes nothing")

    # 2. User-local template in web UI, Procedencia, 409 on change, selector wrap CSS (REQ-RPT-045, -054, -055, -057)
    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        page_local = req("/w/w055/reporte", "tipo=local-ai&idioma=en")[2].decode()
        local_sha = hashlib.sha256(local_file.read_bytes()).hexdigest()
        led_sha = read_ledger(root, "w055").digest
        dl_md = req("/w/w055/reporte.md", urlencode({"tipo": "local-ai", "idioma": "en", "ledger": led_sha, "borrador": "ninguno", "plantilla": local_sha}))
        dl_html = req("/w/w055/reporte.html", urlencode({"tipo": "local-ai", "idioma": "en", "ledger": led_sha, "borrador": "ninguno", "plantilla": local_sha}))
        ok("REQ-RPT-057", "Local AI" in page_local and f"<code>{local_sha}</code>" in page_local
           and dl_md[0] == 200 and dl_html[0] == 200
           and b"https://owasp.org/llm01" in dl_md[2] and b"Short term" in dl_md[2]
           and "&lt;script&gt;alert(1)&lt;/script&gt;" in dl_html[2].decode()
           and "<a " not in dl_html[2].decode() and not markup_problems(page_local, script=True),
           "user-local template appears in selector, exposes sha256, and downloads MD/HTML with escaped references and remediation_term")
        # Modify local template -> pinned download must return 409
        custom["textos"]["en"]["titulo"] = "Changed title"
        local_file.write_bytes(json.dumps(custom, ensure_ascii=False).encode("utf-8"))
        stale_dl = req("/w/w055/reporte.md", urlencode({"tipo": "local-ai", "idioma": "en", "ledger": led_sha, "borrador": "ninguno", "plantilla": local_sha}))
        ok("REQ-RPT-057", stale_dl[0] == 409, "a changed user-local template causes a 409 on pinned download")
    ok("REQ-RPT-054", ".cfg-field .segmented{flex-wrap:wrap}" in CSS,
       "selector wraps with multiple templates")


def selftest_spec056_web(ok, tmp: Path) -> None:
    """Spec 056 (web): editorial tables (`cuadro`) and custom `x_*` proses in draft_form, preview, downloads, CSS, 17-field limits and stale_message."""
    import copy, subprocess
    from unittest import mock

    # 1. CSS, PAGE_JS and built-in download_css zero-diff invariants (REQ-RPT-050, REQ-RPT-054, REQ-RPT-071)
    builtins, _ = load_templates()
    ok("REQ-RPT-054", ED_TABLE_CSS == ".doc table.ed{table-layout:fixed;width:100%}.doc .ed th,.doc .ed td{white-space:normal;overflow-wrap:anywhere}"
       and ED_TABLE_CSS in CSS and CSS.endswith(KB_CSS)
       and CSS.index(ED_TABLE_CSS) < CSS.index(KB_CSS),
       "ED_TABLE_CSS sits before KB_CSS and CSS.endswith(KB_CSS) holds")
    ok("REQ-RPT-050", all(not has_tables(builtins[t]) and ED_TABLE_CSS not in download_css(builtins[t])[0]
                          and download_css(builtins[t])[1] == DOWNLOAD_CSS_HASHES[builtins[t].datos["acento"]]
                          and ED_TABLE_CSS not in download_css(builtins[t], papel="carta")[0]
                          for t in BUILTIN),
       "download_css omits ED_TABLE_CSS on built-in templates (A4 and Carta), preserving precomputed CSS hashes and SPEC029_BASELINE")

    # 2. Local template in XDG with 6 x_* fields (3 cuadro + 3 prosa = 17 total fields in borrador)
    root = tmp / "web056"
    xdg = tmp / "xdg-web056"
    pl_dir = xdg / "gekko" / "plantillas"
    pl_dir.mkdir(parents=True)
    six_x = ["x_flags", "x_walkthrough", "x_creds", "x_activos", "x_notas", "x_" + "z" * 22]
    tpl = copy.deepcopy(builtins["tecnico"].datos)
    tpl["etiqueta"] = "Examen 056"
    tpl["borrador"] = [*DRAFT_KEYS, *six_x]
    tpl["secciones"] = [
        {"titulo": {"es": "Resumen ejecutivo", "en": "Executive summary"}, "prosa": "resumen"},
        {"titulo": {"es": "Flags capturadas", "en": "Captured flags"}, "cuadro": "x_flags"},
        {"titulo": {"es": "Credenciales", "en": "Credentials"}, "cuadro": "x_creds"},
        {"titulo": {"es": "Activos clave", "en": "Key assets"}, "cuadro": "x_activos"},
        {"titulo": {"es": "Recorrido técnico", "en": "Technical walkthrough"}, "prosa": "x_walkthrough"},
        {"titulo": {"es": "Notas extra", "en": "Extra notes"}, "prosa": "x_notas"},
        {"titulo": {"es": "Anexo largo", "en": "Long annex"}, "prosa": six_x[5]},
        tpl["secciones"][4],  # hallazgos
    ]
    tpl_file = pl_dir / "examen-056.json"
    tpl_file.write_bytes(json.dumps(tpl, ensure_ascii=False).encode("utf-8"))

    row = {"id": "F-1", "title": "Auth bypass", "severity": "critical", "status": "confirmed", "corroboration": "second run",
           "target": "10.10.10.56", "summary": "Bypass", "remediation": "Fix check",
           "evidence": {"command": "curl http://10.10.10.56", "artifact": "ev.txt", "quote": "ADMIN"}}
    ws = make_workspace(root, "w056", [row])
    (ws / "ev.txt").write_text("ADMIN\n", encoding="utf-8")
    ctx = Ctx(root, 4956, True)
    host = {"Host": "127.0.0.1:4956"}
    same = {**host, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}
    req = lambda path, query="": respond("GET", path, query, host, ctx, b"")
    post = lambda path, data, use=ctx: respond("POST", path, "", same, use, urlencode_seq(data).encode())

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        # UI form in es and en: placeholders, empty note, mover buttons, omitted from preview when blank
        page_es = req("/w/w056/reporte", "tipo=examen-056&idioma=es")[2].decode()
        page_en = req("/w/w056/reporte", "tipo=examen-056&idioma=en")[2].decode()
        form_es = form_with(page_es, "/reporte/borrador")
        ok("REQ-RPT-048", '<textarea form="borrador" name="x_flags" rows="6" aria-labelledby="sec-x_flags" placeholder="Columna 1 | Columna 2 | Columna 3"></textarea>' in page_es
           and '<textarea form="borrador" name="x_flags" rows="6" aria-labelledby="sec-x_flags" placeholder="Column 1 | Column 2 | Column 3"></textarea>' in page_en
           and '<textarea form="borrador" name="x_walkthrough" rows="6" aria-labelledby="sec-x_walkthrough" placeholder="Editar recorrido técnico…"></textarea>' in page_es
           and 'value="x_flags:arriba"' in page_es and 'value="x_flags:abajo"' in page_es
           and "Vacío: no sale en el reporte." in page_es and '<table class="ed">' not in page_es
           and not markup_problems(page_es, script=True) and not markup_problems(page_en, script=True),
           "draft_form renders cuadro and x_* prose with <details>, <textarea form=borrador>, localized table placeholder, empty notice and move controls")

        # 422 on extra column in row: names x_flags and real line number, keeps typed text, writes nothing
        bad_tbl = "\nFlag | Host\n\nuser.txt | 10.10.10.56 | columna_sobrante"
        refused_422 = post("/w/w056/reporte/borrador", {**form_es["fields"], "x_flags": bad_tbl, "accion": "guardar"})
        refused_body = refused_422[2].decode()
        ok("REQ-RPT-048", refused_422[0] == 422 and "x_flags" in refused_body and "línea 4" in refused_body
           and "columna_sobrante" in refused_body and not (ws / ".gekko-web" / "borradores" / "examen-056.json").exists()
           and not markup_problems(refused_body, script=True),
           "a table row with > ncols cells returns 422 naming key and real line number, preserves typed value and writes nothing")

        # Preview of header-only table (0 data rows) and move button without writing
        prev_0rows = post("/w/w056/reporte/borrador", {**form_es["fields"], "x_flags": "Flag | Host\n--- | ---", "mover": "x_flags:arriba"})
        prev_0body = prev_0rows[2].decode()
        ok("REQ-RPT-056", prev_0rows[0] == 200 and '<table class="ed"><thead><tr><th>Flag</th><th>Host</th></tr></thead></table>' in prev_0body
           and '<span class="num">01</span>Flags capturadas' in prev_0body
           and not (ws / ".gekko-web" / "borradores" / "examen-056.json").exists(),
           "preview renders header-only table without <tbody>, moves cuadro section to 01 and writes nothing")

        # Hostile XSS / bidi / U+2028 / GFM payloads in cuadro headers & cells and x_walkthrough: save + downloads + CLI parity
        hostile_tbl = (
            "Flag <script>alert(1)</script> | Host\u2028\u202e | Nota\n"
            "--- | --- | ---\n"
            "HTB{u\\|1} \"><img src=x onerror=alert(1)> |  | C:\\loot\\flag\x1b[31m\n"
            "solo_primera"
        )
        hostile_prose = "Walkthrough </pre><svg onload=alert(1)>\n```\ncode\n````"
        saved_h = post("/w/w056/reporte/borrador", {
            **form_es["fields"], "x_flags": hostile_tbl, "x_walkthrough": hostile_prose,
            "x_creds": "Usuario\tSecreto\nadmin\tp@ss | literal", "accion": "guardar",
        })
        ok("REQ-RPT-048", saved_h[0] == 303, "valid draft with hostile pipe/TAB editorial tables and x_walkthrough saves with 303")

        saved_page = req("/w/w056/reporte", "tipo=examen-056&idioma=es")[2].decode()
        led_sha = read_ledger(root, "w056").digest
        draft_sha = read_draft(ws, "examen-056", load_templates()[0])[1]
        tpl_sha = hashlib.sha256(tpl_file.read_bytes()).hexdigest()
        dl_q = urlencode({"tipo": "examen-056", "idioma": "es", "ledger": led_sha, "borrador": draft_sha, "plantilla": tpl_sha})
        dl_md = req("/w/w056/reporte.md", dl_q)
        dl_html = req("/w/w056/reporte.html", dl_q)
        dl_prn = req("/w/w056/reporte.imprimir", dl_q)
        cli_run = subprocess.run(
            [sys.executable, "-I", str(HERE / "findings.py"), "render", "--ledger", str(ws / "findings.jsonl"),
             "--tipo", "examen-056", "--borrador", str(ws / ".gekko-web" / "borradores" / "examen-056.json"),
             "--lang", "es", "--workspace", "w056"],
            capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg)},
        )
        html_str = dl_html[2].decode()
        style_body = re.search(r"<style>(.*?)</style>", html_str, re.S)[1]
        style_hash = base64.b64encode(hashlib.sha256(style_body.encode()).digest()).decode()
        ok("REQ-RPT-051", dl_md[0] == dl_html[0] == dl_prn[0] == 200
           and dl_md[2].decode() == cli_run.stdout and dl_html[2] == dl_prn[2]
           and '<table class="ed"><thead><tr><th>Flag &lt;script&gt;alert(1)&lt;/script&gt;</th><th>Host \ufffd</th><th>Nota</th></tr></thead>'
               '<tbody><tr><td>HTB{u|1} &quot;&gt;&lt;img src=x onerror=alert(1)&gt;</td><td></td><td>C:\\loot\\flag\ufffd[31m</td></tr>'
               '<tr><td>solo_primera</td><td></td><td></td></tr></tbody></table>' in html_str
           and '<td>p@ss | literal</td>' in html_str
           and not markup_problems(saved_page, script=True) and not markup_problems(html_str),
           "HTML/print/preview escape XSS, bidi, ESC and U+2028 in <table class=ed>, pad empty cells and match CLI Markdown byte for byte")
        ok("REQ-RPT-056", ED_TABLE_CSS in style_body
           and f"style-src &#x27;sha256-{style_hash}&#x27;" in html_str
           and dict(dl_prn[1]).get("Content-Security-Policy") == print_csp(style_hash),
           "download_css includes ED_TABLE_CSS for templates with cuadro and pins the exact style hash in <meta> and .imprimir HTTP CSP")

        # 3. stale_message() truncates values > 240 chars to 240 + '…' while keeping shorter values intact (REQ-RPT-048)
        form_before_stale = form_with(saved_page, "/reporte/borrador")
        long_val = "L" * 240 + "SOBRANTE-COLA"
        exact_240 = "E" * 240
        save_draft(ws, "examen-056", json.dumps({"resumen": long_val, "x_walkthrough": exact_240}).encode(), draft_sha, load_templates()[0])
        stale_resp = post("/w/w056/reporte/borrador", {**form_before_stale["fields"], "resumen": "INTENTO-VIEJO", "accion": "guardar"})
        stale_html = stale_resp[2].decode()
        aviso63 = (m := re.search(r"El borrador cambió.*?</p>", stale_html, re.S)) and m.group(0) or ""
        ok("REQ-RPT-048", stale_resp[0] == 409
           and ("resumen: " + "L" * 240 + "…") in aviso63 and "SOBRANTE-COLA" not in stale_html
           and ("walkthrough: " + exact_240 + " |") not in aviso63 and ("walkthrough: " + exact_240 + "…") not in aviso63
           and ("walkthrough: " + exact_240) in aviso63 and "x_walkthrough:" not in aviso63 and "INTENTO-VIEJO" in stale_html,  # spec 063a T10 (REQ-RPT-105): el aviso escribe la clave del campo propio sin la marca interna `x_`
           f"stale_message truncates saved strings >240 chars to 240 + '…' and leaves <=240-char strings intact, sin pronunciar la marca `x_`; aviso63={aviso63[:80]!r}… {aviso63[-120:]!r}")

        # 4. Boundary test for DRAFT_MAX_BODY & DRAFT_MAX_BYTES with all 17 fields at 4096 UTF-8 bytes (REQ-RPT-048)
        form_17 = form_with(req("/w/w056/reporte", "tipo=examen-056&idioma=es")[2].decode(), "/reporte/borrador")
        tbl_4095 = "C1" + "€" * 19 + " | C2\n" + ("€" * 20 + " | " + "€" * 20 + "\n") * 31  # < 100 rows, let's pad first header to exact 4095 UTF-8 bytes
        tbl_pad = "€" * ((DRAFT_FIELD_MAX - len(tbl_4095.encode("utf-8"))) // 3)
        full_tbl = tbl_pad + tbl_4095  # 4095 UTF-8 bytes (each € is 3 UTF-8 bytes -> 9 URL-encoded bytes)
        full_17 = {
            k: (full_tbl if k in ("x_flags", "x_creds", "x_activos") else "€" * 1365)
            for k in tpl["borrador"]
        }
        body_17 = urlencode_seq({**form_17["fields"], **full_17, "accion": "guardar"}).encode("utf-8")
        capped_ctx = dataclasses.replace(ctx, too_long=True)
        too_big_413 = respond("POST", "/w/w056/reporte/borrador", "", same, capped_ctx, body_17)
        saved_17 = respond("POST", "/w/w056/reporte/borrador", "", same, ctx, body_17)
        reread_17, err_17 = read_draft(ws, "examen-056", load_templates()[0])[:3:2]  # spec 063a (T6): read_draft ahora trae seis campos
        saved_bytes_17 = (ws / ".gekko-web" / "borradores" / "examen-056.json").read_bytes()
        cli_17 = subprocess.run(
            [sys.executable, "-I", str(HERE / "findings.py"), "render", "--ledger", str(ws / "findings.jsonl"),
             "--tipo", "examen-056", "--borrador", str(ws / ".gekko-web" / "borradores" / "examen-056.json"),
             "--lang", "es", "--workspace", "w056"],
            capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg)},
        )
        ok("REQ-RPT-048", 196608 < len(body_17) <= DRAFT_MAX_BODY == 241664
           and too_big_413[0] == 413 and str(DRAFT_MAX_BODY).encode() in too_big_413[2]
           and saved_17[0] == 303 and not err_17 and reread_17 == {**full_17, "idioma": "es", PIN_KEY: load_templates()[0]["examen-056"].sha256}
           and len(saved_bytes_17) <= DRAFT_MAX_BYTES and cli_17.returncode == 0
           and cli_17.stdout == render_report([row], "es", "examen-056", reread_17, "w056", load_templates()[0]),
           f"17 full 4096-byte fields ({len(body_17)} B URL-encoded <= {DRAFT_MAX_BODY}) save via POST, fit DRAFT_MAX_BYTES and match CLI; over cap returns 413")

        # 5. Fail-closed on an invalid saved draft on disk (planted invalid cuadro or prose turned into cuadro): notice on page and 409 on all 3 downloads (REQ-RPT-048, REQ-RPT-050)
        planted_bad = json.dumps({"resumen": "Resumen válido", "x_flags": "Flag | Host\nuser.txt | 10.10.10.56 | fila_con_celda_de_mas"}, ensure_ascii=False).encode("utf-8")
        draft_disk = ws / ".gekko-web" / "borradores" / "examen-056.json"
        draft_disk.write_bytes(planted_bad)
        bad_disk_sha = hashlib.sha256(planted_bad).hexdigest()
        bad_page = req("/w/w056/reporte", "tipo=examen-056&idioma=es")
        bad_page_html = bad_page[2].decode()
        bad_q = urlencode({"tipo": "examen-056", "idioma": "es", "ledger": led_sha, "borrador": bad_disk_sha, "plantilla": tpl_sha})
        bad_dls = [req(f"/w/w056/reporte.{ext}", bad_q) for ext in ("md", "html", "imprimir")]
        ok("REQ-RPT-048", bad_page[0] == 200 and "El borrador no es válido" in bad_page_html and "x_flags" in bad_page_html
           and "Exportación bloqueada · el borrador guardado no es válido" in bad_page_html,
           "a saved draft on disk with an invalid editorial table shows a validation notice and blocks export on the report page")
        ok("REQ-RPT-050", [r[0] for r in bad_dls] == [409, 409, 409]
           and all("Content-Disposition" not in dict(r[1]) for r in bad_dls),
           "all three downloads (.md, .html, .imprimir) fail closed with 409 when the saved draft on disk has an invalid editorial table")

        # Same fail-closed check when x_notas was saved as valid multi-pipe prose and the template later flips x_notas from `prosa` to `cuadro`
        prose_as_bad_tbl = json.dumps({"x_notas": "Encabezado libre\nlínea con | tres | columnas"}, ensure_ascii=False).encode("utf-8")
        draft_disk.write_bytes(prose_as_bad_tbl)
        tpl_flipped = copy.deepcopy(tpl)
        tpl_flipped["secciones"][5] = {"titulo": {"es": "Notas extra", "en": "Extra notes"}, "cuadro": "x_notas"}
        tpl_file.write_bytes(json.dumps(tpl_flipped, ensure_ascii=False).encode("utf-8"))
        flip_q = urlencode({"tipo": "examen-056", "idioma": "es", "ledger": led_sha,
                            "borrador": hashlib.sha256(prose_as_bad_tbl).hexdigest(),
                            "plantilla": hashlib.sha256(tpl_file.read_bytes()).hexdigest()})
        flip_page_html = req("/w/w056/reporte", "tipo=examen-056&idioma=es")[2].decode()
        flip_dls = [req(f"/w/w056/reporte.{ext}", flip_q)[0] for ext in ("md", "html", "imprimir")]
        ok("REQ-RPT-050", "El borrador no es válido" in flip_page_html and "x_notas" in flip_page_html and flip_dls == [409, 409, 409],
           "flipping an x_* key from prose to cuadro in the template fails closed (page notice + 409 on .md/.html/.imprimir) if saved text is not a valid table")
