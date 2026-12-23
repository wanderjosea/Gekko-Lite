"""Editing a finding and managing local comments."""
from __future__ import annotations

import dataclasses
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

from findings import comment_add, comment_edit, fingerprint
from findings_web import respond
from findings_web_pkg.chat import chat_ticket
from findings_web_pkg.chrome import CSS
from findings_web_pkg.core import Ctx, HERE, MAX_BODY, _CONTROL, read_ledger, ticket
from findings_web_pkg.findings_views import state_ticket

from .markup import form_with, forms_of, markup_problems, strip_page_js
from .support import HOSTILE, make_workspace, request, urlencode_seq


def selftest_edit_comments(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """The cases of spec 019a: operator comments, the edit mode and the CVSS calculator (REQ-RPT-035…042)."""
    from findings import comments_path, read_comments
    findings_module = sys.modules["findings"]
    root = tmp / "edit"
    ctx = Ctx(root, 4997, True)
    good = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    high_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    base = [{"id": "F-1", "title": "SQLi en login", "severity": "high", "status": "hypothesis", "target": "10.0.0.5", "summary": "old summary",
             "impact": "old impact", "cwe": "CWE-89", "cvss": 7.5, "corroboration": "second signal",
             "evidence": {"command": "curl -s http://10.0.0.5/login", "artifact": "loot/a.txt", "output": "OUT-CANARY"}},
            {"id": "F-2", "title": "second", "severity": "low", "status": "hypothesis"},
            {"id": "F-3", "title": "third", "severity": "medium", "status": "hypothesis", "cvss": 5.3, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}]
    ws_dir = make_workspace(root, "ws", base)
    other_dir = make_workspace(root, "other", [{"id": "F-1", "title": "OTHER", "severity": "low", "status": "hypothesis"}])
    ledger = ws_dir / "findings.jsonl"
    comments_file = comments_path(ledger)
    sha_of = lambda path: hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "absent"
    tree_of = lambda d: sorted(str(p.relative_to(d)) for p in d.rglob("*"))
    state_of = lambda d: (sha_of(d / "findings.jsonl"), sha_of(d / ".gekko-web" / "comentarios.jsonl"), tree_of(d))
    row_of = lambda n=1, name="ws": dict(read_ledger(root, name).rows)[n]
    run_cli = lambda *args: subprocess.run([sys.executable, str(HERE / "findings.py"), *args], capture_output=True, text=True)

    def reset(rows=None) -> None:
        shutil.rmtree(ws_dir / ".gekko-web", ignore_errors=True)
        ledger.write_text("".join(json.dumps(r) + "\n" for r in (rows or base)))

    def post(path, fields, use=None, site="same-origin"):
        return request(use or ctx, path, method="POST", body=urlencode(fields).encode(), extra={**({"Sec-Fetch-Site": site} if site else {} or {})})

    def edit_form(n=1, name="ws"):
        page = request(ctx, f"/w/{name}/f/{n}", "editar=1")[2]
        return page, form_with(page, "/editar")

    def save(changes: dict, n=1, accion="guardar", name="ws", **extra_fields):
        _, form = edit_form(n, name)
        return post(f"/w/{name}/f/{n}/editar", {**form["fields"], **changes, "accion": accion, **extra_fields})

    # ---- REQ-RPT-038: the edit mode is a read: one form, only the allowed fields
    before = state_of(ws_dir)
    page, form = edit_form()
    expected_names = {"resumen", "impacto", "remediacion", "cwe", "cve", "referencias", "plazo",
                      "av", "ac", "pr", "ui", "s", "c", "i", "a", "vector", "vector_mostrado",
                      "cvss_version", "v4_av", "v4_ac", "v4_at", "v4_pr", "v4_ui", "v4_vc",
                      "v4_vi", "v4_va", "v4_sc", "v4_si", "v4_sa",
                      "justificacion", "accion", "visto", "ficha",
                      "orig_resumen", "orig_impacto", "orig_remediacion", "orig_cwe", "orig_cve",
                      "orig_referencias", "orig_plazo", "orig_justificacion", "orig_vector"}
    forbidden = {"status", "corroboration", "blocker", "severity", "title", "target", "repro", "kb", "evidence", "id", "cvss", "estado"}
    normal_page = request(ctx, "/w/ws/f/1")[2]
    state_html = lambda body: re.search(r'<details id="estado".*?</details>', body, re.S).group(0)
    reader = forms_of(page)
    ok("REQ-RPT-038", state_of(ws_dir) == before and form is not None and set(form["names"]) == expected_names and not set(form["names"]) & forbidden
       and form["fields"]["resumen"] == "old summary" and form["fields"]["cwe"] == "CWE-89" and form["fields"]["impacto"] == "old impact"
       and "OUT-CANARY" in page and "curl -s http://10.0.0.5/login" in page and not reader.nested
       and [f["action"] for f in reader.forms].count("/w/ws/f/1/editar") == 1 and state_html(page) == state_html(normal_page)
       and 'name="accion" value="guardar"' in page and 'name="accion" value="calcular"' in page and "Cancelar" in page,
       "GET ?editar=1 writes nothing and serves one form with exactly the allowed fields at their current values, the evidence in view and the state form untouched")
    # fix UX equipo Fixes (opción d): editando, el slot de «Editar» pasa a «Cancelar» + «Guardar» (la acción principal queda en la misma coordenada extrema derecha,
    # el Guardar de arriba atado al formulario con form="edit-form" sin mover el <form>) y el pie .edit-bar queda estático y a la derecha, con el mismo orden
    edit_actions = re.search(r'<div class="detail-actions">(.*?)</div>', page, re.S)[1]
    view_actions = re.search(r'<div class="detail-actions">(.*?)</div>', normal_page, re.S)[1]
    bar_css = CSS.split(".edit-bar{", 1)[1].split("}", 1)[0]
    ok("REQ-RPT-038", '<button type="submit" name="accion" value="guardar" form="edit-form">Guardar</button>' in edit_actions
       and edit_actions.endswith('<a class="button button-secondary" href="/w/ws/f/1" data-pestana>Cancelar</a><button type="submit" name="accion" value="guardar" form="edit-form">Guardar</button>')
       and '?editar=1' not in edit_actions and page.count('id="edit-form"') == 1
       and '<form class="edit-form" id="edit-form" method="post" action="/w/ws/f/1/editar" data-pestana data-guard' in page
       and '<div class="edit-bar"><a class="button button-secondary" href="/w/ws/f/1" data-pestana>Cancelar</a><button type="submit" name="accion" value="guardar">Guardar</button></div>' in page
       and "position:sticky" not in bar_css and "bottom:0" not in bar_css and "justify-content:flex-end" in bar_css
       and ".edit-form{min-width:0}" in CSS  # raíz del desborde móvil: el <form> es ítem grid de .detail-main y su min-content (nav + campos) lo ancha a ~483 px
       and 'href="?editar=1" data-pestana>Editar</a>' in view_actions and 'form="edit-form"' not in view_actions and 'class="edit-bar"' not in normal_page,
       "fix UX (opción d): the primary action keeps the far-right coordinate in and out of edit mode — the top slot shows Cancelar + Guardar (the top Guardar is bound to #edit-form with the HTML5 form attribute, the form itself does not move) and the footer bar is static and right-aligned with the same order; the reading mode still shows «Editar», no Guardar above, and the form keeps its data-guard")
    saved_top = save({"resumen": "guardado desde arriba"})
    ok("REQ-RPT-038", saved_top[0] == 303 and row_of()["summary"] == "guardado desde arriba", "a save posted to /editar with the form's fields writes the ledger once (the cableado of the buttons is what the textual assertions above pin)")
    f0, f1 = page.index('<form class="edit-form" id="edit-form"'), page.index('</form>', page.index('<form class="edit-form" id="edit-form"'))
    owned = sorted(m.start() for m in re.finditer(r'<button[^>]*type="submit"[^>]*name="accion"[^>]*value="([a-z]+)"[^>]*>', page)
                   if f0 <= m.start() < f1 or 'form="edit-form"' in m.group(0))
    accions = [re.search(r'value="([a-z]+)"', page[i:page.index('>', i) + 1])[1] for i in owned]
    ok("REQ-RPT-038", accions[:3] == ["guardar", "calcular", "guardar"] and 'form="edit-form"' in page[owned[0]:page.index('>', owned[0]) + 1],
       "the form's default button —what Enter on a one-line field (Vector CVSS, CWE, CVE) submits— is the top «guardar» of .detail-actions: it is the first submit whose owner is the edit-form, before «calcular» and before the footer's «guardar» (an order swap breaks this case; the operator accepted «Enter guarda»)")
    ok("REQ-RPT-054", page.index('class="state-strip"') < page.index('id="edit-form"')
       and 'class="evi-split"' in normal_page and 'class="evi-split"' in page
       and '<dl class="classification">' in normal_page and 'class="reg-dl-grid"' in normal_page
       and len(re.findall(r'<div><dt>', normal_page.split('<dl class="classification">', 1)[1].split("</dl>", 1)[0])) == 4
       and ".detail-card{container:ficha/inline-size" in CSS and "@container ficha (max-width:820px)" in CSS
       and "@container ficha (max-width:720px)" in CSS and "@container ficha (max-width:560px)" in CSS
       and "#evidencia .captura:has(details[open]){grid-column:1/-1}" in CSS
       and ".detail-side" not in CSS and ".top:has(.top-meta){height:auto;min-height:54px;padding-block:6px}" in CSS
       and ".top:has(.top-t){height:auto" not in CSS.split("@media(max-width:1099px){", 1)[0],
       "spec 074 T2/T3: .state-strip precedes #edit-form as sibling, #evidencia uses .evi-split, #registro uses 4-cell dl.classification + .reg-dl-grid, .detail-card names container ficha, .detail-side CSS is gone, and auto .top height is scoped to .top-meta")
    reset()
    every_page = [request(ctx, p, q)[2] for p, q in (("/w/ws/f/1", ""), ("/w/ws/f/1", "editar=1"), ("/w/ws/f/3", "editar=1"), ("/w/ws/f/2", "comentario=C-" + "0" * 16))]
    ok("REQ-RPT-038", not any(forms_of(p).nested for p in every_page), "no page nests a <form> inside another")
    ledger.write_text(ledger.read_text() + "not json\n")
    blocked = request(ctx, "/w/ws/f/1", "editar=1")[2]
    ok("REQ-RPT-038", form_with(blocked, "/editar") is None and "líneas inválidas" in blocked, "a row that is not editable gets no edit form and the page says why")
    reset()

    # ---- REQ-RPT-039: saving goes through set_fields with the rule of `set`; the web and the CLI agree on copies
    cli_flag = {"resumen": "--summary", "impacto": "--impact", "remediacion": "--remediation", "cwe": "--cwe", "cve": "--cve",
                "vector": "--cvss-vector", "justificacion": "--cvss-justification"}
    cases = [("cwe", "CWE-79"), ("cwe", "cwe-79"), ("cwe", " CWE-79"), ("cve", "CVE-2024-12345"), ("cve", "CVE-24-1"), ("resumen", "texto nuevo"),
             ("resumen", "   "), ("resumen", "​"), ("resumen", "x" * 60000), ("impacto", "otro impacto"), ("remediacion", "parchear"),
             ("vector", high_vector), ("vector", good.replace("3.1", "3.0")), ("vector", good)]
    disagreements = []
    for field, value in cases:
        reset()
        copy = tmp / "edit-copy.jsonl"
        shutil.copyfile(ledger, copy)
        sha_before = sha_of(ledger)
        answer = save({field: value})
        cli_result = run_cli("set", "--ledger", str(copy), "--id", "F-1", cli_flag[field], value)
        strip = lambda r: {k: v for k, v in r.items() if k != "updated"}
        if answer[0] == 303:
            agree = cli_result.returncode == 0 and [strip(r) for _, r in read_ledger(root, "ws").rows] == [strip(json.loads(l)) for l in copy.read_text().splitlines()]
        else:
            kept = form_with(answer[2], "/editar")["fields"][field]
            agree = (answer[0] == 422 and cli_result.returncode != 0 and sha_of(ledger) == sha_before and "no se guardó nada" in answer[2].lower()
                     and kept == _CONTROL.sub("�", value))
        if not agree:
            disagreements.append((field, value[:20], answer[0], cli_result.returncode))
    ok("REQ-RPT-039", not disagreements, f"for CWE/CVE, blank, invisible, huge and vector values the web and `findings.py set` on copies accept and reject the same, "
       f"writing equal rows or nothing, and a rejection keeps the operator's text (disagreements: {disagreements})")
    reset()
    before_rows = dict(read_ledger(root, "ws").rows)
    answer = save({"cwe": "CWE-79", "impacto": "nuevo impacto"}, status="confirmed", severity="critical", title="PWNED", cvss="1.0", id="F-9", estado="refuted", target="x")
    saved = row_of()
    unchanged_keys = lambda r: {k: v for k, v in r.items() if k not in ("cwe", "impact", "updated")}
    ok("REQ-RPT-039", answer[0] == 303 and re.fullmatch(r"/w/ws/f/1\?editado=[0-9a-f]{64}", answer[1]["location"]) is not None
       and unchanged_keys(saved) == unchanged_keys(before_rows[1]) and saved["cwe"] == "CWE-79" and saved["impact"] == "nuevo impacto" and "updated" in saved
       and row_of(2) == before_rows[2] and row_of(3) == before_rows[3],
       "saving writes only the changed fields and `updated`; status, severity, title, cvss, id and any extra field of the request never reach the ledger")
    location = answer[1]["location"]
    notice_page = request(ctx, location.partition("?")[0], location.partition("?")[2])
    after_notice = state_of(ws_dir)
    request(ctx, location.partition("?")[0], location.partition("?")[2])
    ok("REQ-RPT-039", "Edición guardada" in notice_page[2] and state_of(ws_dir) == after_notice
       and "Edición guardada" not in request(ctx, "/w/ws/f/1", "editado=" + "0" * 64)[2],
       "the saved notice shows only for the current fingerprint and reloading its URL writes nothing")
    ok("REQ-RPT-039", re.search(r'<p class="notice flash" role="status">Edición guardada · \d{1,2} [a-z]{3,4}\.? \d{4} \d\d:\d\d(?: UTC)?</p>', notice_page[2]) is not None
       and "@keyframes flash" in CSS and "@media(prefers-reduced-motion:reduce){.flash{animation-timing-function:steps(1,end)}}" in CSS
       and "style=" not in notice_page[2] and "<script" not in strip_page_js(notice_page[2]),
       "UI-r3: the saved notice carries the CSS-only flash class (fade then collapse after ~4 s, no animation under reduced motion), a short date with the time, no style attribute or script")
    quiet_before = state_of(ws_dir)
    unchanged, omitted = save({}), save({"remediacion": ""})
    ok("REQ-RPT-039", unchanged[0] == 303 and "editado" not in unchanged[1]["location"] and omitted[0] == 303 and state_of(ws_dir) == quiet_before
       and "remediation" not in row_of(), "saving without changes, or an empty value for a field the row never had, writes nothing (never an empty string)")
    emptied = save({"resumen": ""})
    ok("REQ-RPT-039", emptied[0] == 422 and "Resumen" in emptied[2] and "no borra" in emptied[2] and state_of(ws_dir) == quiet_before and row_of()["summary"] == "old summary",
       "emptying a field that has a value is refused naming it: the edit form never deletes a key")
    big = dataclasses.replace(ctx, too_long=True)
    ok("REQ-RPT-039", post("/w/ws/f/1/editar", {"accion": "guardar"}, use=big)[0] == 413 and str(MAX_BODY) in post("/w/ws/f/1/editar", {}, use=big)[2]
       and request(ctx, "/w/ws/f/1/editar", method="POST", body=b"\xff", extra={"Sec-Fetch-Site": "same-origin"})[0] == 400
       and post("/w/ws/f/1/editar", {"accion": "guardar"})[0] == 400 and post("/w/ws/f/1/editar", {"accion": "borrar", "visto": "x", "ficha": "x"})[0] == 400
       and state_of(ws_dir) == quiet_before, "an oversized edit is 413, a broken or incomplete one 400, none of them writing")
    seen_ticket = lambda kind, *parts: ticket(ctx, kind, *parts)
    page, form = edit_form()
    seen = form["fields"]["visto"]
    crossed = [(state_ticket(ctx, "ws", 1, seen)), chat_ticket(ctx, "ws", 1, seen, "preguntar"), seen_ticket("comentario-nuevo", "ws", "1", "F-1", "0" * 16),
               seen_ticket("editar", "other", "1", seen), seen_ticket("editar", "ws", "2", seen), "", "x"]
    crossed_answers = [post("/w/ws/f/1/editar", {**form["fields"], "ficha": t, "impacto": "forjado", "accion": "guardar"})[0] for t in crossed]
    ok("REQ-RPT-039", crossed_answers == [403] * len(crossed) and state_of(ws_dir) == quiet_before
       and post("/w/ws/f/1/estado", {"estado": "triaged", "corroboracion": "", "bloqueo": "", "visto": seen, "ficha": form["fields"]["ficha"]})[0] == 403
       and post("/w/ws/f/1/chat/vaciar", {"visto": seen, "ficha": form["fields"]["ficha"]})[0] == 403,
       "a ticket of the state action, the chat, a comment, another workspace or another line does not open the edit, and the edit ticket opens neither state nor chat: 403 both ways")
    ok("REQ-RPT-039", request(ctx, "/w/ws/f/1/editar")[0] == 404 and all(request(ctx, "/w/ws/f/1/editar", method=m)[0] == 405 for m in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"))
       and all(post("/w/ws/f/1/editar", form["fields"], site=s)[0] == 403 for s in ("cross-site", "same-site", "none"))
       and post("/w/ghost/f/1/editar", {**form["fields"], "accion": "guardar"})[0] == 404 and post("/w/ws/f/99/editar", {**form["fields"], "accion": "guardar"})[0] == 404
       and state_of(ws_dir) == quiet_before and not (root / "engagements" / "ghost").exists(),
       "GET to the edit route is 404, other methods 405, a foreign Sec-Fetch-Site 403, an unknown workspace or line 404, and nothing is written or created")
    reset()

    # ---- REQ-RPT-040: a row that changed since it was shown
    page, form = edit_form()
    other_writer = run_cli("set", "--ledger", str(ledger), "--id", "F-1", "--impact", "otro escritor")
    stale_before = state_of(ws_dir)
    stale_answer = post("/w/ws/f/1/editar", {**form["fields"], "impacto": "mi texto de operador", "accion": "guardar"})
    stale_form = form_with(stale_answer[2], "/editar")
    ok("REQ-RPT-040", other_writer.returncode == 0 and stale_answer[0] == 409 and state_of(ws_dir) == stale_before and stale_form["fields"]["impacto"] == "mi texto de operador"
       and "Ahora en el ledger" in stale_answer[2] and "otro escritor" in stale_answer[2] and "no se guardó nada" in stale_answer[2].lower()
       and stale_form["fields"]["visto"] == fingerprint(row_of()),
       "a save over a row that another writer changed is 409: nothing is written and the page keeps the operator's text beside the current value")
    reset()
    page, form = edit_form()
    first = post("/w/ws/f/1/editar", {**form["fields"], "impacto": "primero", "accion": "guardar"})
    second = post("/w/ws/f/1/editar", {**form["fields"], "impacto": "primero", "accion": "guardar"})
    ok("REQ-RPT-040", first[0] == 303 and second[0] == 409 and row_of()["impact"] == "primero", "the same form submitted twice writes once")
    reset()

    # ---- T27 review: an untouched field is never rewritten, a 409 retry reverts nothing, a bad stored vector does not block the row
    reset([{**base[0], "impact": "\x1b[31mroja\x1b[0m\r\nsegunda\u200b línea"}, base[1], base[2]])
    raw_impact = row_of()["impact"]
    ansi_edit = save({"cwe": "CWE-79"})
    ok("REQ-RPT-039", ansi_edit[0] == 303 and row_of()["cwe"] == "CWE-79" and row_of()["impact"] == raw_impact and b"ufffd" not in ledger.read_bytes()
       and "\ufffd" not in ledger.read_text(), "editing one field leaves an untouched impact with ANSI, CR/LF and invisible characters byte for byte as it was in the ledger")
    reset()
    reset([{**base[0], "impact": "antes \udc80 despues", "cve": "CVE-2024-1234\n"}, base[1], base[2]])
    raw_row = row_of()
    _, form = edit_form()
    browser_fields = {k: (v.replace("\r", "").replace("\n", "") if k in ("cwe", "cve") else v) for k, v in form["fields"].items()}  # a text input drops CR/LF
    lone = post("/w/ws/f/1/editar", {**browser_fields, "cwe": "CWE-79", "accion": "guardar"})
    ok("REQ-RPT-039", raw_row["impact"] == "antes \udc80 despues" and lone[0] == 303 and row_of()["cwe"] == "CWE-79"
       and row_of()["impact"] == raw_row["impact"] and row_of()["cve"] == raw_row["cve"],
       "editing one field leaves an untouched impact with a lone surrogate and a cve with a trailing newline as they were in the ledger")
    reset()
    page, form = edit_form()
    run_cli("set", "--ledger", str(ledger), "--id", "F-1", "--impact", "otro escritor")
    conflict = post("/w/ws/f/1/editar", {**form["fields"], "cwe": "CWE-79", "accion": "guardar"})
    retry_form = form_with(conflict[2], "/editar")
    retried = post("/w/ws/f/1/editar", {**retry_form["fields"], "accion": "guardar"}) if retry_form else (0, {}, "")
    ok("REQ-RPT-040", conflict[0] == 409 and retried[0] == 303 and row_of()["cwe"] == "CWE-79" and row_of()["impact"] == "otro escritor",
       "after a 409 the retry applies only what the operator changed: another writer's change to a field they did not touch survives")
    reset()
    page, form = edit_form(3)
    other_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
    run_cli("set", "--ledger", str(ledger), "--id", "F-3", "--cvss-vector", other_vector)
    conflict = post("/w/ws/f/3/editar", {**form["fields"], "cwe": "CWE-79", "accion": "guardar"})
    retry_form = form_with(conflict[2], "/editar")
    now_vector = re.search(r"Ahora en el ledger: <code>([^<]*)</code>", conflict[2].split("Vector", 1)[-1]) if conflict[0] == 409 else None
    retried = post("/w/ws/f/3/editar", {**retry_form["fields"], "accion": "guardar"}) if retry_form else (0, {}, "")
    ok("REQ-RPT-040", conflict[0] == 409 and now_vector is not None and now_vector.group(1) == other_vector and retried[0] == 303
       and row_of(3)["cvss_vector"] == other_vector and row_of(3)["cwe"] == "CWE-79",
       "the 409 page shows the vector now in the ledger beside the operator's, and the retry keeps the other writer's vector")
    reset([base[0], base[1], {**base[2], "cvss_vector": "garbage"}])
    bad_stored = save({"cwe": "CWE-79"}, n=3)
    ok("REQ-RPT-041", bad_stored[0] == 303 and row_of(3)["cwe"] == "CWE-79" and row_of(3)["cvss_vector"] == "garbage",
       "an invalid vector already stored does not block editing another field, and it is not rewritten")
    typed_bad = save({"vector": "garbage2"}, n=3)
    ok("REQ-RPT-041", typed_bad[0] == 422 and row_of(3)["cvss_vector"] == "garbage", "a vector the operator types is still validated")
    reset()
    (ws_dir / ".gekko-web").mkdir(exist_ok=True)
    comments_file.write_bytes(b"\n" * 2**20)
    started = time.monotonic()
    flooded = request(ctx, "/w/ws/f/1")
    flooded_time = time.monotonic() - started
    ok("REQ-RPT-035", flooded[0] == 200 and len(flooded[2]) < 200_000 and flooded_time < 10 and str(2**20) in flooded[2] and "línea 1" in flooded[2],
       f"a comments file of a million bad lines gives a detail page under 200 KB that names the first lines and the total ({len(flooded[2])} bytes, {flooded_time:.1f} s)")
    reset()
    reset([{"id": "F-\udc80", "title": "x", "severity": "low", "status": "hypothesis"}])
    surrogate_page = request(ctx, "/w/ws/f/1")
    surrogate_form = form_with(surrogate_page[2], "/comentario") if surrogate_page[0] == 200 else None
    surrogate_post = post("/w/ws/f/1/comentario", {**surrogate_form["fields"], "texto": "hola", "accion": "agregar"}) if surrogate_form else (0, {}, "")
    ok("REQ-RPT-036", surrogate_page[0] == 200 and surrogate_post[0] in (409, 422) and not comments_file.exists(),
       f"a finding id that is not UTF-8 gives no 500 and no comment is written (page {surrogate_page[0]}, post {surrogate_post[0]})")
    reset()

    # ---- REQ-RPT-041: the calculator runs on the server; saving derives the score and never touches the severity
    page, form = edit_form()
    radios = {"av": "N", "ac": "L", "pr": "N", "ui": "N", "s": "U", "c": "H", "i": "H", "a": "H"}
    calc_before = state_of(ws_dir)
    calc = post("/w/ws/f/1/editar", {**form["fields"], **radios, "resumen": "mi borrador sin guardar", "accion": "calcular"})
    calc_form = form_with(calc[2], "/editar")
    ok("REQ-RPT-041", calc[0] == 200 and state_of(ws_dir) == calc_before and "9.8" in calc[2] and "Crítica" in calc[2]
       and calc_form["fields"]["resumen"] == "mi borrador sin guardar" and calc_form["fields"]["vector"] == good and calc_form["fields"]["vector_mostrado"] == good
       and all(calc_form["fields"][k] == v for k, v in radios.items()),
       "Calcular answers 200 with the server's score and band, the operator's texts, the canonical vector and the radios drawn from it, writing nothing")
    local_vector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    typed = post("/w/ws/f/1/editar", {**form["fields"], "vector": local_vector, "accion": "calcular"})
    both = post("/w/ws/f/1/editar", {**form["fields"], **radios, "vector": local_vector, "accion": "calcular"})
    partial = post("/w/ws/f/1/editar", {**form["fields"], "av": "N", "ac": "L", "accion": "calcular"})
    bad_vector = post("/w/ws/f/1/editar", {**form["fields"], "vector": good.replace("3.1", "3.0"), "accion": "calcular"})
    ok("REQ-RPT-041", typed[0] == 200 and "7.8" in typed[2] and both[0] == 422 and "a la vez" in both[2] and partial[0] == 422 and "faltan métricas" in partial[2].lower()
       and "PR" in partial[2] and bad_vector[0] == 422 and "cvss_vector" in bad_vector[2] and state_of(ws_dir) == calc_before,
       "a typed vector wins over untouched radios; changing both is refused, so are missing metrics and a v3.0 vector; none writes")
    no_justification = post("/w/ws/f/1/editar", {**form["fields"], **radios, "accion": "guardar"})
    ok("REQ-RPT-041", no_justification[0] == 422 and "justific" in no_justification[2] and state_of(ws_dir) == calc_before,
       "a band that differs from the severity and has no justification is refused, writing nothing")
    justified = post("/w/ws/f/1/editar", {**form["fields"], **radios, "justificacion": "se explota sin sesión", "cvss": "1.0", "accion": "guardar"})
    saved = row_of()
    ok("REQ-RPT-041", justified[0] == 303 and saved["cvss_vector"] == good and saved["cvss"] == 9.8 and saved["cvss_justification"] == "se explota sin sesión"
       and saved["severity"] == "high", "with a justification the vector is saved with the score the server computed (a sent number is ignored); the severity never changes")
    detail_vector = request(ctx, "/w/ws/f/1")[2]
    ok("REQ-RPT-041", good in detail_vector and "se explota sin sesión" in detail_vector and "sin vector" not in detail_vector and "no coincide" not in detail_vector,
       "the detail shows the saved vector and its justification")
    reset([{**base[0]}, base[1], base[2], {**base[0], "id": "F-4", "cvss_vector": good, "cvss": 3.0}])
    ok("REQ-RPT-041", "sin vector" in request(ctx, "/w/ws/f/1")[2] and "sin vector" not in request(ctx, "/w/ws/f/2")[2] and "no coincide" not in request(ctx, "/w/ws/f/3")[2]
       and "sin vector" not in request(ctx, "/w/ws/f/3")[2] and "no coincide con el vector" in request(ctx, "/w/ws/f/4")[2],
       "the detail flags a score that has no vector and a score that does not match its vector, and nothing else")
    reset()
    same_band = save({"vector": high_vector})
    ok("REQ-RPT-041", same_band[0] == 303 and row_of()["cvss"] == 8.8 and "cvss_justification" not in row_of(), "a vector whose band is the row's severity needs no justification")
    reset()

    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    choices4 = {"v4_" + p.split(":")[0].lower(): p.split(":")[1] for p in v4.split("/")[1:]}
    pending = {"resumen": "Texto pendiente", "cve": "CVE-2099-12345", "referencias": "CVE-2099-12346"}
    before4 = state_of(ws_dir)
    typed4 = save({**pending, "vector": v4}, accion="calcular")
    calc4 = save({**pending, "cvss_version": "4.0", **choices4}, accion="calcular")
    calculated4 = form_with(calc4[2], "/editar")["fields"]
    ok("REQ-RPT-041", calc4[0] == typed4[0] == 200 and state_of(ws_dir) == before4
       and "9.3" in typed4[2] and "9.3" in calc4[2] and form_with(typed4[2], "/editar")["fields"] == calculated4
       and {**choices4, **pending, "cvss_version": "4.0", "vector": v4, "vector_mostrado": v4}.items() <= calculated4.items()
       and not (radios.keys() & calculated4.keys()), "a pasted or selected 4.0 vector gives the same form and score, preserving all pending text without writing")
    partial4 = save({**pending, "cvss_version": "4.0", "v4_at": "P"}, n=3)
    both4 = save({"vector": v4, "cvss_version": "4.0", **choices4}, n=3)
    hidden4 = save({**pending, "vector": v4, "cvss_version": "4.0", "av": "N"})
    recovered = post("/w/ws/f/1/editar", {**form_with(hidden4[2], "/editar")["fields"], "accion": "restaurar_metricas"})
    ok("REQ-RPT-041", hidden4[0] == 422 and 'value="restaurar_metricas"' in hidden4[2] and recovered[0] == 200
       and form_with(recovered[2], "/editar")["fields"] == calculated4 and state_of(ws_dir) == before4,
       "discarding a hidden metric after a conflicting paste restores the vector and draft without saving")
    mismatch4 = post("/w/ws/f/1/editar", {**calculated4, "accion": "guardar"})
    ok("REQ-RPT-041", partial4[0] == both4[0] == mismatch4[0] == 422 and state_of(ws_dir) == before4
       and "Faltan métricas" in partial4[2] and form_with(partial4[2], "/editar")["fields"]["v4_at"] == "P"
       and "a la vez" in both4[2] and "justific" in mismatch4[2],
       "switching versions cannot reuse 3.1 choices, accept mixed edits or change the severity without justification")
    saved4 = post("/w/ws/f/1/editar", {**calculated4, "accion": "guardar", "justificacion": "Contexto local"})
    view4 = request(ctx, "/w/ws/f/1")
    page4, edit4 = edit_form()
    ok("REQ-RPT-041", saved4[0] == 303 and row_of()["cvss"] == 9.3 and row_of()["severity"] == "high"
       and row_of()["references"] == ["CVE-2099-12346"] and choices4.items() <= edit4["fields"].items()
       and edit4["fields"]["cvss_version"] == "4.0" and "CVSS 4.0" in view4[2] and "Contexto local" in view4[2],
       "4.0 round-trips through the editor with a single CVE, separate references and the original severity")
    url4 = "https://www.cve.org/CVERecord?id=CVE-2099-12345"
    ok("REQ-RPT-007", view4[1].get("x-dns-prefetch-control") == "off"
       and re.findall(r'<a href="(https?://[^"]+)"', view4[2]) == [url4] and 'rel="noopener noreferrer"' in view4[2]
       and url4 not in page4 and "CVE-2099-12346" in view4[2], "the valid primary CVE alone can open its fixed official record from the read view")
    old4 = ledger.read_bytes()
    invalid4 = save({"cve": "CVE-2099-12345, CVE-2099-12346", "resumen": "Conservar el texto"})
    ok("REQ-RPT-039", invalid4[0] == 422 and form_with(invalid4[2], "/editar")["fields"]["resumen"] == "Conservar el texto"
       and ledger.read_bytes() == old4, "multiple primary CVEs are refused atomically and the other edits survive")
    reset([{**base[0], "cve": 'CVE-2099-12345" onmouseover="x', "cvss": 0.0}, base[1]])
    zero = request(ctx, "/w/ws/f/1")[2]
    missing = request(ctx, "/w/ws/f/2")[2]
    ok("REQ-RPT-112", "www.cve.org/" not in zero and "&quot; onmouseover=&quot;x" in zero
       and "0.0" in zero and "Ninguna" in zero and "Sin calcular" not in zero and "Sin calcular" in missing
       and "CVSS 3.1" not in zero and "CVSS 4.0" not in zero, "the read view separates zero, absent scores, unversioned scores and invalid CVE text")
    reset()

    # ---- REQ-RPT-039 (hostile content): every editable field takes it as typed and every page shows it escaped
    invisibles = "invisibles \u202e\u200b\u2066\ufeff dentro"
    stored_keys = {"resumen": "summary", "impacto": "impact", "remediacion": "remediation", "justificacion": "cvss_justification"}
    problems = []
    for value in [*HOSTILE, invisibles]:
        for form_key, key in stored_keys.items():
            reset()
            answer = save({form_key: value})
            pages = [request(ctx, "/w/ws/f/1")[2], request(ctx, "/w/ws/f/1", "editar=1")[2]]
            if not (answer[0] == 303 and row_of()[key] == value and all(not markup_problems(page, script=True) and not any(c in page for c in "\u202e\u200b\u2066\ufeff") for page in pages)
                    and ("invisibles" in value or "\x1b" in value or html.escape(value) in pages[0])):
                problems.append((form_key, value[:20], answer[0]))
        for form_key in ("cwe", "cve", "vector"):
            reset()
            before_hostile = state_of(ws_dir)
            answer = save({form_key: value})
            if not (answer[0] == 422 and state_of(ws_dir) == before_hostile and not markup_problems(answer[2], script=True) and not any(c in answer[2] for c in "\u202e\u200b\u2066\ufeff")):
                problems.append((form_key, value[:20], answer[0]))
    ok("REQ-RPT-039", not problems, f"hostile and invisible text is stored as typed in every text field, refused in cwe, cve and vector, and no page, 422 included, carries markup or a bidi character ({problems})")
    reset()

    # ---- REQ-RPT-035: comments in the detail, hostile content included
    def comment_forms(page: str) -> dict:
        return {(f["fields"].get("accion"), f["fields"].get("comentario", "")): f for f in forms_of(page).forms if (f["action"] or "").endswith("/comentario")}

    comments_section = lambda page: re.search(r'<section id="comentarios".*?</section>', page, re.S).group(0)
    reset()
    first_id = comment_add(ledger, "F-1", "primero", "web")
    second_id = comment_add(ledger, "F-1", "segundo\ncon salto", "web")
    comment_edit(ledger, first_id, "primero editado", "cli")
    page = request(ctx, "/w/ws/f/1")[2]
    section = comments_section(page)
    forms = comment_forms(page)
    ok("REQ-RPT-035", 'href="#comentarios"' in page and section.index(first_id) < section.index(second_id) and "primero editado" in section and "con salto" in section
       and section.count("editado ·") == 1 and re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", section) and ">cli<" in section and ">web<" in section
       and set(forms) == {("borrar", first_id), ("borrar", second_id), ("agregar", "")} and f'href="?comentario={first_id}#comentarios"' in section
       and "Agregar comentario" in section and "hasta la retención" in section and ".gekko-web/comentarios.jsonl" in section and not markup_problems(page, script=True),
       "the detail lists the comments oldest first with time, «editado · hora», channel, Editar and Borrar, a form to add, and the tombstone note")
    edit_view = request(ctx, "/w/ws/f/1", f"comentario={first_id}")[2]
    edit_forms = comment_forms(edit_view)
    ok("REQ-RPT-035", edit_forms[("editar", first_id)]["fields"]["texto"] == "primero editado" and not forms_of(edit_view).nested
       and edit_forms[("editar", first_id)]["fields"]["visto"] == read_comments(ledger)[0]["F-1"][0]["last"],
       "?comentario=<id> opens that comment's textarea with its text and the event it was seen at")
    ledger.write_text(ledger.read_text() + "not json\n")
    locked = request(ctx, "/w/ws/f/1")[2]
    ok("REQ-RPT-035", "primero editado" in comments_section(locked) and comment_forms(locked) == {} and "líneas inválidas" in comments_section(locked),
       "a row that is not editable still shows its comments, without actions, and says why")
    reset([{"title": "sin id", "severity": "low", "status": "hypothesis"}])
    comment_ledger_rows = request(ctx, "/w/ws/f/1")[2]
    ok("REQ-RPT-035", comment_forms(comment_ledger_rows) == {} and "id válido" in comments_section(comment_ledger_rows), "a row without a usable id offers no comments and says why")
    reset()
    (ws_dir / ".gekko-web").mkdir()
    comments_file.write_bytes(b"{broken\n")
    broken = request(ctx, "/w/ws/f/1")
    comments_file.unlink()
    comments_file.symlink_to(other_dir / "findings.jsonl")
    linked_file = request(ctx, "/w/ws/f/1")
    ok("REQ-RPT-035", broken[0] == 200 and "línea 1" in comments_section(broken[2]) and comment_forms(broken[2]) == {}
       and linked_file[0] == 200 and "no se pudieron leer los comentarios" in comments_section(linked_file[2]).lower() and comment_forms(linked_file[2]) == {},
       "a broken comments file names its line and offers no action; an unreadable one (a link) says so, both with a 200")
    reset()
    hostile_texts = [*HOSTILE, "invisibles \u202e\u200b\u2066\ufeff dentro", "línea 1\r\nlínea 2"]
    stored, shown = [], []
    for text in hostile_texts:
        reset()
        add_form = comment_forms(request(ctx, "/w/ws/f/1")[2])[("agregar", "")]
        answer = post("/w/ws/f/1/comentario", {**add_form["fields"], "texto": text})
        events = [json.loads(l) for l in comments_file.read_text().splitlines()]
        cid = events[0]["comment"]
        stored.append(answer[0] == 303 and [e["text"] for e in events] == [text.replace("\r\n", "\n")])
        pages = [request(ctx, "/w/ws/f/1")[2], request(ctx, "/w/ws/f/1", f"comentario={cid}")[2], request(ctx, "/w/ws/f/2")[2]]
        shown.append(all(not markup_problems(p, script=True) and "\u202e" not in p and "\u200b" not in p and "\u2066" not in p and "\ufeff" not in p for p in pages)
                     and (html.escape(text.replace("\r\n", "\n")) in pages[0] or "invisibles" in text or "\x1b" in text))
    ok("REQ-RPT-035", all(stored) and all(shown), "hostile and invisible comment text is stored as typed and every page shows it escaped, with no script, image, event attribute or bidi character")
    reset()
    comments_file.parent.mkdir()
    comments_file.write_bytes(b"".join(json.dumps({"v": 1, "op": "add", "finding": "F-1", "comment": f"C-{i:016x}", "text": f"comentario {i}", "at": "2026-11-17T10:00:00Z",
                                                  "via": "web", "prev": ""}, separators=(",", ":")).encode() + b"\n" for i in range(6000)))
    started_at = time.monotonic()
    crowded = request(ctx, "/w/ws/f/1")
    crowded_seconds = time.monotonic() - started_at
    ok("REQ-RPT-035", crowded[0] == 200 and crowded_seconds < 3.0 and "comentario 5999" in crowded[2] and 800_000 < comments_file.stat().st_size < 2**20,
       f"a comments file near its 1 MiB cap (6000 events) renders in {crowded_seconds:.2f} s")
    reset()
    reset([{**base[0], "summary": "x" * 1_000_000, "impact": "y" * 1_000_000}])
    started_at = time.monotonic()
    huge_edit = request(ctx, "/w/ws/f/1", "editar=1")
    huge_seconds = time.monotonic() - started_at
    ok("REQ-RPT-038", huge_edit[0] == 200 and huge_seconds < 2.0 and len(form_with(huge_edit[2], "/editar")["fields"]["resumen"]) == 1_000_000,
       f"the edit form of a row with 1 MB fields renders in {huge_seconds:.2f} s")
    reset()

    # ---- REQ-RPT-036: writing a comment
    ledger_bytes = ledger.read_bytes()
    add_form = comment_forms(request(ctx, "/w/ws/f/2")[2])[("agregar", "")]
    added = post("/w/ws/f/2/comentario", {**add_form["fields"], "texto": "hola operador"})
    twice = post("/w/ws/f/2/comentario", {**add_form["fields"], "texto": "hola operador"})
    events = [json.loads(l) for l in comments_file.read_text().splitlines()]
    cid = events[0]["comment"]
    repo_ignore = (HERE.parent.parent / ".gitignore").read_text().splitlines() if (HERE.parent.parent / ".gitignore").exists() else None
    ok("REQ-RPT-036", added[0] == twice[0] == 303 and added[1]["location"] == "/w/ws/f/2#comentarios" and len(events) == 1
       and (events[0]["op"], events[0]["finding"], events[0]["text"], events[0]["via"]) == ("add", "F-2", "hola operador", "web") and ledger.read_bytes() == ledger_bytes
       and (comments_file.stat().st_mode & 0o777, comments_file.parent.stat().st_mode & 0o777) == (0o600, 0o700) and comments_file.is_file() and not comments_file.is_symlink()
       and comments_file.resolve().is_relative_to((root / "engagements").resolve()) and (repo_ignore is None or "engagements/" in repo_ignore),
       "adding appends one event for the right finding through the web channel, a double submit writes once, the ledger is untouched and the file is 0600 under engagements/ (ignored by git)")
    seen_page = request(ctx, "/w/ws/f/2", f"comentario={cid}")[2]
    edit_comment_form = comment_forms(seen_page)[("editar", cid)]
    edited = post("/w/ws/f/2/comentario", {**edit_comment_form["fields"], "texto": "editado desde la web"})
    stale_edit = post("/w/ws/f/2/comentario", {**edit_comment_form["fields"], "texto": "mi texto de operador"})
    stale_page_forms = comment_forms(stale_edit[2])
    events = [json.loads(l) for l in comments_file.read_text().splitlines()]
    ok("REQ-RPT-036", edited[0] == 303 and [e["op"] for e in events] == ["add", "edit"] and events[1]["prev"] == hashlib.sha256(comments_file.read_bytes().split(b"\n")[0]).hexdigest()
       and stale_edit[0] == 409 and len(events) == 2 and "mi texto de operador" in stale_edit[2] and "no se escribió nada" in stale_edit[2].lower()
       and stale_page_forms[("editar", cid)]["fields"]["texto"] == "mi texto de operador" and ledger.read_bytes() == ledger_bytes,
       "editing is anchored on the last event seen: a stale edit is 409, writes nothing and keeps the operator's text in the textarea")
    delete_form = comment_forms(request(ctx, "/w/ws/f/2")[2])[("borrar", cid)]
    before_delete = comments_file.read_bytes()
    deleted = post("/w/ws/f/2/comentario", delete_form["fields"])
    gone = post("/w/ws/f/2/comentario", delete_form["fields"])
    ok("REQ-RPT-036", deleted[0] == 303 and cid not in comments_section(request(ctx, "/w/ws/f/2")[2]) and comments_file.read_bytes().startswith(before_delete)
       and b'"editado desde la web"' in comments_file.read_bytes() and gone[0] == 404 and len(comments_file.read_bytes().split(b"\n")) == len(before_delete.split(b"\n")) + 1,
       "deleting appends a tombstone: the comment leaves the page, its text stays in the file, and a second delete of it is 404")
    reset()
    add_form = comment_forms(request(ctx, "/w/ws/f/1")[2])[("agregar", "")]
    other_form = comment_forms(request(ctx, "/w/ws/f/2")[2])[("agregar", "")]
    guarded = state_of(ws_dir)
    forged = [{"ficha": ""}, {"ficha": "x"}, {"ficha": other_form["fields"]["ficha"]},
              {"ficha": ticket(ctx, "editar", "ws", "1", add_form["fields"]["nuevo"])},
              {"ficha": state_ticket(ctx, "ws", 1, add_form["fields"]["nuevo"])},
              {"ficha": chat_ticket(ctx, "ws", 1, add_form["fields"]["nuevo"], "preguntar")},
              {"ficha": ticket(ctx, "comentario-nuevo", "other", "1", "F-1", add_form["fields"]["nuevo"])},
              {"nuevo": "C-" + "ab" * 8}]
    forged_codes = [post("/w/ws/f/1/comentario", {**add_form["fields"], **change})[0] for change in forged]
    ok("REQ-RPT-036", forged_codes == [403] * len(forged) and state_of(ws_dir) == guarded,
       "an add with no ticket, a false one, one of another finding, another workspace, another action or another id is 403 and writes nothing")
    reset()
    first_id = comment_add(ledger, "F-1", "uno", "web")
    seen_forms = comment_forms(request(ctx, "/w/ws/f/1")[2])
    delete_fields, add_fields = seen_forms[("borrar", first_id)]["fields"], seen_forms[("agregar", "")]["fields"]
    seen_edit = comment_forms(request(ctx, "/w/ws/f/1", f"comentario={first_id}")[2])[("editar", first_id)]["fields"]
    guarded = state_of(ws_dir)
    swapped = [post("/w/ws/f/1/comentario", {**delete_fields, "accion": "editar", "texto": "x"})[0],
               post("/w/ws/f/1/comentario", {**seen_edit, "accion": "borrar"})[0],
               post("/w/ws/f/1/comentario", {**delete_fields, "visto": "0" * 64})[0],
               post("/w/ws/f/2/comentario", {**delete_fields})[0],
               post("/w/ws/f/1/comentario", {**delete_fields, "comentario": "C-" + "9" * 16})[0],
               post("/w/ws/f/1/estado", {"estado": "triaged", "corroboracion": "", "bloqueo": "", "visto": delete_fields["visto"], "ficha": delete_fields["ficha"]})[0]]
    ok("REQ-RPT-036", swapped == [403, 403, 403, 404, 404, 403] and state_of(ws_dir) == guarded,
       "the delete ticket does not edit, the edit ticket does not delete, a different anchor or finding fails, an unknown comment is 404 and the state action refuses it: nothing written")
    ok("REQ-RPT-036", request(ctx, "/w/ws/f/1/comentario")[0] == 404 and all(request(ctx, "/w/ws/f/1/comentario", method=m)[0] == 405 for m in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"))
       and all(post("/w/ws/f/1/comentario", add_fields, site=s)[0] == 403 for s in ("cross-site", "same-site", "none"))
       and post("/w/ws/f/1/comentario", add_fields, use=big)[0] == 413
       and request(ctx, "/w/ws/f/1/comentario", method="POST", body=b"\xff", extra={"Sec-Fetch-Site": "same-origin"})[0] == 400
       and post("/w/ws/f/1/comentario", {"accion": "agregar", "texto": "x"})[0] == 400 and post("/w/ws/f/1/comentario", {"accion": "otra", "texto": "x", "nuevo": "a" * 16})[0] == 400
       and state_of(ws_dir) == guarded, "GET is 404, other methods 405, a foreign Sec-Fetch-Site 403, a big body 413, broken or incomplete bodies 400; nothing is written")
    fresh = tmp / "edit-fresh"
    fresh_dir = make_workspace(fresh, "ws", base)
    fresh_ctx = Ctx(fresh, 4996, True)
    fresh_form = comment_forms(request(fresh_ctx or ctx, "/w/ws/f/1")[2])[("agregar", "")]["fields"]
    ghosts = [post("/w/ghost/f/1/comentario", fresh_form, use=fresh_ctx)[0], post("/w/ws/f/99/comentario", fresh_form, use=fresh_ctx)[0],
              post("/w/ws/f/1/comentario", {**fresh_form, "accion": "borrar", "comentario": "C-" + "1" * 16, "visto": "0" * 64}, use=fresh_ctx)[0]]
    ok("REQ-RPT-036", ghosts == [404, 404, 404] and not (fresh_dir / ".gekko-web").exists() and not (fresh / "engagements" / "ghost").exists(),
       "an unknown workspace, line or comment is 404 and no .gekko-web directory is created")
    (fresh / "engagements" / "linked").symlink_to(fresh_dir)
    linked_edit_form = form_with(request(fresh_ctx or ctx, "/w/linked/f/1", "editar=1")[2], "/editar")
    linked_answers = [post("/w/linked/f/1/comentario", {**fresh_form, "ficha": ticket(fresh_ctx, "comentario-nuevo", "linked", "1", "F-1", fresh_form["nuevo"])}, use=fresh_ctx)[0]]
    if linked_edit_form:
        linked_answers.append(post("/w/linked/f/1/editar", {**linked_edit_form["fields"], "impacto": "por el enlace", "accion": "guardar"}, use=fresh_ctx)[0])
    linked_answers.append(post("/w/linked/f/1/editar", {"accion": "guardar", "visto": "x", "ficha": ticket(fresh_ctx, "editar", "linked", "1", "x"), "impacto": "por el enlace"}, use=fresh_ctx)[0])
    ok("REQ-RPT-042", all(code == 409 for code in linked_answers) and not (fresh_dir / ".gekko-web").exists() and "por el enlace" not in (fresh_dir / "findings.jsonl").read_text(),
       "a workspace that is a link to another is refused with 409 for comments and edits: the other one's ledger and comments are untouched")
    reset()
    first_id = comment_add(ledger, "F-1", "uno", "web")
    for kind in ("fifo", "directory"):
        ledger.unlink(missing_ok=True)
        if kind == "fifo":
            os.mkfifo(ledger)
        else:
            ledger.mkdir()
        fifo_form = {"accion": "agregar", "texto": "x", "nuevo": "a" * 16, "ficha": ticket(ctx, "comentario-nuevo", "ws", "1", "F-1", "a" * 16)}
        started_at = time.monotonic()
        codes = [post("/w/ws/f/1/comentario", fifo_form)[0], post("/w/ws/f/1/editar", {"accion": "guardar", "visto": "x", "ficha": ticket(ctx, "editar", "ws", "1", "x")})[0]]
        if kind == "fifo":
            ledger.unlink()
        else:
            ledger.rmdir()
        ok("REQ-RPT-036", set(codes) <= {404, 409} and time.monotonic() - started_at < 2.0, f"a findings.jsonl that is a {kind} is never opened for a write and answers within 2 s ({codes})")
    reset()
    comment_add(ledger, "F-1", "uno", "web")
    full_form = comment_forms(request(ctx, "/w/ws/f/1")[2])[("agregar", "")]["fields"]
    blank_cases = ["", "   ", "​", "x" * 8193]
    answers = [post("/w/ws/f/1/comentario", {**full_form, "texto": text}) for text in blank_cases]
    with mock.patch("findings_pkg.media.COMMENTS_MAX_BYTES", comments_file.stat().st_size + 10):
        full = post("/w/ws/f/1/comentario", {**full_form, "texto": "no cabe"})
    ok("REQ-RPT-036", [a[0] for a in answers] == [422] * 4 and "8192" in answers[3][2] and "x" * 100 not in comments_file.read_text() and html.escape("x" * 8193) in answers[3][2]
       and full[0] == 422 and str(comments_file.stat().st_size + 10) in full[2] and "no cabe" in full[2] and len(comments_file.read_text().splitlines()) == 1,
       "a blank, invisible or over-8192-byte comment, or a full file, is 422 naming the maximum: refused whole, never trimmed, and the text stays in the textarea")
    comments_file.write_bytes(comments_file.read_bytes() + b"{broken\n")
    corrupt_form = comment_forms(request(ctx, "/w/ws/f/1")[2])
    corrupt_answer = post("/w/ws/f/1/comentario", {**full_form, "texto": "no se escribe"})
    ok("REQ-RPT-036", corrupt_form == {} and corrupt_answer[0] == 409 and b"no se escribe" not in comments_file.read_bytes(),
       "a comments file with a broken line offers no form and refuses a forged add with 409")
    reset()

    # ---- REQ-RPT-037: the comments are in no projection
    confirmed = [{"id": "F-1", "title": "confirmado", "severity": "high", "status": "confirmed", "corroboration": "segunda señal", "target": "10.0.0.5"}]
    reset(confirmed)
    report_path = "/w/ws/reporte"
    projections = lambda: [request(ctx, p, q)[2] for p, q in (("/", ""), ("/w/ws/", ""), (report_path, "idioma=es"))]
    report_page = request(ctx, report_path, "idioma=es")[2]
    ledger_hash = re.search(r"Ledger SHA-256: <code>([0-9a-f]{64})</code>", report_page)[1]
    downloads = lambda: [respond("GET", f"/w/ws/reporte.{ext}", f"idioma=es&ledger={ledger_hash}", {"Host": f"127.0.0.1:{ctx.port}"}, ctx)[2] for ext in ("md", "html", "imprimir")]
    without_pages, without_downloads = projections(), downloads()
    without_cli = run_cli("render", "--ledger", str(ledger), "--all").stdout
    comment_add(ledger, "F-1", "CANARY-COMMENT-TEXT", "web")
    with_pages, with_downloads = projections(), downloads()
    ok("REQ-RPT-037", with_pages == without_pages and with_downloads == without_downloads and run_cli("render", "--ledger", str(ledger), "--all").stdout == without_cli
       and all(b"CANARY-COMMENT-TEXT" not in d and b"comentarios" not in d for d in with_downloads) and all("CANARY-COMMENT-TEXT" not in p for p in with_pages)
       and all(len(d) > 100 for d in with_downloads) and "CANARY-COMMENT-TEXT" in request(ctx, "/w/ws/f/1")[2],
       "the index, the list, the report page, render and the .md/.html/.imprimir downloads are byte for byte the same with and without comments, and none carries their text")
    reset()

    # ---- REQ-RPT-042: writes of the same kind at once, and in different workspaces
    many = [{"id": f"F-{i}", "title": f"fila {i}", "severity": "low", "status": "hypothesis"} for i in range(1, 11)]
    reset(many)
    other_before = state_of(other_dir)
    forms_by_row = {n: edit_form(n)[1]["fields"] for n in range(1, 11)}
    add_fields_by_row = {n: comment_forms(request(ctx, f"/w/ws/f/{n}")[2])[("agregar", "")]["fields"] for n in range(1, 11)}
    outcomes: list[int] = []
    threads = [threading.Thread(target=lambda n=n: outcomes.append(post(f"/w/ws/f/{n}/editar", {**forms_by_row[n], "impacto": f"impacto {n}", "accion": "guardar"})[0])) for n in range(1, 11)]
    threads += [threading.Thread(target=lambda n=n: outcomes.append(post(f"/w/ws/f/{n}/comentario", {**add_fields_by_row[n], "texto": f"comentario {n}"})[0])) for n in range(1, 11)]
    threads += [threading.Thread(target=lambda i=i: run_cli("comment", "add", "--ledger", str(ledger), "--id", "F-1", "--text", f"cli {i}")) for i in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    visible, bad = read_comments(ledger)
    ok("REQ-RPT-042", sorted(outcomes) == [303] * 20, f"10 edits, 10 web comments and 10 CLI comments at once all succeed (got {sorted(outcomes)})")
    ok("REQ-RPT-042", [row_of(n).get("impact") for n in range(1, 11)] == [f"impacto {n}" for n in range(1, 11)] and not bad
       and sum(len(v) for v in visible.values()) == 20 and state_of(other_dir) == other_before
       and run_cli("list", "--ledger", str(ledger)).returncode == 0 and run_cli("comment", "list", "--ledger", str(ledger)).returncode == 0,
       "every edit and every comment is there, the fold has no bad line, `list` and `comment list` exit 0 and the other workspace is untouched")
    reset()
