"""Drafts, document projections, downloads and branding."""
from __future__ import annotations

import base64
import copy
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from findings import (
    DRAFT_FIELD_MAX, DRAFT_MAX_BYTES, DRAFT_MAX_KEYS, PIN_KEY, Refusal, TEMPLATES_DIR, _CODE_SPAN,
    load_templates, render_report, validate_draft,
)
from findings_fixtures import SELFTEST_TEMPLATE
from findings_web_pkg import report_views as _rviews
from findings_web_pkg.chrome import BRAND_PNG, CSP, CSS, VIEW_CSP_JS
from findings_web_pkg.core import (
    Ctx, DRAFT_LOCK_SECONDS, DRAFT_MAX_BODY, HERE, MAX_BODY, body_limit, dash, read_ledger, safe_back,
    short_date, short_stamp, ticket,
)
from findings_web_pkg.report_views import finding_html, read_draft, report_body_for, report_html, save_draft

from .documents import check_render_baselines
from .markup import form_with, forms_of, markup_problems
from .report_brand import check_branded_documents, check_template_text
from .report_controls import check_report_controls
from .support import HOSTILE, conecta_reporte, make_workspace, raw_response, urlencode_seq


def selftest_reports(ok, tmp: Path) -> None:
    """The cases of spec 019b: report types, operator drafts, downloads, brand and the folding sidebar (REQ-RPT-045…054)."""
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    draft_fields = {name: item.datos["borrador"] for name, item in load_templates()[0].items()}
    check_render_baselines(ok)
    root = tmp / "rep"
    ctx = Ctx(root, 4996, True)
    canaries = ("CANARY-SUMMARY", "CANARY-REM", "CANARY-REPRO", "CANARY-CMD", "CANARY-ART", "CANARY-OUT", "CANARY-CORR")
    rows = [{"id": "F-A", "title": "Hostile `|` <img src=x>", "severity": "high", "status": "confirmed", "corroboration": "CANARY-CORR", "target": "lab",
             "summary": "CANARY-SUMMARY", "impact": "IMPACT-A <b>", "remediation": "CANARY-REM", "repro": ["CANARY-REPRO"],
             "evidence": {"command": "CANARY-CMD", "artifact": "CANARY-ART", "output": "CANARY-OUT"}},
            {"id": "F-B", "title": "Plain critical", "severity": "critical", "status": "confirmed", "corroboration": "CANARY-CORR", "target": "lab-2"},
            {"id": "F-C", "title": "Only a hypothesis", "severity": "low", "status": "hypothesis", "target": "lab"}]
    ws_dir = make_workspace(root, "wsname19b", rows)
    other_dir = make_workspace(root, "other", [{"id": "F-O", "title": "OTHER", "severity": "low", "status": "hypothesis"}])
    ledger_file = ws_dir / "findings.jsonl"
    sha_of = lambda path: hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "absent"
    tree_of = lambda d: sorted(str(p.relative_to(d)) for p in d.rglob("*"))
    state_of = lambda d: (sha_of(d / "findings.jsonl"), tree_of(d), [sha_of(d / ".gekko-web" / "borradores" / f"{t}.json") for t in draft_fields])

    def request(path, query="", method="GET", extra=None, body=b"", use=None):
        return raw_response(use or ctx, path, query, method, body, extra)

    def post(path, fields, site="same-origin", use=None):
        return request(path, method="POST", extra={"Sec-Fetch-Site": site} if site else {}, body=urlencode(fields, doseq=True).encode(), use=use)

    def page_of(tipo="tecnico", lang="en", **more):
        return request("/w/wsname19b/reporte", urlencode({"tipo": tipo, "idioma": lang, **more}))

    def draft_form(tipo="tecnico", lang="en"):
        text_ = page_of(tipo, lang)[2].decode()
        return text_, form_with(text_, "/reporte/borrador")

    def save_draft_web(tipo, fields, accion="guardar", lang="en", **override):
        _, form = draft_form(tipo, lang)
        return post("/w/wsname19b/reporte/borrador", {**form["fields"], **fields, "accion": accion, **override})

    tech_draft = {"titulo": "Informe 19b", "cliente": "acme-codename", "resumen": "RESUMEN <b>x</b>", "alcance": "ALCANCE-D", "metodologia": "METODO-D",
                  "limitaciones": "LIMITES-D", "recomendaciones": "RECO-D"}

    # ---- REQ-RPT-045: the type and the language choose a projection of `included`, nothing else
    default_page, unknown_page = page_of()[2].decode(), request("/w/wsname19b/reporte", "tipo=otro&idioma=xx&all=1&estado=hypothesis")[2].decode()
    exec_page = page_of("ejecutivo")[2].decode()
    ok("REQ-RPT-045", all("2 hallazgos incluidos de 3" in p and "F-A" in p and "F-C" not in p.split("Procedencia")[-1].split("<article")[-1]
                          for p in (default_page, unknown_page, exec_page))
       and "tipo=tecnico" in unknown_page and re.search(r'<a href="/w/wsname19b/reporte\?tipo=ejecutivo[^"]*" aria-current="true">', exec_page) and not re.search(r'<a href="/w/wsname19b/reporte\?tipo=tecnico[^"]*" aria-current', exec_page),
       "the report page offers Technical (default) and Executive; unknown parameters fall back and no option adds a state or drops a corroborated finding")

    check_report_controls(ok, tmp, ctx, rows, request, post, state_of)
    # ---- REQ-RPT-057: one validated template snapshot drives selector, provenance, links and downloads
    template_dir = tmp / "web-templates"
    template_dir.mkdir()
    for builtin in ("tecnico", "ejecutivo"):
        (template_dir / f"{builtin}.json").write_bytes((TEMPLATES_DIR / f"{builtin}.json").read_bytes())
    custom_data = copy.deepcopy(SELFTEST_TEMPLATE)
    custom_data["etiqueta"] = "Prueba segura"
    custom_file = template_dir / "prueba.json"
    custom_file.write_text(json.dumps(custom_data, ensure_ascii=False), encoding="utf-8")
    (template_dir / "rota.json").write_text("{", encoding="utf-8")
    web_templates, template_errors = load_templates(template_dir)
    template_ctx = dataclasses.replace(ctx, templates=template_dir)
    template_page = request("/w/wsname19b/reporte", "", use=template_ctx)[2].decode()
    selector = re.findall(r'<a href="/w/wsname19b/reporte\?tipo=([^&"]+)[^"]*"[^>]*>([^<]+)</a>', template_page.split('id="config"', 1)[1].split('<div class="cfg-field"><span>Idioma', 1)[0])  # hotfix 061: the Formato/Idioma links are absolute to /reporte (after a preview POST a relative "?tipo=" would 404 under /reporte/borrador)
    template_sha = web_templates["tecnico"].sha256
    valid_link = urlencode({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "wsname19b").digest, "borrador": "ninguno", "plantilla": template_sha})
    no_pin_link = valid_link.rsplit("&plantilla=", 1)[0]
    pin_ok = request("/w/wsname19b/reporte.md", valid_link, use=template_ctx)[0]
    no_pin_ok = request("/w/wsname19b/reporte.md", no_pin_link, use=template_ctx)[0]
    pin_old = request("/w/wsname19b/reporte.md", valid_link.rsplit("&plantilla=", 1)[0] + "&plantilla=" + "0" * 64, use=template_ctx)[0]
    unknown_download = request("/w/wsname19b/reporte.md", urlencode({"tipo": "desconocido", "ledger": read_ledger(root, "wsname19b").digest}), use=template_ctx)[0]
    ok("REQ-RPT-057", [key for key, _ in selector] == ["tecnico", "ejecutivo", "prueba"]
       and "Prueba segura" in template_page and "rota.json" in template_page
       and f"Plantilla SHA-256: <code>{template_sha}</code>" in template_page
       and "plantilla=" + template_sha in template_page and pin_ok == no_pin_ok == 200 and pin_old == 409 and unknown_download == 404,
       "the page uses one template snapshot for ordered selector, provenance and pinned links; stale pins fail, absent pins use current and unknown download types are 404")
    only_custom_dir = tmp / "web-without-tecnico"
    only_custom_dir.mkdir()
    (only_custom_dir / "ejecutivo.json").write_bytes((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
    missing_ctx = dataclasses.replace(ctx, templates=only_custom_dir)
    missing_page_response = request("/w/wsname19b/reporte", use=missing_ctx)
    ok("REQ-RPT-057", missing_page_response[0] == 200
       and b"falta la plantilla incorporada tecnico.json" in missing_page_response[2]
       and b'class="paper"' not in missing_page_response[2]
       and b'reporte.md?' not in missing_page_response[2] and b'action="/w/wsname19b/reporte/borrador"' not in missing_page_response[2],
       "without a valid built-in Technical template the page reports the error and exposes no preview, draft form or downloads")
    only_tecnico_dir = tmp / "web-without-ejecutivo"
    only_tecnico_dir.mkdir()
    (only_tecnico_dir / "tecnico.json").write_bytes((TEMPLATES_DIR / "tecnico.json").read_bytes())
    missing_exec_ctx = dataclasses.replace(ctx, templates=only_tecnico_dir)
    missing_exec_response = request("/w/wsname19b/reporte", use=missing_exec_ctx)
    ok("REQ-RPT-055", missing_exec_response[0] == 200
       and b"falta la plantilla incorporada ejecutivo.json" in missing_exec_response[2],
       "the page names a missing built-in Executive template")
    drafts_dir = ws_dir / ".gekko-web" / "borradores"
    custom_page = request("/w/wsname19b/reporte", "tipo=prueba&idioma=es", use=template_ctx)[2].decode()
    ok("REQ-RPT-052", 'class="preview sheet doc acento acento-azul p-a4"' in custom_page,  # spec 029 D7: + the paper's class
       "the report page applies the fixed accent class to the custom template preview")
    custom_form = form_with(custom_page, "/reporte/borrador")
    custom_preview = post("/w/wsname19b/reporte/borrador", {**custom_form["fields"], "resumen": "CUSTOM-DRAFT", "accion": "previsualizar"}, use=template_ctx)
    custom_saved = post("/w/wsname19b/reporte/borrador", {**custom_form["fields"], "resumen": "CUSTOM-DRAFT", "accion": "guardar"}, use=template_ctx)
    no_custom_ctx = dataclasses.replace(ctx, templates=only_custom_dir)
    rejected_custom = post("/w/other/reporte/borrador", {"tipo": "prueba", "accion": "guardar", "visto": "ninguno"}, use=no_custom_ctx)
    def reopened(ws, query="", use=template_ctx):
        html = request(f"/w/{ws}/reporte", query, use=use)[2].decode()
        fields = form_with(html, "/reporte/borrador")["fields"]
        return fields["tipo"], fields["idioma"], fields.get("resumen")
    ok("REQ-RPT-045", reopened("wsname19b") == ("prueba", "es", "CUSTOM-DRAFT")
       and reopened("wsname19b", "idioma=en") == ("prueba", "en", "CUSTOM-DRAFT")
       and reopened("wsname19b", "tipo=ejecutivo")[:2] == ("ejecutivo", "en")
       and reopened("other")[:2] == reopened("wsname19b", use=missing_exec_ctx)[:2] == ("tecnico", "en"),
       "return to the saved template and language in this workspace only; explicit choices and unavailable templates take precedence")
    custom_data = json.loads((drafts_dir / "prueba.json").read_text())
    ok("REQ-RPT-048", custom_preview[0] == 200 and b"CUSTOM-DRAFT" in custom_preview[2] and custom_saved[0] == 303
       and 'placeholder="Prioridades de seguridad"' in custom_page
       and custom_data == {"resumen": "CUSTOM-DRAFT", "idioma": "es", PIN_KEY: load_templates(template_ctx.templates)[0]["prueba"].sha256}
       and rejected_custom[0] == 400 and not (other_dir / ".gekko-web" / "borradores").exists(),
       "draft preview and save use the selected template's fields and name; a post for a template outside the request snapshot is 400 without creating the draft directory")

    # ---- REQ-RPT-048: the draft store
    before_other = state_of(other_dir)
    legacy_data = json.dumps({"titulo": "LEGACY-021-TITLE", "resumen": "LEGACY-021-SUMMARY"}).encode()
    legacy_path = drafts_dir / "tecnico.json"
    legacy_path.write_bytes(legacy_data)
    legacy_path.chmod(0o600)
    legacy_read = read_draft(ws_dir, "tecnico")
    legacy_render = render_report(rows, "en", "tecnico", legacy_read[0]) if legacy_read[0] is not None else ""
    ok("REQ-RPT-048", legacy_read[0] == {"titulo": "LEGACY-021-TITLE", "resumen": "LEGACY-021-SUMMARY"}
       and legacy_read[1] == hashlib.sha256(legacy_data).hexdigest() and not legacy_read[2]
       and "LEGACY-021-TITLE" in legacy_render and "LEGACY-021-SUMMARY" in legacy_render,
       "a pre-021 tecnico draft file remains readable and its saved title and summary render")
    save_draft(ws_dir, "tecnico", json.dumps({"resumen": "S1"}).encode(), legacy_read[1])
    stored = read_draft(ws_dir, "tecnico")
    first_sha = sha_of(drafts_dir / "tecnico.json")
    ok("REQ-RPT-048", stored is not None and stored[0] == {"resumen": "S1"} and stored[1] == first_sha
       and oct((drafts_dir / "tecnico.json").stat().st_mode & 0o777) == "0o600" and oct(drafts_dir.stat().st_mode & 0o777) == "0o700"
       and read_draft(ws_dir, "ejecutivo")[:3] == (None, "ninguno", "") and read_draft(ws_dir, "ejecutivo").fijada == "" and read_draft(ws_dir, "ejecutivo").guardado == {},  # spec 063a (T6): read_draft ahora devuelve Draft; el resto del caso sigue igual
       "a draft is a regular 0600 file in a 0700 directory, read back with its sha256; no file is `ninguno`")
    try:
        save_draft(ws_dir, "tecnico", b'{"resumen": "S2"}', "ninguno")
        stale_kind = None
    except Refusal as refusal:
        stale_kind = refusal.kind
    ok("REQ-RPT-048", stale_kind == "stale" and sha_of(drafts_dir / "tecnico.json") == first_sha
       and (save_draft(ws_dir, "ejecutivo", b'{"resumen": "E"}', "ninguno") or True)
       and sha_of(drafts_dir / "tecnico.json") == first_sha and read_draft(ws_dir, "ejecutivo")[0] == {"resumen": "E"},
       "a stale expectation refuses without writing and saving one type leaves the other byte for byte")
    os.utime(drafts_dir / "tecnico.json", (1_700_000_000, 1_700_000_000))
    ok("REQ-RPT-045", reopened("wsname19b", use=ctx) == ("ejecutivo", "en", "E")
       and save_draft_web("tecnico", {"resumen": "preview"}, "previsualizar")[0] == 200
       and reopened("wsname19b", use=ctx) == ("ejecutivo", "en", "E"),
       "the newest available legacy draft wins; previewing another template does not switch it")
    shutil.rmtree(ws_dir / ".gekko-web")
    victim = tmp / "draft-victim"
    victim.mkdir()
    for plant in ("link-web", "link-dir", "link-file"):
        (ws_dir / ".gekko-web").unlink() if (ws_dir / ".gekko-web").is_symlink() else shutil.rmtree(ws_dir / ".gekko-web", ignore_errors=True)
        if plant == "link-web":
            (ws_dir / ".gekko-web").symlink_to(victim)
        else:
            drafts_dir.mkdir(parents=True)
            (drafts_dir.parent).chmod(0o700)
            if plant == "link-dir":
                drafts_dir.rmdir()
                drafts_dir.symlink_to(victim)
            else:
                (drafts_dir / "tecnico.json").symlink_to(victim / "t.json")
        try:
            save_draft(ws_dir, "tecnico", b'{"resumen": "X"}', "ninguno")
            planted = None
        except Refusal as refusal:
            planted = refusal.kind
        ok("REQ-RPT-048", planted == "not_regular" and not list(victim.iterdir()), f"a symlink planted as {plant} is refused and its target untouched")
    (ws_dir / ".gekko-web").unlink() if (ws_dir / ".gekko-web").is_symlink() else shutil.rmtree(ws_dir / ".gekko-web", ignore_errors=True)

    # ---- REQ-RPT-048: a lock held elsewhere, a store changed mid-save and concurrent saves
    drafts_dir.mkdir(parents=True, exist_ok=True)
    drafts_dir.parent.chmod(0o700)
    blocker = os.open(drafts_dir, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(blocker, fcntl.LOCK_EX)
    started = time.monotonic()
    try:
        save_draft(ws_dir, "tecnico", b'{"resumen": "L"}', "ninguno")
        locked = None
    except Refusal as refusal:
        locked = refusal.kind
    waited = time.monotonic() - started
    fcntl.flock(blocker, fcntl.LOCK_UN)
    os.close(blocker)
    ok("REQ-RPT-048", locked == "stale" and DRAFT_LOCK_SECONDS == 3.0 and DRAFT_LOCK_SECONDS - 0.5 <= waited < DRAFT_LOCK_SECONDS + 1 and not (drafts_dir / "tecnico.json").exists(),
       f"a lock held by another process gives a refusal after a bounded wait ({waited:.1f}s), never a thread blocked for good")
    real_replace = os.replace
    def failing_replace(*args, **kwargs):
        raise OSError(5, "boom")
    os.replace = failing_replace
    try:
        save_draft(ws_dir, "tecnico", b'{"resumen": "R"}', "ninguno")
        raced = None
    except Refusal as refusal:
        raced = refusal.kind
    except OSError:
        raced = "oserror"
    finally:
        os.replace = real_replace
    ok("REQ-RPT-048", raced == "not_regular" and sorted(p_.name for p_ in drafts_dir.iterdir()) == [],
       "a store that fails mid-save is a refusal, not a 500, and leaves no orphan temp file")
    from concurrent.futures import ThreadPoolExecutor
    def race_save(i):
        try:
            save_draft(ws_dir, "tecnico", json.dumps({"resumen": f"C{i}"}).encode(), "ninguno")
            return "ok"
        except Refusal as refusal:
            return refusal.kind
    with ThreadPoolExecutor(8) as pool:
        outcomes = list(pool.map(race_save, range(8)))
    ok("REQ-RPT-048", outcomes.count("ok") == 1 and outcomes.count("stale") == 7 and sorted(p_.name for p_ in drafts_dir.iterdir()) == ["tecnico.json"],
       "eight saves with the same seen sha256 under flock give exactly one success and seven stale refusals, no temp file left")
    shutil.rmtree(ws_dir / ".gekko-web")

    # ---- REQ-RPT-048: the page and the save action
    text_, form = draft_form()
    reader = forms_of(text_)
    ok("REQ-RPT-048", form is not None and set(draft_fields["tecnico"]) <= set(form["names"]) and form["fields"]["tipo"] == "tecnico"
       and form["fields"]["visto"] == "ninguno" and form["fields"]["cliente"] == "" and 'placeholder="Client not defined"' in text_ and 'placeholder="Security assessment"' in text_ and 'placeholder="wsname19b"' not in text_
       and not reader.nested and "metodologia" not in draft_form("ejecutivo")[1]["names"]
       and not any(k.startswith(("f_", "finding")) for k in form["names"]),
       "the page serves one draft form per type with the fixed field list, the document defaults only as placeholders and no per-finding field")
    state0 = state_of(ws_dir)
    pre = save_draft_web("tecnico", tech_draft, "previsualizar")
    ok("REQ-RPT-048", pre[0] == 200 and "METODO-D" in pre[2].decode() and state_of(ws_dir) == state0,
       "previsualizar re-renders the preview with what was sent and writes nothing")
    _, form_before = draft_form()
    saved = save_draft_web("tecnico", tech_draft)
    ok("REQ-RPT-048", saved[0] == 303 and saved[1]["location"].startswith("/w/wsname19b/reporte?tipo=tecnico")
       and json.loads((drafts_dir / "tecnico.json").read_text()) == {**tech_draft, PIN_KEY: load_templates()[0]["tecnico"].sha256} and not (drafts_dir / "ejecutivo.json").exists(),  # spec 063a: el JSON escrito anota la copia
       "saving writes only the fields with text, then redirects to the report page")
    ledger_before_draft = sha_of(ledger_file)
    old = post("/w/wsname19b/reporte/borrador", {**form_before["fields"], **tech_draft, "resumen": "OTRO-TEXTO", "accion": "guardar"})
    ok("REQ-RPT-048", old[0] == 409 and "OTRO-TEXTO" in old[2].decode() and json.loads((drafts_dir / "tecnico.json").read_text()) == {**tech_draft, PIN_KEY: load_templates()[0]["tecnico"].sha256}
       and sha_of(ledger_file) == ledger_before_draft, "a draft changed since it was shown gives 409 with the operator's text kept")
    _, form_stale = draft_form()
    current_digest = read_draft(ws_dir, "tecnico")[1]
    save_draft(ws_dir, "tecnico", json.dumps({**tech_draft, "alcance": "GUARDADO-VIGENTE-Z" + HOSTILE[0]}).encode(), current_digest)
    stale_tab = post("/w/wsname19b/reporte/borrador", {**form_stale["fields"], "resumen": "TAB-B", "accion": "guardar"})
    ok("REQ-RPT-048", stale_tab[0] == 409 and "GUARDADO-VIGENTE-Z" in stale_tab[2].decode() and "TAB-B" in stale_tab[2].decode()
       and not markup_problems(stale_tab[2].decode(), script=True) and stale_tab[2].decode().count("<script") == 1
       and stale_tab[1]["content-security-policy"] == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "wsname19b", stale_tab[2].decode()) and "&lt;script&gt;" in stale_tab[2].decode()
       and read_draft(ws_dir, "tecnico")[0]["alcance"] == "GUARDADO-VIGENTE-Z" + HOSTILE[0],
       "the 409 of a stale save shows the text now saved next to the operator's, so a second click never overwrites what was not seen")
    save_draft(ws_dir, "tecnico", json.dumps(tech_draft).encode(), read_draft(ws_dir, "tecnico")[1])
    unsaved = [pre, old, stale_tab, post("/w/wsname19b/reporte/borrador", {**form_stale["fields"], "titulo": "a\nb", "accion": "guardar"})]
    ok("REQ-RPT-048", all(not re.search(r"/w/wsname19b/reporte\.(md|html|imprimir)", r[2].decode()) and
                          form_with(r[2].decode(), "/barra")["fields"].get("volver", "").startswith("/w/wsname19b/reporte?tipo=tecnico") for r in unsaved),
       "preview, 409 and 422 pages offer no download of the saved draft and their bar and theme forms return to the report, not to «/»")
    _, form_now = draft_form()
    bad_fields = [{"titulo": "dos\nlineas"}, {"resumen": "x" * 4097}, {"cliente": "x" * 4097}]
    refused = [post("/w/wsname19b/reporte/borrador", {**form_now["fields"], **b, "accion": "guardar"}) for b in bad_fields]
    ok("REQ-RPT-048", all(r[0] == 422 for r in refused) and "dos" in refused[0][2].decode() and json.loads((drafts_dir / "tecnico.json").read_text()) == tech_draft,
       "an invalid field is a 422 naming it, with the text kept and nothing written")
    forged = [post("/w/wsname19b/reporte/borrador", {**form_now["fields"], "ficha": "0" * 64, "accion": "guardar"}),
              post("/w/wsname19b/reporte/borrador", {**form_now["fields"], "tipo": "ejecutivo", "accion": "guardar"}),
              post("/w/other/reporte/borrador", {**form_now["fields"], "accion": "guardar"}),
              post("/w/wsname19b/reporte/borrador", {k: v for k, v in form_now["fields"].items() if k != "ficha"} | {"accion": "guardar"})]
    cross = post("/w/wsname19b/reporte/borrador", {**form_now["fields"], "accion": "guardar"}, site="cross-site")
    ok("REQ-RPT-048", [r[0] for r in forged] == [403, 403, 403, 403] and cross[0] == 403 and not (drafts_dir / "ejecutivo.json").exists()
       and request("/w/wsname19b/reporte/borrador")[0] == 404 and request("/w/wsname19b/reporte/borrador", method="PUT")[0] == 405
       and request("/w/wsname19b/reporte/borrador", method="POST", extra={"Sec-Fetch-Site": "same-origin"}, body=b"\xff", use=ctx)[0] == 400
       and request("/w/nope/reporte/borrador", method="POST", extra={"Sec-Fetch-Site": "same-origin"}, body=b"tipo=tecnico&accion=guardar&visto=x&ficha=y")[0] == 404,
       "a missing, false, cross-type or cross-workspace ticket, a foreign origin, GET, PUT, broken UTF-8 and an unknown workspace never write")
    big = {k: "€" * 1365 for k in draft_fields["tecnico"] if k not in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion")}
    big |= {k: "€" * 1365 for k in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion")}
    _, form_now = draft_form()
    big_body = urlencode({**form_now["fields"], **big, "accion": "guardar"}, doseq=True).encode()
    capped = dataclasses.replace(ctx, too_long=True)
    ok("REQ-RPT-048", DRAFT_MAX_BODY == DRAFT_MAX_KEYS * 3 * DRAFT_FIELD_MAX + 32768 and MAX_BODY < len(big_body) <= DRAFT_MAX_BODY and body_limit("/w/wsname19b/reporte/borrador") == DRAFT_MAX_BODY
       and body_limit("/w/wsname19b/f/1/estado") == body_limit("/w/wsname19b/f/1/editar") == MAX_BODY
       and request("/w/wsname19b/reporte/borrador", method="POST", extra={"Sec-Fetch-Site": "same-origin"}, body=big_body, use=capped)[0] == 413,
       "the draft route takes a body of eleven 4096-byte fields written as %XX; every other write keeps MAX_BODY; a body over the cap is 413")
    big_saved = request("/w/wsname19b/reporte/borrador", method="POST", extra={"Sec-Fetch-Site": "same-origin"}, body=big_body)
    reread = read_draft(ws_dir, "tecnico")
    cli_big = subprocess.run([sys.executable, str(HERE / "findings.py"), "render", "--ledger", str(ledger_file), "--tipo", "tecnico",
                              "--borrador", str(drafts_dir / "tecnico.json")], capture_output=True, text=True)
    ok("REQ-RPT-048", big_saved[0] == 303 and reread[0] == {**big, PIN_KEY: load_templates()[0]["tecnico"].sha256} and cli_big.returncode == 0
       and len((drafts_dir / "tecnico.json").read_bytes()) <= DRAFT_MAX_BYTES  # spec 063a: `fields` trae también la referencia a la copia
       and cli_big.stdout == render_report([r for _, r in read_ledger(root, "wsname19b").rows], "en", "tecnico", reread[0], "wsname19b"),
       "eleven fields of 4096 bytes are saved, read back equal by the web and by `render --borrador`")
    save_draft(ws_dir, "tecnico", json.dumps(tech_draft).encode(), read_draft(ws_dir, "tecnico")[1])
    save_draft(ws_dir, "ejecutivo", json.dumps({k: v for k, v in tech_draft.items() if k != "metodologia"}).encode(), read_draft(ws_dir, "ejecutivo")[1])

    # ---- REQ-RPT-049 / 050: the downloads are the one projection, bound to the ledger and the draft
    ledger = read_ledger(root, "wsname19b")
    rows_now = [r for _, r in ledger.rows]
    run_cli = lambda *args: subprocess.run([sys.executable, str(HERE / "findings.py"), "render", "--ledger", str(ledger_file), *args], capture_output=True, text=True)
    mismatches, names = [], []
    for tipo in ("tecnico", "ejecutivo"):
        for lang in ("en", "es"):
            draft_sha = read_draft(ws_dir, tipo)[1]
            q = urlencode({"tipo": tipo, "idioma": lang, "ledger": ledger.digest, "borrador": draft_sha})
            md, htm, prn = (request(f"/w/wsname19b/reporte.{ext}", q) for ext in ("md", "html", "imprimir"))
            cli = run_cli("--tipo", tipo, "--borrador", str(drafts_dir / f"{tipo}.json"), "--lang", lang)
            expected = render_report(rows_now, lang, tipo, read_draft(ws_dir, tipo)[0], "wsname19b")
            names.append(md[1]["content-disposition"])
            if not (md[0] == htm[0] == prn[0] == 200 and md[2].decode() == expected == cli.stdout and prn[2] == htm[2]
                    and "content-disposition" not in prn[1] and "content-disposition" in htm[1]):
                mismatches.append((tipo, lang, md[0], htm[0], prn[0]))
            page_text = page_of(tipo, lang)[2].decode()
            hashes = [ledger.digest, draft_sha, hashlib.sha256(md[2]).hexdigest(), hashlib.sha256(htm[2]).hexdigest()]
            if hashlib.sha256(prn[2]).hexdigest() != hashlib.sha256(htm[2]).hexdigest():
                mismatches.append((tipo, lang, "print sha256"))
            if not all(h in page_text for h in hashes):
                mismatches.append((tipo, lang, "provenance"))
    ok("REQ-RPT-049", not mismatches and "".join(names).count("attachment") == 4,
       f"the downloads (two types, two languages; the print view equals the .html byte for byte) exist, the .md is byte for byte the web projection and `findings.py render --tipo --borrador`, "
       f"and the page lists the sha256 of ledger, draft, .md and .html (problems: {mismatches})")
    tech_md = request("/w/wsname19b/reporte.md", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": ledger.digest, "borrador": read_draft(ws_dir, "tecnico")[1]}))[2].decode()
    ok("REQ-RPT-046", tech_md.startswith("`CONFIDENCIAL · BORRADOR`\n\n`INFORME TÉCNICO / wsname19b`\n\n# `Informe 19b`\n") and "- **Preparado para:** `acme-codename`" in tech_md
       and tech_md.index("## 01 Resumen ejecutivo") < tech_md.index("ALCANCE-D") < tech_md.index("## 03 Metodología") < tech_md.index("## 05 Hallazgos")
       < tech_md.index("## 06 Recomendaciones") < tech_md.index("RECO-D") and "- **Severidad:** `Alta` · **Estado:** `Confirmado`" in tech_md,
       "the downloaded Technical report opens with the cover, numbers the draft's sections around the localized findings and ends with its recommendations")
    q_old = urlencode({"tipo": "tecnico", "idioma": "en", "ledger": ledger.digest, "borrador": read_draft(ws_dir, "tecnico")[1]})
    old_md = request("/w/wsname19b/reporte.md", q_old)
    ok("REQ-RPT-050", old_md[1]["content-disposition"] == 'attachment; filename="wsname19b-reporte-tecnico-en.md"'
       and request("/w/other/reporte.md", urlencode({"idioma": "en", "ledger": read_ledger(root, "other").digest}))[1].get("content-disposition") == 'attachment; filename="other-reporte-en.md"',
       "with an explicit type the file name carries it; without one (and without a draft) the link and the name of spec 017 still work")
    save_draft(ws_dir, "tecnico", json.dumps({**tech_draft, "resumen": "CAMBIADO"}).encode(), read_draft(ws_dir, "tecnico")[1])
    changed = [request(f"/w/wsname19b/reporte.{ext}", q_old) for ext in ("md", "html", "imprimir")]
    bad_draft_sha = request("/w/wsname19b/reporte.md", urlencode({"tipo": "tecnico", "ledger": ledger.digest, "borrador": "zz"}))
    ok("REQ-RPT-050", all(r[0] == 409 and b"RESUMEN" not in r[2] for r in changed) and bad_draft_sha[0] == 409,
       "a download link bound to an older draft (or a malformed one) is a 409 with no file")
    save_draft(ws_dir, "tecnico", json.dumps(tech_draft).encode(), read_draft(ws_dir, "tecnico")[1])

    # ---- REQ-RPT-047 / 052: Executive carries no evidence; the HTML carries the brand as data:
    draft_t, draft_e = read_draft(ws_dir, "tecnico")[0], read_draft(ws_dir, "ejecutivo")[0]
    for lang in ("en", "es"):
        for tipo, draft in (("tecnico", draft_t), ("ejecutivo", draft_e)):
            html_doc = report_html(rows_now, lang, tipo, draft)
            data_urls = re.findall(r"url\(([^)]*)\)", html_doc)
            ok("REQ-RPT-052", len(data_urls) == 1 and data_urls[0] == f'"data:image/png;base64,{BRAND_PNG["horizontal-claro"]}"'.replace('"', "")
               and "img-src data:" in html_doc and "script-src" not in html_doc and "connect-src" not in html_doc
               and not re.search(r"<(?:script|img|a|link|iframe)\b|@import|https?://", html_doc) and "print-color-adjust:exact" in html_doc
               and 'role="img" aria-label="Logo por defecto"' in html_doc and html_doc == report_html(rows_now, lang, tipo, draft)
               and "wsname19b" not in html_doc and not re.search(r"20\d\d-\d\d-\d\d", html_doc),
               f"{tipo}/{lang} HTML: the black horizontal logo as the only data: URL, img-src data: the only addition to the inner CSP, no link, script or image tag, deterministic, no workspace name or date")
        exec_html = report_html(rows_now, lang, "ejecutivo", draft_e)
        ok("REQ-RPT-047", not any(c in exec_html for c in canaries) and "F-A" in exec_html and "IMPACT-A" in exec_html,
           f"{lang} Executive HTML (and so its print view) carry no evidence, command, artifact, repro, corroboration, summary or remediation, but the impact")


    # ---- REQ-RPT-051: hostile ledger and hostile draft
    hostile = " ".join(HOSTILE)
    hostile_draft = {k: hostile for k in draft_fields["tecnico"]}
    hostile_draft |= {k: "```\n" + hostile for k in ("resumen", "alcance")}
    hostile_rows = [{**rows[0], "title": hostile + " | `x` \n## inj", "target": hostile, "impact": hostile + "\n# h1"}]
    problems = []
    for tipo in ("tecnico", "ejecutivo"):
        draft = {k: v for k, v in hostile_draft.items() if k in draft_fields[tipo]}
        draft = {k: v.replace("\n", " ") if k in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion") else v for k, v in draft.items()}
        md_text = render_report(hostile_rows, "en", tipo, draft)
        unfenced = re.sub(r"(?ms)^(`{3,})\n.*?^\1\n", "", md_text)
        stripped = _CODE_SPAN.sub("C", unfenced)
        if any(t in stripped for t in ("<", "![", "](")) or "\n## inj" in unfenced:
            problems.append(("md", tipo))
        for doc in (report_html(hostile_rows, "en", tipo, draft), report_body_for(hostile_rows, "en", tipo, draft)):
            if markup_problems(doc) or "<script>alert(1)</script>" in doc:
                problems.append(("html", tipo))
    hostile_ws = make_workspace(root, "hostile", hostile_rows)
    hostile_ctx = Ctx(root, 4996, True)
    for tipo in ("tecnico", "ejecutivo"):
        data = json.dumps({k: v for k, v in hostile_draft.items() if k in draft_fields[tipo]}).encode()
        try:
            validate_draft(tipo, data)
        except Refusal:
            data = json.dumps({k: v for k, v in hostile_draft.items() if k in draft_fields[tipo] and k not in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion")}).encode()
        save_draft(hostile_ws, tipo, data, "ninguno")
    shown = [request("/w/hostile/reporte", urlencode({"tipo": t, "vista": v}), use=hostile_ctx)[2].decode() for t in ("tecnico", "ejecutivo") for v in ("documento", "md")]
    ok("REQ-RPT-051", not problems and not any(markup_problems(p, script=True) for p in shown) and all(p.count("<script") == 1 for p in shown) and all("&lt;script&gt;" in p for p in shown),
       f"hostile ledger and draft values: the Markdown leaves no markup outside spans and fences, the HTML and the pages escape everything (problems: {problems})")
    sockets = []
    original_connect, original_create = socket.socket.connect, socket.create_connection
    try:
        socket.socket.connect = lambda _s, address: sockets.append(address)
        socket.create_connection = lambda address, *_a, **_k: sockets.append(address)
        for tipo in ("tecnico", "ejecutivo"):
            q = urlencode({"tipo": tipo, "ledger": read_ledger(root, "hostile").digest, "borrador": read_draft(hostile_ws, tipo)[1]})
            for ext in ("md", "html", "imprimir"):
                request(f"/w/hostile/reporte.{ext}", q, use=hostile_ctx)
            request("/w/hostile/reporte", urlencode({"tipo": tipo}), use=hostile_ctx)
    finally:
        socket.socket.connect, socket.create_connection = original_connect, original_create
    ok("REQ-RPT-051", not sockets, "no view or download of a report opens a connection")

    check_template_text(ok, tmp, ctx, request)
    check_branded_documents(ok, tmp, ctx, request, post)

    # ---- REQ-RPT-053: the folding sidebar
    def barra(value, back="/w/wsname19b/reporte?tipo=ejecutivo", site="same-origin"):
        return post("/barra", {"barra": value, "volver": back}, site=site)
    def cookie_of(r): return [v for k, v in r[1].items() if k == "set-cookie"]
    folded, opened = barra("plegada"), barra("abierta")
    junk = [barra(v) for v in ("PLEGADA", "plegada; x", "", "x" * 300)]
    cross = barra("plegada", site="cross-site")
    ok("REQ-RPT-053", folded[0] == 303 and folded[1]["set-cookie"].startswith("gekko_barra=plegada;") and "HttpOnly" in folded[1]["set-cookie"]
       and "SameSite=Strict" in folded[1]["set-cookie"] and folded[1]["location"] == "/w/wsname19b/reporte?tipo=ejecutivo"
       and opened[1]["set-cookie"].startswith("gekko_barra=abierta;")
       and all(r[0] == 303 and "set-cookie" not in r[1] for r in junk) and "plegada" not in "".join(r[1].get("location", "") + r[2].decode() for r in junk)
       and cross[0] == 403 and "set-cookie" not in cross[1] and request("/barra")[0] == 404 and request("/barra", method="PUT")[0] == 405,
       "POST /barra sets gekko_barra only to plegada or abierta (HttpOnly, SameSite=Strict) and returns to the page; anything else sets nothing; a foreign origin is 403")
    back_ok = ["/w/ws/reporte", "/w/ws/reporte?tipo=ejecutivo&idioma=es", "/w/ws/f/1", "/w/ws/"]
    back_bad = ["/w/ws/reportes", "/w/../reporte", "//x", "/w/ws/reporte/x", "/w/a b/reporte"]
    ok("REQ-RPT-053", all(safe_back(b) == b for b in back_ok) and all(safe_back(b) == "/" for b in back_bad)
       and all(post("/tema", {"tema": "claro", "volver": b})[1]["location"] == b for b in back_ok[:2]),
       "the report page is a valid place to return to (also for the theme form), unrelated paths are not")
    cookie_pages = {v: request("/w/wsname19b/", extra={"Cookie": f"gekko_barra={v}"})[2].decode() for v in ("plegada", "abierta", "x", "plegada%20x", "")}
    html_tag = lambda body: re.search(r"<html[^>]*>", body).group(0)
    themed_bar = request("/", extra={"Cookie": "gekko_tema=oscuro; gekko_barra=plegada"})[2].decode()
    ok("REQ-RPT-053", 'class="barra-plegada"' in html_tag(cookie_pages["plegada"]) and 'class="barra-abierta"' in html_tag(cookie_pages["abierta"])
       and all("class=" not in html_tag(cookie_pages[v]) for v in ("x", "plegada%20x", ""))
       and 'class="tema-oscuro barra-plegada"' in html_tag(themed_bar),
       "the <html> class comes only from an exact cookie value, and shares the attribute with the theme")
    nav_names = {v: re.findall(r'<a class="nav-item"[^>]*>(.*?)</a>', cookie_pages[v]) for v in ("plegada", "abierta")}
    accessible = lambda inner: re.sub(r"<[^>]*>", "", re.sub(r'<span[^>]*aria-hidden="true"[^>]*>.*?</span>', "", inner)).strip()
    ok("REQ-RPT-053", all(names and all(accessible(n) for n in names) for names in nav_names.values())
       and "Plegar barra" in cookie_pages["abierta"] and "Desplegar barra" in cookie_pages["plegada"]
       and form_with(cookie_pages["abierta"], "/barra")["fields"].get("volver") == "/w/wsname19b/"
       and "width:70px" in CSS and "@media(min-width:1280px)" in CSS and ":root.barra-plegada" in CSS and ":root:not(.barra-abierta)" in CSS,
       "every navigation link keeps an accessible name folded and open, the toggle is a form, and the CSS folds to 70px with the default of D10")
    ws_bars = [re.search(r'<aside class="sidebar">.*?</aside>', request(p_)[2].decode(), re.S).group(0)
               for p_ in ("/w/wsname19b/", "/w/wsname19b/f/1", "/w/wsname19b/reporte", "/w/wsname19b/galeria", "/w/wsname19b/cobertura",
                          "/w/wsname19b/mapa", "/w/wsname19b/grafo", "/w/wsname19b/matriz")]
    index_bar = re.search(r'<aside class="sidebar">.*?</aside>', request("/")[2].decode(), re.S).group(0)
    back_a = lambda b: re.search(r'<a class="ws-back" href="/">(.*?)</a>', b)
    ok("REQ-RPT-053", all(back_a(b) and accessible(back_a(b).group(1)) == "Volver a Workspaces"
                          and b.find('class="brand"') < b.find('class="ws-back"') < b.find('<div class="ws-switch">') < b.find('<nav class="nav"')
                          and "Workspace actual" in b and 'href="/"' not in b.split('<nav class="nav"', 1)[1] and '<a class="ws-switch"' not in b
                          and 'href="/w/wsname19b/"' in b.split('<nav class="nav"', 1)[1] for b in ws_bars)
       and 'class="ws-back"' not in index_bar and "ws-switch" not in index_bar
       and re.search(r'<a class="nav-item" href="/" aria-current="page">.*?Workspaces</span></a>', index_bar)
       and ":root.barra-plegada .ws-back{justify-content:center" in CSS and ":root.barra-plegada .ws-switch" in CSS,
       "inside a workspace «Workspaces» is not a nav item: a separate «← Workspaces» control sits above the «Workspace actual» box (no longer a link) and the nav starts at «Hallazgos»; the index keeps «Workspaces» as its current nav item; folded, the back control is its arrow")

    # ---- REQ-RPT-054 / 017: the brand and the fonts in every page
    pages = [request(p, q)[2].decode() for p, q in (("/", ""), ("/w/wsname19b/", ""), ("/w/wsname19b/f/1", ""), ("/w/wsname19b/f/1", "editar=1"),
                                                      ("/w/wsname19b/reporte", "tipo=ejecutivo"), ("/w/wsname19b/reporte", "tipo=tecnico&vista=md"))]
    sidebar_html = [re.search(r'<aside class="sidebar">.*?</aside>', p, re.S).group(0) for p in pages]
    ok("REQ-RPT-054", all('class="brand-mark"' in s_ and 'class="brand-logo"' in s_ and not re.search(r">\s*G\s*<", s_) for s_ in sidebar_html)
       and all(not markup_problems(p, script=i >= 1) and not re.search(r"https?://", p) for i, p in enumerate(pages)) and "--logo:url(" in CSS and ".brand .brand-logo" in CSS,
       "the sidebar draws the kit's logo (open) or isotype (folded) from the CSS; no «G», no external resource, no script but the pinned one on the interactive pages")
    sub_form = "".join(_rviews.draft_form(Ctx(root, 4999, True), "ws", "ejecutivo", "es", {"cliente": "Cliente textarea"}, "x"))
    ok("REQ-RPT-017", sub_form.count("Contenido editorial") == 1, "the «Contenido editorial» panel shows even when an input value contains the word textarea (spec 028: was «Contenido editable»)")
    ok("REQ-RPT-017", short_date("2026-11-17T10:00:00Z") == "17 nov. 2026"
       and all(short_date(v) == dash(v) for v in ("2026-02-31", "0000-01-00", "2026-11-17<script>x</script>", "２０２６-１１-１７", None, {}, 7)),
       "short_date shows only a real ISO date (optionally with time); anything else falls back to the escaped dash() text")
    fonts = re.findall(r'@font-face\{font-family:"([^"]+)";src:url\("data:font/woff2;base64,([A-Za-z0-9+/=]+)"\)', CSS)
    michroma = base64.b64decode(dict(fonts).get("Michroma", ""))
    ok("REQ-RPT-054", sorted(f for f, _ in fonts) == ["Michroma", "Space Grotesk"] and michroma[:4] == b"wOF2"
       and hashlib.sha256(michroma).hexdigest() == "d71f1f9eed8b8636bcc7fa436027cd58014dc83f1501281f6edb5502c85f00c2"
       and "SIL OPEN FONT LICENSE" in (HERE / "OFL-Michroma.txt").read_text().upper()
       and '"Michroma"' in CSS.split(".overline{", 1)[1].split("}", 1)[0],
       f"Michroma ships as the fixed subset next to its licence, only on fixed uppercase text")
    ok("REQ-RPT-054", "script-src" not in CSP and "connect-src" not in CSP and "img-src 'self' data:" in CSP and "https:" not in CSP,
       "the CSP of the pages gains no script or connect source")

    # ---- REQ-RPT-054: no script on any new response; isolation between workspaces
    sweep = [post("/w/wsname19b/reporte/borrador", {**form_now["fields"], "accion": "previsualizar"}), post("/w/wsname19b/reporte/borrador", {**form_now["fields"], "ficha": "x"}),
             request("/w/wsname19b/reporte.md", "ledger=bad"), barra("plegada"), page_of("ejecutivo", "es"), page_of("tecnico", "es", vista="md")]
    # only the report-page responses (the preview and the two report views) carry the pinned script and its script-src (REQ-RPT-071)
    ok("REQ-RPT-054", all(not markup_problems(r[2].decode("utf-8", "replace"), script=i in (0, 4, 5)) and "localStorage" not in r[2].decode("utf-8", "replace")
                          and (r[2].decode("utf-8", "replace").count("<script") == (1 if i in (0, 4, 5) else 0))
                          and (r[1].get("content-security-policy", "") == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "wsname19b", r[2].decode("utf-8", "replace")) if i in (0, 4, 5) else "script-src" not in r[1].get("content-security-policy", "") and "connect-src" not in r[1].get("content-security-policy", ""))
                          for i, r in enumerate(sweep)),
       "spec 064b T5 (reglas 12 y 5, anotadas): preview, refused, stale, bar and report responses carry no event attribute or localStorage; only the three report-page responses carry the one pinned <script and its script-src, and each of them the exact connect-src of its hooks — the Markdown view its capture too, the rest with no connect source")
    after_other = state_of(other_dir)
    ok("REQ-RPT-048", before_other == after_other and request("/w/missing/reporte")[0] == 404 and not (root / "engagements" / "missing").exists()
       and request("/w/other/reporte", "tipo=ejecutivo")[0] == 200 and not (other_dir / ".gekko-web").exists(),
       "drafts saved in one workspace leave the ledger, tree and drafts of another byte for byte and an unknown workspace creates nothing")
    linked = root / "engagements" / "linked"
    linked.symlink_to(ws_dir)
    drafts_before = sha_of(drafts_dir / "tecnico.json")
    through_link = post("/w/linked/reporte/borrador", {**form_now["fields"], "resumen": "VIA-ENLACE", "accion": "guardar"})
    fresh = make_workspace(root, "fresh", [])
    (root / "engagements" / "linked2").symlink_to(fresh)
    through_fresh = post("/w/linked2/reporte/borrador", {**form_now["fields"], "resumen": "VIA-ENLACE", "accion": "guardar"})
    ok("REQ-RPT-048", through_link[0] == 409 and through_fresh[0] == 409 and sha_of(drafts_dir / "tecnico.json") == drafts_before
       and not (fresh / ".gekko-web").exists(),
       "a workspace that is a link answers exactly 409, never writes the other's drafts and creates no folder in it")
    crossed = [post("/w/wsname19b/reporte/borrador", {**form_now["fields"], "ficha": ticket(ctx, kind, "wsname19b", "tecnico", form_now["fields"]["visto"]), "accion": "guardar"})
               for kind in ("estado", "editar", "chat", "comentario")]
    ok("REQ-RPT-048", [r[0] for r in crossed] == [403] * 4, "a ticket of the state, edit, chat or comment forms never opens the draft form")
    planted_ws = make_workspace(root, "planted", [])
    (planted_ws / ".gekko-web" / "borradores" / "tecnico.json").mkdir(parents=True)
    planted_digest = read_ledger(root, "planted").digest
    planted_page = request("/w/planted/reporte", "tipo=tecnico")
    planted_down = [request("/w/planted/reporte.md", f"ledger={planted_digest}"), request("/w/planted/reporte.md", f"tipo=tecnico&ledger={planted_digest}")]
    ok("REQ-RPT-050", planted_page[0] == 200 and "No se pudo leer el borrador" in planted_page[2].decode() and [r[0] for r in planted_down] == [409, 409],
       "a draft planted as a directory is shown as a notice on the page and every Technical download, with or without tipo, gives 409")

    _check_cover(ok, page_of, request, root, rows)


def _check_cover(ok, page_of, request, root, rows) -> None:
    urlencode = urlencode_seq
    # ---- UI-r3: compact report page, document cover, state form labels
    ui_page = page_of("ejecutivo", "es")[2].decode()
    head_row = re.search(r'<div class="top-end">(.*?)<details class="settings"><summary aria-label="Ajustes"', ui_page, re.S)[1]  # spec 029 T1: the actions live in the one bar
    menu_mas = re.search(r'<details class="settings mas">.*?</details>', head_row, re.S)[0]
    bar_part = head_row.replace(menu_mas, "", 1)
    ok("REQ-RPT-021", head_row.count("<button") == 4 and bar_part.count("<button") == 3 and menu_mas.count("<button") == 1
       and 'class="button" href="/w/wsname19b/reporte.imprimir?' in bar_part
       and 'target="_blank" rel="noopener noreferrer"><svg' in bar_part and "Exportar PDF" in bar_part
       and ui_page.count(".pdf") == 1 and "PDF: " not in ui_page
       and head_row.count("<form") == 1 and head_row.count("</form>") == 1
       and menu_mas.count("<form") == 1 and menu_mas.count("</form>") == 1 and 'form="borrador"' not in menu_mas
       and '<form class="pdf-dl" method="post" action="/w/wsname19b/reporte.pdf" target="_blank" data-pdf-descarga>' in menu_mas
       and ">Descargar PDF (con índice)</button></form>" in menu_mas
       and head_row.count('form="borrador"') == 3 and bar_part.count('form="borrador"') == 3 and 'value="guardar"' in bar_part and 'value="previsualizar"' in bar_part
       and 'aria-label="Más acciones"' in menu_mas and ">Hallazgos</a>" not in head_row
       and ">Descargar Markdown (.md)</a>" in menu_mas and ">Descargar HTML (.html)</a>" in menu_mas
       and 'class="downloads"' not in ui_page and 'class="edit-bar"' not in ui_page and 'id="borrador"' in ui_page and "style=" not in ui_page
       and re.search(r'<div class="segmented"><a href="[^"]*">Técnico</a> <a href="[^"]*" aria-current="true">Ejecutivo</a></div>', ui_page)
       and '<details class="bloque" id="contenido"' in ui_page
       and 'id="procedencia"' in ui_page.split('class="paper"')[0] and "Estados del ledger" in ui_page.split('class="paper"')[0],
       "UI-r3: the header has Vista previa, Guardar borrador, one primary Exportar PDF and a «⋮» menu with Descargar PDF (con índice), Markdown and HTML; the three draft buttons outside the form submit it and the PDF form stays inside «⋮»; one segmented Técnico/Ejecutivo; Contenido editorial is a panel; provenance and ledger states sit in the Integridad panel")
    kb_ws = make_workspace(root, "kbws", [{**rows[0], "id": "F-KB", "kb": ["KB-CANARY-slug"]}])
    kb_digest = read_ledger(root, "kbws").digest
    kb_out = [request(f"/w/kbws/reporte.{ext}", urlencode({"tipo": t, "idioma": l, "ledger": kb_digest})) for ext in ("md", "html", "imprimir") for t in ("tecnico", "ejecutivo") for l in ("en", "es")]
    kb_pages = [request("/w/kbws/reporte", urlencode({"tipo": t, "vista": v}))[2].decode() for t in ("tecnico", "ejecutivo") for v in ("documento", "md")]
    kb_detail = request("/w/kbws/f/1")[2].decode()
    ok("REQ-RPT-022", all(r[0] == 200 and b"KB-CANARY" not in r[2] and b"KB:" not in r[2] for r in kb_out) and not any("KB-CANARY" in p for p in kb_pages)
       and "KB-CANARY-slug" in kb_detail, "UI-r3: a row with kb set reaches no Markdown, HTML, print view or report page, while the finding's Registro tab still shows it")
    cover = [request("/w/kbws/reporte.md", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": kb_digest}))[2].decode(),
             request("/w/kbws/reporte.html", urlencode({"tipo": "ejecutivo", "idioma": "es", "ledger": kb_digest}))[2].decode(),
             request("/w/kbws/reporte.imprimir", urlencode({"tipo": "tecnico", "idioma": "en", "ledger": kb_digest}))[2].decode()]
    ok("REQ-RPT-052", "INFORME TÉCNICO / kbws" in cover[0] and "`CONFIDENCIAL · BORRADOR`" in cover[0] and "- **Preparado para:** `Cliente no definido`" in cover[0]
       and not any(n in c for c in cover for n in ("Documento sujeto a revisión", "Document subject to review", "doc-note")) and "## 01 Hallazgos" in cover[0]
       and "INFORME EJECUTIVO / kbws" in cover[1] and "<dt>Período de evaluación</dt><dd>Pendiente de definir</dd>" in cover[1]
       and '<ul class="tiles"><li class="t-critical"><b>0</b><span>Críticas</span></li><li class="t-high"><b>1</b><span>Altas</span></li>' in cover[1]
       and "<h2><span class=\"num\">01</span>Hallazgos por severidad</h2>" in cover[1] and "<td>Alta</td>" in cover[1]
       and "TECHNICAL REPORT / kbws" in cover[2] and "<dt>Prepared for</dt><dd>Client not defined</dd>" in cover[2] and '<span class="num">01</span>Findings' in cover[2] and "<strong>Severity:</strong> High" in cover[2],
       "UI-r3: the cover (classification, eyebrow with the workspace, title, 2x2 data with defaults, review notice), numbered sections, severity tiles and localized labels in Markdown, HTML and the print view")
    state_page = request("/w/ws/f/1")[2].decode() if (root / "engagements" / "ws").exists() else request("/w/wsname19b/f/1")[2].decode()
    radios = re.findall(r'<input type="radio" name="estado" value="([a-z_]+)"[^>]*> ([^<]+)</label>', state_page)
    ok("REQ-RPT-039", radios == [("hypothesis", "Hipótesis"), ("triaged", "Triado"), ("confirmed", "Confirmado"), ("needs_validation", "Por validar"), ("refuted", "Refutado"), ("remediated", "Remediado")]
       and '<div class="state-actions"><button type="submit">Guardar estado</button><a class="button button-secondary"' in state_page and ">Cancelar</a>" in state_page,
       "UI-r3: the status radios read in Spanish while submitting the ledger values; Guardar estado sits in a flex row next to Cancelar, not as a full-width button")
    ok("REQ-RPT-021", ui_page.index('id="procedencia"') < ui_page.index('class="paper"') and 'id="procedencia"' not in ui_page.split('class="report-col report-right"', 1)[0]
       and '<div class="paper" role="region" aria-label="Vista previa · A4">' in ui_page and "paper-head" not in ui_page and ui_page.count("hallazgos incluidos de") == 1
       and ".report-left{position:relative;width:40cqw;min-width:320px;max-width:calc(100cqw - 406px);resize:horizontal" in CSS and ".draft-form ::placeholder{color:var(--faint)}" in CSS,
       "UI-r3 review: provenance sits before the sheet, out of the editor (spec 029 T2), so the sheet starts clean, the sheet's region names the paper (spec 029 T3: no paper-head, an aria-label; the count is in the bar of the preview, said once), "
       "the editor column is resizable with only technical minimums (spec 029 D3) and placeholders read faint")
    steps = finding_html({"id": "F-9", "title": "t", "status": "confirmed", "severity": "high", "repro": ["uno <b>", "dos"]}, "es")
    ok("REQ-RPT-051", steps.count("Repro") == 1 and "<ol><li>uno &lt;b&gt;</li><li>dos</li></ol>" in steps,
       "UI-r3 review: the repro steps are one escaped ordered list under a single label")
    ok("REQ-RPT-039", ".assistant{display:flex;flex-direction:column;gap:18px;padding:22px;min-width:0}" in CSS and "overflow:hidden}.chat-log{flex:1 1 auto;min-height:0;max-height:none;overflow:auto}.chat-log>*,.composer{flex:none}" in CSS
       and ".flash{overflow:hidden;animation:flash" in CSS and "#estado fieldset label{display:flex;align-items:center;gap:8px;color:var(--text)}" in CSS
       and short_stamp("2026-11-17T19:32:00Z") == "17 nov. 2026 19:32 UTC" and short_stamp("2026-11-17T19:32:00+02:00") == "17 nov. 2026 19:32 +02:00",
       "UI-r3 review: the chat keeps its own scroll with a fixed composer, the flash clips while it collapses, the state radios use the UI font and the short time names its zone")
