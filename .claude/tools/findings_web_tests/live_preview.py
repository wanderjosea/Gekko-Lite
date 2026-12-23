"""Preview refresh, capture insertion and fallback to native submission."""
from __future__ import annotations

import dataclasses
import html
import html.parser
import http.client
import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from findings import (
    DRAFT_FIELD_MAX, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_LIVE, GALLERY_MAX_SIDE, TEMPLATES_DIR,
    gallery_upload, load_templates, prepare_images, read_gallery, validate_draft,
)
from findings_fixtures import selftest_jpeg, selftest_png
from findings_web import make_server
from findings_web_pkg import chrome as _chrome, core as _core, report_views as _rviews
from findings_web_pkg.chrome import PAGE_JS, PAGE_JS_HASH, VIEW_CSP_JS, VIEW_CSS
from findings_web_pkg.core import (
    CAPTURE_MAX_BODY, Ctx, DRAFT_MAX_BODY, MAX_BODY, PLANTILLA_MAX_BODY, body_limit, ticket,
)
from findings_web_pkg.plantillas_views import PLANTILLA_BUTTONS
from findings_web_pkg.report_views import DRAFT_BUTTONS, FRASES_CAPTURA, read_draft, save_draft

from .browser import JARGON_064, NODE_DOM_STUB
from .markup import form_with, forms_of, markup_problems, strip_page_js
from .processes import running_server
from .support import CONECTA, SAME_ORIGIN, make_workspace, request, urlencode_seq


def selftest_spec064b(ok, tmp: Path) -> None:
    """Spec 064b: server-side fragment preview and pasted capture cases (REQ-RPT-107/-108)."""
    _selftest_spec064b_t6_matrix(ok)
    root = tmp / "spec064b-t2"
    row = {"id": "F-T2", "title": "Synthetic T2 row", "severity": "low", "status": "confirmed",
           "target": "192.0.2.10", "evidence": {"command": "synthetic", "output": "synthetic"},
           "corroboration": "second synthetic signal"}
    make_workspace(root, "w64bt2", [row])
    ledger_path = root / "engagements/w64bt2/findings.jsonl"
    ctx = Ctx(root, 4994, True, secret=b"0" * 32)
    status, _, report = request(ctx, "/w/w64bt2/reporte", "tipo=tecnico&idioma=es")
    form = form_with(report, "/reporte/borrador")
    assert status == 200 and form is not None, "T2 synthetic report form unavailable"
    fields = {**form["fields"], "accion": "previsualizar", "resumen": "x" * (DRAFT_FIELD_MAX + 1)}
    answer = request(ctx, "/w/w64bt2/reporte/fragmento", method="POST", body=urlencode_seq(fields).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-107", answer[0] == 422 and answer[2] == "",
       "an invalid draft sent to the preview-fragment route returns a bodyless 422")

    # T2 red catalog: all test inputs are synthetic and confined to this selftest root.
    import hashlib, os
    from findings_web_pkg import plantillas_views as _pv

    preview_fields = {**form["fields"], "accion": "previsualizar"}

    def headers_ok(result, ctype=None):
        h = result[1]
        return (h.get("x-content-type-options") == "nosniff" and h.get("cache-control") == "no-store"
                and h.get("cross-origin-resource-policy") == "same-origin"
                and h.get("content-security-policy") == "default-src 'none'; frame-ancestors 'none'"
                and not any(k.lower().startswith("access-control-") for k in h)
                and (ctype is None or h.get("content-type") == ctype))

    def fragment(fields, path="/w/w64bt2/reporte/fragmento", use=ctx, extra=None):
        return request(use, path, method="POST", body=urlencode_seq(fields).encode(), extra={**SAME_ORIGIN, **(extra or {})})

    def multipart(parts, boundary="T2BOUNDARY"):
        body = bytearray()
        for name, value, filename in parts:
            body.extend(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"".encode())
            if filename is not None:
                body.extend(f"; filename=\"{filename}\"".encode())
            body.extend(b"\r\n")
            if filename is not None:
                body.extend(b"Content-Type: application/octet-stream\r\n")
            body.extend(b"\r\n")
            body.extend(value if isinstance(value, bytes) else str(value).encode())
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode())
        return bytes(body), f"multipart/form-data; boundary={boundary}"

    # Button allowlist, strict form parsing, common POST defenses, workspace refusal, body caps.
    before_files = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in (root / "engagements/w64bt2/findings.jsonl",)}
    bad_buttons = fragment({**form["fields"], "accion": "previsualizar", "elegir": "ninguno"})
    bad_action = fragment({**form["fields"], "accion": "guardar"})
    bad_utf8 = request(ctx, "/w/w64bt2/reporte/fragmento", method="POST", body=b"\xff", extra=SAME_ORIGIN)
    foreign_host = request(ctx, "/w/w64bt2/reporte/fragmento", method="POST", body=b"", extra={**SAME_ORIGIN, "Host": "elsewhere.invalid"})
    foreign_fetch = fragment(preview_fields, extra={"Sec-Fetch-Site": "cross-site"})
    foreign_origin = fragment(preview_fields, extra={"Origin": "http://elsewhere.invalid"})
    null_origin = fragment(preview_fields, extra={"Origin": "null"})
    too_long = request(dataclasses.replace(ctx, too_long=True), "/w/w64bt2/reporte/fragmento", method="POST", body=b"", extra=SAME_ORIGIN)
    missing_ticket_fields = dict(preview_fields); missing_ticket_fields.pop("ficha", None)
    fake_ticket_fields = {**preview_fields, "ficha": "0" * 64}
    other_form_fields = {**preview_fields, "ficha": ticket(ctx, "galeria", "w64bt2")}
    other_ws_ctx = Ctx(root, 4994, True, secret=b"0" * 32)
    wrong_workspace_fields = {**preview_fields, "ficha": ticket(other_ws_ctx, "borrador", "otro", "tecnico", "0" * 64, "ninguno")}
    nonexistent = fragment(preview_fields, path="/w/no-existe/reporte/fragmento")
    linked_name = "w64blink"
    (root / "engagements" / linked_name).symlink_to(root / "engagements" / "w64bt2", target_is_directory=True)
    linked = fragment(preview_fields, path=f"/w/{linked_name}/reporte/fragmento")
    oversized = request(dataclasses.replace(ctx, too_long=True), "/w/w64bt2/reporte/fragmento", method="POST", body=b"", extra={**SAME_ORIGIN, "Content-Length": str(DRAFT_MAX_BODY + 1)})
    bad_methods = [request(ctx, "/w/w64bt2/reporte/fragmento", method=m, extra=SAME_ORIGIN) for m in ("GET", "OPTIONS", "PUT", "DELETE")]
    ok("REQ-RPT-019", bad_buttons[0] == 400 and bad_action[0] == 400 and bad_utf8[0] == 400
       and foreign_host[0] == foreign_fetch[0] == foreign_origin[0] == null_origin[0] == 403
       and too_long[0] == oversized[0] == 413
       and fragment(missing_ticket_fields)[0] == 403
       and fragment(fake_ticket_fields)[0] == fragment(other_form_fields)[0] == fragment(wrong_workspace_fields)[0] == 403
       and nonexistent[0] == 404 and linked[0] == 409
       and [x[0] for x in bad_methods] == [404, 405, 405, 405]
       and hashlib.sha256((root / "engagements/w64bt2/findings.jsonl").read_bytes()).hexdigest() == before_files[root / "engagements/w64bt2/findings.jsonl"]
       and body_limit("/w/w64bt2/reporte/fragmento") == DRAFT_MAX_BODY
       and all(x[0] in (403, 405, 413) and "connect-src" not in x[1].get("content-security-policy", "") for x in (foreign_fetch, too_long, *bad_methods[1:])),
       "fragment POST keeps common host/origin/fetch/body/ticket/workspace/method defenses, rejects non-preview buttons, and writes nothing")

    # Every response produced by the new handlers is bodyless on refusal with the fixed fragment headers.
    invalid_422 = answer
    assert invalid_422[0] == 422
    ok("REQ-RPT-107", headers_ok(invalid_422) and headers_ok(nonexistent) and headers_ok(linked)
       and headers_ok(bad_utf8) and headers_ok(fragment(fake_ticket_fields)) and headers_ok(bad_buttons)
       and headers_ok(too_long) is False,
       "fragment handler refusals have fixed CSP, nosniff, no-store, same-origin CORP and no CORS; pre-route 413 keeps base CSP")

    # Invalid but syntactically valid draft reaches the route; a valid preview without T3 parts is a bodyless 409.
    preview_without_frame = {k: v for k, v in preview_fields.items() if k != "marco"}
    valid_preview = fragment(preview_without_frame)
    with mock.patch.object(_rviews, "report_route", return_value=(200, [], b"ok")) as report_route_spy:
        no_parts = fragment(preview_fields)
    base_ctx = ctx
    template_page = request(ctx, "/plantillas")
    ok("REQ-RPT-107", valid_preview[0] == 409 and valid_preview[2] == ""
       and no_parts[0] == 409 and no_parts[2] == "" and report_route_spy.called and template_page[0] == 200
       and base_ctx.partes is None and headers_ok(no_parts) and headers_ok(valid_preview),
       "fragment returns bodyless 409 when T3 has not supplied parts, and request-local parts never leak into the base context")

    # A local template uses only the isolated XDG library; the fragment handler must not open engagement files.
    xdg = Path(os.environ["XDG_CONFIG_HOME"])
    local_dir = xdg / "gekko" / "plantillas"
    local_dir.mkdir(parents=True, exist_ok=True)
    local_data = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    local_data["etiqueta"] = "Local T2"
    local_data["markdown"] = True
    (local_dir / "local64b.json").write_text(json.dumps(local_data, ensure_ascii=False), encoding="utf-8")
    draft_path = root / "engagements/w64bt2/.gekko-web/borradores/tecnico.json"
    draft_path.parent.mkdir(parents=True, exist_ok=True)
    draft_path.write_text(json.dumps({"resumen": "Prosa sintética inicial"}), encoding="utf-8")
    status, _, report = request(ctx, "/w/w64bt2/reporte", "tipo=tecnico&idioma=es")
    form = form_with(report, "/reporte/borrador")
    assert status == 200 and form is not None, "T3 refreshed report form unavailable after local template and prose fixtures"
    preview_fields = {**form["fields"], "accion": "previsualizar"}
    preview_without_frame = {k: v for k, v in preview_fields.items() if k != "marco"}
    local_editor = request(ctx, "/w/w64bt2/plantillas/editar/local64b")
    local_form = form_with(local_editor[2], "/w/w64bt2/plantillas/editar/local64b")
    assert local_editor[0] == 200 and local_form is not None, "T2 local template editor fixture unavailable"
    local_fields = {**local_form["fields"], "accion": "previsualizar"}
    local_fields_without_frame = {k: v for k, v in local_fields.items() if k != "marco"}
    template_too_long = request(dataclasses.replace(ctx, too_long=True), "/plantillas/fragmento/local64b", method="POST", body=b"", extra=SAME_ORIGIN)
    template_prefixed_too_long = request(dataclasses.replace(ctx, too_long=True), "/w/w64bt2/plantillas/fragmento/local64b", method="POST", body=b"", extra=SAME_ORIGIN)
    draft_extra_buttons = [fragment({**preview_fields, button: "x"})[0] for button in DRAFT_BUTTONS[1:]]
    template_extra_buttons = [fragment({**local_fields, button: "x"}, path="/w/w64bt2/plantillas/fragmento/local64b")[0]
                              for button in PLANTILLA_BUTTONS[1:]]
    with mock.patch.object(_pv, "read_draft", side_effect=AssertionError("read_draft called from template fragment")), \
         mock.patch.object(_pv, "read_ledger", side_effect=AssertionError("read_ledger called from template fragment")), \
         mock.patch.object(_pv, "locate_workspace", side_effect=AssertionError("locate_workspace called from template fragment")):
        local_fragment = fragment(local_fields_without_frame, path="/w/w64bt2/plantillas/fragmento/local64b")
        local_fragment_prefixed = fragment(local_fields_without_frame, path="/plantillas/fragmento/local64b")
    ok("REQ-RPT-107", local_fragment[0] == local_fragment_prefixed[0] == 409
       and local_fragment[2] == local_fragment_prefixed[2] == ""
       and headers_ok(local_fragment) and headers_ok(local_fragment_prefixed)
       and body_limit("/plantillas/fragmento/local64b") == PLANTILLA_MAX_BODY
       and body_limit("/w/w64bt2/plantillas/fragmento/local64b") == PLANTILLA_MAX_BODY
       and template_too_long[0] == template_prefixed_too_long[0] == 413
       and all("connect-src" not in r[1].get("content-security-policy", "") for r in (template_too_long, template_prefixed_too_long)),
       "local template fragment, with and without workspace prefix, reaches the handler, refuses empty parts without reading engagement files, and uses the template body cap")
    template_path = local_dir / "local64b.json"
    tracked = (ledger_path.read_bytes(), ledger_path.stat().st_mtime_ns, template_path.read_bytes(),
               draft_path.read_bytes(), draft_path.stat().st_mtime_ns)
    gallery_path = root / "engagements/w64bt2/evidencia/galeria.jsonl"
    with mock.patch.object(_rviews, "save_draft") as save_draft_spy, \
         mock.patch.object(_rviews, "save_brand_choice") as save_brand_spy, \
         mock.patch.object(_pv, "save_template") as save_template_spy:
        report_no_write = fragment(preview_without_frame)
        template_no_write = fragment(local_fields_without_frame, path="/w/w64bt2/plantillas/fragmento/local64b")
    ok("REQ-RPT-107", DRAFT_BUTTONS == ("accion", "elegir", "mover", "usar_papel", "usar_vista", "usar_artefactos", "usar_logo")
       and PLANTILLA_BUTTONS == ("accion", "mover", "agregar", "quitar", "aplicar", "soltar")
       and draft_extra_buttons == [400] * len(DRAFT_BUTTONS[1:]) and template_extra_buttons == [400] * len(PLANTILLA_BUTTONS[1:])
       and report_no_write[0] == template_no_write[0] == 409
       and not save_draft_spy.called and not save_brand_spy.called and not save_template_spy.called
       and (ledger_path.read_bytes(), ledger_path.stat().st_mtime_ns, template_path.read_bytes(),
            draft_path.read_bytes(), draft_path.stat().st_mtime_ns) == tracked
       and not gallery_path.exists(),
       "fragment routes accept only previsualizar and do not call draft, brand or template writers or change local files")

    httpd = make_server(root, 0)
    with running_server(httpd):
        def http_call(method, path, data=b""):
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            try:
                headers = {"Host": f"127.0.0.1:{httpd.server_address[1]}"}
                if method == "POST":
                    headers.update({"Origin": f"http://127.0.0.1:{httpd.server_address[1]}", "Sec-Fetch-Site": "same-origin",
                                    "Content-Type": "application/x-www-form-urlencoded"})
                conn.request(method, path, body=data, headers=headers)
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()
        report_get = http_call("GET", "/w/w64bt2/reporte?tipo=tecnico&idioma=es")
        report_form = form_with(report_get[1].decode("utf-8"), "/reporte/borrador")
        template_get = http_call("GET", "/w/w64bt2/plantillas/editar/local64b")
        template_form = form_with(template_get[1].decode("utf-8"), "/w/w64bt2/plantillas/editar/local64b")
        real_preview_fields = {**report_form["fields"], "accion": "previsualizar"} if report_form else {}
        real_template_fields = {**template_form["fields"], "accion": "previsualizar"} if template_form else {}
        real_report = http_call("POST", "/w/w64bt2/reporte/fragmento", urlencode_seq(real_preview_fields).encode())
        real_native = http_call("POST", "/w/w64bt2/reporte/borrador", urlencode_seq(real_preview_fields).encode())
        real_templates = http_call("POST", "/w/w64bt2/plantillas/fragmento/local64b", urlencode_seq(real_template_fields).encode())
        real_template_native = http_call("POST", "/w/w64bt2/plantillas/editar/local64b", urlencode_seq(real_template_fields).encode())
        real_template_cross_prefix = http_call("POST", "/plantillas/fragmento/local64b", urlencode_seq(real_template_fields).encode())
        actual = (report_get[0], template_get[0], real_report[0], real_native[0], real_templates[0], real_template_cross_prefix[0],
                  real_report[1] in real_native[1], real_templates[1] in real_template_native[1],
                  httpd.base_ctx.partes)
        expected = (200, 200, 200, 200, 200, 409, True, True, None)
        ok("REQ-RPT-107", actual == expected,
           f"the real ThreadingHTTPServer issues its own tickets, returns each fragment within its native preview, and leaves base_ctx.partes empty; actual={actual}, expected={expected}")

    # T3: the frame is a stable canonical page hash; only the preview sheet and operator-written field values vary.
    frame = preview_fields.get("marco", "")
    has_frame = isinstance(frame, str) and re.fullmatch(r"[0-9a-f]{64}", frame) is not None
    safe_frame_fields = {**preview_fields, "marco": frame if has_frame else "0" * 64, "resumen": "Texto nuevo de prueba"}
    document_fragment = fragment(safe_frame_fields)
    document_native = request(ctx, "/w/w64bt2/reporte/borrador", method="POST", body=urlencode_seq(safe_frame_fields).encode(), extra=SAME_ORIGIN)
    hostile_values = ["<input type=\"hidden\" name=\"visto\" value=\"0\">", "</textarea>"]
    hostile_results = [fragment({**safe_frame_fields, "resumen": value}) for value in hostile_values]
    changed_hidden = fragment({**safe_frame_fields, "papel": "carta" if safe_frame_fields.get("papel") != "carta" else "a4"})
    wrong_frame = fragment({**safe_frame_fields, "marco": "1" * 64 if frame != "1" * 64 else "2" * 64})
    no_leak = all(result[0] == 409 and result[2] == "" and frame not in result[2] for result in (wrong_frame, changed_hidden))
    ok("REQ-RPT-107", has_frame and document_fragment[0] == 200
       and document_fragment[1].get("content-type") == "text/html; charset=utf-8"
       and document_fragment[2] in document_native[2] and document_native[2].count(document_fragment[2]) == 1
       and all(result[0] == 200 for result in hostile_results)
       and changed_hidden[0] == wrong_frame[0] == 409 and no_leak,
       f"T3 frame permits a text-only delta, ignores hostile textarea echoes, and rejects altered hidden state or frame; actual={(has_frame, document_fragment[0], document_native[0], [x[0] for x in hostile_results], changed_hidden[0], wrong_frame[0])}")

    read_control = fragment(preview_fields)
    with mock.patch.object(_core, "read_ledger", wraps=_core.read_ledger) as read_ledger_spy, \
         mock.patch.object(_rviews, "read_draft", wraps=_rviews.read_draft) as read_draft_spy, \
         mock.patch.object(_rviews, "report_figures", wraps=_rviews.report_figures) as captures_spy, \
         mock.patch.object(_rviews, "render_report", wraps=_rviews.render_report) as render_spy, \
         mock.patch.object(_rviews, "report_html", wraps=_rviews.report_html) as report_html_spy, \
         mock.patch.object(_rviews, "read_gallery", wraps=_rviews.read_gallery) as read_gallery_spy:
        request(ctx, "/w/w64bt2/reporte", "tipo=local64b&idioma=es&vista=md")
        read_counts = (read_ledger_spy.call_count, read_draft_spy.call_count, captures_spy.call_count,
                       render_spy.call_count, report_html_spy.call_count, read_gallery_spy.call_count)
    ok("REQ-RPT-107", read_control[0] == 200 and read_counts == (1, 1, 2, 2, 1, 1),
       f"T3 serves the unmodified fragment and assembles the Markdown GET without duplicating measured reads/render work; fragment={read_control[0]}, counts={read_counts}, expected={(1, 1, 2, 2, 1, 1)}")

    # A GET and its native preview share the same canonical frame. The Markdown path also must serve its own fragment.
    doc_get = request(ctx, "/w/w64bt2/reporte", "tipo=tecnico&idioma=es&vista=documento")
    doc_get_form = form_with(doc_get[2], "/reporte/borrador")
    doc_get_fields = {**doc_get_form["fields"], "accion": "previsualizar"} if doc_get_form else {}
    doc_get_fragment = fragment(doc_get_fields)
    md_get = request(ctx, "/w/w64bt2/reporte", "tipo=tecnico&idioma=es&vista=md")
    md_form = form_with(md_get[2], "/reporte/borrador")
    md_fields = {**md_form["fields"], "accion": "previsualizar"} if md_form else {}
    md_fragment = fragment(md_fields)
    md_native = request(ctx, "/w/w64bt2/reporte/borrador", method="POST", body=urlencode_seq(md_fields).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-107", doc_get_fragment[0] == md_fragment[0] == md_native[0] == 200
       and doc_get_fragment[2] in request(ctx, "/w/w64bt2/reporte/borrador", method="POST", body=urlencode_seq(doc_get_fields).encode(), extra=SAME_ORIGIN)[2]
       and md_fragment[2] in md_native[2] and md_native[2].count(md_fragment[2]) == 1,
       "T3 frame returns exactly the sheet substring for GET/native preview in Documento and Markdown")

    local_text_key = next((key for key in local_fields if key == "es-subtitulo"), None)
    local_changed = {**local_fields, local_text_key: "Texto local alternativo"} if local_text_key else dict(local_fields)
    local_fragment_changed = fragment(local_changed, path="/w/w64bt2/plantillas/fragmento/local64b")
    local_native_changed = request(ctx, "/w/w64bt2/plantillas/editar/local64b", method="POST", body=urlencode_seq(local_changed).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-107", local_text_key is not None and local_fragment_changed[0] == 200
       and local_fragment_changed[2] in local_native_changed[2] and local_native_changed[2].count(local_fragment_changed[2]) == 1,
       "T3 template fragment returns the exact sheet substring of the native preview after a text-only edit")
    english = {**local_changed, "idioma": "en", "en-subtitulo": "Unsaved English subtitle"}
    english_fragment = fragment(english, path="/w/w64bt2/plantillas/fragmento/local64b")
    english_page = request(ctx, "/w/w64bt2/plantillas/editar/local64b", method="POST", body=urlencode_seq(english).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-107", english_fragment[0] == english_page[0] == 200 and english_fragment[2] in english_page[2]
       and "Unsaved English subtitle" in english_fragment[2] and "Texto local alternativo" not in english_fragment[2]
       and "Sample report" in english_fragment[2] and "Reporte de ejemplo" not in english_fragment[2]
       and 'value="Texto local alternativo"' in english_page[2]
       and "data-sin-guardar" in form_with(english_page[2], "/plantillas/editar/local64b")["attrs"],
       "switching the preview language reuses the frame and keeps pending edits in both languages")

    report_path = "/w/w64bt2/reporte"
    report_query = "idioma=es&tipo=tecnico&vista=xyz"
    original_report = request(ctx, report_path, report_query)
    report_editor = form_with(original_report[2], "/reporte/borrador")["fields"]
    report_link = form_with(original_report[2], "/tema")["fields"]["volver"]
    report_refresh = fragment({**report_editor, "accion": "previsualizar", "resumen": "Texto nuevo de prueba"})

    template_url = "/plantillas/editar/local64b"
    template_query = "fuente=t3"
    original_template = request(ctx, template_url, template_query)
    template_editor = form_with(original_template[2], template_url)["fields"]
    template_link = form_with(original_template[2], "/tema")["fields"]["volver"]
    template_refresh = fragment({**template_editor, "accion": "previsualizar", "es-subtitulo": "Texto local alternativo"},
                                path="/plantillas/fragmento/local64b")
    ok("REQ-RPT-107", original_report[0] == original_template[0] == report_refresh[0] == template_refresh[0] == 200
       and report_editor["vista"] == "documento" and report_link == f"{report_path}?{report_query}"
       and template_link == f"{template_url}?{template_query}",
       "T3 normalize the return link only in the frame; actual return links and fragment statuses: "
       f"{(report_link, template_link, report_refresh[0], template_refresh[0])}")

    # The accepted seven-piece set is exact; outside state changes and an altered submitted frame must still conflict.
    ok("REQ-RPT-107", getattr(_rviews, "MARCO_CANONICO", None) == ("hoja", "huella", "valores", "estado", "filas", "volver", "capturas"),
       "T3 MARCO_CANONICO keeps exactly the seven approved frame pieces")
    ledger_control = fragment(safe_frame_fields)
    ledger_file = root / "engagements/w64bt2/findings.jsonl"
    ledger_file.write_text(ledger_file.read_text(encoding="utf-8") + json.dumps({"id": "F-T3-2", "title": "Synthetic changed row",
        "severity": "low", "status": "confirmed", "target": "192.0.2.11", "corroboration": "synthetic"}) + "\n", encoding="utf-8")
    ledger_changed = fragment(safe_frame_fields)
    ok("REQ-RPT-107", ledger_control[0] == 200 and ledger_changed[0] == 409 and ledger_changed[2] == "" and headers_ok(ledger_changed),
       f"T3 frame serves the unmodified payload, then refuses an external ledger digest change; actual={(ledger_control[0], ledger_changed[0])}, expected={(200, 409)}")

    fresh_after_ledger = request(ctx, "/w/w64bt2/reporte", "tipo=tecnico&idioma=es")
    fresh_form = form_with(fresh_after_ledger[2], "/reporte/borrador")
    fresh_fields = {**fresh_form["fields"], "accion": "previsualizar"} if fresh_form else {}
    draft_control = fragment(fresh_fields)
    synthetic_draft = root / "engagements/w64bt2/.gekko-web/borradores/tecnico.json"
    synthetic_draft.parent.mkdir(parents=True, exist_ok=True)
    synthetic_draft.write_text("{}", encoding="utf-8")
    draft_changed = fragment(fresh_fields)
    ok("REQ-RPT-107", draft_control[0] == 200 and draft_changed[0] == 409 and draft_changed[2] == "" and headers_ok(draft_changed),
       f"T3 frame serves the unmodified payload, then refuses an external saved-draft digest change; actual={(draft_control[0], draft_changed[0])}, expected={(200, 409)}")

    template_control = fragment(local_fields, path="/w/w64bt2/plantillas/fragmento/local64b")
    current_template_data = json.loads(template_path.read_text(encoding="utf-8"))
    current_template_data["etiqueta"] = "Local T3 replacement"
    template_path.write_text(json.dumps(current_template_data, ensure_ascii=False), encoding="utf-8")
    template_changed = fragment(local_fields, path="/w/w64bt2/plantillas/fragmento/local64b")
    ok("REQ-RPT-107", template_control[0] == 200 and template_changed[0] == 409 and template_changed[2] == "" and headers_ok(template_changed),
       f"T3 template fragment serves the unmodified payload, then refuses a changed library-template hash; actual={(template_control[0], template_changed[0])}, expected={(200, 409)}")

    # A second workspace proves parts are request-local even when fragments are consecutive.
    make_workspace(root, "w64bt3", [{"id": "F-T3-X", "title": "Other synthetic workspace", "severity": "low", "status": "confirmed",
                                     "target": "192.0.2.12", "corroboration": "synthetic"}])
    ctx_other = dataclasses.replace(ctx, secret=b"3" * 32)
    other_get = request(ctx_other, "/w/w64bt3/reporte", "tipo=tecnico&idioma=es")
    other_form = form_with(other_get[2], "/reporte/borrador")
    other_fields = {**other_form["fields"], "accion": "previsualizar"} if other_form else {}
    own_fragment = fragment(other_fields, path="/w/w64bt3/reporte/fragmento", use=ctx_other)
    own_page = request(ctx_other, "/w/w64bt3/reporte", "tipo=tecnico&idioma=es")
    first_page = request(ctx, "/w/w64bt2/reporte", "tipo=tecnico&idioma=es")
    ok("REQ-RPT-107", own_fragment[0] == 200 and "Other synthetic workspace" in own_fragment[2]
       and "Synthetic T2 row" not in own_fragment[2] and "Other synthetic workspace" in own_page[2]
       and "Other synthetic workspace" not in first_page[2] and "Synthetic T2 row" in first_page[2],
       "T3 consecutive workspace fragments return only their own sheet and both pages retain distinct fixtures")

    # AC7 capture endpoint: inline multipart construction keeps this single-call test independent of nested helpers.
    cap_path = "/w/w64bt2/reporte/captura"
    cap_ticket = ticket(ctx, "captura", "w64bt2")
    draft_file = root / "engagements/w64bt2/.gekko-web/borradores/tecnico.json"
    before_draft = hashlib.sha256(draft_file.read_bytes()).hexdigest() if draft_file.exists() else None
    ledger_before = (hashlib.sha256(ledger_path.read_bytes()).hexdigest(), ledger_path.stat().st_mtime_ns)

    def capture(parts, use=ctx, extra=None, too_long=False):
        body, ctype = multipart(parts)
        return request(dataclasses.replace(use, too_long=too_long), cap_path, method="POST", body=body,
                       extra={**SAME_ORIGIN, "Content-Type": ctype, **(extra or {})})

    png = selftest_png(1, 1)
    jpeg = selftest_jpeg(1, 1)
    png_post = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")])
    jpeg_post = capture([("ficha", cap_ticket, None), ("archivo", jpeg, "screen.jpg")])
    ok("REQ-RPT-108", png_post[0] == jpeg_post[0] == 200 and re.fullmatch(r"[0-9a-f]{64}", png_post[2])
       and re.fullmatch(r"[0-9a-f]{64}", jpeg_post[2]) and headers_ok(png_post, "text/plain; charset=utf-8")
       and headers_ok(jpeg_post, "text/plain; charset=utf-8")
       and (hashlib.sha256(ledger_path.read_bytes()).hexdigest(), ledger_path.stat().st_mtime_ns) == ledger_before
       and (hashlib.sha256(draft_file.read_bytes()).hexdigest() if draft_file.exists() else None) == before_draft,
       "one PNG or JPEG per capture stores only its sha, with fixed plain-text headers and no ledger or draft write")
    saved_png = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")])
    entries_after_png = read_gallery(root / "engagements/w64bt2")
    from findings_pkg.images import image_name
    stored_png = root / "engagements/w64bt2/evidencia" / image_name(png_post[2], "image/png")
    duplicate_mtime = stored_png.stat().st_mtime_ns
    duplicate = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")])
    ok("REQ-RPT-108", saved_png[0] == duplicate[0] == 200 and saved_png[2] == duplicate[2] == png_post[2]
       and stored_png.stat().st_mtime_ns == duplicate_mtime
       and read_gallery(root / "engagements/w64bt2").live == entries_after_png.live,
       "re-upload returns the same hash and does not rewrite or duplicate the gallery entry")

    bad_svg = capture([("ficha", cap_ticket, None), ("archivo", b"<svg xmlns='http://www.w3.org/2000/svg'/>", "x.svg")])
    html_png = capture([("ficha", cap_ticket, None), ("archivo", b"<html>no</html>", "x.png")])
    huge_image = capture([("ficha", cap_ticket, None), ("archivo", b"x" * (GALLERY_IMAGE_MAX_BYTES + 1), "x.png")])
    wide_image = capture([("ficha", cap_ticket, None), ("archivo", selftest_png(GALLERY_MAX_SIDE + 1, 1), "wide.png")])
    no_file = capture([("ficha", cap_ticket, None)])
    two_files = capture([("ficha", cap_ticket, None), ("archivo", png, "one.png"), ("archivo", jpeg, "two.jpg")])
    bad_ticket_results = [capture([("ficha", value, None), ("archivo", png, "screen.png")])[0]
                          for value in ("", "0" * 64, ticket(ctx, "borrador", "w64bt2", "tecnico", "0" * 64, "ninguno"),
                                        ticket(ctx, "estado", "w64bt2", "1", "0" * 64), ticket(ctx, "marca", "subir", "w64bt2", "0" * 16, "ninguno"),
                                        ticket(ctx, "comentario", "w64bt2", "1", "F-T2", "c", "0" * 64, "borrar"), ticket(ctx, "galeria", "w64bt2"))]
    wrong_capture_workspace = capture([("ficha", ticket(ctx, "captura", "otro"), None), ("archivo", png, "screen.png")])
    bad_cap_origin = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")], extra={"Origin": "null"})
    bad_cap_fetch = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")], extra={"Sec-Fetch-Site": "cross-site"})
    cap_too_long = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")], too_long=True)
    full_index = root / "engagements/w64bt2/evidencia/galeria.jsonl"
    full_index.parent.mkdir(parents=True, exist_ok=True)
    full_index.write_text("".join(json.dumps({"evento": "alta", "sha256": f"{i:064x}", "type": "image/png", "bytes": 1,
                                               "metadatos": False, "added": "2026-12-17T00:00:00Z", "via": "web"}) + "\n"
                                     for i in range(GALLERY_MAX_LIVE)), encoding="utf-8")
    gallery_full = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")])
    ok("REQ-RPT-108", bad_svg[0] == html_png[0] == huge_image[0] == wide_image[0] == no_file[0] == two_files[0] == 422
       and bad_svg[2] == html_png[2] == FRASES_CAPTURA[0]
       and huge_image[2] == wide_image[2] == FRASES_CAPTURA[1] and no_file[2] == two_files[2] == FRASES_CAPTURA[2]
       and gallery_full[0] == 422 and gallery_full[2] == FRASES_CAPTURA[3]
       and bad_ticket_results == [403] * len(bad_ticket_results) and wrong_capture_workspace[0] == 403
       and bad_cap_origin[0] == bad_cap_fetch[0] == 403
       and cap_too_long[0] == 413 and headers_ok(bad_svg, "text/plain; charset=utf-8")
       and CAPTURE_MAX_BODY == GALLERY_IMAGE_MAX_BYTES + MAX_BODY
       and body_limit(cap_path, "multipart/form-data; boundary=T2BOUNDARY") == CAPTURE_MAX_BODY
       and "connect-src" not in cap_too_long[1].get("content-security-policy", ""),
       "capture rejects unsupported/mislabeled, oversized, absent/multiple files and wrong tickets/origins, with fixed phrase and status")

    # A failed gallery index is a conflict with no data disclosure; the index is restored by the temp-root cleanup.
    gallery_index = root / "engagements/w64bt2/evidencia/galeria.jsonl"
    gallery_index.parent.mkdir(parents=True, exist_ok=True)
    gallery_index.write_text("{broken\n")
    corrupt_gallery = capture([("ficha", cap_ticket, None), ("archivo", png, "screen.png")])
    ok("REQ-RPT-108", corrupt_gallery[0] == 409 and corrupt_gallery[2] == "" and headers_ok(corrupt_gallery),
       "a corrupt gallery index refuses with a bodyless fixed-header 409")

    # ================= T4 · ganchos, avisos, formulario de captura y las listas de la hoja (rojo primero) ============
    from findings_pkg.branding import TAMANOS as _TAMANOS_T4
    from findings_web_pkg import chrome as _chrome_t4
    from findings_web_pkg import core as _core_t4
    FRAGMENTO_ELEMENTOS = getattr(_chrome_t4, "FRAGMENTO_ELEMENTOS", ())
    FRAGMENTO_ATRIBUTOS = getattr(_chrome_t4, "FRAGMENTO_ATRIBUTOS", ())
    FRAGMENTO_IMG = getattr(_chrome_t4, "FRAGMENTO_IMG", ())
    SIZE_FIELD = _core_t4.SIZE_FIELD  # el patrón del producto (core.py:428): el nombre del control de tamaño

    def hoja_de(body):
        """El nodo de la hoja: desde `<div class="preview` hasta su cierre, contando `<div>` con html.parser."""
        i = body.find('<div class="preview')
        if i < 0:
            return ""
        tail = body[i:]

        class Depth(HTMLParser):
            def __init__(self):
                super().__init__(convert_charrefs=False)
                self.depth, self.stop, self.seen = 0, None, False

            def handle_starttag(self, tag, attrs):
                if tag == "div" and self.stop is None:
                    self.depth, self.seen = self.depth + 1, True

            def handle_endtag(self, tag):
                if tag != "div" or self.stop is not None:
                    return
                self.depth -= 1
                if self.seen and self.depth == 0:
                    self.stop = self.getpos()

        probe = Depth()
        probe.feed(tail)
        probe.close()
        if probe.stop is None:
            return ""
        line, col = probe.stop
        at = sum(len(text) + 1 for text in tail.split("\n")[:line - 1]) + col
        return tail[:at + 6] if tail[at:at + 6].lower() == "</div>" else ""

    def hoja_inventario(hoja):
        class Count(HTMLParser):
            def __init__(self):
                super().__init__(convert_charrefs=False)
                self.tags, self.attrs = [], set()

            def handle_starttag(self, tag, attrs):
                self.tags.append(tag)
                self.attrs.update(key for key, _value in attrs)

            def handle_startendtag(self, tag, attrs):
                self.handle_starttag(tag, attrs)

        counted = Count()
        counted.feed(hoja)
        counted.close()
        return counted.tags, counted.attrs

    def radios_de(hoja):
        """Cada <input> de la hoja con sus atributos, y si vive dentro de un div.tam (el grupo de la 061)."""
        grupos = "".join(re.findall(r'<div class="tam" role="group".*?</div>', hoja, flags=re.S))
        sal = []
        for tag in re.findall(r"<input\b[^>]*>", hoja):
            attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
            attrs["_en_grupo"] = tag in grupos
            sal.append(attrs)
        return sal

    # fixtures propias de T4: plantilla local `markdown`, plantilla con ficha en grilla, y una captura citada en el borrador
    md64_data = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    md64_data["markdown"], md64_data["etiqueta"] = True, "MD T4"
    md64_path = xdg / "gekko" / "plantillas" / "md64b.json"
    md64_path.write_text(json.dumps(md64_data, ensure_ascii=False), encoding="utf-8")
    gr64_data = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    gr64_data["etiqueta"] = "Grilla T4"
    gr64_data["secciones"] = [{**sec, "hallazgos": {**sec["hallazgos"], "ficha": "grilla"}} if sec.get("hallazgos") else sec
                              for sec in gr64_data["secciones"]]
    (xdg / "gekko" / "plantillas" / "gr64b.json").write_text(json.dumps(gr64_data, ensure_ascii=False), encoding="utf-8")
    # workspace propio de T4: `w64bt2` queda como lo dejó el caso de galería corrupta de T2 (su 409 sin cuerpo sigue probando)
    ws64t4 = make_workspace(root, "w64bh", [row, {**row, "id": "F-T4-B", "title": "Segunda T4", "severity": "low", "summary": "sin riqueza"}])
    cap_sha = gallery_upload(ws64t4 / "findings.jsonl", prepare_images([selftest_png(4, 3)]))[0].sha256
    rich64 = f"Resumen T4 con `codigo`, *enfasis* y **fuerte**.\n\n> cita en bloque\n\n- item\n\n![Captura 1](captura:{cap_sha})\n"
    (ws64t4 / "findings.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in [
        {**row, "summary": rich64, "repro": ["Abrir la app", "Disparar el flujo"],
         "evidence": {"command": "curl -s https://w64bh/ping", "artifact": "lista.txt", "output": "ok",
                      "screenshots": [{"sha256": cap_sha, "type": "image/png", "estado": "confirmed",
                                       "added": "2026-11-18T00:00:00Z", "via": "web"}]}},
        {**row, "id": "F-T4-B", "title": "Segunda T4", "severity": "low", "summary": "sin riqueza"}]) + "\n", encoding="utf-8")
    for clave, datos in (("md64b", {"titulo": "Informe T4", "resumen": rich64}), ("gr64b", {"titulo": "Grilla T4", "resumen": "Paseo"})):
        draft64 = ws64t4 / ".gekko-web/borradores" / f"{clave}.json"
        draft64.parent.mkdir(parents=True, exist_ok=True)
        draft64.write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")
        cargadas64, _avisos64 = load_templates(TEMPLATES_DIR)
        campos64_draft = validate_draft(clave, draft64.read_bytes(), cargadas64)  # fixture: el producto valida el borrador antes de pedir la página
        if campos64_draft.get("titulo") != datos["titulo"]:
            raise AssertionError(f"fixture T4: el borrador {clave} no pasó `validate_draft` tal como se escribió")

    hojas = {}
    for clave, consulta in (("md-doc", "tipo=md64b&idioma=es"), ("md-txt", "tipo=md64b&idioma=es&vista=md"), ("grilla", "tipo=gr64b&idioma=es")):
        obtenido = request(ctx, "/w/w64bh/reporte", consulta)
        hojas[clave] = (obtenido[0], hoja_de(strip_page_js(obtenido[2])))
    editor_sample = request(ctx, "/plantillas/editar/md64b")
    hojas["editor"] = (editor_sample[0], hoja_de(strip_page_js(editor_sample[2])))
    inventarios = {k: hoja_inventario(h) for k, (_s, h) in hojas.items()}
    radios = [a for _s, h in hojas.values() for a in radios_de(h)]
    imagenes = [src for _s, h in hojas.values() for src in re.findall(r'<img[^>]*src="(data:[^"]*)"', h)]

    ok("REQ-RPT-107", bool(FRAGMENTO_ELEMENTOS) and bool(FRAGMENTO_ATRIBUTOS) and bool(FRAGMENTO_IMG)
       and tuple(sorted(FRAGMENTO_ELEMENTOS)) == FRAGMENTO_ELEMENTOS and tuple(sorted(FRAGMENTO_ATRIBUTOS)) == FRAGMENTO_ATRIBUTOS
       and len(FRAGMENTO_ELEMENTOS) == 33 and len(FRAGMENTO_ATRIBUTOS) == 13
       and all(status == 200 and hoja for status, hoja in hojas.values())
       and all(set(tags) <= set(FRAGMENTO_ELEMENTOS) for tags, _a in inventarios.values())
       and all(set(attrs) <= set(FRAGMENTO_ATRIBUTOS) for _t, attrs in inventarios.values())
       and bool(radios) and all(a.get("type") == "radio" and a.get("form") == "borrador" and SIZE_FIELD.fullmatch(a.get("name", ""))
                                 and a.get("value") in _TAMANOS_T4 and a["_en_grupo"] for a in radios)
       and bool(imagenes) and all(src.startswith(FRAGMENTO_IMG) for src in imagenes)
       and "<figure" in hojas["md-doc"][1] and "<ol>" in hojas["grilla"][1] and "<h4>" in hojas["grilla"][1]
       and "<code>" in hojas["md-doc"][1] and "<em>" in hojas["md-doc"][1] and "<blockquote>" in hojas["md-doc"][1],
       f"spec 064b AC3/64B-7: the T0 corpus sheets (markdown with a cited capture, markdown text, ficha grilla, the editor sample) draw only FRAGMENTO_ELEMENTOS and FRAGMENTO_ATRIBUTOS; every <input> is a tamano radio inside its div.tam and every <img> starts with a FRAGMENTO_IMG prefix; recorded lists: {len(FRAGMENTO_ELEMENTOS)} elements / {len(FRAGMENTO_ATRIBUTOS)} attributes")

    ok("REQ-RPT-107", "id" not in FRAGMENTO_ATRIBUTOS
       and [a for a in FRAGMENTO_ATRIBUTOS if a.startswith("data-")] == ["data-pausa"]
       and isinstance(FRAGMENTO_ELEMENTOS, tuple) and isinstance(FRAGMENTO_ATRIBUTOS, tuple) and isinstance(FRAGMENTO_IMG, tuple)
       and FRAGMENTO_IMG == ("data:image/png;base64,", "data:image/jpeg;base64,"),
       "spec 064b 64B-7 (static): the sheet allowlists carry no id and no data-* beyond data-pausa, and the only image prefixes are PNG and JPEG")

    page_get = request(ctx, "/w/w64bh/reporte", "tipo=md64b&idioma=es")
    campos64 = {**form_with(page_get[2], "/reporte/borrador")["fields"], "accion": "previsualizar"}
    previa64 = request(ctx, "/w/w64bh/reporte/borrador", method="POST", body=urlencode_seq(campos64).encode(), extra=SAME_ORIGIN)
    largo64 = request(ctx, "/w/w64bh/reporte/borrador", method="POST",
                      body=urlencode_seq({**campos64, "resumen": "x" * (DRAFT_FIELD_MAX + 1)}).encode(), extra=SAME_ORIGIN)
    # 409 de verdad: `accion=guardar` con el borrador cambiado por otra pestaña (el `visto` lo revisa la acción nativa `guardar`; «Previsualizar» no escribe)
    _valores64, digest64 = read_draft(ws64t4, "md64b")[:2]
    save_draft(ws64t4, "md64b", json.dumps({"titulo": "Informe T4", "resumen": rich64 + " (otra pestaña)"}, ensure_ascii=False).encode(), digest64)
    visto64 = request(ctx, "/w/w64bh/reporte/borrador", method="POST", body=urlencode_seq({**campos64, "accion": "guardar"}).encode(), extra=SAME_ORIGIN)
    estados64 = [(page_get[0], page_get[2]), (previa64[0], previa64[2]), (largo64[0], largo64[2]), (visto64[0], visto64[2])]
    ganchos64 = lambda cuerpo, gancho: len([1 for _tag, attrs in forms_of(strip_page_js(cuerpo)).tags if gancho in attrs])

    ok("REQ-RPT-071", [st for st, _b in estados64] == [200, 200, 422, 409]
       and all(f'data-fragmento="/w/w64bh/reporte/fragmento"' in strip_page_js(cuerpo) and ganchos64(cuerpo, "data-fragmento") == 1
               and ganchos64(cuerpo, "data-estado-actualizando") == 1 and "data-estado-actualizando hidden" in strip_page_js(cuerpo)
               and ganchos64(cuerpo, "data-aviso-vp") == 3
               and all(f'data-aviso-vp="{clave}" hidden' in strip_page_js(cuerpo) for clave in ("fallo", "viejo", "pausa"))
               and ganchos64(cuerpo, "data-hashes-borrador") == 1
               and ' id="captura"' in strip_page_js(cuerpo) and "data-captura-avisos" in strip_page_js(cuerpo)
               and ganchos64(cuerpo, "data-captura") == 7
               and f'data-max-bytes="{GALLERY_IMAGE_MAX_BYTES}"' in strip_page_js(cuerpo)
               and not markup_problems(cuerpo, script=True)
               for st, cuerpo in estados64),
       "spec 064b AC8: the fragment button hook, the «Actualizando» chip, the three preview notices, the hashes line and the capture form with its seven notices are on the report page, its preview, its 422 and its 409, counted by tags, with clean markup")

    editor_get = request(ctx, "/plantillas/editar/md64b")
    sha_md64 = hashlib.sha256(md64_path.read_bytes()).hexdigest()
    editor_422 = request(ctx, "/plantillas/editar/md64b", method="POST", body=urlencode_seq({
        **form_with(editor_get[2], "/plantillas/editar/md64b")["fields"], "accion": "previsualizar",
        "etiqueta": "@mala", "visto": sha_md64, "ficha": ticket(ctx, "plantilla", "md64b", sha_md64)}).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-071", editor_get[0] == 200 and editor_422[0] == 422
       and all(f'data-fragmento="/plantillas/fragmento/md64b"' in strip_page_js(cuerpo) and ganchos64(cuerpo, "data-fragmento") == 1
               and ganchos64(cuerpo, "data-estado-actualizando") == 1 and ganchos64(cuerpo, "data-aviso-vp") == 3
               and ganchos64(cuerpo, "data-estado-sucio") == 1
               and 0 <= cuerpo.find("data-estado-sucio hidden") < cuerpo.find("data-estado-actualizando hidden") < cuerpo.find('id="vista-previa"')
               and all(f'data-aviso-vp="{clave}" hidden' in strip_page_js(cuerpo) for clave in ("fallo", "viejo", "pausa"))
               and "Pulsa \u00abVista previa\u00bb" in strip_page_js(cuerpo)
               and ' id="captura"' not in strip_page_js(cuerpo) and "data-hashes-borrador" not in strip_page_js(cuerpo)
               and not markup_problems(cuerpo, script=True)
               for _st, cuerpo in ((editor_get[0], editor_get[2]), (editor_422[0], editor_422[2]))),
       "spec 064b AC8: the editor of /plantillas carries its fragment hook, the «sin guardar» and «Actualizando» chips and the three preview notices with «Vista previa», and no capture form or hashes line")

    sin_md = request(ctx, "/w/w64bh/reporte", "tipo=tecnico&idioma=es")
    ok("REQ-RPT-071", sin_md[0] == 200 and ' id="captura"' not in strip_page_js(sin_md[2])
       and "data-captura-avisos" not in strip_page_js(sin_md[2])
       and f'data-fragmento="/w/w64bh/reporte/fragmento"' in strip_page_js(sin_md[2]),
       "spec 064b AC8: without a markdown template the capture form and its notices are absent, while the fragment hook stays")

    textos_t4 = ("Actualizando vista previa…",
                 "No se pudo actualizar la vista previa. El texto sigue en el editor; cópialo antes de recargar.",
                 "La vista previa no está al día. Pulsa «Actualizar vista previa».",
                 "La vista previa automática está en pausa porque el reporte es grande. Pulsa «Actualizar vista previa».",
                 "La vista previa no está al día. Pulsa «Vista previa».",
                 "La vista previa automática está en pausa porque el reporte es grande. Pulsa «Vista previa».",
                 "Subiendo captura…", "Imagen guardada en Adjuntos y citada en el texto.",
                 "No se pudo guardar la imagen. Prueba de nuevo o súbela en «Adjuntos».",
                 "Los hashes son del borrador guardado.", "Cambios sin guardar", *FRASES_CAPTURA)
    ok("REQ-RPT-071", all(not any(re.search(rf"(?<![a-z0-9]){re.escape(w.casefold())}", texto.casefold()) for w in JARGON_064) for texto in textos_t4)
       and all(texto in strip_page_js(page_get[2]) for texto in textos_t4[:4] + textos_t4[6:])
       and all(texto in strip_page_js(editor_get[2]) for texto in textos_t4[:2] + textos_t4[4:6] + (textos_t4[10],)),
       "spec 064b AC8 lenguaje: every new visible text of T4 is drawn verbatim on its page and none contains a word of JARGON_064 (the 064a comparison: no case, at the start of a word)")


    # ================= T5 · `connect-src` (AC4, plan §3.3): rojo primero =================
    md64c = json.loads(json.dumps(md64_data))
    md64c["etiqueta"] = "MD T5 colores"
    md64c["acento"] = "propio"
    md64c["colores"] = {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}
    (xdg / "gekko" / "plantillas" / "md64c.json").write_text(json.dumps(md64c, ensure_ascii=False), encoding="utf-8")
    cspl = lambda resp: {k.lower(): v for k, v in resp[1].items()}.get("content-security-policy", "")
    ruta_fragmento, ruta_captura = f"/w/w64bh/reporte/fragmento", f"/w/w64bh/reporte/captura"
    pagina_md = request(ctx, "/w/w64bh/reporte", "tipo=md64b&idioma=es")
    enlaces_bajada = re.findall(r'href="(/w/w64bh/reporte\.(?:md|html|imprimir)\?[^"]+)"', pagina_md[2])
    bajadas = [request(ctx, *html.unescape(enlace).split("?", 1)) for enlace in enlaces_bajada]
    md_csps = [cspl(pagina_md), cspl(previa64), cspl(largo64), cspl(visto64)]
    csp_md64c = cspl(request(ctx, "/w/w64bh/reporte", "tipo=md64c&idioma=es"))
    csp_tecnico = cspl(request(ctx, "/w/w64bh/reporte", "tipo=tecnico&idioma=es"))
    csp_edit = cspl(request(ctx, "/plantillas/editar/md64b"))
    csp_edit_pref = cspl(request(ctx, "/w/w64bh/plantillas/editar/md64b"))
    esperada_md = VIEW_CSP_JS["report"] + CONECTA(ctx.port, (ruta_fragmento, ruta_captura))
    esperada_base = VIEW_CSP_JS["report"] + CONECTA(ctx.port, (ruta_fragmento,))
    esperada_colores = (_chrome._style_csp(VIEW_CSS["report"], _chrome.molde_css(md64c["colores"]))
                        + f"; script-src 'sha256-{PAGE_JS_HASH}'" + CONECTA(ctx.port, (ruta_fragmento, ruta_captura)))
    otras = [(request(ctx, "/w/w64bh/")[1], "lista"), (request(ctx, "/w/w64bh/f/F-T2")[1], "detalle"),
             (request(ctx, "/w/w64bh/galeria")[1], "Adjuntos"), (request(ctx, "/w/w64bh/mapa")[1], "Mapa"),
             (request(ctx, "/w/w64bh/grafo")[1], "Grafo"), (request(ctx, "/w/w64bh/matriz")[1], "Matriz"),
             (request(ctx, "/w/w64bh/cobertura")[1], "Cobertura"), (request(ctx, "/w/w64bh/kb")[1], "KB"),
             (request(ctx, "/")[1], "índice"), *[(hdr, "descarga " + enlace.split("?")[0].rsplit(".", 1)[-1]) for enlace, (_st, hdr, _b) in zip(enlaces_bajada, bajadas)],
             (request(ctx, "/plantillas")[1], "lista de plantillas"),
             (request(ctx, "/plantillas/exportar/md64b")[1], "exportar"),
             (request(ctx, "/w/w64bh/plantillas/exportar/md64b")[1], "exportar con prefijo"),
             (request(ctx, "/w/w64bh/plantillas/crear")[1], "crear con prefijo"),
             (request(ctx, "/w/w64bh/plantillas/importar")[1], "importar con prefijo"),
             (fragment(campos64)[1], "respuesta de fragmento"), (saved_png[1], "captura 200"),
             (foreign_fetch[1], "fragmento con Origin ajeno 403"), (too_long[1], "cuerpo largo 413"),
             *[(r[1], "método rechazado") for r in bad_methods[1:]]]
    def guarda(ruta):
        """`page(..., conecta=(ruta,))` sin redibuja nada: accepta la ruta del fragmento/captura y rechaza el resto."""
        try:
            _chrome.page(ctx, "Guarda", [("x", None)], "", conecta=(ruta,))
            return "acepta"
        except ValueError:
            return "rechaza"

    ok("REQ-RPT-054", guarda("/w/w64bh/reporte/fragmento") == "acepta" and guarda("/w/w64bh/reporte/captura") == "acepta"
       and guarda("/plantillas/fragmento/md64b") == "acepta" and guarda("/w/w64bh/plantillas/fragmento/md64b") == "acepta"
       and guarda("/w/w64bh/plantillas/exportar/md64b") == "rechaza" and guarda("/plantillas/exportar/md64b") == "rechaza"
       and guarda("/w/w64bh/plantillas/editar/md64b") == "rechaza" and guarda("/w/w64bh/plantillas/crear") == "rechaza"
       and guarda("/w/w64bh/plantillas/importar") == "rechaza" and guarda("/w//plantillas/fragmento/md64b") == "rechaza"
       and guarda("/w/w64 bt2/plantillas/fragmento/md64b") == "rechaza"
       and guarda("/w/w64bh/reporte") == "rechaza" and guarda("/reporte/fragmento") == "rechaza"
       and cspl(request(ctx, "/w/w64bh/plantillas/exportar/md64b")) == "default-src 'none'" == cspl(request(ctx, "/plantillas/exportar/md64b"))
       and all("connect-src" not in cspl(request(ctx, ruta)) for ruta in ("/w/w64bh/plantillas/exportar/md64b", "/plantillas/exportar/md64b")),
       "spec 064b AC4 (guarda de ruta, plan §3.3): `page(..., conecta=...)` accepts only the fragment routes — report fragment, capture, and the template fragment with and without the workspace prefix — and refuses the prefixed editor, create, import and export routes (`NAME_RE` on the workspace); the prefixed export page keeps today's `plantillas` CSP with no connect source")

    ok("REQ-RPT-054", md_csps == [esperada_md] * 4
       and csp_tecnico == esperada_base and csp_md64c == esperada_colores
       and csp_edit == VIEW_CSP_JS["plantillas"] + CONECTA(ctx.port, ("/plantillas/fragmento/md64b",))
       and csp_edit_pref == VIEW_CSP_JS["plantillas"] + CONECTA(ctx.port, ("/w/w64bh/plantillas/fragmento/md64b",))
       and all("default-src 'none'" in c for c in [*md_csps, csp_tecnico, csp_md64c, csp_edit, csp_edit_pref]),
       "spec 064b AC4: the report page (GET, «Vista previa», 422 and 409) is today's CSP plus exactly `connect-src http://127.0.0.1:<port>/w/w64bh/reporte/fragmento` and `/reporte/captura` only with a `markdown` template; the editor of `/plantillas` carries its own fragment with and without the workspace prefix, with and without custom colors, and every one of them keeps `default-src 'none'` (TB64-3)")
    ok("REQ-RPT-007", all("connect-src" not in {k.lower(): v for k, v in headers.items()}.get("content-security-policy", "")
                          for headers, _label in otras)
       and all(url.count("/w/") == 0 or url.startswith(f"http://127.0.0.1:{ctx.port}/w/w64bh/")
               for c in [*md_csps, csp_tecnico, csp_md64c] for url in c.split("connect-src ")[-1].split() if "connect-src " in c)
       and all(f"http://127.0.0.1:{ctx.port}" in c for c in md_csps) and "localhost" not in "".join(md_csps)
       and all(not c.rstrip().endswith(";") for c in md_csps),
       f"spec 064b AC4: no other response of the sweep carries `connect-src` (list, detail, «Adjuntos», analysis, KB, index, downloads, the template list, the fragment and the capture, the 403, 405 and 413), no URL names another workspace, and the host is the literal 127.0.0.1 of the Host control — missing: {[l for h, l in otras if 'connect-src' in {k.lower(): v for k, v in h.items()}.get('content-security-policy', '')]}")


def _selftest_spec064b_t6_matrix(ok) -> None:
    # T6 matrix: synthetic DOM and transport only; exactly one REQ result for all rows.
    harness = (
        NODE_DOM_STUB
        + "const vm = require('node:vm'); const source = " + json.dumps(PAGE_JS) + ";"
        + Path(__file__).with_name("preview_dom.js").read_text(encoding="utf-8")
    )
    ran = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=60)
    try:
        got = json.loads(ran.stdout)
        failures = [f"fila {row[0]}: {row[2] if len(row) > 2 else 'assertion false'}" for row in got if len(row) < 2 or row[1] is not True]
        matrix = ", ".join(f"{row[0]}:{'OK' if row[1] else 'FAIL'}" for row in got)
        ok("REQ-RPT-071", ran.returncode == 0 and len(got) == 22 and not failures,
           "T6 node matrix: " + matrix + (" (22/22)" if not failures else "; " + "; ".join(failures)))
    except (ValueError, TypeError):
        ok("REQ-RPT-071", False, "T6 node matrix did not return JSON: " + (ran.stderr or ran.stdout)[-500:])
