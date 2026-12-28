"""Library pages, forms and edit suggestions."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from findings import fingerprint
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.chrome import FAVICON, SPRITE
from findings_web_pkg.core import Ctx, ico, read_ledger, ticket

from .library_import import check_library_uploads
from .markup import form_with, forms_of, strip_page_js, visible_text
from .support import SAME_ORIGIN, make_workspace, raw_response


def selftest_library_web(ok, tmp: Path) -> None:
    """A7 HTTP surfaces use synthetic workspace ledgers and a private library only."""
    from findings_pkg import library
    from findings_pkg import ledger as ledger_pkg
    from findings_web_pkg import library_guard

    root = tmp / "library-web-root"
    row = {"id": "F-SYN-01", "title": "Synthetic source", "severity": "high", "status": "hypothesis",
           "target": "fixture.invalid", "evidence": {"artifact": "proof.txt", "quote": "synthetic quote"}}
    row.update(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cvss=8.8)
    workspace = make_workspace(root, "ws", [row])
    (workspace / "proof.txt").write_text("before synthetic quote after\n", encoding="utf-8")
    xdg, home = tmp / "library-web-xdg", tmp / "library-web-home"
    xdg.mkdir(); home.mkdir()
    ctx = Ctx(root, 4993, True)

    def request(method, path, query="", fields=None, extra=None, c=ctx, body=None):
        headers = {"Origin": f"http://127.0.0.1:{c.port}", **SAME_ORIGIN, **(extra or {})}
        if body is None:
            body = urlencode(fields or {}, doseq=True).encode("utf-8")
        status, fields_out, answer = raw_response(c, path, query, method, body, headers)
        return status, fields_out, answer.decode("utf-8", "replace")

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg), "HOME": str(home)}):
        long_empty = ("Todavía no hay hallazgos en tu biblioteca. Puedes guardar uno desde el detalle de cualquier "
                      "hallazgo o importar un catálogo de SysReptor abajo.")
        def empty_copy(body):
            return long_empty in body and "Importar de SysReptor" in body

        global_page = request("GET", "/biblioteca")
        ok("REQ-RPT-111", global_page[0] == 200
           and empty_copy(global_page[2])
           and "Biblioteca de hallazgos" in global_page[2],
           "A7 global library route serves the exact empty state")
        ws_page = request("GET", "/w/ws/biblioteca")
        ok("REQ-RPT-111", ws_page[0] == 200 and "/w/ws/" in ws_page[2]
           and "Biblioteca de hallazgos" in ws_page[2]
           and empty_copy(ws_page[2]),
           "workspace library keeps its prefix and shows the import block in normal mode")
        filling_page = request("GET", "/w/ws/biblioteca", "para=1")
        short_empty = "Todavía no hay hallazgos en tu biblioteca. Puedes guardar uno desde el detalle de cualquier hallazgo."
        ok("REQ-RPT-111", filling_page[0] == 200 and short_empty in filling_page[2]
           and "Importar de SysReptor" not in filling_page[2] and "/w/ws/biblioteca/importar" not in filling_page[2],
           "fill mode keeps the short empty text and hides the import form")
        arbitrary_notice = request("GET", "/biblioteca", "aviso=texto%20arbitrario")
        fill_arbitrary = request("GET", "/w/ws/biblioteca", "para=1&aviso=texto%20arbitrario")
        huge_count = request("GET", "/biblioteca", "importadas=99999999999999999999")
        ok("REQ-RPT-111", "texto arbitrario" not in arbitrary_notice[2] + fill_arbitrary[2]
           and "Se importaron " not in huge_count[2],
           "GET ignores arbitrary notices and overlong counts, including in fill mode")
        check_library_uploads(ok, ctx, workspace, request, global_page, ws_page)

        bar_of = lambda answer: re.search(r'<aside class="sidebar">.*?</aside>', answer, re.S).group(0)
        global_kb = request("GET", "/kb")
        ws_kb = request("GET", "/w/ws/kb")
        def prefixed_links(path, markup):
            page = forms_of(markup)
            outside = [(key, value) for tag, attrs in page.tags for key, value in attrs.items()
                       if key in ("href", "action", "formaction") and not value.startswith("/w/ws/")
                       and not (tag == "use" and value.startswith("#i-") and f'id="{value[1:]}"' in SPRITE)
                       and not (tag == "link" and f'href="{value}"' in FAVICON)]
            back = {f["action"]: f["fields"].get("volver") for f in page.forms if f["action"] in ("/barra", "/tema", "/idioma")}
            return outside == shell_links and back == {"/barra": path, "/tema": path, "/idioma": path}

        shell_links = [("href", "/")] * 2 + [("action", "/barra")] + [("href", "/")] * 2 + [
            ("action", "/tema"), ("action", "/idioma"), ("action", "/actualizar")]
        ok("REQ-RPT-111", prefixed_links("/w/ws/kb", ws_kb[2]) and prefixed_links("/w/ws/biblioteca", ws_page[2]),
           "KB and library share only the eight global shell destinations and preserve the return path")
        global_bar, global_kb_bar = bar_of(global_page[2]), bar_of(global_kb[2])
        ws_bar, ws_kb_bar = bar_of(ws_page[2]), bar_of(ws_kb[2])
        ok("REQ-RPT-111", '<nav class="nav" aria-label="Conocimiento">' in global_bar
           and '<symbol id="i-library"' in SPRITE
           and all(ico("book") in bar and ico("library") in bar for bar in (global_bar, ws_bar))
           and '<a class="nav-item" href="/kb" aria-current="page">' in global_kb_bar
           and '<a class="nav-item" href="/biblioteca" aria-current="page">' in global_bar
           and '<a class="nav-item" href="/kb" aria-current="page">' not in global_bar
           and '<a class="nav-item" href="/w/ws/kb" aria-current="page">' in ws_kb_bar
           and '<a class="nav-item" href="/w/ws/biblioteca" aria-current="page">' in ws_bar
           and '<a class="nav-item" href="/w/ws/kb" aria-current="page">' not in ws_bar,
           "Conocimiento distinguishes KB and Biblioteca by icon and marks only the current destination in global and workspace bars")
        style_of = lambda answer: re.findall(r"<style>(.*?)</style>", answer, re.S)
        ok("UI", style_of(global_kb[2]) == [_chrome.VIEW_CSS["kb"]]
           and _chrome.VIEW_CSS["kb"] == _chrome.BASE_CSS + _chrome.KB_CSS
           and _chrome.VIEW_CSS["library"] == _chrome.BASE_CSS + _chrome.LIBRARY_CSS + _chrome.KB_CSS
           and all('<label class="library-search">Buscar<input name="q" type="search"' in result[2]
                   for result in (global_page, ws_page, filling_page))
           and "overflow-wrap:anywhere" in _chrome.LIBRARY_CSS
           and "@media(max-width:639px)" in _chrome.LIBRARY_CSS
           and ".library-list li>a:nth-of-type(3){grid-column:1/-1;grid-row:3" in _chrome.LIBRARY_CSS,
           "library style is isolated from KB and wraps actions on small screens")
        ok("REQ-RPT-054", all(len(css.encode("utf-8")) <= _chrome.CSS_MAX_BYTES for css in _chrome.VIEW_CSS.values()),
           f"all views including the library remain within {_chrome.CSS_MAX_BYTES} bytes")
        for route, valid, invalid in (
            ("/w/ws/f/1", "editar=1", "biblioteca=deadbeefdeadbeef&para=999"),
            ("/w/ws/f/1", "editar=1&salida=1", "biblio%74eca=malformado"),
            ("/w/ws/biblioteca", "q=texto%20de%20prueba", "para=999&biblioteca=deadbeefdeadbeef"),
            ("/w/ws/biblioteca", "para=1", "biblioteca=deadbeefdeadbeef"),
        ):
            status, _, markup = request("GET", route, valid + "&" + invalid)
            returns = {f["action"]: f["fields"].get("volver") for f in forms_of(markup).forms
                       if f["action"] in ("/barra", "/tema", "/idioma")}
            ok("REQ-RPT-111", status == 200 and returns == {a: route + "?" + valid for a in ("/barra", "/tema", "/idioma")}
               and all(token not in markup for token in ("deadbeefdeadbeef", "para=999", "malformado")),
               f"AC5: invalid library parameters are not reflected, valid return query survives: {valid}")
            for action, field, value, req in (("/tema", "tema", "claro", "REQ-RPT-014"), ("/barra", "barra", "plegada", "REQ-RPT-053")):
                code, headers, _ = request("POST", action, fields={field: value, "volver": returns[action]})
                ok(req, code == 303 and headers.get("location") == route + "?" + valid,
                   f"{action} returns to {route} with the cleaned query {valid}")
        empty_fill = request("GET", "/w/ws/biblioteca", "para=1")
        ok("REQ-RPT-111", empty_fill[0] == 200
           and "Importar de SysReptor" not in empty_fill[2],
           "fill mode hides the import block")
        ok("REQ-RPT-111", request("GET", "/w/unknown/biblioteca")[0] == 404,
           "unknown workspace library route is 404")

        ident = library.save_library_entry({"title": "Synthetic library title", "severity": "medium",
                                            "summary": "generic summary", "impact": "generic impact"})
        listing = request("GET", "/biblioteca")[2]
        ok("REQ-RPT-111", "Synthetic library title</strong> Media" in listing,
           "library rows display the same Spanish severity as the findings list")
        searched = request("GET", "/biblioteca", "q=synthetic%20library")[2]
        misses = request("GET", "/biblioteca", "q=no-match")[2]
        ok("REQ-RPT-111", "Synthetic library title" in listing and "Synthetic library title" in searched
           and "Ninguna entrada coincide con tu búsqueda." in misses and "Limpiar filtro" in misses,
           "library list sorts and filters titles, including the exact no-match state")
        ws_filling = request("GET", "/w/ws/biblioteca", "para=1")[2]
        ok("REQ-RPT-111", "Rellenar" in ws_filling and "Editar" not in ws_filling and "Borrar" not in ws_filling
           and "Crear hipótesis" not in ws_filling and "/w/ws/f/1?editar=1&amp;biblioteca=" in ws_filling,
           "fill mode shows only its scoped GET action")
        base = f"/w/ws/biblioteca/{ident}"
        for dest in ("/w/ws/biblioteca", "/w/ws/biblioteca?para=1", base + "/editar", base + "/borrar",
                     base + "/hipotesis", "/w/ws/f/1/biblioteca"):
            route, _, qs = dest.partition("?")
            result = request("GET", route, qs)
            ok("REQ-RPT-111", result[0] == 200 and prefixed_links(dest, result[2]), f"workspace links and return path: {dest}")

        ampersand_id = library.save_library_entry({"title": "Marca A & B", "impact": "generic impact"})
        ampersand_fill = request("GET", "/w/ws/f/1", f"editar=1&biblioteca={ampersand_id}")
        filled_form = re.search(r'<form class="edit-form" id="edit-form"[^>]*>', ampersand_fill[2])
        ok("REQ-RPT-111", ampersand_fill[0] == 200 and "Marca A &amp; B" in ampersand_fill[2]
           and "Marca A &amp;amp; B" not in ampersand_fill[2] and filled_form is not None
           and "data-sin-guardar" in filled_form[0]
           and '<div class="notice" role="status">Se rellenaron los campos vacíos' in ampersand_fill[2]
           and '<div class="notice" role="alert">Se rellenaron los campos vacíos' not in ampersand_fill[2],
           "fill warning escapes once, marks the prefilled Edit as unsaved, and uses an informational status")
        before = (workspace / "findings.jsonl").read_bytes()
        filled = request("GET", f"/w/ws/f/1", f"editar=1&biblioteca={ident}")
        ok("REQ-RPT-111", filled[0] == 200 and "data-sin-guardar" in filled[2]
           and "generic summary" in filled[2] and (workspace / "findings.jsonl").read_bytes() == before,
           "GET fill inserts only blank fields and leaves the ledger byte-identical")
        terms_path = workspace / "terminos.txt"
        save_form_path = "/w/ws/f/1/biblioteca"
        absent_terms = request("GET", save_form_path)
        warning_html = '<p class="notice" role="status">No se pudo comprobar una de las listas de términos.</p>'
        ok("REQ-RPT-111", absent_terms[0] == 200
           and "No se pudo comprobar una de las listas de términos." not in absent_terms[2],
           "an absent terms file does not warn on the save page")
        for label, contents in (("symlink", None), ("invalid", b"\xff"),
                                ("over limit", b"#" * (library_guard.TERMS_BYTES_MAX + 1))):
            terms_path.unlink(missing_ok=True)
            if contents is None:
                terms_path.symlink_to(workspace / "proof.txt")
            else:
                terms_path.write_bytes(contents)
            omitted_terms = request("GET", save_form_path)
            ok("REQ-RPT-111", omitted_terms[0] == 200 and warning_html in omitted_terms[2]
               and '<p class="notice" role="alert">No se pudo comprobar una de las listas de términos.' not in omitted_terms[2]
               and str(root) not in omitted_terms[2] and "terminos.txt" not in omitted_terms[2],
               f"{label} terms file gives a separate fixed status notice without paths")
        terms_path.unlink(missing_ok=True)
        terms_path.write_text("private phrase\n", encoding="utf-8")
        guarded_id = library.save_library_entry({"title": "Synthetic guarded text", "summary": "private phrase"})
        guarded_before = (workspace / "findings.jsonl").read_bytes()
        guarded_fill = request("GET", "/w/ws/f/1", f"editar=1&biblioteca={guarded_id}")
        guarded_fill_bar = bar_of(guarded_fill[2])
        ok("REQ-RPT-111", guarded_fill[0] == 409 and "Editar esta entrada" in guarded_fill[2]
           and "Esta entrada tiene datos que parecen de un cliente o de un objetivo. Edítala en la biblioteca antes de usarla." in guarded_fill[2]
           and "private phrase" not in guarded_fill[2]
           and '<a class="nav-item" href="/w/ws/biblioteca" aria-current="page">' in guarded_fill_bar
           and '<a class="nav-item" href="/w/ws/kb" aria-current="page">' not in guarded_fill_bar
           and (workspace / "findings.jsonl").read_bytes() == guarded_before,
           "a stored entry is rechecked against the destination workspace before filling")
        guarded_get = request("GET", f"/w/ws/biblioteca/{guarded_id}/hipotesis")
        ok("REQ-RPT-111", guarded_get[0] == 409 and "private phrase" not in guarded_get[2]
           and "Synthetic guarded text" not in guarded_get[2] and 'name="artifact"' not in guarded_get[2]
           and f'href="/w/ws/biblioteca/{guarded_id}/editar">Editar esta entrada' in guarded_get[2]
           and prefixed_links(f"/w/ws/biblioteca/{guarded_id}/hipotesis", guarded_get[2])
           and (workspace / "findings.jsonl").read_bytes() == guarded_before,
           "AC6: hypothesis GET refuses before prefilling a guarded entry, without snippets or writes")
        guarded_hypothesis = request("POST", f"/w/ws/biblioteca/{guarded_id}/hipotesis",
            fields={"title": "Attempted hypothesis", "severity": "medium", "target": "example.invalid",
                    "artifact": "proof.txt", "quote": "synthetic quote", "ficha": ticket(ctx, "hipotesis-biblioteca", "ws", guarded_id)})
        ok("REQ-RPT-111", guarded_hypothesis[0] == 409
           and "Esta entrada tiene datos que parecen de un cliente o de un objetivo. Edítala en la biblioteca antes de usarla." in guarded_hypothesis[2]
           and "Editar esta entrada" in guarded_hypothesis[2] and "private phrase" not in guarded_hypothesis[2]
           and (workspace / "findings.jsonl").read_bytes() == guarded_before,
           "hypothesis creation revalidates the stored entry and refuses with fixed 409, without snippets")

        target_id = library.save_library_entry({"title": "Workspace target test", "summary": "fixture.invalid"})
        target_entry = next(item for item in library.load_library()[0] if item["id"] == target_id)
        target_form = {**{key: target_entry.get(key, "") for key in library.LIBRARY_FIELDS},
                       "summary": "rejected fixture.invalid text", "confirmar": "si",
                       "visto": target_entry["_expect"], "ficha": ticket(ctx, "biblioteca", target_id, target_entry["_expect"])}
        workspace_edit = request("POST", f"/w/ws/biblioteca/{target_id}/editar", fields=target_form)
        global_edit = request("POST", f"/biblioteca/{target_id}/editar", fields=target_form)
        ok("REQ-RPT-111", workspace_edit[0] == 422 and 'name="summary" aria-invalid="true"' in workspace_edit[2]
           and 'name="summary" aria-invalid="true" aria-describedby="biblioteca-summary-error-1"' in workspace_edit[2]
           and 'id="biblioteca-summary-error-1" class="field-error"' in workspace_edit[2]
           and "objetivo de este workspace" in workspace_edit[2]
           and "rejected fixture.invalid text" in workspace_edit[2] and global_edit[0] == 303,
           "editing under a workspace applies its target guard while global editing has no source target")

        from findings_web_pkg import library_views
        save_form = {"title": "Saved source from finding", "severity": "high", "summary": "generic source text",
                     "references": "https://example.invalid/reference\n",
                     "confirmar": "si", "ficha": ticket(ctx, "guardar-biblioteca", "ws", "1", fingerprint(row))}
        save_get = request("GET", "/w/ws/f/1/biblioteca")
        saved = request("POST", "/w/ws/f/1/biblioteca", fields=save_form)
        location = saved[1].get("location", "")
        saved_id = re.fullmatch(r"/w/ws/biblioteca/([0-9a-f]{16})\?guardado=1", location)
        trail_path = root / ".gekko-state" / "biblioteca" / "ws.jsonl"
        trail = [json.loads(line) for line in trail_path.read_text(encoding="ascii").splitlines()] if trail_path.exists() else []
        saved_rows, _ = library.load_library()
        stored = next((item for item in saved_rows if item.get("id") == (saved_id[1] if saved_id else "")), {})
        ok("REQ-RPT-111", save_get[0] == 200 and "Guardar en la biblioteca" in save_get[2]
           and 'type="checkbox" name="confirmar" value="si" required' in save_get[2]
           and saved[0] == 303 and saved_id is not None and len(trail) == 1
           and trail[0] == {"entry_id": saved_id[1], "line": 1, "finding_id": row["id"], "date": trail[0].get("date")}
           and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", trail[0].get("date", ""))
           and set(stored) == {"id", "_expect", "title", "severity", "summary", "references"}
           and stored["references"] == ["https://example.invalid/reference"]
           and "fixture.invalid" not in json.dumps(stored) and "proof.txt" not in json.dumps(stored),
           "saving from a finding returns 303 and appends one assigned-ID UTC trail without evidence or provenance in the library")

        capacity_rows = library.load_library()[0]
        capacity_trail = trail_path.read_bytes()
        other_line = ticket(ctx, "guardar-biblioteca", "ws", "2", fingerprint(row))
        wrong_line = request("POST", "/w/ws/f/1/biblioteca",
                             fields={**save_form, "title": "Different synthetic title", "ficha": other_line})
        ok("REQ-RPT-111", wrong_line[0] == 403 and library.load_library()[0] == capacity_rows
           and trail_path.read_bytes() == capacity_trail,
           "a save ticket bound to another line is refused even with an identical row fingerprint")
        repeated = request("POST", "/w/ws/f/1/biblioteca", fields=save_form)
        ok("REQ-RPT-111", repeated[0] == 422 and "No se guardó nada: revisa los campos." in repeated[2]
           and library.load_library()[0] == capacity_rows and trail_path.read_bytes() == capacity_trail,
           "a repeated identical save refuses the duplicate without a second entry or retention record")
        capacity_path = xdg / "gekko" / "hallazgos"
        existing_names = {path.name for path in capacity_path.glob("*.json")}
        capacity_fillers = []
        for number in range(library.LIBRARY_MAX - len(existing_names)):
            filler_id = f"{number:016x}"
            while filler_id + ".json" in existing_names:
                number += 1
                filler_id = f"{number:016x}"
            path = capacity_path / (filler_id + ".json")
            path.write_text(json.dumps({"title": f"Synthetic capacity {number}"}), encoding="utf-8")
            capacity_fillers.append(path)
            existing_names.add(path.name)
        capacity_full_rows, capacity_full_notices = library.load_library()
        invalid_capacity_file = capacity_path / ("e" * 16 + ".json")
        capacity_notice = f'<p class="notice" role="status">La biblioteca llegó al máximo de {library.LIBRARY_MAX} entradas. Para quitar una a mano, revisa <code class="ruta">{capacity_path}</code>.</p>'
        capacity_save_form = save_form | {"title": "At capacity refusal"}
        capacity_global = request("GET", "/biblioteca")
        capacity_ws = request("GET", "/w/ws/biblioteca")
        capacity_save = request("POST", "/w/ws/f/1/biblioteca", fields=capacity_save_form)
        ok("REQ-RPT-111", capacity_global[0] == capacity_ws[0] == 200
           and len(capacity_full_rows) == library.LIBRARY_MAX and not capacity_full_notices
           and capacity_notice in capacity_global[2] and capacity_notice in capacity_ws[2]
           and capacity_notice in strip_page_js(capacity_global[2]) and capacity_notice in strip_page_js(capacity_ws[2])
           and capacity_save[0] == 422 and capacity_notice in capacity_save[2]
           and "No se guardó nada" in capacity_save[2]
           and len(library.load_library()[0]) == library.LIBRARY_MAX
           and not any(item.get("title") == "At capacity refusal" for item in library.load_library()[0])
           and len(list(capacity_path.glob("*.json"))) == library.LIBRARY_MAX
           and trail_path.read_bytes() == capacity_trail,
           "at exactly 500 entries, both list routes show the folder in code and the save is refused without writes")
        for path in capacity_fillers:
            path.unlink()

        invalid_capacity_file.write_text("{invalid", encoding="utf-8")
        invalid_limit = len(capacity_rows) + 1
        invalid_notice = f'<p class="notice" role="status">La biblioteca llegó al máximo de {invalid_limit} entradas. Para quitar una a mano, revisa <code class="ruta">{capacity_path}</code>.</p>'
        with mock.patch.object(library, "LIBRARY_MAX", invalid_limit):
            invalid_full = request("GET", "/biblioteca")
            invalid_full_save = request("POST", "/w/ws/f/1/biblioteca", fields=capacity_save_form)
        ok("REQ-RPT-111", invalid_notice in invalid_full[2] and invalid_full_save[0] == 422
           and invalid_notice in invalid_full_save[2] and library.load_library()[0] == capacity_rows
           and trail_path.read_bytes() == capacity_trail,
           "a recognized invalid file still occupies a capacity slot and keeps the save refusal closed")
        invalid_capacity_file.unlink()

        clean_library = library.load_library()
        clean_trail = trail_path.read_bytes()
        email_refusal = request("POST", "/w/ws/f/1/biblioteca", fields=save_form | {"title": "person@public.com"})
        target_refusal = request("POST", "/w/ws/f/1/biblioteca", fields=save_form | {"summary": "fixture.invalid"})
        missing_checkbox = dict(save_form); missing_checkbox.pop("confirmar")
        checkbox_refusal = request("POST", "/w/ws/f/1/biblioteca", fields=missing_checkbox)
        control_refusal = request("POST", "/w/ws/f/1/biblioteca", fields=save_form | {"summary": "safe\u202evalue"})
        ok("REQ-RPT-111", email_refusal[0] == target_refusal[0] == checkbox_refusal[0] == control_refusal[0] == 422
           and "Marca la casilla «Confirmo que no contiene datos de un cliente ni de un objetivo». No se guardó nada." in checkbox_refusal[2]
           and "correo" in email_refusal[2] and 'name="title" aria-invalid="true"' in email_refusal[2]
           and "objetivo de este workspace" in target_refusal[2]
           and library.load_library() == clean_library and trail_path.read_bytes() == clean_trail,
           "anti-leak classes, control characters and missing declaration refuse before library or retention writes")

        original_replace = library.replace_file
        def fail_orphan_entry(fd, name, data, expect, max_bytes, check=None, **kwargs):
            if data and b"Orphan source" in data:
                def fail_after_trail(locked_fd):
                    if check is not None: check(locked_fd)
                    raise OSError("synthetic entry replacement failure")
                return original_replace(fd, name, data, expect, max_bytes, fail_after_trail, **kwargs)
            return original_replace(fd, name, data, expect, max_bytes, check, **kwargs)
        orphan_form = save_form | {"title": "Orphan source"}
        with mock.patch.object(library, "replace_file", side_effect=fail_orphan_entry):
            orphan = request("POST", "/w/ws/f/1/biblioteca", fields=orphan_form)
        orphan_trail = [json.loads(line) for line in trail_path.read_text(encoding="ascii").splitlines()]
        orphan_literal = "No se pudo guardar la entrada. El rastro de retención puede haber quedado anotado; no se creó la entrada."
        ok("REQ-RPT-111", orphan[0] == 409 and orphan[2] == orphan_literal
           and len(orphan_trail) == 2 and orphan_trail[-1]["finding_id"] == row["id"]
           and not any(item.get("title") == "Orphan source" for item in library.load_library()[0]),
           "entry failure after retention preserves the orphan line and returns the exact fixed HTTP 409")

        preserved_trail = trail_path.read_bytes()
        trail_path.unlink()
        trail_path.symlink_to(root / "retention-target")
        (root / "retention-target").write_bytes(b"keep\n")
        refused_trail = request("POST", "/w/ws/f/1/biblioteca", fields=save_form | {"title": "Blocked trail"})
        ok("REQ-RPT-111", refused_trail[0] == 409
           and refused_trail[2] == library.RETENTION_REFUSED and (root / "retention-target").read_bytes() == b"keep\n"
           and not any(item.get("title") == "Blocked trail" for item in library.load_library()[0]),
           "unsafe retention link produces its fixed HTTP 409 without an entry or target mutation")
        trail_path.unlink()
        os.mkfifo(trail_path)
        fifo_trail = request("POST", "/w/ws/f/1/biblioteca", fields=save_form | {"title": "Blocked FIFO trail"})
        ok("REQ-RPT-111", fifo_trail[0] == 409 and fifo_trail[2] == library.RETENTION_REFUSED
           and stat.S_ISFIFO(trail_path.lstat().st_mode)
           and not any(item.get("title") == "Blocked FIFO trail" for item in library.load_library()[0]),
           "FIFO retention path produces fixed HTTP 409 without a library entry")
        trail_path.unlink()
        trail_path.write_bytes(preserved_trail)

        saved_before_hypothesis = (workspace / "findings.jsonl").read_bytes()
        trail_before_hypothesis = trail_path.read_bytes()
        hypothesis_get = request("GET", f"/w/ws/biblioteca/{ident}/hipotesis")
        hypothesis_fields = {"title": "Synthetic hypothesis", "severity": "medium", "target": "example.invalid",
                             "artifact": "proof.txt", "quote": "synthetic quote", "summary": "generic summary",
                             "references": "https://example.invalid/hypothesis-ref\n",
                             "ficha": ticket(ctx, "hipotesis-biblioteca", "ws", ident)}
        hypothesis = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields)
        hypothesis_location = hypothesis[1].get("location", "")
        new_line = re.fullmatch(r"/w/ws/f/(\d+)", hypothesis_location)
        rows_after_hypothesis = dict(read_ledger(root, "ws").rows)
        created = rows_after_hypothesis.get(int(new_line[1])) if new_line else None
        hypothesis_checks = (
            hypothesis_get[0] == 200,
            all(label in hypothesis_get[2] for label in ("Ruta relativa del artefacto", "Cita literal de una línea", "Referencias externas (una por línea)")),
            '<option value="medium">Media</option>' in hypothesis_get[2] or '<option value="medium" selected>Media</option>' in hypothesis_get[2],
            'name="title" required maxlength="200"' in hypothesis_get[2],
            'name="severity" required' in hypothesis_get[2] and 'name="remediation_term"' in hypothesis_get[2],
            'name="artifact" required aria-describedby="biblioteca-artifact-help" value=""' in hypothesis_get[2],
            'name="quote" required aria-describedby="biblioteca-quote-help" value=""' in hypothesis_get[2],
            'form method="post" action="/w/ws/biblioteca/' in hypothesis_get[2] and 'data-sin-guardar' in hypothesis_get[2],
            '<small id="biblioteca-artifact-help">Ruta relativa a un artefacto ya existente del workspace.</small>' in hypothesis_get[2],
            '<small id="biblioteca-quote-help">Cita literal obligatoria de una sola línea que debe aparecer en él.</small>' in hypothesis_get[2],
            hypothesis[0] == 303 and created is not None,
            created is not None and created["status"] == "hypothesis" and created["evidence"]["artifact"] == "proof.txt",
            created is not None and created["evidence"]["quote"] == "synthetic quote" and not created["evidence"].get("command"),
            created is not None and created["references"] == ["https://example.invalid/hypothesis-ref"],
            created is not None and not created["evidence"].get("output") and "artifact_sha256" not in created["evidence"],
            trail_path.read_bytes() == trail_before_hypothesis,
        )
        ok("REQ-RPT-111", all(hypothesis_checks),
           f"workspace-scoped creation validates blank evidence and creates only a hypothesis without retention: {hypothesis_checks}")

        def rejected_ledger(name, contents=None, special=None):
            case_workspace = make_workspace(root, name, contents)
            (case_workspace / "proof.txt").write_text("before synthetic quote after\n", encoding="utf-8")
            case_ledger = case_workspace / "findings.jsonl"
            if special == "symlink":
                linked_target = tmp / f"{name}-ledger-target"
                linked_target.write_bytes(b"{}\n")
                case_ledger.unlink()
                case_ledger.symlink_to(linked_target)
            elif special == "fifo":
                case_ledger.unlink()
                os.mkfifo(case_ledger)
            fields = hypothesis_fields | {"ficha": ticket(ctx, "hipotesis-biblioteca", name, ident)}
            return case_workspace, case_ledger, fields

        _, missing_ledger, missing_fields = rejected_ledger("missing-ledger")
        missing_response = request("POST", f"/w/missing-ledger/biblioteca/{ident}/hipotesis", fields=missing_fields)
        ok("REQ-RPT-111", missing_response[0] == 409 and not missing_ledger.exists()
           and "Este workspace no tiene ledger todavía. No se creó nada." in missing_response[2]
           and trail_path.read_bytes() == trail_before_hypothesis,
           "missing ledger receives fixed HTTP 409 and creates no ledger, row or retention record")

        _, linked_ledger, linked_fields = rejected_ledger("linked-ledger", [], "symlink")
        linked_target_bytes = linked_ledger.resolve().read_bytes()
        linked_response = request("POST", f"/w/linked-ledger/biblioteca/{ident}/hipotesis", fields=linked_fields)
        ok("REQ-RPT-111", linked_response[0] == 409 and linked_ledger.is_symlink()
           and linked_ledger.resolve().read_bytes() == linked_target_bytes
           and str(linked_ledger.resolve()) not in linked_response[2]
           and trail_path.read_bytes() == trail_before_hypothesis,
           "linked ledger receives fixed HTTP 409 without following or changing its target")

        _, fifo_ledger, fifo_fields = rejected_ledger("fifo-ledger", [], "fifo")
        fifo_response = request("POST", f"/w/fifo-ledger/biblioteca/{ident}/hipotesis", fields=fifo_fields)
        ok("REQ-RPT-111", fifo_response[0] == 409 and stat.S_ISFIFO(fifo_ledger.lstat().st_mode)
           and trail_path.read_bytes() == trail_before_hypothesis,
           "FIFO ledger receives fixed HTTP 409 without blocking I/O or retention")

        _, large_ledger, large_fields = rejected_ledger("large-ledger", "{}\n")
        large_before = large_ledger.read_bytes()
        with mock.patch.object(ledger_pkg.io_safe, "LEDGER_MAX_BYTES", len(large_before) - 1):
            large_response = request("POST", f"/w/large-ledger/biblioteca/{ident}/hipotesis", fields=large_fields)
        ok("REQ-RPT-111", large_response[0] == 409 and large_ledger.read_bytes() == large_before
           and "El ledger supera el tamaño permitido. No se creó nada." in large_response[2]
           and trail_path.read_bytes() == trail_before_hypothesis,
           "over-limit ledger receives fixed HTTP 409 without a row or retention write")

        _, corrupt_ledger, corrupt_fields = rejected_ledger("corrupt-ledger", "{invalid\n")
        corrupt_before = corrupt_ledger.read_bytes()
        corrupt_response = request("POST", f"/w/corrupt-ledger/biblioteca/{ident}/hipotesis", fields=corrupt_fields)
        ok("REQ-RPT-111", corrupt_response[0] == 409 and corrupt_ledger.read_bytes() == corrupt_before
           and "No se pudo leer el ledger. No se creó nada." in corrupt_response[2]
           and trail_path.read_bytes() == trail_before_hypothesis,
           "corrupt ledger receives fixed HTTP 409 without rewriting evidence")
        ledger_after_hypothesis = (workspace / "findings.jsonl").read_bytes()
        invalid_web_fields = (
            ({"title": "T" * 201}, "title cap"),
            ({"target": "x" * 201}, "target cap"),
            ({"summary": "safe\u202evalue"}, "prose control"),
            ({"cvss_vector": "x" * 101}, "vector cap"),
            ({"references": "r" * 513}, "reference cap"),
            ({"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, "CVSS justification"),
        )
        for invalid_fields, label in invalid_web_fields:
            with mock.patch.object(library_views._ledger, "add_row", wraps=library_views._ledger.add_row) as writer:
                rejected = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis",
                                   fields=hypothesis_fields | invalid_fields)
            ok("REQ-RPT-111", rejected[0] == 422 and writer.call_count == 0
               and (workspace / "findings.jsonl").read_bytes() == ledger_after_hypothesis
               and trail_path.read_bytes() == trail_before_hypothesis,
               f"{label} is refused by the web handler before the shared writer")

        bad_quote = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields | {"quote": "not present"})
        duplicate_artifact = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis",
                                     fields=hypothesis_fields | {"artifact": ["proof.txt", "proof.txt"]})
        smuggled = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields | {"status": "confirmed"})
        global_create = request("POST", f"/biblioteca/{ident}/hipotesis", fields=hypothesis_fields)
        missing_artifact = dict(hypothesis_fields); missing_artifact.pop("artifact")
        missing_quote = dict(hypothesis_fields); missing_quote.pop("quote")
        multiline_quote = hypothesis_fields | {"quote": "synthetic\nquote"}
        (workspace / "proof-link.txt").symlink_to(workspace / "proof.txt")
        os.mkfifo(workspace / "proof-fifo")
        (workspace / "proof-dir").mkdir()
        os.link(workspace / "findings.jsonl", workspace / "ledger-alias.txt")
        unsafe_artifacts = [request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=missing_artifact),
                            request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=missing_quote),
                            request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=multiline_quote)]
        unsafe_artifacts.extend(request("POST", f"/w/ws/biblioteca/{ident}/hipotesis",
                                        fields=hypothesis_fields | {"artifact": bad_path})
                                for bad_path in ("../proof.txt", "proof-link.txt", "proof-fifo", "proof-dir", "ledger-alias.txt", "findings.jsonl"))
        for planted in (workspace / "proof-link.txt", workspace / "proof-fifo", workspace / "proof-dir", workspace / "ledger-alias.txt"):
            if planted.is_dir() and not planted.is_symlink(): planted.rmdir()
            else: planted.unlink()
        ok("REQ-RPT-111", bad_quote[0] == 422 and "before synthetic quote after" not in bad_quote[2]
           and 'name="quote" required aria-invalid="true" aria-describedby="biblioteca-quote-help biblioteca-quote-error-1"' in bad_quote[2]
           and 'id="biblioteca-quote-error-1" class="field-error"' in bad_quote[2]
           and duplicate_artifact[0] == 400 and smuggled[0] == 400 and global_create[0] == 404
           and 'name="artifact" required aria-invalid="true" aria-describedby="biblioteca-artifact-help biblioteca-artifact-error-1"' in unsafe_artifacts[0][2]
           and 'id="biblioteca-artifact-error-1" class="field-error"' in unsafe_artifacts[0][2]
           and all(response[0] == 422 for response in unsafe_artifacts)
           and (workspace / "findings.jsonl").read_bytes() == ledger_after_hypothesis
           and trail_path.read_bytes() == trail_before_hypothesis,
           "absent, nonliteral, multiline, foreign, linked, special and control evidence refuse; duplicate and prohibited fields are 400 and no route writes")

        bad_host = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields,
                           extra={"Host": "localhost:4993"})
        bad_origin = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields,
                             extra={"Origin": "http://localhost:4993"})
        bad_fetch = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields,
                            extra={"Sec-Fetch-Site": "cross-site"})
        too_long_ctx = dataclasses.replace(ctx, too_long=True)
        too_long = request("POST", f"/w/ws/biblioteca/{ident}/hipotesis", fields=hypothesis_fields, c=too_long_ctx)
        bad_method = request("PUT", f"/w/ws/biblioteca/{ident}/hipotesis")
        ok("REQ-RPT-111", (bad_host[0], bad_origin[0], bad_fetch[0], too_long[0], bad_method[0]) == (403, 403, 403, 413, 405)
           and (workspace / "findings.jsonl").read_bytes() == ledger_after_hypothesis,
           "new hypothesis route enforces Host, Origin, fetch site, body cap and method before writing")

        current_for_posts = next(item for item in library.load_library()[0] if item["id"] == ident)
        edit_post_form = {**{key: current_for_posts.get(key, "") for key in library.LIBRARY_FIELDS},
                          "confirmar": "si", "visto": current_for_posts["_expect"],
                          "ficha": ticket(ctx, "biblioteca", ident, current_for_posts["_expect"])}
        delete_post_form = {"confirmar": "si", "visto": current_for_posts["_expect"],
                            "ficha": ticket(ctx, "biblioteca-borrar", ident, current_for_posts["_expect"])}
        post_routes = (
            ("save", "/w/ws/f/1/biblioteca", save_form),
            ("hypothesis", f"/w/ws/biblioteca/{ident}/hipotesis", hypothesis_fields),
            ("global edit", f"/biblioteca/{ident}/editar", edit_post_form),
            ("workspace edit", f"/w/ws/biblioteca/{ident}/editar", edit_post_form),
            ("global delete", f"/biblioteca/{ident}/borrar", delete_post_form),
            ("workspace delete", f"/w/ws/biblioteca/{ident}/borrar", delete_post_form),
        )
        post_snapshot = (library.load_library()[0], (workspace / "findings.jsonl").read_bytes(), trail_path.read_bytes())
        matrix = []
        for label, path, good_form in post_routes:
            duplicate_key = "confirmar" if path.endswith("/borrar") else "title"
            duplicate_body = (urlencode(good_form, doseq=True) + "&" + urlencode({duplicate_key: "duplicate"})).encode("utf-8")
            no_ticket = dict(good_form); no_ticket.pop("ficha")
            matrix.append((label, (
                request("POST", path, fields=good_form, extra={"Host": "localhost:4993"})[0],
                request("POST", path, fields=good_form, extra={"Origin": "http://localhost:4993"})[0],
                request("POST", path, fields=good_form, extra={"Sec-Fetch-Site": "cross-site"})[0],
                request("POST", path, fields=good_form, c=too_long_ctx)[0],
                request("POST", path, body=b"\xff")[0],
                request("POST", path, body=duplicate_body)[0],
                request("POST", path, fields=no_ticket)[0],
                request("POST", path, fields=good_form | {"ficha": "invalid-ticket"})[0],
                request("PUT", path)[0],
            )))
        cross_edit = request("POST", f"/biblioteca/{ident}/editar",
                             fields=edit_post_form | {"ficha": delete_post_form["ficha"]})
        cross_delete = request("POST", f"/biblioteca/{ident}/borrar",
                               fields=delete_post_form | {"ficha": edit_post_form["ficha"]})
        post_after = (library.load_library()[0], (workspace / "findings.jsonl").read_bytes(), trail_path.read_bytes())
        ok("REQ-RPT-111", all(statuses == (403, 403, 403, 413, 400, 400, 403, 403, 405)
                               for _, statuses in matrix)
           and cross_edit[0] == cross_delete[0] == 403 and post_after == post_snapshot,
           "every allowed global/workspace POST enforces AC8, rejects duplicate or malformed forms, separates delete tickets, and writes nothing")
        ok("REQ-RPT-111", request("POST", f"/biblioteca/{ident}/hipotesis", fields=hypothesis_fields)[0] == 404,
           "global hypothesis POST remains outside the workspace-scoped creation route")

        # Submit the original filled form through Edit after the unrelated hypothesis was added.
        edit = form_with(filled[2], "/editar")
        changed = edit["fields"] | {"accion": "guardar", "vector": row["cvss_vector"].replace("PR:L", "PR:N")}
        blocked = request("POST", edit["action"], fields=changed)
        ok("REQ-RPT-041", edit["fields"].get("pr") == "L" and blocked[0] == 422
           and "justific" in visible_text(blocked[2]).lower() and "Cambiaste las métricas" not in blocked[2]
           and form_with(blocked[2], "/editar")["fields"]["resumen"] == "generic summary"
           and (workspace / "findings.jsonl").read_bytes() == post_snapshot[1],
           "AC5: a prefilled edit preserves existing CVSS radios and checks a typed vector against severity")
        persisted = request("POST", edit["action"], fields=edit["fields"] | {"accion": "guardar"})
        updated = dict(read_ledger(root, "ws").rows)[1]
        ok("REQ-RPT-039", persisted[0] == 303 and updated["summary"] == "generic summary"
           and updated["impact"] == "generic impact" and all(updated[k] == value for k, value in row.items()),
           "065a: the existing Edit ticket saves proposed fields and preserves the original row values")
        after_edit = (workspace / "findings.jsonl").read_bytes()
        full = request("GET", "/w/ws/f/1", f"editar=1&biblioteca={ident}")
        ok("REQ-RPT-038", full[0] == 200 and "No se rellenó ningún campo porque todos los de esta entrada ya tenían texto." in full[2]
           and "data-sin-guardar" not in form_with(full[2], "/editar")["attrs"]
           and (workspace / "findings.jsonl").read_bytes() == after_edit,
           "065a: a fully populated row stays clean and unchanged")

        valid_page = request("GET", f"/biblioteca/{ident}/editar")
        current = next(item for item in library.load_library()[0] if item["id"] == ident)
        edit_form = {**{key: current.get(key, "") for key in library.LIBRARY_FIELDS}, "confirmar": "si",
                     "visto": current["_expect"], "ficha": ticket(ctx, "biblioteca", ident, current["_expect"])}
        edited = request("POST", f"/biblioteca/{ident}/editar", fields=edit_form | {"summary": "updated generic text"})
        ok("REQ-RPT-111", valid_page[0] == 200 and edited[0] == 303
           and next(item for item in library.load_library()[0] if item["id"] == ident)["summary"] == "updated generic text",
           "entry edit uses its signed content hash and saves through the batch writer")
        delete_path = f"/biblioteca/{ident}/borrar"
        stale_delete = form_with(request("GET", delete_path)[2], "/borrar")["fields"]
        stale_page = request("GET", f"/biblioteca/{ident}/editar")
        stale_entry = next(item for item in library.load_library()[0] if item["id"] == ident)
        stale_form = {**{key: stale_entry.get(key, "") for key in library.LIBRARY_FIELDS}, "confirmar": "si",
                      "visto": stale_entry["_expect"], "ficha": ticket(ctx, "biblioteca", ident, stale_entry["_expect"])}
        library.save_library_entry({**{key: stale_entry[key] for key in library.LIBRARY_FIELDS if key in stale_entry},
                                    "summary": "changed in another tab"}, ident, stale_entry["_expect"])
        ok("REQ-RPT-111", request("POST", delete_path, fields=stale_delete | {"confirmar": "si"})[0] == 409,
           "065a: a signed deletion of an older version cannot remove the replacement")
        stale_edit = request("POST", f"/biblioteca/{ident}/editar", fields=stale_form)
        ok("REQ-RPT-111", stale_page[0] == 200 and stale_edit[0] == 409
           and "Otra pestaña cambió esta entrada. No se guardó nada." in stale_edit[2]
           and next(item for item in library.load_library()[0] if item["id"] == ident)["summary"] == "changed in another tab",
           "an outdated edit ticket cannot overwrite a newer library entry")

        invalid_id = "d" * 16
        invalid_file = xdg / "gekko" / "hallazgos" / (invalid_id + ".json")
        invalid_file.write_text('{"title":', encoding="utf-8")
        invalid_page = request("GET", "/biblioteca")
        delete_invalid = request("GET", f"/biblioteca/{invalid_id}/borrar")
        invalid_hash = hashlib.sha256(invalid_file.read_bytes()).hexdigest()
        invalid_delete_form = {"confirmar": "si", "visto": invalid_hash,
                               "ficha": ticket(ctx, "biblioteca-borrar", invalid_id, invalid_hash)}
        invalid_deleted = request("POST", f"/biblioteca/{invalid_id}/borrar", fields=invalid_delete_form)
        ok("REQ-RPT-111", f"/biblioteca/{invalid_id}/borrar" in invalid_page[2] and delete_invalid[0] == 200
           and invalid_deleted[0] == 303 and not invalid_file.exists(),
           "an invalid stored entry can be deleted by its safe ID and byte hash without an edit path")

        for kind in ("symlink", "fifo"):
            if kind == "symlink":
                invalid_file.symlink_to(workspace / "proof.txt")
            else:
                os.mkfifo(invalid_file)
            path = f"/biblioteca/{invalid_id}/borrar"
            confirmation = request("GET", path)
            fields = form_with(confirmation[2], "/borrar")["fields"]
            removed = request("POST", path, fields=fields | {"confirmar": "si"})
            ok("REQ-RPT-111", confirmation[0] == 200 and removed[0] == 303
               and not os.path.lexists(invalid_file) and "synthetic quote" not in confirmation[2]
               and (workspace / "proof.txt").read_bytes() == b"before synthetic quote after\n",
               f"065a: remove only the confirmed {kind} without following it")

        delete_page = request("GET", delete_path)
        delete_form = form_with(delete_page[2], "/borrar")["fields"]
        delete_form.pop("confirmar", None)
        unconfirmed = request("POST", delete_path, fields=delete_form)
        ok("REQ-RPT-111", unconfirmed[0] == 400 and "Borrar esta entrada de la biblioteca" in delete_page[2]
           and any(e["id"] == ident and e["_expect"] == delete_form["visto"] for e in library.load_library()[0]),
           "065a: no deletion without explicit confirmation")
        deleted = request("POST", delete_path, fields=delete_form | {"confirmar": "si"})
        ok("REQ-RPT-111", delete_page[0] == 200 and deleted[0] == 303
           and "Entrada borrada." in request("GET", "/biblioteca", "borrada=1")[2]
           and not any(item["id"] == ident for item in library.load_library()[0])
           and (workspace / "findings.jsonl").read_bytes() == after_edit and trail_path.read_bytes() == post_snapshot[2],
           "entry deletion has its own confirmation and leaves the ledger and retention untouched")

        pages = (global_page, ws_page, empty_fill, save_get, valid_page, delete_page, hypothesis_get,
                 capacity_global, linked_response, fifo_response, bad_quote, guarded_hypothesis)
        ok("REQ-RPT-007", all(style_of(body) == [_chrome.VIEW_CSS["library"]]
           and headers["content-security-policy"] == _chrome.VIEW_CSP["library"] for _, headers, body in pages),
           "065a: library forms, lists and notices serve the library stylesheet and its exact CSP")
        jargon = ("json", "sha", "slug", "x_", "req-", "validate_field", "cvss_check", "add_row",
                  "save_library_entry", "save_library_many", "append_retention")
        visible = [visible_text(body).casefold() for _, _, body in pages]
        leaks = [(n, term) for n, body in enumerate(visible) for term in jargon if term in body]
        ok("REQ-RPT-111", not leaks, f"065a AC9: no internal jargon in visible copy {leaks}")
