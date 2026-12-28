"""Record state forms, concurrent updates and workspace index."""
from __future__ import annotations

import dataclasses
import hashlib
import html
import html.parser
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

import findings_web
from findings_pkg import cut, io_safe
from findings import STATUSES, fingerprint, set_row
from findings_web import respond
from findings_web_pkg.chrome import CSS, ago
from findings_web_pkg.core import Ctx, HERE, MAX_BODY, editable_reason, read_ledger, ticket, valid_name

from .acceptance import selftest_versioned_matrix
from .markup import form_with, strip_page_js, tiles_of
from .support import HOSTILE, make_workspace, run_node, state_body, tree_digest, view



def check_migration(ok, ctx: Ctx) -> None:
    route = "/w/first/migrar"
    directory = ctx.root / "engagements" / "first"
    state = ctx.root / cut.STATE
    cut._write_state(state / "findings-installation.json", {"id": "a" * 32, "root": cut._root_key(ctx.root)})
    cut._write_state(state / "findings-generation.json", {"state": "ready", "generation": "b" * 32,
                                                        "capabilities": cut.capabilities("postgresql")})
    (state / ".s.PGSQL.5432").touch()
    with mock.patch.object(cut, "store") as store, mock.patch.object(cut, "activate") as activate:
        store.return_value.config.socket_dir = str(state)
        store.return_value.import_receipt.return_value = None
        before = tree_digest(ctx.root)
        review = view(ctx, route)
        cancel = view(ctx, "/")
        form = form_with(review[2], route)
        ok("REQ-RPT-001", review[0] == cancel[0] == 200 and "Sin registro previo" in review[2]
           and "first" in review[2] and 'href="/">Cancelar</a>' in review[2]
           and 'http-equiv="refresh"' not in review[2] and "script-src" not in review[1]["content-security-policy"]
           and form and form["buttons"] == [("confirmar", "migrar")] and tree_digest(ctx.root) == before and not activate.called,
           "a keyboard-accessible migration review and cancellation do not start the cut or reload the review")
        (directory / cut.LEDGER).touch()
        empty = view(ctx, route)
        ok("REQ-RPT-001", "Archivo JSONL previo" in empty[2] and "copia privada" in empty[2]
           and "Registros a importar · <strong>0</strong>" in empty[2] and "Sin registro previo" not in empty[2]
           and view(ctx, "/w/unknown/migrar")[0] == 404 and not activate.called,
           "an empty file needs its own review and private copy, unknown workspace is not a review")
        fields = {**form_with(empty[2], route)["fields"], "confirmar": "migrar"}
        headers = {"Origin": f"http://127.0.0.1:{ctx.port}", "Content-Type": "application/x-www-form-urlencoded"}
        encoded = urlencode(fields).encode()
        before = tree_digest(ctx.root)

        def submit(body=encoded, path=route, **extra):
            return view(ctx, path, method="POST", extra={**headers, **extra}, body=body)

        bad = [urlencode({k: v for k, v in fields.items() if k != missing}).encode() for missing in fields]
        bad += [encoded + b"&" + urlencode({k: v}).encode() for k, v in fields.items()]
        bad += [encoded + b"&bad=x", encoded.replace(b"confirmar=migrar", b"confirmar=no"), b"ficha=%ff"]
        other = urlencode({**fields, "ficha": ticket(ctx, "editar", "first", fields["revision"])}).encode()
        ok("REQ-RPT-008", all(submit(body)[0] == 400 for body in bad)
           and submit(other)[0] == submit(path="/w/second/migrar")[0] == 403
           and submit(**{"Content-Type": "text/plain"})[0] == 415
           and not activate.called and tree_digest(ctx.root) == before,
           "migration requires the exact fields, a positive submit button and a ticket for this operation and space")
        activate.side_effect = io_safe.Refusal("source_changed", "/private/TEXT-FROM-LEDGER")
        stale = submit()
        ok("REQ-RPT-008", stale[0] == 409 and "Volver a revisar" in stale[2]
           and not any(text in stale[2] for text in ("/private", "TEXT-FROM-LEDGER", fields["revision"], fields["ficha"]))
           and tree_digest(ctx.root) == before, "stale migration is recoverable with no output or private paths in the error")
        activate.side_effect = None
        activate.return_value = {"state": "active"}
        answer = submit()
        ok("REQ-RPT-008", answer[0] == 303 and answer[1]["location"] == "/"
           and activate.call_args == mock.call(ctx.root, "first", None, review=fields["revision"]),
           "only an explicit same-origin confirmation submits the signed review and redirects to the index")
        (directory / cut.LEDGER).write_text('{"id": "X", "title": "CANARY-MIGRATION"}\n{')
        invalid = view(ctx, route)
        ok("REQ-RPT-008", invalid[0] == 409 and "CANARY-MIGRATION" not in invalid[2]
           and not form_with(invalid[2], route) and not (directory / cut.CUT).exists(),
           "invalid JSONL creates no journal or confirmation form and does not echo the source")


def check_legacy_readonly(ok, tmp: Path) -> None:
    name = "legacy-readonly"
    root = tmp / "readonly"
    original = {"id": "F-0001", "title": "synthetic", "status": "hypothesis"}
    directory = make_workspace(root, name, [original])
    ledger = directory / "findings.jsonl"
    preimage = ledger.read_bytes()
    ctx = Ctx(root, 4997, True)
    path = f"/w/{name}/f/1"
    with mock.patch.dict(os.environ, GEKKO_JSONL_FIXTURE_ROOT=""):
        status, _, page = view(ctx, path)
        inventory, _, gallery = view(ctx, f"/w/{name}/galeria")
        rejected, _, message = view(ctx, path + "/estado", method="POST",
                                    body=state_body(ctx, name, 1, original, estado="triaged"))
    ok("REQ-LED-028", status == inventory == 200 and rejected == 409
       and "activar PostgreSQL" in page and "activar PostgreSQL" in gallery and "activar PostgreSQL" in message
       and '/estado"' not in page and 'class="gal-up"' not in gallery
       and ledger.read_bytes() == preimage and not (directory / "evidencia").exists(),
       "ordinary web reads show the legacy backend as read-only, including reports and attachment controls")


def selftest_state(ok, tmp: Path) -> None:
    check_legacy_readonly(ok, tmp)
    selftest_versioned_matrix(ok, tmp)
    # ---- REQ-RPT-001
    root1 = tmp / "r1"
    make_workspace(root1, "alpha", [{"id": "F-0001", "title": "CANARY-TITLE", "severity": "critical", "status": "confirmed",
                                      "target": "CANARY-TARGET", "evidence": {"output": "CANARY-OUT"}, "corroboration": "x"},
                                     {"id": "F-0002", "title": "t2", "severity": "high", "status": "hypothesis"}])
    make_workspace(root1, "beta")
    make_workspace(root1, "noscope", scope=False)
    make_workspace(root1, "has space")
    make_workspace(root1, "none")
    make_workspace(root1, "-lead")
    make_workspace(tmp, "outside-ws")
    (root1 / "engagements" / "escape").symlink_to(tmp / "engagements" / "outside-ws")
    (root1 / "engagements" / "afile").write_text("x")
    root_state = tmp / "state"
    state_dir = make_workspace(root_state, "ws", [{"id": "F-1", "title": "state", "severity": "low",
                                                    "status": "confirmed", "target": "fixture",
                                                    "evidence": {"artifact": "prueba.txt", "quote": "uid=0(root)"}},
                                                   {"id": "F-2", "title": "second", "severity": "low",
                                                    "status": "hypothesis", "target": "fixture"}])
    # REQ-LED-012: a row the web confirms carries an artifact inside the workspace and the quote checked on it
    (state_dir / "prueba.txt").write_text("$ id\nuid=0(root) gid=0(root)\n")
    ctx_state = Ctx(root_state, 4998, True)
    original_state = dict(read_ledger(root_state, "ws").rows)[1]
    form_state = state_body(ctx_state, "ws", 1, original_state, estado="confirmed",
                            corroboracion="second signal")
    action = view(ctx_state, "/w/ws/f/1/estado", method="POST",
                  extra={"Sec-Fetch-Site": "same-origin"},
                  body=form_state)
    saved_state = dict(read_ledger(root_state, "ws").rows)[1]
    ok("REQ-RPT-018", action[0] == 303 and saved_state.get("corroboration") == "second signal"
       and "sin corroboración" not in view(ctx_state, "/w/ws/")[2]
       and "sin corroboración" not in view(ctx_state, "/w/ws/f/1")[2],
       "valid state form saves through the shared ledger rule")
    after_first_save = (state_dir / "findings.jsonl").read_bytes()
    duplicate_save = view(ctx_state, "/w/ws/f/1/estado", method="POST",
                          extra={"Sec-Fetch-Site": "same-origin"}, body=form_state)
    ok("REQ-RPT-020", duplicate_save[0] == 409
       and (state_dir / "findings.jsonl").read_bytes() == after_first_save,
       "a duplicate submission with an old fingerprint writes once")
    location = action[1]["location"]
    success_query = location.partition("?")[2]
    success_page = view(ctx_state, "/w/ws/f/1", query=success_query)[2]
    view(ctx_state, "/w/ws/f/1", query=success_query)
    ok("REQ-RPT-018", "Estado guardado: Confirmado → Confirmado" in success_page,
       "saved notice uses the previous and current state only for the current row fingerprint")
    ok("REQ-RPT-020", (state_dir / "findings.jsonl").read_bytes() == after_first_save,
       "reloading the success URL does not write")
    root_blank = tmp / "state-blank"
    blank_dir = make_workspace(root_blank, "ws", '{"id":"F-A","title":"first","severity":"low","status":"hypothesis"}\n'
                               '\n{"id":"F-B","title":"second","severity":"low","status":"hypothesis"}\n')
    ctx_blank = Ctx(root_blank, 4998, True)
    blank_row = dict(read_ledger(root_blank, "ws").rows)[3]
    blank_save = view(ctx_blank, "/w/ws/f/3/estado", method="POST", extra={"Sec-Fetch-Site": "same-origin"},
                      body=state_body(ctx_blank, "ws", 3, blank_row, estado="triaged"))
    blank_location = blank_save[1]["location"]
    blank_page = view(ctx_blank, blank_location.partition("?")[0], query=blank_location.partition("?")[2])
    ok("REQ-RPT-018", blank_save[0] == 303 and blank_location.startswith("/w/ws/f/2?")
       and "F-B" in blank_page[2] and "Estado guardado: Hipótesis → Triado" in blank_page[2],
       "a ledger with a blank line before the saved row redirects to the row's new line, showing the same id and the success notice")
    ok("REQ-RPT-018", view(ctx_state, "/w/ws/f/1/estado", method="GET")[0] == 404
       and all(view(ctx_state, "/w/ws/f/1/estado", method=m)[0] == 405
               for m in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")),
       "state action accepts only POST and GET does not expose it")
    state_rows = [r for _, r in read_ledger(root_state, "ws").rows]
    state_rows[0].pop("corroboration", None)
    (state_dir / "findings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in state_rows))
    before_state = (state_dir / "findings.jsonl").read_bytes()
    no_signal_state = dict(read_ledger(root_state, "ws").rows)[1]
    rejected = state_body(ctx_state, "ws", 1, no_signal_state, estado="confirmed")
    rejected_response = view(ctx_state, "/w/ws/f/1/estado", method="POST",
                             extra={"Sec-Fetch-Site": "same-origin"}, body=rejected)
    ok("REQ-RPT-018", rejected_response[0] == 422 and "no se guardó nada" in rejected_response[2]
       and (state_dir / "findings.jsonl").read_bytes() == before_state,
       "confirmation without corroboration is refused without writing")
    for site in ("cross-site", "same-site", "none"):
        denied = view(ctx_state, "/w/ws/f/1/estado", method="POST", extra={"Sec-Fetch-Site": site},
                      body=state_body(ctx_state, "ws", 1, saved_state, estado="triaged"))
        ok("REQ-RPT-019", denied[0] == 403, f"state action rejects Sec-Fetch-Site {site}")
    forged = state_body(ctx_state, "ws", 1, saved_state, estado="triaged", ficha="invented")
    nonascii_ticket = state_body(ctx_state, "ws", 1, saved_state, estado="triaged", ficha="á")
    no_ticket = urlencode({"estado": "triaged", "corroboracion": "", "bloqueo": "",
                           "visto": fingerprint(saved_state)}).encode()
    ok("REQ-RPT-019", view(ctx_state, "/w/ws/f/1/estado", method="POST", body=forged)[0] == 403
       and view(ctx_state, "/w/ws/f/1/estado", method="POST", body=nonascii_ticket)[0] == 403
       and view(ctx_state, "/w/ws/f/1/estado", method="POST", body=no_ticket)[0] == 403,
       "state action rejects missing, forged and non-ASCII tickets with 403")
    wrong_line_ticket = state_body(ctx_state, "ws", 1, saved_state, estado="triaged")
    wrong_workspace_ticket = state_body(ctx_state, "ws", 1, saved_state, estado="triaged")
    make_workspace(root_state, "other", [{"id": "F-1", "title": "other", "status": "hypothesis"}])
    other_sha = hashlib.sha256((root_state / "engagements" / "other" / "findings.jsonl").read_bytes()).hexdigest()
    wrong_line = view(ctx_state, "/w/ws/f/2/estado", method="POST", body=wrong_line_ticket)
    wrong_workspace = view(ctx_state, "/w/other/f/1/estado", method="POST", body=wrong_workspace_ticket)
    bad_host = respond("POST", "/w/ws/f/1/estado", "", {"Host": f"localhost:{ctx_state.port}"}, ctx_state, b"")
    bad_peer = respond("POST", "/w/ws/f/1/estado", "", {"Host": f"127.0.0.1:{ctx_state.port}"},
                       dataclasses.replace(ctx_state, peer_ok=False), b"")
    ok("REQ-RPT-019", wrong_line[0] == wrong_workspace[0] == bad_host[0] == bad_peer[0] == 403
       and hashlib.sha256((root_state / "engagements" / "other" / "findings.jsonl").read_bytes()).hexdigest() == other_sha,
       "tickets are bound to the workspace and line; invalid host and peer stay fixed 403")
    valid_no_fetch = state_body(ctx_state, "ws", 1, no_signal_state, estado="triaged")
    ok("REQ-RPT-019", view(ctx_state, "/w/ws/f/1/estado", method="POST", body=valid_no_fetch)[0] == 303,
       "valid state ticket works without Sec-Fetch-Site")
    missing_ws = view(ctx_state, "/w/missing/f/1/estado", method="POST", body=valid_no_fetch)
    missing_line = view(ctx_state, "/w/ws/f/99/estado", method="POST", body=valid_no_fetch)
    ok("REQ-RPT-019", missing_ws[0] == missing_line[0] == 404
       and not (root_state / "engagements" / "missing").exists()
       and hashlib.sha256((root_state / "engagements" / "other" / "findings.jsonl").read_bytes()).hexdigest() == other_sha,
       "missing workspace and line answer 404 without creating a workspace or changing another ledger")
    invalid_utf8 = view(ctx_state, "/w/ws/f/1/estado", method="POST",
                        extra={"Sec-Fetch-Site": "same-origin"}, body=b"\xff")
    invalid_encoded = view(ctx_state, "/w/ws/f/1/estado", method="POST", body=b"estado=triaged&corroboracion=%FF")
    too_large = dataclasses.replace(ctx_state, too_long=True)
    before_large = (state_dir / "findings.jsonl").read_bytes()
    large_response = view(too_large, "/w/ws/f/1/estado", method="POST",
                          extra={"Sec-Fetch-Site": "same-origin"}, body=b"x" * (MAX_BODY + 1))
    ok("REQ-RPT-019", invalid_utf8[0] == invalid_encoded[0] == 400 and large_response[0] == 413
       and str(MAX_BODY) in large_response[2]
       and (state_dir / "findings.jsonl").read_bytes() == before_large,
       "invalid UTF-8 and oversized state requests are refused without writing")
    stale_row = dict(read_ledger(root_state, "ws").rows)[1]
    stale_form = state_body(ctx_state, "ws", 1, stale_row, estado="refuted")
    set_row(state_dir / "findings.jsonl", "F-1", status="refuted", refutation="nota de prueba")
    stale_response = view(ctx_state, "/w/ws/f/1/estado", method="POST",
                          extra={"Sec-Fetch-Site": "same-origin"}, body=stale_form)
    ok("REQ-RPT-020", stale_response[0] == 409 and "cambió" in stale_response[2]
       and "refuted" in stale_response[2], "stale state form refuses and preserves operator text")
    detail_state = view(ctx_state, "/w/ws/f/1")[2]
    ok("REQ-RPT-018", "<details id=\"estado\"" in detail_state
       and all(f'value="{s}"' in detail_state for s in STATUSES)
       and "<script" not in strip_page_js(detail_state) and "form-action 'self'" in view(ctx_state, "/w/ws/f/1")[1]["content-security-policy"],
       "state form is collapsed, uses exact status tokens and stays within the existing CSP")
    invalid_state = state_body(ctx_state, "ws", 1, dict(read_ledger(root_state, "ws").rows)[1], estado="CONFIRMED")
    incomplete = b"estado=triaged"
    ok("REQ-RPT-018", view(ctx_state, "/w/ws/f/1/estado", method="POST", body=invalid_state)[0] == 400
       and view(ctx_state, "/w/ws/f/1/estado", method="POST", body=incomplete)[0] == 400,
       "unknown status and missing fields are rejected")
    hostile_text = "\r\n".join(HOSTILE)
    invisible_text = "\u202e\u200b\ufeff"
    current_state = dict(read_ledger(root_state, "ws").rows)[1]
    hostile_form = state_body(ctx_state, "ws", 1, current_state, estado="triaged",
                              corroboracion=hostile_text, bloqueo=invisible_text, title="ignored",
                              severity="critical", summary="ignored", cvss="10", artifact="loot/ignored", id="F-evil")
    hostile_saved = view(ctx_state, "/w/ws/f/1/estado", method="POST",
                         extra={"Sec-Fetch-Site": "same-origin"}, body=hostile_form)
    hostile_row = dict(read_ledger(root_state, "ws").rows)[1]
    hostile_page = view(ctx_state, "/w/ws/f/1")[2]
    ok("REQ-RPT-018", hostile_saved[0] == 303
       and hostile_row["corroboration"] == "\n".join(HOSTILE)
       and "blocker" not in hostile_row and hostile_row["title"] == "state"
       and hostile_row["severity"] == "low" and "summary" not in hostile_row and "cvss" not in hostile_row
       and hostile_row["id"] == "F-1"
       and hostile_row.get("evidence") == current_state.get("evidence")
       and "<script" not in strip_page_js(hostile_page) and "<img" not in hostile_page and "<svg onload" not in hostile_page
       and "&lt;script&gt;" in hostile_page and "\u202e" not in hostile_page and "\x1b" not in hostile_page,
       "submitted text is retained, extra fields ignored, and hostile text stays escaped")
    make_workspace(root_state, "reject-hostile", [{"id": "F-1", "status": "hypothesis"}])
    reject_ctx = Ctx(root_state, 4998, True)
    reject_row = dict(read_ledger(root_state, "reject-hostile").rows)[1]
    reject_form = state_body(reject_ctx, "reject-hostile", 1, reject_row, estado="needs_validation",
                             corroboracion=hostile_text, bloqueo=" ")
    reject_hostile_page = view(reject_ctx, "/w/reject-hostile/f/1/estado", method="POST",
                               body=reject_form)
    ok("REQ-RPT-007", reject_hostile_page[0] == 422 and "&lt;script&gt;" in reject_hostile_page[2]
       and "<script" not in strip_page_js(reject_hostile_page[2]) and "<img" not in reject_hostile_page[2],
       "rejection preserves hostile text only as escaped form content")
    duplicate_dir = make_workspace(root_state, "duplicate", [dict(hostile_row), dict(hostile_row)])
    duplicate_row = dict(read_ledger(root_state, "duplicate").rows)[1]
    ok("REQ-RPT-018", "exactamente una vez" in view(Ctx(root_state, 4998, True), "/w/duplicate/f/1")[2]
       and editable_reason(duplicate_dir / "findings.jsonl", duplicate_row, [])
       and "líneas inválidas" in editable_reason(state_dir / "findings.jsonl", duplicate_row, [(3, "bad")]),
       "duplicate ids and malformed ledgers do not offer editing")
    broken_dir = make_workspace(root_state, "broken", "{\"id\":\"F-1\",\"status\":\"hypothesis\"}\nnot-json\n")
    broken_ctx = Ctx(root_state, 4998, True)
    broken_row = dict(read_ledger(root_state, "broken").rows)[1]
    broken_form = state_body(broken_ctx, "broken", 1, broken_row, estado="triaged")
    broken_sha = hashlib.sha256((broken_dir / "findings.jsonl").read_bytes()).hexdigest()
    broken_post = view(broken_ctx, "/w/broken/f/1/estado", method="POST", body=broken_form)
    ok("REQ-RPT-018", "líneas inválidas" in view(broken_ctx, "/w/broken/f/1")[2]
       and broken_post[0] == 409 and hashlib.sha256((broken_dir / "findings.jsonl").read_bytes()).hexdigest() == broken_sha,
       "a corrupt ledger shows why editing is unavailable and refuses without writing")
    make_workspace(root_state, "linked-file", [{"id": "F-1", "status": "hypothesis"}])
    linked_file = root_state / "engagements" / "linked-file" / "findings.jsonl"
    linked_file.unlink()
    linked_file.symlink_to(state_dir / "findings.jsonl")
    linked_file_ctx = Ctx(root_state, 4998, True)
    linked_detail = view(linked_file_ctx, "/w/linked-file/f/1")[2]
    linked_file_post = view(linked_file_ctx, "/w/linked-file/f/1/estado", method="POST",
                            body=state_body(linked_file_ctx, "linked-file", 1, {"id": "F-1"}, estado="refuted"))
    ok("REQ-RPT-018", "no es un archivo regular" in linked_detail and linked_file_post[0] == 409,
       "a symlink ledger is reported and cannot be written")
    (root_state / "engagements" / "linked").symlink_to(state_dir)
    linked_ctx = Ctx(root_state, 4998, True)
    linked_form = state_body(linked_ctx, "linked", 1, hostile_row, estado="refuted")
    ok("REQ-RPT-019", view(linked_ctx, "/w/linked/f/1/estado", method="POST", body=linked_form)[0] == 409,
       "a workspace directory symlink cannot receive a state write")
    import ast
    forbidden = {"_save", "_locked", "cmd_add", "cmd_set"}

    def raw_writer_uses(source_text: str) -> set[str]:
        module_ast = ast.parse(source_text)
        names = {node.id for node in ast.walk(module_ast) if isinstance(node, ast.Name)}
        attributes = {node.attr for node in ast.walk(module_ast) if isinstance(node, ast.Attribute)}
        imported = {alias.name for node in ast.walk(module_ast) if isinstance(node, ast.ImportFrom)
                    and node.module == "findings" for alias in node.names}
        whole_module = {"import findings" for node in ast.walk(module_ast) if isinstance(node, ast.Import)
                        and any(alias.name == "findings" for alias in node.names)}
        return ((names | attributes | imported) & forbidden) | whole_module

    ok("REQ-RPT-008", raw_writer_uses("_save(a, b)") == {"_save"}
       and raw_writer_uses("import findings\nfindings._save(a, b)") == {"_save", "import findings"}
       and raw_writer_uses("findings._locked(a)") == {"_locked"}
       and raw_writer_uses("from findings import cmd_set as c") == {"cmd_set"}
       and not raw_writer_uses("from findings import set_row\nset_row(a)"),
       "the static check catches bare, attribute and import-module uses of the raw writers")
    web_sources = [HERE / "findings_web.py", *sorted((HERE / "findings_web_pkg").glob("*.py"))]
    all_raw_uses = set().union(*(raw_writer_uses(wf.read_text()) for wf in web_sources))
    ok("REQ-RPT-008", not all_raw_uses
       and "read-only" not in (findings_web.__doc__ or "") and "never a writer" not in (findings_web.__doc__ or ""),
       "web module writes only through set_row and describes its state action")
    class FormFields(html.parser.HTMLParser):
        """The fields a browser would submit for the state form."""
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.fields, self.area = {}, None

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "textarea":
                self.area, self.fields[attrs["name"]] = attrs["name"], ""
            elif tag == "input" and attrs.get("type") == "hidden":
                self.fields[attrs["name"]] = attrs["value"]
            elif tag == "input" and attrs.get("type") == "radio" and "checked" in attrs:
                self.fields[attrs["name"]] = attrs["value"]

        def handle_data(self, data):
            if self.area:
                self.fields[self.area] += data

        def handle_endtag(self, tag):
            if tag == "textarea":
                field_text = self.fields[self.area]
                self.fields[self.area] = field_text[1:] if field_text.startswith("\n") else field_text
                self.area = None

    roundtrip_rows = [{"id": "F-1", "status": "hypothesis", "corroboration": "sig\u200bnal", "blocker": "plain"},
                      {"id": "F-2", "status": "hypothesis", "corroboration": ["curl A", "curl B"]},
                      {"id": "F-3", "status": "hypothesis", "blocker": "\nX"}]
    roundtrip_dir = make_workspace(root_state, "roundtrip", roundtrip_rows)
    roundtrip_ctx = Ctx(root_state, 4998, True)
    roundtrip_ok = []
    for line_number, original in enumerate(roundtrip_rows, 1):
        parser = FormFields()
        state_html = view(roundtrip_ctx, f"/w/roundtrip/f/{line_number}")[2].split('<details id="estado"', 1)[1].split("</form>", 1)[0]
        parser.feed(state_html)
        resubmitted = urlencode({**parser.fields, "estado": "triaged"}).encode()
        saved = view(roundtrip_ctx, f"/w/roundtrip/f/{line_number}/estado", method="POST", body=resubmitted)[0]
        after = dict(read_ledger(root_state, "roundtrip").rows)[line_number]
        roundtrip_ok.append(saved == 303 and after["status"] == "triaged"
                            and all(after.get(k) == original.get(k) for k in ("corroboration", "blocker")))
    ok("REQ-RPT-018", all(roundtrip_ok),
       "resubmitting the rendered form with only the status changed leaves corroboration and blocker byte-identical")
    make_workspace(root_state, "simpleform", [{"id": "F-1", "status": "hypothesis", "corroboration": '"><script>alert(1)</script>', "blocker": "bloq actual"}])
    simple_form = view(Ctx(root_state, 4998, True), "/w/simpleform/f/1")[2].split('<details id="estado"', 1)[1].split("</details>", 1)[0]
    has_rules = CSS.split("@supports selector(:has(*)){", 1)[1] if "@supports selector(:has(*)){" in CSS else ""
    ok("REQ-RPT-018", "¿Qué lo confirma?" in simple_form and "¿Qué falta para validarlo?" in simple_form
       and "Segunda señal independiente (otra herramienta, prueba manual, respuesta capturada). Obligatoria para Confirmado." in simple_form
       and "Obligatorio para Por validar." in simple_form and simple_form.count("Vacío conserva el valor actual.") == 1
       and not any(old in simple_form for old in ("Corroboración actual", "Corroboración nueva", "Bloqueo actual", "Bloqueo nuevo"))
       and '<span class="current">Actual: &quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</span>' in simple_form and '<span class="current">Actual: bloq actual</span>' in simple_form
       and not re.search(r'placeholder="[^"]*(script|bloq actual)', simple_form)
       and "<script>" not in strip_page_js(simple_form) and 'rows="3"' in simple_form and "style=" not in simple_form
       and "#estado form:has(input[value=confirmed]:checked) .need-confirmed{display:grid}" in has_rules
       and "#estado form:has(input[value=needs_validation]:checked) .need-blocked{display:grid}" in has_rules
       and "#estado form:has(input[value=remediated]:checked) .need-retest{display:grid}" in has_rules
       and "Obligatorio para Remediado." in simple_form
       and "#estado .need-confirmed,#estado .need-blocked,#estado .need-retest,#estado .need-refuted{display:none}" in has_rules,
       "UI-r5 estado: one labelled field per requirement with a hint, no actual/nueva lines, the current value as escaped element text under the label (never in an attribute), the fields shown by :has() only inside @supports")
    invisible_ctx = Ctx(root_state, 4998, True)
    invisible_row = {"id": "F-1", "status": "hypothesis"}
    make_workspace(root_state, "invisible", [invisible_row])
    invisible_codes = [view(invisible_ctx, "/w/invisible/f/1/estado", method="POST",
                            body=state_body(invisible_ctx, "invisible", 1, invisible_row, estado="confirmed",
                                            corroboracion=blank))[0] for blank in ("\x00", "\u200b", "\u202e\ufeff")]
    ok("REQ-RPT-018", invisible_codes == [422, 422, 422]
       and "corroboration" not in dict(read_ledger(root_state, "invisible").rows)[1],
       "an invisible corroboration cannot confirm a finding from the web either")
    stale_themed = view(ctx_state, "/w/ws/f/1/estado", method="POST", extra={"Cookie": "gekko_tema=oscuro"},
                        body=state_body(ctx_state, "ws", 1, {**saved_state, "title": "older"}, estado="triaged"))
    ok("REQ-RPT-020", stale_themed[0] == 409 and "tema-oscuro" in stale_themed[2]
       and "<dt>Línea del ledger</dt><dd>1</dd>" in stale_themed[2],
       "a 409 page keeps the theme cookie and shows the ledger line")

    matrix_dir = make_workspace(root_state, "matrix", [{"id": "F-1", "status": "hypothesis"}])
    # REQ-LED-012: a row the web or the CLI confirms carries an artifact and the quote checked on it; the CLI
    # ledgers of this fixture sit directly in root_state, so the artifact lives there too.
    (matrix_dir / "prueba-matrix.txt").write_text("uid=0(root)\n")
    (root_state / "prueba-matrix.txt").write_text("uid=0(root)\n")
    matrix_evidence = {"artifact": "prueba-matrix.txt", "quote": "uid=0(root)"}
    matrix_ctx = Ctx(root_state, 4998, True)
    matrix_codes = []
    for state in STATUSES:
        matrix_row = ({"id": "F-1", "status": "confirmed", "corroboration": "signal", "evidence": matrix_evidence}
                      if state == "remediated" else {"id": "F-1", "status": "hypothesis", "evidence": matrix_evidence})
        (matrix_dir / "findings.jsonl").write_text(json.dumps(matrix_row) + "\n")
        cli_ledger = root_state / f"cli-{state}.jsonl"
        cli_ledger.write_text(json.dumps(matrix_row) + "\n")
        matrix_body = state_body(matrix_ctx, "matrix", 1, matrix_row, estado=state,
                                 corroboracion="signal", bloqueo="blocked", retest="retested", refutacion="tested")
        web_code = view(matrix_ctx, "/w/matrix/f/1/estado", method="POST", body=matrix_body)[0]
        cli_result = subprocess.run([sys.executable, str(HERE / "findings.py"), "set", "--ledger",
                                     str(cli_ledger), "--id", "F-1", "--status", state,
                                     "--corroboration", "signal", "--blocker", "blocked", "--retest", "retested", "--refutation", "tested"],
                                    capture_output=True, text=True)
        matrix_codes.append(web_code == 303 and cli_result.returncode == 0
                            and {k: v for k, v in dict(read_ledger(root_state, "matrix").rows)[1].items()
                                 if k != "updated"}
                            == {k: v for k, v in json.loads(cli_ledger.read_text()).items() if k != "updated"})
    ok("REQ-RPT-018", matrix_codes == [True] * len(STATUSES),
       "web and CLI accept the same six statuses and produce equal rows apart from updated")
    rejected_pairs = []
    for state, corroboration, blocker in (("confirmed", "", ""), ("needs_validation", "", ""),
                                           ("confirmed", " ", ""), ("needs_validation", "", " "),
                                           ("", "", ""), ("unknown", "", "")):
        initial = {"id": "F-1", "status": "hypothesis"}
        (matrix_dir / "findings.jsonl").write_text(json.dumps(initial) + "\n")
        cli_ledger = root_state / "cli-rejected.jsonl"
        cli_ledger.write_text(json.dumps(initial) + "\n")
        before_web, before_cli = (matrix_dir / "findings.jsonl").read_bytes(), cli_ledger.read_bytes()
        web_status = view(matrix_ctx, "/w/matrix/f/1/estado", method="POST",
                          body=state_body(matrix_ctx, "matrix", 1, initial, estado=state,
                                          corroboracion=corroboration, bloqueo=blocker))[0]
        cli = subprocess.run([sys.executable, str(HERE / "findings.py"), "set", "--ledger",
                              str(cli_ledger), "--id", "F-1", "--status", state,
                              "--corroboration", corroboration, "--blocker", blocker],
                             capture_output=True, text=True)
        expected_web = 400 if state in ("", "unknown") else 422
        rejected_pairs.append(web_status == expected_web and cli.returncode != 0
                              and before_web == (matrix_dir / "findings.jsonl").read_bytes()
                              and before_cli == cli_ledger.read_bytes())
    ok("REQ-RPT-018", all(rejected_pairs),
       "web and CLI both refuse missing/blank confirmation data and invalid or empty status without writing")
    existing = {"id": "F-1", "status": "hypothesis", "corroboration": "existing signal", "blocker": "existing blocker",
                "evidence": matrix_evidence}
    (matrix_dir / "findings.jsonl").write_text(json.dumps(existing) + "\n")
    cli_existing = root_state / "cli-existing.jsonl"
    cli_existing.write_text(json.dumps(existing) + "\n")
    existing_form = state_body(matrix_ctx, "matrix", 1, existing, estado="confirmed")
    existing_web = view(matrix_ctx, "/w/matrix/f/1/estado", method="POST", body=existing_form)[0]
    existing_cli = subprocess.run([sys.executable, str(HERE / "findings.py"), "set", "--ledger",
                                   str(cli_existing), "--id", "F-1", "--status", "confirmed"],
                                  capture_output=True, text=True)
    existing_web_row = dict(read_ledger(root_state, "matrix").rows)[1]
    existing_cli_row = json.loads(cli_existing.read_text())
    ok("REQ-RPT-018", existing_web == 303 and existing_cli.returncode == 0
       and {k: v for k, v in existing_web_row.items() if k != "updated"}
       == {k: v for k, v in existing_cli_row.items() if k != "updated"},
       "web and CLI preserve existing corroboration and blocker when submitted fields are blank")
    quote_codes = []
    for evidence, expected in (({"artifact": "prueba-matrix.txt"}, "Falta la cita textual"),
                               ({"artifact": "prueba-matrix.txt", "quote": "uid=1000(user)"}, "La cita no aparece"),
                               ({"artifact": "../prueba-matrix.txt", "quote": "uid=0(root)"}, "No se pudo leer el artefacto")):
        unquoted = {"id": "F-1", "status": "hypothesis", "evidence": evidence}
        (matrix_dir / "findings.jsonl").write_text(json.dumps(unquoted) + "\n")
        before_quote = (matrix_dir / "findings.jsonl").read_bytes()
        code, _, quote_body = view(matrix_ctx, "/w/matrix/f/1/estado", method="POST",
                                   body=state_body(matrix_ctx, "matrix", 1, unquoted, estado="confirmed", corroboracion="signal"))
        quote_codes.append((code, expected in quote_body, (matrix_dir / "findings.jsonl").read_bytes() == before_quote))
    ok("REQ-LED-012", quote_codes == [(422, True, True)] * 3,
       f"the web refuses Confirmado without a quote, with a quote the artifact lacks or with an artifact outside the workspace: 422 in Spanish, nothing written ({quote_codes})")
    ctx1 = Ctx(root1, 4999, True)
    status, _, body = view(ctx1, "/")
    listed = re.findall(r'href="/w/([^"/]+)/"', body)
    ok("REQ-RPT-001", status == 200 and sorted(listed) == ["alpha", "beta"],
       "index lists only workspaces with scope.txt, a valid name and a confined real path")
    ok("REQ-RPT-001", not any(c in body for c in ("CANARY-TITLE", "CANARY-TARGET", "CANARY-OUT")),
       "index shows no finding title, target or evidence")
    index_rows = lambda text_: {m.group(1): r for r in re.findall(r"<tr>.*?</tr>", text_, re.S) if (m := re.search(r'href="/w/([^"/]+)/"', r))}
    beta_row = index_rows(body).get("beta", "")
    ok("REQ-RPT-001", tiles_of(beta_row) == {"Críticos": "0", "Altos": "0", "Por validar": "0", "Confirmados": "0/0"}
       and "Último cambio" in body and '<time title="—">—</time>' in beta_row,
       "workspace without findings.jsonl appears as a row with authorized zero counts and no date")
    pending_root = tmp / "migration-index"
    for name in ("first", "second"):
        make_workspace(pending_root, name)
    (pending_root / cut.STATE).mkdir()
    (pending_root / cut.STATE / "findings-installation.json").touch()
    pending_ctx = Ctx(pending_root, 4999, True)
    with mock.patch.object(cut, "status", side_effect=[{"state": "ready"}, {"state": "unavailable"}]) as status_pg:
        waiting = view(pending_ctx, "/")[2]
        offline = view(pending_ctx, "/")[2]
    ok("REQ-RPT-001", status_pg.call_count == 2 and waiting.count("migración del espacio pendiente") == 2
       and set(tiles_of(waiting).values()) == {"—"} and "<progress" not in waiting
       and "0 hallazgos por validar" not in offline and offline.count("PostgreSQL inaccesible") == 2,
       "one fresh installation check per request, no invented counts when pending or offline")
    marker = pending_root / cut.STATE / "findings-installation.json"
    marker.write_text('{"connection": {"password_env": "GEKKO_TEST_PG_KEY"}}')
    marker.chmod(0o600)
    with mock.patch.object(cut, "status", return_value={"state": "unavailable"}):
        keyless = view(pending_ctx, "/")[2]
        with mock.patch.dict(os.environ, {"GEKKO_TEST_PG_KEY": "x"}):
            keyed = view(pending_ctx, "/")[2]
    marker.write_text("")
    ok("REQ-RPT-114", keyless.count("Falta la clave de PostgreSQL") == 2 and "PostgreSQL inaccesible" not in keyless
       and keyed.count("PostgreSQL inaccesible") == 2 and "Falta la clave" not in keyed,
       "an index without the operational key names the missing key; with it, an outage stays an outage")
    ok("REQ-RPT-001", waiting.count(">Migrar ahora</a>") == 2 and 'href="/w/first/migrar"' in waiting
       and 'aria-label="Migrar ahora · first"' in waiting and "Migrar ahora" not in offline + body,
       "only eligible workspaces get individually named migration actions")
    check_migration(ok, pending_ctx)
    found = view(ctx1, "/", "q=ALP")
    make_workspace(tmp / "rp", "pend", [{"id": "F-1", "title": "t", "severity": "high", "status": "needs_validation"}])
    make_workspace(tmp / "rp", "calm", [{"id": "F-1", "title": "t", "severity": "high", "status": "hypothesis"}])
    pending_only = view(Ctx(tmp / "rp", 4999, True), "/", "pendientes=1")
    hostile_q = view(ctx1, "/", "q=" + "%22%3E%3Cscript%3Ex%3C/script%3E")
    ok("REQ-RPT-001", list(index_rows(found[2])) == ["alpha"] and 'value="ALP"' in found[2] and "1 de 2 workspaces" in found[2]
       and 'http-equiv="refresh"' not in found[2] and "script-src" not in found[1]["content-security-policy"],
       "the index search keeps only the workspaces whose name contains the text (case-insensitive), with no auto-refresh and no script")
    ok("REQ-RPT-001", list(index_rows(pending_only[2])) == ["pend"] and tiles_of(pending_only[2])["Por validar"] == "1"
       and "1 de 2 workspaces" in pending_only[2] and 'content="15"' in pending_only[2],
       "«Solo con pendientes» keeps only workspaces with a needs_validation finding")
    ok("REQ-RPT-001", hostile_q[0] == 200 and "<script>x" not in hostile_q[2] and "&quot;&gt;&lt;script&gt;" in hostile_q[2]
       and not index_rows(hostile_q[2]) and "Ningún workspace coincide" in hostile_q[2],
       "a hostile search text is escaped and matches nothing")
    ok("REQ-RPT-007", all(view(ctx1, p)[2].count('<link rel="icon" type="image/png" href="data:image/png;base64,') == 1 for p in ("/", "/w/alpha/", "/w/alpha/f/1"))
       and view(ctx1, "/favicon.ico")[0] == 404, "every page carries the tab icon inline as a data: PNG; no icon route exists")
    ok("REQ-RPT-001", [ago(1000, 1000 + d) for d in (5, 120, 7200, 3 * 86400)] == ["recién", "hace 2 min", "hace 2 h", "hace 3 d"]
       and ago(None) == "—" and ago(4e11) == "—", "the age is coarse and an absent or absurd mtime shows a dash")
    make_workspace(root1, "gamma", [])
    ok("REQ-RPT-001", 'content="15"' in body, "the index (and only the index) refreshes itself every 15 s")
    ok("REQ-RPT-001", 'href="/w/gamma/"' in view(ctx1, "/")[2], "a workspace created while the module is up appears on the next load")
    shutil.rmtree(root1 / "engagements" / "gamma")
    ok("REQ-RPT-001", 'href="/w/gamma/"' not in view(ctx1, "/")[2] and view(ctx1, "/w/gamma/")[0] == 404,
       "a deleted workspace disappears and its page answers 404")
    ok("REQ-RPT-001", all(view(ctx1, f"/w/{n}/")[0] == 404 for n in ("noscope", "escape", "none", "-lead", "has%20space")),
       "invalid, scope-less and escaping workspaces answer 404")
    names = ["a", "A_b.c-d", "x" * 31, "x" * 32, "", "none", "None", "a/b", "..", "a..b", " a", "a ", ".a", "-a", "_a",
             "a b", "a\n", "é", "0", "a.b", "a..", "ab-", "N0ne"]
    node = run_node("", names)
    ok("REQ-RPT-001", [valid_name(n) for n in names] == node["names"],
       f"the name rule agrees with validWorkspaceName on {len(names)} names")
