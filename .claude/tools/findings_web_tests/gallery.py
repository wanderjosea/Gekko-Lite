"""Gallery, figure size and presentation controls."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from findings import (
    DRAFT_MAX_BYTES, GALLERY_MAX_LIVE, delete_stamp, fingerprint, gallery_upload, prepare_images,
    read_gallery, set_evidence,
)
from findings_fixtures import selftest_jpeg, selftest_png
from findings_web import respond
from findings_web_pkg.chrome import CSP, CSS, DETAIL_SECTIONS, PAGE_JS_HASH
from findings_web_pkg.core import (
    Ctx, DRAFT_MAX_BODY, MAX_BODY, MULTIPART_BODY, body_limit, read_ledger, ticket,
)
from findings_web_pkg.findings_views import state_ticket
from findings_web_pkg.report_views import read_draft

from .markup import form_with, forms_of, markup_problems, strip_page_js
from .support import SAME_ORIGIN, make_workspace, request, urlencode_seq


def selftest_figure_sizes_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 026 (WS part): the size of each capture lives in the report draft, keyed by sha256, and the downloads draw it (REQ-RPT-048, REQ-RPT-064)."""
    root = tmp / "sz"
    ctx = Ctx(root, 4986, True)
    ws = make_workspace(root, "S", [])
    ledger = ws / "findings.jsonl"
    a, b, c = [e.sha256 for e in gallery_upload(ledger, prepare_images([selftest_png(31, 31), selftest_png(32, 32), selftest_png(33, 33)]))]
    rec = lambda sha: {"sha256": sha, "type": "image/png", "estado": "confirmed", "added": "2026-11-18T00:00:00Z", "via": "web"}
    base = {"title": "t", "severity": "high", "target": "lab", "summary": "s"}
    confirmed = {**base, "status": "confirmed", "corroboration": "sig"}
    ledger.write_text("".join(json.dumps(r) + "\n" for r in [
        {"id": "F-1", **confirmed, "evidence": {"command": "c", "screenshots": [rec(a), rec(b)]}},
        {"id": "F-2", **confirmed, "evidence": {"command": "c", "screenshots": [rec(a)]}},
        {"id": "F-3", **base, "status": "hypothesis", "evidence": {"command": "c", "screenshots": [rec(c)]}}]))
    draft_file = ws / ".gekko-web" / "borradores" / "tecnico.json"

    page = lambda tipo="tecnico", **more: request(ctx, "/w/S/reporte", urlencode({"tipo": tipo, "idioma": "es", **more}), extra=SAME_ORIGIN)

    def save(sizes=(), accion="guardar", tipo="tecnico", **extra):
        fields = {k: v for k, v in form_with(page(tipo)[2], "/reporte/borrador")["fields"].items() if not k.startswith("tamano-")}
        pairs = list({**fields, **extra, "accion": accion}.items()) + [(f"tamano-{sha}", size) for sha, size in sizes]
        return request(ctx, "/w/S/reporte/borrador", method="POST", body=urlencode(pairs).encode(), extra=SAME_ORIGIN)

    def download(ext, tipo="tecnico"):
        return request(ctx, f"/w/S/reporte.{ext}", urlencode({"tipo": tipo, "idioma": "es", "ledger": read_ledger(root, "S").digest,
                                                          "borrador": read_draft(ws, tipo)[1]}), extra=SAME_ORIGIN)

    classes = lambda text: re.findall(r'<figure class="fig (f-[pmg])">', text)
    saved_sizes = lambda: json.loads(draft_file.read_text())["tamanos"]
    ledger_bytes = ledger.read_bytes()
    plain = {ext: download(ext) for ext in ("md", "html", "imprimir")}
    ok("REQ-RPT-064", classes(plain["html"][2]) == ["f-g"] * 3 and plain["imprimir"][2] == plain["html"][2],
       "with no draft every figure is grande (the default)")
    saved = save([(a, "pequeña"), (b, "mediana")])
    ok("REQ-RPT-048", saved[0] == 303 and saved_sizes() == {a: "pequeña", b: "mediana"} and ledger.read_bytes() == ledger_bytes,
       "Guardar borrador writes the sizes under `tamanos` of the draft and never touches the ledger")
    after = {ext: download(ext) for ext in ("md", "html", "imprimir")}
    ok("REQ-RPT-064", classes(after["html"][2]) == ["f-p", "f-m", "f-p"] and after["imprimir"][2] == after["html"][2] and after["md"][2] == plain["md"][2]
       and all(r[0] == 200 for r in after.values()) and not any(t in after[ext][2] for ext in ("html", "imprimir") for t in ("tamano-", "<input", "<form", "<label")) and not markup_problems(after["html"][2]),
       "the .html and the .imprimir draw each figure with the class of its saved size (the same capture, the same size, in every finding) and the .md does not change")
    save([(a, "grande"), (b, "mediana")])
    ok("REQ-RPT-048", saved_sizes() == {b: "mediana"}, "grande is the default: it is not stored")
    old_tab = {k: v for k, v in form_with(page()[2], "/reporte/borrador")["fields"].items() if not k.startswith("tamano-")}
    save([(a, "pequeña"), (b, "mediana")])  # another tab
    stale = request(ctx, "/w/S/reporte/borrador", method="POST", body=urlencode(list({**old_tab, "resumen": "T1", "accion": "guardar"}.items())
                                                                         + [(f"tamano-{a}", "grande"), (f"tamano-{b}", "mediana")]).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-048", stale[0] == 409 and f"Tamaños guardados vigentes: {a[:12]}: pequeña" in stale[2] and f"{b[:12]}: mediana" not in stale[2]
       and saved_sizes() == {a: "pequeña", b: "mediana"},
       "a save refused as stale names the sizes another tab saved that differ from the ones sent, and writes nothing")
    save([(b, "mediana")])
    before_bad = draft_file.read_bytes()
    bad = {"valor fuera de lista": [(a, "enorme")], "nombre fuera de forma": [("../x", "grande")], "mayúsculas": [(a.upper(), "grande")],
           "repetido": [(a, "grande"), (a, "mediana")], "captura de una fila no incluida": [(c, "grande")], "sha ajeno": [("f" * 64, "grande")]}
    results = {}
    for label, sizes in bad.items():
        answer = save(sizes, resumen="RESUMEN-TECLEADO")
        results[label] = (answer[0], draft_file.read_bytes() == before_bad and ledger.read_bytes() == ledger_bytes, "RESUMEN-TECLEADO" in answer[2] and "tamaño" in answer[2])
    executive = save([(a, "grande")], tipo="ejecutivo")
    ok("REQ-RPT-048", all(r == (422, True, True) for r in results.values()) and executive[0] == 422 and not draft_file.with_name("ejecutivo.json").exists(),
       f"a size outside the list, a field out of form or repeated, a capture of a row that is not included or foreign, or any size on the Executive report is 422, keeps what was typed and writes nothing (got {results})")
    previewed = save([(a, "pequeña")], accion="previsualizar")
    ok("REQ-RPT-048", previewed[0] == 200 and draft_file.read_bytes() == before_bad, "Vista previa with a size writes nothing")
    save(resumen="otro", vista="md")
    ok("REQ-RPT-048", saved_sizes() == {b: "mediana"} and json.loads(draft_file.read_text())["resumen"] == "otro",
       "a save from a page without size controls (Markdown view) keeps the sizes already saved")
    hand = {"e" * 64: "pequeña", a: "mediana"}
    draft_file.write_text(json.dumps({"tamanos": hand}))
    handed = download("html")
    draft_file.write_text(json.dumps({"tamanos": {a: "x;}body{display:none"}}))
    hostile_page, hostile_dl = page(), download("html")
    ok("REQ-RPT-064", classes(handed[2]) == ["f-m", "f-g", "f-m"] and "e" * 64 not in handed[2]
       and hostile_page[0] == 200 and "El borrador no es válido" in hostile_page[2] and "x;}body" not in hostile_page[2] and hostile_dl[0] == 409 and "x;}body" not in hostile_dl[2],
       "a size for a capture that is not drawn is ignored; a hand-written size outside the list makes the draft invalid and reaches no class, CSS or response")
    draft_file.write_text(json.dumps({"tamanos": {a: "pequeña"}}))
    shown = page()
    preview_form = form_with(shown[2], "/reporte/borrador")
    radios = re.findall(r"<input[^>]*type=\"radio\"[^>]*>", shown[2].split('<section class="report-col report-right"', 1)[1])
    ok("REQ-RPT-021", len(radios) == 6 and all('form="borrador"' in r for r in radios) and all(f'name="tamano-{x}"' in "".join(radios) for x in (a, b)) and c not in shown[2].split("report-right", 1)[1].replace(f"tamano-{c}", "")
       and "".join(radios).count(f'name="tamano-{a}"') == 3 and re.findall(r'</figure><div class="tam" role="group"', shown[2]) == ["</figure><div class=\"tam\" role=\"group\""] * 2
       and [preview_form["fields"][f"tamano-{x}"] for x in (a, b)] == ["pequeña", "grande"] and 'id="borrador"' in shown[2] and not markup_problems(shown[2], script=True) and "style=" not in shown[2],
       "the preview offers three native radios under the first figure of each included capture (once per sha256), with form=\"borrador\", the saved size marked and grande when there is none, none for a row that is not included")
    previewed = save([(a, "mediana")], accion="previsualizar")
    after_preview = form_with(previewed[2], "/reporte/borrador")
    ok("REQ-RPT-021", previewed[0] == 200 and after_preview["fields"][f"tamano-{a}"] == "mediana" and "data-guard" in after_preview["attrs"]
       and "data-sin-guardar" in after_preview["attrs"] and classes(previewed[2]) == ["f-m", "f-g", "f-m"] and draft_file.read_text() == json.dumps({"tamanos": {a: "pequeña"}}),
       "Vista previa draws the chosen size and marks it, as an unsaved value, without writing the draft")
    md_view, executive_page = page(vista="md"), page("ejecutivo")
    ok("REQ-RPT-021", "tamano-" not in strip_page_js(md_view[2]) and "tamano-" not in strip_page_js(executive_page[2]),
       "the Markdown view and the Executive report offer no size control")
    fields = {k: "\u20ac" * 1365 for k in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion", "resumen", "alcance", "metodologia", "limitaciones", "recomendaciones")}
    shas = [f"{i:064x}" for i in range(GALLERY_MAX_LIVE)]
    body = urlencode([*fields.items(), ("tipo", "tecnico"), ("accion", "guardar"), ("visto", "0" * 64), ("ficha", "0" * 64), *((f"tamano-{x}", "pequeña") for x in shas)])
    worst = json.dumps({**{k: "\x01" * 4096 for k in fields}, "tamanos": {x: "mediana" for x in shas}}, ensure_ascii=False).encode()
    ok("REQ-RPT-048", len(body) <= DRAFT_MAX_BODY and len(worst) <= DRAFT_MAX_BYTES,
       f"eleven full fields plus 200 sizes fit the body limit ({len(body)} of {DRAFT_MAX_BODY}) and the file limit ({len(worst)} of {DRAFT_MAX_BYTES})")


def selftest_gallery_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 023a over HTTP-shaped calls: the state route in multipart (T6), then the gallery (T7) and the form (T8)."""
    root = tmp / "gal"
    row = {"title": "t", "severity": "low", "status": "triaged", "target": "x", "evidence": {"command": "c"}}
    ws_a = make_workspace(root, "A", [{"id": "F-1", **row}, {"id": "F-2", **row}, {"id": "F-3", **row}])
    make_workspace(root, "B", [{"id": "F-1", **row}])
    ctx = Ctx(root, 4991, True)
    png_a, png_b = selftest_png(61, 61), selftest_png(62, 62)
    jpg = selftest_jpeg(63, 63)

    def multipart(parts, boundary="XBOUNDARYX"):
        """parts: (name, text) or (name, filename, bytes). Returns (body, content type)."""
        out = b""
        for part in parts:
            if len(part) == 2:
                out += f'--{boundary}\r\nContent-Disposition: form-data; name="{part[0]}"\r\n\r\n'.encode() + part[1].encode() + b"\r\n"
            else:
                out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{part[0]}"; filename="{part[1]}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + part[2] + b"\r\n"
        return out + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"

    def row_of(name, n):
        return dict(read_ledger(root, name).rows)[n]

    def state_parts(name, n, **fields):
        seen = fields.pop("visto", None) or fingerprint(row_of(name, n))
        values = {"estado": row_of(name, n)["status"], "corroboracion": "", "bloqueo": "", "visto": seen, "ficha": state_ticket(ctx, name, n, seen), **fields}
        return [(k, v) for k, v in values.items() if v is not None]

    def post_state_multipart(name, n, parts, ctype=None, body=None, extra=None):
        built, built_type = multipart(parts)
        return request(ctx, f"/w/{name}/f/{n}/estado", method="POST", body=built if body is None else body, extra={**{"Sec-Fetch-Site": "same-origin", "Content-Type": ctype or built_type, **(extra or {})}})

    def tree(name):
        directory = root / "engagements" / name / "evidencia"
        return sorted((p.name, p.read_bytes()) for p in directory.iterdir()) if directory.exists() else []

    tree_names = lambda name: [n for n, _ in tree(name)]
    ledger_a = ws_a / "findings.jsonl"
    # T6: the request — multipart parser, limits, repeated fields, differential with urlencoded
    good, ctype = multipart(state_parts("A", 1))
    parts_257 = [("x", "1")] * (257 - len(state_parts("A", 1))) + state_parts("A", 1)
    parts_256 = parts_257[1:]
    bad_bodies = {
        "sin boundary": (good, "multipart/form-data"),
        "sin cierre": (good[:-len(b"--XBOUNDARYX--\r\n")], ctype),
        "preámbulo": (b"preamble\r\n" + good, ctype),
        "epílogo": (good + b"epilogue", ctype),
        "257 partes": (*multipart(parts_257),),
        "archivo en campo de texto": (*multipart([("estado", "x.png", png_a), *[p for p in state_parts("A", 1) if p[0] != "estado"]]),),
        "texto en archivo": (*multipart([*state_parts("A", 1), ("archivo", "texto")]),),
        "texto no UTF-8": (good.replace(b'name="corroboracion"\r\n\r\n', b'name="corroboracion"\r\n\r\n\xff\xfe'), ctype),
    }
    before = (ledger_a.read_bytes(), tree("A"))
    got = {name: post_state_multipart("A", 1, [], ctype=kind, body=body)[0] for name, (body, kind) in bad_bodies.items()}
    ok("REQ-RPT-060", set(got.values()) == {400} and (ledger_a.read_bytes(), tree("A")) == before, f"a malformed multipart state request is 400 and writes nothing ({got})")
    ledger_bytes = ledger_a.read_bytes()
    ok("REQ-RPT-060", len(parts_257) == 257 and (parts_256_status := post_state_multipart("A", 1, [(f"x{i}", "1") for i in range(256 - len(state_parts("A", 1)))] + state_parts("A", 1))[0]) == 303, f"256 parts are accepted (the 257 case above is 400) ({parts_256_status})")
    ledger_a.write_bytes(ledger_bytes)
    big_text = post_state_multipart("A", 1, state_parts("A", 1, corroboracion="x" * (MAX_BODY + 1)))
    ok("REQ-RPT-019", big_text[0] == 413 and ledger_a.read_bytes() == before[0]
       and body_limit("/w/A/f/1/estado", "application/x-www-form-urlencoded") == MAX_BODY == body_limit("/w/A/f/1/estado") == body_limit("/w/A/galeria", "")
       and body_limit("/w/A/f/1/estado", "multipart/form-data; boundary=x") == MULTIPART_BODY == body_limit("/w/A/galeria", "multipart/form-data; boundary=x")
       and body_limit("/tema", "multipart/form-data; boundary=x") == MAX_BODY and MULTIPART_BODY == 20 * 2**20 + 65536,
       "text parts over MAX_BODY are 413; only the state and gallery routes take 20 MiB + 64 KiB, and only as multipart")
    twice_multi = post_state_multipart("A", 1, [*state_parts("A", 1), ("bloqueo", "otra")])
    seen = fingerprint(row_of("A", 1))
    twice_url = request(ctx, "/w/A/f/1/estado", method="POST", body=urlencode(
        [("estado", "triaged"), ("corroboracion", ""), ("bloqueo", ""), ("bloqueo", "otra"), ("visto", seen), ("ficha", state_ticket(ctx, "A", 1, seen))]).encode(), extra={"Sec-Fetch-Site": "same-origin"})
    ok("REQ-RPT-018", twice_multi[0] == 400 == twice_url[0] and ledger_a.read_bytes() == before[0], "a repeated required field is 400 in multipart and in urlencoded")
    cross = post_state_multipart("A", 1, state_parts("A", 1), extra={"Sec-Fetch-Site": "cross-site"})
    bad_ticket = post_state_multipart("A", 1, state_parts("A", 1, ficha="0" * 64))
    ok("REQ-RPT-019", cross[0] == 403 == bad_ticket[0] and ledger_a.read_bytes() == before[0], "cross-site and a wrong ticket are 403 on the multipart route")
    # differential: no attachments, same answer as urlencoded
    plain_ok = post_state_multipart("A", 1, [*state_parts("A", 1, estado="needs_validation", bloqueo="ver X"), ("archivo", "", b"")])
    url_seen = fingerprint(row_of("A", 2))
    url_ok = request(ctx, "/w/A/f/2/estado", method="POST", body=urlencode(
        {"estado": "needs_validation", "corroboracion": "", "bloqueo": "ver X", "visto": url_seen, "ficha": state_ticket(ctx, "A", 2, url_seen)}).encode(), extra={"Sec-Fetch-Site": "same-origin"})
    drop = lambda r: {k: v for k, v in r.items() if k not in ("id", "updated")}
    plain_bad = post_state_multipart("A", 3, [*state_parts("A", 3, estado="confirmed"), ("archivo", "", b"")])
    url_seen3 = fingerprint(row_of("A", 3))
    url_bad = request(ctx, "/w/A/f/3/estado", method="POST", body=urlencode(
        {"estado": "confirmed", "corroboracion": "", "bloqueo": "", "visto": url_seen3, "ficha": state_ticket(ctx, "A", 3, url_seen3)}).encode(), extra={"Sec-Fetch-Site": "same-origin"})
    ok("REQ-RPT-018", plain_ok[0] == 303 == url_ok[0] and drop(row_of("A", 1)) == drop(row_of("A", 2)) and "screenshots" not in row_of("A", 1)["evidence"]
       and plain_bad[0] == 422 == url_bad[0] and "Falta corroboración" in plain_bad[2] and tree("A") == [],
       "a multipart form without attachments (filename empty) accepts and refuses exactly like the urlencoded one")
    # attach from the gallery and by upload
    gallery_upload(ledger_a, prepare_images([png_a]))
    sha_a = hashlib.sha256(png_a).hexdigest()
    tree_gallery = tree("A")
    stale_pick = post_state_multipart("A", 3, [*state_parts("A", 3, visto="0" * 64), ("elegir", sha_a)])
    stale_up = post_state_multipart("A", 3, [*state_parts("A", 3, visto="0" * 64), ("archivo", "x.png", png_b)])
    row3 = ledger_a.read_bytes()
    ok("REQ-RPT-060", stale_pick[0] == 409 == stale_up[0] and ledger_a.read_bytes() == row3 and tree("A") == tree_gallery
       and hashlib.sha256(png_b).hexdigest() + ".png" not in [n for n, _ in tree("A")], "an old `visto` is 409 choosing and uploading, with no new file")
    stale_bad = post_state_multipart("A", 3, [*state_parts("A", 3, visto="0" * 64), (f"quitar-{sha_a}", "si")])
    ok("REQ-RPT-060", stale_bad[0] == 409, f"an old `visto` with an invalid image field is 409, not 422 ({stale_bad[0]})")
    bad_pick = {name: post_state_multipart("A", 3, [*state_parts("A", 3), *fields])[0] for name, fields in
                {"elegir mal formado": [("elegir", "../x")], "elegir mayúsculas": [("elegir", sha_a.upper())], "elegir dado de baja": [("elegir", "f" * 64)],
                 "quitar traversal": [("quitar-../../x", "1")], "quitar mayúsculas": [(f"quitar-{sha_a.upper()}", "1")], "quitar valor": [(f"quitar-{sha_a}", "si")],
                 "quitar ausente": [(f"quitar-{sha_a}", "1")], "5 archivos": [("archivo", "a.png", png_b)] * 5}.items()}
    ok("REQ-RPT-060", set(bad_pick.values()) == {422} and ledger_a.read_bytes() == row3, f"malformed, missing or too many images are 422 and write nothing ({bad_pick})")
    no_text = post_state_multipart("A", 3, [*state_parts("A", 3, estado="confirmed"), ("elegir", sha_a)])
    ok("REQ-RPT-060", no_text[0] == 422 and "Falta corroboración" in no_text[2] and ledger_a.read_bytes() == row3, "Confirmado with an image and no corroboration is 422")
    by_pick = post_state_multipart("A", 3, [*state_parts("A", 3), ("elegir", sha_a), ("archivo", "../../scope.txt", png_b)])
    shots3 = [x["sha256"] for x in row_of("A", 3)["evidence"]["screenshots"]]
    ok("REQ-RPT-060", by_pick[0] == 303 and shots3 == [sha_a, hashlib.sha256(png_b).hexdigest()] and (ws_a / "scope.txt").read_text() == "10.0.0.5\n"
       and (ws_a / "evidencia" / f"{hashlib.sha256(png_b).hexdigest()}.png").read_bytes() == png_b, "choosing one and uploading another attaches both and the filename is never used")
    bad_image = post_state_multipart("A", 3, [*state_parts("A", 3), ("archivo", "ok.png", png_a), ("archivo", "mala.svg", b"<svg onload=x>")])
    ok("REQ-RPT-060", bad_image[0] == 422 and "archivo 2 de 2" in bad_image[2] and "mala.svg" not in bad_image[2] and "no se guardó nada" in bad_image[2],
       "a rejected upload names the file by its order, never by its filename")

    # T7: the gallery page, upload, image route and delete
    make_workspace(root, "G1", [{"id": "F-1", **row}, {"id": "F-2", **row}])
    make_workspace(root, "G2", [{"id": "F-1", **row}])
    jpg_big = selftest_jpeg(1, 1, segmentos=tuple((0xe1, b"Exif\x00\x00GPS" + b"x" * 60000) for _ in range(5)))
    sha = lambda data: hashlib.sha256(data).hexdigest()
    upload_ticket = lambda name: ("ficha", ticket(ctx, "galeria", name))
    same = {"Sec-Fetch-Site": "same-origin"}

    def upload(name, files, extra=None, ficha=None):
        built, built_type = multipart([ficha or upload_ticket(name), *[("archivo", fname, data) for fname, data in files]])
        return request(ctx, f"/w/{name}/galeria", method="POST", body=built, extra={**{**same, "Content-Type": built_type, **(extra or {})}})

    first_page = request(ctx, "/w/G1/galeria")
    list_page_html = request(ctx, "/w/G1/")[2]
    ok("REQ-RPT-061", first_page[0] == 200 and "Adjuntos está vacío" in first_page[2] and not (root / "engagements" / "G1" / "evidencia").exists()
       and 'href="/w/G1/galeria" aria-current="page"' in first_page[2] and 'href="/w/G1/galeria"' in list_page_html and 'aria-current="page"><span class="ni" aria-hidden="true"><svg class="ico" aria-hidden="true"><use href="#i-image"' not in list_page_html,
       "the sidebar of every page links «Adjuntos»; an empty gallery is 200 and a GET creates nothing")
    posted = upload("G1", [("../../scope.txt", png_a), ("f.jpg", jpg_big)])
    g1 = root / "engagements" / "G1"
    after_upload = request(ctx, "/w/G1/galeria")[2]
    ok("REQ-RPT-059", posted[0] == 303 and posted[1]["location"] == "/w/G1/galeria" and (g1 / "evidencia" / f"{sha(png_a)}.png").read_bytes() == png_a
       and (g1 / "evidencia" / f"{sha(jpg_big)}.jpg").read_bytes() == jpg_big and (g1 / "scope.txt").read_text() == "10.0.0.5\n" and sha(png_a) in after_upload and sha(jpg_big) in after_upload
       and after_upload.count("contiene metadatos") == 1 and after_upload.count("sin uso") == 2
       and f'<img src="/w/G1/galeria/{sha(png_a)}.png" alt="Captura 1" loading="lazy">' in after_upload and "image/jpeg" in after_upload,
       "uploading a PNG and a JPEG stores them under their sha256, lists them with thumbnail, type, size, hash, «contiene metadatos» (only the JPEG) and «sin uso»")
    methods = [request(ctx, "/w/G1/galeria", method=m, extra={**(same or {})})[0] for m in ("PUT", "DELETE", "PATCH")] + [request(ctx, f"/w/G1/galeria/{sha(png_a)}.png", method="HEAD")[0], request(ctx, f"/w/G1/galeria/{sha(png_a)}.png", method="POST", extra={**(same or {})})[0]]
    ok("REQ-RPT-060", methods == [405] * 5, f"the gallery routes answer only GET (and POST on the page and the delete): PUT, DELETE, PATCH, HEAD and POST on the image are 405 ({methods})")
    # AC2: nothing crosses workspaces
    other_get = request(ctx, f"/w/G2/galeria/{sha(png_a)}.png")[0]
    other_pick = post_state_multipart("G2", 1, [*state_parts("G2", 1), ("elegir", sha(png_a))])[0]
    g2_stamp = delete_stamp(read_ledger(root, "G2").digest, read_gallery(root / "engagements" / "G2").digest)
    g2_ticket_delete = request(ctx, f"/w/G2/galeria/{sha(png_a)}.png/borrar", method="POST", body=urlencode({"ficha": ticket(ctx, "baja", "G2", sha(png_a), g2_stamp), "huella": g2_stamp, "confirmar": "1"}).encode(), extra={**{**same, "Content-Type": "application/x-www-form-urlencoded"}})[0]
    before_g1 = tree("G1")
    own_copy = upload("G2", [("same.png", png_a)])
    ok("REQ-RPT-059", (other_get, other_pick, g2_ticket_delete) == (404, 422, 404) and own_copy[0] == 303 and tree("G1") == before_g1
       and (root / "engagements" / "G2" / "evidencia" / f"{sha(png_a)}.png").read_bytes() == png_a, f"an image of G1 is 404 to read, 422 to choose and 404 to delete from G2, and the same bytes uploaded in G2 are its own copy ({other_get}, {other_pick}, {g2_ticket_delete})")
    # AC5: rejection page
    before_rej = tree("G1")
    rejected = upload("G1", [("uno.png", png_b), ("secreto-<b>.svg", b"<svg onload=x>"), ("tres.png", png_b)])
    ok("REQ-RPT-059", rejected[0] == 422 and "archivo 2 de 3" in rejected[2] and "secreto" not in rejected[2] and "no se guardó nada" in rejected[2] and tree("G1") == before_rej,
       "a rejected upload says «archivo 2 de 3» and «no se guardó nada», never the filename, and writes nothing")
    no_files = upload("G1", [])
    ok("REQ-RPT-059", no_files[0] == 422 and tree("G1") == before_rej, "an upload with no file is 422")
    # AC6: tickets of their own domain, cross-site, the 200 cap
    state_t = state_ticket(ctx, "G1", 1, "x")
    bad = {"ficha de estado": upload("G1", [("a.png", png_b)], ficha=("ficha", state_ticket(ctx, "G1", 1, "x")))[0], "sin ficha": upload("G1", [("a.png", png_b)], ficha=("nada", "1"))[0],
           "ficha de otro workspace": upload("G1", [("a.png", png_b)], ficha=("ficha", ticket(ctx, "galeria", "G2")))[0],
           "cross-site": upload("G1", [("a.png", png_b)], extra={"Sec-Fetch-Site": "cross-site"})[0]}
    ok("REQ-RPT-060", bad == {"ficha de estado": 403, "sin ficha": 403, "ficha de otro workspace": 403, "cross-site": 403} and tree("G1") == before_rej, f"the upload needs its own ticket and a same-origin request ({bad})")
    reader = forms_of(after_upload)
    delete_forms = [f for f in reader.forms if (f["action"] or "").endswith("/borrar")]
    png_form = next(f for f in delete_forms if sha(png_a) in f["action"])
    delete_url = png_form["action"]
    send_delete = lambda fields, extra=None, url=delete_url: request(ctx, url, method="POST", body=urlencode(fields).encode(), extra={**{**same, "Content-Type": "application/x-www-form-urlencoded", **(extra or {})}})
    confirmed_png = {**png_form["fields"], "confirmar": "1"}
    cross_ticket = send_delete({**confirmed_png, "ficha": delete_forms[1]["fields"]["ficha"]})[0]
    ok("REQ-RPT-060", cross_ticket == 403 and send_delete(confirmed_png, {"Sec-Fetch-Site": "cross-site"})[0] == 403
       and send_delete({**confirmed_png, "ficha": upload_ticket("G1")[1]})[0] == 403,
       "the ticket to delete X does not delete Y, the upload ticket does not delete, cross-site is refused")
    # attach to F-1 then delete: the row loses it
    set_evidence(g1 / "findings.jsonl", "F-1", status="triaged", choose=[sha(png_a)])
    page_with_use = request(ctx, "/w/G1/galeria")[2]
    delete_form_now = next(f for f in forms_of(page_with_use).forms if (f["action"] or "").endswith("/borrar") and sha(png_a) in f["action"])
    no_confirm = send_delete(delete_form_now["fields"])
    confirmed = {**delete_form_now["fields"], "confirmar": "1"}
    stale_huella = send_delete({**confirmed, "huella": "0" * 64})
    ok("REQ-RPT-060", "/w/G1/f/1" in page_with_use and no_confirm[0] == 422 and stale_huella[0] == 403 and f"{sha(png_a)}.png" in tree_names("G1"),
       "the gallery names the finding that uses an image; deleting without the box is 422 and with a changed stamp (its ticket no longer matches) 403")
    gone = send_delete(confirmed)
    row_after = dict(read_ledger(root, "G1").rows)[1]
    again = send_delete(confirmed)
    ok("REQ-RPT-060", gone[0] == 303 and gone[1]["location"] == "/w/G1/galeria" and row_after["evidence"]["screenshots"] == [] and f"{sha(png_a)}.png" not in tree_names("G1")
       and request(ctx, f"/w/G1/galeria/{sha(png_a)}.png")[0] == 404 and again[0] == 409 and sha(png_a) not in request(ctx, "/w/G1/galeria")[2],
       f"deleting with the box takes the image out of the finding, the folder and the page, and a second delete does not write again ({again[0]})")
    # AC8: the image route
    shown = request(ctx, f"/w/G1/galeria/{sha(jpg_big)}.jpg")
    ok("REQ-RPT-061", shown[0] == 200 and shown[1]["content-type"] == "image/jpeg" and shown[1]["x-content-type-options"] == "nosniff"
       and shown[1]["content-security-policy"] == "default-src 'none'; sandbox" and shown[1]["cross-origin-resource-policy"] == "same-origin"
       and shown[1]["cache-control"] == "no-store" and shown[1]["referrer-policy"] == "same-origin", "the image comes with its validated type, nosniff, a sandbox CSP, same-origin CORP and no-store")
    fetch = {site: request(ctx, f"/w/G1/galeria/{sha(jpg_big)}.jpg", extra={"Sec-Fetch-Site": site})[0] for site in ("cross-site", "same-site", "none", "same-origin")}
    paths = [request(ctx, p)[0] for p in (f"/w/G1/galeria/{sha(jpg_big).upper()}.jpg", f"/w/G1/galeria/{sha(jpg_big)}.PNG", f"/w/G1/galeria/{sha(jpg_big)}.jpeg",
                                     "/w/G1/galeria/galeria.jsonl", "/w/G1/galeria/%2e%2e/findings.jsonl", f"/w/G1/galeria/{sha(jpg_big)}.png")]
    hosts = [respond(m, p, "", {"Host": f"otro.ejemplo:{ctx.port}", "Sec-Fetch-Site": "same-origin"}, ctx, b"") for m, p in
             (("GET", "/w/G1/galeria"), ("GET", f"/w/G1/galeria/{sha(jpg_big)}.jpg"), ("POST", "/w/G1/galeria"), ("POST", delete_url))]
    ok("REQ-RPT-061", fetch == {"cross-site": 403, "same-site": 403, "none": 200, "same-origin": 200} and paths == [404] * 6
       and [h[0] for h in hosts] == [403] * 4 and all(b"G1" not in h[2] and jpg_big[:20] not in h[2] for h in hosts), f"a foreign Sec-Fetch-Site and a foreign Host are 403, odd paths 404 ({fetch}, {paths})")
    # custody: an altered file, an HTML under its own sha256, a PNG in a jpeg entry
    html_bytes = b"<html><script>alert(1)</script></html>"
    gallery_index = g1 / "evidencia" / "galeria.jsonl"
    with gallery_index.open("ab") as index:
        for data, ext, mime in ((html_bytes, "png", "image/png"), (png_a, "jpg", "image/jpeg")):
            (gallery_index.parent / f"{sha(data)}.{ext}").write_bytes(data)
            event = {"evento": "alta", "sha256": sha(data), "type": mime, "bytes": len(data),
                     "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"}
            index.write((json.dumps(event) + "\n").encode())
    (g1 / "evidencia" / f"{sha(jpg_big)}.jpg").write_bytes(jpg_big + b"!")
    custody = [request(ctx, f"/w/G1/galeria/{sha(html_bytes)}.png")[0], request(ctx, f"/w/G1/galeria/{sha(png_a)}.jpg")[0], request(ctx, f"/w/G1/galeria/{sha(jpg_big)}.jpg")[0]]
    custody_page = request(ctx, "/w/G1/galeria")
    ok("REQ-RPT-061", custody == [404] * 3 and custody_page[0] == 200 and "imagen ausente o alterada" in custody_page[2] and sha(jpg_big) in custody_page[2]
       and f'<img src="/w/G1/galeria/{sha(jpg_big)}.jpg"' not in custody_page[2], f"HTML under its own sha256, a PNG filed as image/jpeg and an altered file are 404; the page says «imagen ausente o alterada» with the hash ({custody})")
    csp = custody_page[1]["content-security-policy"]
    ok("REQ-RPT-061", "img-src 'self' data:" in csp and "default-src 'none'" in csp and csp.replace(f"; script-src 'sha256-{PAGE_JS_HASH}'", "") == CSP,
       "the page CSP allows images from itself and data: and nothing more than its pinned script-src")
    make_workspace(root, "G3", [{"id": "F-1", **row}])
    (root / "engagements" / "G3" / "evidencia").mkdir()
    (root / "engagements" / "G3" / "evidencia" / "galeria.jsonl").write_text("".join(json.dumps({"evento": "alta", "sha256": f"{i:064x}", "type": "image/png", "bytes": 1,
                                                                                                  "metadatos": False, "added": "2026-11-17T00:00:00Z", "via": "web"}) + "\n" for i in range(200)))
    over_200 = upload("G3", [("a.png", png_b)])
    ok("REQ-RPT-060", over_200[0] == 422 and "200" in over_200[2] and tree_names("G3") == ["galeria.jsonl"], "a 201st image in one gallery is 422 and writes nothing")
    # a broken index is warned, the page stays 200 and writes refuse
    with gallery_index.open("ab") as index:
        index.write(b"{roto\n")
    broken_page = request(ctx, "/w/G1/galeria")
    broken_upload = upload("G1", [("b.png", png_b)])
    ok("REQ-RPT-061", broken_page[0] == 200 and "índice" in broken_page[2] and broken_upload[0] == 409, "a broken index line is warned on a 200 page and uploads are 409")

    # T8: the «Evidencia» block of the state form, the captures in the detail, the markup rules
    hostile_shot = {"sha256": "../scope.txt", "type": "text/html", "estado": "<b>x</b>", "added": '"><img src=x>', "via": "web"}
    make_workspace(root, "G4", [{"id": "F-1", **row}, {"id": "F-2", **row}, {"id": "F-3", **row, "evidence": "texto suelto"},
                                {"id": "F-4", **row, "evidence": {"command": "c", "screenshots": [hostile_shot, {"sha256": "e" * 64, "type": "image/png", "estado": "triaged", "added": "2026-11-17T00:00:00Z", "via": "web"}]}}])
    g4 = root / "engagements" / "G4"
    gallery_upload(g4 / "findings.jsonl", prepare_images([png_a, png_b]))
    set_evidence(g4 / "findings.jsonl", "F-1", status="triaged", choose=[sha(png_a)])
    form_page = request(ctx, "/w/G4/f/2")[2]
    own_form = form_with(form_page, "/estado")
    evi_block = re.search(r'<fieldset class="evi">.*?</details></fieldset>', form_page, re.S)[0]  # 023b: a presentation fieldset is nested in it
    ok("REQ-RPT-006", evi_block and 'enctype="multipart/form-data"' in form_page and '<details class="adjuntar">' in evi_block and 'name="archivo"' in evi_block and 'type="file"' in evi_block
       and evi_block.count('name="elegir"') == 2 and not re.search(r'<label class="need-[^>]*>(?:(?!</label>).)*<fieldset class="evi"', form_page, re.S)
       and not re.search(r"<script|\son\w+=|style=", evi_block) and own_form["fields"]["estado"] == "triaged",
       "the state form carries a visible «Evidencia» block, outside the confirm and blocker fields, with one box per gallery image the finding lacks, a file input and multipart encoding")
    one_attached = request(ctx, "/w/G4/f/1")[2]
    one_evi = re.search(r'<fieldset class="evi">.*?</details></fieldset>', one_attached, re.S)[0]  # the page also has the comment form's own adjuntar block
    ok("REQ-RPT-006", f'name="quitar-{sha(png_a)}" value="1"' in one_attached and one_evi.count('name="elegir"') == 1 and "Quitar de este hallazgo" in one_attached
       and f'name="elegir" value="{sha(png_a)}"' not in one_evi, "an attached image brings «Quitar de este hallazgo» and is not offered again")
    text_page, hostile_page = request(ctx, "/w/G4/f/3")[2], request(ctx, "/w/G4/f/4")[2]
    text_state = re.search(r'<details id="estado".*?</details>', text_page, re.S)[0]  # the comment form has its own adjuntar block
    ok("REQ-RPT-006", 'name="elegir"' not in text_state and 'name="archivo"' not in text_state and "no se puede adjuntar" in text_page,
       "a row whose evidence is text warns and offers no way to attach")
    hostile_evidence = re.search(r'<section id="evidencia">.*?</section>', hostile_page, re.S)[0]
    ok("REQ-RPT-006", "imagen ausente o alterada" in hostile_evidence and "&lt;b&gt;x&lt;/b&gt;" in hostile_evidence and "<b>x" not in hostile_page and 'name="quitar-../scope.txt"' not in hostile_page
       and "<img" not in hostile_evidence and ("e" * 64) in hostile_evidence and "../scope.txt" in hostile_evidence.replace("&#x2F;", "/"),
       "a hostile or missing capture record shows as escaped text with «imagen ausente o alterada» and its recorded sha256, never as an image or a link")
    shown_evidence = re.search(r'<section id="evidencia">.*?</section>', one_attached, re.S)[0]
    plain_evidence = re.search(r'<section id="evidencia">.*?</section>', form_page, re.S)[0]
    ok("REQ-RPT-006", f'<details class="ampliar"><summary><img src="/w/G4/galeria/{sha(png_a)}.png" alt="Captura 1" loading="lazy"></summary>' in shown_evidence
       and f'galeria/{sha(png_a)}.png">Abrir original' in shown_evidence and sha(png_a) in shown_evidence and "triaged" in shown_evidence and "Capturas" in shown_evidence
       and "Capturas" not in plain_evidence, "the detail lists each capture with its sha256, the state it was attached in and its time, enlarged by <details>, with «Abrir original»; a row without captures has no such part")
    altered_file = root / "engagements" / "G4" / "evidencia" / f"{sha(png_a)}.png"
    altered_file.write_bytes(png_a + b"!")
    try:
        altered_detail = request(ctx, "/w/G4/f/1")[2]
    finally:
        altered_file.write_bytes(png_a)
    ok("REQ-RPT-006", "imagen ausente o alterada" in re.search(r'<h2>Capturas</h2>.*?</section>', altered_detail, re.S)[0] and "<img" not in re.search(r'<h2>Capturas</h2>.*?</section>', altered_detail, re.S)[0],
       "the detail's «Capturas» says «imagen ausente o alterada» (no image) when the file's bytes were altered")
    seen_5 = fingerprint(dict(read_ledger(root, "G4").rows)[2])
    rejected_form = request(ctx, "/w/G4/f/2/estado", method="POST", body=multipart([("estado", "confirmed"), ("corroboracion", "MI-TEXTO-ESCRITO"), ("bloqueo", ""), ("visto", seen_5), ("ficha", state_ticket(ctx, "G4", 2, seen_5)),
                                       ("elegir", sha(png_b)), ("elegir", '"><img src=x>'), ("archivo", "uno.png", png_a)])[0], extra={**{**same, "Content-Type": multipart([])[1]}})
    kept = request(ctx, "/w/G4/f/2/estado", method="POST", body=multipart([("estado", "triaged"), ("corroboracion", "MI-TEXTO-ESCRITO"), ("bloqueo", ""), ("visto", seen_5), ("ficha", state_ticket(ctx, "G4", 2, seen_5)),
                              ("elegir", sha(png_b)), ("archivo", "mala.svg", b"<svg>")])[0], extra={**{**same, "Content-Type": multipart([])[1]}})
    ok("REQ-RPT-006", rejected_form[0] == 422 and '"><img src=x>' not in rejected_form[2] and "&quot;&gt;&lt;img" not in rejected_form[2] and "MI-TEXTO-ESCRITO" in rejected_form[2]
       and kept[0] == 422 and "MI-TEXTO-ESCRITO" in kept[2] and f'name="elegir" value="{sha(png_b)}" checked' in kept[2] and "vuelve a elegir" in kept[2].lower(),
       "a rejected form keeps the text and the chosen boxes, asks to choose the files again and never echoes a hostile hash")
    gallery_html = request(ctx, "/w/G4/galeria")[2]
    ok("REQ-RPT-054", all(x not in gallery_html for x in ('class="eyebrow"', 'class="page-head"')) and "<h1>Adjuntos" in gallery_html.split("</header>", 1)[0],
       "spec 074 T4: «Adjuntos» moves its title and live count into .top with no .eyebrow or .page-head")
    html_tags = [t for t in re.findall(r"<img\b[^>]*>", form_page + one_attached + hostile_page + gallery_html)]
    fixed_img = re.compile(r'<img src="/w/G4/galeria/[0-9a-f]{64}\.(?:png|jpg)" alt="Captura \d+" loading="lazy">')
    ok("REQ-RPT-061", html_tags and all(fixed_img.fullmatch(t) for t in html_tags) and not any(markup_problems(p, script=True) for p in (form_page, one_attached, hostile_page, gallery_html)),
       f"the only <img> of the pages are the fixed capture form ({len(html_tags)} seen) and markup_problems accepts nothing else")
    ok("REQ-RPT-054", DETAIL_SECTIONS == ("resumen", "evidencia", "registro", "comentarios") and ".detail-panels:has(#evidencia:target) #resumen" in CSS,
       "the detail tabs keep their sections")
