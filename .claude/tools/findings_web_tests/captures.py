"""Images in comments and reports, presentation and metadata."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import json
import os
import re
import sys
from pathlib import Path

from findings import (
    TAMANOS, _CODE_SPAN, gallery_upload, load_templates, prepare_images, read_gallery, render_report,
    set_evidence, web_open,
)
from findings_fixtures import selftest_jpeg, selftest_png
from findings_web import respond
from findings_web_pkg.chat import chat_context
from findings_web_pkg.chrome import CLIENT_CSS, CSS, FIGURE_CSS, LIVE_SIZE_CSS
from findings_web_pkg.core import Ctx, read_ledger
from findings_web_pkg.report_views import (
    DOWNLOAD_CSS, DOWNLOAD_CSS_BY_ACCENT, DOWNLOAD_CSS_HASHES, PRINT_CSP, download_css, print_csp,
)

from .markup import FormReader, form_with, forms_of, markup_problems, strip_page_js, without_identity
from .support import SAME_ORIGIN, make_workspace, request, urlencode_seq


def selftest_comment_images_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 024 AC1-AC3 (WS part): comments with images over HTTP-shaped calls (REQ-RPT-070)."""
    from findings import comments_path, gallery_upload as upload, read_comments
    root = tmp / "cim"
    row = {"title": "t", "severity": "low", "status": "triaged", "target": "x", "evidence": {"command": "c"}}
    ws = make_workspace(root, "C", [{"id": "F-1", **row}, {"id": "F-2", **row}])
    ledger, ctx = ws / "findings.jsonl", Ctx(root, 4988, True)
    imgs = [prepare_images([selftest_png(80 + i, 80 + i)])[0] for i in range(10)]
    upload(ledger, imgs[:2])
    cfile = comments_path(ledger)

    def multipart(parts, boundary="XBOUNDARYX"):
        out = b""
        for part in parts:
            if len(part) == 2:
                out += f'--{boundary}\r\nContent-Disposition: form-data; name="{part[0]}"\r\n\r\n'.encode() + part[1].encode() + b"\r\n"
            else:
                out += f'--{boundary}\r\nContent-Disposition: form-data; name="{part[0]}"; filename="{part[1]}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + part[2] + b"\r\n"
        return out + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"

    def snap():
        read = lambda p: p.read_bytes() if p.exists() else b""
        return (read(ledger), read(cfile), read(ws / "evidencia" / "galeria.jsonl"), sorted(p.name for p in (ws / "evidencia").iterdir()))

    def form(n=1):
        found = next(f for f in forms_of(request(ctx, f"/w/C/f/{n}", extra=SAME_ORIGIN)[2]).forms if (f["action"] or "").endswith("/comentario") and "nuevo" in f["fields"])
        return {k: found["fields"][k] for k in ("accion", "nuevo", "ficha")}

    def send(n=1, texto="con imágenes", chosen=(), files=(), fields=None, site="same-origin", action="agregar", **more):
        needs_form = action == "agregar" and not (fields and "nuevo" in fields)
        fields = {**(form(n) if needs_form else {}), "accion": action, **(fields or {})}
        parts = [("texto", texto), *fields.items(), *[("elegir", h) for h in chosen], *[("archivo", "x.png", f) for f in files], *more.items()]
        body, ctype = multipart(parts)
        return request(ctx, f"/w/C/f/{n}/comentario", method="POST", body=body, extra={**({"Sec-Fetch-Site": site} if site else {}), **({"Content-Type": ctype} if ctype else {})})

    def deliverables():
        hrefs = re.findall(r'href="(/w/C/reporte\.(?:md|html|imprimir)\?[^"]+)"', request(ctx, "/w/C/reporte", extra=SAME_ORIGIN)[2])
        return [request(ctx, html.unescape(h).split("?")[0], html.unescape(h).split("?", 1)[1], extra=SAME_ORIGIN)[2] for h in hrefs]

    without_comments = deliverables()
    page = request(ctx, "/w/C/f/1", extra=SAME_ORIGIN)[2]
    found = re.search(r'<form class="comment-form"[^>]*action="/w/C/f/1/comentario"[^>]*>.*?</form>', page, re.S).group(0)
    ok("REQ-RPT-070", 'enctype="multipart/form-data"' in found and '<details class="adjuntar">' in found and found.count('name="elegir"') == 2
       and 'type="file" name="archivo"' in found and " multiple" in found and "<script" not in found and "style=" not in found
       and not re.search(r"\son\w+=", found), "the add-comment form is multipart with the adjuntar block: a box per live image and a multiple file input, no script, events or style")
    new_png = selftest_png(95, 95)
    before = snap()
    answer = send(chosen=[imgs[0].sha256, imgs[1].sha256], files=[new_png])
    shown = request(ctx, "/w/C/f/1", extra=SAME_ORIGIN)[2]
    comment = read_comments(ledger)[0]["F-1"][0]
    new_sha = hashlib.sha256(new_png).hexdigest()
    ok("REQ-RPT-070", answer[0] == 303 and comment["images"] == [imgs[0].sha256, imgs[1].sha256, new_sha] and (ws / "evidencia" / f"{new_sha}.png").exists()
       and new_sha in read_gallery(ws).live and shown.count('alt="Captura ') >= 3 and shown.count('<details class="ampliar">') >= 3 and "Abrir original" in shown
       and not markup_problems(shown, script=True), "adding with two chosen and one uploaded: 303, the event unions them, the upload is in Adjuntos and the comment shows each image with the fixed <img> and the enlarge details")
    plain_before = snap()
    plain = request(ctx, "/w/C/f/2/comentario", method="POST", body=urlencode({**form(2), "texto": "solo texto"}).encode(), extra=SAME_ORIGIN)
    last = json.loads(cfile.read_text().splitlines()[-1])
    ok("REQ-RPT-070", plain[0] == 303 and "images" not in last, "an urlencoded body without images is still accepted and writes the event of today")
    repeat_fields = form(1)
    first = send(texto="doble", chosen=[imgs[0].sha256], fields=repeat_fields)
    second = send(texto="doble", chosen=[imgs[0].sha256], fields=repeat_fields)
    ok("REQ-RPT-070", first[0] == second[0] == 303 and sum(1 for c in read_comments(ledger)[0]["F-1"] if c["text"] == "doble") == 1, "the same submit twice leaves one comment")
    os.remove(ws / "evidencia" / f"{imgs[1].sha256}.png")
    broken = request(ctx, "/w/C/f/1", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-070", "imagen ausente o alterada" in broken and imgs[1].sha256 in broken, "a missing image file shows the notice with its sha256")
    (ws / "evidencia" / f"{imgs[1].sha256}.png").write_bytes(imgs[1].data)
    upload(ledger, imgs[2:10])
    rejections = []
    for label, answer, want in (
            ("bad image", send(files=[b"GIF89a"]), 422), ("absent hash", send(chosen=["f" * 64]), 422), ("blank text", send(texto=" ", chosen=[imgs[0].sha256]), 422),
            ("nine", send(chosen=[i.sha256 for i in imgs[:9]]), 422), ("bad ticket", send(chosen=[imgs[0].sha256], fields={"ficha": "x" * 64}), 403),
            ("cross-site", send(chosen=[imgs[0].sha256], site="cross-site"), 403)):
        rejections.append((label, answer[0], want))
    ok("REQ-RPT-070", all(got == want for _, got, want in rejections), f"rejections ({rejections})")
    edit_id = read_comments(ledger)[0]["F-1"][0]
    seen = edit_id["last"]
    bad_edit = send(action="editar", fields={"comentario": edit_id["id"], "visto": seen, "ficha": "x"}, chosen=[imgs[0].sha256])
    bad_delete = send(action="borrar", fields={"comentario": edit_id["id"], "visto": seen, "ficha": "x"}, files=[new_png])
    ok("REQ-RPT-070", bad_edit[0] == 400 and bad_delete[0] == 400, "`elegir` or `archivo` with editar or borrar is 400")
    sent_files = send(files=[b"GIF89a"], chosen=[imgs[0].sha256])
    ok("REQ-RPT-070", sent_files[0] == 422 and "Vuelve a elegir los archivos" in sent_files[2], "a rejection that had files says to choose them again")
    before = snap()
    send(files=[b"GIF89a"])
    send(chosen=["f" * 64])
    ok("REQ-RPT-070", snap() == before, "the rejections wrote nothing: same ledger, comments, index and files")
    # gallery: «usada por» and the delete that reaches the comments
    target = read_comments(ledger)[0]["F-1"][0]["images"][0]
    gal = request(ctx, "/w/C/galeria", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-070", "F-1 · comentario" in gal, "«usada por» names the findings whose comments use the image")
    delete_form = next(f for f in forms_of(gal).forms if (f["action"] or "").endswith(f"/{target}.png/borrar"))
    stale_stamp = delete_form["fields"]
    send(texto="después de mostrar la galería")
    stale = request(ctx, delete_form["action"], method="POST", body=urlencode({**stale_stamp, "confirmar": "1"}).encode(), extra=SAME_ORIGIN)
    gal2 = request(ctx, "/w/C/galeria", extra=SAME_ORIGIN)[2]
    fresh_form = next(f for f in forms_of(gal2).forms if (f["action"] or "").endswith(f"/{target}.png/borrar"))
    done = request(ctx, fresh_form["action"], method="POST", body=urlencode({**fresh_form["fields"], "confirmar": "1"}).encode(), extra=SAME_ORIGIN)
    after = read_comments(ledger)[0]
    ok("REQ-RPT-070", stale[0] == 409 and done[0] == 303 and all(target not in c["images"] for cs in after.values() for c in cs)
       and target not in request(ctx, "/w/C/f/1", extra=SAME_ORIGIN)[2] and not markup_problems(request(ctx, "/w/C/f/1", extra=SAME_ORIGIN)[2], script=True),
       "a comment added after the gallery was shown makes the delete 409; the fresh one is 303 and every comment loses the image")
    pre_broken = form(1)
    cfile.write_bytes(cfile.read_bytes() + b"basura\n")
    broken_cmt = send(chosen=[imgs[3].sha256], fields=pre_broken)
    gal3 = request(ctx, "/w/C/galeria", extra=SAME_ORIGIN)[2]
    fb = next(f for f in forms_of(gal3).forms if (f["action"] or "").endswith(f"/{imgs[3].sha256}.png/borrar"))
    del_broken = request(ctx, fb["action"], method="POST", body=urlencode({**fb["fields"], "confirmar": "1"}).encode(), extra=SAME_ORIGIN)
    ok("REQ-RPT-070", broken_cmt[0] == 409 and del_broken[0] == 409 and "comentarios" in del_broken[2], "a broken comments file makes the add and the delete 409 (the delete names the comments)")
    cfile.write_bytes(cfile.read_bytes().removesuffix(b"basura\n"))
    # AC3: deliverables are the same with or without comments
    ok("REQ-RPT-070", len(without_comments) == 3 and deliverables() == without_comments,
       "the .md, .html and .imprimir downloads are the same bytes with and without comments that carry images")


def selftest_report_captures_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 023b (WS part): captures in the Technical report, never in the Executive one, and what fails (REQ-RPT-063, 064, 067)."""
    from unittest import mock
    F = sys.modules["findings"]  # patched below: the module that opens the gallery files
    root = tmp / "rcw"
    ctx = Ctx(root, 4985, True)
    c_gps = b"GPS-CANARY-48.8584N"
    cap_png, cap_jpg = selftest_png(5, 4), selftest_jpeg(6, 4, segmentos=[(0xe1, b"Exif\x00\x00" + c_gps)])
    others = [selftest_png(7, 7), selftest_png(8, 8), selftest_png(9, 9)]  # of rows that are left out of the report
    ws = make_workspace(root, "A", [])
    ledger = ws / "findings.jsonl"
    sha_png, sha_jpg, *sha_out = [e.sha256 for e in gallery_upload(ledger, prepare_images([cap_png, cap_jpg])) + gallery_upload(ledger, prepare_images(others))]
    strip = lambda data: F.strip_image_metadata(data, F.GALLERY_IMAGE_MAX_BYTES, F.GALLERY_MAX_SIDE)
    copy_png, copy_jpg = strip(cap_png), strip(cap_jpg)
    b64 = lambda data: base64.b64encode(data).decode()
    rec = lambda sha, mime, **extra: {"sha256": sha, "type": mime, "estado": "confirmed", "added": "2026-11-18T00:00:00Z", "via": "web", **extra}
    base = {"title": "t", "severity": "high", "target": "lab", "summary": "s", "evidence": {"command": "c"}}
    def put_rows(with_shots, first=None):
        shots = lambda *records: {"evidence": {"command": "c", **({"screenshots": list(records)} if with_shots else {})}}
        rows = [{"id": "F-1", **base, "status": "confirmed", "corroboration": "sig",
                 **shots(*(first or [rec(sha_png, "text/html", ancho="grande", alinear="derecha", pie="Pantalla <b>de</b> acceso"), rec(sha_jpg, "image/jpeg")]))},
                {"id": "F-2", **base, "status": "hypothesis", **shots(rec(sha_out[0], "image/png"))},
                {"id": "F-3", **base, "status": "refuted", **shots(rec(sha_out[1], "image/png"))},
                {"id": "F-4", **base, "status": "confirmed", **shots(rec(sha_out[2], "image/png"))}]
        ledger.write_text("".join(json.dumps(r) + "\n" for r in rows))
    def get(path, query=""):
        status, headers, answer = respond("GET", path, query, {"Host": f"127.0.0.1:{ctx.port}"}, ctx)
        return status, {k.lower(): v for k, v in headers}, answer.decode("utf-8", "replace")
    def download(ext, tipo="tecnico", lang="es"):
        return get(f"/w/A/reporte.{ext}", urlencode({"tipo": tipo, "idioma": lang, "ledger": read_ledger(root, "A").digest, "borrador": "ninguno"}))
    def page(tipo="tecnico", view="documento"):
        return get("/w/A/reporte", urlencode({"tipo": tipo, "idioma": "es", "vista": view}))
    everything = lambda tipo="tecnico": {ext: download(ext, tipo) for ext in ("md", "html", "imprimir")}
    templates = load_templates()[0]
    opened = []
    real_open = web_open
    def spy_open(workspace, parts, flags, *args, **kwargs):
        opened.append((Path(workspace).name, parts))
        return real_open(workspace, parts, flags, *args, **kwargs)
    def spying():
        return contextlib.ExitStack().__enter__() if False else mock.patch("findings_pkg.io_safe.web_open", spy_open)
    data_urls = lambda text: re.findall(r'<img src="data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)"', text)  # the logo is a CSS url(), not an <img>
    in_tree = lambda: sorted((str(f.relative_to(ws)), f.read_bytes()) for f in ws.rglob("*") if f.is_file())

    # WS-10: the Executive report and the rows left out never carry a capture, and nothing is read for them
    put_rows(False)
    without = {t: everything(t) for t in ("ejecutivo", "tecnico")}
    page_without = page("ejecutivo")
    put_rows(True)
    with mock.patch("findings_pkg.io_safe.web_open", spy_open):
        executive = everything("ejecutivo")
        page_executive = page("ejecutivo")
    assert opened, "centinela R1: spy_open nunca se disparó en executive report"
    ok("REQ-RPT-063", executive == without["ejecutivo"] and all(r[0] == 200 for r in executive.values()) and not any("evidencia" in parts for _, parts in opened)
       and re.sub("[0-9a-f]{12,64}", "H", page_executive[2]) == re.sub("[0-9a-f]{12,64}", "H", page_without[2]),
       "the Executive report is the same with and without captures in the rows (.md, .html, .imprimir and the page) and opens nothing in evidencia/")
    technical = everything("tecnico")
    preview = page()
    texts = [r[2] for r in technical.values()] + [preview[2]]
    leaked = [x for x in (*sha_out, *(b64(o)[:40] for o in others), "GPS-CANARY") if any(x in t for t in texts)]
    ok("REQ-RPT-063", not leaked and technical["html"][2].count("<figure ") == 2,
       f"the capture of a hypothesis, a refuted and an uncorroborated row is in no download and not in the preview (leaked {leaked})")

    # WS-11: the figure, its shape and its CSS
    fig1 = (f'<figure class="fig f-g"><img src="data:image/png;base64,{b64(copy_png)}" alt="Captura 1">'
            '<figcaption>Pantalla &lt;b&gt;de&lt;/b&gt; acceso</figcaption></figure>')
    fig2 = f'<figure class="fig f-g"><img src="data:image/jpeg;base64,{b64(copy_jpg)}" alt="Captura 2"></figure>'
    html_dl, print_dl = technical["html"][2], technical["imprimir"][2]
    ok("REQ-RPT-064", fig1 in html_dl and fig2 in html_dl and html_dl.index(fig1) < html_dl.index(fig2) < html_dl.index("</article>")
       and html_dl.index("<article>") < html_dl.index(fig1) and html_dl.count("<img ") == 2 and print_dl == html_dl,
       "each capture is a <figure> with its fixed classes, a data: image of the copy (type from the validator, not from the record) and its escaped caption, in the row's order")
    only_data = re.compile(r'<img src="data:image/(?:png|jpeg);base64,[A-Za-z0-9+/=]+" alt="Captura \d+">')
    ok("REQ-RPT-064", all(only_data.fullmatch(t) for t in re.findall(r"<img\b[^>]*>", html_dl)) and "style=" not in html_dl and "<script" not in html_dl
       and [(k, hashlib.sha256(base64.b64decode(v)).hexdigest()) for k, v in data_urls(html_dl)] == [("png", hashlib.sha256(copy_png).hexdigest()), ("jpeg", hashlib.sha256(copy_jpg).hexdigest())]
       and c_gps not in b"".join(base64.b64decode(v) for _, v in data_urls(html_dl)) and download("html")[2] == html_dl and not markup_problems(html_dl),
       "the download has no other <img>, no style attribute, no script, the copy without the GPS canary, and two downloads are the same bytes")
    tpl = templates["tecnico"]
    css_plain, hash_plain = download_css(tpl)
    css_figs, hash_figs = download_css(tpl, figures=True)
    meta = lambda digest: f"style-src &#x27;sha256-{digest}&#x27;; img-src data:"
    ok("REQ-RPT-064", css_figs == css_plain + FIGURE_CSS and hash_figs != hash_plain and f"<style>{css_figs}</style>" in html_dl and meta(hash_figs) in html_dl
       and technical["imprimir"][1]["content-security-policy"] == print_csp(hash_figs) and print_csp(hash_figs).replace(hash_figs, hash_plain) == print_csp(hash_plain)
       and (hash_plain, css_plain) == (DOWNLOAD_CSS_HASHES["grafito"], DOWNLOAD_CSS_BY_ACCENT["grafito"]) and FIGURE_CSS not in DOWNLOAD_CSS,
       "with figures the <style> and its hash gain FIGURE_CSS and only style-src of the CSPs changes; without, they are the ones of today")
    put_rows(False)
    plain_html = download("html")[2]
    ok("REQ-RPT-064", f"<style>{css_plain}</style>" in plain_html and meta(hash_plain) in plain_html and "<figure" not in plain_html and FIGURE_CSS not in plain_html
       and download("imprimir")[1]["content-security-policy"] == print_csp(hash_plain) == PRINT_CSP,
       "the same report without captures keeps the <style>, the internal CSP and the CSP of .imprimir of before")
    put_rows(True)
    shown = page()
    ok("REQ-RPT-064", shown[0] == 200 and f'data:image/png;base64,{b64(copy_png)}' in shown[2] and f'data:image/jpeg;base64,{b64(copy_jpg)}' in shown[2]
       and not markup_problems(shown[2], script=True) and "GPS-CANARY" not in shown[2], "the preview shows the copies and the page keeps passing markup_problems")
    recomputed = [(hashlib.sha256(base64.b64decode(v)).hexdigest()) for _, v in data_urls(html_dl)]
    proof = re.findall(r"F-1 · original <code>([0-9a-f]{64})</code> · copia <code>([0-9a-f]{64})</code>", shown[2])
    ok("REQ-RPT-049", proof == [(sha_png, recomputed[0]), (sha_jpg, recomputed[1])] and f"{len(copy_png) + len(copy_jpg)} bytes" in shown[2],
       "Procedencia names, per capture, the finding, the sha256 of the original and the sha256 of the copy, recomputed from the downloaded bytes")
    markdown = technical["md"][2]
    rows_now = [r for _, r in read_ledger(root, "A").rows]
    figures_now, figures_total = F.report_figures(ws, rows_now, tpl)
    ok("REQ-RPT-064", markdown == render_report(rows_now, "es", "tecnico", None, "A", templates, figures=figures_now)
       and "Captura 1:" in markdown and "data:" not in markdown and "![" not in _CODE_SPAN.sub("", markdown),
       "the .md download is render_report with the figures of the workspace: references only")

    # WS-14: what fails
    fmt = lambda n: f"{n:,}".replace(",", " ")
    before_tree = in_tree()
    for denied in ("galeria.jsonl", f"{sha_png}.png"):
        def deny_one(workspace, parts, flags, *args, **kwargs):
            if parts == ("evidencia", denied):
                raise PermissionError("private-path-canary")
            return real_open(workspace, parts, flags, *args, **kwargs)
        with mock.patch("findings_pkg.io_safe.web_open", deny_one):
            gallery = get("/w/A/galeria")
            image = get(f"/w/A/galeria/{sha_png}.png")
            preview, export = page(), download("html")
        ok("REQ-RPT-061", gallery[0] == 200 and image[0] == 404 and "private-path-canary" not in gallery[2]
           and ("permisos" in gallery[2] and "Adjuntos está vacío" not in gallery[2]
                and 'class="gal-up"' not in gallery[2] and "/borrar" not in gallery[2]
                if denied == "galeria.jsonl" else "imagen ausente o alterada" in gallery[2]),
           f"unreadable {denied}: the gallery warns and the image stays private")
        ok("REQ-RPT-067", preview[0] == 200 and export[0] == 409 and not data_urls(preview[2])
           and all(sha_png in body and "private-path-canary" not in body for body in (preview[2], export[2]))
           and (denied != "galeria.jsonl" or "permisos" in preview[2]),
           f"unreadable {denied}: the report warns and the export refuses the required capture")
    with mock.patch("findings_web_pkg.report_views.REPORT_IMAGES_MAX_BYTES", figures_total - 1):
        over = everything()
        over_page, over_md = page(), page(view="md")
    ok("REQ-RPT-067", over["html"][0] == 409 == over["imprimir"][0] and over["md"][0] == 200 and over["md"][2] == technical["md"][2]
       and fmt(figures_total) in over["html"][2] and fmt(figures_total - 1) in over["html"][2] and over_page[0] == 200 and fmt(figures_total - 1) in over_page[2]
       and '<img src="data:image' not in over_page[2] and "Captura 1" in over_md[2], "over the limit: .html and .imprimir answer 409 with the total and the limit, .md is 200, the page warns and the preview has no figures")
    with mock.patch("findings_web_pkg.report_views.REPORT_IMAGES_MAX_BYTES", figures_total):
        ok("REQ-RPT-067", download("html")[0] == 200 and '<img src="data:image' in page()[2], "a total equal to the limit is accepted")
    broken = {}
    for label, damage, restore in (("altered", lambda f: f.write_bytes(cap_png[:-1] + b"\x00"), lambda f: f.write_bytes(cap_png)),
                                   ("absent", lambda f: f.unlink(), lambda f: f.write_bytes(cap_png))):
        file = ws / "evidencia" / f"{sha_png}.png"
        damage(file)
        got, shown_page = everything(), page()
        broken[label] = ([r[0] for r in got.values()], all(sha_png in r[2] for r in got.values()), shown_page[0], sha_png in shown_page[2], '<img src="data:image' in shown_page[2],
                         "no disponible" in shown_page[2])
        restore(file)
    ok("REQ-RPT-067", broken == {k: ([409] * 3, True, 200, True, False, True) for k in ("altered", "absent")},
       f"a capture that is absent or altered is 409 in the three downloads naming its sha256, a notice on the page, no figures in the preview and no hashes (got {broken})")
    ws_b = make_workspace(root, "B", [])
    sha_b = gallery_upload(ws_b / "findings.jsonl", prepare_images([selftest_png(11, 11)]))[0].sha256
    put_rows(True, first=[rec(sha_b, "image/png")])
    opened.clear()
    with mock.patch("findings_pkg.io_safe.web_open", spy_open):
        foreign = everything()
        foreign_page = page()
    assert opened, "centinela R1: spy_open nunca se disparó en foreign report"
    ok("REQ-RPT-067", [r[0] for r in foreign.values()] == [409] * 3 and all(sha_b in r[2] for r in foreign.values()) and sha_b in foreign_page[2]
       and '<img src="data:image' not in foreign_page[2] and not any(n == "B" for n, _ in opened),
       "a hash that is only in another workspace's gallery is 409 / a notice naming it, and that workspace is never opened")
    put_rows(True)
    ok("REQ-RPT-067", in_tree() == before_tree, "none of these requests wrote or removed a file in the workspace")


def selftest_presentation_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Specs 023b, 026 (WS part): the caption of each attachment, from the state form to the page, and the width/alignment keys of old rows (REQ-RPT-065)."""
    root = tmp / "pres"
    ctx = Ctx(root, 4984, True)
    base = {"title": "t", "severity": "high", "target": "lab", "summary": "s"}
    ws = make_workspace(root, "P", [{"id": "F-1", **base, "status": "triaged", "evidence": {"command": "c"}}])
    ledger = ws / "findings.jsonl"
    h1, h2, h_free = [e.sha256 for e in gallery_upload(ledger, prepare_images([selftest_png(21, 21), selftest_png(22, 22), selftest_png(23, 23)]))]
    set_evidence(ledger, "F-1", choose=[h1, h2])
    other = {"sha256": h1, "type": "image/png", "estado": "triaged", "added": "2026-11-18T00:00:00Z", "via": "web"}

    shots = lambda: dict(read_ledger(root, "P").rows)[1]["evidence"]["screenshots"]
    form = lambda: form_with(request(ctx, "/w/P/f/1", extra=SAME_ORIGIN)[2], "/estado")
    def send(extra=(), drop=(), start=None, n=1):
        fields = (start or form())["fields"]
        pairs = [(k, v) for k, v in fields.items() if k not in drop] + list(extra)
        before = ledger.read_bytes()
        answer = request(ctx, f"/w/P/f/{n}/estado", method="POST", body=urlencode(pairs).encode(), extra=SAME_ORIGIN)
        return answer, before

    first = form()
    names = first["names"]
    evidence_html = re.search(r'<fieldset class="evi">.*?</fieldset></fieldset>|<fieldset class="evi">.*', strip_page_js(request(ctx, "/w/P/f/1", extra=SAME_ORIGIN)[2]), re.S).group(0)
    ok("REQ-RPT-065", [n for n in names if n.startswith(("ancho-", "alinear-", "pie-"))] == [f"pie-{h}" for h in (h1, h2)]
       and all(first["fields"][f"pie-{h}"] == "" for h in (h1, h2)) and 'maxlength="200"' in evidence_html and 'type="radio"' not in evidence_html.split("Adjuntar imagen")[0]
       and not any(word in evidence_html for word in ("pequeña", "ancho completo", "izquierda", "derecha")),
       "the state form has, per attachment, one caption box (maxlength 200, current value) and no width or alignment radio or word")
    shots_before = shots()
    unchanged, before = send()
    ok("REQ-RPT-065", unchanged[0] == 303 and shots() == shots_before and all(set(x) == set(other) for x in shots()),
       "sending the form as it came writes no key")
    saved, _ = send(extra=[(f"pie-{h2}", "Caja <b>1</b>")], drop=[f"pie-{h2}"])
    one, two = shots()
    ok("REQ-RPT-065", saved[0] == 303 and one == shots_before[0] and set(two) - set(other) == {"pie"} and two["pie"] == "Caja <b>1</b>",
       "saving a caption writes only that key, on the attachment it belongs to")
    bad = {"nombre fuera de forma": [("pie-../../x", "a")], "hash en mayúsculas": [(f"pie-{h1.upper()}", "a")],
           "pie repetido": [(f"pie-{h1}", "a")], "pie largo": [(f"pie-{h1}", "x" * 201)], "pie con salto": [(f"pie-{h1}", "a\nb")],
           "hash no adjunto": [(f"pie-{h_free}", "a")], "ancho (quitado)": [(f"ancho-{h1}", "grande")], "alinear (quitado)": [(f"alinear-{h1}", "centro")]}
    results = {}
    for label, extra in bad.items():
        drop = [] if label == "pie repetido" else [e[0] for e in extra if e[0] in first["fields"]]
        answer, before = send(extra=extra, drop=drop)
        results[label] = (answer[0], ledger.read_bytes() == before)
    ok("REQ-RPT-065", all(code == 422 and kept for code, kept in results.values()),
       f"a field with a name out of form, repeated, a caption too long or with a line break, a hash that is not attached, or the removed ancho-/alinear- is 422 and writes nothing (got {results})")
    answer, _ = send(extra=[(f"ancho-{h1}", "pequeña"), (f"pie-{h2}", "pie tecleado"), (f"pie-{h_free}", "a")], drop=[f"pie-{h2}"])
    again = FormReader()
    again.feed(answer[2])
    again.close()
    refilled = next(f for f in again.forms if (f["action"] or "").endswith("/estado"))["fields"]
    ok("REQ-RPT-065", answer[0] == 422 and refilled[f"pie-{h2}"] == "pie tecleado" and not any(k.startswith(("ancho-", "alinear-")) for k in refilled)
       and f"-{h_free}" not in answer[2], "after a refusal the typed caption comes back for the attachments of the row, and a field for a hash the row does not have is not echoed")
    # rows written by hand with the removed keys: kept as evidence, read by nobody
    hostile_shots = [{**other, "ancho": "x;}body{display:none", "alinear": '" onload=', "pie": "<b>pie</b>"},
                     {**other, "sha256": h2, "ancho": "ancho completo<i", "alinear": ["a-d"], "pie": 7}]
    clean_shots = [{k: v for k, v in x.items() if k not in ("ancho", "alinear")} for x in hostile_shots]
    mine = {"id": "F-2", **base, "status": "confirmed", "corroboration": "sig"}
    # REQ-LED-012: this hand-written row is re-saved as `confirmed` from the form, so it names an artifact and its quote
    (ws / "prueba.txt").write_text("$ id\nuid=0(root)\n")
    mine_evidence = lambda shots_: {"command": "c", "artifact": "prueba.txt", "quote": "uid=0(root)", "screenshots": shots_}
    ledger_text = ledger.read_text()

    def pages_with(shots_):
        ledger.write_text(ledger_text + json.dumps({**mine, "evidence": mine_evidence(shots_)}) + "\n")
        out = {"detail": request(ctx, "/w/P/f/2", extra=SAME_ORIGIN)[2], "preview": request(ctx, "/w/P/reporte", "tipo=tecnico&idioma=es", extra=SAME_ORIGIN)[2]}
        digest = read_ledger(root, "P").digest
        for ext in ("md", "html", "imprimir"):
            out[ext] = request(ctx, f"/w/P/reporte.{ext}", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": digest, "borrador": "ninguno"}), extra=SAME_ORIGIN)[2]
        return {k: re.sub("[0-9a-f]{12,64}", "H", without_identity(v)) for k, v in out.items()}

    pages, pages_clean = pages_with(hostile_shots), pages_with(clean_shots)
    pages = pages_with(hostile_shots)
    bad_words = ("x;}body", "onload", "ancho completo<i", "a-d\"")
    ok("REQ-RPT-065", pages == pages_clean and not [(n, w) for n, t in pages.items() for w in bad_words if w in t]
       and pages["html"].count('fig f-g"') == 2 and all(not re.search(r'alt="(?!Captura \d+")', t) or "<img" not in t for t in pages.values())
       and not [n for n, t in pages.items() if n != "md" and "style=" in t] and "&lt;b&gt;pie&lt;/b&gt;" in pages["html"] and "<b>pie" not in pages["html"],
       "a row with ancho/alinear (valid or hostile) draws the detail, the preview, the .html, the .imprimir and the .md byte for byte as the same row without them; the caption is escaped and is never in an alt")
    before_hand = ledger.read_bytes()
    kept, _ = send(n=2, start=form_with(request(ctx, "/w/P/f/2", extra=SAME_ORIGIN)[2], "/estado"))
    after_hand = dict(read_ledger(root, "P").rows)[2]["evidence"]["screenshots"]
    named, _ = send(n=2, start=form_with(request(ctx, "/w/P/f/2", extra=SAME_ORIGIN)[2], "/estado"), extra=[(f"pie-{h2}", "nuevo")], drop=[f"pie-{h2}"])
    final_hand = dict(read_ledger(root, "P").rows)[2]["evidence"]["screenshots"]
    ok("REQ-RPT-065", kept[0] == 303 and ledger.read_bytes().count(b'"ancho"') == before_hand.count(b'"ancho"') and after_hand == hostile_shots
       and named[0] == 303 and final_hand[0] == hostile_shots[0] and final_hand[1] == {**hostile_shots[1], "pie": "nuevo"},
       "saving the state or a caption of a row with ancho/alinear neither removes nor changes those keys")
    detail = request(ctx, "/w/P/f/1", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-006", '<div class="captura">' in detail and "pie: Caja &lt;b&gt;1&lt;/b&gt;" in detail and not re.search(r'class="captura [^"]', detail) and not markup_problems(detail, script=True),
       "the detail draws each capture in a <div class=\"captura\"> with no presentation class and shows the caption escaped in the metadata line")
    plain, hand = {"id": "F-1", "title": "t", "evidence": {"command": "c"}}, {"id": "F-1", "title": "t", "evidence": {"command": "c", "screenshots": [{**other, "ancho": "grande", "pie": "SECRETO"}]}}
    ok("REQ-RPT-065", chat_context(plain, [], True) == chat_context(hand, [], True) and "SECRETO" not in chat_context(hand, [], True)[0],
       "the caption and the keys of old rows are not in what the Provider is asked")
    print_rules = CSS[CSS.index("@media print{.f-p img"):]
    ok("REQ-RPT-054", all(f".{c} img{{max-height:" in print_rules for c in ("f-p", "f-m", "f-g")) and FIGURE_CSS in CSS,
       "each size has its own height cap in print")
    ok("REQ-RPT-065", ".f-p img{max-height:70mm}.f-m img{max-height:110mm}.f-g img{max-height:220mm}" in FIGURE_CSS
       and not re.findall(r"(?<!max-)width:100%", FIGURE_CSS) and "max-width:100%" in FIGURE_CSS
       and ".fig.f-m{width:66%}" in FIGURE_CSS and ".fig.f-p{width:40%}" in FIGURE_CSS and ".fig{margin:12px auto" in FIGURE_CSS and "margin:0 auto" in FIGURE_CSS
       and not any(old in CSS for old in (".f-c", ".a-i", ".a-c", ".a-d", "object-position")),
       "grande, mediana and pequeña cap the image at 100 %, 66 % and 40 % of the column and never above its own size (so pequeña <= mediana <= grande); always centered; no alignment or full-width class is left")
    live = dict(re.findall(r"\[value\^?=(\w+)\]:checked\)\{width:([\w%]+)\}", LIVE_SIZE_CSS))
    ok("REQ-RPT-065", live == {"peque": "40%", "mediana": "66%", "grande": "auto"} and all(s.startswith("peque") or s in live for s in TAMANOS)
       and LIVE_SIZE_CSS in CSS and LIVE_SIZE_CSS not in FIGURE_CSS and ":has" not in "".join(DOWNLOAD_CSS_BY_ACCENT.values()) + FIGURE_CSS + CLIENT_CSS,
       "the preview resizes a capture as soon as its radio is checked (CSS :has on the page only, no script, no request); downloads keep the saved class")
