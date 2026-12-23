"""Report form, order, paper and panel cases on a synthetic workspace."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import html
import html.parser
import json
import os
import re

from findings import GALLERY_MAX_LIVE, ONE_LINE, TEMPLATES_DIR, load_templates, render_report
from findings_web_pkg.chrome import CSS, SPRITE
from findings_web_pkg.core import DRAFT_MAX_BODY, OWN_SVG, esc, read_ledger
from findings_web_pkg.report_views import DOWNLOAD_CSS_HASH, download_css, draft_mtime, report_html

from .markup import form_with, forms_of, markup_problems, strip_page_js
from .support import make_workspace, urlencode_seq


def check_report_controls(ok, tmp, ctx, rows, request, post, state_of) -> None:
    root = ctx.root
    urlencode = urlencode_seq
    # ---- spec 028 T3: the draft form is empty and its controls say form="borrador"; the page edits order and paper
    tecnico_keys = ["resumen", "alcance", "metodologia", "limitaciones", "hallazgos", "recomendaciones"]
    ws28_dir = make_workspace(root, "wsname28", rows)
    templates28 = load_templates()[0]
    stamp28 = "wsname28"
    base_names = {"accion", "titulo", "cliente", "periodo", "version", "autor", "clasificacion", "resumen", "alcance", "metodologia", "limitaciones",
                  "recomendaciones", "tipo", "idioma", "vista", "visto", "marca", "visto_marca", "ficha"}  # the form of before spec 028 (T0), counting the header buttons

    def page28(tipo="tecnico", lang="en", **more):
        status, _, body = request(f"/w/{stamp28}/reporte", urlencode({"tipo": tipo, "idioma": lang, **more}))
        return body.decode()

    def form28(tipo="tecnico", lang="en"):
        text_ = page28(tipo, lang)
        return text_, form_with(text_, "/reporte/borrador")

    def post28(fields, **kw):
        status, headers, body = post(f"/w/{stamp28}/reporte/borrador", fields, **kw)
        return status, headers, body.decode()

    def send28(change, tipo="tecnico", lang="en", drop=()):
        _, form = form28(tipo, lang)
        fields = {k: v for k, v in form["fields"].items() if k not in drop}
        return post28({**fields, **change})

    def saved28(tipo="tecnico"):
        path = ws28_dir / ".gekko-web" / "borradores" / f"{tipo}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def rows28(text_):
        return re.findall(r'<li class="fila[^"]*" id="fila-([a-z0-9-]+)" data-fila>', text_)

    text28, form = form28()
    ok("REQ-RPT-048", not forms_of(text28).nested and set(form["names"]) == base_names | {"orden", "papel", "mover", "usar_papel", "usar_vista", "ocultar_artefactos", "usar_artefactos", "ocultar_logo", "usar_logo", "marco"}  # specs 029/060/061 retain their controls; 064b T3 adds only the canonical-frame seal
       and form["names"].count("orden") == 6 and form["fields"]["orden"] == tecnico_keys and form["fields"]["papel"] == "a4"
       and form["buttons"][:2] == [("accion", "previsualizar"), ("accion", "guardar")]
       and sum(1 for b in form["buttons"] if b[0] == "mover") == 12 and form["buttons"].count(("accion", "previsualizar")) == 1 + 6,
       "the draft sends what it sent before plus `orden` (one per section, in the order shown) and `papel` (and, spec 029 D10, the `usar_vista` buttons), counting the header buttons that sit before the form; no form is nested")
    ok("REQ-RPT-048", all(re.search(rf'<(?:input|textarea|button)\b[^>]*form="borrador"[^>]*name="{k}"|<(?:input|textarea|button)\b[^>]*name="{k}"[^>]*form="borrador"', text28) for k in ("titulo", "resumen", "orden", "mover", "clasificacion"))
       and re.search(r'<form id="borrador"[^>]*>(?:<input type="hidden"[^>]*>)+</form>', text28) is not None,
       "#borrador holds only hidden inputs; every visible control of the editor is tied to it with form=")
    # AC2: the grid of Configuración and the classification suggestions
    positions = [text28.index(f'name="{k}"') for k in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion")]
    config_html = text28.split('id="config"', 1)[1].split("</details>", 1)[0]
    ok("REQ-RPT-048", positions == sorted(positions) and 'aria-current="true">English' in config_html and "Documento" not in config_html and "Markdown" not in config_html
       and config_html.index("English") < config_html.index('name="titulo"') and len(re.findall(r'<input type="text" form="borrador"', config_html)) == 6
       and re.findall(r'<input type="text" form="borrador" name="(\w+)"[^>]*list="clasificaciones"', config_html) == ["clasificacion"]
       and len(re.findall(r'<datalist id="clasificaciones">', text28)) == 1,
       "Configuración: Formato · Idioma then Título · Cliente · Período · Versión · Autor · Clasificación in that order, six text inputs of the draft, one datalist, no Documento/Markdown inside")
    options_of = lambda page_: re.findall(r"<option value=\"([^\"]*)\">", page_.split('<datalist id="clasificaciones">', 1)[1].split("</datalist>", 1)[0])
    secret_dir = tmp / "web-secret-templates"
    secret_dir.mkdir()
    for builtin in ("tecnico", "ejecutivo"):
        (secret_dir / f"{builtin}.json").write_bytes((TEMPLATES_DIR / f"{builtin}.json").read_bytes())
    secret_data = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    secret_data["etiqueta"] = "Secreta"
    for code in ("es", "en"):
        secret_data["textos"][code]["clasificacion"] = 'SECRETO <&"'
    (secret_dir / "secreta.json").write_text(json.dumps(secret_data, ensure_ascii=False), encoding="utf-8")
    secret_ctx = dataclasses.replace(ctx, templates=secret_dir)
    secret_page = request(f"/w/{stamp28}/reporte", "tipo=secreta&idioma=es", use=secret_ctx)[2].decode()
    ok("REQ-RPT-048", options_of(text28) == ["CONFIDENTIAL · DRAFT", "CONFIDENTIAL", "INTERNAL USE", "RESTRICTED", "PUBLIC"]
       and options_of(form28("ejecutivo", "es")[0]) == ["CONFIDENCIAL · BORRADOR", "CONFIDENCIAL", "USO INTERNO", "RESTRINGIDO", "PÚBLICO"]
       and options_of(secret_page) == ['SECRETO &lt;&amp;&quot;', "CONFIDENCIAL · BORRADOR", "CONFIDENCIAL", "USO INTERNO", "RESTRINGIDO", "PÚBLICO"],
       "the classification datalist has the template's value first and the language's five suggestions after (5 with the built-ins, 6 with another value), escaped")
    kept = send28({"clasificacion": "SECRETO · X", "accion": "guardar"})
    ok("REQ-RPT-048", kept[0] == 303 and (saved28() or {}).get("clasificacion") == "SECRETO · X" and 'value="SECRETO · X"' in page28(),
       "a classification outside the list is free text: saved, and shown again")
    saved28_path = ws28_dir / ".gekko-web" / "borradores" / "tecnico.json"
    saved28_path.unlink()
    # AC3: one row per section, with its state
    text28, form = form28()
    rows_html = {k: re.search(rf'<li class="fila[^"]*" id="fila-{k}" data-fila>.*?</li>', text28, re.S).group(0) for k in tecnico_keys}
    ok("REQ-RPT-048", rows28(text28) == tecnico_keys
       and all("<textarea" not in rows_html[k] and "Automático" in rows_html[k] for k in ("hallazgos",))
       and all(f'<textarea form="borrador" name="{k}" rows="6" aria-labelledby="sec-{k}" placeholder="Editar ' in rows_html[k] for k in tecnico_keys if k != "hallazgos")
       and 'placeholder="Editar executive summary…"' in rows_html["resumen"] and f'<span id="sec-resumen">Executive summary</span>' in rows_html["resumen"]
       and all("<details open" not in rows_html[k] for k in tecnico_keys) and all("data-ficha-viva hidden" in rows_html[k] for k in tecnico_keys if k != "hallazgos")
       and all(rows_html[k].count("data-ficha>") == 1 and "Vacío" in rows_html[k] and "no sale en el reporte" in rows_html[k] for k in tecnico_keys if k != "hallazgos")
       and text28.count("El borrador es texto de presentación") == 1 and 'id="contenido"' in text28 and 'id="contenido" open' not in text28,
       "Contenido: one li per section in the effective order; prose sections closed with a textarea, an icon, one visible state («Vacío» with its note) and a hidden live one; findings, «Automático», without textarea; the help line once")
    movers = {k: re.findall(r'<button type="submit" form="borrador" name="mover" value="([^"]+)" formaction="([^"]+)"( disabled)?', rows_html[k]) for k in tecnico_keys}
    ok("REQ-RPT-048", movers["resumen"][0][0] == "resumen:arriba" and movers["resumen"][0][2] == " disabled" and movers["resumen"][1][2] == ""
       and movers["recomendaciones"][1][0] == "recomendaciones:abajo" and movers["recomendaciones"][1][2] == " disabled" and movers["recomendaciones"][0][2] == ""
       and all(f.endswith(f"/w/{stamp28}/reporte/borrador#fila-{k}") for k in tecnico_keys for _, f, _ in movers[k])
       and all(re.search(rf'<button type="submit" form="borrador" name="accion" value="previsualizar" formaction="/w/{stamp28}/reporte/borrador#fila-{k}" hidden data-soltar tabindex="-1">', rows_html[k]) for k in tecnico_keys)
       and all(f'<input type="hidden" form="borrador" name="orden" value="{k}" autocomplete="off">' in rows_html[k] for k in tecnico_keys)
       and all(f'aria-label="Subir ' in rows_html[k] and 'aria-label="Bajar ' in rows_html[k] for k in tecnico_keys),
       "each row carries its hidden `orden`, ↑/↓ with formaction to its own row (the first ↑ and the last ↓ disabled) and the hidden submit for the script")
    # states after a save, a preview, a stale save and a refused one
    post28({**form["fields"], "resumen": "Texto guardado", "accion": "guardar"})
    text_saved, form_saved = form28()
    saved_rows = {k: re.search(rf'<li class="fila[^"]*" id="fila-{k}" data-fila>.*?</li>', text_saved, re.S).group(0) for k in tecnico_keys}
    ok("REQ-RPT-048", "Completado" in saved_rows["resumen"] and "<details open" not in "".join(saved_rows.values()) and not re.search(r"data-ficha>(?:<svg[^>]*><use[^>]*/></svg>)?En edición", text_saved)
       and "Vacío" in saved_rows["alcance"] and form_saved["fields"]["resumen"] == "Texto guardado",
       "after a save the page shows «Completado» for the written row, «Vacío» for the rest, none open and none «En edición»")
    previewed = send28({"resumen": "Texto nuevo", "accion": "previsualizar"})
    prev_rows = {k: re.search(rf'<li class="fila[^"]*" id="fila-{k}" data-fila>.*?</li>', previewed[2], re.S).group(0) for k in tecnico_keys}
    ok("REQ-RPT-048", previewed[0] == 200 and "En edición" in prev_rows["resumen"] and "<details open" in prev_rows["resumen"] and "data-ficha-viva" not in prev_rows["resumen"]
       and prev_rows["resumen"].count("data-ficha>") == 1 and "<details open" not in prev_rows["alcance"] and "data-ficha-viva hidden" in prev_rows["alcance"]
       and 'id="contenido" open' in previewed[2] and '<p class="estado" role="status"><svg class="ico" aria-hidden="true"><use href="#i-clock"/></svg><span>Cambios sin guardar</span></p>' in previewed[2] and "<time data-guardado" not in previewed[2] and "<a data-descarga" not in previewed[2],
       "a preview with a changed row draws it «En edición» and open, with no spare chip; the others closed; the panel open; «Cambios sin guardar» and no downloads")
    hostile28 = '"><script>x</script>‮\x01'
    hostile_answer = send28({"resumen": hostile28, "accion": "previsualizar"})
    area = re.search(r'<textarea form="borrador" name="resumen"[^>]*>(.*?)</textarea>', hostile_answer[2], re.S).group(1)
    ok("REQ-RPT-048", "&lt;script&gt;" in area and "<script>x" not in hostile_answer[2] and hostile28 not in hostile_answer[2] and not markup_problems(hostile_answer[2], script=True),
       "a hostile draft value comes out only escaped inside its textarea and leaves the page clean")
    # AC5: order, move and the single button
    state_before = state_of(ws28_dir)
    order_new = ["recomendaciones", "resumen", "alcance", "metodologia", "limitaciones", "hallazgos"]
    order_save = send28({"orden": order_new, "accion": "guardar"})
    order_page = page28()
    ok("REQ-RPT-048", order_save[0] == 303 and saved28()["orden"] == order_new and rows28(order_page) == order_new and form_with(order_page, "/reporte/borrador")["fields"]["orden"] == order_new
       and order_page.index("Recommendations") < order_page.index("Executive summary"),
       "saving a new `orden` writes it; the page shows the rows and the sheet in that order")
    after_template_order = send28({"orden": tecnico_keys, "accion": "guardar"})
    ok("REQ-RPT-048", after_template_order[0] == 303 and "orden" not in saved28() and rows28(page28()) == tecnico_keys,
       "an `orden` equal to the template's is not stored")
    state_before = state_of(ws28_dir)
    bad_orders = [tecnico_keys[:-1], [*tecnico_keys, "hallazgos-2"], [*tecnico_keys[:-1], "resumen"], ["x"]]
    refused_orders = [send28({"orden": value, "accion": "guardar", "resumen": "TEXTO-422"}) for value in bad_orders]
    ok("REQ-RPT-048", all(r[0] == 422 and "El orden de las secciones no es válido" in r[2] and "No se guardó nada" in r[2] and "TEXTO-422" in r[2] for r in refused_orders)
       and state_of(ws28_dir) == state_before, "an `orden` that is not exactly the template's keys is 422 with what was typed kept, and writes nothing")
    moved = send28({"orden": tecnico_keys, "mover": "resumen:abajo"}, drop=())
    first_edge = send28({"orden": tecnico_keys, "mover": "resumen:arriba"})
    last_edge = send28({"orden": tecnico_keys, "mover": "recomendaciones:abajo"})
    ok("REQ-RPT-048", moved[0] == 200 and rows28(moved[2]) == ["alcance", "resumen", *tecnico_keys[2:]] and '<p class="estado" role="status"><svg class="ico" aria-hidden="true"><use href="#i-clock"/></svg><span>Cambios sin guardar</span></p>' in moved[2] and "<a data-descarga" not in moved[2]
       and first_edge[0] == last_edge[0] == 200 and rows28(first_edge[2]) == tecnico_keys and rows28(last_edge[2]) == tecnico_keys and state_of(ws28_dir) == state_before,
       "a move button is a preview: the order sent with the row moved one place, no change at the border, no write, no downloads")
    bad_moves = [send28({"orden": tecnico_keys, "mover": value}) for value in ("x:arriba", "resumen:lado", "resumen", "hallazgos-2:abajo", ":arriba")]
    two_buttons = [send28({"orden": tecnico_keys, **change}) for change in ({"mover": ["resumen:abajo", "alcance:abajo"]}, {"mover": "resumen:abajo", "accion": "guardar"},
                                                                          {"usar_papel": "carta", "accion": "guardar"}, {"mover": "resumen:abajo", "usar_papel": "carta"},
                                                                          {"elegir": "", "mover": "resumen:abajo"})]
    none_button = send28({}, drop=("accion",))
    ok("REQ-RPT-048", all(r[0] == 422 for r in bad_moves) and all(r[0] == 400 for r in two_buttons) and none_button[0] == 400 and state_of(ws28_dir) == state_before,
       "a bad move is 422; no button, two buttons (also two moves, or `elegir` with a move) is 400; nothing is written")
    widest = {**{k: "é" * 2048 for k in ("resumen", "alcance", "metodologia", "limitaciones", "recomendaciones")}, **{k: "x" * 4096 for k in ONE_LINE},
              "orden": tecnico_keys, "papel": "carta", "accion": "guardar", "tipo": "tecnico", "idioma": "en", "vista": "documento", "visto": "ninguno",
              "marca": "", "visto_marca": "ninguno", "ficha": "f" * 64, **{f"tamano-{i:064x}": "mediana" for i in range(GALLERY_MAX_LIVE)}}
    ok("REQ-RPT-048", len(urlencode(widest, doseq=True)) < DRAFT_MAX_BODY, f"the widest body with orden, papel and 200 sizes is {len(urlencode(widest, doseq=True))} bytes, under DRAFT_MAX_BODY ({DRAFT_MAX_BODY})")
    # AC8: the paper
    papers = [send28({"usar_papel": value}, drop=("accion",)) for value in ("carta", "a4")]
    bad_papers = [send28({"usar_papel": "a5"}, drop=("accion",)), send28({"papel": "a5", "accion": "guardar"}), send28({"papel": ["a4", "carta"], "accion": "guardar"})]
    ok("REQ-RPT-024", papers[0][0] == papers[1][0] == 200 and "Vista previa · Carta" in papers[0][2] and "Vista previa · A4" in papers[1][2]
       and re.search(r'name="usar_papel" value="carta"[^>]*aria-pressed="true"', papers[0][2]) and re.search(r'name="usar_papel" value="a4"[^>]*aria-pressed="false"', papers[0][2])
       and "<a data-descarga" not in papers[0][2] and all(r[0] == 422 for r in bad_papers) and state_of(ws28_dir) == state_before,
       "the paper buttons preview Carta or A4 without a write or downloads and say which is pressed; an unknown paper is 422")
    carta_saved = send28({"papel": "carta", "accion": "guardar", "resumen": "Hoja carta"})
    carta_page = page28()
    links = {ext: html.unescape(re.search(rf'href="(/w/{stamp28}/reporte\.{ext}\?[^"]+)"', carta_page).group(1)) for ext in ("md", "html", "imprimir")}
    html_carta, print_carta = request(links["html"].split("?")[0], links["html"].split("?", 1)[1]), request(links["imprimir"].split("?")[0], links["imprimir"].split("?", 1)[1])
    style_of = lambda doc: re.search(r"<style>(.*?)</style>", doc, re.S).group(1)
    digest_of = lambda css: base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    carta_doc = html_carta[2].decode()
    ok("REQ-RPT-024", carta_saved[0] == 303 and saved28()["papel"] == "carta" and "Vista previa · Carta" in carta_page and html_carta[0] == print_carta[0] == 200
       and carta_doc.count("@page{size:letter;") == 1 and "@page{size:A4;" not in carta_doc and print_carta[2] == html_carta[2]
       and f"sha256-{digest_of(style_of(carta_doc))}" in carta_doc and f"sha256-{digest_of(style_of(carta_doc))}" in print_carta[1]["content-security-policy"]
       and digest_of(style_of(carta_doc)) != DOWNLOAD_CSS_HASH,
       "a saved Carta paper is `@page{size:letter;` once in the .html and the print view, with the style hash recomputed in the meta and in the header (never the precomputed one)")
    carta_md = request(links["md"].split("?")[0], links["md"].split("?", 1)[1])
    saved_now = saved28()
    ok("REQ-RPT-049", carta_md[0] == 200 and carta_md[2].decode() == render_report(rows, "en", "tecnico", {k: v for k, v in saved_now.items() if k != "papel"}, stamp28, templates28),
       "the Markdown is the same with Carta saved")
    send28({"papel": "a4", "accion": "guardar", "resumen": "Hoja carta"})
    a4_page = page28()
    a4_link = html.unescape(re.search(rf'href="(/w/{stamp28}/reporte\.html\?[^"]+)"', a4_page).group(1))
    a4_doc = request(a4_link.split("?")[0], a4_link.split("?", 1)[1])[2].decode()
    ok("REQ-RPT-024", "papel" not in saved28() and a4_doc.count("@page{size:A4;") == 1 and "size:letter" not in a4_doc and f"sha256-{DOWNLOAD_CSS_HASH}" in a4_doc
       and a4_doc == report_html(rows, "en", "tecnico", saved28(), stamp28, templates28),
       "A4 stays as it was: nothing stored, the precomputed style hash, the same bytes")
    ok("REQ-RPT-024", download_css(templates28["tecnico"], False, "carta")[1] == digest_of(download_css(templates28["tecnico"], False, "carta")[0])
       and download_css(templates28["tecnico"], True, "carta")[0].count("@page{size:letter;") == 1 and download_css(templates28["tecnico"], True)[0].count("@page{size:A4;") == 1,
       "download_css takes the paper on every branch (with figures too)")
    # AC10: the hour of the saved draft
    os.utime(saved28_path, (1_700_000_000, 1_700_000_000))
    stamp_page = page28()
    ok("REQ-RPT-021", '<span>Guardado · <time data-guardado datetime="2023-11-14T22:13:20Z">2023-11-14 22:13 UTC</time>' in stamp_page and stamp_page.count("<a data-descarga") == 3
       and form_with(stamp_page, "/reporte/borrador")["buttons"][0] == ("accion", "previsualizar") and draft_mtime(ws28_dir, "tecnico") == 1_700_000_000.0,
       "the page says when the draft was saved (its mtime read from the open descriptor), keeps the three downloads and «Actualizar vista previa» is the first button of the form (spec 029: «Guardado · <time>» in the bar)")
    saved28_path.unlink()
    ok("REQ-RPT-021", "Sin borrador guardado" in page28() and "<time data-guardado" not in page28() and draft_mtime(ws28_dir, "tecnico") is None,
       "without a saved draft the page says so")
    send28({"resumen": "viejo", "accion": "guardar"})
    stale_form = form28()[1]["fields"]
    send28({"resumen": "otro", "accion": "guardar", "orden": order_new, "papel": "carta"})
    stale_answer = post28({**stale_form, "accion": "guardar", "resumen": "mío"})
    ok("REQ-RPT-048", stale_answer[0] == 409 and "Orden guardado vigente" in stale_answer[2] and "Papel guardado vigente: carta" in stale_answer[2],
       "a stale save also names the order and paper now saved")
    saved28_path.unlink()
    # ---- spec 028 T4: five panels, integrity on the left, bar with tabs, header, identity hints
    fresh = page28()
    left28, right28 = fresh.split('class="report-col report-right"', 1)
    panels = re.findall(r'<details class="bloque" id="([a-z-]+)"( open)?><summary><svg class="ico" aria-hidden="true"><use href="#i-([a-z-]+)"/></svg><span>([^<]+)</span><span class="chip">([^<]+)</span></summary>', left28)
    label28 = templates28["tecnico"].datos["etiqueta"]
    ok("REQ-RPT-021", panels == [("config", " open", "file", "Configuración del reporte", f"{label28} · EN"), ("identidad-p", "", "image", "Identidad del reporte", "Logo por defecto"),
                                 ("contenido", "", "pencil", "Contenido editorial", "0/5"), ("incluidos", "", "shield", "Hallazgos incluidos", "2 de 3")],
       f"the editor column has four foldable panels in order (spec 029 D9: the provenance left it), each with its icon, title and state chip; only Configuración is open on a plain GET: {panels}")
    ok("REQ-RPT-021", "<h2" not in left28 and 'id="identidad"' in left28 and 'class="panel identidad"' not in fresh
       and re.search(r'<ul class="inc">(?:<li>.*?F-A.*?</li>)', left28, re.S) and left28.count('class="severity ') >= 2,
       "no panel draws an h2 (the summary is its title); Identidad keeps its inner id; the included findings are listed with their severity")
    digest28 = read_ledger(root, stamp28).digest
    integ = right28.split('id="procedencia"', 1)[1].split('class="paper"', 1)[0]
    sheet28 = right28.split('class="paper"', 1)[1]
    ok("REQ-RPT-021", f"<p>Ledger SHA-256: <code>{digest28}</code></p>" in integ and 'Borrador SHA-256: <code>ninguno</code>' in integ and integ.startswith(' popover class="cajon"')
       and 'id="procedencia"' not in left28 and "SHA-256" not in left28 and "SHA-256" not in sheet28 and "Estados del ledger" not in sheet28
       and len(re.findall(r'<p>[^<]+ SHA-256: <code>[0-9a-f]{64}</code></p>', integ)) >= 3 and 'class="hash"' not in fresh and f'title="{digest28}"' not in fresh,
       "Integridad y procedencia sits outside the editor, in the drawer of the preview column before the sheet (spec 029 T3, D6): each hash is its whole line, once (no 12-hex abbreviation, no <details class=hash>); nothing of it in the editor or under the sheet")
    parents = {}

    class Tree(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.stack = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag not in ("input", "br", "img", "meta", "link", "hr", "use", "path", "circle", "rect", "source"):
                if "paper" in (attrs.get("class") or "").split():
                    parents["paper"] = self.stack[-1][1] if self.stack else None
                self.stack.append((tag, attrs.get("class") or "", attrs.get("id") or ""))

        def handle_endtag(self, tag):
            if self.stack and self.stack[-1][0] == tag:
                self.stack.pop()

    Tree().feed(fresh)
    tabs = re.search(r'<nav class="tabs"[^>]*>(.*?)</nav>', right28, re.S)
    ok("REQ-RPT-021", tabs and 'href="#vista-previa" aria-current="true"' in tabs[1] and 'href="#fuera"' not in tabs[1] and 'id="fuera"' not in right28
       and parents.get("paper") == "report-col report-right"
       and re.search(r'<div class="segmented" role="group" aria-label="Vista"><button type="submit" form="borrador" name="usar_vista" value="documento"[^>]*aria-pressed="true">Documento</button>'
                     r'<button type="submit" form="borrador" name="usar_vista" value="md"[^>]*aria-pressed="false">Markdown</button></div>', right28)
       and re.search(r'<details class="settings mas pv-mas"><summary[^>]*>⋮</summary><div class="menu"><div class="segmented" role="group" aria-label="Papel">', right28),
       "the bar has the «Vista previa» tab (current), no «Fuera» tab without rows outside, Documento/Markdown (spec 029 D10: usar_vista submits) and the paper (spec 029 D8: in the bar's «⋮»); .paper is a direct child of .report-right")
    js_tools = re.search(r'<div class="vista-js" data-vista-js hidden>(.*?)</div>', right28, re.S)
    md_page = page28(vista="md")
    md_tools = re.search(r'<div class="vista-js" data-vista-js hidden>(.*?)</div>', md_page, re.S)
    ok("REQ-RPT-071", js_tools and re.findall(r'<button type="button" data-zoom="(-?\d)" aria-label="([^"]+)"', js_tools[1]) == [("-1", "Alejar"), ("1", "Acercar")]
       and '<button type="button" data-zoom="0" title="Ajustar al ancho o a la página">Ancho</button>' in js_tools[1]
       and 'type="button" data-completa aria-label="Pantalla completa"' in js_tools[1] and md_tools and "data-zoom" not in md_tools[1] and "data-completa" in md_tools[1]
       and "data-fila" in fresh and strip_page_js(fresh).count("data-vista-js") == 1,
       "the JS-only tools come from the server hidden, all type=button (spec 029 D7: the middle one names the fit mode it shows); the zoom only in the Documento view, full screen in both")
    outside_ws = make_workspace(root, "wsout", [*rows[:2], {"id": "F-D", "title": "Sin corroborar <b>", "severity": "low", "status": "confirmed", "target": "lab"}])
    outside_page = request("/w/wsout/reporte", "tipo=tecnico&idioma=en")[2].decode()
    out_right = outside_page.split('class="report-col report-right"', 1)[1]
    ok("REQ-RPT-021", re.search(r'<div class="menu">.*?<a href="#fuera">(?:<svg[^>]*><use[^>]*/></svg>)?Fuera del reporte \(1\)</a></div></details>', out_right, re.S)  # spec 029 D8: in the bar's «⋮»
       and re.search(r'<div class="fuera" id="fuera">.*?F-D.*?Sin corroborar &lt;b&gt;.*?sin corroboración', out_right, re.S) and "Sin corroborar <b>" not in outside_page
       and "#fuera" not in strip_page_js(page28()).split('class="report-col report-right"')[1],
       "rows left out of the report make a «Fuera del reporte (n)» tab and its panel (id, title escaped, reason); no tab with none")
    # AC10: the header (spec 029 T1: rewritten from the page-head of the 028 to the one bar, `.top`)
    head28 = re.search(r'<header class="top">(.*?)</header>', fresh, re.S)[1]
    actions28 = re.search(r'<div class="top-end">(.*)<details class="settings"><summary aria-label="Ajustes"', head28, re.S)[1]
    ok("REQ-RPT-021", re.search(r'<h1>[^<]+</h1>', head28) and head28.count("<h1>") == 1 and "<h1>" not in actions28
       and re.findall(r'>(Actualizar vista previa|Guardar borrador)</button>', actions28) == ["Actualizar vista previa", "Guardar borrador", "Guardar borrador"]
       and actions28.count('class="button"') == 1 and "Exportar PDF" in actions28
       and re.search(r'<details class="settings mas"><summary[^>]*aria-label="Más acciones"[^>]*>', actions28) and "<details class=\"settings mas\" open" not in actions28
       and [m for m in re.findall(r'>(Hallazgos|Descargar Markdown \(\.md\)|Descargar HTML \(\.html\))</a>', actions28)] == ["Descargar Markdown (.md)", "Descargar HTML (.html)"]
       and actions28.count("data-descarga") == 3 and actions28.index("Actualizar vista previa") < actions28.index("Guardar borrador") < actions28.index("Exportar PDF") < actions28.index(">Descargar Markdown (.md)</a>"),
       "the bar: one h1, Actualizar vista previa, Guardar borrador, the single primary Exportar PDF and a closed «⋮» menu with the Markdown and HTML downloads, no Hallazgos (the three downloads keep data-descarga)")
    title_hostile = send28({"titulo": '"><script>x</script>‮', "accion": "previsualizar"})
    h1_hostile = re.search(r"<h1>(.*?)</h1>", title_hostile[2], re.S)[1]
    ok("REQ-RPT-021", "&lt;script&gt;" in h1_hostile and "<script>x" not in title_hostile[2] and not markup_problems(title_hostile[2], script=True)
       and "&quot;&gt;" in h1_hostile, "a hostile report title reaches the h1 only escaped")
    send28({"resumen": "x", "accion": "guardar"})
    downloads28 = [request(html.unescape(m).split("?")[0], html.unescape(m).split("?", 1)[1])[2].decode() for m in re.findall(r'href="(/w/wsname28/reporte\.[a-z]+\?[^"]+)"', page28())]
    ok("REQ-RPT-071", len(downloads28) == 3 and not any(f" {h}" in d for d in downloads28 for h in ("data-fila", "data-ficha", "data-soltar", "data-guardado", "data-vista-js", "data-zoom", "data-completa", "data-retenida",  # regla «Nunca» 13, forma nueva anotada por la 064b T4: la lista suma los ganchos de la 064b
                                                                                                      "data-divisor", "data-editor-abrir", "data-estado-sucio", "data-estado-guardando",
                                                                                                      "data-fragmento", "data-estado-actualizando", "data-aviso-vp", "data-captura", "data-captura-avisos", "data-hashes-borrador")),
       "none of the three downloads carries an editor hook (the 064b hooks join the list: fragment, «Actualizando», preview notices, capture block, hashes)")
    saved28_path.unlink()
    # T5: the CSS of the editor
    layout = CSS.rsplit("@media(min-width:1100px){", 1)[1].split("@media print", 1)[0]
    ok("REQ-RPT-054", '.report-right:has(#fuera:target) :is(.paper,.preview,.empty-state,.bar-tools>:not(.pv-prov,.pv-mas))' in CSS  # spec 029 T6: the «⋮» that holds «Fuera» stays and '.report-right:not(:has(#fuera:target)) .fuera{display:none}' in CSS
       and all(f'.paper[data-escala="{n}"] .sheet{{zoom:{n / 100:g}}}' in CSS for n in (50, 75, 90, 100, 110, 125, 150)) and "style=" not in fresh
       and ".paper{overflow:auto;container:pv/inline-size}.sheet{box-sizing:border-box;width:210mm;margin-inline:auto;zoom:var(--a,1)}" in CSS  # spec 029 D7: real size, not 100cqw
       and "@media print{.paper{display:block!important;overflow:visible}.sheet{zoom:1!important;width:auto!important}.tam{display:none}}" in CSS
       and ".app:has(.report-grid){height:100dvh" in layout and ".report-grid{flex:1;min-height:0;container-type:inline-size;grid-template-columns:auto auto minmax(0,1fr)" in layout
       and "width:40cqw;min-width:320px;max-width:calc(100cqw - 406px);resize:horizontal" in layout and "[hidden]{display:none!important}" in CSS
       and "prefers-reduced-motion:reduce){.bloque>summary::after" in CSS and ".report-opts" not in CSS and ".prov{" not in CSS,
       "the page CSS has the tab rules by :target (with #fuera open only the provenance stays in the bar's tools), the fixed zoom steps (+100: the real size), the real-size sheet in its pv container, the print reset, the 40 % editor from 1100 px with only technical minimums (spec 029 D3: 320/400 px, no 30–60 cqw) bounded by :has(.report-grid), [hidden], reduced motion; the dead rules are gone")
    # AC12/D20: identity hints
    ok("REQ-RPT-072", fresh.count('<p class="id-hint">Reutilizable en otros reportes.</p>') == 1 and fresh.count(f'<p class="id-hint">Exclusivo de {stamp28}.</p>') == 1
       and "Dato del cliente" not in fresh and fresh.count('<details class="id-change"') == 1 and "Sin logo" not in fresh.split('id="id-cliente"', 1)[1] and 'class="id-empty"' not in fresh  # spec 061: «Sin logo» is now the issuer's toggle word; the client's empty box stays absent
       and re.search(r'<div class="id-row"><form class="id-up" method="post" action="/w/wsname28/reporte/logo-cliente"[^>]*><label class="id-box id-elegir" for="logo-cliente-archivo">'
                     r'<svg[^>]*><use href="#i-image"/></svg>Elegir imagen</label><input type="file" name="archivo" id="logo-cliente-archivo" class="id-file" ', fresh)
       and fresh.count('id="logo-cliente-archivo"') == 1,
       "Identidad: the reuse hint under the issuer, the workspace hint under the client; without a client logo the slot is the dashed «Elegir imagen» label itself (no «Sin logo» box), "
       "its file input sits after the label (so the preview the script draws after the input lands outside the box) and the upload is outside a fold")
    ok("REQ-RPT-021", all(f'<symbol id="i-{n}"' in SPRITE and n in OWN_SVG.pattern for n in ("fingerprint", "eye", "layers", "expand")),
       "the four new icons are in the sprite and in the list of the module's own icons")
    # ---- spec 028, adversarial review: Executive panels, a template with repeated sections, the page without a Technical template, the CSS fixes
    panel_re = r'<details class="bloque" id="([a-z-]+)"( open)?><summary><svg class="ico" aria-hidden="true"><use href="#i-([a-z-]+)"/></svg><span>([^<]+)</span><span class="chip">([^<]+)</span></summary>'
    ex_prose = len(dict.fromkeys(sec["prosa"] for sec in templates28["ejecutivo"].datos["secciones"] if sec.get("prosa")))
    ex_panels = re.findall(panel_re, page28("ejecutivo").split('class="report-col report-right"', 1)[0])
    ok("REQ-RPT-021", ex_panels == [("config", " open", "file", "Configuración del reporte", f'{templates28["ejecutivo"].datos["etiqueta"]} · EN'), ("identidad-p", "", "image", "Identidad del reporte", "Logo por defecto"),
                                    ("contenido", "", "pencil", "Contenido editorial", f"0/{ex_prose}"), ("incluidos", "", "shield", "Hallazgos incluidos", "2 de 3")] and ex_prose > 0,
       f"the Executive page has the same four panels in order (spec 029 D9) with its own format label and its prose count: {ex_panels}")
    multi_dir = tmp / "web-028-multi"
    multi_dir.mkdir()
    for builtin in ("tecnico", "ejecutivo"):
        (multi_dir / f"{builtin}.json").write_bytes((TEMPLATES_DIR / f"{builtin}.json").read_bytes())
    multi_data = json.loads((TEMPLATES_DIR / "tecnico.json").read_text())
    multi_data["etiqueta"] = "Multi"
    multi_data["secciones"] = [{"titulo": {"es": "Resumen A", "en": "Summary A"}, "prosa": "resumen"}, {"titulo": {"es": "Hallazgos A", "en": "Findings A"}, "hallazgos": {"tabla": ["id", "title"]}},
                               {"titulo": {"es": "Hallazgos B", "en": "Findings B"}, "hallazgos": {"tabla": ["id", "severity"]}}, {"titulo": {"es": "Resumen B", "en": "Summary B"}, "prosa": "resumen"}]
    (multi_dir / "multi.json").write_text(json.dumps(multi_data))
    multi_page = request(f"/w/{stamp28}/reporte", "tipo=multi&idioma=es", use=dataclasses.replace(ctx, templates=multi_dir))[2].decode()
    ok("REQ-RPT-021", rows28(multi_page) == ["resumen", "hallazgos", "hallazgos-2", "resumen-2"] and multi_page.count("chip-repetida") == 1
       and multi_page.count('<textarea form="borrador" name="resumen"') == 1 and re.search(r'id="contenido"><summary>.*?<span class="chip">0/1</span>', multi_page)
       and re.search(r'<li class="fila fija" id="fila-resumen-2" data-fila><div class="fila-t"><span>Resumen B</span><span class="chip chip-repetida"', multi_page),
       "a template with two findings sections and the same prose twice: rows resumen, hallazgos, hallazgos-2, resumen-2; the repeated prose is a fixed «Repetida» row without a textarea; the chip counts it once")
    no_tecnico = tmp / "web-028-sin-tecnico"
    no_tecnico.mkdir()
    (no_tecnico / "ejecutivo.json").write_bytes((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
    unav = request("/w/wsout/reporte", "", use=dataclasses.replace(ctx, templates=no_tecnico))
    unav_page = unav[2].decode()
    ok("REQ-RPT-021", unav[0] == 200 and f"Ledger SHA-256: <code>{read_ledger(root, 'wsout').digest}</code>" in unav_page and "Estados del ledger" in unav_page
       and 'aria-label="Integridad y procedencia · No disponible"><svg class="ico" aria-hidden="true"><use href="#i-fingerprint"/></svg><span class="chip">No disponible</span></button>' in unav_page
       and 'id="procedencia" popover' in unav_page and "Markdown SHA-256: <code>no disponible</code>" in unav_page and '<p class="cajon-ctx">wsout · No disponible</p>' in unav_page
       and re.search(r'<div class="bar"><nav class="tabs"[^>]*>.*?<a href="#fuera">', unav_page) and 'id="fuera"' in unav_page
       and 'class="paper"' not in unav_page and "data-vista-js" not in strip_page_js(unav_page) and 'action="/w/wsout/reporte/borrador"' not in unav_page and not markup_problems(unav_page, script=True),
       "without a valid Technical template the page keeps «Integridad y procedencia» (spec 029: its drawer and trigger, ledger hash and states, chip «No disponible») and a «Fuera del reporte» tab that reaches the rows left out; no sheet, draft or tools")
    ok("REQ-RPT-054", ".report-right{box-sizing:border-box;display:flex;flex-direction:column;overflow:hidden;" in layout
       and ".report-right>:is(.paper,.preview,.fuera){flex:1 1 auto;min-height:0;overflow:auto}" in layout and ".report-right>.paper{padding:0 0 16px;border:0;border-radius:0;background:none;container-type:size}" in layout
       and "@container vp (max-width:779px)" not in CSS and ".report-right>.bar{margin:0 0 14px;padding:0;height:44px;flex-wrap:nowrap;" in layout and ".report-right>.bar>.bar-n{flex:0 1 auto;min-width:0;" in layout
       and ".editor-body{position:absolute;inset:44px 0 0;overflow-y:auto;padding:16px;scrollbar-gutter:stable}" in layout
       and ".report-right:fullscreen{padding:0 20px 20px;border:0;border-radius:0}" in layout and ".eyebrow" not in layout and ".top-t h1{margin:0;font-size:15px" in CSS
       and "@media screen{.report-right .sheet{outline:1px solid var(--border)" in CSS and ".id-grid{container-type:inline-size}" in CSS
       and ".bar-tools .zoom{box-sizing:border-box;height:32px}" in CSS and ".zoom button:focus-visible{outline-offset:-2px}" in CSS
       and ".fila:has([data-ficha-viva]:not([hidden])) .fila-nota{display:none}" in CSS and "text-overflow:ellipsis" in CSS.split(".cfg-grid input[type=text]{", 1)[1].split("}", 1)[0]
       and ".top-t{flex:1;min-width:160px;display:grid}" in CSS  # spec 029 T6: a long state no longer squeezes the title to nothing
       and "overflow-wrap:break-word;hyphens:auto" in CSS and ".id-elegir input" not in CSS and ".id-file{position:absolute" in CSS and ".id-up:has(.id-file:focus-visible) .id-elegir{outline" in CSS and ".id-up .adj-op{flex-wrap:wrap}" in CSS,
       "the preview's bar stays put while only the sheet scrolls (both ways, so a zoomed sheet is reachable), the bar is one row of 44 px (spec 029 D8: no @container vp; only the count shrinks); the title is a compact h1 in the one bar (spec 029: no page-head, no eyebrow); identity slots share one layout; the zoom buttons draw their focus ring inside the clipped group; a row being typed hides «Vacío»; long placeholders end in an ellipsis; row names hyphenate")
    default_title28 = esc(templates28["tecnico"].datos["textos"]["en"]["titulo"])
    ok("REQ-RPT-021", f'placeholder="{default_title28}" title="{default_title28}"' in fresh and fresh.count('form="borrador" name="clasificacion"') == 1
       and re.search(r'name="clasificacion" value="" placeholder="([^"]+)" title="\1" list="clasificaciones">', fresh),
       "each one-line field of Configuración also carries its default as a title: a cut placeholder can still be read whole")
