"""Report layout, editor controls and page fitting."""
from __future__ import annotations

import dataclasses
import hashlib
import html
import json
import os
import re
from functools import partial
from pathlib import Path

from findings import (
    Refusal, TEMPLATES_DIR, brand_root, gallery_upload, prepare_images, save_brand, save_brand_choice,
    save_client_logo,
)
from findings_fixtures import selftest_png
from findings_web import respond
from findings_web_pkg.chrome import CSS, EDITOR_CSS, THEMES, ZOOM_STEPS
from findings_web_pkg.core import Ctx, read_ledger
from findings_web_pkg.report_views import read_draft

from .documents import SPEC029_BASELINE, spec029_baseline
from .markup import form_with, forms_of, markup_problems, strip_page_js
from .support import make_workspace, status_and_page, urlencode_seq


def selftest_spec029(ok, tmp: Path) -> None:
    shas = spec029_baseline(tmp)
    ok("REQ-RPT-054", all(shas[k] == SPEC029_BASELINE.get(k) for k in ("indice", "lista", "detalle", "adjuntos")),
       "spec 074 T2/T4: the .top of the index, the list, the detail and «Adjuntos» matches its spec 074 pin (downloads stay byte-identical to spec 028)")
    ok("REQ-RPT-050", all(shas[k] == SPEC029_BASELINE.get(k) for k in ("md", "html", "imprimir")),
       "spec 029 T0: the .md, .html and .imprimir of a fixed workspace with a saved draft are byte for byte those of the 028")
    root = tmp / "base029"
    ctx = Ctx(root, 4996, True)
    pins = urlencode_seq({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "ws029").digest,
                          "borrador": read_draft(root / "engagements" / "ws029", "tecnico")[1]})
    both = lambda path, query="": [respond("GET", path, query, {"Host": "127.0.0.1:4996", "Cookie": f"gekko_idioma={lang}"}, ctx, b"")[2] for lang in ("es", "en")]
    ok("REQ-RPT-115", all(es == en for es, en in (both(f"/w/ws029/reporte.{ext}", pins) for ext in ("md", "html", "imprimir")))
       and len(set(both("/w/ws029/reporte"))) == 2,
       "spec 102: the downloads have the same bytes with the interface in Spanish or English, while the editor page changes")
    selftest_spec029_bar(ok, tmp)
    selftest_spec029_editor(ok, tmp)
    selftest_spec029_preview(ok, tmp)


def selftest_spec029_bar(ok, tmp: Path) -> None:
    """Spec 029 T1 (block A): one bar with the title, the draft state and the actions (AC1, AC3, AC5), Enter is still a preview (AC2),
    «k hallazgos incluidos de n» once, and the full-height edge-to-edge CSS (AC6) (REQ-RPT-074, -045, -054)."""
    from unittest import mock
    urlencode = urlencode_seq
    outer_library = os.environ["XDG_CONFIG_HOME"]
    (tmp / "xdg-029").mkdir()
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg-029")
    try:
        root = tmp / "t1-029"
        ctx = Ctx(root, 4979, True)
        rows = [{"id": "F-1", "title": "Uno", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "lab"},
                {"id": "F-2", "title": "Dos", "severity": "low", "status": "confirmed", "corroboration": "sig", "target": "lab"},
                {"id": "F-3", "title": "Tres", "severity": "low", "status": "hypothesis", "target": "lab"}]
        wss = {name: make_workspace(root, name, rows) for name in ("ws1", "ws2", "ws3", "ws4")}
        id_a = save_brand(None, None, {"nombre": "Marca A"}, selftest_png(1, 1), "ninguno")
        id_b = save_brand(None, None, {"nombre": "Marca B"}, selftest_png(2, 2), "ninguno")

        def request(path, query="", method="GET", body=b"", use=None):
            status, _, answer = respond(method, path, query, {"Host": f"127.0.0.1:{ctx.port}", "Sec-Fetch-Site": "same-origin"}, use or ctx, body)
            return status, answer.decode("utf-8", "replace")

        page = lambda ws="ws1", tipo="tecnico": request(f"/w/{ws}/reporte", urlencode({"tipo": tipo, "idioma": "es"}))

        def post(ws="ws1", tipo="tecnico", form_page=None, **fields):
            form = form_with(form_page or page(ws, tipo)[1], "/reporte/borrador")["fields"]
            return request(f"/w/{ws}/reporte/borrador", method="POST", body=urlencode({**form, **fields}, doseq=True).encode())

        bar = lambda body: (re.search(r'<header class="top">(.*?)</header>', body, re.S) or ["", ""])[1]
        hostile = '"><script>x</script>\u202e'
        answers = {"get": page(), "get ejecutivo": page(tipo="ejecutivo")}
        stale_form = page()[1]
        answers["guardar"] = post(accion="guardar", titulo=hostile)
        answers["get guardado"] = page()
        answers["previa"] = post(accion="previsualizar", resumen="cambiado")
        answers["previa 422"] = post(mover="nada:arriba")
        answers["previa 409"] = post(elegir="0123456789abcdef")
        answers["guardar 422"] = post(accion="guardar", papel="x")
        answers["guardar 409"] = post(form_page=stale_form, accion="guardar", resumen="viejo")
        answers["get ejecutivo guardado"] = (post(tipo="ejecutivo", accion="guardar", resumen="r"), page(tipo="ejecutivo"))[1]
        sbc_hits = []
        def stale_brand(*a):
            sbc_hits.append(a)
            raise Refusal("stale", "x")
        with mock.patch("findings_web_pkg.report_views.save_brand_choice", stale_brand):
            answers["parcial"] = post(accion="guardar", marca=id_a, resumen="texto parcial")
        assert sbc_hits, "centinela R1: save_brand_choice fault injection nunca se disparó"
        codes = {k: v[0] for k, v in answers.items()}
        ok("UI", codes == {"get": 200, "get ejecutivo": 200, "guardar": 303, "get guardado": 200, "previa": 200, "previa 422": 422, "previa 409": 409,
                                    "guardar 422": 422, "guardar 409": 409, "get ejecutivo guardado": 200, "parcial": 409},
           f"spec 029 T1: the fixture answers as planned {codes}")
        shown = {k: v[1] for k, v in answers.items() if v[0] != 303}

        # AC1: one bar, one h1 in it, no page-head; the actions in order and then the gear
        def one_bar(body):
            top = bar(body)
            marks = ['<p class="estado" role="status">', ">Actualizar vista previa</button>", ">Guardar borrador</button>", "Exportar PDF", 'aria-label="Más acciones"', 'aria-label="Ajustes"']
            at = [top.find(m) for m in marks]
            before_main, main_left = body.split("<main>", 1)[0], body.split("<main>", 1)[1].split('id="vista-previa"', 1)[0]
            return ('class="page-head"' not in body and 'class="subtitle"' not in body and 'class="page-actions"' not in body and before_main.count("<h1") == 1
                    and re.search(r'<div class="top-t"><nav class="crumbs" aria-label="Ruta">.*?</nav><h1>[^<]+</h1></div>', top) is not None
                    and main_left.count("<h1") == 0 and min(at) >= 0 and at == sorted(at) and not markup_problems(body, script=True))
        ok("UI", all(one_bar(body) for body in shown.values()),
           "spec 029 AC1: GET, Vista previa 200, 409 and 422, Technical and Executive, with and without a draft: no page-head or subtitle, one h1 inside .top under the breadcrumb, "
           "then the state, «Actualizar vista previa», «Guardar borrador», «Exportar PDF», «⋮» and the gear, in that order")
        saved_h1 = (re.search(r"<h1>(.*?)</h1>", bar(shown["get guardado"])) or [None, ""])[1]
        ok("REQ-RPT-007", "&quot;&gt;&lt;script&gt;x&lt;/script&gt;" in saved_h1 and "<script>x" not in shown["get guardado"] and "<script>x" not in shown["previa"]
           and not re.search(r'\w+="[^"]*script', bar(shown["get guardado"])),
           "spec 029 AC1: a hostile saved title reaches the bar's h1 only escaped, as text, and no attribute of the bar")
        no_tecnico = tmp / "t1-029-sin-tecnico"
        no_tecnico.mkdir()
        (no_tecnico / "ejecutivo.json").write_bytes((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
        unav = request("/w/ws1/reporte", "", use=dataclasses.replace(ctx, templates=no_tecnico))
        ok("REQ-RPT-050", unav[0] == 200 and "<h1>Reporte</h1>" in bar(unav[1]) and not any(m in bar(unav[1]) for m in ("Guardar borrador", "Exportar PDF", 'class="estado"', "data-retenida"))
           and 'class="page-head"' not in unav[1] and not markup_problems(unav[1], script=True),
           "spec 029 AC1: with no valid Technical template the bar has the title and no save, export or state")

        # AC2: Enter is still a preview — the first submit of #borrador in document order, also with two brands and the held-download notice
        def first_submit(body):
            reader = forms_of(body)
            return next(((c["name"], c["value"]) for c in reader.controls if c["kind"] == "button" and c["owner"] == "borrador" and c["attrs"].get("type", "submit") == "submit"), None)
        ok("UI", all(first_submit(body) == ("accion", "previsualizar") for body in shown.values())
           and all(f'name="elegir" value="{i}"' in shown["get"] for i in (id_a, id_b)) and all("data-retenida" in shown[k] for k in ("get", "previa", "guardar 409", "guardar 422")),
           "spec 029 AC2: in GET, 200, 409 and 422, with a library of two brands and the held-download notice drawn, the first submit button of #borrador is accion=previsualizar")

        # AC3: the state the server draws, text and icon
        state = lambda body: (re.search(r'<p class="estado" role="status"><svg class="ico" aria-hidden="true"><use href="#i-[a-z-]+"/></svg><span>(.*?)</span></p>', bar(body)) or [None, None])[1]
        states = {k: state(v) for k, v in shown.items()}
        ok("REQ-RPT-050", states["get"] == "Sin borrador guardado" and re.fullmatch(r'Guardado · <time data-guardado datetime="[0-9T:-]+Z">[^<]+</time>', states["get guardado"] or "")
           and all(states[k] == "Cambios sin guardar" for k in ("previa", "previa 422", "previa 409")) and all(states[k] == "Error al guardar" for k in ("guardar 422", "guardar 409"))
           and states["parcial"] == "Error al guardar · el texto sí se guardó" and all('role="alert"' in shown[k] for k in ("previa 422", "previa 409", "guardar 422", "guardar 409", "parcial"))
           and not any("Guardado ·" in bar(shown[k]) for k in ("guardar 422", "guardar 409", "parcial")),
           f"spec 029 AC3: the bar says «Sin borrador guardado», «Guardado · <time>», «Cambios sin guardar» (a preview or its refusal), «Error al guardar» (a refused save) and the partial save, each with an icon: {states}")

        # AC4 (server half): the live states are chips the server draws hidden right after the state; the script only toggles hidden (spec 029 T4)
        live = ('<p class="estado" role="status" data-estado-sucio hidden><svg class="ico" aria-hidden="true"><use href="#i-clock"/></svg><span>Cambios sin guardar</span></p>'
                '<p class="estado" role="status" data-estado-guardando hidden><svg class="ico" aria-hidden="true"><use href="#i-clock"/></svg><span>Guardando…</span></p>')
        ok("UI", all(re.search(r'<p class="estado" role="status"><svg class="ico" aria-hidden="true"><use href="#i-[a-z-]+"/></svg><span>(?:(?!</p>).)*</span></p>' + re.escape(live), bar(body))
                              and strip_page_js(body).count(" data-estado-") == 3 for body in shown.values()) and "data-estado-" not in strip_page_js(unav[1]),
           "spec 029 AC4 (forma nueva de la regla «Nunca» 10, anotada por la 064b T4): GET, 200, 409 and 422 draw «Cambios sin guardar» and «Guardando…» hidden right after the state, each once, and the 064b adds the third chip «Actualizando vista previa…» after them; the page without a Technical template draws none")

        # AC3 + AC5: what blocks an export (the brand chosen is gone, the client logo is invalid, a capture is absent or over the cap)
        post("ws2", accion="guardar", marca=id_b, resumen="r")
        (brand_root() / "gekko" / "marcas" / f"{id_b}.json").unlink()
        (wss["ws3"] / ".gekko-web").mkdir(exist_ok=True)
        (wss["ws3"] / ".gekko-web" / "logo-cliente").write_bytes(b"no es una imagen")
        ledger4 = wss["ws4"] / "findings.jsonl"
        sha4 = gallery_upload(ledger4, prepare_images([selftest_png(5, 4)]))[0].sha256
        ledger4.write_text(json.dumps({**rows[0], "evidence": {"command": "c", "screenshots": [{"sha256": sha4, "type": "image/png", "estado": "confirmed",
                                                                                                 "added": "2026-11-18T00:00:00Z", "via": "web"}]}}) + "\n")
        direct = lambda ws, ext="imprimir", digest=None: request(f"/w/{ws}/reporte.{ext}", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, ws).digest,
                                                                                                    "borrador": digest or read_draft(wss[ws], "tecnico")[1]}))[0]
        with mock.patch("findings_web_pkg.report_views.REPORT_IMAGES_MAX_BYTES", 0):
            over = page("ws4")[1]
            over_direct = [direct("ws4", ext) for ext in ("md", "html", "imprimir")]
        (wss["ws4"] / "evidencia" / f"{sha4}.png").unlink()
        wss["ws5"] = make_workspace(root, "ws5", rows)  # spec 029 T6: a saved draft that is not valid blocks too
        (wss["ws5"] / ".gekko-web" / "borradores").mkdir(parents=True, exist_ok=True)
        (wss["ws5"] / ".gekko-web" / "borradores" / "tecnico.json").write_text('{"titulo": 5}')
        blocked = {"ws2": page("ws2")[1], "ws3": page("ws3")[1], "ws4": page("ws4")[1], "over": over, "ws5": page("ws5")[1]}
        disabled = lambda body, why: f'<span class="button" aria-disabled="true" title="{why}"><svg class="ico" aria-hidden="true"><use href="#i-download"/></svg>Exportar PDF</span>' in bar(body)
        ok("REQ-RPT-050", {k: state(v) for k, v in blocked.items()} == {"ws2": "Exportación bloqueada · la marca elegida no está disponible", "ws3": "Exportación bloqueada · el logo del cliente no es válido",
                                                                     "ws4": "Exportación bloqueada · una captura no está disponible", "over": "Exportación bloqueada · las capturas superan el tope",
                                                                     "ws5": "Exportación bloqueada · el borrador guardado no es válido"}
           and all("<a data-descarga" not in v and disabled(v, state(v)) and f"<p>{state(v)}.</p>" in bar(v) for v in blocked.values())
           and [direct(ws) for ws in ("ws2", "ws3", "ws4")] == [409, 409, 409] and direct("ws5", digest="ninguno") == 409 and over_direct == [200, 409, 409],
           "spec 029 AC3: a chosen brand that is gone, an invalid client logo, an absent capture, captures over the cap or a saved draft that is not valid say «Exportación bloqueada · <reason>», "
           "draw no download link and name the reason in the disabled «Exportar PDF» and in «⋮»; the direct URLs stay 409 (over the cap only HTML and PDF: the .md carries no image, as in the 028)")

        # AC5: the export and the «⋮» menu; the held-download notice the server draws, with its own save after «Actualizar vista previa»
        saved_bar = bar(shown["get guardado"])
        held = re.search(r'<p class="notice retenida" data-retenida hidden role="status">[^<]+<button form="borrador" type="submit" name="accion" value="guardar">Guardar borrador</button></p>', saved_bar)
        ok("UI", len(re.findall(r'<a data-descarga class="button" href="[^"]+reporte\.imprimir\?[^"]+" target="_blank" rel="noopener noreferrer"><svg[^>]*><use href="#i-download"/></svg>Exportar PDF</a>', saved_bar)) == 1
           and saved_bar.count('class="button"') == 1 and ">Descargar Markdown (.md)</a>" in saved_bar and ">Descargar HTML (.html)</a>" in saved_bar
           and "La copia descargada queda fuera del workspace y la retención del engagement no la alcanza." in saved_bar.split('aria-label="Más acciones"', 1)[1]
           and not any(re.search(r">(?:Markdown|HTML|Hallazgos)</a>", bar(body)) for body in shown.values()) and strip_page_js(shown["get guardado"]).count("data-descarga") == 3
           and held is not None and saved_bar.index(">Actualizar vista previa</button>") < held.start(),
           "spec 029 AC5: saved, «Exportar PDF» is the only primary with data-descarga; «⋮» has «Descargar Markdown (.md)», «Descargar HTML (.html)» and the copy's retention line, "
           "no Hallazgos link; the held-download notice is drawn hidden in the bar with a save button after «Actualizar vista previa»")
        ok("REQ-RPT-050", all("<a data-descarga" not in shown[k] and disabled(shown[k], "Guarda el borrador para exportar")
                              for k in ("previa", "previa 422", "previa 409", "guardar 422", "guardar 409", "parcial"))
           and "Las descargas son del borrador guardado" not in shown["previa"],
           "spec 029 AC5: a page with unsaved values (200, 409, 422) has no download link and a disabled «Exportar PDF» with no href")

        # «k hallazgos incluidos de n» once, in the bar of the preview
        ok("UI", all(body.count("hallazgos incluidos de") == 1 and '<span class="bar-n">2 hallazgos incluidos de 3</span>' in body.split('id="vista-previa"', 1)[1]
                              for body in (shown["get"], shown["previa"], shown["get ejecutivo"])),
           "spec 029: «2 hallazgos incluidos de 3» is said once, in the bar of the preview (no subtitle, no paper-head count)")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_library
    # AC6: the full-height, edge-to-edge workspace and its two scroll regions
    layout = CSS.rsplit("@media(min-width:1100px){", 1)[1].split("@media print", 1)[0]
    ok("REQ-RPT-054", "main:has(>.report){padding:0}" in layout and "grid-template-columns:auto auto minmax(0,1fr);align-items:stretch;gap:0}" in layout  # spec 029 T2: + the separator's column
       and "border-right:1px solid var(--border)}" in layout.split(".report-left{", 1)[1].split("}", 1)[0] + "}"
       and ".editor-body,.report-right>:is(.paper,.preview,.fuera){scrollbar-width:thin;scrollbar-color:var(--faint) transparent;overscroll-behavior:contain}" in layout
       and "border-radius" not in layout.split(".report-right{box-sizing", 1)[1].split("}", 1)[0] and "padding:0 16px;" in layout.split(".report-right{box-sizing", 1)[1].split("}", 1)[0]
       and ".page-head" not in EDITOR_CSS and ".page-actions" not in CSS and ".saved-at" not in CSS and ".report .eyebrow" not in CSS,
       "spec 029 AC6: from 1100 px main has no padding, the grid no gap, the editor a fine line, the preview no card; both scroll regions are thin with theme colours and contained; the 028 header rules are gone")


def selftest_spec029_editor(ok, tmp: Path) -> None:
    """Spec 029 T2 (block B): the editor folds as one <details> (AC7), the divider and the reopen button come hidden for the script (AC8),
    four panels with fixed chips (AC10), one editorial section open at a time (AC11), and its CSS (AC7, AC8 without JS, AC16) (REQ-RPT-021, -054)."""
    urlencode = urlencode_seq
    outer_library = os.environ["XDG_CONFIG_HOME"]
    (tmp / "xdg-029e").mkdir()
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg-029e")
    try:
        root = tmp / "t2-029"
        ctx = Ctx(root, 4978, True)
        rows = [*({"id": f"F-{i}", "title": f"Incluido {i}", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "lab"} for i in (1, 2, 3)),
                {"id": "F-4", "title": "Sin corroborar", "severity": "low", "status": "confirmed", "target": "lab"},
                {"id": "F-5", "title": "Remediado sin nota", "severity": "low", "status": "remediated", "corroboration": "sig", "target": "lab"},
                *({"id": f"F-{i}", "title": f"Hipótesis {i}", "severity": "low", "status": "hypothesis", "target": "lab"} for i in (6, 7, 8, 9))]
        wss = {name: make_workspace(root, name, rows) for name in ("wa", "wb", "wc", "wd", "we", "wf")}
        id_a = save_brand(None, None, {"nombre": "Marca <A>"}, selftest_png(1, 1), "ninguno")
        id_b = save_brand(None, None, {"nombre": "Marca B"}, selftest_png(2, 2), "ninguno")
        for ws in ("wb", "wd"):
            save_brand_choice(wss[ws], id_a, "ninguno")
        for ws in ("wc", "wd"):
            save_client_logo(wss[ws], selftest_png(40, 20), "ninguno")
        save_brand_choice(wss["we"], id_b, "ninguno")
        (brand_root() / "gekko" / "marcas" / f"{id_b}.json").unlink()
        (wss["wf"] / ".gekko-web").mkdir(exist_ok=True)
        (wss["wf"] / ".gekko-web" / "logo-cliente").write_bytes(b"no es una imagen")

        request = partial(status_and_page, ctx)

        page = lambda ws="wa", tipo="tecnico", lang="es": request(f"/w/{ws}/reporte", urlencode({"tipo": tipo, "idioma": lang}))

        def post(ws="wa", **fields):
            form = form_with(page(ws)[1], "/reporte/borrador")["fields"]
            return request(f"/w/{ws}/reporte/borrador", method="POST", body=urlencode({**form, **fields}, doseq=True).encode())

        answers = {"get": page(), "previa": post(accion="previsualizar", resumen="uno"), "previa 2": post(accion="previsualizar", resumen="uno", alcance="dos"),
                   "422": post(mover="nada:arriba"), "409": post(elegir="0123456789abcdef")}
        ok("REQ-RPT-021", {k: v[0] for k, v in answers.items()} == {"get": 200, "previa": 200, "previa 2": 200, "422": 422, "409": 409},
           f"spec 029 T2: the fixture answers as planned {[v[0] for v in answers.values()]}")
        shown = {k: v[1] for k, v in answers.items()}
        left = lambda body: body.split('<section class="report-col report-left" aria-label="Borrador">', 1)[1].split("</section>", 1)[0] if "report-left" in body else ""
        panel_re = r'<details class="bloque" id="([a-z-]+)"( open)?><summary><svg class="ico" aria-hidden="true"><use href="#i-([a-z-]+)"/></svg><span>([^<]+)</span><span class="chip">([^<]+)</span></summary>'

        # AC7: one <details class="editor" open> wraps the four panels; the form is the 028's; nothing nests
        def wrapped(body):
            col = left(body)
            return (strip_page_js(body).count('<details class="editor"') == 1
                    and col.startswith('<details class="editor" id="editor" open><summary title="Editor"><span class="ed-t">Editor</span><span class="ed-c" aria-hidden="true">›</span></summary><div class="editor-body">')
                    and col.endswith("</div></details>") and [p[0] for p in re.findall(panel_re, col)] == ["config", "identidad-p", "contenido", "incluidos"]
                    and not forms_of(body).nested and not markup_problems(body, script=True))
        names = {"alcance", "autor", "clasificacion", "cliente", "ficha", "idioma", "limitaciones", "marca", "metodologia", "ocultar_artefactos", "ocultar_logo", "orden", "papel", "periodo", "recomendaciones",
                 "resumen", "tipo", "titulo", "version", "vista", "visto", "visto_marca", "marco"}  # forms_of(#borrador) of the 028 (083590c); specs 060/061 add hidden state, 064b T3 adds the canonical-frame seal
        ok("REQ-RPT-021", all(wrapped(body) for body in shown.values()) and set(form_with(shown["get"], "/reporte/borrador")["fields"]) == names
           and form_with(shown["get"], "/reporte/borrador")["buttons"][:2] == [("accion", "previsualizar"), ("accion", "guardar")],
           "spec 029 AC7: GET, Vista previa, 409 and 422 bring one <details class=editor open> (summary «Editor» + «›») wrapping the four panels in its scroll body; "
           "#borrador has the 028's fields and no form nests (a refusal comes with the editor open)")
        divider = '<div class="divisor" data-divisor role="separator" aria-orientation="vertical" aria-label="Ancho del editor" title="Ancho del editor" aria-valuemin="0" aria-valuemax="100" aria-valuenow="40" tabindex="0" hidden></div>'
        reopen = '<button type="button" class="ed-abrir" data-editor-abrir hidden title="Abrir el editor"><span aria-hidden="true">›</span>Editor</button>'
        ok("REQ-RPT-021", all(strip_page_js(body).count(divider) == 1 and f'</details></section>{divider}<section class="report-col report-right" id="vista-previa"' in body
                              and strip_page_js(body).count("data-editor-abrir") == 1 and f'<div class="bar">{reopen}<nav class="tabs"' in body for body in shown.values()),
           "spec 029 AC8: the separator (role=separator, vertical, named, focusable) sits between the columns and the «Editor» reopen button opens the preview's bar, both hidden for the script")

        # AC10: four panels, Configuración open, fixed chips; no provenance in the editor
        panels = re.findall(panel_re, left(shown["get"]))
        ok("REQ-RPT-021", panels == [("config", " open", "file", "Configuración del reporte", "Técnico · ES"), ("identidad-p", "", "image", "Identidad del reporte", "Gekko"),
                                     ("contenido", "", "pencil", "Contenido editorial", "0/5"), ("incluidos", "", "shield", "Hallazgos incluidos", "3 de 9")]
           and 'id="procedencia"' not in left(shown["get"]) and 'id="procedencia"' in shown["get"].split('id="vista-previa"', 1)[1]
           and re.findall(panel_re, left(page(lang="en")[1]))[0][4] == "Técnico · EN" and re.findall(panel_re, left(page(tipo="ejecutivo")[1]))[0][4] == "Ejecutivo · ES",
           f"spec 029 AC10: four panels in order (Configuración open only), chips «Técnico · ES|EN» / «Ejecutivo · ES», «Gekko», «0/5», «3 de 9»; provenance sits outside the editor: {panels}")
        found = left(shown["get"]).split('id="incluidos"', 1)[1]
        ok("REQ-RPT-021", '<p class="fila-ayuda">3 incluidos · 2 fuera del reporte · 4 en otros estados</p>' in found and "Estados del ledger: confirmed: 4 · hypothesis: 4 · remediated: 1" in found
           and found.count("<li>") == 3,
           "spec 029 AC10: Hallazgos says «3 de 9» and inside «3 incluidos · 2 fuera del reporte · 4 en otros estados» (f = rows left out, k + f + o = n) and «Estados del ledger»")
        chip = lambda body: next(((o, c) for i, o, _, _, c in re.findall(panel_re, left(body)) if i == "identidad-p"), None)
        chips = {ws: chip(page(ws)[1]) for ws in ("wa", "wb", "wc", "wd", "we", "wf")}
        ok("REQ-RPT-021", chips == {"wa": ("", "Gekko"), "wb": ("", "Marca propia"), "wc": ("", "Gekko + cliente"), "wd": ("", "Marca propia + cliente"),
                                    "we": (" open", "Revisar"), "wf": (" open", "Revisar")}
           and "Marca &lt;A&gt;" in page("wb")[1] and "Marca <A>" not in page("wb")[1],
           f"spec 029 AC10: the Identidad chip has fixed words (never «0 logos» with Gekko's logo shown) and «Revisar» opens it only on a real block (a chosen brand gone, an invalid client logo): {chips}")
        (brand_root() / "gekko" / "marcas" / "00000000000000aa.json").write_text("{roto")
        broken = page("wa")[1]
        issuer = broken.split('id="id-emisor"', 1)[1].split('id="id-cliente"', 1)[0]
        ok("REQ-RPT-021", chip(broken) == ("", "Gekko") and re.search(r'<details class="id-change"><summary>.*?</summary>.*La marca 00000000000000aa no es válida.*?</details>', issuer, re.S)
           and "no es válida" not in issuer.rsplit("</details>", 1)[1] and chip(page("we")[1]) == (" open", "Revisar"),
           "spec 029 AC10: an invalid library file that is not the chosen one leaves Identidad closed and its notice inside «Cambiar»; a chosen brand that is gone still opens it with «Revisar»")

        # AC11: one editorial section open at a time, unless two or more come «En edición»
        prose = lambda body: re.findall(r'<li class="fila" id="fila-([a-z]+)" data-fila><details( open)?( name="seccion")?>', body)
        ok("REQ-RPT-021", prose(shown["get"]) == [(k, "", ' name="seccion"') for k in ("resumen", "alcance", "metodologia", "limitaciones", "recomendaciones")]
           and dict((k, o) for k, o, _ in prose(shown["previa"])) == {"resumen": " open", "alcance": "", "metodologia": "", "limitaciones": "", "recomendaciones": ""}
           and all(n == ' name="seccion"' for _, _, n in prose(shown["previa"]))
           and prose(shown["previa 2"]) == [("resumen", " open", ""), ("alcance", " open", ""), ("metodologia", "", ""), ("limitaciones", "", ""), ("recomendaciones", "", "")],
           f"spec 029 AC11: the prose rows share name=seccion with none or one «En edición»; with two or more all come without a name and those open (the 028 D5 guarantee): {prose(shown['previa 2'])}")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_library
    # AC7, AC8 (without JS), AC16: the CSS of the editor
    layout = CSS.rsplit("@media(min-width:1100px){", 1)[1].split("@media print", 1)[0]
    ok("REQ-RPT-054", ".report-left{position:relative;width:40cqw;min-width:320px;max-width:calc(100cqw - 406px);resize:horizontal;overflow:hidden;" in layout
       and "30cqw" not in CSS and "60cqw" not in CSS and "grid-template-columns:auto auto minmax(0,1fr)" in layout and ".report-right{grid-column:-2}" in layout
       and ".editor{position:absolute;inset:0}.editor>summary{box-sizing:border-box;height:44px;" in layout and ".editor-body{position:absolute;inset:44px 0 0;overflow-y:auto;" in layout  # spec 029 T6: 44 px, the line of the preview's bar
       and ".report-left:has(>.editor:not([open])){width:40px!important;min-width:0;max-width:none;resize:none}" in layout
       and ".divisor{display:block;width:6px;cursor:col-resize;touch-action:none;" in layout and ".report-grid:has(>.divisor:not([hidden])) .report-left{resize:none;border-right:0}" in layout
       and ".report-grid:has(.editor:not([open]))>.divisor{display:none}" in layout and ".divisor{display:none}" in EDITOR_CSS.split("@media(min-width:1100px){", 1)[0]
       and ".report-grid:has(.editor[open]) .ed-abrir{display:none}" in CSS and ".editor-body{container:ed/inline-size" in CSS
       and "@container ed (max-width:359px){.cfg-grid{grid-template-columns:minmax(0,1fr)}}" in CSS and "@media(max-width:479px){.cfg-grid" not in CSS
       and "@container ed (max-width:519px){.id-grid{grid-template-columns:minmax(0,1fr)}" in CSS and "@media(max-width:480px){.id-grid" not in CSS
       and ".editor-body,.report-right>:is(.paper,.preview,.fuera){scrollbar-width:thin;scrollbar-color:var(--faint) transparent;overscroll-behavior:contain}" in layout,
       "spec 029 AC7, AC8, AC16: the editor's scroll body is positioned inside its <details> (the scroll survives folding), folded the column is a 40 px strip with no resize, "
       "technical minimums 320/400 px instead of 30–60 cqw, the separator only from 1100 px and never folded, the reopen button only folded, the two grids by container query")


def zoom_fit(rules: list[tuple[str, int, float]], width: float, height: float | None = None) -> tuple[float, float]:
    """The zoom the CSS steps give a sheet in a `.paper` whose content box is `width` × `height` (None: no size containment, as under
    1100 px): (fit to width, fit to page). The last matching rule wins, as in the cascade."""
    fit, page_fit = 1.0, 1.0
    for axis, limit, zoom in rules:
        if axis == "w" and width <= limit:
            fit = page_fit = zoom
        elif axis == "h" and height is not None and height <= limit:
            page_fit = zoom
    return fit, page_fit


def selftest_spec029_preview(ok, tmp: Path) -> None:
    """Spec 029 T3 (block C): the provenance drawer (AC12), the real-size sheet and its zoom steps (AC13, CSS), the one-row bar with each
    control once and no paper-head (AC14), and Documento/Markdown as `usar_vista` submits that keep what is typed (AC15) (REQ-RPT-021, -048, -054)."""
    urlencode = urlencode_seq
    outer_library = os.environ["XDG_CONFIG_HOME"]
    (tmp / "xdg-029p").mkdir()
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg-029p")
    try:
        root = tmp / "t3-029"
        ctx = Ctx(root, 4977, True)
        rows = [{"id": "F-1", "title": "Uno", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "lab"},
                {"id": "F-2", "title": "Dos", "severity": "low", "status": "confirmed", "corroboration": "sig", "target": "lab"},
                {"id": "F-3", "title": "Sin corroborar", "severity": "low", "status": "confirmed", "target": "lab"},
                {"id": "F-4", "title": "Hipótesis", "severity": "low", "status": "hypothesis", "target": "lab"}]
        wss = {name: make_workspace(root, name, rows) for name in ("pa", "pb")}
        sha = gallery_upload(wss["pa"] / "findings.jsonl", prepare_images([selftest_png(6, 4)]))[0].sha256
        (wss["pa"] / "findings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in [
            {**rows[0], "evidence": {"command": "c", "screenshots": [{"sha256": sha, "type": "image/png", "estado": "confirmed", "added": "2026-11-18T00:00:00Z", "via": "web"}]}}, *rows[1:]]))
        id_a = save_brand(None, None, {"nombre": "Marca <A>"}, selftest_png(1, 1), "ninguno")
        save_brand_choice(wss["pb"], id_a, "ninguno")
        save_client_logo(wss["pb"], selftest_png(40, 20), "ninguno")

        def request(path, query="", method="GET", body=b""):
            status, headers, answer = respond(method, path, query, {"Host": f"127.0.0.1:{ctx.port}", "Sec-Fetch-Site": "same-origin"}, ctx, body)
            return status, answer.decode("utf-8", "replace"), dict(headers)

        page = lambda ws="pa", query="": request(f"/w/{ws}/reporte", urlencode({"tipo": "tecnico", "idioma": "es"}) + query)

        def post(ws="pa", form_page=None, **fields):  # the form's fields only: the submit button is the one named here
            found = form_with(form_page or page(ws)[1], "/reporte/borrador")
            if found is None:
                return 0, "", {}
            form = found["fields"]
            return request(f"/w/{ws}/reporte/borrador", method="POST", body=urlencode({**form, **fields}, doseq=True).encode())

        draft_file = wss["pa"] / ".gekko-web" / "borradores" / "tecnico.json"
        answers = {"get": page(), "previa": post(accion="previsualizar", resumen="uno"), "422": post(mover="nada:arriba"), "409": post(elegir="0123456789abcdef")}
        answers["guardar"] = post(accion="guardar", resumen="guardado")
        answers["get guardado"] = page()
        answers["get pb"] = page("pb")
        before = draft_file.read_bytes()
        answers["md"] = post(usar_vista="md", resumen="escrito sin guardar")
        answers["documento"] = post(form_page=answers["md"][1], usar_vista="documento")
        answers["carta"] = post(usar_papel="carta")
        unchanged = draft_file.read_bytes() == before
        answers["dos"] = post(usar_vista="md", usar_papel="a4")
        answers["dos vistas"] = post(usar_vista=["md", "documento"])
        answers["ajena"] = post(usar_vista="pdf", resumen="ajena")
        answers["guardar md"] = post("pb", form_page=page("pb", "&vista=md")[1], accion="guardar", resumen="guardado md")  # pb: the downloads of pa stay those of «get guardado»
        codes = {k: v[0] for k, v in answers.items()}
        ok("REQ-RPT-048", codes == {"get": 200, "previa": 200, "422": 422, "409": 409, "guardar": 303, "get guardado": 200, "get pb": 200, "md": 200, "documento": 200,
                                    "carta": 200, "dos": 400, "dos vistas": 400, "ajena": 422, "guardar md": 303},
           f"spec 029 T3: the fixture answers as planned {codes}")
        shown = {k: v[1] if v[0] in (200, 409, 422) else "" for k, v in answers.items()}
        right = lambda body: body.split('id="vista-previa"', 1)[1] if 'id="vista-previa"' in body else ""
        left = lambda body: body.split('<section class="report-col report-left"', 1)[1].split("</section>", 1)[0] if "report-left" in body else ""
        drawer = lambda body: (re.search(r'<div id="procedencia" popover class="cajon" role="dialog" aria-label="Integridad y procedencia">(.*?)</div>', body, re.S) or [None, ""])[1]
        pages = {k: shown[k] for k in ("get", "previa", "422", "409", "get guardado", "get pb", "md", "carta")}

        # AC12: one popover drawer inside the preview, opened by a type=button in its bar, closed by popovertargetaction=hide
        trigger = r'<button type="button" class="pv-prov" popovertarget="procedencia" title="Integridad y procedencia" aria-label="Integridad y procedencia · (Ledger|No disponible)">'
        def sheet_position(body):
            right_html = right(body)
            return min((pos for selector in ('class="paper"', '<div class="preview">', '<div class="preview" data-pausa>')
                        if (pos := right_html.find(selector)) >= 0), default=-1)
        def one_drawer(body):
            bare = strip_page_js(body)
            bar_html = right(body).split('<div class="bar">', 1)[1].split('<div id="procedencia"', 1)[0] if '<div class="bar">' in right(body) else ""
            sheet = sheet_position(body)
            return (bare.count('id="procedencia"') == 1 and drawer(body) and 'id="procedencia"' not in left(body) and 'id="procedencia"' in right(body)
                    and re.search(trigger, bar_html) is not None and bare.count('popovertarget="procedencia"') == 2
                    and '<button type="button" class="secondary" popovertarget="procedencia" popovertargetaction="hide">Cerrar</button>' in drawer(body)
                    and all(re.search(r'type="button"[^>]*popovertarget=', b) for b in re.findall(r"<button[^>]*popovertarget=[^>]*>", bare))
                    and sheet >= 0 and right(body).find('id="procedencia"') < sheet
                    and 'class="hash"' not in bare and not markup_problems(body, script=True))
        ok("REQ-RPT-021", all(one_drawer(body) for body in pages.values()),
           "spec 029 AC12: GET, Vista previa, 409, 422, Markdown and Carta bring one <div id=procedencia popover> inside #vista-previa (before the sheet, out of the editor), "
           "opened by a type=button popovertarget in the preview's bar and closed by popovertargetaction=hide; no popovertarget on another kind of button; no <details class=hash>")
        context = lambda body: (re.search(r'<p class="cajon-ctx">([^<]*)</p>', drawer(body)) or [None, None])[1]
        ok("REQ-RPT-021", context(shown["get"]) == "pa · Técnico · ES · Sin borrador guardado" and context(shown["get guardado"]) == "pa · Técnico · ES · Guardado"
           and context(shown["previa"]) == context(shown["422"]) == context(shown["409"]) == "pa · Técnico · ES · Cambios sin guardar"
           and all('<p class="notice" data-hashes-borrador>Los hashes son del borrador guardado.</p>' in drawer(shown[k]) for k in ("previa", "422", "409", "md", "carta"))  # 064b T4: la línea se dibuja siempre; acá está visible
           and all('<p class="notice" data-hashes-borrador hidden>Los hashes son del borrador guardado.</p>' in drawer(shown[k]) for k in ("get", "get guardado"))  # 064b T4: en las dos páginas GET sale oculta, con el mismo texto
           and all("La copia descargada queda fuera del workspace y la retención del engagement no la alcanza." in drawer(b) and "Estados del ledger: confirmed: 3 · hypothesis: 1" in drawer(b)
                   for b in pages.values()) and f"original <code>{sha}</code>" in drawer(shown["get guardado"]),
           "spec 029 AC12 (forma nueva de la regla «Nunca» 9, anotada por la 064b T4): the drawer says workspace · format · language · state, «Los hashes son del borrador guardado» — visible on the accepted preview pages (Vista previa, 422, 409, Markdown, Carta) and drawn hidden on GET and «GET guardado» —, the copy's retention, the captures and «Estados del ledger»")
        labels = ("Ledger", "Borrador", "Plantilla", "Markdown", "HTML")
        line = lambda body, label: re.findall(label + r' SHA-256: <code>([0-9a-f]{64})</code>', strip_page_js(body))
        saved_page = shown["get guardado"]
        links = {ext: html.unescape(href) for href, ext in re.findall(r'<a data-descarga class="button[^"]*" href="([^"]+reporte\.(md|html|imprimir)\?[^"]+)"', saved_page)}
        got = {"md": "", "html": "", "imprimir": ""} | {ext: hashlib.sha256(respond("GET", href.split("?")[0], href.split("?")[1], {"Host": f"127.0.0.1:{ctx.port}"}, ctx, b"")[2]).hexdigest() for ext, href in links.items()}
        ok("REQ-RPT-021", all(len(line(saved_page, label)) == 1 and line(saved_page, label)[0] in drawer(saved_page) for label in labels)
           and line(saved_page, "Markdown") == [got["md"]] and line(saved_page, "HTML") == [got["html"]] == [got["imprimir"]]
           and line(saved_page, "Ledger") == [read_ledger(root, "pa").digest] and line(saved_page, "Borrador") == [read_draft(wss["pa"], "tecnico")[1]]
           and all(len(line(shown["get pb"], label)) == 1 for label in ("Ledger", "Plantilla", "Markdown", "HTML", "Marca", "Logo del cliente"))
           and "Borrador SHA-256: <code>ninguno</code>" in drawer(shown["get pb"]) and "Marca: <code>Marca &lt;A&gt;</code>" in drawer(shown["get pb"])
           and "Marca <A>" not in shown["get pb"] and [line(shown["previa"], label) for label in ("Ledger", "Markdown")] == [line(shown["get"], label) for label in ("Ledger", "Markdown")],
           "spec 029 AC12: each line «Label SHA-256: <code>64 hex</code>» (Ledger, Borrador, Plantilla, Markdown, HTML; Marca and Logo del cliente when there) is once in the page, in the drawer, "
           "and Markdown/HTML are the sha256 of the downloads; a preview shows the saved hashes; the brand's name is escaped")
        others = [request(p)[1] for p in ("/", "/w/pa/", "/w/pa/f/1", "/w/pa/galeria")] + [respond("GET", h.split("?")[0], h.split("?")[1], {"Host": f"127.0.0.1:{ctx.port}"}, ctx, b"")[2].decode()
                                                                                       for h in links.values()]
        ok("REQ-RPT-021", len(others) == 7 and not any("popover" in strip_page_js(o) for o in others),
           "spec 029 AC12: popover and popovertarget are on the report page only: not on the index, the list, the detail, «Adjuntos» or the three downloads")

        # AC14: no paper-head; .paper named «Vista previa · A4|Carta»; each control of the bar once; nothing of the module's inside the sheet but the .tam radios
        sheet = lambda body: right(strip_page_js(body)).split('<div class="preview sheet', 1)[1] if '<div class="preview sheet' in body else ""
        no_tam = lambda html_text: re.sub(r'<div class="tam" role="group".*?</div>', "", html_text, flags=re.S)
        def each_once(body, paper):
            bare = strip_page_js(body)
            return ("paper-head" not in bare and "paper-in" not in bare and bare.count(f'<div class="paper" role="region" aria-label="Vista previa · {paper}">') == 1
                    and bare.count('name="usar_vista"') == 2 and bare.count('name="usar_papel"') == 2 and bare.count(" data-zoom=") == 3 and bare.count(" data-completa ") == 1
                    and bare.count('class="pv-prov"') == 1 and bare.count('href="#vista-previa"') == 1 and bare.count('href="#fuera"') == 1 and bare.count("hallazgos incluidos de") == 1
                    and not re.search(r"[0-9a-f]{64}|data-zoom|<form|<button", no_tam(sheet(body))) and f'class="preview sheet doc p-{paper.lower()}" data-pausa>' in bare)
        ok("REQ-RPT-021", all(each_once(shown[k], "A4") for k in ("get", "previa", "422", "409", "get guardado")) and each_once(shown["carta"], "Carta")
           and '<div class="tam" role="group"' in sheet(shown["get guardado"]),
           "spec 029 AC14: no paper-head; .paper is a region named «Vista previa · A4|Carta»; Documento/Markdown, A4/Carta, the zoom, full screen, the provenance, both tabs "
           "and «N hallazgos incluidos de M» are each once; inside the sheet no 64-hex hash, data-zoom, <form or <button but the .tam radios; the sheet has its paper's class")

        # AC17 (spec 029 T6): each icon-only button or summary of the global bar and of the preview's bar has an aria-label and the same title, from a fixed list
        icon_names = {"Más acciones", "Ajustes", "Alejar", "Acercar", "Pantalla completa", "Más opciones de la vista previa"}
        def icon_only(body):
            bare = strip_page_js(body)
            zone = (re.search(r'<header class="top">.*?</header>', bare, re.S) or [""])[0] + right(bare).split('<div id="procedencia"', 1)[0]
            named = lambda attrs, key: (re.search(f' {key}="([^"]*)"', attrs) or [None, None])[1]
            return [(named(attrs, "aria-label"), named(attrs, "title")) for _, attrs, inner in re.findall(r"<(button|summary)([^>]*)>(.*?)</\1>", zone, re.S)
                    if not re.search(r"\w", re.sub(r'<svg.*?</svg>|<span aria-hidden="true">.*?</span>|<[^>]+>', "", inner, flags=re.S))]
        found = {k: icon_only(shown[k]) for k in ("get guardado", "previa", "md")}
        ok("REQ-RPT-021", all(pairs and all(a == t and a in icon_names for a, t in pairs) for pairs in found.values()) and {a for a, _ in found["get guardado"]} == icon_names,
           f"spec 029 AC17: every icon-only control of the two bars has aria-label = title from a fixed list (−, +, full screen, both «⋮», the gear): {found['get guardado']}")

        # AC15: Documento/Markdown are usar_vista submits (a preview: nothing written); two keys 400, a foreign value 422; the 303 of a save keeps the view
        view_buttons = lambda body, now: all(re.search(f'<button type="submit" form="borrador" name="usar_vista" value="{v}" formaction="/w/pa/reporte/borrador#vista-previa" '
                                                       f'aria-pressed="{"true" if v == now else "false"}">{label}</button>', body) for v, label in (("documento", "Documento"), ("md", "Markdown")))
        md_page = shown["md"]
        ok("REQ-RPT-048", unchanged and view_buttons(shown["get"], "documento") and view_buttons(md_page, "md") and view_buttons(shown["documento"], "documento")
           and '<div class="preview" data-pausa><pre>' in md_page and "escrito sin guardar" in md_page.split('<div class="preview" data-pausa><pre>', 1)[1] and "data-sin-guardar" in md_page
           and form_with(md_page, "/reporte/borrador")["fields"]["vista"] == "md" and "escrito sin guardar" in shown["documento"].split('<div class="preview sheet', 1)[1]
           and "?vista=" not in strip_page_js(shown["get"]).split('id="vista-previa"', 1)[1].split('<div id="procedencia"', 1)[0]
           and "La vista no es válida" in shown["ajena"] and "No se guardó nada" in shown["ajena"] and "ajena" in shown["ajena"]
           and answers["guardar md"][2].get("Location") == "/w/pb/reporte?tipo=tecnico&idioma=es&vista=md",
           "spec 029 AC15: Documento/Markdown are usar_vista submits with aria-pressed: usar_vista=md with a changed textarea answers 200 in Markdown with that text and data-sin-guardar, "
           "writing nothing, and back to Documento keeps it; two keys 400, a foreign value 422 keeping what was typed; the 303 of «Guardar» keeps vista")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_library

    # AC12–AC14: the CSS of the drawer, the sheet, its zoom steps and the bar
    layout = CSS.rsplit("@media(min-width:1100px){", 1)[1].split("@media print", 1)[0]
    prov_rules = re.findall(r"([^{}]*#procedencia[^{}]*)\{([^}]*)\}", CSS)
    ok("REQ-RPT-054", prov_rules and all(":popover-open" in sel for sel, body in prov_rules if "display" in body) and "#procedencia code{user-select:all" in CSS
       and ".hash" not in CSS and "paper-head" not in CSS and "paper-in" not in CSS and "@container vp (max-width:779px)" not in CSS
       and CSS.count("@container vp") == 1 and "@container vp (max-width:659px){.report-right>.bar>.bar-n,.pv-prov .chip{display:none}}" in CSS  # spec 029 T6: + the chip (its aria-label keeps it)
       and ".sheet{box-sizing:border-box;width:210mm;margin-inline:auto;zoom:var(--a,1)}.sheet.p-carta{width:8.5in}" in CSS and "100cqw" not in CSS.split(".sheet{box-sizing", 1)[1].split("}", 1)[0]
       and ".paper{overflow:auto;container:pv/inline-size}" in CSS and ".report-right>.paper{padding:0 0 16px;border:0;border-radius:0;background:none;container-type:size}" in layout
       and '.paper[data-modo=pagina] .sheet{zoom:var(--p,1)}' in CSS and all(f'.paper[data-escala="{n}"] .sheet{{zoom:{n / 100:g}}}' in CSS for n in (50, 75, 90, 100, 110, 125, 150))
       and "@media print{.paper{display:block!important;overflow:visible}.sheet{zoom:1!important;width:auto!important}.tam{display:none}}" in CSS
       and "background:var(--canvas)" in layout.split(".report-right{box-sizing", 1)[1].split("}", 1)[0]
       and all(THEMES[t]["canvas"] not in ("#FFFFFF", THEMES[t]["bg"], THEMES[t]["surface"]) for t in THEMES)
       and ".report-right>.bar{margin:0 0 14px;padding:0;height:44px;" in layout,
       "spec 029 AC12–AC14: #procedencia gets a display only under :popover-open and its hashes select at one click; .hash, paper-head, paper-in and the two-row @container vp are gone (one vp rule hides the count under 660 px); "
       "the sheet is 210 mm (8.5 in for Carta) centred by margins, .paper is the container (size from 1100 px), «ajustar» by default, data-modo=pagina and data-escala 50–150; "
       "print at zoom 1 and width auto with no .tam; the preview zone is --canvas (not white, not the app or card colour); a 44 px bar; within the cap")
    # spec 029 T6 (adversarial review): a long state gives way before the title; the held notice sits under the preview's bar; the reopen button
    # leaves in full screen; the focus ring of the crumbs and the tab is drawn inside; with #fuera open its «⋮» stays and says where you are
    ok("REQ-RPT-054", ".top-t{flex:1;min-width:160px;display:grid}" in CSS and ".estado{display:flex;align-items:center;gap:6px;margin:0;color:var(--muted);font-size:12px;white-space:nowrap;min-width:0}" in CSS
       and ".estado span{overflow:hidden;text-overflow:ellipsis}.estado .ico{flex:none}.top-end:has(>.estado){min-width:0}" in CSS and "max-width:480px}" in CSS.split(".retenida{", 1)[1].split("}", 1)[0] + "}"
       and ".retenida{top:calc(100% + 50px)}" in layout and ".report-right:fullscreen .ed-abrir{display:none}" in CSS and "gap:7px;flex:none;white-space:nowrap}" in CSS
       and ".top-t .crumbs a:focus-visible,.report-right>.bar>.tabs>a:focus-visible{outline-offset:-2px}" in CSS
       and ".report-right:has(#fuera:target) :is(.tabs,.pv-mas) a[href$=fuera],.report-right:has(#fuera:target) .pv-mas>summary{color:var(--focus);font-weight:700;border-color:var(--accent)}" in CSS,
       "spec 029 T6: the state shrinks with an ellipsis and the title keeps 160 px; the held notice opens under the preview's bar (not over its controls); «Editor» hides in full screen; "
       "the crumbs' and the tab's focus ring is drawn inside (no clipping); with #fuera open the preview's «⋮» stays and it and its «Fuera» link are highlighted")
    fits = [(c, *zoom_fit(ZOOM_STEPS, c, h)) for c in range(300, 2001, 3) for h in (380, 600, 900, 1300)]
    ok("REQ-RPT-054", all(a <= 1 and p <= a and (a == 1 or 816 * a <= c - 1) and (a < 1 or c >= 818) for c, a, p in fits)
       and all(794 * a >= 0.85 * c for c, a, _ in fits if 370 <= c < 818) and all(1123 * zoom_fit(ZOOM_STEPS, c, h)[1] <= h - 1 for c in (500, 800, 1200) for h in range(440, 1300, 7))
       and all(f"@container pv (max-width:{limit}px)" in CSS for axis, limit, _ in ZOOM_STEPS if axis == "w"),
       "spec 029 AC13: the @container steps fit the sheet to the width (never over 100 %, never wider than the panel, at least 85 % of it from 370 px) and the page mode to the width and the height")
