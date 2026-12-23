"""Keyboard shortcuts and touch actions in the report and template editors."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import subprocess
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from findings import TEMPLATES_DIR
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.chrome import CSS_MAX_BYTES, PAGE_JS
from findings_web_pkg.core import Ctx, ticket
from findings_web_pkg.report_views import DOWNLOAD_CSS_BY_ACCENT

from .browser import JARGON_064, NODE_DOM_STUB
from .markup import form_with, forms_of
from .support import make_workspace, request


def selftest_spec064a(ok, tmp: Path) -> None:
    """Spec 064a (WS part): Ctrl+S and the <select> in dirty(), run under node (REQ-RPT-071)."""
    # AC2: Ctrl+S. One node process; every row re-evaluates PAGE_JS inside its own function over a fresh L and a fake document.querySelector.
    rows = [
        ("1 ctrl+s activo", {"key": "s", "ctrlKey": True}, "act", (True, True)),
        ("2 meta+s activo", {"key": "s", "metaKey": True}, "act", (True, True)),
        ("3 ctrl+s disabled", {"key": "s", "ctrlKey": True}, "dis", (True, False)),
        ("4 meta+s disabled", {"key": "s", "metaKey": True}, "dis", (True, False)),
        ("5 ctrl+S bloq mayus", {"key": "S", "ctrlKey": True}, "act", (True, True)),
        ("6 ctrl+shift+S", {"key": "S", "ctrlKey": True, "shiftKey": True}, "act", (False, False)),
        ("7 ctrl+alt+s", {"key": "s", "ctrlKey": True, "altKey": True}, "act", (False, False)),
        ("8 ctrl+d", {"key": "d", "ctrlKey": True}, "act", (False, False)),
        ("9 s sin modificador", {"key": "s"}, "act", (False, False)),
        ("10 ctrl+ы", {"key": "ы", "ctrlKey": True}, "act", (False, False)),
        ("11 sin boton", {"key": "s", "ctrlKey": True}, "none", (False, False)),
    ]
    harness = (NODE_DOM_STUB + "const rows=" + json.dumps([[r[0], r[1], r[2]] for r in rows]) + ";const out=[];"
               "const runRow=(name,ev,kind)=>{for(const k of Object.keys(L))delete L[k];const calls=[];"
               "const btn=kind==='none'?null:{disabled:kind==='dis',form:{requestSubmit(b){calls.push(b)}}};"
               "document.querySelector=s=>s==='button[aria-keyshortcuts]'?btn:null;"
               "(function(){" + PAGE_JS + "})();let prevented=0;"
               "const event=Object.assign({ctrlKey:false,metaKey:false,shiftKey:false,altKey:false},ev,{preventDefault(){prevented++}});"
               "(L.keydown||[]).forEach(g=>g(event));return [name,prevented>0,calls.length===1&&calls[0]===btn];};"
               "for(const r of rows){try{out.push(runRow(...r))}catch(e){out.push([r[0],'error '+e.message,false])}}console.log(JSON.stringify(out))")
    ran = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=60)
    bad = []
    try:
        got = json.loads(ran.stdout)
        bad = [f"{g[0]} -> ({g[1]}, {g[2]})" for g, r in zip(got, rows) if (g[1], g[2]) != r[3]] if len(got) == len(rows) else ["wrong row count"]
    except ValueError:
        bad = ["node failed: " + (ran.stderr or ran.stdout)[-300:]]
    ok("REQ-RPT-071", ran.returncode == 0 and not bad,
       "Ctrl+S / Cmd+S asks the save button to submit (requestSubmit with that button) unless Shift or Alt is held, the key is not s/S, the button is disabled (preventDefault only) or the page has no button; failing rows: " + "; ".join(bad))
    # AC3: <select> in dirty(). The beforeunload handler warns when a form[data-guard] has a changed select.
    opt = lambda sel, dsel, dis=False: {"selected": sel, "defaultSelected": dsel, "disabled": dis}
    cases = [
        ("1 select-one cambiado", "select-one", [opt(False, True), opt(True, False)], True, True),
        ("2 select-one vuelto", "select-one", [opt(True, True), opt(False, False)], True, False),
        ("3 sin defaultSelected, primera", "select-one", [opt(True, False), opt(False, False)], True, False),
        ("4a primera desactivada, segunda", "select-one", [opt(False, False, True), opt(True, False), opt(False, False)], True, False),
        ("4b primera desactivada, tercera", "select-one", [opt(False, False, True), opt(False, False), opt(True, False)], True, True),
        ("5 dos defaultSelected, ultima", "select-one", [opt(False, True), opt(True, True)], True, False),
        ("6 select-multiple", "select-multiple", [opt(True, False), opt(False, False)], True, True),
        ("7 select de la barra", "select-one", [opt(False, True), opt(True, False)], False, False),
        ("8 sin opciones", "select-one", [], True, False),
        ("9 todas desactivadas", "select-one", [opt(True, False, True), opt(False, False, True)], True, False),
    ]
    harness = (NODE_DOM_STUB + "const cases=" + json.dumps([[c[0], c[1], c[2], c[3]] for c in cases]) + ";const out=[];"
               "const runCase=(name,type,options,inForm)=>{for(const k of Object.keys(L))delete L[k];const unloads=[];"
               "global.addEventListener=(t,f)=>{if(t==='beforeunload')unloads.push(f)};"
               "const sel={type,options};const form={hasAttribute:()=>false,elements:inForm?[sel]:[]};"
               "document.querySelector=()=>null;document.querySelectorAll=s=>s==='form[data-guard]'?[form]:[];"
               "(function(){" + PAGE_JS + "})();let warned=false;"
               "unloads.forEach(f=>f({preventDefault(){warned=true},returnValue:undefined}));return [name,warned];};"
               "for(const c of cases){try{out.push(runCase(...c))}catch(e){out.push([c[0],'error '+e.message])}}console.log(JSON.stringify(out))")
    ran = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=60)
    try:
        got = json.loads(ran.stdout)
        bad = [f"{g[0]} -> {g[1]}" for g, c in zip(got, cases) if g[1] != c[4]] if len(got) == len(cases) else ["wrong case count"]
    except ValueError:
        bad = ["node failed: " + (ran.stderr or ran.stdout)[-300:]]
    ok("REQ-RPT-071", ran.returncode == 0 and not bad,
       "dirty() compares a select to the option it loaded (last defaultSelected, else the first enabled one; none is no change) and select-multiple option by option; a select outside form.elements never counts; failing cases: " + "; ".join(bad))
    # T3: the shortcut hook sits on exactly one tag per page: the "guardar" button of the report bar / of the /plantillas editor bar. Counted by tags, never by substrings.
    ATAJO_TEST = ' aria-keyshortcuts="Control+s Meta+s" title="Guardar (Ctrl+S)"'
    ok("REQ-RPT-071", getattr(_chrome, "ATAJO_GUARDAR", None) == ATAJO_TEST,
       "ATAJO_GUARDAR (chrome.py) is the exact text of the two attributes: aria-keyshortcuts in lowercase, and the title")
    outer_xdg64 = os.environ["XDG_CONFIG_HOME"]
    xdg64 = tmp / "xdg-064a"
    (xdg64 / "gekko" / "plantillas").mkdir(parents=True)
    os.environ["XDG_CONFIG_HOME"] = str(xdg64)
    try:
        base64_tpl = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
        (xdg64 / "gekko" / "plantillas" / "local64a.json").write_text(json.dumps({**base64_tpl, "etiqueta": "Local 064A"}, ensure_ascii=False), encoding="utf-8")
        root64 = tmp / "raiz-064a"
        make_workspace(root64, "ws64a", [{"id": "F-1", "title": "T-064A", "severity": "high", "status": "confirmed", "corroboration": "señal", "target": "lab"}])
        ctx64 = Ctx(root64, 4997, True)

        def req64(path, query="", method="GET", body=b""):
            return request(ctx64, path, query, method, body, {"Sec-Fetch-Site": "same-origin"})

        def shortcut_tags(page):
            return [(tag, attrs) for tag, attrs in forms_of(page).tags if "aria-keyshortcuts" in attrs]

        def only_save(page, form_id):
            found = shortcut_tags(page)
            return (len(found) == 1 and found[0][0] == "button" and found[0][1].get("form") == form_id and found[0][1].get("name") == "accion"
                    and found[0][1].get("value") == "guardar" and found[0][1].get("aria-keyshortcuts") == "Control+s Meta+s" and found[0][1].get("title") == "Guardar (Ctrl+S)")

        st_r, _, page_r = req64("/w/ws64a/reporte", "tipo=tecnico&idioma=es")
        form_r = form_with(page_r, "/reporte/borrador")["fields"]
        post_r = lambda fields: req64("/w/ws64a/reporte/borrador", method="POST", body=urlencode({**form_r, **fields}, doseq=True).encode())
        st_p, _, page_p = post_r({"accion": "previsualizar", "resumen": "cambiado"})
        st_422, _, page_422 = post_r({"accion": "guardar", "resumen": "x" * 5000})
        st_ok, _, _ = post_r({"accion": "guardar", "resumen": "guardado"})
        st_409, _, page_409 = post_r({"accion": "guardar", "resumen": "otra pestaña"})
        ok("REQ-RPT-071", (st_r, st_p, st_422, st_ok, st_409) == (200, 200, 422, 303, 409) and all(only_save(p, "borrador") for p in (page_r, page_p, page_422, page_409)),
           "report: in GET, Vista previa, 422 and 409, exactly one tag carries aria-keyshortcuts: the button accion=guardar of form=borrador, with the exact value and title")
        title_page = (shortcut_tags(page_r) or [("", {})])[0][1].get("title", "")
        ok("REQ-RPT-071", title_page == "Guardar (Ctrl+S)" and not any(re.search(rf"(?<![a-z0-9]){re.escape(w.casefold())}", title_page.casefold()) for w in JARGON_064),
           "the title of the shortcut button, read from the page, is exactly «Guardar (Ctrl+S)» and holds none of the words of JARGON_064 (the comparison of JARGON11: no case, at the start of a word)")
        prose = ('aria-keyshortcuts="Control+s Meta+s" title="Guardar (Ctrl+S)"', '<button aria-keyshortcuts="Control+s Meta+s">')
        results_prose = []
        for texto in prose:
            form_r = form_with(req64("/w/ws64a/reporte", "tipo=tecnico&idioma=es")[2], "/reporte/borrador")["fields"]
            status_s, _, _ = post_r({"accion": "guardar", "resumen": texto})
            results_prose.append((status_s, only_save(req64("/w/ws64a/reporte", "tipo=tecnico&idioma=es")[2], "borrador")))
        ok("REQ-RPT-071", results_prose == [(303, True), (303, True)],
           "report: a saved draft whose text is the attribute text, or a whole button tag, still gives exactly one tag with the hook (the prose is escaped)")

        st_e, _, page_e = req64("/plantillas/editar/local64a")
        form_e = form_with(page_e, "/editar/local64a")["fields"]
        post_e = lambda fields: req64("/plantillas/editar/local64a", method="POST", body=urlencode({**form_e, **fields}, doseq=True).encode())
        st_ep, _, page_ep = post_e({"accion": "previsualizar"})
        st_e422, _, page_e422 = post_e({"accion": "guardar", "etiqueta": "@mala"})
        st_e409, _, page_e409 = post_e({"accion": "guardar", "visto": "0" * 64, "ficha": ticket(ctx64, "plantilla", "local64a", "0" * 64)})
        ok("REQ-RPT-071", (st_e, st_ep, st_e422, st_e409) == (200, 200, 422, 409) and all(only_save(p, "plantilla") for p in (page_e, page_ep, page_e422, page_e409)),
           "/plantillas editor: in GET, Vista previa, 409 and 422, exactly one tag carries aria-keyshortcuts: the button accion=guardar of form=plantilla")
        ok("REQ-RPT-071", shortcut_tags(req64("/plantillas")[2]) == [],
           "the list of /plantillas carries no hook")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_xdg64

    # T4: /plantillas, rows that can be dragged: the `fila` order, the `soltar` button and the strict readers (REQ-RPT-104, amendments to 019 and 056). Indices are 1-based, as in the 063b markup.
    xdg4 = tmp / "xdg-064a-t4"
    (xdg4 / "gekko" / "plantillas").mkdir(parents=True)
    os.environ["XDG_CONFIG_HOME"] = str(xdg4)
    try:
        lib4 = xdg4 / "gekko" / "plantillas"
        sec4 = lambda titulo, **kw: {"titulo": {"es": titulo, "en": titulo + " EN"}, **kw}
        hall4 = {"tabla": ["id", "title", "severity", "target"]}
        put4 = lambda nombre, secciones: (lib4 / f"{nombre}.json").write_text(json.dumps({**base64_tpl, "etiqueta": "T4 " + nombre, "secciones": secciones}, ensure_ascii=False), encoding="utf-8")
        put4("tres064", [sec4("Uno064", prosa="resumen"), sec4("Dos064", hallazgos=hall4), sec4("Tres064", prosa="alcance")])
        put4("doce064", [sec4(f"S{k:02d}x064", prosa="resumen" if k != 5 else "alcance") if k != 7 else sec4("S07x064", hallazgos=hall4) for k in range(1, 13)])
        put4("igual064", [sec4("Igual064", prosa="resumen"), sec4("Igual064", prosa="resumen"), sec4("Hall064", hallazgos=hall4)])
        ctx4 = Ctx(tmp / "raiz-064a-t4", 4996, True)
        (tmp / "raiz-064a-t4").mkdir(exist_ok=True)

        def req4(path, method="GET", body=b"", extra=None):
            return request(ctx4, path, "", method, body, {"Sec-Fetch-Site": "same-origin", **(extra or {})})

        def editor4(nombre):
            page = req4(f"/plantillas/editar/{nombre}")[2]
            return page, form_with(page, f"/editar/{nombre}")["fields"]

        def post4(nombre, fields, buttons, extra=None, raw_fila=None):
            data = {**fields, **buttons}
            if raw_fila is not None:
                data["fila"] = raw_fila
            return req4(f"/plantillas/editar/{nombre}", "POST", urlencode(data, doseq=True).encode(), extra)

        def stamp4(nombre):
            path = lib4 / f"{nombre}.json"
            return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns

        def titles4(page, nombre):
            fields = form_with(page, f"/editar/{nombre}")["fields"]
            return [fields[f"titulo-es-{k}"] for k in range(1, int(fields["filas"]) + 1)]

        def row_parts4(page):
            return re.split(r'<li class="fila"', page)[1:]

        def movida4(page):
            """The positions (0-based) of the rows whose <details> carry id=fila-movida, and whether each one is open."""
            return [(k, "<details open id=\"fila-movida\"" in part) for k, part in enumerate(row_parts4(page)) if 'id="fila-movida"' in part]

        # hooks: every row of the editor, nothing else in /plantillas
        page_h, _ = editor4("tres064")
        tags_h = forms_of(page_h).tags
        lis_h = [a for t, a in tags_h if t == "li" and a.get("class") == "fila"]
        hid_h = [a for t, a in tags_h if t == "input" and a.get("name") == "fila"]
        sol_h = [a for t, a in tags_h if t == "button" and a.get("name") == "soltar"]
        ok("REQ-RPT-104", len(lis_h) == 3 and all("data-fila" in a and a.get("id") == f"fila-{k}" for k, a in enumerate(lis_h, 1))
           and [a.get("value") for a in hid_h] == ["1", "2", "3"] and all(a.get("type") == "hidden" for a in hid_h)
           and [a.get("value") for a in sol_h] == ["1", "2", "3"] and all(a.get("formaction") == "/plantillas/editar/tres064#fila-movida" and "hidden" in a and "data-soltar" in a and a.get("tabindex") == "-1" and "form" not in a for a in sol_h),
           "the editor draws, per row, data-fila, one hidden `fila` with its index and one hidden `soltar` button aimed at #fila-movida (indices from 1)")
        crear422 = req4("/plantillas/crear", "POST", urlencode({"base": "tecnico", "nombre": "Mal_Name", "ficha": ticket(ctx4, "plantilla-crear", "ninguno")}).encode())[2]
        body_imp4 = (b"--x64\r\nContent-Disposition: form-data; name=\"ficha\"\r\n\r\n" + ticket(ctx4, "plantilla-importar", "ninguno").encode()
                     + b"\r\n--x64\r\nContent-Disposition: form-data; name=\"nombre\"\r\n\r\nsub64\r\n"
                     + b"--x64\r\nContent-Disposition: form-data; name=\"archivo\"; filename=\"a.json\"\r\nContent-Type: application/json\r\n\r\n{}\r\n--x64--\r\n")
        importar422 = req4("/plantillas/importar", "POST", body_imp4, {"Content-Type": "multipart/form-data; boundary=x64"})[2]
        carries = lambda page: [t for t, a in forms_of(page).tags if "data-fila" in a or a.get("name") in ("fila", "soltar") or "data-soltar" in a]
        ok("REQ-RPT-104", all(carries(p) == [] for p in (req4("/plantillas")[2], crear422, importar422)) and carries(page_h) != [],
           "the list, the 422 of crear and the 422 of importar carry no fila, no soltar and no data-fila (counted by tags)")

        # soltar with a permuted `fila`: nothing is written, the new order is drawn
        titulos = ["Uno064", "Dos064", "Tres064"]
        antes4 = stamp4("tres064")
        status_s, _, page_s = post4("tres064", {k: v for k, v in editor4("tres064")[1].items() if k != "fila"}, {"soltar": "1"}, raw_fila=["3", "1", "2"])
        fields_s = form_with(page_s, "/editar/tres064")["fields"] if status_s == 200 else {}
        movs_s = [(a.get("value"), "disabled" in a) for t, a in forms_of(page_s).tags if t == "button" and a.get("name") == "mover"]
        form_tag_s = next((a for t, a in forms_of(page_s).tags if t == "form" and a.get("id") == "plantilla"), {})
        ok("REQ-RPT-104", status_s == 200 and titles4(page_s, "tres064") == ["Tres064", "Uno064", "Dos064"] and stamp4("tres064") == antes4 and "data-sin-guardar" in form_tag_s
           and fields_s.get("fila") == ["1", "2", "3"] and [r for r in re.findall(r'<li class="fila" id="fila-(\d+)"', page_s)] == ["1", "2", "3"]
           and movs_s == [("1:arriba", True), ("1:abajo", False), ("2:arriba", False), ("2:abajo", False), ("3:arriba", False), ("3:abajo", True)]
           and movida4(page_s) == [(1, True)] and page_s.count('id="fila-movida"') == 1 and '<details class="bloque" id="secciones" open>' in page_s,
           "soltar=1 with fila 3,1,2: 200, the order of the titles is 3,1,2, `data-sin-guardar`, ↑ disabled in the first row and ↓ in the last, indices renumbered, Secciones open, one id=fila-movida in the open <details> of the dropped row (second), and the file is untouched")
        status_v, _, page_v = post4("tres064", {k: v for k, v in editor4("tres064")[1].items() if k != "fila"}, {"accion": "previsualizar"})
        ok("REQ-RPT-104", status_v == 200 and titles4(page_v, "tres064") == titulos and 'id="fila-movida"' not in page_v,
           "a tab opened before the change (no `fila` at all) keeps the order of the indices, and id=fila-movida appears in no other response")

        # 64A-1: a permutation with each one of the other buttons (1-based; the numbers name the original rows)
        base_f = {k: v for k, v in editor4("tres064")[1].items() if k != "fila"}
        perm = ["3", "1", "2"]
        st_g, _, _ = post4("tres064", base_f, {"accion": "guardar"}, raw_fila=perm)
        saved_g = [s["titulo"]["es"] for s in json.loads((lib4 / "tres064.json").read_text(encoding="utf-8"))["secciones"]]
        (lib4 / "tres064.json").unlink()
        put4("tres064", [sec4("Uno064", prosa="resumen"), sec4("Dos064", hallazgos=hall4), sec4("Tres064", prosa="alcance")])
        antes4 = stamp4("tres064")
        st_p, _, page_p = post4("tres064", base_f, {"accion": "previsualizar"}, raw_fila=perm)
        pos_p = [page_p.rfind(t) for t in ("Tres064", "Uno064", "Dos064")]
        st_a, _, page_a = post4("tres064", {**base_f, "tipo-1": "plazo"}, {"aplicar": "1"}, raw_fila=perm)
        fa = form_with(page_a, "/editar/tres064")["fields"] if st_a == 200 else {}
        st_n, _, page_n = post4("tres064", base_f, {"agregar": "1"}, raw_fila=perm)
        tn = titles4(page_n, "tres064") if st_n == 200 else []
        st_q, _, page_q = post4("tres064", base_f, {"quitar": "1"}, raw_fila=perm)
        st_m, _, page_m = post4("tres064", base_f, {"mover": "1:abajo"}, raw_fila=perm)
        ok("REQ-RPT-104", st_g == 303 and saved_g == ["Tres064", "Uno064", "Dos064"],
           "fila 3,1,2 with accion=guardar: 303 and the saved file has the sections in the order shown")
        ok("REQ-RPT-104", st_p == 200 and pos_p == sorted(pos_p) and stamp4("tres064") == antes4 and titles4(page_p, "tres064") == ["Tres064", "Uno064", "Dos064"],
           "fila 3,1,2 with accion=previsualizar: 200, the editor and the preview draw the sections in the order shown, nothing written")
        ok("REQ-RPT-104", st_a == 200 and titles4(page_a, "tres064") == ["Tres064", "Uno064", "Dos064"]
           and [fa.get(f"tipo-{k}") for k in (1, 2, 3)] == ["texto", "plazo", "hallazgos"],
           "fila 3,1,2 with aplicar=1: the type goes to the row sent as 1 (second in the order shown); the other two keep theirs")
        ok("REQ-RPT-104", st_n == 200 and tn[:3] == ["Tres064", "Uno064", "Dos064"] and len(tn) == 4 and tn[3] not in titulos,
           "fila 3,1,2 with agregar=1: the new row goes last in the order shown")
        ok("REQ-RPT-104", st_q == 200 and titles4(page_q, "tres064") == ["Tres064", "Dos064"] and st_m == 200 and titles4(page_m, "tres064") == ["Tres064", "Dos064", "Uno064"],
           "fila 3,1,2: quitar=1 drops the row sent as 1 (left 3,2) and mover=1:abajo moves it down (3,2,1)")

        # extremes with twelve rows, rows with the same content, and the 409 / 422 redraws
        base12 = {k: v for k, v in editor4("doce064")[1].items() if k != "fila"}
        rev = [str(k) for k in range(12, 0, -1)]
        st_1, _, page_1 = post4("doce064", base12, {"soltar": "1"}, raw_fila=rev)
        st_12, _, page_12 = post4("doce064", base12, {"soltar": "12"}, raw_fila=rev)
        t12 = titles4(page_12, "doce064") if st_12 == 200 else []
        ok("REQ-RPT-104", st_1 == 200 and movida4(page_1) == [(11, True)] and st_12 == 200 and movida4(page_12) == [(0, True)]
           and t12[0] == "S12x064" and t12[-1] == "S01x064" and form_with(page_12, "/editar/doce064")["fields"]["fila"] == [str(k) for k in range(1, 13)],
           "twelve rows, fila 12..1: soltar=1 opens the last row and soltar=12 the first; the redraw renumbers 1..12")
        base_i = {k: v for k, v in editor4("igual064")[1].items() if k != "fila"}
        st_i, _, page_i = post4("igual064", {**base_i, "tipo-2": "plazo"}, {"aplicar": "2"})
        fi = form_with(page_i, "/editar/igual064")["fields"] if st_i == 200 else {}
        parts_i = row_parts4(page_i) if st_i == 200 else ["", "", ""]
        ok("REQ-RPT-104", st_i == 200 and [fi.get(f"tipo-{k}") for k in (1, 2, 3)] == ["texto", "plazo", "hallazgos"]
           and "<details open" not in parts_i[0] and "<details open" in parts_i[1],
           "two rows with the same content: aplicar=2 changes and opens the second one, by position, never the first")
        antes4 = stamp4("tres064")
        stale = {**base_f, "visto": "0" * 64, "ficha": ticket(ctx4, "plantilla", "tres064", "0" * 64)}
        st_409, _, page_409 = post4("tres064", stale, {"soltar": "1"}, raw_fila=perm)
        st_422, _, page_422 = post4("tres064", {**base_f, "etiqueta": "@mala"}, {"soltar": "1"}, raw_fila=perm)
        ok("REQ-RPT-104", st_409 == 409 and st_422 == 422 and stamp4("tres064") == antes4
           and all(titles4(p, "tres064") == ["Tres064", "Uno064", "Dos064"] and p.count('id="fila-movida"') == 1 and movida4(p) == [(1, True)] for p in (page_409, page_422)),
           "soltar with a stale seal (409) or invalid values (422): the editor comes back in the new order with the one id=fila-movida open at its new place; nothing is written")

        # shape: 400 and nothing written
        bad_fila = [["3", "3", "2"], ["4", "1", "2"], ["0", "1", "2"], ["3", "1"], ["3", "1", "2", "1"], ["3", "1", "00"], ["3", "1", "01"], ["3", "1", "+1"],
                    ["3", "1", " 2"], ["3", "1", "2 "], ["3", "1", "٢"], ["3", "1", ""]]
        bad_soltar = ["0", "4", "00", "01", "+1", " 1", "1 ", "١", ""]
        antes4 = stamp4("tres064")
        failed = [("fila", v) for v in bad_fila if post4("tres064", base_f, {"accion": "guardar"}, raw_fila=v)[0] != 400]
        failed += [("soltar", v) for v in bad_soltar if post4("tres064", base_f, {"soltar": v}, raw_fila=perm)[0] != 400]
        failed += [("soltar doble", "1,1")] if post4("tres064", base_f, {"soltar": ["1", "1"]}, raw_fila=perm)[0] != 400 else []
        failed += [("soltar+accion", "")] if post4("tres064", base_f, {"soltar": "1", "accion": "guardar"}, raw_fila=perm)[0] != 400 else []
        failed += [("soltar+mover", "")] if post4("tres064", base_f, {"soltar": "1", "mover": "1:abajo"}, raw_fila=perm)[0] != 400 else []
        ok("REQ-RPT-104", not failed and stamp4("tres064") == antes4,
           f"fila (repeated, out of range, short, long, not strict ASCII) and soltar (out of range, not strict, repeated, next to another button): 400 and nothing written; failed: {failed[:4]}")

        # REQ-RPT-019: soltar is one more button of the editor, with the same defenses
        e4 = editor4("tres064")[1]
        sha4 = e4["visto"]
        antes4 = stamp4("tres064")
        variants = [(403, {"Host": "evil.example"}, {**base_f}), (403, {"Sec-Fetch-Site": "cross-site"}, {**base_f}),
                    (400, None, {k: v for k, v in base_f.items() if k != "ficha"}), (403, None, {**base_f, "ficha": "0" * 64}),
                    (409, None, stale)]
        got = []
        for expected, extra, fields in variants:
            if extra is None:
                status_x, _, page_x = post4("tres064", fields, {"soltar": "1"}, raw_fila=perm)
            else:
                status_x, _, page_x = post4("tres064", fields, {"soltar": "1"}, extra, raw_fila=perm)
            got.append((expected, status_x, expected != 409 or 'id="fila-movida"' in page_x))
        ok("REQ-RPT-019", all(a == b and c for a, b, c in got) and stamp4("tres064") == antes4,
           f"soltar in the matrix of the editor: foreign Host and Sec-Fetch-Site (403), no seal (400), false seal (403), stale seal (409 with the editor redrawn and id=fila-movida); nothing written; {got}")
        first_button = next(b for b in forms_of(page_h).forms if b["attrs"].get("id") == "plantilla")["buttons"][0]
        ok("REQ-RPT-104", first_button[0] != "soltar", "the first button of #plantilla (the one Enter presses) is not a soltar")
        actions_h = re.findall(r'formaction="([^"]+)"', page_h) + re.findall(r'formaction="([^"]+)"', page_s)
        ok("REQ-RPT-056", actions_h and all(re.fullmatch(r"/plantillas/editar/tres064(#fila-\d+|#fila-movida|#vista-previa)", f) for f in actions_h)
           and all((f.endswith("#fila-movida")) == (name == "soltar") for name, f in [(a.get("name"), a.get("formaction")) for t, a in tags_h if t == "button" and a.get("formaction")]),
           "every formaction of the editor is {base}/editar/{n}#fila-<integer>, #fila-movida or #vista-previa, and #fila-movida belongs only to the soltar buttons")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_xdg64

    # T5: the touch rule. ASA_TACTIL_CSS lives in the views report and plantillas only, after _ASA_T_CSS, never in a download.
    css_t = getattr(_chrome, "ASA_TACTIL_CSS", None)
    views_t = {v: (css_t is not None and css_t in css) for v, css in _chrome.VIEW_CSS.items()}
    ok("REQ-RPT-100", css_t is not None and views_t == {"base": False, "detail": False, "report": True, "analysis": False, "kb": False, "plantillas": True, "library": False}
       and all(css_t not in css for css in DOWNLOAD_CSS_BY_ACCENT.values())
       and all(_chrome.VIEW_CSS[v].index(_chrome._ASA_T_CSS) < _chrome.VIEW_CSS[v].index(css_t) for v in ("report", "plantillas")),
       f"ASA_TACTIL_CSS is in the report and plantillas views, in no other view and in no download CSS, and after _ASA_T_CSS in both; {views_t}")
    xdg_t = tmp / "xdg-064a-t5"
    (xdg_t / "gekko" / "plantillas").mkdir(parents=True)
    os.environ["XDG_CONFIG_HOME"] = str(xdg_t)
    try:
        propio_t = {**base64_tpl, "etiqueta": "Propio T5", "acento": "propio", "colores": {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}}
        (xdg_t / "gekko" / "plantillas" / "propio064.json").write_text(json.dumps(propio_t, ensure_ascii=False), encoding="utf-8")
        weight = lambda page: sum(len(h.encode("utf-8")) for h in re.findall(r"<style>(.*?)</style>", page, re.S))
        st_rp, _, page_rp = req64("/w/ws64a/reporte", "tipo=propio064&idioma=es")
        st_ep, _, page_ep = req64("/plantillas/editar/propio064")
        ok("REQ-RPT-054", (st_rp, st_ep) == (200, 200) and len(re.findall(r"<style>", page_rp)) == 2 and len(re.findall(r"<style>", page_ep)) == 2
           and max(weight(page_rp), weight(page_ep)) <= CSS_MAX_BYTES,
           f"the report and the /plantillas editor with a template with colores (two <style>) stay within CSS_MAX_BYTES counting every <style>: {weight(page_rp)} and {weight(page_ep)}")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_xdg64
    # The saved draft refers to a template pinned in T3's library.
    with mock.patch.dict(os.environ, XDG_CONFIG_HOME=str(xdg64)):
        form_dl = form_with(req64("/w/ws64a/reporte", "tipo=tecnico&idioma=es")[2], "/reporte/borrador")["fields"]  # the T3 prose cases left attribute text in the saved draft: a plain draft first
        saved_dl, _, _ = req64("/w/ws64a/reporte/borrador", method="POST", body=urlencode({**form_dl, "accion": "guardar", "resumen": "texto limpio"}, doseq=True).encode())
        page_dl = req64("/w/ws64a/reporte", "tipo=tecnico&idioma=es")[2]
        hrefs_dl = [html.unescape(h) for h in re.findall(r'data-descarga class="button[^"]*" href="([^"]+)"', page_dl)]
        answers_dl = [req64(h.split("?", 1)[0], h.split("?", 1)[1]) for h in hrefs_dl]
        marks_dl = [(h.split("?", 1)[0].rsplit(".", 1)[1], st_d, [m for m in ("aria-keyshortcuts", "data-fila", 'name="fila"', css_t or "\0") if m in body_d]) for h, (st_d, _, body_d) in zip(hrefs_dl, answers_dl)]
    ok("REQ-RPT-100", saved_dl == 303 and len(hrefs_dl) == 3 and all(st_d == 200 and not found for _, st_d, found in marks_dl),
       f"the three downloads (.md, .html, .imprimir) answer 200 and carry no aria-keyshortcuts, no data-fila, no name=fila and no ASA_TACTIL_CSS; (extension, status, found): {marks_dl}")
