"""Keyboard shortcuts and touch actions in the report editor."""
from __future__ import annotations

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
from findings_web_pkg.core import Ctx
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
    # T3: the shortcut hook sits on exactly one tag per page: the "guardar" button of the report bar. Counted by tags, never by substrings.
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

    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_xdg64

    # T5: the touch rule. ASA_TACTIL_CSS lives in the report view only, after _ASA_T_CSS, never in a download.
    css_t = getattr(_chrome, "ASA_TACTIL_CSS", None)
    views_t = {v: (css_t is not None and css_t in css) for v, css in _chrome.VIEW_CSS.items()}
    ok("UI", css_t is not None and views_t == {"base": False, "detail": False, "report": True, "analysis": False, "kb": False, "library": False}
       and all(css_t not in css for css in DOWNLOAD_CSS_BY_ACCENT.values())
       and _chrome.VIEW_CSS["report"].index(_chrome._ASA_T_CSS) < _chrome.VIEW_CSS["report"].index(css_t),
       f"ASA_TACTIL_CSS is in the report view, in no other view and in no download CSS, and after _ASA_T_CSS; {views_t}")
    xdg_t = tmp / "xdg-064a-t5"
    (xdg_t / "gekko" / "plantillas").mkdir(parents=True)
    os.environ["XDG_CONFIG_HOME"] = str(xdg_t)
    try:
        propio_t = {**base64_tpl, "etiqueta": "Propio T5", "acento": "propio", "colores": {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}}
        (xdg_t / "gekko" / "plantillas" / "propio064.json").write_text(json.dumps(propio_t, ensure_ascii=False), encoding="utf-8")
        weight = lambda page: sum(len(h.encode("utf-8")) for h in re.findall(r"<style>(.*?)</style>", page, re.S))
        st_rp, _, page_rp = req64("/w/ws64a/reporte", "tipo=propio064&idioma=es")
        ok("REQ-RPT-054", st_rp == 200 and len(re.findall(r"<style>", page_rp)) == 2
           and weight(page_rp) <= CSS_MAX_BYTES,
           f"the report with a template with colores (two <style>) stays within CSS_MAX_BYTES counting every <style>: {weight(page_rp)}")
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
    ok("UI", saved_dl == 303 and len(hrefs_dl) == 3 and all(st_d == 200 and not found for _, st_d, found in marks_dl),
       f"the three downloads (.md, .html, .imprimir) answer 200 and carry no aria-keyshortcuts, no data-fila, no name=fila and no ASA_TACTIL_CSS; (extension, status, found): {marks_dl}")
