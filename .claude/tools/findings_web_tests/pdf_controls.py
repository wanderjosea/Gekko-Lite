"""Availability and submission of the PDF download control."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlencode

from findings_web import respond
from findings_web_pkg.chrome import PAGE_JS
from findings_web_pkg.core import Ctx, PDF_FIELDS, ticket_ok

from .markup import strip_page_js


def selftest_spec066_w6(ok, tmp: Path) -> None:
    """Spec 066 W6 (AC1, AC7, AC10): independent PDF form in Más acciones only when exportable, no jargon, 0 CLI on GET."""
    import findings_pdf_double as fpd

    root = tmp / "spec066-w6"
    ws = root / "engagements" / "ws66w6"
    ws.mkdir(parents=True)
    (ws / "scope.txt").write_text("10.0.0.66\n", encoding="utf-8")
    (ws / "findings.jsonl").write_text(
        '{"id":"F-1","title":"Hallazgo W6","severity":"high","status":"confirmed","corroboration":"sig","target":"10.0.0.66"}\n',
        encoding="utf-8",
    )
    ctx = Ctx(root, 4355, True)
    h_get = {"Host": "127.0.0.1:4355"}
    h_post = {**h_get, "Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:4355", "Content-Type": "application/x-www-form-urlencoded"}

    d_w6 = fpd.PdfTestDouble(tmp / "spec066-w6-double")
    with d_w6:
        st_rep, _, b_rep = respond("GET", "/w/ws66w6/reporte", "idioma=es", h_get, ctx)
        other_pages = [
            respond("GET", p, "", h_get, ctx)[2].decode("utf-8")
            for p in ("/", "/w/ws66w6/", "/w/ws66w6/f/1", "/w/ws66w6/galeria", "/plantillas", "/kb")
        ]
        # Preview with unsaved values -> not exportable -> no PDF form
        rep_html = b_rep.decode("utf-8")
        draft_form_html = re.search(r'<form id="borrador"[^>]*>.*?</form>', rep_html, re.S).group(0)
        draft_hidden = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', draft_form_html))
        prev_body = urlencode({**draft_hidden, "accion": "previsualizar", "resumen": "Sin guardar"}).encode("utf-8")
        st_prev, _, b_prev = respond("POST", "/w/ws66w6/reporte/borrador", "", h_post, ctx, prev_body)
        info_w6 = d_w6.assert_clean()

    forms = re.findall(r'<form class="pdf-dl"[^>]*>.*?</form>', rep_html, re.S)
    inputs = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', forms[0])) if forms else {}
    menu_block = rep_html.split('aria-label="Más acciones"', 1)[1].split('</details>', 1)[0]
    expected_title = 'title="PDF listo para entregar, con índice y números de página, sin pasar por el diálogo de impresión"'
    ok("REQ-RPT-109",
       st_rep == 200 and len(forms) == 1 and forms[0] in menu_block
       and 'method="post"' in forms[0] and 'action="/w/ws66w6/reporte.pdf"' in forms[0]
       and 'target="_blank"' in forms[0] and "data-pdf-descarga" in forms[0]
       and ">Descargar PDF (con índice)</button>" in forms[0] and expected_title in forms[0]
       and set(inputs.keys()) == set(PDF_FIELDS)
       and ticket_ok(ctx, inputs["ficha"], "pdf", "ws66w6")
       and 'reporte.imprimir?' in rep_html and 'target="_blank"' in rep_html
       and st_prev == 200 and "data-pdf-descarga" not in strip_page_js(b_prev.decode("utf-8"))
       and all("data-pdf-descarga" not in strip_page_js(p) and "/reporte.pdf" not in strip_page_js(p) for p in other_pages)
       and info_w6["queries"] == 0 and info_w6["runs"] == 0 and info_w6["cleanups"] == 0,
       "spec 066 W6: formulario PDF independiente en Más acciones sólo si exportable, 8 campos y ficha válidos, Exportar PDF intacto, ausente en otras páginas y 0 CLI en GET")


def selftest_spec066_w7(ok, tmp: Path) -> None:
    """Spec 066 W7 (AC1, AC11): PAGE_JS retention & repeatable clean submit under Node DOM, 064b fragment 200, native POST without JS."""
    root = tmp / "spec066-w7"
    ws = root / "engagements" / "ws66w7"
    ws.mkdir(parents=True)
    (ws / "scope.txt").write_text("10.0.0.66\n", encoding="utf-8")
    ledger = ws / "findings.jsonl"
    ledger.write_text(
        '{"id":"F-1","title":"Hallazgo W7","severity":"high","status":"confirmed","corroboration":"sig","target":"10.0.0.66"}\n',
        encoding="utf-8",
    )
    ctx = Ctx(root, 4355, True)
    h_get = {"Host": "127.0.0.1:4355"}
    h_post = {**h_get, "Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:4355", "Content-Type": "application/x-www-form-urlencoded"}

    # 1. Node simulated DOM for PAGE_JS: clean repeatable PDF submit, dirty retention (click/keyboard), other form lock preserved
    dom_harness = r"""
const listeners = {};
const attrsOf = obj => (obj._attrs ||= {});
function makeEl(tag, init = {}) {
  const el = {
    tagName: tag.toUpperCase(),
    _attrs: { ...(init.attrs || {}) },
    elements: init.elements || [],
    value: init.value ?? "",
    defaultValue: init.defaultValue ?? init.value ?? "",
    checked: !!init.checked,
    defaultChecked: !!init.defaultChecked,
    disabled: false,
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); },
    getAttribute(k) { return this.hasAttribute(k) ? this._attrs[k] : null; },
    setAttribute(k, v) { this._attrs[k] = String(v); },
    removeAttribute(k) { delete this._attrs[k]; },
    matches() { return false; },
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener() {},
  };
  return el;
}
const area = makeEl("textarea", { value: "inicial", defaultValue: "inicial" });
area.name = "resumen";
const draft = makeEl("form", { attrs: { id: "borrador" }, elements: [area] });
const pdfBtn = makeEl("button");
const pdfForm = makeEl("form", { attrs: { "data-pdf-descarga": "" }, elements: [pdfBtn] });
const otherForm = makeEl("form", {});
const dlLink = makeEl("a", { attrs: { "data-descarga": "" } });
const held = makeEl("p", { attrs: { "data-retenida": "", hidden: "" } });

globalThis.document = {
  addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
  getElementById(id) { return id === "borrador" ? draft : null; },
  querySelector(sel) {
    if (sel === "[data-retenida]") return held;
    return null;
  },
  querySelectorAll(sel) {
    if (sel.includes("a[data-descarga]") && sel.includes("form[data-pdf-descarga] button")) return [dlLink, pdfBtn];
    if (sel === "a[data-descarga]") return [dlLink];
    return [];
  },
};
globalThis.addEventListener = (type, fn) => { (listeners["win:" + type] ||= []).push(fn); };
globalThis.location = { pathname: "/w/ws66w7/reporte", search: "", hash: "" };
globalThis.sessionStorage = { getItem() { return null; }, setItem() {} };

function fireSubmit(target) {
  let prevented = false;
  const ev = { target, defaultPrevented: false, preventDefault() { prevented = true; this.defaultPrevented = true; } };
  for (const fn of (listeners.submit || [])) fn(ev);
  return prevented;
}
"""
    probe = dom_harness + "\n" + PAGE_JS + r"""
const clean1 = fireSubmit(pdfForm);
const clean2 = fireSubmit(pdfForm);
const other1 = fireSubmit(otherForm);
const other2 = fireSubmit(otherForm);
area.value = "editado sin guardar";
const dirtySub = fireSubmit(pdfForm);
const heldShown = !held.hasAttribute("hidden");
const linkLocked = dlLink.getAttribute("aria-disabled") === "true";
const btnLocked = pdfBtn.getAttribute("aria-disabled") === "true";
area.value = "inicial";
const afterSave = fireSubmit(pdfForm);
console.log(JSON.stringify({ clean1, clean2, other1, other2, dirtySub, heldShown, linkLocked, btnLocked, afterSave }));
"""
    node_res = subprocess.run(["node", "-e", probe], capture_output=True, text=True, timeout=30)
    dom_out = json.loads(node_res.stdout.strip()) if node_res.returncode == 0 and node_res.stdout.strip() else {}
    ok("REQ-RPT-071",
       node_res.returncode == 0
       and dom_out == {
           "clean1": False, "clean2": False,
           "other1": False, "other2": True,
           "dirtySub": True, "heldShown": True, "linkLocked": True, "btnLocked": True,
           "afterSave": False,
       },
       f"spec 066 W7: PAGE_JS deja repetible el envío limpio del PDF, retiene en borrador sucio con aviso accesible y conserva el bloqueo de otro formulario ({dom_out})")

    # 2. 064b prose-only fragment refresh stays 200 with PDF form present (no canonical frame expansion), and native POST without JS works
    st_g0, _, b_g0 = respond("GET", "/w/ws66w7/reporte", "idioma=es", h_get, ctx)
    h_g0 = b_g0.decode("utf-8")
    df0 = re.search(r'<form id="borrador"[^>]*>.*?</form>', h_g0, re.S).group(0)
    dh0 = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', df0))
    st_save = respond("POST", "/w/ws66w7/reporte/borrador", "", h_post, ctx,
                      urlencode({**dh0, "accion": "guardar", "resumen": "Inicial W7"}).encode("utf-8"))[0]
    st_get, _, b_get = respond("GET", "/w/ws66w7/reporte", "idioma=es", h_get, ctx)
    html_get = b_get.decode("utf-8")
    draft_form_html = re.search(r'<form id="borrador"[^>]*>.*?</form>', html_get, re.S).group(0)
    draft_hidden = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', draft_form_html))
    frag_body = urlencode({**draft_hidden, "accion": "previsualizar", "resumen": "Prosa refrescada W7"}).encode("utf-8")
    st_frag, _, b_frag = respond("POST", "/w/ws66w7/reporte/fragmento", "", h_post, ctx, frag_body)
    # Native POST directly from hidden inputs of the PDF form -> passes W2+W3, reaches W5 (503 no runtime)
    pdf_form_html = re.search(r'<form class="pdf-dl"[^>]*>.*?</form>', html_get, re.S).group(0)
    pdf_inputs = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', pdf_form_html))
    import findings_pdf_double as fpd
    with fpd.PdfTestDouble(tmp / "spec066-w7") as fake:
        st_native, _, b_native = respond("POST", "/w/ws66w7/reporte.pdf", "", h_post, ctx, urlencode(pdf_inputs).encode("utf-8"))
        assert not fake.assert_clean()["queries"] and not fake.events_path.exists()
    # External ledger change -> fragment gives 409
    ledger.write_text(ledger.read_text(encoding="utf-8") + '{"id":"F-2","title":"Extra","severity":"low","status":"hypothesis","target":"10.0.0.66"}\n', encoding="utf-8")
    st_frag_stale = respond("POST", "/w/ws66w7/reporte/fragmento", "", h_post, ctx, frag_body)[0]
    ok("REQ-RPT-109",
       st_g0 == 200 and st_save == 303 and st_get == 200 and st_frag == 200 and b"Prosa refrescada W7" in b_frag and st_frag_stale == 409
       and st_native == 503 and b"Podman no est" in b_native,
       "spec 066 W7: el formulario PDF conserva el 200 de refresco de prosa de 064b (409 con cambio externo) y el POST nativo sin JS pasa W2/W3 hasta el aviso 503")
