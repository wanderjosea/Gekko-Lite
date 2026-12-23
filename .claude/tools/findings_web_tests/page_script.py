"""Client script, form hooks and operation without JavaScript."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
from functools import partial
from pathlib import Path

import findings_web
from findings import GALLERY_IMAGE_MAX_BYTES, TAMANOS, UPLOAD_MAX_FILES
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.chat import CHAT_SHORTCUTS, CHAT_TOTAL_S
from findings_web_pkg.chrome import (
    CSP, CSP_JS, CSS, DETAIL_SECTIONS, PAGE_JS, PAGE_JS_HASH, VIEW_CSP, VIEW_CSP_JS,
)
from findings_web_pkg.core import Ctx

from .browser import NODE_DOM_STUB, expected_page_view, page_script_responses
from .markup import form_with, forms_of, markup_problems, strip_page_js
from .support import conecta_reporte, make_workspace, status_and_page, urlencode_seq


def selftest_no_js_fixes(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 025 N1-N4: four fixes that need no script (REQ-RPT-006, REQ-RPT-021, REQ-RPT-041)."""
    root = tmp / "njs"
    base = {"title": "t", "severity": "high", "target": "x", "evidence": {"command": "c"}, "status": "confirmed", "corroboration": "sig"}
    make_workspace(root, "N", [{"id": "F-1", **base}])
    ctx = Ctx(root, 4990, True)

    request = partial(status_and_page, ctx)

    ok("REQ-RPT-006", ".detail-panels p{white-space:pre-wrap}" in CSS,
       "N1: a multi-line text of the detail keeps its line breaks")
    edit = request("/w/N/f/1", "editar=1")[1]
    buttons = {re.search(r'value="(\w+)"', b).group(1): b for b in re.findall(r"<button\b[^>]*name=\"accion\"[^>]*>", edit)}
    ok("REQ-RPT-041", 'formaction="/w/N/f/1/editar#registro"' in buttons["calcular"] and "formaction" not in buttons["guardar"],
       "N2: Calcular goes back to #registro; Guardar keeps its plain 303")
    page = request("/w/N/reporte")[1]
    form = form_with(page, "/reporte/borrador")
    preview_button = re.search(r'<button[^>]*value="previsualizar"[^>]*>', page).group(0)
    save_button = re.search(r'<button[^>]*value="guardar"[^>]*>', page).group(0)
    ok("REQ-RPT-021", form["fields"]["vista"] == "documento" and 'formaction="/w/N/reporte/borrador#vista-previa"' in preview_button
       and "formaction" not in save_button and re.search(r'<section class="report-col report-right" id="vista-previa"', page),
       "N4: Vista previa goes back to the preview (#vista-previa); Guardar keeps its plain 303; the draft form carries the current view")
    send = lambda vista: request("/w/N/reporte/borrador", method="POST", body=urlencode({**form["fields"], "vista": vista, "accion": "previsualizar"}).encode())
    markdown, document, forged = send("md"), send("documento"), send("<b>")
    ok("REQ-RPT-021", markdown[0] == document[0] == forged[0] == 200 and '<div class="preview" data-pausa><pre>' in markdown[1]
       and form_with(markdown[1], "/reporte/borrador")["fields"]["vista"] == "md"
       and all('<div class="paper" role="region"' in r[1] and form_with(r[1], "/reporte/borrador")["fields"]["vista"] == "documento" for r in (document, forged)),
       "N3: Vista previa with vista=md answers the Markdown view and keeps it; documento and any other value answer Documento")


PINNED_PAGE_SHA256 = "e9cd385782f2b7d35483aba75b8cff1d5bbfff3ee90562d6d3e08deab3cf1e52"  # spec 074 T1: bindSplit for #editor and #asistente


def check_page_hooks(ok, pages: dict, quiet: dict) -> None:
    """Spec 025 AC4: the data-… hooks the script finds, present where they belong and absent elsewhere (REQ-RPT-071)."""
    guarded = lambda body: sorted((f["action"].rsplit("/", 1)[1], f["fields"].get("accion", ""), f["attrs"].get("class", ""))
                                  for f in forms_of(body).forms if "data-guard" in f["attrs"])
    ok("REQ-RPT-071", guarded(pages["detalle"][2]) == [("chat", "", "composer"), ("comentario", "agregar", "comment-form"), ("estado", "", "")]
       and guarded(pages["editar"][2]) == [("chat", "", "composer"), ("editar", "", "edit-form"), ("estado", "", "")] and guarded(pages["lista"][2]) == []
       and guarded(pages["galeria"][2]) == [("galeria", "", "gal-up")] and [g for g in guarded(pages["reporte"][2]) if g != ("marca", "borrar", "id-del")] == [("borrador", "", "edit-form draft-form"), ("logo-cliente", "subir", "id-up"), ("marca", "subir", "id-up")]
       and any(a == "editar" for _, a, _ in guarded(pages["comentario"][2])) and not any(a in ("borrar", "vaciar") for _, a, _ in guarded(pages["comentario"][2])),
       "data-guard is on the state, edit, comment (add and edit), chat, gallery upload, draft, issuer-logo upload and client-logo upload forms, and on no other form (theme, bar, update, delete, filter)")
    flagged = lambda label: [f["action"].rsplit("/", 1)[1] for f in forms_of(pages[label][2]).forms if "data-sin-guardar" in f["attrs"]]
    ok("REQ-RPT-071", all(not flagged(label) for label in ("lista", "detalle", "editar", "salida", "comentario", "galeria", "reporte", "reporte guardado", "detalle 3", "detalle 4"))
       and {label: flagged(label) for label in ("estado 422", "estado 409", "edicion 422", "edicion 409", "edicion calcular", "comentario 422", "comentario 409", "chat 409",
                                                  "chat 502", "comentario borrar 409", "borrador previa", "borrador 409", "borrador 422", "galeria 422", "galeria 409")}
       == {"estado 422": ["estado"], "estado 409": ["estado"], "edicion 422": ["editar"], "edicion 409": ["editar"], "edicion calcular": ["editar"],
           "comentario 422": ["comentario"], "comentario 409": ["comentario"], "chat 409": ["chat"], "chat 502": ["chat"], "comentario borrar 409": [],
           "borrador previa": ["borrador"], "borrador 409": ["borrador"],
           "borrador 422": ["borrador"], "galeria 422": [], "galeria 409": []},
       "data-sin-guardar is only on the form a refusal (state, edit, Calcular, comment, chat, draft) draws again with the operator's values, never on a plain GET")
    required = lambda label, name: " data-requerido" in re.search(rf'<textarea[^>]*name="{name}"[^>]*>', pages[label][2]).group(0)
    ok("REQ-RPT-071", [required("detalle", n) for n in ("corroboracion", "bloqueo", "retest")] == [False, True, True]
       and [required("detalle 2", n) for n in ("corroboracion", "bloqueo", "retest")] == [True, True, True]
       and [required("detalle 3", n) for n in ("corroboracion", "bloqueo", "retest")] == [False, False, True]
       and [required("detalle 4", n) for n in ("corroboracion", "bloqueo", "retest")] == [False, True, False],
       "data-requerido marks corroboracion without corroboration, bloqueo without a blocker and retest unless the row is remediated (an old retest does not count)")
    inputs = [re.search(r'<input[^>]*type="file"[^>]*>', pages[label][2]).group(0) for label in ("detalle", "comentario", "galeria")]
    ok("REQ-RPT-071", all(f'data-max-archivos="{UPLOAD_MAX_FILES}"' in tag and f'data-max-bytes="{GALLERY_IMAGE_MAX_BYTES}"' in tag for tag in inputs)
       and all(len(re.findall(r'<input[^>]*type="file"[^>]*>', pages[label][2])) >= 1 for label in ("detalle", "comentario", "galeria"))
       and all("data-max-archivos" in tag for label in ("detalle", "comentario", "galeria") for tag in re.findall(r'<input[^>]*type="file"[^>]*>', pages[label][2])),
       "every file input of the state form, the comment form and «Adjuntos» carries the count and size limits from the constants")
    composer = re.search(r'<form[^>]*class="composer"[^>]*>', pages["detalle"][2]).group(0)
    ok("REQ-RPT-071", f'data-espera data-tope="{CHAT_TOTAL_S}"' in composer and "data-espera" not in " ".join(re.findall(r"<form[^>]*>", pages["editar"][2].replace(composer, ""))),
       "only the chat form carries data-espera and data-tope = CHAT_TOTAL_S")
    links = re.findall(r'<a [^>]*href="/w/U/reporte\.(?:md|html|imprimir)\?[^>]*>', pages["reporte"][2])
    ok("REQ-RPT-071", len(links) == 3 and all(" data-descarga" in link for link in links) and strip_page_js(pages["reporte"][2]).count("data-descarga") == 3
       and "data-descarga" not in strip_page_js(pages["borrador previa"][2]),
       "the three download links of the report carry data-descarga and nothing else does; a page with unsaved values has no download links")
    hooks = ("data-fila", "data-ficha", "data-ficha-viva", "data-soltar", "data-guardado", "data-vista-js", "data-zoom", "data-completa", "data-retenida",
             "data-divisor", "data-editor-abrir", "data-estado-sucio", "data-estado-guardando", "aria-keyshortcuts",
             "data-fragmento", "data-estado-actualizando", "data-aviso-vp", "data-hashes-borrador")  # spec 064a: el atajo; spec 029 T1: data-retenida; T2: data-divisor, data-editor-abrir; 064b T4: el gancho del fragmento, la ficha «Actualizando», los avisos de la vista previa y la línea de hashes
    report_labels = ("reporte", "reporte guardado", "borrador previa", "borrador 409", "borrador 422")
    on_report = "".join(strip_page_js(pages[label][2]) for label in report_labels if label in pages)
    elsewhere = "".join(strip_page_js(body) for label, (_, _, body) in pages.items() if label not in report_labels and "reporte" not in label)
    ok("REQ-RPT-071", all(f" {hook}" in on_report for hook in hooks) and not any(f" {hook}" in elsewhere for hook in hooks)
       and all(f" {hook}" in pages["reporte guardado"][2] for hook in ("data-guardado", "data-fila", "data-ficha", "data-ficha-viva", "data-soltar", "data-vista-js", "data-zoom", "data-completa")),
       "the editor hooks of spec 028 (data-fila, -ficha, -ficha-viva, -soltar, -guardado, -vista-js, -zoom, -completa) and of spec 029 (data-retenida, -divisor, -editor-abrir, -estado-sucio, -estado-guardando) are on the report page and on no other page")
    detail_chat_labels = {label for label in pages if expected_page_view(label) == "detail"}
    other_labels = set(pages) - detail_chat_labels
    ok("REQ-RPT-071", all(strip_page_js(pages[label][2]).count(" data-asist-divisor") == 1 for label in detail_chat_labels)
       and all("data-asist-divisor" not in strip_page_js(pages[label][2]) for label in other_labels)
       and all("data-asist-divisor" not in strip_page_js(body) for _, _, body in quiet.values())
       and all('<details id="asistente" class="panel assistant abierto" aria-label="Asistente" open>' in pages[label][2]
               and 'role="alert"' in pages[label][2].split('id="asistente"', 1)[1] for label in ("chat 409", "chat 502")),
       "spec 074 T1: data-asist-divisor appears exactly once on each detail response with chat and nowhere else; chat 409/502 render #asistente open with alert")
    everything = "".join(body for _, _, body in pages.values())
    ok("REQ-RPT-071", not re.search(r'<[^>]*\s(?:on\w+|style)=', strip_page_js(everything).replace(PAGE_JS, "")) and not markup_problems(pages["detalle"][2], script=True),
       "the hooks add no event attribute or style= to any page")
    # spec 064a T6: aria-keyshortcuts, counted by tags: one in the bar of each report page (the button accion=guardar) and none on any other page
    shortcut_count = lambda body: len([1 for _, attrs in forms_of(body).tags if "aria-keyshortcuts" in attrs])
    ok("REQ-RPT-071", all(shortcut_count(pages[label][2]) == 1 for label in report_labels if label in pages)
       and all(shortcut_count(body) == 0 for label, (_, _, body) in pages.items() if label not in report_labels and "reporte" not in label),
       "aria-keyshortcuts is on exactly one tag of each report page and of its refusal pages, and on no other page (counted by tags)")
    ok("REQ-RPT-059", 'class="gal-up"' in pages["galeria"][2] and " data-guard" in re.search(r'<form class="gal-up"[^>]*>', pages["galeria"][2]).group(0)
       and f'data-max-archivos="{UPLOAD_MAX_FILES}"' in pages["galeria"][2] and f"<script>{PAGE_JS}</script></body>" in pages["galeria"][2],
       "the «Adjuntos» upload form carries the script and its hooks while the server keeps validating")
    ok("REQ-RPT-061", pages["galeria"][1]["content-security-policy"].replace(f"; script-src 'sha256-{PAGE_JS_HASH}'", "") == CSP and "script-src" not in quiet["imagen"][1].get("content-security-policy", ""),
       "the gallery page CSP is the base plus only its script-src; the image response keeps its own")
    # spec 064b T4 (regla «Nunca» 6): los ganchos de la 064b, sólo en su página, contados por etiquetas
    vp4 = ("data-fragmento", "data-estado-actualizando", "data-aviso-vp", "data-hashes-borrador")
    vp4_count = lambda body, hook: len([1 for _, attrs in forms_of(body).tags if hook in attrs])
    ok("REQ-RPT-071", all(vp4_count(pages[label][2], "data-fragmento") == 1 for label in report_labels if label in pages)
       and all(vp4_count(pages[label][2], "data-estado-actualizando") == 1 for label in report_labels if label in pages)
       and all(vp4_count(pages[label][2], "data-aviso-vp") == 3 for label in report_labels if label in pages)
       and all(vp4_count(pages[label][2], "data-hashes-borrador") == 1 for label in report_labels if label in pages)
       and not any(vp4_count(body, hook) for label, (_, _, body) in pages.items() if label not in report_labels and "reporte" not in label for hook in vp4)
       and not any(vp4_count(body, hook) for _, (_, _, body) in quiet.items() for hook in vp4)
       and all(f' id="captura"' not in strip_page_js(pages[label][2]) and "data-captura-avisos" not in strip_page_js(pages[label][2])
               for label in report_labels if label in pages),
       "spec 064b AC8: the fragment hook, the «Actualizando» chip, the three preview notices and the hashes line are on the report page and its refusals (one, one, three, one by tags), on no other swept page, on none of the quiet responses, and «Adjuntos»-style capture form is absent on a non-markdown template")


FORBIDDEN_IN_PAGE_JS = (r"XMLHttpRequest|WebSocket|EventSource|sendBeacon|Worker|serviceWorker|localStorage|indexedDB|cookie|eval|Function|import|innerHTML|outerHTML|"
                        r"insertAdjacentHTML|document\.write|postMessage|open\(|location\.href\s*=|location\.assign|location\.replace|\.action\s*=|formAction|http|</|<!--|(?<!session)Storage")
PAGE_JS_APIS = {".add(", ".addEventListener(", ".after(", ".append(", ".before(", ".clear(", ".closest(", ".delete(", ".every(", ".filter(", ".floor(", ".focus(", ".get(", ".getAttribute(", ".getBoundingClientRect(", ".getItem(",
                ".has(", ".hasAttribute(", ".includes(", ".indexOf(", ".isArray(", ".isInteger(", ".map(", ".match(", ".matches(", ".min(", ".now(", ".padStart(", ".parse(", ".pop(", ".prepend(", ".preventDefault(",
                ".push(", ".querySelector(", ".querySelectorAll(", ".readAsDataURL(", ".remove(", ".removeAttribute(", ".round(", ".set(", ".setAttribute(", ".setItem(", ".some(", ".split(",
                ".startsWith(", ".stop(", ".stringify(", ".test(", ".setData(", ".requestSubmit(", ".requestFullscreen(", ".setRangeText(", ".slice(", ".parseFromString(", ".replaceWith(", ".text(", ".timeout(",  # spec 064b T6: parser seguro, reemplazo de hoja, respuesta y plazo fijo
                "document.addEventListener", "document.createElement", "document.getElementById", "document.querySelector", "document.querySelectorAll",
                "document.exitFullscreen", "document.fullscreenElement"}
PAGE_JS_EVENTS = {"beforeunload", "change", "click", "dragend", "dragover", "dragstart", "drop", "input", "keydown", "load", "paste", "pointerdown", "pointermove", "pointerup", "submit"}  # spec 029 D3: + pointer*
PAGE_JS_ASSIGNED = {"alt", "className", "disabled", "files", "href", "open", "required", "returnValue", "scrollTop", "src", "textContent", "type", "width"}  # spec 029 D3: + width (one write)  # spec 025 AC3: widening any of these means changing the script on purpose


def selftest_page_script(ok, tmp: Path) -> None:
    """Spec 024 AC4/AC5 and spec 025 AC1-AC3: the one pinned script, on the four interactive pages only (REQ-RPT-071)."""
    pages, quiet = page_script_responses(tmp)
    csp_plain = VIEW_CSP["base"]
    csp_script = csp_plain + f"; script-src 'sha256-{base64.b64encode(bytes.fromhex(PINNED_PAGE_SHA256)).decode()}'"
    def view_csp_script(label, body):
        view = expected_page_view(label)
        return VIEW_CSP_JS[view] + (conecta_reporte(4991, "U", body) if view == "report" else "")

    ok("REQ-RPT-071", hashlib.sha256(PAGE_JS.encode()).hexdigest() == PINNED_PAGE_SHA256 and CSP_JS == csp_script and not hasattr(findings_web, "UNSAVED_JS") and not hasattr(findings_web, "CSP_REPORT"),
       "PAGE_JS has the pinned sha256, CSP_JS is the base CSP plus exactly script-src 'sha256-<hash>' and the old names are gone")
    get_labels = {"lista", "detalle", "editar", "salida", "comentario", "galeria", "reporte"}
    wrong = [label for label, (code, headers, body) in pages.items()
             if body.count("<script") != 1 or body.count(f"<script>{PAGE_JS}</script></body></html>") != 1 or headers["content-security-policy"] != view_csp_script(label, body)
             or markup_problems(body, script=True)]
    ok("REQ-RPT-071", not wrong and get_labels <= set(pages) and {c for l, (c, _, _) in pages.items() if l.endswith("409")} == {409}
       and {c for l, (c, _, _) in pages.items() if l.endswith("422")} == {422},
       f"{len(pages)} responses of the list, detail (GET, ?editar=1, ?salida=1, ?comentario=, 409/422 of state, edit, comment and chat), «Adjuntos» (GET, 409/422) "
       f"and report (GET, Vista previa, 409, 422) carry exactly one pinned script right before </body> and the exact CSP; wrong: {wrong}")
    unsaved_attr = lambda p: bool(re.search(r'<form id="borrador"[^>]*\sdata-sin-guardar[\s>]', p))
    ok("REQ-RPT-071", not unsaved_attr(pages["reporte"][2]) and not unsaved_attr(pages["reporte guardado"][2]) and 'id="borrador"' in pages["reporte"][2]
       and all(unsaved_attr(pages[label][2]) for label in ("borrador previa", "borrador 409", "borrador 422"))
       and not any(re.search(r"<form[^>]*\son\w+=", body) for _, _, body in pages.values()),
       "the draft form carries data-sin-guardar only when the page shows unsaved values (Vista previa, 409, 422), never on a plain GET or after saving, and no form has an event attribute")
    ok("REQ-RPT-071", not re.search(FORBIDDEN_IN_PAGE_JS, PAGE_JS), "PAGE_JS names no network API but the one fetch of send, no worker, storage, cookie, eval, import, HTML-writing, navigation or URL API, and no closing tag")
    ok("REQ-RPT-071", set(re.findall(r"document\.\w+|\.\w+\(", PAGE_JS)) == PAGE_JS_APIS and set(re.findall(r'addEventListener\("(\w+)"', PAGE_JS)) == PAGE_JS_EVENTS
       and set(re.findall(r"\.(\w+)\s*\+?=(?!=)", PAGE_JS)) == PAGE_JS_ASSIGNED,
       "the DOM calls, the event names and the assigned properties of PAGE_JS are exactly the pinned lists, nothing else")
    from findings_web_pkg.core import SIZE_FIELD as _size_field_t6
    arrays_t6 = {name: json.loads(re.search(rf"{name} = (\[[^\]\n]*\])", PAGE_JS).group(1))
                 for name in ("fragmentElements", "fragmentAttributes", "fragmentImages", "sizes")}
    send_t6 = PAGE_JS.split("const send = async (url, body) => {", 1)[1].split("\n};", 1)[0]
    fetch_options_t6 = 'method: "POST", mode: "same-origin", credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(20000), body'
    ok("REQ-RPT-071", PAGE_JS.count("fetch") == 1 and send_t6.count("fetch") == 1 and fetch_options_t6 in send_t6
       and arrays_t6 == {"fragmentElements": list(_chrome.FRAGMENTO_ELEMENTOS),
                         "fragmentAttributes": list(_chrome.FRAGMENTO_ATRIBUTOS),
                         "fragmentImages": list(_chrome.FRAGMENTO_IMG), "sizes": list(TAMANOS)}
       and f"sizeName = /^(?:{_size_field_t6.pattern})$/" in PAGE_JS
       and "@@" not in PAGE_JS and "importNode" not in PAGE_JS and "adoptNode" not in PAGE_JS
       and all(route not in PAGE_JS for route in ("/reporte/fragmento", "/reporte/captura", "/plantillas/fragmento")),
       "T6 has one same-origin POST fetch, exact assembled allowlists/size pattern, no unresolved marker or imported DOM node, and derives routes only from server hooks")
    editor_js = PAGE_JS.split('const stamp = document.querySelector("time[data-guardado]");', 1)[1].split('\naddEventListener("load", () => {', 1)[0]
    ok("REQ-RPT-071", PAGE_JS.count('const stamp = document.querySelector("time[data-guardado]");') == 1 and PAGE_JS.index("data-guardado") < PAGE_JS.rindex('addEventListener("load", () => {')
       and all(literal in editor_js for literal in ('"hace instantes"', '"⠿"', '" min"', '" h"', '" d"', 'next + "%"'))
       and re.findall(r"\.requestSubmit\(([^)]*)\)", editor_js) == ["send"] and 'row.querySelector("[data-soltar]")' in editor_js
       and re.findall(r"\.setData\(([^)]*)\)", editor_js) == ['"text/plain", ""'] and editor_js.count("textContent") == 3,
       "the spec 028 block sits before the top-level load handler, writes only its literals and numbers, submits only through the row's data-soltar button and sets one empty text/plain drag payload")
    ok("REQ-RPT-071", PAGE_JS.count("sessionStorage") == 4 and PAGE_JS.count('"lista:"') == 1 and PAGE_JS.count('const key = "lista:" + ') == 1
       and PAGE_JS.count('"editor:"') == 1 and PAGE_JS.count('"asistente:"') == 1
       and 'bindSplit(editor, divider, opener, "editor:", 1, 320, 400,' in PAGE_JS
       and 'bindSplit(asistente, asistDivider, null, "asistente:", -1, 280, 420,' in PAGE_JS
       and sorted(re.findall(r"sessionStorage\.(\w+)\((\w+)[,)]", PAGE_JS)) == [("getItem", "key"), ("getItem", "memo"), ("setItem", "key"), ("setItem", "memo")],
       "sessionStorage appears only to read and write the key built from \"lista:\" and the fixed keys \"editor:\" and \"asistente:\" (spec 029 D4, spec 074 T1)")
    checked = subprocess.run(["node", "--check", "-"], input=PAGE_JS, capture_output=True, text=True, timeout=30)
    ok("REQ-RPT-071", checked.returncode == 0 and "Hay cambios sin guardar" not in PAGE_JS and PAGE_JS.count('const held = document.querySelector("[data-retenida]");') == 1
       and 'held.removeAttribute("hidden")' in PAGE_JS and PAGE_JS.count('document.createElement("p")') == 1
       and PAGE_JS.index('addEventListener("load", () => {') < PAGE_JS.index('location.hash === "#asistente"')  # :target only matches after parsing: focusing earlier finds the panel hidden
       and re.search(r"const wait = form => setTimeout\(\(\) => \{[^}]*field\.disabled = true", PAGE_JS, re.S) and PAGE_JS.count("disabled = true") == 1,
       "node accepts PAGE_JS, the C9 notice is the one the server draws (data-retenida; spec 029 D5: the script shows it, never writes it) and the chat controls are disabled only inside the setTimeout (a synchronous disabled would drop name=accion and pregunta)")
    # spec 029 T4 (D3-D5, D7): constructors pinned; the one style write; the "editor:" memory; the live states; the zoom modes
    ok("REQ-RPT-071", set(re.findall(r"new (\w+)\(", PAGE_JS)) == {"DOMParser", "DataTransfer", "FileReader", "FormData", "Map", "Set", "URLSearchParams"} and ".setPointerCapture(" not in PAGE_JS,
       "spec 064b T6 / 029 AC18: PAGE_JS constructs only the approved parser/form/body and existing UI objects, and takes no pointer capture")
    ok("REQ-RPT-071", re.findall(r"\.style\b", PAGE_JS) == [".style"] and PAGE_JS.count('box.style.width = chosen + "px";') == 1
       and PAGE_JS.count("chosen = Math.round(Math.min(most, wanted < minPanel ? minPanel : wanted));") == 1 and "const most = grid.clientWidth - minOther - divider.offsetWidth;" in PAGE_JS
       and PAGE_JS.count("let chosen = 0,") == 1 and re.findall(r"(?<![\w.])(?<!let )chosen = ([^;]+);", PAGE_JS) == ["Math.round(Math.min(most, wanted < minPanel ? minPanel : wanted))", "saved.w"]
       and "Number.isInteger(saved.w) && saved.w > 0" in PAGE_JS and ".report-left{width:auto!important}" in CSS.split("@media(max-width:1099px){", 1)[1].split("}}", 1)[0] + "}"
       and ".asist-divisor{display:none!important}" in CSS.split("@media(max-width:1279px){", 1)[1]
       and "#asistente{width:auto!important" in CSS.split("@media(max-width:1279px){", 1)[1]
       and ".asist-divisor{display:none!important}" in CSS.split("@media print{", 1)[1],
       "spec 029 AC18 / 074 T1: the script writes one inline style, box.style.width inside bindSplit, always a rounded number clamped to [minPanel, grid − minOther − separator] plus \"px\" "
       "(or a stored positive integer, clamped the same way before it is written); below 1100 px / 1280 px the CSS ignores it and hides .asist-divisor in narrow and print views")
    ok("REQ-RPT-071", 'divider.addEventListener("pointerdown"' in PAGE_JS and 'document.addEventListener("pointermove"' in PAGE_JS and 'document.addEventListener("pointerup"' in PAGE_JS
       and 'divider.addEventListener("keydown"' in PAGE_JS and all(k in PAGE_JS for k in ('"ArrowLeft" ? now - sign * 16', '"ArrowRight" ? now + sign * 16', '"Home" ? minPanel', '"End" ? grid.clientWidth'))
       and all(f'divider.setAttribute("aria-value{a}"' in PAGE_JS for a in ("min", "max", "now")) and 'divider.removeAttribute("hidden")' in PAGE_JS and 'opener.removeAttribute("hidden")' in PAGE_JS,
       "spec 029 AC8 / 074 T1: bindSplit shows the separator, drags with the pointer listened on document, steps 16 px with ←/→ (signed per side) and goes to the minimums with Home/End, and says its aria-value*")
    ok("REQ-RPT-071", 'JSON.stringify({ w: chosen, c: folded ? 1 : 0, p })' in PAGE_JS and "saved.c === 1" in PAGE_JS
       and '() => document.querySelector(".editor-body > [role=alert], #identidad-p[open]") || location.hash.startsWith("#fila-")' in PAGE_JS
       and 'asistente.querySelector("[role=alert]") || location.hash === "#asistente"' in PAGE_JS
       and "if (saved && saved.c === 1 && (sign > 0 || divider.offsetWidth) && !keepOpen()) panel.open = false;" in PAGE_JS and PAGE_JS.count("panel.open = false") == 1,
       "spec 029 AC9 / 074 T1: \"editor:\" and \"asistente:\" hold width and fold (preview layout p only for editor); w counts only as a positive integer and c only as 1, "
       "a draft alert, open Identidad or #fila- keeps the editor open, and an alert or #asistente hash (or narrow viewport) keeps the assistant open")
    ok("REQ-RPT-071", '!event.defaultPrevented && event.target === draft && event.submitter && event.submitter.value === "guardar"' in PAGE_JS
       and '!draft.hasAttribute("data-sin-guardar")' in PAGE_JS and 'addEventListener("beforeunload", event => { if (event.defaultPrevented) state(dirty(draft) ? chips[1] : said); });' in PAGE_JS
       and all(f'document.querySelector("[data-estado-{c}]")' in PAGE_JS for c in ("sucio", "guardando")) and "Guardando" not in PAGE_JS and "Cambios sin guardar" not in PAGE_JS,
       "spec 029 AC4: the live states are the server's hidden chips the script only toggles: «Cambios sin guardar» while typing (back to the server's state only without data-sin-guardar) "
       "and «Guardando…» only when the submitter is «Guardar borrador» and the send was not cancelled (the one-send lock, or «Quedarse» on the leave warning: spec 029 T6)")
    ok("REQ-RPT-071", "lock(dirty(draft));" in PAGE_JS and PAGE_JS.count("const lock = on =>") == 1 and 'link.setAttribute("aria-disabled", "true")' in PAGE_JS
       and 'document.addEventListener("keydown", event => { if (held && event.key === "Escape") held.setAttribute("hidden", ""); });' in PAGE_JS and ".button[aria-disabled]{opacity:.45}" in CSS
       and "span.button[aria-disabled]" not in CSS,
       "spec 029 D5 (T6): typing in the draft marks the download links aria-disabled (and dimmed) before any click and back to the loaded values clears them; Esc hides the held-download notice")
    ok("REQ-RPT-071", 'paper.setAttribute("data-modo", "pagina")' in PAGE_JS and 'paper.removeAttribute("data-modo")' in PAGE_JS and '"Página"' in PAGE_JS and '"Ancho"' in PAGE_JS
       and PAGE_JS.count("const levels = [50, 75, 90, 100, 110, 125, 150];") == 1,
       "spec 029 D7: the middle zoom button switches «Ancho» and «Página» (data-modo), −/+ step the fixed levels from the size shown")
    ok("REQ-RPT-071", len(quiet) == 12 and all("<script" not in body and "script-src" not in headers.get("content-security-policy", "") for code, headers, body in quiet.values()),
       f"index, image, three 404 (row, route, workspace), 413, «Actualización», broken body, anomalous row and the three downloads carry no <script and no script-src ({sorted(quiet)})")
    ok("REQ-RPT-071", all(headers.get("content-security-policy", "").endswith(conecta_reporte(4991, "U", body)) for label, (_c, headers, body) in pages.items() if label.split(" ")[0] in ("reporte", "borrador"))
       and all("connect-src" not in headers.get("content-security-policy", "") for label, (_c, headers, body) in [*pages.items(), *quiet.items()] if label.split(" ")[0] not in ("reporte", "borrador")),
       "spec 064b T5 (regla «Nunca» 5, anotada): only the report pages carry connect-src, exactly the suffix of their own hooks; index, image, 404, 413, «Actualización», downloads and the list, detail, «Adjuntos» and analysis pages carry none")
    check_page_hooks(ok, pages, quiet)
    settings = lambda body: re.sub(r'name="volver" value="[^"]*"', "", re.search(r'<details class="settings">.*?</details>', body, re.S).group(0))
    ok("REQ-RPT-014", settings(quiet["indice"][2]) == settings(pages["lista"][2]) == settings(pages["detalle"][2]) and 'method="post" action="/tema"' in settings(pages["lista"][2])
       and "<script" not in settings(pages["lista"][2]), "the settings menu is the same native details and forms on a page with the script and on one without: it does not depend on it")
    chat = form_with(pages["detalle"][2], "/chat")
    shortcuts = re.findall(r'<button type="submit" name="pregunta" value="[^"]*" class="secondary">', pages["detalle"][2])
    ok("REQ-RPT-025", chat is not None and {"pregunta", "visto", "ficha"} <= set(chat["fields"]) and len(shortcuts) == len(CHAT_SHORTCUTS) and 'href="#asistente"' in pages["detalle"][2],
       "the assistant is a native POST form with its shortcut buttons and an anchor to its panel: it does not depend on the script")
    ok("REQ-RPT-038", 'href="?editar=1" data-pestana>Editar</a>' in pages["detalle"][2] and form_with(pages["editar"][2], "/editar") is not None
       and f'href="/w/U/f/1" data-pestana>Cancelar</a>' in pages["editar"][2], "the edit mode is a plain link to ?editar=1 and a native form with its Cancelar link: it does not depend on the script")
    # fix equipo Fixes: the open tab survives Editar / Cancelar / Guardar. The script runs here under node with a stub DOM: the hash is read at the click / submit, not at load
    harness = (NODE_DOM_STUB
               + PAGE_JS + ";const out=[];for(const h of ['','#evidencia','#registro','#evil\"><x','#asistente','#comentarios','#resumen']){location.hash=h;"
               "const a=mk({href:'?editar=1'});const f=mk({action:'/w/U/f/1/editar'});L.click.forEach(g=>g({target:a}));L.submit.forEach(g=>g({target:f}));out.push([a.a.href,f.a.action]);}"
               "console.log(JSON.stringify(out))")
    ran = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=60)
    ok("REQ-RPT-038", ran.returncode == 0 and json.loads(ran.stdout) == [["?editar=1", "/w/U/f/1/editar"], ["?editar=1#evidencia", "/w/U/f/1/editar#evidencia"], ["?editar=1#registro", "/w/U/f/1/editar#registro"],
                                                                         ["?editar=1", "/w/U/f/1/editar"], ["?editar=1", "/w/U/f/1/editar"], ["?editar=1#comentarios", "/w/U/f/1/editar#comentarios"], ["?editar=1#resumen", "/w/U/f/1/editar#resumen"]]
       and re.findall(r' data-pestana[ >]', pages["detalle"][2]) != [] and len(re.findall(r' data-pestana[ >]', pages["editar"][2])) == 3 and 'data-pestana="' not in PAGE_JS
       and 'const tabs = ["#' + '", "#'.join(DETAIL_SECTIONS) + '"]' in PAGE_JS,
       "Editar, both Cancelar and the edit form carry data-pestana; the script (run under node) takes location.hash at the click / submit, only if it is one of DETAIL_SECTIONS (the list equals it), and drops a stale one; literal href/action names")
    # spec 074 T1: bindSplit harness under node for both #asistente and #editor
    split_script = r"""
const vm = require("vm");
const src = process.argv[1];
function runCase(cfg) {
  const L = {}, dL = {}, store = { ...(cfg.store || {}) }, writes = [];
  const mkAttrs = (extra) => ({ ...(extra || {}) });
  const makeNode = (attrs, width, offsetWidth) => {
    const a = mkAttrs(attrs), ev = {};
    const node = {
      a, open: true, focused: 0, offsetWidth: offsetWidth ?? 0, style: { width: "" }, clientWidth: cfg.room || 1200,
      getAttribute: n => (n in a ? a[n] : null),
      setAttribute(n, v) { a[n] = String(v); },
      removeAttribute(n) { delete a[n]; },
      hasAttribute: n => n in a,
      getBoundingClientRect: () => ({ width: node.style.width ? parseInt(node.style.width, 10) : width }),
      addEventListener(t, f) { (ev[t] = ev[t] || []).push(f); },
      fire(t, e) { for (const f of ev[t] || []) f(e); },
      focus() { node.focused++; },
      closest: () => null,
      querySelector: s => {
        if (s === "[role=alert]") return cfg.alert ? {} : null;
        if (s === ".composer textarea") return textarea;
        if (s === "summary") return summary;
        return null;
      },
      querySelectorAll: () => [],
      matches: () => false,
    };
    return node;
  };
  const textarea = makeNode({}, 0, 0);
  const summary = makeNode({}, 0, 0);
  const grid = { clientWidth: cfg.room || 1200 };
  const panel = makeNode({}, cfg.initW || 380, cfg.initW || 380);
  const leftWrap = { parentNode: grid, style: { width: "" }, getBoundingClientRect: () => ({ width: leftWrap.style.width ? parseInt(leftWrap.style.width, 10) : (cfg.initW || 500) }) };
  panel.parentNode = cfg.isEditor ? leftWrap : grid;
  const divider = makeNode({ hidden: "" }, cfg.sep || 14, cfg.offsetWidth ?? (cfg.sep || 14));
  const opener = makeNode({ hidden: "" }, 0, 0);
  const ctx = {
    location: { hash: cfg.hash || "", search: "", pathname: "/w/U/f/1" },
    addEventListener: () => {},
    sessionStorage: {
      getItem: k => (k in store ? store[k] : null),
      setItem: (k, v) => { store[k] = v; writes.push([k, v]); },
    },
    document: {
      querySelectorAll: () => [],
      querySelector: s => {
        if (s === "[data-asist-divisor]" && !cfg.isEditor) return divider;
        if (s === "[data-divisor]" && cfg.isEditor) return divider;
        if (s === "[data-editor-abrir]" && cfg.isEditor) return opener;
        return null;
      },
      getElementById: id => {
        if (id === "asistente" && !cfg.isEditor) return panel;
        if (id === "editor" && cfg.isEditor) return panel;
        return null;
      },
      addEventListener: (t, f) => { (L[t] = L[t] || []).push(f); },
    },
    console,
  };
  vm.runInNewContext(src, ctx);
  const box = cfg.isEditor ? leftWrap : panel;
  const fireKey = key => divider.fire("keydown", { key, preventDefault() {} });
  const fireDoc = (type, ev) => { for (const f of L[type] || []) f(ev); };
  const fireClick = (matchSel, href) => {
    const target = { closest: s => (s === matchSel ? { getAttribute: n => (n === "href" ? href : null) } : null) };
    const ev = { target, prevented: 0, preventDefault() { this.prevented++; } };
    fireDoc("click", ev);
    return ev;
  };
  return { panel, box, divider, store, writes, textarea, fireKey, fireDoc, fireClick };
}

const out = {};
// 1. Assistant desktop resize & keys
const a = runCase({ room: 1200, sep: 14, initW: 380, offsetWidth: 14 });
a.fireKey("ArrowLeft"); const leftW = a.box.style.width, leftStore = a.store["asistente:"];
a.fireKey("ArrowRight"); const rightW = a.box.style.width;
a.fireKey("Home"); const homeW = a.box.style.width;
a.fireKey("End"); const endW = a.box.style.width, endAria = [a.divider.a["aria-valuemin"], a.divider.a["aria-valuemax"], a.divider.a["aria-valuenow"]];
a.divider.fire("pointerdown", { button: 0, clientX: 500, preventDefault() {} });
a.fireDoc("pointermove", { buttons: 1, clientX: 450 });
a.fireDoc("pointerup", {});
const dragW = a.box.style.width; // 766 + 50 -> clamped to 766
const a2 = runCase({ room: 1200, sep: 14, initW: 500, offsetWidth: 14 });
a2.divider.fire("pointerdown", { button: 0, clientX: 500, preventDefault() {} });
a2.fireDoc("pointermove", { buttons: 1, clientX: 450 });
a2.fireDoc("pointerup", {});
out.asist = { leftW, leftStore, rightW, homeW, endW, endAria, dragW, drag50: a2.box.style.width };

// 2. Malformed & out-of-range storage
out.bad = ["not json", '{"w":-5,"c":0}', '{"w":"x","c":1}', '{"w":12.5,"c":"1"}'].map(v => {
  const c = runCase({ room: 1200, sep: 14, initW: 380, offsetWidth: 14, store: { "asistente:": v } });
  return [c.box.style.width, c.panel.open];
});
out.clamp = ['{"w":50,"c":0}', '{"w":5000,"c":0}'].map(v => {
  const c = runCase({ room: 1200, sep: 14, initW: 380, offsetWidth: 14, store: { "asistente:": v } });
  return c.box.style.width;
});

// 3. Fold & keep-open rules
const folded = runCase({ room: 1200, sep: 14, initW: 380, offsetWidth: 14, store: { "asistente:": '{"w":400,"c":1}' } });
const withAlert = runCase({ room: 1200, sep: 14, initW: 380, offsetWidth: 14, alert: true, store: { "asistente:": '{"w":400,"c":1}' } });
const withHash = runCase({ room: 1200, sep: 14, initW: 380, offsetWidth: 14, hash: "#asistente", store: { "asistente:": '{"w":400,"c":1}' } });
const evReopen = folded.fireClick('a[href="#asistente"]', "#asistente");
out.fold = {
  alertOpen: withAlert.panel.open,
  hashOpen: withHash.panel.open,
  reopened: folded.panel.open,
  reopenStore: folded.store["asistente:"],
  focused: folded.textarea.focused,
  prevented: evReopen.prevented,
};

// 4. Below 1280px (offsetWidth === 0): never apply inline width, never fold, never save on summary click
const narrow = runCase({ room: 390, sep: 14, initW: 390, offsetWidth: 0, store: { "asistente:": '{"w":500,"c":1}' } });
narrow.fireClick("#asistente > summary");
out.narrow = [narrow.box.style.width, narrow.panel.open, narrow.writes.length];

// 5. Editor still behaves identically (sign = +1, minPanel = 320, minOther = 400)
const ed = runCase({ isEditor: true, room: 1400, sep: 6, initW: 500, offsetWidth: 6 });
ed.fireKey("ArrowLeft"); const edL = ed.box.style.width;
ed.fireKey("ArrowRight"); const edR = ed.box.style.width;
ed.fireKey("Home"); const edH = ed.box.style.width;
ed.fireKey("End"); const edE = ed.box.style.width;
const edFold = runCase({ isEditor: true, room: 1400, sep: 6, initW: 500, offsetWidth: 6, store: { "editor:": '{"w":450,"c":1}' } });
out.editor = [edL, edR, edH, edE, edFold.panel.open, edFold.box.style.width];

console.log(JSON.stringify(out));
"""
    split_ran = subprocess.run(["node", "-e", split_script, PAGE_JS], capture_output=True, text=True, timeout=60)
    split_out = json.loads(split_ran.stdout) if split_ran.returncode == 0 else {}
    ok("REQ-RPT-071", split_ran.returncode == 0
       and split_out.get("asist") == {"leftW": "396px", "leftStore": '{"w":396,"c":0}', "rightW": "380px", "homeW": "280px", "endW": "766px",
                                      "endAria": ["23", "64", "64"], "dragW": "766px", "drag50": "550px"}
       and split_out.get("bad") == [["", True], ["", True], ["", False], ["", True]]
       and split_out.get("clamp") == ["280px", "766px"]
       and split_out.get("fold") == {"alertOpen": True, "hashOpen": True, "reopened": True, "reopenStore": '{"w":400,"c":0}', "focused": 1, "prevented": 1}
       and split_out.get("narrow") == ["", True, 0]
       and split_out.get("editor") == ["484px", "500px", "320px", "994px", False, "450px"],
       f"spec 074 T1: bindSplit under node verifies #asistente (ArrowLeft widens, Home/End clamp 280/766, malformed/out-of-range storage, alert/hash keep open, link reopens & focuses, narrow skips apply/save) and #editor parity; got: {split_out or split_ran.stderr}")
    page = pages["lista"][2]
    good, other = "<p>x</p>" + page[: page.index(f"<script>{PAGE_JS}</script>")], PAGE_JS.replace("true", "false")
    plain = good + "</body></html>"
    pinned = good + f"<script>{PAGE_JS}</script></body></html>"
    ok("REQ-RPT-071", strip_page_js(pinned) == plain and markup_problems(pinned, script=True) == [] and markup_problems(pinned) != []
       and markup_problems(good + f"<script>{other}</script></body></html>", script=True) != []
       and markup_problems(good + f"<script>{PAGE_JS}</script><script>{PAGE_JS}</script></body></html>", script=True) != []
       and markup_problems(good + f"<script>{PAGE_JS}</script><script>x</script></body></html>", script=True) != []
       and markup_problems(good + "<script>x</script></body></html>", script=True) != []
       and markup_problems(good.replace("<p>x</p>", f"<script>{PAGE_JS}</script>") + "</body></html>", script=True) != []
       and markup_problems(plain + f"<script>{PAGE_JS}</script>", script=True) != [],
       "markup_problems(script=True) admits exactly one pinned script right before </body> and nothing else: altered, doubled, foreign and misplaced ones fail")
