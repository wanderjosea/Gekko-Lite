"""HTML shell, CSS, pinned JS, CSP headers, sidebar, index page and shared UI components."""
from __future__ import annotations
import base64, hashlib, re, time
import json
from datetime import datetime, timezone
from functools import cache
from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from findings_pkg.io_safe import IMAGE_EXT
from findings_pkg.ledger import SEVERITIES
from findings_pkg.branding import ACCENTS, ACCENT_PROPIO, COLOR_RE, TEMAS
from findings_web_pkg import core as _core
from findings_web_pkg.assets import read_base64_asset, read_css_sections, read_text_asset
from findings_web_pkg.i18n import CATALOG, LANG_COOKIE, LANGUAGE, T
from findings_web_pkg.core import (
    BAR_COOKIE, Ctx, LINE_RE, Ledger, Response, SEVERITY_TOKENS, SIZE_FIELD, STATUS_CLASS, THEME_CLASS, THEME_COOKIE, THEME_COOKIE_RE, clip, code_files, code_hash, dash, esc, ico, root_id, safe_back, sev_pill, severity_rank, short_date, status_pill, text,
)
from findings_pkg import cut, io_safe, postgres
from findings_pkg.branding import TAMANOS

STATUS_TOKENS = (*STATUS_CLASS.values(), "st-other", "warn")


THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#090D0C", "surface": "#121816", "sunken": "#050807", "border": "#27332B", "soft": "#1A221F",
        "text": "#F2F6F3", "muted": "#E3EAE5", "faint": "#C2CDC6", "link": "#F2F6F3", "focus": "#C0F425",
        "accent": "#C0F425", "warn-text": "#F5B74A", "btn-bg": "#C0F425", "btn-fg": "#090D0C",
        "btn2-bg": "#1A221F", "btn2-fg": "#F2F6F3", "notice-bg": "#2A2110", "notice-border": "#6B5220",
        "shadow": "rgba(0,0,0,.55)", "accent-soft": "#1D2D1C", "sidebar": "#0D1310",
        "field": "#050807", "field-border": "#27332B", "canvas": "#1A221F",
        "sev-critical": "#FF6E6E", "sev-high": "#FF9D52", "sev-medium": "#F2C744", "sev-low": "#62C0FF",
        "sev-info": "#A5B1A9", "sev-other": "#919F97",
        "st-confirmed": "#6AE28B", "st-triaged": "#62C0FF", "st-hypothesis": "#A5B1A9", "st-needs-validation": "#F5B74A",
        "st-refuted": "#FF7B72", "st-remediated": "#4FD1C5", "st-other": "#F2F6F3", "warn": "#F5B74A",
    },
    "light": {
        "bg": "#F6F8F5", "surface": "#FFFFFF", "sunken": "#F1F4F1", "border": "#C9D3CA", "soft": "#EEF3EB",
        "text": "#17251D", "muted": "#34443A", "faint": "#526359", "link": "#315C14", "focus": "#315C14",
        "accent": "#315C14", "warn-text": "#8A5300", "btn-bg": "#C0F425", "btn-fg": "#090D0C",
        "btn2-bg": "#EEF2EE", "btn2-fg": "#17251D", "notice-bg": "#FFF4D6", "notice-border": "#E3C275",
        "shadow": "rgba(23,37,29,.12)", "accent-soft": "#E8F3DD", "sidebar": "#EFF2ED",
        "field": "#FFFFFF", "field-border": "#839286", "canvas": "#E5EAE5",
        "sev-critical": "#C4252B", "sev-high": "#B24A06", "sev-medium": "#7F5B00", "sev-low": "#0A5FB4",
        "sev-info": "#45524B", "sev-other": "#5E6B64",
        "st-confirmed": "#14724A", "st-triaged": "#0A5FB4", "st-hypothesis": "#45524B", "st-needs-validation": "#8A5300",
        "st-refuted": "#C4252B", "st-remediated": "#0F766E", "st-other": "#17251D", "warn": "#8A5300",
    },
}


_CHROME_CSS = read_css_sections("chrome.css")
_DOCUMENT_CSS = read_css_sections("document.css")


BRAND_PNG = {name: read_base64_asset(f"{name}.png")
             for name in ("isotipo-oscuro", "isotipo-claro", "horizontal-oscuro", "horizontal-claro")}


BRAND_VARIANT = {"dark": "oscuro", "light": "claro"}  # white mark on the dark theme, black on the light one


def token_block(theme: str) -> str:
    variant = BRAND_VARIANT[theme]
    iso = f'--iso:url("data:image/png;base64,{BRAND_PNG[f"isotipo-{variant}"]}")'
    if theme == "dark":
        logo = f'--logo-oscuro:url("data:image/png;base64,{BRAND_PNG["horizontal-oscuro"]}");--logo:var(--logo-oscuro)'
    else:
        logo = f'--logo:url("data:image/png;base64,{BRAND_PNG[f"horizontal-{variant}"]}")'
    return ";".join(f"--{k}:{v}" for k, v in THEMES[theme].items()) + f";{iso};{logo};color-scheme:{theme}"


LIGHT_TOKENS = token_block("light")


SPACE_GROTESK_WOFF2 = read_base64_asset("space-grotesk.woff2")


MICHROMA_WOFF2 = read_base64_asset("michroma.woff2")


DETAIL_SECTIONS = ("resumen", "evidencia", "registro", "comentarios")


CURRENT_TAB = ",".join(f'.detail-card:has(#{n}:target) a[href="#{n}"]' for n in DETAIL_SECTIONS) + ',.detail-card:not(:has(:target)) a[href="#resumen"]'


HIDE_OTHER_SECTIONS = ",".join(f".detail-panels:has(#{a}:target) #{b}" for a in DETAIL_SECTIONS for b in DETAIL_SECTIONS if a != b)


HIDE_UNTARGETED_SECTIONS = ",".join(f".detail-panels:not(:has(:target)) #{n}" for n in DETAIL_SECTIONS[1:])


DOC_CSS = _DOCUMENT_CSS["DOC_CSS"].replace("@@LOGO@@", BRAND_PNG["horizontal-claro"])


_SHELL_A = (
    f'@font-face{{font-family:"Michroma";src:url("data:font/woff2;base64,{MICHROMA_WOFF2}") format("woff2");font-weight:400;font-style:normal;font-display:swap}}\n'
    f'@font-face{{font-family:"Space Grotesk";src:url("data:font/woff2;base64,{SPACE_GROTESK_WOFF2}") format("woff2");font-weight:300 700;font-style:normal;font-display:swap}}\n'
    f":root{{{token_block('dark')};--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px}}\n"
    f"@media (prefers-color-scheme:light){{:root:not(.tema-oscuro){{{LIGHT_TOKENS}}}}}\n"
    f":root.tema-claro{{{LIGHT_TOKENS}}}\n"
    + "".join(f".sev-{s}{{color:var(--sev-{s})}}\n" for s in SEVERITY_TOKENS)
    + "".join(f".{t}{{color:var(--{t})}}\n" for t in STATUS_TOKENS)
    + _CHROME_CSS["SHELL_A"]
)


# Spec 040: the coverage table, the finding lists and the drawing boxes (the analysis view). Cut out of the shell without touching a byte
# of order: the shell continues in _SHELL_B below and the `_PARTS` join puts the three pieces back in today's order.
_COV_CSS = _CHROME_CSS["COV_CSS"]


_SHELL_B = (_CHROME_CSS["SHELL_B"]
            .replace("@@CURRENT_TAB@@", CURRENT_TAB)
            .replace("@@HIDE_OTHER_SECTIONS@@", HIDE_OTHER_SECTIONS)
            .replace("@@HIDE_UNTARGETED_SECTIONS@@", HIDE_UNTARGETED_SECTIONS))


ACCENT_CLASS = {name: ("" if name == "grafito" else f" acento acento-{name}") for name in ACCENTS}
ACCENT_CLASS[ACCENT_PROPIO] = " acento acento-propio"  # spec 063a (REQ-RPT-106): colores propios = el `acento` genérico más el `acento-propio` que el molde define


TEMA_CLASS = {"claro": "", "oscuro": " doc-oscuro"}
assert tuple(TEMA_CLASS) == TEMAS


SEV_CARD_CLASS = {s: f" sev-card-{s}" for s in SEVERITIES}


def _accent_css() -> str:
    rules = []
    for name, palette in ACCENTS.items():
        if name == "grafito":
            continue
        line, number, band = palette
        values = f"--al:{line};" if line else ""
        values += f"--an:{number};" if number else ""
        values += f"--ab:{band};" if band else ""
        rules.append(f".acento-{name}{{{values}}}")
    return ("".join(rules) + ".acento .doc-head,.acento h2{border-bottom-color:var(--al)}"
            ".acento .num{color:var(--an,#6a756f)}.acento th{background:var(--ab,#eef1ef)}")


ACCENT_CSS = _accent_css()


FIGURE_CSS = _DOCUMENT_CSS["FIGURE_CSS"]


LIVE_SIZE_CSS = _DOCUMENT_CSS["LIVE_SIZE_CSS"]


CLIENT_CSS = ".dcliente{display:block;max-width:170px;max-height:48px;width:auto;height:auto;margin-bottom:6px}"


ED_TABLE_CSS = ".doc table.ed{table-layout:fixed;width:100%}.doc .ed th,.doc .ed td{white-space:normal;overflow-wrap:anywhere}"


FICHA_TBL_CSS = _DOCUMENT_CSS["FICHA_TBL_CSS"]


_DARK_DOC_BASE = _DOCUMENT_CSS["DARK_DOC_BASE"]
# Page CSS only: standalone download_css() has no :root{--logo-oscuro}, so emitting var(--logo-oscuro) there would trigger CSS IACVT (background-image:none); download_css() swaps GEKKO_LOGO_URL in .dlogo directly.
_DARK_LOGO_RULE = ".doc-oscuro .dlogo{background-image:var(--logo-oscuro)}"
DARK_DOC_CSS = _DARK_DOC_BASE + _DARK_LOGO_RULE


DARK_PRINT_CSS = _DOCUMENT_CSS["DARK_PRINT_CSS"]


MATRIX_CSS = _CHROME_CSS["MATRIX_CSS"]


UI_CSS = _CHROME_CSS["UI_CSS"] + "\n"


# spec 062b (T4): the safe-Markdown block (REQ-RPT-101) — only inside `.doc .md` (the report body and its preview), never on the
# app chrome; `p`, `pre`, `table.ed`, `strong` and `em` reuse DOC_CSS / ED_TABLE_CSS / the browser, so this sheet only adds what
# those don't already carry. A `report` piece before KB_CSS: base, analysis and kb never receive it.
MD_CSS = _DOCUMENT_CSS["MD_CSS"]

# spec 063a (T4, REQ-RPT-106): la franja del encabezado/pie en la vista previa (`pp`) y la marca de salto de página (`pn`).
# Regla textual del plan §3.4: el color propio del running vive aquí; en la descarga manda el margen @page reubicado.
RUNNING_CSS = _DOCUMENT_CSS["RUNNING_CSS"]
PN_CSS = ".doc .pn{border-top:1px dashed #87918b;margin-top:28px;padding-top:12px}"

MD_BAR_CSS = _CHROME_CSS["MD_BAR_CSS"]  # spec 062b T6: the format bar over each prose row; `[hidden]` (base, !important) keeps it unseen without JS

KB_CSS = _CHROME_CSS["KB_CSS"] + "\n"

LIBRARY_CSS = _CHROME_CSS["LIBRARY_CSS"]


CSS_MAX_BYTES = 122000  # REQ-RPT-054: the one budget of the page CSS


FOLD_RULES = ((".sidebar", "width:70px;padding:24px 8px 20px;align-items:center"), (".brand", "padding:0"),
              (".brand-logo,.ws-switch,.nav .overline,.side-foot,.bar-fold", "display:none"), (".brand-mark,.bar-unfold", "display:block"),
              (".nl,.bar-t", "position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap"),
              (".nav-item", "justify-content:center;padding:11px 0"), (".nav", "width:100%"))


def fold_css(prefix: str) -> str:
    return "".join(",".join(f"{prefix} {part}" for part in selectors.split(",")) + "{" + declarations + "}" for selectors, declarations in FOLD_RULES)


PAPER_CLASS = {"a4": "p-a4", "carta": "p-carta"}  # spec 029 D7: the sheet's class, from the fixed table of papers


ZOOM_LEVELS = (1, .9, .81, .73, .66, .59, .53, .48, .43, .39, .35, .31)


ZOOM_STEPS = [step for big, small in zip(ZOOM_LEVELS, ZOOM_LEVELS[1:]) for step in (("w", round(816 * big) + 2, small), ("h", round(1123 * big) + 2, small))]


_HIDDEN_CSS = ("[hidden]{display:none!important}")  # spec 062a: no class or id, so base (any page can hide things)
_EDITOR_A = (
    # spec 029 D2: the editor folds as one <details>; its summary is the head «Editor» (and folded, the «›» strip); the two grids follow the editor's width
    _CHROME_CSS["EDITOR_A"]
)
_ASA_T_CSS = (".asa~details,.asa~.fila-t{margin-left:22px}")  # spec 062a T4: base pages carry [data-fila] rows, so PAGE_JS can create .asa there: base
_EDITOR_B = _CHROME_CSS["EDITOR_B"]
_ASA_CHIP_CSS = _CHROME_CSS["ASA_CHIP_CSS"]  # spec 062a T4: the .asa grip and .chip appear on base pages too
_EDITOR_C = (
    _CHROME_CSS["EDITOR_C"]
    + "".join(f'.paper[data-escala="{n}"] .sheet{{zoom:{n / 100:g}}}' for n in (50, 75, 90, 100, 110, 125, 150))
    + "".join(f"@container pv (max-width:{px}px){{.sheet{{--a:{z:g};--p:{z:g}}}}}" if axis == "w" else f"@container pv (max-height:{px}px){{.sheet{{--p:{z:g}}}}}"
              for axis, px, z in ZOOM_STEPS)
    # spec 029 D6: the provenance drawer (a native popover: no display of ours but open), its hashes selected at one click
    + _CHROME_CSS["EDITOR_C_DRAWER"]
)
_MENU_BTN_CSS = (".menu a.button{justify-content:flex-start}")  # spec 062a T4: the «⋮» menu is on every page: base
_EDITOR_D = _CHROME_CSS["EDITOR_D"] + "\n"


# the whole of the spec 029 editor CSS (its comment above), kept under its old name for the selftest asserts
EDITOR_CSS = _HIDDEN_CSS + _EDITOR_A + _ASA_T_CSS + _EDITOR_B + _ASA_CHIP_CSS + _EDITOR_C + _MENU_BTN_CSS + _EDITOR_D


_DMARCA_CSS = ".dmarca{display:block;max-width:170px;max-height:36px;width:auto;height:auto}"
# Specs 023b, 026: figures of the report. Fixed class names only (findings.TAMANOS), always centered; grande never exceeds the image's own size,
# each size has its own height cap in print (A4 leaves ~265 mm).
# page only (never in downloads): the checked radio under a figure resizes it at once, before saving; :has() outranks .fig.f-*
# The operator's UI fixes of 2026-12 (REQ-RPT-053 back control, REQ-RPT-082 graph nodes): their own constant so the older growth checks still measure theirs.
# Spec 041: the KB pages (search row, entry and form panels, Markdown tables, the mark after an external link). Last, so the older growth checks discount it.
# Spec 027 D11 (T14): «Identidad del reporte» as the mockup draws it: two slots side by side (one column under 480px), the logo in a light framed box
# with «Cambiar» / «Quitar», the open slot taking the whole width (:has; without it the slot just stays narrow and wraps). Existing variables only.
_ID_CSS = _CHROME_CSS["ID_CSS"]
# The file inputs' own button: it styles every `input[type=file]` on the site (Adjuntos, Identidad), not only the report — its own part, in base.
_FILEBTN_CSS = _CHROME_CSS["FILEBTN_CSS"]
_ID_B_CSS = _CHROME_CSS["ID_B_CSS"]
_TAM_CSS = _CHROME_CSS["TAM_CSS"]
_GAL_CSS = _CHROME_CSS["GAL_CSS"]
# Folded sidebar (spec 019b, D10 b): open from 1280px and folded from 960px, unless the gekko_barra cookie chose; the same rules apply to both ways in.




_FOLD_CSS = ("@media(min-width:960px) and (max-width:1279px){" + fold_css(":root:not(.barra-abierta)") + "}"
        "@media(min-width:960px){" + fold_css(":root.barra-plegada") + "}\n")
# spec 029 D7: the sheet at its real width fits the panel by @container steps (the same in Chromium and Firefox, which takes no calc() of lengths in zoom):
# ("w", px, z) = a content box at most px wide takes z (it fits a Carta sheet, the wider, with 2 px to spare); ("h", px, z) = the page mode also takes z
# when the box is at most px high (an A4 page, the taller). Each step is 0.9 of the one before; the last matching rule wins, so the page mode gets the smaller.
# spec 062a (T1): the page CSS is assembled from _PARTS, each part labelled with the view that will serve it
# ("base" everywhere until the split). "".join preserves today's order: the join is the CSS of 44d5bcb byte for byte,
# pinned by the REQ-RPT-100 selftest case.
ASA_TACTIL_CSS = "@media(pointer:coarse){.asa{display:none}.asa~details,.asa~.fila-t{margin-left:0}}"  # spec 064a: with a coarse pointer the drag handle is hidden and the row gives its margin back
_REGISTRY_CSS = _CHROME_CSS["REGISTRY_CSS"]

_PARTS: list[tuple[str, str]] = [
    ("base", _SHELL_A),        # fonts, tokens, chrome, index/list/detail/Adjuntos rules up to the coverage block
    ("base", _COV_CSS),        # coverage tables and drawing boxes: Mapa/Grafo/Matriz AND the KB Markdown tables → base
    ("base", _SHELL_B),        # finding tables, detail, assistant, comments, sheet
    ("detail", _REGISTRY_CSS),
    ("report", DOC_CSS),
    ("report", ACCENT_CSS),
    ("report", _DMARCA_CSS),
    ("report", FIGURE_CSS),    # Specs 023b, 026 (their comment above)
    ("report", LIVE_SIZE_CSS), # page only, never in downloads (its comment above)
    ("report", CLIENT_CSS),
    ("analysis", MATRIX_CSS),
    ("base", UI_CSS),          # the operator's UI fixes of 2026-12 (their comment above)
    ("report", _ID_CSS),       # spec 027 D11 «Identidad del reporte» (its comment above)
    ("base", _FILEBTN_CSS),    # every file input's button on the site (its comment above)
    ("report", _ID_B_CSS),
    ("report", _TAM_CSS),
    ("base", _GAL_CSS),
    ("base", _FOLD_CSS),       # folded sidebar, spec 019b D10 b
    ("base", _HIDDEN_CSS),     # spec 029 D7 (its comment above), split by spec 062a T4: shared rules go to base
    ("report", _EDITOR_A),
    ("base", _ASA_T_CSS),
    ("report", _EDITOR_B),
    ("base", _ASA_CHIP_CSS),
    ("report", _EDITOR_C),
    ("base", _MENU_BTN_CSS),
    ("report", _EDITOR_D),
    ("report", ED_TABLE_CSS),
    ("report", FICHA_TBL_CSS),
    ("report", DARK_DOC_CSS),
    ("report", MD_CSS),         # spec 062b: the Markdown block, only with a `markdown` template
    ("report", MD_BAR_CSS),    # spec 062b T6: the format bar of the editor, with the same opt-in
    ("report", RUNNING_CSS),   # spec 063a T4: running header/footer strip, report only
    ("report", PN_CSS),        # spec 063a T4: the page-break marker, report only
    ("report", ASA_TACTIL_CSS),  # spec 064a T5: after _ASA_T_CSS (same specificity, later wins)
    ("library", LIBRARY_CSS),  # spec 065a A8: scoped to library pages; KB pages keep their existing bytes
    ("kb", KB_CSS),            # spec 041, last, so the older growth checks discount it
]
CSS = "".join(_text for _, _text in _PARTS)
if "@@" in CSS:
    raise ValueError("CSS: quedó un marcador sin armar")

# spec 062a (REQ-RPT-100): what each view serves is the "base" parts plus its own, in the one module order.
# The nav of `page()` picks the view; any other nav, or none, is "base". The fixed responses (404, 405, 413,
# «Actualización», the anomalous row) go through `response_headers`/`page` with no view nav: they take "base".
VIEW_PARTS = {"base": ("base",), "detail": ("base", "detail"), "report": ("base", "report"), "analysis": ("base", "analysis"), "kb": ("base", "kb"), "library": ("base", "library", "kb")}
VIEW_CSS = {view: "".join(text for part_view, text in _PARTS if part_view in parts) for view, parts in VIEW_PARTS.items()}
BASE_CSS, REPORT_CSS, ANALYSIS_CSS = VIEW_CSS["base"], VIEW_CSS["report"], VIEW_CSS["analysis"]  # KB_CSS is already the whole "kb" part
NAV_VIEW = {"detalle": "detail", "reporte": "report", "mapa": "analysis", "grafo": "analysis", "matriz": "analysis", "kb": "kb"}


def _sha256_b64(texto: str) -> str:
    return base64.b64encode(hashlib.sha256(texto.encode()).digest()).decode()


def _style_csp(css: str, *extra: str) -> str:
    """Un `'sha256-…'` por cada `<style>` servido: el de `css` y el de cada texto extra (spec 063a: el molde de colores)."""
    hashes = " ".join(f"'sha256-{_sha256_b64(texto)}'" for texto in (css, *extra))
    return (f"default-src 'none'; style-src {hashes}; "
            "font-src data:; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def molde_css(colores: dict) -> str:
    """Spec 063a (REQ-RPT-106): el molde de colores propios, literal desde hexes ya validados; ValueError si la forma no es exacta."""
    if set(colores) != {"lineas", "numeros", "franja"} or any(not isinstance(v, str) or not COLOR_RE.fullmatch(v) for v in colores.values()):
        raise ValueError("molde_css: tres claves exactas (lineas, numeros, franja) con '#rrggbb' en minúscula")
    return f".acento-propio{{--al:{colores['lineas']};--an:{colores['numeros']};--ab:{colores['franja']}}}"


VIEW_CSP = {view: _style_csp(css) for view, css in VIEW_CSS.items()}
CSP = VIEW_CSP["base"]


ATAJO_GUARDAR = ' aria-keyshortcuts="Control+s Meta+s" title="Guardar (Ctrl+S)"'  # spec 064a: the hook PAGE_JS reads for Ctrl+S


PAGE_JS = read_text_asset("page.js")


# spec 064b T4 (plan §3.6, 64B-7): las listas ordenadas del corpus de la hoja que anotó T0 — el fragmento
# sólo dibuja estos elementos y estos atributos, y la única marca `data-*` permitida es `data-pausa` (T3 la pone
# en la raíz cuando la hoja mide menos que `PAUSA_MAX_BYTES`). Sin `id`, sin `href`, sin `on*`, sin `style`.
FRAGMENTO_ELEMENTOS = ("article", "b", "blockquote", "br", "code", "dd", "div", "dl", "dt", "em", "figcaption", "figure",
                       "h1", "h2", "h3", "h4", "img", "input", "label", "li", "ol", "p", "pre", "section", "span", "strong",
                       "table", "tbody", "td", "th", "thead", "tr", "ul")
FRAGMENTO_ATRIBUTOS = ("alt", "aria-hidden", "aria-label", "checked", "class", "data-pausa", "form", "name", "role", "scope", "src", "type", "value")
FRAGMENTO_IMG = ("data:image/png;base64,", "data:image/jpeg;base64,")

PAGE_JS = (PAGE_JS.replace("@@ELEMENTOS@@", json.dumps(list(FRAGMENTO_ELEMENTOS), ensure_ascii=False))
           .replace("@@ATRIBUTOS@@", json.dumps(list(FRAGMENTO_ATRIBUTOS), ensure_ascii=False))
           .replace("@@IMG@@", json.dumps(list(FRAGMENTO_IMG), ensure_ascii=False))
           .replace("@@TAMANOS@@", json.dumps(list(TAMANOS), ensure_ascii=False))
           .replace("@@SIZE@@", SIZE_FIELD.pattern))
if "@@" in PAGE_JS:
    raise ValueError("PAGE_JS: quedó un marcador sin armar")

def _english_js(source: str) -> str:
    """The same script with its quoted interface texts in English; every other byte stays."""
    for es, en in CATALOG.items():
        source = source.replace(json.dumps(es, ensure_ascii=False), json.dumps(en, ensure_ascii=False))
    return source


PAGE_JS_EN = _english_js(PAGE_JS)
PAGE_JS_EN_HASH = base64.b64encode(hashlib.sha256(PAGE_JS_EN.encode()).digest()).decode()
PAGE_JS_HASH = base64.b64encode(hashlib.sha256(PAGE_JS.encode()).digest()).decode()
CSP_JS = CSP + f"; script-src 'sha256-{PAGE_JS_HASH}'"
VIEW_CSP_JS = {view: csp + f"; script-src 'sha256-{PAGE_JS_HASH}'" for view, csp in VIEW_CSP.items()}


def response_headers(ctx: Ctx, identify: bool = True, csp: str = CSP) -> list[tuple[str, str]]:
    # same-origin, not no-referrer: with no-referrer the browser sends `Origin: null` on the page's own form POSTs and REQ-RPT-084 refuses them
    headers = [("Content-Type", "text/html; charset=utf-8"), ("Content-Security-Policy", csp),
               ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "same-origin"), ("Cache-Control", "no-store")]
    if identify:
        headers.append(("X-Gekko-Report", f"{root_id(ctx.root)}.{ctx.loaded_hash[:12]}"))
    return headers


CSP_FIJA = "default-src 'none'; frame-ancestors 'none'"


def bare(ctx: Ctx, code: int, ctype: str = "text/plain; charset=utf-8", body: bytes = b"") -> Response:
    headers = response_headers(ctx, csp=CSP_FIJA)
    headers[0] = ("Content-Type", ctype)
    headers.append(("Cross-Origin-Resource-Policy", "same-origin"))
    return code, headers, body


def fixed(code: int, ctx: Ctx, identify: bool = True) -> Response:
    """Error page with a fixed body: no ledger data, no workspace name, no echo of the request.
    identify=False also drops X-Gekko-Report: a refused peer must not learn which program this is."""
    body = f"<!doctype html><html lang=\"{LANGUAGE.get()}\"><meta charset=\"utf-8\"><title>{code}</title><p>{code} {HTTPStatus(code).phrase}</p></html>"
    return code, response_headers(ctx, identify), body.encode()


GEAR = ('<svg class="gear" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" focusable="false"><path d="M19.14 12.94c.04-.3.06-.61.06-.94 '
        '0-.32-.02-.64-.07-.94l2.03-1.58a.5.5 0 0 0 .12-.61l-1.92-3.32a.5.5 0 0 0-.61-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54a.49.49 0 0 0-.48-.41h-3.84'
        'a.49.49 0 0 0-.48.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96a.5.5 0 0 0-.61.22L2.74 8.87a.5.5 0 0 0 .12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94'
        'l-2.03 1.58a.5.5 0 0 0-.12.61l1.92 3.32c.12.22.37.29.61.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.48-.41l.36-2.54'
        'c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .61-.22l1.92-3.32a.5.5 0 0 0-.12-.61l-2.03-1.58zM12 15.6a3.6 3.6 0 1 1 0-7.2 3.6 3.6 0 0 1 0 7.2z"/></svg>')


THEME_CHOICES = (("auto", "Automático"), ("claro", "Claro"), ("oscuro", "Oscuro"))


def theme_form(ctx: Ctx) -> str:
    active = ctx.theme or "auto"
    buttons = "".join(f'<button type="submit" name="tema" value="{value}" aria-pressed="{"true" if value == active else "false"}">{T(label)}</button>'
                      for value, label in THEME_CHOICES)
    return f'<form class="seg" method="post" action="/tema"><input type="hidden" name="volver" value="{esc(ctx.back)}">{buttons}</form>'


def language_form(ctx: Ctx) -> str:
    buttons = "".join(f'<button type="submit" name="idioma" value="{value}" lang="{value}" aria-pressed="{"true" if value == LANGUAGE.get() else "false"}">{label}</button>'
                      for value, label in (("es", "Español"), ("en", "English")))
    return f'<form class="seg" method="post" action="/idioma"><input type="hidden" name="volver" value="{esc(ctx.back)}">{buttons}</form>'


def settings_menu(ctx: Ctx, stale: bool) -> str:
    full_notice = f'<p class="update-notice">{T("Hay código nuevo en disco: pulsa «Buscar actualizaciones».")}</p>' if stale else ""
    return (f'<details class="settings"><summary aria-label="{T("Ajustes")}" title="{T("Ajustes")}">' + GEAR + '</summary><div class="menu">'
            f'<div class="menu-group"><div class="label">{T("Tema")}</div>{theme_form(ctx)}</div>'
            f'<div class="menu-group"><div class="label">{T("Idioma")}</div>{language_form(ctx)}</div>'
            f'<div class="menu-group"><div class="label">{T("Módulo")}</div>{full_notice}'
            f'<form method="post" action="/actualizar"><button type="submit">{T("Buscar actualizaciones")}</button></form></div></div></details>')


SPRITE = ('<svg class="sprite" width="0" height="0" aria-hidden="true" focusable="false">' + "".join(f'<symbol id="i-{k}" viewBox="0 0 24 24">{v}</symbol>' for k, v in {
    "grid": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    "shield": '<path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.500 7-10V6z"/><path d="m9 12 2 2 4-4"/>',
    "file": '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
    "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "download": '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    "circle-check": '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "alert": '<path d="M12 4 3 20h18z"/><path d="M12 10v4M12 17h.010"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    "left": '<path d="M19 12H5M11 6l-6 6 6 6"/>',
    "pencil": '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="m13.500 6.500 4 4"/>',
    "trash": '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
    "image": '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="1.5"/><path d="m21 16-5-5-8 9"/>',
    "fingerprint": '<path d="M12 11v3c0 3-1 5-2 7M8 15c0-3 1-4 1-4a3 3 0 0 1 6 0c0 4-1 7-2 9M5 12a7 7 0 0 1 14 0c0 2 0 4-1 6M7 6a7 7 0 0 1 5-1"/>',
    "eye": '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    "layers": '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
    "expand": '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
    "library": '<path d="M3 4v16M7 4v16M11 7v13M15 4l6 16"/>',
    "book": '<path d="M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5z"/><path d="M5 19.5A1.5 1.5 0 0 0 6.5 21H19M9 7h6"/>'}.items()) + '</svg>')


def is_library_page(back: str) -> bool:
    path, _, query = back.partition("?")
    return (path == "/biblioteca" or path.startswith("/biblioteca/")
            or re.fullmatch(r"/w/[^/]+/(?:biblioteca(?:/.*)?|f/[1-9][0-9]{0,9}/biblioteca)", path) is not None
            or (re.fullmatch(r"/w/[^/]+/f/[1-9][0-9]{0,9}", path) is not None
                and re.search(r"(?:^|&)biblioteca=[0-9a-f]{16}(?:&|$)", query) is not None))


TOP_ICONS = {"grafo": "expand", "mapa": "eye", "matriz": "fingerprint", "galeria": "image", "reporte": "file"}


def top_icon(workspace: str | None, nav: str, back: str) -> str:
    """The section's icon for the top bar tile: the same one its sidebar item carries."""
    if nav == "kb":
        return "library" if is_library_page(back) else "book"
    return TOP_ICONS.get(nav) or ("shield" if workspace else "grid")


def sidebar(workspace: str | None, nav: str = "", back: str = "/") -> str:
    here = ' aria-current="page"'
    link = lambda href, initial, label, current: (f'<a class="nav-item" href="{href}"{here if current else ""}>'
                                                 f'<span class="ni" aria-hidden="true">{ico(initial)}</span><span class="nl">{label}</span></a>')
    # Inside a workspace the way back to the index is its own control above the box, not a nav item next to «Hallazgos» (it was clicked by mistake).
    switch = (f'<a class="ws-back" href="/"><span class="ni" aria-hidden="true">{ico("left")}</span><span class="nl"><span class="sr">{T("Volver a ")}</span>Workspaces</span></a>'
              f'<div class="ws-switch"><span class="overline">{T("Workspace actual")}</span><span class="ws-name">{esc(workspace)}</span></div>'
              if workspace else "")
    findings = (link(f"/w/{esc(workspace)}/", "shield", T("Hallazgos"), nav not in ("reporte", "galeria", "mapa", "grafo", "matriz", "kb"))
                + link(f"/w/{esc(workspace)}/grafo", "expand", T("Grafo"), nav == "grafo")
                + link(f"/w/{esc(workspace)}/mapa", "eye", T("Mapa"), nav == "mapa")
                + link(f"/w/{esc(workspace)}/matriz", "fingerprint", T("Matriz"), nav == "matriz")
                + link(f"/w/{esc(workspace)}/galeria", "image", T("Adjuntos"), nav == "galeria")
                + link(f"/w/{esc(workspace)}/reporte", "file", T("Reporte"), nav == "reporte")
                if workspace else "")
    toggle = (f'<form class="bar-form" method="post" action="/barra"><input type="hidden" name="volver" value="{esc(back)}">'
              f'<button class="bar-fold" type="submit" name="barra" value="plegada"><span aria-hidden="true">«</span> <span class="bar-t">{T("Plegar barra")}</span></button>'
              f'<button class="bar-unfold" type="submit" name="barra" value="abierta"><span aria-hidden="true">»</span><span class="sr">{T("Desplegar barra")}</span></button></form>')
    library_active = nav == "kb" and is_library_page(back)
    kb_active = nav == "kb" and not library_active
    return ('<aside class="sidebar"><a class="brand" href="/"><span class="brand-logo" aria-hidden="true"></span><span class="brand-mark" aria-hidden="true"></span>'
            f'<span class="sr">{T("GEKKO · REPORTES")}</span></a>'
            f'{switch}<nav class="nav" aria-label="{T("Secciones")}"><span class="overline">{T("Navegación")}</span>'
            f'{findings or link("/", "grid", "Workspaces", nav != "kb")}</nav>'
            f'<nav class="nav" aria-label="{T("Conocimiento")}"><span class="overline">{T("Conocimiento")}</span>{link(f"/w/{esc(workspace)}/kb" if workspace else "/kb", "book", "KB", kb_active)}'
            f'{link(f"/w/{esc(workspace)}/biblioteca" if workspace else "/biblioteca", "library", T("Biblioteca"), library_active)}</nav>'
            f'{toggle}<p class="side-foot">{T("Ledger local · 127.0.0.1")}</p></aside>')


FAVICON = f'<link rel="icon" type="image/png" href="data:image/png;base64,{BRAND_PNG["isotipo-oscuro"]}">'


def page(ctx: Ctx, title: str, crumbs: list[tuple[str, str | None]], body: str, refresh: str = "",
         workspace: str | None = None, nav: str = "", script: bool = False, head: tuple[str, str] = ("", ""),
         colores: dict | None = None, conecta: tuple[str, ...] = ()) -> Response:
    """`head` (spec 029): the report page's `<h1>` under the breadcrumb and its actions before the gear, all in the one bar."""
    trail = " / ".join(f'<a href="{href}">{esc(label)}</a>' if href else f'<span aria-current="page">{esc(label)}</span>'
                       for label, href in crumbs)
    stale = code_hash(code_files()) != ctx.loaded_hash
    short_notice = f'<span class="update-notice" role="status">{T("código nuevo")}</span>' if stale else ""
    meta = f'<meta http-equiv="refresh" content="{esc(refresh)}">' if refresh else ""
    classes = [*([THEME_CLASS[ctx.theme]] if ctx.theme in THEME_CLASS else []), *([f"barra-{ctx.bar}"] if ctx.bar else [])]
    theme_class = f' class="{" ".join(classes)}"' if classes else ""
    view = "library" if nav == "kb" and is_library_page(ctx.back) else NAV_VIEW.get(nav, "base")
    if colores:  # spec 063a (REQ-RPT-106): un segundo <style> con el molde, y la CSP con los dos hashes
        molde = molde_css(colores)
        styles, csp = f"<style>{VIEW_CSS[view]}</style><style>{molde}</style>", _style_csp(VIEW_CSS[view], molde)
    else:
        styles, csp = f"<style>{VIEW_CSS[view]}</style>", (VIEW_CSP_JS[view] if script else VIEW_CSP[view])
    if colores and script:
        csp += f"; script-src 'sha256-{PAGE_JS_HASH}'"
    if conecta:  # spec 064b T5 (plan §3.3): `connect-src` sólo en las páginas del editor, con el host literal del control de Host
        for ruta in conecta:
            if not (_core.FRAGMENT_PATH.fullmatch(ruta) or _core.CAPTURE_PATH.fullmatch(ruta)):
                raise ValueError(f"la ruta de `connect-src` no es la del fragmento ni la de la captura: {ruta!r}")
        csp += "; connect-src " + " ".join(f"http://127.0.0.1:{ctx.port}{ruta}" for ruta in conecta)
    page_js = PAGE_JS
    if LANGUAGE.get() == "en":
        page_js, csp = PAGE_JS_EN, csp.replace(PAGE_JS_HASH, PAGE_JS_EN_HASH)
    doc = (f'<!doctype html><html lang="{LANGUAGE.get()}"{theme_class}><head><meta charset="utf-8"><title>{T("{title} · Gekko reportes", title=esc(title))}</title>{FAVICON}{meta}'
           f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light">'
           f'{styles}</head><body>{SPRITE}<div class="app">{sidebar(workspace, nav, ctx.back)}<div class="shell">'
           f'<header class="top"><a class="top-brand" href="/" aria-label="{T("GEKKO · reportes")}"><span class="brand-logo" aria-hidden="true"></span></a>'
           + (f'<span class="top-ico" aria-hidden="true">{ico(top_icon(workspace, nav, ctx.back))}</span>'
              f'<div class="top-t"><nav class="crumbs" aria-label="{T("Ruta")}">{trail}</nav>{head[0]}</div>' if head[0] else f'<nav class="crumbs" aria-label="{T("Ruta")}">{trail}</nav>')
           + f'<div class="top-end">{head[1]}{short_notice}{settings_menu(ctx, stale)}</div></header>'
           f'<main>{body}</main></div></div>{f"<script>{page_js}</script>" if script else ""}</body></html>')
    headers = response_headers(ctx, csp=csp)
    if view == "detail":
        headers.append(("X-DNS-Prefetch-Control", "off"))
    return 200, headers, doc.encode("utf-8", errors="replace")


def fmt_time(mtime: float | None) -> str:
    if mtime is None:
        return "—"
    try:
        return datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, OSError):  # an absurd mtime must not take the page down
        return "—"


def ago(mtime: float | None, now: float | None = None) -> str:
    """Coarse age for the index; the exact UTC stays in the cell's `title`."""
    if fmt_time(mtime) == "—":
        return "—"
    seconds = (time.time() if now is None else now) - mtime
    for size, age in ((86400, "hace {n} d"), (3600, "hace {n} h"), (60, "hace {n} min")):
        if seconds >= size:
            return T(age, n=int(seconds // size))
    return T("recién")


def index_row(name: str, led: Ledger, pending: int) -> str:
    def num(label: str, value: int, tone: str) -> str:
        if led.error:
            return f'<td class="ws-n ws-zero" data-k="{label}">—</td>'
        return f'<td class="ws-n {tone if value else "ws-zero"}" data-k="{label}">{value}</td>'
    marks = ""
    if led.error:
        marks = f'<span class="workspace-alert">{esc(led.error)}</span>'
        if led.can_migrate:
            marks += (f'<a class="ws-migrate" href="/w/{esc(name)}/migrar" '
                      f'aria-label="{T("Migrar ahora · {name}", name=esc(name))}">{T("Migrar ahora")}</a>')
    elif led.bad:
        marks = f'<span class="workspace-alert">{T("Ledger con {n} línea(s) rotas", n=len(led.bad))}</span>'
    pct = round(100 * led.confirmed / led.total) if led.total else 0
    confirmed = (num(T("Confirmados"), 0, "") if led.error else
                 f'<td><progress max="{max(led.total, 1)}" value="{led.confirmed}">{pct}%</progress>'
                 f'<span class="ws-n{"" if led.total else " ws-zero"}" data-k="{T("Confirmados")}">{led.confirmed}/{led.total}</span></td>')
    return (f'<tr><td><a class="finding-title" href="/w/{esc(name)}/">{esc(name)}</a>{marks}</td>'
            + num(T("Críticos"), led.count_severity("critical"), "sev-critical") + num(T("Altos"), led.count_severity("high"), "sev-high")
            + num(T("Por validar"), pending, "st-needs-validation")
            + confirmed
            + f'<td class="change-cell"><time title="{fmt_time(led.mtime)}">{ago(led.mtime)}</time></td>'
            f'<td class="go" aria-hidden="true">{ico("arrow")}</td></tr>')


def index_page(ctx: Ctx, query: dict[str, list[str]] | None = None) -> Response:
    query = query or {}
    q = query.get("q", [""])[0][:200]
    only_pending = query.get("pendientes", [""])[0] == "1"
    installation = cache(cut.status)
    entries = [(name, led, sum(1 for _, r in led.rows if r.get("status") == "needs_validation"))
               for name, led in ((name, _core.read_ledger(ctx.root, name, installation=installation)) for name in _core.discover(ctx.root))]
    entries.sort(key=lambda e: (e[1].mtime is None, -(e[1].mtime or 0), e[0]))
    shown = [e for e in entries if q.casefold() in e[0].casefold() and (e[2] or not only_pending)]
    with_pending = sum(1 for e in entries if e[2])
    form = ('<form class="filters ws-filters" method="get" action="/"><div class="search-field">'
            f'<label class="sr" for="q">{T("Buscar workspace")}</label><div class="searchbox">{ico("search")}'
            f'<input id="q" name="q" type="search" maxlength="200" placeholder="{T("Nombre del workspace")}" value="{esc(q)}" autofocus></div></div>'
            + ('<input type="hidden" name="pendientes" value="1">' if only_pending else "")
            + f'<button class="secondary" type="submit">{T("Buscar")}</button>'
            + ("" if only_pending or not with_pending else
               f'<a class="filter-clear" href="/?{esc(urlencode({"q": q, "pendientes": "1"}))}">{T("Solo con pendientes ({n})", n=with_pending)}</a>')
            + (f'<a class="filter-clear" href="/">{T("Limpiar filtros")}</a>' if q or only_pending else "") + '</form>')
    if not entries:
        content = f'<p class="empty-state">{T("No hay workspaces.")}</p>'
    elif not shown:
        content = form + f'<p class="empty-state">{T("Ningún workspace coincide con ese filtro.")}</p>'
    else:
        content = (form + '<table class="ws-table"><caption class="sr">Workspaces</caption><thead><tr><th scope="col">Workspace</th>'
                   f'<th scope="col">{T("Críticos")}</th><th scope="col">{T("Altos")}</th><th scope="col">{T("Por validar")}</th><th scope="col">{T("Confirmados")}</th>'
                   f'<th scope="col">{T("Último cambio")}</th><th scope="col"><span class="sr">{T("Abrir")}</span></th></tr></thead><tbody>'
                   + "".join(index_row(*e) for e in shown) + '</tbody></table>')
    count = T("{n} de {total}", n=len(shown), total=len(entries)) if q or only_pending else str(len(entries))
    summary = T("{n} workspace", n=count) if len(entries) == 1 else T("{n} workspaces", n=count)
    unreadable = sum(1 for _, led, _ in entries if led.error)
    if unreadable:
        summary += " · " + T("{n} sin lectura", n=unreadable)
    if unreadable < len(entries):
        total = sum(e[2] for e in entries)
        summary += " · " + (T("{n} hallazgo por validar", n=total) if total == 1 else T("{n} hallazgos por validar", n=total)) \
            + (T(" en registros leídos") if unreadable else "")
    # No auto-refresh while a search is active: reloading would wipe a query being refined (REQ-RPT-001).
    head_left = f'<h1>Workspaces</h1><p class="top-meta">{summary}</p>'
    return page(ctx, "Workspaces", [("Workspaces", None)],
                f'<section class="panel" aria-label="Workspaces">{content}</section>',
                refresh="" if q else "15", head=(head_left, ""))


MIGRATION_ERRORS = (io_safe.Refusal, postgres.StoreError, OSError, ValueError, RecursionError)


def migration_problem(ctx: Ctx, name: str, exc: BaseException) -> Response:
    cause = exc.kind if isinstance(exc, io_safe.Refusal) else getattr(exc, "code", None)
    if cause == "source_changed":
        message = T("El espacio, el registro o la instalación cambió. Volvé a revisar antes de confirmar.")
    elif cause in {"migration_source", "migration_reference", "migration_cycle", "not_regular", "too_large"}:
        message = T("Revisá el archivo JSONL y su procedencia. El registro no pasó la validación.")
    elif cause in {"cut_inconsistent", "another_cut_pending", "restore_incomplete", "destination_is_restore"}:
        message = T("Hay una migración o restauración incompleta. Verificá su estado antes de reanudarla.")
    elif cause == "not_pending":
        message = T("El registro ya está activo. Consultá los recuentos en el índice.")
    else:
        message = T("No se pudo verificar la activación. Revisá el índice y el servicio con ./setup.sh --postgres-status.")
    body = (f'<h1>{T("Migración · {name}", name=esc(name))}</h1><p class="notice" role="alert">{esc(message)}</p>'
            f'<a href="/">{T("Volver al índice")}</a>')
    if cause != "not_pending":
        body += f' · <a href="/w/{esc(name)}/migrar">{T("Volver a revisar")}</a>'
    _, headers, content = page(ctx, T("Revisar migración"), [("Workspaces", "/"), (name, None)], body)
    return 409, headers, content


def migration_page(ctx: Ctx, name: str) -> Response:
    try:
        preview = cut.check(ctx.root, name, review=True)
    except MIGRATION_ERRORS as exc:
        return migration_problem(ctx, name, exc)
    revision = preview["review"]
    token = _core.ticket(ctx, "migrar", name, revision)
    origin = (T("Sin registro previo. Se creará un registro vacío.") if preview["source"] == "new" else
              T("Archivo JSONL previo. El original quedará como copia privada con los mismos permisos."))
    body = (f'<section class="panel migration" aria-labelledby="review-title"><h1 id="review-title">{T("Migrar {name} a PostgreSQL", name=esc(name))}</h1>'
            f'<p>{origin}</p><p>{T("Registros a importar")} · <strong>{preview["rows"]}</strong></p>'
            f'<p>{T("Los hallazgos y el buzón de este espacio usarán PostgreSQL. La sesión actual de Pi se conserva.")}</p>'
            f'<form method="post" action="/w/{esc(name)}/migrar">'
            f'<input type="hidden" name="revision" value="{revision}"><input type="hidden" name="ficha" value="{token}">'
            f'<a class="button button-secondary" href="/">{T("Cancelar")}</a>'
            f'<button type="submit" name="confirmar" value="migrar">{T("Confirmar migración")}<span class="sr">{T(" de {name}", name=esc(name))}</span></button>'
            '</form></section>')
    return page(ctx, T("Migrar {name}", name=name), [("Workspaces", "/"), (T("Revisar migración"), None)], body)


def post_migration(ctx: Ctx, name: str, body: bytes, content_type: str) -> Response:
    if content_type.partition(";")[0].strip().lower() != "application/x-www-form-urlencoded":
        return fixed(415, ctx)
    try:
        form = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=3)
    except ValueError:
        return fixed(400, ctx)
    if set(form) != {"revision", "ficha", "confirmar"} or form["confirmar"] != ["migrar"]:
        return fixed(400, ctx)
    revision = form["revision"][0]
    if not re.fullmatch(r"[a-f0-9]{64}", revision) or not _core.ticket_ok(ctx, form["ficha"][0], "migrar", name, revision):
        return fixed(403, ctx)
    try:
        cut.activate(ctx.root, name, None, review=revision)
    except MIGRATION_ERRORS as exc:
        return migration_problem(ctx, name, exc)
    return 303, response_headers(ctx) + [("Location", "/")], b""


def filter_rows(rows: list[tuple[int, dict]], q: str, sev: str, status: str = "") -> list[tuple[int, dict]]:
    needle = q.casefold()
    keep = []
    for n, r in rows:
        if sev and r.get("severity") != sev:
            continue
        if status and r.get("status") != status:
            continue
        if needle and not any(needle in text(r.get(f)).casefold() for f in ("title", "target", "cwe", "cve")):
            continue
        keep.append((n, r))
    return keep


def sort_rows(rows: list[tuple[int, dict]]) -> list[tuple[int, dict]]:
    newest_first = sorted(rows, key=lambda nr: text(nr[1].get("updated")), reverse=True)
    return sorted(newest_first, key=lambda nr: -severity_rank(nr[1]))


def list_row(name: str, n: int, r: dict) -> str:
    severity = sev_pill(r)
    title = (f'<div class="finding-title-line"><span class="finding-id mono">{dash(r.get("id"))}</span>'
             f'<a class="finding-title" href="/w/{esc(name)}/f/{n}">{dash(r.get("title"))}</a></div>')
    target = f'<span class="target-inline">{dash(r.get("target"))}</span>'
    return (f'<tr><td class="finding-cell">{title}{target}</td><td class="severity-cell">{severity}</td>'
            f'<td class="state-cell"><span class="mobile-severity">{severity}</span>{status_pill(r)}</td>'
            f'<td class="target-cell">{dash(r.get("target"))}</td>'
            f'<td class="change-cell"><time title="{dash(r.get("updated"))}">{short_date(r.get("updated"))}</time></td><td class="go" aria-hidden="true">{ico("arrow")}</td></tr>')


def safe_list_row(name: str, n: int, r: dict) -> str:
    try:
        return list_row(name, n, r)
    except Exception:  # one unrenderable row must not take the list down
        return f'<tr><td colspan="6"><span class="row-warning">{T("Línea {n} del ledger: no se pudo mostrar esta fila", n=n)}</span></td></tr>'


def bad_line_notice(n: int, line: str) -> str:
    message = T("Línea {n} del ledger: fila ilegible o incompatible (<code>{line}</code>). El ledger no admite "
                "altas nuevas ni <code>render</code> hasta que se repare esta línea.", n=n, line=esc(line))
    return f'<div class="notice" role="alert">{message}</div>'


def locate_workspace(ctx: Ctx, name: str) -> tuple[Response | None, Path, Ledger]:
    """The workspace a write targets, or the 404/409 that stops it: a linked workspace or a ledger that is not a regular file never writes."""
    ledger_path = ctx.root / "engagements" / name / "findings.jsonl"
    empty = Ledger([], [], None)
    if name not in _core.discover(ctx.root):
        return fixed(404, ctx), ledger_path, empty
    if ledger_path.parent.is_symlink():
        return fixed(409, ctx), ledger_path, empty
    ledger = _core.read_ledger(ctx.root, name)
    if ledger.error:  # not regular since the lstat, unreadable or over the cap
        return fixed(409, ctx), ledger_path, ledger
    return None, ledger_path, ledger


def locate_row(ctx: Ctx, name: str, line: str) -> tuple[Response | None, Path, Ledger, dict]:
    """The row a write action targets, or the 404/409 that stops it. Shared by every POST that writes."""
    if not LINE_RE.fullmatch(line):
        return fixed(404, ctx), ctx.root / "engagements" / name / "findings.jsonl", Ledger([], [], None), {}
    error, ledger_path, ledger = locate_workspace(ctx, name)
    if error:
        return error, ledger_path, ledger, {}
    row = dict(ledger.rows).get(int(line))
    if row is None:
        return fixed(404, ctx), ledger_path, ledger, {}
    return None, ledger_path, ledger, row


def derived_cell(name: str, value, parent_line: int | None, mark: str) -> str:
    """A `derived_from` value as the page shows it: linked to the parent's detail when it resolved, with the reason when not."""
    shown = esc(clip(value)) if isinstance(value, str) else "—"
    if parent_line is not None:
        return f'<a href="/w/{esc(name)}/f/{parent_line}">{shown}</a>'
    return f'{shown} <span class="signal-warning">{T(mark)}</span>'


def update_page(ctx: Ctx, message: str, refresh: str = "") -> Response:
    return page(ctx, T("Actualización"), [("Workspaces", "/"), (T("Actualización"), None)],
                f'<h1>{T("Actualización")}</h1><p role="status">{message}</p><p><a href="/">{T("Volver al índice")}</a></p>', refresh)


def post_update(ctx: Ctx) -> Response:
    files = code_files()
    disk = code_hash(files)
    if disk == ctx.loaded_hash:
        return update_page(ctx, T("El módulo está al día: el código en disco es el que está cargado."))
    for f in files:
        try:
            data = f.read_bytes()
            if f.suffix == ".py":  # the static/ assets are not Python: they only have to be readable
                compile(data, str(f), "exec")  # builtin: py_compile would write .pyc files
        except (SyntaxError, ValueError, OSError) as e:
            return update_page(ctx, T("No se actualizó: {file} no compila ({error}). Sigue el código anterior.", file=esc(f.name), error=esc(str(e))))
    ctx.restart.set()
    query = urlencode({"esperada": disk, "raiz": root_id(ctx.root)})
    return update_page(ctx, T("Recarga solicitada. Esperando el código local…"), refresh=f"2;url=/actualizar?{query}")


def get_update(ctx: Ctx, query: str) -> Response:
    values = parse_qs(query)
    expected = values.get("esperada", [""])[0]
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        return fixed(404, ctx)
    if values.get("raiz", [""])[0] != root_id(ctx.root):
        return update_page(ctx, T("El puerto responde desde otra copia. La recarga de este árbol no está verificada."))
    if ctx.loaded_hash != expected:
        return update_page(ctx, T("El módulo todavía no sirve la revisión solicitada."))
    return update_page(ctx, T("Código local recargado."))


def theme_cookie(headers: dict[str, str]) -> str:
    """The chosen theme from the Cookie header; only the exact values claro/oscuro count, anything else is no choice."""
    m = THEME_COOKIE_RE.search(headers.get("cookie", ""))
    return m[1] if m else ""


def post_barra(ctx: Ctx, body: bytes) -> Response:
    form = parse_qs(body.decode("utf-8", errors="replace"))
    chosen = form.get("barra", [""])[0]
    headers = response_headers(ctx) + [("Location", safe_back(form.get("volver", ["/"])[0]))]
    if chosen in ("plegada", "abierta"):
        headers.append(("Set-Cookie", f"{BAR_COOKIE}={chosen}; Path=/; SameSite=Strict; HttpOnly; Max-Age=31536000"))
    return 303, headers, b""


def post_theme(ctx: Ctx, body: bytes) -> Response:
    form = parse_qs(body.decode("utf-8", errors="replace"))
    chosen = form.get("tema", [""])[0]
    attrs = "Path=/; SameSite=Strict; HttpOnly"
    cookie = (f"{THEME_COOKIE}={chosen}; {attrs}; Max-Age=31536000" if chosen in THEME_CLASS
              else f"{THEME_COOKIE}=; {attrs}; Max-Age=0")
    headers = response_headers(ctx) + [("Location", safe_back(form.get("volver", ["/"])[0])), ("Set-Cookie", cookie)]
    return 303, headers, b""


def post_language(ctx: Ctx, body: bytes) -> Response:
    form = parse_qs(body.decode("utf-8", errors="replace"))
    chosen = form.get("idioma", [""])[0]
    headers = response_headers(ctx) + [("Location", safe_back(form.get("volver", ["/"])[0]))]
    if chosen in ("es", "en"):
        headers.append(("Set-Cookie", f"{LANG_COOKIE}={chosen}; Path=/; SameSite=Strict; HttpOnly; Max-Age=31536000"))
    return 303, headers, b""


def shot_img(name: str, number: int, entry) -> str:
    """The only <img> of a capture: its path is built from the validated hash and type, `alt` is a fixed ordinal."""
    return f'<img src="/w/{esc(name)}/galeria/{entry.sha256}.{IMAGE_EXT[entry.mime]}" alt="{T("Captura {n}", n=number)}" loading="lazy">'


def too_big(ctx: Ctx, limit: int) -> Response:
    body_text = f'<h1>{T("Pedido demasiado grande")}</h1><p role="alert">{T("El máximo es {limit} bytes.", limit=limit)}</p>'
    return 413, response_headers(ctx), page(ctx, T("Pedido demasiado grande"), [], body_text)[2]
