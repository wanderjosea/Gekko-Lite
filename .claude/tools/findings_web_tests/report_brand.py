"""Rendering with custom templates and branding in every report format."""
from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import html
import html.parser
import json
import re
from urllib.parse import parse_qs, urlsplit

from findings import (
    BUILTIN, Plantilla, TEMPLATES_DIR, _CODE_SPAN, brand_root, load_brands, load_templates, render_report,
    report_model, save_brand, validate_template,
)
from findings_fixtures import SELFTEST_MARCA, SELFTEST_TEMPLATE, selftest_jpeg, selftest_png
from findings_web_pkg.chrome import (
    ACCENT_CLASS, ACCENT_CSS, BRAND_PNG, CSP, CSS, PAGE_JS, PAGE_JS_HASH, REPORT_CSS, VIEW_CSP_JS,
)
from findings_web_pkg.core import esc, read_ledger
from findings_web_pkg.report_views import (
    DOWNLOAD_CSS, DOWNLOAD_CSS_BY_ACCENT, DOWNLOAD_CSS_HASHES, GEKKO_LOGO_URL, download_css, print_csp,
    read_draft, report_body_for, report_html, report_route, save_draft,
)

from .markup import form_with, without_identity
from .support import conecta_reporte, make_workspace, urlencode_seq


def check_template_text(ok, tmp, ctx, request) -> None:
    urlencode = urlencode_seq
    # ---- REQ-RPT-056: hostile template text stays inert in every web representation
    t10_dir = tmp / "t10-templates"
    t10_dir.mkdir()
    for builtin in BUILTIN:
        (t10_dir / f"{builtin}.json").write_bytes((TEMPLATES_DIR / f"{builtin}.json").read_bytes())
    t10_data = copy.deepcopy(SELFTEST_TEMPLATE)
    t10_data["etiqueta"] = "Canario seguro"
    hostile_title = 'T10-TITLE-CANARY </style><script>alert(1)</script><img src=x onerror=alert(1)><a href="javascript:x">'
    hostile_class = "T10-CLASS-CANARY <script>class-marker</script></style>"
    t10_data["textos"]["es"]["titulo"] = hostile_title
    t10_data["textos"]["es"]["clasificacion"] = hostile_class
    (t10_dir / "hostil.json").write_text(json.dumps(t10_data, ensure_ascii=False), encoding="utf-8")
    t10_templates, t10_errors = load_templates(t10_dir)
    t10_root = tmp / "t10-report"
    t10_rows = [
        {"id": "T10-F-IN", "title": "Incluido", "severity": "high", "status": "confirmed", "corroboration": "second signal", "target": "lab", "kb": ["T10-KB-CANARY"]},
        {"id": "T10-F-OUT", "title": "Sin corroboración", "severity": "medium", "status": "confirmed", "target": "lab", "kb": ["T10-KB-CANARY"]},
        {"id": "T10-F-HYP", "title": "Hipótesis", "severity": "low", "status": "hypothesis", "target": "lab"},
    ]
    make_workspace(t10_root, "t10", t10_rows)
    t10_ctx = dataclasses.replace(ctx, root=t10_root, templates=t10_dir)
    t10_ledger = read_ledger(t10_root, "t10")
    t10_query = urlencode({"tipo": "hostil", "idioma": "es", "ledger": t10_ledger.digest,
                           "borrador": "ninguno", "plantilla": t10_templates["hostil"].sha256})
    t10_page = request("/w/t10/reporte", "tipo=hostil&idioma=es", use=t10_ctx)
    t10_page_md = request("/w/t10/reporte", "tipo=hostil&idioma=es&vista=md", use=t10_ctx)
    t10_md = request("/w/t10/reporte.md", t10_query, use=t10_ctx)
    t10_html = request("/w/t10/reporte.html", t10_query, use=t10_ctx)
    t10_print = request("/w/t10/reporte.imprimir", t10_query, use=t10_ctx)
    table_only_data = copy.deepcopy(SELFTEST_TEMPLATE)
    table_only_data["secciones"] = [{"titulo": {"es": "Tabla", "en": "Table"},
                                     "hallazgos": {"tabla": ["id", "title", "severity"]}}]
    table_only_raw = json.dumps(table_only_data, ensure_ascii=False).encode()
    table_only_template = Plantilla("tabla-sola", hashlib.sha256(table_only_raw).hexdigest(),
                                    validate_template("tabla-sola", table_only_raw))
    table_only_templates = {**t10_templates, "tabla-sola": table_only_template}
    table_only_rows = [{"id": "TBL-1", "title": "Fila", "severity": "high", "status": "confirmed",
                        "corroboration": "TABLE-CORROBORATION", "impact": "TABLE-IMPACT",
                        "evidence": {"output": "TABLE-OUTPUT", "command": "TABLE-COMMAND"}, "repro": ["TABLE-REPRO"]}]
    table_only_md = render_report(table_only_rows, "en", "tabla-sola", plantillas=table_only_templates)
    table_only_doc = report_html(table_only_rows, "en", "tabla-sola", workspace="table", plantillas=table_only_templates)
    table_root = tmp / "table-report"
    make_workspace(table_root, "table", table_only_rows)
    table_ctx = dataclasses.replace(t10_ctx, root=table_root)
    table_ledger = read_ledger(table_root, "table")
    table_only_draft_sha = read_draft(table_root / "engagements" / "table", "tabla-sola", table_only_templates)[1]
    table_only_print = report_route(table_ctx, "table", "/w/table/reporte.imprimir", urlencode({
        "tipo": "tabla-sola", "idioma": "en", "ledger": table_ledger.digest, "borrador": table_only_draft_sha,
        "plantilla": table_only_template.sha256}), table_only_templates)
    table_canaries = ("TABLE-IMPACT", "TABLE-OUTPUT", "TABLE-COMMAND", "TABLE-REPRO", "TABLE-CORROBORATION")
    short_only_data = copy.deepcopy(table_only_data)
    short_only_data["secciones"][0]["hallazgos"] = {"ficha": "corta", "campos": ["impact"]}
    short_only_raw = json.dumps(short_only_data, ensure_ascii=False).encode()
    short_only_template = Plantilla("ficha-sola", hashlib.sha256(short_only_raw).hexdigest(),
                                     validate_template("ficha-sola", short_only_raw))
    short_only_templates = {**t10_templates, "ficha-sola": short_only_template}
    short_only_md = render_report(table_only_rows, "en", "ficha-sola", plantillas=short_only_templates)
    short_only_doc = report_html(table_only_rows, "en", "ficha-sola", plantillas=short_only_templates)
    ok("REQ-RPT-056", table_only_print[0] == 200
       and table_only_print[2] == table_only_doc.encode()
       and all(canary not in output for canary in table_canaries for output in
               (table_only_md, table_only_doc, table_only_print[2].decode()))
       and "| ID | Title | Severity |" in table_only_md
       and "<table>" in table_only_doc
       and "| ID |" not in short_only_md and "<table>" not in short_only_doc
       and "TABLE-IMPACT" in short_only_md and "TABLE-IMPACT" in short_only_doc,
       "table-only sections expose only their table; short fichas without columns render no default table")
    html_outputs = [t10_page[2].decode(), t10_page_md[2].decode(), t10_html[2].decode(), t10_print[2].decode()]
    attr_values = [value for output in html_outputs for value in re.findall(r'\b(?:href|action)="([^"]*)"', output)]
    style_bodies = [style for output in html_outputs for style in re.findall(r"<style>(.*?)</style>", output, re.S)]
    md_unfenced = re.sub(r"(?ms)^(`{3,})\n.*?^\1\n", "", t10_md[2].decode())
    md_outside_spans = _CODE_SPAN.sub("", md_unfenced)
    builtin_dir = tmp / "t10-builtins"
    builtin_dir.mkdir()
    for builtin in BUILTIN:
        (builtin_dir / f"{builtin}.json").write_bytes((TEMPLATES_DIR / f"{builtin}.json").read_bytes())
    builtin_ctx = dataclasses.replace(t10_ctx, templates=builtin_dir)
    builtin_page = request("/w/t10/reporte", "tipo=tecnico&idioma=es", use=builtin_ctx)[2].decode()
    builtin_page_md = request("/w/t10/reporte", "tipo=tecnico&idioma=es&vista=md", use=builtin_ctx)[2].decode()
    template_canaries = ("T10-TITLE-CANARY", "T10-CLASS-CANARY")
    pinned_script = f"<script>{PAGE_JS}</script>"  # the report pages carry exactly this one script (REQ-RPT-071), the downloads none
    no_active_markup = html_outputs[0].count(pinned_script) == html_outputs[1].count(pinned_script) == 1 and all(not re.search(r"<(?:script|img)\b", output.replace(pinned_script, "", 1) if n < 2 else output, re.I)
                           and not any(re.search(r"\son\w+\s*=", re.sub(r'"[^"]*"', '""', tag), re.I)
                                       for tag in re.findall(r'<(?:[^>"]|"[^"]*")*>', output))
                           and not re.search(r"<a\b[^>]*\bhref=[\"']javascript:", output, re.I)
                           and output.count("</style>") == 1 for n, output in enumerate(html_outputs))
    ok("REQ-RPT-056", not t10_errors and t10_page[0] == t10_page_md[0] == t10_html[0] == t10_print[0] == 200
       and t10_md[0] == 200 and no_active_markup
       and len(re.findall(r"<a\b", t10_page[2].decode())) == len(re.findall(r"<a\b", builtin_page)) + 1
       and len(re.findall(r"<a\b", t10_page_md[2].decode())) == len(re.findall(r"<a\b", builtin_page_md)) + 1
       and "<a " not in t10_html[2].decode() and "<a " not in t10_print[2].decode()
       and all(not any(canary in value for canary in template_canaries) for value in attr_values + style_bodies)
       and all(not any(canary in value for canary in template_canaries) for headers in (t10_page[1], t10_page_md[1], t10_md[1], t10_html[1], t10_print[1]) for value in headers.values())
       and all(token in t10_page[2].decode() and token in t10_page_md[2].decode() for token in ("T10-TITLE-CANARY", "T10-CLASS-CANARY"))
       and not any(token in md_outside_spans for token in ("<script", "<img", "<a ", "</style>"))
       and all(token not in t10_html[2].decode() and token not in t10_print[2].decode() for token in ("<script", "<img", "</style><script"))
       and t10_print[2] == t10_html[2] and all(token in t10_md[2].decode() for token in template_canaries),
       "printable hostile template lines stay escaped in page, preview, Markdown, HTML and print; no canary reaches headers, links, actions or CSS")

    class SheetText(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.depth, self.parts = 0, []
        def handle_starttag(self, tag, attrs):
            classes = dict(attrs).get("class", "").split()
            if not self.depth and tag == "div" and {"preview", "sheet"} <= set(classes):
                self.depth = 1
            elif self.depth and tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}:
                self.depth += 1
        def handle_endtag(self, _tag):
            if self.depth:
                self.depth -= 1
        def handle_data(self, data):
            if self.depth:
                self.parts.append(data)

    sheet_text = SheetText()
    sheet_text.feed(t10_page[2].decode())
    sheet_ids = re.findall(r"T10-F-(?:IN|OUT|HYP)", "".join(sheet_text.parts))
    ok("REQ-RPT-056", set(sheet_ids) == {"T10-F-IN"} and "T10-KB-CANARY" not in "".join(sheet_text.parts),
       "the report sheet contains exactly included finding IDs and never exposes the KB")
    page_without_extra = request("/w/wsname19b/reporte", use=ctx)
    expected_page_csp = (f"default-src 'none'; style-src 'sha256-{base64.b64encode(hashlib.sha256(REPORT_CSS.encode()).digest()).decode()}'; font-src data:; img-src 'self' data:; form-action 'self'; "
                         "base-uri 'none'; frame-ancestors 'none'")
    accent = report_model(t10_rows, "es", "hostil", workspace="t10", plantillas=t10_templates)["accent"]
    accent_download_css = DOWNLOAD_CSS_BY_ACCENT[accent]
    download_hash = DOWNLOAD_CSS_HASHES[accent]
    download_meta = f"default-src &#x27;none&#x27;; style-src &#x27;sha256-{download_hash}&#x27;; img-src data:"
    t10_base_csp = expected_page_csp + f"; script-src 'sha256-{PAGE_JS_HASH}'"
    ok("REQ-RPT-056", VIEW_CSP_JS["report"] == t10_base_csp
       and page_without_extra[1]["content-security-policy"] == t10_base_csp + conecta_reporte(ctx.port, "wsname19b", page_without_extra[2].decode())
       and t10_page[1]["content-security-policy"] == t10_base_csp + conecta_reporte(t10_ctx.port, "t10", t10_page[2].decode())
       and t10_html[1]["content-security-policy"] == CSP
       and t10_print[1]["content-security-policy"] == print_csp(DOWNLOAD_CSS_HASHES[accent])
       and f"<style>{accent_download_css}</style>" in t10_html[2].decode()
       and f"<style>{accent_download_css}</style>" in t10_print[2].decode()
       and download_meta in t10_html[2].decode() and f"sha256-{download_hash}" in t10_html[2].decode()
       and t10_print[2] == t10_html[2],
       "page CSP is invariant with extra templates and matches the report view's CSS hash; download and print CSP/style hashes match their fixed CSS")
    review_notices = ("Documento sujeto a revisión", "Document subject to review", "doc-note")
    notice_cases = [report_html([], lang, tipo, plantillas=t10_templates) for tipo in t10_templates for lang in ("es", "en")]
    ok("REQ-RPT-056", all(not any(n in output for n in review_notices) for output in notice_cases)
       and "doc-note" not in CSS and "doc-note" not in DOWNLOAD_CSS,
       "no valid template carries the fixed review notice in standalone HTML, and no .doc-note rule remains (spec 027 D8)")
    unvalidated_text = '<script>x</script>&"'
    escaped_unvalidated_text = "&lt;script&gt;x&lt;/script&gt;&amp;&quot;"
    unvalidated_data = copy.deepcopy(SELFTEST_TEMPLATE)
    unvalidated_data["etiqueta"] = unvalidated_text
    def poison_strings(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str):
                    value[key] = unvalidated_text
                else:
                    poison_strings(item)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, str):
                    value[index] = unvalidated_text
                else:
                    poison_strings(item)
    poison_strings(unvalidated_data["textos"])
    unvalidated_templates = {**t10_templates, "sin-validar": Plantilla("sin-validar", "0" * 64, unvalidated_data)}
    unvalidated_response = report_route(t10_ctx, "t10", "/w/t10/reporte", "tipo=sin-validar&idioma=es", unvalidated_templates)
    unvalidated_page = unvalidated_response[2].decode()
    unvalidated_body = report_body_for(t10_rows, "es", "sin-validar", workspace="t10", plantillas=unvalidated_templates)
    unvalidated_html = report_html(t10_rows, "es", "sin-validar", workspace="t10", plantillas=unvalidated_templates)
    ok("REQ-RPT-056", unvalidated_response[0] == 200
       and all(unvalidated_text not in output and escaped_unvalidated_text in output
               for output in (unvalidated_page, unvalidated_body, unvalidated_html)),
       "even an unvalidated Plantilla passed directly to the page and report renderers escapes etiqueta and textos")


def check_branded_documents(ok, tmp, ctx, request, post) -> None:
    root = ctx.root
    urlencode = urlencode_seq
    # ---- REQ-RPT-058: branded reports, per-document CSS, preview image and isolation
    marca_dir = tmp / "t12-marca-templates"
    (marca_dir / "marcas").mkdir(parents=True)
    for builtin in BUILTIN:
        (marca_dir / f"{builtin}.json").write_bytes((TEMPLATES_DIR / f"{builtin}.json").read_bytes())
    marca_png = selftest_png(1, 1, chunks=((b"tEXt", b"T12-PNG-METADATA-CANARY"),))
    marca_jpeg = selftest_jpeg(1, 1, segmentos=((0xe1, b"T12-JPEG-METADATA-CANARY"),))
    brand_marks, brand_ids = {}, {}
    def put_brand(slug, logo, image, label, color, footer=True, hostile=False):
        # spec 027 T3: the brand lives in the library (XDG_CONFIG_HOME of this selftest) and each template's draft chooses it.
        data = copy.deepcopy(SELFTEST_MARCA)
        data["etiqueta"] = label
        mark = {"nombre": '<script>T12-NAME</script>&"' if hostile else label}
        (marca_dir / f"{slug}.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        ident = save_brand(None, None, mark, image, "ninguno")
        if hostile:  # spec 027 D7: a file of the 021 era with `pie` and `color` loads and both are ignored; they reach no output
            path = brand_root() / "gekko" / "marcas" / f"{ident}.json"
            old = json.loads(path.read_text(encoding="utf-8"))
            path.write_text(json.dumps({**old, "pie": {"es": '</style><img src=x onerror="x">&', "en": '</style><img src=x onerror="x">&'}, "color": "#000000;}body{"}), encoding="utf-8")
        brand_ids[slug], brand_marks[slug] = ident, load_brands()[0][ident]
    put_brand("marca-a", "logo-a", marca_png, "Empresa A ficticia", "#2B5D8C")
    put_brand("marca-b", "logo-b", marca_jpeg, "Empresa B ficticia", "#7A3E9D")
    put_brand("marca-sin-pie", "logo-a", marca_png, "Marca sin pie", None, footer=False)
    put_brand("marca-hostil", "logo-a", marca_png, "Nombre hostil", "#2B5D8C", hostile=True)
    marca_templates, marca_errors = load_templates(marca_dir)
    for slug_, ident_ in brand_ids.items():  # each template's saved draft chooses its brand; the photo below is what the renderers called directly receive
        save_draft(root / "engagements" / "wsname19b", slug_, json.dumps({"marca": ident_}).encode(), read_draft(root / "engagements" / "wsname19b", slug_, marca_templates)[1], marca_templates)
    marca_templates = {key: (value._replace(marca=brand_marks[key]) if key in brand_marks else value)
                       for key, value in marca_templates.items()}
    marca_ctx = dataclasses.replace(ctx, templates=marca_dir)
    marca_a, marca_b = marca_templates.get("marca-a"), marca_templates.get("marca-b")
    mark_a, mark_b = marca_a.marca if marca_a else None, marca_b.marca if marca_b else None
    clean_a = base64.b64encode(mark_a.limpio).decode() if mark_a else ""
    clean_b = base64.b64encode(mark_b.limpio).decode() if mark_b else ""
    brand_rows = [row for _, row in read_ledger(root, "wsname19b").rows]
    def branded_print_for(tipo, templates):
        template = templates[tipo]
        params = {"tipo": tipo, "idioma": "es", "ledger": read_ledger(root, "wsname19b").digest,
                  "borrador": read_draft(root / "engagements" / "wsname19b", tipo, templates)[1],
                  "plantilla": template.sha256}
        if template.marca:
            params["logo"] = template.marca.sha256
        return report_route(marca_ctx, "wsname19b", "/w/wsname19b/reporte.imprimir", urlencode(params), templates)

    # T12d red-first: body/HTML must replace the Gekko label and add an escaped repeating brand footer.
    try:
        brand_body_css = report_body_for(brand_rows, "es", "marca-a", workspace="wsname19b", plantillas=marca_templates, logo="css")
        brand_body_img = report_body_for(brand_rows, "es", "marca-a", workspace="wsname19b", plantillas=marca_templates, logo="img")
        brand_d = report_html(brand_rows, "es", "marca-a", workspace="wsname19b", plantillas=marca_templates)
        brand_e = report_html(brand_rows, "en", "marca-a", workspace="wsname19b", plantillas=marca_templates)
        brand_print = branded_print_for("marca-a", marca_templates)
        no_footer = report_html([], "es", "marca-sin-pie", plantillas=marca_templates)
        hostile_body = report_body_for(brand_rows, "es", "marca-hostil", workspace="wsname19b", plantillas=marca_templates, logo="css")
        hostile_doc = report_html(brand_rows, "es", "marca-hostil", workspace="wsname19b", plantillas=marca_templates)
        hostile_print = branded_print_for("marca-hostil", marca_templates)
        hostile_print_doc = hostile_print[2].decode()
        d_error = ""
    except Exception as error:
        brand_body_css = brand_body_img = brand_d = brand_e = no_footer = hostile_body = hostile_doc = hostile_print_doc = ""
        brand_print = (500, [], b"")
        hostile_print = (500, [], b"")
        d_error = f"{type(error).__name__}: {error}"
    hostile_name, hostile_pie = marca_templates.get("marca-hostil").marca.nombre, '</style><img src=x onerror="x">&'
    hostile_escaped = all(esc(hostile_name) in item for item in (hostile_body, hostile_doc, hostile_print_doc))
    hostile_outputs = (hostile_body, hostile_doc, hostile_print_doc)
    mark_d = re.search(r'<tfoot class="print-foot"><tr><td>(.*?)</td></tr></tfoot>', brand_d, re.S)
    mark_e = re.search(r'<tfoot class="print-foot"><tr><td>(.*?)</td></tr></tfoot>', brand_e, re.S)
    no_pie = re.search(r'<tfoot class="print-foot"><tr><td>(.*?)</td></tr></tfoot>', no_footer, re.S)
    ok("REQ-RPT-058", not marca_errors and mark_a is not None
       and f'aria-label="{esc(mark_a.nombre)}"' in brand_body_css and "GEKKO · Offensive Security" not in brand_body_css
       and f'alt="{esc(mark_a.nombre)}"' in brand_body_img and clean_a in brand_body_img
       and mark_d and mark_d.group(1) == "INTERNO"
       and mark_e and mark_e.group(1) == "INTERNAL"
       and no_pie and no_pie.group(1) == "INTERNO"
       and hostile_escaped and all(hostile_name not in item and hostile_pie not in item and esc(hostile_pie) not in item and "#000000;}body{" not in item and "acento-marca" not in item for item in hostile_outputs)
       and all(hostile_pie not in re.search(r"<style>(.*?)</style>", item, re.S).group(1)
               and esc(hostile_pie) not in re.search(r"<style>(.*?)</style>", item, re.S).group(1)
               for item in (hostile_doc, hostile_print_doc))
       and "gekko" not in re.sub(r"url\([^)]*data:[^)]*\)", "", hostile_doc, flags=re.I).casefold(),
       f"AC14 replaces alt, escapes the repeated footer/name, and keeps Markdown branding out ({d_error})")
    ok("REQ-RPT-024", brand_print[0] == 200 and brand_print[2] == brand_d.encode()
       and all(key.lower() != "content-disposition" for key, _ in brand_print[1])
       and hostile_print[0] == 200 and hostile_print[2] == hostile_doc.encode(),
       "branded .imprimir serves the same escaped footer bytes as .html inline")

    # T12e: a validated brand color affects only the signed download stylesheet; palette preview stays named.
    def canonical_brand_css(template):
        css, _digest = download_css(template)
        mark = template.marca
        encoded = base64.b64encode(mark.limpio).decode()
        token = f"url(data:{mark.mime};base64,{encoded})"
        return css.replace(token, GEKKO_LOGO_URL, 1)
    try:
        css_a, hash_a = download_css(marca_a)
        css_b, hash_b = download_css(marca_b)
        css_no_color, hash_no_color = download_css(marca_templates["marca-sin-pie"])
        branded_html = report_html([], "es", "marca-a", plantillas=marca_templates)
        branded_print = report_route(marca_ctx, "wsname19b", "/w/wsname19b/reporte.imprimir",
            urlencode({"tipo": "marca-a", "idioma": "es", "ledger": read_ledger(root, "wsname19b").digest,
                       "borrador": read_draft(root / "engagements" / "wsname19b", "marca-a", marca_templates)[1],
                       "plantilla": marca_a.sha256, "logo": mark_a.sha256}), marca_templates)
        e_error = ""
    except Exception as error:
        css_a = hash_a = css_b = hash_b = css_no_color = hash_no_color = branded_html = ""
        branded_print, e_error = (500, {}, b""), f"{type(error).__name__}: {error}"
    color_rule_a = color_rule_b = ".acento-marca"
    branded_style = re.search(r"<style>(.*?)</style>", branded_html, re.S)
    branded_meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', branded_html)
    branded_digest = base64.b64encode(hashlib.sha256(css_a.encode()).digest()).decode() if css_a else ""
    branded_print_headers = {key.lower(): value for key, value in branded_print[1]}
    ok("REQ-RPT-058", css_a and css_b and hash_a == base64.b64encode(hashlib.sha256(css_a.encode()).digest()).decode()
       and hash_b == base64.b64encode(hashlib.sha256(css_b.encode()).digest()).decode()
       and canonical_brand_css(marca_a) == DOWNLOAD_CSS_BY_ACCENT["azul"]
       and canonical_brand_css(marca_b) == DOWNLOAD_CSS_BY_ACCENT["azul"]
       and canonical_brand_css(marca_templates["marca-sin-pie"]) == DOWNLOAD_CSS_BY_ACCENT["azul"]
       and ACCENT_CLASS[marca_a.datos["acento"]] == " acento acento-azul"
       and all(color_rule_a not in css for css in (css_a, css_b, css_no_color, CSS, ACCENT_CSS))
       and "#2b5d8c" not in ACCENT_CSS and "#7a3e9d" not in ACCENT_CSS
       and branded_style and branded_style.group(1) == css_a
       and branded_digest in branded_html and branded_meta and f"sha256-{branded_digest}" in branded_meta.group(1)
       and branded_print[0] == 200 and branded_print_headers.get("content-security-policy") == print_csp(branded_digest)
       and branded_print[2] == report_html([r for _, r in read_ledger(root, "wsname19b").rows], "es", "marca-a", None,
                                           "wsname19b", marca_templates).encode()
       and branded_html.count("data:image/") == 1 and f"data:{mark_a.mime};base64,{clean_a}" in branded_html
       and "GEKKO_LOGO_URL" not in branded_html,
       f"AC15/AC6/AC8 color and clean logo are per-document CSS with matching CSP/hash ({e_error})")
    ok("REQ-RPT-052", color_rule_a not in css_a and color_rule_b not in css_b
       and hash_a == base64.b64encode(hashlib.sha256(css_a.encode()).digest()).decode()
       and hash_b == base64.b64encode(hashlib.sha256(css_b.encode()).digest()).decode()
       and branded_meta and f"sha256-{hash_a}" in branded_meta.group(1)
       and branded_print_headers.get("content-security-policy") == print_csp(hash_a),
       "each branded download CSS and print CSP bind the template logo/color bytes")

    # T12f: each branded page/preview has exactly one whole, fixed-form image; page CSS/CSP stay fixed.
    def page_for_brand(tipo, view="documento"):
        return report_route(marca_ctx, "wsname19b", "/w/wsname19b/reporte",
                            urlencode({"tipo": tipo, "idioma": "es", "vista": view}), marca_templates)
    brand_page_response = page_for_brand("marca-a")
    brand_page = brand_page_response[2].decode()
    brand_page_md = page_for_brand("marca-a", "md")[2].decode()
    built_page = page_for_brand("tecnico")[2].decode()
    built_html_response = report_route(marca_ctx, "wsname19b", "/w/wsname19b/reporte.html",
        urlencode({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "wsname19b").digest,
                   "borrador": read_draft(root / "engagements" / "wsname19b", "tecnico", marca_templates)[1]}), marca_templates)
    built_html = built_html_response[2].decode()
    index_page = request("/w/wsname19b/")[2].decode()
    plain_page = request("/w/wsname19b/reporte", use=ctx)
    brand_form = form_with(brand_page, "/reporte/borrador")
    brand_post = post("/w/wsname19b/reporte/borrador", {**brand_form["fields"], "accion": "previsualizar"}, use=marca_ctx)
    preview_img = re.compile(r'<img class="dmarca" src="data:(image/png|image/jpeg);base64,([A-Za-z0-9+/=]+)" alt="([^"<>]*)">')
    preview_head = re.search(r'<div class="doc-head">(.*?)</div>', brand_page, re.S)
    hostile_page = page_for_brand("marca-hostil")[2].decode()
    hostile_doc_head = re.search(r'<div class="doc-head">(.*?)</div>', hostile_page, re.S)
    def preview_ok(page_text, expected_mark):
        page_text = without_identity(page_text)
        section = re.search(r'<div class="doc-head">(.*?)</div>', page_text, re.S)
        matches = re.findall(r'<img\b[^>]*>', page_text)
        if not section or len(matches) != 1:
            return False
        match = preview_img.fullmatch(matches[0])
        return bool(match and matches[0] in section.group(1)
                    and match.group(1) == expected_mark.mime
                    and base64.b64decode(match.group(2)) == expected_mark.limpio
                    and match.group(3) == esc(expected_mark.nombre))
    page_brand_style = re.findall(r"<style>(.*?)</style>", brand_page, re.S)
    page_post_style = re.findall(r"<style>(.*?)</style>", brand_post[2].decode(), re.S)
    brand_page_csp = {key.lower(): value for key, value in brand_page_response[1]}.get("content-security-policy", "")
    ok("REQ-RPT-058", preview_ok(brand_page, mark_a) and preview_ok(brand_post[2].decode(), mark_a)
       and preview_ok(hostile_page, marca_templates["marca-hostil"].marca)
       and len(re.findall(r"<img\b", without_identity(brand_page))) == len(re.findall(r"<img\b", without_identity(brand_post[2].decode()))) == 1
       and all("<img" not in without_identity(item) for item in (brand_page_md, built_page, index_page))
       and 'class="preview sheet doc acento acento-azul p-a4"' in brand_page
       and all(color not in re.sub(r'<fieldset class="wide marcas">.*?</fieldset>', "", brand_page, flags=re.S) for color in ("#2b5d8c", "#7a3e9d"))
       and not any(color in brand_page for color in ("#2b5d8c", "#7a3e9d"))
       and len(page_brand_style) == len(page_post_style) == 1 and page_brand_style[0] == page_post_style[0] == REPORT_CSS
       and "style=" not in brand_page and "style=" not in brand_post[2].decode()
       and brand_page_csp == brand_post[1].get("content-security-policy") == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "wsname19b", brand_page)
       and built_html_response[0] == 200
       and brand_page.count("<style>") == 1 and brand_post[2].decode().count("<style>") == 1
       and brand_page_csp == plain_page[1].get("content-security-policy") == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "wsname19b", plain_page[2].decode())
       and ".dmarca{display:block;max-width:170px;max-height:36px;width:auto;height:auto}" in CSS
       and ".dmarca{" not in DOWNLOAD_CSS and not re.search(r"<style>[^<]*\.dmarca", report_html([], "es", "marca-a", plantillas=marca_templates)),
       f"AC16 preview uses exactly one escaped, clean data image; page style/CSP are fixed ({'missing head' if not preview_head or not hostile_doc_head else ''})")
    ok("REQ-RPT-007", preview_ok(brand_page, mark_a) and preview_ok(brand_post[2].decode(), mark_a)
       and preview_ok(hostile_page, marca_templates["marca-hostil"].marca)
       and len(re.findall(r"<img\b", without_identity(brand_page))) == len(re.findall(r"<img\b", without_identity(brand_post[2].decode()))) == 1,
       "the sole sheet image is the exact validated branded preview with escaped alt")
    ok("REQ-RPT-056", len(page_brand_style) == len(page_post_style) == 1
       and page_brand_style[0] == page_post_style[0] == REPORT_CSS
       and {key.lower(): value for key, value in brand_page_response[1]}.get("content-security-policy") == plain_page[1].get("content-security-policy") == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "wsname19b", plain_page[2].decode())
       and brand_post[1].get("content-security-policy") == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "wsname19b", brand_post[2].decode()) and "style=" not in brand_page and "style=" not in brand_post[2].decode(),
       "branding leaves page style bytes and CSP unchanged")

    # T12g: A/B branding remains isolated across preview, standalone/print output and pinned links.
    def pinned_query(tipo, templates, logo_pin=True):
        template = templates[tipo]
        ledger_digest = read_ledger(root, "wsname19b").digest
        draft_digest = read_draft(root / "engagements" / "wsname19b", tipo, templates)[1]
        params = {"tipo": tipo, "idioma": "es", "ledger": ledger_digest, "borrador": draft_digest, "plantilla": template.sha256}
        if logo_pin and template.marca:
            params["logo"] = template.marca.sha256
        return urlencode(params)
    def download_for(tipo, ext, templates, query=None):
        return report_route(marca_ctx, "wsname19b", f"/w/wsname19b/reporte.{ext}", query or pinned_query(tipo, templates), templates)
    a_html, a_print = download_for("marca-a", "html", marca_templates), download_for("marca-a", "imprimir", marca_templates)
    b_html, b_print = download_for("marca-b", "html", marca_templates), download_for("marca-b", "imprimir", marca_templates)
    a_text, b_text = a_html[2].decode(), b_html[2].decode()
    a_page = without_identity(brand_page)
    b_page = without_identity(page_for_brand("marca-b")[2].decode())
    a_head = re.search(r'<div class="doc-head">(.*?)</div>', a_page, re.S).group(1)
    b_head = re.search(r'<div class="doc-head">(.*?)</div>', b_page, re.S).group(1)
    mark_page_css = re.search(r"<style>(.*?)</style>", a_page, re.S).group(1)
    outside_page_css = a_page.replace(mark_page_css, "", 1)
    gekko_b64 = BRAND_PNG["horizontal-claro"]
    mark_page_links = re.findall(r'href="([^"]*reporte\.(?:md|html|imprimir)\?[^"]*)"', a_page)
    decoded_links = [html.unescape(link) for link in mark_page_links]
    link_params = [parse_qs(urlsplit(link).query) for link in decoded_links]
    logo_old = download_for("marca-a", "html", marca_templates,
                            pinned_query("marca-a", marca_templates).replace(mark_a.sha256, "0" * 64, 1))
    logo_bad = download_for("marca-a", "html", marca_templates, pinned_query("marca-a", marca_templates).replace(mark_a.sha256, "not-a-sha", 1))
    logo_unpinned = download_for("marca-a", "html", marca_templates, pinned_query("marca-a", marca_templates, logo_pin=False))
    # spec 027 T1: the broken-logo B case (a logo cut on disk rejected at load) moves to load_brands (T2) and to the
    # page notice (T3); a brand is no longer read by load_templates.
    builtin_response = report_route(marca_ctx, "wsname19b", "/w/wsname19b/reporte.html", pinned_query("tecnico", marca_templates), marca_templates)
    ok("REQ-RPT-058", mark_a and mark_b and a_html[0] == a_print[0] == b_html[0] == b_print[0] == 200
       and clean_a in a_text and clean_b not in a_text and gekko_b64 not in a_text
       and clean_b in b_text and clean_a not in b_text and gekko_b64 not in b_text
       and a_text.count("data:image/") == b_text.count("data:image/") == 1
       and built_html_response[0] == 200 and builtin_response[0] == 200
       and built_html.count("data:image/") == 1 and gekko_b64 in built_html and clean_a not in built_html and clean_b not in built_html
       and clean_a in a_head and clean_b not in a_head and gekko_b64 not in a_head
       and clean_b in b_head and clean_a not in b_head and gekko_b64 not in b_head
       and clean_b not in a_page and clean_a not in b_page
       and gekko_b64 in mark_page_css and gekko_b64 not in outside_page_css
       and color_rule_a not in a_text and color_rule_b not in b_text
       and "Empresa B ficticia" not in a_text and "Empresa A ficticia" not in b_text
       and a_html[2] == a_print[2] and b_html[2] == b_print[2]
       and len(link_params) == 3 and all(set(params) == {"tipo", "idioma", "ledger", "borrador", "plantilla", "logo", "logo_cliente"}
                                         and params["logo"] == [mark_a.sha256] and params["logo_cliente"] == ["ninguno"] for params in link_params)
       and f"Marca SHA-256: <code>{mark_a.sha256}</code>" in a_page
       and f"Marca: <code>Empresa A ficticia</code> · <code>{brand_ids['marca-a']}</code>" in a_page and "logo=" + mark_a.sha256 in a_page
       and mark_a.sha256 == hashlib.sha256((brand_root() / "gekko" / "marcas" / f"{brand_ids['marca-a']}.json").read_bytes()).hexdigest()
       and logo_old[0] == logo_bad[0] == 409 and b"La marca cambi\xc3\xb3" == logo_old[2] == logo_bad[2]
       and all(key.lower() != "content-disposition" for key, _ in logo_old[1])
       and logo_unpinned[0] == 200 and "Empresa A ficticia" in brand_page and builtin_response[2] == built_html_response[2],
       "AC17 A/B outputs, preview, provenance and logo pins stay isolated and the built-ins stay unmarked")
    ok("REQ-RPT-050", len(link_params) == 3 and all(set(params) == {"tipo", "idioma", "ledger", "borrador", "plantilla", "logo", "logo_cliente"}
                                                       and params["logo"] == [mark_a.sha256] for params in link_params)
       and logo_old[0] == logo_bad[0] == 409 and logo_unpinned[0] == 200
       and all(key.lower() != "content-disposition" for key, _ in logo_old[1]),
       "branded links pin logo SHA; stale pins fail before a file response while unpinned links use current brand")
