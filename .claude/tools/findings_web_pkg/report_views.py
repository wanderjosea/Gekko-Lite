"""Report preview/downloads, draft editor, gallery and brand/client identity views."""
from __future__ import annotations
import base64, contextlib, dataclasses, errno, fcntl, hashlib, html, json, os, re, secrets, stat, time
from datetime import datetime, timezone
from typing import NamedTuple
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from findings_pkg import cut, io_safe, ledger as _local_ledger
from findings_pkg.markdown_safe import citations, ledger_markdown, parse
from findings_pkg.report import report_cvss
from findings import (
    ACCENTS, DOC, DRAFT_MAX_BYTES, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_LIVE, GALLERY_MAX_PIXELS, GALLERY_MAX_SIDE, IMAGE_EXT, IMAGE_MAX_BYTES, LABELS, MARCAS_MAX, MARCA_ID, ONE_LINE, PAPELES, Plantilla, REPORT_IMAGES_MAX_BYTES, PINNED_DIR, PIN_KEY, RUNNING_DEFAULT, Refusal, SHA_RE, _CUSTOM_KEY, _SLUG, DRAFT_KEYS, _template_map, draft_object, draft_template, pin_template, pinned_path, read_pinned, SIZE_DEFAULT, STATUSES, TAMANOS, _blank, _oneline, brand_file_sha, delete_stamp, effective_brand, figure_size, gallery_delete, gallery_upload, has_tables, included, included_captures, is_dark_template, lists_captures, load_brands, load_templates, loc, prepare_images, read_brand_choice, read_client_logo, read_comments_state, read_gallery, read_image, render_report, replace_file, report_fields, report_figures, report_model, row_shots, save_brand, save_brand_choice, save_client_logo, section_keys, size_class, uses_grid_card, uses_markdown, validate_draft, validate_image,
)
from findings_web_pkg import core as _core, chrome as _chrome, pdf as _pdf, pdf_release as _release
from findings_web_pkg.core import (
    BRAND_LINE, BRAND_MAX_BODY, CAPTURE_MAX_BODY, PAUSA_MAX_BYTES, PDF_POST_MAX_BODY, Ctx, DRAFT_DIR, DRAFT_LABELS, DRAFT_LOCK_SECONDS, FILE_LIMITS, MAX_BODY, MultipartError, Response, SIZE_FIELD, UNREADABLE, _class_of, dash, esc, ico, items, parse_multipart, parse_pdf_form, present, report_gap, sev_pill, text, ticket, ticket_ok, valid_name,
)
from findings_web_pkg.chrome import (
    ACCENT_CLASS, ACCENT_CSS, BRAND_PNG, CLIENT_CSS, DARK_DOC_CSS, DARK_PRINT_CSS, DOC_CSS, ED_TABLE_CSS, FICHA_TBL_CSS, FIGURE_CSS, MD_CSS, PN_CSS, PAPER_CLASS, SEV_CARD_CLASS, TEMA_CLASS, _DARK_DOC_BASE, bad_line_notice, bare, fixed, fmt_time, locate_workspace, page, response_headers, RUNNING_CSS, shot_img, too_big,
)

MARCO_CANONICO = ("hoja", "huella", "valores", "estado", "filas", "volver", "capturas")

class Draft(NamedTuple):
    """spec 063a (REQ-RPT-105): lo que `read_draft` sabe de un borrador.
    `plantilla` is the Plantilla that must draw it (the pinned copy, or the library's); `fijada` is
    "" (current or no pin), "anterior" (a valid older copy), "ausente" or "mala" (the pin points at nothing or at garbage);
    `guardado` is the draft object exactly as json.loads sees it (CA1), even when the draft does not validate."""
    fields: dict | None
    digest: str
    error: str
    plantilla: Plantilla
    fijada: str
    guardado: dict
    orden_descartado: bool = False  # spec 063b (IA2): con la copia ausente o mala, el `orden` guardado no cumplía la regla y se quitó entero


def read_draft(workspace: Path, tipo: str, plantillas=None) -> Draft:
    """Draft(fields, sha256 of the file or "ninguno", error, plantilla, fijada, guardado). Never through a link;
    a file that does not validate is an error, not a draft. The `plantilla_fijada` key (spec 063a) picks the copy
    the draft was written against; a missing or altered copy never falls back silently: it renders with the
    library's design but says so through `fijada` (the warnings, the blocked-export reason and the 409s come from it)."""
    templates = _template_map(plantillas)
    base = templates.get(tipo)
    try:
        fd = io_safe.web_open(workspace, (*DRAFT_DIR, f"{tipo}.json"), os.O_RDONLY)
    except FileNotFoundError:
        return Draft(None, "ninguno", "", base, "", {})
    except (Refusal, OSError):
        return Draft(None, "ninguno", "No se pudo leer el borrador.", base, "", {})
    try:
        data = os.pread(fd, DRAFT_MAX_BYTES + 1, 0)
    finally:
        os.close(fd)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > DRAFT_MAX_BYTES:  # CA16: over the cap nothing is parsed, `guardado` stays {} (same message as before)
        return Draft(None, digest, f"El borrador no es válido: el borrador supera {DRAFT_MAX_BYTES} bytes", base, "", {})
    guardado = draft_object(data)
    if base is None:  # llamador sin foto (CLI y viejos sitios de test): se valida como hoy, sin flujo de copia
        try:
            return Draft(validate_draft(tipo, data, plantillas), digest, "", None, "", guardado)
        except Refusal as refusal:
            return Draft(None, digest, f"El borrador no es válido: {refusal}", None, "", guardado)
    try:
        entry, _obj = draft_template(tipo, data, templates)
    except Refusal as refusal:
        if refusal.kind in ("pinned_missing", "pinned_bad"):
            filtrado = {k: v for k, v in guardado.items() if k in base.datos["borrador"] or k in ("idioma", "marca", "papel", "ocultar_artefactos", "ocultar_logo", "tamanos", "orden")}
            filtrado.pop(PIN_KEY, None)
            orden_descartado63 = False  # spec 063b (IA2): el orden guardado se conserva entero o no se conserva; IB2: el tipo se comprueba antes que la repetición
            if "orden" in filtrado:
                orden63 = filtrado["orden"]
                claves63 = section_keys(base.datos)
                if not (isinstance(orden63, list) and all(isinstance(el63, str) for el63 in orden63)
                        and all(el63 in claves63 for el63 in orden63) and len(set(orden63)) == len(orden63)):
                    filtrado.pop("orden", None)
                    orden_descartado63 = True
            try:
                fields = validate_draft(tipo, json.dumps(filtrado, ensure_ascii=False).encode(), templates)
            except Refusal:
                fields = None
            return Draft(fields, digest, "", base, "ausente" if refusal.kind == "pinned_missing" else "mala", guardado, orden_descartado63)
        return Draft(None, digest, f"El borrador no es válido: {refusal}", base, "", guardado)  # CA1: guardado is the parsed object anyway
    if entry is base:  # sin PIN_KEY: todo como hoy
        try:
            fields = validate_draft(tipo, data, templates)
        except Refusal as refusal:
            return Draft(None, digest, f"El borrador no es válido: {refusal}", base, "", guardado)
        return Draft(fields, digest, "", base, "", guardado)
    fijada = "anterior" if entry.sha256 != base.sha256 else ""
    try:
        fields = validate_draft(tipo, data, {**templates, tipo: entry})
    except Refusal as refusal:
        return Draft(None, digest, f"El borrador no es válido: {refusal}", entry, fijada, guardado)
    return Draft(fields, digest, "", entry, fijada, guardado)


def draft_mtime(workspace: Path, tipo: str) -> float | None:
    """When the saved draft was last written: read from the same open descriptor as `read_draft` (never through a link), None without a draft."""
    try:
        fd = io_safe.web_open(workspace, (*DRAFT_DIR, f"{tipo}.json"), os.O_RDONLY)
    except (Refusal, OSError):
        return None
    try:
        return os.fstat(fd).st_mtime
    finally:
        os.close(fd)


def save_draft(workspace: Path, tipo: str, data: bytes, expect: str, plantillas=None) -> None:
    """Replace the draft only if it is still the one the operator saw (`expect`: its sha256 or "ninguno"): temp file, then rename in the same directory."""
    validate_draft(tipo, data, plantillas)
    try:
        dir_fd = io_safe.web_open(workspace, DRAFT_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_CREAT)
    except OSError as error:
        raise Refusal("not_regular", f"no se pudo abrir la carpeta de borradores: {error.strerror}") from error
    try:
        replace_file(dir_fd, f"{tipo}.json", data, expect, DRAFT_MAX_BYTES, lock_seconds=DRAFT_LOCK_SECONDS, what="el borrador")
    finally:
        os.close(dir_fd)


def empty_text(lang: str) -> str:
    return "No confirmed findings." if lang == "en" else "Sin hallazgos confirmados."


def present_draft(draft: dict | None) -> dict:
    return {k: v for k, v in (draft or {}).items() if not _blank(v) or k in ("orden", "ocultar_artefactos", "ocultar_logo")}  # `orden` is a list and `ocultar_artefactos`/`ocultar_logo` are JSON booleans (specs 060, 061): none counts as blank text


def size_controls(sha: str, current: str) -> str:
    """The three native radios of one capture's size, attached to the draft form; name and values come from the hash and TAMANOS, never from a row."""
    radios = "".join(f'<label><input type="radio" form="borrador" name="tamano-{sha}" value="{size}"{" checked" if size == current else ""}> {size}</label>' for size in TAMANOS)
    return f'<div class="tam" role="group" aria-label="Tamaño de la captura">{radios}</div>'


def figure_html(fig, n: int, sizes) -> str:
    """The one drawer of a metadata-free copy (spec 062b: ficha, grilla and cited prose share it): class from fixed tables, alt a fixed ordinal, caption escaped."""
    return (f'<figure class="fig {size_class(sizes, fig.sha256)}"><img src="data:{fig.mime};base64,{base64.b64encode(fig.data).decode()}" alt="Captura {n}">'
            + (f"<figcaption>{esc(fig.pie)}</figcaption>" if fig.pie else "") + "</figure>")


# spec 062b T6 (REQ-RPT-103): the format bar's insertions are fixed module constants — never the draft's or the template's text.
MD_BAR_BUTTONS = (("Negrita", "**", "**"), ("Itálica", "*", "*"), ("Código", "`", "`"), ("Lista", "\n- ", "\n"), ("Tabla", "\n| Columna 1 | Columna 2 |\n|---|---|\n", "\n"))
MD_BAR_CAPTURA = ("\n![Captura 1](captura:", ")\n")


def md_bar_html(title: str, live_shas: list[str], opciones: bool = True) -> str:
    """Keep the picker outside the draft form and in the frame even before the first upload."""
    botones = "".join(f'<button type="button" class="secondary" data-antes="{esc(antes)}" data-despues="{esc(despues)}">{label}</button>'
                      for label, antes, despues in MD_BAR_BUTTONS)
    opts = "".join(f'<option value="{sha}">Captura {n}</option>' for n, sha in enumerate(live_shas, 1)) if opciones else ""
    captura = (f'<span class="md-cap"{"" if opts else " hidden"}><select aria-label="Captura a citar">{opts}</select>'
               f'<button type="button" class="secondary" data-usa-select data-antes="{esc(MD_BAR_CAPTURA[0])}" data-despues="{esc(MD_BAR_CAPTURA[1])}">Captura</button></span>')
    return f'<div class="md-bar" role="toolbar" aria-label="Formato de {esc(title)}" data-md-bar hidden>{botones}{captura}</div>'


def rating_html(row: dict, lang: str) -> str:
    band, rating = report_cvss(row, lang)
    return f'<span class="t-{band}"><b>{esc(rating)}</b></span>' if band else ""


def finding_html(row: dict, lang: str, keys=None, figs=(), sizes=None, controls=None, markdown: bool = False) -> str:
    finding_id, title, fields = report_fields(row, lang, keys)
    labels = LABELS[lang]
    md_labels = {labels[k] for k in ("summary", "impact", "remediation")} if markdown else set()
    shown = lambda kind, v: esc(loc(lang, kind, v)) if present(v) else dash(v)
    values = [f'<h3>{esc(finding_id)} — {esc(title)}</h3>',
              f'<p><strong>{labels["severity"]}:</strong> {shown("sev", row.get("severity"))} · '
              f'<strong>{labels["status"]}:</strong> {shown("status", row.get("status"))} · '
              f'<strong>{labels["target"]}:</strong> {dash(row.get("target"))}</p>']
    selected = {label: value for kind, label, value in fields if kind == "campo"}
    if labels["cvss"] in selected and (rating := rating_html(row, lang)):
        cve = selected.get(labels["cve"])
        reference = f'<div><dt>CVE</dt><dd>{esc(cve)}</dd></div>' if present(cve) else ""
        values.append(f'<dl class="cover"><div><dt>CVSS</dt><dd>{rating}</dd></div>{reference}</dl>')
        fields = [field for field in fields if field[1] not in (labels["cvss"], labels["cve"])]
        details = (labels["cvss_vector"], labels["cvss_justification"])
        fields.sort(key=lambda field: field[1] not in details)
    steps = []  # the repro steps come last in report_fields: one label, one ordered list
    for kind, label, value in fields:
        if kind == "pasos":
            if not steps:
                values.append(f'<p><strong>{esc(label)}:</strong></p>')
            steps.append(f"<li>{esc(value)}</li>")
            continue
        if kind == "campo" and label in md_labels and ledger_markdown(value):  # spec 062b: the interpreted fields, in their own block
            values.append(f'<p><strong>{esc(label)}:</strong></p><div class="md">{md_html(parse(value, False))}</div>')
            continue
        values.append(f'<p><strong>{esc(label)}:</strong> {"<pre>" + esc(value) + "</pre>" if kind == "bloque" else esc(value)}</p>')
    if steps:
        values.append(f"<ol>{''.join(steps)}</ol>")
    for n, fig in enumerate(figs, 1):  # the copy without metadata; class from fixed tables, alt a fixed ordinal, caption escaped
        values.append(figure_html(fig, n, sizes))
        if controls is not None and fig.sha256 not in controls:  # preview only; one group per capture, whatever the number of findings that show it
            controls.add(fig.sha256)
            values.append(size_controls(fig.sha256, figure_size(sizes, fig.sha256)))
    return '<article>' + ''.join(values) + '</article>'


_GRID_TABLE_KEYS = (
    "cwe", "cve", "cvss", "cvss_vector", "cvss_justification",
    "summary", "impact", "target", "remediation", "remediation_term",
    "references", "corroboration", "retest", "blocker",
)


def finding_grid_html(row: dict, lang: str, keys=None, figs=(), sizes=None, controls=None, markdown: bool = False) -> str:
    """Two-column severity-bar finding card (`ficha: grilla`), with the walkthrough block below and outside `<table>` so `tr{break-inside:avoid}` never breaks PDF pagination."""
    finding_id, title, fields = report_fields(row, lang, keys)
    labels = LABELS[lang]
    shown = lambda kind, v: esc(loc(lang, kind, v)) if present(v) else dash(v)
    sev_cls = _class_of(row.get("severity"), SEV_CARD_CLASS, "")
    campo_by_label = {label: value for kind, label, value in fields if kind == "campo"}
    table_rows = []
    for key in _GRID_TABLE_KEYS:
        if key == "target":
            val = text(row.get("target")) if present(row.get("target")) else "—"
            table_rows.append(f'<tr><th scope="row">{esc(labels["target"])}</th><td>{esc(val)}</td></tr>')
        elif labels[key] in campo_by_label:
            val = campo_by_label[labels[key]]
            if markdown and key in ("summary", "impact", "remediation") and ledger_markdown(val):  # spec 062b: the block rides inside the cell
                table_rows.append(f'<tr><th scope="row">{esc(labels[key])}</th><td><div class="md">{md_html(parse(val, False))}</div></td></tr>')
            else:
                cell = (rating_html(row, lang) or esc(val)) if key == "cvss" else esc(val)
                table_rows.append(f'<tr><th scope="row">{esc(labels[key])}</th><td>{cell}</td></tr>')
    values = [f'<h3>{esc(finding_id)} — {esc(title)} ({shown("sev", row.get("severity"))})</h3>',
              f'<table class="ficha-tbl{sev_cls}"><tbody>{"".join(table_rows)}</tbody></table>']
    steps = [f"<li>{esc(value)}</li>" for kind, _, value in fields if kind == "pasos"]
    cmd_val = campo_by_label.get(labels["command"])
    art_val = campo_by_label.get(labels["artifact"])
    evi_blocks = [value for kind, _, value in fields if kind == "bloque"]
    if steps or cmd_val is not None or art_val is not None or evi_blocks or figs:
        values.append(f'<h4>{esc(labels["walkthrough"])}</h4>')
        if steps:
            values.append(f'<p><strong>{esc(labels["repro"])}:</strong></p><ol>{"".join(steps)}</ol>')
        if cmd_val is not None:
            values.append(f'<p><strong>{esc(labels["command"])}:</strong></p><pre>{esc(cmd_val)}</pre>')
        if art_val is not None:
            values.append(f'<p><strong>{esc(labels["artifact"])}:</strong> <code>{esc(art_val)}</code></p>')
        for val in evi_blocks:
            values.append(f'<p><strong>{esc(labels["evidence"])}:</strong></p><pre>{esc(val)}</pre>')
        for n, fig in enumerate(figs, 1):
            values.append(figure_html(fig, n, sizes))
            if controls is not None and fig.sha256 not in controls:
                controls.add(fig.sha256)
                values.append(size_controls(fig.sha256, figure_size(sizes, fig.sha256)))
    return '<article class="ficha-grid">' + "".join(values) + "</article>"


def short_html(row: dict, lang: str, keys=("impact",), markdown: bool = False) -> str:
    labels = LABELS[lang]
    md_labels = {labels[k] for k in ("summary", "impact", "remediation")} if markdown else set()
    shown = lambda kind, v: esc(loc(lang, kind, v)) if present(v) else dash(v)
    values = [f"<h3>{dash(row.get('id'))} — {dash(row.get('title'))}</h3>",
              f"<p><strong>{labels['severity']}:</strong> {shown('sev', row.get('severity'))}</p>"]
    _, _, fields = report_fields(row, lang, keys)
    for _, label, value in fields:
        if _blank(value):
            continue
        if label in md_labels and ledger_markdown(value):
            values.append(f'<p><strong>{esc(label)}:</strong></p><div class="md">{md_html(parse(value, False))}</div>')
        else:
            values.append(f"<p><strong>{esc(label)}:</strong> {esc(value)}</p>")
    return "<article>" + "".join(values) + "</article>"


_MD_TAGS = ("div", "p", "br", "strong", "em", "code", "pre", "ul", "ol", "li", "blockquote", "table", "thead", "tbody", "tr", "th", "td")


def md_html(arbol: list) -> str:
    """The HTML of the `markdown_safe` closed tree (REQ-RPT-101): only the fixed tags in `_MD_TAGS`, text escaped, and the one
    fixed `class="ed"` on tables; no `<a>`, no foreign attribute, no image (the figure node arrives with the T5 citations)."""
    def inline(nodes: list) -> str:
        out = []
        for node in nodes:
            kind = node[0]
            if kind == "t":
                out.append(esc(node[1]))
            elif kind == "c":
                out.append(f"<code>{esc(node[1])}</code>")
            elif kind == "b":
                out.append(f"<strong>{inline(node[1])}</strong>")
            elif kind == "i":
                out.append(f"<em>{inline(node[1])}</em>")
            elif kind == "br":
                out.append("<br>")
            else:
                raise AssertionError(f"unknown inline node {kind!r}")
        return "".join(out)

    def block(node) -> str:
        kind = node[0]
        if kind == "p":
            return f"<p>{inline(node[1])}</p>"
        if kind == "pre":
            return f"<pre>{esc(node[1])}</pre>"
        if kind in ("ul", "ol"):
            opener, closer = ("<ul>", "</ul>") if kind == "ul" else ("<ol>", "</ol>")
            return opener + "".join(f"<li>{blocks(item)}</li>" for item in node[1]) + closer
        if kind == "quote":
            return f"<blockquote>{blocks(node[1])}</blockquote>"
        if kind == "table":
            head = "".join(f"<th>{esc(cell)}</th>" for cell in node[1])
            body = "".join("<tr>" + "".join(f"<td>{esc(cell)}</td>" for cell in row) + "</tr>" for row in node[2])
            return f'<table class="ed"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'
        raise AssertionError(f"unknown block node {kind!r}")

    def blocks(nodes: list) -> str:
        return "".join(block(node) for node in nodes)

    return blocks(arbol)


def _prose_html(texto: str, figs_prosa, sizes, shown_controls, lang: str) -> str:
    """Cited prose of a `markdown` template (spec 062b T5): the closed tree, with each `fig` node drawn by the shared
    `figure_html` at its place (never inside the `div.md`); figures the gallery refused stay a safe line naming the sha.
    spec 062b B4: `figs_prosa` is `{sha: Figure}` and the pie drawn is the node's own — a capture cited twice with two
    pies gets two figures with their pies. O1: the safe line opens its own block, after flushing the text before it."""
    segs, buf, n_fig = [], [], 0
    def flush():
        if buf:
            segs.append(f'<div class="md">{"".join(buf)}</div>')
            buf.clear()
    for node in parse(texto, True):
        if node[0] != "fig":
            buf.append(md_html([node]))
            continue
        n_fig += 1
        drawn = (figs_prosa or {}).get(node[2])
        if drawn is None:  # the figure was not drawn (absent, altered or over the cap): a safe line, and the page notice names it
            flush()
            pie = f" · <code>{esc(node[1])}</code>" if node[1] else ""
            segs.append(f'<p><strong>{esc(LABELS[lang]["capture"])} {n_fig}:</strong> original <code>{esc(node[2])}</code>{pie}</p>')
            continue
        flush()
        fig = drawn._replace(pie=node[1])
        segs.append(figure_html(fig, n_fig, sizes))
        if shown_controls is not None and fig.sha256 not in shown_controls:
            shown_controls.add(fig.sha256)
            segs.append(size_controls(fig.sha256, figure_size(sizes, fig.sha256)))
    flush()
    return "".join(segs)


def report_body_for(rows: list[dict], lang: str, tipo: str = "tecnico", draft: dict | None = None, workspace: str = "", plantillas=None, logo: str = "css", figures=None, controls: bool = False, strips: bool = False, *, pdf: bool = False) -> str:
    """The inner HTML of a report (cover, notice, numbered sections): what the preview sheet shows and what the downloadable page wraps."""
    m, labels = report_model(rows, lang, tipo, present_draft(draft), workspace, plantillas, figures), LABELS[lang]
    md = bool(plantillas) and tipo in plantillas and uses_markdown(plantillas[tipo])  # spec 062b: the template's opt-in, once per render
    sizes, shown_controls = (draft or {}).get("tamanos"), set() if controls else None
    shown = lambda v: esc(loc(lang, "sev", v)) if present(v) else dash(v)

    def column(row, key):
        if key == "severity":
            return shown(row.get(key))
        if key == "cvss":
            return rating_html(row, lang) or dash(row.get(key))
        return dash(row.get(key))

    brand = m["brand"]
    if (draft or {}).get("ocultar_logo") is True:  # spec 061: «Sin logo» — an empty span keeps the classification right-aligned with 0 new CSS; the default Autor and the client logo are untouched
        mark = '<span aria-hidden="true"></span>'
    elif brand and logo == "img":
        mark = f'<img class="dmarca" src="data:{brand.mime};base64,{base64.b64encode(brand.limpio).decode()}" alt="{esc(brand.nombre)}">'
    elif brand:
        mark = f'<span class="dlogo" role="img" aria-label="{esc(brand.nombre)}"></span>'
    else:
        mark = f'<span class="dlogo" role="img" aria-label="{BRAND_LINE}"></span>'
    client = plantillas[tipo].logo_cliente if plantillas else None  # (templates never carry it: only a request's photo does) spec 027: only the cover, never the Markdown
    client_img = (f'<img class="dcliente" src="data:{client.mime};base64,{base64.b64encode(client.limpio).decode()}" alt="{"Logo del cliente" if lang == "es" else "Client logo"}">'
                  if client else "")
    parts = [f'<div class="doc-head">{mark}<span class="doc-class">{esc(m["classification"])}</span></div>'
             f'<p class="doc-eyebrow">{esc(m["eyebrow"])}</p><h1>{esc(m["title"])}</h1><p class="doc-sub">{esc(m["subtitle"])}</p>'
             '<dl class="cover">' + "".join(f"<div><dt>{esc(k)}</dt><dd>{client_img if n == 0 else ''}{esc(v)}</dd></div>" for n, (k, v) in enumerate(m["cover"])) + "</dl>"]
    links = []
    destination = None
    if pdf:
        # A summary table may precede the cards, even in another section.
        presented = [s for s in m["sections"] if s.get("findings")]
        destination = next((s for s in presented if s["findings"] != "table" or s.get("short")),
                           presented[0] if presented else None)

    def anchor(key, label):
        links.append(f'<a href="#{key}">{label}</a>')
        return f' id="{key}"'

    def finding_anchor(row):
        nonlocal ordinal
        ordinal += 1
        if mode == "table":
            label = f'{dash(row.get("id"))} — {dash(row.get("title"))}'
        else:
            label = f'{esc(_oneline(row.get("id", "?")))} — {esc(_oneline(row.get("title", "(no title)")))}'
        return anchor(f"h-{ordinal}", label)

    ordinal = 0
    for number, section in enumerate(m["sections"], 1):
        title = esc(section["title"])
        attr = anchor(f"s-{number}", f"{number:02d} {title}") if pdf else ""
        part = f'<h2{attr}><span class="num">{number:02d}</span>{title}</h2>'
        if "prose" in section:
            if md:
                part += _prose_html(section["prose"], (figures or {}).get("prosa") or {}, sizes, shown_controls, lang)
            else:
                part += f'<p class="prose">{esc(section["prose"])}</p>'
        if "table" in section:
            headers, table_rows = section["table"]
            head = "".join(f"<th>{esc(_oneline(h))}</th>" for h in headers)
            rows_html = "".join("<tr>" + "".join(f"<td>{esc(_oneline(c))}</td>" for c in r) + "</tr>" for r in table_rows)
            body_html = f"<tbody>{rows_html}</tbody>" if rows_html else ""
            part += f'<table class="ed"><thead><tr>{head}</tr></thead>{body_html}</table>'
        if section.get("tiles"):
            part += '<ul class="tiles">' + "".join(f'<li class="t-{sev}"><b>{n}</b><span>{esc(label)}</span></li>' for label, n, sev in m["tiles"]) \
                     + (f'<li><b>{len(m["remediated"])}</b><span>{esc(DOC[lang]["remediated"])}</span></li>' if m["remediated"] else "") + "</ul>"
        if "remediation_plan" in section:
            for group_label, group_items in section["remediation_plan"]:
                items_html = "".join(f"<li><strong>{esc(fid)}</strong> — {esc(title)} ({shown(sev)})</li>" for fid, title, sev in group_items)
                part += f'<h3>{esc(group_label)}</h3><ul class="rem-list">{items_html}</ul>'
        mode = section.get("findings")
        if mode and not m["chosen"]:
            part += f'<p>{empty_text(lang)}</p>'
        for group, rows_ in (("open", m["chosen"]), ("fixed", m["remediated"])):
            if not mode or not rows_:
                continue
            if group == "fixed":
                part += f'<h3>{esc(DOC[lang]["remediated"])} ({len(rows_)})</h3>'
            columns = section.get("columns")
            if columns:
                head = "".join(f"<th>{labels[k]}</th>" for k in columns)
                rows_only = section is destination and mode == "table" and not section.get("short")
                rows_html = "".join(("<tr" + finding_anchor(r) + ">" if rows_only else "<tr>") + "".join(
                    f"<td>{column(r, k)}</td>" for k in columns) + "</tr>" for r in rows_)
                part += f"<table><thead><tr>{head}</tr></thead><tbody>{rows_html}</tbody></table>"
            if mode in ("full", "grid"):
                render = finding_html if mode == "full" else finding_grid_html
                cards = (render(r, lang, section.get("fields"), section.get("figures", {}).get(id(r), ()), sizes, shown_controls, md) for r in rows_)
            elif section.get("short"):
                cards = (short_html(r, lang, section.get("fields", ("impact",)), md) for r in rows_)
            else:
                continue
            if section is destination:  # only the card's own leading heading, never Markdown
                part += "".join(card.replace("<h3>", f"<h3{finding_anchor(r)}>", 1) for r, card in zip(rows_, cards, strict=True))
            else:
                part += "".join(cards)
        parts.append(f'<section class="pn">{part}</section>' if section.get("new_page") else f"<section>{part}</section>")
    if pdf:
        heading = "Índice" if lang == "es" else "Contents"
        parts.insert(1, f'<nav><strong>{heading}</strong>{"".join(links)}</nav>')
    if strips and m["running"]:  # spec 063a (REQ-RPT-106): la vista previa muestra el encabezado/pie como franjas sobre el documento
        franja = lambda posiciones, clase: (f'<div class="pp {clase}">'
                                            + "".join(f"<span>{esc(PAGE_PREVIEW) if v is None else esc(v)}</span>" for v in posiciones) + "</div>")
        tiene = lambda posiciones: any(v is not None and v != "" for v in posiciones)  # `vacio` es ""; no cuenta como texto ni contador
        if tiene(m["running"]["encabezado"]):
            parts.insert(0, franja(m["running"]["encabezado"], "pp-a"))
        if tiene(m["running"]["pie"]):
            parts.append(franja(m["running"]["pie"], "pp-b"))
    return "".join(parts)


PRINT_CSS = """
.print-hint{max-width:60rem;margin:0 auto 1rem;padding:10px 14px;background:#fbf4e6;border-left:3px solid #d9b45f;color:#6b5311;font:13px/1.5 Inter,system-ui,sans-serif}
.print-wrap{width:100%;border-collapse:collapse;table-layout:fixed}.doc td,.doc th{overflow-wrap:anywhere}.print-wrap>tbody>tr>td,.print-wrap>.print-foot>tr>td{padding:0}.print-foot{display:none}
@page{size:A4;margin:14mm 14mm 18mm;@bottom-right{content:counter(page) " / " counter(pages);font:9px Inter,system-ui,sans-serif;color:#4a554f}}
@media print{
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
html,body{background:#fff}body{padding:0}.print-hint{display:none}.doc{max-width:none;margin:0}
.print-foot{display:table-footer-group}.print-foot td{padding-top:5mm;color:#4a554f;font:9px Inter,system-ui,sans-serif;letter-spacing:.1em;text-transform:uppercase}
.cover{grid-template-columns:repeat(2,minmax(0,1fr))}.tiles{grid-template-columns:repeat(4,minmax(0,1fr))}
.doc h2,.doc h3{break-after:avoid}.doc-head,.cover,.tiles,.doc article,.doc tr{break-inside:avoid}.doc pre{break-inside:auto}
}
"""


PRINT_HINT = {"es": "Para guardar como PDF: Ctrl+P → Guardar como PDF. Desmarca «Encabezados y pies de página» del navegador.",
              "en": "To save as PDF: Ctrl+P → Save as PDF. Untick the browser's \u201cHeaders and footers\u201d option."}


# spec 063a (T4, REQ-RPT-106): lo que la descarga añade cuando la plantilla trae encabezado/pie propios o saltos de página.
# En pantalla valen RUNNING_CSS/PN_CSS (chrome, parte `report`); en papel, el encabezado va en el `thead` repetido del `table.print-wrap`
# y el contador viaja por los margen-box de @page (abajo, el cambio de caja). `.print-wrap .pp` (CA8): en la descarga `.doc-oscuro .pp`
# no alcanza a thead/tfoot (fuera de <main>) y `.pp{color:#4a554f}` ganaría al color heredado del `td`.
PAGE_PREVIEW = "N / M"
PAGE_BOX = {("encabezado", 0): "top-left", ("encabezado", 1): "top-right", ("pie", 0): "bottom-left", ("pie", 1): "bottom-right"}
RUNNING_PRINT_CSS = (".print-head{display:none}.print-wrap>.print-head>tr>td{padding:0}"
                     "@media print{.print-head{display:table-header-group}.print-head td{padding-bottom:5mm;color:#4a554f;font:9px Inter,system-ui,sans-serif;letter-spacing:.1em;text-transform:uppercase}}")
DARK_RUNNING_PRINT_CSS = ".print-wrap .pp{color:#A4B1CD}"
PN_PRINT_CSS = "@media print{.doc .pn{break-before:page;border-top:0;padding-top:0;margin-top:0}}"

DOWNLOAD_CSS = "body{margin:0;padding:2rem 1rem;background:#fff}.doc{max-width:60rem;margin:0 auto}" + DOC_CSS + PRINT_CSS


DOWNLOAD_CSS_BY_ACCENT = {name: DOWNLOAD_CSS + (ACCENT_CSS if name != "grafito" else "") for name in ACCENTS}


DOWNLOAD_CSS_HASHES = {name: base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
                       for name, css in DOWNLOAD_CSS_BY_ACCENT.items()}


DOWNLOAD_CSS_HASH = DOWNLOAD_CSS_HASHES["grafito"]


GEKKO_LOGO_URL = f'url(data:image/png;base64,{BRAND_PNG["horizontal-claro"]})'


def download_css(template: Plantilla, figures: bool = False, papel: str | None = None, ocultar_logo: bool = False) -> tuple[str, str]:
    """The download's CSS and its hash; FIGURE_CSS only when the page carries at least one figure, ED_TABLE_CSS only when the template
    declares a `cuadro` section, FICHA_TBL_CSS only when it uses `grilla` or `remediacion_plazo`, and dark theme rules only when
    `tema` is `oscuro`, so a built-in page without captures is the one of before.
    `papel` "carta" (spec 028 D6) swaps the one `@page` size: that CSS is never the precomputed one, so its hash is computed.
    `ocultar_logo` (spec 061) swaps the default logo's `url(...)` for `none` BEFORE the mark and dark swaps and skips both: no byte of the
    issuer logo (horizontal-claro, horizontal-oscuro or the brand's clean image) rides in the download's <style>; that CSS is never
    the precomputed one, so its hash is always computed."""
    mark = template.marca
    accent = template.datos["acento"]
    colores = template.datos.get("colores")  # spec 063a (REQ-RPT-106): `propio` no está en DOWNLOAD_CSS_BY_ACCENT; la base es la genérica + ACCENT_CSS
    css = (DOWNLOAD_CSS + ACCENT_CSS) if colores else DOWNLOAD_CSS_BY_ACCENT[accent]
    letter = papel == "carta"
    tables = has_tables(template)
    dark = is_dark_template(template)
    md = uses_markdown(template)  # spec 062b: the Markdown sheet rides only with a `markdown` template, together with ED_TABLE_CSS for its `table.ed`
    grid = uses_grid_card(template) or any(s.get("remediacion_plazo") for s in template.datos["secciones"])
    cab63 = tuple(template.datos.get("encabezado", RUNNING_DEFAULT["encabezado"]))  # spec 063a (REQ-RPT-106): mismo criterio que report_model
    pie63 = tuple(template.datos.get("pie", RUNNING_DEFAULT["pie"]))
    running = (cab63, pie63) != (RUNNING_DEFAULT["encabezado"], RUNNING_DEFAULT["pie"])
    pn = any(s.get("pagina_nueva") for s in template.datos["secciones"])
    if letter:
        assert css.count("@page{size:A4;") == 1
        css = css.replace("@page{size:A4;", "@page{size:letter;", 1)
    if ocultar_logo:  # spec 061: `none` first; the mark and dark swaps would re-plant a logo over it
        css = css.replace(GEKKO_LOGO_URL, "none", 1)
    if mark is not None and not ocultar_logo:
        css = css.replace(GEKKO_LOGO_URL, f"url(data:{mark.mime};base64,{base64.b64encode(mark.limpio).decode()})", 1)
    elif dark and not ocultar_logo:
        css = css.replace(GEKKO_LOGO_URL, f'url(data:image/png;base64,{BRAND_PNG["horizontal-oscuro"]})', 1)
    if mark is None and not figures and not template.logo_cliente and not letter and not tables and not dark and not grid and not ocultar_logo and not md and not running and not pn and not colores:
        return css, DOWNLOAD_CSS_HASHES[accent]
    css += ((FIGURE_CSS if figures else "") + (CLIENT_CSS if template.logo_cliente else "") + (ED_TABLE_CSS if tables or md else "")
            + (FICHA_TBL_CSS if grid else "") + (_DARK_DOC_BASE + DARK_PRINT_CSS if dark else "") + (MD_CSS if md else "")
            + (RUNNING_CSS + RUNNING_PRINT_CSS + (DARK_RUNNING_PRINT_CSS if dark else "") if running else "")
            + (PN_CSS + PN_PRINT_CSS if pn else ""))
    if running:  # spec 063a (REQ-RPT-106): el contador del pie de @page sigue a la posición de `pagina`, y sin `pagina` se apaga
        donde = next(((lugar, i) for lugar, pos in (("encabezado", cab63), ("pie", pie63)) for i, p in enumerate(pos) if p == "pagina"), None)
        if donde is not None and donde != ("pie", 1):
            n = css.count("@bottom-right{")
            if n != (2 if dark else 1):
                raise ValueError(f"download_css: se esperaban {2 if dark else 1} cajas @bottom-right en el CSS y hay {n}")
            css = css.replace("@bottom-right{", f"@{PAGE_BOX[donde]}{{")
        elif donde is None:
            contador = 'content:counter(page) " / " counter(pages)'
            if css.count(contador) != 1:
                raise ValueError("download_css: el contador de página no aparece una sola vez")
            css = css.replace(contador, "content:none")
    if colores:  # spec 063a: el molde va al final del todo, después del cambio de caja: sólo tres hexes ya validados entran al <style>
        css += _chrome.molde_css(colores)
    return css, base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()


def print_csp(digest: str) -> str:
    return f"default-src 'none'; style-src 'sha256-{digest}'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"


PRINT_CSP = f"default-src 'none'; style-src 'sha256-{DOWNLOAD_CSS_HASH}'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"


PDF_STYLE = """<style data-pdf>
.print-wrap,.print-wrap>tbody,.print-wrap>tbody>tr,.print-wrap>tbody>tr>td{display:block}
.print-wrap>.print-head{position:running(pdf-head)}.print-wrap>.print-foot{position:running(pdf-foot)}
.print-head,.print-foot,.print-head>tr,.print-foot>tr,.print-head td,.print-foot td{display:block;width:100%}
.doc .num{flex:none;white-space:nowrap}
@page{@top-center{content:element(pdf-head);width:82%}@bottom-center{content:element(pdf-foot);width:82%}
@top-left{white-space:nowrap}@top-right{white-space:nowrap}
@bottom-left{white-space:nowrap}@bottom-right{white-space:nowrap}}
@page :first{@top-left{content:none}@top-center{content:none}@top-right{content:none}
@bottom-left{content:none}@bottom-center{content:none}@bottom-right{content:none}}
.doc nav{break-before:page;break-after:page}
.doc nav strong{display:block;font-size:1.5em;break-after:avoid}
.doc nav a{display:block;position:relative;padding:0.3em 4em 0.3em 0;color:inherit;text-decoration:none;break-inside:avoid}
.doc nav a[href^="#h-"]{margin-left:2em}
.doc nav a::after{content:target-counter(attr(href), page);position:absolute;right:0;width:4em;text-align:right}
.doc h2,.doc h3{break-after:avoid}
</style>"""


def report_html(rows: list[dict], lang: str, tipo: str = "tecnico", draft: dict | None = None, workspace: str = "", plantillas=None, figures=None, *, pdf: bool = False) -> str:
    templates = load_templates()[0] if plantillas is None else plantillas
    m = report_model(rows, lang, tipo, present_draft(draft), workspace, templates, figures)
    accent = m["accent"]
    template = templates[tipo]
    css, digest = download_css(template, figures=bool(figures), papel=(draft or {}).get("papel"), ocultar_logo=(draft or {}).get("ocultar_logo") is True)  # spec 061: the <meta> CSP admits the <style> that ships: same read, same digest
    doc_class = ACCENT_CLASS[accent] + TEMA_CLASS[m["theme"]]
    footer = esc(m["classification"])
    head, foot = "", f'<tfoot class="print-foot"><tr><td>{footer}</td></tr></tfoot>'
    if m["running"]:  # spec 063a (REQ-RPT-106): en la descarga el encabezado/pie van en thead/tfoot del print-wrap; `pagina` deja el span vacío (lo dibuja el margen @page)
        fila = lambda posiciones: '<div class="pp">' + "".join(f"<span>{esc(v)}</span>" if isinstance(v, str) and v else "<span></span>" for v in posiciones) + "</div>"
        if any(isinstance(v, str) and v for v in m["running"]["encabezado"]):
            head = f'<thead class="print-head"><tr><td>{fila(m["running"]["encabezado"])}</td></tr></thead>'
        foot = f'<tfoot class="print-foot"><tr><td>{fila(m["running"]["pie"])}</td></tr></tfoot>' if any(isinstance(v, str) and v for v in m["running"]["pie"]) else ""
    return (f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><title>{esc(m["title"])}</title>'
            f'<meta http-equiv="Content-Security-Policy" content="default-src &#x27;none&#x27;; style-src &#x27;sha256-{digest}&#x27;; img-src data:">'
            f'<style>{css}</style>{PDF_STYLE if pdf else ""}</head><body><p class="print-hint">{esc(PRINT_HINT[lang])}</p>'
            f'<table class="print-wrap">{head}<tbody><tr><td><main class="doc{doc_class}">{report_body_for(rows, lang, tipo, draft, workspace, templates, logo="css", figures=figures, pdf=pdf)}</main></td></tr></tbody>'
            f'{foot}</table></body></html>')


def report_page(ctx: Ctx, name: str, body: str, head: tuple[str, str], colores: dict | None = None,
               conecta: tuple[str, ...] = ()) -> Response:  # spec 064b T5: `conecta` son las rutas de `connect-src` de esta página
    return page(ctx, "Reporte", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Reporte", None)],
                f'<div class="report">{body}</div>', workspace=name, nav="reporte", script=True, head=head, colores=colores, conecta=conecta)


def brand_photo(plantillas: dict, tipo: str, choice: str | None, brands: dict) -> tuple[dict, str, bool]:
    """(the templates with the brand `choice` names on `tipo`, the chosen id or "", whether that id is gone or invalid): one photo per request.
    `choice` is the effective choice of the workspace (None = its file is there but not valid)."""
    if choice is None:
        return plantillas, "", True
    if tipo not in plantillas or not choice:
        return plantillas, choice, False
    mark = brands.get(choice)
    if mark is None:
        return plantillas, choice, True
    return {**plantillas, tipo: plantillas[tipo]._replace(marca=mark)}, choice, False


CLASSIFICATIONS = {"es": ("CONFIDENCIAL · BORRADOR", "CONFIDENCIAL", "USO INTERNO", "RESTRINGIDO", "PÚBLICO"),
                   "en": ("CONFIDENTIAL · DRAFT", "CONFIDENTIAL", "INTERNAL USE", "RESTRICTED", "PUBLIC")}


FICHAS = {"completado": ("Completado", "circle-check"), "vacio": ("Vacío", ""), "edicion": ("En edición", "clock"), "auto": ("Automático", ""), "repetida": ("Repetida", "")}  # fixed texts: no value of a draft or a ledger reaches a class


LOCAL_CHIP = '<span class="chip">local</span>'  # spec 062a (REQ-RPT-099/AC3): the origin badge; `.chip` is existing CSS (0 new bytes); the text is a literal, never template content
VERSION_CHIP = '<span class="chip">versión anterior</span>'  # spec 063a (REQ-RPT-105): the draft is drawn by an older pinned copy; only the open format carries it (P-2)
ACTUALIZAR_BOTON = '<button form="borrador" type="submit" name="accion" value="actualizar" class="secondary">Usar la versión actual</button>'
AVISO_AYUDA = '<p class="fila-ayuda">Actualiza solo el diseño a la versión vigente de la biblioteca; tus textos del borrador se conservan.</p>'
AVISO_ANTERIOR = ('<div class="notice" role="status"><p>Este reporte usa una versión anterior de «{etiqueta}» para mantener intacto lo ya guardado.</p>'
                  + ACTUALIZAR_BOTON + AVISO_AYUDA + "</div>")
AVISO_AUSENTE = ('<div class="notice" role="alert"><p>La copia de la plantilla con la que se guardó este reporte no está en este equipo.</p>'
                 + ACTUALIZAR_BOTON + AVISO_AYUDA + "</div>")
AVISO_MALA = ('<div class="notice" role="alert"><p>La copia de la plantilla con la que se guardó este reporte no es válida: <code class="ruta">{ruta}</code>. '
              'Quita ese archivo y recarga la página para poder pasar a la versión actual sin perder tu borrador.</p></div>')
AVISO_ORDEN = ('<div class="notice" role="status"><p>El orden guardado de las secciones no coincide con la plantilla actual: se muestra el orden de la plantilla.</p></div>')  # spec 063b (IA2): sale sólo cuando la regla de `read_draft` quitó el orden guardado


def pick_links(options, current: str, make) -> str:
    """A segmented control of plain links (GET): `options` are (value, label) with the label already escaped."""
    return " ".join(f'<a href="{make(value)}"{" aria-current=" + chr(34) + "true" + chr(34) if value == current else ""}>{label}</a>' for value, label in options)


def ficha(kind: str, spare: bool = False) -> str:
    """The state chip of a row. The spare one (hidden, `data-ficha-viva`) is the «En edición» the script shows while the operator types."""
    label, icon = FICHAS["edicion" if spare else kind]
    return f'<span class="chip chip-{"edicion" if spare else kind}" {"data-ficha-viva hidden" if spare else "data-ficha"}>{ico(icon) if icon else ""}{label}</span>'


def ordered_sections(template: dict, draft: dict | None) -> list[tuple[str, dict]]:
    """(key, section) in the order the draft says (the template's own without `orden`): what the rows and the sheet follow."""
    keys = section_keys(template)
    by_key = dict(zip(keys, template["secciones"]))
    wanted = [k for k in (draft or {}).get("orden") or [] if k in by_key]
    return [(k, by_key[k]) for k in (*wanted, *(k for k in keys if k not in wanted))]


def template_shows_artifact(template: dict) -> bool:
    """Spec 060: whether the template's findings ask for the structured Artifact field (`hallazgos.campos`), which is when the
    preview offers the Artefactos toggle. It never sanitizes free text: mentions inside command, evidence.output, repro or
    corroboration stay as written, and `findings.jsonl` (REQ-LED-012) is untouched — the evidence stays auditable in the ledger."""
    return any("artifact" in (spec.get("hallazgos") or {}).get("campos", ()) for spec in template["secciones"])


def draft_form(ctx: Ctx, name: str, tipo: str, lang: str, saved: dict | None, seen: str, plantillas=None, view: str = "documento", brands=None,
               choice: str | None = "", choice_seen: str = "ninguno", anterior: bool = False,
               live_shas: list[str] | None = None, canon: bool = False, marco: str | None = None) -> tuple[str, str, str]:
    """(the empty #borrador form with its hidden fields, the Configuración panel, the Contenido panel). Every control of the editor sits outside
    the form and says form="borrador" (spec 028 D1), so the Identidad panel can hold its own forms."""
    plantillas = load_templates(ctx.templates)[0] if plantillas is None else plantillas
    shown, kept = ctx.draft_values or saved or {}, saved or {}
    brands = load_brands()[0] if brands is None else brands
    chosen_mark = brands.get(choice or "")
    notice = (f'<p class="notice" role="alert">{esc(ctx.draft_message)}'
              + (f' <code class="ruta">{esc(ctx.draft_path)}</code>' if ctx.draft_path else "") + "</p>") if ctx.draft_message and not canon else ""  # spec 063a (CA3): la ruta va detrás, escapada, en su `<code>`
    template = plantillas[tipo].datos
    paper = shown.get("papel") if shown.get("papel") in PAPELES else "a4"
    shows_artifact = template_shows_artifact(template)  # spec 060: the toggle only where the template draws the Artifact field
    artifacts_hidden = shown.get("ocultar_artefactos") is True
    logo_hidden = shown.get("ocultar_logo") is True  # spec 061: «Sin logo» of the issuer, the state shown (unsaved counts for the preview, as with the paper)
    action = f"/w/{esc(name)}/reporte/borrador"
    link = lambda **change: esc(f"/w/{name}/reporte?" + urlencode({"tipo": tipo, "idioma": lang, "vista": view, **change}))  # hotfix 061: absolute path to the report, like `download` below — after a preview POST the browser sits on /reporte/borrador and a relative "?tipo=" would 404
    types = tuple((key, esc(value.datos["etiqueta"]) + (LOCAL_CHIP if value.local else "") + (VERSION_CHIP if anterior and key == tipo else "")) for key, value in plantillas.items())  # spec 062a (REQ-RPT-099): the «local» badge comes from Plantilla.local, never from the template's text; spec 063a: only the open format carries «versión anterior» (P-2)
    ones = []
    for key in (k for k in ONE_LINE if k in template["borrador"]):
        default = chosen_mark.nombre if key == "autor" and chosen_mark else template["textos"][lang][key]
        ones.append(f'<label>{DRAFT_LABELS[key]}<input type="text" form="borrador" name="{key}" value="{"" if canon else esc(text(shown.get(key, "")))}" placeholder="{esc(default)}" title="{esc(default)}"'
                    f'{" list=" + chr(34) + "clasificaciones" + chr(34) if key == "clasificacion" else ""}></label>')
    first = template["textos"][lang]["clasificacion"]
    datalist = '<datalist id="clasificaciones">' + "".join(f'<option value="{esc(o)}">' for o in (first, *(c for c in CLASSIFICATIONS[lang] if c != first))) + "</datalist>"
    huer_html = "".join('<div class="notice"><label class="edit-field">' + esc(DRAFT_LABELS[k] if k in DRAFT_KEYS else "Campo propio")
                        + '<textarea readonly rows="4">' + esc(texto) + "</textarea></label></div>" for k, texto in (() if canon else ctx.draft_huerfanos))  # spec 063b (P-10): fuera del formulario y sin `form`, el texto que la plantilla ya no admite; D-T13-3: la grilla `.edit-field` va en el <label>, que sí tiene el rótulo y el <textarea> como hijos directos (P063B-I-07)
    form = (f'{notice}{huer_html}<form id="borrador" class="edit-form draft-form" data-guard{" data-sin-guardar" if ctx.draft_values or canon else ""} method="post" action="{action}">'
            f'<input type="hidden" name="tipo" value="{tipo}"><input type="hidden" name="idioma" value="{lang}"><input type="hidden" name="vista" value="{view}"><input type="hidden" name="visto" value="{seen}">'
            f'<input type="hidden" name="marca" value="{choice or ""}"><input type="hidden" name="visto_marca" value="{choice_seen}">'
            f'<input type="hidden" name="papel" value="{paper}" autocomplete="off">'
            + f'<input type="hidden" name="ocultar_logo" value="{1 if logo_hidden else 0}" autocomplete="off">'  # spec 061: the state shown, like `papel`; any `elegir` resets it
            + (f'<input type="hidden" name="ocultar_artefactos" value="{1 if artifacts_hidden else 0}" autocomplete="off">' if shows_artifact else "")  # spec 060: the shown state, like `papel`
            + f'<input type="hidden" name="ficha" value="{ticket(ctx, "borrador", name, tipo, seen, choice_seen)}">'
            + (f'<input type="hidden" name="marco" value="{marco}">' if marco is not None else "") + '</form>')
    config = bloque("config", "file", "Configuración del reporte", f'{esc(template["etiqueta"])}{(LOCAL_CHIP if plantillas[tipo].local else "")}{(VERSION_CHIP if anterior else "")} · {lang.upper()}',
                    '<div class="cfg-grid">'
                    f'<div class="cfg-field"><span>Formato</span><div class="segmented">{pick_links(types, tipo, lambda v: link(tipo=v))}</div></div>'
                    f'<div class="cfg-field"><span>Plantillas</span><a href="/w/{esc(name)}/plantillas">Gestionar plantillas</a></div>'  # spec 063b T2: the only entry to the library; its exact markup is what the T0 zero-diff script strips
                    f'<div class="cfg-field"><span>Idioma</span><div class="segmented">{pick_links((("en", "English"), ("es", "Español")), lang, lambda v: link(idioma=v))}</div></div>'
                    + (f'<div class="cfg-field"><span>Artefactos</span><div class="segmented" role="group" aria-label="Artefactos en el reporte">' + "".join(
                        f'<button type="submit" form="borrador" name="usar_artefactos" value="{value}" formaction="/w/{esc(name)}/reporte/borrador#vista-previa" aria-pressed="{"true" if (value == "ocultar") == artifacts_hidden else "false"}">{label}</button>'
                        for value, label in (("mostrar", "Mostrar"), ("ocultar", "Ocultar"))) + '</div></div>' if shows_artifact else "")  # spec 060: preview-only like the paper; a save decides what downloads carry
                    + f'{"".join(ones)}</div>{datalist}', True)
    sections = ordered_sections(template, shown)
    editorial = dict.fromkeys(spec.get("prosa") or spec.get("cuadro") for _, spec in sections if spec.get("prosa") or spec.get("cuadro"))
    md = uses_markdown(plantillas[tipo])  # spec 062b T6 (REQ-RPT-103): the format bar rides only on prose rows of a `markdown` template
    live_shas = live_shas if md and live_shas is not None else []
    # spec 029 D9: one editorial section open at a time (a native group), unless two or more come «En edición»: then all of those open (028 D5)
    group = ' name="seccion"' if canon or sum(text(shown.get(f, "")) != text(kept.get(f, "")) for f in editorial) < 2 else ""
    rows, written, editable, editing, seen_fields = [], 0, 0, False, set()
    for position, (key, spec) in enumerate(sections):
        title = esc(spec["titulo"][lang])
        up, down = ("" if position else " disabled"), ("" if position < len(sections) - 1 else " disabled")
        row_action = f"{action}#fila-{key}"
        mover = (f'<span class="mover"><button type="submit" form="borrador" name="mover" value="{key}:arriba" formaction="{row_action}"{up} aria-label="Subir {title}">↑</button>'
                 f'<button type="submit" form="borrador" name="mover" value="{key}:abajo" formaction="{row_action}"{down} aria-label="Bajar {title}">↓</button></span>'
                 f'<button type="submit" form="borrador" name="accion" value="previsualizar" formaction="{row_action}" hidden data-soltar tabindex="-1">Vista previa</button>'
                 f'<input type="hidden" form="borrador" name="orden" value="{key}" autocomplete="off">')
        is_table = "cuadro" in spec
        field = spec["cuadro"] if is_table else spec.get("prosa")
        if field is None or field in seen_fields:
            rows.append(f'<li class="fila fija" id="fila-{key}" data-fila><div class="fila-t"><span>{title}</span>{ficha("auto" if field is None else "repetida")}</div>{mover}</li>')
            continue
        seen_fields.add(field)
        now, before = text(shown.get(field, "")), text(kept.get(field, ""))
        state = "completado" if canon else "edicion" if now != before else "vacio" if _blank(now) else "completado"
        editable += 1
        written += not _blank(now)
        editing = editing or (state == "edicion" and not canon)
        placeholder = ("Columna 1 | Columna 2 | Columna 3" if lang == "es" else "Column 1 | Column 2 | Column 3") if is_table else f'Editar {esc(spec["titulo"][lang].lower())}…'
        rows.append(f'<li class="fila" id="fila-{key}" data-fila><details{" open" if state == "edicion" and not canon else ""}{group}><summary>{ico("file")}<span id="sec-{key}">{title}</span>'
                    f'{ficha(state)}{ficha(state, True) if state != "edicion" else ""}</summary>'
                    + (md_bar_html(spec["titulo"][lang], live_shas, opciones=not canon) if md and not is_table else "")
                    + f'<textarea form="borrador" name="{field}" rows="6" aria-labelledby="sec-{key}" placeholder="{placeholder}">{"" if canon else esc(now)}</textarea>'
                    f'{"<p class=" + chr(34) + "fila-nota" + chr(34) + ">Vacío: no sale en el reporte.</p>" if _blank(now) else ""}</details>{mover}</li>')
    content = bloque("contenido", "pencil", "Contenido editorial", f"{written}/{editable}",
                     f'<ul class="filas">{"".join(rows)}</ul>'
                     '<p class="fila-ayuda">El borrador es texto de presentación del operador: no es evidencia. Se guarda dentro del workspace y la retención del engagement lo alcanza.</p>',
                     False if canon else editing or bool(ctx.draft_message))
    # spec 064b T4: el formulario de captura pegada, sólo con plantilla `markdown`, después de `#borrador`, con sus avisos ocultos
    captura = ""
    if md:
        captura = (f'<form id="captura" hidden method="post" action="/w/{esc(name)}/reporte/captura" enctype="multipart/form-data"'
                   f' data-max-bytes="{GALLERY_IMAGE_MAX_BYTES}" data-antes="{esc(MD_BAR_CAPTURA[0])}" data-despues="{esc(MD_BAR_CAPTURA[1])}">'
                   f'<input type="hidden" name="ficha" value="{ticket(ctx, "captura", name)}"></form>'
                   '<div data-captura-avisos>'
                   '<p class="notice" role="status" data-captura="subiendo" hidden>Subiendo captura…</p>'
                   '<p class="notice" role="status" data-captura="hecho" hidden>Imagen guardada en Adjuntos y citada en el texto.</p>'
                   '<p class="notice" role="alert" data-captura="fallo" hidden>No se pudo guardar la imagen. Prueba de nuevo o súbela en «Adjuntos».</p>'
                   + "".join(f'<p class="notice" role="alert" data-captura="f{n}" hidden>{esc(frase)}</p>' for n, frase in enumerate(FRASES_CAPTURA, 1))
                   + '</div>')
    return form + captura, config, content


def bloque(ident: str, icon: str, title: str, chip: str, inner: str, opened: bool = False) -> str:
    """A foldable panel of the editor column (spec 028 D15, D17): icon, title and a state chip in the summary; the title is the panel's heading."""
    return (f'<details class="bloque" id="{ident}"{" open" if opened else ""}><summary>{ico(icon)}<span>{title}</span>'
            + (f'<span class="chip">{chip}</span>' if chip else "")  # P063B-I-06: sin chip vacío
            + f'</summary><div class="bloque-c">{inner}</div></details>')


def assemble_saved_download(
    ctx: Ctx,
    name: str,
    params: dict[str, list[str]],
    ext: str,
    *,
    require_all_pins: bool = False,
    plantillas=None,
) -> tuple[int, object]:
    """Shared saved-download assembly for GET .md/.html/.imprimir and POST /reporte.pdf (spec 066 W3).
    Reads each backing resource once and resolves all 409 pin/integrity checks prior to any PDF runtime call."""
    plantillas, _errores = load_templates(ctx.templates) if plantillas is None else (plantillas, [])
    ledger = _core.read_ledger(ctx.root, name)
    raw_lang = params.get("idioma", ["en"])[0]
    if require_all_pins and raw_lang not in LABELS:
        return 400, fixed(400, ctx)
    lang = raw_lang if raw_lang in LABELS else "en"
    requested_tipo = params.get("tipo", [""])[0]
    explicit_tipo = bool(requested_tipo) and requested_tipo in plantillas
    if not require_all_pins and requested_tipo and requested_tipo not in plantillas:
        return 404, fixed(404, ctx)
    tipo = requested_tipo if (explicit_tipo or require_all_pins) else "tecnico"
    if ledger.error:
        return 409, (409, response_headers(ctx), UNREADABLE.encode())
    if ledger.bad:
        return 409, (409, response_headers(ctx), b"ledger roto")
    rows = [r for _, r in ledger.rows]
    saved_d = read_draft(ctx.root / "engagements" / name, tipo, plantillas) if tipo in plantillas else None
    saved, draft_digest, draft_error = (saved_d.fields, saved_d.digest, saved_d.error) if saved_d is not None else (None, "ninguno", "")
    if saved_d is not None:
        plantillas = {**plantillas, tipo: saved_d.plantilla}
    brands, _brand_notices = load_brands() if tipo in plantillas else ({}, [])
    picked, _choice_seen, choice_note = read_brand_choice(ctx.root / "engagements" / name) if tipo in plantillas else (None, "ninguno", "")
    saved_choice = effective_brand(picked, choice_note, saved)
    saved_templates, _, saved_missing = brand_photo(plantillas, tipo, saved_choice, brands)
    client_logo, client_seen, client_note = read_client_logo(ctx.root / "engagements" / name) if tipo in plantillas else (None, "ninguno", "")
    saved_templates = {**saved_templates, tipo: saved_templates[tipo]._replace(logo_cliente=client_logo)} if tipo in plantillas else saved_templates
    fmt = lambda n: f"{n:,}".replace(",", " ")

    supplied_template = params.get("plantilla", [""])[0]
    if tipo not in plantillas or ((require_all_pins or supplied_template) and supplied_template != plantillas[tipo].sha256):
        return 409, (409, response_headers(ctx), b"La plantilla cambi\xc3\xb3")
    if saved_missing:
        return 409, (409, response_headers(ctx), "La marca elegida ya no existe".encode())
    mark = saved_templates[tipo].marca
    supplied_logo = params.get("logo", [""])[0]
    if (require_all_pins or supplied_logo) and supplied_logo != (mark.sha256 if mark else "ninguno"):
        return 409, (409, response_headers(ctx), "La marca cambió".encode())
    if client_note:
        return 409, (409, response_headers(ctx), "El logo del cliente no es válido".encode())
    supplied_client = params.get("logo_cliente", [""])[0]
    if (require_all_pins or supplied_client) and supplied_client != (client_seen if client_logo else "ninguno"):
        return 409, (409, response_headers(ctx), "El logo del cliente cambió".encode())
    supplied = params.get("ledger", [""])[0]
    if not re.fullmatch(r"[0-9a-f]{64}", supplied) or supplied != ledger.digest:
        return 409, (409, response_headers(ctx), f'<p>El reporte cambió. <a href="/w/{esc(name)}/reporte">Abrir reporte</a></p>'.encode())
    if saved_d is not None and saved_d.fijada in ("ausente", "mala"):
        return 409, (409, response_headers(ctx), f'<p>La copia de la plantilla no está disponible. <a href="/w/{esc(name)}/reporte">Abrir reporte</a></p>'.encode())
    if draft_error or params.get("borrador", ["ninguno"])[0] != draft_digest:
        return 409, (409, response_headers(ctx), f'<p>El borrador cambió. <a href="/w/{esc(name)}/reporte">Abrir reporte</a></p>'.encode())
    try:
        figs, fig_total = report_figures(ctx.root / "engagements" / name, rows, plantillas[tipo], saved)
        fig_error = ""
    except Refusal as error:
        figs, fig_total, fig_error = {}, 0, str(error)
    open_report = f'. <a href="/w/{esc(name)}/reporte">Abrir reporte</a></p>'
    if fig_error:
        return 409, (409, response_headers(ctx), f"<p>{esc(fig_error)}{open_report}".encode())
    if ext != "md" and fig_total > REPORT_IMAGES_MAX_BYTES:
        return 409, (409, response_headers(ctx), (f"<p>Las capturas suman {fmt(fig_total)} bytes; el tope por descarga es {fmt(REPORT_IMAGES_MAX_BYTES)}{open_report}").encode())
    try:
        content, mime = ((render_report(rows, lang, tipo, saved, name, saved_templates, figs).encode(), "text/markdown; charset=utf-8") if ext == "md" else
                         (report_html(rows, lang, tipo, saved, name, saved_templates, figs, pdf=(ext == "pdf")).encode(), "text/html; charset=utf-8"))
    except Exception:
        return 500, fixed(500, ctx)
    stem = f"{name}-reporte-{tipo}-{lang}" if explicit_tipo else f"{name}-reporte-{lang}"
    return 200, {
        "content": content,
        "mime": mime,
        "stem": stem,
        "saved_templates": saved_templates,
        "tipo": tipo,
        "figs": figs,
        "saved": saved,
        "lang": lang,
        "rows": rows,
    }


PDF_AVISO_OCUPADO = "Ya se está generando un PDF. Espera a que termine y vuelve a intentarlo."
PDF_AVISO_TIEMPO = "El PDF tardó demasiado o pasó el límite de memoria. Usa «Exportar PDF» para imprimir desde el navegador."
PDF_AVISO_FALLO = "No se pudo generar el PDF. Usa «Exportar PDF» para imprimir desde el navegador."
PDF_AVISO_SIN_RUNTIME = "No se pudo generar el PDF: Podman no está disponible en esta máquina. Usa «Exportar PDF» para imprimir desde el navegador."
PDF_AVISO_SIN_IMAGEN_HTML = (
    'No se pudo generar el PDF: falta la imagen del generador de PDF. '
    'Créala desde la raíz del repositorio con <code class="clave">make -C toolbox build-pdf</code>. '
    'Usa «Exportar PDF» para imprimir desde el navegador.'
)


def pdf_notice_page(ctx: Ctx, name: str, status: int, notice_html: str) -> Response:
    """Short new-tab notice page for PDF errors (spec 066 §4, P066-03/04, AC10)."""
    body = (
        f'<p class="notice" role="alert">{notice_html}</p>'
        f'<p>Puedes cerrar esta pestaña o volver al reporte. '
        f'<a class="button secondary" href="/w/{esc(name)}/reporte">Volver al reporte</a></p>'
    )
    _ok, headers, raw = page(ctx, "PDF", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Reporte", f"/w/{name}/reporte"), ("PDF", None)], body, workspace=name)
    return status, headers, raw


def pdf_success_response(ctx: Ctx, stem: str, pdf_bytes: bytes) -> Response:
    """AC9 PDF deliverable response: single application/pdf Content-Type, attachment, nosniff, no-store, CORP, CSP."""
    headers = [
        ("Content-Type", "application/pdf"),
        ("Content-Disposition", f'attachment; filename="{stem}.pdf"'),
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "no-store"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Content-Security-Policy", "default-src 'none'"),
        ("X-Gekko-Report", "1"),
    ]
    return 200, headers, pdf_bytes


@contextlib.contextmanager
def pdf_turn(ctx: Ctx):
    # One lifecycle gate shared by all copies of this server's context. flock
    # then serializes different modules of the same UID, before any assembly.
    if not ctx.pdf_busy.acquire(blocking=False):
        raise _pdf.TurnBusy
    try:
        if ctx.stopping.is_set():
            raise _pdf.Cancelled
        deadline = time.monotonic() + _release.TOTAL_SECONDS
        with _pdf.turn() as (fd, created):
            yield fd, created, deadline
    finally:
        ctx.pdf_busy.release()


def pdf_execute(ctx: Ctx, name: str, assembled: dict, turn_handle: tuple) -> Response:
    fd, created, deadline = turn_handle
    content = assembled["content"]
    if len(content) > _release.HTML_MAX_BYTES:
        raise _pdf.InvalidPDF
    if time.monotonic() >= deadline - _release.BUDGET.cleanup:
        raise _pdf.RunTimedOut
    result = _pdf.run_pdf(fd, created, content, _release.IMAGE_ID, _release.IMAGE_DIGEST,
                          *_release.runtime_paths(), deadline=deadline, budget=_release.BUDGET,
                          stopping=ctx.stopping.is_set)
    return pdf_success_response(ctx, assembled["stem"], result)


def post_pdf(ctx: Ctx, name: str, query: str, body: bytes, content_type: str) -> Response:
    """Spec 066 W2/W3/W5 (REQ-RPT-109): defenses without touching ledger -> turn -> saved-download pin checks -> execute."""
    if len(body) > PDF_POST_MAX_BODY:
        return too_big(ctx, PDF_POST_MAX_BODY)
    if query:
        return fixed(400, ctx)
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime != "application/x-www-form-urlencoded":
        return fixed(400, ctx)
    fields = parse_pdf_form(body)
    if fields is None or fields["idioma"] not in LABELS:
        return fixed(400, ctx)
    ws_path = ctx.root / "engagements" / name
    if valid_name(name) and ws_path.is_symlink():
        return fixed(409, ctx)
    if name not in _core.discover(ctx.root):
        return fixed(404, ctx)
    ficha = fields.get("ficha", "")
    if not ficha or not ticket_ok(ctx, ficha, "pdf", name):
        return fixed(403, ctx)
    try:
        # The HTTP handler closes the turn after flush, even on disconnect.
        # Direct callers have no socket and finish on return.
        with contextlib.ExitStack() as local:
            turn_handle = (ctx.response_scope or local).enter_context(pdf_turn(ctx))
            params = {k: [v] for k, v in fields.items() if k != "ficha"}
            status, payload = assemble_saved_download(ctx, name, params, "pdf", require_all_pins=True)
            if status == 500:
                return pdf_notice_page(ctx, name, 500, esc(PDF_AVISO_FALLO))
            if status != 200:
                return payload
            return pdf_execute(ctx, name, payload, turn_handle)
    except _pdf.TurnBusy:
        return pdf_notice_page(ctx, name, 409, esc(PDF_AVISO_OCUPADO))
    except _pdf.ManualRecovery:
        return pdf_notice_page(ctx, name, 409, esc(PDF_AVISO_FALLO))
    except _pdf.ImageUnavailable:
        return pdf_notice_page(ctx, name, 503, PDF_AVISO_SIN_IMAGEN_HTML)
    except _pdf.Unavailable:
        return pdf_notice_page(ctx, name, 503, esc(PDF_AVISO_SIN_RUNTIME))
    except _pdf.Cancelled:
        return pdf_notice_page(ctx, name, 503, esc(PDF_AVISO_FALLO))
    except _pdf.RunTimedOut:
        return pdf_notice_page(ctx, name, 504, esc(PDF_AVISO_TIEMPO))
    except (_pdf.LimitsFailed, _pdf.InvalidPDF):
        return pdf_notice_page(ctx, name, 502, esc(PDF_AVISO_FALLO))
    except Exception:
        # Never include process diagnostics or the contents of the report.
        return pdf_notice_page(ctx, name, 500, esc(PDF_AVISO_FALLO))


def report_route(ctx: Ctx, name: str, path: str, query: str, plantillas=None) -> Response:
    if path.rsplit("/", 1)[-1] != "reporte":
        ext = path.rsplit(".", 1)[-1]
        status, payload = assemble_saved_download(ctx, name, parse_qs(query), ext, require_all_pins=False, plantillas=plantillas)
        if status != 200:
            return payload  # type: ignore[return-value]
        data = payload  # type: ignore[assignment]
        headers = [h for h in response_headers(ctx) if h[0] != "Content-Type"] + [("Content-Type", data["mime"])]
        if ext == "imprimir":
            csp = print_csp(download_css(data["saved_templates"][data["tipo"]], figures=bool(data["figs"]), papel=(data["saved"] or {}).get("papel"), ocultar_logo=(data["saved"] or {}).get("ocultar_logo") is True)[1])
            headers = [(k, csp if k == "Content-Security-Policy" else v) for k, v in headers]
        else:
            headers.append(("Content-Disposition", f'attachment; filename="{data["stem"]}.{ext}"'))
        return 200, headers, data["content"]
    plantillas, errores = load_templates(ctx.templates) if plantillas is None else (plantillas, [])
    ledger = _core.read_ledger(ctx.root, name)
    params = parse_qs(query)
    workspace = ctx.root / "engagements" / name
    requested_tipo = params.get("tipo", [""])[0]
    if not requested_tipo and "tecnico" in plantillas:
        # Only the editor resumes the latest save. A preview never changes a draft's mtime.
        recent = ((stamp, key) for key in plantillas if (stamp := draft_mtime(workspace, key)) is not None)
        _, requested_tipo = max(recent, default=(0, ""))
    explicit_tipo = bool(requested_tipo) and requested_tipo in plantillas
    # spec 063a (P-1): a template removed from the library but with a draft of its own stays "No disponible" under its own name —
    # the draft and the pinned copy are still there and come back if the name returns to the library
    huerfana = (not explicit_tipo and bool(requested_tipo) and bool(_SLUG.fullmatch(requested_tipo))
                and draft_mtime(workspace, requested_tipo) is not None)
    tipo = requested_tipo if explicit_tipo or huerfana else "tecnico"
    is_download = path.rsplit("/", 1)[-1] != "reporte"
    if is_download and requested_tipo and requested_tipo not in plantillas:
        return fixed(404, ctx)
    if ledger.error:
        if is_download:
            return 409, response_headers(ctx), UNREADABLE.encode()
        return page(ctx, "Reporte", [(name, f"/w/{name}/")], f'<p class="notice">{esc(ledger.error)}</p>')
    if ledger.bad:
        if is_download:
            return 409, response_headers(ctx), b"ledger roto"
        return page(ctx, "Reporte", [(name, f"/w/{name}/")], ''.join(bad_line_notice(n, t) for n, t in ledger.bad))
    rows = [r for _, r in ledger.rows]
    saved_d = read_draft(workspace, tipo, plantillas) if tipo in plantillas else None
    saved, draft_digest, draft_error = (saved_d.fields, saved_d.digest, saved_d.error) if saved_d is not None else (None, "ninguno", "")
    lang = params.get("idioma", [(saved or {}).get("idioma", "en")])[0]
    lang = lang if lang in LABELS else "en"
    if saved_d is not None:  # spec 063a (REQ-RPT-105): la foto de la plantilla es la copia fijada, para todo lo que dibuja
        plantillas = {**plantillas, tipo: saved_d.plantilla}
    brands, brand_notices = load_brands() if tipo in plantillas else ({}, [])
    # spec 027 D6: the brand is the workspace's (one file shared by its formats; an older draft's `marca` only while the file is absent); it rides on the photo of each request
    picked, choice_seen, choice_note = read_brand_choice(ctx.root / "engagements" / name) if tipo in plantillas else (None, "ninguno", "")
    saved_choice = effective_brand(picked, choice_note, saved)
    saved_templates, _, saved_missing = brand_photo(plantillas, tipo, saved_choice, brands)
    client_logo, client_seen, client_note = read_client_logo(ctx.root / "engagements" / name) if tipo in plantillas else (None, "ninguno", "")
    saved_templates = {**saved_templates, tipo: saved_templates[tipo]._replace(logo_cliente=client_logo)} if tipo in plantillas else saved_templates
    fmt = lambda n: f"{n:,}".replace(",", " ")

    shared = {}

    def captures(draft_used: dict | None) -> tuple[dict, int, str]:
        """The figures of this request for one draft photo (read once each), their bytes, and the refusal that stops them (a capture absent, altered or foreign).
        spec 062b: the shown draft gives the preview its cited figures; the saved one gives hashes and downloads theirs."""
        try:
            figs, total = report_figures(ctx.root / "engagements" / name, rows, plantillas[tipo], draft_used)
            result = (figs, total, "")
        except Refusal as error:
            result = ({}, 0, str(error))
        return result

    if path.endswith("/reporte"):
        live_shas = [s for s in read_gallery(ctx.root / "engagements" / name).live if SHA_RE.fullmatch(s)] if tipo in plantillas and uses_markdown(plantillas[tipo]) else []
        previewed = ctx.draft_values or saved
        figs_s, fig_total_s, fig_err_s = captures(previewed) if tipo in plantillas else ({}, 0, "")
        figs, fig_total, fig_error = captures(saved) if tipo in plantillas else ({}, 0, "")
        mtime = draft_mtime(workspace, tipo) if tipo in plantillas else None
        view = "md" if params.get("vista", ["documento"])[0] == "md" else "documento"
        canonical_back = f"/w/{name}/reporte?" + urlencode({"tipo": tipo, "idioma": lang, "vista": view})

        def assemble(canon: bool, marco: str | None):
            render_ctx = dataclasses.replace(ctx, back=canonical_back) if canon else ctx
            accepted = canon or bool(ctx.draft_values)
            over = fig_total > REPORT_IMAGES_MAX_BYTES
            over_shown = fig_total_s > REPORT_IMAGES_MAX_BYTES
            painted = {} if fig_err_s or over_shown else figs_s  # the sheet and the HTML hash carry figures only when the download would
            selected = included(rows)
            counts = {}
            for row in rows:
                status = row.get("status")
                key = status if isinstance(status, str) and status in STATUSES else "sin estado" if not present(status) else f"desconocido: {text(status)}"
                counts[key] = counts.get(key, 0) + 1
            other_counts = " · ".join(f"{esc(k)}: {v}" for k, v in sorted(counts.items()))
            outside_rows = [(n, row, report_gap(row)) for n, row in ledger.rows if report_gap(row)]
            outside = ''.join(f'<li>{dash(row.get("id"))} · <a href="/w/{esc(name)}/f/{n}">{dash(row.get("title"))}</a> · {gap}</li>'
                              for n, row, gap in outside_rows)
            shown_choice = ctx.draft_values.get("marca", "") if ctx.draft_values else saved_choice
            shown_templates = brand_photo(plantillas, tipo, shown_choice, brands)[0]
            if tipo in plantillas:
                shown_templates = {**shown_templates, tipo: shown_templates[tipo]._replace(logo_cliente=client_logo)}
            type_error = next((error for error in errores if f"{tipo}.json" in error), "")
            unavailable = tipo not in plantillas
            if canon:
                body_content = ("" if unavailable else esc(render_report(rows, lang, tipo, previewed, name, shown_templates, figs_s)) if view == "md" else
                                report_body_for(rows, lang, tipo, previewed, name, shown_templates, logo="img", figures=painted, controls=True,
                                                    strips=(view == "documento")))
                shared["body_content"] = body_content
            else:
                body_content = shared["body_content"]
            empty_message = ("Workspace sin hallazgos." if not rows else
                             "Sin hallazgos confirmados." if not selected else "")
            if canon:
                md_hash = ("no disponible" if fig_error or saved_missing or client_note else hashlib.sha256(render_report(rows, lang, tipo, saved, name, saved_templates, figs).encode()).hexdigest()) if not unavailable else ""
                html_hash = ("no disponible" if fig_error or over or saved_missing or client_note else hashlib.sha256(report_html(rows, lang, tipo, saved, name, saved_templates, figs).encode()).hexdigest()) if not unavailable else ""
                shared["hashes"] = md_hash, html_hash
            else:
                md_hash, html_hash = shared["hashes"]
            failure = "Las descargas responderán 409 hasta repararlo." if fig_error else "Si guardas así, las descargas responderán 409."
            size_warning = "HTML y PDF responderán 409." if over else "Si guardas así, HTML y PDF responderán 409."
            fig_notice = (f'<p class="notice" role="alert">{esc(fig_err_s)}. {failure}</p>' if fig_err_s else
                          f'<p class="notice" role="alert">Las capturas suman {fmt(fig_total_s)} bytes; el tope por descarga es {fmt(REPORT_IMAGES_MAX_BYTES)}. {size_warning}</p>' if over_shown else "")
            prosa_figs, seen_sha = [], set()
            for fig in (figs.get("prosa") or {}).values():  # spec 062b: «Integridad y procedencia» names each distinct cited sha once (B4: `prosa` is already {sha: Figure})
                if fig.sha256 not in seen_sha:
                    seen_sha.add(fig.sha256)
                    prosa_figs.append(fig)
            fig_proof = "".join(f'<p>Captura · {dash(row.get("id"))} · original <code>{fig.sha256}</code> · copia <code>{fig.copia}</code></p>'
                                for row in selected for fig in figs.get(id(row), ())) + "".join(
                                f'<p>Captura citada · prosa · original <code>{fig.sha256}</code> · copia <code>{fig.copia}</code></p>' for fig in prosa_figs) + (f"<p>Capturas: {fig_total} bytes</p>" if figs else "")
            # spec 029 D10: Documento/Markdown are submits of the draft (a preview, like the paper): switching keeps what is typed, also without JS
            view_links = ('<div class="segmented" role="group" aria-label="Vista">' + "".join(
                f'<button type="submit" form="borrador" name="usar_vista" value="{value}" formaction="/w/{esc(name)}/reporte/borrador#vista-previa" aria-pressed="{"true" if value == view else "false"}">{label}</button>'
                for value, label in (("documento", "Documento"), ("md", "Markdown"))) + '</div>')
            logo_pin = ({"logo": saved_templates[tipo].marca.sha256 if saved_templates[tipo].marca else "ninguno",
                         "logo_cliente": client_seen if client_logo else "ninguno"} if not unavailable else {})
            download = lambda ext: esc(f"/w/{name}/reporte.{ext}?" + urlencode({"tipo": tipo, "idioma": lang, "ledger": ledger.digest,
                                                                                 "borrador": draft_digest, "plantilla": plantillas[tipo].sha256,
                                                                                 **logo_pin})) if not unavailable else "#"
            parts = draft_form(render_ctx, name, tipo, lang, saved, draft_digest, plantillas, view, brands, shown_choice, choice_seen,
                                  anterior=saved_d is not None and saved_d.fijada == "anterior", live_shas=live_shas,
                                  canon=canon, marco=marco) if not unavailable else ("", "", "")  # P063A-I-02: el distintivo es sólo el estado «anterior», no ausente/mala
            numbered = {id(row): n for n, row in ledger.rows}
            listing = "".join(f'<li>{dash(row.get("id"))} · <a href="/w/{esc(name)}/f/{numbered[id(row)]}">{dash(row.get("title"))}</a> {sev_pill(row)}</li>' for row in selected)
            # spec 029 D9: the real counts (n - k is not «Fuera»: the other states are apart)
            included_panel = bloque("incluidos", "shield", "Hallazgos incluidos", f"{len(selected)} de {len(rows)}",
                                    f'<p class="fila-ayuda">{len(selected)} incluidos · {len(outside_rows)} fuera del reporte · {len(rows) - len(selected) - len(outside_rows)} en otros estados</p>'
                                    + (f'<ul class="inc">{listing}</ul>' if selected else '<p class="fila-ayuda">Ningún hallazgo confirmado y corroborado todavía.</p>')
                                    + f'<p class="fila-ayuda">Estados del ledger: {other_counts or "ninguno"}</p>')
            hashed = lambda label, digest: f"<p>{label} SHA-256: <code>{digest}</code></p>"  # spec 029 D6: the whole line, once (the drawer is the «on demand»)
            integrity = ('<p>La copia descargada queda fuera del workspace y la retención del engagement no la alcanza.</p>'
                               + hashed("Ledger", ledger.digest) + hashed("Borrador", draft_digest)
                               + (f'<p>Plantilla: <code>{esc(plantillas[tipo].nombre)}</code></p>' + hashed("Plantilla", plantillas[tipo].sha256) if not unavailable else "")
                               + (hashed("Logo del cliente", client_seen) if client_logo else "")
                               + (f'<p>Marca: <code>{esc(saved_templates[tipo].marca.nombre)}</code> · <code>{saved_templates[tipo].marca.logo}</code></p>' + hashed("Marca", saved_templates[tipo].marca.sha256)
                                  if not unavailable and saved_templates[tipo].marca else "")
                               + ("<p>Logo del emisor: oculto</p>" if not unavailable and (saved or {}).get("ocultar_logo") is True else "")  # spec 061: the drawer says what the saved download carries
                               + hashed("Markdown", md_hash or "no disponible") + hashed("HTML", html_hash or "no disponible") + fig_proof + f'<p>Estados del ledger: {other_counts or "ninguno"}</p>')
            # spec 029 D2: the whole column folds as one <details> (its summary is the «Editor» head and, folded, the «›» strip); the scroll body sits inside it.
            # The separator and the reopen button come hidden: the script shows them (D3). The provenance left the editor (D6).
            aviso_fijada = (AVISO_ANTERIOR.format(etiqueta=esc(plantillas[tipo].datos["etiqueta"])) if saved_d is not None and saved_d.fijada == "anterior" else
                            AVISO_AUSENTE if saved_d is not None and saved_d.fijada == "ausente" else
                            AVISO_MALA.format(ruta=esc(str(pinned_path(tipo, saved_d.guardado.get(PIN_KEY, ""))))) if saved_d is not None and saved_d.fijada == "mala" else "")
            left = ('<section class="report-col report-left" aria-label="Borrador"><details class="editor" id="editor" open><summary title="Editor"><span class="ed-t">Editor</span>'
                    '<span class="ed-c" aria-hidden="true">›</span></summary><div class="editor-body">'
                    + aviso_fijada
                    + (AVISO_ORDEN if saved_d is not None and saved_d.orden_descartado else "")  # spec 063b (IA2): justo después del aviso de la copia, y sólo si la regla lo quitó (IB1)
                    + (f'<p class="notice" role="alert">{esc(draft_error)}</p>' if draft_error else "")
                    + parts[0] + parts[1]
                    + identity_panel(render_ctx, name, tipo, lang, shown_choice, choice_note, brands, brand_notices, client_logo, client_seen, client_note, shown_choice != saved_choice, (previewed or {}).get("ocultar_logo") is True)
                    + parts[2] + included_panel + '</div></details></section>'
                    '<div class="divisor" data-divisor role="separator" aria-orientation="vertical" aria-label="Ancho del editor" title="Ancho del editor" aria-valuemin="0" aria-valuemax="100" aria-valuenow="40" tabindex="0" hidden></div>'
                    ) if not unavailable else ""
            reopen = '<button type="button" class="ed-abrir" data-editor-abrir hidden title="Abrir el editor"><span aria-hidden="true">›</span>Editor</button>'
            shown_paper = (previewed or {}).get("papel") if (previewed or {}).get("papel") in PAPELES else "a4"
            paper_name = {"a4": "A4", "carta": "Carta"}  # spec 029 D7: and the sheet's class from the fixed table PAPER_CLASS (never a value of the draft)
            paper_buttons = ('<div class="segmented" role="group" aria-label="Papel">' + "".join(
                f'<button type="submit" form="borrador" name="usar_papel" value="{value}" formaction="/w/{esc(name)}/reporte/borrador#vista-previa" aria-pressed="{"true" if value == shown_paper else "false"}">{paper_name[value]}</button>'
                for value in PAPELES) + '</div>')
            # spec 029 D5: what blocks an export is what makes the downloads answer 409 (fixed reasons, never a value of the draft or the ledger)
            blocked = ("" if unavailable else "la marca elegida no está disponible" if saved_missing else "el logo del cliente no es válido" if client_note else
                       "una captura no está disponible" if fig_error else "las capturas superan el tope" if over
                       else "la copia de la plantilla no está en este equipo" if saved_d is not None and saved_d.fijada == "ausente"
                       else "la copia de la plantilla no es válida" if saved_d is not None and saved_d.fijada == "mala"
                       else "el borrador guardado no es válido" if draft_error else "")
            stamp = (f' · <time data-guardado datetime="{datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}">{fmt_time(mtime)}</time>'
                     if mtime is not None and fmt_time(mtime) != "—" else "")
            icon, said = (("alert", "Error al guardar · el texto sí se guardó") if not canon and ctx.draft_state == "parcial" else ("alert", "Error al guardar") if not canon and ctx.draft_state == "error" else
                          ("clock", "Cambios sin guardar") if accepted else ("alert", f"Exportación bloqueada · {blocked}") if blocked else
                          ("file", "Sin borrador guardado") if mtime is None else ("circle-check", "Guardado" + stamp))
            submit = lambda value, label, css, extra="": f'<button form="borrador" type="submit" name="accion" value="{value}"{extra} class="{css}">{label}</button>'
            exportable = not accepted and not blocked
            why = "Guarda el borrador para exportar" if accepted else f"Exportación bloqueada · {blocked}"  # spec 029 T6: the reason, also where the state is cut
            pdf_hidden = "".join(
                f'<input type="hidden" name="{k}" value="{esc(v)}">'
                for k, v in (
                    ("tipo", tipo),
                    ("idioma", lang),
                    ("plantilla", plantillas[tipo].sha256),
                    ("logo", logo_pin["logo"]),
                    ("logo_cliente", logo_pin["logo_cliente"]),
                    ("ledger", ledger.digest),
                    ("borrador", draft_digest),
                    ("ficha", ticket(render_ctx, "pdf", name)),
                )
            ) if not unavailable else ""
            pdf_form = (
                f'<form class="pdf-dl" method="post" action="/w/{esc(name)}/reporte.pdf" target="_blank" data-pdf-descarga>'
                f'{pdf_hidden}'
                '<button type="submit" class="button button-secondary" title="PDF listo para entregar, con índice y números de página, sin pasar por el diálogo de impresión">Descargar PDF (con índice)</button>'
                '</form>'
            )
            # spec 029 D5: the live states are chips drawn here hidden; the script only toggles them (it writes no text)
            actions = (f'<p class="estado" role="status">{ico(icon)}<span>{said}</span></p>'
                       + "".join(f'<p class="estado" role="status" data-estado-{hook} hidden>{ico("clock")}<span>{label}</span></p>'
                                 for hook, label in (("sucio", "Cambios sin guardar"), ("guardando", "Guardando…"),
                                                     ("actualizando", "Actualizando vista previa…")))  # spec 064b T4: la ficha del fragmento, después de las que ya hay
                       + submit("previsualizar", '<span aria-hidden="true">↻</span>Actualizar vista previa', "secondary", f' formaction="/w/{esc(name)}/reporte/borrador#vista-previa" data-fragmento="/w/{esc(name)}/reporte/fragmento"')
                       + submit("guardar", "Guardar borrador", "secondary", _chrome.ATAJO_GUARDAR)
                       + (f'<a data-descarga class="button" href="{download("imprimir")}" target="_blank" rel="noopener noreferrer">{ico("download")}Exportar PDF</a>' if exportable else
                          f'<span class="button" aria-disabled="true" title="{why}">{ico("download")}Exportar PDF</span>')
                       + '<details class="settings mas"><summary aria-label="Más acciones" title="Más acciones">⋮</summary><div class="menu">'
                       + (pdf_form
                          + f'<a data-descarga class="button button-secondary" href="{download("md")}">Descargar Markdown (.md)</a>'
                          + f'<a data-descarga class="button button-secondary" href="{download("html")}">Descargar HTML (.html)</a>' if exportable else f'<p>{why}.</p>')
                       + '<p>La copia descargada queda fuera del workspace y la retención del engagement no la alcanza.</p></div></details>'
                       '<p class="notice retenida" data-retenida hidden role="status">Hay cambios sin guardar: guarda el borrador antes de descargar. '
                       '<button form="borrador" type="submit" name="accion" value="guardar">Guardar borrador</button></p>') if not unavailable else ""
            title_shown = (text((previewed or {}).get("titulo", "")).strip() or plantillas[tipo].datos["textos"][lang]["titulo"]) if not unavailable else "Reporte"
            fuera_tab = f'<a href="#fuera">{ico("layers")}Fuera del reporte ({len(outside_rows)})</a>' if outside else ""
            tabs = ('<nav class="tabs" aria-label="Vista previa y fuera del reporte">'
                    f'<a href="#vista-previa" aria-current="true">{ico("eye")}Vista previa</a>' + ("" if not unavailable else fuera_tab) + '</nav>')
            vista_js = ('<div class="vista-js" data-vista-js hidden>'
                        + ('<span class="zoom"><button type="button" data-zoom="-1" aria-label="Alejar" title="Alejar">−</button><button type="button" data-zoom="0" title="Ajustar al ancho o a la página">Ancho</button>'
                           '<button type="button" data-zoom="1" aria-label="Acercar" title="Acercar">+</button></span>' if view != "md" else "")
                        + f'<button type="button" data-completa aria-label="Pantalla completa" title="Pantalla completa">{ico("expand")}</button></div>')
            # spec 029 D6: the provenance is a native popover drawer inside the preview (seen in full screen too; no anchor, so #fuera stays), opened from its bar
            prov_chip = "No disponible" if unavailable or "no disponible" in (md_hash, html_hash) else "Ledger"
            prov_button = (f'<button type="button" class="pv-prov" popovertarget="procedencia" title="Integridad y procedencia" aria-label="Integridad y procedencia · {prov_chip}">'
                           f'{ico("fingerprint")}<span class="chip">{prov_chip}</span></button>')
            context = " · ".join((esc(name), *((esc(plantillas[tipo].datos["etiqueta"]) + (LOCAL_CHIP if plantillas[tipo].local else ""), lang.upper(), re.sub(r"<[^>]+>", "", said).split(" · ", 1)[0]) if not unavailable else ("No disponible",))))
            drawer = ('<div id="procedencia" popover class="cajon" role="dialog" aria-label="Integridad y procedencia">'
                      '<p class="cajon-h"><strong>Integridad y procedencia</strong><button type="button" class="secondary" popovertarget="procedencia" popovertargetaction="hide">Cerrar</button></p>'
                      f'<p class="cajon-ctx">{context}</p>' + f'<p class="notice" data-hashes-borrador{"" if accepted else " hidden"}>Los hashes son del borrador guardado.</p>' + integrity + '</div>')  # spec 064b T4: la línea se dibuja siempre; visible sólo en el estado de vista previa aceptada (`accepted`, la 063a), oculta en el resto
            # spec 029 D8: one row; measured at 1440 and 1280 with the editor at its default width it does not fit, so A4/Carta and «Fuera» go to a «⋮» of the bar (each node once)
            more = ('<details class="settings mas pv-mas"><summary aria-label="Más opciones de la vista previa" title="Más opciones de la vista previa">⋮</summary><div class="menu">'
                    + (paper_buttons if view != "md" else "") + fuera_tab + '</div></details>') if view != "md" or outside else ""
            if unavailable:
                actual_hoja = ""
            elif view == "md":
                base_hoja = f'<div class="preview"><pre>{body_content}</pre></div>'
                pausa = ' data-pausa' if len(base_hoja.encode("utf-8")) < PAUSA_MAX_BYTES else ""
                actual_hoja = f'<div class="preview"{pausa}><pre>{body_content}</pre></div>'
            else:
                sheet_class = f'preview sheet doc{ACCENT_CLASS[plantillas[tipo].datos["acento"]]}{TEMA_CLASS[plantillas[tipo].datos.get("tema", "claro")]} {PAPER_CLASS[shown_paper]}'
                base_hoja = f'<div class="{sheet_class}">{body_content}</div>'
                pausa = ' data-pausa' if len(base_hoja.encode("utf-8")) < PAUSA_MAX_BYTES else ""
                actual_hoja = f'<div class="{sheet_class}"{pausa}>{body_content}</div>'
            if canon:
                shared["hoja"] = actual_hoja
            hoja = "<!--hoja-->" if canon and not unavailable else actual_hoja
            right = ('<section class="report-col report-right" id="vista-previa" aria-label="Vista previa">'
                     + (f'<div class="bar">{reopen}{tabs}<span class="bar-n">{len(selected)} hallazgos incluidos de {len(rows)}</span><div class="bar-tools">{view_links}{vista_js}{prov_button}{more}</div></div>' if not unavailable else
                        f'<div class="bar">{tabs}<div class="bar-tools">{prov_button}</div></div>')
                     + AVISOS_VISTA_PREVIA_REPORT  # spec 064b T4: los tres avisos, justo después del cierre de `.bar`, dentro de `#vista-previa` y fuera de la hoja
                     + drawer
                     + fig_notice
                     + (f'<div class="fuera" id="fuera"><p>Están confirmados (o remediados), pero el reporte no los incluye por el motivo indicado.</p><ul>{outside}</ul></div>' if outside else '')
                     + (f'<p class="empty-state">{empty_message}</p>' if empty_message else '')
                       + (f'<p class="notice" role="alert">{esc(type_error or "Falta una plantilla Técnico válida.")}</p>' if unavailable else "")
                     + (''.join(f'<p class="notice" role="alert">{esc(error)}</p>' for error in errores) if errores else "")
                     + (hoja if view == "md" else f'<div class="paper" role="region" aria-label="Vista previa · {paper_name[shown_paper]}">{hoja}</div>' if not unavailable else "")
                     + '</section>')
            response = report_page(render_ctx, name, f'<div class="report-grid">{left}{right}</div>'
                               + ('<p class="notice">El borrador y la copia de esta plantilla siguen guardados; vuelven a estar disponibles si importas de nuevo una plantilla con este nombre.</p>' if huerfana else ""),
                               (f"<h1>{esc(title_shown)}</h1>", actions),
                               colores=(plantillas[tipo].datos.get("colores") if tipo in plantillas else None),
                               conecta=(f"/w/{name}/reporte/fragmento",) + ((f"/w/{name}/reporte/captura",) if tipo in plantillas and uses_markdown(plantillas[tipo]) else ()))  # spec 064b T5: la captura sólo cuando se dibuja `#captura`
            return response
        canonical = assemble(True, None)
        marco = hashlib.sha256(canonical[2]).hexdigest()
        response = assemble(False, marco)
        if ctx.partes is not None:
            ctx.partes.update({"marco": marco, "hoja": shared["hoja"]})
        return response
    return fixed(404, ctx)


def stale_message(ctx: Ctx, name: str, tipo: str, plantillas=None, posted_sizes=None, posted_order=None, posted_paper=None, posted_artifacts=None, posted_logo=None) -> str:
    """The save refused as stale also shows the text and the sizes now saved, so a second click never discards what the operator did not see."""
    d_stale = read_draft(ctx.root / "engagements" / name, tipo, plantillas)  # spec 063a (CA2): la plantilla de su propio read_draft
    saved = {k: v for k, v in (d_stale.fields or {}).items() if k != PIN_KEY}
    cut = lambda v: v[:240] + "…" if len(v) > 240 else v
    visible = lambda k: k[2:] if k.startswith("x_") else k  # spec 063a T10 (REQ-RPT-105): el aviso no pronuncia la marca interna `x_` de los campos propios
    shown = " | ".join(f"{visible(k)}: {cut(v)}" for k, v in saved.items() if isinstance(v, str) and k != "papel")
    kept, posted = saved.get("tamanos") or {}, posted_sizes or {}
    sizes = " | ".join(f"{sha[:12]}: {kept.get(sha, 'grande')}" for sha in sorted({*kept, *posted}) if kept.get(sha, "grande") != posted.get(sha, "grande"))
    keys = section_keys(d_stale.plantilla.datos) if d_stale.plantilla is not None else section_keys((plantillas if plantillas is not None else load_templates(ctx.templates)[0])[tipo].datos)  # spec 063a (CA2)
    kept_order = [k for k, _ in ordered_sections(d_stale.plantilla.datos, saved)]  # spec 063a: las secciones de la copia fijada, no las de la biblioteca (CA2)
    kept_paper = saved.get("papel", "a4")
    kept_artifacts = saved.get("ocultar_artefactos") is True  # spec 060: the toggle survives a stale conflict like the paper
    kept_logo = saved.get("ocultar_logo") is True  # spec 061: and so does «Sin logo»
    return ("El borrador cambió desde que se mostró; no se guardó nada." + (f" Texto guardado vigente: {shown}" if shown else "")
            + (f" Tamaños guardados vigentes: {sizes}" if sizes else "")
            + (f" Orden guardado vigente: {', '.join(visible(k) for k in kept_order)}" if posted_order is not None and kept_order != posted_order and kept_order != keys else "")
            + (f" Papel guardado vigente: {kept_paper}" if posted_paper is not None and kept_paper != posted_paper else "")
            + (f" Artefactos guardados vigentes: {'ocultos' if kept_artifacts else 'mostrados'}" if posted_artifacts is not None and kept_artifacts != posted_artifacts else "")
            + (f" Logo guardado vigente: {'oculto' if kept_logo else 'visible'}" if posted_logo is not None and kept_logo != posted_logo else ""))


DRAFT_BUTTONS = ("accion", "elegir", "mover", "usar_papel", "usar_vista", "usar_artefactos", "usar_logo")


def post_fragment(ctx: Ctx, name: str, body: bytes) -> Response:
    try:
        form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return bare(ctx, 400)
    if [key for key in DRAFT_BUTTONS if key in form] != ["accion"] or form["accion"] != ["previsualizar"]:
        return bare(ctx, 400)
    partes: dict = {}
    status, _headers, _body = post_draft(dataclasses.replace(ctx, partes=partes), name, body)
    if status != 200:
        return bare(ctx, status)
    marco = form.get("marco", [])
    if (len(marco) == 1 and re.fullmatch(r"[0-9a-f]{64}", marco[0]) and marco[0] == partes.get("marco")
            and isinstance(partes.get("hoja"), str)):
        return bare(ctx, 200, "text/html; charset=utf-8", partes["hoja"].encode("utf-8"))
    return bare(ctx, 409)


FRASES_CAPTURA = (
    "Solo se admiten imágenes PNG o JPEG.",
    "La imagen supera el máximo permitido.",
    "Pega o suelta una imagen por vez.",
    "La galería llegó a su límite de capturas.",
)

# spec 064b T4 (plan §3.6): los tres avisos de la vista previa, ocultos, justo después del cierre de `.bar`.
# En `/plantillas` el «Pulsa …» nombra su botón propio («Vista previa»); el resto del texto es el mismo.
AVISOS_VISTA_PREVIA_REPORT = ('<p class="notice" role="alert" data-aviso-vp="fallo" hidden>No se pudo actualizar la vista previa. El texto sigue en el editor; cópialo antes de recargar.</p>'
                              '<p class="notice" role="status" data-aviso-vp="viejo" hidden>La vista previa no está al día. Pulsa «Actualizar vista previa».</p>'
                              '<p class="notice" role="status" data-aviso-vp="pausa" hidden>La vista previa automática está en pausa porque el reporte es grande. Pulsa «Actualizar vista previa».</p>')
AVISOS_VISTA_PREVIA_EDITOR = ('<p class="notice" role="alert" data-aviso-vp="fallo" hidden>No se pudo actualizar la vista previa. El texto sigue en el editor; cópialo antes de recargar.</p>'
                              '<p class="notice" role="status" data-aviso-vp="viejo" hidden>La vista previa no está al día. Pulsa «Vista previa».</p>'
                              '<p class="notice" role="status" data-aviso-vp="pausa" hidden>La vista previa automática está en pausa porque el reporte es grande. Pulsa «Vista previa».</p>')


def post_capture(ctx: Ctx, name: str, body: bytes, content_type: str) -> Response:
    try:
        form, files = parse_multipart(body, content_type)
    except MultipartError as error:
        return too_big(ctx, CAPTURE_MAX_BODY) if error.status == 413 else bare(ctx, 400)
    refusal, ledger_path, _ledger = locate_workspace(ctx, name)
    if refusal:
        return bare(ctx, refusal[0])
    if len(form.get("ficha", [])) != 1 or not ticket_ok(ctx, form["ficha"][0], "captura", name):
        return bare(ctx, 403)
    if len(files) != 1:
        return bare(ctx, 422, body=FRASES_CAPTURA[2].encode("utf-8"))
    data = files[0]
    if len(data) > GALLERY_IMAGE_MAX_BYTES:
        return bare(ctx, 422, body=FRASES_CAPTURA[1].encode("utf-8"))
    try:
        _mime, width, height = validate_image(data, GALLERY_IMAGE_MAX_BYTES, 2**31)
    except Refusal:
        return bare(ctx, 422, body=FRASES_CAPTURA[0].encode("utf-8"))
    if width > GALLERY_MAX_SIDE or height > GALLERY_MAX_SIDE or width * height > GALLERY_MAX_PIXELS:
        return bare(ctx, 422, body=FRASES_CAPTURA[1].encode("utf-8"))
    try:
        entry = gallery_upload(ledger_path, prepare_images([data]))[0]
    except Refusal as error:
        if error.kind == "limit":
            return bare(ctx, 422, body=FRASES_CAPTURA[3].encode("utf-8"))
        if error.kind == "invalid_image":
            return bare(ctx, 422, body=FRASES_CAPTURA[0].encode("utf-8"))
        return bare(ctx, 409)
    return bare(ctx, 200, body=entry.sha256.encode("ascii"))


def post_draft(ctx: Ctx, name: str, body: bytes) -> Response:
    plantillas, _ = load_templates(ctx.templates)
    try:
        form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return fixed(400, ctx)
    tipo = form.get("tipo", [""])[0]
    # exactly one button per submit (spec 028 AC5): save or preview, a brand click (027), a move, a paper, a view (029 D10), the artifacts toggle (060) or the logo toggle (061); all but «guardar» are previews
    buttons = [k for k in DRAFT_BUTTONS if k in form]
    chose = form.get("elegir")
    if len(buttons) != 1 or (buttons[0] != "elegir" and len(form[buttons[0]]) != 1):
        return fixed(400, ctx)
    action = form["accion"][0] if buttons[0] == "accion" else "previsualizar"
    if tipo not in plantillas or action not in ("guardar", "previsualizar", "actualizar") or "visto" not in form:
        return fixed(400, ctx)
    lang = form.get("idioma", ["en"])[0]
    lang = lang if lang in LABELS else "en"
    view = form.get("vista", [""])[0]
    view = view if view in ("documento", "md") else "documento"
    bad_view = "usar_vista" in form and form["usar_vista"][0] not in ("documento", "md")
    view = form["usar_vista"][0] if "usar_vista" in form and not bad_view else view
    seen = form["visto"][0]
    error, _, ledger = locate_workspace(ctx, name)
    if error:
        return error
    seen_brand = form.get("visto_marca", ["ninguno"])[0]
    if not ticket_ok(ctx, form.get("ficha", [""])[0], "borrador", name, tipo, seen, seen_brand):
        return fixed(403, ctx)
    saved = read_draft(ctx.root / "engagements" / name, tipo, plantillas)  # spec 063a (CA2): la ficha va antes, como hoy, y la lectura es una sola
    foto = saved.plantilla  # la plantilla que muestra la página: la copia fijada, o la biblioteca
    objetivo = plantillas[tipo] if action == "actualizar" else foto
    values = {k: form[k][0].replace("\r\n", "\n") for k in foto.datos["borrador"] if k in form}
    huerfanos63: list[tuple[str, str]] = []
    # Spec 026: the sizes of the captures drawn in the preview. A page without controls (Markdown view, no figures) posts none: the saved ones stay.
    # spec 062b (A5): with `markdown`, a `tamano-<sha>` is also valid for a sha cited in the posted prose (only `fig` nodes count: a citation inside a fence is text).
    included_shas = included_captures([row for _, row in ledger.rows]) if lists_captures(foto) else set()
    if uses_markdown(foto):  # the set of shas: the section order is irrelevant here
        for spec in foto.datos["secciones"]:
            prose = values.get(spec.get("prosa", ""))
            if isinstance(prose, str):
                included_shas |= set(citations(prose))
    sized, posted_sizes, bad_sizes = [k for k in form if k.startswith("tamano-")], {}, False
    for field in sized:
        match = SIZE_FIELD.fullmatch(field)
        if match and len(form[field]) == 1 and form[field][0] in TAMANOS and match.group(1) in included_shas:
            posted_sizes[match.group(1)] = form[field][0]
        else:
            bad_sizes = True
    saved_draft = {k: v for k, v in (saved.fields or {}).items() if k != PIN_KEY}
    values["tamanos"] = posted_sizes if sized else saved_draft.get("tamanos", {})
    # Spec 028: the order of the sections (the page sends every row's `orden` in the order shown; absent = the saved one), a move of one row and the paper.
    template_keys = section_keys(foto.datos)
    sent_order, move = form.get("orden"), form.get("mover")
    bad_order = sent_order is not None and sorted(sent_order) != sorted(template_keys)
    order = list(sent_order) if sent_order is not None and not bad_order else [k for k, _ in ordered_sections(foto.datos, saved_draft)]
    bad_move = False
    if move is not None:
        key, _, way = move[0].partition(":")
        if key in order and way in ("arriba", "abajo"):
            at = order.index(key)
            to = at - 1 if way == "arriba" else at + 1
            if 0 <= to < len(order):
                order[at], order[to] = order[to], order[at]
        else:
            bad_move = True
    paper_sent = form["usar_papel"] if "usar_papel" in form else form.get("papel")
    bad_paper = paper_sent is not None and (len(paper_sent) != 1 or paper_sent[0] not in PAPELES)
    # Spec 060: show or hide the structured Artifact field of the findings. The buttons send `usar_artefactos` (mostrar|ocultar); the hidden field carries the state shown (0|1).
    arte_bad = ("usar_artefactos" in form and (len(form["usar_artefactos"]) != 1 or form["usar_artefactos"][0] not in ("mostrar", "ocultar"))) \
        or ("ocultar_artefactos" in form and (len(form["ocultar_artefactos"]) != 1 or form["ocultar_artefactos"][0] not in ("0", "1")))
    arte_shown = (form["usar_artefactos"][0] == "ocultar" if "usar_artefactos" in form and not arte_bad
                  else form["ocultar_artefactos"][0] == "1" if "ocultar_artefactos" in form and not arte_bad
                  else saved_draft.get("ocultar_artefactos") is True)
    values["orden"] = order
    values["papel"] = paper_sent[0] if paper_sent is not None and not bad_paper else saved_draft.get("papel", "a4")
    values["ocultar_artefactos"] = arte_shown
    # Spec 061: show or hide the issuer's logo. The buttons send `usar_logo` (mostrar|ocultar); the hidden field carries the state shown (0|1).
    # Any `elegir` (even «» back to the default logo) is evaluated before the hidden field and re-shows the logo: the brand just chosen must draw.
    logo_bad = ("usar_logo" in form and (len(form["usar_logo"]) != 1 or form["usar_logo"][0] not in ("mostrar", "ocultar"))) \
        or ("ocultar_logo" in form and (len(form["ocultar_logo"]) != 1 or form["ocultar_logo"][0] not in ("0", "1")))
    logo_shown = (form["usar_logo"][0] == "ocultar" if "usar_logo" in form and not logo_bad
                  else False if chose is not None
                  else form["ocultar_logo"][0] == "1" if "ocultar_logo" in form and not logo_bad
                  else saved_draft.get("ocultar_logo") is True)
    values["ocultar_logo"] = logo_shown
    # Spec 027: the brand chosen for this report. No field = the saved choice stays; "" = the default logo; an id must be well formed (422) and exist (409).
    picked, current_seen, choice_note = read_brand_choice(ctx.root / "engagements" / name)
    current_choice = effective_brand(picked, choice_note, saved_draft)
    posted_brand = chose if chose is not None else form.get("marca")
    bad_brand = posted_brand is not None and (len(posted_brand) != 1 or (posted_brand[0] != "" and not MARCA_ID.fullmatch(posted_brand[0])))
    values["marca"] = (posted_brand[0] if posted_brand and not bad_brand else "") if posted_brand is not None else (current_choice or "")
    gone_brand = chose is not None and not bad_brand and posted_brand[0] != "" and posted_brand[0] not in load_brands()[0]  # a hidden `marca` that is gone stays: the page already says so

    def answer(status: int, message: str, state: str = "", ruta: str = "") -> Response:
        query = urlencode({"tipo": tipo, "idioma": lang, "vista": view})
        state = state or ("error" if action in ("guardar", "actualizar") and status != 200 else "")  # spec 029 D5: only a refused save is «Error al guardar»; spec 063a (CA13): «actualizar» cuenta igual
        shown = dataclasses.replace(ctx, draft_message=message, draft_values=values, draft_state=state, draft_path=ruta, draft_huerfanos=tuple(huerfanos63), back=f"/w/{name}/reporte?{query}")
        result = report_route(shown, name, f"/w/{name}/reporte", query, plantillas)  # spec 063a: la biblioteca, intacta; report_route aplica la foto por su cuenta
        return status, result[1], result[2]

    # spec 063b (P-10): texto escrito en un campo que la plantilla que dibuja la página ya no tiene.
    # Va antes que cualquier otro rechazo: ninguno redibuja ese campo, y el texto se perdería (TB5).
    # `actualizar` no entra: un campo que la vigente no tiene conserva su 422 de la 063a.
    if action != "actualizar":
        huerfanos63 = [(k, form[k][0].replace("\r\n", "\n")) for k in form
                       if (k in DRAFT_KEYS or _CUSTOM_KEY.fullmatch(k)) and k not in foto.datos["borrador"] and not _blank(form[k][0])]
        if huerfanos63:
            return answer(409, "La plantilla cambió después de abrir esta página y ya no tiene un campo en el que escribiste. No se guardó nada. Copia el texto de abajo antes de seguir.")

    if ledger.bad:
        return answer(409, "El ledger contiene líneas inválidas; no se guarda el borrador.")
    if bad_sizes:
        return answer(422, "Un tamaño de captura no es válido: pequeña, mediana o grande, una vez por captura incluida en el reporte. No se guardó nada.")
    if bad_order:
        return answer(422, "El orden de las secciones no es válido: debe traer cada sección de la plantilla una sola vez. No se guardó nada.")
    if bad_move:
        return answer(422, "El movimiento pedido no es válido: una sección del orden y «arriba» o «abajo». No se guardó nada.")
    if bad_paper:
        return answer(422, "El papel no es válido: A4 o Carta, uno solo. No se guardó nada.")
    if arte_bad:
        return answer(422, "Los artefactos no son válidos: «mostrar» u «ocultar» (o «1»/«0») en el campo oculto, uno solo. No se guardó nada.")
    if logo_bad:
        return answer(422, "El logo no es válido: «mostrar» u «ocultar» (o «1»/«0») en el campo oculto, uno solo. No se guardó nada.")
    if bad_view:
        return answer(422, "La vista no es válida: Documento o Markdown. No se guardó nada.")
    if bad_brand:
        return answer(422, "La marca del emisor no es válida: elige el logo por defecto o una marca de la lista, una sola. No se guardó nada.")
    if gone_brand:
        return answer(409, "La marca elegida ya no existe (otra pestaña la borró). Elige una de la lista vigente. No se guardó nada.")
    ruta_borrador63 = str(ctx.root / "engagements" / name / Path(*DRAFT_DIR) / f"{tipo}.json")
    if saved.fijada == "ausente" and action == "guardar":  # spec 063a: sin copia, «Guardar» no puede fijar nada que la apunte
        return answer(409, "La copia de la plantilla no está en este equipo; usa «Usar la versión actual». No se guardó nada.")
    if saved.fijada == "mala":  # el archivo plantado bloquea las dos escrituras hasta que se quite
        return answer(409, "La copia de la plantilla no es válida; no se guardó nada. Quita este archivo y recarga la página:", ruta=str(pinned_path(tipo, saved.guardado.get(PIN_KEY, ""))))
    en_disco = {k for k, v in saved.guardado.items() if isinstance(v, str) and not _blank(v) and (k in DRAFT_KEYS or _CUSTOM_KEY.fullmatch(k))}  # C1: texto en disco que la versión vigente no puede recibir
    perdidos = sorted(en_disco - set(objetivo.datos["borrador"]))
    if perdidos:
        k63 = perdidos[0]
        aviso63 = (f"La versión actual de esta plantilla no tiene el campo «{DRAFT_LABELS[k63]}», que tiene texto en este borrador. No se guardó nada." if k63 in ONE_LINE
                   else "La versión actual de esta plantilla no tiene un campo con texto de este borrador. No se guardó nada. Para recuperarlo, vuelve a poner en la biblioteca la versión con la que se guardó.")
        return answer(422, aviso63)
    sin_mostrar = sorted(en_disco - (set(foto.datos["borrador"]) if saved.fields is not None else set()))  # A1: texto en un borrador que esta página no puede ni mostrar
    if sin_mostrar:
        return answer(409, "El borrador guardado tiene texto que esta página no puede mostrar; no se guardó nada. Arréglalo a mano en este archivo:", ruta=ruta_borrador63)
    if action == "actualizar":  # pérdida en el formulario: un campo con texto que la vigente no tiene (sólo los campos del formulario, no `papel`/`orden`/`tamanos`)
        for k63 in foto.datos["borrador"]:
            v63 = values.get(k63)
            if k63 not in objetivo.datos["borrador"] and isinstance(v63, str) and not _blank(v63):
                rotulo63 = DRAFT_LABELS[k63] if k63 in ONE_LINE else next((sp["titulo"][lang] for sp in foto.datos["secciones"] if k63 in (sp.get("prosa"), sp.get("cuadro")) or k63 in (sp.get("hallazgos") or {}).get("campos", ())), k63 if not _CUSTOM_KEY.fullmatch(k63) else "")
                if not rotulo63:
                    return answer(422, "La versión actual de esta plantilla no tiene un campo con texto de este borrador. No se guardó nada.")
                return answer(422, f"La versión actual de esta plantilla no tiene el campo «{rotulo63}», que tiene texto en lo que estás escribiendo. No se guardó nada.")
        order_keys63 = section_keys(objetivo.datos)
        order = [k for k in order if k in set(order_keys63)] + [k for k in order_keys63 if k not in set(order)]  # P-4: el orden se rearma con las secciones de la vigente, conservando el orden mostrado
        values["orden"] = order
    kept_sizes = {sha: size for sha, size in values["tamanos"].items() if size != SIZE_DEFAULT}
    # `ocultar_artefactos` and `ocultar_logo` are JSON booleans, never text: `_blank` would drop them, so they are serialized apart and only when hidden (specs 060, 061)
    data = json.dumps({**{k: v for k, v in values.items() if k not in ("tamanos", "marca", "orden", "papel", "ocultar_artefactos", "ocultar_logo") and not _blank(v)}, **({"tamanos": kept_sizes} if kept_sizes else {}),
                       **({"orden": values["orden"]} if values["orden"] != template_keys else {}), **({"papel": "carta"} if values["papel"] == "carta" else {}),
                       **({"ocultar_artefactos": True} if values["ocultar_artefactos"] else {}), **({"ocultar_logo": True} if values["ocultar_logo"] else {}),
                       **({"idioma": lang} if lang == "es" else {}), PIN_KEY: objetivo.sha256}, ensure_ascii=False).encode()
    # the choice is written when it differs from the file; «Logo por defecto» with no file is the default, not a choice to store
    write_choice = action in ("guardar", "actualizar") and values["marca"] != picked and not (picked is None and not choice_note and values["marca"] == "")
    if action in ("guardar", "actualizar") and current_seen != seen_brand:
        now = load_brands()[0].get(current_choice or "")
        return answer(409, "La marca elegida cambió desde que se mostró; no se guardó nada. Marca guardada vigente: " + (now.nombre if now else "Logo por defecto") + ".")
    try:
        validate_draft(tipo, data, {**plantillas, tipo: objetivo})
        if action in ("guardar", "actualizar"):
            try:  # spec 063a: la copia se publica antes que el borrador; un 409 anterior (marca, C1, A1) nunca llegó a fijar nada
                pin_template(objetivo)
            except Refusal:
                return answer(409, "No se pudo guardar la copia de la plantilla; no se guardó nada. Revisa este archivo:", ruta=str(pinned_path(objetivo.nombre, objetivo.sha256)))
            save_draft(ctx.root / "engagements" / name, tipo, data, seen, {**plantillas, tipo: objetivo})
    except Refusal as refusal:
        invalid = refusal.kind == "invalid_draft"
        return answer(422 if invalid else 409, f"{refusal}. No se guardó nada." if invalid else
                      stale_message(ctx, name, tipo, plantillas, values["tamanos"], values["orden"], values["papel"], values["ocultar_artefactos"], values["ocultar_logo"]) if refusal.kind == "stale" else f"{refusal}. No se guardó nada.")
    if action == "previsualizar":
        return answer(200, "")
    if write_choice:
        try:
            save_brand_choice(ctx.root / "engagements" / name, values["marca"], seen_brand)
        except Refusal as refusal:
            return answer(409, "El texto se guardó; la marca no: " + ("otra pestaña la cambió." if refusal.kind == "stale" else "el archivo de la marca elegida no es regular; arréglalo a mano.") + " La página muestra lo vigente.", "parcial")
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/reporte?" + urlencode({"tipo": tipo, "idioma": lang, "vista": view}))], b""


def gallery_page(ctx: Ctx, name: str) -> Response:
    workspace = ctx.root / "engagements" / name
    gallery, led = read_gallery(workspace), _core.read_ledger(ctx.root, name)
    try:
        by_finding, _, comments_size = read_comments_state(workspace / "findings.jsonl")
    except (Refusal, OSError):
        by_finding, comments_size = {}, 0
    stamp = delete_stamp(led.digest, gallery.digest, comments_size)
    users: dict[str, list[tuple[int, object]]] = {}
    for line, r in led.rows:
        for shot in row_shots(r) or []:
            users.setdefault(shot["sha256"], []).append((line, r.get("id")))
        for comment in by_finding.get(r.get("id"), []) if isinstance(r.get("id"), str) else []:
            for sha in comment.get("images", []):
                users.setdefault(sha, []).append((line, f"{text(r.get('id'))} · comentario"))
    notices = f'<p class="notice" role="alert">{esc(ctx.state_message)}</p>' if ctx.state_message else ""
    can_write = led.database or cut.jsonl_fixture(workspace / "findings.jsonl")
    writable = can_write and not (gallery.error or gallery.bad or led.error)
    if not can_write and not led.error:
        notices += f'<p class="notice" role="status">{esc(_local_ledger.POSTGRES_REQUIRED)}</p>'
    receipt = f'<input type="hidden" name="solicitud" value="{secrets.token_hex(16)}">' if led.database else ""
    if led.error:
        notices += f'<p class="notice" role="alert">{esc(led.error)}</p>'
    if gallery.error:
        notices += f'<p class="notice" role="alert">{esc(gallery.error)}. No se puede subir ni borrar.</p>'
    if gallery.bad:
        notices += ('<p class="notice" role="alert">El índice de Adjuntos tiene líneas inválidas ('
                    + esc(", ".join(f"{n}: {why}" for n, why in gallery.bad[:5])) + '). No se puede subir ni borrar hasta repararlo.</p>')
    upload = (f'<form class="gal-up" method="post" action="/w/{esc(name)}/galeria" enctype="multipart/form-data" data-guard>'
              f'<input type="hidden" name="ficha" value="{ticket(ctx, "galeria", name)}">'
              f'<label>Subir imágenes (PNG o JPEG)<input type="file" name="archivo" accept="image/png,image/jpeg" multiple required {FILE_LIMITS}></label>'
              '<button type="submit">Subir</button></form>') if writable else ""
    items = []
    for number, entry in enumerate(gallery.live.values(), 1):
        try:
            read_image(workspace, entry)
            shown = shot_img(name, number, entry)
        except Refusal:
            shown = f'<p class="notice" role="note">imagen ausente o alterada · sha256 registrado <code>{esc(entry.sha256)}</code></p>'
        used = ("sin uso" if entry.sha256 not in users else "usada por " + ", ".join(
            f'<a href="/w/{esc(name)}/f/{line}">{esc(text(fid))}</a>' for line, fid in users[entry.sha256]))
        delete = (f'<form method="post" action="/w/{esc(name)}/galeria/{entry.sha256}.{IMAGE_EXT[entry.mime]}/borrar">'
                  f'<input type="hidden" name="ficha" value="{ticket(ctx, "baja", name, entry.sha256, stamp)}"><input type="hidden" name="huella" value="{stamp}">'
                  f'{receipt}'
                  '<label><input type="checkbox" name="confirmar" value="1" required> Confirmo borrar esta imagen</label>'
                  '<button class="button-secondary" type="submit">Borrar</button></form>') if writable else ""
        items.append(f'<li>{shown}<dl><dt>sha256</dt><dd><code>{entry.sha256}</code></dd><dt>Tipo</dt><dd>{esc(entry.mime)}</dd>'
                     f'<dt>Tamaño</dt><dd>{entry.bytes / 1024:.1f} KiB</dd><dt>Subida</dt><dd>{esc(entry.added)}</dd></dl>'
                     f'{"<p>contiene metadatos</p>" if entry.metadata else ""}<p>{used}</p>{delete}</li>')
    listing = f'<ul class="gal">{"".join(items)}</ul>' if items else '<p class="empty-state">Adjuntos está vacío.</p>'
    count = f' <span class="result-count">{len(gallery.live)}</span>'
    if gallery.error:
        listing = count = ""
    head_left = (f'<h1>Adjuntos{count}</h1>'
                 '<p class="top-meta">Imágenes de este workspace; se adjuntan desde «Cambiar estado».</p>')
    body = f'{notices}<section class="panel" aria-label="Adjuntos">{upload}{listing}</section>'
    return page(ctx, f"Adjuntos · {name}", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Adjuntos", None)], body,
                workspace=name, nav="galeria", script=True, head=(head_left, ""))


def gallery_refusal(ctx: Ctx, name: str, error: Refusal) -> Response:
    ours = ("invalid_image", "limit", "gallery_state", "stale", "no_confirm", "comments_state", "effects_pending", "request_key_required", "request_key_conflict", "postgresql_required")
    message = str(error) if error.kind in ours else "No se guardó nada: el ledger no se pudo leer o está dañado."
    status = 409 if error.kind in ("gallery_state", "stale", "corrupt", "not_unique", "not_regular", "too_large", "comments_state", "effects_pending",
                                    "request_key_required", "request_key_conflict", "postgresql_required") else 422
    return status, *gallery_page(dataclasses.replace(ctx, state_message=message), name)[1:]


def post_gallery(ctx: Ctx, name: str, body: bytes, content_type: str) -> Response:
    try:
        form, files = parse_multipart(body, content_type)
    except MultipartError as error:
        return too_big(ctx, MAX_BODY) if error.status == 413 else fixed(400, ctx)
    error, ledger_path, _ = locate_workspace(ctx, name)
    if error:
        return error
    if len(form.get("ficha", [])) != 1 or not ticket_ok(ctx, form["ficha"][0], "galeria", name):
        return fixed(403, ctx)
    try:
        if not files:
            raise Refusal("limit", "Elige al menos un archivo. No se guardó nada.")
        gallery_upload(ledger_path, prepare_images(files))
    except Refusal as refusal:
        return gallery_refusal(ctx, name, refusal)
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/galeria")], b""


def post_gallery_delete(ctx: Ctx, name: str, sha: str, ext: str, body: bytes) -> Response:
    try:
        form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return fixed(400, ctx)
    if len(form.get("solicitud", ())) > 1:
        return fixed(400, ctx)
    error, ledger_path, _ = locate_workspace(ctx, name)
    if error:
        return error
    ficha, huella = form.get("ficha", [""])[0], form.get("huella", [""])[0]
    if not ticket_ok(ctx, ficha, "baja", name, sha, huella):
        return fixed(403, ctx)
    try:
        request = form.get("solicitud", [None])[0]
        confirm = form.get("confirmar") == ["1"]
        with _local_ledger.web_intention(request, {"action": "gallery_delete", "image": sha, "type": ext, "stamp": huella, "confirm": confirm}):
            gallery_delete(ledger_path, sha, ext, expect=huella, confirm=confirm, max_bytes=_core.LEDGER_MAX_BYTES)
    except _local_ledger.RequestReplayed:
        return 303, response_headers(ctx) + [("Location", f"/w/{name}/galeria")], b""
    except Refusal as refusal:
        return fixed(404, ctx) if refusal.kind == "not_found" else gallery_refusal(ctx, name, refusal)
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/galeria")], b""


def gallery_image(ctx: Ctx, name: str, sha: str, ext: str, headers: dict[str, str]) -> Response:
    """A live, re-hashed and re-validated image with its validated type; anything else is the fixed 404."""
    if headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return fixed(403, ctx)
    workspace = ctx.root / "engagements" / name
    entry = read_gallery(workspace).live.get(sha)
    if entry is None or IMAGE_EXT[entry.mime] != ext:
        return fixed(404, ctx)
    try:
        data = read_image(workspace, entry, validate=True)
    except Refusal:
        return fixed(404, ctx)
    kept = [h for h in response_headers(ctx) if h[0] not in ("Content-Type", "Content-Security-Policy")]
    return 200, [("Content-Type", entry.mime), ("Content-Security-Policy", "default-src 'none'; sandbox"),
                 ("Cross-Origin-Resource-Policy", "same-origin"), *kept], data


BRAND_FIELDS = ("accion", "id", "visto", "ficha", "tipo", "idioma", "nombre", "confirmar")


BRAND_ACTIONS = ("subir", "borrar")


ID_HINT = f"PNG o JPG · máx. {IMAGE_MAX_BYTES // 1024} KiB"


def brand_refusal_text(refusal: Refusal) -> str:
    """The plain Spanish of a refused brand write: a closed table by field and reason, never the raw refusal of a deeper layer."""
    text_ = str(refusal)
    if refusal.kind == "invalid_image":
        return f"El logo debe ser PNG o JPEG de hasta {IMAGE_MAX_BYTES // 1024} KiB y 2048 px por lado."
    if text_.startswith("Marca: nombre"):
        return "El nombre debe tener entre 1 y 120 caracteres, en una sola línea."
    if "falta el archivo del logo" in text_:
        return "Elige el archivo del logo."
    if "ya tiene" in text_:
        return f"La biblioteca ya tiene {MARCAS_MAX} logos: borra uno antes."
    return text_


def identity_panel(ctx: Ctx, name: str, tipo: str, lang: str, choice: str | None, choice_note: str, brands: dict, brand_notices, client_logo, client_seen: str, client_note: str, pending: bool = False, logo_hidden: bool = False) -> str:
    """The section «Identidad del reporte»: two slots, the issuer's (the library: pick, upload, delete) and the client's (upload, replace, remove).
    A refusal of a write is drawn inside the slot that failed (`state_values["bloque"]`); the section is a sibling of #borrador, so no form nests."""
    state, block = ctx.state_values, ctx.state_values.get("bloque", "")
    action = f"/w/{esc(name)}/reporte/marca"
    hidden = lambda accion, ident, seen, ficha_kind="marca": (
        f'<input type="hidden" name="accion" value="{accion}">' + (f'<input type="hidden" name="id" value="{ident}">' if ident else "")
        + f'<input type="hidden" name="visto" value="{seen}"><input type="hidden" name="ficha" value="{ticket(ctx, ficha_kind, accion, name, ident, seen)}">'
        f'<input type="hidden" name="tipo" value="{esc(tipo)}"><input type="hidden" name="idioma" value="{esc(lang)}">')
    shown_mark = brands.get(choice or "")
    gone = choice is None or (bool(choice) and shown_mark is None)
    notes = ('<p class="notice" role="alert">La marca elegida ya no existe o no es válida: la página ' + ('muestra «Sin logo»' if logo_hidden else 'muestra el logo por defecto')
             + ' y las descargas darán 409 hasta que elijas otra y guardes el borrador.</p>' if gone else "")  # spec 061: with «Sin logo» the page really shows no logo; the 409 warning stays
    notes += f'<p class="notice" role="alert">{esc(choice_note)}</p>' if choice_note else ""
    notes += f'<p class="notice" role="alert">{esc(ctx.state_message)}</p>' if ctx.state_message and block == "emisor" else ""
    library = "".join(f'<p class="notice" role="alert">{esc(note)}</p>' for note in brand_notices)  # spec 029 D9: not a block, so inside «Cambiar»: it opens nothing
    delete = lambda ident, sha: (f'<form class="id-del" method="post" action="{action}" enctype="multipart/form-data" data-guard>{hidden("borrar", ident, sha)}'
                                 '<label><input type="checkbox" name="confirmar" value="1" required> Sí, borrar</label>'
                                 f'<button class="button-secondary" type="submit">{ico("trash")}Borrar</button></form>')
    broken = [(ident, sha) for ident in dict.fromkeys(re.findall(r"La marca ([0-9a-f]{16}) no es válida", " ".join(brand_notices))) if ident not in brands
              for sha in [brand_file_sha(ident)] if sha]  # a readable broken file takes a slot of the cap: it can be deleted from here
    # one click = a preview with that brand: a button of #borrador (form=), the same pattern as «Vista previa»
    pick = lambda value, css="": f'<button form="borrador" type="submit" name="elegir" value="{value}" formaction="/w/{esc(name)}/reporte/borrador#vista-previa"{css}>'
    listing = "".join(f'<li class="id-item">{pick(ident, " aria-pressed=" + chr(34) + str(ident == choice).lower() + chr(34))}'
                      f'<img class="dmarca" src="data:{mark.mime};base64,{base64.b64encode(mark.limpio).decode()}" alt=""><span>{esc(mark.nombre)}</span></button>{delete(ident, mark.sha256)}</li>'
                      for ident, mark in brands.items())
    listing += "".join(f'<li class="id-item"><code>{ident}</code> (archivo no válido){delete(ident, sha)}</li>' for ident, sha in broken)
    box = ('<span class="id-empty">Sin logo</span>' if logo_hidden else  # spec 061: the slot previews what the report will carry — the same words as the client's empty slot
           f'<img class="dmarca" src="data:{shown_mark.mime};base64,{base64.b64encode(shown_mark.limpio).decode()}" alt="{esc(shown_mark.nombre)}">' if shown_mark
           else f'<span class="dlogo" role="img" aria-label="{BRAND_LINE}"></span>')
    mine = block == "emisor"
    upload = (f'<form class="id-up" method="post" action="{action}" enctype="multipart/form-data" data-guard>{hidden("subir", "", "ninguno")}'
              f'<label>Nombre<input type="text" name="nombre" maxlength="120" required value="{esc(state.get("nombre", "")) if mine else ""}"></label>'
              f'<label>Logo<input type="file" name="archivo" accept="image/png,image/jpeg" required data-max-archivos="1" data-max-bytes="{IMAGE_MAX_BYTES}"></label>'
              '<button type="submit">Subir otro logo</button></form>')
    issuer = (f'<div class="id-slot" id="id-emisor"><h3>Logo del emisor <span>(opcional)</span></h3><div class="id-row"><div class="id-box">{box}</div>'
              f'<div class="id-actions"><details class="id-change"{" open" if mine else ""}><summary>{ico("pencil")}Cambiar</summary>'
              f'<ul class="id-list">{listing}</ul>{library}{upload}</details>'
              + (pick("", ' class="button-secondary"') + ico("trash") + "Quitar</button>" if choice != "" else "")
              + (f'<button form="borrador" type="submit" name="usar_logo" value="mostrar" formaction="/w/{esc(name)}/reporte/borrador#vista-previa" class="button-secondary" aria-pressed="true">{ico("eye")}Mostrar logo</button>' if logo_hidden else
                 f'<button form="borrador" type="submit" name="usar_logo" value="ocultar" formaction="/w/{esc(name)}/reporte/borrador#vista-previa" class="button-secondary" aria-pressed="false">{ico("image")}Sin logo</button>')  # spec 061: one toggle button, the #borrador pattern, existing classes, 0 new CSS/JS
              # a click only previews: the confirmation sits next to the logo, it is «Guardar borrador» (the choice is saved with the draft, D6)
              + ('<p class="id-pending">Marca sin guardar.</p><button form="borrador" type="submit" name="accion" value="guardar">Confirmar marca</button>' if pending else "")
              + f'</div></div><p class="id-hint">{ID_HINT}</p><p class="id-hint">Reutilizable en otros reportes.</p>{notes}</div>')
    # the client's slot: the forms of spec 027 T5 (ticket bound to the action, the workspace and the file seen)
    caction = f'/w/{esc(name)}/reporte/logo-cliente'
    chidden = lambda accion: (f'<input type="hidden" name="accion" value="{accion}"><input type="hidden" name="tipo" value="{esc(tipo)}"><input type="hidden" name="idioma" value="{esc(lang)}">'
                              f'<input type="hidden" name="visto" value="{client_seen}"><input type="hidden" name="ficha" value="{ticket(ctx, "logo-cliente", accion, name, client_seen)}">')
    cnotes = "".join(f'<p class="notice" role="alert">{esc(text_)}</p>' for text_ in ((ctx.state_message if block == "cliente" else ""), client_note) if text_)
    has_client = bool(client_logo or client_note)
    cfile = (f'Logo (PNG o JPEG, hasta {IMAGE_MAX_BYTES // 1024} KiB)<input type="file" name="archivo" accept="image/png,image/jpeg" required data-max-archivos="1" data-max-bytes="{IMAGE_MAX_BYTES}">')
    cupload = (f'<form class="id-up" method="post" action="{caction}" enctype="multipart/form-data" data-guard>'
               + (f'<label>{cfile}</label>' if has_client else f'<label class="id-box id-elegir" for="logo-cliente-archivo">{ico("image")}Elegir imagen</label>'
                  f'<input type="file" name="archivo" id="logo-cliente-archivo" class="id-file" accept="image/png,image/jpeg" required data-max-archivos="1" data-max-bytes="{IMAGE_MAX_BYTES}">')
               + f'{chidden("subir")}<button type="submit">{"Cambiar logo" if has_client else "Subir logo"}</button></form>')
    cremove = (f'<form method="post" action="{caction}" enctype="multipart/form-data" data-guard>{chidden("quitar")}<button class="button-secondary" type="submit">{ico("trash")}Quitar</button></form>'
               if client_seen != "ninguno" else "")
    cbox = (f'<img class="dcliente" src="data:{client_logo.mime};base64,{base64.b64encode(client_logo.limpio).decode()}" alt="Logo del cliente">' if client_logo
            else '<span class="id-empty">Sin logo</span>')  # only beside a refused file (client_note): with none the slot is the dashed «Elegir imagen» box itself (D20)
    fold = f'<details class="id-change"{" open" if block == "cliente" else ""}><summary>{ico("pencil")}Cambiar</summary>{cupload}</details>'
    client = (f'<div class="id-slot" id="id-cliente"><h3>Logo del cliente <span>(opcional)</span></h3><div class="id-row">'
              + (f'<div class="id-box">{cbox}</div><div class="id-actions">{fold}{cremove}</div>' if has_client else cupload) + '</div>'
              f'<p class="id-hint">{ID_HINT}</p><p class="id-hint">Exclusivo de {esc(name)}.</p>{cnotes}</div>')
    # spec 029 D9: fixed words (the default logo is a logo too); «Revisar» and the panel open only on what blocks or refused
    words = "Revisar" if notes or cnotes else (("Sin logo" if logo_hidden else "Marca propia" if shown_mark else "Logo por defecto") + (" + cliente" if client_logo else ""))  # spec 061: the chip reflects «Sin logo»
    return bloque("identidad-p", "image", "Identidad del reporte", words, f'<div class="identidad" id="identidad"><div class="id-grid">{issuer}{client}</div></div>',
                  bool(notes or cnotes or pending))


def post_marca(ctx: Ctx, name: str, body: bytes, content_type: str) -> Response:
    """POST /w/<ws>/reporte/marca: upload (`subir`) or delete (`borrar`) a logo of the issuer library. A refusal draws the report again with the message inside the issuer's slot."""
    try:
        form, files = parse_multipart(body, content_type)
    except MultipartError as error:
        return too_big(ctx, BRAND_MAX_BODY) if error.status == 413 else fixed(400, ctx)
    plantillas, _ = load_templates(ctx.templates)
    accion, tipo = form.get("accion", [""])[0], form.get("tipo", [""])[0]
    if len(form.get("accion", [])) != 1 or accion not in BRAND_ACTIONS or len(form.get("tipo", [])) != 1 or tipo not in plantillas:
        return fixed(400, ctx)
    error, _, _ = locate_workspace(ctx, name)
    if error:
        return error
    ident, seen = form.get("id", [""])[0], form.get("visto", [""])[0]
    ficha = form.get("ficha", [])
    if len(ficha) != 1 or not ticket_ok(ctx, ficha[0], "marca", accion, name, ident, seen):
        return fixed(403, ctx)
    lang = form.get("idioma", ["en"])[0]
    lang = lang if lang in LABELS else "en"
    query = urlencode({"tipo": tipo, "idioma": lang})
    written = {"bloque": "emisor", "nombre": form.get("nombre", [""])[0]}

    def refuse(status: int, message: str) -> Response:
        result = report_route(dataclasses.replace(ctx, state_message=message, state_values=written, back=f"/w/{name}/reporte?{query}"), name, f"/w/{name}/reporte", query, plantillas)
        return status, result[1], result[2]

    unknown, repeated = sorted(set(form) - set(BRAND_FIELDS)), sorted(k for k, v in form.items() if len(v) > 1)
    brands, notices = load_brands()
    again = " Vuelve a elegir el archivo del logo." if files else ""  # the browser dropped the file of any refused upload
    if unknown or repeated:
        return refuse(422, f"Campo {'desconocido' if unknown else 'repetido'}: {(unknown or repeated)[0][:40]}. No se guardó nada.{again}")
    if len(files) > 1 or (accion == "borrar" and files) or (accion == "subir" and not files):
        return refuse(422, "Elige un solo archivo de logo (ninguno al borrar). No se guardó nada.")
    if accion == "subir":
        if ident or seen != "ninguno":
            return refuse(422, "Marca: subir no lleva identificador. No se guardó nada.")
    elif not MARCA_ID.fullmatch(ident) or not (seen == "ninguno" or SHA_RE.fullmatch(seen)):
        return refuse(422, "Marca: identificador: no tiene la forma del módulo. No se guardó nada.")
    elif seen == "ninguno" and ident not in brands and not any(ident in note for note in notices):
        return refuse(422, "Marca: identificador: la marca no existe. No se guardó nada.")
    if accion == "borrar" and form.get("confirmar") != ["1"]:
        return refuse(422, "Marca la casilla de confirmación para borrar. No se borró nada.")
    try:
        if accion == "borrar":
            save_brand(None, ident, None, None, seen)
        else:
            save_brand(None, None, {"nombre": form.get("nombre", [""])[0]}, files[0], seen)
    except Refusal as refusal:
        invalid = refusal.kind in ("invalid_brand", "invalid_image")
        nothing = "No se borró nada." if accion == "borrar" else "No se guardó nada."
        why = (brand_refusal_text(refusal) if invalid else "Otra pestaña cambió o borró este logo." if refusal.kind == "stale"
               else "La biblioteca de logos tiene un enlace o un archivo que no es regular; arréglalo a mano.")  # a closed table: never the raw refusal (it can carry a path)
        return refuse(422 if invalid else 409, f"{why} {nothing}{again}" + ("" if invalid else " La lista de logos muestra lo vigente."))
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/reporte?{query}")], b""


LOGO_FIELDS = ("accion", "visto", "ficha", "tipo", "idioma")


def post_logo_cliente(ctx: Ctx, name: str, body: bytes, content_type: str) -> Response:
    try:
        form, files = parse_multipart(body, content_type)
    except MultipartError as error:
        return too_big(ctx, MAX_BODY) if error.status == 413 else fixed(400, ctx)
    plantillas, _ = load_templates(ctx.templates)
    accion, tipo = form.get("accion", [""])[0], form.get("tipo", [""])[0]
    if len(form.get("accion", [])) != 1 or accion not in ("subir", "quitar") or tipo not in plantillas:
        return fixed(400, ctx)
    error, _, _ = locate_workspace(ctx, name)
    if error:
        return error
    seen, ficha = form.get("visto", [""])[0], form.get("ficha", [])
    if len(ficha) != 1 or not ticket_ok(ctx, ficha[0], "logo-cliente", accion, name, seen):
        return fixed(403, ctx)
    lang = form.get("idioma", ["en"])[0]
    lang = lang if lang in LABELS else "en"
    query = urlencode({"tipo": tipo, "idioma": lang})

    def refuse(status: int, message: str) -> Response:
        result = report_route(dataclasses.replace(ctx, state_message=message, state_values={"bloque": "cliente"}, back=f"/w/{name}/reporte?{query}"), name, f"/w/{name}/reporte", query, plantillas)
        return status, result[1], result[2]

    unknown, repeated = sorted(set(form) - set(LOGO_FIELDS)), sorted(k for k, v in form.items() if len(v) > 1)
    if unknown or repeated:
        return refuse(422, f"Campo {'desconocido' if unknown else 'repetido'}: {(unknown or repeated)[0][:40]}. No se guardó nada.")
    if not (seen == "ninguno" or SHA_RE.fullmatch(seen)):
        return refuse(422, "Logo del cliente: la huella no tiene la forma del módulo. No se guardó nada.")
    if len(files) != (1 if accion == "subir" else 0):
        return refuse(422, "Elige un solo archivo de logo. No se guardó nada." if accion == "subir" else "Quitar el logo no lleva archivo. No se guardó nada.")
    try:
        save_client_logo(ctx.root / "engagements" / name, files[0] if files else None, seen)
    except Refusal as refusal:
        invalid = refusal.kind == "invalid_image"
        return refuse(422 if invalid else 409, f"Logo del cliente: {refusal}. No se guardó nada." + (" Vuelve a elegir el archivo." if files else "")
                      + ("" if invalid else " La página muestra lo vigente."))
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/reporte?{query}")], b""
