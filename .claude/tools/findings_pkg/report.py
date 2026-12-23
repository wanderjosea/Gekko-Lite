"""Report model, Markdown rendering and report figure assembly."""
from __future__ import annotations
import hashlib, json, re, sys
from pathlib import Path
from typing import NamedTuple

from findings_pkg.io_safe import (
    Refusal, SHA_RE, _LINE_BREAKS, _NO_CONTROL, _blank, _oneline, _read_regular, _t,
    _terminal,
)
from findings_pkg.images import (
    GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE, strip_image_metadata, validate_image,
)
from findings_pkg.ledger import REMEDIATION_TERMS, SEVERITIES, TEXT_FIELDS, _items, _load, cvss_rating
from findings_pkg.media import read_gallery, read_image, row_shots, shot_pie
from findings_pkg.branding import (
    DOC, DRAFT_MAX_BYTES, Marca, Plantilla, SIZE_DEFAULT, TAMANOS, _FINDING_FIELDS, _SEV,
    RUNNING_DEFAULT, _template_map, effective_brand, lists_captures, load_brands, load_templates, loc,
    draft_template, parse_editorial_table, read_brand_choice, section_order, uses_markdown, validate_draft,
)
from findings_pkg.markdown_safe import (  # spec 062b: the one safe-Markdown engine (the escaping helpers moved here with it)
    _CODE_SPAN, _MD_CONTROL, _code, _fence, _md_text, _table_cell, citation_figures, ledger_markdown, parse, to_md,
)


LABELS = {
    "en": {"severity": "Severity", "status": "Status", "target": "Target", "summary": "Summary",
           "impact": "Impact", "remediation": "Remediation", "cvss": "CVSS", "cwe": "CWE", "cve": "CVE",
           "corroboration": "Corroboration", "blocker": "Blocker", "command": "Command", "artifact": "Artifact",
           "evidence": "Evidence", "repro": "Steps to reproduce", "retest": "Retest", "capture": "Screenshot", "empty": "_No confirmed findings._",
           "cvss_vector": "CVSS vector", "cvss_justification": "CVSS justification",
           "references": "External references", "remediation_term": "Remediation horizon",
           "term_short": "Short term", "term_medium": "Medium term", "term_long": "Long term",
           "term_unscheduled": "Unscheduled", "walkthrough": "Detailed Walkthrough",
           "technical": "Technical report", "executive": "Executive report", "by_severity": "Findings by severity",
           "findings": "Findings", "id": "ID", "title": "Title", "client": "Client", "period": "Period",
           "version": "Version", "author": "Author", "classification": "Classification", "scope": "Scope",
           "methodology": "Methodology", "limitations": "Limitations", "recommendations": "Recommendations"},
    "es": {"severity": "Severidad", "status": "Estado", "target": "Objetivo", "summary": "Resumen",
           "impact": "Impacto", "remediation": "Remediación", "cvss": "CVSS", "cwe": "CWE", "cve": "CVE",
           "corroboration": "Corroboración", "blocker": "Bloqueo", "command": "Comando", "artifact": "Artefacto",
           "evidence": "Evidencia", "repro": "Reproducción", "retest": "Nueva prueba", "capture": "Captura", "empty": "_No hay hallazgos confirmados._",
           "cvss_vector": "Vector CVSS", "cvss_justification": "Justificación CVSS",
           "references": "Referencias externas", "remediation_term": "Plazo de remediación",
           "term_short": "Corto plazo", "term_medium": "Mediano plazo", "term_long": "Largo plazo",
           "term_unscheduled": "Sin plazo", "walkthrough": "Recorrido detallado",
           "technical": "Reporte técnico", "executive": "Reporte ejecutivo", "by_severity": "Hallazgos por severidad",
           "findings": "Hallazgos", "id": "ID", "title": "Título", "client": "Cliente", "period": "Período",
           "version": "Versión", "author": "Autor", "classification": "Clasificación", "scope": "Alcance",
           "methodology": "Metodología", "limitations": "Limitaciones", "recommendations": "Recomendaciones"},
}


def included(rows: list[dict], show_all: bool = False) -> list[dict]:
    # open confirmed rows first, then remediated ones (corroborated and with a retest note); each group by severity
    selected = [r for r in rows if show_all or
                (not _blank(r.get("corroboration")) and (r.get("status") == "confirmed"
                 or r.get("status") == "remediated" and not _blank(r.get("retest"))))]
    rank = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    return sorted(selected, key=lambda r: (r.get("status") == "remediated", rank.get(r.get("severity"), 99)
                  if isinstance(r.get("severity"), str) else 99))


class Figure(NamedTuple):
    sha256: str  # the original in evidencia/
    copia: str   # sha256 of the metadata-free copy that is published
    mime: str
    data: bytes  # the copy
    pie: str


def figure_size(sizes, sha: str) -> str:
    """The size name of a figure from the draft's sizes {sha256: name}; anything outside TAMANOS is the default."""
    size = sizes.get(sha) if isinstance(sizes, dict) else None
    return size if isinstance(size, str) and size in TAMANOS else SIZE_DEFAULT


def size_class(sizes, sha: str) -> str:
    return TAMANOS[figure_size(sizes, sha)]


def included_captures(rows: list[dict]) -> set[str]:
    """The sha256 of every capture of the included rows (what report_figures draws), without reading any file."""
    return {x["sha256"] for row in included(rows) if isinstance(row.get("evidence"), dict) for x in row_shots(row) or []}


def report_figures(workspace: Path, rows: list[dict], template: Plantilla, draft: dict | None = None) -> tuple[dict, int]:
    """The captures of the included rows as metadata-free copies, keyed by id(row), plus their total bytes. Rechecks every file
    on each call; a capture that is absent, altered or not in this workspace's gallery is a Refusal naming its sha256, never an omission.
    Reads nothing unless the template lists `capturas` or (with `markdown`) some section's prose cites a capture. Writes nothing.
    spec 062b: a `markdown` template also draws the `captura:` citations of the shown draft's prose, in `section_order`, under the key `"prosa"`."""
    md = uses_markdown(template)
    if not lists_captures(template) and not md:
        return {}, 0
    out: dict = {}
    copies: dict[str, tuple[str, bytes]] = {}  # shortcut: one copy per sha for this call only; no cache across calls
    gallery: list = [None]  # the gallery read on first need, kept in a list so `_figure` fills it once
    def figure(sha: str, pie: str) -> Figure:
        shown = sha if SHA_RE.fullmatch(sha) else "(sha256 inválido)"  # a hand-written value must not reach the terminal raw
        gallery[0] = gallery[0] or read_gallery(workspace)
        if gallery[0].error:
            raise Refusal("gallery_state", f"{gallery[0].error} (captura {shown})")
        entry = gallery[0].live.get(sha)
        if entry is None:
            raise Refusal("gallery_state", f"captura ausente o alterada: {shown}")
        if sha not in copies:
            try:
                data = strip_image_metadata(read_image(workspace, entry, validate=True), GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)
            except (Refusal, ValueError) as error:
                raise Refusal("gallery_state", f"captura ausente o alterada: {shown}") from error
            copies[sha] = (validate_image(data, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)[0], data)
        mime, data = copies[sha]
        return Figure(sha, hashlib.sha256(data).hexdigest(), mime, data, pie)
    total = 0
    if lists_captures(template):
        for row in included(rows):
            if not isinstance(row.get("evidence"), dict):  # legacy rows keep plain text there: no captures
                continue
            shots = row_shots(row)
            if shots is None:
                raise Refusal("gallery_state", f"{_NO_CONTROL.sub('?', _t(row.get('id', '?')))}: evidence.screenshots no tiene la forma esperada")
            for record in shots:
                fig = figure(record["sha256"], shot_pie(record))
                total += len(fig.data)
                out.setdefault(id(row), []).append(fig)
    if md:  # the prose citations, in the order the report itself shows its sections (spec 062b B4: {sha: Figure} — each renderer applies its own pie to the node)
        for spec in section_order(template.datos, draft):
            prose = (draft or {}).get(spec.get("prosa", ""))
            if isinstance(prose, str):
                for sha, _pie in citation_figures(prose):
                    fig = figure(sha, "")
                    total += len(fig.data)
                    out.setdefault("prosa", {}).setdefault(sha, fig)
    return out, total


def _field(label: str, value: str) -> list[str]:
    # inline code normally; if the value carries backticks/newlines, fence it wide
    value = _md_text(value)
    if "`" in value or _LINE_BREAKS.search(value):
        f = _fence(value)
        return [f"- **{label}:**", "", f, value, f]
    return [f"- **{label}:** `{value}`"]


def report_cvss(row: dict, lang: str) -> tuple[str, str]:
    """The technical rating is independent of the severity chosen by the author."""
    version, band = cvss_rating(row)
    if not band:
        return "", _t(row.get("cvss"))
    label = {"es": "Ninguna", "en": "None"}[lang] if band == "info" else loc(lang, "sev", band)
    return band, f"{row['cvss']} · {label}" + (f" · v{version}" if version else "")


def report_fields(row: dict, lang: str = "en", keys=None) -> tuple[str, str, list[tuple[str, str, str]]]:
    if lang not in LABELS:
        raise ValueError(f"unsupported language: {lang}")
    labels = LABELS[lang]
    ev = row.get("evidence")
    ev = ev if isinstance(ev, dict) else {"output": ev}
    wanted = set((*_FINDING_FIELDS, "references", "remediation_term") if keys is None else keys)
    fields = []
    for key in ("summary", "impact", "remediation", "remediation_term", "cvss", "cvss_vector", "cvss_justification", "cwe", "cve"):
        if key in wanted and row.get(key) is not None:
            shown_val = labels.get(f"term_{row[key]}", _t(row[key])) if key == "remediation_term" else _t(row[key])
            fields.append(("campo", labels[key], shown_val))
    if "references" in wanted and _items(row.get("references")):
        fields.append(("campo", labels["references"], "\n".join(_oneline(ref) for ref in _items(row["references"]))))
    blocker = None if row.get("status") in ("confirmed", "remediated") else row.get("blocker")  # a confirmed row's blocker is history
    retest = row.get("retest") if row.get("status") == "remediated" else None  # always shown for a remediated row, whatever `keys`
    for key, value in (("corroboration", row.get("corroboration")), ("retest", retest), ("blocker", blocker),
                       ("command", ev.get("command")), ("artifact", ev.get("artifact"))):
        if (key in wanted or key == "retest") and _t(value):
            fields.append(("campo", labels[key], _t(value)))
    if "evidence.output" in wanted and _t(ev.get("output")):
        fields.append(("bloque", labels["evidence"], _t(ev["output"])))
    if "repro" in wanted and _items(row.get("repro")):
        fields.extend(("pasos", labels["repro"], _oneline(step)) for step in _items(row["repro"]))
    return (_oneline(row.get("id", "?")), _oneline(row.get("title", "(no title)")), fields)


def _md_figure(fig: Figure, n: int, lang: str) -> str:
    """One capture's ficha line, in code spans: the bytes live in the .html (spec 023b). Shared by the finding's card and the cited prose (spec 062b)."""
    words = {"en": ("original", "copy"), "es": ("original", "copia")}[lang]
    return (f"- **{LABELS[lang]['capture']} {n}:** {words[0]} {_code(fig.sha256)} · {words[1]} {_code(fig.copia)} · {_code(fig.mime)} · "
            f"{_code(str(len(fig.data)))} bytes" + (f" · {_code(fig.pie)}" if fig.pie else ""))


def _md_finding(lines: list[str], row: dict, lang: str, heading: str, local: bool, keys=None, figs=(), markdown: bool = False) -> None:
    """One finding as Markdown under `heading`; `local` shows severity/status in the report language (render_report).
    With `markdown` (spec 062b), `summary`, `impact` and `remediation` — the only fields whose labels are unique in
    LABELS[lang] (P6) — are interpreted when `ledger_markdown` says so; every other field stays literal as today."""
    labels = LABELS[lang]
    md_labels = {labels[k] for k in ("summary", "impact", "remediation")} if markdown else set()
    shown = (lambda kind, v: loc(lang, kind, v)) if local else (lambda kind, v: _oneline(v))
    finding_id, title, fields = report_fields(row, lang, keys)
    lines.extend([f"{heading} {_code(finding_id)} — {_code(title)}",
                  f"- **{labels['severity']}:** {_code(shown('sev', row.get('severity', '?')))} · "
                  f"**{labels['status']}:** {_code(shown('status', row.get('status', '?')))} · "
                  f"**{labels['target']}:** {_code(_oneline(row.get('target', '?')))}"])
    steps_started = False
    step_number = 0
    for kind, label, value in fields:
        if kind == "campo":
            if local and label == labels["cvss"]:
                value = report_cvss(row, lang)[1]
            if label in md_labels and ledger_markdown(value):  # A6: the one size gate, `MD_LEDGER_MAX` bytes UTF-8
                lines.extend([f"- **{label}:**", "", *to_md(parse(value, False), lang).split("\n"), ""])
            else:
                lines.extend(_field(label, value))
        elif kind == "bloque":
            value = _md_text(value)
            fence = _fence(value)
            lines.extend([f"- **{label}:**", "", fence, value, fence])
        else:  # "pasos"
            if not steps_started:
                lines.append(f"- **{label}:**")
                steps_started = True
            step_number += 1
            lines.append(f"  {step_number}. {_code(value)}")
    for n, fig in enumerate(figs, 1):  # references only, in code spans: the bytes live in the .html (spec 023b)
        lines.append(_md_figure(fig, n, lang))
    lines.append("")


def _md_short(lines: list[str], row: dict, lang: str, keys, markdown: bool = False) -> None:
    """Compact finding card; only non-blank selected narrative fields follow its title and severity."""
    labels = LABELS[lang]
    md_labels = {labels[k] for k in ("summary", "impact", "remediation")} if markdown else set()
    lines += [f"### {_code(_oneline(row.get('id', '?')))} — {_code(_oneline(row.get('title', '(no title)')))}",
              f"- **{labels['severity']}:** {_code(loc(lang, 'sev', row.get('severity', '?')))}"]
    _, _, fields = report_fields(row, lang, keys)
    for _, label, value in fields:
        if not _blank(value):
            if label in md_labels and ledger_markdown(value):
                lines.extend([f"- **{label}:**", "", *to_md(parse(value, False), lang).split("\n"), ""])
            else:
                lines += _field(label, value)
    lines.append("")


def render_md(rows: list[dict], lang: str = "en", show_all: bool = False) -> str:
    if lang not in LABELS:
        raise ValueError(f"unsupported language: {lang}")
    labels = LABELS[lang]
    rows = included(rows, show_all)
    lines = ["# Findings", ""]
    if not rows:
        return "\n".join([*lines, labels["empty"], ""])
    fixed = [r for r in rows if r.get("status") == "remediated"]
    for row in rows:
        if row.get("status") == "remediated" and row is fixed[0]:
            lines += [f"**{DOC[lang]['remediated']} ({len(fixed)})**", ""]
        _md_finding(lines, row, lang, "##", False)
    return "\n".join(lines) + "\n"


def report_model(rows: list[dict], lang: str, tipo: str, draft: dict | None = None, workspace: str = "", plantillas=None, figures=None) -> dict:
    """What every format (Markdown, HTML and its print view) shows: cover, numbered sections; values are plain text, escaped by each renderer."""
    if lang not in LABELS:
        raise ValueError(f"unsupported language: {lang}")
    templates = _template_map(plantillas)
    if tipo not in templates:
        raise ValueError(f"unknown report template {tipo!r}; valid: {', '.join(templates)}")
    labels, d, template = LABELS[lang], DOC[lang], templates[tipo].datos
    text = template["textos"][lang]
    draft_raw = draft
    draft = {k: v for k, v in (draft or {}).items() if not _blank(v)}
    hide_artifacts = bool((draft_raw or {}).get("ocultar_artefactos"))  # spec 060: the one filter of the structured Artifact field, from the unfiltered draft (a JSON True is `_blank` for text)
    brand = templates[tipo].marca
    one = lambda key: _oneline(draft[key]) if key in draft else brand.nombre if key == "autor" and brand else text[key]  # spec 027 D4: with a brand, its name signs
    cab63 = tuple(template.get("encabezado", RUNNING_DEFAULT["encabezado"]))  # spec 063a (REQ-RPT-106): el JSON trae listas; se compara como tuple (CA9)
    pie63 = tuple(template.get("pie", RUNNING_DEFAULT["pie"]))
    pos63 = lambda p: "" if p == "vacio" else None if p == "pagina" else one(p)
    running = None if (cab63, pie63) == (RUNNING_DEFAULT["encabezado"], RUNNING_DEFAULT["pie"]) else {"encabezado": [pos63(p) for p in cab63], "pie": [pos63(p) for p in pie63]}
    everything = included(rows)
    chosen = [r for r in everything if r.get("status") != "remediated"]  # the counts and the first block are the open ones
    fixed = [r for r in everything if r.get("status") == "remediated"]
    tiles = [(text["conteo"][s], sum(1 for r in chosen if r.get("severity") == s), s) for s in ("critical", "high", "medium", "low")]
    sev_rank = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    sections = []
    for spec in section_order(template, draft_raw):
        section = {"title": spec["titulo"][lang]}
        if spec.get("pagina_nueva"):
            section["new_page"] = True  # spec 063a: la marca llega sólo de la plantilla (validate_template acepta únicamente `true` literal)
        if "prosa" in spec and spec["prosa"] in draft:
            section["prose"] = draft[spec["prosa"]]
        if "cuadro" in spec and spec["cuadro"] in draft:
            try:
                table = parse_editorial_table(draft[spec["cuadro"]], spec["cuadro"])
            except Refusal:  # only for post_draft's 422 error-page redraw (ctx.draft_values); saved and CLI drafts pass validate_draft() first
                table = None
            if table is not None:
                section["table"] = table
        if spec.get("conteo"):
            section["tiles"] = True
        if spec.get("remediacion_plazo") and chosen:
            buckets: dict[str, list[dict]] = {t: [] for t in (*REMEDIATION_TERMS, "unscheduled")}
            for r in chosen:
                term = r.get("remediation_term")
                buckets[term if isinstance(term, str) and term in REMEDIATION_TERMS else "unscheduled"].append(r)
            section["remediation_plan"] = [
                (labels[f"term_{term}"], [
                    (_oneline(r.get("id", "?")), _oneline(r.get("title", "(no title)")), r.get("severity"))
                    for r in sorted(group_rows, key=lambda r: (
                        sev_rank.get(r.get("severity"), 99) if isinstance(r.get("severity"), str) else 99,
                        _oneline(r.get("id", "?")),
                    ))
                ])
                for term, group_rows in buckets.items() if group_rows
            ]
        if "hallazgos" in spec:
            finding = spec["hallazgos"]
            if "ficha" in finding:
                section["findings"] = "full" if finding["ficha"] == "completa" else "grid" if finding["ficha"] == "grilla" else "table"
                section["fields"] = [f for f in finding["campos"] if f != "artifact"] if hide_artifacts else finding["campos"]  # spec 060: one cut here covers preview, print, .html, .md and the grid's walkthrough
                if "capturas" in section["fields"]:
                    section["figures"] = figures or {}
            elif "tabla" in finding:
                section["findings"] = "table"
            if "tabla" in finding:
                section["columns"] = finding["tabla"]
            if finding.get("ficha") == "corta":
                section["short"] = True
        if "prose" in section or "table" in section or "remediation_plan" in section or section.get("tiles") or section.get("findings"):
            sections.append(section)
    eyebrow = text["antetitulo"].upper() + (f" / {_oneline(workspace)}" if workspace else "")
    return {"classification": one("clasificacion"), "eyebrow": eyebrow, "title": one("titulo"), "accent": template["acento"],
            "theme": template.get("tema", "claro"), "subtitle": text["subtitulo"], "tiles": tiles, "chosen": chosen,
            "remediated": fixed, "sections": sections,
            "cover": [(text["rotulos"][key], one(key)) for key in ("cliente", "autor", "periodo", "version")],
            "brand": brand, "running": running}


def render_report(rows: list[dict], lang: str = "en", tipo: str = "tecnico", draft: dict | None = None, workspace: str = "", plantillas=None, figures=None) -> str:
    """The one Markdown projection of the report (cover as the prototype, numbered sections); never carries the KB."""
    m = report_model(rows, lang, tipo, draft, workspace, plantillas, figures)
    labels = LABELS[lang]
    md = uses_markdown(_template_map(plantillas)[tipo])  # spec 062b: the template's `markdown` opt-in, decided once per render
    lines = [_code(m["classification"]), "", _code(m["eyebrow"]), "", f"# {_code(m['title'])}", "", m["subtitle"], ""]
    lines += [f"- **{label}:** {_code(value)}" for label, value in m["cover"]] + [""]

    def cell(row, key):
        value = row.get(key, "(no title)" if key == "title" else "?")
        if key == "severity":
            value = loc(lang, "sev", value)
        elif key == "cvss" and key in row:
            value = report_cvss(row, lang)[1]
        return _table_cell(_oneline(value))

    for number, section in enumerate(m["sections"], 1):
        lines += [f"## {number:02d} {section['title']}", ""]
        if "prose" in section:
            if md:
                figs_prosa = (figures or {}).get("prosa") or {}  # spec 062b: the prose's own citations, drawn from the gallery — {sha: Figure}, and each node carries its own pie (B4)
                n_fig = 0
                for node in parse(section["prose"], True):
                    if node[0] == "fig":
                        n_fig += 1
                        drawn = figs_prosa.get(node[2])
                        lines += ([_md_figure(drawn._replace(pie=node[1]), n_fig, lang)] if drawn is not None else to_md([node], lang).split("\n")) + [""]
                    else:
                        lines += to_md([node], lang).split("\n") + [""]
            else:
                prose = _md_text(section["prose"])
                fence = _fence(prose)
                lines += [fence, prose, fence, ""]
        if "table" in section:
            headers, table_rows = section["table"]
            ed_cell = lambda v: "" if not _oneline(v).strip() else _table_cell(_oneline(v))
            lines += ["| " + " | ".join(ed_cell(h) for h in headers) + " |",
                      "|" + "|".join("---" for _ in headers) + "|"]
            lines += ["| " + " | ".join(ed_cell(c) for c in r) + " |" for r in table_rows] + [""]
        if section.get("tiles"):
            lines += ["- " + " · ".join([f"**{label}:** {n}" for label, n, _ in m["tiles"]]
                                         + ([f"**{DOC[lang]['remediated']}:** {len(m['remediated'])}"] if m["remediated"] else [])), ""]
        if "remediation_plan" in section:
            for group_label, group_items in section["remediation_plan"]:
                lines += [f"### {group_label}", ""]
                lines += [f"- {_code(fid)} — {_code(title)} ({_code(loc(lang, 'sev', '?' if sev is None else sev))})"
                          for fid, title, sev in group_items] + [""]
        mode = section.get("findings")
        if mode and not m["chosen"]:
            lines += [labels["empty"], ""]
        for group, rows_ in (("open", m["chosen"]), ("fixed", m["remediated"])):
            if not mode or not rows_:
                continue
            if group == "fixed":
                lines += [f"**{DOC[lang]['remediated']} ({len(rows_)})**", ""]
            columns = section.get("columns")
            if columns:
                lines += ["| " + " | ".join(labels[key] for key in columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
                lines += ["| " + " | ".join(cell(row, key) for key in columns) + " |" for row in rows_] + [""]
            if mode in ("full", "grid"):
                for row in rows_:
                    _md_finding(lines, row, lang, "###", True, section.get("fields"), section.get("figures", {}).get(id(row), ()), md)
            elif section.get("short"):
                for row in rows_:
                    _md_short(lines, row, lang, section.get("fields", ("impact",)), md)
    return "\n".join(lines) + "\n"


def cmd_render(a) -> None:
    tipo, draft_path = getattr(a, "tipo", None), getattr(a, "borrador", None)
    if (draft_path or tipo) and (getattr(a, "all", False) or not tipo):
        sys.exit("--borrador needs --tipo and --tipo cannot be combined with --all")
    rows = _load(Path(a.ledger), require_ready=True)
    try:
        if tipo:
            templates, errors = load_templates()
            if tipo not in templates:
                detail = next((e for e in errors if tipo in e), "")
                sys.exit(f"plantilla desconocida o inválida {tipo!r}: {detail}; válidas: {', '.join(templates)}")
            draft = None
            if draft_path:  # spec 063a (REQ-RPT-105): la copia fijada en el almacén es la que dibuja, no la biblioteca de ahora
                crudo8 = _read_regular(Path(draft_path), DRAFT_MAX_BYTES)[0]
                entry8, _ = draft_template(tipo, crudo8, templates)
                draft = validate_draft(tipo, crudo8, {**templates, tipo: entry8})
                templates = {**templates, tipo: entry8}
            folder = Path(a.ledger).resolve().parent  # only a codename folder under engagements/ may reach the client document
            picked, _, picked_note = read_brand_choice(folder)  # spec 027 D6: the brand is the workspace's, with or without --borrador
            ident = effective_brand(picked, picked_note, draft)
            if ident is None:
                sys.exit(picked_note)
            if ident:  # the same library as the web module (XDG_CONFIG_HOME / HOME/.config)
                chosen = load_brands()[0].get(ident)
                if chosen is None:
                    sys.exit(f"la marca elegida {ident!r} no existe o no es válida en la biblioteca de marcas; elige otra")
                templates = {**templates, tipo: templates[tipo]._replace(marca=chosen)}
            workspace = getattr(a, "workspace", None) or (folder.name if folder.parent.name == "engagements" else "")
            figures, _ = report_figures(folder, rows, templates[tipo], draft)  # a Refusal is a SystemExit: the message and a non-zero status
            print(render_report(rows, getattr(a, "lang", "en"), tipo, draft, workspace, templates, figures), end="")
        else:
            print(render_md(rows, getattr(a, "lang", "en"), getattr(a, "all", False)), end="")
    except (ValueError, OSError) as e:
        sys.exit(str(e))
