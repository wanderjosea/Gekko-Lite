"""Web views for the local findings library (spec 065a)."""
from __future__ import annotations

import dataclasses, hashlib, os, re, secrets, stat
from urllib.parse import parse_qs, unquote_plus, urlencode

from findings_pkg.io_safe import Refusal
from findings_pkg.ledger import fingerprint
from findings_pkg import ledger as _ledger, library as _library, sysreptor_import as _sysreptor
from findings_web_pkg import core as _core, library_guard, library_import as _library_import
from findings_web_pkg.core import (Ctx, IMPORT_ONE_FILE_NOTICE, LIBRARY_IMPORT_MAX_BODY, MultipartError, Response, _CONTROL, esc,
                                   parse_multipart, present, text, ticket, ticket_ok, utc_now)
from findings_web_pkg.chrome import fixed, locate_row, page, response_headers, too_big
from findings_web_pkg.chat import saved_line_of
from findings_web_pkg.i18n import T

FIELDS = ("title", "severity", "summary", "impact", "remediation", "cwe", "cvss_vector", "references", "remediation_term")
ID_RE = re.compile(r"[0-9a-f]{16}\Z")
LABELS = {"title": "Título", "severity": "Severidad", "summary": "Resumen", "impact": "Impacto",
          "remediation": "Remediación", "cwe": "CWE", "cvss_vector": "Vector CVSS",
          "references": "Referencias", "remediation_term": "Plazo de remediación"}
REFUSAL_TEXT = {
    "missing": "Este workspace no tiene ledger todavía. No se creó nada.",
    "corrupt": "No se pudo leer el ledger. No se creó nada.",
    "too_large": "El ledger supera el tamaño permitido. No se creó nada.",
    "not_regular": "No se puede usar el archivo de hallazgos. No se creó nada.",
    "ledger_io": "No se pudo guardar el hallazgo. No se creó nada.",
    "artifact_unreadable": "No se pudo leer el artefacto dentro del workspace. No se creó nada.",
    "artifact_control": "Ese artefacto es un archivo de control y no sirve como evidencia. No se creó nada.",
    "quote_not_found": "La cita literal no aparece en el artefacto. No se creó nada.",
    "needs_justification": "La banda de severidad no coincide con el vector CVSS; añade la justificación del caso. No se creó nada.",
    "invalid": "Revisa los campos: alguno no cumple las reglas del ledger. No se creó nada.",
}


def _form(body: bytes) -> dict[str, list[str]] | None:
    try:
        return parse_qs(body.decode("utf-8", "strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None


def _single(form: dict[str, list[str]], allowed: set[str]) -> dict[str, str] | None:
    if set(form) - allowed or any(len(values) != 1 for values in form.values()):
        return None
    return {key: values[0] for key, values in form.items()}


def _references(values: dict[str, str]) -> dict:
    out = dict(values)
    if "references" in out:
        refs = [line.strip() for line in out["references"].splitlines() if line.strip()]
        if refs:
            out["references"] = refs
        else:
            out.pop("references")
    return out


def _validate_hypothesis_fields(values: dict) -> None:
    for name, limit in (("title", 200), ("target", _ledger.WEB_TARGET_MAX)):
        value = values.get(name)
        if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
            raise Refusal("invalid", name)
    if values.get("severity") not in _ledger.SEVERITIES:
        raise Refusal("invalid", "severity")
    extras = {}
    for name, value in values.items():
        if isinstance(value, str) and _CONTROL.search(value):
            raise Refusal("invalid", name)
        if name in _ledger.NARRATIVE_FIELDS:
            extras[name] = _ledger.validate_field(name, value)
    _ledger.cvss_check(extras)({"severity": values["severity"]})


def _targets(ctx: Ctx, workspace: str) -> list[str]:
    return [text(row.get("target")) for _, row in _core.read_ledger(ctx.root, workspace).rows if present(row.get("target"))]


def _guard(ctx: Ctx, workspace: str | None, values: dict[str, str], targets=()):
    guard = library_guard.load_guard(ctx.root, current_workspace=workspace, targets=targets)
    matches, warnings = [], list(guard._warnings)
    for name, value in values.items():
        if _CONTROL.search(value):
            matches.append((name, "carácter de control", value[:80]))
            continue
        result = guard.scan(value, library=True)
        matches.extend((name, kind, piece[:80]) for kind, piece in result.matches)
        warnings.extend(result.warnings)
    return matches[:20], tuple(dict.fromkeys(warnings))


def _notices(notes: tuple[str, ...], base: str = "/biblioteca") -> str:
    out = []
    for note in notes:
        match = re.fullmatch(r"([0-9a-f]{16}): entrada no válida", note)
        skipped = re.fullmatch(r"Se omitieron ([1-9][0-9]{0,9}) archivos con nombre no reconocido\.", note)
        remove = f' <a href="{base}/{match[1]}/borrar">{T("Borrar entrada no válida")}</a>' if match else ""
        if match:
            note = T("{id}: entrada no válida", id=match[1])
        elif skipped:
            note = T("Se omitieron {n} archivos con nombre no reconocido.", n=skipped[1])
        elif note == f"la biblioteca supera {_library.LIBRARY_MAX} entradas":
            note = T("la biblioteca supera {n} entradas", n=_library.LIBRARY_MAX)
        elif note == library_guard.TERMS_OMITTED:
            note = T(note)
        out.append(f'<p class="notice" role="status">{esc(note)}{remove}</p>')
    return "".join(out)


def _closed_notices(*groups) -> tuple[str, ...]:
    safe = []
    for note in (note for group in groups for note in group):
        if (note == library_guard.TERMS_OMITTED or note == f"la biblioteca supera {_library.LIBRARY_MAX} entradas"
                or re.fullmatch(r"[0-9a-f]{16}: entrada no válida", note)
                or re.fullmatch(r"Se omitieron [1-9][0-9]{0,9} archivos con nombre no reconocido\.", note)):
            safe.append(note)
    return tuple(dict.fromkeys(safe))


def _full_notice() -> str:
    folder = _library._root(None) / os.path.join(*_library.LIBRARY_DIR)
    notice = T('La biblioteca llegó al máximo de {max} entradas. Para quitar una a mano, revisa <code class="ruta">{folder}</code>.',
               max=_library.LIBRARY_MAX, folder=esc(str(folder)))
    return f'<p class="notice" role="status">{notice}</p>'


def _fields_html(values: dict[str, str], *, creating: bool = False, matches=()) -> str:
    out = []
    errors = {}
    for name, kind, piece in matches:
        errors.setdefault(name, []).append(f'{piece} — {T(kind)}')
    for name in FIELDS:
        value = values.get(name, "")
        shown = text(value)
        label = T("Referencias externas (una por línea)") if name == "references" else T(LABELS[name])
        error_ids = [f"biblioteca-{name}-error-{index}" for index in range(1, len(errors.get(name, ())) + 1)]
        invalid = (' aria-invalid="true"' if error_ids else "") + (f' aria-describedby="{" ".join(error_ids)}"' if error_ids else "")
        detail = "".join(f'<span id="{error_id}" class="field-error" role="alert">{esc(issue)}</span>'
                         for error_id, issue in zip(error_ids, errors.get(name, ())))
        if name == "severity":
            from findings_pkg.ledger import SEVERITIES
            opts = f'<option value="">{T("Sin severidad")}</option>' + "".join(
                f'<option value="{s}"{" selected" if value == s else ""}>{T(_core.SEV_LABEL[s])}</option>' for s in SEVERITIES)
            out.append(f'<label>{label}<select name="severity"{invalid}{" required" if creating else ""}>{opts}</select>{detail}</label>')
        elif name in ("summary", "impact", "remediation", "references"):
            out.append(f'<label>{label}<textarea name="{name}"{invalid}>{esc(shown)}</textarea>{detail}</label>')
        elif name == "remediation_term":
            from findings_web_pkg.findings_views import REMEDIATION_TERM_LABELS
            opts = f'<option value="">{T("Sin plazo")}</option>' + "".join(
                f'<option value="{term}"{" selected" if shown == term else ""}>{esc(T(label))}</option>'
                for term, label in REMEDIATION_TERM_LABELS.items())
            out.append(f'<label>{label}<select name="remediation_term"{invalid}>{opts}</select>{detail}</label>')
        else:
            attrs = ' required maxlength="200"' if name == "title" else ' maxlength="100"' if name == "cvss_vector" else ""
            out.append(f'<label>{label}<input name="{name}"{invalid}{attrs} value="{esc(shown)}">{detail}</label>')
    if creating:
        for name, label, value in (("target", T("Objetivo"), values.get("target", "")),
                                   ("artifact", T("Ruta relativa del artefacto"), values.get("artifact", "")),
                                   ("quote", T("Cita literal de una línea"), values.get("quote", "")),
                                   ("cvss_justification", T("Justificación CVSS"), values.get("cvss_justification", ""))):
            error_ids = [f"biblioteca-{name}-error-{index}" for index in range(1, len(errors.get(name, ())) + 1)]
            help_id = f"biblioteca-{name}-help" if name in ("artifact", "quote") else ""
            described = ([help_id] if help_id else []) + error_ids
            attrs = (' aria-invalid="true"' if error_ids else "") + (f' aria-describedby="{" ".join(described)}"' if described else "")
            detail = "".join(f'<span id="{error_id}" class="field-error" role="alert">{esc(issue)}</span>'
                             for error_id, issue in zip(error_ids, errors.get(name, ())))
            if name == "cvss_justification":
                control = f'<textarea name="{name}"{attrs}>{esc(value)}</textarea>'
            else:
                maxlength = ' maxlength="200"' if name == "target" else ""
                control = f'<input name="{name}" required{maxlength}{attrs} value="{esc(value)}">'
            help_text = (f'<small id="biblioteca-artifact-help">{T("Ruta relativa a un artefacto ya existente del workspace.")}</small>' if name == "artifact"
                         else f'<small id="biblioteca-quote-help">{T("Cita literal obligatoria de una sola línea que debe aparecer en él.")}</small>' if name == "quote" else "")
            out.append(f'<label>{label}{control}{help_text}{detail}</label>')
    return '<div class="library-fields">' + "".join(out) + "</div>"


def without_fill_params(ctx: Ctx, *names: str) -> Ctx:
    """Remove ignored selectors from both return forms without recoding other parameters."""
    path, _, query = ctx.back.partition("?")
    kept = "&".join(part for part in query.split("&") if unquote_plus(part.partition("=")[0]) not in names)
    return dataclasses.replace(ctx, back=path + ("?" + kept if kept else ""))


def _import_form(ctx: Ctx, base: str, *, full: bool, opened: bool = False) -> str:
    help_text = T('Exporta con «<code class="clave">reptor template --export json</code>». Se importa todo o nada.')
    disabled = ' disabled class="button" aria-disabled="true"' if full else ""
    return (f'<details class="bloque" id="importar-sysreptor"{" open" if opened else ""}>'
            f'<summary>{T("Importar de SysReptor")}</summary><div class="bloque-inner">'
            '<form method="post" action="' + base + '/importar" enctype="multipart/form-data">'
            f'<label>{T("Archivo de plantillas exportado de SysReptor")}'
            '<input type="file" name="archivo" accept=".json,application/json" required></label>'
            f'<p>{help_text}</p>'
            f'<input type="hidden" name="ficha" value="{ticket(ctx, "biblioteca-importar", "ninguno")}">'
            f'<button type="submit"{disabled}>{T("Importar")}</button>'
            '</form></div></details>')


def _import_result(message: str, rows=()) -> str:
    out = [f'<p role="alert">{esc(message)}</p>']
    if rows:
        out.append('<ul>')
        out.extend(f'<li>{T("Plantilla {n} «{title}»: {reason}", n=row.index, title=esc(row.title), reason=esc(T(row.reason)))}</li>' for row in rows)
        out.append('</ul>')
    return "".join(out)


def _import_reason(refusal) -> str:
    kind = refusal.kind
    if kind == "invalid_file": return T("No se importó nada. El archivo no tiene el formato esperado.")
    if kind == "capacity": return T("No se importó nada. El archivo trae más plantillas que el cupo libre de la biblioteca.")
    if kind in ("invalid_rows", "duplicate_title"):
        return (T("No se importó nada: fallaron {n} plantillas (se muestran las primeras 20).", n=refusal.total)
                if refusal.total > 20 else T("No se importó nada."))
    if kind == "library_full": return T("No se importó nada. La biblioteca está llena.")
    if kind == "write_failed": return T("No se pudo terminar de importar. No se importó nada.")
    if kind == "rollback_incomplete":
        return T("No se pudo terminar de importar: quedaron {n} entradas de este archivo en la biblioteca; bórralas o vuelve a importar.", n=refusal.remaining)
    if kind in ("lot_refused", "library_in_repo"): return T("No se importó nada. {reason}", reason=T(str(refusal)))  # both carry a fixed literal
    return T("No se pudo leer o guardar la biblioteca. No se importó nada.")


def list_page(ctx: Ctx, workspace: str | None, query: dict[str, list[str]], *, import_error: str = "",
              import_rows=(), import_notices=(), import_open: bool = False, import_status: int = 422) -> Response:
    try: rows, notices = _library.load_library()
    except (OSError, Refusal):
        if not import_error: return fixed(409, ctx)
        base = "/biblioteca" if workspace is None else f"/w/{esc(workspace)}/biblioteca"
        body = (_notices(_closed_notices(import_notices), base) + _import_result(import_error, import_rows)
                + _import_form(ctx, base, full=False, opened=True))
        response = page(ctx, T("Biblioteca de hallazgos"), [("Workspaces", "/"), (T("Biblioteca"), None)],
                        body, workspace=workspace, nav="kb")
        return import_status, response[1], response[2]
    q = query.get("q", [""])[0][:200]
    lines = query.get("para", [])
    para = lines[0] if len(lines) == 1 else ""
    filling = None
    if workspace and para and _core.LINE_RE.fullmatch(para):
        error, _ledger_path, ledger, row = locate_row(ctx, workspace, para)
        if error is None:
            filling = (int(para), row)
    ctx = without_fill_params(ctx, "biblioteca") if filling else without_fill_params(ctx, "biblioteca", "para")
    rows.sort(key=lambda r: text(r.get("title")).casefold())
    filtered = [r for r in rows if q.casefold() in text(r.get("title")).casefold()]
    base = "/biblioteca" if workspace is None else f"/w/{esc(workspace)}/biblioteca"
    shown_notices = notices
    if not filling:
        shown_notices = list(_closed_notices(notices, import_notices,
                                             [note for note in query.get("aviso", []) if note == library_guard.TERMS_OMITTED]))
    body = [f'<p class="kb-lead">{T("Textos reutilizables para redactar hallazgos. No son evidencia: lo que se crea desde aquí nace como hipótesis.")}</p>', _notices(tuple(shown_notices), base)]
    invalid_count = sum(bool(re.fullmatch(r"[0-9a-f]{16}: entrada no válida", note)) for note in notices)
    full = len(rows) + invalid_count >= _library.LIBRARY_MAX or f"la biblioteca supera {_library.LIBRARY_MAX} entradas" in notices
    if full:
        body.append(_full_notice())
    if query.get("borrada") == ["1"]:
        body.append(f'<p role="status">{T("Entrada borrada.")}</p>')
    if filling:
        line, row = filling
        choose = T("Elige una entrada para rellenar los campos vacíos de «{title}».", title=esc(row.get("title")))
        body.append(f'<p role="status">{choose}</p><p><a href="/w/{esc(workspace)}/f/{line}?editar=1">{T("← Volver al hallazgo")}</a></p>')
    body.append(f'<form class="kb-search" method="get" action="{base}"><label class="library-search">{T("Buscar")}<input name="q" type="search" maxlength="200" value="{esc(q)}"></label>{f"<input type=hidden name=para value={esc(para)}>" if filling else ""}<button class="secondary">{T("Filtrar")}</button></form>')
    if not filtered:
        if q:
            body.append(f'<p class="empty-state">{T("Ninguna entrada coincide con tu búsqueda.")} <a href="{base}{"?para=" + str(filling[0]) if filling else ""}">{T("Limpiar filtro")}</a></p>')
        else:
            empty = (T("Todavía no hay hallazgos en tu biblioteca. Puedes guardar uno desde el detalle de cualquier hallazgo.")
                     if filling else T("Todavía no hay hallazgos en tu biblioteca. Puedes guardar uno desde el detalle de cualquier hallazgo o importar un catálogo de SysReptor abajo."))
            body.append(f'<p class="empty-state">{empty}</p>')
    else:
        body.append('<ul class="library-list">')
        for entry in filtered:
            ident = entry["id"]
            title = esc(entry.get("title", ""))
            if filling:
                actions = f'<a href="/w/{esc(workspace)}/f/{filling[0]}?editar=1&amp;biblioteca={ident}">{T("Rellenar")}</a>'
            else:
                actions = f'<a href="{base}/{ident}/editar">{T("Editar")}</a> <a href="{base}/{ident}/borrar">{T("Borrar")}</a>'
                if workspace:
                    actions += f' <a href="/w/{esc(workspace)}/biblioteca/{ident}/hipotesis">{T("Crear hipótesis en {workspace}", workspace=esc(workspace))}</a>'
            body.append(f'<li><strong>{title}</strong> {T(_core.SEV_LABEL.get(entry.get("severity"), ""))} {actions}</li>')
        body.append('</ul>')
    if not filling:
        imported = query.get("importadas", [])
        if len(imported) == 1 and re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", imported[0], re.ASCII):
            count = int(imported[0])
            if count <= _library.LIBRARY_MAX:
                body.append(f'<p class="notice" role="status">{T("Se importaron {n} entradas.", n=count)}</p>')
        body.append(_import_result(import_error, import_rows) if import_error else "")
        body.append(_import_form(ctx, base, full=full, opened=import_open or bool(import_error)))
    crumbs = [("Workspaces", "/")]
    if workspace:
        crumbs.append((workspace, f"/w/{esc(workspace)}/"))
    crumbs.append((T("Biblioteca"), None))
    return page(ctx, T("Biblioteca de hallazgos"), crumbs, "".join(body), workspace=workspace, nav="kb",
                head=(f'<h1>{T("Biblioteca de hallazgos")} <span class="result-count">{len(rows)}</span></h1><p class="top-meta">{T("Plantillas para redactar")}</p>', ""))


def post_import(ctx: Ctx, workspace: str | None, body: bytes, content_type: str) -> Response:
    try:
        form, files = parse_multipart(body, content_type)
    except MultipartError as error:
        return too_big(ctx, LIBRARY_IMPORT_MAX_BODY) if error.status == 413 else fixed(400, ctx)
    if set(form) - {"ficha"} or ("ficha" in form and len(form["ficha"]) != 1):
        return fixed(400, ctx)
    if "ficha" not in form:
        return fixed(403, ctx)
    if not ticket_ok(ctx, form["ficha"][0], "biblioteca-importar", "ninguno"):
        return fixed(403, ctx)
    if len(files) != 1:
        response = list_page(ctx, workspace, {}, import_error=T(IMPORT_ONE_FILE_NOTICE), import_open=True)
        return 422, response[1], response[2]
    if len(files[0]) > _sysreptor.IMPORT_MAX_BYTES:
        return too_big(ctx, LIBRARY_IMPORT_MAX_BODY)
    try:
        report = _library_import.import_sysreptor(ctx.root, files[0], workspace)
    except _sysreptor.ImportRefusal as refusal:
        status = 422 if refusal.kind in _library_import.STATUS_422 else 409
        response = list_page(ctx, workspace, {}, import_error=_import_reason(refusal), import_rows=refusal.rows,
                             import_notices=refusal.notices, import_open=True, import_status=status)
        return status, response[1], response[2]
    base = "/biblioteca" if workspace is None else f"/w/{esc(workspace)}/biblioteca"
    params = [("importadas", str(report.count))]
    if library_guard.TERMS_OMITTED in report.notices:
        params.append(("aviso", library_guard.TERMS_OMITTED))
    location = base + "?" + urlencode(params)
    return 303, response_headers(ctx) + [("Location", location)], b""


def _entry_form(ctx: Ctx, workspace: str | None, entry: dict, message: str = "", *, deleting: bool = False, matches=(), warnings=(), values=None) -> Response:
    ident = entry["id"]
    base = "/biblioteca" if workspace is None else f"/w/{esc(workspace)}/biblioteca"
    title = T("Borrar entrada") if deleting else T("Editar entrada de la biblioteca")
    if deleting:
        going = T("Vas a borrar «{title}».", title=esc(entry.get("title", "")))
        inner = (f'<p>{going}</p><label><input type="checkbox" name="confirmar" value="si">{T("Borrar esta entrada de la biblioteca")}</label>'
                 f'<input type="hidden" name="visto" value="{entry["_expect"]}"><button>{T("Borrar")}</button>')
        action = f"{base}/{ident}/borrar"
    else:
        inner = _fields_html(values if values is not None else entry, matches=matches) + f'<input type="hidden" name="visto" value="{entry["_expect"]}"><label><input type="checkbox" name="confirmar" value="si">{T("Confirmo que no contiene datos de un cliente ni de un objetivo")}</label><button>{T("Guardar cambios")}</button>'
        action = f"{base}/{ident}/editar"
    ticket_kind = "biblioteca-borrar" if deleting else "biblioteca"
    body = f'<h1>{title}</h1>{_notices(tuple(warnings))}{f"<p role=alert>{esc(message)}</p>" if message else ""}<form method="post" action="{action}"><input type="hidden" name="ficha" value="{ticket(ctx, ticket_kind, ident, entry["_expect"])}">{inner}</form>'
    return page(ctx, title, [("Workspaces", "/"), (T("Biblioteca"), base), (title, None)], body, workspace=workspace, nav="kb")


def _save_finding_page(ctx: Ctx, workspace: str, line: str, row: dict, values: dict[str, str] | None = None, message: str = "", matches=(), warnings=(), full=False) -> Response:
    values = values or {k: text(row.get(k, "")) for k in FIELDS}
    fields = _fields_html(values, matches=matches)
    errors = "".join(f'<li>{esc(T(LABELS.get(name, name)))}: {esc(piece)} — {esc(T(kind))}</li>' for name, kind, piece in matches)
    heading = T("Revisar antes de guardar en la biblioteca")
    body = (f'<h1>{heading}</h1><p>{T("La biblioteca se comparte entre todos los workspaces. Quita direcciones, nombres de equipos y de personas, usuarios, credenciales, rutas y el nombre del cliente antes de guardar.")}</p>'
            f'{_notices(tuple(warnings))}{_full_notice() if full else ""}{f"<p role=alert>{esc(message)}</p>" if message else ""}{f"<ul>{errors}</ul>" if errors else ""}'
            f'<form method="post" action="/w/{esc(workspace)}/f/{line}/biblioteca" data-guard>{fields}'
            f'<input type="hidden" name="ficha" value="{ticket(ctx, "guardar-biblioteca", workspace, line, fingerprint(row))}">'
            f'<label><input type="checkbox" name="confirmar" value="si" required>{T("Confirmo que no contiene datos de un cliente ni de un objetivo")}</label><button>{T("Guardar en la biblioteca")}</button></form>')
    return page(ctx, heading, [("Workspaces", "/"), (workspace, f"/w/{esc(workspace)}/"), (T("Hallazgo"), f"/w/{esc(workspace)}/f/{line}"), (T("Biblioteca"), None)], body, workspace=workspace, nav="kb")


def save_finding_page(ctx: Ctx, workspace: str, line: str) -> Response:
    error, _path, ledger, row = locate_row(ctx, workspace, line)
    if error: return error
    warnings = library_guard.load_guard(ctx.root, current_workspace=workspace)._warnings
    return _save_finding_page(ctx, workspace, line, row, warnings=warnings)


def post_save_finding(ctx: Ctx, workspace: str, line: str, body: bytes) -> Response:
    form = _form(body)
    values = _single(form, set(FIELDS) | {"ficha", "confirmar"}) if form is not None else None
    if values is None: return fixed(400, ctx)
    error, ledger_path, ledger, row = locate_row(ctx, workspace, line)
    if error: return error
    if not ticket_ok(ctx, values.get("ficha", ""), "guardar-biblioteca", workspace, line, fingerprint(row)): return fixed(403, ctx)
    if _core.editable_reason(ledger_path, row, ledger.bad): return fixed(409, ctx)
    if values.get("confirmar") != "si":
        _, headers, answer = _save_finding_page(ctx, workspace, line, row, values, T("Marca la casilla «Confirmo que no contiene datos de un cliente ni de un objetivo». No se guardó nada."))
        return 422, headers, answer
    entry = {k: values[k] for k in FIELDS if k in values and (k == "title" or values[k] != "")}
    targets = [text(r.get("target")) for _, r in ledger.rows if present(r.get("target"))]
    matches, warnings = _guard(ctx, workspace, entry, targets)
    if matches:
        _, headers, answer = _save_finding_page(ctx, workspace, line, row, values,
            T("No se guardó nada: el texto tiene datos que parecen de un cliente o de un objetivo. Cámbialos por un marcador, como <IP> o <host>, y vuelve a guardar."), matches, warnings)
        return 422, headers, answer
    try:
        entry = _references(entry)
        values = _library.validate_entry(entry)
        fid = text(row.get("id"))
        ident = _library.save_library_many([values], before_first_write=lambda entry_id: _library.append_retention(
            ctx.root, workspace, {"entry_id": entry_id, "line": int(line), "finding_id": fid, "date": utc_now()}))[0]
    except Refusal as refusal:
        if refusal.kind == "retention_orphan": return 409, response_headers(ctx), T(_library.RETENTION_ORPHAN).encode()
        if refusal.kind in ("retention_unwritable", "invalid_retention"): return 409, response_headers(ctx), T(_library.RETENTION_REFUSED).encode()
        if refusal.kind == "library_full":
            _, headers, answer = _save_finding_page(ctx, workspace, line, row, values,
                T("No se guardó nada: la biblioteca está llena."), full=True)
            return 422, headers, answer
        _, headers, answer = _save_finding_page(ctx, workspace, line, row, values, T("No se guardó nada: revisa los campos."))
        return 422, headers, answer
    return 303, response_headers(ctx) + [("Location", f"/w/{esc(workspace)}/biblioteca/{ident}?guardado=1")], b""


def _hypothesis_guard(ctx: Ctx, workspace: str, entry: dict):
    ident = entry["id"]
    matches, warnings = _guard(ctx, workspace, {k: text(v) for k, v in entry.items() if k in FIELDS})
    if matches:
        body = (f'<h1>{T("No se puede crear la hipótesis")}</h1><p role="alert">{T("Esta entrada tiene datos que parecen de un cliente o de un objetivo. Edítala en la biblioteca antes de usarla.")}</p>'
                f'{_notices(warnings)}<p><a href="/w/{esc(workspace)}/biblioteca/{ident}/editar">{T("Editar esta entrada")}</a></p>')
        refusal = 409, *page(ctx, T("Biblioteca"), [("Workspaces", "/"), (workspace, f"/w/{esc(workspace)}/"), (T("Biblioteca"), None)], body,
                          workspace=workspace, nav="kb")[1:]
        return refusal, warnings
    return None, warnings


def post_hypothesis(ctx: Ctx, workspace: str, ident: str, body: bytes) -> Response:
    form = _form(body)
    allowed = {"title", "target", "severity", "artifact", "quote", "summary", "impact", "remediation", "cwe", "cvss_vector", "cvss_justification", "references", "remediation_term", "ficha", "solicitud"}
    values = _single(form, allowed) if form is not None else None
    if values is None: return fixed(400, ctx)
    try: entries, _ = _library.load_library()
    except (OSError, Refusal): return fixed(409, ctx)
    entry = next((e for e in entries if e["id"] == ident), None)
    if entry is None: return fixed(404, ctx)
    if not ticket_ok(ctx, values.get("ficha", ""), "hipotesis-biblioteca", workspace, ident): return fixed(403, ctx)
    refusal, warnings = _hypothesis_guard(ctx, workspace, entry)
    if refusal is not None:
        return refusal
    row = _references({k: values[k] for k in allowed - {"ficha", "solicitud"} if k in values and values[k] != ""})
    try:
        _validate_hypothesis_fields(row)
        with _ledger.web_intention(values.get("solicitud"), {"operation": "library", "entry": ident, "fields": row}):
            fid = _ledger.add_row(ctx.root / "engagements" / workspace / "findings.jsonl", row, web=True)
    except Refusal as refusal:
        status = 409 if refusal.kind in ("missing", "corrupt", "too_large", "not_regular", "ledger_io", "request_key_conflict",
                                         "request_key_required", "request_already_committed") else 422
        field = {"artifact_unreadable": "artifact", "artifact_control": "artifact", "quote_not_found": "quote",
                 "needs_justification": "cvss_justification"}.get(refusal.kind)
        if refusal.kind == "invalid" and str(refusal) in values:
            field = str(refusal)
        invalid_field = [(field, "Revisa este campo", T("El valor no cumple los requisitos."))] if field else []
        return status, *(_hypothesis_page(ctx, workspace, entry, values, T(REFUSAL_TEXT.get(refusal.kind, REFUSAL_TEXT["invalid"])), invalid_field, warnings)[1:])
    line = saved_line_of(ctx, workspace, {"id": fid})
    if line is None:
        # add_row returns the ID; the line lookup must use that exact ID under concurrent writes.
        return fixed(409, ctx)
    return 303, response_headers(ctx) + [("Location", f"/w/{workspace}/f/{line}")], b""


def _hypothesis_page(ctx: Ctx, workspace: str, entry: dict, values: dict[str, str] | None = None, message="", matches=(), warnings=()) -> Response:
    values = values or {k: text(entry.get(k, "")) for k in FIELDS}
    request_key = values.get("solicitud", "")
    if not re.fullmatch(r"[a-f0-9]{32}", request_key):
        request_key = secrets.token_hex(16)
    values.setdefault("artifact", ""); values.setdefault("quote", ""); values.setdefault("target", "")
    heading = T("Nueva hipótesis en «{workspace}»", workspace=esc(workspace))
    body = (f'<h1>{heading}</h1><p>{T("Nace como hipótesis. Para confirmarla hace falta la corroboración de siempre.")}</p>{_notices(tuple(warnings))}'
            f'{f"<p role=alert>{esc(message)}</p>" if message else ""}'
            f'<ul>{"".join(f"<li>{esc(name)}: {esc(piece)} — {esc(T(kind))}</li>" for name, kind, piece in matches)}</ul>'
            f'<form method="post" action="/w/{esc(workspace)}/biblioteca/{entry["id"]}/hipotesis" data-guard{" data-sin-guardar" if any(values.get(k) for k in FIELDS) else ""}>{_fields_html(values, creating=True, matches=matches)}'
            f'<input type="hidden" name="solicitud" value="{request_key}">'
            f'<input type="hidden" name="ficha" value="{ticket(ctx, "hipotesis-biblioteca", workspace, entry["id"])}"><button>{T("Crear hipótesis")}</button></form>')
    return page(ctx, T("Nueva hipótesis en {workspace}", workspace=workspace), [("Workspaces", "/"), (workspace, f"/w/{esc(workspace)}/"), (T("Biblioteca"), f"/w/{esc(workspace)}/biblioteca"), (T("Nueva hipótesis"), None)], body, workspace=workspace, nav="kb")


def hypothesis_page(ctx: Ctx, workspace: str, ident: str) -> Response:
    try: entries, _ = _library.load_library()
    except (OSError, Refusal): return fixed(409, ctx)
    entry = next((e for e in entries if e["id"] == ident), None)
    if entry is None: return fixed(404, ctx)
    refusal, warnings = _hypothesis_guard(ctx, workspace, entry)
    if refusal is not None:
        return refusal
    return _hypothesis_page(ctx, workspace, entry, warnings=warnings)


def fill_values(ctx: Ctx, workspace: str, line: str, row: dict, ident: str):
    """Merge only blank Edit fields; GET never persists library text."""
    if not ID_RE.fullmatch(ident):
        return without_fill_params(ctx, "biblioteca")
    try: entries, _ = _library.load_library()
    except (OSError, Refusal): return fixed(409, ctx)
    entry = next((e for e in entries if e["id"] == ident), None)
    if entry is None:
        return without_fill_params(ctx, "biblioteca")
    matches, warnings = _guard(ctx, workspace, {k: text(v) for k, v in entry.items() if k in FIELDS})
    if matches:
        return (409, *page(ctx, T("Biblioteca"), [("Workspaces", "/"), (workspace, f"/w/{esc(workspace)}/"), (T("Biblioteca"), None)],
            f'<h1>{T("No se puede rellenar este hallazgo")}</h1><p role="alert">{T("Esta entrada tiene datos que parecen de un cliente o de un objetivo. Edítala en la biblioteca antes de usarla.")}</p><p><a href="/w/{esc(workspace)}/biblioteca/{ident}/editar">{T("Editar esta entrada")}</a></p>{_notices(warnings)}', workspace=workspace, nav="kb")[1:])
    mapping = {"summary": "resumen", "impact": "impacto", "remediation": "remediacion", "cwe": "cwe",
               "references": "referencias", "remediation_term": "plazo", "cvss_vector": "vector"}
    values, unchanged = {}, []
    from findings_web_pkg.findings_views import REMEDIATION_TERM_LABELS, vector_form
    for source, target in mapping.items():
        value = entry.get(source)
        if value is None or not present(value):
            continue
        current_key = {"summary": "summary", "impact": "impact", "remediation": "remediation", "references": "references",
                       "remediation_term": "remediation_term", "cvss_vector": "cvss_vector"}.get(source, source)
        if present(row.get(current_key)):
            unchanged.append(T(LABELS.get(source, source)))
            continue
        if source == "references":
            value = "\n".join(value) if isinstance(value, list) else text(value)
        if source == "remediation_term" and value not in REMEDIATION_TERM_LABELS:
            continue
        values[target] = text(value)
    if values:
        vector = values.get("vector") or text(row.get("cvss_vector"))
        if vector:
            values["vector_mostrado"] = vector
            values.update(vector_form(vector))
        notice = T("Se rellenaron los campos vacíos con «{title}». Todavía no se guardó nada: revisa y guarda.", title=text(entry.get("title", "")))
        if unchanged:
            notice += " " + T("Quedaron como estaban: {fields}.", fields=", ".join(unchanged))
    else:
        notice = T("No se rellenó ningún campo porque todos los de esta entrada ya tenían texto.")
    if warnings:
        notice += " " + " ".join(T(warning) for warning in warnings)
    return dataclasses.replace(ctx, edit_open=True, edit_values=values, edit_message=notice)


def entry_page(ctx: Ctx, ident: str, query: dict[str, list[str]], workspace: str | None = None) -> Response:
    try: entries, _ = _library.load_library()
    except (OSError, Refusal): return fixed(409, ctx)
    entry = next((e for e in entries if e["id"] == ident), None)
    if entry is None: return fixed(404, ctx)
    message = T("Guardado en la biblioteca.") if query.get("guardado") == ["1"] else ""
    base = "/biblioteca" if workspace is None else f"/w/{esc(workspace)}/biblioteca"
    body = f'<h1>{esc(entry.get("title", ""))}</h1>{f"<p role=status>{message}</p>" if message else ""}{_fields_html(entry)}<p><a href="{base}/{ident}/editar">{T("Editar")}</a> <a href="{base}">{T("Volver a la biblioteca")}</a></p>'
    crumbs = [("Workspaces", "/")]
    if workspace: crumbs.append((workspace, f"/w/{esc(workspace)}/"))
    crumbs.extend(((T("Biblioteca"), base), (entry.get("title", T("Entrada")), None)))
    return page(ctx, entry.get("title", T("Biblioteca")), crumbs, body, workspace=workspace, nav="kb")


def edit_page(ctx: Ctx, ident: str, workspace: str | None, message="") -> Response:
    try: entries, _ = _library.load_library()
    except (OSError, Refusal): return fixed(409, ctx)
    entry = next((e for e in entries if e["id"] == ident), None)
    return fixed(404, ctx) if entry is None else _entry_form(ctx, workspace, entry, message)


def delete_page(ctx: Ctx, ident: str, workspace: str | None) -> Response:
    if not ID_RE.fullmatch(ident): return fixed(404, ctx)
    try:
        entry = _delete_entry(ident)
    except FileNotFoundError:
        return fixed(404, ctx)
    except (OSError, Refusal):
        return fixed(409, ctx)
    return _entry_form(ctx, workspace, entry, deleting=True)


def _delete_entry(ident: str) -> dict:
    root = _library._root(None)
    name = ident + ".json"
    try:
        raw, _ = _library._read_entry(root, name)
    except Refusal as refusal:
        if refusal.kind != "not_regular": raise
        fd = _library._directory(root)
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not (stat.S_ISLNK(info.st_mode) or stat.S_ISFIFO(info.st_mode)): raise
            token = f"special:{info.st_dev}:{info.st_ino}:{info.st_mode}"
            return {"id": ident, "_expect": token, "title": T("Entrada no válida")}
        finally:
            os.close(fd)
    try:
        title = _library._entry_from_bytes(raw).get("title", T("Entrada no válida"))
    except Refusal:
        title = T("Entrada no válida")
    return {"id": ident, "_expect": hashlib.sha256(raw).hexdigest(), "title": title}


def _delete_saved(ident: str, expected: str) -> None:
    root = _library._root(None)
    fd = _library._directory(root)
    try:
        if expected.startswith("special:"):
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
            info = os.stat(ident + ".json", dir_fd=fd, follow_symlinks=False)
            if f"special:{info.st_dev}:{info.st_ino}:{info.st_mode}" != expected or not (stat.S_ISLNK(info.st_mode) or stat.S_ISFIFO(info.st_mode)):
                raise Refusal("stale", "la entrada cambió")
            os.unlink(ident + ".json", dir_fd=fd)
            return
        _library.replace_file(fd, ident + ".json", None, expected, _library.LIBRARY_ENTRY_MAX,
                              what="la entrada de biblioteca")
    finally:
        os.close(fd)


def post_entry(ctx: Ctx, ident: str, workspace: str | None, body: bytes, *, deleting=False) -> Response:
    form = _form(body)
    allowed = {"confirmar", "ficha", "visto"} if deleting else set(FIELDS) | {"confirmar", "ficha", "visto"}
    values = _single(form, allowed) if form is not None else None
    if values is None or values.get("confirmar") != "si": return fixed(400, ctx)
    ticket_kind = "biblioteca-borrar" if deleting else "biblioteca"
    if "ficha" not in values or "visto" not in values or not ticket_ok(ctx, values["ficha"], ticket_kind, ident, values["visto"]): return fixed(403, ctx)
    if deleting:
        try:
            current = _delete_entry(ident)
            if current["_expect"] != values["visto"]: return fixed(409, ctx)
            _delete_saved(ident, values["visto"])
        except (OSError, Refusal): return fixed(409, ctx)
        base = "/biblioteca" if workspace is None else f"/w/{workspace}/biblioteca"
        return 303, response_headers(ctx) + [("Location", base + "?borrada=1")], b""
    try: entries, _ = _library.load_library()
    except (OSError, Refusal): return fixed(409, ctx)
    old = next((e for e in entries if e["id"] == ident), None)
    if old is None: return fixed(404, ctx)
    if "ficha" not in values or "visto" not in values: return fixed(400, ctx)
    if old["_expect"] != values.get("visto"):
        _, headers, answer = _entry_form(ctx, workspace, old, T("Otra pestaña cambió esta entrada. No se guardó nada."), values=values)
        return 409, headers, answer
    entry = {k: values[k] for k in FIELDS if k in values and values[k] != ""}
    targets = _targets(ctx, workspace) if workspace else ()
    matches, warnings = _guard(ctx, workspace, entry, targets)
    if matches:
        _, headers, answer = _entry_form(ctx, workspace, old, T("No se guardó nada: el texto tiene datos que parecen de un cliente o de un objetivo."), matches=matches, warnings=warnings, values=values)
        return 422, headers, answer
    entry = _references(entry)
    try: _library.save_library_entry(entry, ident, values["visto"])
    except Refusal as refusal:
        if refusal.kind in ("invalid_library", "duplicate_title", "library_full"): return 422, *(_entry_form(ctx, workspace, old, T("No se guardó nada: revisa los campos."), values=values)[1:])
        return fixed(409, ctx)
    base = "/biblioteca" if workspace is None else f"/w/{workspace}/biblioteca"
    return 303, response_headers(ctx) + [("Location", base)], b""
