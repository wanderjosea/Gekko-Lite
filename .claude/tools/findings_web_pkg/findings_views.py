"""Finding list/detail views, state/edit/comment/chat POST handlers and evidence viewers."""
from __future__ import annotations
import codecs, dataclasses, hashlib, hmac, os, re, secrets
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from findings_pkg import cvss4, io_safe
from findings_pkg import ledger as _local_ledger
from findings_pkg.ledger import FORMAT_FIELDS, cvss_base, cvss_rating
from findings_pkg.io_safe import COMMENTS_PARTS, IMAGE_EXT, Refusal, SHA_RE, _blank, _control_files, _control_identity, refuse_control_artifact
from findings_pkg.ledger import CVSS_METRICS, EDIT_FIELDS, REMEDIATION_TERMS, SEVERITIES, STATUSES, TECHNIQUE_MAX, TECHNIQUE_RE, fingerprint, set_fields, set_row
from findings_pkg.media import COMMENT_MAX_BYTES, PIE_MAX, comment_add, comment_delete, comment_edit, read_comments_state, read_gallery, read_image, row_shots, set_evidence, shot_pie
from findings_pkg.images import prepare_images
from findings_web_pkg import core as _core
from findings_web_pkg.core import (
    Ctx, FILE_LIMITS, Ledger, MAX_BODY, MultipartError, Response, SEVERITY_TOKENS, SEV_LABEL, STATUS_LABEL, _CONTROL, clip, dash, editable_reason, esc, evidence_parts, field_text, ico, items, parse_multipart, present, sev_pill, short_date, short_stamp, status_pill, text, ticket, ticket_ok, too_large, unsupported_confirmed,
)
from findings_web_pkg.i18n import T
from findings_web_pkg.chrome import (
    STATUS_TOKENS, bad_line_notice, derived_cell, filter_rows, fixed, locate_row, page, response_headers, safe_list_row, shot_img, sort_rows, too_big,
)
from findings_web_pkg.chat import (
    apply_proposal, ask_question, chat_section, chat_ticket, clear_history, read_history, refusal_outcome, saved_line_of, undo_proposal,
)
from findings_web_pkg.analysis_data import (
    MARK_ABSENT, chains,
)

CONTRAST_PAIRS = (
    [("text", bg) for bg in ("bg", "surface", "sunken", "notice-bg", "soft", "accent-soft")]
    + [(tone, bg) for tone in ("muted", "faint") for bg in ("bg", "surface", "sunken", "soft")]
    + [("link", "bg"), ("link", "surface"), ("warn-text", "surface"), ("btn-fg", "btn-bg"), ("btn2-fg", "btn2-bg")]
    + [(f"sev-{s}", bg) for s in SEVERITY_TOKENS for bg in ("bg", "surface", "soft", "accent-soft")]
    + [(t, bg) for t in STATUS_TOKENS for bg in ("bg", "surface")]
    + [("focus", bg) for bg in ("bg", "surface", "soft", "accent-soft", "notice-bg")]
    + [(t, "sidebar") for t in ("text", "muted", "faint")] + [("warn-text", "notice-bg")]
    + [(t, bg) for t in ("text", "muted", "faint") for bg in ("field", "canvas")] + [("accent", bg) for bg in ("bg", "surface", "accent-soft")]
)


def list_page(ctx: Ctx, name: str, query: dict[str, list[str]]) -> Response:
    led = _core.read_ledger(ctx.root, name)
    q = query.get("q", [""])[0][:200]
    sev = query.get("sev", [""])[0]
    sev = sev if sev in SEVERITIES else ""
    status = query.get("status", [""])[0]
    status = status if status in STATUSES else ""
    labels = {"hypothesis": "Hipótesis", "triaged": "Triado", "needs_validation": "Por validar",
              "confirmed": "Confirmado", "refuted": "Refutado", "remediated": "Remediado"}
    status_options = "".join('<option value="' + esc(s) + '"' + (" selected" if s == status else "") + ">"
                              + T(labels[s]) + "</option>" for s in STATUSES)
    severity_options = f'<option value="">{T("Severidad: todas")}</option>' + "".join(
        f'<option value="{s}"{" selected" if s == sev else ""}>{T(SEV_LABEL[s])} ({led.count_severity(s)})</option>'
        for s in reversed(SEVERITIES))
    notices = "".join(bad_line_notice(n, t) for n, t in led.bad)
    shown = sort_rows(filter_rows(led.rows, q, sev, status))
    form = (f'<form class="filters" method="get" action="/w/{esc(name)}/"><div class="search-field">'
            f'<label class="sr" for="q">{T("Buscar hallazgos")}</label><div class="searchbox">{ico("search")}'
            f'<input id="q" name="q" type="search" maxlength="200" placeholder="{T("Título, objetivo, CWE o CVE")}" value="{esc(q)}"></div></div>'
            f'<div><label class="sr" for="status">{T("Estado")}</label><select id="status" name="status">'
            f'<option value="">{T("Estado: todos")}</option>{status_options}'
            f'</select></div><div><label class="sr" for="sev">{T("Severidad")}</label><select id="sev" name="sev">'
            f'{severity_options}</select></div><button class="secondary" type="submit">{T("Filtrar")}</button>'
            f'{f"<a class=\"filter-clear\" href=\"/w/{esc(name)}/\">{T('Limpiar filtros')}</a>" if q or sev or status else ""}'
            f'<span class="chip">{T("{n} resultado", n=1) if len(shown) == 1 else T("{n} resultados", n=len(shown))}</span></form>')
    if led.error:
        table = f'<p class="notice" role="alert">{led.error}.</p>'
    elif not led.rows and not led.bad:
        table = f'<p class="empty-state">{T("Sin hallazgos.")}</p>'
    elif not led.rows:
        table = f'<p class="empty-state">{T("No hay hallazgos válidos en el ledger.")}</p>'
    elif not shown:
        table = f'<p class="empty-state">{T("Sin coincidencias para ese filtro.")}</p>'
    else:
        table = (f'<table class="finding-table"><caption class="sr">{T("Hallazgos de {name}", name=esc(name))}</caption>'
                 f'<thead><tr><th scope="col">{T("Hallazgo")}</th><th scope="col">{T("Severidad")}</th><th scope="col">{T("Estado")}</th>'
                 f'<th scope="col">{T("Objetivo")}</th><th scope="col">{T("Cambio")}</th><th scope="col"><span class="sr">{T("Abrir")}</span></th></tr></thead><tbody>'
                 + "".join(safe_list_row(name, n, r) for n, r in shown) + '</tbody></table>')
    active = bool(q or sev or status)
    actions = list_actions(ctx, name)
    head_left = (f'<h1>{T("Hallazgos")} <span class="result-count">{led.total}</span></h1>'
                 f'<p class="top-meta">Workspace · {esc(name)}</p>')
    body = (f'{list_metrics(led, name)}{notices}<section class="panel" aria-label="{T("Inventario de hallazgos")}">'
            f'{form}{f"<p class=\"active-filters\">{T('Filtros activos')}</p>" if active else ""}{table}</section>')
    return page(ctx, name, [("Workspaces", "/"), (name, None)], body, workspace=name, script=True, head=(head_left, actions))


def list_actions(ctx: Ctx, name: str) -> str:
    """Workspace-level buttons shown at the right of the list heading."""
    return f'<a class="button" href="/w/{esc(name)}/reporte">{ico("download")}{T("Crear reporte")}</a>'


def list_metrics(led: Ledger, name: str = "") -> str:
    pending = sum(1 for _, r in led.rows if r.get("status") == "needs_validation")
    high = led.count_severity("critical") + led.count_severity("high")
    pct = round(100 * led.confirmed / led.total) if led.total else 0
    pending_link = (f' <a class="kpi-link" href="/w/{esc(name)}/?status=needs_validation">{T("Ver →")}</a>' if pending and name else "")
    sevs = "".join(f'<span>{T(SEV_LABEL[s])} <b>{led.count_severity(s)}</b></span>' for s in reversed(SEVERITIES))
    return (f'<div class="kpi-strip" aria-label="{T("Resumen del ledger")}">'
            f'<div class="kpi-item">{ico("shield")}<span class="kpi-label">{T("Totales")}</span><div class="metric-value">{led.total}</div></div>'
            f'<div class="kpi-item">{ico("circle-check")}<span class="kpi-label">{T("Confirmados")}</span>'
            f'<div class="metric-value st-confirmed">{led.confirmed}</div>'
            f'<span class="kpi-prog"><progress max="{max(led.total, 1)}" value="{led.confirmed}">{pct}%</progress>{pct}%</span></div>'
            f'<div class="kpi-item">{ico("clock")}<span class="kpi-label">{T("Por validar")}</span>'
            f'<div class="metric-value st-needs-validation">{pending}</div>{pending_link}</div>'
            f'<div class="kpi-item">{ico("alert")}<span class="kpi-label">{T("Altos y críticos")}</span>'
            f'<div class="metric-value sev-high">{high}</div></div>'
            f'<div class="kpi-sevs" aria-label="{T("Por severidad")}">{sevs}</div></div>')


def card(heading: str, inner: str) -> str:
    return f'<section class="card"><h2 class="label">{heading}</h2>{inner}</section>'


def state_ticket(ctx: Ctx, name: str, line: int, seen: str) -> str:
    message = f"estado\n{name}\n{line}\n{seen}".encode("utf-8")
    return hmac.new(ctx.secret, message, hashlib.sha256).hexdigest()


def state_current(current) -> str:
    return f'<span class="current">{T("Actual: {value}", value=esc(current))}</span>' if present(current) else ""


def shot_records(row: dict) -> tuple[list[dict], bool]:
    """(the capture records of a row, whether `evidence` or its `screenshots` has a shape the form cannot extend)."""
    shots = row_shots(row)
    return ([], True) if shots is None else (shots, False)


def adjuntar_block(name: str, gallery, chosen: set, opened: bool, have: set, none_left: str) -> str:
    """«Adjuntar imagen»: a box per live image of Adjuntos (but `have`) and a file input; shared by the state form and the comment form."""
    if gallery.error or gallery.bad:
        return f'<p class="notice" role="note">{T("Adjuntos no está disponible (índice roto o lleno): no se puede adjuntar.")}</p>'
    options = "".join(f'<label class="adj-op"><input type="checkbox" name="elegir" value="{e.sha256}"{" checked" if e.sha256 in chosen else ""}>{shot_img(name, n, e)}'
                      f'<span>{e.sha256[:12]} · {esc(e.added)}</span></label>' for n, e in enumerate([e for e in gallery.live.values() if e.sha256 not in have], 1))
    none = T("Adjuntos está vacío.") if not gallery.live else none_left
    return (f'<details class="adjuntar"{" open" if opened else ""}><summary>{T("Adjuntar imagen")}</summary><p>{T("Usar una imagen de Adjuntos")}</p>{options or f"<p>{none}</p>"}'
            f'<p>{T("Subir desde el equipo")}</p><input type="file" name="archivo" accept="image/png,image/jpeg" multiple {FILE_LIMITS}></details>')


def presentation_fieldset(values: dict, record: dict) -> str:
    """The caption of one attachment: the record's, or the one just sent."""
    sha = record["sha256"]
    return (f'<fieldset class="evi-p"><legend>{T("Captura {n}", n=sha[:12])}</legend>'
            f'<label>{T("Pie")} <input type="text" name="pie-{sha}" maxlength="{PIE_MAX}" value="{esc(values.get(f"pie-{sha}", shot_pie(record)))}"></label></fieldset>')


def evidence_block(ctx: Ctx, name: str, row: dict, gallery) -> str:
    """The «Evidencia» fieldset of the state form: remove attached captures, choose from Adjuntos or upload. No script, no style."""
    records, problem = shot_records(row)
    if problem:
        return (f'<fieldset class="evi"><legend>{T("Evidencia")}</legend><p class="notice" role="note">'
                f'{T("La evidencia de esta fila no tiene la forma esperada: no se puede adjuntar imágenes desde aquí.")}</p></fieldset>')
    removing, chosen = set(ctx.state_values.get("quitar", "").split()), set(ctx.state_values.get("elegir", "").split())
    attached = ""
    for record in records:
        sha = record["sha256"]
        label = f'{esc(sha[:12])} · {esc(record.get("estado"))} · {esc(record.get("added"))}'
        attached += (f'<label class="evi-q"><input type="checkbox" name="quitar-{sha}" value="1"{" checked" if sha in removing else ""}> {T("Quitar de este hallazgo")} <span>{label}</span></label>'
                     f'{presentation_fieldset(ctx.state_values, record)}' if SHA_RE.fullmatch(sha) else f'<p>{label}</p>')
    attach = adjuntar_block(name, gallery, chosen, bool(ctx.state_message), {record["sha256"] for record in records},
                            T("No quedan imágenes de Adjuntos sin adjuntar a este hallazgo."))
    return f'<fieldset class="evi"><legend>{T("Evidencia")}</legend>{attached}{attach}</fieldset>'


def capture_item(name: str, number: int, sha: str, gallery, workspace: Path) -> str:
    """One re-hashed capture: the fixed <img> inside the enlarge details, or the notice with the registered sha256."""
    entry = gallery.live.get(sha)
    try:
        if entry is None:
            raise Refusal("gallery_state", "")
        read_image(workspace, entry)
        return (f'<details class="ampliar"><summary>{shot_img(name, number, entry)}</summary>'
                f'<a href="/w/{esc(name)}/galeria/{sha}.{IMAGE_EXT[entry.mime]}">{T("Abrir original")}</a></details>')
    except Refusal:
        return f'<p class="notice" role="note">{T("imagen ausente o alterada · sha256 registrado")} <code>{esc(sha)}</code></p>'


def captures_section(name: str, row: dict, gallery, workspace: Path) -> str:
    """«Capturas» of the detail: only when the row has records (or a broken `screenshots`); each one re-hashed, escaped, enlarged by <details>."""
    records, problem = shot_records(row)
    if not records and not (problem and isinstance(row.get("evidence"), dict)):
        return ""
    if problem:
        return f'<h2>{T("Capturas")}</h2><p class="notice" role="note">{T("evidence.screenshots no tiene la forma esperada.")}</p>'
    out = []
    for number, record in enumerate(records, 1):
        sha = record["sha256"]
        pie = shot_pie(record)
        attached = T("estado al adjuntar {state}", state=esc(record.get("estado")))
        caption = " · " + T("pie: {text}", text=esc(pie)) if pie else ""
        meta = f'<p>sha256 <code>{esc(sha)}</code> · {attached} · {esc(record.get("added"))}{caption}</p>'
        out.append(f'<div class="captura">{capture_item(name, number, sha, gallery, workspace)}{meta}</div>')
    return f'<h2>{T("Capturas")}</h2><div class="caps-grid">' + "".join(out) + "</div>"


def state_form(ctx: Ctx, name: str, line: int, row: dict, ledger: Path,
               bad_lines: list[tuple[int, str]], opened: bool = False, gallery=None) -> str:
    reason = editable_reason(ledger, row, bad_lines)
    if reason:
        return f'<p class="notice" role="note">{esc(reason)}</p>'
    seen = fingerprint(row)
    values = ctx.state_values
    status = values.get("estado", row.get("status", ""))
    fields = "".join(f'<label><input type="radio" name="estado" value="{s}"{" checked" if status == s else ""}> {T(STATUS_LABEL[s])}</label>'
                     for s in STATUSES)
    corroboration = values.get("corroboracion", "")
    blocker = values.get("bloqueo", "")
    message = f'<p class="notice" role="alert">{esc(ctx.state_message)}</p>' if ctx.state_message else ""
    return (f'<details id="estado"{" open" if opened else ""}><summary>{T("Cambiar estado")}</summary>{message}'
            f'<form method="post" action="/w/{esc(name)}/f/{line}/estado" enctype="multipart/form-data" data-guard{" data-sin-guardar" if values else ""}>'
            f'<fieldset><legend>{T("Estado")}</legend>{fields}</fieldset>'
            f'<p>{T("Vacío conserva el valor actual.")}</p>'
            f'<label class="need-confirmed">{T("¿Qué lo confirma?")}<small>{T("Segunda señal independiente (otra herramienta, prueba manual, respuesta capturada). Obligatoria para Confirmado.")}</small>{state_current(row.get("corroboration"))}'
            f'<textarea name="corroboracion" rows="3"{" data-requerido" if _blank(row.get("corroboration")) else ""} placeholder="{T("Ej.: la misma respuesta capturada con curl")}">{esc(corroboration)}</textarea></label>'
            f'<label class="need-blocked">{T("¿Qué falta para validarlo?")}<small>{T("Obligatorio para Por validar.")}</small>{state_current(row.get("blocker"))}'
            f'<textarea name="bloqueo" rows="3"{" data-requerido" if _blank(row.get("blocker")) else ""} placeholder="{T("Ej.: falta una cuenta para reproducirlo")}">{esc(blocker)}</textarea></label>'
            f'<label class="need-retest">{T("¿Qué se volvió a probar y con qué resultado?")}<small>{T("Obligatorio para Remediado.")}</small>{state_current(row.get("retest"))}'
            f'<textarea name="retest" rows="3"{" data-requerido" if row.get("status") != "remediated" else ""} placeholder="{T("Ej.: se repitió el payload tras el parche y devuelve 403")}">{esc(values.get("retest", ""))}</textarea></label>'
            f'<label class="need-refuted">{T("¿Qué se probó y qué salió?")}<small>{T("Obligatorio para Refutado.")}</small>{state_current(row.get("refutation"))}'
            f'<textarea name="refutacion" rows="3" placeholder="{T("Ej.: se repitió la petición con otra cuenta y devuelve 403")}">{esc(values.get("refutacion", ""))}</textarea></label>'
            f'{evidence_block(ctx, name, row, gallery or read_gallery(ledger.parent))}'
            f'<input type="hidden" name="visto" value="{seen}">'
            f'{request_key_field(values, row)}'
            f'<input type="hidden" name="ficha" value="{state_ticket(ctx, name, line, seen)}">'
            f'<div class="state-actions"><button type="submit">{T("Guardar estado")}</button><a class="button button-secondary" href="/w/{esc(name)}/f/{line}">{T("Cancelar")}</a></div></form></details>')


def saved_notice(ctx: Ctx, row: dict) -> str:
    query = ctx.back.partition("?")[2]
    value = parse_qs(query).get("guardado", [""])[0]
    previous, _, seen = value.partition(".")
    if previous not in STATUSES or seen != fingerprint(row):
        return ""
    now = row.get("status")
    after = T(STATUS_LABEL[now]) if isinstance(now, str) and now in STATUS_LABEL else esc(now)
    saved = T("Estado guardado: {before} → {after}", before=T(STATUS_LABEL[previous]), after=after)
    return f'<p class="notice" role="status">{saved} · {esc(row.get("updated"))}</p>'


PRESENT_FIELD = re.compile(r"(pie)-([0-9a-f]{64})")


def request_key_field(values: dict[str, str], row: dict) -> str:
    if getattr(row, "revision", None) is None:
        return ""
    key = values.get("solicitud", "")
    if not re.fullmatch(r"[0-9a-f]{32}", key):
        key = secrets.token_hex(16)
    return f'<input type="hidden" name="solicitud" value="{key}">'


def _saved_redirect(ctx: Ctx, name: str, line: int, row: dict) -> Response:
    saved = saved_line_of(ctx, name, row) or line
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/f/{saved}")], b""


CHOSEN_HASH = re.compile(r"quitar-([0-9a-f]{64})")


def post_state(ctx: Ctx, name: str, line: str, body: bytes, content_type: str = "") -> Response:
    files: list[bytes] = []
    try:
        if content_type.lower().startswith("multipart/form-data"):
            form, files = parse_multipart(body, content_type)
        else:
            form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except MultipartError as error:
        return too_big(ctx, MAX_BODY) if error.status == 413 else fixed(400, ctx)
    except UnicodeDecodeError:
        return fixed(400, ctx)
    required = ("estado", "corroboracion", "bloqueo", "visto")
    if any(key not in form for key in required) or any(len(form.get(key, ())) > 1 for key in (*required, "ficha", "retest", "refutacion", "solicitud")):
        return fixed(400, ctx)
    values = {key: form[key][0].replace("\r\n", "\n") for key in required}
    values["retest"] = form.get("retest", [""])[0].replace("\r\n", "\n")
    values["refutacion"] = form.get("refutacion", [""])[0].replace("\r\n", "\n")
    values["ficha"] = form.get("ficha", [""])[0]
    request_id = form.get("solicitud", [None])[0]
    if request_id:
        values["solicitud"] = request_id
    if values["estado"] not in STATUSES:
        return fixed(400, ctx)
    choose = form.get("elegir", [])
    remove = [k for k in form if k.startswith("quitar-")]
    values["elegir"], values["quitar"] = " ".join(choose), " ".join(k[7:] for k in remove)
    named = [k for k in form if k.startswith(("ancho-", "alinear-", "pie-"))]
    bad_present = any(not PRESENT_FIELD.fullmatch(k) or len(form[k]) > 1 for k in named)
    present: dict[str, dict[str, str]] = {}
    for k in named:
        match = PRESENT_FIELD.fullmatch(k)
        if match and len(form[k]) == 1:
            values[k] = form[k][0].replace("\r\n", "\n")  # echoed after a refusal only for a hash the row has, and only through the closed tables or `esc`
            present.setdefault(match.group(2), {})[match.group(1)] = values[k]
    error, ledger_path, ledger, row = locate_row(ctx, name, line)
    if error:
        return error
    valid_ticket = state_ticket(ctx, name, int(line), values["visto"])
    if not hmac.compare_digest(valid_ticket.encode("ascii"), values["ficha"].encode("utf-8")):
        return fixed(403, ctx)
    reason = editable_reason(ledger_path, row, ledger.bad)
    if reason:
        ctx = dataclasses.replace(ctx, state_message=reason, state_values=values)
        return 409, *detail_page(ctx, name, row, ledger_path, int(line), ledger.bad)[1:]
    try:
        body_key = {"action": "state", "finding": row["id"], "form": {k: v for k, v in form.items() if k not in {"ficha", "solicitud"}},
                    "files": [hashlib.sha256(file).hexdigest() for file in files]}
        with _local_ledger.web_intention(request_id, body_key):
            if _local_ledger.web_receipt_exists(ledger_path):
                return _saved_redirect(ctx, name, int(line), row)
            if choose or remove or files or named:
                if values["visto"] != fingerprint(row):
                    raise Refusal("stale", "")
                if not all(CHOSEN_HASH.fullmatch(k) and form[k] == ["1"] for k in remove):
                    raise Refusal("not_in_gallery", "")
                if bad_present:
                    raise Refusal("invalid_presentation", "")
                previous, updated = set_evidence(ledger_path, row["id"], status=values["estado"], corroboration=values["corroboracion"],
                                                 blocker=values["bloqueo"], expect=values["visto"], max_bytes=_core.LEDGER_MAX_BYTES,
                                                 images=prepare_images(files), choose=choose, remove=[k[7:] for k in remove], retest=values["retest"], refutation=values["refutacion"], present=present)
            else:
                previous, updated = set_row(ledger_path, row["id"], status=values["estado"],
                                            corroboration=values["corroboracion"], blocker=values["bloqueo"],
                                            expect=values["visto"], max_bytes=_core.LEDGER_MAX_BYTES, retest=values["retest"],
                                            refutation=values["refutacion"], channel="web")
    except _local_ledger.RequestReplayed:
        return _saved_redirect(ctx, name, int(line), row)
    except Refusal as error:
        current = _core.read_ledger(ctx.root, name)
        current_row = dict(current.rows).get(int(line)) or row
        messages = {"no_corroboration": T("Falta corroboración independiente; no se guardó nada."),
                    "no_blocker": T("Falta indicar el bloqueo concreto; no se guardó nada."),
                    "no_retest": T("Falta la nota de nueva prueba: qué se volvió a probar y con qué resultado; no se guardó nada."),
                    "no_refutation": T("Falta la nota de refutación: qué se probó y qué salió; no se guardó nada."),
                    "not_confirmed": T("Sólo un hallazgo Confirmado puede pasar a Remediado; no se guardó nada."),
                    "no_quote": T("Falta la cita textual del artefacto (--quote); no se guardó nada."),
                    "quote_not_found": T("La cita no aparece en el artefacto; no se guardó nada."),
                    "artifact_unreadable": T("No se pudo leer el artefacto dentro del workspace; no se guardó nada."),
                    "artifact_control": T("El artefacto es un archivo de control del workspace (ledger, scope.txt…), no evidencia; no se guardó nada."),
                    "not_unique": T("El id no aparece exactamente una vez; no se guardó nada."),
                    "corrupt": T("El ledger contiene una línea inválida; no se guardó nada."),
                    "stale": T("La fila cambió desde que se abrió; no se guardó nada."),
                    "not_regular": T("El archivo findings.jsonl no es un archivo regular; no se guardó nada."),
                    "too_large": T("No se guardó nada: {cause}.", cause=too_large()),
                    "invalid_image": str(error), "limit": str(error),
                    "not_in_gallery": T("Una imagen elegida o por quitar no es válida o ya no está en Adjuntos. No se guardó nada."),
                    "already_attached": T("Esa imagen ya está adjunta a este hallazgo. No se guardó nada."),
                    "not_attached": T("Una imagen por quitar o por presentar no está adjunta a este hallazgo. No se guardó nada."),
                    "invalid_presentation": T("Un tamaño, una alineación o un pie no es válido (pie: una línea de hasta 200 caracteres). No se guardó nada."),
                    "conflict": T("Una imagen no puede elegirse y quitarse a la vez. No se guardó nada."),
                    "gallery_state": T("El índice de Adjuntos está roto o lleno, o una imagen cambió. No se guardó nada."),
                    "effects_pending": T("El registro tiene efectos de adjuntos pendientes. Consultá el historial y recuperá los efectos antes de reintentar."),
                    "unavailable": T("PostgreSQL no respondió. El resultado del guardado queda sin verificar."),
                    "write_failed": T("El resultado del guardado no se pudo verificar."),
                    "request_key_conflict": T("Esa solicitud ya está asociada a otro guardado. Abrí un formulario para el nuevo cambio."),
                    "request_key_required": T("Volvé a abrir el formulario para obtener una clave de solicitud."),
                    "evidence_not_object": T("La evidencia de esta fila no tiene la forma esperada. No se guardó nada.")}
        conflicts = ("stale", "not_unique", "corrupt", "not_regular", "too_large", "gallery_state", "evidence_not_object",
                     "effects_pending", "unavailable", "write_failed", "request_key_conflict", "request_key_required")
        status = 409 if error.kind in conflicts else 422
        message = messages.get(error.kind, T("No se guardó nada.")) + (
            " " + T("Vuelve a elegir los archivos: el navegador no los conserva.") if files and error.kind != "effects_pending" else "")
        ctx = dataclasses.replace(ctx, state_message=message, state_values=values)
        return status, *detail_page(ctx, name, current_row, ledger_path, int(line), current.bad)[1:]
    # _save drops blank lines, so the row may now sit on an earlier physical line than the one posted
    saved_line = next((n for n, saved in _core.read_ledger(ctx.root, name).rows if saved.get("id") == row.get("id")), None)
    if saved_line is None:
        return 303, response_headers(ctx) + [("Location", f"/w/{name}/")], b""
    location = f"/w/{name}/f/{saved_line}?{urlencode({'guardado': f'{previous}.{fingerprint(updated)}'})}"
    return 303, response_headers(ctx) + [("Location", location)], b""


class EditRefused(Exception):
    """The edit form cannot be turned into a change; the message is for the operator."""


def requested_vector(values: dict[str, str]) -> str:
    """A pasted vector or one complete set of metrics, never a mix of versions."""
    shown, typed = values.get("vector_mostrado", ""), values.get("vector", "")
    previous = vector_form(shown)
    version = values.get("cvss_version", previous["cvss_version"])
    if version not in RADIO_GROUPS:
        raise EditRefused(T("Selecciona CVSS 3.1 o 4.0. No se guardó nada."))
    radios = RADIO_GROUPS[version]
    changed = {key for key in EDIT_RADIOS if values.get(key, "") != previous.get(key, "")}
    if typed != shown:
        if changed:
            raise EditRefused(T("Cambiaste las métricas y el vector a la vez: elige uno de los dos. No se guardó nada."))
        if not typed:
            raise EditRefused(T("‹Vector CVSS›: el ledger no borra campos desde la edición. No se guardó nada."))
        return typed
    if changed - radios.keys():
        raise EditRefused(T("Hay cambios en las métricas de la otra versión. Revísalos antes de guardar."))
    chosen = {metric: values[key] for key, metric in radios.items() if values.get(key)}
    if len(chosen) == len(radios):
        return f"CVSS:{version}/" + "/".join(f"{m}:{v}" for m, v in chosen.items())
    if chosen or (shown and version != previous["cvss_version"]):
        raise EditRefused(T("Faltan métricas: {metrics}. No se guardó nada.", metrics=", ".join(m for m in radios.values() if m not in chosen)))
    return shown


def seen_digest(value, one_line: bool = False) -> str:
    """The digest of a field as the page served it: controls become U+FFFD, a lone surrogate becomes "?" (the utf-8 encoding of the page),
    and a text input loses CR/LF (`one_line`), as the browser does before it submits."""
    shown = _CONTROL.sub("\ufffd", text(value))
    shown = shown.replace("\r", "").replace("\n", "") if one_line else shown
    return hashlib.sha256(shown.encode("utf-8", "replace")).hexdigest()


def vector_digest(value) -> str:
    """The digest of a vector in its canonical form (a stored one that does not parse counts as it is written)."""
    try:
        return seen_digest(cvss_base(value)[0])
    except Refusal:
        return seen_digest(value)


def edit_changes(row: dict, values: dict[str, str]) -> tuple[dict[str, str], str]:
    """(the fields the operator changed, the vector they ask for or ""); EditRefused when the form asks for something the edit never does.
    A field counts as changed only when it differs from what the operator was shown (`orig_*`, else the row) and from the row."""
    changes: dict[str, str] = {}
    for form_key, key, label in EDIT_TEXT_FIELDS:
        sent = values.get(form_key, "")
        line = form_key in TEXT_INPUT_KEYS
        if seen_digest(sent, line) in (values.get("orig_" + form_key), seen_digest(row.get(key), line)) or (key not in row and sent == ""):
            continue
        if key in row and _blank(sent):
            raise EditRefused(T("‹{label}›: el ledger no borra campos desde la edición. No se guardó nada.", label=T(label)))
        changes[key] = sent
    if "referencias" in values:
        sent_refs = values.get("referencias", "")
        row_refs = "\n".join(items(row.get("references")))
        if seen_digest(sent_refs) not in (values.get("orig_referencias"), seen_digest(row_refs)) and not ("references" not in row and sent_refs == ""):
            parsed_refs = [ln.strip() for ln in sent_refs.split("\n") if ln.strip()]
            if not parsed_refs:
                if "references" in row:
                    raise EditRefused(T("‹Referencias externas›: el ledger no borra campos desde la edición. No se guardó nada."))
                changes["references"] = []
            else:
                changes["references"] = parsed_refs
    if "plazo" in values:
        sent_term = values.get("plazo", "")
        row_term = text(row.get("remediation_term"))
        if seen_digest(sent_term, True) not in (values.get("orig_plazo"), seen_digest(row_term, True)) and not ("remediation_term" not in row and sent_term == ""):
            if "remediation_term" in row and _blank(sent_term):
                raise EditRefused(T("‹Plazo de remediación›: el ledger no borra campos desde la edición. No se guardó nada."))
            changes["remediation_term"] = sent_term
    vector = requested_vector(values)
    if vector and vector_digest(vector) not in (values.get("orig_vector"), vector_digest(row.get("cvss_vector"))):
        try:
            canonical = cvss_base(vector)[0]
        except Refusal as error:
            raise EditRefused(f"{error} " + T("No se guardó nada.")) from error
        changes["cvss_vector"] = canonical
        return changes, canonical
    return changes, vector


def edit_page(ctx: Ctx, status: int, name: str, ledger_path: Path, row: dict, line: int, bad_lines: list, values: dict[str, str], message: str) -> Response:
    shown = dataclasses.replace(ctx, edit_open=True, edit_values=values, edit_message=message)
    return status, *detail_page(shown, name, row, ledger_path, line, bad_lines)[1:]


def post_edit(ctx: Ctx, name: str, line: str, body: bytes) -> Response:
    try:
        form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return fixed(400, ctx)
    action = form.get("accion", [""])[0]
    if "visto" not in form or action not in ("guardar", "calcular", "restaurar_metricas") or len(form.get("solicitud", ())) > 1:
        return fixed(400, ctx)
    values = {key: form[key][0].replace("\r\n", "\n") for key in EDIT_FORM_KEYS if key in form}
    request_id = form.get("solicitud", [None])[0]
    if request_id:
        values["solicitud"] = request_id
    error, ledger_path, ledger, row = locate_row(ctx, name, line)
    if error:
        return error
    if not ticket_ok(ctx, form.get("ficha", [""])[0], "editar", name, str(int(line)), values["visto"]):
        return fixed(403, ctx)
    reason = editable_reason(ledger_path, row, ledger.bad)
    if reason:
        return 409, *detail_page(dataclasses.replace(ctx, edit_message=reason), name, row, ledger_path, int(line), ledger.bad)[1:]
    body_key = {"action": "edit", "finding": row["id"], "form": {k: v for k, v in form.items() if k not in {"ficha", "solicitud"}}}
    if form["accion"][0] == "guardar":
        try:
            with _local_ledger.web_intention(request_id, body_key):
                if _local_ledger.web_receipt_exists(ledger_path):
                    return _saved_redirect(ctx, name, int(line), row)
        except Refusal as refusal:
            return edit_page(ctx, 409, name, ledger_path, row, int(line), ledger.bad, values, refusal_outcome(refusal)[1])
    if values["visto"] != fingerprint(row):  # also when the operator's text would now be a no-op: AC11 is about the row, not the text
        return edit_page(ctx, 409, name, ledger_path, row, int(line), ledger.bad, values, T("La fila cambió desde que se mostró; no se guardó nada."))
    if action == "restaurar_metricas":
        values = {k: v for k, v in values.items() if k not in EDIT_RADIOS}
        values.update(vector_form(values.get("vector_mostrado", "")))
    try:
        changes, vector = edit_changes(row, values)
    except EditRefused as refusal:
        return edit_page(ctx, 422, name, ledger_path, row, int(line), ledger.bad, values, str(refusal))
    if vector:
        values = {k: v for k, v in values.items() if k not in EDIT_RADIOS}
        values.update(vector_form(vector), vector=vector, vector_mostrado=vector)
    if action != "guardar":
        return edit_page(ctx, 200, name, ledger_path, row, int(line), ledger.bad, values, "")
    if not changes and (not request_id or getattr(row, "revision", None) is None):
        return 303, response_headers(ctx) + [("Location", f"/w/{name}/f/{int(line)}")], b""
    try:
        with _local_ledger.web_intention(request_id, body_key):
            saved = set_fields(ledger_path, int(line), changes, values["visto"], _core.LEDGER_MAX_BYTES, allowed=EDIT_FIELDS)
    except _local_ledger.RequestReplayed:
        return _saved_redirect(ctx, name, int(line), row)
    except Refusal as refusal:
        current = _core.read_ledger(ctx.root, name)
        current_line = saved_line_of(ctx, name, row) or int(line)
        current_row = dict(current.rows).get(current_line) or row
        status = 422 if refusal.kind in ("invalid", "needs_justification") else 409
        message = f"{refusal} " + T("No se guardó nada.") if status == 422 else refusal_outcome(refusal)[1]
        return edit_page(ctx, status, name, ledger_path, current_row, current_line, current.bad, values, message)
    saved_line = saved_line_of(ctx, name, row)
    location = f"/w/{name}/" if saved_line is None else f"/w/{name}/f/{saved_line}?{urlencode({'editado': fingerprint(saved)})}"
    return 303, response_headers(ctx) + [("Location", location)], b""


COMMENT_FIELDS = {"agregar": ("texto", "nuevo"), "editar": ("texto", "comentario", "visto"), "borrar": ("comentario", "visto")}


def post_comment(ctx: Ctx, name: str, line: str, body: bytes, content_type: str = "") -> Response:
    files: list[bytes] = []
    try:
        if content_type.lower().startswith("multipart/form-data"):
            form, files = parse_multipart(body, content_type)
        else:
            form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except MultipartError as error:
        return too_big(ctx, MAX_BODY) if error.status == 413 else fixed(400, ctx)
    except UnicodeDecodeError:
        return fixed(400, ctx)
    action = form.get("accion", [""])[0]
    if action not in COMMENT_FIELDS or any(key not in form for key in COMMENT_FIELDS[action]):
        return fixed(400, ctx)
    if action != "agregar" and (files or "elegir" in form):  # images only travel with a new comment
        return fixed(400, ctx)
    choose = form.get("elegir", [])
    values = {key: form[key][0].replace("\r\n", "\n") for key in COMMENT_FIELDS[action]}
    error, ledger_path, ledger, row = locate_row(ctx, name, line)
    if error:
        return error
    fid, cid = row.get("id"), values.get("comentario", "")
    if action != "agregar":
        known = load_comments(ledger_path, fid)
        if known.error or known.bad:
            return 409, *detail_page(dataclasses.replace(ctx, comment_message=known.error or T("El archivo de comentarios tiene líneas inválidas.")),
                                     name, row, ledger_path, int(line), ledger.bad)[1:]
        if cid not in {c["id"] for c in known.items}:
            return fixed(404, ctx)
        valid = ticket_ok(ctx, form.get("ficha", [""])[0], "comentario", name, str(int(line)), fid, cid, values["visto"], action)
    else:
        valid = ticket_ok(ctx, form.get("ficha", [""])[0], "comentario-nuevo", name, str(int(line)), fid if isinstance(fid, str) else "", values["nuevo"])
    if not valid:
        return fixed(403, ctx)

    def refuse(status: int, message: str) -> Response:
        current = _core.read_ledger(ctx.root, name)
        shown = dataclasses.replace(ctx, comment_message=message, comment_text=values.get("texto", ""), comment_editing=cid if action == "editar" else "",
                                    comment_chosen=" ".join(h for h in choose if SHA_RE.fullmatch(h)))
        return status, *detail_page(shown, name, dict(current.rows).get(int(line)) or row, ledger_path, int(line), current.bad)[1:]

    reason = editable_reason(ledger_path, row, ledger.bad)
    if reason:
        return refuse(409, reason)
    if action == "agregar" and not NEW_COMMENT_ID.fullmatch(values["nuevo"]):
        return fixed(400, ctx)
    try:
        if action == "agregar":
            comment_add(ledger_path, fid, values["texto"], "web", comment_id="C-" + values["nuevo"], max_bytes=_core.LEDGER_MAX_BYTES,
                        images=prepare_images(files), choose=choose)
        elif action == "editar":
            comment_edit(ledger_path, cid, values["texto"], "web", expect=values["visto"])
        else:
            comment_delete(ledger_path, cid, "web", expect=values["visto"])
    except Refusal as refusal:
        status = {"invalid": 422, "full": 409 if files or choose else 422, "not_found": 404, "invalid_image": 422, "limit": 422, "not_in_gallery": 422}.get(refusal.kind, 409)
        shown = T(str(refusal)) if refusal.kind in ("invalid", "not_found", "stale", "not_in_gallery") else str(refusal)  # fixed literals of findings_pkg
        return refuse(status, f"{shown} " + ("" if "no se escribió nada" in str(refusal) or "no se guardó nada" in str(refusal) else T("No se escribió nada."))
                      + (T("Vuelve a elegir los archivos: el navegador no los conserva.") if files else ""))
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/f/{int(line)}#comentarios")], b""


def post_chat(ctx: Ctx, name: str, line: str, action: str, body: bytes) -> Response:
    try:
        form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return fixed(400, ctx)
    required = {"preguntar": ("pregunta", "visto"), "aplicar": ("propuesta", "visto"),
                "deshacer": ("propuesta", "visto"), "vaciar": ("visto",)}[action]
    if any(key not in form for key in required) or len(form.get("solicitud", ())) > 1:
        return fixed(400, ctx)
    values = {key: form[key][0].replace("\r\n", "\n") for key in required}
    proposal_id = values.get("propuesta", "")
    error, ledger_path, ledger, row = locate_row(ctx, name, line)
    if error:
        return error
    valid_ticket = chat_ticket(ctx, name, int(line), values["visto"], action, proposal_id)
    if not hmac.compare_digest(valid_ticket.encode("ascii"), form.get("ficha", [""])[0].encode("utf-8")):
        return fixed(403, ctx)
    ctx = dataclasses.replace(ctx, chat_question=values.get("pregunta", ""), chat_output=form.get("salida", [""])[0] == "1")

    def refuse(status: int, message: str) -> Response:
        current = _core.read_ledger(ctx.root, name)
        current_line = saved_line_of(ctx, name, row) or int(line)
        suffix = " " + T("No se escribió nada en el ledger.") if status != 200 else ""
        shown = dict(current.rows).get(current_line) or row
        return status, *detail_page(dataclasses.replace(ctx, chat_message=message + suffix), name, shown, ledger_path, current_line,
                                    current.bad)[1:]

    reason = editable_reason(ledger_path, row, ledger.bad)
    if reason:
        return refuse(409, reason)
    fid, workspace = row["id"], ctx.root / "engagements" / name
    request_id = form.get("solicitud", [None])[0] if action in ("aplicar", "deshacer") else None
    body_key = {"action": action, "finding": fid, "proposal": proposal_id, "revision": values["visto"]}
    try:
        with _local_ledger.web_intention(request_id, body_key):
            if _local_ledger.web_receipt_exists(ledger_path):
                return _saved_redirect(ctx, name, int(line), row)
    except Refusal as refusal:
        return refuse(409, refusal_outcome(refusal)[1])
    if values["visto"] != fingerprint(row):
        return refuse(409, T("La fila cambió desde que se mostró."))
    if action == "preguntar":
        return ask_question(ctx, name, int(line), row, workspace, values["pregunta"], refuse)
    if action == "vaciar":
        if not ctx.chat_busy.acquire(blocking=False):
            return refuse(409, T("Hay una pregunta en curso."))
        try:
            with ctx.chat_lock:
                outcome = clear_history(workspace, fid)
        finally:
            ctx.chat_busy.release()
    else:
        try:
            with ctx.chat_lock, _local_ledger.web_intention(request_id, body_key):
                history = read_history(workspace, fid)
                outcome = (409, history.error) if history.error else (
                    apply_proposal(workspace, int(line), row, history, proposal_id, values["visto"]) if action == "aplicar" else
                    undo_proposal(workspace, int(line), row, history, proposal_id, values["visto"]))
        except _local_ledger.RequestReplayed:
            return _saved_redirect(ctx, name, int(line), row)
    if outcome:
        return refuse(*outcome)
    return 303, response_headers(ctx) + [("Location", f"/w/{name}/f/{saved_line_of(ctx, name, row) or int(line)}#asistente")], b""


NEW_COMMENT_ID = re.compile(r"[0-9a-f]{16}")


EDIT_TEXT_FIELDS = (("resumen", "summary", "Resumen"), ("impacto", "impact", "Impacto"), ("remediacion", "remediation", "Remediación"),
                    ("cwe", "cwe", "CWE"), ("cve", "cve", "CVE"), ("justificacion", "cvss_justification", "Justificación CVSS"))


TEXT_INPUT_KEYS = ("cwe", "cve")  # shown in <input type=text>; every other text field is a textarea


RADIO_GROUPS = {"3.1": {m.lower(): m for m in CVSS_METRICS}, "4.0": {"v4_" + m.lower(): m for m in cvss4.METRICS}}
EDIT_RADIOS = {**RADIO_GROUPS["3.1"], **RADIO_GROUPS["4.0"]}


EDIT_FORM_KEYS = ("resumen", "impacto", "remediacion", "cwe", "cve", "justificacion", "referencias", "plazo",
                  "vector", "vector_mostrado", "cvss_version", *EDIT_RADIOS, "visto",
                  *(f"orig_{k}" for k, _, _ in EDIT_TEXT_FIELDS), "orig_referencias", "orig_plazo", "orig_vector")


REMEDIATION_TERM_LABELS = {"short": "Corto plazo", "medium": "Mediano plazo", "long": "Largo plazo"}


CVSS_LABELS = {"AV": ("Vector de ataque", {"N": "Red", "A": "Adyacente", "L": "Local", "P": "Físico"}),
               "AC": ("Complejidad", {"L": "Baja", "H": "Alta"}), "PR": ("Privilegios", {"N": "Ninguno", "L": "Bajos", "H": "Altos"}),
               "UI": ("Interacción", {"N": "Ninguna", "R": "Requerida"}), "S": ("Alcance", {"U": "Sin cambio", "C": "Cambia"}),
               "C": ("Confidencialidad", {"N": "Ninguna", "L": "Baja", "H": "Alta"}), "I": ("Integridad", {"N": "Ninguna", "L": "Baja", "H": "Alta"}),
               "A": ("Disponibilidad", {"N": "Ninguna", "L": "Baja", "H": "Alta"})}


CVSS4_LABELS = {**CVSS_LABELS,
                "AT": ("Requisitos", {"N": "Ninguno", "P": "Presentes"}),
                "UI": ("Interacción", {"N": "Ninguna", "P": "Pasiva", "A": "Activa"})}
for _prefix, _system in (("V", "sistema afectado"), ("S", "otros sistemas")):
    for _key in ("C", "I", "A"):
        _title, _names = CVSS_LABELS[_key]
        CVSS4_LABELS[_prefix + _key] = (f"{_title} · {_system}", _names)


BAND_LABELS = {"info": "Ninguna", "low": "Baja", "medium": "Media", "high": "Alta", "critical": "Crítica"}


COMMENTS_FILE = "/".join(COMMENTS_PARTS)


@dataclass(frozen=True)
class Comments:
    items: list[dict]
    bad: list[tuple[int, str]]
    error: str
    size: int = 0


def load_comments(ledger: Path, fid) -> Comments:
    if not isinstance(fid, str) or not fid:
        return Comments([], [], "")
    try:
        visible, bad, size = read_comments_state(ledger)
    except (Refusal, OSError):
        return Comments([], [], T("No se pudieron leer los comentarios."))
    return Comments(visible.get(fid, []), bad, "", size)


def query_of(ctx: Ctx) -> dict[str, list[str]]:
    return parse_qs(ctx.back.partition("?")[2])


def comment_block(ctx: Ctx, name: str, line: int, fid: str, c: dict, actions: bool, gallery=None, workspace: Path | None = None) -> str:
    edited = " · " + T("editado · {when}", when=esc(c["edited"])) if c["edited"] else ""
    meta = f'<p class="comment-meta"><time>{esc(c["created"])}</time>{edited}<span class="chip">{esc(c["via"])}</span></p>'
    action = f"/w/{esc(name)}/f/{line}/comentario"
    if actions and ctx.comment_editing == c["id"]:
        shown = ctx.comment_text if ctx.comment_text or ctx.comment_message else c["text"]
        form = (f'<form class="comment-form" method="post" action="{action}" data-guard{" data-sin-guardar" if ctx.comment_message else ""}><label>{T("Texto del comentario")}'
                f'<textarea name="texto" maxlength="{COMMENT_MAX_BYTES}">\n{esc(shown)}</textarea></label>'
                f'<input type="hidden" name="accion" value="editar"><input type="hidden" name="comentario" value="{c["id"]}">'
                f'<input type="hidden" name="visto" value="{c["last"]}">'
                f'<input type="hidden" name="ficha" value="{ticket(ctx, "comentario", name, str(line), fid, c["id"], c["last"], "editar")}">'
                f'<div class="comment-actions"><button type="submit">{T("Guardar")}</button><a href="/w/{esc(name)}/f/{line}#comentarios">{T("Cancelar")}</a></div></form>')
        return f'<article class="comment">{meta}{form}</article>'
    buttons = ""
    if actions:
        buttons = (f'<div class="comment-actions"><a href="?comentario={c["id"]}#comentarios">{T("Editar")}</a>'
                   f'<form method="post" action="{action}"><input type="hidden" name="accion" value="borrar">'
                   f'<input type="hidden" name="comentario" value="{c["id"]}"><input type="hidden" name="visto" value="{c["last"]}">'
                   f'<input type="hidden" name="ficha" value="{ticket(ctx, "comentario", name, str(line), fid, c["id"], c["last"], "borrar")}">'
                   f'<button type="submit" class="secondary">{T("Borrar")}</button></form></div>')
    shots = "".join(f'<div class="captura">{capture_item(name, n, sha, gallery, workspace)}</div>' for n, sha in enumerate(c.get("images", []), 1)) if c.get("images") else ""
    return f'<article class="comment">{meta}<p class="comment-text">{esc(c["text"])}</p>{shots}{buttons}</article>'


def comments_section(ctx: Ctx, name: str, line: int, row: dict, reason: str, editing: bool) -> str:
    fid = row.get("id")
    comments = Comments([], [], "") if not isinstance(fid, str) else load_comments(ctx.root / "engagements" / name / "findings.jsonl", fid)
    bad_list = ", ".join(T("línea {n}", n=n) for n, _ in comments.bad[:5]) + (", …" if len(comments.bad) > 5 else "")
    blocked = reason or comments.error or (T("Hay {count} líneas inválidas en el archivo de comentarios ({lines}); no se puede comentar.",
                                             count=len(comments.bad), lines=bad_list)
                                           if comments.bad else "") or (T("Sal de la edición para comentar.") if editing else "")
    note = (f'<p class="notice" role="note">{esc(blocked)}</p>' if blocked else "")
    workspace = ctx.root / "engagements" / name
    gallery = read_gallery(workspace)
    listing = "".join(comment_block(ctx, name, line, fid if isinstance(fid, str) else "", c, not blocked, gallery, workspace) for c in comments.items) \
        or f'<p class="empty">{T("Aún no hay comentarios.")}</p>'
    form = ""
    if not blocked:
        nuevo = ticket(ctx, "nuevo", name, str(line), fid, str(comments.size))[:16]  # the file only grows, so a state has one id and a page one form
        shown = ctx.comment_text if not ctx.comment_editing else ""
        form = (f'<form class="comment-form" method="post" action="/w/{esc(name)}/f/{line}/comentario" enctype="multipart/form-data" data-guard'
                f'{" data-sin-guardar" if ctx.comment_message and not ctx.comment_editing and (ctx.comment_text or ctx.comment_chosen) else ""}><label>{T("Agregar comentario")}'
                f'<textarea name="texto" maxlength="{COMMENT_MAX_BYTES}">\n{esc(shown)}</textarea></label>'
                f'<input type="hidden" name="accion" value="agregar"><input type="hidden" name="nuevo" value="{nuevo}">'
                f'<input type="hidden" name="ficha" value="{ticket(ctx, "comentario-nuevo", name, str(line), fid, nuevo)}">'
                f'{adjuntar_block(name, gallery, set(ctx.comment_chosen.split()), bool(ctx.comment_message), set(), "")}'
                f'<div class="comment-actions"><button type="submit">{T("Agregar")}</button></div></form>')
    retention = T("Borrar oculta el comentario; el texto queda en <code>{file}</code> hasta la retención del engagement. "
                  "Los comentarios son notas internas: nunca entran al reporte.", file=esc(COMMENTS_FILE))
    return f'<section id="comentarios"><h2>{T("Comentarios")}</h2>{note}{listing}{form}<p>{retention}</p></section>'


def vector_metrics(vector: str) -> dict[str, str]:
    """The metrics of a valid vector as {"AV": "N", ...}; {} for anything else."""
    try:
        canonical = cvss_base(vector)[0]
    except Refusal:
        return {}
    return dict(part.split(":") for part in canonical.split("/")[1:])


def vector_form(vector: str) -> dict[str, str]:
    version = "4.0" if vector.startswith(cvss4.PREFIX) else "3.1"
    metrics = vector_metrics(vector)
    return {"cvss_version": version, **{k: metrics[m] for k, m in RADIO_GROUPS[version].items() if m in metrics}}


def cvss_note(row: dict) -> str:
    vector, score = row.get("cvss_vector"), row.get("cvss")
    if present(vector):
        try:
            computed = cvss_base(vector)[1]
        except Refusal:
            return T("vector no válido")
        numeric = isinstance(score, (int, float, Decimal)) and not isinstance(score, bool)
        return "" if numeric and float(score) == computed else T("el puntaje no coincide con el vector")
    return T("sin vector") if present(score) else ""


def edit_field_value(ctx: Ctx, form_key: str, key: str, row: dict) -> str:
    return ctx.edit_values[form_key] if form_key in ctx.edit_values else text(row.get(key))


def edit_origin(ctx: Ctx, form_key: str, digest_of_row: str) -> str:
    """What the operator was shown, carried through a refused save so the retry applies only what they changed."""
    return f'<input type="hidden" name="orig_{form_key}" value="{esc(ctx.edit_values.get("orig_" + form_key, digest_of_row))}">'


def edit_textarea(ctx: Ctx, form_key: str, key: str, label: str, row: dict, rows: int = 6) -> str:
    shown = edit_field_value(ctx, form_key, key, row)
    current = text(row.get(key))
    now = f'<p class="now">{T("Ahora en el ledger:")}</p><pre>{esc(current)}</pre>' if ctx.edit_values and shown != current else ""
    return (f'<label>{label}<textarea name="{form_key}" rows="{rows}">\n{esc(shown)}</textarea></label>'
            f'{edit_origin(ctx, form_key, seen_digest(row.get(key)))}{now}')


def edit_text_input(ctx: Ctx, form_key: str, key: str, label: str, row: dict) -> str:
    shown = edit_field_value(ctx, form_key, key, row)
    current = text(row.get(key))
    now = f'<p class="now">{T("Ahora en el ledger:")} <code>{esc(current)}</code></p>' if ctx.edit_values and shown != current else ""
    return (f'<label>{label}<input type="text" name="{form_key}" value="{esc(shown)}"></label>'
            f'{edit_origin(ctx, form_key, seen_digest(row.get(key), True))}{now}')


def cvss_result(score, band: str) -> str:
    if not present(score):
        return f'<span class="cvss-empty">{T("Sin calcular")}</span>'
    if not band:
        return dash(score)
    return (f'<span class="cvss-result sev-{band}"><strong>{esc(score)}</strong>'
            f' {T(BAND_LABELS[band])}</span>')


def classification_html(row: dict) -> str:
    version, band = cvss_rating(row)
    note = "" if version else cvss_note(row)
    warning = f'<span class="signal-warning">{note}</span>' if note else ""
    value = row.get("cve")
    reference = dash(value)
    if isinstance(value, str) and FORMAT_FIELDS["cve"].fullmatch(value):
        reference = (f'<a href="https://www.cve.org/CVERecord?id={value}" target="_blank" rel="noopener noreferrer" '
                     f'referrerpolicy="no-referrer" title="{T("Abrir en CVE.org en otra pestaña")}">{value}'
                     f'<span aria-hidden="true"> ↗</span><span class="sr">{T(" en CVE.org, nueva pestaña")}</span></a>')
    details = ""
    if present(row.get("cvss_vector")):
        details += f'<code>{esc(row["cvss_vector"])}</code>'
    if present(row.get("cvss_justification")):
        details += f'<p><strong>{T("Justificación CVSS")}</strong> · {esc(row["cvss_justification"])}</p>'
    if details:
        details = f'<details class="cvss-more"><summary>{T("Vector y justificación")}</summary>{details}</details>'
    label = f"CVSS {version} · Base" if version else "CVSS"
    return (f'<dl class="classification"><div><dt>{label}</dt>'
            f'<dd>{cvss_result(row.get("cvss"), band)}{warning}</dd></div>'
            f'<div><dt>{T("CVE principal")}</dt><dd>{reference}</dd></div>'
            f'<div><dt>CWE</dt><dd>{dash(row.get("cwe"))}</dd></div>'
            f'<div><dt>{T("Plazo de remediación")}</dt><dd>{remediation_term_cell(row)}</dd></div></dl>{details}')


def metric_groups(version: str, values: dict[str, str]) -> str:
    options, labels = (cvss4.METRICS, CVSS4_LABELS) if version == "4.0" else (CVSS_METRICS, CVSS_LABELS)
    groups = []
    for key, metric in RADIO_GROUPS[version].items():
        title, names = labels[metric]
        radios = "".join(f'<label><input type="radio" name="{key}" value="{v}"{" checked" if values.get(key) == v else ""}> {T(names[v])}</label>'
                         for v in options[metric])
        groups.append(f'<fieldset class="metric-group"><legend>{" · ".join(map(T, title.split(" · ")))} ({metric})</legend>{radios}</fieldset>')
    return f'<div class="metrics-{"4" if version == "4.0" else "3"}">{"".join(groups)}</div>'


def cvss_editor(ctx: Ctx, name: str, line: int, row: dict) -> str:
    stored = text(row.get("cvss_vector"))
    shown = ctx.edit_values.get("vector_mostrado", stored)
    typed = ctx.edit_values.get("vector", shown)
    previous = vector_form(shown)
    values = ctx.edit_values or previous
    version = values.get("cvss_version")
    if version not in RADIO_GROUPS:
        version = previous["cvss_version"]
    choices = "".join(f'<label><input type="radio" name="cvss_version" value="{v}"{" checked" if version == v else ""}>'
                      f'<span>{v}</span></label>' for v in RADIO_GROUPS)
    try:
        candidate = requested_vector(values) if ctx.edit_values else typed
        if candidate:
            _, score, band = cvss_base(candidate)
        else:
            score, band = row.get("cvss"), cvss_rating(row)[1]
    except (Refusal, EditRefused):
        score, band = None, ""
    result = cvss_result(score, band)
    now = f'<p class="now">{T("Ahora en el ledger:")} <code>{esc(stored)}</code></p>' if ctx.edit_values and stored and typed != stored else ""
    severity = row.get("severity")
    hint = ""
    if band and band != severity:
        prompt = "" if present(edit_field_value(ctx, "justificacion", "cvss_justification", row)) else " " + T("Justifica la diferencia para guardar el vector.")
        recorded = text(severity)
        shown_severity = T(SEV_LABEL[recorded]) if recorded in SEV_LABEL else esc(recorded)
        hint = f'<p class="now">{T("La severidad registrada es {severity}.", severity=shown_severity)}{prompt}</p>'
    expanded = " open" if ctx.edit_message and any(values.get(k) != previous.get(k) for k in (*EDIT_RADIOS, "cvss_version")) else ""
    action = f'/w/{esc(name)}/f/{line}/editar#registro'
    reset = (f'<button class="secondary" type="submit" name="accion" value="restaurar_metricas" formaction="{action}">'
             f'{T("Restablecer métricas")}</button>') if expanded else ""
    return (f'<div class="cvss-set"><div class="cvss-head"><fieldset class="cvss-versions"><legend>{T("CVSS base")}</legend>{choices}</fieldset>'
            f'<div role="status">{result}<span class="cvss-pending">{T("Por calcular")}</span></div></div>'
            f'<div class="cvss-entry"><label>Vector<input type="text" name="vector" value="{esc(typed)}" maxlength="100" spellcheck="false" autocomplete="off"></label>'
            f'<button type="submit" name="accion" value="calcular" formaction="{action}" class="secondary">{T("Calcular")}</button></div>'
            f'<input type="hidden" name="vector_mostrado" value="{esc(shown)}">{edit_origin(ctx, "vector", vector_digest(row.get("cvss_vector")))}{now}'
            f'<details class="cvss-more"{expanded}><summary>{T("Editar métricas")}</summary>{reset}{metric_groups("3.1", values)}{metric_groups("4.0", values)}</details>'
            f'{edit_textarea(ctx, "justificacion", "cvss_justification", T("Justificación"), row, 3)}{hint}</div>')


def edited_notice(ctx: Ctx, row: dict) -> str:
    if query_of(ctx).get("editado", [""])[0] != fingerprint(row):
        return ""
    return f'<p class="notice flash" role="status">{T("Edición guardada")} · {short_stamp(row.get("updated"))}</p>'


def edit_select(ctx: Ctx, form_key: str, key: str, label: str, options: tuple[tuple[str, str], ...], row: dict) -> str:
    shown = edit_field_value(ctx, form_key, key, row)
    current = text(row.get(key))
    opts = '<option value="">—</option>' + "".join(
        f'<option value="{esc(v)}"{" selected" if shown == v else ""}>{esc(lbl)}</option>' for v, lbl in options)
    now = f'<p class="now">{T("Ahora en el ledger:")} <code>{esc(current)}</code></p>' if ctx.edit_values and shown != current else ""
    return (f'<label>{label}<select name="{form_key}">{opts}</select></label>'
            f'{edit_origin(ctx, form_key, seen_digest(row.get(key), True))}{now}')


def references_cell(row: dict) -> str:
    """«Referencias externas» of the Registro: plain escaped text (never external <a href>, REQ-RPT-007)."""
    vals = items(row.get("references"))
    if not vals:
        return "—"
    return "<br>".join(f"<code>{esc(v)}</code>" for v in vals)


def remediation_term_cell(row: dict) -> str:
    value = row.get("remediation_term")
    if value is None or _blank(value):
        return "—"
    if isinstance(value, str) and value in REMEDIATION_TERM_LABELS:
        return esc(T(REMEDIATION_TERM_LABELS[value]))
    return f'{dash(clip(value))} <span class="signal-warning">{T("valor no válido")}</span>'


def derives_from_cell(ctx: Ctx, name: str, line: int, row: dict) -> str:
    """«Deriva de» of the Registro: the parent's id linked to its detail, or the value as written with the reason it does not resolve."""
    value = row.get("derived_from")
    if value is None:
        return "—"
    found = chains(_core.read_ledger(ctx.root, name).rows, lambda n: (n,))
    return derived_cell(name, value, found.parent.get(line), found.mark.get(line) or MARK_ABSENT)


def technique_cell(row: dict) -> str:
    """«Técnica» of the Registro: the name when it has the form of a kb/techniques/ entry, the value as written with a mark when it does not."""
    value = row.get("technique")
    if row.get("technique") is None:  # absent or null: the matrix files both under «sin técnica»
        return "—"
    if isinstance(value, str) and len(value) <= TECHNIQUE_MAX and TECHNIQUE_RE.fullmatch(value):
        return f"<code>{esc(value)}</code>"
    return f'{dash(clip(value))} <span class="signal-warning">{T("valor no válido")}</span>'


def detail_page(ctx: Ctx, name: str, row: dict, ledger: Path, line: int,
                bad_lines: list[tuple[int, str]] | None = None) -> Response:
    bad_lines = bad_lines or []
    query = query_of(ctx)
    if not ctx.comment_editing and query.get("comentario", [""])[0]:
        ctx = dataclasses.replace(ctx, comment_editing=query["comentario"][0])
    reason = editable_reason(ledger, row, bad_lines)
    editing = (ctx.edit_open or query.get("editar") == ["1"]) and not reason
    gallery = read_gallery(ledger.parent)  # one read per request: the form's choices and the captures share it
    command, artifact, output = evidence_parts(row)
    evidence = "".join([
        f'<p>{T("Comando")}: {"<code>" + esc(command) + "</code>" if present(command) else "—"}</p>',
        f'<p>{T("Artefacto")}: {"<code>" + esc(artifact) + "</code>" if present(artifact) else "—"}</p>',
        evidence_files_section(name, line, row, ledger),
        f'<details class="literal"><summary>{T("Ver salida literal")}</summary><pre>{esc(output)}</pre></details>'
        if present(output) else f'<p>{T("Salida")}: —</p>'])
    steps = items(row.get("repro"))
    repro = "<ol>" + "".join(f"<li>{esc(s)}</li>" for s in steps) + "</ol>" if steps else "<p>—</p>"
    kb = ", ".join(esc(k) for k in items(row.get("kb"))) or "—"
    warnings = []
    if row.get("status") == "needs_validation":
        warnings.append(f'<div class="notice" role="status"><strong>{T("Por validar · bloqueo")}</strong><p>{dash(row.get("blocker"))}</p></div>')
    elif unsupported_confirmed(row):
        warnings.append(f'<div class="notice" role="status"><strong>{T("Confirmado sin corroboración")}</strong>'
                        f'<p>{T("La corroboración está vacía; revisa las señales registradas.")}</p></div>')
    if present(row.get("blocker")) and row.get("status") != "needs_validation":
        warnings.append(f'<div class="notice" role="note"><strong>{T("Bloqueo registrado")}</strong><p>{dash(row.get("blocker"))}</p></div>')
    if bad_lines:
        line_numbers = ", ".join(str(n) for n, _ in bad_lines)
        broken = T("Ledger con líneas rotas ({count}): {lines}. La lista conserva el detalle de cada línea.", count=len(bad_lines), lines=esc(line_numbers))
        warnings.append(f'<div class="notice" role="alert">{broken}</div>')
    classification = "" if editing else classification_html(row)
    registry = (f'{classification}<div class="reg-dl-grid">'
                f'<dl><dt>{T("Referencias externas")}</dt><dd>{references_cell(row)}</dd>'
                f'<dt>KB</dt><dd>{kb}</dd><dt>{T("Deriva de")}</dt><dd>{derives_from_cell(ctx, name, line, row)}</dd>'
                f'<dt>{T("Técnica")}</dt><dd>{technique_cell(row)}</dd></dl>'
                f'<dl><dt>{T("Creado")}</dt><dd>{dash(row.get("created"))}</dd>'
                f'<dt>{T("Actualizado")}</dt><dd>{dash(row.get("updated"))}</dd>'
                f'<dt>{T("Línea del ledger")}</dt><dd>{line}</dd>'
                f'<dt>Ledger</dt><dd><code>engagements/{esc(name)}/findings.jsonl</code></dd></dl></div>')
    if ctx.edit_message:
        role = "status" if ctx.edit_message.startswith((T("Se rellenaron los campos vacíos"), T("No se rellenó ningún campo"))) else "alert"
        warnings.append(f'<div class="notice" role="{role}">{esc(ctx.edit_message)}</div>')
    if ctx.comment_message:
        warnings.append(f'<div class="notice" role="alert">{esc(ctx.comment_message)}</div>')
    if (ctx.edit_open or query.get("editar") == ["1"]) and reason:
        warnings.append(f'<div class="notice" role="note">{T("No se puede editar: {reason}", reason=esc(reason))}</div>')
    chat, marks = chat_section(ctx, name, line, row, ledger, bad_lines)
    actions = detail_actions(ctx, name, line, bool(chat), not reason and not editing, editing)
    asist_divider = ('<div class="asist-divisor" data-asist-divisor role="separator" aria-orientation="vertical" '
                     f'aria-label="{T("Ancho del asistente")}" title="{T("Ancho del asistente")}" aria-valuemin="0" aria-valuemax="100" '
                     'aria-valuenow="32" tabindex="0" hidden></div>')
    card_open = ('<div class="detail-layout con-asistente"><div class="detail-main">' if chat else '<div class="detail-layout">')
    card_close = ('</div>' + asist_divider + chat + '</div>') if chat else '</div>'
    sr = lambda label: f'<span class="sr">{label}</span>'
    if editing:
        summary_block = (f'<section id="resumen"><h2>{T("Resumen técnico")}</h2>{edit_textarea(ctx, "resumen", "summary", sr(T("Resumen técnico")), row, 8)}'
                         f'<div class="fields"><div class="field"><h2>{T("Impacto")}</h2>{edit_textarea(ctx, "impacto", "impact", sr(T("Impacto")), row)}</div>'
                         f'<div class="field"><h2>{T("Remediación")}</h2>{edit_textarea(ctx, "remediacion", "remediation", sr(T("Remediación")), row)}</div></div></section>')
        registry_block = (f'<section id="registro"><h2>{T("Registro")}</h2><div class="registry-fields">'
                          f'<div>{edit_text_input(ctx, "cve", "cve", T("CVE principal (opcional)"), row)}</div>'
                          f'<div>{edit_text_input(ctx, "cwe", "cwe", "CWE", row)}</div>'
                          f'<div>{edit_select(ctx, "plazo", "remediation_term", T("Plazo de remediación"), tuple((k, T(REMEDIATION_TERM_LABELS[k])) for k in REMEDIATION_TERMS), row)}</div></div>'
                          f'{cvss_editor(ctx, name, line, row)}'
                          f'{edit_textarea(ctx, "referencias", "references", T("Referencias externas y CVE relacionados (uno por línea)"), row, 3)}'
                          f'{registry}</section>')
    else:
        summary_block = (f'<section id="resumen"><h2>{T("Resumen técnico")}{marks.get("summary", "")}</h2>{field_text(row.get("summary"))}'
                         f'<div class="fields"><div class="field"><h2>{T("Impacto")}{marks.get("impact", "")}</h2>{field_text(row.get("impact"))}</div>'
                         f'<div class="field"><h2>{T("Remediación")}{marks.get("remediation", "")}</h2>{field_text(row.get("remediation"))}</div></div></section>')
        registry_block = f'<section id="registro"><h2>{T("Registro")}</h2>{registry}</section>'
    panels_class = "detail-panels ver-comentarios" if ctx.comment_message else "detail-panels"
    state_strip = (f'<div class="state-strip"><span class="panel-title">{T("Estado del hallazgo")}</span>'
                   f'{state_form(ctx, name, line, row, ledger, bad_lines, bool(ctx.state_message), gallery)}</div>')
    evidence_section = (
        f'<section id="evidencia"><div class="evi-split">'
        f'<div class="evi-col"><h2>{T("Evidencia")}</h2>{evidence}</div>'
        f'<div class="evi-col"><h2>{T("Corroboración")}</h2>{field_text(row.get("corroboration"))}'
        + (f'<h2>{T("Nueva prueba")}</h2>{field_text(row.get("retest"))}' if present(row.get("retest")) else "")
        + (f'<h2>{T("Refutación")}</h2>{field_text(row.get("refutation"))}' if present(row.get("refutation")) else "")
        + f'<h2>{T("Pasos para reproducir")}</h2>{repro}{captures_section(name, row, gallery, ledger.parent)}</div>'
        f'</div></section>'
    )
    detail_inner = (f'<nav class="detail-nav" aria-label="{T("Secciones del hallazgo")}">'
                    f'<a href="#resumen">{T("Resumen")}</a><a href="#evidencia">{T("Evidencia y corroboración")}</a><a href="#registro">{T("Registro")}</a>'
                    f'<a href="#comentarios">{T("Comentarios")}</a></nav><div class="{panels_class}">{summary_block}'
                    f'{evidence_section}{registry_block}'
                    f'{comments_section(ctx, name, line, row, reason, editing)}</div>')
    if editing:
        seen = fingerprint(row)
        detail_inner += ('<div class="edit-bar">'  # the footer stays but static and right-aligned, same order as the top (fix UX equipo Fixes, opción d)
                         f'<a class="button button-secondary" href="/w/{esc(name)}/f/{line}" data-pestana>{T("Cancelar")}</a>'
                         f'<button type="submit" name="accion" value="guardar">{T("Guardar")}</button></div>')
        detail_card = (f'<div class="panel detail-card">{state_strip}'
                       f'<form class="edit-form" id="edit-form" method="post" action="/w/{esc(name)}/f/{line}/editar" data-pestana data-guard{" data-sin-guardar" if ctx.edit_values else ""}>{detail_inner}'
                       f'<p><a href="/w/{esc(name)}/biblioteca?para={line}">{T("Rellenar desde la biblioteca")}</a></p>'
                       f'<input type="hidden" name="visto" value="{seen}">'
                       f'{request_key_field(ctx.edit_values, row)}'
                       f'<input type="hidden" name="ficha" value="{ticket(ctx, "editar", name, str(line), seen)}"></form></div>')
    else:
        detail_card = f'<div class="panel detail-card">{state_strip}{detail_inner}</div>'
    head_left = (f'<h1>{dash(row.get("id"))}</h1>'
                 f'<p class="top-meta"><span class="mono">{dash(row.get("target"))}</span> · {T("Actualizado")} {short_date(row.get("updated"))}</p>')
    body = (f'<div class="detail"><a class="back-link" href="/w/{esc(name)}/">{ico("left")}{T("Volver a hallazgos")}</a>'
            f'<div class="detail-heading"><div><div class="detail-labels"><span class="detail-id mono">{dash(row.get("id"))}</span>'
            f'{sev_pill(row)} {status_pill(row)}</div><h1>{dash(row.get("title"))}</h1></div>'
            f'{f"<div class=\"detail-actions\">{actions}</div>" if actions else ""}</div>'
            + "".join(warnings)
            + saved_notice(ctx, row) + edited_notice(ctx, row)
            + card_open + detail_card + card_close + '</div>')
    return page(ctx, T("Hallazgo · {name}", name=name), [("Workspaces", "/"), (name, f"/w/{name}/"), (T("Hallazgo"), None)], body,
                workspace=name, nav="detalle", script=True, head=(head_left, ""))


def detail_actions(ctx: Ctx, name: str, line: int, has_chat: bool, can_edit: bool, editing: bool = False) -> str:
    """Per-finding buttons shown at the right of the detail heading (the state form sits in the side panel). In edit mode the exact spot where
    «Editar» sat becomes «Cancelar» + «Guardar» — the primary action keeps the same coordinate (the far right) — and the top «Guardar» is bound
    to the edit form with the HTML5 `form` attribute, without moving the <form> itself."""
    assistant = f'<a class="button button-secondary" href="#asistente">{T("Asistente")}</a>' if has_chat else ""
    step = (f'<a class="button button-secondary" href="/w/{esc(name)}/f/{line}" data-pestana>{T("Cancelar")}</a>'
            f'<button type="submit" name="accion" value="guardar" form="edit-form">{T("Guardar")}</button>' if editing else
            f'<a class="button" href="?editar=1" data-pestana>{T("Editar")}</a>' if can_edit else "")
    library = f'<a class="button button-secondary" href="/w/{esc(name)}/f/{line}/biblioteca">{T("Guardar en la biblioteca")}</a>' if can_edit and not editing else ""
    return f'{assistant}<a class="button button-secondary" href="/w/{esc(name)}/reporte">{ico("download")}{T("Reporte")}</a>{step}{library}'


EVIDENCE_FILES_MAX = 5  # the artifact and up to four scripts of the command


EVIDENCE_SCRIPTS_MAX = EVIDENCE_FILES_MAX - 1


SCRIPT_WORD = re.compile(r"(?<![A-Za-z0-9._/$~-])(?:\./)?scripts((?:/[A-Za-z0-9._-]{1,120}){1,4})(?![A-Za-z0-9._/-])")


def command_scripts(command: str) -> tuple[list[tuple[str, ...]], int]:
    """The `scripts/…` paths the command names, in order and without repeats (at most EVIDENCE_SCRIPTS_MAX), and how many
    more it names. A word with a `.` or `..` component is dropped whole, never cut to a prefix (REQ-RPT-086)."""
    found: list[tuple[str, ...]] = []
    for match in SCRIPT_WORD.finditer(command):
        parts = ("scripts", *match[1].split("/")[1:])
        if not ({".", ".."} & set(parts)) and parts not in found:
            found.append(parts)
    return found[:EVIDENCE_SCRIPTS_MAX], max(0, len(found) - EVIDENCE_SCRIPTS_MAX)


EVIDENCE_INLINE_MAX = 64 * 1024  # D1: text up to this size is shown in the finding's page; larger files only in their own view


EVIDENCE_VIEW_MAX = 2 * 2**20  # D5: bytes shown in the own view


EVIDENCE_FILE_MAX = 256 * 1024  # D5: per file in the page


EVIDENCE_PAGE_MAX = 2**20  # D5: per page


EVIDENCE_SNIFF = 8192


EVIDENCE_TOOLBOX_OWNER = 0  # REQ-RPT-088: the rootful toolbox writes as root; accepted by these two reads (and, in findings.py, by the --…-file readers and the confirm check)


EVIDENCE_NOTICE = "Contenido escrito por el modelo o traído del objetivo: no confiable. Se muestra, no se ejecuta."


EVIDENCE_UNREADABLE = "no se pudo abrir dentro del workspace"


EVIDENCE_CONTROL = "archivo de control: no es evidencia"


EVIDENCE_MAGIC = ((b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"%PDF-", "PDF"), (b"PK\x03\x04", "ZIP"),
                  (b"\x1f\x8b", "gzip"), (b"\x7fELF", "ELF"), (b"MZ", "PE (Windows)"), (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\xa1\xb2\xc3\xd4", "pcap"),
                  (b"\x0a\x0d\x0d\x0a", "pcapng"), (b"SQLite format 3\x00", "SQLite"))


@dataclass(frozen=True)
class EvidenceFile:
    role: str  # «Artefacto» or «Script»
    shown: str  # the path as the row names it, escaped when drawn
    parts: tuple[str, ...]
    problem: str = ""  # set when the path itself is refused, before any system call


@dataclass(frozen=True)
class Evidence:
    size: int = 0
    sha256: str | None = None  # None: over _core.LEDGER_MAX_BYTES, not hashed
    head: bytes = b""
    nlink: int = 1
    problem: str = ""


def evidence_files(row: dict) -> tuple[list[EvidenceFile | None], int]:
    """The fixed list of a row: [0] the artifact (None without one), then the scripts of the command. The page and the view
    compute it the same way, so `k` means the same file in both (REQ-RPT-086)."""
    command, artifact, _ = evidence_parts(row)
    files: list[EvidenceFile | None] = [None]
    if present(artifact):
        parts = Path(artifact).parts  # as REQ-LED-012: the same file the quote was checked in
        try:
            artifact.encode("utf-8")
            bad = not parts or Path(artifact).is_absolute() or ".." in parts or "\x00" in artifact
        except UnicodeEncodeError:
            bad = True
        files[0] = EvidenceFile("Artefacto", artifact, parts, EVIDENCE_UNREADABLE if bad else "")
    scripts, more = command_scripts(command)
    files += [EvidenceFile("Script", "/".join(parts), parts) for parts in scripts if files[0] is None or parts != files[0].parts]
    return files, more


def _pread_head(fd: int, keep: int) -> bytes:
    chunks, offset = [], 0
    while offset < keep and (chunk := os.pread(fd, min(2**20, keep - offset), offset)):
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


def read_evidence(ledger: Path, parts: tuple[str, ...], keep: int) -> Evidence:
    """Open one evidence file read-only, as REQ-LED-012/016 do (control files by name and by inode, web_open without links,
    regular files only), with O_NOATIME when the file is the process's and uid 0 as one more owner (REQ-RPT-088): its size,
    its sha256 (up to _core.LEDGER_MAX_BYTES) and its first `keep` bytes. Never writes, never raises."""
    try:
        refuse_control_artifact(ledger, "/".join(parts))
    except Refusal:
        return Evidence(problem=EVIDENCE_CONTROL)
    try:
        try:
            fd = io_safe.web_open(ledger.parent, parts, os.O_RDONLY | os.O_NOATIME, read_owner=EVIDENCE_TOOLBOX_OWNER)
        except PermissionError:  # O_NOATIME needs the file to be the process's (a root file of the toolbox): read it anyway
            fd = io_safe.web_open(ledger.parent, parts, os.O_RDONLY, read_owner=EVIDENCE_TOOLBOX_OWNER)
    except (Refusal, OSError, ValueError):
        return Evidence(problem=EVIDENCE_UNREADABLE)
    try:
        info = os.fstat(fd)
        if _control_identity(info) in _control_files(ledger):
            return Evidence(problem=EVIDENCE_CONTROL)
        if info.st_size > _core.LEDGER_MAX_BYTES:
            return Evidence(info.st_size, None, _pread_head(fd, keep), info.st_nlink)
        digest, head, offset = hashlib.sha256(), [], 0
        while offset <= _core.LEDGER_MAX_BYTES and (chunk := os.pread(fd, min(2**20, _core.LEDGER_MAX_BYTES + 1 - offset), offset)):
            digest.update(chunk)
            if offset < keep:
                head.append(chunk[:keep - offset])
            offset += len(chunk)
        return Evidence(offset, digest.hexdigest() if offset <= _core.LEDGER_MAX_BYTES else None, b"".join(head), info.st_nlink)
    except OSError:
        return Evidence(problem=EVIDENCE_UNREADABLE)
    finally:
        os.close(fd)


def evidence_kind(head: bytes) -> str:
    """"" for text; for a binary, a label from the fixed table of signatures (never bytes of the file). Binary: a NUL in the
    first 8 KiB, or more than 1/32 of them invalid UTF-8 (a character cut by the window does not count)."""
    sniff = head[:EVIDENCE_SNIFF]
    decoded = codecs.getincrementaldecoder("utf-8")("surrogateescape").decode(sniff, final=False)
    if b"\x00" in sniff or sum("\udc80" <= c <= "\udcff" for c in decoded) * 32 > len(sniff):
        return next((label for magic, label in EVIDENCE_MAGIC if sniff.startswith(magic)), "tipo desconocido")
    return ""


def evidence_text(head: bytes, whole: bool) -> str:
    """Text of a file for a <pre>: UTF-8 with replacement, CRLF as LF, a character cut at the end dropped; escaped by `esc`."""
    return codecs.getincrementaldecoder("utf-8")("replace").decode(head, final=whole).replace("\r\n", "\n")


def evidence_sha(k: int, ev: Evidence, row: dict) -> str:
    if ev.sha256 is None:
        return f'<p>{T("sha256: más de {n} MiB, sin sha256", n=_core.LEDGER_MAX_BYTES >> 20)}</p>'
    note = ""
    recorded = row.get("evidence", {}).get("artifact_sha256") if k == 0 and isinstance(row.get("evidence"), dict) else None
    if recorded is not None:
        note = " · " + (T("coincide con el confirmado") if recorded == ev.sha256 else T("cambió desde que se confirmó")
                        if isinstance(recorded, str) and SHA_RE.fullmatch(recorded) else T("sha256 registrado no válido"))
    return f"<p>sha256 <code>{ev.sha256}</code>{note}</p>"


def evidence_body(name: str, line: int, k: int, item: EvidenceFile, ev: Evidence, row: dict, view: bool) -> str:
    """What one file shows: a problem; or its sha256, the fixed notice and, by D1/D2/D3, its text, a link or «binario»."""
    if ev.problem:
        return f'<p class="notice" role="note">{T(ev.problem)}</p>'
    link = f"/w/{esc(name)}/f/{line}/evidencia/{k}"
    kind = evidence_kind(ev.head)
    sensitive = item.parts[0].lower() == "loot" or ev.nlink > 1
    if kind:
        content = f'<p>{T("binario · {kind}: no se muestra el contenido", kind=T(kind))}</p>'
    elif not view and sensitive:
        content = f'<p><a href="{link}">{T("Mostrar contenido (puede tener credenciales)")}</a></p>'
    elif not view and ev.size > EVIDENCE_INLINE_MAX:
        content = f'<p><a href="{link}">{T("Ver contenido completo ({size} bytes)", size=ev.size)}</a></p>'
    else:
        whole = len(ev.head) >= ev.size
        cut = "" if whole else ('<p class="notice" role="note">'
                                + T("Se muestran {shown} de {size} bytes (faltan {missing}).", shown=len(ev.head), size=ev.size, missing=ev.size - len(ev.head)) + "</p>")
        content = f"{cut}<pre>{esc(evidence_text(ev.head, whole))}</pre>"
    return f'{evidence_sha(k, ev, row)}<p class="notice" role="note">{T(EVIDENCE_NOTICE)}</p>{content}'


def evidence_files_section(name: str, line: int, row: dict, ledger: Path) -> str:
    """The artifact and the scripts of a finding's page, each folded in a <details>; the bytes of a `loot/` file are hashed, never kept for the page."""
    files, more = evidence_files(row)
    blocks = []
    for k, item in enumerate(files):
        if item is None:
            continue
        loot = item.parts[0].lower() == "loot" if item.parts else False
        ev = Evidence(problem=item.problem) if item.problem else read_evidence(ledger, item.parts, 0 if loot else EVIDENCE_INLINE_MAX)
        size = "" if ev.problem else f" · {ev.size} bytes"
        blocks.append(f'<details class="literal"><summary>{T(item.role)} · <code>{esc(item.shown)}</code>{size}</summary>'
                      f'{evidence_body(name, line, k, item, ev, row, False)}</details>')
    if more:
        hidden = (T("{n} scripts más en el comando no se muestran.", n=more) if more > 1
                  else T("{n} script más en el comando no se muestran.", n=more))
        blocks.append(f'<p class="notice" role="note">{hidden}</p>')
    return "".join(blocks)


def evidence_view(ctx: Ctx, name: str, line: int, k: int, headers: dict[str, str]) -> Response:
    """GET /w/<ws>/f/<n>/evidencia/<k>: one file of the row, up to EVIDENCE_VIEW_MAX, read-only; anything that is not a file
    of this row is the fixed 404 (REQ-RPT-086)."""
    if headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return fixed(403, ctx)
    row = dict(_core.read_ledger(ctx.root, name).rows).get(line)
    files = evidence_files(row)[0] if isinstance(row, dict) else []
    item = files[k] if k < len(files) else None
    if item is None:
        return fixed(404, ctx)
    ledger = ctx.root / "engagements" / name / "findings.jsonl"
    ev = Evidence(problem=item.problem) if item.problem else read_evidence(ledger, item.parts, EVIDENCE_VIEW_MAX)
    size = "" if ev.problem else f" · {ev.size} bytes"
    body = (f'<div class="detail"><a class="back-link" href="/w/{esc(name)}/f/{line}#evidencia">{ico("left")}{T("Volver al hallazgo")}</a>'
            f'<h1>{T(item.role)} · <code>{esc(item.shown)}</code>{size}</h1>{evidence_body(name, line, k, item, ev, row, True)}</div>')
    return page(ctx, T("Evidencia · {name}", name=name), [("Workspaces", "/"), (name, f"/w/{name}/"), (T("Hallazgo"), f"/w/{name}/f/{line}"), (T("Evidencia"), None)],
                body, workspace=name)
