#!/usr/bin/env python3
"""Gekko findings ledger — the auditable spine linking every finding to its evidence.

Local PostgreSQL per workspace, with an auditable history, is the only active write path:
writes without PostgreSQL fail closed with `postgresql_required` (activation/migration at the
092 workspace creation or from Reportes). engagements/<eng>/findings.jsonl (gitignored — live
loot never leaves the repo) is only a legacy read/migration source. Optional cvss_vector (CVSS 3.1 or 4.0 Base, derives cvss)
and cvss_justification live on the row; operator comments live apart, in .gekko-web/ beside it. Each row is one finding:

  id        auto   F-0001
  title     str    one line
  severity  info | low | medium | high | critical
  status    hypothesis | triaged | confirmed | needs_validation | refuted | remediated   (verifier flips; triage gate runs before confirm;
            remediated = fixed and re-tested: only from confirmed, with a retest note;
            refuted needs a refutation note)
  retest    str    only on remediated: what was re-tested after the fix and with what result
  refutation str   only on refuted: what was tested and what came out (never rendered in reports)
  blocker   str    only on needs_validation: the exact fact the operator must
                   observe to resolve it (sandbox/paste-back reality)
  target    str    the authorized in-scope asset this is about
  evidence  {command, artifact, output, quote} how it was proven; artifact is a
                                                PATH, not inlined secrets; quote is a verbatim
                                                excerpt of it, and `confirmed` is refused
                                                unless it appears in that file (REQ-LED-012,
                                                which then records its artifact_sha256)
  summary / impact / remediation   str   optional, free text
  cvss      number optional, 0.0-10.0
  cwe       str    optional, CWE-<digits>
  cve       str    optional, CVE-<4 digits>-<4+ digits>
  repro     [str]  ordered steps
  kb        [str]  related kb slugs
  derived_from str optional, the id of the finding this one was only possible because of (REQ-LED-014):
                   it exists once in this ledger, is not the row itself and closes no cycle
  technique str    optional, name of a kb/techniques/ entry without .md (REQ-LED-015); the form is checked, not the KB
  created / updated  ISO-8601 UTC

The report is a *projection* of this file (`render`), not a hand-assembled doc —
that is what makes "every finding traceable to a command/artifact" mechanical
instead of a promise. finding-analyzer/exploit-developer `add` hypotheses;
finding-verifier's verdict drives `set`; report-writer `render`s the confirmed.
"""
from __future__ import annotations
import argparse, base64, binascii, contextlib, errno, fcntl, hashlib, json, math, os, re, secrets, stat, struct, sys, time, unicodedata, zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic as _monotonic
from typing import NamedTuple

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from findings_pkg import branding, cut, images, io_safe, media, report
from findings_pkg import ledger as _ledger
from findings_pkg.io_safe import (
    COMMENTS_PARTS, FIELD_FILE_MAX_BYTES, GALLERY_INDEX, IMAGE_EXT, LEDGER_MAX_BYTES,
    OwnerRefusal, Refusal, SHA_RE, _CONTROL_DIRS, _CONTROL_ROOT_FILES, _LINE_BREAKS,
    _NO_CONTROL, _WRITE_FLAGS, _blank, _control_files, _control_identity, _control_message,
    _hand_over, _oneline, _open_last, _read_all, _read_regular, _t, _terminal, _web_parent,
    _write_all, owner_ok, refuse_control_artifact, replace_file, web_open, web_unlink,
)
from findings_pkg.images import (
    GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_LIVE, GALLERY_MAX_PIXELS, GALLERY_MAX_SIDE,
    IMAGE_MAX_BYTES, IMAGE_MAX_SIDE, IMAGE_TYPES, Prepared, ROW_MAX_IMAGES,
    UPLOAD_MAX_FILES, _PNG_SIGNATURE, _image_refusal, _jpeg_image, _jpeg_table_counts,
    _png_image, image_name, prepare_images, strip_image_metadata, validate_image,
)
from findings_pkg.ledger import (
    CVSS_METRICS, CVSS_PREFIX, CVSS_VECTOR_MAX, DERIVED_FROM_MAX, DROPPABLE_FIELDS,
    EDIT_FIELDS, FORMAT_FIELDS, NARRATIVE_FIELDS, REFERENCES_MAX, REFERENCE_MAX_CHARS,
    REMEDIATION_TERMS, SEVERITIES, STATUSES, TECHNIQUE_MAX, TECHNIQUE_RE, TEXT_FIELDS,
    _CVSS_BANDS, _CVSS_WEIGHTS, _QUOTE_WS, _default_acl, _finite_float, _items, _load,
    _locked, _next_id, _now, _optional_fields, _quote_confirm_check, _reject_constant,
    _read_screenshot_file, _prepare_cli_screenshots, _resolve_field_files, _save, _scan, _scan_bytes, cmd_add, cmd_counts, cmd_history, cmd_list, cmd_recover_effects, cmd_set, cvss31,
    cvss_base, cvss_check, derived_from_check, fingerprint, read_field_file, roundup, set_fields,
    set_row, validate_derived_from, validate_field, validate_references,
    validate_remediation_term, validate_technique,
)
from findings_pkg.media import (
    attach_row_images,
    COMMENTS_MAX_BYTES, COMMENT_CHANNELS, COMMENT_ID, COMMENT_MAX_BYTES, Entry,
    GALLERY_INDEX_MAX_BYTES, Gallery, PIE_MAX, _ALTA_KEYS, _BAJA_KEYS, _BAJA_OPTIONAL,
    _GALLERY_TIME, _append_index, _apply_comment_event, _check_channel, _comment_append,
    _comment_images, _comment_text, _fold_comments, _fold_gallery, _live_comment,
    _read_file, _read_index, _store_images, cmd_comment_add, cmd_comment_delete,
    cmd_comment_edit, cmd_comment_list, comment_add, comment_delete, comment_edit,
    comments_path, delete_stamp, gallery_delete, gallery_upload, read_comments,
    read_comments_state, read_gallery, read_image, row_shots, set_evidence, shot_pie,
    validate_comment,
)
from findings_pkg.branding import (
    ACCENTS, ACCENT_PROPIO, BRAND_DIR, BRAND_FILE_MAX, BUILTIN, CHOICE_MAX, CHOICE_PARTS, COLOR_RE,
    CLIENT_LOGO_PARTS, DEFAULT_TEMPLATE, DOC, DRAFT_FIELDS, DRAFT_FIELD_MAX, DRAFT_KEYS,
    DRAFT_MAX_BYTES, DRAFT_MAX_KEYS, EXTRA_MAX, MARCAS_MAX, MARCA_ID, Marca, ONE_LINE,
    PAPELES, Plantilla, POSICIONES, REPORT_IMAGES_MAX_BYTES, RUNNING_DEFAULT, SIZE_DEFAULT, TABLE_MAX_COLS,
    TABLE_MAX_ROWS, TAMANOS, TEMAS, TEMPLATES_DIR, TEMPLATES_MAX, TEMPLATE_MAX_BYTES,
    USER_TEMPLATES_DIR, _COMMON_DRAFT, _CUSTOM_KEY, _EXTRA_FINDING_FIELDS,
    _FINDING_FIELDS, _LABEL_PUNCT, _MARCA_FILE, _PROSE, _SEV, _SLUG, _TEMPLATE_FIELDS,
    _brand_fields, _template_error, _template_map, _unique_object, brand_file_sha,
    brand_root, draft_object, draft_template, effective_brand, has_tables, is_dark_template,
    lists_captures, load_brands, load_templates, loc, parse_editorial_table, pin_template,
    pinned_path, read_pinned, PINNED_DIR, PIN_KEY, read_brand_choice,
    read_client_logo, save_brand, save_brand_choice, save_client_logo, section_keys,
    section_order, uses_grid_card, uses_markdown, validate_brand, validate_draft, validate_template,
    color_problems, label_ok, line_ok, pagina_repetida,  # spec 063b T3: the rules extracted from validate_template, re-exported like ACCENTS
)
from findings_pkg.report import (
    Figure, LABELS, _CODE_SPAN, _MD_CONTROL, _code, _fence, _field, _md_finding,
    _md_short, _md_text, _table_cell, cmd_render, figure_size, included,
    included_captures, render_md, render_report, report_fields, report_figures,
    report_model, size_class,
)


def _add_optional_flags(parser: argparse.ArgumentParser) -> None:
    for name in (*TEXT_FIELDS, "cvss", "cwe", "cvss-justification"):
        parser.add_argument(f"--{name}")
    parser.add_argument("--cve", help="one optional primary CVE ID (use --reference for related IDs)")
    parser.add_argument("--cvss-vector", help="CVSS 3.1 or 4.0 Base vector (derives the score locally)")
    parser.add_argument("--derived-from", help="id of the finding this one was only possible because of (same ledger); replaces any previous one")
    parser.add_argument("--technique", help="kb/techniques/ entry name (no .md) of how this finding was found or exploited; replaces any previous one")
    parser.add_argument("--reference", action="append", help="repeatable external reference (URL or citation, max 20); in `set`, replaces the previous list")
    parser.add_argument("--remediation-term", choices=REMEDIATION_TERMS, help="remediation horizon: short, medium or long")


def _add_screenshot_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--screenshot", action="append", help="repeatable (1..4): workspace-relative PNG/JPEG to attach to the row (e.g. from evidence_shot.py)")
    parser.add_argument("--screenshot-caption", action="append", help="repeatable caption, one per --screenshot (one line, <= 200 chars)")
    parser.add_argument("--screenshot-caption-file", action="append", help="repeatable: read one caption per --screenshot from this workspace file")


def load_selftest() -> None:
    """Define the selftest cases of findings_selftest.py in this module's namespace."""
    # shortcut: executed here, not imported, because the cases rebind this module's globals and read its source; make it an import when they stop
    path = Path(__file__).resolve().with_name("findings_selftest.py")
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), globals())


def run_selftest(a) -> None:
    load_selftest()
    globals()["cmd_selftest"](a)


def main() -> None:
    p = argparse.ArgumentParser(prog="findings.py", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(required=True)

    counts = sub.add_parser("counts", help="read-only aggregate for the local panel")
    counts.set_defaults(fn=cmd_counts)
    counts.add_argument("--ledger", required=True)

    history = sub.add_parser("history", help="read-only change metadata for a finding")
    history.set_defaults(fn=cmd_history)
    history.add_argument("--ledger", required=True)
    history.add_argument("--id", required=True)
    recovery = sub.add_parser("recover-effects", help="resume committed attachment effects in the workspace")
    recovery.set_defaults(fn=cmd_recover_effects)
    recovery.add_argument("--ledger", required=True)

    migration = sub.add_parser("migration", help="check or activate PostgreSQL for a local workspace")
    migrations = migration.add_subparsers(dest="migration_action", required=True)
    for action in ("init", "check", "activate", "status", "backup", "restore"):
        operation = migrations.add_parser(action)
        operation.set_defaults(fn=cut.command)
        operation.add_argument("--root", required=True)
        if action != "init":
            operation.add_argument("--workspace", required=action != "status")
        if action in ("check", "activate"):
            operation.add_argument("--provenance", help="private source-bound provenance manifest")
        if action == "check":
            operation.add_argument("--review", action="store_true", help="bind a preview to this installation and source")
        if action == "activate":
            operation.add_argument("--review", help="opaque reference returned by check --review")
            operation.add_argument("--source", required=True, help="source token returned by migration check")
        if action == "backup":
            operation.add_argument("--destination", required=True, help="new private backup directory")
        if action == "restore":
            operation.add_argument("--archive", required=True, help="private backup directory")

    a = sub.add_parser("add", help="append a finding")
    a.set_defaults(fn=cmd_add)
    a.add_argument("--request-id", help="reuse the same PostgreSQL request key only for a retry")
    a.add_argument("--ledger", required=True)
    a.add_argument("--title", required=True)
    a.add_argument("--severity", required=True, choices=SEVERITIES)
    a.add_argument("--status", default="hypothesis", choices=STATUSES)
    a.add_argument("--target", required=True)
    a.add_argument("--command", default="", help="reproducible command; use placeholders/env vars, never a live secret")
    a.add_argument("--artifact", default="", help="PATH to evidence, never inline secrets")
    a.add_argument("--quote", help="verbatim excerpt of the artifact that proves the finding; REQUIRED to set status=confirmed")
    a.add_argument("--output", default="", help="short proof excerpt, redacted of secrets/PII")
    a.add_argument("--command-file", help="read --command from this workspace file; keeps shell metacharacters off the command line so the guard passes it (spec 044)")
    a.add_argument("--output-file", help="read --output from this workspace file (spec 044)")
    a.add_argument("--quote-file", help="read --quote from this workspace file (spec 044)")
    a.add_argument("--repro", action="append", help="repeatable; one step per flag")
    a.add_argument("--kb", action="append", help="repeatable; related kb slug")
    _add_optional_flags(a)
    _add_screenshot_flags(a)

    s = sub.add_parser("set", help="update status/artifact of a finding")
    s.add_argument("--request-id", help="reuse the same PostgreSQL request key only for a retry")
    s.set_defaults(fn=cmd_set)
    s.add_argument("--ledger", required=True)
    s.add_argument("--id", required=True)
    s.add_argument("--expect", help="expected row fingerprint from list --expect; required on active PostgreSQL")
    s.add_argument("--status", choices=STATUSES)
    s.add_argument("--artifact")
    s.add_argument("--quote", help="verbatim excerpt of the artifact that proves the finding; REQUIRED to set status=confirmed")
    s.add_argument("--corroboration", help="the independent second signal that agrees; REQUIRED to set status=confirmed (style.md)")
    s.add_argument("--blocker", help="the exact fact the operator must observe; REQUIRED to set status=needs_validation")
    s.add_argument("--retest", help="what was re-tested after the fix and with what result; REQUIRED to set status=remediated")
    s.add_argument("--refutation", help="what was tested and what came out; REQUIRED to set status=refuted")
    s.add_argument("--quote-file", help="read --quote from this workspace file; keeps shell metacharacters off the command line so the guard passes it (spec 044)")
    s.add_argument("--corroboration-file", help="read --corroboration from this workspace file (spec 044)")
    _add_optional_flags(s)
    _add_screenshot_flags(s)

    l = sub.add_parser("list", help="one line per finding")
    l.set_defaults(fn=cmd_list)
    l.add_argument("--ledger", required=True)
    l.add_argument("--status", choices=STATUSES)
    l.add_argument("--expect", action="store_true", help="include row fingerprint for set --expect")

    r = sub.add_parser("render", help="markdown projection (confirmed only unless --all)")
    r.set_defaults(fn=cmd_render)
    r.add_argument("--ledger", required=True)
    r.add_argument("--all", action="store_true")
    r.add_argument("--lang", choices=("en", "es"), default="en")
    r.add_argument("--tipo", help="report template name (default: the plain projection)")
    r.add_argument("--workspace", help="name shown in the report eyebrow (default: the ledger's folder when it is engagements/<codename>/, else none)")
    r.add_argument("--borrador", help="operator draft JSON (needs --tipo)")

    c = sub.add_parser("comment", help="operator comments on a finding: append-only, never part of the report")
    comment_sub = c.add_subparsers(required=True)
    ca = comment_sub.add_parser("add", help="comment on a finding; prints the comment id")
    ca.set_defaults(fn=cmd_comment_add)
    ca.add_argument("--id", required=True, help="the finding id")
    ca.add_argument("--text", required=True)
    ce = comment_sub.add_parser("edit", help="replace the text of a comment")
    ce.set_defaults(fn=cmd_comment_edit)
    ce.add_argument("--comment", required=True)
    ce.add_argument("--text", required=True)
    cd = comment_sub.add_parser("delete", help="hide a comment (its text stays in the file)")
    cd.set_defaults(fn=cmd_comment_delete)
    cd.add_argument("--comment", required=True)
    cl = comment_sub.add_parser("list", help="one line per live comment")
    cl.set_defaults(fn=cmd_comment_list)
    cl.add_argument("--id")
    for comment_parser in (ca, ce, cd, cl):
        comment_parser.add_argument("--ledger", required=True)

    sub.add_parser("selftest", help="run built-in asserts").set_defaults(fn=run_selftest)

    args = p.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")  # a lone surrogate in a row must not crash the printer
    try:
        if args.fn in (cmd_add, cmd_set, cmd_recover_effects, cmd_comment_add, cmd_comment_edit, cmd_comment_delete):
            _ledger.check_cli_coord_state(Path(args.ledger), verify_live=args.fn in (cmd_comment_add, cmd_comment_edit, cmd_comment_delete))
        args.fn(args)
    except SystemExit as stop:  # a refusal may quote ledger text: the terminal gets it without control characters
        if isinstance(stop.code, str):
            raise SystemExit("\n".join(_terminal(line) for line in stop.code.split("\n"))) from None
        raise


if __name__ == "__main__":
    main()
