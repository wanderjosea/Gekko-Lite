"""SysReptor→library planning for 065b: strict parse, count, validate, guard. Writes nothing (spec 065 AC7).

Pure layer: no I/O, no lock, no storage. The one caller that writes is `findings_web_pkg.library_import`,
which delegates every write and every lock to `findings_pkg.library.save_library_many` (065a)."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from findings_pkg import library as _library
from findings_pkg.branding import _unique_object
from findings_pkg.io_safe import Refusal
from findings_pkg.ledger import _finite_float, _reject_constant

IMPORT_MAX_BYTES = 4 * 2**20
IMPORT_ERRORS_SHOWN = 20  # AC7: the notice shows at most 20 of the failed templates
IMPORT_TITLE_CLIP = 40  # AC7: the shown title is cut to 40 characters (escaping is the view's job)
_MAX_DEPTH = 64

# The closed equivalence table of spec 065 §Importar. `summary`, `description`, CVSS and CWE stay
# unmapped: 065b plan §1 requires a versioned real export for them and a synthetic fixture never unlocks a mapping.
APPROVED_FIELDS = {"title": "title", "impact": "impact", "recommendation": "remediation", "references": "references"}

# The closed, plain-language motives an import rejection may say. Guard classes come from `library_guard`
# verbatim; a row never carries the matched piece, only its class (spec 065 §Importar, plan §2).
REASON_NO_TEMPLATE = "no es una plantilla con traducciones"
REASON_NO_MAIN = "no trae la traducción principal"
REASON_MANY_MAIN = "trae más de una traducción principal"
REASON_NO_TITLE = "no tiene un título válido"
REASON_REFS = "las referencias no son una lista de textos"
REASON_CONTROL = "carácter de control"
REASON_SIZE = "la entrada pasa del tamaño máximo"
REASON_SEVERITY = "la severidad no coincide con el vector"
REASON_CVSS = "sólo se admite CVSS base 3.1 o 4.0"
REASON_FIELD = "un campo no pasa las reglas de la biblioteca"
REASON_DUPLICATE = "el título se repite en el archivo"
REASON_EXISTS = "el título ya está en la biblioteca"
REASON_CAPACITY = "el archivo trae más plantillas que el cupo libre de la biblioteca"
REASON_FILE = "el archivo no es JSON válido"
REASONS = frozenset({REASON_NO_TEMPLATE, REASON_NO_MAIN, REASON_MANY_MAIN, REASON_NO_TITLE, REASON_REFS,
                     REASON_CONTROL, REASON_SIZE, REASON_SEVERITY, REASON_CVSS, REASON_FIELD,
                     REASON_DUPLICATE, REASON_EXISTS, REASON_CAPACITY, REASON_FILE})


def _check_depth(value, depth=0):
    if not isinstance(value, (dict, list)):
        return
    if depth >= _MAX_DEPTH:
        raise ValueError("anidamiento excesivo")
    for child in value.values() if isinstance(value, dict) else value:
        _check_depth(child, depth + 1)


def parse_sysreptor(raw: bytes) -> list:
    """Return untrusted rows so the caller can check capacity before inspecting any template."""
    if len(raw) > IMPORT_MAX_BYTES:
        raise ValueError("archivo de más de 4 MiB")
    try:
        root = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant, parse_float=_finite_float)
    except RecursionError:
        raise ValueError("anidamiento excesivo") from None
    except ValueError:
        raise ValueError("JSON o UTF-8 inválido") from None
    _check_depth(root)
    if isinstance(root, dict):
        return [root]
    if not isinstance(root, list):
        raise ValueError("se esperaba una plantilla o una lista")
    return root


def template_translations(template: object) -> list[tuple[bool, dict]]:
    """Keep only structural flags and approved source fields, without choosing a translation."""
    if not isinstance(template, dict) or not isinstance(template.get("translations"), list):
        raise ValueError("se esperaba una lista de traducciones")
    translations = []
    for tr in template["translations"]:
        if not isinstance(tr, dict) or type(tr.get("is_main")) is not bool or not isinstance(tr.get("data"), dict):
            raise ValueError("estructura de traducción inválida")
        data = tr["data"]
        fields = {}
        for key in ("title", "impact", "recommendation"):
            if key in data:
                if not isinstance(data[key], str):
                    raise ValueError(f"{key} debe ser texto")
                fields[key] = data[key]
        if "references" in data:
            refs = data["references"]
            if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
                raise ValueError("references debe ser una lista de textos")
            fields["references"] = refs
        translations.append((tr["is_main"], fields))
    return translations


class ImportRefusal(Refusal):
    """A closed import refusal. `kind` is one of: invalid_file · capacity · invalid_rows · library_full ·
    duplicate_title · lot_refused · write_failed · rollback_incomplete · library_unreadable, plus every
    `library` storage kind it passes through (`not_regular`, `library_in_repo`, `too_large`). It is a `Refusal`,
    so a `SystemExit`: callers MUST name it explicitly, `except Exception` does not catch it.

    `notices` are the notices the request already had in hand—the ones the library load produced and the ones
    the common guard produced (P5: an import never swallows them). They are the strings of 065a verbatim,
    deduplicated, never built here, and never carry a matched piece, a title, a path or a scope name."""

    def __init__(self, kind: str, message: str = "", *, rows: Iterable["RowFailure"] = (), total: int = 0,
                 remaining: int | None = None, notices: Iterable[str] = ()):
        super().__init__(kind, message)
        self.rows = tuple(rows)
        self.total = total  # how many templates failed in total (AC7 says the total, shows 20)
        self.remaining = remaining  # entries of this file left in the library when a rollback failed
        self.notices = tuple(notices)

    def __repr__(self) -> str:
        return (f"ImportRefusal(kind={self.kind!r}, rows={len(self.rows)}, total={self.total},"
                f" remaining={self.remaining}, notices={len(self.notices)})")


@dataclass(frozen=True)
class RowFailure:
    """One failed template: its 1-based number in the file, its title already cut to 40 characters (raw,
    never escaped here — the view escapes) and the motive: a closed phrase above or a guard class."""
    index: int
    title: str
    reason: str


def _main_fields(row: object) -> dict:
    """The fields of the one main translation, or a closed refusal. Types are already fixed by
    `template_translations`: a text field is a string, `references` is a list of strings, `is_main` is a bool."""
    translations = template_translations(row)
    mains = [fields for is_main, fields in translations if is_main]
    if not mains:
        raise ImportRefusal("invalid_rows", REASON_NO_MAIN)
    if len(mains) > 1:
        raise ImportRefusal("invalid_rows", REASON_MANY_MAIN)
    return mains[0]


def _mapped_fields(fields: dict) -> dict:
    """Approved equivalences only; an unknown or pending `data` key is ignored, never passed through."""
    values = {APPROVED_FIELDS[key]: value for key, value in fields.items() if key in APPROVED_FIELDS}
    if not values.get("references"):
        values.pop("references", None)  # an empty list is an absent field, as in the form of 065a
    return values


def _clip_title(row: object) -> str:
    try:
        mains = [fields for is_main, fields in template_translations(row) if is_main]
    except (ValueError, ImportRefusal):
        return ""
    title = mains[0].get("title") if len(mains) == 1 else None
    return title[:IMPORT_TITLE_CLIP] if isinstance(title, str) else ""


def _closed_reason(error: Refusal) -> str:
    """A plain motive for a refusal of the frozen validators. Anchored on their fixed wording, tested verbatim;
    never the message itself, which quotes a value."""
    message = str(error)
    if "caracteres de control" in message:
        return REASON_CONTROL
    if message.startswith("title debe ser"):
        return REASON_NO_TITLE
    if "el tamaño máximo" in message:
        return REASON_SIZE
    if "no coincide con severity" in message:
        return REASON_SEVERITY
    if "references" in message:
        return REASON_REFS
    if "cvss_vector" in message and "empezar por" in message:
        return REASON_CVSS
    return REASON_FIELD


def _scan_reason(values: dict, scan: Callable[[str], object], notices: list[str] | None = None) -> str | None:
    """The first guard class hit by any field of the entry. The matched piece never leaves here: AC7 wants the
    class only, and the plan forbids naming the scope that matched. The guard's own notices (`warnings`, the
    wording of 065a) are collected in `notices` when the caller passed a list (P5): a warning of the guard
    survives the import, on success and on the failures that ran a scan."""
    for value in values.values():
        for item in value if isinstance(value, list) else (value,):
            result = scan(item)
            if notices is not None:
                notices.extend(result.warnings)
            matches = tuple(result.matches)
            if matches:
                return matches[0][0]
    return None


def plan_row(row: object, *, titles: frozenset[str], seen: set[str], scan: Callable[[str], object],
             notices: list[str] | None = None) -> tuple[dict | None, str | None]:
    """(entry, None) for a valid row, (None, motive) for a rejected one. Validates and guards: never writes,
    never takes a lock. `titles` are the normalized titles on disk, `seen` accumulates the batch's own."""
    try:
        fields = _main_fields(row)
    except ValueError:
        return None, REASON_NO_TEMPLATE
    except ImportRefusal as refusal:
        return None, str(refusal)
    values = _mapped_fields(fields)
    title = values.get("title")
    if not isinstance(title, str):
        return None, REASON_NO_TITLE
    key = _library._title_key(title)
    if key in seen:
        return None, REASON_DUPLICATE
    if key in titles:
        return None, REASON_EXISTS
    try:
        values = _library.validate_entry(values)  # the same rules as a hand-saved entry: closed list, fields, band
    except Refusal as error:
        return None, _closed_reason(error)
    raw = json.dumps(values, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
    if len(raw.encode("utf-8")) > _library.LIBRARY_ENTRY_MAX:
        return None, REASON_SIZE
    reason = _scan_reason(values, scan, notices)
    if reason is not None:
        return None, reason
    seen.add(key)
    return values, None


def dedup_notices(notes: Iterable[str]) -> tuple[str, ...]:
    """The notices of one request in order, without repeats: the same collapse `library_views._guard` does,
    so the import and the forms of 065a show the same strings."""
    return tuple(dict.fromkeys(notes))


def plan_batch(rows: Iterable[object], *, capacity: int, titles: frozenset[str],
               scan: Callable[[str], object], notices: list[str] | None = None) -> list[dict]:
    """The whole file as library entries, in file order, all-or-nothing.

    Cost first (65-7): the count against the free capacity is answered before any template is validated,
    guarded or written. Then every row is validated and guarded. Any failure answers `invalid_rows` with the
    total and at most `IMPORT_ERRORS_SHOWN` rows, and nothing is returned to write. `notices` is the caller's
    accumulator: the guard notices gathered along the way land there, and ride on the refusal (P5)."""
    try:
        batch = list(rows)
    except TypeError:
        raise ImportRefusal("invalid_file", REASON_FILE) from None
    if len(batch) > capacity:
        raise ImportRefusal("capacity", REASON_CAPACITY, notices=dedup_notices(notices or ()))
    entries, failures, seen = [], [], set()
    for index, row in enumerate(batch, start=1):
        values, reason = plan_row(row, titles=titles, seen=seen, scan=scan, notices=notices)
        if reason is None:
            entries.append(values)
        else:
            failures.append(RowFailure(index, _clip_title(row), reason))
    if failures:
        raise ImportRefusal("invalid_rows", rows=failures[:IMPORT_ERRORS_SHOWN], total=len(failures),
                            notices=dedup_notices(notices or ()))
    return entries
