"""065b: the one caller that turns a SysReptor file into library entries (spec 065 AC7).

Order of spec 065b plan §1, enforced here: byte cap → strict parse → count against the free capacity →
validate every row and run the guard (all of it with no lock held) → one `save_library_many` call, which
takes 065a's directory lock and re-reads the library under it. This module never writes, never locks and
never touches the ledger or the retention trail."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from findings_pkg import library as _library
from findings_pkg import sysreptor_import as _sysreptor
from findings_pkg.io_safe import Refusal
from findings_web_pkg import library_guard

# The frozen wording of `library_rollback` in 065a, anchored to take back the real count it reports.
_ROLLBACK_RESIDUAL = re.compile(r"No se pudo revertir el lote; quedan (\d{1,10}) entradas del lote\.\Z")

# Kinds answered 422 (nothing was written, the library is as it was) and 409 (an I/O state to report).
# `lot_refused` is the writer's own refusal of the whole lot (065a's `invalid_library`: the serialized entry
# over `LIBRARY_ENTRY_MAX`, an unusable batch, an id/huella pair that is not valid). Same 422 that 065a gives
# for `invalid_library` in `post_entry`: the lot is refused, the library is untouched, no index is invented.
STATUS_422 = frozenset({"invalid_file", "capacity", "invalid_rows", "library_full", "duplicate_title", "lot_refused"})
STATUS_409 = frozenset({"write_failed", "rollback_incomplete", "not_regular", "library_in_repo", "too_large",
                        "library_unreadable"})


def free_capacity(entries: list[dict], notices: list[str]) -> int:
    """Free slots of the library, counting every entry-shaped file: a planted entry that no longer loads
    occupies its slot, so it counts (65-7); a name the module does not use is only counted in the aggregate
    notice and takes no slot."""
    if any("supera" in notice and str(_library.LIBRARY_MAX) in notice for notice in notices):
        return 0  # the directory is over the cap: `load_library` cut the list, no room for any new entry
    invalid = sum(notice.endswith(": entrada no válida") for notice in notices)
    return max(0, _library.LIBRARY_MAX - len(entries) - invalid)


def _residual(error: Refusal) -> int:
    match = _ROLLBACK_RESIDUAL.fullmatch(str(error))
    if not match:
        raise Refusal("library_rollback", "No se pudo revertir el lote.") from error  # frozen wording, never seen
    return int(match[1])


# The writer's text that may reach the operator. `library_in_repo` is 065a's own Spanish guidance, with no path.
# The rest are internal English strings that quote the library's absolute path (`not_regular`, `too_large`) or
# describe an id collision (`stale`): the caller only needs the kind to pick the status, so the text is dropped.
OPERATOR_TEXT = frozenset({"library_in_repo"})


@dataclass(frozen=True)
class ImportReport:
    """What an import left behind for the caller: how many entries were written, and the notices the request
    collected on the way (P5). The notices are the strings of 065a verbatim — the ones `load_library` produced
    and the ones the common guard produced — in order, without repeats, never carrying a matched piece, a title,
    a path or the name of a workspace. They are shown, not stored: this module keeps nothing."""
    count: int
    notices: tuple[str, ...] = field(default=())


def _unreadable(error: BaseException) -> Refusal:
    """A library we cannot read is an I/O state to report (409), never an import that succeeded: the same answer
    065a's handlers give when `load_library` fails. The storage text carries the absolute path, so it never leaves."""
    return _sysreptor.ImportRefusal("library_unreadable")


def _mapped(error: Refusal, notices: tuple[str, ...] = ()) -> Refusal:  # the writer's refusals, with this request's notices
    if error.kind == "library_rollback":
        return _sysreptor.ImportRefusal("rollback_incomplete", remaining=_residual(error), notices=notices)
    if error.kind in ("library_full", "duplicate_title"):  # the recheck under the lock refused the whole lot
        return _sysreptor.ImportRefusal(error.kind, notices=notices)
    if error.kind == "invalid_library":  # the writer refused the lot: size of the serialized entry, batch shape, id/huella
        reason = _sysreptor.REASON_SIZE if "tamaño máximo" in str(error) else _sysreptor.REASON_FIELD
        return _sysreptor.ImportRefusal("lot_refused", reason, notices=notices)
    if error.kind == "stale":  # the random id of a new entry is already on disk
        return _sysreptor.ImportRefusal("write_failed", notices=notices)
    if error.kind in STATUS_422 | STATUS_409:  # not_regular · library_in_repo · too_large
        return _sysreptor.ImportRefusal(error.kind, str(error) if error.kind in OPERATOR_TEXT else "", notices=notices)
    # A kind this release never sees (storage added later, or a call 065a does not make today). Nothing is claimed
    # about the lot: 409 as an I/O state to report, the way 065a's own handlers answer an unknown refusal.
    return _sysreptor.ImportRefusal("write_failed", notices=notices)


def import_sysreptor(root: Path, raw: bytes, workspace: str | None = None) -> ImportReport:
    """Import one file, all-or-nothing. Returns `ImportReport(count, notices)` — the count of entries written and
    the notices the request collected (P5): the library notices of `load_library` first, then the guard's, in
    order and without repeats. The guard is loaded exactly once per request.

    Raises `sysreptor_import.ImportRefusal` — a `SystemExit`, so callers must name it, never `except Exception`:
    `invalid_file` · `capacity` · `invalid_rows` (with `rows`/`total`) · `library_full` · `duplicate_title` ·
    `lot_refused` (422, the writer's `invalid_library` with a closed motive in `str(refusal)`, `rows` empty and
    `total` 0: no index is invented for a refusal that names none) · `write_failed` (409: the lot was written and
    fully rolled back) · `rollback_incomplete` (409 with the real `remaining` count) · `library_unreadable` (409:
    the library on disk cannot be read) · plus the storage kinds of 065a. Every refusal carries `notices`: the
    ones this request had in hand when it stopped. Nothing is written on any refusal, and the file's name is
    never kept, never returned, never reflected."""
    try:
        rows = _sysreptor.parse_sysreptor(raw)
    except ValueError:
        raise _sysreptor.ImportRefusal("invalid_file", _sysreptor.REASON_FILE) from None
    try:
        entries, load_notices = _library.load_library()  # read once per request (65-7)
    except (OSError, Refusal) as error:
        raise _unreadable(error) from error
    notices = list(load_notices)  # the library's own notices ride on the result and on every later refusal
    capacity = free_capacity(entries, load_notices)
    if len(rows) > capacity:  # answered before any template is validated, guarded or written
        raise _sysreptor.ImportRefusal("capacity", _sysreptor.REASON_CAPACITY,
                                       notices=_sysreptor.dedup_notices(notices))
    guard = library_guard.load_guard(root, current_workspace=workspace)  # scopes and terms: one read per request
    scan = lambda value: guard.scan(value, library=True)
    titles = frozenset(_library._title_key(entry["title"]) for entry in entries)
    prepared = _sysreptor.plan_batch(rows, capacity=capacity, titles=titles, scan=scan, notices=notices)
    seen = _sysreptor.dedup_notices(notices)
    try:
        saved = _library.save_library_many(prepared)  # 065a's lock, its recheck under it, its rollback
    except Refusal as error:  # Refusal is SystemExit: named explicitly, `except Exception` never swallows it
        raise _mapped(error, seen) from error
    except (OSError, EOFError, RuntimeError) as error:  # a handled write failure: 065a rolled the lot back
        raise _sysreptor.ImportRefusal("write_failed", notices=seen) from error
    return ImportReport(len(saved), seen)
