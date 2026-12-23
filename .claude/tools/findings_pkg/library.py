"""Validated, per-user store for reusable finding text (spec 065a)."""
from __future__ import annotations

import hashlib, json, os, re, secrets, unicodedata
from datetime import datetime
from pathlib import Path

from findings_pkg import io_safe
from findings_pkg.branding import _unique_object, brand_root
from findings_pkg.io_safe import Refusal, _read_all, replace_file
from findings_pkg.ledger import SEVERITIES, cvss_base, validate_field

LIBRARY_DIR = ("gekko", "hallazgos")
LIBRARY_MAX = 500
LIBRARY_ENTRY_MAX = 64 * 1024
LIBRARY_ID = re.compile(r"[0-9a-f]{16}\.json\Z")
LIBRARY_TEMP = re.compile(r"\.[0-9a-f]{16}\.json\.[0-9a-f]{8}\.tmp\Z")
LIBRARY_FIELDS = ("title", "severity", "summary", "impact", "remediation", "cwe",
                  "cvss_vector", "references", "remediation_term")
_TITLE_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_VALUE_CONTROL = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u061c\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff\\U000e0000-\\U000e007f]")
_REPO = Path(__file__).resolve().parents[3]
RETENTION_DIR = (".gekko-state", "biblioteca")
RETENTION_FIELDS = ("entry_id", "line", "finding_id", "date")
RETENTION_REFUSED = "No se pudo anotar de qué workspace salió esta entrada. No se guardó nada."
RETENTION_ORPHAN = "No se pudo guardar la entrada. El rastro de retención puede haber quedado anotado; no se creó la entrada."
_WORKSPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}")  # findings_web_pkg.core.NAME_RE: this package does not import the web one
_UTC = "%Y-%m-%dT%H:%M:%SZ"


def _reject_constant(_value):
    raise ValueError("nonstandard JSON constant")


def _title_key(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def validate_entry(entry: dict) -> dict:
    if not isinstance(entry, dict) or set(entry) - set(LIBRARY_FIELDS):
        raise Refusal("invalid_library", "la entrada de biblioteca tiene campos no permitidos")
    title = entry.get("title")
    if (not isinstance(title, str) or not 1 <= len(title) <= 200 or not title.strip() or not title.isprintable()
            or any(c in "\r\n\u0085\u2028\u2029" for c in title) or _TITLE_CONTROL.search(title)):
        raise Refusal("invalid_library", "title debe ser una línea imprimible de 1 a 200 caracteres")
    if any(_VALUE_CONTROL.search(v) for k, value in entry.items() if k != "severity"
           for v in (value if k == "references" and isinstance(value, list) else (value,)) if isinstance(v, str)):
        raise Refusal("invalid_library", "la entrada contiene caracteres de control")
    out = {"title": title}
    if "severity" in entry:
        if entry["severity"] not in SEVERITIES:
            raise Refusal("invalid_library", "severity no es una severidad permitida")
        out["severity"] = entry["severity"]
    for name in LIBRARY_FIELDS[2:]:
        if name in entry:
            out[name] = validate_field(name, entry[name])
    if "cvss_vector" in out and "severity" in out and cvss_base(out["cvss_vector"])[2] != out["severity"]:
        raise Refusal("invalid_library", "cvss_vector no coincide con severity")
    return out


def _entry_from_bytes(raw: bytes) -> dict:
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        return validate_entry(obj)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
        raise Refusal("invalid_library", "la entrada no es JSON válido") from error


def _root(root: Path | None) -> Path:
    try:
        return brand_root() if root is None else Path(root).resolve()
    except (OSError, RuntimeError) as error:
        raise Refusal("not_regular", "no se pudo resolver la carpeta de biblioteca") from error


def _directory(root: Path, create: bool = False) -> int:
    if create:
        try:
            os.mkdir(root, 0o700)
        except FileExistsError:
            pass
        except FileNotFoundError as error:
            raise Refusal("not_regular", "no existe la carpeta de configuración") from error
    try:
        return io_safe.web_open(root, LIBRARY_DIR, os.O_RDONLY | os.O_DIRECTORY | (os.O_CREAT if create else 0))
    except FileNotFoundError:
        raise
    except OSError as error:
        raise Refusal("not_regular", "no se pudo abrir la biblioteca") from error


def _read_entry(root: Path, name: str) -> tuple[bytes, os.stat_result]:
    fd = io_safe.web_open(root, (*LIBRARY_DIR, name), os.O_RDONLY)
    try:
        info = os.fstat(fd)
        if info.st_size > LIBRARY_ENTRY_MAX:
            raise Refusal("too_large", "la entrada supera el tamaño máximo")
        raw = _read_all(fd, LIBRARY_ENTRY_MAX)
        return raw, info
    finally:
        os.close(fd)


def _names_after_lock(dir_fd: int) -> list[str]:
    """Enumerate from a fresh open file description after the directory lock is held."""
    snapshot_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        return sorted(n for n in os.listdir(snapshot_fd) if LIBRARY_ID.fullmatch(n))
    finally:
        os.close(snapshot_fd)


def _inside_repo(root: Path) -> bool:
    try:
        (root / Path(*LIBRARY_DIR)).resolve().relative_to(_REPO)
        return True
    except ValueError:
        return False
    except (OSError, RuntimeError) as error:
        raise Refusal("not_regular", "no se pudo resolver la carpeta de biblioteca") from error


def load_library(root: Path | None = None) -> tuple[list[dict], list[str]]:
    """Return valid entries with IDs and safe, ID-only notices; a missing directory is empty and stays absent."""
    directory = _root(root)
    try:
        fd = _directory(directory)
    except FileNotFoundError:
        return [], []
    entries, notices = [], []
    try:
        listed = os.listdir(fd)
        names = sorted(n for n in listed if LIBRARY_ID.fullmatch(n))
        unknown = sum(not LIBRARY_ID.fullmatch(n) and not LIBRARY_TEMP.fullmatch(n) for n in listed)
        if unknown:
            notices.append(f"Se omitieron {unknown} archivos con nombre no reconocido.")
        if len(names) > LIBRARY_MAX:
            names = names[:LIBRARY_MAX]
            notices.append(f"la biblioteca supera {LIBRARY_MAX} entradas")
        for name in names:
            ident = name[:-5]
            try:
                raw, _ = _read_entry(directory, name)
                entries.append({"id": ident, "_expect": hashlib.sha256(raw).hexdigest(), **_entry_from_bytes(raw)})
            except (OSError, Refusal, ValueError, TypeError, RecursionError):
                notices.append(f"{ident}: entrada no válida")
    finally:
        os.close(fd)
    return entries, notices


def _retention_line(workspace, record) -> bytes:
    """The one JSONL line of a closed record, or a refusal that repeats nothing the caller sent."""
    try:
        if (not isinstance(workspace, str) or not _WORKSPACE.fullmatch(workspace) or ".." in workspace or workspace == "none"
                or not isinstance(record, dict) or set(record) != set(RETENTION_FIELDS)
                or not isinstance(record["entry_id"], str) or not re.fullmatch(r"[0-9a-f]{16}", record["entry_id"])
                or type(record["line"]) is not int or not 1 <= record["line"] < 10 ** 10
                or not isinstance(record["finding_id"], str) or not 1 <= len(record["finding_id"]) <= 200
                or not isinstance(record["date"], str)
                or datetime.strptime(record["date"], _UTC).strftime(_UTC) != record["date"]):
            raise ValueError
    except ValueError as error:
        raise Refusal("invalid_retention", RETENTION_REFUSED) from error
    return (json.dumps({name: record[name] for name in RETENTION_FIELDS}, separators=(",", ":")) + "\n").encode("ascii")


def append_retention(root: Path, workspace: str, record: dict) -> None:
    """Add one line to <root>/.gekko-state/biblioteca/<workspace>.jsonl (spec 065, 65-1): append only, never read back,
    replaced or truncated. `root` is the repository root, so the trail stays outside the workspace mount."""
    data = _retention_line(workspace, record)
    try:
        fd = io_safe.web_open(Path(root), (*RETENTION_DIR, workspace + ".jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    except (OSError, Refusal) as error:  # web_open names the host path: the caller gets a fixed text
        raise Refusal("retention_unwritable", RETENTION_REFUSED) from error
    done = 0
    try:
        while done < len(data):
            step = os.write(fd, data[done:])
            if not step:
                raise OSError("short write")
            done += step
    except OSError as error:
        if not done:
            raise Refusal("retention_unwritable", RETENTION_REFUSED) from error
        try:
            os.write(fd, b"\n")  # close the partial line so the next record does not join it
        except OSError:
            pass
        raise Refusal("retention_orphan", RETENTION_ORPHAN) from error
    finally:
        os.close(fd)


def _prepare_batch(entries) -> list[dict]:
    prepared, ids, titles = [], set(), set()
    try:
        source = list(entries)
    except TypeError as error:
        raise Refusal("invalid_library", "el lote de biblioteca no es válido") from error
    for item in source:
        if isinstance(item, dict):
            entry, ident, expect = item, None, "ninguno"
        elif isinstance(item, tuple) and len(item) == 3:
            entry, ident, expect = item
        else:
            raise Refusal("invalid_library", "el lote de biblioteca no es válido")
        values = validate_entry(entry)
        creating = ident is None
        if not creating and (not isinstance(ident, str) or not re.fullmatch(r"[0-9a-f]{16}", ident)
                             or not isinstance(expect, str) or expect == "ninguno"):
            raise Refusal("invalid_library", "identificador o huella no válidos")
        ident = ident or secrets.token_hex(8)
        name = ident + ".json"
        key = _title_key(values["title"])
        if ident in ids or key in titles:
            raise Refusal("duplicate_title", "el lote contiene títulos o identificadores repetidos")
        ids.add(ident); titles.add(key)
        raw = (json.dumps(values, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        if len(raw) > LIBRARY_ENTRY_MAX:
            raise Refusal("invalid_library", "la entrada supera el tamaño máximo")
        prepared.append({"ident": ident, "name": name, "values": values, "raw": raw,
                         "expect": expect, "creating": creating, "prior": None})
    if not prepared:
        return []
    return prepared


def _save_library_many(entries, *, before_first_write=None, root: Path | None = None) -> list[str]:
    prepared = _prepare_batch(entries)
    if not prepared:
        return []
    if before_first_write is not None and not (callable(before_first_write) and len(prepared) == 1 and prepared[0]["creating"]):
        raise Refusal("invalid_library", "el rastro previo no es válido")  # one trail line names one new entry
    directory = _root(root)
    if _inside_repo(directory):
        raise Refusal("library_in_repo", "La biblioteca quedaría dentro del repositorio. Cambia XDG_CONFIG_HOME y vuelve a intentarlo.")
    batch_names = {item["name"] for item in prepared}
    batch_titles = {_title_key(item["values"]["title"]) for item in prepared}
    written, callback_done = [], False
    fd = _directory(directory, create=True)
    try:
        snapshot = {}
        preflight_done = False

        def preflight(locked_fd: int) -> None:
            nonlocal preflight_done, snapshot
            names = _names_after_lock(locked_fd)
            creates = sum(item["creating"] for item in prepared)
            if len(names) + creates > LIBRARY_MAX:
                raise Refusal("library_full", f"la biblioteca admite como máximo {LIBRARY_MAX} entradas")
            snapshot = {}
            for other in names:
                try:
                    other_raw, _ = _read_entry(directory, other)
                    other_values = _entry_from_bytes(other_raw)
                    snapshot[other] = (other_values["title"], hashlib.sha256(other_raw).hexdigest(), other_raw)
                except (OSError, Refusal, ValueError, TypeError, RecursionError):
                    continue
            for item in prepared:
                current = snapshot.get(item["name"])
                if item["creating"]:
                    if item["name"] in names:
                        raise Refusal("stale", "la entrada de biblioteca ya existe")
                elif current is None or current[1] != item["expect"]:
                    raise Refusal("stale", "la entrada de biblioteca cambió desde que se mostró")
                item["prior"] = None if current is None else current[2]
            existing_titles = {_title_key(title) for name, (title, _digest, _raw) in snapshot.items()
                               if name not in batch_names}
            if batch_titles & existing_titles:
                raise Refusal("duplicate_title", "ya existe una entrada con ese título")
            preflight_done = True

        for index, item in enumerate(prepared):
            def check(locked_fd: int) -> None:
                nonlocal callback_done
                if not preflight_done:
                    preflight(locked_fd)
                    if before_first_write is not None:
                        before_first_write(prepared[0]["ident"])
                        callback_done = True

            replace_file(fd, item["name"], item["raw"], item["expect"], LIBRARY_ENTRY_MAX,
                         check if index == 0 else None, what="la entrada de biblioteca")
            written.append(item)
    except (Exception, Refusal) as error:
        for item in reversed(written):
            try:
                current_raw, _ = io_safe._read_regular(item["name"], LIBRARY_ENTRY_MAX, dir_fd=fd)
                if current_raw != item["raw"]:
                    continue
                if item["prior"] is None:
                    os.unlink(item["name"], dir_fd=fd)
                else:
                    replace_file(fd, item["name"], item["prior"], hashlib.sha256(item["raw"]).hexdigest(),
                                 LIBRARY_ENTRY_MAX, what="la entrada de biblioteca")
            except FileNotFoundError:
                pass
            except (Exception, Refusal):
                pass
        remaining = 0
        for item in written:
            try:
                current_raw, _ = io_safe._read_regular(item["name"], LIBRARY_ENTRY_MAX, dir_fd=fd)
                if current_raw != item["prior"]:
                    remaining += 1
            except FileNotFoundError:
                if item["prior"] is not None:
                    remaining += 1
            except (Exception, Refusal):
                remaining += 1
        if remaining:
            raise Refusal("library_rollback", f"No se pudo revertir el lote; quedan {remaining} entradas del lote.") from error
        if callback_done:
            raise Refusal("retention_orphan", RETENTION_ORPHAN) from error
        raise
    finally:
        os.close(fd)
    return [item["ident"] for item in prepared]


def save_library_many(entries, *, before_first_write=None) -> list[str]:
    """Create or replace a batch under one directory lock; items are mappings or (entry, id, expected-hash) tuples.
    `before_first_write(entry_id)` is for a batch of one new entry: it runs under the lock, after the title and quota
    checks and before the write, with the ID that entry will get."""
    return _save_library_many(entries, before_first_write=before_first_write)


def save_library_entry(entry: dict, ident: str | None = None, expect: str = "ninguno", *, root: Path | None = None) -> str:
    """Save one item through the batch writer; `root` is retained for synthetic selftests."""
    records = [(entry, ident, expect)]
    saved = (_save_library_many(records, root=root) if root is not None
             else save_library_many(records))
    return saved[0]
