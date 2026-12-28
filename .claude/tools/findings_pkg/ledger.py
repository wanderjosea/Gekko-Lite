"""Findings JSONL ledger storage, validation, CVSS Base scoring and CRUD operations."""
from __future__ import annotations
import errno, fcntl, hashlib, json, math, os, re, secrets, sys
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from findings_pkg import contract, coord, cut, cvss4, effects, history, io_safe, postgres
from findings_pkg import images as _images
from findings_pkg.io_safe import (
    FIELD_FILE_MAX_BYTES, OwnerRefusal, Refusal, _LINE_BREAKS, _NO_CONTROL, _blank,
    _control_files, _control_identity, _control_message, _oneline, _read_all,
    _read_regular, _t, _terminal, refuse_control_artifact,
)

SEVERITIES = ["info", "low", "medium", "high", "critical"]


STATUSES = ["hypothesis", "triaged", "confirmed", "needs_validation", "refuted", "remediated"]

_transaction = ContextVar("findings_transaction", default=None)
_request = ContextVar("findings_request", default=None)
_session = ContextVar("findings_session", default=None)


def _resolve_cli_coord(ledger: Path) -> tuple[str | None, bool]:
    """Validate GEKKO_COORD_STATE (or GEKKO_SESSION_ID) for CLI mutations."""
    if cut.jsonl_fixture(ledger):
        return None, False
    if "GEKKO_COORD_STATE" in os.environ:
        raw_path = os.environ["GEKKO_COORD_STATE"]
        if not raw_path:
            raise Refusal("coord_degraded", "hallazgos: coord_degraded")
        try:
            data = coord.read_state_file(Path(raw_path))
        except coord.CoordError:
            raise Refusal("coord_degraded", "hallazgos: coord_degraded") from None
        state = data["state"]
        if state == "not_configured":
            return None, False
        if state == "degraded":
            raise Refusal("coord_degraded", "hallazgos: coord_degraded")
        if state in ("expired", "closed"):
            raise Refusal("session_expired", "hallazgos: session_expired")
        if state == "active":
            if data["workspace"] != ledger.parent.name:
                raise Refusal("invalid_session", "hallazgos: invalid_session")
            return data["session_id"], True
        raise Refusal("coord_degraded", "hallazgos: coord_degraded")
    if "GEKKO_SESSION_ID" in os.environ:
        sid = os.environ["GEKKO_SESSION_ID"]
        if not coord.SESSION_ID_RE.fullmatch(sid):
            raise Refusal("invalid_session", "hallazgos: invalid_session")
        return sid, False
    return None, False


def check_cli_coord_state(ledger: Path, *, verify_live: bool = False) -> str | None:
    """Enforce GEKKO_COORD_STATE before any CLI mutation."""
    session_id, require_live = _resolve_cli_coord(ledger)
    if verify_live and require_live and session_id is not None:
        binding = cut.binding(ledger)
        if binding is not None:
            repo, name = binding
            try:
                live = coord.is_session_live(repo, name, session_id)
            except (coord.CoordError, postgres.StoreError) as exc:
                raise Refusal(exc.code, f"hallazgos: {exc.code}") from None
            if not live:
                raise Refusal("session_expired", "hallazgos: session_expired")
    return session_id


class _Replay(RuntimeError):
    pass


RequestReplayed = _Replay


@contextmanager
def web_intention(key: str | None, body: dict):
    if key is not None and not re.fullmatch(r"[a-f0-9]{32}", key):
        raise Refusal("invalid_request_key", "clave de solicitud inválida")
    token = _request.set((key, body) if key is not None else None)
    try:
        yield
    finally:
        _request.reset(token)


def web_receipt_exists(ledger: Path) -> bool:
    """Check a validated web intent before rejecting an obsolete form."""
    request = _request.get()
    if request is None:
        return False
    binding = cut.binding(ledger)
    if binding is None:
        return False
    repo, name = binding
    key, body = request
    try:
        return repo.receipt(name, key, repo.request_signature(body)) is not None
    except postgres.StoreError as exc:
        raise Refusal(exc.code, f"hallazgos: {exc.code}") from None


@contextmanager
def _cli_intention(args, operation: str, *, extra: dict | None = None):
    request_id = getattr(args, "request_id", None) or secrets.token_hex(16)
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", request_id):
        raise Refusal("invalid_request_key", "clave de solicitud inválida")
    values = {k: v for k, v in vars(args).items() if k not in ("fn", "ledger", "request_id")}
    body = {"operation": operation, "values": values}
    if extra:
        body.update(extra)  # e.g. screenshot_sha256: a retry of the same request-id with other image bytes must not replay silently
    value = _request.set((request_id, body))
    try:
        yield
    finally:
        _request.reset(value)


def fingerprint(row: dict) -> str:
    parts = [row.revision, row] if isinstance(row, postgres.StoredRow) else row
    return hashlib.sha256(contract.canonical(parts)).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_constant(name: str) -> None:
    raise ValueError(f"non-standard JSON constant {name}")


def _finite_float(literal: str) -> float:
    number = float(literal)
    if not math.isfinite(number):  # 1e400 parses to inf, which a rewrite would save as `Infinity`
        raise ValueError(f"JSON number out of float range: {literal[:20]}")
    return number


def _scan_bytes(data: bytes) -> tuple[list[tuple[int, dict]], list[tuple[int, str]]]:
    """Parse every non-blank line, returning only fixed diagnostics for refusals."""
    rows, bad = [], []
    # split on b"\n" only: bytes.splitlines would also cut at \r, \x0b, \x0c, \x1c-\x1e, which the panel does not
    for n, raw in enumerate(data.split(b"\n"), 1):
        raw = raw.removesuffix(b"\r")
        if not raw.strip():
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            bad.append((n, "invalid_utf8"))
            continue
        try:
            obj = contract.loads_exact(text)
            contract.validate_v1(obj)
        except contract.ContractError as error:
            bad.append((n, error.code))
            continue
        if "cvss" in obj:
            obj["cvss"] = contract.cvss_value(obj["cvss"])
        rows.append((n, obj))
    return rows, bad


def _scan(ledger: Path, max_bytes: int | None = None, *, missing_ok=True, require_ready=False) -> tuple[list[tuple[int, dict]], list[tuple[int, str]]]:
    """Every non-blank line as (line_number, dict) or, if invalid, (line_number, reason).

    Every read goes through _read_regular: max_bytes from the web module, io_safe.LEDGER_MAX_BYTES for the CLI."""
    result = database_snapshot(ledger, max_bytes, require_ready=require_ready)
    if result is not None:
        rows, _ = result
        return list(enumerate(rows, 1)), []
    try:
        return _scan_bytes(_read_regular(ledger, io_safe.LEDGER_MAX_BYTES if max_bytes is None else max_bytes)[0])
    except FileNotFoundError:
        if not missing_ok:
            raise Refusal("missing", "ledger ausente") from None
        return [], []


def database_snapshot(ledger: Path, max_bytes: int | None = None, *, require_ready=False):
    transaction = _transaction.get()
    binding = transaction["binding"] if transaction is not None and transaction["path"] == ledger.absolute() else cut.binding(ledger)
    if binding is None:
        return None
    repo, name = binding
    try:
        rows, revision = repo.snapshot(name, require_ready=require_ready)
    except postgres.StoreError as exc:
        raise Refusal(exc.code, f"hallazgos: {exc.code}") from None
    maximum = io_safe.LEDGER_MAX_BYTES if max_bytes is None else max_bytes
    if sum(len(contract.dumps_exact(row, ensure_ascii=True)) + 1 for row in rows) > maximum:
        raise Refusal("too_large", "registro de hallazgos demasiado grande")
    if transaction is not None and transaction["path"] == ledger.absolute():
        transaction["revision"] = revision
    return rows, revision


def _load(ledger: Path, max_bytes: int | None = None, *, missing_ok=True, require_ready=False) -> list[dict]:
    rows, bad = _scan(ledger, max_bytes, missing_ok=missing_ok, require_ready=require_ready)
    if bad:
        n, reason = bad[0]
        raise Refusal("corrupt", f"corrupt ledger at line {n}: {reason}")
    return [r for _, r in rows]



POSTGRES_REQUIRED = "El registro es de solo lectura hasta activar PostgreSQL para este espacio."


def _write_binding(ledger: Path):
    binding = cut.binding(ledger)
    if binding is None and not cut.jsonl_fixture(ledger):
        raise Refusal("postgresql_required", POSTGRES_REQUIRED)
    return binding


@contextmanager
def _locked(ledger: Path, *, channel="cli", operation="edit", recover=False):
    # lock the directory, not the file: _save replaces the file by rename, so a file lock
    # would not protect the next process
    if cut.jsonl_fixture(ledger):
        ledger.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(ledger.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise Refusal("postgresql_required", POSTGRES_REQUIRED) from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        binding = _write_binding(ledger)
        cli_session_id = None
        if channel == "cli":
            current_session = _session.get()
            if current_session is None:
                cli_session_id, require_live = _resolve_cli_coord(ledger)
            else:
                cli_session_id, require_live = current_session
            if binding is not None and require_live and cli_session_id is not None:
                repo, name = binding
                try:
                    live = coord.is_session_live(repo, name, cli_session_id)
                except (coord.CoordError, postgres.StoreError) as exc:
                    raise Refusal(exc.code, f"hallazgos: {exc.code}") from None
                if not live:
                    raise Refusal("session_expired", "hallazgos: session_expired")
        intention = None
        request = _request.get()
        if binding is not None and channel == "web" and request is None:
            raise Refusal("request_key_required", "falta la clave del formulario de escritura")
        if binding is not None and not recover:
            repo, name = binding
            try:
                if repo.pending_effect(name) is not None:
                    raise Refusal("effects_pending", "hay efectos de adjuntos pendientes; recuperalos antes de escribir")
            except postgres.StoreError as exc:
                raise Refusal(exc.code, f"hallazgos: {exc.code}") from None
        if binding is not None and request is not None:
            repo, name = binding
            key, body = request
            signature = repo.request_signature(body)
            if channel == "cli":
                print(f"solicitud: {key}", file=sys.stderr, flush=True)
            try:
                saved = repo.receipt(name, key, signature)
            except postgres.StoreError as exc:
                raise Refusal(exc.code, f"hallazgos: {exc.code}") from None
            if saved is not None:
                raise _Replay(saved)
            intention = key, signature
        token = _transaction.set({"binding": binding, "path": ledger.absolute(), "revision": None,
                                  "channel": channel, "operation": operation, "intention": intention, "effect": None,
                                  "session_id": cli_session_id})
        try:
            yield
        finally:
            _transaction.reset(token)
    finally:
        os.close(fd)


def _default_acl(directory: Path) -> bool:
    """A default ACL marks the toolbox workspace shared with the container (gekko-workspace.ts setfacl)."""
    try:
        return bool(os.getxattr(directory, "system.posix_acl_default"))
    except OSError:
        return False


def active_database(ledger: Path) -> bool:
    """Only usable where the caller already owns the ledger lock."""
    transaction = _transaction.get()
    return transaction is not None and transaction["path"] == ledger.absolute() and transaction["binding"] is not None


def stage_effect(ledger: Path, changes: list[effects.FileChange]) -> None:
    if not active_database(ledger):
        raise Refusal("storage_state", "el efecto requiere una transacción de PostgreSQL")
    transaction = _transaction.get()
    if transaction["effect"] is not None:
        raise Refusal("effects_inconsistent", "ya hay un efecto preparado en esta transacción")
    try:
        transaction["effect"] = effects.prepare(ledger.parent, changes)
    except OSError:
        raise Refusal("effects_unavailable", "no se prepararon los archivos") from None


def recover_effect(ledger: Path) -> bool:
    with _locked(ledger, recover=True):
        if not active_database(ledger):
            return False
        repo, name = _transaction.get()["binding"]
        try:
            return effects.recover(ledger.parent, repo, name)
        except (OSError, postgres.StoreError):
            raise Refusal("effects_pending", "el efecto sigue pendiente; no se pudo finalizar") from None


def _save(ledger: Path, rows: list[dict], *, result: str | None = None) -> int | None:
    transaction = _transaction.get()
    if transaction is not None and transaction["path"] == ledger.absolute() and transaction["binding"] is not None:
        repo, name = transaction["binding"]
        if transaction["revision"] is None:
            raise Refusal("storage_state", "falta la revisión de lectura")
        receipt = (*transaction["intention"], result) if transaction["intention"] and result is not None else None
        try:
            revision = repo.replace_snapshot(name, rows, expected_revision=transaction["revision"],
                                             channel=transaction["channel"], operation=transaction["operation"], receipt=receipt,
                                             effect=transaction["effect"],
                                             session_id=transaction["session_id"] if transaction["channel"] == "cli" else None)
        except postgres.StoreError as exc:
            raise Refusal(exc.code, f"hallazgos: {exc.code}") from None
        if transaction["effect"] is not None:
            try:
                effects.recover(ledger.parent, repo, name)
            except (Refusal, OSError, postgres.StoreError):
                raise Refusal("effects_pending", "guardado en PostgreSQL; quedan efectos de adjuntos por recuperar") from None
        return revision if revision != transaction["revision"] else None
    if _write_binding(ledger) is not None:
        raise Refusal("storage_state", "escritura fuera de la transacción")
    ledger.parent.mkdir(parents=True, exist_ok=True)
    data = "".join(contract.dumps_exact(r) + "\n" for r in rows)
    tmp = ledger.with_suffix(ledger.suffix + ".tmp")
    tmp.unlink(missing_ok=True)  # a planted symlink is removed, never followed
    try:
        mode = ledger.stat().st_mode & 0o7777
    except FileNotFoundError:
        mode = 0o660 if _default_acl(ledger.parent) else 0o600  # REQ-LED-006: 0600 would zero a toolbox ACL mask
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    # backslashreplace turns a lone surrogate into a \udXXX JSON escape that reads back identical
    with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as f:
        os.fchmod(fd, mode)  # the replacement never widens (or narrows) the ledger's permissions
        f.write(data)
    tmp.replace(ledger)  # atomic rename on same fs — never a half-written ledger on crash


def _items(value) -> list[str]:
    return [_t(i) for i in value] if isinstance(value, list) else ([_t(value)] if _t(value) else [])


def _next_id(rows: list[dict]) -> str:
    nums = [int(m.group(1)) for r in rows
            if (m := re.fullmatch(r"F-(\d+)", str(r.get("id", ""))))]
    return f"F-{max(nums, default=0) + 1:04d}"


CVSS_PREFIX = "CVSS:3.1/"


CVSS_VECTOR_MAX = 100


CVSS_METRICS = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}


_CVSS_WEIGHTS = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
                 "PR": {"N": (0.85, 0.85), "L": (0.62, 0.68), "H": (0.27, 0.5)},  # (scope unchanged, changed)
                 "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}


_CVSS_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def cvss_band(score: float) -> str:
    return next((name for floor, name in _CVSS_BANDS if score >= floor), "info")


def cvss_rating(row: dict) -> tuple[str, str]:
    """Only attribute a version to a score corroborated by its saved vector."""
    score = row.get("cvss")
    if type(score) not in (float, int) or not 0 <= score <= 10:
        return "", ""
    vector = row.get("cvss_vector")
    if vector is None or vector == "":
        return "", cvss_band(score)
    try:
        canonical, computed, band = cvss_base(vector)
    except Refusal:
        return "", ""
    version = canonical.partition("/")[0].removeprefix("CVSS:")
    return (version, band) if score == computed else ("", "")


def cvss_base(vector: str) -> tuple[str, float, str]:
    """The only version dispatch used for validating, scoring and saving vectors."""
    if not isinstance(vector, str) or len(vector) > CVSS_VECTOR_MAX:
        raise Refusal("invalid", f"valor inválido para `cvss_vector`: se esperaba texto de hasta {CVSS_VECTOR_MAX} caracteres")
    if vector.startswith(CVSS_PREFIX):
        return cvss31(vector)
    if not vector.startswith(cvss4.PREFIX):
        raise Refusal("invalid", "valor inválido para `cvss_vector`: debe empezar por CVSS:3.1/ o CVSS:4.0/")
    score = cvss4.base_score(vector)
    return vector, score, cvss_band(score)


def roundup(x: float) -> float:
    """CVSS v3.1 appendix A: the smallest tenth >= x, immune to float noise like 4.000002."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector) -> tuple[str, float, str]:
    """(canonical vector, base score, ledger severity of its band) for a CVSS v3.1 base vector, else Refusal("invalid")."""
    def invalid(reason: str) -> Refusal:
        return Refusal("invalid", f"valor inválido para `cvss_vector`: {reason}")

    if not isinstance(vector, str) or len(vector) > CVSS_VECTOR_MAX:
        raise invalid(f"se esperaba texto de hasta {CVSS_VECTOR_MAX} caracteres")
    if not vector.startswith(CVSS_PREFIX):
        raise invalid(f"debe empezar por {CVSS_PREFIX} (sólo v3.1)")
    chosen: dict[str, str] = {}
    for part in vector[len(CVSS_PREFIX):].split("/"):
        metric, _, value = part.partition(":")
        if metric not in CVSS_METRICS or value not in tuple(CVSS_METRICS[metric]) or metric in chosen:
            raise invalid(f"`{part}` no es una métrica base v3.1 válida o está repetida")
        chosen[metric] = value
    if len(chosen) != len(CVSS_METRICS):
        raise invalid(f"faltan métricas base: {', '.join(m for m in CVSS_METRICS if m not in chosen)}")
    weights, changed = _CVSS_WEIGHTS, chosen["S"] == "C"
    iss = 1 - (1 - weights["CIA"][chosen["C"]]) * (1 - weights["CIA"][chosen["I"]]) * (1 - weights["CIA"][chosen["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = (8.22 * weights["AV"][chosen["AV"]] * weights["AC"][chosen["AC"]]
                      * weights["PR"][chosen["PR"]][changed] * weights["UI"][chosen["UI"]])
    score = 0.0 if impact <= 0 else roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10.0))
    return CVSS_PREFIX + "/".join(f"{m}:{chosen[m]}" for m in CVSS_METRICS), score, cvss_band(score)


TEXT_FIELDS = ("summary", "impact", "remediation")


FORMAT_FIELDS = {"cwe": re.compile(r"CWE-[0-9]+"), "cve": re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")}


DROPPABLE_FIELDS = (*TEXT_FIELDS, *FORMAT_FIELDS)  # the only keys set_row(drop=) may remove (REQ-LED-007)


REMEDIATION_TERMS = ("short", "medium", "long")


REFERENCES_MAX = 20


REFERENCE_MAX_CHARS = 512


NARRATIVE_FIELDS = (*DROPPABLE_FIELDS, "cvss_vector", "cvss_justification", "references", "remediation_term")


EDIT_FIELDS = frozenset(NARRATIVE_FIELDS)  # what the web edit form may write (spec 019, 055)


def validate_references(values) -> list[str]:
    """The shape of `references` (REQ-LED-025): 1-20 printable single-line strings, up to 512 chars each."""
    if not isinstance(values, list) or not 1 <= len(values) <= REFERENCES_MAX:
        raise Refusal("invalid", f"valor inválido para `references`: se esperaba una lista de 1 a {REFERENCES_MAX} referencias")
    out: list[str] = []
    for item in values:
        if (not isinstance(item, str) or _blank(item) or len(item) > REFERENCE_MAX_CHARS
                or _LINE_BREAKS.search(item) or _NO_CONTROL.search(item) or not item.isprintable()):
            raise Refusal("invalid", f"valor inválido para `references`: cada referencia debe ser una línea imprimible "
                                     f"de 1 a {REFERENCE_MAX_CHARS} caracteres")
        out.append(item)
    return out


def validate_remediation_term(value) -> str:
    """The shape of `remediation_term` (REQ-LED-025): one of short, medium, long."""
    if not isinstance(value, str) or value not in REMEDIATION_TERMS:
        raise Refusal("invalid", f"valor inválido para `remediation_term` {value!r}: se esperaba {', '.join(REMEDIATION_TERMS)}")
    return value


def validate_field(name: str, value):
    """The one rule for a narrative field, shared by the CLI and the web; returns the value to store
    (unchanged, except a CVSS vector, which comes back canonical)."""
    if name == "cvss_vector":
        return cvss_base(value)[0]
    if name == "references":
        return validate_references(value)
    if name == "remediation_term":
        return validate_remediation_term(value)
    if name in (*TEXT_FIELDS, "cvss_justification"):
        if _blank(value):
            raise Refusal("invalid", f"valor inválido para `{name}`: debe tener algún carácter visible")
    elif name in FORMAT_FIELDS:
        if not isinstance(value, str) or not FORMAT_FIELDS[name].fullmatch(value):
            if name == "cve":
                raise Refusal("invalid", "El campo `cve` admite un solo identificador, por ejemplo CVE-2025-12345. Añade los demás en Referencias.")
            raise Refusal("invalid", f"valor inválido para `{name}` {value!r}: se esperaba {FORMAT_FIELDS[name].pattern}")
    else:
        raise Refusal("invalid", f"`{name}` no es un campo de redacción")
    return value


DERIVED_FROM_MAX = 64


TECHNIQUE_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*", re.ASCII)


TECHNIQUE_MAX = 64


def validate_derived_from(value) -> str:
    """The shape of a `derived_from` value (REQ-LED-014): one visible id, not the form F-<n>, since hand-written rows may use others."""
    if (not isinstance(value, str) or _blank(value) or len(value) > DERIVED_FROM_MAX
            or any(c.isspace() or not c.isprintable() for c in value)):
        raise Refusal("invalid", f"valor inválido para `derived_from` {value!r}: se esperaba el id de un hallazgo de este ledger "
                                 f"(hasta {DERIVED_FROM_MAX} caracteres, sin espacios ni controles)")
    return value


def derived_from_check(rows: list[dict], fid: str, parent: str) -> None:
    """REQ-LED-014 against the loaded rows (under the lock): the parent exists once, is not `fid` and does not lead back to it.
    Iterative, one step per row at most: an old hand-written cycle that misses `fid` ends on its first repeated id."""
    if parent == fid:
        raise Refusal("derived_from_self", f"refusing derived_from {parent} on {fid}: a finding cannot derive from itself")
    counts: dict[str, int] = {}
    for r in rows:
        if isinstance(r.get("id"), str):
            counts[r["id"]] = counts.get(r["id"], 0) + 1
    if counts.get(parent, 0) == 0:
        raise Refusal("derived_from_missing", f"refusing derived_from {parent} on {fid}: no finding {parent} in this ledger; "
                                              f"pass the id of an existing finding")
    if counts[parent] > 1:
        raise Refusal("derived_from_ambiguous", f"refusing derived_from {parent} on {fid}: {parent} is on {counts[parent]} rows of this ledger")
    unique = {r["id"]: r for r in rows if isinstance(r.get("id"), str) and counts[r["id"]] == 1}
    seen: set[str] = set()
    current = parent
    while isinstance(current, str) and current not in seen:
        if current == fid:
            raise Refusal("derived_from_cycle", f"refusing derived_from {parent} on {fid}: {parent} already derives, through "
                                                f"other findings, from {fid}")
        seen.add(current)
        if current not in unique:
            break
        current = unique[current].get("derived_from")


def validate_technique(value) -> str:
    """The shape of a `technique` value (REQ-LED-015): a kb/techniques/ entry name without .md; the KB itself is not consulted."""
    if not isinstance(value, str) or len(value) > TECHNIQUE_MAX or not TECHNIQUE_RE.fullmatch(value):
        raise Refusal("invalid", f"valor inválido para `technique` {value!r}: se esperaba el nombre de una entrada de "
                                 f"kb/techniques/ sin .md (minúsculas, dígitos y guiones, hasta {TECHNIQUE_MAX} caracteres)")
    return value


def _optional_fields(a) -> dict:
    """The optional fields the caller passed, validated; exits naming the bad field."""
    out = {}
    for name in TEXT_FIELDS:
        if getattr(a, name, None) is not None:
            out[name] = validate_field(name, getattr(a, name))
    cvss = getattr(a, "cvss", None)
    if cvss is not None:
        try:
            score = float(cvss)
        except ValueError:
            score = float("nan")
        if not 0.0 <= score <= 10.0:  # also false for nan
            raise Refusal("invalid", f"invalid cvss {cvss!r}: expected a number from 0.0 to 10.0")
        out["cvss"] = score
    for name in FORMAT_FIELDS:
        if getattr(a, name, None) is not None:
            out[name] = validate_field(name, getattr(a, name))
    if getattr(a, "cvss_vector", None) is not None:
        out["cvss_vector"], derived, _ = cvss_base(a.cvss_vector)
        if "cvss" in out and out["cvss"] != derived:
            raise Refusal("invalid", f"invalid cvss {cvss!r}: the vector {out['cvss_vector']} scores {derived}")
        out["cvss"] = derived
    if getattr(a, "cvss_justification", None) is not None:
        out["cvss_justification"] = validate_field("cvss_justification", a.cvss_justification)
    if getattr(a, "technique", None) is not None:
        out["technique"] = validate_technique(a.technique)
    if getattr(a, "reference", None) is not None:
        out["references"] = validate_references(a.reference)
    if getattr(a, "remediation_term", None) is not None:
        out["remediation_term"] = validate_remediation_term(a.remediation_term)
    return out


def cvss_check(changes: dict):
    """The check for set_row: a new vector whose band is not the row's severity needs a visible justification
    (in the change or already on the row). The severity itself is never written (spec 019 D5)."""
    def check(row: dict) -> None:
        if "cvss_vector" not in changes:
            stored = row.get("cvss_vector")
            if "cvss" in changes and isinstance(stored, str):
                try:
                    derived = cvss_base(stored)[1]
                except Refusal:  # a hand-written vector that does not parse derives nothing to contradict
                    return
                if changes["cvss"] != derived:
                    raise Refusal("invalid", f"invalid cvss {changes['cvss']!r}: the row's vector {stored} scores {derived}")
            return
        band = cvss_base(changes["cvss_vector"])[2]
        justification = changes.get("cvss_justification", row.get("cvss_justification"))
        if band != row.get("severity") and _blank(justification):
            raise Refusal("needs_justification", f"la banda del vector es {band} y la severidad del hallazgo es "
                          f"{_t(row.get('severity'))}: escribe una justificación (cvss_justification)")
    return check


def _read_screenshot_file(ledger: Path, path: str) -> bytes:
    """`--screenshot`: one image inside the workspace, never through a link, never a control file; uid 0 is read (REQ-RPT-088).
    Every refusal names a fixed cause: no byte of the file and no host path."""
    parts = Path(path).parts
    if _blank(path) or not parts or Path(path).is_absolute() or ".." in parts or "\0" in path:
        raise Refusal("screenshot_unreadable", "--screenshot: la ruta debe ser relativa al workspace (sin `..`, sin ruta absoluta ni NUL)")
    refuse_control_artifact(ledger, path)
    try:
        fd = io_safe.web_open(ledger.parent, parts, os.O_RDONLY, read_owner=0)
        try:
            is_control = _control_identity(os.fstat(fd)) in _control_files(ledger)
            data = _read_all(fd, _images.GALLERY_IMAGE_MAX_BYTES)
        finally:
            os.close(fd)
    except (Refusal, OSError) as error:
        cause = ("no existe dentro del workspace" if isinstance(error, FileNotFoundError)
                 else "tiene un dueño no aceptado" if isinstance(error, OwnerRefusal)
                 else "no se puede leer (sin permiso de lectura)" if isinstance(error, PermissionError)
                 else f"supera {_images.GALLERY_IMAGE_MAX_BYTES} bytes" if isinstance(error, Refusal) and error.kind == "too_large"
                 else "no es un archivo regular o se alcanza por un enlace simbólico" if isinstance(error, Refusal)
                 else "no se puede leer dentro del workspace")
        raise Refusal("screenshot_unreadable", f"--screenshot: el archivo {cause}") from None
    if is_control:
        raise Refusal("screenshot_control", "--screenshot: " + _control_message(path))
    return data


def _prepare_cli_screenshots(a, ledger: Path) -> tuple[list, list[str]]:
    """Validate every `--screenshot` (and its caption) before any lock or write. `vars(a)` is left untouched: it stays JSON."""
    shots = getattr(a, "screenshot", None) or []
    inline = getattr(a, "screenshot_caption", None)
    files = getattr(a, "screenshot_caption_file", None)
    if not shots:
        if inline or files:
            raise Refusal("invalid_presentation", "--screenshot-caption[-file] exige --screenshot")
        return [], []
    if inline and files:
        raise Refusal("field_file_conflict", "pasá --screenshot-caption o --screenshot-caption-file, no ambos; no se escribió nada")
    if len(shots) > _images.UPLOAD_MAX_FILES:
        raise Refusal("limit", f"más de {_images.UPLOAD_MAX_FILES} --screenshot por envío; no se guardó nada")
    from findings_pkg import media
    raw_captions = list(inline or [])
    if files:
        raw_captions = [read_field_file(ledger, p) for p in files]
    if raw_captions:
        if len(raw_captions) != len(shots):
            raise Refusal("invalid_presentation", "hace falta exactamente un pie por --screenshot (o ninguno); no se escribió nada")
        for caption in raw_captions:
            if _blank(caption) or len(caption) > media.PIE_MAX or _LINE_BREAKS.search(caption) or not caption.isprintable():
                raise Refusal("invalid_presentation", f"un pie no es válido (una línea de hasta {media.PIE_MAX} caracteres); no se escribió nada")
    else:
        raw_captions = [""] * len(shots)
    blobs = [_read_screenshot_file(ledger, rel) for rel in shots]
    prepared = _images.prepare_images(blobs)
    if len(prepared) != len(blobs):
        raise Refusal("already_attached", "la misma imagen aparece dos veces en --screenshot; no se escribió nada")
    return prepared, raw_captions


def cmd_add(a) -> None:
    ledger = Path(a.ledger)
    session_info = _resolve_cli_coord(ledger)
    _resolve_field_files(a, ledger, ("command", "output", "quote"))
    tok = _session.set(session_info)
    try:
        prepared, captions = _prepare_cli_screenshots(a, ledger)
        shot_extra = {"screenshot_sha256": [p.sha256 for p in prepared], "screenshot_captions": captions} if prepared else None
        with _cli_intention(a, "add", extra=shot_extra):
            fid = add_row(ledger, vars(a), web=False, screenshots=prepared, screenshot_captions=captions)
    except _Replay as saved:
        fid = str(saved)
    except Refusal as error:
        # Refusal already is a SystemExit. Keep the typed I/O failures used by REQ-LED-006.
        if error.kind in ("not_regular", "too_large"):
            raise
        raise SystemExit(error.code) from None
    finally:
        _session.reset(tok)
    print(fid)


def _read_quote_artifact(ledger: Path, fid: str, artifact: str) -> bytes:
    parts = Path(artifact).parts
    # NUL: os.open raises ValueError on it, which is not a Refusal (a hand-written row must not crash the confirm)
    if _blank(artifact) or not parts or Path(artifact).is_absolute() or ".." in parts or "\0" in artifact:
        raise Refusal("artifact_unreadable", f"refusing to confirm {fid}: evidence.artifact {artifact!r} is not a "
                                            f"readable path inside the workspace (blank, absolute, with a `..` part or a NUL)")
    refuse_control_artifact(ledger, artifact)
    try:
        fd = io_safe.web_open(ledger.parent, parts, os.O_RDONLY, read_owner=0)
        try:
            is_control_file = _control_identity(os.fstat(fd)) in _control_files(ledger)
            data = _read_all(fd, io_safe.LEDGER_MAX_BYTES)
        finally:
            os.close(fd)
    except (Refusal, OSError) as error:
        cause = ("does not exist inside the workspace" if isinstance(error, FileNotFoundError)
                 else "(or a folder on its path) has an owner that is not accepted: only this user, the workspace's owner and root are"
                 if isinstance(error, OwnerRefusal)
                 else "cannot be read by this user: no read permission on it or on a folder of its path (give it read permission, "
                      "e.g. chmod a+rX)" if isinstance(error, PermissionError)
                 else f"is larger than {io_safe.LEDGER_MAX_BYTES} bytes" if isinstance(error, Refusal) and error.kind == "too_large"
                 else "is not a regular file, or is reached through a symbolic link" if isinstance(error, Refusal)
                 else f"cannot be read inside the workspace ({errno.errorcode.get(error.errno, 'OSError')})")
        raise Refusal("artifact_unreadable", f"refusing to confirm {fid}: evidence.artifact {artifact!r} {cause}") from error
    if is_control_file:
        raise Refusal("artifact_control", f"refusing to confirm {fid}: " + _control_message(artifact))
    return data


WEB_TARGET_MAX = 200


def _web_add_args(fields: dict) -> SimpleNamespace:
    allowed = {"title", "target", "severity", "artifact", "quote", *TEXT_FIELDS, "cwe",
               "cvss_vector", "cvss_justification", "references", "remediation_term"}
    if fields.keys() - allowed or fields.get("severity") not in SEVERITIES:
        raise Refusal("invalid", "invalid fields")
    for name, limit in (("title", 200), ("target", WEB_TARGET_MAX)):
        value = fields.get(name)
        if _blank(value) or not value.isprintable() or len(value) > limit:
            raise Refusal("invalid", name)
    values = dict(fields)
    if "references" in values:
        values["reference"] = values.pop("references")
    return SimpleNamespace(**values, status="hypothesis", command="", output="", repro=[], kb=[])


def _check_add_evidence(ledger: Path, fid: str, artifact: str, quote: str) -> None:
    if _blank(artifact) or _LINE_BREAKS.search(artifact):
        raise Refusal("artifact_unreadable", "artifact")
    if _blank(quote) or _LINE_BREAKS.search(quote):
        raise Refusal("quote_not_found", "quote")
    data = _read_quote_artifact(ledger, fid, artifact)
    try:
        wanted = quote.encode("utf-8")
    except UnicodeEncodeError:
        raise Refusal("quote_not_found", "quote") from None
    if wanted not in data:
        raise Refusal("quote_not_found", "quote")


def add_row(ledger: Path, fields: dict, *, web: bool, screenshots=(), screenshot_captions=()) -> str:
    """Append under one lock. Web callers supply only decoded, unique form fields."""
    try:
        a = _web_add_args(fields) if web else SimpleNamespace(**fields)
        if a.status in ("confirmed", "needs_validation", "remediated"):
            raise Refusal("invalid", f"refusing to add a finding as {a.status}: add it as a hypothesis and use "
                                     "`set` (which demands --corroboration / --blocker / --retest / --refutation)")
        extra = _optional_fields(a)
        derived_from = getattr(a, "derived_from", None)
        if derived_from is not None:
            validate_derived_from(derived_from)
        cvss_check(extra)({"severity": a.severity})
        artifact = getattr(a, "artifact", None)
        if not web:
            refuse_control_artifact(ledger, artifact or "")
        evidence = {"command": a.command, "artifact": artifact, "output": a.output}
        if getattr(a, "quote", None) is not None:  # REQ-LED-012: only when given, so rows without it stay byte-identical
            evidence["quote"] = a.quote
        if web and not ledger.parent.is_dir():
            raise Refusal("missing", "ledger ausente")
        with _locked(ledger, channel="web" if web else "cli", operation="library" if web else "add"):
            rows = _load(ledger, missing_ok=not web)
            fid = _next_id(rows)
            if web:
                _check_add_evidence(ledger, fid, artifact, getattr(a, "quote", None))
            if derived_from is not None:
                derived_from_check(rows, fid, derived_from)
            row = {
                "id": fid,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "target": a.target,
                "evidence": evidence,
                "repro": a.repro or [],
                "kb": a.kb or [],
                **({"derived_from": derived_from} if derived_from is not None else {}),
                **extra,
                "created": _now(),
                "updated": _now(),
                contract.VERSION_KEY: 1,
            }
            if screenshots:
                from findings_pkg import media  # media imports this module: resolved late
                media.attach_row_images(ledger, row, images=screenshots, captions=screenshot_captions, status=row["status"], via="cli")
            contract.validate_v1(row)
            rows.append(row)
            _save(ledger, rows, result=fid)
        return fid
    except _Replay as saved:
        return str(saved)
    except Refusal as error:
        if not web:
            raise
        # CLI diagnostics can contain ledger bytes and paths. Expose only the fixed kind.
        raise Refusal(error.kind, error.kind) from None
    except OSError:
        if not web:
            raise
        raise Refusal("ledger_io", "ledger_io") from None


_QUOTE_WS = re.compile(rb"[ \t\n\r\f\v]+")


def _quote_confirm_check(ledger: Path, fid: str, r: dict) -> None:
    """REQ-LED-012: `confirmed` also needs a quote of the row's artifact — evidence.quote must appear verbatim
    (runs of ASCII whitespace collapsed to one space) inside evidence.artifact, read inside the workspace
    (the ledger's folder) without following a link. The sha256 of the artifact that was checked is recorded.
    `remediated` does not re-check: the quote was verified when the row became `confirmed`.
    Spec 045: the artifact and its folders may also belong to uid 0 (the rootful toolbox writes as root; REQ-RPT-088),
    and artifact_unreadable names its cause in fixed words, never with a byte of the file or web_open's own message."""
    evidence = r.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    quote = evidence.get("quote")
    if _blank(quote):
        raise Refusal("no_quote",
            f"refusing to confirm {fid} without a quote of its artifact: pass --quote with a verbatim excerpt "
            f"of evidence.artifact that proves the finding (it has to appear verbatim in that file)"
        )
    artifact = _t(evidence.get("artifact"))
    data = _read_quote_artifact(ledger, fid, artifact)
    def normalize(raw: bytes) -> bytes:
        return _QUOTE_WS.sub(b" ", raw).strip()
    try:
        wanted = normalize(quote.encode("utf-8"))
    except UnicodeEncodeError as error:  # a lone surrogate in the row cannot be bytes any artifact could hold
        raise Refusal("quote_not_found", f"refusing to confirm {fid}: the quote of {fid} is not valid UTF-8") from error
    if wanted not in normalize(data):
        raise Refusal("quote_not_found", f"refusing to confirm {fid}: the quote recorded on it does not appear verbatim "
                                         f"in evidence.artifact {artifact!r}")
    r["evidence"]["artifact_sha256"] = hashlib.sha256(data).hexdigest()


def read_field_file(ledger: Path, path: str, cap: int = FIELD_FILE_MAX_BYTES) -> str:
    """Spec 044: read a free-text field value (--command/--quote/--output/--corroboration) from a file
    inside the workspace, so the guard-visible findings.py line carries no shell metacharacters. Confined
    to the ledger's folder like evidence.artifact, and like it (spec 045) a uid-0 toolbox file is read:
    web_open's read_owner is 0 (REQ-RPT-088). It is an assertion, not proof.
    Control files refused (name + inode); capped; UTF-8; one trailing newline stripped."""
    parts = Path(path).parts
    if _blank(path) or not parts or Path(path).is_absolute() or ".." in parts or "\0" in path:
        raise Refusal("field_file_unreadable", f"the --…-file {path!r} is not a readable path inside the "
                                               f"workspace (blank, absolute, with a `..` part or a NUL)")
    refuse_control_artifact(ledger, path)
    try:
        fd = io_safe.web_open(ledger.parent, parts, os.O_RDONLY, read_owner=0)
    except OSError as error:  # web_open turns a link/FIFO into a Refusal; a missing file reaches here
        raise Refusal("field_file_unreadable", f"the --…-file {path!r} cannot be read inside the workspace "
                                               f"(missing, not a regular file, or unreachable without a link)") from error
    try:
        if _control_identity(os.fstat(fd)) in _control_files(ledger):
            raise Refusal("field_file_control", f"refusing the --…-file {path!r}: " + _control_message(path))
        data = os.pread(fd, cap + 1, 0)  # one byte over the cap is enough to refuse; a 64 KiB regular file is one pread
    finally:
        os.close(fd)
    if len(data) > cap:
        raise Refusal("field_file_too_large", f"the --…-file {path!r} is over {cap} bytes; it is not truncated")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refusal("field_file_not_text", f"the --…-file {path!r} is not valid UTF-8 text") from error
    return text[:-1] if text.endswith("\n") else text


def _resolve_field_files(a, ledger: Path, fields: tuple[str, ...]) -> None:
    """Spec 044: when --<field>-file is given, read that field's value from the file; refuse if the inline
    flag and its -file are both given. Runs before the row is built, so the file-fed value flows through
    the same validation (quote match, corroboration) as the inline one."""
    for field in fields:
        path = getattr(a, f"{field}_file", None)
        if path is None:
            continue
        if not _blank(getattr(a, field, None)):
            raise Refusal("field_file_conflict", f"pass --{field} or --{field}-file, not both; nothing was written")
        setattr(a, field, read_field_file(ledger, path))


def set_row(ledger: Path, fid: str, *, status=None, corroboration=None, blocker=None, extra=None,
            artifact=None, quote=None, expect=None, max_bytes=None, drop: tuple[str, ...] = (), check=None,
            retest=None, refutation=None, derived_from=None, channel="cli", operation=None) -> tuple[str | None, dict]:
    extra = extra or {}
    if derived_from is not None:
        validate_derived_from(derived_from)
    if drop and (expect is None or not set(drop) <= set(DROPPABLE_FIELDS)):
        # only a row the caller saw loses a key, and only a narrative one (REQ-LED-007)
        raise Refusal("invalid", f"cannot drop {', '.join(drop)}: only narrative fields, and only with an expected fingerprint")
    with _locked(ledger, channel=channel, operation=operation or ("state" if status else "edit")):
        if active_database(ledger) and _blank(expect):
            raise Refusal("expect_required", "hallazgos: expect_required")
        rows = _load(ledger, max_bytes)
        hits = [r for r in rows if r.get("id") == fid]
        if len(hits) != 1:
            raise Refusal("not_unique", f"expected exactly one finding {fid} in {ledger}, found {len(hits)}")
        r = hits[0]
        original = dict(r) if isinstance(r, postgres.StoredRow) else None
        previous = r.get("status")
        if expect is not None and fingerprint(r) != expect:
            raise Refusal("stale", f"finding {fid} changed since it was displayed")
        if artifact is not None:  # applied before the quote check: the artifact of this call is the one verified
            refuse_control_artifact(ledger, artifact)
            r.setdefault("evidence", {})["artifact"] = artifact
        if not _blank(quote):
            r.setdefault("evidence", {})["quote"] = quote
        if not _blank(corroboration):
            r["corroboration"] = corroboration
        if not _blank(blocker):
            r["blocker"] = blocker
        # §13 / style.md — corroboration is the bar. A finding cannot enter a deliverable
        # as `confirmed` on a single signal: the ledger REFUSES the flip unless an
        # independent second signal is recorded on the row. This is a mechanical guardrail,
        # not a prompt hint — it holds even if a model claims "confirmed" after one uid=33.
        if status == "confirmed" and _blank(r.get("corroboration")):
            raise Refusal("no_corroboration",
                f"refusing to confirm {fid} on a single signal: pass --corroboration "
                f"describing the independent second signal that agrees (style.md: a single "
                f"positive is a lead, corroboration makes it a finding)"
            )
        # REQ-LED-012: the second signal is not enough on its own — `confirmed` also has to point at the exact
        # text of its artifact that proves it, checked against the file itself (refused before any _save).
        # A row already `confirmed` re-saved as such (the web state form) is not re-checked unless the call brings a new
        # artifact or quote: rows confirmed before this rule stay editable.
        if status == "confirmed" and (previous != "confirmed" or artifact is not None or not _blank(quote)):
            _quote_confirm_check(ledger, fid, r)
        # needs_validation is the sandbox/paste-back state: the vector is understood but
        # blocked on a fact only the operator can observe. It carries the EXACT blocker so
        # the finding is actionable, not a vague "TODO" — mirror the corroboration guardrail.
        if status == "needs_validation" and _blank(r.get("blocker")):
            raise Refusal("no_blocker",
                f"refusing to mark {fid} needs_validation without a blocker: pass --blocker "
                f"naming the exact fact the operator must observe to resolve it"
            )
        # remediated (REQ-LED-011): only a confirmed row is fixed and re-tested, and the note is of THIS call
        # (an old one from an earlier cycle does not count); the corroboration that confirmed it still stands.
        if status == "remediated":
            if previous not in ("confirmed", "remediated"):
                raise Refusal("not_confirmed", f"refusing to mark {fid} remediated: only a confirmed finding can be (it is {previous})")
            if previous != "remediated" and _blank(retest):
                raise Refusal("no_retest", f"refusing to mark {fid} remediated without a retest note: pass --retest "
                                           f"saying what was re-tested after the fix and with what result")
            if _blank(r.get("corroboration")):
                raise Refusal("no_corroboration", f"refusing to mark {fid} remediated without corroboration: pass --corroboration")
            if not _blank(retest):
                r["retest"] = retest
        # refuted (REQ-LED-013): a verdict of "not real" must say what was tested and what came out; any previous status, no corroboration
        if status == "refuted":
            if previous != "refuted" and _blank(refutation):
                raise Refusal("no_refutation", f"refusing to mark {fid} refuted without a refutation note: pass --refutation "
                                               f"saying what was tested and what came out")
            if not _blank(refutation):
                r["refutation"] = refutation
        if derived_from is not None:
            derived_from_check(rows, fid, derived_from)
            r["derived_from"] = derived_from
        if check:
            check(r)  # under the lock, so a rule about the row (the severity) has no window
        r.update(extra)  # mutating rows is safe: every refusal above exits before _save
        for key in drop:
            r.pop(key, None)
        if status:
            r["status"] = status
        if original is None or history.changes(original, r):
            r["updated"] = _now()
        committed = _save(ledger, rows, result=f"{fid} -> {r.get('status')}" if isinstance(r, postgres.StoredRow) else None)
        if committed is not None and isinstance(r, postgres.StoredRow):
            r.revision = committed
    return previous, r


def set_fields(ledger: Path, line: int, changes: dict, expect: str, max_bytes: int, *, allowed: frozenset, operation="edit") -> dict:
    """Write narrative fields of the row on physical `line` (None drops one); returns the saved row.

    The lock is taken by set_row, which compares `expect` with the row of that id: a line that moved
    to another row since it was shown fails as `stale`."""
    extra: dict = {}
    for name, value in changes.items():
        if name not in allowed or name not in NARRATIVE_FIELDS:
            raise Refusal("invalid", f"`{name}` no se puede escribir por aquí")
        if value is not None:
            extra[name] = validate_field(name, value)
    if "cvss_vector" in extra:
        extra["cvss"] = cvss_base(extra["cvss_vector"])[1]  # the score is derived, never taken from the caller
    rows, _ = _scan(ledger, max_bytes)
    row = dict(rows).get(line)
    fid = row.get("id") if row else None
    if not isinstance(fid, str) or not fid:
        raise Refusal("not_unique", f"no finding with a usable id on line {line} of {ledger}")
    _, saved = set_row(ledger, fid, extra=extra, drop=tuple(k for k, v in changes.items() if v is None), expect=expect,
                       max_bytes=max_bytes, check=cvss_check(extra), channel="web", operation=operation)
    return saved


def cmd_set(a) -> None:
    ledger = Path(a.ledger)
    session_info = _resolve_cli_coord(ledger)
    _resolve_field_files(a, ledger, ("quote", "corroboration"))
    extra = _optional_fields(a)
    tok = _session.set(session_info)
    try:
        prepared, captions = _prepare_cli_screenshots(a, ledger)
        shot_extra = {"screenshot_sha256": [p.sha256 for p in prepared], "screenshot_captions": captions} if prepared else None
        cvss_rule = cvss_check(extra)

        def check(r: dict) -> None:
            cvss_rule(r)
            if prepared:
                from findings_pkg import media  # media imports this module: resolved late
                media.attach_row_images(ledger, r, images=prepared, captions=captions, status=a.status, via="cli")

        with _cli_intention(a, "set", extra=shot_extra):
            _, row = set_row(ledger, a.id, status=a.status, quote=getattr(a, "quote", None),
                             corroboration=getattr(a, "corroboration", None), blocker=getattr(a, "blocker", None),
                             retest=getattr(a, "retest", None), refutation=getattr(a, "refutation", None), extra=extra,
                             artifact=getattr(a, "artifact", None), expect=getattr(a, "expect", None),
                             check=check, derived_from=getattr(a, "derived_from", None))
    except _Replay as saved:
        print(_terminal(str(saved)))
        return
    finally:
        _session.reset(tok)
    print(_terminal(f"{a.id} -> {row.get('status')}"))


def cmd_list(a) -> None:
    scanned, bad = _scan(Path(a.ledger))
    for n, reason in bad:
        if reason not in contract.COMPATIBILITY_REASONS:
            raise Refusal("corrupt", f"corrupt ledger at line {n}: {reason}")
    rows = [row for _, row in scanned]
    if a.status:
        rows = [r for r in rows if r.get("status") == a.status]
    show_expect = bool(getattr(a, "expect", False))
    for r in rows:
        expect_part = f"  {fingerprint(r)}" if show_expect else ""
        print(f"{_terminal(r.get('id', '?')):<8}  [{_terminal(r.get('severity', '?')):>8}]  "
              f"{_terminal(r.get('status', '?')):<10}{expect_part}  {_terminal(r.get('title', '(no title)'))}")
    if bad:
        positions = ", ".join(f"{n}: {reason}" for n, reason in bad[:10])
        raise Refusal("corrupt", f"vista parcial: filas incompatibles del ledger ({len(bad)}); líneas {positions}")


def cmd_counts(a) -> None:
    counts = dict.fromkeys((*STATUSES, "otros"), 0)
    try:
        rows, bad = _scan(Path(a.ledger), missing_ok=False)
    except (OSError, Refusal):
        print(json.dumps({"state": "unavailable"}))
        return
    for _, row in rows:
        status = row.get("status")
        counts[status if isinstance(status, str) and status in STATUSES else "otros"] += 1
    counts["otros"] += len(bad)
    print(json.dumps({"state": "partial" if bad else "ready", "counts": counts}))


def cmd_history(a) -> None:
    binding = cut.binding(Path(a.ledger))
    if binding is None:
        raise Refusal("history_unavailable", "historial no disponible en el registro legado")
    repo, name = binding
    try:
        print(json.dumps(repo.history(name, a.id), ensure_ascii=True))
    except postgres.StoreError as exc:
        raise Refusal(exc.code, f"historial: {exc.code}") from None


def cmd_recover_effects(a) -> None:
    print("efectos recuperados" if recover_effect(Path(a.ledger)) else "sin efectos pendientes")
