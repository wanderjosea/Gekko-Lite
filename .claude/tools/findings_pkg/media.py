"""Workspace image gallery and operator comments (with shared attachment lifecycle)."""
from __future__ import annotations
import contextlib, fcntl, hashlib, json, os, re, secrets, sys
from pathlib import Path
from typing import NamedTuple

from findings_pkg import effects, io_safe
from findings_pkg import ledger as _ledger
from findings_pkg.io_safe import (
    COMMENTS_PARTS, GALLERY_INDEX, IMAGE_EXT, Refusal, SHA_RE, _LINE_BREAKS,
    _NO_CONTROL, _blank, _oneline, _read_all, _read_regular, _t, _terminal, _write_all,
)
from findings_pkg.images import (
    GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_LIVE, GALLERY_MAX_PIXELS, GALLERY_MAX_SIDE,
    Prepared, ROW_MAX_IMAGES, UPLOAD_MAX_FILES, image_name, prepare_images, validate_image,
)
from findings_pkg.ledger import (
    _load, _locked, _now, _optional_fields, _resolve_field_files, _scan, _scan_bytes,
    cvss_check, derived_from_check, fingerprint, set_row, validate_field,
)

COMMENT_MAX_BYTES = 8192
PIE_MAX = 200


def shot_pie(record: dict) -> str:
    """The caption of a capture record: one line, empty when absent or not text. Never fails."""
    pie = record.get("pie")
    return _oneline(pie) if isinstance(pie, str) else ""


COMMENTS_MAX_BYTES = 2**20


COMMENT_ID = re.compile(r"C-[0-9a-f]{16}")


COMMENT_CHANNELS = ("web", "cli")


def comments_path(ledger: Path) -> Path:
    return ledger.parent.joinpath(*COMMENTS_PARTS)


def validate_comment(text) -> str:
    """The one rule for a comment's text, shared by the CLI and the web; never trims."""
    if _blank(text):
        raise Refusal("invalid", "comentario inválido: debe tener algún carácter visible")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise Refusal("invalid", "comentario inválido: no es UTF-8 válido") from error
    if size > COMMENT_MAX_BYTES:
        raise Refusal("invalid", f"comentario inválido: {size} bytes; el máximo es {COMMENT_MAX_BYTES} bytes y no se recorta")
    return text


def _apply_comment_event(raw: bytes, states: dict[str, dict]) -> None:
    """Fold one event line into `states`; ValueError names why the line is bad."""
    try:
        event = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise ValueError("no es JSON en UTF-8") from error
    if not isinstance(event, dict):
        raise ValueError("no es un objeto")
    op, finding, cid, at, via, prev = (event.get(k) for k in ("op", "finding", "comment", "at", "via", "prev"))
    if (event.get("v") != 1 or op not in ("add", "edit", "delete") or not isinstance(finding, str) or not finding
            or not isinstance(cid, str) or not COMMENT_ID.fullmatch(cid) or not isinstance(at, str)
            or via not in COMMENT_CHANNELS or not isinstance(prev, str)):
        raise ValueError("campos inválidos")
    try:
        finding.encode("utf-8")
    except UnicodeEncodeError as error:  # an edit or delete would copy it into a new line it cannot encode
        raise ValueError("campos inválidos") from error
    digest = hashlib.sha256(raw).hexdigest()
    if op == "add":
        if cid in states or prev:
            raise ValueError("alta repetida o con prev")
        text = _comment_text(event)
        images = _comment_images(event)
        if images is not None and not images:
            raise ValueError("imágenes inválidas")
        states[cid] = {"id": cid, "finding": finding, "text": text, "origin": text, "created": at, "edited": "", "via": via,
                       "images": images or [], "origin_images": images or [], "last": digest, "deleted": False}
        return
    state = states.get(cid)
    if state is None or state["deleted"] or state["finding"] != finding or prev != state["last"]:
        raise ValueError("comentario inexistente, borrado o cadena prev rota")
    if op == "edit":
        text, images = _comment_text(event), _comment_images(event)
        state.update(text=text, edited=at, via=via, **({} if images is None else {"images": images}))
    else:
        state["deleted"] = True
    state["last"] = digest


def _comment_images(event: dict) -> list[str] | None:
    """The `images` of an add/edit event: None when absent, else 0..8 distinct sha256 strings; ValueError otherwise."""
    if "images" not in event:
        return None
    images = event["images"]
    if (not isinstance(images, list) or len(images) > ROW_MAX_IMAGES or len(set(map(str, images))) != len(images)
            or not all(isinstance(h, str) and SHA_RE.fullmatch(h) for h in images)):
        raise ValueError("imágenes inválidas")
    return images


def _comment_text(event: dict) -> str:
    try:
        return validate_comment(event.get("text"))
    except Refusal as error:
        raise ValueError(str(error)) from error


def _fold_comments(data: bytes) -> tuple[dict[str, dict], list[tuple[int, str]]]:
    """(every comment by id in creation order, the bad lines as (number, reason))."""
    states: dict[str, dict] = {}
    bad: list[tuple[int, str]] = []
    *lines, unterminated = data.split(b"\n")
    for number, raw in enumerate(lines, 1):
        try:
            _apply_comment_event(raw, states)
        except ValueError as error:
            bad.append((number, str(error)))
    if unterminated:
        bad.append((len(lines) + 1, "línea final sin salto de línea"))
    return states, bad


def read_comments_state(ledger: Path, max_bytes: int | None = None) -> tuple[dict[str, list[dict]], list[tuple[int, str]], int]:
    """(live comments by finding id, in creation order; bad lines; the file's size, which only ever grows, so it names its state).
    Never follows a link; Refusal when over max_bytes."""
    try:
        fd = io_safe.web_open(ledger.parent, COMMENTS_PARTS, os.O_RDONLY)
    except FileNotFoundError:
        return {}, [], 0
    try:
        data = _read_all(fd, COMMENTS_MAX_BYTES if max_bytes is None else max_bytes)
    finally:
        os.close(fd)
    states, bad = _fold_comments(data)
    visible: dict[str, list[dict]] = {}
    for state in states.values():
        if not state["deleted"]:
            visible.setdefault(state["finding"], []).append({k: v for k, v in state.items() if k not in ("deleted", "origin", "origin_images")})
    return visible, bad, len(data)


def read_comments(ledger: Path, max_bytes: int | None = None) -> tuple[dict[str, list[dict]], list[tuple[int, str]]]:
    return read_comments_state(ledger, max_bytes)[:2]


def _comment_append(ledger: Path, create: bool, decide, before_write=None) -> None:
    """Under an exclusive lock on the comments file: fold it, append the event (or list of events) `decide(states)` returns (None:
    nothing). `before_write()` runs once the file is known to take the line and before it is written (so a refusal leaves no side effect)."""
    try:
        fd = io_safe.web_open(ledger.parent, COMMENTS_PARTS, os.O_RDWR | os.O_APPEND | (os.O_CREAT if create else 0))
    except FileNotFoundError as error:
        raise Refusal("not_found", "no existe ese comentario") from error
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)  # the file is only appended to, never replaced, so this lock holds across processes
        data = _read_all(fd, COMMENTS_MAX_BYTES)
        states, bad = _fold_comments(data)
        if bad:
            raise Refusal("corrupt", f"comentarios corruptos: línea {bad[0][0]} ({bad[0][1]}); no se escribió nada")
        event = decide(states)
        if event is None:
            return
        events = event if isinstance(event, list) else [event]
        line = memoryview("".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n" for e in events).encode("utf-8"))
        if len(data) + len(line) > COMMENTS_MAX_BYTES:
            raise Refusal("full", f"el archivo de comentarios está lleno (máximo {COMMENTS_MAX_BYTES} bytes); no se escribió nada")
        if before_write:
            before_write()
        while line:
            line = line[os.write(fd, line):]
    finally:
        os.close(fd)


def _check_channel(via: str) -> None:
    if via not in COMMENT_CHANNELS:
        raise Refusal("invalid", f"canal inválido {via!r}: debe ser uno de {', '.join(COMMENT_CHANNELS)}")


def _live_comment(states: dict[str, dict], cid: str, expect: str | None) -> dict:
    state = states.get(cid)
    if state is None or state["deleted"]:
        raise Refusal("not_found", "no existe ese comentario")
    if expect is not None and expect != state["last"]:
        raise Refusal("stale", "el comentario cambió desde que se mostró; no se escribió nada")
    return state


def comment_add(ledger: Path, fid: str, text: str, via: str, comment_id: str | None = None, max_bytes: int | None = None,
                images=(), choose=()) -> str:
    """Add a comment to the finding `fid` (it must appear exactly once), optionally with images: `choose` are hashes of the
    workspace's gallery, `images` new ones from prepare_images (stored only if the comment is written). Sending the same id,
    text and images again (a double submit) writes nothing; the same id with other text or images is stale."""
    validate_comment(text)
    _check_channel(via)
    if comment_id is not None and not COMMENT_ID.fullmatch(comment_id):
        raise Refusal("invalid", "id de comentario inválido")
    try:
        fid.encode("utf-8")
    except UnicodeEncodeError as error:  # json.dumps(ensure_ascii=False) could not write it
        raise Refusal("invalid", "id de hallazgo inválido: no es UTF-8 válido") from error
    rows, bad = _scan(ledger, max_bytes)
    if bad or sum(1 for _, row in rows if row.get("id") == fid) != 1:
        raise Refusal("not_unique", f"expected exactly one finding {fid} in {ledger}")
    cid = comment_id or "C-" + secrets.token_hex(8)
    wanted = list(dict.fromkeys([*choose, *(i.sha256 for i in images)]))

    def decide(states: dict[str, dict]):
        if cid in states:
            if states[cid]["finding"] != fid or states[cid]["origin"] != text or states[cid]["origin_images"] != wanted:
                raise Refusal("stale", "ese id de comentario ya existe con otro texto o imágenes; no se escribió nada")
            return None
        return {"v": 1, "op": "add", "finding": fid, "comment": cid, "text": text, "at": _now(), "via": via, "prev": "",
                **({"images": wanted} if wanted else {})}

    if not wanted:
        with _locked(ledger):
            _comment_append(ledger, True, decide)
        return cid
    workspace = ledger.parent
    with _locked(ledger):  # ledger lock first, then the comments file's (the order gallery_delete uses too)
        gallery = read_gallery(workspace)
        if gallery.error or gallery.bad:
            raise Refusal("gallery_state", "el índice de Adjuntos está roto o lleno; no se escribió nada")
        if not all(isinstance(h, str) and h in gallery.live for h in choose):
            raise Refusal("not_in_gallery", "una imagen elegida no está en Adjuntos")
        if len(wanted) > ROW_MAX_IMAGES:
            raise Refusal("limit", f"un comentario admite {ROW_MAX_IMAGES} imágenes; no se escribió nada")
        _comment_append(ledger, True, decide, lambda: _store_images(workspace, list(images), gallery))
    return cid


def comment_edit(ledger: Path, cid: str, text: str, via: str, expect: str | None = None) -> None:
    validate_comment(text)
    _check_channel(via)

    def decide(states: dict[str, dict]):
        state = _live_comment(states, cid, expect)
        return {"v": 1, "op": "edit", "finding": state["finding"], "comment": cid, "text": text, "at": _now(), "via": via, "prev": state["last"]}

    with _locked(ledger):
        _comment_append(ledger, False, decide)


def comment_delete(ledger: Path, cid: str, via: str, expect: str | None = None) -> None:
    """A tombstone: the comment leaves the fold, its text stays in the file until the engagement's retention."""
    _check_channel(via)

    def decide(states: dict[str, dict]):
        state = _live_comment(states, cid, expect)
        return {"v": 1, "op": "delete", "finding": state["finding"], "comment": cid, "at": _now(), "via": via, "prev": state["last"]}

    with _locked(ledger):
        _comment_append(ledger, False, decide)


def cmd_comment_add(a) -> None:
    print(comment_add(Path(a.ledger), a.id, a.text, "cli"))


def cmd_comment_edit(a) -> None:
    comment_edit(Path(a.ledger), a.comment, a.text, "cli")


def cmd_comment_delete(a) -> None:
    comment_delete(Path(a.ledger), a.comment, "cli")


def cmd_comment_list(a) -> None:
    visible, bad = read_comments(Path(a.ledger))
    if bad:
        sys.exit(f"comentarios corruptos: línea {bad[0][0]} ({bad[0][1]})")
    for fid, comments in visible.items():
        if a.id in (None, fid):
            for c in comments:  # the file may be hostile: every printed field loses its control and format characters
                print(f"{_terminal(c['id'])}  {_terminal(fid)}  {_terminal(c['created'])}  {_terminal(c['via'])}  {_terminal(c['text'])}")


GALLERY_INDEX_MAX_BYTES = 2**20


_GALLERY_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


_ALTA_KEYS = {"evento", "sha256", "type", "bytes", "metadatos", "added", "via"}


_BAJA_KEYS = {"evento", "sha256", "at", "via", "hallazgos"}


_BAJA_OPTIONAL = {"archivo", "comentarios"}


class Entry(NamedTuple):
    sha256: str
    mime: str
    bytes: int
    added: str
    metadata: bool


class Gallery(NamedTuple):
    live: dict
    bad: list
    digest: str
    error: str
    size: int = 0


def _fold_gallery(data: bytes) -> tuple[dict, list]:
    """(live entries by sha256 in upload order, bad lines as (number, reason))."""
    live: dict[str, Entry] = {}
    bad: list[tuple[int, str]] = []
    *lines, unterminated = data.split(b"\n")
    for number, raw in enumerate(lines, 1):
        try:
            event = json.loads(raw.decode("utf-8"))
            if not isinstance(event, dict):
                raise ValueError("no es un objeto")
            sha = event.get("sha256")
            if not (isinstance(sha, str) and SHA_RE.fullmatch(sha)):
                raise ValueError("sha256 inválido")
            if event.get("evento") == "alta" and set(event) == _ALTA_KEYS:
                size = event["bytes"]
                if (sha in live or event["type"] not in IMAGE_EXT or event["via"] not in COMMENT_CHANNELS or type(size) is not int
                        or not 1 <= size <= GALLERY_IMAGE_MAX_BYTES or type(event["metadatos"]) is not bool
                        or not (isinstance(event["added"], str) and _GALLERY_TIME.fullmatch(event["added"]))):
                    raise ValueError("alta inválida")
                live[sha] = Entry(sha, event["type"], size, event["added"], event["metadatos"])
            elif (event.get("evento") == "baja" and set(event) - _BAJA_OPTIONAL == _BAJA_KEYS and event.get("archivo", "ausente") == "ausente"
                    and (not isinstance(event.get("comentarios", []), list) or all(isinstance(i, str) for i in event.get("comentarios", [])))
                    and isinstance(event.get("comentarios", []), list) and event["via"] == "web" and isinstance(event["at"], str) and _GALLERY_TIME.fullmatch(event["at"])
                    and isinstance(event["hallazgos"], list) and all(isinstance(i, str) for i in event["hallazgos"]) and sha in live):
                del live[sha]
            else:
                raise ValueError("evento inválido")
        except (ValueError, RecursionError) as error:
            bad.append((number, str(error)))
    if unterminated:
        bad.append((len(lines) + 1, "línea final sin salto de línea"))
    return live, bad


def _read_index(workspace: Path) -> bytes:
    try:
        fd = io_safe.web_open(workspace, GALLERY_INDEX, os.O_RDONLY)
    except FileNotFoundError:
        return b""
    try:
        return _read_all(fd, GALLERY_INDEX_MAX_BYTES)
    except Refusal as error:
        raise Refusal("gallery_state", f"el índice de Adjuntos supera {GALLERY_INDEX_MAX_BYTES} bytes") from error
    finally:
        os.close(fd)


def read_gallery(workspace: Path) -> Gallery:
    """Never writes and never raises: a broken index comes back as `bad` or `error` (writes refuse then)."""
    try:
        data = _read_index(workspace)
    except (OSError, Refusal) as error:
        message = (str(error) if isinstance(error, Refusal) and error.kind == "gallery_state" else
                   "No se pudo leer el índice de Adjuntos. Revisá el propietario y los permisos de evidencia/galeria.jsonl")
        return Gallery({}, [], "", message)
    live, bad = _fold_gallery(data)
    return Gallery(live, bad, hashlib.sha256(data).hexdigest(), "", len(data))


def row_shots(row: dict) -> list | None:
    """The capture records of a row, or None when `evidence` or its `screenshots` is malformed (hand/model-written)."""
    evidence = row.get("evidence", {})
    shots = evidence.get("screenshots", []) if isinstance(evidence, dict) else None
    if isinstance(shots, list) and all(isinstance(x, dict) and isinstance(x.get("sha256"), str) for x in shots):
        return shots
    return None


def read_image(workspace: Path, entry: Entry, *, validate: bool = False) -> bytes:
    """The bytes of a live entry, re-hashed on every call; validate also re-checks them as the entry's own type."""
    name = image_name(entry.sha256, entry.mime)
    try:
        data = _read_file(workspace, ("evidencia", name))
        if hashlib.sha256(data).hexdigest() != entry.sha256:
            raise Refusal("gallery_state", "")
        if validate and validate_image(data, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)[0] != entry.mime:
            raise Refusal("gallery_state", "")
    except (OSError, Refusal) as error:
        raise Refusal("gallery_state", f"imagen ausente o alterada: {entry.sha256}") from error
    return data


def _image_plan(images, gallery: Gallery, *, via: str = "web"):
    if gallery.error or gallery.bad:
        raise Refusal("gallery_state", "el índice de Adjuntos está roto o lleno; no se escribió nada")
    new = [i for i in images if i.sha256 not in gallery.live]
    if len(gallery.live) + len(new) > GALLERY_MAX_LIVE:
        raise Refusal("limit", f"Adjuntos admite {GALLERY_MAX_LIVE} imágenes; no se guardó nada")
    events = [{"evento": "alta", "sha256": i.sha256, "type": i.mime, "bytes": len(i.data), "metadatos": i.metadata, "added": _now(), "via": via}
              for i in new]
    line = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events).encode()
    if gallery.size + len(line) > GALLERY_INDEX_MAX_BYTES:
        raise Refusal("gallery_state", "Adjuntos está lleno; no se escribió nada")
    entries = {e["sha256"]: Entry(e["sha256"], e["type"], e["bytes"], e["added"], e["metadatos"]) for e in events}
    return new, line, [gallery.live.get(i.sha256) or entries[i.sha256] for i in images]


def _store_images(workspace: Path, images, gallery: Gallery, *, via: str = "web") -> list[Entry]:
    """Under the lock: write each new image once (O_EXCL), then append every alta in one write."""
    new, line, entries = _image_plan(images, gallery, via=via)
    for image in new:
        parts = ("evidencia", image_name(image.sha256, image.mime))
        try:
            fd = io_safe.web_open(workspace, parts, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        except FileExistsError:  # planted or left by a cut: reuse it only if it is these very bytes
            try:
                if hashlib.sha256(_read_file(workspace, parts)).hexdigest() != image.sha256:
                    raise Refusal("gallery_state", f"ya existe {parts[1]} con otros bytes; no se escribió nada")
            except FileNotFoundError as error:
                raise Refusal("gallery_state", "el archivo cambió mientras se guardaba") from error
        else:
            try:
                _write_all(fd, image.data)
            except BaseException:
                os.close(fd)
                io_safe.web_unlink(workspace, parts)  # a half-written file would block this hash for good
                raise
            os.close(fd)
    if line:
        _append_index(workspace, line)
    return entries


def _stage_images(ledger: Path, images, gallery: Gallery, *, via: str = "web") -> list[Entry]:
    """Stage normalized images and their index without changing a live file."""
    new, line, entries = _image_plan(images, gallery, via=via)
    if not line:
        return entries
    workspace = ledger.parent
    changes = []
    for image in new:
        parts = ("evidencia", image_name(image.sha256, image.mime))
        current = effects.read(workspace, parts)
        if current is not None and current != image.data:
            raise Refusal("gallery_state", "el archivo de imagen existente es diferente")
        changes.append(effects.FileChange(parts, current, image.data))
    index = effects.read(workspace, GALLERY_INDEX)
    if effects.key(index or b"") != gallery.digest:
        raise Refusal("stale", "el índice de Adjuntos cambió")
    changes.append(effects.FileChange(GALLERY_INDEX, index, (index or b"") + line))
    _ledger.stage_effect(ledger, changes)
    return entries


def _append_index(workspace: Path, line: bytes) -> None:
    fd = io_safe.web_open(workspace, GALLERY_INDEX, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    try:
        _write_all(fd, line)
    finally:
        os.close(fd)


def _read_file(workspace: Path, parts: tuple[str, ...]) -> bytes:
    fd = io_safe.web_open(workspace, parts, os.O_RDONLY)
    try:
        return _read_all(fd, GALLERY_IMAGE_MAX_BYTES)
    finally:
        os.close(fd)


def gallery_upload(ledger: Path, images) -> list[Entry]:
    """Store validated images (from prepare_images) in the workspace's gallery; an image already there is not rewritten."""
    workspace = ledger.parent
    with _locked(ledger):
        return _store_images(workspace, images, read_gallery(workspace))


def delete_stamp(ledger_digest: str, gallery_digest: str, comments_size: int = 0) -> str:
    """What a delete form saw: the ledger's and the index's bytes, and the size of the comments file (it only grows, so its size
    names its state; omitted when 0, so a workspace without comments keeps the stamp of before). Any change makes the delete stale."""
    return hashlib.sha256(f"{ledger_digest}\n{gallery_digest}{f'{chr(10)}{comments_size}' if comments_size > 0 else ''}".encode()).hexdigest()


def gallery_delete(ledger: Path, sha: str, ext: str, *, expect: str, confirm: bool, max_bytes: int | None = None) -> dict:
    """Delete one image from the gallery. Order: rows lose their record, the index gains a baja, the file is unlinked, so a
    failure leaves at most an unused image or a file already given up, never a row pointing at a deleted file."""
    workspace = ledger.parent
    if not (isinstance(sha, str) and SHA_RE.fullmatch(sha)):
        raise Refusal("not_found", "no existe esa imagen")
    with _locked(ledger, channel="web", operation="references"):
        snapshot = _ledger.database_snapshot(ledger, max_bytes)
        if snapshot is None:
            try:
                data = _read_regular(ledger, io_safe.LEDGER_MAX_BYTES if max_bytes is None else max_bytes)[0]
            except FileNotFoundError:
                data = b""
            scanned, bad = _scan_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
        else:
            scanned, bad = list(enumerate(snapshot[0], 1)), []
            digest = hashlib.sha256(str(snapshot[1]).encode()).hexdigest()
        if bad:
            raise Refusal("corrupt", f"ledger corrupto en la línea {bad[0][0]}; no se escribió nada")
        gallery = read_gallery(workspace)
        if gallery.error or gallery.bad:
            raise Refusal("gallery_state", "el índice de Adjuntos está roto o lleno; no se escribió nada")
        try:
            visible, comments_bad, comments_size = read_comments_state(ledger)
        except Refusal as error:
            raise Refusal("comments_state", "el archivo de comentarios está roto o lleno; no se escribió nada") from error
        if comments_bad:
            raise Refusal("comments_state", "el archivo de comentarios está roto o lleno; no se escribió nada")
        if delete_stamp(digest, gallery.digest, comments_size) != expect:
            raise Refusal("stale", "los hallazgos o Adjuntos cambiaron desde que se mostró; no se escribió nada")
        if not confirm:
            raise Refusal("no_confirm", "falta confirmar el borrado")
        entry = gallery.live.get(sha)
        if entry is None or IMAGE_EXT[entry.mime] != ext:
            raise Refusal("not_found", "no existe esa imagen")
        rows = [r for _, r in scanned]
        affected = [r for r in rows if any(x["sha256"] == sha for x in row_shots(r) or [])]
        ids = [r.get("id") for r in affected]
        if any(not isinstance(i, str) or sum(1 for r in rows if r.get("id") == i) != 1 for i in ids):
            raise Refusal("not_unique", "un hallazgo con esa imagen no tiene id único; no se escribió nada")
        parts = ("evidencia", image_name(sha, entry.mime))
        image = None
        try:
            image = _read_file(workspace, parts)
            if hashlib.sha256(image).hexdigest() != sha:
                raise Refusal("gallery_state", f"imagen alterada: no se borra ({sha})")
        except FileNotFoundError:
            pass
        missing = image is None
        used: list[str] = []

        def decide(states: dict[str, dict]):  # rebuilt under the comments lock: the live comments that show this image now
            events = [{"v": 1, "op": "edit", "finding": c["finding"], "comment": c["id"], "text": c["text"], "at": _now(), "via": "web",
                       "prev": c["last"], "images": [h for h in c["images"] if h != sha]}
                      for c in states.values() if not c["deleted"] and sha in c["images"]]
            used[:] = [e["comment"] for e in events]
            return events or None

        has_comments = comments_size > 0
        # the baja is sized before (b) from the comments that show the image now: decide can only find a subset, so the real line is shorter
        maybe = [c["id"] for cs in visible.values() for c in cs if sha in c.get("images", [])]
        event = {"evento": "baja", "sha256": sha, "at": _now(), "via": "web", "hallazgos": ids,
                 **({"comentarios": maybe} if maybe else {}), **({"archivo": "ausente"} if missing else {})}
        if gallery.size + len(json.dumps(event, separators=(",", ":")).encode()) + 1 > GALLERY_INDEX_MAX_BYTES:
            raise Refusal("gallery_state", "Adjuntos está lleno; no se escribió nada")
        if snapshot is not None:
            staged = []
            comments = effects.read(workspace, COMMENTS_PARTS)
            if len(comments or b"") != comments_size:
                raise Refusal("stale", "los comentarios cambiaron desde que se mostraron")
            states, broken = _fold_comments(comments or b"")
            if broken:
                raise Refusal("comments_state", "el archivo de comentarios está roto")
            events = decide(states) or []
            if events:
                appended = "".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n" for item in events).encode()
                if comments_size + len(appended) > COMMENTS_MAX_BYTES:
                    raise Refusal("comments_state", "el archivo de comentarios está lleno; no se escribió nada")
                staged.append(effects.FileChange(COMMENTS_PARTS, comments, (comments or b"") + appended))
        elif has_comments:  # (b) first, so a full or broken comments file refuses with nothing written
            try:
                _comment_append(ledger, False, decide)
            except Refusal as error:
                if error.kind in ("corrupt", "full", "too_large"):
                    raise Refusal("comments_state", "el archivo de comentarios está roto o lleno; no se escribió nada") from error
                raise
        if used != maybe:
            event.pop("comentarios", None)
            event.update({"comentarios": list(used)} if used else {})
        line = (json.dumps(event, separators=(",", ":")) + "\n").encode()
        for r in affected:
            r["evidence"]["screenshots"] = [x for x in r["evidence"]["screenshots"] if x["sha256"] != sha]
            r["updated"] = _now()
        if snapshot is not None:
            index = effects.read(workspace, GALLERY_INDEX)
            if effects.key(index or b"") != gallery.digest:
                raise Refusal("stale", "el índice de Adjuntos cambió")
            staged.append(effects.FileChange(GALLERY_INDEX, index, (index or b"") + line))
            staged.append(effects.FileChange(parts, image, None))
            _ledger.stage_effect(ledger, staged)
            _ledger._save(ledger, rows, result=sha)
            return {"sha256": sha, "hallazgos": ids, "archivo": "ausente" if missing else "borrado"}
        if affected:
            _ledger._save(ledger, rows)
        _append_index(workspace, line)
        if not missing:
            io_safe.web_unlink(workspace, ("evidencia", image_name(sha, entry.mime)))
    return {"sha256": sha, "hallazgos": ids, "archivo": "ausente" if missing else "borrado"}


def attach_row_images(ledger: Path, r: dict, *, images=(), captions=(), choose=(), remove=(), present=None, status=None, via: str = "web") -> None:
    """The transactional core of a row's screenshots, shared by set_evidence (web) and `findings.py add|set --screenshot` (cli).

    Runs under the caller's row lock (set_row's `check=` or add_row's `_locked`) and after its rules, so a refusal writes
    nothing, not even an image. `captions` pair with `images` by position; each new record carries `via` (and `pie` if any)."""
    workspace = ledger.parent
    fid = r.get("id", "?")
    choose, remove, present = list(dict.fromkeys(choose)), set(remove), present or {}
    caption_of = {i.sha256: c for i, c in zip(images, captions) if c}

    def with_look(shots: list) -> list:
        """The records with the captions of `present` applied: only a changed caption is written; an empty one drops its key."""
        out = []
        for x in shots:
            pie = None if x["sha256"] in remove else present.get(x["sha256"], {}).get("pie")
            if pie and pie != shot_pie(x):
                x = {**x, "pie": pie}
            elif pie == "" and shot_pie(x) != "":
                x = {k: v for k, v in x.items() if k != "pie"}
            out.append(x)
        return out

    evidence, shots = r.get("evidence", {}), row_shots(r)
    if shots is None:
        raise Refusal("evidence_not_object", f"{fid}: evidence o evidence.screenshots no tiene la forma esperada; no se escribió nada")
    attached = [x["sha256"] for x in shots]
    if not remove <= set(attached):
        raise Refusal("not_attached", "esa imagen no está adjunta a este hallazgo")
    if remove & set(choose):
        raise Refusal("conflict", "una imagen no puede elegirse y quitarse a la vez")
    if not set(present) <= set(attached):
        raise Refusal("not_attached", "esa imagen no está adjunta a este hallazgo")
    if any(not isinstance(look, dict) or any(k != "pie" or not isinstance(v, str) or len(v) > PIE_MAX or not v.isprintable() for k, v in look.items())
           for look in present.values()):
        raise Refusal("invalid_presentation", "un pie no es válido (una línea de hasta 200 caracteres); no se escribió nada")
    looked = with_look(shots)
    if not (choose or images):
        r["evidence"] = {**evidence, "screenshots": [x for x in looked if x["sha256"] not in remove]} if remove or looked != shots else evidence
        return
    gallery = read_gallery(workspace)
    if gallery.error or gallery.bad:
        raise Refusal("gallery_state", "el índice de Adjuntos está roto o lleno; no se escribió nada")
    if not all(isinstance(h, str) and h in gallery.live for h in choose):
        raise Refusal("not_in_gallery", "una imagen elegida no está en Adjuntos")
    wanted = list(dict.fromkeys([*choose, *(i.sha256 for i in images)]))
    if set(wanted) & set(attached) - remove:
        raise Refusal("already_attached", "esa imagen ya está adjunta a este hallazgo")
    if len(attached) - len(remove) + len(wanted) > ROW_MAX_IMAGES:
        raise Refusal("limit", f"un hallazgo admite {ROW_MAX_IMAGES} imágenes; no se escribió nada")
    stored = (_stage_images(ledger, list(images), gallery, via=via) if _ledger.active_database(ledger)
              else _store_images(workspace, list(images), gallery, via=via))
    entries = {e.sha256: e for e in stored}
    entries.update({h: gallery.live[h] for h in choose})
    now, estado = _now(), status or r.get("status")
    new = [{"sha256": h, "type": entries[h].mime, "estado": estado, "added": now, "via": via, **({"pie": caption_of[h]} if h in caption_of else {})}
           for h in wanted]
    r["evidence"] = {**evidence, "screenshots": [x for x in looked if x["sha256"] not in remove] + new}


def set_evidence(ledger: Path, fid: str, *, status=None, corroboration=None, blocker=None, expect=None, max_bytes=None,
                 images=(), choose=(), remove=(), retest=None, refutation=None, present=None) -> tuple[str | None, dict]:
    """set_row plus the row's screenshots: attach images (from the gallery by sha256, or new from prepare_images), remove some
    and set the caption (`present`: {sha256: {"pie": value}}) of those that stay, all under set_row's lock and
    after its rules, so a refusal writes nothing, not even an image."""
    def commit(r: dict) -> None:
        attach_row_images(ledger, r, images=images, choose=choose, remove=remove, present=present, status=status, via="web")

    return set_row(ledger, fid, status=status, corroboration=corroboration, blocker=blocker, expect=expect, max_bytes=max_bytes, check=commit,
                   retest=retest, refutation=refutation, channel="web")
