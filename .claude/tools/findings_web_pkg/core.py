"""Core types, constants, code-hash tracking, workspace/ledger readers, multipart and CSRF tickets."""
from __future__ import annotations
import hashlib, hmac, html, os, re, secrets, stat, threading
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs

from findings_pkg import contract, cut, io_safe
from findings_pkg.ledger import POSTGRES_REQUIRED, database_snapshot
from findings_pkg.io_safe import Refusal, _blank, _read_regular
from findings_pkg.ledger import SEVERITIES, STATUSES, _scan, _scan_bytes
from findings_pkg.branding import DRAFT_FIELD_MAX, DRAFT_MAX_KEYS, TEMPLATES_DIR
from findings_pkg.images import GALLERY_IMAGE_MAX_BYTES, IMAGE_MAX_BYTES, UPLOAD_MAX_FILES
from findings_web_pkg.i18n import T

HERE = Path(__file__).resolve().parent.parent


def code_files() -> tuple[Path, ...]:
    """The served code as it is on disk now: a new version may add or delete files."""
    return tuple(sorted([
        HERE / "findings_web.py",
        HERE / "findings.py",
        HERE / "sanitize_target_content.py",
        HERE / "kb_manifest.py",
        *(HERE / "findings_pkg").glob("*.py"),
        *(HERE / "findings_web_pkg").glob("*.py"),
        *(HERE / "findings_web_pkg" / "static").glob("*"),
    ]))  # kb_manifest: spec 041, the playbook mark; *_pkg: spec 049; static: read at import, so it is served code


CODE_FILES = code_files()


DEFAULT_PORT = 4355


NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}")


LINE_RE = re.compile(r"[1-9][0-9]{0,9}")


UNREADABLE = "no se pudo leer el ledger"


LEDGER_MAX_BYTES = 64 * 2**20  # every page view reads the whole ledger; evidence.output is target-derived


SIN_CORROBORACION = "sin corroboración"


MAX_BODY = 65536


UNRENDERABLE = "(valor anidado que no se puede mostrar)"


# GEKKO_PG_PASSWORD: the operational role's key, without which the module cannot read the ledger. Never the admin or LLM keys.
DETACHED_ENV = ("PATH", "HOME", "XDG_CONFIG_HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "GEKKO_PG_PASSWORD")


def pg_key_missing(root: Path) -> bool:
    """The installation asks for a password and this process did not get one."""
    try:
        marker = cut._read_state(root / cut.STATE / "findings-installation.json")
        name = marker["connection"].get("password_env") if marker else None
    except (Refusal, OSError, KeyError, AttributeError, TypeError):
        return False
    return bool(name) and not os.environ.get(name)


CHAT_PATH = re.compile(r"/w/([^/]+)/f/([1-9][0-9]{0,9})/chat(?:/(aplicar|deshacer|vaciar))?")


def code_hash(files: tuple[Path, ...]) -> str:
    """sha256 of the module file followed by findings.py; '' if either cannot be read."""
    digest = hashlib.sha256()
    try:
        for f in files:
            digest.update(f.read_bytes())
    except OSError:
        return ""
    return digest.hexdigest()


LOADED_HASH = code_hash(CODE_FILES)


@dataclass(frozen=True)
class Ctx:
    root: Path
    port: int
    peer_ok: bool
    templates: Path = TEMPLATES_DIR
    loaded_hash: str = LOADED_HASH
    restart: threading.Event = field(default_factory=threading.Event)
    theme: str = ""  # the chosen theme from the cookie: "claro", "oscuro" or "" (follow the system)
    back: str = "/"  # path + query of the request being answered: where the theme form returns to
    secret: bytes = field(default_factory=secrets.token_bytes)
    too_long: bool = False
    state_message: str = ""
    state_values: dict[str, str] = field(default_factory=dict)
    chat_busy: threading.Lock = field(default_factory=threading.Lock)  # one question at a time in the whole module
    chat_lock: threading.Lock = field(default_factory=threading.Lock)  # read-check-append of a history; never held while waiting for the Provider
    stopping: threading.Event = field(default_factory=threading.Event)
    pdf_busy: threading.Lock = field(default_factory=threading.Lock)
    response_scope: ExitStack | None = None
    client_gone: Callable[[], bool] = lambda: False  # the Handler sets it: has the browser closed its end?
    chat_message: str = ""
    chat_question: str = ""
    chat_output: bool = False
    edit_open: bool = False  # answer with the edit form open (a refused or calculated edit)
    edit_values: dict[str, str] = field(default_factory=dict)  # what the operator sent, to draw the form again
    edit_message: str = ""
    comment_message: str = ""
    comment_text: str = ""
    bar: str = ""  # the sidebar choice from the cookie: "plegada", "abierta" or "" (follow the width)
    draft_values: dict[str, str] = field(default_factory=dict)  # what the operator sent to the draft form, to draw it and the preview again
    draft_message: str = ""
    draft_path: str = ""  # spec 063a (REQ-RPT-105, CA3): la ruta que el aviso del borrador muestra en <code class="ruta"> ("" = no hay ruta que mostrar)
    draft_huerfanos: tuple[tuple[str, str], ...] = ()  # spec 063b (P-10): texto escrito en un campo que la plantilla ya no tiene; se redibuja en un <textarea readonly> fuera del formulario
    kb_ws: str | None = None  # the workspace a KB page was opened from (/w/<ws>/kb…): its sidebar stays; the KB is the same
    draft_state: str = ""  # spec 029 D5: "error" when `accion=guardar` was refused, "parcial" when the text was saved and the brand was not
    comment_chosen: str = ""  # the boxes ticked in a rejected add-comment form
    comment_editing: str = ""  # the comment whose textarea is open ("" with comment_text: the add form)
    partes: dict | None = field(default=None, compare=False)  # spec 064b: response-local fragment captures


def text(v) -> str:
    """The ONE coercion of a ledger value to text; hand-written rows can hold any JSON type."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return "\n".join(i if isinstance(i, str) else "" if i is None else dump(i) for i in v)
    return dump(v)


def dump(v) -> str:
    try:
        return contract.dumps_exact(v)
    except (RecursionError, ValueError):
        return UNRENDERABLE


_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")


def esc(v) -> str:
    return html.escape(_CONTROL.sub("�", text(v)), quote=True)


def present(v) -> bool:
    return text(v).strip() != ""


def dash(v) -> str:
    return esc(v) if present(v) else "—"


def clip(v, limit: int = 200) -> str:
    """A ledger value cut for a table cell: the ledger bounds the file, not each value."""
    shown = text(v)
    return shown if len(shown) <= limit else shown[:limit - 1] + "…"


def items(v) -> list[str]:
    return [text(i) for i in v] if isinstance(v, list) else ([text(v)] if present(v) else [])


def _class_of(v, table: dict[str, str], other: str) -> str:
    return table.get(v, other) if isinstance(v, str) else other


SEV_CLASS = {s: f"sev-{s}" for s in SEVERITIES}


STATUS_CLASS = {s: f"st-{s.replace('_', '-')}" for s in STATUSES}


def severity_rank(row: dict) -> int:
    s = row.get("severity")
    return SEVERITIES.index(s) if isinstance(s, str) and s in SEVERITIES else -1


SEV_LABEL = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Info"}


STATUS_LABEL = {"hypothesis": "Hipótesis", "triaged": "Triado", "needs_validation": "Por validar", "confirmed": "Confirmado", "refuted": "Refutado", "remediated": "Remediado"}


MESES = ("ene.", "feb.", "mar.", "abr.", "may.", "jun.", "jul.", "ago.", "sep.", "oct.", "nov.", "dic.")


def short_date(v: object) -> str:
    """Web-only date as «17 nov. 2026»; anything that is not an ISO date stays as dash() shows it."""
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})(?:T[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)?", text(v), re.ASCII)
    try:
        datetime(int(m[1]), int(m[2]), int(m[3]))
    except (TypeError, ValueError):
        return dash(v)
    return f"{int(m[3])} {T(MESES[int(m[2]) - 1])} {m[1]}"


def short_stamp(v: object) -> str:
    """Web-only «17 nov. 2026 19:32» (the ledger's own UTC clock); anything else falls back to short_date."""
    m = re.match(r"\d{4}-\d{2}-\d{2}T(\d{2}):(\d{2})", text(v), re.ASCII)
    if not (m and short_date(v) != dash(v)):
        return short_date(v)
    zone = re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(Z|[+-]\d{2}:\d{2})?$", text(v), re.ASCII)
    return f"{short_date(v)} {m[1]}:{m[2]}" + (" UTC" if zone and zone[1] == "Z" else f" {zone[1]}" if zone and zone[1] else "")


OWN_SVG = re.compile(r'<svg class="ico" aria-hidden="true"><use href="#i-(?:grid|shield|file|arrow|download|circle-check|clock|alert|search|left|image|pencil|trash|fingerprint|eye|layers|expand|book|library)"/></svg>')


def ico(name: str) -> str:
    return f'<svg class="ico" aria-hidden="true"><use href="#i-{name}"/></svg>'


def sev_pill(row: dict) -> str:
    v = row.get("severity")
    label = (T("sin severidad") if not present(v) else T(SEV_LABEL[v]) if isinstance(v, str) and v in SEV_CLASS
             else T("severidad desconocida: «{v}»", v=esc(v)))
    return (f'<span class="severity {_class_of(v, SEV_CLASS, "sev-other")}">'
            f'<i class="severity-mark" aria-hidden="true"></i><span>{label}</span></span>')


def status_pill(row: dict) -> str:
    v = row.get("status")
    label = (T("sin estado") if not present(v) else T(STATUS_LABEL[v]) if isinstance(v, str) and v in STATUS_CLASS
             else T("estado desconocido: «{v}»", v=esc(v)))
    state = f'<span class="state {_class_of(v, STATUS_CLASS, "st-other")}">{label}</span>'
    return (state + (f' <span class="signal-warning">{T(SIN_CORROBORACION)}</span>' if unsupported_confirmed(row) else "")
            + (f' <span class="signal-warning">{T("sin nota de refutación")}</span>' if row.get("status") == "refuted" and _blank(row.get("refutation")) else ""))


def unsupported_confirmed(row: dict) -> bool:
    return row.get("status") == "confirmed" and _blank(row.get("corroboration"))


def report_gap(row: dict) -> str:
    """Why a confirmed or remediated row is left out of the report; empty when it is not."""
    if row.get("status") not in ("confirmed", "remediated"):
        return ""
    if _blank(row.get("corroboration")):
        return "sin corroboración"
    return "sin nota de nueva prueba" if row.get("status") == "remediated" and _blank(row.get("retest")) else ""


def evidence_parts(row: dict) -> tuple[str, str, str]:
    ev = row.get("evidence")
    if isinstance(ev, dict):
        return text(ev.get("command")), text(ev.get("artifact")), text(ev.get("output"))
    return "", "", text(ev)


def valid_name(name: str) -> bool:
    return NAME_RE.fullmatch(name) is not None and ".." not in name and name != "none"


def discover(root: Path) -> list[str]:
    """Same rule as the launcher menu (+ confinement): re-evaluated on every request, no cache."""
    base = root / "engagements"
    try:
        names = sorted(e.name for e in os.scandir(base))
    except OSError:
        return []
    real_base = os.path.realpath(base)
    found = []
    for name in names:
        d = base / name
        if not valid_name(name) or not d.is_dir() or not (d / "scope.txt").is_file():
            continue
        if os.path.realpath(d).startswith(real_base + os.sep):
            found.append(name)
    return found


@dataclass(frozen=True)
class Ledger:
    rows: list[tuple[int, dict]]
    bad: list[tuple[int, str]]
    mtime: float | None
    error: str | None = None
    digest: str = ""
    database: bool = False
    can_migrate: bool = False

    @property
    def total(self) -> int:
        return len(self.rows) + len(self.bad)

    @property
    def confirmed(self) -> int:
        return sum(1 for _, r in self.rows if r.get("status") == "confirmed")

    def count_severity(self, severity: str) -> int:
        return sum(1 for _, r in self.rows if r.get("severity") == severity)


def read_ledger(root: Path, name: str, *, installation: Callable = cut.status) -> Ledger:
    path = root / "engagements" / name / "findings.jsonl"
    try:
        snapshot = database_snapshot(path, LEDGER_MAX_BYTES, require_ready=True)
        if snapshot is not None:
            rows, revision = snapshot
            return Ledger(list(enumerate(rows, 1)), [], None, digest=hashlib.sha256(str(revision).encode()).hexdigest(), database=True)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return Ledger([], [], None, digest=hashlib.sha256(b"").hexdigest())
        if not stat.S_ISREG(info.st_mode):  # a symlink, FIFO, directory or device is never opened
            return Ledger([], [], None, T(UNREADABLE))
        data, info = _read_regular(path, LEDGER_MAX_BYTES)  # swapped since the lstat: refused, never followed or read
        rows, bad = _scan_bytes(data)
    except Refusal as refusal:
        cause = refusal.kind
        if cause in {"migration_pending", "not_initialized"}:
            diagnostic = installation(root)
            if cause == "migration_pending" and diagnostic["state"] == "ready":
                if not cut.local_scope(path.parent):
                    return Ledger([], [], None, T(UNREADABLE))
                return Ledger([], [], None, T("migración del espacio pendiente"), can_migrate=True)
            if cause == "not_initialized" and diagnostic["state"] == "service_absent":
                return Ledger([], [], None, T(UNREADABLE))
            cause = diagnostic.get("pending", diagnostic["state"])
        setup = T("Instalación o actualización de PostgreSQL pendiente. Revisá ./setup.sh --postgres-status.")
        offline = T("PostgreSQL inaccesible. Revisá el servicio local y recargá la página.")
        if cause == "unavailable" and pg_key_missing(root):
            offline = T("Falta la clave de PostgreSQL en el servidor de Reportes. Paralo con pkill -f 'findings_web.py serve' "
                        "y usá /gekko-report en una sesión abierta con la clave.")
        incomplete = T("corte de PostgreSQL incompleto. Revisá el estado de la migración antes de reanudarla.")
        notices = {
            "too_large": too_large(),
            "installation": setup, "schema_incompatible": setup, "not_initialized": setup,
            "service_absent": offline, "unavailable": offline, "config_socket": offline,
            "permission": T("PostgreSQL sin permisos suficientes. Revisá ./setup.sh --postgres-status."),
            "cut": incomplete, "cut_inconsistent": incomplete,
            "effects_pending": T("guardado en PostgreSQL; hay efectos de adjuntos pendientes"),
            "restore_incomplete": T("restauración incompleta: faltan referencias locales"),
            "history_key_missing": T("historia incompleta: falta la clave local"),
            "history_incomplete": T("historia incompleta: sello del registro incoherente"),
        }
        return Ledger([], [], None, notices.get(cause, T(UNREADABLE)))
    except (OSError, ValueError, RecursionError):  # ValueError: >4300-digit int; RecursionError: absurd nesting
        return Ledger([], [], None, T(UNREADABLE))
    return Ledger(rows, bad, info.st_mtime, digest=hashlib.sha256(data).hexdigest())


def too_large() -> str:
    return T("ledger demasiado grande (máx. {n} MiB)", n=LEDGER_MAX_BYTES >> 20)


SEVERITY_TOKENS = (*SEVERITIES, "other")


THEME_CLASS = {"claro": "tema-claro", "oscuro": "tema-oscuro"}


THEME_COOKIE_RE = re.compile(r"(?:^|;[ \t]*)gekko_tema=(claro|oscuro)[ \t]*(?:;|$)")


Response = tuple[int, list[tuple[str, str]], bytes]


def editable_reason(ledger: Path, row: dict, bad_lines: list[tuple[int, str]]) -> str:
    try:
        mode = os.lstat(ledger).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            return T("El archivo findings.jsonl no es un archivo regular.")
    except FileNotFoundError:
        pass
    except OSError:
        return T("No se pudo comprobar el registro de hallazgos.")
    if bad_lines:
        return T("El ledger contiene líneas inválidas; no se puede cambiar el estado.")
    fid = row.get("id")
    if not isinstance(fid, str) or not fid:
        return T("Esta fila no tiene un id válido.")
    try:
        rows, bad = _scan(ledger, LEDGER_MAX_BYTES)
    except Refusal as refusal:
        return T("No se puede cambiar el estado: {cause}.", cause=too_large()) if refusal.kind == "too_large" else \
            T("El archivo findings.jsonl no es un archivo regular.")
    except (OSError, ValueError):
        return T("No se pudo leer el ledger.")
    if bad:
        return T("El ledger contiene líneas inválidas; no se puede cambiar el estado.")
    if sum(1 for _, candidate in rows if candidate.get("id") == fid) != 1:
        return T("El id de esta fila no aparece exactamente una vez.")
    if getattr(row, "revision", None) is None and not cut.jsonl_fixture(ledger):
        return T(POSTGRES_REQUIRED)
    return ""


FILE_LIMITS = f'data-max-archivos="{UPLOAD_MAX_FILES}" data-max-bytes="{GALLERY_IMAGE_MAX_BYTES}"'  # the limits of the server, for the script to check before sending


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


EDIT_PATH = re.compile(r"/w/([^/]+)/f/([1-9][0-9]{0,9})/editar")


COMMENT_PATH = re.compile(r"/w/([^/]+)/f/([1-9][0-9]{0,9})/comentario")


def ticket(ctx: Ctx, kind: str, *parts: str) -> str:
    """Signature of one write form. «kind:» opens the signed message, so a ticket of one kind never opens another, and none opens
    the state action or the chat, whose messages start with their own word and carry no colon."""
    message = "\n".join([kind + ":", *parts]).encode("utf-8", errors="surrogatepass")  # a ledger id may hold a lone surrogate
    return hmac.new(ctx.secret, message, hashlib.sha256).hexdigest()


def ticket_ok(ctx: Ctx, supplied: str, kind: str, *parts: str) -> bool:
    return hmac.compare_digest(ticket(ctx, kind, *parts).encode("ascii"), supplied.encode("utf-8"))


def field_text(v) -> str:
    return f"<p>{esc(v)}</p>" if present(v) else '<p class="empty">—</p>'


EVIDENCE_VIEW = re.compile(r"/w/([^/]+)/f/([1-9][0-9]{0,9})/evidencia/([0-4])")


BACK_RE = re.compile(r"(?:/w/([^/?]+))?(/[^?]*)(?:\?[!-\[\]-~]{0,400})?")


THEME_COOKIE = "gekko_tema"


BAR_COOKIE = "gekko_barra"


BAR_COOKIE_RE = re.compile(r"(?:^|;[ \t]*)gekko_barra=(plegada|abierta)[ \t]*(?:;|$)")


def safe_back(value: str) -> str:
    """`volver` is a request value: only a page of this module (optionally with a plain query) may become a Location."""
    m = BACK_RE.fullmatch(value)
    if not m or (m[1] is not None and not valid_name(m[1])):
        return "/"
    workspace, path = m.groups()
    if path in ("/", "/kb", "/kb/agregar", "/biblioteca"):
        return value
    entry = KB_ENTRY_PAGE.fullmatch(path)
    if entry and entry[1] in KB_CATEGORIES and kb_name_ok(entry[2]):
        return value
    if re.fullmatch(r"/biblioteca/[0-9a-f]{16}(?:/editar|/borrar)?", path):
        return value
    if workspace and (path in ("/reporte", "/galeria", "/mapa", "/grafo", "/matriz")
                      or re.fullmatch(r"/f/[1-9][0-9]{0,9}(?:/biblioteca)?|/biblioteca/[0-9a-f]{16}/hipotesis", path)):
        return value
    return "/"


def bar_cookie(headers: dict[str, str]) -> str:
    m = BAR_COOKIE_RE.search(headers.get("cookie", ""))
    return m[1] if m else ""


DRAFT_MAX_BODY = DRAFT_MAX_KEYS * 3 * DRAFT_FIELD_MAX + 32768  # up to 17 fields of 4096 bytes written as %XX (x3), plus names, sizes and the ticket


PAUSA_MAX_BYTES = 2**20  # spec 064b D-5 (C): auto refresh only while the last sheet is under this


DRAFT_PATH = re.compile(r"/w/([^/]+)/reporte/borrador")


FRAGMENT_PATH = re.compile(r"/w/([^/]+)/reporte/fragmento")


CAPTURE_PATH = re.compile(r"/w/([^/]+)/reporte/captura")


PDF_PATH = re.compile(r"/w/([^/]+)/reporte\.pdf")  # spec 066 W2 (REQ-RPT-109): POST-only PDF route


PDF_DATA_FIELDS = ("tipo", "idioma", "plantilla", "logo", "logo_cliente", "ledger", "borrador")


PDF_FIELDS = (*PDF_DATA_FIELDS, "ficha")


PDF_POST_MAX_BODY = 2048  # spec 066 §2.2: 8 fixed urlencoded fields (410 B raw * 3 + 76 B keys/seps = 1306 B -> 2048 B)


def parse_pdf_form(body: bytes) -> dict[str, str] | None:
    """Strict closed-set urlencoded parser for POST /w/<ws>/reporte.pdf (spec 066 §2.2, AC6, REQ-RPT-109).
    Missing or empty `ficha` is preserved for the post-workspace 403 check; missing/empty data fields,
    unknown keys, and any duplicate key (including `ficha`) return None (400)."""
    try:
        raw = body.decode("utf-8", errors="strict")
        form = parse_qs(raw, keep_blank_values=True, strict_parsing=True, encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None
    keys = set(form.keys())
    if not keys.issubset(PDF_FIELDS) or not set(PDF_DATA_FIELDS).issubset(keys):
        return None
    if any(len(vals) != 1 for vals in form.values()):
        return None
    if any(form[k][0] == "" for k in PDF_DATA_FIELDS):
        return None
    return {k: form[k][0] for k in form}


LOGO_PATH = re.compile(r"/w/([^/]+)/reporte/logo-cliente")


MARCA_PATH = re.compile(r"/w/([^/]+)/reporte/marca")  # spec 027 D10: the brand library is written from the report, never from a page of its own



SIZE_FIELD = re.compile(r"tamano-([0-9a-f]{64})")


DRAFT_DIR = (".gekko-web", "borradores")


DRAFT_LOCK_SECONDS = 3.0  # a lock held by someone else must not park a request thread for good


DRAFT_LABELS = {"titulo": "Título", "cliente": "Cliente", "periodo": "Período", "version": "Versión", "autor": "Autor",
                "clasificacion": "Clasificación", "resumen": "Resumen", "alcance": "Alcance", "metodologia": "Metodología",
                "limitaciones": "Limitaciones", "recomendaciones": "Recomendaciones"}


BRAND_LINE = "GEKKO · Offensive Security"


STATE_PATH = re.compile(r"/w/([^/]+)/f/([1-9][0-9]{0,9})/estado")


GALLERY_PAGE = re.compile(r"/w/([^/]+)/galeria")


MAP_PAGE = re.compile(r"/w/([^/]+)/mapa")


GRAPH_PAGE = re.compile(r"/w/([^/]+)/grafo")


MATRIX_PAGE = re.compile(r"/w/([^/]+)/matriz")


MULTIPART_BODY = 20 * 2**20 + 65536  # four 5 MiB images plus their text parts


BRAND_MAX_BODY = IMAGE_MAX_BYTES + MAX_BODY  # one logo plus the text parts of the brand form
CAPTURE_MAX_BODY = GALLERY_IMAGE_MAX_BYTES + MAX_BODY  # spec 064b: one image plus the text parts of the capture form
LIBRARY_IMPORT_MAX_BODY = 4 * 2**20 + MAX_BODY  # spec 065b: one SysReptor JSON file plus multipart fields
IMPORT_ONE_FILE_NOTICE = "Elige un archivo de plantilla, uno solo."


def body_limit(path: str, content_type: str = "") -> int:
    if re.fullmatch(r"/(?:w/[^/]+/)?biblioteca/importar", path) and content_type.lower().startswith("multipart/form-data"):
        return LIBRARY_IMPORT_MAX_BODY
    if PDF_PATH.fullmatch(path):
        return PDF_POST_MAX_BODY
    if CAPTURE_PATH.fullmatch(path) and content_type.lower().startswith("multipart/form-data"):
        return CAPTURE_MAX_BODY
    if FRAGMENT_PATH.fullmatch(path):
        return DRAFT_MAX_BODY
    if (MARCA_PATH.fullmatch(path) or LOGO_PATH.fullmatch(path)) and content_type.lower().startswith("multipart/form-data"):
        return BRAND_MAX_BODY
    if (STATE_PATH.fullmatch(path) or GALLERY_PAGE.fullmatch(path) or COMMENT_PATH.fullmatch(path)) and content_type.lower().startswith("multipart/form-data"):
        return MULTIPART_BODY
    return DRAFT_MAX_BODY if DRAFT_PATH.fullmatch(path) else MAX_BODY


class MultipartError(Exception):
    def __init__(self, status: int):
        self.status = status


_DISPOSITION = re.compile(r'content-disposition:\s*form-data;\s*name="([^"\r\n]*)"(?:;\s*filename="([^"\r\n]*)")?\s*', re.I)


def parse_multipart(body: bytes, content_type: str) -> tuple[dict[str, list[str]], list[bytes]]:
    """(text fields by name, uploaded files in order) of a browser's multipart/form-data. Anything else is 400 (MultipartError);
    text over MAX_BODY is 413. No preamble, no epilogue, at most 256 parts, files only in `archivo`, text only as strict UTF-8.
    The filename is never kept. Plain bytes operations: no email parser, no regex over the body."""
    found = re.search(r'boundary=(?:"([^"\r\n]+)"|([^;\s"]+))', content_type)
    boundary = ((found[1] or found[2]) if found else "").encode("ascii", "replace")
    if not content_type.lower().startswith("multipart/form-data") or not 0 < len(boundary) <= 70:
        raise MultipartError(400)
    delimiter = b"--" + boundary
    if body.count(delimiter) > 257 or not body.startswith(delimiter + b"\r\n"):
        raise MultipartError(400)
    chunks = body[len(delimiter):].split(b"\r\n" + delimiter)
    if len(chunks) < 2 or chunks[-1] not in (b"--", b"--\r\n") or not all(c.startswith(b"\r\n") for c in chunks[:-1]):
        raise MultipartError(400)
    text: dict[str, list[str]] = {}
    files: list[bytes] = []
    size = 0
    for chunk in chunks[:-1]:
        head, separator, data = chunk[2:].partition(b"\r\n\r\n")
        try:
            lines = head.decode("utf-8").split("\r\n")
        except UnicodeDecodeError as error:
            raise MultipartError(400) from error
        disposition = [m for m in (_DISPOSITION.fullmatch(line) for line in lines) if m]
        if not separator or len(disposition) != 1:
            raise MultipartError(400)
        name, filename = disposition[0][1], disposition[0][2]
        if (name == "archivo") != (filename is not None):
            raise MultipartError(400)
        if name == "archivo":
            if filename or data:  # an empty filename with no bytes: the browser's "no file chosen"
                files.append(data)
            continue
        size += len(head) + len(data)
        if size > MAX_BODY:
            raise MultipartError(413)
        try:
            text.setdefault(name, []).append(data.decode("utf-8"))
        except UnicodeDecodeError as error:
            raise MultipartError(400) from error
    return text, files


GALLERY_IMG = re.compile(r"/w/([^/]+)/galeria/([0-9a-f]{64})\.(png|jpg)")


GALLERY_DEL = re.compile(r"/w/([^/]+)/galeria/([0-9a-f]{64})\.(png|jpg)/borrar")


KB_REPO = HERE.parent.parent  # the module's own repo: its kb/ is the one the launcher seals (D3); never under the workspaces' root


KB_CATEGORIES = ("tools", "techniques", "payloads", "platforms", "writeups")  # D7: research/, _graph/ and the root of kb/ are not shown

KB_ENTRY_PAGE = re.compile(r"/kb/([^/]+)/([^/]+)")
KB_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,80}", re.ASCII)  # a file name without .md


def kb_name_ok(name: str) -> bool:
    return KB_NAME_RE.fullmatch(name) is not None and ".." not in name


KB_ENTRY_MAX = 256 * 1024  # bytes of one entry (the largest one had 68 861 on 2026-12-11)


KB_READ_BUDGET = 32 * 2**20  # bytes read per visit by the index and the search (D4)


def kb_open_category(repo: Path, cat: str) -> int:
    """The directory kb/<cat> of `repo`, walked by dir_fd without following a link in any component (web_open)."""
    return io_safe.web_open(repo, ("kb", cat), os.O_RDONLY | os.O_DIRECTORY)


def kb_read(repo: Path, cat: str, name: str) -> bytes:
    fd = kb_open_category(repo, cat)
    try:
        return _read_regular(name + ".md", KB_ENTRY_MAX, dir_fd=fd)[0]
    finally:
        os.close(fd)


def kb_base(ctx: Ctx) -> str:
    return f"/w/{ctx.kb_ws}/kb" if ctx.kb_ws else "/kb"


def root_id(root: Path) -> str:
    return hashlib.sha256(os.path.realpath(root).encode()).hexdigest()[:16]
