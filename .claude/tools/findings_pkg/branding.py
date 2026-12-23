"""Brands, client logos, report templates and draft validation."""
from __future__ import annotations
import base64, binascii, contextlib, errno, hashlib, json, os, re, secrets, stat, unicodedata
from pathlib import Path
from typing import NamedTuple

from findings_pkg import io_safe
from findings_pkg.io_safe import (
    Refusal, SHA_RE, _LINE_BREAKS, _NO_CONTROL, _blank, _oneline, _read_regular,
    replace_file,
)
from findings_pkg.images import (
    GALLERY_MAX_LIVE, IMAGE_MAX_BYTES, IMAGE_MAX_SIDE, strip_image_metadata, validate_image,
)

TAMANOS = {"pequeña": "f-p", "mediana": "f-m", "grande": "f-g"}


SIZE_DEFAULT = "grande"


# spec 063a (REQ-RPT-105): la clave del borrador que apunta a la copia fijada, y la carpeta del almacén bajo brand_root().
# El test las fija aquí; renombrar la clave sólo cambia junto con el test que la escribe.
PIN_KEY = "plantilla_fijada"
PINNED_DIR = ("gekko", "plantillas-fijadas")


REPORT_IMAGES_MAX_BYTES = 16 * 2**20


def lists_captures(template: Plantilla) -> bool:
    return any("capturas" in s.get("hallazgos", {}).get("campos", ()) for s in template.datos["secciones"])


def uses_markdown(template: Plantilla | dict) -> bool:
    """Spec 062b: the template opted into the safe Markdown (`markdown: true` at the root, validated strict)."""
    datos = template.datos if isinstance(template, Plantilla) else template
    return datos.get("markdown") is True


def has_tables(template: Plantilla | dict) -> bool:
    datos = template.datos if isinstance(template, Plantilla) else template
    return any("cuadro" in s for s in datos["secciones"])


def is_dark_template(template: Plantilla | dict) -> bool:
    datos = template.datos if isinstance(template, Plantilla) else template
    return datos.get("tema", "claro") == "oscuro"


def uses_grid_card(template: Plantilla | dict) -> bool:
    datos = template.datos if isinstance(template, Plantilla) else template
    return any(s.get("hallazgos", {}).get("ficha") == "grilla" for s in datos["secciones"])


_COMMON_DRAFT = ("titulo", "cliente", "periodo", "version", "autor", "clasificacion", "resumen", "alcance")


DRAFT_FIELDS = {"tecnico": (*_COMMON_DRAFT, "metodologia", "limitaciones", "recomendaciones"),
                "ejecutivo": (*_COMMON_DRAFT, "limitaciones", "recomendaciones")}


ONE_LINE = ("titulo", "cliente", "periodo", "version", "autor", "clasificacion")


DRAFT_KEYS = ("titulo", "cliente", "periodo", "version", "autor", "clasificacion", "resumen", "alcance", "metodologia", "limitaciones", "recomendaciones")


_CUSTOM_KEY = re.compile(r"x_[a-z0-9_]{1,22}\Z")


EXTRA_MAX = 6


DRAFT_MAX_KEYS = len(DRAFT_KEYS) + EXTRA_MAX


TABLE_MAX_COLS = 8


TABLE_MAX_ROWS = 100


DRAFT_FIELD_MAX = 4096


DRAFT_MAX_BYTES = 6 * DRAFT_MAX_KEYS * DRAFT_FIELD_MAX + DRAFT_FIELD_MAX + 100 * GALLERY_MAX_LIVE + 64 + 464 + len(PIN_KEY) + 64 + 8  # worst JSON escape is 6 bytes per byte; plus the sizes of 200 captures, the brand id, `papel`, `orden` (12 keys with an ordinal), `ocultar_artefactos` and `ocultar_logo` (specs 060 and 061), and the pinned-copy reference: PIN_KEY, a sha256 and its separator (spec 063a)


PAPELES = ("a4", "carta")


TEMAS = ("claro", "oscuro")


_PROSE = {"resumen": "summary", "alcance": "scope", "metodologia": "methodology", "limitaciones": "limitations",
          "recomendaciones": "recommendations"}


def _template_map(plantillas=None):
    return load_templates()[0] if plantillas is None else plantillas


def section_keys(template: dict) -> list[str]:
    """One key per section of a template (its `datos`), in the template's order: the prose or table it carries, `hallazgos`, `remediacion_plazo` or `conteo`; `-2`, `-3`… from the second of a type."""
    seen, keys = {}, []
    for spec in template["secciones"]:
        kind = (spec["prosa"] if "prosa" in spec else spec["cuadro"] if "cuadro" in spec
                else "hallazgos" if "hallazgos" in spec else "remediacion_plazo" if "remediacion_plazo" in spec else "conteo")
        seen[kind] = seen.get(kind, 0) + 1
        keys.append(kind if seen[kind] == 1 else f"{kind}-{seen[kind]}")
    return keys


def parse_editorial_table(raw: str, key: str = "cuadro") -> tuple[list[str], list[list[str]]] | None:
    """Parse a pipe- or tab-separated editorial table into (headers, rows), None when blank, or Refusal('invalid_draft')."""
    if not isinstance(raw, str):
        raise Refusal("invalid_draft", f"{key}: debe ser texto")
    if _blank(raw):
        return None
    lines: list[tuple[int, str]] = []
    for lineno, line in enumerate(raw.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if not _blank(line):
            lines.append((lineno, line))
    if not lines:
        return None
    first_lineno, first_line = lines[0]
    tab_mode = "\t" in first_line

    def split_row(line: str) -> list[str]:
        if tab_mode:
            return [cell.strip() for cell in line.split("\t")]
        s = line.strip()
        if s.startswith("|"):
            s = s[1:]
        if s.endswith("|") and not s.endswith("\\|"):
            s = s[:-1]
        cells, buf, i, n = [], [], 0, len(s)
        while i < n:
            if s[i] == "\\" and i + 1 < n and s[i + 1] == "|":
                buf.append("|")
                i += 2
            elif s[i] == "|":
                cells.append("".join(buf).strip())
                buf = []
                i += 1
            else:
                buf.append(s[i])
                i += 1
        cells.append("".join(buf).strip())
        return cells

    raw_headers = split_row(first_line)
    ncols = len(raw_headers)
    if not 1 <= ncols <= TABLE_MAX_COLS:
        raise Refusal("invalid_draft", f"{key}: línea {first_lineno}: el cuadro admite entre 1 y {TABLE_MAX_COLS} columnas (tiene {ncols})")
    if not any(not _blank(h) for h in raw_headers):
        raise Refusal("invalid_draft", f"{key}: línea {first_lineno}: el cuadro requiere al menos un encabezado no vacío")
    headers = [_oneline(h) for h in raw_headers]
    rest = lines[1:]
    if not tab_mode and rest:
        second_cells = split_row(rest[0][1])
        if len(second_cells) == ncols and all(re.fullmatch(r"-{3,}", c) for c in second_cells):
            rest = rest[1:]
    data_rows: list[list[str]] = []
    for lineno, line in rest:
        cells = split_row(line)
        if len(cells) > ncols:
            raise Refusal("invalid_draft", f"{key}: línea {lineno}: la fila tiene {len(cells)} columnas y el encabezado define {ncols}")
        if len(data_rows) >= TABLE_MAX_ROWS:
            raise Refusal("invalid_draft", f"{key}: línea {lineno}: como máximo {TABLE_MAX_ROWS} filas de datos")
        data_rows.append([_oneline(c) for c in cells] + [""] * (ncols - len(cells)))
    return headers, data_rows


def section_order(template: dict, draft: dict | None = None) -> list[dict]:
    """The template's sections in the draft's `orden`; the ones it leaves out follow in the template's own order. Never adds or drops one."""
    keys, wanted = section_keys(template), (draft or {}).get("orden") or []
    by_key = dict(zip(keys, template["secciones"]))
    return [by_key[k] for k in wanted if k in by_key] + [spec for k, spec in by_key.items() if k not in wanted]


def draft_object(data: bytes) -> dict:
    """El objeto del borrador tal como lo ve json.loads (una clave repetida queda con la última); {} si nada parsea."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):  # UnicodeDecodeError es ValueError; 100 000 corchetes dan RecursionError
        return {}
    return obj if isinstance(obj, dict) else {}


def draft_template(tipo: str, data: bytes, plantillas=None, user_root: Path | None = None) -> tuple[Plantilla, dict]:
    """(plantilla, objeto) — un solo parseador para el web y la CLI (spec 063a, plan §3.6).

    Sin PIN_KEY, la plantilla de la biblioteca; con ella, la copia fijada que nombra. No valida los campos
    (eso es validate_draft): sólo elige la plantilla, y una referencia mal formada es invalid_draft antes de abrir nada."""
    templates = _template_map(plantillas)
    obj = draft_object(data)
    if PIN_KEY not in obj:
        return templates[tipo], obj
    ref = obj[PIN_KEY]
    if not isinstance(ref, str) or not SHA_RE.fullmatch(ref):
        raise Refusal("invalid_draft", "la referencia a la copia de la plantilla no es válida")
    return read_pinned(templates[tipo], ref, user_root), obj


def pinned_path(nombre: str, sha: str, user_root: Path | None = None) -> Path:
    """La ruta que nombran los avisos (la usan los mensajes de read_pinned y pin_template, y T6/T7)."""
    return (brand_root() if user_root is None else Path(user_root)) / Path(*PINNED_DIR) / f"{nombre}-{sha}.json"


def pin_template(entry: Plantilla, user_root: Path | None = None) -> None:
    """Spec 063a (REQ-RPT-105): publica los bytes exactos de la plantilla, una vez, ligados a su contenido.

    Nunca reescribe ni borra una copia: la escritura va a un temporal y se enlaza con `link` sin reemplazo;
    si el nombre ya existe se verifica y se deja como está. La carpeta se abre con web_open (REQ-RPT-034):
    un enlace, una FIFO o un archivo en su camino nunca se siguen ni se crean a través de ellos."""
    if hashlib.sha256(entry.crudo).hexdigest() != entry.sha256:
        raise Refusal("stale", "la plantilla cambió; recarga la página")
    root = brand_root() if user_root is None else Path(user_root)
    ruta = pinned_path(entry.nombre, entry.sha256, user_root)
    nombre_archivo = f"{entry.nombre}-{entry.sha256}.json"
    try:
        os.mkdir(root, 0o700)  # una instalación nueva no tiene ~/.config: un nivel, nunca makedirs (como save_brand)
    except FileExistsError:
        pass
    except FileNotFoundError:
        raise Refusal("not_regular", f"no existe la carpeta de configuración {str(root.parent)!r}") from None
    try:
        dir_fd = io_safe.web_open(root, PINNED_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_CREAT)
    except OSError as error:  # web_open ya devuelve Refusal("not_regular") si el camino enlaza, es FIFO o archivo
        raise Refusal("not_regular", f"no se pudo abrir {str(ruta.parent)}: {error.strerror}") from error

    def verificar() -> None:  # paso 3: lo que haya bajo el nombre debe ser exactamente esta plantilla
        try:
            info = os.stat(nombre_archivo, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(info.st_mode) or info.st_size > TEMPLATE_MAX_BYTES:
            raise Refusal("pinned_bad", str(ruta))
        try:
            fd2 = os.open(nombre_archivo, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            try:
                guardado = os.pread(fd2, TEMPLATE_MAX_BYTES + 1, 0)
            finally:
                os.close(fd2)
        except OSError as error:
            raise Refusal("pinned_bad", f"no se pudo verificar {str(ruta)}: {error.strerror}") from error
        if hashlib.sha256(guardado).hexdigest() != entry.sha256:
            raise Refusal("pinned_bad", str(ruta))
        try:
            validate_template(entry.nombre, guardado)
        except Refusal:
            raise Refusal("pinned_bad", str(ruta)) from None

    try:
        verificar()
        temporal = f".{nombre_archivo}.{secrets.token_hex(4)}.tmp"
        try:
            fd = os.open(temporal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
            try:
                io_safe._write_all(fd, entry.crudo)
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(temporal, nombre_archivo, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
            except FileExistsError:  # otra escritura ganó la carrera: se verifica la suya y se deja en pie
                verificar()
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporal, dir_fd=dir_fd)
            os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def read_pinned(entry: Plantilla, sha: str, user_root: Path | None = None) -> Plantilla:
    """Spec 063a (REQ-RPT-105): lee la copia fijada y la comprueba en cada lectura; nunca cae a la biblioteca.

    El sha de los bytes debe casar con el nombre del archivo y validate_template debe aceptarlos; la etiqueta
    del resultado es la de la biblioteca (la copia es de este workspace y su etiqueta ya no es la del archivo)."""
    root = brand_root() if user_root is None else Path(user_root)
    ruta = pinned_path(entry.nombre, sha, user_root)
    try:
        fd = io_safe.web_open(root, (*PINNED_DIR, f"{entry.nombre}-{sha}.json"), os.O_RDONLY)
    except FileNotFoundError:
        raise Refusal("pinned_missing", str(ruta)) from None
    except Refusal:  # web_open rechaza el enlace, la FIFO o el directorio plantados bajo el nombre
        raise Refusal("pinned_bad", str(ruta)) from None
    except OSError as error:
        raise Refusal("pinned_bad", f"no se pudo abrir {str(ruta)}: {error.strerror}") from error
    try:
        datos_bytes = os.pread(fd, TEMPLATE_MAX_BYTES + 1, 0)
    finally:
        os.close(fd)
    if len(datos_bytes) > TEMPLATE_MAX_BYTES or hashlib.sha256(datos_bytes).hexdigest() != sha:
        raise Refusal("pinned_bad", str(ruta))
    try:
        datos = validate_template(entry.nombre, datos_bytes)
    except Refusal:
        raise Refusal("pinned_bad", str(ruta)) from None
    return entry._replace(sha256=sha, datos={**datos, "etiqueta": entry.datos["etiqueta"]}, crudo=datos_bytes)


def validate_draft(tipo: str, data: bytes, plantillas=None) -> dict:
    """The draft's fields, or Refusal("invalid_draft") naming the one at fault; never trims or fixes."""
    templates = _template_map(plantillas)
    if tipo not in templates:
        raise Refusal("invalid_draft", f"plantilla desconocida o inválida {tipo!r}: válidas: {', '.join(templates)}")
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise Refusal("invalid_draft", f"el borrador no es JSON UTF-8 válido: {error}") from error
    if not isinstance(obj, dict):
        raise Refusal("invalid_draft", "el borrador debe ser un objeto JSON")
    table_keys = {s["cuadro"] for s in templates[tipo].datos["secciones"] if "cuadro" in s}
    for key, value in obj.items():
        if key == "idioma":
            if value not in ("en", "es"):
                raise Refusal("invalid_draft", "idioma: debe ser en o es")
            continue
        if key == "marca":  # spec 027: the id of the issuer brand chosen for this report; absent = the default logo
            if not isinstance(value, str) or not MARCA_ID.fullmatch(value):
                raise Refusal("invalid_draft", "marca: debe ser el identificador de una marca (16 caracteres hexadecimales)")
            continue
        if key == "orden":  # spec 028: the template's own section keys, in the order the operator wants; partial is fine
            allowed = section_keys(templates[tipo].datos)
            if not isinstance(value, list):
                raise Refusal("invalid_draft", f"orden: debe ser una lista de claves de sección de la plantilla ({', '.join(allowed)})")
            for i, k in enumerate(value):
                if not isinstance(k, str) or k not in allowed or k in value[:i]:
                    raise Refusal("invalid_draft", f"orden: {str(k)[:40]!r} no es una clave de sección de la plantilla o está repetida ({', '.join(allowed)})")
            continue
        if key == "papel":  # spec 028 D6: the paper of the print view and the HTML download
            if value not in PAPELES:
                raise Refusal("invalid_draft", f"papel: debe ser {' o '.join(PAPELES)}")
            continue
        if key == "ocultar_artefactos":  # spec 060: hide the structured Artifact field of the findings in the report (a strict JSON boolean)
            if type(value) is not bool:  # not `isinstance`: a JSON 1/0 is an int, never a bool
                raise Refusal("invalid_draft", "ocultar_artefactos: debe ser true o false (JSON booleano, no texto ni número)")
            continue
        if key == "ocultar_logo":  # spec 061: hide the issuer's logo of the report (a strict JSON boolean); the default Autor and the client logo are untouched
            if type(value) is not bool:  # not `isinstance`: a JSON 1/0 is an int, never a bool
                raise Refusal("invalid_draft", "ocultar_logo: debe ser true o false (JSON booleano, no texto ni número)")
            continue
        if key == PIN_KEY:  # spec 063a (REQ-RPT-105): el puntero del servidor a la copia fijada; su forma se comprueba aquí por sí misma, llegue desde el llamador que llegue
            if not isinstance(value, str) or not SHA_RE.fullmatch(value):
                raise Refusal("invalid_draft", "la referencia a la copia de la plantilla no es válida")
            continue
        if key == "tamanos" and (lists_captures(templates[tipo]) or uses_markdown(templates[tipo])):
            if (not isinstance(value, dict) or len(value) > GALLERY_MAX_LIVE
                    or any(not isinstance(sha, str) or not SHA_RE.fullmatch(sha) or not isinstance(size, str) or size not in TAMANOS for sha, size in value.items())):
                raise Refusal("invalid_draft", f"tamanos: un objeto de hasta {GALLERY_MAX_LIVE} capturas (sha256) con un tamaño de {', '.join(TAMANOS)}")
            continue
        if key not in templates[tipo].datos["borrador"]:
            raise Refusal("invalid_draft", f"{key!r}: no es un campo del borrador {tipo}")
        if not isinstance(value, str):
            raise Refusal("invalid_draft", f"{key}: debe ser texto")
        try:
            size = len(value.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise Refusal("invalid_draft", f"{key}: no es texto UTF-8 válido") from error
        if size > DRAFT_FIELD_MAX:
            raise Refusal("invalid_draft", f"{key}: como máximo {DRAFT_FIELD_MAX} bytes (tiene {size})")
        if key in ONE_LINE and _LINE_BREAKS.search(value):
            raise Refusal("invalid_draft", f"{key}: debe ser una sola línea")
        if key in table_keys:
            parse_editorial_table(value, key)
    return obj


_SEV = {"es": {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Informativa"},
        "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}}


DOC = {
    "es": {"eyebrow": {"tecnico": "Informe técnico", "ejecutivo": "Informe ejecutivo"},
           "subtitle": {"tecnico": "Informe técnico de pentesting", "ejecutivo": "Informe ejecutivo de pentesting"},
           "title": "Evaluación de seguridad", "client": "Cliente no definido", "author": "Equipo de seguridad",
           "period": "Pendiente de definir", "version": "0.1 · Borrador", "class": "CONFIDENCIAL · BORRADOR",
           "for": "Preparado para", "by": "Preparado por", "period_l": "Período de evaluación", "version_l": "Versión",
           "summary": "Resumen ejecutivo",
           "tiles": {"critical": "Críticas", "high": "Altas", "medium": "Medias", "low": "Bajas"},
           "remediated": "Remediados",
           "sev": _SEV["es"], "status": {"hypothesis": "Hipótesis", "triaged": "Triado", "confirmed": "Confirmado",
                                         "needs_validation": "Por validar", "refuted": "Refutado", "remediated": "Remediado"}},
    "en": {"eyebrow": {"tecnico": "Technical report", "ejecutivo": "Executive report"},
           "subtitle": {"tecnico": "Technical penetration testing report", "ejecutivo": "Executive penetration testing report"},
           "title": "Security assessment", "client": "Client not defined", "author": "Security team",
           "period": "To be defined", "version": "0.1 · Draft", "class": "CONFIDENTIAL · DRAFT",
           "for": "Prepared for", "by": "Prepared by", "period_l": "Assessment period", "version_l": "Version",
           "summary": "Executive summary",
           "tiles": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
           "remediated": "Remediated",
           "sev": _SEV["en"], "status": {"hypothesis": "Hypothesis", "triaged": "Triaged", "confirmed": "Confirmed",
                                         "needs_validation": "Needs validation", "refuted": "Refuted", "remediated": "Remediated"}},
}


def loc(lang: str, kind: str, value) -> str:
    """A severity/status as the document names it; anything unknown stays as written (and is escaped by its renderer)."""
    one = _oneline(value)
    return DOC[lang][kind].get(one, one)


TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "report-templates"


TEMPLATE_MAX_BYTES = 16384


TEMPLATES_MAX = 16


DEFAULT_TEMPLATE = "tecnico"


BUILTIN = ("tecnico", "ejecutivo")


ACCENTS = {"grafito": None, "lima": ("#3b6600", "#3b6600", None), "verde": ("#14724a", "#14724a", None),
           "azul": ("#1f6aa0", "#1f6aa0", None), "ambar": ("#8a6410", "#8a6410", None),
           "lima-claro": ("#799a17", None, "#eef8d0"), "verde-claro": ("#4ba063", None, "#e3f6e8"),
           "azul-claro": ("#4c96c7", None, "#e4f3fd"), "ambar-claro": ("#b58737", None, "#fff4d6"),
           "gris-claro": ("#87918b", None, "#eef1ef")}

ACCENT_PROPIO = "propio"  # spec 063a (REQ-RPT-106): the template's own three colors, only ever served through the fixed mold
COLOR_RE = re.compile(r"#[0-9a-f]{6}")  # always used with .fullmatch: ASCII ranges only, and no trailing \n
POSICIONES = ("vacio", "titulo", "cliente", "clasificacion", "autor", "version", "periodo", "pagina")
RUNNING_DEFAULT = {"encabezado": ("vacio", "vacio"), "pie": ("clasificacion", "pagina")}  # what a template without the keys shows — today's footer


def contrast_ratio(fg: str, bg: str) -> float:
    """Relative-luminance contrast (WCAG 2.x): the math the REQ-RPT-052 accent cases always used, moved here from the web selftest (spec 063a)."""
    def luminance(color):
        channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
    first, second = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (first + 0.05) / (second + 0.05)


_SLUG = re.compile(r"[a-z][a-z0-9-]{0,23}\Z")


_LABEL_PUNCT = set(" ,;:()¿?¡!'·«»-–—")


_TEMPLATE_FIELDS = ("antetitulo", "subtitulo", "titulo", "cliente", "autor", "periodo", "version", "clasificacion")


_FINDING_FIELDS = ("summary", "impact", "remediation", "cvss", "cvss_vector", "cvss_justification", "cwe", "cve", "corroboration", "blocker", "command", "artifact", "evidence.output", "repro")


_EXTRA_FINDING_FIELDS = ("references", "remediation_term")


USER_TEMPLATES_DIR = ("gekko", "plantillas")
PALETAS = {("grafito", "intensa"): "grafito", ("grafito", "suave"): "gris-claro", ("lima", "intensa"): "lima", ("lima", "suave"): "lima-claro", ("verde", "intensa"): "verde", ("verde", "suave"): "verde-claro", ("azul", "intensa"): "azul", ("azul", "suave"): "azul-claro", ("ambar", "intensa"): "ambar", ("ambar", "suave"): "ambar-claro"}


class Marca(NamedTuple):
    nombre: str
    logo: str
    archivo: str
    mime: str
    limpio: bytes
    sha256: str


class Plantilla(NamedTuple):
    nombre: str
    sha256: str
    datos: dict
    marca: Marca | None = None
    logo_cliente: Marca | None = None  # spec 027: the client's logo of the workspace; set on the photo of a request, never read from a template
    local: bool = False  # spec 062a: loaded from the operator's XDG folder (never from the repo); the «local» badge reads this, never the template's own text
    crudo: bytes = b""  # spec 063a (REQ-RPT-105): los bytes exactos del archivo, tal como los leyó load_templates; pin_template los publica sin tocarlos


def _template_error(nombre: str, clave: str, motivo: str) -> Refusal:
    safe_name = repr(f"{nombre}.json")
    r = Refusal("invalid_template", f"Plantilla {safe_name}: {clave}: {motivo}")
    r.clave, r.motivo = clave, motivo  # spec 063b T3: la frase mostrada se elige por clave/motivo sin volver a parsear el texto
    return r


def validate_brand(campos) -> dict:
    """Validate the text fields of an issuer brand (only `nombre`; spec 027 D7); the logo is checked apart."""
    def bad(path, why="valor no válido"):
        raise Refusal("invalid_brand", f"Marca: {path}: {why}")
    def line(value, path):
        if not isinstance(value, str) or not 1 <= len(value) <= 120 or not value.isprintable():
            bad(path, "texto fuera del límite o charset")
    if not isinstance(campos, dict):
        bad("marca", "tipo incorrecto; se esperaba un objeto")
    unknown = sorted(set(campos) - {"nombre", "logo"})
    if unknown:
        bad(unknown[0], "clave desconocida")
    if "nombre" not in campos:
        bad("nombre", "falta la clave")
    line(campos["nombre"], "nombre")
    return dict(campos)


MARCA_ID = re.compile(r"[0-9a-f]{16}")


_MARCA_FILE = re.compile(r"([0-9a-f]{16})\.json")


MARCAS_MAX = 16


BRAND_FILE_MAX = 4 * ((IMAGE_MAX_BYTES + 2) // 3) + 4096  # base64 of the largest logo plus the three 120-character texts, ensure_ascii=False


BRAND_DIR = ("gekko", "marcas")


def brand_root() -> Path:
    """$XDG_CONFIG_HOME if absolute (a relative one is ignored, as XDG says), else $HOME/.config; read on every call,
    resolved through any link the user keeps there. Nothing below `gekko/` is ever followed."""
    base = os.environ.get("XDG_CONFIG_HOME", "")
    if not (base and os.path.isabs(base)):
        base = os.path.join(os.environ.get("HOME") or str(Path.home()), ".config")
    return Path(os.path.realpath(base))


def _brand_fields(raw: bytes) -> tuple[dict, bytes]:
    """(validated text fields, clean logo bytes) of a library file, or ValueError/Refusal."""
    def reject_constant(constant):
        raise ValueError(f"constante no estándar {constant}")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=reject_constant)
    if not isinstance(obj, dict) or not isinstance(obj.get("logo"), str):
        raise ValueError("falta el logo")
    # spec 027 D7: `pie` and `color` of an older file are ignored, never an invalid brand
    fields = validate_brand({k: v for k, v in obj.items() if k not in ("logo", "pie", "color")})
    logo = base64.b64decode(obj["logo"], validate=True)
    validate_image(logo)
    if strip_image_metadata(logo) != logo:
        raise ValueError("el logo guardado trae metadatos")
    return fields, logo


def load_brands(root: Path | None = None) -> tuple[dict[str, Marca], list[str]]:
    """Every valid brand of the library as {id: Marca} plus one notice per file that is not one. Only names
    `<16 hex>.json` count; the rest of the folder is ignored and never shown. A missing folder is an empty library."""
    root = brand_root() if root is None else Path(root)
    brands, notices = {}, []
    try:
        dir_fd = io_safe.web_open(root, BRAND_DIR, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return brands, notices
    except (OSError, Refusal):
        return brands, ["La carpeta de marcas no es una carpeta regular sin enlace; no se ofrece ninguna marca."]
    try:
        names = sorted(n for n in os.listdir(dir_fd) if _MARCA_FILE.fullmatch(n))
        if len(names) > MARCAS_MAX:
            notices.append(f"Hay {len(names)} marcas; sólo se leen las primeras {MARCAS_MAX}.")
        for name in names[:MARCAS_MAX]:
            ident = name[:-5]
            try:
                raw, _ = _read_regular(name, BRAND_FILE_MAX, dir_fd=dir_fd)
                fields, logo = _brand_fields(raw)
            except Refusal as error:
                reason = ("supera el tamaño máximo" if error.kind == "too_large" else "no es un archivo regular sin enlace"
                          if error.kind == "not_regular" else str(error) if error.kind == "invalid_brand" else "su logo no es válido")
                notices.append(f"La marca {ident} no es válida: {reason}.")
                continue
            except (OSError, ValueError, binascii.Error, RecursionError):
                notices.append(f"La marca {ident} no es válida: archivo ilegible o con datos incorrectos.")
                continue
            brands[ident] = Marca(fields["nombre"], ident, f"marcas/{name}", validate_image(logo)[0], logo,
                                  hashlib.sha256(raw).hexdigest())
    finally:
        os.close(dir_fd)
    return brands, notices


def brand_file_sha(ident: str, root: Path | None = None) -> str | None:
    """The sha256 of a regular, readable `<ident>.json` of the library (valid or not), or None: lets the page offer to delete a broken file that takes a slot."""
    root = brand_root() if root is None else Path(root)
    if not MARCA_ID.fullmatch(ident):
        return None
    try:
        dir_fd = io_safe.web_open(root, BRAND_DIR, os.O_RDONLY | os.O_DIRECTORY)
    except (OSError, Refusal):
        return None
    try:
        return hashlib.sha256(_read_regular(f"{ident}.json", BRAND_FILE_MAX, dir_fd=dir_fd)[0]).hexdigest()
    except (OSError, Refusal):
        return None
    finally:
        os.close(dir_fd)


def save_brand(root: Path | None, marca_id: str | None, campos: dict | None, logo: bytes | None, expect: str) -> str:
    """Create (marca_id None) or, with campos None, delete a brand of the library; returns its id. `expect` is the
    sha256 of the file the caller saw ("ninguno" for a new one). There is no edit (spec 027 D10): renaming is upload again and delete the old one."""
    if campos is not None and marca_id is not None:
        raise ValueError("una marca no se edita: se sube otra vez y se borra la vieja")
    root = brand_root() if root is None else Path(root)
    if marca_id is not None and not MARCA_ID.fullmatch(marca_id):
        raise Refusal("invalid_brand", "Marca: identificador: no tiene la forma del módulo")
    name = f"{marca_id}.json" if marca_id else None
    data = None
    if campos is not None:
        fields = validate_brand(campos)
        fields.pop("logo", None)
        if logo is not None:
            validate_image(logo)
            clean = strip_image_metadata(logo)
            validate_image(clean)
        else:
            raise Refusal("invalid_brand", "Marca: logo: falta el archivo del logo")
        data = json.dumps({**fields, "logo": base64.b64encode(clean).decode("ascii")}, ensure_ascii=False).encode("utf-8")
        if len(data) > BRAND_FILE_MAX:
            raise Refusal("invalid_brand", "Marca: logo: la marca guardada supera el tamaño máximo")
        marca_id = secrets.token_hex(8)
        name = f"{marca_id}.json"
        if expect != "ninguno":
            raise Refusal("stale", "una marca nueva no puede traer huella")
    def room(dir_fd: int) -> None:
        if expect == "ninguno" and sum(1 for n in os.listdir(dir_fd) if _MARCA_FILE.fullmatch(n)) >= MARCAS_MAX:
            raise Refusal("invalid_brand", f"Marca: la biblioteca ya tiene {MARCAS_MAX} marcas; borra una antes")
    try:
        if data is not None:
            try:
                os.mkdir(root, 0o700)  # a fresh install has no ~/.config: one level, never makedirs
            except FileExistsError:
                pass
            except FileNotFoundError:
                raise Refusal("not_regular", f"no existe la carpeta de configuración {str(root.parent)!r}") from None
        dir_fd = io_safe.web_open(root, BRAND_DIR, os.O_RDONLY | os.O_DIRECTORY | (os.O_CREAT if data is not None else 0))
    except FileNotFoundError:
        raise Refusal("stale", "la marca ya no existe") from None
    except OSError as error:
        raise Refusal("not_regular", f"no se pudo abrir la biblioteca de marcas: {error.strerror}") from error
    try:
        replace_file(dir_fd, name, data, expect, BRAND_FILE_MAX, room if data is not None else None, what="la marca")
    finally:
        os.close(dir_fd)
    return marca_id


def repo_names(repo: Path = TEMPLATES_DIR) -> set[str]:
    """spec 063b (REQ-RPT-104): the template names the repository owns: its *.json plus BUILTIN. With OSError, only BUILTIN."""
    try:
        return {n[:-5] for n in os.listdir(repo) if n.endswith(".json")} | set(BUILTIN)
    except OSError:
        return set(BUILTIN)


def library_count(repo: Path = TEMPLATES_DIR, root: Path | None = None) -> int:
    """spec 063b (REQ-RPT-104): how many *.json files the loader will consider: the repository's plus the local folder's.
    It counts files, not templates that end up loading: a broken file still takes a slot (the loader caps files, too)."""
    try:
        total = sum(1 for n in os.listdir(repo) if n.endswith(".json"))
    except OSError:
        total = 0
    try:
        dir_fd = io_safe.web_open(brand_root() if root is None else Path(root), USER_TEMPLATES_DIR, os.O_RDONLY | os.O_DIRECTORY)
    except (OSError, Refusal):
        return total
    try:
        total += sum(1 for n in os.listdir(dir_fd) if n.endswith(".json"))
    finally:
        os.close(dir_fd)
    return total


def template_bytes(datos: dict) -> bytes:
    """spec 063b: the bytes a template file is written with: json indent 2 plus the final newline."""
    return (json.dumps(datos, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def save_template(nombre: str, data: bytes, expect: str, *, repo: Path = TEMPLATES_DIR, root: Path | None = None) -> None:
    """spec 063b (REQ-RPT-104): write a local template under gekko/plantillas with the same shape as save_brand:
    one-level mkdir 0700, web_open O_CREAT of the folder, room() under the lock, replace_file with `expect`.
    `room` refuses the repository's names, the TEMPLATES_MAX cap (only for a new file) and a repeated label."""
    root = brand_root() if root is None else Path(root)
    def room(dir_fd: int) -> None:
        if nombre in repo_names(repo):
            raise _template_error(nombre, "nombre", "no puede ser el nombre de una plantilla del repositorio")
        if expect == "ninguno" and library_count(repo, root) >= TEMPLATES_MAX:
            raise _template_error(nombre, "tope", f"la biblioteca ya tiene {TEMPLATES_MAX} plantillas; quita un archivo antes")
        clave_etiqueta = _label_key(json.loads(data)["etiqueta"])
        for otro, entrada in load_templates(repo, user_root=root)[0].items():
            if otro != nombre and _label_key(entrada.datos["etiqueta"]) == clave_etiqueta:
                raise _template_error(nombre, "etiqueta", f"repite la etiqueta de la plantilla {otro!r}")
    try:
        try:
            os.mkdir(root, 0o700)  # a fresh install has no ~/.config: one level, never makedirs
        except FileExistsError:
            pass
        except FileNotFoundError:
            raise Refusal("not_regular", f"no existe la carpeta de configuración {str(root.parent)!r}") from None
        dir_fd = io_safe.web_open(root, USER_TEMPLATES_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_CREAT)
    except FileNotFoundError:
        raise Refusal("stale", "la carpeta de plantillas ya no existe") from None
    except OSError as error:
        raise Refusal("not_regular", f"no se pudo abrir la carpeta de plantillas: {error.strerror}") from error
    try:
        replace_file(dir_fd, f"{nombre}.json", data, expect, TEMPLATE_MAX_BYTES, room, what="la plantilla")
    finally:
        os.close(dir_fd)


def template_mtime(nombre: str, root: Path | None = None) -> float | None:
    """spec 063b (REQ-RPT-104): la hora de una plantilla local sin leerla: se abre la carpeta y se hace stat con dir_fd, sin seguir enlaces. None si no está."""
    root = brand_root() if root is None else Path(root)
    try:
        dir_fd = io_safe.web_open(root, USER_TEMPLATES_DIR, os.O_RDONLY | os.O_DIRECTORY)
    except (OSError, Refusal):
        return None
    try:
        return os.stat(f"{nombre}.json", dir_fd=dir_fd, follow_symlinks=False).st_mtime
    except OSError:
        return None
    finally:
        os.close(dir_fd)


CLIENT_LOGO_PARTS = (".gekko-web", "logo-cliente")


def read_client_logo(workspace: Path) -> tuple[Marca | None, str, str]:
    """(the client's logo as a `Marca`, the sha256 of the file seen or "ninguno", a notice) of one workspace. Absent is (None, "ninguno", "");
    a regular file under the cap that is not a clean, valid PNG/JPEG is never offered: a notice, and its hash so the operator can still replace or remove it.
    A link, a FIFO or a file over the cap is a notice with seen \"ninguno\": the form cannot replace it (409) and it is removed by hand."""
    try:
        dir_fd = io_safe.web_open(workspace, CLIENT_LOGO_PARTS[:1], os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return None, "ninguno", ""
    except (OSError, Refusal):
        return None, "ninguno", "No se pudo leer el logo del cliente: la carpeta del workspace no es regular."
    try:
        raw, _ = _read_regular(CLIENT_LOGO_PARTS[1], IMAGE_MAX_BYTES, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "ninguno", ""
    except Refusal as error:
        why = "supera el tamaño máximo" if error.kind == "too_large" else "no es un archivo regular sin enlace"
        return None, "ninguno", f"El logo del cliente no es válido: {why}."
    except OSError:
        return None, "ninguno", "El logo del cliente no es válido: no se pudo leer."
    finally:
        os.close(dir_fd)
    seen = hashlib.sha256(raw).hexdigest()
    try:
        mime = validate_image(raw)[0]
        if strip_image_metadata(raw) != raw:
            raise Refusal("invalid_image", "trae metadatos")
    except Refusal:
        return None, seen, "El logo del cliente no es válido: no es una imagen limpia (PNG o JPEG sin metadatos). Las descargas dan 409 hasta que lo cambies o lo quites."
    return Marca("Logo del cliente", "logo-cliente", "/".join(CLIENT_LOGO_PARTS), mime, raw, seen), seen, ""


def save_client_logo(workspace: Path, logo: bytes | None, expect: str) -> None:
    """Replace the workspace's client logo with the clean copy of `logo`, or remove it (None), only if it is still the file the caller saw."""
    clean = None
    if logo is not None:
        validate_image(logo)
        clean = strip_image_metadata(logo)
        validate_image(clean)
    try:
        dir_fd = io_safe.web_open(workspace, CLIENT_LOGO_PARTS[:1], os.O_RDONLY | os.O_DIRECTORY | (os.O_CREAT if clean is not None else 0))
    except FileNotFoundError:
        raise Refusal("stale", "el logo del cliente ya no existe") from None
    except OSError as error:
        raise Refusal("not_regular", f"no se pudo abrir la carpeta del workspace: {error.strerror}") from error
    try:
        replace_file(dir_fd, CLIENT_LOGO_PARTS[1], clean, expect, IMAGE_MAX_BYTES, what="el logo del cliente")
    finally:
        os.close(dir_fd)


CHOICE_PARTS = (".gekko-web", "marca-elegida")


CHOICE_MAX = 16  # the 16 hex of a MARCA_ID, or nothing (the default logo)


def read_brand_choice(workspace: Path) -> tuple[str | None, str, str]:
    """(the brand chosen for the report of one workspace: an id, "" for the default logo, None when nothing valid is chosen; the sha256 of the file seen or "ninguno"; a notice).
    Absent is (None, "ninguno", ""). A regular file whose content has no valid form is (None, its sha256, a notice) so the page can still replace it; a link,
    a FIFO or a file over the cap is (None, "ninguno", a notice): it is fixed by hand and a save is a 409. Nothing is ever created."""
    try:
        dir_fd = io_safe.web_open(workspace, CHOICE_PARTS[:1], os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return None, "ninguno", ""
    except (OSError, Refusal):
        return None, "ninguno", "No se pudo leer la marca elegida: la carpeta del workspace no es regular."
    try:
        raw, _ = _read_regular(CHOICE_PARTS[1], CHOICE_MAX, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "ninguno", ""
    except Refusal as error:
        why = "supera el tamaño máximo" if error.kind == "too_large" else "no es un archivo regular sin enlace"
        return None, "ninguno", f"La marca elegida no es válida: el archivo {why}."
    except OSError:
        return None, "ninguno", "La marca elegida no es válida: no se pudo leer."
    finally:
        os.close(dir_fd)
    text = raw.decode("ascii", "replace")
    if text == "" or MARCA_ID.fullmatch(text):
        return text, hashlib.sha256(raw).hexdigest(), ""
    return None, hashlib.sha256(raw).hexdigest(), "La marca elegida no es válida: el archivo no trae un identificador. Las descargas dan 409 hasta que elijas otra o vuelvas al logo por defecto."


def save_brand_choice(workspace: Path, ident: str, expect: str) -> None:
    """Write the brand chosen for the workspace's report ("" = the default logo) only if the file is still the one the caller saw (`expect`: its sha256 or "ninguno")."""
    if ident != "" and not MARCA_ID.fullmatch(ident):
        raise Refusal("invalid_brand", "Marca: identificador: no tiene la forma del módulo")
    try:
        dir_fd = io_safe.web_open(workspace, CHOICE_PARTS[:1], os.O_RDONLY | os.O_DIRECTORY | os.O_CREAT)
    except OSError as error:
        raise Refusal("not_regular", f"no se pudo abrir la carpeta del workspace: {error.strerror}") from error
    try:
        replace_file(dir_fd, CHOICE_PARTS[1], ident.encode("ascii"), expect, CHOICE_MAX, what="la marca elegida")
    finally:
        os.close(dir_fd)


def effective_brand(choice: str | None, notice: str, draft: dict | None) -> str | None:
    """The brand id a report shows: the workspace's choice file when valid, else the `marca` of an older draft, else "" (the default logo);
    None when the file is there but not valid (the page says so, shows the default logo and the downloads are a 409)."""
    if notice:
        return None
    return choice if choice is not None else (draft or {}).get("marca", "")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key:{key}")
        result[key] = value
    return result


# spec 063b T3 (plan §3.7): las reglas extraídas de las closures de `validate_template`, sin cambio de conducta.
def label_ok(value, maximum) -> bool:
    """El cuerpo de la closure `label` de `validate_template` sin el `bad`."""
    return isinstance(value, str) and 1 <= len(value) <= maximum and value[0].isalpha() and all(c.isalnum() or c in _LABEL_PUNCT for c in value)


def line_ok(value) -> bool:
    """El cuerpo de la closure `line` de `validate_template` sin el `bad`."""
    return isinstance(value, str) and 1 <= len(value) <= 120 and value.isprintable()


def color_problems(colores: dict) -> list[tuple[str, float, float]]:
    """El bucle de contraste de `validate_template`: (papel, medido, mínimo) de cada color bajo su mínimo, en el orden lineas/numeros/franja.
    Recibe colores que ya pasaron `COLOR_RE.fullmatch`, así que lee hex reales."""
    out = []
    for papel, (fg, bg, minimo) in (("lineas", (colores["lineas"], "#ffffff", 3.0)),
                                    ("numeros", (colores["numeros"], "#ffffff", 4.5)),
                                    ("franja", ("#16201c", colores["franja"], 4.5))):
        ratio = contrast_ratio(fg, bg)
        if ratio < minimo:
            out.append((papel, ratio, minimo))
    return out


def pagina_repetida(encabezado, pie) -> bool:
    """La regla de la página dos veces sobre las posiciones efectivas (con `RUNNING_DEFAULT` donde falte)."""
    return ((encabezado or RUNNING_DEFAULT["encabezado"]) + (pie or RUNNING_DEFAULT["pie"])).count("pagina") > 1


def validate_template(nombre: str, data: bytes) -> dict:
    if not isinstance(nombre, str) or not _SLUG.fullmatch(nombre):
        raise _template_error(nombre, "nombre", "debe ser un slug válido")
    def bad(path, why="valor no válido"):
        raise _template_error(nombre, path, why)
    if len(data) > TEMPLATE_MAX_BYTES:
        bad("archivo", "supera 16384 bytes")
    def reject_constant(constant):
        raise ValueError(f"constant:{constant}")
    try:
        source = data.decode("utf-8")
    except UnicodeDecodeError:
        bad("json", "no es UTF-8")
    try:
        obj = json.loads(source, object_pairs_hook=_unique_object, parse_constant=reject_constant)
    except json.JSONDecodeError as e:
        bad("json", f"no es JSON válido (línea {e.lineno}, columna {e.colno})")
    except ValueError as e:
        detail = str(e)
        if detail.startswith("duplicate key:"):
            bad(f"json: clave repetida {detail.split(':', 1)[1]}")
        if detail.startswith("constant:"):
            bad(f"json: constante no estándar {detail.split(':', 1)[1]}")
        bad("json", "no es JSON válido")
    except RecursionError:
        bad("json", "anidamiento excesivo")
    def keys(value, allowed, path, exact=False):
        if not isinstance(value, dict):
            bad(path, "tipo incorrecto; se esperaba un objeto")
        unknown = sorted(set(value) - set(allowed))
        if unknown:
            bad(f"{path}.{unknown[0]}", "clave desconocida")
        if exact:
            missing = sorted(set(allowed) - set(value))
            if missing:
                bad(f"{path}.{missing[0]}", "falta la clave")
    def label(value, path, maximum):
        if not label_ok(value, maximum):
            bad(path, "rótulo fuera del límite o charset")
    def line(value, path):
        if not line_ok(value):
            bad(path, "texto fuera del límite o charset")
    keys(obj, ("etiqueta", "acento", "tema", "borrador", "markdown", "colores", "encabezado", "pie", "textos", "secciones"), "raíz")
    if "markdown" in obj and obj["markdown"] is not True:  # spec 062b: opt-in only, and only by the literal true
        bad("markdown", "debe ser el valor true para activar el Markdown seguro")
    for key in ("etiqueta", "acento", "borrador", "textos", "secciones"):
        if key not in obj:
            bad(f"raíz.{key}", "falta la clave")
    label(obj["etiqueta"], "etiqueta", 24)
    if not isinstance(obj["acento"], str) or (obj["acento"] not in ACCENTS and obj["acento"] != ACCENT_PROPIO):
        bad("acento", "color fuera de la paleta")
    tema = obj.get("tema", "claro")
    if not isinstance(tema, str) or tema not in TEMAS:
        bad("tema", "tema fuera de la paleta")
    if tema == "oscuro" and obj["acento"] != "grafito":
        bad("acento", "el tema oscuro exige acento grafito")
    if obj["acento"] == ACCENT_PROPIO and "colores" not in obj:
        bad("colores", "el acento propio exige sus tres colores")
    if "colores" in obj and obj["acento"] != ACCENT_PROPIO:
        bad("colores", "sólo vale con el acento propio")
    if "colores" in obj:
        colores = obj["colores"]
        keys(colores, ("lineas", "numeros", "franja"), "colores", True)
        for papel in ("lineas", "numeros", "franja"):
            if not isinstance(colores[papel], str) or not COLOR_RE.fullmatch(colores[papel]):
                bad(f"colores.{papel}", "debe ser #rrggbb en minúscula")
        for papel, ratio, minimo in color_problems(colores):  # T3: el bucle vive ahora en color_problems; el texto no cambia
            frase = "con el texto" if papel == "franja" else "sobre el fondo blanco"
            minimo_txt = "3" if minimo == 3.0 else "4,5"
            bad(f"colores.{papel}", f"contraste {int(ratio * 10) / 10:.1f}".replace(".", ",") + f":1 {frase} (mínimo {minimo_txt}:1)")
    def running_pos(clave):
        valor = obj.get(clave)
        if valor is None:
            return None
        if not isinstance(valor, list) or len(valor) != 2 or not all(isinstance(p, str) and p in POSICIONES for p in valor):
            bad(clave, "deben ser exactamente dos posiciones de la lista cerrada")
        return tuple(valor)  # the JSON brings lists; every comparison below runs over tuples (CA9)

    encabezado, pie = running_pos("encabezado"), running_pos("pie")
    if pagina_repetida(encabezado, pie):  # T3: la regla vive ahora en pagina_repetida; el texto y la clave no cambian
        bad("encabezado" if "encabezado" in obj else "pie", "el número de página no puede ocupar dos posiciones")
    draft = obj["borrador"]
    if (not isinstance(draft, list) or any(not isinstance(k, str) for k in draft) or len(draft) != len(set(draft))
            or any(k not in DRAFT_KEYS and not _CUSTOM_KEY.fullmatch(k) for k in draft)):
        bad("borrador", "campos desconocidos o repetidos")
    custom_draft = [k for k in draft if k not in DRAFT_KEYS]
    if len(custom_draft) > EXTRA_MAX:
        bad("borrador", f"como máximo {EXTRA_MAX} campos propios x_*")
    custom_set = set(custom_draft)
    keys(obj["textos"], ("es", "en"), "textos", True)
    for lang in ("es", "en"):
        text = obj["textos"][lang]
        keys(text, (*_TEMPLATE_FIELDS, "rotulos", "conteo"), f"textos.{lang}", True)
        for key in _TEMPLATE_FIELDS:
            (label(text[key], f"textos.{lang}.{key}", 80) if key == "subtitulo"
             else line(text[key], f"textos.{lang}.{key}"))
        keys(text["rotulos"], ("cliente", "autor", "periodo", "version"), f"textos.{lang}.rotulos", True)
        for key, value in text["rotulos"].items(): label(value, f"textos.{lang}.rotulos.{key}", 80)
        keys(text["conteo"], ("critical", "high", "medium", "low"), f"textos.{lang}.conteo", True)
        for key, value in text["conteo"].items(): label(value, f"textos.{lang}.conteo.{key}", 80)
    sections = obj["secciones"]
    if not isinstance(sections, list) or not 1 <= len(sections) <= 12:
        bad("secciones", "se requieren 1–12 secciones y una de hallazgos")
    has_findings = False
    prose_custom: set[str] = set()
    table_custom: set[str] = set()
    for i, section in enumerate(sections):
        path = f"secciones.{i}"
        if not isinstance(section, dict): bad(path)
        keys(section, ("titulo", "prosa", "cuadro", "conteo", "hallazgos", "remediacion_plazo", "pagina_nueva"), path)
        if "pagina_nueva" in section and section["pagina_nueva"] is not True:  # spec 063a: opt-in only, by the literal true; it is not a section mode
            bad(path + ".pagina_nueva", "debe ser el valor true")
        if "titulo" not in section: bad(path + ".titulo")
        keys(section["titulo"], ("es", "en"), path + ".titulo", True)
        for lang, value in section["titulo"].items(): label(value, path + f".titulo.{lang}", 80)
        modes = sum(k in section for k in ("prosa", "cuadro", "conteo", "hallazgos", "remediacion_plazo"))
        if modes == 0 or (("prosa" in section or "cuadro" in section or "remediacion_plazo" in section) and modes != 1): bad(path, "sección sin contenido o modos incompatibles")
        if "prosa" in section:
            if not isinstance(section["prosa"], str) or section["prosa"] not in draft or section["prosa"] in ONE_LINE: bad(path + ".prosa")
            if section["prosa"] in custom_set:
                if section["prosa"] in table_custom: bad(path + ".prosa", "campo propio usado como prosa y cuadro a la vez")
                prose_custom.add(section["prosa"])
        if "cuadro" in section:
            if not isinstance(section["cuadro"], str) or section["cuadro"] not in custom_set: bad(path + ".cuadro", "debe ser un campo x_* declarado en borrador")
            if section["cuadro"] in prose_custom: bad(path + ".cuadro", "campo propio usado como prosa y cuadro a la vez")
            table_custom.add(section["cuadro"])
        if "conteo" in section and section["conteo"] is not True: bad(path + ".conteo")
        if "remediacion_plazo" in section and section["remediacion_plazo"] is not True: bad(path + ".remediacion_plazo")
        if "hallazgos" in section:
            has_findings = True
            h = section["hallazgos"]
            keys(h, ("tabla", "ficha", "campos"), path + ".hallazgos")
            if not any(k in h for k in ("tabla", "ficha")) or ("campos" in h) != ("ficha" in h): bad(path + ".hallazgos")
            if "tabla" in h and (not isinstance(h["tabla"], list) or any(not isinstance(k, str) for k in h["tabla"]) or not 1 <= len(h["tabla"]) <= 7 or len(set(h["tabla"])) != len(h["tabla"]) or not set(h["tabla"]) <= {"id", "title", "severity", "target", "cvss", "cwe", "cve"}): bad(path + ".hallazgos.tabla")
            if "ficha" in h and (not isinstance(h["ficha"], str) or h["ficha"] not in ("completa", "corta", "grilla")): bad(path + ".hallazgos.ficha")
            if "campos" in h:
                allowed = (*_FINDING_FIELDS, *_EXTRA_FINDING_FIELDS, "capturas") if h["ficha"] in ("completa", "grilla") else ("summary", "impact", "remediation", "remediation_term", "references", "cvss_vector", "cvss_justification", "cwe", "cve")
                if not isinstance(h["campos"], list) or any(not isinstance(k, str) for k in h["campos"]) or len(set(h["campos"])) != len(h["campos"]) or not set(h["campos"]) <= set(allowed): bad(path + ".hallazgos.campos")
    unused_custom = [k for k in custom_draft if k not in prose_custom and k not in table_custom]
    if unused_custom: bad("borrador", f"campo propio sin sección que lo use: {unused_custom[0]}")
    if not has_findings: bad("secciones", "falta una sección de hallazgos")
    return obj


def _label_key(etiqueta: str) -> str:
    """spec 062a (REQ-RPT-099): the comparison key of a template label: NFKC, casefolded, whitespace collapsed.
    It equalizes accents' composed/decomposed forms, case and padding; homoglyphs (Cyrillic «Т») pass through:
    the real control is the «local» badge, which never comes from the template's text."""
    return " ".join(unicodedata.normalize("NFKC", etiqueta).casefold().split())


class Aviso(str):
    """spec 063b (REQ-RPT-104): a load notice that equals its text byte for byte and carries where it came from:
    the file ("" for a folder problem), the refused key (only validate_template fills it) and a closed `motivo` word."""
    def __new__(cls, texto: str, archivo: str = "", clave: str = "", motivo: str = "") -> "Aviso":
        obj = str.__new__(cls, texto)
        obj.archivo, obj.clave, obj.motivo = archivo, clave, motivo
        return obj


def _read_reason_motive(e) -> tuple[str, str]:
    """(the wording today, the closed motivo word) for a file that never made it to validate_template."""
    if isinstance(e, Refusal) and e.kind == "too_large":
        return "supera 16384 bytes", "tamano"
    if isinstance(e, Refusal) and e.kind == "not_regular":
        return "no es un archivo regular sin enlace", "no_regular"
    return "no se pudo leer", "no_legible"


def load_templates(directory: Path = TEMPLATES_DIR, *, user_root: Path | None = None) -> tuple[dict[str, Plantilla], list[str]]:
    errors, templates = [], {}
    label_owners: dict[str, str] = {}  # spec 062a (REQ-RPT-099): _label_key(etiqueta) -> nombre already accepted
    try:
        dst = os.lstat(directory)
        if not stat.S_ISDIR(dst.st_mode):
            errors.append(Aviso(f"Directorio de plantillas {str(directory)!r}: directorio: debe ser una carpeta regular", "", "", "directorio"))
            names = []
        else:
            names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
    except OSError as e:
        errors.append(Aviso(f"Directorio de plantillas {str(directory)!r}: directorio: no se pudo listar ({e.strerror})", "", "", "directorio"))
        names = []
    ordered = [f"{n}.json" for n in BUILTIN if f"{n}.json" in names]
    ordered += [n for n in names if n not in ordered]
    for excess in ordered[TEMPLATES_MAX:]: errors.append(Aviso(f"Plantilla {excess!r}: archivo: excede el máximo de {TEMPLATES_MAX}; no se leyó", excess, "", "excede"))
    seen_slots = 0
    for filename in ordered[:TEMPLATES_MAX]:
        seen_slots += 1
        name = filename[:-5]
        try:
            raw, _ = _read_regular(directory / filename, TEMPLATE_MAX_BYTES)
        except (OSError, Refusal, ValueError, RecursionError) as e:
            reason, motivo = _read_reason_motive(e)
            errors.append(Aviso(f"Plantilla {filename!r}: archivo: {reason}", filename, "", motivo))
            continue
        try:
            datos = validate_template(name, raw)
        except Refusal as e:
            errors.append(Aviso(str(e), filename, getattr(e, "clave", ""), getattr(e, "motivo", "")))
            continue
        key = _label_key(datos["etiqueta"])
        if key in label_owners:
            errors.append(Aviso(f"Plantilla {filename!r}: etiqueta: repite la etiqueta de la plantilla ya cargada {label_owners[key]!r}; no se cargó", filename, "", "etiqueta"))
            continue
        label_owners[key] = name
        templates[name] = Plantilla(name, hashlib.sha256(raw).hexdigest(), datos, crudo=raw)
    # Spec 055: user-local templates under $XDG_CONFIG_HOME/gekko/plantillas/ (confined via web_open, never shadow repo templates)
    if user_root is not None or directory == TEMPLATES_DIR:
        cfg_root = brand_root() if user_root is None else Path(user_root)
        try:
            user_fd = io_safe.web_open(cfg_root, USER_TEMPLATES_DIR, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            user_fd = None
        except (OSError, Refusal):
            errors.append(Aviso("La carpeta de plantillas locales no es una carpeta regular sin enlace; no se leyó ninguna.", "", "", "carpeta"))
            user_fd = None
        if user_fd is not None:
            try:
                user_names = sorted(n for n in os.listdir(user_fd) if n.endswith(".json"))
                remaining = max(0, TEMPLATES_MAX - seen_slots)
                for excess in user_names[remaining:]:
                    errors.append(Aviso(f"Plantilla {excess!r}: archivo: excede el máximo de {TEMPLATES_MAX}; no se leyó", excess, "", "excede"))
                repo_slugs = {n[:-5] for n in names} | set(BUILTIN)
                for filename in user_names[:remaining]:
                    name = filename[:-5]
                    if name in repo_slugs or name in templates:
                        errors.append(Aviso(f"Plantilla {filename!r}: nombre: no puede reemplazar una plantilla del repositorio", filename, "", "sombra"))
                        continue
                    try:
                        raw, _ = _read_regular(filename, TEMPLATE_MAX_BYTES, dir_fd=user_fd)
                    except (OSError, Refusal, ValueError, RecursionError) as e:
                        reason, motivo = _read_reason_motive(e)
                        errors.append(Aviso(f"Plantilla {filename!r}: archivo: {reason}", filename, "", motivo))
                        continue
                    try:
                        datos = validate_template(name, raw)
                    except Refusal as e:
                        errors.append(Aviso(str(e), filename, getattr(e, "clave", ""), getattr(e, "motivo", "")))
                        continue
                    key = _label_key(datos["etiqueta"])
                    if key in label_owners:
                        errors.append(Aviso(f"Plantilla {filename!r}: etiqueta: repite la etiqueta de la plantilla ya cargada {label_owners[key]!r}; no se cargó", filename, "", "etiqueta"))
                        continue
                    label_owners[key] = name
                    templates[name] = Plantilla(name, hashlib.sha256(raw).hexdigest(), datos, local=True, crudo=raw)
            finally:
                os.close(user_fd)
    for name in BUILTIN:
        if f"{name}.json" not in names:
            errors.append(Aviso(f"Plantilla {name}.json: archivo: falta la plantilla incorporada {name}.json", f"{name}.json", "", "falta"))
        elif name not in templates and not any(f"{name}.json" in e for e in errors):
            errors.append(Aviso(f"Plantilla {name}.json: archivo: falta la plantilla incorporada {name}.json", f"{name}.json", "", "falta"))
    return templates, errors
