"""Interface language of Reportes. Spanish is the source text and the key; `static/en-*.json` holds the English."""
from __future__ import annotations

import json
import os
import re
import stat
from contextvars import ContextVar
from pathlib import Path

LANG_COOKIE = "gekko_idioma"
LANG_COOKIE_RE = re.compile(r"(?:^|;[ \t]*)gekko_idioma=(es|en)[ \t]*(?:;|$)")
LANGUAGE: ContextVar[str] = ContextVar("gekko_language", default="en")  # one value per request thread

CATALOG_NAMES = ("en-chrome", "en-findings", "en-report", "en-analysis")
# What the TUI accepts in appearance.json: a copy of APPEARANCE_CHOICES under toolbox/panel/, which the selftest compares with this one.
APPEARANCE_REQUIRED = ("theme", "position", "width", "greeting", "separator", "footer")
APPEARANCE_CHOICES = {
    "language": ("Español", "English"), "theme": ("Oscuro", "Claro", "Violeta", "Sin color"), "position": ("Izquierda", "Derecha", "Oculto"),
    "width": ("Estrecho", "Normal", "Amplio"), "greeting": ("Visible", "Oculto"), "separator": ("Línea", "Puntos", "Espacio"),
    "footer": ("Completo", "Compacto"), "techniques": ("Compacto", "Todas"), "changes": ("Colapsada", "Oculta"),
    "tmuxStatus": ("Visible", "Oculta"), "sections": ("Planas", "Cajas"),
}


def load_catalog(static: Path) -> dict[str, str]:
    """The English of every catalog, or nothing: one missing, damaged or not an object of texts leaves Spanish everywhere, never a mix and never down."""
    try:
        parts = [json.loads((static / f"{name}.json").read_text(encoding="utf-8")) for name in CATALOG_NAMES]
    except (OSError, ValueError):
        return {}
    if not all(isinstance(part, dict) and all(isinstance(en, str) for en in part.values()) for part in parts):
        return {}
    return {es: en for part in parts for es, en in part.items()}


CATALOG: dict[str, str] = load_catalog(Path(__file__).parent / "static")


def T(es: str, **values) -> str:
    """Fixed interface text. Values go in `values` (already escaped by the caller), inserted in one pass; never target data as the key."""
    out = CATALOG.get(es, es) if LANGUAGE.get() == "en" else es
    return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m[1], m[0])), out) if values else out


def tui_language() -> str:
    """The language saved from the TUI (F3): the default here until the operator picks one on the page."""
    base = os.environ.get("XDG_CONFIG_HOME", "")
    file = os.environ.get("GEKKO_APPEARANCE_FILE") or os.path.join(base if base.startswith("/") else os.path.expanduser("~/.config"), "gekko", "appearance.json")
    try:
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            raw = f.read(1025) if stat.S_ISREG(os.fstat(fd).st_mode) else b""  # one byte past the TUI's limit shows a file it rejects
        prefs = json.loads(raw.decode("utf-8")) if len(raw) <= 1024 else None
    except (OSError, ValueError):
        return "en"
    # Missing, rejected and pre-language preference files use Lite's English default.
    accepted = (isinstance(prefs, dict) and all(key in prefs for key in APPEARANCE_REQUIRED)
                and all(value in APPEARANCE_CHOICES.get(key, ()) for key, value in prefs.items()))
    return "es" if accepted and prefs.get("language") == "Español" else "en"


def request_language(headers: dict[str, str]) -> str:
    m = LANG_COOKIE_RE.search(headers.get("cookie", ""))
    return m[1] if m else tui_language()
