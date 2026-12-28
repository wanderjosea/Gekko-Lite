"""Files under static/, read once at import and inlined by the views. A missing file or section fails the import."""
from __future__ import annotations

import base64, re
from pathlib import Path

STATIC_DIR = Path(__file__).resolve().parent / "static"

_NOTE = re.compile(r"/\* .* \*/")
_SECTION = re.compile(r"/\* @section (\w+)( joined)? \*/")


def read_text_asset(name: str) -> str:
    """The exact text of the file, without the final newline that editors add."""
    return (STATIC_DIR / name).read_bytes().decode("utf-8").removesuffix("\n")


def read_base64_asset(name: str) -> str:
    return base64.b64encode((STATIC_DIR / name).read_bytes()).decode("ascii")


def read_css_sections(name: str) -> dict[str, str]:
    """`@section NAME` keeps its lines as written; `@section NAME joined` concatenates them. Comment-only lines are notes."""
    sections: dict[str, list[str]] = {}
    separators: dict[str, str] = {}
    current = None
    for line in read_text_asset(name).split("\n"):
        header = _SECTION.fullmatch(line)
        if header:
            current = header[1]
            if current in sections:
                raise ValueError(f"{name}: repeated section {current}")
            sections[current], separators[current] = [], "" if header[2] else "\n"
        elif current and not _NOTE.fullmatch(line):
            sections[current].append(line)
    return {section: separators[section].join(lines) for section, lines in sections.items()}
