"""Template rules and the warnings of the loader."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from findings import (
    TEMPLATES_DIR, color_problems, label_ok, line_ok, load_templates, pagina_repetida, validate_template,
)
from findings_pkg import io_safe
from findings_pkg.branding import TEMPLATE_MAX_BYTES, TEMPLATES_MAX, contrast_ratio
from findings_web_pkg.core import Ctx

from .support import make_workspace, request


# (what is wrong, bytes): template files that validate_template must refuse
_IH_BASE = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
_IH_JSON = json.dumps(_IH_BASE, ensure_ascii=True)


def _ih_with(**extra):
    return json.dumps({**_IH_BASE, **extra}, ensure_ascii=True).encode("ascii")


def _ih_rotulo(valor: str) -> bytes:
    textos = {k: dict(v) for k, v in _IH_BASE["textos"].items()}
    textos["es"] = {**textos["es"], "rotulos": {**textos["es"]["rotulos"], "cliente": valor}}
    return _ih_with(textos=textos)


_IH_CLAVE_HOSTIL = "<script>\u202e\x1b" + "a" * 12_000  # ~12 000 caracteres; el archivo queda bajo TEMPLATE_MAX_BYTES
IMPORT_HOSTIL: list[tuple[str, bytes]] = [
    ("tope", _IH_JSON.encode("ascii") + b" " * (TEMPLATE_MAX_BYTES + 1 - len(_IH_JSON.encode("ascii")))),
    ("utf8", b'{"etiqueta": "\xff"}'),
    ("repetida", b'{"etiqueta": "A", "etiqueta": "B"}'),
    ("nan", (_IH_JSON.rstrip()[:-1] + ',"tema": NaN}').encode("ascii")),
    ("hondo", b"[" * 8000 + b"]" * 8000),
    ("desconocida", _ih_with(sobra=1)),
    ("marca", _ih_with(marca="x")),
    ("color css", _ih_with(acento="propio", colores={"lineas": "#fff;}body{x:y}", "numeros": "#1f6aa0", "franja": "#e4f3fd"})),
    ("rotulo html", _ih_rotulo("<b>x</b>")),
    ("rotulo bidi", _ih_rotulo("Cliente\u202e")),
    ("clave hostil", json.dumps({**_IH_BASE, _IH_CLAVE_HOSTIL: 1}, ensure_ascii=True).encode("ascii")),
    ("sustituto", json.dumps({**_IH_BASE, "\ud800": 1}, ensure_ascii=True).encode("ascii")),
    ("sin uso", _ih_with(borrador=[*(_IH_BASE.get("borrador") or []), "x_sobra"])),
]


def refusal_of(name: str, raw: bytes) -> str | None:
    try:
        validate_template(name, raw)
    except io_safe.Refusal as e:
        return str(e)
    return None


def selftest_template_loader(ok, tmp: Path) -> None:
    ok("REQ-RPT-055", label_ok("a" * 24, 24) and not label_ok("a" * 25, 24) and not label_ok("1abc", 24) and label_ok("Prueba 'x' «y»", 24),
       "label_ok: 24 caracteres valen y 25 no; «1abc» no arranca en letra; la puntuación de _LABEL_PUNCT sí")
    ok("REQ-RPT-055", line_ok("a" * 120) and not line_ok("a" * 121) and not line_ok("a\n"),
       "line_ok: 120 en una línea vale, 121 no, y «a\\n» tampoco (no es imprimible)")
    ok("REQ-RPT-055", color_problems({"lineas": "#000000", "numeros": "#000000", "franja": "#777777"})
       == [("franja", contrast_ratio("#16201c", "#777777"), 4.5)]
       and color_problems({"lineas": "#767676", "numeros": "#767676", "franja": "#ffffff"}) == [],
       "color_problems: #777777 como franja cae bajo 4,5 y es lo único que devuelve; con los tres al límite, nada")
    ok("REQ-RPT-055", pagina_repetida(("pagina", "vacio"), None) and not pagina_repetida(("vacio", "vacio"), ("clasificacion", "pagina"))
       and pagina_repetida(("pagina", "vacio"), ("clasificacion", "pagina")),
       "pagina_repetida: el pie por defecto ya lleva la página, y con dos posiciones dadas sólo miente en una")
    refusals = {what: refusal_of("importada", raw) for what, raw in IMPORT_HOSTIL}
    bad = [what for what, message in refusals.items() if not message or not message.isprintable() or len(message) > 400]
    ok("REQ-RPT-055", not bad, f"cada plantilla hostil se rechaza con un mensaje corto e imprimible; fallan: {bad}")

    base = _IH_BASE
    dump = lambda label: json.dumps({**base, "etiqueta": label}, ensure_ascii=False).encode("utf-8")
    top = tmp / "cargador"
    repo = top / "repo"
    repo.mkdir(parents=True)
    for name in ("tecnico.json", "ejecutivo.json"):
        shutil.copyfile(TEMPLATES_DIR / name, repo / name)
    root = top / "cfg"
    local = root / "gekko" / "plantillas"
    local.mkdir(parents=True)
    (local / "a-grande.json").write_bytes(b" " * (TEMPLATE_MAX_BYTES + 1))
    os.symlink(local / "i-normal.json", local / "b-enlace.json")
    os.mkfifo(local / "c-fifo.json")
    (local / "d-ilegible.json").write_bytes(b"\xff{")
    (local / "e-mala.json").write_bytes(b'{"etiqueta": "1bad"}')
    (local / "f-dup-a.json").write_bytes(dump("Iguales T4"))
    (local / "g-dup-b.json").write_bytes(dump("iguales t4"))
    (local / "tecnico.json").write_bytes(dump("Sombra T4"))
    (local / "i-normal.json").write_bytes(dump("Normal T4"))
    for i in range(5):
        (local / f"z{i:02d}.json").write_bytes(dump(f"Zeta {i:02d}"))
    (local / "za.json").write_bytes(dump("Zeta A"))
    _, warnings = load_templates(repo, user_root=root)
    expected = {
        f"Plantilla 'a-grande.json': archivo: supera {TEMPLATE_MAX_BYTES} bytes",
        "Plantilla 'b-enlace.json': archivo: no es un archivo regular sin enlace",
        "Plantilla 'c-fifo.json': archivo: no es un archivo regular sin enlace",
        refusal_of("d-ilegible", b"\xff{"),
        refusal_of("e-mala", b'{"etiqueta": "1bad"}'),
        "Plantilla 'g-dup-b.json': etiqueta: repite la etiqueta de la plantilla ya cargada 'f-dup-a'; no se cargó",
        "Plantilla 'tecnico.json': nombre: no puede reemplazar una plantilla del repositorio",
        f"Plantilla 'za.json': archivo: excede el máximo de {TEMPLATES_MAX}; no se leyó",
    }
    ok("REQ-RPT-055", set(warnings) == expected and len(warnings) == len(expected),
       f"cada archivo local con una falla deja un aviso que nombra el archivo y el motivo; difieren: {set(warnings) ^ expected}")

    empty = top / "repo-vacio"
    empty.mkdir()
    ok("REQ-RPT-055", {f"Plantilla {n}.json: archivo: falta la plantilla incorporada {n}.json" for n in ("tecnico", "ejecutivo")} <= set(load_templates(empty)[1]),
       "cada plantilla incorporada ausente deja su aviso")
    linked = top / "cfg-enlace"
    (linked / "gekko").mkdir(parents=True)
    os.symlink(local, linked / "gekko" / "plantillas")
    ok("REQ-RPT-055", "La carpeta de plantillas locales no es una carpeta regular sin enlace; no se leyó ninguna." in load_templates(repo, user_root=linked)[1],
       "una carpeta local enlazada no se lee y lo avisa")
    not_dir = top / "repo-archivo"
    not_dir.write_bytes(b"x")
    ok("REQ-RPT-055", f"Directorio de plantillas {str(not_dir)!r}: directorio: debe ser una carpeta regular" in load_templates(not_dir)[1],
       "una ruta de plantillas que no es carpeta lo avisa")

    web = top / "web"
    make_workspace(web, "ws", [])
    ctx = Ctx(web, 4991, True)
    answers = [request(ctx, path, method=method)[0] for path in ("/plantillas", "/plantillas/editar/x", "/w/ws/plantillas") for method in ("GET", "POST")]
    ok("REQ-RPT-055", not set(answers) & {200, 303}, f"las plantillas se editan como archivos: la web no tiene ninguna página /plantillas ({answers})")
