"""Template import corpus and complete editor form fixture."""
from __future__ import annotations

import json
import re

from findings import TEMPLATES_DIR
from findings_pkg.branding import TEMPLATE_MAX_BYTES as _IH_MAX


# spec 063b T1 (63B-2): corpus hostil de plantilla importada, junto al JARGON de la 063a.
# Cada entrada es (descripción, bytes); el nombre del archivo al validarla es "importada" (T2/T5).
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
    ("tope", _IH_JSON.encode("ascii") + b" " * (_IH_MAX + 1 - len(_IH_JSON.encode("ascii")))),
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


# spec 063b T6 (AC3): local de prueba que usa todas las claves del vocabulario; debe pasar validate_template.
TODA_063B = {
    **_IH_BASE,
    "etiqueta": "Toda 063B",
    "acento": "propio",
    "tema": "claro",
    "markdown": True,
    "colores": {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"},
    "encabezado": ["titulo", "cliente"],
    "pie": ["autor", "pagina"],
    "borrador": ["titulo", "cliente", "periodo", "version", "autor", "clasificacion", "resumen", "alcance", "x_tabla63", "x_propio_1"],
    "secciones": [
        {"titulo": {"es": "Resumen", "en": "Summary"}, "prosa": "resumen"},
        {"titulo": {"es": "Alcance", "en": "Scope"}, "prosa": "alcance", "pagina_nueva": True},
        {"titulo": {"es": "Propio", "en": "Custom"}, "prosa": "x_propio_1"},
        {"titulo": {"es": "Tabla", "en": "Table"}, "cuadro": "x_tabla63"},
        {"titulo": {"es": "Conteo", "en": "Counts"}, "conteo": True},
        {"titulo": {"es": "Hallazgos", "en": "Findings"}, "hallazgos": {"tabla": ["id", "title", "severity", "target", "cvss"], "ficha": "completa", "campos": ["summary", "impact", "capturas"]}, "conteo": True},
        {"titulo": {"es": "Plazo", "en": "Deadline"}, "remediacion_plazo": True},
    ],
}


def prefijo_ok(cuerpo: str, ws: str) -> list[str]:
    """R2-01 (spec 063b, REQ-RPT-104): todo href/action/formaction de <main> y del arranque de `.top-end` queda bajo el prefijo pedido; devuelve los que fallan.
    Se excluyen los href de fragmento ("#..."): son referencias internas al sprite SVG del icono, no navegación (T5, al meter los bloques con icono)."""
    trozos = []
    m = re.search(r"<main>(.*?)</main>", cuerpo, re.S)
    if m:
        trozos.append(m.group(1))
    m = re.search(r'class="top-end">(.*?)(?=<details class="settings")', cuerpo, re.S)
    if m:
        trozos.append(m.group(1))
    esperado = (f"/w/{ws}/plantillas", f"/w/{ws}/reporte")
    return [u for trozo in trozos for u in re.findall(r'(?:href|action|formaction)="([^"]*)"', trozo) if not u.startswith(esperado) and not u.startswith("#")]
