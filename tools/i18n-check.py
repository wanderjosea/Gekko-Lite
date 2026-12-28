#!/usr/bin/env python3
"""Catálogos de idioma: cada t("…")/T("…") tiene inglés, con las mismas {variables} y etiquetas HTML.

  i18n-check.py                 comprueba (sale 1 si hay problemas)
  i18n-check.py --left FILE...  lista los textos en español que aún no pasan por t()/T()
"""
import ast
import glob
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / ".claude/tools/findings_web_pkg"
TS_STRING = r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`'
SPANISH = re.compile(r"[áéíóúñ¿¡]|\b(el|la|los|las|de|del|para|con|sin|una?|que|es|falta|ya|guardar|cancelar|volver|hallazgos?|objetivos?)\b", re.I)


def ts_files():
    return [f for f in glob.glob(str(ROOT / "toolbox/**/*.ts"), recursive=True) + [str(ROOT / "toolbox/gekko-sidebar.mjs")]
            if not re.search(r"selftest|\.test\.|/tests/|/types/", f)]


def ts_code(path):
    """Sin comentarios, con las líneas en su sitio."""
    src = Path(path).read_text(encoding="utf-8")
    return re.sub(rf"({TS_STRING})|/\*.*?\*/|(?<![:\\/])//[^\n]*",
                  lambda m: m[1] or "\n" * m[0].count("\n"), src, flags=re.S)


def unquote(lit):
    return re.sub(r"\\(u\{?([0-9a-fA-F]+)\}?|.)", lambda m: chr(int(m[2], 16)) if m[2] else {"n": "\n", "t": "\t"}.get(m[1], m[1]), lit[1:-1])


def ts_scan(path):
    code, calls, strings, bad = ts_code(path), [], set(), []
    for m in re.finditer(rf"(?<![\w.$])t\(\s*({TS_STRING})\s*([,)])?", code):
        line = code.count("\n", 0, m.start()) + 1
        if m[2] is None or (m[1][0] == "`" and "${" in m[1]):
            bad.append(f"{path}:{line}: t() necesita un único texto literal")
        calls.append((unquote(m[1]), f"{path}:{line}"))
    for m in re.finditer(TS_STRING, code):
        strings.add(unquote(m[0]))
    return calls, strings, bad


def py_scan(path):
    tree, calls, strings, bad = ast.parse(Path(path).read_text(encoding="utf-8")), [], set(), []
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            strings.add(n.value)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "T" and n.args:
            if isinstance(n.args[0], ast.JoinedStr):
                bad.append(f"{path}:{n.lineno}: T() no admite f-string")
            elif isinstance(n.args[0], ast.Constant):
                calls.append((n.args[0].value, f"{path}:{n.lineno}"))
    return calls, strings, bad


def side(scans, catalogs):
    out, en = [], {}
    for file in catalogs:
        for k, v in json.loads(Path(file).read_text(encoding="utf-8")).items():
            if en.setdefault(k, v) != v:
                out.append(f"{file}: dos traducciones distintas de {k!r}")
            for what, rx in (("variables", r"\{\w+\}"), ("etiquetas", r"<[^>]+>")):
                if sorted(re.findall(rx, k)) != sorted(re.findall(rx, v)):
                    out.append(f"{file}: {what} distintas en {k!r}")
    used = set()
    for calls, strings, bad in scans:
        out += bad
        used |= strings | {k for k, _ in calls}
        out += [f"{at}: falta el inglés de {k!r}" for k, at in calls if k not in en]
    return out + [f"catálogo: nadie usa {k!r}" for k in en if k not in used]


def left(path):
    if path.endswith(".py"):
        tree = ast.parse(Path(path).read_text(encoding="utf-8"))
        skip = {id(c) for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "T" for c in ast.walk(n.args[0] if n.args else n)}
        skip |= {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and isinstance(n.body[0], ast.Expr)}
        return sorted({(n.lineno, n.value) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in skip and SPANISH.search(n.value)})
    code = ts_code(path)
    done = [m.span(1) for m in re.finditer(rf"(?<![\w.$])t\(\s*({TS_STRING})", code)]
    return [(code.count("\n", 0, m.start()) + 1, m[0]) for m in re.finditer(TS_STRING, code) if m.span() not in done and SPANISH.search(m[0])]


if __name__ == "__main__":
    if sys.argv[1:2] == ["--left"]:
        for f in sys.argv[2:]:
            for line, s in left(f):
                print(f"{f}:{line}: {s[:160]!r}")
        sys.exit(0)
    problems = side([ts_scan(f) for f in ts_files()], glob.glob(str(ROOT / "toolbox/panel/en-*.json")))
    page_js = ([], ts_scan(WEB / "static/page.js")[1], [])  # its quoted texts are replaced for English, never passed to T()
    problems += side([page_js] + [py_scan(f) for f in glob.glob(str(WEB / "*.py")) + glob.glob(str(WEB.parent / "findings_pkg/*.py")) + [str(WEB.parent / "findings_web.py")]],
                     glob.glob(str(WEB / "static/en-*.json")))
    print("\n".join(problems) or "idioma: catálogos completos")
    sys.exit(bool(problems))
