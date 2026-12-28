"""Theme persistence, page contrast and dark documents."""
from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from findings import (
    BUILTIN, DRAFT_KEYS, Figure, Plantilla, SEVERITIES, gallery_upload, is_dark_template, load_brands,
    load_templates, prepare_images, save_brand, uses_grid_card,
)
from findings_fixtures import selftest_png
from findings_web import respond
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.chrome import (
    BRAND_PNG, CSS, DARK_DOC_CSS, DARK_PRINT_CSS, DOC_CSS, ED_TABLE_CSS, FICHA_TBL_CSS, FIGURE_CSS, KB_CSS,
    LIGHT_TOKENS, SEV_CARD_CLASS, TEMA_CLASS, THEMES, response_headers,
)
from findings_web_pkg.core import Ctx, HERE, Response, read_ledger
from findings_web_pkg.i18n import APPEARANCE_CHOICES, APPEARANCE_REQUIRED, CATALOG, CATALOG_NAMES, LANGUAGE, T, load_catalog
from findings_web_pkg.findings_views import CONTRAST_PAIRS
from findings_web_pkg.report_views import (
    DOWNLOAD_CSS_BY_ACCENT, DOWNLOAD_CSS_HASH, DOWNLOAD_CSS_HASHES, download_css, finding_grid_html,
    print_csp, read_draft,
)

from .markup import foreign_svg, form_with, markup_problems, strip_page_js
from .support import make_workspace, urlencode_seq, view


def selftest_language(ok, ctx3: Ctx) -> None:
    prefs = Path(os.environ["GEKKO_APPEARANCE_FILE"])
    prefs.parent.mkdir(parents=True, exist_ok=True)
    page = lambda path="/", cookie="": view(ctx3, path, extra={"Cookie": cookie} if cookie else {})
    is_en = lambda r: '<html lang="en"' in r[2] and '<div class="label">Language</div>' in r[2]
    is_es = lambda r: '<html lang="es"' in r[2] and '<div class="label">Idioma</div>' in r[2]
    try:
        previous = prefs.read_bytes() if prefs.exists() else None
        prefs.unlink(missing_ok=True)
        absent = page()
        valid = {"language": "English", "theme": "Oscuro", "position": "Derecha", "width": "Normal", "greeting": "Visible", "separator": "Línea", "footer": "Completo"}
        spanish = {**valid, "language": "Español"}
        dump = lambda value: json.dumps(value, ensure_ascii=False).encode()
        def saved(data: bytes) -> Response:
            prefs.write_bytes(data)
            return page()
        ok("REQ-RPT-115", is_en(absent) and is_en(saved(dump(valid))) and is_es(saved(dump(spanish))) and is_es(page(cookie="a=b; gekko_idioma=es")) and is_es(page(cookie="gekko_idioma=fr")),
           "without a cookie the page follows the TUI, an exact cookie wins, and any other value is no choice")
        rejected = {"an unknown theme": dump({**valid, "theme": "Azul"}), "a missing key": dump({k: v for k, v in valid.items() if k != "footer"}),
                    "an unknown key": dump({**valid, "otra": "x"}), "a list": dump([valid]), "damaged JSON": b"{", "1025 bytes": dump(valid).ljust(1025)}
        not_english = [why for why, data in rejected.items() if not is_en(saved(data))]
        old = {k: v for k, v in valid.items() if k != "language"}
        ok("REQ-RPT-115", not not_english and is_en(saved(dump(old))) and is_en(saved(dump(valid).ljust(1024))) and is_en(page(cookie="gekko_idioma=en")),
           f"a missing, old or rejected preference uses Lite's English default ({len(rejected)} rejected forms; not English: {not_english or 'none'}), 1024 bytes are still read and the cookie still works")
    finally:
        if previous is None:
            prefs.unlink(missing_ok=True)
        else:
            prefs.write_bytes(previous)
    panel_ts = (f.read_text(encoding="utf-8") for f in sorted((HERE.parent.parent / "toolbox" / "panel").glob("*.ts")))
    state_ts = next(text for text in panel_ts if "export const APPEARANCE_CHOICES" in text)  # whichever module holds the table
    ts_choices = {key: json.loads(f"[{values}]") for key, values in re.findall(r"^  (\w+): \[(.*?)\],$", re.search(r"APPEARANCE_CHOICES.*?= \{\n(.*?)\n\};", state_ts, re.S)[1], re.M)}
    ok("REQ-RPT-115", {k: list(v) for k, v in APPEARANCE_CHOICES.items()} == ts_choices and list(APPEARANCE_REQUIRED) == json.loads(re.search(r"REQUIRED_APPEARANCE_KEYS = (\[.*?\])", state_ts)[1]),
       "the preferences accepted here are the ones the TUI accepts (APPEARANCE_CHOICES and the required keys under toolbox/panel/)")
    with tempfile.TemporaryDirectory() as catalogs:
        def catalog_with(name: str = "", data: bytes | None = None) -> dict:
            for n in CATALOG_NAMES:
                (Path(catalogs) / f"{n}.json").write_bytes(dump({n: n.upper()}))
            if name and data is None:
                (Path(catalogs) / f"{name}.json").unlink()
            elif name:
                (Path(catalogs) / f"{name}.json").write_bytes(data)
            return load_catalog(Path(catalogs))
        broken = [catalog_with("en-report", data) for data in (b"null", b"5", b"true", b"[1]", b"{", b'{"a": 5}', None)]
        ok("REQ-RPT-115", catalog_with() == {n: n.upper() for n in CATALOG_NAMES} and broken == [{}] * len(broken)
           and CATALOG_NAMES == ("en-chrome", "en-findings", "en-report", "en-analysis"),
           f"the four catalogs load together; one that is missing, damaged or not an object of texts ({len(broken)} forms) leaves every text in Spanish")
    detail = page("/w/ws/f/1", "gekko_idioma=en")
    script = re.search(r"<script>(.*?)</script>", detail[2], re.S)[1]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    ok("REQ-RPT-115", re.findall(r"script-src ([^;]*)", detail[1]["content-security-policy"]) == [f"'sha256-{digest}'"],
       "the English page's CSP allows exactly the script it serves")
    post = lambda body, site="same-origin": view(ctx3, "/idioma", method="POST", extra={"Sec-Fetch-Site": site}, body=body)
    good, junk, foreign = post(b"idioma=en&volver=/w/ws/"), post(b"idioma=fr&volver=//evil"), post(b"idioma=en", "cross-site")
    ok("REQ-RPT-115", good[0] == 303 and good[1]["location"] == "/w/ws/" and good[1]["set-cookie"].startswith("gekko_idioma=en; Path=/; SameSite=Strict; HttpOnly")
       and junk[0] == 303 and junk[1]["location"] == "/" and "set-cookie" not in junk[1] and foreign[0] == 403 and "set-cookie" not in foreign[1]
       and view(ctx3, "/idioma")[0] == 404,
       "POST /idioma stores only es or en, returns only to a page of the module and refuses another origin")
    token = LANGUAGE.set("en")
    try:
        with mock.patch.dict(CATALOG, {"Hay {n} de {total}": "{n} of {total}"}):
            ok("REQ-RPT-115", T("Hay {n} de {total}", n="{total}", total="Hay {n} de {total}") == "{total} of Hay {n} de {total}" and T("texto ajeno") == "texto ajeno",
               "inserted values are never translated nor expanded again; an unknown text stays as it is")
    finally:
        LANGUAGE.reset(token)


def selftest_theme(ok, ctx3: Ctx) -> None:
    selftest_language(ok, ctx3)
    # ---- REQ-RPT-014
    def settings_of(body: str) -> str:
        m = re.search(r"<details.*?</details>", body, re.S)
        return m.group(0) if m else ""
    html_tag = lambda body: re.search(r"<html[^>]*>", body).group(0)
    pages14 = {"index": ("/", ""), "list": ("/w/ws/", ""), "detail": ("/w/ws/f/1", "")}
    plain = {k: view(ctx3, p, q) for k, (p, q) in pages14.items()}
    ok("REQ-RPT-014", all(r[0] == 200 and r[2].count('<details class="settings">') == 1 and "<details class=\"settings\" open" not in r[2]
                          and foreign_svg(r[2]).count("<svg ") == 1 and "<svg" in settings_of(r[2]) and 'aria-label="Ajustes"' in settings_of(r[2])
                          and "Buscar actualizaciones" in settings_of(r[2]) and "Buscar actualizaciones" not in r[2].replace(settings_of(r[2]), "")
                          for r in plain.values()),
       "index, list and detail carry one collapsed <details> with the gear <svg>, the name «Ajustes» and the update button inside it")
    ok("REQ-RPT-014", all("<script" not in settings_of(r[2]) and settings_of(r[2]).count('name="tema"') == 3 and 'name="volver"' in settings_of(r[2])
                          for r in plain.values()),
       "the menu holds the theme form (three choices and the return path) and no script")
    ok("REQ-RPT-014", all("class=" not in html_tag(r[2]) for r in plain.values()) and "@media (prefers-color-scheme:light){:root:not(.tema-oscuro){" in CSS
       and '<meta name="color-scheme" content="dark light">' in plain["index"][2] and 'aria-pressed="true">Autom' in plain["index"][2],
       "without a cookie the document has no theme class, the CSS follows the system preference and «Automático» is the pressed choice")
    themed = {c: {k: view(ctx3, p, q, extra={"Cookie": f"a=b; gekko_tema={c}; c=d"}) for k, (p, q) in pages14.items()} for c in ("claro", "oscuro")}
    ok("REQ-RPT-014", all(f'class="tema-{c}"' in html_tag(r[2]) for c in themed for r in themed[c].values())
       and 'aria-pressed="true">Claro' in themed["claro"]["list"][2] and 'aria-pressed="true">Oscuro' in themed["oscuro"]["list"][2]
       and settings_of(themed["claro"]["list"][2]).split('action="/idioma"')[0].count('aria-pressed="true"') == 1,
       "gekko_tema=claro and gekko_tema=oscuro (among other cookies) put the matching class on every page and press the matching choice")
    hostile_cookies = ['gekko_tema="><script>alert(1)</script>', "gekko_tema=CLARO", "gekko_tema=claro x", "gekko_tema=", "gekko_tema=claroo",
                       "gekko_tema=claro,oscuro", "xgekko_tema=claro", "gekko_tema=%63laro"]
    hostile_pages = [view(ctx3, p, q, extra={"Cookie": c}) for c in hostile_cookies for p, q in pages14.values()]
    ok("REQ-RPT-014", all("class=" not in html_tag(r[2]) and "alert(1)" not in r[2] and "CLARO" not in r[2] and "claroo" not in r[2]
                          and "%63laro" not in r[2] for r in hostile_pages),
       f"{len(hostile_cookies)} hostile or unknown cookie values produce no class and never appear in the response")

    def tema_post(tema: str | None, volver: str | None, extra: dict[str, str] | None = None) -> Response:
        fields = {k: v for k, v in (("tema", tema), ("volver", volver)) if v is not None}
        return respond("POST", "/tema", "", {"Host": f"127.0.0.1:{ctx3.port}", **(extra or {})}, ctx3, urlencode(fields).encode())
    def set_cookie_of(r: Response) -> list[str]:
        return [v for k, v in r[1] if k.lower() == "set-cookie"]
    def location_of(r: Response) -> list[str]:
        return [v for k, v in r[1] if k.lower() == "location"]
    for value in ("claro", "oscuro"):
        r = tema_post(value, "/w/ws/")
        cookie = set_cookie_of(r)[0]
        ok("REQ-RPT-014", r[0] == 303 and len(set_cookie_of(r)) == 1 and location_of(r) == ["/w/ws/"]
           and cookie.startswith(f"gekko_tema={value};") and all(a in cookie for a in ("SameSite=Strict", "HttpOnly", "Path=/", "Max-Age=31536000")),
           f"POST /tema {value}: 303 back to the page, cookie set with SameSite=Strict, HttpOnly, Path=/")
    for label, tema in (("auto", "auto"), ("an invalid value", "<script>"), ("no tema field", None), ("an empty value", "")):
        r = tema_post(tema, "/")
        cookie = set_cookie_of(r)[0]
        ok("REQ-RPT-014", r[0] == 303 and len(set_cookie_of(r)) == 1 and cookie.startswith("gekko_tema=;") and "Max-Age=0" in cookie
           and "SameSite=Strict" in cookie and "HttpOnly" in cookie and "Path=/" in cookie and "script" not in cookie,
           f"POST /tema with {label}: 303 and the cookie is deleted (Max-Age=0), never set to the submitted value")
    valid_backs = ["/", "/w/ws/", "/w/ws/f/3", "/w/ws/?q=a%20b&sev=high", "/w/a.b-c_d/f/12",
                   "/w/ws/f/1/biblioteca", "/w/ws/biblioteca/0123456789abcdef/hipotesis",
                   "/w/ws/reporte?tipo=tecnico&idioma=en", "/w/ws/galeria", "/w/ws/grafo?f=3",
                   "/w/ws/mapa", "/w/ws/matriz"]
    valid_backs += [prefix + page for prefix in ("", "/w/ws") for page in (
        "/kb?q=texto", "/kb/agregar", "/kb/tools/demo-1",
        "/biblioteca?q=texto", "/biblioteca/0123456789abcdef", "/biblioteca/0123456789abcdef/editar",
        "/biblioteca/0123456789abcdef/borrar")]
    ok("REQ-RPT-014", all(location_of(tema_post("claro", v)) == [v] for v in valid_backs),
       "theme preserves the full location of each global or workspace page, including filters")
    hostile_backs = ["//otro.example/", "http://otro.example/", "/w/x/\r\nSet-Cookie: a=b", "/../etc", "/\\otro.example", "\\\\otro.example/",
                     "/w/../", "/w/x/f/", "/w/x/f/1a", "/actualizar", "/w/none/", "", "w/ws/", "/?q=\r\nX: y", "/?q=" + "a" * 401, "/?q=a\\b",
                     "/w/ws/\x00", "javascript:alert(1)", "/w/-x/", "/tema", "/w/ws/cobertura", "/w/ws/reporte.pdf",
                     "/w/ws/kb/tools/..", "/kb/unknown/demo", "/kb/tools/%2f", "/w/none/galeria", "/galeria",
                     "/plantillas", "/w/ws/plantillas",
                     "/biblioteca/importar", "/biblioteca/0123456789abcdef/hipotesis", "/w/ws/biblioteca/mala"]
    hostile_answers = [tema_post("claro", v) for v in hostile_backs]
    ok("REQ-RPT-014", all(r[0] == 303 and location_of(r) == ["/"] and len(set_cookie_of(r)) == 1
                          and {k.lower() for k, _ in r[1]} == {k.lower() for k, _ in response_headers(ctx3)} | {"location", "set-cookie"}
                          and not any("\r" in v or "\n" in v for _, v in r[1]) for r in hostile_answers),
       f"{len(hostile_backs)} hostile volver values (other host, scheme, CR/LF header, .., backslash, unknown shape) land on / and add no header")
    ok("REQ-RPT-014", location_of(tema_post("claro", "/?" + "a" * 400)) == ["/?" + "a" * 400] and location_of(tema_post("claro", "/?" + "a" * 401)) == ["/"],
       "a query of exactly 400 characters is accepted, 401 is not")
    cross = [tema_post("claro", "/", {"Sec-Fetch-Site": s}) for s in ("cross-site", "same-site", "none")]
    ok("REQ-RPT-014", all(r[0] == 403 and not set_cookie_of(r) and not location_of(r) for r in cross)
       and tema_post("claro", "/", {"Sec-Fetch-Site": "same-origin"})[0] == 303 and tema_post("claro", "/")[0] == 303,
       "a POST with Sec-Fetch-Site cross-site, same-site or none gets 403 with no Set-Cookie; same-origin or absent passes")
    ok("REQ-RPT-014", view(ctx3, "/tema")[0] == 404 and view(ctx3, "/tema", method="PUT")[0] == 405 and view(ctx3, "/tema/", method="POST")[0] == 405
       and respond("POST", "/tema", "", {"Host": "evil"}, ctx3)[0] == 403
       and respond("POST", "/tema", "", {"Host": f"127.0.0.1:{ctx3.port}"}, dataclasses.replace(ctx3, peer_ok=False))[0] == 403,
       "GET /tema answers 404, other methods 405; the Host and peer checks still come first")
    back_form = view(ctx3, "/w/ws/", 'q="><script>x</script>&sev=high')[2]
    ok("REQ-RPT-014", 'name="volver" value="/w/ws/?q=&quot;&gt;&lt;script&gt;x&lt;/script&gt;&amp;sev=high"' in back_form and "<script" not in strip_page_js(back_form)
       and 'name="volver" value="/w/ws/f/1"' in plain["detail"][2], "the return path is built by the server from the request and escaped")
    stale_ctx = dataclasses.replace(ctx3, loaded_hash="not-the-code-on-disk")
    stale_pages = [view(stale_ctx, p, q)[2] for p, q in pages14.values()]
    ok("REQ-RPT-014", all("código nuevo" in s.replace(settings_of(s), "") and "Hay código nuevo en disco" in settings_of(s) for s in stale_pages)
       and all("código nuevo" not in r[2] for r in plain.values()),
       "with code on disk different from the loaded one the notice is outside the menu and inside it; with equal code it is nowhere")

    def luminance(color: str) -> float:
        lin = [(c / 12.92) if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in (int(color[i:i + 2], 16) / 255 for i in (1, 3, 5))]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    def contrast(fg: str, bg: str) -> float:
        hi, lo = sorted((luminance(fg), luminance(bg)), reverse=True)
        return (hi + 0.05) / (lo + 0.05)
    for theme_name, tokens in THEMES.items():
        ratios = {pair: contrast(tokens[pair[0]], tokens[pair[1]]) for pair in CONTRAST_PAIRS}
        worst = min(ratios, key=ratios.get)
        ok("REQ-RPT-014", all(r >= 4.5 for r in ratios.values()) and len(ratios) == len(CONTRAST_PAIRS),
           f"{theme_name} theme: all {len(ratios)} text/background pairs reach 4.5:1 (lowest {ratios[worst]:.2f} for {worst[0]} on {worst[1]})")
    ok("REQ-RPT-014", THEMES["dark"].keys() == THEMES["light"].keys() and CSS.count(LIGHT_TOKENS) == 2,
       "both themes declare the same tokens and the light block is emitted once per selector")
    ok("REQ-RPT-014", THEMES["dark"]["bg"] == "#090D0C" and THEMES["dark"]["surface"] == "#121816"
       and THEMES["dark"]["text"] == "#F2F6F3" and THEMES["dark"]["accent"] == "#C0F425"
       and THEMES["light"]["bg"] == "#F6F8F5" and THEMES["light"]["surface"] == "#FFFFFF"
       and THEMES["light"]["text"] == "#17251D" and '"Space Grotesk"' in CSS and '"JetBrains Mono"' in CSS
       and ".ws-table th:nth-child(6){display:none}" in CSS
       and "@media(max-width:1279px)" in CSS and "@media(max-width:639px)" in CSS,
       "Atlas base colors and type stacks map into the two themes; the workspace list follows the breakpoints")
    # spec 029 (tema claro neutro): white fields with a 3:1 edge, a grey preview canvas, dark green (not lime) for
    # selection marks in light; the dark theme draws exactly the colours it drew before (the new tokens alias old ones)
    dk, lt = THEMES["dark"], THEMES["light"]
    ok("REQ-RPT-014", dk["field"] == dk["sunken"] == "#050807" and dk["field-border"] == dk["border"] == "#27332B"
       and dk["canvas"] == dk["soft"] == "#1A221F"
       and lt["field"] == "#FFFFFF" and lt["canvas"] == "#E5EAE5" and lt["accent"] == lt["focus"] == lt["link"] == "#315C14"
       and lt["btn-bg"] == "#C0F425" and min(contrast(lt["field-border"], lt[b]) for b in ("field", "bg", "surface")) >= 3
       and "background:var(--sunken)" not in "".join(r for r in CSS.split("}") if r.lstrip().startswith(("input", "select", "textarea", ".fila textarea")))
       and CSS.count("background:var(--field);color:var(--text);border:1px solid var(--field-border)") >= 5
       and ".report-right{box-sizing:border-box;display:flex;flex-direction:column;overflow:hidden;padding:0 16px;background:var(--canvas)" in CSS,
       "light theme is neutral: fields are white with a 3:1 edge, the preview sits on a grey canvas, selection marks are dark green and lime stays on the primary button; dark is unchanged")


def selftest_spec057_web(ok, tmp: Path) -> None:
    """Spec 057 web tests: dark HTB theme, WCAG >= 4.5:1 sweep, 2-column severity grid card with Walkthrough outside <table>, remediacion_plazo, CSP & zero-diff invariants."""
    from unittest import mock

    def luminance(color: str) -> float:
        h = color.lstrip("#")
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        rgb = [int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    def contrast(fg: str, bg: str) -> float:
        la, lb = luminance(fg), luminance(bg)
        return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)

    # 1. CSS structure, single horizontal-oscuro base64 embedding, growth cap & built-in zero-diff invariants (REQ-RPT-050, REQ-RPT-052, REQ-RPT-054, REQ-RPT-071)
    builtins, _ = load_templates()
    spec057_css_bytes = len((FICHA_TBL_CSS + DARK_DOC_CSS).encode())
    # Hotfix 057: `:is(th,td:nth-child(n+3))` trae comas anidadas dentro de paréntesis; se parte sólo en comas de nivel 0.
    def split_top_commas(text: str) -> list[str]:
        parts, depth, cur = [], 0, ""
        for ch in text:
            if ch == "," and depth == 0: parts.append(cur); cur = ""
            else:
                cur += ch
                depth += ch == "(" ; depth -= ch == ")"
        return parts + [cur]
    dark_selectors = [sel.strip() for chunk in re.sub(r"/\*.*?\*/", "", DARK_DOC_CSS).split("}") if "{" in chunk
                      for sel in split_top_commas(chunk.split("{", 1)[0]) if sel.strip()]
    ok("REQ-RPT-054", spec057_css_bytes <= 2750
       and CSS.count(BRAND_PNG["horizontal-oscuro"]) == 1
       and "--logo-oscuro:url(" in CSS and "--logo:var(--logo-oscuro)" in CSS
       and FICHA_TBL_CSS in CSS and DARK_DOC_CSS in CSS and DARK_PRINT_CSS not in CSS
       and ".doc .ficha-grid h4{" in FICHA_TBL_CSS and ".doc .ficha-grid code{" in FICHA_TBL_CSS and ".doc .ficha-grid ol{" in FICHA_TBL_CSS
       and not any(unscoped in FICHA_TBL_CSS for unscoped in (".doc h4{", ".doc code{", ".doc ol{"))
       and ".doc-oscuro .ficha-grid h4{" in DARK_DOC_CSS and ".doc-oscuro .ficha-grid code{" in DARK_DOC_CSS
       and ".doc-oscuro h4{" not in DARK_DOC_CSS and ".doc-oscuro code{" not in DARK_DOC_CSS
       and CSS.index(FICHA_TBL_CSS) < CSS.index(DARK_DOC_CSS) < CSS.index(KB_CSS)
       and CSS.endswith(KB_CSS)
       and all(sel.startswith(".doc-oscuro") for sel in dark_selectors),
       f"Spec 057 CSS ({spec057_css_bytes} B <= 2750 B) reuses BRAND_PNG['horizontal-oscuro'] once via --logo-oscuro, scopes h4/ol/code to .ficha-grid and DARK_DOC_CSS to .doc-oscuro before KB_CSS, excludes DARK_PRINT_CSS from page CSS, fits its own 2750 B budget")

    # Hotfix 057 (plantilla con otro orden de columnas; QA Chromium: `overflow-wrap:anywhere` en `th` partía los
    # encabezados cortos): la regla de wrap sólo para `td` de columnas 3+ anula el `white-space:nowrap` que DOC_CSS fija en la
    # columna 3 asumiendo `tecnico` con especificidad (0,2,1) — empata y gana por orden (viene después de DOC_CSS en CSS y en
    # download_css()); DOC_CSS, los `th` y los hashes de descarga claros no se tocan.
    dark_wrap_rule = ".doc-oscuro td:nth-child(n+3){white-space:normal;overflow-wrap:anywhere}"
    dark_dl_css = download_css(Plantilla("htb-hotfix", "0" * 64, {**builtins["tecnico"].datos, "tema": "oscuro"}))[0]
    ok("REQ-RPT-054", dark_wrap_rule in _chrome._DARK_DOC_BASE and dark_wrap_rule in DARK_DOC_CSS
       and ":is(th," not in DARK_DOC_CSS
       and "white-space:nowrap}" in DOC_CSS and dark_wrap_rule not in DOC_CSS
       and all(sel.startswith(".doc-oscuro") for sel in dark_selectors)
       and CSS.index(DOC_CSS) < CSS.index(dark_wrap_rule)
       and dark_dl_css.index(".doc td:nth-child(3){white-space:nowrap}") < dark_dl_css.index(dark_wrap_rule)
       and dark_wrap_rule in dark_dl_css
       and dark_wrap_rule not in download_css(builtins["tecnico"])[0] and dark_wrap_rule not in download_css(builtins["ejecutivo"])[0]
       and DOWNLOAD_CSS_HASHES[builtins["tecnico"].datos["acento"]] == "4mwzKQm8gsFTuDU9cmhZjFcjR8Qo67fV+mjIKTAVai4=" == DOWNLOAD_CSS_HASHES[builtins["ejecutivo"].datos["acento"]] == DOWNLOAD_CSS_HASH,
       f"hotfix 057: la regla de wrap sólo en td (0,2,1), acotada bajo .doc-oscuro y despues de DOC_CSS en CSS y en el CSS impreso de las oscuras, deja los th con su nowrap (QA Chromium partía «Severidad»/«Crítica»), vive en _DARK_DOC_BASE, DOC_CSS sigue intacto y las descargas de tecnico/ejecutivo (acento grafito) conservan su hash fijado; DARK_DOC_CSS queda en {len(DARK_DOC_CSS.encode())} B dentro del tope de 2750")

    ok("REQ-RPT-050", all(not is_dark_template(builtins[t]) and not uses_grid_card(builtins[t])
                          and download_css(builtins[t]) == (DOWNLOAD_CSS_BY_ACCENT[builtins[t].datos["acento"]], DOWNLOAD_CSS_HASHES[builtins[t].datos["acento"]])
                          and FICHA_TBL_CSS not in download_css(builtins[t], papel="carta")[0]
                          and DARK_PRINT_CSS not in download_css(builtins[t], papel="carta")[0]
                          for t in BUILTIN)
       and TEMA_CLASS == {"claro": "", "oscuro": " doc-oscuro"}
       and SEV_CARD_CLASS == {s: f" sev-card-{s}" for s in SEVERITIES},
       "built-in templates keep exact precomputed DOWNLOAD_CSS_HASHES (0 bytes changed) and TEMA_CLASS/SEV_CARD_CLASS are closed lookup tables")

    # 2. WCAG 2.1 contrast sweep (>= 4.5:1) across FICHA_TBL_CSS, DARK_DOC_CSS and DARK_PRINT_CSS (REQ-RPT-052)
    sev_bgs = {
        "fallback": re.search(r"\.doc \.ficha-tbl th\{[^}]*background:(#[0-9A-Fa-f]{6})", FICHA_TBL_CSS)[1],
        **{s: re.search(rf"\.doc \.ficha-tbl\.sev-card-{s} th\{{background:(#[0-9A-Fa-f]{{6}})\}}", FICHA_TBL_CSS)[1] for s in SEVERITIES},
    }
    dark_sev_bgs = {
        "fallback": re.search(r"\.doc-oscuro table\.ficha-tbl th\{background:(#[0-9A-Fa-f]{6});color:#FFFFFF\}", DARK_DOC_CSS)[1],
        **{s: re.search(rf"\.doc-oscuro table\.ficha-tbl\.sev-card-{s} th\{{background:(#[0-9A-Fa-f]{{6}})\}}", DARK_DOC_CSS)[1] for s in SEVERITIES},
    }
    wcag_pairs = [
        *((f"ficha-tbl th ({k})", "#FFFFFF", bg) for k, bg in sev_bgs.items()),
        ("light .doc h4", "#16201c", "#ffffff"),
        ("light .doc code", "#16201c", "#f1f4f2"),
        ("dark body", "#E8EEF7", "#141D2B"),
        ("dark h1 / cover dd", "#FFFFFF", "#141D2B"),
        ("dark h2 / h3 / .num", "#9FEF00", "#141D2B"),
        ("dark h4", "#7FBF00", "#141D2B"),
        ("dark muted / cover dt / tiles span / figcaption", "#A4B1CD", "#141D2B"),
        ("dark pre / code", "#E8EEF7", "#0D1420"),
        ("dark .t-critical b", "#FF6B6B", "#141D2B"),
        ("dark .t-high b", "#FF8A65", "#141D2B"),
        ("dark .t-medium b", "#FACC15", "#141D2B"),
        ("dark .t-low b", "#60A5FA", "#141D2B"),
        ("dark general table th", "#141D2B", "#9FEF00"),
        ("dark table td odd", "#141D2B", "#A4B1CD"),
        ("dark table td even", "#141D2B", "#BFC9DE"),
        ("dark print-hint", "#E8EEF7", "#1E2A3D"),
        ("dark print-foot / @bottom-right", "#A4B1CD", "#141D2B"),
    ]
    failing_pairs = [(label, fg, bg, round(contrast(fg, bg), 2)) for label, fg, bg in wcag_pairs if contrast(fg, bg) < 4.5]
    ok("REQ-RPT-052", sev_bgs == dark_sev_bgs == {
           "fallback": "#334155", "critical": "#B71C1C", "high": "#C62828", "medium": "#B85000", "low": "#1D4ED8", "info": "#475569",
       }
       and not failing_pairs
       and all(hex_tok in DARK_DOC_CSS for hex_tok in ("#141D2B", "#E8EEF7", "#FFFFFF", "#9FEF00", "#7FBF00", "#A4B1CD", "#2D3D56", "#0D1420", "#FF6B6B", "#FF8A65", "#FACC15", "#60A5FA", "#BFC9DE"))
       and all(hex_tok in DARK_PRINT_CSS for hex_tok in ("#141D2B", "#E8EEF7", "#1E2A3D", "#2D3D56", "#A4B1CD")),
       f"all {len(wcag_pairs)} FICHA_TBL_CSS / DARK_DOC_CSS / DARK_PRINT_CSS foreground/background pairs meet WCAG >= 4.5:1 (min {min(contrast(fg, bg) for _, fg, bg in wcag_pairs):.2f}:1)")

    # 3. finding_grid_html: exact row order, Walkthrough outside <table>, unknown/hostile severity without class, no Walkthrough when absent (REQ-RPT-051, REQ-RPT-052)
    rich_row = {
        "id": "F-0099", "title": "RCE <script>1</script>", "severity": "critical", "status": "remediated",
        "cwe": "CWE-94", "cve": "CVE-2026-0001", "cvss": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_justification": "Unauthenticated RCE", "summary": "Line 1\nLine 2",
        "impact": "Root shell", "target": "10.40.10.99", "remediation": "Patch parser",
        "remediation_term": "short", "references": ["https://owasp.org/a", "https://nvd.nist.gov/b"],
        "corroboration": "Second exploit run", "retest": "Verified 403 after patch",
        "evidence": {"command": "python3 exp.py --host 10.40.10.99", "artifact": "ev/rce.txt", "output": "uid=0(root)\ngid=0(root)"},
        "repro": ["Send payload", "Catch reverse shell"],
    }
    png_bytes = selftest_png(4, 4)
    png_sha = hashlib.sha256(png_bytes).hexdigest()
    fig_obj = Figure(png_sha, png_sha, "image/png", png_bytes, "Root <img onerror=1>")
    ctrl_set: set[str] = set()
    grid_card = finding_grid_html(rich_row, "es", None, [fig_obj], {png_sha: "mediana"}, ctrl_set)
    tbl_part, after_tbl = grid_card.split("</table>", 1)
    th_labels = re.findall(r'<th scope="row">([^<]+)</th>', tbl_part)
    expected_labels_es = [
        "CWE", "CVE", "CVSS", "Vector CVSS", "Justificación CVSS",
        "Resumen", "Impacto", "Objetivo", "Remediación", "Plazo de remediación",
        "Referencias externas", "Corroboración", "Nueva prueba",
    ]
    ok("REQ-RPT-051", grid_card.startswith('<article class="ficha-grid">') and grid_card.endswith("</article>")
       and '<h3>F-0099 — RCE &lt;script&gt;1&lt;/script&gt; (Crítica)</h3>' in tbl_part
       and '<table class="ficha-tbl sev-card-critical">' in tbl_part
       and th_labels == expected_labels_es and "Estado" not in th_labels
       and "Comando" not in tbl_part and "Artefacto" not in tbl_part and "Evidencia" not in tbl_part and "<ol>" not in tbl_part and "<figure" not in tbl_part
       and '<h4>Recorrido detallado</h4>' in after_tbl
       and "<ol><li>Send payload</li><li>Catch reverse shell</li></ol>" in after_tbl
       and "<pre>python3 exp.py --host 10.40.10.99</pre>" in after_tbl
       and "<code>ev/rce.txt</code>" in after_tbl
       and "<pre>uid=0(root)\ngid=0(root)</pre>" in after_tbl
       and '<figure class="fig f-m">' in after_tbl and "Root &lt;img onerror=1&gt;" in after_tbl
       and f'name="tamano-{png_sha}"' in after_tbl,
       "finding_grid_html renders 2-column table in exact clean field order and places Walkthrough (<h4>, <ol>, <pre>, <code>, <figure>, size_controls) below and outside <table>")

    blocked_unknown = {
        "id": "F-0100", "title": "Unknown sev", "severity": 'critical" onclick="alert(1)', "status": "needs_validation",
        "target": "10.40.10.100", "summary": "Only summary", "blocker": "Need VPN window",
    }
    grid_unknown = finding_grid_html(blocked_unknown, "en", ("summary", "blocker"))
    ok("REQ-RPT-052", '<table class="ficha-tbl">' in grid_unknown
       and "sev-card-" not in grid_unknown and 'onclick="' not in grid_unknown
       and "(critical&quot; onclick=&quot;alert(1))" in grid_unknown
       and "<h4>" not in grid_unknown
       and re.findall(r'<th scope="row">([^<]+)</th>', grid_unknown) == ["Summary", "Target", "Blocker"],
       "unknown/hostile severity emits no sev-card-* class, escapes severity text in <h3>, shows Blocker on non-confirmed row and omits <h4> Walkthrough when empty")

    # 4. End-to-end dark HTB XDG template via respond(): preview, downloads, CSP sha256, gallery figure, custom brand & hostile payloads (REQ-RPT-051, REQ-RPT-052, REQ-RPT-056, REQ-RPT-057)
    root = tmp / "web057"
    xdg = tmp / "xdg-web057"
    pl_dir = xdg / "gekko" / "plantillas"
    pl_dir.mkdir(parents=True)
    htb_tpl = copy.deepcopy(builtins["tecnico"].datos)
    htb_tpl["etiqueta"] = "HTB Dark 057"
    htb_tpl["tema"] = "oscuro"
    htb_tpl["acento"] = "grafito"
    htb_tpl["borrador"] = [*DRAFT_KEYS, "x_flags"]
    htb_tpl["secciones"] = [
        {"titulo": {"es": "Resumen ejecutivo", "en": "Executive summary"}, "prosa": "resumen"},
        {"titulo": {"es": "Flags capturadas", "en": "Captured flags"}, "cuadro": "x_flags"},
        {"titulo": {"es": "Conteo por severidad", "en": "Severity counts"}, "conteo": True},
        {"titulo": {"es": "Plan de remediación", "en": "Remediation plan"}, "remediacion_plazo": True},
        {"titulo": {"es": "Hallazgos técnicos", "en": "Technical findings"},
         "hallazgos": {"tabla": ["id", "title", "severity", "cvss"], "ficha": "grilla",
                       "campos": ["cwe", "cve", "cvss", "cvss_vector", "cvss_justification", "summary", "impact",
                                  "remediation", "remediation_term", "references", "corroboration",
                                  "command", "artifact", "evidence.output", "repro", "capturas"]}},
    ]
    tpl_file = pl_dir / "htb-057.json"
    tpl_file.write_bytes(json.dumps(htb_tpl, ensure_ascii=False).encode("utf-8"))

    ws_rows = [
        {"id": "F-0002", "title": "SQLi <img src=x onerror=1>", "severity": "critical", "status": "confirmed",
         "corroboration": "second run", "target": "10.40.10.57", "cwe": "CWE-89", "cvss": 9.8,
         "summary": "Auth SQLi", "impact": "DB dump", "remediation": "Prepared statements", "remediation_term": "short",
         "references": ["https://owasp.org/sqli"],
         "evidence": {"command": "sqlmap -u http://10.40.10.57", "artifact": "ev.txt", "quote": "DBA", "output": "current-user: DBA",
                      "screenshots": [{"sha256": png_sha, "pie": "Dump <script>x</script>"}]},
         "repro": ["Inject ' OR 1=1--", "Read users"]},
        {"id": "F-0001", "title": "Unscheduled XSS </script><svg onload=1>", "severity": "critical" if False else 'weird<script>',
         "status": "confirmed", "corroboration": "manual check", "target": "10.40.10.57/search",
         "summary": "Reflected", "remediation": "Encode output"},
        {"id": "F-0003", "title": "Patched SSH", "severity": "medium", "status": "remediated",
         "corroboration": "nmap", "retest": "Key-only auth verified", "target": "10.40.10.57:22",
         "summary": "Password auth", "remediation_term": "short"},
    ]
    ws = make_workspace(root, "w057", [])
    stored_sha = gallery_upload(ws / "findings.jsonl", prepare_images([png_bytes]))[0].sha256
    ws_rows[0]["evidence"]["screenshots"] = [{"sha256": stored_sha, "pie": "Dump <script>x</script>"}]
    (ws / "ev.txt").write_text("DBA\n", encoding="utf-8")
    (ws / "findings.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in ws_rows), encoding="utf-8")

    ctx = Ctx(root, 4957, True)
    host = {"Host": "127.0.0.1:4957"}
    same = {**host, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}
    req = lambda path, query="": respond("GET", path, query, host, ctx, b"")
    post = lambda path, data: respond("POST", path, "", same, ctx, urlencode_seq(data).encode())

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        page_es = req("/w/w057/reporte", "tipo=htb-057&idioma=es")[2].decode()
        form_es = form_with(page_es, "/reporte/borrador")
        ok("REQ-RPT-052", 'class="preview sheet doc doc-oscuro p-a4"' in page_es
           and '<table class="ficha-tbl sev-card-critical">' in page_es
           and '<table class="ficha-tbl">' in page_es
           and '<h3>Corto plazo</h3><ul class="rem-list"><li><strong>F-0002</strong> — SQLi &lt;img src=x onerror=1&gt; (Crítica)</li></ul>' in page_es
           and '<h3>Sin plazo</h3><ul class="rem-list"><li><strong>F-0001</strong> — Unscheduled XSS &lt;/script&gt;&lt;svg onload=1&gt; (weird&lt;script&gt;)</li></ul>' in page_es
           and "Patched SSH" not in page_es.split("Plan de remediación", 1)[1].split("Hallazgos técnicos", 1)[0]
           and 'id="fila-remediacion_plazo"' in page_es
           and not markup_problems(page_es, script=True),
           "dark HTB preview applies doc-oscuro, renders severity grid cards, groups open findings in remediacion_plazo (excluding remediated) and escapes all hostile markup")

        saved_57 = post("/w/w057/reporte/borrador", {
            **form_es["fields"], "x_flags": "Flag | Host\nuser.txt | 10.40.10.57", "accion": "guardar",
        })
        ok("UI", saved_57[0] == 303, "draft save succeeds on dark HTB template with x_flags and remediacion_plazo")

        led_sha = read_ledger(root, "w057").digest
        draft_sha = read_draft(ws, "htb-057", load_templates()[0])[1]
        tpl_sha = hashlib.sha256(tpl_file.read_bytes()).hexdigest()
        dl_q = urlencode({"tipo": "htb-057", "idioma": "es", "ledger": led_sha, "borrador": draft_sha, "plantilla": tpl_sha})
        dl_md = req("/w/w057/reporte.md", dl_q)
        dl_html = req("/w/w057/reporte.html", dl_q)
        dl_prn = req("/w/w057/reporte.imprimir", dl_q)
        cli_57 = subprocess.run(
            [sys.executable, "-I", str(HERE / "findings.py"), "render", "--ledger", str(ws / "findings.jsonl"),
             "--tipo", "htb-057", "--borrador", str(ws / ".gekko-web" / "borradores" / "htb-057.json"),
             "--lang", "es", "--workspace", "w057"],
            capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(xdg)},
        )
        html_57 = dl_html[2].decode()
        style_57 = re.search(r"<style>(.*?)</style>", html_57, re.S)[1]
        style_57_urls = re.findall(r"url\(([^)]*)\)", style_57)
        style_57_hash = base64.b64encode(hashlib.sha256(style_57.encode()).digest()).decode()
        ok("REQ-RPT-052", dl_md[0] == dl_html[0] == dl_prn[0] == 200
           and dl_html[2] == dl_prn[2]
           and dl_md[2].decode() == cli_57.stdout
           and '<main class="doc doc-oscuro">' in html_57
           and style_57_urls == [f'data:image/png;base64,{BRAND_PNG["horizontal-oscuro"]}']
           and "var(--logo-oscuro)" not in style_57
           and FICHA_TBL_CSS in style_57 and _chrome._DARK_DOC_BASE in style_57 and DARK_PRINT_CSS in style_57 and ED_TABLE_CSS in style_57 and FIGURE_CSS in style_57
           and f"style-src &#x27;sha256-{style_57_hash}&#x27;" in html_57
           and dict(dl_prn[1]).get("Content-Security-Policy") == print_csp(style_57_hash)
           and not markup_problems(html_57),
           "dark .html and .imprimir carry <main class='doc doc-oscuro'>, horizontal-oscuro as sole CSS data: URL (no undefined var(--logo-oscuro)), DARK_PRINT_CSS, matching CSP sha256 and exact CLI .md parity")

        # Custom brand on dark template still keeps exactly 1 data: URL in download_css() (the brand's clean logo)
        brand_png = selftest_png(3, 3)
        brand_id = save_brand(None, None, {"nombre": "HTB Lab Brand"}, brand_png, "ninguno")
        loaded_now = load_templates()[0]
        branded_dark = loaded_now["htb-057"]._replace(marca=load_brands()[0][brand_id])
        b_css, b_hash = download_css(branded_dark, figures=False, papel="carta")
        b_urls = re.findall(r"url\(([^)]*)\)", b_css)
        ok("REQ-RPT-052", len(b_urls) == 1 and BRAND_PNG["horizontal-oscuro"] not in b_css and BRAND_PNG["horizontal-claro"] not in b_css
           and "@page{size:letter;" in b_css and DARK_PRINT_CSS in b_css
           and b_hash == base64.b64encode(hashlib.sha256(b_css.encode()).digest()).decode(),
           "dark template with custom brand and Carta paper keeps a single clean brand data: URL in download_css with DARK_PRINT_CSS")
