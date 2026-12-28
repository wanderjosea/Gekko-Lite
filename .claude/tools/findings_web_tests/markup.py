"""Shared HTML, forms and visible text assertions."""
from __future__ import annotations

import re
from html.parser import HTMLParser

from findings_web_pkg.chrome import PAGE_JS, SPRITE
from findings_web_pkg.core import OWN_SVG


def foreign_svg(body: str) -> str:
    """The body without the module's own static icons and sprite: what is left must be only the gear (selftests count <svg there)."""
    return OWN_SVG.sub("", body.replace(SPRITE, ""))


IDENTITY_SECTION = re.compile(r'<details class="bloque" id="identidad-p".*?</div></details>', re.S)


def without_identity(page: str) -> str:
    """The page without «Identidad del reporte» (it lists every logo of the library): what the selftests compare when they look at the sheet only."""
    return IDENTITY_SECTION.sub("", page)


def row_ids(body: str, name: str) -> list[int]:
    return [int(n) for n in re.findall(rf'href="/w/{name}/f/(\d+)"', body)]


class FormReader(HTMLParser):
    """What a browser would submit, form by form: hidden and text inputs, checked radios and checkboxes, textarea contents.
    A control with form="id" belongs to the form with that id, wherever it sits (also before it): resolved once the page is read, in document order.
    A name posted more than once (the section `orden`) is a list under `fields`; `buttons` are the submit buttons in document order."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.current: dict | None = None
        self.area: dict | None = None
        self.select: dict | None = None
        self.nested = False
        self.controls: list[dict] = []
        self.tags: list[tuple[str, dict]] = []

    def _control(self, a, kind, **more):
        control = {"owner": a["form"] if a.get("form") else self.current, "kind": kind, "name": a.get("name"), "attrs": a, **more}
        self.controls.append(control)
        return control

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if tag == "form":
            self.nested = self.nested or self.current is not None
            self.current = {"action": a.get("action"), "fields": {}, "names": [], "buttons": [], "attrs": a}
            self.forms.append(self.current)
        elif tag == "textarea":
            self.area = self._control(a, "textarea", value="")
        elif tag == "select":
            self.select = self._control(a, "select", value="", picked=False)
        elif tag == "option" and self.select is not None:
            val = a.get("value", "")
            if "selected" in a or not self.select["picked"]:
                self.select["value"] = val
                self.select["picked"] = True
        elif tag == "input":
            toggle = a.get("type") in ("radio", "checkbox")
            if a.get("name"):
                self._control(a, "unchecked" if toggle and "checked" not in a else "input", value=a.get("value", "on" if toggle else ""))
        elif tag == "button" and a.get("name"):
            self._control(a, "button", value=a.get("value", ""))

    def handle_data(self, data):
        if self.area is not None:
            self.area["value"] += data

    def handle_endtag(self, tag):
        if tag == "textarea" and self.area is not None:
            self.area["value"] = self.area["value"].removeprefix("\n")  # a browser drops one newline right after <textarea>
            self.area = None
        elif tag == "select" and self.select is not None:
            self.select = None
        elif tag == "form":
            self.current = None

    def close(self):
        super().close()
        for control in self.controls:
            owner = control["owner"]
            if isinstance(owner, str):
                owner = next((f for f in self.forms if f["attrs"].get("id") == owner), None)
            if owner is None or not control["name"]:
                continue
            name = control["name"]
            owner["names"].append(name)
            if control["kind"] == "button":
                owner["buttons"].append((name, control["value"]))
            elif control["kind"] != "unchecked":
                fields = owner["fields"]
                fields[name] = [*(fields[name] if isinstance(fields[name], list) else [fields[name]]), control["value"]] if name in fields else control["value"]


def forms_of(page: str) -> FormReader:
    reader = FormReader()
    reader.feed(page)
    reader.close()
    return reader


def form_with(page: str, suffix: str) -> dict | None:
    return next((f for f in forms_of(page).forms if (f["action"] or "").endswith(suffix)), None)


ALLOWED_IMG = re.compile(r'<img src="/w/[^"/<>&]+/galeria/[0-9a-f]{64}\.(?:png|jpg)" alt="Captura \d+" loading="lazy">|<img class="dmarca" src="data:image/(?:png|jpeg);base64,[A-Za-z0-9+/=]+" alt="[^"<>]*">|<img src="data:image/(?:png|jpeg);base64,[A-Za-z0-9+/=]+" alt="Captura \d+">|<img class="dcliente" src="data:image/(?:png|jpeg);base64,[A-Za-z0-9+/=]+" alt="(?:Logo del cliente|Client logo)">')


def strip_page_js(page: str) -> str:
    """The page without its one pinned script, which must sit right before `</body></html>`; any other page comes back as it is."""
    tail = f"<script>{PAGE_JS}</script></body></html>"
    return page.removesuffix(tail) + "</body></html>" if page.endswith(tail) else page


def visible_text(page: str) -> str:
    """El texto visible y anunciado de una página (spec 063a, T10): los nodos de texto fuera de `<style>`,
    `<script>`, del elemento con `id="procedencia"` y de todo elemento cuya lista de clases incluye `ruta`,
    más los valores de `title`, `aria-label`, `placeholder` y `alt`. Nunca mira `name`, `id`, `value`, `for`,
    `form`, `list`, `href`, `action`, `formaction`, `aria-labelledby` ni `aria-describedby`."""
    parser = _VisibleText()
    parser.feed(page)
    parser.close()
    return "".join(parser.parts)


class _VisibleText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._hidden_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        a = dict(attrs)
        if tag in ("style", "script") or a.get("id") == "procedencia" or "ruta" in (a.get("class") or "").split() or "clave" in (a.get("class") or "").split():  # spec 063b T11: `.clave` tampoco es texto visible (nombres de archivo, claves internas)
            self._hidden_stack.append(tag)
        elif not self._hidden_stack:
            self.parts.extend(v for k in ("title", "aria-label", "placeholder", "alt") if (v := a.get(k)))

    def handle_endtag(self, tag: str) -> None:
        if self._hidden_stack and self._hidden_stack[-1] == tag:
            self._hidden_stack.pop()

    def handle_data(self, data: str) -> None:
        if not self._hidden_stack:
            self.parts.append(data)


def markup_problems(page: str, script: bool = False) -> list[str]:
    """Anything a page must never carry: scripts, images, a second svg, event attributes, javascript: URLs, ESC, localStorage.
    An interactive page (script=True) may carry exactly one `<script>{PAGE_JS}</script>` right before `</body>` (REQ-RPT-071); anything else is a problem."""
    page = strip_page_js(page) if script else page
    problems = re.findall(r"<(?:script|iframe|object|embed)\b", page)
    problems += [tag for tag in re.findall(r"<img\b[^>]*>", page) if not ALLOWED_IMG.fullmatch(tag)]  # only the gallery's fixed form and the template mark
    problems += ["svg"] if foreign_svg(page).count("<svg ") > 1 else []
    problems += ["event"] if [t for t in re.findall(r'<(?:[^>"]|"[^"]*")*>', page) if re.search(r"\son\w+=", re.sub(r'"[^"]*"', '""', t))] else []
    problems += ["javascript:"] if re.search(r"<[^>]*javascript:", re.sub(r'value="[^"]*"', 'value=""', page)) else []  # an echoed input value is inert
    problems += ["esc"] if "\x1b" in page else []
    problems += ["localStorage"] if "localStorage" in page else []
    return problems


PAGE_BODY = re.compile(r"<main>(.*)</main>", re.S)


def forms_outside_bar(page_text: str) -> list[str]:
    """The `<form` tags of a page's body (`<main>`: the sidebar, the theme and the update forms are around it), in any letter case and whatever their action: a read-only page has none.
    A form in the body that posts to /tema is still a form of the body. Text without a `<main>` is all body."""
    body = PAGE_BODY.search(page_text)
    return re.findall(r"<form\b[^>]*>", body[1] if body else page_text, re.I)


def tiles_of(body: str) -> dict[str, str]:
    return dict(re.findall(r'data-k="([^"]+)">([^<]+)<', body))


def list_count_of(body: str) -> str:
    match = re.search(r'class="result-count">(\d+)</span>', body)
    return match.group(1) if match else ""


def tr_of(body: str, n: int) -> str:
    return next(tr for tr in re.findall(r"<tr>.*?</tr>", body, re.S) if f'/f/{n}"' in tr)


def asset_states(page: str) -> dict[str, str]:
    """Each scope line and its coverage state, from the asset table of «Mapa» or «Grafo»."""
    return dict(re.findall(r'<th scope="row">([^<]+)</th><td><span class="state [^"]*">([^<]*)</span>', page))
