"""Local and built-in Markdown editors and their previews."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import html
import json
import os
import re
import subprocess
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from findings import (
    SHA_RE, TEMPLATES_DIR, gallery_upload, load_templates, prepare_images, save_brand, save_brand_choice,
    save_client_logo,
)
from findings_fixtures import selftest_png
from findings_web_pkg.chrome import (
    CSS_MAX_BYTES, ED_TABLE_CSS, FIGURE_CSS, MD_BAR_CSS, MD_CSS, PAGE_JS, REPORT_CSS, VIEW_CSS,
)
from findings_web_pkg.core import Ctx, esc, read_ledger
from findings_web_pkg.report_views import (
    DOWNLOAD_CSS_BY_ACCENT, MD_BAR_BUTTONS, MD_BAR_CAPTURA, download_css, read_draft,
)

from .browser import NODE_DOM_STUB
from .markup import form_with, markup_problems
from .support import SAME_ORIGIN, make_workspace, request


def selftest_spec062b_web(ok, tmp: Path) -> None:
    """spec 062b T4 (REQ-RPT-101, REQ-RPT-054, REQ-RPT-064): el Markdown seguro en las salidas web
    (previsualización, `.html` e `.imprimir`) y su CSS. El árbol cerrado y las invariantes del `.md` se falsan en L
    (`findings_selftest`); aquí se comprueba la superficie: etiquetas permitidas, campos literales, borde A6 y hojas."""
    from findings_pkg.markdown_safe import MD_LEDGER_MAX
    root = tmp / "mdweb"
    simple = {"command": "c", "artifact": "a", "quote": "q", "output": "o"}
    hostile = {"id": "F-0001", "title": "**T**", "severity": "high", "status": "confirmed", "target": "**tg**",
               "corroboration": "**c**", "references": ["**r**"], "repro": ["**p**"],
               "summary": "**s** <script>alert(1)</script> https://evil.example www.x.example a@b.example",
               "impact": "**i** [x](javascript:alert(1))", "remediation": "**r** <b>n</b>",
               "evidence": {"command": "**cmd**", "artifact": "**art**", "quote": "q", "output": "**out**\nline2"}}
    big = "a" * (MD_LEDGER_MAX - 6) + " **b**"
    rows = [hostile,
            {"id": "F-0002", "title": "t2", "severity": "low", "status": "confirmed", "target": "tg", "corroboration": "c", "summary": big, "evidence": simple},
            {"id": "F-0003", "title": "t3", "severity": "low", "status": "confirmed", "target": "tg", "corroboration": "c", "summary": big + "z", "evidence": simple}]
    ws = make_workspace(root, "mdw", rows)
    md_dir = tmp / "mdtpl"
    md_dir.mkdir()
    for name in ("tecnico.json", "ejecutivo.json"):
        (md_dir / name).write_bytes((TEMPLATES_DIR / name).read_bytes())
    datos = json.loads((md_dir / "tecnico.json").read_text())
    datos["markdown"] = True
    datos["etiqueta"] = "MD Prueba"
    datos["borrador"] = [*datos["borrador"], "x_tabla"]  # una fila `cuadro` para exigir que la barra NO va en ella (REQ-RPT-103)
    datos["secciones"] = [*datos["secciones"], {"titulo": {"es": "Tabla", "en": "Table"}, "cuadro": "x_tabla"}]
    for sec in datos["secciones"]:
        if "hallazgos" in sec and "campos" in sec["hallazgos"] and "references" not in sec["hallazgos"]["campos"]:
            sec["hallazgos"]["campos"] = [*sec["hallazgos"]["campos"], "references"]
    (md_dir / "md.json").write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")
    (ws / ".gekko-web" / "borradores").mkdir(parents=True, exist_ok=True)
    (ws / ".gekko-web" / "borradores" / "md.json").write_text(json.dumps(
        {"titulo": "Informe MD", "resumen": "# H forjada\n**prosa** <script>alert(2)</script>"}, ensure_ascii=False), encoding="utf-8")
    ctx = Ctx(root, 4994, True)
    md_ctx = dataclasses.replace(ctx, templates=md_dir)

    status, _, preview = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    ok("REQ-RPT-101", status == 200 and '<div class="md">' in preview, "la previsualización de una plantilla con `markdown` interpreta en bloques `div.md`")
    MD_OK_TAGS = {"p", "br", "strong", "em", "code", "pre", "ul", "ol", "li", "blockquote", "table", "thead", "tbody", "tr", "th", "td"}

    def md_blocks(body: str) -> list[str]:
        return re.findall(r'<div class="md">(.*?)</div>', body, re.S)  # the reemisor never nests a `div`, the first `</div>` closes the block

    def blocks_closed(blocks: list[str]) -> bool:
        for blk in blocks:
            for m in re.finditer(r"<([a-zA-Z0-9]+)((?:\s[^<>]*)?)/?>", blk):
                if m.group(1) not in MD_OK_TAGS or m.group(2) not in ("", ' class="ed"'):
                    return False
            if re.search(r"<\s*/?\s*(?:a|img|script|h[1-6]|iframe|svg|style|link|form|input|button|object|embed|meta)\b|on\w+\s*=", blk, re.I):
                return False
        return bool(blocks)

    blocks_prev = md_blocks(preview)
    ok("REQ-RPT-101", blocks_closed(blocks_prev) and sum(1 for b in blocks_prev if 'class="ed"' in b) == 0,
       "cada bloque `div.md` de la previsualización sólo usa las etiquetas cerradas del reemisor HTML y ningún atributo salvo el `class=\"ed\"` de las tablas (que aquí no hay)")
    ok("REQ-RPT-101", "<p><strong>Comando:</strong> **cmd**</p>" in preview and "<pre>**out**\nline2</pre>" in preview
           and "<p><strong>Artefacto:</strong> **art**</p>" in preview
           and "<strong>Objetivo:</strong> **tg**</p>" in preview and "<li>**p**</li>" in preview and "**cmd**" not in "".join(blocks_prev),
       "command, output, target y los pasos salen literales fuera de los bloques `div.md`, incluso con una plantilla `markdown`")
    ok("REQ-RPT-101", "<p><strong>Resumen:</strong></p><div class=\"md\"><p><strong>s</strong>" in preview and "&lt;script&gt;alert(1)" in preview
           and "<script>alert" not in preview and "<p><strong>Impacto:</strong></p><div class=\"md\"><p><strong>i</strong>" in preview
           and "<p><strong>Remediación:</strong></p>" in preview and "<p><strong>Corroboración:</strong> **c**</p>" in preview,
       "summary, impact y remediation se interpretan (`<strong>`) con el `<script>` hostil escapado, y `corroboration` sigue literal")
    ok("REQ-RPT-101", "<div class=\"md\"><p>H forjada" not in preview and "&lt;script&gt;alert(2)" in preview and all("h1" not in {t for t in re.findall(r"</?([a-zA-Z0-9]+)", b)} for b in blocks_prev),
       "la prosa del borrador guardado también se interpreta con la maldad escapada (el `#` forjado no abre encabezado: ningún bloque lleva `hN`)")
    ok("REQ-RPT-101", f"<p><strong>Resumen:</strong> {html.escape(big + 'z')}</p>" in preview and f"<p><strong>Resumen:</strong> {html.escape(big)}</p>" not in preview
           and "<strong>b</strong>" in "".join(blocks_prev),
       "borde A6 en la previsualización: el `summary` de MD_LEDGER_MAX B se interpreta y el de +1 B sale literal")

    hrefs = {}
    for ext in ("html", "imprimir"):
        m = re.search(rf'href="(/[^"]*?/reporte\.{ext}\?[^"]+)"', preview)
        hrefs[ext] = html.unescape(m.group(1)) if m else None
    ok("REQ-RPT-101", hrefs["html"] and hrefs["imprimir"], "la página del informe `markdown` enlaza sus descargas")
    templates_md = load_templates(md_dir)[0]
    css_md, digest_md = download_css(templates_md["md"])
    ok("REQ-RPT-064", css_md == DOWNLOAD_CSS_BY_ACCENT[datos["acento"]] + ED_TABLE_CSS + MD_CSS
           and digest_md == base64.b64encode(hashlib.sha256(css_md.encode()).digest()).decode(),
       "el CSS de la descarga de una plantilla `markdown` es el del acento + `ED_TABLE_CSS` (para sus `table.ed`) + `MD_CSS`, en ese orden, y su hash es el de ese texto")
    for ext in ("html", "imprimir"):
        st, hd, body = request(md_ctx, *(hrefs[ext].split("?", 1)))
        style = re.search(r"<style>(.*?)</style>", body, re.S)
        ok("REQ-RPT-064", st == 200 and style and style.group(1) == css_md
               and f"sha256-{digest_md}" in body
               and (ext == "html" or f"sha256-{digest_md}" in hd.get("content-security-policy", "")),
           f"la descarga `.{ext}` lleva el CSS Markdown en su `<style>` y el hash coincide con la meta CSP (y con la cabecera en `.imprimir`)")
        ok("REQ-RPT-101", blocks_closed(md_blocks(body)) and f"<style>{css_md}</style>" in body and "<a " not in body,
           f"en `.html`/`.imprimir` con `markdown` los bloques siguen cerrados y el documento no gana ningún `<a>`")
    ok("REQ-RPT-054", MD_CSS in REPORT_CSS and MD_CSS in VIEW_CSS["report"] and not any(MD_CSS in VIEW_CSS[v] for v in ("base", "analysis", "kb"))
           and all(len(c) <= CSS_MAX_BYTES for c in VIEW_CSS.values()),
       f"`MD_CSS` (se sirve en las vistas `report` y `plantillas` y en ninguna otra) deja todas las vistas por debajo de CSS_MAX_BYTES ({max(len(c) for c in VIEW_CSS.values())} B la mayor)")

    # ---- T5: capturas citadas en la prosa (REQ-RPT-102, y su superficie 007/023/048/064/067)
    imgs = gallery_upload(ws / "findings.jsonl", prepare_images([selftest_png(41, 31), selftest_png(51, 41)]))
    sha_pro, sha_both = imgs[0].sha256, imgs[1].sha256
    draft_file = ws / ".gekko-web" / "borradores" / "md.json"
    prose5 = "# H forjada\n**prosa** <script>alert(2)</script>\n\n![pie](captura:" + sha_pro + ")\n\n![otro](captura:" + sha_both + ")"
    draft_file.write_text(json.dumps({"titulo": "Informe MD", "resumen": prose5}, ensure_ascii=False), encoding="utf-8")
    fig_n = lambda b: b.count('<figure class="fig ')
    st5, _, prev5 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    css5, digest5 = download_css(templates_md["md"], figures=True)
    ok("REQ-RPT-102", st5 == 200 and fig_n(prev5) == 2 and "data:image/png;base64," in prev5
           and "<figcaption>pie</figcaption>" in prev5 and "<figcaption>otro</figcaption>" in prev5,
       "la vista previa dibuja las capturas citadas en su lugar, con la `data:` de la copia limpia y el pie escapado")
    ok("REQ-RPT-102", css5 == DOWNLOAD_CSS_BY_ACCENT[datos["acento"]] + FIGURE_CSS + ED_TABLE_CSS + MD_CSS,
       "con sólo citas en la prosa, la descarga lleva `FIGURE_CSS` (antes de `ED_TABLE_CSS` y `MD_CSS`)")

    def dl_hrefs(body):
        return {ext: html.unescape(re.search(rf'href="(/[^"]*?/reporte\.{ext}\?[^"]+)"', body).group(1)) for ext in ("md", "html", "imprimir")}

    dl5 = {ext: request(md_ctx, *dl_hrefs(prev5)[ext].split("?", 1)) for ext in ("md", "html", "imprimir")}
    ok("REQ-RPT-102", all(dl5[ext][0] == 200 for ext in dl5) and dl5["imprimir"][2] == dl5["html"][2]
           and fig_n(dl5["html"][2]) == 2 and f"<style>{css5}</style>" in dl5["html"][2] and f"sha256-{digest5}" in dl5["html"][2]
           and f"sha256-{digest5}" in dl5["imprimir"][1]["content-security-policy"]
           and dl5["md"][2].count("- **Captura ") == 2 and f"- **Captura 1:** original `{sha_pro}`" in dl5["md"][2]
           and f"copia `" in dl5["md"][2] and "![" not in dl5["md"][2],
       "`.md`, `.html` e `.imprimir` llevan la figura citada (la ficha del `.md` con los spans de siempre, sin `![`), con el CSS de figuras y su hash en la CSP")
    ok("REQ-RPT-102", f"<p>Captura citada · prosa · original <code>{sha_pro}</code>" in prev5
           and f"<p>Captura citada · prosa · original <code>{sha_both}</code>" in prev5,
       "«Integridad y procedencia» nombra cada sha citado distinto, una vez")

    def post_borrador(body_page, extra_fields=(), sizes=()):
        # every submittable field of #borrador, lists expanded (the multi `orden`), `tamano-*` rebuilt from `sizes`
        fields = form_with(body_page, "/reporte/borrador")["fields"]
        pairs = [(k, x) for k, v in fields.items() if not k.startswith("tamano-") for x in (v if isinstance(v, list) else [v])]
        over = dict(extra_fields)
        pairs = [(k, v) for k, v in pairs if k not in over] + list(over.items()) + [(f"tamano-{s}", z) for s, z in sizes]
        return request(md_ctx, "/w/mdw/reporte/borrador", method="POST", body=urlencode(pairs).encode(), extra=SAME_ORIGIN)

    saved5 = post_borrador(prev5, {"accion": "guardar"}, [(sha_pro, "mediana"), (sha_both, "grande")])
    ok("REQ-RPT-102", saved5[0] == 303 and json.loads(draft_file.read_text())["tamanos"] == {sha_pro: "mediana"},
       "el `tamano-<sha>` de una captura viva que no está en ninguna fila se acepta y se guarda si la prosa la cita (`grande` es el default y no se guarda)")
    st6, _, prev6 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    ok("REQ-RPT-102", '<figure class="fig f-m"' in prev6 and '<figure class="fig f-g"' in prev6
           and prev6.count('</figure><div class="tam"') == 2 and prev6.count(f'name="tamano-{sha_pro}"') == 3 and prev6.count(f'name="tamano-{sha_both}"') == 3,
       "el tamaño guardado se aplica a la figura citada y cada sha citado tiene un solo grupo de radios (y ningún `div.md` se rompe: la figura vive fuera)")

    before6 = draft_file.read_bytes()
    other = gallery_upload(ws / "findings.jsonl", prepare_images([selftest_png(61, 51)]))[0]
    fence_prose = prose5.replace(f"![pie](captura:{sha_pro})", f"```\n![pie](captura:{sha_pro})\n```")
    neg = {"sha vivo sin cita ni ficha": post_borrador(prev6, {"accion": "guardar"}, [(other.sha256, "mediana")]),
           "cita sólo dentro de una valla": post_borrador(prev6, {"accion": "guardar", "resumen": fence_prose}, [(sha_pro, "mediana")])}
    ok("REQ-RPT-102", all(r[0] == 422 for r in neg.values()) and draft_file.read_bytes() == before6,
       "negativo de R2 (A5): un `tamano-<sha>` de un sha vivo que no está en ninguna fila incluida ni citado, y uno de un sha citado sólo dentro de una valla, dan 422 y no guardan nada")

    with_third = prose5 + f"\n\n![nueva](captura:{other.sha256})"
    status, _, pending = post_borrador(prev6, {"usar_vista": "md", "resumen": with_third})
    ok("REQ-RPT-102", status == 200 and f"- **Captura 3:** original `{other.sha256}` · copia `" in html.unescape(pending)
       and draft_file.read_bytes() == before6, "Markdown numera y documenta la captura recién citada sin guardar el borrador")

    with mock.patch("findings_web_pkg.report_views.REPORT_IMAGES_MAX_BYTES", sum(img.bytes for img in imgs) + 1):
        status, _, warning = post_borrador(prev6, {"usar_vista": "documento", "resumen": with_third})
        saved_html = request(md_ctx, *dl_hrefs(prev6)["html"].split("?", 1))
    ok("REQ-RPT-102", status == 200 and "Si guardas así, HTML y PDF responderán 409" in warning
       and saved_html[0] == 200 and fig_n(saved_html[2]) == 2 and draft_file.read_bytes() == before6,
       "si sólo la vista previa supera el tope, el aviso es condicional y el HTML descargado conserva las dos capturas guardadas")

    bad_draft = json.loads(draft_file.read_text())
    bad_draft["resumen"] = prose5 + f"\n\n![mala](captura:{'0' * 64})"
    status, _, warning = post_borrador(prev6, {"usar_vista": "md", "resumen": bad_draft["resumen"]})
    saved_md = request(md_ctx, *dl_hrefs(prev6)["md"].split("?", 1))
    ok("REQ-RPT-102", status == 200 and "Si guardas así" in warning and saved_md[0] == 200 and saved_md[2].count("- **Captura ") == 2,
       "una cita ausente sin guardar da un aviso condicional y el Markdown guardado sigue disponible")
    draft_file.write_text(json.dumps(bad_draft, ensure_ascii=False), encoding="utf-8")
    st7, _, prev7 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    q7 = urlencode({"tipo": "md", "idioma": "es", "ledger": read_ledger(root, "mdw").digest, "borrador": read_draft(ws, "md")[1]})
    dl7 = {ext: request(md_ctx, f"/w/mdw/reporte.{ext}", q7) for ext in ("md", "html", "imprimir")}
    ok("REQ-RPT-102", all(dl7[ext][0] == 409 and "0" * 64 in dl7[ext][2] for ext in dl7)
           and "0" * 64 in prev7 and f"<p><strong>Captura 3:</strong> original <code>{'0' * 64}</code> · <code>mala</code></p>" in prev7
           and "hasta repararlo" in prev7,
       "un sha citado y ausente: aviso en la vista previa con una línea segura en su lugar, y 409 que nombra el sha en `.md`, `.html` e `.imprimir`")
    good_draft = json.loads(draft_file.read_text())
    good_draft["resumen"] = prose5
    draft_file.write_text(json.dumps(good_draft, ensure_ascii=False), encoding="utf-8")

    st8, _, prev8 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    dl8 = {ext: request(md_ctx, *dl_hrefs(prev8)[ext].split("?", 1)) for ext in ("html", "imprimir")}
    with mock.patch("findings_web_pkg.report_views.REPORT_IMAGES_MAX_BYTES", 1):
        over8 = {ext: request(md_ctx, *dl_hrefs(prev8)[ext].split("?", 1)) for ext in ("md", "html", "imprimir")}
    ok("REQ-RPT-102", all(r[0] == 200 for r in dl8.values()) and over8["html"][0] == 409 and over8["imprimir"][0] == 409 and over8["md"][0] == 200
           and "tope por descarga" in over8["html"][2],
       "al pasar `REPORT_IMAGES_MAX_BYTES` con sólo citas, `.html` e `.imprimir` dan 409 (el `.md`, que no lleva bytes de imagen, no)")

    rec = lambda sha: {"sha256": sha, "type": "image/png", "estado": "confirmed", "added": "2026-11-18T00:00:00Z", "via": "web"}
    led_lines = [json.loads(l) for l in (ws / "findings.jsonl").read_text().splitlines()]
    led_lines[2]["evidence"] = {**led_lines[2]["evidence"], "screenshots": [rec(sha_both)]}
    (ws / "findings.jsonl").write_text("".join(json.dumps(l) + "\n" for l in led_lines))
    st9, _, prev9 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    ok("REQ-RPT-102", fig_n(prev9) == 3 and prev9.count(f'name="tamano-{sha_both}"') == 3 and prev9.count('</figure><div class="tam"') == 2,
       "el mismo sha en la prosa y en una ficha se dibuja dos veces pero tiene un solo grupo de radios")

    led_lines = [json.loads(l) for l in (ws / "findings.jsonl").read_text().splitlines()]
    led_lines[0].update({"summary": f"mira ![p](captura:{sha_pro})", "impact": f"![p](captura:{sha_pro})", "remediation": f"![p](captura:{sha_both})"})
    (ws / "findings.jsonl").write_text("".join(json.dumps(l) + "\n" for l in led_lines))
    st10, _, prev10 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    dl10 = {ext: request(md_ctx, *dl_hrefs(prev10)[ext].split("?", 1)) for ext in ("html", "imprimir")}
    ok("REQ-RPT-102", st10 == 200 and fig_n(prev10) == 3 and fig_n(dl10["html"][2]) == 3 and fig_n(dl10["imprimir"][2]) == 3,
       "AC6: la cita de un sha vivo en `summary`, `impact` y `remediation` no produce ninguna figura nueva en la vista previa, el `.html` ni el `.imprimir`")

    # ---- T6: la barra de formato, marcado del servidor (REQ-RPT-103)
    st11, _, prev11 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    bars = re.findall(r'<div class="md-bar" role="toolbar" aria-label="Formato de ([^"]*)" data-md-bar hidden>.*?<textarea form="borrador" name="([^"]+)"', prev11, re.S)
    ok("REQ-RPT-103", st11 == 200 and len(bars) == 5 and {k for _, k in bars} == {"resumen", "alcance", "metodologia", "limitaciones", "recomendaciones"}
           and "x_tabla" not in {k for _, k in bars},
       "la barra va `hidden` sobre cada fila de prosa con `markdown` y sobre ninguna más: ni en la fila `cuadro` ni en `ONE_LINE`")
    ok("REQ-RPT-103", all(prev11.count(f'<button type="button" class="secondary" data-antes="{esc(a)}" data-despues="{esc(d)}">{lbl}</button>') == 5 for lbl, a, d in MD_BAR_BUTTONS)
           and prev11.count('<span class="md-cap"><select aria-label="Captura a citar">') == 5 and prev11.count('class="secondary" data-usa-select') == 5
           and all(prev11.count(f'<option value="{sh}">Captura {n}</option>') == 5 for n, sh in enumerate((sha_pro, sha_both, other.sha256), 1))
           and all(SHA_RE.fullmatch(v) for m in re.finditer(r'<select aria-label="Captura a citar">(.*?)</select>', prev11, re.S) for v in re.findall(r'<option value="([^"]+)">', m.group(1)))
           and all(len(re.findall(r'<option ', m.group(1))) == 3 for m in re.finditer(r'<select aria-label="Captura a citar">(.*?)</select>', prev11, re.S)),
       "los botones llevan `data-antes`/`data-despues` de las constantes del módulo, y con galería viva el `<select>` del servidor con «Captura N» y valores sha256 validados")
    form_str = re.search(r'<form id="borrador".*?</form>', prev11, re.S).group(0)
    ok("REQ-RPT-103", "<select" not in form_str and all(m.group(0) == '<select aria-label="Captura a citar">' for m in re.finditer(r'<select[^>]*>', prev11)),
       "el `<select>` no tiene `name` ni `form`: no se envía, no aparece dentro de #borrador y no ensucia el borrador")
    _, _, prev_plain = request(ctx, "/w/mdw/reporte", "tipo=tecnico&idioma=es")
    editar = request(md_ctx, "/w/mdw/f/1", "editar=1")
    ok("REQ-RPT-103", '<div class="md-bar"' not in prev_plain and '<div class="md-bar"' not in editar[2] and not markup_problems(prev11, script=True),  # la marca buscada es el div: `PAGE_JS` menciona `data-md-bar` en su texto
       "sin la clave `markdown` no hay barra, y tampoco en el `?editar=1` del hallazgo; la página con barra sigue limpia de `markup_problems`")
    ok("REQ-RPT-103", MD_BAR_CSS in VIEW_CSS["report"] and not any(MD_BAR_CSS in VIEW_CSS[v] for v in ("base", "analysis", "kb"))
           and all(len(c) <= CSS_MAX_BYTES for c in VIEW_CSS.values()),
       f"`MD_BAR_CSS` ({len(MD_BAR_CSS)} B) es trozo `report` y deja todas las vistas bajo CSS_MAX_BYTES ({max(len(c) for c in VIEW_CSS.values())} B la mayor)")
    # fix equipo Fixes (barra): the handler runs under node with a stub DOM; the `<select>` has no form, so its `input` never moves the row's chip (O2) and «Captura» goes after the selection without replacing it (O3)
    cita, sha_x = MD_BAR_CAPTURA, "a" * 64
    bar_js = (NODE_DOM_STUB + "const el=o=>Object.assign({h:true,removeAttribute(n){if(n==='hidden')this.h=false},setAttribute(n){if(n==='hidden')this.h=true},hasAttribute:()=>false},o);"
              "const D=el({elements:[]});const spare=el({}),ficha=el({h:false});"
              "const area=el({value:'abc XYZ def',defaultValue:'abc XYZ def',form:D,selectionStart:4,selectionEnd:7,focus(){},closest:()=>row,"
              "setRangeText(t,a,b){this.value=this.value.slice(0,a)+t+this.value.slice(b)}});"
              "const row=el({querySelector:s=>({'[data-ficha-viva]':spare,'[data-ficha]':ficha,textarea:area})[s]||null});"
              f"const pick=el({{value:{json.dumps(sha_x)},form:null,defaultValue:undefined,closest:()=>row}});"
              "const bar=el({querySelector:s=>s==='select'?pick:null,closest:s=>s==='[data-fila]'?row:null});"
              f"const button=el({{getAttribute:n=>({{'data-antes':{json.dumps(cita[0])},'data-despues':{json.dumps(cita[1])}}})[n],hasAttribute:n=>n==='data-usa-select',closest:s=>s==='[data-md-bar]'?bar:null}});"
              "document.getElementById=id=>id==='borrador'?D:null;"
              + PAGE_JS + ";L.input.forEach(g=>g({target:pick}));const afterSelect=spare.h;"
              "L.click.forEach(g=>g({target:{closest:s=>s==='[data-md-bar] button'?button:null}}));"
              "console.log(JSON.stringify([afterSelect,area.value,spare.h]))")
    ran_bar = subprocess.run(["node", "-e", bar_js], capture_output=True, text=True, timeout=60)
    ok("REQ-RPT-103", ran_bar.returncode == 0 and json.loads(ran_bar.stdout) == [True, "abc XYZ" + cita[0] + sha_x + cita[1] + " def", False],
       f"bajo node con DOM simulado: cambiar el `<select>` (sin form) deja oculta la ficha «En edición» de la fila, y «Captura» con «XYZ» seleccionado lo conserva y pone la cita detrás (la ficha sí se muestra) [{ran_bar.stdout.strip()[:120]}{ran_bar.stderr.strip()[:200]}]")


    # ---- B4 del Auditor: la misma captura viva, citada en dos secciones con pies distintos
    stb, _, prevb = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    b4 = post_borrador(prevb, {"accion": "guardar",
                               "resumen": f"![PIE-A](captura:{sha_pro})", "alcance": f"![PIE-B](captura:{sha_pro})"})
    stb2, _, prevb2 = request(md_ctx, "/w/mdw/reporte", "tipo=md&idioma=es")
    ok("REQ-RPT-102", b4[0] == 303 and prevb2.count("<figcaption>PIE-A</figcaption>") == 1
           and prevb2.count("<figcaption>PIE-B</figcaption>") == 1,
       "B4: la misma sha citada en dos secciones con pies distintos se dibuja dos veces en la previsualización, cada figura con su pie (y `tamano-<sha>` sigue siendo un solo grupo de radios)")


def selftest_spec062a_local(ok, tmp: Path) -> None:
    """spec 062a T6 (REQ-RPT-099, AC3): el distintivo «local» en los tres sitios, sólo por `Plantilla.local`;
    la etiqueta de la plantilla nunca lo produce; las descargas nunca lo llevan; sobrevive a `_replace` (marca elegida y logo de cliente)."""
    import copy
    badge = '<span class="chip">local</span>'
    root = tmp / "local62"
    make_workspace(root, "LOC", [{"id": "F-1", "title": "t", "severity": "high", "status": "confirmed", "corroboration": "sig",
                                  "evidence": {"command": "c"}}])
    xdg = tmp / "xdg62a"
    pl = xdg / "gekko" / "plantillas"
    pl.mkdir(parents=True)
    tecnico = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))

    def local_tpl(etiqueta):
        d = copy.deepcopy(tecnico)
        d["etiqueta"] = etiqueta
        return json.dumps(d, ensure_ascii=False)

    (pl / "examen.json").write_text(local_tpl("Examen Local"), encoding="utf-8")
    (pl / "fingir.json").write_text(local_tpl("Técnico local"), encoding="utf-8")  # hostile: its own text says «local»
    ctx = Ctx(root, 4620, True)  # templates default = TEMPLATES_DIR, so the XDG user loop (and `local=True`) runs

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        s_repo, _, repo_page = request(ctx, "/w/LOC/reporte", "tipo=tecnico&idioma=es", extra=SAME_ORIGIN)
        s_loc, _, loc_page = request(ctx, "/w/LOC/reporte", "tipo=examen&idioma=es", extra=SAME_ORIGIN)
        s_hostil, _, hostil_page = request(ctx, "/w/LOC/reporte", "tipo=fingir&idioma=es", extra=SAME_ORIGIN)
        ok("REQ-RPT-099", s_repo == s_loc == s_hostil == 200
           and repo_page.count(badge) == 2  # the selector badges the two LOCAL options; «Técnico» itself never wears the badge
           and '>Técnico</a>' in repo_page and 'Técnico · ES' in repo_page,
           "a repo template never wears the badge: on its page the only two are the local options of the «Formato» selector")
        ok("REQ-RPT-099",
           loc_page.count(badge) == 4  # selector: examen + fingir; plus the «Configuración» summary and the drawer context for «examen»
           and f'>Examen Local{badge}</a>' in loc_page
           and f'Examen Local{badge} · ES' in loc_page
           and f'class="cajon-ctx">LOC · Examen Local{badge} · ES' in loc_page,
           "a local shows «local» in the «Formato» selector, the «Configuración» summary and the «Integridad y procedencia» context, exactly that many times")
        ok("REQ-RPT-099",
           hostil_page.count(badge) == 4  # the badge comes from the origin; «Técnico local» as text adds no chip and no fake class
           and f'>Técnico local{badge}</a>' in hostil_page and 'Técnico local<' in hostil_page
           and f'Técnico local{badge} · ES' in hostil_page
           and all(t.strip() == "local" for t in re.findall(r'<span class="chip">([^<]*)</span>', hostil_page) if "local" in t),
           "a local labelled «Técnico local»: its text is escaped plain text; the count of the badge stays the count of local templates")
        downloads = [html.unescape(h) for h in re.findall(r'href="(/w/LOC/reporte\.(?:md|html|imprimir)\?[^"]+)"', loc_page)]
        dl = {}
        for d in downloads:
            path, query = d.split("?", 1)
            st, hd, body = request(ctx, path, query, extra=SAME_ORIGIN)
            dl[path.rsplit(".", 1)[1]] = (st, body)
        ok("REQ-RPT-099", sorted(dl) == ["html", "imprimir", "md"] and all(st == 200 for st, _ in dl.values())
           and all(badge not in body for _, body in dl.values()),
           ".md, .html and .imprimir of a local template carry no badge (three downloads fetched, 200, none with the chip)")
        ws_dir = root / "engagements" / "LOC"
        mark = {"nombre": "Empresa Local"}
        ident = save_brand(None, None, mark, selftest_png(60, 24), "ninguno")
        save_brand_choice(ws_dir, ident, "ninguno")
        save_client_logo(ws_dir, selftest_png(40, 20), "ninguno")
        s_brand, _, brand_page = request(ctx, "/w/LOC/reporte", "tipo=examen&idioma=es", extra=SAME_ORIGIN)
        ok("REQ-RPT-099", s_brand == 200 and brand_page.count(badge) == 4,
           "with a chosen brand and a client logo in the workspace (the `_replace` path rebuilds the tuple), the badge survives intact")
