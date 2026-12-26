"""Artifact and logo options in the preview and all saved downloads."""
from __future__ import annotations

import base64
import copy
import hashlib
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

from findings import brand_root, load_brands, load_templates, save_brand, save_brand_choice
from findings_fixtures import selftest_png
from findings_web import respond
from findings_web_pkg.chrome import BRAND_PNG
from findings_web_pkg.core import Ctx, HERE
from findings_web_pkg.report_views import DOWNLOAD_CSS_HASHES, GEKKO_LOGO_URL, download_css

from .documents import SPEC029_BASELINE, spec029_baseline
from .markup import form_with, strip_page_js
from .support import make_workspace, urlencode_seq


def selftest_spec060_web(ok, tmp: Path) -> None:
    """Spec 060: the Artefactos toggle — strict boolean draft key, control only where the template draws the Artifact field,
    preview live and downloads from the saved draft, the four outputs without the field, mostrar byte-for-byte the same,
    the ledger and every pinned baseline untouched."""
    from unittest import mock

    root = tmp / "web060"
    xdg = tmp / "xdg-web060"
    pl_dir = xdg / "gekko" / "plantillas"
    pl_dir.mkdir(parents=True)
    base = load_templates()[0]
    htb_tpl = copy.deepcopy(base["tecnico"].datos)
    htb_tpl["etiqueta"] = "HTB 060"
    htb_tpl["tema"] = "oscuro"
    htb_tpl["acento"] = "grafito"
    htb_tpl["secciones"] = [
        {"titulo": {"es": "Resumen ejecutivo", "en": "Executive summary"}, "prosa": "resumen"},
        {"titulo": {"es": "Hallazgos técnicos", "en": "Technical findings"},
         "hallazgos": {"tabla": ["id", "title", "severity", "target"], "ficha": "grilla",
                       "campos": ["summary", "impact", "remediation", "corroboration", "command", "artifact", "evidence.output", "repro"]}},
    ]
    (pl_dir / "htb-060.json").write_bytes(json.dumps(htb_tpl, ensure_ascii=False).encode("utf-8"))

    row60 = {"id": "F-0001", "title": "RCE 060", "severity": "high", "status": "confirmed", "corroboration": "segunda señal",
             "target": "10.10.10.60", "summary": "Sum60", "impact": "Imp60", "remediation": "Fix60",
             "evidence": {"command": "python3 exp60.py", "artifact": "ev.txt", "quote": "PROOF60", "output": "uid=0(root)"},
             "repro": ["Enviar payload", "Recibir shell"]}
    ws = make_workspace(root, "w060", [])
    (ws / "ev.txt").write_text("PROOF60\n", encoding="utf-8")
    (ws / "findings.jsonl").write_text(json.dumps(row60, ensure_ascii=False) + "\n", encoding="utf-8")
    ledger_before = (ws / "findings.jsonl").read_bytes()

    ctx = Ctx(root, 4960, True)
    host = {"Host": "127.0.0.1:4960"}
    same = {**host, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}
    req = lambda path, query="": respond("GET", path, query, host, ctx, b"")
    post = lambda path, data: respond("POST", path, "", same, ctx, urlencode_seq(data).encode())

    def draft_fields(tipo="tecnico", lang="en"):
        status, _, body = req(f"/w/w060/reporte", urlencode({"tipo": tipo, "idioma": lang}))
        assert status == 200
        page = body.decode()
        return page, form_with(page, "/reporte/borrador")["fields"]

    def send(change, tipo="tecnico", lang="en", drop=()):
        _, fields = draft_fields(tipo, lang)
        fields = {k: v for k, v in fields.items() if k not in drop}
        return post("/w/w060/reporte/borrador", {**fields, **change})

    draft_file = ws / ".gekko-web" / "borradores"
    def pins(tipo="tecnico", lang="en"):
        status, _, body = req("/w/w060/reporte", urlencode({"tipo": tipo, "idioma": lang}))
        page = body.decode()
        led = re.search(r"Ledger SHA-256: <code>([0-9a-f]{64})</code>", page)[1]
        dft = re.search(r"Borrador SHA-256: <code>([0-9a-f]{64}|ninguno)</code>", page)[1]
        tpl = re.search(r"Plantilla SHA-256: <code>([0-9a-f]{64})</code>", page)[1]
        q = {"tipo": tipo, "idioma": lang, "ledger": led, "borrador": dft, "plantilla": tpl}
        return {ext: req(f"/w/w060/reporte.{ext}", urlencode(q))[2].decode() for ext in ("md", "html", "imprimir")}

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        # 2. The control lives in «Configuración del reporte» only when the template asks for `artifact` (REQ-RPT-096)
        tecnico_page, tecnico_fields = draft_fields()
        htb_page, _ = draft_fields("htb-060", "es")
        exec_page, _ = draft_fields("ejecutivo")
        ok("REQ-RPT-096", 'name="usar_artefactos" value="mostrar"' in tecnico_page and 'name="usar_artefactos" value="ocultar"' in tecnico_page
           and '<input type="hidden" name="ocultar_artefactos" value="0" autocomplete="off">' in tecnico_page
           and tecnico_page.count('name="usar_artefactos"') == 2 and 'aria-pressed="true">Mostrar' in tecnico_page and 'aria-pressed="false">Ocultar' in tecnico_page
           and 'formaction="/w/w060/reporte/borrador#vista-previa"' in tecnico_page.split("Artefactos", 1)[1].split("</div></div>", 1)[0]
           and 'name="usar_artefactos"' in htb_page and "Artefactos" in htb_page and "Artefactos" in tecnico_page
           and 'name="usar_artefactos"' not in exec_page and 'name="ocultar_artefactos"' not in exec_page and "Artefactos" not in exec_page
           and tecnico_fields["ocultar_artefactos"] == "0" and tecnico_page.count("<script>") == 1 and strip_page_js(tecnico_page).count("<style>") == 1,
           "the Artefactos control (two submit buttons + the hidden state, the papel pattern, .cfg-field/.segmented, no new CSS or JS) shows for tecnico and the custom grilla template and never for ejecutivo")

        # 3. The preview follows the unsent value; printing and downloading use the saved draft (REQ-RPT-095)
        shown_page = req("/w/w060/reporte", "tipo=tecnico&idioma=en")[2].decode()
        hidden_preview = send({"usar_artefactos": "ocultar"}, lang="en")[2].decode()
        ok("REQ-RPT-096", "ev.txt" in shown_page and "Artifact:" in shown_page
           and "ev.txt" not in hidden_preview and "Artifact:" not in hidden_preview and 'aria-pressed="true">Ocultar' in hidden_preview
           and 'name="ocultar_artefactos" value="1"' in hidden_preview
           and not (draft_file / "tecnico.json").exists(),
           "the Ocultar button (no «accion»: one button per submit) hides the Artifact field in the preview, marks the hidden state 1, without saving (no draft file); showing keeps it")

        # 4. Save: showing first fixes the baseline; then hidden (the hidden arrives as 1, as the browser sends it) — the four outputs drop the field; the ledger stays (REQ-RPT-096)
        base_save = send({"accion": "guardar", "resumen": "Resumen 060"}, lang="en")[0]
        base_keyless = b'"ocultar_artefactos"' not in (draft_file / "tecnico.json").read_bytes()
        base_dl = pins()  # the saved draft without the toggle: the byte baseline of today
        hidden_save = send({"accion": "guardar", "resumen": "Resumen 060", "ocultar_artefactos": "1"}, lang="en")[0]
        hidden_saved = json.loads((draft_file / "tecnico.json").read_bytes()).get("ocultar_artefactos")
        ok("REQ-RPT-096", base_save == 303 and base_keyless and hidden_save == 303 and hidden_saved is True,
           "guardar persists ocultar_artefactos only when hidden (a showing save writes no key, byte-for-byte today's draft)")
        hidden_dl = pins()
        cli60 = subprocess.run([sys.executable, "-I", str(HERE / "findings.py"), "render", "--ledger", str(ws / "findings.jsonl"),
                                "--tipo", "tecnico", "--borrador", str(draft_file / "tecnico.json"), "--lang", "en", "--workspace", "w060"],
                               capture_output=True, text=True)
        ok("REQ-RPT-096", all("Artifact:" not in out and "ev.txt" not in out for out in hidden_dl.values())
           and cli60.returncode == 0 and hidden_dl["md"] == cli60.stdout and "Artifact:" not in cli60.stdout and "ev.txt" not in cli60.stdout
           and all(out != base_dl[ext] for ext, out in hidden_dl.items())
           and (ws / "findings.jsonl").read_bytes() == ledger_before,
           "with the saved toggle hidden, .md, .html, .imprimir and the CLI .md carry neither the Artifact label nor the path, differ from the baseline and leave findings.jsonl intact (REQ-LED-012 untouched)")

        # 5. Back to showing: byte-for-byte identical to the baseline; the drawer never lists artifacts (REQ-RPT-096)
        ok("REQ-RPT-096", send({"accion": "guardar", "resumen": "Resumen 060", "ocultar_artefactos": "0"}, lang="en")[0] == 303
           and b'"ocultar_artefactos"' not in (draft_file / "tecnico.json").read_bytes(),
           "mostrar saves with no key (the showing draft is today's bytes)")
        shown_dl = pins()
        drawer = req("/w/w060/reporte", "tipo=tecnico&idioma=en")[2].decode().split('id="procedencia"', 1)[1].split("</div>", 1)[0]
        ok("REQ-RPT-096", all(shown_dl[ext] == base_dl[ext] for ext in base_dl)
           and "Artifact:" in shown_dl["html"] and "ev.txt" in shown_dl["md"]
           and "ev.txt" not in drawer and "Artifact" not in drawer and "Borrador SHA-256" in drawer,
           "showing restores the baseline bytes of the three downloads and the provenance drawer lists hashes, never the artifact path")

        # 6. Bad values 422, two buttons one submit 400, and a stale save keeps the posted choice in the message (REQ-RPT-095)
        page_a, fields_a = draft_fields()
        post("/w/w060/reporte/borrador", {**fields_a, "accion": "guardar", "resumen": "v1"})
        stale_out = post("/w/w060/reporte/borrador", {**fields_a, "accion": "guardar", "resumen": "v2", "ocultar_artefactos": "1"})[2].decode()
        ok("REQ-RPT-096", send({"accion": "guardar", "ocultar_artefactos": "2"}, lang="en")[0] == 422
           and send({"usar_artefactos": "quizá"}, lang="en")[0] == 422
           and "No se guardó nada." in send({"accion": "guardar", "ocultar_artefactos": "2"}, lang="en")[2].decode()
           and send({"usar_papel": "a4", "usar_artefactos": "ocultar"}, lang="en")[0] == 400
           and "Artefactos guardados vigentes: mostrados" in stale_out
           and send({"accion": "guardar", "ocultar_artefactos": "1"}, lang="en")[0] == 303
           and json.loads((draft_file / "tecnico.json").read_bytes())["ocultar_artefactos"] is True
           and send({"accion": "guardar", "ocultar_artefactos": "0"}, lang="en")[0] == 303
           and b'"ocultar_artefactos"' not in (draft_file / "tecnico.json").read_bytes(),
           "a bad toggle value gives 422 «No se guardó nada.», two buttons in one submit give 400 (the 028 rule), a stale save says «Artefactos guardados vigentes: mostrados», and the hidden 1/0 values hide and show in one save")

        # 7. Free text is NOT sanitized: an artifact mentioned inside command/output/repro stays as written (the explicit limit)
        row60b = copy.deepcopy(row60)
        row60b["evidence"] = {"command": "cat ev.txt", "artifact": "ev.txt", "quote": "PROOF60", "output": "ver ev.txt"}
        row60b["repro"] = ["leer ev.txt"]
        (ws / "findings.jsonl").write_text(json.dumps(row60b, ensure_ascii=False) + "\n", encoding="utf-8")
        send({"accion": "guardar", "ocultar_artefactos": "1"}, lang="en")
        leak = pins()
        ok("REQ-RPT-096", all("Artifact:" not in out and "cat ev.txt" in out and "leer ev.txt" in out for out in leak.values())
           and "ver ev.txt" in leak["md"],
           "the limit stated in the spec holds: hidden removes the structured field only — free-text mentions of the artifact in command, evidence.output and repro stay as written")
        (ws / "findings.jsonl").write_bytes(ledger_before)

        # 8. Zero-diff invariants: pinned PAGE_JS, CSS limit, DOWNLOAD_CSS hashes and the spec 029 baseline untouched (REQ-RPT-096)
        import shutil
        b060 = tmp / "b060"
        shutil.rmtree(b060, ignore_errors=True)
        shas060 = spec029_baseline(b060)
        ok("REQ-RPT-096", download_css(load_templates()[0]["tecnico"])[1] == DOWNLOAD_CSS_HASHES["grafito"]
           and all(shas060[k] == SPEC029_BASELINE[k] for k in ("md", "html", "imprimir")),

           "the toggle changes no download: DOWNLOAD_CSS_HASHES and the SPEC029_BASELINE downloads are intact (PAGE_JS and the CSS cap: REQ-RPT-071 and REQ-RPT-054)")


def selftest_spec061_web(ok, tmp: Path) -> None:
    """Spec 061: «Sin logo» — strict boolean draft key, one toggle in the issuer slot, preview live and downloads from the saved draft,
    the download CSS never carries a byte of the issuer logo (claro, oscuro or the brand), HTTP CSP == <meta> CSP == sha256(<style>),
    any `elegir` re-shows the logo, the gone-brand 409 stays with its notice adapted, and showing is byte-for-byte today's output."""
    from unittest import mock

    root = tmp / "web061"
    xdg = tmp / "xdg-web061"
    pl_dir = xdg / "gekko" / "plantillas"
    pl_dir.mkdir(parents=True)
    base = load_templates()[0]
    dark_tpl = copy.deepcopy(base["tecnico"].datos)
    dark_tpl["etiqueta"] = "Oscuro 061"
    dark_tpl["tema"] = "oscuro"
    dark_tpl["acento"] = "grafito"
    (pl_dir / "htb-061.json").write_bytes(json.dumps(dark_tpl, ensure_ascii=False).encode("utf-8"))

    row61 = {"id": "F-0001", "title": "RCE 061", "severity": "high", "status": "confirmed", "corroboration": "segunda señal",
             "target": "10.10.10.61", "summary": "Sum61", "impact": "Imp61", "remediation": "Fix61",
             "evidence": {"command": "python3 exp61.py", "artifact": "ev.txt", "quote": "PROOF61", "output": "uid=0(root)"}}
    ws = make_workspace(root, "w061", [])
    (ws / "findings.jsonl").write_text(json.dumps(row61, ensure_ascii=False) + "\n", encoding="utf-8")
    ledger_before = (ws / "findings.jsonl").read_bytes()

    ctx = Ctx(root, 4962, True)
    host = {"Host": "127.0.0.1:4962"}
    same = {**host, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}
    req = lambda path, query="": respond("GET", path, query, host, ctx, b"")
    post = lambda path, data: respond("POST", path, "", same, ctx, urlencode_seq(data).encode())

    def draft_fields(tipo="tecnico", lang="en"):
        status, _, body = req("/w/w061/reporte", urlencode({"tipo": tipo, "idioma": lang}))
        assert status == 200
        page = body.decode()
        return page, form_with(page, "/reporte/borrador")["fields"]

    def send(change, tipo="tecnico", lang="en"):
        _, fields = draft_fields(tipo, lang)
        return post("/w/w061/reporte/borrador", {**fields, **change})

    def pinquery(tipo="tecnico", lang="en"):
        page = req("/w/w061/reporte", urlencode({"tipo": tipo, "idioma": lang}))[2].decode()
        led = re.search(r"Ledger SHA-256: <code>([0-9a-f]{64})</code>", page)[1]
        dft = re.search(r"Borrador SHA-256: <code>([0-9a-f]{64}|ninguno)</code>", page)[1]
        tpl = re.search(r"Plantilla SHA-256: <code>([0-9a-f]{64})</code>", page)[1]
        return {"tipo": tipo, "idioma": lang, "ledger": led, "borrador": dft, "plantilla": tpl}

    def pins(q):
        return {ext: req(f"/w/w061/reporte.{ext}", urlencode(q))[2].decode() for ext in ("md", "html", "imprimir")}

    def csp_match(q):
        """True when HTTP CSP == <meta> CSP == sha256(<style>) of the .imprimir that ships (spec 061: recomputed with the logo hidden)."""
        status, headers, body = req(f"/w/w061/reporte.imprimir", urlencode(q))
        if status != 200:
            return False
        text = body.decode()
        style = re.search(r"<style>(.*?)</style>", text, re.S)[1]
        sha = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        http = re.search(r"style-src 'sha256-([A-Za-z0-9+/=]+)'", {k.lower(): v for k, v in headers}["content-security-policy"])[1]
        meta = re.search(r"style-src &#x27;sha256-([A-Za-z0-9+/=]+)&#x27;", text)[1]
        return http == meta == sha

    claro = f'data:image/png;base64,{BRAND_PNG["horizontal-claro"]}'
    oscuro = f'data:image/png;base64,{BRAND_PNG["horizontal-oscuro"]}'
    head_hidden = '<div class="doc-head"><span aria-hidden="true"></span><span class="doc-class">'
    head_claro = '<div class="doc-head"><span class="dlogo"'

    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
        draft_file = ws / ".gekko-web" / "borradores"
        # 2. The control in «Identidad del reporte»: one button + hidden state, for every template, 0 new CSS/JS (REQ-RPT-098)
        tecnico_page, tecnico_fields = draft_fields()
        exec_page, _ = draft_fields("ejecutivo")
        ok("REQ-RPT-098", 'name="usar_logo" value="ocultar"' in tecnico_page and 'name="usar_logo" value="mostrar"' not in tecnico_page
           and '<input type="hidden" name="ocultar_logo" value="0" autocomplete="off">' in tecnico_page and tecnico_fields["ocultar_logo"] == "0"
           and 'name="usar_logo" value="ocultar"' in exec_page and '<input type="hidden" name="ocultar_logo" value="0" autocomplete="off">' in exec_page
           and head_claro in tecnico_page and tecnico_page.count('name="usar_logo"') == 1 and re.search(r'<button form="borrador" type="submit" name="usar_logo" value="ocultar" formaction="/w/w061/reporte/borrador#vista-previa"', tecnico_page)
           and tecnico_page.count("<script>") == 1 and strip_page_js(tecnico_page).count("<style>") == 1,
           "the issuer slot carries one «Sin logo» submit button (the #borrador pattern, formaction #vista-previa) and the hidden 0/1 state in every template; the sheet shows the Gekko logo; one <script>, one <style>")

        # 3. Preview follows the unsent value: sheet with empty span, slot «Sin logo», chip «Sin logo», Autor untouched, nothing saved (REQ-RPT-097)
        hidden_preview = send({"usar_logo": "ocultar"})[2].decode()
        ok("REQ-RPT-098", head_hidden in hidden_preview and head_claro not in hidden_preview and claro not in hidden_preview.split('<div class="preview', 1)[1].split('</section>', 1)[0]
           and 'name="usar_logo" value="mostrar"' in hidden_preview and '<input type="hidden" name="ocultar_logo" value="1"' in hidden_preview
           and '<span class="id-empty">Sin logo</span>' in hidden_preview and re.search(r'id="identidad-p"[^>]*>.*?<span class="chip">([^<]+)</span>', hidden_preview, re.S)[1] == "Sin logo"
           and "Security team" in hidden_preview and "Prepared by" in hidden_preview
           and not (draft_file / "tecnico.json").exists(),
           "«Sin logo» without «accion» is a preview: empty span in the sheet head, the slot and chip say «Sin logo», the hidden state is 1, the default Autor (Security team) stays, and nothing is saved")

        # 3b. Hotfix 061: after a preview POST the browser sits on /reporte/borrador; the Formato/Idioma links must carry the explicit report path and never 404 (REQ-RPT-048)
        send({"usar_artefactos": "ocultar"})
        after_previews = send({"usar_logo": "ocultar"})[2].decode()
        config = after_previews.split('id="config"', 1)[1].split("</details>", 1)[0]
        hrefs = re.findall(r'<a href="(/w/w061/reporte\?tipo=[^"]+)"', config)
        ok("REQ-RPT-048", len(hrefs) >= 3 and 'href="?' not in config and all(h.startswith("/w/w061/reporte?tipo=") for h in hrefs)
           and req("/w/w061/reporte", html.unescape(hrefs[0].split("?", 1)[1]))[0] == 200
           and req("/w/w061/reporte", html.unescape(hrefs[-1].split("?", 1)[1]))[0] == 200,
           "hotfix: after two preview POSTs («Ocultar» artefactos, «Sin logo») the Formato/Idioma links point to /w/<ws>/reporte?... (never a relative ?tipo= that would 404 under /reporte/borrador), and following them answers 200")

        # 4. Save showing (the byte baseline), save hidden: no span class dlogo, no claro bytes, md identical, CSP triple on both (REQ-RPT-098)
        assert send({"accion": "guardar", "resumen": "Resumen 061"})[0] == 303
        base_dl = pins(pinquery())
        assert send({"accion": "guardar", "resumen": "Resumen 061", "ocultar_logo": "1"})[0] == 303
        assert json.loads((draft_file / "tecnico.json").read_bytes())["ocultar_logo"] is True
        hidden_dl = pins(pinquery())
        ok("REQ-RPT-098", all(head_hidden in out and head_claro not in out and 'class="dlogo"' not in out and claro not in out for out in (hidden_dl["html"], hidden_dl["imprimir"]))
           and hidden_dl["md"] == base_dl["md"] and "Security team" in hidden_dl["md"] and hidden_dl["html"] != base_dl["html"]
           and csp_match(pinquery()) and csp_match(pinquery())
           and (ws / "findings.jsonl").read_bytes() == ledger_before,
           "saved hidden: .html and .imprimir carry the empty span and no Gekko bytes (no <style> url, no dlogo span), the .md is identical with the Autor intact, HTTP CSP == <meta> CSP == sha256(<style>) with the recomputed hash, and findings.jsonl never moved")

        # 5. Dark template: hidden carries neither claro nor oscuro; showing keeps the oscuro swap and a matching CSP (REQ-RPT-098)
        assert send({"accion": "guardar"}, tipo="htb-061", lang="en")[0] == 303
        dark_base = pins(pinquery("htb-061"))
        assert send({"accion": "guardar", "ocultar_logo": "1"}, tipo="htb-061", lang="en")[0] == 303
        dark_hidden = pins(pinquery("htb-061"))
        assert send({"accion": "guardar", "ocultar_logo": "0"}, tipo="htb-061", lang="en")[0] == 303
        dark_shown = pins(pinquery("htb-061"))
        ok("REQ-RPT-098", oscuro in dark_base["imprimir"] and head_claro in dark_base["imprimir"] and csp_match(pinquery("htb-061"))
           and all(head_hidden in out and claro not in out and oscuro not in out and 'class="dlogo"' not in out for out in (dark_hidden["html"], dark_hidden["imprimir"]))
           and csp_match(pinquery("htb-061")) and dark_shown["imprimir"] == dark_base["imprimir"],
           "a dark template hidden carries no horizontal-claro nor horizontal-oscuro byte and its CSP triple still matches; showing restores the oscuro swap byte for byte")

        # 6. Brand: hidden drops the brand's clean image from the CSS (and Gekko's); showing keeps the mark swap; the drawer adds «Logo del emisor: oculto»; any `elegir` re-shows (REQ-RPT-097, REQ-RPT-098)
        id_61 = save_brand(None, None, {"nombre": "Marca 061"}, selftest_png(2, 2), "ninguno")
        save_brand_choice(ws, id_61, "ninguno")
        mark_b64 = base64.b64encode(load_brands()[0][id_61].limpio).decode()
        assert send({"accion": "guardar", "resumen": "Resumen 061", "ocultar_logo": "1"})[0] == 303
        mark_q = pinquery()
        mark_hidden = pins(mark_q)
        drawer = req("/w/w061/reporte", "tipo=tecnico&idioma=en")[2].decode().split('id="procedencia"', 1)[1].split("</div>", 1)[0]
        reset_preview = post("/w/w061/reporte/borrador", {**draft_fields()[1], "elegir": id_61, "ocultar_logo": "1"})[2].decode()
        assert send({"accion": "guardar", "resumen": "Resumen 061", "ocultar_logo": "0"})[0] == 303
        mark_shown = pins(pinquery())
        ok("REQ-RPT-098", all(head_hidden in out and 'class="dlogo"' not in out and mark_b64 not in out and claro not in out for out in (mark_hidden["html"], mark_hidden["imprimir"]))
           and mark_b64 in mark_shown["imprimir"] and 'class="dlogo"' in mark_shown["imprimir"] and csp_match(pinquery())
           and "Marca:" in drawer and "Logo del emisor: oculto" in drawer
           and '<div class="doc-head"><img class="dmarca"' in reset_preview and '<input type="hidden" name="ocultar_logo" value="0"' in reset_preview
           and b'"ocultar_logo"' not in (draft_file / "tecnico.json").read_bytes(),
           "with a brand chosen, hidden leaves no byte of the brand's clean image nor Gekko's in the downloads and the drawer says «Logo del emisor: oculto»; showing re-plants the mark with a matching CSP; an `elegir` (even with the hidden field saying 1) re-shows the logo and the following save writes no key")

        # 7. The gone-brand 409 stays and its notice says «Sin logo» (REQ-RPT-097)
        assert send({"accion": "guardar", "resumen": "Resumen 061", "ocultar_logo": "1"})[0] == 303
        (brand_root() / "gekko" / "marcas" / f"{id_61}.json").unlink()
        gone_page = req("/w/w061/reporte", "tipo=tecnico&idioma=en")[2].decode()
        gone_dl = req("/w/w061/reporte.html", urlencode({**pinquery(), "logo": id_61}))
        ok("REQ-RPT-058", 'La marca elegida ya no existe o no es válida: la página muestra «Sin logo» y las descargas darán 409' in gone_page
           and gone_dl[0] == 409 and gone_dl[2] == "La marca elegida ya no existe".encode(),
           "with the brand deleted and the logo hidden, the page notice says «Sin logo» (not Gekko) while keeping the 409 warning, and the download still answers 409 «La marca elegida ya no existe»")
        (ws / ".gekko-web" / "marca-elegida").unlink()
        assert send({"accion": "guardar", "resumen": "Resumen 061", "ocultar_logo": "0"})[0] == 303

        # 8. Bad values 422, two buttons 400, and a stale save keeps the logo choice in the message (REQ-RPT-097)
        fields_vis = None
        page_vis, fields_vis = draft_fields()
        assert send({"accion": "guardar", "resumen": "v1", "ocultar_logo": "1"})[0] == 303
        stale_out = post("/w/w061/reporte/borrador", {**fields_vis, "accion": "guardar", "resumen": "v2"})[2].decode()
        ok("REQ-RPT-098", send({"usar_logo": "vaya"})[0] == 422 and "No se guardó nada." in send({"usar_logo": "vaya"})[2].decode()
           and send({"accion": "guardar", "ocultar_logo": "2"})[0] == 422
           and send({"usar_papel": "a4", "usar_logo": "ocultar"})[0] == 400
           and "Logo guardado vigente: oculto" in stale_out
           and send({"accion": "guardar", "resumen": "v3", "ocultar_logo": "0"})[0] == 303
           and b'"ocultar_logo"' not in (draft_file / "tecnico.json").read_bytes(),
           "a bad logo value gives 422 «No se guardó nada.», two buttons in one submit give 400 (the 028 rule), a stale save says «Logo guardado vigente: oculto», and hidden 1/0 hide and show in one save")

        # 9. Zero-diff invariants and the recomputed CSS when hidden (REQ-RPT-098)
        import shutil
        b061 = tmp / "b061"
        shutil.rmtree(b061, ignore_errors=True)
        shas061 = spec029_baseline(b061)
        hidden_css, hidden_hash = download_css(load_templates()[0]["tecnico"], ocultar_logo=True)
        ok("REQ-RPT-098", download_css(load_templates()[0]["tecnico"])[1] == DOWNLOAD_CSS_HASHES["grafito"]
           and all(shas061[k] == SPEC029_BASELINE[k] for k in ("md", "html", "imprimir"))
           and GEKKO_LOGO_URL not in hidden_css and "background:none left center" in hidden_css
           and hidden_hash != DOWNLOAD_CSS_HASHES["grafito"],
           "showing is byte-for-byte today's output (DOWNLOAD_CSS_HASHES, SPEC029_BASELINE) and hidden recomputes: the Gekko url is gone, `background:none` takes its place, and its hash is not the precomputed one")
