"""Brand selection and persistence."""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from findings import (
    PIN_KEY, brand_root, load_brands, load_templates, read_brand_choice, save_brand, save_brand_choice,
    save_client_logo, strip_image_metadata,
)
from findings_fixtures import selftest_jpeg, selftest_png
from findings_web_pkg.chrome import REPORT_CSS, VIEW_CSP_JS
from findings_web_pkg.core import Ctx, HERE, esc, read_ledger
from findings_web_pkg.report_views import GEKKO_LOGO_URL, read_draft, report_html, save_draft

from .markup import form_with, markup_problems, without_identity
from .support import SAME_ORIGIN, conecta_reporte, make_workspace, raw_response, urlencode_seq


def selftest_brand_choice_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 027 T3: the issuer brand is chosen per report in its draft; the library lives outside the workspace (REQ-RPT-058, -048, -049, -050, -057, -052)."""
    root = tmp / "bc"
    ctx = Ctx(root, 4988, True)
    outer_library = os.environ["XDG_CONFIG_HOME"]  # an empty library of its own, inside tmp: the radios list exactly the brands made here
    (tmp / "xdg-bc").mkdir()
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg-bc")
    assert tmp in brand_root().parents
    row = {"id": "F-1", "title": "Hallazgo de prueba", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "lab", "summary": "s"}
    wss = {name: make_workspace(root, name, [row]) for name in ("ws-a", "ws-b", "ws-c")}
    png = selftest_png(1, 1, chunks=((b"tEXt", b"T3-PNG-CANARY"),))
    jpeg = selftest_jpeg(1, 1, segmentos=((0xe1, b"T3-JPEG-CANARY"),))
    id_a = save_brand(None, None, {"nombre": 'Empresa A <b>&"'}, png, "ninguno")
    id_b = save_brand(None, None, {"nombre": "Empresa B"}, jpeg, "ninguno")
    brand = lambda ident: load_brands()[0][ident]
    b64 = lambda ident: base64.b64encode(brand(ident).limpio).decode()

    def request(path, query="", method="GET", body=b"", raw=False):
        status, headers, answer = raw_response(ctx, path, query, method, body, SAME_ORIGIN)
        text = answer.decode("utf-8", "replace")
        return status, headers, text if raw else without_identity(text)

    page = lambda ws, tipo="tecnico", raw=False, **more: request(f"/w/{ws}/reporte", urlencode({"tipo": tipo, "idioma": "es", **more}), raw=raw)

    def save(ws, tipo="tecnico", accion="guardar", drop=(), **extra):
        fields = {k: v for k, v in form_with(page(ws, tipo)[2], "/reporte/borrador")["fields"].items() if k not in drop}
        return request(f"/w/{ws}/reporte/borrador", method="POST", body=urlencode({**fields, **extra, "accion": accion}).encode())

    draft_of = lambda ws, tipo="tecnico": wss[ws] / ".gekko-web" / "borradores" / f"{tipo}.json"
    choice_file = lambda ws: wss[ws] / ".gekko-web" / "marca-elegida"
    saved_choice = lambda ws: choice_file(ws).read_text() if choice_file(ws).exists() else None

    def download(ws, ext, tipo="tecnico", pin=True, **more):
        draft_digest = read_draft(wss[ws], tipo)[1]
        chosen = read_brand_choice(wss[ws])[0]
        params = {"tipo": tipo, "idioma": "es", "ledger": read_ledger(root, ws).digest, "borrador": draft_digest, **more}
        if pin:
            params["logo"] = brand(chosen).sha256 if chosen in load_brands()[0] else "ninguno"
        return request(f"/w/{ws}/reporte.{ext}", urlencode(params))

    # the buttons of «Identidad del reporte»: (id, aria-pressed) per brand and ("", "") for «Quitar»
    picks = lambda text: re.findall(r'<button form="borrador" type="submit" name="elegir" value="([0-9a-f]*)" formaction="/w/[^"]+/reporte/borrador#vista-previa"(?: aria-pressed="(true|false)")?', text)
    listed = lambda pressed="": [(i, "true" if i == pressed else "false") for i in sorted((id_a, id_b))] + ([("", "")] if pressed != "" else [])  # the library lists by id; «Quitar» unless Gekko is shown

    def click(ws, value, tipo="tecnico", raw=True, **extra):
        fields = form_with(page(ws, tipo)[2], "/reporte/borrador")["fields"]
        return request(f"/w/{ws}/reporte/borrador", method="POST", body=urlencode({**fields, "elegir": value, **extra}).encode(), raw=raw)
    ledger_bytes = {ws: (wss[ws] / "findings.jsonl").read_bytes() for ws in wss}
    no_data = lambda text: re.sub(r"data:image/[a-z]+;base64,[A-Za-z0-9+/=]+", "", text)

    # AC5: the selector lists Gekko and the valid brands; an invalid file is named in a notice and never offered
    first = page("ws-a")
    first_raw = page("ws-a", raw=True)
    first_dls = [download("ws-a", ext)[2] for ext in ("md", "html", "imprimir")]
    cut_logo = base64.b64encode(strip_image_metadata(selftest_png(1, 1))[:-5]).decode()  # valid base64 of a truncated PNG inside an otherwise valid file
    for bad in ('{"nombre": "Rota", "logo": "###"}', json.dumps({"nombre": "Cortada", "logo": cut_logo})):
        (brand_root() / "gekko" / "marcas" / ("c" * 16 + ".json")).write_text(bad)
        with_bad = page("ws-a", raw=True)
        bad_dls = [download("ws-a", ext)[2] for ext in ("md", "html", "imprimir")]
        (brand_root() / "gekko" / "marcas" / ("c" * 16 + ".json")).unlink()
        ok("REQ-RPT-056", with_bad[0] == 200 and re.findall(r"<style>(.*?)</style>", with_bad[2], re.S) == [REPORT_CSS] and with_bad[1]["content-security-policy"] == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "ws-a", with_bad[2])
           and re.findall(r"<img\b", with_bad[2]) == re.findall(r"<img\b", page("ws-a", raw=True)[2]) and bad_dls == first_dls and all(len(d) > 500 for d in first_dls),
           "an invalid library brand (undecodable or a truncated image) leaves the page <style>, its CSP and its <img> count fixed and the downloads of the other brands byte-identical")
    ok("REQ-RPT-058", first[0] == 200 and picks(first_raw[2]) == listed() and "Empresa B" in first_raw[2] and "&lt;b&gt;" in first_raw[2] and "<b>&" not in first_raw[2]
       and not any(t in first_raw[2] for t in ('type="radio"', "<fieldset", "<select", "Marca del emisor", "Administrar marcas"))
       and picks(with_bad[2]) == listed() and "La marca " + "c" * 16 + " no es válida" in with_bad[2] and "La marca " + "c" * 16 not in first_raw[2]
       and 'class="dmarca"' not in first[2],
       "«Cambiar» offers each valid brand as a button of #borrador, none pressed and no «Quitar» (Gekko is shown); an invalid file is a notice naming its id, never a button; no fieldset, radio or select of brand")
    # preview shows without saving, save writes the choice into the draft only
    clicked = click("ws-a", id_a)
    sheet_only = without_identity(clicked[2])
    imgs = re.findall(r'<img class="dmarca" src="data:(image/png|image/jpeg);base64,([A-Za-z0-9+/=]+)" alt="([^"<>]*)">', sheet_only)
    ok("REQ-RPT-058", clicked[0] == 200 and not draft_of("ws-a").exists() and not choice_file("ws-a").exists() and len(imgs) == len(re.findall(r"<img\b", sheet_only)) == 1
       and imgs[0][1] == b64(id_a) and imgs[0][2] == esc(brand(id_a).nombre) and "T3-PNG-CANARY" not in clicked[2]
       and picks(clicked[2]) == listed(id_a) and "data-sin-guardar" in clicked[2] and "<a data-descarga" not in clicked[2] and '<span class="button" aria-disabled="true" title="Guarda el borrador para exportar">' in clicked[2]
       and f'name="marca" value="{id_a}"' in clicked[2] and not markup_problems(clicked[2], script=True)
       and (wss["ws-a"] / "findings.jsonl").read_bytes() == ledger_bytes["ws-a"],
       "one click on a logo is a 200 preview with that brand (one escaped, clean <img class=dmarca>, pressed, «Quitar» offered, unsaved, no download links and «Exportar PDF» disabled) and writes nothing")
    emisor_of = lambda page: page.split('id="id-emisor"', 1)[1].split('id="id-cliente"', 1)[0]
    confirm = '<button form="borrador" type="submit" name="accion" value="guardar">Confirmar marca</button>'
    ok("REQ-RPT-058", emisor_of(clicked[2]).count(confirm) == 1 and "Marca sin guardar." in emisor_of(clicked[2])
       and confirm not in first_raw[2] and "Marca sin guardar." not in first_raw[2] and "Sí, borrar" in emisor_of(first_raw[2]) and "> Confirmar<" not in first_raw[2],
       "a picked, unsaved logo offers «Confirmar marca» in its slot (the draft's own save button); with the saved choice shown there is none; the delete box reads «Sí, borrar»")
    id_chip = lambda text: (m := re.search(r'id="identidad-p"( open)?><summary>.*?<span class="chip">([^<]+)</span>', text)) and m.groups()
    ws_logos = make_workspace(root, "ws-logos", [row])
    save_brand_choice(ws_logos, id_a, "ninguno")
    save_client_logo(ws_logos, selftest_png(40, 20), "ninguno")
    ok("REQ-RPT-021", id_chip(clicked[2]) == (" open", "Marca propia") and id_chip(first_raw[2]) == (None, "Logo por defecto") and id_chip(page("ws-logos", raw=True)[2]) == (None, "Marca propia + cliente"),
       "the Identidad chip names what is shown in fixed words (spec 029 D9: «Logo por defecto», «Marca propia», «Marca propia + cliente»); «Marca sin guardar» opens the panel, a plain GET leaves it closed")
    both = request("/w/ws-a/reporte/borrador", method="POST", body=urlencode({**form_with(page("ws-a")[2], "/reporte/borrador")["fields"], "elegir": id_a, "accion": "guardar"}).encode())
    saved = save("ws-a", marca=id_a)
    ok("REQ-RPT-048", both[0] == 400 and saved[0] == 303 and saved_choice("ws-a") == id_a and (wss["ws-a"] / "findings.jsonl").read_bytes() == ledger_bytes["ws-a"]
       and (not draft_of("ws-a").exists() or "marca" not in json.loads(draft_of("ws-a").read_text())),
       "`elegir` together with `accion` is 400; Guardar borrador writes the choice into the workspace file `marca-elegida` and never `marca` into the draft; the ledger keeps its bytes")
    # AC6: two reports, two brands; no election = Gekko
    save("ws-b", marca=id_b)
    shared = page("ws-a", "ejecutivo", raw=True)
    outputs = {}
    for ws, tipo in (("ws-a", "tecnico"), ("ws-b", "tecnico"), ("ws-a", "ejecutivo")):
        outputs[(ws, tipo)] = {ext: download(ws, ext, tipo) for ext in ("md", "html", "imprimir")} | {"page": page(ws, tipo)}
    def only(key, mine, other):
        out = outputs[key]
        mark = brand(mine)
        sheet = out["page"][2]  # `request` already left out «Identidad del reporte» (it lists every brand by name): only the sheet is compared
        return (all(out[ext][0] == 200 for ext in out) and all(b64(mine) in text and b64(other) not in text and esc(brand(other).nombre) not in text
                                                           for text in (out["html"][2], out["imprimir"][2], sheet))
                and esc(mark.nombre) in out["html"][2] and "acento-marca" not in out["html"][2] and "Pie A" not in out["html"][2]
                and out["html"][2] == out["imprimir"][2] and brand(other).nombre not in out["md"][2])
    ok("REQ-RPT-058", only(("ws-a", "tecnico"), id_a, id_b) and only(("ws-b", "tecnico"), id_b, id_a) and only(("ws-a", "ejecutivo"), id_a, id_b) and picks(shared[2]) == listed(id_a),
       "A in one workspace, B in another (and the Executive report of the first shows A too, pressed: the choice is the workspace's): preview, .html and .imprimir carry only their own logo, name, footer and colour")
    plain_html = download("ws-c", "html")
    plain_expected = report_html([row], "es", "tecnico", None, "ws-c", load_templates()[0])
    ok("REQ-RPT-052", plain_html[0] == 200 and plain_html[2] == plain_expected and GEKKO_LOGO_URL in plain_html[2] and b64(id_a) not in plain_html[2]
       and "Marca del emisor" not in plain_html[2],
       "with no election the .html is the bytes of the renderer without a brand (Gekko's logo)")
    # AC7: what leaves for the client has no controls, and a brand that changes between showing and downloading is a 409
    leaving = [outputs[("ws-a", "tecnico")][ext][2] for ext in ("html", "imprimir")]
    shown_pin = brand(id_a).sha256
    (brand_root() / "gekko" / "marcas" / f"{id_a}.json").write_text(json.dumps({"nombre": 'Empresa A <b>&" II', "logo": base64.b64encode(brand(id_a).limpio).decode()}), encoding="utf-8")  # another tab replaced the file (no edit exists any more: spec 027 D10)
    edited_id = id_a
    stale_pin = request("/w/ws-a/reporte.html", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "ws-a").digest,
                                                          "borrador": read_draft(wss["ws-a"], "tecnico")[1], "logo": shown_pin}))
    new_pin = download("ws-a", "html")
    ok("REQ-RPT-057", all(not any(t in text for t in ("<input", "<form", "<label", "Marca del emisor", "Gekko (por defecto)")) for text in leaving)
       and edited_id == id_a and brand(id_a).sha256 != shown_pin and stale_pin[0] == 409 and "content-disposition" not in stale_pin[1]
       and new_pin[0] == 200 and "content-disposition" in new_pin[1] and brand(id_a).sha256 in page("ws-a")[2],
       "the .html/.imprimir carry no control of the brand; the brand edited after the page was shown makes the pinned download a 409 without a file, and the new pin works")
    # AC8: a brand deleted while chosen: the draft keeps the id, the page says so and shows Gekko, the downloads refuse
    draft_before = choice_file("ws-a").read_bytes()
    save_brand(None, id_a, None, None, brand(id_a).sha256)
    gone_page = page("ws-a", raw=True)
    gone_downloads = [download("ws-a", ext, pin=False) for ext in ("md", "html", "imprimir")]
    ok("REQ-RPT-058", choice_file("ws-a").read_bytes() == draft_before and gone_page[0] == 200 and "ya no existe" in gone_page[2]
       and picks(gone_page[2]) == [(id_b, "false"), ("", "")]
       and 'class="dmarca"' not in without_identity(gone_page[2]) and b64(id_b) not in without_identity(gone_page[2]) and all(r[0] == 409 for r in gone_downloads)
       and all("content-disposition" not in r[1] for r in gone_downloads)
       and "Markdown SHA-256: <code>no disponible</code>" in gone_page[2] and "HTML SHA-256: <code>no disponible</code>" in gone_page[2],
       "a deleted brand that the workspace chose stays chosen by id; the page says it is gone, shows no button pressed («Quitar» is offered) and no brand, the three downloads are 409 and Procedencia gives no hash for them")
    kept = save("ws-a", drop=("marca",))
    again = click("ws-a", id_a)
    bad_form = save("ws-a", marca="xyz")
    twice = request("/w/ws-a/reporte/borrador", method="POST", body=(urlencode({k: v for k, v in form_with(page("ws-a")[2], "/reporte/borrador")["fields"].items() if k != "marca"})
                                                                  + f"&marca={id_b}&marca={id_b}&accion=guardar").encode())
    ok("REQ-RPT-048", kept[0] == 303 and saved_choice("ws-a") == id_a and again[0] == 409 and "ya no existe" in again[2] and "No se guardó nada" in again[2]
       and picks(again[2]) == [(id_b, "false"), ("", "")] and bad_form[0] == 422 and twice[0] == 422 and saved_choice("ws-a") == id_a,
       "saving without a `marca` keeps the saved id; clicking a well-formed id that is gone is 409 with the current list; a malformed or repeated value is 422; nothing is written")
    back_to_gekko = save("ws-a", marca="")
    ok("REQ-RPT-058", back_to_gekko[0] == 303 and saved_choice("ws-a") == "" and download("ws-a", "html")[0] == 200
       and GEKKO_LOGO_URL in download("ws-a", "html")[2],
       "«Quitar» then Guardar writes an empty choice (Gekko) and the downloads work again with Gekko's logo")
    # AC10: author by default, the CLI renders the same Markdown from the same library, Gekko does not sign
    save("ws-b", marca=id_b)
    preview_b = page("ws-b")
    placeholder = re.search(r'name="autor" value="" placeholder="([^"]*)"', preview_b[2])
    md_web = download("ws-b", "md")[2]
    cli = subprocess.run([sys.executable, str(HERE / "findings.py"), "render", "--ledger", str(wss["ws-b"] / "findings.jsonl"), "--tipo", "tecnico", "--lang", "es"],
                         capture_output=True, text=True, env={**os.environ})  # no --borrador: the CLI reads the workspace's choice like the web
    save("ws-b", marca=id_b, autor="Autor propio")
    with_author = download("ws-b", "md")[2]
    all_outputs = [md_web, download("ws-b", "html")[2], download("ws-b", "imprimir")[2]]
    draft_sin_pin = tmp / "049-borrador-sin-pin.json"  # spec 063a (enmienda 049): con referencia, la copia faltante ya es el error; la marca ajena se comprueba con un borrador sin referencia
    draft_sin_pin.write_text(json.dumps({k: v for k, v in json.loads(draft_of("ws-b").read_text(encoding="utf-8")).items() if k != PIN_KEY}, ensure_ascii=False), encoding="utf-8")
    missing = subprocess.run([sys.executable, str(HERE / "findings.py"), "render", "--ledger", str(wss["ws-b"] / "findings.jsonl"), "--tipo", "tecnico",
                              "--borrador", str(draft_sin_pin)], capture_output=True, text=True, env={**os.environ, "XDG_CONFIG_HOME": str(tmp / "otra-biblioteca")})
    ok("REQ-RPT-049", placeholder is not None and placeholder.group(1) == "Empresa B" and "Empresa B" in md_web and "Autor propio" in with_author
       and all("gekko" not in no_data(out).casefold() for out in all_outputs[1:]) and "gekko" not in md_web.casefold(),
       "with a brand the default author (and the placeholder of «Autor») is its name, a typed author wins, and neither the Markdown nor the downloads say gekko")
    cli_now = subprocess.run([sys.executable, str(HERE / "findings.py"), "render", "--ledger", str(wss["ws-b"] / "findings.jsonl"), "--tipo", "tecnico", "--lang", "es",
                              "--borrador", str(draft_of("ws-b"))], capture_output=True, text=True, env={**os.environ})
    ok("REQ-RPT-049", cli.returncode == 0 and cli_now.returncode == 0 and cli_now.stdout == with_author and cli.stdout == md_web
       and missing.returncode != 0 and not missing.stdout and "no existe" in missing.stderr,
       "`findings.py render --tipo --borrador` reads the same library and gives the web's Markdown byte for byte; with another library the chosen brand is an error, not another brand")
    # D6 (T13): the choice file seen rides in the ticket; another tab's change is a 409 that writes nothing; a legacy draft's `marca` shows until the choice is saved
    fields_c = form_with(page("ws-c")[2], "/reporte/borrador")["fields"]
    save_brand_choice(wss["ws-c"], id_a, "ninguno")  # another tab chose A after the page was shown
    stale_choice = request("/w/ws-c/reporte/borrador", method="POST", body=urlencode({**fields_c, "marca": id_b, "accion": "guardar", "resumen": "TEXTO-TECLEADO"}).encode(), raw=True)
    forged_seen = request("/w/ws-c/reporte/borrador", method="POST", body=urlencode({**fields_c, "visto_marca": "0" * 64, "accion": "guardar"}).encode())
    ok("REQ-RPT-048", stale_choice[0] == 409 and "La marca elegida cambió" in stale_choice[2] and "TEXTO-TECLEADO" in stale_choice[2] and saved_choice("ws-c") == id_a
       and not draft_of("ws-c").exists() and forged_seen[0] == 403,
       "a save whose `visto_marca` is not the choice file now is a 409 with the typed text kept and nothing written; a `visto_marca` the ticket does not sign is 403")
    wss["ws-d"] = make_workspace(root, "ws-d", [row])
    save_draft(wss["ws-d"], "tecnico", json.dumps({"marca": id_b}).encode(), "ninguno", load_templates()[0])  # a draft from before the amendment
    legacy = page("ws-d", raw=True)
    legacy_dl = download("ws-d", "md", pin=False)  # the file is absent: no pin to read
    legacy_save = save("ws-d")
    ok("REQ-RPT-049", picks(legacy[2]) == [(id_b, "true"), ("", "")] and legacy_dl[0] == 200 and "Empresa B" in legacy_dl[2] and legacy_save[0] == 303 and saved_choice("ws-d") == id_b
       and "marca" not in json.loads(draft_of("ws-d").read_text()),
       "a draft with an older `marca` and no choice file shows and downloads that brand; saving moves it to the workspace file and the draft is written without it")
    choice_file("ws-c").write_text("xyz")  # a planted file with no valid identifier
    planted = page("ws-c", raw=True)
    planted_dl = [download("ws-c", ext, pin=False) for ext in ("md", "html", "imprimir")]
    ok("REQ-RPT-058", planted[0] == 200 and "La marca elegida no es válida" in planted[2] and all(not pressed == "true" for _, pressed in picks(planted[2])) and ("", "") in picks(planted[2])
       and 'class="dmarca"' not in without_identity(planted[2]) and all(r[0] == 409 for r in planted_dl) and choice_file("ws-c").read_text() == "xyz",
       "a choice file with no valid identifier is a notice, Gekko on the sheet, no button pressed, «Quitar» offered and the three downloads are 409; the page writes nothing")
    os.environ["XDG_CONFIG_HOME"] = outer_library
