"""Client logo and brand library."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import html
import json
import os
import re
import stat
from itertools import accumulate
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from findings import IMAGE_MAX_BYTES, MARCAS_MAX, brand_root, load_brands, save_brand, strip_image_metadata
from findings_fixtures import selftest_jpeg, selftest_png
from findings_web_pkg.chrome import CLIENT_CSS, CSS, PAGE_JS, VIEW_CSP_JS
from findings_web_pkg.core import (
    BRAND_MAX_BODY, Ctx, MAX_BODY, body_limit, esc, read_ledger, safe_back, ticket,
)
from findings_web_pkg.report_views import ID_HINT

from .markup import ALLOWED_IMG, IDENTITY_SECTION, forms_of, markup_problems, strip_page_js, without_identity
from .support import SAME_ORIGIN, conecta_reporte, make_workspace, request, urlencode_seq


def selftest_client_logo_web(ok, tmp: Path) -> None:
    urlencode = urlencode_seq  # the forms of the pages carry repeated names (the section `orden`): a list is many pairs
    """Spec 027 T5: the client's logo lives in its workspace and shows only on the cover of that workspace's report (REQ-RPT-073, -007, -052, -054)."""
    root = tmp / "cl"
    ctx = Ctx(root, 4986, True)
    outer_library = os.environ["XDG_CONFIG_HOME"]
    (tmp / "xdg-cl").mkdir()
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg-cl")
    assert tmp in brand_root().parents
    row = {"id": "F-1", "title": "Hallazgo de prueba", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "lab", "summary": "s"}
    ws1, ws2 = make_workspace(root, "ws1", [row]), make_workspace(root, "ws2", [row])
    store = ws1 / ".gekko-web" / "logo-cliente"
    png = selftest_png(1, 1, chunks=((b"tEXt", b"T5-PNG-CANARY"),))
    jpeg = selftest_jpeg(1, 1, segmentos=((0xe1, b"T5-JPEG-CANARY"),))
    canaries = (b"T5-PNG-CANARY", b"T5-JPEG-CANARY")

    def multipart(parts):
        out = b""
        for part in parts:
            if len(part) == 2:
                out += f'--XCX\r\nContent-Disposition: form-data; name="{part[0]}"\r\n\r\n'.encode() + part[1].encode() + b"\r\n"
            else:
                out += f'--XCX\r\nContent-Disposition: form-data; name="{part[0]}"; filename="{part[1]}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + part[2] + b"\r\n"
        return out + b"--XCX--\r\n"

    def send(fields, files=(), ws="ws1", use=None, site="same-origin", host=None):
        parts = [(k, v) for k, vs in fields.items() for v in (vs if isinstance(vs, list) else [vs])] + [("archivo", "logo.bin", data) for data in files]
        return request(use or ctx, f"/w/{ws}/reporte/logo-cliente", method="POST", body=multipart(parts),
                       extra={**({"Sec-Fetch-Site": site} if site else {}), "Content-Type": "multipart/form-data; boundary=XCX", **({"Host": host} if host else {})})

    page = lambda ws="ws1", tipo="tecnico": request(ctx, f"/w/{ws}/reporte", urlencode({"tipo": tipo, "idioma": "es"}), extra=SAME_ORIGIN)

    def fields_of(accion, ws="ws1"):
        found = [f for f in forms_of(page(ws)[2]).forms if f["action"] == f"/w/{ws}/reporte/logo-cliente" and f["fields"].get("accion") == accion]
        assert len(found) == 1, (accion, ws)
        return {k: v for k, v in found[0]["fields"].items() if k != "archivo"}

    def downloads(ws="ws1"):
        text = page(ws)[2]
        found = {m[1]: html.unescape(m[0]) for m in re.findall(r'href="(/w/' + ws + r'/reporte\.(md|html|imprimir)\?[^"]+)"', text)}
        return {ext: request(ctx, *(href.split("?", 1)), extra=SAME_ORIGIN) for ext, href in found.items()}

    tree = lambda: sorted(str(p.relative_to(root)) for p in root.rglob("*"))
    clean = strip_image_metadata(png)
    holders = lambda data: [str(p.relative_to(tmp)) for p in tmp.rglob("*") if p.is_file() and data in p.read_bytes()]
    cover_dd = lambda text: re.search(r"<dt>Preparado para</dt><dd>(.*?)</dd>", text) or re.search(r"<dt>Prepared for</dt><dd>(.*?)</dd>", text)
    before = page()
    before_downloads = downloads()
    before_md = before_downloads["md"][2]

    # no logo: the form with the hooks of spec 025 and the fixed text of D5; no <img class=dcliente>, the three links pin «ninguno»; nothing created
    form_tag = re.search(r'<form class="id-up" method="post" action="/w/ws1/reporte/logo-cliente"[^>]*>', before[2]).group(0)
    file_tag = re.search(r'<input type="file" name="archivo"[^>]*>', before[2].split('id="id-cliente"')[1]).group(0)
    pins = [parse_qs(urlsplit(link).query).get("logo_cliente") for link in re.findall(r'href="(/w/ws1/reporte\.[a-z]+\?[^"]+)"', html.unescape(before[2]))]
    ok("REQ-RPT-073", before[0] == 200 and "enctype=\"multipart/form-data\" data-guard" in form_tag and 'data-max-archivos="1"' in file_tag and f'data-max-bytes="{IMAGE_MAX_BYTES}"' in file_tag
       and "Exclusivo de ws1." in before[2] and "Dato del cliente" not in before[2] and 'class="dcliente"' not in before[2] and 'value="quitar"' not in before[2] and "Sin logo" not in before[2].split('id="id-cliente"', 1)[1] and ID_HINT in before[2].split('id="id-cliente"')[1]  # spec 061: the client slot never says «Sin logo» (the issuer's toggle may)
       and pins == [["ninguno"]] * 3 and not (ws1 / ".gekko-web").exists() and not markup_problems(before[2], script=True),
       "the report page offers the client's logo upload (data-guard, one file, the logo cap, the «Exclusivo de ws1.» hint); with none stored the cover has no image and the three links pin «ninguno»")
    # AC9: upload a PNG with a tEXt canary: the stored file is the clean copy, only in this workspace
    shown_seen = fields_of("subir")["visto"]
    up = send({**fields_of("subir")}, [png])
    stored = store.read_bytes() if store.exists() else b""
    after = page()
    imgs = re.findall(r'<img class="dcliente" src="data:(image/png|image/jpeg);base64,([A-Za-z0-9+/=]+)" alt="([^"<>]*)">', without_identity(after[2]))
    box_imgs = re.findall(r'<img class="dcliente" src="data:(?:image/png|image/jpeg);base64,([A-Za-z0-9+/=]+)" alt="Logo del cliente">', after[2].split('id="id-cliente"')[1].split("</section>")[0])
    dd = cover_dd(after[2])
    ok("REQ-RPT-073", shown_seen == "ninguno" and up[0] == 303 and up[1]["location"] == "/w/ws1/reporte?tipo=tecnico&idioma=es" and stored == clean != png and not any(c in stored for c in canaries)
       and stat.S_IMODE(store.stat().st_mode) == 0o600 and stat.S_IMODE((ws1 / ".gekko-web").stat().st_mode) == 0o700 and strip_image_metadata(stored) == stored
       and len(imgs) == 1 and base64.b64decode(imgs[0][1]) == clean and imgs[0][2] == "Logo del cliente" and dd and dd[1].startswith('<img class="dcliente"')
       and holders(clean) == ["cl/engagements/ws1/.gekko-web/logo-cliente"] and not any(c.decode() in after[2] for c in canaries) and not markup_problems(after[2], script=True)
       and 'value="quitar"' in after[2] and len(box_imgs) == 1 and base64.b64decode(box_imgs[0]) == clean and f"Logo del cliente SHA-256: <code>{hashlib.sha256(stored).hexdigest()}</code>" in after[2],
       "uploading a PNG with a tEXt canary stores only its clean copy (0600 in a 0700 folder) under that workspace; the preview cover shows one fixed <img class=dcliente> with the clean bytes, Procedencia gives its sha256")
    one_logo = re.search(r'id="identidad-p"( open)?><summary>.*?<span class="chip">([^<]+)</span>', after[2])
    ok("REQ-RPT-021", one_logo and one_logo.groups() == (None, "Logo por defecto + cliente"),
       f"with the client's logo stored the Identidad chip says «Logo por defecto + cliente» (spec 029 D9: fixed words) and the panel stays closed: {one_logo and one_logo.groups()}")
    other = page("ws2")
    after_downloads = downloads()
    sha_logo = hashlib.sha256(stored).hexdigest()
    html_out, print_out, md_out = after_downloads["html"], after_downloads["imprimir"], after_downloads["md"]
    style = re.search(r"<style>(.*?)</style>", html_out[2], re.S).group(1)
    ok("REQ-RPT-073", all(r[0] == 200 for r in after_downloads.values()) and 'class="dcliente"' in html_out[2] and html_out[2] == print_out[2]
       and f'alt="Logo del cliente"' in html_out[2] and base64.b64encode(clean).decode() in html_out[2] and style.count(CLIENT_CSS) == 1 and CLIENT_CSS in CSS
       and md_out[2] == before_md and "dcliente" not in md_out[2] and base64.b64encode(clean).decode() not in md_out[2]
       and 'class="dcliente"' not in other[2] and 'class="dcliente"' not in downloads("ws2")["html"][2] and CLIENT_CSS not in re.search(r"<style>(.*?)</style>", downloads("ws2")["html"][2], re.S).group(1)
       and f"sha256-{base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()}" in html_out[2].replace("&#x27;", "")
       and f"sha256-{base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()}" in print_out[1]["content-security-policy"].replace("'", "")
       and all(ALLOWED_IMG.fullmatch(tag) for tag in re.findall(r"<img\b[^>]*>", html_out[2])),
       "the .html and .imprimir carry the same fixed <img class=dcliente> and CLIENT_CSS (once, hashed in their CSP); the .md is the one of before; another workspace shows none")
    en = request(ctx, "/w/ws1/reporte.html", urlencode({"tipo": "tecnico", "idioma": "en", "ledger": read_ledger(root, "ws1").digest, "borrador": "ninguno", "logo_cliente": sha_logo}), extra=SAME_ORIGIN)
    ok("REQ-RPT-007", 'alt="Client logo"' in en[2] and en[0] == 200,
       "the English cover names the client's logo «Client logo»")
    # pins: a logo that changes between showing and downloading is a 409 without a file; «ninguno» pins a page shown before the upload
    link_pin = [parse_qs(urlsplit(link).query).get("logo_cliente") for link in re.findall(r'href="(/w/ws1/reporte\.[a-z]+\?[^"]+)"', html.unescape(after[2]))]
    stale_old = [request(ctx, *(re.search(r'href="(/w/ws1/reporte\.' + ext + r'\?[^"]+)"', html.unescape(before[2])).group(1).split("?", 1)), extra=SAME_ORIGIN) for ext in ("md", "html", "imprimir")]
    unpinned = request(ctx, "/w/ws1/reporte.html", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "ws1").digest, "borrador": "ninguno"}), extra=SAME_ORIGIN)
    ok("REQ-RPT-052", link_pin == [[sha_logo]] * 3 and all(r[0] == 409 and "content-disposition" not in r[1] for r in stale_old) and unpinned[0] == 200 and 'class="dcliente"' in unpinned[2],
       "the three links pin the logo's sha256; links shown before the upload (pin «ninguno») are 409 without a file; an unpinned link takes the current logo")
    # replacing and removing
    jpg = send({**fields_of("subir")}, [jpeg])
    replaced = store.read_bytes()
    removed = send({**fields_of("quitar")})
    back = downloads()
    ok("REQ-RPT-073", jpg[0] == 303 and replaced == strip_image_metadata(jpeg) and not any(c in replaced for c in canaries) and removed[0] == 303 and not store.exists()
       and back["html"][2] == before_downloads["html"][2] and back["imprimir"][2] == before_downloads["imprimir"][2] and back["md"][2] == before_md and 'class="dcliente"' not in page()[2],
       "a second upload replaces the file (clean JPEG); removing it gives back the cover, the .html and the .imprimir of before, byte for byte")
    # AC2 rejections: nothing written, the cause named, the page redrawn with its report
    def refused(label, status, needle, fields=None, files=None, accion="subir"):
        state, base = tree(), {**fields_of(accion), **(fields or {})}
        out = send(base, [png] if files is None and accion == "subir" else files or [])
        shown = "".join(re.findall(r'<p class="notice" role="alert">(.*?)</p>', out[2]))
        mine = (out[2].split('id="id-cliente"') + [""])[1].split("</div></details>")[0]
        inside = "".join(re.findall(r'<p class="notice" role="alert">(.*?)</p>', mine))
        return (out[0] == status and needle in shown and "No se guardó nada" in shown and shown == inside and ('<details class="id-change" open>' in mine or "Elegir imagen" in mine)
                and tree() == state and not store.exists() and "Configuración del reporte" in out[2]), (label, out[0], shown[:100])
    cases = [refused("no es imagen", 422, "formato no admitido", files=[b"GIF89a" + b"x" * 40]), refused("sobre el tope", 422, "límite", files=[png + b"\0" * IMAGE_MAX_BYTES]),
             refused("lado 2049", 422, "Logo del cliente", files=[selftest_png(2049, 1)]), refused("dos archivos", 422, "solo archivo", files=[png, png]), refused("sin archivo", 422, "solo archivo", files=[]),
             refused("campo desconocido", 422, "desconocido", {"extra": "x"}), refused("campo repetido", 422, "repetido", {"idioma": ["es", "en"]}),
             refused("visto mal formado", 422, "huella", {"visto": "xyz"}, files=[png])]
    # the signature binds `visto`: forge a ticket for the malformed one
    forged_seen = send({**fields_of("subir"), "visto": "xyz", "ficha": ticket(ctx, "logo-cliente", "subir", "ws1", "xyz")}, [png])
    ok("REQ-RPT-073", all(c[0] for c in cases[:-1]) and forged_seen[0] == 422 and not store.exists(),
       f"a text that is not an image, over the cap, 2049 px wide, two files, none, an unknown or repeated field, a malformed hash, or a file when removing: 422, nothing written {[c[1] for c in cases if not c[0]]}")
    refused_page = send({**fields_of("subir")}, [b"GIF89a" + b"x" * 40])
    ok("REQ-RPT-021", refused_page[0] == 422 and '<details class="bloque" id="identidad-p" open><summary>' in refused_page[2] and not store.exists(),
       "a refused client upload draws the page with «Identidad del reporte» open (the refusal sits in its slot)")
    # AC3: CSRF
    send({**fields_of("subir")}, [png])
    quitar_file = send({**fields_of("quitar")}, [png])
    state, seen_now = tree(), fields_of("quitar")["visto"]
    mint = lambda accion, ws="ws1", seen=seen_now: ticket(ctx, "logo-cliente", accion, ws, seen)
    tries = []
    for accion in ("subir", "quitar"):
        base = fields_of(accion)
        other = "quitar" if accion == "subir" else "subir"
        files = [png] if accion == "subir" else []
        tries += [send({k: v for k, v in base.items() if k != "ficha"}, files)[0], send({**base, "ficha": "0" * 64}, files)[0], send({**base, "ficha": mint(other)}, files)[0],
                  send({**base, "ficha": mint(accion, "ws2")}, files)[0], send({**base, "ficha": mint(accion, seen="ninguno")}, files)[0], send({**base, "ficha": ticket(ctx, "galeria", "ws1")}, files)[0]]
        tries += [send(base, files, site=s)[0] for s in ("cross-site", "same-site", "none")] + [send(base, files, host="evil.test:4986")[0]]
    methods = [request(ctx, "/w/ws1/reporte/logo-cliente", method=m, extra=SAME_ORIGIN)[0] for m in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")]
    ok("REQ-RPT-073", quitar_file[0] == 422 and set(tries) == {403} and tree() == state and store.read_bytes() == clean and methods == [405] * 5 and request(ctx, "/w/ws1/reporte/logo-cliente", extra=SAME_ORIGIN)[0] == 404
       and send({**fields_of("subir"), "tipo": "nope"}, [png])[0] == 400 and send({**fields_of("subir"), "accion": "otra"}, [png])[0] == 400 and send({**fields_of("subir")}, [png], ws="zz")[0] == 404
       and body_limit("/w/ws1/reporte/logo-cliente", "multipart/form-data; boundary=x") == BRAND_MAX_BODY and body_limit("/w/ws1/reporte/logo-cliente") == MAX_BODY,
       "without a ticket, with a false one, one of the other action, workspace or file, or of another kind, from a foreign origin or Host: 403 and nothing written; GET is 404, other methods 405, a bad tipo or action 400")
    stale_fields = fields_of("quitar")
    store.write_bytes(strip_image_metadata(jpeg))  # another tab (or another process) replaced the file after the form was shown
    stale_remove = send(stale_fields)
    stale_upload = send({**fields_of("subir"), "visto": stale_fields["visto"], "ficha": mint("subir", seen=stale_fields["visto"])}, [png])
    in_client = lambda out: (" ".join(re.findall(r'<p class="notice" role="alert">(.*?)</p>', (out[2].split('id="id-cliente"') + [""])[1].split("</section>")[0])),
                             " ".join(re.findall(r'<p class="notice" role="alert">(.*?)</p>', out[2])))
    ok("REQ-RPT-073", stale_remove[0] == stale_upload[0] == 409 and all("cambió" in in_client(o)[0] and in_client(o)[0] == in_client(o)[1] for o in (stale_remove, stale_upload))
       and store.read_bytes() == strip_image_metadata(jpeg),
       "a logo changed after the form was shown makes upload and remove a 409 with the page showing the current one; nothing is written")
    # a planted logo (not clean, or a link): a notice, never an image, a 409 in the three downloads; the form can still replace it
    store.write_bytes(png)
    planted = page()
    planted_dls = [request(ctx, f"/w/ws1/reporte.{ext}", urlencode({"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "ws1").digest, "borrador": "ninguno"}), extra=SAME_ORIGIN) for ext in ("md", "html", "imprimir")]
    ok("REQ-RPT-073", planted[0] == 200 and "El logo del cliente no es válido" in planted[2] and 'class="dcliente"' not in planted[2] and not any(c.decode() in planted[2] for c in canaries)
       and all(r[0] == 409 and "content-disposition" not in r[1] and not any(c.decode() in r[2] for c in canaries) for r in planted_dls)
       and "Markdown SHA-256: <code>no disponible</code>" in planted[2] and "HTML SHA-256: <code>no disponible</code>" in planted[2],
       "a client logo planted with a tEXt canary is a notice on the page, no image anywhere and a 409 in the .md, .html and .imprimir")
    planted_id = re.search(r'id="identidad-p"( open)?><summary>.*?<span class="chip">([^<]+)</span>', planted[2])
    planted_prov = re.search(r'popovertarget="procedencia"[^>]*aria-label="Integridad y procedencia · ([^"]+)">.*?<span class="chip">([^<]+)</span>', planted[2])  # spec 029 D6: the drawer's trigger
    ok("REQ-RPT-021", planted_id and planted_id.groups() == (" open", "Revisar") and planted_prov and planted_prov.groups() == ("No disponible", "No disponible"),
       "a planted client logo opens «Identidad del reporte» with the chip «Revisar» (spec 029 D9; its notice is inside) and «Integridad y procedencia» says «No disponible» (no download hash)")
    healed = send({**fields_of("subir")}, [jpeg])
    store.unlink()
    store.symlink_to(tmp / "victima")
    (tmp / "victima").write_text("INTACTO")
    linked = page()
    through = send({**fields_of("subir")}, [png])
    ok("REQ-RPT-073", healed[0] == 303 and "no es un archivo regular" in linked[2] and through[0] == 409 and (tmp / "victima").read_text() == "INTACTO" and store.is_symlink(),
       "the form replaces a planted logo with its clean copy; a link planted in its place is a notice and a 409, its target is never read or written")
    store.unlink()
    store.write_bytes(b"\0" * (IMAGE_MAX_BYTES + 1))  # over the cap and a FIFO: a notice, a 409 on upload, no remove form; the operator deletes it by hand (REQ-RPT-073 Límite)
    big_page, big_up = page(), send({**fields_of("subir")}, [png])
    big_kept = store.stat().st_size == IMAGE_MAX_BYTES + 1
    store.unlink()
    os.mkfifo(store)
    fifo_page, fifo_up = page(), send({**fields_of("subir")}, [png])
    fifo_kept = stat.S_ISFIFO(store.lstat().st_mode)
    store.unlink()
    ok("REQ-RPT-073", all(p[0] == 200 and "no es válido" in p[2] and 'class="dcliente"' not in p[2] and 'value="quitar"' not in p[2] for p in (big_page, fifo_page))
       and big_up[0] == fifo_up[0] == 409 and big_kept and fifo_kept,
       "a logo over the cap or a FIFO is a notice with no image and no remove form, an upload over it is a 409 that leaves it as it was; only a regular file under the cap can be changed or removed from the form")
    os.environ["XDG_CONFIG_HOME"] = outer_library



def selftest_brand_library_web(ok, tmp: Path) -> None:
    """Spec 027 T12 (D10, D11): the issuer library is written from «Identidad del reporte» by POST /w/<ws>/reporte/marca (upload, delete); /marcas is gone
    (REQ-RPT-072, -009, -019, -071, -007, -058)."""
    root = tmp / "bl"
    ctx = Ctx(root, 4987, True)
    outer_library = os.environ["XDG_CONFIG_HOME"]
    (tmp / "xdg-bl").mkdir()
    os.environ["XDG_CONFIG_HOME"] = str(tmp / "xdg-bl")
    assert tmp in brand_root().parents
    row = {"id": "F-1", "title": "Hallazgo de prueba", "severity": "high", "status": "confirmed", "corroboration": "sig", "target": "lab", "summary": "s"}
    ws = make_workspace(root, "ws-a", [row])
    make_workspace(root, "ws-b", [row])
    library = brand_root() / "gekko" / "marcas"
    png = selftest_png(1, 1, chunks=((b"tEXt", b"T4-PNG-CANARY"),))
    jpeg = selftest_jpeg(1, 1, segmentos=((0xe1, b"T4-JPEG-CANARY"),))
    BASE = "/w/ws-a/reporte/marca"
    QUERY = "tipo=tecnico&idioma=es"

    def multipart(parts):
        out = b""
        for part in parts:
            if len(part) == 2:
                out += f'--XBX\r\nContent-Disposition: form-data; name="{part[0]}"\r\n\r\n'.encode() + part[1].encode() + b"\r\n"
            else:
                out += f'--XBX\r\nContent-Disposition: form-data; name="{part[0]}"; filename="{part[1]}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + part[2] + b"\r\n"
        return out + b"--XBX--\r\n"

    def send(fields, files=(), path=BASE, use=None, site="same-origin", host=None):
        parts = [(k, v) for k, vs in fields.items() for v in (vs if isinstance(vs, list) else [vs])] + [("archivo", "logo.bin", data) for data in files]
        return request(use or ctx, path, method="POST", body=multipart(parts),
                       extra={**({"Sec-Fetch-Site": site} if site else {}), "Content-Type": "multipart/form-data; boundary=XBX", **({"Host": host} if host else {})})

    report = lambda ws_="ws-a", query=QUERY: request(ctx, f"/w/{ws_}/reporte", query, extra=SAME_ORIGIN)
    slot = lambda text, which: (text.split('id="id-emisor"')[1].split('id="id-cliente"')[0] if which == "emisor" else text.split('id="id-cliente"')[1].split("</section>")[0])
    notes = lambda chunk: re.findall(r'<p class="notice" role="alert">(.*?)</p>', chunk)

    def forms(text, accion, ident=None, ws_="ws-a"):
        return [f for f in forms_of(text).forms if f["action"] == f"/w/{ws_}/reporte/marca" and f["fields"].get("accion") == accion and f["fields"].get("id") == ident]

    def fresh(accion, ident=None, ws_="ws-a"):
        found = forms(report(ws_)[2], accion, ident, ws_)
        assert len(found) == 1, (accion, ident)
        return {k: v for k, v in found[0]["fields"].items() if k != "archivo"}  # the file input is no text part

    def make(name="Marca <b>&\"uno", extra=None, files=None, **more):
        return send({**fresh("subir"), "nombre": name, **(extra or {})}, [png] if files is None else files, **more)

    def library_state():
        names = sorted(p.name for p in library.iterdir()) if library.is_dir() else []
        return names, [(library / n).read_bytes() for n in names if (library / n).is_file()], (ws / "findings.jsonl").read_bytes(), sorted(p.name for p in ws.rglob("*"))

    ids = lambda: sorted(load_brands()[0])
    brand_sha = lambda i: load_brands()[0][i].sha256
    canaries = ("T4-PNG-CANARY", "T4-JPEG-CANARY")
    form_depth = lambda text: max(accumulate((1 if m == "<form" else -1 for m in re.findall(r"<form\b|</form>", text)), initial=0))

    # GET: «Identidad del reporte» is a sibling of #borrador with its two slots, the upload form with the hooks of spec 025, and nothing created on disk
    empty = report()
    section = IDENTITY_SECTION.search(empty[2])
    draft_end = empty[2].index("</form>", empty[2].index('<form id="borrador"'))
    upload_form = forms(empty[2], "subir")
    file_tag = re.search(r'<input type="file" name="archivo"[^>]*>', slot(empty[2], "emisor")).group(0)
    ok("REQ-RPT-072", empty[0] == 200 and section is not None and empty[2].index('id="identidad"') > draft_end and form_depth(empty[2]) == 1
       and slot(empty[2], "emisor").count('class="id-box"') == 1 and "Logo del emisor" in empty[2] and "Logo del cliente" in empty[2] and empty[2].count(ID_HINT) == 2
       and len(upload_form) == 1 and 'enctype="multipart/form-data" data-guard' in re.search(r'<form class="id-up" method="post" action="/w/ws-a/reporte/marca"[^>]*>', empty[2]).group(0)
       and 'data-max-archivos="1"' in file_tag and f'data-max-bytes="{IMAGE_MAX_BYTES}"' in file_tag and " required" in file_tag
       and 'class="dlogo"' in slot(empty[2], "emisor") and not (brand_root() / "gekko").exists(),
       "GET of the report draws «Identidad del reporte» as a sibling of #borrador (no nested form), two slots with their box and hint, the upload form with its hooks (data-guard, one file, the cap), Gekko in the box, and creates nothing on disk")
    ok("REQ-RPT-071", empty[1]["content-security-policy"] == VIEW_CSP_JS["report"] + conecta_reporte(ctx.port, "ws-a", empty[2]) and strip_page_js(empty[2]).count("<script") == 0 and empty[2].endswith(f"<script>{PAGE_JS}</script></body></html>")
       and not markup_problems(empty[2], script=True) and empty[1]["content-security-policy"].endswith(conecta_reporte(ctx.port, "ws-a", empty[2])),
       "the report page carries exactly the pinned script and CSP_JS, nothing else")
    # AC1: upload with PNG (tEXt canary) and JPEG (COM canary): 303 back to the report, one new file per brand, only nombre and logo, clean, no canary, nothing chosen
    first = make()
    assert first[0] == 303, (first[0], notes(first[2]))
    first_ids = ids()
    second = make("Segunda", None, [jpeg])
    both = ids()
    files_ok = all(re.fullmatch(r"[0-9a-f]{16}\.json", n) and stat.S_IMODE((library / n).stat().st_mode) == 0o600 for n in os.listdir(library))
    id_one = first_ids[0]
    id_two = next(i for i in both if i != id_one)
    saved_one = json.loads((library / f"{id_one}.json").read_text())
    saved_two = json.loads((library / f"{id_two}.json").read_text())
    clean = lambda raw: base64.b64decode(raw)
    listing = report()
    ok("REQ-RPT-072", first[0] == second[0] == 303 and first[1]["location"] == "/w/ws-a/reporte?tipo=tecnico&idioma=es" and len(first_ids) == 1 and len(both) == 2 and files_ok
       and stat.S_IMODE(library.stat().st_mode) == 0o700 and saved_one["nombre"] == 'Marca <b>&"uno' and list(saved_one) == ["nombre", "logo"] and list(saved_two) == ["nombre", "logo"]
       and clean(saved_one["logo"]) == strip_image_metadata(png) != png and strip_image_metadata(clean(saved_one["logo"])) == clean(saved_one["logo"])
       and clean(saved_two["logo"]) == strip_image_metadata(jpeg)
       and not any(c.encode() in (library / f"{i}.json").read_bytes() or c.encode() in clean(json.loads((library / f"{i}.json").read_text())["logo"]) for i in both for c in canaries)
       and not (ws / ".gekko-web").exists(),
       "uploading a PNG (tEXt canary) and a JPEG (COM canary) is a 303 to the report; one new <16 hex>.json each (0600 in a 0700 folder) with only nombre and logo, the clean logo, no canary, cleaning again changes nothing; no choice or draft is written")
    chosen_slot = slot(listing[2], "emisor")
    imgs = re.findall(r'<img class="dmarca" src="data:(image/png|image/jpeg);base64,([A-Za-z0-9+/=]+)" alt="([^"<>]*)">', chosen_slot)
    ok("REQ-RPT-007", len(imgs) == len(re.findall(r"<img\b", chosen_slot)) == 2 and {i[2] for i in imgs} == {""}
       and all(esc(n) in chosen_slot for n in ('Marca <b>&"uno', "Segunda")) and "<b>&" not in listing[2]
       and not any(c in listing[2] for c in canaries) and not markup_problems(listing[2], script=True)
       and all(i in listing[2] for i in both),
       "the list of «Cambiar» draws each brand as the one fixed <img class=dmarca alt=\"\"> (clean bytes), its name as escaped text, and no canary")
    # no edit: `editar` is a 400 that writes nothing; neither is any other action
    before_bad = library_state()
    edit_try = send({**fresh("borrar", id_one), "accion": "editar", "nombre": "Uno editado"})
    other_try = send({**fresh("subir"), "accion": "crear"})
    ok("REQ-RPT-072", edit_try[0] == other_try[0] == 400 and library_state() == before_bad,
       "`accion=editar` (or any action but subir and borrar) is a 400 and writes nothing: renaming is upload again and delete the old one")
    # AC2: every invalid value is a 422 in plain Spanish inside the issuer's slot (with «Cambiar» open and the typed name kept), nothing outside it, library and workspace identical
    def refused(label, status, needle, fields=None, files=None, kept=None, again=None, **more):
        state = library_state()
        out = send({**fresh("subir"), "nombre": "Valida", **(fields or {})}, [png] if files is None else files, **more)
        inside, outside = " ".join(notes(slot(out[2], "emisor"))), " ".join(notes(out[2].replace(slot(out[2], "emisor"), "")))
        again_ok = again is None or (("Vuelve a elegir el archivo" in inside) == again)
        return (out[0] == status and needle in inside and "No se guardó nada" in inside and not outside and '<details class="id-change" open>' in slot(out[2], "emisor")
                and library_state() == state and (kept is None or esc(kept) in slot(out[2], "emisor")) and again_ok), (label, out[0], inside[:140], outside[:80])
    big_side = selftest_png(2049, 1)
    cases = [refused("nombre vacío", 422, "El nombre debe tener entre 1 y 120", {"nombre": ""}, again=True), refused("nombre 121", 422, "El nombre debe tener entre 1 y 120", {"nombre": "n" * 121}),
             refused("salto", 422, "El nombre debe tener", {"nombre": "a\nb"}), refused("U+2028", 422, "El nombre debe tener", {"nombre": "a\u2028b"}), refused("control", 422, "El nombre debe tener", {"nombre": "a\x07b"}),
             refused("pie_es de la 021", 422, "desconocido", {"pie_es": "a"}, kept="Valida", again=True), refused("pie_en de la 021", 422, "desconocido", {"pie_en": "b"}), refused("color de la 021", 422, "desconocido", {"color": "#2b5d8c"}), refused("color sin contraste", 422, "desconocido", {"color": "#ffffff"}),
             refused("color inyectado", 422, "desconocido", {"color": "#000000;}body{"}), refused("volver ya no existe", 422, "desconocido", {"volver": "/"}),
             refused("no es imagen", 422, "El logo debe ser PNG o JPEG", files=[b"GIF89a" + b"x" * 40], again=True), refused("sobre el tope", 422, "El logo debe ser PNG o JPEG", files=[png + b"\0" * IMAGE_MAX_BYTES]),
             refused("lado 2049", 422, "El logo debe ser PNG o JPEG", files=[big_side]), refused("dos archivos", 422, "Elige un solo archivo", files=[png, png]),
             refused("sin archivo", 422, "Elige un solo archivo", files=[], again=False),
             refused("campo desconocido", 422, "desconocido", {"extra": "x"}), refused("campo repetido", 422, "repetido", {"nombre": ["a", "b"]}),
             refused("un archivo vuelve a pedirse", 422, "Vuelve a elegir el archivo", {"nombre": ""}, kept="")]
    ok("REQ-RPT-072", all(c[0] for c in cases), f"each invalid value is 422 in plain Spanish inside the issuer's slot (Cambiar open, typed name kept, none outside it) and leaves library and workspace identical: {[c[1] for c in cases if not c[0]]}")
    forged_id = lambda accion, ident, seen: send({"accion": accion, "id": ident, "visto": seen, "ficha": ticket(ctx, "marca", accion, "ws-a", ident, seen), "tipo": "tecnico", "idioma": "es", "nombre": "X", "confirmar": "1"}, [png] if accion == "subir" else [])
    before = library_state()
    odd = [forged_id("borrar", "xyz", "ninguno"), forged_id("borrar", "A" * 16, "ninguno"), forged_id("borrar", "e" * 16, "ninguno"),
           forged_id("borrar", id_one, "no-es-sha"), forged_id("subir", id_one, "ninguno")]
    ok("REQ-RPT-072", all(r[0] == 422 for r in odd) and library_state() == before and "la marca no existe" in odd[2][2] and "forma del módulo" in odd[0][2],
       "an id out of form, a well-formed id never shown (visto ninguno), a malformed visto and an id on upload are 422 with nothing written")
    ok("REQ-RPT-019", send({**fresh("subir"), "nombre": "n"}, [png], use=dataclasses.replace(ctx, too_long=True))[0] == 413 and str(BRAND_MAX_BODY) in request(dataclasses.replace(ctx, too_long=True) or ctx, BASE, method="POST", body=b"", extra={**SAME_ORIGIN, "Content-Type": "multipart/form-data; boundary=XBX"})[2]
       and body_limit(BASE, "multipart/form-data; boundary=x") == BRAND_MAX_BODY == IMAGE_MAX_BYTES + MAX_BODY and body_limit(BASE) == MAX_BODY and body_limit(BASE, "application/x-www-form-urlencoded") == MAX_BODY
       and body_limit("/marcas", "multipart/form-data; boundary=x") == MAX_BODY
       and send({**fresh("subir"), "nombre": "x" * (MAX_BODY + 1)}, [png])[0] == 413 and library_state() == before
       and request(ctx, BASE, method="POST", body=b"nombre=x", extra={**SAME_ORIGIN, "Content-Type": "application/x-www-form-urlencoded"})[0] == 400,
       "the route takes IMAGE_MAX_BYTES + MAX_BODY only as multipart; a body over it or a text part over MAX_BODY is 413; a urlencoded body is 400; nothing is written")
    # AC3: CSRF in upload and delete: no ticket, a false one, one of another action, another id or another workspace; cross-site, same-site, none; a foreign Host
    state = library_state()
    stolen = {"subir": fresh("subir"), "borrar": fresh("borrar", id_two)}
    def attempt(accion, ficha, **more):
        base = {**stolen[accion], "nombre": "Ataque", "confirmar": "1"}
        if ficha is not None:
            base["ficha"] = ficha
        else:
            base.pop("ficha")
        return send(base, [png] if accion == "subir" else [], **more)
    forged = []
    for accion in ("subir", "borrar"):
        other = "borrar" if accion == "subir" else "subir"
        ids_ = stolen[accion].get("id", ""), stolen[accion]["visto"]
        forged += [attempt(accion, None)[0], attempt(accion, "0" * 64)[0], attempt(accion, ticket(ctx, "marca", other, "ws-a", *ids_))[0],
                   attempt(accion, ticket(ctx, "marca", accion, "ws-b", *ids_))[0], attempt(accion, ticket(ctx, "baja", "ws-a", *ids_))[0],
                   attempt(accion, ticket(ctx, "marca", accion, "ws-a", id_one, ids_[1]))[0] if accion == "borrar" else 403]
        forged += [attempt(accion, stolen[accion]["ficha"], site=s)[0] for s in ("cross-site", "same-site", "none")]
        forged.append(attempt(accion, stolen[accion]["ficha"], host="evil.test:4987")[0])
    ok("REQ-RPT-019", set(forged) == {403} and library_state() == state,
       "upload and delete without a ticket, with a false one, one of another action, another workspace or another id, from cross-site, same-site or none, or with a foreign Host: 403 and nothing is written")
    methods = [request(ctx, BASE, method=m, extra=SAME_ORIGIN)[0] for m in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")]
    trap = [request(ctx, BASE, "accion=borrar&id=" + id_one, extra=SAME_ORIGIN), request(ctx, "/marcas", extra=SAME_ORIGIN), request(ctx, "/marcas", "accion=borrar&id=" + id_one, extra=SAME_ORIGIN), request(ctx, "/marcas", "volver=/w/ws-a/reporte", extra=SAME_ORIGIN)]
    posted_old = send({**stolen["subir"], "nombre": "Vieja"}, [png], path="/marcas")
    ok("REQ-RPT-009", methods == [405] * 5 and [t[0] for t in trap] == [404] * 4 and posted_old[0] == 405 and library_state() == state
       and request(ctx, BASE, method="POST", body=b"", extra={"Sec-Fetch-Site": "cross-site"})[0] == 403 and safe_back("/marcas") == "/" and safe_back("/marcas?volver=/") == "/",
       "PUT, DELETE, PATCH, HEAD and OPTIONS on the route are 405; GET on it and on /marcas (with or without accion, id or volver) is 404 and writes nothing; POST /marcas is 405; a cross-site POST is 403; safe_back never returns /marcas")
    # the way back: tipo outside the templates is a 400; idioma with CRLF or unknown becomes «en» and no header is injected
    bad_tipo = send({**fresh("subir"), "tipo": "nada", "nombre": "T"}, [png])
    crlf = make("Con CRLF", extra={"idioma": "es\r\nSet-Cookie: a=b"})
    unknown = make("Otro idioma", extra={"idioma": "fr"})
    slashes = make("Con barras", extra={"idioma": "//evil.test/x"})
    crlf_tipo = send({**fresh("subir"), "tipo": "tecnico\r\nX: y", "nombre": "T"}, [png])
    ok("REQ-RPT-019", bad_tipo[0] == crlf_tipo[0] == 400 and slashes[0] == 303 and slashes[1]["location"] == "/w/ws-a/reporte?tipo=tecnico&idioma=en" and crlf[0] == unknown[0] == 303 and "\r" not in str(crlf[1]) and "set-cookie" not in crlf[1]
       and crlf[1]["location"] == unknown[1]["location"] == "/w/ws-a/reporte?tipo=tecnico&idioma=en",
       "the Location is built from the validated workspace, tipo (400 if unknown) and idioma (CRLF or unknown becomes en); there is no volver")
    for leftover in sorted(set(ids()) - set(both)):
        (library / f"{leftover}.json").unlink()
    # 409: another tab deleted or replaced the brand after the form was shown
    shown = fresh("borrar", id_two)
    (library / f"{id_two}.json").write_text(json.dumps({"nombre": "Cambiada en otra pestaña", "logo": saved_two["logo"]}))
    state = library_state()
    stale = send({**shown, "confirmar": "1"})
    in_slot = " ".join(notes(slot(stale[2], "emisor")))
    outside_stale = " ".join(notes(stale[2].replace(slot(stale[2], "emisor"), "")))
    ok("REQ-RPT-072", stale[0] == 409 and "Otra pestaña cambió o borró este logo. No se borró nada." in in_slot and not outside_stale
       and "Cambiada en otra pestaña" in slot(stale[2], "emisor") and library_state() == state,
       "deleting a brand another tab changed is 409 inside the issuer's slot with the current list; nothing is deleted")
    gone_form = fresh("borrar", id_two)
    save_brand(None, id_two, None, None, brand_sha(id_two))
    gone = send({**gone_form, "confirmar": "1"})
    ok("REQ-RPT-072", gone[0] == 409 and id_two not in ids() and "No se borró nada" in " ".join(notes(slot(gone[2], "emisor"))),
       "deleting a brand another tab already deleted is 409 in the slot; nothing comes back")
    # delete: the box is required (422 in the slot), with it the file is gone and the page goes back to the report
    keep = fresh("borrar", id_one)
    no_box = send(keep)
    removed = send({**keep, "confirmar": "1"})
    ok("REQ-RPT-072", no_box[0] == 422 and "casilla de confirmación" in " ".join(notes(slot(no_box[2], "emisor"))) and (library / f"{id_one}.json").exists() is False and removed[0] == 303 and ids() == []
       and removed[1]["location"].startswith("/w/ws-a/reporte?") and (brand_root() / "gekko" / "marcas").is_dir(),
       "delete without the box is 422 in the slot; with it the file is gone and the answer is a 303 to the report")
    # a broken file takes a cap slot: the list offers its delete form (bound to the sha256 of that file), so the operator is never stuck at 16
    (library / f"{id_one}.json").exists()
    for index in range(MARCAS_MAX - 1):
        make(f"M{index}")
    broken_id = "f" * 16
    (library / f"{broken_id}.json").write_text("{}")
    full = make("Dieciséis")
    broken_forms = forms(report()[2], "borrar", broken_id)
    gone_broken = send({**{k: v for k, v in broken_forms[0]["fields"].items() if k != "archivo"}, "confirmar": "1"}) if broken_forms else (0,)
    after_gone = make("Dieciséis")
    ok("REQ-RPT-072", full[0] == 422 and f"{MARCAS_MAX} logos" in " ".join(notes(slot(full[2], "emisor"))) and len(broken_forms) == 1 and gone_broken[0] == 303
       and not (library / f"{broken_id}.json").exists() and after_gone[0] == 303,
       "a readable broken file that fills the sixteenth slot has its own delete form in the list (confirmed, bound to its sha256); once deleted the new brand fits")
    for leftover in library.iterdir():
        leftover.unlink()
    # AC17: no page names /marcas or «Administrar marcas»
    make("Para volver")
    pages_ = [request(ctx, "/", extra=SAME_ORIGIN), report(), request(ctx, "/w/ws-a/", extra=SAME_ORIGIN), request(ctx, "/w/ws-a/galeria", extra=SAME_ORIGIN), request(ctx, "/w/ws-a/reporte", "tipo=ejecutivo&idioma=en", extra=SAME_ORIGIN), request(ctx, "/nope", extra=SAME_ORIGIN)]
    ok("REQ-RPT-058", not any("/marcas" in p[2] or "Administrar marcas" in p[2] for p in pages_),
       "no page (index, workspace, report, gallery, 404) links to /marcas or says «Administrar marcas»")
    for leftover in library.iterdir():
        leftover.unlink()
    # AC4: a link planted in place of a brand is never followed
    victim = tmp / "victima.json"
    victim.write_text("INTACTO")
    save_brand(None, None, {"nombre": "Para el enlace"}, png, "ninguno")
    planted = ids()[0]
    shown_planted = fresh("borrar", planted)
    (library / f"{planted}.json").unlink()
    (library / f"{planted}.json").symlink_to(victim)
    link_state = library_state()
    through_link = send({**shown_planted, "confirmar": "1"})
    link_notes = " ".join(notes(slot(through_link[2], "emisor")))
    ok("REQ-RPT-072", through_link[0] == 409 and victim.read_text() == "INTACTO" and "arréglalo a mano" in link_notes and str(tmp) not in through_link[2] and (library / f"{planted}.json").is_symlink()
       and f"La marca {planted} no es válida" in " ".join(notes(slot(report()[2], "emisor"))) and library_state() == link_state,
       "a link planted where a brand was is a notice in the slot and a 409 on delete; its target is never read or written")
    (library / f"{planted}.json").unlink()
    # the 17th brand
    for n in range(MARCAS_MAX - len(ids())):
        save_brand(None, None, {"nombre": f"Relleno {n}"}, png, "ninguno")
    full = ids()
    state = library_state()
    seventeenth = make("Diecisiete")
    ok("REQ-RPT-072", len(full) == MARCAS_MAX and seventeenth[0] == 422 and str(MARCAS_MAX) in " ".join(notes(slot(seventeenth[2], "emisor"))) and library_state() == state,
       "the 17th brand is 422 inside the slot without writing anything")
    os.environ["XDG_CONFIG_HOME"] = outer_library
