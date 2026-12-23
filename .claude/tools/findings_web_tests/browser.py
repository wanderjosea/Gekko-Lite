"""Browser fixtures for the pinned page script."""
from __future__ import annotations

import html
import re
from functools import partial
from pathlib import Path
from unittest import mock

from findings_fixtures import selftest_jpeg
from findings_web_pkg.core import Ctx, MAX_BODY

from .markup import form_with, forms_of
from .support import SAME_ORIGIN, make_workspace, request, urlencode_seq


# The prefix of the node harnesses that run PAGE_JS against a stub DOM (REQ-RPT-038, REQ-RPT-103): `L` collects the document listeners by event name.
NODE_DOM_STUB = ("const L={};const mk=(a)=>({a,getAttribute:n=>a[n],hasAttribute:()=>false,setAttribute(n,v){a[n]=v},closest(){return this},matches(){return true}});"
                 "global.location={hash:'',search:'',pathname:'/w/U/f/1'};global.addEventListener=()=>{};global.sessionStorage={getItem:()=>null,setItem(){}};"
                 "global.document={querySelectorAll:()=>[],querySelector:()=>null,getElementById:()=>null,addEventListener:(t,f)=>{(L[t]=L[t]||[]).push(f)}};")


def expected_page_view(label: str) -> str:
    group = label.split()[0]
    if group in ("reporte", "borrador"):
        return "report"
    return "base" if group in ("lista", "galeria") else "detail"


def page_script_responses(tmp: Path, theme: str = "", bar: str = "") -> tuple[dict, dict]:
    urlencode = urlencode_seq  # a list is many pairs (the section `orden`)
    """The responses of spec 025 AC1 (the four pages, GET and seeded rejections) and AC2 (everything else), each by label."""
    root = tmp / "pgs"
    base = {"title": "t", "severity": "high", "target": "x", "evidence": {"command": "c"}, "status": "confirmed", "corroboration": "sig"}
    ws_dir = make_workspace(root, "U", [{"id": "F-1", **base}, {"id": "F-2", **base, "status": "triaged", "corroboration": ""},
                                        {"id": "F-3", **base, "retest": "VIEJO", "blocker": "bloq"}, {"id": "F-4", **base, "status": "remediated", "retest": "nota"}])
    (root / ".gekko-state").mkdir()
    (root / ".gekko-state" / "env").write_text('export GEKKO_LLM_URL="http://127.0.0.1:9/v1"\nexport GEKKO_PROVIDER_KEY="synthetic-key"\nexport GEKKO_PROVIDER="provider"\n')
    ctx = Ctx(root, 4991, True)
    cookie = "; ".join(x for x in (f"gekko_tema={theme}" if theme in ("claro", "oscuro") else "", f"gekko_barra={bar}" if bar in ("abierta", "plegada") else "") if x)

    request = partial(browser_request, ctx, cookie)

    def post_gallery_parts(parts):
        body = b"".join(f'--XB\r\nContent-Disposition: form-data; name="{n}"{f"; filename={chr(34)}{v[0]}{chr(34)}" if isinstance(v, tuple) else ""}\r\n\r\n'.encode()
                        + (v[1] if isinstance(v, tuple) else v.encode()) + b"\r\n" for n, v in parts)
        return request("/w/U/galeria", method="POST", body=body + b"--XB--\r\n", extra={"Content-Type": "multipart/form-data; boundary=XB"})

    pages, quiet = {}, {}
    first = form_with(request("/w/U/f/1")[2], "/comentario")["fields"]
    request("/w/U/f/1/comentario", method="POST", body=urlencode({**first, "texto": "uno"}).encode())
    comment_id = re.search(r"comentario=(C-[0-9a-f]{16})", request("/w/U/f/1")[2]).group(1)
    pages["lista"] = request("/w/U/")
    pages["detalle"] = request("/w/U/f/1")
    pages["editar"] = request("/w/U/f/1", "editar=1")
    pages["salida"] = request("/w/U/f/1", "salida=1")
    pages["comentario"] = request("/w/U/f/1", f"comentario={comment_id}")
    pages["detalle 2"], pages["detalle 3"], pages["detalle 4"] = request("/w/U/f/2"), request("/w/U/f/3"), request("/w/U/f/4")
    pages["galeria"] = request("/w/U/galeria")
    pages["reporte"] = request("/w/U/reporte")
    state_old = form_with(pages["detalle"][2], "/estado")["fields"]
    edit_old = form_with(pages["editar"][2], "/editar")["fields"]
    comment_old = next(f for f in forms_of(pages["detalle"][2]).forms if f["action"].endswith("/comentario") and f["fields"].get("accion") == "agregar")["fields"]
    chat_form = form_with(pages["detalle"][2], "/chat")["fields"]
    draft = form_with(pages["reporte"][2], "/reporte/borrador")["fields"]
    gallery_ticket = form_with(pages["galeria"][2], "/galeria")["fields"]["ficha"]
    two = form_with(request("/w/U/f/2")[2], "/estado")["fields"]
    pages["estado 422"] = request("/w/U/f/2/estado", method="POST", body=urlencode({**two, "estado": "confirmed", "corroboracion": ""}).encode())
    pages["edicion 422"] = request("/w/U/f/1/editar", method="POST", body=urlencode({**edit_old, "cwe": "nope", "accion": "guardar"}).encode())
    pages["edicion calcular"] = request("/w/U/f/1/editar", method="POST", body=urlencode({**edit_old, "accion": "calcular"}).encode())
    pages["comentario 422"] = request("/w/U/f/1/comentario", method="POST", body=urlencode({**comment_old, "texto": "  "}).encode())
    pages["galeria 422"] = post_gallery_parts([("ficha", gallery_ticket)])
    pages["borrador previa"] = request("/w/U/reporte/borrador", method="POST", body=urlencode({**draft, "resumen": "cambiado", "accion": "previsualizar"}).encode())
    pages["borrador 422"] = request("/w/U/reporte/borrador", method="POST", body=urlencode({**draft, "resumen": "x" * 5000, "accion": "guardar"}).encode())
    saved = request("/w/U/reporte/borrador", method="POST", body=urlencode({**draft, "resumen": "guardado", "accion": "guardar"}).encode())
    pages["borrador 409"] = request("/w/U/reporte/borrador", method="POST", body=urlencode({**draft, "resumen": "otra pestaña", "accion": "guardar"}).encode())
    pages["reporte guardado"] = request("/w/U/reporte")
    upload = post_gallery_parts([("ficha", gallery_ticket), ("archivo", ("a.jpg", selftest_jpeg(63, 63)))])
    image = re.search(r'src="(/w/U/galeria/[0-9a-f]{64}\.jpg)"', request("/w/U/galeria")[2])
    quiet["imagen"] = request(image.group(1)) if image else (0, {}, "")
    changed = request("/w/U/f/1/estado", method="POST", body=urlencode({**state_old, "estado": "triaged"}).encode())
    pages["estado 409"] = request("/w/U/f/1/estado", method="POST", body=urlencode({**state_old, "estado": "triaged"}).encode())
    pages["edicion 409"] = request("/w/U/f/1/editar", method="POST", body=urlencode({**edit_old, "cwe": "CWE-79", "accion": "guardar"}).encode())
    fresh = form_with(request("/w/U/f/1")[2], "/chat")["fields"]
    with ctx.chat_busy:
        pages["chat 409"] = request("/w/U/f/1/chat", method="POST", body=urlencode({**fresh, "pregunta": "hola"}).encode())
    (ws_dir / "evidencia" / "galeria.jsonl").write_text("not json\n")
    pages["galeria 409"] = post_gallery_parts([("ficha", gallery_ticket), ("archivo", ("b.jpg", selftest_jpeg(31, 31)))])
    pages["comentario 409"] = request("/w/U/f/1/comentario", method="POST", body=urlencode({**comment_old, "texto": "hola", "elegir": "a" * 64}).encode())
    pages["chat 502"] = request("/w/U/f/1/chat", method="POST", body=urlencode({**fresh, "pregunta": "hola"}).encode())  # the Provider at :9 refuses
    delete = next(f for f in forms_of(pages["detalle"][2]).forms if f["fields"].get("accion") == "borrar")["fields"]
    edit_comment = next(f for f in forms_of(pages["comentario"][2]).forms if f["fields"].get("accion") == "editar")["fields"]
    edited = request("/w/U/f/1/comentario", method="POST", body=urlencode({**edit_comment, "texto": "dos"}).encode())
    pages["comentario borrar 409"] = request("/w/U/f/1/comentario", method="POST", body=urlencode(delete).encode())
    quiet["indice"] = request("/")
    quiet["404"] = request("/w/U/f/99")
    quiet["404 ruta"] = request("/nope")
    quiet["404 workspace"] = request("/w/zz/")
    quiet["413"] = request("/w/U/f/1/estado", method="POST", body=b"x" * (MAX_BODY + 1))
    quiet["actualizacion"] = request("/actualizar", method="POST", body=b"")
    quiet["cuerpo roto"] = request("/w/U/f/1/estado", method="POST", body=b"\xff")
    downloads = re.findall(r'href="(/w/U/reporte\.(?:md|html|imprimir)\?[^"]+)"', pages["reporte"][2])
    for href in downloads:
        quiet[href.split("?")[0].rsplit(".", 1)[1]] = request(html.unescape(href).split("?")[0], html.unescape(href).split("?", 1)[1])
    dp_hits = []
    def fail_detail(*args, **kwargs):
        dp_hits.append(True)
        raise RuntimeError("cannot render")
    with mock.patch("findings_web_pkg.findings_views.detail_page", fail_detail):
        quiet["fila anomala"] = request("/w/U/f/2")
    assert dp_hits, "centinela R1: detail_page fault injection nunca se disparó en selftest_no_js_fixes"
    assert changed[0] == 303 and upload[0] == 303 and saved[0] == 303 and edited[0] == 303 and len(downloads) == 3, (changed[0], upload[0], saved[0], edited[0], downloads)
    assert pages["chat 502"][0] == 502 and quiet["404 ruta"][0] == quiet["404 workspace"][0] == 404, (pages["chat 502"][0], quiet["404 ruta"][0], quiet["404 workspace"][0])
    return pages, quiet


JARGON_064 = ("fetch", "fragmento", "sha", "JSON", "HTTP", "REQ-", "CSP", "ficha")  # spec 064a T6: the words the new texts must not use; compared like JARGON11 (064b reuses it)


def browser_request(ctx, cookie, path, query="", method="GET", body=b"", extra=None):
    headers = {**SAME_ORIGIN, **({"Cookie": cookie} if cookie else {}), **(extra or {})}
    return request(ctx, path, query, method, body, headers)
