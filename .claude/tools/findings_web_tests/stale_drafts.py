"""Drafts opened before their local template changed."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from findings import TEMPLATES_DIR, section_keys
from findings_web_pkg.core import Ctx

from .markup import form_with, visible_text
from .support import SAME_ORIGIN, make_workspace, request


def selftest_stale_drafts(ok, tmp: Path) -> None:
    """A local template that changes, or whose pinned copy is lost, while a draft is open (REQ-RPT-048, REQ-RPT-105)."""
    with mock.patch.dict(os.environ):
        _stale_drafts(ok, tmp)


def _stale_drafts(ok, tmp: Path) -> None:
    root = tmp / "raiz-t10"
    ctx = Ctx(root, 4991, True)
    base = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    CT8 = {"Content-Type": "application/x-www-form-urlencoded"}
    # --- T10: P-10 (texto huérfano al cambiar la plantilla) e IA2 (el `orden` con la copia ausente o mala) ---
    xdg10 = tmp / "xdg-063b-t10"
    pl10 = xdg10 / "gekko" / "plantillas"
    pl10.mkdir(parents=True)
    os.environ["XDG_CONFIG_HOME"] = str(xdg10)
    AVISO_ORDEN10 = '<div class="notice" role="status"><p>El orden guardado de las secciones no coincide con la plantilla actual: se muestra el orden de la plantilla.</p></div>'
    FRASE_P10 = "La plantilla cambió después de abrir esta página y ya no tiene un campo en el que escribiste. No se guardó nada. Copia el texto de abajo antes de seguir."
    datos_a10 = {**base, "etiqueta": "Local A10", "borrador": list(base["borrador"]) + ["x_nota"],
                 "secciones": list(base["secciones"]) + [{"titulo": {"es": "Nota", "en": "Note"}, "prosa": "x_nota"}]}
    (pl10 / "loca10.json").write_text(json.dumps(datos_a10, ensure_ascii=False), encoding="utf-8")
    ws10 = make_workspace(root, "ws10", [{"id": "F-T10", "title": "CENTINELA-T10", "severity": "high", "status": "confirmed", "corroboration": "señal", "target": "lab"}])
    dir_bor10 = ws10 / ".gekko-web" / "borradores"
    st_pa10, _, pagina_a10 = request(ctx, "/w/ws10/reporte", "tipo=loca10")
    campos_a10 = form_with(pagina_a10, "/reporte/borrador")["fields"]
    datos_b10 = {k: v for k, v in datos_a10.items() if k != "secciones"}
    datos_b10["borrador"] = [k for k in datos_a10["borrador"] if k != "x_nota"]
    datos_b10["secciones"] = list(base["secciones"])
    def _post_b10(campos, extra=None):
        return request(ctx, "/w/ws10/reporte/borrador", method="POST",
                       body=urlencode({**campos, **(extra or {})}, doseq=True).encode(), extra={**SAME_ORIGIN, "Content-Type": "application/x-www-form-urlencoded"})
    (pl10 / "loca10.json").write_text(json.dumps(datos_b10, ensure_ascii=False), encoding="utf-8")
    acciones_p10 = ({"accion": "guardar"}, {"accion": "previsualizar"}, {"mover": "alcance:arriba"}, {"usar_papel": "carta"},
                    {"usar_vista": "md"}, {"usar_artefactos": "ocultar"}, {"usar_logo": "ocultar"}, {"elegir": ""})
    fallan_p10 = []
    for acc_p10 in acciones_p10:
        st_p10, _, cuerpo_p10 = _post_b10(campos_a10, {**acc_p10, "x_nota": "<b>texto</b> huérfano"})
        mal_p10 = []
        if st_p10 != 409 or FRASE_P10 not in cuerpo_p10:
            mal_p10.append(f"status {st_p10}")
        if '<div class="notice"><label class="edit-field">Campo propio<textarea readonly rows="4">&lt;b&gt;texto&lt;/b&gt; huérfano</textarea></label></div>' not in cuerpo_p10:
            mal_p10.append("sin textarea")
        m_t10 = re.search(r'<textarea[^>]*>&lt;b&gt;texto&lt;/b&gt; huérfano</textarea>', cuerpo_p10)
        if not m_t10 or re.search(r'\s(form|name)=', m_t10.group(0)[:m_t10.group(0).index(">")]):
            mal_p10.append("textarea con form/name")
        if not re.search(r'</p><div class="notice"><label class="edit-field">', cuerpo_p10) or '<div class="editor-body">' not in cuerpo_p10:
            mal_p10.append("aviso mal colocado")
        if "x_nota" in visible_text(cuerpo_p10):
            mal_p10.append("la clave se ve")
        if dir_bor10.exists() and any(dir_bor10.glob("*.json")):
            mal_p10.append("escribió borrador")
        if mal_p10:
            fallan_p10.append((tuple(acc_p10.items()), mal_p10))
    datos_c10 = json.loads(json.dumps(datos_b10))
    datos_c10["borrador"] = [k for k in datos_b10["borrador"] if k != "cliente"]
    (pl10 / "loca10.json").write_text(json.dumps(datos_c10, ensure_ascii=False), encoding="utf-8")
    st_cli, _, cuerpo_cli = _post_b10(campos_a10, {"accion": "guardar", "cliente": "Cliente huérfano"})
    ok("REQ-RPT-048", not fallan_p10,
       f"P-10: con x_nota huérfano, las ocho acciones dan 409 con la frase, el <textarea readonly> con el texto escapado y el rótulo «Campo propio», sin `form` ni `name`, sin escribir nada ({fallan_p10[:2]})")
    ok("REQ-RPT-048", st_cli == 409 and "Cliente huérfano" in cuerpo_cli and '<div class="notice"><label class="edit-field">Cliente<textarea readonly rows="4">Cliente huérfano</textarea></label></div>' in cuerpo_cli,
       "P-10 también con un campo de portada: rótulo «Cliente», mismo aviso hijo directo")
    st_tb5, _, cuerpo_tb5 = _post_b10(campos_a10, {"accion": "guardar", "x_nota": "va antes", "tamano-nope": "grande"})
    ok("REQ-RPT-048", st_tb5 == 409 and FRASE_P10 in cuerpo_tb5 and "va antes" in cuerpo_tb5,
       "TB5: texto huérfano + tamaño de captura inválido da el 409 de P-10, no el 422 del tamaño")
    st_crlf, _, cuerpo_crlf = _post_b10(campos_a10, {"accion": "guardar", "x_nota": "uno\r\ndos"})
    ok("REQ-RPT-048", st_crlf == 409 and "uno\ndos" in cuerpo_crlf and "\ufffd" not in cuerpo_crlf,
       "TB5: el huérfano de dos líneas con `\\r\\n` sale con `\\n` y sin «\ufffd»")
    # actualizar conserva su 422 de la 063a (el borrador con texto que la vigente no admite)
    (pl10 / "loca10.json").write_text(json.dumps(datos_a10, ensure_ascii=False), encoding="utf-8")
    st_sal10, _, _ = _post_b10(campos_a10, {"accion": "guardar", "x_nota": "guardado antes"})
    (pl10 / "loca10.json").write_text(json.dumps(datos_b10, ensure_ascii=False), encoding="utf-8")
    st_act10, _, cuerpo_act10 = _post_b10(form_with(request(ctx, "/w/ws10/reporte", "tipo=loca10")[2], "/reporte/borrador")["fields"], {"accion": "actualizar"})
    ok("REQ-RPT-048", st_sal10 == 303 and st_act10 == 422 and FRASE_P10 not in cuerpo_act10,
       "actualizar con un campo que la vigente no tiene sigue dando su 422 de la 063a, no el 409 de P-10")

    datos_p10 = {**base, "etiqueta": "Copia 10"}
    (pl10 / "copi10.json").write_text(json.dumps(datos_p10, ensure_ascii=False), encoding="utf-8")
    ws11 = make_workspace(root, "ws11", [{"id": "F-T11", "title": "orden", "severity": "low", "status": "confirmed", "corroboration": "señal", "target": "lab"}])
    dir_bor11 = ws11 / ".gekko-web" / "borradores"
    campos_p10 = form_with(request(ctx, "/w/ws11/reporte", "tipo=copi10")[2], "/reporte/borrador")["fields"]
    st_fix10, _, _ = request(ctx, "/w/ws11/reporte/borrador", method="POST", body=urlencode({**campos_p10, "accion": "guardar"}, doseq=True).encode(), extra={**SAME_ORIGIN, **CT8})
    fich_bor11 = dir_bor11 / "copi10.json"
    orden_rev10 = list(reversed(section_keys(datos_p10)))
    def _plantar_orden10(valor, quitar=False):
        doc10 = json.loads(fich_bor11.read_text(encoding="utf-8"))
        if quitar:
            doc10.pop("orden", None)
        else:
            doc10["orden"] = valor
        fich_bor11.write_text(json.dumps(doc10, ensure_ascii=False), encoding="utf-8")
    fijada10 = xdg10 / "gekko" / "plantillas-fijadas"
    orden_ia2 = []
    copia_ia2 = sorted(fijada10.glob("copi10-*.json")) if fijada10.exists() else []
    if st_fix10 == 303 and copia_ia2:
        copia_ia2[0].unlink()
        _plantar_orden10(orden_rev10)
        st_ia2a, _, pag_ia2a = request(ctx, "/w/ws11/reporte", "tipo=copi10")
        orden_pag10 = re.findall(r'name="orden" value="([^"]*)"', pag_ia2a)
        orden_ia2.append(orden_pag10 == orden_rev10)
        st_upd10, _, _ = request(ctx, "/w/ws11/reporte/borrador", method="POST",
                                 body=urlencode(form_with(pag_ia2a, "/reporte/borrador")["fields"] | {"accion": "actualizar"}, doseq=True).encode(), extra={**SAME_ORIGIN, **CT8})
        orden_ia2.append(st_upd10 == 303 and json.loads(fich_bor11.read_text(encoding="utf-8")).get("orden") == orden_rev10)
        copia_ia2[0].write_bytes(b'{"etiqueta": "mala"}')
        st_ia2b, _, pag_ia2b = request(ctx, "/w/ws11/reporte", "tipo=copi10")
        orden_pag10b = re.findall(r'name="orden" value="([^"]*)"', pag_ia2b)
        orden_ia2.append(st_ia2b == 200 and orden_pag10b == orden_rev10)
        st_bloq10, _, _ = request(ctx, "/w/ws11/reporte/borrador", method="POST",
                                  body=urlencode(form_with(pag_ia2b, "/reporte/borrador")["fields"] | {"accion": "guardar"}, doseq=True).encode(), extra={**SAME_ORIGIN, **CT8})
        orden_ia2.append(st_bloq10 == 409)
        copia_ia2[0].unlink()
    ok("REQ-RPT-105", st_fix10 == 303 and len(orden_ia2) == 4 and all(orden_ia2),
       f"IA2 rojo→verde: con la copia ausente la página muestra el `orden` guardado y «Usar la versión actual» lo conserva; con la copia mala también se muestra y las escrituras siguen bloqueadas ({orden_ia2})")
    casos_ord10 = [("clave ajena", orden_rev10[:-1] + ["seccion_que_no_existe"]), ("repetida", orden_rev10[:-1] + [orden_rev10[0]]),
                   ("no es lista", "x"), ("nulo", None), ("listas dentro", [["a"]]), ("dict dentro", [{}])]
    fallan_ord10 = []
    for describe10, valor10 in casos_ord10:
        _plantar_orden10(valor10)
        st_ord10, _, pag_ord10 = request(ctx, "/w/ws11/reporte", "tipo=copi10")
        orden_ok10 = re.findall(r'name="orden" value="([^"]*)"', pag_ord10)
        mal10 = []
        if st_ord10 != 200 or '<form id="borrador"' not in pag_ord10:
            mal10.append(f"status {st_ord10}")
        if orden_ok10 != section_keys(datos_p10):
            mal10.append("orden no es el de la plantilla")
        if AVISO_ORDEN10 not in pag_ord10:
            mal10.append("sin AVISO_ORDEN")
        if mal10:
            fallan_ord10.append((describe10, mal10))
    _plantar_orden10(None, quitar=True)
    st_ctl10, _, pag_ctl10 = request(ctx, "/w/ws11/reporte", "tipo=copi10")
    _plantar_orden10(orden_rev10)
    doc_mal11 = json.loads(fich_bor11.read_text(encoding="utf-8"))
    doc_mal11["subtitulo"] = "S" * 300
    fich_bor11.write_text(json.dumps(doc_mal11, ensure_ascii=False), encoding="utf-8")
    st_ib1, _, pag_ib1 = request(ctx, "/w/ws11/reporte", "tipo=copi10")
    ok("REQ-RPT-105", not fallan_ord10 and st_ctl10 == 200 and AVISO_ORDEN10 not in pag_ctl10 and AVISO_ORDEN10 not in pag_ib1,
       f"los seis `orden` inválidos dan 200 con el orden de la plantilla y AVISO_ORDEN; sin `orden` no lo muestra; con `orden` válido y un texto inválido tampoco (IB1) ({fallan_ord10[:2]})")
