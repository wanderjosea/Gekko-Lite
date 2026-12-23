"""Template editor submissions, stale drafts and visible messages."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shutil
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from findings import brand_root, section_keys
from findings_web import make_server
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.core import PLANTILLA_MAX_BODY, esc, ticket

from .markup import form_with, visible_text
from .processes import form_post_status, running_server
from .support import SAME_ORIGIN, make_workspace, request
from .template_fixtures import prefijo_ok


def check_template_edits(ok, tmp, ctx, base, post5, ejec) -> None:
    root = ctx.root
    xdg5 = brand_root()
    pl5x = xdg5 / "gekko" / "plantillas"
    # --- T8: los POST del editor, los errores y el 409 ---
    from urllib.parse import urlencode as _ue8
    from findings_pkg.branding import TEMPLATE_MAX_BYTES as _TMAX8, load_templates as _lt8, template_bytes as _tb8x
    import findings_web_pkg.plantillas_views as _pvt8
    for resto8 in pl5x.glob("llena*.json"):
        os.remove(resto8)  # fixture: aire bajo el tope para los archivos de T8
    (pl5x / "ed63b.json").write_text(json.dumps({**ejec, "etiqueta": "Ed 063B"}, ensure_ascii=False), encoding="utf-8")
    CT8 = {"Content-Type": "application/x-www-form-urlencoded"}
    def _cuerpo8(cas):
        return _ue8({k: (v if len(v) > 1 else v[0]) for k, v in cas.items()}, doseq=True).encode()
    def _foto8(nom="ed63b"):
        return _lt8(ctx.templates)[0][nom]
    def _cas8(nom="ed63b"):
        e8 = _foto8(nom)
        return e8, {k: list(v) for k, v in _pvt8.editor_fields(e8.datos).items()}
    def _envio8(nom, cas, acc, extra=None, pref=""):
        e8, _ = _cas8(nom)
        return request(ctx, f"{pref}/plantillas/editar/{nom}",
                       method="POST", body=_cuerpo8({**cas, **acc, "visto": e8.sha256, "ficha": ticket(ctx, "plantilla", nom, e8.sha256)}),
                       extra={**SAME_ORIGIN, **CT8, **(extra or {})})
    def _bytes8():
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(pl5x.glob("*.json"))}

    acciones8 = ({"accion": "guardar"}, {"accion": "previsualizar"}, {"mover": "2:arriba"}, {"agregar": "1"}, {"quitar": "2"}, {"aplicar": "1"}, {"soltar": "1"})
    negs8: list = []
    for pref8 in ("", "/w/ws63b"):
        for acc8 in acciones8:
            e8, cas8 = _cas8()
            variantes8 = [
                (403, {"Host": "evil.example"}, {**cas8, **acc8, "visto": e8.sha256, "ficha": ticket(ctx, "plantilla", "ed63b", e8.sha256)}),
                (403, {"Sec-Fetch-Site": "cross-site"}, {**cas8, **acc8, "visto": e8.sha256, "ficha": ticket(ctx, "plantilla", "ed63b", e8.sha256)}),
                (400, None, None),  # utf8 roto, cuerpo crudo
                (400, None, {**cas8, **acc8, "visto": e8.sha256}),  # ficha ausente
                (403, None, {**cas8, **acc8, "visto": e8.sha256, "ficha": "0" * 64}),
                (403, None, {**cas8, **acc8, "visto": e8.sha256, "ficha": ticket(ctx, "plantilla-crear", "ninguno")}),
                (400, None, {**cas8, **acc8, "accion": "guardar", "agregar": "1", "visto": e8.sha256, "ficha": ticket(ctx, "plantilla", "ed63b", e8.sha256)}),  # dos botones
                (400, None, {**cas8, **acc8, "etiqueta": ["uno", "dos"], "visto": e8.sha256, "ficha": ticket(ctx, "plantilla", "ed63b", e8.sha256)}),  # campo repetido
            ]
            for esperado8, extra8, campos8 in variantes8:
                antes8 = _bytes8()
                if campos8 is None:
                    st8, _, _ = request(ctx, f"{pref8}/plantillas/editar/ed63b", method="POST", body=b"visto=\xff&ficha=x&filas=1&" + _ue8(acc8).encode(), extra={**SAME_ORIGIN, **CT8})
                else:
                    st8, _, _ = request(ctx, f"{pref8}/plantillas/editar/ed63b", method="POST", body=_cuerpo8(campos8), extra={**SAME_ORIGIN, **CT8, **(extra8 or {})})
                if st8 != esperado8 or _bytes8() != antes8:
                    negs8.append((pref8, tuple(acc8.items()), esperado8, st8))
    httpd8 = make_server(root, 0)
    with running_server(httpd8):
        for pref8 in ("", "/w/ws63b"):
            if form_post_status(httpd8.server_address[1], f"{pref8}/plantillas/editar/ed63b", b"relleno=" + b"a" * (PLANTILLA_MAX_BODY + 1)) != 413:
                negs8.append((pref8, "cuerpo real sobre PLANTILLA_MAX_BODY"))
    ok("REQ-RPT-019", not negs8,
       f"editar, con y sin prefijo, en los seis botones: Host ajeno 403, cross-site 403, cuerpo real sobre el tope 413, UTF-8 roto 400, ficha ausente 400, ficha falsa y la de crear 403, dos botones y un campo repetido 400; nada escrito ({len(negs8)} fallos: {negs8[:3]})")

    # IF1 (T16): el parse estricto también con los escapes de porcentaje (rojo primero)
    e8ff, cas8ff = _cas8()
    cas8ff.pop("titulo-es-1", None)
    antes_ff8 = _bytes8()
    st_ff8, _, cue_ff8 = request(ctx, "/plantillas/editar/ed63b", method="POST",
        body=_cuerpo8({**cas8ff, "accion": "guardar", "visto": e8ff.sha256, "ficha": ticket(ctx, "plantilla", "ed63b", e8ff.sha256)}) + b"&titulo-es-1=Hola%FF",
        extra={**SAME_ORIGIN, **CT8})
    st_ffc, _, _ = request(ctx, "/plantillas/crear", method="POST",
        body=b"base=tecnico&nombre=x%FF&ficha=" + ticket(ctx, "plantilla-crear", "ninguno").encode(),
        extra={**SAME_ORIGIN, **CT8})
    ok("REQ-RPT-019", st_ff8 == 400 and st_ffc == 400 and _bytes8() == antes_ff8 and "\ufffd" not in cue_ff8,
       "IF1: el parse de los POST es estricto también con los escapes: %FF en el cuerpo del editor da 400 sin escribir y sin reflejar el reemplazo, igual que en crear (la misma llamada que `post_draft`)")

    e8, cas8 = _cas8()
    st_63b1, _, cuerpo_63b1 = _envio8("ed63b", {**cas8, "etiqueta": ["@mala"]}, {"accion": "guardar"})
    st_vieja, _, cuerpo_vieja = request(ctx, "/plantillas/editar/ed63b", method="POST",
                                        body=_cuerpo8({**cas8, "etiqueta": ["@mala"], "accion": "guardar", "visto": "0" * 64, "ficha": ticket(ctx, "plantilla", "ed63b", "0" * 64)}), extra={**SAME_ORIGIN, **CT8})
    ok("REQ-RPT-104", st_vieja == 409 and "Otra pestaña cambió esta plantilla" in cuerpo_vieja and "No se guardó nada; si guardas de nuevo" in cuerpo_vieja,
       "63B-1: huella vieja más un valor inválido da 409 con el aviso de la otra pestaña, no 422")

    e8, cas8 = _cas8()
    antes_json8 = json.loads((pl5x / "ed63b.json").read_text(encoding="utf-8"))
    st_ok8, hd_ok8, _ = _envio8("ed63b", cas8, {"accion": "guardar"})
    tras_json8 = json.loads((pl5x / "ed63b.json").read_text(encoding="utf-8"))
    st_ok8w, hd_ok8w, _ = _envio8("ed63b", cas8, {"accion": "guardar"}, pref="/w/ws63b")
    ok("REQ-RPT-104", st_ok8 == 303 and hd_ok8.get("location") == "/plantillas/editar/ed63b" and tras_json8 == antes_json8
       and st_ok8w == 303 and hd_ok8w.get("location") == "/w/ws63b/plantillas/editar/ed63b",
       "AC3 por HTTP: guardar lo que el formulario enviaría deja el archivo igual (json) y el 303 lleva el prefijo")
    ok("REQ-RPT-104", all(_envio8("ed63b", {**cas8, "idioma": value}, {"accion": "previsualizar"})[0] == 400
                          for value in ("otro", ["es", "en"])),
       "the editor rejects unknown and repeated preview languages")

    f8 = _pvt8
    casos_err8 = [
        ("etiqueta inválida", {"etiqueta": ["veinticinco caracteres exactos!!"]}, f8.F_ETIQUETA, "error-etiqueta", "identidad"),
        ("título de sección largo", {"titulo-es-1": ["T" * 81]}, f8.F_LABEL80, "error-titulo-es-1", "secciones"),
        ("portada en dos líneas", {"es-titulo": ["dos líneas\nsin querer"]}, f8.F_LINEA, "error-es-titulo", "textos"),
        ("rótulo inválido", {"es-rotulo-cliente": ["@Cliente"]}, f8.F_LABEL80, "error-es-rotulo-cliente", "textos"),
        ("nombre de severidad inválido", {"en-conteo-critical": ["crit@"]}, f8.F_LABEL80, "error-en-conteo-critical", "textos"),
        ("color inválido", {"paleta": ["propio"], "color-numeros": ["#12"]}, "Elige un color válido.", "error-color-numeros", "colores"),
        ("contraste truncado", {"paleta": ["propio"], "color-numeros": ["#777777"]}, "contraste 4,4:1", "error-color-numeros", "colores"),
        ("página repetida", {"encabezado-der": ["pagina"]}, f8.F_PAGINA, "error-pie-der", "running"),
        ("sin hallazgos", {"tipo-4": ["texto"], "tipo-dibujado-4": ["hallazgos"]}, f8.F_HALLAZGOS, "error-secciones", "secciones"),
        ("ficha corta con campo ajeno", {"campos-4": ["corroboration"]}, f8.F_CORTA, "error-campos-4", "secciones"),
        ("etiqueta repetida", {"etiqueta": ["Mk 063B"]}, "Ya existe una plantilla con el nombre visible «Mk 063B». Elige otro.", "error-etiqueta", "identidad"),
    ]
    fallan8 = []
    for describe8, cambio8, frase8, aid8, bloque8 in casos_err8:
        e8, cas8 = _cas8()
        st_err8, _, cuerpo_err8 = _envio8("ed63b", {**cas8, **cambio8}, {"accion": "guardar"})
        preview8 = cuerpo_err8.split('id="vista-previa"', 1)[-1]
        mal8 = []
        if st_err8 != 422:
            mal8.append(f"status {st_err8}")
        if frase8 not in cuerpo_err8:
            mal8.append("sin frase")
        if f'aria-describedby="{aid8}"' not in cuerpo_err8:
            mal8.append("sin aria-describedby")
        if f'<p class="campo-error" id="{aid8}">' not in cuerpo_err8:
            mal8.append("sin párrafo")
        if f'<details class="bloque" id="{bloque8}" open' not in cuerpo_err8:
            mal8.append(f"bloque {bloque8} cerrado")
        if not re.search(r'<div class="editor-body"><div class="notice" role="alert">', cuerpo_err8):
            mal8.append("resumen no es hijo directo")
        if "No se guardó nada." not in cuerpo_err8:
            mal8.append("sin cierre de guardado")
        if json.loads((pl5x / "ed63b.json").read_text(encoding="utf-8")) != e8.datos:
            mal8.append("escribió")
        if mal8:
            fallan8.append((describe8, mal8))
    e8, cas8 = _cas8()
    subtitulo_viejo8 = e8.datos["textos"]["es"]["subtitulo"]
    st_pre8, _, cuerpo_pre8 = _envio8("ed63b", {**cas8, "es-subtitulo": ["S" * 90]}, {"accion": "previsualizar"})
    preview_pre8 = cuerpo_pre8.split('id="vista-previa"', 1)[-1]
    vista_guardada_ok8 = (st_pre8 == 422 and subtitulo_viejo8 in preview_pre8 and "S" * 90 not in preview_pre8
                          and "La vista previa muestra la versión guardada." in cuerpo_pre8)
    ok("REQ-RPT-104", not fallan8 and vista_guardada_ok8,
       f"cada error de la lista: 422 con su frase, aria-invalid/aria-describedby, bloque abierto, resumen hijo directo y nada escrito; con errores la vista previa es la guardada ({fallan8[:3]})")

    e8, cas8 = _cas8()
    cas_extra8 = {k: list(v) for k, v in cas8.items()}
    filas_actuales8 = int(cas_extra8["filas"][0])
    propias_objetivo8 = [i for i in range(1, filas_actuales8 + 1) if cas_extra8.get(f"tipo-{i}", [""])[0] == "texto"]
    extras_filas8 = []
    for i_extra in range(filas_actuales8 + 1, filas_actuales8 + 4):
        cas_extra8[f"tipo-{i_extra}"], cas_extra8[f"tipo-dibujado-{i_extra}"] = ["texto"], ["texto"]
        cas_extra8[f"texto-{i_extra}"], cas_extra8[f"titulo-es-{i_extra}"], cas_extra8[f"titulo-en-{i_extra}"] = ["propio"], [f"Extra {i_extra}"], [f"Extra {i_extra}"]
        extras_filas8.append(i_extra)
    todas8 = propias_objetivo8 + extras_filas8
    k_propio8 = iter([f"x_p{i}" for i in range(1, 8)])
    for i8 in todas8:
        cas_extra8[f"texto-{i8}"] = ["propio"]
        cas_extra8[f"campo-{i8}"] = [next(k_propio8)]
    cas_extra8["filas"] = [str(filas_actuales8 + 3)]
    e8b, _ = _cas8()
    st_max8, _, cuerpo_max8 = _envio8("ed63b", cas_extra8, {"accion": "guardar"})
    ok("REQ-RPT-104", st_max8 == 422 and "Como máximo 6 campos propios" in cuerpo_max8 and '<p class="campo-error" id="error-campo-9">' in cuerpo_max8 and '<li class="fila" id="fila-9" data-fila><input type="hidden" name="fila" value="9"><details open' in cuerpo_max8,
       "más de EXTRA_MAX campos propios: 422 con la frase, la fila que pasa el tope abierta")

    e8, cas8 = _cas8()
    antes_filas8 = (pl5x / "ed63b.json").read_bytes()
    st_mv, _, cuerpo_mv = _envio8("ed63b", cas8, {"mover": "2:arriba"})
    st_ag, _, cuerpo_ag = _envio8("ed63b", cas8, {"agregar": "1"})
    st_qt, _, cuerpo_qt = _envio8("ed63b", cas8, {"quitar": "2"})
    st_ap, _, cuerpo_ap = _envio8("ed63b", cas8, {"aplicar": "2"})
    ok("REQ-RPT-104", st_mv == 200 and '<details class="bloque" id="secciones" open' in cuerpo_mv and 'id="fila-1" data-fila><input type="hidden" name="fila" value="1"><details open>' in cuerpo_mv
       and st_ag == 200 and 'id="fila-7" data-fila><input type="hidden" name="fila" value="7"><details open>' in cuerpo_ag
       and st_qt == 200 and '<details class="bloque" id="secciones" open' in cuerpo_qt
       and st_ap == 200 and 'id="fila-2" data-fila><input type="hidden" name="fila" value="2"><details open>' in cuerpo_ap
       and all("data-sin-guardar" in c for c in (cuerpo_mv, cuerpo_ag, cuerpo_qt, cuerpo_ap))
       and (pl5x / "ed63b.json").read_bytes() == antes_filas8,
       "mover/agregar/quitar/aplicar: 200 con la fila de destino abierta (o el bloque si no hay), data-sin-guardar y nada escrito")

    e8, cas8 = _cas8()
    st_ap2, _, cuerpo_ap2 = _envio8("ed63b", {**cas8, "tipo-2": ["hallazgos"], "tipo-dibujado-2": ["texto"]}, {"aplicar": "2"})
    ok("REQ-RPT-104", st_ap2 == 200 and 'name="tipo-dibujado-2" value="hallazgos"' in cuerpo_ap2
       and 'name="tabla-2" value="id" checked' in cuerpo_ap2 and 'name="ficha-2"' in cuerpo_ap2
       and 'name="texto-2"' not in cuerpo_ap2 and 'id="fila-2" data-fila><input type="hidden" name="fila" value="2"><details open>' in cuerpo_ap2,
       "D-T13-1: cambiar el tipo y «Aplicar tipo» redibuja la fila con los controles del tipo nuevo en su forma defecto (tipo-dibujado-2 pasa al tipo elegido y los controles viejos desaparecen)")
    _, _, cuerpo_edit_sinws = request(ctx, "/plantillas/editar/ed63b")
    ok("REQ-RPT-104", "<main><div class=\"report\"><div class=\"report-grid\">" in cuerpo_edit_sinws,
       "P063B-I-01: el editor sin workspace va también dentro de <div class=\"report\"> (a ≥1100 px la altura completa depende de main:has(>.report))")
    _, _, cuerpo_ws2 = request(ctx, "/w/ws63b/plantillas")
    _, _, cuerpo_ws3 = request(ctx, "/w/ws63b/plantillas/editar/ed63b")
    _, _, cuerpo_pl_sinws = request(ctx, "/plantillas")
    def _main14(cuerpo):
        m14 = re.search(r"<main>(.*?)</main>", cuerpo, re.S)
        return m14.group(1) if m14 else ""
    ok("REQ-RPT-104", _main14(cuerpo_ws2).startswith('<a class="back-link" href="/w/ws63b/reporte">← Volver al reporte</a>') and '<div class="report">' not in _main14(cuerpo_ws2)
       and _main14(cuerpo_ws3).startswith('<a class="back-link" href="/w/ws63b/reporte">← Volver al reporte</a><div class="report">')
       and "back-link" not in _main14(cuerpo_pl_sinws) and '<div class="report">' not in _main14(cuerpo_pl_sinws)
       and "back-link" not in _main14(cuerpo_edit_sinws) and _main14(cuerpo_edit_sinws).startswith('<div class="report"><div class="report-grid">'),
       "D-T13-2/P63B-02 (decisión del Arquitecto): cuatro combinaciones sobre la página servida — lista con ws: <main> empieza con el back-link a /w/<ws>/reporte y ningún hijo directo .report; editor con ws: el mismo enlace y su <div class=\"report\">; lista sin ws: sin back-link; editor sin ws: sin back-link con su .report (P063B-I-01)")
    _, _, cuerpo_l14 = request(ctx, "/plantillas")
    ok("REQ-RPT-104", '<span class="pl-acciones opciones">' in cuerpo_l14 and '<a href="/plantillas/editar/ed63b">Editar</a><a' in cuerpo_l14,
       "P063B-I-02: las acciones de cada fila van en un contenedor con la clase de la casa .opciones (flex con gap), no pegadas")
    ok("REQ-RPT-104", '<div class="cfg-grid"><label>Plantilla base' in cuerpo_l14 and '<div class="cfg-grid"><label>Archivo de plantilla' in cuerpo_l14,
       "P063B-I-05: «Crear» e «Importar» separan sus campos con la clase de la casa .cfg-grid (0 B de CSS)")
    ok("REQ-RPT-104", cuerpo_l14.count('<div class="pl-form"><div class="cfg-grid">') == 2,
       "D-T13-4: los dos .cfg-grid de la lista cuelgan de un .pl-form, el ancestro contenedor `ed` que el editor ya tiene, para que a 390 px pasen a una columna (REQ-RPT-104)")
    ok("REQ-RPT-104", '<span class="chip"></span>' not in cuerpo_l14 and '<span class="chip"></span>' not in cuerpo_edit_sinws,
       'P063B-I-06: los bloques sin texto de estado no dibujan un <span class="chip"> vacío')
    ok("REQ-RPT-100", "#plantilla label:has(>input[type=checkbox]),#plantilla label:has(>input[type=radio]){display:inline-flex;align-items:center;gap:6px}" in _chrome.PLANTILLAS_CSS
       and len(_chrome.VIEW_CSS["plantillas"].encode()) <= _chrome.CSS_MAX_BYTES,
       "P063B-I-04: la regla de alineación de checkboxes y radios vive en PLANTILLAS_CSS y la vista plantillas servida sigue bajo CSS_MAX_BYTES (medida en tasks.md)")

    e8, cas8 = _cas8()
    st_cj, _, _ = _envio8("ed63b", {**cas8, "tipo-1": ["conteo"], "tipo-dibujado-1": ["texto"]}, {"accion": "guardar"})
    tras_cj8 = json.loads((pl5x / "ed63b.json").read_text(encoding="utf-8"))
    ok("REQ-RPT-104", st_cj == 303 and tras_cj8["secciones"][0] == {"titulo": ejec["secciones"][0]["titulo"], "conteo": True},
       "cambiar el tipo y guardar reemplaza la sección por la forma nueva sin leer los controles viejos")

    cuerpo_hostil8 = _ue8({**dict(_cas8()[1]), "es-titulo": ["<b>x</b>\u202e\x1b\u2028"], "accion": "guardar",
                           "visto": _foto8().sha256, "ficha": ticket(ctx, "plantilla", "ed63b", _foto8().sha256)}, doseq=True).encode()
    st_h1, _, cuerpo_h1 = request(ctx, "/plantillas/editar/ed63b", method="POST", body=cuerpo_hostil8, extra={**SAME_ORIGIN, **CT8})
    styles_h1 = re.findall(r"<style>(.*?)</style>", cuerpo_h1, re.S)
    e8c, cas8c = _cas8("col63b")
    st_h2, _, cuerpo_h2 = _envio8("col63b", {**cas8c, "color-lineas": ["#fff;}body{x:y]"]}, {"accion": "guardar"})
    styles_h2 = re.findall(r"<style>(.*?)</style>", cuerpo_h2, re.S)
    st_h3, _, cuerpo_h3 = _envio8("col63b", {**cas8c, "color-lineas": ["#fff;}body{x:y]"]}, {"accion": "previsualizar"})
    styles_h3 = re.findall(r"<style>(.*?)</style>", cuerpo_h3, re.S)
    ok("REQ-RPT-104", st_h1 == 422 and esc("<b>x</b>\u202e\x1b\u2028") in cuerpo_h1 and "<b>x</b>" not in "".join(styles_h1)
       and all(("\u202e" not in s and "\x1b" not in s and "\u2028" not in s) for s in styles_h1),
       "63B-4: la basura vuelve escapada al formulario y nunca toca el <style>")
    ok("REQ-RPT-071", st_h2 == 422 and st_h3 == 422 and len(styles_h2) == 2 and len(styles_h3) == 2
       and styles_h2[1] == styles_h3[1] == _pvt8._chrome.molde_css(e8c.datos["colores"]),
       "63B-4 (REQ-RPT-071): el color hostil no entra en el segundo <style>; sigue el de la guardada")

    hc9 = next(s["hallazgos"]["campos"] for s in ejec["secciones"] if "hallazgos" in s)
    ht9 = next(s["hallazgos"]["tabla"] for s in ejec["secciones"] if "hallazgos" in s)
    datos_tam9 = json.loads(json.dumps(base))
    datos_tam9["etiqueta"] = "Tam 063B"
    for idioma9 in ("es", "en"):
        for clave9, valor9 in datos_tam9["textos"][idioma9].items():
            if isinstance(valor9, str):
                datos_tam9["textos"][idioma9][clave9] = "字" * (80 if clave9 == "subtitulo" else 120)
            elif isinstance(valor9, dict):
                for kk9 in valor9:
                    valor9[kk9] = "字" * 80
    datos_tam9["secciones"] = ([{"titulo": {"es": "标" * 80, "en": "x" * 80}, "prosa": f"x_p{i9}"} for i9 in range(1, 7)]
                               + [{"titulo": {"es": "标" * 80, "en": "z" * 80}, "hallazgos": {"ficha": "completa", "campos": hc9, "tabla": ht9}} for i9 in range(7, 10)]
                               + [{"titulo": {"es": "标" * 80, "en": "w" * 80}, "hallazgos": {"ficha": "corta", "campos": hc9[:3], "tabla": ht9[:3]}} for i9 in range(10, 13)])
    datos_tam9["borrador"] = list(datos_tam9["borrador"]) + [f"x_p{i9}" for i9 in range(1, 7)]
    crudo_tam9 = json.dumps(datos_tam9, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert len(crudo_tam9) <= _TMAX8 < len(_tb8x(datos_tam9)), f"fixture de tamaño: {len(crudo_tam9)} / {len(_tb8x(datos_tam9))}"
    (pl5x / "tam63.json").write_bytes(crudo_tam9)
    e8t, cas8t = _cas8("tam63")
    st_tam, _, cuerpo_tam = _envio8("tam63", cas8t, {"accion": "guardar"})
    ok("REQ-RPT-104", st_tam == 422 and f8.F_TAMANO in cuerpo_tam and '<details class="bloque" id="secciones" open' in cuerpo_tam
       and (pl5x / "tam63.json").read_bytes() == crudo_tam9,
       "63B-9 (tamaño): una local compacta de 14 904 bytes que con indent=2 pasa el tope da 422 con su frase y no escribe")
    foto_vieja9, _av9 = _lt8(ctx.templates)
    (pl5x / "choque63.json").write_text(json.dumps({**base, "etiqueta": "Choque 63"}, ensure_ascii=False), encoding="utf-8")
    e89, cas89 = _cas8("crear63b")
    bytes_crear9 = (pl5x / "crear63b.json").read_bytes()
    with mock.patch("findings_web_pkg.plantillas_views.load_templates", lambda *a, **k: (dict(foto_vieja9), [])):
        st_c9, _, cuerpo_c9 = _envio8("crear63b", {**cas89, "etiqueta": ["Choque 63"]}, {"accion": "guardar"})
    ok("REQ-RPT-099", st_c9 == 422 and "Ya existe una plantilla con el nombre visible «Choque 63». Elige otro." in cuerpo_c9
       and f8.SUF_CARRERA in cuerpo_c9 and (pl5x / "crear63b.json").read_bytes() == bytes_crear9,
       "63B-9 y REQ-RPT-099: la etiqueta repetida que apareció entre la foto y la escritura la frena el room bajo el lock, con su frase y el aviso de la carrera")
    st_per, _, cuerpo_per = request(ctx, "/plantillas/editar/borrada63", method="POST",
                                    body=_cuerpo8({**cas89, "accion": "guardar", "visto": "0" * 64, "ficha": ticket(ctx, "plantilla", "borrada63", "0" * 64)}), extra={**SAME_ORIGIN, **CT8})
    ok("REQ-RPT-104", st_per == 409 and "Esta plantilla ya no está en la biblioteca" in cuerpo_per and "<ul" in cuerpo_per and not (pl5x / "borrada63.json").exists(),
       "una local que ya no está en la foto da 409 con la lista y el aviso, sin escribir")

    pin63 = "fija63c"
    st_pin0, _, _ = post5("/plantillas/crear", {"base": "tecnico", "nombre": pin63, "ficha": ticket(ctx, "plantilla-crear", "ninguno")})
    st_dp, _, paginp = request(ctx, f"/w/ws63b/reporte", f"tipo={pin63}")
    campos_pin63 = form_with(paginp, "/reporte/borrador")["fields"]
    st_dg63, _, _ = request(ctx, "/w/ws63b/reporte/borrador", method="POST",
                            body=_ue8({**campos_pin63, "accion": "guardar", "titulo": "Informe 63B5"}, doseq=True).encode(),
                            extra={**SAME_ORIGIN, **CT8})
    fijada63 = xdg5 / "gekko" / "plantillas-fijadas"
    copias63 = sorted(fijada63.glob(f"{pin63}-*.json")) if fijada63.exists() else []
    datos_pin63 = _lt8(ctx.templates)[0][pin63]
    copia_ok63 = (st_dg63 in (200, 303) and len(copias63) == 1 and copias63[0].name == f"{pin63}-{datos_pin63.sha256}.json")
    bytes63, ino63 = (copias63[0].read_bytes(), copias63[0].stat().st_ino) if copia_ok63 else (b"", 0)
    st_pag63, _, pag_a63 = request(ctx, "/w/ws63b/reporte", f"tipo={pin63}")
    enlaces63a = {ext: href for href, ext in re.findall(r'href="([^"]*?/reporte\.(md|html|imprimir)\?[^"]*)"', pag_a63)}
    desc63a = {ext: request(ctx, *html.unescape(href).split("?", 1))[2] for ext, href in enlaces63a.items()}
    e8p, cas8p = _cas8(pin63)
    st_ed63, _, _ = _envio8(pin63, {**cas8p, "es-subtitulo": ["Subtítulo cambiado 63B5"]}, {"accion": "guardar"})
    copia_igual63 = copia_ok63 and copias63[0].read_bytes() == bytes63 and copias63[0].stat().st_ino == ino63
    st_rep63, _, cuerpo_rep63 = request(ctx, "/w/ws63b/reporte", f"tipo={pin63}")
    enlaces63b = {ext: href for href, ext in re.findall(r'href="([^"]*?/reporte\.(md|html|imprimir)\?[^"]*)"', cuerpo_rep63)}
    desc63b = {ext: request(ctx, *html.unescape(href).split("?", 1))[2] for ext, href in enlaces63b.items()}
    ok("REQ-RPT-105", st_dg63 == 303 and st_ed63 == 303 and copia_igual63
       and "versión anterior" in cuerpo_rep63 and desc63a == desc63b and all(len(v) > 200 for v in desc63a.values()),
       "63B-5: guardar en /plantillas no toca la copia fijada (mismos bytes y st_ino), el reporte avisa «versión anterior» y .md, .html e .imprimir salen iguales")

    e8r, cas8r = _cas8("ed63b")
    r2malo8 = []
    for acc_r2 in acciones8:
        st_r2, _, cuerpo_r2 = _envio8("ed63b", cas8r, acc_r2, pref="/w/ws63b")
        if cuerpo_r2 and prefijo_ok(cuerpo_r2, "ws63b"):
            r2malo8.append((tuple(acc_r2.items()), prefijo_ok(cuerpo_r2, "ws63b")[:2]))
    ok("REQ-RPT-104", not r2malo8,
       f"R2-01: la respuesta de cada botón bajo /w/ws63b mantiene todo bajo el prefijo ({r2malo8[:2]})")

    _post_b10, campos_a10, xdg10 = _check_stale_drafts(ok, tmp, ctx, base, CT8)

    # --- T11: lenguaje y literales en la vista plantillas ---
    from findings_pkg.branding import TEMPLATES_MAX as _TMAX11
    xdg11 = tmp / "xdg-063b-t11"
    pl11 = xdg11 / "gekko" / "plantillas"
    pl11.mkdir(parents=True)
    for copia11 in sorted(pl5x.glob("*.json")):
        shutil.copy(copia11, pl11 / copia11.name)
    (pl11 / "malo11.json").write_text("{", encoding="utf-8")  # aviso de carga
    relleno11 = 0
    while len(list(pl11.glob("*.json"))) < _TMAX11:
        relleno11 += 1
        (pl11 / f"ll11-{relleno11}.json").write_text(json.dumps({**base, "etiqueta": f"Lleno 11-{relleno11}"}, ensure_ascii=False), encoding="utf-8")
    os.environ["XDG_CONFIG_HOME"] = str(xdg11)
    st_l11, _, pag_l11 = request(ctx, "/plantillas")
    st_cr11, _, pag_cr11 = post5("/plantillas/crear", {"base": "tecnico", "nombre": "Mal Nombre!", "ficha": ticket(ctx, "plantilla-crear", "ninguno")})
    os.environ["XDG_CONFIG_HOME"] = str(xdg5)
    st_im11, _, pag_im11 = post5("/plantillas/importar", {"nombre": "malo11x", "ficha": ticket(ctx, "plantilla-importar", "ninguno")}, (("e.json", b"{"),))  # con hueco: el 422 es por el archivo, no por el tope
    _, _, pag_ws11 = request(ctx, "/w/ws63b/plantillas")
    os.environ["XDG_CONFIG_HOME"] = str(xdg5)
    _, _, pag_lb11 = request(ctx, "/plantillas", "base=crear63b&hecho=creada")
    _, _, pag_ed11 = request(ctx, "/plantillas/editar/crear63b")
    _, _, pag_eh11 = request(ctx, "/plantillas/editar/crear63b", "hecho=creada")
    err11 = {}
    for describe11, cambio11, _fr11, _ai11, _bl11 in casos_err8:
        _e11q, cas11q = _cas8()
        err11[describe11] = _envio8("ed63b", {**cas11q, **cambio11}, {"accion": "guardar"})
    st_hu11, _, pag_hu11 = request(ctx, "/plantillas/editar/ed63b", method="POST",
                                   body=_cuerpo8({**cas11q, "accion": "guardar", "visto": "0" * 64, "ficha": ticket(ctx, "plantilla", "ed63b", "0" * 64)}), extra={**SAME_ORIGIN, **CT8})
    st_pe11, _, pag_pe11 = request(ctx, "/plantillas/editar/borrada63", method="POST",
                                   body=_cuerpo8({**cas11q, "accion": "guardar", "visto": "0" * 64, "ficha": ticket(ctx, "plantilla", "borrada63", "0" * 64)}), extra={**SAME_ORIGIN, **CT8})
    os.environ["XDG_CONFIG_HOME"] = str(xdg10)
    st_or11, _, pag_or11 = _post_b10(campos_a10, {"accion": "guardar", "x_nota": "barrido 11"})
    _, _, pag_rp11 = request(ctx, "/w/ws10/reporte", "tipo=loca10")
    paginas11 = {"lista con tope y avisos": (st_l11, pag_l11), "crear 422": (st_cr11, pag_cr11), "importar 422": (st_im11, pag_im11),
                 "lista con base y hecho": (st_lb11 := 200, pag_lb11), "editor limpio": (200, pag_ed11), "editor con ?hecho=": (200, pag_eh11), "lista con prefijo": (200, pag_ws11),
                 "409 huella": (st_hu11, pag_hu11), "409 perdida": (st_pe11, pag_pe11), "reporte 409 huérfano": (st_or11, pag_or11)}
    paginas11.update({f"422 {d11}": (c11[0], c11[2]) for d11, c11 in err11.items()})
    JARGON11 = ("snapshot", "sha", "slug", "json", "x_", "charset", "req-", "validate_template", "one_line")
    mal11 = {}
    esperados11 = {"crear 422": 422, "importar 422": 422, "409 huella": 409, "409 perdida": 409, "reporte 409 huérfano": 409}
    for nom11, (st11, cue11) in paginas11.items():
        if st11 != esperados11.get(nom11, 200 if not nom11.startswith("422 ") else 422):
            mal11[nom11] = [f"status {st11}"]
            continue
        visto11 = visible_text(cue11).casefold()
        if hits11 := [f"{w11} en «{visto11[max(0, m11.start() - 30):m11.start() + 30]}»" for w11 in JARGON11 if (m11 := re.search(rf"(?<![a-z0-9]){re.escape(w11)}", visto11))]:
            mal11[nom11] = hits11
    ok("REQ-RPT-104", not mal11,
       f"el texto visible de la lista (con avisos de carga y con el tope), del editor (limpio, con cada error de T8, con `?hecho=`), de los 422 de crear e importar y de los 409 no contiene ninguna palabra de JARGON ({mal11})")
    ok("REQ-RPT-104", "json" in visible_text(pag_l11.replace('class="clave"', 'class="sinclase"')) and "json" not in visible_text(pag_l11),
       "control: la misma lista, sin el salto de `.clave`, sí muestra `json` en el texto visible")
    vis_pag11 = {"lista": visible_text(pag_l11), "editor": visible_text(pag_ed11), "importar": visible_text(pag_im11), "reporte": visible_text(pag_rp11), "lista prefijo": visible_text(pag_ws11)}
    TEXTOS_063B = (  # los textos de spec §4, tal cual, en la página que les toca
        ("Gestionar plantillas", "reporte"), ("← Volver al reporte", "lista prefijo"),
        ("Crear a partir de una plantilla", "lista"), ("Nombre de archivo", "lista"), ("Crear y editar", "lista"),
        ("Importar plantilla", "lista"), ("Importar", "lista"), ("Solo letras minúsculas, números y guiones. No se puede cambiar después.", "lista"),
        ("Editar", "lista"), ("Clonar", "lista"), ("Exportar", "lista"),
        ("Identidad", "editor"), ("Nombre visible", "editor"), ("Permitir formato en el texto (negritas, listas y capturas)", "editor"),
        ("Colores", "editor"), ("El tema oscuro usa siempre la paleta Grafito intensa.", "editor"), ("Personalizada", "editor"), ("Intensa", "editor"), ("Suave", "editor"),
        ("Encabezado y pie", "editor"), ("El número de página puede ir en una sola posición.", "editor"),
        ("En la vista previa aparecen una vez; al imprimir o exportar a PDF se repiten en cada hoja.", "editor"),
        ("Secciones", "editor"), ("Página nueva", "editor"), ("Empieza esta sección en una hoja nueva al imprimir o exportar a PDF.", "editor"),
        ("Texto", "editor"), ("Texto propio", "editor"), ("Tabla editable", "editor"), ("Resumen de severidades", "editor"), ("Hallazgos", "editor"),
        ("Incluir resumen de severidades arriba", "editor"), ("Plan de remediación por plazo", "editor"),
        ("Textos de portada", "editor"), ("Etiquetas de la portada", "editor"), ("Nombres de severidad", "editor"),
        ("Agregar sección", "editor"), ("Quitar sección", "editor"),
        ("Vista previa con datos de ejemplo. No muestra hallazgos de ningún workspace.", "editor"),
        ("Este archivo no es una plantilla válida: ", "importar"),
    )
    faltan11 = [(t11, p11) for t11, p11 in TEXTOS_063B if t11 not in vis_pag11[p11]]
    ok("REQ-RPT-104", not faltan11, f"TEXTOS_063B: los textos de spec §4 salen tal cual en la página que les toca ({faltan11[:4]})")
    src11 = Path(f8.__file__).read_text(encoding="utf-8")
    ok("REQ-RPT-104", src11.count('"/plantillas"') == 1 and 'def pl_base' in src11,
       "estático: en `plantillas_views.py` el literal `\"/plantillas\"` aparece una sola vez, en `pl_base`")


def _check_stale_drafts(ok, tmp, ctx, base, CT8):
    root = ctx.root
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
    return _post_b10, campos_a10, xdg10
