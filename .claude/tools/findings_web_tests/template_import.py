"""Create and import templates, round-trip form fields and preview the editor."""
from __future__ import annotations

import hashlib
import json
import os
import re
from unittest import mock
from urllib.parse import urlencode

from findings import TEMPLATES_DIR
from findings_pkg import io_safe
from findings_web import make_server
from findings_web_pkg.core import MAX_BODY, PLANTILLA_IMPORT_MAX_BODY, ticket

from .markup import form_with, markup_problems
from .processes import form_post_status, running_server
from .support import SAME_ORIGIN, request, urlencode_seq
from .template_edits import check_template_edits
from .template_fixtures import IMPORT_HOSTIL, TODA_063B, prefijo_ok


def check_template_actions(ok, tmp, ctx, base) -> None:
    root = ctx.root
    from findings_pkg.branding import template_bytes as _tb5
    from findings_pkg.branding import load_templates as _lt5
    from findings_web_pkg import plantillas_views as _pv5
    xdg5 = tmp / "xdg-063b-t5"
    pl5x = xdg5 / "gekko" / "plantillas"
    pl5x.mkdir(parents=True)
    with mock.patch.dict(os.environ, XDG_CONFIG_HOME=str(xdg5)):
        snap5 = lambda: sorted(os.listdir(pl5x)) if pl5x.exists() else []
        t_crear5 = ticket(ctx, "plantilla-crear", "ninguno")
        t_impor5 = ticket(ctx, "plantilla-importar", "ninguno")
        def m4x(fields, archivos=()):
            out = b""
            for k, v in fields.items():
                out += f'--B4X\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8")
            for fname, fbytes in archivos:
                out += f'--B4X\r\nContent-Disposition: form-data; name="archivo"; filename="{fname}"\r\nContent-Type: application/json\r\n\r\n'.encode("utf-8") + fbytes + b"\r\n"
            return out + b"--B4X--\r\n", "multipart/form-data; boundary=B4X"
        def post5(path, fields, archivos=(), raw_body=None, extra=None, use=None):
            if raw_body is not None:
                body, ct = raw_body, "application/x-www-form-urlencoded"
            elif archivos or "/importar" in path:
                body, ct = m4x(fields, archivos)
            else:
                body, ct = urlencode(fields).encode("utf-8"), "application/x-www-form-urlencoded"
            return request(use or ctx, path, method="POST", body=body, extra={**SAME_ORIGIN, "Content-Type": ct, **(extra or {})})

        st_l5, _, cuerpo_l5 = request(ctx, "/plantillas")
        ok("REQ-RPT-104", st_l5 == 200 and '<details class="bloque" id="crear"' in cuerpo_l5 and '<details class="bloque" id="importar"' in cuerpo_l5
           and 'action="/plantillas/crear"' in cuerpo_l5 and 'action="/plantillas/importar"' in cuerpo_l5
           and cuerpo_l5.count('type="hidden" name="ficha"') == 2
           and 'accept=".json,application/json"' in cuerpo_l5
           and "Solo letras minúsculas, números y guiones. No se puede cambiar después." in cuerpo_l5
           and 'name="base"' in cuerpo_l5 and 'name="nombre" required pattern="[a-z][a-z0-9-]{0,23}"' in cuerpo_l5,
           "debajo de <ul> salen los bloques Crear e Importar, cada uno con su <input type=hidden name=ficha>, el select base, el patrón, el accept y la ayuda (REQ-RPT-104)")

        httpd5 = make_server(root, 0)
        with running_server(httpd5):
            negs5 = []
            for pref in ("", "/w/ws63b"):
                for tipo5, campos, archs, lim in (("crear", {"base": "tecnico", "nombre": "def63", "ficha": t_crear5}, (), MAX_BODY),
                                                  ("importar", {"nombre": "def63", "ficha": t_impor5}, (("a.json", b"{}"),), PLANTILLA_IMPORT_MAX_BODY)):
                    pth5 = f"{pref}/plantillas/{tipo5}"
                    for etiqueta5, esperado5, campos5, archs5, raw5, extra5 in (
                        ("host ajeno", 403, campos, archs, None, {"Host": "evil.example"}),
                        ("cross-site", 403, campos, archs, None, {"Sec-Fetch-Site": "cross-site"}),
                        ("utf8 roto", 400, campos, archs, b"\xff\xfe=1", None),
                        ("ficha ausente", 400, {k: v for k, v in campos.items() if k != "ficha"}, archs, None, None),
                        ("ficha falsa", 403, {**campos, "ficha": "0" * 64}, archs, None, None),
                        ("ficha de borrador", 403, {**campos, "ficha": ticket(ctx, "borrador", "x")}, archs, None, None),
                        ("ficha de marca", 403, {**campos, "ficha": ticket(ctx, "marca", "subir", "ws63b", "0" * 16, "ninguno")}, archs, None, None),
                        ("ficha de estado", 403, {**campos, "ficha": ticket(ctx, "estado", "ws63b", "1", "0" * 64)}, archs, None, None),
                        ("ficha de adjuntos", 403, {**campos, "ficha": ticket(ctx, "galeria", "ws63b")}, archs, None, None),
                    ):
                        antes5 = snap5()
                        st5, _, _ = post5(pth5, campos5, archs5, raw5, extra5)
                        if st5 != esperado5 or snap5() != antes5:
                            negs5.append((pref, tipo5, etiqueta5, st5))
                    cuerpo_gran5 = b"x=" + b"a" * (lim + 1)
                    if form_post_status(httpd5.server_address[1], pth5, cuerpo_gran5) != 413 or snap5() != []:
                        negs5.append((pref, tipo5, "cuerpo real sobre el tope"))
        ok("REQ-RPT-019", not negs5,
           f"crear e importar, con y sin prefijo: Host ajeno 403, cross-site 403, cuerpo real sobre el tope 413, UTF-8 roto 400, ficha ausente 400 y fichas ajenas (falsa, de borrador, marca, estado y adjuntos) 403; nada escrito ({len(negs5)} fallos: {negs5[:3]})")

        st_c5, hd_c5, _ = post5("/plantillas/crear", {"base": "tecnico", "nombre": "crear63b", "ficha": t_crear5})
        st_cw5, hd_cw5, _ = post5("/w/ws63b/plantillas/crear", {"base": "tecnico", "nombre": "crear63w", "ficha": t_crear5})
        ok("REQ-RPT-104", st_c5 == 303 and hd_c5.get("location") == "/plantillas/editar/crear63b?hecho=creada"
           and st_cw5 == 303 and hd_cw5.get("location") == "/w/ws63b/plantillas/editar/crear63w?hecho=creada"
           and (pl5x / "crear63b.json").exists()
           and json.loads((pl5x / "crear63b.json").read_text(encoding="utf-8"))["etiqueta"] == "crear63b",
           "crear desde tecnico: 303 a editar con ?hecho=creada, con el prefijo en la Location, y la copia escrita lleva etiqueta igual al nombre (P-2)")

        (pl5x / "cuer63.json").write_bytes(_tb5({**base, "etiqueta": "Clon63b"}))
        rechazos5 = [
            ("base afuera", {"base": "fantasma", "nombre": "conserva63", "ficha": t_crear5}, "La plantilla base ya no está en la biblioteca. Elige otra."),
            ("nombre malo", {"base": "tecnico", "nombre": "Mal_Name", "ficha": t_crear5}, "El nombre de archivo solo admite letras minúsculas, números y guiones, empieza con una letra y tiene hasta 24 caracteres."),
            ("nombre del repo", {"base": "tecnico", "nombre": "tecnico", "ficha": t_crear5}, "Ese nombre es de una plantilla incorporada o del repositorio. Elige otro."),
            ("nombre local", {"base": "tecnico", "nombre": "crear63b", "ficha": t_crear5}, "Ya hay una plantilla con ese nombre de archivo. Elige otro."),
            ("etiqueta repetida", {"base": "tecnico", "nombre": "clon63b", "ficha": t_crear5}, "Ya existe una plantilla con el nombre visible «Clon63b». Elige otro nombre de archivo."),
        ]
        fallos_c5 = []
        for etiqueta5, campos5, frase5 in rechazos5:
            antes5 = snap5()
            st_r5, _, cuerpo_r5 = post5("/plantillas/crear", campos5)
            if (st_r5 != 422 or frase5 not in cuerpo_r5 or f'value="{campos5["nombre"]}"' not in cuerpo_r5
                    or '<details class="bloque" id="crear" open' not in cuerpo_r5 or snap5() != antes5):
                fallos_c5.append((etiqueta5, st_r5))
        ok("REQ-RPT-104", not fallos_c5,
           f"los rechazos de crear salen con su frase, el nombre escrito conservado, #crear abierto y nada escrito ({fallos_c5})")

        (pl5x / "carrera5.json").write_bytes(_tb5({**base, "etiqueta": "Carrera Cinco"}))
        def ciega5(repo=None, **kw):
            cargadas, avisos = (_lt5(repo, **kw) if repo is not None else _lt5())
            return ({k: v for k, v in cargadas.items() if k != "carrera5"}, avisos)
        with mock.patch.object(_pv5, "load_templates", ciega5):
            st_st5, _, cuerpo_st5 = post5("/plantillas/crear", {"base": "tecnico", "nombre": "carrera5", "ficha": t_crear5})
        xdg6 = tmp / "xdg-063b-enlace"
        (xdg6 / "gekko").mkdir(parents=True)
        os.symlink(pl5x, xdg6 / "gekko" / "plantillas")
        os.environ["XDG_CONFIG_HOME"] = str(xdg6)
        st_nr5, _, cuerpo_nr5 = post5("/plantillas/crear", {"base": "tecnico", "nombre": "nr63b", "ficha": t_crear5})
        os.environ["XDG_CONFIG_HOME"] = str(xdg5)
        ok("REQ-RPT-104", st_st5 == 409 and "Otro cambio creó una plantilla con ese nombre mientras tanto. No se guardó nada." in cuerpo_st5
           and (pl5x / "carrera5.json").read_bytes() == _tb5({**base, "etiqueta": "Carrera Cinco"})
           and st_nr5 == 409 and "La carpeta de plantillas tiene un enlace o un archivo no válido; arréglalo a mano." in cuerpo_nr5
           and not (pl5x / "nr63b.json").exists(),
           "la carrera con el archivo ya escrito da 409 con su frase y no toca el plantado; con la carpeta local enlazada, 409 con la frase de arreglo manual y nada escrito")

        fallos_i5, claves_vistas = [], []
        for num5, (desc5, data5) in enumerate(IMPORT_HOSTIL):
            antes5 = snap5()
            st_i5, _, cuerpo_i5 = post5("/plantillas/importar", {"nombre": f"imp{num5:02d}", "ficha": t_impor5}, (("exportada.json", data5),))
            m_f5 = re.search(r'Este archivo no es una plantilla válida: (.*?)(?: \(<code class="clave">(.*?)</code>\))?\. Vuelve a elegir el archivo\.', cuerpo_i5, re.S)
            if st_i5 != 422 or m_f5 is None or m_f5.group(1) not in _pv5.FRASES_RECHAZO or snap5() != antes5:
                i_alerta = cuerpo_i5.find('role="alert"')
                fallos_i5.append((desc5, st_i5, (m_f5.group(1) if m_f5 else cuerpo_i5[i_alerta:i_alerta + 150] if i_alerta >= 0 else cuerpo_i5[:150])))
            if desc5 == "clave hostil":
                claves_vistas = [cuerpo_i5]
        ok("REQ-RPT-104", not fallos_i5,
           f"AC5: cada entrada de IMPORT_HOSTIL por /plantillas/importar da 422 con una frase de FRASES_RECHAZO, nada escrito; el sustituto no es 500 ({fallos_i5})")
        cuerpo_hk5, = claves_vistas
        ok("REQ-RPT-104", "&lt;script&gt;" in cuerpo_hk5 and "\u202e" not in cuerpo_hk5 and "\x1b" not in cuerpo_hk5 and "a" * 31 not in cuerpo_hk5,
           "la clave hostil sale escapada (&lt;script&gt;) y recortada a 40: ni U+202E ni ESC crudos (63B-2, 63B-3)")

        st_tt5, _, cuerpo_tt5 = post5("/plantillas/importar", {"nombre": "tecnico", "ficha": t_impor5}, (("e.json", _tb5({**base, "etiqueta": "Técnico"})),))
        st_du5, _, cuerpo_du5 = post5("/plantillas/importar", {"nombre": "copia63b", "ficha": t_impor5}, (("e.json", _tb5({**base, "etiqueta": "TÉCNICO"})),))
        st_du6, _, _ = post5("/plantillas/importar", {"nombre": "copia63c", "ficha": t_impor5}, (("e.json", _tb5({**base, "etiqueta": " TÉCNICO "})),))
        ok("REQ-RPT-104", st_tt5 == 422 and not (pl5x / "tecnico.json").exists()
           and st_du5 == 422 and "Ya existe una plantilla con el nombre visible «Técnico». Si quieres duplicarla, usa «Clonar» desde la lista. Vuelve a elegir el archivo." in cuerpo_du5
           and not (pl5x / "copia63b.json").exists() and st_du6 == 422 and not (pl5x / "copia63c.json").exists(),
           "importar con nombre del repositorio, con etiqueta repetida (normalizada: «TÉCNICO») o con etiqueta inválida (« TÉCNICO ») da 422 con su frase, y nada escrito")

        ejec = json.loads((TEMPLATES_DIR / "ejecutivo.json").read_text(encoding="utf-8"))
        subida5 = _tb5({**ejec, "etiqueta": "Subida 063B"})
        sha_subida5 = hashlib.sha256(subida5).hexdigest()
        st_su5, hd_su5, _ = post5("/plantillas/importar", {"nombre": "subida63", "ficha": t_impor5}, (("nombre-del-cliente.json", subida5),))
        st_mk5, _, _ = post5("/plantillas/importar", {"nombre": "mk63", "ficha": t_impor5}, (("e.json", _tb5({**ejec, "etiqueta": "Mk 063B", "markdown": True})),))
        _, _, cuerpo_lista5 = request(ctx, "/plantillas")
        ok("REQ-RPT-104", st_su5 == 303 and hd_su5.get("location") == "/plantillas/editar/subida63?hecho=importada"
           and hashlib.sha256((pl5x / "subida63.json").read_bytes()).hexdigest() == sha_subida5
           and "nombre-del-cliente" not in " ".join(snap5()) and "nombre-del-cliente" not in cuerpo_lista5
           and st_mk5 == 303,
           "el archivo válido se guarda byte a byte (mismo sha256), el nombre subido no deja rastro en el disco ni en la página, y markdown:true también importa (303; la línea se comprueba en T7)")

        st_x5, hd_x5, cuerpo_x5 = request(ctx, "/plantillas/exportar/crear63b")
        st_x404, _, _ = request(ctx, "/plantillas/exportar/nope63x")
        ok("REQ-RPT-104", st_x5 == 200 and hashlib.sha256(cuerpo_x5.encode("utf-8")).hexdigest() == hashlib.sha256((pl5x / "crear63b.json").read_bytes()).hexdigest()
           and hd_x5.get("content-type") == "application/json; charset=utf-8"
           and hd_x5.get("content-disposition") == 'attachment; filename="crear63b.json"'
           and hd_x5.get("x-content-type-options") == "nosniff" and hd_x5.get("content-security-policy") == "default-src 'none'"
           and "<script>" not in cuerpo_x5 and st_x404 == 404,
           "exportar devuelve los bytes de la foto con Content-Disposition, nosniff y default-src 'none'; un nombre fuera de la foto da 404")

        st_q5, _, cuerpo_q5 = request(ctx, "/plantillas", "base=qqqq&hecho=zzzz9")
        st_q6, _, cuerpo_q6 = request(ctx, "/plantillas", "base=crear63b&hecho=creada")
        main_q5 = re.search(r"<main>(.*?)</main>", cuerpo_q5, re.S).group(1)
        main_q6 = re.search(r"<main>(.*?)</main>", cuerpo_q6, re.S).group(1)
        ok("REQ-RPT-104", st_q5 == 200 and "qqqq" not in main_q5 and "zzzz9" not in main_q5 and 'value="tecnico" selected' in main_q5 and "hecho=" not in main_q5
           and st_q6 == 200 and 'value="crear63b" selected' in main_q6 and '<details class="bloque" id="crear" open' in main_q6 and "hecho=" not in main_q6,
           "63B-9: en el contenido, ?base= solo vale si es nombre de la foto (si no, tecnico) y ?hecho= nunca se escribe (la barra devuelve la URL pedida en su volver, como en las demás páginas)")

        _, _, cuerpo_pw5 = request(ctx, "/w/ws63b/plantillas", "base=crear63b")
        _, _, cuerpo_pc5 = post5("/w/ws63b/plantillas/crear", {"base": "fantasma", "nombre": "pref63", "ficha": t_crear5})
        _, _, cuerpo_pi5 = post5("/w/ws63b/plantillas/importar", {"nombre": "pref63", "ficha": t_impor5})
        ok("REQ-RPT-104", prefijo_ok(cuerpo_pw5, "ws63b") == [] and prefijo_ok(cuerpo_pc5, "ws63b") == [] and prefijo_ok(cuerpo_pi5, "ws63b") == [],
           "R2-01: la lista con ?base= y los 422 de crear e importar bajo /w/<ws> mantienen todo bajo el prefijo")

        for i in range(13):
            post5("/plantillas/crear", {"base": "tecnico", "nombre": f"llena{i:02d}", "ficha": t_crear5})
        st_t5, _, cuerpo_t5 = post5("/plantillas/crear", {"base": "tecnico", "nombre": "alineas5", "ficha": t_crear5})
        alerta_t5 = re.search(r'<p class="notice" role="alert">(.*?)</p>', cuerpo_t5, re.S)
        ok("REQ-RPT-104", st_t5 == 422 and alerta_t5 is not None
           and "llegó al máximo de 16 plantillas" in alerta_t5.group(1) and 'class="ruta"' not in alerta_t5.group(1)
           and cuerpo_t5.count('<button type="submit" disabled>') == 2,
           "con 16 plantillas el aviso del tope no lleva la ruta y los dos botones estan deshabilitados")
        _check_fields(ok, base)
        _check_preview(ok, ctx, base, xdg5, pl5x)
        check_template_edits(ok, tmp, ctx, base, post5, ejec)


def _check_fields(ok, base) -> None:
    from findings_pkg.branding import ACCENTS as _ACC6, validate_template as _vt6
    from findings_web_pkg.plantillas_views import (PALETAS as _PL6, SECCION_DEFECTO as _SD6, TIPOS as _TIPOS6,
                                                   apply_row_action as _ara6, editor_fields as _ef6, parse_rows as _pr6, template_from_form as _tff6)
    ok("REQ-RPT-104", set(_PL6.values()) == set(_ACC6) and _TIPOS6 == ("texto", "tabla", "conteo", "hallazgos", "plazo"),
       "set(PALETAS.values()) == set(ACCENTS) y TIPOS es la tupla cerrada de cinco tipos (REQ-RPT-104)")
    ok("REQ-RPT-104", isinstance(_vt6("toda63", json.dumps(TODA_063B, ensure_ascii=False).encode("utf-8")), dict),
       "TODA_063B, la local de prueba con todas las claves, pasa validate_template (AC3)")
    ida_vuelta = []
    ejec = json.loads((TEMPLATES_DIR / "ejecutivo.json").read_text(encoding="utf-8"))
    for nombre6, datos6 in (("tecnico", base), ("ejecutivo", ejec), ("toda63", TODA_063B)):
        armados, errores6 = _tff6(datos6, _ef6(datos6))
        ida_vuelta.append((nombre6, armados == datos6 and errores6 == {}))
    ok("REQ-RPT-104", all(pasa for _, pasa in ida_vuelta),
       f"AC3: template_from_form(d, editor_fields(d)) == (d, {{}}) para tecnico, ejecutivo y TODA_063B, con los mismos x_ ({[n for n, p in ida_vuelta if not p]})")

    campos_t6 = _ef6(TODA_063B)
    controles6 = [
        ("etiqueta", {"etiqueta": ["Etiqueta 063B"]}, {"etiqueta"}),
        ("markdown", {"markdown": None}, {"markdown"}),
        ("un pide", {"pide": [v for v in campos_t6["pide"] if v != "clasificacion"]}, {"borrador"}),
        ("tema", {"tema": ["oscuro"]}, {"tema", "acento", "colores"}),
        ("paleta", {"paleta": ["lima"], "intensidad": ["intensa"]}, {"acento", "colores"}),
        ("intensidad", {"paleta": ["grafito"], "intensidad": ["suave"]}, {"acento", "colores"}),
        ("un color", {"color-lineas": ["#000000"]}, {"colores"}),
        ("una posición", {"encabezado-izq": ["cliente"]}, {"encabezado"}),
        ("un título", {"titulo-es-1": ["Título nuevo 63"]}, {"secciones"}),
        ("un tipo con su dibujado", {"tipo-5": ["hallazgos"], "tipo-dibujado-5": ["hallazgos"]}, {"secciones"}),
        ("pagina-nueva", {"pagina-nueva-1": ["1"]}, {"secciones"}),
        ("una columna", {"tabla-6": ["id", "title", "severity"]}, {"secciones"}),
        ("la ficha", {"ficha-6": ["corta"], "campos-6": ["summary", "impact"]}, {"secciones"}),
        ("un campo de ficha", {"campos-6": ["summary"]}, {"secciones"}),
        ("un texto de portada", {"es-titulo": ["Portada nueva 63"]}, {"textos"}),
        ("un rótulo", {"es-rotulo-cliente": ["Cliente 63"]}, {"textos"}),
        ("un nombre de severidad", {"es-conteo-critical": ["Crítica 63"]}, {"textos"}),
    ]
    fallan6 = []
    for describe6, cambio6, claves6 in controles6:
        modificados = {k: list(v) for k, v in campos_t6.items()}
        for clave_c, valor_c in cambio6.items():
            if valor_c is None:
                modificados.pop(clave_c, None)
            else:
                modificados[clave_c] = valor_c
        resultado6, errores6 = _tff6(TODA_063B, modificados)
        cambiaron6 = set()
        for clave in set(resultado6) | set(TODA_063B):
            if resultado6.get(clave, "\x00") != TODA_063B.get(clave, "\x00"):
                cambiaron6.add(clave)
        if errores6 or cambiaron6 != claves6:
            fallan6.append((describe6, sorted(cambiaron6), errores6))
    ok("REQ-RPT-104", not fallan6,
       f"AC3: cada control de la lista fija cambia en el resultado sólo sus claves esperadas, sin errores ({fallan6[:3]})")

    cambiado_tipo6, errores6 = _tff6(TODA_063B, {**{k: list(v) for k, v in campos_t6.items()}, "tipo-1": ["hallazgos"]})
    ok("REQ-RPT-104", errores6 == {} and cambiado_tipo6 is not None and cambiado_tipo6["secciones"][0] == {"titulo": {"es": "Resumen", "en": "Summary"}, **{"hallazgos": {"tabla": ["id", "title", "severity", "target"]}}}
       and cambiado_tipo6["secciones"][3] == {"titulo": {"es": "Tabla", "en": "Table"}, "cuadro": "x_tabla63"},
       "P63B-01: con tipo-<i> cambiado y tipo-dibujado-<i> viejo, la fila toma la forma de SECCION_DEFECTO sin leer los controles del tipo anterior")

    filas6 = [{"prosa": "resumen"}, {"conteo": True}]
    movida, destino6 = _ara6(list(filas6), ("mover", 1, "arriba"))
    abajo, _ = _ara6(list(filas6), ("mover", 0, "abajo"))
    agregada, nueva6 = _ara6(list(filas6), ("agregar",))
    quitada, dest_q6 = _ara6(list(filas6), ("quitar", 0))
    aplicada, dest_a6 = _ara6(list(filas6), ("aplicar", 1))
    fuera, dest_f6 = _ara6(list(filas6), ("mover", 9, "arriba"))
    fuera_q, dest_fq6 = _ara6(list(filas6), ("quitar", 9))
    ok("REQ-RPT-104", movida == [filas6[1], filas6[0]] and destino6 == filas6[1] and abajo == [filas6[1], filas6[0]]
       and agregada[:2] == filas6 and nueva6 == {"titulo-es": "Sección nueva", "titulo-en": "New section", "tipo": "texto", "texto": "propio"}
       and quitada == [filas6[1]] and dest_q6 is None and aplicada == filas6 and dest_a6 == filas6[1]
       and dest_f6 is None and dest_fq6 is None and fuera == filas6
       and _SD6["conteo"] == {"conteo": True} and _SD6["hallazgos"] == {"hallazgos": {"tabla": ["id", "title", "severity", "target"]}} and _SD6["plazo"] == {"remediacion_plazo": True},
       "apply_row_action mueve, agrega la SECCION_NUEVA, quita y aplica; los índices fuera de rango devuelven None; SECCION_DEFECTO tiene las formas fijas")
    ok("REQ-RPT-104", _pr6({"filas": ["2"], "titulo-es-1": ["A"], "tipo-1": ["texto"], "titulo-es-2": ["B"], "tipo-2": ["conteo"], "pide": ["titulo"]}) == [{"titulo-es": "A", "tipo": "texto"}, {"titulo-es": "B", "tipo": "conteo"}]
       and _pr6({"filas": ["0"]}) is None and _pr6({"filas": ["13"]}) is None and _pr6({"filas": ["dos"]}) is None and _pr6({}) is None,
       "parse_rows: filas entero de 1 a 12; cualquier otra forma es None (el POST dará 400)")


def _check_preview(ok, ctx, base, xdg5, pl5x) -> None:
    import builtins
    from findings_web_pkg import plantillas_views as _pv

    real_web_open, real_os_open, real_bi_open = io_safe.web_open, os.open, builtins.open
    # --- T7: GET del editor, marcado y vista previa de ejemplo ---
    os.environ["XDG_CONFIG_HOME"] = str(xdg5)  # el editor trabaja sobre la biblioteca de T5 (crear63b, mk63)
    for hueco7 in sorted(pl5x.glob("llena*.json"))[-3:]:
        os.remove(hueco7)  # fixture: deja sitio bajo el tope para los archivos nuevos de T7
    from findings_pkg.branding import Plantilla as _Pl7, template_mtime as _tm7
    from findings_pkg.report import report_model as _rm7
    from findings_web_pkg import chrome as _ch7
    st_e7, hd_e7, cuerpo_e7 = request(ctx, "/plantillas/editar/crear63b")
    st_e7t, _, _ = request(ctx, "/plantillas/editar/tecnico")
    st_e7n, _, _ = request(ctx, "/plantillas/editar/nope63x")
    ok("REQ-RPT-104", st_e7 == 200 and st_e7t == 404 and st_e7n == 404,
       "el editor de una local da 200; el de tecnico y el de un nombre fuera de la foto, 404 (AC2)")
    sin_js7 = re.sub(r"<script>.*?</script>", "", cuerpo_e7, flags=re.S)
    ok("REQ-RPT-104", 'data-divisor' in sin_js7 and 'data-editor-abrir' in sin_js7 and '<form id="plantilla"' in sin_js7 and 'data-guard' in sin_js7
       and re.search(r'<time data-guardado datetime="\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z">', sin_js7)
       and all(m in sin_js7 for m in ('data-fila', 'data-soltar')) and all(m not in sin_js7 for m in ('data-vista-js', 'data-md-bar', 'data-retenida', 'data-descarga', 'id="borrador"'))
       and markup_problems(cuerpo_e7, script=True) == [],
       "el editor trae los ganchos propios (data-divisor, data-editor-abrir, data-guard, time[data-guardado]) y ninguno de los ajenos en el marcado (PAGE_JS es el mismo y no cuenta); marcado limpio (AC6)")
    acciones7 = re.findall(r'formaction="([^"]+)"', cuerpo_e7)
    ok("REQ-RPT-104", acciones7 and all(re.fullmatch(r"/plantillas/editar/crear63b(#fila-\d+|#fila-movida|#vista-previa)", f) for f in acciones7),
       "REQ-RPT-056: todo formaction del editor es {base}/editar/{n}#fila-<entero> o {base}/editar/{n}#vista-previa")
    ok("REQ-RPT-104", 'value="crear63b"' in cuerpo_e7 and 'name="etiqueta"' in cuerpo_e7 and 'name="markdown"' in cuerpo_e7
       and all(f'name="pide" value="{k}"' in cuerpo_e7 for k in ("titulo", "cliente", "periodo", "version", "autor", "clasificacion"))
       and 'name="visto"' in cuerpo_e7 and 'name="ficha"' in cuerpo_e7 and 'name="filas"' in cuerpo_e7
       and 'name="tipo-dibujado-' in cuerpo_e7 and '>Aplicar tipo</button>' in cuerpo_e7 and '>Quitar sección</button>' in cuerpo_e7
       and 'name="agregar" value="1"' in cuerpo_e7 and 'name="mover" value="1:arriba"' in cuerpo_e7 and 'aria-label="Subir ' in cuerpo_e7,
       "el formulario trae etiqueta, markdown, las seis casillas pide, los ocultos visto/ficha/filas/tipo-dibujado y los botones de fila con aria-label")
    muestra = _pv.MUESTRA_HALLAZGOS
    modelo7 = _rm7(muestra, "es", "tecnico", None, "", {"tecnico": _Pl7("tecnico", "", base)})
    ok("REQ-RPT-104", all(f"F-{k}" in json.dumps(modelo7, ensure_ascii=False) for k in (1, 2, 3, 4))
       and all(r["severity"] == s for r, s in zip(muestra, ("critical", "high", "medium", "low"))),
       "la muestra de hallazgos es ficticia y los cuatro salen por report_model, uno por severidad (AC2)")
    ok("REQ-RPT-104", 'Vista previa con datos de ejemplo. No muestra hallazgos de ningún workspace.' in cuerpo_e7
       and 'aria-label="Vista previa · A4"' in cuerpo_e7 and 'Reporte de ejemplo' in cuerpo_e7 and 'app.ejemplo.test' in cuerpo_e7,
       "la vista previa avisa que es de ejemplo y dibuja la muestra con la plantilla editada")

    x63b = {**base, "etiqueta": "X 063B", "borrador": ["titulo", "cliente", "periodo", "version", "autor", "clasificacion", "x_alpha", "x_beta"],
            "secciones": [{"titulo": {"es": "Alfa", "en": "Alfa"}, "prosa": "x_alpha"},
                          {"titulo": {"es": "Beta", "en": "Beta"}, "cuadro": "x_beta"},
                          {"titulo": {"es": "Hall", "en": "Hall"}, "hallazgos": {"tabla": ["id", "title", "severity", "target"],
                                                                                "ficha": "completa", "campos": ["capturas", "repro", "summary"]}}]}
    (pl5x / "x63b.json").write_text(json.dumps(x63b, ensure_ascii=False), encoding="utf-8")
    st_x7, _, cuerpo_x7 = request(ctx, "/plantillas/editar/x63b")
    ocultos_x7 = re.findall(r'<input type="hidden" name="campo-\d+" value="x_[a-z0-9_]*">', cuerpo_x7)
    ok("REQ-RPT-104", st_x7 == 200 and len(ocultos_x7) == 2 and cuerpo_x7.count("x_") == 2,
       f"x_ aparece sólo en el value de un campo-<i>: dos ocultos y nada más (st={st_x7}, ocultos={len(ocultos_x7)}, count={cuerpo_x7.count('x_')})")
    sample_en = request(ctx, "/plantillas/editar/x63b", "idioma=en")[2]
    sample_fields = form_with(sample_en, "/plantillas/editar/x63b")["fields"]
    ok("REQ-RPT-104", 'Sample report' in sample_en and 'Sample text for this section.' in sample_en
       and 'Column 1' in sample_en and 'Session never expires' in sample_en and 'Reporte de ejemplo' not in sample_en
       and sample_fields.get("idioma") == "en" and sample_fields.get("campos-3") == ["capturas", "repro", "summary"]
       and 'Reporte de ejemplo' in request(ctx, "/plantillas/editar/x63b", "idioma=otro")[2],
       "the template language selects localized sample prose, tables and rows, defaulting to Spanish")

    aperturas7: list[str] = []
    with mock.patch.object(io_safe, "web_open", lambda *a, **k: (aperturas7.append("/".join(str(x) for x in a[:2])), real_web_open(*a, **k))[1]), \
         mock.patch("os.open", lambda p, *a, **k: (aperturas7.append(os.fsdecode(p) if isinstance(p, (bytes, bytearray)) else str(p)), real_os_open(p, *a, **k))[1]), \
         mock.patch("builtins.open", lambda f, *a, **k: (aperturas7.append(str(f)), real_bi_open(f, *a, **k))[1]), \
         mock.patch.object(_pv, "read_ledger", side_effect=AssertionError("read_ledger llamado desde el editor")), \
         mock.patch.object(_pv, "read_draft", side_effect=AssertionError("read_draft llamado desde el editor")), \
         mock.patch.object(_pv, "locate_workspace", side_effect=AssertionError("locate_workspace llamado desde el editor")):
        st_s7, _, cuerpo_s7 = request(ctx, "/w/ws63b/plantillas/editar/crear63b")
        st_en7, _, cuerpo_en7 = request(ctx, "/w/ws63b/plantillas/editar/crear63b", "idioma=en")
    ok("REQ-RPT-104", st_s7 == st_en7 == 200 and "Sample report" in cuerpo_en7
       and not any("/engagements/" in p for p in aperturas7) and "CENTINELA-063B" not in cuerpo_s7 + cuerpo_en7,
       "el editor bajo un workspace no abre nada del workspace ni nombra su contenido: la muestra es la única fuente")
    ok("REQ-RPT-104", prefijo_ok(cuerpo_s7, "ws63b") == prefijo_ok(cuerpo_en7, "ws63b") == [],
       "R2-01: el editor bajo /w/<ws> mantiene todo (también la barra) bajo el prefijo pedido")
    technical = form_with(cuerpo_en7, "/plantillas/editar/crear63b")
    original = json.loads((pl5x / "crear63b.json").read_bytes())

    def submit_technical(action):
        return request(ctx, technical["action"], method="POST", extra=SAME_ORIGIN,
                       body=urlencode_seq({**technical["fields"], "accion": action}).encode())

    preview = submit_technical("previsualizar")
    saved = submit_technical("guardar")
    ok("REQ-RPT-104", preview[0] == 200 and "data-sin-guardar" not in form_with(preview[2], technical["action"])["attrs"]
       and saved[0] == 303 and saved[1].get("location") == technical["action"] + "?idioma=en"
       and all(form_with(preview[2], action)["fields"]["volver"] == saved[1]["location"] for action in ("/tema", "/barra"))
       and json.loads((pl5x / "crear63b.json").read_bytes()) == original,
       "the actual checked fields of an English technical preview survive a native preview and save, including evidence and captures")

    st_h1, _, cuerpo_h1 = request(ctx, "/plantillas/editar/crear63b", "hecho=creada")
    st_h2, _, cuerpo_h2 = request(ctx, "/plantillas/editar/mk63", "hecho=importada")
    st_h3, _, cuerpo_h3 = request(ctx, "/plantillas/editar/crear63b", "hecho=otra-cosa")
    ok("REQ-RPT-104", st_h1 == 200 and '<details class="bloque" id="identidad" open' in cuerpo_h1 and "Plantilla creada. Puedes cambiar su nombre visible en «Identidad»." in cuerpo_h1
       and st_h2 == 200 and "Plantilla importada." in cuerpo_h2
       and "permite formato en el texto (negritas, listas y capturas)" in cuerpo_h2
       and st_h3 == 200 and "Plantilla creada" not in cuerpo_h3,
       "?hecho=creada abre «Identidad» con su frase; ?hecho=importada suma la línea de formato con markdown; un valor ajeno se ignora (P63B-03)")

    col63b = {**base, "etiqueta": "Colores 063B", "acento": "propio", "colores": {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}}
    (pl5x / "col63b.json").write_text(json.dumps(col63b, ensure_ascii=False), encoding="utf-8")
    st_c7, hd_c7, cuerpo_c7 = request(ctx, "/plantillas/editar/col63b")
    ok("REQ-RPT-104", st_c7 == 200 and cuerpo_c7.count("<style>") == 2
       and "<style>" + _ch7.molde_css(col63b["colores"]) + "</style>" in cuerpo_c7
       and f"sha256-{_ch7._sha256_b64(_ch7.VIEW_CSS['plantillas'])}" in hd_c7["content-security-policy"]
       and f"sha256-{_ch7._sha256_b64(_ch7.molde_css(col63b['colores']))}" in hd_c7["content-security-policy"],
       "REQ-RPT-071: una local con colores propios sirve dos <style> (el segundo, el molde exacto) y la CSP con los dos hashes")
    ok("REQ-RPT-104", _tm7("crear63b") is not None and _tm7("nope63x") is None,
       "template_mtime: la hora de la local sin leer el archivo; None si no existe o no es regular")

    # IF4 (T16): el HTML del editor, cerrado y sin comillas sueltas (rojo primero)
    zona_if4 = "".join(re.findall(r'<form id="plantilla".*?</form>', cuerpo_c7 + cuerpo_e7, re.S))
    ok("REQ-RPT-104", st_c7 == 200 and cuerpo_e7.count('<select name="tipo-1"') == 1 and len(zona_if4) > 2000
       and all(re.search(rf'<label>[^<]*<select name="{fid}">(?:<option[^>]*>[^<]*</option>)*</select></label>', cuerpo_c7)
               for fid in ("encabezado-izq", "encabezado-der", "pie-izq", "pie-der"))
       and '""' not in zona_if4,
       "IF4: las cuatro etiquetas de posición cierran su <label> tras el </select>, y en el formulario del editor no queda ninguna comilla suelta ni valor vacío (REQ-RPT-104)")
