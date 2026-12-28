"""Pinned templates, page headers, colors and page breaks."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import html
import json
import os
import re
from pathlib import Path
from urllib.parse import urlencode

from findings import PINNED_DIR, PIN_KEY, Refusal, TEMPLATES_DIR, load_templates, pinned_path
from findings_pkg.branding import contrast_ratio
from findings_web_pkg.chrome import CSS_MAX_BYTES, VIEW_CSP_JS, VIEW_CSS
from findings_web_pkg.core import Ctx, esc, read_ledger
from findings_web_pkg.report_views import DOWNLOAD_CSS_HASHES, download_css, print_csp, read_draft, save_draft

from .markup import form_with, visible_text
from .support import HOSTILE, conecta_reporte, make_workspace, request


def selftest_spec063a_web(ok, tmp: Path) -> None:
    """spec 063a T4 (REQ-RPT-106, con las enmiendas 051 y 054): el encabezado/pie (`running`) y el salto de
    página en la vista previa, el `.html` y el `.imprimir`; la caja del contador de @page en la descarga; y el
    CSS por vista. El vocabulario y el almacén de copias se falsan en L; aquí se comprueba la superficie HTML/CSP."""
    import copy
    from findings_web_pkg.report_views import PAGE_BOX, PAGE_PREVIEW, RUNNING_PRINT_CSS, DARK_RUNNING_PRINT_CSS
    from findings_web_pkg.chrome import RUNNING_CSS, PN_CSS
    root = tmp / "run63"
    row = {"id": "F-0001", "title": "t", "severity": "high", "status": "confirmed", "target": "tg",
           "corroboration": "c", "summary": "s", "evidence": {"command": "c", "artifact": "a", "quote": "q", "output": "o"}}
    ws = make_workspace(root, "runw", [row])
    tdir = tmp / "run63tpl"
    tdir.mkdir()
    base63 = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))

    def plantilla(nombre: str, etiqueta: str, cab: tuple, pie: tuple, oscura: bool = False) -> dict:
        d = copy.deepcopy(base63)
        d["etiqueta"], d["encabezado"], d["pie"] = etiqueta, list(cab), list(pie)
        if oscura:
            d["tema"] = "oscuro"
        for sp in d["secciones"]:
            if "hallazgos" in sp:
                sp["pagina_nueva"] = True
        (tdir / f"{nombre}.json").write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
        return d

    d_corre = plantilla("corre", "Corre Claro", ("titulo", "cliente"), ("clasificacion", "pagina"))
    plantilla("corre-o", "Corre Oscuro", ("titulo", "cliente"), ("clasificacion", "pagina"), oscura=True)
    plantilla("vc", "Cabecera Vacia", ("vacio", "vacio"), ("clasificacion", "vacio"))  # el pie propio hace `running`; el encabezado vacío no debe sacar `thead`
    plantilla("nc", "Sin Contador", ("titulo", "cliente"), ("clasificacion", "vacio"))
    plantillas_caja = {"e0": (("pagina", "titulo"), ("clasificacion", "vacio")),
                       "e1": (("titulo", "pagina"), ("clasificacion", "vacio")),
                       "b0": (("vacio", "vacio"), ("pagina", "clasificacion"))}
    for nombre, (cab, pie) in plantillas_caja.items():
        plantilla(nombre, f"Caja {nombre} Claro", cab, pie)
        plantilla(nombre + "o", f"Caja {nombre} Oscuro", cab, pie, oscura=True)

    (ws / ".gekko-web" / "borradores").mkdir(parents=True, exist_ok=True)
    titulo63, cliente63 = "Título Ya", "Clienta Ya"
    for tipo in ("corre", "corre-o", "vc", "nc", "e0", "e0o", "e1", "e1o", "b0", "b0o"):
        (ws / ".gekko-web" / "borradores" / f"{tipo}.json").write_text(
            json.dumps({"titulo": titulo63, "cliente": cliente63}, ensure_ascii=False), encoding="utf-8")
    ctx63 = dataclasses.replace(Ctx(root, 4988, True), templates=tdir)
    clasif63 = d_corre["textos"]["es"]["clasificacion"]

    def descarga63(ext: str, tipo: str) -> tuple[int, dict, str]:
        q63 = urlencode({"tipo": tipo, "idioma": "es", "ledger": read_ledger(root, "runw").digest,
                         "borrador": read_draft(ws, tipo, load_templates(tdir)[0])[1]})
        return request(ctx63, f"/w/runw/reporte.{ext}", q63)

    st63, _, prev63 = request(ctx63, "/w/runw/reporte", "tipo=corre&idioma=es")
    ok("REQ-RPT-106", st63 == 200
           and f'<div class="pp pp-a"><span>{html.escape(titulo63)}</span><span>{html.escape(cliente63)}</span></div>' in prev63
           and f'<div class="pp pp-b"><span>{html.escape(clasif63)}</span><span>{html.escape(PAGE_PREVIEW)}</span></div>' in prev63,
       "la vista previa Documento lleva pp-a con el encabezado y pp-b con el pie y el contador `N / M`")
    ok("REQ-RPT-106", prev63.count('<section class="pn">') == 1,
       "la clase `pn` sale sólo en la sección marcada, en la vista previa")
    st63, _, prev_md63 = request(ctx63, "/w/runw/reporte", "tipo=corre&idioma=es&vista=md")
    ok("REQ-RPT-106", st63 == 200 and '<div class="pp pp-a">' not in prev_md63 and '<div class="pp pp-b">' not in prev_md63 and 'class="pn"' not in prev_md63,
       "la vista Markdown no lleva franjas ni `pn`: `strips` sólo en Documento")
    hrefs63 = {}
    for ext in ("html", "imprimir"):
        m63 = re.search(rf'href="(/[^"]*?/reporte\.{ext}\?[^"]+)"', prev63)
        hrefs63[ext] = html.unescape(m63.group(1)) if m63 else None
    ok("REQ-RPT-106", hrefs63["html"] and hrefs63["imprimir"], "la página con `running` enlaza sus descargas")
    st63, _, doc_html = request(ctx63, *(hrefs63["html"].split("?", 1)))
    ok("REQ-RPT-106", st63 == 200
           and f'<thead class="print-head"><tr><td><div class="pp"><span>{html.escape(titulo63)}</span><span>{html.escape(cliente63)}</span></div></td></tr></thead>' in doc_html
           and f'<tfoot class="print-foot"><tr><td><div class="pp"><span>{html.escape(clasif63)}</span><span></span></div></td></tr></tfoot>' in doc_html,
       "el `.html` con `running` lleva `thead.print-head` con dos `<span>` y un `tfoot` con dos `<span>`, el del contador vacío")
    st63, _, doc_print = request(ctx63, *(hrefs63["imprimir"].split("?", 1)))
    ok("REQ-RPT-106", st63 == 200 and '<thead class="print-head">' in doc_print and '<div class="pp"><span>' in doc_print,
       "el `.imprimir` con `running` lleva el mismo `thead.print-head`")
    st63, _, prev_vc = request(ctx63, "/w/runw/reporte", "tipo=vc&idioma=es")
    st63, _, doc_vc = descarga63("imprimir", "vc")
    ok("REQ-RPT-106", '<div class="pp pp-a">' not in prev_vc and '<div class="pp pp-b">' in prev_vc
           and '<thead class="print-head">' not in doc_vc and '<tfoot class="print-foot"><tr><td><div class="pp">' in doc_vc,
       "encabezado [vacio, vacio]: la fila vacía no va ni en la vista previa, y la descarga no lleva `thead`")
    estilos63 = {}
    esperadas63 = {"e0": (("encabezado", 0), False), "e0o": (("encabezado", 0), True),
                   "e1": (("encabezado", 1), False), "e1o": (("encabezado", 1), True),
                   "b0": (("pie", 0), False), "b0o": (("pie", 0), True),
                   "corre": (("pie", 1), False), "corre-o": (("pie", 1), True)}
    for tipo, (clave63, oscuro) in esperadas63.items():
        st63, _, body63 = descarga63("imprimir", tipo)
        estilo63 = re.search(r"<style>(.*?)</style>", body63, re.S).group(1)
        estilos63[tipo] = estilo63
        caja63 = PAGE_BOX[clave63]
        encontradas = set(re.findall(r"@(top-left|top-right|bottom-left|bottom-right)\{", estilo63))
        ok("REQ-RPT-106", st63 == 200 and encontradas == {caja63}
               and ((caja63 == "bottom-right") == ("@bottom-right{" in estilo63))
               and 'content:counter(page) " / " counter(pages)' in estilo63,
           f"contador en {clave63} ({'oscuro' if oscuro else 'claro'}): todo `@<caja>{{` va a la misma caja y no queda `@bottom-right{{` si la caja es otra")
    st63, _, body_nc = descarga63("imprimir", "nc")
    estilo_nc = re.search(r"<style>(.*?)</style>", body_nc, re.S).group(1)
    ok("REQ-RPT-106", st63 == 200 and estilo_nc.count("content:none") == 1 and "counter(page)" not in estilo_nc,
       "sin `pagina` en ninguna posición: `content:none` reemplaza al contador, una sola vez")
    ok("REQ-RPT-106", "break-before:page" not in VIEW_CSS["report"] and ".doc .pn{" in VIEW_CSS["report"]
           and '<section class="pn">' in doc_html and '<section class="pn">' in doc_print,
       "`pn` sale en vista previa, `.html` e `.imprimir` sólo en la marcada; `break-before:page` sólo en las descargas")
    ok("REQ-RPT-106", estilos63["corre-o"].find(DARK_RUNNING_PRINT_CSS) > estilos63["corre-o"].find(RUNNING_CSS) >= 0
           and contrast_ratio("#a4b1cd", "#141d2b") >= 4.5,
       "CA8: en el `.imprimir` oscuro el `<style>` trae `.print-wrap .pp{color:#A4B1CD}` después de `RUNNING_CSS`, y su contraste sobre #141D2B pasa 4,5")
    ok("REQ-RPT-106", DARK_RUNNING_PRINT_CSS not in estilos63["corre"] and RUNNING_CSS in estilos63["corre"]
           and RUNNING_PRINT_CSS in estilos63["corre"],
       "en tema claro la regla oscura del running no está, y RUNNING_CSS/RUNNING_PRINT_CSS sí")
    ok("REQ-RPT-054", all(len(c) <= CSS_MAX_BYTES for c in VIEW_CSS.values()) and RUNNING_CSS in VIEW_CSS["report"] and PN_CSS in VIEW_CSS["report"]
           and not any(x in VIEW_CSS[v] for x in (RUNNING_CSS, PN_CSS) for v in ("base", "analysis", "kb")),
       f"RUNNING_CSS y PN_CSS están en la vista `report` y en ninguna otra; cada vista sigue bajo CSS_MAX_BYTES ({max(len(c) for c in VIEW_CSS.values())} B la mayor)")
    css_tec63, hash_tec63 = download_css(load_templates()[0]["tecnico"])
    ok("REQ-RPT-106", hash_tec63 == DOWNLOAD_CSS_HASHES[load_templates()[0]["tecnico"].datos["acento"]] and RUNNING_PRINT_CSS not in css_tec63,
       "cero-diff: sin las claves, la descarga de `tecnico` sigue usando el atajo de DOWNLOAD_CSS_HASHES")
    veneno63 = " ".join(HOSTILE) + " \u202e \x1b[31m"
    r63 = None
    try:
        save_draft(ws, "vc", json.dumps({"titulo": veneno63 + "\u2028"}, ensure_ascii=False).encode(), "ninguno", load_templates(tdir)[0])
    except Refusal as error:
        r63 = error
    ok("REQ-RPT-051", r63 is not None and "titulo" in str(r63) and not (ws / ".gekko-web" / "borradores" / "vc.json").read_text(encoding="utf-8").find(veneno63) != -1,
       "U+2028 en un campo de una línea: el borrador se rechaza nombrando `titulo` y el archivo anterior sigue intacto")
    visto63 = read_draft(ws, "corre", load_templates(tdir)[0])[1]
    save_draft(ws, "corre", json.dumps({"titulo": veneno63, "cliente": veneno63, "clasificacion": veneno63, "autor": veneno63}, ensure_ascii=False).encode(), visto63, load_templates(tdir)[0])
    st63, _, prev_h = request(ctx63, "/w/runw/reporte", "tipo=corre&idioma=es")
    ok("REQ-RPT-051", st63 == 200 and esc(veneno63) in prev_h and html.escape(veneno63) not in prev_h and "<script>alert(1)</script>" not in prev_h
           and all(veneno63 not in m63.group(1) for m63 in re.finditer(r"<style>(.*?)</style>", prev_h, re.S)),
       "HOSTILE + bidi + ESC en titulo/cliente/clasificacion/autor del borrador: salen escapados en la vista y no aparecen en ningún `<style>`")
    st63, _, doc_h = descarga63("html", "corre")
    ok("REQ-RPT-051", st63 == 200 and esc(veneno63) in doc_h and all(veneno63 not in m63.group(1) for m63 in re.finditer(r"<style>(.*?)</style>", doc_h, re.S)),
       "en el `.html` con `running` el veneno del encabezado escapado no contamina el `<style>`")

    # ---- T6: la foto de la copia fijada en la web (REQ-RPT-105, con 050, 057 y 099)
    from findings_web_pkg.report_views import VERSION_CHIP, AVISO_AUSENTE, ACTUALIZAR_BOTON
    outer_xdg63 = os.environ["XDG_CONFIG_HOME"]
    try:
        xdg63 = tmp / "xdg63s"
        os.environ["XDG_CONFIG_HOME"] = str(xdg63)
        almacen63 = xdg63 / "gekko" / "plantillas-fijadas"
        almacen63.mkdir(parents=True)
        lib63 = tmp / "lib63"
        lib63.mkdir()
        vieja63 = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
        vieja63["etiqueta"] = "Tecnico Viejo"
        cruda_vieja63 = json.dumps(vieja63, ensure_ascii=False).encode("utf-8")
        sha_vieja63 = hashlib.sha256(cruda_vieja63).hexdigest()
        nueva63 = copy.deepcopy(vieja63)
        nueva63["etiqueta"] = "Tecnico Nuevo"
        nueva63["encabezado"] = ["titulo", "vacio"]
        (lib63 / "tecnico.json").write_bytes(cruda_vieja63)
        (lib63 / "ejecutivo.json").write_bytes((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
        (almacen63 / f"tecnico-{sha_vieja63}.json").write_bytes(cruda_vieja63)
        ws_ant = make_workspace(root, "pinn", [row])
        (ws_ant / ".gekko-web" / "borradores").mkdir(parents=True, exist_ok=True)
        (ws_ant / ".gekko-web" / "borradores" / "tecnico.json").write_text(
            json.dumps({"resumen": "R Anterior", PIN_KEY: sha_vieja63}, ensure_ascii=False), encoding="utf-8")
        (lib63 / "tecnico.json").write_text(json.dumps(nueva63, ensure_ascii=False), encoding="utf-8")  # la biblioteca ya cambió
        ctx_ant = dataclasses.replace(Ctx(root, 4987, True), templates=lib63)
        st_ant, _, body_ant = request(ctx_ant, "/w/pinn/reporte", "tipo=tecnico&idioma=es")
        ok("REQ-RPT-105", st_ant == 200 and body_ant.count(VERSION_CHIP) == 2
               and re.search(r'Tecnico Nuevo(?:<span class="chip">local</span>)?<span class="chip">versión anterior</span>', body_ant)
               and re.search(r'Tecnico Nuevo(?:<span class="chip">local</span>)?<span class="chip">versión anterior</span> · ES', body_ant)
               and not re.search(r'English.*?versión anterior', body_ant.split('<main>')[1], re.S) and not re.search(r'<a[^>]*tipo=ejecutivo[^>]*>.*?versión anterior', body_ant, re.S),
           "el distintivo está en la opción del formato abierto y en el resumen de «Configuración», y en ninguna otra")
        ok("REQ-RPT-105", '<div class="editor-body"><div class="notice" role="status"><p>Este reporte usa una versión anterior de «Tecnico Nuevo»' in body_ant
               and ACTUALIZAR_BOTON in body_ant and "tus textos del borrador se conservan" in body_ant,
           "el aviso de versión anterior es hijo directo de `.editor-body` (fuera de los `<details>`), con el botón y la ayuda")
        ok("REQ-RPT-099", "Tecnico Nuevo" in body_ant and "Tecnico Viejo" not in body_ant,
           "la etiqueta mostrada es la de la biblioteca, aunque dibuje la copia fijada")
        ok("REQ-RPT-105", "pp pp-a" not in body_ant and f"plantilla={sha_vieja63}" in html.unescape(body_ant),
           "la copia fija el diseño (la vista previa no lleva el encabezado que añadió la biblioteca) y las descargas apuntan al sha de la copia")
        st_ant, _, body_ant_md = request(ctx_ant, "/w/pinn/reporte", "tipo=tecnico&idioma=es&vista=md")
        q_ant = {"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "pinn").digest,
                 "borrador": read_draft(ws_ant, "tecnico", load_templates(lib63)[0])[1], "plantilla": sha_vieja63}
        codies63 = [request(ctx_ant, f"/w/pinn/reporte.{ext}", urlencode(q_ant))[0] for ext in ("md", "html", "imprimir")]
        ok("REQ-RPT-105", codies63 == [200, 200, 200], "con la copia válida las tres descargas responden 200")
        q_bib = {**q_ant, "plantilla": load_templates(lib63)[0]["tecnico"].sha256}
        ok("REQ-RPT-050", all(request(ctx_ant, f"/w/pinn/reporte.{ext}", urlencode(q_bib))[0] == 409 for ext in ("md", "html", "imprimir")),
           "pedir la descarga con la sha de la biblioteca cuando la copia es otra da 409")

        ws_aus = make_workspace(root, "pinn2", [row])
        (ws_aus / ".gekko-web" / "borradores").mkdir(parents=True)
        (ws_aus / ".gekko-web" / "borradores" / "tecnico.json").write_text(
            json.dumps({"resumen": "R Ausente", PIN_KEY: "0" * 64}, ensure_ascii=False), encoding="utf-8")
        st_aus, _, body_aus = request(ctx_ant, "/w/pinn2/reporte", "tipo=tecnico&idioma=es")
        ok("REQ-RPT-105", st_aus == 200 and AVISO_AUSENTE in body_aus and ACTUALIZAR_BOTON in body_aus
               and "la copia de la plantilla no está en este equipo" in body_aus
               and "El borrador no es válido" not in body_aus and "el borrador guardado no es válido" not in body_aus,
           "copie ausente: aviso `alert` con botón, motivo de exportación bloqueado, y ni el aviso de borrador inválido ni su motivo")
        q_aus = {"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "pinn2").digest,
                 "borrador": read_draft(ws_aus, "tecnico", load_templates(lib63)[0])[1], "plantilla": load_templates(lib63)[0]["tecnico"].sha256}
        respuestas_aus = [request(ctx_ant, f"/w/pinn2/reporte.{ext}", urlencode(q_aus))[2] for ext in ("md", "html", "imprimir")]
        ok("REQ-RPT-105", all(b == "La copia de la plantilla no está disponible. <a href=\"/w/pinn2/reporte\">Abrir reporte</a></p>" or b.startswith("<p>La copia de la plantilla no está disponible.") for b in respuestas_aus)
               and all(request(ctx_ant, f"/w/pinn2/reporte.{ext}", urlencode(q_aus))[0] == 409 for ext in ("md", "html", "imprimir")),
           "tres 409 con «La copia de la plantilla no está disponible.» y su enlace")

        xdg_mala63 = tmp / "x<d&63t"
        os.environ["XDG_CONFIG_HOME"] = str(xdg_mala63)
        almacen_mala63 = xdg_mala63 / "gekko" / "plantillas-fijadas"
        almacen_mala63.mkdir(parents=True)
        (almacen_mala63 / f"tecnico-{chr(48) * 64}.json").write_bytes(cruda_vieja63[:len(cruda_vieja63) // 2])  # la copia del PIN de pinn2, truncada: no casa con su nombre
        st_mala, _, body_mala = request(ctx_ant, "/w/pinn2/reporte", "tipo=tecnico&idioma=es")
        ruta_mala63 = str(xdg_mala63 / "gekko" / "plantillas-fijadas" / f"tecnico-{chr(48) * 64}.json")
        ok("REQ-RPT-105", st_mala == 200 and '<code class="ruta">' in body_mala and esc(ruta_mala63) in body_mala
               and "&lt;d&amp;63t" in body_mala and ACTUALIZAR_BOTON not in body_mala
               and "la copia de la plantilla no es válida" not in body_aus and "la copia de la plantilla no es válida" in body_mala
               and "El borrador no es válido" not in body_mala and "el borrador guardado no es válido" not in body_mala,
           "copia mala: aviso con la ruta escapada dentro de `<code class=\"ruta\">` y sin botón; el motivo de bloqueo es el suyo")
        ok("REQ-RPT-105", all(request(ctx_ant, f"/w/pinn2/reporte.{ext}", urlencode(q_aus))[0] == 409 for ext in ("md", "html", "imprimir")),
           "copia mala: los tres 409 también")
        os.environ["XDG_CONFIG_HOME"] = str(xdg63)

        ws_host = make_workspace(root, "pinn3", [row])
        (ws_host / ".gekko-web" / "borradores").mkdir(parents=True)
        (ws_host / ".gekko-web" / "borradores" / "tecnico.json").write_text(
            json.dumps({"resumen": "R", PIN_KEY: "../x"}, ensure_ascii=False), encoding="utf-8")
        st_host, _, body_host = request(ctx_ant, "/w/pinn3/reporte", "tipo=tecnico&idioma=es")
        q_host = {"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "pinn3").digest,
                  "borrador": read_draft(ws_host, "tecnico", load_templates(lib63)[0])[1], "plantilla": load_templates(lib63)[0]["tecnico"].sha256}
        ok("REQ-RPT-105", st_host == 200 and "El borrador no es válido" in body_host
               and all(request(ctx_ant, f"/w/pinn3/reporte.{ext}", urlencode(q_host))[0] == 409 for ext in ("md", "html", "imprimir")),
           "referencia hostil plantada a mano: aviso de borrador inválido y tres 409")

        lib_vacia63 = tmp / "lib63-vacia"
        lib_vacia63.mkdir()
        (lib_vacia63 / "ejecutivo.json").write_bytes((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
        ctx_sin63 = dataclasses.replace(Ctx(root, 4987, True), templates=lib_vacia63)
        st_bor, _, body_bor = request(ctx_sin63, "/w/pinn/reporte", "tipo=tecnico&idioma=es")
        ok("REQ-RPT-105", st_bor == 200 and "No disponible" in body_bor
               and "El borrador y la copia de esta plantilla siguen guardados; vuelven a estar disponibles si pones de nuevo una plantilla con este nombre en la carpeta de plantillas locales." in body_bor
               and all(request(ctx_sin63, f"/w/pinn/reporte.{ext}", urlencode(q_ant))[0] == 404 for ext in ("md", "html", "imprimir")),
           "plantilla borrada con borrador: «No disponible» y la línea; las descargas dan 404")
        lib_supl63 = tmp / "lib63-supl"
        lib_supl63.mkdir()
        (lib_supl63 / "tecnico.json").write_text(json.dumps(nueva63, ensure_ascii=False), encoding="utf-8")
        (lib_supl63 / "ejecutivo.json").write_bytes((TEMPLATES_DIR / "ejecutivo.json").read_bytes())
        supl63 = copy.deepcopy(nueva63)
        supl63["etiqueta"] = "Supl 63"
        cruda_supl63 = json.dumps(supl63, ensure_ascii=False).encode("utf-8")
        (lib_supl63 / "supl63.json").write_bytes(cruda_supl63)
        ws_huerf63 = make_workspace(root, "pinn5", [row])
        (ws_huerf63 / ".gekko-web" / "borradores").mkdir(parents=True)
        (ws_huerf63 / ".gekko-web" / "borradores" / "supl63.json").write_text(json.dumps({"resumen": "Huerfana"}, ensure_ascii=False), encoding="utf-8")
        ws_sin63 = make_workspace(root, "pinn4", [row])
        ctx_supl63 = dataclasses.replace(Ctx(root, 4987, True), templates=lib_supl63)
        (lib_supl63 / "supl63.json").unlink()
        st_bor2, _, body_bor2 = request(ctx_supl63, "/w/pinn5/reporte", "tipo=supl63&idioma=es")
        ok("REQ-RPT-105", st_bor2 == 200 and "No disponible" in body_bor2
               and "El borrador y la copia de esta plantilla siguen guardados; vuelven a estar disponibles si pones de nuevo una plantilla con este nombre en la carpeta de plantillas locales." in body_bor2
               and all(request(ctx_supl63, f"/w/pinn5/reporte.{ext}", urlencode({"tipo": "supl63", "idioma": "es", "ledger": read_ledger(root, "pinn5").digest, "borrador": "ninguno"}))[0] == 404 for ext in ("md", "html", "imprimir")),
           "plantilla borrada con borrador propio: «No disponible», la línea, y 404 en las descargas")
        st_sin, _, body_sin = request(ctx_supl63, "/w/pinn4/reporte", "tipo=supl63&idioma=es")
        ok("REQ-RPT-105", st_sin == 200 and "No disponible" not in body_sin, "sin borrador propio: la caída a Técnico de hoy")
        (lib_supl63 / "supl63.json").write_bytes(cruda_supl63)
        st_rev2, _, body_rev2 = request(ctx_supl63, "/w/pinn5/reporte", "tipo=supl63&idioma=es")
        ok("REQ-RPT-105", st_rev2 == 200 and "No disponible" not in body_rev2 and "Supl 63" in body_rev2, "al volver la plantilla a la biblioteca, se sirve de nuevo")
        (lib_vacia63 / "tecnico.json").write_text(json.dumps(nueva63, ensure_ascii=False), encoding="utf-8")
        st_rev, _, body_rev = request(ctx_sin63, "/w/pinn/reporte", "tipo=tecnico&idioma=es")
        ok("REQ-RPT-105", st_rev == 200 and VERSION_CHIP in body_rev and "No disponible" not in body_rev,
           "al volver el archivo a la biblioteca, se sirve con la copia y el distintivo")
        ok("REQ-RPT-105", st_rev == 200 and body_rev.count("tipo=tecnico&") >= 1 and f'tecnico-{sha_vieja63}' not in re.search(r'<span>Formato</span>.*?</div></div>', body_rev, re.S).group(0),
           "CA6: las opciones del selector «Formato» son sólo las de la biblioteca; ninguna es la copia fijada")
        st_copia, _, body_copia = request(ctx_sin63, "/w/pinn4/reporte", f"tipo=tecnico-{sha_vieja63}&idioma=es")
        ok("REQ-RPT-105", st_copia == 200 and "No disponible" not in body_copia and "El borrador no es válido" not in body_copia,
           "?tipo=tecnico-<sha> no abre la copia: cae a Técnico como hoy un nombre que no está")
    finally:
        os.environ["XDG_CONFIG_HOME"] = outer_xdg63

    # ---- T5: colores propios: el molde (REQ-RPT-106 AC3, con 054, 071, 052/056, 100 y CA7)
    from findings_web_pkg.chrome import molde_css as molde63, _style_csp as csp63, PAGE_JS_HASH as pjs63, ACCENT_CSS as ACCENT_CSS63
    cent63 = "CENTINELA63"
    d_prop = copy.deepcopy(base63)
    d_prop["etiqueta"] = f"Propio {cent63}"
    d_prop["acento"] = "propio"
    d_prop["colores"] = colores63 = {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}
    d_prop["textos"]["es"]["subtitulo"] = f"Subtitulo {cent63}"
    (tdir / "propio.json").write_text(json.dumps(d_prop, ensure_ascii=False), encoding="utf-8")
    (ws / ".gekko-web" / "borradores" / "propio.json").write_text(
        json.dumps({"titulo": f"Titulo {cent63}", "cliente": f"Clienta {cent63}"}, ensure_ascii=False), encoding="utf-8")
    st63, hd_prop, prev_prop = request(ctx63, "/w/runw/reporte", "tipo=propio&idioma=es")
    hojas_prop = re.findall(r"<style>(.*?)</style>", prev_prop, re.S)
    ok("REQ-RPT-106", st63 == 200 and len(hojas_prop) == 2 and hojas_prop[0] == VIEW_CSS["report"] and hojas_prop[1] == molde63(colores63),
       'la página de una plantilla `propio` tiene dos `<style>`: el primero es VIEW_CSS["report"] sin cambios y el segundo es exactamente molde_css(colores)')
    ok("REQ-RPT-106", hd_prop["content-security-policy"] == csp63(VIEW_CSS["report"], molde63(colores63)) + f"; script-src 'sha256-{pjs63}'" + conecta_reporte(ctx63.port, "runw", prev_prop),
       "spec 064b T5 (regla 12, anotada): la cabecera CSP de la página `propio` trae los dos hashes, el `script-src` y el `connect-src` de su fragmento")
    ok("REQ-RPT-054", sum(len(hoja) for hoja in hojas_prop) <= CSS_MAX_BYTES,
       f"la suma de los `<style>` de la página `propio` cabe en CSS_MAX_BYTES ({sum(len(hoja) for hoja in hojas_prop)} B)")
    st63, hd_corre, body_corre = request(ctx63, "/w/runw/reporte", "tipo=corre&idioma=es")
    ok("REQ-RPT-071", hd_corre["content-security-policy"] == VIEW_CSP_JS["report"] + conecta_reporte(ctx63.port, "runw", body_corre),
       "spec 064b T5 (regla 12, anotada): sin `colores`, la CSP de la página del reporte es VIEW_CSP_JS[\"report\"] más el `connect-src` de su fragmento")
    st63, hd_impr, body_impr = descarga63("imprimir", "propio")
    estilo_impr = re.search(r"<style>(.*?)</style>", body_impr, re.S).group(1)
    digest_impr63 = base64.b64encode(hashlib.sha256(estilo_impr.encode()).digest()).decode()
    meta_impr63 = html.unescape(re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', body_impr).group(1))
    ok("REQ-RPT-052", st63 == 200 and hd_impr["content-security-policy"] == print_csp(digest_impr63)
           and meta_impr63.startswith("default-src 'none'; ") and f"sha256-{digest_impr63}" in meta_impr63,
       "en el `.imprimir` `propio` la CSP de la cabecera HTTP es la de siempre sobre el sha256 del `<style>`, y el `<meta>` lleva ese mismo sha")
    ok("REQ-RPT-056", estilo_impr.endswith(molde63(colores63)), "el `<style>` del `.imprimir` `propio` termina en el molde")
    cabeceras63 = " ".join(hd_impr.values()) + " " + " ".join(hd_prop.values())
    ok("REQ-RPT-052", all(cent63 not in hoja for hoja in hojas_prop + [estilo_impr]) and cent63 not in cabeceras63
           and " style=" not in prev_prop and " style=" not in body_impr,
       "la centinela de `etiqueta`, `textos` y el borrador no aparece en ningún `<style>` ni en ninguna cabecera, y no hay ningún `style=`")
    ok("UI", len(re.findall(r"<style>", prev63)) == 1, "sin `colores` no hay segundo `<style>` (la página de `corre` sigue con uno)")

    def reglas_var(css: str) -> list[tuple[str, str]]:
        reglas = []
        for trozo in css.split("}"):
            partes = trozo.split("{")
            if len(partes) >= 2:
                reglas.append((partes[-2].strip(), partes[-1]))
        return reglas

    sin_pilote63 = [(sel, cuerpo) for sel, cuerpo in reglas_var(VIEW_CSS["report"]) if re.search(r"var\(--(al|an|ab)[,)]", cuerpo)]
    ok("REQ-RPT-106", sin_pilote63 and all(sel.startswith(".acento ") for sel, _ in sin_pilote63),
       f"CA7: en VIEW_CSS[\"report\"] las {len(sin_pilote63)} reglas que usan var(--al/--an/--ab) empiezan todas por `.acento `")
    est_propio = ACCENT_CSS63 + molde63(colores63)
    con_pilote63 = [(sel, cuerpo) for sel, cuerpo in reglas_var(estilo_impr) if re.search(r"var\(--(al|an|ab)[,)]", cuerpo)]
    ok("REQ-RPT-106", con_pilote63 and all(sel.startswith(".acento ") for sel, _ in con_pilote63),
       f"CA7: en el CSS de la descarga `propio` las {len(con_pilote63)} reglas con var(--al/--an/--ab) (con o sin respaldo) empiezan todas por `.acento `")
    forma63 = form_with(prev_prop, "/reporte/borrador")["fields"]
    st63, hd_422, body_422 = request(ctx63, "/w/runw/reporte/borrador", method="POST",
                                     body=urlencode({**forma63, "usar_papel": "pergamino"}, doseq=True).encode(),
                                     extra={"Sec-Fetch-Site": "same-origin"})
    hojas_422 = re.findall(r"<style>(.*?)</style>", body_422, re.S)
    ok("REQ-RPT-106", st63 == 422 and len(hojas_422) == 2 and hojas_422[1] == molde63(colores63)
           and hd_422["content-security-policy"] == hd_prop["content-security-policy"],
       "CA7: el 422 de un «Guardar» con papel inválido trae los dos `<style>` y la misma CSP que el GET")
    st63, hd_200, body_200 = request(ctx63, "/w/runw/reporte/borrador", method="POST",
                                     body=urlencode({**forma63, "accion": "previsualizar"}, doseq=True).encode(),
                                     extra={"Sec-Fetch-Site": "same-origin"})
    hojas_200 = re.findall(r"<style>(.*?)</style>", body_200, re.S)
    ok("REQ-RPT-106", st63 == 200 and len(hojas_200) == 2 and hojas_200[1] == molde63(colores63)
           and hd_200["content-security-policy"] == hd_prop["content-security-policy"],
       "CA7: la respuesta 200 de «Vista previa» trae los dos `<style>` y la misma CSP con los dos hashes")

    # ---- T7 · «Guardar» y «Usar la versión actual» (REQ-RPT-105; enmienda 048 con A1)
    from findings_pkg.branding import brand_root as brand_root63
    ok("REQ-RPT-105", str(brand_root63()).startswith(str(tmp)),
       "brand_root() cae dentro del tmp del selftest: el almacén de copias también")
    root7 = tmp / "post63"
    ws7 = make_workspace(root7, "gsav", [row])
    make_workspace(root7, "gsav2", [row])
    tdir7 = tmp / "post63tpl"
    tdir7.mkdir()
    molde7 = copy.deepcopy(base63)
    molde7["etiqueta"] = "Molde 63"
    (tdir7 / "molde.json").write_text(json.dumps(molde7, ensure_ascii=False), encoding="utf-8")
    ctx7 = dataclasses.replace(Ctx(root7, 4990, True), templates=tdir7)
    sha_molde = lambda: load_templates(tdir7)[0]["molde"].sha256
    dpath7 = lambda wsname, tipo="molde": root7 / "engagements" / wsname / ".gekko-web" / "borradores" / f"{tipo}.json"
    store63 = brand_root63() / Path(*PINNED_DIR)
    def post7(wsname: str, extra: dict) -> tuple[int, dict, str]:
        _, _, prev = request(ctx7, f"/w/{wsname}/reporte", "tipo=molde&idioma=es")
        forma = form_with(prev, "/reporte/borrador")["fields"]
        return request(ctx7, f"/w/{wsname}/reporte/borrador", method="POST",
                       body=urlencode({**forma, **extra}, doseq=True).encode(), extra={"Sec-Fetch-Site": "same-origin"})
    st_g, _, _ = post7("gsav", {"accion": "guardar", "resumen": "HOLA-63"})
    j7 = json.loads(dpath7("gsav").read_text(encoding="utf-8"))
    copia1 = pinned_path("molde", sha_molde())
    ok("REQ-RPT-105", st_g == 303 and j7.get("resumen") == "HOLA-63" and j7.get(PIN_KEY) == sha_molde()
           and copia1.is_file() and hashlib.sha256(copia1.read_bytes()).hexdigest() == sha_molde(),
       "el primer «Guardar» escribe el borrador con `PIN_KEY` al sha de la biblioteca y publica la copia en el almacén")
    st_p, _, body_p = request(ctx7, "/w/gsav/reporte", "tipo=molde&idioma=es")
    ok("REQ-RPT-105", st_p == 200 and VERSION_CHIP not in body_p, "con la copia igual a la vigente no hay distintivo «versión anterior»")
    q7 = urlencode({"tipo": "molde", "idioma": "es", "ledger": read_ledger(root7, "gsav").digest, "borrador": read_draft(ws7, "molde", load_templates(tdir7)[0])[1]})
    hoja = lambda b: (m := re.search(r"<div class=\"paper\".*?(?=</section>)", b, re.S)) and m.group(0)
    _, _, body_antes = request(ctx7, "/w/gsav/reporte", "tipo=molde&idioma=es")
    bajes_antes = [request(ctx7, f"/w/gsav/reporte.{ext}", q7)[:3] for ext in ("md", "html", "imprimir")]
    molde7b = copy.deepcopy(molde7)
    molde7b["etiqueta"] = "Molde 63B"
    (tdir7 / "molde.json").write_text(json.dumps(molde7b, ensure_ascii=False), encoding="utf-8")
    st_p2, _, body_ahora = request(ctx7, "/w/gsav/reporte", "tipo=molde&idioma=es")
    bajes_ahora = [request(ctx7, f"/w/gsav/reporte.{ext}", q7)[:3] for ext in ("md", "html", "imprimir")]
    _, _, body_nuevo = request(ctx7, "/w/gsav2/reporte", "tipo=molde&idioma=es")
    ok("REQ-RPT-105", hoja(body_ahora) == hoja(body_antes) and bajes_ahora == bajes_antes
           and "Molde 63B" in body_ahora and "Molde 63B" in body_nuevo and VERSION_CHIP in body_ahora,
       "cambiada la plantilla en la biblioteca, la hoja de la vista previa y las tres descargas quedan byte a byte iguales; otro workspace sin borrador ve la nueva, y el fijado lleva el distintivo")
    sha_a63 = hashlib.sha256(copia1.read_bytes()).hexdigest()
    antes_almacen = sorted(f.name for f in store63.iterdir())
    st_u, _, _ = post7("gsav", {"accion": "actualizar"})
    j7b = json.loads(dpath7("gsav").read_text(encoding="utf-8"))
    ok("REQ-RPT-105", st_u == 303 and j7b.get(PIN_KEY) == sha_molde() and copia1.is_file()
           and hashlib.sha256(copia1.read_bytes()).hexdigest() == sha_a63 != sha_molde()  # la copia vieja sigue ahí, con sus bytes
           and {hashlib.sha256(f.read_bytes()).hexdigest() for f in store63.iterdir()} == {hashlib.sha256(f.read_bytes()).hexdigest() for f in map(store63.joinpath, antes_almacen)} | {sha_molde()},
       "«Usar la versión actual» desde «anterior»: 303, la copia nueva en el almacén, la anterior intacta, y `PIN_KEY` con el sha nuevo")
    _, _, body_post = request(ctx7, "/w/gsav/reporte", "tipo=molde&idioma=es")
    ok("REQ-RPT-105", st_u == 303 and VERSION_CHIP not in body_post, "tras actualizar, el distintivo desaparece")
    (tdir7 / "molde.json").write_text(json.dumps(molde7b, ensure_ascii=False), encoding="utf-8")
    st_c1a, _, body_c1a = post7("gsav", {"accion": "guardar", "titulo": "T-PORTADA-63"})
    molde7c = copy.deepcopy(molde7b)
    molde7c["borrador"] = [k for k in molde7c["borrador"] if k != "titulo"]
    (tdir7 / "molde.json").write_text(json.dumps(molde7c, ensure_ascii=False), encoding="utf-8")
    bytes_c1 = dpath7("gsav").read_bytes()
    store_c1 = sorted(f.name for f in store63.iterdir())
    st_c1, _, body_c1 = post7("gsav", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_c1a == 303 and st_c1 == 422 and "no tiene el campo «Título»" in body_c1
           and dpath7("gsav").read_bytes() == bytes_c1 and sorted(f.name for f in store63.iterdir()) == store_c1,
       "la vigente pierde un campo de portada con texto: 422 con su rótulo, sin escribir ni fijar")
    molde7d = copy.deepcopy(molde7b)  # parte de B: conserva «titulo», añade el campo propio
    molde7d["borrador"] = [*molde7d["borrador"], "x_extra63"]
    molde7d["secciones"] = [*molde7d["secciones"], {"titulo": {"es": "Notas", "en": "Notes"}, "prosa": "x_extra63"}]
    (tdir7 / "molde.json").write_text(json.dumps(molde7d, ensure_ascii=False), encoding="utf-8")
    st_x0, _, _ = post7("gsav", {"accion": "actualizar"})  # la copia fijada pasa a ser D, con su campo propio
    st_x, _, _ = post7("gsav", {"accion": "guardar", "x_extra63": "TEXTO PROPIO 63"})  # con la copia D por delante, el campo propio se puede escribir
    (tdir7 / "molde.json").write_text(json.dumps(molde7b, ensure_ascii=False), encoding="utf-8")
    st_c1x, _, body_c1x = post7("gsav", {"accion": "actualizar"})
    aviso_c1x = next((m for m in re.findall(r'<p class="notice[^"]*"[^>]*>(.*?)</p>', body_c1x, re.S) if "No se guardó nada" in m), "")
    ok("REQ-RPT-105", st_x0 == 303 and st_x == 303 and st_c1x == 422 and "no tiene un campo con texto de este borrador" in aviso_c1x
           and "x_extra63" not in aviso_c1x,
       "la vigente pierde un campo propio con texto: 422 genérico, con texto fijo y sin la clave `x_…`")
    st_422t, _, _ = post7("gsav", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_422t == 422, "el mismo 422 vale para «actualizar» con el campo propio perdido")
    make_workspace(root7, "gsav3", [row])
    st_t0, _, _ = post7("gsav3", {"accion": "guardar", "resumen": "Con tamanos"})  # la vigente de ahora trae `capturas`; la copia fijada también
    molde7e = copy.deepcopy(molde7b)
    for _sp63 in molde7e["secciones"]:
        if "hallazgos" in _sp63 and "campos" in _sp63["hallazgos"]:
            _sp63["hallazgos"]["campos"] = [c for c in _sp63["hallazgos"]["campos"] if c != "capturas"]
    (tdir7 / "molde.json").write_text(json.dumps(molde7e, ensure_ascii=False), encoding="utf-8")
    bytes_t = dpath7("gsav3").read_bytes()
    j_t = json.loads(bytes_t.decode("utf-8"))
    j_t["tamanos"] = {"a" * 64: "pequeña"}  # `grande` es el default: se filtraría al escribir y no llegaría a la validación
    dpath7("gsav3").write_text(json.dumps(j_t, ensure_ascii=False), encoding="utf-8")
    st_t, _, _ = post7("gsav3", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_t0 == 303 and st_t == 422 and dpath7("gsav3").read_bytes() == json.dumps(j_t, ensure_ascii=False).encode("utf-8"),
       "hay `tamanos` y la vigente no tiene capturas ni `markdown`: 422 sin escribir")
    sha_mala63 = "e" * 64
    dpath7("gsav2").parent.mkdir(parents=True, exist_ok=True)
    dpath7("gsav2").write_text(json.dumps({"resumen": "R", PIN_KEY: sha_mala63}, ensure_ascii=False), encoding="utf-8")
    pinned_path("molde", sha_mala63).parent.mkdir(parents=True, exist_ok=True)
    pinned_path("molde", sha_mala63).write_bytes(b"{")
    st_ml, _, body_ml = post7("gsav2", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_ml == 409 and "La copia de la plantilla no es válida" in body_ml and 'class="ruta"' in body_ml,
       "el «actualizar» forjado sobre una copia mala recibe el mismo 409, con la ruta del archivo")
    dpath7("gsav2").write_text(json.dumps({"resumen": "SIN-PIN-63"}, ensure_ascii=False), encoding="utf-8")
    st_np, _, _ = post7("gsav2", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_np == 303 and json.loads(dpath7("gsav2").read_text(encoding="utf-8")).get(PIN_KEY) == sha_molde(),
       "sin referencia, «actualizar» equivale a «Guardar»: 303 y fija la biblioteca vigente")
    pinned_path("molde", sha_mala63).unlink()
    sha_au63 = "f" * 64
    (tdir7 / "molde.json").write_text(json.dumps(molde7b, ensure_ascii=False), encoding="utf-8")  # la vigente (B) no tiene ese campo propio
    dpath7("gsav2").write_text(json.dumps({"x_titular63": "TEXTO FIJO 63", PIN_KEY: sha_au63}, ensure_ascii=False), encoding="utf-8")
    bytes_au = dpath7("gsav2").read_bytes()
    st_au_g, _, body_au_g = post7("gsav2", {"accion": "guardar"})
    st_au, _, body_au = post7("gsav2", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_au_g == 409 and "usa «Usar la versión actual»" in body_au_g
           and st_au == 422 and "x_titular63" not in body_au and dpath7("gsav2").read_bytes() == bytes_au
           and not pinned_path("molde", sha_au63).exists(),
       "C1: copia ausente, la vigente sin el campo propio con texto: «Guardar» 409, `actualizar` 422 sin la clave, y borrador y almacén quedan iguales")
    (tdir7 / "molde.json").write_text(json.dumps(molde7b, ensure_ascii=False), encoding="utf-8")
    molde7h = copy.deepcopy(molde7b)
    molde7h["borrador"] = [*molde7h["borrador"], "x_cua63"]
    molde7h["secciones"] = [*molde7h["secciones"], {"titulo": {"es": "Tabla", "en": "Table"}, "cuadro": "x_cua63"}]  # ya trae su sección
    (tdir7 / "molde.json").write_text(json.dumps(molde7h, ensure_ascii=False), encoding="utf-8")
    dpath7("gsav2").write_text(json.dumps({"x_cua63": "encabezado | columna\nfila | de | más", PIN_KEY: sha_au63}, ensure_ascii=False), encoding="utf-8")  # texto que `cuadro` no parsea como tabla
    bytes_a2 = dpath7("gsav2").read_bytes()
    st_a2g, _, _ = post7("gsav2", {"accion": "guardar"})
    st_a2, _, body_a2 = post7("gsav2", {"accion": "actualizar"})
    ok("REQ-RPT-105", st_a2g == 409 and st_a2 == 409 and "no puede mostrar" in body_a2 and 'class="ruta"' in body_a2
           and dpath7("gsav2").read_bytes() == bytes_a2,
       "A2: la vigente declara `cuadro` un campo que en disco es prosa: los dos dan 409 con la ruta del borrador, y los bytes quedan iguales")
    dpath7("gsav2").write_text(json.dumps({"resumen": "texto", "clave_rara": "x"}, ensure_ascii=False), encoding="utf-8")
    bytes_a1 = dpath7("gsav2").read_bytes()
    st_a1, _, body_a1 = post7("gsav2", {"accion": "guardar"})
    ok("REQ-RPT-105", st_a1 == 409 and "Arréglalo a mano en este archivo" in body_a1 and str(dpath7("gsav2")) in html.unescape(body_a1) and dpath7("gsav2").read_bytes() == bytes_a1,
       "A1: un borrador inválido con texto da 409 con su aviso y la ruta, y no se toca el archivo")
    dpath7("gsav2").write_text(json.dumps({"titulo": 5}, ensure_ascii=False), encoding="utf-8")
    st_a1b, _, _ = post7("gsav2", {"accion": "guardar"})
    ok("REQ-RPT-105", st_a1b == 303 and json.loads(dpath7("gsav2").read_text(encoding="utf-8")) == {"idioma": "es", PIN_KEY: sha_molde()},
       "A1: un borrador inválido sin texto se sobrescribe como hoy, con 303")
    dpath7("gsav2").write_text('{"resumen": "texto"', encoding="utf-8")
    st_ca11, _, _ = post7("gsav2", {"accion": "guardar"})
    ok("REQ-RPT-105", st_ca11 == 303 and json.loads(dpath7("gsav2").read_text(encoding="utf-8")).get(PIN_KEY) == sha_molde(),
       "CA11: un borrador que no parsea se sobrescribe como hoy, con 303")
    dpath7("gsav2").write_text(json.dumps({"resumen": "pre"}, ensure_ascii=False), encoding="utf-8")
    bytes_pre = dpath7("gsav2").read_bytes()
    st_prev63, _, _ = post7("gsav2", {"accion": "previsualizar", "resumen": "NO FIJAR"})
    ok("REQ-RPT-105", st_prev63 == 200 and dpath7("gsav2").read_bytes() == bytes_pre,
       "con «Vista previa» no se escribe nada: ni el borrador ni la copia")
    st_pin_f, _, body_pf = post7("gsav2", {"accion": "guardar"})
    ok("REQ-RPT-105", st_pin_f == 303 and dpath7("gsav2").read_text(encoding="utf-8").count(PIN_KEY) == 1, "una escritura normal deja una sola referencia a la copia")

    # T10 · lenguaje: el texto visible no filtra el vocabulario interno (REQ-RPT-105, CA3)
    # Fixture realista: la biblioteca del workspace incluye las incorporadas + un `molde` local (como en el servidor real).
    JARGON = ("snapshot", "sha", "slug", "json", "x_", "charset", "req-", "validate_template", "one_line")
    def jargon_hit63(body: str) -> list[str]:
        texto_visto = visible_text(body).casefold()
        return [f"{p63} en «{texto_visto[max(0, texto_visto.index(p63) - 25):texto_visto.index(p63) + 25]}»" for p63 in JARGON if p63 in texto_visto]
    tdirJ = tmp / "jarg63tpl"
    tdirJ.mkdir()
    for inc in ("tecnico.json", "ejecutivo.json"):
        (tdirJ / inc).write_bytes((TEMPLATES_DIR / inc).read_bytes())
    moldeJ = copy.deepcopy(molde7)
    (tdirJ / "molde.json").write_text(json.dumps(moldeJ, ensure_ascii=False), encoding="utf-8")
    ctx7J = dataclasses.replace(ctx7, templates=tdirJ)
    make_workspace(root7, "jarg", [row])
    def post7J(wsname: str, extra: dict) -> tuple[int, dict, str]:
        _, _, prev = request(ctx7J, f"/w/{wsname}/reporte", "tipo=molde&idioma=es")
        forma = form_with(prev, "/reporte/borrador")["fields"]
        return request(ctx7J, f"/w/{wsname}/reporte/borrador", method="POST",
                       body=urlencode({**forma, "resumen": "J-TEXT", **extra}, doseq=True).encode(), extra={"Sec-Fetch-Site": "same-origin"})
    st_j0, _, _ = post7J("jarg", {"accion": "guardar", "resumen": "J-TEXT"})
    sha_j0 = hashlib.sha256((tdirJ / "molde.json").read_bytes()).hexdigest()  # la copia válida que «Guardar» fijó
    moldeJ2 = copy.deepcopy(moldeJ)
    moldeJ2["etiqueta"] = "Molde 63J"
    (tdirJ / "molde.json").write_text(json.dumps(moldeJ2, ensure_ascii=False), encoding="utf-8")
    _, _, page_ant63 = request(ctx7J, "/w/jarg/reporte", "tipo=molde&idioma=es")  # anterior: la biblioteca cambió
    dpath7("jarg").write_text(json.dumps({"resumen": "J-TEXT", PIN_KEY: "c" * 64}, ensure_ascii=False), encoding="utf-8")
    _, _, page_aus63 = request(ctx7J, "/w/jarg/reporte", "tipo=molde&idioma=es")
    ruta_j63 = pinned_path("molde", "c" * 64)
    ruta_j63.parent.mkdir(parents=True, exist_ok=True)
    ruta_j63.write_bytes(b'{"x": 1}')
    _, _, page_mal63 = request(ctx7J, "/w/jarg/reporte", "tipo=molde&idioma=es")
    dpath7("jarg").parent.joinpath("sinplantilla63.json").write_text(json.dumps({"resumen": "J"}, ensure_ascii=False), encoding="utf-8")
    _, _, page_hue63 = request(ctx7J, "/w/jarg/reporte", "tipo=sinplantilla63&idioma=es")
    dpath7("jarg").write_text(json.dumps({"resumen": "J", PIN_KEY: "c" * 64}, ensure_ascii=False), encoding="utf-8")
    st_j1, _, body_j1 = post7J("jarg", {"accion": "actualizar"})  # 409 de la copia mala
    moldeJ3 = copy.deepcopy(moldeJ2)
    moldeJ3["borrador"] = [k for k in moldeJ3["borrador"] if k != "titulo"]
    (tdirJ / "molde.json").write_text(json.dumps(moldeJ3, ensure_ascii=False), encoding="utf-8")
    dpath7("jarg").write_text(json.dumps({"titulo": "TEXTO-PORTADA-63", PIN_KEY: "0" * 64}, ensure_ascii=False), encoding="utf-8")
    st_j2, _, body_j2 = post7J("jarg", {"accion": "actualizar"})  # 422 de C1: la portada perdida
    molde63x = copy.deepcopy(moldeJ2)
    molde63x["borrador"] = molde63x["borrador"] + ["x_extra63"]
    molde63x["secciones"] = [*molde63x["secciones"], {"titulo": {"es": "Notas", "en": "Notes"}, "prosa": "x_extra63"}]
    (tdirJ / "molde.json").write_text(json.dumps(molde63x, ensure_ascii=False), encoding="utf-8")
    dpath7("jarg").write_text(json.dumps({"resumen": "J-TEXT", PIN_KEY: sha_j0}, ensure_ascii=False), encoding="utf-8")  # vuelta a la copia válida, en versión anterior
    _, _, page_ok63 = request(ctx7J, "/w/jarg/reporte", "tipo=molde&idioma=es")
    forma_ant63 = form_with(page_ok63, "/reporte/borrador")["fields"]
    st_act63, _, _ = request(ctx7J, "/w/jarg/reporte/borrador", method="POST",
                             body=urlencode({**forma_ant63, "accion": "actualizar"}, doseq=True).encode(),
                             extra={"Sec-Fetch-Site": "same-origin"})  # pasar a la copia vigente, que sí tiene el campo propio
    _, _, page_cor63 = request(ctx7J, "/w/jarg/reporte", "tipo=molde&idioma=es")
    forma_vieja63 = form_with(page_cor63, "/reporte/borrador")["fields"]
    st_save63, _, _ = request(ctx7J, "/w/jarg/reporte/borrador", method="POST",
                              body=urlencode({**forma_vieja63, "resumen": "primera", "x_extra63": "texto propio 63", "accion": "guardar"}, doseq=True).encode(),
                              extra={"Sec-Fetch-Site": "same-origin"})  # el borrador guarda un campo propio, cuya clave interna empieza por `x_`
    st_j3, _, body_j3 = request(ctx7J, "/w/jarg/reporte/borrador", method="POST",
                                body=urlencode({**forma_vieja63, "resumen": "segunda", "accion": "guardar"}, doseq=True).encode(),
                                extra={"Sec-Fetch-Site": "same-origin"})  # 409 de guardado obsoleto
    hits63 = {k: jargon_hit63(v) for k, v in (("anterior", page_ant63), ("ausente", page_aus63), ("mala", page_mal63),
                                             ("borrada", page_hue63), ("409-actualizar", body_j1), ("422-C1", body_j2), ("409-obsoleto", body_j3))}
    ok("REQ-RPT-105", st_j0 == 303 and st_j1 == 409 and st_j2 == 422 and st_j3 == 409 and all(v == [] for v in hits63.values()),
       f"el texto visible del reporte en los estados anterior, ausente, mala y plantilla borrada, y en los 409/422 de «actualizar», de C1 y de guardado obsoleto, no contiene ninguna palabra del vocabulario interno; hits: { {k: v for k, v in hits63.items() if v} }")
    ok("REQ-RPT-105", st_act63 == 303 and st_save63 == 303 and "x_extra63:" not in visible_text(body_j3) and "extra63: texto propio 63" in visible_text(body_j3)
           and "resumen: segunda" not in visible_text(body_j3),
       "el 409 obsoleto muestra el texto guardado vigente del campo propio como «extra63: …», sin la marca interna `x_`, y no guarda la segunda intención")
    ok("REQ-RPT-105", page_ant63.count(VERSION_CHIP) == 2 and page_aus63.count(VERSION_CHIP) == 0 and page_mal63.count(VERSION_CHIP) == 0,
       "el distintivo «versión anterior» sale sólo con la copia anterior —dos lugares: el Formato abierto y el resumen de Configuración— y no con la copia ausente ni con la mala (P063A-I-02)")
    ok("REQ-RPT-105", "json" not in visible_text(page_mal63) and "no es válida" in visible_text(page_mal63)
           and "json" in visible_text(page_mal63.replace('class="ruta"', 'class="x-ruta"')),
       "la ruta del aviso vive en <code class=\"ruta\"> y `visible_text` la salta: sin ese salto la misma página sí diría «json», y con él el aviso sigue leyéndose")
    ruta_j63.unlink()
