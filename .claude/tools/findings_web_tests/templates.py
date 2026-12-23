"""Template listing, navigation, validation and local storage."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
from pathlib import Path
from unittest import mock

from findings import (
    TEMPLATES_DIR, brand_root, color_problems, label_ok, line_ok, load_templates, pagina_repetida,
    validate_template,
)
from findings_pkg import io_safe
from findings_pkg.branding import TEMPLATE_MAX_BYTES as _IH_MAX, contrast_ratio
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.core import (
    Ctx, MAX_BODY, PLANTILLA_IMPORT_MAX_BODY, PLANTILLA_MAX_BODY, body_limit, esc,
)

from .markup import markup_problems
from .support import make_workspace, request
from .template_fixtures import IMPORT_HOSTIL, prefijo_ok
from .template_import import check_template_actions


def selftest_spec063b_web(ok, tmp: Path) -> None:
    """Spec 063b: /plantillas — rutas, prefijo, navegación y lista (T2, REQ-RPT-104)."""
    import builtins as _bi
    from findings_web_pkg import plantillas_views as _pv
    xdg = tmp / "xdg-063b"
    (xdg / "gekko" / "plantillas").mkdir(parents=True)
    with mock.patch.dict(os.environ, XDG_CONFIG_HOME=str(xdg)):
        base = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
        datos_loc = {**base, "etiqueta": "Propia 063B"}
        (xdg / "gekko" / "plantillas" / "local63b.json").write_text(json.dumps(datos_loc, ensure_ascii=False), encoding="utf-8")
        datos_hostil = {**base, "etiqueta": "Prueba 'x' «y»"}
        (xdg / "gekko" / "plantillas" / "hostil63b.json").write_text(json.dumps(datos_hostil, ensure_ascii=False), encoding="utf-8")
        root = tmp / "raiz-063b"
        ws = make_workspace(root, "ws63b", [{"id": "F-1", "title": "CENTINELA-063B", "severity": "high", "status": "confirmed", "corroboration": "señal", "target": "lab"}])
        (ws / ".gekko-web" / "borradores").mkdir(parents=True)
        (ws / ".gekko-web" / "borradores" / "local63b.json").write_text(json.dumps({"titulo": "CENTINELA-063B"}, ensure_ascii=False), encoding="utf-8")
        ctx = Ctx(root, 4998, True)

        st_l, hd_l, cuerpo_l = request(ctx, "/plantillas")
        lis = re.findall(r'<li><span>(.*?)</span>(.*?)</li>', cuerpo_l, re.S)
        li_local = next((x for x in lis if "Propia 063B" in x[0]), ("", ""))
        li_tecnico = next((x for x in lis if "Técnico" in x[0]), ("", ""))
        ok("REQ-RPT-104", st_l == 200 and "Propia 063B" in cuerpo_l
           and 'class="chip"' in li_local[0] and 'href="/plantillas/editar/local63b">Editar</a>' in li_local[1]
           and li_tecnico[0] and 'class="chip"' not in li_tecnico[0] and "Editar" not in li_tecnico[1]
           and f'href="/plantillas?base=local63b">Clonar</a>' in li_local[1]
           and f'href="/plantillas/exportar/local63b">Exportar</a>' in li_local[1],
           "GET /plantillas da 200; la local lleva «local» y «Editar», tecnico y ejecutivo no (REQ-RPT-104)")
        ok("REQ-RPT-104", "Prueba &#x27;x&#x27; «y»" in cuerpo_l and markup_problems(cuerpo_l, script=True) == [],
           "la etiqueta con comilla sale escapada en la lista y el marcado no tiene problemas (AC2)")
        ok("REQ-RPT-104", '<style>' + _chrome.VIEW_CSS["plantillas"] + '</style>' in cuerpo_l and hd_l["content-security-policy"] == _chrome.VIEW_CSP_JS["plantillas"],
           "/plantillas sirve el <style> de su vista con la CSP de ese texto más el script (REQ-RPT-100)")
        ok("REQ-RPT-104", _chrome.VIEW_CSS["report"] == "".join(text for part, text in _chrome._PARTS if part in ("base", "report")),
           "la vista report sigue siendo base+report sin el trozo plantillas (REQ-RPT-100)")

        st_ws, hd_ws, cuerpo_ws = request(ctx, "/w/ws63b/plantillas")
        ok("REQ-RPT-104", st_ws == 200 and 'class="ws-name">ws63b' in cuerpo_ws
           and '<a class="back-link" href="/w/ws63b/reporte">← Volver al reporte</a>' in cuerpo_ws
           and 'href="/w/ws63b/reporte" aria-current="page"' in cuerpo_ws,
           "GET /w/<ws>/plantillas da 200 con la barra del workspace, «← Volver al reporte» y «Reporte» como actual")
        ok("REQ-RPT-104", prefijo_ok(cuerpo_ws, "ws63b") == [], "R2-01: todos los href/action/formaction de la página quedan bajo /w/<ws>/plantillas (salvo el volver)")
        st_nada, _, _ = request(ctx, "/w/nada/plantillas")
        ok("REQ-RPT-104", st_nada == 404, "GET /w/nada/plantillas da 404: el prefijo sólo vale con un workspace existente")

        aperturas: list[str] = []
        real_web_open, real_os_open, real_bi_open = io_safe.web_open, os.open, _bi.open
        def spy_web_open(*a, **k):
            aperturas.append("/".join(str(x) for x in a[:2]))
            return real_web_open(*a, **k)
        def spy_os_open(path, *a, **k):
            aperturas.append(os.fsdecode(path) if isinstance(path, (bytes, bytearray)) else str(path))
            return real_os_open(path, *a, **k)
        def spy_bi_open(file, *a, **k):
            aperturas.append(str(file))
            return real_bi_open(file, *a, **k)
        with mock.patch.object(io_safe, "web_open", spy_web_open), mock.patch("os.open", spy_os_open), mock.patch("builtins.open", spy_bi_open), \
             mock.patch.object(_pv, "read_ledger", side_effect=AssertionError("read_ledger llamado desde /plantillas")), \
             mock.patch.object(_pv, "read_draft", side_effect=AssertionError("read_draft llamado desde /plantillas")), \
             mock.patch.object(_pv, "locate_workspace", side_effect=AssertionError("locate_workspace llamado desde /plantillas")):
            st_s1, _, cuerpo_s1 = request(ctx, "/plantillas")
            st_s2, _, cuerpo_s2 = request(ctx, "/w/ws63b/plantillas")
        ok("REQ-RPT-104", st_s1 == 200 and st_s2 == 200 and not any("/engagements/" in p for p in aperturas)
           and "CENTINELA-063B" not in cuerpo_s1 and "CENTINELA-063B" not in cuerpo_s2,
           "la página no abre ningún archivo del workspace ni nombra su contenido: ni ledger, ni borrador (TB9)")

        st_pc, _, _ = request(ctx, "/plantillas/crear", method="POST", body=b"nombre=x")
        st_pcn, _, _ = request(ctx, "/w/nada/plantillas/crear", method="POST", body=b"")
        ok("REQ-RPT-104", st_pc == 400 and st_pcn == 405,
           "POST /plantillas/crear con un formulario incompleto da 400 (desde T5: ya existe el manejo) y POST /w/nada/plantillas/crear da 405: el workspace no existe")

        ok("REQ-RPT-019", body_limit("/plantillas/editar/x") == PLANTILLA_MAX_BODY
           and body_limit("/w/a/plantillas/editar/x") == PLANTILLA_MAX_BODY
           and body_limit("/w/a/plantillas/importar", "multipart/form-data; boundary=x") == PLANTILLA_IMPORT_MAX_BODY
           and body_limit("/plantillas/crear") == MAX_BODY,
           "los topes nuevos: crear usa MAX_BODY, importa el archivo más el formulario, editar hasta tres plantillas (REQ-RPT-019)")

        st_rep, _, cuerpo_rep = request(ctx, "/w/ws63b/reporte")
        ok("REQ-RPT-104", st_rep == 200 and '<div class="cfg-field"><span>Plantillas</span><a href="/w/ws63b/plantillas">Gestionar plantillas</a></div>' in cuerpo_rep,
           "el reporte lleva «Gestionar plantillas» con el enlace a /w/<ws>/plantillas")

        ok("REQ-RPT-104", all(len(d) <= _IH_MAX for desc, d in IMPORT_HOSTIL if desc != "tope")
           and next(len(d) for desc, d in IMPORT_HOSTIL if desc == "tope") == _IH_MAX + 1,
           "cada entrada hostil mide como mucho TEMPLATE_MAX_BYTES: prueba su defensa y no el tamaño; la de «tope» lo pasa por uno (TB4)")
        _check_template_storage(ok, tmp, ctx, base, xdg)
        check_template_actions(ok, tmp, ctx, base)


def _check_template_storage(ok, tmp, ctx, base, xdg) -> None:
    # T3: las reglas extraídas de validate_template, sobre una tabla corta de valores en el límite (REQ-RPT-104)
    ok("REQ-RPT-104", label_ok("a" * 24, 24) and not label_ok("a" * 25, 24) and not label_ok("1abc", 24) and label_ok("Prueba 'x' «y»", 24),
       "label_ok: 24 caracteres valen y 25 no; «1abc» no arranca en letra; la puntuación de _LABEL_PUNCT sí")
    ok("REQ-RPT-104", line_ok("a" * 120) and not line_ok("a" * 121) and not line_ok("a\n"),
       "line_ok: 120 en una línea vale, 121 no, y «a\\n» tampoco (no es imprimable)")
    ok("REQ-RPT-104", color_problems({"lineas": "#000000", "numeros": "#000000", "franja": "#777777"})
       == [("franja", contrast_ratio("#16201c", "#777777"), 4.5)]
       and color_problems({"lineas": "#767676", "numeros": "#767676", "franja": "#ffffff"}) == [],
       "color_problems: #777777 como franja cae bajo 4,5 y es lo único que devuelve; con los tres al límite, nada")
    ok("REQ-RPT-104", pagina_repetida(("pagina", "vacio"), None) and not pagina_repetida(("vacio", "vacio"), ("clasificacion", "pagina"))
       and pagina_repetida(("pagina", "vacio"), ("clasificacion", "pagina")),
       "pagina_repetida: el pie por defecto ya lleva la página (RUNNING_DEFAULT), y con dos posiciones dadas sólo miente en una")

    from findings_pkg.branding import Aviso as Aviso4, TEMPLATES_MAX as _T4MAX
    from findings_pkg.branding import library_count as lc4, repo_names as rn4, save_template as st4, template_bytes as tb4
    t4 = tmp / "t4-escritura"
    repo4 = t4 / "repo"
    repo4.mkdir(parents=True)
    shutil.copyfile(TEMPLATES_DIR / "tecnico.json", repo4 / "tecnico.json")
    shutil.copyfile(TEMPLATES_DIR / "ejecutivo.json", repo4 / "ejecutivo.json")
    root4 = t4 / "cfg4"
    datos4 = {**base, "etiqueta": "Local T4"}
    data4 = tb4(datos4)
    st4("t4loc", data4, "ninguno", repo=repo4, root=root4)
    escrito4 = root4 / "gekko" / "plantillas" / "t4loc.json"
    ok("REQ-RPT-104", escrito4.read_bytes() == data4
       and stat.S_IMODE(escrito4.stat().st_mode) == 0o600
       and stat.S_IMODE((root4 / "gekko").stat().st_mode) == 0o700
       and stat.S_IMODE((root4 / "gekko" / "plantillas").stat().st_mode) == 0o700
       and data4 == (json.dumps(datos4, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
       "save_template escribe gekko/plantillas/<n>.json con modo 0600 y carpetas 0700, con los bytes dados; template_bytes vuelca con indent=2 y salto final (REQ-RPT-104)")

    hostiles_t4 = []
    for capa in ("gekko", "gekko/plantillas"):
        for clase in ("enlace", "fifo", "archivo"):
            rzh = t4 / f"h-{capa.replace('/', '_')}-{clase}"
            rzh.mkdir()
            blanco = rzh / "blanco"
            blanco.mkdir()
            if capa == "gekko":
                padre_h, destino = rzh, rzh / "gekko"
            else:
                (rzh / "gekko").mkdir()
                padre_h, destino = rzh / "gekko", rzh / "gekko" / "plantillas"
            if clase == "enlace":
                os.symlink(blanco, destino)
            elif clase == "fifo":
                os.mkfifo(destino)
            else:
                destino.write_bytes(b"x")
            antes_h = sorted(os.listdir(padre_h))
            levantado = None
            try:
                st4("t4z", data4, "ninguno", repo=repo4, root=rzh)
            except io_safe.Refusal as e4:
                levantado = e4
            hostiles_t4.append((capa, clase, levantado is not None and sorted(os.listdir(padre_h)) == antes_h))
    ok("REQ-RPT-104", all(pasa for _, _, pasa in hostiles_t4),
       "con gekko/ y con gekko/plantillas como enlace, FIFO o archivo: Refusal y nada escrito, el listado no cambia (REQ-RPT-104)")

    (repo4 / "malo.json").write_text("no es json", encoding="utf-8")
    clave_nombre4 = None
    try:
        st4("malo", data4, "ninguno", repo=repo4, root=root4)
    except io_safe.Refusal as e4:
        clave_nombre4 = e4.clave
    ok("REQ-RPT-104", clave_nombre4 == "nombre" and not (root4 / "gekko" / "plantillas" / "malo.json").exists(),
       "room (a): el nombre de un *.json del repositorio, aunque ese archivo no cargue, es Refusal con clave nombre y no escribe (REQ-RPT-104)")
    ok("REQ-RPT-104", "malo" in rn4(repo4) and "tecnico" in rn4(repo4) and rn4(t4 / "no-existe") == {"tecnico", "ejecutivo"},
       "repo_names lista los *.json del repo más BUILTIN, y con OSError sólo BUILTIN (REQ-RPT-104)")

    repo6 = t4 / "repo6"
    repo6.mkdir()
    shutil.copyfile(TEMPLATES_DIR / "tecnico.json", repo6 / "tecnico.json")
    shutil.copyfile(TEMPLATES_DIR / "ejecutivo.json", repo6 / "ejecutivo.json")
    root6 = t4 / "cfg6"
    for i in range(12):
        st4(f"t6-{i:02d}", tb4({**base, "etiqueta": f"Dieciseis {i:02d}"}), "ninguno", repo=repo6, root=root6)
    (root6 / "gekko" / "plantillas" / "t6-dup-a.json").write_bytes(tb4({**base, "etiqueta": "Duplicada T4"}))
    clave_etiq4 = None
    try:
        st4("t6-dup", tb4({**base, "etiqueta": "duplicada  t4"}), "ninguno", repo=repo6, root=root6)
    except io_safe.Refusal as e4:
        clave_etiq4 = e4.clave
    ok("REQ-RPT-099", clave_etiq4 == "etiqueta" and not (root6 / "gekko" / "plantillas" / "t6-dup.json").exists(),
       "la etiqueta repetida se niega bajo el lock: clave etiqueta, comparada con _label_key (mayúsculas y espacios), y nada escrito (REQ-RPT-099)")
    st4("t6-12", tb4({**base, "etiqueta": "Dieciseis 12"}), "ninguno", repo=repo6, root=root6)
    ok("REQ-RPT-104", lc4(repo6, root6) == 16 == len(load_templates(repo6, user_root=root6)[0]),
       "library_count cuenta los archivos que el cargador considera: 16 entre repo y la carpeta local, y las 16 cargan (REQ-RPT-104)")
    clave_tope4 = None
    try:
        st4("t6-alineas", tb4({**base, "etiqueta": "Alineas T4"}), "ninguno", repo=repo6, root=root6)
    except io_safe.Refusal as e4:
        clave_tope4 = e4.clave
    ok("REQ-RPT-104", clave_tope4 == "tope" and not (root6 / "gekko" / "plantillas" / "t6-alineas.json").exists(),
       "room (b): con 16 archivos entre repo y la carpeta local, crear otra es Refusal con clave tope y no escribe (REQ-RPT-104)")
    (root6 / "gekko" / "plantillas" / "t6-carrera.json").write_bytes(b"{}")
    clase_carrera4 = None
    try:
        st4("t6-carrera", data4, "ninguno", repo=repo6, root=root6)
    except io_safe.Refusal as e4:
        clase_carrera4 = e4.kind
    ok("REQ-RPT-104", clase_carrera4 == "stale" and (root6 / "gekko" / "plantillas" / "t6-carrera.json").read_bytes() == b"{}",
       "la carrera expect ninguno con el archivo ya escrito da Refusal stale y no toca lo plantado (REQ-RPT-104)")

    repo5 = t4 / "repo5"
    repo5.mkdir()
    shutil.copyfile(TEMPLATES_DIR / "tecnico.json", repo5 / "tecnico.json")
    shutil.copyfile(TEMPLATES_DIR / "ejecutivo.json", repo5 / "ejecutivo.json")
    root5 = t4 / "cfg5"
    pl5 = root5 / "gekko" / "plantillas"
    pl5.mkdir(parents=True)
    (pl5 / "a-grande.json").write_bytes(b" " * (_IH_MAX + 1))
    os.symlink(pl5 / "i-normal.json", pl5 / "b-enlace.json")
    os.mkfifo(pl5 / "c-fifo.json")
    (pl5 / "d-ilegible.json").write_bytes(b"\xff{")
    (pl5 / "e-mala.json").write_bytes(b'{"etiqueta": "1bad"}')
    (pl5 / "f-dup-a.json").write_bytes(tb4({**base, "etiqueta": "Iguales T4"}))
    (pl5 / "g-dup-b.json").write_bytes(tb4({**base, "etiqueta": "iguales t4"}))
    (pl5 / "tecnico.json").write_bytes(tb4({**base, "etiqueta": "Sombra T4"}))
    (pl5 / "i-normal.json").write_bytes(tb4({**base, "etiqueta": "Normal T4"}))
    for i in range(5):
        (pl5 / f"z{i:02d}.json").write_bytes(tb4({**base, "etiqueta": f"Zeta {i:02d}"}))
    (pl5 / "za.json").write_bytes(tb4({**base, "etiqueta": "Zeta A"}))
    try:
        validate_template("e-mala", b'{"etiqueta": "1bad"}')
        texto_mala4 = None
    except io_safe.Refusal as e4:
        texto_mala4 = str(e4)
    try:
        validate_template("d-ilegible", b"\xff{")
        texto_ileg4, motivo_ileg4, clave_ileg4 = None, None, None
    except io_safe.Refusal as e4:
        texto_ileg4, motivo_ileg4, clave_ileg4 = str(e4), e4.motivo, e4.clave
    _, avisos5 = load_templates(repo5, user_root=root5)
    esperado5 = {
        "a-grande.json": f"Plantilla 'a-grande.json': archivo: supera {_IH_MAX} bytes",
        "b-enlace.json": "Plantilla 'b-enlace.json': archivo: no es un archivo regular sin enlace",
        "c-fifo.json": "Plantilla 'c-fifo.json': archivo: no es un archivo regular sin enlace",
        "d-ilegible.json": None,
        "g-dup-b.json": "Plantilla 'g-dup-b.json': etiqueta: repite la etiqueta de la plantilla ya cargada 'f-dup-a'; no se cargó",
        "tecnico.json": "Plantilla 'tecnico.json': nombre: no puede reemplazar una plantilla del repositorio",
        "za.json": f"Plantilla 'za.json': archivo: excede el máximo de {_T4MAX}; no se leyó",
    }
    motivos5 = {"a-grande.json": "tamano", "b-enlace.json": "no_regular", "c-fifo.json": "no_regular",
                "g-dup-b.json": "etiqueta", "tecnico.json": "sombra",
                "za.json": "excede", "e-mala.json": None, "d-ilegible.json": None}
    vistos5 = {a.archivo: a for a in avisos5}
    ok("REQ-RPT-104", all(isinstance(a, Aviso4) for a in avisos5)
       and all(str(vistos5[n]) == t and vistos5[n].archivo == n and vistos5[n].motivo == motivos5[n]
               for n, t in esperado5.items() if t is not None)
       and texto_mala4 is not None and str(vistos5["e-mala.json"]) == texto_mala4
       and vistos5["e-mala.json"].archivo == "e-mala.json" and vistos5["e-mala.json"].clave not in ("", None)
       and texto_ileg4 is not None and str(vistos5["d-ilegible.json"]) == texto_ileg4
       and vistos5["d-ilegible.json"].motivo == motivo_ileg4 and vistos5["d-ilegible.json"].clave == clave_ileg4,
       "cada Aviso de la biblioteca con una falla por archivo es idéntico byte a byte al texto de hoy y trae archivo y motivo; el de validate_template además trae la clave y el texto del Refusal (REQ-RPT-104)")
    repoF = t4 / "repo-vacio"
    repoF.mkdir()
    _, avisosF = load_templates(repoF)
    ok("REQ-RPT-104", all(str(a) == f"Plantilla {n}.json: archivo: falta la plantilla incorporada {n}.json" and a.archivo == f"{n}.json" and a.motivo == "falta"
                          for n, a in ((n, next(x for x in avisosF if n in str(x))) for n in ("tecnico", "ejecutivo"))),
       "la plantilla incorporada ausente es un Aviso con el texto de hoy, archivo el nombre y motivo falta (REQ-RPT-104)")
    rootG = t4 / "cfg-enlace"
    (rootG / "gekko").mkdir(parents=True)
    os.symlink(pl5, rootG / "gekko" / "plantillas")
    _, avisosG = load_templates(repo5, user_root=rootG)
    ok("REQ-RPT-104", any(str(a) == "La carpeta de plantillas locales no es una carpeta regular sin enlace; no se leyó ninguna." and a.archivo == "" and a.motivo == "carpeta" for a in avisosG),
       "la carpeta local enlazada es un Aviso con el texto de hoy, archivo vacío y motivo carpeta (REQ-RPT-104)")
    repoD = t4 / "repo-archivo"
    repoD.write_bytes(b"x")
    _, avisosD = load_templates(repoD)
    ok("REQ-RPT-104", any(str(a) == f"Directorio de plantillas {str(repoD)!r}: directorio: debe ser una carpeta regular" and a.archivo == "" and a.motivo == "directorio" for a in avisosD),
       "la carpeta del repositorio que no es carpeta es un Aviso con el texto de hoy, archivo vacío y motivo directorio (REQ-RPT-104)")

    pl_dir = xdg / "gekko" / "plantillas"
    for nombre_b in (b"\xff.json", b"<script>.json", b"z" * 250 + b".json"):
        fdh = os.open(os.path.join(os.fsencode(pl_dir), nombre_b), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fdh, b"{")
        os.close(fdh)
    st_h3, _, cuerpo_h3 = request(ctx, "/plantillas")
    ok("REQ-RPT-104", st_h3 == 200 and "<script>.json" not in cuerpo_h3 and "z" * 41 not in cuerpo_h3
       and '<code class="clave">' + "z" * 40 + "</code>" in cuerpo_h3 and '<code class="clave">?.json</code>' in cuerpo_h3
       and markup_problems(cuerpo_h3, script=True) == [],
       "63B-3: nombres locales binarios, con <script> y de 255 bytes: la página da 200, ninguno sale sin escapar y el largo se corta a 40 caracteres (REQ-RPT-104)")

    for i in range(12):
        (pl_dir / f"tt{i:02d}.json").write_bytes(tb4({**base, "etiqueta": f"Tope {i:02d}"}))
    st_tope4, _, cuerpo_tope4 = request(ctx, "/plantillas")
    ok("REQ-RPT-104", st_tope4 == 200 and 'class="notice" role="status"' in cuerpo_tope4
       and f"La biblioteca llegó al máximo de {_T4MAX} plantillas." in cuerpo_tope4
       and f'<code class="ruta">{esc(str(brand_root() / "gekko" / "plantillas"))}</code>' in cuerpo_tope4,
       "con 16 plantillas la lista lleva arriba el aviso del tope con la carpeta en <code class=\"ruta\"> (REQ-RPT-104)")
