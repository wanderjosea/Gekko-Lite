"""La biblioteca de plantillas locales: /plantillas, su editor, importar y exportar (spec 063b)."""
from __future__ import annotations
from urllib.parse import parse_qs

import copy, dataclasses, hashlib
import json
from urllib.parse import parse_qs

from findings_pkg.branding import (TEMPLATES_MAX, TEMPLATE_MAX_BYTES, Refusal, _SLUG, _CUSTOM_KEY, _EXTRA_FINDING_FIELDS, _FINDING_FIELDS, _TEMPLATE_FIELDS, _label_key, ACCENTS, ACCENT_PROPIO, PALETAS, POSICIONES, RUNNING_DEFAULT, ONE_LINE, brand_root,
                                   library_count, load_templates, repo_names, save_template, template_bytes, validate_template)
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.core import (MAX_BODY, MultipartError, PLANTILLA_IMPORT_MAX_BODY, Ctx, Response, esc, parse_multipart,
                                   IMPORT_ONE_FILE_NOTICE, PAUSA_MAX_BYTES, read_ledger, text, ticket, ticket_ok)
from findings_web_pkg.report_views import LOCAL_CHIP, AVISOS_VISTA_PREVIA_EDITOR, bloque, read_draft  # LOCAL_CHIP: el mismo distintivo «local» del formato; read_draft: para el espía de TB9
from findings_web_pkg.chrome import locate_workspace  # read_ledger/read_draft/locate_workspace: importados para el espía de TB9 — esta página NUNCA debe llamarlos


def pl_base(ctx: Ctx) -> str:
    """The only base for this view's links and forms (spec 063b, REQ-RPT-104): every href and action hangs off it, under the requested prefix."""
    return f"/w/{esc(ctx.plantillas_ws)}/plantillas" if ctx.plantillas_ws else "/plantillas"


def plantillas_page(ctx: Ctx, title: str, crumbs: list[tuple[str, str | None]], body: str, head: tuple[str, str] = ("", ""), colores: dict | None = None,
                    conecta: tuple[str, ...] = ()) -> Response:  # spec 064b T5: `conecta` sólo en la vista del editor; el resto de las pantallas, vacío
    """The page shell for every /plantillas screen: crumbs, the workspace's bar when it was opened from one, and the view "plantillas"."""
    if ctx.plantillas_ws:
        ws = ctx.plantillas_ws
        crumbs = [("Workspaces", "/"), (ws, f"/w/{esc(ws)}/"), ("Reporte", f"/w/{esc(ws)}/reporte"), *crumbs]
        # P063B-I-03: el enlace queda hijo directo de <main>; el envoltorio `.report` (D-T13-2) sólo lo lleva el editor, que es donde vive `.report-grid`
        body = f'<a class="back-link" href="/w/{esc(ws)}/reporte">← Volver al reporte</a>' + body
    return _chrome.page(ctx, title, crumbs, body, workspace=ctx.plantillas_ws, nav="plantillas", script=True, head=head, colores=colores, conecta=conecta)


CLAVE_MAX = 40

# --- estado puro del editor (spec 063b T6, REQ-RPT-104 / AC3) ---
TIPOS = ("texto", "tabla", "conteo", "hallazgos", "plazo")
_TEXTO_OPCIONES = ("resumen", "alcance", "metodologia", "limitaciones", "recomendaciones", "propio")
_FICHA = ("ninguna", "completa", "corta", "grilla")
_TABLA_COLS = ("id", "title", "severity", "target", "cvss", "cwe", "cve")
_ROTULOS = ("cliente", "autor", "periodo", "version")
_CONTEO_SEV = ("critical", "high", "medium", "low")
_SECCION_TIPO = {"prosa": "texto", "cuadro": "tabla", "hallazgos": "hallazgos", "conteo": "conteo", "remediacion_plazo": "plazo"}  # hallazgos antes que conteo: una sección con ambos es «hallazgos» con casilla de conteo

# la fila que «Agregar» añade: forma de formulario (espacio de parse_rows), tipo «Texto propio»
SECCION_NUEVA = {"titulo-es": "Sección nueva", "titulo-en": "New section", "tipo": "texto", "texto": "propio"}

# D-T13-1: al «Aplicar tipo», la fila toma los controles del tipo nuevo en su forma defecto (espejo de SECCION_DEFECTO en el espacio de formulario)
SEMILLA_CONTROLES = {"texto": {"texto": "propio"}, "hallazgos": {"tabla": ["id", "title", "severity", "target"], "ficha": "ninguna"}}

# P63B-01: forma que toma una fila cuyo tipo cambió sin sus controles; «{x}» se reemplaza por un x_ nuevo
SECCION_DEFECTO = {"texto": {"prosa": "{x}"}, "tabla": {"cuadro": "{x}"}, "conteo": {"conteo": True},
                   "hallazgos": {"hallazgos": {"tabla": ["id", "title", "severity", "target"]}}, "plazo": {"remediacion_plazo": True}}


def _seccion_defecto(tipo: str, x_nuevo: str) -> dict:
    forma = copy.deepcopy(SECCION_DEFECTO[tipo])
    for clave in ("prosa", "cuadro"):
        if forma.get(clave) == "{x}":
            forma[clave] = x_nuevo
    return forma


def editor_fields(datos: dict) -> dict[str, list[str]]:
    """Lo que el formulario del editor enviaría para `datos` (las casillas sin marcar no aparecen, como en un navegador)."""
    campos: dict[str, list[str]] = {"etiqueta": [datos["etiqueta"]],
                                    "tema": [datos.get("tema", "claro")]}
    if datos.get("markdown") is True:
        campos["markdown"] = ["1"]
    borrador = datos.get("borrador", [])
    campos["pide"] = [f for f in ONE_LINE if f in borrador]
    if datos.get("acento") == ACCENT_PROPIO:
        colores = datos.get("colores") or {}
        campos["paleta"] = ["propio"]
        campos["intensidad"] = ["intensa"]
        for rol in ("lineas", "numeros", "franja"):
            campos[f"color-{rol}"] = [colores.get(rol, "")]
    else:
        familia, intensidad = "grafito", "intensa"
        for (f, i), clave in PALETAS.items():
            if clave == datos.get("acento"):
                familia, intensidad = f, i
                break
        campos["paleta"] = [familia]
        campos["intensidad"] = [intensidad]
        for rol in ("lineas", "numeros", "franja"):
            campos[f"color-{rol}"] = ["#000000"]  # el navegador exige un valor en cada input de color
    for clave in ("encabezado", "pie"):
        actual = datos.get(clave) or RUNNING_DEFAULT[clave]
        campos[f"{clave}-izq"] = [actual[0]]
        campos[f"{clave}-der"] = [actual[1]]
    for lang in ("es", "en"):
        texto = datos["textos"][lang]
        for clave in _TEMPLATE_FIELDS:
            campos[f"{lang}-{clave}"] = [texto.get(clave, "")]
        for rotulo in _ROTULOS:
            campos[f"{lang}-rotulo-{rotulo}"] = [texto.get("rotulos", {}).get(rotulo, "")]
        for sev in _CONTEO_SEV:
            campos[f"{lang}-conteo-{sev}"] = [texto.get("conteo", {}).get(sev, "")]
    secciones = datos.get("secciones", [])
    for i, sec in enumerate(secciones, 1):
        campos[f"titulo-es-{i}"] = [sec["titulo"].get("es", "")]
        campos[f"titulo-en-{i}"] = [sec["titulo"].get("en", "")]
        tipo = next((t for k, t in _SECCION_TIPO.items() if k in sec), "texto")
        campos[f"tipo-{i}"] = [tipo]
        campos[f"tipo-dibujado-{i}"] = [tipo]
        if "prosa" in sec:
            campo = sec["prosa"]
            campos[f"texto-{i}"] = [campo if not _CUSTOM_KEY.match(campo) else "propio"]
            if _CUSTOM_KEY.match(campo):
                campos[f"campo-{i}"] = [campo]
        elif "cuadro" in sec:
            campos[f"texto-{i}"] = ["propio"]
            campos[f"campo-{i}"] = [sec["cuadro"]]
        if sec.get("pagina_nueva") is True:
            campos[f"pagina-nueva-{i}"] = ["1"]
        if "hallazgos" in sec:
            h = sec["hallazgos"]
            if "tabla" in h:
                campos[f"tabla-{i}"] = list(h["tabla"])
            campos[f"ficha-{i}"] = [h.get("ficha", "ninguna")]
            if "campos" in h:
                campos[f"campos-{i}"] = list(h["campos"])
            if sec.get("conteo") is True:
                campos[f"conteo-{i}"] = ["1"]
    campos["filas"] = [str(len(secciones))]
    return campos


def parse_rows(campos: dict[str, list[str]]) -> list[dict] | None:
    """`filas` entero de 1 a 12 y una lista con los valores crudos de cada fila; cualquier otra forma es None (el POST da 400)."""
    valores = campos.get("filas")
    if not valores or len(valores) != 1 or not valores[0].isdigit():
        return None
    n = int(valores[0])
    if not 1 <= n <= 12:
        return None
    filas = []
    for i in range(1, n + 1):
        suf = f"-{i}"
        fila: dict = {}
        for clave, vals in campos.items():
            if clave != "filas" and clave.endswith(suf) and clave[: -len(suf)]:
                fila[clave[: -len(suf)]] = vals[0] if len(vals) == 1 else list(vals)
        filas.append(fila)
    return filas


def apply_row_action(filas: list[dict], accion: tuple) -> tuple[list[dict], dict | None]:
    """mover i arriba/abajo intercambia; agregar suma la SECCION_NUEVA; quitar saca; aplicar no toca. Devuelve (filas, destino)."""
    if accion[0] == "mover" and len(accion) == 3:
        i = accion[1]
        j = i - 1 if accion[2] == "arriba" else i + 1 if accion[2] == "abajo" else -1
        if not isinstance(i, int) or not (0 <= i < len(filas)) or not (0 <= j < len(filas)):
            return filas, None
        nuevas = list(filas)
        nuevas[i], nuevas[j] = nuevas[j], nuevas[i]
        return nuevas, nuevas[j]
    if accion[0] == "agregar":
        nuevas = [*filas, dict(SECCION_NUEVA)]
        return nuevas, nuevas[-1]
    if accion[0] == "quitar" and len(accion) == 2:
        i = accion[1]
        if not isinstance(i, int) or not (0 <= i < len(filas)):
            return filas, None
        return filas[:i] + filas[i + 1:], None
    if accion[0] == "aplicar" and len(accion) == 2:
        i = accion[1]
        destino = filas[i] if isinstance(i, int) and 0 <= i < len(filas) else None
        return filas, destino
    return filas, None


def template_from_form(guardada: dict, campos: dict[str, list[str]]) -> tuple[dict | None, dict[str, str]]:
    """(datos armados o None, errores por id de campo). Las reglas son el plan §3.5; los textos de los errores los pone T8."""
    errores: dict[str, str] = {}
    filas_n = parse_rows(campos)
    if filas_n is None:
        return None, {"filas": "rango"}
    n = int(campos["filas"][0])

    def val(clave: str, defecto: str = "") -> str:
        vals = campos.get(clave)
        return vals[0] if vals else defecto

    out = copy.deepcopy(guardada)
    if "etiqueta" in campos:
        out["etiqueta"] = val("etiqueta")
    if "markdown" in campos:
        out["markdown"] = True
    else:
        out.pop("markdown", None)
    oscuro = False
    if "tema" in campos:
        tema = val("tema")
        if tema not in ("claro", "oscuro"):
            errores["tema"] = "tema"
        elif tema == "oscuro":
            oscuro = True
            out["tema"] = "oscuro"
            out["acento"] = "grafito"
            out.pop("colores", None)
        elif "tema" in guardada:
            out["tema"] = "claro"
    if not oscuro and ("paleta" in campos or "intensidad" in campos):
        paleta, intensidad = val("paleta"), val("intensidad")
        if paleta == "propio":
            out["acento"] = ACCENT_PROPIO
            out["colores"] = {rol: val(f"color-{rol}") for rol in ("lineas", "numeros", "franja")}
        elif (paleta, intensidad) in PALETAS:
            out["acento"] = PALETAS[(paleta, intensidad)]
            out.pop("colores", None)
        elif paleta != "propio" and paleta not in {p for p, _ in PALETAS}:
            errores["paleta"] = "paleta"
        else:
            errores["intensidad"] = "intensidad"
    for clave in ("encabezado", "pie"):
        ids = (f"{clave}-izq", f"{clave}-der")
        if all(campo in campos for campo in ids):
            pares = (val(ids[0]), val(ids[1]))
            mal = [fid for fid, p in zip(ids, pares) if p not in POSICIONES]
            if mal:
                errores[mal[0]] = "posicion"
            elif pares != RUNNING_DEFAULT[clave] or clave in guardada:
                out[clave] = list(pares)
            else:
                out.pop(clave, None)
    for lang in ("es", "en"):
        for clave in _TEMPLATE_FIELDS:
            if f"{lang}-{clave}" in campos:
                out["textos"][lang][clave] = val(f"{lang}-{clave}")
        for grupo, sufijo, claves in (("rotulos", "rotulo", _ROTULOS), ("conteo", "conteo", _CONTEO_SEV)):
            for k in claves:
                if f"{lang}-{sufijo}-{k}" in campos:
                    out["textos"][lang].setdefault(grupo, {})[k] = val(f"{lang}-{sufijo}-{k}")

    # x_ explícitos que el formulario conserva, y asignación determinista de los nuevos (plan §3.5)
    usados: set[str] = set()
    explícitos: dict[int, str] = {}
    for i in range(1, n + 1):
        for vals in [campos.get(f"campo-{i}") or []]:
            if vals and _CUSTOM_KEY.fullmatch(vals[0]):
                explícitos[i] = vals[0]
                usados.add(vals[0])

    def x_nuevo() -> str:
        k = 1
        while f"x_propio_{k}" in usados:
            k += 1
        nombre = f"x_propio_{k}"
        usados.add(nombre)
        return nombre

    secciones: list[dict] = []
    orden_secciones: list[str] = []
    for i in range(1, n + 1):
        tipo = val(f"tipo-{i}")
        if tipo not in TIPOS:
            errores[f"tipo-{i}"] = "tipo"
            continue
        dibujado = val(f"tipo-dibujado-{i}", tipo)
        anterior = guardada["secciones"][i - 1] if i - 1 < len(guardada.get("secciones", [])) else {}
        titulo = {"es": val(f"titulo-es-{i}", anterior.get("titulo", {}).get("es", "")),
                  "en": val(f"titulo-en-{i}", anterior.get("titulo", {}).get("en", ""))}
        if tipo != dibujado:
            sec = _seccion_defecto(tipo, x_nuevo())
        elif tipo == "texto":
            opcion = val(f"texto-{i}")
            if opcion not in _TEXTO_OPCIONES:
                errores[f"texto-{i}"] = "texto"
                continue
            sec = {"prosa": (explícitos.get(i) or x_nuevo()) if opcion == "propio" else opcion}
        elif tipo == "tabla":
            sec = {"cuadro": explícitos.get(i) or x_nuevo()}
        elif tipo == "conteo":
            sec = {"conteo": True}
        elif tipo == "plazo":
            sec = {"remediacion_plazo": True}
        else:
            h: dict = {}
            previa_tabla = anterior.get("hallazgos", {}).get("tabla", []) if isinstance(anterior.get("hallazgos"), dict) else []
            if f"tabla-{i}" in campos:
                cols = campos[f"tabla-{i}"]
                if len(cols) != len(set(cols)) or not set(cols) <= set(_TABLA_COLS) or not 1 <= len(cols) <= 7:
                    errores[f"tabla-{i}"] = "tabla"
                else:
                    h["tabla"] = [c for c in previa_tabla if c in cols] + [c for c in _TABLA_COLS if c in cols and c not in previa_tabla]
            if f"ficha-{i}" in campos:
                ficha = val(f"ficha-{i}")
                if ficha not in _FICHA:
                    errores[f"ficha-{i}"] = "ficha"
                elif ficha != "ninguna":
                    h["ficha"] = ficha
                    if f"campos-{i}" in campos:
                        h["campos"] = list(campos[f"campos-{i}"])
            sec = {"hallazgos": h}
            if f"conteo-{i}" in campos:
                sec["conteo"] = True
        for clave, campo in sec.items():
            if clave in ("prosa", "cuadro"):
                orden_secciones.append(campo)
        if f"pagina-nueva-{i}" in campos:
            sec["pagina_nueva"] = True
        secciones.append(dict(sec, titulo=titulo))
    if errores:
        return None, errores
    out["secciones"] = secciones

    piden = [k for k in campos.get("pide", []) if k in ONE_LINE]
    elegidos = set(piden) | set(orden_secciones)
    guardada_lista = guardada.get("borrador", [])
    orden_fijo = [*ONE_LINE, *orden_secciones]
    out["borrador"] = [k for k in guardada_lista if k in elegidos] + [k for k in orden_fijo if k in elegidos and k not in guardada_lista]
    return out, {}

FRASES_CARGA = {  # una frase cerrada por `motivo` literal de load_templates; un Aviso de validate_template usa FRASES_RECHAZO (T5)
    "excede": "pasa del máximo de plantillas y no se leyó",
    "tamano": "pasa del tamaño máximo",
    "no_regular": "es un enlace o no es un archivo normal",
    "no_legible": "no se pudo leer",
    "etiqueta": "repite el nombre visible de otra plantilla",
    "sombra": "tiene el nombre de una plantilla incorporada",
    "falta": "falta una plantilla incorporada",
}
FRASES_CARPETA = {"carpeta": "La carpeta de plantillas locales no es una carpeta normal; no se leyó ninguna.", "directorio": "La carpeta de plantillas del repositorio no se pudo leer."}


def mostrable(texto) -> str:
    """The only path from a foreign file name or key to HTML: coerce, drop what utf-8 cannot carry, cut to CLAVE_MAX, escape."""
    return esc(text(texto).encode("utf-8", "replace").decode("utf-8")[:CLAVE_MAX])


def aviso_html(a) -> str:
    """One load notice: the file in <code class="clave"> (shown through mostrable) and a closed phrase for its motivo."""
    if a.archivo == "":
        return f'<p class="notice">{FRASES_CARPETA.get(a.motivo, "La carpeta de plantillas no se pudo leer.")}</p>'
    frase = FRASES_CARGA.get(a.motivo)
    clave_mostrada = a.clave
    if frase is None:
        frase, clave_mostrada = plantilla_refusal_text(a)  # T5/T11: un Aviso de validate_template pasa por la tabla cerrada; el motivo crudo nunca se muestra
    parentesis = f' (<code class="clave">{mostrable(clave_mostrada)}</code>)' if clave_mostrada else ""
    return f'<p class="notice">No se cargó <code class="clave">{mostrable(a.archivo)}</code>: {frase}{parentesis}.</p>'


FRASES_RECHAZO = (  # tupla cerrada: la frase que se muestra por Rechazo de validate_template; el motivo nunca se muestra
    "pasa del tamaño máximo", "una clave está repetida", "tiene un número no válido", "está anidado demasiado hondo",
    "el archivo no tiene la forma de una plantilla", "tiene una clave que no es de plantilla", "le falta una clave obligatoria",
    "un texto es demasiado largo o tiene caracteres no permitidos", "un color no es válido o no tiene suficiente contraste",
    "el tema no es válido", "el encabezado o el pie no son válidos", "un campo propio no lo usa ninguna sección",
    "las secciones no son válidas", "tiene un valor que no es válido",
)


def plantilla_refusal_text(refusal) -> tuple[str, str]:
    """(frase, clave mostrada) por la tabla cerrada de la 063b, en este orden; clave "" = sin paréntesis."""
    clave, motivo = getattr(refusal, "clave", ""), getattr(refusal, "motivo", "")
    if "supera" in motivo:
        return "pasa del tamaño máximo", clave
    if clave.startswith("json: clave repetida "):
        return "una clave está repetida", clave[len("json: clave repetida "):]
    if clave.startswith("json: constante no estándar "):
        return "tiene un número no válido", clave[len("json: constante no estándar "):]
    if motivo == "anidamiento excesivo":
        return "está anidado demasiado hondo", ""
    if clave == "json":
        return "el archivo no tiene la forma de una plantilla", ""
    if motivo == "clave desconocida":
        return "tiene una clave que no es de plantilla", clave
    if motivo == "falta la clave":
        return "le falta una clave obligatoria", clave
    if "rótulo" in motivo or "texto fuera" in motivo:
        return "un texto es demasiado largo o tiene caracteres no permitidos", clave
    if clave.startswith("colores") or clave == "acento":
        return "un color no es válido o no tiene suficiente contraste", clave
    if clave == "tema":
        return "el tema no es válido", clave
    if clave in ("encabezado", "pie"):
        return "el encabezado o el pie no son válidos", clave
    if motivo.startswith("campo propio sin sección"):
        return "un campo propio no lo usa ninguna sección", clave
    if clave.startswith(("secciones", "borrador")):
        return "las secciones no son válidas", clave
    return "tiene un valor que no es válido", clave


def _rechazo_html(frase: str, clave: str) -> str:
    parentesis = f' (<code class="clave">{mostrable(clave)}</code>)' if clave else ""
    return f'Este archivo no es una plantilla válida: {frase}{parentesis}.'


def _campo_nombre(valor: str) -> str:
    return (f'<label>Nombre de archivo<input name="nombre" required pattern="[a-z][a-z0-9-]{{0,23}}" value="{esc(valor)}"></label>'
            f'<p>Solo letras minúsculas, números y guiones. No se puede cambiar después.</p>')


def _opciones_base(plantillas: dict, elegido: str) -> str:
    return "".join(f'<option value="{nombre}"{" selected" if nombre == elegido else ""}>{esc(entrada.datos["etiqueta"])}{" · local" if entrada.local else ""}</option>'
                   for nombre, entrada in plantillas.items())


def plantillas_list(ctx: Ctx, query: dict[str, list[str]], crear_error: str = "", crear_nombre: str = "", importar_error: str = "") -> Response:
    """The library list: one row per template, actions for edit (locals only), clone and export. Loads the photo once.
    Below the list, the Crear and Importar blocks; a POST refusal redraws this page with its block open and its notice above the form."""
    plantillas, avisos = load_templates(ctx.templates)
    base = pl_base(ctx)
    filas = []
    for nombre, entrada in plantillas.items():
        acciones = (f'<a href="{base}/editar/{nombre}">Editar</a>' if entrada.local else "") \
            + f'<a href="{base}?base={nombre}">Clonar</a>' \
            + f'<a href="{base}/exportar/{nombre}">Exportar</a>'
        filas.append(f'<li><span>{esc(entrada.datos["etiqueta"])}{(LOCAL_CHIP if entrada.local else "")}</span><span class="pl-acciones opciones">{acciones}</span></li>')  # P063B-I-02: `.opciones` (flex con gap) ya existe en la casa; 0 B de CSS
    lleno = library_count(ctx.templates) >= TEMPLATES_MAX
    tope = f'<p class="notice" role="status">La biblioteca llegó al máximo de {TEMPLATES_MAX} plantillas. Para crear o importar otra, quita un archivo a mano de esta carpeta: <code class="ruta">{esc(str(brand_root() / "gekko" / "plantillas"))}</code></p>' if lleno else ""
    elegido = query.get("base", [""])[0]  # 63B-9: ?base= only counts as a name of the photo; anything else is ignored, never written
    if elegido not in plantillas:
        elegido = "tecnico"
    crear_abierto = bool(crear_error) or query.get("base", [""])[0] in plantillas
    crear = ((f'<p class="notice" role="alert">{crear_error}</p>' if crear_error else "")
             + f'<form method="post" action="{base}/crear">'
             + '<div class="pl-form"><div class="cfg-grid">'  # P063B-I-05: separación con la clase de la casa; D-T13-4: .pl-form aporta el ancestro contenedor `ed`
             + f'<label>Plantilla base<select name="base">{_opciones_base(plantillas, elegido)}</select></label>'
             + _campo_nombre(crear_nombre)
             + '</div></div>'
             + f'<input type="hidden" name="ficha" value="{ticket(ctx, "plantilla-crear", "ninguno")}">'
             + f'<button type="submit"{" disabled" if lleno else ""}>Crear y editar</button></form>')
    importar = ((f'<p class="notice" role="alert">{importar_error}</p>' if importar_error else "")
                + f'<form method="post" action="{base}/importar" enctype="multipart/form-data">'
                + '<div class="pl-form"><div class="cfg-grid">'  # P063B-I-05; D-T13-4: ancestro contenedor `ed`
                + f'<label>Archivo de plantilla exportado desde Gekko<input type="file" name="archivo" accept=".json,application/json" required></label>'
                + _campo_nombre("")
                + '</div></div>'
                + f'<input type="hidden" name="ficha" value="{ticket(ctx, "plantilla-importar", "ninguno")}">'
                + f'<button type="submit"{" disabled" if lleno else ""}>Importar</button></form>')
    body = (tope + "".join(aviso_html(a) for a in avisos) + f'<ul class="pl-lista">{"".join(filas)}</ul>'
            + bloque("crear", "layers", "Crear a partir de una plantilla", "", crear, crear_abierto)
            + bloque("importar", "download", "Importar plantilla", "", importar, bool(importar_error)))
    return plantillas_page(ctx, "Plantillas", [("Plantillas", None)], body, head=("<h1>Plantillas</h1>", ""))


CREAR_BASE_AUSENTE = "La plantilla base ya no está en la biblioteca. Elige otra."
CREAR_NOMBRE = "El nombre de archivo solo admite letras minúsculas, números y guiones, empieza con una letra y tiene hasta 24 caracteres."
CREAR_REPOSITORIO = "Ese nombre es de una plantilla incorporada o del repositorio. Elige otro."
CREAR_REPETIDO = "Ya hay una plantilla con ese nombre de archivo. Elige otro."
ETIQUETA_CORTA = "Ya existe una plantilla con ese nombre visible. Elige otro nombre de archivo."
TOPE_SIN_RUTA = f"La biblioteca llegó al máximo de {TEMPLATES_MAX} plantillas. Para crear o importar otra, quita un archivo a mano."


def _lista_error(ctx: Ctx, status: int, crear_error: str = "", crear_nombre: str = "", importar_error: str = "") -> Response:
    """Redraw the list with one block open and its notice above the form, under `status` (422/409)."""
    _, headers, body = plantillas_list(ctx, {}, crear_error, crear_nombre, importar_error)
    return status, headers, body


def post_plantilla_crear(ctx: Ctx, body: bytes) -> Response:
    """POST /plantillas/crear: clone the chosen template's data with etiqueta = nombre (P-2) and write it. Checks in order, 422 with the list redrawn."""
    try:
        form = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, errors="strict")
    except UnicodeDecodeError:
        return _chrome.fixed(400, ctx)
    def un_valor(clave: str) -> str | None:
        valores = form.get(clave, [])
        return valores[0] if len(valores) == 1 else None
    base, nombre, ficha = un_valor("base"), un_valor("nombre"), un_valor("ficha")
    if base is None or nombre is None or ficha is None:
        return _chrome.fixed(400, ctx)
    if not ticket_ok(ctx, ficha, "plantilla-crear", "ninguno"):
        return _chrome.fixed(403, ctx)
    plantillas, _ = load_templates(ctx.templates)

    def refuse(frase: str, status: int = 422) -> Response:
        return _lista_error(ctx, status, crear_error=frase, crear_nombre=nombre)

    if base not in plantillas:
        return refuse(CREAR_BASE_AUSENTE)
    if not _SLUG.fullmatch(nombre):
        return refuse(CREAR_NOMBRE)
    if nombre in repo_names(ctx.templates):
        return refuse(CREAR_REPOSITORIO)
    if nombre in plantillas:
        return refuse(CREAR_REPETIDO)
    if library_count(ctx.templates) >= TEMPLATES_MAX:
        return refuse(TOPE_SIN_RUTA)
    datos = {**plantillas[base].datos, "etiqueta": nombre}
    data = template_bytes(datos)
    try:
        validate_template(nombre, data)
    except Refusal as rechazo:
        frase, clave = plantilla_refusal_text(rechazo)
        return refuse(f'La plantilla base no se pudo copiar: {frase}.')
    clave_etiqueta = _label_key(nombre)
    for otro, entrada in plantillas.items():
        if _label_key(entrada.datos["etiqueta"]) == clave_etiqueta:
            return refuse(f'Ya existe una plantilla con el nombre visible «{esc(entrada.datos["etiqueta"])}». Elige otro nombre de archivo.')
    try:
        save_template(nombre, data, "ninguno", repo=ctx.templates)
    except Refusal as rechazo:
        if rechazo.kind == "stale":
            return refuse("Otro cambio creó una plantilla con ese nombre mientras tanto. No se guardó nada.", 409)
        if rechazo.kind == "not_regular":
            return refuse("La carpeta de plantillas tiene un enlace o un archivo no válido; arréglalo a mano.", 409)
        equivalencia = {"nombre": CREAR_REPOSITORIO, "tope": TOPE_SIN_RUTA, "etiqueta": ETIQUETA_CORTA}
        return refuse(f'{equivalencia.get(getattr(rechazo, "clave", ""), ETIQUETA_CORTA)} Otro cambio llegó antes; no se guardó nada.')
    return 303, _chrome.response_headers(ctx) + [("Location", f"{pl_base(ctx)}/editar/{nombre}?hecho=creada")], b""


def post_plantilla_importar(ctx: Ctx, body: bytes, content_type: str) -> Response:
    """POST /plantillas/importar: an exported file kept byte for byte under the chosen name. Every 422 adds the reminder to choose the file again."""
    try:
        form, files = parse_multipart(body, content_type)
    except MultipartError as error:
        return _chrome.too_big(ctx, PLANTILLA_IMPORT_MAX_BODY) if error.status == 413 else _chrome.fixed(400, ctx)
    def un_valor(clave: str) -> str | None:
        valores = form.get(clave, [])
        return valores[0] if len(valores) == 1 else None
    nombre, ficha = un_valor("nombre"), un_valor("ficha")
    if nombre is None or ficha is None:
        return _chrome.fixed(400, ctx)
    if not ticket_ok(ctx, ficha, "plantilla-importar", "ninguno"):
        return _chrome.fixed(403, ctx)
    plantillas, _ = load_templates(ctx.templates)

    def refuse(frase: str, status: int = 422) -> Response:
        return _lista_error(ctx, status, importar_error=frase + (" Vuelve a elegir el archivo." if status == 422 else ""))

    if len(files) != 1:
        return refuse(IMPORT_ONE_FILE_NOTICE)
    if not _SLUG.fullmatch(nombre):
        return refuse(CREAR_NOMBRE)
    if nombre in repo_names(ctx.templates):
        return refuse(CREAR_REPOSITORIO)
    if nombre in plantillas:
        return refuse(CREAR_REPETIDO)
    if library_count(ctx.templates) >= TEMPLATES_MAX:
        return refuse(TOPE_SIN_RUTA)
    try:
        validate_template(nombre, files[0])
    except Refusal as rechazo:
        frase, clave = plantilla_refusal_text(rechazo)
        return refuse(_rechazo_html(frase, clave))
    clave_etiqueta = _label_key(json.loads(files[0])["etiqueta"])
    for otro, entrada in plantillas.items():
        if _label_key(entrada.datos["etiqueta"]) == clave_etiqueta:
            return refuse(f'Ya existe una plantilla con el nombre visible «{esc(entrada.datos["etiqueta"])}». Si quieres duplicarla, usa «Clonar» desde la lista.')
    try:
        save_template(nombre, files[0], "ninguno", repo=ctx.templates)
    except Refusal as rechazo:
        if rechazo.kind == "stale":
            return refuse("Otro cambio creó una plantilla con ese nombre mientras tanto. No se guardó nada.", 409)
        if rechazo.kind == "not_regular":
            return refuse("La carpeta de plantillas tiene un enlace o un archivo no válido; arréglalo a mano.", 409)
        equivalencia = {"nombre": CREAR_REPOSITORIO, "tope": TOPE_SIN_RUTA, "etiqueta": ETIQUETA_CORTA}
        return refuse(f'{equivalencia.get(getattr(rechazo, "clave", ""), ETIQUETA_CORTA)} Otro cambio llegó antes; no se guardó nada.')
    return 303, _chrome.response_headers(ctx) + [("Location", f"{pl_base(ctx)}/editar/{nombre}?hecho=importada")], b""


def export_plantilla(ctx: Ctx, nombre: str) -> Response:
    """GET /plantillas/exportar/<nombre>: the exact bytes of the photo's file; a name outside the photo is a 404."""
    plantillas, _ = load_templates(ctx.templates)
    if nombre not in plantillas:
        return _chrome.fixed(404, ctx)
    headers = [h for h in _chrome.response_headers(ctx, csp="default-src 'none'") if h[0] != "Content-Type"] \
        + [("Content-Type", "application/json; charset=utf-8"), ("Content-Disposition", f'attachment; filename="{nombre}.json"')]
    return 200, headers, plantillas[nombre].crudo



# ---------- editor de una local (spec 063b T7, REQ-RPT-104) ----------
from datetime import datetime, timezone  # noqa: E402

from findings_pkg.branding import Plantilla, template_mtime  # noqa: E402
from findings_pkg.report import LABELS  # noqa: E402
from findings_web_pkg.core import DRAFT_LABELS  # noqa: E402
from findings_web_pkg.report_views import report_body_for  # noqa: E402

_POS_LABELS = {"vacio": "Vacío", "titulo": "Título", "cliente": "Cliente", "clasificacion": "Clasificación",
               "autor": "Autor", "version": "Versión", "periodo": "Período", "pagina": "Número de página"}
_TIPO_LABELS = {"texto": "Texto", "tabla": "Tabla editable", "conteo": "Resumen de severidades",
                "hallazgos": "Hallazgos", "plazo": "Plan de remediación por plazo"}
_TEXTO_LABELS = {"resumen": "Resumen", "alcance": "Alcance", "metodologia": "Metodología",
                 "limitaciones": "Limitaciones", "recomendaciones": "Recomendaciones", "propio": "Texto propio"}
_TABLA_LABELS = {"id": "ID", "title": "Título", "severity": "Severidad", "target": "Objetivo", "cvss": "CVSS", "cwe": "CWE", "cve": "CVE"}
_FICHA_LABELS = {"ninguna": "Sin ficha", "completa": "Completa", "corta": "Corta", "grilla": "Grilla"}
_PALETA_LABELS = {"grafito": "Grafito", "lima": "Lima", "verde": "Verde", "azul": "Azul", "ambar": "Ámbar", "propio": "Personalizada"}
_ROTULO_LABELS = {"cliente": "Cliente", "autor": "Autor", "periodo": "Período", "version": "Versión"}
_CONTEO_LABELS = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja"}
_CAMPO8_LABELS = {"antetitulo": "Antetítulo", "subtitulo": "Subtítulo", "titulo": "Título", "cliente": "Cliente",
                  "autor": "Autor", "periodo": "Período", "version": "Versión", "clasificacion": "Clasificación"}
_CAMPOS_ORDEN = (*_FINDING_FIELDS, *_EXTRA_FINDING_FIELDS, "capturas")
_CAMPOS_LABELS = {**LABELS["es"], "evidence.output": LABELS["es"]["evidence"], "capturas": "Capturas"}
_POS_FID = {"encabezado-izq": ("encabezado", 0), "encabezado-der": ("encabezado", 1), "pie-izq": ("pie", 0), "pie-der": ("pie", 1)}
_AYUDA_PAGINA = "Empieza esta sección en una hoja nueva al imprimir o exportar a PDF."

# vista previa de ejemplo: datos ficticios, nunca de un workspace (REQ-RPT-104)
MUESTRA_HALLAZGOS = (
    {"id": "F-1", "title": "Sesión que nunca expira", "severity": "critical", "status": "confirmed",
     "corroboration": "señal de ejemplo", "target": "app.ejemplo.test",
     "summary": "La sesión sigue viva aunque el navegador cierre y pasen los días.",
     "impact": "Quien accede al equipo comparte la sesión del usuario.",
     "remediation": "Caducar la sesión y renovar el token con validez corta.",
     "cvss": "9.1", "cwe": "CWE-613", "command": "curl -s https://app.ejemplo.test/ping",
     "repro": "Iniciar sesión, apagar el equipo 24 horas y volver a abrir la app.",
     "references": "https://ejemplo.test/sesiones"},
    {"id": "F-2", "title": "Reflejo de entrada en el buscador", "severity": "high", "status": "confirmed",
     "corroboration": "señal de ejemplo", "target": "app.ejemplo.test",
     "summary": "El buscador escribe en la página lo que recibe sin escapar.",
     "impact": "Permite suplantar la vista del usuario.",
     "remediation": "Escapar la salida en la plantilla del buscador.",
     "cvss": "7.5", "cwe": "CWE-79", "command": "curl -s 'https://app.ejemplo.test/buscar?q=<b>'",
     "repro": "Buscar <b> y mirar el resultado.", "references": "https://ejemplo.test/refs"},
    {"id": "F-3", "title": "Enumeración de usuarios por login", "severity": "medium", "status": "confirmed",
     "corroboration": "señal de ejemplo", "target": "app.ejemplo.test",
     "summary": "El login distingue usuario existente de contraseña incorrecta.",
     "impact": "Facilita preparar ataques dirigidos.",
     "remediation": "Un solo mensaje para ambos casos.",
     "cvss": "5.3", "cwe": "CWE-204", "command": "curl -s -d 'u=x&p=x' https://app.ejemplo.test/login",
     "repro": "Comparar las respuestas con y sin usuario.", "references": "https://ejemplo.test/refs"},
    {"id": "F-4", "title": "Cabecera técnica visible", "severity": "low", "status": "confirmed",
     "corroboration": "señal de ejemplo", "target": "app.ejemplo.test",
     "summary": "La respuesta publica la versión del servidor.",
     "impact": "Orienta a quien ataca sobre qué probar.",
     "remediation": "Quitar la cabecera en el proxy.",
     "cvss": "3.7", "cwe": "CWE-200", "command": "curl -sI https://app.ejemplo.test",
     "repro": "Ver las cabeceras de la respuesta.", "references": "https://ejemplo.test/refs"},
)
MUESTRA_BORRADOR = {"titulo": "Reporte de ejemplo", "cliente": "Cliente de ejemplo", "periodo": "Del 1 al 15 de enero",
                    "version": "1.0", "autor": "Equipo de ejemplo", "clasificacion": "Confidencial",
                    "resumen": "Oración de ejemplo para el resumen ejecutivo.",
                    "alcance": "Oración de ejemplo para el alcance.",
                    "metodologia": "Oración de ejemplo para la metodología.",
                    "limitaciones": "Oración de ejemplo para las limitaciones.",
                    "recomendaciones": "Oración de ejemplo para las recomendaciones."}
MUESTRA_BORRADOR_EN = {"titulo": "Sample report", "cliente": "Sample client", "periodo": "January 1–15",
                       "version": "1.0", "autor": "Sample team", "clasificacion": "Confidential",
                       "resumen": "Sample executive summary.", "alcance": "Sample scope.",
                       "metodologia": "Sample methodology.", "limitaciones": "Sample limitations.",
                       "recomendaciones": "Sample recommendations."}
MUESTRA_HALLAZGOS_EN = (
    dict(MUESTRA_HALLAZGOS[0], title="Session never expires", corroboration="Sample observation",
         summary="The session remains active for days after the browser closes.",
         impact="Other people using the device can access the same session.",
         remediation="Set a session timeout and use short-lived tokens.", repro="The sample session is still active after a day."),
    dict(MUESTRA_HALLAZGOS[1], title="Search input reflected on the page", corroboration="Sample observation",
         summary="The results page displays unescaped search terms.", impact="The content shown to the user can be misleading.",
         remediation="Escape output in the search template.", repro="The sample search term appears as markup."),
    dict(MUESTRA_HALLAZGOS[2], title="Sign-in messages reveal account names", corroboration="Sample observation",
         summary="The sign-in page distinguishes unknown users from incorrect passwords.",
         impact="Account names are exposed.", remediation="Use the same message for both cases.",
         repro="The sample sign-in messages differ."),
    dict(MUESTRA_HALLAZGOS[3], title="Server version visible in a header", corroboration="Sample observation",
         summary="The response includes the server version.", impact="Internal software details are public.",
         remediation="Remove the header at the proxy.", repro="The sample response contains a version number."),
)


def _muestra_borrador(datos: dict, idioma: str) -> dict:
    borrador = dict(MUESTRA_BORRADOR_EN if idioma == "en" else MUESTRA_BORRADOR)
    texto = "Sample text for this section." if idioma == "en" else "Texto de ejemplo de esta sección."
    tabla = "Column 1 | Column 2\nValue | Value" if idioma == "en" else "Columna 1 | Columna 2\nDato | Dato"
    cuadros = {s.get("cuadro") for s in datos.get("secciones", [])}
    for clave in datos.get("borrador", []):
        if _CUSTOM_KEY.match(clave):
            borrador[clave] = tabla if clave in cuadros else texto
    return borrador


def _opt(valor: str, actual: str, rotulo: str, canon: bool = False) -> str:
    return f'<option value="{esc(valor)}"{" selected" if valor == actual and not canon else ""}>{esc(rotulo)}</option>'


def _radio(nombre: str, valor: str, actual: str, rotulo: str, extra: str = "", attrs: str = "", canon: bool = False) -> str:
    return (f'<label><input type="radio" name="{nombre}" value="{esc(valor)}"{" checked" if valor == actual and not canon else ""}{attrs}>'
            f'{extra}{esc(rotulo)}</label>')


def _check(nombre: str, valor: str | None, marcado: bool, rotulo: str, attrs: str = "", canon: bool = False) -> str:
    v = f' value="{esc(valor)}"' if valor is not None else ""
    return f'<label><input type="checkbox" name="{nombre}"{v}{" checked" if marcado and not canon else ""}{attrs}>{esc(rotulo)}</label>'


def _txt(nombre: str, valor: str, rotulo: str, maximo: int = 120, attrs: str = "", canon: bool = False) -> str:
    return f'<label>{esc(rotulo)}<input type="text" name="{nombre}" value="{"" if canon else esc(valor)}" maxlength="{maximo}"{attrs}></label>'


def _vista_previa_parts(nombre: str, datos: dict, idioma: str) -> tuple[str, str, str, str]:
    muestra = MUESTRA_HALLAZGOS_EN if idioma == "en" else MUESTRA_HALLAZGOS
    cuerpo = report_body_for(list(muestra), idioma, nombre, _muestra_borrador(datos, idioma), "",
                             {nombre: Plantilla(nombre, "", datos, local=True)}, strips=True)
    clases = f'preview sheet doc{_chrome.ACCENT_CLASS.get(datos.get("acento", "grafito"), "")}{_chrome.TEMA_CLASS.get(datos.get("tema", "claro"), "")} p-a4'
    base = f'<div class="{clases}">{cuerpo}</div>'
    pausa = ' data-pausa' if len(base.encode("utf-8")) < PAUSA_MAX_BYTES else ""
    hoja = f'<div class="{clases}"{pausa}>{cuerpo}</div>'
    return ('<p class="notice">Vista previa con datos de ejemplo. No muestra hallazgos de ningún workspace.</p>',
            f'<div class="paper" role="region" aria-label="Vista previa · A4" lang="{idioma}">', hoja, '</div>')


def plantilla_editor(ctx: Ctx, nombre: str, query: dict[str, list[str]], estado: dict[str, list[str]] | None = None,
                     errores: dict[str, str] | None = None, aviso: str = "", status: int = 200,
                     vista: tuple[dict, dict | None] | None = None, abrir_bloques: set[str] = frozenset(),
                     fila_abierta: int | None = None, es_guardar: bool = False, fila_movida: int | None = None,
                     _canon: bool = False, _marco: str | None = None, _interno: bool = False,
                     _preparado: tuple[dict, float | None] | None = None) -> Response:
    """GET (y redraw, T8) del editor de una local: cinco bloques sobre el espacio de formulario de T6 y vista previa de muestra."""
    errores = errores or {}
    plantillas, mtime = _preparado if _preparado is not None else (load_templates(ctx.templates)[0], template_mtime(nombre))
    entrada = plantillas.get(nombre)
    if entrada is None or not entrada.local:
        return _chrome.fixed(404, ctx)
    datos = entrada.datos
    campos = estado if estado is not None else editor_fields(datos)
    idioma = "en" if not _canon and query.get("idioma") == ["en"] else "es"

    def val(fid: str, defecto: str = "") -> str:
        vals = campos.get(fid)
        return vals[0] if vals else defecto

    def marcado(fid: str) -> bool:
        return fid in campos

    def atrib(fid: str) -> str:
        return f' aria-invalid="true" aria-describedby="error-{fid}"' if fid in errores else ""

    def parrafo(fid: str) -> str:
        return f'<p class="campo-error" id="error-{fid}">{esc(errores[fid])}</p>' if fid in errores else ""

    txt_input = lambda *args, **kwargs: _txt(*args, **kwargs, canon=_canon)
    opt_input = lambda *args, **kwargs: _opt(*args, **kwargs, canon=_canon)
    radio_input = lambda *args, **kwargs: _radio(*args, **kwargs, canon=_canon)
    check_input = lambda *args, **kwargs: _check(*args, **kwargs, canon=_canon)

    base = pl_base(ctx)
    ruta = f"{base}/editar/{nombre}"
    try:
        n = min(max(int(val("filas", "0")), 0), 12)
    except ValueError:
        n = 0
    hecho = query.get("hecho", [""])[0]
    if not _interno:
        render_ctx = dataclasses.replace(ctx, back=ruta)
        preparado = (plantillas, mtime)
        canonico = plantilla_editor(render_ctx, nombre, query, estado=estado, errores={}, aviso="", status=200,
                                     vista=vista, abrir_bloques=set(), fila_abierta=None, es_guardar=False, fila_movida=None,
                                     _canon=True, _interno=True, _preparado=preparado)
        marco = hashlib.sha256(canonico[2]).hexdigest()
        return plantilla_editor(ctx, nombre, query, estado=estado, errores=errores, aviso=aviso, status=status,
                                vista=vista, abrir_bloques=abrir_bloques, fila_abierta=fila_abierta, es_guardar=es_guardar,
                                fila_movida=fila_movida, _marco=marco, _interno=True, _preparado=preparado)

    identidad = (txt_input("etiqueta", val("etiqueta", datos["etiqueta"]), "Nombre visible", 80, atrib("etiqueta")) + parrafo("etiqueta")
                 + f'<label>Nombre de archivo<input type="text" value="{esc(nombre)}" readonly></label>'
                 + check_input("markdown", None, marcado("markdown"), "Permitir formato en el texto (negritas, listas y capturas)")
                 + '<p class="help">Datos de portada que pide el reporte</p>'
                 + '<div class="opciones">' + "".join(check_input("pide", k, k in campos.get("pide", []), DRAFT_LABELS[k]) for k in ONE_LINE) + "</div>")

    spans = {f: '<span class="muestra' + _chrome.ACCENT_CLASS.get(f, "").removeprefix(" acento") + '" aria-hidden="true"></span>'
             for f in ("grafito", "lima", "verde", "azul", "ambar")}
    spans["propio"] = '<span class="muestra acento-propio" aria-hidden="true"></span>'
    colores_guardados = datos.get("colores") or {}
    colores = ('<p class="help">Tema</p>'
               + radio_input("tema", "claro", val("tema", "claro"), "Claro", attrs=atrib("tema"))
               + radio_input("tema", "oscuro", val("tema", "claro"), "Oscuro", attrs=atrib("tema"))
               + parrafo("tema")
               + '<p class="help">El tema oscuro usa siempre la paleta Grafito intensa.</p>'
               + '<p class="help">Paleta</p>'
               + "".join(radio_input("paleta", f, val("paleta"), _PALETA_LABELS[f], spans[f], atrib("paleta")) for f in ("grafito", "lima", "verde", "azul", "ambar", "propio"))
               + parrafo("paleta")
               + '<p class="help">Intensidad</p>'
               + radio_input("intensidad", "intensa", val("intensidad", "intensa"), "Intensa", attrs=atrib("intensidad"))
               + radio_input("intensidad", "suave", val("intensidad", "intensa"), "Suave", attrs=atrib("intensidad"))
               + parrafo("intensidad")
               + '<div class="propios">'
               + "".join(f'<label>{rot}<input type="color" name="color-{rol}" value="{"" if _canon else esc(val(f"color-{rol}", colores_guardados.get(rol, "#000000")))}"{atrib(f"color-{rol}")}></label>'
                         + parrafo(f"color-{rol}")
                         for rol, rot in (("lineas", "Líneas"), ("numeros", "Números de sección"), ("franja", "Fondo de tablas")))
               + "</div>" + parrafo("colores"))

    def posicion(fid: str, rotulo: str) -> str:
        par, idx = _POS_FID[fid]
        actual = val(fid, (datos.get(par) or RUNNING_DEFAULT[par])[idx])
        return (f'<label>{esc(rotulo)}<select name="{fid}"{atrib(fid)}>'
                + "".join(opt_input(p, actual, _POS_LABELS[p]) for p in POSICIONES) + "</select></label>" + parrafo(fid))

    encabezado = ('<div class="cfg-grid">'
                  + posicion("encabezado-izq", "Encabezado, izquierda")
                  + posicion("encabezado-der", "Encabezado, derecha")
                  + posicion("pie-izq", "Pie, izquierda")
                  + posicion("pie-der", "Pie, derecha")
                  + '</div><p class="help">El número de página puede ir en una sola posición.</p>'
                  '<p class="help">En la vista previa aparecen una vez; al imprimir o exportar a PDF se repiten en cada hoja.</p>'
                  + parrafo("running"))

    tipos_hall = sum(1 for i in range(1, n + 1) if val(f"tipo-{i}") == "hallazgos")
    filas_html = []
    for i in range(1, n + 1):
        tipo_i, dibujado = val(f"tipo-{i}", "texto"), val(f"tipo-dibujado-{i}", val(f"tipo-{i}", "texto"))
        titulo_es = val(f"titulo-es-{i}")
        controles = ""
        if dibujado == "texto":
            controles = (f'<label>Campo<select name="texto-{i}"{atrib(f"texto-{i}")}>'
                         + "".join(opt_input(k, val(f"texto-{i}", "resumen"), rot) for k, rot in _TEXTO_LABELS.items()) + "</select></label>"
                         + parrafo(f"texto-{i}"))
        elif dibujado == "hallazgos":
            tabla_vals = campos.get(f"tabla-{i}", [])
            # Browsers submit checked fields in DOM order. Keep saved fields first, even on a language-only preview.
            guardados = datos["secciones"][i - 1].get("hallazgos", {}).get("campos", ()) if i <= len(datos["secciones"]) else ()
            orden_campos = dict.fromkeys((*guardados, *_CAMPOS_ORDEN))
            controles = (check_input(f"conteo-{i}", "1", f"conteo-{i}" in campos, "Incluir resumen de severidades arriba")
                         + '<p class="help">Columnas de la tabla</p>'
                         + '<div class="opciones">' + "".join(check_input(f"tabla-{i}", k, k in tabla_vals, rot, atrib(f"tabla-{i}")) for k, rot in _TABLA_LABELS.items()) + "</div>"
                         + parrafo(f"tabla-{i}")
                         + '<p class="help">Ficha</p>'
                         + "".join(radio_input(f"ficha-{i}", k, val(f"ficha-{i}", "ninguna"), rot, attrs=atrib(f"ficha-{i}")) for k, rot in _FICHA_LABELS.items())
                         + parrafo(f"ficha-{i}")
                         + '<p class="help">Campos de la ficha</p>'
                         + '<div class="opciones">' + "".join(check_input(f"campos-{i}", k, k in campos.get(f"campos-{i}", []), _CAMPOS_LABELS[k], atrib(f"campos-{i}"))
                                   for k in orden_campos) + "</div>"
                         + parrafo(f"campos-{i}"))
        campo = campos.get(f"campo-{i}") or []
        con_error = any(fid == f"fila-{i}" or fid.endswith(f"-{i}") for fid in errores)
        describe = f' aria-describedby="error-campo-{i}"' if f"campo-{i}" in errores else ""
        id_movida = ' id="fila-movida"' if i == fila_movida else ""
        fila = (f'<details{" open" if con_error or i == fila_abierta or i == fila_movida else ""}{id_movida}{describe}><summary>{esc(titulo_es)}</summary>'
                + txt_input(f"titulo-es-{i}", titulo_es, "Título (español)", 80, atrib(f"titulo-es-{i}")) + parrafo(f"titulo-es-{i}")
                + txt_input(f"titulo-en-{i}", val(f"titulo-en-{i}"), "Título (inglés)", 80, atrib(f"titulo-en-{i}")) + parrafo(f"titulo-en-{i}")
                + f'<label>Tipo<select name="tipo-{i}"{atrib(f"tipo-{i}")}>' + "".join(opt_input(t, tipo_i, rot) for t, rot in _TIPO_LABELS.items()) + "</select></label>" + parrafo(f"tipo-{i}")
                + f'<button type="submit" class="secondary" name="aplicar" value="{i}" formaction="{ruta}#fila-{i}">Aplicar tipo</button>'
                + f'<input type="hidden" name="tipo-dibujado-{i}" value="{esc(dibujado)}">'
                + (f'<input type="hidden" name="campo-{i}" value="{esc(campo[0])}">' if campo else "") + parrafo(f"campo-{i}")
                + controles
                + check_input(f"pagina-nueva-{i}", "1", f"pagina-nueva-{i}" in campos, "Página nueva")
                + f'<p class="help">{_AYUDA_PAGINA}</p>'
                + f'<button type="submit" class="secondary" name="quitar" value="{i}" formaction="{ruta}#fila-{max(i - 1, 0)}"'
                  f'{" disabled" if tipo_i == "hallazgos" and tipos_hall == 1 else ""}>Quitar sección</button>'
                + "</details>"
                + f'<div class="mover">'
                + f'<button type="submit" class="secondary" name="mover" value="{i}:arriba" formaction="{ruta}#fila-{i - 1}"'
                  f' aria-label="Subir {esc(titulo_es)}"{" disabled" if i == 1 else ""}>↑</button>'
                + f'<button type="submit" class="secondary" name="mover" value="{i}:abajo" formaction="{ruta}#fila-{i + 1}"'
                  f' aria-label="Bajar {esc(titulo_es)}"{" disabled" if i == n else ""}>↓</button>'
                + f'<button type="submit" name="soltar" value="{i}" formaction="{ruta}#fila-movida" hidden data-soltar tabindex="-1">Vista previa</button>'
                + "</div>")
        filas_html.append(f'<li class="fila" id="fila-{i}" data-fila><input type="hidden" name="fila" value="{i}">{fila}</li>')
    ul_atrib = ' aria-describedby="error-secciones"' if "secciones" in errores else ""
    secciones = (f'<ul class="filas"{ul_atrib}>' + "".join(filas_html) + "</ul>"
                 + f'<button type="submit" class="secondary" name="agregar" value="1" formaction="{ruta}#fila-{n}"'
                   f'{" disabled" if n >= 12 else ""}>Agregar sección</button>' + parrafo("secciones"))

    textos = ""
    for lang, rotulo in (("es", "Español"), ("en", "Inglés")):
        texto = datos["textos"][lang]
        textos += (f'<p class="help">{rotulo}</p>'
                   + "".join(txt_input(f"{lang}-{k}", val(f"{lang}-{k}", texto.get(k, "")), _CAMPO8_LABELS[k], 120, atrib(f"{lang}-{k}")) + parrafo(f"{lang}-{k}") for k in _TEMPLATE_FIELDS)
                   + '<p class="help">Etiquetas de la portada</p>'
                   + "".join(txt_input(f"{lang}-rotulo-{k}", val(f"{lang}-rotulo-{k}", texto.get("rotulos", {}).get(k, "")), _ROTULO_LABELS[k], 80, atrib(f"{lang}-rotulo-{k}")) + parrafo(f"{lang}-rotulo-{k}") for k in _ROTULOS)
                   + '<p class="help">Nombres de severidad</p>'
                   + "".join(txt_input(f"{lang}-conteo-{k}", val(f"{lang}-conteo-{k}", texto.get("conteo", {}).get(k, "")), _CONTEO_LABELS[k], 80, atrib(f"{lang}-conteo-{k}")) + parrafo(f"{lang}-conteo-{k}") for k in _CONTEO_SEV))

    avisos = ""
    if aviso:
        avisos += f'<p class="notice" role="alert">{esc(aviso)}</p>'
    if hecho == "creada":
        avisos += '<p class="notice" role="status">Plantilla creada. Puedes cambiar su nombre visible en «Identidad».</p>'
    elif hecho == "importada":
        avisos = ('<p class="notice" role="status">Plantilla importada.'
                  + ("<br>Esta plantilla permite formato en el texto (negritas, listas y capturas)." if datos.get("markdown") is True else "")
                  + "</p>") + avisos

    resumen = ""
    if errores:
        bloques_err = [rot for ident, rot in BLOQUES if any(_bloque_de(fid) == ident for fid in errores)]
        unido = bloques_err[-1] if len(bloques_err) == 1 else " y ".join(bloques_err) if len(bloques_err) == 2 else ", ".join(bloques_err[:-1]) + " y " + bloques_err[-1]
        resumen = (f'<div class="notice" role="alert">Hay {len(errores)} {"error" if len(errores) == 1 else "errores"} en: {unido}.'
                   + (" No se guardó nada." if es_guardar else " La vista previa muestra la versión guardada.") + "</div>")

    abierto = {ident: (ident in abrir_bloques or any(_bloque_de(fid) == ident for fid in errores)) for ident, _ in BLOQUES}
    sin_cambios = estado is None or (status == 200 and val("accion") == "previsualizar" and vista is not None and vista[0] == datos)
    formulario = (f'<form id="plantilla" class="edit-form" data-guard{" data-sin-guardar" if not sin_cambios or _canon else ""} method="post" action="{ruta}">'
                  + f'<input type="hidden" name="visto" value="{entrada.sha256}">'
                  + f'<input type="hidden" name="ficha" value="{ticket(ctx, "plantilla", nombre, entrada.sha256)}">'
                  + f'<input type="hidden" name="filas" value="{n}">'
                  + bloque("identidad", "file", "Identidad", esc(nombre), identidad, hecho == "creada" or abierto["identidad"])
                  + f'<div class="colores">{bloque("colores", "layers", "Colores", _PALETA_LABELS.get(val("paleta"), "Personalizada"), colores, abierto["colores"])}</div>'
                  + bloque("running", "arrow", "Encabezado y pie", "", encabezado, abierto["running"])
                  + bloque("secciones", "pencil", "Secciones", str(n), secciones, abierto["secciones"])
                  + bloque("textos", "book", "Textos de portada", "", textos, abierto["textos"])
                  + (f'<input type="hidden" name="marco" value="{_marco}">' if _marco is not None and not _canon else "")
                  + "</form>")

    left = ('<section class="report-col report-left" aria-label="Plantilla"><details class="editor" id="editor" open>'
            '<summary title="Editor"><span class="ed-t">Editor</span><span class="ed-c" aria-hidden="true">›</span></summary>'
            f'<div class="editor-body">{resumen}{avisos}{formulario}</div></details></section>')
    divisor = ('<div class="divisor" data-divisor role="separator" aria-orientation="vertical" aria-label="Ancho del editor"'
               ' title="Ancho del editor" aria-valuemin="0" aria-valuemax="100" aria-valuenow="40" tabindex="0" hidden></div>')
    reopen = '<button type="button" class="ed-abrir" data-editor-abrir hidden title="Abrir el editor"><span aria-hidden="true">›</span>Editor</button>'
    vista_datos, vista_colores = vista if vista is not None else (datos, datos.get("colores"))
    aviso_muestra, papel_inicio, actual_hoja, papel_fin = _vista_previa_parts(nombre, vista_datos, idioma)
    hoja = "<!--hoja-->" if _canon else actual_hoja
    selector = ('<label class="bar-tools">Idioma<select form="plantilla" name="idioma" aria-label="Idioma de la vista previa">'
                + opt_input("es", idioma, "Español") + opt_input("en", idioma, "Inglés") + '</select></label>')
    right = (f'<section class="report-col report-right" id="vista-previa" aria-label="Vista previa"><div class="bar">{reopen}{selector}</div>'
             + AVISOS_VISTA_PREVIA_EDITOR  # spec 064b T4: los tres avisos, justo después del cierre de `.bar`, fuera de la hoja
             + aviso_muestra + papel_inicio + hoja + papel_fin + "</section>")
    # P063B-I-01: el editor va siempre dentro de <div class="report">: a ≥1100 px la altura completa del grid depende de `main:has(>.report)`
    body = f'<div class="report"><div class="report-grid">{left}{divisor}{right}</div></div>'

    if sin_cambios or _canon:
        stamp = (f' · <time data-guardado datetime="{datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}">'
                 f'{_chrome.fmt_time(mtime)}</time>' if mtime is not None and _chrome.fmt_time(mtime) != "—" else "")
        dicho = "Guardado" + stamp
    else:
        dicho = "Error al guardar" if status in (422, 409) else "Cambios sin guardar"
    estado_html = (f'<p class="estado" role="status">{dicho}</p>'
                   + f'<p class="estado" role="status" data-estado-sucio hidden>{_chrome.ico("clock")}<span>Cambios sin guardar</span></p>'
                   + f'<p class="estado" role="status" data-estado-actualizando hidden>{_chrome.ico("clock")}<span>Actualizando vista previa…</span></p>')
    botones = (f'<button form="plantilla" type="submit" name="accion" value="previsualizar" formaction="{ruta}#vista-previa" data-fragmento="{base}/fragmento/{nombre}" class="secondary">Vista previa</button>'
               f'<button form="plantilla" type="submit" name="accion" value="guardar"{_chrome.ATAJO_GUARDAR}>Guardar</button>'
               f'<a class="button button-secondary" href="{base}/exportar/{nombre}">Exportar</a>')
    etiqueta = val("etiqueta", datos["etiqueta"])
    resp = plantillas_page(ctx, f"Editar · {etiqueta}", [("Plantillas", base), (etiqueta, None)], body,
                           head=(f"<h1>{esc(etiqueta)}</h1>{estado_html}", botones), colores=vista_colores,
                           conecta=(f"{base}/fragmento/{nombre}",))  # spec 064b T5: el fragmento de esta plantilla, con la base pedida (con o sin prefijo)
    if ctx.partes is not None and not _canon:
        ctx.partes.update({"marco": _marco, "hoja": actual_hoja})
    return (status, *resp[1:]) if status != 200 else resp


# ---------- POST del editor (spec 063b T8, REQ-RPT-104 / 019 / 099) ----------
import re  # noqa: E402

from findings_pkg.branding import (EXTRA_MAX, COLOR_RE, _CUSTOM_KEY as _ck8, _label_key as _lk8, color_problems as _cp8,  # noqa: E402
                                   label_ok as _lo8, line_ok as _li8, pagina_repetida as _pr8, save_template as _st8,
                                   template_bytes as _tb8, validate_template as _vt8)

F_ETIQUETA = "Usa de 1 a 24 caracteres, empieza con una letra y usa solo letras, números, espacios y signos de puntuación comunes."
F_LABEL80 = "Usa de 1 a 80 caracteres, empieza con una letra y usa solo letras, números, espacios y signos de puntuación comunes."
F_LINEA = "Usa de 1 a 120 caracteres, en una sola línea."
F_COLOR = "Elige un color válido."
F_CONTRASTE = {"lineas": ("color-lineas", "Las líneas tienen contraste {r}:1 (mínimo 3:1). Elige un tono más oscuro.", 3.0),
               "numeros": ("color-numeros", "Los números de sección tienen contraste {r}:1 (mínimo 4,5:1). Elige un tono más oscuro.", 4.5),
               "franja": ("color-franja", "El fondo de tablas tiene contraste {r}:1 (mínimo 4,5:1). Elige un tono más claro.", 4.5)}
F_PAGINA = "El número de página puede ir en una sola posición."
F_HALLAZGOS = "Hace falta una sección de hallazgos."
F_EXTRA = "Como máximo 6 campos propios: elige un texto estándar u otro tipo."
F_CORTA = "La ficha corta no admite algunos de los campos marcados."
F_DUP = "Ya existe una plantilla con el nombre visible «{X}». Elige otro."
F_TAMANO = "Con el formato del editor, la plantilla pasa del tamaño máximo. Acorta algún texto o quita una sección."
F_STALE = "Otra pestaña cambió esta plantilla desde que la abriste. No se guardó nada; si guardas de nuevo, reemplazas esa versión."
F_PERDIDA = "Esta plantilla ya no está en la biblioteca. No se guardó nada."
F_CARPETA = "La carpeta de plantillas tiene un enlace o un archivo no válido; arréglalo a mano."
SUF_CARRERA = " Otro cambio llegó antes; no se guardó nada."
BLOQUES = (("identidad", "Identidad"), ("colores", "Colores"), ("running", "Encabezado y pie"), ("secciones", "Secciones"), ("textos", "Textos de portada"))
_NOMBRES_BLOQUE = dict(BLOQUES)
_CAMPOS_CORTA = {"summary", "impact", "remediation", "remediation_term", "references", "cvss_vector", "cvss_justification", "cwe", "cve"}


def _ratio_truncado(r: float) -> str:
    return f"{int(r * 10) / 10:.1f}".replace(".", ",")


def _bloque_de(fid: str) -> str:
    if fid == "identidad" or fid == "etiqueta" or fid.startswith("pide"):
        return "identidad"
    if fid in ("colores", "tema", "paleta", "intensidad") or fid.startswith("color-"):
        return "colores"
    if fid in ("running", "encabezado", "pie") or fid.startswith(("encabezado-", "pie-")):
        return "running"
    if fid in ("secciones", "filas") or fid.startswith(("titulo-", "tipo-", "texto-", "campo-", "tabla-", "ficha-", "campos-", "conteo-", "pagina-nueva-", "fila-")):
        return "secciones"
    if fid == "textos" or fid.startswith(("es-", "en-")):
        return "textos"
    return "identidad"


def _fid_de_clave(clave: str) -> str:
    """Dónde cae el rechazo de `validate_template` que ninguna regla previa previno: la clave del JSON manda."""
    if clave.startswith("json:") or clave in ("raíz", "nombre", "etiqueta", "borrador", "acento", "tema"):
        return "etiqueta" if clave == "etiqueta" else "identidad"
    if clave.startswith("textos."):
        partes = clave.split(".")
        if len(partes) == 4 and partes[2] in ("rotulos", "conteo"):
            return f"{partes[1]}-{'rotulo' if partes[2] == 'rotulos' else 'conteo'}-{partes[3]}"
        if len(partes) == 3 and partes[1] in ("es", "en"):
            return f"{partes[1]}-{partes[2]}"
        return "textos"
    if clave.startswith(("encabezado", "pie")):
        return clave if "-" in clave else clave + "-izq"
    if clave.startswith("colores"):
        rol = clave.split(".")[1] if "." in clave else ""
        return f"color-{rol}" if rol in ("lineas", "numeros", "franja") else "colores"
    if clave.startswith("secciones"):
        return "secciones"
    return "identidad"


def _recampos(campos: dict[str, list[str]], filas: list[dict]) -> dict[str, list[str]]:
    """Reescribe los campos de fila con los índices nuevos tras mover/agregar/quitar; los demás se conservan."""
    out = {k: v for k, v in campos.items() if k != "filas" and not any(k.endswith(f"-{i}") and k[: -len(f"-{i}")] for i in range(1, 40))}
    for i, fila in enumerate(filas, 1):
        for sufijo, valor in fila.items():
            out[f"{sufijo}-{i}"] = valor if isinstance(valor, list) else [valor]
    out["filas"] = [str(len(filas))]
    return out


PLANTILLA_BUTTONS = ("accion", "mover", "agregar", "quitar", "aplicar", "soltar")


def post_plantilla_fragmento(ctx: Ctx, nombre: str, body: bytes) -> Response:
    try:
        campos = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return _chrome.bare(ctx, 400)
    if [key for key in PLANTILLA_BUTTONS if key in campos] != ["accion"] or campos["accion"] != ["previsualizar"]:
        return _chrome.bare(ctx, 400)
    partes: dict = {}
    status, _headers, _body = post_plantilla_editar(dataclasses.replace(ctx, partes=partes), nombre, body)
    if status != 200:
        return _chrome.bare(ctx, status)
    marco = campos.get("marco", [])
    if (len(marco) == 1 and re.fullmatch(r"[0-9a-f]{64}", marco[0]) and marco[0] == partes.get("marco")
            and isinstance(partes.get("hoja"), str)):
        return _chrome.bare(ctx, 200, "text/html; charset=utf-8", partes["hoja"].encode("utf-8"))
    return _chrome.bare(ctx, 409)


def post_plantilla_editar(ctx: Ctx, nombre: str, body: bytes) -> Response:
    """POST del editor (plan §3.2): 400 de forma, 403 de ficha, 409 de ausencia o huella (antes de los valores: 63B-1), 422 de valores y 303 al guardar."""
    try:
        campos = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return _chrome.fixed(400, ctx)

    def mal_forma() -> Response:
        return _chrome.fixed(400, ctx)

    botones = [k for k in PLANTILLA_BUTTONS if k in campos]
    if len(botones) != 1 or len(botones[0]) == 0:
        return mal_forma()
    if any(len(campos.get(k, [])) != 1 for k in ("visto", "ficha", "filas")):
        return mal_forma()
    idioma = campos.get("idioma", ["es"])
    if idioma not in (["es"], ["en"]):
        return mal_forma()
    boton = botones[0]
    valor_boton = campos[boton][0]
    if boton == "accion" and valor_boton not in ("guardar", "previsualizar"):
        return mal_forma()
    if boton == "mover" and not re.fullmatch(r"[0-9]{1,2}:(arriba|abajo)", valor_boton):
        return mal_forma()
    if boton == "agregar" and valor_boton != "1":
        return mal_forma()
    if boton in ("quitar", "aplicar") and not re.fullmatch(r"[0-9]{1,2}", valor_boton):
        return mal_forma()
    if boton == "soltar" and not re.fullmatch(r"[1-9][0-9]?", valor_boton):  # spec 064a: entero ASCII estricto, base 1
        return mal_forma()
    for clave, valores in campos.items():
        if len(valores) > 1 and clave not in ("pide", "fila") and not clave.startswith(("tabla-", "campos-")):
            return mal_forma()  # un campo de un solo valor repetido
    filas_base = parse_rows(campos)
    if filas_base is None:
        return mal_forma()
    # spec 064a: un oculto «fila» por fila, en el orden del documento; sin ninguno vale el orden de los índices. Con una permutación de 1..filas
    # las filas enviadas se reordenan ya aquí y los campos se renumeran: todo lo demás (409, 422, guardar) ve el orden que se ve.
    orden = None
    if "fila" in campos:
        orden_v = campos["fila"]
        if len(orden_v) != len(filas_base) or any(not re.fullmatch(r"[1-9][0-9]?", v) for v in orden_v) or sorted(int(v) for v in orden_v) != list(range(1, len(filas_base) + 1)):
            return mal_forma()
        orden = [int(v) for v in orden_v]
        filas_base = [filas_base[k - 1] for k in orden]
        campos = _recampos(campos, filas_base)
        campos.pop("fila", None)
    if boton == "soltar" and int(valor_boton) > len(filas_base):
        return mal_forma()

    def posicion(indice: int) -> int:
        """Posición (desde 0) en el orden que se ve de la fila que el formulario llama «indice» (el índice enviado); -1 si no existe."""
        return (orden.index(indice) if indice in orden else -1) if orden else indice - 1

    movida = posicion(int(valor_boton)) + 1 if boton == "soltar" else None
    accion = "guardar" if boton == "accion" and valor_boton == "guardar" else "previsualizar" if boton == "accion" else "fila"
    es_guardar = accion == "guardar"

    ficha, visto = campos["ficha"][0], campos["visto"][0]
    if not ticket_ok(ctx, ficha, "plantilla", nombre, visto):  # TB7: la ficha antes de mirar la biblioteca
        return _chrome.fixed(403, ctx)

    plantillas, _carga = load_templates(ctx.templates)
    entrada = plantillas.get(nombre)
    if entrada is None or not entrada.local:
        st, hd, doc = plantillas_list(ctx, {})
        doc = doc.replace(b"<main>", b"<main><p class=\"notice\" role=\"alert\">" + esc(F_PERDIDA).encode("utf-8") + b"</p>", 1)
        return 409, hd, doc

    volver = f"{pl_base(ctx)}/editar/{nombre}" + ("?idioma=en" if idioma == ["en"] else "")

    def redraw(estado, errores, *, aviso="", vista=None, abrir=(), fila_abierta=None, status=422, guardar=es_guardar):
        return plantilla_editor(dataclasses.replace(ctx, back=volver), nombre, {"idioma": idioma},
                                estado=estado, errores=errores, aviso=aviso, status=status, fila_movida=movida,
                                vista=vista, abrir_bloques=set(abrir) | ({"secciones"} if movida else set()), fila_abierta=fila_abierta, es_guardar=guardar)

    if visto != entrada.sha256:  # 63B-1: la huella va antes que los valores; vale para todos los botones
        filas_v = parse_rows(campos) or filas_base
        return redraw(_recampos(campos, filas_v), {}, aviso=F_STALE, status=409)

    # operaciones de fila sobre lo enviado, antes de armar (los valores a medio escribir sobreviven)
    abrir = set()
    fila_destino: int | None = None
    filas_f = filas_base
    if boton != "accion":
        if boton == "mover":
            i, direccion = valor_boton.split(":")
            filas_f, destino = apply_row_action(list(filas_base), ("mover", posicion(int(i)), direccion))
        elif boton == "agregar":
            filas_f, destino = apply_row_action(list(filas_base), ("agregar",))
        elif boton == "quitar":
            filas_f, destino = apply_row_action(list(filas_base), ("quitar", posicion(int(valor_boton))))
            destino = filas_f  # tras quitar no hay fila destino, pero sí que se redraw
            if len(filas_f) == len(filas_base):
                return mal_forma()
        elif boton == "soltar":
            filas_f, destino = list(filas_base), filas_base[movida - 1]
        else:
            i_ap8 = posicion(int(valor_boton))  # por posición, nunca por igualdad: dos filas con el mismo contenido (64A-8)
            filas_f, destino = apply_row_action(list(filas_base), ("aplicar", i_ap8))
            if destino is not None:  # D-T13-1: «Aplicar tipo» redibuja la fila con los controles del tipo elegido, en su forma defecto (la misma de SECCION_DEFECTO)
                nuevo_ap8 = {k: v for k, v in destino.items() if k not in ("texto", "tabla", "ficha", "campos", "conteo")}
                nuevo_ap8["tipo-dibujado"] = nuevo_ap8.get("tipo", "texto")
                nuevo_ap8.update(copy.deepcopy(SEMILLA_CONTROLES.get(nuevo_ap8["tipo-dibujado"], {})))
                destino = nuevo_ap8
                filas_f[i_ap8] = destino
        if destino is None:
            return mal_forma()
        abrir.add("secciones")
        for indice, fila in enumerate(filas_f, 1):
            if boton != "quitar" and fila is destino:
                fila_destino = indice
                break
        campos_f = _recampos(campos, filas_f)
    else:
        campos_f = campos

    datos, errores = template_from_form(entrada.datos, campos_f)
    if datos is None:
        mensajes8 = {"rango": F_ETIQUETA, "posicion": "Elige una posición válida.", "paleta": "Elige una paleta válida.",
                     "intensidad": "Elige una intensidad válida.", "tema": "Elige un tema válido.", "tipo": "Elige un tipo válido.",
                     "texto": "Elige un texto válido.", "tabla": "Elige columnas válidas.", "ficha": "Elige una ficha válida."}
        errores = {fid: mensajes8.get(code, "Elige un valor válido.") for fid, code in errores.items()}
        return redraw(campos_f, errores)

    val = lambda fid, d="": (campos_f.get(fid) or [d])[0]

    # reglas de campo (plan §3.7); luego validate_template sobre template_bytes, que es la última palabra
    etiqueta = val("etiqueta")
    if not _lo8(etiqueta, 24):
        errores["etiqueta"] = F_ETIQUETA
    else:
        for otro, e in plantillas.items():
            if otro != nombre and _lk8(e.datos["etiqueta"]) == _lk8(etiqueta):
                errores["etiqueta"] = F_DUP.replace("{X}", e.datos["etiqueta"])
                break
    for lang in ("es", "en"):
        for clave in _TEMPLATE_FIELDS:
            texto = val(f"{lang}-{clave}")
            if clave == "subtitulo":
                if not _lo8(texto, 80):
                    errores.setdefault(f"{lang}-subtitulo", F_LABEL80)
            elif not _li8(texto):
                errores[f"{lang}-{clave}"] = F_LINEA
        for rotulo in _ROTULOS:
            if not _lo8(val(f"{lang}-rotulo-{rotulo}"), 80):
                errores[f"{lang}-rotulo-{rotulo}"] = F_LABEL80
        for sev in _CONTEO_SEV:
            if not _lo8(val(f"{lang}-conteo-{sev}"), 80):
                errores[f"{lang}-conteo-{sev}"] = F_LABEL80
    for i in range(1, len(filas_f) + 1):
        for lang in ("es", "en"):
            if not _lo8(val(f"titulo-{lang}-{i}"), 80):
                errores[f"titulo-{lang}-{i}"] = F_LABEL80
    if val("paleta") == "propio" and val("tema") != "oscuro":
        colores_form = {rol: val(f"color-{rol}") for rol in ("lineas", "numeros", "franja")}
        validos = {rol: COLOR_RE.fullmatch(v) for rol, v in colores_form.items()}
        for rol, ok in validos.items():
            if not ok:
                errores[f"color-{rol}"] = F_COLOR
        if all(validos.values()):
            for papel, medido, minimo in _cp8(colores_form):
                fid, frase, _ = F_CONTRASTE[papel]
                errores[fid] = frase.replace("{r}", _ratio_truncado(medido))
    pares = tuple(val(fid) for fid in ("encabezado-izq", "encabezado-der", "pie-izq", "pie-der"))
    if sum(1 for p in pares if p == "pagina") > 1:
        segunda = [fid for fid, p in zip(("encabezado-izq", "encabezado-der", "pie-izq", "pie-der"), pares) if p == "pagina"][1]
        errores[segunda] = F_PAGINA
    if not any("hallazgos" in sec for sec in datos["secciones"]):
        errores["secciones"] = F_HALLAZGOS
    propios_vistos = 0
    for i, sec in enumerate(datos["secciones"], 1):
        for clave in ("prosa", "cuadro"):
            if clave in sec and _ck8.match(sec[clave]):
                propios_vistos += 1
                if propios_vistos > EXTRA_MAX:
                    errores.setdefault(f"campo-{i}", F_EXTRA)
    for i, sec in enumerate(datos["secciones"], 1):
        h = sec.get("hallazgos") or {}
        if h.get("ficha") == "corta" and not set(h.get("campos", ())) <= _CAMPOS_CORTA:
            errores[f"campos-{i}"] = F_CORTA
    if not errores:
        data = _tb8(datos)
        if len(data) > TEMPLATE_MAX_BYTES:
            errores["secciones"] = F_TAMANO
        else:
            try:
                datos_ok = _vt8(nombre, data)
            except Refusal as refusal:
                frase, _cl = plantilla_refusal_text(refusal)
                frase = frase[0].upper() + frase[1:] + "."
                errores[_fid_de_clave(getattr(refusal, "clave", ""))] = frase

    if errores:
        return redraw(campos_f, errores)
    vista_datos = datos_ok if not errores else entrada.datos
    vista = (vista_datos, vista_datos.get("colores"))

    if es_guardar:
        try:
            _st8(nombre, data, visto, repo=ctx.templates)
        except Refusal as refusal:
            if refusal.kind == "stale":
                return redraw(campos_f, {}, aviso=F_STALE, status=409, vista=(entrada.datos, entrada.datos.get("colores")))
            if refusal.kind == "not_regular":
                return redraw(campos_f, {}, aviso=F_CARPETA, status=409, vista=(entrada.datos, entrada.datos.get("colores")))
            frase, _cl = plantilla_refusal_text(refusal)
            if getattr(refusal, "kind", "") == "invalid_template" and getattr(refusal, "clave", "") in ("nombre", "tope", "etiqueta", "sombra"):
                base_frase = {"nombre": CREAR_REPOSITORIO, "sombra": CREAR_REPOSITORIO, "tope": TOPE_SIN_RUTA, "etiqueta": F_DUP.replace("{X}", etiqueta)}[refusal.clave]
                errores["etiqueta" if refusal.clave == "etiqueta" else "identidad"] = base_frase + SUF_CARRERA
                return redraw(campos_f, errores, vista=vista)
            frase = frase[0].upper() + frase[1:] + "." + SUF_CARRERA
            errores["identidad"] = frase
            return redraw(campos_f, errores, vista=vista)
        return 303, _chrome.response_headers(ctx) + [("Location", volver)], b""
    return redraw(campos_f, {}, status=200, vista=vista, abrir=abrir, fila_abierta=fila_destino, guardar=False)
