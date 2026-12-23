"""Page-specific styles, selectors and content policy."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import shutil
from functools import partial
from pathlib import Path

from findings import TEMPLATES_DIR, load_templates
from findings_fixtures import selftest_png
from findings_web import respond
from findings_web_pkg import chrome as _chrome, core as _core
from findings_web_pkg.chrome import (
    CSS, CSS_MAX_BYTES, KB_CSS, PAGE_JS, PLANTILLAS_CSS, VIEW_CSP, VIEW_CSP_JS, VIEW_CSS,
)
from findings_web_pkg.core import Ctx, ticket
from findings_web_pkg.plantillas_views import editor_fields

from .browser import browser_request, expected_page_view, page_script_responses
from .kb_fixture import kb_test_repo
from .markup import form_with
from .support import CONECTA, make_workspace, rutas_reporte, urlencode_seq


def css_rules_flat(css: str) -> set[tuple[str, str, str]]:
    """spec 062a (REQ-RPT-100, plan §3): the minimum CSS analyzer, selftest-only — flat rules as
    (at-context, selector-prelude, body); @media/@container/@supports/@layer nest, the rest are leaves
    (@font-face, @keyframes, …). data: URLs are emptied first so nothing brace-like hides inside them."""
    css = re.sub(r'url\("[^"]*"\)', "url()", css)
    css = re.sub(r"url\('[^']*'\)", "url()", css)
    css = re.sub(r"url\([^()]*\)", "url()", css)

    def parse(block: str, ctx: tuple[str, ...]) -> set[tuple[str, str, str]]:
        out: set[tuple[str, str, str]] = set()
        i, n, pre = 0, len(block), ""
        while i < n:
            ch = block[i]
            if ch == "{":
                j, depth = i + 1, 1
                while j < n and depth:
                    depth += 1 if block[j] == "{" else -1 if block[j] == "}" else 0
                    j += 1
                prelude = pre.strip()
                pre = ""
                head = prelude.split("(", 1)[0].split(None, 1)[0] if prelude.startswith("@") else ""
                if head in ("@media", "@container", "@supports", "@layer", "@scope", "@document"):
                    out |= parse(block[i + 1:j - 1], ctx + (prelude,))
                else:
                    out.add((" ".join(ctx), prelude, block[i + 1:j - 1]))
                i = j
            else:
                pre += ch
                i += 1
        return out

    return parse(css, ())


def css_selector_split(sel: str) -> list[str]:
    """the comma-separated selectors of a prelude, split at depth 0 (parens and brackets don't split)"""
    out, depth, cur = [], 0, ""
    for ch in sel:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return out


def css_rule_tokens(sel: str) -> tuple[set[str], set[str]] | None:
    """classes and ids of a selector outside `:not(…)`; None when it has neither (then the rule must live in base)"""
    s = re.sub(r":not\([^()]*\)", "", sel)
    cls = set(re.findall(r"\.([A-Za-z_][-\w]*)", s))
    ids = set(re.findall(r"#([A-Za-z_][-\w]*)", s))
    return (cls, ids) if cls | ids else None


def css_rule_demanded(sel: str, present_cls: set[str], present_ids: set[str]) -> bool:
    """a rule is demanded by a page when one of its selectors has all its classes and ids present (over-proximation,
    which only ever pushes a piece back to base); a rule without any class or id is demanded everywhere"""
    toks = [css_rule_tokens(s) for s in css_selector_split(sel)]
    if all(t is None for t in toks):
        return True
    return any(t is not None and t[0] <= present_cls and t[1] <= present_ids for t in toks)


# spec 062a (plan §3, P1): classes that PAGE_JS creates at runtime are not in the served HTML, so the selftest takes
# them as present on every page carrying their hook. The className set of PAGE_JS must equal this table (REQ-RPT-100).
PAGE_JS_CLASS_HOOKS = {
    "secondary": "data-tope",                    # chat waiting form
    "notice": "data-max-archivos",               # gallery file input
    "adj-op": "data-max-archivos",
    "asa": "data-fila",                          # matrix drag handle
    "button": "detail-actions",                  # detail triage
    "button-secondary": "detail-actions",
    "mono": "detail-actions",
}


def selftest_view_css(ok, tmp: Path) -> None:
    """spec 062a (REQ-RPT-100, REQ-RPT-056): every page response carries in its single <style> exactly
    the CSS of its view and the CSP of that text (plus the pinned script-src where it carries a script), across the
    four theme × bar variants; the fixed responses stay without <style> and with the base CSP, the downloads never
    carry the page CSS."""
    urlencode = urlencode_seq
    root = tmp / "vcss"
    base = {"title": "t", "severity": "high", "target": "10.9.9.9", "evidence": {"command": "curl 10.9.9.9"}, "status": "confirmed", "corroboration": "sig"}
    rows = [{"id": "F-A", **base},
            {"id": "F-B", "title": "t2", "severity": "low", "status": "hypothesis", "target": "10.9.9.9", "derived_from": "F-A"},
            {"id": "F-C", "title": "sin host", "severity": "medium", "status": "triaged"}]
    ws = root / "engagements" / "V"
    ws.mkdir(parents=True)
    (ws / "scope.txt").write_text("10.9.9.9\n")
    (ws / "findings.jsonl").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    png = selftest_png(5, 5)
    png_sha = hashlib.sha256(png).hexdigest()
    (ws / "evidencia").mkdir()
    (ws / "evidencia" / f"{png_sha}.png").write_bytes(png)
    (ws / "evidencia" / "galeria.jsonl").write_text(json.dumps({"evento": "alta", "sha256": png_sha, "type": "image/png", "bytes": len(png),
                                                                "metadatos": False, "added": "2026-12-01T12:00:00Z", "via": "web"}, separators=(",", ":")) + "\n")
    make_workspace(root, "BADL", '{"id":"F-1","title":"t"}\nnot json\n')
    unread = make_workspace(root, "UNRD", None)
    (unread / "findings.jsonl").write_text('{"id":"F-1","title":"u"}\n')
    os.chmod(unread / "findings.jsonl", 0)
    front = lambda title: f'---\ntitle: "{title}"\nslug: x\nsummary: "s"\nupdated: 2026-12-11\n---\n\n'
    saved_kb = _core.KB_REPO
    _core.KB_REPO = kb_test_repo(tmp / "vcss-kb", {"techniques/alpha.md": front("Alpha") + "| a | b |\n|---|---|\n| 1 | 2 |\n\nBody\n",
                                                   "tools/beta.md": front("Beta") + "Beta body\n"})
    bad_page, bad_fixed, bad_cov, bad_prop = [], [], [], []
    tpl63v = tmp / "vcss63tpl"
    tpl63v.mkdir()
    d63v = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    d63v["etiqueta"] = "Propio Sweep 63"
    d63v["acento"] = "propio"
    d63v["colores"] = {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}
    d63v["encabezado"] = ["titulo", "cliente"]
    d63v["pie"] = ["clasificacion", "pagina"]
    for sp in d63v["secciones"]:
        if "hallazgos" in sp:
            sp["pagina_nueva"] = True
    (tpl63v / "prop63.json").write_text(json.dumps(d63v, ensure_ascii=False), encoding="utf-8")
    d63l = json.loads((TEMPLATES_DIR / "tecnico.json").read_text(encoding="utf-8"))
    d63l["etiqueta"] = "Limpio Sweep 63"
    (tpl63v / "limpio63.json").write_text(json.dumps(d63l, ensure_ascii=False), encoding="utf-8")
    cfg63 = Path(os.environ["XDG_CONFIG_HOME"]) / "gekko" / "plantillas"  # T9: las dos locales del barrido viven en la config de la selftest (local=True sólo ahí)
    cfg63.mkdir(parents=True, exist_ok=True)
    shutil.copy(tpl63v / "prop63.json", cfg63 / "prop63.json")
    shutil.copy(tpl63v / "limpio63.json", cfg63 / "limpio63.json")
    make_workspace(root, "wspr", rows)
    all_rules = css_rules_flat(CSS)
    view_rules = {v: css_rules_flat(text) for v, text in VIEW_CSS.items()}
    for ctx, sel, _body in sorted(all_rules):
        if css_rule_tokens(sel) is None or all(css_rule_tokens(s) is None for s in css_selector_split(sel)):
            if (ctx, sel, _body) not in view_rules["base"]:
                bad_cov.append(f"sin clase ni id fuera de base: [{ctx[:40]}] {sel[:80]}")
    assigned = set()
    for m in re.findall(r'\.className\s*=\s*"([^"]*)"', PAGE_JS):
        assigned |= set(m.split())
    for m in re.findall(r'classList\.(?:add|remove|toggle)\(([^)]*)\)', PAGE_JS):
        assigned |= set(re.findall(r'"([^" ]+)"', m))
    for m in re.findall(r'setAttribute\(\s*"class"\s*,\s*"([^"]*)"', PAGE_JS):
        assigned |= set(m.split())
    ok("REQ-RPT-100", assigned == set(PAGE_JS_CLASS_HOOKS),
       f"spec 062a: the classes assigned by className/classList in PAGE_JS are exactly the table {sorted(PAGE_JS_CLASS_HOOKS)}; found: {sorted(assigned)}")
    ok("REQ-RPT-100", bool(PLANTILLAS_CSS) and PLANTILLAS_CSS not in VIEW_CSS["report"] and PLANTILLAS_CSS in VIEW_CSS["plantillas"] and CSS.endswith(KB_CSS),
       f"spec 063b (T9): PLANTILLAS_CSS ({len(PLANTILLAS_CSS.encode())} B) vive en la vista `plantillas` y no en `report`, y el trozo KB sigue cerrando el unido (TB2)")
    ok("REQ-RPT-054", len(VIEW_CSS["plantillas"].encode()) <= CSS_MAX_BYTES,
       f"la vista `plantillas` servida ({len(VIEW_CSS['plantillas'].encode())} B) queda bajo CSS_MAX_BYTES ({CSS_MAX_BYTES} B)")
    try:
        for theme, bar in (("claro", "abierta"), ("claro", "plegada"), ("oscuro", "abierta"), ("oscuro", "plegada")):
            cookie = f"gekko_tema={theme}; gekko_barra={bar}"
            pages, quiet = page_script_responses(tmp / f"vcss-{theme}-{bar}", theme, bar)
            ctx = Ctx(root, 4321, True)

            request = partial(browser_request, ctx, cookie)

            style_of = lambda body: re.findall(r"<style>(.*?)</style>", body, re.S)

            def page_case(label, resp, view, conecta=(), port=4321):
                status, headers, body = resp
                csp = headers.get("content-security-policy", "")
                want = (VIEW_CSP_JS[view] if "<script>" in body else VIEW_CSP[view]) + (CONECTA(port, conecta) if conecta else "")  # spec 064b T5 (regla 12): la forma nueva, con el `connect-src` de sus rutas
                if status not in (200, 409, 413, 422, 502) or style_of(body) != [VIEW_CSS[view]] or csp != want:
                    bad_page.append(f"{label} {theme}/{bar} {status}")
                present_cls: set[str] = set()
                markup = re.sub(r"<script[^>]*>.*?</script>", "", body, flags=re.S)  # the served PAGE_JS text is not page markup: its classes only count via the hook table
                for m in re.findall(r'class="([^"]*)"', markup):
                    present_cls |= set(m.split())
                present_ids = set(re.findall(r'id="([^"]+)"', markup))
                for cls, hook in PAGE_JS_CLASS_HOOKS.items():
                    if hook in markup:
                        present_cls.add(cls)
                for ctx, sel, body_rule in all_rules:
                    if css_rule_demanded(sel, present_cls, present_ids) and (ctx, sel, body_rule) not in view_rules[view]:
                        bad_cov.append(f"{label} {theme}/{bar}: [{ctx[:40]}] {sel[:80]}")

            def fixed_case(label, resp):
                status, headers, body = resp
                if "<style>" in body or headers.get("content-security-policy", "") != VIEW_CSP["base"]:
                    bad_fixed.append(f"{label} {theme}/{bar} {status}")

            for label, resp in pages.items():
                view = expected_page_view(label)
                page_case(label, resp, view, conecta=rutas_reporte("U", resp[2]) if view == "report" else (), port=4991)
            for label in ("indice", "actualizacion", "fila anomala"):
                page_case(label, quiet[label], "base")
            # `413` here is the fixed 400 that in-process `respond` gives to a >MAX_BODY body (the HTTP layer's 413 page is REQ-RPT-048's)
            for label in ("404", "404 ruta", "404 workspace", "cuerpo roto", "413"):
                fixed_case(label, quiet[label])
            for label in ("imagen", "md", "html", "imprimir"):
                if any(css in quiet[label][2] for css in VIEW_CSS.values()):
                    bad_fixed.append(f"descarga {label} {theme}/{bar}")
            page_case("lista q", request("/w/V/", "q=F-A"), "base")
            pr = respond("GET", "/w/wspr/reporte", "tipo=prop63&idioma=es",
                         {"Host": "127.0.0.1:4321", "Sec-Fetch-Site": "same-origin", "Cookie": cookie},
                         dataclasses.replace(ctx, templates=tpl63v), b"")
            hojas_pr = re.findall(r"<style>(.*?)</style>", pr[2].decode(), re.S)
            if pr[0] != 200 or len(hojas_pr) != 2 or sum(len(h.encode("utf-8")) for h in hojas_pr) > CSS_MAX_BYTES:
                bad_prop.append(f"propio {theme}/{bar} {pr[0]}")
            vista_md = request("/w/V/reporte", "vista=md")
            page_case("reporte vista", vista_md, "report", conecta=rutas_reporte("V", vista_md[2]))
            for view_page in ("cobertura", "mapa", "grafo", "matriz"):
                page_case(view_page, request(f"/w/V/{view_page}"), "analysis")
            page_case("kb", request("/kb"), "kb")
            page_case("kb buscar", request("/kb", "q=Beta"), "kb")
            page_case("kb entrada", request("/kb/techniques/alpha"), "kb")
            page_case("kb agregar", request("/kb/agregar"), "kb")
            agregar = form_with(request("/kb/agregar")[2], "/kb/agregar")["fields"]
            page_case("kb agregar 422", request("/kb/agregar", method="POST", body=urlencode({**agregar, "texto": "   "}).encode()), "kb")
            ctx_pl63 = dataclasses.replace(ctx, templates=TEMPLATES_DIR)
            def req_pl63(path, query="", method="GET", body=b"", extra=None):
                status, headers, answer = respond(method, path, query, {"Host": "127.0.0.1:4321", "Sec-Fetch-Site": "same-origin", "Cookie": cookie, **(extra or {})}, ctx_pl63, body)
                return status, {k.lower(): v for k, v in headers}, answer.decode("utf-8", "replace")
            CT63 = {"Content-Type": "application/x-www-form-urlencoded"}
            ent_pl63, _av63 = load_templates(ctx_pl63.templates)
            cas_l63 = {k: (v if len(v) > 1 else v[0]) for k, v in editor_fields(ent_pl63["limpio63"].datos).items()}
            sha_l63 = ent_pl63["limpio63"].sha256
            page_case("plantillas lista", req_pl63("/plantillas"), "plantillas")  # la lista no llama a ningún fragmento: sin `connect-src`
            page_case("plantillas editor", req_pl63("/plantillas/editar/limpio63"), "plantillas", conecta=("/plantillas/fragmento/limpio63",))
            page_case("plantillas crear 422", req_pl63("/plantillas/crear", method="POST",
                    body=urlencode({"base": "tecnico", "nombre": "Mal_Name", "ficha": ticket(ctx_pl63, "plantilla-crear", "ninguno")}).encode(), extra=CT63), "plantillas")
            body_imp63 = (b"--x63\r\nContent-Disposition: form-data; name=\"ficha\"\r\n\r\n" + ticket(ctx_pl63, "plantilla-importar", "ninguno").encode()
                          + b"\r\n--x63\r\nContent-Disposition: form-data; name=\"nombre\"\r\n\r\nsub63v\r\n"
                          + b"--x63\r\nContent-Disposition: form-data; name=\"archivo\"; filename=\"a.json\"\r\nContent-Type: application/json\r\n\r\n{}\r\n--x63--\r\n")
            page_case("plantillas importar 422", req_pl63("/plantillas/importar", method="POST", body=body_imp63,
                    extra={"Content-Type": "multipart/form-data; boundary=x63"}), "plantillas")
            page_case("plantillas editor 422", req_pl63("/plantillas/editar/limpio63", method="POST",
                    body=urlencode({**cas_l63, "etiqueta": "@mala", "accion": "guardar", "visto": sha_l63, "ficha": ticket(ctx_pl63, "plantilla", "limpio63", sha_l63)}, doseq=True).encode(), extra=CT63), "plantillas", conecta=("/plantillas/fragmento/limpio63",))
            page_case("plantillas editor 409", req_pl63("/plantillas/editar/limpio63", method="POST",
                    body=urlencode({**cas_l63, "accion": "guardar", "visto": "0" * 64, "ficha": ticket(ctx_pl63, "plantilla", "limpio63", "0" * 64)}, doseq=True).encode(), extra=CT63), "plantillas", conecta=("/plantillas/fragmento/limpio63",))
            st_pv63, hd_pv63, cue_pv63 = req_pl63("/plantillas/editar/prop63")
            hojas_pv63 = re.findall(r"<style>(.*?)</style>", cue_pv63, re.S)
            mol63 = _chrome.molde_css(ent_pl63["prop63"].datos["colores"])
            csp_pv63 = hd_pv63.get("content-security-policy", "")
            hash_de = lambda css: f"'sha256-{base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()}'"
            if (st_pv63 != 200 or hojas_pv63 != [VIEW_CSS["plantillas"], mol63] or hash_de(VIEW_CSS["plantillas"]) not in csp_pv63
                    or hash_de(mol63) not in csp_pv63 or sum(len(h.encode("utf-8")) for h in hojas_pv63) > CSS_MAX_BYTES):
                bad_prop.append(f"plantillas colores {theme}/{bar} {st_pv63}")
            fixed_case("404 editor plantilla", req_pl63("/plantillas/editar/tecnico"))
            fixed_case("405 crear prefijo", req_pl63("/w/nada/plantillas/crear"))
            page_case("reporte ledger roto", request("/w/UNRD/reporte"), "base")
            page_case("reporte linea mala", request("/w/BADL/reporte"), "base")
            fixed_case("405 kb", request("/kb", method="POST", body=b""))
            fixed_case("405 analisis", request("/w/V/mapa", method="POST", body=b""))
            fixed_case("400 kb agregar", request("/kb/agregar", method="POST", body=b"texto=x"))
    finally:
        for sobrante63 in (cfg63 / "prop63.json", cfg63 / "limpio63.json"):
            sobrante63.unlink(missing_ok=True)
        _core.KB_REPO = saved_kb
        os.chmod(root / "engagements" / "UNRD" / "findings.jsonl", 0o600)
    ok("REQ-RPT-100", not bad_page,
       f"spec 062a: every page response serves <style> with the CSS of its view and the CSP of that text (script-src where it has a script), in the four theme × bar variants; bad: {bad_page[:6]}")
    ok("REQ-RPT-056", not bad_fixed,
       f"spec 062a: fixed() responses carry no <style> and the base CSP; downloads and the gallery image never carry the page CSS, four variants; bad: {bad_fixed[:6]}")
    ok("REQ-RPT-100", not bad_cov,
       f"spec 062a: every CSS rule whose classes and ids are all present in a swept page (HTML classes + <html> + PAGE_JS hooks) is in that page's view CSS, and every rule without class or id is in base; bad: {sorted(set(bad_cov))[:10]}")
    ok("REQ-RPT-054", not bad_prop,
       f"spec 063a (T10): una página de reporte con plantilla `propio`, encabezado, pie y saltos entra en el barrido: 200, dos <style> y la suma de todos ellos no pasa CSS_MAX_BYTES ({CSS_MAX_BYTES} B) en las cuatro variantes; bad: {bad_prop}")
