"""Document fixtures and pinned output fingerprints."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlencode

from findings import ACCENTS, Plantilla, included, load_templates, render_report, validate_template
from findings_fixtures import SELFTEST_TEMPLATE
from findings_pkg.branding import contrast_ratio
from findings_web import respond
from findings_web_pkg import chrome as _chrome
from findings_web_pkg.chrome import (
    ACCENT_CLASS, ACCENT_CSS, ANALYSIS_CSS, BASE_CSS, CSP, CSP_JS, CSS, CSS_MAX_BYTES, KB_CSS, PAGE_JS,
    REPORT_CSS, VIEW_CSP, VIEW_CSP_JS,
)
from findings_web_pkg.core import Ctx, read_ledger
from findings_web_pkg.report_views import (
    DOWNLOAD_CSS, DOWNLOAD_CSS_BY_ACCENT, DOWNLOAD_CSS_HASH, DOWNLOAD_CSS_HASHES, read_draft, report_html,
)

from .support import make_workspace


def spec029_baseline(tmp: Path) -> dict[str, str]:
    """Spec 029 T0: the sha256 of the `.top` of the index, the list, the detail and «Adjuntos», and of the three downloads, of one fixed
    synthetic workspace (with a saved draft). The report page's own bar changes with the 029; these must not."""
    root = tmp / "base029"
    rows = [{"id": "F-T0", "title": "Base <b>", "severity": "high", "status": "confirmed", "corroboration": "second signal", "target": "lab", "impact": "Impact"},
            {"id": "F-T1", "title": "Hypothesis", "severity": "low", "status": "hypothesis", "target": "lab"}]
    ws = make_workspace(root, "ws029", rows)
    (ws / ".gekko-web" / "borradores").mkdir(parents=True)
    (ws / ".gekko-web" / "borradores" / "tecnico.json").write_text(json.dumps({"titulo": "Base 029", "resumen": "Resumen <i>"}, ensure_ascii=False))
    ctx = Ctx(root, 4996, True)
    get = lambda path, query="": respond("GET", path, query, {"Host": "127.0.0.1:4996"}, ctx, b"")
    top = lambda answer: hashlib.sha256(re.search(r'<header class="top">.*?</header>', answer[2].decode(), re.S)[0].encode()).hexdigest() if answer[0] == 200 else f"status {answer[0]}"
    shas = {label: top(get(path)) for label, path in (("indice", "/"), ("lista", "/w/ws029/"), ("detalle", "/w/ws029/f/1"), ("adjuntos", "/w/ws029/galeria"))}
    pins = {"tipo": "tecnico", "idioma": "es", "ledger": read_ledger(root, "ws029").digest, "borrador": read_draft(ws, "tecnico")[1]}
    for ext in ("md", "html", "imprimir"):
        status, _, body = get(f"/w/ws029/reporte.{ext}", urlencode(pins))
        shas[ext] = hashlib.sha256(body).hexdigest() if status == 200 else f"status {status}"
    return shas


SPEC029_BASELINE = {"indice": "ce084eb553dbf132372ed55d3de9e0a06f829ff297088a8b53648b992433acab", "lista": "d2c0ae72d521a2ac34142159ab1873041f0515f09510c6f36fd7f128dd5ba82d",
                    "detalle": "de70690d47e1b4a4c8d250046926ade84ad703482fbb5fafd19685fdb04a7dbc", "adjuntos": "87493f48b8def09bab24fc4e159f3369f8a2330fbe4777590a066a1cc5b59dc2",
                    "md": "fed6f49a88f45c4fc6647046f2f10f91cccea3f458dbe58ac1d3e2f666c5b98e", "html": "2caf5031399b9c7e1d25b23b9e244a069587f85dce659ff98cad729a19d4eb1f",
                    "imprimir": "2caf5031399b9c7e1d25b23b9e244a069587f85dce659ff98cad729a19d4eb1f"}  # Gekko-Lite: md/html/imprimir re-pinned for the neutral author and placeholder logo; spec 029 T0; `indice`, `lista`, `detalle`, `adjuntos` updated by spec 074 T2/T4


def check_render_baselines(ok) -> None:
    # AC1 pins the untouched renderer's bytes before the template engine changes it.
    ac1_rows = [
        {"id": "F-BASE-A", "title": "Rich `|` </script> ](http://x)", "severity": "high", "status": "confirmed", "target": "lab",
         "summary": "HOSTILE <script>x</script>", "impact": "Impact", "remediation": "Fix", "cvss": "8.1", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "cvss_justification": "Justification", "cwe": "CWE-79", "cve": "CVE-2024-0001", "corroboration": "Second signal", "blocker": "", "command": "check", "artifact": "evidence.txt",
         "evidence": {"command": "check", "artifact": "evidence.txt", "output": "observed"}, "repro": ["step one", "step two"]},
        {"id": "F-BASE-B", "title": "Unknown severity", "severity": "odd", "status": "confirmed", "corroboration": "verified", "target": "lab-2", "impact": "42"},
        {"title": "Missing id", "severity": "medium", "status": "confirmed", "corroboration": "verified", "target": "lab-3", "impact": ""},
        {"id": "F-BASE-MIN", "title": "Minimal row", "severity": "low", "status": "confirmed", "corroboration": "verified", "target": "lab-4", "impact": ""},
        {"id": "F-BASE-HOSTILE", "title": "` | ## ](http://x) ![a](http://x) </style> <script>\nline\u2028control\x01", "severity": "medium", "status": "confirmed", "corroboration": "verified", "target": "` | ## ](http://x) ![a](http://x) </style> <script>\nline\u2028control\x01", "impact": "` | ## ](http://x) ![a](http://x) </style> <script>\nline\u2028control\x01"},
        {"id": "F-BASE-X", "title": "Excluded", "severity": "critical", "status": "hypothesis", "target": "lab"},
        {"id": "F-BASE-NOCORR", "title": "Confirmed without corroboration", "severity": "high", "status": "confirmed", "target": "lab-5"},
    ]
    ac1_empty = [{"id": "F-BASE-X", "title": "Excluded", "severity": "critical", "status": "hypothesis", "target": "lab"}]
    ac1_draft = {"titulo": "Título `|`", "cliente": "Cliente", "periodo": "2026", "version": "1", "autor": "Autor", "clasificacion": "Interno",
                 "resumen": "Borrador\nHOSTILE </style>", "alcance": "Alcance", "metodologia": "Método", "limitaciones": "Límites", "recomendaciones": "Recomendación"}
    ac1_ids = {r.get("id", r["title"]) for r in included(ac1_rows)}
    ok("REQ-RPT-056", ac1_ids == {"F-BASE-A", "F-BASE-B", "Missing id", "F-BASE-MIN", "F-BASE-HOSTILE"}, "021-AC1 rich fixture includes exactly its intended rows")
    ac1_hashes = {  # Gekko-Lite baselines: neutral author («Equipo de seguridad»/«Security team») and the placeholder logo
        "tecnico/es/ricas/sin-borrador": ("1f880ee9067664aebab83050c61a27c3282b35a3f291e2a53d4c976d4f5cd167", "c7aeac16427d345b9bfb1ca3641144a0e1ca6edd24de34f1acff4fd1cb545a76"),
        "tecnico/es/ricas/borrador": ("cab994ebc8bb09f552117b10ff226428054e294a0bfd6a23e02f95aee1843fec", "5c4583f0e1670aa08635b1e282caa3d87ed89caef891e259f562af7b165e5f24"),
        "tecnico/es/vacias/sin-borrador": ("56e181996fa1af93f87042d2415b01c0b00848c336a7587ded02097ac327248c", "c94732dc6556eed0d7a234ee350804504961c8e570cbaa5ffd2a87ad50690ab6"),
        "tecnico/es/vacias/borrador": ("4ceb597c47eafc95dd18bbcb5c750e0424142725deea46b9dc976ebef27117a7", "ac8642914aca9cad8ef724b2c1220cc8dcd0da7c4d3afbf0454e4d534260fdbd"),
        "tecnico/en/ricas/sin-borrador": ("2b373f3635439bf15e14386d9ef7dc9b1c6f330ce459fe0369905b4f3085311d", "f809577c8ea472a0d596981125dc1a71685729c8500e479f4c1a1f6c25c1f824"),
        "tecnico/en/ricas/borrador": ("1dc6e87b8fe9e10d97055a709878761b15904cd20a5d13f0333158d8fc602c76", "198334938ba65f3e9b9ab0d969e41177de071892feab13811404876ea3af50b9"),
        "tecnico/en/vacias/sin-borrador": ("092d8bf54422eeabcec60d1af0a0f5e54c9bcb13ba4f2dbcaeddb9d9b42ff7e9", "bf350e357665c0f88e325fd5d0fc58f7fb44771c9d521e2608587d36d0a637c4"),
        "tecnico/en/vacias/borrador": ("2f0852655fde5d17ab37400c1b9a097909265d92d02716a90b05d12f22faee88", "e5fd3f67518a840ed070cbfeef3f94494030f1765f839a980d068afee1001290"),
        "ejecutivo/es/ricas/sin-borrador": ("7c057862a802a7b0fe71612973ef8384aa576ebd4417e0af73e4cb66c8b6cc2d", "34a2aab8ec6bcaa81ab6591b331ef06dd9496a29dfddde71ea45aa19f060f7dd"),
        "ejecutivo/es/ricas/borrador": ("eb2ebe8d2ba8757d78973df0ea8166cd7d36b40b2ad16438f8c73c96d566922f", "4ac130152dc57414a79bee3ef7b35d1beb366e12b43204c6391edc7954381044"),
        "ejecutivo/es/vacias/sin-borrador": ("55cf4c4222e839a97ac780d32cd287860a3ece1a4227a0a0401cff7ddc801b9a", "f7bcd619083a61cf39fc7943e8114a35d2d5095c670b3a08ddbe095f26863897"),
        "ejecutivo/es/vacias/borrador": ("1f9d08387c10dde77c67e42d7bff18bb1d51adcfb152df387bbca6cd02037f2d", "3b77bb214b02a2591fd4380b2fb6efd411da833469e7392fbeb36018780b5525"),
        "ejecutivo/en/ricas/sin-borrador": ("0f7985356b6825295e3edc23a6db24be29bc86033c5f18ffe7ec0dea50a53cce", "098f7e90747addab8b8f533898c8ce25a99bd52733feca21f2ee2088f0f0aa3c"),
        "ejecutivo/en/ricas/borrador": ("69a3b20759c414f38128953b320d90e5f20b7bcff5810c2c77479d188292b228", "8cd3ed2d168243772cbf482063bb5288f3d6dcb4424419a40c5d9db3e2e44640"),
        "ejecutivo/en/vacias/sin-borrador": ("e9ac29ab809a1715a5965a9de130ca76ab575f3a25431182cb7242fe54a40902", "850a73fce13f21165a5a0c6e4188f766274cb4fac01fec5a659a9ff545c8c34f"),
        "ejecutivo/en/vacias/borrador": ("69c8c21439cbb3d4a2752fe6a44d236d2694729ec1182278839f7e134da30f3f", "ca4b7db75d554aa134d0df47130dff741ed5114abb3aa5f776934def37a72168"),
    }
    for tipo in ("tecnico", "ejecutivo"):
        for lang in ("es", "en"):
            for filas in ("ricas", "vacias"):
                for con_borrador in (False, True):
                    rows_ = ac1_rows if filas == "ricas" else ac1_empty
                    draft_ = ac1_draft if con_borrador else None
                    key = f"{tipo}/{lang}/{filas}/{'borrador' if con_borrador else 'sin-borrador'}"
                    actual = (hashlib.sha256(render_report(rows_, lang, tipo, draft_, "ws-base").encode()).hexdigest(),
                              hashlib.sha256(report_html(rows_, lang, tipo, draft_, "ws-base").encode()).hexdigest())
                    ok("REQ-RPT-056" if tipo == "tecnico" else "REQ-RPT-047", actual == ac1_hashes.get(key), f"021-AC1 {key}: baseline Markdown and HTML sha256")
    default_line, default_number, default_band = "#16201c", "#6a756f", "#eef1ef"
    for name, palette in ACCENTS.items():
        line, number, band = palette or (None, None, None)
        line, number, band = line or default_line, number or default_number, band or default_band
        ok("REQ-RPT-052", contrast_ratio(line, "#ffffff") >= 3 and contrast_ratio(number, "#ffffff") >= 4.5
           and contrast_ratio("#16201c", band) >= 4.5, f"accent {name} meets line, section-number and table-band contrast ratios (contrast_ratio moved to branding.py, spec 063a)")
        base_templates, _ = load_templates()
        accent_data = copy.deepcopy(SELFTEST_TEMPLATE)
        accent_data["acento"] = name
        accent_template = Plantilla("prueba", "0" * 64, validate_template("prueba", json.dumps(accent_data, ensure_ascii=False).encode()))
        accent_templates = {**base_templates, "prueba": accent_template}
        html_doc = report_html([], "en", "prueba", plantillas=accent_templates)
        expected_class = ACCENT_CLASS[name]
        ok("REQ-RPT-052", f'<main class="doc{expected_class}">' in html_doc
           and f"<style>{DOWNLOAD_CSS_BY_ACCENT[name]}</style>" in html_doc
           and f"sha256-{DOWNLOAD_CSS_HASHES[name]}" in html_doc,
           f"accent {name} maps to its fixed class, CSS variant and matching CSP hash")
    ok("REQ-RPT-054", CSS_MAX_BYTES == 122000, f"el tope de CSS por página servida queda fijado aquí una vez ({CSS_MAX_BYTES}); cada vista se comprueba por separado (062a, D-7 de la 063b)")
    ok("REQ-RPT-007", "".join(text for _, text in _chrome._PARTS) == CSS
       and {view for view, _ in _chrome._PARTS} == {"base", "detail", "report", "analysis", "kb", "plantillas", "library"}
       and all(_chrome.VIEW_CSS[view] == "".join(text for part, text in _chrome._PARTS if part in _chrome.VIEW_PARTS[view])
               and len(_chrome.VIEW_CSS[view].encode()) <= CSS_MAX_BYTES for view in _chrome.VIEW_PARTS)
       and BASE_CSS == _chrome.VIEW_CSS["base"] and REPORT_CSS == _chrome.VIEW_CSS["report"]
       and ANALYSIS_CSS == _chrome.VIEW_CSS["analysis"] and _chrome.VIEW_CSS["kb"] == BASE_CSS + KB_CSS
       and CSP == VIEW_CSP["base"] and CSP_JS == VIEW_CSP_JS["base"]
       and all(_chrome.VIEW_CSP[v] == "default-src 'none'; style-src 'sha256-"
               + base64.b64encode(hashlib.sha256(_chrome.VIEW_CSS[v].encode()).digest()).decode()
               + "'; font-src data:; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
               and _chrome.VIEW_CSP_JS[v] == _chrome.VIEW_CSP[v] + "; script-src 'sha256-"
               + base64.b64encode(hashlib.sha256(PAGE_JS.encode()).digest()).decode() + "'"
               for v in _chrome.VIEW_PARTS)
       and _chrome.NAV_VIEW == {"detalle": "detail", "reporte": "report", "cobertura": "analysis", "mapa": "analysis", "grafo": "analysis", "matriz": "analysis", "kb": "kb", "plantillas": "plantillas"},
       f"spec 062a: the page CSS is the join of its parts; VIEW_CSS is base + view in module order "
       f"({', '.join(f'{v} {len(c.encode())} B' for v, c in _chrome.VIEW_CSS.items())}, all <= {CSS_MAX_BYTES}); "
       f"the CSP of each view is recomputed apart (style-src = sha256 of each VIEW_CSS, VIEW_CSP_JS adds the PAGE_JS script-src)")
    ok("REQ-RPT-052", ACCENT_CLASS["grafito"] == "" and DOWNLOAD_CSS_BY_ACCENT["grafito"] == DOWNLOAD_CSS
       and DOWNLOAD_CSS_HASHES["grafito"] == DOWNLOAD_CSS_HASH
       and all(len(DOWNLOAD_CSS_BY_ACCENT[n].encode()) == len(DOWNLOAD_CSS.encode()) + len(ACCENT_CSS.encode()) for n in ACCENTS if n != "grafito"),
       f"download CSS variants are {len(DOWNLOAD_CSS_BY_ACCENT['grafito'].encode())} and {len(DOWNLOAD_CSS_BY_ACCENT['azul'].encode())} bytes")
