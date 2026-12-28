"""Audit history of changes to the record."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlencode

from findings import fingerprint
from findings_web import respond
from findings_web_pkg.core import Ctx
from findings_web_pkg.findings_views import state_ticket

from .support import make_workspace


def selftest_auditoria_web(ok, tmp: Path) -> None:
    """Audit 2026-12-10: a foreign Origin on any POST, and the artifacts the status form refuses."""
    root = tmp / "auditoria"
    row = {"id": "F-1", "title": "t", "severity": "high", "status": "hypothesis", "target": "x", "corroboration": "second signal",
           "evidence": {"command": "c", "artifact": "prueba.txt", "quote": "uid=0(root)"}}
    ws_dir = make_workspace(root, "A", [row])
    (ws_dir / "prueba.txt").write_text("uid=0(root)\n")
    ctx = Ctx(root, 4991, True)
    ledger = ws_dir / "findings.jsonl"

    def post(path, extra=None, body=b""):
        status, headers, answer = respond("POST", path, "", {"Host": f"127.0.0.1:{ctx.port}", **(extra or {})}, ctx, body)
        return status, {k.lower(): v for k, v in headers}, answer.decode("utf-8", "replace")

    def state(evidence, extra=None):
        current = {**row, "evidence": evidence}
        ledger.write_text(json.dumps(current) + "\n")
        seen = fingerprint(current)
        body = urlencode({"estado": "confirmed", "corroboracion": "", "bloqueo": "", "refutacion": "", "visto": seen,
                          "ficha": state_ticket(ctx, "A", 1, seen)}).encode()
        before = ledger.read_bytes()
        status, _, page = post("/w/A/f/1/estado", extra, body)
        return status, page, ledger.read_bytes() == before

    own = f"http://127.0.0.1:{ctx.port}"
    origins = [("sin Origin", {}, False), ("Origin propio", {"Origin": own}, False), ("Origin null", {"Origin": "null"}, True),
               ("Origin ajeno", {"Origin": "http://evil.example"}, True), ("Origin localhost", {"Origin": f"http://localhost:{ctx.port}"}, True),
               ("Origin de otro puerto", {"Origin": "http://127.0.0.1:1"}, True),
               ("Origin ajeno con Sec-Fetch-Site same-origin", {"Origin": "null", "Sec-Fetch-Site": "same-origin"}, True)]
    results = []
    for label, extra, rejected in origins:
        tokenless = [post(path, extra, b"tema=claro&volver=%2F" if path == "/tema" else b"") for path in ("/tema", "/idioma", "/barra", "/actualizar")]
        tokened = state(row["evidence"], extra)
        results.append((label, rejected, [r[0] for r in tokenless], tokened[0], tokened[2]))
        good = (all(r[0] == 403 and "set-cookie" not in r[1] for r in tokenless) and tokened[0] == 403 and tokened[2]) if rejected else \
               (all(r[0] != 403 for r in tokenless) and tokened[0] == 303)
        ok("REQ-RPT-084", good, f"POST with {label}: " + ("403 on /tema, /barra, /actualizar and the status route, nothing written" if rejected else "today's answer, not a 403"))
    # a browser sends `Origin: null` on its own form POST when the page says no-referrer (seen in Chromium, 2026-12-11): every form would be 403
    served = [{k.lower(): v for k, v in respond("GET", path, "", {"Host": f"127.0.0.1:{ctx.port}"}, ctx)[1]} for path in ("/", "/w/A/", "/w/A/f/1", "/nada")]
    ok("REQ-RPT-084", all(h.get("referrer-policy") == "same-origin" for h in served),
       f"every page says Referrer-Policy: same-origin, so the browser's own form POST carries the real Origin ({[h.get('referrer-policy') for h in served]})")

    for label, evidence, fragment in (("`.`", {"artifact": ".", "quote": "uid=0(root)"}, "No se pudo leer el artefacto"),
                                      ("`/`", {"artifact": "/", "quote": "uid=0(root)"}, "No se pudo leer el artefacto"),
                                      ("una carpeta", {"artifact": "evidence", "quote": "uid=0(root)"}, "No se pudo leer el artefacto"),
                                      ("el propio ledger", {"artifact": "findings.jsonl", "quote": "F-1"}, "archivo de control"),
                                      ("scope.txt", {"artifact": "scope.txt", "quote": (ws_dir / "scope.txt").read_text().split()[0]}, "archivo de control"),
                                      (".gekko-web/", {"artifact": ".gekko-web/comentarios.jsonl", "quote": "x"}, "archivo de control")):
        status, page, unchanged = state(evidence)
        ok("REQ-LED-016", status == 422 and fragment in page and unchanged, f"the status form with {label} as artifact is 422 in Spanish ({fragment!r}), not a 500, and writes nothing")
