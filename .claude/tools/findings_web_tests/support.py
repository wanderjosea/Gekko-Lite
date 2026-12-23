"""Synthetic workspaces, in-process requests and file snapshots."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlencode

from findings import fingerprint
from findings_web import respond
from findings_web_pkg.analysis_data import SessionCall, calls_of_line
from findings_web_pkg.core import Ctx, HERE
from findings_web_pkg.findings_views import state_ticket

from .markup import strip_page_js


HOSTILE = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', '</pre><svg onload=alert(1)>',
           'javascript:alert(1)', "\x1b[31mred\x1b[0m"]


def make_workspace(root: Path, name: str, ledger: list | str | None = None, scope: bool = True) -> Path:
    d = root / "engagements" / name
    d.mkdir(parents=True, exist_ok=True)
    if scope:
        (d / "scope.txt").write_text("10.0.0.5\n")
    if ledger is not None:
        data = ledger if isinstance(ledger, str) else "".join(json.dumps(r) + "\n" for r in ledger)
        (d / "findings.jsonl").write_text(data)
    return d


SAME_ORIGIN = {"Sec-Fetch-Site": "same-origin"}

# spec 064b T5 (plan §3.3): el `connect-src` exacto de las páginas del editor (regla «Nunca» 5) y la forma nueva de su
# CSP por igualdad (regla 12). La captura sólo entra en la lista cuando la página dibuja `#captura` (plantilla `markdown`).
CONECTA = lambda port, rutas: "; connect-src " + " ".join(f"http://127.0.0.1:{port}{ruta}" for ruta in rutas)


def rutas_reporte(ws, body):
    """Las rutas que la página del reporte se permite llamar: la del fragmento siempre, la de la captura con `#captura`."""
    return (f"/w/{ws}/reporte/fragmento",) + ((f"/w/{ws}/reporte/captura",) if ' id="captura"' in strip_page_js(body) else ())


def conecta_reporte(port, ws, body):
    return CONECTA(port, rutas_reporte(ws, body))


def raw_response(ctx, path, query="", method="GET", body=b"", extra=None):
    headers = {"Host": f"127.0.0.1:{ctx.port}", **(extra or {})}
    status, fields, answer = respond(method, path, query, headers, ctx, body)
    return status, {k.lower(): v for k, v in fields}, answer


def request(ctx, path, query="", method="GET", body=b"", extra=None):
    status, headers, answer = raw_response(ctx, path, query, method, body, extra)
    return status, headers, answer.decode("utf-8", "replace")


def urlencode_seq(fields, **kw):
    kw.setdefault("doseq", True)
    return urlencode(fields, **kw)


def tree_digest(root: Path) -> dict[str, str]:
    """What is under `root`, by relative path: the mode and the sha256 of each file, the target of each link, `dir` or `special`. A GET must leave it as it found it, everything under the test root and not only its workspace."""
    found: dict[str, str] = {}
    for folder, folders, files in os.walk(root):
        for name in (*folders, *files):
            path = Path(folder) / name
            found[str(path.relative_to(root))] = f"{path.lstat().st_mode:o} " + ("link:" + os.readlink(path) if path.is_symlink() else "dir" if path.is_dir()
                                                                                  else hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "special")
    return found


def view(ctx: Ctx, path: str, query: str = "", method: str = "GET", extra: dict[str, str] | None = None,
         body: bytes = b"") -> tuple[int, dict[str, str], str]:
    """Require valid UTF-8 on pages; request() also covers arbitrary response bytes."""
    status, headers, answer = raw_response(ctx, path, query, method, body, extra)
    return status, headers, answer.decode("utf-8")


def state_body(ctx: Ctx, name: str, line: int, row: dict, **fields) -> bytes:
    seen = fingerprint(row)
    values = {"estado": row.get("status", "hypothesis"), "corroboracion": "", "bloqueo": "", "refutacion": "nota de prueba",
              "visto": seen, "ficha": state_ticket(ctx, name, line, seen), **fields}
    return urlencode(values).encode()


def file_calls(data: bytes) -> list[SessionCall]:
    """Selftest helper: the commands of one session file in file order, with no cap."""
    results: dict[str, dict] = {}
    return [call for raw in reversed(data.split(b"\n")) if b'"role"' in raw for call in calls_of_line(raw, results)][::-1]


NODE_SCRIPT = """
const [panel, workspace, input] = process.argv.slice(1);
const {countFindings, FINDING_STATUSES} = await import(panel);
const {validWorkspaceName} = await import(workspace);
const data = JSON.parse(input);
console.log(JSON.stringify({counts: countFindings(data.ledger), statuses: FINDING_STATUSES,
                            names: data.names.map(validWorkspaceName)}));
"""


def run_node(ledger_text: str, names: list[str]) -> dict:
    repo = HERE.parent.parent / "toolbox"
    out = subprocess.run(["node", "--no-warnings", "--experimental-strip-types", "--input-type=module", "-e", NODE_SCRIPT,
                          str(repo / "gekko-panel.ts"), str(repo / "gekko-workspace.ts"),
                          json.dumps({"ledger": ledger_text, "names": names})],
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise AssertionError(f"node comparison failed: {out.stderr.strip()[:300]}")
    return json.loads(out.stdout)


def status_and_page(ctx, path, query="", method="GET", body=b""):
    status, _, page = request(ctx, path, query, method, body, SAME_ORIGIN)
    return status, page
