"""Shared synthetic cases for the versioned ledger acceptance matrix."""
from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

from findings_fixtures import selftest_png
from findings_pkg import contract
from findings_web_pkg.core import Ctx, HERE, read_ledger

from .markup import form_with
from .support import make_workspace, request


def finding(fid, title, *, versioned=True, status="hypothesis", **extra):
    row = {
        "id": fid, "title": title, "target": "fixture", "severity": "low", "status": status,
        "evidence": {"command": "", "output": "", "artifact": None},
        "kb": [], "repro": [], "created": "2026-01-01T12:00:00Z", "updated": "2026-01-02T12:00:00Z",
        **extra,
    }
    if versioned:
        row["schema_version"] = 1
    return row


def cli(action, path, *args):
    return subprocess.run([sys.executable, "-I", "-B", str(HERE / "findings.py"),
                           action, "--ledger", str(path), *args], capture_output=True, text=True, timeout=15)


def inventory(directory):
    entries = {}
    for path in directory.rglob("*"):
        info = path.lstat()
        kind = stat.S_IFMT(info.st_mode)
        if stat.S_ISLNK(info.st_mode):
            value = str(path.readlink())
        else:
            value = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        entries[str(path.relative_to(directory))] = kind, stat.S_IMODE(info.st_mode), value
    return entries


def panel_summaries(*summaries):
    panel = HERE.parents[1] / "toolbox" / "gekko-panel.ts"
    script = """
const {parseFindingSummary} = await import(process.argv[1]);
console.log(JSON.stringify(JSON.parse(process.argv[2]).map(value =>
  parseFindingSummary(JSON.stringify(value)))));
"""
    return json.loads(subprocess.check_output(
        ["node", "--experimental-strip-types", "--input-type=module", "-e", script, panel.as_uri(),
         json.dumps(summaries)], text=True, timeout=15,
    ))


def multipart(fields, name, data):
    boundary = "GEKKO-ACCEPTANCE-FIXTURE"
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
        for key, value in fields.items()
    ]
    parts.extend([
        f'--{boundary}\r\nContent-Disposition: form-data; name="archivo"; filename="{name}"\r\n'
        'Content-Type: image/png\r\n\r\n'.encode(),
        data, f"\r\n--{boundary}--\r\n".encode(),
    ])
    return b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def selftest_versioned_matrix(ok, tmp: Path) -> None:
    root, name = tmp / "contract-acceptance", "fixture"
    legacy = finding("F-0001", "Legacy acceptance title", versioned=False, status="confirmed", corroboration="fixture")
    issued = finding("F-0002", "V1 acceptance title", status="confirmed", corroboration="fixture")
    folder = make_workspace(root, name, [legacy, issued])
    path = folder / "findings.jsonl"
    ctx = Ctx(root, 4997, True)
    base = f"/w/{name}"
    clean = path.read_bytes()
    initial = inventory(folder)

    snapshot = read_ledger(root, name)
    listed, counted, published = (cli(action, path) for action in ("list", "counts", "render"))
    normal = json.loads(counted.stdout)
    download = request(ctx, f"{base}/reporte.md", f"ledger={snapshot.digest}")
    ok("REQ-LED-026", [row for _, row in snapshot.rows] == [legacy, issued] and download[0] == 200
       and listed.returncode == counted.returncode == published.returncode == 0 and normal["counts"]["confirmed"] == 2
       and all(title in listed.stdout and title in published.stdout and title in download[2]
               for title in (legacy["title"], issued["title"]))
       and inventory(folder) == initial,
       "CLI, counts and Web select the same legacy and V1 rows and preserve their source")

    declaration_matrix = (
        '"schema_version":2', '"schema_version":null', '"schema_version":true', '"schema_version":false',
        '"schema_version":1.0', '"schema_version":"1"', '"schema_version":1,"schema_version":1',
        '"schema_version":1,"schema_version":2', '"schema_version":2,"schema_version":1',
    )
    projections = []
    for declaration in declaration_matrix:
        incompatible = ('{' + declaration + ',"id":"F-X","status":"confirmed","title":"HIDDEN-CONTRACT-FIXTURE"}\n').encode()
        path.write_bytes(clean + incompatible)
        readback = read_ledger(root, name)
        counts = json.loads(cli("counts", path).stdout)
        projections.append(counts)
        listing = request(ctx, f"{base}/")[2]
        ok("REQ-LED-026", [n for n, _ in readback.bad] == [3] and readback.confirmed == 2
           and "Línea 3" in listing and "HIDDEN-CONTRACT-FIXTURE" not in listing
           and counts["state"] == "partial" and counts["counts"]["confirmed"] == 2
           and path.read_bytes() == clean + incompatible, f"web and CLI exclude the incompatible row: {declaration}")
    for broken in ({"title": None}, {"evidence": []}, {"kb": [True]}):
        path.write_bytes(clean + contract.dumps_exact({**issued, "id": "F-INCOMPLETE", **broken}).encode() + b"\n")
        diagnostic = read_ledger(root, name).bad
        ok("REQ-LED-026", len(diagnostic) == 1 and diagnostic[0][0] == 3 and not inventory(folder).get("evidencia"),
           f"the versioned reader rejects required fields with incorrect types: {next(iter(broken))}")
    path.write_bytes(b"")
    empty = json.loads(cli("counts", path).stdout)
    panel = panel_summaries(normal, empty, *projections)
    ok("REQ-LED-026", panel[0] == normal and panel[1]["state"] == "ready"
       and panel[1]["counts"]["confirmed"] == 0 and all(entry["state"] == "partial" for entry in panel[2:])
       and all(entry["counts"]["confirmed"] == 2 and entry["counts"]["otros"] == 1 for entry in panel[2:]),
       "the panel distinguishes a complete set, an empty set and every incompatible declaration")

    path.write_bytes(clean)
    edit = form_with(request(ctx, f"{base}/f/1", "editar=1")[2], "/editar")
    state = form_with(request(ctx, f"{base}/f/1")[2], "/estado")
    prior = tmp / "prior-delivery.md"
    prior.write_text(download[2], encoding="utf-8")
    delivery = prior.read_bytes()
    path.write_bytes(clean + incompatible)
    before = inventory(folder)
    attempted = cli("add", path, "--title", "new title", "--target", "fixture", "--severity", "low")
    edit_reply = request(ctx, edit["action"], method="POST",
                         body=urlencode({**edit["fields"], "accion": "guardar", "resumen": "synthetic"}).encode())
    fields = {key: state["fields"][key] for key in ("ficha", "visto")}
    fields.update(estado="triaged", corroboracion="", bloqueo="")
    state_reply = request(ctx, state["action"], method="POST", body=urlencode(fields).encode())
    capture_body, content = multipart(fields, "fixture.png", selftest_png(2, 2))
    capture_reply = request(ctx, state["action"], method="POST", body=capture_body, extra=content)
    later = cli("render", path)
    web_later = request(ctx, f"{base}/reporte.md", f"ledger={read_ledger(root, name).digest}")
    ok("REQ-LED-026", attempted.returncode == 1 and edit_reply[0] == state_reply[0] == capture_reply[0] == 409
       and inventory(folder) == before, "adding an incompatible tail after opening forms blocks writes, including attachments")
    ok("REQ-LED-026", later.returncode == 1 and later.stdout == "" and web_later[0] == 409
       and "HIDDEN-CONTRACT-FIXTURE" not in later.stderr + web_later[2]
       and prior.read_bytes() == delivery, "partial ledgers refuse CLI and web publication while a prior delivery remains intact")
