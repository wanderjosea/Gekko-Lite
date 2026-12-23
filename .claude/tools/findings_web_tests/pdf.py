"""PDF double, request validation, pinned inputs and rendering."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlencode

from findings import (
    PIN_KEY, REPORT_IMAGES_MAX_BYTES, Refusal, effective_brand, load_brands, load_templates, pin_template,
    pinned_path, read_brand_choice, read_client_logo,
)
from findings_web import respond
from findings_web_pkg import core as _core, pdf as _pdf
from findings_web_pkg.chrome import fixed
from findings_web_pkg.core import Ctx, MAX_BODY, PDF_DATA_FIELDS, PDF_POST_MAX_BODY, body_limit, ticket
from findings_web_pkg.report_views import brand_photo, read_draft, report_html

from .documents import SPEC029_BASELINE
from .support import HOSTILE


def selftest_spec066_w1(ok, tmp: Path) -> None:
    """Spec 066 W1: process-boundary test double, C1-v1-r2 samples, negative controls, and runtime isolation."""
    import findings_pdf_double as fpd

    ok("REQ-RPT-110",
       fpd.verify_c1_samples()
       and fpd.C1_MANIFEST_SHA256 == "bf727f798f804a50d6214f5db533a4c087fd187cfb75d0657fce4d27c61da47c"
       and fpd.C1_DOUBLE_F_SHA256 == "b6bd4752561e2505f1701244188993c479f359b9b441b416b014fe780fce90f4",
       "spec 066 W1: las seis muestras sintéticas de C1-v1-r2 coinciden con sus SHA-256 fijados")

    d_base = tmp / "spec066-w1"
    # 1. Simulated missing binary before Popen -> 0 CLI attempts and confirmed seal
    d_miss = fpd.PdfTestDouble(d_base / "miss")
    with d_miss:
        raised = False
        try:
            d_miss.simulate_preflight(mode="missing_binary", runtime_path=d_miss.runtime_root)
        except FileNotFoundError:
            raised = True
        info_miss = d_miss.assert_clean()
    ok("REQ-RPT-110", raised and info_miss["sealed"]
       and info_miss["queries"] == 0 and info_miss["runs"] == 0 and info_miss["cleanups"] == 0,
       "spec 066 W1: ausencia simulada previa a Popen deja cero llamadas CLI y sello confirmado")

    # 2. Expected query, run, and cleanup -> positive separate counters + stdin preserved
    html_bytes, html_sha = fpd.C1_SAMPLES["input.html"]
    pdf_bytes, _ = fpd.C1_SAMPLES["output-shape.pdf"]
    d_ok = fpd.PdfTestDouble(
        d_base / "ok",
        responses=[
            {"verb": "info", "body": '{"rootless":true}', "rc": 0},
            {"verb": "run", "body": pdf_bytes, "rc": 0},
            {"verb": "rm", "body": b"", "rc": 0},
        ],
    )
    prefix = f"--default-mounts-file={d_ok.policy_path}"
    env_ok = d_ok.expected_env()
    run_name = "gekko-pdf-" + "a" * 32
    with d_ok:
        with subprocess.Popen(["/usr/bin/podman", prefix, "info", "--format", "json"], cwd="/", env=env_ok, stdout=subprocess.PIPE) as p_info:
            out_info, _ = p_info.communicate(timeout=3)
        with subprocess.Popen(
            ["/usr/bin/podman", prefix, *fpd.expected_run(run_name)],
            cwd="/", env=env_ok, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as p_run:
            out_pdf, _ = p_run.communicate(html_bytes, timeout=3)
        with subprocess.Popen(["/usr/bin/podman", prefix, "rm", run_name], cwd="/", env=env_ok, stdout=subprocess.PIPE) as p_rm:
            p_rm.communicate(timeout=3)
        info_ok = d_ok.assert_clean()
    ok("REQ-RPT-110",
       p_info.returncode == 0 and b"rootless" in out_info
       and p_run.returncode == 0 and out_pdf == pdf_bytes
       and p_rm.returncode == 0
       and info_ok["queries"] == 1 and info_ok["runs"] == 1 and info_ok["cleanups"] == 1
       and len(info_ok["stdin_events"]) == 1 and info_ok["stdin_events"][0]["stdin_sha256"] == html_sha,
       "spec 066 W1: consulta, run y retirada esperados incrementan contadores separados y conservan stdin sintético")

    # 3. Unexpected Popen, forbidden flag, unexpected os.execv, and real /run/user/<uid> -> persistent failures even if caught
    d_bad = fpd.PdfTestDouble(d_base / "bad", responses=[{"verb": "run", "body": pdf_bytes, "rc": 0}])
    caught = []
    with d_bad:
        prefix_bad = f"--default-mounts-file={d_bad.policy_path}"
        exact = d_bad.expected_env()
        for fn in (
            lambda: subprocess.Popen(["/usr/bin/podman", "run", "real"]),
            lambda: subprocess.Popen(
                ["/usr/bin/podman", f"--default-mounts-file={d_bad.policy_path}", "run", "--privileged",
                 "--name", run_name, "--pull", "never", "--network", "none", "sha256:" + "a" * 64],
                cwd="/", env=exact,
            ),
            lambda: subprocess.Popen(["/usr/bin/podman", prefix_bad, "info", "--format", "json"], cwd="/",
                                     env=dict(exact, HOME=str(d_bad.state_dir / "other"))),
            lambda: subprocess.Popen(["/usr/bin/podman", prefix_bad, "rm", "--force", run_name], cwd="/", env=exact),
            lambda: os.execv("/usr/bin/true", ["true"]),
            lambda: d_bad.guard_runtime_path(f"/run/user/{os.geteuid()}/gekko-pdf.lock"),
        ):
            try:
                fn()
            except fpd.UnexpectedProcessError:
                caught.append(True)
    info_bad = d_bad.summary()
    reasons = [f["reason"] for f in info_bad["failures"]]
    ok("REQ-RPT-110",
       len(caught) == 6
       and reasons == ["unexpected_popen"] + ["contract_violation"] * 3 + ["unexpected_execv", "real_runtime_base_access"],
       "spec 066 W1: proceso inesperado, argv de generación o limpieza, entorno de consulta, execv y acceso a /run/user/<uid> dejan fallo persistente aun capturando la excepción")


def selftest_spec066_w2(ok, tmp: Path) -> None:
    """Spec 066 W2 (AC6): POST /w/<ws>/reporte.pdf defenses prior to runtime (no write, no CLI)."""
    import findings_pdf_double as fpd

    root = tmp / "spec066-w2"
    ws_dir = root / "engagements" / "ws66"
    ws_dir.mkdir(parents=True)
    (ws_dir / "scope.txt").write_text("10.0.0.66\n", encoding="utf-8")
    ledger = ws_dir / "findings.jsonl"
    ledger.write_text('{"id":"F-1","title":"t","severity":"high","status":"confirmed","corroboration":"sig","target":"10.0.0.66"}\n', encoding="utf-8")
    ws_other = root / "engagements" / "otro66"
    ws_other.mkdir(parents=True)
    (ws_other / "scope.txt").write_text("10.0.0.67\n", encoding="utf-8")
    # Symlink workspaces: internal (to ws66) and external (outside engagements/)
    ext_dir = tmp / "spec066-w2-ext"
    ext_dir.mkdir(parents=True)
    (ext_dir / "scope.txt").write_text("10.0.0.68\n", encoding="utf-8")
    (root / "engagements" / "link-in").symlink_to(ws_dir)
    (root / "engagements" / "link-ext").symlink_to(ext_dir)

    ctx = Ctx(root, 4355, True)
    h_ok = {
        "Host": "127.0.0.1:4355",
        "Sec-Fetch-Site": "same-origin",
        "Origin": "http://127.0.0.1:4355",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    tpls, _ = load_templates(ctx.templates)
    ledger_digest = _core.read_ledger(root, "ws66").digest
    valid_fields = {
        "tipo": "tecnico",
        "idioma": "es",
        "plantilla": tpls["tecnico"].sha256,
        "logo": "ninguno",
        "logo_cliente": "ninguno",
        "ledger": ledger_digest,
        "borrador": "ninguno",
        "ficha": ticket(ctx, "pdf", "ws66"),
    }
    valid_body = urlencode(valid_fields).encode("utf-8")
    before_ledger = ledger.read_bytes()

    d_w2 = fpd.PdfTestDouble(tmp / "spec066-w2-double")
    with d_w2:
        # 1. REQ-RPT-009: peer_ok=False and foreign Host -> 403 without X-Gekko-Report
        st_peer, hdr_peer, _ = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, dataclasses.replace(ctx, peer_ok=False), valid_body)
        st_host, hdr_host, _ = respond("POST", "/w/ws66/reporte.pdf", "", {**h_ok, "Host": "localhost:4355"}, ctx, valid_body)
        ok("REQ-RPT-009",
           st_peer == 403 and st_host == 403
           and all(k.lower() != "x-gekko-report" for k, _ in hdr_peer)
           and all(k.lower() != "x-gekko-report" for k, _ in hdr_host),
           "spec 066 W2: peer ajeno y Host distinto de 127.0.0.1:<puerto> dan 403 sin identificarse en /reporte.pdf")

        # 2. Method checks: GET -> 404 (with and without query), other methods -> 405
        st_get = respond("GET", "/w/ws66/reporte.pdf", "", h_ok, ctx)[0]
        st_get_q = respond("GET", "/w/ws66/reporte.pdf", "idioma=es", h_ok, ctx)[0]
        other_methods = [respond(m, "/w/ws66/reporte.pdf", "", h_ok, ctx, valid_body)[0]
                         for m in ("PUT", "DELETE", "PATCH", "OPTIONS")]
        ok("REQ-RPT-109", st_get == 404 and st_get_q == 404 and all(code == 405 for code in other_methods),
           "spec 066 W2: GET /w/<ws>/reporte.pdf da 404 y PUT/DELETE/PATCH/OPTIONS dan 405")

        # 3. REQ-RPT-019: Sec-Fetch-Site and Origin
        st_sfs = respond("POST", "/w/ws66/reporte.pdf", "", {**h_ok, "Sec-Fetch-Site": "cross-site"}, ctx, valid_body)[0]
        st_org = respond("POST", "/w/ws66/reporte.pdf", "", {**h_ok, "Origin": "http://evil.test"}, ctx, valid_body)[0]
        st_null = respond("POST", "/w/ws66/reporte.pdf", "", {**h_ok, "Origin": "null"}, ctx, valid_body)[0]
        ok("REQ-RPT-019", st_sfs == 403 and st_org == 403 and st_null == 403,
           "spec 066 W2: Sec-Fetch-Site ajeno, Origin ajeno y Origin null dan 403 en /reporte.pdf")

        # 4. Body limit (PDF_POST_MAX_BODY) -> 413 via too_long and direct len(body), preceding query 400
        lim = body_limit("/w/ws66/reporte.pdf", "application/x-www-form-urlencoded")
        st_tl = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, dataclasses.replace(ctx, too_long=True), valid_body)[0]
        st_over = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, valid_body + b"&x=" + b"a" * PDF_POST_MAX_BODY)[0]
        st_over_q = respond("POST", "/w/ws66/reporte.pdf", "extra=1", h_ok, ctx, valid_body + b"&x=" + b"a" * PDF_POST_MAX_BODY)[0]
        ok("REQ-RPT-019", lim == PDF_POST_MAX_BODY and lim < MAX_BODY and st_tl == 413 and st_over == 413 and st_over_q == 413,
           "spec 066 W2: body_limit devuelve PDF_POST_MAX_BODY y el exceso de cuerpo da 413 incluso con consulta adicional")

        # 5. Query string, missing/wrong Content-Type, UTF-8, malformed, unknown key, duplicate, missing/empty for every data field -> 400
        st_q = respond("POST", "/w/ws66/reporte.pdf", "extra=1", h_ok, ctx, valid_body)[0]
        h_no_ct = {k: v for k, v in h_ok.items() if k != "Content-Type"}
        st_ct_miss = respond("POST", "/w/ws66/reporte.pdf", "", h_no_ct, ctx, valid_body)[0]
        st_ct_mp = respond("POST", "/w/ws66/reporte.pdf", "", {**h_ok, "Content-Type": "multipart/form-data; boundary=x"}, ctx, valid_body)[0]
        st_ct_js = respond("POST", "/w/ws66/reporte.pdf", "", {**h_ok, "Content-Type": "application/json"}, ctx, valid_body)[0]
        st_utf8 = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, b"tipo=tecnico&\xff=1")[0]
        st_empty = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, b"")[0]
        st_mal = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, b"sinigual")[0]
        st_extra = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, valid_body + b"&extra=1")[0]
        st_dup = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, valid_body + b"&idioma=en")[0]
        st_dup_ficha = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, valid_body + b"&ficha=" + valid_fields["ficha"].encode("ascii"))[0]
        missing_codes = [
            respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx,
                    urlencode({k: v for k, v in valid_fields.items() if k != omit}).encode("utf-8"))[0]
            for omit in PDF_DATA_FIELDS
        ]
        empty_codes = [
            respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx,
                    urlencode({**valid_fields, blank: ""}).encode("utf-8"))[0]
            for blank in PDF_DATA_FIELDS
        ]
        ok("REQ-RPT-109",
           all(c == 400 for c in (st_q, st_ct_miss, st_ct_mp, st_ct_js, st_utf8, st_empty, st_mal, st_extra, st_dup, st_dup_ficha, *missing_codes, *empty_codes)),
           "spec 066 W2: consulta adicional, Content-Type ausente o ajeno, UTF-8 inválido, forma inválida, extra, duplicado (incluida ficha) y cada campo de datos faltante o vacío dan 400")

        # 6. Workspace absent (404, even with missing ficha) and symlinked internal/external (409)
        body_no_ficha = urlencode({k: v for k, v in valid_fields.items() if k != "ficha"}).encode("utf-8")
        st_abs = respond("POST", "/w/noexiste/reporte.pdf", "", h_ok, ctx, valid_body)[0]
        st_abs_noficha = respond("POST", "/w/noexiste/reporte.pdf", "", h_ok, ctx, body_no_ficha)[0]
        st_lin = respond("POST", "/w/link-in/reporte.pdf", "", h_ok, ctx, valid_body)[0]
        st_lext = respond("POST", "/w/link-ext/reporte.pdf", "", h_ok, ctx, valid_body)[0]
        ok("REQ-RPT-109", st_abs == 404 and st_abs_noficha == 404 and st_lin == 409 and st_lext == 409,
           "spec 066 W2: workspace ausente da 404 (antes de ficha) y workspace enlazado (interno o externo) da 409")

        # 7. Ticket checks (AC6): missing, empty, bogus, other workspace, and valid tickets of other forms -> 403
        st_no_ficha = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, body_no_ficha)[0]
        bad_tickets = [
            "",
            "0" * 64,
            ticket(ctx, "pdf", "otro66"),
            ticket(ctx, "borrador", "ws66"),
            ticket(ctx, "captura", "ws66"),
            ticket(ctx, "marca", "ws66"),
        ]
        ticket_codes = [
            respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx,
                    urlencode({**valid_fields, "ficha": tok}).encode("utf-8"))[0]
            for tok in bad_tickets
        ]
        ok("REQ-RPT-019", st_no_ficha == 403 and all(c == 403 for c in ticket_codes),
           "spec 066 W2: ficha ausente, vacía, falsa, de otro workspace o válida de borrador/captura/marca da 403 tras validar workspace")

        # 8. Valid POST passes all W2 defenses -> 503 (simulated missing binary), 0 writes, 0 CLI calls
        st_valid = respond("POST", "/w/ws66/reporte.pdf", "", h_ok, ctx, valid_body)[0]
        info_w2 = d_w2.assert_clean()
    ok("REQ-RPT-109",
       st_valid == 503 and ledger.read_bytes() == before_ledger
       and info_w2["queries"] == 0 and info_w2["runs"] == 0 and info_w2["cleanups"] == 0,
       "spec 066 W2: POST válido supera las defensas sin escribir ni invocar el runtime (503, 0 CLI)")


def selftest_spec066_w3(ok, tmp: Path) -> None:
    """Spec 066 W3 (AC2, AC5, AC6): turn -> saved-download assembly & 409 pins -> queries/run, single read, GET sentinels."""
    import contextlib
    from unittest.mock import patch
    import findings_pdf_double as fpd
    from findings_web_pkg import report_views as rv

    iso_xdg = tmp / "spec066-w3-xdg"
    iso_xdg.mkdir(parents=True, exist_ok=True)
    root = tmp / "spec066-w3"
    ws = root / "engagements" / "ws66w3"
    ws.mkdir(parents=True)
    (ws / "scope.txt").write_text("10.0.0.66\n", encoding="utf-8")
    ledger = ws / "findings.jsonl"
    ledger.write_text(
        '{"id":"F-1","title":"Hallazgo W3","severity":"high","status":"confirmed","corroboration":"sig","target":"10.0.0.66"}\n',
        encoding="utf-8",
    )
    # Workspace with a non-regular (symlinked) ledger to prove invalid ticket still gives 403 before touching ledger
    ws_badled = root / "engagements" / "ws66badled"
    ws_badled.mkdir(parents=True)
    (ws_badled / "scope.txt").write_text("10.0.0.69\n", encoding="utf-8")
    (ws_badled / "findings.jsonl").symlink_to(ledger)

    ctx = Ctx(root, 4355, True)
    h_ok = {
        "Host": "127.0.0.1:4355",
        "Sec-Fetch-Site": "same-origin",
        "Origin": "http://127.0.0.1:4355",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    with fpd.PdfTestDouble(tmp / "w3-outer") as outer, patch.dict(os.environ, {"XDG_CONFIG_HOME": str(iso_xdg)}):
        tpls, _ = load_templates(ctx.templates)
        pin_template(tpls["tecnico"])
        pin_sha = tpls["tecnico"].sha256
        draft_path = ws / ".gekko-web" / "borradores" / "tecnico.json"
        draft_path.parent.mkdir(parents=True, exist_ok=True)
        draft_obj = {"resumen": "Resumen sintético W3", PIN_KEY: pin_sha}
        draft_bytes = json.dumps(draft_obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
        draft_path.write_bytes(draft_bytes)

        def current_pins() -> dict[str, str]:
            tmap, _ = load_templates(ctx.templates)
            sd = read_draft(ws, "tecnico", tmap)
            assert sd.error == "", f"unexpected draft error in W3 fixture: {sd.error}"
            t_eff = sd.plantilla
            brands, _ = load_brands()
            picked, _, cnote = read_brand_choice(ws)
            choice = effective_brand(picked, cnote, sd.fields)
            stpl, _, _ = brand_photo({**tmap, "tecnico": t_eff}, "tecnico", choice, brands)
            mark = stpl["tecnico"].marca
            clogo, cseen, _ = read_client_logo(ws)
            return {
                "tipo": "tecnico",
                "idioma": "es",
                "plantilla": t_eff.sha256,
                "logo": mark.sha256 if mark else "ninguno",
                "logo_cliente": cseen if clogo else "ninguno",
                "ledger": _core.read_ledger(root, "ws66w3").digest,
                "borrador": sd.digest,
                "ficha": ticket(ctx, "pdf", "ws66w3"),
            }

        # 1. Exact order spy: idioma 400 & invalid ticket 403 (even on bad ledger) before turn -> turn -> assemble -> queries -> run -> turn_exit
        trace: list[str] = []
        real_turn = rv.pdf_turn
        real_asm = rv.assemble_saved_download
        real_read_ledger = _core.read_ledger
        ledger_reads = []

        @contextlib.contextmanager
        def spy_turn(c):
            trace.append("turn_enter")
            with real_turn(c) as handle:
                try:
                    yield handle
                finally:
                    trace.append("turn_exit")

        def spy_asm(*a, **kw):
            trace.append("assemble")
            return real_asm(*a, **kw)

        def spy_exec(c, n, assembled, handle=(None, False)):
            trace.append("queries")
            trace.append("run")
            return fixed(503, c)

        def spy_read_ledger(*a, **kw):
            ledger_reads.append(len(trace))
            return real_read_ledger(*a, **kw)

        pins = current_pins()
        with (patch.object(rv, "pdf_turn", spy_turn),
              patch.object(rv, "assemble_saved_download", spy_asm),
              patch.object(rv, "pdf_execute", spy_exec),
              patch.object(_core, "read_ledger", spy_read_ledger)):
            st_bad_lang = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx,
                                  urlencode({**pins, "idioma": "xx"}).encode())[0]
            st_403 = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx,
                             urlencode({**pins, "ficha": "0" * 64}).encode())[0]
            st_403_badled = respond("POST", "/w/ws66badled/reporte.pdf", "", h_ok, ctx,
                                    urlencode({**pins, "ficha": "0" * 64}).encode())[0]
            reads_before_turn = len(ledger_reads)
            trace_before_turn = list(trace)
            st_ok = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(pins).encode())[0]
        ok("REQ-RPT-109",
           st_bad_lang == 400 and st_403 == 403 and st_403_badled == 403
           and reads_before_turn == 0 and trace_before_turn == []
           and st_ok == 503 and trace == ["turn_enter", "assemble", "queries", "run", "turn_exit"]
           and ledger_reads == [2],
           "spec 066 W3: idioma inválido (400) y ficha inválida aun con ledger enlazado (403) no leen ledger ni toman turno; válido sigue orden exacto")

        # Entry fails before the context yields a descriptor, not inside pdf_execute.
        with (fpd.PdfTestDouble(tmp / "spec066-w3-entry") as entry_double,
              patch.object(rv, "pdf_turn") as turn,
              patch.object(rv, "assemble_saved_download") as assemble,
              patch.object(rv, "pdf_execute") as execute):
            for error, status, notice in (
                (_pdf.TurnBusy, 409, rv.PDF_AVISO_OCUPADO),
                (_pdf.ManualRecovery, 409, rv.PDF_AVISO_FALLO),
                (OSError, 500, rv.PDF_AVISO_FALLO),
            ):
                turn.return_value.__enter__.side_effect = error("private-turn-sentinel")
                answer = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(pins).encode())
                info = entry_double.assert_clean()
                ok("REQ-RPT-109", answer[0] == status and notice.encode() in answer[2]
                   and b"private-turn-sentinel" not in answer[2] and not assemble.called and not execute.called
                   and info["queries"] == info["runs"] == info["cleanups"] == 0,
                   f"spec 066 W3: {error.__name__} al entrar da {status} con aviso fijo, sin armado ni CLI")

        # 2. Single read per backing resource in one valid PDF request
        counts = {k: 0 for k in ("load_templates", "read_ledger", "read_draft", "load_brands", "read_brand_choice", "read_client_logo", "report_figures")}
        def count_wrap(key, fn):
            def wrapped(*a, **kw):
                counts[key] += 1
                return fn(*a, **kw)
            return wrapped

        with (patch.object(rv, "load_templates", count_wrap("load_templates", rv.load_templates)),
              patch.object(_core, "read_ledger", count_wrap("read_ledger", _core.read_ledger)),
              patch.object(rv, "read_draft", count_wrap("read_draft", rv.read_draft)),
              patch.object(rv, "load_brands", count_wrap("load_brands", rv.load_brands)),
              patch.object(rv, "read_brand_choice", count_wrap("read_brand_choice", rv.read_brand_choice)),
              patch.object(rv, "read_client_logo", count_wrap("read_client_logo", rv.read_client_logo)),
              patch.object(rv, "report_figures", count_wrap("report_figures", rv.report_figures))):
            st_single = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(pins).encode())[0]
        ok("REQ-RPT-109", st_single == 503 and all(v == 1 for v in counts.values()),
           f"spec 066 W3: una sola lectura por dato en el armado PDF ({counts})")

        # 3. Every 409 branch verified by status AND exact reason body with pending P record -> 0 CLI, then valid POST proceeds
        d_w3 = fpd.PdfTestDouble(tmp / "spec066-w3-double")
        (d_w3.runtime_root / "gekko-pdf.lock").write_bytes(fpd.C1_SAMPLES["turn-pending.txt"][0])
        (d_w3.runtime_root / "gekko-pdf.lock").chmod(0o600)
        exec_calls = []

        def record_exec(c, n, assembled, handle=(None, False)):
            exec_calls.append(n)
            return fixed(503, c)

        with d_w3, patch.object(rv, "pdf_execute", record_exec):
            p0 = current_pins()
            r_tpl = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode({**p0, "plantilla": "0" * 64}).encode())
            r_logo = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode({**p0, "logo": "0" * 64}).encode())
            r_clogo = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode({**p0, "logo_cliente": "0" * 64}).encode())
            r_led = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode({**p0, "ledger": "0" * 64}).encode())
            r_drf = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode({**p0, "borrador": "0" * 64}).encode())
            draft_path.write_bytes(json.dumps({"resumen": "R", PIN_KEY: "f" * 64}).encode())
            p_aus = current_pins()
            r_pin_aus = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_aus).encode())
            bad_pin_file = pinned_path("tecnico", "e" * 64)
            bad_pin_file.parent.mkdir(parents=True, exist_ok=True)
            bad_pin_file.write_bytes(b"{not-json")
            try:
                draft_path.write_bytes(json.dumps({"resumen": "R", PIN_KEY: "e" * 64}).encode())
                p_mal = current_pins()
                r_pin_mal = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_mal).encode())
            finally:
                bad_pin_file.unlink(missing_ok=True)
                draft_path.write_bytes(draft_bytes)
            p_cap = current_pins()
            with patch.object(rv, "report_figures", side_effect=Refusal("missing", "captura ausente")):
                r_cap_miss = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_cap).encode())
            with patch.object(rv, "report_figures", side_effect=Refusal("hash", "captura alterada")):
                r_cap_alt = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_cap).encode())
            with patch.object(rv, "report_figures", return_value=({}, REPORT_IMAGES_MAX_BYTES + 1)):
                r_cap_over = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_cap).encode())
            exec_after_stale = list(exec_calls)
            # After stale 409s, a valid POST must proceed into pdf_execute
            r_follow = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_cap).encode())
            info_w3 = d_w3.assert_clean()

        branch_checks = [
            (r_tpl[0] == 409 and b"La plantilla cambi" in r_tpl[2]),
            (r_logo[0] == 409 and "La marca cambió".encode() in r_logo[2]),
            (r_clogo[0] == 409 and "El logo del cliente cambió".encode() in r_clogo[2]),
            (r_led[0] == 409 and b"El reporte cambi" in r_led[2]),
            (r_drf[0] == 409 and b"El borrador cambi" in r_drf[2]),
            (r_pin_aus[0] == 409 and b"La copia de la plantilla no est" in r_pin_aus[2]),
            (r_pin_mal[0] == 409 and b"La copia de la plantilla no est" in r_pin_mal[2]),
            (r_cap_miss[0] == 409 and b"captura ausente" in r_cap_miss[2]),
            (r_cap_alt[0] == 409 and b"captura alterada" in r_cap_alt[2]),
            (r_cap_over[0] == 409 and b"tope por descarga" in r_cap_over[2]),
        ]
        ok("REQ-RPT-109",
           all(branch_checks) and exec_after_stale == []
           and r_follow[0] == 503 and exec_calls == ["ws66w3"]
           and info_w3["queries"] == 0 and info_w3["runs"] == 0 and info_w3["cleanups"] == 0
           and (d_w3.runtime_root / "gekko-pdf.lock").read_bytes() == fpd.C1_SAMPLES["turn-pending.txt"][0],
           f"spec 066 W3: cada rama 409 alcanza su motivo exacto con cero CLI y marca P intacta, y el POST válido siguiente avanza ({branch_checks})")

        # 4. Assembly exception releases turn and returns 500 with 0 CLI
        with patch.object(rv, "report_html", side_effect=RuntimeError("synthetic assembly boom")):
            st_boom = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_cap).encode())[0]
        st_after_boom = respond("POST", "/w/ws66w3/reporte.pdf", "", h_ok, ctx, urlencode(p_cap).encode())[0]
        ok("REQ-RPT-109", st_boom == 500 and st_after_boom == 503 and not outer.assert_clean()["runs"],
           "spec 066 W3: una excepción de armado devuelve 500 y libera el turno para la siguiente petición")

        # 5. Historical GET sentinels preserved (.md/.html/.imprimir without plantilla/logo/logo_cliente pins)
        q_hist = urlencode({"idioma": "es", "ledger": p_cap["ledger"], "borrador": p_cap["borrador"]})
        get_codes = [respond("GET", f"/w/ws66w3/reporte.{ext}", q_hist, h_ok, ctx)[0] for ext in ("md", "html", "imprimir")]
        ok("REQ-RPT-109", all(code == 200 for code in get_codes),
           "spec 066 W3: los GET históricos .md/.html/.imprimir conservan sus centinelas sin exigir los pines opcionales")


def selftest_spec066_w4(ok, _tmp: Path) -> None:
    """AC2: reverse only the three PDF additions, using the same saved inputs."""
    from findings_pkg.report import Figure

    def check(label, rows, lang, draft, templates, figures, target):
        args = rows, lang, "tecnico", draft, "ws029", templates, figures
        plain = report_html(*args)
        if label == "029":
            ok("REQ-RPT-109", hashlib.sha256(plain.encode()).hexdigest() == SPEC029_BASELINE["html"],
               "066 W4: unchanged 029 HTML pin")
        pdf = report_html(*args, pdf=True)
        nav = re.findall(r'<nav>.*?</nav>', pdf, re.S)
        style = re.findall(r'<style data-pdf>([^<]*)</style>', pdf)
        if len(nav) != 1 or len(style) != 1:
            ok("REQ-RPT-109", False, f"066 W4 {label}: expected one index and one PDF style")
            return
        stripped = re.sub(r'(<(?:h2|h3|tr)) id="[sh]-[1-9][0-9]*"', r'\1', pdf)
        stripped = stripped.replace(nav[0], "", 1).replace(f'<style data-pdf>{style[0]}</style>', "", 1)
        ok("REQ-RPT-109", stripped.encode() == plain.encode()
           and "</dl>" + nav[0] + "<section" in pdf and ("Índice" if lang == "es" else "Contents") in nav[0],
           f"066 W4 {label}: reversible bytes, one localized index immediately after cover")
        sections = re.findall(r'<h2><span class="num">(\d+)</span>([^<]*)</h2>', plain)
        headings = re.findall(r'<h3>([^<]* — [^<]*)</h3>', plain)
        if target == "tr":
            headings = [f"{i} — {title}" for i, title in re.findall(r'<tr><td>(F-[^<]*)</td><td>([^<]*)</td>', plain)]
        if label == "grilla":
            headings = [h.rsplit(" (", 1)[0] for h in headings]
        expected = [(f"s-{n}", f"{num} {title}") for n, (num, title) in enumerate(sections, 1)]
        # The custom corpus ends in prose, so appending all findings after all sections must fail.
        pos = len(expected) if label == "029" else len(expected) - 1
        expected[pos:pos] = [(f"h-{n}", title) for n, title in enumerate(headings, 1)]
        links = re.findall(r'<a href="#([^"]+)">([^<]*)</a>', nav[0])
        anchors = re.findall(r'<(\w+) id="([sh]-[^"]*)"', pdf)
        ok("REQ-RPT-109", len(headings) == (1 if label == "029" else 2) and links == expected
           and anchors == [("h2" if name.startswith("s") else target, name) for name, _ in expected]
           and "F-T1" not in nav[0] and not re.search(r'[\x1b\u202e]|<(?:img|script|svg)\b', nav[0]),
           f"066 W4 {label}: unique ordered targets, visible numbers and escaped titles, no group or summary duplicates")
        urls = re.findall(r'(?:\s(?:href|src)="|url\()([^")]+)', pdf)
        ok("REQ-RPT-109", all(u.startswith(("data:image/png;base64,", "data:image/jpeg;base64,")) or
                             u in {"#" + key for key, _ in expected} for u in urls)
           and "target-counter(attr(href), page)" in style[0] and "@page :first" in style[0]
           and "break-before:page" in style[0] and "break-after:page" in style[0] and "break-after:avoid" in style[0],
           f"066 W4 {label}: local links and images only, PDF pagination CSS")
        if figures:
            ok("REQ-RPT-109", all(x in plain for x in ("<strong>md</strong>", "data:image/png;base64,",
               "data:image/jpeg;base64,", "size:letter", "#1b2430", '<thead class="print-head">', '<tfoot class="print-foot">',
               '<section class="pn">', '<span aria-hidden="true"></span>')),
               f"066 W4 {label}: actual 062b/063a markup, both figures, custom color, Letter and hidden logo")

    base = load_templates()[0]["tecnico"]
    row = {"id": "F-T0", "title": "Base <b>", "severity": "high", "status": "confirmed",
           "corroboration": "second signal", "target": "lab", "impact": "Impact"}
    hidden = {"id": "F-T1", "title": "Hypothesis", "severity": "low", "status": "hypothesis", "target": "lab"}
    check("029", [row, hidden], "es", {"titulo": "Base 029", "resumen": "Resumen <i>"}, {"tecnico": base}, {}, "h3")
    hostile = " ".join(HOSTILE) + "\u202eX\u2028Y"
    row = dict(row, title=hostile, summary="**md** [x](javascript:alert(1))")
    fixed = dict(row, id="F-T2", status="remediated", retest="ok")
    # W4 also feeds the real motor. Structural header fixtures have no decodable pixels.
    png = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAwAAAAICAIAAABChommAAAAFUlEQVR42mOUjOxlIASYGIgAw1sRAC7dAQ/ZdQ17AAAA"
        "AElFTkSuQmCC")
    jpeg = base64.b64decode(
        "/9j/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4z"
        "NDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIy"
        "MjL/wAARCAAIAAwDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAb/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QA"
        "FAEBAAAAAAAAAAAAAAAAAAAABv/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AIsAhH3/2Q==")
    figs = {id(row): [Figure("a"*64, "b"*64, "image/png", png, hostile),
                      Figure("c"*64, "d"*64, "image/jpeg", jpeg, "")]}
    title = {"es": hostile, "en": hostile}
    table = {"titulo": title, "hallazgos": {"tabla": ["id", "title"]}}
    for mode in ("completa", "grilla", "corta", "tabla"):
        images = mode in ("completa", "grilla")
        sections = [{"titulo": title, "prosa": "resumen"}, table]
        if mode != "tabla":
            sections.append({"titulo": title, "pagina_nueva": True, "hallazgos": {
                "ficha": mode, "campos": ["summary", "capturas"] if images else ["summary"]}})
        if mode == "corta":
            sections[-1]["hallazgos"]["tabla"] = ["id", "title"]
        sections.append({"titulo": title, "prosa": "alcance"})
        data = dict(base.datos, secciones=sections, markdown=True, acento="propio",
                    colores={"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"},
                    encabezado=["titulo", "cliente"], pie=["clasificacion", "pagina"])
        check(mode, [fixed, hidden, row], "en", {"resumen": "## Not indexed\n\n**md**", "alcance": "Final", "papel": "carta", "ocultar_logo": True},
              {"tecnico": base._replace(datos=data)}, figs if images else {}, "tr" if mode == "tabla" else "h3")
