"""PDF response handling and shutdown during transfers."""
from __future__ import annotations

import dataclasses
import fcntl
import json
import os
import re
import threading
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

import findings_web
from findings import load_templates
from findings_web import Handler, Server, respond, stop_downloads
from findings_web_pkg import core as _core, pdf as _pdf, pdf_release as _release
from findings_web_pkg.core import Ctx, ticket
from findings_web_pkg.report_views import PDF_AVISO_OCUPADO, report_html

from .markup import visible_text


def selftest_spec066_w5(ok, tmp: Path) -> None:
    """Spec 066 W5 (AC3, AC4, AC7, AC9): double stdin/argv/env contract, AC9 headers, C1 outcomes, no stderr/jargon."""
    import base64
    from unittest.mock import patch
    import findings_pdf_double as fpd
    from findings_web_pkg import report_views as rv

    iso_xdg = tmp / "spec066-w5-xdg"
    iso_xdg.mkdir(parents=True, exist_ok=True)
    root = tmp / "spec066-w5"
    ws = root / "engagements" / "ws66w5"
    ws.mkdir(parents=True)
    (ws / "scope.txt").write_text("10.0.0.66\n", encoding="utf-8")
    (ws / "findings.jsonl").write_text(
        '{"id":"F-1","title":"Hallazgo W5","severity":"high","status":"confirmed","corroboration":"sig","target":"10.0.0.66"}\n',
        encoding="utf-8",
    )
    ctx = Ctx(root, 4355, True)
    h_ok = {
        "Host": "127.0.0.1:4355",
        "Sec-Fetch-Site": "same-origin",
        "Origin": "http://127.0.0.1:4355",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(iso_xdg)}):
        tpls, _ = load_templates(ctx.templates)
        ledger = _core.read_ledger(root, "ws66w5")
        rows = [r for _, r in ledger.rows]
        expected_pdf_html = report_html(rows, "es", "tecnico", None, "ws66w5", tpls, {}, pdf=True).encode("utf-8")
        pins = {
            "tipo": "tecnico",
            "idioma": "es",
            "plantilla": tpls["tecnico"].sha256,
            "logo": "ninguno",
            "logo_cliente": "ninguno",
            "ledger": ledger.digest,
            "borrador": "ninguno",
            "ficha": ticket(ctx, "pdf", "ws66w5"),
        }
        post_body = urlencode(pins).encode("utf-8")
        pdf_shape, _ = fpd.C1_SAMPLES["output-shape.pdf"]
        pdf_trunc, _ = fpd.C1_SAMPLES["output-truncated.txt"]

        # 1. Valid POST via PdfTestDouble: exact §4.3 argv/env, pdf=True HTML on stdin, single simulated run, AC9 headers
        d_ok = fpd.PdfTestDouble(tmp / "spec066-w5-ok")
        d_ok.schedule({"verb": "run", "body": pdf_shape})
        prefix = f"--default-mounts-file={d_ok.policy_path}"
        run_name = "gekko-pdf-" + "b" * 32
        img_id = fpd.PDF43_IMAGE_ID
        env_43 = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(d_ok.state_dir / "home"),
            "XDG_RUNTIME_DIR": str(d_ok.runtime_root),
            "CONTAINERS_CONF": str(d_ok.state_dir / "cfg/containers.conf"),
            "LC_ALL": "C",
            "XDG_CONFIG_HOME": str(d_ok.state_dir / "cfg"),
        }
        argv_43 = [
            "/usr/bin/podman", prefix, "run", "--rm", "-i", "--name", run_name, "--pull", "never",
            "--network", "none", "--ipc", "none", "--read-only", "--read-only-tmpfs=false",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=33554432", "--user", "10001:10001",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "mask=/run/secrets",
            "--pids-limit", "64", "--cpus", "1", "--memory", "536870912", "--memory-swap", "536870912",
            "--ulimit", "core=0", "--log-driver", "none", "--timeout", "30", "--no-hosts", "--http-proxy=false",
            img_id,
        ]

        # Only the random suffix is fixed. The real controller builds the call.
        with d_ok, patch.object(_pdf, "secrets", token_hex=lambda n: "b" * (n * 2)):
            st_200, hdrs_200, body_200 = respond("POST", "/w/ws66w5/reporte.pdf", "", h_ok, ctx, post_body)
            info_ok = d_ok.assert_clean()
        intentos = [json.loads(l) for l in d_ok.events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        runs_ok = [e for e in intentos if e.get("kind") == "attempt" and e.get("class") == "run"]
        argv_43_registrado = runs_ok[0]["argv"] if len(runs_ok) == 1 else None
        env_43_registrado = runs_ok[0].get("env") if len(runs_ok) == 1 else None

        hmap = {k.lower(): v for k, v in hdrs_200}
        ct_count = sum(1 for k, _ in hdrs_200 if k.lower() == "content-type")
        stdin_captured = base64.b64decode(info_ok["stdin_events"][0]["stdin_b64"]) if info_ok["stdin_events"] else b""
        ok("REQ-RPT-109",
           st_200 == 200 and body_200 == pdf_shape
           and ct_count == 1 and hmap.get("content-type") == "application/pdf"
           and hmap.get("content-disposition") == 'attachment; filename="ws66w5-reporte-tecnico-es.pdf"'
           and hmap.get("x-content-type-options") == "nosniff"
           and hmap.get("cache-control") == "no-store"
           and hmap.get("cross-origin-resource-policy") == "same-origin"
           and hmap.get("content-security-policy") == "default-src 'none'"
           and info_ok["queries"] == 4 and not d_ok.responses and info_ok["runs"] == 1 and stdin_captured == expected_pdf_html and b"<nav" in stdin_captured
           and argv_43_registrado == argv_43 and env_43_registrado == env_43,
           "spec 066 W5: POST válido entrega HTML pdf=True exacto por stdin en 1 run simulado (controlador real, proceso simulado), con argv y entorno registrados iguales al oracle independiente de §4.3, y devuelve 200 con cabeceras AC9")

        # 2. ManualRecovery (both causes) vs TurnBusy (lock held and exception) -> 409 with distinct fixed notices, 0 runs
        d_409 = fpd.PdfTestDouble(tmp / "spec066-w5-409")
        def request(c=ctx):
            body = urlencode(dict(pins, ficha=ticket(c, "pdf", "ws66w5"))).encode()
            headers = dict(h_ok, Host=f"127.0.0.1:{c.port}", Origin=f"http://127.0.0.1:{c.port}")
            return respond("POST", "/w/ws66w5/reporte.pdf", "", headers, c, body)

        with d_409:
            with rv.pdf_turn(ctx):
                r_busy1 = request(dataclasses.replace(ctx, pdf_busy=threading.Lock()))
                r_busy2 = request()
            record = d_409.runtime_root / "gekko-pdf.lock"
            record.write_bytes(b"bad-record")
            r_mr1 = request()
            assert record.read_bytes() == b"bad-record" and not d_409.assert_clean()["queries"]
            pending = fpd.C1_SAMPLES["turn-pending.txt"][0]
            record.write_bytes(pending)
            d_409.runtime_present = True
            d_409.responses = d_409.inventory()
            r_mr2 = request()
            info_409 = d_409.assert_clean()
            assert record.read_bytes() == pending and not d_409.responses

        mr_ok = all(
            r[0] == 409 and rv.PDF_AVISO_FALLO.encode("utf-8") in r[2]
            and b"gekko-pdf-" not in r[2] and b"/run/user" not in r[2] and b"bad-record" not in r[2] and b"residual" not in r[2]
            for r in (r_mr1, r_mr2)
        )
        busy_ok = all(r[0] == 409 and rv.PDF_AVISO_OCUPADO.encode("utf-8") in r[2] for r in (r_busy1, r_busy2))
        ok("REQ-RPT-109",
           mr_ok and busy_ok and info_409["runs"] == 0,
           "spec 066 W5: ambas causas de RECUPERACIÓN MANUAL dan 409 genérico sin diagnóstico interno y OCUPADO da 409 propio (0 runs)")

        # 3. All remaining C1 failure outcomes + stderr sentinel isolation + AC10 jargon check
        sentinel = "SENTINELA-STDERR-W5"
        d_err = fpd.PdfTestDouble(tmp / "spec066-w5-err")
        with d_err:
            r_no_rt = request()
            assert d_err.assert_clean()["queries"] == 0
            d_err.runtime_present = True
            d_err.responses = [d_err.inventory()[0], {"verb": "image", "rc": 125}]
            r_no_img = request()
            with patch.object(rv, "report_html", side_effect=RuntimeError(sentinel)):
                r_500 = request()
            assert d_err.assert_clean()["runs"] == 0
            d_err.schedule({"verb": "run", "rc": 78, "stderr": sentinel},
                           {"verb": "run", "body": pdf_trunc},
                           {"verb": "run", "rc": 1, "body": pdf_shape},
                           {"verb": "run", "rc": 139, "body": pdf_shape})
            r_78, r_trunc, r_inv, r_504 = (request() for _ in range(4))
            # One byte too many should terminate the run and discard its output.
            d_err.responses.extend([*d_err.inventory(), {"verb": "run", "body": pdf_shape},
                                    {"verb": "kill"}, {"verb": "ps", "body": "[]"}])
            with patch.object(_release, "BUDGET", dataclasses.replace(_release.BUDGET, pdf_bytes=len(pdf_shape)-1)):
                r_over = request()
            stopped = dataclasses.replace(ctx, stopping=threading.Event())
            stopped.stopping.set()
            r_can = request(stopped)
            info_err = d_err.assert_clean()
            assert not d_err.responses and info_err["cleanups"] == 1

        all_err_pages = (r_mr1, r_mr2, r_busy1, r_busy2, r_no_rt, r_no_img, r_500, r_78, r_trunc, r_over, r_inv, r_504, r_can)
        no_sentinel = all(sentinel.encode() not in r[2] for r in all_err_pages)
        no_partial_pdf = all(b"%PDF-" not in r[2] for r in all_err_pages)
        all_have_back = all(
            b"Puedes cerrar esta pesta\xc3\xb1a o volver al reporte." in r[2]
            and b'<a class="button secondary" href="/w/ws66w5/reporte">Volver al reporte</a>' in r[2]
            for r in all_err_pages
        )
        notice_markup = [re.search(r'<p class="notice"[^>]*>(.*?)</p>', r[2].decode("utf-8"), re.S).group(1) for r in all_err_pages]
        fallo = "No se pudo generar el PDF. Usa «Exportar PDF» para imprimir desde el navegador."
        ocupado = "Ya se está generando un PDF. Espera a que termine y vuelve a intentarlo."
        tiempo = "El PDF tardó demasiado o pasó el límite de memoria. Usa «Exportar PDF» para imprimir desde el navegador."
        runtime = "No se pudo generar el PDF: Podman no está disponible en esta máquina. Usa «Exportar PDF» para imprimir desde el navegador."
        imagen = 'No se pudo generar el PDF: falta la imagen del generador de PDF. Créala desde la raíz del repositorio con <code class="clave">make -C toolbox build-pdf</code>. Usa «Exportar PDF» para imprimir desde el navegador.'
        exact_notice_literals = notice_markup == [fallo, fallo, ocupado, ocupado, runtime, imagen, fallo, fallo, fallo, fallo, fallo, tiempo, fallo]
        title_and_language = all(
            b'<html lang="es"' in r[2] and b"<title>PDF \xc2\xb7 Gekko reportes</title>" in r[2]
            for r in all_err_pages
        )
        command = b"make -C toolbox build-pdf"
        command_copyable_only = (
            r_no_img[2].count(command) == 1
            and b'<code class="clave">make -C toolbox build-pdf</code>' in r_no_img[2]
            and all(command not in r[2] for r in all_err_pages if r is not r_no_img)
        )
        visible = [visible_text(r[2].decode("utf-8")) for r in all_err_pages]
        no_visible_jargon = all(
            not re.search(r"WeasyPrint|contenedor|stdin|cgroup|sha|CSP|ficha|HTTP|REQ-", text, re.I)
            and text.casefold().count("podman") == int(response is r_no_rt)
            for response, text in zip(all_err_pages, visible)
        )

        ok("REQ-RPT-109",
           r_no_rt[0] == 503 and rv.PDF_AVISO_SIN_RUNTIME.encode("utf-8") in r_no_rt[2]
           and r_no_img[0] == 503 and b'<code class="clave">make -C toolbox build-pdf</code>' in r_no_img[2]
           and r_500[0] == 500 and rv.PDF_AVISO_FALLO.encode("utf-8") in r_500[2]
           and all(r[0] == 502 and rv.PDF_AVISO_FALLO.encode("utf-8") in r[2] for r in (r_78, r_trunc, r_over, r_inv))
           and r_504[0] == 504 and rv.PDF_AVISO_TIEMPO.encode("utf-8") in r_504[2]
           and r_can[0] == 503 and rv.PDF_AVISO_TIEMPO.encode("utf-8") not in r_can[2]
           and no_sentinel and no_partial_pdf and all_have_back and exact_notice_literals
           and title_and_language and command_copyable_only and no_visible_jargon and info_err["runs"] == 5,
           "spec 066 W5: 503 runtime/imagen, 500 armado, 502 78/truncado/oversize/inválido, 504 plazo/señal y cancelación sin memoria ni parciales ni stderr ni jerga AC10")

        # Hold the actual handler at delivery, after the CLI has already exited.
        import io
        from types import SimpleNamespace
        handler = Handler.__new__(Handler)
        handler.server = SimpleNamespace(base_ctx=ctx, server_address=("127.0.0.1", ctx.port))
        handler.command, handler.path = "POST", "/w/ws66w5/reporte.pdf"
        handler.client_address = ("127.0.0.1", 12345)
        handler.headers = {**h_ok, "Content-Length": str(len(post_body))}
        handler.rfile = io.BytesIO(post_body)
        delivery = []
        def at_write(response):
            with patch.object(_release, "BUDGET", dataclasses.replace(_release.BUDGET, cleanup=.01)):
                delivery.append((response[0], stop_downloads(ctx)))
        handler._write = at_write
        deliver = fpd.PdfTestDouble(tmp / "w8-deliver")
        deliver.schedule({"verb": "run", "body": pdf_shape})
        with deliver, patch.object(findings_web, "is_same_user_peer", lambda *_: True):
            handler._handle()
            ok("REQ-RPT-110", delivery == [(200, False)] and stop_downloads(ctx) and deliver.assert_clean()["runs"] == 1,
               "spec 066 W8: la parada espera también a la escritura HTTP de la descarga")
        selftest_pdf_lifecycle(ok, tmp, request, dataclasses.replace(ctx, stopping=threading.Event()))


def selftest_pdf_lifecycle(ok, tmp, request, ctx):
    """Exercise the production admission/stop path while only the CLI is simulated."""
    import findings_pdf_double as fpd
    from types import SimpleNamespace

    second = Ctx(tmp / "w8-independent", ctx.port + 1, True)
    # A second module with its own ticket secret, root, and local admission lock.
    import shutil
    shutil.copytree(ctx.root / "engagements", second.root / "engagements")
    for phase in ("query", "write", "read"):
        state = tmp / ("w8-" + phase)
        fake = fpd.PdfTestDouble(state)
        fake.runtime_present = True
        fake.responses = fake.inventory()[:1]
        if phase != "query":
            fake.responses = [*fake.inventory(), {"verb": "run"}, {"verb": "kill", "rc": int(phase == "read")}]
            if phase == "write":
                fake.responses.append({"verb": "ps", "body": "[]"})
        current = dataclasses.replace(ctx, stopping=threading.Event(), pdf_busy=threading.Lock())
        waiting = threading.Event()
        normal = fpd.FakePdfProcess._run
        real_write = os.write

        def watch_write(fd, data):
            if phase == "write" and len(data) > 4096:
                fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, 4096)
            n = real_write(fd, data)
            if phase == "write" and len(data) > n > 0:
                waiting.set()
            return n

        def block(proc):
            if proc.args[2] != ("info" if phase == "query" else "run"):
                return normal(proc)
            if phase == "read":
                proc._in_r.read()
                proc._out_w.write(b"%PDF-partial")
                waiting.set()
            elif phase == "query":
                waiting.set()
            proc._killed.wait(5)
            normal(proc)

        result = []
        with (fake, mock.patch.object(fpd.FakePdfProcess, "_run", block),
              mock.patch.object(_pdf, "os", SimpleNamespace(**{**vars(os), "write": watch_write}))):
            thread = threading.Thread(target=lambda: result.append(request(current)))
            thread.start()
            try:
                assert waiting.wait(4), phase
                for other in (current, second):
                    status, _, body = request(other)
                    assert status == 409 and PDF_AVISO_OCUPADO.encode() in body and not result
            finally:
                joined = stop_downloads(current)
                thread.join(6)
            info = fake.assert_clean()
            assert joined and not thread.is_alive() and not current.pdf_busy.locked()
            assert request(current)[0] == 503 and fake.assert_clean() == info
            record = (fake.runtime_root / "gekko-pdf.lock").read_bytes()
            actions = [e["argv"][2:] for e in map(json.loads, fake.events_path.read_text().splitlines())
                       if e["kind"] == "attempt"]
            if phase != "query":
                assert actions[4] == ["kill", actions[3][4]]
            else:
                assert len(actions) == 1
            assert not fake.responses
            ok("REQ-RPT-110", result[0][0] == 503 and b"%PDF-" not in result[0][2]
               and info["runs"] == info["cleanups"] == int(phase != "query")
               and record.startswith(b"P" if phase == "read" else b"L"),
               f"spec 066 W8: exclusión y cierre en {phase}, sin entregar salida parcial ni aceptar otra generación")

    # The final phase could not prove cleanup. A new module must preserve P and refuse a second run.
    next_module = fpd.PdfTestDouble(tmp / "w8-next", runtime_root=fake.runtime_root)
    next_module.runtime_present = True
    next_module.responses = next_module.inventory()
    with next_module:
        denied = request(second)
        ok("REQ-RPT-110", denied[0] == 409 and not next_module.responses
           and not next_module.assert_clean()["runs"] and (fake.runtime_root / "gekko-pdf.lock").read_bytes() == record,
           "spec 066 W8: el sucesor no repara un resultado incierto ni repite la generación")
    with current.pdf_busy, mock.patch.object(_release, "BUDGET", dataclasses.replace(_release.BUDGET, cleanup=.01)):
        ok("REQ-RPT-110", not stop_downloads(current) and current.stopping.is_set() and Server.daemon_threads,
           "spec 066 W8: la espera expira y no cambia los hilos de las demás rutas")
