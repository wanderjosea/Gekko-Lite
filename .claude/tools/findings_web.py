#!/usr/bin/env python3
"""Gekko report module — a local web view of every workspace's findings ledger.

  findings_web.py serve     foreground; first stdout line is the base URL; Ctrl-C / SIGTERM stops it
  findings_web.py ensure    attach to the module of this root, or start one detached (used by the launcher)
  findings_web.py selftest  cases `ok REQ-RPT-NNN ...` (spec: specs/SECURITY-GUARDRAILS-SPEC.md §3.15)

Serves the local findings, analysis, knowledge base and report views on 127.0.0.1.
Interactive pages use a CSP-pinned script. Report downloads use the saved draft.
State changes use set_row. Edits and applying or undoing chat proposals use set_fields.
Operator comments stay in <workspace>/.gekko-web/ and never appear in reports.
The one outbound connection is the question to the Provider of .gekko-state/env (ask_provider), made inside a "preguntar" POST.
`respond` dispatches requests to the views and actions.
"""
from __future__ import annotations
import argparse, atexit, base64, bisect, codecs, contextlib, copy, dataclasses, errno, fcntl, hashlib, hmac, html, html.parser, http.client, http.server, ipaddress, json, math, os, re, secrets, select, shlex, shutil, signal, socket, ssl, stat, subprocess, sys, threading, time, traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from itertools import accumulate
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from findings_pkg import io_safe
from findings import (
    ACCENTS, ACCENT_PROPIO, BUILTIN, COMMENTS_PARTS, COMMENT_MAX_BYTES, CVSS_METRICS, COLOR_RE, DOC, DRAFT_FIELD_MAX,
    DRAFT_KEYS, DRAFT_MAX_BYTES, DRAFT_MAX_KEYS, EDIT_FIELDS, EXTRA_MAX, Figure,
    GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_LIVE, IMAGE_EXT, IMAGE_MAX_BYTES, LABELS,
    MARCAS_MAX, MARCA_ID, Marca, ONE_LINE, PAPELES, PIE_MAX, Plantilla,
    REPORT_IMAGES_MAX_BYTES, Refusal, SEVERITIES, SHA_RE, SIZE_DEFAULT, STATUSES,
    POSICIONES, RUNNING_DEFAULT, TABLE_MAX_COLS, TABLE_MAX_ROWS, TAMANOS, TECHNIQUE_MAX, TECHNIQUE_RE, TEMAS,
    TEMPLATES_DIR, UPLOAD_MAX_FILES, _CODE_SPAN, _CUSTOM_KEY, _blank, _control_files,
    _control_identity, _hand_over, _oneline, _read_regular, _scan, _scan_bytes,
    _write_all, brand_file_sha, brand_root, comment_add, comment_delete, comment_edit,
    cvss31, delete_stamp, effective_brand, figure_size, fingerprint, gallery_delete,
    gallery_upload, has_tables, included, included_captures, is_dark_template,
    lists_captures, load_brands, load_templates, loc, parse_editorial_table,
    prepare_images, read_brand_choice, read_client_logo, read_comments_state,
    read_gallery, read_image, refuse_control_artifact, render_md, render_report,
    replace_file, report_fields, report_figures, report_model, row_shots, save_brand,
    save_brand_choice, save_client_logo, section_keys, set_evidence, set_fields, set_row,
    shot_pie, size_class, strip_image_metadata, uses_grid_card, validate_draft,
    PINNED_DIR, PIN_KEY, draft_object, draft_template, pin_template, pinned_path, read_pinned,
    validate_field, validate_image, validate_template, web_open, web_unlink,
    color_problems, label_ok, line_ok, pagina_repetida,  # spec 063b T3: reglas de plantilla para la vista /plantillas
)
from sanitize_target_content import DELIMITER_CLOSE, DELIMITER_OPEN, sanitize_counted, wrap_counted
from findings_web_pkg import (
    analysis_data as _adata, analysis_views as _aviews, chat as _chat, chrome as _chrome,
    core as _core, findings_views as _fviews, kb_views as _kb, report_views as _rviews,
    library_views as _library_views,
    pdf as _pdf, pdf_release as _release,
)
from findings_web_pkg.core import *  # noqa: F401,F403
from findings_web_pkg.chrome import *  # noqa: F401,F403
from findings_web_pkg.chat import *  # noqa: F401,F403
from findings_web_pkg.analysis_data import *  # noqa: F401,F403
from findings_web_pkg.analysis_views import *  # noqa: F401,F403
from findings_web_pkg.kb_views import *  # noqa: F401,F403
from findings_web_pkg.plantillas_views import *  # noqa: F401,F403
from findings_web_pkg.findings_views import *  # noqa: F401,F403
from findings_web_pkg.report_views import *  # noqa: F401,F403
from findings_web_pkg.core import _CONTROL, _class_of
from findings_web_pkg.analysis_data import _read_tail


def respond(method: str, path: str, query: str, headers: dict[str, str], ctx: Ctx, body: bytes = b"") -> Response:
    h = {k.lower(): v for k, v in headers.items()}
    # only the literal 127.0.0.1 origin: `localhost` may resolve to ::1, where another user can squat the port
    if not ctx.peer_ok or h.get("host") != f"127.0.0.1:{ctx.port}":
        return fixed(403, ctx, identify=False)
    asked = path
    library_ws = None
    library_save = re.fullmatch(r"/w/([^/]+)/f/([1-9][0-9]{0,9})/biblioteca", asked)
    if re.fullmatch(r"/w/[^/]+/f/[^/]+/biblioteca(?:/.*)?", asked) and not library_save:
        return fixed(404, ctx)
    library_from = re.fullmatch(r"/w/([^/]+)/biblioteca(?:(/.*))?", path)
    if library_from:
        if library_from[1] not in _core.discover(ctx.root):
            return fixed(404, ctx)
        library_ws = library_from[1]
        path = "/biblioteca" + (library_from[2] or "")
    if path.startswith("/biblioteca/") and not re.fullmatch(r"/biblioteca(?:/importar|/[0-9a-f]{16}(?:/(?:editar|borrar|hipotesis))?)?", path):
        return fixed(404, ctx)
    kb_from = KB_FROM_WS.fullmatch(path)
    if kb_from and kb_from[1] in _core.discover(ctx.root):  # the same KB routes, with that workspace's bar; an unknown one falls to the 404
        ctx, path = dataclasses.replace(ctx, kb_ws=kb_from[1]), "/kb" + kb_from[2]
    pl_from = PLANTILLAS_FROM_WS.fullmatch(path)  # spec 063b (REQ-RPT-104): the same plantillas routes, with that workspace's bar
    if pl_from and pl_from[1] in _core.discover(ctx.root):
        ctx, path = dataclasses.replace(ctx, plantillas_ws=pl_from[1]), "/plantillas" + pl_from[2]
    state_path = STATE_PATH.fullmatch(path)
    chat_path = CHAT_PATH.fullmatch(path)
    edit_path, comment_path = EDIT_PATH.fullmatch(path), COMMENT_PATH.fullmatch(path)
    draft_path = DRAFT_PATH.fullmatch(path)
    fragment_path, capture_path = FRAGMENT_PATH.fullmatch(path), CAPTURE_PATH.fullmatch(path)
    pdf_path = PDF_PATH.fullmatch(path)
    plantilla_fragment = PLANTILLA_FRAGMENT.fullmatch(path)
    gallery_page_path, gallery_del = GALLERY_PAGE.fullmatch(path), GALLERY_DEL.fullmatch(path)
    marca_path, logo_path = MARCA_PATH.fullmatch(path), LOGO_PATH.fullmatch(path)
    library_edit = re.fullmatch(r"/biblioteca/([0-9a-f]{16})/editar", path)
    library_delete = re.fullmatch(r"/biblioteca/([0-9a-f]{16})/borrar", path)
    library_hypothesis = re.fullmatch(r"/biblioteca/([0-9a-f]{16})/hipotesis", path)
    write_path = state_path or chat_path or edit_path or comment_path or draft_path or fragment_path or capture_path or pdf_path or plantilla_fragment or gallery_page_path or gallery_del or marca_path or logo_path or path == "/kb/agregar" \
        or path in ("/plantillas/crear", "/plantillas/importar") or PLANTILLA_EDIT.fullmatch(path) \
        or library_save or library_edit or library_delete or library_hypothesis or path == "/biblioteca/importar"  # spec 065a/065b
    if method not in ("GET", "POST") or (method == "POST" and path not in ("/actualizar", "/tema", "/barra") and not write_path):
        return fixed(405, ctx)
    ctx = dataclasses.replace(ctx, theme=theme_cookie(h), bar=bar_cookie(h), back=asked + (f"?{query}" if query else ""))
    if method == "GET" and path == "/biblioteca/importar":
        return fixed(405, ctx)
    if method == "POST":
        if h.get("sec-fetch-site", "same-origin") != "same-origin":
            return fixed(403, ctx)
        if h.get("origin", f"http://127.0.0.1:{ctx.port}") != f"http://127.0.0.1:{ctx.port}":  # a browser without Sec-Fetch-* still sends Origin (`null` included)
            return fixed(403, ctx)
        if write_path and ctx.too_long:
            return too_big(ctx, body_limit(path, h.get("content-type", "")))
        if state_path:
            return post_state(ctx, state_path[1], state_path[2], body, h.get("content-type", ""))
        if library_save:
            return _library_views.post_save_finding(ctx, library_save[1], library_save[2], body)
        if path == "/biblioteca/importar":
            return _library_views.post_import(ctx, library_ws, body, h.get("content-type", ""))
        if library_edit:
            return _library_views.post_entry(ctx, library_edit[1], library_ws, body)
        if library_delete:
            return _library_views.post_entry(ctx, library_delete[1], library_ws, body, deleting=True)
        if library_hypothesis:
            if library_ws is None:
                return fixed(404, ctx)
            return _library_views.post_hypothesis(ctx, library_ws, library_hypothesis[1], body)
        if chat_path:
            return post_chat(ctx, chat_path[1], chat_path[2], chat_path[3] or "preguntar", body)
        if edit_path:
            return post_edit(ctx, edit_path[1], edit_path[2], body)
        if comment_path:
            return post_comment(ctx, comment_path[1], comment_path[2], body, h.get("content-type", ""))
        if draft_path:
            return post_draft(ctx, draft_path[1], body)
        if fragment_path:
            return post_fragment(ctx, fragment_path[1], body)
        if capture_path:
            return post_capture(ctx, capture_path[1], body, h.get("content-type", ""))
        if pdf_path:
            return post_pdf(ctx, pdf_path[1], query, body, h.get("content-type", ""))
        if gallery_page_path:
            return post_gallery(ctx, gallery_page_path[1], body, h.get("content-type", ""))
        if logo_path:
            return post_logo_cliente(ctx, logo_path[1], body, h.get("content-type", ""))
        if marca_path:
            return post_marca(ctx, marca_path[1], body, h.get("content-type", ""))
        if gallery_del:
            return post_gallery_delete(ctx, gallery_del[1], gallery_del[2], gallery_del[3], body)
        if path == "/kb/agregar":
            return post_kb_fuente(ctx, body)
        if path == "/plantillas/crear":
            return post_plantilla_crear(ctx, body)  # spec 063b T5
        if path == "/plantillas/importar":
            return post_plantilla_importar(ctx, body, h.get("content-type", ""))  # spec 063b T5
        if plantilla_fragment:
            return post_plantilla_fragmento(ctx, plantilla_fragment[1], body)
        if PLANTILLA_EDIT.fullmatch(path):
            return post_plantilla_editar(ctx, PLANTILLA_EDIT.fullmatch(path)[1], body)  # spec 063b T8: crear, importar y editar cierran el círculo
        if path == "/tema":
            return post_theme(ctx, body)
        if path == "/barra":
            return post_barra(ctx, body)
    if method == "POST":
        return post_update(ctx)
    if path == "/actualizar":
        return get_update(ctx, query)
    if path == "/":
        return index_page(ctx, parse_qs(query))
    if path == "/kb":
        return kb_index_page(ctx, parse_qs(query))
    if path == "/biblioteca":
        return _library_views.list_page(ctx, library_ws, parse_qs(query))
    library_entry = re.fullmatch(r"/biblioteca/([0-9a-f]{16})", path)
    if library_entry:
        return _library_views.entry_page(ctx, library_entry[1], parse_qs(query), library_ws)
    if library_edit:
        return _library_views.edit_page(ctx, library_edit[1], library_ws)
    if library_delete:
        return _library_views.delete_page(ctx, library_delete[1], library_ws)
    if library_hypothesis:
        if library_ws is None:
            return fixed(404, ctx)
        return _library_views.hypothesis_page(ctx, library_ws, library_hypothesis[1])
    if library_save:
        return _library_views.save_finding_page(ctx, library_save[1], library_save[2])
    if path == "/kb/agregar":
        return kb_add_page(ctx, parse_qs(query))
    kb_entry_path = KB_ENTRY_PAGE.fullmatch(path)
    if kb_entry_path:
        return kb_entry_page(ctx, kb_entry_path[1], kb_entry_path[2], parse_qs(query))
    if path == "/plantillas":  # spec 063b (REQ-RPT-104): the library list
        return plantillas_list(ctx, parse_qs(query))
    pl_edit7 = PLANTILLA_EDIT.fullmatch(path)  # spec 063b T7: the editor of a local (a repo name or an absent one is 404)
    if pl_edit7:
        return plantilla_editor(ctx, pl_edit7[1], parse_qs(query))
    pl_export = PLANTILLA_EXPORT.fullmatch(path)  # spec 063b T5: exportar devuelve los bytes de la foto
    if pl_export:
        return export_plantilla(ctx, pl_export[1])
    if gallery_page_path and gallery_page_path[1] in _core.discover(ctx.root):
        return gallery_page(ctx, gallery_page_path[1])
    coverage_path = COVERAGE_PAGE.fullmatch(path)
    if coverage_path and coverage_path[1] in _core.discover(ctx.root):
        return coverage_page(ctx, coverage_path[1])
    map_path = MAP_PAGE.fullmatch(path)
    if map_path and map_path[1] in _core.discover(ctx.root):
        return map_page(ctx, map_path[1])
    graph_path = GRAPH_PAGE.fullmatch(path)
    if graph_path and graph_path[1] in _core.discover(ctx.root):
        return graph_page(ctx, graph_path[1], parse_qs(query))
    matrix_path = MATRIX_PAGE.fullmatch(path)
    if matrix_path and matrix_path[1] in _core.discover(ctx.root):
        return matrix_page(ctx, matrix_path[1])
    evidence_path = EVIDENCE_VIEW.fullmatch(path)
    if evidence_path and evidence_path[1] in _core.discover(ctx.root):
        return evidence_view(ctx, evidence_path[1], int(evidence_path[2]), int(evidence_path[3]), h)
    image_path = GALLERY_IMG.fullmatch(path)
    if image_path and image_path[1] in _core.discover(ctx.root):
        return gallery_image(ctx, image_path[1], image_path[2], image_path[3], h)
    report_match = re.fullmatch(r"/w/([^/]+)/reporte(?:\.(md|html|imprimir))?", path)
    if report_match and report_match[1] in _core.discover(ctx.root):
        return report_route(ctx, report_match[1], path, query)
    m = re.fullmatch(r"/w/([^/]+)/(?:f/([^/]+))?", path)
    if not m or m[1] not in _core.discover(ctx.root):
        return fixed(404, ctx)
    name, line = m[1], m[2]
    if line is None:
        return list_page(ctx, name, parse_qs(query))
    if not LINE_RE.fullmatch(line):
        return fixed(404, ctx)
    ledger = _core.read_ledger(ctx.root, name)
    row = dict(ledger.rows).get(int(line))
    if row is None:
        if ledger.error:
            return _fviews.detail_page(ctx, name, {}, ctx.root / "engagements" / name / "findings.jsonl", int(line), ledger.bad)
        return fixed(404, ctx)
    try:
        params = parse_qs(query, keep_blank_values=True)
        ids = params.get("biblioteca", [])
        if params.get("editar") == ["1"] and len(ids) == 1:
            ctx = _library_views.without_fill_params(ctx, "para")
            filled = _library_views.fill_values(ctx, name, line, row, ids[0])
            if isinstance(filled, tuple):
                return filled
            ctx = filled
        elif "para" in params or ids:
            ctx = _library_views.without_fill_params(ctx, "para", "biblioteca")
        return _fviews.detail_page(ctx, name, row, ctx.root / "engagements" / name / "findings.jsonl", int(line), ledger.bad)
    except Exception:
        notice = f'<div class="notice" role="alert">Línea {int(line)} del ledger: no se pudo mostrar esta fila.</div>'
        return page(ctx, f"Hallazgo · {name}", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Hallazgo", None)], notice,
                    workspace=name)


def tcp_address(ip: str, port: int) -> str:
    """An IPv4 address as /proc/net/tcp prints it: little-endian hex, then the port."""
    return f"{socket.inet_aton(ip)[::-1].hex().upper()}:{port:04X}"


def peer_uid(table_text: str, client_ip: str, client_port: int, server_port: int) -> int | None:
    """uid owning the client end of the connection client_ip:client_port -> 127.0.0.1:server_port, from /proc/net/tcp."""
    local, remote = tcp_address(client_ip, client_port), tcp_address("127.0.0.1", server_port)
    for line in table_text.splitlines():
        f = line.split()
        if len(f) > 7 and f[1] == local and f[2] == remote:
            return int(f[7]) if f[7].isdigit() else None
    return None


def listener_uid(table_text: str, port: int) -> int | None:
    """uid owning the LISTEN socket bound to exactly 127.0.0.1:port; None if absent, ambiguous or malformed."""
    local = tcp_address("127.0.0.1", port)
    owners = {f[7] for f in map(str.split, table_text.splitlines()) if len(f) > 7 and f[1] == local and f[3] == "0A"}
    owner = owners.pop() if len(owners) == 1 else ""
    return int(owner) if owner.isdigit() else None


def read_tcp_table() -> str:
    try:
        return Path("/proc/net/tcp").read_text()
    except (OSError, ValueError):
        return ""


def is_same_user_peer(client_address: tuple, server_port: int) -> bool:
    ip, port = client_address[:2]
    return ip == "127.0.0.1" and peer_uid(read_tcp_table(), ip, port, server_port) == os.getuid()


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *_args) -> None:
        pass

    def _write(self, response: Response) -> None:
        status, headers, body = response
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()

    def send_error(self, code, message=None, explain=None) -> None:  # keep the security headers on parser errors too
        self.close_connection = True
        self._write(fixed(code, self.server.base_ctx))

    def _client_gone(self) -> bool:
        """The body was read, so a readable socket with nothing to read is a close by the browser."""
        try:
            return bool(select.select([self.connection], [], [], 0)[0]) and self.connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
        except BlockingIOError:
            return False
        except OSError:
            return True

    def _handle(self) -> None:
        path, _, query = self.path.partition("?")
        limit = body_limit(path, self.headers.get("Content-Type", ""))
        try:
            too_long = int(self.headers.get("Content-Length") or 0) > limit
        except ValueError:
            too_long = False
        ctx = dataclasses.replace(self.server.base_ctx,
                                  peer_ok=is_same_user_peer(self.client_address, self.server.server_address[1]),
                                  too_long=too_long, client_gone=self._client_gone)
        body = b""
        if ctx.peer_ok:
            try:  # always drain the body: closing with unread bytes can reset the connection and cut the response
                body = self.rfile.read(max(0, min(int(self.headers.get("Content-Length") or 0), limit)))
            except (ValueError, OSError):
                pass
        with contextlib.ExitStack() as delivery:
            ctx = dataclasses.replace(ctx, response_scope=delivery)
            try:
                response = respond(self.command, path, query, dict(self.headers.items()), ctx, body)
            except Exception:
                traceback.print_exc()
                response = fixed(500, ctx)
            try:
                self._write(response)
            except (BrokenPipeError, ConnectionResetError):  # the browser left (a cancelled question): nobody is left to answer
                self.close_connection = True
        if ctx.restart.is_set():
            threading.Thread(target=self.server.shutdown).start()

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _handle


class Server(http.server.ThreadingHTTPServer):
    def verify_request(self, request, client_address) -> bool:
        """Close a foreign connection before a handler thread exists or a byte is read."""
        return is_same_user_peer(client_address, self.server_address[1])


def make_server(root: Path, port: int) -> Server:
    httpd = Server(("127.0.0.1", port), Handler)
    httpd.base_ctx = Ctx(root, httpd.server_address[1], False)
    return httpd


def base_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/"


def _stop(*_args) -> None:
    raise KeyboardInterrupt


def stop_downloads(ctx: Ctx) -> bool:
    """Stop admission and join only the current PDF turn, including its cleanup."""
    ctx.stopping.set()
    if not ctx.pdf_busy.acquire(timeout=_release.BUDGET.cleanup):
        return False
    ctx.pdf_busy.release()
    return True


def cmd_serve(root: Path, port: int) -> int:
    # The optional renderer must never prevent printing or viewing a report.
    with contextlib.suppress(OSError, ValueError):
        _pdf.provision_policy()
    try:
        httpd = make_server(root, port)
    except OSError as e:
        print(f"findings_web: cannot bind 127.0.0.1:{port}: {e}", file=sys.stderr)
        return 1
    signal.signal(signal.SIGINT, _stop)  # a background job starts with SIGINT ignored
    signal.signal(signal.SIGTERM, _stop)
    print(base_url(port), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_downloads(httpd.base_ctx)
        httpd.server_close()
    if httpd.base_ctx.restart.is_set():
        os.execv(sys.executable, [sys.executable, str(Path(__file__).resolve()), "serve", "--root", str(root), "--port", str(port)])
    return 0


def probe(port: int) -> tuple[str, str | None]:
    """('free', None) if nobody listens; ('answer', X-Gekko-Report or None) if something does."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        conn.request("GET", "/")
        resp = conn.getresponse()  # headers only: a squatter dripping a body must not hang the launcher
        return "answer", resp.getheader("X-Gekko-Report")
    except ConnectionRefusedError:
        return "free", None
    except (OSError, http.client.HTTPException):
        return "answer", None
    finally:
        conn.close()


def is_ours(root: Path, port: int) -> bool:
    if listener_uid(read_tcp_table(), port) != os.getuid():
        return False
    state, header = probe(port)
    return state == "answer" and header is not None and header.split(".")[0] == root_id(root)


def cmd_ensure(root: Path, port: int) -> int:
    state, _ = probe(port)
    if state == "answer":
        if is_ours(root, port):
            print(base_url(port))
            return 0
        print(f"findings_web: port {port} is taken by another program or another root", file=sys.stderr)
        return 1
    try:
        log_dir = root / ".gekko-state"
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "report.log", "ab") as log:
            child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "serve", "--root", str(root), "--port", str(port)],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log,
                                     start_new_session=True, cwd="/",
                                     env={k: os.environ[k] for k in DETACHED_ENV if k in os.environ})
    except OSError as e:
        print(f"findings_web: cannot start the module: {e}", file=sys.stderr)
        return 1
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if is_ours(root, port):
            print(base_url(port))
            return 0
        if child.poll() is not None:  # lost the bind to another launcher: one last look
            break
        time.sleep(0.05)
    if is_ours(root, port):
        print(base_url(port))
        return 0
    print(f"findings_web: the module did not come up on port {port} (see {root}/.gekko-state/report.log)", file=sys.stderr)
    return 1


def env_port() -> int:
    raw = os.environ.get("GEKKO_REPORT_PORT") or str(DEFAULT_PORT)
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        sys.exit(f"findings_web: invalid GEKKO_REPORT_PORT {raw!r}")
    return int(raw)


def main() -> None:
    p = argparse.ArgumentParser(prog="findings_web.py", description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["serve", "ensure", "selftest"])
    p.add_argument("--root", default=os.environ.get("GEKKO_WS_ROOT") or str(HERE.parent.parent))
    p.add_argument("--port", type=int)
    a = p.parse_args()
    root, port = Path(a.root).resolve(), a.port if a.port is not None else env_port()
    if a.command == "selftest":
        # The tests must patch the same handlers when this file runs as __main__.
        sys.modules.setdefault("findings_web", sys.modules[__name__])
        from findings_web_selftest import cmd_selftest
        cmd_selftest()
    else:
        sys.exit(cmd_serve(root, port) if a.command == "serve" else cmd_ensure(root, port))


if __name__ == "__main__":
    main()
