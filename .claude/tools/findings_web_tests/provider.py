"""In-process test provider with explicit lifetime."""
from __future__ import annotations

import http.client
import http.server
import json
import os
import re
import select
import shutil
import socket
import subprocess
import threading
import time
from urllib.parse import urlencode

from findings_web_pkg.core import CODE_FILES, DETACHED_ENV, HERE

from .processes import cmdline_server, free_port, http_request, test_server_command
from .support import make_workspace


class SelftestProvider:
    """A local OpenAI-compatible server for the chat selftests: records every request and answers by `mode`."""

    def __init__(self, mode: str = "normal", answer: str = "Respuesta de prueba.", redirect: str = ""):
        self.mode, self.answer, self.redirect = mode, answer, redirect
        self.requests: list[dict] = []
        self.models: list | str = []  # what GET /models lists ("roto": not JSON); empty = says nothing, the module falls back to CHAT_MODEL
        self.model_queries: list[dict] = []
        self.models_close = False  # answer GET /models with Connection: close (the module reconnects, pinned, for the question)
        self.connections = 0
        self.closed_at: list[float] = []
        self.release = threading.Event()
        provider = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def do_POST(self) -> None:
                provider.answer_request(self)

            def do_GET(self) -> None:  # keep-alive like llama-server, so the question rides the same connection
                provider.model_queries.append({"path": self.path, "headers": dict(self.headers.items())})
                data = b"{roto" if provider.models == "roto" else json.dumps({"object": "list", "data": provider.models}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close" if provider.models_close else "keep-alive")
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = provider.models_close

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def get_request(self):
                accepted = super().get_request()
                provider.connections += 1
                return accepted

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def stop(self) -> None:
        self.release.set()
        self.server.shutdown()
        self.server.server_close()

    def wait_for_close(self, request) -> None:
        while not self.release.wait(0.05):
            if select.select([request.connection], [], [], 0)[0] and request.connection.recv(1, socket.MSG_PEEK) == b"":
                self.closed_at.append(time.monotonic())
                return

    def answer_request(self, request) -> None:
        raw = request.rfile.read(int(request.headers.get("Content-Length", 0)))
        self.requests.append({"path": request.path, "headers": dict(request.headers.items()), "body": raw})
        authorization = request.headers.get("Authorization", "")
        if self.mode in ("401", "500"):  # the body repeats the key on purpose: the module must never show it
            request.send_response(int(self.mode))
            request.send_header("Content-Type", "application/json")
            request.end_headers()
            request.wfile.write(json.dumps({"error": f"denied {authorization}"}).encode())
            return
        if self.mode == "302":
            request.send_response(302)
            request.send_header("Location", self.redirect)
            request.end_headers()
            return
        request.send_response(200)
        request.send_header("Content-Type", "text/event-stream")
        request.end_headers()
        write = lambda data: (request.wfile.write(data), request.wfile.flush())
        try:
            if self.mode == "json-malo":
                write(b"data: {not json\n\n")
            elif self.mode == "vacio":
                write(b"data: [DONE]\n\n")
            elif self.mode == "enorme":
                while True:
                    write(b"data: " + json.dumps({"choices": [{"delta": {"content": "x" * 1000}}]}).encode() + b"\n\n")
            elif self.mode == "gota":
                while not self.release.wait(0.3):
                    write(b"x")
            elif self.mode == "colgado":
                self.wait_for_close(request)
            else:
                half = len(self.answer) // 2
                for delta in ({"reasoning_content": "THINKING-CANARY"}, {"content": self.answer[:half]}, {"content": self.answer[half:]}):
                    write(b"data: " + json.dumps({"choices": [{"delta": delta}]}).encode() + b"\n\n")
                write(b"data: [DONE]\n\n")
        except OSError:
            self.closed_at.append(time.monotonic())


def check_provider_reload(ok, tmp, servers, base_row, key, write_env, wait_until) -> None:
    # ---- REQ-RPT-011 (spec 018): an update does not wait for a question that is hanging
    update_code = tmp / "code-update"
    update_code.mkdir()
    for code_file in CODE_FILES:
        dst = update_code / code_file.relative_to(HERE)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(code_file, dst)
    update_root = tmp / "chat-update"
    make_workspace(update_root, "ws", [base_row])
    hung = SelftestProvider("colgado")
    servers.append(hung)
    write_env(hung.url, key, update_root)
    update_port = free_port()
    update_proc = cmdline_server(update_port, update_root, update_code)
    servers.append(update_proc)
    update_proc.stdout.readline()
    version_now = lambda: http_request(update_port, "GET", "/")[1]["x-gekko-report"].split(".")[1]
    page_u = http_request(update_port, "GET", "/w/ws/f/1")[2]
    panel_u = page_u[page_u.index('id="asistente"'):]
    values_u = urlencode({"pregunta": "colgada", **{n: re.search(rf'name="{n}" value="([0-9a-f]+)"', panel_u)[1] for n in ("visto", "ficha")}}).encode()
    hanging = socket.create_connection(("127.0.0.1", update_port), 5)
    hanging.sendall(f"POST /w/ws/f/1/chat HTTP/1.1\r\nHost: 127.0.0.1:{update_port}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {len(values_u)}\r\n\r\n".encode() + values_u)
    wait_until(lambda: hung.connections == 1)
    old_version = version_now()
    (update_code / "findings_web.py").write_text((update_code / "findings_web.py").read_text() + "\n# v2\n")
    update_status = http_request(update_port, "POST", "/actualizar", extra={"Sec-Fetch-Site": "same-origin"})[0]

    def new_version_serving() -> bool:
        try:
            return version_now() != old_version
        except (OSError, http.client.HTTPException):  # the module is between the old process image and the new one
            return False

    changed = wait_until(new_version_serving, 5)
    ok("REQ-RPT-011", hung.connections == 1 and update_status == 200 and changed and update_proc.poll() is None,
       "with a question hanging at the Provider an update still serves the new code within 5 s")
    hanging.close()


def check_provider_transport(ok, tmp, servers, base_row, key, write_env, provider) -> None:
    # ---- REQ-RPT-030: the key goes only in the Authorization header of the request to the Provider
    real_root = tmp / "chat-real"
    make_workspace(real_root, "ws", [base_row])
    write_env(provider.url, key, real_root)
    real_port = free_port()
    stderr_path = tmp / "real-serve.err"
    fixture_env = (*DETACHED_ENV, "GEKKO_JSONL_FIXTURE_ROOT", "GEKKO_APPEARANCE_FILE")
    with stderr_path.open("wb") as err_file:
        real = subprocess.Popen(test_server_command(real_root, real_port),
                                stdout=subprocess.PIPE, stderr=err_file, env={k: os.environ[k] for k in fixture_env if k in os.environ})
    servers.append(real)
    real.stdout.readline()
    seen_responses: list[str] = []

    status, headers, page = http_request(real_port, "GET", "/w/ws/f/1")
    panel = page[page.index('id="asistente"'):]
    visto, ficha = (re.search(rf'name="{n}" value="([0-9a-f]+)"', panel)[1] for n in ("visto", "ficha"))

    def real_ask(question: str = "pregunta") -> tuple[int, str]:
        connection = http.client.HTTPConnection("127.0.0.1", real_port, timeout=15)
        connection.request("POST", "/w/ws/f/1/chat", urlencode({"pregunta": question, "visto": visto, "ficha": ficha}),
                           {"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
        response = connection.getresponse()
        text = response.read().decode("utf-8") + str(response.getheaders())
        connection.close()
        seen_responses.append(text)
        return response.status, text

    provider.mode = "401"
    unauthorized = real_ask()
    provider.mode = "500"
    server_error = real_ask()
    write_env(provider.url, "CANARY BAD KEY " + key, real_root)
    bad_format = real_ask()
    (real_root / ".gekko-state" / "env").write_text(f'export GEKKO_LLM_URL="{provider.url}"\nexport GEKKO_PROVIDER_KEY="{key}\nrest"\n')
    broken_line = real_ask()
    write_env(provider.url, key, real_root)
    provider.mode = "normal"
    success = real_ask("¿Qué evidencia falta?")
    authorizations = [r["headers"].get("Authorization") for r in provider.requests[-3:]]
    stored = b"".join(p.read_bytes() for p in (real_root / "engagements" / "ws").rglob("*") if p.is_file())
    time.sleep(0.2)
    ok("REQ-RPT-030", unauthorized[0] == server_error[0] == 502 and "rechazó la clave" in unauthorized[1] and "respondió 500" in server_error[1]
       and bad_format[0] == 409 and "formato inválido" in bad_format[1] and broken_line[0] == 409 and "no hay Provider" in broken_line[1]
       and success[0] == 303 and authorizations == [f"Bearer {key}"] * 3
       and all(key not in text and "CANARY BAD KEY" not in text for text in seen_responses)
       and key.encode() not in stored
       and key.encode() not in stderr_path.read_bytes() and b"Traceback" not in stderr_path.read_bytes(),
       "the key appears only in the Authorization header sent to the Provider: not in any response, the history, the ledger or its stderr (the module's own environment is REQ-RPT-012's case), even on 401, 500 and a malformed key")
    real.kill()
    real.wait()
    real.stdout.close()
