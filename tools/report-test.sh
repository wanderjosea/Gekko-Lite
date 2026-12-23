#!/usr/bin/env bash
# Gate de las specs 012/017: selftests, vistas y descargas sobre raíz temporal.
# Uso:  bash tools/report-test.sh   (desde cualquier directorio)
# Sale 0 solo si todo pasa; una línea FAIL por check fallido y "N passed, M failed" al final.
set -uo pipefail
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
command -v python3 >/dev/null && command -v curl >/dev/null || { echo "report-test: faltan python3 y/o curl" >&2; exit 2; }

W="$(realpath -- "$(mktemp -d)")"
export GEKKO_JSONL_FIXTURE_ROOT="$W"
# Spec 027: la biblioteca de marcas sale del entorno; nunca el ~/.config real del operador.
mkdir -p "$W/home"
export XDG_CONFIG_HOME="$W/xdg" HOME="$W/home"
SERVE_PID=""; TEMPLATE_SERVE_PID=""; PROVIDER_PID=""; SPEC24_PID=""; SPEC23B_PID=""; SERVE55_PID=""; SERVE56_PID=""; SERVE57_PID=""; SERVE64B_PID=""; SERVE66_PID=""; SERVE66W5_PID=""
cleanup() { [ -n "$SERVE_PID" ] && kill -9 "$SERVE_PID" 2>/dev/null; [ -n "$TEMPLATE_SERVE_PID" ] && kill -9 "$TEMPLATE_SERVE_PID" 2>/dev/null; [ -n "$PROVIDER_PID" ] && kill -9 "$PROVIDER_PID" 2>/dev/null; [ -n "$SPEC24_PID" ] && kill -9 "$SPEC24_PID" 2>/dev/null; [ -n "$SPEC23B_PID" ] && kill -9 "$SPEC23B_PID" 2>/dev/null; [ -n "$SERVE55_PID" ] && kill -9 "$SERVE55_PID" 2>/dev/null; [ -n "$SERVE56_PID" ] && kill -9 "$SERVE56_PID" 2>/dev/null; [ -n "$SERVE57_PID" ] && kill -9 "$SERVE57_PID" 2>/dev/null; [ -n "$SERVE64B_PID" ] && kill -9 "$SERVE64B_PID" 2>/dev/null; [ -n "$SERVE66_PID" ] && kill -9 "$SERVE66_PID" 2>/dev/null; [ -n "$SERVE66W5_PID" ] && kill -9 "$SERVE66W5_PID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
PASS=0; FAIL=0
# A piped grep reads the whole stream (-c, never -q): with pipefail, -q exiting early makes curl die on SIGPIPE and the check flake.
check() { # check "nombre" "expr"  (expr evaluada con eval)
  if eval "$2" >/dev/null 2>&1; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL: $1"; fi
}
poll() { local n=50; while [ $n -gt 0 ]; do eval "$1" >/dev/null 2>&1 && return 0; sleep 0.1; n=$((n-1)); done; return 1; } # hasta 5 s

report_test_free_port() {
  python3 -I - "$REPO/.claude/tools" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from findings_web_tests.processes import free_port
print(free_port())
PY
}

report_hex_field() {
  python3 -I - "$@" <<'PY'
import re, sys
from pathlib import Path

page = Path(sys.argv[1]).read_text().split(sys.argv[2])[1]
print(re.search(r'name="%s" value="([a-f0-9]+)"' % sys.argv[3], page)[1])
PY
}

check "selftest del ledger (findings.py)" "python3 '$REPO/.claude/tools/findings.py' selftest > '$W/L.log'"
echo "L $(grep -c '^ok REQ-' "$W/L.log")"
check "selftest del saneador (sanitize_target_content.py)" "python3 '$REPO/.claude/tools/sanitize_target_content.py' --selftest"
check "selftest del módulo (findings_web.py)" "python3 '$REPO/.claude/tools/findings_web.py' selftest > '$W/WS.log'"
echo "WS $(grep -c '^ok REQ-' "$W/WS.log")"
# La vista previa y sus descargas deben funcionar sin plantillas fijadas por una prueba anterior.
check "vista previa aislada y sin ejecutar otras familias" \
  "python3 -I '$REPO/.claude/tools/findings_web_selftest.py' preview > '$W/preview.log' &&
   grep -Fxq 'selftest preview OK' '$W/preview.log' &&
   grep -q '^ok REQ-RPT-100 ' '$W/preview.log' && ! grep -q '^ok REQ-RPT-001 ' '$W/preview.log'"

# comando suelto: serve sobre una raíz temporal y un puerto libre propio (nunca el 4355)
mkdir -p "$W/root/engagements/demo-ws"
echo "10.0.0.5" > "$W/root/engagements/demo-ws/scope.txt"
cat > "$W/root/engagements/demo-ws/findings.jsonl" <<'JSON'
{"id":"F-S1","title":"needle hypothesis","severity":"high","status":"hypothesis","target":"fixture-one"}
{"id":"F-S2","title":"needle blocked","severity":"high","status":"needs_validation","blocker":"fixture blocker","target":"fixture-two"}
{"id":"F-S3","title":"needle unknown","severity":"high","status":"confirmed ","target":"fixture-three"}
{"id":"F-S4","title":"confirmed report fixture","severity":"high","status":"confirmed","corroboration":"independent fixture signal","target":"fixture-four","remediation":"Remediación ñ ¿ ¡ ☃"}
JSON
PORT="$(report_test_free_port)"
if [ -z "$PORT" ]; then
  echo "BLOCKED: HTTP checks require a loopback port; this sandbox denied the bind" >&2
  exit 1
fi
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT" serve --root "$W/root" --port "$PORT" > "$W/serve.out" 2> "$W/serve.err" &
SERVE_PID=$!
poll "[ -s '$W/serve.out' ]"
URL="$(head -n1 "$W/serve.out")"
check "serve: la primera línea de stdout es la URL base" "[ '$URL' = 'http://127.0.0.1:$PORT/' ]"
check "serve: el índice responde 200 y trae el workspace" "[ \"\$(curl -s -o '$W/index.html' -w '%{http_code}' '$URL')\" = 200 ] && grep -q demo-ws '$W/index.html'"
check "HTTP: filtros GET intersectan búsqueda, severidad y estado exacto" "[ \"\$(curl -s -o '$W/filtered.html' -w '%{http_code}' '${URL}w/demo-ws/?q=needle&sev=high&status=needs_validation')\" = 200 ] && grep -q F-S2 '$W/filtered.html' && ! grep -q F-S1 '$W/filtered.html' && ! grep -q F-S3 '$W/filtered.html'"
check "HTTP: status inválido vuelve a Todos sin reclasificar el estado desconocido" "[ \"\$(curl -s -o '$W/all.html' -w '%{http_code}' '${URL}w/demo-ws/?status=confirmed%20')\" = 200 ] && grep -q F-S1 '$W/all.html' && grep -q F-S2 '$W/all.html' && grep -q F-S3 '$W/all.html'"
check "HTTP: detalle incluye secciones y aviso de bloqueo persistente" "[ \"\$(curl -s -o '$W/detail.html' -w '%{http_code}' '${URL}w/demo-ws/f/2')\" = 200 ] && grep -q 'href=\"#evidencia\"' '$W/detail.html' && grep -q 'Por validar · bloqueo' '$W/detail.html' && grep -q 'id=\"registro\"' '$W/detail.html'"
check "HTTP: reporte disponible y exportación sigue en 404" "[ \"\$(curl -s -o '$W/report.html' -w '%{http_code}' '${URL}w/demo-ws/reporte?idioma=es')\" = 200 ] && grep -q '1 hallazgos incluidos de 4' '$W/report.html' && [ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL}export')\" = 404 ]"
DIGEST="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/report.html")"
MD_SHA="$(sed -n 's/.*Markdown SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/report.html")"
HTML_SHA="$(sed -n 's/.*HTML SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/report.html")"
check "HTTP: página expone hashes de ledger, Markdown y HTML" "[ \"\$DIGEST\" != '' ] && [ \"\$MD_SHA\" != '' ] && [ \"\$HTML_SHA\" != '' ]"
check "HTTP: Markdown descargado coincide con render CLI" "curl -fsS '${URL}w/demo-ws/reporte.md?idioma=es&ledger=$DIGEST' -o '$W/report.md' && python3 '$REPO/.claude/tools/findings.py' render --ledger '$W/root/engagements/demo-ws/findings.jsonl' --lang es --tipo tecnico --workspace demo-ws > '$W/cli.md' && cmp '$W/report.md' '$W/cli.md' && [ \"\$(sha256sum '$W/report.md' | cut -d' ' -f1)\" = \"\$MD_SHA\" ] && curl -fsS '${URL}w/demo-ws/reporte.md?idioma=es&ledger=$DIGEST' -o '$W/report2.md' && cmp '$W/report.md' '$W/report2.md' && ! grep -q 'KB:' '$W/report.md'"
check "HTTP: HTML descargado coincide con su hash y es repetible" "curl -fsS '${URL}w/demo-ws/reporte.html?idioma=es&ledger=$DIGEST' -o '$W/report-dl.html' && [ \"\$(sha256sum '$W/report-dl.html' | cut -d' ' -f1)\" = \"\$HTML_SHA\" ] && curl -fsS '${URL}w/demo-ws/reporte.html?idioma=es&ledger=$DIGEST' -o '$W/report-dl2.html' && cmp '$W/report-dl.html' '$W/report-dl2.html'"
check "HTTP: cabeceras de descarga y vista de impresión" "curl -fsS -D '$W/headers' '${URL}w/demo-ws/reporte.md?idioma=es&ledger=$DIGEST' -o /dev/null && grep -qi 'Content-Disposition: attachment; filename=\"demo-ws-reporte-es.md\"' '$W/headers' && [ \"\$(grep -ci '^Content-Type:' '$W/headers')\" = 1 ] && grep -qi 'X-Content-Type-Options: nosniff' '$W/headers' && grep -qi 'Cache-Control: no-store' '$W/headers' && curl -fsS -D '$W/print-headers' '${URL}w/demo-ws/reporte.imprimir?idioma=es&ledger=$DIGEST' -o '$W/report-print.html' && ! grep -qi '^Content-Disposition:' '$W/print-headers' && grep -qi '^Content-Type: text/html' '$W/print-headers' && grep -qi 'X-Content-Type-Options: nosniff' '$W/print-headers' && cmp '$W/report-print.html' '$W/report-dl.html' && [ \"\$(sha256sum '$W/report-print.html' | cut -d' ' -f1)\" = \"\$HTML_SHA\" ]"
check "HTTP: el .pdf del servidor ya no existe, la vista de impresión lleva la ayuda y el @page, y el botón la abre en otra pestaña" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL}w/demo-ws/reporte.pdf?idioma=es&ledger=$DIGEST')\" = 404 ] && grep -q 'Ctrl+P' '$W/report-print.html' && grep -q '@page' '$W/report-print.html' && curl -fsS '${URL}w/demo-ws/reporte?tipo=tecnico&idioma=es' | grep -c 'reporte.imprimir?[^\"]*\" target=\"_blank\" rel=\"noopener noreferrer\"'"


LEDGER="$W/root/engagements/demo-ws/findings.jsonl"
DETAIL="${URL}w/demo-ws/f/1"
curl -fsS "$DETAIL" > "$W/state-form.html"
SEEN="$(report_hex_field "$W/state-form.html" '/estado"' visto)"
TICKET="$(report_hex_field "$W/state-form.html" '/estado"' ficha)"
STATE_CODE="$(curl -s -o "$W/state-post.html" -D "$W/state-headers" -w '%{http_code}' -X POST \
  -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'estado=triaged' --data-urlencode 'corroboracion=' \
  --data-urlencode 'bloqueo=' --data-urlencode "visto=$SEEN" --data-urlencode "ficha=$TICKET" \
  "${URL}w/demo-ws/f/1/estado")"
check "HTTP: POST de estado guarda y responde 303" "[ '$STATE_CODE' = 303 ] && grep -q 'Location: /w/demo-ws/f/1?guardado=' '$W/state-headers' && grep -q 'triaged' '$LEDGER'"
SAVED_SHA="$(sha256sum "$LEDGER" | cut -d' ' -f1)"
SAVED_PATH="$(sed -n 's/^Location: //Ip' "$W/state-headers" | tr -d '\r')"
curl -fsS "${URL}${SAVED_PATH#/}" > "$W/saved.html"
curl -fsS "${URL}${SAVED_PATH#/}" > "$W/saved-again.html"
check "HTTP: aviso de éxito y recarga no reenvían la escritura" "grep -q 'Estado guardado: Hipótesis → Triado' '$W/saved.html' && [ \"\$(sha256sum '$LEDGER' | cut -d' ' -f1)\" = '$SAVED_SHA' ]"

curl -fsS "$DETAIL" > "$W/state-form.html"
SEEN="$(report_hex_field "$W/state-form.html" '/estado"' visto)"
TICKET="$(report_hex_field "$W/state-form.html" '/estado"' ficha)"
BEFORE_REJECT="$(sha256sum "$LEDGER" | cut -d' ' -f1)"
REJECT_CODE="$(curl -s -o "$W/reject.html" -w '%{http_code}' -X POST --data-urlencode 'estado=confirmed' \
  --data-urlencode 'corroboracion=' --data-urlencode 'bloqueo=' --data-urlencode "visto=$SEEN" \
  --data-urlencode "ficha=$TICKET" "${URL}w/demo-ws/f/1/estado")"
check "HTTP: rechazo conserva ledger y devuelve 422" "[ '$REJECT_CODE' = 422 ] && grep -q 'no se guardó nada' '$W/reject.html' && [ \"\$(sha256sum '$LEDGER' | cut -d' ' -f1)\" = '$BEFORE_REJECT' ]"
FAKE_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST --data 'estado=triaged&corroboracion=&bloqueo=&visto=x&ficha=x' "${URL}w/demo-ws/f/1/estado")"
GET_ACTION="$(curl -s -o /dev/null -w '%{http_code}' "${URL}w/demo-ws/f/1/estado?estado=confirmed")"
check "HTTP: ficha falsa da 403 y GET a la acción da 404" "[ '$FAKE_CODE' = 403 ] && [ '$GET_ACTION' = 404 ]"
BIG_CODE="$(head -c 65537 /dev/zero | tr '\0' x | curl -s -o "$W/large.html" -w '%{http_code}' -X POST \
  -H 'Content-Length: 65537' --data-binary @- "${URL}w/demo-ws/f/1/estado")"
check "HTTP: cuerpo mayor a MAX_BODY devuelve 413" "[ '$BIG_CODE' = 413 ] && grep -q 65536 '$W/large.html'"

# Chat del hallazgo (spec 018) contra el módulo real y un Provider falso local: preguntar, aplicar y deshacer por HTTP.
cat > "$W/provider.py" <<'PY'
import http.server, json, sys
from pathlib import Path
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        with open(sys.argv[2], "a") as log:
            log.write(self.headers.get("Authorization", "") + "\n")
        self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
        text = "Propongo:\n[[PROPUESTA remediation]]\nActualizar el componente afectado\n[[/PROPUESTA]]"
        self.wfile.write(b"data: " + json.dumps({"choices": [{"delta": {"content": text}}]}).encode() + b"\n\ndata: [DONE]\n\n")
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
Path(sys.argv[1]).write_text(str(server.server_address[1]))
server.serve_forever()
PY
python3 "$W/provider.py" "$W/provider.port" "$W/provider.auth" &
PROVIDER_PID=$!
poll "[ -s '$W/provider.port' ]"
CANARY="CANARY-KEY-$$-$RANDOM"
mkdir -p "$W/root/.gekko-state"
printf 'export GEKKO_LLM_URL="http://127.0.0.1:%s/v1"\nexport GEKKO_PROVIDER_KEY="%s"\n' "$(cat "$W/provider.port")" "$CANARY" > "$W/root/.gekko-state/env"
form_value() { # form_value <archivo> <marcador> <campo>: valor oculto del primer campo tras el marcador
  python3 - "$1" "$2" "$3" <<'PY'
import re, sys
from pathlib import Path
page = Path(sys.argv[1]).read_text()
page = page[page.index(sys.argv[2]):]
print(re.search(r'name="%s" value="([^"]*)"' % sys.argv[3], page)[1])
PY
}
CHAT="${URL}w/demo-ws/f/1/chat"
curl -fsS "${URL}w/demo-ws/f/1" > "$W/chat-0.html"
ASK_SEEN="$(form_value "$W/chat-0.html" 'action="/w/demo-ws/f/1/chat"' visto)"
ASK_TICKET="$(form_value "$W/chat-0.html" 'action="/w/demo-ws/f/1/chat"' ficha)"
ASK_CODE="$(curl -s -o "$W/chat-ask.out" -D "$W/chat-ask.headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode 'pregunta=Sugerir remediación' --data-urlencode "visto=$ASK_SEEN" --data-urlencode "ficha=$ASK_TICKET" "$CHAT")"
check "chat HTTP: preguntar responde 303 al panel y el Provider recibió la clave sólo en Authorization" "[ '$ASK_CODE' = 303 ] && grep -qi 'Location: /w/demo-ws/f/1#asistente' '$W/chat-ask.headers' && [ \"\$(cat '$W/provider.auth')\" = 'Bearer $CANARY' ]"
curl -fsS "${URL}w/demo-ws/f/1" > "$W/chat-1.html"
check "chat HTTP: la propuesta aparece con su botón" "grep -q 'Propuesta para ‹Remediación›' '$W/chat-1.html' && grep -q 'action=\"/w/demo-ws/f/1/chat/aplicar\"' '$W/chat-1.html'"
BEFORE_CHAT_SHA="$(sha256sum "$LEDGER" | cut -d' ' -f1)"
BAD_APPLY="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data 'propuesta=x&visto=x&ficha=x' "$CHAT/aplicar")"
GET_APPLY="$(curl -s -o /dev/null -w '%{http_code}' "$CHAT/aplicar")"
check "chat HTTP: ficha falsa 403, GET a la acción 404 y el ledger no cambia" "[ '$BAD_APPLY' = 403 ] && [ '$GET_APPLY' = 404 ] && [ \"\$(sha256sum '$LEDGER' | cut -d' ' -f1)\" = '$BEFORE_CHAT_SHA' ]"
APPLY_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode "propuesta=$(form_value "$W/chat-1.html" 'action="/w/demo-ws/f/1/chat/aplicar"' propuesta)" \
  --data-urlencode "visto=$(form_value "$W/chat-1.html" 'action="/w/demo-ws/f/1/chat/aplicar"' visto)" \
  --data-urlencode "ficha=$(form_value "$W/chat-1.html" 'action="/w/demo-ws/f/1/chat/aplicar"' ficha)" "$CHAT/aplicar")"
check "chat HTTP: aplicar responde 303 y el ledger trae la remediación propuesta" "[ '$APPLY_CODE' = 303 ] && grep -q 'Actualizar el componente afectado' '$LEDGER'"
curl -fsS "${URL}w/demo-ws/f/1" > "$W/chat-2.html"
UNDO_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode "propuesta=$(form_value "$W/chat-2.html" 'action="/w/demo-ws/f/1/chat/deshacer"' propuesta)" \
  --data-urlencode "visto=$(form_value "$W/chat-2.html" 'action="/w/demo-ws/f/1/chat/deshacer"' visto)" \
  --data-urlencode "ficha=$(form_value "$W/chat-2.html" 'action="/w/demo-ws/f/1/chat/deshacer"' ficha)" "$CHAT/deshacer")"
check "chat HTTP: deshacer responde 303 y el campo vuelve a no existir" "[ '$UNDO_CODE' = 303 ] && ! grep -q 'Actualizar el componente afectado' '$LEDGER'"
check "chat HTTP: la clave no está en ninguna respuesta ni en el stderr del módulo" "! grep -rq '$CANARY' '$W/chat-0.html' '$W/chat-1.html' '$W/chat-2.html' '$W/chat-ask.out' '$W/chat-ask.headers' '$W/serve.err'"
check "chat: la historia queda bajo .gekko-web, 0600 y cubierta por .gitignore" "f=\$(ls '$W'/root/engagements/demo-ws/.gekko-web/chat/*.jsonl) && [ \"\$(stat -c %a \"\$f\")\" = 600 ] && git -C '$REPO' check-ignore -q engagements/demo-ws/.gekko-web/chat/x.jsonl"
{ kill -9 "$PROVIDER_PID"; wait "$PROVIDER_PID"; } 2>/dev/null; PROVIDER_PID=""

# Spec 019a: edición de campos, CVSS y comentarios por HTTP (T20)
FINDINGS="$REPO/.claude/tools/findings.py"
EDIT="${URL}w/demo-ws/f/2/editar"
post_edit() { # post_edit <archivo-de-formulario> <accion> [campo=valor ...]: POST firmado; imprime el código HTTP
  local page="$1" action="$2"; shift 2
  local args=()
  for kv in "$@"; do args+=(--data-urlencode "$kv"); done
  curl -s -o "$W/edit.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode "accion=$action" \
    --data-urlencode "visto=$(form_value "$page" 'class="edit-form"' visto)" --data-urlencode "ficha=$(form_value "$page" 'class="edit-form"' ficha)" "${args[@]}" "$EDIT"
}
curl -fsS "${URL}w/demo-ws/f/2?editar=1" > "$W/edit-0.html"
check "edición HTTP: ?editar=1 trae el formulario con huella y ficha" "grep -q 'class=\"edit-form\"' '$W/edit-0.html' && grep -q 'name=\"cwe\"' '$W/edit-0.html'"
EDIT_SHA="$(sha256sum "$LEDGER" | cut -d' ' -f1)"
CALC_CODE="$(post_edit "$W/edit-0.html" calcular 'vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' 'vector_mostrado=')"
check "edición HTTP: Calcular responde 200 con el puntaje y no escribe" "[ '$CALC_CODE' = 200 ] && grep -q '9.8' '$W/edit.out' && [ \"\$(sha256sum '$LEDGER' | cut -d' ' -f1)\" = '$EDIT_SHA' ]"
BAD_CWE="$(post_edit "$W/edit-0.html" guardar 'cwe=CWE-x')"
check "edición HTTP: un CWE inválido es 422 y no escribe" "[ '$BAD_CWE' = 422 ] && [ \"\$(sha256sum '$LEDGER' | cut -d' ' -f1)\" = '$EDIT_SHA' ]"
SAVE_CODE="$(post_edit "$W/edit-0.html" guardar 'impacto=Impacto editado por la web' 'cwe=CWE-79')"
check "edición HTTP: guardar responde 303 y el ledger trae impacto y CWE" "[ '$SAVE_CODE' = 303 ] && grep -q 'Impacto editado por la web' '$LEDGER' && grep -q 'CWE-79' '$LEDGER'"
check "edición HTTP: el mismo formulario enviado otra vez es 409 y no escribe" "[ \"\$(post_edit '$W/edit-0.html' guardar 'impacto=otro')\" = 409 ] && ! grep -q '\"impact\": \"otro\"' '$LEDGER'"
curl -fsS "${URL}w/demo-ws/f/2?editar=1" > "$W/edit-1.html"
python3 "$FINDINGS" set --ledger "$LEDGER" --id F-S2 --artifact loot/otro.txt >/dev/null
check "edición HTTP: tras un findings.py set la huella vieja da 409 con 'Ahora en el ledger'" "[ \"\$(post_edit '$W/edit-1.html' guardar 'impacto=pisado')\" = 409 ] && grep -q 'Ahora en el ledger' '$W/edit.out' && ! grep -q 'pisado' '$LEDGER'"
check "edición HTTP: GET a la ruta de edición es 404" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' '$EDIT')\" = 404 ]"
COMMENT="${URL}w/demo-ws/f/2/comentario"
post_comment() { # post_comment <accion> [campo=valor ...]
  local args=(); local action="$1"; shift
  for kv in "$@"; do args+=(--data-urlencode "$kv"); done
  curl -s -o "$W/comment.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode "accion=$action" "${args[@]}" "$COMMENT"
}
curl -fsS "${URL}w/demo-ws/f/2" > "$W/comment-0.html"
ADD_CODE="$(post_comment agregar 'texto=nota del operador' "nuevo=$(form_value "$W/comment-0.html" 'action="/w/demo-ws/f/2/comentario"' nuevo)" "ficha=$(form_value "$W/comment-0.html" 'action="/w/demo-ws/f/2/comentario"' ficha)")"
check "comentario HTTP: agregar responde 303 y aparece en la página y en la CLI" "[ '$ADD_CODE' = 303 ] && curl -fsS '${URL}w/demo-ws/f/2' | grep -c 'nota del operador' && python3 '$FINDINGS' comment list --ledger '$LEDGER' | grep -c 'nota del operador'"
check "comentario HTTP: reenviar el mismo formulario escribe una sola vez" "[ \"\$(post_comment agregar 'texto=nota del operador' \"nuevo=\$(form_value '$W/comment-0.html' 'action=\"/w/demo-ws/f/2/comentario\"' nuevo)\" \"ficha=\$(form_value '$W/comment-0.html' 'action=\"/w/demo-ws/f/2/comentario\"' ficha)\")\" = 303 ] && [ \"\$(grep -c 'nota del operador' '$W/root/engagements/demo-ws/.gekko-web/comentarios.jsonl')\" = 1 ]"
check "comentario HTTP: una ficha falsa es 403 y no escribe" "[ \"\$(post_comment agregar 'texto=forjado' 'nuevo=0123456789abcdef' 'ficha=x')\" = 403 ] && ! grep -q forjado '$W/root/engagements/demo-ws/.gekko-web/comentarios.jsonl'"
check "comentario: el archivo es 0600 y está cubierto por .gitignore" "[ \"\$(stat -c %a '$W/root/engagements/demo-ws/.gekko-web/comentarios.jsonl')\" = 600 ] && git -C '$REPO' check-ignore -q engagements/demo-ws/.gekko-web/comentarios.jsonl"
check "comentario: el reporte no lleva el texto del comentario" "! curl -fsS '${URL}w/demo-ws/reporte?idioma=es' | grep -c 'nota del operador' && ! python3 '$FINDINGS' render --ledger '$LEDGER' --all | grep -c 'nota del operador'"

# Tres rondas: diez filas distintas se guardan a la vez que diez altas al mismo ledger.
BASE="$(wc -l < "$LEDGER")"  # filas del fixture, sin fijar el número aquí
round_ok() {
  python3 - "$LEDGER" "$1" "$BASE" <<'PY'
import json, sys
from pathlib import Path
rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
rounds = int(sys.argv[2]) + 1
raise SystemExit(0 if len(rows) == int(sys.argv[3]) + 20 * rounds
                 and sum(str(row.get("title", "")).startswith("concurrent-") for row in rows) == 10 * rounds
                 and sum(row.get("status") == "triaged" for row in rows) == 1 + 10 * rounds else 1)
PY
}
for round in 0 1 2; do
  first=$((BASE + 1 + round * 10))
  PIDS=()
  for i in $(seq 0 9); do
    python3 "$REPO/.claude/tools/findings.py" add --ledger "$LEDGER" --title "parallel-$round-$i" \
      --severity low --status hypothesis --target fixture --command 'fixture' --artifact '' --output 'fixture' >/dev/null
  done
  for i in $(seq 0 9); do
    line=$((first + i))
    curl -fsS "${URL}w/demo-ws/f/$line" > "$W/form-$line.html"
    seen="$(report_hex_field "$W/form-$line.html" '/estado"' visto)"
    ticket="$(report_hex_field "$W/form-$line.html" '/estado"' ficha)"
    if [ $((i % 2)) -eq 1 ]; then
      (curl -s -o "$W/parallel-$line.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
        --data-urlencode 'estado=triaged' --data-urlencode 'corroboracion=' --data-urlencode 'bloqueo=' \
        --data-urlencode "visto=$seen" --data-urlencode "ficha=$ticket" "${URL}w/demo-ws/f/$line/estado" > "$W/parallel-$line.code"; \
       python3 "$REPO/.claude/tools/findings.py" add --ledger "$LEDGER" --title "concurrent-$round-$i" \
         --severity low --status hypothesis --target fixture --command fixture --artifact '' --output fixture >/dev/null) &
      PIDS+=("$!")
    else
      (curl -s -o "$W/parallel-$line.out" -w '%{http_code}' -X POST \
        --data-urlencode 'estado=triaged' --data-urlencode 'corroboracion=' --data-urlencode 'bloqueo=' \
        --data-urlencode "visto=$seen" --data-urlencode "ficha=$ticket" "${URL}w/demo-ws/f/$line/estado" > "$W/parallel-$line.code"; \
       python3 "$REPO/.claude/tools/findings.py" add --ledger "$LEDGER" --title "concurrent-$round-$i" \
         --severity low --status hypothesis --target fixture --command fixture --artifact '' --output fixture >/dev/null) &
      PIDS+=("$!")
    fi
  done
  for pid in "${PIDS[@]}"; do wait "$pid"; done
  check "concurrencia ronda $round: 10 estados y 10 altas sin pérdida" "python3 '$REPO/.claude/tools/findings.py' list --ledger '$LEDGER' >/dev/null && round_ok '$round' && [ \$(grep -l '^303$' '$W'/parallel-*.code | wc -l) -ge $(((round + 1) * 10)) ]"
done
# Spec 019a (T21): diez ediciones, diez comentarios web, diez comentarios por CLI y diez altas a la vez, tres rondas.
COMMENTS="$W/root/engagements/demo-ws/.gekko-web/comentarios.jsonl"
for round in 0 1 2; do
  first=$(($(wc -l < "$LEDGER") + 1))
  for i in $(seq 0 9); do
    python3 "$FINDINGS" add --ledger "$LEDGER" --title "edit-$round-$i" --severity low --status hypothesis --target fixture --command fixture --artifact '' --output fixture >/dev/null
  done
  PIDS=()
  for i in $(seq 0 9); do
    line=$((first + i))
    curl -fsS "${URL}w/demo-ws/f/$line?editar=1" > "$W/t21-edit-$line.html"
    curl -fsS "${URL}w/demo-ws/f/$line" > "$W/t21-page-$line.html"
    fid="$(python3 -c 'from pathlib import Path; import json,sys; print(json.loads(Path(sys.argv[1]).read_text().splitlines()[int(sys.argv[2]) - 1])["id"])' "$LEDGER" "$line")"
    (curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'accion=guardar' --data-urlencode "impacto=impacto $round-$i" \
       --data-urlencode "visto=$(form_value "$W/t21-edit-$line.html" 'class="edit-form"' visto)" --data-urlencode "ficha=$(form_value "$W/t21-edit-$line.html" 'class="edit-form"' ficha)" \
       "${URL}w/demo-ws/f/$line/editar" > "$W/t21-$line.edit"
     curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'accion=agregar' --data-urlencode "texto=web $round-$i" \
       --data-urlencode "nuevo=$(form_value "$W/t21-page-$line.html" 'action="/w/demo-ws/f/'$line'/comentario"' nuevo)" --data-urlencode "ficha=$(form_value "$W/t21-page-$line.html" 'action="/w/demo-ws/f/'$line'/comentario"' ficha)" \
       "${URL}w/demo-ws/f/$line/comentario" > "$W/t21-$line.comment") &
    PIDS+=("$!")
    (python3 "$FINDINGS" comment add --ledger "$LEDGER" --id "$fid" --text "cli $round-$i" > "$W/t21-$line.cli"; echo $? >> "$W/t21-$line.cli"
     python3 "$FINDINGS" add --ledger "$LEDGER" --title "t21-extra-$round-$i" --severity low --status hypothesis --target fixture --command fixture --artifact '' --output fixture >/dev/null) &
    PIDS+=("$!")
  done
  for pid in "${PIDS[@]}"; do wait "$pid"; done
  check "T21 ronda $round: 10 ediciones, 10 comentarios web y 10 por CLI sin pérdida; list y comment list salen 0" "[ \$(cat '$W'/t21-*.edit | grep -c '^303$') -ge $(((round + 1) * 10)) ] && [ \$(cat '$W'/t21-*.comment | grep -c '^303$') -ge $(((round + 1) * 10)) ] && [ \$(grep -c 'impacto $round-' '$LEDGER') = 10 ] && [ \$(grep -c '\"text\":\"web $round-' '$COMMENTS') = 10 ] && [ \$(grep -c '\"text\":\"cli $round-' '$COMMENTS') = 10 ] && python3 '$FINDINGS' list --ledger '$LEDGER' >/dev/null && python3 '$FINDINGS' comment list --ledger '$LEDGER' >/dev/null"
done
# Spec 019b (T41): borradores, reporte Ejecutivo/Técnico, seis descargas y barra plegable por HTTP.
DRAFTS="$W/root/engagements/demo-ws/.gekko-web/borradores"
post_draft() { # post_draft <tipo> <accion> [campo=valor ...]: POST firmado con la huella y la ficha de la página actual; imprime el código HTTP
  local tipo="$1" action="$2"; shift 2
  local args=()
  for kv in "$@"; do args+=(--data-urlencode "$kv"); done
  curl -fsS "${URL}w/demo-ws/reporte?tipo=$tipo&idioma=es" > "$W/draft-page.html"
  curl -s -o "$W/draft.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode "tipo=$tipo" --data-urlencode 'idioma=es' --data-urlencode "accion=$action" \
    --data-urlencode "visto=$(form_value "$W/draft-page.html" 'action="/w/demo-ws/reporte/borrador"' visto)" --data-urlencode "ficha=$(form_value "$W/draft-page.html" 'action="/w/demo-ws/reporte/borrador"' ficha)" "${args[@]}" "${URL}w/demo-ws/reporte/borrador"
}
LEDGER_BEFORE_DRAFT="$(sha256sum "$LEDGER" | cut -d' ' -f1)"
check "borrador HTTP: previsualizar responde 200 con lo enviado y no escribe" "[ \"\$(post_draft tecnico previsualizar 'resumen=RESUMEN-PREVIEW')\" = 200 ] && grep -q RESUMEN-PREVIEW '$W/draft.out' && [ ! -e '$DRAFTS/tecnico.json' ]"
check "borrador HTTP: guardar un Técnico y un Ejecutivo responde 303" "[ \"\$(post_draft tecnico guardar 'titulo=Informe técnico' 'cliente=cliente-demo' 'resumen=Resumen técnico' 'metodologia=Método' 'recomendaciones=Parchear')\" = 303 ] && [ \"\$(post_draft ejecutivo guardar 'titulo=Informe ejecutivo' 'resumen=Resumen ejecutivo' 'recomendaciones=Priorizar')\" = 303 ]"
check "borrador: archivos 0600 en carpeta 0700, cubiertos por .gitignore; el ledger no cambió" "[ \"\$(stat -c %a '$DRAFTS/tecnico.json')\" = 600 ] && [ \"\$(stat -c %a '$DRAFTS')\" = 700 ] && git -C '$REPO' check-ignore -q engagements/demo-ws/.gekko-web/borradores/tecnico.json && [ \"\$(sha256sum '$LEDGER' | cut -d' ' -f1)\" = '$LEDGER_BEFORE_DRAFT' ]"
for tipo in tecnico ejecutivo; do
  curl -fsS "${URL}w/demo-ws/reporte?tipo=$tipo&idioma=es" > "$W/rep-$tipo.html"
  L_SHA="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-$tipo.html")"
  D_SHA="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-$tipo.html")"
  M_SHA="$(sed -n 's/.*Markdown SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-$tipo.html")"
  H_SHA="$(sed -n 's/.*HTML SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-$tipo.html")"
  Q="tipo=$tipo&idioma=es&ledger=$L_SHA&borrador=$D_SHA"
  check "descargas $tipo: Markdown, HTML y vista de impresión existen y los hashes de la página coinciden" "curl -fsS '${URL}w/demo-ws/reporte.md?$Q' -o '$W/$tipo.md' && curl -fsS '${URL}w/demo-ws/reporte.html?$Q' -o '$W/$tipo.html' && curl -fsS '${URL}w/demo-ws/reporte.imprimir?$Q' -o '$W/$tipo.print.html' && cmp '$W/$tipo.html' '$W/$tipo.print.html' && [ \"\$(sha256sum '$W/$tipo.print.html' | cut -d' ' -f1)\" = '$H_SHA' ] && [ \"\$(sha256sum '$W/$tipo.md' | cut -d' ' -f1)\" = '$M_SHA' ] && [ \"\$(sha256sum '$W/$tipo.html' | cut -d' ' -f1)\" = '$H_SHA' ] && [ \"\$(sha256sum '$DRAFTS/$tipo.json' | cut -d' ' -f1)\" = '$D_SHA' ]"
  check "descargas $tipo: el .md es byte a byte findings.py render --tipo --borrador" "python3 '$FINDINGS' render --ledger '$LEDGER' --tipo $tipo --borrador '$DRAFTS/$tipo.json' --lang es > '$W/$tipo-cli.md' && cmp '$W/$tipo.md' '$W/$tipo-cli.md'"
done
check "descargas: el Ejecutivo no lleva evidencia, comandos ni corroboración" "! grep -qi 'independent fixture signal' '$W/ejecutivo.md' '$W/ejecutivo.html'"
check "descargas: el HTML lleva el logo como data: y la CSP img-src data:" "grep -q 'url(data:image/png;base64,' '$W/ejecutivo.html' && grep -q 'img-src data:' '$W/ejecutivo.html' && ! grep -q '<script' '$W/ejecutivo.html'"
check "borrador HTTP: guardar con la huella vieja es 409 y un enlace viejo de descarga es 409 sin archivo" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'tipo=tecnico' --data-urlencode 'accion=guardar' --data-urlencode 'visto=ninguno' --data-urlencode \"ficha=\$(form_value '$W/draft-page.html' 'action=\"/w/demo-ws/reporte/borrador\"' ficha)\" '${URL}w/demo-ws/reporte/borrador')\" != 303 ] && [ \"\$(post_draft tecnico guardar 'titulo=Cambiado' 'resumen=Otro')\" = 303 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL}w/demo-ws/reporte.md?tipo=tecnico&idioma=es&ledger=$L_SHA&borrador=$D_SHA')\" = 409 ]"
# Spec 028 (T7): orden y papel por HTTP real. Recomendaciones primero y Carta, guardados por el formulario; el .md es el de la CLI, el .html y la
# vista de impresión traen un solo @page{size:letter;} con el hash de su <style> en la <meta> y en la cabecera, y sin orden ni papel (Ejecutivo) todo sigue como antes.
check "spec 028 HTTP: guardar con orden y papel=carta responde 303 y el borrador guarda las dos claves" "[ \"\$(post_draft tecnico guardar 'resumen=Resumen técnico' 'recomendaciones=Parchear ya' 'orden=recomendaciones' 'orden=resumen' 'orden=alcance' 'orden=metodologia' 'orden=limitaciones' 'orden=hallazgos' 'papel=carta')\" = 303 ] && python3 -c \"from pathlib import Path; import json,sys; d=json.loads(Path(sys.argv[1]).read_text()); sys.exit(0 if d.get('orden')==['recomendaciones','resumen','alcance','metodologia','limitaciones','hallazgos'] and d.get('papel')=='carta' else 1)\" '$DRAFTS/tecnico.json'"
curl -fsS "${URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/rep-orden.html"
O_L="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-orden.html")"
O_D="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-orden.html")"
O_H="$(sed -n 's/.*HTML SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/rep-orden.html")"
OQ="tipo=tecnico&idioma=es&ledger=$O_L&borrador=$O_D"
check "spec 028 HTTP: la página lleva las filas en el orden guardado y «Vista previa · Carta»" "[ \"\$(grep -o 'id=\"fila-[a-z0-9-]*\"' '$W/rep-orden.html' | head -1)\" = 'id=\"fila-recomendaciones\"' ] && grep -c 'Vista previa · Carta' '$W/rep-orden.html'"
check "spec 028 HTTP: .md == findings.py render --tipo --borrador y la primera sección es Recomendaciones" "curl -fsS '${URL}w/demo-ws/reporte.md?$OQ' -o '$W/orden.md' && python3 '$FINDINGS' render --ledger '$LEDGER' --tipo tecnico --borrador '$DRAFTS/tecnico.json' --lang es > '$W/orden-cli.md' && cmp '$W/orden.md' '$W/orden-cli.md' && grep -c '^## 01 Recomendaciones' '$W/orden.md'"
check "spec 028 HTTP: .html e .imprimir con Carta: un solo @page{size:letter;}, el hash del <style> en la <meta> y en la cabecera, el hash de la página" "curl -fsS '${URL}w/demo-ws/reporte.html?$OQ' -o '$W/orden.html' && curl -fsS -D '$W/orden-headers' '${URL}w/demo-ws/reporte.imprimir?$OQ' -o '$W/orden.print.html' && cmp '$W/orden.html' '$W/orden.print.html' && [ \"\$(grep -o '@page{size:letter;' '$W/orden.html' | wc -l)\" = 1 ] && [ \"\$(grep -c 'size:A4' '$W/orden.html')\" = 0 ] && [ \"\$(sha256sum '$W/orden.html' | cut -d' ' -f1)\" = '$O_H' ] && python3 -c \"from pathlib import Path; import re,sys,hashlib,base64; h=Path(sys.argv[1]).read_text(); style=re.search(r'<style>(.*?)</style>',h,re.S)[1]; b=base64.b64encode(hashlib.sha256(style.encode()).digest()).decode(); sys.exit(0 if 'sha256-'+b in h and 'sha256-'+b in Path(sys.argv[2]).read_text() else 1)\" '$W/orden.html' '$W/orden-headers'"
check "spec 028 HTTP: el Ejecutivo guardado sin orden ni papel sigue en A4 y sin las claves nuevas" "! grep -c 'orden\\|papel' '$DRAFTS/ejecutivo.json' && curl -fsS '${URL}w/demo-ws/reporte?tipo=ejecutivo&idioma=es' > '$W/rep-a4.html' && grep -c 'Vista previa · A4' '$W/rep-a4.html' && curl -fsS \"\${URL}w/demo-ws/reporte.html?tipo=ejecutivo&idioma=es&ledger=\$L_SHA&borrador=\$(sed -n 's/.*Borrador SHA-256: <code>\\([0-9a-f]*\\)<\\/code>.*/\\1/p' '$W/rep-a4.html')\" | grep -c '@page{size:A4;'"
BAR_CODE="$(curl -s -o /dev/null -D "$W/bar-headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data 'barra=plegada&volver=/w/demo-ws/reporte' "${URL}barra")"
check "barra HTTP: POST /barra pone la cookie y las páginas traen la clase" "[ '$BAR_CODE' = 303 ] && grep -qi 'Set-Cookie: gekko_barra=plegada' '$W/bar-headers' && grep -qi 'Location: /w/demo-ws/reporte' '$W/bar-headers' && curl -fsS -H 'Cookie: gekko_barra=plegada' '$URL' -o '$W/bar-page.html' && grep -q '<html lang=\"es\" class=\"barra-plegada\"' '$W/bar-page.html' && curl -fsS '$URL' -o '$W/bar-open.html' && ! grep -q 'class=\"barra-plegada\"' '$W/bar-open.html'"

# Adjuntos (spec 023a) por HTTP real: subir, aislar, adjuntar/quitar, 413, borrar y cabeceras de la imagen
mkdir -p "$W/root/engagements/gal-a" "$W/root/engagements/gal-b"
echo "10.0.0.5" > "$W/root/engagements/gal-a/scope.txt"; cp "$W/root/engagements/gal-a/scope.txt" "$W/root/engagements/gal-b/scope.txt"
printf '%s\n' '{"id":"F-1","title":"con capturas","severity":"low","status":"triaged","target":"x"}' '{"id":"F-2","title":"otro","severity":"low","status":"triaged","target":"x"}' > "$W/root/engagements/gal-a/findings.jsonl"
printf '%s\n' '{"id":"F-1","title":"b","severity":"low","status":"triaged","target":"x"}' > "$W/root/engagements/gal-b/findings.jsonl"
python3 - "$W" "$REPO/.claude/tools" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
import findings_fixtures as findings
Path(sys.argv[1] + "/a.png").write_bytes(findings.selftest_png(7, 7))
Path(sys.argv[1] + "/b.png").write_bytes(findings.selftest_png(8, 8))
Path(sys.argv[1] + "/c.jpg").write_bytes(findings.selftest_jpeg(9, 9))
PY
GAL="$W/root/engagements/gal-a"
SHA_A="$(sha256sum "$W/a.png" | cut -d' ' -f1)"; SHA_B="$(sha256sum "$W/b.png" | cut -d' ' -f1)"; SHA_C="$(sha256sum "$W/c.jpg" | cut -d' ' -f1)"
curl -fsS "${URL}w/gal-a/galeria" > "$W/gal-0.html"
GAL_TICKET="$(form_value "$W/gal-0.html" 'action="/w/gal-a/galeria"' ficha)"
UP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' --form-string "ficha=$GAL_TICKET" -F "archivo=@$W/a.png;filename=../../scope.txt" -F "archivo=@$W/c.jpg" "${URL}w/gal-a/galeria")"
check "W-1 Adjuntos: subir PNG y JPEG da 303 y guarda los bytes bajo su sha256 sin usar el filename" "[ '$UP_CODE' = 303 ] && [ \"\$(sha256sum '$GAL/evidencia/$SHA_A.png' | cut -d' ' -f1)\" = '$SHA_A' ] && [ \"\$(sha256sum '$GAL/evidencia/$SHA_C.jpg' | cut -d' ' -f1)\" = '$SHA_C' ] && [ \"\$(cat '$GAL/scope.txt')\" = 10.0.0.5 ] && curl -fsS '${URL}w/gal-a/galeria' | grep -c '$SHA_A'"
check "W-2 Adjuntos: la imagen de un workspace da 404 en otro" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL}w/gal-b/galeria/$SHA_A.png')\" = 404 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL}w/gal-a/galeria/$SHA_A.png')\" = 200 ]"
curl -fsS "${URL}w/gal-a/f/1" > "$W/gal-state.html"
G_SEEN="$(form_value "$W/gal-state.html" 'action="/w/gal-a/f/1/estado"' visto)"; G_TICKET="$(form_value "$W/gal-state.html" 'action="/w/gal-a/f/1/estado"' ficha)"
ATT_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' --form-string estado=triaged --form-string corroboracion= --form-string bloqueo= --form-string "visto=$G_SEEN" --form-string "ficha=$G_TICKET" --form-string "elegir=$SHA_A" -F "archivo=@$W/b.png" "${URL}w/gal-a/f/1/estado")"
check "W-3 Adjuntos: elegir de la galería y subir a la vez adjunta las dos al hallazgo" "[ '$ATT_CODE' = 303 ] && python3 -c \"import json,sys; r=json.loads(sys.stdin.readline()); sys.exit(0 if [x['sha256'] for x in r['evidence']['screenshots']]==['$SHA_A','$SHA_B'] else 1)\" < '$GAL/findings.jsonl' && [ -f '$GAL/evidencia/$SHA_B.png' ]"
curl -fsS "${URL}w/gal-a/f/1" > "$W/gal-state2.html"
G_SEEN="$(form_value "$W/gal-state2.html" 'action="/w/gal-a/f/1/estado"' visto)"; G_TICKET="$(form_value "$W/gal-state2.html" 'action="/w/gal-a/f/1/estado"' ficha)"
RM_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' --form-string estado=triaged --form-string corroboracion= --form-string bloqueo= --form-string "visto=$G_SEEN" --form-string "ficha=$G_TICKET" --form-string "quitar-$SHA_A=1" "${URL}w/gal-a/f/1/estado")"
check "W-3 Adjuntos: quitar saca la captura del hallazgo y deja el archivo en la galería" "[ '$RM_CODE' = 303 ] && python3 -c \"import json,sys; r=json.loads(sys.stdin.readline()); sys.exit(0 if [x['sha256'] for x in r['evidence']['screenshots']]==['$SHA_B'] else 1)\" < '$GAL/findings.jsonl' && [ -f '$GAL/evidencia/$SHA_A.png' ]"
BEFORE_413="$(sha256sum "$GAL/findings.jsonl" | cut -d' ' -f1)"
OVER=21037057
STATE_413="$(head -c $OVER /dev/zero | curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: multipart/form-data; boundary=x' -H "Content-Length: $OVER" --data-binary @- "${URL}w/gal-a/f/1/estado")"
GAL_413="$(head -c $OVER /dev/zero | curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: multipart/form-data; boundary=x' -H "Content-Length: $OVER" --data-binary @- "${URL}w/gal-a/galeria")"
URL_413="$(head -c 70000 /dev/zero | tr '\0' x | curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @- "${URL}w/gal-a/f/1/estado")"
check "W-6 Adjuntos: Content-Length sobre el tope da 413 en estado multipart, galería multipart y estado urlencoded, sin escribir" "[ '$STATE_413' = 413 ] && [ '$GAL_413' = 413 ] && [ '$URL_413' = 413 ] && [ \"\$(sha256sum '$GAL/findings.jsonl' | cut -d' ' -f1)\" = '$BEFORE_413' ]"
curl -sS -D "$W/img-headers" -o "$W/img-body" "${URL}w/gal-a/galeria/$SHA_C.jpg"
NOT_FOUND_CODE="$(curl -s -D "$W/img404-headers" -o "$W/img404-body" -w '%{http_code}' "${URL}w/gal-a/galeria/$(printf 'f%.0s' $(seq 64)).png")"
HEAD_CODE="$(curl -s -o /dev/null -I -w '%{http_code}' "${URL}w/gal-a/galeria/$SHA_C.jpg")"
check "W-8 Adjuntos: la imagen trae sus cabeceras exactas, es la subida y HEAD da 405" "cmp '$W/img-body' '$W/c.jpg' && grep -qi '^Content-Type: image/jpeg' '$W/img-headers' && grep -qi '^X-Content-Type-Options: nosniff' '$W/img-headers' && grep -qi \"^Content-Security-Policy: default-src 'none'; sandbox\" '$W/img-headers' && grep -qi '^Cross-Origin-Resource-Policy: same-origin' '$W/img-headers' && grep -qi '^Cache-Control: no-store' '$W/img-headers' && [ '$HEAD_CODE' = 405 ]"
check "W-8 Adjuntos: un hash ausente da el 404 fijo sin imagen" "[ '$NOT_FOUND_CODE' = 404 ] && ! grep -qi '^Content-Type: image' '$W/img404-headers'"
curl -fsS "${URL}w/gal-a/galeria" > "$W/gal-1.html"
DEL_URL_PATH="$(python3 -c 'from pathlib import Path; import re,sys; print(re.search(r"action=\"(/w/gal-a/galeria/%s\.png/borrar)\"" % sys.argv[2], Path(sys.argv[1]).read_text())[1])' "$W/gal-1.html" "$SHA_A")"
DEL_TICKET="$(form_value "$W/gal-1.html" "action=\"$DEL_URL_PATH\"" ficha)"; DEL_STAMP="$(form_value "$W/gal-1.html" "action=\"$DEL_URL_PATH\"" huella)"
NO_BOX="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode "ficha=$DEL_TICKET" --data-urlencode "huella=$DEL_STAMP" "${URL}${DEL_URL_PATH#/}")"
DEL_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode "ficha=$DEL_TICKET" --data-urlencode "huella=$DEL_STAMP" --data-urlencode confirmar=1 "${URL}${DEL_URL_PATH#/}")"
check "W-7 Adjuntos: borrar exige la casilla; con ella da 303, quita el archivo y la ruta da 404" "[ '$NO_BOX' = 422 ] && [ '$DEL_CODE' = 303 ] && [ ! -e '$GAL/evidencia/$SHA_A.png' ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL}w/gal-a/galeria/$SHA_A.png')\" = 404 ]"

kill -INT "$SERVE_PID" 2>/dev/null
check "serve: SIGINT lo termina" "poll '! kill -0 $SERVE_PID'"
SERVE_PID=""
check "serve: el puerto queda libre" "! curl -s -o /dev/null --max-time 2 '$URL'"

# Spec 021 T11: same code in an isolated tree, an extra template, and a second server.
TEMPLATE_CODE="$W/code"
mkdir -p "$TEMPLATE_CODE"
cp "$REPO/.claude/tools/findings.py" "$REPO/.claude/tools/findings_web.py" "$REPO/.claude/tools/findings_fixtures.py" \
  "$REPO/.claude/tools/sanitize_target_content.py" "$TEMPLATE_CODE/"
cp -R "$REPO/.claude/tools/findings_pkg" "$REPO/.claude/tools/findings_web_pkg" "$TEMPLATE_CODE/"
cp -R "$REPO/.claude/tools/report-templates" "$TEMPLATE_CODE/report-templates"
check "copia aislada: ningún .py de findings_pkg/findings_web_pkg falta en TEMPLATE_CODE" \
  "python3 -I -c 'from pathlib import Path; import sys; src, dst = Path(sys.argv[1]), Path(sys.argv[2]); miss = [f\"{p}/{f.name}\" for p in (\"findings_pkg\",\"findings_web_pkg\") for f in sorted((src/p).glob(\"*.py\")) if not (dst/p/f.name).is_file()]; assert not miss, miss' '$REPO/.claude/tools' '$TEMPLATE_CODE'"
python3 -I -c 'from pathlib import Path; import json,sys; sys.path.insert(0,sys.argv[1]); from findings_fixtures import SELFTEST_TEMPLATE; Path(sys.argv[2]).write_text(json.dumps(SELFTEST_TEMPLATE,ensure_ascii=False), encoding="utf-8")' \
  "$TEMPLATE_CODE" "$TEMPLATE_CODE/report-templates/prueba.json"
cp "$TEMPLATE_CODE/report-templates/prueba.json" "$W/prueba-original.json"
cp "$TEMPLATE_CODE/report-templates/prueba.json" "$TEMPLATE_CODE/report-templates/invalida.json"
python3 -I -c 'from pathlib import Path; import json,sys; p=Path(sys.argv[1]); d=json.loads(p.read_text(encoding="utf-8")); d["etiqueta"]="<script>x</script>&\""; p.write_text(json.dumps(d,ensure_ascii=False), encoding="utf-8")' \
  "$TEMPLATE_CODE/report-templates/invalida.json"
cp "$TEMPLATE_CODE/report-templates/prueba.json" "$TEMPLATE_CODE/report-templates/a\"b.json"
cp "$TEMPLATE_CODE/report-templates/prueba.json" "$TEMPLATE_CODE/report-templates/ñ.json"
TEMPLATE_ROOT="$W/template-root"
mkdir -p "$TEMPLATE_ROOT/engagements/demo-ws"
cp "$W/root/engagements/demo-ws/scope.txt" "$W/root/engagements/demo-ws/findings.jsonl" "$TEMPLATE_ROOT/engagements/demo-ws/"
TEMPLATE_LEDGER="$TEMPLATE_ROOT/engagements/demo-ws/findings.jsonl"
TEMPLATE_PORT="$(report_test_free_port)"
if [ -z "$TEMPLATE_PORT" ]; then
  echo "BLOCKED: copied-template HTTP checks require a loopback port; this sandbox denied the bind" >&2
  exit 1
fi
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-TEMPLATE_PORT" --tools "$TEMPLATE_CODE" serve --root "$TEMPLATE_ROOT" --port "$TEMPLATE_PORT" > "$W/template-serve.out" 2> "$W/template-serve.err" &
TEMPLATE_SERVE_PID=$!
poll "[ -s '$W/template-serve.out' ]"
TEMPLATE_URL="$(head -n1 "$W/template-serve.out")"
check "T11 serve: la copia responde en su puerto efímero" "[ '$TEMPLATE_URL' = 'http://127.0.0.1:$TEMPLATE_PORT/' ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' '$TEMPLATE_URL')\" = 200 ]"

template_selector() { # file → ordered names and the aria-current selection from the selector links
  python3 - "$1" <<'PY'
import re,sys
from pathlib import Path
page=Path(sys.argv[1]).read_text(encoding="utf-8").split('id="config"',1)[1].split('<span>Idioma',1)[0]
links=re.findall(r'<a href="/w/demo-ws/reporte\?tipo=([^&"]+)[^"]*"([^>]*)>([^<]+)</a>',page)  # hotfix 061: enlaces absolutos a /reporte (un ?tipo= relativo daría 404 tras un POST de preview en /reporte/borrador)
selected=next((name for name,attrs,_label in links if 'aria-current="true"' in attrs),"")
print(",".join(name for name,_attrs,_label in links)+"|"+selected)
PY
}
template_field() { # file label → code value in the report provenance
  python3 - "$1" "$2" <<'PY'
import re,sys
from pathlib import Path
page=Path(sys.argv[1]).read_text(encoding="utf-8")
match=re.search(re.escape(sys.argv[2])+r': <code>([^<]+)</code>',page)
print(match.group(1) if match else "")
PY
}
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte" > "$W/template-default.html"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=prueba&idioma=es" > "$W/template-prueba-page.html"
DEFAULT_SELECTOR="$(template_selector "$W/template-default.html")"
PRUEBA_SELECTOR="$(template_selector "$W/template-prueba-page.html")"
check "T11 AC3: selector ordena Técnico, Ejecutivo, Prueba y Técnico es el default" "[ '$DEFAULT_SELECTOR' = 'tecnico,ejecutivo,prueba|tecnico' ] && [ '$PRUEBA_SELECTOR' = 'tecnico,ejecutivo,prueba|prueba' ]"
check "T11 AC3: los enlaces del selector conservan aria-current" "grep -q 'href=\"/w/demo-ws/reporte?tipo=tecnico[^\"]*\" aria-current=\"true\">Técnico</a>' '$W/template-default.html' && grep -q 'href=\"/w/demo-ws/reporte?tipo=prueba[^\"]*\" aria-current=\"true\">Prueba</a>' '$W/template-prueba-page.html'"
PRUEBA_PAGE_LEDGER="$(template_field "$W/template-prueba-page.html" 'Ledger SHA-256')"
PRUEBA_PAGE_TEMPLATE="$(template_field "$W/template-prueba-page.html" 'Plantilla SHA-256')"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte.html?tipo=prueba&idioma=es&ledger=$PRUEBA_PAGE_LEDGER&borrador=ninguno&plantilla=$PRUEBA_PAGE_TEMPLATE" > "$W/template-prueba-download.html"
check "T11 AC4: el acento de prueba llega a preview y HTML" "grep -q 'class=\"preview sheet doc acento acento-azul p-a4\"' '$W/template-prueba-page.html' && grep -q 'class=\"doc acento acento-azul\"' '$W/template-prueba-download.html'"

template_tree_sha() {
  python3 - "$1" <<'PY'
import hashlib,os,sys
from pathlib import Path
root=os.path.abspath(sys.argv[1]); digest=hashlib.sha256()
for base,dirs,files in os.walk(root,followlinks=False):
    dirs.sort(); files.sort()
    for name in dirs+files:
        path=os.path.join(base,name); rel=os.path.relpath(path,root).encode()
        digest.update(rel+b"\0")
        if os.path.islink(path): digest.update(b"L"+os.readlink(path).encode())
        elif os.path.isfile(path): digest.update(b"F"+hashlib.sha256(Path(path).read_bytes()).digest())
        else: digest.update(b"D")
print(digest.hexdigest())
PY
}
check "T11 AC5: la plantilla hostil se rechaza y el aviso nombra archivo y clave" "grep -q 'invalida.json' '$W/template-default.html' && grep -q 'etiqueta' '$W/template-default.html' && [ '$(template_selector "$W/template-default.html")' = 'tecnico,ejecutivo,prueba|tecnico' ]"
curl -fsS --get --data-urlencode 'tipo=desconocido' "${TEMPLATE_URL}w/demo-ws/reporte" > "$W/template-unknown-page.html"
UNKNOWN_DOWNLOAD="$(curl -s -o "$W/template-unknown.out" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte.md?tipo=desconocido")"
BAD_TREE_BEFORE="$(template_tree_sha "$TEMPLATE_ROOT/engagements/demo-ws")"
INVALID_POST="$(curl -s -o "$W/template-invalid-post.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'tipo=invalida' --data-urlencode 'accion=guardar' --data-urlencode 'visto=ninguno' "${TEMPLATE_URL}w/demo-ws/reporte/borrador")"
BAD_TREE_AFTER="$(template_tree_sha "$TEMPLATE_ROOT/engagements/demo-ws")"
check "T11 AC5: tipo inválido cae al default, descarga 404 y POST 400 sin cambiar el workspace" "[ '$(template_selector "$W/template-unknown-page.html")' = 'tecnico,ejecutivo,prueba|tecnico' ] && [ '$UNKNOWN_DOWNLOAD' = 404 ] && [ '$INVALID_POST' = 400 ] && [ '$BAD_TREE_BEFORE' = '$BAD_TREE_AFTER' ]"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte" > "$W/template-invalid-names.html"
check "T11 AC6: nombres con comilla o Unicode se rechazan con su nombre" "grep -q 'a&quot;b.json' '$W/template-invalid-names.html' && grep -q 'ñ.json' '$W/template-invalid-names.html' && [ '$(template_selector "$W/template-invalid-names.html")' = 'tecnico,ejecutivo,prueba|tecnico' ]"
DOTDOT_PAGE="$(curl -s -o "$W/template-dotdot-page.html" -w '%{http_code}' --get --data-urlencode 'tipo=../x' "${TEMPLATE_URL}w/demo-ws/reporte")"
DOTDOT_DOWNLOAD="$(curl -s -o "$W/template-dotdot.out" -w '%{http_code}' --get --data-urlencode 'tipo=../x' "${TEMPLATE_URL}w/demo-ws/reporte.md")"
JSON_SUFFIX_DOWNLOAD="$(curl -s -o "$W/template-suffix.out" -w '%{http_code}' --get --data-urlencode 'tipo=tecnico.json' "${TEMPLATE_URL}w/demo-ws/reporte.md")"
check "T11 AC6: tipo con ruta o sufijo JSON no abre archivos" "[ '$DOTDOT_PAGE' = 200 ] && [ '$(template_selector "$W/template-dotdot-page.html")' = 'tecnico,ejecutivo,prueba|tecnico' ] && [ '$DOTDOT_DOWNLOAD' = 404 ] && [ '$JSON_SUFFIX_DOWNLOAD' = 404 ]"
cp "$TEMPLATE_CODE/report-templates/tecnico.json" "$W/tecnico-original.json"
printf '{' > "$TEMPLATE_CODE/report-templates/tecnico.json"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte" > "$W/template-broken-builtin.html"
check "T11 AC5: Técnico roto se avisa sin vista previa" "grep -q 'tecnico.json' '$W/template-broken-builtin.html' && ! grep -q 'class=\"paper\"' '$W/template-broken-builtin.html'"
cp "$W/tecnico-original.json" "$TEMPLATE_CODE/report-templates/tecnico.json"

for tipo in tecnico ejecutivo prueba; do
  for lang in es en; do
    curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=$tipo&idioma=$lang" > "$W/template-$tipo-$lang-page.html"
    TP_SHA="$(template_field "$W/template-$tipo-$lang-page.html" 'Plantilla SHA-256')"
    TL_SHA="$(template_field "$W/template-$tipo-$lang-page.html" 'Ledger SHA-256')"
    TD_SHA="$(template_field "$W/template-$tipo-$lang-page.html" 'Borrador SHA-256')"
    TM_SHA="$(template_field "$W/template-$tipo-$lang-page.html" 'Markdown SHA-256')"
    TH_SHA="$(template_field "$W/template-$tipo-$lang-page.html" 'HTML SHA-256')"
    T_FILE_SHA="$(sha256sum "$TEMPLATE_CODE/report-templates/$tipo.json" | cut -d' ' -f1)"
    T_LEDGER_SHA="$(sha256sum "$TEMPLATE_LEDGER" | cut -d' ' -f1)"
    T_QUERY="tipo=$tipo&idioma=$lang&ledger=$TL_SHA&borrador=$TD_SHA&plantilla=$TP_SHA"
    T_MD_CODE="$(curl -s -D "$W/template-$tipo-$lang.md.headers" -o "$W/template-$tipo-$lang.md" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte.md?$T_QUERY")"
    T_HTML_CODE="$(curl -s -D "$W/template-$tipo-$lang.html.headers" -o "$W/template-$tipo-$lang.html" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte.html?$T_QUERY")"
    T_PRINT_CODE="$(curl -s -D "$W/template-$tipo-$lang.print.headers" -o "$W/template-$tipo-$lang.print.html" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte.imprimir?$T_QUERY")"
    T_MD_SHA="$(sha256sum "$W/template-$tipo-$lang.md" | cut -d' ' -f1)"
    T_HTML_SHA="$(sha256sum "$W/template-$tipo-$lang.html" | cut -d' ' -f1)"
    T_PRINT_SHA="$(sha256sum "$W/template-$tipo-$lang.print.html" | cut -d' ' -f1)"
    python3 -I "$TEMPLATE_CODE/findings.py" render --ledger "$TEMPLATE_LEDGER" --tipo "$tipo" --lang "$lang" --workspace demo-ws > "$W/template-$tipo-$lang.cli.md"
    check "T11 AC3/AC10: $tipo/$lang tres formatos, nombre y hashes de Procedencia" "[ '$TP_SHA' = '$T_FILE_SHA' ] && [ '$TL_SHA' = '$T_LEDGER_SHA' ] && [ '$TD_SHA' = ninguno ] && [ '$T_MD_CODE' = 200 ] && [ '$T_HTML_CODE' = 200 ] && [ '$T_PRINT_CODE' = 200 ] && [ '$TM_SHA' = '$T_MD_SHA' ] && [ '$TH_SHA' = '$T_HTML_SHA' ] && [ '$T_PRINT_SHA' = '$T_HTML_SHA' ] && cmp '$W/template-$tipo-$lang.md' '$W/template-$tipo-$lang.cli.md' && grep -qi 'Content-Disposition: attachment; filename=\"demo-ws-reporte-$tipo-$lang.md\"' '$W/template-$tipo-$lang.md.headers' && grep -qi 'Content-Disposition: attachment; filename=\"demo-ws-reporte-$tipo-$lang.html\"' '$W/template-$tipo-$lang.html.headers' && ! grep -qi '^Content-Disposition:' '$W/template-$tipo-$lang.print.headers' && cmp '$W/template-$tipo-$lang.html' '$W/template-$tipo-$lang.print.html'"
  done
done

curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=prueba&idioma=es" > "$W/template-stale-page.html"
STALE_LEDGER="$(template_field "$W/template-stale-page.html" 'Ledger SHA-256')"
STALE_DRAFT="$(template_field "$W/template-stale-page.html" 'Borrador SHA-256')"
STALE_TEMPLATE="$(template_field "$W/template-stale-page.html" 'Plantilla SHA-256')"
cp "$TEMPLATE_CODE/report-templates/prueba.json" "$W/prueba-before-stale.json"
python3 -I -c 'from pathlib import Path; import json,sys; p=Path(sys.argv[1]); d=json.loads(p.read_text(encoding="utf-8")); d["textos"]["es"]["titulo"]="Texto actualizado"; p.write_text(json.dumps(d,ensure_ascii=False), encoding="utf-8")' "$TEMPLATE_CODE/report-templates/prueba.json"
STALE_CODE="$(curl -s -D "$W/template-stale.headers" -o "$W/template-stale.out" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte.md?tipo=prueba&idioma=es&ledger=$STALE_LEDGER&borrador=$STALE_DRAFT&plantilla=$STALE_TEMPLATE")"
check "T11 AC10: una plantilla reescrita rechaza la huella vieja sin archivo" "[ '$STALE_CODE' = 409 ] && ! grep -qi '^Content-Disposition:' '$W/template-stale.headers' && ! grep -q '# ' '$W/template-stale.out'"
cp "$W/prueba-before-stale.json" "$TEMPLATE_CODE/report-templates/prueba.json"

curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=prueba&idioma=es" > "$W/template-prueba-form.html"
PRUEBA_SEEN="$(form_value "$W/template-prueba-form.html" 'action="/w/demo-ws/reporte/borrador"' visto)"
PRUEBA_TICKET="$(form_value "$W/template-prueba-form.html" 'action="/w/demo-ws/reporte/borrador"' ficha)"
PRUEBA_DRAFT="$TEMPLATE_ROOT/engagements/demo-ws/.gekko-web/borradores/prueba.json"
PRUEBA_ANTES="$( [ -e "$PRUEBA_DRAFT" ] && sha256sum "$PRUEBA_DRAFT" | cut -d' ' -f1 || echo inexistente )"
PRUEBA_POST="$(curl -s -o "$W/template-prueba-post.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode 'tipo=prueba' --data-urlencode 'idioma=es' --data-urlencode 'accion=guardar' \
  --data-urlencode 'resumen=T10-PRUEBA-DRAFT' --data-urlencode 'metodologia=IGNORAR-CAMPO' \
  --data-urlencode "visto=$PRUEBA_SEEN" --data-urlencode "ficha=$PRUEBA_TICKET" "${TEMPLATE_URL}w/demo-ws/reporte/borrador")"
PRUEBA_ENTRE="$( [ -e "$PRUEBA_DRAFT" ] && sha256sum "$PRUEBA_DRAFT" | cut -d' ' -f1 || echo inexistente )"
PRUEBA_POST2="$(curl -s -o "$W/template-prueba-post2.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode 'tipo=prueba' --data-urlencode 'idioma=es' --data-urlencode 'accion=guardar' \
  --data-urlencode 'resumen=T10-PRUEBA-DRAFT' \
  --data-urlencode "visto=$PRUEBA_SEEN" --data-urlencode "ficha=$PRUEBA_TICKET" "${TEMPLATE_URL}w/demo-ws/reporte/borrador")"
check "T11 AC11: el borrador prueba sólo guarda campos ofrecidos" "[ '$PRUEBA_POST' = 409 ] && grep -q 'IGNORAR-CAMPO' '$W/template-prueba-post.out' && grep -q 'ya no tiene un campo en el que escribiste' '$W/template-prueba-post.out' && [ '$PRUEBA_ENTRE' = '$PRUEBA_ANTES' ] && [ '$PRUEBA_POST2' = 303 ] && python3 -c 'from pathlib import Path; import json,sys; d=json.loads(Path(sys.argv[1]).read_text()); raise SystemExit(0 if set(d)=={\"resumen\",\"idioma\",\"plantilla_fijada\"} and d[\"idioma\"]==\"es\" and d[\"resumen\"]==\"T10-PRUEBA-DRAFT\" and len(d[\"plantilla_fijada\"])==64 and set(d[\"plantilla_fijada\"])<=set(\"0123456789abcdef\") else 1)' '$PRUEBA_DRAFT'"  # spec 063b (P-10 ★, línea 5 de «Nunca»): texto en un campo que la plantilla no tiene da 409 sin escribir ni fijar, con el texto dibujado; sin ese campo, el 303 y el borrador con su idioma
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/template-tech-form.html"
TECH_SEEN="$(form_value "$W/template-tech-form.html" 'action="/w/demo-ws/reporte/borrador"' visto)"
TECH_TICKET="$(form_value "$W/template-tech-form.html" 'action="/w/demo-ws/reporte/borrador"' ficha)"
PRUEBA_DRAFT_SHA="$(sha256sum "$PRUEBA_DRAFT" | cut -d' ' -f1)"
CROSS_TICKET_CODE="$(curl -s -o "$W/template-cross-ticket.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode 'tipo=prueba' --data-urlencode 'idioma=es' --data-urlencode 'accion=guardar' \
  --data-urlencode 'resumen=NO-GUARDAR' --data-urlencode "visto=$TECH_SEEN" --data-urlencode "ficha=$TECH_TICKET" "${TEMPLATE_URL}w/demo-ws/reporte/borrador")"
mv "$TEMPLATE_CODE/report-templates/prueba.json" "$W/prueba-removed.json"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=prueba&idioma=es" > "$W/template-prueba-removed.html"
PRUEBA_DRAFT_SHA_AFTER_REMOVE="$(sha256sum "$PRUEBA_DRAFT" | cut -d' ' -f1)"
mv "$W/prueba-removed.json" "$TEMPLATE_CODE/report-templates/prueba.json"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=prueba&idioma=es" > "$W/template-prueba-returned.html"
check "T11 AC11: ficha de Técnico no vale en Prueba y su borrador persiste al quitar/reponer plantilla" "[ '$CROSS_TICKET_CODE' = 403 ] && [ '$PRUEBA_DRAFT_SHA' = '$PRUEBA_DRAFT_SHA_AFTER_REMOVE' ] && grep -q 'T10-PRUEBA-DRAFT' '$W/template-prueba-returned.html'"

# Spec 027 T1 (antes 021 T12h): `marca` en una plantilla JSON ya no existe; un marcas/ plantado no cambia nada.
# El recorrido de marca por HTTP vuelve en T6 desde la biblioteca (POST /marcas).
mkdir -p "$TEMPLATE_CODE/report-templates/marcas"
python3 -I -c '
import copy,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from findings_fixtures import SELFTEST_MARCA,selftest_png
code,templates,marks,work=map(Path,sys.argv[1:])
png=selftest_png(1,1,chunks=((b"tEXt",b"T12H-PNG-CANARY"),))
data=copy.deepcopy(SELFTEST_MARCA)
data["etiqueta"]="Marca prueba"
data["marca"]={"nombre":"Empresa Ficticia & Asociados","logo":"marca-prueba","pie":{"es":"Pie ficticio","en":"Fictional test use"},"color":"#2B5D8C"}
(templates/"marca-prueba.json").write_text(json.dumps(data,ensure_ascii=False),encoding="utf-8")
broken=copy.deepcopy(SELFTEST_MARCA)
broken["etiqueta"]="Marca rota"
broken["marca"]={"nombre":"Rota","logo":"../x"}
(templates/"marca-rota.json").write_text(json.dumps(broken,ensure_ascii=False),encoding="utf-8")
(marks/"marca-prueba.png").write_bytes(png)
' "$TEMPLATE_CODE" "$TEMPLATE_CODE/report-templates" "$TEMPLATE_CODE/report-templates/marcas" "$W"
check "T12h fixtures: plantillas con marca y un marcas/ plantado sólo en la copia temporal" "test -f '$TEMPLATE_CODE/report-templates/marca-prueba.json' && test -f '$TEMPLATE_CODE/report-templates/marca-rota.json' && grep -aFq T12H-PNG-CANARY '$TEMPLATE_CODE/report-templates/marcas/marca-prueba.png'"
TECH_PAGE_CODE="$(curl -s -o "$W/marca-tecnico-page.html" -D "$W/marca-tecnico-page.headers" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es")"
TECH_LEDGER="$(template_field "$W/marca-tecnico-page.html" 'Ledger SHA-256')"
TECH_DRAFT="$(template_field "$W/marca-tecnico-page.html" 'Borrador SHA-256')"
TECH_TEMPLATE="$(template_field "$W/marca-tecnico-page.html" 'Plantilla SHA-256')"
TECH_QUERY="tipo=tecnico&idioma=es&ledger=$TECH_LEDGER&borrador=$TECH_DRAFT&plantilla=$TECH_TEMPLATE"
TECH_HTML_CODE="$(curl -s -o "$W/marca-tecnico.html" -D "$W/marca-tecnico.html.headers" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte.html?$TECH_QUERY")"
BRAND_TYPE_CODE="$(curl -s -o "$W/marca-prueba-page.html" -w '%{http_code}' "${TEMPLATE_URL}w/demo-ws/reporte?tipo=marca-prueba&idioma=es")"
check "T12h AC11: marca en la plantilla = clave desconocida que nombra archivo y raíz.marca; Técnico sigue con su logo por defecto" "[ '$TECH_PAGE_CODE' = 200 ] && [ '$TECH_HTML_CODE' = 200 ] && grep -q 'marca-prueba.json' '$W/marca-tecnico-page.html' && grep -q 'marca-rota.json' '$W/marca-tecnico-page.html' && grep -q 'raíz.marca' '$W/marca-tecnico-page.html' && grep -q 'clave desconocida' '$W/marca-tecnico-page.html' && ! grep -q 'class=\"dmarca\"' '$W/marca-tecnico-page.html' && ! grep -aq 'Empresa Ficticia' '$W/marca-tecnico.html'"
cat > "$W/verify-brand.py" <<'PY_VERIFY_BRAND'
import base64,re,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from findings_web import BRAND_PNG
_,code,tech_html,planted_png=sys.argv
tech=Path(tech_html).read_text(encoding="utf-8")
found=re.findall(r"<style>(.*?)</style>",tech,re.S)
if len(found)!=1: raise SystemExit("tecnico HTML style count")
if "url(data:image/png;base64,"+BRAND_PNG["horizontal-claro"]+")" not in found[0]: raise SystemExit("tecnico HTML missing default logo")
if base64.b64encode(Path(planted_png).read_bytes()).decode() in tech or b"T12H-PNG-CANARY" in tech.encode(): raise SystemExit("tecnico HTML leaked the planted marcas/ logo")
print("planted marcas/ and marca-in-template change no output OK")
PY_VERIFY_BRAND
python3 -I "$W/verify-brand.py" "$TEMPLATE_CODE" "$W/marca-tecnico.html" "$TEMPLATE_CODE/report-templates/marcas/marca-prueba.png"
BRAND_VERIFY_CODE=$?
check "T12h AC11: un marcas/ plantado no cambia ninguna salida de Técnico (logo por defecto, sin el plantado ni su canario)" "[ '$BRAND_VERIFY_CODE' = 0 ]"
check "T12h AC11: la plantilla con marca no se ofrece como tipo (sin su marca ni su canario en la página)" "! grep -aq 'T12H-PNG-CANARY' '$W/marca-prueba-page.html' && ! grep -aq 'class=\"dmarca\"' '$W/marca-prueba-page.html'"
# Spec 027 T6, reescrito por D10 en T12 (AC1, AC3, AC4, AC7, AC9, AC10, AC17): la biblioteca por HTTP real. Subir dos marcas por POST /w/<ws>/reporte/marca (PNG y JPEG con canarios),
# elegirlas por borrador, verificar las tres salidas, pin viejo = cambiar el archivo de marca en disco, borrar, /marcas = 404, y el logo del cliente subido y quitado.
GIT_BEFORE_027="$(git -C "$REPO" status --porcelain 2>/dev/null)"
LIB="$XDG_CONFIG_HOME/gekko/marcas"
DEMO_WS="$TEMPLATE_ROOT/engagements/demo-ws"
python3 -I -c '
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from findings_fixtures import selftest_png,selftest_jpeg
w=Path(sys.argv[2])
(w/"brand-a.png").write_bytes(selftest_png(1,1,chunks=((b"tEXt",b"T6-PNG-CANARY"),)))
(w/"brand-b.jpg").write_bytes(selftest_jpeg(1,1,segmentos=((0xe1,b"T6-JPEG-CANARY"),)))
(w/"client.png").write_bytes(selftest_png(1,1,chunks=((b"tEXt",b"T6-CLIENT-CANARY"),)))
(w/"not-image.txt").write_text("no soy una imagen")
' "$TEMPLATE_CODE" "$W"
cat > "$W/verify-brand-027.py" <<'PY_VERIFY_027'
import base64,hashlib,json,re,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from findings_web import BRAND_PNG
_,code,html_file,print_file,md_file,brand_file,planted,mime,pie,color,canary=sys.argv
page,printed,md=(Path(p).read_text(encoding="utf-8") for p in (html_file,print_file,md_file))
brand=json.loads(Path(brand_file).read_text(encoding="utf-8"))
logo=base64.b64decode(brand["logo"])
fail=lambda why:sys.exit("verify-brand-027: "+why)
if canary.encode() in logo or canary in page+printed+md: fail("canary in the stored logo or in an output")
if page!=printed: fail(".html and .imprimir differ")
styles=re.findall(r"<style>(.*?)</style>",page,re.S)
if len(styles)!=1: fail("style count")
if "url(data:"+mime+";base64,"+brand["logo"]+")" not in styles[0]: fail("clean logo not in the signed CSS")
if BRAND_PNG["horizontal-claro"] in page: fail("default logo still in the page")
if "acento-marca" in page or "--al:#7a3e9d" in page or "--al:#2b5d8c" in page: fail("brand colour or accent reached the output (spec 027 D7)")
foot=re.search(r'<tfoot class="print-foot"><tr><td>(.*?)</td></tr></tfoot>',page,re.S)
if not foot or pie in page or color in page or brand["nombre"].replace("&","&amp;") in foot[1]: fail("footer is the classification only (spec 027 D7)")
digest=base64.b64encode(hashlib.sha256(styles[0].encode()).digest()).decode()
if "sha256-"+digest not in page.replace("&#x27;",""): fail("CSP style hash")
for control in ("<input","<form","<label","Marca del emisor","Dato del cliente","Logo por defecto"):
    if control in page: fail("control in the deliverable: "+control)
if base64.b64encode(Path(planted).read_bytes()).decode() in page or b"T12H-PNG-CANARY" in page.encode(): fail("planted marcas/ logo leaked")
if "gekko" in md.casefold() or "gekko" in re.sub(r"data:image/[a-z]+;base64,[A-Za-z0-9+/=]+","",page).casefold(): fail("«gekko» in an output")
print("brand outputs OK")
PY_VERIFY_027
dl_link() { # dl_link <página> <ext>: el enlace de descarga de la página, con sus &amp; resueltos
  python3 - "$1" "$2" <<'PY'
import html,re,sys
from pathlib import Path
print(html.unescape(re.search(r'href="(/w/demo-ws/reporte\.%s\?[^"]+)"' % sys.argv[2], Path(sys.argv[1]).read_text(encoding="utf-8"))[1]))
PY
}
fetch_dl() { curl -s -o "$W/$1.$2" -D "$W/$1.$2.headers" -w '%{http_code}' "${TEMPLATE_URL}$(dl_link "$W/$3" "$2" | sed 's|^/||')"; }
choose_brand() { # choose_brand <id|""> <página de partida>: guarda la elección del workspace con el borrador y devuelve el código
  local seen ticket seen_brand
  seen="$(form_value "$W/$2" 'action="/w/demo-ws/reporte/borrador"' visto)"
  seen_brand="$(form_value "$W/$2" 'action="/w/demo-ws/reporte/borrador"' visto_marca)"
  ticket="$(form_value "$W/$2" 'action="/w/demo-ws/reporte/borrador"' ficha)"
  curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'tipo=tecnico' --data-urlencode 'idioma=es' \
    --data-urlencode 'accion=guardar' --data-urlencode "marca=$1" --data-urlencode "visto=$seen" --data-urlencode "visto_marca=$seen_brand" --data-urlencode "ficha=$ticket" "${TEMPLATE_URL}w/demo-ws/reporte/borrador"
}
MARCA_URL="${TEMPLATE_URL}w/demo-ws/reporte/marca"
MARCA_FORM='class="id-up" method="post" action="/w/demo-ws/reporte/marca"'
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/lib-0.html"
GET_MARCAS="$(curl -s -o /dev/null -w '%{http_code}' "${TEMPLATE_URL}marcas")"; GET_MARCAS_Q="$(curl -s -o /dev/null -w '%{http_code}' "${TEMPLATE_URL}marcas?accion=borrar&volver=/")"
POST_MARCAS="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=subir "${TEMPLATE_URL}marcas")"; GET_NEW_ROUTE="$(curl -s -o /dev/null -w '%{http_code}' "$MARCA_URL")"
check "T6 AC4/AC17: la sección «Identidad del reporte» (bloque del emisor) con la biblioteca ausente lleva el formulario de subir con los ganchos, no crea la biblioteca de marcas, y /marcas ya no existe (GET 404, POST 405, la ruta nueva por GET 404)" "grep -q 'id=\"id-emisor\"' '$W/lib-0.html' && grep -q 'data-max-archivos=\"1\"' '$W/lib-0.html' && grep -q 'data-guard' '$W/lib-0.html' && ! grep -q '/marcas\|Administrar marcas' '$W/lib-0.html' && [ \"\$(ls -A \"$XDG_CONFIG_HOME/gekko\")\" = plantillas-fijadas ] && [ '$GET_MARCAS' = 404 ] && [ '$GET_MARCAS_Q' = 404 ] && [ '$POST_MARCAS' = 405 ] && [ '$GET_NEW_ROUTE' = 404 ]"  # spec 063a: gekko/ ya puede traer el almacén de copias fijadas; la biblioteca de marcas no debe existir
CREATE_TICKET="$(form_value "$W/lib-0.html" "$MARCA_FORM" ficha)"
create_brand() { # create_brand <archivo> <mime> <nombre> <pie_es (obsoleto: no se envía)> <color (obsoleto: no se envía)> [ficha]
  curl -s -o "$W/create.out" -D "$W/create.headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=subir -F visto=ninguno -F tipo=tecnico -F idioma=es -F "ficha=${6:-$CREATE_TICKET}" \
    -F "nombre=$3" -F "archivo=@$1;type=$2" "$MARCA_URL"
}
BAD_TICKET_CODE="$(create_brand "$W/brand-a.png" image/png 'X' 'p' '#2B5D8C' 0000000000000000000000000000000000000000000000000000000000000000)"
NOT_IMAGE_CODE="$(create_brand "$W/not-image.txt" image/png 'X' 'p' '#2B5D8C')"
LOW_CONTRAST_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=subir -F visto=ninguno -F tipo=tecnico -F idioma=es -F "ficha=$CREATE_TICKET" -F nombre=X -F 'pie_es=p' -F 'color=#2B5D8C' -F "archivo=@$W/brand-a.png;type=image/png" "$MARCA_URL")"
check "T6 AC3/AC2: crear con ficha falsa da 403; un archivo que no es imagen o un pie y un color (campos de la 021) dan 422; la biblioteca de marcas sigue sin existir" "[ '$BAD_TICKET_CODE' = 403 ] && [ '$NOT_IMAGE_CODE' = 422 ] && [ '$LOW_CONTRAST_CODE' = 422 ] && [ \"\$(ls -A \"$XDG_CONFIG_HOME/gekko\")\" = plantillas-fijadas ]"
A_CODE="$(create_brand "$W/brand-a.png" image/png 'Empresa Ficticia & Asociados' 'Pie ficticio' '#2B5D8C')"
BRAND_A="$(ls "$LIB" 2>/dev/null | sed -n 's/^\([0-9a-f]\{16\}\)\.json$/\1/p' | head -n1)"
check "T6 AC1/AC4: subir por la ruta nueva con un PNG con canario tEXt da 303, un <id>.json 0600 en carpetas 0700, sólo nombre y logo (sin pie ni color) y el logo sin canario" "[ '$A_CODE' = 303 ] && [ -n '$BRAND_A' ] && [ \"\$(stat -c %a '$LIB/$BRAND_A.json')\" = 600 ] && [ \"\$(stat -c %a '$LIB')\" = 700 ] && [ \"\$(stat -c %a '$XDG_CONFIG_HOME/gekko')\" = 700 ] && ! grep -q '\"color\"\\|\"pie\"' '$LIB/$BRAND_A.json' && ! grep -aq T6-PNG-CANARY '$LIB/$BRAND_A.json' && python3 -I -c 'from pathlib import Path; import base64,json,sys; raise SystemExit(1 if b\"T6-PNG-CANARY\" in base64.b64decode(json.loads(Path(sys.argv[1]).read_text())[\"logo\"]) else 0)' '$LIB/$BRAND_A.json'"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/lib-1.html"
CREATE_TICKET="$(form_value "$W/lib-1.html" "$MARCA_FORM" ficha)"
B_CODE="$(create_brand "$W/brand-b.jpg" image/jpeg 'Segunda Marca' 'Pie dos' '#7A3E9D')"
BRAND_B="$(ls "$LIB" | sed -n 's/^\([0-9a-f]\{16\}\)\.json$/\1/p' | grep -v "$BRAND_A" | head -n1)"
check "T6 AC1: subir un JPEG con canario COM da 303 y su logo guardado no lo trae" "[ '$B_CODE' = 303 ] && [ -n '$BRAND_B' ] && ! grep -aq T6-JPEG-CANARY '$LIB/$BRAND_B.json' && python3 -I -c 'from pathlib import Path; import base64,json,sys; raise SystemExit(1 if b\"T6-JPEG-CANARY\" in base64.b64decode(json.loads(Path(sys.argv[1]).read_text())[\"logo\"]) else 0)' '$LIB/$BRAND_B.json'"
# elegir A por el borrador de demo-ws y bajar las tres salidas
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-0.html"
CHOOSE_A="$(choose_brand "$BRAND_A" brand-page-0.html)"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-a.html"
check "T6 AC5: «Cambiar» lista las dos marcas como botones de #borrador y «Quitar», con A pulsada tras guardar el borrador (4 imágenes de marca: la hoja, el recuadro del emisor y las dos miniaturas de la lista); ni radios ni fieldset de marca" "[ '$CHOOSE_A' = 303 ] && [ \"\$(grep -o 'form=\"borrador\" type=\"submit\" name=\"elegir\"' '$W/brand-page-a.html' | wc -l)\" = 3 ] && grep -q 'name=\"elegir\" value=\"$BRAND_A\" formaction=\"[^\"]*\" aria-pressed=\"true\"' '$W/brand-page-a.html' && ! grep -q 'type=\"radio\"\|<fieldset\|Administrar marcas' '$W/brand-page-a.html' && [ \"\$(cat '$DEMO_WS/.gekko-web/marca-elegida')\" = '$BRAND_A' ] && [ \"\$(grep -o '<img class=\"dmarca\"' '$W/brand-page-a.html' | wc -l)\" = 4 ]"
A_HTML="$(fetch_dl brand-a html brand-page-a.html)"; A_PRINT="$(fetch_dl brand-a imprimir brand-page-a.html)"; A_MD="$(fetch_dl brand-a md brand-page-a.html)"
mv "$W/brand-a.imprimir" "$W/brand-a.print.html"
python3 -I "$W/verify-brand-027.py" "$TEMPLATE_CODE" "$W/brand-a.html" "$W/brand-a.print.html" "$W/brand-a.md" "$LIB/$BRAND_A.json" "$TEMPLATE_CODE/report-templates/marcas/marca-prueba.png" image/png 'Pie ficticio' '#2b5d8c' T6-PNG-CANARY
BRAND_A_VERIFY=$?
check "T6 AC6/AC7/AC10: con A elegida las tres salidas dan 200, llevan su logo limpio en el CSS firmado, el pie sólo con la clasificación, sin acento de marca y con su nombre en el .md, sin controles, sin canario, sin el marcas/ plantado y sin «gekko»" "[ '$A_HTML' = 200 ] && [ '$A_PRINT' = 200 ] && [ '$A_MD' = 200 ] && [ '$BRAND_A_VERIFY' = 0 ] && grep -qi 'Content-Disposition: attachment' '$W/brand-a.html.headers' && grep -q 'Empresa Ficticia' '$W/brand-a.md'"
# AC6 (enm. D6): la marca es del workspace: B guardada desde Ejecutivo la muestra también Técnico; después se vuelve a A para seguir
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=ejecutivo&idioma=es" > "$W/brand-page-exec.html"
EXEC_SEEN="$(form_value "$W/brand-page-exec.html" 'action="/w/demo-ws/reporte/borrador"' visto)"
EXEC_TICKET="$(form_value "$W/brand-page-exec.html" 'action="/w/demo-ws/reporte/borrador"' ficha)"
EXEC_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'tipo=ejecutivo' --data-urlencode 'idioma=es' --data-urlencode 'accion=guardar' --data-urlencode "marca=$BRAND_B" --data-urlencode "visto=$EXEC_SEEN" --data-urlencode "visto_marca=$(form_value "$W/brand-page-exec.html" 'action="/w/demo-ws/reporte/borrador"' visto_marca)" --data-urlencode "ficha=$EXEC_TICKET" "${TEMPLATE_URL}w/demo-ws/reporte/borrador")"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=ejecutivo&idioma=es" > "$W/brand-page-b.html"
B_HTML_URL="${TEMPLATE_URL}$(dl_link "$W/brand-page-b.html" html | sed 's|^/||')"
B_HTML_CODE="$(curl -s -o "$W/brand-b.html" -w '%{http_code}' "$B_HTML_URL")"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-b-tec.html"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-b2.html"
BACK_TO_A="$(choose_brand "$BRAND_A" brand-page-b2.html)"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-a.html"
check "T6 AC6: B elegida desde el reporte Ejecutivo da sólo su logo JPEG (sin pie ni color) y ni el logo ni el nombre de A, y el reporte Técnico del workspace la muestra pulsada (una marca por workspace)" "[ '$EXEC_CODE' = 303 ] && [ '$BACK_TO_A' = 303 ] && grep -q 'name=\"elegir\" value=\"$BRAND_B\" formaction=\"[^\"]*\" aria-pressed=\"true\"' '$W/brand-page-b-tec.html' && [ '$B_HTML_CODE' = 200 ] && grep -q 'url(data:image/jpeg;base64,' '$W/brand-b.html' && ! grep -q 'Pie dos' '$W/brand-b.html' && ! grep -q -- '--al:#7a3e9d' '$W/brand-b.html' && ! grep -q 'Empresa Ficticia' '$W/brand-b.html' && ! grep -aq T6-JPEG-CANARY '$W/brand-b.html'"
# AC7: el pin de la descarga. Cambiar el archivo de la marca A en disco (como otra pestaña o a mano) invalida el enlace mostrado antes
A_OLD_LINK="$(dl_link "$W/brand-page-a.html" html)"
DEL_SEEN="$(form_value "$W/lib-1.html" "name=\"id\" value=\"$BRAND_A\"" visto)"
DEL_TICKET="$(form_value "$W/lib-1.html" "name=\"id\" value=\"$BRAND_A\"" ficha)"
python3 -I -c 'from pathlib import Path; import json,sys; p=Path(sys.argv[1]); d=json.loads(p.read_text()); d["nombre"]="Empresa Ficticia II"; p.write_text(json.dumps(d,ensure_ascii=False))' "$LIB/$BRAND_A.json"
STALE_PIN_CODE="$(curl -s -o "$W/stale-pin.out" -D "$W/stale-pin.headers" -w '%{http_code}' "${TEMPLATE_URL}${A_OLD_LINK#/}")"
STALE_DEL_CODE="$(curl -s -o "$W/stale-del.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=borrar -F confirmar=1 -F tipo=tecnico -F idioma=es -F "id=$BRAND_A" -F "visto=$DEL_SEEN" -F "ficha=$DEL_TICKET" "$MARCA_URL")"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-a2.html"
NEW_PIN_CODE="$(fetch_dl brand-a2 html brand-page-a2.html)"
check "T6 AC3/AC7: cambiado el archivo de la marca A en disco, el enlace de antes da 409 sin archivo; borrarla con la huella vieja da 409 y conserva el archivo; el enlace nuevo da 200" "[ '$STALE_PIN_CODE' = 409 ] && ! grep -qi '^Content-Disposition:' '$W/stale-pin.headers' && [ '$STALE_DEL_CODE' = 409 ] && [ -e '$LIB/$BRAND_A.json' ] && [ '$NEW_PIN_CODE' = 200 ] && grep -q 'Empresa Ficticia II' '$W/brand-a2.html'"
# AC8: borrar la marca elegida; el borrador conserva el id y las descargas dan 409
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/lib-2.html"
DEL_MARK="name=\"id\" value=\"$BRAND_A\""
NOBOX_CODE="$(curl -s -o "$W/nobox.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=borrar -F tipo=tecnico -F idioma=es -F "id=$BRAND_A" -F "visto=$(form_value "$W/lib-2.html" "$DEL_MARK" visto)" -F "ficha=$(form_value "$W/lib-2.html" "$DEL_MARK" ficha)" "$MARCA_URL")"
DEL_CODE_A="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=borrar -F confirmar=1 -F tipo=tecnico -F idioma=es -F "id=$BRAND_A" -F "visto=$(form_value "$W/lib-2.html" "$DEL_MARK" visto)" -F "ficha=$(form_value "$W/lib-2.html" "$DEL_MARK" ficha)" "$MARCA_URL")"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-gone.html"
# spec 029 T1: the page no longer draws download links it knows are 409 (Exportación bloqueada); the links shown before the delete are what must fail
# spec 029 T6: and they fail for the gone brand (its own body), not for any other pin
GONE_DL="$(for ext in md html imprimir; do curl -s -o "$W/gone-$ext.out" -w '%{http_code} ' "${TEMPLATE_URL}$(dl_link "$W/lib-2.html" $ext | sed 's|^/||')"; done)"
check "T6 AC8: borrar sin la casilla da 422 (dentro del bloque del emisor) y conserva el archivo; con ella da 303 y lo quita; la página dice que la marca elegida ya no existe, no dibuja descargas («Exportación bloqueada», spec 029) y los enlaces de antes dan 409" "[ '$NOBOX_CODE' = 422 ] && grep -q 'casilla de confirmación' '$W/nobox.out' && [ '$DEL_CODE_A' = 303 ] && [ ! -e '$LIB/$BRAND_A.json' ] && grep -q 'ya no existe' '$W/brand-page-gone.html' && grep -q 'Exportación bloqueada · la marca elegida no está disponible' '$W/brand-page-gone.html' && ! grep -q '<a data-descarga' '$W/brand-page-gone.html' && [ \"\$(cat '$DEMO_WS/.gekko-web/marca-elegida')\" = '$BRAND_A' ] && [ '$GONE_DL' = '409 409 409 ' ] && grep -q 'La marca elegida ya no existe' '$W/gone-md.out' && grep -q 'La marca elegida ya no existe' '$W/gone-html.out' && grep -q 'La marca elegida ya no existe' '$W/gone-imprimir.out'"
BACK_CODE="$(choose_brand "" brand-page-gone.html)"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/brand-page-back.html"
BACK_DL="$(fetch_dl brand-back html brand-page-back.html)"
check "T6 AC8: volver a «Logo por defecto» deja la elección del workspace vacía y la descarga vuelve a 200" "[ '$BACK_CODE' = 303 ] && [ -f '$DEMO_WS/.gekko-web/marca-elegida' ] && [ ! -s '$DEMO_WS/.gekko-web/marca-elegida' ] && [ '$BACK_DL' = 200 ]"
# AC9: el logo del cliente, subido y quitado
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/client-page-0.html"
CLIENT_HTML_BEFORE="$W/client-before.html"
curl -s -o "$CLIENT_HTML_BEFORE" "${TEMPLATE_URL}$(dl_link "$W/client-page-0.html" html | sed 's|^/||')"
LOGO_ACTION="${TEMPLATE_URL}w/demo-ws/reporte/logo-cliente"
UP_TICKET="$(form_value "$W/client-page-0.html" 'class="id-up" method="post" action="/w/demo-ws/reporte/logo-cliente"' ficha)"
UP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=subir -F tipo=tecnico -F idioma=es -F visto=ninguno -F "ficha=$UP_TICKET" -F "archivo=@$W/client.png;type=image/png" "$LOGO_ACTION")"
UP_FORGED="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: cross-site' -F accion=subir -F tipo=tecnico -F idioma=es -F visto=ninguno -F "ficha=$UP_TICKET" -F "archivo=@$W/client.png;type=image/png" "$LOGO_ACTION")"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/client-page-1.html"
CLIENT_HTML_CODE="$(fetch_dl client html client-page-1.html)"; CLIENT_PRINT_CODE="$(fetch_dl client imprimir client-page-1.html)"; CLIENT_MD_CODE="$(fetch_dl client md client-page-1.html)"
check "T6 AC9: subir el logo del cliente da 303 (cross-site da 403), guarda sólo la copia limpia en el workspace y no deja nada más en el árbol" "[ '$UP_CODE' = 303 ] && [ '$UP_FORGED' = 403 ] && [ -f '$DEMO_WS/.gekko-web/logo-cliente' ] && [ \"\$(stat -c %a '$DEMO_WS/.gekko-web/logo-cliente')\" = 600 ] && ! grep -aq T6-CLIENT-CANARY '$DEMO_WS/.gekko-web/logo-cliente' && [ \"\$(find '$TEMPLATE_ROOT' '$W/xdg' -name 'logo-cliente*' | wc -l)\" = 1 ]"
check "T6 AC9: la portada de la página (y el recuadro del bloque del cliente, dos en la página), el .html y el .imprimir llevan una sola <img class=dcliente> con el logo limpio y el .md ninguna" "[ '$CLIENT_HTML_CODE' = 200 ] && [ '$CLIENT_PRINT_CODE' = 200 ] && [ '$CLIENT_MD_CODE' = 200 ] && [ \"\$(grep -o '<img class=\"dcliente\"' '$W/client-page-1.html' | wc -l)\" = 2 ] && [ \"\$(grep -o '<img class=\"dcliente\"' '$W/client.html' | wc -l)\" = 1 ] && cmp -s '$W/client.html' '$W/client.imprimir' && ! grep -q dcliente '$W/client.md' && ! grep -aq T6-CLIENT-CANARY '$W/client.html' '$W/client-page-1.html'"
RM_TICKET="$(form_value "$W/client-page-1.html" 'name="accion" value="quitar"' ficha)"
RM_SEEN="$(form_value "$W/client-page-1.html" 'name="accion" value="quitar"' visto)"
RM_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F accion=quitar -F tipo=tecnico -F idioma=es -F "visto=$RM_SEEN" -F "ficha=$RM_TICKET" "$LOGO_ACTION")"
curl -fsS "${TEMPLATE_URL}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/client-page-2.html"
curl -s -o "$W/client-after.html" "${TEMPLATE_URL}$(dl_link "$W/client-page-2.html" html | sed 's|^/||')"
check "T6 AC9: quitar el logo da 303, borra el archivo y el .html vuelve a los bytes de antes" "[ '$RM_CODE' = 303 ] && [ ! -e '$DEMO_WS/.gekko-web/logo-cliente' ] && cmp -s '$CLIENT_HTML_BEFORE' '$W/client-after.html'"
# AC4: nada de esto toca el repo
GIT_AFTER_027="$(git -C "$REPO" status --porcelain 2>/dev/null)"
check "T6 AC4: subir, borrar y subir logo de cliente no cambian el git status del repo, y el XDG real no se tocó" "[ \"\$GIT_BEFORE_027\" = \"\$GIT_AFTER_027\" ] && [ ! -e '$W/home/.config/gekko' ] && [ -d '$XDG_CONFIG_HOME/gekko/marcas' ]"

kill -INT "$TEMPLATE_SERVE_PID" 2>/dev/null
check "T11 serve: se apaga sólo el PID numérico del servidor de plantillas" "poll '! kill -0 $TEMPLATE_SERVE_PID'"
TEMPLATE_SERVE_PID=""
check "T11 serve: el segundo puerto queda libre" "! curl -s -o /dev/null --max-time 2 '$TEMPLATE_URL'"

# prompts de los agentes que escriben en el ledger (AC25)
for prompt in .claude/agents/finding-analyzer.md .claude/agents/exploit-developer.md .pi/agents/finding-analyzer.md; do
  for word in --summary --impact --remediation --cvss --cvss-vector --cwe --cve "never guess"; do
    check "prompt $prompt nombra '$word'" "grep -q -e '$word' '$REPO/$prompt'"
  done
done
for prompt in .claude/agents/report-writer.md .pi/agents/report-writer.md .codex/agents/report-writer.toml; do
  check "prompt $prompt documents language, type and corroboration filter" "grep -q -- '--lang' '$REPO/$prompt' && grep -q -- '--tipo' '$REPO/$prompt' && grep -qi 'nonblank corroboration\|corroboration' '$REPO/$prompt' && grep -qi 'confirmed' '$REPO/$prompt'"
done

# spec 024: comentario con imagen subida con curl -F, script fijado sólo en el reporte, Remediado, report-writer y tope del CSS
python3 -I -c 'from pathlib import Path; import sys; sys.path.insert(0,sys.argv[1]); from findings_fixtures import selftest_png; Path(sys.argv[2]).write_bytes(selftest_png(7,7))' "$REPO/.claude/tools" "$W/comentario.png"
mkdir -p "$W/root24/engagements/demo-ws"
echo "10.0.0.5" > "$W/root24/engagements/demo-ws/scope.txt"
cat > "$W/root24/engagements/demo-ws/findings.jsonl" <<'JSON'
{"id":"F-S1","title":"open hypothesis","severity":"low","status":"hypothesis","target":"fixture-one"}
{"id":"F-S4","title":"confirmed to remediate","severity":"high","status":"confirmed","corroboration":"independent fixture signal","target":"fixture-four"}
JSON
LEDGER="$W/root24/engagements/demo-ws/findings.jsonl"
PORT24="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT24" serve --root "$W/root24" --port "$PORT24" > "$W/serve24.out" 2> "$W/serve24.err" &
SPEC24_PID=$!
poll "[ -s '$W/serve24.out' ]"
URL="$(head -n1 "$W/serve24.out")"
curl -fsS "${URL}w/demo-ws/f/2" > "$W/comment-form.html"
C_NUEVO="$(report_hex_field "$W/comment-form.html" '/comentario"' nuevo)"; C_FICHA="$(report_hex_field "$W/comment-form.html" '/comentario"' ficha)"
COMMENT_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' -F "archivo=@$W/comentario.png" \
  --form-string 'texto=captura de la nueva prueba' --form-string 'accion=agregar' --form-string "nuevo=$C_NUEVO" --form-string "ficha=$C_FICHA" "${URL}w/demo-ws/f/2/comentario")"
PNG_SHA="$(sha256sum "$W/comentario.png" | cut -d' ' -f1)"
check "spec 024 AC1: comentario con imagen subida por curl -F da 303 y guarda el mismo sha256" "[ '$COMMENT_CODE' = 303 ] && [ \"\$(sha256sum '$W/root24/engagements/demo-ws/evidencia/$PNG_SHA.png' | cut -d' ' -f1)\" = '$PNG_SHA' ] && curl -fsS '${URL}w/demo-ws/f/2' | grep -c 'alt=\"Captura 1\"'"
curl -fsS -D "$W/report-csp.headers" "${URL}w/demo-ws/reporte" -o "$W/report-csp.html"
curl -fsS -D "$W/list-csp.headers" "${URL}w/demo-ws/" -o /dev/null
curl -fsS -D "$W/index-csp.headers" "${URL}" -o /dev/null
curl -fsS -D "$W/detail-csp.headers" "${URL}w/demo-ws/f/2" -o /dev/null
MD_HREF="$(python3 -I -c 'from pathlib import Path; import html,re,sys; print(html.unescape(re.search(r"href=\"(/w/demo-ws/reporte\.md\?[^\"]+)\"", Path(sys.argv[1]).read_text())[1]))' "$W/report-csp.html")"
curl -fsS -D "$W/md-csp.headers" "${URL}${MD_HREF#/}" -o /dev/null
PAGE_JS_HASH="$(python3 -I -c 'import sys; sys.path.insert(0,sys.argv[1]); import findings_web; print(findings_web.PAGE_JS_HASH)' "$REPO/.claude/tools")"
check "spec 025 AC1: la CSP de la lista, el detalle y el reporte lleva script-src con el hash de PAGE_JS" "grep -qi \"^Content-Security-Policy:.*script-src 'sha256-$PAGE_JS_HASH'\" '$W/list-csp.headers' && grep -qi \"^Content-Security-Policy:.*script-src 'sha256-$PAGE_JS_HASH'\" '$W/detail-csp.headers' && grep -qi \"^Content-Security-Policy:.*script-src 'sha256-$PAGE_JS_HASH'\" '$W/report-csp.headers'"
check "spec 025 AC1: la lista, el detalle y el reporte traen un solo <script> y el índice ninguno" "[ \"\$(curl -fsS '${URL}w/demo-ws/' | grep -o '<script' | wc -l)\" = 1 ] && [ \"\$(curl -fsS '${URL}w/demo-ws/f/2' | grep -o '<script' | wc -l)\" = 1 ] && [ \"\$(grep -o '<script' '$W/report-csp.html' | wc -l)\" = 1 ] && ! curl -fsS '${URL}' | grep -c '<script'"
check "spec 025 AC2: ni el índice ni el .md llevan script-src" "! grep -qi 'script-src' '$W/index-csp.headers' && ! grep -qi 'script-src' '$W/md-csp.headers' && grep -qi '^Content-Disposition: attachment' '$W/md-csp.headers'"
# spec 064b T5 (reglas «Nunca» 12 y 5): la 025 deja de ser un «ninguna página lleva connect-src» y pasa a la forma nueva —
# el reporte, la CSP de la 063a MÁS su `connect-src` exacto (la ruta del fragmento, host literal y puerto del control de Host), y ninguna otra página lo lleva.
CSP_REPORTE_ESPERADA="$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import findings_web as fw; print(fw.VIEW_CSP_JS["report"] + "; connect-src http://127.0.0.1:" + sys.argv[2] + "/w/demo-ws/reporte/fragmento")' "$REPO/.claude/tools" "$PORT24")"
CSP_REPORTE_REAL="$(grep -i '^Content-Security-Policy:' "$W/report-csp.headers" | head -n1 | cut -d' ' -f2- | tr -d '\r\n')"
check "spec 025 AC1/AC2 (reglas 12 y 5, forma nueva de la 064b): el reporte trae la CSP exacta de la 063a más su connect-src del fragmento y el índice, la lista, el detalle y el .md ninguno" 'test "$CSP_REPORTE_REAL" = "$CSP_REPORTE_ESPERADA" && ! grep -qi connect-src "$W/index-csp.headers" "$W/list-csp.headers" "$W/detail-csp.headers" "$W/md-csp.headers"'
remediar() { # remediar <nota>: confirmed -> remediated sobre F-S4 (línea 2), imprime el código HTTP
  curl -fsS "${URL}w/demo-ws/f/2" > "$W/rem-form.html"
  local seen ficha; seen="$(report_hex_field "$W/rem-form.html" '/estado"' visto)"; ficha="$(report_hex_field "$W/rem-form.html" '/estado"' ficha)"
  curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'estado=remediated' --data-urlencode 'corroboracion=' \
    --data-urlencode 'bloqueo=' --data-urlencode "retest=$1" --data-urlencode "visto=$seen" --data-urlencode "ficha=$ficha" "${URL}w/demo-ws/f/2/estado"
}
REM_NONE="$(remediar '')"; REM_OK="$(remediar 'se repitió el payload tras el parche y devuelve 403')"
check "spec 024 AC9: confirmed -> remediated sin nota da 422 y con nota 303" "[ '$REM_NONE' = 422 ] && [ '$REM_OK' = 303 ] && grep -q '\"status\": \"remediated\"\|\"status\":\"remediated\"' '$LEDGER'"
check "spec 024 AC9: la lista filtra por remediado y muestra la insignia" "curl -fsS '${URL}w/demo-ws/?status=remediated' | grep -c 'st-remediated'"
for prompt in .claude/agents/report-writer.md .pi/agents/report-writer.md .codex/agents/report-writer.toml; do
  check "spec 024 AC12: $prompt nombra remediated" "grep -q 'remediated' '$REPO/$prompt'"
done

# spec 023b: capturas en el reporte Técnico por HTTP real (curl -F para los archivos, --form-string para el texto)
python3 -I -c '
import sys; sys.path.insert(0, sys.argv[1])
from findings_fixtures import selftest_png, selftest_jpeg
from pathlib import Path
Path(sys.argv[2] + "/cap.png").write_bytes(selftest_png(5, 4))
Path(sys.argv[2] + "/cap.jpg").write_bytes(selftest_jpeg(6, 4, segmentos=[(0xe1, b"Exif\x00\x00GPS-W-CANARY-48.8584N")]))
' "$REPO/.claude/tools" "$W"
mkdir -p "$W/root23/engagements/demo-ws"
echo "10.0.0.5" > "$W/root23/engagements/demo-ws/scope.txt"
cat > "$W/root23/engagements/demo-ws/findings.jsonl" <<'JSON'
{"id":"F-C1","title":"confirmed with captures","severity":"high","status":"confirmed","corroboration":"independent fixture signal","target":"fixture-one","summary":"resumen"}
JSON
LEDGER23="$W/root23/engagements/demo-ws/findings.jsonl"
PORT23="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT23" serve --root "$W/root23" --port "$PORT23" > "$W/serve23.out" 2> "$W/serve23.err" &
SPEC23B_PID=$!
poll "[ -s '$W/serve23.out' ]"
URL23="$(head -n1 "$W/serve23.out")"
curl -fsS "${URL23}w/demo-ws/f/1" > "$W/cap-form.html"
CAP_SEEN="$(report_hex_field "$W/cap-form.html" '/estado"' visto)"; CAP_FICHA="$(report_hex_field "$W/cap-form.html" '/estado"' ficha)"
ATTACH_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' -F "archivo=@$W/cap.png" -F "archivo=@$W/cap.jpg" \
  --form-string 'estado=confirmed' --form-string 'corroboracion=' --form-string 'bloqueo=' --form-string 'retest=' --form-string "visto=$CAP_SEEN" --form-string "ficha=$CAP_FICHA" "${URL23}w/demo-ws/f/1/estado")"
PNG23="$(sha256sum "$W/cap.png" | cut -d' ' -f1)"; JPG23="$(sha256sum "$W/cap.jpg" | cut -d' ' -f1)"
EVID23="$W/root23/engagements/demo-ws/evidencia"
check "spec 023b: dos capturas subidas con curl -F al estado de un confirmado dan 303 y quedan con su sha256" "[ '$ATTACH_CODE' = 303 ] && [ \"\$(sha256sum '$EVID23/$PNG23.png' | cut -d' ' -f1)\" = '$PNG23' ] && [ \"\$(sha256sum '$EVID23/$JPG23.jpg' | cut -d' ' -f1)\" = '$JPG23' ]"
ORIG_BEFORE="$(sha256sum "$EVID23/$PNG23.png" "$EVID23/$JPG23.jpg"; stat -c '%i %Y' "$EVID23/$PNG23.png" "$EVID23/$JPG23.jpg")"
curl -fsS "${URL23}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/fig-page.html"
FIG_LEDGER="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/fig-page.html")"
FIG_QUERY="tipo=tecnico&idioma=es&ledger=$FIG_LEDGER"
curl -fsS "${URL23}w/demo-ws/reporte.md?$FIG_QUERY" -o "$W/fig.md"
curl -fsS "${URL23}w/demo-ws/reporte.html?$FIG_QUERY" -o "$W/fig.html"
python3 "$REPO/.claude/tools/findings.py" render --ledger "$LEDGER23" --lang es --tipo tecnico --workspace demo-ws > "$W/fig-cli.md"
check "W-11: el .md de las capturas es findings.py render --tipo tecnico y sólo lleva referencias" "cmp '$W/fig.md' '$W/fig-cli.md' && grep -q 'Captura 1:' '$W/fig.md' && grep -q 'Captura 2:' '$W/fig.md' && ! grep -q 'data:' '$W/fig.md' && ! grep -q '!\[' '$W/fig.md'"
python3 -I - "$W/fig.html" "$W/fig-page.html" "$W" > "$W/fig-pairs.txt" <<'PY_FIGS'
import base64, re, sys
from pathlib import Path
html, page, work = (Path(sys.argv[1]).read_text(encoding="utf-8"), Path(sys.argv[2]).read_text(encoding="utf-8"), sys.argv[3])
images = re.findall(r'<img src="data:image/(?:png|jpeg);base64,([A-Za-z0-9+/=]+)" alt="Captura \d+">', html)
pairs = re.findall(r"F-C1 · original <code>([0-9a-f]{64})</code> · copia <code>([0-9a-f]{64})</code>", page)
if len(images) != 2 or len(pairs) != 2 or html.count("<img") != 2:
    raise SystemExit("figuras o Procedencia incompletas")
for n, (data, (orig, copia)) in enumerate(zip(images, pairs), 1):
    Path(f"{work}/fig-{n}.bin").write_bytes(base64.b64decode(data))
    print(orig, copia, f"{work}/fig-{n}.bin")
PY_FIGS
FIG_PAIRS_CODE=$?
check "W-11: el .html lleva dos <img data:> y la Procedencia da el original y la copia de cada una" "[ '$FIG_PAIRS_CODE' = 0 ] && [ \"\$(wc -l < '$W/fig-pairs.txt')\" = 2 ]"
check "W-11: el sha256sum de cada imagen incrustada es la copia de la Procedencia y el original es el de la galería" "(while read -r orig copia file; do [ \"\$(sha256sum \"\$file\" | cut -d' ' -f1)\" = \"\$copia\" ] || exit 1; ls '$EVID23'/\"\$orig\".* >/dev/null || exit 1; done < '$W/fig-pairs.txt') && [ \"\$(cut -d' ' -f1 '$W/fig-pairs.txt' | sort | tr '\n' ' ')\" = \"\$(printf '%s\n%s\n' '$PNG23' '$JPG23' | sort | tr '\n' ' ')\" ]"
check "W-11: la copia del JPEG ya no lleva el canario EXIF y el original de evidencia/ sí" "! grep -aq GPS-W-CANARY '$W/fig-2.bin' && ! grep -aq GPS-W-CANARY '$W/fig.html' && grep -aq GPS-W-CANARY '$EVID23/$JPG23.jpg'"
check "W-11: los originales de evidencia/ siguen intactos (sha256, inodo y fecha)" "[ \"\$(sha256sum '$EVID23/$PNG23.png' '$EVID23/$JPG23.jpg'; stat -c '%i %Y' '$EVID23/$PNG23.png' '$EVID23/$JPG23.jpg')\" = \"$ORIG_BEFORE\" ]"
# W-14: una captura alterada hace fallar las tres descargas con su sha256, nunca las omite
cp "$EVID23/$PNG23.png" "$W/cap-backup.png"
printf '\0' >> "$EVID23/$PNG23.png"
for ext in md html imprimir; do
  eval "CODE_$ext=\"\$(curl -s -o '$W/fig-409.$ext' -w '%{http_code}' '${URL23}w/demo-ws/reporte.$ext?$FIG_QUERY')\""
done
PAGE_CODE_BROKEN="$(curl -s -o "$W/fig-broken-page.html" -w '%{http_code}' "${URL23}w/demo-ws/reporte?tipo=tecnico&idioma=es")"
check "W-14: captura alterada = 409 con su sha256 en .md, .html e .imprimir" "[ '$CODE_md' = 409 ] && [ '$CODE_html' = 409 ] && [ '$CODE_imprimir' = 409 ] && grep -q '$PNG23' '$W/fig-409.md' && grep -q '$PNG23' '$W/fig-409.html' && grep -q '$PNG23' '$W/fig-409.imprimir'"
check "W-14: la página sigue en 200, avisa con el sha256 y no muestra figuras" "[ '$PAGE_CODE_BROKEN' = 200 ] && grep -q '$PNG23' '$W/fig-broken-page.html' && ! grep -q '<img src=\"data:image' '$W/fig-broken-page.html'"
cp "$W/cap-backup.png" "$EVID23/$PNG23.png"
check "W-14: restaurada la captura las descargas vuelven a 200" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL23}w/demo-ws/reporte.html?$FIG_QUERY')\" = 200 ]"
# spec 026: el tamaño de cada captura vive en el borrador; la vista previa trae los radios y las descargas sólo la clase
field() { python3 -I -c 'from pathlib import Path; import re,sys; print(re.search(r"name=\"%s\" value=\"([^\"]+)\"" % sys.argv[2], Path(sys.argv[1]).read_text().split("/reporte/borrador\"")[1])[1])' "$@"; }
curl -fsS "${URL23}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/size-page.html"
LEDGER23_BEFORE="$(sha256sum "$LEDGER23" | cut -d' ' -f1)"
SIZE_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' --data-urlencode tipo=tecnico --data-urlencode idioma=es --data-urlencode vista=documento \
  --data-urlencode accion=guardar --data-urlencode "visto=$(field "$W/size-page.html" visto)" --data-urlencode "ficha=$(field "$W/size-page.html" ficha)" \
  --data-urlencode "tamano-$PNG23=pequeña" --data-urlencode "tamano-$JPG23=mediana" "${URL23}w/demo-ws/reporte/borrador")"
curl -fsS "${URL23}w/demo-ws/reporte?tipo=tecnico&idioma=es" > "$W/size-page2.html"
SIZE_DRAFT="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/size-page2.html")"
SIZE_QUERY="tipo=tecnico&idioma=es&ledger=$FIG_LEDGER&borrador=$SIZE_DRAFT"
curl -fsS "${URL23}w/demo-ws/reporte.html?$SIZE_QUERY" -o "$W/size.html"
curl -fsS "${URL23}w/demo-ws/reporte.imprimir?$SIZE_QUERY" -o "$W/size.imprimir"
curl -fsS "${URL23}w/demo-ws/reporte.md?$SIZE_QUERY" -o "$W/size.md"
SIZE_BAD="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' --data-urlencode tipo=tecnico --data-urlencode idioma=es --data-urlencode vista=documento \
  --data-urlencode accion=guardar --data-urlencode "visto=$(field "$W/size-page2.html" visto)" --data-urlencode "ficha=$(field "$W/size-page2.html" ficha)" \
  --data-urlencode "tamano-$PNG23=enorme" "${URL23}w/demo-ws/reporte/borrador")"
check "spec 026 AC3: un tamaño guardado por POST da 303, queda en el borrador y el ledger no cambia" "[ '$SIZE_CODE' = 303 ] && grep -q '\"tamanos\"' '$W/root23/engagements/demo-ws/.gekko-web/borradores/tecnico.json' && [ \"\$(sha256sum '$LEDGER23' | cut -d' ' -f1)\" = '$LEDGER23_BEFORE' ]"
check "spec 026 AC3: la vista previa trae los seis radios nativos form=borrador con los tamaños guardados marcados" "[ \"\$(grep -o 'type=\"radio\" form=\"borrador\" name=\"tamano-' '$W/size-page2.html' | wc -l)\" = 6 ] && grep -q 'name=\"tamano-$PNG23\" value=\"pequeña\" checked' '$W/size-page2.html' && grep -q 'name=\"tamano-$JPG23\" value=\"mediana\" checked' '$W/size-page2.html'"
check "spec 026 AC4: el .html y el .imprimir dibujan f-p y f-m en el orden de las capturas, sin controles ni campos de tamaño" "grep -o '<figure class=\"fig f-[pmg]\">' '$W/size.html' | tr '\n' ' ' | grep -c 'f-p\"> <figure class=\"fig f-m\">' && cmp '$W/size.html' '$W/size.imprimir' && ! grep -Eq '<input|<form|<label|tamano-' '$W/size.html' && ! grep -q 'tamano-' '$W/size.md'"
check "spec 026 AC3: un tamaño fuera de la lista es 422 y no cambia el borrador" "[ '$SIZE_BAD' = 422 ] && [ \"\$(sha256sum '$W/root23/engagements/demo-ws/.gekko-web/borradores/tecnico.json' | cut -d' ' -f1)\" = '$SIZE_DRAFT' ]"
kill -INT "$SPEC23B_PID" 2>/dev/null
poll "! kill -0 $SPEC23B_PID"
SPEC23B_PID=""

# Spec 055: plantilla local en $XDG_CONFIG_HOME/gekko/plantillas/ sobre HTTP real + CLI + 409 al cambiar
mkdir -p "$W/xdg/gekko/plantillas"
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["etiqueta"] = "Local E2E"
d["secciones"][4]["hallazgos"]["campos"] = ["summary", "remediation", "remediation_term", "references"]
pathlib.Path(sys.argv[2]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$REPO/.claude/tools/report-templates/tecnico.json" "$W/xdg/gekko/plantillas/local-e2e.json"
mkdir -p "$W/root55/engagements/ws55"
echo "10.0.0.55" > "$W/root55/engagements/ws55/scope.txt"
printf 'PROOF55\n' > "$W/root55/engagements/ws55/ev.txt"
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$W/root55/engagements/ws55/findings.jsonl" \
  --title "Spec055 Finding" --severity high --target 10.0.0.55 --artifact ev.txt --quote PROOF55 \
  --summary "Sum" --remediation "Fix" --reference "https://owasp.org/llm01" --remediation-term short >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$W/root55/engagements/ws55/findings.jsonl" \
  --id F-0001 --status confirmed --corroboration "2nd signal" >/dev/null
PORT55="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT55" serve --root "$W/root55" --port "$PORT55" > "$W/serve55.out" 2> "$W/serve55.err" &
SERVE55_PID=$!
poll "[ -s '$W/serve55.out' ]"
URL55="$(head -n1 "$W/serve55.out")"
curl -fsS "${URL55}w/ws55/reporte?tipo=local-e2e&idioma=en" > "$W/local55-page.html"
SHA55_TPL="$(sha256sum "$W/xdg/gekko/plantillas/local-e2e.json" | cut -d' ' -f1)"
SHA55_LED="$(sha256sum "$W/root55/engagements/ws55/findings.jsonl" | cut -d' ' -f1)"
curl -fsS "${URL55}w/ws55/reporte.md?tipo=local-e2e&idioma=en&ledger=$SHA55_LED&borrador=ninguno&plantilla=$SHA55_TPL" -o "$W/local55-web.md"
python3 -I "$REPO/.claude/tools/findings.py" render --ledger "$W/root55/engagements/ws55/findings.jsonl" --tipo local-e2e --lang en --workspace ws55 > "$W/local55-cli.md"
check "spec 055 HTTP: plantilla local en XDG aparece en selector, coincide con CLI y proyecta references/remediation_term" "grep -q 'Local E2E' '$W/local55-page.html' && grep -q '$SHA55_TPL' '$W/local55-page.html' && cmp '$W/local55-web.md' '$W/local55-cli.md' && grep -q 'https://owasp.org/llm01' '$W/local55-web.md' && grep -q 'Short term' '$W/local55-web.md'"
python3 -I -c 'import json,pathlib,sys; p=pathlib.Path(sys.argv[1]); d=json.loads(p.read_text(encoding="utf-8")); d["textos"]["en"]["titulo"]="Updated"; p.write_text(json.dumps(d,ensure_ascii=False),encoding="utf-8")' "$W/xdg/gekko/plantillas/local-e2e.json"
CODE55_STALE="$(curl -s -o /dev/null -w '%{http_code}' "${URL55}w/ws55/reporte.md?tipo=local-e2e&idioma=en&ledger=$SHA55_LED&borrador=ninguno&plantilla=$SHA55_TPL")"
check "spec 055 HTTP: cambiar la plantilla local invalida el pin con 409" "[ '$CODE55_STALE' = 409 ]"
kill -INT "$SERVE55_PID" 2>/dev/null
poll "! kill -0 $SERVE55_PID"
SERVE55_PID=""

# Spec 056: plantilla local en $XDG_CONFIG_HOME/gekko/plantillas/ con cuadro x_flags y prosa x_walkthrough sobre HTTP real + CLI + 422 en fila sobrante
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["etiqueta"] = "Examen 056 E2E"
d["borrador"] = [*d["borrador"], "x_flags", "x_walkthrough"]
d["secciones"] = [
    d["secciones"][0],
    {"titulo": {"es": "Flags capturadas", "en": "Captured flags"}, "cuadro": "x_flags"},
    {"titulo": {"es": "Recorrido técnico", "en": "Technical walkthrough"}, "prosa": "x_walkthrough"},
    d["secciones"][4],
]
pathlib.Path(sys.argv[2]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$REPO/.claude/tools/report-templates/tecnico.json" "$W/xdg/gekko/plantillas/examen56-e2e.json"
mkdir -p "$W/root56/engagements/ws56"
echo "10.0.0.56" > "$W/root56/engagements/ws56/scope.txt"
printf 'PROOF56\n' > "$W/root56/engagements/ws56/ev.txt"
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$W/root56/engagements/ws56/findings.jsonl" \
  --title "Spec056 Finding" --severity high --target 10.0.0.56 --artifact ev.txt --quote PROOF56 \
  --summary "Sum56" --remediation "Fix56" >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$W/root56/engagements/ws56/findings.jsonl" \
  --id F-0001 --status confirmed --corroboration "2nd signal 56" >/dev/null
PORT56="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT56" serve --root "$W/root56" --port "$PORT56" > "$W/serve56.out" 2> "$W/serve56.err" &
SERVE56_PID=$!
poll "[ -s '$W/serve56.out' ]"
URL56="$(head -n1 "$W/serve56.out")"
curl -fsS "${URL56}w/ws56/reporte?tipo=examen56-e2e&idioma=es" > "$W/e56-page0.html"
check "spec 056 HTTP: formulario muestra cuadro x_flags con placeholder y prosa x_walkthrough" "grep -q 'Examen 056 E2E' '$W/e56-page0.html' && grep -q 'name=\"x_flags\"' '$W/e56-page0.html' && grep -q 'Columna 1 | Columna 2 | Columna 3' '$W/e56-page0.html' && grep -q 'name=\"x_walkthrough\"' '$W/e56-page0.html' && grep -q 'Vacío: no sale en el reporte.' '$W/e56-page0.html'"
E56_SEEN="$(field "$W/e56-page0.html" visto)"
E56_FICHA="$(field "$W/e56-page0.html" ficha)"
CODE56_BAD="$(curl -s -o "$W/e56-422.html" -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode tipo=examen56-e2e --data-urlencode idioma=es --data-urlencode vista=documento --data-urlencode accion=guardar \
  --data-urlencode "visto=$E56_SEEN" --data-urlencode "ficha=$E56_FICHA" \
  --data-urlencode $'x_flags=Flag | Host\nuser.txt | 10.0.0.56 | extra' "${URL56}w/ws56/reporte/borrador")"
check "spec 056 HTTP: fila con celdas de más da 422 nombrando x_flags y línea real sin guardar" "[ '$CODE56_BAD' = 422 ] && grep -q 'x_flags' '$W/e56-422.html' && grep -q 'línea 2' '$W/e56-422.html' && [ ! -e '$W/root56/engagements/ws56/.gekko-web/borradores/examen56-e2e.json' ]"
CODE56_OK="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode tipo=examen56-e2e --data-urlencode idioma=es --data-urlencode vista=documento --data-urlencode accion=guardar \
  --data-urlencode "visto=$E56_SEEN" --data-urlencode "ficha=$E56_FICHA" \
  --data-urlencode $'x_flags=Flag | Host | Valor\n--- | --- | ---\nuser.txt | 10.0.0.56 | HTB{u\\|1}\nroot.txt |  | <script>alert(1)</script>' \
  --data-urlencode 'x_walkthrough=Acceso inicial -> escalada de privilegios' "${URL56}w/ws56/reporte/borrador")"
curl -fsS "${URL56}w/ws56/reporte?tipo=examen56-e2e&idioma=es" > "$W/e56-page1.html"
SHA56_LED="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e56-page1.html")"
SHA56_DFT="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e56-page1.html")"
SHA56_TPL="$(sed -n 's/.*Plantilla SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e56-page1.html")"
SHA56_MD="$(sed -n 's/.*Markdown SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e56-page1.html")"
SHA56_HTML="$(sed -n 's/.*HTML SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e56-page1.html")"
Q56="tipo=examen56-e2e&idioma=es&ledger=$SHA56_LED&borrador=$SHA56_DFT&plantilla=$SHA56_TPL"
curl -fsS "${URL56}w/ws56/reporte.md?$Q56" -o "$W/e56-web.md"
curl -fsS "${URL56}w/ws56/reporte.html?$Q56" -o "$W/e56-web.html"
curl -fsS "${URL56}w/ws56/reporte.imprimir?$Q56" -o "$W/e56-web.imprimir"
python3 -I "$REPO/.claude/tools/findings.py" render --ledger "$W/root56/engagements/ws56/findings.jsonl" \
  --tipo examen56-e2e --borrador "$W/root56/engagements/ws56/.gekko-web/borradores/examen56-e2e.json" --lang es --workspace ws56 > "$W/e56-cli.md"
check "spec 056 HTTP: guardado 303, paridad exacta .md web vs CLI y hashes de Procedencia" "[ '$CODE56_OK' = 303 ] && cmp '$W/e56-web.md' '$W/e56-cli.md' && [ \"\$(sha256sum '$W/e56-web.md' | cut -d' ' -f1)\" = '$SHA56_MD' ] && [ \"\$(sha256sum '$W/e56-web.html' | cut -d' ' -f1)\" = '$SHA56_HTML' ] && cmp '$W/e56-web.html' '$W/e56-web.imprimir'"
check "spec 056 HTTP: HTML/MD dibujan <table class=ed>, ED_TABLE_CSS, celda vacía sin backticks y escapan XSS" "grep -q '<table class=\"ed\">' '$W/e56-web.html' && grep -q '\.doc table\.ed{table-layout:fixed;width:100%}\.doc \.ed th,\.doc \.ed td{white-space:normal;overflow-wrap:anywhere}' '$W/e56-web.html' && grep -q '&lt;script&gt;alert(1)&lt;/script&gt;' '$W/e56-web.html' && ! grep -q '<script>' '$W/e56-web.html' && grep -q '| \`root.txt\` |  | \`<script>alert(1)</script>\` |' '$W/e56-web.md' && grep -q 'Acceso inicial -> escalada de privilegios' '$W/e56-web.md'"
kill -INT "$SERVE56_PID" 2>/dev/null
poll "! kill -0 $SERVE56_PID"
SERVE56_PID=""

# Spec 057: plantilla oscura estilo HTB en $XDG_CONFIG_HOME/gekko/plantillas/ con tema=oscuro, ficha=grilla y remediacion_plazo sobre HTTP real + CLI + CSP
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["etiqueta"] = "HTB Oscuro E2E"
d["tema"] = "oscuro"
d["acento"] = "grafito"
d["borrador"] = [*d["borrador"], "x_flags"]
d["secciones"] = [
    d["secciones"][0],
    {"titulo": {"es": "Flags capturadas", "en": "Captured flags"}, "cuadro": "x_flags"},
    {"titulo": {"es": "Conteo", "en": "Counts"}, "conteo": True},
    {"titulo": {"es": "Plan de remediación", "en": "Remediation plan"}, "remediacion_plazo": True},
    {"titulo": {"es": "Hallazgos", "en": "Findings"},
     "hallazgos": {"tabla": ["id", "title", "severity", "cvss"], "ficha": "grilla",
                   "campos": ["cwe", "cvss", "summary", "impact", "remediation", "remediation_term",
                              "references", "corroboration", "command", "artifact", "evidence.output", "repro"]}},
]
pathlib.Path(sys.argv[2]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$REPO/.claude/tools/report-templates/tecnico.json" "$W/xdg/gekko/plantillas/htb57-e2e.json"
mkdir -p "$W/root57/engagements/ws57"
echo "10.0.0.57" > "$W/root57/engagements/ws57/scope.txt"
printf 'PROOF57_ROOT\n' > "$W/root57/engagements/ws57/ev.txt"
LED57="$W/root57/engagements/ws57/findings.jsonl"
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$LED57" \
  --title "RCE <script>htb</script>" --severity critical --target 10.0.0.57 --command "python3 exp.py" \
  --artifact ev.txt --quote PROOF57_ROOT --output "uid=0(root)" --repro "Enviar payload" --repro "Recibir shell" \
  --cwe CWE-94 --cvss 9.8 --summary "Ejecución remota" --impact "Control total" --remediation "Actualizar servicio" \
  --reference "https://owasp.org/rce" --remediation-term short >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$LED57" --id F-0001 --status confirmed --corroboration "segunda ejecución" >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$LED57" \
  --title "IDOR sin plazo" --severity high --target 10.0.0.57 --artifact ev.txt --quote PROOF57_ROOT \
  --summary "Acceso cruzado" --remediation "Validar propietario" >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$LED57" --id F-0002 --status confirmed --corroboration "cuenta B" >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$LED57" \
  --title "SSH ya parcheado" --severity medium --target 10.0.0.57 --artifact ev.txt --quote PROOF57_ROOT \
  --summary "Clave débil" --remediation "Rotar clave" --remediation-term short >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$LED57" --id F-0003 --status confirmed --corroboration "ssh test" >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$LED57" --id F-0003 --status remediated --retest "acceso denegado tras rotar clave" >/dev/null
PORT57="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT57" serve --root "$W/root57" --port "$PORT57" > "$W/serve57.out" 2> "$W/serve57.err" &
SERVE57_PID=$!
poll "[ -s '$W/serve57.out' ]"
URL57="$(head -n1 "$W/serve57.out")"
curl -fsS "${URL57}w/ws57/reporte?tipo=htb57-e2e&idioma=es" > "$W/e57-page0.html"
check "spec 057 HTTP: vista previa dibuja hoja doc-oscuro, ficha-tbl sev-card-critical, Recorrido detallado y remediacion_plazo" \
  "grep -q 'HTB Oscuro E2E' '$W/e57-page0.html' && grep -q 'preview sheet doc doc-oscuro p-a4' '$W/e57-page0.html' && grep -q 'ficha-tbl sev-card-critical' '$W/e57-page0.html' && grep -q 'Recorrido detallado' '$W/e57-page0.html' && grep -q 'Sin plazo' '$W/e57-page0.html'"
E57_SEEN="$(field "$W/e57-page0.html" visto)"
E57_FICHA="$(field "$W/e57-page0.html" ficha)"
CODE57_OK="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode tipo=htb57-e2e --data-urlencode idioma=es --data-urlencode vista=documento --data-urlencode accion=guardar \
  --data-urlencode "visto=$E57_SEEN" --data-urlencode "ficha=$E57_FICHA" \
  --data-urlencode $'x_flags=Flag | Host\nroot.txt | 10.0.0.57' --data-urlencode 'resumen=Resumen HTB' "${URL57}w/ws57/reporte/borrador")"
curl -fsS "${URL57}w/ws57/reporte?tipo=htb57-e2e&idioma=es" > "$W/e57-page1.html"
SHA57_LED="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e57-page1.html")"
SHA57_DFT="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e57-page1.html")"
SHA57_TPL="$(sed -n 's/.*Plantilla SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e57-page1.html")"
SHA57_MD="$(sed -n 's/.*Markdown SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e57-page1.html")"
SHA57_HTML="$(sed -n 's/.*HTML SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e57-page1.html")"
Q57="tipo=htb57-e2e&idioma=es&ledger=$SHA57_LED&borrador=$SHA57_DFT&plantilla=$SHA57_TPL"
curl -fsS "${URL57}w/ws57/reporte.md?$Q57" -o "$W/e57-web.md"
curl -fsS "${URL57}w/ws57/reporte.html?$Q57" -o "$W/e57-web.html"
curl -fsS -D "$W/e57-prn.headers" "${URL57}w/ws57/reporte.imprimir?$Q57" -o "$W/e57-web.imprimir"
python3 -I "$REPO/.claude/tools/findings.py" render --ledger "$LED57" \
  --tipo htb57-e2e --borrador "$W/root57/engagements/ws57/.gekko-web/borradores/htb57-e2e.json" --lang es --workspace ws57 > "$W/e57-cli.md"
check "spec 057 HTTP: guardado 303, paridad exacta .md web vs CLI y hashes de Procedencia" \
  "[ '$CODE57_OK' = 303 ] && cmp '$W/e57-web.md' '$W/e57-cli.md' && [ \"\$(sha256sum '$W/e57-web.md' | cut -d' ' -f1)\" = '$SHA57_MD' ] && [ \"\$(sha256sum '$W/e57-web.html' | cut -d' ' -f1)\" = '$SHA57_HTML' ] && cmp '$W/e57-web.html' '$W/e57-web.imprimir'"
check "spec 057 HTTP: .html/.imprimir llevan doc-oscuro, DARK_PRINT_CSS, logo horizontal-oscuro único, Walkthrough fuera de <table>, excluyen remediados de remediacion_plazo y firman CSP sha256" \
  "python3 -I -c '
import base64, hashlib, pathlib, re, sys
sys.path.insert(0, sys.argv[1])
import findings_web as fw
h = pathlib.Path(sys.argv[2]).read_text(encoding=\"utf-8\")
hdrs = pathlib.Path(sys.argv[3]).read_text(encoding=\"utf-8\")
style = re.search(r\"<style>(.*?)</style>\", h, re.S)[1]
digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
urls = re.findall(r\"url\(([^)]*)\)\", style)
art = re.search(r\"<article class=\\\"ficha-grid\\\">(.*?)</article>\", h, re.S)[1]
tbl, after = art.split(\"</table>\", 1)
plan_sec = h.split(\"Plan de remediación</h2>\", 1)[1].split(\"</section>\", 1)[0]
assert \"<main class=\\\"doc doc-oscuro\\\">\" in h
assert fw.DARK_PRINT_CSS in style and fw.FICHA_TBL_CSS in style and \"var(--logo-oscuro)\" not in style
assert urls == [f\"data:image/png;base64,{fw.BRAND_PNG[chr(104)+chr(111)+chr(114)+chr(105)+chr(122)+chr(111)+chr(110)+chr(116)+chr(97)+chr(108)+chr(45)+chr(111)+chr(115)+chr(99)+chr(117)+chr(114)+chr(111)]}\"]
assert \"<h4>Recorrido detallado</h4>\" in after and \"<h4>\" not in tbl and \"<code>ev.txt</code>\" in after
assert \"F-0001\" in plan_sec and \"F-0002\" in plan_sec and \"F-0003\" not in plan_sec
assert \"&lt;script&gt;htb&lt;/script&gt;\" in h and \"<script>\" not in h
assert f\"sha256-{digest}\" in h and f\"sha256-{digest}\" in hdrs
' '$REPO/.claude/tools' '$W/e57-web.html' '$W/e57-prn.headers'"
kill -INT "$SERVE57_PID" 2>/dev/null
poll "! kill -0 $SERVE57_PID"
SERVE57_PID=""

# Spec 062b: plantilla local con markdown, captura citada en la prosa, barra de formato y paridad de descargas sobre HTTP real (AC10)
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["etiqueta"] = "MD 062 E2E"
d["markdown"] = True
pathlib.Path(sys.argv[2]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$REPO/.claude/tools/report-templates/tecnico.json" "$W/xdg/gekko/plantillas/md62-e2e.json"
python3 -I -c '
import sys; sys.path.insert(0, sys.argv[1])
from findings_fixtures import selftest_png
from pathlib import Path
Path(sys.argv[2] + "/cap62.png").write_bytes(selftest_png(7, 5))
' "$REPO/.claude/tools" "$W"
mkdir -p "$W/root62/engagements/ws62"
echo "10.0.0.62" > "$W/root62/engagements/ws62/scope.txt"
printf 'PROOF62\n' > "$W/root62/engagements/ws62/ev62.txt"
LED62="$W/root62/engagements/ws62/findings.jsonl"
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$LED62" \
  --title "Spec062 Finding" --severity high --target 10.0.0.62 --artifact ev62.txt --quote PROOF62 \
  --summary "Sum62 **destacado**" --remediation "Fix62" >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$LED62" \
  --id F-0001 --status confirmed --corroboration "2nd signal 62" >/dev/null
PORT62="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT62" serve --root "$W/root62" --port "$PORT62" > "$W/serve62.out" 2> "$W/serve62.err" &
SERVE62_PID=$!
poll "[ -s '$W/serve62.out' ]"
URL62="$(head -n1 "$W/serve62.out")"
curl -fsS "${URL62}w/ws62/f/1" > "$W/e62-ficha.html"
E62_VISTO="$(report_hex_field "$W/e62-ficha.html" '/estado"' visto)"; E62_FICHA="$(report_hex_field "$W/e62-ficha.html" '/estado"' ficha)"
ATTACH62="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' -F "archivo=@$W/cap62.png" \
  --form-string 'estado=confirmed' --form-string 'corroboracion=' --form-string 'bloqueo=' --form-string 'retest=' --form-string "visto=$E62_VISTO" --form-string "ficha=$E62_FICHA" "${URL62}w/ws62/f/1/estado")"
SHA62="$(sha256sum "$W/cap62.png" | cut -d' ' -f1)"
check "spec 062b HTTP: la captura subida al estado de un confirmado entra en la galería con su sha256" \
  "[ '$ATTACH62' = 303 ] && [ \"\$(sha256sum '$W/root62/engagements/ws62/evidencia/$SHA62.png' | cut -d' ' -f1)\" = '$SHA62' ]"
curl -fsS "${URL62}w/ws62/reporte?tipo=md62-e2e&idioma=es" > "$W/e62-page0.html"
check "spec 062b HTTP: con la clave markdown la barra sale hidden sobre cada prosa y su select trae la captura viva por sha" \
  "[ \"\$(grep -c 'data-md-bar hidden' '$W/e62-page0.html')\" = 5 ] && grep -q 'aria-label=\"Captura a citar\"' '$W/e62-page0.html' && grep -q \"<option value=\\\"\$SHA62\\\">Captura 1</option>\" '$W/e62-page0.html'"
E62_SEEN="$(field "$W/e62-page0.html" visto)"
E62_FICHA="$(field "$W/e62-page0.html" ficha)"
CODE62_OK="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode tipo=md62-e2e --data-urlencode idioma=es --data-urlencode vista=documento --data-urlencode accion=guardar \
  --data-urlencode "visto=$E62_SEEN" --data-urlencode "ficha=$E62_FICHA" \
  --data-urlencode $'resumen=**intro** <script>alert(1)</script>\n\n![pie e2e](captura:'"$SHA62"$')\n\nfin' "${URL62}w/ws62/reporte/borrador")"
check "spec 062b HTTP: guardar la prosa con la cita de la captura da 303" "[ '$CODE62_OK' = 303 ]"
curl -fsS "${URL62}w/ws62/reporte?tipo=md62-e2e&idioma=es" > "$W/e62-page1.html"
check "spec 062b HTTP: la vista previa dibuja la figura citada con su pie y mantiene la barra; Procedencia nombra la cita" \
  "grep -q '<figure class=\"fig f-g\"><img src=\"data:image/png;base64,' '$W/e62-page1.html' && grep -q '<figcaption>pie e2e</figcaption>' '$W/e62-page1.html' && grep -q 'data-md-bar hidden' '$W/e62-page1.html' && grep -q 'Captura citada' '$W/e62-page1.html' && grep -q '&lt;script&gt;alert(1)&lt;/script&gt;' '$W/e62-page1.html' && ! grep -q '<script>alert' '$W/e62-page1.html'"
SHA62_LED="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e62-page1.html")"
SHA62_DFT="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e62-page1.html")"
SHA62_TPL="$(sed -n 's/.*Plantilla SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e62-page1.html")"
Q62="tipo=md62-e2e&idioma=es&ledger=$SHA62_LED&borrador=$SHA62_DFT&plantilla=$SHA62_TPL"
C62_MD="$(curl -s -o "$W/e62-web.md" -w '%{http_code}' "${URL62}w/ws62/reporte.md?$Q62")"
C62_HTML="$(curl -s -o "$W/e62-web.html" -w '%{http_code}' "${URL62}w/ws62/reporte.html?$Q62")"
C62_PRN="$(curl -s -o "$W/e62-web.imprimir" -w '%{http_code}' "${URL62}w/ws62/reporte.imprimir?$Q62")"
python3 -I "$REPO/.claude/tools/findings.py" render --ledger "$LED62" \
  --tipo md62-e2e --borrador "$W/root62/engagements/ws62/.gekko-web/borradores/md62-e2e.json" --lang es --workspace ws62 > "$W/e62-cli.md"
check "spec 062b AC10: las tres descargas dan 200 con la figura, el .md no lleva ningún < sin escapar y es idéntico byte a byte al CLI (A3)" \
  "[ '$C62_MD' = 200 ] && [ '$C62_HTML' = 200 ] && [ '$C62_PRN' = 200 ] && grep -q '<figcaption>pie e2e</figcaption>' '$W/e62-web.html' && cmp '$W/e62-web.md' '$W/e62-cli.md' && [ \"\$(grep -oF '<' '$W/e62-web.md' | wc -l)\" = \"\$(grep -oF '\\<' '$W/e62-web.md' | wc -l)\" ] && [ \"\$(grep -c 'Captura 1:' '$W/e62-web.md')\" = 2 ] && ! grep -q '!\[' '$W/e62-web.md'"
printf 'X' > "$W/root62/engagements/ws62/evidencia/$SHA62.png"
B62_MD="$(curl -s -o "$W/e62-409.md" -w '%{http_code}' "${URL62}w/ws62/reporte.md?$Q62")"
B62_HTML="$(curl -s -o "$W/e62-409.html" -w '%{http_code}' "${URL62}w/ws62/reporte.html?$Q62")"
B62_PRN="$(curl -s -o "$W/e62-409.imprimir" -w '%{http_code}' "${URL62}w/ws62/reporte.imprimir?$Q62")"
check "spec 062b AC10: alterada la captura citada, las tres descargas dan 409 y nombran el sha256" \
  "[ '$B62_MD' = 409 ] && [ '$B62_HTML' = 409 ] && [ '$B62_PRN' = 409 ] && grep -q '$SHA62' '$W/e62-409.md' && grep -q '$SHA62' '$W/e62-409.html' && grep -q '$SHA62' '$W/e62-409.imprimir'"
kill -INT "$SERVE62_PID" 2>/dev/null
poll "! kill -0 $SERVE62_PID"
SERVE62_PID=""

# Spec 063a: plantilla con colores propios, encabezado/pie y salto de página; la copia fijada y «Usar la versión actual» sobre HTTP real (AC6)
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["etiqueta"] = "Copia 063 E2E"
d["acento"] = "propio"
d["colores"] = {"lineas": "#1b2430", "numeros": "#3b4a5c", "franja": "#e4f3fd"}
d["encabezado"] = ["titulo", "cliente"]
d["pie"] = ["clasificacion", "pagina"]
for sp in d["secciones"]:
    if "hallazgos" in sp:
        sp["pagina_nueva"] = True
pathlib.Path(sys.argv[2]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$REPO/.claude/tools/report-templates/tecnico.json" "$W/xdg/gekko/plantillas/c63-e2e.json"
mkdir -p "$W/root63/engagements/ws63" "$W/root63/engagements/ws63b"
echo "10.0.0.63" > "$W/root63/engagements/ws63/scope.txt"
echo "10.0.0.63" > "$W/root63/engagements/ws63b/scope.txt"
LED63="$W/root63/engagements/ws63/findings.jsonl"
printf 'PROOF63\n' > "$W/root63/engagements/ws63/ev63.txt"
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$LED63" --title "Spec063 Finding" --severity high --target 10.0.0.63 --artifact ev63.txt --quote PROOF63 >/dev/null
python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$LED63" --id F-0001 --status confirmed --corroboration "2nd signal 63" >/dev/null
cp "$LED63" "$W/root63/engagements/ws63b/findings.jsonl"
cp "$W/root63/engagements/ws63/ev63.txt" "$W/root63/engagements/ws63b/ev63.txt"
GIT63_ANT="$({ git -C "$REPO" status --porcelain || true; })"
PORT63="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT63" serve --root "$W/root63" --port "$PORT63" > "$W/serve63.out" 2> "$W/serve63.err" &
SERVE63_PID=$!
poll "[ -s '$W/serve63.out' ]"
URL63="$(head -n1 "$W/serve63.out")"
curl -fsS "${URL63}w/ws63/reporte?tipo=c63-e2e&idioma=es" > "$W/e63-page0.html"
check "spec 063a HTTP: la plantilla propio sale con las franjas pp-a/pp-b, la sección pn y el segundo style con el molde" \
  "grep -q 'class=\"pp pp-a\"' '$W/e63-page0.html' && grep -q 'class=\"pp pp-b\"' '$W/e63-page0.html' && grep -q '<section class=\"pn\">' '$W/e63-page0.html' && grep -q '.acento-propio{' '$W/e63-page0.html'"
E63_SEEN="$(field "$W/e63-page0.html" visto)"; E63_FICHA="$(field "$W/e63-page0.html" ficha)"
C63_G="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode tipo=c63-e2e --data-urlencode idioma=es --data-urlencode vista=documento --data-urlencode accion=guardar \
  --data-urlencode "visto=$E63_SEEN" --data-urlencode "ficha=$E63_FICHA" \
  --data-urlencode 'titulo=Informe 63' --data-urlencode 'cliente=Clienta 63' --data-urlencode 'alcance=Alcance propio 63' "${URL63}w/ws63/reporte/borrador")"
PIN63="$(grep -o '"plantilla_fijada": "[0-9a-f]*"' "$W/root63/engagements/ws63/.gekko-web/borradores/c63-e2e.json" | cut -d'"' -f4)"
COPIA63="$XDG_CONFIG_HOME/gekko/plantillas-fijadas/c63-e2e-$PIN63.json"
check "spec 063a AC6: el primer «Guardar» da 303 y fija la copia en el almacén con el sha de la biblioteca" \
  "[ '$C63_G' = 303 ] && [ -n '$PIN63' ] && [ -f '$COPIA63' ]"
cp "$COPIA63" "$W/e63-copia-respaldo.json"
curl -fsS "${URL63}w/ws63/reporte?tipo=c63-e2e&idioma=es" > "$W/e63-page1.html"
SHA63_LED="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e63-page1.html")"
SHA63_DFT="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e63-page1.html")"
SHA63_TPL="$(sed -n 's/.*Plantilla SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e63-page1.html")"
Q63="tipo=c63-e2e&idioma=es&ledger=$SHA63_LED&borrador=$SHA63_DFT&plantilla=$SHA63_TPL"
curl -fsS "${URL63}w/ws63/reporte.html?$Q63" > "$W/e63-web.html"
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["secciones"][1]["titulo"]["es"] = "ALCANCE ALTERADO 63"
pathlib.Path(sys.argv[1]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$W/xdg/gekko/plantillas/c63-e2e.json"
curl -fsS "${URL63}w/ws63/reporte.html?$Q63" > "$W/e63-web2.html"
curl -fsS "${URL63}w/ws63b/reporte?tipo=c63-e2e&idioma=es" > "$W/e63-pageb.html"
E63B_SEEN="$(field "$W/e63-pageb.html" visto)"; E63B_FICHA="$(field "$W/e63-pageb.html" ficha)"
curl -s -o /dev/null -H 'Sec-Fetch-Site: same-origin' --data-urlencode tipo=c63-e2e --data-urlencode idioma=es --data-urlencode vista=documento \
  --data-urlencode accion=guardar --data-urlencode "visto=$E63B_SEEN" --data-urlencode "ficha=$E63B_FICHA" --data-urlencode 'alcance=Alcance propio 63' "${URL63}w/ws63b/reporte/borrador" >/dev/null
curl -fsS "${URL63}w/ws63b/reporte?tipo=c63-e2e&idioma=es" > "$W/e63-pageb1.html"
SHA63B_LED="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e63-pageb1.html")"
SHA63B_DFT="$(sed -n 's/.*Borrador SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e63-pageb1.html")"
SHA63B_TPL="$(sed -n 's/.*Plantilla SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/e63-pageb1.html")"
curl -fsS "${URL63}w/ws63b/reporte.html?tipo=c63-e2e&idioma=es&ledger=$SHA63B_LED&borrador=$SHA63B_DFT&plantilla=$SHA63B_TPL" > "$W/e63-webb.html"
check "spec 063a AC6: cambiada la biblioteca, el .html del workspace fijado no cambia un byte y otro workspace da otro .html con la versión nueva" \
  "cmp -s '$W/e63-web.html' '$W/e63-web2.html' && ! cmp -s '$W/e63-web.html' '$W/e63-webb.html' && grep -q '>Alcance<' '$W/e63-web.html' && grep -q '>ALCANCE ALTERADO 63<' '$W/e63-webb.html'"
E63_SEEN1="$(field "$W/e63-page1.html" visto)"; E63_FICHA1="$(field "$W/e63-page1.html" ficha)"
C63_U="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
  --data-urlencode tipo=c63-e2e --data-urlencode idioma=es --data-urlencode vista=documento --data-urlencode accion=actualizar \
  --data-urlencode "visto=$E63_SEEN1" --data-urlencode "ficha=$E63_FICHA1" "${URL63}w/ws63/reporte/borrador")"
SHA63_NUEVA="$(sha256sum "$W/xdg/gekko/plantillas/c63-e2e.json" | cut -d' ' -f1)"
OK63U=0
if [ "$C63_U" = 303 ] && [ "$(ls "$XDG_CONFIG_HOME/gekko/plantillas-fijadas/"c63-e2e-*.json | wc -l)" = 2 ] \
   && cmp -s "$W/e63-copia-respaldo.json" "$XDG_CONFIG_HOME/gekko/plantillas-fijadas/c63-e2e-$SHA63_TPL.json" \
   && [ -f "$XDG_CONFIG_HOME/gekko/plantillas-fijadas/c63-e2e-$SHA63_NUEVA.json" ] \
   && grep -q "\"plantilla_fijada\": \"$SHA63_NUEVA\"" "$W/root63/engagements/ws63/.gekko-web/borradores/c63-e2e.json"; then OK63U=1; fi
check "spec 063a AC6: «Usar la versión actual» da 303, hay una copia nueva en el almacén y la anterior queda igual a su respaldo según cmp" "[ $OK63U = 1 ]"
kill -INT "$SERVE63_PID" 2>/dev/null
poll "! kill -0 $SERVE63_PID"
SERVE63_PID=""
check "spec 063a: el bloque E2E no toca el árbol de trabajo (git status --porcelain igual antes y después)" \
  "[ \"$GIT63_ANT\" = \"$({ git -C "$REPO" status --porcelain || true; })\" ]"

# Spec 063b (T12, AC4 y AC5): crear, editar y guardar, exportar, importar y rechazos en la biblioteca de plantillas sobre HTTP real
mkdir -p "$W/root63b/engagements"
GIT63B_ANT="$({ git -C "$REPO" status --porcelain || true; })"
PORT63B="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT63B" serve --root "$W/root63b" --port "$PORT63B" > "$W/serve63b.out" 2> "$W/serve63b.err" &
SERVE63B_PID=$!
poll "[ -s '$W/serve63b.out' ]"
URL63B="$(head -n1 "$W/serve63b.out")"
PL63B_CODE="$(curl -s -o "$W/pl63b-list.html" -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' "${URL63B}plantillas")"
FICHA_CREA="$(sed -n 's|.*action="/plantillas/crear"||p' "$W/pl63b-list.html" | grep -o 'name="ficha" value="[0-9a-f]*"' | head -n1 | cut -d'"' -f4)"
FICHA_IMPU="$(sed -n 's|.*action="/plantillas/importar"||p' "$W/pl63b-list.html" | grep -o 'name="ficha" value="[0-9a-f]*"' | head -n1 | cut -d'"' -f4)"
check "spec 063b E2E: GET /plantillas da 200 y la página trae la ficha de crear y la de importar" "[ '$PL63B_CODE' = 200 ] && [ -n '$FICHA_CREA' ] && [ -n '$FICHA_IMPU' ]"
CREA_CODE="$(curl -s -o /dev/null -D "$W/pl63b-crear.headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data "base=tecnico&nombre=e2e63b&ficha=$FICHA_CREA" "${URL63B}plantillas/crear")"
check "spec 063b E2E: crear a partir de tecnico da 303 a /plantillas/editar/e2e63b?hecho=creada" "[ '$CREA_CODE' = 303 ] && grep -qi 'Location: /plantillas/editar/e2e63b?hecho=creada' '$W/pl63b-crear.headers'"
curl -fsS "${URL63B}plantillas/editar/e2e63b" > "$W/pl63b-editor.html"
PL63B_BODY="$(python3 -I -c 'import sys,html.parser as hp,urllib.parse as up
from pathlib import Path
class P(hp.HTMLParser):
    def __init__(s):
        super().__init__(); s.f={}; s.on=False; s.ta=None; s.buf=""; s.cur=None; s.sel=None
    def handle_starttag(s,t,a):
        d=dict(a)
        if t=="form" and d.get("id")=="plantilla": s.on=True
        if not s.on: return
        if t=="input":
            n=d.get("name"); ty=d.get("type","text")
            if not n or ty in ("submit","button"): return
            if ty in ("checkbox","radio"):
                if "checked" in d: s.f.setdefault(n,[]).append(d.get("value","on"))
            else: s.f.setdefault(n,[]).append(d.get("value",""))
        elif t=="select":
            s.cur=d.get("name"); s.sel=None
        elif t=="option" and s.cur is not None and "selected" in d: s.sel=d.get("value","")
        elif t=="textarea": s.ta=d.get("name"); s.buf=""
    def handle_endtag(s,t):
        if t=="select" and s.cur is not None:
            s.f.setdefault(s.cur,[]).append(s.sel if s.sel is not None else ""); s.cur=None
        elif t=="textarea" and s.ta is not None:
            s.f.setdefault(s.ta,[]).append(s.buf); s.ta=None
        elif t=="form": s.on=False
    def handle_data(s,d):
        if s.ta is not None: s.buf+=d
p=P(); p.feed(Path(sys.argv[1]).read_text(encoding="utf-8"))
p.f["etiqueta"]=[sys.argv[2]]; p.f["accion"]=["guardar"]
sys.stdout.write(up.urlencode(p.f,doseq=True))' "$W/pl63b-editor.html" "E2E 63B")"
GUARD_CODE="$(curl -s -o "$W/pl63b-guard.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "$PL63B_BODY" "${URL63B}plantillas/editar/e2e63b")"
check "spec 063b E2E: guardar el formulario entero del editor da 303 y el archivo queda con la etiqueta nueva" "[ '$GUARD_CODE' = 303 ] && grep -q '\"etiqueta\": \"E2E 63B\"' '$XDG_CONFIG_HOME/gekko/plantillas/e2e63b.json'"
# Spec 064a (T7, AC4): soltar con el orden de las filas cambiado. Redibuja el editor en el orden nuevo y no escribe nada
curl -fsS "${URL63B}plantillas/editar/e2e63b" > "$W/pl64a-editor.html"
PL64A_FILE="$XDG_CONFIG_HOME/gekko/plantillas/e2e63b.json"
PL64A_SHA_ANT="$(sha256sum "$PL64A_FILE" | cut -d' ' -f1)"
PL64A_MT_ANT="$(stat -c '%y' "$PL64A_FILE")"
GIT64A_ANT="$({ git -C "$REPO" status --porcelain || true; })"
PL64A_BODY="$(python3 -I -c 'import sys,html.parser as hp,urllib.parse as up
from pathlib import Path
class P(hp.HTMLParser):
    def __init__(s):
        super().__init__(); s.f={}; s.on=False; s.ta=None; s.buf=""; s.cur=None; s.sel=None
    def handle_starttag(s,t,a):
        d=dict(a)
        if t=="form" and d.get("id")=="plantilla": s.on=True
        if not s.on: return
        if t=="input":
            n=d.get("name"); ty=d.get("type","text")
            if not n or ty in ("submit","button"): return
            if ty in ("checkbox","radio"):
                if "checked" in d: s.f.setdefault(n,[]).append(d.get("value","on"))
            else: s.f.setdefault(n,[]).append(d.get("value",""))
        elif t=="select":
            s.cur=d.get("name"); s.sel=None
        elif t=="option" and s.cur is not None and "selected" in d: s.sel=d.get("value","")
        elif t=="textarea": s.ta=d.get("name"); s.buf=""
    def handle_endtag(s,t):
        if t=="select" and s.cur is not None:
            s.f.setdefault(s.cur,[]).append(s.sel if s.sel is not None else ""); s.cur=None
        elif t=="textarea" and s.ta is not None:
            s.f.setdefault(s.ta,[]).append(s.buf); s.ta=None
        elif t=="form": s.on=False
    def handle_data(s,d):
        if s.ta is not None: s.buf+=d
p=P(); p.feed(Path(sys.argv[1]).read_text(encoding="utf-8"))
v=p.f["fila"]; v[0],v[1]=v[1],v[0]; p.f["soltar"]=["1"]
sys.stdout.write(up.urlencode(p.f,doseq=True))' "$W/pl64a-editor.html")"
PL64A_T1="$(python3 -I -c 'import sys,urllib.parse as up; print(up.parse_qs(sys.argv[1],keep_blank_values=True)["titulo-es-1"][0])' "$PL64A_BODY")"
PL64A_T2="$(python3 -I -c 'import sys,urllib.parse as up; print(up.parse_qs(sys.argv[1],keep_blank_values=True)["titulo-es-2"][0])' "$PL64A_BODY")"
PL64A_CODE="$(curl -s -o "$W/pl64a-soltar.html" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "$PL64A_BODY" "${URL63B}plantillas/editar/e2e63b")"
PL64A_ORDEN="$(python3 -I -c 'from pathlib import Path; import sys; h=Path(sys.argv[1]).read_text(encoding="utf-8"); a=h.find(">"+sys.argv[2]+"</summary>"); b=h.find(">"+sys.argv[3]+"</summary>"); print("si" if 0 <= b < a else "no")' "$W/pl64a-soltar.html" "$PL64A_T1" "$PL64A_T2")"
check "spec 064a E2E: soltar=1 con las dos primeras filas cambiadas de lugar da 200 y el título de la sección enviada 1 aparece después del de la enviada 2" "[ '$PL64A_CODE' = 200 ] && [ '$PL64A_ORDEN' = si ]"
check "spec 064a E2E: soltar no escribe: el archivo de la plantilla conserva sha256 y mtime y git status --porcelain no cambia" \
  "[ \"$(sha256sum "$PL64A_FILE" | cut -d' ' -f1)\" = '$PL64A_SHA_ANT' ] && [ \"$(stat -c '%y' "$PL64A_FILE")\" = \"$PL64A_MT_ANT\" ] && [ \"$GIT64A_ANT\" = \"$({ git -C "$REPO" status --porcelain || true; })\" ]"
# Spec 064b (T7, plan §3.8 W): el fragmento del editor, con un texto cambiado, sobre HTTP real. No escribe.
# `form_body`: el formulario COMPLETO de la página, codificado como lo manda el navegador (el mismo parser del bloque 063b, ahora en función).
form_body() { # form_body <archivo> <id-del-form> [campo=valor ...]: cuerpo urlencoded con los campos de ese form, aplicando los sobres
  python3 -I -c '
import sys, html.parser as hp, urllib.parse as up
from pathlib import Path
class P(hp.HTMLParser):
    def __init__(s, id_form):
        super().__init__(); s.f={}; s.on=False; s.ta=None; s.buf=""; s.cur=None; s.sel=None; s.id=id_form
    def handle_starttag(s,t,a):
        d=dict(a)
        if t=="form" and d.get("id")==s.id: s.on=True
        if not s.on: return
        if t=="input":
            n=d.get("name"); ty=d.get("type","text")
            if not n or ty in ("submit","button"): return
            if ty in ("checkbox","radio"):
                if "checked" in d: s.f.setdefault(n,[]).append(d.get("value","on"))
            else: s.f.setdefault(n,[]).append(d.get("value",""))
        elif t=="select":
            s.cur=d.get("name"); s.sel=None
        elif t=="option" and s.cur is not None and "selected" in d: s.sel=d.get("value","")
        elif t=="textarea": s.ta=d.get("name"); s.buf=""
    def handle_endtag(s,t):
        if t=="select" and s.cur is not None:
            s.f.setdefault(s.cur,[]).append(s.sel if s.sel is not None else ""); s.cur=None
        elif t=="textarea" and s.ta is not None:
            s.f.setdefault(s.ta,[]).append(s.buf); s.ta=None
        elif t=="form": s.on=False
    def handle_data(s,d):
        if s.ta is not None: s.buf+=d
p=P(sys.argv[2]); p.feed(Path(sys.argv[1]).read_text(encoding="utf-8"))
for kv in sys.argv[3:]:
    k,_sep,v = kv.partition("="); p.f[k]=[v]
sys.stdout.write(up.urlencode(p.f,doseq=True))' "$1" "$2" "${@:3}"
}
PL64B_FILE="$XDG_CONFIG_HOME/gekko/plantillas/e2e63b.json"
PL64B_SHA_ANT="$(sha256sum "$PL64B_FILE" | cut -d' ' -f1)"
PL64B_MT_ANT="$(stat -c '%y' "$PL64B_FILE")"
GIT64B_PL_ANT="$({ git -C "$REPO" status --porcelain || true; })"
curl -fsS "${URL63B}plantillas/editar/e2e63b" > "$W/pl64b-editor.html"
PL64B_MARCO="$(form_value "$W/pl64b-editor.html" 'action="/plantillas/editar/e2e63b"' marco)"
PL64B_BODY="$(form_body "$W/pl64b-editor.html" plantilla "es-subtitulo=T7 PL64B-NUEVO" "accion=previsualizar")"
PL64B_FRAG="$(curl -s -o "$W/pl64b-frag.out" -D "$W/pl64b-frag.headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "$PL64B_BODY" "${URL63B}plantillas/fragmento/e2e63b")"
PL64B_FRAG_TIPO="$(sed -n 's/^[Cc]ontent-[Tt]ype: *\([^;]*\).*/\1/p' "$W/pl64b-frag.headers" | head -n1)"
PL64B_SHA_POST="$(sha256sum "$PL64B_FILE" | cut -d' ' -f1)"
PL64B_MT_POST="$(stat -c '%y' "$PL64B_FILE")"
check "spec 064b E2E: el fragmento del editor con el marco de la página y un texto cambiado da 200 text/html con el texto nuevo, sin página alrededor" \
  "[ '$PL64B_FRAG' = 200 ] && [ -n '$PL64B_MARCO' ] && echo '$PL64B_BODY' | grep -q 'marco=$PL64B_MARCO' && [ '$PL64B_FRAG_TIPO' = 'text/html' ] && grep -c 'T7 PL64B-NUEVO' '$W/pl64b-frag.out' && ! grep -Ec '<!doctype|<script|<form|</html>' '$W/pl64b-frag.out' && [ '$PL64B_SHA_POST' = '$PL64B_SHA_ANT' ] && [ '$PL64B_MT_POST' = '$PL64B_MT_ANT' ]"
PL64B_SIN="$(printf '%s' "$PL64B_BODY" | sed 's/&marco=[0-9a-f]*//')"
PL64B_409="$(curl -s -o "$W/pl64b-frag-sin-marco.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "$PL64B_SIN" "${URL63B}plantillas/fragmento/e2e63b")"
PL64B_409_BYTES="$(wc -c < "$W/pl64b-frag-sin-marco.out")"
PL64B_SHA_409="$(sha256sum "$PL64B_FILE" | cut -d' ' -f1)"
PL64B_MT_409="$(stat -c '%y' "$PL64B_FILE")"
GIT64B_PL_POST="$({ git -C "$REPO" status --porcelain || true; })"
check "spec 064b E2E: el mismo fragmento sin el marco da 409 con el cuerpo vacío y la plantilla conserva sha256, mtime y el árbol de trabajo" \
  "[ '$PL64B_409' = 409 ] && [ '$PL64B_409_BYTES' = 0 ] && ! grep -q 'marco=$PL64B_MARCO' '$W/pl64b-frag-sin-marco.out' && [ '$PL64B_SHA_409' = '$PL64B_SHA_ANT' ] && [ '$PL64B_MT_409' = '$PL64B_MT_ANT' ] && [ '$GIT64B_PL_POST' = '$GIT64B_PL_ANT' ]"
curl -s -o "$W/pl63b-export.json" "${URL63B}plantillas/exportar/e2e63b"
check "spec 063b E2E: exportar baja el archivo y su sha es el del archivo en disco" "[ \"$(sha256sum "$W/pl63b-export.json" | cut -d' ' -f1)\" = \"$(sha256sum "$XDG_CONFIG_HOME/gekko/plantillas/e2e63b.json" | cut -d' ' -f1)\" ]"
sed 's/"E2E 63B"/"E2E 63B bis"/' "$W/pl63b-export.json" > "$W/pl63b-bis.json"
IMPU_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F "nombre=e2e63b-bis" -F "ficha=$FICHA_IMPU" -F "archivo=@$W/pl63b-bis.json;type=application/json" "${URL63B}plantillas/importar")"
check "spec 063b E2E: importar el archivo modificado da 303 y cmp con lo subido no da diferencias" "[ '$IMPU_CODE' = 303 ] && cmp -s '$W/pl63b-bis.json' '$XDG_CONFIG_HOME/gekko/plantillas/e2e63b-bis.json'"
LS63B_ANT="$(ls "$XDG_CONFIG_HOME/gekko/plantillas")"
IMP_TEC_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F "nombre=tecnico" -F "ficha=$FICHA_IMPU" -F "archivo=@$W/pl63b-export.json;type=application/json" "${URL63B}plantillas/importar")"
head -c 16385 /dev/zero | tr '\0' 'a' > "$W/pl63b-grande.json"
IMP_GRA_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F "nombre=e2e63b-c" -F "ficha=$FICHA_IMPU" -F "archivo=@$W/pl63b-grande.json;type=application/json" "${URL63B}plantillas/importar")"
check "spec 063b E2E: importar sobre un nombre existente da 422, uno de 16 385 bytes da 422 y la carpeta queda igual" "[ '$IMP_TEC_CODE' = 422 ] && [ '$IMP_GRA_CODE' = 422 ] && [ \"$LS63B_ANT\" = \"$(ls "$XDG_CONFIG_HOME/gekko/plantillas")\" ]"
kill -INT "$SERVE63B_PID" 2>/dev/null
poll "! kill -0 $SERVE63B_PID"
SERVE63B_PID=""
check "spec 063b E2E: el bloque no toca el árbol de trabajo (git status --porcelain igual antes y después)" \
  "[ \"$GIT63B_ANT\" = \"$({ git -C "$REPO" status --porcelain || true; })\" ]"

# Spec 064b (T7, plan §3.8 W): el fragmento del reporte y la captura pegada sobre HTTP real. Ningún paso toca el árbol.
GIT64B_ANT="$({ git -C "$REPO" status --porcelain || true; })"
python3 -I -c '
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
d["etiqueta"] = "MD 064 E2E"
d["markdown"] = True
pathlib.Path(sys.argv[2]).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
' "$REPO/.claude/tools/report-templates/tecnico.json" "$W/xdg/gekko/plantillas/md64-e2e.json"
python3 -I -c '
import sys; sys.path.insert(0, sys.argv[1])
from findings_fixtures import selftest_png
from pathlib import Path
Path(sys.argv[2] + "/cap64-viva.png").write_bytes(selftest_png(9, 5))
Path(sys.argv[2] + "/cap64-nueva.png").write_bytes(selftest_png(11, 3))
Path(sys.argv[2] + "/cap64-vacia.png").write_bytes(selftest_png(13, 7))
' "$REPO/.claude/tools" "$W"
SHA64_VIVA="$(sha256sum "$W/cap64-viva.png" | cut -d' ' -f1)"
SHA64_NUEVA="$(sha256sum "$W/cap64-nueva.png" | cut -d' ' -f1)"
SHA64_VACIA="$(sha256sum "$W/cap64-vacia.png" | cut -d' ' -f1)"
for WS64 in ws64a ws64v; do
  mkdir -p "$W/root64b/engagements/$WS64"
  echo "10.0.0.64" > "$W/root64b/engagements/$WS64/scope.txt"
  printf 'PROOF64\n' > "$W/root64b/engagements/$WS64/ev64.txt"
  python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$W/root64b/engagements/$WS64/findings.jsonl" \
    --title "Spec064 Finding" --severity high --target 10.0.0.64 --artifact ev64.txt --quote PROOF64 \
    --summary "Sum64 **destacado**" --remediation "Fix64" >/dev/null
  python3 -I "$REPO/.claude/tools/findings.py" set --ledger "$W/root64b/engagements/$WS64/findings.jsonl" \
    --id F-0001 --status confirmed --corroboration "2nd signal 64" >/dev/null
done
PORT64B="$(report_test_free_port)"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$W/pdf-other-PORT64B" serve --root "$W/root64b" --port "$PORT64B" > "$W/serve64b.out" 2> "$W/serve64b.err" &
SERVE64B_PID=$!
poll "[ -s '$W/serve64b.out' ]"
URL64B="$(head -n1 "$W/serve64b.out")"
POST64() { # POST del formulario COMPLETO de la página, con los sobres que se pidan: POST64 <ruta> <pagina> <salida> campo=valor ...
  local ruta="$1" pagina="$2" salida="$3"; shift 3
  curl -s -o "$salida" -D "$salida.headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-binary "$(form_body "$pagina" borrador "$@")" "$ruta"
}
# una captura viva ANTES del GET, por el estado de la ficha (el patrón de la 062b)
curl -fsS "${URL64B}w/ws64a/f/1" > "$W/e64-ficha.html"
VIVA64="$(curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' -F "archivo=@$W/cap64-viva.png" \
  --form-string 'estado=confirmed' --form-string 'corroboracion=' --form-string 'bloqueo=' --form-string 'retest=' \
  --form-string "visto=$(report_hex_field "$W/e64-ficha.html" '/estado"' visto)" --form-string "ficha=$(report_hex_field "$W/e64-ficha.html" '/estado"' ficha)" "${URL64B}w/ws64a/f/1/estado")"
VIVA64_FILE="$W/root64b/engagements/ws64a/evidencia/$SHA64_VIVA.png"
VIVA64_SHA="$(sha256sum "$VIVA64_FILE" 2>/dev/null | cut -d' ' -f1)"
check "spec 064b E2E: la captura viva de la galería entra por el estado con 303 y su archivo queda en evidencia con su sha256" \
  "[ '$VIVA64' = 303 ] && [ '$VIVA64_SHA' = '$SHA64_VIVA' ]"
# el borrador se guarda primero: con borrador la página trae su `marco`
curl -fsS "${URL64B}w/ws64a/reporte?tipo=md64-e2e&idioma=es" > "$W/e64-p0.html"
DRAFT64="$W/root64b/engagements/ws64a/.gekko-web/borradores/md64-e2e.json"
POST64_GUARD="$(POST64 "${URL64B}w/ws64a/reporte/borrador" "$W/e64-p0.html" "$W/e64-guard.out" "accion=guardar" "resumen=RESUMEN-ARRANJO")"
DRAFT64_EXITE="$([ -f "$DRAFT64" ] && echo si || echo no)"
POST64_GUARD_TIPO="$(sed -n 's/^[Ll]ocation: *\([^ ]*\).*/\1/p' "$W/e64-guard.out.headers" | head -n1)"
check "spec 064b E2E: guardar el borrador con el formulario completo da 303, el archivo del borrador aparece y el ledger no cambió" \
  "[ '$POST64_GUARD' = 303 ] && [ '$DRAFT64_EXITE' = si ] && echo '$POST64_GUARD_TIPO' | grep -q 'reporte'"
DRAFT64_SHA="$(sha256sum "$DRAFT64" | cut -d' ' -f1)"; DRAFT64_MT="$(stat -c '%y' "$DRAFT64")"
curl -fsS "${URL64B}w/ws64a/reporte?tipo=md64-e2e&idioma=es" > "$W/e64-p1.html"
MARCO64="$(field "$W/e64-p1.html" marco)"
FRAG64_CODE="$(POST64 "${URL64B}w/ws64a/reporte/fragmento" "$W/e64-p1.html" "$W/e64-frag.out" "accion=previsualizar" "resumen=FRAG64-NUEVO")"
FRAG64_TIPO="$(sed -n 's/^[Cc]ontent-[Tt]ype: *\([^;]*\).*/\1/p' "$W/e64-frag.out.headers" | head -n1)"
FRAG64_PAGINA="$(grep -Ec '<!doctype|<script|<form|</html>' "$W/e64-frag.out")"
FRAG64_NUEVO="$(grep -c 'FRAG64-NUEVO' "$W/e64-frag.out")"
check "spec 064b E2E: el fragmento del reporte con el marco de la página y el resumen cambiado da 200 text/html con el resumen nuevo, sin página alrededor" \
  "[ '$FRAG64_CODE' = 200 ] && [ -n '$MARCO64' ] && [ '$FRAG64_TIPO' = 'text/html' ] && [ '$FRAG64_NUEVO' -ge 1 ] && [ '$FRAG64_PAGINA' = 0 ]"
LEDGER64_ANT="$(sha256sum "$W/root64b/engagements/ws64a/findings.jsonl" | cut -d' ' -f1)"
python3 -I "$REPO/.claude/tools/findings.py" add --ledger "$W/root64b/engagements/ws64a/findings.jsonl" \
  --title "Spec064 Fila extra" --severity low --target 10.0.0.64 --artifact ev64.txt --quote PROOF64 \
  --summary "Sum64 extra" --remediation "Fix64" >/dev/null
LEDGER64_DESPUES="$(sha256sum "$W/root64b/engagements/ws64a/findings.jsonl" | cut -d' ' -f1)"
FRAG64_STALE="$(POST64 "${URL64B}w/ws64a/reporte/fragmento" "$W/e64-p1.html" "$W/e64-frag-stale.out" "accion=previsualizar" "resumen=FRAG64-STALE")"
FRAG64_STALE_BYTES="$(wc -c < "$W/e64-frag-stale.out")"
DRAFT64_SHA_STALE="$(sha256sum "$DRAFT64" | cut -d' ' -f1)"; DRAFT64_MT_STALE="$(stat -c '%y' "$DRAFT64")"
check "spec 064b E2E: con el ledger crecido el mismo POST da 409 con el cuerpo vacío y el borrador conserva sha256 y mtime" \
  "[ '$FRAG64_STALE' = 409 ] && [ '$FRAG64_STALE_BYTES' = 0 ] && [ '$DRAFT64_SHA_STALE' = '$DRAFT64_SHA' ] && [ '$DRAFT64_MT_STALE' = '$DRAFT64_MT' ] && [ '$LEDGER64_DESPUES' != '$LEDGER64_ANT' ]"
# captura pegada, con la galería ya viva: multipart con la ficha de #captura
LEDGER64_CAP_ANT="$(sha256sum "$W/root64b/engagements/ws64a/findings.jsonl" | cut -d' ' -f1)"
curl -fsS "${URL64B}w/ws64a/reporte?tipo=md64-e2e&idioma=es" > "$W/e64-p2.html"
CAP64_FICHA="$(form_value "$W/e64-p2.html" 'action="/w/ws64a/reporte/captura"' ficha)"
CAP64_CODE="$(curl -s -o "$W/e64-cap.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F "ficha=$CAP64_FICHA" -F "archivo=@$W/cap64-nueva.png;type=image/png" "${URL64B}w/ws64a/reporte/captura")"
CAP64_CUERPO="$(cat "$W/e64-cap.out")"
CAP64_BYTES="$(wc -c < "$W/e64-cap.out")"
CAP64_ARCHIVO="$([ -f "$W/root64b/engagements/ws64a/evidencia/$SHA64_NUEVA.png" ] && echo si || echo no)"
CAP64_INDICE="$(grep -c "$SHA64_NUEVA" "$W/root64b/engagements/ws64a/evidencia/galeria.jsonl" 2>/dev/null)"
LEDGER64_CAP="$(sha256sum "$W/root64b/engagements/ws64a/findings.jsonl" | cut -d' ' -f1)"
DRAFT64_SHA_CAP="$(sha256sum "$DRAFT64" | cut -d' ' -f1)"
check "spec 064b E2E: el multipart con la ficha de #captura da 200 y su cuerpo es el sha256 de 64 hex de la imagen" \
  "[ '$CAP64_CODE' = 200 ] && [ '$CAP64_BYTES' = 64 ] && [ '$CAP64_CUERPO' = '$SHA64_NUEVA' ]"
check "spec 064b E2E: la subida deja evidencia/<sha>.png y su alta en el índice, con el ledger y el borrador intactos" \
  "[ '$CAP64_ARCHIVO' = si ] && [ '$CAP64_INDICE' -ge 1 ] && [ '$LEDGER64_CAP' = '$LEDGER64_CAP_ANT' ] && [ '$DRAFT64_SHA_CAP' = '$DRAFT64_SHA' ]"
RESUMEN_PEGADA="$(printf 'FRAG64-PEGADA\n\n![Captura 1](captura:%s)' "$SHA64_NUEVA")"
FRAG64_CAP="$(POST64 "${URL64B}w/ws64a/reporte/fragmento" "$W/e64-p2.html" "$W/e64-frag-cap.out" "accion=previsualizar" "resumen=$RESUMEN_PEGADA")"
FRAG64_CAP_DATA="$(grep -c 'data:image/png;base64,' "$W/e64-frag-cap.out")"
FRAG64_CAP_FIG="$(grep -c '<figure' "$W/e64-frag-cap.out")"
check "spec 064b E2E: el fragmento con la cita de la captura recién subida da 200 y dibuja la figura con su data: (P-2a)" \
  "[ '$FRAG64_CAP' = 200 ] && [ '$FRAG64_CAP_DATA' -ge 1 ] && [ '$FRAG64_CAP_FIG' -ge 1 ]"
# The first upload keeps the same picker in the frame. A frame from before saving is still stale.
curl -fsS "${URL64B}w/ws64v/reporte?tipo=md64-e2e&idioma=es" > "$W/e64-v0.html"
GUARD64V="$(POST64 "${URL64B}w/ws64v/reporte/borrador" "$W/e64-v0.html" "$W/e64-guard-v.out" "accion=guardar" "resumen=T7-VACIA")"
curl -fsS "${URL64B}w/ws64v/reporte?tipo=md64-e2e&idioma=es" > "$W/e64-v1.html"
MARCO64V="$(field "$W/e64-v1.html" marco)"
CAP64V_CODE="$(curl -s -o "$W/e64-cap-v.out" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -F "ficha=$(form_value "$W/e64-v1.html" 'action="/w/ws64v/reporte/captura"' ficha)" -F "archivo=@$W/cap64-vacia.png;type=image/png" "${URL64B}w/ws64v/reporte/captura")"
CAP64V_CUERPO="$(cat "$W/e64-cap-v.out")"
RESUMEN_VACIA="$(printf 'T7-VACIA\n\n![Captura 1](captura:%s)' "$SHA64_VACIA")"
FRAG64V="$(POST64 "${URL64B}w/ws64v/reporte/fragmento" "$W/e64-v1.html" "$W/e64-frag-v.out" "accion=previsualizar" "resumen=$RESUMEN_VACIA")"
FRAG64V_FIG="$(grep -c 'data:image/png;base64,' "$W/e64-frag-v.out")"
FRAG64V_STALE="$(POST64 "${URL64B}w/ws64v/reporte/fragmento" "$W/e64-v1.html" "$W/e64-stale-v.out" "accion=previsualizar" "resumen=$RESUMEN_VACIA" "marco=$(field "$W/e64-v0.html" marco)")"
NAT64V="$(POST64 "${URL64B}w/ws64v/reporte/borrador" "$W/e64-v1.html" "$W/e64-nat-v.out" "accion=previsualizar" "resumen=$RESUMEN_VACIA")"
NAT64V_CITA="$(grep -c "captura:$SHA64_VACIA" "$W/e64-nat-v.out")"
NAT64V_FIG="$(grep -c 'data:image/png;base64,' "$W/e64-nat-v.out")"
check "spec 064b E2E: la primera captura se ve en el fragmento y en la vista nativa sin recargar la página" \
  "[ '$GUARD64V' = 303 ] && [ -n '$MARCO64V' ] && grep -q 'class=\"md-cap\" hidden' '$W/e64-v1.html' && [ '$CAP64V_CODE' = 200 ] && [ '$CAP64V_CUERPO' = '$SHA64_VACIA' ] && [ '$FRAG64V' = 200 ] && [ '$FRAG64V_FIG' -ge 1 ] && [ '$NAT64V' = 200 ] && [ '$NAT64V_CITA' -ge 1 ] && [ '$NAT64V_FIG' -ge 1 ]"
check "spec 064b E2E: tras la primera captura un marco anterior al guardado sigue dando 409 vacío" \
  "[ '$FRAG64V_STALE' = 409 ] && [ ! -s '$W/e64-stale-v.out' ]"
kill -INT "$SERVE64B_PID" 2>/dev/null
poll "! kill -0 $SERVE64B_PID"
SERVE64B_PID=""
GIT64B_POST="$({ git -C "$REPO" status --porcelain || true; })"
check "spec 064b E2E: el bloque no toca el árbol de trabajo (git status --porcelain igual antes y después)" "[ '$GIT64B_POST' = '$GIT64B_ANT' ]"

# Spec 066 W1: lanzador de pruebas con doble de frontera de procesos antes de findings_web.main()
check "spec 066 W1: el doble de frontera C1-v1-r2 pasa sus controles negativos y positivos" "python3 -I '$REPO/.claude/tools/findings_pdf_double.py' --selftest"
PORT66="$(report_test_free_port)"
PDF_DOUBLE_DIR="$W/pdf-double-w1"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$PDF_DOUBLE_DIR" serve --root "$W/root" --port "$PORT66" > "$W/serve66.out" 2> "$W/serve66.err" &
SERVE66_PID=$!
poll "[ -s '$W/serve66.out' ]"
URL66="$(head -n1 "$W/serve66.out")"
check "spec 066 W1: el lanzador con doble entrega la URL en la primera línea y sirve GET reporte con sello confirmado" \
  "[ '$URL66' = 'http://127.0.0.1:$PORT66/' ] && [ -s '$PDF_DOUBLE_DIR/installed.seal' ] && [ \"\$(curl -s -o '$W/report66.html' -w '%{http_code}' '${URL66}w/demo-ws/reporte?idioma=es')\" = 200 ]"
PDF66_DATA_ONLY="tipo=tecnico&idioma=es&plantilla=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&logo=ninguno&logo_cliente=ninguno&ledger=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&borrador=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
PDF66_VALID_FIELDS="${PDF66_DATA_ONLY}&ficha=0000000000000000000000000000000000000000000000000000000000000000"
PDF66_OVER="$(printf '%s&pad=%02049d' "$PDF66_VALID_FIELDS" 0)"
check "spec 066 W2: GET reporte.pdf da 404, PUT da 405, consulta adicional da 400, Content-Type ausente da 400 y campo de datos faltante da 400" \
  "[ \"\$(curl -s -o /dev/null -w '%{http_code}' '${URL66}w/demo-ws/reporte.pdf')\" = 404 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X PUT '${URL66}w/demo-ws/reporte.pdf')\" = 405 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '$PDF66_VALID_FIELDS' '${URL66}w/demo-ws/reporte.pdf?extra=1')\" = 400 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type:' --data '$PDF66_VALID_FIELDS' '${URL66}w/demo-ws/reporte.pdf')\" = 400 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data 'tipo=tecnico&idioma=es' '${URL66}w/demo-ws/reporte.pdf')\" = 400 ]"
check "spec 066 W2: Sec-Fetch-Site ajeno, ficha ausente, ficha vacía y ficha falsa dan 403, y cuerpo sobre PDF_POST_MAX_BODY da 413 (incluso con query)" \
  "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: cross-site' --data '$PDF66_VALID_FIELDS' '${URL66}w/demo-ws/reporte.pdf')\" = 403 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '$PDF66_DATA_ONLY' '${URL66}w/demo-ws/reporte.pdf')\" = 403 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '${PDF66_DATA_ONLY}&ficha=' '${URL66}w/demo-ws/reporte.pdf')\" = 403 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '$PDF66_VALID_FIELDS' '${URL66}w/demo-ws/reporte.pdf')\" = 403 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '$PDF66_OVER' '${URL66}w/demo-ws/reporte.pdf')\" = 413 ] && [ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '$PDF66_OVER' '${URL66}w/demo-ws/reporte.pdf?extra=1')\" = 413 ]"
DIGEST66="$(sed -n 's/.*Ledger SHA-256: <code>\([0-9a-f]*\)<\/code>.*/\1/p' "$W/report66.html")"
# Los bloques anteriores dejaron un borrador guardado en demo-ws: desde 064a la descarga exige los mismos
# pins que la propia página publica en su enlace (ledger + borrador + plantilla + marcas). Se piden tal cual.
PINES66_MD="$(python3 -I -c 'from pathlib import Path; import html, re, sys; print(html.unescape(re.search(r"href=\"(/w/demo-ws/reporte\.md\?[^\"]+)\"", Path(sys.argv[1]).read_text(encoding="utf-8"))[1]))' "$W/report66.html")"
PINES66_HTML="$(python3 -I -c 'from pathlib import Path; import html, re, sys; print(html.unescape(re.search(r"href=\"(/w/demo-ws/reporte\.html\?[^\"]+)\"", Path(sys.argv[1]).read_text(encoding="utf-8"))[1]))' "$W/report66.html")"
PINES66_PRINT="${PINES66_HTML/\.html/.imprimir}"
CODE66_MD="$(curl -s -o "$W/w66.md" -w '%{http_code}' "${URL66}${PINES66_MD#/}")"
CODE66_HTML="$(curl -s -o "$W/w66.html" -w '%{http_code}' "${URL66}${PINES66_HTML#/}")"
CODE66_PRINT="$(curl -s -o "$W/w66.print.html" -D "$W/w66.print.headers" -w '%{http_code}' "${URL66}${PINES66_PRINT#/}")"
CENT66_MD="$(grep -c 'needle\|Remediación ñ' "$W/w66.md")"
CENT66_HTML="$(grep -c 'needle\|Remediación ñ' "$W/w66.html")"
CENT66_PRINT="$(grep -c 'needle\|Remediación ñ' "$W/w66.print.html")"
CD66_PRINT="$(grep -ci '^Content-Disposition:' "$W/w66.print.headers")"
check "spec 066 W3: los GET históricos .md/.html/.imprimir conservan centinelas y 200 con cero llamadas CLI" \
  "[ -n '$DIGEST66' ] && [ -n '$PINES66_MD' ] && [ '$CODE66_MD' = 200 ] && [ '$CODE66_HTML' = 200 ] && [ '$CODE66_PRINT' = 200 ] && [ '$CENT66_MD' -ge 1 ] && [ '$CENT66_HTML' -ge 1 ] && [ '$CENT66_PRINT' -ge 1 ] && [ '$CD66_PRINT' = 0 ] && [ -s '$PDF_DOUBLE_DIR/installed.seal' ] && [ ! -s '$PDF_DOUBLE_DIR/events.jsonl' ]"
PDF66_NATIVE_BODY="$(python3 -I -c 'from pathlib import Path; import re, sys; from urllib.parse import urlencode; h = Path(sys.argv[1]).read_text(encoding="utf-8"); f = re.search(r"<form class=\"pdf-dl\"[^>]*>.*?</form>", h, re.S); print(urlencode(re.findall(r"<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"", f.group(0))) if f else "")' "$W/report66.html")"
check "spec 066 W6/W7: el menú Más acciones dibuja el formulario PDF y su POST nativo sin JS llega al aviso 503 con cero CLI" \
  "grep -q 'Descargar PDF (con índice)' '$W/report66.html' && [ -n '$PDF66_NATIVE_BODY' ] && [ \"\$(curl -s -o '$W/pdf66-native.html' -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' --data '$PDF66_NATIVE_BODY' '${URL66}w/demo-ws/reporte.pdf')\" = 503 ] && grep -q 'Volver al reporte' '$W/pdf66-native.html'"
# Spec 066 W5: respuesta real por HTTP con el doble instalado. Un POST con los valores REALES del formulario
# «Descargar PDF (con índice)» de W6 (incluida su ficha, firmada por el servidor) -> 200 application/pdf.
# El controlador real construye argv y el entorno. El doble intercepta cada proceso.
PORT66W5="$(report_test_free_port)"
PDF_DOUBLE_W5="$W/pdf-double-w5"
python3 -I -c '
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from findings_pdf_double import C1_SAMPLES
pathlib.Path(sys.argv[1]).write_text(json.dumps([
    {"verb": "run", "body": C1_SAMPLES["output-shape.pdf"][0].decode(), "rc": 0},
    {"verb": "run", "body": "", "rc": 78, "stderr": "CENTINELA-W5-STDERR"},
]), encoding="utf-8")
' "$W/w5-resp.json" "$REPO/.claude/tools"
LEDGER66_ANT="$(sha256sum "$W/root/engagements/demo-ws/findings.jsonl" | cut -d' ' -f1)"
MT66_ANT="$(stat -c '%y' "$W/root/engagements/demo-ws/findings.jsonl")"
python3 -I "$REPO/tools/report-test-serve.py" --double-dir "$PDF_DOUBLE_W5" --responses "$W/w5-resp.json" serve --root "$W/root" --port "$PORT66W5" > "$W/serve66w5.out" 2> "$W/serve66w5.err" &
SERVE66W5_PID=$!
poll "[ -s '$W/serve66w5.out' ]"
URL66W5="$(head -n1 "$W/serve66w5.out")"
curl -fsS "${URL66W5}w/demo-ws/reporte?idioma=es" > "$W/w5-page.html"
python3 -I -c '
import sys, urllib.parse as up
from html.parser import HTMLParser
from pathlib import Path
class P(HTMLParser):
    def __init__(s):
        super().__init__(); s.on = False; s.fields = {}
    def handle_starttag(s, t, a):
        d = dict(a)
        if t == "form" and d.get("action", "").endswith("/reporte.pdf"): s.on = True
        if not s.on or t != "input": return
        n = d.get("name")
        if not n: return
        if d.get("type") in ("submit", "button"): return
        s.fields[n] = d.get("value", "")
        if d.get("type") == "checkbox" and "checked" not in d: s.fields.pop(n, None)
    def handle_endtag(s, t):
        if t == "form": s.on = False
p = P(); p.feed(Path(sys.argv[1]).read_text())
Path(sys.argv[2]).write_text(up.urlencode(p.fields))
print(len(p.fields))
' "$W/w5-page.html" "$W/w5-body.txt" > "$W/w5-nfields"
W5_NFIELDS="$(cat "$W/w5-nfields")"
CODE66_W5="$(curl -s -o "$W/w5.pdf" -D "$W/w5.headers" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Origin: http://127.0.0.1:'"$PORT66W5" -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "@$W/w5-body.txt" "${URL66W5}w/demo-ws/reporte.pdf")"
W5_CT="$(grep -ic '^content-type: application/pdf' "$W/w5.headers")"
W5_CTOTAL="$(grep -ic '^content-type:' "$W/w5.headers")"
W5_DISP="$(grep -i '^content-disposition:' "$W/w5.headers" | head -1 | tr -d '\r')"
W5_SHA="$(sha256sum "$W/w5.pdf" | cut -d' ' -f1)"
W5_BYTES="$(wc -c < "$W/w5.pdf")"
W5_MAGIC="$(head -c 5 "$W/w5.pdf")"
W5_NOSNIFF="$(grep -ic '^x-content-type-options: nosniff' "$W/w5.headers")"
W5_NOSTORE="$(grep -ic '^cache-control: no-store' "$W/w5.headers")"
W5_CORP="$(grep -ic '^cross-origin-resource-policy: same-origin' "$W/w5.headers")"
W5_CSP="$(grep -i '^content-security-policy:' "$W/w5.headers" | head -1 | tr -d '\r' | cut -d' ' -f2-)"
W5_NOMBRE="demo-ws-reporte-tecnico-es.pdf"
W5_DISP_OK="$(tr -d '\r' < "$W/w5.headers" | grep -ci "^content-disposition: attachment; filename=\"$W5_NOMBRE\"$")"
W5_CSP_OK="$(tr -d '\r' < "$W/w5.headers" | grep -ci "^content-security-policy: default-src 'none'$")"
W5_REPORT="$(grep -ic '^x-gekko-report: 1' "$W/w5.headers")"
LEDGER66_POST="$(sha256sum "$W/root/engagements/demo-ws/findings.jsonl" | cut -d' ' -f1)"
MT66_POST="$(stat -c '%y' "$W/root/engagements/demo-ws/findings.jsonl")"
check "spec 066 W5: el POST con los valores reales del formulario «Descargar PDF (con índice)» (ficha incluida) da 200 con un único application/pdf, el nombre de AC9, nosniff/no-store/CORP/CSP/x-gekko-report y la muestra C1 output-shape.pdf byte a byte, sin tocar el ledger"   "[ '$CODE66_W5' = 200 ] && [ '$W5_NFIELDS' = 8 ] && [ '$W5_CT' = 1 ] && [ '$W5_CTOTAL' = 1 ] && [ '$W5_DISP_OK' = 1 ] && [ '$W5_SHA' = 1e7313ace78f0fb481a486939b4885902663102818090805515553d84e0bbfd3 ] && [ '$W5_BYTES' = 15 ] && [ '$W5_MAGIC' = '%PDF-' ] && [ '$W5_NOSNIFF' = 1 ] && [ '$W5_NOSTORE' = 1 ] && [ '$W5_CORP' = 1 ] && [ '$W5_CSP_OK' = 1 ] && [ '$W5_REPORT' = 1 ] && [ '$LEDGER66_ANT' = '$LEDGER66_POST' ] && [ '$MT66_ANT' = '$MT66_POST' ]"
python3 -I -c '
import json, sys
# Oracle INDEPENDIENTE del contrato §4.3, escrito a mano en el guion (espejo de los argv_43/env_43 que WS
# fija en selftest_spec066_w5). El argv y el entorno esperados son independientes del controlador:
# la comparación por igualdad detecta cualquier deriva entre lo que invoca el arnés y lo que manda el contrato.
policy, runtime, home, conf, cfg, image, run_name, salida = sys.argv[1:9]
argv = ["/usr/bin/podman", f"--default-mounts-file={policy}", "run", "--rm", "-i", "--name", run_name,
        "--pull", "never", "--network", "none", "--ipc", "none", "--read-only", "--read-only-tmpfs=false",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=33554432", "--user", "10001:10001", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--security-opt", "mask=/run/secrets", "--pids-limit", "64",
        "--cpus", "1", "--memory", "536870912", "--memory-swap", "536870912", "--ulimit", "core=0",
        "--log-driver", "none", "--timeout", "30", "--no-hosts", "--http-proxy=false", image]
env = {"PATH": "/usr/bin:/bin", "HOME": home, "XDG_RUNTIME_DIR": runtime,
       "CONTAINERS_CONF": conf, "LC_ALL": "C", "XDG_CONFIG_HOME": cfg}
with open(salida, "w") as output:
    json.dump({"argv": argv, "env": env}, output, sort_keys=True)
' "$PDF_DOUBLE_W5/runtime/gekko-pdf-policy/empty" "$PDF_DOUBLE_W5/runtime" "$PDF_DOUBLE_W5/home" "$PDF_DOUBLE_W5/cfg/containers.conf" "$PDF_DOUBLE_W5/cfg" "sha256:be267583624585052ec0c5eecb90ad931072976b781a13b2a5cf9da603c2dee2" "{random}" "$W/w5-esperado.json"
python3 -I -c '
import json, pathlib, sys
d, esperado = pathlib.Path(sys.argv[1]), json.loads(pathlib.Path(sys.argv[2]).read_text())
evs = [json.loads(l) for l in (d / "events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
at = [e for e in evs if e.get("kind") == "attempt"]
runs = [e for e in at if e.get("class") == "run"]
rec = runs[0] if len(runs) == 1 else {}
import re
if rec:
    suffix = rec["argv"][6]
    assert re.fullmatch(r"gekko-pdf-(?!0{32}$)[0-9a-f]{32}", suffix)
    esperado["argv"][6] = suffix
    assert [e["argv"][2] for e in at] == ["info","image","ps","run","ps"]
fails = (d / "failures.jsonl").read_text(encoding="utf-8").strip() if (d / "failures.jsonl").exists() else ""
print("runs=%d query=%d cleanup=%d unexpected=%d argv_ok=%s env_ok=%s env_keys=%s env_withheld=%s HOME=%s CONF=%s XDG=%s RUNTIME=%s PATHV=%s LC=%s fails=%d" % (
    len(runs), sum(1 for e in at if e.get("class") == "query"), sum(1 for e in at if e.get("class") == "cleanup"),
    sum(1 for e in at if e.get("class") in ("unexpected", "execv")),
    rec.get("argv") == esperado["argv"], rec.get("env") == esperado["env"],
    "si" if rec.get("env_keys") == sorted(esperado["env"]) else "no",
    "si" if rec.get("env_values_withheld") else "no",
    rec.get("env", {}).get("HOME", "-"), rec.get("env", {}).get("CONTAINERS_CONF", "-"),
    rec.get("env", {}).get("XDG_CONFIG_HOME", "-"), rec.get("env", {}).get("XDG_RUNTIME_DIR", "-"),
    rec.get("env", {}).get("PATH", "-"), rec.get("env", {}).get("LC_ALL", "-"), len(fails.splitlines())))
' "$PDF_DOUBLE_W5" "$W/w5-esperado.json" > "$W/w5-doble.txt"
W5_RUNS="$(sed -n 's/.*runs=\([0-9]*\).*/\1/p' "$W/w5-doble.txt")"
W5_QUERY="$(sed -n 's/.*query=\([0-9]*\).*/\1/p' "$W/w5-doble.txt")"
W5_CLEAN="$(sed -n 's/.*cleanup=\([0-9]*\).*/\1/p' "$W/w5-doble.txt")"
W5_UNEXP="$(sed -n 's/.*unexpected=\([0-9]*\).*/\1/p' "$W/w5-doble.txt")"
W5_ARGV="$(sed -n 's/.*argv_ok=\([A-Za-z]*\).*/\1/p' "$W/w5-doble.txt")"
W5_ENV="$(sed -n 's/.* env_ok=\([A-Za-z]*\).*/\1/p' "$W/w5-doble.txt")"
W5_ENVKEYS="$(sed -n 's/.*env_keys=\([a-z]*\).*/\1/p' "$W/w5-doble.txt")"
W5_FAILS="$(sed -n 's/.*fails=\([0-9]*\)/\1/p' "$W/w5-doble.txt")"
W5_HOME="$(sed -n 's/.* HOME=\([^ ]*\).*/\1/p' "$W/w5-doble.txt")"
W5_CONF="$(sed -n 's/.* CONF=\([^ ]*\).*/\1/p' "$W/w5-doble.txt")"
W5_XDG="$(sed -n 's/.* XDG=\([^ ]*\).*/\1/p' "$W/w5-doble.txt")"
W5_RT="$(sed -n 's/.* RUNTIME=\([^ ]*\).*/\1/p' "$W/w5-doble.txt")"
W5_PATHV="$(sed -n 's/.* PATHV=\([^ ]*\).*/\1/p' "$W/w5-doble.txt")"
W5_LC="$(sed -n 's/.* LC=\([^ ]*\).*/\1/p' "$W/w5-doble.txt")"
W5_WITHHELD="$(sed -n 's/.*env_withheld=\([a-z]*\).*/\1/p' "$W/w5-doble.txt")"
check "spec 066 W5: el doble registró el «run» del controlador con el argv y el entorno esperados de §4.3 (PATH/HOME/XDG_RUNTIME_DIR/CONTAINERS_CONF/LC_ALL/XDG_CONFIG_HOME sintéticos, cero entorno heredado) y cuatro consultas, cero cleanup, llamadas inesperadas, procesos reales y fallos del arnés"   "[ '$W5_RUNS' = 1 ] && [ '$W5_QUERY' = 4 ] && [ '$W5_CLEAN' = 0 ] && [ '$W5_UNEXP' = 0 ] && [ '$W5_ARGV' = True ] && [ '$W5_ENV' = True ] && [ '$W5_ENVKEYS' = si ] && [ '$W5_WITHHELD' = no ] && [ '$W5_PATHV' = /usr/bin:/bin ] && [ '$W5_LC' = C ] && [ '$W5_HOME' = '$PDF_DOUBLE_W5/home' ] && [ '$W5_CONF' = '$PDF_DOUBLE_W5/cfg/containers.conf' ] && [ '$W5_XDG' = '$PDF_DOUBLE_W5/cfg' ] && [ '$W5_RT' = '$PDF_DOUBLE_W5/runtime' ] && [ '$W5_FAILS' = 0 ]"
python3 -I -c '
import base64, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
evs = [json.loads(l) for l in (d / "events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
st = [e for e in evs if e.get("kind") == "stdin_consumed"]
data = base64.b64decode(st[0]["stdin_b64"]) if st else b""
import re
print("stdin=%d bytes=%d doctype=%s html=%s cab=%s pie=%s fila=%s pdf=%s centinela=%s cierre=%s" % (
    len(st), len(data), "si" if data.startswith(b"<!doctype html>") else "no",
    "si" if b"<html " in data else "no",
    "si" if b"doc-head" in data else "no",
    "si" if b"print-foot" in data else "no",
    "si" if b"confirmed report fixture" in data else "no",
    "si" if b"%PDF" in data else "no",
    "si" if b"CENTINELA" in data.upper() else "no",
    "si" if data.rstrip().endswith(b"</html>") else "no"))
' "$PDF_DOUBLE_W5" > "$W/w5-stdin.txt"
W5_SSTDIN="$(sed -n 's/.*stdin=\([0-9]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_SBYTES="$(sed -n 's/.*bytes=\([0-9]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_SDOCS="$(sed -n 's/.*doctype=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_HTML="$(sed -n 's/.*html=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_CAB="$(sed -n 's/.*cab=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_PIE="$(sed -n 's/.*pie=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_FILA="$(sed -n 's/.*fila=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_SPDF="$(sed -n 's/.*pdf=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_SCEN="$(sed -n 's/.*centinela=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
W5_SCIE="$(sed -n 's/.*cierre=\([a-z]*\).*/\1/p' "$W/w5-stdin.txt")"
check "spec 066 W5: el doble recibió sólo el HTML por stdin (un único evento: doctype, etiqueta html, cabecera y pie del documento imprimible y la fila del ledger; sin bytes de PDF y sin centinelas)"   "[ '$W5_SSTDIN' = 1 ] && [ '$W5_SBYTES' -gt 2000 ] && [ '$W5_SDOCS' = si ] && [ '$W5_HTML' = si ] && [ '$W5_CAB' = si ] && [ '$W5_PIE' = si ] && [ '$W5_FILA' = si ] && [ '$W5_SPDF' = no ] && [ '$W5_SCEN' = no ] && [ '$W5_SCIE' = si ]"
CODE66_W5_78="$(curl -s -o "$W/w5-78.pdf" -w '%{http_code}' -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Origin: http://127.0.0.1:'"$PORT66W5" -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "@$W/w5-body.txt" "${URL66W5}w/demo-ws/reporte.pdf")"
W5_78="$(grep -c 'No se pudo generar el PDF' "$W/w5-78.pdf")"
W5_78_USO="$(grep -Fc 'No se pudo generar el PDF. Usa «Exportar PDF» para imprimir desde el navegador.' "$W/w5-78.pdf")"
W5_78_RUTA="$(grep -c 'pdf-double-w5' "$W/w5-78.pdf")"
check "spec 066 W5: el segundo run simulado devuelve 78 y el POST da 502 con el aviso fijo de §4 y sin stderr" \
  "[ '$CODE66_W5_78' = 502 ] && [ '$W5_78' -ge 1 ] && [ '$W5_78_USO' -ge 1 ] && [ '$W5_78_RUTA' = 0 ] && ! grep -qi 'traceback\|pdf_run_engine\|podman\|make_engine_invoker\|/var/tmp\|CENTINELA' '$W/w5-78.pdf'"
kill -INT "$SERVE66W5_PID" 2>/dev/null || true
poll "! kill -0 $SERVE66W5_PID"
SERVE66W5_PID=""
check "spec 066 W5: el sello del doble confirma dos runs simulados, stderr descartado en el 78 y cero fallos"   "python3 -I -c 'import hashlib, json, pathlib, sys; d = pathlib.Path(sys.argv[1]); seal = json.loads((d / \"installed.seal\").read_text()); evs = [json.loads(l) for l in (d / \"events.jsonl\").read_text().splitlines() if l.strip()]; at = [e for e in evs if e.get(\"kind\") == \"attempt\"]; fails = (d / \"failures.jsonl\").read_text().strip() if (d / \"failures.jsonl\").exists() else \"\"; assert seal.get(\"c1_manifest_sha256\") == \"bf727f798f804a50d6214f5db533a4c087fd187cfb75d0657fce4d27c61da47c\" and sum(1 for e in at if e.get(\"class\") == \"run\") == 2 and [(e.get(\"rc\"), e.get(\"sha256\")) for e in evs if e.get(\"kind\") == \"stderr_discarded\"] == [(78, hashlib.sha256(b\"CENTINELA-W5-STDERR\").hexdigest())] and not fails' '$PDF_DOUBLE_W5' && ! grep -Eqi 'traceback|CENTINELA-W5-STDERR' '$W/serve66w5.out' '$W/serve66w5.err'"
check "spec 066 W1: el sello y registro del doble confirman cero fallos y cero llamadas CLI antes de detener el servidor" \
  "python3 -I -c 'import json, pathlib, sys; d = pathlib.Path(sys.argv[1]); seal = json.loads((d / \"installed.seal\").read_text()); fails = (d / \"failures.jsonl\").read_text().strip() if (d / \"failures.jsonl\").exists() else \"\"; evs = (d / \"events.jsonl\").read_text().strip() if (d / \"events.jsonl\").exists() else \"\"; assert seal.get(\"c1_manifest_sha256\") == \"bf727f798f804a50d6214f5db533a4c087fd187cfb75d0657fce4d27c61da47c\" and seal.get(\"c1_double_f_sha256\") == \"b6bd4752561e2505f1701244188993c479f359b9b441b416b014fe780fce90f4\" and not fails and not evs' '$PDF_DOUBLE_DIR'"
kill -INT "$SERVE66_PID" 2>/dev/null || true
poll "! kill -0 $SERVE66_PID"
SERVE66_PID=""

check "spec 066 W8: los servidores auxiliares instalaron el doble sin procesos imprevistos" \
  'test "$(find "$W" -path "*/pdf-other-*/installed.seal" -type f | wc -l)" = 11 && test -z "$(find "$W" -path "*/pdf-other-*/failures.jsonl" -print -quit)"'

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
