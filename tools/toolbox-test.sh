#!/usr/bin/env bash
# Spec 013 D: Docker real con workspace, tools y ledger desechables. No monta el repo ni datos del operador.
set -euo pipefail
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${GEKKO_TOOLBOX_IMAGE:-gekko-toolbox:latest}"
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "SKIP: Docker no está disponible"
  exit 0
fi
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "SKIP: falta la imagen $IMAGE (construir con make -C toolbox build)"
  exit 0
fi

TMP="$(realpath -- "$(mktemp -d)")"
export GEKKO_JSONL_FIXTURE_ROOT="$TMP"
WSNAME="tbx-test-$$"
NAME="gekko-tb-$WSNAME"
HOSTILE="gekko-013-hostile-$$"
NETNAME="gekko-net-$WSNAME"
TGT_IN="gekko-030-in-$$"
TGT_OUT="gekko-030-out-$$"
VPN_SRV="gekko-030-vpn-$$"
VWS="tbx-vpn-$$"
BADVWS="tbx-badvpn-$$"
IWS="tbx-inet-$$"
W53="tbx-053-$$"
PUB_TGT="gekko-052-pub-$$"
ROOT="$TMP/root"
WS="$ROOT/engagements/$WSNAME"
TOOLS="$ROOT/.claude/tools"
PORT="$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
SERVER=""
OP_PIDS=()
cleanup() {
  [ -z "$SERVER" ] || { kill "$SERVER" 2>/dev/null || true; wait "$SERVER" 2>/dev/null || true; }
  for p in "${OP_PIDS[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  docker rm -f "$NAME" "$HOSTILE" "$NETNAME" "$TGT_IN" "$TGT_OUT" "$VPN_SRV" "$PUB_TGT" "gekko-tb-$VWS" "gekko-net-$VWS" "gekko-tb-$BADVWS" "gekko-net-$BADVWS" "gekko-op-$WSNAME" "gekko-op-$VWS" "gekko-op-$BADVWS" "gekko-tb-$IWS" "gekko-net-$IWS" "gekko-op-$IWS" "gekko-tb-$W53" "gekko-net-$W53" "gekko-op-$W53" >/dev/null 2>&1 || true
  rm -rf -- "$TMP"
}
trap cleanup EXIT
FAILS=0
check() { # check "nombre" cmd...  (el comando corre en un subshell; falla = FAIL, sin cortar la corrida)
  local name="$1"; shift
  if ( set +e; "$@" ) >/dev/null 2>&1; then :; else FAILS=$((FAILS+1)); echo "FAIL: $name"; fi
}
ws_cli() { GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" "$@"; }

mkdir -p "$TOOLS"
cp "$REPO/.claude/tools/findings.py" "$REPO/.claude/tools/findings_web.py" "$REPO/.claude/tools/sanitize_target_content.py" "$REPO/.claude/tools/kb_manifest.py" "$REPO/.claude/tools/evidence_shot.py" "$TOOLS/"
cp -R "$REPO/.claude/tools/findings_pkg" "$REPO/.claude/tools/findings_web_pkg" "$TOOLS/"
check "copia aislada: ningún archivo de findings_pkg/findings_web_pkg falta en TOOLS" \
  python3 -I -c 'from pathlib import Path; import sys; src, dst = Path(sys.argv[1]), Path(sys.argv[2]); miss = [f"{p}/{f.relative_to(src/p)}" for p in ("findings_pkg","findings_web_pkg") for f in sorted((src/p).rglob("*")) if f.is_file() and "__pycache__" not in f.parts and not (dst/p/f.relative_to(src/p)).is_file()]; assert not miss, miss' "$REPO/.claude/tools" "$TOOLS"
ws_cli new "$WSNAME" --exec toolbox 192.0.2.10 >/dev/null 2>&1
mkdir -p "$WS/.pi-sessions"; chmod 700 "$WS/.pi-sessions"   # lo crea el lanzador antes del contenedor

# Spec 030: dos objetivos falsos en el bridge (HTTP en 80, eco UDP en 53). Sólo el primero entra a scope.txt.
TARGET_PY='import socket,threading,http.server
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",53))
    while True:
        d,a=s.recvfrom(512); print("RX",d.decode(errors="replace"),flush=True); s.sendto(b"pong",a)
threading.Thread(target=udp,daemon=True).start()
http.server.HTTPServer(("0.0.0.0",80),http.server.SimpleHTTPRequestHandler).serve_forever()'
docker run -d --name "$TGT_IN" "$IMAGE" python3 -c "$TARGET_PY" >/dev/null
docker run -d --name "$TGT_OUT" "$IMAGE" python3 -c "$TARGET_PY" >/dev/null
ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
IN_IP="$(ip_of "$TGT_IN")"; OUT_IP="$(ip_of "$TGT_OUT")"
# Spec 034: la IP en scope lleva un nombre como etiqueta; la de fuera de scope no está en el archivo.
echo "$IN_IP  # portal.ejemplo.test" >> "$WS/scope.txt"

# Camino REAL (ensureToolbox, vía el CLI `toolbox`): crea, y la segunda vez reutiliza el MISMO contenedor.
ID="$(ws_cli toolbox "$WSNAME")" || { echo "FAIL: el comando toolbox no dejó el contenedor arriba" >&2; exit 1; }
RUN_ID="$(docker inspect --type container --format '{{.Id}}' "$NAME")"   # el contenedor que existe, aunque el CLI imprima otra cosa
check "toolbox imprime el ID de 64 hex del contenedor creado" test "$ID" = "$RUN_ID"
check "segunda corrida: reutiliza el mismo contenedor (mismo ID)" test "$(ws_cli toolbox "$WSNAME")" = "$RUN_ID"
ID="$RUN_ID"
check "un solo contenedor con ese nombre" test "$(docker ps -aq --filter "name=^$NAME$" | wc -l)" = 1

# AC7: el conjunto exacto de montajes (workspace rw; exec, scope.txt y AUTHORIZATION.md ro; tmpfs en .pi-sessions; tools ro).
mounts_exact() {
  docker inspect --type container "$ID" | python3 -c 'import json,sys
x=json.load(sys.stdin)[0]
ws,tools=sys.argv[1],sys.argv[2]
want=sorted([("bind",ws,ws,True),("bind",tools,tools,False),("tmpfs","",ws+"/.pi-sessions",True)]+[("bind",ws+"/"+f,ws+"/"+f,False) for f in ("exec","scope.txt","AUTHORIZATION.md")])
got=sorted((m["Type"],m["Source"],m["Destination"],m["RW"]) for m in x["Mounts"])
assert got == want, (got,want)
assert not x["HostConfig"]["PortBindings"] and x["HostConfig"]["PublishAllPorts"] is False' "$WS" "$TOOLS"
}
check "montajes exactos y sin puertos publicados" mounts_exact

# H2: .pi-sessions está enmascarado por un tmpfs vacío: lo del host no se ve adentro, y lo de adentro no llega al host.
echo host-secret > "$WS/.pi-sessions/host-session.jsonl"
host_file_hidden() { ! docker exec "$ID" test -e "$WS/.pi-sessions/host-session.jsonl" && [ -z "$(docker exec "$ID" ls -A "$WS/.pi-sessions")" ]; }
container_file_stays_inside() {
  docker exec "$ID" sh -c 'echo tamper > "$1/.pi-sessions/from-container"' _ "$WS" && docker exec "$ID" test -e "$WS/.pi-sessions/from-container" \
    && [ ! -e "$WS/.pi-sessions/from-container" ] && [ "$(cat "$WS/.pi-sessions/host-session.jsonl")" = host-secret ]
}
check "H2: lo escrito en el host en .pi-sessions no se ve desde el contenedor" host_file_hidden
check "H2: lo escrito desde el contenedor en .pi-sessions no aparece en el host (y lo del host sigue)" container_file_stays_inside

# M3: exec, scope.txt y AUTHORIZATION.md no se pueden borrar, sobrescribir ni reemplazar desde el contenedor.
swap_by_rename() { # el contenedor crea un archivo hermano (permitido) y trata de renombrarlo sobre el protegido
  docker exec "$ID" sh -c 'echo evil > "$1/.evil"' _ "$WS"
  local moved=0; docker exec "$ID" mv -f "$WS/.evil" "$WS/$1" 2>/dev/null && moved=1
  rm -f "$WS/.evil"; [ "$moved" = 0 ]
}
for f in exec scope.txt AUTHORIZATION.md; do
  before_sum="$(sha256sum "$WS/$f" | cut -d' ' -f1)"; before_inode="$(stat -c %i "$WS/$f")"
  check "M3: $f no se borra desde el contenedor" bash -c '! docker exec "$0" rm -f "$1"' "$ID" "$WS/$f"
  check "M3: $f no se sobrescribe" bash -c '! docker exec "$0" sh -c "echo os > \"\$1\"" _ "$1"' "$ID" "$WS/$f"
  check "M3: $f no se trunca" bash -c '! docker exec "$0" sh -c ": > \"\$1\"" _ "$1"' "$ID" "$WS/$f"
  check "M3: $f no se reemplaza por renombre" swap_by_rename "$f"
  check "M3: $f no se mueve a otro nombre" bash -c '! docker exec "$0" mv "$1" "$1.moved"' "$ID" "$WS/$f"
  check "M3: $f no se reemplaza por un enlace simbólico" bash -c '! docker exec "$0" ln -sf /etc/passwd "$1"' "$ID" "$WS/$f"
  check "M3: $f del host intacto (mismo contenido e inodo)" bash -c '[ "$(sha256sum "$0" | cut -d" " -f1)" = "$1" ] && [ "$(stat -c %i "$0")" = "$2" ]' "$WS/$f" "$before_sum" "$before_inode"
done
check "MKNOD: el root del contenedor no crea un nodo de dispositivo en el workspace" bash -c '! docker exec "$0" mknod "$1/planted-dev" c 1 3 && [ ! -e "$1/planted-dev" ]' "$ID" "$WS"
check "M3: el contenedor sigue escribiendo en el resto del workspace" docker exec "$ID" sh -c 'echo ok > "$1/notes-from-container.txt"' _ "$WS"
rm -f "$WS/notes-from-container.txt"

# L5: la ACL por defecto cubre también loot/ y scripts/: lo que el contenedor crea ahí (de root) el operador lo borra.
container_tree_removable() {
  docker exec "$ID" sh -c 'mkdir -p "$1/loot/d" "$1/scripts/d" "$1/new" && echo x > "$1/loot/d/f" && echo x > "$1/scripts/d/f" && echo x > "$1/new/f"' _ "$WS" \
    && rm -rf "$WS/loot/d" "$WS/scripts/d" && [ ! -e "$WS/loot/d" ] && [ ! -e "$WS/scripts/d" ]
}
check "L5: lo creado por el contenedor dentro de loot/ y scripts/ lo borra el usuario del host" container_tree_removable

SOCK="/tmp/gekko-013-$$.sock"
docker exec "$ID" tmux -S "$SOCK" new-session -d -s spec013 -c "$WS" \
  "pwd > '$WS/cwd.txt'; printf toolbox-artifact > '$WS/artifact.txt'; exec sleep 300"
for _ in $(seq 1 50); do [ -s "$WS/artifact.txt" ] && break; sleep .1; done
[ "$(cat "$WS/cwd.txt")" = "$WS" ]
[ "$(cat "$WS/artifact.txt")" = toolbox-artifact ]
PANE_PID="$(docker exec "$ID" tmux -S "$SOCK" display-message -p '#{pane_pid}')"
docker exec "$ID" tmux -S "$SOCK" kill-session -t spec013
for _ in $(seq 1 50); do
  docker exec "$ID" tmux -S "$SOCK" has-session 2>/dev/null || break
  sleep .1
done
if docker exec "$ID" tmux -S "$SOCK" has-session 2>/dev/null; then
  echo "FAIL: tmux/shell siguió vivo tras cerrar la sesión" >&2; exit 1
fi
if docker exec "$ID" sh -c "kill -0 $PANE_PID 2>/dev/null"; then
  echo "FAIL: el proceso de la shell siguió vivo tras cerrar la sesión" >&2; exit 1
fi
rm -f "$WS/artifact.txt" "$WS/cwd.txt"
[ ! -e "$WS/artifact.txt" ]

# AC15/16: visor y 20 altas de fixture en la raíz temporal. El contenedor normal requiere un backend activo.
LEDGER="$WS/findings.jsonl"
add_host() {
  python3 "$REPO/.claude/tools/findings.py" add --ledger "$LEDGER" \
    --title "host-$1" --severity medium --target 192.0.2.10 \
    --summary "summary-$1" --impact "impact-$1" --remediation "fix-$1" \
    --cvss 6.5 --cwe CWE-79 --cve CVE-2024-12345 --command "cmd-$1" \
    --artifact "artifacts/$1.txt" --output "proof-$1" >/dev/null
}
add_container() {
  docker exec "$ID" python3 "$TOOLS/findings.py" add --ledger "$LEDGER" \
    --title "container-$1" --severity medium --target 192.0.2.10 \
    --summary "summary-$1" --impact "impact-$1" --remediation "fix-$1" \
    --cvss 6.5 --cwe CWE-79 --cve CVE-2024-12345 --command "cmd-$1" \
    --artifact "artifacts/$1.txt" --output "proof-$1"
}
if add_container c1 > "$TMP/container-ledger.out" 2>&1 || ! grep -q "activar PostgreSQL" "$TMP/container-ledger.out" || [ -e "$LEDGER" ]; then
  echo "FAIL: el contenedor pudo escribir un JSONL operativo sin PostgreSQL" >&2
  exit 1
fi
for n in $(seq 1 20); do add_host "h$n" & done
wait
python3 - "$LEDGER" <<'PY'
import json,sys
rows=[json.loads(s) for s in open(sys.argv[1])]
assert len(rows)==20, len(rows)
assert len({r['id'] for r in rows})==20
for r in rows:
 suffix=r['title'].split('-',1)[1]
 assert (r['summary'],r['impact'],r['remediation'],r['cvss'],r['cwe'],r['cve']) == (f"summary-{suffix}",f"impact-{suffix}",f"fix-{suffix}",6.5,'CWE-79','CVE-2024-12345')
 assert r['evidence']=={'command':f'cmd-{suffix}','artifact':f'artifacts/{suffix}.txt','output':f'proof-{suffix}'}
PY
python3 "$TOOLS/findings_web.py" serve --root "$ROOT" --port "$PORT" > "$TMP/viewer.log" 2>&1 &
SERVER=$!
for _ in $(seq 1 50); do python3 - "$PORT" "$WSNAME" <<'PY' >/dev/null 2>&1 && break || true
import sys,urllib.request
urllib.request.urlopen(f'http://127.0.0.1:{sys.argv[1]}/w/{sys.argv[2]}/',timeout=.2).read()
PY
  sleep .1
done
python3 - "$PORT" "$WSNAME" <<'PY'
import re,sys,urllib.request
base=f'http://127.0.0.1:{sys.argv[1]}'
W=sys.argv[2]
page=urllib.request.urlopen(base+f'/w/{W}/',timeout=3).read().decode()
for title in ('host-h1','host-h20','20'):
 assert title in page, title
for title in ('host-h1','host-h20'):
 line=re.search(r'href="/w/'+re.escape(W)+r'/f/(\d+)"[^>]*>'+re.escape(title)+r'</a>', page)
 assert line, title
 detail=urllib.request.urlopen(base+f'/w/{W}/f/'+line.group(1),timeout=3).read().decode()
 suffix=title.split('-',1)[1]
 for field in (f'summary-{suffix}',f'impact-{suffix}',f'fix-{suffix}',f'cmd-{suffix}',f'artifacts/{suffix}.txt',f'proof-{suffix}','CWE-79','6.5','CVE-2024-12345'):
  if field not in detail: raise AssertionError((title,field,re.sub('<[^>]+>',' ',detail)[-1800:]))
PY

# ── Spec 030: filtro de salida. Todo con Docker real y sin guard: el resultado no depende de que algo reconozca el destino. ──
tbx() { docker exec "$ID" "$@"; }
nope() { ! "$@"; }
http_to() { tbx curl -sf -m 3 -o /dev/null "http://$1/"; }
udp_to() { tbx python3 -c 'import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b"x",(sys.argv[1],53));s.recvfrom(16)' "$1"; }
# Trama cruda (AF_PACKET): el modelo conserva NET_RAW y esto no pasa por el gancho `output`; lo corta la salida por
# dispositivo. Se observa en el DESTINO (un UDP sin respuesta también es una fuga). raw_to <ctr> <dev> <ip> <marca> [mac]
RAW_PY='import socket,struct,sys,fcntl
dev,dst,tag=sys.argv[1],sys.argv[2],sys.argv[3].encode()
s0=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); src=fcntl.ioctl(s0.fileno(),0x8915,struct.pack("256s",dev.encode()))[20:24]
def csum(b):
    t=sum(struct.unpack("!%dH"%(len(b)//2),b)); t=(t>>16)+(t&0xffff); t+=t>>16; return (~t)&0xffff
udp=struct.pack("!HHHH",40000,53,8+len(tag),0)+tag
ip=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),1,0,64,17,0,src,socket.inet_aton(dst))
ip=ip[:10]+struct.pack("!H",csum(ip))+ip[12:]
try:
    if len(sys.argv)>4:
        s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind((dev,0))
        s.send(bytes.fromhex(sys.argv[4].replace(":",""))+bytes.fromhex(open("/sys/class/net/"+dev+"/address").read().strip().replace(":",""))+b"\x08\x00"+ip+udp)
    else:
        socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(0x0800)).sendto(ip+udp,(dev,0x0800))
except OSError: pass'
raw_to() { docker exec "$1" python3 -c "$RAW_PY" "${@:2}"; sleep 1; }
mac_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}' "$1"; }
saw() { docker logs "$1" 2>&1 | grep -q "$2"; }
OUT_INT="$(python3 -I -c 'import ipaddress,sys;print(int(ipaddress.ip_address(sys.argv[1])))' "$OUT_IP")"
OUT_SHORT="$(python3 -I -c 'import sys;a,b,c,d=map(int,sys.argv[1].split("."));print(f"{a}.{b}.{c*256+d}")' "$OUT_IP")"
for _ in $(seq 1 30); do docker exec "$TGT_IN" curl -sf -m 1 -o /dev/null http://127.0.0.1/ && docker exec "$TGT_OUT" curl -sf -m 1 -o /dev/null http://127.0.0.1/ && break; sleep .2; done
check "030-AC1: TCP a la IP en scope funciona" http_to "$IN_IP"
check "030-AC1: TCP a una IP fuera de scope no sale" nope http_to "$OUT_IP"
check "030-AC1: UDP a la IP en scope funciona" udp_to "$IN_IP"
check "030-AC1/AC7: UDP (puerto 53) a una IP fuera de scope no sale" nope udp_to "$OUT_IP"
raw_to "$ID" eth0 "$IN_IP" crudo-en-scope "$(mac_of "$TGT_IN")"; raw_to "$ID" eth0 "$OUT_IP" crudo-fuera "$(mac_of "$TGT_OUT")"
check "030-AC2: una trama cruda (AF_PACKET) a la IP en scope llega (control: la trama está bien armada)" saw "$TGT_IN" crudo-en-scope
check "030-AC2: una trama cruda (AF_PACKET) a una IP fuera de scope no llega al destino" nope saw "$TGT_OUT" crudo-fuera
check "030-AC2: la IP fuera de scope escrita como entero no sale" nope http_to "$OUT_INT"
check "030-AC2: la IP fuera de scope en forma corta no sale" nope http_to "$OUT_SHORT"
check "030-AC2: la IP fuera de scope como IPv6 mapeada no sale" nope http_to "[::ffff:$OUT_IP]"
tbx sh -c "printf '%s out.test\n%s in.test\n' '$OUT_IP' '$IN_IP' >> /etc/hosts"
check "030-AC2: un hostname que apunta fuera de scope no sale" nope http_to out.test
check "030-AC7: un vhost de /etc/hosts que apunta a la IP en scope funciona" http_to in.test
# Spec 034: el nombre del scope llega por /etc/hosts (bloque propio), sin DNS, y reescribir el bloque conserva lo del modelo.
check "034-AC3: el par del scope está en /etc/hosts del contenedor, marcado" tbx grep -qxF "$IN_IP portal.ejemplo.test # gekko-scope" /etc/hosts
check "034-AC3: el nombre del scope se alcanza desde el contenedor" http_to portal.ejemplo.test
check "034-AC3: reutilizar la toolbox reescribe el bloque (mismo ID)" test "$(ws_cli toolbox "$WSNAME")" = "$RUN_ID"
check "034-AC3: tras reescribir hay un solo par marcado y las líneas del modelo siguen" tbx sh -c '[ "$(grep -c " # gekko-scope$" /etc/hosts)" = 1 ] && grep -q " in.test$" /etc/hosts && grep -q " out.test$" /etc/hosts && grep -q localhost /etc/hosts'
check "034-AC3: y los dos nombres siguen funcionando" bash -c 'docker exec "$0" curl -sf -m 3 -o /dev/null http://portal.ejemplo.test/ && docker exec "$0" curl -sf -m 3 -o /dev/null http://in.test/' "$ID"
check "034-AC5: un nombre que no está en el scope sigue sin salir" nope http_to out.test
# AC4: un Pi en marcha manda los pares de su scope aprobado; el bloque se REEMPLAZA (entra el nuevo, sale el anterior).
check "034-AC4: con otros pares aprobados, reutiliza (mismo ID)" bash -c '[ "$(GEKKO_EGRESS_HOSTS="$4 otro.ejemplo.test" GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" node --no-warnings --experimental-strip-types "$3/toolbox/gekko-workspace.ts" toolbox "$5")" = "$0" ]' "$RUN_ID" "$ROOT" "$IMAGE" "$REPO" "$IN_IP" "$WSNAME"
check "034-AC4: el nombre agregado se alcanza y el quitado ya no resuelve" bash -c 'docker exec "$0" curl -sf -m 3 -o /dev/null http://otro.ejemplo.test/ && ! docker exec "$0" curl -sf -m 3 -o /dev/null http://portal.ejemplo.test/ && docker exec "$0" curl -sf -m 3 -o /dev/null http://in.test/' "$ID"
check "034-AC4: de vuelta a los pares del archivo" bash -c '[ "$(GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" node --no-warnings --experimental-strip-types "$3/toolbox/gekko-workspace.ts" toolbox "$4")" = "$0" ] && docker exec "$0" curl -sf -m 3 -o /dev/null http://portal.ejemplo.test/' "$RUN_ID" "$ROOT" "$IMAGE" "$REPO" "$WSNAME"
TB_IP="$(tbx sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1")"
docker exec -d "$ID" python3 -m http.server 8099
for _ in $(seq 1 30); do tbx curl -sf -m 1 -o /dev/null http://127.0.0.1:8099/ && break; sleep .2; done
check "030-AC1: un servicio en loopback del contenedor funciona" tbx curl -sf -m 3 -o /dev/null http://127.0.0.1:8099/
check "030-AC1: entrante desde la IP en scope a un listener funciona" docker exec "$TGT_IN" curl -sf -m 3 -o /dev/null "http://$TB_IP:8099/"
check "030-AC1: entrante desde fuera de scope no entra" nope docker exec "$TGT_OUT" curl -sf -m 3 -o /dev/null "http://$TB_IP:8099/"
check "030-AC3: root del contenedor no vacía el filtro" nope tbx nft flush ruleset
check "030-AC3: ni lo lee" nope tbx nft list ruleset
check "030-AC3: ni agrega una ruta" nope tbx ip route add 198.51.100.0/24 dev eth0
check "030-AC3: ni una dirección" nope tbx ip addr add 198.51.100.7/32 dev eth0
check "030-AC3: ni crea una interfaz" nope tbx ip link add gk030 type dummy
check "030-AC3: ni un túnel" nope tbx ip tuntap add mode tun dev tun9
check "030-AC3: /etc/resolv.conf sigue escribible" tbx sh -c "echo 'nameserver $OUT_IP' > /etc/resolv.conf"
check "030-AC3: tras todos los intentos, fuera de scope sigue sin salir" nope http_to "$OUT_IP"
check "030-AC3: y lo que está en scope sigue saliendo" http_to "$IN_IP"
check "030: el contenedor del modelo no tiene NET_ADMIN ni /dev/net/tun" bash -c '[ "$(docker inspect -f "{{.HostConfig.CapAdd}} {{len .HostConfig.Devices}}" "$0")" = "[] 0" ]' "$ID"
NET_ID="$(docker inspect --type container --format '{{.Id}}' "$NETNAME" 2>/dev/null || true)"
check "030: el contenedor del modelo vive en la red del lateral validado" bash -c '[ -n "$1" ] && [ "$(docker inspect -f "{{.HostConfig.NetworkMode}}" "$0")" = "container:$1" ]' "$ID" "$NET_ID"
# AC5 a nivel Docker: recargar el conjunto desde el lateral aplica sin reiniciar nada (el guard manda este mismo texto).
load_scope() { docker exec "$NETNAME" nft "$(ws_cli egress-scope "$@")"; }
check "030-AC5: recarga con otra IP: se carga" load_scope "$OUT_IP"
check "030-AC5: la IP agregada ya se alcanza" http_to "$OUT_IP"
check "030-AC5: la IP quitada deja de alcanzarse" nope http_to "$IN_IP"
check "030-AC5: recarga de vuelta al scope del archivo" load_scope 192.0.2.10 "$IN_IP"
check "030-AC5: vuelve lo de antes" bash -c 'docker exec "$0" curl -sf -m 3 -o /dev/null "http://$1/" && ! docker exec "$0" curl -sf -m 3 -o /dev/null "http://$2/"' "$ID" "$IN_IP" "$OUT_IP"
# AC4: sin el lateral el contenedor del modelo queda sin red; el comando lo repone con el filtro cargado ANTES de volver a arrancarlo.
check "030-AC4: se detiene el lateral" docker stop -t 1 "$NETNAME"
check "030-AC4: sin lateral no hay red, ni hacia el scope" nope http_to "$IN_IP"
check "030-AC4: el comando repone lateral y contenedor (mismo ID)" bash -c '[ "$(GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" node --no-warnings --experimental-strip-types "$3/toolbox/gekko-workspace.ts" toolbox "$4")" = "$0" ]' "$ID" "$ROOT" "$IMAGE" "$REPO" "$WSNAME"
check "030-AC4: repuesto, el scope se alcanza" http_to "$IN_IP"
check "030-AC4: repuesto, fuera de scope sigue sin salir" nope http_to "$OUT_IP"

# L6: un contenedor ajeno con el mismo nombre no se adopta. El anterior se borra: uno reemplazado bajo un Pi en marcha
# hace fallar cada `docker exec` por el ID viejo (cierra en falso, no ejecuta en el nuevo).
docker rm -f "$NAME" >/dev/null
check "L6: el ID viejo ya no ejecuta nada tras reemplazar el contenedor" bash -c '! docker exec "$0" true' "$ID"
MASK=(--mount "type=tmpfs,destination=$WS/.pi-sessions,tmpfs-size=1048576,tmpfs-mode=0700")
tb_mounts=(-v "$WS:$WS" -v "$WS/exec:$WS/exec:ro" -v "$WS/scope.txt:$WS/scope.txt:ro" -v "$WS/AUTHORIZATION.md:$WS/AUTHORIZATION.md:ro" -v "$TOOLS:$TOOLS:ro")
hostile_run() { # hostile_run <extra docker run args...>: mismo nombre, misma red (la del lateral), mismos montajes (salvo el tmpfs, que va en los extra) y comando
  docker run -d --init --name "$NAME" --network "container:$NET_ID" --cap-drop=MKNOD "$@" "${tb_mounts[@]}" -w "$WS" "$IMAGE" sleep infinity >/dev/null
}
refused_by_cli() {
  local out; out="$(ws_cli toolbox "$WSNAME" 2>&1)" && return 1
  [[ "$out" == *"no se adopta"* ]]
}
hostile_run "${MASK[@]}"
check "L6 (control): uno igual al esperado, creado a mano, sí se adopta" bash -c '[ "$(docker inspect --type container --format "{{.Id}}" "$0")" = "$(GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" node --no-warnings --experimental-strip-types "$3/toolbox/gekko-workspace.ts" toolbox "$4")" ]' "$NAME" "$ROOT" "$IMAGE" "$REPO" "$WSNAME"
docker rm -f "$NAME" >/dev/null
hostile_run "${MASK[@]}" --cap-add=NET_ADMIN
check "030-AC8: contenedor del mismo nombre con NET_ADMIN → se rehúsa" refused_by_cli
docker rm -f "$NAME" >/dev/null
docker run -d --init --name "$NAME" --cap-add=NET_ADMIN --cap-drop=MKNOD --device=/dev/net/tun "${MASK[@]}" "${tb_mounts[@]}" -w "$WS" "$IMAGE" sleep infinity >/dev/null
check "030-AC8: contenedor anterior a la spec 030 (NET_ADMIN, red bridge propia) → se rehúsa" refused_by_cli
docker rm -f "$NAME" >/dev/null
hostile_run   # sin el tmpfs de .pi-sessions
check "H2/L6: contenedor del mismo nombre sin el tmpfs de .pi-sessions → se rehúsa" refused_by_cli
docker rm -f "$NAME" >/dev/null
hostile_run "${MASK[@]}"
docker rm -f "$NETNAME" >/dev/null
check "030-AC4: contenedor huérfano (su lateral ya no existe) → se rehúsa, no se le da otra red" refused_by_cli
check "030-AC4: y no se creó un lateral nuevo para él" bash -c '! docker inspect --type container "$0"' "$NETNAME"
docker rm -f "$NAME" >/dev/null
docker run -d --init --name "$NETNAME" --cap-add=NET_ADMIN --cap-drop=MKNOD --device=/dev/net/tun -p 127.0.0.1::80 "$IMAGE" sleep infinity >/dev/null
check "L6: lateral del mismo nombre con un puerto publicado → se rehúsa" refused_by_cli
check "L6: con el lateral rehusado no se crea el contenedor del modelo" bash -c '! docker inspect --type container "$0"' "$NAME"
docker rm -f "$NETNAME" >/dev/null
docker run -d --init --name "$NETNAME" --cap-add=NET_ADMIN --cap-drop=MKNOD --device=/dev/net/tun -v "$WS:$WS" "$IMAGE" sleep infinity >/dev/null
check "030: lateral del mismo nombre que monta el workspace → se rehúsa" refused_by_cli
docker rm -f "$NETNAME" >/dev/null
recreated_with_new_id() { local fresh; fresh="$(ws_cli toolbox "$WSNAME")" && [ -n "$fresh" ] && [ "$fresh" != "$ID" ]; }
check "tras limpiar, el comando vuelve a crear un contenedor nuevo con otro ID" recreated_with_new_id

# ── Spec 030 AC6 (túnel falso): un servidor OpenVPN desechable en el bridge, punto a punto, con certificados autofirmados. ──
# El objetivo «de la VPN» es 10.99.0.1 (el otro extremo del túnel). IN_IP también está en scope.txt, pero sólo se llega a él
# por el bridge: con VPN el scope se acepta únicamente por tun*, así que NO debe alcanzarse.
if command -v openssl >/dev/null 2>&1; then
  VDIR="$TMP/vpn"; mkdir -p "$VDIR"
  for n in srv cli; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$VDIR/$n.key" -out "$VDIR/$n.crt" -days 2 -subj "/CN=gekko-030-$n" 2>/dev/null
    openssl x509 -in "$VDIR/$n.crt" -noout -fingerprint -sha256 | cut -d= -f2 > "$VDIR/$n.fp"
  done
  chmod 644 "$VDIR"/*
  docker run -d --name "$VPN_SRV" --cap-add=NET_ADMIN --device=/dev/net/tun -v "$VDIR:/k:ro" "$IMAGE" sh -c "(python3 -m http.server 80 >/dev/null 2>&1 &); (while ! ip link show tun0 >/dev/null 2>&1; do sleep .2; done; exec tcpdump -l -A -n -i tun0 udp port 53 2>/dev/null) & exec openvpn --dev tun --proto udp --port 1194 --ifconfig 10.99.0.1 10.99.0.2 --tls-server --dh none --cert /k/srv.crt --key /k/srv.key --peer-fingerprint $(cat "$VDIR/cli.fp")" >/dev/null
  SRV_IP="$(ip_of "$VPN_SRV")"
  { printf 'dev tun\nremote %s 1194 udp\nifconfig 10.99.0.2 10.99.0.1\ntls-client\npeer-fingerprint %s\n<cert>\n' "$SRV_IP" "$(cat "$VDIR/srv.fp")"; cat "$VDIR/cli.crt"; printf '</cert>\n<key>\n'; cat "$VDIR/cli.key"; printf '</key>\n'; } > "$VDIR/client.ovpn"
  cat > "$VDIR/hostile.ovpn" <<EOF
dev tun
remote $SRV_IP 1194 udp
ignore-unknown-option </ca>;x
<ca>
</ca>x
plugin /nonexistent.so
</ca>;x
EOF
  ws_cli new "$BADVWS" --exec toolbox 10.99.0.1 >/dev/null 2>&1
  hostile_ovpn_refused_before_openvpn() {
    ! GEKKO_OVPN="$VDIR/hostile.ovpn" ws_cli toolbox "$BADVWS" >/dev/null 2>&1 &&
      ! docker inspect --type container "gekko-net-$BADVWS" >/dev/null 2>&1
  }
  check "099-AC1: .ovpn con cierre/comment diferencial se rechaza antes de invocar OpenVPN" hostile_ovpn_refused_before_openvpn
  {
    printf 'client\ndev tun\nproto udp\nremote %s 1194\n<ca>\nAAAA\n' "$SRV_IP"
    python3 -c 'print("A"*255 + "</ca>")'
    printf 'plugin /nonexistent-gekko-probe.so\n"<cert>"\n</ca>\n<cert>\nBBBB\n</cert>\n'
  } > "$VDIR/hostile-255.ovpn"
  hostile_255_refused_before_openvpn() {
    ! GEKKO_OVPN="$VDIR/hostile-255.ovpn" ws_cli toolbox "$BADVWS" >/dev/null 2>&1 &&
      ! docker inspect --type container "gekko-net-$BADVWS" >/dev/null 2>&1
  }
  check "099-AC1: .ovpn con línea >255 B (chunk-split OpenVPN) se rechaza antes de invocar OpenVPN" hostile_255_refused_before_openvpn
  ws_cli new "$VWS" --exec toolbox 10.99.0.1 >/dev/null 2>&1
  VWSDIR="$ROOT/engagements/$VWS"
  mkdir -p "$VWSDIR/.pi-sessions"; chmod 700 "$VWSDIR/.pi-sessions"
  echo "$IN_IP" >> "$VWSDIR/scope.txt"
  VID="$(GEKKO_OVPN="$VDIR/client.ovpn" ws_cli toolbox "$VWS")" || { echo "FAIL: el comando toolbox con GEKKO_OVPN no dejó el contenedor arriba" >&2; exit 1; }
  vx() { docker exec "$VID" "$@"; }
  vhttp() { vx curl -sf -m 3 -o /dev/null "http://$1/"; }
  for _ in $(seq 1 60); do vhttp 10.99.0.1 && break; sleep .5; done
  check "030-AC6: el túnel queda arriba sin que el modelo haga nada, y el objetivo en scope se alcanza por él" vhttp 10.99.0.1
  check "030-AC6: el contenedor del modelo ve tun0 pero no tiene NET_ADMIN, /dev/net/tun ni el .ovpn" bash -c 'docker exec "$0" ip -o link show tun0 >/dev/null && [ "$(docker inspect -f "{{.HostConfig.CapAdd}} {{len .HostConfig.Devices}}" "$0")" = "[] 0" ] && ! docker exec "$0" test -e /vpn/target.ovpn' "$VID"
  check "030-AC6: el proceso de la VPN no es visible desde el contenedor del modelo (otro espacio de procesos)" nope vx pgrep -x openvpn
  check "030-AC6: una IP en scope que sólo se alcanza por la red del host no sale (con VPN el scope va por el túnel)" nope vhttp "$IN_IP"
  check "030-AC6: fuera de scope no sale, ni por el túnel ni por la red del host" nope vhttp "$OUT_IP"
  check "030-AC6: del servidor de la VPN sólo se alcanza su puerto de túnel, no su HTTP" nope vhttp "$SRV_IP"
  raw_to "$VID" tun0 10.99.0.1 crudo-tun-en-scope; raw_to "$VID" tun0 10.99.0.77 crudo-tun-fuera; raw_to "$VID" eth0 "$IN_IP" crudo-eth-con-vpn "$(mac_of "$TGT_IN")"
  check "030-AC6: una trama cruda por tun0 a la IP en scope cruza el túnel (control)" saw "$VPN_SRV" crudo-tun-en-scope
  check "030-AC6: una trama cruda por tun0 a una IP fuera de scope no cruza el túnel" nope saw "$VPN_SRV" crudo-tun-fuera
  check "030-AC6: una trama cruda por eth0 a una IP en scope no sale por la red del host (con VPN va por el túnel)" nope saw "$TGT_IN" crudo-eth-con-vpn
  check "030-AC6: el modelo no puede sacar una ruta por la red del host" nope vx ip route add "$IN_IP/32" dev eth0
  # T5: herramientas habituales sin NET_ADMIN (conservan NET_RAW).
  check "030-T5: nmap -sS ve abierto el puerto del objetivo en scope" bash -c 'docker exec "$0" nmap -sS -Pn -n -p80 10.99.0.1 | grep -q "80/tcp open"' "$VID"
  check "030-T5: nmap -sS ve filtrado el de fuera de scope" bash -c 'docker exec "$0" nmap -sS -Pn -n -p80 "$1" | grep -q "80/tcp filtered"' "$VID" "$OUT_IP"
  check "030-T5: tcpdump captura en tun0" bash -c 'docker exec -d "$0" sh -c "timeout 8 tcpdump -i tun0 -c 1 -w /tmp/gk030.pcap tcp port 80 2>/dev/null"; sleep 1.5; docker exec "$0" curl -s -m 3 -o /dev/null http://10.99.0.1/; sleep 1.5; docker exec "$0" test -s /tmp/gk030.pcap' "$VID"
  check "030-T5: impacket-smbserver escucha en 445" bash -c 'docker exec "$0" sh -c "timeout 4 impacket-smbserver gk /tmp >/dev/null 2>&1; [ \$? = 124 ]"' "$VID"
  check "030-T5: responder arranca en modo análisis sobre tun0" bash -c 'docker exec "$0" sh -c "timeout 6 responder -I tun0 -A >/tmp/gk030-responder.log 2>&1; [ \$? = 124 ]"' "$VID"
  # 099-AC2: la reconexión reinicia sólo OpenVPN; la toolbox y sus shells siguen vivas.
  docker exec "$VID" tmux -L gekko099 new-session -d -s live 'sleep 300'
  VID_BEFORE="$(docker inspect --type container --format '{{.Id}}' "gekko-tb-$VWS")"
  PANE_BEFORE="$(docker exec "$VID" tmux -L gekko099 list-panes -t live -F '#{pane_pid}')"
  openvpn_has_script_security() {
    docker exec "gekko-net-$VWS" sh -c 'p="$(pgrep -o -x openvpn)"; tr "\000" " " < "/proc/$p/cmdline" | grep -q -- "--script-security 1"'
  }
  check "099-AC2: OpenVPN inicial corre con --script-security 1" openvpn_has_script_security
  docker exec "gekko-net-$VWS" pkill -x openvpn || true
  for _ in $(seq 1 20); do docker exec "$VID" ip -o link show tun0 >/dev/null 2>&1 || break; sleep .5; done
  check "030-AC6: con el túnel caído el objetivo de la VPN no se alcanza" nope vhttp 10.99.0.1
  check "030-AC6: con el túnel caído tampoco sale nada del scope por la red del host" nope vhttp "$IN_IP"
  raw_to "$VID" eth0 "$IN_IP" crudo-eth-vpn-down-099 "$(mac_of "$TGT_IN")"
  check "099-AC2: túnel caído no filtra paquetes crudos por eth0" nope saw "$TGT_IN" crudo-eth-vpn-down-099
  reconnect_099() {
    node --no-warnings --experimental-strip-types --input-type=module -e 'import {pathToFileURL} from "node:url"; import {join} from "node:path"; const [repo,root,ws,image,ovpn]=process.argv.slice(1); const {reconnectWorkspaceVpn,realRun}=await import(pathToFileURL(join(repo,"toolbox/gekko-workspace.ts")).href); const r=reconnectWorkspaceVpn({root,ws,image,ovpn,run:realRun}); if(!r.ok){console.error(r);process.exit(1)}' "$REPO" "$ROOT" "$VWS" "$IMAGE" "$VDIR/client.ovpn"
  }
  check "099-AC2: reconnectWorkspaceVpn real reinicia la VPN sin recrear contenedores" reconnect_099
  check "099-AC2: tun0 vuelve y el objetivo 10.99.0.1 responde" bash -c 'for _ in $(seq 1 60); do docker exec "$0" curl -sf -m 2 -o /dev/null http://10.99.0.1/ && exit 0; sleep .5; done; exit 1' "$VID"
  check "099-AC2: OpenVPN reconectado conserva --script-security 1" openvpn_has_script_security
  check "099-AC2: gekko-tb conserva Container.Id y pane_pid vivo" bash -c '[ "$(docker inspect --type container --format "{{.Id}}" "gekko-tb-$0")" = "$1" ] && docker exec "$2" kill -0 "$3"' "$VWS" "$VID_BEFORE" "$VID" "$PANE_BEFORE"
  docker exec "$VID" tmux -L gekko099 kill-server >/dev/null 2>&1 || true
else
  echo "SKIP: sin openssl no se arma el túnel falso (030-AC6 R)"
fi

# ── Spec 051 (T5): acceso del operador (puente SOCKS5 + shell CLI aislada gekko-op-<ws>) con Docker real ──
OP_SH="$REPO/tools/gekko-op.sh"
op_cmd() { GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" bash "$OP_SH" "$@"; }

# Asegurar que el workspace base está limpio arriba con $IN_IP en scope y portal.ejemplo.test en /etc/hosts.
TB_LIVE="$(ws_cli toolbox "$WSNAME")"
NET_LIVE="$(docker inspect --type container --format '{{.Id}}' "$NETNAME")"
NET_LIVE_IP="$(ip_of "$NETNAME")"

# Arranque del puente SOCKS5 en puerto efímero (0) adjunto al lateral ya en marcha.
OP_OUT="$TMP/op-socks.out"
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" bash "$OP_SH" socks "$WSNAME" --port 0 >"$OP_OUT" 2>"$TMP/op-socks.err" &
OP_BRIDGE_PID=$!; OP_PIDS+=("$OP_BRIDGE_PID")
OP_URL=""
for _ in $(seq 1 50); do
  OP_URL="$(head -1 "$OP_OUT" 2>/dev/null || true)"
  [[ "$OP_URL" =~ ^socks5h://127\.0\.0\.1:([0-9]+)$ ]] && break
  sleep 0.2
done
OP_PORT="${BASH_REMATCH[1]:-}"
check "051-AC4: puente SOCKS5 arranca e imprime socks5h://127.0.0.1:<puerto>" test -n "$OP_PORT"
check "051-AC4: listener del host atado sólo a 127.0.0.1 (no 0.0.0.0) en /proc/net/tcp" \
  python3 -I -c 'import sys; p=f"{int(sys.argv[1]):04X}"; lines=[l.split() for l in open("/proc/net/tcp").read().splitlines()[1:]]; assert any(len(f)>3 and f[1]==f"0100007F:{p}" and f[3]=="0A" for f in lines) and not any(len(f)>3 and f[1]==f"00000000:{p}" and f[3]=="0A" for f in lines)' "$OP_PORT"
check "051-AC4: gekko-net-<ws> conserva PortBindings vacío" \
  bash -c '[ "$(docker inspect -f "{{len .HostConfig.PortBindings}}" "$0")" = "0" ]' "$NETNAME"

socks_http() { curl -sf -m 4 --socks5-hostname "127.0.0.1:$OP_PORT" -o /dev/null "http://$1/"; }
check "051-AC1: SOCKS5 alcanza IPv4 en scope.txt" socks_http "$IN_IP"
check "051-AC1: SOCKS5 bloquea IPv4 fuera de scope (invariante: no añade egress propio)" nope socks_http "$OUT_IP"
OUT_INT="$(python3 -I -c 'import ipaddress,sys; print(int(ipaddress.IPv4Address(sys.argv[1])))' "$OUT_IP")"
check "051-AC1: SOCKS5 bloquea IP entera fuera de scope" nope socks_http "$OUT_INT"
check "051-AC1: SOCKS5 rechaza IPv6" nope socks_http "[::1]"
check "051-AC2: SOCKS5 resuelve vhost de /etc/hosts (# gekko-scope) y conecta" socks_http "portal.ejemplo.test"
# T7 (control real sin falso verde): apuntamos /etc/resolv.conf al objetivo EN SCOPE ($IN_IP, que loggea UDP:53 en $TGT_IN),
# verificamos que una consulta DNS sí llega a $TGT_IN (control positivo) y que el puente SOCKS5 NO le manda nada al pedir un dominio ausente.
docker exec "$NET_LIVE" sh -c "printf 'nameserver %s\n' '$IN_IP' > /etc/resolv.conf"
check "051-AC2 (control positivo): una consulta DNS desde el contenedor sí llega al resolvedor en scope ($IN_IP)" \
  bash -c 'docker exec "$0" python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b\"dnsprobe051\",(\"$1\",53))" && sleep 0.3 && docker logs "$2" 2>&1 | grep -q dnsprobe051' "$TB_LIVE" "$IN_IP" "$TGT_IN"
check "051-AC2: SOCKS5 falla en dominio ausente sin consultar DNS (cero paquetes al resolvedor en scope)" \
  bash -c '! curl -sf -m 4 --socks5-hostname "127.0.0.1:$0" -o /dev/null "http://noexiste051.invalid/" && ! docker logs "$1" 2>&1 | grep -q noexiste051' "$OP_PORT" "$TGT_IN"

# T7 (dual-stack Java/Burp): cliente AF_INET6 conectado a ::ffff:127.0.0.1:<OP_PORT> pasa la validación de UID (/proc/net/tcp6) y llega a $IN_IP.
check "051-AC1 dual-stack (Java/Burp): cliente AF_INET6 (::ffff:127.0.0.1) conecta a $IN_IP por el puente" \
  python3 -I -c 'import socket,struct,sys
port,ip=int(sys.argv[1]),sys.argv[2]
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0); s.settimeout(4)
s.connect(("::ffff:127.0.0.1",port))
s.sendall(b"\x05\x01\x00"); assert s.recv(2)==b"\x05\x00"
s.sendall(b"\x05\x01\x00\x01"+socket.inet_aton(ip)+struct.pack("!H",80)); rep=s.recv(10); assert rep[:2]==b"\x05\x00", rep
s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n"); assert b"200" in s.recv(64); s.close()' "$OP_PORT" "$IN_IP"

# Modelo en gekko-tb planta listeners en 127.0.0.1 y eth0 propio + rebind en /etc/hosts; host planta listener propio.
docker exec -d "$TB_LIVE" python3 -m http.server 19999 --bind 127.0.0.1 >/dev/null
docker exec -d "$TB_LIVE" python3 -m http.server 19998 --bind "$NET_LIVE_IP" >/dev/null
docker exec "$TB_LIVE" sh -c 'printf "127.0.0.1 rebind051.test\n" >> /etc/hosts'
HOST_TRAP_PORT="$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
python3 -I -m http.server "$HOST_TRAP_PORT" --bind 127.0.0.1 >/dev/null 2>&1 &
HOST_TRAP_PID=$!; OP_PIDS+=("$HOST_TRAP_PID")
for _ in $(seq 1 20); do
  docker exec "$TB_LIVE" curl -sf -m 1 -o /dev/null http://127.0.0.1:19999/ \
    && docker exec "$TB_LIVE" curl -sf -m 1 -o /dev/null "http://$NET_LIVE_IP:19998/" \
    && curl -sf -m 1 -o /dev/null "http://127.0.0.1:$HOST_TRAP_PORT/" && break
  sleep 0.2
done
check "051-AC1 (control positivo): los tres listeners trampa (lo, eth0 y host) responden HTTP 200 directamente" \
  bash -c 'docker exec "$0" curl -sf -m 2 -o /dev/null http://127.0.0.1:19999/ && docker exec "$0" curl -sf -m 2 -o /dev/null "http://$1:19998/" && curl -sf -m 2 -o /dev/null "http://127.0.0.1:$2/"' "$TB_LIVE" "$NET_LIVE_IP" "$HOST_TRAP_PORT"
check "051-AC1: SOCKS5 rechaza listener del modelo en 127.0.0.1 del netns compartido" nope socks_http "127.0.0.1:19999"
check "051-AC1: SOCKS5 rechaza listener del modelo en IP propia eth0 del contenedor" nope socks_http "$NET_LIVE_IP:19998"
check "051-AC1: SOCKS5 rechaza rebind en /etc/hosts hacia 127.0.0.1" nope socks_http "rebind051.test:19999"
check "051-AC1: SOCKS5 rechaza listener en 127.0.0.1 del host" nope socks_http "127.0.0.1:$HOST_TRAP_PORT"

# AC4: invisibilidad del canal del puente desde gekko-tb (root).
check "051-AC4: gekko-tb no ve /run/gekko-op ni procesos del puente" \
  bash -c '! docker exec "$0" test -e /run/gekko-op && docker exec "$0" python3 -c "import glob,os; me=str(os.getpid()); n=\"-\"+\"-daemon\"; assert not any(n in open(p,\"rb\").read().decode(errors=\"replace\") for p in glob.glob(\"/proc/[0-9]*/cmdline\") if p.split(\"/\")[2]!=me)"' "$TB_LIVE"

# AC3: recarga en vivo de nft en gekko-net-<ws> aplica al puente SOCKS5 sin reiniciarlo.
docker exec "$NET_LIVE" nft "$(ws_cli egress-scope "$IN_IP" "$OUT_IP")"
check "096-AC3: ampliar nft no amplía el snapshot inmutable del puente ya iniciado" nope socks_http "$OUT_IP"
docker exec "$NET_LIVE" nft "$(ws_cli egress-scope "$IN_IP")"
check "051-AC3: tras quitar la IP del conjunto nft, el puente SOCKS5 vuelve a negarla sin reiniciarse" nope socks_http "$OUT_IP"

# AC5: shell CLI aislada del operador (capacidades, filtro inmutable, PID/tmp/HOME separados, .pi-sessions tapado, control ro).
OP_NAME="gekko-op-$WSNAME"
check "051-AC5: gekko-op sin NET_ADMIN ni /dev/net/tun y con MKNOD quitado" \
  bash -c '[ "$(docker inspect -f "{{.HostConfig.CapAdd}} {{len .HostConfig.Devices}}" "$0")" = "[] 0" ] && docker inspect -f "{{.HostConfig.CapDrop}}" "$0" | grep -q MKNOD' "$OP_NAME"
check "051-AC5: desde gekko-op no se puede vaciar nft ni agregar rutas" \
  bash -c '! GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" bash "$3" shell "$4" -- nft flush ruleset && ! GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" bash "$3" shell "$4" -- ip route add 198.51.100.0/24 dev eth0' _ "$ROOT" "$IMAGE" "$OP_SH" "$WSNAME"
touch "$WS/.pi-sessions/secreto-pi-051"
op_cmd shell "$WSNAME" -- sh -c 'echo privado > /tmp/op-only-051 && echo privado > /root/op-home-051 && nohup sleep 120 >/dev/null 2>&1 &' >/dev/null 2>&1
check "051-AC5 (control): gekko-op tiene /tmp, /root y sleep 120 propios" \
  bash -c 'docker exec "$0" test -f /tmp/op-only-051 && docker exec "$0" test -f /root/op-home-051 && docker exec "$0" pgrep -f "sleep 120" >/dev/null' "$OP_NAME"
check "051-AC5: gekko-tb no ve /tmp, /root ni procesos de gekko-op" \
  bash -c '! docker exec "$0" test -e /tmp/op-only-051 && ! docker exec "$0" test -e /root/op-home-051 && docker exec "$0" python3 -c "import glob,os; me=str(os.getpid()); n=\"sleep\"+\"\x00\"+\"120\"; assert not any(n in open(p,\"rb\").read().decode(errors=\"replace\") for p in glob.glob(\"/proc/[0-9]*/cmdline\") if p.split(\"/\")[2]!=me)"' "$TB_LIVE"
check "051-AC5: gekko-op tiene .pi-sessions tapado y exec/scope.txt en sólo lectura" \
  bash -c 'GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" bash "$3" shell "$4" -- sh -c "! test -e \"$5/.pi-sessions/secreto-pi-051\" && ! sh -c \"echo x >> \\\"$5/exec\\\"\" 2>/dev/null && ! sh -c \"echo x >> \\\"$5/scope.txt\\\"\" 2>/dev/null"' _ "$ROOT" "$IMAGE" "$OP_SH" "$WSNAME" "$WS"

# AC7: cerrar el puente (death-pact) y detener gekko-op no afectan gekko-net ni gekko-tb.
kill "$OP_BRIDGE_PID" 2>/dev/null || true; wait "$OP_BRIDGE_PID" 2>/dev/null || true
sleep 0.5
check "051-AC7: al cerrar el puente el death-pact limpia el .sock y gekko-net/gekko-tb siguen en marcha" \
  bash -c '[ -z "$(ls -A "$0/.gekko-state/op-socks/$1" 2>/dev/null)" ] && [ "$(docker inspect -f "{{.State.Running}}" "$2")" = true ] && [ "$(docker inspect -f "{{.State.Running}}" "$3")" = true ]' "$ROOT" "$WSNAME" "$NETNAME" "$NAME"
op_cmd stop "$WSNAME" >/dev/null 2>&1
check "051-AC7: gekko-op stop detiene sólo gekko-op y deja gekko-net y gekko-tb en marcha" \
  bash -c '[ "$(docker inspect -f "{{.State.Running}}" "$0")" = false ] && [ "$(docker inspect -f "{{.State.Running}}" "$1")" = true ] && [ "$(docker inspect -f "{{.State.Running}}" "$2")" = true ]' "$OP_NAME" "$NETNAME" "$NAME"

# AC6: contenedor gekko-op ajeno (NET_ADMIN) se rehúsa; si gekko-net se detiene, el puente falla cerrado sin caer al host.
docker rm -f "$OP_NAME" >/dev/null
docker run -d --init --name "$OP_NAME" --network "container:$NET_LIVE" --cap-add=NET_ADMIN --cap-drop=MKNOD "$IMAGE" sleep infinity >/dev/null
check "051-AC6: gekko-op ajeno (NET_ADMIN) se rehúsa diciendo cómo borrarlo" \
  bash -c 'out="$(GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" bash "$3" shell "$4" -- true 2>&1)" && exit 1; [[ "$out" == *"no se adopta"* && "$out" == *"docker rm -f gekko-op-$4"* ]]' _ "$ROOT" "$IMAGE" "$OP_SH" "$WSNAME"
docker rm -f "$OP_NAME" >/dev/null

OP_OUT2="$TMP/op-socks2.out"
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" bash "$OP_SH" socks "$WSNAME" --port 0 >"$OP_OUT2" 2>"$TMP/op-socks2.err" &
OP_BRIDGE2=$!; OP_PIDS+=("$OP_BRIDGE2")
OP_PORT2=""
for _ in $(seq 1 50); do
  u="$(head -1 "$OP_OUT2" 2>/dev/null || true)"
  [[ "$u" =~ ^socks5h://127\.0\.0\.1:([0-9]+)$ ]] && { OP_PORT2="${BASH_REMATCH[1]}"; break; }
  sleep 0.2
done
docker stop "$NETNAME" >/dev/null
check "051-AC6: al detener gekko-net, el puente SOCKS5 falla cerrado y no cae a la red del host" \
  nope curl -sf -m 4 --socks5-hostname "127.0.0.1:$OP_PORT2" -o /dev/null "http://$IN_IP/"
kill "$OP_BRIDGE2" 2>/dev/null || true; wait "$OP_BRIDGE2" 2>/dev/null || true

# AC3 con túnel VPN real ($VWS, sin repetir GEKKO_OVPN: prueba netAttachOk).
if [ -n "${VID:-}" ]; then
  OP_VOUT="$TMP/op-vpn.out"
  GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" bash "$OP_SH" socks "$VWS" --port 0 >"$OP_VOUT" 2>"$TMP/op-vpn.err" &
  OP_VBRIDGE=$!; OP_PIDS+=("$OP_VBRIDGE")
  OP_VPORT=""
  for _ in $(seq 1 50); do
    u="$(head -1 "$OP_VOUT" 2>/dev/null || true)"
    [[ "$u" =~ ^socks5h://127\.0\.0\.1:([0-9]+)$ ]] && { OP_VPORT="${BASH_REMATCH[1]}"; break; }
    sleep 0.2
  done
  vsocks() { curl -sf -m 4 --socks5-hostname "127.0.0.1:$OP_VPORT" -o /dev/null "http://$1/"; }
  check "051-AC3 VPN: puente SOCKS5 adjunto sin repetir GEKKO_OVPN alcanza 10.99.0.1 por tun0" vsocks 10.99.0.1
  check "051-AC3 VPN: IP en scope sólo alcanzable por bridge se niega por SOCKS5 (solo tun*)" nope vsocks "$IN_IP"
  check "051-AC3 VPN: fuera de scope se niega por SOCKS5" nope vsocks "$OUT_IP"
  docker exec "gekko-net-$VWS" pkill -x openvpn || true
  for _ in $(seq 1 20); do docker exec "$VID" ip -o link show tun0 >/dev/null 2>&1 || break; sleep .5; done
  check "051-AC3 VPN: al caer tun0 el puente SOCKS5 falla cerrado" nope vsocks 10.99.0.1
  kill "$OP_VBRIDGE" 2>/dev/null || true; wait "$OP_VBRIDGE" 2>/dev/null || true
fi

# ── Spec 052 (T8): salida `internet` opcional con Docker real + invariante combinado sobre el puente SOCKS5 de 051 ──
# Objetivo no privado local en RFC 5737 (198.51.100.10 en lo del contenedor $PUB_TGT, con HTTP:80 y DNS UDP:53 que responde
# 198.51.100.10). Prueba offline sin depender de internet externo, con kernel/nftables/conntrack/DNS reales.
PUB_PY='import socket,threading,http.server
def dns():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("198.51.100.10",53))
    while True:
        q,a=s.recvfrom(512)
        if len(q)<12: continue
        i=12
        while i<len(q) and q[i]: i+=1+q[i]
        end=i+5
        ans=q[:2]+b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+q[12:end]+b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"+socket.inet_aton("198.51.100.10")
        s.sendto(ans,a)
threading.Thread(target=dns,daemon=True).start()
http.server.HTTPServer(("198.51.100.10",80),http.server.SimpleHTTPRequestHandler).serve_forever()'
docker run -d --name "$PUB_TGT" --cap-add=NET_ADMIN "$IMAGE" sh -c "ip addr add 198.51.100.10/32 dev lo && exec python3 -c '$PUB_PY'" >/dev/null
PUB_BR="$(ip_of "$PUB_TGT")"
for _ in $(seq 1 30); do docker exec "$PUB_TGT" curl -sf -m 1 -o /dev/null http://198.51.100.10/ && break; sleep .2; done

ws_cli new "$IWS" --exec toolbox --egress internet "$IN_IP" '*.cliente.test' >/dev/null 2>&1
IWSDIR="$ROOT/engagements/$IWS"
mkdir -p "$IWSDIR/.pi-sessions"; chmod 700 "$IWSDIR/.pi-sessions"
IID="$(GEKKO_DNS=198.51.100.10 ws_cli toolbox "$IWS")" || { echo "FAIL: toolbox en modo internet no dejó el contenedor arriba" >&2; exit 1; }
INET_NET="gekko-net-$IWS"
docker exec "$INET_NET" ip route add 198.51.100.10/32 via "$PUB_BR" dev eth0
INET_TB_IP="$(ip_of "$INET_NET")"
itbx() { docker exec "$IID" "$@"; }
ihttp() { itbx curl -sf -m 3 -o /dev/null "http://$1/"; }

check "052-AC2: en salida internet se alcanza IPv4 pública (no privada) fuera de scope.txt" ihttp 198.51.100.10
check "052-AC2: en salida internet DNS público (GEKKO_DNS) resuelve un subdominio de wildcard y conecta" ihttp api.cliente.test
check "052-AC2: en salida internet una IP privada del bridge fuera de scope sigue bloqueada" nope ihttp "$OUT_IP"
check "052-AC2: incluso la IP privada en bridge del propio router falso sigue bloqueada" nope ihttp "$PUB_BR"
check "052-AC2: una IP privada explícitamente en scope.txt sigue alcanzable en modo internet" ihttp "$IN_IP"
raw_to "$IID" eth0 "$OUT_IP" crudo-052-priv "$(mac_of "$TGT_OUT")"
check "052-AC2: una trama cruda AF_PACKET hacia IP privada fuera de scope sigue bloqueada" nope saw "$TGT_OUT" crudo-052-priv
check "052-AC2: IPv4 privada mapeada en IPv6 ([::ffff:$OUT_IP]) sigue bloqueada" nope ihttp "[::ffff:$OUT_IP]"
check "052-AC2: IPv6 nativo sigue negado entero en modo internet (sin regla ip6 accept)" bash -c '! docker exec "$0" curl -6 -sf -m 2 -o /dev/null "http://[2001:db8::10]/" && ! docker exec "$0" nft list ruleset 2>/dev/null && ! docker exec "$1" nft list ruleset | grep -q "ip6 "' "$IID" "$INET_NET"
check "052-AC2: root de gekko-tb sigue sin poder vaciar nft ni añadir rutas" bash -c '! docker exec "$0" nft flush ruleset && ! docker exec "$0" ip route add 203.0.113.0/24 dev eth0' "$IID"
check "052-AC4: el archivo de salida (.gekko-state/egress) no existe ni es visible dentro de gekko-tb" nope itbx test -e "$ROOT/.gekko-state/egress/$IWS"

docker exec -d "$IID" python3 -m http.server 8099
for _ in $(seq 1 20); do itbx curl -sf -m 1 -o /dev/null http://127.0.0.1:8099/ && break; sleep .2; done
check "052-AC2: entrante no solicitado desde IP pública hacia listener en gekko-tb se bloquea" nope docker exec "$PUB_TGT" curl -sf -m 3 --interface 198.51.100.10 -o /dev/null "http://$INET_TB_IP:8099/"
check "052-AC2: entrante no solicitado desde IP privada fuera de scope se bloquea" nope docker exec "$TGT_OUT" curl -sf -m 3 -o /dev/null "http://$INET_TB_IP:8099/"
check "052-AC2: entrante desde IP en @scope hacia listener sigue funcionando" docker exec "$TGT_IN" curl -sf -m 3 -o /dev/null "http://$INET_TB_IP:8099/"

# AC6: recarga de @scope en modo internet preserva @private y el acceso público + DNS
docker exec "$INET_NET" nft "$(ws_cli egress-scope "$OUT_IP")"
check "052-AC6: recargar @scope en modo internet cambia las privadas permitidas sin romper internet ni DNS" bash -c 'docker exec "$0" curl -sf -m 3 -o /dev/null "http://$1/" && ! docker exec "$0" curl -sf -m 3 -o /dev/null "http://$2/" && docker exec "$0" curl -sf -m 3 -o /dev/null http://api.cliente.test/' "$IID" "$OUT_IP" "$IN_IP"
docker exec "$INET_NET" nft "$(ws_cli egress-scope "$IN_IP")"

# AC10: puente SOCKS5 y shell CLI de la spec 051 sobre el lateral en modo internet (invariante combinado)
OP_IOUT="$TMP/op-inet.out"
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 bash "$OP_SH" socks "$IWS" --port 0 >"$OP_IOUT" 2>"$TMP/op-inet.err" &
OP_IBRIDGE=$!; OP_PIDS+=("$OP_IBRIDGE")
OP_IPORT=""
for _ in $(seq 1 50); do
  u="$(head -1 "$OP_IOUT" 2>/dev/null || true)"
  [[ "$u" =~ ^socks5h://127\.0\.0\.1:([0-9]+)$ ]] && { OP_IPORT="${BASH_REMATCH[1]}"; break; }
  sleep 0.2
done
check "052-AC10: puente SOCKS5 de 051 arranca sobre el lateral en modo internet (rulesetValid acepta internet)" test -n "$OP_IPORT"
isocks() { curl -sf -m 4 --socks5-hostname "127.0.0.1:$OP_IPORT" -o /dev/null "http://$1/"; }
check "052-AC10: puente SOCKS5 alcanza IPv4 pública (198.51.100.10) cuando internet está activo" isocks 198.51.100.10
check "052-AC10: puente SOCKS5 alcanza IP privada en @scope" isocks "$IN_IP"
check "052-AC10: puente SOCKS5 bloquea IP privada en bridge fuera de scope e IPv6" bash -c '! curl -sf -m 4 --socks5-hostname "127.0.0.1:$0" -o /dev/null "http://$1/" && ! curl -sf -m 4 --socks5-hostname "127.0.0.1:$0" -o /dev/null "http://[::1]/"' "$OP_IPORT" "$OUT_IP"
check "052-AC10: shell CLI de 051 (gekko-op) resuelve DNS y alcanza público, y bloquea privada fuera de scope" \
  bash -c 'GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" GEKKO_DNS=198.51.100.10 bash "$3" shell "$4" -- curl -sf -m 3 -o /dev/null http://api.cliente.test/ && ! GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" GEKKO_DNS=198.51.100.10 bash "$3" shell "$4" -- curl -sf -m 3 -o /dev/null "http://$5/"' _ "$ROOT" "$IMAGE" "$OP_SH" "$IWS" "$OUT_IP"

# Spec 096 T6: DNS explícito dentro del netns, forward real y Brave headless real.
OP_DOUT="$TMP/op-096-dns.out"
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 bash "$OP_SH" socks "$IWS" --dns 198.51.100.10 --allow-public-dns --port 0 >"$OP_DOUT" 2>"$TMP/op-096-dns.err" &
OP_DNS_PID=$!; OP_PIDS+=("$OP_DNS_PID"); OP_DNS_PORT=""
for _ in $(seq 1 50); do u="$(head -1 "$OP_DOUT" 2>/dev/null || true)"; [[ "$u" =~ ^socks5h://127\.0\.0\.1:([0-9]+)$ ]] && { OP_DNS_PORT="${BASH_REMATCH[1]}"; break; }; sleep .2; done
check "096-AC1/AC3: DNS explícito del netns resuelve y SOCKS fija una IPv4 permitida" \
  curl -sf -m 5 --socks5-hostname "127.0.0.1:$OP_DNS_PORT" -o /dev/null http://api.cliente.test/

FWD_PORT="$(python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 bash "$OP_SH" forward "$IWS" --dns 198.51.100.10 --allow-public-dns "$FWD_PORT:api.cliente.test:80" >"$TMP/op-096-forward.out" 2>"$TMP/op-096-forward.err" &
OP_FWD_PID=$!; OP_PIDS+=("$OP_FWD_PID")
for _ in $(seq 1 50); do grep -q '^forward:' "$TMP/op-096-forward.out" 2>/dev/null && break; sleep .2; done
check "096-AC6: forward loopback same-UID atraviesa SOCKS al destino permitido" curl -sf -m 5 -o /dev/null "http://127.0.0.1:$FWD_PORT/"

TRAP_PORT="$(python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
printf 'HOST-SECRET-096\n' > "$TMP/trap-096.txt"
python3 -m http.server "$TRAP_PORT" --bind 127.0.0.1 --directory "$TMP" >"$TMP/trap-096.log" 2>&1 & OP_TRAP_PID=$!; OP_PIDS+=("$OP_TRAP_PID")
cat > "$TMP/brave-browser" <<'EOF'
#!/usr/bin/env -S python3 -I
import base64
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit


def recv_exact(sock, size):
    chunks = []
    while size:
        chunk = sock.recv(size)
        if not chunk:
            raise OSError("WebSocket cerrado")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def http_json(port, path):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii")
        )
        response = b""
        while b"\r\n\r\n" not in response:
            response += sock.recv(65536)
        head, sep, body = response.partition(b"\r\n\r\n")
        content_length = next(
            int(line.split(b":", 1)[1])
            for line in head.split(b"\r\n")[1:]
            if line.lower().startswith(b"content-length:")
        )
        while len(body) < content_length:
            body += sock.recv(content_length - len(body))
    if not sep or b" 200 " not in head.split(b"\r\n", 1)[0]:
        raise OSError("CDP /json/list no respondió 200")
    return json.loads(body[:content_length])


def ws_connect(url):
    parsed = urlsplit(url)
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    sock = socket.create_connection((parsed.hostname, port), timeout=3)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    sock.sendall(
        (
            f"GET {path} HTTP/1.1\r\nHost: {parsed.hostname}:{port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
    )
    response = b""
    while b"\r\n\r\n" not in response:
        response += sock.recv(4096)
        if len(response) > 65536:
            raise OSError("handshake WebSocket excesivo")
    if b" 101 " not in response.split(b"\r\n", 1)[0]:
        sock.close()
        raise OSError("CDP rechazó WebSocket")
    return sock


def ws_send_text(sock, text):
    payload = text.encode("utf-8")
    mask = os.urandom(4)
    size = len(payload)
    if size < 126:
        header = bytes((0x81, 0x80 | size))
    elif size <= 65535:
        header = bytes((0x81, 0xFE)) + struct.pack("!H", size)
    else:
        header = bytes((0x81, 0xFF)) + struct.pack("!Q", size)
    masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    sock.sendall(header + mask + masked)


def ws_message(sock):
    message = bytearray()
    while True:
        first, second = recv_exact(sock, 2)
        opcode, masked, size = first & 0x0F, second & 0x80, second & 0x7F
        if size == 126:
            size = struct.unpack("!H", recv_exact(sock, 2))[0]
        elif size == 127:
            size = struct.unpack("!Q", recv_exact(sock, 8))[0]
        mask = recv_exact(sock, 4) if masked else b""
        payload = recv_exact(sock, size)
        if masked:
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        if opcode == 8:
            raise OSError("CDP cerró WebSocket")
        if opcode == 9:
            continue
        if opcode in (1, 0):
            message.extend(payload)
            if first & 0x80:
                return message.decode("utf-8")


def rendered_state(port):
    pages = [entry for entry in http_json(port, "/json/list") if entry.get("type") == "page" and entry.get("webSocketDebuggerUrl")]
    if not pages:
        raise OSError("CDP aún no publicó una página")
    page = next((entry for entry in pages if entry.get("url") != "about:blank"), pages[0])
    with ws_connect(page["webSocketDebuggerUrl"]) as sock:
        ws_send_text(sock, json.dumps({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": "JSON.stringify({ready:document.readyState,href:location.href,html:document.documentElement?document.documentElement.outerHTML:''})",
                "returnByValue": True,
            },
        }, separators=(",", ":")))
        while True:
            reply = json.loads(ws_message(sock))
            if reply.get("id") == 1:
                value = reply.get("result", {}).get("result", {}).get("value")
                if not isinstance(value, str):
                    raise OSError("CDP no devolvió el DOM por valor")
                return json.loads(value)


args = sys.argv[1:]
profile_arg = next((arg for arg in args if arg.startswith("--user-data-dir=")), None)
if profile_arg is None:
    raise SystemExit(1)
profile_dir = Path(profile_arg.split("=", 1)[1])
p = subprocess.Popen(
    ["/usr/bin/brave-browser", "--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=0", *args],
    start_new_session=True,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
ok = False
try:
    active = profile_dir / "DevToolsActivePort"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not active.is_file():
        if p.poll() is not None:
            raise SystemExit(1)
        time.sleep(0.05)
    if not active.is_file():
        raise SystemExit(1)
    port = int(active.read_text(encoding="ascii").splitlines()[0])
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if p.poll() is not None:
            break
        try:
            state = rendered_state(port)
            html = state.get("html", "")
            if state.get("ready") == "complete" and state.get("href") != "about:blank" and "</html>" in html.lower():
                print(html)
                ok = True
                break
        except (OSError, ValueError, json.JSONDecodeError, KeyError):
            pass
        time.sleep(0.1)
finally:
    if p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=3)
raise SystemExit(0 if ok else 1)
EOF
chmod 700 "$TMP/brave-browser"
BROWSER_OK=0
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 GEKKO_OP_BROWSER="$TMP/brave-browser" bash "$OP_SH" browser "$IWS" --dns 198.51.100.10 --allow-public-dns http://198.51.100.10/ >"$TMP/browser-ok.out" 2>"$TMP/browser-ok.err" || BROWSER_OK=$?
check "096-AC9/AC10: Brave headless real atraviesa SOCKS hacia URL permitida" bash -c '[ "$0" -eq 0 ] && grep -qi "directory listing" "$1"' "$BROWSER_OK" "$TMP/browser-ok.out"
BROWSER_TRAP=0
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 GEKKO_OP_BROWSER="$TMP/brave-browser" bash "$OP_SH" browser "$IWS" "http://127.0.0.1:$TRAP_PORT/trap-096.txt" >"$TMP/browser-trap.out" 2>"$TMP/browser-trap.err" || BROWSER_TRAP=$?
check "096-AC10: Brave headless real no alcanza listener loopback del host" \
  bash -c '[ "$0" -eq 0 ] && ! grep -q HOST-SECRET-096 "$1" && [ ! -s "$2" ]' "$BROWSER_TRAP" "$TMP/browser-trap.out" "$TMP/trap-096.log"

# AC5 + AC10: cambio en vivo internet -> scope -> internet sin matar procesos ni reiniciar el puente SOCKS5
RULES_SCOPE_LIVE="$(GK_MOD="$REPO/toolbox/gekko-workspace.ts" GK_IP="$IN_IP" node --no-warnings --experimental-strip-types -e 'import(process.env.GK_MOD).then((m)=>console.log(m.egressRules([process.env.GK_IP], null, "scope")))')"
RULES_INET_LIVE="$(GK_MOD="$REPO/toolbox/gekko-workspace.ts" GK_IP="$IN_IP" node --no-warnings --experimental-strip-types -e 'import(process.env.GK_MOD).then((m)=>console.log(m.egressRules([process.env.GK_IP], null, "internet")))')"
docker exec "$INET_NET" nft "$RULES_SCOPE_LIVE"
check "052-AC5: al volver a scope en vivo, gekko-tb pierde internet y DNS de inmediato y conserva @scope y el proceso vivo" \
  bash -c '! docker exec "$0" curl -sf -m 3 -o /dev/null http://198.51.100.10/ && ! docker exec "$0" curl -sf -m 3 -o /dev/null http://api.cliente.test/ && docker exec "$0" curl -sf -m 3 -o /dev/null "http://$1/" && docker exec "$0" curl -sf -m 2 -o /dev/null http://127.0.0.1:8099/' "$IID" "$IN_IP"
check "052-AC10: al volver a scope en vivo, el puente SOCKS5 de 051 pierde internet público de inmediato sin reiniciarse" \
  bash -c '! curl -sf -m 4 --socks5-hostname "127.0.0.1:$0" -o /dev/null http://198.51.100.10/ && curl -sf -m 4 --socks5-hostname "127.0.0.1:$0" -o /dev/null "http://$1/"' "$OP_IPORT" "$IN_IP"
docker exec "$INET_NET" nft "$RULES_INET_LIVE"
check "052-AC5/AC10: al volver a activar internet en vivo, gekko-tb (DNS) y el puente SOCKS5 recuperan salida pública" \
  bash -c 'docker exec "$0" curl -sf -m 3 -o /dev/null http://api.cliente.test/ && curl -sf -m 4 --socks5-hostname "127.0.0.1:$1" -o /dev/null http://198.51.100.10/' "$IID" "$OP_IPORT"
kill "$OP_IBRIDGE" 2>/dev/null || true; wait "$OP_IBRIDGE" 2>/dev/null || true

# AC3 real: con GEKKO_OVPN, CLI toolbox rehúsa un workspace en modo internet
DUMMY_OVPN="$TMP/dummy-052.ovpn"
printf 'dev tun\nremote 203.0.113.7 1194 udp\n' > "$DUMMY_OVPN"
check "052-AC3: CLI toolbox rehúsa workspace internet cuando GEKKO_OVPN está definida" \
  bash -c 'out="$(GEKKO_OVPN="$1" GEKKO_WS_ROOT="$2" GEKKO_TOOLBOX_IMAGE="$3" node --no-warnings --experimental-strip-types "$4/toolbox/gekko-workspace.ts" toolbox "$5" 2>&1)" && exit 1; [[ "$out" == *"GEKKO_OVPN"* && "$out" == *"mutuamente excluyentes"* ]]' _ "$DUMMY_OVPN" "$ROOT" "$IMAGE" "$REPO" "$IWS"

# ── Spec 053 (T6): red por workspace con VPN guardada sin GEKKO_OVPN + coexistencia con internet + reemplazo A1a ──
if [ -n "${VDIR:-}" ] && [ -f "$VDIR/client.ovpn" ]; then
  ws_cli new "$W53" --exec toolbox --ovpn "$VDIR/client.ovpn" 10.99.0.1 >/dev/null 2>&1
  W53DIR="$ROOT/engagements/$W53"
  mkdir -p "$W53DIR/.pi-sessions"; chmod 700 "$W53DIR/.pi-sessions"
  W53ID="$(env -u GEKKO_OVPN GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" node --no-warnings --experimental-strip-types "$REPO/toolbox/gekko-workspace.ts" toolbox "$W53")" || { echo "FAIL: 053 toolbox con VPN guardada no arrancó" >&2; exit 1; }
  check "053-AC2: workspace VPN guardado levanta tun0 y alcanza 10.99.0.1 SIN GEKKO_OVPN" \
    bash -c 'for _ in $(seq 1 60); do docker exec "$0" curl -sf -m 2 -o /dev/null http://10.99.0.1/ && exit 0; sleep .5; done; exit 1' "$W53ID"
  check "053-AC1: .gekko-state/ovpn/<ws> es invisible desde dentro de gekko-tb" \
    nope docker exec "$W53ID" test -e "$ROOT/.gekko-state/ovpn/$W53"
  check "053-AC2/AC7: gekko-op shell y status adoptan el workspace VPN guardado sin GEKKO_OVPN" \
    bash -c 'out="$(env -u GEKKO_OVPN GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" bash "$3" status "$4")" && [[ "$out" == *"red       : VPN (client.ovpn)"* ]] && env -u GEKKO_OVPN GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" bash "$3" shell "$4" -- curl -sf -m 3 -o /dev/null http://10.99.0.1/' _ "$ROOT" "$IMAGE" "$OP_SH" "$W53"
  # Enmienda 053 (Docker real): gekko-net-$VWS y gekko-net-$W53 están ambos en marcha con el mismo $VDIR/client.ovpn
  check "053-enmienda: dos laterales reales en marcha con el mismo .ovpn → ovpn-conflicts y gekko-op avisan nombrando el otro workspace sin bloquear" \
    bash -c 'w="$(env -u GEKKO_OVPN GEKKO_WS_ROOT="$1" node --no-warnings --experimental-strip-types "$2/toolbox/gekko-workspace.ts" ovpn-conflicts "$3")" && [[ "$w" == *"client.ovpn"* && "$w" == *"$4"* && "$w" == *"desconectarán"* ]] && err="$(env -u GEKKO_OVPN GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$5" bash "$6" shell "$3" -- true 2>&1 >/dev/null)" && [[ "$err" == *"[gekko-op] AVISO:"* && "$err" == *"$4"* ]]' _ "$ROOT" "$REPO" "$W53" "$VWS" "$IMAGE" "$OP_SH"
  docker stop "gekko-net-$VWS" >/dev/null 2>&1 || true
  check "053-enmienda: al detener el otro lateral real, ovpn-conflicts deja de avisar (y en internet nunca avisa)" \
    bash -c '[ -z "$(env -u GEKKO_OVPN GEKKO_WS_ROOT="$1" node --no-warnings --experimental-strip-types "$2/toolbox/gekko-workspace.ts" ovpn-conflicts "$3")" ] && [ -z "$(env -u GEKKO_OVPN GEKKO_WS_ROOT="$1" node --no-warnings --experimental-strip-types "$2/toolbox/gekko-workspace.ts" ovpn-conflicts "$4")" ]' _ "$ROOT" "$REPO" "$W53" "$IWS"
  check "053-AC2: en el mismo root, el workspace internet ($IWS) sigue arrancando sin conflicto y sin GEKKO_OVPN" \
    bash -c 'id="$(env -u GEKKO_OVPN GEKKO_DNS=198.51.100.10 GEKKO_WS_ROOT="$1" GEKKO_TOOLBOX_IMAGE="$2" node --no-warnings --experimental-strip-types "$3/toolbox/gekko-workspace.ts" toolbox "$4")" && [[ "$id" =~ ^[0-9a-f]{64}$ ]]' _ "$ROOT" "$IMAGE" "$REPO" "$IWS"
  # A1a real: inspectNetConflict detecta vpn-mismatch con IDs verificados, replaceNetContainers limpia y W53 arranca en internet
  check "053-AC5: transición vpn→internet con inspectNetConflict + replaceNetContainers reemplaza lateral por ID y arranca en internet" \
    bash -c 'GK_MOD="$1/toolbox/gekko-workspace.ts" GK_ROOT="$2" GK_IMG="$3" GK_WS="$4" node --no-warnings --experimental-strip-types -e "
      import(process.env.GK_MOD).then((m) => {
        const c = m.inspectNetConflict({ root: process.env.GK_ROOT, ws: process.env.GK_WS, image: process.env.GK_IMG, next: { kind: \"internet\" }, run: m.realRun });
        if (c.kind !== \"vpn-mismatch\" || c.ids.length < 2) process.exit(2);
        const rm = m.replaceNetContainers(c.ids, m.realRun);
        if (!rm.ok) process.exit(3);
        m.writeWorkspaceNetwork(process.env.GK_ROOT, process.env.GK_WS, { kind: \"internet\" });
      });
    " && newid="$(env -u GEKKO_OVPN GEKKO_DNS=198.51.100.10 GEKKO_WS_ROOT="$2" GEKKO_TOOLBOX_IMAGE="$3" node --no-warnings --experimental-strip-types "$1/toolbox/gekko-workspace.ts" toolbox "$4")" && [[ "$newid" =~ ^[0-9a-f]{64}$ ]] && ! docker inspect --format "{{range .Mounts}}{{.Destination}} {{end}}" "gekko-net-$4" | grep -q "/vpn/target.ovpn"' _ "$REPO" "$ROOT" "$IMAGE" "$W53"
fi

# ── Spec 097: bash contenido sin secretos del host, ledgerCliOnly cerrado y pausa ante deriva @scope ──
TB97="$(ws_cli toolbox "$WSNAME")"
check "097-AC6: bash contenido corre dentro de gekko-tb sin filtrar GEKKO_LLM_KEY ni GEKKO_PG_SOCKET" \
  env GEKKO_LLM_KEY=SECRET_HOST_KEY GEKKO_PG_SOCKET=/tmp/host-pg.sock GK_REPO="$REPO" GK_ID="$TB97" GK_WS="$WS" \
  node --no-warnings --experimental-strip-types -e '
    const m = await import(process.env.GK_REPO + "/toolbox/gekko-workspace.ts");
    const ops = m.createToolboxBashOperations({
      mode: () => "toolbox", skipContainment: () => false, execState: () => "lista",
      containerId: () => process.env.GK_ID, wsDir: () => process.env.GK_WS, repoRoot: () => process.env.GK_REPO,
    });
    let out = "";
    const r = await ops.exec("echo KEY=${GEKKO_LLM_KEY:-EMPTY}:PG=${GEKKO_PG_SOCKET:-EMPTY}", process.env.GK_WS, { onData: (d) => { out += d.toString(); } });
    if (r.exitCode !== 0 || !out.includes("KEY=EMPTY:PG=EMPTY") || out.includes("SECRET_HOST_KEY")) process.exit(1);
  '
check "097-AC11: ledgerCliOnly lista el findings.jsonl propio y rechaza --ledger de otro workspace" \
  env GK_REPO="$REPO" GK_WS="$WS" GK_OTHER="$ROOT/engagements/otro-ws" \
  node --no-warnings --experimental-strip-types -e '
    const m = await import(process.env.GK_REPO + "/toolbox/gekko-workspace.ts");
    const repo = process.env.GK_REPO, ws = process.env.GK_WS, other = process.env.GK_OTHER;
    const ok = m.parseLedgerCliArgv("python3 " + repo + "/.claude/tools/findings.py list", ws, ws, repo);
    const bad = m.parseLedgerCliArgv("python3 " + repo + "/.claude/tools/findings.py list --ledger " + other + "/findings.jsonl", ws, ws, repo);
    if (ok?.kind !== "ok" || bad?.kind !== "reject") process.exit(1);
  '
check "097-AC13: deriva real de @scope detectada por nftScopeMatches y docker pause inmoviliza gekko-tb" \
  bash -c 'listed="$(docker exec "$1" nft list ruleset)" && GK_REPO="$2" GK_IN="$3" GK_LISTED="$listed" node --no-warnings --experimental-strip-types -e '\''
    const m = await import(process.env.GK_REPO + "/toolbox/gekko-workspace.ts");
    const listed = process.env.GK_LISTED ?? "";
    if (!m.nftScopeMatches(listed, ["192.0.2.10", process.env.GK_IN])) process.exit(1);
    if (m.nftScopeMatches(listed, ["198.51.100.254"])) process.exit(2);
  '\'' && docker pause "$4" >/dev/null && [ "$(docker inspect -f "{{.State.Paused}}" "$4")" = true ] && docker unpause "$4" >/dev/null' _ "$NETNAME" "$REPO" "$IN_IP" "$TB97"

# ── Spec 098: /proc limpio, op-bin.lock fuera de op-bin, HTTP/1.1 CONNECT (--http-port) e higiene de FDs en browser ──
S98_PORT="$(python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
H98_PORT="$(python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
OP98_OUT="$TMP/op-098.out"; OP98_ERR="$TMP/op-098.err"
GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 bash "$OP_SH" socks "$IWS" --port "$S98_PORT" --http-port "$H98_PORT" >"$OP98_OUT" 2>"$OP98_ERR" &
OP98_PID=$!; OP_PIDS+=("$OP98_PID")
for _ in $(seq 1 50); do
  grep -q "^socks5h://127.0.0.1:$S98_PORT$" "$OP98_OUT" 2>/dev/null && break
  sleep 0.2
done
OP98_ID="$(docker inspect -f '{{.Id}}' "gekko-op-$IWS" 2>/dev/null || true)"
check "098-AC2: cmdline/environ del puente Go, docker exec y --daemon sin código ni policy_token, y op-bin.lock fuera de op-bin y sin retener" \
  env GK_PID="$OP98_PID" GK_OP_ID="$OP98_ID" GK_ROOT="$ROOT" GK_IN="$IN_IP" python3 -I -c '
import os, subprocess, sys
pid, op_id, root, in_ip = sys.argv[1:]
bad = (b"policy_token", b"\"egress\"", b"eyJ", in_ip.encode(), b"python3 -c")
def check_proc(cmd, env):
    for b in bad:
        if b in cmd or b in env:
            print(f"LEAK {b!r} in cmd/env", file=sys.stderr)
            sys.exit(1)
try:
    check_proc(open(f"/proc/{pid}/cmdline", "rb").read(), open(f"/proc/{pid}/environ", "rb").read())
except OSError as exc:
    print(exc, file=sys.stderr); sys.exit(2)
# Check op-bin.lock exists outside op-bin and is not open by bridge
lock = os.path.join(root, ".gekko-state", "op-bin.lock")
if not os.path.exists(lock):
    print("missing op-bin.lock", file=sys.stderr); sys.exit(3)
for fd in os.listdir(f"/proc/{pid}/fd"):
    try:
        if os.readlink(f"/proc/{pid}/fd/{fd}") == lock:
            print("bridge holds op-bin.lock", file=sys.stderr); sys.exit(4)
    except OSError:
        pass
# Check inside container: op-bin.lock absent and --daemon cmdline/environ clean
if subprocess.call(["docker", "exec", op_id, "test", "!", "-e", lock]) != 0:
    print("op-bin.lock visible in container", file=sys.stderr); sys.exit(5)
out = subprocess.check_output(["docker", "exec", op_id, "sh", "-c", "for p in /proc/[0-9]*; do tr \"\\0\" \" \" < \"$p/cmdline\" 2>/dev/null; echo; done"])
if any(b in out for b in (b"eyJ", b"python3 -c", in_ip.encode(), b"\"egress\"")):
    print("LEAK in container cmdline", file=sys.stderr); sys.exit(6)
' "$OP98_PID" "$OP98_ID" "$ROOT" "$IN_IP"
check "098-AC6: HTTP/1.1 CONNECT permite @scope (200), rechaza GET (405) y rechaza fuera de scope (403)" \
  env GK_HPORT="$H98_PORT" GK_IN="$IN_IP" GK_OUT="$OUT_IP" python3 -I -c '
import socket, sys
port, in_ip, out_ip = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def send(raw):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(raw)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(4096)
            if not chunk: break
            buf += chunk
        return buf
r_ok = send(f"CONNECT {in_ip}:80 HTTP/1.1\r\nHost: {in_ip}:80\r\n\r\n".encode())
if not r_ok.startswith(b"HTTP/1.1 200 "):
    print("expected 200, got:", r_ok[:80], file=sys.stderr); sys.exit(1)
r_get = send(f"GET http://{in_ip}:80/ HTTP/1.1\r\nHost: {in_ip}:80\r\n\r\n".encode())
if not r_get.startswith(b"HTTP/1.1 405 "):
    print("expected 405, got:", r_get[:80], file=sys.stderr); sys.exit(2)
r_out = send(f"CONNECT {out_ip}:80 HTTP/1.1\r\nHost: {out_ip}:80\r\n\r\n".encode())
if not r_out.startswith(b"HTTP/1.1 403 "):
    print("expected 403, got:", r_out[:80], file=sys.stderr); sys.exit(3)
' "$H98_PORT" "$IN_IP" "$OUT_IP"
kill "$OP98_PID" 2>/dev/null || true; wait "$OP98_PID" 2>/dev/null || true

mkdir -p "$TMP/fd-check"
cat > "$TMP/fd-check/chromium" <<'EOF'
#!/usr/bin/env -S python3 -I
import os, sys
fds = []
proc_fd_dir = f"/proc/{os.getpid()}/fd"
for name in sorted(os.listdir("/proc/self/fd")):
    try:
        n = int(name)
    except ValueError:
        continue
    try:
        target = os.readlink(f"/proc/self/fd/{name}")
    except OSError:
        continue
    if n >= 3 and target != proc_fd_dir:
        fds.append((n, target))
if fds:
    print("LEAKED_FDS:", fds, file=sys.stderr)
    raise SystemExit(1)
raise SystemExit(0)
EOF
chmod 700 "$TMP/fd-check/chromium"
check "098-AC7: browser hereda sólo FDs 0, 1 y 2 (sin FD 3, FD 63 ni locks internos)" \
  env GEKKO_WS_ROOT="$ROOT" GEKKO_TOOLBOX_IMAGE="$IMAGE" GEKKO_DNS=198.51.100.10 GEKKO_OP_BROWSER="$TMP/fd-check/chromium" bash "$OP_SH" browser "$IWS" "http://$IN_IP/"

# TBX-014: screenshots/ creada por el root de la toolbox vuelve al operador; un enlace plantado no cambia de dueño nada fuera.
screenshot_owner_repair() {
  rm -rf "$WS/screenshots" && docker exec "$TB97" sh -c 'mkdir -p "$1/screenshots/generated" && echo x > "$1/screenshots/generated/previa.txt" && ln -s /etc "$1/screenshots/original"' _ "$WS" || return 1
  [ "$(stat -c %u "$WS/screenshots")" = 0 ] || return 1
  prepare_screens() { env GK_REPO="$REPO" GK_WS="$WS" GEKKO_TOOLBOX_IMAGE="$IMAGE" node --no-warnings --experimental-strip-types -e '
    const m = await import(process.env.GK_REPO + "/toolbox/gekko-workspace.ts"); m.prepareScreenshotDirs(process.env.GK_WS);'; }
  ! prepare_screens 2>/dev/null && [ "$(stat -c %u /etc)" = 0 ] || return 1
  docker exec "$TB97" rm "$WS/screenshots/original" && prepare_screens &&
    [ "$(stat -c %u "$WS/screenshots" "$WS/screenshots/browser" "$WS/screenshots/generated" "$WS/screenshots/original" | sort -u)" = "$(id -u)" ] &&
    [ "$(cat "$WS/screenshots/generated/previa.txt")" = x ]
}
check "TBX-014: screenshots/ de root vuelve al operador sin tocar su contenido ni seguir enlaces" screenshot_owner_repair

# 100-AC4: el contenedor genera la captura como root; la excepción host validada registra la evidencia visual.
mkdir -p "$WS/screenshots/generated"
docker exec "$TB97" sh -c 'printf "%s\n" "HTTP/1.1 200 OK" "Authorization: Bearer tok_secret_demo_12345" > "$1/http-capture.txt"' _ "$WS"
evidence_shot_100() {
  docker exec "$TB97" python3 -I "$TOOLS/evidence_shot.py" --input "$WS/http-capture.txt" --output "$WS/screenshots/generated/http_proof.png" --title "Prueba HTTP" &&
    [ "$(stat -c %u "$WS/screenshots/generated/http_proof.png")" = 0 ]
}
check "100-AC4: evidence_shot genera PNG redactado como uid=0 dentro de la toolbox" evidence_shot_100
visual_ledger_100() {
  env GK_REPO="$REPO" GK_WS="$WS" node --no-warnings --experimental-strip-types -e '
    import { execFileSync } from "node:child_process";
    const m = await import(process.env.GK_REPO + "/toolbox/gekko-workspace.ts");
    const command = "python3 " + process.env.GK_REPO + "/.claude/tools/findings.py add --title visual-http --severity info --target 192.0.2.10 --screenshot screenshots/generated/http_proof.png --screenshot-caption '\''Prueba HTTP toolbox'\''";
    const lp = m.parseLedgerCliArgv(command, process.env.GK_WS, process.env.GK_WS, process.env.GK_REPO);
    if (lp?.kind !== "ok") process.exit(2);
    execFileSync(lp.file, lp.args, { cwd: process.env.GK_WS, env: process.env, stdio: "ignore" });
  ' &&
    grep -q '"via":"cli"' "$WS/evidencia/galeria.jsonl" &&
    SHOT_SHA="$(sha256sum "$WS/screenshots/generated/http_proof.png" | cut -d' ' -f1)" &&
    [ -f "$WS/evidencia/$SHOT_SHA.png" ]
}
check "100-AC4: parseLedgerCliArgv ejecuta findings.py add con screenshot y crea galería/evidencia content-addressed" visual_ledger_100
docker exec "$TB97" rm -f "$WS/screenshots/generated/http_proof.png" "$WS/http-capture.txt" >/dev/null 2>&1 || true

if [ "$FAILS" -ne 0 ]; then echo "FAIL: $FAILS caso(s) de Docker real" >&2; exit 1; fi
echo "PASS: ensureToolbox real (crea, reutiliza, rehúsa ajenos); 030 filtro de salida (sólo el scope, en cualquier forma; root no lo toca; recarga; sin lateral no hay red); 051 acceso operador (SOCKS5 127.0.0.1+UID, invariante sin egress propio, /etc/hosts sin DNS, loopback/IP propia/rebind rechazados, VPN tun*, recarga en vivo, gekko-op aislado, death-pact y falla cerrada); 052 salida internet (público + DNS, privadas/AF_PACKET/IPv6/entrante bloqueados, recarga @scope, cambio en vivo sin matar shells, invariante combinado con puente SOCKS5 y shell de 051, exclusión VPN); 053 red por workspace (VPN guardada sin GEKKO_OVPN, gekko-op sin GEKKO_OVPN, coexistencia con internet, reemplazo A1a por ID); H2 .pi-sessions enmascarado; M3 exec/scope.txt/AUTHORIZATION.md de sólo lectura; L5 ACL; T12 mounts/shell/cwd/cierre/artefacto; T13 20 altas simultáneas, ids únicos, campos iguales y visor local"
