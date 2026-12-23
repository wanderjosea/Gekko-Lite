#!/usr/bin/env python3
"""Selftest de tools/gekko-op-socks.py (spec 051, REQ-OP-001..003).

Imprime una línea `ok REQ-OP-NNN <descripción>` por cada caso verificado,
en el mismo formato que findings_selftest.py lee el gate de gekko-guard.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import shutil
import socket
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MOD_PATH = HERE / "gekko-op-socks.py"


def load_module():
    spec = importlib.util.spec_from_file_location("gekko_op_socks", MOD_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"no se pudo cargar {MOD_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gekko_op_socks"] = mod
    spec.loader.exec_module(mod)
    return mod


def check(cond: bool, req_id: str, msg: str) -> None:
    if not cond:
        raise AssertionError(f"FAIL {req_id}: {msg}")
    print(f"ok {req_id} {msg}")


def raises(fn, exc_type=(ValueError, PermissionError, OSError)) -> bool:
    try:
        fn()
    except exc_type:
        return True
    return False


def run_selftest() -> int:
    m = load_module()

    # ── REQ-OP-001: validación de bind 127.0.0.1, puerto, UID local y apertura segura del socket Unix ──
    check(m.validate_bind_host("127.0.0.1") == "127.0.0.1", "REQ-OP-001", "validate_bind_host acepta 127.0.0.1")
    for bad in ("0.0.0.0", "::", "::1", "localhost", "127.0.0.2", "192.168.1.10", "", "127.0.0.1 ", " 127.0.0.1"):
        check(raises(lambda b=bad: m.validate_bind_host(b), ValueError), "REQ-OP-001", f"validate_bind_host rechaza {bad!r}")

    check(m.validate_port(1080) == 1080 and m.validate_port(0, allow_zero=True) == 0, "REQ-OP-001", "validate_port acepta rangos válidos")
    for bad_p in (0, -1, 65536, True, False, "1080"):
        check(raises(lambda p=bad_p: m.validate_port(p), ValueError), "REQ-OP-001", f"validate_port rechaza {bad_p!r}")

    check(m.validate_container_id("a" * 64) == "a" * 64, "REQ-OP-001", "validate_container_id acepta 64 hex minúsculas")
    for bad_id in ("", "a" * 63, "A" * 64, "g" * 64, "gekko-op-ws"):
        check(raises(lambda c=bad_id: m.validate_container_id(c), ValueError), "REQ-OP-001", f"validate_container_id rechaza {bad_id!r}")

    for bad_sn in ("", ".", "..", "../x", "a/b", "a b", "x" * 65, "s\x00.sock"):
        check(raises(lambda n=bad_sn: m.validate_sock_name(n), ValueError), "REQ-OP-001", f"validate_sock_name rechaza {bad_sn!r}")

    # /proc/net/tcp UID check (D3(a))
    uid = os.getuid()
    local_hex = m.tcp_address("127.0.0.1", 54321)
    srv_hex = m.tcp_address("127.0.0.1", 1080)
    fake_table = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        f"   0: {local_hex} {srv_hex} 01 00000000:00000000 00:00000000 00000000 {uid} 0 12345\n"
        f"   1: {m.tcp_address('127.0.0.1', 54322)} {srv_hex} 01 00000000:00000000 00:00000000 00000000 {uid + 1} 0 12346\n"
    )
    check(m.is_same_user_peer(("127.0.0.1", 54321), 1080, uid=uid, table_text=fake_table), "REQ-OP-001", "is_same_user_peer acepta mismo UID en 127.0.0.1")
    check(not m.is_same_user_peer(("127.0.0.1", 54322), 1080, uid=uid, table_text=fake_table), "REQ-OP-001", "is_same_user_peer rechaza otro UID local")
    check(not m.is_same_user_peer(("127.0.0.1", 59999), 1080, uid=uid, table_text=fake_table), "REQ-OP-001", "is_same_user_peer falla cerrado si el puerto no figura")
    check(not m.is_same_user_peer(("192.168.1.5", 54321), 1080, uid=uid, table_text=fake_table), "REQ-OP-001", "is_same_user_peer rechaza IP no-127.0.0.1")
    check(not m.is_same_user_peer(("127.0.0.1", 54321), 1080, uid=uid, table_text=""), "REQ-OP-001", "is_same_user_peer falla cerrado con tabla vacía")

    # Comprobación real contra /proc/net/tcp del kernel en loopback 127.0.0.1
    tsrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tsrv.bind(("127.0.0.1", 0))
    tsrv.listen(1)
    tport = tsrv.getsockname()[1]
    tcli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcli.connect(("127.0.0.1", tport))
    tconn, tpeer = tsrv.accept()
    try:
        check(m.is_same_user_peer(tpeer, tport), "REQ-OP-001", "is_same_user_peer acepta una conexión real del mismo UID leyendo /proc/net/tcp")
        check(not m.is_same_user_peer(tpeer, tport, uid=uid + 1), "REQ-OP-001", "is_same_user_peer rechaza la misma conexión real si el UID esperado es otro")
    finally:
        tconn.close(); tcli.close(); tsrv.close()

    # T7 (dual-stack Java/Burp): cliente AF_INET6 conectado a ::ffff:127.0.0.1 vive sólo en /proc/net/tcp6
    tw_table = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        f"   0: {local_hex} {srv_hex} 06 00000000:00000000 00:00000000 00000000 0 0 12344\n"
        f"   1: {local_hex} {srv_hex} 01 00000000:00000000 00:00000000 00000000 {uid} 0 12345\n"
    )
    check(m.is_same_user_peer(("127.0.0.1", 54321), 1080, uid=uid, table_text=tw_table), "REQ-OP-001", "is_same_user_peer ignora entradas TIME_WAIT (estado 06) con uid 0")
    tsrv6 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tsrv6.bind(("127.0.0.1", 0))
    tsrv6.listen(1)
    tport6 = tsrv6.getsockname()[1]
    tcli6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    tcli6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    tcli6.connect(("::ffff:127.0.0.1", tport6))
    tconn6, tpeer6 = tsrv6.accept()
    try:
        check(m.is_same_user_peer(tpeer6, tport6), "REQ-OP-001", "is_same_user_peer acepta cliente dual-stack AF_INET6 (Java/Burp) vía /proc/net/tcp6")
        check(not m.is_same_user_peer(tpeer6, tport6, uid=uid + 1), "REQ-OP-001", "is_same_user_peer rechaza cliente dual-stack AF_INET6 de otro UID")
    finally:
        tconn6.close(); tcli6.close(); tsrv6.close()

    # open_unix_socket_safe: symlink attack, bad dir mode, regular file, bad sock mode, valid socket
    tmp = tempfile.mkdtemp(prefix="gk051-st-")
    try:
        good_dir = os.path.join(tmp, "good")
        os.makedirs(good_dir, mode=0o700)
        os.chmod(good_dir, 0o700)
        victim_dir = os.path.join(tmp, "victim")
        os.makedirs(victim_dir, mode=0o700)

        # Real victim Unix socket outside sock_dir
        victim_path = os.path.join(victim_dir, "victim.sock")
        vsrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        vsrv.bind(victim_path)
        vsrv.listen(1)

        # Real legitimate Unix socket inside good_dir
        legit_path = os.path.join(good_dir, "ok.sock")
        lsrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lsrv.bind(legit_path)
        os.chmod(legit_path, 0o600)
        lsrv.listen(1)

        # Symlink inside good_dir pointing to victim.sock
        os.symlink(victim_path, os.path.join(good_dir, "link.sock"))
        # Regular file inside good_dir
        Path(os.path.join(good_dir, "reg.sock")).write_text("x", encoding="utf-8")
        # World-readable socket inside good_dir
        wide_path = os.path.join(good_dir, "wide.sock")
        wsrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        wsrv.bind(wide_path)
        os.chmod(wide_path, 0o660)
        wsrv.listen(1)
        # Symlink dir
        link_dir = os.path.join(tmp, "linkdir")
        os.symlink(good_dir, link_dir)

        try:
            cli = m.open_unix_socket_safe(good_dir, "ok.sock", expected_uid=uid)
            conn, _ = lsrv.accept()
            cli.sendall(b"hi")
            got = conn.recv(2)
            conn.close()
            cli.close()
            check(got == b"hi", "REQ-OP-001", "open_unix_socket_safe conecta a socket 0600 dentro de dir 0700 propio")

            check(raises(lambda: m.open_unix_socket_safe(good_dir, "link.sock", expected_uid=uid)), "REQ-OP-001", "open_unix_socket_safe rechaza enlace simbólico a otro socket Unix (O_NOFOLLOW)")
            check(raises(lambda: m.open_unix_socket_safe(good_dir, "reg.sock", expected_uid=uid)), "REQ-OP-001", "open_unix_socket_safe rechaza archivo regular (S_ISSOCK)")
            check(raises(lambda: m.open_unix_socket_safe(good_dir, "wide.sock", expected_uid=uid)), "REQ-OP-001", "open_unix_socket_safe rechaza socket con permisos de grupo/otros")
            check(raises(lambda: m.open_unix_socket_safe(link_dir, "ok.sock", expected_uid=uid)), "REQ-OP-001", "open_unix_socket_safe rechaza directorio que es enlace simbólico")
            check(raises(lambda: m.open_unix_socket_safe(good_dir, "ok.sock", expected_uid=uid + 1)), "REQ-OP-001", "open_unix_socket_safe rechaza dueño distinto")

            os.chmod(good_dir, 0o755)
            check(raises(lambda: m.open_unix_socket_safe(good_dir, "ok.sock", expected_uid=uid)), "REQ-OP-001", "open_unix_socket_safe rechaza directorio con modo 0755")
            os.chmod(good_dir, 0o1700)
            check(raises(lambda: m.open_unix_socket_safe(good_dir, "ok.sock", expected_uid=uid)), "REQ-OP-001", "open_unix_socket_safe rechaza directorio con bit sticky (01700)")
            os.chmod(good_dir, 0o700)
        finally:
            for s in (vsrv, lsrv, wsrv):
                s.close()

        # ── REQ-OP-002: filtro de destinos prohibidos (loopback, 0/8, link-local, multicast, IP propia, IPv6, formas no canónicas) y /etc/hosts ──
        fib = (
            "Main:\n"
            "  +-- 10.129.0.0/16 1 0 0\n"
            "Local:\n"
            "  +-- 127.0.0.0/8 2 0 2\n"
            "     |-- 127.0.0.1\n"
            "        /32 host LOCAL\n"
            "  +-- 172.17.0.0/16 2 0 2\n"
            "     |-- 172.17.0.5\n"
            "        /32 link BROADCAST\n"
            "        /32 host LOCAL\n"
            "  +-- 10.10.14.0/23 2 0 2\n"
            "     |-- 10.10.14.22\n"
            "        /32 host LOCAL\n"
            "  +-- 10.88.0.0/24 2 0 2\n"
            "     |-- 10.88.0.0\n"
            "        /24 host LOCAL\n"
        )
        locals_set = m.parse_local_ipv4s(fib)
        check(not m.is_allowed_target_ipv4("172.17.0.5", locals_set), "REQ-OP-002", "parse_local_ipv4s detecta host LOCAL aunque no sea el primer alias de la hoja")
        check(not m.is_allowed_target_ipv4("10.88.0.42", locals_set), "REQ-OP-002", "parse_local_ipv4s cubre prefijos /<plen> host LOCAL menores a /32")
        check(not m.is_allowed_target_ipv4("10.129.10.20", None), "REQ-OP-002", "is_allowed_target_ipv4 falla cerrado cuando local_ips es None")

        # read_hosts_file acotado y sin seguir enlaces
        big_hosts = os.path.join(tmp, "big_hosts")
        Path(big_hosts).write_text(("10.129.1.5 a.htb\n" * 30000), encoding="utf-8")
        check(len(m.read_hosts_file(big_hosts).encode("utf-8")) <= m.HOSTS_MAX_BYTES, "REQ-OP-002", "read_hosts_file acota la lectura a HOSTS_MAX_BYTES")
        link_hosts = os.path.join(tmp, "link_hosts")
        os.symlink(big_hosts, link_hosts)
        check(m.read_hosts_file(link_hosts) == "", "REQ-OP-002", "read_hosts_file no sigue enlaces simbólicos")

        check(m.is_allowed_target_ipv4("10.129.10.20", locals_set), "REQ-OP-002", "is_allowed_target_ipv4 permite IPv4 objetivo válida")
        check(m.is_allowed_target_ipv4("192.0.2.10", locals_set), "REQ-OP-002", "is_allowed_target_ipv4 permite IPv4 pública/doc no local")
        for blocked in (
            "127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3",
            "169.254.169.254", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "172.17.0.5", "10.10.14.22",  # propias del contenedor
            "::1", "::ffff:10.129.10.20", "167772165", "10.1", "010.0.0.1", "", "10.129.10.20 ",
        ):
            check(not m.is_allowed_target_ipv4(blocked, locals_set), "REQ-OP-002", f"is_allowed_target_ipv4 rechaza {blocked!r}")

        hosts_txt = (
            "127.0.0.1 localhost\n"
            "::1 ip6-localhost app6.htb\n"
            "127.0.0.1 app.htb\n"  # línea plantada antes sin marca
            "10.129.1.5 app.htb # gekko-scope\n"
            "10.129.1.6 api.htb admin.htb\n"
            "167772165 weird.htb\n"
        )
        check(m.resolve_hosts_ipv4(hosts_txt, "APP.HTB.") == "10.129.1.5", "REQ-OP-002", "resolve_hosts_ipv4 prioriza # gekko-scope y normaliza mayúsculas/punto final")
        check(m.resolve_hosts_ipv4(hosts_txt, "admin.htb") == "10.129.1.6", "REQ-OP-002", "resolve_hosts_ipv4 resuelve alias en /etc/hosts")
        check(m.resolve_hosts_ipv4(hosts_txt, "app6.htb") is None, "REQ-OP-002", "resolve_hosts_ipv4 ignora entradas IPv6")
        check(m.resolve_hosts_ipv4(hosts_txt, "weird.htb") is None, "REQ-OP-002", "resolve_hosts_ipv4 ignora IPs no canónicas")
        check(m.resolve_hosts_ipv4(hosts_txt, "example.com") is None, "REQ-OP-002", "resolve_hosts_ipv4 devuelve None para dominios ausentes (sin DNS)")
        check(m.resolve_hosts_ipv4(hosts_txt, "bad host") is None, "REQ-OP-002", "resolve_hosts_ipv4 rechaza nombres con espacios")

        # ── REQ-OP-003: máquina de estados SOCKS5 RFC 1928 (sólo CONNECT IPv4/hosts, rechaza BIND/UDP/IPv6/local/ausente, empalma datos) ──
        async def test_socks5_state_machine():
            dialed: list[tuple[str, int]] = []

            # Tiny local echo server representing an allowed target (the injected dialer maps the allowed IP to it)
            async def echo_cb(r, w):
                data = await r.read(64)
                w.write(b"ECHO:" + data)
                await w.drain()
                w.close()

            echo_srv = await asyncio.start_server(echo_cb, "127.0.0.1", 0)
            echo_port = echo_srv.sockets[0].getsockname()[1]

            async def fake_dialer(ip: str, port: int):
                dialed.append((ip, port))
                return await asyncio.open_connection("127.0.0.1", echo_port)

            sp = os.path.join(good_dir, "sm.sock")
            sem = asyncio.Semaphore(4)
            test_hosts = "127.0.0.1 rebind.htb\n10.129.1.5 ok.htb # gekko-scope\n172.17.0.5 self.htb\n"
            test_locals = frozenset({"127.0.0.1", "172.17.0.5"})

            srv = await asyncio.start_unix_server(
                lambda r, w: m.handle_socks5_stream(
                    r, w,
                    hosts_reader=lambda: test_hosts,
                    local_ips_reader=lambda: test_locals,
                    dialer=fake_dialer,
                    sem=sem,
                ),
                path=sp,
            )

            async def send_req(req: bytes, payload: bytes = b"", greeting: bytes = b"\x05\x01\x00"):
                r, w = await asyncio.open_unix_connection(sp)
                try:
                    w.write(greeting)
                    await w.drain()
                    g = await r.readexactly(2)
                    if g != b"\x05\x00":
                        return g, b"", b""
                    w.write(req)
                    await w.drain()
                    rep = await r.readexactly(10)
                    body = b""
                    if rep[1] == 0 and payload:
                        w.write(payload)
                        await w.drain()
                        w.write_eof()
                        body = await r.read(64)
                    return g, rep, body
                finally:
                    w.close()

            try:
                # Auth method without NO AUTH -> 0xFF
                g, _, _ = await send_req(b"", greeting=b"\x05\x01\x02")
                check(g == b"\x05\xff", "REQ-OP-003", "SOCKS5 rechaza métodos sin NO AUTH (0xFF)")

                # CONNECT IPv4 permitido + empalme de datos
                req_ok = b"\x05\x01\x00\x01" + socket.inet_aton("10.129.1.5") + struct.pack("!H", 80)
                _, rep, body = await send_req(req_ok, payload=b"hola")
                check(rep[:2] == b"\x05\x00" and body == b"ECHO:hola" and dialed[-1] == ("10.129.1.5", 80), "REQ-OP-003", "SOCKS5 CONNECT IPv4 permitido conecta y empalma bytes")

                # CONNECT por nombre en /etc/hosts
                host_b = b"ok.htb"
                req_host = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", 443)
                _, rep, body = await send_req(req_host, payload=b"tls")
                check(rep[:2] == b"\x05\x00" and body == b"ECHO:tls" and dialed[-1] == ("10.129.1.5", 443), "REQ-OP-003", "SOCKS5 CONNECT ATYP=3 resuelve por /etc/hosts y empalma")

                before = len(dialed)
                # BIND (0x02) y UDP ASSOCIATE (0x03) -> 0x07
                for cmd_b, lbl in ((2, "BIND"), (3, "UDP ASSOCIATE")):
                    req = bytes([5, cmd_b, 0, 1]) + socket.inet_aton("10.129.1.5") + struct.pack("!H", 80)
                    _, rep, _ = await send_req(req)
                    check(rep[:2] == b"\x05\x07", "REQ-OP-003", f"SOCKS5 rechaza comando {lbl} con 0x07")

                # IPv6 ATYP=4 -> 0x08
                req_v6 = b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", 80)
                _, rep, _ = await send_req(req_v6)
                check(rep[:2] == b"\x05\x08", "REQ-OP-003", "SOCKS5 rechaza IPv6 ATYP=4 con 0x08")

                # Loopback 127.0.0.1, 0.0.0.0, IP propia 172.17.0.5, rebind.htb -> 0x02 sin llamar al dialer
                for raw_ip, lbl in (("127.0.0.1", "loopback"), ("0.1.2.3", "0/8"), ("172.17.0.5", "IP propia")):
                    req = b"\x05\x01\x00\x01" + socket.inet_aton(raw_ip) + struct.pack("!H", 80)
                    _, rep, _ = await send_req(req)
                    check(rep[:2] == b"\x05\x02", "REQ-OP-003", f"SOCKS5 rechaza {lbl} ({raw_ip}) con 0x02")
                for dom, lbl in ((b"rebind.htb", "rebind a 127.0.0.1"), (b"self.htb", "nombre a IP propia")):
                    req = b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + struct.pack("!H", 80)
                    _, rep, _ = await send_req(req)
                    check(rep[:2] == b"\x05\x02", "REQ-OP-003", f"SOCKS5 rechaza {lbl} con 0x02")

                # Puerto 0 -> 0x02
                req_p0 = b"\x05\x01\x00\x01" + socket.inet_aton("10.129.1.5") + struct.pack("!H", 0)
                _, rep, _ = await send_req(req_p0)
                check(rep[:2] == b"\x05\x02", "REQ-OP-003", "SOCKS5 rechaza puerto 0 con 0x02")

                # Dominio ausente e IP entera por ATYP=3 -> 0x04 sin DNS
                for dom, lbl in ((b"example.com", "dominio ausente"), (b"167772165", "IP entera"), (b"10.1", "IP corta")):
                    req = b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + struct.pack("!H", 80)
                    _, rep, _ = await send_req(req)
                    check(rep[:2] == b"\x05\x04", "REQ-OP-003", f"SOCKS5 rechaza {lbl} ({dom.decode()}) con 0x04 sin DNS")

                check(len(dialed) == before, "REQ-OP-003", "ningún destino rechazado llegó al dialer")

                # T7: fail-closed si local_ips_reader falla (devuelve None)
                sp_fc = os.path.join(good_dir, "sm-fc.sock")
                srv_fc = await asyncio.start_unix_server(
                    lambda r, w: m.handle_socks5_stream(r, w, hosts_reader=lambda: test_hosts, local_ips_reader=lambda: None, dialer=fake_dialer),
                    path=sp_fc,
                )
                try:
                    rf, wf = await asyncio.open_unix_connection(sp_fc)
                    wf.write(b"\x05\x01\x00" + req_ok); await wf.drain()
                    _ = await rf.readexactly(2)
                    rep_fc = await rf.readexactly(10)
                    wf.close()
                    check(rep_fc[:2] == b"\x05\x02" and len(dialed) == before, "REQ-OP-003", "SOCKS5 falla cerrado (0x02) si local_ips_reader devuelve None")
                finally:
                    srv_fc.close(); await srv_fc.wait_closed()

                # T7: cliente half-open no bloquea permanentemente el semáforo (libera en <= half_close_grace)
                sp_ho = os.path.join(good_dir, "sm-ho.sock")
                sem_ho = asyncio.Semaphore(1)
                srv_ho = await asyncio.start_unix_server(
                    lambda r, w: m.handle_socks5_stream(
                        r, w, hosts_reader=lambda: test_hosts, local_ips_reader=lambda: test_locals,
                        dialer=fake_dialer, sem=sem_ho, half_close_grace=0.15,
                    ),
                    path=sp_ho,
                )
                try:
                    # Conecta, envía payload SIN write_eof (echo_cb cierra tras leer 1 chunk -> half-open del lado cliente)
                    r1, w1 = await asyncio.open_unix_connection(sp_ho)
                    w1.write(b"\x05\x01\x00" + req_ok); await w1.drain()
                    assert await r1.readexactly(2) == b"\x05\x00"
                    assert (await r1.readexactly(10))[:2] == b"\x05\x00"
                    w1.write(b"x"); await w1.drain()
                    got1 = await r1.read(32)
                    assert got1 == b"ECHO:x"
                    # Espera a que venza half_close_grace sin cerrar w1: el slot del semáforo DEBE liberarse
                    await asyncio.sleep(0.35)
                    check(not sem_ho.locked(), "REQ-OP-003", "un cliente half-open que no cierra libera el slot del semáforo tras half_close_grace")
                    w1.close()
                finally:
                    srv_ho.close(); await srv_ho.wait_closed()
            finally:
                srv.close()
                await srv.wait_closed()
                echo_srv.close()
                await echo_srv.wait_closed()

        asyncio.run(test_socks5_state_machine())

        # Tamaño del script para pasar por -c dentro de MAX_ARG_STRLEN
        src_bytes = len(MOD_PATH.read_bytes())
        check(src_bytes < 65536, "REQ-OP-003", f"gekko-op-socks.py ({src_bytes} B) cabe con holgura bajo MAX_ARG_STRLEN")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(run_selftest())
