#!/usr/bin/env python3
"""Puente SOCKS5 del operador hacia gekko-op-<ws> (spec 051, REQ-OP-001..003).

Dos extremos en un único archivo (biblioteca estándar de Python 3):
  - Host: escucha sólo en 127.0.0.1:<puerto>, valida mismo UID local vía
    /proc/net/tcp y /proc/net/tcp6 (dual-stack Java/Burp), lanza este mismo
    archivo dentro de gekko-op-<ws> por `docker exec -i <op_id> python3 -I -u
    -c … --daemon …` (stdin como death-pact) y conecta al socket Unix con
    O_PATH | O_NOFOLLOW + fstat.
  - Contenedor (--daemon): RFC 1928 SOCKS5 (NO AUTH, sólo CONNECT), resuelve
    nombres sólo en /etc/hosts (acotado, sin enlaces, cero DNS), rechaza
    loopback, 0/8, link-local, multicast, reservados, IPv6 e IPs propias del
    netns (/proc/net/fib_trie, falla cerrada si es ilegible), y no añade
    ninguna salida fuera de lo que permita el lateral gekko-net-<ws>.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
from pathlib import Path
from typing import Awaitable, Callable, Iterable

CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
SOCK_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CANONICAL_IPV4_RE = re.compile(r"^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
FIB_LOCAL_RE = re.compile(r"^/(\d{1,2})\s+host\s+LOCAL\b")

FORBIDDEN_IPV4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

SOCK_DIR_IN_CONTAINER = "/run/gekko-op"
MAX_CONNECTIONS = 256
HANDSHAKE_TIMEOUT = 10.0
CONNECT_TIMEOUT = 10.0
HALF_CLOSE_GRACE = 5.0
DAEMON_READY_TIMEOUT = 10.0
HOSTS_MAX_BYTES = 256 * 1024
MAX_ARG_SOURCE_BYTES = 65536


def validate_bind_host(host: str) -> str:
    if not isinstance(host, str) or host != "127.0.0.1":
        raise ValueError(f"el puente SOCKS5 sólo puede escuchar en 127.0.0.1, no en {host!r}")
    return host


def validate_port(port: int, *, allow_zero: bool = False) -> int:
    lo = 0 if allow_zero else 1
    if isinstance(port, bool) or not isinstance(port, int) or port < lo or port > 65535:
        raise ValueError(f"puerto inválido: {port!r}")
    return port


def validate_container_id(cid: str) -> str:
    if not isinstance(cid, str) or not CONTAINER_ID_RE.fullmatch(cid):
        raise ValueError("el ID del contenedor debe tener 64 caracteres hexadecimales minúsculos")
    return cid


def validate_sock_name(name: str) -> str:
    if not isinstance(name, str) or name in (".", "..") or not SOCK_NAME_RE.fullmatch(name):
        raise ValueError(f"nombre de socket inválido: {name!r}")
    return name


def tcp_address(ip: str, port: int) -> str:
    """Dirección IPv4 tal como la imprime /proc/net/tcp: hex little-endian + puerto."""
    return f"{socket.inet_aton(ip)[::-1].hex().upper()}:{port:04X}"


def tcp6_v4mapped_address(ip: str, port: int) -> str:
    """Dirección ::ffff:<ip> tal como la imprime /proc/net/tcp6 (clientes dual-stack Java/Burp)."""
    return f"0000000000000000FFFF0000{socket.inet_aton(ip)[::-1].hex().upper()}:{port:04X}"


def _lookup_uid(table_text: str, local: str, remote: str) -> int | None:
    for line in table_text.splitlines():
        f = line.split()
        # Ignora TIME_WAIT (estado 06, cuyo uid del kernel es 0) para evitar rechazos falsos.
        if len(f) > 7 and f[1] == local and f[2] == remote and f[3] != "06":
            return int(f[7]) if f[7].isdigit() else None
    return None


def peer_uid(table_text: str, client_ip: str, client_port: int, server_port: int) -> int | None:
    """UID dueño del extremo cliente IPv4 en /proc/net/tcp."""
    try:
        return _lookup_uid(table_text, tcp_address(client_ip, client_port), tcp_address("127.0.0.1", server_port))
    except (OSError, ValueError):
        return None


def peer_uid_v6(table6_text: str, client_ip: str, client_port: int, server_port: int) -> int | None:
    """UID dueño del extremo cliente IPv4-mapped dual-stack en /proc/net/tcp6."""
    try:
        return _lookup_uid(table6_text, tcp6_v4mapped_address(client_ip, client_port), tcp6_v4mapped_address("127.0.0.1", server_port))
    except (OSError, ValueError):
        return None


def _read_proc_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="ascii", errors="replace")
    except OSError:
        return ""


def read_tcp_table() -> str:
    return _read_proc_text("/proc/net/tcp")


def read_tcp6_table() -> str:
    return _read_proc_text("/proc/net/tcp6")


def is_same_user_peer(
    client_address: tuple,
    server_port: int,
    *,
    uid: int | None = None,
    table_text: str | None = None,
    table6_text: str | None = None,
) -> bool:
    if not isinstance(client_address, tuple) or len(client_address) < 2:
        return False
    ip, port = client_address[0], client_address[1]
    if ip != "127.0.0.1" or isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return False
    if isinstance(server_port, bool) or not isinstance(server_port, int) or not (1 <= server_port <= 65535):
        return False
    expected = os.getuid() if uid is None else uid
    t4 = read_tcp_table() if table_text is None else table_text
    found = peer_uid(t4, ip, port, server_port)
    if found is None and (table_text is None or table6_text is not None):
        t6 = read_tcp6_table() if table6_text is None else table6_text
        found = peer_uid_v6(t6, ip, port, server_port)
    return found == expected


def canonical_ipv4(text: str) -> str | None:
    if not isinstance(text, str) or not CANONICAL_IPV4_RE.fullmatch(text):
        return None
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    norm = str(ip)
    return norm if norm == text else None


def parse_local_ipv4s(fib_trie_text: str) -> frozenset[ipaddress.IPv4Network]:
    """Extrae las redes/IPv4 locales del netns desde /proc/net/fib_trie (soporta hojas con múltiples alias)."""
    nets: set[ipaddress.IPv4Network] = set()
    current_leaf: str | None = None
    for raw in fib_trie_text.splitlines():
        s = raw.strip()
        if s.startswith("|-- "):
            cand = canonical_ipv4(s[4:].strip().split()[0]) if s[4:].strip() else None
            current_leaf = cand
            continue
        if s.startswith("+--") or s.endswith(":"):
            current_leaf = None
            continue
        m = FIB_LOCAL_RE.match(s)
        if m and current_leaf is not None:
            plen = int(m.group(1))
            if 0 <= plen <= 32:
                nets.add(ipaddress.IPv4Network(f"{current_leaf}/{plen}", strict=False))
    return frozenset(nets)


def read_local_ipv4s() -> frozenset[ipaddress.IPv4Network] | None:
    """Lee /proc/net/fib_trie; devuelve None (falla cerrada) si falla la lectura o falta 127.0.0.1."""
    try:
        text = Path("/proc/net/fib_trie").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    nets = parse_local_ipv4s(text)
    lo = ipaddress.IPv4Address("127.0.0.1")
    if not any(lo in n for n in nets):
        return None
    return nets


def resolve_hosts_ipv4(hosts_text: str, hostname: str) -> str | None:
    """Resuelve un nombre únicamente desde el texto de /etc/hosts (prioridad a # gekko-scope)."""
    if not isinstance(hostname, str) or not hostname or not HOSTNAME_RE.fullmatch(hostname):
        return None
    target = hostname.rstrip(".").lower()
    if not target:
        return None
    scoped: list[str] = []
    other: list[str] = []
    for raw in hosts_text.splitlines():
        body, sep, comment = raw.partition("#")
        stripped = body.strip()
        if not stripped:
            continue
        if sep and re.search(r"(?:^|\s)gekko-scope$", comment.strip()):
            scoped.append(stripped)
        else:
            other.append(stripped)
    for group in (scoped, other):
        for entry in group:
            parts = entry.split()
            if len(parts) < 2:
                continue
            ip = canonical_ipv4(parts[0])
            if ip is None:
                continue
            if any(h.rstrip(".").lower() == target for h in parts[1:]):
                return ip
    return None


def read_hosts_file(path: str = "/etc/hosts") -> str:
    """Lee /etc/hosts sin seguir enlaces y con tope HOSTS_MAX_BYTES (evita OOM desde gekko-tb)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        chunks: list[bytes] = []
        remaining = HOSTS_MAX_BYTES
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def is_allowed_target_ipv4(ip_str: str, local_ips: Iterable[str | ipaddress.IPv4Network] | None = ()) -> bool:
    if local_ips is None:
        return False
    norm = canonical_ipv4(ip_str)
    if norm is None:
        return False
    ip = ipaddress.IPv4Address(norm)
    if any(ip in net for net in FORBIDDEN_IPV4_NETS):
        return False
    for loc in local_ips:
        if isinstance(loc, ipaddress.IPv4Network):
            if ip in loc:
                return False
        elif canonical_ipv4(loc) == norm:
            return False
    return True


def verify_sock_dir_fd(dfd: int, expected_uid: int) -> None:
    st = os.fstat(dfd)
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError("la ruta de sockets no es un directorio")
    if st.st_uid != expected_uid:
        raise PermissionError("el directorio de sockets no pertenece al operador")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise PermissionError("el directorio de sockets debe tener modo exacto 0700")


def _open_verified_sock_fd(dfd: int, sock_name: str, uid: int) -> int:
    sfd = os.open(sock_name, os.O_PATH | os.O_NOFOLLOW, dir_fd=dfd)
    try:
        sst = os.fstat(sfd)
        if not stat.S_ISSOCK(sst.st_mode):
            raise PermissionError("el canal del puente no es un socket Unix")
        if sst.st_uid != uid:
            raise PermissionError("el socket Unix no pertenece al operador")
        if (stat.S_IMODE(sst.st_mode) & 0o7077) != 0:
            raise PermissionError("el socket Unix tiene permisos abiertos o bits especiales")
        return sfd
    except Exception:
        os.close(sfd)
        raise


def open_unix_socket_safe(sock_dir: str, sock_name: str, expected_uid: int | None = None) -> socket.socket:
    """Conecta a un socket Unix sin seguir enlaces ni carrera TOCTOU (O_PATH | O_NOFOLLOW)."""
    validate_sock_name(sock_name)
    uid = os.getuid() if expected_uid is None else expected_uid
    dfd = os.open(sock_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        verify_sock_dir_fd(dfd, uid)
        sfd = _open_verified_sock_fd(dfd, sock_name, uid)
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(f"/proc/self/fd/{sfd}")
                return sock
            except Exception:
                sock.close()
                raise
        finally:
            os.close(sfd)
    finally:
        os.close(dfd)


async def open_unix_socket_safe_async(
    loop: asyncio.AbstractEventLoop, dfd: int, sock_name: str, uid: int
) -> socket.socket:
    """Versión no bloqueante sobre un dir_fd ya validado (no frena el bucle de eventos)."""
    validate_sock_name(sock_name)
    verify_sock_dir_fd(dfd, uid)
    sfd = _open_verified_sock_fd(dfd, sock_name, uid)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        await asyncio.wait_for(loop.sock_connect(sock, f"/proc/self/fd/{sfd}"), CONNECT_TIMEOUT)
        return sock
    except Exception:
        sock.close()
        raise
    finally:
        os.close(sfd)


async def _pipe_half(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await asyncio.wait_for(writer.drain(), CONNECT_TIMEOUT)
    except Exception:
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except Exception:
            pass


async def _splice_pair(
    r1: asyncio.StreamReader,
    w1: asyncio.StreamWriter,
    r2: asyncio.StreamReader,
    w2: asyncio.StreamWriter,
    *,
    half_close_grace: float = HALF_CLOSE_GRACE,
) -> None:
    """Empalme bidireccional con gracia acotada tras el primer EOF (evita agotar slots en CLOSE_WAIT)."""
    t1 = asyncio.create_task(_pipe_half(r1, w2))
    t2 = asyncio.create_task(_pipe_half(r2, w1))
    _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        try:
            await asyncio.wait_for(task, half_close_grace)
        except Exception:
            task.cancel()
            try:
                await task
            except Exception:
                pass


def _socks5_reply(code: int) -> bytes:
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


async def _send_reply(writer: asyncio.StreamWriter, payload: bytes) -> None:
    writer.write(payload)
    await asyncio.wait_for(writer.drain(), HANDSHAKE_TIMEOUT)


Dialer = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


async def _default_dialer(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.wait_for(
        asyncio.open_connection(ip, port, family=socket.AF_INET, flags=socket.AI_NUMERICHOST),
        CONNECT_TIMEOUT,
    )


async def handle_socks5_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    hosts_reader: Callable[[], str] = read_hosts_file,
    local_ips_reader: Callable[[], Iterable[str | ipaddress.IPv4Network] | None] = read_local_ipv4s,
    dialer: Dialer = _default_dialer,
    sem: asyncio.Semaphore | None = None,
    half_close_grace: float = HALF_CLOSE_GRACE,
) -> None:
    if sem is not None and sem.locked():
        writer.close()
        return
    if sem is not None:
        await sem.acquire()
    up_w: asyncio.StreamWriter | None = None
    try:
        hdr = await asyncio.wait_for(reader.readexactly(2), HANDSHAKE_TIMEOUT)
        ver, nmethods = hdr[0], hdr[1]
        if ver != 5 or nmethods < 1:
            return
        methods = await asyncio.wait_for(reader.readexactly(nmethods), HANDSHAKE_TIMEOUT)
        if 0 not in methods:
            await _send_reply(writer, b"\x05\xff")
            return
        await _send_reply(writer, b"\x05\x00")

        req = await asyncio.wait_for(reader.readexactly(4), HANDSHAKE_TIMEOUT)
        rver, cmd, rsv, atyp = req[0], req[1], req[2], req[3]
        if rver != 5 or rsv != 0:
            await _send_reply(writer, _socks5_reply(0x01))
            return
        if cmd != 1:
            await _send_reply(writer, _socks5_reply(0x07))
            return

        target_ip: str | None = None
        if atyp == 1:
            raw_ip = await asyncio.wait_for(reader.readexactly(4), HANDSHAKE_TIMEOUT)
            target_ip = socket.inet_ntoa(raw_ip)
        elif atyp == 3:
            n = (await asyncio.wait_for(reader.readexactly(1), HANDSHAKE_TIMEOUT))[0]
            if n < 1 or n > 253:
                await _send_reply(writer, _socks5_reply(0x04))
                return
            raw_host = await asyncio.wait_for(reader.readexactly(n), HANDSHAKE_TIMEOUT)
            try:
                host = raw_host.decode("ascii")
            except UnicodeDecodeError:
                await _send_reply(writer, _socks5_reply(0x04))
                return
            target_ip = canonical_ipv4(host) or resolve_hosts_ipv4(hosts_reader(), host)
            if target_ip is None:
                await asyncio.wait_for(reader.readexactly(2), HANDSHAKE_TIMEOUT)
                await _send_reply(writer, _socks5_reply(0x04))
                return
        else:
            if atyp == 4:
                await asyncio.wait_for(reader.readexactly(18), HANDSHAKE_TIMEOUT)
            await _send_reply(writer, _socks5_reply(0x08))
            return

        port = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), HANDSHAKE_TIMEOUT))[0]
        if port < 1 or not is_allowed_target_ipv4(target_ip, local_ips_reader()):
            await _send_reply(writer, _socks5_reply(0x02))
            return

        try:
            up_r, up_w = await dialer(target_ip, port)
        except TimeoutError:
            await _send_reply(writer, _socks5_reply(0x04))
            return
        except OSError:
            await _send_reply(writer, _socks5_reply(0x05))
            return

        await _send_reply(writer, _socks5_reply(0x00))
        await _splice_pair(reader, writer, up_r, up_w, half_close_grace=half_close_grace)
    except Exception:
        pass
    finally:
        for s in (writer, up_w):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        if sem is not None:
            sem.release()


async def run_container_daemon(sock_name: str, uid: int, gid: int) -> int:
    validate_sock_name(sock_name)
    dfd = os.open(SOCK_DIR_IN_CONTAINER, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            os.unlink(sock_name, dir_fd=dfd)
        except FileNotFoundError:
            pass

        sock_path = os.path.join(SOCK_DIR_IN_CONTAINER, sock_name)
        old_umask = os.umask(0o077)
        sem = asyncio.Semaphore(MAX_CONNECTIONS)
        try:
            srv = await asyncio.start_unix_server(
                lambda r, w: handle_socks5_stream(r, w, sem=sem),
                path=sock_path,
            )
            os.chown(sock_name, uid, gid, dir_fd=dfd, follow_symlinks=False)
            sfd = os.open(sock_name, os.O_PATH | os.O_NOFOLLOW, dir_fd=dfd)
            try:
                if not stat.S_ISSOCK(os.fstat(sfd).st_mode):
                    raise PermissionError("el canal creado no es un socket Unix")
                os.chmod(sock_path, 0o600)
            finally:
                os.close(sfd)
        finally:
            os.umask(old_umask)

        print("READY", flush=True)
        loop = asyncio.get_running_loop()
        done = asyncio.Event()

        def on_stdin() -> None:
            try:
                chunk = os.read(0, 1024)
            except OSError:
                chunk = b""
            if not chunk:
                done.set()

        loop.add_reader(0, on_stdin)
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, done.set)
            except NotImplementedError:
                pass

        try:
            await done.wait()
        finally:
            try:
                loop.remove_reader(0)
            except Exception:
                pass
            srv.close()
            try:
                await asyncio.wait_for(srv.wait_closed(), 2.0)
            except Exception:
                pass
            try:
                os.unlink(sock_name, dir_fd=dfd)
            except OSError:
                pass
    finally:
        os.close(dfd)
    return 0


async def _drain_stream(stream: asyncio.StreamReader | None) -> None:
    if stream is None:
        return
    try:
        while await stream.read(4096):
            pass
    except Exception:
        pass


async def run_host_bridge(op_id: str, sock_dir: str, bind_host: str, port: int) -> int:
    validate_container_id(op_id)
    validate_bind_host(bind_host)
    validate_port(port, allow_zero=True)
    uid, gid = os.getuid(), os.getgid()

    dfd = os.open(sock_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    sock_name = f"b-{os.getpid()}-{secrets.token_hex(8)}.sock"
    child: asyncio.subprocess.Process | None = None
    drain_tasks: list[asyncio.Task[None]] = []
    try:
        verify_sock_dir_fd(dfd, uid)
        src = Path(__file__).read_text(encoding="utf-8")
        if len(src.encode("utf-8")) >= MAX_ARG_SOURCE_BYTES:
            raise RuntimeError("el script del puente supera el tope seguro de argv")

        child = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", op_id,
            "python3", "-I", "-u", "-c", src, "--daemon", sock_name, str(uid), str(gid),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        assert child.stdout is not None
        ready_line = await asyncio.wait_for(child.stdout.readline(), DAEMON_READY_TIMEOUT)
        if ready_line.decode("utf-8", "replace").strip() != "READY":
            err = ""
            if child.stderr is not None:
                try:
                    err = (await asyncio.wait_for(child.stderr.read(512), 1.0)).decode("utf-8", "replace").strip()
                except Exception:
                    pass
            raise RuntimeError(f"el demonio SOCKS5 dentro del contenedor no arrancó ({err or 'sin respuesta'})")

        # Vaciar stdout/stderr del hijo impide que el buffer de 64 KiB bloquee al demonio en sesiones largas.
        drain_tasks = [
            asyncio.create_task(_drain_stream(child.stdout)),
            asyncio.create_task(_drain_stream(child.stderr)),
        ]

        loop = asyncio.get_running_loop()
        sem = asyncio.Semaphore(MAX_CONNECTIONS)
        actual_port = 0

        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if sem.locked():
                writer.close()
                return
            await sem.acquire()
            uw: asyncio.StreamWriter | None = None
            usock: socket.socket | None = None
            try:
                peer = writer.get_extra_info("peername")
                if not is_same_user_peer(peer, actual_port, uid=uid):
                    return
                usock = await open_unix_socket_safe_async(loop, dfd, sock_name, uid)
                ur, uw = await asyncio.open_connection(sock=usock)
                usock = None  # propiedad transferida a uw
                await _splice_pair(reader, writer, ur, uw)
            except Exception:
                pass
            finally:
                if usock is not None:
                    try:
                        usock.close()
                    except Exception:
                        pass
                for s in (writer, uw):
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                sem.release()

        srv = await asyncio.start_server(
            handle_client, bind_host, port, family=socket.AF_INET, reuse_address=True, start_serving=False
        )
        actual_port = srv.sockets[0].getsockname()[1]
        await srv.start_serving()
        print(f"socks5h://127.0.0.1:{actual_port}", flush=True)

        stop = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass

        wait_stop = asyncio.create_task(stop.wait())
        wait_child = asyncio.create_task(child.wait())
        done_tasks, pending = await asyncio.wait({wait_stop, wait_child}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()

        srv.close()
        try:
            await asyncio.wait_for(srv.wait_closed(), 2.0)
        except Exception:
            pass

        if wait_child in done_tasks and not stop.is_set():
            print("gekko-op-socks: el contenedor del operador se detuvo; puente cerrado", file=sys.stderr)
            return 1
        return 0
    finally:
        for dt in drain_tasks:
            dt.cancel()
        if child is not None:
            if child.stdin is not None:
                try:
                    child.stdin.close()
                except Exception:
                    pass
            if child.returncode is None:
                try:
                    await asyncio.wait_for(child.wait(), 3.0)
                except Exception:
                    try:
                        child.terminate()
                        await asyncio.wait_for(child.wait(), 2.0)
                    except Exception:
                        child.kill()
        try:
            os.unlink(sock_name, dir_fd=dfd)
        except OSError:
            pass
        os.close(dfd)


def main(argv: list[str]) -> int:
    if len(argv) == 1 and argv[0] == "selftest":
        selftest_path = Path(__file__).resolve().parent / "gekko-op-socks-selftest.py"
        r = subprocess.run([sys.executable, "-I", str(selftest_path)])
        return r.returncode
    if len(argv) == 4 and argv[0] == "--daemon":
        return asyncio.run(run_container_daemon(argv[1], int(argv[2]), int(argv[3])))

    op_id = ""
    sock_dir = ""
    bind_host = "127.0.0.1"
    port = 1080
    i = 0
    while i < len(argv):
        flag = argv[i]
        if flag in ("--op-id", "--sock-dir", "--host", "--port") and i + 1 < len(argv):
            val = argv[i + 1]
            if flag == "--op-id":
                op_id = val
            elif flag == "--sock-dir":
                sock_dir = val
            elif flag == "--host":
                bind_host = val
            elif flag == "--port":
                try:
                    port = int(val)
                except ValueError:
                    print(f"gekko-op-socks: puerto inválido: {val}", file=sys.stderr)
                    return 2
            i += 2
        else:
            print("uso: gekko-op-socks.py --op-id <64hex> --sock-dir <dir> [--host 127.0.0.1] [--port 1080] | selftest", file=sys.stderr)
            return 2

    if not op_id or not sock_dir:
        print("gekko-op-socks: faltan --op-id y --sock-dir", file=sys.stderr)
        return 2
    try:
        return asyncio.run(run_host_bridge(op_id, sock_dir, bind_host, port))
    except (ValueError, PermissionError, OSError, RuntimeError) as e:
        print(f"gekko-op-socks: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
