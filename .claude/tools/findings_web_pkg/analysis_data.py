"""Pure data engines for coverage, commands, host map, chains and session/scope parsing."""
from __future__ import annotations
import bisect, errno, hashlib, html, ipaddress, json, math, os, re, shlex, stat, time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from itertools import accumulate
from pathlib import Path
from urllib.parse import urlsplit

from findings import SEVERITIES, _blank, _oneline, _read_regular
from findings_web_pkg import core as _core
from findings_web_pkg.core import (
    NAME_RE, SEVERITY_TOKENS, dash, esc, field_text, kb_read, present, status_pill, text,
)


MARK_ABSENT, MARK_REPEATED, MARK_INVALID, MARK_CYCLE = "no está en el ledger", "id repetido en el ledger", "valor no válido", "ciclo"


@dataclass(frozen=True)
class Chains:
    parent: dict[int, int | None]  # ledger line -> the line it derives from; None for a root
    mark: dict[int, str]  # ledger line -> why a derived_from did not resolve ("" when it did or there was none)
    children: dict[int, tuple[int, ...]]  # ledger line -> the lines that derive from it, in line order (only parents)
    order: tuple[tuple[int, int], ...]  # (ledger line, level) in preorder, a root being level 1


def chains(rows: list[tuple[int, dict]], root_key: Callable[[int], tuple]) -> Chains:
    """The `derived_from` forest of a ledger. A value that is absent, repeated, not text or part of a cycle makes its row a root with a mark
    (hand-written rows can hold anything). Iterative everywhere: a chain of 10 000 rows is as safe as one of 3."""
    line_of_id: dict[str, int | None] = {}
    for line, row in rows:
        if isinstance(row.get("id"), str):
            line_of_id[row["id"]] = None if row["id"] in line_of_id else line  # None: the id is written in two rows
    parent: dict[int, int | None] = {}
    mark: dict[int, str] = {}
    for line, row in rows:
        value = row.get("derived_from")
        parent[line], mark[line] = None, ""
        if value is None:
            continue
        if not isinstance(value, str):
            mark[line] = MARK_INVALID
        elif value not in line_of_id:
            mark[line] = MARK_ABSENT
        elif line_of_id[value] is None:
            mark[line] = MARK_REPEATED
        else:
            parent[line] = line_of_id[value]
    done: set[int] = set()
    for start in parent:
        path, current, on_path = [], start, set()
        while current is not None and current not in done and current not in on_path:
            path.append(current)
            on_path.add(current)
            current = parent[current]
        if current in on_path:
            for line in path[path.index(current):]:
                mark[line], parent[line] = MARK_CYCLE, None
        done.update(path)
    kids: dict[int, list[int]] = {}
    for line, up in parent.items():
        if up is not None:
            kids.setdefault(up, []).append(line)
    children = {up: tuple(sorted(lines)) for up, lines in kids.items()}
    order: list[tuple[int, int]] = []
    pending = [(line, 1) for line in sorted((line for line, up in parent.items() if up is None), key=root_key, reverse=True)]
    while pending:
        line, level = pending.pop()
        order.append((line, level))
        pending.extend((child, level + 1) for child in reversed(children.get(line, ())))
    return Chains(parent, mark, children, tuple(order))


def target_host(target) -> str:
    """The lowercase host of a finding target (URL, host:port or bare host); empty when there is none."""
    if not isinstance(target, str):
        return ""
    try:
        if "://" in target:
            host = urlsplit(target).hostname or ""
        else:
            head = target.split("/", 1)[0].strip()
            host = head[1:].split("]", 1)[0] if head.startswith("[") else head.split(":")[0] if head.count(":") == 1 else head
    except ValueError:
        return ""
    return host.strip().rstrip(".").lower()


def asset_matches(asset: str, host: str) -> bool:
    """An IP inside the asset's network (same IP or CIDR) or the same hostname; no DNS, no suffix match. The reference rule: `coverage` computes the same without the pairwise loop, and the selftest compares them."""
    if host == asset.lower():
        return True
    if (guarded := guard_scope_range(asset)) is not None:
        number = guard_ipv4(host)
        return number is not None and guarded[0] <= number <= guarded[1]
    try:
        network = ipaddress.ip_network(asset, strict=False)
        return network.version == 6 and ipaddress.ip_address(host) in network
    except ValueError:
        return False


def scope_assets(scope_text: str) -> list[str]:
    """The lines of scope.txt as the guard cleans them (`scope_lines`), each once. `scope_text` is raw: this is the only place that cleans it."""
    return list(dict.fromkeys(scope_lines(scope_text)))


def coverage(scope_text: str, rows: list[tuple[int, dict]]) -> tuple[list[tuple[str, list[tuple[int, dict]]]], list[tuple[int, dict]]]:
    """Each scope.txt line with the findings aimed at it (any status), and the findings that match no line.
    Same rule as `asset_matches`, without trying every finding against every line: names by dictionary, addresses by position."""
    assets, labels = scope_assets(scope_text), scope_labels(scope_text)
    hosts = [(n, row, target_host(row.get("target"))) for n, row in rows]
    by_text: dict[str, list[int]] = {}
    located: list[tuple[int, int, int]] = []  # (IP version, address, position in `hosts`); an IPv4 is read as the guard reads it, leading zeros included
    for position, (_, _, host) in enumerate(hosts):
        if host:
            by_text.setdefault(host, []).append(position)
            if (number := guard_ipv4(host)) is not None:
                located.append((4, number, position))
                continue
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                continue
            located.append((ip.version, int(ip), position))
    located.sort()

    def positions_of(asset: str) -> list[int]:
        found = set(by_text.get(asset.lower(), ())).union(*(by_text.get(label, ()) for label in labels.get(asset, ())))
        if (guarded := guard_scope_range(asset)) is not None:
            version, low, high = 4, guarded[0], guarded[1]
        else:
            try:
                network = ipaddress.ip_network(asset, strict=False)
            except ValueError:
                return sorted(found)
            if network.version != 6:
                return sorted(found)  # an IPv4 line the guard ignores decides nothing
            version, low, high = 6, int(network.network_address), int(network.broadcast_address)
        first = bisect.bisect_left(located, (version, low, -1))
        last = bisect.bisect_right(located, (version, high, len(hosts)))
        return sorted(found.union(position for _, _, position in located[first:last]))

    covered = [(asset, [(hosts[p][0], hosts[p][1]) for p in positions_of(asset)]) for asset in assets]
    matched = {n for _, hits in covered for n, _ in hits}
    return covered, [(n, row) for n, row in rows if n not in matched]


GUARD_TRIM = "\t\n\x0b\x0c\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"  # String.prototype.trim of JavaScript


GUARD_COMMENT = re.compile(r"#[^\n\r\u2028\u2029]*")  # `.` of a JavaScript regex stops at a line terminator


GUARD_CIDR = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})", re.ASCII)


GUARD_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", re.ASCII)


def guard_line(raw: str) -> str:
    """One line of scope.txt as the guard cleans it: first comment removed, JavaScript trim."""
    return GUARD_COMMENT.sub("", raw, count=1).strip(GUARD_TRIM)


SCOPE_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", re.ASCII)


def scope_name(text: str) -> str | None:
    """A host name the way spec 034 reads one in scope.txt (toolbox/gekko-workspace.ts `scopeName`): an exact FQDN, lower case, whose last label is not a number."""
    name = text.lower()
    return name if len(name) <= 253 and SCOPE_NAME.fullmatch(name) and not name.rsplit(".", 1)[1].isdigit() else None


def scope_labels(scope_text: str) -> dict[str, tuple[str, ...]]:
    """Spec 034: `192.0.2.10  # portal.example.com` names that IP. The labels of each single-IPv4 scope line, as the launcher pairs them for the toolbox's
    /etc/hosts (`scopePairs`); a finding or a command that names the label is aimed at the line. The selftest compares this with the guard's own reader."""
    labels: dict[str, list[str]] = {}
    for raw in scope_text.split("\n"):
        if "#" not in raw or not (ip := guard_line(raw)) or not (name := scope_name(raw[raw.index("#") + 1:].strip(GUARD_TRIM))):
            continue
        try:
            canonical = str(ipaddress.IPv4Address(ip))
        except ValueError:
            continue
        if canonical == ip and name not in labels.setdefault(ip, []):
            labels[ip].append(name)
    return {ip: tuple(names) for ip, names in labels.items()}


def scope_lines(scope_text: str) -> list[str]:
    """The non-empty lines of scope.txt the way the guard splits and cleans them: only a line feed ends a line (U+2028, \\x1c and \\x85 do not)."""
    return [line for raw in scope_text.split("\n") if (line := guard_line(raw))]


def guard_ipv4(text: str) -> int | None:
    parts = GUARD_IPV4.fullmatch(text)
    octets = [int(part) for part in parts.groups()] if parts else []
    return None if not octets or max(octets) > 255 else octets[0] << 24 | octets[1] << 16 | octets[2] << 8 | octets[3]


def guard_scope_range(line: str) -> tuple[int, int] | None:
    """(first, last) of the IPv4 addresses the guard admits for one cleaned scope line (IPv4 or IPv4/0-32, leading zeros as it reads them); None when it ignores the line."""
    cidr = GUARD_CIDR.fullmatch(line)
    number, bits = (guard_ipv4(cidr[1]), int(cidr[2])) if cidr else (guard_ipv4(line), 32)
    if number is None or bits > 32:
        return None
    host_bits = (1 << (32 - bits)) - 1
    return number & ~host_bits, number | host_bits


SCOPE_BYTES_MAX = 2**20  # of scope.txt read per visit; a real one has some hundred lines


SCOPE_LINES_MAX = 10_000  # lines of scope.txt taken per visit


SCOPE_COUNT_MAX = 64 * 2**20  # bytes past the cap read only to say how many lines were left out


@dataclass(frozen=True)
class ScopeRead:
    text: str  # the lines taken, raw (a guard-empty one is dropped), joined with \n: `scope_assets` cleans them, once
    skipped: int  # lines not looked at (a lower bound: at least)
    unreadable: bool  # scope.txt is there and could not be read: not the same as an empty one


def read_scope_file(root: Path, name: str) -> ScopeRead:
    """scope.txt of a workspace within SCOPE_BYTES_MAX and SCOPE_LINES_MAX, saying what was left out. A missing file is an empty scope; one that cannot be read is not."""
    try:
        fd = os.open(root / "engagements" / name / "scope.txt", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except FileNotFoundError:
        return ScopeRead("", 0, False)
    except OSError:
        return ScopeRead("", 0, True)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ScopeRead("", 0, True)
        data = os.pread(fd, SCOPE_BYTES_MAX + 1, 0)
        newlines, last, position = 0, b"\n", len(data)
        if len(data) > SCOPE_BYTES_MAX:
            data = data[:data[:SCOPE_BYTES_MAX].rfind(b"\n") + 1]  # a cut line may be another address: it is not taken
            position = len(data)
            while position < len(data) + SCOPE_COUNT_MAX and (chunk := os.pread(fd, 2**20, position)):
                newlines, last, position = newlines + chunk.count(b"\n"), chunk[-1:], position + len(chunk)
    except OSError:
        return ScopeRead("", 0, True)
    finally:
        os.close(fd)
    lines = [raw for raw in data.decode("utf-8", errors="replace").split("\n") if guard_line(raw)]
    skipped = max(0, len(lines) - SCOPE_LINES_MAX) + newlines + (last != b"\n")
    return ScopeRead("\n".join(lines[:SCOPE_LINES_MAX]), skipped, False)


SESSION_COMMAND_FIELDS = {"bash": "command", "session_new": "command", "session_send": "input"}  # the Pi tools whose argument is shell text


@dataclass(frozen=True)
class SessionCall:
    key: tuple[str, str | None, str | None]  # (entry id, entry time, call id): a cloned or forked session copies all three
    stamp: str | None
    command: str
    result: dict | None  # the paired toolResult message, or the bashExecution message itself for a !command; None for a call that never got one
    tool: str | None = None  # the Pi tool that made the call; None for a !command
    shell: str | None = None  # the shell session a session_send writes to


def calls_of_line(raw: bytes, results: dict[str, dict]) -> list[SessionCall]:
    """The commands of ONE line of a session file, last first, each with its paired result; a line of any other shape gives none.
    The file is walked from its end, so a toolResult is parked in `results` (the caller's, one per file) until the call it answers turns up."""
    try:
        entry = json.loads(raw)
    except (ValueError, RecursionError):
        return []
    message = entry.get("message") if isinstance(entry, dict) and entry.get("type") == "message" else None
    if not isinstance(message, dict) or not isinstance(entry.get("id"), str):
        return []
    stamp = entry.get("timestamp") if isinstance(entry.get("timestamp"), str) else None
    role = message.get("role")
    if role == "bashExecution" and isinstance(message.get("command"), str):
        return [SessionCall((entry["id"], stamp, None), stamp, message["command"], message)]
    if role == "toolResult" and isinstance(message.get("toolCallId"), str):
        results[message["toolCallId"]] = message  # the earliest result after a call wins: walking backwards, a later line overwrites
    blocks = message["content"] if role == "assistant" and isinstance(message.get("content"), list) else []
    calls = []
    for block in reversed(blocks):
        tool = block.get("name") if isinstance(block, dict) and block.get("type") == "toolCall" else None
        field = SESSION_COMMAND_FIELDS.get(tool) if isinstance(tool, str) else None
        command = block["arguments"].get(field) if field and isinstance(block.get("arguments"), dict) else None
        if isinstance(command, str):
            call_id = block.get("id") if isinstance(block.get("id"), str) else None
            shell = block["arguments"].get("name") if tool == "session_send" and isinstance(block["arguments"].get("name"), str) else None
            calls.append(SessionCall((entry["id"], stamp, call_id), stamp, command, results.pop(call_id, None) if call_id is not None else None, tool, shell))
    return calls


def call_ran(call: SessionCall) -> bool:
    """False only for a call whose result is an error without durationMs: Pi sets it when the tool ran, so a block never has it."""
    return not (call.result is not None and call.result.get("isError") is True and "durationMs" not in call.result)


COMMAND_TOKEN = re.compile(r"[A-Za-z0-9._:-]+(?:/\d{1,3})?")


URL_HOST = re.compile(r"://(?:[^\s/?#@]{0,256}@)?(?:\[([0-9A-Fa-f:.]{1,45})\]|([A-Za-z0-9._-]{1,255}))")  # scheme://[user@]host; the host is one address, what follows is port and path


LOOKS_LIKE_ADDRESS = re.compile(r"[0-9a-f.:]+(?:/\d{1,3})?")


ADDRESS_TOKEN_MAX = 49  # an IPv4-mapped IPv6 address of 45 characters plus "/128"


ADDRESS_BITS = {4: 32, 6: 128}


MIN_COMMAND_PREFIX = {4: 16, 6: 48}  # a shorter prefix in a command (`ip route add 0.0.0.0/0`) names no scope line unless it is exactly that line's network


COMMAND_RANGES_MAX = 100_000  # distinct address tokens parsed per visit


COMMAND_TOKENS_MAX = 2_000_000  # command tokens looked at per visit


COMMAND_MATCHES_MAX = 2_000_000  # (command, scope line) pairs counted per visit


COMMAND_RANGES_CHECK = 1024  # address ranges looked up, or command tokens read, between two looks at the clock


class Deadline:
    """The wall-clock limit of one visit. `passed` says so and remembers it in `hit`; the clock is a parameter so a test can drive it."""

    def __init__(self, seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock, self.end, self.hit = clock, clock() + seconds, False

    def passed(self) -> bool:
        self.hit = self.hit or self.clock() >= self.end
        return self.hit


def as_range(token: str) -> tuple[int, int, int] | None:
    """(IP version, first address, last address) of an IP or CIDR token, as integers; None for anything else."""
    if len(token) > ADDRESS_TOKEN_MAX or not LOOKS_LIKE_ADDRESS.fullmatch(token):
        return None
    try:
        network = ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None
    return network.version, int(network.network_address), int(network.broadcast_address)


def prefix_length(version: int, first: int, last: int) -> int:
    return ADDRESS_BITS[version] - (last - first + 1).bit_length() + 1


class CommandReader:
    """What one visit has read of the commands: each address token is parsed once, up to COMMAND_RANGES_MAX distinct ones, and at most
    COMMAND_TOKENS_MAX tokens are looked at. Whatever is left out sets `skipped`."""

    def __init__(self, deadline: Deadline | None = None) -> None:
        self.known: dict[str, tuple[int, int, int] | None] = {}
        self.touching: dict[tuple[int, int, int], tuple[list[str], ...]] = {}  # range -> the scope-line lists it touches; at most one entry per range of `known`
        self.tokens_left = COMMAND_TOKENS_MAX
        self.deadline = deadline
        self.skipped = False

    def read(self, token: str) -> tuple[int, int, int] | None:
        if token in self.known:
            return self.known[token]
        if len(token) > ADDRESS_TOKEN_MAX or not LOOKS_LIKE_ADDRESS.fullmatch(token):
            return None
        if len(self.known) >= COMMAND_RANGES_MAX:
            self.skipped = True
            return None
        self.known[token] = as_range(token)
        return self.known[token]

    def take_tokens(self, tokens: list[str]) -> list[str]:
        if len(tokens) > self.tokens_left:
            self.skipped = True
            tokens = tokens[:self.tokens_left]
        self.tokens_left -= len(tokens)
        return tokens


def command_names(command: str, reader: CommandReader) -> tuple[set[tuple[int, int, int]], set[str]]:
    """The address ranges (a lone IP is one address) and the host names a command line spells out."""
    ranges, names = set(), set()
    if reader.tokens_left <= 0:
        reader.skipped = True
        return ranges, names
    rest = URL_HOST.sub(" ", command)
    for bracketed, plain in reader.take_tokens(URL_HOST.findall(command)):
        host = (bracketed or plain).lower().rstrip(".")
        if address_range := reader.read(host):
            ranges.add(address_range)
        elif host:
            names.add(host)
    for looked, raw in enumerate(reader.take_tokens(COMMAND_TOKEN.findall(rest))):
        if reader.deadline and looked % COMMAND_RANGES_CHECK == 0 and reader.deadline.passed():
            reader.skipped = True
            break
        head = raw.lower()
        if reader.read(head) is None:  # `2001:db8::` is an address, `host:` and `host.` are not
            head = head.rstrip(".:")
        if reader.read(head) is None:
            head = head.split(":")[0] if head.count(":") == 1 else head  # host:port
            head = head.split("/")[0].rstrip(".")
        if address_range := reader.read(head):
            ranges.add(address_range)
        elif head:
            names.add(head)
    return ranges, names


@dataclass(frozen=True)
class ScopeIndex:
    by_name: dict[str, list[str]]
    by_block: dict[tuple[int, int, int], list[str]]  # (version, first, last) -> scope lines
    prefixes: dict[int, tuple[int, ...]]  # per IP version, the prefix lengths some scope line has
    blocks: dict[int, list[tuple[int, int]]]  # per IP version, the (first, last) of every scope block, sorted


def scope_block(asset: str) -> tuple[int, int, int] | None:
    """(version, first, last) of the addresses a scope line covers: IPv4 as the guard reads it, IPv6 as plain text; None for a name or for an IPv4 line the guard ignores."""
    if (guarded := guard_scope_range(asset)) is not None:
        return 4, *guarded
    block = as_range(asset.lower())
    return block if block and block[0] == 6 else None


def scope_index(assets: list[str], labels: dict[str, tuple[str, ...]] | None = None) -> ScopeIndex:
    """The scope lines by host name and by address block, so a command's address is found without sweeping the scope. `labels` (`scope_labels`) adds each line's FQDN label as a name."""
    by_name: dict[str, list[str]] = {}
    by_block: dict[tuple[int, int, int], list[str]] = {}
    for asset in assets:
        if address_range := scope_block(asset):
            by_block.setdefault(address_range, []).append(asset)
        else:
            by_name.setdefault(asset.lower().rstrip("."), []).append(asset)
        for label in (labels or {}).get(asset, ()):
            if asset not in (named := by_name.setdefault(label, [])):
                named.append(asset)
    prefixes: dict[int, set[int]] = {}
    blocks: dict[int, list[tuple[int, int]]] = {}
    for version, first, last in by_block:
        prefixes.setdefault(version, set()).add(prefix_length(version, first, last))
        blocks.setdefault(version, []).append((first, last))
    return ScopeIndex(by_name, by_block, {version: tuple(found) for version, found in prefixes.items()}, {version: sorted(found) for version, found in blocks.items()})


def blocks_touching(index: ScopeIndex, key: tuple[int, int, int]) -> list[tuple[int, int, int]]:
    """The scope blocks a command range may overlap: those holding it, found by prefix length, and those inside it, found by position."""
    version, first, last = key
    prefix = prefix_length(*key)
    if prefix < MIN_COMMAND_PREFIX[version]:
        return [key]
    found = []
    for scope_prefix in index.prefixes.get(version, ()):
        if scope_prefix <= prefix:
            mask = (1 << (ADDRESS_BITS[version] - scope_prefix)) - 1
            found.append((version, first & ~mask, first | mask))
    blocks = index.blocks.get(version, [])
    found.extend((version, lo, hi) for lo, hi in blocks[bisect.bisect_left(blocks, (first,)):bisect.bisect_left(blocks, (last + 1,))])
    return found


def assets_named(index: ScopeIndex, ranges: set[tuple[int, int, int]], names: set[str], reader: CommandReader | None = None) -> set[str]:
    """The scope lines a command names: the same host name, or an address range that overlaps the line's. With a `reader` each range is looked up once per visit
    and the lookup stops, `skipped`, when the visit's deadline passes."""
    found = {asset for name in names for asset in index.by_name.get(name, ())}
    memo = reader.touching if reader else {}
    for looked, key in enumerate(ranges):
        if reader and reader.deadline and looked % COMMAND_RANGES_CHECK == 0 and reader.deadline.passed():
            reader.skipped = True
            break
        if key not in memo:
            memo[key] = tuple(lines for block in blocks_touching(index, key) if (lines := index.by_block.get(block)))
        for lines in memo[key]:
            found.update(lines)
    return found


SESSIONS_FILE_MAX = 16 * 2**20  # every visit to the coverage page reads the session files; their content is model- and target-derived


SESSIONS_TOTAL_MAX = 64 * 2**20  # same per-visit budget as the ledger


SESSIONS_FILES_MAX = 1000


SESSIONS_SCAN_MAX = 10000  # regular .jsonl files taken from the listing


SESSIONS_LISTING_MAX = 100_000  # directory entries of any kind looked at


SESSIONS_LINES_MAX = 300_000  # lines examined per visit, the newest first


SESSIONS_CALLS_MAX = 300_000  # commands taken from the lines per visit: a line can hold thousands of them


SESSIONS_LINE_MAX = 8 * 2**20  # a longer line is skipped unparsed: Pi cuts a result at 50 KB and keeps an image under 4.5 MiB of base64, and one json.loads of 16 MiB of "{}" took 2.7 s and 545 MB


SESSIONS_SECONDS_MAX = 2.0  # wall clock of one visit's reading and counting; the caps above make the normal case deterministic, this is the backstop


def _read_tail(name: str, cap: int, dir_fd: int) -> tuple[bytes, bool, int]:
    """The last `cap` bytes of a regular file of the directory, from a line start, whether the front was left out, and the bytes read. OSError for anything else."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{name} is not a regular file")
        size = info.st_size
        start, chunks = max(0, size - cap), []
        position = start
        while position < size and (chunk := os.pread(fd, min(1 << 20, size - position), position)):
            chunks.append(chunk)
            position += len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    return (data.partition(b"\n")[2] if start else data), start > 0, len(data)


@dataclass(frozen=True)
class SessionFiles:
    blobs: list[bytes]  # the tails read, newest file first
    found: int  # regular .jsonl files in the directory
    unreadable: int  # of those, the ones that could not be opened
    partial: bool  # a cap left something out
    crowded: bool  # the directory has more entries than SESSIONS_LISTING_MAX


def session_blobs(root: Path, name: str) -> SessionFiles:
    """The tails of the workspace's Pi session files, newest first, within the read caps."""
    try:
        dir_fd = os.open(root / "engagements" / name / ".pi-sessions", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR):  # absent, a symlink or not a directory: no sessions, and nothing is created
            return SessionFiles([], 0, 0, False, False)
        return SessionFiles([], 0, 1, False, False)  # a directory that is there and cannot be opened hides sessions
    try:
        files, partial, crowded, unreadable = [], False, False, 0
        with os.scandir(dir_fd) as listing:
            for scanned, entry in enumerate(listing, 1):
                if scanned > SESSIONS_LISTING_MAX:
                    crowded = True
                    break
                if not entry.name.endswith(".jsonl"):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:  # gone since the listing
                    continue
                except OSError:
                    unreadable += 1
                    continue
                if stat.S_ISREG(info.st_mode):
                    if len(files) >= SESSIONS_SCAN_MAX:
                        partial = True
                        break
                    files.append((info.st_mtime_ns, entry.name))
        blobs, used = [], 0
        for position, (_, file_name) in enumerate(sorted(files, reverse=True)):
            if position >= SESSIONS_FILES_MAX or used >= SESSIONS_TOTAL_MAX:
                partial = True
                break
            try:
                data, cut, read = _read_tail(file_name, min(SESSIONS_FILE_MAX, SESSIONS_TOTAL_MAX - used), dir_fd)
            except OSError:  # swapped for a link or FIFO since the listing, or unreadable
                unreadable += 1
                continue
            blobs.append(data)
            used += read
            partial = partial or cut
        return SessionFiles(blobs, len(files), unreadable, partial, crowded)
    finally:
        os.close(dir_fd)


def newest_lines(blob: bytes, budget: int) -> tuple[bytes, int, bool]:
    """The last `budget` lines of `blob`, the budget left and whether older lines were left out. C-speed: no per-line work on the lines left out."""
    if not blob:
        return blob, budget, False
    lines = blob.removesuffix(b"\n").rsplit(b"\n", budget)  # the newline that ends the file ends a line, it does not start another
    if len(lines) <= budget:
        return blob, budget - len(lines), False
    return blob[len(lines[0]) + 1:], 0, True


def parse_session_time(stamp: str | None) -> datetime | None:
    """A session entry time as UTC; None when it is missing, unreadable, without a zone or out of range."""
    if stamp is None or len(stamp) > 40:
        return None
    try:
        moment = datetime.fromisoformat(stamp)
        return moment.astimezone(timezone.utc) if moment.tzinfo else None
    except (ValueError, OverflowError):
        return None


class UniqueCalls:
    """The commands of the session tails once each, as (call, ran), the newest first: files by recency, lines and calls from the end. A call that ran counts once per key and a blocked
    one once per key (a copied session repeats them). Past SESSIONS_LINES_MAX lines, SESSIONS_CALLS_MAX calls, a line over SESSIONS_LINE_MAX bytes (skipped unparsed) or the `deadline`,
    the walk leaves the older commands out and `cut` says so."""

    def __init__(self, blobs: list[bytes], deadline: Deadline | None = None) -> None:
        self.blobs = blobs
        self.deadline = deadline or Deadline(math.inf)
        self.cut = False

    def __iter__(self) -> Iterator[tuple[SessionCall, bool]]:
        ran_keys: set = set()
        blocked_keys: set = set()
        lines_left, calls_left = SESSIONS_LINES_MAX, SESSIONS_CALLS_MAX
        for blob in self.blobs:
            blob, lines_left, cut = newest_lines(blob, lines_left)
            self.cut = self.cut or cut
            results: dict[str, dict] = {}
            for raw in reversed(blob.split(b"\n")):
                if self.deadline.passed():
                    return
                if b'"role"' not in raw:  # cheap filter: only a message has it, and one with the key in unicode escapes is skipped
                    continue
                if len(raw) > SESSIONS_LINE_MAX:
                    self.cut = True
                    continue
                for call in calls_of_line(raw, results):
                    if calls_left <= 0:
                        self.cut = True
                        return
                    calls_left -= 1
                    ran = call_ran(call)
                    if (ran and call.key in ran_keys) or (not ran and call.key in blocked_keys):  # a call with no result does not hide a blocked copy of itself
                        continue
                    (ran_keys if ran else blocked_keys).add(call.key)
                    if self.deadline.passed():
                        return
                    yield call, ran


def result_text(result: dict | None) -> str:
    """What a command printed: the output of a !command, or the text blocks of a tool result. Nothing else of the message is looked at."""
    if not isinstance(result, dict):
        return ""
    if result.get("role") == "bashExecution":
        return result["output"] if isinstance(result.get("output"), str) else ""
    blocks = result.get("content")
    return "\n".join(b["text"] for b in blocks if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)) if isinstance(blocks, list) else ""


@dataclass(frozen=True)
class CommandCoverage:
    touched: dict[str, tuple[int, datetime | None]]  # scope line -> (commands that name it, newest readable time)
    files: int
    commands: int  # recognised after de-duplication, blocked ones included
    partial: bool
    found: int  # session files in the directory, read or not
    unreadable: int
    crowded: bool
    timed_out: bool = False  # the visit's wall clock ran out: partial, and the notice says so


def command_coverage(root: Path, name: str, assets: list[str], observer: Callable[[SessionCall, bool, set[str]], None] | None = None,
                     clock: Callable[[], float] = time.monotonic, index: ScopeIndex | None = None, labels: dict[str, tuple[str, ...]] | None = None) -> CommandCoverage:
    """How many Pi commands of the workspace name each scope line. Only integers, dates and flags leave: no text of a session.
    `observer`, if given, sees each call once with whether it ran and the scope lines it names (none for a blocked one): the map reads the sessions in this same walk."""
    deadline = Deadline(SESSIONS_SECONDS_MAX, clock)
    sessions = session_blobs(root, name)
    partial = sessions.partial
    index, reader = index or scope_index(assets, labels), CommandReader(deadline)
    seen: set = set()
    touched: dict[str, tuple[int, datetime | None]] = {}
    matches_left = COMMAND_MATCHES_MAX
    calls = UniqueCalls(sessions.blobs, deadline)
    for call, ran in calls:
        if matches_left <= 0:
            partial = True
            break
        seen.add(call.key)
        if not ran:
            if observer:
                observer(call, False, set())
            continue
        named = assets_named(index, *command_names(call.command, reader), reader)
        if observer:
            observer(call, True, named)
        matches_left -= len(named)
        moment = parse_session_time(call.stamp)
        for asset in named:
            count, latest = touched.get(asset, (0, None))
            touched[asset] = (count + 1, max((m for m in (latest, moment) if m is not None), default=None))
    partial = partial or calls.cut
    return CommandCoverage({asset: touched[asset] for asset in assets if asset in touched}, len(sessions.blobs), len(seen), partial or reader.skipped or deadline.hit, sessions.found, sessions.unreadable, sessions.crowded, deadline.hit)


ANSI_OR_ESCAPED = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)|\\[ntr]|%(?:2[Ff]|3[Aa]|40)")  # colour and OSC sequences, a literal backslash-n/t/r, %2F %3A %40: each is a separator, not part of an address


IPV4_IN_TEXT = re.compile(r"(?<![\w.])(?<!\w/)((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?:/(\d{1,2}))?(?!\w|\.\d)", re.ASCII)


class MatchBudget:
    """How many address-shaped matches a visit may still look at, whatever they turn out to be."""

    def __init__(self, left: int) -> None:
        self.left = left
        self.exhausted = False


def is_host_number(number: int) -> bool:
    """False for what is never a machine: 0/8, loopback, link-local, multicast and reserved (everything from 224.0.0.0 up, broadcast included) and the shape of a netmask."""
    inverse = ~number & 0xFFFFFFFF
    return not (number >> 24 in (0, 127) or number >> 24 >= 224 or number >> 16 == 0xA9FE or (number != 0 and inverse & (inverse + 1) == 0))


def address_numbers(text: str, network_ok: bool = False, budget: MatchBudget | None = None) -> Iterator[int]:
    """The host addresses a text spells out as integers; `text_ipv4` is this as `IPv4Address`. A network address with its mask (10.0.0.0/24) is a network,
    not a host, unless `network_ok`. Each match costs one unit of `budget`, whatever it turns out to be; with none left the scan stops."""
    return (number for number, _, _ in address_matches(text, network_ok, budget))


def address_matches(text: str, network_ok: bool = False, budget: MatchBudget | None = None) -> Iterator[tuple[int, int, int]]:
    """`address_numbers` with where each address is in the text: (number, start, end)."""
    for match in IPV4_IN_TEXT.finditer(text):
        if budget is not None:
            if budget.left <= 0:
                budget.exhausted = True
                return
            budget.left -= 1
        a, b, c, d = map(int, match[1].split("."))
        number = a << 24 | b << 16 | c << 8 | d
        prefix = int(match[2]) if match[2] else 32
        if (network_ok or prefix > 30 or number & (0xFFFFFFFF >> prefix)) and is_host_number(number):
            yield number, match.start(1), match.end(1)


def text_ipv4(text: str, network_ok: bool = False, budget: MatchBudget | None = None) -> Iterator[ipaddress.IPv4Address]:
    return (ipaddress.IPv4Address(number) for number in address_numbers(text, network_ok, budget))


MAP_SCAN_MAX = 200_000  # address-shaped matches looked at per visit, in results and in blocked commands each (64 MiB hold millions; this is about a second)


MAP_SEEN_MAX = 500  # distinct addresses first met in results


MAP_BLOCKED_MAX = 100  # distinct addresses first met in blocked commands: their own budget, so a flood of results cannot hide an attempt


MAP_EDGES_MAX = 100_000  # distinct (scope line, address) edges kept


MAP_PAIRS_MAX = 1_000_000  # (command, address, named scope line) triples counted


MAP_TEXT_MAX = 16 * 2**20  # characters of result text scanned per visit, newest sessions first: the scan costs about 30 ms per MiB whatever the text holds


MAP_INSIDE_MAX = 20  # addresses listed under one scope CIDR


MAP_DRAW_MAX = 30  # nodes per column of the drawing: about one screen of 28 px rows


@dataclass
class Host:
    seen: int  # commands whose result printed the address
    blocked: int  # commands the guard blocked that named it
    last: datetime | None
    public: bool
    sources: dict[int, int]  # scope line position (-1: no scope line named) -> commands; empty for what a shell screenshot (session_send) printed: it repeats earlier output
    evidence: tuple[str, str] = ("", "")  # spec 039: (command, line) of the newest sighting, cut to EVIDENCE_COMMAND_MAX and EVIDENCE_LINE_MAX; target text, escaped when shown
    kb_only: bool = False  # spec 039 rule C: every sighting was a command that only reads the repo's kb/


EVIDENCE_COMMAND_MAX = 80  # characters of the command shown next to an address


EVIDENCE_LINE_MAX = 100  # characters of the output line shown next to an address, centred on it


def evidence_line(text: str, start: int, end: int) -> str:
    """The line of `text` holding text[start:end], cut to EVIDENCE_LINE_MAX around it with «…» where cut. Only EVIDENCE_LINE_MAX characters each side are searched: a 1 MiB line costs no more."""
    room = max(0, EVIDENCE_LINE_MAX - 2 - (end - start)) // 2
    newline = text.rfind("\n", max(0, start - room), start)
    lo = newline + 1 if newline >= 0 else max(0, start - room)
    newline = text.find("\n", end, end + room)
    hi = newline if newline >= 0 else min(len(text), end + room)
    cut_left = lo > 0 and text[lo - 1] != "\n"
    cut_right = hi < len(text) and text[hi] != "\n"
    return ("…" if cut_left else "") + text[lo:hi].strip() + ("…" if cut_right else "")


def evidence_command(command: str) -> str:
    """A command on one line, cut to EVIDENCE_COMMAND_MAX; only its start is looked at."""
    shown = " ".join(command[:EVIDENCE_COMMAND_MAX * 4].split())
    return shown if len(shown) <= EVIDENCE_COMMAND_MAX else shown[:EVIDENCE_COMMAND_MAX - 1] + "…"


KB_READERS = frozenset({"cat", "grep", "egrep", "fgrep", "head", "tail", "ls", "wc"})  # programs that only print what they read; no rg (--pre runs a program), no less, no find


KB_SHELL_SYNTAX = re.compile(r"[;|&`$<>\n\r]")


KB_COMMAND_MAX = 4096


def reads_only_kb(command: str, root: Path, cwd: Path) -> bool:
    """Spec 039 rule C: the command only prints the repo's kb/ — a reader of KB_READERS with no shell syntax, every flag without «/», and every path operand (for grep, those
    after the pattern) resolving under <root>/kb/, relative to `cwd` or, after a leading «cd <root> && », to <root>. Textual: no file is looked at."""
    prefix = f"cd {root} && "
    if command.startswith(prefix):
        command, cwd = command[len(prefix):], root
    if len(command) > KB_COMMAND_MAX or KB_SHELL_SYNTAX.search(command):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    if not words or words[0] not in KB_READERS:
        return False
    flags = [word for word in words[1:] if word.startswith("-") and word != "-"]
    operands = [word for word in words[1:] if not (word.startswith("-") and word != "-")]
    if words[0].endswith("grep"):
        operands = operands[1:]
    kb = os.path.join(str(root), "kb")
    under = lambda path: (resolved := os.path.normpath(os.path.join(str(cwd), path))) == kb or resolved.startswith(kb + os.sep)
    return bool(operands) and not any("/" in flag for flag in flags) and all(under(path) for path in operands)


@dataclass(frozen=True)
class HostMap:
    hosts: dict[str, Host]  # canonical IPv4 outside the scope -> what is known of it
    inside: dict[int, tuple[tuple[str, ...], bool]]  # CIDR scope line position -> the addresses seen inside (numeric order), and whether there were more
    capped: bool  # a cap left addresses, edges or output text unread
    attempts_capped: bool = False  # of those, the attempts: more distinct addresses in commands Pi did not run than MAP_BLOCKED_MAX


class MapBuilder:
    """The `command_coverage` observer that mines results (and the commands of blocked calls) for hosts, within the MAP_* caps. Whatever a cap leaves out sets `capped`."""

    HOLDING_MEMO_MAX = 10_000  # distinct addresses whose scope lines are remembered for the visit

    def __init__(self, assets: list[str], index: ScopeIndex | None = None, root: Path | None = None, cwd: Path | None = None) -> None:
        self.index = index or scope_index(assets)
        self.root, self.cwd = root, cwd  # for rule C (spec 039): the repo whose kb/ counts and the directory Pi's bash runs in
        self.position = {asset: n for n, asset in enumerate(assets)}
        self.networks = {asset for asset in assets if (r := scope_block(asset)) and r[0] == 4 and prefix_length(*r) < 32}
        self.hosts: dict[int, Host] = {}
        self.holding_memo: dict[int, set[str]] = {}
        self.inside: dict[str, set[int]] = {}
        self.more_inside: set[str] = set()
        self.from_results, self.from_blocks = MatchBudget(MAP_SCAN_MAX), MatchBudget(MAP_SCAN_MAX)
        self.new_from_results = self.new_from_blocks = self.edges = 0
        self.pairs_left = MAP_PAIRS_MAX
        self.text_left = MAP_TEXT_MAX
        self.capped = False
        self.attempts_capped = False
        self.screens: set[tuple[str | None, int]] = set()  # (shell session, address) pairs a session_send screenshot already counted

    def holding(self, number: int) -> set[str]:
        if number not in self.holding_memo:
            held = assets_named(self.index, {(4, number, number)}, set())
            if len(self.holding_memo) >= self.HOLDING_MEMO_MAX:
                return held
            self.holding_memo[number] = held
        return self.holding_memo[number]

    def host_for(self, number: int, from_block: bool) -> Host | None:
        if number in self.hosts:
            return self.hosts[number]
        if (self.new_from_blocks >= MAP_BLOCKED_MAX) if from_block else (self.new_from_results >= MAP_SEEN_MAX):
            self.capped = True
            self.attempts_capped = self.attempts_capped or from_block
            return None
        if from_block:
            self.new_from_blocks += 1
        else:
            self.new_from_results += 1
        self.hosts[number] = Host(0, 0, None, ipaddress.IPv4Address(number).is_global, {}, kb_only=True)
        return self.hosts[number]

    def list_inside(self, number: int, holders: set[str]) -> None:
        for asset in sorted(holders & self.networks):
            listed = self.inside.setdefault(asset, set())
            if number in listed:
                continue
            if len(listed) >= MAP_INSIDE_MAX:
                self.more_inside.add(asset)
            else:
                listed.add(number)

    def add_edges(self, host: Host, sources: list[int]) -> None:
        if self.pairs_left < len(sources):
            self.capped = True
            return
        self.pairs_left -= len(sources)
        for source in sources:
            if source in host.sources:
                host.sources[source] += 1
            elif self.edges < MAP_EDGES_MAX:
                self.edges += 1
                host.sources[source] = 1
            else:
                self.capped = True

    def __call__(self, call: SessionCall, ran: bool, named: set[str]) -> None:
        screenshot = ran and call.tool == "session_send"
        if ran:
            output = result_text(call.result)
            if self.from_results.exhausted or not output:
                return
            if len(output) > self.text_left:  # cut at the last whitespace: a cut inside an address would read as another one
                self.capped = True
                kept = output[:self.text_left].rsplit(None, 1)
                output = kept[0] if len(kept) == 2 else ""
            self.text_left -= len(output)
            text = ANSI_OR_ESCAPED.sub(" ", output)
            spans = {number: (start, end) for number, start, end in address_matches(text, budget=self.from_results)}  # the last place each address is in the output
            self.capped = self.capped or self.from_results.exhausted
            sources = sorted(self.position[asset] for asset in named) or [-1]
        else:
            text = ANSI_OR_ESCAPED.sub(" ", call.command)
            spans = {number: (start, end) for number, start, end in address_matches(text, network_ok=True, budget=self.from_blocks)}
            self.capped = self.capped or self.from_blocks.exhausted
        if not spans:
            return
        moment = parse_session_time(call.stamp)
        kb_read = ran and call.tool in (None, "bash") and self.root is not None and self.cwd is not None and reads_only_kb(call.command, self.root, self.cwd)
        command = None
        for number in sorted(spans):
            host = self.hosts.get(number) or self.place(number, from_block=not ran)
            if host is None:
                continue
            host.kb_only = host.kb_only and kb_read
            if host.evidence == ("", "") or (moment is not None and (host.last is None or moment > host.last)):  # the walk is newest first: a later one replaces only by its time
                command = command or evidence_command(call.command)
                host.evidence = (command, evidence_line(text, *spans[number]))
            host.last = max((m for m in (host.last, moment) if m is not None), default=None)
            if not ran:
                host.blocked += 1
            elif not screenshot:
                host.seen += 1
                self.add_edges(host, sources)
            elif (call.shell, number) not in self.screens:
                self.screens.add((call.shell, number))
                host.seen += 1

    def place(self, number: int, from_block: bool) -> Host | None:
        """The host record of an address not tracked yet, or None when it is inside the scope (listed under its CIDR line) or a cap is full."""
        holders = self.holding(number)
        if holders:
            self.list_inside(number, holders)
            return None
        return self.host_for(number, from_block)

    def result(self) -> HostMap:
        inside = {self.position[asset]: (tuple(str(ipaddress.IPv4Address(n)) for n in sorted(listed)), asset in self.more_inside) for asset, listed in self.inside.items()}
        return HostMap({str(ipaddress.IPv4Address(n)): host for n, host in self.hosts.items()}, inside, self.capped, self.attempts_capped)


def host_map(root: Path, name: str, assets: list[str], clock: Callable[[], float] = time.monotonic,
             labels: dict[str, tuple[str, ...]] | None = None) -> tuple[CommandCoverage, HostMap]:
    """One walk of the workspace's sessions that gives the command counts of «Cobertura» and the addresses seen in what the commands printed."""
    builder = MapBuilder(assets, scope_index(assets, labels), root=root, cwd=root / "engagements" / name)
    return command_coverage(root, name, assets, builder, clock, builder.index), builder.result()


MAP_CLASSES = frozenset({"st-needs-validation", "st-triaged", "st-other", "st-hypothesis", "st-refuted", "st-confirmed", "st-remediated",
                         *(f"sev-{s}" for s in SEVERITY_TOKENS)})  # the colour tokens the page already tests for contrast


MAP_COL_W, MAP_GAP, MAP_ROW, MAP_BOX_H, MAP_HEAD, MAP_PAD, MAP_LABEL_MAX = 168, 64, 28, 20, 28, 8, 64


MAP_CHAR_W = 7  # px a character of font-size 12 takes, rounded up: a column grows past MAP_COL_W to hold its longest label (spec 039: «<ip> — <Tag> · blocked ×N» whole)


NODE_HREF = re.compile(r"/w/" + NAME_RE.pattern + r"/f/[1-9][0-9]{0,8}")  # the only link a node may carry: a finding's page, from a validated name and a line number


def layered_svg(columns: list[tuple[str, list[tuple]]], edges: list[tuple[int, int, int]], title: str, row: int = MAP_ROW, box: int = MAP_BOX_H) -> str:
    """Columns of boxes joined by curves: `columns` are (heading, [(label, class)]) and an edge (c, i, j) joins box i of column c to box j of column c + 1.
    A node may be (label, class, href, second line, its class): a link to a finding's page (NODE_HREF, else ValueError) with a second line in its own colour;
    `row` and `box` must then leave room for two lines. A node `(text,)` is a group heading (spec 050): a row of bold text with no box, that no edge should name. Pure and byte-stable: integer geometry, edges sorted and deduplicated, a class outside MAP_CLASSES is a bug (ValueError). No namespace: it is inline HTML."""
    nodes_all = [node for _, nodes in columns for node in nodes]
    if not all(len(node) == 1 or (node[1] in MAP_CLASSES and (len(node) == 2 or node[4] in MAP_CLASSES)) for node in nodes_all):
        raise ValueError("class outside MAP_CLASSES")
    if not all(len(node) <= 2 or NODE_HREF.fullmatch(node[2]) for node in nodes_all):
        raise ValueError("node link outside NODE_HREF")
    shown = lambda label: label if len(label) <= MAP_LABEL_MAX else label[:MAP_LABEL_MAX - 1] + "…"
    col_w = [max([MAP_COL_W] + [16 + MAP_CHAR_W * len(shown(text)) for node in nodes for text in (node[0], *node[3:4])]) for _, nodes in columns]
    starts = [sum(col_w[:c]) + c * MAP_GAP for c in range(len(columns))]
    x_of, y_of = (lambda c: starts[c]), (lambda i: MAP_HEAD + i * row)
    width = sum(col_w) + (len(columns) - 1) * MAP_GAP
    height = MAP_HEAD + max(len(nodes) for _, nodes in columns) * row + MAP_PAD
    curves = ""
    for c, i, j in sorted(set(edges)):
        x1, y1, x2, y2 = x_of(c) + col_w[c], y_of(i) + box // 2, x_of(c + 1), y_of(j) + box // 2
        curves += f'<path d="M{x1} {y1}C{(x1 + x2) // 2} {y1} {(x1 + x2) // 2} {y2} {x2} {y2}"/>'

    def node_svg(c: int, i: int, node: tuple) -> str:
        if len(node) == 1:
            return f'<text x="{x_of(c)}" y="{y_of(i) + box // 2 + 4}" font-size="12" font-weight="700" fill="currentColor">{esc(shown(node[0]))}</text>'
        two = len(node) > 2
        # a linked box gets a faint fill: with fill="none" only its stroke would take the click
        drawn = (f'<g class="{node[1]}"><rect x="{x_of(c)}" y="{y_of(i)}" width="{col_w[c]}" height="{box}" rx="4" fill="{"currentColor" if two else "none"}"'
                 + (' fill-opacity=".08"' if two else "") + ' stroke="currentColor"/>'
                 f'<text x="{x_of(c) + 8}" y="{y_of(i) + (14 if two else box // 2 + 4)}" font-size="12" fill="currentColor">{esc(shown(node[0]))}</text>'
                 + (f'<text x="{x_of(c) + 8}" y="{y_of(i) + 29}" class="{node[4]}" font-size="12" fill="currentColor">{esc(shown(node[3]))}</text>' if two else "") + '</g>')
        return f'<a href="{esc(node[2])}"><title>{esc(node[0])} · {esc(node[3])}</title>{drawn}</a>' if two else drawn  # the title names the link and is its tooltip
    boxes = "".join(f'<text x="{x_of(c)}" y="18" font-size="13" font-weight="700" fill="currentColor">{esc(heading)}</text>'
                    + "".join(node_svg(c, i, node) for i, node in enumerate(nodes))
                    for c, (heading, nodes) in enumerate(columns))
    role = "group" if any(len(node) > 2 for node in nodes_all) else "img"  # an img hides its links from assistive technology
    return (f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="{role}" aria-labelledby="mapa-t"><title id="mapa-t">{esc(title)}</title>'
            f'<g class="st-hypothesis" fill="none" stroke="currentColor" stroke-opacity=".5">{curves}</g>{boxes}</svg>')


COVERAGE_CELL_LINKS = 5  # findings listed under one asset, as in «Matriz»


COVERAGE_LINKS_MAX = 1500  # findings listed in the whole page, spent in row order; 150 overlapping scope lines x 10 000 findings were 180 MiB


COVERAGE_OUTSIDE_MAX = 100  # findings listed under «Fuera del alcance declarado»


def coverage_finding(name: str, n: int, row: dict, show_target: bool = False) -> str:
    note = f'<div class="cov-note">{field_text(row.get("refutation"))}</div>' if row.get("status") == "refuted" and present(row.get("refutation")) else ""
    return f'<li><a href="/w/{esc(name)}/f/{n}">{dash(row.get("title"))}</a> {status_pill(row)}{f' <span class="cov-target">{dash(row.get("target"))}</span>' if show_target else ""}{note}</li>'


def coverage_list(name: str, hits: list[tuple[int, dict]], rank_of: dict[int, int], links: int, show_target: bool = False) -> str:
    """The findings of one asset (`hits` in ledger order): the first `links` of them, strongest status first, and what was left out as a count with a link to the list."""
    ranked = sorted(hits, key=lambda hit: rank_of[hit[0]])
    cut = len(ranked) - links
    left_out = ("" if cut <= 0 else f'<li class="cov-more">y {cut} más (<a href="/w/{esc(name)}/">ver Hallazgos</a>)</li>' if links > 0
                else f'<li class="cov-more">{len(ranked)} hallazgos sin listar (<a href="/w/{esc(name)}/">ver Hallazgos</a>)</li>')
    return f'<ul class="cov-list">{"".join(coverage_finding(name, n, r, show_target) for n, r in ranked[:links])}{left_out}</ul>'


COVERAGE_STATES = (("Sin tocar", "st-needs-validation"), ("Tocado, sin hallazgos", "st-triaged"), ("Con hallazgos", "st-other"))


COVERAGE_LEGEND = ("Con hallazgos: algún hallazgo del ledger apunta al activo. Tocado, sin hallazgos: nombrado en un comando de Pi de este workspace "
                   "(del modelo o tuyo con !), sin hallazgos; no prueba que el comando llegó al activo. Sin tocar: ni hallazgos ni comandos. "
                   "Los comandos salen de las sesiones de Pi del workspace: lo que tecleaste fuera de Pi no se ve, y el modelo puede escribir estos archivos. "
                   "Las líneas de scope.txt se leen como las lee el guard, y la que él ignora lleva una nota. Con lectura parcial, Sin tocar es un máximo y Tocados un mínimo.")


def commands_cell(touched: tuple[int, datetime | None] | None) -> str:
    if touched is None:
        return "—"
    count, latest = touched
    return f'{count} {"comando" if count == 1 else "comandos"}' + (f' · último {latest.date().isoformat()} {latest:%H:%M} UTC' if latest else "")


def read_incomplete(commands: CommandCoverage) -> bool:
    """True when the visit did not read every command: a cap, the clock, a file that could not be opened or a directory too crowded to list. Then no zero is a certain zero."""
    return commands.partial or commands.timed_out or commands.unreadable > 0 or commands.crowded


def session_notices(led, commands: CommandCoverage, without_sessions: str) -> str:
    """The notices «Cobertura» and «Mapa» share: a ledger that did not read, and what the session reader could not see."""
    notices = f'<p class="notice" role="alert">{led.error}.</p>' if led.error else ""
    if commands.crowded:
        notices += '<p class="notice" role="status">Directorio de sesiones con demasiadas entradas: sólo se miraron las primeras; puede haber sesiones sin leer.</p>'
    elif commands.found == 0 and not commands.unreadable:
        notices += f'<p class="notice" role="status">Sin sesiones de Pi en este workspace: {without_sessions}.</p>'
    if commands.unreadable:
        notices += '<p class="notice" role="status">Hay sesiones de Pi que no se pudieron leer: el conteo es parcial.</p>'
    if commands.files > 0 and commands.commands == 0 and not commands.timed_out:
        notices += ('<p class="notice" role="status">No se pudo leer todo: en lo que se leyó no se reconoció ningún comando.</p>' if read_incomplete(commands)
                    else '<p class="notice" role="status">Hay sesiones de Pi pero ningún comando reconocible: sesiones sin comandos, o el formato de Pi cambió.</p>')
    if commands.timed_out:
        notices += ('<p class="notice" role="status">Se alcanzó el tiempo máximo de lectura; conteo parcial: se leyeron las sesiones más nuevas.</p>' if commands.commands
                    else '<p class="notice" role="status">Se alcanzó el tiempo máximo de lectura antes de leer ningún comando: no se llegó a leer ninguna sesión; conteo parcial.</p>')
    elif commands.partial:
        notices += '<p class="notice" role="status">Conteo parcial: las sesiones pasan el tope de lectura; se leyeron las más nuevas.</p>'
    return notices


def scope_notices(scope: ScopeRead) -> str:
    """What the page could not read of scope.txt: with lines left out, an address «outside the scope» may be inside one of them."""
    if scope.unreadable:
        return '<p class="notice" role="alert">No se pudo leer scope.txt: no se sabe qué hay en el alcance, y lo que se muestra fuera de él no está contrastado.</p>'
    if scope.skipped:
        return (f'<p class="notice" role="status">scope.txt pasa el tope de lectura ({SCOPE_BYTES_MAX // 2**20} MiB, {SCOPE_LINES_MAX} líneas): no se miraron al menos {scope.skipped} líneas. '
                'La lista de activos y lo que se muestra fuera del alcance son parciales.</p>')
    return ""


SHOWN_ASSET_MAX = 120  # characters of a scope line shown in a table cell; scope.txt can hold lines of any length


GUARD_IGNORES = "el guard no la aplica (no es IPv4 ni CIDR IPv4)"


def shown_asset(asset: str) -> str:
    """A scope line cut to SHOWN_ASSET_MAX with a short hash of the whole line, so two long lines that start alike are not shown the same."""
    return asset if len(asset) <= SHOWN_ASSET_MAX else asset[:SHOWN_ASSET_MAX - 7] + "…" + hashlib.sha256(asset.encode("utf-8", "replace")).hexdigest()[:6]


def guard_note(asset: str) -> str:
    """The cell text for a scope line the guard ignores, so the operator does not read it as a rule that blocks."""
    return GUARD_IGNORES if guard_scope_range(asset) is None else ""


def ledger_gap(led) -> str:
    """What the ledger read lacks, for a label: «Con hallazgos» is what was read, so «sin hallazgos» is only «sin hallazgos leídos» when lines are missing."""
    return "ledger sin leer" if led.error else "ledger parcial" if led.bad else ""


def state_label(state: int, partial: bool, gap: str = "") -> str:
    """The coverage state as a page prints it: with the sessions read in part, «Sin tocar» is only what the read did not find; with the ledger read in part, so is «sin hallazgos»."""
    reasons = (["lectura parcial"] if partial and state == 0 else []) + ([gap] if gap and state != 2 else [])
    return COVERAGE_STATES[state][0] + (f" ({', '.join(reasons)})" if reasons else "")


def broken_lines_notice(led, uses: str) -> str:
    return f'<p class="notice" role="alert">Ledger con {len(led.bad)} línea(s) rota(s): {uses} usa sólo las válidas; «Hallazgos» las lista.</p>' if led.bad else ""


def outside_title(scope: ScopeRead) -> str:
    """The heading of what no scope line names: «Fuera del alcance declarado» only when every line was read."""
    return "Fuera del alcance declarado" if not (scope.unreadable or scope.skipped) else "Sin línea de alcance leída"


def outside_label(scope: ScopeRead) -> str:
    """What a finding that no scope line names is called: «fuera del alcance declarado» only when every line was read; otherwise an unread one may name it (or the file is unreadable)."""
    return "alcance sin leer" if scope.unreadable else "sin activo entre las líneas leídas" if scope.skipped else "fuera del alcance declarado"


def map_notices(found: HostMap) -> str:
    """What the address map could not follow: more text or addresses than its caps, and more attempts than it keeps."""
    notices = ""
    if found.capped:
        notices += '<p class="notice" role="status">Conteo parcial: hay más texto o más direcciones de las que el mapa sigue; se muestran las de las sesiones más nuevas.</p>'
    if found.attempts_capped:
        notices += f'<p class="notice" role="status">Hay más de {MAP_BLOCKED_MAX} direcciones distintas en comandos que Pi no ejecutó: se muestran las de los más nuevos y faltan intentos más viejos.</p>'
    return notices
