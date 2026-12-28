"""Request-scoped engagement guard for library fields and KB submissions."""
from __future__ import annotations

import ipaddress
import os
import re
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from unicodedata import normalize
from urllib.parse import urlsplit

from findings_pkg.io_safe import Refusal, _read_all, owner_ok, web_open
from findings_web_pkg.analysis_data import read_scope_file, scope_assets, scope_labels, scope_name
from findings_web_pkg.core import _CONTROL, discover, valid_name
from sanitize_target_content import sanitize_counted

KB_TRACES_SHOWN = 20
KB_DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "2001:db8::/32", "::1/128", "::/128"))
KB_IP_EXAMPLES = frozenset({"0.0.0.0", "255.255.255.255", "10.10.10.10"})
KB_HASH_CONSTANTS = frozenset({"aad3b435b51404eeaad3b435b51404ee", "31d6cfe0d16ae931b73c59d7e0c089c0", "d41d8cd98f00b204e9800998ecf8427e",
                               "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})  # empty LM/NT, md5/sha1/sha256 of ""
KB_V4_RE = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
KB_V6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
KB_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])|\$(?:1|2[aby]|5|6|y|krb5tgs|krb5asrep)\$\S{8,}")
KB_SECRET_RE = re.compile(r"(?i)\b(?:password|passwd|pwd|pass|token|secret|api[_-]?key)[\"']?[ \t]*[=:][ \t]*[\"']?([^\s'\"&,;)]+)|\bauthorization:[ \t]*(?:(?:bearer|basic)[ \t]+)?([^\s'\"]+)")
KB_PLACEHOLDER_RE = re.compile(r"<[^<>]*>|\$\{?\w+\}?|\{[^{}]*\}|\^\w+\^|[A-Z][A-Z0-9_]{2,}|\*+|x{3,}|\.\.\.")
KB_ENG_PATH_RE = re.compile(r"engagements/(?!<)[\w.-]")
KB_WORKSPACES_MAX = 1000
TERMS_BYTES_MAX = 16_384
TERMS_COUNT_MAX = 256
TERM_LENGTH_MAX = 128
TERMS_OMITTED = "No se pudo comprobar una de las listas de términos."

_EMAIL_LOCAL = r"[\w.!#$%&'*+/=?^`{|}~-]"
_EMAIL = re.compile(rf"(?<!{_EMAIL_LOCAL}){_EMAIL_LOCAL}+@([\w-]+(?:\.[\w-]+)+)")
_DOCUMENTATION_DOMAINS = {"example.com", "example.org", "example.net"}
_DOCUMENTATION_SUFFIXES = (".example", ".test", ".invalid", ".localhost")
_USER_PATH = re.compile(r'(?<![\w/])(?:/(?:home|Users)/|[Cc]:\\Users\\)[^\s/\\<>"\']+')


def _read_terms(root: Path, name: str, *, linked_base: Path | None = None) -> tuple[str, ...]:
    base = root if linked_base is None else linked_base
    parts = ("engagements", name, "terminos.txt") if linked_base is None else (name, "terminos.txt")
    try:
        fd = web_open(base, parts, os.O_RDONLY)
    except FileNotFoundError:
        return ()
    try:
        raw = _read_all(fd, TERMS_BYTES_MAX)
    finally:
        os.close(fd)
    text = raw.decode("utf-8").replace("\r\n", "\n")
    if _CONTROL.search(text):
        raise ValueError("terms control")
    terms = []
    for line in text.split("\n"):
        term = normalize("NFC", line.strip())
        if len(term) < 3 or term.startswith("#"):
            continue
        if len(term) > TERM_LENGTH_MAX or len(terms) == TERMS_COUNT_MAX:
            raise ValueError("terms limits")
        terms.append(term)
    return tuple(terms)


def _pattern(words: Iterable[str], boundary: str, flags: int = 0) -> re.Pattern | None:
    words = sorted(set(words), key=lambda item: (-len(item), item))
    if words:
        return re.compile(rf"(?<!{boundary})(?:{'|'.join(words)})(?!{boundary})", flags)


def _term_patterns(terms):
    return tuple(
        _pattern((r"\s+".join(re.escape(word) for word in term.casefold().split()) for term in group), r"[^\W_]")
        for group in terms if group
    )


def _target_literals(targets):
    for target in targets:
        if not target:
            continue
        yield target
        if "://" not in target and not (target.startswith("[") or target.count(":") == 1):
            continue
        try:
            host = urlsplit(target if "://" in target else "//" + target).hostname
        except ValueError:
            continue
        if host:
            yield host


def _shared_matches(text_, names, hosts, nets):
    found = []
    add = lambda kind, piece: found.append((kind, piece[:80])) if (kind, piece[:80]) not in found else None
    for m in KB_V4_RE.finditer(text_):
        try:
            ip = ipaddress.ip_address(m[0])
        except ValueError:  # 010.1.2.3: Python refuses it, the guard and the tools read it as an address
            add("dirección IPv4", m[0])
            continue
        if any(ip in n for n in nets) or not (m[0] in KB_IP_EXAMPLES or any(ip in n for n in KB_DOC_NETS)):
            add("dirección IPv4", m[0])
    for m in KB_V6_RE.finditer(text_):
        try:
            ip = ipaddress.ip_address(m[0]) if m[0].count(":") >= 2 else None
        except ValueError:
            continue
        if ip is not None and (any(ip in n for n in nets) or not any(ip in n for n in KB_DOC_NETS)):
            add("dirección IPv6", m[0])
    for kind, pattern in (("nombre de un workspace", names), ("activo de un alcance", hosts)):
        if pattern:
            for m in pattern.finditer(text_):
                add(kind, m[0])
    for m in KB_HASH_RE.finditer(text_):
        if m[0].lower() not in KB_HASH_CONSTANTS:
            add("forma de hash", m[0])
    for m in KB_SECRET_RE.finditer(text_):
        if not KB_PLACEHOLDER_RE.fullmatch(m[1] if m[1] is not None else m[2]):
            add("credencial con valor", m[0])
    for m in KB_ENG_PATH_RE.finditer(text_):
        add("ruta de engagements/", text_[m.start():m.start() + 40].split()[0])
    return found


def _canonical(text):
    return normalize("NFC", text).casefold()


def _pieces(pattern, text, normalized):
    direct = text == normalized or text.isascii()
    for match in pattern.finditer(normalized):
        if direct:
            yield text[match.start():match.end()]
        else:
            # Translate normalized match offsets back to the submitted spelling.
            prefix = lambda end: len(_canonical(text[:end]))
            start = bisect_right(range(len(text) + 1), match.start(), key=prefix) - 1
            end = bisect_right(range(len(text) + 1), match.end(), key=prefix) - 1
            yield text[start:end]


@dataclass(frozen=True)
class GuardResult:
    shared: tuple[tuple[str, str], ...]
    terms: tuple[tuple[str, str], ...]
    library_only: tuple[tuple[str, str], ...]
    warnings: tuple[str, ...]
    omitted_matches: int = 0

    @property
    def matches(self) -> tuple[tuple[str, str], ...]:
        return self.shared + self.terms + self.library_only


@dataclass(frozen=True, repr=False)
class Guard:
    _names: re.Pattern | None
    _kb_names: re.Pattern | None
    _hosts: re.Pattern | None
    _nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    _terms: tuple[re.Pattern, ...]
    _own_terms: tuple[re.Pattern, ...]
    _targets: re.Pattern | None
    _warnings: tuple[str, ...]

    def scan(self, text: str, *, library: bool = True) -> GuardResult:
        names = self._names if library else self._kb_names
        shared = tuple(_shared_matches(text, names, self._hosts, self._nets))
        normalized = _canonical(text)
        terms = {}
        for label, patterns in (
            ("término de este workspace", self._own_terms),
            ("término de un workspace", self._terms),
        ):
            for pattern in patterns:
                for piece in _pieces(pattern, text, normalized):
                    terms.setdefault(piece[:80], label)
        extra = []
        if library:
            for match in _EMAIL.finditer(text):
                domain = match[1].lower()
                if domain not in _DOCUMENTATION_DOMAINS and not domain.endswith(_DOCUMENTATION_SUFFIXES):
                    extra.append(("correo", match[0]))
            extra.extend(("ruta de usuario", match[0]) for match in _USER_PATH.finditer(text))
            if self._targets:
                extra.extend(("objetivo de este workspace", piece) for piece in _pieces(self._targets, text, normalized))
            if sanitize_counted(text)[1]:
                extra.append(("texto con forma de instrucción", text))
        term_matches = tuple((label, piece) for piece, label in terms.items())
        extra_matches = tuple(dict.fromkeys((label, piece[:80]) for label, piece in extra))
        term_budget = max(0, KB_TRACES_SHOWN - len(shared))
        extra_budget = max(0, term_budget - len(term_matches))
        omitted = max(0, len(shared) + len(term_matches) + len(extra_matches) - KB_TRACES_SHOWN)
        return GuardResult(shared[:KB_TRACES_SHOWN], term_matches[:term_budget],
                           extra_matches[:extra_budget], self._warnings, omitted)


def load_guard(root: Path, *, current_workspace: str | None = None, targets: Iterable[str] = ()) -> Guard:
    """Snapshot a request. Callers supply already loaded source-ledger targets when applicable."""
    names, kb_names, scopes = [], [], []
    terms_base = None
    parent = root / "engagements"
    try:
        # Match discover() at the parent link and keep the workspace and file hops nofollow.
        linked_base = parent.resolve(strict=True) if parent.is_symlink() else None
        fd = os.open(linked_base or parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if linked_base is not None and owner_ok(os.fstat(fd).st_uid, os.geteuid(), root.stat().st_uid):
                terms_base = linked_base
            with os.scandir(fd) as entries:
                for index, entry in enumerate(entries):
                    if valid_name(entry.name) and entry.is_dir(follow_symlinks=False):
                        names.append(entry.name)
                        if index < KB_WORKSPACES_MAX:
                            kb_names.append(entry.name)
            scopes = discover(root)
        finally:
            os.close(fd)
    except (OSError, RuntimeError):
        names, kb_names, scopes = [], [], []

    nets, hosts = [], []
    for name in scopes:
        scope_text = read_scope_file(root, name).text
        hosts.extend(re.escape(label) for labels in scope_labels(scope_text).values() for label in labels)
        for asset in scope_assets(scope_text):
            try:
                nets.append(ipaddress.ip_network(asset, strict=False))
            except ValueError:
                host = scope_name(asset.removeprefix("*."))
                if host:
                    prefix = r"(?:[A-Za-z0-9-]+\.)*" if host != asset else ""
                    hosts.append(prefix + re.escape(host))

    groups, own_groups = [], []
    omitted = False
    for name in names:
        try:
            terms = _read_terms(root, name, linked_base=terms_base)
        except (OSError, ValueError, Refusal):
            omitted = True
        else:
            (own_groups if name == current_workspace else groups).append(terms)

    boundary = "[A-Za-z0-9]"
    name_pattern = _pattern(map(re.escape, names), boundary, re.IGNORECASE)
    kb_name_pattern = name_pattern
    if len(names) != len(kb_names):
        kb_name_pattern = _pattern(map(re.escape, kb_names), boundary, re.IGNORECASE)
    return Guard(
        name_pattern, kb_name_pattern,
        _pattern(hosts, boundary, re.IGNORECASE), tuple(nets), _term_patterns(groups), _term_patterns(own_groups),
        _pattern((re.escape(_canonical(word)) for word in _target_literals(targets)), r"[^\W_]"),
        (TERMS_OMITTED,) if omitted else (),
    )
