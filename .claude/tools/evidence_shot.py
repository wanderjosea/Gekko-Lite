#!/usr/bin/env python3
"""Render a text artifact as a redacted, provenance-stamped PNG evidence card (spec 100, REQ-RPT-113).

  evidence_shot.py render --input <file> --output <png> [--title T] [--lines A:B] [--highlight S] [--redact-auto|--no-redact]
  evidence_shot.py --input <file> --output <png> ...        (same, `render` is implied)
  evidence_shot.py selftest

The input is opened without following links (regular file, <= 256 KiB), hashed raw, stripped of ANSI/control
characters and redacted by default (Authorization, Cookie/Set-Cookie, JWT, NTLM, PEM private keys). The PNG carries no
metadata chunks, is at most 2400x4000 and ends with a fixed provenance bar:
  <basename> · sha256:<12 hex> · L<start>-L<end> · redact=<on|off>
No sockets, no subprocesses. Pillow is required: without it this tool fails loudly (it never skips).
"""
from __future__ import annotations
import argparse, hashlib, io, os, re, secrets, stat, sys, tempfile, time, unicodedata
from pathlib import Path

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from findings_pkg import images as _images

INPUT_MAX_BYTES = 262144
MAX_LINES = 200
MAX_WIDTH, MAX_HEIGHT = 2400, 4000
REDACTED = "[REDACTED]"
FONT_SIZE = 16
FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
    "/usr/share/fonts/gnu-free/FreeMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf",
    "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
)

_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")
_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OTHER = re.compile(r"\x1b[@-Z\\-_]?")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)")
_SCHEMES = "Bearer|Basic|Digest|Negotiate|NTLM|Token|AWS4-HMAC-SHA256"
_AUTH = re.compile(rf"""(?i)(?<![A-Za-z0-9_-])(["'])?((?:Proxy-)?Authorization["']?[ \t]*:[ \t]*["']?)(?:({_SCHEMES})[ \t]+(?=\S))?(?(1)[^"'\r\n]+|[^\r\n]+)""")
_COOKIE = re.compile(r"""(?i)(?<![A-Za-z0-9_-])(["'])?(Cookie["']?[ \t]*:[ \t]*["']?)(?(1)[^"'\r\n]+|[^\r\n]+)""")
_SET_COOKIE = re.compile(r"""(?i)(?<![A-Za-z0-9_-])(["'])?(Set-Cookie["']?[ \t]*:[ \t]*["']?[^=\s;"']+=)(?(1)[^;"'\r\n]*|[^;\r\n]*)""")
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_NTLM = re.compile(r"\b(?:aad3b435b51404eeaad3b435b51404ee:)?[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b")
_NT_DOLLAR = re.compile(r"\$NT\$[0-9a-fA-F]{32}\b")


class EvidenceError(Exception):
    pass


def _pil():
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        raise EvidenceError("falta Pillow (python3 -m pip install pillow); evidence_shot.py no puede renderizar sin él") from None
    return Image, ImageDraw, ImageFont


def _reject_parent_symlinks(target: Path, flag: str) -> None:
    parts = target.parts
    if not parts:
        raise EvidenceError(f"{flag} vacío")
    cur = Path(parts[0]) if target.is_absolute() else Path(".")
    start = 1 if target.is_absolute() else 0
    for part in parts[start:-1]:
        if part in ("", "."):
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise EvidenceError(f"{flag} atraviesa un enlace simbólico o componente no-directorio (no se siguen enlaces)")


def read_input(path: str) -> bytes:
    """Open without following links, regular file only, refuse (never truncate) above 256 KiB."""
    _reject_parent_symlinks(Path(path), "--input")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as error:
        raise EvidenceError(f"no se puede abrir --input ({error.strerror or 'error'}; no se siguen enlaces simbólicos)") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise EvidenceError("--input debe ser un archivo regular")
        chunks, total = [], 0
        while total <= INPUT_MAX_BYTES:
            chunk = os.read(fd, INPUT_MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > INPUT_MAX_BYTES:
            raise EvidenceError(f"--input supera {INPUT_MAX_BYTES} bytes (256 KiB); recortá el archivo, no se trunca en silencio")
        return b"".join(chunks)
    except OSError as error:
        raise EvidenceError(f"no se puede leer --input ({error.strerror or 'error'})") from None
    finally:
        os.close(fd)


def clean_text(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    text = _ANSI_OSC.sub("", text)
    text = _ANSI_CSI.sub("", text)
    text = _ANSI_OTHER.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    text = _CONTROL.sub("", text)
    if not text.isascii():
        text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text


def redact_text(text: str) -> str:
    """Mask credentials; the line count never changes (a PEM block keeps its newlines)."""
    text = _PEM.sub(lambda m: REDACTED + "\n" * m.group(0).count("\n"), text)
    text = _AUTH.sub(lambda m: (m.group(1) or "") + m.group(2) + (m.group(3) + " " if m.group(3) else "") + REDACTED, text)
    text = _COOKIE.sub(lambda m: (m.group(1) or "") + m.group(2) + REDACTED, text)
    text = _SET_COOKIE.sub(lambda m: (m.group(1) or "") + m.group(2) + REDACTED, text)
    text = _JWT.sub(REDACTED, text)
    text = _NTLM.sub(REDACTED, text)
    return _NT_DOLLAR.sub(REDACTED, text)


def select_lines(text: str, spec: str | None) -> tuple[list[str], int, int, bool]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    total = len(lines)
    if spec is None:
        end = min(total, MAX_LINES)
        return lines[:end], 1, max(end, 1), total > MAX_LINES
    match = re.fullmatch(r"(\d{1,7}):(\d{1,7})", spec)
    if not match:
        raise EvidenceError("--lines debe ser A:B (1-based, inclusivo)")
    start, end = int(match[1]), int(match[2])
    if start < 1 or end < start or start > max(total, 1):
        raise EvidenceError(f"--lines fuera de rango (el archivo tiene {total} líneas)")
    end = min(end, total)
    if end - start + 1 > MAX_LINES:
        raise EvidenceError(f"--lines admite como máximo {MAX_LINES} líneas")
    return lines[start - 1:end], start, max(end, start), False


def _load_font(ImageFont):
    for candidate in FONT_CANDIDATES:
        try:
            return ImageFont.truetype(candidate, FONT_SIZE)
        except OSError:
            continue
    return ImageFont.load_default()


def _text_width(font, text: str) -> int:
    return int(font.getlength(text)) if hasattr(font, "getlength") else len(text) * 7


def render_card(raw: bytes, name: str, *, title: str = "", lines: str | None = None, highlight: str = "", redact: bool = True) -> bytes:
    Image, ImageDraw, ImageFont = _pil()
    sha12 = hashlib.sha256(raw).hexdigest()[:12]
    text = clean_text(raw)
    if redact:
        text = redact_text(text)
    chosen, first, last, cut = select_lines(text, lines)
    font = _load_font(ImageFont)
    cell = max(_text_width(font, "M"), 1)
    line_h = FONT_SIZE + 6
    pad, gutter = 16, 5
    cols = max((MAX_WIDTH - 2 * pad) // cell - gutter, 20)
    title = "".join(ch for ch in title if ch.isprintable())[:200]
    header_h = (line_h + 12) if title else 0
    footer_h = line_h + 14
    max_rows = (MAX_HEIGHT - header_h - footer_h - 2 * pad) // line_h
    rows: list[tuple[str, bool]] = []
    truncated = False
    for offset, line in enumerate(chosen):
        number = first + offset
        marked = bool(highlight) and highlight in line
        pieces = [line[i:i + cols] for i in range(0, len(line), cols)] or [""]
        for index, piece in enumerate(pieces):
            if len(rows) >= max_rows:
                truncated = True
                break
            rows.append(((f"{number:>4} " if index == 0 else "     ") + piece, marked))
        if truncated:
            break
    note = " · recortado a 200" if cut else ""
    if truncated:
        last = first + max(sum(1 for text_row, _ in rows if text_row[:4].strip()), 1) - 1
        note += " · recortado por alto"
    base = os.path.basename(name) or "input"
    footer = f"{base} · sha256:{sha12} · L{first}-L{last} · redact={'on' if redact else 'off'}{note}"
    max_footer_chars = (MAX_WIDTH - 2 * pad) // cell
    if len(footer) > max_footer_chars:
        tail = footer[footer.index(" · sha256:"):]
        footer = base[: max(max_footer_chars - len(tail) - 1, 4)] + "…" + tail
    body_w = max([_text_width(font, row) for row, _ in rows] + [_text_width(font, footer), _text_width(font, title), 480])
    width = min(body_w + 2 * pad, MAX_WIDTH)
    height = header_h + max(len(rows), 1) * line_h + 2 * pad + footer_h
    if width > MAX_WIDTH or height > MAX_HEIGHT:
        raise EvidenceError("la tarjeta excede 2400x4000")
    img = Image.new("RGB", (width, height), (24, 26, 31))
    draw = ImageDraw.Draw(img)
    if title:
        draw.rectangle([0, 0, width, header_h], fill=(44, 49, 60))
        draw.text((pad, 6), title, font=font, fill=(235, 238, 245))
    y = header_h + pad
    for row, marked in rows:
        if marked:
            draw.rectangle([0, y - 2, width, y + line_h - 3], fill=(84, 66, 0))
        draw.text((pad, y), row, font=font, fill=(214, 220, 229))
        y += line_h
    bar_top = height - footer_h
    draw.rectangle([0, bar_top, width, height], fill=(36, 41, 51))
    draw.text((pad, bar_top + 7), footer, font=font, fill=(150, 205, 160))
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    png = buf.getvalue()
    _, w, h = _images.validate_image(png, _images.GALLERY_IMAGE_MAX_BYTES, MAX_HEIGHT)
    if w > MAX_WIDTH or h > MAX_HEIGHT:
        raise EvidenceError("la tarjeta excede 2400x4000")
    return png


def write_png(output: str, png: bytes) -> None:
    out = Path(output)
    if out.suffix.lower() != ".png":
        raise EvidenceError("--output debe terminar en .png")
    _reject_parent_symlinks(out, "--output")
    try:
        existing = os.lstat(out)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise EvidenceError("--output existe y no es un archivo regular (no se siguen enlaces)")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.parent / f".{out.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o644)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(png)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, out)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def run_render(args: argparse.Namespace) -> int:
    raw = read_input(args.input)
    redact = not args.no_redact
    png = render_card(raw, args.input, title=args.title or "", lines=args.lines, highlight=args.highlight or "", redact=redact)
    write_png(args.output, png)
    print(f"{args.output} {len(png)} bytes sha256:{hashlib.sha256(raw).hexdigest()[:12]} redact={'on' if redact else 'off'}")
    return 0


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="evidence_shot.py", description=__doc__.splitlines()[0])
    p.add_argument("--input")
    p.add_argument("--output")
    p.add_argument("--title")
    p.add_argument("--lines")
    p.add_argument("--highlight")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--redact-auto", action="store_true", help="alias de la redacción por defecto")
    group.add_argument("--no-redact", action="store_true")
    return p


def selftest() -> int:
    _pil()
    failures: list[str] = []

    def check(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)
            print(f"FAIL {message}")

    secrets_demo = {
        "auth": "tok_secret_demo_12345",
        "cookie": "sess_demo_cookie_998877",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJlX2RlbW8",
        "ntlm": "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
        "pem": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    }
    sample = (
        f"GET /api HTTP/1.1\nAuthorization: Bearer {secrets_demo['auth']}\nCookie: sid={secrets_demo['cookie']}\n"
        f"Set-Cookie: sid={secrets_demo['cookie']}; Path=/\nX-Token: {secrets_demo['jwt']}\nhash {secrets_demo['ntlm']}\n"
        f"{'-----BEGIN RSA ' + 'PRIVATE KEY-----'}\n{secrets_demo['pem']}\n{'-----END RSA ' + 'PRIVATE KEY-----'}\nfin\n"
    )
    redacted = redact_text(sample)
    check(all(v not in redacted for v in secrets_demo.values()) and redacted.count("\n") == sample.count("\n"), "redacción por defecto")
    check("Bearer [REDACTED]" in redacted, "se conserva el esquema de Authorization")
    extra_variants = (
        f"< set-cookie: sid={secrets_demo['cookie']}; HttpOnly\n"
        f"curl -H 'Authorization: Bearer {secrets_demo['auth']}' -H \"Cookie: sid={secrets_demo['cookie']}\" http://x\n"
        f"{{\"Authorization\": \"Bearer {secrets_demo['auth']}\"}}\n"
        f"12:Authorization: Basic {secrets_demo['auth']}\n"
        f"\u200bAuthorization: Bearer {secrets_demo['auth']}\n"
        f'Cookie: sid="{secrets_demo["cookie"]}"\n'
        f'Cookie: theme="dark"; sid={secrets_demo["cookie"]}\n'
        f'Set-Cookie: sid="{secrets_demo["cookie"]}"; Path=/\n'
        f'Authorization: Digest username="admin", realm="api", response="{secrets_demo["auth"]}"\n'
        f"{'-----BEGIN ' + 'PRIVATE KEY-----'}\n{secrets_demo['pem']}\n"
    )
    red_extra = redact_text(clean_text(extra_variants.encode("utf-8")))
    check(secrets_demo["auth"] not in red_extra and secrets_demo["cookie"] not in red_extra and secrets_demo["pem"] not in red_extra, "variantes inline/JSON/curl/comillas/Digest/U+200B/PEM truncado")
    t0 = time.monotonic()
    redact_text("eyJ" * (INPUT_MAX_BYTES // 3))
    redact_text(("-----BEGIN " + "PRIVATE KEY-----\n") * (INPUT_MAX_BYTES // 28))
    check(time.monotonic() - t0 < 0.5, "redacción lineal <0.5s con 256 KiB hostiles")
    raw = sample.encode()
    png = render_card(raw, "/tmp/demo.txt", title="demo", highlight="GET")
    _, w, h = _images.validate_image(png, _images.GALLERY_IMAGE_MAX_BYTES, MAX_HEIGHT)
    check(w <= MAX_WIDTH and h <= MAX_HEIGHT, "dimensiones")
    kinds, pos = [], 8
    while pos < len(png):
        size = int.from_bytes(png[pos:pos + 4], "big")
        kinds.append(png[pos + 4:pos + 8])
        pos += 12 + size
    check(set(kinds) <= {b"IHDR", b"IDAT", b"IEND", b"PLTE", b"tRNS", b"sRGB", b"gAMA"}, "sin chunks de metadatos")
    wide = render_card(("x" * 5000 + "\n").encode() * 300, "wide.log")
    _, ww, wh = _images.validate_image(wide, _images.GALLERY_IMAGE_MAX_BYTES, MAX_HEIGHT)
    check(ww <= MAX_WIDTH and wh <= MAX_HEIGHT, "líneas largas se envuelven dentro de 2400x4000")
    check(select_lines("a\nb\nc\n", "2:3")[1:3] == (2, 3), "--lines")
    for bad in ("0:2", "3:2", "x", "1:999"):
        try:
            select_lines("\n".join("l" for _ in range(300)), bad)
            check(False, f"--lines {bad} debía fallar")
        except EvidenceError:
            pass
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp, "in.txt")
        src.write_bytes(raw)
        link = Path(tmp, "link.txt")
        link.symlink_to(src)
        for path, label in ((str(link), "symlink"),):
            try:
                read_input(path)
                check(False, f"{label} debía rechazarse")
            except EvidenceError:
                pass
        big = Path(tmp, "big.txt")
        big.write_bytes(b"a" * (INPUT_MAX_BYTES + 1))
        try:
            read_input(str(big))
            check(False, ">256 KiB debía rechazarse")
        except EvidenceError:
            pass
        out = Path(tmp, "sub", "card.png")
        ns = _parser().parse_args(["--input", str(src), "--output", str(out)])
        check(run_render(ns) == 0 and out.read_bytes().startswith(b"\x89PNG") and (out.stat().st_mode & 0o777) == 0o644, "escritura atómica 0644")
        target = Path(tmp, "victim.png")
        target.write_bytes(b"x")
        evil = Path(tmp, "evil.png")
        evil.symlink_to(target)
        try:
            write_png(str(evil), png)
            check(False, "salida symlink debía rechazarse")
        except EvidenceError:
            check(target.read_bytes() == b"x", "la víctima del symlink no cambió")
        real_dir = Path(tmp, "real_dir")
        real_dir.mkdir()
        alias_dir = Path(tmp, "alias_dir")
        alias_dir.symlink_to(real_dir)
        for fn, arg, label in (
            (lambda p: write_png(p, png), str(alias_dir / "card.png"), "directorio padre symlink en --output"),
            (read_input, str(alias_dir / "in.txt"), "directorio padre symlink en --input"),
        ):
            try:
                fn(arg)
                check(False, f"{label} debía rechazarse")
            except EvidenceError:
                pass
    print("selftest OK" if not failures else f"selftest FAILED ({len(failures)})")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if argv and argv[0] == "selftest":
            return selftest()
        if argv and argv[0] == "render":
            argv = argv[1:]
        args = _parser().parse_args(argv)
        if not args.input or not args.output:
            raise EvidenceError("uso: evidence_shot.py render --input <archivo> --output <png> [--title T] [--lines A:B] [--highlight S] [--no-redact]")
        return run_render(args)
    except EvidenceError as error:
        print(f"evidence_shot: error: {error}", file=sys.stderr)
        return 1
    except _images.Refusal as error:
        print(f"evidence_shot: error: imagen rechazada ({error.code})", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"evidence_shot: error: E/S ({error.strerror or 'error'})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
