"""The safe Markdown subset of spec 062b (REQ-RPT-101/102): one closed tree, one `.md` re-emitter, one citation reader.

`parse` builds a closed tree whose node kinds are the only things any output can show: there is no link, raw-HTML or
foreign-image node, so no input can produce one. `to_md` re-emits that tree with `_md_text`/`_code` escaping, and
`citations` is the same tree walked for its figure nodes — what the tree does not read as a figure is not a citation.
The text never travels to the output: HTML and `.md` come from the tree (plan §1)."""
from __future__ import annotations
import re

from findings_pkg.branding import TABLE_MAX_COLS, TABLE_MAX_ROWS

MD_LEDGER_MAX = 16384  # REQ-RPT-101: a ledger field longer than this, in UTF-8 bytes, stays entirely literal as today


def ledger_markdown(texto: str) -> bool:
    """REQ-RPT-101 (A6): the one place the ledger-field cut is decided; `report.py` and `report_views.py` call this."""
    return len(texto.encode("utf-8")) <= MD_LEDGER_MAX


# ---------------------------------------------------------------- shared `.md` escapes (moved here; report.py re-exports them)

_MD_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")

_CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.*?)(?<!`)\1(?!`)")

_PUNCT = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")  # the ASCII punctuation of CommonMark §2.3


def _md_text(value: str) -> str:
    return _MD_CONTROL.sub("\ufffd", value)


def _code(value: str) -> str:
    """One-line `value` as one inline code span. Code over escaping: CommonMark shows span content
    literally (no HTML, image, link, autolink or emphasis) and only an equal backtick run closes it."""
    value = _md_text(value)
    tick = "`" * (max(map(len, re.findall("`+", value)), default=0) + 1)
    pad = " " if not value or "`" in (value[0], value[-1]) else ""  # CommonMark strips this one space
    return f"{tick}{pad}{value}{pad}" + tick


def _table_cell(value: str) -> str:
    """One-line `value` as a code span that cannot end its GFM table cell: every pipe gets an odd run of backslashes
    (GFM reads `\\|` as a split in some viewers and `\\\\|` as one in others). An empty cell stays empty."""
    if value == "":
        return ""
    return re.sub(r"(\\*)\|", lambda pipe: pipe[1] * 2 + "\\|", _code(value))


def _fence(text: str) -> str:
    """A backtick fence longer than any run inside `text`, so an evidence payload
    (which may be untrusted target output) cannot break out of its code block."""
    longest = run = 0
    for ch in text:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    return "`" * max(3, longest + 1)


# ---------------------------------------------------------------- parse (blocks, then inline; linear, no backtracking)

_FIGURE = re.compile(r"!\[([^\]]{1,120})\]\(captura:([0-9a-f]{64})\)\Z")
_FENCE_LINE = re.compile(r" {0,3}(`{3,})(.*)\Z")
_QUOTE_LINE = re.compile(r" {0,3}>[ \t]?(.*)\Z")
_ITEM_LINE = re.compile(r" {0,3}([-*]|\d{1,3}\.)[ \t]+(\S.*)\Z")
_SEP_ROW = re.compile(r"\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*\Z")  # spec 062b B3: matched against the line already stripped of leading spaces — no `[ \t]*` prefix to backtrack over

_MAX_DEPTH = 3  # the closed subset: containers nest at most 3 levels (plan §3.1)


def parse(texto: str, capturas: bool = False) -> list:
    """The closed tree of one field. `capturas` is true only for the draft's prose of a Markdown template (REQ-RPT-102)."""
    lines = texto.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return _blocks(lines, capturas, 0, True)


def citations(texto: str) -> list[str]:
    """The sha256 of the `fig` nodes the tree takes, in order, repeated per citation (P5): one walk, no separate regex."""
    return [sha for sha, _ in citation_figures(texto)]


def citation_figures(texto: str) -> list[tuple[str, str]]:
    """The same single walk as `citations`, keeping each `fig` node's pie: (sha256, pie) in order, repeated per citation.
    `citations` is the list of these shas — there is no second reader of the tree."""
    out: list[tuple[str, str]] = []
    _collect_figures(parse(texto, True), out)
    return out


def _collect_figures(blocks: list, out: list[tuple[str, str]]) -> None:
    for block in blocks:
        if block[0] == "fig":
            out.append((block[2], block[1]))
        elif block[0] in ("ul", "ol"):
            for item in block[1]:
                _collect_figures(item, out)
        elif block[0] == "quote":
            _collect_figures(block[1], out)


def _is_blank(line: str) -> bool:
    return line.strip() == ""


def _blocks(lines: list[str], capturas: bool, depth: int, top: bool) -> list:
    blocks, i, n = [], 0, len(lines)

    def show(k: int) -> str:
        return lines[k].lstrip(" \t") if top else lines[k]  # B5 of the Auditor: every branch scans with the SAME line it decided on — at the top level, the O4-cut one

    def advance(j: int) -> None:
        if j <= i:  # B5: a branch that consumed nothing would spin forever adding empty paragraphs — that is an error now, never a hang
            raise AssertionError(f"_blocks: la rama de bloque en {i!r} no avanzó")

    while i < n:
        line = lines[i]
        if top:  # spec 062b O4 (plan §3.2): at the top level the leading spaces/tabs are cut, so no line can read as an indented code block
            line = line.lstrip(" \t")
        if _is_blank(line):
            i += 1
            continue
        fence = _FENCE_LINE.match(line)
        if fence and top:  # fences only at the top level (P4, option i)
            run, j, inner = fence.group(1), i + 1, []
            close = None
            while j < n:
                closed = _FENCE_LINE.match(lines[j])
                if closed and len(closed.group(1)) >= len(run) and closed.group(2).strip() == "":
                    close = j
                    break
                inner.append(lines[j])
                j += 1
            if close is None:  # an unclosed fence is paragraph text, as CommonMark
                blocks.append(_paragraph([line, *inner]))
            else:
                blocks.append(("pre", "\n".join(inner)))
            i = close + 1 if close is not None else j
            continue
        if capturas and top and depth == 0:
            fig = _FIGURE.match(line)
            if fig:
                blocks.append(("fig", fig.group(1), fig.group(2)))
                i += 1
                continue
        if depth < _MAX_DEPTH and _QUOTE_LINE.match(line):
            raw, j = [], i
            while j < n and (q := _QUOTE_LINE.match(show(j))):
                raw.append(q.group(1))
                j += 1
            advance(j)
            inner = _blocks(raw, capturas, depth + 1, False)
            blocks.append(("quote", inner) if inner else _paragraph([show(k) for k in range(i, j)]))  # P3: a quote without content is its text
            i = j
            continue
        if depth < _MAX_DEPTH and _ITEM_LINE.match(line):
            items, j = [], i
            first = _ITEM_LINE.match(line)
            ordered = bool(first.group(1)[:1].isdigit())
            while j < n:
                item = _ITEM_LINE.match(show(j))
                if not item or bool(item.group(1)[:1].isdigit()) != ordered:
                    break
                content, k = [item.group(2)], j + 1
                while k < n and not _is_blank(lines[k]) and not _ITEM_LINE.match(show(k)):
                    content.append(lines[k])  # continuation and indented children keep their line
                    k += 1
                blocks_of_item = _blocks(content, capturas, depth + 1, False)
                if blocks_of_item:
                    items.append(blocks_of_item)  # P3: an empty item produces no node
                j = k
                while j < n and _is_blank(lines[j]):
                    nxt = j + 1
                    if nxt < n and _ITEM_LINE.match(show(nxt)):
                        j = nxt  # a blank between items stays inside the list
                    else:
                        break
            if items:
                k = j
                while k < n and _is_blank(lines[k]):
                    k += 1
                if k < n and lines[k].startswith("  ") and not _ITEM_LINE.match(lines[k]):
                    items[-1] = items[-1] + _blocks(lines[k:], capturas, depth + 1, False)  # a blank then an indented line stays the item's own content
                    j = n
                blocks.append(("ol" if ordered else "ul", items))
                i = j
                continue
            advance(j)
            blocks.append(_paragraph([show(k) for k in range(i, j)]))  # bare markers and their lines stay text
            i = j
            continue
        if top and depth == 0 and "|" in line and i + 1 < n and _SEP_ROW.match(show(i + 1)) and "-" in show(i + 1):
            table_lines = [line, show(i + 1)]
            j = i + 2
            while j < n and not _is_blank(show(j)):
                if "|" not in show(j):
                    break
                table_lines.append(show(j))
                j += 1
            advance(j)
            table = _table(table_lines)
            blocks.append(table)
            i = j
            continue
        para, j = [line], i + 1
        while j < n and not _is_blank(lines[j]) and not _starts_block(lines[j], capturas, depth, top):
            para.append(lines[j].lstrip(" \t") if top else lines[j])  # O4: the paragraph's own continuation lines lose their top-level indent too
            j += 1
        blocks.append(_paragraph(para))
        i = j
    return blocks


def _starts_block(line: str, capturas: bool, depth: int, top: bool) -> bool:
    return bool((_FENCE_LINE.match(line) and top) or (capturas and top and depth == 0 and _FIGURE.match(line))
                or (depth < _MAX_DEPTH and (_QUOTE_LINE.match(line) or _ITEM_LINE.match(line)))
                or (top and depth == 0 and "|" in line))


def _table(table_lines: list[str]) -> tuple:
    """A GFM table with the `cuadro` caps (REQ-RPT-101): one oversized thing and the whole table is text (`pre`)."""
    cells = lambda line: [c.strip() for c in line.strip().strip("|").split("|")]
    header = cells(table_lines[0])
    rows = [cells(line) for line in table_lines[2:]]
    if len(header) > TABLE_MAX_COLS or len(rows) > TABLE_MAX_ROWS or any(len(r) > len(header) for r in rows):
        return ("pre", "\n".join(table_lines))
    return ("table", header, [r + [""] * (len(header) - len(r)) for r in rows])


def _paragraph(lines: list[str]) -> tuple:
    inlines: list = []
    for k, line in enumerate(lines):
        if k and inlines and inlines[-1] != ("br",):  # the line break already separates; no double br
            inlines.append(("br",))
        trail = len(line) - len(line.rstrip("\\"))  # an odd run of backslashes at the end is the hard-break marker
        if trail % 2 == 1:
            inlines.extend(_inline(line[:-1]))
            inlines.append(("br",))
        else:
            inlines.extend(_inline(line))
    return ("p", inlines)


def _find_close(line: str, start: int, run: str) -> int | None:
    i = start
    while True:
        i = line.find(run, i)
        if i < 0:
            return None
        if line[i - 1] != "`" and line[i + len(run):i + len(run) + 1] != "`":
            return i
        i += len(run)


def _inline(line: str) -> list:
    """Two linear passes over one line (no `\n`): code spans first, then emphasis with a strict stack (plan §3.1)."""
    nodes: list = []
    i, n = 0, len(line)
    while i < n:
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            run = line[i:j]
            close = _find_close(line, j, run)
            if close is None:
                nodes.append(("t", run))
                i = j
            else:
                nodes.append(("c", line[j:close]))
                i = close + len(run)
            continue
        j = i
        while j < n and line[j] != "`":
            j += 1
        nodes.append(("t", line[i:j]))
        i = j
    return _merge_ts(_emphasis(nodes))


def _merge_ts(nodes: list) -> list:
    out = []
    for node in nodes:
        if node[0] == "t" and out and out[-1][0] == "t":
            out[-1] = ("t", out[-1][1] + node[1])
        else:
            out.append(node)
    return out


def _next_char(nodes: list, pos: int) -> str:
    """The first character after position `pos` among the following nodes (flanking across a code span)."""
    for later in nodes[pos + 1:]:
        if later[0] in ("t", "c") and later[1]:
            return later[1][0]
    return ""


def _emphasis(nodes: list) -> list:
    result, stack = [], []
    prev_char = ""  # the character before the current delimiter run, "" at a line/segment edge

    def flush(lit: list[str]) -> None:
        nonlocal prev_char
        if lit:
            result.append(("t", "".join(lit)))
            prev_char = lit[-1]
            lit.clear()

    for pos, node in enumerate(nodes):
        if node[0] == "c":
            result.append(node)
            prev_char = node[1][-1:] if node[1] else ""
            continue
        text = node[1]
        lit, i, n = [], 0, len(text)
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n and text[i + 1] in _PUNCT:  # a backslash escape is one literal character
                lit.append(text[i + 1])
                i += 2
                continue
            if ch in "*_":
                flush(lit)
                j = i
                while j < n and text[j] == ch:
                    j += 1
                run, L = text[i:j], j - i
                nxt = text[j] if j < n else _next_char(nodes, pos) or ""
                opener = L in (1, 2) and nxt != "" and not nxt.isspace() and (ch == "*" or not prev_char.isalnum())
                closer = L in (1, 2) and not prev_char.isspace() and not (ch == "_" and nxt.isalnum())
                if closer and stack and stack[-1][0] == ch and stack[-1][1] == L and len(result) > stack[-1][2]:
                    idx = stack[-1][2]
                    inner = result[idx + 1:]
                    result[idx:] = [("b" if L == 2 else "i", inner)]
                    stack.pop()
                    prev_char = "x"  # a closed span keeps the closer non-flanking-left
                else:
                    if opener:
                        stack.append((ch, L, len(result)))
                        result.append(("t", ch * L))  # placeholder, removed when it pairs
                        prev_char = ch
                    else:
                        result.append(("t", run))
                        prev_char = ch
                i = j
                continue
            j = i
            while j < n and text[j] not in "*_\\":
                j += 1
            lit.append(text[i:j]) if j > i else lit.append(text[i])
            i = j if j > i else i + 1
        flush(lit)
    return result


# ---------------------------------------------------------------- to_md (re-emit the tree; structure comes only from the emitter)

_FIG_LABEL = {"en": "Screenshot", "es": "Captura"}


def to_md(arbol: list, lang: str = "en") -> str:
    """The `.md` of the tree: text through `_md_text` with a trigger or punctuation escape, structure from the
    re-emitter alone, and every line of a container carrying its prefix (plan §3.2)."""
    if lang not in _FIG_LABEL:
        raise ValueError(f"unsupported language: {lang}")
    fig_n = [0]
    chunks = [_emit(block, lang, fig_n) for block in arbol]
    return "\n\n".join("\n".join(c) for c in chunks)


def _triggered(text: str) -> bool:
    return "://" in text or "www." in text.lower() or "@" in text


def _md_run(text: str) -> str:
    text = _md_text(text)
    if _triggered(text):  # an extended autolink survives `\` escapes: cmark/marked read it in the unescaped text
        return _code(text)
    return "".join("\\" + ch if ch in _PUNCT else ch for ch in text)


def _inline_md(inlines: list, lang: str) -> str:
    parts: list[str] = []
    code_run: list[str] = []  # spec 062b B1: nodes that would each emit a code span are merged into one — adjacent `_code()`s fuse their backtick runs and open or close where the reader does not expect
    def flush_code():
        if code_run:
            parts.append(_code("".join(code_run)))
            code_run.clear()
    for node in inlines:
        kind = node[0]
        if kind == "c":
            code_run.append(node[1])
            continue
        if kind == "t" and _triggered(node[1]):
            code_run.append(node[1])
            continue
        flush_code()
        if kind == "t":
            parts.append(_md_run(node[1]))
        elif kind == "b":
            parts.append("**" + _inline_md(node[1], lang) + "**")
        elif kind == "i":
            parts.append("*" + _inline_md(node[1], lang) + "*")
        elif kind == "br":
            parts.append("\\\n")
    flush_code()
    return "".join(parts)


def _emit(block, lang: str, fig_n: list[int]) -> list[str]:
    kind = block[0]
    if kind == "p":
        return _inline_md(block[1], lang).split("\n")
    if kind == "pre":
        clean = _md_text(block[1])  # spec 062b B2: a fence's content passes the control/invisible filter like any other text (the fenced table fallback included)
        fence = _fence(clean)
        return [fence, *clean.split("\n"), fence]
    if kind in ("ul", "ol"):
        lines = []
        for k, item in enumerate(block[1], 1):
            marker = f"{k}. " if kind == "ol" else "- "
            sub = _join_blocks(item, lang, fig_n, "  ")
            first, _, rest = sub.partition("\n")
            lines.extend((marker + first, *(rest.split("\n") if rest else [])))
        return lines
    if kind == "quote":
        return [("> " + ln).rstrip(" \t") if ln else ">" for ln in _join_blocks(block[1], lang, fig_n, "").split("\n")]
    if kind == "table":
        header = " | ".join(_table_cell(c) for c in block[1])
        rows = [" | ".join(_table_cell(c) for c in row) for row in block[2]]
        sep = " | ".join("---" for _ in block[1])
        return [f"| {header} |", f"| {sep} |", *(f"| {r} |" for r in rows)]
    if kind == "fig":
        fig_n[0] += 1
        sha = _code(block[2])
        pie = _code(block[1])
        line = f"**{_FIG_LABEL[lang]} {fig_n[0]}:** original {sha}"
        return [line + (f" · {pie}" if block[1] else "")]
    raise AssertionError(f"unknown node {kind!r}")


def _join_blocks(blocks: list, lang: str, fig_n: list[int], indent: str) -> str:
    return "\n\n".join("\n".join(_prefix_lines(_emit(b, lang, fig_n), indent)) for b in blocks)


def _prefix_lines(lines: list[str], prefix: str) -> list[str]:
    out, in_fence = [], False
    for line in lines:
        stripped = line.strip()
        if stripped and set(stripped) <= {"`"}:
            in_fence = not in_fence
        body = line if in_fence else line.strip(" \t")
        out.append(prefix + body if prefix and body else body)
    return out
