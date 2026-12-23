"""Generate the spec 066 synthetic PDF inputs, without importing the web module."""
import argparse
import base64
import hashlib
import json
import random
import re
import struct
import zlib
from html import escape
from html.parser import HTMLParser
from pathlib import Path

IMAGE_BUDGET = 16 * 2**20
LEDGER_BUDGET = 64 * 2**20
FIELD_LIMIT = 4096
CSS = """
@page { @top-center { content: "Cabecera / Header" } @bottom-center { content: counter(page) " / " counter(pages) } }
@page :first { @top-center { content: none } @bottom-center { content: none } }
.print-wrap, .print-wrap>tbody, .print-wrap>tbody>tr, .print-wrap>tbody>tr>td { display: block }
.print-wrap>thead, .print-wrap>tfoot { display: none }
nav { break-before: page; break-after: page }
nav a { display: block; break-inside: avoid; position: relative; padding-right: 4em }
nav a::after { content: target-counter(attr(href), page); position:absolute; right:0 }
h2, h3 { break-after: avoid }
figure { break-inside: avoid; margin: 0 }
.finding { padding-left: 1em }
.pn { break-before: page }
img { max-width: 100%; max-height: 140mm; object-fit: contain }
@media print { .print-hint, .hidden { display: none } }
"""
URL_ATTRIBUTES = {"action", "background", "cite", "data", "formaction", "href", "poster", "src", "srcset"}


class FixtureMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.anchors = []
        self.inside_nav = False

    def handle_starttag(self, tag, attrs):
        if tag not in {"html", "head", "meta", "title", "style", "body", "header", "h1", "dl", "dt", "dd",
                       "nav", "h2", "a", "main", "section", "h3", "p", "strong", "code", "table", "thead",
                       "tbody", "tfoot", "tr", "th", "td", "figure", "img", "figcaption", "footer"}:
            raise ValueError(f"unsupported fixture tag {tag}")
        if tag == "nav":
            self.inside_nav = True
        for name, value in attrs:
            if name == "id":
                self.ids.append(value)
            elif name == "href" and self.inside_nav and re.fullmatch(r"#[sh]-[1-9][0-9]*", value or ""):
                self.anchors.append(value[1:])
            elif tag == "img" and name == "src" and re.fullmatch(r"data:image/(png|jpeg);base64,[A-Za-z0-9+/]+={0,2}", value or ""):
                continue
            elif name in URL_ATTRIBUTES or name == "style" or name.startswith("on"):
                raise ValueError(f"unexpected fixture resource or attribute {name}")

    def handle_endtag(self, tag):
        if tag == "nav":
            self.inside_nav = False

    def handle_data(self, data):
        if re.search(r"(?i)\burl\s*\(|@import\b", data):
            raise ValueError("unexpected CSS resource")


def png(width, height, seed, noise=False):
    def chunk(tag, contents):
        return struct.pack(">I", len(contents)) + tag + contents + struct.pack(">I", zlib.crc32(tag + contents))

    rng = random.Random(seed)
    compressor = zlib.compressobj(level=1)
    pieces = []
    for row in range(height):
        rgb = rng.randbytes(width * 3) if noise else bytes((row % 256, seed, 167)) * width
        pieces.append(compressor.compress(b"\0" + rgb))
    pieces.append(compressor.flush())
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", b"".join(pieces)) + chunk(b"IEND", b""))


def sample(output, name, lang, paper, count, images, *, table_only=False, paragraphs=1):
    english = lang == "en"
    section = "Repeated section" if english else "Sección repetida"
    finding = "Repeated finding" if english else "Hallazgo repetido"
    prose = ("Text about the observation. " if english else "Texto extenso sobre la observación. ") * FIELD_LIMIT
    prose = prose[:FIELD_LIMIT]
    entries = [("s-1", f"1. {section}", False)]
    rows = []
    for i in range(1, count + 1):
        entry = f"F-{i:03d} — {finding}"
        entries.append((f"h-{i}", entry, True))
        if table_only:
            rows.append(f'<tr id="h-{i}"><td>{escape(entry)}</td><td>Control</td></tr>')
        else:
            rows.append(f'<h3 id="h-{i}">{escape(entry)}</h3><p><strong>Markdown</strong> <code>ejemplo</code></p>')
    entries.append(("s-2", f"2. {section}", False))
    links = "".join(f'<a class="{"finding" if child else "section"}" href="#{anchor}">{escape(label)}</a>'
                    for anchor, label, child in entries)
    figures = []
    image_info = []
    for index, (width, height, data) in enumerate(images, 1):
        encoded = base64.b64encode(data).decode("ascii")
        figures.append(f'<figure><img src="data:image/png;base64,{encoded}" alt="Figure {index}"><figcaption>Figura {index}</figcaption></figure>')
        image_info.append({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "width": width,
                           "height": height, "pixels": width * height})
    title = "Executive control" if english else "Informe técnico sintético"
    body = "".join(rows)
    if table_only:
        body = "<table><thead><tr><th>Finding</th><th>Result</th></tr></thead><tbody>" + body + "</tbody></table>"
    cover_logo = "" if english or not images else figures[0]
    figure_body = figures[1:] if cover_logo else figures
    html = (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><title>{title}</title>'
        f'<style>@page {{ size: {paper} }}{CSS}</style></head><body>'
        f'<table class="print-wrap"><thead><tr><td>Franja de encabezado</td></tr></thead>'
        '<tfoot><tr><td>Franja de pie</td></tr></tfoot><tbody><tr><td>'
        f'<header><h1>{title}</h1>{cover_logo}</header><dl class="cover"><dt>Documento</dt><dd>066</dd></dl>'
        f'<nav><h2>{"Contents" if english else "Índice"}</h2>{links}</nav>'
        f'<main><section><h2 id="s-1">1. {section}</h2>{body}</section>'
        f'<section class="pn"><h2 id="s-2">2. {section}</h2>'
        + f"<p>{escape(prose)}</p>" * paragraphs + "".join(figure_body)
        + '<p class="print-hint">OCULTO-IMPRESIÓN</p><p class="hidden">OCULTO-CONTROL</p>'
        '</section></main></td></tr></tbody></table></body></html>'
    )
    parser = FixtureMarkup()
    parser.feed(html)
    parser.close()
    if parser.anchors != parser.ids or len(set(parser.ids)) != len(entries):
        raise ValueError(f"index destinations do not match {name}")
    data = html.encode("utf-8")
    (output / f"{name}.html").write_bytes(data)
    image_bytes = sum(item["bytes"] for item in image_info)
    if image_bytes > IMAGE_BUDGET:
        raise ValueError(f"image budget exceeded for {name}")
    return {"sha256": hashlib.sha256(data).hexdigest(), "lang": lang, "paper": paper, "entries": len(entries),
            "findings": count, "html_bytes": len(data), "images": image_info, "image_bytes": image_bytes,
            "pixels": sum(item["pixels"] for item in image_info)}


def ledger_fixture(output):
    row = {"id": "F-0001", "status": "confirmed", "title": "Hallazgo sintético", "severity": "high",
           "target": "lab", "corroboration": "Señal sintética", "output": "A" * 32768}
    size = 0
    digest = hashlib.sha256()
    count = 0
    with (output / "max-ledger.jsonl").open("wb") as stream:
        while True:
            row["id"] = f"F-{count + 1:04d}"
            data = (json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n").encode()
            if size + len(data) > LEDGER_BUDGET:
                break
            stream.write(data)
            digest.update(data)
            size += len(data)
            count += 1
    return {"sha256": digest.hexdigest(), "bytes": size, "findings": count, "headroom": LEDGER_BUDGET - size}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)
    small = [(96, 64, png(96, 64, 1)), (240, 160, png(240, 160, 2))]
    # Four independently generated RGB images approach the 16 MiB aggregate cap.
    bulk = [(1024, 1364, png(1024, 1364, seed, noise=True)) for seed in range(4)]
    ledger = ledger_fixture(output)
    inventory = {
        "technical": sample(output, "technical", "es", "A4", 3, small),
        "executive": sample(output, "executive", "en", "Letter", 4, [], table_only=True),
        "max": sample(output, "max", "es", "A4", ledger["findings"], bulk, paragraphs=5),
        "long-text": sample(output, "long-text", "es", "Letter", 3, [], paragraphs=110),
        "multi-index": sample(output, "multi-index", "es", "A4", 190, []),
        "high-pixels": sample(output, "high-pixels", "es", "A4", 2, [(4096, 3072, png(4096, 3072, 3))]),
    }
    inventory["max"]["ledger"] = ledger
    inventory["max"]["image_headroom"] = IMAGE_BUDGET - inventory["max"]["image_bytes"]
    (output / "inventory.json").write_text(json.dumps(inventory, sort_keys=True, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
