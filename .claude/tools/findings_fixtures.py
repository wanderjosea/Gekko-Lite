"""Test fixtures shared by the selftests of findings.py and findings_web.py and by tools/report-test.sh:
report templates, a synthetic finding and structural PNG/JPEG builders. Standard library only; nothing in production imports it."""
import struct, zlib


def selftest_ok(req: str, cond: bool, desc: str) -> None:
    """Keep the web runner's failure and trace format in standalone cases too."""
    if not cond:
        raise AssertionError(f"{req} {desc}")
    print(f"ok {req} {desc}")


# Synthetic SysReptor contract fixture (065b), not a real export. Description has no approved mapping.
SELFTEST_SYSREPTOR = {
    "tags": ["synthetic"],
    "translations": [{
        "language": "es-ES", "is_main": True, "status": "finished",
        "data": {"title": "Hallazgo sintético", "description": "Descripción de prueba",
                 "impact": "Impacto de prueba", "recommendation": "Revisar la configuración",
                 "references": ["https://example.org/"]},
    }],
}

SELFTEST_TEMPLATE = {
    "etiqueta": "Prueba", "acento": "azul",
    "borrador": ["titulo", "cliente", "periodo", "version", "autor", "clasificacion", "resumen", "recomendaciones"],
    "textos": {
        "es": {"antetitulo": "Plan de remediación", "subtitulo": "Reporte para el cliente", "titulo": "Prioridades de seguridad",
               "cliente": "Cliente de prueba", "autor": "Equipo de prueba", "periodo": "Periodo de prueba", "version": "1.0", "clasificacion": "INTERNO",
               "rotulos": {"cliente": "Para", "autor": "Por", "periodo": "Periodo", "version": "Versión"},
               "conteo": {"critical": "Críticas", "high": "Altas", "medium": "Medias", "low": "Bajas"}},
        "en": {"antetitulo": "Remediation plan", "subtitulo": "Client report", "titulo": "Security priorities",
               "cliente": "Test client", "autor": "Test team", "periodo": "Test period", "version": "1.0", "clasificacion": "INTERNAL",
               "rotulos": {"cliente": "For", "autor": "By", "periodo": "Period", "version": "Version"},
               "conteo": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}},
    },
    "secciones": [
        {"titulo": {"es": "Prioridades", "en": "Priorities"}, "conteo": True},
        {"titulo": {"es": "Recomendaciones", "en": "Recommendations"}, "prosa": "recomendaciones"},
        {"titulo": {"es": "Hallazgos y remediación", "en": "Findings and remediation"},
         "hallazgos": {"tabla": ["id", "severity", "cwe"], "ficha": "corta", "campos": ["remediation"]}},
        {"titulo": {"es": "Resumen", "en": "Summary"}, "prosa": "resumen"},
    ],
}
SELFTEST_MARCA = {
    **SELFTEST_TEMPLATE,
    "textos": {lang: {**SELFTEST_TEMPLATE["textos"][lang], "autor": "Equipo de prueba ficticio"} for lang in ("es", "en")},
}


def _selftest_png_chunk(kind: bytes, payload: bytes) -> bytes:
    body = kind + payload
    return struct.pack(">I", len(payload)) + body + struct.pack(">I", zlib.crc32(body) & 0xffffffff)


def selftest_png(width: int, height: int, chunks=(), cola: bytes = b"") -> bytes:
    """Build structural PNG fixtures; chunks are (type, data[, placement]) records."""
    before_ihdr, before_idat, after_idat, before_iend = [], [], [], []
    for item in chunks:
        kind, payload, *placement = item
        destination = (placement[0] if placement else "before_idat")
        record = _selftest_png_chunk(kind, payload)
        {"before_ihdr": before_ihdr, "before_idat": before_idat,
         "after_idat": after_idat, "before_iend": before_iend}[destination].append(record)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + b"".join(before_ihdr) + _selftest_png_chunk(b"IHDR", ihdr)
            + b"".join(before_idat) + _selftest_png_chunk(b"IDAT", b"\x00")
            + b"".join(after_idat) + b"".join(before_iend) + _selftest_png_chunk(b"IEND", b"") + cola)


def _selftest_jpeg_segment(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes((marker,)) + struct.pack(">H", len(payload) + 2) + payload


def selftest_jpeg(width: int, height: int, segmentos=(), componentes: int = 3, cola: bytes = b"") -> bytes:
    """Build structural JPEG fixtures; segments are marker records with optional placement."""
    before_sof, before_sos, after_sos = [], [], []
    for item in segmentos:
        if isinstance(item, bytes):
            before_sos.append(item)
            continue
        marker, payload, *placement = item
        destination = placement[0] if placement else "before_sos"
        record = _selftest_jpeg_segment(marker, payload)
        {"before_sof": before_sof, "before_sos": before_sos, "after_sos": after_sos}[destination].append(record)
    dqt = _selftest_jpeg_segment(0xdb, b"\x00" + b"\x01" * 64)
    dht = _selftest_jpeg_segment(0xc4, b"\x00" + b"\x01" + b"\x00" * 15 + b"\x00")
    sof_payload = bytes((8,)) + struct.pack(">HH", height, width) + bytes((componentes,))
    sof_payload += b"".join(bytes((i + 1, 0x11, 0)) for i in range(componentes))
    sof = _selftest_jpeg_segment(0xc0, sof_payload)
    scan_payload = bytes((componentes,)) + b"".join(bytes((i + 1, 0)) for i in range(componentes)) + b"\x00\x3f\x00"
    scan = _selftest_jpeg_segment(0xda, scan_payload)
    return (b"\xff\xd8" + b"".join(before_sof) + dqt + dht + sof + b"".join(before_sos)
            + scan + b"\x10\xff\x00\x20" + b"".join(after_sos) + b"\xff\xd9" + cola)
