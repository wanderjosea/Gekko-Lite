"""Pure PNG/JPEG validation, metadata stripping and image preparation."""
from __future__ import annotations
import hashlib, struct, zlib
from typing import NamedTuple

from findings_pkg.io_safe import IMAGE_EXT, Refusal, SHA_RE

GALLERY_IMAGE_MAX_BYTES = 5 * 2**20


GALLERY_MAX_SIDE = 16384


GALLERY_MAX_PIXELS = 50_000_000


UPLOAD_MAX_FILES, ROW_MAX_IMAGES, GALLERY_MAX_LIVE = 4, 8, 200


IMAGE_MAX_BYTES = 262144


IMAGE_MAX_SIDE = 2048


IMAGE_TYPES = ("image/png", "image/jpeg")


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _image_refusal(reason: str):
    raise Refusal("invalid_image", reason)


def _png_image(data: bytes, max_side: int):
    if not data.startswith(_PNG_SIGNATURE):
        _image_refusal("firma PNG inválida")
    pos, width, height, color, palette_entries = len(_PNG_SIGNATURE), None, None, None, 0
    seen, records, idat_started, idat_closed = set(), [], False, False
    single_before_idat = {b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs"}
    while pos < len(data):
        start = pos
        if len(data) - pos < 12:
            _image_refusal("chunk PNG truncado")
        length = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if length > 0x7fffffff or end > len(data):
            _image_refusal("largo de chunk inválido")
        if len(kind) != 4 or any(not (65 <= byte <= 90 or 97 <= byte <= 122) for byte in kind) or 97 <= kind[2] <= 122:
            _image_refusal("tipo de chunk PNG inválido")
        payload = data[pos + 8:pos + 8 + length]
        expected_crc = struct.unpack_from(">I", data, pos + 8 + length)[0]
        if zlib.crc32(kind + payload) & 0xffffffff != expected_crc:
            _image_refusal("CRC incorrecto")
        if kind in (b"acTL", b"fcTL", b"fdAT"):
            _image_refusal("PNG animado no admitido")
        if start == len(_PNG_SIGNATURE) and kind != b"IHDR":
            _image_refusal("IHDR debe ser el primer chunk")
        if kind == b"IHDR":
            if width is not None:
                _image_refusal("IHDR repetido")
            if start != len(_PNG_SIGNATURE) or length != 13:
                _image_refusal("IHDR inválido")
            width, height, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", payload)
            allowed_depths = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
            if not width or not height or width > max_side or height > max_side:
                _image_refusal("dimensiones fuera del límite")
            if color not in allowed_depths or depth not in allowed_depths[color] or compression != 0 or filtering != 0 or interlace not in (0, 1):
                _image_refusal("IHDR no válido por el estándar PNG")
        elif width is None:
            _image_refusal("IHDR debe ser el primer chunk")
        if kind in single_before_idat:
            if kind in seen:
                _image_refusal(f"chunk {kind.decode('ascii')} repetido")
            if idat_started:
                _image_refusal(f"{kind.decode('ascii')} fuera de posición")
            seen.add(kind)
        if kind == b"PLTE":
            if length < 3 or length > 768 or length % 3 or color in (0, 4):
                _image_refusal("PLTE no permitido o inválido")
            if color == 3 and length // 3 > 2 ** depth:
                _image_refusal("PLTE excede la profundidad")
            palette_entries = length // 3
            if b"tRNS" in seen:
                _image_refusal("PLTE fuera de posición")
        if kind == b"tRNS":
            if color in (4, 6):
                _image_refusal("tRNS no permitido para este color")
            if color == 0 and length != 2 or color == 2 and length != 6:
                _image_refusal("tRNS inválido")
            if color == 3 and (b"PLTE" not in seen or length > palette_entries):
                _image_refusal("tRNS requiere PLTE")
        if kind == b"gAMA" and length != 4:
            _image_refusal("gAMA inválido")
        if kind == b"cHRM" and length != 32:
            _image_refusal("cHRM inválido")
        if kind == b"sRGB" and (length != 1 or payload[0] > 3):
            _image_refusal("sRGB inválido")
        if kind == b"pHYs" and (length != 9 or payload[8] > 1):
            _image_refusal("pHYs inválido")
        if kind == b"IDAT":
            if idat_closed:
                _image_refusal("chunks IDAT no consecutivos")
            idat_started = True
        elif idat_started and kind != b"IEND":
            idat_closed = True
        if kind == b"IEND":
            if length != 0 or not idat_started:
                _image_refusal("IEND inválido o sin IDAT")
            if color == 3 and b"PLTE" not in seen:
                _image_refusal("PLTE requerido para color indexado")
            if end != len(data):
                _image_refusal("bytes tras IEND")
            records.append((kind, start, end))
            return ("image/png", width, height, records)
        if kind[0] in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ" and kind not in (b"IHDR", b"PLTE", b"IDAT", b"IEND"):
            _image_refusal("chunk crítico PNG no admitido")
        records.append((kind, start, end))
        pos = end
    _image_refusal("falta IEND")


def _jpeg_table_counts(payload: bytes, marker_name: str) -> None:
    pos = 0
    while pos < len(payload):
        info = payload[pos]
        pos += 1
        if marker_name == "DQT":
            precision, table = info >> 4, info & 15
            size = 64 * (precision + 1)
            if precision not in (0, 1) or table > 3 or pos + size > len(payload):
                _image_refusal("DQT inválido")
            pos += size
        else:
            table_class, table = info >> 4, info & 15
            if table_class > 1 or table > 3 or pos + 16 > len(payload):
                _image_refusal("DHT inválido")
            count = sum(payload[pos:pos + 16])
            pos += 16
            if count > 256 or pos + count > len(payload):
                _image_refusal("DHT inválido")
            pos += count
    if pos != len(payload):
        _image_refusal(f"{marker_name} inválido")


def _jpeg_image(data: bytes, max_side: int):
    if not data.startswith(b"\xff\xd8"):
        _image_refusal("firma JPEG inválida")
    pos, frame, width, height, components, adobe_rgb = 2, None, None, None, {}, False
    scans = dqt_count = dht_count = restart_interval = 0
    records = [(0xd8, 0, 2)]
    while pos < len(data):
        start = pos
        if data[pos] != 0xff or pos + 1 >= len(data):
            _image_refusal("marcador JPEG inválido")
        pos += 1
        marker = data[pos]
        if marker == 0xff:
            _image_refusal("relleno FFFF no admitido")
        if marker == 0x00:
            _image_refusal("byte JPEG escapado fuera de barrido")
        pos += 1
        if 0xd0 <= marker <= 0xd7:
            _image_refusal("RSTn fuera del barrido")
        if marker == 0xd8:
            _image_refusal("SOI repetido")
        if marker == 0xd9:
            if scans == 0 or frame is None:
                _image_refusal("JPEG sin SOF o SOS")
            if pos != len(data):
                _image_refusal("bytes tras EOI")
            records.append((marker, start, pos))
            return ("image/jpeg", width, height, records)
        allowed = marker in (0xc0, 0xc1, 0xc2, 0xc4, 0xdb, 0xdd, 0xda, 0xfe) or 0xe0 <= marker <= 0xef
        if not allowed:
            _image_refusal("marcador JPEG no admitido")
        if pos + 2 > len(data):
            _image_refusal("segmento JPEG truncado")
        length = struct.unpack_from(">H", data, pos)[0]
        if length < 2 or pos + length > len(data):
            _image_refusal("segmento JPEG truncado")
        payload = data[pos + 2:pos + length]
        end = pos + length
        if marker == 0xdb:
            dqt_count += 1
            if dqt_count > 16:
                _image_refusal("más de 16 DQT")
            _jpeg_table_counts(payload, "DQT")
        elif marker == 0xc4:
            dht_count += 1
            if dht_count > 32:
                _image_refusal("más de 32 DHT")
            _jpeg_table_counts(payload, "DHT")
        elif marker == 0xdd:
            if length != 4:
                _image_refusal("DRI inválido")
            restart_interval = struct.unpack_from(">H", payload)[0]
        elif marker in (0xc0, 0xc1, 0xc2):
            if frame is not None or scans or len(payload) < 6:
                _image_refusal("SOF repetido o inválido")
            precision = payload[0]
            height, width, count = struct.unpack_from(">HHB", payload, 1)
            if len(payload) != 6 + 3 * count or precision not in (8, 12):
                _image_refusal("SOF inválido")
            if count not in (1, 3):
                _image_refusal("componentes JPEG no admitidos")
            if count == 3 and adobe_rgb:
                _image_refusal("RGB sin YCbCr no admitido")
            if not width or not height or width > max_side or height > max_side:
                _image_refusal("dimensiones fuera del límite")
            for i in range(count):
                ident, sampling, table = payload[6 + 3 * i:9 + 3 * i]
                if ident in components or not 1 <= sampling >> 4 <= 4 or not 1 <= (sampling & 15) <= 4 or table > 3:
                    _image_refusal("SOF inválido")
                components[ident] = table
            frame = marker
        elif marker == 0xda:
            if frame is None or len(payload) < 4:
                _image_refusal("SOS sin SOF")
            count = payload[0]
            if not 1 <= count <= len(components) or len(payload) != 4 + 2 * count:
                _image_refusal("SOS inválido")
            selected = set()
            for i in range(count):
                ident, tables = payload[1 + 2 * i:3 + 2 * i]
                if ident not in components or ident in selected or tables >> 4 > 3 or tables & 15 > 3:
                    _image_refusal("SOS refiere un componente inválido")
                selected.add(ident)
            ss, se, approximation = payload[-3:]
            if ss > 63 or se > 63 or ss > se or approximation >> 4 > 13 or approximation & 15 > 13:
                _image_refusal("SOS inválido")
            scans += 1
            if scans > 64:
                _image_refusal("más de 64 SOS")
            if frame == 0xc0 and (ss, se, approximation) != (0, 63, 0):
                _image_refusal("SOS baseline inválido")
            scan_pos = end
            while scan_pos < len(data):
                if data[scan_pos] != 0xff:
                    scan_pos += 1
                    continue
                if scan_pos + 1 >= len(data):
                    _image_refusal("barrido JPEG truncado")
                following = data[scan_pos + 1]
                if following == 0x00:
                    scan_pos += 2
                    continue
                if 0xd0 <= following <= 0xd7:
                    if not restart_interval:
                        _image_refusal("RSTn sin DRI")
                    scan_pos += 2
                    continue
                if following == 0xff:
                    _image_refusal("relleno FFFF no admitido")
                break
            records.append((marker, start, scan_pos))
            pos = scan_pos
            continue
        elif marker == 0xee and payload.startswith(b"Adobe"):
            if len(payload) < 12:
                _image_refusal("APP14 Adobe truncado")
            if payload[11] == 0:
                adobe_rgb = True
            if frame is not None and len(components) == 3 and adobe_rgb:
                _image_refusal("RGB sin YCbCr no admitido")
        records.append((marker, start, end))
        pos = end
    _image_refusal("falta EOI")


def validate_image(data: bytes, max_bytes: int = IMAGE_MAX_BYTES, max_side: int = IMAGE_MAX_SIDE) -> tuple[str, int, int]:
    """Validate PNG/JPEG structure without decoding pixels or decompressing data."""
    if not isinstance(data, bytes):
        _image_refusal("la imagen debe ser bytes")
    if len(data) > max_bytes:
        _image_refusal("supera el límite de bytes")
    try:
        if data.startswith(_PNG_SIGNATURE):
            image = _png_image(data, max_side)
        elif data.startswith(b"\xff\xd8"):
            image = _jpeg_image(data, max_side)
        else:
            _image_refusal("formato no admitido")
    except Refusal:
        raise
    except (IndexError, OverflowError, struct.error, ValueError) as error:
        raise Refusal("invalid_image", "estructura de imagen inválida") from error
    return image[:3]


def strip_image_metadata(data: bytes, max_bytes: int = IMAGE_MAX_BYTES, max_side: int = IMAGE_MAX_SIDE) -> bytes:
    """Copy validated image structures while retaining only format-specific safe chunks/markers."""
    try:
        if not isinstance(data, bytes):
            _image_refusal("la imagen debe ser bytes")
        if len(data) > max_bytes:
            _image_refusal("supera el límite de bytes")
        if data.startswith(_PNG_SIGNATURE):
            _, _, _, records = _png_image(data, max_side)
        elif data.startswith(b"\xff\xd8"):
            _, _, _, records = _jpeg_image(data, max_side)
        else:
            _image_refusal("formato no admitido")
    except Refusal as error:
        raise ValueError(str(error)) from error
    except (IndexError, OverflowError, struct.error, ValueError) as error:
        raise ValueError("estructura de imagen inválida") from error
    if data.startswith(_PNG_SIGNATURE):
        keep = {b"IHDR", b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs", b"IDAT", b"IEND"}
        return _PNG_SIGNATURE + b"".join(data[start:end] for kind, start, end in records if kind in keep)
    keep = {0xd8, 0xc0, 0xc1, 0xc2, 0xc4, 0xdb, 0xda, 0xdd, 0xd9}
    return b"".join(data[start:end] for marker, start, end in records if marker in keep)


class Prepared(NamedTuple):
    sha256: str
    mime: str
    data: bytes
    metadata: bool


def image_name(sha: str, mime: str) -> str:
    """The only way a file name is built; anything that is not a lowercase sha256 and a known type opens nothing."""
    if not (isinstance(sha, str) and SHA_RE.fullmatch(sha) and mime in IMAGE_EXT):
        raise Refusal("not_found", "no existe esa imagen")
    return f"{sha}.{IMAGE_EXT[mime]}"


def prepare_images(blobs: list[bytes]) -> list[Prepared]:
    """Validate every upload by content before anything is written; one bad file refuses all."""
    if len(blobs) > UPLOAD_MAX_FILES:
        raise Refusal("limit", f"más de {UPLOAD_MAX_FILES} archivos por envío; no se guardó nada")
    prepared: dict[str, Prepared] = {}
    for number, data in enumerate(blobs, 1):
        try:
            if not data:
                _image_refusal("0 bytes")
            mime, width, height = validate_image(data, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE)
            if width * height > GALLERY_MAX_PIXELS:
                _image_refusal("más de 50 megapíxeles")
        except Refusal as error:
            raise Refusal("invalid_image", f"archivo {number} de {len(blobs)}: {error}; no se guardó nada") from error
        sha = hashlib.sha256(data).hexdigest()
        prepared.setdefault(sha, Prepared(sha, mime, data, strip_image_metadata(data, GALLERY_IMAGE_MAX_BYTES, GALLERY_MAX_SIDE) != data))
    return list(prepared.values())
