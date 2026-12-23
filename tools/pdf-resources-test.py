"""M5 F. Run with python3 -ISB. No renderer, image decoder, sockets or external files."""
from base64 import b64encode
from contextlib import nullcontext
from io import BytesIO
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "toolbox/pdf"))

PNG = "data:image/png;base64,"
JPEG = "data:image/jpeg;base64,"
# Opaque synthetic input for the decoder double, not a raster corpus.
IMAGES = {"PNG": b"\x89PNG\r\n\x1a\nfixture", "JPEG": b"\xff\xd8\xfffixture\xff\xd9"}
SENTINEL = "file:///synthetic/attachment.txt"
DENIED = {
    "img": ("http://invalid.test/i", "https://invalid.test/i", "file:///etc/passwd",
            "FILE:///synthetic/i", "DATA:image/png;base64,YQ==", "i.png", "../i.jpg",
            "//invalid.test/i", "data:image/svg+xml;base64,PHN2Zy8+", " data:image/png;base64,YQ==",
            "data:image/PNG;base64,YQ==", "data:image/jpg;base64,YQ==", "data:image/png;BASE64,YQ=="),
    "link rel=attachment": (SENTINEL, "data:text/plain;base64,YQ=="),
    "@import": ("file:///synthetic/style.css", "https://invalid.test/style.css", "style.css"),
}


class Response(BytesIO):
    def __init__(self, url, body, headers):
        super().__init__(body)
        self.url = url
        self.content_type = headers["Content-Type"]


class Resources(unittest.TestCase):
    def setUp(self):
        def decode(stream, formats):
            kind, = formats
            if stream.read() != IMAGES[kind]:
                raise OSError("wrong raster format")
            return nullcontext(self.raster)

        self.raster = Mock()
        self.decoder = SimpleNamespace(open=Mock(side_effect=decode))
        self.default = Mock(side_effect=AssertionError("unexpected fallback"))
        self.enterContext(patch.dict(sys.modules, {
            "weasyprint": SimpleNamespace(URLFetcher=self.default),
            "weasyprint.urls": SimpleNamespace(URLFetcherResponse=Response, URLFetcher=self.default),
            "PIL": SimpleNamespace(Image=self.decoder),
        }))
        from resources import ImageFetcher
        self.fetcher = ImageFetcher()

    def test_exact_images(self):
        for kind, prefix in (("PNG", PNG), ("JPEG", JPEG)):
            raw = IMAGES[kind]
            url = prefix + b64encode(raw).decode("ascii")
            with self.fetcher(url) as response:
                self.assertEqual((response.url, response.content_type, response.read()),
                                 (url, "image/" + kind.lower(), raw))
            self.assertTrue(response.closed)
            self.raster.load.assert_called_once()
            self.raster.reset_mock()

    def test_denied_before_decode(self):
        self.assertIs(self.fetcher._fail_on_errors, False)
        for source, urls in DENIED.items():
            for url in urls:
                with self.subTest(source=source, url=url), self.assertRaises(ValueError):
                    self.fetcher(url)
        self.decoder.open.assert_not_called()
        self.default.assert_not_called()

    def test_malformed_and_disguised(self):
        for payload in ("", "YQ", "YQ==\n", "YQ==#x", "%59Q==", "YQ===", "YR==", "é"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.fetcher(PNG + payload)
        self.decoder.open.assert_not_called()
        for raw in (IMAGES["JPEG"], b"<svg/>", b"truncated"):
            with self.assertRaises(OSError):
                self.fetcher.fetch(PNG + b64encode(raw).decode("ascii"), headers={})
        self.default.assert_not_called()

    def test_sentinel_control(self):
        # F only checks the witness. P must repeat with the real default fetcher and PDF inspection.
        sentinel = b"M5-synthetic-attachment"
        def observe(fetcher):
            try:
                with fetcher(SENTINEL) as response:
                    return sentinel in response.read()
            except ValueError:
                return False
        self.assertTrue(observe(lambda url: BytesIO({SENTINEL: sentinel}[url])))
        self.assertFalse(observe(self.fetcher))


if __name__ == "__main__":
    unittest.main(verbosity=2)
