"""Offline adapter F. Only synthetic streams, timer and HTML.write_pdf double."""
from io import BytesIO
from pathlib import Path
import signal
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from xml.etree.ElementTree import fromstring

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "toolbox/pdf"))
import render

HTML = '<h1 id="s-1">Índice</h1><style>h1{counter-increment:section}</style>'.encode()
PDF = b"%PDF-1.7\nfixture\n%%EOF\n"


class Adapter(unittest.TestCase):
    def setUp(self):
        self.src, self.dst = BytesIO(HTML), BytesIO()
        self.doc = SimpleNamespace(base_url="file:///synthetic/", etree_element=fromstring(
            '<html><link rel="attachment" href="data:image/png;base64,YQ=="/>'
            '<a rel="attachment" href="file:///synthetic/file"/><a href="#s-1"/></html>'))
        self.doc.render = Mock(return_value=self.doc)
        self.doc.pages = []
        self.html = Mock(return_value=self.doc)
        self.doc.write_pdf = Mock(side_effect=lambda target, **opts: target.write(PDF))
        self.enterContext(patch.dict(sys.modules, {"weasyprint": SimpleNamespace(HTML=self.html)}))
        self.enterContext(patch.object(sys, "stdin", SimpleNamespace(buffer=self.src)))
        self.enterContext(patch.object(sys, "stdout", SimpleNamespace(buffer=self.dst)))
        self.guard = self.enterContext(patch.object(render, "preflight"))
        self.timer = self.enterContext(patch.object(signal, "alarm"))
        self.handler = self.enterContext(patch.object(signal, "signal"))
        self.enterContext(patch.multiple(render, HTML_MAX_BYTES=len(HTML), PDF_MAX_BYTES=len(PDF)))

    def test_exact_limits_and_policy(self):
        self.assertEqual(render.main(), 0)
        self.assertEqual(self.dst.getvalue(), PDF)
        opts = self.html.call_args.kwargs
        self.assertEqual(opts["string"], HTML.decode())
        self.assertEqual(opts["media_type"], "print")
        self.assertIsNone(self.doc.base_url)
        self.assertEqual([e.get("href") for e in self.doc.etree_element], [None,None,"#s-1"])
        for url in ("file:///synthetic/file", "http://invalid.test", "../image", "DATA:image/png;base64,YQ=="):
            with self.assertRaises(ValueError):
                opts["url_fetcher"](url)
        self.doc.write_pdf.assert_called_once()
        self.assertIs(self.doc.write_pdf.call_args.kwargs["pdf_forms"], False)

    def test_only_index_targets_are_bookmarked(self):
        self.doc.etree_element = fromstring(
            '<html><table class="print-wrap"><tbody><tr><td><nav>'
            '<a href="#s-1">01 Summary</a><a href="#h-1">F-1 — Same</a>'
            '<a href="#h-2">F-2 — Same</a></nav></td></tr></tbody>'
            '<tfoot class="print-foot"/></table></html>')
        self.doc.pages = [SimpleNamespace(bookmarks=["cover"], anchors={}),
                          SimpleNamespace(bookmarks=["group"], anchors={
                              "s-1": (12, 34, 56, 78), "h-1": (1, 2, 3, 4)}),
                          SimpleNamespace(bookmarks=[], anchors={
                              "h-1": (19, 20, 30, 40), "h-2": (5, 6, 7, 8)})]
        self.assertEqual(render.main(), 0)
        self.assertEqual(self.doc.etree_element.find("table")[0].tag, "tfoot")
        self.assertEqual([p.bookmarks for p in self.doc.pages], [
            [], [(1, "01 Summary", (12, 34), "open"), (2, "F-1 — Same", (1, 2), "open")],
            [(2, "F-2 — Same", (5, 6), "open")]])

    def test_config_before_input(self):
        self.guard.side_effect = ValueError("limits")
        self.assertEqual(render.main(), 78)
        self.assertEqual(self.src.tell(), 0)
        self.html.assert_not_called()
        self.assertFalse(self.dst.getvalue())

    def test_input_rejected(self):
        for raw in (b"", b"\xff", HTML+b"x"):
            with self.subTest(raw=raw), patch.object(sys.stdin, "buffer", BytesIO(raw)):
                self.assertEqual(render.main(), 64)
        self.html.assert_not_called()
        self.assertFalse(self.dst.getvalue())

    def test_no_partial_pdf(self):
        def fail(target, **opts):
            target.write(PDF[:6])
            raise RuntimeError("synthetic failure")
        def overflow(target, **opts):
            target.write(PDF)
            target.write(b"x")
        for action in (fail, overflow, lambda target, **opts: target.write(b"%PDF-truncated")):
            self.src.seek(0)
            self.doc.write_pdf.side_effect = action
            self.assertNotEqual(render.main(), 0)
            self.assertFalse(self.dst.getvalue())

    def test_output_failure(self):
        output = Mock()
        output.write.side_effect = BrokenPipeError
        with patch.object(sys.stdout, "buffer", output):
            self.assertEqual(render.main(), 1)
        output.write.assert_called_once_with(PDF)
        self.timer.assert_called_with(0)

    def test_wall_timeout(self):
        def expire(target, **opts):
            target.write(b"%PDF-")
            self.handler.call_args_list[0].args[1](signal.SIGALRM, None)
        self.doc.write_pdf.side_effect = expire
        with patch.object(render.os, "_exit", side_effect=SystemExit(142)) as stop, self.assertRaises(SystemExit):
            render.main()
        stop.assert_called_once_with(128 + signal.SIGALRM)
        timeout = self.timer.call_args_list[0].args[0]
        self.assertTrue(0 < timeout < 30)
        self.assertFalse(self.dst.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
