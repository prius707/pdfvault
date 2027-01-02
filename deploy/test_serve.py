#!/usr/bin/env python3
"""Tests for deploy/serve.py. Run: python3 -m unittest deploy/test_serve.py"""

import functools
import gzip
import http.client
import http.server
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import serve  # noqa: E402


class AcceptsGzipTest(unittest.TestCase):
    def test_accepts(self):
        for header in (
            "gzip",
            "GZIP",
            "gzip, deflate, br",
            "deflate, gzip;q=0.5",
            "gzip;q=1",
            "gzip;q=0.001",
            "gzip ; q=0.8",
            "x-gzip",
            "*",
            "*;q=0.1",
            "br;q=1, *;q=0.5",
        ):
            with self.subTest(header=header):
                self.assertTrue(serve._accepts_gzip(header))

    def test_rejects(self):
        for header in (
            "",
            "identity",
            "deflate, br",
            "gzip;q=0",
            "gzip;q=0.0",
            "gzip;q=0.000",
            "gzip; q=0",
            "GZIP;Q=0",
            "deflate, gzip;q=0",
            "gzip;q=0, *",
            "*, gzip;q=0",
            "*;q=0",
            "x-gzip;q=0",
            "gzip;q=abc",
            "gzip;q=-1",
            "gzip;q=2",
        ):
            with self.subTest(header=header):
                self.assertFalse(serve._accepts_gzip(header))


class ServeGzipTest(unittest.TestCase):
    BODY = b"console.log('pdfvault');\n" * 200

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        with open(os.path.join(cls.tmp.name, "app.js"), "wb") as f:
            f.write(cls.BODY)
        class QuietHandler(serve.HardenedHandler):
            def log_message(self, fmt, *args):
                pass

        handler = functools.partial(QuietHandler, web_dir=cls.tmp.name, is_tls=False)
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def get(self, accept_encoding=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=5)
        headers = {} if accept_encoding is None else {"Accept-Encoding": accept_encoding}
        conn.request("GET", "/app.js", headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_gzip_when_accepted(self):
        resp, body = self.get("gzip, deflate")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Encoding"), "gzip")
        self.assertEqual(resp.getheader("Vary"), "Accept-Encoding")
        self.assertEqual(gzip.decompress(body), self.BODY)

    def test_identity_when_gzip_q0(self):
        for header in ("gzip;q=0", "gzip;q=0, deflate", "*, gzip;q=0"):
            with self.subTest(header=header):
                resp, body = self.get(header)
                self.assertEqual(resp.status, 200)
                self.assertIsNone(resp.getheader("Content-Encoding"))
                self.assertEqual(resp.getheader("Vary"), "Accept-Encoding")
                self.assertEqual(body, self.BODY)

    def test_identity_without_header(self):
        resp, body = self.get()
        self.assertIsNone(resp.getheader("Content-Encoding"))
        self.assertEqual(body, self.BODY)

    def test_symlink_escape_blocked(self):
        fonts_dir = os.path.join(self.tmp.name, "vendor", "standard_fonts")
        os.makedirs(fonts_dir, exist_ok=True)
        outside = tempfile.NamedTemporaryFile(suffix=".ttf", delete=False)
        outside.write(b"secret-outside-file")
        outside.close()
        link = os.path.join(fonts_dir, "escape.ttf")
        try:
            os.symlink(outside.name, link)
            conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=5)
            conn.request("GET", "/vendor/standard_fonts/escape.ttf")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 404)
        finally:
            if os.path.lexists(link):
                os.unlink(link)
            if os.path.exists(outside.name):
                os.unlink(outside.name)


if __name__ == "__main__":
    unittest.main()
