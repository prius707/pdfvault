#!/usr/bin/env python3
"""
PDFVault Local Static Server (zero dependencies, Python 3 standard library).

Serves ONLY the read-only static files in ../web with strict security headers.
All PDF processing, AES-256 (R=6), and Argon2id happen 100% inside the browser's
WebAssembly sandbox — this server never receives any files or passwords.

Examples:
  # Localhost only (safest on Mac):
  python3 deploy/serve.py

  # Serve on LAN with HTTPS (e.g. certs from mkcert):
  python3 deploy/serve.py --host 0.0.0.0 --port 8443 --cert pdfvault.local.pem --key pdfvault.local-key.pem
"""

import argparse
import functools
import gzip
import http.server
import os
import ssl
import sys
import threading
from urllib.parse import unquote

ALLOWED_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/engine.js": ("engine.js", "application/javascript; charset=utf-8"),
    "/worker.js": ("worker.js", "application/javascript; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/sign.js": ("sign.js", "application/javascript; charset=utf-8"),
    "/pdfvault.wasm": ("pdfvault.wasm", "application/wasm"),
    "/vendor/pdf.min.mjs": ("vendor/pdf.min.mjs", "application/javascript; charset=utf-8"),
    "/vendor/pdf.worker.min.mjs": ("vendor/pdf.worker.min.mjs", "application/javascript; charset=utf-8"),
    "/vendor/pdf.worker.shim.mjs": ("vendor/pdf.worker.shim.mjs", "application/javascript; charset=utf-8"),
    "/vendor/polyfills.mjs": ("vendor/polyfills.mjs", "application/javascript; charset=utf-8"),
}

CSP = (
    "default-src 'none'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "worker-src 'self' blob:; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "form-action 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none';"
)


_GZIP_CACHE = {}
_GZIP_CACHE_LOCK = threading.Lock()


def _parse_qvalue(params) -> float:
    for param in params:
        name, _, value = param.partition("=")
        if name.strip().lower() != "q":
            continue
        try:
            q = float(value.strip())
        except ValueError:
            return 0.0
        return q if 0.0 <= q <= 1.0 else 0.0
    return 1.0


def _accepts_gzip(header_val: str) -> bool:
    """RFC 9110 §12.5.3: q=0 means "not acceptable"; an explicit gzip entry overrides "*"."""
    if not header_val:
        return False
    gzip_q = None
    star_q = None
    for part in header_val.split(","):
        coding, *params = part.split(";")
        coding = coding.strip().lower()
        if coding in ("gzip", "x-gzip"):
            gzip_q = _parse_qvalue(params)
        elif coding == "*":
            star_q = _parse_qvalue(params)
    if gzip_q is not None:
        return gzip_q > 0
    return star_q is not None and star_q > 0


def _load_asset(full_path: str, want_gzip: bool):
    st = os.stat(full_path)
    key = (full_path, st.st_mtime_ns, st.st_size)
    with _GZIP_CACHE_LOCK:
        cached = _GZIP_CACHE.get(key)
    if cached is None:
        with open(full_path, "rb") as f:
            raw = f.read()
        gz = gzip.compress(raw, compresslevel=6) if len(raw) >= 1024 else None
        if gz is not None and len(gz) >= len(raw):
            gz = None
        cached = (raw, gz)
        with _GZIP_CACHE_LOCK:
            # Drop any stale entries for the same path
            for old_key in [k for k in _GZIP_CACHE if k[0] == full_path]:
                del _GZIP_CACHE[old_key]
            _GZIP_CACHE[key] = cached
    raw, gz = cached
    if want_gzip and gz is not None:
        return gz, True
    return raw, False


class HardenedHandler(http.server.BaseHTTPRequestHandler):
    server_version = "PDFVault"
    sys_version = ""

    def __init__(self, *args, web_dir: str, is_tls: bool, **kwargs):
        self.web_dir = web_dir
        self.is_tls = is_tls
        super().__init__(*args, **kwargs)

    def _send_security_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        if self.is_tls:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def _serve(self, head_only: bool):
        path = unquote(self.path.split("?", 1)[0])
        if "\x00" in path or "\\" in path:
            path = ""
        entry = ALLOWED_FILES.get(path)
        if not entry and path.startswith("/vendor/standard_fonts/"):
            base = path[len("/vendor/standard_fonts/"):]
            if "/" not in base and "\\" not in base and ".." not in base and base.endswith((".pfb", ".ttf")):
                mime = "font/ttf" if base.endswith(".ttf") else "application/octet-stream"
                entry = (os.path.join("vendor", "standard_fonts", base), mime)
        if not entry:
            self.send_response(404)
            self._send_security_headers()
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            if not head_only:
                self.wfile.write(b"Not Found\n")
            return

        filename, mime = entry
        web_root = os.path.realpath(self.web_dir)
        full_path = os.path.realpath(os.path.join(web_root, filename))
        if not full_path.startswith(web_root + os.sep):
            self.send_response(404)
            self._send_security_headers()
            self.end_headers()
            return
        want_gzip = _accepts_gzip(self.headers.get("Accept-Encoding", ""))
        try:
            data, is_gz = _load_asset(full_path, want_gzip)
        except OSError:
            self.send_response(404)
            self._send_security_headers()
            self.end_headers()
            return

        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", mime)
        self.send_header("Vary", "Accept-Encoding")
        if is_gz:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def do_GET(self):
        self._serve(head_only=False)

    def do_HEAD(self):
        self._serve(head_only=True)

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[PDFVault] {self.address_string()} - {fmt % args}\n")


def main():
    default_web = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web"))
    ap = argparse.ArgumentParser(description="Serve PDFVault static WASM web app securely.")
    ap.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1; use 0.0.0.0 for LAN)")
    ap.add_argument("--port", type=int, default=8443, help="Port (default: 8443)")
    ap.add_argument("--web-dir", default=default_web, help="Path to web/ directory")
    ap.add_argument("--cert", help="TLS certificate PEM file (enables HTTPS)")
    ap.add_argument("--key", help="TLS private key PEM file (enables HTTPS)")
    args = ap.parse_args()

    if bool(args.cert) != bool(args.key):
        ap.error("--cert and --key must both be provided to enable HTTPS.")
    is_tls = bool(args.cert and args.key)
    handler = functools.partial(HardenedHandler, web_dir=args.web_dir, is_tls=is_tls)
    httpd = http.server.ThreadingHTTPServer((args.host, args.port), handler)

    if is_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Post-quantum hybrid key exchange (X25519MLKEM768) is offered automatically,
        # over TLS 1.3, when this Python is linked to OpenSSL 3.5 or newer. Check with:
        #   python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
        # TLS 1.2 stays allowed because some bundled Pythons use older TLS libraries.
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    scheme = "https" if is_tls else "http"
    print(f"PDFVault WebAssembly serving {args.web_dir}")
    print(f"Open: {scheme}://{args.host}:{args.port}/")
    print("Zero uploads — all PDF encryption & Argon2id run strictly inside your browser.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
