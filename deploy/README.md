# PDFVault Web — Local Domain & macOS Setup

PDFVault Web runs a small C engine compiled to **181 KB WebAssembly** (`web/pdfvault.wasm`).
Every operation (PDF parsing, combining, AES-256 R=6, Argon2id 64 MiB + AES-256-GCM `.pdfvault`, decryption, and CSPRNG password generation) executes **100% locally inside your browser**. Zero bytes are ever uploaded to your server or the internet.

---

## Option 1: Host on Your Local Domain (Best for Mac + Windows + iPhone)

Copy the `web/` folder to your home server, NAS, Raspberry Pi, or Mac, then serve it over **HTTPS** on your local domain (e.g. `https://pdfvault.local` or `https://pdf.home.arpa`).

> **Why HTTPS even on a local domain?**
> 1. Prevents anyone on your Wi-Fi/LAN from tampering with the HTML/WASM in transit.
> 2. Grants browsers a Secure Context so *Copy* uses the modern Clipboard API cleanly in macOS Safari & Chrome.

### Easiest: Caddy (Automatic Local HTTPS in 1 Command)
1. Edit [`deploy/Caddyfile`](Caddyfile): set your local domain and the path to `web/`.
2. Run:
   ```bash
   caddy run --config deploy/Caddyfile
   ```
3. On your Mac (or server), run `caddy trust` once so macOS trusts Caddy's local root CA (gives a clean green padlock on `https://pdfvault.local`).

### Nginx
Use [`deploy/nginx.conf`](nginx.conf) with a local certificate (e.g., generated via [`mkcert`](https://github.com/FiloSottile/mkcert) or your homelab CA). It restricts methods to `GET`/`HEAD` only (no uploads possible) and sets strict CSP + security headers.

### Quick Local Server (Zero Dependencies, Built-in macOS Python 3)
```bash
# Localhost only on Mac:
python3 deploy/serve.py

# LAN with mkcert HTTPS cert:
mkcert pdfvault.local
python3 deploy/serve.py --host 0.0.0.0 --port 8443 \
  --cert pdfvault.local.pem --key pdfvault.local-key.pem
```

### Post-Quantum TLS Notes
- **Hybrid key exchange (X25519MLKEM768)** needs TLS 1.3 plus Caddy 2.10 or newer, or Nginx / Python built on OpenSSL 3.5 or newer (use 3.5.6+). The visiting browser must support it too.
- **Certificates are not post-quantum yet.** `mkcert` makes RSA 2048-bit server certificates by default (below the 3072-bit minimum used in our audit). For a stronger one, create your own RSA 3072 or P-384 key and signing request, then run `mkcert -csr yourrequest.csr`. Caddy's `tls internal` uses P-256.
- Details: [`docs/pq-audit-2026-12.md`](../docs/pq-audit-2026-12.md).

---

## Option 2: Zero-Server Offline File on Mac (`PDFVault.html`)

Just copy `PDFVault.html` (**~440 KB**) to your Mac and double-click it to open in Safari, Chrome, or Firefox. Check it first with `sha256sum -c SHA256SUMS` (in the repository root).
- Contains the entire UI, CSS, Web Worker, and WebAssembly engine in **one self-contained file**.
- Enforces `Content-Security-Policy: connect-src 'none'` — the browser itself blocks all network calls.
- You can also rename `PDFVault.html` to `index.html` and drop it on any static web host or local domain.

---

## Security Properties
- **Zero-knowledge static hosting**: Your server only serves read-only static files; PDFs and passwords never leave the client browser.
- **Strict CSP**: Blocks all third-party scripts, fonts, CDNs, framing, form submissions, and outbound connections (`connect-src 'none'` in `PDFVault.html`, `connect-src 'self'` for loading `pdfvault.wasm` in `web/`).
- **Zero persistence**: No cookies, no `localStorage`, no `sessionStorage`, no IndexedDB, `Cache-Control: no-store`.
- **Memory hygiene**: Passwords are hidden by default, normalized with NFKC, and overwritten with zeros (`pv_secure_zero`) in WebAssembly linear memory after each operation. *Clear all* and the 5-minute idle wipe restart the worker so its memory is released. (JavaScript strings cannot be zeroed, so treat this as best-effort hygiene, not a guarantee.)
- **Cross-compatible**: `.pdf` (AES-256 R=6) files open in Preview.app on Mac, Acrobat, Chrome, Safari, Firefox, and Edge. `.pdfvault` (Argon2id + AES-256-GCM) files unlock in **PDFVault Web** and the offline **`PDFVault.html`**.
