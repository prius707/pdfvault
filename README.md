# PDFVault

Ultra-tiny, zero-dependency **PDF 2.0 AES-256 (R=6) & Argon2id Vault** protector, combiner, security auditor, and universal decryptor — available as both a **100% client-side WebAssembly web app** and a **187 KB portable Windows `.exe`**.

**Live Web App:** https://pdf.prius.observer/

> **Zero Uploads — 100% Local:** All PDF parsing, combining, AES-256 (R=6) encryption, Argon2id (64 MiB) `.pdfvault` encryption, decryption, and CSPRNG password generation execute strictly inside your browser's WebAssembly sandbox (`docs/pdfvault.wasm`, 146 KB). Zero bytes ever leave your device.

## Highlights
- **Sign & Edit PDFs Visually:** Draw vector signatures (mouse, trackpad, Apple Pencil/touch), type cursive/serif signatures, or upload signature images (with automatic white-background removal), plus add selectable text, one-click dates, checkmarks (`✓`), crosses (`✗`), and whiteout boxes — all rendered and stamped locally with zero uploads, keeping original PDF text sharp.
- **PDF 2.0 AES-256 (V=5, R=6, Algorithm 2.B)** with encrypted metadata — compatible with macOS Preview, Adobe Acrobat, Chrome, Safari, Firefox, and Edge.
- **Paranoid Vault Mode (`.pdfvault`)**: RFC 9106 **Argon2id (64 MiB RAM, 4 passes)** + **AES-256-GCM** tamper-evident authenticated container (cross-compatible between PDFVault Web and `PDFVault.exe`).
- **Multi-PDF Combiner**: Drag-and-drop reordering, page ranges (`1-3, 5, 7-end`, reversed `3-1`), batch mode, auto-bookmarks, metadata stripping, and SHA-256 stream deduplication.
- **Universal Decryptor & Security Auditor**: Inspect and unlock RC4-40/128, AES-128 (R=4), AES-256 (R=5 & R=6 incl. `/ObjStm`), and `.pdfvault` containers, with one-click upgrade to AES-256 R=6.
- **6 CSPRNG Password Presets** (hidden by default, 30s auto-clear clipboard, live AI/8× GPU crack-time meter): Post-Quantum 42-Char (~256 bits), Max PDF 127-Char (~790 bits), Clean Alphanumeric 32-Char (~187 bits), Vault Key 6×6 Blocks (~211 bits), 12-Word BIP-39 (~142 bits), and 8-Word BIP-39 (~98 bits).

## Ways to Use
1. **Browser (Mac, Windows, Linux, iOS):** Open https://pdf.prius.observer/
2. **Offline Single File (Mac/any OS):** Download `PDFVault.html` (266 KB, strict `connect-src 'none'` CSP) and double-click it locally.
3. **Windows Portable App:** Run `PDFVault.exe` (187 KB, pure C + Windows CNG `bcrypt.dll`, zero runtime dependencies).
4. **Self-Host on Your Local Domain:** See [`deploy/README.md`](deploy/README.md) for hardened Caddy, Nginx, and Python static server configs.
