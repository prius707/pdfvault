# PDFVault

Small, zero-dependency **PDF 2.0 AES-256 (R=6) & Argon2id Vault** protector, combiner, signer, security auditor, and universal decryptor — available as a **100% client-side WebAssembly web app** and an **offline single HTML file**.

**Live Web App:** https://pdf.prius.observer/

**New here or reinstalling?** Read [INSTALL.md](INSTALL.md) (step by step, no experience needed). What changed: [CHANGELOG.md](CHANGELOG.md). Offline download: [latest release](https://github.com/prius707/pdfvault/releases/latest).

> **Zero Uploads — 100% Local:** All PDF parsing, combining, AES-256 (R=6) encryption, Argon2id `.pdfvault` encryption, decryption, signing, redaction, and CSPRNG password generation run inside your browser's WebAssembly sandbox (`web/pdfvault.wasm`, 181 KB). No bytes leave your device.

## Highlights
- **Plain English:** every screen uses everyday words; hover over any dotted-underlined text (or tab to it) to see the technical detail.
- **PDF 2.0 AES-256 (V=5, R=6, Algorithm 2.B)** with encrypted metadata — opens in macOS Preview, Adobe Acrobat, Chrome, Safari, Firefox, and Edge.
- **Faithful protection:** protecting a single PDF keeps its fillable form fields, bookmarks, page labels, named links, layers (hidden layers stay hidden), language and accessibility tags.
- **Paranoid Vault Mode (`.pdfvault`):** RFC 9106 **Argon2id (64–256 MiB, 4–8 passes)** + **AES-256-GCM** authenticated container (unlock it in the web app or the offline `PDFVault.html`).
- **Keyfile 2FA:** mix any file (or a generated 256-bit `.key`) with your password. A custom owner password is bound to the keyfile too, so it can't bypass the 2FA.
- **Combiner:** reorder, page ranges (`1-3, 5, 7-end`, reversed `3-1`), per-file bookmarks (original bookmarks nested underneath), merged form fields and layers, metadata stripping, SHA-256 stream deduplication. **Extracting pages never carries the removed pages along** (links, bookmarks and form fields that point at removed pages are cut).
- **"Keep them separate"** batch mode downloads one `.zip`.
- **Sign & Edit:** draw / type / upload signatures, add text, dates, ✓ and ✗. Text in any script works: characters outside Western European are stamped as a crisp image. **Saving a password-protected file keeps it protected with the same password** (or re-wraps it in its `.pdfvault`).
- **Black out (secure redaction):** everything under a black-out box is permanently removed — the page is rebuilt from a rendered image, and orphaned original content, form values and the tagged-structure tree are dropped from the file. **White-out** is a visual overlay only (the text underneath stays in the PDF) and says so.
- **Universal Decryptor & Auditor:** inspect and unlock RC4-40/128, AES-128 (R=4), AES-256 (R=5 & R=6 incl. `/ObjStm`) and `.pdfvault`.
- **6 CSPRNG password presets** (hidden by default; you must Copy or Show a generated password before protecting, so you can't lock yourself out), 30 s auto-clearing clipboard, and an honest crack-time meter (8-GPU rig: ~1,000,000 guesses/s vs AES-256 R=6, ~5,000 guesses/s vs Argon2id 64 MiB).
- **Permissions** default to *allowed*: they are honor-system flags that viewers may enforce but anyone with the open password can remove. The open password is the real protection.
- **Session hygiene:** idle auto-wipe after 5 minutes (with a 60 s on-screen countdown), one-click *Clear all* that restarts the WebAssembly worker, and automatic worker recycling after crashes or very large jobs.

## Ways to Use
1. **Browser (Mac, Windows, Linux, iOS):** open https://pdf.prius.observer/
2. **Offline single file (any OS):** download `PDFVault.html` from the [latest release](https://github.com/prius707/pdfvault/releases/latest) (~440 KB, strict `connect-src 'none'` CSP) and double-click it. Everything works offline except page previews in Sign & Edit and Black out, which need the page renderer (pdf.js) that ships with the hosted app.
3. **Self-host on your own domain:** see [`deploy/README.md`](deploy/README.md) for hardened Caddy, Nginx, and Python static-server configs.

## Verify what you run
`SHA256SUMS` lists the SHA-256 of `PDFVault.html` and `web/pdfvault.wasm` for each release:

```bash
sha256sum -c SHA256SUMS
```

The web app also verifies the WebAssembly engine's SHA-256 before running it (footer → *Security details*).

**Trust model:** the Content-Security-Policy, Subresource Integrity hashes and the pinned WebAssembly hash are delivered from the same place as the code, so they protect against corruption — not against someone who controls the hosting (the GitHub account or the domain). For the most sensitive documents, download `PDFVault.html` once, check it against `SHA256SUMS`, and use that local copy.

## Building
Everything is built with [Zig](https://ziglang.org/) (bundled clang + LLD + wasi-libc):

```bash
python3 tools/build.py --zig /path/to/zig
```

This compiles `web/pdfvault.wasm` (wasm32-wasi reactor, `-Os`, 16 MiB stack), pins its SHA-256 in `web/engine.js`, stamps Subresource Integrity hashes into `web/index.html`, builds and syntax-checks the offline `PDFVault.html`, mirrors `web/` into `docs/` (GitHub Pages), and writes `SHA256SUMS`. Use `--no-wasm` to rebuild the web bundle without recompiling the engine.
