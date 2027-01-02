---
description: PDFVault build, changelog, security, and release invariants.
---

# PDFVault Repository Rules

- **Changelog on every change:** Update `CHANGELOG.md` (in plain English, matching the existing dated section style) whenever you make code, security, UI, or build changes — before finishing your turn and before any commit/push to GitHub or GitHub Pages.
- **Never hand-edit generated artifacts:** Do not edit `docs/`, `PDFVault.html`, `SHA256SUMS`, SRI hashes in `web/index.html`, or `EXPECTED_WASM_SHA256` in `web/engine.js` by hand. Edit `src/` or `web/`, then rebuild with:
  - `python3 tools/build.py --zig "$ZIG" --all-tests` (when `src/` changed), or
  - `python3 tools/build.py --no-wasm --all-tests` (when only `web/` changed).
- **Sequential WASM PR merges:** Merge PRs that touch `src/` or release artifacts one at a time — rebase onto `main`, rebuild with `tools/build.py`, and pass `python3 tools/run_all_tests.py` + `sha256sum -c SHA256SUMS` before merging each PR.
- **Crypto & memory hygiene:**
  - Keep AES and GHASH in `src/crypto_portable.c` constant-time (no secret-indexed lookup tables or secret-dependent branches).
  - Wipe secret/plaintext buffers with `pv_secure_zero`, but hoist scratch wipes outside hot inner loops (such as Argon2id `fill_block`) so KDF performance does not regress.
  - Keep `web/pdfvault.wasm` imports restricted to `env.pv_host_random` only.
