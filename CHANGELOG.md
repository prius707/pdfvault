# Changelog

What changed, newest first. Dates are when it went live on https://pdf.prius.observer.
How to install or rebuild: see [INSTALL.md](INSTALL.md).

## 2027-01-02

### Added
- **Per-file unlock key files in Combine & Protect:** each encrypted file in the queue can now attach its own unlock key file, separate from the output's 2-step key file.
- **Permissions-only PDFs (empty open password):** Check, Combine & Protect, Sign & Edit, and Unlock now detect and open PDFs that only set print/copy limits without requiring a password.
- **Constant-time AES & GHASH:** replaced table-lookup AES and GHASH with a tableless bitsliced AES (2-block parallel) and branchless carryless-multiply GHASH, verified against NIST FIPS 197 and SP 800-38D vectors.
- **C fuzz harness, NIST crypto vector checks, unified test runner (`tools/run_all_tests.py`), and GitHub Actions CI.**

### Improved
- **Faster 2-step unlocks:** unlocking a keyfile-protected PDF or `.pdfvault` now tries the keyfile-derived key first instead of running Argon2id / Algorithm 2.B twice.
- **Sign & Edit undo:** typing text, changing font size, and arrow-key nudging now group cleanly into undo snapshots.
- **Lower peak RAM & cleaner worker memory:** temporary redaction and non-Latin text images are transferred zero-copy to the Web Worker, and the worker wipes cloned input buffers immediately after each job.
- **Stronger Black out (redaction):** flattening a redacted page now also drops document `/Info`, catalog XMP `/Metadata`, `/PieceInfo`, and `/Threads`.

### Fixed
- **Security & parser hardening:** fixed a signed integer overflow and allocation DoS in Flate predictor unfiltering (`/DecodeParms`), enforced the 1 MiB key file cap in `combine`, capped compressed edit image buffers, guarded non-finite edit coordinates, and blocked symlink escapes plus mismatched `--cert`/`--key` flags in `deploy/serve.py`.
- **Redacted rotated pages:** flattening a page whose parent `/Pages` node carried an inherited `/Rotate` or `/CropBox` now stays upright instead of double-rotating.
- **BIP-39 password meter:** 4+ word random passphrases starting with words like `Dragon` or `Master` are no longer penalized as a common password root.
- **Web UI & RAM hygiene:** allowed combining keyfile-only files, fixed double-submit and concurrent Check races, reset the Copy countdown label on **Clear all**, applied EXIF orientation to uploaded signature photos, wiped signature canvases and single-file output buffers, fixed WASM heap leaks on OOM, and prefixed Windows reserved download filenames (`CON`, `NUL`, etc.).

## Unreleased

### Fixed (security review)
- Combining or re-protecting a PDF / `.pdfvault` that used a key file now unlocks it with the password **and** the key file.
- Sign & Edit can open those 2-step files and keeps the key file when saving.
- `.pdfvault` files with huge Argon2 settings are rejected immediately, so a crafted file cannot freeze the tab.
- Download and zip names cannot contain folders or `..`.
- Very large PDFs, key files, page counts and edit lists are refused instead of exhausting memory.
- The local server decodes URL paths before the allow-list check.

## v1.0.0 — 2026-12-16

First tagged release. The offline `PDFVault.html` and `SHA256SUMS` are attached on the
[Releases page](https://github.com/prius707/pdfvault/releases).

### Added
- **INSTALL.md:** a step-by-step guide for using, checking, hosting and rebuilding PDFVault without help.
- **This changelog.**

## 2026-12-13

### Added
- Every drop area says which files it takes: `.pdf`, `.pdfvault`, `.jpg`, `.png`, `.webp`, `.gif`, `.bmp`, `.avif` (Check and Unlock take `.pdf` and `.pdfvault`).
- The signature picture button names its formats (`.png`, `.jpg`, `.webp`).

### Changed
- **Plain English everywhere.** Labels use everyday words ("Remove hidden details", "Require a strong password", "Time to guess it"). Hover over dotted-underlined text, or tab to it, to see the technical detail.
- Error messages are plain sentences; the original engine message is on hover.

### Fixed
- The password strength bar was always red.
- "High-quality printing" could be allowed while printing was blocked.
- Hover pop-ups on centred text appeared at the far left; they now sit under the text.

### Removed
- **The Windows `.exe` app.** PDFVault is now the website plus the offline `PDFVault.html`, which works on Windows too.

## 2026-12-12

### Added
- Upload pictures and combine PDFs and pictures into one PDF. Sign pictures directly.
- One-click **Combine** without a password, from the top tab and the Files bar.

### Fixed (security review)
- Extracting pages no longer carries removed pages along (links, bookmarks and form fields that point at them are cut).
- Protecting a single PDF keeps its form fields, bookmarks, layers and accessibility tags.
- A custom owner password is tied to the key file, so it can't skip the 2-step check.
- **Black out** really removes what's underneath (the page is rebuilt from an image).

## 2026-12-02

### Added
- First version: AES-256 PDF protection, the extra-strong `.pdfvault` format, combining, checking and unlocking PDFs, password generator, all running inside the browser.
- **Sign & Edit:** drawn, typed and picture signatures, text, dates, ✓ and ✗, white-out.
- New look; key files (2-step protection); removing risky content; adjustable `.pdfvault` strength; memory wipe on **Clear all** and after 5 idle minutes.
- Integrity checks: the page verifies its scripts and the engine's fingerprint before running.
- Live at https://pdf.prius.observer via GitHub Pages.
