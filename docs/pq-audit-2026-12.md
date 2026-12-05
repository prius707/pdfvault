# PDFVault post-quantum audit (December 2026)

Line numbers refer to commit `f61eeb7`, before this audit's comments were added.

## Bottom line
- New protected files already use strong symmetric encryption (AES-256), which is considered safe against quantum computers when the password is long and random.
- PDFVault has no public-key encryption of its own, so there is nothing in the file formats to swap for ML-KEM or ML-DSA.
- MD5, RC4 and AES-128 remain only because the PDF standard requires them (see the table).
- The public-key items are website certificates, optional self-hosting certificates and signatures on some Git commits.
- This audit changed comments and documentation only. No algorithm, file format or built file changed.

## 1. Inventory

Long-lived secrets come first: an encrypted file copied today can be attacked years later.

| Where | Algorithm | What it protects | Verdict | PQ replacement / next step |
|---|---|---|---|---|
| `src/crypto.c:341-396`, `src/pdfcore.c:771` | RC4-40/128 | Reading old protected PDFs | keep + documented | Re-save as `.pdfvault` or AES-256 R=6 |
| `src/pdfcore.c:767,1277,2235` | AES-128 (move to AES-256) | Reading old protected PDFs; `2235` is only a label | keep + documented | Re-save with AES-256 |
| `src/crypto.c:262-290` | 1 round of SHA-256 (R=5) | Password check on old AES-256 PDFs | keep + documented | Re-save as R=6 or `.pdfvault` |
| `src/crypto.c:97-165` | Algorithm 2.B (SHA-256/384/512; AES-128 at `132`) | Passwords of **new and existing** AES-256 R=6 PDFs | keep + documented | Fixed by ISO 32000-2. Use long random passwords |
| `src/pdfcore.c:1407,1428,2063` | AES-256-CBC (R=6) | Contents of new protected PDFs | no action | Already quantum-resistant. No tamper detection (format limit) |
| `src/vault.c:62-63,117-118` | Argon2id + AES-256-GCM | `.pdfvault` files | no action | Best choice for long-lived secrets |
| `src/wasm_api.c:211,231` | SHA-256 | Keyfile + password combination | no action | None needed |
| `src/pdfcore.c:1658` | SHA-256 | Removing duplicate data when combining | no action | None needed |
| `src/crypto_portable.c:16-33`, `src/crypto_win.c:53`, `docs/engine.js:16` | System random generators | Keys, salts, passwords | no action | None needed |
| `docs/engine.js:8,85` | SHA-256 pin | Integrity of `pdfvault.wasm` | no action | SHA-384 if strict CNSA 2.0 is ever required |
| `docs/index.html:10,479-481` | SHA-384 (SRI) | Integrity of page scripts and style | no action | None needed |
| `PDFVault.html:6` | SHA-256 (content security policy) | Integrity of the offline page's script and style | no action | None needed |
| `docs/vendor/pdf.worker.min.mjs` (pdf.js 6.5.438) | Includes MD5, RC4, AES-128 | Third-party PDF reading code; PDFVault hands it already-unlocked files | keep + documented | Follow pdf.js releases |
| `deploy/serve.py:133-135` | TLS 1.2 minimum, TLS 1.3 allowed | Optional self-hosted server | keep + documented | Hybrid X25519MLKEM768 with OpenSSL 3.5+ |
| `deploy/nginx.conf:11` | TLS 1.2 and 1.3 | Optional self-hosted server | keep + documented | Same |
| `deploy/nginx.conf:9-10`, `deploy/serve.py:14` | Certificate and key paths (type set by you; no key files in the repo) | Server identity | keep + documented | ML-DSA certificates: wait for browsers and certificate tools |
| `deploy/README.md:25,34` | `mkcert`: RSA 2048 server key (below 3072), RSA 3072 local root; P-256 with `-ecdsa` | Local server identity | wait for library | Interim: own RSA 3072 or P-384 key via `mkcert -csr` |
| `deploy/Caddyfile:10` | `tls internal`: P-256 (below P-384) | Local server identity | wait for library | ML-DSA certificates |
| `PDFVault.exe` | No code signature | Proof of who built the Windows program | keep + documented | Owner decision (see below) |

### Old cleanup: MD5 and SHA-1
- MD5: `src/crypto.c:321,328,350,384,386,422`, implemented in `src/crypto_portable.c:242` and `src/crypto_win.c:98`. Used to open PDF revisions R=2 to R=4. Never used to protect new files.
- SHA-1: none found in PDFVault's own code.

### Looked for and not found
- No SSH, JWT, OAuth, API signing, JWKS, certificate or key files, and no secret-looking strings in a pattern search of the Git history (vendored files and `PDFVault.html` excluded).
- No CI workflows or release signing of our own (GitHub's automatic Pages deployment only). No package manifests or lockfiles.
- No TLS client code: the app only loads its own files from the same site.
- **`docs/sign.js` does no cryptographic signing.** "Sign & Edit" stamps pictures and text onto a page. The result does not prove who signed it or detect later changes.
- Git commits: the two GitHub web commits (`ea0c2e3`, `e56c667`) carry RSA-4096 / SHA-256 signatures. The other four commits on `main` are unsigned.

## 2. TLS 1.3 with hybrid post-quantum key exchange
- Live site (checked 5 December 2026 from outside): accepts TLS 1.3 with X25519MLKEM768. It also still accepts classic X25519 and TLS 1.2.
- Self-hosting: Caddy 2.10+ (built with Go 1.24+), or Nginx / Python on OpenSSL 3.5+ (use 3.5.6+). Browsers must support it too.
- TLS 1.3 was not made mandatory in `serve.py`: Pythons built on older TLS libraries (such as the one bundled with some macOS versions) may not support it.

## 3 and 4. Certificates and signing keys
- Nothing private is stored in the repository.
- Key exchange target: ML-KEM (today as the X25519MLKEM768 hybrid). **Available now** with the versions above.
- Signature target: ML-DSA, for certificates and code signing. **Wait** for browsers, certificate authorities and signing services.
- `PDFVault.exe` is unsigned. Signing it today would use a classical algorithm; it still helps users now, and can be redone with ML-DSA later. Publishing a SHA-384 checksum with each release is a free interim step.

## 5. Dependencies
- Nothing was upgraded: there are no package dependencies, and the only vendored library (pdf.js 6.5.438) does not handle our network security or our encryption.
- Server software versions to keep current are listed in section 2.
- The committed `.wasm` and `.exe` were not rebuilt. The repository has no build script or tests, so a rebuild could not be proven identical.

## 6. What cannot be upgraded now, with one mitigation each

| Item | Mitigation |
|---|---|
| Old RC4 / AES-128 / R=5 files you still keep | Re-save the sensitive ones first as `.pdfvault`, then delete old copies. Copies already shared stay weak; change any secrets inside them that can be changed |
| R=6 password hashing is much cheaper to guess than Argon2id | For long-lived secrets use `.pdfvault` and a long random password (42-character preset or 12 words) |
| MD5 / RC4 / AES-128 read code | Keep it clearly marked as read-only (done in this change) |
| Website certificate (GitHub Pages, RSA 2048) | Managed and renewed by GitHub; wait for post-quantum certificates |
| Local `mkcert` / Caddy certificates | Keep private to your network; use a stronger interim key where the tool allows |
| Unsigned `PDFVault.exe` | Publish a SHA-384 checksum with each release |

## Outside this repository
- GitHub Pages TLS for `pdf.prius.observer`: server certificate RSA 2048 (below 3072), issuer RSA 2048, roots above it RSA 4096. A default test connection chose AES-128-GCM (move to AES-256); AES-256-GCM also worked when the test asked for it, but the preference is GitHub's setting.
- DNS, domain registrar and GitHub account sign-in (SSH keys, passkeys, tokens) were not audited.
