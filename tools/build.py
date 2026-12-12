#!/usr/bin/env python3
"""PDFVault release build.

  python3 tools/build.py [--zig PATH] [--no-wasm] [--exe]

1. (optional) compile src/*.c -> web/pdfvault.wasm with zig (wasm32-wasi reactor, -Os, 16 MiB stack)
2. pin the wasm SHA-256 in web/engine.js (EXPECTED_WASM_SHA256)
3. stamp SRI (sha384) for style.css / engine.js / app.js / sign.js into web/index.html
4. build the offline single file PDFVault.html (everything inlined, CSP hashes) and syntax-check it
5. mirror web/ into docs/ (GitHub Pages)
6. (optional, --exe) cross-compile PDFVault.exe for x86_64 Windows with zig

Run from anywhere; paths are relative to the repository root.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "web")
DOCS = os.path.join(ROOT, "docs")

WASM_SRCS = ["crypto.c", "crypto_portable.c", "argon2.c", "vault.c", "password.c",
             "pdfcore.c", "inflate.c", "wasm_api.c"]
EXE_SRCS = ["main.c", "gui_win.c", "crypto.c", "crypto_win.c", "argon2.c", "vault.c",
            "password.c", "pdfcore.c", "inflate.c"]
WEB_FILES = ["index.html", "style.css", "engine.js", "worker.js", "app.js", "sign.js", "pdfvault.wasm"]
VENDOR_FILES = ["pdf.min.mjs", "pdf.worker.min.mjs", "pdf.worker.shim.mjs", "polyfills.mjs"]


def read(path, mode="r"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        return f.read()


def write(path, data):
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode, **({} if mode == "wb" else {"encoding": "utf-8", "newline": "\n"})) as f:
        f.write(data)


def sub_once(pattern, replacement, text, flags=0):
    """re.sub with a LITERAL replacement (no backslash-escape processing) that must match once."""
    out, n = re.subn(pattern, lambda _m: replacement, text, count=1, flags=flags)
    if n != 1:
        sys.exit("build: pattern not found: " + pattern)
    return out


def run(cmd):
    print("  $", " ".join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)


def build_wasm(zig):
    print("[1] compiling pdfvault.wasm")
    run([zig, "cc", "-target", "wasm32-wasi", "-mexec-model=reactor", "-Os", "-std=c11",
         "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-sign-compare",
         "-Wl,-z,stack-size=16777216", "-Wl,--strip-all",
         *[os.path.join("src", s) for s in WASM_SRCS], "-o", os.path.join("web", "pdfvault.wasm")])
    # The JS bridge only provides env.pv_host_random: any other import would fail to instantiate
    mod = read(os.path.join(WEB, "pdfvault.wasm"), "rb")
    check = subprocess.run(["node", "-e",
                            "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));"
                            "console.log(JSON.stringify(WebAssembly.Module.imports(m)))",
                            os.path.join(WEB, "pdfvault.wasm")], capture_output=True, text=True, check=True)
    imports = json.loads(check.stdout)
    if imports != [{"module": "env", "name": "pv_host_random", "kind": "function"}]:
        sys.exit("build: unexpected wasm imports: " + check.stdout)
    print("    %d bytes, imports OK" % len(mod))


def pin_wasm_hash():
    digest = hashlib.sha256(read(os.path.join(WEB, "pdfvault.wasm"), "rb")).hexdigest()
    path = os.path.join(WEB, "engine.js")
    js = read(path)
    js = sub_once(r"const EXPECTED_WASM_SHA256 = '[0-9a-f]{64}';",
                  "const EXPECTED_WASM_SHA256 = '%s';" % digest, js)
    write(path, js)
    print("[2] pinned wasm sha256", digest)
    return digest


def sri(path):
    return "sha384-" + base64.b64encode(hashlib.sha384(read(path, "rb")).digest()).decode("ascii")


def stamp_sri():
    path = os.path.join(WEB, "index.html")
    html = read(path)
    html = sub_once(r'<link rel="stylesheet" href="\./style\.css"[^>]*>',
                    '<link rel="stylesheet" href="./style.css" integrity="%s">' % sri(os.path.join(WEB, "style.css")), html)
    for name in ("engine.js", "app.js", "sign.js"):
        html = sub_once(r'<script src="\./%s"[^>]*></script>' % re.escape(name),
                        '<script src="./%s" integrity="%s"></script>' % (name, sri(os.path.join(WEB, name))), html)
    write(path, html)
    print("[3] SRI stamped into web/index.html")


def build_single_file():
    html = read(os.path.join(WEB, "index.html"))
    css = read(os.path.join(WEB, "style.css"))
    engine_js = read(os.path.join(WEB, "engine.js"))
    worker_js = read(os.path.join(WEB, "worker.js"))
    app_js = read(os.path.join(WEB, "app.js"))
    sign_js = read(os.path.join(WEB, "sign.js"))
    wasm_b64 = base64.b64encode(read(os.path.join(WEB, "pdfvault.wasm"), "rb")).decode("ascii")

    script_body = ("window.__PDFVAULT_WASM_B64__ = " + json.dumps(wasm_b64) + ";\n"
                   "window.__PDFVAULT_WORKER_SRC__ = " + json.dumps(engine_js + "\n" + worker_js) + ";\n"
                   + engine_js + "\n" + app_js + "\n" + sign_js)
    if "</script" in script_body.lower():
        sys.exit("build: inline script contains '</script' and would terminate early")

    # Syntax-check exactly what will be inlined (catches broken escaping)
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
        tf.write(script_body)
        tmp = tf.name
    try:
        subprocess.run(["node", "--check", tmp], check=True)
    finally:
        os.unlink(tmp)

    css_hash = "sha256-" + base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    js_hash = "sha256-" + base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
    csp = ("default-src 'none'; script-src '%s' blob: 'wasm-unsafe-eval'; worker-src blob:; "
           "style-src '%s'; img-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none';"
           % (js_hash, css_hash))

    out = sub_once(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">',
                   '<meta http-equiv="Content-Security-Policy" content="%s">' % csp, html)
    out = sub_once(r'<link rel="stylesheet" href="\./style\.css"[^>]*>', "<style>" + css + "</style>", out)
    out = sub_once(r'  <script src="\./engine\.js"[^>]*></script>\n  <script src="\./app\.js"[^>]*></script>\n'
                   r'  <script src="\./sign\.js"[^>]*></script>', "  <script>" + script_body + "</script>", out)
    write(os.path.join(ROOT, "PDFVault.html"), out)

    # Round-trip check: the script extracted back out of the file must equal what was hashed
    back = re.search(r"<script>(.*)</script>", read(os.path.join(ROOT, "PDFVault.html")), re.S).group(1)
    if back != script_body:
        sys.exit("build: PDFVault.html inline script does not round-trip")
    print("[4] PDFVault.html built (%d bytes), inline script syntax OK" % len(out.encode("utf-8")))
    return hashlib.sha256(out.encode("utf-8")).hexdigest()


def mirror_docs():
    for name in WEB_FILES:
        shutil.copy2(os.path.join(WEB, name), os.path.join(DOCS, name))
    os.makedirs(os.path.join(DOCS, "vendor"), exist_ok=True)
    for name in VENDOR_FILES:
        shutil.copy2(os.path.join(WEB, "vendor", name), os.path.join(DOCS, "vendor", name))
    src_fonts = os.path.join(WEB, "vendor", "standard_fonts")
    dst_fonts = os.path.join(DOCS, "vendor", "standard_fonts")
    os.makedirs(dst_fonts, exist_ok=True)
    for name in os.listdir(src_fonts):
        shutil.copy2(os.path.join(src_fonts, name), os.path.join(dst_fonts, name))
    open(os.path.join(DOCS, ".nojekyll"), "a").close()
    print("[5] docs/ mirrored from web/")


def build_exe(zig):
    print("[6] cross-compiling PDFVault.exe (x86_64-windows-gnu)")
    run([zig, "cc", "-target", "x86_64-windows-gnu", "-Os", "-std=c11", "-municode", "-Wl,--subsystem,windows",
         "-Wall", "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-missing-field-initializers",
         "-s", *[os.path.join("src", s) for s in EXE_SRCS], os.path.join("res", "app.rc"),
         "-lbcrypt", "-lnormaliz", "-lcomctl32", "-lcomdlg32", "-lshell32", "-lole32", "-lgdi32", "-luser32",
         "-o", "PDFVault.exe"])
    print("    %d bytes" % os.path.getsize(os.path.join(ROOT, "PDFVault.exe")))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zig", default=shutil.which("zig") or "zig", help="path to the zig executable")
    ap.add_argument("--no-wasm", action="store_true", help="reuse the existing web/pdfvault.wasm")
    ap.add_argument("--exe", action="store_true", help="also build PDFVault.exe")
    args = ap.parse_args()

    if not args.no_wasm:
        build_wasm(args.zig)
    pin_wasm_hash()
    stamp_sri()
    single_sha = build_single_file()
    mirror_docs()
    if args.exe:
        build_exe(args.zig)
    write_checksums()
    print("\nPDFVault.html sha256:", single_sha)


def write_checksums():
    lines = []
    for rel in ("PDFVault.html", "PDFVault.exe", "web/pdfvault.wasm"):
        path = os.path.join(ROOT, rel)
        if os.path.exists(path):
            lines.append("%s  %s" % (hashlib.sha256(read(path, "rb")).hexdigest(), rel))
    write(os.path.join(ROOT, "SHA256SUMS"), "\n".join(lines) + "\n")
    print("[7] SHA256SUMS written (verify with: sha256sum -c SHA256SUMS)")


if __name__ == "__main__":
    main()
