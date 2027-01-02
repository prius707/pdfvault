#!/usr/bin/env python3
"""Run every PDFVault test suite, syntax check, checksum check, and native sanitizer check.

  python3 tools/run_all_tests.py [--zig PATH] [--skip-native]
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WASM_SRCS = [
    "crypto.c", "crypto_portable.c", "argon2.c", "vault.c",
    "password.c", "pdfcore.c", "inflate.c", "wasm_api.c",
]


def find_zig(explicit=None):
    if explicit:
        return explicit if os.path.isfile(explicit) else None
    env_zig = os.environ.get("ZIG")
    if env_zig and os.path.isfile(env_zig):
        return env_zig
    which_zig = shutil.which("zig")
    if which_zig:
        return which_zig
    home = os.path.expanduser("~")
    for cand in (
        os.path.join(home, ".local", "bin", "zig"),
        "/usr/local/bin/zig",
        "/opt/zig/zig",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def step(title, cmd):
    print(f"\n==> {title}")
    print("  $", " ".join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)


def verify_sha256sums():
    print("\n==> Verify SHA256SUMS")
    sums_path = os.path.join(ROOT, "SHA256SUMS")
    with open(sums_path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    if not lines:
        sys.exit("FAIL: SHA256SUMS is empty")
    for line in lines:
        expected, rel = line.split(None, 1)
        full = os.path.join(ROOT, rel)
        with open(full, "rb") as bf:
            actual = hashlib.sha256(bf.read()).hexdigest()
        if actual != expected:
            sys.exit(f"FAIL: {rel} sha256 mismatch (expected {expected}, got {actual})")
        print(f"  PASS  {rel}: OK")


def run_native_checks(zig):
    with tempfile.TemporaryDirectory() as td:
        print("\n==> Strict C warning check (-Werror)")
        for src in WASM_SRCS:
            cmd = [
                zig, "cc", "-target", "wasm32-wasi", "-std=c11", "-Os",
                "-Wall", "-Wextra", "-Wshadow", "-Wundef", "-Wnull-dereference",
                "-Wno-unused-parameter", "-Werror",
                "-c", os.path.join("src", src), "-o", os.path.join(td, src + ".o"),
            ]
            subprocess.run(cmd, check=True, cwd=ROOT)
        print(f"  PASS  all {len(WASM_SRCS)} C files compiled with 0 warnings")

        # Native UBSan + alignment check for pv_secure_zero
        bin_zero = os.path.join(td, "test_secure_zero")
        step(
            "Native UBSan: pv_secure_zero",
            [
                zig, "cc", "-O2", "-std=c11",
                "-fsanitize=undefined,alignment", "-fno-sanitize-recover=all",
                "src/crypto_portable.c", "tools/test_secure_zero.c", "-o", bin_zero,
            ],
        )
        subprocess.run([bin_zero], check=True, cwd=ROOT)

        # Native UBSan + alignment check for NIST AES / AES-GCM / Argon2id vectors
        bin_vec = os.path.join(td, "test_crypto_vectors")
        step(
            "Native UBSan: NIST AES / GCM / Argon2id vectors",
            [
                zig, "cc", "-O2", "-std=c11", "-Isrc",
                "-fsanitize=undefined,alignment", "-fno-sanitize-recover=all",
                "src/crypto.c", "src/crypto_portable.c", "src/argon2.c",
                "tools/test_crypto_vectors.c", "-o", bin_vec,
            ],
        )
        subprocess.run([bin_vec], check=True, cwd=ROOT)

        # Native ASan + UBSan standalone fuzz smoke run
        bin_fuzz = os.path.join(td, "fuzz_pdf")
        step(
            "Native ASan+UBSan: PDF/inflate/vault fuzz smoke corpus",
            [
                zig, "cc", "-O1", "-std=c11", "-DPV_FUZZ_STANDALONE", "-Isrc",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "src/crypto.c", "src/crypto_portable.c", "src/argon2.c", "src/vault.c",
                "src/pdfcore.c", "src/inflate.c", "tools/fuzz_pdf.c", "-lm", "-o", bin_fuzz,
            ],
        )
        subprocess.run([bin_fuzz], check=True, cwd=ROOT)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zig", default=None, help="path to zig executable (or set ZIG env var)")
    ap.add_argument("--skip-native", action="store_true", help="skip native C compiler/sanitizer checks")
    args = ap.parse_args()

    verify_sha256sums()

    step("JS syntax checks", ["node", "--check", "web/engine.js"])
    for js in ("web/worker.js", "web/app.js", "web/sign.js"):
        subprocess.run(["node", "--check", js], check=True, cwd=ROOT)
    print("  PASS  web/{engine,worker,app,sign}.js syntax OK")

    step("Python syntax checks", [sys.executable, "-m", "py_compile", "deploy/serve.py", "tools/build.py", "tools/run_all_tests.py"])
    step("Core WASM & integrity tests", ["node", "tools/test.mjs"])
    step("Security & edge-case tests", ["node", "tools/security_test.mjs"])
    step("PageBoxes JSON regression tests", ["node", "tools/test_page_boxes.mjs"])
    step("Worker RPC & crash-recovery tests", ["node", "tools/test_worker_rpc.mjs"])
    step("Local static server tests", [sys.executable, "-m", "unittest", "deploy/test_serve.py"])

    if not args.skip_native:
        zig = find_zig(args.zig)
        if zig:
            run_native_checks(zig)
        else:
            print("\n==> Native C checks skipped (zig not found; pass --zig PATH or set ZIG)")

    # Clean up python bytecode caches so working tree stays clean
    for cache_dir in ("deploy/__pycache__", "tools/__pycache__"):
        full = os.path.join(ROOT, cache_dir)
        if os.path.isdir(full):
            shutil.rmtree(full)

    print("\nALL PDFVAULT CHECKS PASSED.")


if __name__ == "__main__":
    main()
