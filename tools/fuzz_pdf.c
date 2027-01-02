/* Fuzzing harness for PDFVault C parser, inflate/predictor, vault, and combiner.
 *
 * LibFuzzer build (with clang):
 *   clang -O1 -g -fsanitize=fuzzer,address,undefined -Isrc \
 *     src/crypto.c src/crypto_portable.c src/argon2.c src/vault.c \
 *     src/pdfcore.c src/inflate.c tools/fuzz_pdf.c -lm -o /tmp/fuzz_pdf
 *
 * Standalone smoke-fuzz build (works with zig cc, zero extra deps):
 *   zig cc -O1 -std=c11 -DPV_FUZZ_STANDALONE -fsanitize=address,undefined \
 *     -fno-sanitize-recover=all -Isrc \
 *     src/crypto.c src/crypto_portable.c src/argon2.c src/vault.c \
 *     src/pdfcore.c src/inflate.c tools/fuzz_pdf.c -lm -o /tmp/fuzz_pdf
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "crypto.h"
#include "inflate.h"
#include "pdfcore.h"
#include "vault.h"

/* Deterministic PRNG stub for fuzzing (never used in production WASM). */
static uint64_t g_fuzz_rng = 0x9e3779b97f4a7c15ULL;
int pv_host_random(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        g_fuzz_rng ^= g_fuzz_rng >> 12;
        g_fuzz_rng ^= g_fuzz_rng << 25;
        g_fuzz_rng ^= g_fuzz_rng >> 27;
        out[i] = (uint8_t)((g_fuzz_rng * 0x2545F4914F6CDD1DULL) >> 56);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 262144) return 0;

    char err[256];

    /* 1. Vault header parser / DoS rejection (only run decrypt if header is rejected or tiny) */
    if (pv_is_vault_file(data, size)) {
        pv_vault_report vr;
        (void)pv_vault_inspect(data, size, NULL, &vr, err, sizeof(err));
    }

    /* 2. PDF inspect + pageBoxes + decrypt */
    pv_inspect_report rep;
    if (pv_inspect_pdf(data, size, NULL, &rep, err, sizeof(err))) {
        pv_page_box *boxes = NULL;
        size_t nboxes = 0;
        if (pv_get_page_boxes(data, size, "", &boxes, &nboxes, err, sizeof(err))) {
            free(boxes);
        }
        uint8_t *dec = NULL;
        size_t dec_len = 0;
        const char *role = NULL;
        if (pv_decrypt_pdf(data, size, "", &dec, &dec_len, &role, err, sizeof(err))) {
            free(dec);
        }
        /* Exercise combine/sanitize path on small parseable PDFs */
        if (size <= 16384 && (!rep.encrypted || rep.open_without_password)) {
            pv_pdf_input in = { data, size, "fuzz.pdf", "", "", NULL };
            pv_protect_opts opts;
            memset(&opts, 0, sizeof(opts));
            opts.strip_metadata = true;
            opts.sanitize_active_content = true;
            opts.deduplicate_streams = true;
            opts.allow_unencrypted = true;
            pv_combine_result cres;
            if (pv_combine_and_encrypt(&in, 1, &opts, &cres, err, sizeof(err))) {
                free(cres.bytes);
            }
        }
    }

    /* 3. Inflate + predictor unfilter with fuzz-controlled parameters */
    uint8_t *inf = NULL;
    size_t inf_len = 0;
    if (pv_zlib_decompress(data, size, &inf, &inf_len)) {
        free(inf);
    }
    if (size >= 8) {
        int pred = (int)(data[0] % 20);
        int cols = (int)((uint32_t)data[1] | ((uint32_t)data[2] << 8) | ((uint32_t)data[3] << 16));
        int colors = (int)(data[4] % 32);
        int bpc = (int)(data[5] % 24);
        uint8_t *unp = NULL;
        size_t unp_len = 0;
        if (pv_unpredict(data + 6, size - 6, pred, cols, colors, bpc, &unp, &unp_len)) {
            free(unp);
        }
    }
    return 0;
}

#ifdef PV_FUZZ_STANDALONE
static uint32_t xorshift32(uint32_t *s) {
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

int main(void) {
    static const char MINI_PDF[] =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n"
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate 90 >>\nendobj\n"
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n"
        "4 0 obj\n<< /Length 22 >>\nstream\nBT (Hello fuzz) Tj ET\n\nendstream\nendobj\n"
        "xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n0000000112 00000 n \n"
        "0000000180 00000 n \n0000000264 00000 n \n"
        "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n340\n%%EOF\n";

    static const uint8_t HOSTILE_VAULT[82] = {
        'P','D','F','V','L','T','0','1', 1, 1,
        0x00,0x00,0x08,0x00, 0x40,0x00,0x00,0x00, 0x10,0x00,0x00,0x00
    };

    static const uint8_t BAD_ZLIB[] = { 0x78, 0x9c, 0xed, 0xc1, 0x01, 0x0d, 0x00, 0x00, 0x00, 0xc2, 0xa0, 0xf7 };

    const uint8_t *seeds[] = {
        (const uint8_t *)MINI_PDF,
        HOSTILE_VAULT,
        BAD_ZLIB
    };
    const size_t seed_lens[] = {
        sizeof(MINI_PDF) - 1,
        sizeof(HOSTILE_VAULT),
        sizeof(BAD_ZLIB)
    };

    /* Run clean seeds */
    for (size_t s = 0; s < 3; s++) {
        LLVMFuzzerTestOneInput(seeds[s], seed_lens[s]);
    }

    /* Run 400 deterministic mutations across seeds + random byte buffers */
    uint32_t rng = 0x20261202u;
    uint8_t buf[1024];
    for (int iter = 0; iter < 400; iter++) {
        size_t len;
        if (iter % 4 == 0) {
            len = (size_t)(xorshift32(&rng) % 512) + 1;
            for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)xorshift32(&rng);
        } else {
            size_t si = (size_t)(iter % 3);
            len = seed_lens[si];
            if (len > sizeof(buf)) len = sizeof(buf);
            memcpy(buf, seeds[si], len);
            int flips = (int)(xorshift32(&rng) % 8) + 1;
            for (int f = 0; f < flips; f++) {
                size_t pos = xorshift32(&rng) % len;
                buf[pos] ^= (uint8_t)(1u << (xorshift32(&rng) % 8));
            }
            if ((xorshift32(&rng) & 3u) == 0 && len > 4) {
                len = (size_t)(xorshift32(&rng) % len) + 1;
            }
        }
        LLVMFuzzerTestOneInput(buf, len);
    }

    printf("PASS  fuzz_pdf standalone corpus + 400 mutations (0 crashes/sanitizers)\n");
    return 0;
}
#endif
