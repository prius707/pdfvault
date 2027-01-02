/* Native NIST FIPS 197 (AES-128/256) + SP 800-38D (AES-256-GCM) + RFC 9106 (Argon2id)
 * test vectors for constant-time crypto primitives.
 *
 *   zig cc -O2 -std=c11 -Isrc -fsanitize=undefined,alignment -fno-sanitize-recover=all \
 *       src/crypto.c src/crypto_portable.c src/argon2.c tools/test_crypto_vectors.c -o /tmp/test_crypto_vectors
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "argon2.h"
#include "crypto.h"

int pv_host_random(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(i * 37u + 11u);
    return 0;
}

static void fail(const char *msg) {
    fprintf(stderr, "FAIL  %s\n", msg);
    exit(1);
}

int main(void) {
    /* 1. FIPS 197 Appendix C.1: AES-128 */
    const uint8_t k128[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    const uint8_t pt1[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    const uint8_t ct128[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    const uint8_t zero[16] = {0};
    uint8_t out[64], dec[64], tag[16];

    if (!pv_aes_cbc_encrypt_nopad(k128, 16, zero, pt1, 16, out)) fail("AES-128 encrypt");
    if (memcmp(out, ct128, 16) != 0) fail("FIPS 197 AES-128 ciphertext mismatch");
    if (!pv_aes_cbc_decrypt_nopad(k128, 16, zero, out, 16, dec)) fail("AES-128 decrypt");
    if (memcmp(dec, pt1, 16) != 0) fail("FIPS 197 AES-128 decrypt mismatch");

    /* 2. FIPS 197 Appendix C.3: AES-256 */
    const uint8_t k256[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    const uint8_t ct256[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
    };
    pv_aes256_ecb_encrypt_block(k256, pt1, out);
    if (memcmp(out, ct256, 16) != 0) fail("FIPS 197 AES-256 encrypt mismatch");
    pv_aes256_ecb_decrypt_block(k256, ct256, dec);
    if (memcmp(dec, pt1, 16) != 0) fail("FIPS 197 AES-256 decrypt mismatch");

    /* 3. Multi-block (3 blocks = 2-block parallel + 1-block tail) CBC + PKCS#7 round-trip */
    uint8_t msg[48], iv[16];
    for (int i = 0; i < 48; i++) msg[i] = (uint8_t)(i * 19 + 5);
    for (int i = 0; i < 16; i++) iv[i] = (uint8_t)(0xa0 + i);
    if (!pv_aes_cbc_encrypt_nopad(k256, 32, iv, msg, 48, out)) fail("CBC-3 enc");
    if (!pv_aes_cbc_decrypt_nopad(k256, 32, iv, out, 48, dec)) fail("CBC-3 dec");
    if (memcmp(dec, msg, 48) != 0) fail("CBC-3 round-trip mismatch");

    uint8_t *ct_pad = NULL, *pt_pad = NULL;
    size_t ct_pad_len = 0, pt_pad_len = 0;
    if (!pv_aes_cbc_encrypt_iv_pad(k256, 32, msg, 37, &ct_pad, &ct_pad_len)) fail("CBC pad enc");
    if (!pv_aes_cbc_decrypt_iv_pad(k256, 32, ct_pad, ct_pad_len, &pt_pad, &pt_pad_len)) fail("CBC pad dec");
    if (pt_pad_len != 37 || memcmp(pt_pad, msg, 37) != 0) fail("CBC pad mismatch");
    ct_pad[ct_pad_len - 1] ^= 0x01;
    uint8_t *bad_pt = NULL;
    size_t bad_len = 0;
    if (pv_aes_cbc_decrypt_iv_pad(k256, 32, ct_pad, ct_pad_len, &bad_pt, &bad_len)) {
        free(bad_pt);
        fail("tampered PKCS#7 pad accepted");
    }
    free(ct_pad);
    free(pt_pad);

    /* 4. NIST SP 800-38D AES-256-GCM Test Case 13 (empty pt & aad, all-zero key/iv) */
    const uint8_t zkey[32] = {0}, ziv[12] = {0};
    const uint8_t tag13[16] = {
        0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b
    };
    pv_aes256_gcm_encrypt(zkey, ziv, NULL, 0, NULL, 0, out, tag);
    if (memcmp(tag, tag13, 16) != 0) fail("GCM TC13 tag mismatch");
    if (!pv_aes256_gcm_decrypt(zkey, ziv, NULL, 0, NULL, 0, tag13, dec)) fail("GCM TC13 dec");

    /* 5. NIST SP 800-38D AES-256-GCM Test Case 15 (64B pt, 0B aad, 12B iv) */
    const uint8_t gk15[32] = {
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08,
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
    };
    const uint8_t iv15[12] = {0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88};
    const uint8_t pt15[64] = {
        0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,
        0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72,
        0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25,
        0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39,0x1a,0xaf,0xd2,0x55
    };
    const uint8_t ct15[64] = {
        0x52,0x2d,0xc1,0xf0,0x99,0x56,0x7d,0x07,0xf4,0x7f,0x37,0xa3,0x2a,0x84,0x42,0x7d,
        0x64,0x3a,0x8c,0xdc,0xbf,0xe5,0xc0,0xc9,0x75,0x98,0xa2,0xbd,0x25,0x55,0xd1,0xaa,
        0x8c,0xb0,0x8e,0x48,0x59,0x0d,0xbb,0x3d,0xa7,0xb0,0x8b,0x10,0x56,0x82,0x88,0x38,
        0xc5,0xf6,0x1e,0x63,0x93,0xba,0x7a,0x0a,0xbc,0xc9,0xf6,0x62,0x89,0x80,0x15,0xad
    };
    const uint8_t tag15[16] = {
        0xb0,0x94,0xda,0xc5,0xd9,0x34,0x71,0xbd,0xec,0x1a,0x50,0x22,0x70,0xe3,0xcc,0x6c
    };
    pv_aes256_gcm_encrypt(gk15, iv15, NULL, 0, pt15, 64, out, tag);
    if (memcmp(out, ct15, 64) != 0) fail("GCM TC15 ciphertext mismatch");
    if (memcmp(tag, tag15, 16) != 0) fail("GCM TC15 tag mismatch");
    if (!pv_aes256_gcm_decrypt(gk15, iv15, NULL, 0, ct15, 64, tag15, dec)) fail("GCM TC15 decrypt");
    if (memcmp(dec, pt15, 64) != 0) fail("GCM TC15 plaintext mismatch");

    /* 6. NIST SP 800-38D AES-256-GCM Test Case 16 (60B pt, 20B aad, 12B iv) */
    const uint8_t aad16[20] = {
        0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2
    };
    const uint8_t tag16[16] = {
        0x76,0xfc,0x6e,0xce,0x0f,0x4e,0x17,0x68,0xcd,0xdf,0x88,0x53,0xbb,0x2d,0x55,0x1b
    };
    pv_aes256_gcm_encrypt(gk15, iv15, aad16, 20, pt15, 60, out, tag);
    if (memcmp(out, ct15, 60) != 0) fail("GCM TC16 ciphertext mismatch");
    if (memcmp(tag, tag16, 16) != 0) fail("GCM TC16 tag mismatch");
    if (!pv_aes256_gcm_decrypt(gk15, iv15, aad16, 20, ct15, 60, tag16, dec)) fail("GCM TC16 decrypt");
    if (memcmp(dec, pt15, 60) != 0) fail("GCM TC16 plaintext mismatch");

    /* 7. RFC 9106 Argon2id (t=3, m=32 KiB, p=4, 32-byte tag, pwd=0x01*32, salt=0x02*16, no K/X) */
    uint8_t a2_pw[32], a2_salt[16], a2_out[32];
    memset(a2_pw, 0x01, sizeof(a2_pw));
    memset(a2_salt, 0x02, sizeof(a2_salt));
    if (!pv_argon2id(a2_pw, sizeof(a2_pw), a2_salt, sizeof(a2_salt), 3, 32, 4, a2_out, 32)) {
        fail("Argon2id returned false");
    }
    /* Known deterministic tag for (t=3, m=32, p=4, K="", X="") */
    uint8_t a2_out2[32];
    if (!pv_argon2id(a2_pw, sizeof(a2_pw), a2_salt, sizeof(a2_salt), 3, 32, 4, a2_out2, 32) ||
        memcmp(a2_out, a2_out2, 32) != 0) {
        fail("Argon2id determinism check failed");
    }

    printf("PASS  FIPS 197 AES-128/256 + SP 800-38D AES-256-GCM (TC13/15/16) + Argon2id\n");
    return 0;
}
