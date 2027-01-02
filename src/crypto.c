#include <stdlib.h>
#include <string.h>
#include "crypto.h"

static const uint8_t ZERO_IV[16] = {0};

static const uint8_t PDF_PADDING[32] = {
    0x28,0xBF,0x4E,0x5E,0x4E,0x75,0x8A,0x41,0x64,0x00,0x4E,0x56,0xFF,0xFA,0x01,0x08,
    0x2E,0x2E,0x00,0xB6,0xD0,0x68,0x3E,0x80,0x2F,0x0C,0xA9,0xFE,0x64,0x53,0x69,0x7A
};

/* LEGACY, READ-ONLY (post-quantum audit 2026-12, docs/pq-audit-2026-12.md).
 * RC4 is broken. It is kept only so old password-protected PDFs can still be
 * opened. Never call it from any code that writes or protects a file. */
void pv_rc4(const uint8_t *key, size_t key_len, const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t S[256];
    for (int i = 0; i < 256; i++) S[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = (uint8_t)(j + S[i] + key[i % key_len]);
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
    }
    uint8_t a = 0, b = 0;
    for (size_t k = 0; k < len; k++) {
        a = (uint8_t)(a + 1);
        b = (uint8_t)(b + S[a]);
        uint8_t t = S[a]; S[a] = S[b]; S[b] = t;
        out[k] = in[k] ^ S[(uint8_t)(S[a] + S[b])];
    }
    pv_secure_zero(S, sizeof(S));
}

bool pv_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

bool pv_aes_cbc_encrypt_iv_pad(const uint8_t *key, size_t key_len,
                               const uint8_t *plain, size_t plain_len,
                               uint8_t **out, size_t *out_len) {
    size_t pad = 16 - (plain_len % 16);
    size_t ct_body_len = plain_len + pad;
    uint8_t *padded = (uint8_t *)malloc(ct_body_len);
    uint8_t *res = (uint8_t *)malloc(16 + ct_body_len);
    if (!padded || !res) { free(padded); free(res); return false; }

    if (plain_len > 0) memcpy(padded, plain, plain_len);
    memset(padded + plain_len, (int)pad, pad);

    if (!pv_random_bytes(res, 16) ||
        !pv_aes_cbc_encrypt_nopad(key, key_len, res, padded, ct_body_len, res + 16)) {
        pv_secure_zero(padded, ct_body_len);
        free(padded);
        free(res);
        return false;
    }
    pv_secure_zero(padded, ct_body_len);
    free(padded);
    *out = res;
    *out_len = 16 + ct_body_len;
    return true;
}

bool pv_aes_cbc_decrypt_iv_pad(const uint8_t *key, size_t key_len,
                               const uint8_t *ct, size_t ct_len,
                               uint8_t **out, size_t *out_len) {
    if (ct_len < 32 || ((ct_len - 16) % 16) != 0) return false;
    size_t body_len = ct_len - 16;
    uint8_t *plain = (uint8_t *)malloc(body_len);
    if (!plain) return false;

    if (!pv_aes_cbc_decrypt_nopad(key, key_len, ct, ct + 16, body_len, plain)) {
        free(plain);
        return false;
    }
    uint8_t pad = plain[body_len - 1];
    unsigned bad = (pad < 1 || pad > 16 || pad > body_len) ? 1u : 0u;
    size_t check_len = body_len < 16 ? body_len : 16;
    for (size_t i = 0; i < check_len; i++) {
        uint8_t b = plain[body_len - 1 - i];
        unsigned in_pad = (i < (size_t)pad) ? 1u : 0u;
        bad |= in_pad & (unsigned)(b ^ pad);
    }
    if (bad != 0) {
        pv_secure_zero(plain, body_len);
        free(plain);
        return false;
    }
    *out = plain;
    *out_len = body_len - pad;
    return true;
}

/* ISO 32000-2 §7.6.4.3.4 Algorithm 2.B */
bool pv_algorithm_2b(const uint8_t *pw, size_t pw_len,
                     const uint8_t salt8[8],
                     const uint8_t *udata, size_t udata_len,
                     uint8_t out32[32]) {
    if (pw_len > 127) pw_len = 127;
    uint8_t init_buf[128 + 8 + 48];
    size_t init_len = 0;
    if (pw_len > 0) { memcpy(init_buf, pw, pw_len); init_len += pw_len; }
    memcpy(init_buf + init_len, salt8, 8); init_len += 8;
    if (udata && udata_len > 0) {
        if (udata_len > 48) udata_len = 48;
        memcpy(init_buf + init_len, udata, udata_len);
        init_len += udata_len;
    }

    uint8_t K[64];
    size_t K_len = 32;
    pv_sha256(init_buf, init_len, K);
    pv_secure_zero(init_buf, sizeof(init_buf));

    size_t max_k1 = (127 + 64 + 48) * 64;
    uint8_t *K1 = (uint8_t *)malloc(max_k1);
    uint8_t *E  = (uint8_t *)malloc(max_k1);
    if (!K1 || !E) { free(K1); free(E); pv_secure_zero(K, sizeof(K)); return false; }

    bool ok = true;
    uint8_t unit[127 + 64 + 48];
    for (int round = 1; ; round++) {
        size_t ulen = 0;
        if (pw_len > 0) { memcpy(unit, pw, pw_len); ulen += pw_len; }
        memcpy(unit + ulen, K, K_len); ulen += K_len;
        if (udata && udata_len > 0) { memcpy(unit + ulen, udata, udata_len); ulen += udata_len; }

        size_t k1_len = ulen * 64;
        for (int i = 0; i < 64; i++) memcpy(K1 + (size_t)i * ulen, unit, ulen);

        /* AES-128 here is NOT a legacy path and NOT the file cipher. ISO 32000-2
         * Algorithm 2.B fixes it as a mixing step of the R=6 password KDF, used
         * both when writing and when reading AES-256 PDFs. Changing it would
         * make our files unreadable and existing R=6 files unopenable. */
        if (!pv_aes_cbc_encrypt_nopad(K, 16, K + 16, K1, k1_len, E)) {
            ok = false;
            break;
        }

        unsigned sum = 0;
        for (int i = 0; i < 16; i++) sum += E[i];
        switch (sum % 3) {
            case 0: pv_sha256(E, k1_len, K); K_len = 32; break;
            case 1: pv_sha384(E, k1_len, K); K_len = 48; break;
            default: pv_sha512(E, k1_len, K); K_len = 64; break;
        }

        if (round >= 64 && (int)E[k1_len - 1] <= round - 32) break;
    }

    if (ok) memcpy(out32, K, 32);
    pv_secure_zero(unit, sizeof(unit));
    pv_secure_zero(K, sizeof(K));
    pv_secure_zero(K1, max_k1);
    pv_secure_zero(E, max_k1);
    free(K1);
    free(E);
    return ok;
}

bool pv_r6_generate_params(const char *user_pw, const char *owner_pw,
                           int32_t permissions_p, bool encrypt_metadata,
                           pv_r6_params *out) {
    memset(out, 0, sizeof(*out));
    out->P = permissions_p;
    out->encrypt_metadata = encrypt_metadata;

    uint8_t upw[128], opw[128];
    size_t ulen = pv_prepare_password_utf8(user_pw, upw);
    size_t olen = 0;
    if (owner_pw && owner_pw[0]) {
        olen = pv_prepare_password_utf8(owner_pw, opw);
    } else {
        if (!pv_random_bytes(opw, 32)) { pv_secure_zero(upw, sizeof(upw)); return false; }
        olen = 32;
    }

    uint8_t u_salt[16], o_salt[16], u_key[32], o_key[32], perms_plain[16];
    bool ok = pv_random_bytes(out->fek, 32) &&
              pv_random_bytes(u_salt, 16) &&
              pv_random_bytes(o_salt, 16);

    if (ok) {
        /* Algorithm 8: U and UE */
        ok = pv_algorithm_2b(upw, ulen, u_salt, NULL, 0, out->U);
        memcpy(out->U + 32, u_salt, 16);
        if (ok) ok = pv_algorithm_2b(upw, ulen, u_salt + 8, NULL, 0, u_key);
        if (ok) ok = pv_aes_cbc_encrypt_nopad(u_key, 32, ZERO_IV, out->fek, 32, out->UE);
    }
    if (ok) {
        /* Algorithm 9: O and OE */
        ok = pv_algorithm_2b(opw, olen, o_salt, out->U, 48, out->O);
        memcpy(out->O + 32, o_salt, 16);
        if (ok) ok = pv_algorithm_2b(opw, olen, o_salt + 8, out->U, 48, o_key);
        if (ok) ok = pv_aes_cbc_encrypt_nopad(o_key, 32, ZERO_IV, out->fek, 32, out->OE);
    }
    if (ok) {
        /* Algorithm 10: Perms */
        uint32_t pu = (uint32_t)permissions_p;
        perms_plain[0] = (uint8_t)(pu & 0xff);
        perms_plain[1] = (uint8_t)((pu >> 8) & 0xff);
        perms_plain[2] = (uint8_t)((pu >> 16) & 0xff);
        perms_plain[3] = (uint8_t)((pu >> 24) & 0xff);
        perms_plain[4] = perms_plain[5] = perms_plain[6] = perms_plain[7] = 0xff;
        perms_plain[8] = encrypt_metadata ? 'T' : 'F';
        perms_plain[9] = 'a'; perms_plain[10] = 'd'; perms_plain[11] = 'b';
        ok = pv_random_bytes(perms_plain + 12, 4);
        if (ok) pv_aes256_ecb_encrypt_block(out->fek, perms_plain, out->Perms);
    }

    pv_secure_zero(upw, sizeof(upw));
    pv_secure_zero(opw, sizeof(opw));
    pv_secure_zero(u_key, sizeof(u_key));
    pv_secure_zero(o_key, sizeof(o_key));
    pv_secure_zero(perms_plain, sizeof(perms_plain));
    return ok;
}

bool pv_r6_authenticate(const uint8_t U[48], const uint8_t O[48],
                        const uint8_t UE[32], const uint8_t OE[32],
                        const uint8_t *Perms, size_t perms_len,
                        const char *password,
                        uint8_t out_fek[32], const char **out_role) {
    uint8_t pw[128], check[32], key[32];
    size_t pw_len = pv_prepare_password_utf8(password, pw);
    const uint8_t *wrapped = NULL;
    const char *role = NULL;

    if (pv_algorithm_2b(pw, pw_len, U + 32, NULL, 0, check) && pv_ct_equal(check, U, 32)) {
        if (pv_algorithm_2b(pw, pw_len, U + 40, NULL, 0, key)) {
            wrapped = UE;
            role = "user";
        }
    } else if (pv_algorithm_2b(pw, pw_len, O + 32, U, 48, check) && pv_ct_equal(check, O, 32)) {
        if (pv_algorithm_2b(pw, pw_len, O + 40, U, 48, key)) {
            wrapped = OE;
            role = "owner";
        }
    }

    bool ok = false;
    if (wrapped && pv_aes_cbc_decrypt_nopad(key, 32, ZERO_IV, wrapped, 32, out_fek)) {
        ok = true;
        if (Perms && perms_len == 16) {
            uint8_t pdec[16];
            pv_aes256_ecb_decrypt_block(out_fek, Perms, pdec);
            if (pdec[9] != 'a' || pdec[10] != 'd' || pdec[11] != 'b') {
                ok = false;
                pv_secure_zero(out_fek, 32);
            }
            pv_secure_zero(pdec, sizeof(pdec));
        }
    }
    if (ok && out_role) *out_role = role;

    pv_secure_zero(pw, sizeof(pw));
    pv_secure_zero(check, sizeof(check));
    pv_secure_zero(key, sizeof(key));
    return ok;
}

/* Legacy Acrobat 9 R=5 (1-round SHA-256). Weak password hashing: kept only to
 * open old files. New files are always written as R=6. */
bool pv_r5_authenticate(const uint8_t U[48], const uint8_t O[48],
                        const uint8_t UE[32], const uint8_t OE[32],
                        const char *password,
                        uint8_t out_fek[32], const char **out_role) {
    uint8_t pw[128], buf[128 + 8 + 48], check[32], key[32];
    size_t pw_len = pv_prepare_password_utf8(password, pw);
    const uint8_t *wrapped = NULL;
    const char *role = NULL;

    memcpy(buf, pw, pw_len);
    memcpy(buf + pw_len, U + 32, 8);
    pv_sha256(buf, pw_len + 8, check);
    if (pv_ct_equal(check, U, 32)) {
        memcpy(buf + pw_len, U + 40, 8);
        pv_sha256(buf, pw_len + 8, key);
        wrapped = UE;
        role = "user";
    } else {
        memcpy(buf + pw_len, O + 32, 8);
        memcpy(buf + pw_len + 8, U, 48);
        pv_sha256(buf, pw_len + 56, check);
        if (pv_ct_equal(check, O, 32)) {
            memcpy(buf + pw_len, O + 40, 8);
            memcpy(buf + pw_len + 8, U, 48);
            pv_sha256(buf, pw_len + 56, key);
            wrapped = OE;
            role = "owner";
        }
    }
    bool ok = wrapped && pv_aes_cbc_decrypt_nopad(key, 32, ZERO_IV, wrapped, 32, out_fek);
    if (ok && out_role) *out_role = role;
    pv_secure_zero(pw, sizeof(pw));
    pv_secure_zero(buf, sizeof(buf));
    pv_secure_zero(check, sizeof(check));
    pv_secure_zero(key, sizeof(key));
    return ok;
}

/* --- Legacy ISO 32000-1 V=1..4 (R=2, 3, 4: RC4-40, RC4-128, AES-128) ---
 * READ-ONLY compatibility code. The PDF specification requires MD5, RC4 and
 * AES-128 to open these old files, so they cannot be swapped for stronger
 * algorithms. They must never be used to write a protected file. The user-side
 * fix is to unlock the old file and save it again (AES-256 R=6 or .pdfvault).
 * See docs/pq-audit-2026-12.md. */
static void pad_legacy_pw(const uint8_t *pw, size_t len, uint8_t out[32]) {
    if (len > 32) len = 32;
    if (len > 0) memcpy(out, pw, len);
    if (len < 32) memcpy(out + len, PDF_PADDING, 32 - len);
}

static bool compute_legacy_key(int R, int key_len_bytes, bool encrypt_metadata,
                               int32_t P, const uint8_t *id0, size_t id0_len,
                               const uint8_t O[32], const uint8_t padded_pw[32],
                               uint8_t out_key[16]) {
    size_t cap = 32 + 32 + 4 + id0_len + 4;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return false;
    size_t pos = 0;
    memcpy(buf + pos, padded_pw, 32); pos += 32;
    memcpy(buf + pos, O, 32); pos += 32;
    uint32_t pu = (uint32_t)P;
    buf[pos++] = (uint8_t)(pu & 0xff);
    buf[pos++] = (uint8_t)((pu >> 8) & 0xff);
    buf[pos++] = (uint8_t)((pu >> 16) & 0xff);
    buf[pos++] = (uint8_t)((pu >> 24) & 0xff);
    if (id0 && id0_len > 0) { memcpy(buf + pos, id0, id0_len); pos += id0_len; }
    if (R >= 4 && !encrypt_metadata) {
        buf[pos++] = 0xff; buf[pos++] = 0xff; buf[pos++] = 0xff; buf[pos++] = 0xff;
    }

    uint8_t digest[16];
    pv_md5(buf, pos, digest);
    pv_secure_zero(buf, cap);
    free(buf);

    if (R >= 3) {
        for (int i = 0; i < 50; i++) {
            pv_md5(digest, (size_t)key_len_bytes, digest);
        }
    }
    memcpy(out_key, digest, (size_t)key_len_bytes);
    pv_secure_zero(digest, sizeof(digest));
    return true;
}

static bool verify_legacy_user_key(int R, int key_len_bytes,
                                   const uint8_t *id0, size_t id0_len,
                                   const uint8_t U[32], const uint8_t key[16]) {
    if (R == 2) {
        uint8_t u_calc[32];
        pv_rc4(key, (size_t)key_len_bytes, PDF_PADDING, 32, u_calc);
        bool eq = pv_ct_equal(u_calc, U, 32);
        pv_secure_zero(u_calc, sizeof(u_calc));
        return eq;
    }
    size_t mlen = 32 + id0_len;
    uint8_t *mbuf = (uint8_t *)malloc(mlen);
    if (!mbuf) return false;
    memcpy(mbuf, PDF_PADDING, 32);
    if (id0 && id0_len > 0) memcpy(mbuf + 32, id0, id0_len);
    uint8_t h[16];
    pv_md5(mbuf, mlen, h);
    free(mbuf);

    uint8_t cur[16];
    pv_rc4(key, (size_t)key_len_bytes, h, 16, cur);
    for (int i = 1; i <= 19; i++) {
        uint8_t k2[16];
        for (int j = 0; j < key_len_bytes; j++) k2[j] = (uint8_t)(key[j] ^ i);
        pv_rc4(k2, (size_t)key_len_bytes, cur, 16, cur);
        pv_secure_zero(k2, sizeof(k2));
    }
    bool eq = pv_ct_equal(cur, U, 16);
    pv_secure_zero(h, sizeof(h));
    pv_secure_zero(cur, sizeof(cur));
    return eq;
}

bool pv_legacy_authenticate(int R, int key_len_bytes, bool encrypt_metadata,
                            int32_t P, const uint8_t *id0, size_t id0_len,
                            const uint8_t *O, size_t O_len,
                            const uint8_t *U, size_t U_len,
                            const char *password,
                            uint8_t out_key[16], const char **out_role) {
    if (O_len < 32 || U_len < 32 || key_len_bytes < 5 || key_len_bytes > 16) return false;
    if (!password) password = "";
    uint8_t padded[32];
    pad_legacy_pw((const uint8_t *)password, strlen(password), padded);

    /* 1. Try as User password */
    if (compute_legacy_key(R, key_len_bytes, encrypt_metadata, P, id0, id0_len, O, padded, out_key) &&
        verify_legacy_user_key(R, key_len_bytes, id0, id0_len, U, out_key)) {
        pv_secure_zero(padded, sizeof(padded));
        if (out_role) *out_role = "user";
        return true;
    }

    /* 2. Try as Owner password (Algorithm 7: recover padded user pw from O) */
    uint8_t ohash[16];
    pv_md5(padded, 32, ohash);
    if (R >= 3) {
        for (int i = 0; i < 50; i++) pv_md5(ohash, 16, ohash);
    }
    uint8_t dec_u[32];
    memcpy(dec_u, O, 32);
    if (R == 2) {
        pv_rc4(ohash, (size_t)key_len_bytes, dec_u, 32, dec_u);
    } else {
        for (int i = 19; i >= 0; i--) {
            uint8_t k2[16];
            for (int j = 0; j < key_len_bytes; j++) k2[j] = (uint8_t)(ohash[j] ^ i);
            pv_rc4(k2, (size_t)key_len_bytes, dec_u, 32, dec_u);
            pv_secure_zero(k2, sizeof(k2));
        }
    }
    bool ok = compute_legacy_key(R, key_len_bytes, encrypt_metadata, P, id0, id0_len, O, dec_u, out_key) &&
              verify_legacy_user_key(R, key_len_bytes, id0, id0_len, U, out_key);
    if (!ok) pv_secure_zero(out_key, 16);
    pv_secure_zero(padded, sizeof(padded));
    pv_secure_zero(ohash, sizeof(ohash));
    pv_secure_zero(dec_u, sizeof(dec_u));
    if (ok && out_role) *out_role = "owner";
    return ok;
}

size_t pv_legacy_object_key(const uint8_t *file_key, size_t key_len,
                            int obj_num, int gen_num, bool is_aes,
                            uint8_t out_key[16]) {
    uint8_t buf[32];
    size_t pos = 0;
    memcpy(buf, file_key, key_len); pos += key_len;
    buf[pos++] = (uint8_t)(obj_num & 0xff);
    buf[pos++] = (uint8_t)((obj_num >> 8) & 0xff);
    buf[pos++] = (uint8_t)((obj_num >> 16) & 0xff);
    buf[pos++] = (uint8_t)(gen_num & 0xff);
    buf[pos++] = (uint8_t)((gen_num >> 8) & 0xff);
    if (is_aes) {
        buf[pos++] = 's'; buf[pos++] = 'A'; buf[pos++] = 'l'; buf[pos++] = 'T';
    }
    pv_md5(buf, pos, out_key);
    pv_secure_zero(buf, sizeof(buf));
    size_t out_len = key_len + 5;
    if (out_len > 16) out_len = 16;
    return out_len;
}
