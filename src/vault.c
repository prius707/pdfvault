#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "argon2.h"
#include "crypto.h"
#include "vault.h"

static const uint8_t VAULT_MAGIC[8] = { 'P','D','F','V','L','T','0','1' };

static inline void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static inline uint32_t get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

bool pv_is_vault_file(const uint8_t *data, size_t len) {
    return data && len >= PV_VAULT_HEADER_LEN + PV_VAULT_TAG_LEN &&
           memcmp(data, VAULT_MAGIC, 8) == 0;
}

static bool vault_params_ok(uint32_t mem_kib, uint32_t t_cost, uint32_t lanes) {
    return mem_kib >= PV_VAULT_MIN_MEM_KIB && mem_kib <= PV_VAULT_MAX_MEM_KIB &&
           t_cost >= PV_VAULT_MIN_T_COST && t_cost <= PV_VAULT_MAX_T_COST &&
           lanes >= PV_VAULT_MIN_LANES && lanes <= PV_VAULT_MAX_LANES;
}

bool pv_vault_encrypt(const uint8_t *plain, size_t plain_len, const char *password,
                      uint32_t mem_kib, uint32_t t_cost, uint32_t lanes,
                      uint8_t **out, size_t *out_len,
                      char *err_buf, size_t err_cap) {
    if (!password || !password[0]) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Password is required.");
        return false;
    }
    if (mem_kib == 0) mem_kib = PV_VAULT_DEFAULT_MEM_KIB;
    if (t_cost == 0) t_cost = PV_VAULT_DEFAULT_T_COST;
    if (lanes == 0) lanes = PV_VAULT_DEFAULT_LANES;
    if (mem_kib < PV_VAULT_MIN_MEM_KIB) mem_kib = PV_VAULT_MIN_MEM_KIB;
    if (mem_kib > PV_VAULT_MAX_MEM_KIB) mem_kib = PV_VAULT_MAX_MEM_KIB;
    if (t_cost < PV_VAULT_MIN_T_COST) t_cost = PV_VAULT_MIN_T_COST;
    if (t_cost > PV_VAULT_MAX_T_COST) t_cost = PV_VAULT_MAX_T_COST;
    lanes = PV_VAULT_DEFAULT_LANES;

    if (plain_len > SIZE_MAX - PV_VAULT_HEADER_LEN - PV_VAULT_TAG_LEN) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Input is too large.");
        return false;
    }
    size_t total = PV_VAULT_HEADER_LEN + plain_len + PV_VAULT_TAG_LEN;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Out of memory.");
        return false;
    }

    memcpy(buf, VAULT_MAGIC, 8);
    buf[8] = 1; /* format version */
    buf[9] = 1; /* KDF = Argon2id */
    put_u32_le(buf + 10, mem_kib);
    put_u32_le(buf + 14, t_cost);
    put_u32_le(buf + 18, lanes);

    uint8_t *salt  = buf + 22; /* 32 bytes */
    uint8_t *nonce = buf + 54; /* 12 bytes */
    uint8_t *ct    = buf + PV_VAULT_HEADER_LEN;
    uint8_t *tag   = ct + plain_len;

    uint8_t pw_norm[128], key[32];
    size_t pw_len = pv_prepare_password_utf8(password, pw_norm);

    bool ok = pv_random_bytes(salt, 32) &&
              pv_random_bytes(nonce, 12) &&
              pv_argon2id(pw_norm, pw_len, salt, 32, t_cost, mem_kib, lanes, key, 32);
    if (ok) {
        pv_aes256_gcm_encrypt(key, nonce, buf, PV_VAULT_HEADER_LEN, plain, plain_len, ct, tag);
    }

    pv_secure_zero(pw_norm, sizeof(pw_norm));
    pv_secure_zero(key, sizeof(key));

    if (!ok) {
        pv_secure_zero(buf, total);
        free(buf);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Argon2id + AES-256-GCM encryption failed.");
        return false;
    }
    *out = buf;
    *out_len = total;
    return true;
}

bool pv_vault_decrypt(const uint8_t *vault, size_t vault_len, const char *password,
                      uint8_t **out, size_t *out_len,
                      char *err_buf, size_t err_cap) {
    if (!pv_is_vault_file(vault, vault_len)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Not a valid PDFVault (.pdfvault) container.");
        return false;
    }
    if (!password || !password[0]) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Password is required.");
        return false;
    }
    if (vault[8] != 1 || vault[9] != 1) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Unsupported vault format version.");
        return false;
    }

    uint32_t mem_kib = get_u32_le(vault + 10);
    uint32_t t_cost  = get_u32_le(vault + 14);
    uint32_t lanes   = get_u32_le(vault + 18);
    if (!vault_params_ok(mem_kib, t_cost, lanes)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Invalid or unsafe Argon2id parameters in vault header.");
        return false;
    }

    const uint8_t *salt  = vault + 22;
    const uint8_t *nonce = vault + 54;
    const uint8_t *ct    = vault + PV_VAULT_HEADER_LEN;
    size_t ct_len        = vault_len - PV_VAULT_HEADER_LEN - PV_VAULT_TAG_LEN;
    const uint8_t *tag   = ct + ct_len;

    uint8_t *plain = (uint8_t *)malloc(ct_len ? ct_len : 1);
    if (!plain) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Out of memory.");
        return false;
    }

    uint8_t pw_norm[128], key[32];
    size_t pw_len = pv_prepare_password_utf8(password, pw_norm);
    bool ok = pv_argon2id(pw_norm, pw_len, salt, 32, t_cost, mem_kib, lanes, key, 32) &&
              pv_aes256_gcm_decrypt(key, nonce, vault, PV_VAULT_HEADER_LEN, ct, ct_len, tag, plain);

    pv_secure_zero(pw_norm, sizeof(pw_norm));
    pv_secure_zero(key, sizeof(key));

    if (!ok) {
        pv_secure_zero(plain, ct_len);
        free(plain);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Authentication failed (incorrect password or file was tampered with).");
        return false;
    }
    *out = plain;
    *out_len = ct_len;
    return true;
}

bool pv_vault_inspect(const uint8_t *vault, size_t vault_len, const char *test_password,
                      pv_vault_report *out, char *err_buf, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    if (!pv_is_vault_file(vault, vault_len)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Not a valid .pdfvault container.");
        return false;
    }
    out->mem_kib = get_u32_le(vault + 10);
    out->t_cost  = get_u32_le(vault + 14);
    out->lanes   = get_u32_le(vault + 18);
    out->payload_len = vault_len - PV_VAULT_HEADER_LEN - PV_VAULT_TAG_LEN;
    if (vault[8] != 1 || vault[9] != 1) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Unsupported vault format version.");
        return false;
    }
    if (!vault_params_ok(out->mem_kib, out->t_cost, out->lanes)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Invalid or unsafe Argon2id parameters in vault header.");
        return false;
    }

    if (test_password && test_password[0]) {
        uint8_t *plain = NULL;
        size_t plen = 0;
        char dummy[128];
        if (pv_vault_decrypt(vault, vault_len, test_password, &plain, &plen, dummy, sizeof(dummy))) {
            pv_secure_zero(plain, plen);
            free(plain);
            snprintf(out->password_status, sizeof(out->password_status), "VALID (GCM auth tag verified)");
        } else {
            snprintf(out->password_status, sizeof(out->password_status), "INCORRECT PASSWORD / TAMPERED");
        }
    }
    return true;
}
