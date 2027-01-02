#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "password.h"
#include "pdfcore.h"
#include "vault.h"

#define PV_EXPORT(name) __attribute__((export_name(name)))

static char g_err[512];
static char *g_json = NULL;
static size_t g_json_cap = 0;
static uint8_t *g_out_buf = NULL;
static size_t g_out_len = 0;

#define PV_WASM_MAX_INPUT_BYTES (256u * 1024u * 1024u)
#define PV_WASM_MAX_KEYFILE_BYTES (1024u * 1024u)
#define PV_WASM_MAX_INPUTS 500u
#define PV_WASM_MAX_EDITS 10000u
#define PV_WASM_MAX_INK_PAIRS 2000000u

typedef struct {
    uint8_t *data;
    size_t len;
    char *name;
    char *pages;
    char *password;
    char *password_alt;
} wasm_input_item;

static wasm_input_item *g_inputs = NULL;
static size_t g_input_count = 0;
static size_t g_input_cap = 0;

static void set_wasm_err(const char *msg) {
    snprintf(g_err, sizeof(g_err), "%s", msg ? msg : "Unknown error");
}

static char *dup_str_safe(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

/* Dynamically grown JSON output buffer backed by g_json (no silent 64 KB truncation) */
typedef struct {
    size_t pos;
    bool oom;
} jbuf;

static bool jb_reserve(jbuf *j, size_t extra) {
    if (j->oom) return false;
    if (extra > SIZE_MAX - 1u - j->pos) { j->oom = true; return false; }
    size_t need = j->pos + extra + 1;
    if (need <= g_json_cap && g_json) return true;
    size_t ncap = g_json_cap ? g_json_cap : 4096;
    while (ncap < need) {
        if (ncap > ((size_t)-1) / 2) { j->oom = true; return false; }
        ncap *= 2;
    }
    char *nb = (char *)realloc(g_json, ncap);
    if (!nb) { j->oom = true; return false; }
    g_json = nb;
    g_json_cap = ncap;
    return true;
}

static void jb_init(jbuf *j) {
    j->pos = 0;
    j->oom = false;
    if (jb_reserve(j, 0)) g_json[0] = '\0';
}

static void jb_raw(jbuf *j, const char *s) {
    if (!s || j->oom) return;
    size_t n = strlen(s);
    if (!jb_reserve(j, n)) return;
    memcpy(g_json + j->pos, s, n);
    j->pos += n;
    g_json[j->pos] = '\0';
}

static void jb_str(jbuf *j, const char *s) {
    jb_raw(j, "\"");
    if (s && !j->oom) {
        for (const unsigned char *p = (const unsigned char *)s; *p && !j->oom; p++) {
            char tmp[8];
            if (*p == '"') jb_raw(j, "\\\"");
            else if (*p == '\\') jb_raw(j, "\\\\");
            else if (*p == '\n') jb_raw(j, "\\n");
            else if (*p == '\r') jb_raw(j, "\\r");
            else if (*p == '\t') jb_raw(j, "\\t");
            else if (*p < 0x20) {
                snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)*p);
                jb_raw(j, tmp);
            } else {
                if (!jb_reserve(j, 1)) return;
                g_json[j->pos++] = (char)*p;
                g_json[j->pos] = '\0';
            }
        }
    }
    jb_raw(j, "\"");
}

static void jb_int(jbuf *j, long long v) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%lld", v);
    jb_raw(j, tmp);
}

static void jb_bool(jbuf *j, bool v) {
    jb_raw(j, v ? "true" : "false");
}

/* JSON has no inf/nan; "%.2f" of -DBL_MAX is 313 chars + NUL. */
static void jb_fixed2(jbuf *j, double v) {
    char tmp[320];
    if (!isfinite(v)) { jb_raw(j, "null"); return; }
    int n = snprintf(tmp, sizeof(tmp), "%.2f", v);
    if (n < 0 || (size_t)n >= sizeof(tmp)) { j->oom = true; return; }
    jb_raw(j, tmp);
}

PV_EXPORT("pv_alloc")
void *pv_wasm_alloc(size_t n) {
    return malloc(n ? n : 1);
}

PV_EXPORT("pv_free")
void pv_wasm_free(void *p) {
    free(p);
}

PV_EXPORT("pv_secure_free")
void pv_wasm_secure_free(void *p, size_t n) {
    if (p) {
        if (n > 0) pv_secure_zero(p, n);
        free(p);
    }
}

PV_EXPORT("pv_last_error")
const char *pv_wasm_last_error(void) {
    return g_err;
}

PV_EXPORT("pv_json_ptr")
const char *pv_wasm_json_ptr(void) {
    return g_json ? g_json : "";
}

PV_EXPORT("pv_out_ptr")
uint8_t *pv_wasm_out_ptr(void) {
    return g_out_buf;
}

PV_EXPORT("pv_out_len")
size_t pv_wasm_out_len(void) {
    return g_out_len;
}

PV_EXPORT("pv_out_clear")
void pv_wasm_out_clear(void) {
    if (g_out_buf) {
        if (g_out_len > 0) pv_secure_zero(g_out_buf, g_out_len);
        free(g_out_buf);
        g_out_buf = NULL;
        g_out_len = 0;
    }
}

PV_EXPORT("pv_presets_json")
int pv_wasm_presets_json(void) {
    jbuf j;
    jb_init(&j);
    jb_raw(&j, "[");
    for (int i = 0; i < (int)PV_PW_PRESET_COUNT; i++) {
        if (i > 0) jb_raw(&j, ",");
        jb_raw(&j, "{\"id\":");
        jb_int(&j, i);
        jb_raw(&j, ",\"cli\":");
        jb_str(&j, pv_preset_cli_name((pv_pw_preset)i));
        jb_raw(&j, ",\"label\":");
        jb_str(&j, pv_preset_label((pv_pw_preset)i));
        jb_raw(&j, "}");
    }
    jb_raw(&j, "]");
    if (j.oom) { set_wasm_err("Out of memory."); return 0; }
    return 1;
}

PV_EXPORT("pv_generate_preset")
int pv_wasm_generate_preset(int preset, char *out, size_t cap) {
    g_err[0] = '\0';
    if (!out || cap < 2) {
        set_wasm_err("Output buffer too small.");
        return -1;
    }
    if (preset < 0 || preset >= (int)PV_PW_PRESET_COUNT) preset = (int)PV_PW_PQ42;
    if (!pv_generate_preset((pv_pw_preset)preset, out, cap)) {
        set_wasm_err("CSPRNG password generation failed.");
        return -1;
    }
    return (int)strlen(out);
}

PV_EXPORT("pv_analyze_password")
int pv_wasm_analyze_password(const char *pw) {
    pv_pw_analysis a;
    pv_analyze_password(pw ? pw : "", &a);
    jbuf j;
    jb_init(&j);
    jb_raw(&j, "{\"effective_bits\":"); jb_int(&j, a.effective_bits);
    jb_raw(&j, ",\"byte_len\":"); jb_int(&j, a.byte_len);
    jb_raw(&j, ",\"warnings\":"); jb_str(&j, a.warnings);
    jb_raw(&j, "}");
    if (j.oom) { set_wasm_err("Out of memory."); return 0; }
    return 1;
}

/* Domain-separated 2-factor password + keyfile combiner:
 *   kf_hash = SHA-256(keyfile)
 *   derived = hex(SHA-256("PDFVault-KF1:" || u32_le(pw_len) || pw || kf_hash))
 * Always 64 ASCII hex bytes (256-bit entropy, well within PDF 2.0 127-byte limit). */
static const char *derive_effective_pw(const char *pw, const uint8_t *kf, size_t kf_len,
                                       char derived_buf[96], bool *used_kf) {
    if (used_kf) *used_kf = false;
    if (!kf || kf_len == 0) return pw;

    uint8_t kf_hash[32];
    pv_sha256(kf, kf_len, kf_hash);

    size_t pw_len = pw ? strlen(pw) : 0;
    const char *prefix = "PDFVault-KF1:";
    size_t pre_len = strlen(prefix);
    size_t total = pre_len + 4 + pw_len + 32;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) {
        pv_secure_zero(kf_hash, sizeof(kf_hash));
        return NULL;
    }
    memcpy(buf, prefix, pre_len);
    buf[pre_len + 0] = (uint8_t)(pw_len & 0xff);
    buf[pre_len + 1] = (uint8_t)((pw_len >> 8) & 0xff);
    buf[pre_len + 2] = (uint8_t)((pw_len >> 16) & 0xff);
    buf[pre_len + 3] = (uint8_t)((pw_len >> 24) & 0xff);
    if (pw_len > 0) memcpy(buf + pre_len + 4, pw, pw_len);
    memcpy(buf + pre_len + 4 + pw_len, kf_hash, 32);

    uint8_t mix[32];
    pv_sha256(buf, total, mix);
    pv_secure_zero(buf, total);
    free(buf);
    pv_secure_zero(kf_hash, sizeof(kf_hash));

    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        derived_buf[i * 2]     = HEX[mix[i] >> 4];
        derived_buf[i * 2 + 1] = HEX[mix[i] & 0x0f];
    }
    derived_buf[64] = '\0';
    pv_secure_zero(mix, sizeof(mix));
    if (used_kf) *used_kf = true;
    return derived_buf;
}

PV_EXPORT("pv_generate_keyfile")
int pv_wasm_generate_keyfile(uint8_t *out, size_t len) {
    g_err[0] = '\0';
    if (!out || len == 0 || len > 4096) {
        set_wasm_err("Invalid keyfile length.");
        return 0;
    }
    if (!pv_random_bytes(out, len)) {
        set_wasm_err("CSPRNG failed.");
        return 0;
    }
    return 1;
}

PV_EXPORT("pv_inspect_ex")
int pv_wasm_inspect_ex(const uint8_t *data, size_t len, const char *test_pw,
                       const uint8_t *kf, size_t kf_len) {
    g_err[0] = '\0';
    jbuf j;
    jb_init(&j);

    if (!data || len == 0) {
        set_wasm_err("Empty input file.");
        return 0;
    }
    if (len > PV_WASM_MAX_INPUT_BYTES) {
        set_wasm_err("PDF is too large.");
        return 0;
    }
    if (kf_len > PV_WASM_MAX_KEYFILE_BYTES) {
        set_wasm_err("Invalid keyfile length.");
        return 0;
    }

    char derived[96] = {0};
    const char *eff_pw = test_pw;
    if ((test_pw && test_pw[0]) || (kf && kf_len > 0)) {
        eff_pw = derive_effective_pw(test_pw, kf, kf_len, derived, NULL);
        if (!eff_pw) {
            set_wasm_err("Failed to hash keyfile.");
            return 0;
        }
    }

    if (pv_is_vault_file(data, len)) {
        pv_vault_report vr;
        bool ok = pv_vault_inspect(data, len, eff_pw, &vr, g_err, sizeof(g_err));
        pv_secure_zero(derived, sizeof(derived));
        if (!ok) return 0;

        char algo[128];
        snprintf(algo, sizeof(algo),
                 "PDFVault Container (Argon2id %u MiB, %u passes + AES-256-GCM)",
                 vr.mem_kib / 1024u, vr.t_cost);
        jb_raw(&j, "{\"is_vault\":true");
        jb_raw(&j, ",\"encrypted\":true");
        jb_raw(&j, ",\"open_without_password\":false");
        jb_raw(&j, ",\"pdf_version\":\"VAULT\"");
        jb_raw(&j, ",\"page_count\":-1");
        jb_raw(&j, ",\"encrypt_metadata\":true");
        jb_raw(&j, ",\"algorithm\":"); jb_str(&j, algo);
        jb_raw(&j, ",\"rating\":\"VAULT\"");
        jb_raw(&j, ",\"permissions\":\"Authenticated container (AES-256-GCM)\"");
        jb_raw(&j, ",\"password_status\":"); jb_str(&j, vr.password_status);
        jb_raw(&j, ",\"mem_kib\":"); jb_int(&j, (long long)vr.mem_kib);
        jb_raw(&j, ",\"t_cost\":"); jb_int(&j, (long long)vr.t_cost);
        jb_raw(&j, ",\"lanes\":"); jb_int(&j, (long long)vr.lanes);
        jb_raw(&j, ",\"payload_len\":"); jb_int(&j, (long long)vr.payload_len);
        jb_raw(&j, "}");
        if (j.oom) { set_wasm_err("Out of memory."); return 0; }
        return 1;
    }

    pv_inspect_report r;
    bool ok = pv_inspect_pdf(data, len, eff_pw, &r, g_err, sizeof(g_err));
    pv_secure_zero(derived, sizeof(derived));
    if (!ok) return 0;

    jb_raw(&j, "{\"is_vault\":false");
    jb_raw(&j, ",\"encrypted\":"); jb_bool(&j, r.encrypted);
    jb_raw(&j, ",\"open_without_password\":"); jb_bool(&j, r.open_without_password);
    jb_raw(&j, ",\"pdf_version\":"); jb_str(&j, r.pdf_version);
    jb_raw(&j, ",\"page_count\":"); jb_int(&j, r.page_count);
    jb_raw(&j, ",\"V\":"); jb_int(&j, r.V);
    jb_raw(&j, ",\"R\":"); jb_int(&j, r.R);
    jb_raw(&j, ",\"cfm\":"); jb_str(&j, r.cfm);
    jb_raw(&j, ",\"encrypt_metadata\":"); jb_bool(&j, r.encrypt_metadata);
    jb_raw(&j, ",\"algorithm\":"); jb_str(&j, r.algorithm);
    jb_raw(&j, ",\"rating\":"); jb_str(&j, r.rating);
    jb_raw(&j, ",\"permissions\":"); jb_str(&j, r.permissions);
    jb_raw(&j, ",\"p_value\":"); jb_int(&j, (long long)r.P);
    jb_raw(&j, ",\"password_status\":"); jb_str(&j, r.password_status);
    jb_raw(&j, "}");
    if (j.oom) { set_wasm_err("Out of memory."); return 0; }
    return 1;
}

PV_EXPORT("pv_decrypt_ex")
int pv_wasm_decrypt_ex(const uint8_t *data, size_t len, const char *pw,
                       const uint8_t *kf, size_t kf_len) {
    g_err[0] = '\0';
    pv_wasm_out_clear();

    if (!data || len == 0) {
        set_wasm_err("Empty input file.");
        return 0;
    }
    if (len > PV_WASM_MAX_INPUT_BYTES) {
        set_wasm_err("PDF is too large.");
        return 0;
    }
    if (kf_len > PV_WASM_MAX_KEYFILE_BYTES) {
        set_wasm_err("Invalid keyfile length.");
        return 0;
    }

    char derived[96] = {0};
    const char *eff_pw = derive_effective_pw(pw, kf, kf_len, derived, NULL);
    if (!eff_pw) {
        set_wasm_err("Failed to hash keyfile.");
        return 0;
    }

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    const char *role = NULL;
    bool ok = false;
    bool was_vault = pv_is_vault_file(data, len);
    if (was_vault) {
        role = "Argon2id + AES-256-GCM";
        ok = pv_vault_decrypt(data, len, eff_pw, &plain, &plain_len, g_err, sizeof(g_err));
    } else {
        ok = pv_decrypt_pdf(data, len, eff_pw, &plain, &plain_len, &role, g_err, sizeof(g_err));
    }
    pv_secure_zero(derived, sizeof(derived));

    if (!ok) {
        if (plain) { pv_secure_zero(plain, plain_len); free(plain); }
        return 0;
    }

    g_out_buf = plain;
    g_out_len = plain_len;

    jbuf j;
    jb_init(&j);
    jb_raw(&j, "{\"was_vault\":"); jb_bool(&j, was_vault);
    jb_raw(&j, ",\"role\":"); jb_str(&j, role ? role : "valid");
    jb_raw(&j, ",\"out_len\":"); jb_int(&j, (long long)plain_len);
    jb_raw(&j, "}");
    if (j.oom) { pv_wasm_out_clear(); set_wasm_err("Out of memory."); return 0; }
    return 1;
}

PV_EXPORT("pv_inputs_reset")
void pv_wasm_inputs_reset(void) {
    for (size_t i = 0; i < g_input_count; i++) {
        if (g_inputs[i].data) {
            pv_secure_zero(g_inputs[i].data, g_inputs[i].len);
            free(g_inputs[i].data);
        }
        if (g_inputs[i].password) {
            pv_secure_zero(g_inputs[i].password, strlen(g_inputs[i].password));
            free(g_inputs[i].password);
        }
        if (g_inputs[i].password_alt) {
            pv_secure_zero(g_inputs[i].password_alt, strlen(g_inputs[i].password_alt));
            free(g_inputs[i].password_alt);
        }
        free(g_inputs[i].name);
        free(g_inputs[i].pages);
    }
    free(g_inputs);
    g_inputs = NULL;
    g_input_count = 0;
    g_input_cap = 0;
}

static bool vault_unlock_with_optional_kf(const uint8_t *data, size_t len,
                                          const char *unlock_pw,
                                          const uint8_t *kf, size_t kf_len,
                                          uint8_t **copy, size_t *copy_len) {
    char derived[96] = {0};
    bool ok = false;
    /* Try the 2FA derived key first when a keyfile is attached (avoids running Argon2id twice). */
    if (kf && kf_len > 0) {
        const char *eff = derive_effective_pw(unlock_pw, kf, kf_len, derived, NULL);
        if (!eff) {
            set_wasm_err("Failed to hash keyfile.");
            pv_secure_zero(derived, sizeof(derived));
            return false;
        }
        ok = pv_vault_decrypt(data, len, eff, copy, copy_len, g_err, sizeof(g_err));
    }
    if (!ok && unlock_pw && unlock_pw[0]) {
        ok = pv_vault_decrypt(data, len, unlock_pw, copy, copy_len, g_err, sizeof(g_err));
    }
    pv_secure_zero(derived, sizeof(derived));
    if (!ok && (!unlock_pw || !unlock_pw[0]) && (!kf || kf_len == 0)) {
        set_wasm_err("Source .pdfvault file requires its unlock password.");
    }
    return ok;
}

PV_EXPORT("pv_inputs_add_ex")
int pv_wasm_inputs_add_ex(const uint8_t *data, size_t len,
                          const char *name, const char *pages, const char *unlock_pw,
                          const uint8_t *kf, size_t kf_len) {
    g_err[0] = '\0';
    if (!data || len == 0) {
        set_wasm_err("Cannot add empty PDF input.");
        return 0;
    }
    if (len > PV_WASM_MAX_INPUT_BYTES) {
        set_wasm_err("PDF is too large.");
        return 0;
    }
    if (kf_len > PV_WASM_MAX_KEYFILE_BYTES) {
        set_wasm_err("Invalid keyfile length.");
        return 0;
    }
    if (g_input_count >= PV_WASM_MAX_INPUTS) {
        set_wasm_err("Too many PDF files.");
        return 0;
    }
    if (g_input_count == g_input_cap) {
        size_t ncap = g_input_cap ? g_input_cap * 2 : 8;
        wasm_input_item *arr = (wasm_input_item *)realloc(g_inputs, ncap * sizeof(*arr));
        if (!arr) {
            set_wasm_err("Out of memory adding input.");
            return 0;
        }
        g_inputs = arr;
        g_input_cap = ncap;
    }

    uint8_t *copy = NULL;
    size_t copy_len = 0;
    char derived[96] = {0};

    /* If source input is a .pdfvault container, unlock with the password and/or keyfile. */
    if (pv_is_vault_file(data, len)) {
        if (!vault_unlock_with_optional_kf(data, len, unlock_pw, kf, kf_len, &copy, &copy_len)) {
            return 0;
        }
    } else {
        copy = (uint8_t *)malloc(len);
        if (!copy) {
            set_wasm_err("Out of memory copying PDF bytes.");
            return 0;
        }
        memcpy(copy, data, len);
        copy_len = len;
    }

    char *d_name = dup_str_safe(name ? name : "document.pdf");
    char *d_pages = dup_str_safe(pages ? pages : "");
    char *d_pw = (unlock_pw && unlock_pw[0]) ? dup_str_safe(unlock_pw) : NULL;
    char *d_alt = NULL;
    bool str_ok = d_name && d_pages && (!(unlock_pw && unlock_pw[0]) || d_pw);
    if (str_ok && kf && kf_len > 0) {
        const char *eff = derive_effective_pw(unlock_pw, kf, kf_len, derived, NULL);
        if (eff) d_alt = dup_str_safe(eff);
        pv_secure_zero(derived, sizeof(derived));
        if (!d_alt) str_ok = false;
    }
    if (!str_ok) {
        pv_secure_zero(copy, copy_len);
        free(copy);
        free(d_name);
        free(d_pages);
        if (d_pw) { pv_secure_zero(d_pw, strlen(d_pw)); free(d_pw); }
        if (d_alt) { pv_secure_zero(d_alt, strlen(d_alt)); free(d_alt); }
        set_wasm_err("Out of memory adding input.");
        return 0;
    }

    wasm_input_item *it = &g_inputs[g_input_count++];
    memset(it, 0, sizeof(*it));
    it->data = copy;
    it->len = copy_len;
    it->name = d_name;
    it->pages = d_pages;
    it->password = d_pw;
    it->password_alt = d_alt;
    return 1;
}

/*
 * flags bitmask:
 *   bit 0 (1):    strip_metadata (Info + XMP + PieceInfo)
 *   bit 1 (2):    add_bookmarks
 *   bit 2 (4):    deduplicate_streams
 *   bit 3 (8):    allow_unencrypted
 *   bit 4 (16):   vault_mode (Argon2id + AES-256-GCM)
 *   bit 5 (32):   sanitize_active_content (strip JS, OpenAction, AA, Launch, EmbeddedFiles)
 */
PV_EXPORT("pv_combine_encrypt_ex")
int pv_wasm_combine_encrypt_ex(const char *user_pw, const char *owner_pw,
                               const uint8_t *kf, size_t kf_len,
                               uint32_t flags, uint32_t perms_mask,
                               uint32_t vault_mem_kib, uint32_t vault_t_cost) {
    g_err[0] = '\0';
    pv_wasm_out_clear();

    if (g_input_count == 0) {
        set_wasm_err("No PDF files added.");
        return 0;
    }
    if (kf_len > PV_WASM_MAX_KEYFILE_BYTES) {
        pv_wasm_inputs_reset();
        set_wasm_err("Invalid keyfile length.");
        return 0;
    }

    char derived[96] = {0};
    bool used_kf = false;
    const char *eff_pw = user_pw;
    if ((user_pw && user_pw[0]) || (kf && kf_len > 0)) {
        eff_pw = derive_effective_pw(user_pw, kf, kf_len, derived, &used_kf);
        if (!eff_pw) {
            pv_wasm_inputs_reset();
            set_wasm_err("Failed to hash keyfile.");
            return 0;
        }
    }

    bool vault_mode = (flags & 16u) != 0;
    if (vault_mode && (!eff_pw || !eff_pw[0])) {
        pv_secure_zero(derived, sizeof(derived));
        pv_wasm_inputs_reset();
        set_wasm_err("Vault container requires a password or keyfile.");
        return 0;
    }

    pv_pdf_input *ins = (pv_pdf_input *)calloc(g_input_count, sizeof(pv_pdf_input));
    if (!ins) {
        pv_secure_zero(derived, sizeof(derived));
        pv_wasm_inputs_reset();
        set_wasm_err("Out of memory.");
        return 0;
    }
    for (size_t i = 0; i < g_input_count; i++) {
        ins[i].data = g_inputs[i].data;
        ins[i].len = g_inputs[i].len;
        ins[i].name = g_inputs[i].name;
        ins[i].pages = g_inputs[i].pages;
        ins[i].password = g_inputs[i].password;
        ins[i].password_alt = g_inputs[i].password_alt;
    }

    /* With a keyfile, the owner password must ALSO require the keyfile: in AES-256 R=6 the
       owner password unwraps the same file key as the open password, so a plain owner
       password would silently bypass 2FA. */
    char owner_derived[96] = {0};
    const char *eff_owner = (owner_pw && owner_pw[0]) ? owner_pw : NULL;
    if (eff_owner && used_kf) {
        eff_owner = derive_effective_pw(owner_pw, kf, kf_len, owner_derived, NULL);
        if (!eff_owner) {
            pv_secure_zero(derived, sizeof(derived));
            free(ins);
            pv_wasm_inputs_reset();
            set_wasm_err("Failed to hash keyfile.");
            return 0;
        }
    }

    pv_protect_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.user_password = vault_mode ? NULL : ((eff_pw && eff_pw[0]) ? eff_pw : NULL);
    opts.owner_password = vault_mode ? NULL : eff_owner;
    opts.strip_metadata = (flags & 1u) != 0;
    opts.add_bookmarks = (flags & 2u) != 0;
    opts.deduplicate_streams = (flags & 4u) != 0;
    opts.allow_unencrypted = vault_mode ? true : ((flags & 8u) != 0);
    opts.sanitize_active_content = (flags & 32u) != 0;

    opts.perms.allow_print_high = (perms_mask & 1u) != 0;
    opts.perms.allow_print_low  = (perms_mask & 2u) != 0;
    opts.perms.allow_copy       = (perms_mask & 4u) != 0;
    opts.perms.allow_modify     = (perms_mask & 8u) != 0;
    opts.perms.allow_annotate   = (perms_mask & 16u) != 0;
    opts.perms.allow_forms      = (perms_mask & 32u) != 0;
    opts.perms.allow_assemble   = (perms_mask & 64u) != 0;
    opts.perms.allow_access     = (perms_mask & 128u) != 0;

    pv_combine_result res;
    memset(&res, 0, sizeof(res));
    bool ok = pv_combine_and_encrypt(ins, g_input_count, &opts, &res, g_err, sizeof(g_err));
    free(ins);
    pv_secure_zero(owner_derived, sizeof(owner_derived));

    /* Immediately wipe all copied input PDFs & unlock passwords from WASM heap */
    pv_wasm_inputs_reset();

    if (!ok) {
        pv_secure_zero(derived, sizeof(derived));
        if (res.bytes) { pv_secure_zero(res.bytes, res.len); free(res.bytes); }
        return 0;
    }

    uint8_t *final_bytes = res.bytes;
    size_t final_len = res.len;

    uint32_t mem_kib = vault_mem_kib ? vault_mem_kib : PV_VAULT_DEFAULT_MEM_KIB;
    if (mem_kib < 65536u) mem_kib = 65536u;
    if (mem_kib > 262144u) mem_kib = 262144u;
    uint32_t t_cost = vault_t_cost ? vault_t_cost : PV_VAULT_DEFAULT_T_COST;
    if (t_cost < 4u) t_cost = 4u;
    if (t_cost > 12u) t_cost = 12u;

    if (vault_mode) {
        uint8_t *vbytes = NULL;
        size_t vlen = 0;
        ok = pv_vault_encrypt(res.bytes, res.len, eff_pw,
                              mem_kib, t_cost, PV_VAULT_DEFAULT_LANES,
                              &vbytes, &vlen, g_err, sizeof(g_err));
        pv_secure_zero(res.bytes, res.len);
        free(res.bytes);
        if (!ok) {
            pv_secure_zero(derived, sizeof(derived));
            if (vbytes) { pv_secure_zero(vbytes, vlen); free(vbytes); }
            return 0;
        }
        final_bytes = vbytes;
        final_len = vlen;
    }
    pv_secure_zero(derived, sizeof(derived));

    g_out_buf = final_bytes;
    g_out_len = final_len;

    jbuf j;
    jb_init(&j);
    jb_raw(&j, "{\"total_pages\":"); jb_int(&j, res.total_pages);
    jb_raw(&j, ",\"deduped_streams\":"); jb_int(&j, res.deduped_streams);
    jb_raw(&j, ",\"sanitized_items\":"); jb_int(&j, res.sanitized_items);
    jb_raw(&j, ",\"encrypted\":"); jb_bool(&j, vault_mode ? true : res.encrypted);
    jb_raw(&j, ",\"vault\":"); jb_bool(&j, vault_mode);
    jb_raw(&j, ",\"vault_mem_mib\":"); jb_int(&j, vault_mode ? (long long)(mem_kib / 1024u) : 0);
    jb_raw(&j, ",\"used_keyfile\":"); jb_bool(&j, used_kf);
    jb_raw(&j, ",\"out_len\":"); jb_int(&j, (long long)final_len);
    jb_raw(&j, "}");
    if (j.oom) { pv_wasm_out_clear(); set_wasm_err("Out of memory."); return 0; }
    return 1;
}

/* ============================================================
   Signing & Editing API (Page Boxes + Vector/Image/Text Stamps)
   ============================================================ */
typedef struct {
    pv_pdf_edit e;
    char *owned_text;
    float *owned_ink;
    uint8_t *owned_rgb;
    uint8_t *owned_alpha;
} wasm_edit_item;

static wasm_edit_item *g_edits = NULL;
static size_t g_edit_count = 0;
static size_t g_edit_cap = 0;

PV_EXPORT("pv_edits_reset")
void pv_wasm_edits_reset(void) {
    for (size_t i = 0; i < g_edit_count; i++) {
        if (g_edits[i].owned_text) {
            pv_secure_zero(g_edits[i].owned_text, strlen(g_edits[i].owned_text));
            free(g_edits[i].owned_text);
        }
        if (g_edits[i].owned_ink) {
            pv_secure_zero(g_edits[i].owned_ink, g_edits[i].e.ink_pairs * 2 * sizeof(float));
            free(g_edits[i].owned_ink);
        }
        if (g_edits[i].owned_rgb) {
            pv_secure_zero(g_edits[i].owned_rgb, g_edits[i].e.rgb_len);
            free(g_edits[i].owned_rgb);
        }
        if (g_edits[i].owned_alpha) {
            pv_secure_zero(g_edits[i].owned_alpha, g_edits[i].e.alpha_len);
            free(g_edits[i].owned_alpha);
        }
    }
    free(g_edits);
    g_edits = NULL;
    g_edit_count = 0;
    g_edit_cap = 0;
}

static wasm_edit_item *alloc_edit_slot(void) {
    if (g_edit_count >= PV_WASM_MAX_EDITS) {
        set_wasm_err("Too many edits.");
        return NULL;
    }
    if (g_edit_count == g_edit_cap) {
        size_t ncap = g_edit_cap ? g_edit_cap * 2 : 16;
        wasm_edit_item *arr = (wasm_edit_item *)realloc(g_edits, ncap * sizeof(*arr));
        if (!arr) {
            set_wasm_err("Out of memory adding edit.");
            return NULL;
        }
        g_edits = arr;
        g_edit_cap = ncap;
    }
    wasm_edit_item *slot = &g_edits[g_edit_count++];
    memset(slot, 0, sizeof(*slot));
    return slot;
}

PV_EXPORT("pv_edits_add_text")
int pv_wasm_edits_add_text(int page_idx, double x, double y, double w, double h,
                           int font_id, double font_size,
                           uint32_t rgb, uint32_t bg_rgb, int has_bg,
                           const char *text) {
    g_err[0] = '\0';
    if (!text || !text[0]) return 1;
    wasm_edit_item *it = alloc_edit_slot();
    if (!it) return 0;
    it->owned_text = dup_str_safe(text);
    if (!it->owned_text) { g_edit_count--; set_wasm_err("Out of memory."); return 0; }
    it->e.kind = PV_EDIT_TEXT;
    it->e.page_index = page_idx;
    it->e.x = x; it->e.y = y; it->e.w = w; it->e.h = h;
    it->e.font_id = font_id;
    it->e.font_size = font_size;
    it->e.rgb = rgb;
    it->e.bg_rgb = bg_rgb;
    it->e.has_bg = (has_bg != 0);
    it->e.text = it->owned_text;
    return 1;
}

PV_EXPORT("pv_edits_add_ink")
int pv_wasm_edits_add_ink(int page_idx, double x, double y, double w, double h,
                          double stroke_width, uint32_t rgb,
                          const float *pts_xy, size_t pair_count) {
    g_err[0] = '\0';
    if (!pts_xy || pair_count == 0) return 1;
    if (pair_count > PV_WASM_MAX_INK_PAIRS) {
        set_wasm_err("Too many signature points.");
        return 0;
    }
    wasm_edit_item *it = alloc_edit_slot();
    if (!it) return 0;
    size_t bytes = pair_count * 2 * sizeof(float);
    it->owned_ink = (float *)malloc(bytes);
    if (!it->owned_ink) { g_edit_count--; set_wasm_err("Out of memory."); return 0; }
    memcpy(it->owned_ink, pts_xy, bytes);
    it->e.kind = PV_EDIT_INK;
    it->e.page_index = page_idx;
    it->e.x = x; it->e.y = y; it->e.w = w; it->e.h = h;
    it->e.stroke_width = stroke_width;
    it->e.rgb = rgb;
    it->e.ink_xy = it->owned_ink;
    it->e.ink_pairs = pair_count;
    return 1;
}

PV_EXPORT("pv_edits_add_image")
int pv_wasm_edits_add_image(int page_idx, double x, double y, double w, double h,
                            int img_w, int img_h,
                            const uint8_t *rgb_data, size_t rgb_len,
                            const uint8_t *alpha_data, size_t alpha_len,
                            int flate_compressed) {
    g_err[0] = '\0';
    if (!rgb_data || rgb_len == 0 || rgb_len > PV_WASM_MAX_INPUT_BYTES ||
        alpha_len > PV_WASM_MAX_INPUT_BYTES ||
        img_w <= 0 || img_h <= 0 || img_w > 20000 || img_h > 20000) {
        set_wasm_err("Invalid signature image buffer.");
        return 0;
    }
    if (!flate_compressed) {
        if ((size_t)img_w > (SIZE_MAX / (size_t)img_h) ||
            (size_t)img_w * (size_t)img_h > (SIZE_MAX / 3u) ||
            rgb_len != (size_t)img_w * (size_t)img_h * 3u) {
            set_wasm_err("Invalid signature image buffer.");
            return 0;
        }
        if (alpha_data && alpha_len > 0 && alpha_len != (size_t)img_w * (size_t)img_h) {
            set_wasm_err("Invalid signature image buffer.");
            return 0;
        }
    }
    wasm_edit_item *it = alloc_edit_slot();
    if (!it) return 0;
    it->owned_rgb = (uint8_t *)malloc(rgb_len);
    if (!it->owned_rgb) { g_edit_count--; set_wasm_err("Out of memory."); return 0; }
    memcpy(it->owned_rgb, rgb_data, rgb_len);

    if (alpha_data && alpha_len > 0) {
        it->owned_alpha = (uint8_t *)malloc(alpha_len);
        if (!it->owned_alpha) {
            pv_secure_zero(it->owned_rgb, rgb_len);
            free(it->owned_rgb);
            it->owned_rgb = NULL;
            g_edit_count--;
            set_wasm_err("Out of memory.");
            return 0;
        }
        memcpy(it->owned_alpha, alpha_data, alpha_len);
    }

    it->e.kind = PV_EDIT_IMAGE;
    it->e.page_index = page_idx;
    it->e.x = x; it->e.y = y; it->e.w = w; it->e.h = h;
    it->e.img_w = img_w;
    it->e.img_h = img_h;
    it->e.rgb_data = it->owned_rgb;
    it->e.rgb_len = rgb_len;
    it->e.alpha_data = it->owned_alpha;
    it->e.alpha_len = it->owned_alpha ? alpha_len : 0;
    it->e.flate_compressed = (flate_compressed != 0);
    return 1;
}

/* Secure redaction: replace a whole page with a rendered RGB image (redaction boxes burned in) */
PV_EXPORT("pv_edits_add_flatten")
int pv_wasm_edits_add_flatten(int page_idx, int img_w, int img_h,
                              const uint8_t *rgb_data, size_t rgb_len, int flate_compressed) {
    g_err[0] = '\0';
    if (!rgb_data || rgb_len == 0 || rgb_len > PV_WASM_MAX_INPUT_BYTES ||
        img_w <= 0 || img_h <= 0 || img_w > 20000 || img_h > 20000) {
        set_wasm_err("Invalid redaction page image.");
        return 0;
    }
    if (!flate_compressed &&
        ((size_t)img_w > (SIZE_MAX / (size_t)img_h) ||
         (size_t)img_w * (size_t)img_h > (SIZE_MAX / 3u) ||
         rgb_len != (size_t)img_w * (size_t)img_h * 3u)) {
        set_wasm_err("Redaction image size mismatch.");
        return 0;
    }
    wasm_edit_item *it = alloc_edit_slot();
    if (!it) return 0;
    it->owned_rgb = (uint8_t *)malloc(rgb_len);
    if (!it->owned_rgb) { g_edit_count--; set_wasm_err("Out of memory."); return 0; }
    memcpy(it->owned_rgb, rgb_data, rgb_len);
    it->e.kind = PV_EDIT_FLATTEN;
    it->e.page_index = page_idx;
    it->e.img_w = img_w;
    it->e.img_h = img_h;
    it->e.rgb_data = it->owned_rgb;
    it->e.rgb_len = rgb_len;
    it->e.flate_compressed = (flate_compressed != 0);
    return 1;
}

PV_EXPORT("pv_edits_add_shape")
int pv_wasm_edits_add_shape(int page_idx, int kind,
                            double x, double y, double w, double h,
                            double stroke_width, uint32_t rgb) {
    g_err[0] = '\0';
    if (kind != PV_EDIT_RECT && kind != PV_EDIT_CHECK && kind != PV_EDIT_CROSS) {
        set_wasm_err("Unknown shape kind.");
        return 0;
    }
    wasm_edit_item *it = alloc_edit_slot();
    if (!it) return 0;
    it->e.kind = (pv_edit_kind)kind;
    it->e.page_index = page_idx;
    it->e.x = x; it->e.y = y; it->e.w = w; it->e.h = h;
    it->e.stroke_width = stroke_width;
    it->e.rgb = rgb;
    return 1;
}

PV_EXPORT("pv_page_boxes_ex")
int pv_wasm_page_boxes_ex(const uint8_t *data, size_t len, const char *unlock_pw,
                          const uint8_t *kf, size_t kf_len) {
    g_err[0] = '\0';
    if (!data || len == 0) { set_wasm_err("Empty input file."); return 0; }
    if (len > PV_WASM_MAX_INPUT_BYTES) { set_wasm_err("PDF is too large."); return 0; }
    if (kf_len > PV_WASM_MAX_KEYFILE_BYTES) { set_wasm_err("Invalid keyfile length."); return 0; }

    const uint8_t *pdf_data = NULL;
    size_t pdf_len = 0;
    uint8_t *unvault = NULL;
    char derived[96] = {0};
    const char *eff_pw = unlock_pw;
    if ((unlock_pw && unlock_pw[0]) || (kf && kf_len > 0)) {
        /* Keep the typed password as the first try; derived is used for vault unlock
           and as a fallback inside pv_get_page_boxes via a second call if needed. */
        if (kf && kf_len > 0) {
            eff_pw = derive_effective_pw(unlock_pw, kf, kf_len, derived, NULL);
            if (!eff_pw) {
                set_wasm_err("Failed to hash keyfile.");
                return 0;
            }
        }
    }
    if (pv_is_vault_file(data, len)) {
        if (!vault_unlock_with_optional_kf(data, len, unlock_pw, kf, kf_len, &unvault, &pdf_len)) {
            pv_secure_zero(derived, sizeof(derived));
            return 0;
        }
        pdf_data = unvault;
        /* Inner PDF from a vault is plaintext. */
        unlock_pw = NULL;
        eff_pw = NULL;
    } else {
        pdf_data = data;
        pdf_len = len;
    }

    pv_page_box *boxes = NULL;
    size_t count = 0;
    const char *first_pw = (eff_pw && eff_pw[0]) ? eff_pw : unlock_pw;
    bool ok = pv_get_page_boxes(pdf_data, pdf_len, first_pw, &boxes, &count, g_err, sizeof(g_err));
    if (!ok && unlock_pw && unlock_pw[0] && first_pw != unlock_pw && strcmp(first_pw, unlock_pw) != 0) {
        ok = pv_get_page_boxes(pdf_data, pdf_len, unlock_pw, &boxes, &count, g_err, sizeof(g_err));
    }
    pv_secure_zero(derived, sizeof(derived));
    if (unvault) { pv_secure_zero(unvault, pdf_len); free(unvault); }
    if (!ok) return 0;

    jbuf j;
    jb_init(&j);
    jb_raw(&j, "[");
    for (size_t i = 0; i < count; i++) {
        if (i > 0) jb_raw(&j, ",");
        jb_raw(&j, "{\"w\":"); jb_fixed2(&j, boxes[i].width);
        jb_raw(&j, ",\"h\":"); jb_fixed2(&j, boxes[i].height);
        jb_raw(&j, ",\"rot\":"); jb_int(&j, boxes[i].rotate);
        jb_raw(&j, "}");
    }
    jb_raw(&j, "]");
    free(boxes);
    if (j.oom) {
        set_wasm_err("Out of memory building page boxes JSON.");
        return 0;
    }
    return 1;
}

PV_EXPORT("pv_apply_edits_ex")
int pv_wasm_apply_edits_ex(const uint8_t *data, size_t len, const char *unlock_pw,
                           const uint8_t *kf, size_t kf_len) {
    g_err[0] = '\0';
    pv_wasm_out_clear();

    if (!data || len == 0) {
        pv_wasm_edits_reset();
        set_wasm_err("Empty input file.");
        return 0;
    }
    if (len > PV_WASM_MAX_INPUT_BYTES) {
        pv_wasm_edits_reset();
        set_wasm_err("PDF is too large.");
        return 0;
    }
    if (kf_len > PV_WASM_MAX_KEYFILE_BYTES) {
        pv_wasm_edits_reset();
        set_wasm_err("Invalid keyfile length.");
        return 0;
    }

    const uint8_t *pdf_data = NULL;
    size_t pdf_len = 0;
    uint8_t *unvault = NULL;
    char derived[96] = {0};
    const char *stamp_pw = unlock_pw;
    if (pv_is_vault_file(data, len)) {
        if (!vault_unlock_with_optional_kf(data, len, unlock_pw, kf, kf_len, &unvault, &pdf_len)) {
            pv_wasm_edits_reset();
            return 0;
        }
        pdf_data = unvault;
        stamp_pw = NULL;
    } else {
        pdf_data = data;
        pdf_len = len;
        if (kf && kf_len > 0) {
            const char *eff = derive_effective_pw(unlock_pw, kf, kf_len, derived, NULL);
            if (!eff) {
                pv_wasm_edits_reset();
                set_wasm_err("Failed to hash keyfile.");
                return 0;
            }
            stamp_pw = unlock_pw; /* first try typed password; derived fallback below */
            (void)eff;
        }
    }

    pv_pdf_edit *arr = NULL;
    size_t n = g_edit_count;
    if (n > 0) {
        arr = (pv_pdf_edit *)calloc(n, sizeof(pv_pdf_edit));
        if (!arr) {
            if (unvault) { pv_secure_zero(unvault, pdf_len); free(unvault); }
            pv_secure_zero(derived, sizeof(derived));
            pv_wasm_edits_reset();
            set_wasm_err("Out of memory.");
            return 0;
        }
        for (size_t i = 0; i < n; i++) arr[i] = g_edits[i].e;
    }

    uint8_t *out_bytes = NULL;
    size_t out_len = 0;
    int total_pages = 0;
    const char *first_pw = (kf && kf_len > 0 && derived[0]) ? derived : stamp_pw;
    bool ok = pv_stamp_pdf(pdf_data, pdf_len, first_pw, arr, n,
                           &out_bytes, &out_len, &total_pages, g_err, sizeof(g_err));
    if (!ok && stamp_pw && stamp_pw[0] && first_pw != stamp_pw) {
        ok = pv_stamp_pdf(pdf_data, pdf_len, stamp_pw, arr, n,
                          &out_bytes, &out_len, &total_pages, g_err, sizeof(g_err));
    }

    free(arr);
    pv_secure_zero(derived, sizeof(derived));
    if (unvault) { pv_secure_zero(unvault, pdf_len); free(unvault); }
    pv_wasm_edits_reset();

    if (!ok) {
        if (out_bytes) { pv_secure_zero(out_bytes, out_len); free(out_bytes); }
        return 0;
    }

    g_out_buf = out_bytes;
    g_out_len = out_len;

    jbuf j;
    jb_init(&j);
    jb_raw(&j, "{\"total_pages\":"); jb_int(&j, total_pages);
    jb_raw(&j, ",\"applied_edits\":"); jb_int(&j, (long long)n);
    jb_raw(&j, ",\"out_len\":"); jb_int(&j, (long long)out_len);
    jb_raw(&j, "}");
    if (j.oom) { pv_wasm_out_clear(); set_wasm_err("Out of memory."); return 0; }
    return 1;
}
