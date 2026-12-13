#ifndef PV_CRYPTO_H
#define PV_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* Primitives (portable C in crypto_portable.c; randomness comes from the browser's
   crypto.getRandomValues in WebAssembly, /dev/urandom in native test builds) */
bool pv_random_bytes(uint8_t *out, size_t len);
void pv_secure_zero(void *ptr, size_t len);

bool pv_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool pv_sha384(const uint8_t *data, size_t len, uint8_t out[48]);
bool pv_sha512(const uint8_t *data, size_t len, uint8_t out[64]);
bool pv_md5(const uint8_t *data, size_t len, uint8_t out[16]);

/* AES-128 / AES-256 CBC (no padding: len must be multiple of 16) */
bool pv_aes_cbc_encrypt_nopad(const uint8_t *key, size_t key_len,
                              const uint8_t iv[16],
                              const uint8_t *in, size_t len, uint8_t *out);
bool pv_aes_cbc_decrypt_nopad(const uint8_t *key, size_t key_len,
                              const uint8_t iv[16],
                              const uint8_t *in, size_t len, uint8_t *out);

/* AES-256 ECB single 16-byte block */
bool pv_aes256_ecb_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
bool pv_aes256_ecb_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);

/* AES-256-GCM authenticated encryption (96-bit nonce, 128-bit auth tag) */
bool pv_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plain, size_t plain_len,
                           uint8_t *ct, uint8_t tag[16]);
bool pv_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[16], uint8_t *plain);

/* Portable helpers (implemented in crypto.c) */
void pv_rc4(const uint8_t *key, size_t key_len, const uint8_t *in, size_t len, uint8_t *out);
bool pv_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* AES CBC with prepended 16-byte IV and PKCS#7 padding (caller frees *out) */
bool pv_aes_cbc_encrypt_iv_pad(const uint8_t *key, size_t key_len,
                               const uint8_t *plain, size_t plain_len,
                               uint8_t **out, size_t *out_len);
bool pv_aes_cbc_decrypt_iv_pad(const uint8_t *key, size_t key_len,
                               const uint8_t *ct, size_t ct_len,
                               uint8_t **out, size_t *out_len);

/* UTF-8 password preparation: truncate to <= 127 bytes (the web app NFKC-normalizes before calling in) */
size_t pv_prepare_password_utf8(const char *pw, uint8_t out[128]);

/* ISO 32000-2 Algorithm 2.B (V=5, R=6 hardened KDF) */
bool pv_algorithm_2b(const uint8_t *pw, size_t pw_len,
                     const uint8_t salt8[8],
                     const uint8_t *udata, size_t udata_len,
                     uint8_t out32[32]);

/* Compute PDF 2.0 R=6 /Encrypt dictionary values */
typedef struct {
    uint8_t fek[32];
    uint8_t U[48];
    uint8_t O[48];
    uint8_t UE[32];
    uint8_t OE[32];
    uint8_t Perms[16];
    int32_t P;
    bool encrypt_metadata;
    bool generated_owner;
} pv_r6_params;

bool pv_r6_generate_params(const char *user_pw, const char *owner_pw,
                           int32_t permissions_p, bool encrypt_metadata,
                           pv_r6_params *out);

/* Authenticate User or Owner password for V=5 R=6; role receives "user" or "owner" */
bool pv_r6_authenticate(const uint8_t U[48], const uint8_t O[48],
                        const uint8_t UE[32], const uint8_t OE[32],
                        const uint8_t *Perms, size_t perms_len,
                        const char *password,
                        uint8_t out_fek[32], const char **out_role);

/* Authenticate User or Owner password for legacy Acrobat 9 V=5 R=5 */
bool pv_r5_authenticate(const uint8_t U[48], const uint8_t O[48],
                        const uint8_t UE[32], const uint8_t OE[32],
                        const char *password,
                        uint8_t out_fek[32], const char **out_role);

/* Authenticate legacy V=1..4 (R=2, 3, 4: RC4-40, RC4-128, AES-128) */
bool pv_legacy_authenticate(int R, int key_len_bytes, bool encrypt_metadata,
                            int32_t P, const uint8_t *id0, size_t id0_len,
                            const uint8_t *O, size_t O_len,
                            const uint8_t *U, size_t U_len,
                            const char *password,
                            uint8_t out_key[16], const char **out_role);

/* Compute per-object key for V=1..4 (Algorithm 1) */
size_t pv_legacy_object_key(const uint8_t *file_key, size_t key_len,
                            int obj_num, int gen_num, bool is_aes,
                            uint8_t out_key[16]);

#endif
