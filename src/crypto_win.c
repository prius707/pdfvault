#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"

static BCRYPT_ALG_HANDLE g_sha256 = NULL;
static BCRYPT_ALG_HANDLE g_sha384 = NULL;
static BCRYPT_ALG_HANDLE g_sha512 = NULL;
static BCRYPT_ALG_HANDLE g_md5    = NULL;
static BCRYPT_ALG_HANDLE g_aes_cbc = NULL;
static BCRYPT_ALG_HANDLE g_aes_ecb = NULL;
static BCRYPT_ALG_HANDLE g_aes_gcm = NULL;

static BCRYPT_ALG_HANDLE get_hash_alg(BCRYPT_ALG_HANDLE *slot, LPCWSTR alg_id) {
    BCRYPT_ALG_HANDLE h = (BCRYPT_ALG_HANDLE)InterlockedCompareExchangePointer((PVOID *)slot, NULL, NULL);
    if (h) return h;
    BCRYPT_ALG_HANDLE created = NULL;
    if (BCryptOpenAlgorithmProvider(&created, alg_id, NULL, 0) != 0) return NULL;
    BCRYPT_ALG_HANDLE prev = (BCRYPT_ALG_HANDLE)InterlockedCompareExchangePointer((PVOID *)slot, created, NULL);
    if (prev) {
        BCryptCloseAlgorithmProvider(created, 0);
        return prev;
    }
    return created;
}

static BCRYPT_ALG_HANDLE get_aes_alg(BCRYPT_ALG_HANDLE *slot, LPCWSTR chain_mode) {
    BCRYPT_ALG_HANDLE h = (BCRYPT_ALG_HANDLE)InterlockedCompareExchangePointer((PVOID *)slot, NULL, NULL);
    if (h) return h;
    BCRYPT_ALG_HANDLE created = NULL;
    if (BCryptOpenAlgorithmProvider(&created, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return NULL;
    ULONG mode_bytes = (ULONG)((wcslen(chain_mode) + 1) * sizeof(WCHAR));
    if (BCryptSetProperty(created, BCRYPT_CHAINING_MODE, (PUCHAR)chain_mode, mode_bytes, 0) != 0) {
        BCryptCloseAlgorithmProvider(created, 0);
        return NULL;
    }
    BCRYPT_ALG_HANDLE prev = (BCRYPT_ALG_HANDLE)InterlockedCompareExchangePointer((PVOID *)slot, created, NULL);
    if (prev) {
        BCryptCloseAlgorithmProvider(created, 0);
        return prev;
    }
    return created;
}

bool pv_random_bytes(uint8_t *out, size_t len) {
    if (len == 0) return true;
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

void pv_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) SecureZeroMemory(ptr, len);
}

static bool win_hash(BCRYPT_ALG_HANDLE *slot, LPCWSTR alg_id,
                     const uint8_t *data, size_t len, uint8_t *out, ULONG out_len) {
    BCRYPT_ALG_HANDLE hAlg = get_hash_alg(slot, alg_id);
    if (!hAlg) return false;

    DWORD obj_len = 0, cb = 0;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0) != 0)
        return false;

    uint8_t stack_buf[512];
    uint8_t *obj = obj_len <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(obj_len);
    if (!obj) return false;

    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;
    if (BCryptCreateHash(hAlg, &hHash, obj, obj_len, NULL, 0, 0) == 0) {
        if (BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0) == 0 &&
            BCryptFinishHash(hHash, out, out_len, 0) == 0) {
            ok = true;
        }
        BCryptDestroyHash(hHash);
    }
    if (obj != stack_buf) free(obj);
    return ok;
}

bool pv_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    return win_hash(&g_sha256, BCRYPT_SHA256_ALGORITHM, data, len, out, 32);
}

bool pv_sha384(const uint8_t *data, size_t len, uint8_t out[48]) {
    return win_hash(&g_sha384, BCRYPT_SHA384_ALGORITHM, data, len, out, 48);
}

bool pv_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    return win_hash(&g_sha512, BCRYPT_SHA512_ALGORITHM, data, len, out, 64);
}

bool pv_md5(const uint8_t *data, size_t len, uint8_t out[16]) {
    return win_hash(&g_md5, BCRYPT_MD5_ALGORITHM, data, len, out, 16);
}

static bool win_aes_crypt(BCRYPT_ALG_HANDLE *slot, LPCWSTR chain_mode, bool encrypt,
                          const uint8_t *key, size_t key_len,
                          const uint8_t *iv,
                          const uint8_t *in, size_t len, uint8_t *out) {
    if (len == 0) return true;
    if (len % 16 != 0) return false;
    BCRYPT_ALG_HANDLE hAlg = get_aes_alg(slot, chain_mode);
    if (!hAlg) return false;

    DWORD obj_len = 0, cb = 0;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0) != 0)
        return false;

    uint8_t stack_buf[1024];
    uint8_t *obj = obj_len <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(obj_len);
    if (!obj) return false;

    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;
    if (BCryptGenerateSymmetricKey(hAlg, &hKey, obj, obj_len, (PUCHAR)key, (ULONG)key_len, 0) == 0) {
        uint8_t iv_copy[16];
        PUCHAR iv_ptr = NULL;
        ULONG iv_len = 0;
        if (iv) {
            memcpy(iv_copy, iv, 16);
            iv_ptr = iv_copy;
            iv_len = 16;
        }
        ULONG out_cb = 0;
        NTSTATUS st = encrypt
            ? BCryptEncrypt(hKey, (PUCHAR)in, (ULONG)len, NULL, iv_ptr, iv_len, out, (ULONG)len, &out_cb, 0)
            : BCryptDecrypt(hKey, (PUCHAR)in, (ULONG)len, NULL, iv_ptr, iv_len, out, (ULONG)len, &out_cb, 0);
        ok = (st == 0 && out_cb == (ULONG)len);
        pv_secure_zero(iv_copy, sizeof(iv_copy));
        BCryptDestroyKey(hKey);
    }
    pv_secure_zero(obj, obj_len);
    if (obj != stack_buf) free(obj);
    return ok;
}

bool pv_aes_cbc_encrypt_nopad(const uint8_t *key, size_t key_len,
                              const uint8_t iv[16],
                              const uint8_t *in, size_t len, uint8_t *out) {
    return win_aes_crypt(&g_aes_cbc, BCRYPT_CHAIN_MODE_CBC, true, key, key_len, iv, in, len, out);
}

bool pv_aes_cbc_decrypt_nopad(const uint8_t *key, size_t key_len,
                              const uint8_t iv[16],
                              const uint8_t *in, size_t len, uint8_t *out) {
    return win_aes_crypt(&g_aes_cbc, BCRYPT_CHAIN_MODE_CBC, false, key, key_len, iv, in, len, out);
}

bool pv_aes256_ecb_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    return win_aes_crypt(&g_aes_ecb, BCRYPT_CHAIN_MODE_ECB, true, key, 32, NULL, in, 16, out);
}

bool pv_aes256_ecb_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    return win_aes_crypt(&g_aes_ecb, BCRYPT_CHAIN_MODE_ECB, false, key, 32, NULL, in, 16, out);
}

static bool win_aes256_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]) {
    BCRYPT_ALG_HANDLE hAlg = get_aes_alg(&g_aes_gcm, BCRYPT_CHAIN_MODE_GCM);
    if (!hAlg) return false;

    DWORD obj_len = 0, cb = 0;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0) != 0)
        return false;

    uint8_t stack_buf[1024];
    uint8_t *obj = obj_len <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(obj_len);
    if (!obj) return false;

    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;
    if (BCryptGenerateSymmetricKey(hAlg, &hKey, obj, obj_len, (PUCHAR)key, 32, 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = (PUCHAR)nonce;
        info.cbNonce = 12;
        info.pbAuthData = (PUCHAR)(aad_len ? aad : NULL);
        info.cbAuthData = (ULONG)aad_len;
        info.pbTag = tag;
        info.cbTag = 16;

        ULONG out_cb = 0;
        NTSTATUS st = encrypt
            ? BCryptEncrypt(hKey, (PUCHAR)in, (ULONG)len, &info, NULL, 0, out, (ULONG)len, &out_cb, 0)
            : BCryptDecrypt(hKey, (PUCHAR)in, (ULONG)len, &info, NULL, 0, out, (ULONG)len, &out_cb, 0);
        ok = (st == 0 && out_cb == (ULONG)len);
        BCryptDestroyKey(hKey);
    }
    pv_secure_zero(obj, obj_len);
    if (obj != stack_buf) free(obj);
    return ok;
}

bool pv_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plain, size_t plain_len,
                           uint8_t *ct, uint8_t tag[16]) {
    return win_aes256_gcm(true, key, nonce, aad, aad_len, plain, plain_len, ct, tag);
}

bool pv_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[16], uint8_t *plain) {
    uint8_t tag_copy[16];
    memcpy(tag_copy, tag, 16);
    bool ok = win_aes256_gcm(false, key, nonce, aad, aad_len, ct, ct_len, plain, tag_copy);
    pv_secure_zero(tag_copy, sizeof(tag_copy));
    return ok;
}

/* Windows Unicode NFKC normalization via built-in Normaliz.dll (matches the web app) */
size_t pv_prepare_password_utf8(const char *pw, uint8_t out[128]) {
    if (!pw || !pw[0]) return 0;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, pw, -1, NULL, 0);
    if (wlen > 1 && wlen < 1024) {
        WCHAR wbuf[1024], nbuf[1024];
        if (MultiByteToWideChar(CP_UTF8, 0, pw, -1, wbuf, 1024) > 0) {
            /* NFKC (SASLprep's normalization, ISO 32000-2 R=6) — identical to the web app */
            int nlen = NormalizeString(NormalizationKC, wbuf, -1, nbuf, 1024);
            if (nlen > 0) {
                char u8[1024];
                int u8len = WideCharToMultiByte(CP_UTF8, 0, nbuf, -1, u8, sizeof(u8), NULL, NULL);
                pv_secure_zero(wbuf, sizeof(wbuf));
                pv_secure_zero(nbuf, sizeof(nbuf));
                if (u8len > 1) {
                    size_t n = (size_t)(u8len - 1);
                    if (n > 127) n = 127;
                    memcpy(out, u8, n);
                    pv_secure_zero(u8, sizeof(u8));
                    return n;
                }
                pv_secure_zero(u8, sizeof(u8));
            }
            pv_secure_zero(wbuf, sizeof(wbuf));
        }
    }
    size_t n = strlen(pw);
    if (n > 127) n = 127;
    memcpy(out, pw, n);
    return n;
}

#endif
