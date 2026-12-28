#ifndef PV_VAULT_H
#define PV_VAULT_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define PV_VAULT_HEADER_LEN 66
#define PV_VAULT_TAG_LEN    16
#define PV_VAULT_DEFAULT_MEM_KIB 65536u /* 64 MiB memory-hard RAM per guess */
#define PV_VAULT_DEFAULT_T_COST  4u     /* 4 passes */
#define PV_VAULT_DEFAULT_LANES   1u
/* Decrypt/inspect reject anything outside the range this app will write.
   A crafted header must not be able to demand 512 MiB × 64 passes × 16 lanes. */
#define PV_VAULT_MIN_MEM_KIB 65536u
#define PV_VAULT_MAX_MEM_KIB 262144u
#define PV_VAULT_MIN_T_COST  4u
#define PV_VAULT_MAX_T_COST  12u
#define PV_VAULT_MIN_LANES   1u
#define PV_VAULT_MAX_LANES   1u

typedef struct {
    uint32_t mem_kib;
    uint32_t t_cost;
    uint32_t lanes;
    size_t payload_len;
    char password_status[64];
} pv_vault_report;

bool pv_is_vault_file(const uint8_t *data, size_t len);

/* Encrypt raw PDF bytes with RFC 9106 Argon2id (64 MiB, 4 passes) + AES-256-GCM. Caller frees *out. */
bool pv_vault_encrypt(const uint8_t *plain, size_t plain_len, const char *password,
                      uint32_t mem_kib, uint32_t t_cost, uint32_t lanes,
                      uint8_t **out, size_t *out_len,
                      char *err_buf, size_t err_cap);

/* Decrypt & authenticate a .pdfvault file. Rejects wrong password or 1-bit tamper. Caller frees *out. */
bool pv_vault_decrypt(const uint8_t *vault, size_t vault_len, const char *password,
                      uint8_t **out, size_t *out_len,
                      char *err_buf, size_t err_cap);

/* Inspect a .pdfvault header & optionally verify a password. */
bool pv_vault_inspect(const uint8_t *vault, size_t vault_len, const char *test_password,
                      pv_vault_report *out, char *err_buf, size_t err_cap);

#endif
