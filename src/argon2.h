#ifndef PV_ARGON2_H
#define PV_ARGON2_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* RFC 7693 BLAKE2b (1 <= out_len <= 64) */
bool pv_blake2b(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

/* RFC 9106 Argon2id (v=0x13, type=2) memory-hard key derivation */
bool pv_argon2id(const uint8_t *pwd, size_t pwd_len,
                 const uint8_t *salt, size_t salt_len,
                 uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes,
                 uint8_t *out, size_t out_len);

#endif
