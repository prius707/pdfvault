#include <stdlib.h>
#include <string.h>
#include "argon2.h"
#include "crypto.h"

/* ============================================================
   RFC 7693 BLAKE2b
   ============================================================ */
static const uint64_t B2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t B2B_SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15 },
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3 },
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8 },
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13 },
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9 },
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11 },
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10 },
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5 },
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15 },
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3 }
};

static inline uint64_t ror64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }

static inline uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)p[0]       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (i * 8));
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t buf[128];
    size_t buflen;
    size_t outlen;
} b2b_state;

#define B2B_G(r, i, a, b, c, d) do { \
    a = a + b + m[B2B_SIGMA[r][2*(i)+0]]; \
    d = ror64(d ^ a, 32); \
    c = c + d; \
    b = ror64(b ^ c, 24); \
    a = a + b + m[B2B_SIGMA[r][2*(i)+1]]; \
    d = ror64(d ^ a, 16); \
    c = c + d; \
    b = ror64(b ^ c, 63); \
} while (0)

static void b2b_compress(b2b_state *S, const uint8_t block[128], bool last) {
    uint64_t v[16], m[16];
    for (int i = 0; i < 8; i++) { v[i] = S->h[i]; v[i + 8] = B2B_IV[i]; }
    v[12] ^= S->t[0];
    v[13] ^= S->t[1];
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; i++) m[i] = load64_le(block + i * 8);

    for (int r = 0; r < 12; r++) {
        B2B_G(r, 0, v[0], v[4], v[ 8], v[12]);
        B2B_G(r, 1, v[1], v[5], v[ 9], v[13]);
        B2B_G(r, 2, v[2], v[6], v[10], v[14]);
        B2B_G(r, 3, v[3], v[7], v[11], v[15]);
        B2B_G(r, 4, v[0], v[5], v[10], v[15]);
        B2B_G(r, 5, v[1], v[6], v[11], v[12]);
        B2B_G(r, 6, v[2], v[7], v[ 8], v[13]);
        B2B_G(r, 7, v[3], v[4], v[ 9], v[14]);
    }
    for (int i = 0; i < 8; i++) S->h[i] ^= v[i] ^ v[i + 8];
    pv_secure_zero(v, sizeof(v));
    pv_secure_zero(m, sizeof(m));
}

static void b2b_init(b2b_state *S, size_t out_len) {
    memset(S, 0, sizeof(*S));
    memcpy(S->h, B2B_IV, sizeof(B2B_IV));
    S->h[0] ^= 0x01010000ULL ^ (uint64_t)out_len;
    S->outlen = out_len;
}

static void b2b_update(b2b_state *S, const uint8_t *in, size_t in_len) {
    while (in_len > 0) {
        if (S->buflen == 128) {
            S->t[0] += 128;
            if (S->t[0] < 128) S->t[1]++;
            b2b_compress(S, S->buf, false);
            S->buflen = 0;
        }
        size_t take = 128 - S->buflen;
        if (take > in_len) take = in_len;
        memcpy(S->buf + S->buflen, in, take);
        S->buflen += take;
        in += take;
        in_len -= take;
    }
}

static void b2b_update_u32(b2b_state *S, uint32_t v) {
    uint8_t b[4];
    store32_le(b, v);
    b2b_update(S, b, 4);
}

static void b2b_final(b2b_state *S, uint8_t *out) {
    S->t[0] += (uint64_t)S->buflen;
    if (S->t[0] < (uint64_t)S->buflen) S->t[1]++;
    memset(S->buf + S->buflen, 0, 128 - S->buflen);
    b2b_compress(S, S->buf, true);
    uint8_t tmp[64];
    for (int i = 0; i < 8; i++) store64_le(tmp + i * 8, S->h[i]);
    memcpy(out, tmp, S->outlen);
    pv_secure_zero(tmp, sizeof(tmp));
    pv_secure_zero(S, sizeof(*S));
}

static bool pv_blake2b(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    if (out_len < 1 || out_len > 64) return false;
    b2b_state S;
    b2b_init(&S, out_len);
    if (in && in_len) b2b_update(&S, in, in_len);
    b2b_final(&S, out);
    return true;
}

/* ============================================================
   RFC 9106 Argon2id (Type=2, Version=0x13)
   ============================================================ */
typedef struct {
    uint64_t v[128]; /* 1024-byte block */
} a2_block;

static void blake2b_long(const uint8_t *in, size_t in_len, uint8_t *out, uint32_t out_len) {
    uint8_t len_le[4];
    store32_le(len_le, out_len);
    b2b_state S;
    if (out_len <= 64) {
        b2b_init(&S, out_len);
        b2b_update(&S, len_le, 4);
        b2b_update(&S, in, in_len);
        b2b_final(&S, out);
        return;
    }
    uint8_t buf[64];
    b2b_init(&S, 64);
    b2b_update(&S, len_le, 4);
    b2b_update(&S, in, in_len);
    b2b_final(&S, buf);
    memcpy(out, buf, 32);
    uint32_t pos = 32;
    while (out_len - pos > 64) {
        pv_blake2b(buf, 64, buf, 64);
        memcpy(out + pos, buf, 32);
        pos += 32;
    }
    uint32_t rem = out_len - pos;
    pv_blake2b(buf, 64, out + pos, rem);
    pv_secure_zero(buf, sizeof(buf));
}

static inline uint64_t fBlaMka(uint64_t x, uint64_t y) {
    uint64_t xy = (uint64_t)(uint32_t)x * (uint64_t)(uint32_t)y;
    return x + y + 2 * xy;
}

#define A2_G(a, b, c, d) do { \
    a = fBlaMka(a, b); d = ror64(d ^ a, 32); \
    c = fBlaMka(c, d); b = ror64(b ^ c, 24); \
    a = fBlaMka(a, b); d = ror64(d ^ a, 16); \
    c = fBlaMka(c, d); b = ror64(b ^ c, 63); \
} while (0)

#define BLAMKA_ROUND(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) do { \
    A2_G(v0, v4, v8,  v12); \
    A2_G(v1, v5, v9,  v13); \
    A2_G(v2, v6, v10, v14); \
    A2_G(v3, v7, v11, v15); \
    A2_G(v0, v5, v10, v15); \
    A2_G(v1, v6, v11, v12); \
    A2_G(v2, v7, v8,  v13); \
    A2_G(v3, v4, v9,  v14); \
} while (0)

static void fill_block(const a2_block *prev, const a2_block *ref, a2_block *next,
                       bool with_xor, a2_block *R, a2_block *Z) {
    for (int i = 0; i < 128; i++) R->v[i] = ref->v[i] ^ prev->v[i];
    *Z = *R;

    /* Row-wise permutation (register-local to avoid pointer aliasing reloads) */
    for (int i = 0; i < 8; i++) {
        uint64_t *p = &Z->v[16 * i];
        uint64_t v0 = p[0], v1 = p[1], v2 = p[2], v3 = p[3];
        uint64_t v4 = p[4], v5 = p[5], v6 = p[6], v7 = p[7];
        uint64_t v8 = p[8], v9 = p[9], v10 = p[10], v11 = p[11];
        uint64_t v12 = p[12], v13 = p[13], v14 = p[14], v15 = p[15];
        BLAMKA_ROUND(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15);
        p[0] = v0; p[1] = v1; p[2] = v2; p[3] = v3;
        p[4] = v4; p[5] = v5; p[6] = v6; p[7] = v7;
        p[8] = v8; p[9] = v9; p[10] = v10; p[11] = v11;
        p[12] = v12; p[13] = v13; p[14] = v14; p[15] = v15;
    }
    /* Column-wise permutation */
    for (int i = 0; i < 8; i++) {
        uint64_t *p = Z->v;
        uint64_t v0 = p[2*i],     v1 = p[2*i+1],   v2 = p[2*i+16],  v3 = p[2*i+17];
        uint64_t v4 = p[2*i+32],  v5 = p[2*i+33],  v6 = p[2*i+48],  v7 = p[2*i+49];
        uint64_t v8 = p[2*i+64],  v9 = p[2*i+65],  v10 = p[2*i+80], v11 = p[2*i+81];
        uint64_t v12 = p[2*i+96], v13 = p[2*i+97], v14 = p[2*i+112], v15 = p[2*i+113];
        BLAMKA_ROUND(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15);
        p[2*i] = v0;     p[2*i+1] = v1;   p[2*i+16] = v2;  p[2*i+17] = v3;
        p[2*i+32] = v4;  p[2*i+33] = v5;  p[2*i+48] = v6;  p[2*i+49] = v7;
        p[2*i+64] = v8;  p[2*i+65] = v9;  p[2*i+80] = v10; p[2*i+81] = v11;
        p[2*i+96] = v12; p[2*i+97] = v13; p[2*i+112] = v14; p[2*i+113] = v15;
    }

    if (with_xor) {
        for (int i = 0; i < 128; i++) next->v[i] ^= R->v[i] ^ Z->v[i];
    } else {
        for (int i = 0; i < 128; i++) next->v[i] = R->v[i] ^ Z->v[i];
    }
}

static void next_addresses(a2_block *addr_blk, a2_block *input_blk, a2_block *R, a2_block *Z) {
    static const a2_block zero_blk = {{0}};
    input_blk->v[6]++;
    fill_block(&zero_blk, input_blk, addr_blk, false, R, Z);
    fill_block(&zero_blk, addr_blk, addr_blk, false, R, Z);
}

static uint32_t index_alpha(uint32_t pass, uint32_t slice, uint32_t index,
                            uint32_t seg_len, uint32_t lane_len,
                            uint32_t pseudo_rand, bool same_lane) {
    uint32_t ref_area_size;
    if (pass == 0) {
        if (slice == 0) {
            ref_area_size = index - 1;
        } else if (same_lane) {
            ref_area_size = slice * seg_len + index - 1;
        } else {
            ref_area_size = slice * seg_len + ((index == 0) ? (uint32_t)(-1) : 0);
        }
    } else {
        if (same_lane) {
            ref_area_size = lane_len - seg_len + index - 1;
        } else {
            ref_area_size = lane_len - seg_len + ((index == 0) ? (uint32_t)(-1) : 0);
        }
    }

    uint64_t rel_pos = (uint64_t)pseudo_rand;
    rel_pos = (rel_pos * rel_pos) >> 32;
    rel_pos = (uint64_t)ref_area_size - 1 - (((uint64_t)ref_area_size * rel_pos) >> 32);

    uint32_t start_pos = 0;
    if (pass != 0) {
        start_pos = (slice == 3) ? 0 : (slice + 1) * seg_len;
    }
    return (uint32_t)((start_pos + rel_pos) % lane_len);
}

bool pv_argon2id(const uint8_t *pwd, size_t pwd_len,
                 const uint8_t *salt, size_t salt_len,
                 uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes,
                 uint8_t *out, size_t out_len) {
    if (lanes == 0 || lanes > 0x00ffffffu || t_cost == 0 || out_len < 4 || out_len > 1024 ||
        pwd_len > UINT32_MAX || salt_len > UINT32_MAX) return false;
    uint32_t m_prime = m_cost_kib;
    if (m_prime < 8 * lanes) m_prime = 8 * lanes;
    uint32_t seg_len = m_prime / (4 * lanes);
    uint32_t lane_len = seg_len * 4;
    uint32_t total_blocks = lane_len * lanes;

    a2_block *mem = (a2_block *)calloc(total_blocks, sizeof(a2_block));
    if (!mem) return false;

    /* H0 = BLAKE2b-64(p, T, m, t, v=0x13, y=2, len(P), P, len(S), S, len(K)=0, len(X)=0) */
    uint8_t H0[64];
    b2b_state S;
    b2b_init(&S, 64);
    b2b_update_u32(&S, lanes);
    b2b_update_u32(&S, (uint32_t)out_len);
    b2b_update_u32(&S, m_cost_kib);
    b2b_update_u32(&S, t_cost);
    b2b_update_u32(&S, 0x13); /* version 19 */
    b2b_update_u32(&S, 2);    /* Argon2id */
    b2b_update_u32(&S, (uint32_t)pwd_len);
    if (pwd && pwd_len) b2b_update(&S, pwd, pwd_len);
    b2b_update_u32(&S, (uint32_t)salt_len);
    if (salt && salt_len) b2b_update(&S, salt, salt_len);
    b2b_update_u32(&S, 0); /* secret len */
    b2b_update_u32(&S, 0); /* associated data len */
    b2b_final(&S, H0);

    /* Initial two blocks per lane */
    uint8_t seed[72], blk_bytes[1024];
    memcpy(seed, H0, 64);
    for (uint32_t l = 0; l < lanes; l++) {
        store32_le(seed + 68, l);
        for (uint32_t b = 0; b < 2; b++) {
            store32_le(seed + 64, b);
            blake2b_long(seed, 72, blk_bytes, 1024);
            a2_block *dst = &mem[l * lane_len + b];
            for (int k = 0; k < 128; k++) dst->v[k] = load64_le(blk_bytes + k * 8);
        }
    }
    pv_secure_zero(H0, sizeof(H0));
    pv_secure_zero(seed, sizeof(seed));
    pv_secure_zero(blk_bytes, sizeof(blk_bytes));

    /* Fill passes and slices (reuse scratch blocks and wipe once after all passes) */
    a2_block scratch_r, scratch_z;
    for (uint32_t pass = 0; pass < t_cost; pass++) {
        for (uint32_t slice = 0; slice < 4; slice++) {
            bool data_indep = (pass == 0 && slice < 2);
            for (uint32_t lane = 0; lane < lanes; lane++) {
                a2_block addr_blk = {{0}}, input_blk = {{0}};
                if (data_indep) {
                    input_blk.v[0] = pass;
                    input_blk.v[1] = lane;
                    input_blk.v[2] = slice;
                    input_blk.v[3] = total_blocks;
                    input_blk.v[4] = t_cost;
                    input_blk.v[5] = 2; /* Argon2id */
                }
                uint32_t start_idx = (pass == 0 && slice == 0) ? 2 : 0;
                if (data_indep && start_idx > 0) {
                    next_addresses(&addr_blk, &input_blk, &scratch_r, &scratch_z);
                }
                uint32_t cur_off = lane * lane_len + slice * seg_len + start_idx;

                for (uint32_t idx = start_idx; idx < seg_len; idx++, cur_off++) {
                    uint32_t prev_off = (cur_off % lane_len == 0)
                        ? (cur_off + lane_len - 1)
                        : (cur_off - 1);

                    uint64_t prand;
                    if (data_indep) {
                        if (idx % 128 == 0) next_addresses(&addr_blk, &input_blk, &scratch_r, &scratch_z);
                        prand = addr_blk.v[idx % 128];
                    } else {
                        prand = mem[prev_off].v[0];
                    }

                    uint32_t ref_lane = (uint32_t)((prand >> 32) % lanes);
                    if (pass == 0 && slice == 0) ref_lane = lane;

                    uint32_t ref_idx = index_alpha(pass, slice, idx, seg_len, lane_len,
                                                   (uint32_t)(prand & 0xffffffffu),
                                                   ref_lane == lane);
                    const a2_block *ref_blk = &mem[ref_lane * lane_len + ref_idx];
                    fill_block(&mem[prev_off], ref_blk, &mem[cur_off], pass > 0, &scratch_r, &scratch_z);
                }
            }
        }
    }
    pv_secure_zero(&scratch_r, sizeof(scratch_r));
    pv_secure_zero(&scratch_z, sizeof(scratch_z));

    /* Finalize: XOR last block of every lane, then H'(C, out_len) */
    a2_block final_blk = mem[lane_len - 1];
    for (uint32_t l = 1; l < lanes; l++) {
        const a2_block *lb = &mem[l * lane_len + lane_len - 1];
        for (int k = 0; k < 128; k++) final_blk.v[k] ^= lb->v[k];
    }
    uint8_t final_bytes[1024];
    for (int k = 0; k < 128; k++) store64_le(final_bytes + k * 8, final_blk.v[k]);
    blake2b_long(final_bytes, 1024, out, (uint32_t)out_len);

    pv_secure_zero(final_bytes, sizeof(final_bytes));
    pv_secure_zero(&final_blk, sizeof(final_blk));
    pv_secure_zero(mem, (size_t)total_blocks * sizeof(a2_block));
    free(mem);
    return true;
}
