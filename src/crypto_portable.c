#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"

#ifdef __wasm__
__attribute__((import_module("env"), import_name("pv_host_random")))
#endif
extern int pv_host_random(uint8_t *out, size_t len);

bool pv_random_bytes(uint8_t *out, size_t len) {
    if (len == 0) return true;
    return pv_host_random(out, len) == 0;
}

void pv_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    /* volatile unsigned char stores are well-defined for any object representation
       and cannot be optimized away. Casting to uint64_t* is undefined if the
       pointer is unaligned or the object's effective type is not uint64_t. */
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len >= 8) {
        p[0] = 0; p[1] = 0; p[2] = 0; p[3] = 0;
        p[4] = 0; p[5] = 0; p[6] = 0; p[7] = 0;
        p += 8;
        len -= 8;
    }
    while (len--) *p++ = 0;
}

size_t pv_prepare_password_utf8(const char *pw, uint8_t out[128]) {
    if (!pw) return 0;
    size_t n = strlen(pw);
    if (n > 127) n = 127;
    memcpy(out, pw, n);
    return n;
}

/* --- SHA-256 --- */
static inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static inline uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_block(uint32_t s[8], const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = rotr32(w[i-2],17)^rotr32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=s[0],bv=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e,6)^rotr32(e,11)^rotr32(e,25);
        uint32_t ch = (e&f)^((~e)&g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a,2)^rotr32(a,13)^rotr32(a,22);
        uint32_t maj = (a&bv)^(a&c)^(bv&c);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=bv; bv=a; a=t1+t2;
    }
    s[0]+=a; s[1]+=bv; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

void pv_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t s[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    size_t i = 0;
    for (; i + 64 <= len; i += 64) sha256_block(s, data + i);
    uint8_t blk[64];
    size_t rem = len - i;
    if (rem > 0) memcpy(blk, data + i, rem);
    blk[rem++] = 0x80;
    if (rem > 56) {
        memset(blk + rem, 0, 64 - rem);
        sha256_block(s, blk);
        rem = 0;
    }
    memset(blk + rem, 0, 56 - rem);
    uint64_t bits = (uint64_t)len * 8;
    for (int k = 0; k < 8; k++) blk[56 + k] = (uint8_t)(bits >> (56 - k * 8));
    sha256_block(s, blk);
    for (int k = 0; k < 8; k++) {
        out[k*4]   = (uint8_t)(s[k] >> 24);
        out[k*4+1] = (uint8_t)(s[k] >> 16);
        out[k*4+2] = (uint8_t)(s[k] >> 8);
        out[k*4+3] = (uint8_t)(s[k]);
    }
    pv_secure_zero(blk, sizeof(blk));
    pv_secure_zero(s, sizeof(s));
}

/* --- SHA-384 / SHA-512 --- */
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

static void sha512_block(uint64_t s[8], const uint8_t b[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = 0;
        for (int k = 0; k < 8; k++) w[i] = (w[i] << 8) | b[i*8 + k];
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i-15],1)^rotr64(w[i-15],8)^(w[i-15]>>7);
        uint64_t s1 = rotr64(w[i-2],19)^rotr64(w[i-2],61)^(w[i-2]>>6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a=s[0],bv=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e,14)^rotr64(e,18)^rotr64(e,41);
        uint64_t ch = (e&f)^((~e)&g);
        uint64_t t1 = h + S1 + ch + K512[i] + w[i];
        uint64_t S0 = rotr64(a,28)^rotr64(a,34)^rotr64(a,39);
        uint64_t maj = (a&bv)^(a&c)^(bv&c);
        uint64_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=bv; bv=a; a=t1+t2;
    }
    s[0]+=a; s[1]+=bv; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

static void sha512_core(const uint64_t init[8], const uint8_t *data, size_t len, uint8_t *out, int out_words) {
    uint64_t s[8];
    memcpy(s, init, sizeof(s));
    size_t i = 0;
    for (; i + 128 <= len; i += 128) sha512_block(s, data + i);
    uint8_t blk[128];
    size_t rem = len - i;
    if (rem > 0) memcpy(blk, data + i, rem);
    blk[rem++] = 0x80;
    if (rem > 112) {
        memset(blk + rem, 0, 128 - rem);
        sha512_block(s, blk);
        rem = 0;
    }
    memset(blk + rem, 0, 120 - rem);
    uint64_t bits = (uint64_t)len * 8;
    for (int k = 0; k < 8; k++) blk[120 + k] = (uint8_t)(bits >> (56 - k * 8));
    sha512_block(s, blk);
    for (int k = 0; k < out_words; k++)
        for (int j = 0; j < 8; j++)
            out[k*8 + j] = (uint8_t)(s[k] >> (56 - j * 8));
    pv_secure_zero(blk, sizeof(blk));
    pv_secure_zero(s, sizeof(s));
}

void pv_sha384(const uint8_t *data, size_t len, uint8_t out[48]) {
    static const uint64_t iv[8] = {
        0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL
    };
    sha512_core(iv, data, len, out, 6);
}

void pv_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    sha512_core(iv, data, len, out, 8);
}

/* --- MD5 (for legacy V=1..4 PDF decryption) --- */
static inline uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }

static void md5_block(uint32_t s[4], const uint8_t b[64]) {
    static const uint32_t T[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
    };
    static const uint8_t S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    uint32_t M[16];
    for (int i = 0; i < 16; i++)
        M[i] = (uint32_t)b[i*4] | ((uint32_t)b[i*4+1]<<8) | ((uint32_t)b[i*4+2]<<16) | ((uint32_t)b[i*4+3]<<24);
    uint32_t A=s[0], B=s[1], C=s[2], D=s[3];
    for (int i = 0; i < 64; i++) {
        uint32_t F, g;
        if (i < 16) { F = (B&C)|((~B)&D); g = (uint32_t)i; }
        else if (i < 32) { F = (D&B)|((~D)&C); g = (uint32_t)((5*i+1)&15); }
        else if (i < 48) { F = B^C^D; g = (uint32_t)((3*i+5)&15); }
        else { F = C^(B|(~D)); g = (uint32_t)((7*i)&15); }
        uint32_t tmp = D;
        D = C; C = B;
        B = B + rotl32(A + F + T[i] + M[g], S[i]);
        A = tmp;
    }
    s[0]+=A; s[1]+=B; s[2]+=C; s[3]+=D;
}

void pv_md5(const uint8_t *data, size_t len, uint8_t out[16]) {
    uint32_t s[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    size_t i = 0;
    for (; i + 64 <= len; i += 64) md5_block(s, data + i);
    uint8_t blk[64];
    size_t rem = len - i;
    if (rem > 0) memcpy(blk, data + i, rem);
    blk[rem++] = 0x80;
    if (rem > 56) {
        memset(blk + rem, 0, 64 - rem);
        md5_block(s, blk);
        rem = 0;
    }
    memset(blk + rem, 0, 56 - rem);
    uint64_t bits = (uint64_t)len * 8;
    for (int k = 0; k < 8; k++) blk[56 + k] = (uint8_t)(bits >> (k * 8));
    md5_block(s, blk);
    for (int k = 0; k < 4; k++) {
        out[k*4]   = (uint8_t)(s[k]);
        out[k*4+1] = (uint8_t)(s[k] >> 8);
        out[k*4+2] = (uint8_t)(s[k] >> 16);
        out[k*4+3] = (uint8_t)(s[k] >> 24);
    }
    pv_secure_zero(blk, sizeof(blk));
    pv_secure_zero(s, sizeof(s));
}

/* --- Constant-Time Bitsliced AES-128 / AES-256 (FIPS 197, zero lookup tables) --- */

static inline uint32_t load32_le(const uint8_t p[4]) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

/* Self-inverse 3-stage bit-matrix transpose:
   [blk, c1, c0 | r1, r0, k2, k1, k0]  <==>  [k2, k1, k0 | r1, r0, blk, c1, c0] */
#define SWAP_MOVE(a, b, mask, shift) do { \
    uint32_t _t = (((a) >> (shift)) ^ (b)) & (mask); \
    (a) ^= _t << (shift); \
    (b) ^= _t; \
} while (0)

static void aes_ortho(uint32_t q[8]) {
    SWAP_MOVE(q[0], q[4], 0x0f0f0f0fu, 4);
    SWAP_MOVE(q[1], q[5], 0x0f0f0f0fu, 4);
    SWAP_MOVE(q[2], q[6], 0x0f0f0f0fu, 4);
    SWAP_MOVE(q[3], q[7], 0x0f0f0f0fu, 4);

    SWAP_MOVE(q[0], q[2], 0x33333333u, 2);
    SWAP_MOVE(q[1], q[3], 0x33333333u, 2);
    SWAP_MOVE(q[4], q[6], 0x33333333u, 2);
    SWAP_MOVE(q[5], q[7], 0x33333333u, 2);

    SWAP_MOVE(q[0], q[1], 0x55555555u, 1);
    SWAP_MOVE(q[2], q[3], 0x55555555u, 1);
    SWAP_MOVE(q[4], q[5], 0x55555555u, 1);
    SWAP_MOVE(q[6], q[7], 0x55555555u, 1);
}

/* Boyar-Peralta (2010) 115-gate constant-time AES S-box across 32 bytes in parallel */
static void aes_bitslice_sbox(uint32_t q[8]) {
    uint32_t x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4];
    uint32_t x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];

    uint32_t y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5;
    uint32_t t0 = x1 ^ x2, y1 = t0 ^ x7, y4 = y1 ^ x3, y12 = y13 ^ y14;
    uint32_t y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8, t1 = x4 ^ y12;
    uint32_t y15 = t1 ^ x5, y20 = t1 ^ x1, y6 = y15 ^ x7, y10 = y15 ^ t0;
    uint32_t y11 = y20 ^ y9, y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8;
    uint32_t y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;

    uint32_t t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7;
    uint32_t t6 = t5 ^ t2, t7 = y13 & y16, t8 = y5 & y1, t9 = t8 ^ t7;
    uint32_t t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17;
    uint32_t t14 = t13 ^ t12, t15 = y8 & y10, t16 = t15 ^ t12, t17 = t4 ^ y20;
    uint32_t t18 = t6 ^ t16, t19 = t9 ^ t14, t20 = t11 ^ t16, t21 = t17 ^ t14;
    uint32_t t22 = t18 ^ y19, t23 = t19 ^ y21, t24 = t20 ^ y18;
    uint32_t t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27;
    uint32_t t29 = t28 ^ t22, t30 = t23 ^ t24, t31 = t22 ^ t26, t32 = t31 & t30;
    uint32_t t33 = t32 ^ t24, t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35;
    uint32_t t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38, t40 = t25 ^ t39;
    uint32_t t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37;
    uint32_t t45 = t42 ^ t41;

    uint32_t z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7, z3 = t43 & y16;
    uint32_t z4 = t40 & y1, z5 = t29 & y7, z6 = t42 & y11, z7 = t45 & y17;
    uint32_t z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3, z11 = t33 & y4;
    uint32_t z12 = t43 & y13, z13 = t40 & y5, z14 = t29 & y2, z15 = t42 & y9;
    uint32_t z16 = t45 & y14, z17 = t41 & y8;

    uint32_t t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10;
    uint32_t t50 = z2 ^ z12, t51 = z2 ^ z5, t52 = z7 ^ z8, t53 = z0 ^ z3;
    uint32_t t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53;
    uint32_t t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57, t61 = z14 ^ t57;
    uint32_t t62 = t52 ^ t58, t63 = t49 ^ t58, t64 = z4 ^ t59, t65 = t61 ^ t62;
    uint32_t t66 = z1 ^ t63, t67 = t64 ^ t65;

    uint32_t s0 = t59 ^ t63;
    uint32_t s6 = t56 ^ ~t62;
    uint32_t s7 = t48 ^ ~t60;
    uint32_t s3 = t53 ^ t66;
    uint32_t s4 = t51 ^ t66;
    uint32_t s5 = t47 ^ t65;
    uint32_t s1 = t64 ^ ~s3;
    uint32_t s2 = t55 ^ ~t67;

    q[0] = s7; q[1] = s6; q[2] = s5; q[3] = s4;
    q[4] = s3; q[5] = s2; q[6] = s1; q[7] = s0;
}

static void aes_bitslice_inv_affine(uint32_t q[8]) {
    uint32_t a[8];
    for (int i = 0; i < 8; i++) {
        a[i] = q[(i + 7) & 7] ^ q[(i + 5) & 7] ^ q[(i + 2) & 7];
    }
    a[0] = ~a[0];
    a[2] = ~a[2];
    memcpy(q, a, sizeof(a));
}

static void aes_bitslice_inv_sbox(uint32_t q[8]) {
    aes_bitslice_inv_affine(q);
    aes_bitslice_sbox(q);
    aes_bitslice_inv_affine(q);
}

static uint32_t aes_subword_ct(uint32_t w) {
    uint32_t q[8] = { w, 0, 0, 0, 0, 0, 0, 0 };
    aes_ortho(q);
    aes_bitslice_sbox(q);
    aes_ortho(q);
    return q[0];
}

static void aes_shift_rows(uint32_t q[8]) {
    for (int i = 0; i < 8; i++) {
        uint32_t x = q[i];
        q[i] = (x & 0x000000ffu)
             | ((x & 0x0000ee00u) >> 1) | ((x & 0x00001100u) << 3)
             | ((x & 0x00cc0000u) >> 2) | ((x & 0x00330000u) << 2)
             | ((x & 0x77000000u) << 1) | ((x & 0x88000000u) >> 3);
    }
}

static void aes_inv_shift_rows(uint32_t q[8]) {
    for (int i = 0; i < 8; i++) {
        uint32_t x = q[i];
        q[i] = (x & 0x000000ffu)
             | ((x & 0x00007700u) << 1) | ((x & 0x00008800u) >> 3)
             | ((x & 0x00cc0000u) >> 2) | ((x & 0x00330000u) << 2)
             | ((x & 0xee000000u) >> 1) | ((x & 0x11000000u) << 3);
    }
}

static void aes_mix_columns(uint32_t q[8]) {
    uint32_t d[8], s123[8];
    for (int i = 0; i < 8; i++) {
        uint32_t s0 = q[i];
        uint32_t s1 = rotr32(s0, 8);
        uint32_t s2 = rotr32(s0, 16);
        uint32_t s3 = rotr32(s0, 24);
        d[i] = s0 ^ s1;
        s123[i] = s1 ^ s2 ^ s3;
    }
    q[0] = d[7] ^ s123[0];
    q[1] = d[0] ^ d[7] ^ s123[1];
    q[2] = d[1] ^ s123[2];
    q[3] = d[2] ^ d[7] ^ s123[3];
    q[4] = d[3] ^ d[7] ^ s123[4];
    q[5] = d[4] ^ s123[5];
    q[6] = d[5] ^ s123[6];
    q[7] = d[6] ^ s123[7];
}

static void aes_inv_mix_columns(uint32_t q[8]) {
    /* M^-1 = M * M^2 where M^2(a)_r = a_r ^ 4*(a_r ^ a_{r+2}) */
    uint32_t u[8], u2[8], u4[8];
    for (int i = 0; i < 8; i++) u[i] = q[i] ^ rotr32(q[i], 16);
    u2[0] = u[7]; u2[1] = u[0] ^ u[7]; u2[2] = u[1]; u2[3] = u[2] ^ u[7];
    u2[4] = u[3] ^ u[7]; u2[5] = u[4]; u2[6] = u[5]; u2[7] = u[6];
    u4[0] = u2[7]; u4[1] = u2[0] ^ u2[7]; u4[2] = u2[1]; u4[3] = u2[2] ^ u2[7];
    u4[4] = u2[3] ^ u2[7]; u4[5] = u2[4]; u4[6] = u2[5]; u4[7] = u2[6];
    for (int i = 0; i < 8; i++) q[i] ^= u4[i];
    aes_mix_columns(q);
}

typedef struct {
    uint32_t rk[15][8]; /* pre-orthogonalized round keys duplicated for both block lanes */
    int nr;
} aes_ctx;

static void aes_init(aes_ctx *ctx, const uint8_t *key, size_t key_len) {
    static const uint8_t RCON[11] = {0,1,2,4,8,16,32,64,128,27,54};
    uint32_t w[60];
    int nk = (int)(key_len / 4);
    ctx->nr = nk + 6;
    for (int i = 0; i < nk; i++) w[i] = load32_le(key + i * 4);
    int total = 4 * (ctx->nr + 1);
    for (int i = nk; i < total; i++) {
        uint32_t t = w[i - 1];
        if (i % nk == 0) {
            t = aes_subword_ct(rotr32(t, 8)) ^ (uint32_t)RCON[i / nk];
        } else if (nk > 6 && (i % nk == 4)) {
            t = aes_subword_ct(t);
        }
        w[i] = w[i - nk] ^ t;
    }
    for (int r = 0; r <= ctx->nr; r++) {
        uint32_t q[8] = {
            w[r * 4 + 0], w[r * 4 + 1], w[r * 4 + 2], w[r * 4 + 3],
            w[r * 4 + 0], w[r * 4 + 1], w[r * 4 + 2], w[r * 4 + 3]
        };
        aes_ortho(q);
        memcpy(ctx->rk[r], q, sizeof(q));
    }
    pv_secure_zero(w, sizeof(w));
}

static void aes_enc_2blocks(const aes_ctx *ctx,
                            const uint8_t in0[16], const uint8_t in1[16],
                            uint8_t out0[16], uint8_t out1[16]) {
    uint32_t q[8] = {
        load32_le(in0 + 0), load32_le(in0 + 4), load32_le(in0 + 8), load32_le(in0 + 12),
        in1 ? load32_le(in1 + 0) : 0, in1 ? load32_le(in1 + 4) : 0,
        in1 ? load32_le(in1 + 8) : 0, in1 ? load32_le(in1 + 12) : 0
    };
    aes_ortho(q);
    for (int i = 0; i < 8; i++) q[i] ^= ctx->rk[0][i];
    for (int r = 1; r <= ctx->nr; r++) {
        aes_bitslice_sbox(q);
        aes_shift_rows(q);
        if (r < ctx->nr) aes_mix_columns(q);
        for (int i = 0; i < 8; i++) q[i] ^= ctx->rk[r][i];
    }
    aes_ortho(q);
    store32_le(out0 + 0, q[0]); store32_le(out0 + 4, q[1]);
    store32_le(out0 + 8, q[2]); store32_le(out0 + 12, q[3]);
    if (out1) {
        store32_le(out1 + 0, q[4]); store32_le(out1 + 4, q[5]);
        store32_le(out1 + 8, q[6]); store32_le(out1 + 12, q[7]);
    }
}

static void aes_dec_2blocks(const aes_ctx *ctx,
                            const uint8_t in0[16], const uint8_t in1[16],
                            uint8_t out0[16], uint8_t out1[16]) {
    uint32_t q[8] = {
        load32_le(in0 + 0), load32_le(in0 + 4), load32_le(in0 + 8), load32_le(in0 + 12),
        in1 ? load32_le(in1 + 0) : 0, in1 ? load32_le(in1 + 4) : 0,
        in1 ? load32_le(in1 + 8) : 0, in1 ? load32_le(in1 + 12) : 0
    };
    aes_ortho(q);
    for (int i = 0; i < 8; i++) q[i] ^= ctx->rk[ctx->nr][i];
    for (int r = ctx->nr - 1; r >= 0; r--) {
        aes_inv_shift_rows(q);
        aes_bitslice_inv_sbox(q);
        for (int i = 0; i < 8; i++) q[i] ^= ctx->rk[r][i];
        if (r > 0) aes_inv_mix_columns(q);
    }
    aes_ortho(q);
    store32_le(out0 + 0, q[0]); store32_le(out0 + 4, q[1]);
    store32_le(out0 + 8, q[2]); store32_le(out0 + 12, q[3]);
    if (out1) {
        store32_le(out1 + 0, q[4]); store32_le(out1 + 4, q[5]);
        store32_le(out1 + 8, q[6]); store32_le(out1 + 12, q[7]);
    }
}

static void aes_enc_block(const aes_ctx *ctx, const uint8_t in[16], uint8_t out[16]) {
    aes_enc_2blocks(ctx, in, NULL, out, NULL);
}

static void aes_dec_block(const aes_ctx *ctx, const uint8_t in[16], uint8_t out[16]) {
    aes_dec_2blocks(ctx, in, NULL, out, NULL);
}

bool pv_aes_cbc_encrypt_nopad(const uint8_t *key, size_t key_len,
                              const uint8_t iv[16],
                              const uint8_t *in, size_t len, uint8_t *out) {
    if (len % 16 != 0 || (key_len != 16 && key_len != 32)) return false;
    aes_ctx ctx;
    aes_init(&ctx, key, key_len);
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0; off < len; off += 16) {
        uint8_t x[16];
        for (int i = 0; i < 16; i++) x[i] = in[off + i] ^ prev[i];
        aes_enc_block(&ctx, x, out + off);
        memcpy(prev, out + off, 16);
    }
    pv_secure_zero(&ctx, sizeof(ctx));
    return true;
}

bool pv_aes_cbc_decrypt_nopad(const uint8_t *key, size_t key_len,
                              const uint8_t iv[16],
                              const uint8_t *in, size_t len, uint8_t *out) {
    if (len % 16 != 0 || (key_len != 16 && key_len != 32)) return false;
    aes_ctx ctx;
    aes_init(&ctx, key, key_len);
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    size_t off = 0;
    for (; off + 32 <= len; off += 32) {
        uint8_t c0[16], c1[16], d0[16], d1[16];
        memcpy(c0, in + off, 16);
        memcpy(c1, in + off + 16, 16);
        aes_dec_2blocks(&ctx, c0, c1, d0, d1);
        for (int i = 0; i < 16; i++) out[off + i] = d0[i] ^ prev[i];
        for (int i = 0; i < 16; i++) out[off + 16 + i] = d1[i] ^ c0[i];
        memcpy(prev, c1, 16);
    }
    if (off < len) {
        uint8_t cur[16], dec[16];
        memcpy(cur, in + off, 16);
        aes_dec_block(&ctx, cur, dec);
        for (int i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
    }
    pv_secure_zero(&ctx, sizeof(ctx));
    return true;
}

void pv_aes256_ecb_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    aes_ctx ctx;
    aes_init(&ctx, key, 32);
    aes_enc_block(&ctx, in, out);
    pv_secure_zero(&ctx, sizeof(ctx));
}

void pv_aes256_ecb_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    aes_ctx ctx;
    aes_init(&ctx, key, 32);
    aes_dec_block(&ctx, in, out);
    pv_secure_zero(&ctx, sizeof(ctx));
}

/* --- NIST SP 800-38D Constant-Time AES-256-GCM (branchless/tableless Karatsuba GHASH) --- */
typedef struct {
    uint64_t h0; /* bit-reversed high 64 bits of H */
    uint64_t h1; /* bit-reversed low 64 bits of H */
    uint64_t h01;
} ghash_key;

static inline uint64_t load64_be(const uint8_t p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static inline void store64_be(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)(v);
}

static inline uint64_t bitrev64(uint64_t v) {
    v = ((v & 0x5555555555555555ULL) << 1) | ((v >> 1) & 0x5555555555555555ULL);
    v = ((v & 0x3333333333333333ULL) << 2) | ((v >> 2) & 0x3333333333333333ULL);
    v = ((v & 0x0f0f0f0f0f0f0f0fULL) << 4) | ((v >> 4) & 0x0f0f0f0f0f0f0f0fULL);
    v = ((v & 0x00ff00ff00ff00ffULL) << 8) | ((v >> 8) & 0x00ff00ff00ff00ffULL);
    v = ((v & 0x0000ffff0000ffffULL) << 16) | ((v >> 16) & 0x0000ffff0000ffffULL);
    return (v << 32) | (v >> 32);
}

/* Constant-time 32x32 -> 64-bit carryless multiply over GF(2) (masked 4-bit lanes) */
static inline uint64_t bmul32(uint32_t x, uint32_t y) {
    uint64_t x0 = x & 0x11111111u, x1 = x & 0x22222222u;
    uint64_t x2 = x & 0x44444444u, x3 = x & 0x88888888u;
    uint64_t y0 = y & 0x11111111u, y1 = y & 0x22222222u;
    uint64_t y2 = y & 0x44444444u, y3 = y & 0x88888888u;
    uint64_t z0 = ((x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) & 0x1111111111111111ULL;
    uint64_t z1 = ((x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)) & 0x2222222222222222ULL;
    uint64_t z2 = ((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)) & 0x4444444444444444ULL;
    uint64_t z3 = ((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & 0x8888888888888888ULL;
    return z0 | z1 | z2 | z3;
}

static inline void bmul64(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo) {
    uint32_t a0 = (uint32_t)a, a1 = (uint32_t)(a >> 32);
    uint32_t b0 = (uint32_t)b, b1 = (uint32_t)(b >> 32);
    uint64_t z0 = bmul32(a0, b0);
    uint64_t z2 = bmul32(a1, b1);
    uint64_t z1 = bmul32(a0 ^ a1, b0 ^ b1) ^ z0 ^ z2;
    *lo = z0 ^ (z1 << 32);
    *hi = z2 ^ (z1 >> 32);
}

static void ghash_init(ghash_key *k, const uint8_t H[16]) {
    k->h0 = bitrev64(load64_be(H));
    k->h1 = bitrev64(load64_be(H + 8));
    k->h01 = k->h0 ^ k->h1;
}

/* Constant-time GF(2^128) multiply in bit-reversed representation: y *= H mod (t^128+t^7+t^2+t+1) */
static void ghash_mul_rev(uint64_t *y0, uint64_t *y1, const ghash_key *k) {
    uint64_t x0 = *y0, x1 = *y1;
    uint64_t p0h, p0l, p1h, p1l, p2h, p2l;
    bmul64(x0, k->h0, &p0h, &p0l);
    bmul64(x1, k->h1, &p2h, &p2l);
    bmul64(x0 ^ x1, k->h01, &p1h, &p1l);
    p1h ^= p0h ^ p2h;
    p1l ^= p0l ^ p2l;

    uint64_t d0 = p0l;
    uint64_t d1 = p0h ^ p1l;
    uint64_t d2 = p1h ^ p2l;
    uint64_t d3 = p2h;

    d2 ^= (d3 >> 63) ^ (d3 >> 62) ^ (d3 >> 57);
    d1 ^= (d3 << 1) ^ (d3 << 2) ^ (d3 << 7) ^ d3;
    d1 ^= (d2 >> 63) ^ (d2 >> 62) ^ (d2 >> 57);
    d0 ^= (d2 << 1) ^ (d2 << 2) ^ (d2 << 7) ^ d2;

    *y0 = d0;
    *y1 = d1;
}

static void ghash_update(uint64_t *y0, uint64_t *y1, const ghash_key *k, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off + 16 <= len) {
        *y0 ^= bitrev64(load64_be(data + off));
        *y1 ^= bitrev64(load64_be(data + off + 8));
        ghash_mul_rev(y0, y1, k);
        off += 16;
    }
    if (off < len) {
        uint8_t pad[16] = {0};
        memcpy(pad, data + off, len - off);
        *y0 ^= bitrev64(load64_be(pad));
        *y1 ^= bitrev64(load64_be(pad + 8));
        ghash_mul_rev(y0, y1, k);
    }
}

static void gcm_inc32(uint8_t ctr[16]) {
    uint32_t c = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
                 ((uint32_t)ctr[14] << 8)  | (uint32_t)ctr[15];
    c++;
    ctr[12] = (uint8_t)(c >> 24);
    ctr[13] = (uint8_t)(c >> 16);
    ctr[14] = (uint8_t)(c >> 8);
    ctr[15] = (uint8_t)(c);
}

static void gcm_compute_tag(const aes_ctx *ctx, const uint8_t H[16], const uint8_t J0[16],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct, size_t ct_len,
                            uint8_t tag[16]) {
    ghash_key gk;
    ghash_init(&gk, H);
    uint64_t y0 = 0, y1 = 0;
    if (aad && aad_len) ghash_update(&y0, &y1, &gk, aad, aad_len);
    if (ct && ct_len) ghash_update(&y0, &y1, &gk, ct, ct_len);
    uint8_t lens[16];
    uint64_t ab = (uint64_t)aad_len * 8, cb = (uint64_t)ct_len * 8;
    store64_be(lens, ab);
    store64_be(lens + 8, cb);
    ghash_update(&y0, &y1, &gk, lens, 16);
    uint8_t Y[16], S[16];
    store64_be(Y, bitrev64(y0));
    store64_be(Y + 8, bitrev64(y1));
    aes_enc_block(ctx, J0, S);
    for (int i = 0; i < 16; i++) tag[i] = Y[i] ^ S[i];
    pv_secure_zero(Y, sizeof(Y));
    pv_secure_zero(S, sizeof(S));
    pv_secure_zero(&gk, sizeof(gk));
}

static void gcm_ctr_crypt(const aes_ctx *ctx, const uint8_t J0[16],
                          const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t ctr0[16], ctr1[16], ks0[16], ks1[16];
    memcpy(ctr0, J0, 16);
    size_t off = 0;
    for (; off + 32 <= len; off += 32) {
        gcm_inc32(ctr0);
        memcpy(ctr1, ctr0, 16);
        gcm_inc32(ctr1);
        aes_enc_2blocks(ctx, ctr0, ctr1, ks0, ks1);
        for (size_t i = 0; i < 16; i++) out[off + i] = in[off + i] ^ ks0[i];
        for (size_t i = 0; i < 16; i++) out[off + 16 + i] = in[off + 16 + i] ^ ks1[i];
        memcpy(ctr0, ctr1, 16);
    }
    for (; off < len; off += 16) {
        gcm_inc32(ctr0);
        aes_enc_block(ctx, ctr0, ks0);
        size_t take = len - off;
        if (take > 16) take = 16;
        for (size_t i = 0; i < take; i++) out[off + i] = in[off + i] ^ ks0[i];
    }
    pv_secure_zero(ks0, sizeof(ks0));
    pv_secure_zero(ks1, sizeof(ks1));
}

void pv_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plain, size_t plain_len,
                           uint8_t *ct, uint8_t tag[16]) {
    aes_ctx ctx;
    aes_init(&ctx, key, 32);
    uint8_t zero[16] = {0}, H[16], J0[16] = {0};
    aes_enc_block(&ctx, zero, H);
    memcpy(J0, nonce, 12);
    J0[15] = 1;
    gcm_ctr_crypt(&ctx, J0, plain, plain_len, ct);
    gcm_compute_tag(&ctx, H, J0, aad, aad_len, ct, plain_len, tag);
    pv_secure_zero(&ctx, sizeof(ctx));
    pv_secure_zero(H, sizeof(H));
}

bool pv_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[16], uint8_t *plain) {
    aes_ctx ctx;
    aes_init(&ctx, key, 32);
    uint8_t zero[16] = {0}, H[16], J0[16] = {0}, calc_tag[16];
    aes_enc_block(&ctx, zero, H);
    memcpy(J0, nonce, 12);
    J0[15] = 1;
    gcm_compute_tag(&ctx, H, J0, aad, aad_len, ct, ct_len, calc_tag);
    bool ok = pv_ct_equal(calc_tag, tag, 16);
    if (ok) gcm_ctr_crypt(&ctx, J0, ct, ct_len, plain);
    pv_secure_zero(&ctx, sizeof(ctx));
    pv_secure_zero(H, sizeof(H));
    pv_secure_zero(calc_tag, sizeof(calc_tag));
    return ok;
}
