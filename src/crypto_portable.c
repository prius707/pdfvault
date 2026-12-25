#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __wasm__
#include <fcntl.h>
#include <unistd.h>
#endif
#include "crypto.h"

#ifdef __wasm__
__attribute__((import_module("env"), import_name("pv_host_random")))
extern int pv_host_random(uint8_t *out, size_t len);

bool pv_random_bytes(uint8_t *out, size_t len) {
    if (len == 0) return true;
    return pv_host_random(out, len) == 0;
}
#else
bool pv_random_bytes(uint8_t *out, size_t len) {
    if (len == 0) return true;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n <= 0) { close(fd); return false; }
        got += (size_t)n;
    }
    close(fd);
    return true;
}
#endif

void pv_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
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

bool pv_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t s[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    size_t i = 0;
    for (; i + 64 <= len; i += 64) sha256_block(s, data + i);
    uint8_t blk[64];
    size_t rem = len - i;
    memcpy(blk, data + i, rem);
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
    return true;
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
    memcpy(blk, data + i, rem);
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
}

bool pv_sha384(const uint8_t *data, size_t len, uint8_t out[48]) {
    static const uint64_t iv[8] = {
        0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL
    };
    sha512_core(iv, data, len, out, 6);
    return true;
}

bool pv_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    sha512_core(iv, data, len, out, 8);
    return true;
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

bool pv_md5(const uint8_t *data, size_t len, uint8_t out[16]) {
    uint32_t s[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    size_t i = 0;
    for (; i + 64 <= len; i += 64) md5_block(s, data + i);
    uint8_t blk[64];
    size_t rem = len - i;
    memcpy(blk, data + i, rem);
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
    return true;
}

/* --- AES-128 / AES-256 (FIPS 197) --- */
static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RSBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

typedef struct {
    uint8_t rk[240];
    int nr;
} aes_ctx;

static void aes_init(aes_ctx *ctx, const uint8_t *key, size_t key_len) {
    static const uint8_t RCON[11] = {0,1,2,4,8,16,32,64,128,27,54};
    int nk = (int)(key_len / 4);
    ctx->nr = nk + 6;
    memcpy(ctx->rk, key, key_len);
    int total = 4 * (ctx->nr + 1);
    for (int i = nk; i < total; i++) {
        uint8_t t[4];
        memcpy(t, ctx->rk + (i - 1) * 4, 4);
        if (i % nk == 0) {
            uint8_t tmp = t[0];
            t[0] = SBOX[t[1]] ^ RCON[i / nk];
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[tmp];
        } else if (nk > 6 && (i % nk == 4)) {
            for (int j = 0; j < 4; j++) t[j] = SBOX[t[j]];
        }
        for (int j = 0; j < 4; j++)
            ctx->rk[i * 4 + j] = ctx->rk[(i - nk) * 4 + j] ^ t[j];
    }
}

static void aes_enc_block(const aes_ctx *ctx, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ ctx->rk[i];
    for (int r = 1; r <= ctx->nr; r++) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
        uint8_t t;
        t=s[1]; s[1]=s[5]; s[5]=s[9]; s[9]=s[13]; s[13]=t;
        t=s[2]; s[2]=s[10]; s[10]=t; t=s[6]; s[6]=s[14]; s[14]=t;
        t=s[15]; s[15]=s[11]; s[11]=s[7]; s[7]=s[3]; s[3]=t;
        if (r < ctx->nr) {
            for (int c = 0; c < 4; c++) {
                int i = c * 4;
                uint8_t a0=s[i], a1=s[i+1], a2=s[i+2], a3=s[i+3];
                uint8_t x = a0^a1^a2^a3;
                s[i]   ^= x ^ xtime(a0^a1);
                s[i+1] ^= x ^ xtime(a1^a2);
                s[i+2] ^= x ^ xtime(a2^a3);
                s[i+3] ^= x ^ xtime(a3^a0);
            }
        }
        const uint8_t *rk = ctx->rk + r * 16;
        for (int i = 0; i < 16; i++) s[i] ^= rk[i];
    }
    memcpy(out, s, 16);
}

static void aes_dec_block(const aes_ctx *ctx, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    const uint8_t *rk = ctx->rk + ctx->nr * 16;
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = ctx->nr - 1; r >= 0; r--) {
        uint8_t t;
        t=s[13]; s[13]=s[9]; s[9]=s[5]; s[5]=s[1]; s[1]=t;
        t=s[2]; s[2]=s[10]; s[10]=t; t=s[6]; s[6]=s[14]; s[14]=t;
        t=s[3]; s[3]=s[7]; s[7]=s[11]; s[11]=s[15]; s[15]=t;
        for (int i = 0; i < 16; i++) s[i] = RSBOX[s[i]];
        rk = ctx->rk + r * 16;
        for (int i = 0; i < 16; i++) s[i] ^= rk[i];
        if (r > 0) {
            for (int c = 0; c < 4; c++) {
                int i = c * 4;
                uint8_t a0 = s[i], a1 = s[i+1], a2 = s[i+2], a3 = s[i+3];
                /* InvMixColumns = MixColumns * M^2, where M^2(a) XORs u = 4*(a0^a2) and v = 4*(a1^a3) */
                uint8_t u = xtime(xtime((uint8_t)(a0 ^ a2)));
                uint8_t v = xtime(xtime((uint8_t)(a1 ^ a3)));
                a0 ^= u; a1 ^= v; a2 ^= u; a3 ^= v;
                uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                s[i]   = (uint8_t)(a0 ^ x ^ xtime((uint8_t)(a0 ^ a1)));
                s[i+1] = (uint8_t)(a1 ^ x ^ xtime((uint8_t)(a1 ^ a2)));
                s[i+2] = (uint8_t)(a2 ^ x ^ xtime((uint8_t)(a2 ^ a3)));
                s[i+3] = (uint8_t)(a3 ^ x ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
    }
    memcpy(out, s, 16);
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
    for (size_t off = 0; off < len; off += 16) {
        uint8_t cur[16], dec[16];
        memcpy(cur, in + off, 16);
        aes_dec_block(&ctx, cur, dec);
        for (int i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
        memcpy(prev, cur, 16);
    }
    pv_secure_zero(&ctx, sizeof(ctx));
    return true;
}

bool pv_aes256_ecb_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    aes_ctx ctx;
    aes_init(&ctx, key, 32);
    aes_enc_block(&ctx, in, out);
    pv_secure_zero(&ctx, sizeof(ctx));
    return true;
}

bool pv_aes256_ecb_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    aes_ctx ctx;
    aes_init(&ctx, key, 32);
    aes_dec_block(&ctx, in, out);
    pv_secure_zero(&ctx, sizeof(ctx));
    return true;
}

/* --- NIST SP 800-38D AES-256-GCM (4-bit Shoup GHASH table, 64-bit word ops) --- */
typedef struct {
    uint64_t hi[16];
    uint64_t lo[16];
} ghash_table;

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

static void ghash_init(ghash_table *t, const uint8_t H[16]) {
    t->hi[0] = 0;
    t->lo[0] = 0;
    uint64_t vh = load64_be(H);
    uint64_t vl = load64_be(H + 8);
    t->hi[8] = vh;
    t->lo[8] = vl;
    for (int i = 4; i > 0; i >>= 1) {
        uint64_t lsb = vl & 1ULL;
        vl = (vl >> 1) | (vh << 63);
        vh = (vh >> 1) ^ (lsb ? 0xe100000000000000ULL : 0ULL);
        t->hi[i] = vh;
        t->lo[i] = vl;
    }
    for (int i = 2; i < 16; i <<= 1) {
        for (int j = 1; j < i; j++) {
            t->hi[i + j] = t->hi[i] ^ t->hi[j];
            t->lo[i + j] = t->lo[i] ^ t->lo[j];
        }
    }
}

static void ghash_mul(uint8_t X[16], const ghash_table *t) {
    static const uint16_t R[16] = {
        0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
        0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0
    };
    uint8_t lo = X[15] & 0x0f;
    uint64_t zh = t->hi[lo];
    uint64_t zl = t->lo[lo];

    uint8_t hi = X[15] >> 4;
    uint64_t rem = zl & 0x0f;
    zl = (zl >> 4) | (zh << 60);
    zh = (zh >> 4) ^ ((uint64_t)R[rem] << 48);
    zh ^= t->hi[hi];
    zl ^= t->lo[hi];

    for (int i = 14; i >= 0; i--) {
        lo = X[i] & 0x0f;
        rem = zl & 0x0f;
        zl = (zl >> 4) | (zh << 60);
        zh = (zh >> 4) ^ ((uint64_t)R[rem] << 48);
        zh ^= t->hi[lo];
        zl ^= t->lo[lo];

        hi = X[i] >> 4;
        rem = zl & 0x0f;
        zl = (zl >> 4) | (zh << 60);
        zh = (zh >> 4) ^ ((uint64_t)R[rem] << 48);
        zh ^= t->hi[hi];
        zl ^= t->lo[hi];
    }
    store64_be(X, zh);
    store64_be(X + 8, zl);
}

static void ghash_update(uint8_t Y[16], const ghash_table *t, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off + 16 <= len) {
        for (int i = 0; i < 16; i++) Y[i] ^= data[off + i];
        ghash_mul(Y, t);
        off += 16;
    }
    if (off < len) {
        size_t rem = len - off;
        for (size_t i = 0; i < rem; i++) Y[i] ^= data[off + i];
        ghash_mul(Y, t);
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
    ghash_table gt;
    ghash_init(&gt, H);
    uint8_t Y[16] = {0};
    if (aad && aad_len) ghash_update(Y, &gt, aad, aad_len);
    if (ct && ct_len) ghash_update(Y, &gt, ct, ct_len);
    uint8_t lens[16];
    uint64_t ab = (uint64_t)aad_len * 8, cb = (uint64_t)ct_len * 8;
    store64_be(lens, ab);
    store64_be(lens + 8, cb);
    ghash_update(Y, &gt, lens, 16);
    uint8_t S[16];
    aes_enc_block(ctx, J0, S);
    for (int i = 0; i < 16; i++) tag[i] = Y[i] ^ S[i];
    pv_secure_zero(S, sizeof(S));
    pv_secure_zero(&gt, sizeof(gt));
}

static void gcm_ctr_crypt(const aes_ctx *ctx, const uint8_t J0[16],
                          const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t ctr[16], ks[16];
    memcpy(ctr, J0, 16);
    for (size_t off = 0; off < len; off += 16) {
        gcm_inc32(ctr);
        aes_enc_block(ctx, ctr, ks);
        size_t take = len - off;
        if (take > 16) take = 16;
        for (size_t i = 0; i < take; i++) out[off + i] = in[off + i] ^ ks[i];
    }
    pv_secure_zero(ks, sizeof(ks));
}

bool pv_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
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
    return true;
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
