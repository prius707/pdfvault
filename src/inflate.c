#include <stdlib.h>
#include <string.h>
#include "inflate.h"

#define MAX_INFLATE_OUT (128u * 1024u * 1024u)
#define MAX_BITS 15

typedef struct {
    const uint8_t *in;
    size_t in_len;
    size_t in_pos;
    uint32_t bitbuf;
    int bitcnt;
} bitreader;

static bool br_ensure(bitreader *br, int n) {
    while (br->bitcnt < n) {
        if (br->in_pos >= br->in_len) return false;
        br->bitbuf |= (uint32_t)br->in[br->in_pos++] << br->bitcnt;
        br->bitcnt += 8;
    }
    return true;
}

static bool br_bits(bitreader *br, int n, uint32_t *val) {
    if (n == 0) { *val = 0; return true; }
    if (!br_ensure(br, n)) return false;
    *val = br->bitbuf & ((1u << n) - 1u);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return true;
}

typedef struct {
    int16_t count[MAX_BITS + 1];
    int16_t symbol[288];
} huff_tree;

static bool huff_build(huff_tree *t, const uint8_t *lengths, int n) {
    memset(t->count, 0, sizeof(t->count));
    for (int i = 0; i < n; i++) {
        if (lengths[i] > MAX_BITS) return false;
        t->count[lengths[i]]++;
    }
    if (t->count[0] == n) return true;
    int left = 1;
    for (int len = 1; len <= MAX_BITS; len++) {
        left <<= 1;
        left -= t->count[len];
        if (left < 0) return false;
    }
    int16_t offs[MAX_BITS + 1];
    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; len++) {
        offs[len + 1] = (int16_t)(offs[len] + t->count[len]);
    }
    for (int sym = 0; sym < n; sym++) {
        if (lengths[sym] != 0) {
            t->symbol[offs[lengths[sym]]++] = (int16_t)sym;
        }
    }
    return true;
}

static int huff_decode(bitreader *br, const huff_tree *t) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAX_BITS; len++) {
        uint32_t b = 0;
        if (!br_bits(br, 1, &b)) return -1;
        code |= (int)b;
        int cnt = t->count[len];
        if (code - cnt < first) {
            return t->symbol[index + (code - first)];
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    return -1;
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} outbuf;

static bool ob_reserve(outbuf *ob, size_t extra) {
    if (extra > MAX_INFLATE_OUT || ob->len + extra > MAX_INFLATE_OUT) return false;
    if (ob->len + extra <= ob->cap) return true;
    size_t ncap = ob->cap ? ob->cap * 2 : 4096;
    while (ncap < ob->len + extra) ncap *= 2;
    if (ncap > MAX_INFLATE_OUT) ncap = MAX_INFLATE_OUT;
    uint8_t *p = (uint8_t *)realloc(ob->data, ncap);
    if (!p) return false;
    ob->data = p;
    ob->cap = ncap;
    return true;
}

static bool inflate_codes(bitreader *br, outbuf *ob, const huff_tree *lencode, const huff_tree *distcode) {
    static const uint16_t lbase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t lextra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t dbase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t dextra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };

    for (;;) {
        int sym = huff_decode(br, lencode);
        if (sym < 0) return false;
        if (sym < 256) {
            if (!ob_reserve(ob, 1)) return false;
            ob->data[ob->len++] = (uint8_t)sym;
        } else if (sym == 256) {
            return true;
        } else {
            sym -= 257;
            if (sym >= 29) return false;
            uint32_t ex = 0;
            if (!br_bits(br, lextra[sym], &ex)) return false;
            size_t match_len = (size_t)lbase[sym] + ex;

            int dsym = huff_decode(br, distcode);
            if (dsym < 0 || dsym >= 30) return false;
            uint32_t dex = 0;
            if (!br_bits(br, dextra[dsym], &dex)) return false;
            size_t dist = (size_t)dbase[dsym] + dex;
            if (dist == 0 || dist > ob->len) return false;

            if (!ob_reserve(ob, match_len)) return false;
            for (size_t i = 0; i < match_len; i++) {
                ob->data[ob->len] = ob->data[ob->len - dist];
                ob->len++;
            }
        }
    }
}

static bool inflate_raw(const uint8_t *src, size_t src_len, uint8_t **out, size_t *out_len) {
    bitreader br = { src, src_len, 0, 0, 0 };
    outbuf ob = { NULL, 0, 0 };

    uint32_t bfinal = 0;
    do {
        uint32_t btype = 0;
        if (!br_bits(&br, 1, &bfinal) || !br_bits(&br, 2, &btype)) {
            free(ob.data); return false;
        }
        if (btype == 0) {
            /* Stored block: align to byte boundary */
            int drop = br.bitcnt & 7;
            br.bitbuf >>= drop;
            br.bitcnt -= drop;
            /* Put unread whole bytes back into in_pos */
            while (br.bitcnt >= 8) { br.in_pos--; br.bitcnt -= 8; }
            br.bitbuf = 0; br.bitcnt = 0;
            if (br.in_pos + 4 > br.in_len) { free(ob.data); return false; }
            uint16_t len  = (uint16_t)(br.in[br.in_pos] | ((uint16_t)br.in[br.in_pos+1] << 8));
            uint16_t nlen = (uint16_t)(br.in[br.in_pos+2] | ((uint16_t)br.in[br.in_pos+3] << 8));
            br.in_pos += 4;
            if ((uint16_t)(len ^ nlen) != 0xffff || (size_t)len > br.in_len - br.in_pos) {
                free(ob.data); return false;
            }
            if (!ob_reserve(&ob, len)) { free(ob.data); return false; }
            if (len > 0) memcpy(ob.data + ob.len, br.in + br.in_pos, len);
            ob.len += len;
            br.in_pos += len;
        } else if (btype == 1) {
            uint8_t llens[288], dlens[32];
            for (int i = 0; i <= 143; i++) llens[i] = 8;
            for (int i = 144; i <= 255; i++) llens[i] = 9;
            for (int i = 256; i <= 279; i++) llens[i] = 7;
            for (int i = 280; i <= 287; i++) llens[i] = 8;
            for (int i = 0; i < 32; i++) dlens[i] = 5;
            huff_tree lt, dt;
            if (!huff_build(&lt, llens, 288) || !huff_build(&dt, dlens, 32) ||
                !inflate_codes(&br, &ob, &lt, &dt)) {
                free(ob.data); return false;
            }
        } else if (btype == 2) {
            static const uint8_t cl_order[19] = {
                16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
            };
            uint32_t hlit = 0, hdist = 0, hclen = 0;
            if (!br_bits(&br, 5, &hlit) || !br_bits(&br, 5, &hdist) || !br_bits(&br, 4, &hclen)) {
                free(ob.data); return false;
            }
            int nlen = (int)hlit + 257;
            int ndist = (int)hdist + 1;
            int ncode = (int)hclen + 4;
            if (nlen > 286 || ndist > 30) { free(ob.data); return false; }

            uint8_t cl_lens[19] = {0};
            for (int i = 0; i < ncode; i++) {
                uint32_t v = 0;
                if (!br_bits(&br, 3, &v)) { free(ob.data); return false; }
                cl_lens[cl_order[i]] = (uint8_t)v;
            }
            huff_tree cl_tree;
            if (!huff_build(&cl_tree, cl_lens, 19)) { free(ob.data); return false; }

            uint8_t lengths[320];
            int idx = 0, total = nlen + ndist;
            while (idx < total) {
                int sym = huff_decode(&br, &cl_tree);
                if (sym < 0) { free(ob.data); return false; }
                if (sym < 16) {
                    lengths[idx++] = (uint8_t)sym;
                } else {
                    uint8_t rep_val = 0;
                    uint32_t rep_cnt = 0;
                    if (sym == 16) {
                        if (idx == 0 || !br_bits(&br, 2, &rep_cnt)) { free(ob.data); return false; }
                        rep_val = lengths[idx - 1];
                        rep_cnt += 3;
                    } else if (sym == 17) {
                        if (!br_bits(&br, 3, &rep_cnt)) { free(ob.data); return false; }
                        rep_cnt += 3;
                    } else {
                        if (!br_bits(&br, 7, &rep_cnt)) { free(ob.data); return false; }
                        rep_cnt += 11;
                    }
                    if (idx + (int)rep_cnt > total) { free(ob.data); return false; }
                    for (uint32_t k = 0; k < rep_cnt; k++) lengths[idx++] = rep_val;
                }
            }
            huff_tree lt, dt;
            if (!huff_build(&lt, lengths, nlen) || !huff_build(&dt, lengths + nlen, ndist) ||
                !inflate_codes(&br, &ob, &lt, &dt)) {
                free(ob.data); return false;
            }
        } else {
            free(ob.data); return false;
        }
    } while (!bfinal);

    if (!ob.data) {
        ob.data = (uint8_t *)malloc(1);
        if (!ob.data) return false;
    }
    *out = ob.data;
    *out_len = ob.len;
    return true;
}

bool pv_zlib_decompress(const uint8_t *src, size_t src_len, uint8_t **out, size_t *out_len) {
    if (src_len >= 2) {
        uint8_t cmf = src[0], flg = src[1];
        if ((cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && (((uint16_t)cmf * 256u + flg) % 31u) == 0) {
            size_t off = (flg & 0x20) ? 6 : 2;
            if (off < src_len && inflate_raw(src + off, src_len - off, out, out_len)) {
                return true;
            }
        }
    }
    return inflate_raw(src, src_len, out, out_len);
}

static uint8_t paeth(uint8_t a, uint8_t b, uint8_t c) {
    int p = (int)a + (int)b - (int)c;
    int pa = p - (int)a; if (pa < 0) pa = -pa;
    int pb = p - (int)b; if (pb < 0) pb = -pb;
    int pc = p - (int)c; if (pc < 0) pc = -pc;
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
}

bool pv_unpredict(const uint8_t *src, size_t src_len,
                  int predictor, int columns, int colors, int bpc,
                  uint8_t **out, size_t *out_len) {
    if (predictor > 1) {
        if (columns <= 0) columns = 1;
        if (colors <= 0) colors = 1;
        if (bpc <= 0) bpc = 8;
        if (colors > 16 || (bpc != 1 && bpc != 2 && bpc != 4 && bpc != 8 && bpc != 16) ||
            (uint64_t)columns > (uint64_t)MAX_INFLATE_OUT) {
            return false;
        }

        uint64_t bpp64 = ((uint64_t)colors * (uint64_t)bpc + 7u) / 8u;
        uint64_t row64 = ((uint64_t)columns * (uint64_t)colors * (uint64_t)bpc + 7u) / 8u;
        if (bpp64 == 0 || row64 == 0 || row64 > (uint64_t)MAX_INFLATE_OUT) return false;
        size_t bpp = (size_t)bpp64;
        size_t row_bytes = (size_t)row64;

        if (predictor == 2) {
            uint8_t *res = (uint8_t *)malloc(src_len ? src_len : 1);
            if (!res) return false;
            if (src_len) memcpy(res, src, src_len);
            if (bpc == 8) {
                for (size_t rs = 0; rs + row_bytes <= src_len; rs += row_bytes) {
                    for (size_t i = bpp; i < row_bytes; i++) {
                        res[rs + i] = (uint8_t)(res[rs + i] + res[rs + i - bpp]);
                    }
                }
            }
            *out = res;
            *out_len = src_len;
            return true;
        }

        if (predictor >= 10 && predictor <= 15) {
            size_t stride = row_bytes + 1;
            size_t rows = src_len / stride;
            if (rows == 0) {
                uint8_t *res = (uint8_t *)calloc(1, 1);
                if (!res) return false;
                *out = res;
                *out_len = 0;
                return true;
            }
            if (rows > MAX_INFLATE_OUT / row_bytes) return false;
            uint8_t *res = (uint8_t *)calloc(rows * row_bytes, 1);
            uint8_t *prev = (uint8_t *)calloc(row_bytes, 1);
            if (!res || !prev) { free(res); free(prev); return false; }

            for (size_t r = 0; r < rows; r++) {
                uint8_t filt = src[r * stride];
                const uint8_t *srow = src + r * stride + 1;
                uint8_t *drow = res + r * row_bytes;
                for (size_t i = 0; i < row_bytes; i++) {
                    uint8_t left   = (i >= bpp) ? drow[i - bpp] : 0;
                    uint8_t up     = prev[i];
                    uint8_t upleft = (i >= bpp) ? prev[i - bpp] : 0;
                    switch (filt) {
                        case 0: drow[i] = srow[i]; break;
                        case 1: drow[i] = (uint8_t)(srow[i] + left); break;
                        case 2: drow[i] = (uint8_t)(srow[i] + up); break;
                        case 3: drow[i] = (uint8_t)(srow[i] + (uint8_t)(((int)left + (int)up) / 2)); break;
                        case 4: drow[i] = (uint8_t)(srow[i] + paeth(left, up, upleft)); break;
                        default: drow[i] = srow[i]; break;
                    }
                }
                memcpy(prev, drow, row_bytes);
            }
            free(prev);
            *out = res;
            *out_len = rows * row_bytes;
            return true;
        }
    }

    uint8_t *copy = (uint8_t *)malloc(src_len ? src_len : 1);
    if (!copy) return false;
    if (src_len) memcpy(copy, src, src_len);
    *out = copy;
    *out_len = src_len;
    return true;
}
