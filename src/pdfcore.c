#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "inflate.h"
#include "pdfcore.h"

static void set_err(char *buf, size_t cap, const char *msg) {
    if (buf && cap > 0) snprintf(buf, cap, "%s", msg ? msg : "unknown error");
}

static void set_errf(char *buf, size_t cap, const char *fmt, ...) {
    if (!buf || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

/* ============================================================
   Chunked Arena Allocator (leak-free AST lifetime management)
   ============================================================ */
typedef struct arena_chunk {
    struct arena_chunk *next;
    size_t used;
    size_t cap;
    uint8_t data[];
} arena_chunk;

typedef struct {
    arena_chunk *head;
} pv_arena;

static void arena_init(pv_arena *a) { a->head = NULL; }

static void arena_free(pv_arena *a) {
    arena_chunk *c = a->head;
    while (c) {
        arena_chunk *nxt = c->next;
        /* Arenas hold decrypted strings/streams: wipe before returning memory to the heap */
        pv_secure_zero(c->data, c->used);
        free(c);
        c = nxt;
    }
    a->head = NULL;
}

static void *arena_alloc(pv_arena *a, size_t sz) {
    /* Overflow guards: on wasm32 size_t is 32-bit, so huge sizes must never wrap */
    if (sz > SIZE_MAX - 64u) return NULL;
    sz = (sz + 7u) & ~(size_t)7u;
    if (sz == 0) sz = 8;
    if (!a->head || sz > a->head->cap - a->head->used) {
        size_t cap = sz > 65536u ? sz : 65536u;
        if (cap > SIZE_MAX - sizeof(arena_chunk)) return NULL;
        arena_chunk *c = (arena_chunk *)malloc(sizeof(arena_chunk) + cap);
        if (!c) return NULL;
        c->next = a->head;
        c->used = 0;
        c->cap = cap;
        a->head = c;
    }
    void *p = a->head->data + a->head->used;
    a->head->used += sz;
    return p;
}

static void *arena_calloc(pv_arena *a, size_t sz) {
    void *p = arena_alloc(a, sz);
    if (p) memset(p, 0, sz);
    return p;
}

static uint8_t *arena_memdup(pv_arena *a, const uint8_t *src, size_t len) {
    uint8_t *p = (uint8_t *)arena_alloc(a, len ? len : 1);
    if (!p) return NULL;
    if (len && src) memcpy(p, src, len);
    return p;
}

static char *arena_strndup(pv_arena *a, const char *s, size_t len) {
    char *p = (char *)arena_alloc(a, len + 1);
    if (!p) return NULL;
    if (len) memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

static char *arena_strdup(pv_arena *a, const char *s) {
    return arena_strndup(a, s, strlen(s));
}

/* ============================================================
   Growable Byte Buffer
   ============================================================ */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    bool oom;
} bytebuf;

static bool bb_reserve(bytebuf *b, size_t extra) {
    if (b->oom) return false;
    if (extra > (size_t)-1 - b->len) { b->oom = true; return false; }
    if (b->len + extra <= b->cap) return true;
    size_t ncap = b->cap ? b->cap * 2 : 4096;
    while (ncap < b->len + extra) {
        if (ncap > ((size_t)1 << 30)) { b->oom = true; return false; }
        ncap *= 2;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, ncap);
    if (!p) { b->oom = true; return false; }
    b->data = p;
    b->cap = ncap;
    return true;
}

static bool bb_append(bytebuf *b, const void *src, size_t len) {
    if (len == 0) return true;
    if (!bb_reserve(b, len)) return false;
    memcpy(b->data + b->len, src, len);
    b->len += len;
    return true;
}

static bool bb_putc(bytebuf *b, uint8_t c) { return bb_append(b, &c, 1); }
static bool bb_puts(bytebuf *b, const char *s) { return bb_append(b, s, strlen(s)); }

/* ============================================================
   PDF Object AST
   ============================================================ */
typedef enum {
    OBJ_NULL = 0,
    OBJ_BOOL,
    OBJ_INT,
    OBJ_REAL,
    OBJ_NAME,
    OBJ_STRING,
    OBJ_ARRAY,
    OBJ_DICT,
    OBJ_REF,
    OBJ_STREAM
} pdf_obj_type;

typedef struct pdf_obj pdf_obj;

typedef struct {
    char *key;
    pdf_obj *val;
} pdf_kv;

struct pdf_obj {
    pdf_obj_type type;
    union {
        bool b;
        int64_t i;
        char *str; /* REAL or NAME */
        struct { uint8_t *data; size_t len; bool is_hex; } s;
        struct { pdf_obj **items; size_t len; size_t cap; } arr;
        struct { pdf_kv *items; size_t len; size_t cap; } dict;
        struct { int num; int gen; } ref;
        struct { pdf_obj *dict; uint8_t *data; size_t len; } stm;
    } v;
};

static pdf_obj *obj_null(pv_arena *a) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (o) o->type = OBJ_NULL;
    return o;
}

static pdf_obj *obj_bool(pv_arena *a, bool b) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (o) { o->type = OBJ_BOOL; o->v.b = b; }
    return o;
}

static pdf_obj *obj_int(pv_arena *a, int64_t i) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (o) { o->type = OBJ_INT; o->v.i = i; }
    return o;
}

static pdf_obj *obj_real(pv_arena *a, const char *s, size_t n) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (!o) return NULL;
    o->type = OBJ_REAL;
    o->v.str = arena_strndup(a, s, n);
    return o->v.str ? o : NULL;
}

static pdf_obj *obj_name(pv_arena *a, const char *s, size_t n) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (!o) return NULL;
    o->type = OBJ_NAME;
    o->v.str = arena_strndup(a, s, n);
    return o->v.str ? o : NULL;
}

static pdf_obj *obj_name_c(pv_arena *a, const char *s) {
    return obj_name(a, s, strlen(s));
}

static pdf_obj *obj_string(pv_arena *a, const uint8_t *data, size_t len, bool is_hex) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (!o) return NULL;
    o->type = OBJ_STRING;
    o->v.s.data = arena_memdup(a, data, len);
    if (!o->v.s.data) return NULL;
    o->v.s.len = len;
    o->v.s.is_hex = is_hex;
    return o;
}

static pdf_obj *obj_ref(pv_arena *a, int num, int gen) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (o) { o->type = OBJ_REF; o->v.ref.num = num; o->v.ref.gen = gen; }
    return o;
}

static pdf_obj *obj_array(pv_arena *a) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (o) o->type = OBJ_ARRAY;
    return o;
}

static bool arr_push(pv_arena *a, pdf_obj *arr, pdf_obj *item) {
    if (arr->v.arr.len >= arr->v.arr.cap) {
        size_t ncap = arr->v.arr.cap ? arr->v.arr.cap * 2 : 8;
        pdf_obj **ni = (pdf_obj **)arena_alloc(a, ncap * sizeof(pdf_obj *));
        if (!ni) return false;
        if (arr->v.arr.len) memcpy(ni, arr->v.arr.items, arr->v.arr.len * sizeof(pdf_obj *));
        arr->v.arr.items = ni;
        arr->v.arr.cap = ncap;
    }
    arr->v.arr.items[arr->v.arr.len++] = item;
    return true;
}

static pdf_obj *obj_dict(pv_arena *a) {
    pdf_obj *o = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (o) o->type = OBJ_DICT;
    return o;
}

static pdf_obj *dict_get(const pdf_obj *d, const char *key) {
    if (!d || d->type != OBJ_DICT) return NULL;
    for (size_t i = 0; i < d->v.dict.len; i++) {
        if (strcmp(d->v.dict.items[i].key, key) == 0) return d->v.dict.items[i].val;
    }
    return NULL;
}

static bool dict_set(pv_arena *a, pdf_obj *d, const char *key, pdf_obj *val) {
    if (!d || d->type != OBJ_DICT) return false;
    for (size_t i = 0; i < d->v.dict.len; i++) {
        if (strcmp(d->v.dict.items[i].key, key) == 0) {
            d->v.dict.items[i].val = val;
            return true;
        }
    }
    if (d->v.dict.len >= d->v.dict.cap) {
        size_t ncap = d->v.dict.cap ? d->v.dict.cap * 2 : 8;
        pdf_kv *ni = (pdf_kv *)arena_alloc(a, ncap * sizeof(pdf_kv));
        if (!ni) return false;
        if (d->v.dict.len) memcpy(ni, d->v.dict.items, d->v.dict.len * sizeof(pdf_kv));
        d->v.dict.items = ni;
        d->v.dict.cap = ncap;
    }
    char *kdup = arena_strdup(a, key);
    if (!kdup) return false;
    d->v.dict.items[d->v.dict.len].key = kdup;
    d->v.dict.items[d->v.dict.len].val = val;
    d->v.dict.len++;
    return true;
}

static bool dict_get_int(const pdf_obj *d, const char *key, int64_t *out) {
    pdf_obj *v = dict_get(d, key);
    if (v && v->type == OBJ_INT) { *out = v->v.i; return true; }
    return false;
}

static const char *dict_get_name(const pdf_obj *d, const char *key) {
    pdf_obj *v = dict_get(d, key);
    return (v && v->type == OBJ_NAME) ? v->v.str : NULL;
}

/* ============================================================
   Decrypt Context (supports V=1..5, R=2..6, incl. encrypted /ObjStm)
   ============================================================ */
typedef struct {
    bool active;
    int V;
    int R;
    bool is_aes;
    bool encrypt_metadata;
    uint8_t file_key[32];
    size_t file_key_len;
    int encrypt_obj_num;
} pdf_decrypt_ctx;

/* ============================================================
   Parsed PDF Document + XRef Table + ObjStm Cache
   ============================================================ */
typedef struct {
    int typ;     /* 0=free, 1=offset, 2=in ObjStm */
    int64_t off; /* byte offset (typ 1) or ObjStm obj num (typ 2) */
    int gen;     /* gen (typ 1) or index in ObjStm (typ 2) */
} xref_entry;

typedef struct {
    int obj_num;
    pdf_obj *obj;
} stm_item;

typedef struct {
    int stm_num;
    stm_item *items;
    size_t count;
} objstm_cache_entry;

typedef struct parsed_pdf {
    pv_arena arena;
    const uint8_t *data;
    size_t len;
    char version[16];

    xref_entry *xref;
    size_t xref_cap;
    uint8_t *xref_present;

    pdf_obj *trailer;

    pdf_obj **cache;
    uint8_t *resolving;

    objstm_cache_entry *stms;
    size_t stms_len;
    size_t stms_cap;

    bool repaired;
    pdf_decrypt_ctx dec;

    /* Offsets of xref sections already loaded (stops /Prev + /XRefStm loops) */
    int64_t *xref_seen;
    size_t xref_seen_len;
    size_t xref_seen_cap;
} parsed_pdf;

static void parsed_pdf_free(parsed_pdf *d) {
    if (!d) return;
    pv_secure_zero(&d->dec, sizeof(d->dec));
    free(d->xref_seen);
    free(d->xref);
    free(d->xref_present);
    free(d->cache);
    free(d->resolving);
    for (size_t i = 0; i < d->stms_len; i++) free(d->stms[i].items);
    free(d->stms);
    arena_free(&d->arena);
}

#define PV_MAX_OBJ_NUM 1000000
#define PV_MAX_PDF_BYTES (256u * 1024u * 1024u)
#define PV_MAX_CONTAINER_ITEMS 200000
#define PV_MAX_PAGES 100000

static bool xref_ensure(parsed_pdf *d, int obj_num) {
    if (obj_num < 0 || obj_num > PV_MAX_OBJ_NUM) return false;
    if ((size_t)obj_num < d->xref_cap) return true;
    size_t ncap = d->xref_cap ? d->xref_cap * 2 : 256;
    while (ncap <= (size_t)obj_num) ncap *= 2;
    if (ncap > (size_t)PV_MAX_OBJ_NUM + 1u) ncap = (size_t)PV_MAX_OBJ_NUM + 1u;

    xref_entry *nx = (xref_entry *)realloc(d->xref, ncap * sizeof(xref_entry));
    uint8_t *np = (uint8_t *)realloc(d->xref_present, ncap);
    pdf_obj **nc = (pdf_obj **)realloc(d->cache, ncap * sizeof(pdf_obj *));
    uint8_t *nr = (uint8_t *)realloc(d->resolving, ncap);
    if (!nx || !np || !nc || !nr) {
        if (nx) d->xref = nx;
        if (np) d->xref_present = np;
        if (nc) d->cache = nc;
        if (nr) d->resolving = nr;
        return false;
    }
    memset(nx + d->xref_cap, 0, (ncap - d->xref_cap) * sizeof(xref_entry));
    memset(np + d->xref_cap, 0, ncap - d->xref_cap);
    memset(nc + d->xref_cap, 0, (ncap - d->xref_cap) * sizeof(pdf_obj *));
    memset(nr + d->xref_cap, 0, ncap - d->xref_cap);
    d->xref = nx;
    d->xref_present = np;
    d->cache = nc;
    d->resolving = nr;
    d->xref_cap = ncap;
    return true;
}

static void xref_set(parsed_pdf *d, int num, int typ, int64_t off, int gen, bool overwrite) {
    if (!xref_ensure(d, num)) return;
    if (!overwrite && d->xref_present[num]) return;
    d->xref[num].typ = typ;
    d->xref[num].off = off;
    d->xref[num].gen = gen;
    d->xref_present[num] = 1;
}

static pdf_obj *doc_get_object(parsed_pdf *d, int num, int depth);
static pdf_obj *doc_resolve(parsed_pdf *d, pdf_obj *o, int depth);

/* ============================================================
   PDF Lexer / Parser
   ============================================================ */
static inline bool is_ws(uint8_t b) {
    return b == 0x00 || b == 0x09 || b == 0x0a || b == 0x0c || b == 0x0d || b == 0x20;
}

static inline bool is_delim(uint8_t b) {
    return b == '(' || b == ')' || b == '<' || b == '>' ||
           b == '[' || b == ']' || b == '{' || b == '}' || b == '/' || b == '%';
}

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    pv_arena *arena;
    parsed_pdf *doc;
} parser;

static void p_skip(parser *p) {
    while (p->pos < p->len) {
        uint8_t b = p->data[p->pos];
        if (is_ws(b)) { p->pos++; continue; }
        if (b == '%') {
            p->pos++;
            while (p->pos < p->len && p->data[p->pos] != '\n' && p->data[p->pos] != '\r') p->pos++;
            continue;
        }
        break;
    }
}

static size_t p_word(parser *p, char *buf, size_t cap) {
    p_skip(p);
    size_t start = p->pos;
    while (p->pos < p->len && !is_ws(p->data[p->pos]) && !is_delim(p->data[p->pos])) p->pos++;
    size_t n = p->pos - start;
    if (buf && cap > 0) {
        size_t c = n < cap - 1 ? n : cap - 1;
        if (c) memcpy(buf, p->data + start, c);
        buf[c] = '\0';
    }
    return n;
}

static pdf_obj *p_parse_obj(parser *p, int depth);

static pdf_obj *p_parse_literal_string(parser *p) {
    p->pos++; /* skip '(' */
    bytebuf bb = {0};
    int depth = 1;
    while (p->pos < p->len && depth > 0) {
        uint8_t ch = p->data[p->pos++];
        if (ch == '\\') {
            if (p->pos >= p->len) break;
            uint8_t e = p->data[p->pos++];
            switch (e) {
                case 'n': bb_putc(&bb, '\n'); break;
                case 'r': bb_putc(&bb, '\r'); break;
                case 't': bb_putc(&bb, '\t'); break;
                case 'b': bb_putc(&bb, '\b'); break;
                case 'f': bb_putc(&bb, '\f'); break;
                case '(': case ')': case '\\': bb_putc(&bb, e); break;
                case '\r': if (p->pos < p->len && p->data[p->pos] == '\n') p->pos++; break;
                case '\n': break;
                default:
                    if (e >= '0' && e <= '7') {
                        int oct = e - '0';
                        for (int k = 0; k < 2 && p->pos < p->len; k++) {
                            uint8_t c = p->data[p->pos];
                            if (c < '0' || c > '7') break;
                            oct = oct * 8 + (c - '0');
                            p->pos++;
                        }
                        bb_putc(&bb, (uint8_t)(oct & 0xff));
                    } else {
                        bb_putc(&bb, e);
                    }
                    break;
            }
            continue;
        }
        if (ch == '(') { depth++; bb_putc(&bb, ch); continue; }
        if (ch == ')') { depth--; if (depth > 0) bb_putc(&bb, ch); continue; }
        if (ch == '\r') {
            if (p->pos < p->len && p->data[p->pos] == '\n') p->pos++;
            bb_putc(&bb, '\n');
            continue;
        }
        bb_putc(&bb, ch);
    }
    pdf_obj *o = obj_string(p->arena, bb.data, bb.len, false);
    if (bb.data) { pv_secure_zero(bb.data, bb.len); free(bb.data); }
    return o;
}

static int hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static pdf_obj *p_parse_hex_string(parser *p) {
    p->pos++; /* skip '<' */
    bytebuf bb = {0};
    int hi = -1;
    while (p->pos < p->len) {
        uint8_t ch = p->data[p->pos++];
        if (ch == '>') break;
        if (is_ws(ch)) continue;
        int hv = hex_val(ch);
        if (hv < 0) continue;
        if (hi < 0) hi = hv;
        else { bb_putc(&bb, (uint8_t)((hi << 4) | hv)); hi = -1; }
    }
    if (hi >= 0) bb_putc(&bb, (uint8_t)(hi << 4));
    pdf_obj *o = obj_string(p->arena, bb.data, bb.len, true);
    if (bb.data) { pv_secure_zero(bb.data, bb.len); free(bb.data); }
    return o;
}

static pdf_obj *p_parse_array(parser *p, int depth) {
    p->pos++; /* skip '[' */
    pdf_obj *arr = obj_array(p->arena);
    if (!arr) return NULL;
    for (;;) {
        p_skip(p);
        if (p->pos >= p->len) return NULL;
        if (p->data[p->pos] == ']') { p->pos++; return arr; }
        if (arr->v.arr.len >= PV_MAX_CONTAINER_ITEMS) return NULL;
        pdf_obj *item = p_parse_obj(p, depth + 1);
        if (!item) return NULL;
        if (!arr_push(p->arena, arr, item)) return NULL;
    }
}

static pdf_obj *p_parse_dict(parser *p, int depth) {
    p->pos += 2; /* skip '<<' */
    pdf_obj *d = obj_dict(p->arena);
    if (!d) return NULL;
    for (;;) {
        p_skip(p);
        if (p->pos + 1 < p->len && p->data[p->pos] == '>' && p->data[p->pos + 1] == '>') {
            p->pos += 2;
            return d;
        }
        if (p->pos >= p->len) return NULL;
        if (d->v.dict.len >= PV_MAX_CONTAINER_ITEMS) return NULL;
        pdf_obj *k = p_parse_obj(p, depth + 1);
        if (!k || k->type != OBJ_NAME) return NULL;
        pdf_obj *v = p_parse_obj(p, depth + 1);
        if (!v) return NULL;
        if (!dict_set(p->arena, d, k->v.str, v)) return NULL;
    }
}

static const uint8_t *find_bytes(const uint8_t *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hay_len) return NULL;
    for (size_t i = 0; i + nlen <= hay_len; i++) {
        if (hay[i] == (uint8_t)needle[0] && memcmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

static const uint8_t *rfind_bytes(const uint8_t *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hay_len) return NULL;
    for (size_t i = hay_len - nlen + 1; i-- > 0; ) {
        if (hay[i] == (uint8_t)needle[0] && memcmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

static pdf_obj *p_parse_stream(parser *p, pdf_obj *dict, int depth) {
    p->pos += 6; /* skip "stream" */
    if (p->pos < p->len && p->data[p->pos] == '\r') {
        p->pos++;
        if (p->pos < p->len && p->data[p->pos] == '\n') p->pos++;
    } else if (p->pos < p->len && p->data[p->pos] == '\n') {
        p->pos++;
    }

    size_t start = p->pos;
    int64_t length = -1;
    pdf_obj *lv = dict_get(dict, "Length");
    if (lv) {
        if (lv->type == OBJ_INT) {
            length = lv->v.i;
        } else if (lv->type == OBJ_REF && p->doc) {
            pdf_obj *res = doc_get_object(p->doc, lv->v.ref.num, depth + 1);
            if (res && res->type == OBJ_INT) length = res->v.i;
        }
    }

    const uint8_t *body = NULL;
    size_t body_len = 0;
    /* 64-bit comparison: "start + length" must not wrap a 32-bit size_t (wasm32) */
    if (length >= 0 && start <= p->len && (uint64_t)length <= (uint64_t)(p->len - start)) {
        size_t end = start + (size_t)length;
        size_t check = p->len - end;
        if (check > 24) check = 24;
        const uint8_t *es = find_bytes(p->data + end, check, "endstream");
        if (es) {
            body = p->data + start;
            body_len = (size_t)length;
            p->pos = (size_t)(es - p->data) + 9;
        }
    }

    if (!body) {
        const uint8_t *es = find_bytes(p->data + start, p->len - start, "endstream");
        if (!es) return NULL;
        size_t end = (size_t)(es - p->data);
        if (end > start && p->data[end - 1] == '\n') {
            end--;
            if (end > start && p->data[end - 1] == '\r') end--;
        } else if (end > start && p->data[end - 1] == '\r') {
            end--;
        }
        body = p->data + start;
        body_len = end - start;
        p->pos = (size_t)(es - p->data) + 9;
    }

    pdf_obj *o = (pdf_obj *)arena_calloc(p->arena, sizeof(pdf_obj));
    if (!o) return NULL;
    o->type = OBJ_STREAM;
    o->v.stm.dict = dict;
    o->v.stm.data = arena_memdup(p->arena, body, body_len);
    o->v.stm.len = body_len;
    return o;
}

static bool parse_strict_int(const char *s, int64_t *out) {
    if (!s || !s[0]) return false;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (end == s || *end != '\0') return false;
    *out = (int64_t)v;
    return true;
}

static bool parse_strict_real(const char *s) {
    if (!s || !s[0]) return false;
    char *end = NULL;
    (void)strtod(s, &end);
    return end != s && *end == '\0';
}

static pdf_obj *p_parse_obj(parser *p, int depth) {
    if (depth > 128) return NULL;
    p_skip(p);
    if (p->pos >= p->len) return NULL;
    uint8_t b = p->data[p->pos];
    if (b == '/') {
        p->pos++;
        size_t st = p->pos;
        while (p->pos < p->len && !is_ws(p->data[p->pos]) && !is_delim(p->data[p->pos])) p->pos++;
        return obj_name(p->arena, (const char *)(p->data + st), p->pos - st);
    }
    if (b == '(') return p_parse_literal_string(p);
    if (b == '<') {
        if (p->pos + 1 < p->len && p->data[p->pos + 1] == '<') {
            pdf_obj *d = p_parse_dict(p, depth);
            if (!d) return NULL;
            size_t save = p->pos;
            p_skip(p);
            if (p->pos + 6 <= p->len && memcmp(p->data + p->pos, "stream", 6) == 0 &&
                (p->pos + 6 == p->len || p->data[p->pos + 6] == '\r' || p->data[p->pos + 6] == '\n')) {
                return p_parse_stream(p, d, depth);
            }
            p->pos = save;
            return d;
        }
        return p_parse_hex_string(p);
    }
    if (b == '[') return p_parse_array(p, depth);

    char w[128];
    size_t wn = p_word(p, w, sizeof(w));
    if (wn == 0) return NULL;
    if (strcmp(w, "null") == 0) return obj_null(p->arena);
    if (strcmp(w, "true") == 0) return obj_bool(p->arena, true);
    if (strcmp(w, "false") == 0) return obj_bool(p->arena, false);

    int64_t iv = 0;
    if (parse_strict_int(w, &iv)) {
        size_t save = p->pos;
        char w2[64], w3[16];
        int64_t gv = 0;
        if (p_word(p, w2, sizeof(w2)) > 0 && parse_strict_int(w2, &gv) && gv >= 0 && gv <= 65535 &&
            p_word(p, w3, sizeof(w3)) == 1 && w3[0] == 'R' && iv >= 0 && iv <= PV_MAX_OBJ_NUM) {
            return obj_ref(p->arena, (int)iv, (int)gv);
        }
        p->pos = save;
        return obj_int(p->arena, iv);
    }
    if (parse_strict_real(w)) return obj_real(p->arena, w, strlen(w));
    return obj_name(p->arena, w, strlen(w));
}

/* ============================================================
   Stream Decompression Helper (handles single OR array /Filter & /DecodeParms)
   ============================================================ */
static bool is_flate_filter(parsed_pdf *doc, pdf_obj *dict, pdf_obj **out_dp) {
    *out_dp = NULL;
    pdf_obj *f = doc_resolve(doc, dict_get(dict, "Filter"), 0);
    if (!f) return false;
    bool flate = false;
    if (f->type == OBJ_NAME && strcmp(f->v.str, "FlateDecode") == 0) {
        flate = true;
        *out_dp = doc_resolve(doc, dict_get(dict, "DecodeParms"), 0);
    } else if (f->type == OBJ_ARRAY && f->v.arr.len == 1) {
        pdf_obj *f0 = doc_resolve(doc, f->v.arr.items[0], 0);
        if (f0 && f0->type == OBJ_NAME && strcmp(f0->v.str, "FlateDecode") == 0) {
            flate = true;
            pdf_obj *dp = doc_resolve(doc, dict_get(dict, "DecodeParms"), 0);
            if (dp && dp->type == OBJ_ARRAY && dp->v.arr.len >= 1) {
                *out_dp = doc_resolve(doc, dp->v.arr.items[0], 0);
            } else {
                *out_dp = dp;
            }
        }
    }
    return flate;
}

static bool decompress_stream_bytes(parsed_pdf *doc, pdf_obj *dict,
                                    const uint8_t *in, size_t in_len,
                                    uint8_t **out, size_t *out_len) {
    pdf_obj *dp = NULL;
    if (!is_flate_filter(doc, dict, &dp)) {
        uint8_t *cp = (uint8_t *)malloc(in_len ? in_len : 1);
        if (!cp) return false;
        if (in_len) memcpy(cp, in, in_len);
        *out = cp;
        *out_len = in_len;
        return true;
    }

    uint8_t *inflated = NULL;
    size_t inflated_len = 0;
    if (!pv_zlib_decompress(in, in_len, &inflated, &inflated_len)) return false;

    int64_t pred = 1, cols = 1, colors = 1, bpc = 8;
    if (dp && dp->type == OBJ_DICT) {
        dict_get_int(dp, "Predictor", &pred);
        dict_get_int(dp, "Columns", &cols);
        dict_get_int(dp, "Colors", &colors);
        dict_get_int(dp, "BitsPerComponent", &bpc);
    }
    if (pred <= 1) {
        *out = inflated;
        *out_len = inflated_len;
        return true;
    }
    bool ok = pv_unpredict(inflated, inflated_len, (int)pred, (int)cols, (int)colors, (int)bpc, out, out_len);
    pv_secure_zero(inflated, inflated_len);
    free(inflated);
    return ok;
}

/* ============================================================
   Per-Object Decryption Helper (for reading encrypted /ObjStm & objects)
   ============================================================ */
static bool decrypt_raw_buffer(const pdf_decrypt_ctx *dc, int obj_num, int gen_num,
                               const uint8_t *in, size_t in_len,
                               uint8_t **out, size_t *out_len) {
    if (!dc || !dc->active) return false;
    if (dc->V == 5) {
        return pv_aes_cbc_decrypt_iv_pad(dc->file_key, 32, in, in_len, out, out_len);
    }
    uint8_t okey[16];
    size_t okey_len = pv_legacy_object_key(dc->file_key, dc->file_key_len, obj_num, gen_num, dc->is_aes, okey);
    bool ok = false;
    if (dc->is_aes) {
        ok = pv_aes_cbc_decrypt_iv_pad(okey, okey_len, in, in_len, out, out_len);
    } else {
        uint8_t *buf = (uint8_t *)malloc(in_len ? in_len : 1);
        if (buf) {
            if (in_len) pv_rc4(okey, okey_len, in, in_len, buf);
            *out = buf;
            *out_len = in_len;
            ok = true;
        }
    }
    pv_secure_zero(okey, sizeof(okey));
    return ok;
}

static bool has_identity_crypt_filter(const pdf_obj *stm_dict) {
    pdf_obj *f = dict_get(stm_dict, "Filter");
    bool is_crypt = false;
    if (f && f->type == OBJ_NAME && strcmp(f->v.str, "Crypt") == 0) is_crypt = true;
    else if (f && f->type == OBJ_ARRAY && f->v.arr.len > 0 &&
             f->v.arr.items[0]->type == OBJ_NAME && strcmp(f->v.arr.items[0]->v.str, "Crypt") == 0)
        is_crypt = true;
    if (!is_crypt) return false;

    pdf_obj *dp = dict_get(stm_dict, "DecodeParms");
    if (dp && dp->type == OBJ_ARRAY && dp->v.arr.len > 0) dp = dp->v.arr.items[0];
    if (dp && dp->type == OBJ_DICT) {
        const char *name = dict_get_name(dp, "Name");
        return !name || strcmp(name, "Identity") == 0;
    }
    return true;
}

static bool decrypt_obj_in_place(pv_arena *a, const pdf_decrypt_ctx *dc, int obj_num, int gen_num,
                                 pdf_obj *o, int depth) {
    if (!o || depth > 128) return true;
    switch (o->type) {
        case OBJ_STRING: {
            uint8_t *plain = NULL;
            size_t plain_len = 0;
            if (!decrypt_raw_buffer(dc, obj_num, gen_num, o->v.s.data, o->v.s.len, &plain, &plain_len))
                return false;
            uint8_t *dup = arena_memdup(a, plain, plain_len);
            pv_secure_zero(plain, plain_len);
            free(plain);
            if (!dup) return false;
            o->v.s.data = dup;
            o->v.s.len = plain_len;
            o->v.s.is_hex = true;
            return true;
        }
        case OBJ_ARRAY:
            for (size_t i = 0; i < o->v.arr.len; i++) {
                if (!decrypt_obj_in_place(a, dc, obj_num, gen_num, o->v.arr.items[i], depth + 1))
                    return false;
            }
            return true;
        case OBJ_DICT:
            for (size_t i = 0; i < o->v.dict.len; i++) {
                if (!decrypt_obj_in_place(a, dc, obj_num, gen_num, o->v.dict.items[i].val, depth + 1))
                    return false;
            }
            return true;
        case OBJ_STREAM: {
            const char *typ = dict_get_name(o->v.stm.dict, "Type");
            if (typ && strcmp(typ, "XRef") == 0) return true;
            if (!dc->encrypt_metadata && typ && strcmp(typ, "Metadata") == 0) return true;
            if (!decrypt_obj_in_place(a, dc, obj_num, gen_num, o->v.stm.dict, depth + 1))
                return false;
            if (!has_identity_crypt_filter(o->v.stm.dict)) {
                uint8_t *plain = NULL;
                size_t plain_len = 0;
                if (!decrypt_raw_buffer(dc, obj_num, gen_num, o->v.stm.data, o->v.stm.len, &plain, &plain_len))
                    return false;
                uint8_t *dup = arena_memdup(a, plain, plain_len);
                pv_secure_zero(plain, plain_len);
                free(plain);
                if (!dup) return false;
                o->v.stm.data = dup;
                o->v.stm.len = plain_len;
                dict_set(a, o->v.stm.dict, "Length", obj_int(a, (int64_t)plain_len));
            }
            return true;
        }
        default:
            return true;
    }
}

/* ============================================================
   XRef Loading + Fallback Repair Scanner + /ObjStm (/Extends & Encrypted)
   ============================================================ */
static int64_t read_be(const uint8_t *p, int w) {
    uint64_t v = 0;
    for (int i = 0; i < w; i++) v = (v << 8) | p[i];
    return (int64_t)v;
}

#define PV_MAX_XREF_SECTIONS 4096

/* Returns 1 if newly marked, 0 if this xref offset was already loaded, -1 if too many sections. */
static int xref_mark_seen(parsed_pdf *d, int64_t offset) {
    for (size_t i = 0; i < d->xref_seen_len; i++) {
        if (d->xref_seen[i] == offset) return 0;
    }
    if (d->xref_seen_len >= PV_MAX_XREF_SECTIONS) return -1;
    if (d->xref_seen_len == d->xref_seen_cap) {
        size_t ncap = d->xref_seen_cap ? d->xref_seen_cap * 2 : 16;
        int64_t *ns = (int64_t *)realloc(d->xref_seen, ncap * sizeof(int64_t));
        if (!ns) return -1;
        d->xref_seen = ns;
        d->xref_seen_cap = ncap;
    }
    d->xref_seen[d->xref_seen_len++] = offset;
    return 1;
}

static bool obj_is_nonneg_int(const pdf_obj *o) {
    return o && o->type == OBJ_INT && o->v.i >= 0;
}

static bool load_xref_at(parsed_pdf *d, int64_t offset, int depth) {
    if (depth > 32 || offset < 0 || (uint64_t)offset >= (uint64_t)d->len) return false;
    /* Each xref section is loaded at most once: a trailer whose /Prev or /XRefStm points back
       at itself (or forms a cycle) would otherwise fan out exponentially. */
    int seen = xref_mark_seen(d, offset);
    if (seen == 0) return true;
    if (seen < 0) return false;
    parser p = { d->data, d->len, (size_t)offset, &d->arena, d };
    p_skip(&p);

    if (p.pos + 4 <= p.len && memcmp(p.data + p.pos, "xref", 4) == 0 &&
        (p.pos + 4 == p.len || is_ws(p.data[p.pos + 4]))) {
        p.pos += 4;
        for (;;) {
            char w1[64];
            if (p_word(&p, w1, sizeof(w1)) == 0 || strcmp(w1, "trailer") == 0) break;
            char w2[64];
            if (p_word(&p, w2, sizeof(w2)) == 0) return false;
            int64_t first = 0, cnt = 0;
            if (!parse_strict_int(w1, &first) || !parse_strict_int(w2, &cnt) || cnt < 0 || cnt > 2000000 ||
                first < 0 || first > PV_MAX_OBJ_NUM)
                return false;
            for (int64_t i = 0; i < cnt; i++) {
                char ow[32], gw[16], fw[8];
                if (!p_word(&p, ow, sizeof(ow)) || !p_word(&p, gw, sizeof(gw)) || !p_word(&p, fw, sizeof(fw)))
                    return false;
                int64_t ov = 0, gv = 0;
                if (!parse_strict_int(ow, &ov) || !parse_strict_int(gw, &gv)) return false;
                xref_set(d, (int)(first + i), (fw[0] == 'n') ? 1 : 0, ov, (int)gv, false);
            }
        }
        pdf_obj *tr = p_parse_obj(&p, 0);
        if (!tr || tr->type != OBJ_DICT) return false;
        if (!d->trailer) d->trailer = tr;

        int64_t xstm = 0, prev = 0;
        if (dict_get_int(tr, "XRefStm", &xstm)) (void)load_xref_at(d, xstm, depth + 1);
        if (dict_get_int(tr, "Prev", &prev)) return load_xref_at(d, prev, depth + 1);
        return true;
    }

    /* PDF 1.5+ Cross-Reference Stream */
    char n_w[32], g_w[16], kw[16];
    if (!p_word(&p, n_w, sizeof(n_w)) || !p_word(&p, g_w, sizeof(g_w)) ||
        !p_word(&p, kw, sizeof(kw)) || strcmp(kw, "obj") != 0)
        return false;

    pdf_obj *obj = p_parse_obj(&p, 0);
    if (!obj || obj->type != OBJ_STREAM) return false;
    pdf_obj *sd = obj->v.stm.dict;

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!decompress_stream_bytes(d, sd, obj->v.stm.data, obj->v.stm.len, &raw, &raw_len))
        return false;
    if (!d->trailer) d->trailer = sd;

    pdf_obj *w_arr = dict_get(sd, "W");
    if (!w_arr || w_arr->type != OBJ_ARRAY || w_arr->v.arr.len < 3 ||
        !obj_is_nonneg_int(w_arr->v.arr.items[0]) || !obj_is_nonneg_int(w_arr->v.arr.items[1]) ||
        !obj_is_nonneg_int(w_arr->v.arr.items[2]) ||
        w_arr->v.arr.items[0]->v.i > 8 || w_arr->v.arr.items[1]->v.i > 8 || w_arr->v.arr.items[2]->v.i > 8) {
        free(raw);
        return false;
    }
    int w0 = (int)w_arr->v.arr.items[0]->v.i;
    int w1 = (int)w_arr->v.arr.items[1]->v.i;
    int w2 = (int)w_arr->v.arr.items[2]->v.i;
    int esz = w0 + w1 + w2;
    if (esz <= 0) { free(raw); return false; }

    int64_t size_val = 0;
    dict_get_int(sd, "Size", &size_val);

    pdf_obj *idx_arr = dict_get(sd, "Index");
    size_t cursor = 0;
    if (idx_arr && idx_arr->type == OBJ_ARRAY && idx_arr->v.arr.len >= 2) {
        for (size_t i = 0; i + 1 < idx_arr->v.arr.len; i += 2) {
            if (!obj_is_nonneg_int(idx_arr->v.arr.items[i]) || !obj_is_nonneg_int(idx_arr->v.arr.items[i + 1]) ||
                idx_arr->v.arr.items[i]->v.i > PV_MAX_OBJ_NUM || idx_arr->v.arr.items[i + 1]->v.i > PV_MAX_OBJ_NUM) {
                break;
            }
            int first = (int)idx_arr->v.arr.items[i]->v.i;
            int cnt = (int)idx_arr->v.arr.items[i + 1]->v.i;
            for (int j = 0; j < cnt && cursor + (size_t)esz <= raw_len; j++) {
                int typ = w0 > 0 ? (int)read_be(raw + cursor, w0) : 1;
                int64_t f1 = w1 > 0 ? read_be(raw + cursor + w0, w1) : 0;
                int f2 = w2 > 0 ? (int)read_be(raw + cursor + w0 + w1, w2) : 0;
                cursor += (size_t)esz;
                xref_set(d, first + j, typ, f1, f2, false);
            }
        }
    } else {
        for (int64_t j = 0; j < size_val && cursor + (size_t)esz <= raw_len; j++) {
            int typ = w0 > 0 ? (int)read_be(raw + cursor, w0) : 1;
            int64_t f1 = w1 > 0 ? read_be(raw + cursor + w0, w1) : 0;
            int f2 = w2 > 0 ? (int)read_be(raw + cursor + w0 + w1, w2) : 0;
            cursor += (size_t)esz;
            xref_set(d, (int)j, typ, f1, f2, false);
        }
    }
    free(raw);

    int64_t prev = 0;
    if (dict_get_int(sd, "Prev", &prev)) return load_xref_at(d, prev, depth + 1);
    return true;
}

/* Fallback XRef Repair Scanner for malformed/scanner PDFs with broken offsets */
static void repair_xref_scan(parsed_pdf *d) {
    if (d->repaired) return;
    d->repaired = true;

    for (size_t pos = 0; pos + 6 < d->len; pos++) {
        if (pos > 0 && d->data[pos - 1] != '\n' && d->data[pos - 1] != '\r' && d->data[pos - 1] != ' ')
            continue;
        if (!isdigit(d->data[pos])) continue;

        size_t i = pos;
        int64_t num = 0;
        while (i < d->len && isdigit(d->data[i]) && num < PV_MAX_OBJ_NUM) {
            num = num * 10 + (d->data[i++] - '0');
        }
        if (i >= d->len || d->data[i] != ' ') continue;
        while (i < d->len && d->data[i] == ' ') i++;
        if (i >= d->len || !isdigit(d->data[i])) continue;
        int64_t gen = 0;
        while (i < d->len && isdigit(d->data[i]) && gen < 65536) {
            gen = gen * 10 + (d->data[i++] - '0');
        }
        if (i >= d->len || d->data[i] != ' ') continue;
        while (i < d->len && d->data[i] == ' ') i++;
        if (i + 3 <= d->len && memcmp(d->data + i, "obj", 3) == 0 &&
            (i + 3 == d->len || is_ws(d->data[i + 3]) || is_delim(d->data[i + 3]))) {
            xref_set(d, (int)num, 1, (int64_t)pos, (int)gen, true);
        }
    }

    if (!d->trailer) {
        const uint8_t *tr = rfind_bytes(d->data, d->len, "trailer");
        if (tr) {
            parser p = { d->data, d->len, (size_t)(tr - d->data) + 7, &d->arena, d };
            pdf_obj *o = p_parse_obj(&p, 0);
            if (o && o->type == OBJ_DICT) d->trailer = o;
        }
    }
}

static objstm_cache_entry *load_objstm(parsed_pdf *d, int stm_num, int depth) {
    if (depth > 16) return NULL;
    for (size_t i = 0; i < d->stms_len; i++) {
        if (d->stms[i].stm_num == stm_num) return &d->stms[i];
    }

    pdf_obj *stm_obj = doc_get_object(d, stm_num, depth + 1);
    if (!stm_obj || stm_obj->type != OBJ_STREAM) return NULL;

    /* NOTE: If d->dec.active is true, doc_get_object ALREADY decrypted stm_obj's stream bytes
       before returning it! That is why encrypted Adobe Acrobat / QPDF /ObjStm streams work cleanly! */
    uint8_t *body = NULL;
    size_t body_len = 0;
    if (!decompress_stream_bytes(d, stm_obj->v.stm.dict, stm_obj->v.stm.data, stm_obj->v.stm.len,
                                 &body, &body_len))
        return NULL;

    int64_t n_obj = 0, first_off = 0;
    if (!dict_get_int(stm_obj->v.stm.dict, "N", &n_obj) ||
        !dict_get_int(stm_obj->v.stm.dict, "First", &first_off) ||
        n_obj < 0 || n_obj > 500000 || first_off < 0 || (uint64_t)first_off > (uint64_t)body_len) {
        pv_secure_zero(body, body_len);
        free(body);
        return NULL;
    }

    int *nums = (int *)malloc((size_t)(n_obj ? n_obj : 1) * sizeof(int));
    int64_t *offs = (int64_t *)malloc((size_t)(n_obj ? n_obj : 1) * sizeof(int64_t));
    if (!nums || !offs) { free(nums); free(offs); pv_secure_zero(body, body_len); free(body); return NULL; }

    parser hp = { body, (size_t)first_off, 0, &d->arena, d };
    size_t parsed_cnt = 0;
    for (int64_t i = 0; i < n_obj; i++) {
        char nw[32], ow[32];
        int64_t nv = 0, ov = 0;
        if (!p_word(&hp, nw, sizeof(nw)) || !p_word(&hp, ow, sizeof(ow)) ||
            !parse_strict_int(nw, &nv) || !parse_strict_int(ow, &ov))
            break;
        if (nv <= 0 || nv > 4000000 || ov < 0 || (uint64_t)ov >= (uint64_t)body_len) continue;
        nums[parsed_cnt] = (int)nv;
        offs[parsed_cnt] = ov;
        parsed_cnt++;
    }

    stm_item *items = (stm_item *)calloc(parsed_cnt ? parsed_cnt : 1, sizeof(stm_item));
    size_t item_cnt = 0;
    if (items) {
        for (size_t i = 0; i < parsed_cnt; i++) {
            int64_t abs_pos = first_off + offs[i];   /* both bounded by body_len: no overflow */
            if (abs_pos < 0 || (uint64_t)abs_pos >= (uint64_t)body_len) continue;
            parser op = { body, body_len, (size_t)abs_pos, &d->arena, d };
            pdf_obj *o = p_parse_obj(&op, depth + 1);
            if (o) {
                items[item_cnt].obj_num = nums[i];
                items[item_cnt].obj = o;
                item_cnt++;
            }
        }
    }
    free(nums);
    free(offs);
    pv_secure_zero(body, body_len);
    free(body);

    if (d->stms_len >= d->stms_cap) {
        size_t ncap = d->stms_cap ? d->stms_cap * 2 : 8;
        objstm_cache_entry *ns = (objstm_cache_entry *)realloc(d->stms, ncap * sizeof(objstm_cache_entry));
        if (!ns) { free(items); return NULL; }
        d->stms = ns;
        d->stms_cap = ncap;
    }
    size_t slot = d->stms_len++;
    d->stms[slot].stm_num = stm_num;
    d->stms[slot].items = items;
    d->stms[slot].count = item_cnt;

    /* Handle /Extends chain if present */
    pdf_obj *ext = dict_get(stm_obj->v.stm.dict, "Extends");
    if (ext && ext->type == OBJ_REF) {
        (void)load_objstm(d, ext->v.ref.num, depth + 1);
    }

    return &d->stms[slot];
}

static pdf_obj *doc_get_object(parsed_pdf *d, int num, int depth) {
    if (depth > 128 || num <= 0 || (size_t)num >= d->xref_cap) return NULL;
    if (d->cache[num]) return d->cache[num];
    if (d->resolving[num]) return NULL;
    if (!d->xref_present[num] || d->xref[num].typ == 0) return NULL;

    d->resolving[num] = 1;
    pdf_obj *result = NULL;
    xref_entry ent = d->xref[num];

    if (ent.typ == 1) {
        bool valid_hdr = false;
        if (ent.off >= 0 && (uint64_t)ent.off < (uint64_t)d->len) {
            parser p = { d->data, d->len, (size_t)ent.off, &d->arena, d };
            char nw[32], gw[16], kw[16];
            if (p_word(&p, nw, sizeof(nw)) && p_word(&p, gw, sizeof(gw)) &&
                p_word(&p, kw, sizeof(kw)) && strcmp(kw, "obj") == 0) {
                valid_hdr = true;
                result = p_parse_obj(&p, depth + 1);
            }
        }
        if (!valid_hdr && !d->repaired) {
            d->resolving[num] = 0;
            repair_xref_scan(d);
            return doc_get_object(d, num, depth + 1);
        }
        /* Decrypt top-level indirect object when decrypt context is active (skip /Encrypt itself) */
        if (result && d->dec.active && num != d->dec.encrypt_obj_num) {
            if (!decrypt_obj_in_place(&d->arena, &d->dec, num, ent.gen, result, 0)) {
                result = NULL;
            }
        }
    } else if (ent.typ == 2) {
        /* Objects inside an /ObjStm are NOT individually encrypted per ISO 32000-2 §7.6.1 */
        objstm_cache_entry *ce = load_objstm(d, (int)ent.off, depth + 1);
        if (ce) {
            for (size_t i = 0; i < ce->count; i++) {
                if (ce->items[i].obj_num == num) { result = ce->items[i].obj; break; }
            }
            /* Check /Extends cache entries if not in primary stream */
            if (!result) {
                for (size_t s = 0; s < d->stms_len && !result; s++) {
                    for (size_t i = 0; i < d->stms[s].count; i++) {
                        if (d->stms[s].items[i].obj_num == num) { result = d->stms[s].items[i].obj; break; }
                    }
                }
            }
        }
    }

    d->resolving[num] = 0;
    if (result) d->cache[num] = result;
    return result;
}

static pdf_obj *doc_resolve(parsed_pdf *d, pdf_obj *o, int depth) {
    if (o && o->type == OBJ_REF) return doc_get_object(d, o->v.ref.num, depth + 1);
    return o;
}

static bool parse_pdf_doc(const uint8_t *data, size_t len, parsed_pdf *d, char *err_buf, size_t err_cap) {
    memset(d, 0, sizeof(*d));
    arena_init(&d->arena);
    if (!data || len < 16) { set_err(err_buf, err_cap, "File is too small to be a valid PDF."); return false; }
    if (len > PV_MAX_PDF_BYTES) { set_err(err_buf, err_cap, "PDF is too large."); return false; }

    size_t head_scan = len < 1024 ? len : 1024;
    const uint8_t *hdr = find_bytes(data, head_scan, "%PDF-");
    if (!hdr) { set_err(err_buf, err_cap, "Missing %PDF- header (not a valid PDF)."); return false; }

    size_t skip = (size_t)(hdr - data);
    d->data = data + skip;
    d->len = len - skip;
    if (d->len >= 8) {
        snprintf(d->version, sizeof(d->version), "%.3s", (const char *)(d->data + 5));
    } else {
        strcpy(d->version, "1.7");
    }

    size_t tail_start = d->len > 8192 ? d->len - 8192 : 0;
    const uint8_t *sx = rfind_bytes(d->data + tail_start, d->len - tail_start, "startxref");
    if (!sx) sx = rfind_bytes(d->data, d->len, "startxref");

    bool xref_ok = false;
    if (sx) {
        parser p = { d->data, d->len, (size_t)(sx - d->data) + 9, &d->arena, d };
        char ow[32];
        int64_t xoff = -1;
        if (p_word(&p, ow, sizeof(ow)) && parse_strict_int(ow, &xoff) && xoff >= 0 && (size_t)xoff < d->len) {
            xref_ok = load_xref_at(d, xoff, 0);
        }
    }
    if (!xref_ok || !d->trailer) {
        repair_xref_scan(d);
    }
    if (!d->trailer) {
        set_err(err_buf, err_cap, "Could not locate PDF trailer or cross-reference table.");
        parsed_pdf_free(d);
        return false;
    }
    return true;
}

/* ============================================================
   Authenticate & Activate Universal Decryption on a parsed_pdf
   ============================================================ */
static bool setup_doc_decryption(parsed_pdf *d, const char *password,
                                 const char **out_role, char *err_buf, size_t err_cap) {
    pdf_obj *enc_ref = dict_get(d->trailer, "Encrypt");
    if (!enc_ref) return true;

    int enc_num = (enc_ref->type == OBJ_REF) ? enc_ref->v.ref.num : -1;
    pdf_obj *enc = doc_resolve(d, enc_ref, 0);
    if (!enc || enc->type != OBJ_DICT) {
        set_err(err_buf, err_cap, "Malformed /Encrypt dictionary.");
        return false;
    }

    int64_t V = 0, R = 0, P = 0, L = 0;
    dict_get_int(enc, "V", &V);
    dict_get_int(enc, "R", &R);
    dict_get_int(enc, "P", &P);
    dict_get_int(enc, "Length", &L);
    if (L == 0) L = (V == 1) ? 40 : (V == 5 ? 256 : 128);

    bool enc_meta = true;
    pdf_obj *em = dict_get(enc, "EncryptMetadata");
    if (em && em->type == OBJ_BOOL) enc_meta = em->v.b;

    const char *cfm = NULL;
    pdf_obj *cf = doc_resolve(d, dict_get(enc, "CF"), 0);
    if (cf && cf->type == OBJ_DICT) {
        pdf_obj *std = doc_resolve(d, dict_get(cf, "StdCF"), 0);
        if (std && std->type == OBJ_DICT) cfm = dict_get_name(std, "CFM");
    }

    pdf_obj *U = dict_get(enc, "U");
    pdf_obj *O = dict_get(enc, "O");
    pdf_obj *UE = dict_get(enc, "UE");
    pdf_obj *OE = dict_get(enc, "OE");
    pdf_obj *Perms = dict_get(enc, "Perms");

    const char *pw = password ? password : "";
    const char *role = NULL;
    pdf_decrypt_ctx dc;
    memset(&dc, 0, sizeof(dc));
    dc.V = (int)V;
    dc.R = (int)R;
    dc.encrypt_metadata = enc_meta;
    dc.encrypt_obj_num = enc_num;

    if (V == 5 && R == 6) {
        if (!U || U->type != OBJ_STRING || U->v.s.len < 48 ||
            !O || O->type != OBJ_STRING || O->v.s.len < 48 ||
            !UE || UE->type != OBJ_STRING || UE->v.s.len != 32 ||
            !OE || OE->type != OBJ_STRING || OE->v.s.len != 32) {
            set_err(err_buf, err_cap, "Malformed AES-256 R=6 /Encrypt entries.");
            return false;
        }
        const uint8_t *perms_ptr = (Perms && Perms->type == OBJ_STRING) ? Perms->v.s.data : NULL;
        size_t perms_len = (Perms && Perms->type == OBJ_STRING) ? Perms->v.s.len : 0;
        if (!pv_r6_authenticate(U->v.s.data, O->v.s.data, UE->v.s.data, OE->v.s.data,
                                perms_ptr, perms_len, pw, dc.file_key, &role)) {
            set_err(err_buf, err_cap, "Incorrect password.");
            return false;
        }
        dc.file_key_len = 32;
        dc.is_aes = true;
    } else if (V == 5 && R == 5) {
        if (!U || U->type != OBJ_STRING || U->v.s.len < 48 ||
            !O || O->type != OBJ_STRING || O->v.s.len < 48 ||
            !UE || UE->type != OBJ_STRING || UE->v.s.len != 32 ||
            !OE || OE->type != OBJ_STRING || OE->v.s.len != 32) {
            set_err(err_buf, err_cap, "Malformed AES-256 R=5 /Encrypt entries.");
            return false;
        }
        if (!pv_r5_authenticate(U->v.s.data, O->v.s.data, UE->v.s.data, OE->v.s.data,
                                pw, dc.file_key, &role)) {
            set_err(err_buf, err_cap, "Incorrect password.");
            return false;
        }
        dc.file_key_len = 32;
        dc.is_aes = true;
    } else if (V >= 1 && V <= 4 && R >= 2 && R <= 4) {
        if (!U || U->type != OBJ_STRING || !O || O->type != OBJ_STRING) {
            set_err(err_buf, err_cap, "Malformed legacy /Encrypt entries.");
            return false;
        }
        const uint8_t *id0 = NULL;
        size_t id0_len = 0;
        pdf_obj *id_arr = doc_resolve(d, dict_get(d->trailer, "ID"), 0);
        if (id_arr && id_arr->type == OBJ_ARRAY && id_arr->v.arr.len > 0 &&
            id_arr->v.arr.items[0]->type == OBJ_STRING) {
            id0 = id_arr->v.arr.items[0]->v.s.data;
            id0_len = id_arr->v.arr.items[0]->v.s.len;
        }
        int key_bytes = (int)(L / 8);
        if (key_bytes < 5 || key_bytes > 16) key_bytes = (R == 2 ? 5 : 16);
        if (!pv_legacy_authenticate((int)R, key_bytes, enc_meta, (int32_t)P,
                                    id0, id0_len, O->v.s.data, O->v.s.len,
                                    U->v.s.data, U->v.s.len, pw, dc.file_key, &role)) {
            set_err(err_buf, err_cap, "Incorrect password.");
            return false;
        }
        dc.file_key_len = (size_t)key_bytes;
        /* Legacy decrypt only: AESV2 is AES-128, otherwise RC4. Required to open
         * old files; the write path always uses AES-256 (R=6). */
        dc.is_aes = (V == 4 && cfm && strcmp(cfm, "AESV2") == 0);
    } else {
        set_errf(err_buf, err_cap, "Unsupported PDF encryption handler (V=%d, R=%d).", (int)V, (int)R);
        return false;
    }

    dc.active = true;
    d->dec = dc;
    pv_secure_zero(&dc, sizeof(dc));

    /* Clear cached objects (except /Encrypt itself) so subsequent reads decrypt cleanly */
    for (size_t i = 0; i < d->xref_cap; i++) {
        if ((int)i != enc_num) d->cache[i] = NULL;
    }
    for (size_t i = 0; i < d->stms_len; i++) free(d->stms[i].items);
    d->stms_len = 0;

    if (out_role) *out_role = role;
    return true;
}

/* ============================================================
   Permissions Formatting
   ============================================================ */
static int32_t pv_compute_permissions_int(pv_permissions p) {
    uint32_t bits = 0xfffff0c0u;
    if (p.allow_print_high) bits |= (1u << 2) | (1u << 11);
    else if (p.allow_print_low) bits |= (1u << 2);
    if (p.allow_modify) bits |= (1u << 3);
    if (p.allow_copy) bits |= (1u << 4);
    if (p.allow_annotate) bits |= (1u << 5);
    if (p.allow_forms) bits |= (1u << 8);
    if (p.allow_access) bits |= (1u << 9);
    if (p.allow_assemble) bits |= (1u << 10);
    return (int32_t)bits;
}

static void pv_format_permissions(int32_t p, char *out, size_t cap) {
    uint32_t u = (uint32_t)p;
    out[0] = '\0';
    struct { bool on; const char *name; } items[] = {
        { (u & (1u << 2)) && (u & (1u << 11)), "Print (High-Res)" },
        { (u & (1u << 2)) && !(u & (1u << 11)), "Print (Low-Res)" },
        { (u & (1u << 4)) != 0, "Copy" },
        { (u & (1u << 3)) != 0, "Modify" },
        { (u & (1u << 5)) != 0, "Annotate" },
        { (u & (1u << 8)) != 0, "Forms" },
        { (u & (1u << 10)) != 0, "Assemble" },
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        if (!items[i].on) continue;
        if (out[0] && strlen(out) + 2 < cap) strcat(out, ", ");
        if (strlen(out) + strlen(items[i].name) + 1 < cap) strcat(out, items[i].name);
    }
    if (!out[0]) snprintf(out, cap, "Strictly Restricted (View Only)");
}

/* ============================================================
   PDF Serialization & R=6 In-Place Object Encryption
   ============================================================ */
static void write_pdf_obj(bytebuf *bb, const pdf_obj *o) {
    char tmp[64];
    if (!o) { bb_puts(bb, "null"); return; }
    switch (o->type) {
        case OBJ_NULL: bb_puts(bb, "null"); break;
        case OBJ_BOOL: bb_puts(bb, o->v.b ? "true" : "false"); break;
        case OBJ_INT:
            snprintf(tmp, sizeof(tmp), "%lld", (long long)o->v.i);
            bb_puts(bb, tmp);
            break;
        case OBJ_REAL: bb_puts(bb, o->v.str); break;
        case OBJ_NAME: bb_putc(bb, '/'); bb_puts(bb, o->v.str); break;
        case OBJ_STRING:
            if (o->v.s.is_hex) {
                static const char HEX[] = "0123456789ABCDEF";
                bb_putc(bb, '<');
                for (size_t i = 0; i < o->v.s.len; i++) {
                    bb_putc(bb, (uint8_t)HEX[o->v.s.data[i] >> 4]);
                    bb_putc(bb, (uint8_t)HEX[o->v.s.data[i] & 0x0f]);
                }
                bb_putc(bb, '>');
            } else {
                bb_putc(bb, '(');
                for (size_t i = 0; i < o->v.s.len; i++) {
                    uint8_t c = o->v.s.data[i];
                    if (c == '\\' || c == '(' || c == ')') { bb_putc(bb, '\\'); bb_putc(bb, c); }
                    else if (c == '\n') bb_puts(bb, "\\n");
                    else if (c == '\r') bb_puts(bb, "\\r");
                    else bb_putc(bb, c);
                }
                bb_putc(bb, ')');
            }
            break;
        case OBJ_ARRAY:
            bb_putc(bb, '[');
            for (size_t i = 0; i < o->v.arr.len; i++) {
                if (i > 0) bb_putc(bb, ' ');
                write_pdf_obj(bb, o->v.arr.items[i]);
            }
            bb_putc(bb, ']');
            break;
        case OBJ_DICT:
            bb_puts(bb, "<<");
            for (size_t i = 0; i < o->v.dict.len; i++) {
                if (!o->v.dict.items[i].val) continue;
                bb_puts(bb, " /");
                bb_puts(bb, o->v.dict.items[i].key);
                bb_putc(bb, ' ');
                write_pdf_obj(bb, o->v.dict.items[i].val);
            }
            bb_puts(bb, " >>");
            break;
        case OBJ_REF:
            snprintf(tmp, sizeof(tmp), "%d %d R", o->v.ref.num, o->v.ref.gen);
            bb_puts(bb, tmp);
            break;
        case OBJ_STREAM:
            write_pdf_obj(bb, o->v.stm.dict);
            bb_puts(bb, "\nstream\n");
            bb_append(bb, o->v.stm.data, o->v.stm.len);
            bb_puts(bb, "\nendstream");
            break;
    }
}

static bool encrypt_obj_r6(pv_arena *a, pdf_obj *o, const uint8_t fek[32], int depth) {
    if (!o) return true;
    if (depth > 256) return false; /* fail closed: never emit anything we did not encrypt */
    switch (o->type) {
        case OBJ_STRING: {
            uint8_t *ct = NULL;
            size_t ct_len = 0;
            if (!pv_aes_cbc_encrypt_iv_pad(fek, 32, o->v.s.data, o->v.s.len, &ct, &ct_len)) return false;
            o->v.s.data = arena_memdup(a, ct, ct_len);
            o->v.s.len = ct_len;
            o->v.s.is_hex = true;
            free(ct);
            return o->v.s.data != NULL;
        }
        case OBJ_ARRAY:
            for (size_t i = 0; i < o->v.arr.len; i++) {
                if (!encrypt_obj_r6(a, o->v.arr.items[i], fek, depth + 1)) return false;
            }
            return true;
        case OBJ_DICT:
            for (size_t i = 0; i < o->v.dict.len; i++) {
                if (!encrypt_obj_r6(a, o->v.dict.items[i].val, fek, depth + 1)) return false;
            }
            return true;
        case OBJ_STREAM: {
            if (!encrypt_obj_r6(a, o->v.stm.dict, fek, depth + 1)) return false;
            uint8_t *ct = NULL;
            size_t ct_len = 0;
            if (!pv_aes_cbc_encrypt_iv_pad(fek, 32, o->v.stm.data, o->v.stm.len, &ct, &ct_len)) return false;
            o->v.stm.data = arena_memdup(a, ct, ct_len);
            o->v.stm.len = ct_len;
            dict_set(a, o->v.stm.dict, "Length", obj_int(a, (int64_t)ct_len));
            free(ct);
            return o->v.stm.data != NULL;
        }
        default:
            return true;
    }
}

/* ============================================================
   Page Tree Traversal & Page Range Parsing
   ============================================================ */
typedef struct {
    int ref_num;
    pdf_obj *dict;
    pdf_obj *inh_mediabox;
    pdf_obj *inh_cropbox;
    pdf_obj *inh_resources;
    pdf_obj *inh_rotate;
} page_node;

typedef struct {
    page_node *items;
    size_t len;
    size_t cap;
} page_list;

static bool collect_pages(parsed_pdf *doc, int node_num,
                          pdf_obj *mb, pdf_obj *cb, pdf_obj *res, pdf_obj *rot,
                          page_list *out, uint8_t *visited, int depth) {
    if (depth > 64 || node_num <= 0 || (size_t)node_num >= doc->xref_cap) return true;
    if (visited[node_num]) return true;
    visited[node_num] = 1;

    pdf_obj *o = doc_get_object(doc, node_num, 0);
    if (!o || o->type != OBJ_DICT) return true;

    if (dict_get(o, "MediaBox")) mb = dict_get(o, "MediaBox");
    if (dict_get(o, "CropBox")) cb = dict_get(o, "CropBox");
    if (dict_get(o, "Resources")) res = dict_get(o, "Resources");
    if (dict_get(o, "Rotate")) rot = dict_get(o, "Rotate");

    const char *typ = dict_get_name(o, "Type");
    if (typ && strcmp(typ, "Pages") == 0) {
        pdf_obj *kids = doc_resolve(doc, dict_get(o, "Kids"), 0);
        if (kids && kids->type == OBJ_ARRAY) {
            for (size_t i = 0; i < kids->v.arr.len; i++) {
                pdf_obj *k = kids->v.arr.items[i];
                if (k && k->type == OBJ_REF) {
                    if (!collect_pages(doc, k->v.ref.num, mb, cb, res, rot, out, visited, depth + 1))
                        return false;
                }
            }
        }
        return true;
    }

    if ((typ && strcmp(typ, "Page") == 0) || !dict_get(o, "Kids")) {
        if (out->len >= out->cap) {
            size_t ncap = out->cap ? out->cap * 2 : 16;
            page_node *np = (page_node *)realloc(out->items, ncap * sizeof(page_node));
            if (!np) return false;
            out->items = np;
            out->cap = ncap;
        }
        if (out->len >= PV_MAX_PAGES) return false;
        out->items[out->len++] = (page_node){ node_num, o, mb, cb, res, rot };
    }
    return true;
}

static bool parse_page_token_num(const char *tok, int total, int *out) {
    while (*tok && isspace((unsigned char)*tok)) tok++;
    if ((strncmp(tok, "end", 3) == 0 || strncmp(tok, "END", 3) == 0) &&
        (tok[3] == '\0' || isspace((unsigned char)tok[3]))) {
        const char *p = tok + 3;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != '\0') return false;
        *out = total;
        return true;
    }
    if (tok[0] == 'l' && (tok[1] == '\0' || isspace((unsigned char)tok[1]))) {
        const char *p = tok + 1;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != '\0') return false;
        *out = total;
        return true;
    }
    char *end = NULL;
    long v = strtol(tok, &end, 10);
    if (end == tok || v < 1 || v > total) return false;
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end != '\0') return false;
    *out = (int)v;
    return true;
}

/* Parse "1-3, 5, 7-end" into 0-based page indices. Caller frees *out_idx. */
static bool parse_page_range(const char *spec, int total, int **out_idx, size_t *out_cnt,
                             char *err_buf, size_t err_cap) {
    if (!spec || !spec[0]) {
        int *arr = (int *)malloc((size_t)total * sizeof(int));
        if (!arr) return false;
        for (int i = 0; i < total; i++) arr[i] = i;
        *out_idx = arr;
        *out_cnt = (size_t)total;
        return true;
    }
    while (*spec && isspace((unsigned char)*spec)) spec++;
    if (!spec[0] || strcmp(spec, "all") == 0 || strcmp(spec, "ALL") == 0) {
        return parse_page_range(NULL, total, out_idx, out_cnt, err_buf, err_cap);
    }

    int *arr = NULL;
    size_t len = 0, cap = 0;
    const char *p = spec;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (!*p) break;
        const char *comma = strchr(p, ',');
        size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
        char tok[64];
        if (tlen >= sizeof(tok)) { free(arr); set_err(err_buf, err_cap, "Invalid page range token."); return false; }
        memcpy(tok, p, tlen);
        tok[tlen] = '\0';

        char *dash = strchr(tok, '-');
        int s = 0, e = 0;
        if (dash) {
            *dash = '\0';
            if (!parse_page_token_num(tok, total, &s) || !parse_page_token_num(dash + 1, total, &e)) {
                free(arr);
                set_errf(err_buf, err_cap, "Invalid page range \"%.*s\" (document has %d pages).", (int)tlen, p, total);
                return false;
            }
        } else {
            if (!parse_page_token_num(tok, total, &s)) {
                free(arr);
                set_errf(err_buf, err_cap, "Invalid page number \"%s\" (document has %d pages).", tok, total);
                return false;
            }
            e = s;
        }

        int step = (s <= e) ? 1 : -1;
        for (int pg = s; ; pg += step) {
            if (len >= PV_MAX_PAGES) {
                free(arr);
                set_err(err_buf, err_cap, "Page range selects too many pages.");
                return false;
            }
            if (len >= cap) {
                size_t ncap = cap ? cap * 2 : 16;
                int *na = (int *)realloc(arr, ncap * sizeof(int));
                if (!na) { free(arr); return false; }
                arr = na; cap = ncap;
            }
            arr[len++] = pg - 1;
            if (pg == e) break;
        }
        p = comma ? comma + 1 : p + tlen;
    }

    if (len == 0) { free(arr); return parse_page_range(NULL, total, out_idx, out_cnt, err_buf, err_cap); }
    *out_idx = arr;
    *out_cnt = len;
    return true;
}

/* ============================================================
   Output Writer Document + SHA-256 Stream Deduplication
   ============================================================ */
typedef struct {
    uint8_t hash[32];
    int obj_id;
} stream_dedup_entry;

typedef struct {
    int snum; /* source object number */
    int nid;  /* destination object id */
} copy_job;

typedef struct {
    pv_arena arena;
    pdf_obj **objs; /* 1-indexed */
    int next_id;
    int cap;

    bool enable_dedup;
    bool strip_metadata;
    bool sanitize_active;
    stream_dedup_entry *dedup;
    size_t dedup_len;
    size_t dedup_cap;
    int *dedup_ht;             /* open-addressed hash table: 0 = empty, else index+1 into dedup[] */
    size_t dedup_ht_cap;       /* power of 2 */
    int dedup_hits;
    int sanitized_items;

    /* Per-source copy context (valid only while one input document is being copied) */
    parsed_pdf *src;
    int *ref_map;              /* src obj num -> dest id; 0 = not mapped, -1 = dedup copy in progress */
    size_t ref_map_cap;
    const uint8_t *drop;       /* src obj nums that must never be copied (removed pages, their annots/fields) */
    copy_job *jobs;            /* indirect objects mapped but not yet copied (worklist, no deep recursion) */
    size_t jobs_len;
    size_t jobs_cap;
    int inline_depth;          /* bound on immediate (dedup) stream copies */
    bool convert_named_dests;  /* merge/subset mode: rewrite named destinations as explicit ones */
    bool oom;                  /* sticky allocation failure */
} writer_doc;

static void wdoc_init(writer_doc *w, bool dedup) {
    memset(w, 0, sizeof(*w));
    arena_init(&w->arena);
    w->next_id = 1;
    w->enable_dedup = dedup;
}

static void wdoc_free(writer_doc *w) {
    free(w->objs);
    free(w->dedup);
    free(w->dedup_ht);
    free(w->jobs);
    arena_free(&w->arena);
}

static int wdoc_alloc(writer_doc *w) {
    int id = w->next_id++;
    if (id >= w->cap) {
        int ncap = w->cap ? w->cap * 2 : 256;
        while (ncap <= id) ncap *= 2;
        pdf_obj **no = (pdf_obj **)realloc(w->objs, (size_t)ncap * sizeof(pdf_obj *));
        if (!no) { w->oom = true; return -1; }
        memset(no + w->cap, 0, (size_t)(ncap - w->cap) * sizeof(pdf_obj *));
        w->objs = no;
        w->cap = ncap;
    }
    return id;
}

static inline size_t dedup_bucket(const uint8_t hash[32], size_t mask) {
    uint32_t h = (uint32_t)hash[0] | ((uint32_t)hash[1] << 8) |
                 ((uint32_t)hash[2] << 16) | ((uint32_t)hash[3] << 24);
    return (size_t)h & mask;
}

static int wdoc_dedup_lookup(const writer_doc *w, const uint8_t hash[32]) {
    if (!w->dedup_ht || w->dedup_ht_cap == 0) return 0;
    size_t mask = w->dedup_ht_cap - 1;
    size_t slot = dedup_bucket(hash, mask);
    for (;;) {
        int idx = w->dedup_ht[slot];
        if (idx == 0) return 0;
        const stream_dedup_entry *e = &w->dedup[idx - 1];
        if (memcmp(e->hash, hash, 32) == 0) return e->obj_id;
        slot = (slot + 1) & mask;
    }
}

static bool wdoc_dedup_rehash(writer_doc *w, size_t new_cap) {
    int *ht = (int *)calloc(new_cap, sizeof(int));
    if (!ht) return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < w->dedup_len; i++) {
        size_t slot = dedup_bucket(w->dedup[i].hash, mask);
        while (ht[slot] != 0) slot = (slot + 1) & mask;
        ht[slot] = (int)(i + 1);
    }
    free(w->dedup_ht);
    w->dedup_ht = ht;
    w->dedup_ht_cap = new_cap;
    return true;
}

static void wdoc_dedup_insert(writer_doc *w, const uint8_t hash[32], int id) {
    if (w->dedup_len >= w->dedup_cap) {
        size_t ncap = w->dedup_cap ? w->dedup_cap * 2 : 64;
        stream_dedup_entry *nd = (stream_dedup_entry *)realloc(w->dedup, ncap * sizeof(stream_dedup_entry));
        if (!nd) return;
        w->dedup = nd;
        w->dedup_cap = ncap;
    }
    if ((w->dedup_len + 1) * 2 > w->dedup_ht_cap) {
        size_t nht = w->dedup_ht_cap ? w->dedup_ht_cap * 2 : 128;
        if (!wdoc_dedup_rehash(w, nht)) return;
    }
    size_t idx = w->dedup_len;
    memcpy(w->dedup[idx].hash, hash, 32);
    w->dedup[idx].obj_id = id;
    w->dedup_len++;
    size_t mask = w->dedup_ht_cap - 1;
    size_t slot = dedup_bucket(hash, mask);
    while (w->dedup_ht[slot] != 0) slot = (slot + 1) & mask;
    w->dedup_ht[slot] = (int)(idx + 1);
}

static bool hash_copied_stream(const pdf_obj *stm, uint8_t out_hash[32]) {
    bytebuf bb = {0};
    write_pdf_obj(&bb, stm->v.stm.dict);
    bb_putc(&bb, 0);
    bb_append(&bb, stm->v.stm.data, stm->v.stm.len);
    bool ok = !bb.oom && bb.data != NULL;
    if (ok) pv_sha256(bb.data, bb.len, out_hash);
    if (bb.data) { pv_secure_zero(bb.data, bb.len); free(bb.data); }
    return ok;
}

static bool should_strip_key(writer_doc *w, const char *k) {
    if (w->strip_metadata &&
        (strcmp(k, "Metadata") == 0 || strcmp(k, "PieceInfo") == 0)) {
        w->sanitized_items++;
        return true;
    }
    if (w->sanitize_active &&
        (strcmp(k, "JS") == 0 || strcmp(k, "JavaScript") == 0 ||
         strcmp(k, "OpenAction") == 0 || strcmp(k, "AA") == 0 ||
         strcmp(k, "Launch") == 0 || strcmp(k, "SubmitForm") == 0 ||
         strcmp(k, "ImportData") == 0 || strcmp(k, "RichMedia") == 0 ||
         strcmp(k, "RichMediaContent") == 0 || strcmp(k, "EmbeddedFiles") == 0 ||
         strcmp(k, "EF") == 0 || strcmp(k, "XFA") == 0 || strcmp(k, "NeedsRendering") == 0)) {
        w->sanitized_items++;
        return true;
    }
    return false;
}

static bool is_dangerous_action_dict(const pdf_obj *d) {
    if (!d || d->type != OBJ_DICT) return false;
    const char *s = dict_get_name(d, "S");
    if (!s) return false;
    return strcmp(s, "JavaScript") == 0 || strcmp(s, "Launch") == 0 ||
           strcmp(s, "SubmitForm") == 0 || strcmp(s, "ImportData") == 0 ||
           strcmp(s, "GoToR") == 0 || strcmp(s, "GoToE") == 0 ||
           strcmp(s, "Rendition") == 0 || strcmp(s, "RichMediaExecute") == 0;
}

/* ---------- Named destinations (resolved so links survive merging / page extraction) ---------- */

static int pdf_bytes_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    size_t n = alen < blen ? alen : blen;
    int c = n ? memcmp(a, b, n) : 0;
    if (c != 0) return c;
    return alen < blen ? -1 : (alen > blen ? 1 : 0);
}

static pdf_obj *name_tree_lookup(parsed_pdf *doc, pdf_obj *node_raw, const uint8_t *key, size_t key_len,
                                 int depth, bool use_limits) {
    pdf_obj *node = doc_resolve(doc, node_raw, 0);
    if (!node || node->type != OBJ_DICT || depth > 32) return NULL;
    if (use_limits) {
        pdf_obj *lim = doc_resolve(doc, dict_get(node, "Limits"), 0);
        if (lim && lim->type == OBJ_ARRAY && lim->v.arr.len >= 2) {
            pdf_obj *lo = doc_resolve(doc, lim->v.arr.items[0], 0);
            pdf_obj *hi = doc_resolve(doc, lim->v.arr.items[1], 0);
            if (lo && lo->type == OBJ_STRING && pdf_bytes_cmp(key, key_len, lo->v.s.data, lo->v.s.len) < 0) return NULL;
            if (hi && hi->type == OBJ_STRING && pdf_bytes_cmp(key, key_len, hi->v.s.data, hi->v.s.len) > 0) return NULL;
        }
    }
    pdf_obj *names = doc_resolve(doc, dict_get(node, "Names"), 0);
    if (names && names->type == OBJ_ARRAY) {
        for (size_t i = 0; i + 1 < names->v.arr.len; i += 2) {
            pdf_obj *k = doc_resolve(doc, names->v.arr.items[i], 0);
            if (k && k->type == OBJ_STRING && pdf_bytes_cmp(key, key_len, k->v.s.data, k->v.s.len) == 0)
                return names->v.arr.items[i + 1];
        }
    }
    pdf_obj *kids = doc_resolve(doc, dict_get(node, "Kids"), 0);
    if (kids && kids->type == OBJ_ARRAY) {
        for (size_t i = 0; i < kids->v.arr.len; i++) {
            pdf_obj *r = name_tree_lookup(doc, kids->v.arr.items[i], key, key_len, depth + 1, use_limits);
            if (r) return r;
        }
    }
    return NULL;
}

/* Resolve a named destination (name or string) to its explicit destination array in the source. */
static pdf_obj *resolve_named_dest(parsed_pdf *doc, const pdf_obj *name_obj) {
    pdf_obj *root = doc_resolve(doc, dict_get(doc->trailer, "Root"), 0);
    if (!root || root->type != OBJ_DICT || !name_obj) return NULL;
    pdf_obj *found = NULL;
    if (name_obj->type == OBJ_STRING) {
        pdf_obj *names = doc_resolve(doc, dict_get(root, "Names"), 0);
        pdf_obj *tree = (names && names->type == OBJ_DICT) ? dict_get(names, "Dests") : NULL;
        if (tree) {
            found = name_tree_lookup(doc, tree, name_obj->v.s.data, name_obj->v.s.len, 0, true);
            if (!found) found = name_tree_lookup(doc, tree, name_obj->v.s.data, name_obj->v.s.len, 0, false);
        }
    }
    if (!found) {
        pdf_obj *dests = doc_resolve(doc, dict_get(root, "Dests"), 0);
        if (dests && dests->type == OBJ_DICT) {
            if (name_obj->type == OBJ_NAME) {
                found = dict_get(dests, name_obj->v.str);
            } else if (name_obj->type == OBJ_STRING && name_obj->v.s.len < 256) {
                char key[256];
                memcpy(key, name_obj->v.s.data, name_obj->v.s.len);
                key[name_obj->v.s.len] = '\0';
                found = dict_get(dests, key);
            }
        }
    }
    found = doc_resolve(doc, found, 0);
    if (found && found->type == OBJ_DICT) found = doc_resolve(doc, dict_get(found, "D"), 0);
    return (found && found->type == OBJ_ARRAY) ? found : NULL;
}

/* ---------- Copy engine: worklist of indirect objects + drop set ---------- */

static pdf_obj *wdoc_copy_value(writer_doc *w, const pdf_obj *o, int depth);

static bool wdoc_push_job(writer_doc *w, int snum, int nid) {
    if (w->jobs_len == w->jobs_cap) {
        size_t ncap = w->jobs_cap ? w->jobs_cap * 2 : 256;
        copy_job *nj = (copy_job *)realloc(w->jobs, ncap * sizeof(copy_job));
        if (!nj) return false;
        w->jobs = nj;
        w->jobs_cap = ncap;
    }
    w->jobs[w->jobs_len].snum = snum;
    w->jobs[w->jobs_len].nid = nid;
    w->jobs_len++;
    return true;
}

/* Map a source object number to a destination id (0 = must be written as null). */
static int wdoc_map_ref(writer_doc *w, int snum) {
    if (!w->src || snum <= 0 || (size_t)snum >= w->ref_map_cap) return 0;
    if (w->drop && w->drop[snum]) return 0;
    int m = w->ref_map[snum];
    if (m > 0) return m;
    if (m < 0) {
        /* Self-reference from inside a stream whose dedup copy is in progress: reserve its id now */
        int nid = wdoc_alloc(w);
        if (nid < 0) return 0;
        w->ref_map[snum] = nid;
        return nid;
    }
    pdf_obj *res = doc_get_object(w->src, snum, 0);
    if (!res) return 0;
    if (res->type == OBJ_DICT) {
        const char *t = dict_get_name(res, "Type");
        if (t && (strcmp(t, "Pages") == 0 || strcmp(t, "Catalog") == 0)) return 0;
    }

    if (w->enable_dedup && res->type == OBJ_STREAM && res->v.stm.len >= 64 && w->inline_depth < 64) {
        w->ref_map[snum] = -1;
        w->inline_depth++;
        pdf_obj *copied = wdoc_copy_value(w, res, 0);
        w->inline_depth--;
        int reserved = w->ref_map[snum];
        if (reserved > 0) { /* stream referenced itself: keep the reserved id, skip dedup */
            w->objs[reserved] = copied;
            return reserved;
        }
        uint8_t h[32];
        bool have_hash = copied && copied->type == OBJ_STREAM && hash_copied_stream(copied, h);
        if (have_hash) {
            int existing = wdoc_dedup_lookup(w, h);
            if (existing > 0) {
                w->ref_map[snum] = existing;
                w->dedup_hits++;
                return existing;
            }
        }
        int nid = wdoc_alloc(w);
        if (nid < 0) { w->ref_map[snum] = 0; return 0; }
        w->ref_map[snum] = nid;
        w->objs[nid] = copied;
        if (have_hash) wdoc_dedup_insert(w, h, nid);
        return nid;
    }

    int nid = wdoc_alloc(w);
    if (nid < 0) return 0;
    w->ref_map[snum] = nid;
    if (!wdoc_push_job(w, snum, nid)) w->oom = true;
    return nid;
}

static void wdoc_drain_jobs(writer_doc *w) {
    while (w->jobs_len > 0 && !w->oom) {
        copy_job j = w->jobs[--w->jobs_len];
        pdf_obj *res = doc_get_object(w->src, j.snum, 0);
        pdf_obj *c = res ? wdoc_copy_value(w, res, 0) : obj_null(&w->arena);
        w->objs[j.nid] = c; /* separate statement: wdoc_copy_value may realloc w->objs */
    }
}

/* Arrays that list objects (Kids, Annots, Fields, CO): drop entries that became null */
static pdf_obj *array_without_nulls(pdf_obj *arr) {
    if (!arr || arr->type != OBJ_ARRAY) return arr;
    size_t k = 0;
    for (size_t i = 0; i < arr->v.arr.len; i++) {
        pdf_obj *it = arr->v.arr.items[i];
        if (it && it->type != OBJ_NULL) arr->v.arr.items[k++] = it;
    }
    arr->v.arr.len = k;
    return arr;
}

static bool is_object_list_key(const char *k) {
    return strcmp(k, "Kids") == 0 || strcmp(k, "Annots") == 0 ||
           strcmp(k, "Fields") == 0 || strcmp(k, "CO") == 0;
}

/* Copy one dictionary entry value, applying named-destination conversion and null filtering. */
static pdf_obj *wdoc_copy_entry(writer_doc *w, const char *k, const pdf_obj *v, bool in_goto, int depth) {
    pdf_obj *cv = NULL;
    if (w->convert_named_dests && (strcmp(k, "Dest") == 0 || (in_goto && strcmp(k, "D") == 0))) {
        pdf_obj *rv = doc_resolve(w->src, (pdf_obj *)v, 0);
        if (rv && (rv->type == OBJ_NAME || rv->type == OBJ_STRING)) {
            pdf_obj *explicit_dest = resolve_named_dest(w->src, rv);
            cv = explicit_dest ? wdoc_copy_value(w, explicit_dest, depth + 1) : obj_null(&w->arena);
        }
    }
    if (!cv) cv = wdoc_copy_value(w, v, depth + 1);
    if (is_object_list_key(k)) cv = array_without_nulls(cv);
    return cv;
}

static pdf_obj *wdoc_copy_value(writer_doc *w, const pdf_obj *o, int depth) {
    if (!o || depth > 256) return obj_null(&w->arena);
    switch (o->type) {
        case OBJ_NULL: return obj_null(&w->arena);
        case OBJ_BOOL: return obj_bool(&w->arena, o->v.b);
        case OBJ_INT:  return obj_int(&w->arena, o->v.i);
        case OBJ_REAL: return obj_real(&w->arena, o->v.str, strlen(o->v.str));
        case OBJ_NAME: return obj_name_c(&w->arena, o->v.str);
        case OBJ_STRING: return obj_string(&w->arena, o->v.s.data, o->v.s.len, o->v.s.is_hex);
        case OBJ_REF: {
            int id = wdoc_map_ref(w, o->v.ref.num);
            return id > 0 ? obj_ref(&w->arena, id, 0) : obj_null(&w->arena);
        }
        case OBJ_ARRAY: {
            pdf_obj *na = obj_array(&w->arena);
            if (!na) { w->oom = true; return NULL; }
            for (size_t i = 0; i < o->v.arr.len; i++) {
                if (!arr_push(&w->arena, na, wdoc_copy_value(w, o->v.arr.items[i], depth + 1))) w->oom = true;
            }
            return na;
        }
        case OBJ_DICT: {
            if (w->sanitize_active && is_dangerous_action_dict(o)) {
                w->sanitized_items++;
                return obj_dict(&w->arena);
            }
            pdf_obj *nd = obj_dict(&w->arena);
            if (!nd) { w->oom = true; return NULL; }
            const char *s_name = dict_get_name(o, "S");
            bool in_goto = s_name && strcmp(s_name, "GoTo") == 0;
            for (size_t i = 0; i < o->v.dict.len; i++) {
                const char *k = o->v.dict.items[i].key;
                if (should_strip_key(w, k)) continue;
                pdf_obj *cv = wdoc_copy_entry(w, k, o->v.dict.items[i].val, in_goto, depth);
                if (!dict_set(&w->arena, nd, k, cv)) w->oom = true;
            }
            return nd;
        }
        case OBJ_STREAM: {
            pdf_obj *nd = obj_dict(&w->arena);
            if (!nd) { w->oom = true; return NULL; }
            if (o->v.stm.dict && o->v.stm.dict->type == OBJ_DICT) {
                for (size_t i = 0; i < o->v.stm.dict->v.dict.len; i++) {
                    const char *k = o->v.stm.dict->v.dict.items[i].key;
                    if (strcmp(k, "Length") == 0) continue;
                    if (should_strip_key(w, k)) continue;
                    pdf_obj *cv = wdoc_copy_entry(w, k, o->v.stm.dict->v.dict.items[i].val, false, depth);
                    if (!dict_set(&w->arena, nd, k, cv)) w->oom = true;
                }
            }
            pdf_obj *ns = (pdf_obj *)arena_calloc(&w->arena, sizeof(pdf_obj));
            if (!ns) { w->oom = true; return NULL; }
            ns->type = OBJ_STREAM;
            ns->v.stm.dict = nd;
            ns->v.stm.data = arena_memdup(&w->arena, o->v.stm.data, o->v.stm.len);
            if (!ns->v.stm.data) w->oom = true;
            ns->v.stm.len = o->v.stm.len;
            dict_set(&w->arena, nd, "Length", obj_int(&w->arena, (int64_t)o->v.stm.len));
            return ns;
        }
    }
    return obj_null(&w->arena);
}

static bool wdoc_serialize(writer_doc *w, const char *version, int root_id,
                           int encrypt_id, int info_id, const uint8_t id16[16],
                           uint8_t **out_bytes, size_t *out_len) {
    bytebuf bb = {0};
    char hdr[32];
    snprintf(hdr, sizeof(hdr), "%%PDF-%s\n", version);
    bb_puts(&bb, hdr);
    const uint8_t bin_comment[6] = { '%', 0xe2, 0xe3, 0xcf, 0xd3, '\n' };
    bb_append(&bb, bin_comment, sizeof(bin_comment));

    int max_id = w->next_id - 1;
    size_t *offs = (size_t *)calloc((size_t)(max_id + 1), sizeof(size_t));
    if (!offs) { free(bb.data); return false; }

    for (int id = 1; id <= max_id; id++) {
        if (!w->objs[id]) continue;
        offs[id] = bb.len;
        char oh[32];
        snprintf(oh, sizeof(oh), "%d 0 obj\n", id);
        bb_puts(&bb, oh);
        write_pdf_obj(&bb, w->objs[id]);
        bb_puts(&bb, "\nendobj\n");
    }

    size_t xref_off = bb.len;
    char xh[64];
    snprintf(xh, sizeof(xh), "xref\n0 %d\n0000000000 65535 f \n", max_id + 1);
    bb_puts(&bb, xh);
    for (int id = 1; id <= max_id; id++) {
        if (w->objs[id]) {
            char row[32];
            snprintf(row, sizeof(row), "%010zu 00000 n \n", offs[id]);
            bb_puts(&bb, row);
        } else {
            bb_puts(&bb, "0000000000 65535 f \n");
        }
    }
    free(offs);

    pdf_obj *tr = obj_dict(&w->arena);
    if (!tr) { free(bb.data); return false; }
    dict_set(&w->arena, tr, "Size", obj_int(&w->arena, max_id + 1));
    dict_set(&w->arena, tr, "Root", obj_ref(&w->arena, root_id, 0));
    if (encrypt_id > 0) dict_set(&w->arena, tr, "Encrypt", obj_ref(&w->arena, encrypt_id, 0));
    if (info_id > 0) dict_set(&w->arena, tr, "Info", obj_ref(&w->arena, info_id, 0));
    if (id16) {
        pdf_obj *id_arr = obj_array(&w->arena);
        arr_push(&w->arena, id_arr, obj_string(&w->arena, id16, 16, true));
        arr_push(&w->arena, id_arr, obj_string(&w->arena, id16, 16, true));
        dict_set(&w->arena, tr, "ID", id_arr);
    }

    bb_puts(&bb, "trailer\n");
    write_pdf_obj(&bb, tr);
    char tail[64];
    snprintf(tail, sizeof(tail), "\nstartxref\n%zu\n%%%%EOF\n", xref_off);
    bb_puts(&bb, tail);

    if (bb.oom || !bb.data) { free(bb.data); return false; }
    *out_bytes = bb.data;
    *out_len = bb.len;
    return true;
}

/* Drop unreachable objects (from /Root and /Info) before writing: removes orphaned old content,
   e.g. page streams replaced by redaction or leftovers of earlier incremental saves. */
static bool wdoc_collect_garbage(writer_doc *w, int root_id, int info_id) {
    int n = w->next_id;
    if (n <= 1) return true;
    uint8_t *mark = (uint8_t *)calloc((size_t)n, 1);
    size_t id_cap = 1024, id_len = 0;
    int *ids = (int *)malloc(id_cap * sizeof(int));
    size_t ob_cap = 1024, ob_len = 0;
    const pdf_obj **obs = (const pdf_obj **)malloc(ob_cap * sizeof(pdf_obj *));
    if (!mark || !ids || !obs) { free(mark); free(ids); free(obs); return false; }
    ids[id_len++] = root_id;
    if (info_id > 0) ids[id_len++] = info_id;
    bool ok = true;
    while (id_len > 0 && ok) {
        int id = ids[--id_len];
        if (id <= 0 || id >= n || mark[id] || !w->objs[id]) continue;
        mark[id] = 1;
        ob_len = 0;
        obs[ob_len++] = w->objs[id];
        while (ob_len > 0 && ok) {
            const pdf_obj *o = obs[--ob_len];
            if (!o) continue;
            if (o->type == OBJ_REF) {
                if (id_len == id_cap) {
                    int *ni = (int *)realloc(ids, id_cap * 2 * sizeof(int));
                    if (!ni) { ok = false; break; }
                    ids = ni; id_cap *= 2;
                }
                ids[id_len++] = o->v.ref.num;
                continue;
            }
            size_t cnt = 0;
            if (o->type == OBJ_ARRAY) cnt = o->v.arr.len;
            else if (o->type == OBJ_DICT) cnt = o->v.dict.len;
            else if (o->type == OBJ_STREAM) cnt = 1;
            if (cnt == 0) continue;
            if (ob_len + cnt > ob_cap) {
                size_t ncap = ob_cap;
                while (ob_len + cnt > ncap) ncap *= 2;
                const pdf_obj **no = (const pdf_obj **)realloc((void *)obs, ncap * sizeof(pdf_obj *));
                if (!no) { ok = false; break; }
                obs = no; ob_cap = ncap;
            }
            if (o->type == OBJ_ARRAY) {
                for (size_t i = 0; i < cnt; i++) obs[ob_len++] = o->v.arr.items[i];
            } else if (o->type == OBJ_DICT) {
                for (size_t i = 0; i < cnt; i++) obs[ob_len++] = o->v.dict.items[i].val;
            } else {
                obs[ob_len++] = o->v.stm.dict;
            }
        }
    }
    if (ok) {
        for (int id = 1; id < n; id++) {
            if (!mark[id]) w->objs[id] = NULL;
        }
    }
    free(mark);
    free(ids);
    free((void *)obs);
    return ok;
}

/* ============================================================
   Public API: Combine + Page Ranges + Bookmarks + Dedup + R=6 Encrypt
   ============================================================ */
typedef struct {
    char title[160];
    int first_page_id;
    int item_id;        /* pre-allocated per-file bookmark id (merge mode) */
    int child_first;    /* kept original outline items nested under the per-file bookmark */
    int child_last;
    int child_count;
} bookmark_spec;

/* Truncate a UTF-8 string so it never ends in the middle of a multi-byte sequence */
static void utf8_trim_partial(char *s) {
    size_t n = strlen(s);
    if (n == 0) return;
    size_t j = n - 1;
    while (j > 0 && ((unsigned char)s[j] & 0xC0) == 0x80) j--;
    unsigned char c = (unsigned char)s[j];
    size_t need = c < 0x80 ? 1 : ((c & 0xE0) == 0xC0 ? 2 : ((c & 0xF0) == 0xE0 ? 3 : ((c & 0xF8) == 0xF0 ? 4 : 1)));
    if (n - j < need) s[j] = '\0';
}

/* PDF text string from UTF-8: plain bytes when ASCII, otherwise UTF-16BE with BOM (PDF 1.x and 2.0) */
static pdf_obj *obj_text_utf8(pv_arena *a, const char *s) {
    size_t n = strlen(s);
    bool ascii = true;
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)s[i] >= 0x80) { ascii = false; break; }
    }
    if (ascii) return obj_string(a, (const uint8_t *)s, n, false);

    uint8_t *buf = (uint8_t *)malloc(2 + n * 4);
    if (!buf) return obj_string(a, (const uint8_t *)s, n, false);
    size_t k = 0;
    buf[k++] = 0xFE;
    buf[k++] = 0xFF;
    size_t i = 0;
    while (i < n) {
        const unsigned char *u = (const unsigned char *)s + i;
        uint32_t cp = 0xFFFD;
        size_t len = 1;
        if (u[0] < 0x80) {
            cp = u[0];
        } else if ((u[0] & 0xE0) == 0xC0 && i + 1 < n && (u[1] & 0xC0) == 0x80) {
            uint32_t v = ((uint32_t)(u[0] & 0x1F) << 6) | (u[1] & 0x3F);
            if (v >= 0x80) { cp = v; len = 2; }
        } else if ((u[0] & 0xF0) == 0xE0 && i + 2 < n && (u[1] & 0xC0) == 0x80 && (u[2] & 0xC0) == 0x80) {
            uint32_t v = ((uint32_t)(u[0] & 0x0F) << 12) | ((uint32_t)(u[1] & 0x3F) << 6) | (u[2] & 0x3F);
            if (v >= 0x800 && (v < 0xD800 || v > 0xDFFF)) { cp = v; len = 3; }
        } else if ((u[0] & 0xF8) == 0xF0 && i + 3 < n && (u[1] & 0xC0) == 0x80 &&
                   (u[2] & 0xC0) == 0x80 && (u[3] & 0xC0) == 0x80) {
            uint32_t v = ((uint32_t)(u[0] & 0x07) << 18) | ((uint32_t)(u[1] & 0x3F) << 12) |
                         ((uint32_t)(u[2] & 0x3F) << 6) | (u[3] & 0x3F);
            if (v >= 0x10000 && v <= 0x10FFFF) { cp = v; len = 4; }
        }
        if (cp >= 0x10000) {
            uint32_t c2 = cp - 0x10000;
            uint16_t hi = (uint16_t)(0xD800 | (c2 >> 10));
            uint16_t lo = (uint16_t)(0xDC00 | (c2 & 0x3FF));
            buf[k++] = (uint8_t)(hi >> 8); buf[k++] = (uint8_t)hi;
            buf[k++] = (uint8_t)(lo >> 8); buf[k++] = (uint8_t)lo;
        } else {
            buf[k++] = (uint8_t)(cp >> 8);
            buf[k++] = (uint8_t)cp;
        }
        i += len;
    }
    pdf_obj *o = obj_string(a, buf, k, true);
    free(buf);
    return o;
}

/* --- Drop set for page extraction: removed pages, annotations only on removed pages,
       and form fields with no widget left on a kept page (prevents leaking hidden content). --- */
static bool field_node_kept(parsed_pdf *doc, int num, const uint8_t *kept_annot, uint8_t *memo, int depth) {
    if (num <= 0 || (size_t)num >= doc->xref_cap) return false;
    if (memo[num] == 2) return true;
    if (memo[num] == 1 || memo[num] == 3) return false;
    if (depth > 64) return false;
    memo[num] = 1;
    bool kept = kept_annot[num] != 0;
    pdf_obj *node = doc_get_object(doc, num, 0);
    if (node && node->type == OBJ_DICT) {
        pdf_obj *kids = doc_resolve(doc, dict_get(node, "Kids"), 0);
        if (kids && kids->type == OBJ_ARRAY) {
            for (size_t i = 0; i < kids->v.arr.len; i++) {
                pdf_obj *kid = kids->v.arr.items[i];
                if (kid && kid->type == OBJ_REF && field_node_kept(doc, kid->v.ref.num, kept_annot, memo, depth + 1))
                    kept = true;
            }
        }
    }
    memo[num] = kept ? 2 : 3;
    return kept;
}

static uint8_t *build_drop_set(parsed_pdf *doc, pdf_obj *root, const page_list *pl,
                               const int *sel_idx, size_t sel_cnt) {
    size_t cap = doc->xref_cap ? doc->xref_cap : 1;
    uint8_t *drop = (uint8_t *)calloc(cap, 1);
    uint8_t *sel = (uint8_t *)calloc(cap, 1);
    uint8_t *kept_annot = (uint8_t *)calloc(cap, 1);
    uint8_t *memo = (uint8_t *)calloc(cap, 1);
    if (!drop || !sel || !kept_annot || !memo) {
        free(drop); free(sel); free(kept_annot); free(memo);
        return NULL;
    }
    for (size_t si = 0; si < sel_cnt; si++) {
        int n = pl->items[sel_idx[si]].ref_num;
        if (n > 0 && (size_t)n < cap) sel[n] = 1;
    }
    /* pass 1: annotations on kept pages */
    for (size_t i = 0; i < pl->len; i++) {
        int n = pl->items[i].ref_num;
        if (n <= 0 || (size_t)n >= cap || !sel[n]) continue;
        pdf_obj *annots = doc_resolve(doc, dict_get(pl->items[i].dict, "Annots"), 0);
        if (!annots || annots->type != OBJ_ARRAY) continue;
        for (size_t k = 0; k < annots->v.arr.len; k++) {
            pdf_obj *a = annots->v.arr.items[k];
            if (a && a->type == OBJ_REF && a->v.ref.num > 0 && (size_t)a->v.ref.num < cap) kept_annot[a->v.ref.num] = 1;
        }
    }
    /* pass 2: removed pages and annotations that live only on removed pages */
    for (size_t i = 0; i < pl->len; i++) {
        int n = pl->items[i].ref_num;
        if (n <= 0 || (size_t)n >= cap || sel[n]) continue;
        drop[n] = 1;
        pdf_obj *annots = doc_resolve(doc, dict_get(pl->items[i].dict, "Annots"), 0);
        if (!annots || annots->type != OBJ_ARRAY) continue;
        for (size_t k = 0; k < annots->v.arr.len; k++) {
            pdf_obj *a = annots->v.arr.items[k];
            if (a && a->type == OBJ_REF && a->v.ref.num > 0 && (size_t)a->v.ref.num < cap &&
                !kept_annot[a->v.ref.num])
                drop[a->v.ref.num] = 1;
        }
    }
    /* pass 3: form fields without a widget on a kept page */
    pdf_obj *acro = doc_resolve(doc, dict_get(root, "AcroForm"), 0);
    pdf_obj *fields = (acro && acro->type == OBJ_DICT) ? doc_resolve(doc, dict_get(acro, "Fields"), 0) : NULL;
    if (fields && fields->type == OBJ_ARRAY) {
        for (size_t k = 0; k < fields->v.arr.len; k++) {
            pdf_obj *f = fields->v.arr.items[k];
            if (f && f->type == OBJ_REF) (void)field_node_kept(doc, f->v.ref.num, kept_annot, memo, 0);
        }
        for (size_t n = 1; n < cap; n++) {
            if (memo[n] == 3 && !kept_annot[n]) drop[n] = 1;
        }
    }
    free(sel);
    free(kept_annot);
    free(memo);
    return drop;
}

/* --- Merge-mode helpers: AcroForm, optional-content (layers), outlines --- */
typedef struct {
    pdf_obj *fields;
    pdf_obj *dr_fonts;
    pdf_obj *da;
    pdf_obj *co;
    bool need_appearances;
    int64_t sig_flags;
    pdf_obj *ocgs;
    pdf_obj *oc_off;
    pdf_obj *oc_order;
    pdf_obj *oc_rbgroups;
    pdf_obj *oc_locked;
    bool oc_order_used;
    pdf_obj *lang;
} merge_state;

static void merge_acroform(writer_doc *w, pdf_obj *acro_raw, merge_state *ms) {
    pdf_obj *acro = doc_resolve(w->src, acro_raw, 0);
    if (!acro || acro->type != OBJ_DICT) return;
    pdf_obj *fields = doc_resolve(w->src, dict_get(acro, "Fields"), 0);
    if (fields && fields->type == OBJ_ARRAY) {
        for (size_t i = 0; i < fields->v.arr.len; i++) {
            pdf_obj *f = fields->v.arr.items[i];
            if (f && f->type == OBJ_REF) {
                int id = wdoc_map_ref(w, f->v.ref.num);
                if (id > 0) arr_push(&w->arena, ms->fields, obj_ref(&w->arena, id, 0));
            } else if (f && f->type == OBJ_DICT) {
                arr_push(&w->arena, ms->fields, wdoc_copy_value(w, f, 0));
            }
        }
    }
    pdf_obj *dr = doc_resolve(w->src, dict_get(acro, "DR"), 0);
    pdf_obj *fonts = (dr && dr->type == OBJ_DICT) ? doc_resolve(w->src, dict_get(dr, "Font"), 0) : NULL;
    if (fonts && fonts->type == OBJ_DICT) {
        for (size_t i = 0; i < fonts->v.dict.len; i++) {
            const char *k = fonts->v.dict.items[i].key;
            if (!dict_get(ms->dr_fonts, k)) dict_set(&w->arena, ms->dr_fonts, k, wdoc_copy_value(w, fonts->v.dict.items[i].val, 0));
        }
    }
    if (!ms->da) {
        pdf_obj *da = dict_get(acro, "DA");
        if (da) ms->da = wdoc_copy_value(w, da, 0);
    }
    pdf_obj *na = dict_get(acro, "NeedAppearances");
    if (na && na->type == OBJ_BOOL && na->v.b) ms->need_appearances = true;
    int64_t sf = 0;
    if (dict_get_int(acro, "SigFlags", &sf)) ms->sig_flags |= sf;
    pdf_obj *co = doc_resolve(w->src, dict_get(acro, "CO"), 0);
    if (co && co->type == OBJ_ARRAY) {
        for (size_t i = 0; i < co->v.arr.len; i++) {
            pdf_obj *c = co->v.arr.items[i];
            if (c && c->type == OBJ_REF && c->v.ref.num > 0 && (size_t)c->v.ref.num < w->ref_map_cap &&
                w->ref_map[c->v.ref.num] > 0)
                arr_push(&w->arena, ms->co, obj_ref(&w->arena, w->ref_map[c->v.ref.num], 0));
        }
    }
}

static int map_ocg(writer_doc *w, const pdf_obj *ref, bool allow_new) {
    if (!ref || ref->type != OBJ_REF) return 0;
    int snum = ref->v.ref.num;
    if (snum <= 0 || (size_t)snum >= w->ref_map_cap) return 0;
    if (!allow_new) return w->ref_map[snum] > 0 ? w->ref_map[snum] : 0;
    return wdoc_map_ref(w, snum);
}

static bool array_has_ref(const pdf_obj *arr, int num) {
    if (!arr || arr->type != OBJ_ARRAY) return false;
    for (size_t i = 0; i < arr->v.arr.len; i++) {
        const pdf_obj *it = arr->v.arr.items[i];
        if (it && it->type == OBJ_REF && it->v.ref.num == num) return true;
    }
    return false;
}

/* /Order-style trees: nested arrays of OCG refs and label strings */
static pdf_obj *copy_ocg_tree(writer_doc *w, pdf_obj *arr_raw, bool allow_new, int depth) {
    pdf_obj *na = obj_array(&w->arena);
    pdf_obj *arr = doc_resolve(w->src, arr_raw, 0);
    if (!na || !arr || arr->type != OBJ_ARRAY || depth > 16) return na;
    for (size_t i = 0; i < arr->v.arr.len; i++) {
        pdf_obj *it = arr->v.arr.items[i];
        if (!it) continue;
        pdf_obj *rit = (it->type == OBJ_REF) ? doc_resolve(w->src, it, 0) : it;
        if (it->type == OBJ_REF && rit && rit->type == OBJ_DICT) {
            int id = map_ocg(w, it, allow_new);
            if (id > 0) arr_push(&w->arena, na, obj_ref(&w->arena, id, 0));
        } else if (rit && rit->type == OBJ_ARRAY) {
            pdf_obj *sub = copy_ocg_tree(w, rit, allow_new, depth + 1);
            if (sub && sub->v.arr.len > 0) arr_push(&w->arena, na, sub);
        } else if (rit && rit->type == OBJ_STRING) {
            arr_push(&w->arena, na, obj_string(&w->arena, rit->v.s.data, rit->v.s.len, rit->v.s.is_hex));
        }
    }
    return na;
}

static void merge_ocproperties(writer_doc *w, pdf_obj *ocp_raw, bool allow_new, merge_state *ms) {
    pdf_obj *ocp = doc_resolve(w->src, ocp_raw, 0);
    if (!ocp || ocp->type != OBJ_DICT) return;
    pdf_obj *ocgs = doc_resolve(w->src, dict_get(ocp, "OCGs"), 0);
    pdf_obj *d = doc_resolve(w->src, dict_get(ocp, "D"), 0);
    if (d && d->type != OBJ_DICT) d = NULL;
    const char *base = d ? dict_get_name(d, "BaseState") : NULL;
    bool base_off = base && strcmp(base, "OFF") == 0;
    pdf_obj *on = d ? doc_resolve(w->src, dict_get(d, "ON"), 0) : NULL;
    pdf_obj *off = d ? doc_resolve(w->src, dict_get(d, "OFF"), 0) : NULL;
    if (ocgs && ocgs->type == OBJ_ARRAY) {
        for (size_t i = 0; i < ocgs->v.arr.len; i++) {
            pdf_obj *g = ocgs->v.arr.items[i];
            int id = map_ocg(w, g, allow_new);
            if (id <= 0) continue;
            arr_push(&w->arena, ms->ocgs, obj_ref(&w->arena, id, 0));
            bool is_off = base_off ? !array_has_ref(on, g->v.ref.num) : array_has_ref(off, g->v.ref.num);
            if (is_off) arr_push(&w->arena, ms->oc_off, obj_ref(&w->arena, id, 0));
        }
    }
    if (!d) return;
    if (dict_get(d, "Order")) {
        pdf_obj *ord = copy_ocg_tree(w, dict_get(d, "Order"), allow_new, 0);
        for (size_t i = 0; ord && i < ord->v.arr.len; i++) arr_push(&w->arena, ms->oc_order, ord->v.arr.items[i]);
        ms->oc_order_used = true;
    }
    pdf_obj *rb = doc_resolve(w->src, dict_get(d, "RBGroups"), 0);
    if (rb && rb->type == OBJ_ARRAY) {
        for (size_t i = 0; i < rb->v.arr.len; i++) {
            pdf_obj *grp = copy_ocg_tree(w, rb->v.arr.items[i], allow_new, 1);
            if (grp && grp->v.arr.len > 0) arr_push(&w->arena, ms->oc_rbgroups, grp);
        }
    }
    pdf_obj *locked = doc_resolve(w->src, dict_get(d, "Locked"), 0);
    if (locked && locked->type == OBJ_ARRAY) {
        for (size_t i = 0; i < locked->v.arr.len; i++) {
            int id = map_ocg(w, locked->v.arr.items[i], allow_new);
            if (id > 0) arr_push(&w->arena, ms->oc_locked, obj_ref(&w->arena, id, 0));
        }
    }
}

typedef struct { int first; int last; int count; } outline_span;

/* -1 = not an internal jump (keep), 0 = unknown target (keep), >0 = source page object number */
static int outline_target_page(writer_doc *w, const pdf_obj *item) {
    pdf_obj *dest = doc_resolve(w->src, dict_get(item, "Dest"), 0);
    if (!dest) {
        pdf_obj *a = doc_resolve(w->src, dict_get(item, "A"), 0);
        if (!a || a->type != OBJ_DICT) return -1;
        const char *s = dict_get_name(a, "S");
        if (!s || strcmp(s, "GoTo") != 0) return -1;
        dest = doc_resolve(w->src, dict_get(a, "D"), 0);
    }
    if (dest && (dest->type == OBJ_NAME || dest->type == OBJ_STRING)) dest = resolve_named_dest(w->src, dest);
    if (dest && dest->type == OBJ_DICT) dest = doc_resolve(w->src, dict_get(dest, "D"), 0);
    if (!dest || dest->type != OBJ_ARRAY || dest->v.arr.len == 0) return 0;
    pdf_obj *pg = dest->v.arr.items[0];
    return (pg && pg->type == OBJ_REF) ? pg->v.ref.num : 0;
}

/* Copy the kept part of a source outline chain as new items under parent_id */
static outline_span copy_outline_chain(writer_doc *w, pdf_obj *first_ref, int parent_id,
                                       uint8_t *visited, int depth) {
    outline_span span = {0, 0, 0};
    int prev_id = 0;
    pdf_obj *cur = first_ref;
    int guard = 0;
    while (cur && cur->type == OBJ_REF && guard++ < 100000 && !w->oom) {
        int snum = cur->v.ref.num;
        if (snum <= 0 || (size_t)snum >= w->ref_map_cap || visited[snum]) break;
        visited[snum] = 1;
        pdf_obj *item = doc_get_object(w->src, snum, 0);
        if (!item || item->type != OBJ_DICT) break;
        pdf_obj *next = dict_get(item, "Next");

        int tpage = outline_target_page(w, item);
        bool target_kept = tpage <= 0 ||
                           ((size_t)tpage < w->ref_map_cap && w->ref_map[tpage] > 0 && !(w->drop && w->drop[tpage]));
        int nid = wdoc_alloc(w);
        if (nid < 0) break;
        outline_span ch = {0, 0, 0};
        pdf_obj *first_child = dict_get(item, "First");
        if (first_child && depth < 32) ch = copy_outline_chain(w, first_child, nid, visited, depth + 1);
        if (!target_kept && ch.count == 0) { cur = next; continue; } /* reserved id stays a free entry */

        pdf_obj *nd = obj_dict(&w->arena);
        for (size_t i = 0; i < item->v.dict.len; i++) {
            const char *k = item->v.dict.items[i].key;
            if (strcmp(k, "First") == 0 || strcmp(k, "Last") == 0 || strcmp(k, "Next") == 0 ||
                strcmp(k, "Prev") == 0 || strcmp(k, "Parent") == 0 || strcmp(k, "Count") == 0)
                continue;
            if (!target_kept && (strcmp(k, "Dest") == 0 || strcmp(k, "A") == 0)) continue;
            if (should_strip_key(w, k)) continue;
            dict_set(&w->arena, nd, k, wdoc_copy_entry(w, k, item->v.dict.items[i].val, false, 0));
        }
        dict_set(&w->arena, nd, "Parent", obj_ref(&w->arena, parent_id, 0));
        if (ch.count > 0) {
            int64_t src_count = 0;
            dict_get_int(item, "Count", &src_count);
            dict_set(&w->arena, nd, "First", obj_ref(&w->arena, ch.first, 0));
            dict_set(&w->arena, nd, "Last", obj_ref(&w->arena, ch.last, 0));
            dict_set(&w->arena, nd, "Count", obj_int(&w->arena, src_count < 0 ? -(int64_t)ch.count : (int64_t)ch.count));
        }
        if (prev_id > 0) {
            dict_set(&w->arena, w->objs[prev_id], "Next", obj_ref(&w->arena, nid, 0));
            dict_set(&w->arena, nd, "Prev", obj_ref(&w->arena, prev_id, 0));
        }
        w->objs[nid] = nd;
        if (!span.first) span.first = nid;
        span.last = nid;
        span.count++;
        prev_id = nid;
        cur = next;
    }
    return span;
}

/* Append a chain of sibling outline items to a parent's child list */
static void outline_append(writer_doc *w, int *first, int *last, int *count, outline_span s) {
    if (s.count <= 0) return;
    if (*last > 0) {
        dict_set(&w->arena, w->objs[*last], "Next", obj_ref(&w->arena, s.first, 0));
        dict_set(&w->arena, w->objs[s.first], "Prev", obj_ref(&w->arena, *last, 0));
    } else {
        *first = s.first;
    }
    *last = s.last;
    *count += s.count;
}

static bool catalog_key_skipped(const char *k) {
    static const char *const deny[] = { "Type", "Pages", "Version", "Perms", "Legal", "DSS", NULL };
    for (int i = 0; deny[i]; i++) {
        if (strcmp(k, deny[i]) == 0) return true;
    }
    return false;
}

bool pv_combine_and_encrypt(const pv_pdf_input *inputs, size_t count,
                            const pv_protect_opts *opts,
                            pv_combine_result *out,
                            char *err_buf, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    if (!inputs || count == 0) { set_err(err_buf, err_cap, "At least one PDF file is required."); return false; }

    bool has_pw = (opts && opts->user_password && opts->user_password[0] != '\0');
    if (!has_pw && (!opts || !opts->allow_unencrypted)) {
        set_err(err_buf, err_cap, "An Open Password is required.");
        return false;
    }

    writer_doc wdoc;
    wdoc_init(&wdoc, opts ? opts->deduplicate_streams : true);
    wdoc.strip_metadata = opts ? opts->strip_metadata : false;
    wdoc.sanitize_active = opts ? opts->sanitize_active_content : false;

    int catalog_id = wdoc_alloc(&wdoc);
    int pages_root_id = wdoc_alloc(&wdoc);
    int outlines_id = wdoc_alloc(&wdoc);
    pdf_obj *kids = obj_array(&wdoc.arena);
    pdf_obj *cat_dict = obj_dict(&wdoc.arena);
    pdf_obj *info_copy = NULL;

    merge_state ms;
    memset(&ms, 0, sizeof(ms));
    ms.fields = obj_array(&wdoc.arena);
    ms.dr_fonts = obj_dict(&wdoc.arena);
    ms.co = obj_array(&wdoc.arena);
    ms.ocgs = obj_array(&wdoc.arena);
    ms.oc_off = obj_array(&wdoc.arena);
    ms.oc_order = obj_array(&wdoc.arena);
    ms.oc_rbgroups = obj_array(&wdoc.arena);
    ms.oc_locked = obj_array(&wdoc.arena);

    bool per_file_bookmarks = opts && opts->add_bookmarks && count >= 2;
    int top_first = 0, top_last = 0, top_count = 0;
    bool merge_mode_used = false;

    bookmark_spec *bms = (bookmark_spec *)calloc(count, sizeof(bookmark_spec));
    if (!kids || !cat_dict || !bms || catalog_id < 0 || pages_root_id < 0 || outlines_id < 0 ||
        !ms.fields || !ms.dr_fonts || !ms.co || !ms.ocgs || !ms.oc_off ||
        !ms.oc_order || !ms.oc_rbgroups || !ms.oc_locked) {
        free(bms); wdoc_free(&wdoc);
        set_err(err_buf, err_cap, "Out of memory.");
        return false;
    }
    size_t bm_count = 0;

    for (size_t idx = 0; idx < count; idx++) {
        const pv_pdf_input *in = &inputs[idx];
        char label[160];
        snprintf(label, sizeof(label), "%s", (in->name && in->name[0]) ? in->name : "PDF");
        utf8_trim_partial(label);

        parsed_pdf doc;
        char local_err[256] = {0};
        if (!parse_pdf_doc(in->data, in->len, &doc, local_err, sizeof(local_err))) {
            set_errf(err_buf, err_cap, "Failed to read \"%s\": %s", label, local_err);
            free(bms); wdoc_free(&wdoc);
            return false;
        }

        if (dict_get(doc.trailer, "Encrypt")) {
            const char *pw = (in->password && in->password[0]) ? in->password : NULL;
            const char *alt = (in->password_alt && in->password_alt[0]) ? in->password_alt : NULL;
            /* When a keyfile-derived secret (alt) is present, try it first to avoid an unnecessary R=6 KDF pass.
               If neither password nor keyfile was provided, try empty user password (permissions-only PDFs). */
            bool unlocked = false;
            if (alt) unlocked = setup_doc_decryption(&doc, alt, NULL, local_err, sizeof(local_err));
            if (!unlocked && pw) unlocked = setup_doc_decryption(&doc, pw, NULL, local_err, sizeof(local_err));
            if (!unlocked && !pw && !alt) {
                unlocked = setup_doc_decryption(&doc, "", NULL, local_err, sizeof(local_err));
                if (!unlocked) {
                    set_errf(err_buf, err_cap, "\"%s\" is password-protected. Provide its unlock password.", label);
                    parsed_pdf_free(&doc); free(bms); wdoc_free(&wdoc);
                    return false;
                }
            }
            if (!unlocked) {
                set_errf(err_buf, err_cap, "Failed to unlock \"%s\": %s", label, local_err);
                parsed_pdf_free(&doc); free(bms); wdoc_free(&wdoc);
                return false;
            }
        }

        pdf_obj *root = doc_resolve(&doc, dict_get(doc.trailer, "Root"), 0);
        pdf_obj *pages_ref = (root && root->type == OBJ_DICT) ? dict_get(root, "Pages") : NULL;
        if (!pages_ref || pages_ref->type != OBJ_REF) {
            set_errf(err_buf, err_cap, "\"%s\" has a missing or invalid /Pages tree.", label);
            parsed_pdf_free(&doc); free(bms); wdoc_free(&wdoc);
            return false;
        }

        page_list plist = {0};
        uint8_t *vis = (uint8_t *)calloc(doc.xref_cap ? doc.xref_cap : 1, 1);
        if (!vis || !collect_pages(&doc, pages_ref->v.ref.num, NULL, NULL, NULL, NULL, &plist, vis, 0) || plist.len == 0) {
            set_errf(err_buf, err_cap, "\"%s\" contains 0 readable pages.", label);
            free(vis); free(plist.items); parsed_pdf_free(&doc); free(bms); wdoc_free(&wdoc);
            return false;
        }
        free(vis);

        int *sel_idx = NULL;
        size_t sel_cnt = 0;
        if (!parse_page_range(in->pages, (int)plist.len, &sel_idx, &sel_cnt, local_err, sizeof(local_err))) {
            set_errf(err_buf, err_cap, "\"%s\": %s", label, local_err);
            free(plist.items); parsed_pdf_free(&doc); free(bms); wdoc_free(&wdoc);
            return false;
        }

        /* Natural selection = every page once, in original order */
        bool natural = (sel_cnt == plist.len);
        for (size_t si = 0; natural && si < sel_cnt; si++) {
            if (sel_idx[si] != (int)si) natural = false;
        }
        /* Whole-document mode keeps the source catalog (forms, outlines, labels, tags, layers…) */
        bool whole_doc = (count == 1 && natural);

        size_t map_cap = doc.xref_cap ? doc.xref_cap : 1;
        int *ref_map = (int *)calloc(map_cap, sizeof(int));
        uint8_t *drop = natural ? NULL : build_drop_set(&doc, root, &plist, sel_idx, sel_cnt);
        int *pids = (int *)malloc(sel_cnt * sizeof(int));
        uint8_t *ol_visited = (uint8_t *)calloc(map_cap, 1);
        if (!ref_map || (!natural && !drop) || !pids || !ol_visited) {
            free(ref_map); free(drop); free(pids); free(ol_visited);
            free(sel_idx); free(plist.items); parsed_pdf_free(&doc); free(bms); wdoc_free(&wdoc);
            set_err(err_buf, err_cap, "Out of memory.");
            return false;
        }

        wdoc.src = &doc;
        wdoc.ref_map = ref_map;
        wdoc.ref_map_cap = map_cap;
        wdoc.drop = drop;
        wdoc.convert_named_dests = !whole_doc;

        /* Pre-register every selected page so links between kept pages resolve */
        for (size_t si = 0; si < sel_cnt; si++) {
            pids[si] = wdoc_alloc(&wdoc);
            if (pids[si] < 0) break;
            ref_map[plist.items[sel_idx[si]].ref_num] = pids[si];
        }
        int first_copied_page_id = sel_cnt > 0 ? pids[0] : 0;
        if (per_file_bookmarks) bms[bm_count].item_id = wdoc_alloc(&wdoc);

        for (size_t si = 0; si < sel_cnt && !wdoc.oom; si++) {
            page_node *pn = &plist.items[sel_idx[si]];
            pdf_obj *pdict = obj_dict(&wdoc.arena);
            for (size_t k = 0; k < pn->dict->v.dict.len; k++) {
                const char *key = pn->dict->v.dict.items[k].key;
                if (strcmp(key, "Parent") == 0) continue;
                if (!whole_doc && (strcmp(key, "B") == 0 || strcmp(key, "StructParents") == 0)) continue;
                if (should_strip_key(&wdoc, key)) continue;
                pdf_obj *cv = wdoc_copy_entry(&wdoc, key, pn->dict->v.dict.items[k].val, false, -1);
                dict_set(&wdoc.arena, pdict, key, cv);
            }
            if (!dict_get(pdict, "MediaBox") && pn->inh_mediabox)
                dict_set(&wdoc.arena, pdict, "MediaBox", wdoc_copy_value(&wdoc, pn->inh_mediabox, 0));
            if (!dict_get(pdict, "CropBox") && pn->inh_cropbox)
                dict_set(&wdoc.arena, pdict, "CropBox", wdoc_copy_value(&wdoc, pn->inh_cropbox, 0));
            if (!dict_get(pdict, "Resources") && pn->inh_resources)
                dict_set(&wdoc.arena, pdict, "Resources", wdoc_copy_value(&wdoc, pn->inh_resources, 0));
            if (!dict_get(pdict, "Rotate") && pn->inh_rotate)
                dict_set(&wdoc.arena, pdict, "Rotate", wdoc_copy_value(&wdoc, pn->inh_rotate, 0));

            dict_set(&wdoc.arena, pdict, "Type", obj_name_c(&wdoc.arena, "Page"));
            dict_set(&wdoc.arena, pdict, "Parent", obj_ref(&wdoc.arena, pages_root_id, 0));
            wdoc.objs[pids[si]] = pdict;
            arr_push(&wdoc.arena, kids, obj_ref(&wdoc.arena, pids[si], 0));
        }
        wdoc_drain_jobs(&wdoc);

        if (whole_doc) {
            /* Keep everything in the source catalog except structural / signature-only entries */
            for (size_t k = 0; root && k < root->v.dict.len; k++) {
                const char *key = root->v.dict.items[k].key;
                if (catalog_key_skipped(key) || should_strip_key(&wdoc, key)) continue;
                dict_set(&wdoc.arena, cat_dict, key, wdoc_copy_entry(&wdoc, key, root->v.dict.items[k].val, false, -1));
            }
        } else {
            merge_mode_used = true;
            merge_acroform(&wdoc, dict_get(root, "AcroForm"), &ms);
            wdoc_drain_jobs(&wdoc);
            /* Layers: only OCGs actually used by kept content when pages were removed */
            merge_ocproperties(&wdoc, dict_get(root, "OCProperties"), natural, &ms);
            if (!ms.lang) {
                pdf_obj *lang = doc_resolve(&doc, dict_get(root, "Lang"), 0);
                if (lang && lang->type == OBJ_STRING) ms.lang = wdoc_copy_value(&wdoc, lang, 0);
            }
            /* Original bookmarks (filtered to kept pages) */
            pdf_obj *ol = doc_resolve(&doc, dict_get(root, "Outlines"), 0);
            pdf_obj *ol_first = (ol && ol->type == OBJ_DICT) ? dict_get(ol, "First") : NULL;
            if (ol_first) {
                int parent = per_file_bookmarks && bms[bm_count].item_id > 0 ? bms[bm_count].item_id : outlines_id;
                outline_span s = copy_outline_chain(&wdoc, ol_first, parent, ol_visited, 0);
                if (per_file_bookmarks) {
                    bms[bm_count].child_first = s.first;
                    bms[bm_count].child_last = s.last;
                    bms[bm_count].child_count = s.count;
                } else {
                    outline_append(&wdoc, &top_first, &top_last, &top_count, s);
                }
            }
        }
        if (idx == 0 && opts && !opts->strip_metadata) {
            pdf_obj *info = doc_resolve(&doc, dict_get(doc.trailer, "Info"), 0);
            if (info && info->type == OBJ_DICT) info_copy = wdoc_copy_value(&wdoc, info, 0);
        }
        wdoc_drain_jobs(&wdoc);

        if (first_copied_page_id > 0) {
            snprintf(bms[bm_count].title, sizeof(bms[bm_count].title), "%s", label);
            size_t tl = strlen(bms[bm_count].title);
            if (tl > 4 && (strcmp(bms[bm_count].title + tl - 4, ".pdf") == 0 ||
                           strcmp(bms[bm_count].title + tl - 4, ".PDF") == 0)) {
                bms[bm_count].title[tl - 4] = '\0';
            }
            bms[bm_count].first_page_id = first_copied_page_id;
            bm_count++;
        }

        wdoc.src = NULL;
        wdoc.ref_map = NULL;
        wdoc.ref_map_cap = 0;
        wdoc.drop = NULL;
        free(ref_map);
        free(drop);
        free(pids);
        free(ol_visited);
        free(sel_idx);
        free(plist.items);
        parsed_pdf_free(&doc);

        if (wdoc.oom) {
            free(bms); wdoc_free(&wdoc);
            set_err(err_buf, err_cap, "Out of memory while copying PDF objects.");
            return false;
        }
    }

    pdf_obj *pages_dict = obj_dict(&wdoc.arena);
    dict_set(&wdoc.arena, pages_dict, "Type", obj_name_c(&wdoc.arena, "Pages"));
    dict_set(&wdoc.arena, pages_dict, "Kids", kids);
    dict_set(&wdoc.arena, pages_dict, "Count", obj_int(&wdoc.arena, (int64_t)kids->v.arr.len));
    wdoc.objs[pages_root_id] = pages_dict;

    dict_set(&wdoc.arena, cat_dict, "Type", obj_name_c(&wdoc.arena, "Catalog"));
    dict_set(&wdoc.arena, cat_dict, "Pages", obj_ref(&wdoc.arena, pages_root_id, 0));

    if (merge_mode_used) {
        if (ms.fields->v.arr.len > 0) {
            pdf_obj *acro = obj_dict(&wdoc.arena);
            dict_set(&wdoc.arena, acro, "Fields", ms.fields);
            if (ms.dr_fonts->v.dict.len > 0) {
                pdf_obj *dr = obj_dict(&wdoc.arena);
                dict_set(&wdoc.arena, dr, "Font", ms.dr_fonts);
                dict_set(&wdoc.arena, acro, "DR", dr);
            }
            if (ms.da) dict_set(&wdoc.arena, acro, "DA", ms.da);
            if (ms.need_appearances) dict_set(&wdoc.arena, acro, "NeedAppearances", obj_bool(&wdoc.arena, true));
            if (ms.sig_flags) dict_set(&wdoc.arena, acro, "SigFlags", obj_int(&wdoc.arena, ms.sig_flags));
            if (ms.co->v.arr.len > 0) dict_set(&wdoc.arena, acro, "CO", ms.co);
            dict_set(&wdoc.arena, cat_dict, "AcroForm", acro);
        }
        if (ms.ocgs->v.arr.len > 0) {
            pdf_obj *ocp = obj_dict(&wdoc.arena);
            pdf_obj *d = obj_dict(&wdoc.arena);
            dict_set(&wdoc.arena, ocp, "OCGs", ms.ocgs);
            dict_set(&wdoc.arena, d, "BaseState", obj_name_c(&wdoc.arena, "ON"));
            if (ms.oc_off->v.arr.len > 0) dict_set(&wdoc.arena, d, "OFF", ms.oc_off);
            if (ms.oc_order_used) dict_set(&wdoc.arena, d, "Order", ms.oc_order);
            if (ms.oc_rbgroups->v.arr.len > 0) dict_set(&wdoc.arena, d, "RBGroups", ms.oc_rbgroups);
            if (ms.oc_locked->v.arr.len > 0) dict_set(&wdoc.arena, d, "Locked", ms.oc_locked);
            dict_set(&wdoc.arena, ocp, "D", d);
            dict_set(&wdoc.arena, cat_dict, "OCProperties", ocp);
        }
        if (ms.lang) dict_set(&wdoc.arena, cat_dict, "Lang", ms.lang);
    }

    /* Per-file bookmarks when combining 2+ files (original outlines nested beneath each) */
    if (per_file_bookmarks && bm_count >= 2) {
        for (size_t i = 0; i < bm_count; i++) {
            int iid = bms[i].item_id;
            if (iid <= 0) continue;
            pdf_obj *item = obj_dict(&wdoc.arena);
            dict_set(&wdoc.arena, item, "Title", obj_text_utf8(&wdoc.arena, bms[i].title));
            dict_set(&wdoc.arena, item, "Parent", obj_ref(&wdoc.arena, outlines_id, 0));
            pdf_obj *dest = obj_array(&wdoc.arena);
            arr_push(&wdoc.arena, dest, obj_ref(&wdoc.arena, bms[i].first_page_id, 0));
            arr_push(&wdoc.arena, dest, obj_name_c(&wdoc.arena, "Fit"));
            dict_set(&wdoc.arena, item, "Dest", dest);
            if (bms[i].child_count > 0) {
                dict_set(&wdoc.arena, item, "First", obj_ref(&wdoc.arena, bms[i].child_first, 0));
                dict_set(&wdoc.arena, item, "Last", obj_ref(&wdoc.arena, bms[i].child_last, 0));
                dict_set(&wdoc.arena, item, "Count", obj_int(&wdoc.arena, -(int64_t)bms[i].child_count));
            }
            wdoc.objs[iid] = item;
            outline_span one = { iid, iid, 1 };
            outline_append(&wdoc, &top_first, &top_last, &top_count, one);
        }
        dict_set(&wdoc.arena, cat_dict, "PageMode", obj_name_c(&wdoc.arena, "UseOutlines"));
    }
    if (top_count > 0) {
        pdf_obj *outlines = obj_dict(&wdoc.arena);
        dict_set(&wdoc.arena, outlines, "Type", obj_name_c(&wdoc.arena, "Outlines"));
        dict_set(&wdoc.arena, outlines, "First", obj_ref(&wdoc.arena, top_first, 0));
        dict_set(&wdoc.arena, outlines, "Last", obj_ref(&wdoc.arena, top_last, 0));
        dict_set(&wdoc.arena, outlines, "Count", obj_int(&wdoc.arena, (int64_t)top_count));
        wdoc.objs[outlines_id] = outlines;
        dict_set(&wdoc.arena, cat_dict, "Outlines", obj_ref(&wdoc.arena, outlines_id, 0));
    }
    free(bms);
    wdoc.objs[catalog_id] = cat_dict;

    int info_id = 0;
    if (!opts || !opts->strip_metadata) {
        info_id = wdoc_alloc(&wdoc);
        pdf_obj *info = (info_copy && info_copy->type == OBJ_DICT) ? info_copy : obj_dict(&wdoc.arena);
        const char *prod = "PDFVault (AES-256 R=6)";
        dict_set(&wdoc.arena, info, "Producer", obj_string(&wdoc.arena, (const uint8_t *)prod, strlen(prod), false));
        if (info_id > 0) wdoc.objs[info_id] = info;
    }

    uint8_t file_id[16];
    if (!pv_random_bytes(file_id, 16)) {
        wdoc_free(&wdoc);
        set_err(err_buf, err_cap, "CSPRNG failure.");
        return false;
    }

    int encrypt_id = 0;
    const char *out_ver = "1.7";

    if (has_pw) {
        int32_t p_int = pv_compute_permissions_int(opts->perms);
        pv_r6_params r6;
        if (!pv_r6_generate_params(opts->user_password, opts->owner_password, p_int, true, &r6)) {
            set_err(err_buf, err_cap, "AES-256 R=6 key generation failed.");
            wdoc_free(&wdoc);
            return false;
        }

        /* Encrypt every indirect object BEFORE adding /Encrypt dictionary */
        for (int id = 1; id < wdoc.next_id; id++) {
            if (wdoc.objs[id] && !encrypt_obj_r6(&wdoc.arena, wdoc.objs[id], r6.fek, 0)) {
                pv_secure_zero(&r6, sizeof(r6));
                set_err(err_buf, err_cap, "Failed to encrypt PDF object.");
                wdoc_free(&wdoc);
                return false;
            }
        }

        pdf_obj *stdcf = obj_dict(&wdoc.arena);
        pdf_obj *cf = obj_dict(&wdoc.arena);
        pdf_obj *ed = obj_dict(&wdoc.arena);
        if (!stdcf || !cf || !ed) {
            pv_secure_zero(&r6, sizeof(r6));
            wdoc_free(&wdoc);
            set_err(err_buf, err_cap, "Out of memory.");
            return false;
        }
        dict_set(&wdoc.arena, stdcf, "AuthEvent", obj_name_c(&wdoc.arena, "DocOpen"));
        dict_set(&wdoc.arena, stdcf, "CFM", obj_name_c(&wdoc.arena, "AESV3"));
        dict_set(&wdoc.arena, stdcf, "Length", obj_int(&wdoc.arena, 32));
        dict_set(&wdoc.arena, cf, "StdCF", stdcf);
        dict_set(&wdoc.arena, ed, "Filter", obj_name_c(&wdoc.arena, "Standard"));
        dict_set(&wdoc.arena, ed, "V", obj_int(&wdoc.arena, 5));
        dict_set(&wdoc.arena, ed, "R", obj_int(&wdoc.arena, 6));
        dict_set(&wdoc.arena, ed, "Length", obj_int(&wdoc.arena, 256));
        dict_set(&wdoc.arena, ed, "CF", cf);
        dict_set(&wdoc.arena, ed, "StmF", obj_name_c(&wdoc.arena, "StdCF"));
        dict_set(&wdoc.arena, ed, "StrF", obj_name_c(&wdoc.arena, "StdCF"));
        dict_set(&wdoc.arena, ed, "EncryptMetadata", obj_bool(&wdoc.arena, true));
        dict_set(&wdoc.arena, ed, "P", obj_int(&wdoc.arena, p_int));
        dict_set(&wdoc.arena, ed, "U", obj_string(&wdoc.arena, r6.U, 48, true));
        dict_set(&wdoc.arena, ed, "O", obj_string(&wdoc.arena, r6.O, 48, true));
        dict_set(&wdoc.arena, ed, "UE", obj_string(&wdoc.arena, r6.UE, 32, true));
        dict_set(&wdoc.arena, ed, "OE", obj_string(&wdoc.arena, r6.OE, 32, true));
        dict_set(&wdoc.arena, ed, "Perms", obj_string(&wdoc.arena, r6.Perms, 16, true));

        pv_secure_zero(&r6, sizeof(r6));
        encrypt_id = wdoc_alloc(&wdoc);
        if (encrypt_id < 0) {
            wdoc_free(&wdoc);
            set_err(err_buf, err_cap, "Out of memory.");
            return false;
        }
        wdoc.objs[encrypt_id] = ed;
        out_ver = "2.0";
    }

    uint8_t *out_bytes = NULL;
    size_t out_len = 0;
    bool ok = !wdoc.oom && wdoc_serialize(&wdoc, out_ver, catalog_id, encrypt_id, info_id, file_id, &out_bytes, &out_len);
    out->bytes = out_bytes;
    out->len = out_len;
    out->total_pages = (int)kids->v.arr.len;
    out->deduped_streams = wdoc.dedup_hits;
    out->sanitized_items = wdoc.sanitized_items;
    out->encrypted = has_pw;
    wdoc_free(&wdoc);
    if (!ok) set_err(err_buf, err_cap, "Failed to serialize output PDF.");
    return ok;
}

static bool unlock_and_collect_pages(parsed_pdf *doc, const char *password,
                                     pdf_obj **out_root, page_list *plist,
                                     char *err_buf, size_t err_cap) {
    if (dict_get(doc->trailer, "Encrypt")) {
        if (!password || !password[0]) {
            char dummy[64];
            if (!setup_doc_decryption(doc, "", NULL, dummy, sizeof(dummy))) {
                set_err(err_buf, err_cap, "PDF is password-protected. Provide its unlock password.");
                return false;
            }
        } else if (!setup_doc_decryption(doc, password, NULL, err_buf, err_cap)) {
            return false;
        }
    }

    pdf_obj *root = doc_resolve(doc, dict_get(doc->trailer, "Root"), 0);
    pdf_obj *pages_ref = (root && root->type == OBJ_DICT) ? dict_get(root, "Pages") : NULL;
    if (!pages_ref || pages_ref->type != OBJ_REF) {
        set_err(err_buf, err_cap, "PDF has a missing or invalid /Pages tree.");
        return false;
    }

    uint8_t *vis = (uint8_t *)calloc(doc->xref_cap ? doc->xref_cap : 1, 1);
    if (!vis || !collect_pages(doc, pages_ref->v.ref.num, NULL, NULL, NULL, NULL, plist, vis, 0) || plist->len == 0) {
        set_err(err_buf, err_cap, "PDF contains 0 readable pages.");
        free(vis);
        free(plist->items);
        plist->items = NULL;
        plist->len = 0;
        plist->cap = 0;
        return false;
    }
    free(vis);
    if (out_root) *out_root = root;
    return true;
}

static int count_doc_pages(parsed_pdf *doc) {
    pdf_obj *root = doc_resolve(doc, dict_get(doc->trailer, "Root"), 0);
    pdf_obj *pref = (root && root->type == OBJ_DICT) ? dict_get(root, "Pages") : NULL;
    if (!pref || pref->type != OBJ_REF) return -1;
    page_list pl = {0};
    uint8_t *vis = (uint8_t *)calloc(doc->xref_cap ? doc->xref_cap : 1, 1);
    int cnt = (vis && collect_pages(doc, pref->v.ref.num, NULL, NULL, NULL, NULL, &pl, vis, 0))
        ? (int)pl.len : -1;
    free(vis);
    free(pl.items);
    return cnt;
}

static bool wdoc_clone_from_parsed(writer_doc *wdoc, parsed_pdf *doc) {
    wdoc_init(wdoc, false);
    int base_cap = doc->xref_cap > 0 ? (int)doc->xref_cap : 1;
    wdoc->next_id = base_cap;
    wdoc->objs = (pdf_obj **)calloc((size_t)base_cap, sizeof(pdf_obj *));
    wdoc->cap = base_cap;
    if (!wdoc->objs) {
        wdoc_free(wdoc);
        return false;
    }
    int enc_num = doc->dec.encrypt_obj_num;
    for (size_t num = 1; num < doc->xref_cap; num++) {
        if (!doc->xref_present[num] || doc->xref[num].typ == 0 || (int)num == enc_num) continue;
        pdf_obj *o = doc_get_object(doc, (int)num, 0);
        if (!o) continue;
        if (o->type == OBJ_STREAM) {
            const char *t = dict_get_name(o->v.stm.dict, "Type");
            if (t && (strcmp(t, "XRef") == 0 || strcmp(t, "ObjStm") == 0)) continue;
        }
        wdoc->objs[num] = o;
    }
    return true;
}

/* ============================================================
   Public API: Universal Decryptor (RC4-40/128, AES-128, R=5, R=6 + /ObjStm)
   ============================================================ */
bool pv_decrypt_pdf(const uint8_t *data, size_t len, const char *password,
                    uint8_t **out_bytes, size_t *out_len,
                    const char **out_role,
                    char *err_buf, size_t err_cap) {
    parsed_pdf doc;
    if (!parse_pdf_doc(data, len, &doc, err_buf, err_cap)) return false;

    if (!dict_get(doc.trailer, "Encrypt")) {
        uint8_t *cp = (uint8_t *)malloc(len ? len : 1);
        if (!cp) { parsed_pdf_free(&doc); set_err(err_buf, err_cap, "Out of memory."); return false; }
        memcpy(cp, data, len);
        *out_bytes = cp;
        *out_len = len;
        if (out_role) *out_role = "none";
        parsed_pdf_free(&doc);
        return true;
    }

    const char *role = NULL;
    if (!setup_doc_decryption(&doc, password, &role, err_buf, err_cap)) {
        parsed_pdf_free(&doc);
        return false;
    }

    writer_doc wdoc;
    if (!wdoc_clone_from_parsed(&wdoc, &doc)) {
        parsed_pdf_free(&doc);
        set_err(err_buf, err_cap, "Out of memory.");
        return false;
    }

    pdf_obj *root_ref = dict_get(doc.trailer, "Root");
    pdf_obj *info_ref = dict_get(doc.trailer, "Info");
    int root_id = (root_ref && root_ref->type == OBJ_REF) ? root_ref->v.ref.num : 0;
    int info_id = (info_ref && info_ref->type == OBJ_REF) ? info_ref->v.ref.num : 0;

    bool ok = root_id > 0 && wdoc_serialize(&wdoc, "1.7", root_id, 0, info_id, NULL, out_bytes, out_len);
    if (ok && out_role) *out_role = role;
    wdoc_free(&wdoc);
    parsed_pdf_free(&doc);
    if (!ok) set_err(err_buf, err_cap, "Failed to serialize decrypted PDF.");
    return ok;
}

/* ============================================================
   Public API: Inspect PDF Security & Page Count
   ============================================================ */
bool pv_inspect_pdf(const uint8_t *data, size_t len, const char *test_password,
                    pv_inspect_report *out, char *err_buf, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    out->page_count = -1;

    parsed_pdf doc;
    if (!parse_pdf_doc(data, len, &doc, err_buf, err_cap)) return false;
    snprintf(out->pdf_version, sizeof(out->pdf_version), "%s", doc.version);

    pdf_obj *enc_ref = dict_get(doc.trailer, "Encrypt");
    if (!enc_ref) {
        out->encrypted = false;
        strcpy(out->algorithm, "None (Unencrypted)");
        strcpy(out->rating, "UNENCRYPTED");
        out->page_count = count_doc_pages(&doc);
        parsed_pdf_free(&doc);
        return true;
    }

    pdf_obj *enc = doc_resolve(&doc, enc_ref, 0);
    if (!enc || enc->type != OBJ_DICT) {
        set_err(err_buf, err_cap, "Malformed /Encrypt dictionary.");
        parsed_pdf_free(&doc);
        return false;
    }

    out->encrypted = true;
    int64_t V = 0, R = 0, P = 0, L = 0;
    dict_get_int(enc, "V", &V);
    dict_get_int(enc, "R", &R);
    dict_get_int(enc, "P", &P);
    dict_get_int(enc, "Length", &L);
    if (L == 0) L = (V == 1) ? 40 : (V == 5 ? 256 : 128);

    out->V = (int)V;
    out->R = (int)R;
    out->P = (int32_t)P;
    out->key_bits = (int)L;
    out->encrypt_metadata = true;
    pdf_obj *em = dict_get(enc, "EncryptMetadata");
    if (em && em->type == OBJ_BOOL) out->encrypt_metadata = em->v.b;
    pv_format_permissions((int32_t)P, out->permissions, sizeof(out->permissions));

    pdf_obj *cf = doc_resolve(&doc, dict_get(enc, "CF"), 0);
    if (cf && cf->type == OBJ_DICT) {
        pdf_obj *std = doc_resolve(&doc, dict_get(cf, "StdCF"), 0);
        const char *cfm = (std && std->type == OBJ_DICT) ? dict_get_name(std, "CFM") : NULL;
        if (cfm) snprintf(out->cfm, sizeof(out->cfm), "%s", cfm);
    }

    /* Labels describing an input file. The AES-128 and RC4 branches only report
     * what an old file already uses; they never select a cipher for output. */
    if (V == 5 && R == 6) {
        strcpy(out->algorithm, "AES-256 (PDF 2.0 / V=5, R=6, AESV3, Algorithm 2.B)");
        strcpy(out->rating, "MAXIMUM");
    } else if (V == 5 && R == 5) {
        strcpy(out->algorithm, "AES-256 Legacy (V=5, R=5 - Weak 1-round SHA-256 KDF)");
        strcpy(out->rating, "OUTDATED");
    } else if (V == 4 && R == 4) {
        if (strcmp(out->cfm, "AESV2") == 0) {
            strcpy(out->algorithm, "AES-128 (V=4, R=4, AESV2)");
            strcpy(out->rating, "MODERATE");
        } else {
            strcpy(out->algorithm, "RC4-128 (V=4, R=4, V2)");
            strcpy(out->rating, "WEAK");
        }
    } else if (V == 2 || R == 3) {
        snprintf(out->algorithm, sizeof(out->algorithm), "RC4-%d (V=%d, R=%d)", out->key_bits, out->V, out->R);
        strcpy(out->rating, "WEAK");
    } else {
        snprintf(out->algorithm, sizeof(out->algorithm), "RC4-40 / Legacy (V=%d, R=%d)", out->V, out->R);
        strcpy(out->rating, "BROKEN");
    }

    if (test_password && test_password[0]) {
        const char *role = NULL;
        char dummy[64];
        if (setup_doc_decryption(&doc, test_password, &role, dummy, sizeof(dummy))) {
            snprintf(out->password_status, sizeof(out->password_status), "VALID (%s password)", role);
            out->page_count = count_doc_pages(&doc);
        } else {
            strcpy(out->password_status, "INCORRECT PASSWORD");
        }
    } else {
        /* Detect permissions-only PDFs that open with an empty user password */
        const char *role = NULL;
        char dummy[64];
        if (setup_doc_decryption(&doc, "", &role, dummy, sizeof(dummy))) {
            out->open_without_password = true;
            out->page_count = count_doc_pages(&doc);
        }
    }

    parsed_pdf_free(&doc);
    return true;
}

/* ============================================================
   Public API: PDF Signing & Editing (Page Boxes + Stamping)
   ============================================================ */
static bool pdf_obj_to_double(const pdf_obj *o, double *out) {
    if (!o) return false;
    if (o->type == OBJ_INT) { *out = (double)o->v.i; return true; }
    if (o->type == OBJ_REAL && o->v.str) { *out = strtod(o->v.str, NULL); return true; }
    return false;
}

static void extract_page_geom(parsed_pdf *doc, const page_node *pn,
                              double *bx0, double *by0, double *bx1, double *by1,
                              int *out_rot, double *out_vw, double *out_vh) {
    double x0 = 0.0, y0 = 0.0, x1 = 612.0, y1 = 792.0;

    pdf_obj *box_raw = dict_get(pn->dict, "CropBox");
    if (!box_raw) box_raw = pn->inh_cropbox;
    if (!box_raw) box_raw = dict_get(pn->dict, "MediaBox");
    if (!box_raw) box_raw = pn->inh_mediabox;

    pdf_obj *box = doc_resolve(doc, box_raw, 0);
    if (box && box->type == OBJ_ARRAY && box->v.arr.len >= 4) {
        double a, b, c, d;
        if (pdf_obj_to_double(doc_resolve(doc, box->v.arr.items[0], 0), &a) &&
            pdf_obj_to_double(doc_resolve(doc, box->v.arr.items[1], 0), &b) &&
            pdf_obj_to_double(doc_resolve(doc, box->v.arr.items[2], 0), &c) &&
            pdf_obj_to_double(doc_resolve(doc, box->v.arr.items[3], 0), &d)) {
            if (a > c) { double t = a; a = c; c = t; }
            if (b > d) { double t = b; b = d; d = t; }
            if (c - a > 1.0 && d - b > 1.0) {
                x0 = a; y0 = b; x1 = c; y1 = d;
            }
        }
    }

    int rot = 0;
    pdf_obj *rot_raw = dict_get(pn->dict, "Rotate");
    if (!rot_raw) rot_raw = pn->inh_rotate;
    pdf_obj *rot_obj = doc_resolve(doc, rot_raw, 0);
    if (rot_obj && rot_obj->type == OBJ_INT) {
        rot = (int)(((rot_obj->v.i % 360) + 360) % 360);
        if (rot != 90 && rot != 180 && rot != 270) rot = 0;
    }

    double bw = x1 - x0;
    double bh = y1 - y0;
    *bx0 = x0; *by0 = y0; *bx1 = x1; *by1 = y1;
    *out_rot = rot;
    if (rot == 90 || rot == 270) {
        *out_vw = bh;
        *out_vh = bw;
    } else {
        *out_vw = bw;
        *out_vh = bh;
    }
}

bool pv_get_page_boxes(const uint8_t *data, size_t len, const char *password,
                       pv_page_box **out_boxes, size_t *out_count,
                       char *err_buf, size_t err_cap) {
    *out_boxes = NULL;
    *out_count = 0;

    parsed_pdf doc;
    if (!parse_pdf_doc(data, len, &doc, err_buf, err_cap)) return false;

    page_list plist = {0};
    if (!unlock_and_collect_pages(&doc, password, NULL, &plist, err_buf, err_cap)) {
        parsed_pdf_free(&doc);
        return false;
    }

    pv_page_box *boxes = (pv_page_box *)calloc(plist.len, sizeof(pv_page_box));
    if (!boxes) {
        free(plist.items);
        parsed_pdf_free(&doc);
        set_err(err_buf, err_cap, "Out of memory.");
        return false;
    }

    for (size_t i = 0; i < plist.len; i++) {
        double x0, y0, x1, y1, vw, vh;
        int rot;
        extract_page_geom(&doc, &plist.items[i], &x0, &y0, &x1, &y1, &rot, &vw, &vh);
        boxes[i].width = vw;
        boxes[i].height = vh;
        boxes[i].rotate = rot;
    }

    *out_boxes = boxes;
    *out_count = plist.len;
    free(plist.items);
    parsed_pdf_free(&doc);
    return true;
}

static pdf_obj *shallow_clone_dict(pv_arena *a, const pdf_obj *src) {
    pdf_obj *nd = obj_dict(a);
    if (!nd || !src || src->type != OBJ_DICT) return nd;
    for (size_t i = 0; i < src->v.dict.len; i++) {
        dict_set(a, nd, src->v.dict.items[i].key, src->v.dict.items[i].val);
    }
    return nd;
}

static pdf_obj *make_stream_obj(pv_arena *a, pdf_obj *dict, const uint8_t *bytes, size_t len) {
    pdf_obj *ns = (pdf_obj *)arena_calloc(a, sizeof(pdf_obj));
    if (!ns) return NULL;
    ns->type = OBJ_STREAM;
    ns->v.stm.dict = dict;
    ns->v.stm.data = arena_memdup(a, bytes, len);
    ns->v.stm.len = len;
    dict_set(a, dict, "Length", obj_int(a, (int64_t)len));
    return ns;
}

static void bb_printf(bytebuf *bb, const char *fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t take = (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1;
        bb_append(bb, tmp, take);
    }
}

static void append_winansi_pdf_string(bytebuf *bb, const char *s, size_t len) {
    bb_putc(bb, '(');
    size_t i = 0;
    while (i < len) {
        uint32_t cp = 0;
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            cp = c;
            i += 1;
        } else if ((c & 0xe0) == 0xc0 && i + 1 < len && ((unsigned char)s[i + 1] & 0xc0) == 0x80) {
            cp = ((uint32_t)(c & 0x1f) << 6) | ((uint32_t)s[i + 1] & 0x3f);
            i += 2;
        } else if ((c & 0xf0) == 0xe0 && i + 2 < len &&
                   ((unsigned char)s[i + 1] & 0xc0) == 0x80 && ((unsigned char)s[i + 2] & 0xc0) == 0x80) {
            cp = ((uint32_t)(c & 0x0f) << 12) | (((uint32_t)s[i + 1] & 0x3f) << 6) | ((uint32_t)s[i + 2] & 0x3f);
            i += 3;
        } else if ((c & 0xf8) == 0xf0 && i + 3 < len &&
                   ((unsigned char)s[i + 1] & 0xc0) == 0x80 && ((unsigned char)s[i + 2] & 0xc0) == 0x80 &&
                   ((unsigned char)s[i + 3] & 0xc0) == 0x80) {
            cp = '?';
            i += 4;
        } else {
            cp = '?';
            i += 1;
        }

        uint8_t b = '?';
        if (cp >= 0x20 && cp <= 0x7e) b = (uint8_t)cp;
        else if (cp >= 0xa0 && cp <= 0xff) b = (uint8_t)cp;
        else if (cp == '\t') b = ' ';
        else if (cp < 0x20) continue;
        else {
            /* Full WinAnsiEncoding 0x80-0x9F block (ISO 32000 Annex D) */
            static const struct { uint16_t cp; uint8_t code; } WINANSI_HI[] = {
                {0x20AC,0x80},{0x201A,0x82},{0x0192,0x83},{0x201E,0x84},{0x2026,0x85},{0x2020,0x86},
                {0x2021,0x87},{0x02C6,0x88},{0x2030,0x89},{0x0160,0x8A},{0x2039,0x8B},{0x0152,0x8C},
                {0x017D,0x8E},{0x2018,0x91},{0x2019,0x92},{0x201C,0x93},{0x201D,0x94},{0x2022,0x95},
                {0x2013,0x96},{0x2014,0x97},{0x02DC,0x98},{0x2122,0x99},{0x0161,0x9A},{0x203A,0x9B},
                {0x0153,0x9C},{0x017E,0x9E},{0x0178,0x9F}
            };
            for (size_t m = 0; m < sizeof(WINANSI_HI) / sizeof(WINANSI_HI[0]); m++) {
                if (WINANSI_HI[m].cp == cp) { b = WINANSI_HI[m].code; break; }
            }
        }

        if (b == '(' || b == ')' || b == '\\') {
            bb_putc(bb, '\\');
            bb_putc(bb, b);
        } else if (b >= 0x80) {
            bb_printf(bb, "\\%03o", (unsigned)b);
        } else {
            bb_putc(bb, b);
        }
    }
    bb_putc(bb, ')');
}

static void emit_rgb_color(bytebuf *bb, uint32_t rgb, const char *op) {
    double r = ((rgb >> 16) & 0xff) / 255.0;
    double g = ((rgb >> 8) & 0xff) / 255.0;
    double b = (rgb & 0xff) / 255.0;
    bb_printf(bb, "%.4f %.4f %.4f %s\n", r, g, b, op);
}

static int make_image_xobject(writer_doc *wdoc, int img_w, int img_h, const char *color_space,
                              const uint8_t *bytes, size_t len, bool flate, int smask_id) {
    int id = wdoc_alloc(wdoc);
    if (id <= 0) return 0;
    pdf_obj *d = obj_dict(&wdoc->arena);
    dict_set(&wdoc->arena, d, "Type", obj_name_c(&wdoc->arena, "XObject"));
    dict_set(&wdoc->arena, d, "Subtype", obj_name_c(&wdoc->arena, "Image"));
    dict_set(&wdoc->arena, d, "Width", obj_int(&wdoc->arena, img_w));
    dict_set(&wdoc->arena, d, "Height", obj_int(&wdoc->arena, img_h));
    dict_set(&wdoc->arena, d, "ColorSpace", obj_name_c(&wdoc->arena, color_space));
    dict_set(&wdoc->arena, d, "BitsPerComponent", obj_int(&wdoc->arena, 8));
    if (smask_id > 0) dict_set(&wdoc->arena, d, "SMask", obj_ref(&wdoc->arena, smask_id, 0));
    if (flate) dict_set(&wdoc->arena, d, "Filter", obj_name_c(&wdoc->arena, "FlateDecode"));
    wdoc->objs[id] = make_stream_obj(&wdoc->arena, d, bytes, len);
    return id;
}

static void emit_ink_stroke(bytebuf *bb, const float *pts, size_t count,
                            double x, double y, double w, double h, double vh) {
    if (count == 0) return;
    double x0 = x + (double)pts[0] * w;
    double y0 = vh - (y + (double)pts[1] * h);
    if (count == 1) {
        bb_printf(bb, "%.2f %.2f m %.2f %.2f l S\n", x0, y0, x0 + 0.15, y0);
        return;
    }
    if (count == 2) {
        double x1 = x + (double)pts[2] * w;
        double y1 = vh - (y + (double)pts[3] * h);
        bb_printf(bb, "%.2f %.2f m %.2f %.2f l S\n", x0, y0, x1, y1);
        return;
    }
    bb_printf(bb, "%.2f %.2f m\n", x0, y0);
    double curx = x0, cury = y0;
    for (size_t i = 1; i + 1 < count; i++) {
        double px = x + (double)pts[i * 2] * w;
        double py = vh - (y + (double)pts[i * 2 + 1] * h);
        double nx = x + (double)pts[(i + 1) * 2] * w;
        double ny = vh - (y + (double)pts[(i + 1) * 2 + 1] * h);
        double mx = 0.5 * (px + nx);
        double my = 0.5 * (py + ny);
        /* Convert quadratic Bezier (cur, p, m) into exact cubic Bezier */
        double c1x = curx + (2.0 / 3.0) * (px - curx);
        double c1y = cury + (2.0 / 3.0) * (py - cury);
        double c2x = mx + (2.0 / 3.0) * (px - mx);
        double c2y = my + (2.0 / 3.0) * (py - my);
        bb_printf(bb, "%.2f %.2f %.2f %.2f %.2f %.2f c\n", c1x, c1y, c2x, c2y, mx, my);
        curx = mx;
        cury = my;
    }
    double lx = x + (double)pts[(count - 1) * 2] * w;
    double ly = vh - (y + (double)pts[(count - 1) * 2 + 1] * h);
    bb_printf(bb, "%.2f %.2f l S\n", lx, ly);
}

bool pv_stamp_pdf(const uint8_t *data, size_t len, const char *unlock_password,
                  const pv_pdf_edit *edits, size_t edit_count,
                  uint8_t **out_bytes, size_t *out_len,
                  int *out_total_pages,
                  char *err_buf, size_t err_cap) {
    *out_bytes = NULL;
    *out_len = 0;
    if (out_total_pages) *out_total_pages = 0;

    parsed_pdf doc;
    if (!parse_pdf_doc(data, len, &doc, err_buf, err_cap)) return false;

    page_list plist = {0};
    if (!unlock_and_collect_pages(&doc, unlock_password, NULL, &plist, err_buf, err_cap)) {
        parsed_pdf_free(&doc);
        return false;
    }

    writer_doc wdoc;
    if (!wdoc_clone_from_parsed(&wdoc, &doc)) {
        free(plist.items);
        parsed_pdf_free(&doc);
        set_err(err_buf, err_cap, "Out of memory.");
        return false;
    }

    static const char *const BASE_FONTS[6] = {
        "Helvetica",
        "Helvetica-Bold",
        "Times-Roman",
        "Times-BoldItalic",
        "Courier",
        "Helvetica-Oblique"
    };
    int font_ids[6] = {0, 0, 0, 0, 0, 0};
    int q_stream_id = 0;
    bool any_flattened = false;

    for (size_t pi = 0; pi < plist.len; pi++) {
        bool page_has_edits = false;
        const pv_pdf_edit *flat = NULL;
        for (size_t ei = 0; ei < edit_count; ei++) {
            if (edits[ei].page_index != (int)pi) continue;
            page_has_edits = true;
            if (edits[ei].kind == PV_EDIT_FLATTEN && edits[ei].rgb_data && edits[ei].rgb_len > 0 &&
                edits[ei].img_w > 0 && edits[ei].img_h > 0)
                flat = &edits[ei];
        }
        if (!page_has_edits) continue;

        page_node *pn = &plist.items[pi];
        double bx0, by0, bx1, by1, vw, vh;
        int rot;
        extract_page_geom(&doc, pn, &bx0, &by0, &bx1, &by1, &rot, &vw, &vh);

        pdf_obj *pdict, *res_dict, *fonts_dict, *xobjs_dict;
        pdf_obj *orig_contents = NULL;
        bool has_orig_contents = false;
        int flat_img_id = 0;
        if (flat) {
            /* Secure redaction: brand-new upright page holding only the rendered image.
               Nothing from the original page dictionary (content, annotations, thumbnail,
               metadata) is carried over, so the redacted text is gone from the file. */
            any_flattened = true;
            pdict = obj_dict(&wdoc.arena);
            dict_set(&wdoc.arena, pdict, "Type", obj_name_c(&wdoc.arena, "Page"));
            pdf_obj *parent = dict_get(pn->dict, "Parent");
            if (parent) dict_set(&wdoc.arena, pdict, "Parent", parent);
            pdf_obj *mb = obj_array(&wdoc.arena);
            arr_push(&wdoc.arena, mb, obj_int(&wdoc.arena, 0));
            arr_push(&wdoc.arena, mb, obj_int(&wdoc.arena, 0));
            char nb[32];
            snprintf(nb, sizeof(nb), "%.3f", vw);
            arr_push(&wdoc.arena, mb, obj_real(&wdoc.arena, nb, strlen(nb)));
            snprintf(nb, sizeof(nb), "%.3f", vh);
            arr_push(&wdoc.arena, mb, obj_real(&wdoc.arena, nb, strlen(nb)));
            dict_set(&wdoc.arena, pdict, "MediaBox", mb);
            /* Explicitly override any inherited /Rotate or /CropBox from ancestor /Pages nodes */
            dict_set(&wdoc.arena, pdict, "Rotate", obj_int(&wdoc.arena, 0));
            if (pn->inh_cropbox) dict_set(&wdoc.arena, pdict, "CropBox", mb);
            res_dict = obj_dict(&wdoc.arena);
            fonts_dict = obj_dict(&wdoc.arena);
            xobjs_dict = obj_dict(&wdoc.arena);
            bx0 = 0.0; by0 = 0.0; bx1 = vw; by1 = vh; rot = 0;

            flat_img_id = make_image_xobject(&wdoc, flat->img_w, flat->img_h, "DeviceRGB",
                                             flat->rgb_data, flat->rgb_len, flat->flate_compressed, 0);
            if (flat_img_id > 0) {
                dict_set(&wdoc.arena, xobjs_dict, "PVRedact", obj_ref(&wdoc.arena, flat_img_id, 0));
            }
        } else {
            /* Prepare page clone & merged /Resources */
            pdict = shallow_clone_dict(&wdoc.arena, pn->dict);
            pdf_obj *orig_res_raw = dict_get(pn->dict, "Resources");
            if (!orig_res_raw) orig_res_raw = pn->inh_resources;
            pdf_obj *orig_res = doc_resolve(&doc, orig_res_raw, 0);
            res_dict = (orig_res && orig_res->type == OBJ_DICT)
                ? shallow_clone_dict(&wdoc.arena, orig_res)
                : obj_dict(&wdoc.arena);

            pdf_obj *orig_fonts = doc_resolve(&doc, dict_get(res_dict, "Font"), 0);
            fonts_dict = (orig_fonts && orig_fonts->type == OBJ_DICT)
                ? shallow_clone_dict(&wdoc.arena, orig_fonts)
                : obj_dict(&wdoc.arena);

            pdf_obj *orig_xobjs = doc_resolve(&doc, dict_get(res_dict, "XObject"), 0);
            xobjs_dict = (orig_xobjs && orig_xobjs->type == OBJ_DICT)
                ? shallow_clone_dict(&wdoc.arena, orig_xobjs)
                : obj_dict(&wdoc.arena);

            /* Check if page already has /Contents so we know whether to prefix with Q */
            orig_contents = dict_get(pn->dict, "Contents");
            has_orig_contents = (orig_contents != NULL);
        }
        bool touched_fonts = false;
        bool touched_xobjs = flat_img_id > 0;

        bytebuf ov = {0};
        if (has_orig_contents) bb_puts(&ov, "Q\n");
        bb_puts(&ov, "q\n");
        if (flat_img_id > 0) bb_printf(&ov, "q %.3f 0 0 %.3f 0 0 cm /PVRedact Do Q\n", vw, vh);

        /* Transform from visual-upright coordinates (0..vw, 0..vh, origin visual bottom-left) to PDF space */
        if (!flat) {
            if (rot == 0) {
                bb_printf(&ov, "1 0 0 1 %.3f %.3f cm\n", bx0, by0);
            } else if (rot == 90) {
                bb_printf(&ov, "0 1 -1 0 %.3f %.3f cm\n", bx1, by0);
            } else if (rot == 180) {
                bb_printf(&ov, "-1 0 0 -1 %.3f %.3f cm\n", bx1, by1);
            } else { /* 270 */
                bb_printf(&ov, "0 -1 1 0 %.3f %.3f cm\n", bx0, by1);
            }
        }

        int img_seq = 0;
        for (size_t ei = 0; ei < edit_count; ei++) {
            const pv_pdf_edit *e = &edits[ei];
            if (e->page_index != (int)pi) continue;
            if (e->kind != PV_EDIT_FLATTEN &&
                (!isfinite(e->x) || !isfinite(e->y) || !isfinite(e->w) || !isfinite(e->h))) {
                continue;
            }

            if (e->kind == PV_EDIT_RECT) {
                bb_puts(&ov, "q\n");
                emit_rgb_color(&ov, e->rgb, "rg");
                bb_printf(&ov, "%.2f %.2f %.2f %.2f re f\n", e->x, vh - (e->y + e->h), e->w, e->h);
                bb_puts(&ov, "Q\n");
            } else if (e->kind == PV_EDIT_CHECK) {
                double sw = (isfinite(e->stroke_width) && e->stroke_width > 0.2) ? e->stroke_width : (e->h * 0.14);
                if (sw < 1.2) sw = 1.2;
                bb_puts(&ov, "q\n1 J 1 j\n");
                bb_printf(&ov, "%.2f w\n", sw);
                emit_rgb_color(&ov, e->rgb, "RG");
                double p1x = e->x + e->w * 0.14, p1y = vh - (e->y + e->h * 0.54);
                double p2x = e->x + e->w * 0.40, p2y = vh - (e->y + e->h * 0.80);
                double p3x = e->x + e->w * 0.86, p3y = vh - (e->y + e->h * 0.22);
                bb_printf(&ov, "%.2f %.2f m %.2f %.2f l %.2f %.2f l S\nQ\n", p1x, p1y, p2x, p2y, p3x, p3y);
            } else if (e->kind == PV_EDIT_CROSS) {
                double sw = (isfinite(e->stroke_width) && e->stroke_width > 0.2) ? e->stroke_width : (e->h * 0.14);
                if (sw < 1.2) sw = 1.2;
                bb_puts(&ov, "q\n1 J 1 j\n");
                bb_printf(&ov, "%.2f w\n", sw);
                emit_rgb_color(&ov, e->rgb, "RG");
                double ax = e->x + e->w * 0.18, bx = e->x + e->w * 0.82;
                double ay = vh - (e->y + e->h * 0.18), by = vh - (e->y + e->h * 0.82);
                bb_printf(&ov, "%.2f %.2f m %.2f %.2f l S\n%.2f %.2f m %.2f %.2f l S\nQ\n",
                          ax, ay, bx, by, bx, ay, ax, by);
            } else if (e->kind == PV_EDIT_INK) {
                if (!e->ink_xy || e->ink_pairs == 0) continue;
                double sw = (isfinite(e->stroke_width) && e->stroke_width > 0.2) ? e->stroke_width : 2.2;
                bb_puts(&ov, "q\n1 J 1 j\n");
                bb_printf(&ov, "%.2f w\n", sw);
                emit_rgb_color(&ov, e->rgb, "RG");
                size_t seg_start = 0;
                for (size_t k = 0; k <= e->ink_pairs; k++) {
                    bool is_sep = (k == e->ink_pairs) ||
                                  !isfinite(e->ink_xy[k * 2]) || !isfinite(e->ink_xy[k * 2 + 1]);
                    if (is_sep) {
                        if (k > seg_start) {
                            emit_ink_stroke(&ov, e->ink_xy + seg_start * 2, k - seg_start,
                                            e->x, e->y, e->w, e->h, vh);
                        }
                        seg_start = k + 1;
                    }
                }
                bb_puts(&ov, "Q\n");
            } else if (e->kind == PV_EDIT_TEXT) {
                if (!e->text || !e->text[0]) continue;
                int fid = e->font_id;
                if (fid < 0 || fid >= 6) fid = 0;
                if (font_ids[fid] == 0) {
                    int nid = wdoc_alloc(&wdoc);
                    if (nid > 0) {
                        pdf_obj *fd = obj_dict(&wdoc.arena);
                        dict_set(&wdoc.arena, fd, "Type", obj_name_c(&wdoc.arena, "Font"));
                        dict_set(&wdoc.arena, fd, "Subtype", obj_name_c(&wdoc.arena, "Type1"));
                        dict_set(&wdoc.arena, fd, "BaseFont", obj_name_c(&wdoc.arena, BASE_FONTS[fid]));
                        dict_set(&wdoc.arena, fd, "Encoding", obj_name_c(&wdoc.arena, "WinAnsiEncoding"));
                        wdoc.objs[nid] = fd;
                        font_ids[fid] = nid;
                    }
                }
                if (font_ids[fid] > 0) {
                    char fname[16];
                    snprintf(fname, sizeof(fname), "PVF%d", fid);
                    dict_set(&wdoc.arena, fonts_dict, fname, obj_ref(&wdoc.arena, font_ids[fid], 0));
                    touched_fonts = true;

                    double fs = isfinite(e->font_size) ? e->font_size : 12.0;
                    if (fs < 4.0) fs = 12.0;
                    if (fs > 200.0) fs = 200.0;
                    double lh = fs * 1.25;

                    bb_puts(&ov, "q\n");
                    if (e->has_bg) {
                        emit_rgb_color(&ov, e->bg_rgb, "rg");
                        bb_printf(&ov, "%.2f %.2f %.2f %.2f re f\n",
                                  e->x, vh - (e->y + e->h), e->w, e->h);
                    }
                    emit_rgb_color(&ov, e->rgb, "rg");

                    const char *p = e->text;
                    int line_idx = 0;
                    double base_uy = vh - e->y - fs * 0.85;
                    while (*p) {
                        const char *nl = strchr(p, '\n');
                        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
                        if (llen > 0 && p[llen - 1] == '\r') llen--;
                        if (llen > 0) {
                            double uy = base_uy - (double)line_idx * lh;
                            bb_printf(&ov, "BT /%s %.2f Tf 1 0 0 1 %.2f %.2f Tm ",
                                      fname, fs, e->x, uy);
                            append_winansi_pdf_string(&ov, p, llen);
                            bb_puts(&ov, " Tj ET\n");
                        }
                        line_idx++;
                        if (!nl) break;
                        p = nl + 1;
                    }
                    bb_puts(&ov, "Q\n");
                }
            } else if (e->kind == PV_EDIT_IMAGE) {
                if (!e->rgb_data || e->rgb_len == 0 || e->img_w <= 0 || e->img_h <= 0) continue;

                int smask_id = (e->alpha_data && e->alpha_len > 0)
                    ? make_image_xobject(&wdoc, e->img_w, e->img_h, "DeviceGray",
                                         e->alpha_data, e->alpha_len, e->flate_compressed, 0)
                    : 0;
                int img_id = make_image_xobject(&wdoc, e->img_w, e->img_h, "DeviceRGB",
                                                e->rgb_data, e->rgb_len, e->flate_compressed, smask_id);
                if (img_id > 0) {
                    char xname[24];
                    snprintf(xname, sizeof(xname), "PVImg%d", img_seq++);
                    dict_set(&wdoc.arena, xobjs_dict, xname, obj_ref(&wdoc.arena, img_id, 0));
                    touched_xobjs = true;

                    bb_printf(&ov, "q %.2f 0 0 %.2f %.2f %.2f cm /%s Do Q\n",
                              e->w, e->h, e->x, vh - (e->y + e->h), xname);
                }
            }
        }

        bb_puts(&ov, "Q\n");
        if (ov.oom) wdoc.oom = true;

        /* Allocate overlay content stream */
        int ov_id = wdoc_alloc(&wdoc);
        if (ov_id > 0) {
            pdf_obj *ov_dict = obj_dict(&wdoc.arena);
            wdoc.objs[ov_id] = make_stream_obj(&wdoc.arena, ov_dict, ov.data, ov.len);
        }
        if (ov.data) { pv_secure_zero(ov.data, ov.len); free(ov.data); }

        if (has_orig_contents) {
            if (q_stream_id == 0) {
                q_stream_id = wdoc_alloc(&wdoc);
                if (q_stream_id > 0) {
                    const uint8_t q_bytes[2] = { 'q', '\n' };
                    wdoc.objs[q_stream_id] = make_stream_obj(&wdoc.arena, obj_dict(&wdoc.arena), q_bytes, 2);
                }
            }
            pdf_obj *carr = obj_array(&wdoc.arena);
            if (q_stream_id > 0) arr_push(&wdoc.arena, carr, obj_ref(&wdoc.arena, q_stream_id, 0));

            pdf_obj *resolved_c = doc_resolve(&doc, orig_contents, 0);
            if (resolved_c && resolved_c->type == OBJ_ARRAY) {
                for (size_t k = 0; k < resolved_c->v.arr.len; k++) {
                    arr_push(&wdoc.arena, carr, resolved_c->v.arr.items[k]);
                }
            } else {
                arr_push(&wdoc.arena, carr, orig_contents);
            }
            if (ov_id > 0) arr_push(&wdoc.arena, carr, obj_ref(&wdoc.arena, ov_id, 0));
            dict_set(&wdoc.arena, pdict, "Contents", carr);
        } else if (ov_id > 0) {
            dict_set(&wdoc.arena, pdict, "Contents", obj_ref(&wdoc.arena, ov_id, 0));
        }

        if (touched_fonts) dict_set(&wdoc.arena, res_dict, "Font", fonts_dict);
        if (touched_xobjs) dict_set(&wdoc.arena, res_dict, "XObject", xobjs_dict);
        dict_set(&wdoc.arena, pdict, "Resources", res_dict);

        wdoc.objs[pn->ref_num] = pdict;
    }

    pdf_obj *root_ref = dict_get(doc.trailer, "Root");
    pdf_obj *info_ref = dict_get(doc.trailer, "Info");
    int root_id = (root_ref && root_ref->type == OBJ_REF) ? root_ref->v.ref.num : 0;
    int info_id = (info_ref && info_ref->type == OBJ_REF) ? info_ref->v.ref.num : 0;

    if (any_flattened && root_id > 0 && (size_t)root_id < (size_t)wdoc.cap && wdoc.objs[root_id] &&
        wdoc.objs[root_id]->type == OBJ_DICT) {
        /* Form field values, tagged structure, XMP metadata, app PieceInfo, Threads, and
           trailer /Info can repeat text from a redacted page: drop them document-wide. */
        pdf_obj *cat = shallow_clone_dict(&wdoc.arena, wdoc.objs[root_id]);
        dict_set(&wdoc.arena, cat, "AcroForm", NULL);
        dict_set(&wdoc.arena, cat, "StructTreeRoot", NULL);
        dict_set(&wdoc.arena, cat, "MarkInfo", NULL);
        dict_set(&wdoc.arena, cat, "Metadata", NULL);
        dict_set(&wdoc.arena, cat, "PieceInfo", NULL);
        dict_set(&wdoc.arena, cat, "Threads", NULL);
        wdoc.objs[root_id] = cat;
        info_id = 0;

        /* Surviving annotations must not keep a path back to content of redacted pages:
           widget /Parent (sibling fields' values) and reply chains (/IRT) are unlinked. */
        for (size_t pi = 0; pi < plist.len; pi++) {
            int pnum = plist.items[pi].ref_num;
            if (pnum <= 0 || pnum >= wdoc.cap || !wdoc.objs[pnum]) continue;
            pdf_obj *annots = doc_resolve(&doc, dict_get(wdoc.objs[pnum], "Annots"), 0);
            if (!annots || annots->type != OBJ_ARRAY) continue;
            for (size_t k = 0; k < annots->v.arr.len; k++) {
                pdf_obj *a = annots->v.arr.items[k];
                if (!a || a->type != OBJ_REF || a->v.ref.num <= 0 || a->v.ref.num >= wdoc.cap) continue;
                pdf_obj *ad = wdoc.objs[a->v.ref.num];
                if (!ad || ad->type != OBJ_DICT) continue;
                const char *subtype = dict_get_name(ad, "Subtype");
                bool is_widget = subtype && strcmp(subtype, "Widget") == 0;
                if (!(is_widget && dict_get(ad, "Parent")) && !dict_get(ad, "IRT")) continue;
                pdf_obj *clone = shallow_clone_dict(&wdoc.arena, ad);
                if (is_widget) dict_set(&wdoc.arena, clone, "Parent", NULL);
                dict_set(&wdoc.arena, clone, "IRT", NULL);
                wdoc.objs[a->v.ref.num] = clone;
            }
        }
    }

    /* Write only objects reachable from /Root and /Info (no orphaned original content) */
    bool ok = !wdoc.oom && root_id > 0 && wdoc_collect_garbage(&wdoc, root_id, info_id) &&
              wdoc_serialize(&wdoc, "1.7", root_id, 0, info_id, NULL, out_bytes, out_len);
    if (ok && out_total_pages) *out_total_pages = (int)plist.len;
    free(plist.items);
    wdoc_free(&wdoc);
    parsed_pdf_free(&doc);
    if (!ok) set_err(err_buf, err_cap, "Failed to serialize signed/edited PDF.");
    return ok;
}
