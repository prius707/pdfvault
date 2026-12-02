#ifndef PV_PDFCORE_H
#define PV_PDFCORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    const uint8_t *data;
    size_t len;
    const char *name;      /* display / bookmark name (UTF-8) */
    const char *pages;     /* optional page range: "1-3, 5, 7-end" or "" / "all" */
    const char *password;  /* optional unlock password if source PDF is encrypted */
} pv_pdf_input;

typedef struct {
    bool allow_print_high;
    bool allow_print_low;
    bool allow_copy;
    bool allow_modify;
    bool allow_annotate;
    bool allow_forms;
    bool allow_assemble;
    bool allow_access;
} pv_permissions;

typedef struct {
    const char *user_password;   /* required unless allow_unencrypted */
    const char *owner_password;  /* NULL/empty = auto CSPRNG 256-bit key */
    pv_permissions perms;
    bool strip_metadata;
    bool add_bookmarks;
    bool deduplicate_streams;
    bool allow_unencrypted;
} pv_protect_opts;

typedef struct {
    uint8_t *bytes;
    size_t len;
    int total_pages;
    int deduped_streams;
    bool encrypted;
} pv_combine_result;

typedef struct {
    char pdf_version[16];
    bool encrypted;
    int page_count; /* -1 if locked and password not supplied/valid */
    int V;
    int R;
    char cfm[24];
    int key_bits;
    bool encrypt_metadata;
    char permissions[128];
    char algorithm[96];
    char rating[24];
    char password_status[64];
} pv_inspect_report;

int32_t pv_compute_permissions_int(pv_permissions p);
void pv_format_permissions(int32_t p, char *out, size_t cap);

/* Combine 1..N PDFs (with optional page ranges, bookmarks, dedup, auto-unlock) & encrypt PDF 2.0 AES-256 R=6. */
bool pv_combine_and_encrypt(const pv_pdf_input *inputs, size_t count,
                            const pv_protect_opts *opts,
                            pv_combine_result *out,
                            char *err_buf, size_t err_cap);

/* Unlock ANY standard encrypted PDF (RC4-40/128, AES-128 R=4, AES-256 R=5, AES-256 R=6 incl. /ObjStm). */
bool pv_decrypt_pdf(const uint8_t *data, size_t len, const char *password,
                    uint8_t **out_bytes, size_t *out_len,
                    const char **out_role,
                    char *err_buf, size_t err_cap);

/* Inspect PDF encryption level, page count, permissions, and optionally test a password. */
bool pv_inspect_pdf(const uint8_t *data, size_t len, const char *test_password,
                    pv_inspect_report *out,
                    char *err_buf, size_t err_cap);

/* Atomic write helper (writes to temp file then atomically renames). UTF-8 path on POSIX. */
bool pv_write_file_atomic_utf8(const char *path, const uint8_t *data, size_t len,
                               char *err_buf, size_t err_cap);

#ifdef _WIN32
#include <wchar.h>
bool pv_write_file_atomic_w(const wchar_t *path, const uint8_t *data, size_t len,
                            char *err_buf, size_t err_cap);
#endif

#endif
