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
    bool sanitize_active_content; /* strip JS, OpenAction, AA, Launch, XMP, PieceInfo */
    bool add_bookmarks;
    bool deduplicate_streams;
    bool allow_unencrypted;
} pv_protect_opts;

typedef struct {
    uint8_t *bytes;
    size_t len;
    int total_pages;
    int deduped_streams;
    int sanitized_items;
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
    int32_t P;            /* raw /P permission bits (0 when unencrypted) */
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

/* ============================================================
   PDF Signing & Editing (Vector Signatures, Transparent Images,
   Selectable Text & Dates, Checkmarks, Crosses, Whiteout Boxes)
   ============================================================ */
typedef struct {
    double width;   /* visual upright width in PDF points (after /Rotate & /CropBox) */
    double height;  /* visual upright height in PDF points */
    int rotate;     /* 0, 90, 180, 270 */
} pv_page_box;

typedef enum {
    PV_EDIT_TEXT = 0,
    PV_EDIT_INK,
    PV_EDIT_IMAGE,
    PV_EDIT_RECT,
    PV_EDIT_CHECK,
    PV_EDIT_CROSS,
    /* Secure redaction: the page is REPLACED by a rendered RGB image (img_w x img_h, rgb_data)
       that already has the redaction boxes burned in. The original page content, annotations,
       thumbnail and (document-wide) form fields / structure tree are removed from the output. */
    PV_EDIT_FLATTEN
} pv_edit_kind;

typedef struct {
    pv_edit_kind kind;
    int page_index;       /* 0-based page index */
    double x, y, w, h;    /* visual top-left box in PDF points (0,0 = top-left, +y down) */
    int font_id;          /* 0=Helvetica, 1=Helvetica-Bold, 2=Times, 3=Times-BoldItalic, 4=Courier, 5=Helvetica-Oblique */
    double font_size;     /* PDF points */
    double stroke_width;  /* PDF points (for ink/check/cross) */
    uint32_t rgb;         /* 0xRRGGBB foreground/ink/fill color */
    uint32_t bg_rgb;      /* 0xRRGGBB optional background color (for text) */
    bool has_bg;          /* draw solid bg rectangle behind text */
    const char *text;     /* UTF-8 text (may contain \n for multi-line) */
    /* Vector ink points (normalized 0..1 inside x,y,w,h; NaN sentinel separates strokes) */
    const float *ink_xy;  /* pairs [x0, y0, x1, y1, ...], stroke break = [NaN, NaN] */
    size_t ink_pairs;     /* number of (x,y) pairs */
    /* Transparent RGBA image (RGB + optional 8-bit grayscale SMask alpha) */
    int img_w;
    int img_h;
    const uint8_t *rgb_data;
    size_t rgb_len;
    const uint8_t *alpha_data;
    size_t alpha_len;
    bool flate_compressed; /* true if rgb_data & alpha_data are RFC 1950 zlib streams */
} pv_pdf_edit;

/* Query visual dimensions of every page (supports encrypted PDFs if password supplied). Caller frees *out_boxes. */
bool pv_get_page_boxes(const uint8_t *data, size_t len, const char *password,
                       pv_page_box **out_boxes, size_t *out_count,
                       char *err_buf, size_t err_cap);

/* Apply visual edits (signatures, text, dates, checkmarks, whiteout) while preserving original crisp PDF content. */
bool pv_stamp_pdf(const uint8_t *data, size_t len, const char *unlock_password,
                  const pv_pdf_edit *edits, size_t edit_count,
                  uint8_t **out_bytes, size_t *out_len,
                  int *out_total_pages,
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
