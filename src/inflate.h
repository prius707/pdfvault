#ifndef PV_INFLATE_H
#define PV_INFLATE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* Decompress an RFC 1950 zlib stream (or fallback raw RFC 1951 deflate). Caller frees *out. */
bool pv_zlib_decompress(const uint8_t *src, size_t src_len,
                        uint8_t **out, size_t *out_len);

/* Apply PDF FlateDecode /DecodeParms predictor unfilter (1=none, 2=TIFF, 10-15=PNG). Caller frees *out. */
bool pv_unpredict(const uint8_t *src, size_t src_len,
                  int predictor, int columns, int colors, int bpc,
                  uint8_t **out, size_t *out_len);

#endif
