/* Native check that pv_secure_zero is well-defined and not optimized away.
 *
 *   zig cc -O2 -std=c11 -fsanitize=undefined,alignment -fno-sanitize-recover=all \
 *       src/crypto_portable.c tools/test_secure_zero.c -o /tmp/test_secure_zero
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "../src/crypto.h"

/* Stubs for unrelated symbols referenced by other functions in crypto_portable.c */
int pv_host_random(uint8_t *out, size_t len) { (void)out; (void)len; return -1; }
bool pv_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    (void)a; (void)b; (void)len; return false;
}

static int fail(const char *msg) {
    fprintf(stderr, "FAIL  %s\n", msg);
    return 1;
}

static int all_zero(const unsigned char *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

int main(void) {
    unsigned char buf[64];
    memset(buf, 0xA5, sizeof buf);

    /* Unaligned start: the PR's uint64_t* cast is UB here. */
    pv_secure_zero(buf + 1, 17);
    if (buf[0] != 0xA5) return fail("byte before range was wiped");
    if (!all_zero(buf + 1, 17)) return fail("unaligned range not zeroed");
    if (buf[18] != 0xA5) return fail("byte after range was wiped");

    memset(buf, 0x5A, sizeof buf);
    pv_secure_zero(buf, sizeof buf);
    if (!all_zero(buf, sizeof buf)) return fail("aligned buffer not zeroed");

    /* Stack key material that a compiler might otherwise consider dead. */
    uint8_t key[32];
    memset(key, 0x3C, sizeof key);
    pv_secure_zero(key, sizeof key);
    volatile unsigned char acc = 0;
    for (size_t i = 0; i < sizeof key; i++) acc |= key[i];
    if (acc != 0) return fail("stack key not zeroed after optimized wipe");

    pv_secure_zero(NULL, 8);
    pv_secure_zero(buf, 0);

    printf("PASS  pv_secure_zero unaligned, aligned, and dead-stack wipes\n");
    return 0;
}
