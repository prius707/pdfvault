#ifndef PV_PASSWORD_H
#define PV_PASSWORD_H

#include <stddef.h>
#include <stdbool.h>

typedef enum {
    PV_PW_PQ42 = 0,     /* Post-Quantum 42-Char (~256 bits) */
    PV_PW_MAX127,       /* Max PDF 2.0 127-Char Key (~790 bits) */
    PV_PW_CLEAN32,      /* Clean Alphanumeric 32-Char (~187 bits, no symbols) */
    PV_PW_GROUPED36,    /* Vault Key 6x6 Blocks (~211 bits, easy to read/write) */
    PV_PW_PHRASE12,     /* Passphrase 12-Word BIP-39 (~142 bits, unique TitleCase words) */
    PV_PW_PHRASE8,      /* Memorable 8-Word BIP-39 (~98 bits, unique TitleCase words) */
    PV_PW_PRESET_COUNT
} pv_pw_preset;

typedef struct {
    int effective_bits;
    int score; /* 0..5 */
    int byte_len;
    bool exceeds_pdf_limit;
    char label[48];
    char crack_time_pdf[48];   /* AI + 8x GPU rig @ 1,000,000 guesses/sec (PDF R=6) */
    char crack_time_vault[48]; /* AI + 8x GPU rig @ ~5,000 guesses/sec (Argon2id 64 MiB, 4 passes) */
    char warnings[192];
} pv_pw_analysis;

/* Generate a CSPRNG password using one of the 6 presets. */
bool pv_generate_preset(pv_pw_preset preset, char *out, size_t out_cap);

/* Human-readable preset display name (for UI dropdown / CLI). */
const char *pv_preset_label(pv_pw_preset preset);
const char *pv_preset_cli_name(pv_pw_preset preset);

/* Convenience wrappers */
bool pv_generate_strong_password(int length, char *out, size_t out_cap);
bool pv_generate_passphrase(int word_count, char *out, size_t out_cap);

void pv_analyze_password(const char *pw, pv_pw_analysis *out);

#endif
