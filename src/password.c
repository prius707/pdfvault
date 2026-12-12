#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "crypto.h"
#include "password.h"
#include "wordlist.h"

/* Unambiguous mixed alphabet (74 chars: ~6.21 bits/char; excludes 0/O/1/l/I and shell quotes/backslash) */
static const char PW_MIXED[] =
    "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?~:;.";

/* Unambiguous alphanumeric alphabet (58 chars: ~5.86 bits/char; double-click friendly, zero punctuation) */
static const char PW_ALNUM[] =
    "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

static const char PW_SYMS[] = "!@#$%&*+?=^~";

static bool rand_range(uint32_t max, uint32_t *out) {
    if (max == 0) return false;
    uint32_t limit = (0xffffffffu / max) * max;
    for (;;) {
        uint32_t v = 0;
        if (!pv_random_bytes((uint8_t *)&v, sizeof(v))) return false;
        if (v < limit) { *out = v % max; return true; }
    }
}

bool pv_generate_strong_password(int length, char *out, size_t out_cap) {
    if (length < 16) length = 16;
    if (length > 127) length = 127;
    if ((size_t)length + 1 > out_cap) return false;

    uint32_t alen = (uint32_t)(sizeof(PW_MIXED) - 1);
    for (int i = 0; i < length; i++) {
        uint32_t idx = 0;
        if (!rand_range(alen, &idx)) return false;
        out[i] = PW_MIXED[idx];
    }
    static const char *const classes[4] = {
        "abcdefghijkmnopqrstuvwxyz",
        "ABCDEFGHJKLMNPQRSTUVWXYZ",
        "23456789",
        "!@#$%^&*-_=+?~"
    };
    int used[4] = {-1, -1, -1, -1};
    for (int c = 0; c < 4; c++) {
        uint32_t pos = 0, ch = 0;
        for (;;) {
            if (!rand_range((uint32_t)length, &pos)) return false;
            bool dup = false;
            for (int j = 0; j < c; j++) if (used[j] == (int)pos) dup = true;
            if (!dup) break;
        }
        used[c] = (int)pos;
        if (!rand_range((uint32_t)strlen(classes[c]), &ch)) return false;
        out[pos] = classes[c][ch];
    }
    out[length] = '\0';
    return true;
}

static bool generate_alnum(int length, char *out, size_t out_cap) {
    if ((size_t)length + 1 > out_cap) return false;
    uint32_t alen = (uint32_t)(sizeof(PW_ALNUM) - 1);
    for (int i = 0; i < length; i++) {
        uint32_t idx = 0;
        if (!rand_range(alen, &idx)) return false;
        out[i] = PW_ALNUM[idx];
    }
    /* Ensure lower, upper, digit are all present */
    static const char *const classes[3] = {
        "abcdefghijkmnopqrstuvwxyz",
        "ABCDEFGHJKLMNPQRSTUVWXYZ",
        "23456789"
    };
    int used[3] = {-1, -1, -1};
    for (int c = 0; c < 3; c++) {
        uint32_t pos = 0, ch = 0;
        for (;;) {
            if (!rand_range((uint32_t)length, &pos)) return false;
            bool dup = false;
            for (int j = 0; j < c; j++) if (used[j] == (int)pos) dup = true;
            if (!dup) break;
        }
        used[c] = (int)pos;
        if (!rand_range((uint32_t)strlen(classes[c]), &ch)) return false;
        out[pos] = classes[c][ch];
    }
    out[length] = '\0';
    return true;
}

static bool generate_grouped_blocks(int blocks, int block_len, char *out, size_t out_cap) {
    int total_chars = blocks * block_len + (blocks - 1);
    if ((size_t)total_chars + 1 > out_cap) return false;
    char raw[64];
    if (!generate_alnum(blocks * block_len, raw, sizeof(raw))) return false;
    int pos = 0, rpos = 0;
    for (int b = 0; b < blocks; b++) {
        if (b > 0) out[pos++] = '-';
        for (int k = 0; k < block_len; k++) out[pos++] = raw[rpos++];
    }
    out[pos] = '\0';
    pv_secure_zero(raw, sizeof(raw));
    return true;
}

/* Generates unique Title-Cased BIP-39 words (zero repeats) + random 2 digits + random symbol */
bool pv_generate_passphrase(int word_count, char *out, size_t out_cap) {
    if (word_count < 6) word_count = 6;
    if (word_count > 14) word_count = 14;

    uint32_t picked[16];
    for (int i = 0; i < word_count; i++) {
        for (;;) {
            uint32_t idx = 0;
            if (!rand_range(PV_WORDLIST_COUNT, &idx)) return false;
            bool dup = false;
            for (int j = 0; j < i; j++) if (picked[j] == idx) dup = true;
            if (!dup) { picked[i] = idx; break; }
        }
    }

    size_t pos = 0;
    for (int i = 0; i < word_count; i++) {
        const char *w = pv_wordlist_get(picked[i]);
        size_t wlen = strlen(w);
        if (pos + wlen + 8 >= out_cap) return false;
        if (i > 0) out[pos++] = '-';
        out[pos++] = (char)toupper((unsigned char)w[0]);
        if (wlen > 1) { memcpy(out + pos, w + 1, wlen - 1); pos += wlen - 1; }
    }
    uint32_t suf = 0, sym = 0;
    if (!rand_range(90, &suf) || !rand_range((uint32_t)(sizeof(PW_SYMS) - 1), &sym)) return false;
    suf += 10;
    out[pos++] = '-';
    out[pos++] = (char)('0' + (suf / 10));
    out[pos++] = (char)('0' + (suf % 10));
    out[pos++] = PW_SYMS[sym];
    out[pos] = '\0';
    pv_secure_zero(picked, sizeof(picked));
    return true;
}

bool pv_generate_preset(pv_pw_preset preset, char *out, size_t out_cap) {
    switch (preset) {
        case PV_PW_PQ42:      return pv_generate_strong_password(42, out, out_cap);
        case PV_PW_MAX127:    return pv_generate_strong_password(127, out, out_cap);
        case PV_PW_CLEAN32:   return generate_alnum(32, out, out_cap);
        case PV_PW_GROUPED36: return generate_grouped_blocks(6, 6, out, out_cap);
        case PV_PW_PHRASE12:  return pv_generate_passphrase(12, out, out_cap);
        case PV_PW_PHRASE8:   return pv_generate_passphrase(8, out, out_cap);
        default:              return pv_generate_strong_password(42, out, out_cap);
    }
}

const char *pv_preset_label(pv_pw_preset preset) {
    switch (preset) {
        case PV_PW_PQ42:      return "42 chars · mixed (~256 bits)";
        case PV_PW_MAX127:    return "127 chars · PDF max (~790 bits)";
        case PV_PW_CLEAN32:   return "32 chars · alphanumeric (~187 bits)";
        case PV_PW_GROUPED36: return "6x6 blocks · readable (~211 bits)";
        case PV_PW_PHRASE12:  return "12 words · BIP-39 (~142 bits)";
        case PV_PW_PHRASE8:   return "8 words · BIP-39 (~98 bits)";
        default:              return "42 chars · mixed (~256 bits)";
    }
}

const char *pv_preset_cli_name(pv_pw_preset preset) {
    switch (preset) {
        case PV_PW_PQ42:      return "pq42";
        case PV_PW_MAX127:    return "max127";
        case PV_PW_CLEAN32:   return "clean32";
        case PV_PW_GROUPED36: return "grouped";
        case PV_PW_PHRASE12:  return "phrase12";
        case PV_PW_PHRASE8:   return "phrase8";
        default:              return "pq42";
    }
}

static void format_crack_time(int bits, double guesses_per_sec, char *out, size_t cap) {
    double log10_sec = ((double)bits - 1.0) * 0.3010299956639812 - log10(guesses_per_sec);
    if (bits <= 0 || log10_sec < 0.0) {
        snprintf(out, cap, "< 1 second (Instant)");
        return;
    }
    if (log10_sec < 1.778) {
        snprintf(out, cap, "~%.0f seconds", pow(10.0, log10_sec));
        return;
    }
    if (log10_sec < 3.556) {
        snprintf(out, cap, "~%.0f minutes", pow(10.0, log10_sec) / 60.0);
        return;
    }
    if (log10_sec < 4.936) {
        snprintf(out, cap, "~%.1f hours", pow(10.0, log10_sec) / 3600.0);
        return;
    }
    if (log10_sec < 7.499) {
        snprintf(out, cap, "~%.0f days", pow(10.0, log10_sec) / 86400.0);
        return;
    }
    double log10_years = log10_sec - 7.499094;
    if (log10_years < 6.0) {
        snprintf(out, cap, "~%.0f years", pow(10.0, log10_years));
    } else if (log10_years < 9.0) {
        snprintf(out, cap, "~%.1f million years", pow(10.0, log10_years - 6.0));
    } else if (log10_years < 12.0) {
        snprintf(out, cap, "~%.1f billion yrs", pow(10.0, log10_years - 9.0));
    } else {
        snprintf(out, cap, "~10^%.0f yrs", floor(log10_years));
    }
}

static void append_warn(char *buf, size_t cap, const char *msg) {
    size_t cur = strlen(buf);
    if (cur > 0 && cur + 2 < cap) { strcat(buf, "; "); cur += 2; }
    if (cur + strlen(msg) + 1 < cap) strcat(buf, msg);
}

static bool has_year(const char *s, size_t n) {
    for (size_t i = 0; i + 4 <= n; i++) {
        if (((s[i] == '1' && s[i+1] == '9') ||
             (s[i] == '2' && s[i+1] == '0' && s[i+2] >= '0' && s[i+2] <= '3')) &&
            isdigit((unsigned char)s[i+2]) && isdigit((unsigned char)s[i+3])) {
            return true;
        }
    }
    return false;
}

static bool is_word_digits_pattern(const char *s, size_t n) {
    if (n < 4 || !isupper((unsigned char)s[0])) return false;
    size_t i = 1;
    while (i < n && islower((unsigned char)s[i])) i++;
    if (i < 2) return false;
    size_t ds = i;
    while (i < n && isdigit((unsigned char)s[i])) i++;
    size_t dc = i - ds;
    if (dc < 1 || dc > 4) return false;
    if (i == n) return true;
    return (i == n - 1 && strchr("!@#$%^&*", s[i]) != NULL);
}

/* Detects hyphen/space-separated dictionary-word passphrases (lowercase or TitleCase) */
static bool looks_like_word_passphrase(const char *pw, size_t n, int *out_words, int *out_extra_bits) {
    if (!strchr(pw, '-') && !strchr(pw, ' ')) return false;
    int words = 0, extra_digits = 0, extra_syms = 0, non_word_segments = 0;
    size_t i = 0;
    while (i < n) {
        if (pw[i] == '-' || pw[i] == ' ') { i++; continue; }
        size_t start = i;
        while (i < n && pw[i] != '-' && pw[i] != ' ') i++;
        size_t slen = i - start;

        /* Check if segment is purely a lowercase or TitleCase alphabetic word (>=3 letters) */
        bool alpha_word = (slen >= 3 && isalpha((unsigned char)pw[start]));
        for (size_t k = start + 1; alpha_word && k < i; k++) {
            if (!islower((unsigned char)pw[k])) alpha_word = false;
        }
        if (alpha_word) {
            words++;
        } else {
            non_word_segments++;
            for (size_t k = start; k < i; k++) {
                if (isdigit((unsigned char)pw[k])) extra_digits++;
                else if (!isalpha((unsigned char)pw[k])) extra_syms++;
                else return false; /* mixed random alphanumeric block (like 6x6 grouped key) */
            }
        }
    }
    /* 2+ dictionary words already make a passphrase: score them per word (~11 bits each),
       not per character ("tiger-apple-violin" is ~33 bits, not ~75) */
    if (words >= 2 && non_word_segments <= 2) {
        *out_words = words;
        *out_extra_bits = (int)llround((double)extra_digits * 3.32 + (double)extra_syms * 3.6);
        return true;
    }
    return false;
}

/* Detects fixed-separator alphanumeric key blocks (e.g. XXXXXX-XXXXXX-...) so
 * structural hyphens aren't over-counted as random 32-symbol pool entropy. */
static bool looks_like_grouped_alnum(const char *pw, size_t n, int *out_alnum) {
    int groups = 0, alnum = 0, cur = 0;
    bool has_dash = false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)pw[i];
        if (c == '-') {
            if (cur == 0) return false;
            has_dash = true;
            groups++;
            cur = 0;
        } else if (isalnum(c)) {
            alnum++;
            cur++;
        } else {
            return false;
        }
    }
    if (!has_dash || cur == 0) return false;
    groups++;
    if (groups >= 3 && alnum >= 12) {
        *out_alnum = alnum;
        return true;
    }
    return false;
}

void pv_analyze_password(const char *pw, pv_pw_analysis *out) {
    memset(out, 0, sizeof(*out));
    if (!pw || !pw[0]) {
        strcpy(out->label, "Empty");
        return;
    }

    size_t n = strlen(pw);
    out->byte_len = (int)n;
    out->exceeds_pdf_limit = (n > 127);

    bool has_lo = false, has_hi = false, has_dig = false, has_sym = false, has_sp = false, has_uni = false;
    int freq[256] = {0};
    int chars = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)pw[i];
        freq[c]++;
        if ((c & 0xc0) != 0x80) chars++;
        if (c >= 0x80) has_uni = true;
        else if (islower(c)) has_lo = true;
        else if (isupper(c)) has_hi = true;
        else if (isdigit(c)) has_dig = true;
        else if (isspace(c)) has_sp = true;
        else has_sym = true;
    }

    int pool = (has_lo ? 26 : 0) + (has_hi ? 26 : 0) + (has_dig ? 10 : 0) +
               (has_sym ? 32 : 0) + (has_sp ? 1 : 0) + (has_uni ? 64 : 0);
    if (pool < 10) pool = 10;

    double shannon = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)n;
            shannon -= p * log2(p);
        }
    }

    double raw_bits = (double)chars * log2((double)pool);
    double shannon_bits = (double)n * shannon;
    double eff = raw_bits;
    double div_cap = shannon_bits * 1.65 + log2((double)pool) * 2.0;
    if (div_cap < eff) eff = div_cap;

    int pw_words = 0, pw_extra = 0, grp_alnum = 0;
    if (looks_like_word_passphrase(pw, n, &pw_words, &pw_extra)) {
        double word_cap = (double)pw_words * 11.0 + (double)pw_extra;
        if (word_cap < eff) eff = word_cap;
    } else if (looks_like_grouped_alnum(pw, n, &grp_alnum)) {
        int grp_pool = (has_lo ? 26 : 0) + (has_hi ? 26 : 0) + (has_dig ? 10 : 0);
        if (grp_pool < 10) grp_pool = 10;
        double grp_cap = (double)grp_alnum * log2((double)grp_pool);
        if (grp_cap < eff) eff = grp_cap;
    }

    if (chars < 12) {
        append_warn(out->warnings, sizeof(out->warnings), "short (<12 chars)");
        eff *= 0.70;
    }

    char lower[256];
    size_t ln = n < 255 ? n : 255;
    for (size_t i = 0; i < ln; i++) lower[i] = (char)tolower((unsigned char)pw[i]);
    lower[ln] = '\0';

    static const char *const roots[] = {
        "password","passw0rd","qwerty","letmein","welcome","admin","secret",
        "dragon","monkey","iloveyou","trustno1","sunshine","princess","master", NULL
    };
    double penalty = 0.0;
    for (int i = 0; roots[i]; i++) {
        if (strncmp(lower, roots[i], strlen(roots[i])) == 0) {
            append_warn(out->warnings, sizeof(out->warnings), "common root (AI cracks instantly)");
            penalty += 38.0;
            break;
        }
    }
    static const char *const seqs[] = {
        "1234","2345","3456","4567","5678","6789","0123","qwert","asdfg","zxcvb","abcd", NULL
    };
    for (int i = 0; seqs[i]; i++) {
        if (strstr(lower, seqs[i])) {
            append_warn(out->warnings, sizeof(out->warnings), "keyboard/number sequence");
            penalty += 20.0;
            break;
        }
    }
    if (has_year(pw, n) && chars < 20) {
        append_warn(out->warnings, sizeof(out->warnings), "year pattern");
        penalty += 15.0;
    }
    for (size_t i = 0; i + 2 < n; i++) {
        if (pw[i] == pw[i+1] && pw[i] == pw[i+2]) {
            append_warn(out->warnings, sizeof(out->warnings), "repeated chars");
            penalty += 12.0;
            break;
        }
    }
    if (is_word_digits_pattern(pw, n)) {
        append_warn(out->warnings, sizeof(out->warnings), "predictable Word+Digits pattern");
        penalty += 32.0;
    }
    if (out->exceeds_pdf_limit) {
        append_warn(out->warnings, sizeof(out->warnings), "PDF truncates after 127 bytes");
    }

    int bits = (int)llround(eff - penalty);
    if (bits < 0) bits = 0;
    if (bits > 256) bits = 256;
    out->effective_bits = bits;

    format_crack_time(bits, 1000000.0, out->crack_time_pdf, sizeof(out->crack_time_pdf));
    /* Argon2id 64 MiB x 4 passes is memory-bandwidth bound: ~768 MiB of traffic per guess, so a
       high-end GPU manages on the order of 500-1000 guesses/s. 8 GPUs ~= 5,000 guesses/s. */
    format_crack_time(bits, 5000.0, out->crack_time_vault, sizeof(out->crack_time_vault));

    if (bits >= 240) { out->score = 5; strcpy(out->label, "Maximum (256-bit)"); }
    else if (bits >= 115) { out->score = 5; strcpy(out->label, "Strong"); }
    else if (bits >= 80) { out->score = 4; strcpy(out->label, "Good"); }
    else if (bits >= 60) { out->score = 3; strcpy(out->label, "Fair"); }
    else if (bits >= 40) { out->score = 2; strcpy(out->label, "Weak"); }
    else { out->score = 1; strcpy(out->label, "Very weak"); }
}
