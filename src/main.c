#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "password.h"
#include "pdfcore.h"
#include "vault.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
int pv_run_win_gui(HINSTANCE hInst, int argc, wchar_t **argv);
#endif

static uint8_t *read_file_utf8(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz <= 0 || sz > (256L << 20)) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (rd != (size_t)sz) { free(buf); return NULL; }
    *out_len = rd;
    return buf;
}

static const char *basename_utf8(const char *p) {
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = s1 > s2 ? s1 : s2;
    return s ? s + 1 : p;
}

static int run_cli(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        printf("PDFVault Portable — Ultra-Tiny PDF Combiner & AES-256 (R=6) Protector\n\n"
               "USAGE:\n"
               "  combine -o <out.pdf> -pw <password> [-vault] [-view-only] [flags] <in1.pdf[::pages]> [in2.pdf ...]\n"
               "  inspect [-pw <password>] <file.pdf|file.pdfvault>\n"
               "  decrypt -o <out.pdf> -pw <password> <locked.pdf|locked.pdfvault>\n"
               "  keygen [-mode pq42|max127|clean32|grouped|phrase12|phrase8] [-all]\n");
        return 0;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "keygen") == 0) {
        pv_pw_preset preset = PV_PW_PQ42;
        bool show_all = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-random") == 0) preset = PV_PW_PQ42;
            else if (strcmp(argv[i], "-all") == 0) show_all = true;
            else if (strcmp(argv[i], "-mode") == 0 && i + 1 < argc) {
                const char *m = argv[++i];
                for (int p = 0; p < PV_PW_PRESET_COUNT; p++) {
                    if (strcmp(m, pv_preset_cli_name((pv_pw_preset)p)) == 0) preset = (pv_pw_preset)p;
                }
            }
        }
        if (show_all) {
            for (int p = 0; p < PV_PW_PRESET_COUNT; p++) {
                char pw[160];
                pv_pw_analysis an;
                if (pv_generate_preset((pv_pw_preset)p, pw, sizeof(pw))) {
                    pv_analyze_password(pw, &an);
                    printf("[%s] %s\n  %s\n  -> %s (~%d bits, %d B) | PDF R=6: %s | Argon2id: %s\n",
                           pv_preset_cli_name((pv_pw_preset)p), pv_preset_label((pv_pw_preset)p),
                           pw, an.label, an.effective_bits, an.byte_len, an.crack_time_pdf, an.crack_time_vault);
                }
            }
            return 0;
        }
        char pw[160];
        if (pv_generate_preset(preset, pw, sizeof(pw))) {
            pv_pw_analysis an;
            pv_analyze_password(pw, &an);
            printf("%s\n", pw);
            fprintf(stderr, "Preset: %s | %s (~%d bits) | PDF R=6 AI/8xGPU: %s | Argon2id: %s\n",
                    pv_preset_label(preset), an.label, an.effective_bits, an.crack_time_pdf, an.crack_time_vault);
            return 0;
        }
        return 1;
    }

    if (strcmp(cmd, "inspect") == 0) {
        const char *pw = NULL, *path = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-pw") == 0 && i + 1 < argc) pw = argv[++i];
            else path = argv[i];
        }
        if (!path) { fprintf(stderr, "Error: specify a PDF or .pdfvault file.\n"); return 1; }
        size_t len = 0;
        uint8_t *data = read_file_utf8(path, &len);
        if (!data) { fprintf(stderr, "Error: cannot read %s\n", path); return 1; }
        char err[256] = {0};
        if (pv_is_vault_file(data, len)) {
            pv_vault_report vr;
            bool ok = pv_vault_inspect(data, len, pw, &vr, err, sizeof(err));
            free(data);
            if (!ok) { fprintf(stderr, "Error: %s\n", err); return 1; }
            printf("PDFVault | KDF=Argon2id (%u MiB, t=%u, p=%u) | Cipher=AES-256-GCM | Rating=PARANOID\n",
                   vr.mem_kib / 1024u, vr.t_cost, vr.lanes);
            if (vr.password_status[0]) printf("Password Check: %s\n", vr.password_status);
            return 0;
        }
        pv_inspect_report rep;
        bool ok = pv_inspect_pdf(data, len, pw, &rep, err, sizeof(err));
        free(data);
        if (!ok) { fprintf(stderr, "Error: %s\n", err); return 1; }
        printf("PDF %s | Encrypted=%s | Pages=%d | V=%d R=%d CFM=%s | Rating=%s | %s\n",
               rep.pdf_version, rep.encrypted ? "true" : "false", rep.page_count,
               rep.V, rep.R, rep.cfm[0] ? rep.cfm : "none", rep.rating, rep.algorithm);
        if (rep.password_status[0]) printf("Password Check: %s\n", rep.password_status);
        return 0;
    }

    if (strcmp(cmd, "decrypt") == 0 || strcmp(cmd, "unlock") == 0) {
        const char *pw = NULL, *out_path = NULL, *in_path = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
            else if (strcmp(argv[i], "-pw") == 0 && i + 1 < argc) pw = argv[++i];
            else in_path = argv[i];
        }
        if (!in_path || !pw) { fprintf(stderr, "Error: usage: decrypt -o <out.pdf> -pw <pw> <in.pdf|.pdfvault>\n"); return 1; }
        if (!out_path) out_path = "unlocked.pdf";
        size_t len = 0;
        uint8_t *data = read_file_utf8(in_path, &len);
        if (!data) { fprintf(stderr, "Error: cannot read %s\n", in_path); return 1; }
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        const char *role = "Argon2id+GCM";
        char err[256] = {0};
        bool ok = pv_is_vault_file(data, len)
            ? pv_vault_decrypt(data, len, pw, &plain, &plain_len, err, sizeof(err))
            : pv_decrypt_pdf(data, len, pw, &plain, &plain_len, &role, err, sizeof(err));
        free(data);
        if (!ok) { fprintf(stderr, "Error: %s\n", err); return 1; }
        ok = pv_write_file_atomic_utf8(out_path, plain, plain_len, err, sizeof(err));
        pv_secure_zero(plain, plain_len);
        free(plain);
        if (!ok) { fprintf(stderr, "Error: %s\n", err); return 1; }
        printf("Unlocked %s (%zu bytes, %s)\n", out_path, plain_len, role ? role : "valid");
        return 0;
    }

    if (strcmp(cmd, "combine") == 0 || strcmp(cmd, "encrypt") == 0 || strcmp(cmd, "protect") == 0) {
        const char *out_path = "combined_protected.pdf";
        const char *user_pw = NULL, *owner_pw = NULL, *in_pw = NULL;
        bool gen_phrase = false, gen_rand = false, vault_mode = false;
        pv_protect_opts opts = {0};
        opts.strip_metadata = true;
        opts.add_bookmarks = true;
        opts.deduplicate_streams = true;
        /* Permissions are honor-system flags: allow everything unless -view-only is given */
        opts.perms.allow_print_high = opts.perms.allow_print_low = true;
        opts.perms.allow_copy = opts.perms.allow_modify = true;
        opts.perms.allow_annotate = opts.perms.allow_forms = opts.perms.allow_assemble = true;
        opts.perms.allow_access = true;
        bool view_only = false;

        const char **specs = (const char **)calloc((size_t)argc, sizeof(char *));
        size_t n_specs = 0;

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
            else if (strcmp(argv[i], "-pw") == 0 && i + 1 < argc) user_pw = argv[++i];
            else if (strcmp(argv[i], "-owner") == 0 && i + 1 < argc) owner_pw = argv[++i];
            else if (strcmp(argv[i], "-in-pw") == 0 && i + 1 < argc) in_pw = argv[++i];
            else if (strcmp(argv[i], "-generate") == 0) gen_phrase = true;
            else if (strcmp(argv[i], "-generate-random") == 0) gen_rand = true;
            else if (strcmp(argv[i], "-vault") == 0) vault_mode = true;
            else if (strcmp(argv[i], "-allow-print") == 0) opts.perms.allow_print_high = true;
            else if (strcmp(argv[i], "-allow-copy") == 0) opts.perms.allow_copy = true;
            else if (strcmp(argv[i], "-allow-modify") == 0) opts.perms.allow_modify = true;
            else if (strcmp(argv[i], "-allow-annotate") == 0) { opts.perms.allow_annotate = true; opts.perms.allow_forms = true; }
            else if (strcmp(argv[i], "-keep-metadata") == 0) opts.strip_metadata = false;
            else if (strcmp(argv[i], "-no-bookmarks") == 0) opts.add_bookmarks = false;
            else if (strcmp(argv[i], "-no-password") == 0) opts.allow_unencrypted = true;
            else if (strcmp(argv[i], "-view-only") == 0) view_only = true;
            else specs[n_specs++] = argv[i];
        }

        if (n_specs == 0) { free(specs); fprintf(stderr, "Error: specify at least one PDF.\n"); return 1; }
        if (view_only) {
            pv_permissions ro = {0};
            ro.allow_access = true;
            for (int i = 2; i < argc; i++) { /* -allow-* flags still re-enable individual rights */
                if (strcmp(argv[i], "-allow-print") == 0) ro.allow_print_high = true;
                else if (strcmp(argv[i], "-allow-copy") == 0) ro.allow_copy = true;
                else if (strcmp(argv[i], "-allow-modify") == 0) ro.allow_modify = true;
                else if (strcmp(argv[i], "-allow-annotate") == 0) { ro.allow_annotate = true; ro.allow_forms = true; }
            }
            opts.perms = ro;
        }

        char gen_buf[160] = {0};
        if (gen_phrase) { pv_generate_passphrase(12, gen_buf, sizeof(gen_buf)); user_pw = gen_buf; }
        else if (gen_rand) { pv_generate_strong_password(42, gen_buf, sizeof(gen_buf)); user_pw = gen_buf; }

        opts.user_password = vault_mode ? NULL : user_pw;
        opts.owner_password = vault_mode ? NULL : owner_pw;
        if (vault_mode) opts.allow_unencrypted = true;

        pv_pdf_input *ins = (pv_pdf_input *)calloc(n_specs, sizeof(pv_pdf_input));
        uint8_t **bufs = (uint8_t **)calloc(n_specs, sizeof(uint8_t *));
        char **paths = (char **)calloc(n_specs, sizeof(char *));
        bool ok = true;

        for (size_t i = 0; i < n_specs; i++) {
            const char *sep = strstr(specs[i], "::");
            size_t plen = sep ? (size_t)(sep - specs[i]) : strlen(specs[i]);
            paths[i] = (char *)malloc(plen + 1);
            memcpy(paths[i], specs[i], plen);
            paths[i][plen] = '\0';

            size_t flen = 0;
            bufs[i] = read_file_utf8(paths[i], &flen);
            if (!bufs[i]) { fprintf(stderr, "Error: cannot read %s\n", paths[i]); ok = false; break; }
            ins[i].data = bufs[i];
            ins[i].len = flen;
            ins[i].name = basename_utf8(paths[i]);
            ins[i].pages = sep ? sep + 2 : "";
            ins[i].password = in_pw;
        }

        pv_combine_result res = {0};
        char err[256] = {0};
        uint8_t *final_bytes = NULL;
        size_t final_len = 0;
        if (ok) {
            ok = pv_combine_and_encrypt(ins, n_specs, &opts, &res, err, sizeof(err));
            if (!ok) fprintf(stderr, "Error: %s\n", err);
            else { final_bytes = res.bytes; final_len = res.len; }
        }
        if (ok && vault_mode) {
            uint8_t *vbytes = NULL;
            size_t vlen = 0;
            ok = pv_vault_encrypt(res.bytes, res.len, user_pw,
                                  PV_VAULT_DEFAULT_MEM_KIB, PV_VAULT_DEFAULT_T_COST,
                                  PV_VAULT_DEFAULT_LANES, &vbytes, &vlen, err, sizeof(err));
            pv_secure_zero(res.bytes, res.len);
            free(res.bytes);
            res.bytes = NULL;
            if (!ok) fprintf(stderr, "Error: %s\n", err);
            else { final_bytes = vbytes; final_len = vlen; }
        }
        if (ok) {
            ok = pv_write_file_atomic_utf8(out_path, final_bytes, final_len, err, sizeof(err));
            if (!ok) fprintf(stderr, "Error: %s\n", err);
        }
        if (ok) {
            printf("Saved %s (%d pages, %zu bytes, deduped=%d, encrypted=%s)\n",
                   out_path, res.total_pages, final_len, res.deduped_streams,
                   vault_mode ? "Argon2id-64MiB+AES-256-GCM" : (res.encrypted ? "AES-256-R6" : "no"));
            if (gen_buf[0]) fprintf(stderr, "Generated Password: %s\n", gen_buf);
        }

        free(final_bytes);
        for (size_t i = 0; i < n_specs; i++) { free(bufs[i]); free(paths[i]); }
        free(bufs); free(paths); free(ins); free(specs);
        pv_secure_zero(gen_buf, sizeof(gen_buf));
        return ok ? 0 : 1;
    }

    fprintf(stderr, "Unknown command: %s\n", cmd);
    return 1;
}

#ifdef _WIN32
static bool is_cli_subcommand(const wchar_t *arg) {
    return _wcsicmp(arg, L"combine") == 0 || _wcsicmp(arg, L"encrypt") == 0 ||
           _wcsicmp(arg, L"protect") == 0 || _wcsicmp(arg, L"inspect") == 0 ||
           _wcsicmp(arg, L"decrypt") == 0 || _wcsicmp(arg, L"unlock") == 0 ||
           _wcsicmp(arg, L"keygen") == 0  || wcscmp(arg, L"-h") == 0 ||
           wcscmp(arg, L"--help") == 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR lpCmd, int nShow) {
    (void)hPrev; (void)lpCmd; (void)nShow;
    int argc = 0;
    wchar_t **wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!wargv) return pv_run_win_gui(hInst, 0, NULL);

    if (argc >= 2 && is_cli_subcommand(wargv[1])) {
        char **uargv = (char **)calloc((size_t)argc, sizeof(char *));
        for (int i = 0; i < argc; i++) {
            int n = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
            uargv[i] = (char *)malloc((size_t)(n > 0 ? n : 1));
            WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, uargv[i], n, NULL, NULL);
        }
        int rc = run_cli(argc, uargv);
        for (int i = 0; i < argc; i++) free(uargv[i]);
        free(uargv);
        LocalFree(wargv);
        return rc;
    }

    int rc = pv_run_win_gui(hInst, argc, wargv);
    LocalFree(wargv);
    return rc;
}
#else
int main(int argc, char **argv) {
    return run_cli(argc, argv);
}
#endif
