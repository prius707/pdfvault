#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "crypto.h"
#include "password.h"
#include "pdfcore.h"
#include "vault.h"

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif
#ifndef PBM_SETSTATE
#define PBM_SETSTATE (WM_USER + 16)
#define PBST_NORMAL 0x0001
#define PBST_ERROR  0x0002
#define PBST_PAUSED 0x0003
#endif
#ifndef PBM_SETMARQUEE
#define PBM_SETMARQUEE (WM_USER + 10)
#endif
#ifndef PBS_MARQUEE
#define PBS_MARQUEE 0x08
#endif

#define WM_APP_WORK_DONE (WM_APP + 1)
#define TIMER_CLIP_CLEAR 1

/* Control IDs */
enum {
    ID_LIST_FILES = 101,
    ID_BTN_ADD,
    ID_BTN_UP,
    ID_BTN_DOWN,
    ID_BTN_RANGE,
    ID_BTN_REMOVE,
    ID_BTN_CLEAR,
    ID_CHK_BATCH,

    ID_EDIT_USERPW = 201,
    ID_EDIT_CONFIRMPW,
    ID_EDIT_OWNERPW,
    ID_CHK_SHOWPW,
    ID_CMB_GEN_PRESET,
    ID_BTN_GENERATE,
    ID_BTN_COPYPW,
    ID_PROG_STRENGTH,
    ID_LBL_STRENGTH,

    ID_CHK_PRINT = 301,
    ID_CHK_COPY,
    ID_CHK_MODIFY,
    ID_CHK_ANNOTATE,
    ID_CHK_STRIPMETA,
    ID_CHK_BOOKMARKS,
    ID_CHK_ANTISCREEN,
    ID_CHK_AUTOCLEAR,
    ID_CHK_VAULTMODE,

    ID_BTN_PROTECT = 401,
    ID_BTN_INSPECT,
    ID_BTN_UNLOCK,
    ID_PROG_BUSY,
    ID_LBL_STATUS
};

typedef struct {
    wchar_t path[MAX_PATH * 4];
    char name_utf8[260];
    char pages_range[64];
    char unlock_pw[256];
    int page_count;
    bool was_encrypted;
    char enc_note[64];
    size_t file_size;
} file_entry;

typedef struct {
    HINSTANCE hInst;
    HWND hwnd;
    HFONT font;
    HFONT bold;
    int dpi;
    bool busy;

    file_entry *files;
    size_t file_count;
    size_t file_cap;

    HWND hList;
    HWND hBatch;
    HWND hUserPW;
    HWND hConfirmPW;
    HWND hOwnerPW;
    HWND hShowPW;
    HWND hGenPreset;
    HWND hProgStrength;
    HWND hLblStrength;
    HWND hPrint;
    HWND hCopy;
    HWND hModify;
    HWND hAnnotate;
    HWND hStripMeta;
    HWND hBookmarks;
    HWND hAntiScreen;
    HWND hAutoClear;
    HWND hVaultMode;
    HWND hBtnProtect;
    HWND hBtnInspect;
    HWND hBtnUnlock;
    HWND hProgBusy;
    HWND hStatus;

    wchar_t last_copied_pw[256];
    bool gen_unsaved; /* generated password never copied/revealed: block Protect (lockout guard) */
} app_state;

static app_state g_app;

/* --- UTF-8 / UTF-16 helpers --- */
static void w2u8(const wchar_t *w, char *out, size_t cap) {
    if (!w || !w[0]) { if (cap) out[0] = '\0'; return; }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    out[cap - 1] = '\0';
}

static void u82w(const char *u, wchar_t *out, size_t cap) {
    if (!u || !u[0]) { if (cap) out[0] = L'\0'; return; }
    MultiByteToWideChar(CP_UTF8, 0, u, -1, out, (int)cap);
    out[cap - 1] = L'\0';
}

static int S(int px) { return (px * g_app.dpi) / 96; }

static bool is_checked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }
static void set_checked(HWND h, bool on) { SendMessageW(h, BM_SETCHECK, on ? BST_CHECKED : BST_UNCHECKED, 0); }

static void get_edit_u8(HWND h, char *out, size_t cap) {
    wchar_t wbuf[512];
    GetWindowTextW(h, wbuf, 512);
    w2u8(wbuf, out, cap);
    pv_secure_zero(wbuf, sizeof(wbuf));
}

static uint8_t *read_file_w(const wchar_t *path, size_t *out_len) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (256LL << 20)) {
        CloseHandle(h);
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz.QuadPart);
    if (!buf) { CloseHandle(h); return NULL; }
    size_t got = 0;
    while (got < (size_t)sz.QuadPart) {
        DWORD chunk = ((size_t)sz.QuadPart - got) > (1u << 24) ? (1u << 24) : (DWORD)((size_t)sz.QuadPart - got);
        DWORD rd = 0;
        if (!ReadFile(h, buf + got, chunk, &rd, NULL) || rd == 0) {
            free(buf); CloseHandle(h); return NULL;
        }
        got += rd;
    }
    CloseHandle(h);
    *out_len = got;
    return buf;
}

static void set_status_u8(const char *msg) {
    wchar_t w[512];
    u82w(msg, w, 512);
    SetWindowTextW(g_app.hStatus, w);
}

static void msgbox_u8(const wchar_t *title, const char *body, UINT flags) {
    wchar_t wb[2048];
    u82w(body, wb, 2048);
    MessageBoxW(g_app.hwnd, wb, title, flags);
}

/* --- Compact Native Modal Input Dialog (for Password or Page Range) --- */
typedef struct {
    const wchar_t *title;
    const wchar_t *prompt;
    bool mask;
    wchar_t value[256];
    bool accepted;
    HWND hEdit;
} input_dlg_ctx;

static LRESULT CALLBACK input_dlg_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    input_dlg_ctx *ctx = (input_dlg_ctx *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
        case WM_CREATE: {
            CREATESTRUCTW *cs = (CREATESTRUCTW *)lParam;
            ctx = (input_dlg_ctx *)cs->lpCreateParams;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)ctx);
            HWND hLbl = CreateWindowExW(0, L"STATIC", ctx->prompt, WS_CHILD | WS_VISIBLE,
                                        S(14), S(12), S(350), S(34), hwnd, NULL, g_app.hInst, NULL);
            SendMessageW(hLbl, WM_SETFONT, (WPARAM)g_app.font, TRUE);

            DWORD estyle = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | (ctx->mask ? ES_PASSWORD : 0);
            ctx->hEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", ctx->value, estyle,
                                         S(14), S(50), S(350), S(25), hwnd, (HMENU)10, g_app.hInst, NULL);
            SendMessageW(ctx->hEdit, WM_SETFONT, (WPARAM)g_app.font, TRUE);

            HWND hOk = CreateWindowExW(0, L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                       S(198), S(86), S(80), S(28), hwnd, (HMENU)IDOK, g_app.hInst, NULL);
            HWND hCancel = CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                           S(284), S(86), S(80), S(28), hwnd, (HMENU)IDCANCEL, g_app.hInst, NULL);
            SendMessageW(hOk, WM_SETFONT, (WPARAM)g_app.bold, TRUE);
            SendMessageW(hCancel, WM_SETFONT, (WPARAM)g_app.font, TRUE);
            SetFocus(ctx->hEdit);
            return 0;
        }
        case WM_COMMAND:
            if (LOWORD(wParam) == IDOK) {
                GetWindowTextW(ctx->hEdit, ctx->value, 256);
                ctx->accepted = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (LOWORD(wParam) == IDCANCEL) {
                ctx->accepted = false;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        case WM_CLOSE:
            if (ctx) ctx->accepted = false;
            DestroyWindow(hwnd);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static bool show_input_dialog(const wchar_t *title, const wchar_t *prompt, bool mask,
                              wchar_t *inout_val, size_t cap) {
    static bool cls_reg = false;
    if (!cls_reg) {
        WNDCLASSEXW wc = {0};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = input_dlg_proc;
        wc.hInstance = g_app.hInst;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"PDFVaultInputDlg";
        RegisterClassExW(&wc);
        cls_reg = true;
    }

    input_dlg_ctx ctx = {0};
    ctx.title = title;
    ctx.prompt = prompt;
    ctx.mask = mask;
    if (inout_val && inout_val[0]) wcsncpy(ctx.value, inout_val, 255);

    RECT pr = {0};
    GetWindowRect(g_app.hwnd, &pr);
    int w = S(392), h = S(162);
    int x = pr.left + (pr.right - pr.left - w) / 2;
    int y = pr.top + (pr.bottom - pr.top - h) / 2;

    EnableWindow(g_app.hwnd, FALSE);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"PDFVaultInputDlg", title,
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, g_app.hwnd, NULL, g_app.hInst, &ctx);
    if (is_checked(g_app.hAntiScreen)) {
        SetWindowDisplayAffinity(dlg, WDA_EXCLUDEFROMCAPTURE);
    }

    MSG m;
    while (IsWindow(dlg) && GetMessageW(&m, NULL, 0, 0) > 0) {
        if (m.message == WM_KEYDOWN && m.wParam == VK_ESCAPE) {
            SendMessageW(dlg, WM_CLOSE, 0, 0);
            continue;
        }
        if (!IsDialogMessageW(dlg, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    EnableWindow(g_app.hwnd, TRUE);
    SetForegroundWindow(g_app.hwnd);

    if (ctx.accepted && inout_val) {
        wcsncpy(inout_val, ctx.value, cap - 1);
        inout_val[cap - 1] = L'\0';
    }
    pv_secure_zero(ctx.value, sizeof(ctx.value));
    return ctx.accepted;
}

/* --- Clipboard Privacy Hardening (Exclude from Win+V History & Cloud Sync + 30s Auto-Clear) --- */
static bool copy_secret_to_clipboard(const wchar_t *text) {
    if (!OpenClipboard(g_app.hwnd)) return false;
    EmptyClipboard();

    size_t len = wcslen(text) + 1;
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len * sizeof(wchar_t));
    if (!hMem) { CloseClipboard(); return false; }
    wchar_t *dst = (wchar_t *)GlobalLock(hMem);
    if (dst) { memcpy(dst, text, len * sizeof(wchar_t)); GlobalUnlock(hMem); }
    SetClipboardData(CF_UNICODETEXT, hMem);

    /* Tell Windows 10/11 Clipboard History & Cloud Clipboard NOT to record this secret */
    UINT fmtExcl  = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    UINT fmtHist  = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    UINT fmtCloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    UINT fmts[3] = { fmtExcl, fmtHist, fmtCloud };
    for (int i = 0; i < 3; i++) {
        if (!fmts[i]) continue;
        HGLOBAL hFlag = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
        if (hFlag) {
            DWORD *p = (DWORD *)GlobalLock(hFlag);
            if (p) { *p = 0; GlobalUnlock(hFlag); }
            SetClipboardData(fmts[i], hFlag);
        }
    }
    CloseClipboard();

    wcsncpy(g_app.last_copied_pw, text, 255);
    g_app.last_copied_pw[255] = L'\0';
    SetTimer(g_app.hwnd, TIMER_CLIP_CLEAR, 30000, NULL);
    return true;
}

static void auto_clear_clipboard_if_matching(void) {
    KillTimer(g_app.hwnd, TIMER_CLIP_CLEAR);
    if (!g_app.last_copied_pw[0]) return;
    if (OpenClipboard(g_app.hwnd)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        if (h) {
            const wchar_t *cur = (const wchar_t *)GlobalLock(h);
            if (cur && wcscmp(cur, g_app.last_copied_pw) == 0) {
                GlobalUnlock(h);
                EmptyClipboard();
                set_status_u8("Clipboard automatically cleared after 30s for security.");
            } else if (cur) {
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
    }
    pv_secure_zero(g_app.last_copied_pw, sizeof(g_app.last_copied_pw));
}

/* --- ListView Management --- */
static void refresh_listview(int select_idx) {
    ListView_DeleteAllItems(g_app.hList);
    for (size_t i = 0; i < g_app.file_count; i++) {
        file_entry *fe = &g_app.files[i];
        wchar_t col0[320], col1[64], col2[64];
        wchar_t wname[260];
        u82w(fe->name_utf8, wname, 260);
        swprintf(col0, 320, L"%zu. %ls (%.1f KB)", i + 1, wname, (double)fe->file_size / 1024.0);

        if (fe->page_count >= 0) {
            if (fe->was_encrypted) swprintf(col1, 64, L"%d (Unlocked)", fe->page_count);
            else swprintf(col1, 64, L"%d", fe->page_count);
        } else {
            u82w(fe->enc_note[0] ? fe->enc_note : "Locked", col1, 64);
        }

        u82w(fe->pages_range[0] ? fe->pages_range : "all", col2, 64);

        LVITEMW item = {0};
        item.mask = LVIF_TEXT;
        item.iItem = (int)i;
        item.pszText = col0;
        ListView_InsertItem(g_app.hList, &item);
        ListView_SetItemText(g_app.hList, (int)i, 1, col1);
        ListView_SetItemText(g_app.hList, (int)i, 2, col2);
    }
    if (select_idx >= 0 && (size_t)select_idx < g_app.file_count) {
        ListView_SetItemState(g_app.hList, select_idx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
}

static int get_selected_index(void) {
    return ListView_GetNextItem(g_app.hList, -1, LVNI_SELECTED);
}

static void add_pdf_path(const wchar_t *path) {
    size_t flen = 0;
    uint8_t *data = read_file_w(path, &flen);
    if (!data) return;

    pv_inspect_report rep;
    char err[256] = {0};
    if (!pv_inspect_pdf(data, flen, NULL, &rep, err, sizeof(err))) {
        free(data);
        char msg[384];
        snprintf(msg, sizeof(msg), "Skipped file: %s", err);
        set_status_u8(msg);
        return;
    }

    if (g_app.file_count >= g_app.file_cap) {
        size_t ncap = g_app.file_cap ? g_app.file_cap * 2 : 16;
        file_entry *nf = (file_entry *)realloc(g_app.files, ncap * sizeof(file_entry));
        if (!nf) { free(data); return; }
        g_app.files = nf;
        g_app.file_cap = ncap;
    }

    file_entry fe = {0};
    wcsncpy(fe.path, path, MAX_PATH * 4 - 1);
    const wchar_t *slash = wcsrchr(path, L'\\');
    const wchar_t *base = slash ? slash + 1 : path;
    w2u8(base, fe.name_utf8, sizeof(fe.name_utf8));
    strcpy(fe.pages_range, "all");
    fe.page_count = rep.page_count;
    fe.was_encrypted = rep.encrypted;
    fe.file_size = flen;

    if (rep.encrypted) {
        snprintf(fe.enc_note, sizeof(fe.enc_note), "Locked (V%d/R%d)", rep.V, rep.R);
        wchar_t prompt[384], wpw[256] = {0};
        swprintf(prompt, 384, L"\"%ls\" is encrypted (%hs).\nEnter its password to unlock & upgrade/combine it:", base, rep.rating);
        if (show_input_dialog(L"Unlock Source PDF", prompt, true, wpw, 256)) {
            char upw[256];
            w2u8(wpw, upw, sizeof(upw));
            pv_secure_zero(wpw, sizeof(wpw));
            pv_inspect_report rep2;
            if (pv_inspect_pdf(data, flen, upw, &rep2, err, sizeof(err)) &&
                strncmp(rep2.password_status, "VALID", 5) == 0) {
                strncpy(fe.unlock_pw, upw, sizeof(fe.unlock_pw) - 1);
                fe.page_count = rep2.page_count;
            } else {
                msgbox_u8(L"Incorrect Password", "Could not unlock that source PDF with the password entered.", MB_OK | MB_ICONERROR);
                pv_secure_zero(upw, sizeof(upw));
                free(data);
                return;
            }
            pv_secure_zero(upw, sizeof(upw));
        } else {
            free(data);
            return;
        }
    }

    free(data);
    g_app.files[g_app.file_count++] = fe;
}

static void update_strength_ui(void) {
    char pw[256];
    get_edit_u8(g_app.hUserPW, pw, sizeof(pw));
    bool vault = is_checked(g_app.hVaultMode);
    if (!pw[0]) {
        SendMessageW(g_app.hProgStrength, PBM_SETPOS, 0, 0);
        SetWindowTextW(g_app.hLblStrength,
                       vault ? L"Strength: Argon2id (64 MB RAM) + AES-256-GCM (~50,000x slower for AI/GPUs)."
                             : L"Strength: Pick a generator preset and click Generate (stays hidden by default).");
        return;
    }
    pv_pw_analysis an;
    pv_analyze_password(pw, &an);
    pv_secure_zero(pw, sizeof(pw));

    int pos = an.effective_bits;
    if (pos > 128) pos = 128;
    if (pos < 8) pos = 8;
    SendMessageW(g_app.hProgStrength, PBM_SETSTATE,
                 an.score <= 2 ? PBST_ERROR : (an.score == 3 ? PBST_PAUSED : PBST_NORMAL), 0);
    SendMessageW(g_app.hProgStrength, PBM_SETPOS, (WPARAM)pos, 0);

    const char *ct = vault ? an.crack_time_vault : an.crack_time_pdf;
    char txt[384];
    if (an.warnings[0]) {
        snprintf(txt, sizeof(txt), "%s (~%d bits) • AI/8xGPU: %s • %s",
                 an.label, an.effective_bits, ct, an.warnings);
    } else {
        snprintf(txt, sizeof(txt), "%s (~%d bits, %d/127 B) • AI/8xGPU: %s",
                 an.label, an.effective_bits, an.byte_len, ct);
    }
    wchar_t w[384];
    u82w(txt, w, 384);
    SetWindowTextW(g_app.hLblStrength, w);
}

static void update_primary_btn_label(void) {
    bool batch = is_checked(g_app.hBatch);
    bool vault = is_checked(g_app.hVaultMode);
    if (batch && vault) SetWindowTextW(g_app.hBtnProtect, L"Batch-Vault (Argon2id)...");
    else if (batch) SetWindowTextW(g_app.hBtnProtect, L"Batch-Encrypt PDFs...");
    else if (vault) SetWindowTextW(g_app.hBtnProtect, L"Combine && Vault (Argon2id)...");
    else SetWindowTextW(g_app.hBtnProtect, L"Combine && Encrypt PDF...");
}

/* --- File Dialogs --- */
static bool open_files_dialog(bool multi, bool include_vault, const wchar_t *title, wchar_t *buf, DWORD cap) {
    buf[0] = L'\0';
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_app.hwnd;
    ofn.lpstrFilter = include_vault
        ? L"PDF & Vault Files (*.pdf;*.pdfvault)\0*.pdf;*.pdfvault\0PDF Files (*.pdf)\0*.pdf\0PDFVault (*.pdfvault)\0*.pdfvault\0All Files (*.*)\0*.*\0"
        : L"PDF Files (*.pdf)\0*.pdf\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = cap;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | (multi ? OFN_ALLOWMULTISELECT : 0);
    return GetOpenFileNameW(&ofn) != 0;
}

static bool save_output_dialog(bool vault_mode, const wchar_t *def_name, const wchar_t *title, wchar_t *out, DWORD cap) {
    wcsncpy(out, def_name, cap - 1);
    out[cap - 1] = L'\0';
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_app.hwnd;
    ofn.lpstrFilter = vault_mode
        ? L"PDFVault Encrypted Container (*.pdfvault)\0*.pdfvault\0"
        : L"PDF Files (*.pdf)\0*.pdf\0";
    ofn.lpstrFile = out;
    ofn.nMaxFile = cap;
    ofn.lpstrTitle = title;
    ofn.lpstrDefExt = vault_mode ? L"pdfvault" : L"pdf";
    ofn.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    return GetSaveFileNameW(&ofn) != 0;
}

static bool pick_folder_dialog(const wchar_t *title, wchar_t *out_dir) {
    BROWSEINFOW bi = {0};
    bi.hwndOwner = g_app.hwnd;
    bi.lpszTitle = title;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return false;
    bool ok = SHGetPathFromIDListW(pidl, out_dir) != 0;
    CoTaskMemFree(pidl);
    return ok;
}

/* --- Background Worker Thread (Keeps GUI Responsive on Large 100MB+ PDFs) --- */
typedef struct {
    bool batch_mode;
    bool vault_mode;
    file_entry *files;
    size_t count;
    wchar_t out_path[MAX_PATH * 4];
    char user_pw[256];
    char owner_pw[256];
    pv_permissions perms;
    bool strip_meta;
    bool add_bookmarks;

    bool ok;
    char summary[1024];
} work_job;

static DWORD WINAPI protect_worker_thread(LPVOID param) {
    work_job *job = (work_job *)param;
    char err[256] = {0};

    pv_protect_opts opts = {0};
    opts.user_password = job->vault_mode ? NULL : job->user_pw;
    opts.owner_password = job->vault_mode ? NULL : job->owner_pw;
    opts.allow_unencrypted = job->vault_mode;
    opts.perms = job->perms;
    opts.strip_metadata = job->strip_meta;
    opts.add_bookmarks = job->add_bookmarks;
    opts.deduplicate_streams = true;

    if (!job->batch_mode) {
        pv_pdf_input *ins = (pv_pdf_input *)calloc(job->count, sizeof(pv_pdf_input));
        uint8_t **bufs = (uint8_t **)calloc(job->count, sizeof(uint8_t *));
        bool read_ok = (ins && bufs);
        for (size_t i = 0; read_ok && i < job->count; i++) {
            size_t len = 0;
            bufs[i] = read_file_w(job->files[i].path, &len);
            if (!bufs[i]) {
                snprintf(job->summary, sizeof(job->summary), "Failed to read \"%s\".", job->files[i].name_utf8);
                read_ok = false;
                break;
            }
            ins[i].data = bufs[i];
            ins[i].len = len;
            ins[i].name = job->files[i].name_utf8;
            ins[i].pages = job->files[i].pages_range;
            ins[i].password = job->files[i].unlock_pw;
        }
        if (read_ok) {
            pv_combine_result res = {0};
            if (pv_combine_and_encrypt(ins, job->count, &opts, &res, err, sizeof(err))) {
                uint8_t *final_bytes = res.bytes;
                size_t final_len = res.len;
                bool enc_ok = true;
                if (job->vault_mode) {
                    uint8_t *vbytes = NULL;
                    size_t vlen = 0;
                    enc_ok = pv_vault_encrypt(res.bytes, res.len, job->user_pw,
                                              PV_VAULT_DEFAULT_MEM_KIB, PV_VAULT_DEFAULT_T_COST,
                                              PV_VAULT_DEFAULT_LANES, &vbytes, &vlen, err, sizeof(err));
                    pv_secure_zero(res.bytes, res.len);
                    free(res.bytes);
                    final_bytes = vbytes;
                    final_len = vlen;
                }
                if (enc_ok) {
                    if (pv_write_file_atomic_w(job->out_path, final_bytes, final_len, err, sizeof(err))) {
                        char out_u8[512];
                        w2u8(job->out_path, out_u8, sizeof(out_u8));
                        job->ok = true;
                        snprintf(job->summary, sizeof(job->summary),
                                 "Saved: %s\n\nFiles combined: %zu\nTotal pages: %d\nOutput size: %.1f KB (deduped streams: %d)\nEncryption: %s\nMetadata stripped: %s",
                                 out_u8, job->count, res.total_pages, (double)final_len / 1024.0,
                                 res.deduped_streams,
                                 job->vault_mode
                                     ? "PARANOID VAULT — Argon2id (64 MiB RAM, 4 passes) + AES-256-GCM (Authenticated)"
                                     : "PDF 2.0 AES-256 (V=5, R=6, AESV3, Algorithm 2.B)",
                                 job->strip_meta ? "Yes" : "No");
                    } else {
                        snprintf(job->summary, sizeof(job->summary), "%s", err);
                    }
                    free(final_bytes);
                } else {
                    snprintf(job->summary, sizeof(job->summary), "%s", err);
                }
            } else {
                snprintf(job->summary, sizeof(job->summary), "%s", err);
            }
        }
        if (bufs) { for (size_t i = 0; i < job->count; i++) free(bufs[i]); free(bufs); }
        free(ins);
    } else {
        opts.add_bookmarks = false;
        size_t ok_cnt = 0;
        int total_pages = 0;
        for (size_t i = 0; i < job->count; i++) {
            size_t len = 0;
            uint8_t *buf = read_file_w(job->files[i].path, &len);
            if (!buf) {
                snprintf(job->summary, sizeof(job->summary), "Failed to read \"%s\".", job->files[i].name_utf8);
                break;
            }
            pv_pdf_input in = { buf, len, job->files[i].name_utf8, job->files[i].pages_range, job->files[i].unlock_pw };
            pv_combine_result res = {0};
            bool enc_ok = pv_combine_and_encrypt(&in, 1, &opts, &res, err, sizeof(err));
            free(buf);
            if (!enc_ok) {
                snprintf(job->summary, sizeof(job->summary), "Failed on \"%s\": %s", job->files[i].name_utf8, err);
                break;
            }
            uint8_t *final_bytes = res.bytes;
            size_t final_len = res.len;
            if (job->vault_mode) {
                uint8_t *vbytes = NULL;
                size_t vlen = 0;
                enc_ok = pv_vault_encrypt(res.bytes, res.len, job->user_pw,
                                          PV_VAULT_DEFAULT_MEM_KIB, PV_VAULT_DEFAULT_T_COST,
                                          PV_VAULT_DEFAULT_LANES, &vbytes, &vlen, err, sizeof(err));
                pv_secure_zero(res.bytes, res.len);
                free(res.bytes);
                if (!enc_ok) {
                    snprintf(job->summary, sizeof(job->summary), "Vault error on \"%s\": %s", job->files[i].name_utf8, err);
                    break;
                }
                final_bytes = vbytes;
                final_len = vlen;
            }
            const wchar_t *slash = wcsrchr(job->files[i].path, L'\\');
            const wchar_t *fname = slash ? slash + 1 : job->files[i].path;
            wchar_t stem[260];
            wcsncpy(stem, fname, 259); stem[259] = L'\0';
            wchar_t *dot = wcsrchr(stem, L'.');
            if (dot && _wcsicmp(dot, L".pdf") == 0) *dot = L'\0';

            wchar_t dst[MAX_PATH * 4];
            swprintf(dst, MAX_PATH * 4,
                     job->vault_mode ? L"%ls\\%ls_protected.pdfvault" : L"%ls\\%ls_protected.pdf",
                     job->out_path, stem);
            bool wr_ok = pv_write_file_atomic_w(dst, final_bytes, final_len, err, sizeof(err));
            free(final_bytes);
            if (!wr_ok) {
                snprintf(job->summary, sizeof(job->summary), "Failed to save \"%s\": %s", job->files[i].name_utf8, err);
                break;
            }
            ok_cnt++;
            total_pages += res.total_pages;
        }
        if (ok_cnt == job->count) {
            char dir_u8[512];
            w2u8(job->out_path, dir_u8, sizeof(dir_u8));
            job->ok = true;
            snprintf(job->summary, sizeof(job->summary),
                     "Batch encrypted %zu PDF files (%d total pages) into:\n%s\n\nEncryption: %s",
                     ok_cnt, total_pages, dir_u8,
                     job->vault_mode
                         ? "PARANOID VAULT — Argon2id (64 MiB RAM, 4 passes) + AES-256-GCM"
                         : "PDF 2.0 AES-256 (V=5, R=6, AESV3, Algorithm 2.B)");
        }
    }

    pv_secure_zero(job->user_pw, sizeof(job->user_pw));
    pv_secure_zero(job->owner_pw, sizeof(job->owner_pw));
    for (size_t i = 0; i < job->count; i++) pv_secure_zero(job->files[i].unlock_pw, sizeof(job->files[i].unlock_pw));

    PostMessageW(g_app.hwnd, WM_APP_WORK_DONE, 0, (LPARAM)job);
    return 0;
}

static void set_busy(bool busy) {
    g_app.busy = busy;
    EnableWindow(g_app.hBtnProtect, !busy);
    EnableWindow(g_app.hBtnInspect, !busy);
    EnableWindow(g_app.hBtnUnlock, !busy);
    ShowWindow(g_app.hProgBusy, busy ? SW_SHOW : SW_HIDE);
    SendMessageW(g_app.hProgBusy, PBM_SETMARQUEE, busy ? TRUE : FALSE, 30);
}

static void start_protect_job(void) {
    if (g_app.busy) return;
    if (g_app.file_count == 0) {
        MessageBoxW(g_app.hwnd, L"Add or drag-and-drop at least one PDF file first.", L"PDFVault", MB_OK | MB_ICONINFORMATION);
        return;
    }

    char upw[256], cpw[256], opw[256];
    get_edit_u8(g_app.hUserPW, upw, sizeof(upw));
    get_edit_u8(g_app.hConfirmPW, cpw, sizeof(cpw));
    get_edit_u8(g_app.hOwnerPW, opw, sizeof(opw));

    if (!upw[0]) {
        MessageBoxW(g_app.hwnd, L"Please enter or generate an Open Password.", L"PDFVault", MB_OK | MB_ICONERROR);
        return;
    }
    if (strcmp(upw, cpw) != 0) {
        pv_secure_zero(upw, sizeof(upw));
        pv_secure_zero(cpw, sizeof(cpw));
        pv_secure_zero(opw, sizeof(opw));
        MessageBoxW(g_app.hwnd, L"Open Password and Confirm Password do not match.", L"PDFVault", MB_OK | MB_ICONERROR);
        return;
    }
    pv_secure_zero(cpw, sizeof(cpw));

    bool batch = is_checked(g_app.hBatch);
    bool vault = is_checked(g_app.hVaultMode);

    if (g_app.gen_unsaved) {
        pv_secure_zero(upw, sizeof(upw));
        pv_secure_zero(opw, sizeof(opw));
        MessageBoxW(g_app.hwnd,
                    L"You generated a password but have not copied or revealed it.\n\n"
                    L"Click Copy (30s) or check Show and save it in your password manager first \u2014 "
                    L"without it the protected file can never be opened.",
                    L"Save the password first", MB_OK | MB_ICONWARNING);
        return;
    }

    /* AI-Resistance Minimum Strength Gate */
    pv_pw_analysis an;
    pv_analyze_password(upw, &an);
    int min_bits = vault ? 60 : 80;
    if (an.effective_bits < min_bits) {
        char warn[640];
        snprintf(warn, sizeof(warn),
                 "WARNING: Your password is %s (~%d effective bits).\n"
                 "Estimated crack time on an AI-guided 8x GPU rig: %s\n\n"
                 "To make this truly AI-proof, click No, pick a Generator Style (e.g. Post-Quantum 42-Char, Max 127-Char, or 12-Word BIP-39), and click Generate.\n\n"
                 "Encrypt with this weak password anyway?",
                 an.label, an.effective_bits, vault ? an.crack_time_vault : an.crack_time_pdf);
        wchar_t wwarn[640];
        u82w(warn, wwarn, 640);
        if (MessageBoxW(g_app.hwnd, wwarn, L"Weak Password Warning (AI-Vulnerable)",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
            pv_secure_zero(upw, sizeof(upw));
            pv_secure_zero(opw, sizeof(opw));
            return;
        }
    }

    /* The owner password unwraps the same AES-256 file key as the open password */
    if (!vault && opw[0]) {
        pv_pw_analysis oan;
        pv_analyze_password(opw, &oan);
        if (oan.effective_bits < min_bits) {
            char owarn[512];
            snprintf(owarn, sizeof(owarn),
                     "The Owner Password is %s (~%d bits) but it ALSO opens this PDF with full access.\n\n"
                     "Leave it blank (a random 256-bit key is used) or make it as strong as the Open Password.\n\n"
                     "Use this weak owner password anyway?", oan.label, oan.effective_bits);
            wchar_t wowarn[512];
            u82w(owarn, wowarn, 512);
            if (MessageBoxW(g_app.hwnd, wowarn, L"Weak Owner Password",
                            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
                pv_secure_zero(upw, sizeof(upw));
                pv_secure_zero(opw, sizeof(opw));
                return;
            }
        }
    }

    wchar_t out_target[MAX_PATH * 4] = {0};

    if (batch) {
        if (!pick_folder_dialog(L"Choose Output Folder for Batch-Encrypted Files", out_target)) {
            pv_secure_zero(upw, sizeof(upw));
            pv_secure_zero(opw, sizeof(opw));
            return;
        }
    } else {
        wchar_t def_out[280];
        wcscpy(def_out, vault ? L"combined_protected.pdfvault" : L"combined_protected.pdf");
        if (g_app.file_count == 1) {
            const wchar_t *slash = wcsrchr(g_app.files[0].path, L'\\');
            const wchar_t *base = slash ? slash + 1 : g_app.files[0].path;
            wchar_t stem[250];
            wcsncpy(stem, base, 249); stem[249] = L'\0';
            wchar_t *dot = wcsrchr(stem, L'.');
            if (dot && _wcsicmp(dot, L".pdf") == 0) *dot = L'\0';
            swprintf(def_out, 280, vault ? L"%ls_protected.pdfvault" : L"%ls_protected.pdf", stem);
        }
        if (!save_output_dialog(vault, def_out,
                                vault ? L"Save Argon2id + AES-256-GCM Vault" : L"Save Password-Protected PDF (AES-256 R=6)",
                                out_target, MAX_PATH * 4)) {
            pv_secure_zero(upw, sizeof(upw));
            pv_secure_zero(opw, sizeof(opw));
            return;
        }
    }

    work_job *job = (work_job *)calloc(1, sizeof(work_job));
    if (!job) { pv_secure_zero(upw, sizeof(upw)); pv_secure_zero(opw, sizeof(opw)); return; }
    job->batch_mode = batch;
    job->vault_mode = vault;
    job->count = g_app.file_count;
    job->files = (file_entry *)malloc(g_app.file_count * sizeof(file_entry));
    memcpy(job->files, g_app.files, g_app.file_count * sizeof(file_entry));
    wcsncpy(job->out_path, out_target, MAX_PATH * 4 - 1);
    strcpy(job->user_pw, upw);
    strcpy(job->owner_pw, opw);
    pv_secure_zero(upw, sizeof(upw));
    pv_secure_zero(opw, sizeof(opw));

    job->strip_meta = is_checked(g_app.hStripMeta);
    job->add_bookmarks = is_checked(g_app.hBookmarks);
    job->perms.allow_print_high = is_checked(g_app.hPrint);
    job->perms.allow_copy = is_checked(g_app.hCopy);
    job->perms.allow_modify = is_checked(g_app.hModify);
    job->perms.allow_annotate = is_checked(g_app.hAnnotate);
    job->perms.allow_forms = is_checked(g_app.hAnnotate);
    job->perms.allow_access = true;

    set_busy(true);
    set_status_u8(vault ? "Running Argon2id (64 MiB RAM) + AES-256-GCM..."
                        : (batch ? "Encrypting PDFs with AES-256 (R=6)..." : "Combining & encrypting with PDF 2.0 AES-256 (R=6)..."));
    HANDLE th = CreateThread(NULL, 0, protect_worker_thread, job, 0, NULL);
    if (th) CloseHandle(th);
    else {
        set_busy(false);
        free(job->files);
        free(job);
    }
}

static void handle_inspect_action(void) {
    wchar_t path[4096];
    if (!open_files_dialog(false, true, L"Select a PDF or .pdfvault to Inspect Security", path, 4096)) return;

    size_t len = 0;
    uint8_t *data = read_file_w(path, &len);
    if (!data) { msgbox_u8(L"Inspect Error", "Failed to read selected file.", MB_OK | MB_ICONERROR); return; }

    char test_pw[256];
    get_edit_u8(g_app.hUserPW, test_pw, sizeof(test_pw));
    char fname[260];
    const wchar_t *slash = wcsrchr(path, L'\\');
    w2u8(slash ? slash + 1 : path, fname, sizeof(fname));
    char err[256] = {0};

    if (pv_is_vault_file(data, len)) {
        pv_vault_report vrep;
        bool ok = pv_vault_inspect(data, len, test_pw[0] ? test_pw : NULL, &vrep, err, sizeof(err));
        pv_secure_zero(test_pw, sizeof(test_pw));
        free(data);
        if (!ok) { msgbox_u8(L"Inspect Error", err, MB_OK | MB_ICONERROR); return; }
        char body[1024];
        int pos = snprintf(body, sizeof(body),
                           "File: %s (%.1f KB)\nFormat: PDFVault Paranoid Container (.pdfvault)\nKDF: RFC 9106 Argon2id (%u MiB RAM, %u passes, %u lane)\nCipher: AES-256-GCM (128-bit Authenticated Tag)\nSecurity Rating: PARANOID (MEMORY-HARD + POST-QUANTUM)",
                           fname, (double)len / 1024.0, vrep.mem_kib / 1024u, vrep.t_cost, vrep.lanes);
        if (vrep.password_status[0]) {
            snprintf(body + pos, sizeof(body) - (size_t)pos, "\nPassword Check: %s", vrep.password_status);
        }
        msgbox_u8(L"PDFVault Security Inspection", body, MB_OK | MB_ICONINFORMATION);
        return;
    }

    pv_inspect_report rep;
    bool ok = pv_inspect_pdf(data, len, test_pw[0] ? test_pw : NULL, &rep, err, sizeof(err));
    pv_secure_zero(test_pw, sizeof(test_pw));
    free(data);

    if (!ok) { msgbox_u8(L"Inspect Error", err, MB_OK | MB_ICONERROR); return; }

    char body[1024];
    int pos = snprintf(body, sizeof(body),
                       "File: %s (%.1f KB)\nPDF Version: %s\nEncrypted: %s\nAlgorithm: %s\nSecurity Rating: %s",
                       fname, (double)len / 1024.0, rep.pdf_version,
                       rep.encrypted ? "Yes" : "No", rep.algorithm, rep.rating);
    if (rep.page_count >= 0) {
        pos += snprintf(body + pos, sizeof(body) - (size_t)pos, "\nPages: %d", rep.page_count);
    }
    if (rep.encrypted) {
        pos += snprintf(body + pos, sizeof(body) - (size_t)pos,
                        "\nMetadata Encrypted: %s\nPermissions: %s",
                        rep.encrypt_metadata ? "Yes" : "No", rep.permissions);
    }
    if (rep.password_status[0]) {
        snprintf(body + pos, sizeof(body) - (size_t)pos, "\nPassword Check: %s", rep.password_status);
    }
    msgbox_u8(L"PDF Security Inspection", body, MB_OK | MB_ICONINFORMATION);
}

static void handle_unlock_action(void) {
    wchar_t path[4096];
    if (!open_files_dialog(false, true, L"Select an Encrypted PDF or .pdfvault to Unlock", path, 4096)) return;

    size_t len = 0;
    uint8_t *data = read_file_w(path, &len);
    if (!data) { msgbox_u8(L"Unlock Error", "Failed to read selected file.", MB_OK | MB_ICONERROR); return; }

    char pw[256];
    get_edit_u8(g_app.hUserPW, pw, sizeof(pw));
    if (!pw[0]) {
        wchar_t wpw[256] = {0};
        if (!show_input_dialog(L"Unlock PDF / Vault", L"Enter the password to unlock this file:", true, wpw, 256)) {
            free(data);
            return;
        }
        w2u8(wpw, pw, sizeof(pw));
        pv_secure_zero(wpw, sizeof(wpw));
    }

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    const char *role = "vault";
    char err[256] = {0};
    bool ok = false;

    if (pv_is_vault_file(data, len)) {
        set_status_u8("Deriving Argon2id (64 MiB) key & verifying AES-256-GCM tag...");
        ok = pv_vault_decrypt(data, len, pw, &plain, &plain_len, err, sizeof(err));
        role = "Argon2id + AES-256-GCM";
    } else {
        ok = pv_decrypt_pdf(data, len, pw, &plain, &plain_len, &role, err, sizeof(err));
    }
    pv_secure_zero(pw, sizeof(pw));
    free(data);

    if (!ok) {
        set_status_u8("Unlock failed.");
        msgbox_u8(L"Unlock Error", err, MB_OK | MB_ICONERROR);
        return;
    }

    const wchar_t *slash = wcsrchr(path, L'\\');
    const wchar_t *base = slash ? slash + 1 : path;
    wchar_t stem[250], def_out[280], out_path[MAX_PATH * 4];
    wcsncpy(stem, base, 249); stem[249] = L'\0';
    wchar_t *dot = wcsrchr(stem, L'.');
    if (dot && (_wcsicmp(dot, L".pdf") == 0 || _wcsicmp(dot, L".pdfvault") == 0)) *dot = L'\0';
    swprintf(def_out, 280, L"%ls_unlocked.pdf", stem);

    if (save_output_dialog(false, def_out, L"Save Unlocked PDF", out_path, MAX_PATH * 4)) {
        if (pv_write_file_atomic_w(out_path, plain, plain_len, err, sizeof(err))) {
            char msg[512], out_u8[384];
            w2u8(out_path, out_u8, sizeof(out_u8));
            snprintf(msg, sizeof(msg), "Unlocked (%s) and saved:\n%s (%.1f KB)",
                     role ? role : "valid", out_u8, (double)plain_len / 1024.0);
            set_status_u8("Unlocked successfully.");
            msgbox_u8(L"Unlocked Successfully", msg, MB_OK | MB_ICONINFORMATION);
        } else {
            msgbox_u8(L"Save Error", err, MB_OK | MB_ICONERROR);
        }
    }
    pv_secure_zero(plain, plain_len);
    free(plain);
}

static HWND mkctrl(const wchar_t *cls, const wchar_t *text, DWORD style, DWORD ex,
                   int x, int y, int w, int h, int id, bool bold) {
    HWND ctrl = CreateWindowExW(ex, cls, text, style, S(x), S(y), S(w), S(h),
                                g_app.hwnd, (HMENU)(intptr_t)id, g_app.hInst, NULL);
    SendMessageW(ctrl, WM_SETFONT, (WPARAM)(bold ? g_app.bold : g_app.font), TRUE);
    return ctrl;
}

static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_TIMER:
            if (wParam == TIMER_CLIP_CLEAR) {
                auto_clear_clipboard_if_matching();
                return 0;
            }
            break;

        case WM_APP_WORK_DONE: {
            work_job *job = (work_job *)lParam;
            set_busy(false);
            if (job) {
                if (job->ok) {
                    set_status_u8("Done! PDF protected with PDF 2.0 AES-256 (V=5, R=6, AESV3).");
                    if (is_checked(g_app.hAutoClear)) {
                        SetWindowTextW(g_app.hUserPW, L"");
                        SetWindowTextW(g_app.hConfirmPW, L"");
                        SetWindowTextW(g_app.hOwnerPW, L"");
                        set_checked(g_app.hShowPW, false);
                        SendMessageW(g_app.hUserPW, EM_SETPASSWORDCHAR, (WPARAM)0x25CF, 0);
                        SendMessageW(g_app.hConfirmPW, EM_SETPASSWORDCHAR, (WPARAM)0x25CF, 0);
                        SendMessageW(g_app.hOwnerPW, EM_SETPASSWORDCHAR, (WPARAM)0x25CF, 0);
                        update_strength_ui();
                    }
                    msgbox_u8(L"PDFVault — Protected Successfully", job->summary, MB_OK | MB_ICONINFORMATION);
                } else {
                    set_status_u8("Operation failed.");
                    msgbox_u8(L"PDFVault Error", job->summary, MB_OK | MB_ICONERROR);
                }
                free(job->files);
                free(job);
            }
            return 0;
        }

        case WM_DROPFILES: {
            if (g_app.busy) { DragFinish((HDROP)wParam); return 0; }
            HDROP hd = (HDROP)wParam;
            UINT cnt = DragQueryFileW(hd, 0xFFFFFFFF, NULL, 0);
            wchar_t path[MAX_PATH * 4];
            for (UINT i = 0; i < cnt; i++) {
                if (DragQueryFileW(hd, i, path, MAX_PATH * 4) > 0) {
                    size_t pl = wcslen(path);
                    if (pl > 4 && _wcsicmp(path + pl - 4, L".pdf") == 0) add_pdf_path(path);
                }
            }
            DragFinish(hd);
            refresh_listview((int)g_app.file_count - 1);
            return 0;
        }

        case WM_NOTIFY: {
            NMHDR *nm = (NMHDR *)lParam;
            if (nm && nm->idFrom == ID_LIST_FILES && nm->code == LVN_KEYDOWN) {
                NMLVKEYDOWN *kd = (NMLVKEYDOWN *)lParam;
                if (kd->wVKey == VK_DELETE && !g_app.busy) {
                    SendMessageW(hwnd, WM_COMMAND, ID_BTN_REMOVE, 0);
                    return 0;
                }
            }
            if (nm && nm->idFrom == ID_LIST_FILES && nm->code == NM_DBLCLK && !g_app.busy) {
                SendMessageW(hwnd, WM_COMMAND, ID_BTN_RANGE, 0);
                return 0;
            }
            break;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == ID_EDIT_USERPW && code == EN_CHANGE) {
                g_app.gen_unsaved = false; /* typed (or cleared) by the user */
                update_strength_ui();
                return 0;
            }
            switch (id) {
                case ID_BTN_ADD: {
                    wchar_t *buf = (wchar_t *)calloc(32768, sizeof(wchar_t));
                    if (buf && open_files_dialog(true, false, L"Select PDF Files to Combine / Protect", buf, 32768)) {
                        wchar_t *p = buf;
                        wchar_t *next = p + wcslen(p) + 1;
                        if (*next == L'\0') {
                            add_pdf_path(p);
                        } else {
                            wchar_t full[MAX_PATH * 4];
                            while (*next) {
                                swprintf(full, MAX_PATH * 4, L"%ls\\%ls", p, next);
                                add_pdf_path(full);
                                next += wcslen(next) + 1;
                            }
                        }
                        refresh_listview((int)g_app.file_count - 1);
                    }
                    free(buf);
                    break;
                }
                case ID_BTN_UP: {
                    int idx = get_selected_index();
                    if (idx > 0 && (size_t)idx < g_app.file_count) {
                        file_entry tmp = g_app.files[idx - 1];
                        g_app.files[idx - 1] = g_app.files[idx];
                        g_app.files[idx] = tmp;
                        refresh_listview(idx - 1);
                    }
                    break;
                }
                case ID_BTN_DOWN: {
                    int idx = get_selected_index();
                    if (idx >= 0 && (size_t)(idx + 1) < g_app.file_count) {
                        file_entry tmp = g_app.files[idx + 1];
                        g_app.files[idx + 1] = g_app.files[idx];
                        g_app.files[idx] = tmp;
                        refresh_listview(idx + 1);
                    }
                    break;
                }
                case ID_BTN_RANGE: {
                    int idx = get_selected_index();
                    if (idx >= 0 && (size_t)idx < g_app.file_count) {
                        wchar_t wrange[64], prompt[256];
                        u82w(g_app.files[idx].pages_range, wrange, 64);
                        swprintf(prompt, 256, L"Page range for \"%hs\" (%d pages):\nExamples: all, 1-3, 5, 7-end",
                                 g_app.files[idx].name_utf8, g_app.files[idx].page_count);
                        if (show_input_dialog(L"Set Page Range", prompt, false, wrange, 64)) {
                            w2u8(wrange, g_app.files[idx].pages_range, sizeof(g_app.files[idx].pages_range));
                            if (!g_app.files[idx].pages_range[0]) strcpy(g_app.files[idx].pages_range, "all");
                            refresh_listview(idx);
                        }
                    }
                    break;
                }
                case ID_BTN_REMOVE: {
                    int idx = get_selected_index();
                    if (idx >= 0 && (size_t)idx < g_app.file_count) {
                        pv_secure_zero(g_app.files[idx].unlock_pw, sizeof(g_app.files[idx].unlock_pw));
                        memmove(&g_app.files[idx], &g_app.files[idx + 1],
                                (g_app.file_count - (size_t)idx - 1) * sizeof(file_entry));
                        g_app.file_count--;
                        int nsel = idx >= (int)g_app.file_count ? (int)g_app.file_count - 1 : idx;
                        refresh_listview(nsel);
                    }
                    break;
                }
                case ID_BTN_CLEAR:
                    for (size_t i = 0; i < g_app.file_count; i++)
                        pv_secure_zero(g_app.files[i].unlock_pw, sizeof(g_app.files[i].unlock_pw));
                    g_app.file_count = 0;
                    refresh_listview(-1);
                    break;

                case ID_CHK_BATCH:
                    update_primary_btn_label();
                    break;

                case ID_CHK_VAULTMODE:
                    update_primary_btn_label();
                    update_strength_ui();
                    break;

                case ID_CHK_SHOWPW: {
                    if (is_checked(g_app.hShowPW)) g_app.gen_unsaved = false;
                    WPARAM ch = is_checked(g_app.hShowPW) ? 0 : (WPARAM)0x25CF;
                    SendMessageW(g_app.hUserPW, EM_SETPASSWORDCHAR, ch, 0);
                    SendMessageW(g_app.hConfirmPW, EM_SETPASSWORDCHAR, ch, 0);
                    SendMessageW(g_app.hOwnerPW, EM_SETPASSWORDCHAR, ch, 0);
                    InvalidateRect(g_app.hUserPW, NULL, TRUE);
                    InvalidateRect(g_app.hConfirmPW, NULL, TRUE);
                    InvalidateRect(g_app.hOwnerPW, NULL, TRUE);
                    break;
                }
                case ID_BTN_GENERATE: {
                    int sel = (int)SendMessageW(g_app.hGenPreset, CB_GETCURSEL, 0, 0);
                    if (sel < 0 || sel >= PV_PW_PRESET_COUNT) sel = PV_PW_PQ42;
                    pv_pw_preset preset = (pv_pw_preset)sel;
                    char pw[160];
                    if (pv_generate_preset(preset, pw, sizeof(pw))) {
                        wchar_t wpw[160];
                        u82w(pw, wpw, 160);
                        SetWindowTextW(g_app.hUserPW, wpw);
                        SetWindowTextW(g_app.hConfirmPW, wpw);
                        pv_secure_zero(pw, sizeof(pw));
                        pv_secure_zero(wpw, sizeof(wpw));
                        update_strength_ui();
                        g_app.gen_unsaved = !is_checked(g_app.hShowPW);
                        char msg[192];
                        snprintf(msg, sizeof(msg), "Generated %s — copy it to your password manager before protecting.",
                                 pv_preset_label(preset));
                        set_status_u8(msg);
                    }
                    break;
                }
                case ID_BTN_COPYPW: {
                    wchar_t wpw[256];
                    GetWindowTextW(g_app.hUserPW, wpw, 256);
                    if (wpw[0] && copy_secret_to_clipboard(wpw)) {
                        g_app.gen_unsaved = false;
                        set_status_u8("Password copied (hidden from Windows Clipboard History; auto-clears in 30s).");
                    }
                    pv_secure_zero(wpw, sizeof(wpw));
                    break;
                }
                case ID_CHK_ANTISCREEN: {
                    DWORD aff = is_checked(g_app.hAntiScreen) ? WDA_EXCLUDEFROMCAPTURE : WDA_NONE;
                    SetWindowDisplayAffinity(hwnd, aff);
                    break;
                }
                case ID_BTN_PROTECT:
                    start_protect_job();
                    break;
                case ID_BTN_INSPECT:
                    handle_inspect_action();
                    break;
                case ID_BTN_UNLOCK:
                    handle_unlock_action();
                    break;
            }
            return 0;
        }

        case WM_DESTROY:
            auto_clear_clipboard_if_matching();
            for (size_t i = 0; i < g_app.file_count; i++)
                pv_secure_zero(g_app.files[i].unlock_pw, sizeof(g_app.files[i].unlock_pw));
            free(g_app.files);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static HFONT create_ui_font(int pt, int weight) {
    LOGFONTW lf = {0};
    lf.lfHeight = -MulDiv(pt, g_app.dpi, 72);
    lf.lfWeight = weight;
    lf.lfQuality = CLEARTYPE_QUALITY;
    wcscpy(lf.lfFaceName, L"Segoe UI");
    return CreateFontIndirectW(&lf);
}

int pv_run_win_gui(HINSTANCE hInst, int argc, wchar_t **argv) {
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    HDC hdc = GetDC(NULL);
    g_app.dpi = hdc ? GetDeviceCaps(hdc, LOGPIXELSY) : 96;
    if (hdc) ReleaseDC(NULL, hdc);
    if (g_app.dpi < 96) g_app.dpi = 96;

    g_app.hInst = hInst;
    g_app.font = create_ui_font(9, FW_NORMAL);
    g_app.bold = create_ui_font(9, FW_SEMIBOLD);

    HICON hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));

    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = main_wnd_proc;
    wc.hInstance = hInst;
    wc.hIcon = hIcon;
    wc.hIconSm = hIcon;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"PDFVaultModernWin32";
    RegisterClassExW(&wc);

    int winW = S(616), winH = S(718);
    int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
    int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;
    if (posX < 20) posX = 20;
    if (posY < 20) posY = 20;

    g_app.hwnd = CreateWindowExW(
        WS_EX_ACCEPTFILES,
        L"PDFVaultModernWin32",
        L"PDFVault — Portable PDF Combiner & AES-256 (R=6) Protector",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
        posX, posY, winW, winH,
        NULL, NULL, hInst, NULL
    );
    DragAcceptFiles(g_app.hwnd, TRUE);
    SetWindowDisplayAffinity(g_app.hwnd, WDA_EXCLUDEFROMCAPTURE);

    /* Section 1: PDF Files ListView */
    mkctrl(L"STATIC", L"1. PDF Files (Drag & drop PDFs here — double-click a row to set page range):",
           WS_CHILD | WS_VISIBLE, 0, 16, 12, 570, 20, 0, true);

    g_app.hList = mkctrl(WC_LISTVIEWW, L"",
                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                         WS_EX_CLIENTEDGE, 16, 36, 470, 152, ID_LIST_FILES, false);
    ListView_SetExtendedListViewStyle(g_app.hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

    LVCOLUMNW col = {0};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = L"PDF File"; col.cx = S(286); ListView_InsertColumn(g_app.hList, 0, &col);
    col.pszText = L"Pages";    col.cx = S(92);  ListView_InsertColumn(g_app.hList, 1, &col);
    col.pszText = L"Range";    col.cx = S(84);  ListView_InsertColumn(g_app.hList, 2, &col);

    mkctrl(L"BUTTON", L"Add PDFs...", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 494, 36, 94, 26, ID_BTN_ADD, false);
    mkctrl(L"BUTTON", L"Move Up",     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 494, 66, 94, 24, ID_BTN_UP, false);
    mkctrl(L"BUTTON", L"Move Down",   WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 494, 94, 94, 24, ID_BTN_DOWN, false);
    mkctrl(L"BUTTON", L"Set Range...",WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 494, 122, 94, 24, ID_BTN_RANGE, false);
    mkctrl(L"BUTTON", L"Remove",      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 494, 150, 94, 24, ID_BTN_REMOVE, false);
    mkctrl(L"BUTTON", L"Clear All",   WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 494, 178, 94, 24, ID_BTN_CLEAR, false);

    g_app.hBatch = mkctrl(L"BUTTON", L"Batch Mode: Encrypt each PDF separately instead of combining",
                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 16, 194, 468, 22, ID_CHK_BATCH, false);

    /* Section 2: Password & AES-256 (R=6) Protection */
    mkctrl(L"STATIC", L"2. Password Security (PDF 2.0 • AES-256 V=5 R=6 • Algorithm 2.B KDF):",
           WS_CHILD | WS_VISIBLE, 0, 16, 224, 570, 20, 0, true);

    mkctrl(L"STATIC", L"Open Password:", WS_CHILD | WS_VISIBLE, 0, 16, 252, 118, 20, 0, false);
    g_app.hUserPW = mkctrl(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
                           WS_EX_CLIENTEDGE, 138, 249, 368, 24, ID_EDIT_USERPW, false);
    g_app.hShowPW = mkctrl(L"BUTTON", L"Show", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                           0, 514, 251, 74, 20, ID_CHK_SHOWPW, false);

    mkctrl(L"STATIC", L"Confirm Password:", WS_CHILD | WS_VISIBLE, 0, 16, 282, 118, 20, 0, false);
    g_app.hConfirmPW = mkctrl(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
                              WS_EX_CLIENTEDGE, 138, 279, 368, 24, ID_EDIT_CONFIRMPW, false);

    mkctrl(L"STATIC", L"Generator Style:", WS_CHILD | WS_VISIBLE, 0, 16, 313, 118, 20, 0, false);
    g_app.hGenPreset = mkctrl(L"COMBOBOX", L"",
                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                              0, 138, 310, 246, 200, ID_CMB_GEN_PRESET, false);
    for (int i = 0; i < PV_PW_PRESET_COUNT; i++) {
        wchar_t wl[128];
        u82w(pv_preset_label((pv_pw_preset)i), wl, 128);
        SendMessageW(g_app.hGenPreset, CB_ADDSTRING, 0, (LPARAM)wl);
    }
    SendMessageW(g_app.hGenPreset, CB_SETCURSEL, PV_PW_PQ42, 0);

    mkctrl(L"BUTTON", L"Generate", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
           0, 390, 309, 94, 26, ID_BTN_GENERATE, true);
    mkctrl(L"BUTTON", L"Copy (30s)", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
           0, 490, 309, 98, 26, ID_BTN_COPYPW, false);

    g_app.hProgStrength = mkctrl(PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
                                 0, 138, 342, 450, 10, ID_PROG_STRENGTH, false);
    SendMessageW(g_app.hProgStrength, PBM_SETRANGE, 0, MAKELPARAM(0, 128));

    g_app.hLblStrength = mkctrl(L"STATIC", L"Strength: Pick a generator preset and click Generate (stays hidden by default).",
                                WS_CHILD | WS_VISIBLE, 0, 16, 358, 572, 22, ID_LBL_STRENGTH, false);

    mkctrl(L"STATIC", L"Owner PW (opt.):", WS_CHILD | WS_VISIBLE, 0, 16, 388, 118, 20, 0, false);
    g_app.hOwnerPW = mkctrl(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
                            WS_EX_CLIENTEDGE, 138, 385, 450, 24, ID_EDIT_OWNERPW, false);
    mkctrl(L"STATIC", L"Leave blank (recommended): the owner password also fully opens the PDF.",
           WS_CHILD | WS_VISIBLE, 0, 138, 412, 450, 18, 0, false);

    /* Section 3: Permissions & Hardening */
    mkctrl(L"STATIC", L"3. Document Permissions & Anti-AI Hardening:", WS_CHILD | WS_VISIBLE, 0, 16, 438, 570, 20, 0, true);

    g_app.hPrint      = mkctrl(L"BUTTON", L"Allow High-Res Printing", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 20, 462, 260, 22, ID_CHK_PRINT, false);
    g_app.hCopy       = mkctrl(L"BUTTON", L"Allow Copying Text & Images", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 304, 462, 275, 22, ID_CHK_COPY, false);
    g_app.hModify     = mkctrl(L"BUTTON", L"Allow Modifying Document", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 20, 486, 260, 22, ID_CHK_MODIFY, false);
    g_app.hAnnotate   = mkctrl(L"BUTTON", L"Allow Annotations & Forms", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 304, 486, 275, 22, ID_CHK_ANNOTATE, false);
    g_app.hStripMeta  = mkctrl(L"BUTTON", L"Strip Metadata (Author/Title/XMP)", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 20, 512, 268, 22, ID_CHK_STRIPMETA, false);
    g_app.hBookmarks  = mkctrl(L"BUTTON", L"Add Bookmarks per Combined File", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 304, 512, 275, 22, ID_CHK_BOOKMARKS, false);
    g_app.hAntiScreen = mkctrl(L"BUTTON", L"Block Screen Capture / Recall", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 20, 536, 268, 22, ID_CHK_ANTISCREEN, false);
    g_app.hAutoClear  = mkctrl(L"BUTTON", L"Auto-Clear Passwords After Save", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 304, 536, 275, 22, ID_CHK_AUTOCLEAR, false);
    g_app.hVaultMode  = mkctrl(L"BUTTON", L"Paranoid Vault: Argon2id (64 MB RAM) + AES-256-GCM (.pdfvault) — memory-hard vs GPU cracking",
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 20, 562, 566, 22, ID_CHK_VAULTMODE, true);

    /* Permissions are honor-system flags; default to allowing everything (the password is the protection) */
    set_checked(g_app.hPrint, true);
    set_checked(g_app.hCopy, true);
    set_checked(g_app.hModify, true);
    set_checked(g_app.hAnnotate, true);
    set_checked(g_app.hStripMeta, true);
    set_checked(g_app.hBookmarks, true);
    set_checked(g_app.hAntiScreen, true);
    set_checked(g_app.hAutoClear, true);

    /* Action Bar + Busy Marquee + Status */
    g_app.hBtnProtect = mkctrl(L"BUTTON", L"Combine && Encrypt PDF...",
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 16, 598, 274, 36, ID_BTN_PROTECT, true);
    g_app.hBtnInspect = mkctrl(L"BUTTON", L"Inspect PDF / Vault...",
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 300, 598, 138, 36, ID_BTN_INSPECT, false);
    g_app.hBtnUnlock  = mkctrl(L"BUTTON", L"Unlock PDF / Vault...",
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 446, 598, 142, 36, ID_BTN_UNLOCK, false);

    g_app.hProgBusy = mkctrl(PROGRESS_CLASSW, L"", WS_CHILD | PBS_MARQUEE,
                             0, 16, 642, 572, 8, ID_PROG_BUSY, false);
    g_app.hStatus = mkctrl(L"STATIC", L"Ready • 100% Offline • PDF 2.0 AES-256 (R=6) + Optional Argon2id/GCM Vault",
                           WS_CHILD | WS_VISIBLE, 0, 16, 654, 572, 20, ID_LBL_STATUS, false);

    /* Pre-load any PDF files dropped onto PDFVault.exe in Explorer */
    for (int i = 1; i < argc; i++) {
        size_t l = wcslen(argv[i]);
        if (l > 4 && _wcsicmp(argv[i] + l - 4, L".pdf") == 0) add_pdf_path(argv[i]);
    }
    if (g_app.file_count > 0) refresh_listview(0);

    ShowWindow(g_app.hwnd, SW_SHOW);
    UpdateWindow(g_app.hwnd);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(g_app.hwnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }

    DeleteObject(g_app.font);
    DeleteObject(g_app.bold);
    CoUninitialize();
    return 0;
}

#endif
