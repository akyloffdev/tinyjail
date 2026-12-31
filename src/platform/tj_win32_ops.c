#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "platform/platform.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <windows.h>
#include <bcrypt.h>

static volatile LONG g_ws_seq = 0;

int32_t tj_plat_current_os_error(void) {
    return (int32_t)GetLastError();
}

void tj_plat_secure_zero(void *ptr, size_t len) {
    SecureZeroMemory(ptr, len);
}

void tj_plat_close_fd_safe(int *fd) {
    *fd = -1;
}

char tj_plat_path_native_sep(void) { return '\\'; }
bool tj_plat_path_is_sep(char ch) { return ch == '/' || ch == '\\'; }

bool tj_plat_path_char_eq(char a, char b) {
    char la = (a >= 'A' && a <= 'Z') ? (char)(a + ('a' - 'A')) : a;
    char lb = (b >= 'A' && b <= 'Z') ? (char)(b + ('a' - 'A')) : b;
    return la == lb;
}

bool tj_plat_path_is_root(const char *canon) {
    return strlen(canon) == 3U && canon[1] == ':' && canon[2] == '\\';
}

size_t tj_plat_path_min_cap(void) { return 4U; }

tj_status_t tj_plat_path_parse_prefix(const char *path, char prefix[4], size_t *prefix_len, size_t *start_idx, bool *is_abs, tj_error_t *err) {
    if (tj_plat_path_is_sep(path[0]) && tj_plat_path_is_sep(path[1])) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "UNC and device namespace paths are rejected");
    }
    if (isalpha((unsigned char)path[0]) && path[1] == ':') {
        if (!tj_plat_path_is_sep(path[2])) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "drive-relative paths are rejected");
        }
        prefix[0] = (char)toupper((unsigned char)path[0]);
        prefix[1] = ':';
        prefix[2] = '\\';
        *prefix_len = 3U;
        *start_idx = 3U;
        *is_abs = true;
    } else if (tj_plat_path_is_sep(path[0])) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "root-relative path without drive is rejected");
    }
    return TJ_OK;
}

static bool is_win_reserved_name(const char *seg, size_t len) {
    size_t stem_len = len;
    for (size_t i = 0U; i < len; ++i) {
        if (seg[i] == '.') { stem_len = i; break; }
    }
    if (stem_len == 3U) {
        char upper[4];
        for (size_t i = 0U; i < 3U; ++i) { upper[i] = (char)toupper((unsigned char)seg[i]); }
        upper[3] = '\0';
        if (strcmp(upper, "CON") == 0 || strcmp(upper, "PRN") == 0 || strcmp(upper, "AUX") == 0 || strcmp(upper, "NUL") == 0) {
            return true;
        }
    }
    if (stem_len == 4U) {
        char upper[5];
        for (size_t i = 0U; i < 4U; ++i) { upper[i] = (char)toupper((unsigned char)seg[i]); }
        upper[4] = '\0';
        if ((strncmp(upper, "COM", 3U) == 0 || strncmp(upper, "LPT", 3U) == 0) && upper[3] >= '1' && upper[3] <= '9') {
            return true;
        }
    }
    return false;
}

tj_status_t tj_plat_path_validate_segment(const char *seg, size_t len, tj_error_t *err) {
    for (size_t i = 0U; i < len; ++i) {
        char ch = seg[i];
        if (ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|') {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "illegal Windows filename character");
        }
    }
    if (seg[len - 1U] == ' ' || (seg[len - 1U] == '.' && !(len == 1U || (len == 2U && seg[0] == '.')))) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "trailing space or dot in Windows path segment");
    }
    if (is_win_reserved_name(seg, len)) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "reserved Windows device name rejected");
    }
    return TJ_OK;
}

tj_status_t tj_plat_path_validate_rel_subpath(const char *rel_subpath, tj_error_t *err) {
    if (isalpha((unsigned char)rel_subpath[0]) && rel_subpath[1] == ':') {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "drive prefix rejected in relative subpath");
    }
    return TJ_OK;
}

static tj_status_t utf8_to_wide(const char *utf8, wchar_t *out, size_t cap, tj_error_t *err) {
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, out, (int)cap);
    if (needed <= 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "UTF-8 to UTF-16 path conversion failed"); }
    return TJ_OK;
}

static tj_status_t wide_to_utf8(const wchar_t *wide, char *out, size_t cap, tj_error_t *err) {
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, out, (int)cap, NULL, NULL);
    if (needed <= 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "UTF-16 to UTF-8 path conversion failed"); }
    return TJ_OK;
}

static tj_status_t resolve_win_handle_path(HANDLE handle, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(handle, &info)) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "GetFileInformationByHandle failed");
    }
    if ((flags & TJ_PATH_FLAG_NO_SYMLINKS) != 0U && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "reparse point encountered in strict path");
    }
    if ((flags & TJ_PATH_FLAG_REQUIRE_DIR) != 0U && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "path is not a directory");
    }
    if ((flags & TJ_PATH_FLAG_REQUIRE_FILE) != 0U && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "path is not a regular file");
    }

    wchar_t wfinal[TJ_PATH_MAX_LEN];
    DWORD wlen = GetFinalPathNameByHandleW(handle, wfinal, TJ_PATH_MAX_LEN, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (wlen == 0U || wlen >= TJ_PATH_MAX_LEN) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "GetFinalPathNameByHandleW failed");
    }
    const wchar_t *src = wfinal;
    if (wcsncmp(wfinal, L"\\\\?\\UNC\\", 8U) == 0) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "UNC path rejected");
    }
    if (wcsncmp(wfinal, L"\\\\?\\", 4U) == 0 && iswalpha(wfinal[4]) && wfinal[5] == L':') { src = wfinal + 4; }
    return wide_to_utf8(src, out_buf, out_cap, err);
}

static tj_status_t check_no_reparse_range_win(const char *abs_dos_path, size_t start_offset, bool check_leaf, tj_error_t *err) {
    size_t len = strlen(abs_dos_path);
    char cur[TJ_PATH_MAX_LEN];
    if (len >= sizeof(cur) || len < 3U || start_offset > len) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "invalid Windows path");
    }
    memcpy(cur, abs_dos_path, len + 1U);

    for (size_t i = start_offset; i <= len; ++i) {
        if (cur[i] != '\\' && cur[i] != '\0') { continue; }
        if (cur[i] == '\0' && !check_leaf) { break; }
        char saved = cur[i];
        cur[i] = '\0';
        wchar_t wcur[TJ_PATH_MAX_LEN];
        tj_status_t wst = utf8_to_wide(cur, wcur, TJ_PATH_MAX_LEN, err);
        if (wst != TJ_OK) { return wst; }
        DWORD attrs = GetFileAttributesW(wcur);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "failed to inspect path component");
        }
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "reparse point encountered in path");
        }
        cur[i] = saved;
    }
    return TJ_OK;
}

static tj_status_t canonicalize_win_with_prefix(const char *raw_path, size_t reparse_start_offset, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    char abs_input[TJ_PATH_MAX_LEN];
    if (isalpha((unsigned char)raw_path[0]) && raw_path[1] == ':' && tj_plat_path_is_sep(raw_path[2])) {
        size_t rlen = strlen(raw_path);
        if (rlen >= sizeof(abs_input)) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "path exceeds maximum length"); }
        memcpy(abs_input, raw_path, rlen + 1U);
    } else {
        wchar_t wraw[TJ_PATH_MAX_LEN], wfull[TJ_PATH_MAX_LEN];
        tj_status_t wst = utf8_to_wide(raw_path, wraw, TJ_PATH_MAX_LEN, err);
        if (wst != TJ_OK) { return wst; }
        DWORD flen = GetFullPathNameW(wraw, TJ_PATH_MAX_LEN, wfull, NULL);
        if (flen == 0U || flen >= TJ_PATH_MAX_LEN) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "GetFullPathNameW failed");
        }
        tj_status_t ust = wide_to_utf8(wfull, abs_input, sizeof(abs_input), err);
        if (ust != TJ_OK) { return ust; }
    }

    char lex_buf[TJ_PATH_MAX_LEN];
    tj_status_t lst = tj_path_normalize_lexical(abs_input, flags, lex_buf, sizeof(lex_buf), err);
    if (lst != TJ_OK) { return lst; }

    wchar_t wlex[TJ_PATH_MAX_LEN];
    tj_status_t wst = utf8_to_wide(lex_buf, wlex, TJ_PATH_MAX_LEN, err);
    if (wst != TJ_OK) { return wst; }

    DWORD open_flags = FILE_FLAG_BACKUP_SEMANTICS;
    if ((flags & TJ_PATH_FLAG_NO_SYMLINKS) != 0U) { open_flags |= FILE_FLAG_OPEN_REPARSE_POINT; }
    HANDLE handle = CreateFileW(wlex, 0U, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, open_flags, NULL);
    if (handle != INVALID_HANDLE_VALUE) {
        if ((flags & TJ_PATH_FLAG_NO_SYMLINKS) != 0U) {
            tj_status_t ast = check_no_reparse_range_win(lex_buf, reparse_start_offset, true, err);
            if (ast != TJ_OK) { CloseHandle(handle); return ast; }
        }
        tj_status_t rst = resolve_win_handle_path(handle, flags, out_buf, out_cap, err);
        CloseHandle(handle);
        return rst;
    }

    DWORD last_err = GetLastError();
    if ((last_err != ERROR_FILE_NOT_FOUND && last_err != ERROR_PATH_NOT_FOUND) || (flags & TJ_PATH_FLAG_MUST_EXIST) != 0U || (flags & TJ_PATH_FLAG_REQUIRE_DIR) != 0U) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)last_err, "failed to open Windows path");
    }

    char *sep = strrchr(lex_buf, '\\');
    if (sep == NULL || sep < lex_buf + 2) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "invalid Windows parent path"); }
    char parent[TJ_PATH_MAX_LEN];
    size_t parent_len = (sep == lex_buf + 2) ? 3U : (size_t)(sep - lex_buf);
    memcpy(parent, lex_buf, parent_len);
    parent[parent_len] = '\0';
    const char *leaf = sep + 1;
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "invalid leaf segment");
    }

    if ((flags & TJ_PATH_FLAG_NO_SYMLINKS) != 0U && parent_len >= reparse_start_offset) {
        tj_status_t ast = check_no_reparse_range_win(parent, reparse_start_offset, true, err);
        if (ast != TJ_OK) { return ast; }
    }

    wchar_t wparent[TJ_PATH_MAX_LEN];
    wst = utf8_to_wide(parent, wparent, TJ_PATH_MAX_LEN, err);
    if (wst != TJ_OK) { return wst; }
    HANDLE phandle = CreateFileW(wparent, 0U, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, open_flags, NULL);
    if (phandle == INVALID_HANDLE_VALUE) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "parent directory does not exist");
    }
    char canon_parent[TJ_PATH_MAX_LEN];
    tj_status_t rst = resolve_win_handle_path(phandle, flags & ~(uint32_t)TJ_PATH_FLAG_REQUIRE_FILE, canon_parent, sizeof(canon_parent), err);
    CloseHandle(phandle);
    if (rst != TJ_OK) { return rst; }

    size_t clen = strlen(canon_parent);
    int written = (clen == 3U && canon_parent[2] == '\\')
        ? snprintf(out_buf, out_cap, "%s%s", canon_parent, leaf)
        : snprintf(out_buf, out_cap, "%s\\%s", canon_parent, leaf);
    if (written < 0 || (size_t)written >= out_cap) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "canonical path exceeds output buffer");
    }
    return TJ_OK;
}

tj_status_t tj_plat_path_canonicalize(const char *raw_path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    return canonicalize_win_with_prefix(raw_path, 3U, flags, out_buf, out_cap, err);
}

tj_status_t tj_plat_path_resolve_confined(const char *root_canonical, const char *norm_rel, uint32_t strict_flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    char combined[TJ_PATH_MAX_LEN * 2U + 2U];
    size_t rlen = strlen(root_canonical);
    int written = (rlen > 0U && tj_plat_path_is_sep(root_canonical[rlen - 1U]))
        ? snprintf(combined, sizeof(combined), "%s%s", root_canonical, norm_rel)
        : snprintf(combined, sizeof(combined), "%s\\%s", root_canonical, norm_rel);
    if (written < 0 || (size_t)written >= TJ_PATH_MAX_LEN) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "confined path exceeds maximum length");
    }
    size_t start_offset = (rlen > 0U && tj_plat_path_is_sep(root_canonical[rlen - 1U])) ? rlen : (rlen + 1U);
    return canonicalize_win_with_prefix(combined, start_offset, strict_flags, out_buf, out_cap, err);
}

bool tj_plat_env_key_equal(const char *a, const char *b, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) { return false; }
    }
    return true;
}

bool tj_plat_env_is_valid_char(char ch, size_t index) {
    (void)ch; (void)index;
    return true;
}

const char *tj_plat_env_lookup_host(const char *name, char *scratch, size_t scratch_cap) {
    wchar_t wname[TJ_ENV_NAME_MAX];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, wname, TJ_ENV_NAME_MAX) <= 0) { return NULL; }
    wchar_t wval[4096];
    DWORD rc = GetEnvironmentVariableW(wname, wval, 4096U);
    if (rc == 0U || rc >= 4096U) { return NULL; }
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wval, -1, scratch, (int)scratch_cap, NULL, NULL) <= 0) { return NULL; }
    return scratch;
}

char tj_plat_env_path_sep(void) { return ';'; }
const char *tj_plat_env_default_path(void) { return "C:\\Windows\\System32;C:\\Windows"; }

bool tj_plat_env_is_abs_path_segment(const char *seg, size_t len) {
    return len >= 3U && isalpha((unsigned char)seg[0]) && seg[1] == ':' && (seg[2] == '\\' || seg[2] == '/');
}

const char *const *tj_plat_env_baseline_keys(size_t *out_count) {
    static const char *const keys[] = { "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "OS", "PROCESSOR_ARCHITECTURE" };
    *out_count = sizeof(keys) / sizeof(keys[0]);
    return keys;
}

static int cmp_win32_env_entry(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    const char *eqa = strchr(sa, '=');
    const char *eqb = strchr(sb, '=');
    size_t la = (eqa != NULL) ? (size_t)(eqa - sa) : strlen(sa);
    size_t lb = (eqb != NULL) ? (size_t)(eqb - sb) : strlen(sb);
    size_t min_l = (la < lb) ? la : lb;
    for (size_t i = 0U; i < min_l; ++i) {
        int ca = tolower((unsigned char)sa[i]);
        int cb = tolower((unsigned char)sb[i]);
        if (ca != cb) { return (ca < cb) ? -1 : 1; }
    }
    if (la != lb) { return (la < lb) ? -1 : 1; }
    return 0;
}

tj_status_t tj_env_to_win32_block(const tj_env_t *env, wchar_t **out_block, size_t *out_wchars, tj_error_t *err) {
    if (env == NULL || out_block == NULL || out_wchars == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid win32 env block arguments");
    }
    *out_block = NULL;
    *out_wchars = 0U;

    char **sorted = NULL;
    if (env->count > 0U) {
        sorted = (char **)malloc(env->count * sizeof(char *));
        if (sorted == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory sorting env block"); }
        memcpy(sorted, env->entries, env->count * sizeof(char *));
        qsort(sorted, env->count, sizeof(char *), cmp_win32_env_entry);
    }

    size_t total_wchars = 1U;
    for (size_t i = 0U; i < env->count; ++i) {
        int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, sorted[i], -1, NULL, 0);
        if (need <= 0) {
            free(sorted);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, (int32_t)GetLastError(), "invalid UTF-8 in env entry");
        }
        total_wchars += (size_t)need;
    }
    if (total_wchars > (size_t)INT_MAX) {
        free(sorted);
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "environment block exceeds Win32 limit");
    }

    wchar_t *block = (wchar_t *)calloc(total_wchars, sizeof(wchar_t));
    if (block == NULL) { free(sorted); return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating win32 env block"); }

    size_t offset = 0U;
    for (size_t i = 0U; i < env->count; ++i) {
        int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, sorted[i], -1, block + offset, (int)(total_wchars - offset));
        if (written <= 0) {
            free(sorted);
            tj_free_zeroed(block, total_wchars * sizeof(wchar_t));
            return tj_error_set(err, TJ_ERR_INTERNAL, (int32_t)GetLastError(), "UTF-16 conversion failed");
        }
        offset += (size_t)written;
    }
    block[offset] = L'\0';
    free(sorted);
    *out_block = block;
    *out_wchars = total_wchars;
    return TJ_OK;
}

tj_status_t tj_plat_random_bytes(unsigned char *out_buf, size_t len, tj_error_t *err) {
    if (len > (size_t)ULONG_MAX) { return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "random byte request too large"); }
    NTSTATUS nst = BCryptGenRandom(NULL, out_buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (nst < 0) { return tj_error_set(err, TJ_ERR_INTERNAL, (int32_t)nst, "BCryptGenRandom failed"); }
    return TJ_OK;
}

FILE *tj_plat_fopen_write_nofollow(const char *canon_path, tj_error_t *err) {
    FILE *fp = fopen(canon_path, "wb");
    if (fp == NULL) { tj_error_set(err, TJ_ERR_IO, (int32_t)GetLastError(), "failed opening policy output file"); }
    return fp;
}

static tj_status_t hash_and_copy_win32(const char *src_path, const char *dst_path, bool do_copy, uint64_t *out_size, uint64_t *out_hash, tj_error_t *err) {
    wchar_t wsrc[TJ_PATH_MAX_LEN];
    tj_status_t st = utf8_to_wide(src_path, wsrc, TJ_PATH_MAX_LEN, err);
    if (st != TJ_OK) { return st; }

    HANDLE sh = CreateFileW(wsrc, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (sh == INVALID_HANDLE_VALUE) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "failed opening workspace file");
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(sh, &info) || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0U) {
        CloseHandle(sh);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "reparse point or non-file rejected in workspace");
    }

    HANDLE dh = INVALID_HANDLE_VALUE;
    if (do_copy) {
        wchar_t wdst[TJ_PATH_MAX_LEN];
        st = utf8_to_wide(dst_path, wdst, TJ_PATH_MAX_LEN, err);
        if (st != TJ_OK) { CloseHandle(sh); return st; }
        dh = CreateFileW(wdst, GENERIC_WRITE, 0U, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (dh == INVALID_HANDLE_VALUE) {
            DWORD le = GetLastError(); CloseHandle(sh);
            return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "failed creating scratch file");
        }
    }

    uint64_t h = 14695981039346656037ULL;
    uint64_t total = 0U;
    unsigned char buf[16384];
    for (;;) {
        DWORD nr = 0U;
        if (!ReadFile(sh, buf, (DWORD)sizeof(buf), &nr, NULL)) {
            DWORD le = GetLastError(); CloseHandle(sh);
            if (dh != INVALID_HANDLE_VALUE) { CloseHandle(dh); }
            return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "ReadFile failed in workspace");
        }
        if (nr == 0U) { break; }
        total += (uint64_t)nr;
        h = tj_ws_fnv1a_step(h, buf, (size_t)nr);
        if (do_copy) {
            DWORD nw = 0U;
            if (!WriteFile(dh, buf, nr, &nw, NULL) || nw != nr) {
                DWORD le = GetLastError(); CloseHandle(sh); CloseHandle(dh);
                return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "WriteFile failed in scratch copy");
            }
        }
    }
    CloseHandle(sh);
    if (dh != INVALID_HANDLE_VALUE) { CloseHandle(dh); }
    *out_size = total;
    *out_hash = h;
    return TJ_OK;
}

static tj_status_t walk_win32_dir(const char *src_root, const char *dst_root, const char *rel_prefix, bool do_copy, uint32_t depth, tj_ws_manifest_entry_t **list, size_t *count, size_t *cap, tj_error_t *err) {
    if (depth > TJ_WS_MAX_DEPTH) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "workspace directory depth limit exceeded"); }
    char pattern[TJ_PATH_MAX_LEN * 2U + 16U];
    int pn = (rel_prefix[0] == '\0')
        ? snprintf(pattern, sizeof(pattern), "%.*s\\*", (int)(TJ_PATH_MAX_LEN - 1U), src_root)
        : snprintf(pattern, sizeof(pattern), "%.*s\\%.*s\\*", (int)(TJ_PATH_MAX_LEN - 1U), src_root, (int)(TJ_PATH_MAX_LEN - 1U), rel_prefix);
    if (pn < 0 || (size_t)pn >= TJ_PATH_MAX_LEN) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "workspace pattern exceeds max length"); }
    wchar_t wpat[TJ_PATH_MAX_LEN];
    tj_status_t st = utf8_to_wide(pattern, wpat, TJ_PATH_MAX_LEN, err);
    if (st != TJ_OK) { return st; }

    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(wpat, &fd);
    if (fh == INVALID_HANDLE_VALUE) {
        DWORD le = GetLastError();
        if (le == ERROR_FILE_NOT_FOUND) { return TJ_OK; }
        return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "FindFirstFileW failed in workspace");
    }

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) { continue; }
        char name_utf8[512];
        st = wide_to_utf8(fd.cFileName, name_utf8, sizeof(name_utf8), err);
        if (st != TJ_OK) { break; }

        char rel[TJ_PATH_MAX_LEN * 2U];
        int rn = (rel_prefix[0] == '\0')
            ? snprintf(rel, sizeof(rel), "%.*s", 512, name_utf8)
            : snprintf(rel, sizeof(rel), "%.*s\\%.*s", (int)(TJ_PATH_MAX_LEN - 1U), rel_prefix, 512, name_utf8);
        if (rn < 0 || (size_t)rn >= TJ_PATH_MAX_LEN) { st = tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "relative path exceeds limit"); break; }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
            st = tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "reparse point rejected in ephemeral workspace: %.*s", 180, rel);
            break;
        }

        char src_full[TJ_PATH_MAX_LEN * 2U + 16U];
        char dst_full[TJ_PATH_MAX_LEN * 2U + 16U];
        int sn = snprintf(src_full, sizeof(src_full), "%.*s\\%.*s", (int)(TJ_PATH_MAX_LEN - 1U), src_root, (int)(TJ_PATH_MAX_LEN - 1U), rel);
        if (sn < 0 || (size_t)sn >= TJ_PATH_MAX_LEN) { st = tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "src path too long"); break; }
        if (do_copy) {
            int dn = snprintf(dst_full, sizeof(dst_full), "%.*s\\%.*s", (int)(TJ_PATH_MAX_LEN - 1U), dst_root, (int)(TJ_PATH_MAX_LEN - 1U), rel);
            if (dn < 0 || (size_t)dn >= TJ_PATH_MAX_LEN) { st = tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "dst path too long"); break; }
        } else {
            dst_full[0] = '\0';
        }

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
            if (do_copy) {
                wchar_t wdst[TJ_PATH_MAX_LEN];
                st = utf8_to_wide(dst_full, wdst, TJ_PATH_MAX_LEN, err);
                if (st != TJ_OK) { break; }
                if (!CreateDirectoryW(wdst, NULL)) {
                    st = tj_error_set(err, TJ_ERR_IO, (int32_t)GetLastError(), "CreateDirectoryW failed in scratch workspace");
                    break;
                }
            }
            st = tj_ws_add_manifest_entry(list, count, cap, rel, 0U, 0U, true, err);
            if (st == TJ_OK) { st = walk_win32_dir(src_root, dst_root, rel, do_copy, depth + 1U, list, count, cap, err); }
            if (st != TJ_OK) { break; }
        } else {
            uint64_t fsize = 0U, fhash = 0U;
            st = hash_and_copy_win32(src_full, dst_full, do_copy, &fsize, &fhash, err);
            if (st != TJ_OK) { break; }
            st = tj_ws_add_manifest_entry(list, count, cap, rel, fsize, fhash, false, err);
            if (st != TJ_OK) { break; }
        }
    } while (FindNextFileW(fh, &fd));

    FindClose(fh);
    return st;
}

static tj_status_t remove_tree_win32(const char *dir_path, uint32_t depth, tj_error_t *err) {
    if (depth > TJ_WS_MAX_DEPTH) { return TJ_ERR_PATH_INVALID; }
    char pattern[TJ_PATH_MAX_LEN * 2U];
    int pn = snprintf(pattern, sizeof(pattern), "%.*s\\*", (int)(TJ_PATH_MAX_LEN - 1U), dir_path);
    if (pn < 0 || (size_t)pn >= TJ_PATH_MAX_LEN) { return TJ_ERR_PATH_INVALID; }
    wchar_t wpat[TJ_PATH_MAX_LEN];
    if (utf8_to_wide(pattern, wpat, TJ_PATH_MAX_LEN, err) != TJ_OK) { return TJ_ERR_PATH_INVALID; }

    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(wpat, &fd);
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) { continue; }
            char name_u[512];
            if (wide_to_utf8(fd.cFileName, name_u, sizeof(name_u), err) != TJ_OK) { continue; }
            char child[TJ_PATH_MAX_LEN * 2U];
            int cn = snprintf(child, sizeof(child), "%.*s\\%.*s", (int)(TJ_PATH_MAX_LEN - 1U), dir_path, 512, name_u);
            if (cn < 0 || (size_t)cn >= TJ_PATH_MAX_LEN) { continue; }
            wchar_t wchild[TJ_PATH_MAX_LEN];
            if (utf8_to_wide(child, wchild, TJ_PATH_MAX_LEN, err) != TJ_OK) { continue; }
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) { RemoveDirectoryW(wchild); }
                else { DeleteFileW(wchild); }
            } else if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
                remove_tree_win32(child, depth + 1U, err);
                RemoveDirectoryW(wchild);
            } else {
                SetFileAttributesW(wchild, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(wchild);
            }
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    wchar_t wdir[TJ_PATH_MAX_LEN];
    if (utf8_to_wide(dir_path, wdir, TJ_PATH_MAX_LEN, err) == TJ_OK) {
        if (!RemoveDirectoryW(wdir)) { return TJ_ERR_IO; }
    }
    return TJ_OK;
}

tj_status_t tj_plat_ws_prepare_scratch(const char *host_workdir, char *scratch_dir, size_t scratch_cap, tj_ws_manifest_entry_t **manifest, size_t *count, size_t *cap, tj_error_t *err) {
    char tmp_base[TJ_PATH_MAX_LEN];
    DWORD tlen = GetTempPathA(TJ_PATH_MAX_LEN, tmp_base);
    if (tlen == 0U || tlen >= TJ_PATH_MAX_LEN) {
        return tj_error_set(err, TJ_ERR_IO, (int32_t)GetLastError(), "GetTempPathA failed");
    }
    unsigned long seq = (unsigned long)InterlockedIncrement(&g_ws_seq);
    char raw_scratch[TJ_PATH_MAX_LEN * 2U];
    int rn = snprintf(raw_scratch, sizeof(raw_scratch), "%stinyjail_ws_%lu_%lu", tmp_base, (unsigned long)GetCurrentProcessId(), seq);
    if (rn < 0 || (size_t)rn >= scratch_cap) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "scratch workspace path exceeds limit");
    }
    memcpy(scratch_dir, raw_scratch, (size_t)rn + 1U);
    wchar_t wscratch[TJ_PATH_MAX_LEN];
    tj_status_t st = utf8_to_wide(scratch_dir, wscratch, TJ_PATH_MAX_LEN, err);
    if (st != TJ_OK) { return st; }
    if (!CreateDirectoryW(wscratch, NULL)) {
        return tj_error_set(err, TJ_ERR_IO, (int32_t)GetLastError(), "CreateDirectoryW failed for scratch workspace");
    }
    char canon_scratch[TJ_PATH_MAX_LEN];
    st = tj_path_canonicalize(scratch_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, canon_scratch, sizeof(canon_scratch), err);
    if (st != TJ_OK) { remove_tree_win32(scratch_dir, 0U, err); return st; }
    size_t clen = strlen(canon_scratch);
    if (clen >= scratch_cap) {
        remove_tree_win32(scratch_dir, 0U, err);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "canonical scratch path exceeds buffer");
    }
    memcpy(scratch_dir, canon_scratch, clen + 1U);

    st = walk_win32_dir(host_workdir, scratch_dir, "", true, 0U, manifest, count, cap, err);
    if (st != TJ_OK) { remove_tree_win32(scratch_dir, 0U, err); return st; }
    return TJ_OK;
}

tj_status_t tj_plat_ws_scan_scratch(const char *scratch_dir, tj_ws_manifest_entry_t **manifest, size_t *count, size_t *cap, tj_error_t *err) {
    return walk_win32_dir(scratch_dir, "", "", false, 0U, manifest, count, cap, err);
}

tj_status_t tj_plat_ws_delete_file(const char *dst_path, tj_error_t *err) {
    wchar_t wdst[TJ_PATH_MAX_LEN];
    tj_status_t st = utf8_to_wide(dst_path, wdst, TJ_PATH_MAX_LEN, err);
    if (st != TJ_OK) { return st; }
    DWORD attrs = GetFileAttributesW(wdst);
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "unsafe target file during delete commit");
        }
        if (!DeleteFileW(wdst)) {
            return tj_error_set(err, TJ_ERR_IO, (int32_t)GetLastError(), "DeleteFileW failed during commit");
        }
    }
    return TJ_OK;
}

tj_status_t tj_plat_ws_ensure_parent_dirs(const char *canon_target, const char *norm_rel, tj_error_t *err) {
    char buf[TJ_PATH_MAX_LEN];
    snprintf(buf, sizeof(buf), "%.*s", (int)(sizeof(buf) - 1U), norm_rel);
    char *last = strrchr(buf, '\\');
    if (last == NULL) { return TJ_OK; }
    *last = '\0';

    char cur[TJ_PATH_MAX_LEN];
    snprintf(cur, sizeof(cur), "%.*s", (int)(sizeof(cur) - 1U), canon_target);
    char *p = buf;
    while (*p != '\0') {
        while (*p == '\\') { ++p; }
        if (*p == '\0') { break; }
        char *sep = strchr(p, '\\');
        if (sep != NULL) { *sep = '\0'; }
        char next[TJ_PATH_MAX_LEN * 2U + 16U];
        int nn = snprintf(next, sizeof(next), "%.*s\\%.*s", (int)(TJ_PATH_MAX_LEN - 1U), cur, (int)(TJ_PATH_MAX_LEN - 1U), p);
        if (nn < 0 || (size_t)nn >= TJ_PATH_MAX_LEN) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "commit parent path exceeds limit");
        }
        wchar_t wnext[TJ_PATH_MAX_LEN];
        tj_status_t wst = utf8_to_wide(next, wnext, TJ_PATH_MAX_LEN, err);
        if (wst != TJ_OK) { return wst; }
        DWORD attrs = GetFileAttributesW(wnext);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            if (!CreateDirectoryW(wnext, NULL)) {
                return tj_error_set(err, TJ_ERR_IO, (int32_t)GetLastError(), "CreateDirectoryW failed during commit");
            }
        } else if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "unsafe reparse point or file in commit parent path");
        }
        memcpy(cur, next, (size_t)nn + 1U);
        if (sep == NULL) { break; }
        p = sep + 1;
    }
    return TJ_OK;
}

tj_status_t tj_plat_ws_commit_file(const char *src_path, const char *dst_path, tj_error_t *err) {
    wchar_t wsrc[TJ_PATH_MAX_LEN], wdst[TJ_PATH_MAX_LEN];
    tj_status_t st = utf8_to_wide(src_path, wsrc, TJ_PATH_MAX_LEN, err);
    if (st != TJ_OK) { return st; }
    st = utf8_to_wide(dst_path, wdst, TJ_PATH_MAX_LEN, err);
    if (st != TJ_OK) { return st; }

    HANDLE sh = CreateFileW(wsrc, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (sh == INVALID_HANDLE_VALUE) { return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "failed opening scratch file for commit"); }
    BY_HANDLE_FILE_INFORMATION sinfo;
    if (!GetFileInformationByHandle(sh, &sinfo) || (sinfo.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U) {
        CloseHandle(sh);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "unsafe scratch file during commit");
    }
    HANDLE dh = CreateFileW(wdst, GENERIC_WRITE, 0U, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (dh == INVALID_HANDLE_VALUE) {
        DWORD le = GetLastError(); CloseHandle(sh);
        return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "failed opening commit destination file");
    }
    unsigned char buf[16384];
    for (;;) {
        DWORD nr = 0U;
        if (!ReadFile(sh, buf, (DWORD)sizeof(buf), &nr, NULL)) {
            DWORD le = GetLastError(); CloseHandle(sh); CloseHandle(dh);
            return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "ReadFile failed during commit");
        }
        if (nr == 0U) { break; }
        DWORD nw = 0U;
        if (!WriteFile(dh, buf, nr, &nw, NULL) || nw != nr) {
            DWORD le = GetLastError(); CloseHandle(sh); CloseHandle(dh);
            return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "WriteFile failed during commit");
        }
    }
    CloseHandle(sh);
    CloseHandle(dh);
    return TJ_OK;
}

tj_status_t tj_plat_ws_remove_tree(const char *canon_dir, tj_error_t *err) {
    return remove_tree_win32(canon_dir, 0U, err);
}
