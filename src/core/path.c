#include "core/path.h"
#include "platform/platform.h"

#include <string.h>

bool tj_path_has_control_chars(const char *str) {
    for (size_t i = 0U; str[i] != '\0'; ++i) {
        unsigned char uc = (unsigned char)str[i];
        if (uc < 0x20U || uc == 0x7FU) { return true; }
    }
    return false;
}

tj_status_t tj_path_validate_segment(const char *seg, size_t len, uint32_t flags, tj_error_t *err) {
    if (len == 0U) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "empty path segment"); }
    if (len == 2U && seg[0] == '.' && seg[1] == '.' && (flags & TJ_PATH_FLAG_ALLOW_TRAVERSAL) == 0U) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "path traversal segment rejected");
    }
    return tj_plat_path_validate_segment(seg, len, err);
}

tj_status_t tj_path_normalize_lexical(const char *path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    if (path == NULL || out_buf == NULL || out_cap < 4U) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid path normalization arguments");
    }
    if (path[0] == '\0' || tj_path_has_control_chars(path)) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "empty or control-char path");
    }
    size_t raw_len = strlen(path);
    if (raw_len >= TJ_PATH_MAX_LEN) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "path exceeds maximum allowed length");
    }

    char prefix[4] = {0};
    size_t prefix_len = 0U;
    size_t idx = 0U;
    bool is_abs = false;
    tj_status_t pst = tj_plat_path_parse_prefix(path, prefix, &prefix_len, &idx, &is_abs, err);
    if (pst != TJ_OK) { return pst; }

    size_t seg_starts[256];
    size_t seg_lens[256];
    size_t seg_count = 0U;

    while (idx < raw_len) {
        while (idx < raw_len && tj_plat_path_is_sep(path[idx])) { ++idx; }
        if (idx >= raw_len) { break; }
        size_t start = idx;
        while (idx < raw_len && !tj_plat_path_is_sep(path[idx])) { ++idx; }
        size_t len = idx - start;
        tj_status_t st = tj_path_validate_segment(path + start, len, flags, err);
        if (st != TJ_OK) { return st; }
        if (len == 1U && path[start] == '.') { continue; }
        if (len == 2U && path[start] == '.' && path[start + 1U] == '.') {
            if (seg_count > 0U && !(seg_lens[seg_count - 1U] == 2U && path[seg_starts[seg_count - 1U]] == '.' && path[seg_starts[seg_count - 1U] + 1U] == '.')) {
                --seg_count;
                continue;
            }
            if (is_abs) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "path traversal escapes filesystem root"); }
        }
        if (seg_count >= 256U) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "too many path segments"); }
        seg_starts[seg_count] = start;
        seg_lens[seg_count] = len;
        ++seg_count;
    }

    if (!is_abs && seg_count == 0U) {
        if (out_cap < 2U) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "output buffer too small"); }
        out_buf[0] = '.';
        out_buf[1] = '\0';
        return TJ_OK;
    }

    size_t pos = 0U;
    if (prefix_len > 0U) {
        if (prefix_len >= out_cap) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "output buffer too small"); }
        memcpy(out_buf, prefix, prefix_len);
        pos = prefix_len;
    }
    char sep = tj_plat_path_native_sep();
    for (size_t i = 0U; i < seg_count; ++i) {
        if (i > 0U) {
            if (pos + 1U >= out_cap) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "output buffer too small"); }
            out_buf[pos++] = sep;
        }
        if (pos + seg_lens[i] >= out_cap) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "output buffer too small"); }
        memcpy(out_buf + pos, path + seg_starts[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out_buf[pos] = '\0';
    return TJ_OK;
}

tj_status_t tj_path_canonicalize(const char *raw_path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    if (raw_path == NULL || out_buf == NULL || out_cap < tj_plat_path_min_cap()) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid path canonicalization arguments");
    }
    if (raw_path[0] == '\0' || tj_path_has_control_chars(raw_path)) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "empty or control-char path");
    }
    return tj_plat_path_canonicalize(raw_path, flags, out_buf, out_cap, err);
}

tj_status_t tj_path_is_beneath(const char *root_canonical, const char *candidate_canonical, bool *out_beneath, tj_error_t *err) {
    if (root_canonical == NULL || candidate_canonical == NULL || out_beneath == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid tj_path_is_beneath arguments");
    }
    *out_beneath = false;
    size_t rlen = strlen(root_canonical);
    size_t clen = strlen(candidate_canonical);
    if (rlen == 0U || clen < rlen) { return TJ_OK; }

    for (size_t i = 0U; i < rlen; ++i) {
        if (!tj_plat_path_char_eq(root_canonical[i], candidate_canonical[i])) { return TJ_OK; }
    }
    if (clen == rlen || tj_plat_path_is_root(root_canonical)) { *out_beneath = true; return TJ_OK; }
    if (candidate_canonical[rlen] == tj_plat_path_native_sep()) { *out_beneath = true; }
    return TJ_OK;
}

tj_status_t tj_path_join_confined(const char *root_canonical, const char *rel_subpath, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    if (root_canonical == NULL || rel_subpath == NULL || out_buf == NULL || out_cap < 4U) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid confined join arguments");
    }
    if (rel_subpath[0] == '\0' || tj_plat_path_is_sep(rel_subpath[0]) || tj_path_has_control_chars(rel_subpath)) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "subpath must be non-empty relative path");
    }
    tj_status_t rst = tj_plat_path_validate_rel_subpath(rel_subpath, err);
    if (rst != TJ_OK) { return rst; }

    char norm_rel[TJ_PATH_MAX_LEN];
    uint32_t lex_flags = flags & ~(uint32_t)TJ_PATH_FLAG_ALLOW_TRAVERSAL;
    tj_status_t lst = tj_path_normalize_lexical(rel_subpath, lex_flags, norm_rel, sizeof(norm_rel), err);
    if (lst != TJ_OK) { return lst; }
    if (strcmp(norm_rel, "..") == 0 || strncmp(norm_rel, "../", 3U) == 0 || strncmp(norm_rel, "..\\", 3U) == 0) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "traversal rejected in confined subpath");
    }

    uint32_t strict_flags = (flags & ~(uint32_t)TJ_PATH_FLAG_ALLOW_TRAVERSAL) | (uint32_t)TJ_PATH_FLAG_NO_SYMLINKS;
    char resolved[TJ_PATH_MAX_LEN];
    tj_status_t cst = tj_plat_path_resolve_confined(root_canonical, norm_rel, strict_flags, resolved, sizeof(resolved), err);
    if (cst != TJ_OK) { return cst; }

    bool beneath = false;
    tj_status_t bst = tj_path_is_beneath(root_canonical, resolved, &beneath, err);
    if (bst != TJ_OK) { return bst; }
    if (!beneath) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "resolved path escaped confined root");
    }

    size_t res_len = strlen(resolved);
    if (res_len >= out_cap) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "output buffer too small");
    }
    memcpy(out_buf, resolved, res_len + 1U);
    return TJ_OK;
}
