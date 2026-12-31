#ifndef TJ_PLATFORM_H
#define TJ_PLATFORM_H

#include "core/audit.h"
#include "core/canary.h"
#include "core/env.h"
#include "core/error.h"
#include "core/path.h"
#include "core/workspace.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#ifdef _WIN32
#include <wchar.h>
#endif

int32_t tj_plat_current_os_error(void);
void tj_plat_secure_zero(void *ptr, size_t len);
void tj_plat_close_fd_safe(int *fd);

char tj_plat_path_native_sep(void);
bool tj_plat_path_is_sep(char ch);
bool tj_plat_path_char_eq(char a, char b);
bool tj_plat_path_is_root(const char *canon);
size_t tj_plat_path_min_cap(void);
tj_status_t tj_plat_path_parse_prefix(const char *path, char prefix[4], size_t *prefix_len, size_t *start_idx, bool *is_abs, tj_error_t *err);
tj_status_t tj_plat_path_validate_segment(const char *seg, size_t len, tj_error_t *err);
tj_status_t tj_plat_path_validate_rel_subpath(const char *rel_subpath, tj_error_t *err);
tj_status_t tj_plat_path_canonicalize(const char *raw_path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err);
tj_status_t tj_plat_path_resolve_confined(const char *root_canonical, const char *norm_rel, uint32_t strict_flags, char *out_buf, size_t out_cap, tj_error_t *err);

bool tj_plat_env_key_equal(const char *a, const char *b, size_t len);
bool tj_plat_env_is_valid_char(char ch, size_t index);
const char *tj_plat_env_lookup_host(const char *name, char *scratch, size_t scratch_cap);
char tj_plat_env_path_sep(void);
const char *tj_plat_env_default_path(void);
bool tj_plat_env_is_abs_path_segment(const char *seg, size_t len);
const char *const *tj_plat_env_baseline_keys(size_t *out_count);
#ifdef _WIN32
tj_status_t tj_env_to_win32_block(const tj_env_t *env, wchar_t **out_block, size_t *out_wchars, tj_error_t *err);
#endif

tj_status_t tj_plat_random_bytes(unsigned char *out_buf, size_t len, tj_error_t *err);
FILE *tj_plat_fopen_write_nofollow(const char *canon_path, tj_error_t *err);

tj_status_t tj_plat_ws_prepare_scratch(const char *host_workdir, char *scratch_dir, size_t scratch_cap, tj_ws_manifest_entry_t **manifest, size_t *count, size_t *cap, tj_error_t *err);
tj_status_t tj_plat_ws_scan_scratch(const char *scratch_dir, tj_ws_manifest_entry_t **manifest, size_t *count, size_t *cap, tj_error_t *err);
tj_status_t tj_plat_ws_delete_file(const char *dst_path, tj_error_t *err);
tj_status_t tj_plat_ws_ensure_parent_dirs(const char *canon_target, const char *norm_rel, tj_error_t *err);
tj_status_t tj_plat_ws_commit_file(const char *src_path, const char *dst_path, tj_error_t *err);
tj_status_t tj_plat_ws_remove_tree(const char *canon_dir, tj_error_t *err);

#endif
