#ifndef TJ_CORE_PATH_H
#define TJ_CORE_PATH_H

#include "core/error.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TJ_PATH_MAX_LEN 4096U

typedef enum tj_path_flags {
    TJ_PATH_FLAG_NONE = 0U,
    TJ_PATH_FLAG_MUST_EXIST = 1U << 0,
    TJ_PATH_FLAG_NO_SYMLINKS = 1U << 1,
    TJ_PATH_FLAG_ALLOW_TRAVERSAL = 1U << 2,
    TJ_PATH_FLAG_REQUIRE_DIR = 1U << 3,
    TJ_PATH_FLAG_REQUIRE_FILE = 1U << 4
} tj_path_flags_t;

bool tj_path_has_control_chars(const char *str);
tj_status_t tj_path_validate_segment(const char *seg, size_t len, uint32_t flags, tj_error_t *err);
tj_status_t tj_path_normalize_lexical(const char *path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err);
tj_status_t tj_path_canonicalize(const char *raw_path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err);
tj_status_t tj_path_is_beneath(const char *root_canonical, const char *candidate_canonical, bool *out_beneath, tj_error_t *err);
tj_status_t tj_path_join_confined(const char *root_canonical, const char *rel_subpath, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err);

#endif
