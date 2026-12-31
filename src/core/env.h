#ifndef TJ_CORE_ENV_H
#define TJ_CORE_ENV_H

#include "core/error.h"

#include <stdbool.h>
#include <stddef.h>

#define TJ_ENV_NAME_MAX 256U

typedef struct tj_env {
    char **entries;
    size_t count;
    size_t capacity;
} tj_env_t;

tj_status_t tj_env_sanitize_path_value(const char *raw_path, char *out_buf, size_t out_cap, tj_error_t *err);
tj_status_t tj_env_build(const tj_policy_t *policy, const char *const *host_env, tj_env_t *out_env, tj_error_t *err);
tj_status_t tj_env_set_entry(tj_env_t *env, const char *key, const char *value, tj_error_t *err);
bool tj_env_is_valid_name(const char *name, size_t len);
bool tj_env_key_equals(const char *a, const char *b);
const char *tj_env_get(const tj_env_t *env, const char *name);
void tj_env_free(tj_env_t *env);

#endif
