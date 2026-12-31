#include "core/env.h"
#include "platform/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool is_ascii_control(const char *str) {
    for (size_t i = 0U; str[i] != '\0'; ++i) {
        unsigned char uc = (unsigned char)str[i];
        if (uc < 0x20U || uc == 0x7FU) { return true; }
    }
    return false;
}

static bool is_valid_env_name_internal(const char *name, size_t len) {
    if (name == NULL || len == 0U || len >= TJ_ENV_NAME_MAX) { return false; }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char uc = (unsigned char)name[i];
        if (uc < 0x20U || uc == 0x7FU || name[i] == '=') { return false; }
        if (!tj_plat_env_is_valid_char(name[i], i)) { return false; }
    }
    return true;
}

static bool is_blocked_allow_name(const char *name) {
    static const char *const blocked[] = {
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_PROFILE",
        "GLIBC_TUNABLES", "GCONV_PATH", "GETCONF_DIR", "HOSTALIASES", "LOCPATH",
        "NLSPATH", "RES_OPTIONS", "BASH_ENV", "ENV", "IFS", "ZDOTDIR"
    };
    const size_t nlen = strlen(name);
    const size_t count = sizeof(blocked) / sizeof(blocked[0]);
    for (size_t i = 0U; i < count; ++i) {
        size_t blen = strlen(blocked[i]);
        if (nlen == blen && tj_plat_env_key_equal(name, blocked[i], blen)) { return true; }
    }
    if (nlen >= 5U && tj_plat_env_key_equal(name, "DYLD_", 5U)) { return true; }
    if (nlen >= 3U && tj_plat_env_key_equal(name, "LD_", 3U)) { return true; }
    return false;
}

static const char *lookup_in_strv(const char *const *vec, const char *name) {
    if (vec == NULL || name == NULL) { return NULL; }
    size_t nlen = strlen(name);
    for (size_t i = 0U; vec[i] != NULL; ++i) {
        const char *entry = vec[i];
        if (strlen(entry) > nlen && entry[nlen] == '=' && tj_plat_env_key_equal(entry, name, nlen)) {
            return entry + nlen + 1U;
        }
    }
    return NULL;
}

static const char *lookup_host_env(const char *const *host_env, const char *name, char *scratch, size_t scratch_cap) {
    if (host_env != NULL) { return lookup_in_strv(host_env, name); }
    return tj_plat_env_lookup_host(name, scratch, scratch_cap);
}

static tj_status_t env_set_kv(tj_env_t *env, const char *key, size_t key_len, const char *value, tj_error_t *err) {
    if (!is_valid_env_name_internal(key, key_len) || value == NULL || is_ascii_control(value)) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid environment variable key or value");
    }
    size_t val_len = strlen(value);
    size_t total = key_len + 1U + val_len + 1U;
    char *kv = (char *)malloc(total);
    if (kv == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating environment entry"); }
    memcpy(kv, key, key_len);
    kv[key_len] = '=';
    memcpy(kv + key_len + 1U, value, val_len + 1U);

    for (size_t i = 0U; i < env->count; ++i) {
        if (strlen(env->entries[i]) > key_len && env->entries[i][key_len] == '=' && tj_plat_env_key_equal(env->entries[i], key, key_len)) {
            tj_free_zeroed(env->entries[i], strlen(env->entries[i]) + 1U);
            env->entries[i] = kv;
            return TJ_OK;
        }
    }

    if (env->count + 2U > env->capacity) {
        size_t new_cap = (env->capacity == 0U) ? 16U : env->capacity * 2U;
        char **grown = (char **)calloc(new_cap, sizeof(char *));
        if (grown == NULL) {
            tj_free_zeroed(kv, total);
            return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory growing environment array");
        }
        if (env->count > 0U) { memcpy(grown, env->entries, env->count * sizeof(char *)); }
        free(env->entries);
        env->entries = grown;
        env->capacity = new_cap;
    }

    env->entries[env->count++] = kv;
    env->entries[env->count] = NULL;
    return TJ_OK;
}

static bool has_dotdot_component(const char *seg, size_t len) {
    size_t idx = 0U;
    while (idx < len) {
        while (idx < len && (seg[idx] == '/' || seg[idx] == '\\')) { ++idx; }
        size_t start = idx;
        while (idx < len && seg[idx] != '/' && seg[idx] != '\\') { ++idx; }
        size_t clen = idx - start;
        if (clen == 2U && seg[start] == '.' && seg[start + 1U] == '.') { return true; }
    }
    return false;
}

tj_status_t tj_env_sanitize_path_value(const char *raw_path, char *out_buf, size_t out_cap, tj_error_t *err) {
    if (out_buf == NULL || out_cap < 32U) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid PATH sanitize output buffer");
    }
    const char sep = tj_plat_env_path_sep();
    const char *default_path = tj_plat_env_default_path();
    if (raw_path == NULL || raw_path[0] == '\0' || is_ascii_control(raw_path)) {
        snprintf(out_buf, out_cap, "%s", default_path);
        return TJ_OK;
    }

    size_t pos = 0U;
    const char *cursor = raw_path;
    while (*cursor != '\0') {
        const char *next = strchr(cursor, sep);
        size_t len = (next == NULL) ? strlen(cursor) : (size_t)(next - cursor);
        if (len > 0U && !has_dotdot_component(cursor, len) && tj_plat_env_is_abs_path_segment(cursor, len)) {
            size_t need = len + ((pos > 0U) ? 1U : 0U) + 1U;
            if (pos + need <= out_cap) {
                if (pos > 0U) { out_buf[pos++] = sep; }
                memcpy(out_buf + pos, cursor, len);
                pos += len;
            }
        }
        if (next == NULL) { break; }
        cursor = next + 1;
    }

    if (pos == 0U) {
        snprintf(out_buf, out_cap, "%s", default_path);
        return TJ_OK;
    }
    out_buf[pos] = '\0';
    return TJ_OK;
}

tj_status_t tj_env_build(const tj_policy_t *policy, const char *const *host_env, tj_env_t *out_env, tj_error_t *err) {
    if (policy == NULL || out_env == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid tj_env_build arguments");
    }
    out_env->entries = NULL;
    out_env->count = 0U;
    out_env->capacity = 0U;

    char scratch[4096];
    const char *host_path = lookup_host_env(host_env, "PATH", scratch, sizeof(scratch));
    char safe_path[4096];
    tj_status_t pst = tj_env_sanitize_path_value(host_path, safe_path, sizeof(safe_path), err);
    if (pst != TJ_OK) { tj_env_free(out_env); return pst; }
    pst = env_set_kv(out_env, "PATH", 4U, safe_path, err);
    if (pst != TJ_OK) { tj_env_free(out_env); return pst; }

    size_t baseline_count = 0U;
    const char *const *baseline_keys = tj_plat_env_baseline_keys(&baseline_count);
    for (size_t i = 0U; i < baseline_count; ++i) {
        const char *val = lookup_host_env(host_env, baseline_keys[i], scratch, sizeof(scratch));
        if (val != NULL && val[0] != '\0' && !is_ascii_control(val)) {
            tj_status_t bst = env_set_kv(out_env, baseline_keys[i], strlen(baseline_keys[i]), val, err);
            if (bst != TJ_OK) { tj_env_free(out_env); return bst; }
        }
    }

    for (size_t i = 0U; i < policy->env_allow_count; ++i) {
        if (policy->env_allow == NULL || policy->env_allow[i] == NULL) {
            tj_env_free(out_env);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in env_allow");
        }
        const char *name = policy->env_allow[i];
        size_t nlen = strlen(name);
        if (!is_valid_env_name_internal(name, nlen) || is_blocked_allow_name(name)) {
            tj_env_free(out_env);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "unsafe or invalid env_allow variable: %s", name);
        }
        const char *val = lookup_host_env(host_env, name, scratch, sizeof(scratch));
        if (val != NULL && !is_ascii_control(val)) {
            tj_status_t ast = env_set_kv(out_env, name, nlen, val, err);
            if (ast != TJ_OK) { tj_env_free(out_env); return ast; }
        }
    }

    for (size_t i = 0U; i < policy->env_set_count; ++i) {
        if (policy->env_set == NULL || policy->env_set[i] == NULL) {
            tj_env_free(out_env);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in env_set");
        }
        const char *item = policy->env_set[i];
        const char *eq = strchr(item, '=');
        if (eq == NULL || eq == item) {
            tj_env_free(out_env);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "env_set entry must use KEY=VALUE format");
        }
        tj_status_t sst = env_set_kv(out_env, item, (size_t)(eq - item), eq + 1, err);
        if (sst != TJ_OK) { tj_env_free(out_env); return sst; }
    }

    return TJ_OK;
}

bool tj_env_is_valid_name(const char *name, size_t len) {
    return is_valid_env_name_internal(name, len);
}

bool tj_env_key_equals(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    return la == lb && tj_plat_env_key_equal(a, b, la);
}

tj_status_t tj_env_set_entry(tj_env_t *env, const char *key, const char *value, tj_error_t *err) {
    if (env == NULL || key == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid environment set arguments");
    }
    return env_set_kv(env, key, strlen(key), value, err);
}

const char *tj_env_get(const tj_env_t *env, const char *name) {
    if (env == NULL || env->entries == NULL || name == NULL) { return NULL; }
    return lookup_in_strv((const char *const *)env->entries, name);
}

void tj_env_free(tj_env_t *env) {
    if (env == NULL) { return; }
    if (env->entries != NULL) {
        for (size_t i = 0U; i < env->count; ++i) {
            if (env->entries[i] != NULL) {
                tj_free_zeroed(env->entries[i], strlen(env->entries[i]) + 1U);
                env->entries[i] = NULL;
            }
        }
        free(env->entries);
        env->entries = NULL;
    }
    env->count = 0U;
    env->capacity = 0U;
}
