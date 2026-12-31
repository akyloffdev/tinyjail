#include "core/canary.h"
#include "platform/platform.h"

#include <stdlib.h>
#include <string.h>

static bool bytes_contain(const char *hay, size_t hay_len, const char *needle, size_t needle_len) {
    if (needle_len == 0U || hay_len < needle_len) { return false; }
    size_t limit = hay_len - needle_len;
    for (size_t i = 0U; i <= limit; ++i) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, needle_len) == 0) { return true; }
    }
    return false;
}

tj_status_t tj_canary_random_token(char *out_buf, size_t out_cap, tj_error_t *err) {
    if (out_buf == NULL || out_cap <= TJ_CANARY_TOKEN_LEN) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "canary token buffer too small");
    }
    unsigned char raw[16];
    tj_status_t rst = tj_plat_random_bytes(raw, sizeof(raw), err);
    if (rst != TJ_OK) { return rst; }

    static const char hex[] = "0123456789abcdef";
    memcpy(out_buf, "tjcanary_", 9U);
    for (size_t i = 0U; i < 16U; ++i) {
        out_buf[9U + i * 2U] = hex[(raw[i] >> 4U) & 0x0FU];
        out_buf[9U + i * 2U + 1U] = hex[raw[i] & 0x0FU];
    }
    out_buf[TJ_CANARY_TOKEN_LEN] = '\0';
    tj_secure_zero(raw, sizeof(raw));
    return TJ_OK;
}

tj_status_t tj_canary_prepare_env(const tj_policy_t *policy, tj_env_t *clean_env, tj_canary_env_state_t *out_state, tj_error_t *err) {
    if (policy == NULL || clean_env == NULL || out_state == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid canary env arguments");
    }
    out_state->names = NULL;
    out_state->tokens = NULL;
    out_state->count = 0U;
    if (policy->canary.env_name_count == 0U) { return TJ_OK; }
    if (policy->canary.env_names == NULL || policy->canary.env_name_count > 128U) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid canary.env_names configuration");
    }

    size_t cnt = policy->canary.env_name_count;
    out_state->names = (char **)calloc(cnt, sizeof(char *));
    out_state->tokens = (char **)calloc(cnt, sizeof(char *));
    if (out_state->names == NULL || out_state->tokens == NULL) {
        tj_canary_env_state_free(out_state);
        return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating canary env state");
    }

    for (size_t i = 0U; i < cnt; ++i) {
        const char *name = policy->canary.env_names[i];
        if (name == NULL || !tj_env_is_valid_name(name, strlen(name))) {
            tj_canary_env_state_free(out_state);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid canary env name");
        }
        for (size_t j = 0U; j < policy->env_allow_count; ++j) {
            if (policy->env_allow != NULL && tj_env_key_equals(name, policy->env_allow[j])) {
                tj_canary_env_state_free(out_state);
                return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "canary env name conflicts with env_allow: %s", name);
            }
        }
        for (size_t j = 0U; j < policy->env_set_count; ++j) {
            if (policy->env_set != NULL && policy->env_set[j] != NULL) {
                const char *eq = strchr(policy->env_set[j], '=');
                if (eq != NULL) {
                    size_t klen = (size_t)(eq - policy->env_set[j]);
                    if (klen == strlen(name) && strncmp(policy->env_set[j], name, klen) == 0) {
                        tj_canary_env_state_free(out_state);
                        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "canary env name conflicts with env_set: %s", name);
                    }
                }
            }
        }

        size_t nlen = strlen(name) + 1U;
        out_state->names[i] = (char *)malloc(nlen);
        out_state->tokens[i] = (char *)malloc(TJ_CANARY_TOKEN_LEN + 1U);
        if (out_state->names[i] == NULL || out_state->tokens[i] == NULL) {
            out_state->count = i + 1U;
            tj_canary_env_state_free(out_state);
            return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating canary token");
        }
        memcpy(out_state->names[i], name, nlen);
        tj_status_t tst = tj_canary_random_token(out_state->tokens[i], TJ_CANARY_TOKEN_LEN + 1U, err);
        if (tst != TJ_OK) {
            out_state->count = i + 1U;
            tj_canary_env_state_free(out_state);
            return tst;
        }
        out_state->count = i + 1U;

        tj_status_t est = tj_env_set_entry(clean_env, out_state->names[i], out_state->tokens[i], err);
        if (est != TJ_OK) {
            tj_canary_env_state_free(out_state);
            return est;
        }
    }
    return TJ_OK;
}

void tj_canary_env_state_free(tj_canary_env_state_t *state) {
    if (state == NULL) { return; }
    for (size_t i = 0U; i < state->count; ++i) {
        if (state->names != NULL && state->names[i] != NULL) {
            free(state->names[i]);
            state->names[i] = NULL;
        }
        if (state->tokens != NULL && state->tokens[i] != NULL) {
            tj_free_zeroed(state->tokens[i], strlen(state->tokens[i]) + 1U);
            state->tokens[i] = NULL;
        }
    }
    free(state->names);
    free(state->tokens);
    state->names = NULL;
    state->tokens = NULL;
    state->count = 0U;
}

bool tj_canary_scan_output(const tj_canary_env_state_t *state, tj_canary_stream_tail_t *tail, const char *chunk, size_t chunk_len, const char **out_name) {
    if (state == NULL || state->count == 0U || tail == NULL || chunk == NULL || chunk_len == 0U) {
        return false;
    }

    const size_t tok_len = TJ_CANARY_TOKEN_LEN;
    if (tail->len > 0U) {
        char bridge[TJ_CANARY_TOKEN_LEN * 2U];
        size_t head = (chunk_len < tok_len - 1U) ? chunk_len : (tok_len - 1U);
        memcpy(bridge, tail->buf, tail->len);
        memcpy(bridge + tail->len, chunk, head);
        size_t bridge_len = tail->len + head;
        for (size_t i = 0U; i < state->count; ++i) {
            if (bytes_contain(bridge, bridge_len, state->tokens[i], tok_len)) {
                if (out_name != NULL) { *out_name = state->names[i]; }
                return true;
            }
        }
    }

    for (size_t i = 0U; i < state->count; ++i) {
        if (bytes_contain(chunk, chunk_len, state->tokens[i], tok_len)) {
            if (out_name != NULL) { *out_name = state->names[i]; }
            return true;
        }
    }

    size_t max_tail = tok_len - 1U;
    if (chunk_len >= max_tail) {
        memcpy(tail->buf, chunk + (chunk_len - max_tail), max_tail);
        tail->len = max_tail;
    } else {
        size_t keep = (tail->len + chunk_len > max_tail) ? (max_tail - chunk_len) : tail->len;
        if (keep > 0U && tail->len > keep) {
            memmove(tail->buf, tail->buf + (tail->len - keep), keep);
        }
        memcpy(tail->buf + keep, chunk, chunk_len);
        tail->len = keep + chunk_len;
    }
    return false;
}
