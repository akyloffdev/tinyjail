#ifndef TJ_CORE_CANARY_H
#define TJ_CORE_CANARY_H

#include "core/env.h"

#include <stdbool.h>
#include <stddef.h>

#define TJ_CANARY_TOKEN_LEN 41U
#define TJ_CANARY_MAX_FILES 32U

typedef struct tj_canary_env_state {
    char **names;
    char **tokens;
    size_t count;
} tj_canary_env_state_t;

typedef struct tj_canary_stream_tail {
    char buf[TJ_CANARY_TOKEN_LEN];
    size_t len;
} tj_canary_stream_tail_t;

tj_status_t tj_canary_random_token(char *out_buf, size_t out_cap, tj_error_t *err);
tj_status_t tj_canary_prepare_env(const tj_policy_t *policy, tj_env_t *clean_env, tj_canary_env_state_t *out_state, tj_error_t *err);
void tj_canary_env_state_free(tj_canary_env_state_t *state);
bool tj_canary_scan_output(const tj_canary_env_state_t *state, tj_canary_stream_tail_t *tail, const char *chunk, size_t chunk_len, const char **out_name);

#endif
