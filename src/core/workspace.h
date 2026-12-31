#ifndef TJ_CORE_WORKSPACE_H
#define TJ_CORE_WORKSPACE_H

#include "core/path.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TJ_WS_MAX_DEPTH 32U
#define TJ_WS_MAX_ENTRIES 4096U

typedef struct tj_ws_manifest_entry {
    char *rel_path;
    uint64_t size_bytes;
    uint64_t content_hash;
    bool is_dir;
} tj_ws_manifest_entry_t;

typedef struct tj_workspace_ctx {
    bool active;
    char host_workdir[TJ_PATH_MAX_LEN];
    char scratch_dir[TJ_PATH_MAX_LEN];
    tj_ws_manifest_entry_t *manifest;
    size_t manifest_count;
    size_t manifest_cap;
} tj_workspace_ctx_t;

uint64_t tj_ws_fnv1a_step(uint64_t h, const unsigned char *data, size_t len);
tj_status_t tj_ws_add_manifest_entry(tj_ws_manifest_entry_t **list, size_t *count, size_t *cap, const char *rel, uint64_t size_bytes, uint64_t hash, bool is_dir, tj_error_t *err);
tj_status_t tj_workspace_prepare(const tj_policy_t *policy, tj_workspace_ctx_t *ctx, tj_policy_t *eff_policy, tj_path_rule_t *rule_buf, size_t rule_cap, tj_error_t *err);
tj_status_t tj_workspace_finish(const tj_policy_t *policy, tj_workspace_ctx_t *ctx, tj_result_t *result);
void tj_workspace_ctx_free(tj_workspace_ctx_t *ctx);

#endif
