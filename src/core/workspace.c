#include "core/workspace.h"
#include "platform/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t tj_ws_fnv1a_step(uint64_t h, const unsigned char *data, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool ws_path_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    while (*a != '\0' && *b != '\0') {
        if (!tj_plat_path_char_eq(*a, *b)) { return false; }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

tj_status_t tj_ws_add_manifest_entry(tj_ws_manifest_entry_t **list, size_t *count, size_t *cap, const char *rel, uint64_t size_bytes, uint64_t hash, bool is_dir, tj_error_t *err) {
    if (*count >= TJ_WS_MAX_ENTRIES) {
        return tj_error_set(err, TJ_ERR_RESOURCE_LIMIT, 0, "ephemeral workspace exceeds max tracked entry count");
    }
    if (*count + 1U > *cap) {
        size_t new_cap = (*cap == 0U) ? 64U : *cap * 2U;
        tj_ws_manifest_entry_t *grown = (tj_ws_manifest_entry_t *)realloc(*list, new_cap * sizeof(tj_ws_manifest_entry_t));
        if (grown == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory growing workspace manifest"); }
        *list = grown;
        *cap = new_cap;
    }
    size_t rlen = strlen(rel) + 1U;
    char *copy = (char *)malloc(rlen);
    if (copy == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory copying manifest path"); }
    memcpy(copy, rel, rlen);
    (*list)[*count] = (tj_ws_manifest_entry_t){ .rel_path = copy, .size_bytes = size_bytes, .content_hash = hash, .is_dir = is_dir };
    ++(*count);
    return TJ_OK;
}

static void free_manifest_list(tj_ws_manifest_entry_t *list, size_t count) {
    if (list == NULL) { return; }
    for (size_t i = 0U; i < count; ++i) { free(list[i].rel_path); }
    free(list);
}

void tj_workspace_ctx_free(tj_workspace_ctx_t *ctx) {
    if (ctx == NULL) { return; }
    free_manifest_list(ctx->manifest, ctx->manifest_count);
    ctx->manifest = NULL;
    ctx->manifest_count = 0U;
    ctx->manifest_cap = 0U;
    ctx->active = false;
}

static const tj_ws_manifest_entry_t *find_manifest_entry(const tj_ws_manifest_entry_t *list, size_t count, const char *rel_path) {
    for (size_t i = 0U; i < count; ++i) {
        if (!list[i].is_dir && ws_path_eq(list[i].rel_path, rel_path)) { return &list[i]; }
    }
    return NULL;
}

static tj_status_t append_diff_entry(tj_result_t *result, tj_diff_kind_t kind, uint64_t size_bytes, const char *rel_path, tj_error_t *err) {
    size_t n = result->diff_entry_count + 1U;
    tj_diff_entry_t *grown = (tj_diff_entry_t *)realloc(result->diff_entries, n * sizeof(tj_diff_entry_t));
    if (grown == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory recording diff entry"); }
    result->diff_entries = grown;
    tj_diff_entry_t *de = &result->diff_entries[result->diff_entry_count++];
    memset(de, 0, sizeof(*de));
    de->kind = kind;
    de->size_bytes = size_bytes;
    snprintf(de->rel_path, sizeof(de->rel_path), "%.*s", (int)(sizeof(de->rel_path) - 1U), rel_path);
    return TJ_OK;
}

tj_status_t tj_workspace_prepare(const tj_policy_t *policy, tj_workspace_ctx_t *ctx, tj_policy_t *eff_policy, tj_path_rule_t *rule_buf, size_t rule_cap, tj_error_t *err) {
    if (policy == NULL || ctx == NULL || eff_policy == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid workspace prepare arguments");
    }
    memset(ctx, 0, sizeof(*ctx));
    *eff_policy = *policy;
    if (policy->workspace_mode != TJ_WORKSPACE_EPHEMERAL) { return TJ_OK; }

    if (policy->working_dir == NULL || policy->working_dir[0] == '\0') {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "ephemeral workspace mode requires working_dir");
    }

    tj_status_t st = tj_path_canonicalize(policy->working_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, ctx->host_workdir, sizeof(ctx->host_workdir), err);
    if (st != TJ_OK) { return st; }

    st = tj_plat_ws_prepare_scratch(ctx->host_workdir, ctx->scratch_dir, sizeof(ctx->scratch_dir), &ctx->manifest, &ctx->manifest_count, &ctx->manifest_cap, err);
    if (st != TJ_OK) { tj_workspace_ctx_free(ctx); return st; }

    if (policy->path_rule_count + 1U > rule_cap) {
        tj_workspace_discard(ctx->scratch_dir, err);
        tj_workspace_ctx_free(ctx);
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "path_rules exceeds workspace limit");
    }

    size_t out_rules = 0U;
    bool scratch_added = false;
    for (size_t i = 0U; i < policy->path_rule_count; ++i) {
        if (policy->path_rules == NULL || policy->path_rules[i].path == NULL) {
            tj_workspace_discard(ctx->scratch_dir, err);
            tj_workspace_ctx_free(ctx);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in path_rules");
        }
        char canon_rule[TJ_PATH_MAX_LEN];
        tj_error_t ignored;
        if (tj_path_canonicalize(policy->path_rules[i].path, TJ_PATH_FLAG_MUST_EXIST, canon_rule, sizeof(canon_rule), &ignored) == TJ_OK &&
            ws_path_eq(canon_rule, ctx->host_workdir)) {
            rule_buf[out_rules++] = (tj_path_rule_t){ .path = ctx->scratch_dir, .access = TJ_PATH_READ_WRITE };
            scratch_added = true;
        } else {
            rule_buf[out_rules++] = policy->path_rules[i];
        }
    }
    if (!scratch_added) {
        rule_buf[out_rules++] = (tj_path_rule_t){ .path = ctx->scratch_dir, .access = TJ_PATH_READ_WRITE };
    }

    eff_policy->working_dir = ctx->scratch_dir;
    eff_policy->path_rules = rule_buf;
    eff_policy->path_rule_count = out_rules;
    ctx->active = true;
    return TJ_OK;
}

tj_status_t tj_workspace_finish(const tj_policy_t *policy, tj_workspace_ctx_t *ctx, tj_result_t *result) {
    if (policy == NULL || ctx == NULL || result == NULL || !ctx->active) { return TJ_OK; }

    tj_ws_manifest_entry_t *after = NULL;
    size_t after_count = 0U;
    size_t after_cap = 0U;
    tj_status_t st = tj_plat_ws_scan_scratch(ctx->scratch_dir, &after, &after_count, &after_cap, &result->error);
    if (st != TJ_OK) {
        free_manifest_list(after, after_count);
        tj_error_t ignored;
        tj_workspace_discard(ctx->scratch_dir, &ignored);
        return st;
    }

    for (size_t i = 0U; i < after_count; ++i) {
        if (after[i].is_dir) { continue; }
        const tj_ws_manifest_entry_t *before = find_manifest_entry(ctx->manifest, ctx->manifest_count, after[i].rel_path);
        if (before == NULL) {
            st = append_diff_entry(result, TJ_DIFF_CREATED, after[i].size_bytes, after[i].rel_path, &result->error);
        } else if (before->size_bytes != after[i].size_bytes || before->content_hash != after[i].content_hash) {
            st = append_diff_entry(result, TJ_DIFF_MODIFIED, after[i].size_bytes, after[i].rel_path, &result->error);
        }
        if (st != TJ_OK) { break; }
    }

    if (st == TJ_OK) {
        for (size_t i = 0U; i < ctx->manifest_count; ++i) {
            if (ctx->manifest[i].is_dir) { continue; }
            if (find_manifest_entry(after, after_count, ctx->manifest[i].rel_path) == NULL) {
                st = append_diff_entry(result, TJ_DIFF_DELETED, 0U, ctx->manifest[i].rel_path, &result->error);
                if (st != TJ_OK) { break; }
            }
        }
    }
    free_manifest_list(after, after_count);

    if (st != TJ_OK) {
        tj_error_t ignored;
        tj_workspace_discard(ctx->scratch_dir, &ignored);
        return st;
    }

    if (policy->workspace_commit_dir != NULL && policy->workspace_commit_dir[0] != '\0') {
        if (result->status == TJ_OK) {
            st = tj_workspace_commit(ctx->scratch_dir, policy->workspace_commit_dir, result->diff_entries, result->diff_entry_count, &result->error);
        }
        tj_error_t ignored;
        tj_workspace_discard(ctx->scratch_dir, &ignored);
        return st;
    }

    snprintf(result->workspace_scratch_dir, sizeof(result->workspace_scratch_dir), "%.*s", (int)(sizeof(result->workspace_scratch_dir) - 1U), ctx->scratch_dir);
    return TJ_OK;
}

tj_status_t tj_workspace_commit(const char *scratch_dir, const char *target_dir, const tj_diff_entry_t *entries, size_t entry_count, tj_error_t *err) {
    if (scratch_dir == NULL || target_dir == NULL || (entry_count > 0U && entries == NULL)) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid workspace commit arguments");
    }
    char canon_scratch[TJ_PATH_MAX_LEN];
    char canon_target[TJ_PATH_MAX_LEN];
    tj_status_t st = tj_path_canonicalize(scratch_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, canon_scratch, sizeof(canon_scratch), err);
    if (st != TJ_OK) { return st; }
    st = tj_path_canonicalize(target_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, canon_target, sizeof(canon_target), err);
    if (st != TJ_OK) { return st; }

    for (size_t i = 0U; i < entry_count; ++i) {
        const tj_diff_entry_t *de = &entries[i];
        if (de->rel_path[0] == '\0' || tj_plat_path_is_sep(de->rel_path[0])) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "commit rel_path must be non-empty relative path");
        }
        st = tj_plat_path_validate_rel_subpath(de->rel_path, err);
        if (st != TJ_OK) { return st; }

        char norm_rel[TJ_PATH_MAX_LEN];
        st = tj_path_normalize_lexical(de->rel_path, TJ_PATH_FLAG_NONE, norm_rel, sizeof(norm_rel), err);
        if (st != TJ_OK) { return st; }
        if (strcmp(norm_rel, ".") == 0) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "invalid commit target path");
        }

        char dst_path[TJ_PATH_MAX_LEN];
        if (de->kind == TJ_DIFF_DELETED) {
            st = tj_path_join_confined(canon_target, norm_rel, TJ_PATH_FLAG_NONE, dst_path, sizeof(dst_path), err);
            if (st != TJ_OK) { return st; }
            st = tj_plat_ws_delete_file(dst_path, err);
            if (st != TJ_OK) { return st; }
            continue;
        }

        char src_path[TJ_PATH_MAX_LEN];
        st = tj_path_join_confined(canon_scratch, norm_rel, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_FILE, src_path, sizeof(src_path), err);
        if (st != TJ_OK) { return st; }
        st = tj_plat_ws_ensure_parent_dirs(canon_target, norm_rel, err);
        if (st != TJ_OK) { return st; }
        st = tj_path_join_confined(canon_target, norm_rel, TJ_PATH_FLAG_NONE, dst_path, sizeof(dst_path), err);
        if (st != TJ_OK) { return st; }
        st = tj_plat_ws_commit_file(src_path, dst_path, err);
        if (st != TJ_OK) { return st; }
    }
    return TJ_OK;
}

tj_status_t tj_workspace_discard(const char *scratch_dir, tj_error_t *err) {
    if (scratch_dir == NULL || scratch_dir[0] == '\0') { return TJ_OK; }
    char canon[TJ_PATH_MAX_LEN];
    tj_status_t st = tj_path_canonicalize(scratch_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, canon, sizeof(canon), err);
    if (st != TJ_OK) { return st; }
    return tj_plat_ws_remove_tree(canon, err);
}
