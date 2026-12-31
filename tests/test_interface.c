#include "tinyjail/tinyjail.h"

#include <stdio.h>
#include <string.h>

static int check_policy_defaults(void) {
    tj_policy_t policy;
    tj_policy_init(&policy);
    if (policy.net_mode != TJ_NET_NONE) { return 1; }
    if (policy.ipc_mode != TJ_IPC_ISOLATED) { return 1; }
    if (policy.tty_mode != TJ_TTY_PIPED) { return 1; }
    if (policy.workspace_mode != TJ_WORKSPACE_DIRECT) { return 1; }
    if (policy.audit_mode != TJ_AUDIT_NONE) { return 1; }
    if (!policy.strict_lpac || !policy.canary.kill_on_trigger) { return 1; }
    if (policy.limits.max_output_bytes != TJ_LIMIT_UNSET || policy.limits.memory_bytes != TJ_LIMIT_UNSET) { return 1; }
    if (policy.program != NULL || policy.path_rule_count != 0U) { return 1; }
    return 0;
}

static int check_result_lifecycle(void) {
    tj_result_t result;
    tj_result_init(&result);
    if (result.status != TJ_OK || result.exit_code != -1) { return 1; }
    if (result.stdout_data != NULL || result.stderr_data != NULL) { return 1; }
    tj_result_free(&result);
    tj_result_free(NULL);
    tj_policy_init(NULL);
    tj_result_init(NULL);
    return 0;
}

static int check_status_strings(void) {
    const tj_status_t codes[] = {
        TJ_OK, TJ_ERR_INVALID_ARG, TJ_ERR_UNSUPPORTED_OS, TJ_ERR_SANDBOX_SETUP, TJ_ERR_PATH_INVALID,
        TJ_ERR_PERMISSION_DENIED, TJ_ERR_RESOURCE_LIMIT, TJ_ERR_SPAWN_FAILED, TJ_ERR_TIMEOUT,
        TJ_ERR_CANARY_TRIGGERED, TJ_ERR_CHILD_FAILED, TJ_ERR_OOM, TJ_ERR_IO, TJ_ERR_INTERNAL
    };
    const size_t count = sizeof(codes) / sizeof(codes[0]);
    for (size_t i = 0U; i < count; ++i) {
        const char *text = tj_status_string(codes[i]);
        if (text == NULL || text[0] == '\0' || strcmp(text, "unknown status") == 0) { return 1; }
    }
    if (strcmp(tj_status_string((tj_status_t)999), "unknown status") != 0) { return 1; }
    return 0;
}

int main(void) {
    if (tj_abi_version() != TJ_ABI_VERSION) { fprintf(stderr, "abi mismatch\n"); return 1; }
    if (check_policy_defaults() != 0) { fprintf(stderr, "policy default check failed\n"); return 1; }
    if (check_result_lifecycle() != 0) { fprintf(stderr, "result lifecycle check failed\n"); return 1; }
    if (check_status_strings() != 0) { fprintf(stderr, "status string check failed\n"); return 1; }
    return 0;
}
