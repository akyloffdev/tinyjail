#include "tinyjail/tinyjail.h"

#include <stdlib.h>
#include <string.h>

uint32_t tj_abi_version(void) {
    return TJ_ABI_VERSION;
}

void tj_policy_init(tj_policy_t *policy) {
    if (policy == NULL) { return; }
    memset(policy, 0, sizeof(*policy));
    policy->net_mode = TJ_NET_NONE;
    policy->ipc_mode = TJ_IPC_ISOLATED;
    policy->tty_mode = TJ_TTY_PIPED;
    policy->workspace_mode = TJ_WORKSPACE_DIRECT;
    policy->audit_mode = TJ_AUDIT_NONE;
    policy->strict_lpac = true;
    policy->canary.kill_on_trigger = true;
}

void tj_result_init(tj_result_t *result) {
    if (result == NULL) { return; }
    memset(result, 0, sizeof(*result));
    result->status = TJ_OK;
    result->exit_code = -1;
}

void tj_result_free(tj_result_t *result) {
    if (result == NULL) { return; }
    free(result->stdout_data);
    free(result->stderr_data);
    free(result->audit_events);
    free(result->diff_entries);
    result->stdout_data = NULL;
    result->stdout_len = 0U;
    result->stderr_data = NULL;
    result->stderr_len = 0U;
    result->audit_events = NULL;
    result->audit_event_count = 0U;
    result->diff_entries = NULL;
    result->diff_entry_count = 0U;
    result->workspace_scratch_dir[0] = '\0';
}

const char *tj_status_string(tj_status_t status) {
    switch (status) {
        case TJ_OK: return "ok";
        case TJ_ERR_INVALID_ARG: return "invalid argument";
        case TJ_ERR_UNSUPPORTED_OS: return "unsupported OS isolation primitive";
        case TJ_ERR_SANDBOX_SETUP: return "sandbox setup failed";
        case TJ_ERR_PATH_INVALID: return "invalid or unsafe path";
        case TJ_ERR_PERMISSION_DENIED: return "permission denied";
        case TJ_ERR_RESOURCE_LIMIT: return "resource limit violation";
        case TJ_ERR_SPAWN_FAILED: return "child process spawn failed";
        case TJ_ERR_TIMEOUT: return "execution timed out";
        case TJ_ERR_CANARY_TRIGGERED: return "canary trap triggered";
        case TJ_ERR_CHILD_FAILED: return "child process exited with error";
        case TJ_ERR_OOM: return "out of memory";
        case TJ_ERR_IO: return "input/output error";
        case TJ_ERR_INTERNAL: return "internal error";
        default: return "unknown status";
    }
}
