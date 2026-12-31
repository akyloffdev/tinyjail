#ifndef TINYJAIL_H
#define TINYJAIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TJ_ABI_VERSION 1U
#define TJ_ERR_MSG_CAP 256U
#define TJ_LIMIT_UNSET 0U

typedef enum tj_status {
    TJ_OK = 0, TJ_ERR_INVALID_ARG = 1, TJ_ERR_UNSUPPORTED_OS = 2, TJ_ERR_SANDBOX_SETUP = 3,
    TJ_ERR_PATH_INVALID = 4, TJ_ERR_PERMISSION_DENIED = 5, TJ_ERR_RESOURCE_LIMIT = 6,
    TJ_ERR_SPAWN_FAILED = 7, TJ_ERR_TIMEOUT = 8, TJ_ERR_CANARY_TRIGGERED = 9,
    TJ_ERR_CHILD_FAILED = 10, TJ_ERR_OOM = 11, TJ_ERR_IO = 12, TJ_ERR_INTERNAL = 13
} tj_status_t;

typedef enum tj_path_access { TJ_PATH_READ = 1, TJ_PATH_READ_EXEC = 2, TJ_PATH_READ_WRITE = 3 } tj_path_access_t;
typedef enum tj_net_mode { TJ_NET_NONE = 0, TJ_NET_ALLOW_PORTS = 1, TJ_NET_FULL = 2 } tj_net_mode_t;
typedef enum tj_ipc_mode { TJ_IPC_ISOLATED = 0, TJ_IPC_UNIX_SOCKETPAIR_ONLY = 1, TJ_IPC_HOST_ALLOWED = 2 } tj_ipc_mode_t;
typedef enum tj_tty_mode { TJ_TTY_PIPED = 0, TJ_TTY_DIRECT_NO_TIOCSTI = 1 } tj_tty_mode_t;
typedef enum tj_workspace_mode { TJ_WORKSPACE_DIRECT = 0, TJ_WORKSPACE_EPHEMERAL = 1 } tj_workspace_mode_t;
typedef enum tj_audit_mode { TJ_AUDIT_NONE = 0, TJ_AUDIT_TRACE = 1 } tj_audit_mode_t;

typedef enum tj_audit_kind {
    TJ_AUDIT_FS_READ = 1, TJ_AUDIT_FS_EXEC = 2, TJ_AUDIT_FS_WRITE = 3,
    TJ_AUDIT_NET_CONNECT = 4, TJ_AUDIT_NET_BIND = 5, TJ_AUDIT_NET_UDP = 6,
    TJ_AUDIT_IPC = 7, TJ_AUDIT_SYSCALL = 8
} tj_audit_kind_t;

typedef struct tj_audit_event {
    tj_audit_kind_t kind;
    int32_t os_error;
    uint16_t port;
    bool blocked;
    char syscall_name[32];
    char target[512];
} tj_audit_event_t;

typedef enum tj_diff_kind { TJ_DIFF_CREATED = 1, TJ_DIFF_MODIFIED = 2, TJ_DIFF_DELETED = 3 } tj_diff_kind_t;

typedef struct tj_diff_entry {
    tj_diff_kind_t kind;
    uint64_t size_bytes;
    char rel_path[512];
} tj_diff_entry_t;

typedef struct tj_path_rule {
    const char *path;
    tj_path_access_t access;
} tj_path_rule_t;

typedef struct tj_limits {
    uint64_t memory_bytes;
    uint64_t cpu_seconds;
    uint64_t wall_seconds;
    uint64_t fsize_bytes;
    uint64_t max_output_bytes;
    uint32_t max_procs;
    uint32_t max_fds;
    bool allow_child_procs;
} tj_limits_t;

typedef struct tj_canary_config {
    const char *const *env_names;
    size_t env_name_count;
    const char *const *file_paths;
    size_t file_path_count;
    bool kill_on_trigger;
} tj_canary_config_t;

typedef struct tj_policy {
    const char *program;
    const char *const *argv;
    size_t argc;
    const char *working_dir;
    const tj_path_rule_t *path_rules;
    size_t path_rule_count;
    const char *const *env_allow;
    size_t env_allow_count;
    const char *const *env_set;
    size_t env_set_count;
    const uint16_t *tcp_connect_ports;
    size_t tcp_connect_port_count;
    const uint16_t *tcp_bind_ports;
    size_t tcp_bind_port_count;
    const uint16_t *udp_ports;
    size_t udp_port_count;
    tj_net_mode_t net_mode;
    tj_ipc_mode_t ipc_mode;
    tj_tty_mode_t tty_mode;
    tj_workspace_mode_t workspace_mode;
    const char *workspace_commit_dir;
    tj_audit_mode_t audit_mode;
    bool strict_lpac;
    tj_limits_t limits;
    tj_canary_config_t canary;
} tj_policy_t;

typedef struct tj_error {
    tj_status_t status;
    int32_t os_error;
    char message[TJ_ERR_MSG_CAP];
} tj_error_t;

typedef struct tj_result {
    tj_status_t status;
    int32_t exit_code;
    int32_t term_signal;
    bool timed_out;
    bool canary_triggered;
    uint64_t wall_time_ms;
    uint64_t peak_memory_bytes;
    char canary_detail[TJ_ERR_MSG_CAP];
    char *stdout_data;
    size_t stdout_len;
    char *stderr_data;
    size_t stderr_len;
    tj_audit_event_t *audit_events;
    size_t audit_event_count;
    tj_diff_entry_t *diff_entries;
    size_t diff_entry_count;
    char workspace_scratch_dir[512];
    tj_error_t error;
} tj_result_t;

uint32_t tj_abi_version(void);
void tj_policy_init(tj_policy_t *policy);
void tj_result_init(tj_result_t *result);
void tj_result_free(tj_result_t *result);
const char *tj_status_string(tj_status_t status);
tj_status_t tj_run(const tj_policy_t *policy, tj_result_t *result);
tj_status_t tj_audit_generate_policy_json(const tj_policy_t *base_policy, const tj_result_t *result, const char *out_path, tj_error_t *err);
tj_status_t tj_workspace_commit(const char *scratch_dir, const char *target_dir, const tj_diff_entry_t *entries, size_t entry_count, tj_error_t *err);
tj_status_t tj_workspace_discard(const char *scratch_dir, tj_error_t *err);

#ifdef __cplusplus
}
#endif

#endif
