#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tinyjail/tinyjail.h"

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#endif

#define TJ_CLI_MAX_RULES 128U
#define TJ_CLI_MAX_ENV 128U
#define TJ_CLI_MAX_PORTS 128U
#define TJ_CLI_MAX_ARGV 256U

static void print_usage(FILE *stream) {
    fputs(
        "Usage: tinyjail [options] [--] <program> [args...]\n\n"
        "Options:\n"
        "  --ro <path>                Allow read-only access to path\n"
        "  --rx <path>                Allow read and execute access to path\n"
        "  --rw <path>                Allow read and write access to path\n"
        "  --cwd <path>               Set child working directory\n"
        "  --env-allow <name>         Allow specific host environment variable\n"
        "  --env-set <KEY=VALUE>      Set environment variable inside sandbox\n"
        "  --net <none|ports|full>    Network mode (default: none)\n"
        "  --allow-tcp-connect <port> Allow outbound TCP port (implies --net ports)\n"
        "  --allow-tcp-bind <port>    Allow listening TCP port (implies --net ports)\n"
        "  --allow-udp-port <port>    Allow UDP port (implies --net ports)\n"
        "  --ipc <isolated|socketpair|host>  IPC isolation mode (default: isolated)\n"
        "  --tty <piped|direct>       TTY mode (default: piped)\n"
        "  --no-lpac                  Disable strict LPAC on Windows\n"
        "  --allow-child-procs        Allow child process creation\n"
        "  --canary-env <name>        Inject decoy environment variable trap\n"
        "  --canary-file <path>       Place decoy file trap with active detection\n"
        "  --audit                    Trace blocked accesses (Linux ptrace)\n"
        "  --learn-policy <file>      Trace and write minimal least-privilege policy JSON\n"
        "  --ephemeral                Execute in isolated scratch copy of --cwd\n"
        "  --commit                   Commit ephemeral changes back to --cwd (implies --ephemeral)\n"
        "  --commit-to <dir>          Commit ephemeral changes to <dir> (implies --ephemeral)\n"
        "  --keep-scratch             Keep ephemeral scratch dir after exit\n"
        "  --max-mem <bytes|K|M|G>    Memory limit (0 = unset)\n"
        "  --max-cpu <seconds>        CPU time limit (0 = unset)\n"
        "  --max-wall <seconds>       Wall-clock timeout (0 = unset)\n"
        "  --max-fsize <bytes|K|M|G>  Max file size (0 = unset)\n"
        "  --max-output <bytes|K|M|G> Max captured stdout+stderr bytes (0 = unset)\n"
        "  --max-procs <count>        Max processes (0 = unset)\n"
        "  --max-fds <count>          Max open file descriptors (0 = unset)\n"
        "  --json                     Emit machine-readable JSON report to stdout\n"
        "  -v, --verbose              Print execution summary to stderr\n"
        "  -h, --help                 Show this help message\n"
        "  -V, --version              Show version information\n",
        stream
    );
}

static bool parse_u64_strict(const char *str, uint64_t *out) {
    if (str == NULL || str[0] == '\0' || str[0] == '-') { return false; }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(str, &end, 10);
    if (errno == ERANGE || end == str || *end != '\0') { return false; }
    *out = (uint64_t)val;
    return true;
}

static bool parse_size_bytes(const char *str, uint64_t *out) {
    if (str == NULL || str[0] == '\0' || str[0] == '-') { return false; }
    errno = 0;
    char *end = NULL;
    unsigned long long base = strtoull(str, &end, 10);
    if (errno == ERANGE || end == str) { return false; }
    uint64_t mult = 1ULL;
    if (*end != '\0') {
        if (end[1] != '\0') { return false; }
        char unit = (char)toupper((unsigned char)end[0]);
        if (unit == 'K') { mult = 1024ULL; }
        else if (unit == 'M') { mult = 1024ULL * 1024ULL; }
        else if (unit == 'G') { mult = 1024ULL * 1024ULL * 1024ULL; }
        else { return false; }
    }
    if ((uint64_t)base > UINT64_MAX / mult) { return false; }
    *out = (uint64_t)base * mult;
    return true;
}

static bool parse_port(const char *str, uint16_t *out) {
    uint64_t val = 0U;
    if (!parse_u64_strict(str, &val) || val == 0U || val > 65535U) { return false; }
    *out = (uint16_t)val;
    return true;
}

static void print_json_escaped(FILE *out, const char *data, size_t len) {
    fputc('"', out);
    for (size_t i = 0U; i < len; ++i) {
        unsigned char ch = (unsigned char)data[i];
        if (ch == '"') { fputs("\\\"", out); }
        else if (ch == '\\') { fputs("\\\\", out); }
        else if (ch == '\b') { fputs("\\b", out); }
        else if (ch == '\f') { fputs("\\f", out); }
        else if (ch == '\n') { fputs("\\n", out); }
        else if (ch == '\r') { fputs("\\r", out); }
        else if (ch == '\t') { fputs("\\t", out); }
        else if (ch < 0x20U || ch == 0x7FU) { fprintf(out, "\\u%04x", (unsigned int)ch); }
        else { fputc((int)ch, out); }
    }
    fputc('"', out);
}

static void print_json_report(const tj_result_t *res) {
    fputs("{", stdout);
    fputs("\"status\":", stdout);
    print_json_escaped(stdout, tj_status_string(res->status), strlen(tj_status_string(res->status)));
    fprintf(stdout, ",\"status_code\":%d", (int)res->status);
    fprintf(stdout, ",\"exit_code\":%d", (int)res->exit_code);
    fprintf(stdout, ",\"term_signal\":%d", (int)res->term_signal);
    fprintf(stdout, ",\"timed_out\":%s", res->timed_out ? "true" : "false");
    fprintf(stdout, ",\"canary_triggered\":%s", res->canary_triggered ? "true" : "false");
    fputs(",\"canary_detail\":", stdout);
    print_json_escaped(stdout, res->canary_detail, strlen(res->canary_detail));
    fprintf(stdout, ",\"wall_time_ms\":%llu", (unsigned long long)res->wall_time_ms);
    fprintf(stdout, ",\"peak_memory_bytes\":%llu", (unsigned long long)res->peak_memory_bytes);
    fprintf(stdout, ",\"error\":{\"os_error\":%d,\"message\":", (int)res->error.os_error);
    print_json_escaped(stdout, res->error.message, strlen(res->error.message));
    fputs("},\"stdout\":", stdout);
    if (res->stdout_data != NULL) { print_json_escaped(stdout, res->stdout_data, res->stdout_len); }
    else { fputs("\"\"", stdout); }
    fputs(",\"stderr\":", stdout);
    if (res->stderr_data != NULL) { print_json_escaped(stdout, res->stderr_data, res->stderr_len); }
    else { fputs("\"\"", stdout); }
    fputs(",\"audit_events\":[", stdout);
    for (size_t i = 0U; i < res->audit_event_count; ++i) {
        const tj_audit_event_t *ev = &res->audit_events[i];
        if (i > 0U) { fputc(',', stdout); }
        fprintf(stdout, "{\"kind\":%d,\"os_error\":%d,\"port\":%u,\"blocked\":%s,\"syscall\":", (int)ev->kind, (int)ev->os_error, (unsigned int)ev->port, ev->blocked ? "true" : "false");
        print_json_escaped(stdout, ev->syscall_name, strlen(ev->syscall_name));
        fputs(",\"target\":", stdout);
        print_json_escaped(stdout, ev->target, strlen(ev->target));
        fputc('}', stdout);
    }
    fputs("],\"workspace_scratch_dir\":", stdout);
    print_json_escaped(stdout, res->workspace_scratch_dir, strlen(res->workspace_scratch_dir));
    fputs(",\"diff\":[", stdout);
    for (size_t i = 0U; i < res->diff_entry_count; ++i) {
        const tj_diff_entry_t *de = &res->diff_entries[i];
        const char *dk = (de->kind == TJ_DIFF_CREATED) ? "created" : ((de->kind == TJ_DIFF_MODIFIED) ? "modified" : "deleted");
        if (i > 0U) { fputc(',', stdout); }
        fprintf(stdout, "{\"kind\":\"%s\",\"size_bytes\":%llu,\"path\":", dk, (unsigned long long)de->size_bytes);
        print_json_escaped(stdout, de->rel_path, strlen(de->rel_path));
        fputc('}', stdout);
    }
    fputs("]}\n", stdout);
}

static int compute_cli_exit_code(const tj_result_t *res) {
    if (res->status == TJ_OK) { return 0; }
    if (res->status == TJ_ERR_CANARY_TRIGGERED) { return 123; }
    if (res->status == TJ_ERR_TIMEOUT) { return 124; }
    if (res->status == TJ_ERR_SPAWN_FAILED) { return 126; }
    if (res->status == TJ_ERR_CHILD_FAILED) {
        if (res->term_signal > 0) { return 128 + (res->term_signal & 0x7F); }
        if (res->exit_code > 0 && res->exit_code <= 255) { return res->exit_code; }
        return 1;
    }
    return 125;
}

#ifdef _WIN32
static bool get_win32_utf8_argv(int *out_argc, char ***out_argv) {
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv == NULL || wargc <= 0) { return false; }

    char **uargv = (char **)calloc((size_t)wargc + 1U, sizeof(char *));
    if (uargv == NULL) { LocalFree(wargv); return false; }

    for (int i = 0; i < wargc; ++i) {
        int need = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wargv[i], -1, NULL, 0, NULL, NULL);
        if (need <= 0) {
            for (int j = 0; j < i; ++j) { free(uargv[j]); }
            free(uargv);
            LocalFree(wargv);
            return false;
        }
        uargv[i] = (char *)malloc((size_t)need);
        if (uargv[i] == NULL || WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wargv[i], -1, uargv[i], need, NULL, NULL) <= 0) {
            for (int j = 0; j <= i; ++j) { free(uargv[j]); }
            free(uargv);
            LocalFree(wargv);
            return false;
        }
    }
    LocalFree(wargv);
    *out_argc = wargc;
    *out_argv = uargv;
    return true;
}

static void free_win32_utf8_argv(int argc, char **argv) {
    if (argv == NULL) { return; }
    for (int i = 0; i < argc; ++i) { free(argv[i]); }
    free(argv);
}

static bool is_standalone_drag_drop_console(void) {
    DWORD pids[2] = { 0U, 0U };
    DWORD count = GetConsoleProcessList(pids, 2U);
    if (count != 1U) { return false; }
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0U;
    return (hout != INVALID_HANDLE_VALUE && GetFileType(hout) == FILE_TYPE_CHAR && GetConsoleMode(hout, &mode));
}
#endif

static int run_cli(int argc, char **argv) {
    tj_policy_t policy;
    tj_policy_init(&policy);

    tj_path_rule_t rules[TJ_CLI_MAX_RULES];
    size_t rule_count = 0U;
    const char *env_allow[TJ_CLI_MAX_ENV];
    size_t env_allow_count = 0U;
    const char *env_set[TJ_CLI_MAX_ENV];
    size_t env_set_count = 0U;
    const char *canary_envs[TJ_CLI_MAX_ENV];
    size_t canary_env_count = 0U;
    const char *canary_files[32];
    size_t canary_file_count = 0U;
    uint16_t tcp_connect[TJ_CLI_MAX_PORTS];
    size_t tcp_connect_count = 0U;
    uint16_t tcp_bind[TJ_CLI_MAX_PORTS];
    size_t tcp_bind_count = 0U;
    uint16_t udp_ports[TJ_CLI_MAX_PORTS];
    size_t udp_port_count = 0U;
    const char *child_argv[TJ_CLI_MAX_ARGV];
    size_t child_argc = 0U;

    bool json_mode = false;
    bool verbose = false;
    bool net_explicit = false;
    bool auto_commit = false;
    bool keep_scratch = false;
    const char *learn_policy_path = NULL;
    int idx = 1;

    while (idx < argc) {
        const char *arg = argv[idx];
        if (strcmp(arg, "--") == 0) {
            ++idx;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(stdout);
            return 0;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            printf("tinyjail 0.1.0 (abi %u)\n", (unsigned int)tj_abi_version());
            return 0;
        }
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            verbose = true;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--json") == 0) {
            json_mode = true;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--no-lpac") == 0) {
            policy.strict_lpac = false;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--allow-child-procs") == 0) {
            policy.limits.allow_child_procs = true;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--audit") == 0) {
            policy.audit_mode = TJ_AUDIT_TRACE;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--ephemeral") == 0) {
            policy.workspace_mode = TJ_WORKSPACE_EPHEMERAL;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--keep-scratch") == 0) {
            policy.workspace_mode = TJ_WORKSPACE_EPHEMERAL;
            keep_scratch = true;
            ++idx;
            continue;
        }
        if (strcmp(arg, "--commit") == 0) {
            policy.workspace_mode = TJ_WORKSPACE_EPHEMERAL;
            auto_commit = true;
            ++idx;
            continue;
        }

        if (idx + 1 >= argc) {
            fprintf(stderr, "tinyjail: option requires an argument: %s\n", arg);
            return 2;
        }
        const char *val = argv[idx + 1];
        idx += 2;

        if (strcmp(arg, "--ro") == 0 || strcmp(arg, "--rx") == 0 || strcmp(arg, "--rw") == 0) {
            if (rule_count >= TJ_CLI_MAX_RULES) { fprintf(stderr, "tinyjail: too many path rules\n"); return 2; }
            tj_path_access_t acc = (arg[3] == 'o') ? TJ_PATH_READ : ((arg[3] == 'x') ? TJ_PATH_READ_EXEC : TJ_PATH_READ_WRITE);
            rules[rule_count++] = (tj_path_rule_t){ .path = val, .access = acc };
        } else if (strcmp(arg, "--cwd") == 0) {
            policy.working_dir = val;
        } else if (strcmp(arg, "--env-allow") == 0) {
            if (env_allow_count >= TJ_CLI_MAX_ENV) { fprintf(stderr, "tinyjail: too many --env-allow entries\n"); return 2; }
            env_allow[env_allow_count++] = val;
        } else if (strcmp(arg, "--env-set") == 0) {
            if (env_set_count >= TJ_CLI_MAX_ENV) { fprintf(stderr, "tinyjail: too many --env-set entries\n"); return 2; }
            env_set[env_set_count++] = val;
        } else if (strcmp(arg, "--canary-env") == 0) {
            if (canary_env_count >= TJ_CLI_MAX_ENV) { fprintf(stderr, "tinyjail: too many --canary-env entries\n"); return 2; }
            canary_envs[canary_env_count++] = val;
        } else if (strcmp(arg, "--canary-file") == 0) {
            if (canary_file_count >= 32U) { fprintf(stderr, "tinyjail: too many --canary-file entries\n"); return 2; }
            canary_files[canary_file_count++] = val;
        } else if (strcmp(arg, "--learn-policy") == 0) {
            policy.audit_mode = TJ_AUDIT_TRACE;
            learn_policy_path = val;
        } else if (strcmp(arg, "--commit-to") == 0) {
            if (val[0] == '\0') {
                fprintf(stderr, "tinyjail: --commit-to requires a non-empty directory\n");
                return 2;
            }
            policy.workspace_mode = TJ_WORKSPACE_EPHEMERAL;
            policy.workspace_commit_dir = val;
        } else if (strcmp(arg, "--net") == 0) {
            net_explicit = true;
            if (strcmp(val, "none") == 0) { policy.net_mode = TJ_NET_NONE; }
            else if (strcmp(val, "ports") == 0) { policy.net_mode = TJ_NET_ALLOW_PORTS; }
            else if (strcmp(val, "full") == 0) { policy.net_mode = TJ_NET_FULL; }
            else { fprintf(stderr, "tinyjail: invalid --net value: %s\n", val); return 2; }
        } else if (strcmp(arg, "--allow-tcp-connect") == 0) {
            uint16_t port = 0U;
            if (!parse_port(val, &port) || tcp_connect_count >= TJ_CLI_MAX_PORTS) { fprintf(stderr, "tinyjail: invalid TCP port: %s\n", val); return 2; }
            tcp_connect[tcp_connect_count++] = port;
        } else if (strcmp(arg, "--allow-tcp-bind") == 0) {
            uint16_t port = 0U;
            if (!parse_port(val, &port) || tcp_bind_count >= TJ_CLI_MAX_PORTS) { fprintf(stderr, "tinyjail: invalid TCP port: %s\n", val); return 2; }
            tcp_bind[tcp_bind_count++] = port;
        } else if (strcmp(arg, "--allow-udp-port") == 0) {
            uint16_t port = 0U;
            if (!parse_port(val, &port) || udp_port_count >= TJ_CLI_MAX_PORTS) { fprintf(stderr, "tinyjail: invalid UDP port: %s\n", val); return 2; }
            udp_ports[udp_port_count++] = port;
        } else if (strcmp(arg, "--ipc") == 0) {
            if (strcmp(val, "isolated") == 0) { policy.ipc_mode = TJ_IPC_ISOLATED; }
            else if (strcmp(val, "socketpair") == 0) { policy.ipc_mode = TJ_IPC_UNIX_SOCKETPAIR_ONLY; }
            else if (strcmp(val, "host") == 0) { policy.ipc_mode = TJ_IPC_HOST_ALLOWED; }
            else { fprintf(stderr, "tinyjail: invalid --ipc value: %s\n", val); return 2; }
        } else if (strcmp(arg, "--tty") == 0) {
            if (strcmp(val, "piped") == 0) { policy.tty_mode = TJ_TTY_PIPED; }
            else if (strcmp(val, "direct") == 0) { policy.tty_mode = TJ_TTY_DIRECT_NO_TIOCSTI; }
            else { fprintf(stderr, "tinyjail: invalid --tty value: %s\n", val); return 2; }
        } else if (strcmp(arg, "--max-mem") == 0) {
            if (!parse_size_bytes(val, &policy.limits.memory_bytes)) { fprintf(stderr, "tinyjail: invalid --max-mem: %s\n", val); return 2; }
        } else if (strcmp(arg, "--max-cpu") == 0) {
            if (!parse_u64_strict(val, &policy.limits.cpu_seconds)) { fprintf(stderr, "tinyjail: invalid --max-cpu: %s\n", val); return 2; }
        } else if (strcmp(arg, "--max-wall") == 0 || strcmp(arg, "--timeout") == 0) {
            if (!parse_u64_strict(val, &policy.limits.wall_seconds)) { fprintf(stderr, "tinyjail: invalid --max-wall: %s\n", val); return 2; }
        } else if (strcmp(arg, "--max-fsize") == 0) {
            if (!parse_size_bytes(val, &policy.limits.fsize_bytes)) { fprintf(stderr, "tinyjail: invalid --max-fsize: %s\n", val); return 2; }
        } else if (strcmp(arg, "--max-output") == 0) {
            if (!parse_size_bytes(val, &policy.limits.max_output_bytes)) { fprintf(stderr, "tinyjail: invalid --max-output: %s\n", val); return 2; }
        } else if (strcmp(arg, "--max-procs") == 0) {
            uint64_t v = 0U;
            if (!parse_u64_strict(val, &v) || v > UINT32_MAX) { fprintf(stderr, "tinyjail: invalid --max-procs: %s\n", val); return 2; }
            policy.limits.max_procs = (uint32_t)v;
        } else if (strcmp(arg, "--max-fds") == 0) {
            uint64_t v = 0U;
            if (!parse_u64_strict(val, &v) || v > UINT32_MAX) { fprintf(stderr, "tinyjail: invalid --max-fds: %s\n", val); return 2; }
            policy.limits.max_fds = (uint32_t)v;
        } else {
            fprintf(stderr, "tinyjail: unknown option: %s\n", arg);
            return 2;
        }
    }

    if (idx >= argc) {
        fprintf(stderr, "tinyjail: missing target program\n");
        print_usage(stderr);
        return 2;
    }
    if (auto_commit && policy.workspace_commit_dir != NULL) {
        fprintf(stderr, "tinyjail: --commit and --commit-to cannot be combined\n");
        return 2;
    }
    if (auto_commit && (policy.working_dir == NULL || policy.working_dir[0] == '\0')) {
        fprintf(stderr, "tinyjail: --commit requires --cwd\n");
        return 2;
    }

    bool has_ports = (tcp_connect_count > 0U || tcp_bind_count > 0U || udp_port_count > 0U);
    if (has_ports) {
        if (net_explicit && policy.net_mode != TJ_NET_ALLOW_PORTS) {
            fprintf(stderr, "tinyjail: port allowlist flags conflict with --net mode\n");
            return 2;
        }
        policy.net_mode = TJ_NET_ALLOW_PORTS;
    }

    for (int i = idx; i < argc; ++i) {
        if (child_argc + 1U >= TJ_CLI_MAX_ARGV) { fprintf(stderr, "tinyjail: too many target arguments\n"); return 2; }
        child_argv[child_argc++] = argv[i];
    }
    child_argv[child_argc] = NULL;

    policy.program = child_argv[0];
    policy.argv = child_argv;
    policy.argc = child_argc;
    policy.path_rules = (rule_count > 0U) ? rules : NULL;
    policy.path_rule_count = rule_count;
    policy.env_allow = (env_allow_count > 0U) ? env_allow : NULL;
    policy.env_allow_count = env_allow_count;
    policy.env_set = (env_set_count > 0U) ? env_set : NULL;
    policy.env_set_count = env_set_count;
    policy.tcp_connect_ports = (tcp_connect_count > 0U) ? tcp_connect : NULL;
    policy.tcp_connect_port_count = tcp_connect_count;
    policy.tcp_bind_ports = (tcp_bind_count > 0U) ? tcp_bind : NULL;
    policy.tcp_bind_port_count = tcp_bind_count;
    policy.udp_ports = (udp_port_count > 0U) ? udp_ports : NULL;
    policy.udp_port_count = udp_port_count;
    policy.canary.env_names = (canary_env_count > 0U) ? canary_envs : NULL;
    policy.canary.env_name_count = canary_env_count;
    policy.canary.file_paths = (canary_file_count > 0U) ? canary_files : NULL;
    policy.canary.file_path_count = canary_file_count;

    tj_result_t res;
    tj_run(&policy, &res);
    int exit_code = compute_cli_exit_code(&res);

    if (auto_commit && policy.workspace_commit_dir == NULL && res.workspace_scratch_dir[0] != '\0') {
        if (res.status == TJ_OK && policy.working_dir != NULL) {
            tj_error_t cerr;
            if (tj_workspace_commit(res.workspace_scratch_dir, policy.working_dir, res.diff_entries, res.diff_entry_count, &cerr) != TJ_OK) {
                fprintf(stderr, "tinyjail: workspace commit failed: %s\n", cerr.message);
                exit_code = 125;
            }
        }
        if (!keep_scratch) {
            tj_error_t derr;
            tj_workspace_discard(res.workspace_scratch_dir, &derr);
            res.workspace_scratch_dir[0] = '\0';
        }
    } else if (policy.workspace_mode == TJ_WORKSPACE_EPHEMERAL && !keep_scratch && res.workspace_scratch_dir[0] != '\0') {
        tj_error_t derr;
        tj_workspace_discard(res.workspace_scratch_dir, &derr);
        res.workspace_scratch_dir[0] = '\0';
    }
    if (learn_policy_path != NULL && res.status != TJ_ERR_UNSUPPORTED_OS) {
        tj_error_t lerr;
        if (tj_audit_generate_policy_json(&policy, &res, learn_policy_path, &lerr) != TJ_OK) {
            fprintf(stderr, "tinyjail: failed to write learned policy: %s\n", lerr.message);
            if (exit_code == 0) { exit_code = 125; }
        }
    }

    if (json_mode) {
        print_json_report(&res);
    } else {
        if (res.stdout_data != NULL && res.stdout_len > 0U) {
            fwrite(res.stdout_data, 1U, res.stdout_len, stdout);
            fflush(stdout);
        }
        if (res.stderr_data != NULL && res.stderr_len > 0U) {
            fwrite(res.stderr_data, 1U, res.stderr_len, stderr);
        }
        if (res.canary_triggered) {
            fprintf(stderr, "tinyjail: ALERT: canary trap triggered: %s\n", res.canary_detail);
        } else if (res.status != TJ_OK && res.status != TJ_ERR_CHILD_FAILED) {
            fprintf(stderr, "tinyjail: %s: %s (os_error=%d)\n", tj_status_string(res.status), res.error.message, (int)res.error.os_error);
        }
        if (policy.workspace_mode == TJ_WORKSPACE_EPHEMERAL && res.diff_entry_count > 0U) {
            fprintf(stderr, "tinyjail diff: %zu file change(s)\n", res.diff_entry_count);
            for (size_t i = 0U; i < res.diff_entry_count; ++i) {
                const tj_diff_entry_t *de = &res.diff_entries[i];
                const char *dk = (de->kind == TJ_DIFF_CREATED) ? "created" : ((de->kind == TJ_DIFF_MODIFIED) ? "modified" : "deleted");
                fprintf(stderr, "  [%s] %s (%llu bytes)\n", dk, de->rel_path, (unsigned long long)de->size_bytes);
            }
        }
        if (policy.audit_mode == TJ_AUDIT_TRACE && res.audit_event_count > 0U) {
            fprintf(stderr, "tinyjail audit: recorded %zu blocked access event(s)\n", res.audit_event_count);
            for (size_t i = 0U; i < res.audit_event_count; ++i) {
                const tj_audit_event_t *ev = &res.audit_events[i];
                fprintf(stderr, "  blocked %s (%s): %s (os_error=%d)\n", ev->syscall_name, (ev->kind == TJ_AUDIT_FS_WRITE) ? "rw" : ((ev->kind == TJ_AUDIT_FS_EXEC) ? "rx" : "ro/other"), ev->target, (int)ev->os_error);
            }
        }
#ifdef _WIN32
        bool drag_drop = is_standalone_drag_drop_console();
#else
        bool drag_drop = false;
#endif
        if (verbose || drag_drop) {
            fprintf(
                stderr,
                "tinyjail summary: status=%s exit=%d signal=%d wall_ms=%llu peak_mem=%llu\n",
                tj_status_string(res.status),
                (int)res.exit_code,
                (int)res.term_signal,
                (unsigned long long)res.wall_time_ms,
                (unsigned long long)res.peak_memory_bytes
            );
            if (drag_drop) {
                fputs("Press Enter to exit...", stderr);
                fflush(stderr);
                getchar();
            }
        }
    }

    tj_result_free(&res);
    return exit_code;
}

int main(int argc, char **argv) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    int uargc = 0;
    char **uargv = NULL;
    if (!get_win32_utf8_argv(&uargc, &uargv)) {
        return run_cli(argc, argv);
    }
    int rc = run_cli(uargc, uargv);
    free_win32_utf8_argv(uargc, uargv);
    return rc;
#else
    return run_cli(argc, argv);
#endif
}
