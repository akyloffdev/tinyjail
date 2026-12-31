#include "core/audit.h"
#include "core/path.h"
#include "platform/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TJ_AUDIT_MAX_EVENTS 512U

typedef struct tj_learned_path {
    char path[TJ_PATH_MAX_LEN];
    tj_path_access_t access;
} tj_learned_path_t;

const char *tj_audit_kind_string(tj_audit_kind_t kind) {
    switch (kind) {
        case TJ_AUDIT_FS_READ: return "fs_read";
        case TJ_AUDIT_FS_EXEC: return "fs_exec";
        case TJ_AUDIT_FS_WRITE: return "fs_write";
        case TJ_AUDIT_NET_CONNECT: return "net_connect";
        case TJ_AUDIT_NET_BIND: return "net_bind";
        case TJ_AUDIT_NET_UDP: return "net_udp";
        case TJ_AUDIT_IPC: return "ipc";
        case TJ_AUDIT_SYSCALL: return "syscall";
        default: return "unknown";
    }
}

tj_status_t tj_audit_record_event(tj_result_t *result, tj_audit_kind_t kind, int32_t os_error, uint16_t port, bool blocked, const char *syscall_name, const char *target) {
    if (result == NULL) { return TJ_ERR_INVALID_ARG; }
    if (result->audit_event_count >= TJ_AUDIT_MAX_EVENTS) { return TJ_OK; }

    for (size_t i = 0U; i < result->audit_event_count; ++i) {
        const tj_audit_event_t *ex = &result->audit_events[i];
        if (ex->kind == kind && ex->port == port && ex->blocked == blocked && strcmp(ex->target, (target != NULL) ? target : "") == 0) {
            return TJ_OK;
        }
    }

    size_t new_count = result->audit_event_count + 1U;
    tj_audit_event_t *grown = (tj_audit_event_t *)realloc(result->audit_events, new_count * sizeof(tj_audit_event_t));
    if (grown == NULL) { return TJ_ERR_OOM; }
    result->audit_events = grown;

    tj_audit_event_t *ev = &result->audit_events[result->audit_event_count++];
    memset(ev, 0, sizeof(*ev));
    ev->kind = kind;
    ev->os_error = os_error;
    ev->port = port;
    ev->blocked = blocked;
    snprintf(ev->syscall_name, sizeof(ev->syscall_name), "%.*s", (int)(sizeof(ev->syscall_name) - 1U), (syscall_name != NULL) ? syscall_name : "unknown");
    snprintf(ev->target, sizeof(ev->target), "%.*s", (int)(sizeof(ev->target) - 1U), (target != NULL) ? target : "");
    return TJ_OK;
}

static int access_rank(tj_path_access_t acc) {
    if (acc == TJ_PATH_READ_WRITE) { return 3; }
    if (acc == TJ_PATH_READ_EXEC) { return 2; }
    return 1;
}

static const char *access_to_str(tj_path_access_t acc) {
    if (acc == TJ_PATH_READ_WRITE) { return "rw"; }
    if (acc == TJ_PATH_READ_EXEC) { return "rx"; }
    return "ro";
}

static void add_learned_path(tj_learned_path_t *list, size_t *count, size_t cap, const char *path, tj_path_access_t acc) {
    if (path == NULL || path[0] == '\0') { return; }
    for (size_t i = 0U; i < *count; ++i) {
        if (strcmp(list[i].path, path) == 0) {
            if (access_rank(acc) > access_rank(list[i].access)) { list[i].access = acc; }
            return;
        }
    }
    if (*count < cap) {
        snprintf(list[*count].path, sizeof(list[*count].path), "%.*s", (int)(sizeof(list[*count].path) - 1U), path);
        list[*count].access = acc;
        ++(*count);
    }
}

static void add_unique_port(uint16_t *ports, size_t *count, size_t cap, uint16_t port) {
    if (port == 0U) { return; }
    for (size_t i = 0U; i < *count; ++i) {
        if (ports[i] == port) { return; }
    }
    if (*count < cap) { ports[(*count)++] = port; }
}

static void write_json_str(FILE *fp, const char *str) {
    fputc('"', fp);
    if (str != NULL) {
        for (size_t i = 0U; str[i] != '\0'; ++i) {
            unsigned char ch = (unsigned char)str[i];
            if (ch == '"') { fputs("\\\"", fp); }
            else if (ch == '\\') { fputs("\\\\", fp); }
            else if (ch == '\n') { fputs("\\n", fp); }
            else if (ch == '\r') { fputs("\\r", fp); }
            else if (ch == '\t') { fputs("\\t", fp); }
            else if (ch < 0x20U || ch == 0x7FU) { fprintf(fp, "\\u%04x", (unsigned int)ch); }
            else { fputc((int)ch, fp); }
        }
    }
    fputc('"', fp);
}

tj_status_t tj_audit_generate_policy_json(const tj_policy_t *base_policy, const tj_result_t *result, const char *out_path, tj_error_t *err) {
    if (base_policy == NULL || result == NULL || out_path == NULL || out_path[0] == '\0') {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid policy generation arguments");
    }

    char canon_out[TJ_PATH_MAX_LEN];
    tj_status_t cst = tj_path_canonicalize(out_path, TJ_PATH_FLAG_NO_SYMLINKS, canon_out, sizeof(canon_out), err);
    if (cst != TJ_OK) { return cst; }

    tj_learned_path_t *paths = (tj_learned_path_t *)calloc(256U, sizeof(*paths));
    if (paths == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating learned paths"); }
    size_t path_count = 0U;
    uint16_t tcp_connect[128];
    size_t tcp_connect_count = 0U;
    uint16_t tcp_bind[128];
    size_t tcp_bind_count = 0U;
    uint16_t udp_ports[128];
    size_t udp_port_count = 0U;
    const char *blocked_syscalls[64];
    size_t blocked_sc_count = 0U;

    for (size_t i = 0U; i < base_policy->path_rule_count; ++i) {
        if (base_policy->path_rules != NULL && base_policy->path_rules[i].path != NULL) {
            add_learned_path(paths, &path_count, 256U, base_policy->path_rules[i].path, base_policy->path_rules[i].access);
        }
    }
    for (size_t i = 0U; i < base_policy->tcp_connect_port_count; ++i) {
        if (base_policy->tcp_connect_ports != NULL) { add_unique_port(tcp_connect, &tcp_connect_count, 128U, base_policy->tcp_connect_ports[i]); }
    }
    for (size_t i = 0U; i < base_policy->tcp_bind_port_count; ++i) {
        if (base_policy->tcp_bind_ports != NULL) { add_unique_port(tcp_bind, &tcp_bind_count, 128U, base_policy->tcp_bind_ports[i]); }
    }
    for (size_t i = 0U; i < base_policy->udp_port_count; ++i) {
        if (base_policy->udp_ports != NULL) { add_unique_port(udp_ports, &udp_port_count, 128U, base_policy->udp_ports[i]); }
    }

    for (size_t i = 0U; i < result->audit_event_count; ++i) {
        const tj_audit_event_t *ev = &result->audit_events[i];
        if (!ev->blocked) { continue; }
        if (ev->kind == TJ_AUDIT_FS_READ) {
            add_learned_path(paths, &path_count, 256U, ev->target, TJ_PATH_READ);
        } else if (ev->kind == TJ_AUDIT_FS_EXEC) {
            add_learned_path(paths, &path_count, 256U, ev->target, TJ_PATH_READ_EXEC);
        } else if (ev->kind == TJ_AUDIT_FS_WRITE) {
            add_learned_path(paths, &path_count, 256U, ev->target, TJ_PATH_READ_WRITE);
        } else if (ev->kind == TJ_AUDIT_NET_CONNECT) {
            add_unique_port(tcp_connect, &tcp_connect_count, 128U, ev->port);
        } else if (ev->kind == TJ_AUDIT_NET_BIND) {
            add_unique_port(tcp_bind, &tcp_bind_count, 128U, ev->port);
        } else if (ev->kind == TJ_AUDIT_NET_UDP) {
            add_unique_port(udp_ports, &udp_port_count, 128U, ev->port);
        } else {
            bool seen = false;
            for (size_t k = 0U; k < blocked_sc_count; ++k) {
                if (strcmp(blocked_syscalls[k], ev->syscall_name) == 0) { seen = true; break; }
            }
            if (!seen && blocked_sc_count < 64U) { blocked_syscalls[blocked_sc_count++] = ev->syscall_name; }
        }
    }

    FILE *fp = tj_plat_fopen_write_nofollow(canon_out, err);
    if (fp == NULL) { free(paths); return err->status; }

    const char *net_str = "none";
    if (base_policy->net_mode == TJ_NET_FULL) { net_str = "full"; }
    else if (tcp_connect_count > 0U || tcp_bind_count > 0U || udp_port_count > 0U) { net_str = "ports"; }

    fputs("{\n  \"program\": ", fp);
    write_json_str(fp, base_policy->program);
    fputs(",\n  \"net_mode\": ", fp);
    write_json_str(fp, net_str);
    fputs(",\n  \"ipc_mode\": ", fp);
    write_json_str(fp, (base_policy->ipc_mode == TJ_IPC_HOST_ALLOWED) ? "host" : ((base_policy->ipc_mode == TJ_IPC_UNIX_SOCKETPAIR_ONLY) ? "socketpair" : "isolated"));
    fputs(",\n  \"allow_child_procs\": ", fp);
    fputs(base_policy->limits.allow_child_procs ? "true" : "false", fp);
    fputs(",\n  \"path_rules\": [", fp);
    for (size_t i = 0U; i < path_count; ++i) {
        if (i > 0U) { fputc(',', fp); }
        fputs("\n    {\"path\": ", fp);
        write_json_str(fp, paths[i].path);
        fputs(", \"access\": ", fp);
        write_json_str(fp, access_to_str(paths[i].access));
        fputc('}', fp);
    }
    fputs((path_count > 0U) ? "\n  ]" : "]", fp);
    free(paths);

    fputs(",\n  \"tcp_connect_ports\": [", fp);
    for (size_t i = 0U; i < tcp_connect_count; ++i) {
        if (i > 0U) { fputs(", ", fp); }
        fprintf(fp, "%u", (unsigned int)tcp_connect[i]);
    }
    fputs("],\n  \"tcp_bind_ports\": [", fp);
    for (size_t i = 0U; i < tcp_bind_count; ++i) {
        if (i > 0U) { fputs(", ", fp); }
        fprintf(fp, "%u", (unsigned int)tcp_bind[i]);
    }
    fputs("],\n  \"udp_ports\": [", fp);
    for (size_t i = 0U; i < udp_port_count; ++i) {
        if (i > 0U) { fputs(", ", fp); }
        fprintf(fp, "%u", (unsigned int)udp_ports[i]);
    }
    fputs("],\n  \"blocked_syscalls\": [", fp);
    for (size_t i = 0U; i < blocked_sc_count; ++i) {
        if (i > 0U) { fputs(", ", fp); }
        write_json_str(fp, blocked_syscalls[i]);
    }
    fputs("]\n}\n", fp);

    if (fclose(fp) != 0) {
        return tj_error_set(err, TJ_ERR_IO, tj_current_os_error(), "failed closing policy output file");
    }
    return TJ_OK;
}
