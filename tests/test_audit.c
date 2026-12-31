#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#endif

#include "tj_core.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <direct.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

static int audit_probe_main(int argc, char **argv) {
#ifdef _WIN32
    (void)argc;
    (void)argv;
    return 0;
#else
    if (argc < 4) { return 10; }
    int rfd = open(argv[2], O_RDONLY);
    if (rfd >= 0) { close(rfd); }
    int wfd = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (wfd >= 0) { close(wfd); }
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(8443U);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int crc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
        (void)crc;
        close(sock);
    }
    return 0;
#endif
}

static int test_policy_generator_unit(void) {
    tj_policy_t pol;
    tj_policy_init(&pol);
#ifdef _WIN32
    char self_dir[TJ_PATH_MAX_LEN];
    DWORD tlen = GetTempPathA(TJ_PATH_MAX_LEN, self_dir);
    if (tlen == 0U || tlen >= TJ_PATH_MAX_LEN) { return 1; }
    char json_out[TJ_PATH_MAX_LEN * 2U];
    snprintf(json_out, sizeof(json_out), "%stj_learned_unit_%lu.json", self_dir, (unsigned long)GetCurrentProcessId());
    pol.program = "C:\\Tools\\app.exe";
    tj_path_rule_t r1 = { .path = "C:\\Tools", .access = TJ_PATH_READ_EXEC };
#else
    char json_out[TJ_PATH_MAX_LEN];
    snprintf(json_out, sizeof(json_out), "/tmp/tj_learned_unit_%ld.json", (long)getpid());
    pol.program = "/usr/bin/app";
    tj_path_rule_t r1 = { .path = "/usr/lib", .access = TJ_PATH_READ_EXEC };
#endif
    pol.path_rules = &r1;
    pol.path_rule_count = 1U;

    tj_result_t res;
    tj_result_init(&res);
    tj_audit_record_event(&res, TJ_AUDIT_FS_READ, EACCES, 0U, true, "openat", "/tmp/data.txt");
    tj_audit_record_event(&res, TJ_AUDIT_FS_WRITE, EACCES, 0U, true, "openat", "/tmp/data.txt");
    tj_audit_record_event(&res, TJ_AUDIT_NET_CONNECT, EACCES, 8443U, true, "connect", "127.0.0.1:8443");
    tj_audit_record_event(&res, TJ_AUDIT_SYSCALL, EPERM, 0U, true, "ptrace", "ptrace");

    tj_error_t err;
    if (tj_audit_generate_policy_json(&pol, &res, json_out, &err) != TJ_OK) {
        fprintf(stderr, "policy json gen failed: %s\n", err.message);
        tj_result_free(&res);
        return 1;
    }
    tj_result_free(&res);

    FILE *fp = fopen(json_out, "rb");
    if (fp == NULL) { return 1; }
    char buf[4096];
    size_t n = fread(buf, 1U, sizeof(buf) - 1U, fp);
    fclose(fp);
    buf[n] = '\0';
#ifdef _WIN32
    DeleteFileA(json_out);
#else
    unlink(json_out);
#endif

    if (strstr(buf, "\"access\": \"rw\"") == NULL || strstr(buf, "8443") == NULL || strstr(buf, "\"net_mode\": \"ports\"") == NULL || strstr(buf, "\"ptrace\"") == NULL) {
        fprintf(stderr, "unexpected policy json content:\n%s\n", buf);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--audit-probe") == 0) {
        return audit_probe_main(argc, argv);
    }

    if (test_policy_generator_unit() != 0) { return 1; }

#ifdef _WIN32
    char self_exe[TJ_PATH_MAX_LEN];
    if (GetModuleFileNameA(NULL, self_exe, TJ_PATH_MAX_LEN) == 0U) { return 1; }
    tj_policy_t pol;
    tj_policy_init(&pol);
    const char *argv_w[2] = { self_exe, NULL };
    pol.program = self_exe;
    pol.argv = argv_w;
    pol.argc = 1U;
    pol.audit_mode = TJ_AUDIT_TRACE;
    tj_result_t res;
    if (tj_run(&pol, &res) != TJ_ERR_UNSUPPORTED_OS || res.status != TJ_ERR_UNSUPPORTED_OS) {
        fprintf(stderr, "expected fail-closed for TJ_AUDIT_TRACE on Windows\n");
        tj_result_free(&res);
        return 1;
    }
    tj_result_free(&res);
    return 0;
#else
    long abi = syscall(444, NULL, (size_t)0U, 1U);
    if (abi < 1) { return 0; }

    char self_exe[TJ_PATH_MAX_LEN];
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (slen <= 0) { return 1; }
    self_exe[(size_t)slen] = '\0';

    char tmpl[] = "/tmp/tj_audit_test_XXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    if (tmp_dir == NULL) { return 1; }

    char secret_ro[TJ_PATH_MAX_LEN * 2U];
    char ro_dir[TJ_PATH_MAX_LEN + 128U];
    char blocked_rw[TJ_PATH_MAX_LEN * 2U];
    char policy_out[TJ_PATH_MAX_LEN * 2U];
    snprintf(secret_ro, sizeof(secret_ro), "%s/secret.txt", tmp_dir);
    snprintf(ro_dir, sizeof(ro_dir), "%s/ro", tmp_dir);
    snprintf(blocked_rw, sizeof(blocked_rw), "%s/ro/out.txt", tmp_dir);
    snprintf(policy_out, sizeof(policy_out), "%s/learned.json", tmp_dir);

    int rc = 1;
    if (mkdir(ro_dir, 0700) != 0) { goto cleanup; }
    FILE *sfp = fopen(secret_ro, "wb");
    if (sfp == NULL) { goto cleanup; }
    fputs("AUDIT_SECRET", sfp);
    fclose(sfp);

    tj_path_rule_t rules[8];
    size_t rcount = 0U;
    static const char *const candidates[] = { "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache" };
    for (size_t i = 0U; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (access(candidates[i], F_OK) == 0) {
            rules[rcount++] = (tj_path_rule_t){ .path = candidates[i], .access = TJ_PATH_READ_EXEC };
        }
    }
    rules[rcount++] = (tj_path_rule_t){ .path = ro_dir, .access = TJ_PATH_READ_EXEC };

    const char *argv_a[6] = { self_exe, "--audit-probe", secret_ro, blocked_rw, NULL };
    uint16_t allowed_tcp[1] = { 80U };
    tj_policy_t pol;
    tj_policy_init(&pol);
    pol.program = self_exe;
    pol.argv = argv_a;
    pol.argc = 4U;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    pol.audit_mode = TJ_AUDIT_TRACE;
    if (abi >= 4) {
        pol.net_mode = TJ_NET_ALLOW_PORTS;
        pol.tcp_connect_ports = allowed_tcp;
        pol.tcp_connect_port_count = 1U;
    }

    tj_result_t res;
    tj_status_t st = tj_run(&pol, &res);
    if (st != TJ_OK) {
        fprintf(stderr, "audit run failed: status=%d msg=%s\n", (int)st, res.error.message);
        tj_result_free(&res); goto cleanup;
    }

    bool saw_ro = false;
    bool saw_rw = false;
    bool saw_net = (abi < 4);
    for (size_t i = 0U; i < res.audit_event_count; ++i) {
        const tj_audit_event_t *ev = &res.audit_events[i];
        if (ev->kind == TJ_AUDIT_FS_READ && strcmp(ev->target, secret_ro) == 0) { saw_ro = true; }
        if (ev->kind == TJ_AUDIT_FS_WRITE && strcmp(ev->target, blocked_rw) == 0) { saw_rw = true; }
        if (ev->kind == TJ_AUDIT_NET_CONNECT && ev->port == 8443U) { saw_net = true; }
    }
    if (!saw_ro || !saw_rw || !saw_net) {
        fprintf(stderr, "missing expected audit events: ro=%d rw=%d net=%d count=%zu\n", (int)saw_ro, (int)saw_rw, (int)saw_net, res.audit_event_count);
        tj_result_free(&res); goto cleanup;
    }

    tj_error_t gerr;
    if (tj_audit_generate_policy_json(&pol, &res, policy_out, &gerr) != TJ_OK) {
        fprintf(stderr, "tj_audit_generate_policy_json failed: %s\n", gerr.message);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    FILE *pfp = fopen(policy_out, "rb");
    if (pfp == NULL) { goto cleanup; }
    char pbuf[8192];
    size_t pn = fread(pbuf, 1U, sizeof(pbuf) - 1U, pfp);
    fclose(pfp);
    pbuf[pn] = '\0';
    if (strstr(pbuf, secret_ro) == NULL || strstr(pbuf, blocked_rw) == NULL) {
        fprintf(stderr, "learned policy missing blocked paths:\n%s\n", pbuf);
        goto cleanup;
    }
    if (abi >= 4 && strstr(pbuf, "8443") == NULL) {
        fprintf(stderr, "learned policy missing blocked port 8443:\n%s\n", pbuf);
        goto cleanup;
    }
    rc = 0;

cleanup:
    unlink(policy_out);
    unlink(blocked_rw);
    unlink(secret_ro);
    rmdir(ro_dir);
    rmdir(tmp_dir);
    return rc;
#endif
}
