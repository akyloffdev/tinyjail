#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "tj_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif

static int child_probe_main(int argc, char **argv) {
    const char *mode = argv[2];
    if (strcmp(mode, "ok") == 0) {
        fputs("probe_ok\n", stdout);
        return 0;
    }
    if (strcmp(mode, "read-forbidden") == 0 && argc >= 4) {
        int fd = open(argv[3], O_RDONLY);
        if (fd >= 0) { close(fd); return 10; }
        return (errno == EACCES) ? 0 : 11;
    }
    if (strcmp(mode, "write-ro") == 0 && argc >= 4) {
        int fd = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) { close(fd); return 12; }
        return (errno == EACCES) ? 0 : 13;
    }
    if (strcmp(mode, "net-inet") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) { close(fd); return 14; }
        return (errno == EPERM || errno == EACCES) ? 0 : 15;
    }
    if (strcmp(mode, "socketpair") == 0) {
        int sv[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { return 16; }
        const char msg = 'Z';
        char got = 0;
        if (write(sv[0], &msg, 1U) != 1 || read(sv[1], &got, 1U) != 1 || got != 'Z') {
            close(sv[0]); close(sv[1]); return 17;
        }
        close(sv[0]);
        close(sv[1]);
        return 0;
    }
    if (strcmp(mode, "abstract-unix") == 0 && argc >= 4) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) { return (errno == EPERM || errno == EACCES) ? 0 : 18; }
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        size_t nlen = strlen(argv[3]);
        if (nlen + 1U >= sizeof(addr.sun_path)) { close(fd); return 19; }
        addr.sun_path[0] = '\0';
        memcpy(addr.sun_path + 1, argv[3], nlen);
        int rc = connect(fd, (struct sockaddr *)&addr, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + nlen));
        int saved = errno;
        close(fd);
        return (rc < 0 && (saved == EPERM || saved == EACCES)) ? 0 : 20;
    }
    if (strcmp(mode, "ptrace") == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0) { return 21; }
        return (errno == EPERM || errno == EACCES) ? 0 : 22;
    }
    if (strcmp(mode, "setsid") == 0) {
        if (setsid() >= 0) { return 23; }
        return (errno == EPERM) ? 0 : 24;
    }
    if (strcmp(mode, "no-fork") == 0) {
        pid_t p = fork();
        if (p == 0) { _exit(0); }
        if (p > 0) { return 25; }
        return (errno == EPERM) ? 0 : 26;
    }
    if (strcmp(mode, "fd-leak") == 0 && argc >= 4) {
        int leaked_fd = atoi(argv[3]);
        char buf[8];
        if (read(leaked_fd, buf, sizeof(buf)) >= 0) { return 27; }
        return (errno == EBADF) ? 0 : 28;
    }
    if (strcmp(mode, "env-leak") == 0) {
        if (getenv("AWS_SECRET_ACCESS_KEY") != NULL) { return 29; }
        if (getenv("TJ_ALLOWED_ENV") == NULL) { return 30; }
        return 0;
    }
    if (strcmp(mode, "tiocsti") == 0) {
        char ch = 'x';
#ifdef TIOCSTI
        if (ioctl(0, TIOCSTI, &ch) == 0) { return 31; }
#else
        if (ioctl(0, 0x5412UL, &ch) == 0) { return 31; }
#endif
        return (errno == EPERM || errno == ENOTTY || errno == EBADF) ? 0 : 32;
    }
    if (strcmp(mode, "tiocsti-hi") == 0) {
        char ch = 'x';
        unsigned long hi_cmd = 0x100000000UL | 0x5412UL;
        if (syscall(SYS_ioctl, 0, hi_cmd, &ch) == 0) { return 33; }
        return (errno == EPERM) ? 0 : 34;
    }
    if (strcmp(mode, "socketpair-dgram") == 0) {
        int sv[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0) {
            close(sv[0]); close(sv[1]); return 35;
        }
        return (errno == EPERM) ? 0 : 36;
    }
    if (strcmp(mode, "timeout") == 0) {
        sleep(5U);
        return 0;
    }
    if (strcmp(mode, "output-cap") == 0) {
        char block[1024];
        memset(block, 'A', sizeof(block));
        for (int i = 0; i < 64; ++i) {
            if (fwrite(block, 1U, sizeof(block), stdout) != sizeof(block)) { break; }
        }
        fflush(stdout);
        return 0;
    }
    return 99;
}

static size_t collect_runtime_ro_rules(tj_path_rule_t *rules, size_t max_rules) {
    static const char *const candidates[] = { "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache" };
    size_t count = 0U;
    for (size_t i = 0U; i < sizeof(candidates) / sizeof(candidates[0]) && count < max_rules; ++i) {
        if (access(candidates[i], F_OK) == 0) {
            rules[count++] = (tj_path_rule_t){ .path = candidates[i], .access = TJ_PATH_READ_EXEC };
        }
    }
    return count;
}

static int run_probe(const char *self_exe, const char *mode, const char *arg3, const tj_path_rule_t *extra_rules, size_t extra_count, tj_limits_t limits, tj_result_t *out) {
    tj_path_rule_t rules[16];
    size_t rcount = collect_runtime_ro_rules(rules, 12U);
    for (size_t i = 0U; i < extra_count && rcount < 16U; ++i) {
        rules[rcount++] = extra_rules[i];
    }

    const char *argv_buf[5] = { self_exe, "--child-probe", mode, arg3, NULL };
    size_t argc_val = (arg3 != NULL) ? 4U : 3U;

    tj_policy_t policy;
    tj_policy_init(&policy);
    policy.program = self_exe;
    policy.argv = argv_buf;
    policy.argc = argc_val;
    policy.path_rules = rules;
    policy.path_rule_count = rcount;
    policy.limits = limits;

    const char *allow[] = { "TJ_ALLOWED_ENV" };
    policy.env_allow = allow;
    policy.env_allow_count = 1U;

    tj_run(&policy, out);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--child-probe") == 0) {
        return child_probe_main(argc, argv);
    }

    long abi = syscall(__NR_landlock_create_ruleset, NULL, (size_t)0U, 1U);
    char self_exe[TJ_PATH_MAX_LEN];
    ssize_t elen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (elen <= 0) { fprintf(stderr, "readlink /proc/self/exe failed\n"); return 1; }
    self_exe[(size_t)elen] = '\0';

    if (abi < 1) {
        tj_policy_t policy;
        tj_policy_init(&policy);
        const char *argv_fail[2] = { self_exe, NULL };
        policy.program = self_exe;
        policy.argv = argv_fail;
        policy.argc = 1U;
        tj_result_t res;
        tj_status_t st = tj_run(&policy, &res);
        tj_result_free(&res);
        if (st != TJ_ERR_UNSUPPORTED_OS) { fprintf(stderr, "expected fail-closed when Landlock unavailable\n"); return 1; }
        return 0;
    }

    char tmpl[] = "/tmp/tj_linux_test_XXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    if (tmp_dir == NULL) { return 1; }

    char ro_dir[TJ_PATH_MAX_LEN + 128U];
    char secret_file[TJ_PATH_MAX_LEN * 2U];
    snprintf(ro_dir, sizeof(ro_dir), "%s/ro", tmp_dir);
    snprintf(secret_file, sizeof(secret_file), "%s/secret.txt", tmp_dir);

    int rc = 1;
    if (mkdir(ro_dir, 0700) != 0) { goto cleanup; }
    FILE *sfp = fopen(secret_file, "wb");
    if (sfp == NULL) { goto cleanup; }
    fputs("TOP_SECRET", sfp);
    fclose(sfp);

    setenv("AWS_SECRET_ACCESS_KEY", "leak_value_123", 1);
    setenv("TJ_ALLOWED_ENV", "safe_value_456", 1);

    tj_limits_t def_lim = { 0 };
    tj_result_t res;

    run_probe(self_exe, "ok", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0 || res.stdout_data == NULL || strstr(res.stdout_data, "probe_ok") == NULL) {
        fprintf(stderr, "ok probe failed: %s\n", res.error.message);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "read-forbidden", secret_file, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "read-forbidden probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_path_rule_t ro_rule = { .path = ro_dir, .access = TJ_PATH_READ_EXEC };
    char ro_target[TJ_PATH_MAX_LEN * 2U];
    snprintf(ro_target, sizeof(ro_target), "%s/x.txt", ro_dir);
    run_probe(self_exe, "write-ro", ro_target, &ro_rule, 1U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "write-ro probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "net-inet", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "net-inet probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "socketpair", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "socketpair probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    int srv_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv_sock >= 0) {
        char sock_name[64];
        snprintf(sock_name, sizeof(sock_name), "tj_abs_probe_%ld", (long)getpid());
        struct sockaddr_un saddr;
        memset(&saddr, 0, sizeof(saddr));
        saddr.sun_family = AF_UNIX;
        saddr.sun_path[0] = '\0';
        size_t slen = strlen(sock_name);
        memcpy(saddr.sun_path + 1, sock_name, slen);
        if (bind(srv_sock, (struct sockaddr *)&saddr, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + slen)) == 0 && listen(srv_sock, 1) == 0) {
            run_probe(self_exe, "abstract-unix", sock_name, NULL, 0U, def_lim, &res);
            if (res.status != TJ_OK || res.exit_code != 0) {
                fprintf(stderr, "abstract-unix probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
                tj_result_free(&res); close(srv_sock); goto cleanup;
            }
            tj_result_free(&res);
        }
        close(srv_sock);
    }

    run_probe(self_exe, "ptrace", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "ptrace probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "setsid", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "setsid probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "no-fork", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "no-fork probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "tiocsti", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "tiocsti probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "tiocsti-hi", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "tiocsti-hi probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    {
        tj_path_rule_t rules[16];
        size_t rcount = collect_runtime_ro_rules(rules, 12U);
        const char *argv_dg[4] = { self_exe, "--child-probe", "socketpair-dgram", NULL };
        tj_policy_t dgram_pol;
        tj_policy_init(&dgram_pol);
        dgram_pol.program = self_exe;
        dgram_pol.argv = argv_dg;
        dgram_pol.argc = 3U;
        dgram_pol.path_rules = rules;
        dgram_pol.path_rule_count = rcount;
        dgram_pol.ipc_mode = TJ_IPC_UNIX_SOCKETPAIR_ONLY;
        tj_run(&dgram_pol, &res);
        if (res.status != TJ_OK || res.exit_code != 0) {
            fprintf(stderr, "socketpair-dgram probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
            tj_result_free(&res); goto cleanup;
        }
        tj_result_free(&res);
    }

    run_probe(self_exe, "env-leak", NULL, NULL, 0U, def_lim, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "env-leak probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    int leaked_fd = open(secret_file, O_RDONLY);
    if (leaked_fd >= 0) {
        char fd_str[32];
        snprintf(fd_str, sizeof(fd_str), "%d", leaked_fd);
        run_probe(self_exe, "fd-leak", fd_str, NULL, 0U, def_lim, &res);
        close(leaked_fd);
        if (res.status != TJ_OK || res.exit_code != 0) {
            fprintf(stderr, "fd-leak probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
            tj_result_free(&res); goto cleanup;
        }
        tj_result_free(&res);
    }

    tj_limits_t timeout_lim = { .wall_seconds = 1U };
    run_probe(self_exe, "timeout", NULL, NULL, 0U, timeout_lim, &res);
    if (res.status != TJ_ERR_TIMEOUT || !res.timed_out) {
        fprintf(stderr, "timeout probe failed: status=%d\n", (int)res.status);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_limits_t out_lim = { .max_output_bytes = 1024U };
    run_probe(self_exe, "output-cap", NULL, NULL, 0U, out_lim, &res);
    if (res.status != TJ_ERR_RESOURCE_LIMIT || res.stdout_len > 1024U) {
        fprintf(stderr, "output-cap probe failed: status=%d len=%zu\n", (int)res.status, res.stdout_len);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    if (abi < 10) {
        tj_policy_t udp_pol;
        tj_policy_init(&udp_pol);
        const char *argv_u[2] = { self_exe, NULL };
        uint16_t uports[1] = { 53U };
        udp_pol.program = self_exe;
        udp_pol.argv = argv_u;
        udp_pol.argc = 1U;
        udp_pol.net_mode = TJ_NET_ALLOW_PORTS;
        udp_pol.udp_ports = uports;
        udp_pol.udp_port_count = 1U;
        if (tj_run(&udp_pol, &res) != TJ_ERR_UNSUPPORTED_OS) {
            fprintf(stderr, "expected fail-closed for UDP ports on ABI < 10\n");
            tj_result_free(&res); goto cleanup;
        }
        tj_result_free(&res);
    }

    rc = 0;

cleanup:
    unlink(secret_file);
    rmdir(ro_dir);
    rmdir(tmp_dir);
    return rc;
}
