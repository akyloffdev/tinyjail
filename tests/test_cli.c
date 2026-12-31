#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#endif

#include "tj_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifndef TINYJAIL_CLI_PATH
#error "TINYJAIL_CLI_PATH must be defined"
#endif

static int cli_probe_main(int argc, char **argv) {
    const char *mode = argv[2];
    if (strcmp(mode, "ok") == 0) {
        fputs("cli_probe_ok\n", stdout);
        fflush(stdout);
        return 0;
    }
    if (strcmp(mode, "exit42") == 0) {
        return 42;
    }
    if (strcmp(mode, "sleep") == 0) {
#ifdef _WIN32
        Sleep(5000U);
#else
        sleep(5U);
#endif
        return 0;
    }
    if (strcmp(mode, "check-help") == 0) {
        if (argc >= 4 && strcmp(argv[3], "--help") == 0) {
            fputs("got_child_help\n", stdout);
            return 0;
        }
        return 11;
    }
    return 99;
}

static int exec_host_cli(const char *const *argv_list, int *out_exit, char *out_buf, size_t out_cap) {
#ifdef _WIN32
    size_t total = 1U;
    for (size_t i = 0U; argv_list[i] != NULL; ++i) { total += strlen(argv_list[i]) * 2U + 4U; }
    char *cmd = (char *)calloc(total, 1U);
    if (cmd == NULL) { return 1; }
    size_t pos = 0U;
    for (size_t i = 0U; argv_list[i] != NULL; ++i) {
        if (i > 0U) { cmd[pos++] = ' '; }
        pos += (size_t)snprintf(cmd + pos, total - pos, "\"%s\"", argv_list[i]);
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0U)) { free(cmd); return 1; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0U);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    ZeroMemory(&pi, sizeof(pi));

    BOOL ok = CreateProcessA(argv_list[0], cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    free(cmd);
    if (!ok) { CloseHandle(rd); return 1; }

    size_t len = 0U;
    for (;;) {
        char tmp[1024];
        DWORD nr = 0U;
        if (!ReadFile(rd, tmp, (DWORD)sizeof(tmp), &nr, NULL) || nr == 0U) { break; }
        size_t copy = (len + (size_t)nr < out_cap) ? (size_t)nr : (out_cap - 1U - len);
        if (copy > 0U) { memcpy(out_buf + len, tmp, copy); len += copy; }
    }
    out_buf[len] = '\0';
    CloseHandle(rd);

    WaitForSingleObject(pi.hProcess, 15000U);
    DWORD code = 1U;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    *out_exit = (int)code;
    return 0;
#else
    int pfd[2] = { -1, -1 };
    if (pipe(pfd) != 0) { return 1; }
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return 1; }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        execv(argv_list[0], (char *const *)argv_list);
        _exit(127);
    }
    close(pfd[1]);
    size_t len = 0U;
    for (;;) {
        char tmp[1024];
        ssize_t nr = read(pfd[0], tmp, sizeof(tmp));
        if (nr <= 0) { break; }
        size_t copy = (len + (size_t)nr < out_cap) ? (size_t)nr : (out_cap - 1U - len);
        if (copy > 0U) { memcpy(out_buf + len, tmp, copy); len += copy; }
    }
    out_buf[len] = '\0';
    close(pfd[0]);
    int wst = 0;
    if (waitpid(pid, &wst, 0) < 0) { return 1; }
    *out_exit = WIFEXITED(wst) ? WEXITSTATUS(wst) : 1;
    return 0;
#endif
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--cli-probe") == 0) {
        return cli_probe_main(argc, argv);
    }

    char self_exe[TJ_PATH_MAX_LEN];
#ifdef _WIN32
    DWORD slen = GetModuleFileNameA(NULL, self_exe, TJ_PATH_MAX_LEN);
    if (slen == 0U || slen >= TJ_PATH_MAX_LEN) { return 1; }
    char self_dir[TJ_PATH_MAX_LEN];
    memcpy(self_dir, self_exe, slen + 1U);
    char *slash = strrchr(self_dir, '\\');
    if (slash != NULL) { *slash = '\0'; }
#else
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (slen <= 0) { return 1; }
    self_exe[(size_t)slen] = '\0';
#endif

    char out[8192];
    int code = -1;

    const char *help_argv[] = { TINYJAIL_CLI_PATH, "--help", NULL };
    if (exec_host_cli(help_argv, &code, out, sizeof(out)) != 0 || code != 0 || strstr(out, "Usage:") == NULL) {
        fprintf(stderr, "cli --help failed: code=%d\n", code);
        return 1;
    }

    const char *ver_argv[] = { TINYJAIL_CLI_PATH, "--version", NULL };
    if (exec_host_cli(ver_argv, &code, out, sizeof(out)) != 0 || code != 0 || strstr(out, "tinyjail") == NULL) {
        fprintf(stderr, "cli --version failed: code=%d\n", code);
        return 1;
    }

    const char *bad_flag_argv[] = { TINYJAIL_CLI_PATH, "--unknown-flag-xyz", NULL };
    if (exec_host_cli(bad_flag_argv, &code, out, sizeof(out)) != 0 || code != 2) {
        fprintf(stderr, "cli unknown flag expected 2, got %d\n", code);
        return 1;
    }

    const char *missing_prog_argv[] = { TINYJAIL_CLI_PATH, "--", NULL };
    if (exec_host_cli(missing_prog_argv, &code, out, sizeof(out)) != 0 || code != 2) {
        fprintf(stderr, "cli missing program expected 2, got %d\n", code);
        return 1;
    }

    const char *bad_conflict_argv[] = { TINYJAIL_CLI_PATH, "--net", "none", "--allow-tcp-connect", "443", self_exe, NULL };
    if (exec_host_cli(bad_conflict_argv, &code, out, sizeof(out)) != 0 || code != 2) {
        fprintf(stderr, "cli net conflict expected 2, got %d\n", code);
        return 1;
    }

    const char *run_ok_argv[24];
    size_t n = 0U;
    run_ok_argv[n++] = TINYJAIL_CLI_PATH;
    run_ok_argv[n++] = "--json";
#ifdef _WIN32
    run_ok_argv[n++] = "--rx";
    run_ok_argv[n++] = self_dir;
#else
    if (access("/lib", F_OK) == 0) { run_ok_argv[n++] = "--rx"; run_ok_argv[n++] = "/lib"; }
    if (access("/lib64", F_OK) == 0) { run_ok_argv[n++] = "--rx"; run_ok_argv[n++] = "/lib64"; }
    if (access("/usr/lib", F_OK) == 0) { run_ok_argv[n++] = "--rx"; run_ok_argv[n++] = "/usr/lib"; }
    if (access("/usr/lib64", F_OK) == 0) { run_ok_argv[n++] = "--rx"; run_ok_argv[n++] = "/usr/lib64"; }
    if (access("/etc/ld.so.cache", F_OK) == 0) { run_ok_argv[n++] = "--ro"; run_ok_argv[n++] = "/etc/ld.so.cache"; }
#endif
    run_ok_argv[n++] = "--";
    run_ok_argv[n++] = self_exe;
    run_ok_argv[n++] = "--cli-probe";
    run_ok_argv[n++] = "ok";
    run_ok_argv[n] = NULL;

    if (exec_host_cli(run_ok_argv, &code, out, sizeof(out)) != 0) { return 1; }
    if (code == 125 && strstr(out, "unsupported OS isolation primitive") != NULL) {
        return 0;
    }
    if (code != 0 || strstr(out, "\"status\":\"ok\"") == NULL || strstr(out, "cli_probe_ok") == NULL) {
        fprintf(stderr, "cli json ok failed: code=%d out=%s\n", code, out);
        return 1;
    }

    run_ok_argv[n - 1U] = "exit42";
    if (exec_host_cli(run_ok_argv, &code, out, sizeof(out)) != 0 || code != 42) {
        fprintf(stderr, "cli exit42 propagation failed: code=%d out=%s\n", code, out);
        return 1;
    }

    const char *help_pass_argv[24];
    for (size_t k = 0U; k <= n; ++k) { help_pass_argv[k] = run_ok_argv[k]; }
    help_pass_argv[n - 1U] = "check-help";
    help_pass_argv[n] = "--help";
    help_pass_argv[n + 1U] = NULL;
    if (exec_host_cli(help_pass_argv, &code, out, sizeof(out)) != 0 || code != 0 || strstr(out, "got_child_help") == NULL) {
        fprintf(stderr, "cli child --help forwarding failed: code=%d out=%s\n", code, out);
        return 1;
    }

    const char *timeout_argv[28];
    size_t tn = 0U;
    timeout_argv[tn++] = TINYJAIL_CLI_PATH;
    timeout_argv[tn++] = "--json";
    timeout_argv[tn++] = "--max-wall";
    timeout_argv[tn++] = "1";
    for (size_t k = 2U; k < n - 1U; ++k) { timeout_argv[tn++] = run_ok_argv[k]; }
    timeout_argv[tn++] = "sleep";
    timeout_argv[tn] = NULL;
    if (exec_host_cli(timeout_argv, &code, out, sizeof(out)) != 0 || code != 124 || strstr(out, "\"timed_out\":true") == NULL) {
        fprintf(stderr, "cli timeout failed: code=%d out=%s\n", code, out);
        return 1;
    }

    return 0;
}
