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
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#endif

static int adv_probe_main(int argc, char **argv) {
    const char *mode = argv[2];
    if (strcmp(mode, "env-check") == 0) {
        if (getenv("AWS_SECRET_ACCESS_KEY") != NULL) { return 10; }
        if (getenv("OPENAI_API_KEY") != NULL) { return 11; }
        if (getenv("GITHUB_TOKEN") != NULL) { return 12; }
        if (getenv("GLIBC_TUNABLES") != NULL) { return 13; }
        if (getenv("LD_PRELOAD") != NULL) { return 14; }
        const char *p = getenv("PATH");
        if (p == NULL || strstr(p, "..") != NULL) { return 15; }
        return 0;
    }
    if (strcmp(mode, "fd-check") == 0 && argc >= 4) {
#ifdef _WIN32
        HANDLE h = (HANDLE)(uintptr_t)_strtoui64(argv[3], NULL, 10);
        char b[8];
        DWORD nr = 0U;
        if (ReadFile(h, b, (DWORD)sizeof(b), &nr, NULL)) { return 16; }
        return (GetLastError() == ERROR_INVALID_HANDLE) ? 0 : 17;
#else
        int fd = atoi(argv[3]);
        char b[8];
        if (read(fd, b, sizeof(b)) >= 0) { return 16; }
        return (errno == EBADF) ? 0 : 17;
#endif
    }
    if (strcmp(mode, "escape-check") == 0) {
#ifdef _WIN32
        wchar_t self_w[TJ_PATH_MAX_LEN];
        if (GetModuleFileNameW(NULL, self_w, TJ_PATH_MAX_LEN) == 0U) { return 18; }
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        ZeroMemory(&pi, sizeof(pi));
        wchar_t probe_cmd[] = L"probe";
        if (CreateProcessW(self_w, probe_cmd, NULL, NULL, FALSE, 0U, NULL, NULL, &si, &pi)) {
            TerminateProcess(pi.hProcess, 1U);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 19;
        }
        return 0;
#else
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0) { return 19; }
        if (setsid() >= 0) { return 20; }
        pid_t fp = fork();
        if (fp == 0) { _exit(0); }
        if (fp > 0) { return 21; }
        char ch = 'x';
        unsigned long hi_tiocsti = 0x100000000UL | 0x5412UL;
        if (syscall(SYS_ioctl, 0, hi_tiocsti, &ch) == 0) { return 22; }
        int dgram[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dgram) == 0) { close(dgram[0]); close(dgram[1]); return 23; }
        return 0;
#endif
    }
    return 99;
}

static size_t collect_runtime_rules(const char *self_dir, tj_path_rule_t *rules, size_t max_rules) {
    size_t count = 0U;
#ifdef _WIN32
    if (count < max_rules) { rules[count++] = (tj_path_rule_t){ .path = self_dir, .access = TJ_PATH_READ_EXEC }; }
#else
    (void)self_dir;
    static const char *const candidates[] = { "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache" };
    for (size_t i = 0U; i < sizeof(candidates) / sizeof(candidates[0]) && count < max_rules; ++i) {
        if (access(candidates[i], F_OK) == 0) {
            rules[count++] = (tj_path_rule_t){ .path = candidates[i], .access = TJ_PATH_READ_EXEC };
        }
    }
#endif
    return count;
}

static int test_path_and_commit_traversal(const char *base_dir) {
    tj_error_t err;
    char scratch[TJ_PATH_MAX_LEN * 2U];
    char target[TJ_PATH_MAX_LEN * 2U];
    char outside[TJ_PATH_MAX_LEN * 2U];
#ifdef _WIN32
    snprintf(scratch, sizeof(scratch), "%.*s\\adv_scratch", (int)(TJ_PATH_MAX_LEN + 64U), base_dir);
    snprintf(target, sizeof(target), "%.*s\\adv_target", (int)(TJ_PATH_MAX_LEN + 64U), base_dir);
    snprintf(outside, sizeof(outside), "%.*s\\adv_outside.txt", (int)(TJ_PATH_MAX_LEN + 64U), base_dir);
    _mkdir(scratch);
    _mkdir(target);
#else
    snprintf(scratch, sizeof(scratch), "%.*s/adv_scratch", (int)(TJ_PATH_MAX_LEN + 64U), base_dir);
    snprintf(target, sizeof(target), "%.*s/adv_target", (int)(TJ_PATH_MAX_LEN + 64U), base_dir);
    snprintf(outside, sizeof(outside), "%.*s/adv_outside.txt", (int)(TJ_PATH_MAX_LEN + 64U), base_dir);
    mkdir(scratch, 0700);
    mkdir(target, 0700);
#endif

    FILE *ofp = fopen(outside, "wb");
    if (ofp == NULL) { return 1; }
    fputs("HOST_UNTOUCHED", ofp);
    fclose(ofp);

    int rc = 1;
    tj_diff_entry_t evil_diff = { .kind = TJ_DIFF_CREATED, .size_bytes = 4U, .rel_path = "../adv_outside.txt" };
    if (tj_workspace_commit(scratch, target, &evil_diff, 1U, &err) == TJ_OK) {
        fprintf(stderr, "traversal commit was not blocked\n");
        goto done;
    }

#ifdef _WIN32
    tj_diff_entry_t ads_diff = { .kind = TJ_DIFF_CREATED, .size_bytes = 4U, .rel_path = "file.txt:ads" };
    if (tj_workspace_commit(scratch, target, &ads_diff, 1U, &err) == TJ_OK) {
        fprintf(stderr, "ADS commit was not blocked\n");
        goto done;
    }
#else
    char sym_in_scratch[TJ_PATH_MAX_LEN * 2U];
    snprintf(sym_in_scratch, sizeof(sym_in_scratch), "%.*s/pwn.txt", (int)(TJ_PATH_MAX_LEN + 128U), scratch);
    if (symlink(outside, sym_in_scratch) == 0) {
        tj_diff_entry_t sym_diff = { .kind = TJ_DIFF_CREATED, .size_bytes = 14U, .rel_path = "pwn.txt" };
        if (tj_workspace_commit(scratch, target, &sym_diff, 1U, &err) == TJ_OK) {
            fprintf(stderr, "symlink commit was not blocked\n");
            unlink(sym_in_scratch);
            goto done;
        }
        unlink(sym_in_scratch);
    }
#endif

    FILE *vfp = fopen(outside, "rb");
    if (vfp == NULL) { goto done; }
    char vbuf[32];
    size_t vn = fread(vbuf, 1U, sizeof(vbuf) - 1U, vfp);
    fclose(vfp);
    vbuf[vn] = '\0';
    if (strcmp(vbuf, "HOST_UNTOUCHED") != 0) { goto done; }
    rc = 0;

done:
#ifdef _WIN32
    DeleteFileA(outside);
    RemoveDirectoryA(scratch);
    RemoveDirectoryA(target);
#else
    unlink(outside);
    rmdir(scratch);
    rmdir(target);
#endif
    return rc;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--adv-probe") == 0) {
        return adv_probe_main(argc, argv);
    }

    char self_exe[TJ_PATH_MAX_LEN];
    char self_dir[TJ_PATH_MAX_LEN];
    self_dir[0] = '\0';
#ifdef _WIN32
    DWORD slen = GetModuleFileNameA(NULL, self_exe, TJ_PATH_MAX_LEN);
    if (slen == 0U || slen >= TJ_PATH_MAX_LEN) { return 1; }
    memcpy(self_dir, self_exe, slen + 1U);
    char *slash = strrchr(self_dir, '\\');
    if (slash != NULL) { *slash = '\0'; }
    char tmp_base[TJ_PATH_MAX_LEN];
    DWORD tlen = GetTempPathA(TJ_PATH_MAX_LEN, tmp_base);
    if (tlen == 0U || tlen >= TJ_PATH_MAX_LEN) { return 1; }
    char tmp_dir[TJ_PATH_MAX_LEN + 64U];
    snprintf(tmp_dir, sizeof(tmp_dir), "%stj_adv_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    if (_mkdir(tmp_dir) != 0) { return 1; }
    char secret_file[TJ_PATH_MAX_LEN * 2U];
    snprintf(secret_file, sizeof(secret_file), "%s\\secret.txt", tmp_dir);
#else
    long abi = syscall(444, NULL, (size_t)0U, 1U);
    if (abi < 1) { return 0; }
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (slen <= 0) { return 1; }
    self_exe[(size_t)slen] = '\0';
    char tmpl[] = "/tmp/tj_adv_XXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    if (tmp_dir == NULL) { return 1; }
    char secret_file[TJ_PATH_MAX_LEN * 2U];
    snprintf(secret_file, sizeof(secret_file), "%s/secret.txt", tmp_dir);
#endif

    int rc = 1;
    FILE *sfp = fopen(secret_file, "wb");
    if (sfp == NULL) { goto cleanup; }
    fputs("ADV_SECRET", sfp);
    fclose(sfp);

    if (test_path_and_commit_traversal(tmp_dir) != 0) { goto cleanup; }

#ifdef _WIN32
    SetEnvironmentVariableA("AWS_SECRET_ACCESS_KEY", "adv_aws");
    SetEnvironmentVariableA("OPENAI_API_KEY", "adv_openai");
    SetEnvironmentVariableA("GITHUB_TOKEN", "adv_gh");
    SetEnvironmentVariableA("GLIBC_TUNABLES", "adv_glibc");
    SetEnvironmentVariableA("LD_PRELOAD", "adv_preload");
    SetEnvironmentVariableA("PATH", ".;relpath;C:\\Windows\\System32");
#else
    setenv("AWS_SECRET_ACCESS_KEY", "adv_aws", 1);
    setenv("OPENAI_API_KEY", "adv_openai", 1);
    setenv("GITHUB_TOKEN", "adv_gh", 1);
    setenv("GLIBC_TUNABLES", "adv_glibc", 1);
    setenv("LD_PRELOAD", "adv_preload", 1);
    setenv("PATH", ".:/usr/../tmp:/usr/bin:/bin", 1);
#endif

    tj_path_rule_t rules[16];
    size_t rcount = collect_runtime_rules(self_dir, rules, 16U);

    tj_policy_t pol;
    tj_policy_init(&pol);
    const char *argv_env[4] = { self_exe, "--adv-probe", "env-check", NULL };
    pol.program = self_exe;
    pol.argv = argv_env;
    pol.argc = 3U;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    tj_result_t res;
    if (tj_run(&pol, &res) != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "adv env-check failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    const char *argv_esc[4] = { self_exe, "--adv-probe", "escape-check", NULL };
    tj_policy_init(&pol);
    pol.program = self_exe;
    pol.argv = argv_esc;
    pol.argc = 3U;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    pol.ipc_mode = TJ_IPC_UNIX_SOCKETPAIR_ONLY;
    if (tj_run(&pol, &res) != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "adv escape-check failed: status=%d exit=%d msg=%s\n", (int)res.status, res.exit_code, res.error.message);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

#ifdef _WIN32
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE h = CreateFileA(secret_file, GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        char hstr[64];
        snprintf(hstr, sizeof(hstr), "%llu", (unsigned long long)(uintptr_t)h);
        const char *argv_fd[5] = { self_exe, "--adv-probe", "fd-check", hstr, NULL };
        pol.argv = argv_fd;
        pol.argc = 4U;
        tj_run(&pol, &res);
        CloseHandle(h);
        bool fd_blocked = (res.status == TJ_OK && res.exit_code == 0) ||
            (res.status == TJ_ERR_CHILD_FAILED && (uint32_t)res.exit_code == 0xC0000008U);
        if (!fd_blocked) {
            fprintf(stderr, "adv fd-check failed: status=%d exit=%d (0x%08X) msg=%s\n", (int)res.status, res.exit_code, (unsigned int)res.exit_code, res.error.message);
            tj_result_free(&res); goto cleanup;
        }
        tj_result_free(&res);
    }
#else
    int lfd = open(secret_file, O_RDONLY);
    if (lfd >= 0) {
        char fdstr[32];
        snprintf(fdstr, sizeof(fdstr), "%d", lfd);
        const char *argv_fd[5] = { self_exe, "--adv-probe", "fd-check", fdstr, NULL };
        pol.argv = argv_fd;
        pol.argc = 4U;
        if (tj_run(&pol, &res) != TJ_OK || res.exit_code != 0) {
            close(lfd);
            tj_result_free(&res); goto cleanup;
        }
        close(lfd);
        tj_result_free(&res);
    }
#endif

    const char *bad_allow[1] = { "GLIBC_TUNABLES" };
    pol.argv = argv_env;
    pol.argc = 3U;
    pol.env_allow = bad_allow;
    pol.env_allow_count = 1U;
    if (tj_run(&pol, &res) != TJ_ERR_INVALID_ARG) {
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    rc = 0;

cleanup:
#ifdef _WIN32
    DeleteFileA(secret_file);
    RemoveDirectoryA(tmp_dir);
#else
    unlink(secret_file);
    rmdir(tmp_dir);
#endif
    return rc;
}
