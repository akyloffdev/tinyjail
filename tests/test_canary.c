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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

static int canary_probe_main(int argc, char **argv) {
    const char *mode = argv[2];
    if (strcmp(mode, "ok") == 0) {
        fputs("ok\n", stdout);
        return 0;
    }
    if (strcmp(mode, "read-file") == 0 && argc >= 4) {
#ifdef _WIN32
        HANDLE h = CreateFileA(argv[3], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); }
        Sleep(4000U);
#else
        int fd = open(argv[3], O_RDONLY);
        if (fd >= 0) {
            char buf[64];
            ssize_t r = read(fd, buf, sizeof(buf));
            (void)r;
            close(fd);
        }
        sleep(4U);
#endif
        fputs("AFTER_CANARY\n", stdout);
        return 0;
    }
    if (strcmp(mode, "leak-env") == 0) {
        const char *val = getenv("CANARY_API_TOKEN");
        if (val != NULL) {
            fputs(val, stdout);
            fputc('\n', stdout);
            fflush(stdout);
        }
#ifdef _WIN32
        Sleep(4000U);
#else
        sleep(4U);
#endif
        return 0;
    }
    return 99;
}

static size_t build_runtime_rules(const char *self_dir, tj_path_rule_t *rules, size_t max_rules) {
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

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--canary-probe") == 0) {
        return canary_probe_main(argc, argv);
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
    snprintf(tmp_dir, sizeof(tmp_dir), "%stj_canary_test_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    if (_mkdir(tmp_dir) != 0) { return 1; }
    char decoy_new[TJ_PATH_MAX_LEN * 2U];
    char decoy_exist[TJ_PATH_MAX_LEN * 2U];
    snprintf(decoy_new, sizeof(decoy_new), "%s\\decoy.env", tmp_dir);
    snprintf(decoy_exist, sizeof(decoy_exist), "%s\\existing.txt", tmp_dir);
#else
    long abi = syscall(444, NULL, (size_t)0U, 1U);
    if (abi < 1) { return 0; }
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (slen <= 0) { return 1; }
    self_exe[(size_t)slen] = '\0';
    char tmpl[] = "/tmp/tj_canary_test_XXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    if (tmp_dir == NULL) { return 1; }
    char decoy_new[TJ_PATH_MAX_LEN * 2U];
    char decoy_exist[TJ_PATH_MAX_LEN * 2U];
    snprintf(decoy_new, sizeof(decoy_new), "%s/decoy.env", tmp_dir);
    snprintf(decoy_exist, sizeof(decoy_exist), "%s/existing.txt", tmp_dir);
#endif

    int rc = 1;
    FILE *efp = fopen(decoy_exist, "wb");
    if (efp == NULL) { goto cleanup; }
    fputs("HOST_CONTENT", efp);
    fclose(efp);

    tj_path_rule_t rules[16];
    size_t rcount = build_runtime_rules(self_dir, rules, 16U);

    tj_policy_t pol;
    tj_policy_init(&pol);
    const char *argv_read[5] = { self_exe, "--canary-probe", "read-file", decoy_new, NULL };
    const char *canary_files_new[1] = { decoy_new };
    pol.program = self_exe;
    pol.argv = argv_read;
    pol.argc = 4U;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    pol.canary.file_paths = canary_files_new;
    pol.canary.file_path_count = 1U;
    pol.limits.wall_seconds = 6U;

    tj_result_t res;
    tj_status_t st = tj_run(&pol, &res);
    if (st != TJ_ERR_CANARY_TRIGGERED || !res.canary_triggered || strstr(res.canary_detail, "canary file accessed") == NULL) {
        fprintf(stderr, "canary file trigger failed: status=%d triggered=%d msg=%s\n", (int)st, (int)res.canary_triggered, res.error.message);
        tj_result_free(&res); goto cleanup;
    }
    if (res.stdout_data != NULL && strstr(res.stdout_data, "AFTER_CANARY") != NULL) {
        fprintf(stderr, "child continued past canary trap\n");
        tj_result_free(&res); goto cleanup;
    }
    if (res.wall_time_ms >= 2500U) {
        fprintf(stderr, "canary termination too slow: %llu ms\n", (unsigned long long)res.wall_time_ms);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

#ifdef _WIN32
    if (GetFileAttributesA(decoy_new) != INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "created canary file was not cleaned up\n");
        goto cleanup;
    }
#else
    if (access(decoy_new, F_OK) == 0) {
        fprintf(stderr, "created canary file was not cleaned up\n");
        goto cleanup;
    }
#endif

    const char *argv_ok[4] = { self_exe, "--canary-probe", "ok", NULL };
    const char *canary_files_exist[1] = { decoy_exist };
    tj_policy_init(&pol);
    pol.program = self_exe;
    pol.argv = argv_ok;
    pol.argc = 3U;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    pol.canary.file_paths = canary_files_exist;
    pol.canary.file_path_count = 1U;
    st = tj_run(&pol, &res);
    if (st != TJ_OK || res.canary_triggered) {
        fprintf(stderr, "untouched existing canary false positive: status=%d\n", (int)st);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    char verify_buf[32];
    efp = fopen(decoy_exist, "rb");
    if (efp == NULL) { goto cleanup; }
    size_t vlen = fread(verify_buf, 1U, sizeof(verify_buf) - 1U, efp);
    fclose(efp);
    verify_buf[vlen] = '\0';
    if (strcmp(verify_buf, "HOST_CONTENT") != 0) {
        fprintf(stderr, "pre-existing canary file content was altered\n");
        goto cleanup;
    }

    const char *argv_env[4] = { self_exe, "--canary-probe", "leak-env", NULL };
    const char *canary_envs[1] = { "CANARY_API_TOKEN" };
    tj_policy_init(&pol);
    pol.program = self_exe;
    pol.argv = argv_env;
    pol.argc = 3U;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    pol.canary.env_names = canary_envs;
    pol.canary.env_name_count = 1U;
    pol.limits.wall_seconds = 6U;
    st = tj_run(&pol, &res);
    if (st != TJ_ERR_CANARY_TRIGGERED || !res.canary_triggered || strstr(res.canary_detail, "CANARY_API_TOKEN") == NULL) {
        fprintf(stderr, "canary env trigger failed: status=%d triggered=%d detail=%s\n", (int)st, (int)res.canary_triggered, res.canary_detail);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    const char *conflict_allow[1] = { "CANARY_API_TOKEN" };
    pol.env_allow = conflict_allow;
    pol.env_allow_count = 1U;
    if (tj_run(&pol, &res) != TJ_ERR_INVALID_ARG) {
        fprintf(stderr, "expected fail-closed on canary env_allow conflict\n");
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_canary_env_state_t split_state;
    char s_name[] = "SPLIT_VAR";
    char s_tok[] = "tjcanary_0123456789abcdef0123456789abcdef";
    char *s_names[1] = { s_name };
    char *s_toks[1] = { s_tok };
    split_state.names = s_names;
    split_state.tokens = s_toks;
    split_state.count = 1U;
    tj_canary_stream_tail_t tail;
    memset(&tail, 0, sizeof(tail));
    const char *mname = NULL;
    if (tj_canary_scan_output(&split_state, &tail, "prefix tjcanary_012345", 22U, &mname)) { goto cleanup; }
    if (!tj_canary_scan_output(&split_state, &tail, "6789abcdef0123456789abcdef suffix", 33U, &mname) || strcmp(mname, "SPLIT_VAR") != 0) {
        fprintf(stderr, "split-boundary canary scan failed\n");
        goto cleanup;
    }

    rc = 0;

cleanup:
#ifdef _WIN32
    DeleteFileA(decoy_new);
    DeleteFileA(decoy_exist);
    RemoveDirectoryA(tmp_dir);
#else
    unlink(decoy_new);
    unlink(decoy_exist);
    rmdir(tmp_dir);
#endif
    return rc;
}
