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
#include <direct.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

static int ws_probe_main(void) {
    FILE *fp1 = fopen("created.txt", "wb");
    if (fp1 == NULL) { return 10; }
    fputs("new_content", fp1);
    fclose(fp1);

    FILE *fp2 = fopen("existing.txt", "wb");
    if (fp2 == NULL) { return 11; }
    fputs("modified_content", fp2);
    fclose(fp2);

    if (remove("todelete.txt") != 0) { return 12; }

#ifdef _WIN32
    if (_mkdir("sub_new") != 0) { return 13; }
    FILE *fp3 = fopen("sub_new\\nested.txt", "wb");
#else
    if (mkdir("sub_new", 0700) != 0) { return 13; }
    FILE *fp3 = fopen("sub_new/nested.txt", "wb");
#endif
    if (fp3 == NULL) { return 14; }
    fputs("nested_content", fp3);
    fclose(fp3);
    return 0;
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

static int read_text_file(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return -1; }
    size_t n = fread(buf, 1U, cap - 1U, fp);
    fclose(fp);
    buf[n] = '\0';
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--ws-probe") == 0) {
        return ws_probe_main();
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
    char host_dir[TJ_PATH_MAX_LEN + 64U];
    snprintf(host_dir, sizeof(host_dir), "%stj_ws_test_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    if (_mkdir(host_dir) != 0) { return 1; }
    char f_exist[TJ_PATH_MAX_LEN * 2U];
    char f_del[TJ_PATH_MAX_LEN * 2U];
    char f_created[TJ_PATH_MAX_LEN * 2U];
    char f_sub[TJ_PATH_MAX_LEN + 128U];
    char f_nested[TJ_PATH_MAX_LEN * 2U];
    snprintf(f_exist, sizeof(f_exist), "%s\\existing.txt", host_dir);
    snprintf(f_del, sizeof(f_del), "%s\\todelete.txt", host_dir);
    snprintf(f_created, sizeof(f_created), "%s\\created.txt", host_dir);
    snprintf(f_sub, sizeof(f_sub), "%s\\sub_new", host_dir);
    snprintf(f_nested, sizeof(f_nested), "%s\\sub_new\\nested.txt", host_dir);
#else
    long abi = syscall(444, NULL, (size_t)0U, 1U);
    if (abi < 1) { return 0; }
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (slen <= 0) { return 1; }
    self_exe[(size_t)slen] = '\0';
    char tmpl[] = "/tmp/tj_ws_test_XXXXXX";
    char *host_dir = mkdtemp(tmpl);
    if (host_dir == NULL) { return 1; }
    char f_exist[TJ_PATH_MAX_LEN * 2U];
    char f_del[TJ_PATH_MAX_LEN * 2U];
    char f_created[TJ_PATH_MAX_LEN * 2U];
    char f_sub[TJ_PATH_MAX_LEN + 128U];
    char f_nested[TJ_PATH_MAX_LEN * 2U];
    snprintf(f_exist, sizeof(f_exist), "%s/existing.txt", host_dir);
    snprintf(f_del, sizeof(f_del), "%s/todelete.txt", host_dir);
    snprintf(f_created, sizeof(f_created), "%s/created.txt", host_dir);
    snprintf(f_sub, sizeof(f_sub), "%s/sub_new", host_dir);
    snprintf(f_nested, sizeof(f_nested), "%s/sub_new/nested.txt", host_dir);
#endif

    int rc = 1;
    FILE *fp = fopen(f_exist, "wb");
    if (fp == NULL) { goto cleanup; }
    fputs("original_content", fp);
    fclose(fp);
    fp = fopen(f_del, "wb");
    if (fp == NULL) { goto cleanup; }
    fputs("will_be_deleted", fp);
    fclose(fp);

    tj_path_rule_t rules[16];
    size_t rcount = build_runtime_rules(self_dir, rules, 16U);

    const char *argv_ws[3] = { self_exe, "--ws-probe", NULL };
    tj_policy_t pol;
    tj_policy_init(&pol);
    pol.program = self_exe;
    pol.argv = argv_ws;
    pol.argc = 2U;
    pol.working_dir = host_dir;
    pol.path_rules = rules;
    pol.path_rule_count = rcount;
    pol.workspace_mode = TJ_WORKSPACE_EPHEMERAL;

    tj_result_t res;
    if (tj_run(&pol, &res) != TJ_OK) {
        fprintf(stderr, "workspace run failed: %s\n", res.error.message);
        tj_result_free(&res); goto cleanup;
    }

    char check_buf[64];
    if (read_text_file(f_exist, check_buf, sizeof(check_buf)) != 0 || strcmp(check_buf, "original_content") != 0) {
        fprintf(stderr, "host existing.txt was modified before commit\n");
        tj_workspace_discard(res.workspace_scratch_dir, &res.error);
        tj_result_free(&res); goto cleanup;
    }
    if (read_text_file(f_created, check_buf, sizeof(check_buf)) == 0) {
        fprintf(stderr, "host created.txt appeared before commit\n");
        tj_workspace_discard(res.workspace_scratch_dir, &res.error);
        tj_result_free(&res); goto cleanup;
    }

    bool saw_created = false, saw_modified = false, saw_deleted = false, saw_nested = false;
    for (size_t i = 0U; i < res.diff_entry_count; ++i) {
        if (res.diff_entries[i].kind == TJ_DIFF_CREATED && strcmp(res.diff_entries[i].rel_path, "created.txt") == 0) { saw_created = true; }
        if (res.diff_entries[i].kind == TJ_DIFF_MODIFIED && strcmp(res.diff_entries[i].rel_path, "existing.txt") == 0) { saw_modified = true; }
        if (res.diff_entries[i].kind == TJ_DIFF_DELETED && strcmp(res.diff_entries[i].rel_path, "todelete.txt") == 0) { saw_deleted = true; }
#ifdef _WIN32
        if (res.diff_entries[i].kind == TJ_DIFF_CREATED && strcmp(res.diff_entries[i].rel_path, "sub_new\\nested.txt") == 0) { saw_nested = true; }
#else
        if (res.diff_entries[i].kind == TJ_DIFF_CREATED && strcmp(res.diff_entries[i].rel_path, "sub_new/nested.txt") == 0) { saw_nested = true; }
#endif
    }
    if (!saw_created || !saw_modified || !saw_deleted || !saw_nested || res.workspace_scratch_dir[0] == '\0') {
        fprintf(stderr, "diff summary mismatch: c=%d m=%d d=%d\n", (int)saw_created, (int)saw_modified, (int)saw_deleted);
        tj_workspace_discard(res.workspace_scratch_dir, &res.error);
        tj_result_free(&res); goto cleanup;
    }

    tj_error_t cerr;
    if (tj_workspace_commit(res.workspace_scratch_dir, host_dir, res.diff_entries, res.diff_entry_count, &cerr) != TJ_OK) {
        fprintf(stderr, "commit failed: %s\n", cerr.message);
        tj_workspace_discard(res.workspace_scratch_dir, &cerr);
        tj_result_free(&res); goto cleanup;
    }
    tj_workspace_discard(res.workspace_scratch_dir, &cerr);
    tj_result_free(&res);

    if (read_text_file(f_created, check_buf, sizeof(check_buf)) != 0 || strcmp(check_buf, "new_content") != 0) {
        fprintf(stderr, "committed created.txt content mismatch\n");
        goto cleanup;
    }
    if (read_text_file(f_exist, check_buf, sizeof(check_buf)) != 0 || strcmp(check_buf, "modified_content") != 0) {
        fprintf(stderr, "committed existing.txt content mismatch\n");
        goto cleanup;
    }
    if (read_text_file(f_del, check_buf, sizeof(check_buf)) == 0) {
        fprintf(stderr, "deleted file still exists after commit\n");
        goto cleanup;
    }
    if (read_text_file(f_nested, check_buf, sizeof(check_buf)) != 0 || strcmp(check_buf, "nested_content") != 0) {
        fprintf(stderr, "committed nested.txt content mismatch\n");
        goto cleanup;
    }
    rc = 0;

cleanup:
#ifdef _WIN32
    DeleteFileA(f_nested);
    RemoveDirectoryA(f_sub);
    DeleteFileA(f_created);
    DeleteFileA(f_exist);
    DeleteFileA(f_del);
    RemoveDirectoryA(host_dir);
#else
    unlink(f_nested);
    rmdir(f_sub);
    unlink(f_created);
    unlink(f_exist);
    unlink(f_del);
    rmdir(host_dir);
#endif
    return rc;
}
