#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tj_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static int test_error_and_zero(void) {
    tj_error_t err;
    tj_status_t st = tj_error_set(&err, TJ_ERR_PATH_INVALID, 2, "bad path: %s", "test");
    if (st != TJ_ERR_PATH_INVALID || err.status != TJ_ERR_PATH_INVALID || err.os_error != 2) { return 1; }
    if (strcmp(err.message, "bad path: test") != 0) { return 1; }
    tj_error_clear(&err);
    if (err.status != TJ_OK || err.os_error != 0 || err.message[0] != '\0') { return 1; }

    char *secret = (char *)malloc(16U);
    if (secret == NULL) { return 1; }
    memcpy(secret, "SECRET_TOKEN_99", 16U);
    tj_secure_zero(secret, 16U);
    for (size_t i = 0U; i < 16U; ++i) {
        if (secret[i] != '\0') { free(secret); return 1; }
    }
    free(secret);
    return 0;
}

static int test_lexical_and_beneath(void) {
    tj_error_t err;
    char out[TJ_PATH_MAX_LEN];

#ifdef _WIN32
    if (tj_path_normalize_lexical("C:\\work\\..\\..\\etc\\passwd", TJ_PATH_FLAG_ALLOW_TRAVERSAL, out, sizeof(out), &err) == TJ_OK) { return 1; }
    if (tj_path_normalize_lexical("C:\\work\\..\\safe\\file.txt", TJ_PATH_FLAG_NONE, out, sizeof(out), &err) == TJ_OK) { return 1; }
    if (tj_path_normalize_lexical("C:\\work\\..\\safe\\file.txt", TJ_PATH_FLAG_ALLOW_TRAVERSAL, out, sizeof(out), &err) != TJ_OK) { return 1; }
    if (strcmp(out, "C:\\safe\\file.txt") != 0) { return 1; }
    if (tj_path_normalize_lexical("C:\\work\\secret.txt:stream", TJ_PATH_FLAG_NONE, out, sizeof(out), &err) == TJ_OK) { return 1; }
    if (tj_path_normalize_lexical("C:\\work\\CON.txt", TJ_PATH_FLAG_NONE, out, sizeof(out), &err) == TJ_OK) { return 1; }
    if (tj_path_normalize_lexical("\\\\server\\share\\file", TJ_PATH_FLAG_NONE, out, sizeof(out), &err) == TJ_OK) { return 1; }

    bool beneath = true;
    if (tj_path_is_beneath("C:\\work\\app", "C:\\work\\app_evil\\x", &beneath, &err) != TJ_OK || beneath) { return 1; }
    if (tj_path_is_beneath("C:\\work\\app", "C:\\Work\\App\\sub", &beneath, &err) != TJ_OK || !beneath) { return 1; }
#else
    if (tj_path_normalize_lexical("/work/../../etc/passwd", TJ_PATH_FLAG_ALLOW_TRAVERSAL, out, sizeof(out), &err) == TJ_OK) { return 1; }
    if (tj_path_normalize_lexical("/work/../safe/file.txt", TJ_PATH_FLAG_NONE, out, sizeof(out), &err) == TJ_OK) { return 1; }
    if (tj_path_normalize_lexical("/work/../safe/file.txt", TJ_PATH_FLAG_ALLOW_TRAVERSAL, out, sizeof(out), &err) != TJ_OK) { return 1; }
    if (strcmp(out, "/safe/file.txt") != 0) { return 1; }

    bool beneath = true;
    if (tj_path_is_beneath("/tmp/app", "/tmp/app_evil/x", &beneath, &err) != TJ_OK || beneath) { return 1; }
    if (tj_path_is_beneath("/tmp/app", "/tmp/app/sub", &beneath, &err) != TJ_OK || !beneath) { return 1; }
#endif
    return 0;
}

static int test_symlink_and_confined_fs(void) {
#ifndef _WIN32
    char tmpl[] = "/tmp/tj_core_test_XXXXXX";
    char *tmp_root = mkdtemp(tmpl);
    if (tmp_root == NULL) { return 1; }

    char sub_dir[TJ_PATH_MAX_LEN + 128U];
    char real_file[TJ_PATH_MAX_LEN * 2U];
    char link_file[TJ_PATH_MAX_LEN * 2U];
    snprintf(sub_dir, sizeof(sub_dir), "%s/sub", tmp_root);
    snprintf(real_file, sizeof(real_file), "%s/sub/data.txt", tmp_root);
    snprintf(link_file, sizeof(link_file), "%s/evil_link", tmp_root);

    int rc = 1;
    if (mkdir(sub_dir, 0700) != 0) { goto cleanup; }
    FILE *fp = fopen(real_file, "wb");
    if (fp == NULL) { goto cleanup; }
    fputs("ok", fp);
    fclose(fp);
    if (symlink("/etc/hosts", link_file) != 0) { goto cleanup; }

    tj_error_t err;
    char canon_root[TJ_PATH_MAX_LEN];
    if (tj_path_canonicalize(tmp_root, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR, canon_root, sizeof(canon_root), &err) != TJ_OK) {
        goto cleanup;
    }

    char joined[TJ_PATH_MAX_LEN];
    if (tj_path_join_confined(canon_root, "sub/data.txt", TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_FILE, joined, sizeof(joined), &err) != TJ_OK) {
        goto cleanup;
    }
    if (tj_path_join_confined(canon_root, "sub/future_file.txt", TJ_PATH_FLAG_NONE, joined, sizeof(joined), &err) != TJ_OK) {
        goto cleanup;
    }
    if (tj_path_join_confined(canon_root, "evil_link", TJ_PATH_FLAG_MUST_EXIST, joined, sizeof(joined), &err) == TJ_OK) {
        goto cleanup;
    }
    if (tj_path_canonicalize(link_file, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_NO_SYMLINKS, joined, sizeof(joined), &err) == TJ_OK) {
        goto cleanup;
    }
    if (tj_path_join_confined(canon_root, "../etc/passwd", TJ_PATH_FLAG_NONE, joined, sizeof(joined), &err) == TJ_OK) {
        goto cleanup;
    }
    char dangling_link[TJ_PATH_MAX_LEN * 2U];
    snprintf(dangling_link, sizeof(dangling_link), "%s/dangling", tmp_root);
    if (symlink("/nonexistent/target_12345", dangling_link) == 0) {
        if (tj_path_canonicalize(dangling_link, TJ_PATH_FLAG_NONE, joined, sizeof(joined), &err) == TJ_OK) {
            unlink(dangling_link);
            goto cleanup;
        }
        unlink(dangling_link);
    }
    rc = 0;

cleanup:
    unlink(link_file);
    unlink(real_file);
    rmdir(sub_dir);
    rmdir(tmp_root);
    return rc;
#else
    char tmp_base[TJ_PATH_MAX_LEN];
    DWORD tlen = GetTempPathA(TJ_PATH_MAX_LEN, tmp_base);
    if (tlen == 0U || tlen >= TJ_PATH_MAX_LEN) { return 1; }
    char root_dir[TJ_PATH_MAX_LEN + 64U];
    snprintf(root_dir, sizeof(root_dir), "%stj_core_win_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    if (_mkdir(root_dir) != 0) { return 1; }

    char sub_dir[TJ_PATH_MAX_LEN + 128U];
    char target_dir[TJ_PATH_MAX_LEN + 128U];
    char real_file[TJ_PATH_MAX_LEN * 2U];
    char junc_dir[TJ_PATH_MAX_LEN * 2U];
    snprintf(sub_dir, sizeof(sub_dir), "%s\\sub", root_dir);
    snprintf(target_dir, sizeof(target_dir), "%s\\target", root_dir);
    snprintf(real_file, sizeof(real_file), "%s\\sub\\data.txt", root_dir);
    snprintf(junc_dir, sizeof(junc_dir), "%s\\evil_junc", root_dir);

    int rc = 1;
    if (_mkdir(sub_dir) != 0 || _mkdir(target_dir) != 0 || _mkdir(junc_dir) != 0) { goto win_cleanup; }
    FILE *fp = fopen(real_file, "wb");
    if (fp == NULL) { goto win_cleanup; }
    fputs("ok", fp);
    fclose(fp);

    tj_error_t err;
    char canon_root[TJ_PATH_MAX_LEN];
    if (tj_path_canonicalize(root_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR, canon_root, sizeof(canon_root), &err) != TJ_OK) {
        goto win_cleanup;
    }
    char joined[TJ_PATH_MAX_LEN];
    if (tj_path_join_confined(canon_root, "sub\\data.txt", TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_FILE, joined, sizeof(joined), &err) != TJ_OK) {
        goto win_cleanup;
    }
    if (tj_path_join_confined(canon_root, "sub\\future.txt", TJ_PATH_FLAG_NONE, joined, sizeof(joined), &err) != TJ_OK) {
        goto win_cleanup;
    }
    if (tj_path_join_confined(canon_root, "..\\secret.txt", TJ_PATH_FLAG_NONE, joined, sizeof(joined), &err) == TJ_OK) {
        goto win_cleanup;
    }
    if (tj_path_join_confined(canon_root, "sub\\data.txt:ads", TJ_PATH_FLAG_NONE, joined, sizeof(joined), &err) == TJ_OK) {
        goto win_cleanup;
    }

    wchar_t wjunc[TJ_PATH_MAX_LEN];
    wchar_t wtarget[TJ_PATH_MAX_LEN];
    if (MultiByteToWideChar(CP_UTF8, 0, junc_dir, -1, wjunc, TJ_PATH_MAX_LEN) > 0 &&
        MultiByteToWideChar(CP_UTF8, 0, target_dir, -1, wtarget, TJ_PATH_MAX_LEN) > 0) {
        wchar_t nt_target[TJ_PATH_MAX_LEN * 2U];
        int nt_chars = swprintf(nt_target, TJ_PATH_MAX_LEN * 2U, L"\\??\\%ls", wtarget);
        if (nt_chars > 0) {
            HANDLE jh = CreateFileW(wjunc, GENERIC_WRITE, 0U, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            if (jh != INVALID_HANDLE_VALUE) {
                size_t sub_bytes = (size_t)nt_chars * sizeof(wchar_t);
                size_t buf_bytes = 16U + sub_bytes + sizeof(wchar_t) * 2U;
                unsigned char *rbuf = (unsigned char *)calloc(1U, buf_bytes);
                if (rbuf != NULL) {
                    DWORD rep_tag = IO_REPARSE_TAG_MOUNT_POINT;
                    WORD data_len = (WORD)(8U + sub_bytes + 4U);
                    WORD sub_len_w = (WORD)sub_bytes;
                    WORD print_off_w = (WORD)(sub_bytes + 2U);
                    memcpy(rbuf, &rep_tag, 4U);
                    memcpy(rbuf + 4U, &data_len, 2U);
                    memcpy(rbuf + 10U, &sub_len_w, 2U);
                    memcpy(rbuf + 12U, &print_off_w, 2U);
                    memcpy(rbuf + 16U, nt_target, sub_bytes);
                    DWORD returned = 0U;
                    if (DeviceIoControl(jh, FSCTL_SET_REPARSE_POINT, rbuf, (DWORD)buf_bytes, NULL, 0U, &returned, NULL)) {
                        CloseHandle(jh);
                        jh = INVALID_HANDLE_VALUE;
                        if (tj_path_join_confined(canon_root, "evil_junc", TJ_PATH_FLAG_MUST_EXIST, joined, sizeof(joined), &err) == TJ_OK) {
                            free(rbuf);
                            goto win_cleanup;
                        }
                        if (tj_path_canonicalize(junc_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_NO_SYMLINKS, joined, sizeof(joined), &err) == TJ_OK) {
                            free(rbuf);
                            goto win_cleanup;
                        }
                    }
                    free(rbuf);
                }
                if (jh != INVALID_HANDLE_VALUE) { CloseHandle(jh); }
            }
        }
    }
    rc = 0;

win_cleanup:
    RemoveDirectoryA(junc_dir);
    DeleteFileA(real_file);
    RemoveDirectoryA(target_dir);
    RemoveDirectoryA(sub_dir);
    RemoveDirectoryA(root_dir);
    return rc;
#endif
}

static int test_clean_env(void) {
    tj_policy_t policy;
    tj_policy_init(&policy);

    const char *host_env[] = {
#ifdef _WIN32
        "PATH=.;C:\\Tools;relative_dir;C:\\Windows\\System32",
        "SYSTEMROOT=C:\\Windows",
#else
        "PATH=.:/usr/local/bin:relbin:/usr/bin",
        "TERM=xterm-256color",
#endif
        "AWS_SECRET_ACCESS_KEY=supersecret",
        "GITHUB_TOKEN=ghp_secret",
        "SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
        "LD_PRELOAD=/tmp/evil.so",
        "SAFE_ALLOWED=hello_world",
        NULL
    };

    const char *allow[] = { "SAFE_ALLOWED" };
    const char *set_vars[] = { "HOME=/tmp/isolated_home", "SAFE_ALLOWED=overridden" };
    policy.env_allow = allow;
    policy.env_allow_count = 1U;
    policy.env_set = set_vars;
    policy.env_set_count = 2U;

    tj_env_t env;
    tj_error_t err;
    if (tj_env_build(&policy, host_env, &env, &err) != TJ_OK) { return 1; }

    if (tj_env_get(&env, "AWS_SECRET_ACCESS_KEY") != NULL) { tj_env_free(&env); return 1; }
    if (tj_env_get(&env, "GITHUB_TOKEN") != NULL) { tj_env_free(&env); return 1; }
    if (tj_env_get(&env, "SSH_AUTH_SOCK") != NULL) { tj_env_free(&env); return 1; }
    if (tj_env_get(&env, "LD_PRELOAD") != NULL) { tj_env_free(&env); return 1; }

    const char *home_val = tj_env_get(&env, "HOME");
    const char *safe_val = tj_env_get(&env, "SAFE_ALLOWED");
    const char *path_val = tj_env_get(&env, "PATH");
    if (home_val == NULL || strcmp(home_val, "/tmp/isolated_home") != 0) { tj_env_free(&env); return 1; }
    if (safe_val == NULL || strcmp(safe_val, "overridden") != 0) { tj_env_free(&env); return 1; }
#ifdef _WIN32
    if (path_val == NULL || strcmp(path_val, "C:\\Tools;C:\\Windows\\System32") != 0) { tj_env_free(&env); return 1; }
#else
    if (path_val == NULL || strcmp(path_val, "/usr/local/bin:/usr/bin") != 0) { tj_env_free(&env); return 1; }
#endif

    tj_env_free(&env);

    const char *bad_allow[] = { "LD_PRELOAD" };
    policy.env_allow = bad_allow;
    policy.env_allow_count = 1U;
    if (tj_env_build(&policy, host_env, &env, &err) == TJ_OK) { tj_env_free(&env); return 1; }

    const char *bad_glibc[] = { "GLIBC_TUNABLES" };
    policy.env_allow = bad_glibc;
    policy.env_allow_count = 1U;
    if (tj_env_build(&policy, host_env, &env, &err) == TJ_OK) { tj_env_free(&env); return 1; }

    char fallback_path[128];
    if (tj_env_sanitize_path_value(".:relpath:/usr/../tmp", fallback_path, sizeof(fallback_path), &err) != TJ_OK) { return 1; }
    if (fallback_path[0] == '\0' || strstr(fallback_path, "relpath") != NULL || strstr(fallback_path, "..") != NULL) { return 1; }

    return 0;
}

int main(void) {
    if (test_error_and_zero() != 0) { fprintf(stderr, "test_error_and_zero failed\n"); return 1; }
    if (test_lexical_and_beneath() != 0) { fprintf(stderr, "test_lexical_and_beneath failed\n"); return 1; }
    if (test_symlink_and_confined_fs() != 0) { fprintf(stderr, "test_symlink_and_confined_fs failed\n"); return 1; }
    if (test_clean_env() != 0) { fprintf(stderr, "test_clean_env failed\n"); return 1; }
    return 0;
}
