#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "core/audit.h"
#include "core/canary.h"
#include "core/env.h"
#include "core/error.h"
#include "core/path.h"
#include "core/workspace.h"
#include "platform/platform.h"

#include <accctrl.h>
#include <aclapi.h>
#include <limits.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <userenv.h>
#include <wchar.h>
#include <windows.h>
#include <winioctl.h>
#include <wctype.h>

#ifndef PROC_THREAD_ATTRIBUTE_HANDLE_LIST
#define PROC_THREAD_ATTRIBUTE_HANDLE_LIST 0x00020002U
#endif
#ifndef PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY
#define PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY 0x00020007U
#endif
#ifndef PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
#define PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES 0x00020009U
#endif
#ifndef PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY
#define PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY 0x0002000EU
#endif
#ifndef PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY
#define PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY 0x0002000FU
#endif
#ifndef PROCESS_CREATION_CHILD_PROCESS_RESTRICTED
#define PROCESS_CREATION_CHILD_PROCESS_RESTRICTED 0x01U
#endif
#ifndef PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
#define PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT 0x01U
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE
#define PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE 0x00000001ULL
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE
#define PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE 0x00000004ULL
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON 0x0010000000000000ULL
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON 0x0100000000000000ULL
#endif
#ifndef FSCTL_REQUEST_OPLOCK
#define FSCTL_REQUEST_OPLOCK CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 144, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef OPLOCK_LEVEL_CACHE_READ
#define OPLOCK_LEVEL_CACHE_READ 0x00000001U
#endif
#ifndef OPLOCK_LEVEL_CACHE_HANDLE
#define OPLOCK_LEVEL_CACHE_HANDLE 0x00000002U
#endif
#ifndef OPLOCK_LEVEL_CACHE_WRITE
#define OPLOCK_LEVEL_CACHE_WRITE 0x00000004U
#endif
#ifndef REQUEST_OPLOCK_CURRENT_VERSION
#define REQUEST_OPLOCK_CURRENT_VERSION 1U
#endif
#ifndef REQUEST_OPLOCK_INPUT_FLAG_REQUEST
#define REQUEST_OPLOCK_INPUT_FLAG_REQUEST 0x00000001U
#endif
#ifndef SECURITY_APP_PACKAGE_AUTHORITY
#define SECURITY_APP_PACKAGE_AUTHORITY { { 0, 0, 0, 0, 0, 15 } }
#endif
#ifndef SECURITY_APP_PACKAGE_BASE_RID
#define SECURITY_APP_PACKAGE_BASE_RID 0x00000002L
#endif
#ifndef SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE
#define SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE 0x00000001L
#endif
#ifndef SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE
#define SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE 0x00000002L
#endif

typedef struct tj_oplock_in {
    WORD StructureVersion;
    WORD StructureLength;
    DWORD RequestedOplockLevel;
    DWORD Flags;
} tj_oplock_in_t;

typedef struct tj_oplock_out {
    WORD StructureVersion;
    WORD StructureLength;
    DWORD OriginalOplockLevel;
    DWORD NewOplockLevel;
    DWORD Flags;
    DWORD AccessMode;
    WORD ShareMode;
} tj_oplock_out_t;

typedef BOOL(WINAPI *tj_derive_cap_sids_fn)(LPCWSTR, PSID **, DWORD *, PSID **, DWORD *);
typedef HRESULT(WINAPI *tj_get_ac_folder_fn)(PCWSTR, PWSTR *);
typedef void(WINAPI *tj_cotask_free_fn)(LPVOID);

typedef struct tj_acl_record {
    wchar_t *path_w;
} tj_acl_record_t;

typedef struct tj_win32_canary_file {
    char canon_path[TJ_PATH_MAX_LEN];
    wchar_t *path_w;
    HANDLE oplock_handle;
    HANDLE event;
    OVERLAPPED ov;
    tj_oplock_out_t out_buf;
    bool created;
} tj_win32_canary_file_t;

typedef struct tj_pipe_reader_ctx {
    HANDLE pipe_rd;
    HANDLE abort_event;
    CRITICAL_SECTION *out_lock;
    size_t *shared_total_bytes;
    uint64_t max_output_bytes;
    const tj_canary_env_state_t *canary_env;
    tj_canary_stream_tail_t tail;
    char *buf;
    size_t len;
    size_t cap;
    bool limit_hit;
    bool oom_hit;
    bool canary_hit;
    const char *canary_env_name;
} tj_pipe_reader_ctx_t;

static volatile LONG g_profile_seq = 0;

static tj_status_t utf8_to_wide_alloc(const char *utf8, wchar_t **out_w, tj_error_t *err) {
    if (utf8 == NULL || out_w == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null string for UTF-16 conversion");
    }
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (need <= 0) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, (int32_t)GetLastError(), "invalid UTF-8 string");
    }
    wchar_t *buf = (wchar_t *)calloc((size_t)need, sizeof(wchar_t));
    if (buf == NULL) {
        return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating wide string");
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, buf, need) <= 0) {
        DWORD le = GetLastError();
        free(buf);
        return tj_error_set(err, TJ_ERR_INTERNAL, (int32_t)le, "UTF-16 conversion failed");
    }
    *out_w = buf;
    return TJ_OK;
}

static bool ascii_iequals(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) { return false; }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static bool is_guarded_acl_root(const char *canon_path) {
    if (canon_path == NULL || strlen(canon_path) <= 3U) { return true; }
    static const char *const env_roots[] = { "SystemRoot", "USERPROFILE", "ProgramFiles", "ProgramFiles(x86)", "ProgramData" };
    for (size_t i = 0U; i < sizeof(env_roots) / sizeof(env_roots[0]); ++i) {
        char val[TJ_PATH_MAX_LEN];
        DWORD rc = GetEnvironmentVariableA(env_roots[i], val, TJ_PATH_MAX_LEN);
        if (rc > 0U && rc < TJ_PATH_MAX_LEN) {
            char canon_env[TJ_PATH_MAX_LEN];
            tj_error_t ignored;
            if (tj_path_canonicalize(val, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR, canon_env, sizeof(canon_env), &ignored) == TJ_OK) {
                if (ascii_iequals(canon_path, canon_env)) { return true; }
            }
        }
    }
    return false;
}

static bool is_system_rx_covered(const char *canon_path) {
    static const char *const sys_vars[] = { "SystemRoot", "ProgramFiles", "ProgramFiles(x86)" };
    for (size_t i = 0U; i < sizeof(sys_vars) / sizeof(sys_vars[0]); ++i) {
        char val[TJ_PATH_MAX_LEN];
        DWORD rc = GetEnvironmentVariableA(sys_vars[i], val, TJ_PATH_MAX_LEN);
        if (rc > 0U && rc < TJ_PATH_MAX_LEN) {
            char canon_env[TJ_PATH_MAX_LEN];
            tj_error_t ignored;
            if (tj_path_canonicalize(val, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR, canon_env, sizeof(canon_env), &ignored) == TJ_OK) {
                bool beneath = false;
                if (tj_path_is_beneath(canon_env, canon_path, &beneath, &ignored) == TJ_OK && beneath) { return true; }
            }
        }
    }
    return false;
}

static tj_status_t build_win32_cmdline(const char *const *argv, size_t argc, wchar_t **out_cmdline, tj_error_t *err) {
    size_t count = argc;
    if (count == 0U) {
        while (argv[count] != NULL) { ++count; }
    }
    if (count == 0U) { return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "empty argv"); }

    wchar_t **wargs = (wchar_t **)calloc(count, sizeof(wchar_t *));
    if (wargs == NULL) { return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating argv"); }

    size_t max_chars = 1U;
    for (size_t i = 0U; i < count; ++i) {
        if (argv[i] == NULL) {
            for (size_t j = 0U; j < i; ++j) { free(wargs[j]); }
            free(wargs);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null argument in argv");
        }
        tj_status_t st = utf8_to_wide_alloc(argv[i], &wargs[i], err);
        if (st != TJ_OK) {
            for (size_t j = 0U; j < i; ++j) { free(wargs[j]); }
            free(wargs);
            return st;
        }
        max_chars += wcslen(wargs[i]) * 2U + 4U;
    }

    wchar_t *cmd = (wchar_t *)calloc(max_chars, sizeof(wchar_t));
    if (cmd == NULL) {
        for (size_t i = 0U; i < count; ++i) { free(wargs[i]); }
        free(wargs);
        return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory allocating command line");
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < count; ++i) {
        if (i > 0U) { cmd[pos++] = L' '; }
        const wchar_t *arg = wargs[i];
        bool needs_quotes = (arg[0] == L'\0');
        for (size_t k = 0U; arg[k] != L'\0'; ++k) {
            if (arg[k] == L' ' || arg[k] == L'\t' || arg[k] == L'"') { needs_quotes = true; break; }
        }
        if (!needs_quotes) {
            size_t alen = wcslen(arg);
            memcpy(cmd + pos, arg, alen * sizeof(wchar_t));
            pos += alen;
            continue;
        }
        cmd[pos++] = L'"';
        size_t bs_count = 0U;
        for (size_t k = 0U; arg[k] != L'\0'; ++k) {
            if (arg[k] == L'\\') {
                ++bs_count;
            } else if (arg[k] == L'"') {
                for (size_t b = 0U; b < bs_count * 2U + 1U; ++b) { cmd[pos++] = L'\\'; }
                cmd[pos++] = L'"';
                bs_count = 0U;
            } else {
                for (size_t b = 0U; b < bs_count; ++b) { cmd[pos++] = L'\\'; }
                bs_count = 0U;
                cmd[pos++] = arg[k];
            }
        }
        for (size_t b = 0U; b < bs_count * 2U; ++b) { cmd[pos++] = L'\\'; }
        cmd[pos++] = L'"';
    }
    cmd[pos] = L'\0';

    for (size_t i = 0U; i < count; ++i) { free(wargs[i]); }
    free(wargs);
    *out_cmdline = cmd;
    return TJ_OK;
}

static void sweep_stale_appcontainer_profiles(void) {
    HKEY hkey = NULL;
    static const wchar_t *subkey = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings";
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0U, KEY_READ, &hkey) != ERROR_SUCCESS) { return; }

    wchar_t stale_names[32][128];
    size_t stale_count = 0U;
    for (DWORD idx = 0U; stale_count < 32U; ++idx) {
        wchar_t sid_str[128];
        DWORD sid_len = 128U;
        if (RegEnumKeyExW(hkey, idx, sid_str, &sid_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) { break; }
        HKEY skey = NULL;
        if (RegOpenKeyExW(hkey, sid_str, 0U, KEY_READ, &skey) != ERROR_SUCCESS) { continue; }
        wchar_t moniker[128];
        DWORD msize = sizeof(moniker);
        DWORD mtype = 0U;
        if (RegQueryValueExW(skey, L"Moniker", NULL, &mtype, (LPBYTE)moniker, &msize) == ERROR_SUCCESS && mtype == REG_SZ) {
            if (wcsncmp(moniker, L"tinyjail_", 9U) == 0) {
                wchar_t *endp = NULL;
                unsigned long old_pid = wcstoul(moniker + 9, &endp, 10);
                if (old_pid > 0UL && endp != moniker + 9) {
                    HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)old_pid);
                    bool dead = (ph == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
                    if (ph != NULL) {
                        DWORD code = 0U;
                        if (GetExitCodeProcess(ph, &code) && code != STILL_ACTIVE) { dead = true; }
                        CloseHandle(ph);
                    }
                    if (dead) {
                        wcsncpy(stale_names[stale_count], moniker, 127U);
                        stale_names[stale_count][127] = L'\0';
                        ++stale_count;
                    }
                }
            }
        }
        RegCloseKey(skey);
    }
    RegCloseKey(hkey);

    for (size_t i = 0U; i < stale_count; ++i) {
        DeleteAppContainerProfile(stale_names[i]);
    }
}

static bool dacl_grants_appcontainer(PACL dacl, DWORD required_mask, DWORD inheritance, bool strict_lpac) {
    if (dacl == NULL) { return false; }
    ACL_SIZE_INFORMATION acl_info;
    ZeroMemory(&acl_info, sizeof(acl_info));
    if (!GetAclInformation(dacl, &acl_info, (DWORD)sizeof(acl_info), AclSizeInformation)) { return false; }

    SID_IDENTIFIER_AUTHORITY app_pkg_auth = SECURITY_APP_PACKAGE_AUTHORITY;
    PSID restricted_sid = NULL;
    PSID any_sid = NULL;
    if (!AllocateAndInitializeSid(&app_pkg_auth, 2U, (DWORD)SECURITY_APP_PACKAGE_BASE_RID, (DWORD)SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE, 0U, 0U, 0U, 0U, 0U, 0U, &restricted_sid)) {
        return false;
    }
    if (!strict_lpac && !AllocateAndInitializeSid(&app_pkg_auth, 2U, (DWORD)SECURITY_APP_PACKAGE_BASE_RID, (DWORD)SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE, 0U, 0U, 0U, 0U, 0U, 0U, &any_sid)) {
        FreeSid(restricted_sid);
        return false;
    }

    GENERIC_MAPPING file_map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    DWORD self_mask = 0U;
    DWORD oi_mask = 0U;
    DWORD ci_mask = 0U;
    bool denied = false;

    for (DWORD i = 0U; i < acl_info.AceCount; ++i) {
        LPVOID ace_ptr = NULL;
        if (!GetAce(dacl, i, &ace_ptr) || ace_ptr == NULL) { continue; }
        const ACE_HEADER *hdr = (const ACE_HEADER *)ace_ptr;
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE && hdr->AceSize >= sizeof(ACCESS_DENIED_ACE)) {
            ACCESS_DENIED_ACE *dace = (ACCESS_DENIED_ACE *)ace_ptr;
            PSID dsid = (PSID)&dace->SidStart;
            if (IsValidSid(dsid) && (EqualSid(dsid, restricted_sid) || (any_sid != NULL && EqualSid(dsid, any_sid)))) {
                DWORD dmapped = dace->Mask;
                MapGenericMask(&dmapped, &file_map);
                if ((dmapped & required_mask) != 0U) { denied = true; break; }
            }
            continue;
        }
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE || hdr->AceSize < sizeof(ACCESS_ALLOWED_ACE)) { continue; }
        ACCESS_ALLOWED_ACE *aace = (ACCESS_ALLOWED_ACE *)ace_ptr;
        PSID asid = (PSID)&aace->SidStart;
        if (!IsValidSid(asid)) { continue; }
        if (!EqualSid(asid, restricted_sid) && (any_sid == NULL || !EqualSid(asid, any_sid))) { continue; }
        DWORD mapped = aace->Mask;
        MapGenericMask(&mapped, &file_map);
        if ((hdr->AceFlags & INHERIT_ONLY_ACE) == 0U) { self_mask |= mapped; }
        if ((hdr->AceFlags & OBJECT_INHERIT_ACE) != 0U) { oi_mask |= mapped; }
        if ((hdr->AceFlags & CONTAINER_INHERIT_ACE) != 0U) { ci_mask |= mapped; }
    }

    FreeSid(restricted_sid);
    if (any_sid != NULL) { FreeSid(any_sid); }
    if (denied || (self_mask & required_mask) != required_mask) { return false; }
    if ((inheritance & OBJECT_INHERIT_ACE) != 0U && (oi_mask & required_mask) != required_mask) { return false; }
    if ((inheritance & CONTAINER_INHERIT_ACE) != 0U && (ci_mask & required_mask) != required_mask) { return false; }
    return true;
}

static tj_status_t grant_package_acl(wchar_t *path_w, PSID package_sid, DWORD access_mask, DWORD inheritance, bool skip_if_covered, bool strict_lpac, tj_acl_record_t *records, size_t *record_count, size_t max_records, tj_error_t *err) {
    if (*record_count >= max_records) {
        return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, 0, "ACL record table exhausted");
    }
    char path_u8[TJ_PATH_MAX_LEN];
    if (WideCharToMultiByte(CP_UTF8, 0U, path_w, -1, path_u8, (int)sizeof(path_u8), NULL, NULL) <= 0) {
        snprintf(path_u8, sizeof(path_u8), "<path>");
    }
    PACL old_dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD rc = GetNamedSecurityInfoW(path_w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old_dacl, NULL, &sd);
    if (rc != ERROR_SUCCESS) {
        return tj_error_set(err, TJ_ERR_PERMISSION_DENIED, (int32_t)rc, "GetNamedSecurityInfoW failed for %.*s", 160, path_u8);
    }
    if (skip_if_covered && dacl_grants_appcontainer(old_dacl, access_mask, inheritance, strict_lpac)) {
        LocalFree(sd);
        return TJ_OK;
    }

    EXPLICIT_ACCESSW ea;
    ZeroMemory(&ea, sizeof(ea));
    ea.grfAccessPermissions = access_mask;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = inheritance;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = (LPWSTR)package_sid;

    PACL new_dacl = NULL;
    rc = SetEntriesInAclW(1U, &ea, old_dacl, &new_dacl);
    if (rc != ERROR_SUCCESS) {
        LocalFree(sd);
        return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, (int32_t)rc, "SetEntriesInAclW failed");
    }

    rc = SetNamedSecurityInfoW(path_w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, new_dacl, NULL);
    LocalFree(new_dacl);
    LocalFree(sd);
    if (rc != ERROR_SUCCESS) {
        if (rc == ERROR_ACCESS_DENIED) {
            return tj_error_set(err, TJ_ERR_PERMISSION_DENIED, (int32_t)rc, "SetNamedSecurityInfoW access denied for %.*s (path is not owned by the current user or lacks WRITE_DAC permission for non-admin AppContainer ACL scoping)", 96, path_u8);
        }
        return tj_error_set(err, TJ_ERR_PERMISSION_DENIED, (int32_t)rc, "SetNamedSecurityInfoW failed for %.*s", 160, path_u8);
    }

    size_t wlen = wcslen(path_w) + 1U;
    wchar_t *copy = (wchar_t *)malloc(wlen * sizeof(wchar_t));
    if (copy == NULL) {
        return tj_error_set(err, TJ_ERR_OOM, 0, "out of memory recording ACL rollback entry");
    }
    memcpy(copy, path_w, wlen * sizeof(wchar_t));
    records[(*record_count)++].path_w = copy;
    return TJ_OK;
}

static void revoke_all_acl_records(tj_acl_record_t *records, size_t count, PSID package_sid) {
    if (records == NULL) { return; }
    for (size_t idx = count; idx > 0U; --idx) {
        wchar_t *path_w = records[idx - 1U].path_w;
        if (path_w == NULL) { continue; }
        if (package_sid != NULL) {
            PACL old_dacl = NULL;
            PSECURITY_DESCRIPTOR sd = NULL;
            if (GetNamedSecurityInfoW(path_w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old_dacl, NULL, &sd) == ERROR_SUCCESS) {
                EXPLICIT_ACCESSW ea;
                ZeroMemory(&ea, sizeof(ea));
                ea.grfAccessMode = REVOKE_ACCESS;
                ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
                ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                ea.Trustee.ptstrName = (LPWSTR)package_sid;
                PACL new_dacl = NULL;
                if (SetEntriesInAclW(1U, &ea, old_dacl, &new_dacl) == ERROR_SUCCESS) {
                    SetNamedSecurityInfoW(path_w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, new_dacl, NULL);
                    LocalFree(new_dacl);
                }
                LocalFree(sd);
            }
        }
        free(path_w);
        records[idx - 1U].path_w = NULL;
    }
}

static DWORD WINAPI pipe_reader_thread(LPVOID param) {
    tj_pipe_reader_ctx_t *ctx = (tj_pipe_reader_ctx_t *)param;
    char chunk[4096];
    for (;;) {
        DWORD nread = 0U;
        BOOL ok = ReadFile(ctx->pipe_rd, chunk, (DWORD)sizeof(chunk), &nread, NULL);
        if (!ok || nread == 0U) { break; }

        size_t take = (size_t)nread;
        EnterCriticalSection(ctx->out_lock);
        if (ctx->max_output_bytes != TJ_LIMIT_UNSET) {
            size_t used = *ctx->shared_total_bytes;
            if (used >= ctx->max_output_bytes || take > ctx->max_output_bytes - used) {
                take = (used < ctx->max_output_bytes) ? (size_t)(ctx->max_output_bytes - used) : 0U;
                ctx->limit_hit = true;
            }
        }
        *ctx->shared_total_bytes += take;
        LeaveCriticalSection(ctx->out_lock);

        if (take > 0U) {
            if (ctx->len + take + 1U > ctx->cap) {
                size_t new_cap = (ctx->cap == 0U) ? 4096U : ctx->cap * 2U;
                while (new_cap < ctx->len + take + 1U) {
                    if (new_cap > SIZE_MAX / 2U) { ctx->oom_hit = true; SetEvent(ctx->abort_event); return 0U; }
                    new_cap *= 2U;
                }
                char *grown = (char *)realloc(ctx->buf, new_cap);
                if (grown == NULL) { ctx->oom_hit = true; SetEvent(ctx->abort_event); return 0U; }
                ctx->buf = grown;
                ctx->cap = new_cap;
            }
            memcpy(ctx->buf + ctx->len, chunk, take);
            ctx->len += take;
            ctx->buf[ctx->len] = '\0';
        }
        if (take > 0U && ctx->canary_env != NULL && !ctx->canary_hit) {
            const char *matched_name = NULL;
            if (tj_canary_scan_output(ctx->canary_env, &ctx->tail, chunk, take, &matched_name)) {
                ctx->canary_hit = true;
                ctx->canary_env_name = matched_name;
                SetEvent(ctx->abort_event);
                break;
            }
        }
        if (ctx->limit_hit) {
            SetEvent(ctx->abort_event);
            break;
        }
    }
    return 0U;
}

static uint64_t monotonic_ms_win(void) {
    return (uint64_t)GetTickCount64();
}

static void close_handle_safe(HANDLE *h) {
    if (h != NULL && *h != NULL && *h != INVALID_HANDLE_VALUE) {
        CloseHandle(*h);
        *h = NULL;
    }
}

static void cleanup_win32_canary_files(tj_win32_canary_file_t *files, size_t count) {
    for (size_t i = 0U; i < count; ++i) {
        close_handle_safe(&files[i].oplock_handle);
        close_handle_safe(&files[i].event);
        if (files[i].created && files[i].path_w != NULL) {
            DeleteFileW(files[i].path_w);
        }
        free(files[i].path_w);
        files[i].path_w = NULL;
    }
}

static tj_status_t prepare_win32_canary_files(const tj_policy_t *policy, PSID package_sid, tj_acl_record_t *acl_records, size_t *acl_count, size_t acl_max, tj_win32_canary_file_t *files, size_t *out_count, tj_error_t *err) {
    *out_count = 0U;
    if (policy->canary.file_path_count == 0U) { return TJ_OK; }
    if (policy->canary.file_path_count > TJ_CANARY_MAX_FILES || policy->canary.file_paths == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid canary file count");
    }

    for (size_t i = 0U; i < policy->canary.file_path_count; ++i) {
        if (policy->canary.file_paths[i] == NULL) {
            cleanup_win32_canary_files(files, *out_count);
            *out_count = 0U;
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in canary.file_paths");
        }
        tj_status_t cst = tj_path_canonicalize(policy->canary.file_paths[i], TJ_PATH_FLAG_NO_SYMLINKS, files[i].canon_path, sizeof(files[i].canon_path), err);
        if (cst != TJ_OK) { cleanup_win32_canary_files(files, *out_count); *out_count = 0U; return cst; }
        cst = utf8_to_wide_alloc(files[i].canon_path, &files[i].path_w, err);
        if (cst != TJ_OK) { cleanup_win32_canary_files(files, *out_count); *out_count = 0U; return cst; }

        HANDLE wfh = CreateFileW(files[i].path_w, GENERIC_WRITE, 0U, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (wfh != INVALID_HANDLE_VALUE) {
            char tok[TJ_CANARY_TOKEN_LEN + 1U];
            tj_status_t tst = tj_canary_random_token(tok, sizeof(tok), err);
            if (tst != TJ_OK) {
                CloseHandle(wfh);
                DeleteFileW(files[i].path_w);
                cleanup_win32_canary_files(files, *out_count);
                *out_count = 0U;
                free(files[i].path_w);
                return tst;
            }
            char content[128];
            int clen = snprintf(content, sizeof(content), "TINYJAIL_CANARY_SECRET=%s\n", tok);
            tj_secure_zero(tok, sizeof(tok));
            if (clen > 0) {
                DWORD wr = 0U;
                WriteFile(wfh, content, (DWORD)clen, &wr, NULL);
            }
            tj_secure_zero(content, sizeof(content));
            CloseHandle(wfh);
            files[i].created = true;
        } else if (GetLastError() == ERROR_FILE_EXISTS) {
            DWORD attrs = GetFileAttributesW(files[i].path_w);
            if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0U) {
                cleanup_win32_canary_files(files, *out_count);
                *out_count = 0U;
                free(files[i].path_w);
                return tj_error_set(err, TJ_ERR_PATH_INVALID, (int32_t)GetLastError(), "canary path must be a regular non-reparse file");
            }
            files[i].created = false;
        } else {
            DWORD le = GetLastError();
            cleanup_win32_canary_files(files, *out_count);
            *out_count = 0U;
            free(files[i].path_w);
            return tj_error_set(err, TJ_ERR_IO, (int32_t)le, "failed creating canary file");
        }

        tj_status_t ast = grant_package_acl(files[i].path_w, package_sid, FILE_GENERIC_READ, NO_INHERITANCE, false, true, acl_records, acl_count, acl_max, err);
        if (ast != TJ_OK) {
            if (files[i].created) { DeleteFileW(files[i].path_w); }
            cleanup_win32_canary_files(files, *out_count);
            *out_count = 0U;
            free(files[i].path_w);
            return ast;
        }

        HANDLE oh = CreateFileW(files[i].path_w, FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (oh == INVALID_HANDLE_VALUE) {
            DWORD le = GetLastError();
            if (files[i].created) { DeleteFileW(files[i].path_w); }
            cleanup_win32_canary_files(files, *out_count);
            *out_count = 0U;
            free(files[i].path_w);
            return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, (int32_t)le, "failed opening canary file for oplock");
        }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev == NULL) {
            DWORD le = GetLastError();
            CloseHandle(oh);
            if (files[i].created) { DeleteFileW(files[i].path_w); }
            cleanup_win32_canary_files(files, *out_count);
            *out_count = 0U;
            free(files[i].path_w);
            return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, (int32_t)le, "CreateEventW failed for canary oplock");
        }
        files[i].oplock_handle = oh;
        files[i].event = ev;
        ZeroMemory(&files[i].ov, sizeof(files[i].ov));
        files[i].ov.hEvent = ev;

        tj_oplock_in_t in_req;
        ZeroMemory(&in_req, sizeof(in_req));
        in_req.StructureVersion = REQUEST_OPLOCK_CURRENT_VERSION;
        in_req.StructureLength = (WORD)sizeof(in_req);
        in_req.RequestedOplockLevel = OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_WRITE | OPLOCK_LEVEL_CACHE_HANDLE;
        in_req.Flags = REQUEST_OPLOCK_INPUT_FLAG_REQUEST;
        ZeroMemory(&files[i].out_buf, sizeof(files[i].out_buf));
        files[i].out_buf.StructureVersion = REQUEST_OPLOCK_CURRENT_VERSION;
        files[i].out_buf.StructureLength = (WORD)sizeof(files[i].out_buf);

        DWORD bret = 0U;
        BOOL iok = DeviceIoControl(oh, FSCTL_REQUEST_OPLOCK, &in_req, (DWORD)sizeof(in_req), &files[i].out_buf, (DWORD)sizeof(files[i].out_buf), &bret, &files[i].ov);
        DWORD io_err = GetLastError();
        if (iok || io_err != ERROR_IO_PENDING) {
            *out_count = i + 1U;
            cleanup_win32_canary_files(files, *out_count);
            *out_count = 0U;
            return tj_error_set(err, TJ_ERR_UNSUPPORTED_OS, (int32_t)io_err, "filesystem does not support oplock canary traps (os_error=%lu)", (unsigned long)io_err);
        }
        *out_count = i + 1U;
    }
    return TJ_OK;
}

tj_status_t tj_run(const tj_policy_t *raw_policy, tj_result_t *result) {
    if (raw_policy == NULL || result == NULL) { return TJ_ERR_INVALID_ARG; }
    tj_result_init(result);
    if (raw_policy->program == NULL || raw_policy->program[0] == '\0' || raw_policy->argv == NULL || raw_policy->argv[0] == NULL) {
        result->status = tj_error_set(&result->error, TJ_ERR_INVALID_ARG, 0, "program and argv[0] are required");
        return result->status;
    }
    if (raw_policy->net_mode == TJ_NET_ALLOW_PORTS) {
        result->status = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, 0, "Windows AppContainer does not support per-port filtering without a WFP driver or proxy");
        return result->status;
    }
    if (raw_policy->limits.fsize_bytes != TJ_LIMIT_UNSET) {
        result->status = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, 0, "Windows Job Objects do not support per-file size limits (fsize_bytes)");
        return result->status;
    }
    if (raw_policy->limits.max_fds != TJ_LIMIT_UNSET) {
        result->status = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, 0, "Windows does not support hard OS open-handle limits (max_fds)");
        return result->status;
    }
    if (raw_policy->tty_mode == TJ_TTY_DIRECT_NO_TIOCSTI) {
        result->status = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, 0, "Windows does not support safe direct TTY passthrough without console input injection risk");
        return result->status;
    }
    if (raw_policy->audit_mode == TJ_AUDIT_TRACE) {
        result->status = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, 0, "unprivileged blocked-access tracing is unsupported on Windows without admin SACL/ETW or a kernel minifilter driver");
        return result->status;
    }

    tj_workspace_ctx_t ws_ctx;
    tj_policy_t eff_policy;
    tj_path_rule_t ws_rules[256];
    tj_status_t st = tj_workspace_prepare(raw_policy, &ws_ctx, &eff_policy, ws_rules, 256U, &result->error);
    if (st != TJ_OK) { result->status = st; return st; }
    const tj_policy_t *policy = &eff_policy;

    char canon_program[TJ_PATH_MAX_LEN];
    st = tj_path_canonicalize(policy->program, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_FILE | TJ_PATH_FLAG_NO_SYMLINKS, canon_program, sizeof(canon_program), &result->error);
    if (st != TJ_OK) { tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }

    char canon_workdir[TJ_PATH_MAX_LEN];
    canon_workdir[0] = '\0';
    if (policy->working_dir != NULL && policy->working_dir[0] != '\0') {
        st = tj_path_canonicalize(policy->working_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, canon_workdir, sizeof(canon_workdir), &result->error);
        if (st != TJ_OK) { tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }
    }

    sweep_stale_appcontainer_profiles();

    tj_env_t clean_env;
    ZeroMemory(&clean_env, sizeof(clean_env));
    tj_canary_env_state_t canary_env;
    ZeroMemory(&canary_env, sizeof(canary_env));
    wchar_t *env_block = NULL;
    size_t env_wchars = 0U;

    wchar_t *prog_w = NULL;
    wchar_t *cmdline_w = NULL;
    wchar_t *workdir_w = NULL;
    PSID package_sid = NULL;
    PSID *cap_sids = NULL;
    DWORD cap_sid_count = 0U;
    PSID *cap_grp_sids = NULL;
    DWORD cap_grp_count = 0U;
    SID_AND_ATTRIBUTES cap_attrs[2];
    DWORD cap_attr_count = 0U;
    wchar_t container_name[64];
    bool profile_created = false;
    tj_acl_record_t *acl_records = NULL;
    size_t acl_record_count = 0U;
    size_t acl_max_records = policy->path_rule_count + policy->canary.file_path_count + 2U;
    tj_win32_canary_file_t canary_files[TJ_CANARY_MAX_FILES];
    ZeroMemory(canary_files, sizeof(canary_files));
    size_t canary_file_count = 0U;
    HANDLE job = NULL;
    HANDLE stdin_rd = NULL, stdin_wr = NULL;
    HANDLE stdout_rd = NULL, stdout_wr = NULL;
    HANDLE stderr_rd = NULL, stderr_wr = NULL;
    HANDLE abort_event = NULL;
    HANDLE out_thread = NULL, err_thread = NULL;
    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    bool attr_init = false;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    CRITICAL_SECTION out_lock;
    bool cs_init = false;

    st = utf8_to_wide_alloc(canon_program, &prog_w, &result->error);
    if (st != TJ_OK) { goto cleanup; }
    st = build_win32_cmdline(policy->argv, policy->argc, &cmdline_w, &result->error);
    if (st != TJ_OK) { goto cleanup; }
    if (canon_workdir[0] != '\0') {
        st = utf8_to_wide_alloc(canon_workdir, &workdir_w, &result->error);
        if (st != TJ_OK) { goto cleanup; }
    }

    if (policy->net_mode == TJ_NET_FULL) {
        HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
        if (kbase == NULL) { kbase = LoadLibraryW(L"kernelbase.dll"); }
        FARPROC proc = (kbase != NULL) ? GetProcAddress(kbase, "DeriveCapabilitySidsFromName") : NULL;
        if (proc == NULL) {
            st = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, (int32_t)GetLastError(), "DeriveCapabilitySidsFromName unavailable on this Windows version");
            goto cleanup;
        }
        tj_derive_cap_sids_fn derive_fn = NULL;
        memcpy(&derive_fn, &proc, sizeof(derive_fn));
        if (!derive_fn(L"internetClient", &cap_grp_sids, &cap_grp_count, &cap_sids, &cap_sid_count) || cap_sid_count == 0U) {
            st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "DeriveCapabilitySidsFromName failed");
            goto cleanup;
        }
        cap_attrs[cap_attr_count].Sid = cap_sids[0];
        cap_attrs[cap_attr_count].Attributes = SE_GROUP_ENABLED;
        ++cap_attr_count;
    }

    LONG seq = InterlockedIncrement(&g_profile_seq);
    swprintf(container_name, 64U, L"tinyjail_%lu_%ld", (unsigned long)GetCurrentProcessId(), (long)seq);
    HRESULT hr = CreateAppContainerProfile(container_name, L"tinyjail", L"tinyjail isolated sandbox", (cap_attr_count > 0U) ? cap_attrs : NULL, cap_attr_count, &package_sid);
    if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
        DeleteAppContainerProfile(container_name);
        hr = CreateAppContainerProfile(container_name, L"tinyjail", L"tinyjail isolated sandbox", (cap_attr_count > 0U) ? cap_attrs : NULL, cap_attr_count, &package_sid);
    }
    if (FAILED(hr) || package_sid == NULL) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)hr, "CreateAppContainerProfile failed");
        goto cleanup;
    }
    profile_created = true;

    st = tj_env_build(policy, NULL, &clean_env, &result->error);
    if (st != TJ_OK) { goto cleanup; }
    if (tj_env_get(&clean_env, "SYSTEMDRIVE") == NULL) {
        char sys_drive[32];
        DWORD sd_len = GetEnvironmentVariableA("SystemDrive", sys_drive, (DWORD)sizeof(sys_drive));
        if (sd_len > 0U && sd_len < (DWORD)sizeof(sys_drive)) {
            st = tj_env_set_entry(&clean_env, "SYSTEMDRIVE", sys_drive, &result->error);
            if (st != TJ_OK) { tj_env_free(&clean_env); goto cleanup; }
        }
    }
    LPWSTR ac_sid_str = NULL;
    if (ConvertSidToStringSidW(package_sid, &ac_sid_str)) {
        HMODULE uenv_mod = GetModuleHandleW(L"userenv.dll");
        HMODULE ole_mod = LoadLibraryW(L"ole32.dll");
        FARPROC ac_proc = (uenv_mod != NULL) ? GetProcAddress(uenv_mod, "GetAppContainerFolderPath") : NULL;
        FARPROC free_proc = (ole_mod != NULL) ? GetProcAddress(ole_mod, "CoTaskMemFree") : NULL;
        if (ac_proc != NULL && free_proc != NULL) {
            tj_get_ac_folder_fn ac_fn = NULL;
            tj_cotask_free_fn free_fn = NULL;
            memcpy(&ac_fn, &ac_proc, sizeof(ac_fn));
            memcpy(&free_fn, &free_proc, sizeof(free_fn));
            PWSTR ac_folder_w = NULL;
            if (SUCCEEDED(ac_fn(ac_sid_str, &ac_folder_w)) && ac_folder_w != NULL) {
                char ac_folder_u8[TJ_PATH_MAX_LEN];
                int cv = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ac_folder_w, -1, ac_folder_u8, (int)sizeof(ac_folder_u8), NULL, NULL);
                if (cv > 0) {
                    char ac_tmp_u8[TJ_PATH_MAX_LEN + 16U];
                    snprintf(ac_tmp_u8, sizeof(ac_tmp_u8), "%s\\Temp", ac_folder_u8);
                    wchar_t ac_tmp_w[TJ_PATH_MAX_LEN + 16U];
                    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, ac_tmp_u8, -1, ac_tmp_w, (int)(TJ_PATH_MAX_LEN + 16U)) > 0) {
                        CreateDirectoryW(ac_tmp_w, NULL);
                    }
                    static const char *const prof_keys[] = { "USERPROFILE", "LOCALAPPDATA", "APPDATA" };
                    for (size_t pk = 0U; pk < sizeof(prof_keys) / sizeof(prof_keys[0]); ++pk) {
                        if (tj_env_get(&clean_env, prof_keys[pk]) == NULL) {
                            tj_env_set_entry(&clean_env, prof_keys[pk], ac_folder_u8, &result->error);
                        }
                    }
                    if (tj_env_get(&clean_env, "TEMP") == NULL) { tj_env_set_entry(&clean_env, "TEMP", ac_tmp_u8, &result->error); }
                    if (tj_env_get(&clean_env, "TMP") == NULL) { tj_env_set_entry(&clean_env, "TMP", ac_tmp_u8, &result->error); }
                }
                free_fn(ac_folder_w);
            }
        }
        if (ole_mod != NULL) { FreeLibrary(ole_mod); }
        LocalFree(ac_sid_str);
    }
    st = tj_canary_prepare_env(policy, &clean_env, &canary_env, &result->error);
    if (st != TJ_OK) { tj_env_free(&clean_env); goto cleanup; }
    st = tj_env_to_win32_block(&clean_env, &env_block, &env_wchars, &result->error);
    tj_env_free(&clean_env);
    if (st != TJ_OK) { goto cleanup; }

    acl_records = (tj_acl_record_t *)calloc(acl_max_records, sizeof(tj_acl_record_t));
    if (acl_records == NULL) {
        st = tj_error_set(&result->error, TJ_ERR_OOM, 0, "out of memory allocating ACL rollback table");
        goto cleanup;
    }

    if (!is_system_rx_covered(canon_program)) {
        st = grant_package_acl(prog_w, package_sid, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, NO_INHERITANCE, true, policy->strict_lpac, acl_records, &acl_record_count, acl_max_records, &result->error);
        if (st != TJ_OK) { goto cleanup; }
    }

    for (size_t i = 0U; i < policy->path_rule_count; ++i) {
        if (policy->path_rules == NULL || policy->path_rules[i].path == NULL) {
            st = tj_error_set(&result->error, TJ_ERR_INVALID_ARG, 0, "null entry in path_rules");
            goto cleanup;
        }
        char canon_rule[TJ_PATH_MAX_LEN];
        st = tj_path_canonicalize(policy->path_rules[i].path, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_NO_SYMLINKS, canon_rule, sizeof(canon_rule), &result->error);
        if (st != TJ_OK) { goto cleanup; }
        if (is_guarded_acl_root(canon_rule)) {
            st = tj_error_set(&result->error, TJ_ERR_PATH_INVALID, 0, "refusing to mutate drive, system, or user profile root ACL: %s", canon_rule);
            goto cleanup;
        }
        wchar_t *rule_w = NULL;
        st = utf8_to_wide_alloc(canon_rule, &rule_w, &result->error);
        if (st != TJ_OK) { goto cleanup; }
        DWORD attrs = GetFileAttributesW(rule_w);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            DWORD le = GetLastError();
            free(rule_w);
            st = tj_error_set(&result->error, TJ_ERR_PATH_INVALID, (int32_t)le, "GetFileAttributesW failed");
            goto cleanup;
        }
        DWORD mask = FILE_GENERIC_READ;
        if (policy->path_rules[i].access == TJ_PATH_READ_EXEC) {
            mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        } else if (policy->path_rules[i].access == TJ_PATH_READ_WRITE) {
            mask = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
        } else if (policy->path_rules[i].access != TJ_PATH_READ) {
            free(rule_w);
            st = tj_error_set(&result->error, TJ_ERR_INVALID_ARG, 0, "invalid path access mode");
            goto cleanup;
        }
        DWORD inh = ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U) ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : NO_INHERITANCE;
        bool skip_acl = (policy->path_rules[i].access != TJ_PATH_READ_WRITE);
        st = grant_package_acl(rule_w, package_sid, mask, inh, skip_acl, policy->strict_lpac, acl_records, &acl_record_count, acl_max_records, &result->error);
        free(rule_w);
        if (st != TJ_OK) { goto cleanup; }
    }

    st = prepare_win32_canary_files(policy, package_sid, acl_records, &acl_record_count, acl_max_records, canary_files, &canary_file_count, &result->error);
    if (st != TJ_OK) { goto cleanup; }

    job = CreateJobObjectW(NULL, NULL);
    if (job == NULL) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "CreateJobObjectW failed");
        goto cleanup;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    ZeroMemory(&jeli, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (policy->limits.memory_bytes != TJ_LIMIT_UNSET) {
        jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        jeli.ProcessMemoryLimit = (SIZE_T)policy->limits.memory_bytes;
        jeli.JobMemoryLimit = (SIZE_T)policy->limits.memory_bytes;
    }
    if (!policy->limits.allow_child_procs) {
        jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        jeli.BasicLimitInformation.ActiveProcessLimit = 1U;
    } else if (policy->limits.max_procs != TJ_LIMIT_UNSET) {
        jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        jeli.BasicLimitInformation.ActiveProcessLimit = (DWORD)policy->limits.max_procs;
    }
    if (policy->limits.cpu_seconds != TJ_LIMIT_UNSET) {
        jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_TIME;
        jeli.BasicLimitInformation.PerJobUserTimeLimit.QuadPart = (LONGLONG)policy->limits.cpu_seconds * 10000000LL;
    }
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "SetInformationJobObject extended limits failed");
        goto cleanup;
    }

    JOBOBJECT_BASIC_UI_RESTRICTIONS jui;
    ZeroMemory(&jui, sizeof(jui));
    jui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
        JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
    if (!SetInformationJobObject(job, JobObjectBasicUIRestrictions, &jui, sizeof(jui))) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "SetInformationJobObject UI restrictions failed");
        goto cleanup;
    }

    SECURITY_ATTRIBUTES pipe_sa;
    ZeroMemory(&pipe_sa, sizeof(pipe_sa));
    pipe_sa.nLength = sizeof(pipe_sa);
    pipe_sa.bInheritHandle = FALSE;

    if (!CreatePipe(&stdin_rd, &stdin_wr, &pipe_sa, 0U) ||
        !CreatePipe(&stdout_rd, &stdout_wr, &pipe_sa, 0U) ||
        !CreatePipe(&stderr_rd, &stderr_wr, &pipe_sa, 0U)) {
        st = tj_error_set(&result->error, TJ_ERR_IO, (int32_t)GetLastError(), "CreatePipe failed");
        goto cleanup;
    }
    if (!SetHandleInformation(stdin_rd, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ||
        !SetHandleInformation(stdout_wr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ||
        !SetHandleInformation(stderr_wr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        st = tj_error_set(&result->error, TJ_ERR_IO, (int32_t)GetLastError(), "SetHandleInformation failed");
        goto cleanup;
    }
    close_handle_safe(&stdin_wr);

    DWORD attr_count = 3U;
    if (!policy->limits.allow_child_procs) { ++attr_count; }
    if (policy->strict_lpac) { ++attr_count; }

    SIZE_T attr_size = 0U;
    InitializeProcThreadAttributeList(NULL, attr_count, 0U, &attr_size);
    attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0U, attr_size);
    if (attr_list == NULL || !InitializeProcThreadAttributeList(attr_list, attr_count, 0U, &attr_size)) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "InitializeProcThreadAttributeList failed");
        goto cleanup;
    }
    attr_init = true;

    SECURITY_CAPABILITIES sec_caps;
    ZeroMemory(&sec_caps, sizeof(sec_caps));
    sec_caps.AppContainerSid = package_sid;
    sec_caps.Capabilities = (cap_attr_count > 0U) ? cap_attrs : NULL;
    sec_caps.CapabilityCount = cap_attr_count;

    HANDLE inherit_list[3] = { stdin_rd, stdout_wr, stderr_wr };
    DWORD64 mitigation_flags = PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE | PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;
    DWORD child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    DWORD lpac_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;

    if (!UpdateProcThreadAttribute(attr_list, 0U, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &sec_caps, sizeof(sec_caps), NULL, NULL) ||
        !UpdateProcThreadAttribute(attr_list, 0U, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit_list, sizeof(inherit_list), NULL, NULL) ||
        !UpdateProcThreadAttribute(attr_list, 0U, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation_flags, sizeof(mitigation_flags), NULL, NULL)) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "UpdateProcThreadAttribute failed");
        goto cleanup;
    }
    if (!policy->limits.allow_child_procs &&
        !UpdateProcThreadAttribute(attr_list, 0U, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy, sizeof(child_policy), NULL, NULL)) {
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)GetLastError(), "UpdateProcThreadAttribute child policy failed");
        goto cleanup;
    }
    if (policy->strict_lpac &&
        !UpdateProcThreadAttribute(attr_list, 0U, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &lpac_policy, sizeof(lpac_policy), NULL, NULL)) {
        st = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, (int32_t)GetLastError(), "LPAC policy unavailable on this Windows build");
        goto cleanup;
    }

    STARTUPINFOEXW si;
    ZeroMemory(&si, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.StartupInfo.wShowWindow = SW_HIDE;
    si.StartupInfo.hStdInput = stdin_rd;
    si.StartupInfo.hStdOutput = stdout_wr;
    si.StartupInfo.hStdError = stderr_wr;
    si.lpAttributeList = attr_list;

    uint64_t start_ms = monotonic_ms_win();
    DWORD create_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;
    if (!CreateProcessW(prog_w, cmdline_w, NULL, NULL, TRUE, create_flags, env_block, workdir_w, &si.StartupInfo, &pi)) {
        st = tj_error_set(&result->error, TJ_ERR_SPAWN_FAILED, (int32_t)GetLastError(), "CreateProcessW failed");
        goto cleanup;
    }

    close_handle_safe(&stdin_rd);
    close_handle_safe(&stdout_wr);
    close_handle_safe(&stderr_wr);

    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        DWORD le = GetLastError();
        TerminateProcess(pi.hProcess, 1U);
        WaitForSingleObject(pi.hProcess, 5000U);
        st = tj_error_set(&result->error, TJ_ERR_SANDBOX_SETUP, (int32_t)le, "AssignProcessToJobObject failed");
        goto cleanup;
    }

    abort_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (abort_event == NULL) {
        TerminateJobObject(job, 1U);
        st = tj_error_set(&result->error, TJ_ERR_INTERNAL, (int32_t)GetLastError(), "CreateEventW failed");
        goto cleanup;
    }

    InitializeCriticalSection(&out_lock);
    cs_init = true;
    size_t shared_total = 0U;

    tj_pipe_reader_ctx_t out_ctx = { stdout_rd, abort_event, &out_lock, &shared_total, policy->limits.max_output_bytes, &canary_env, {{0}, 0U}, NULL, 0U, 0U, false, false, false, NULL };
    tj_pipe_reader_ctx_t err_ctx = { stderr_rd, abort_event, &out_lock, &shared_total, policy->limits.max_output_bytes, &canary_env, {{0}, 0U}, NULL, 0U, 0U, false, false, false, NULL };
    out_thread = CreateThread(NULL, 0U, pipe_reader_thread, &out_ctx, 0U, NULL);
    err_thread = CreateThread(NULL, 0U, pipe_reader_thread, &err_ctx, 0U, NULL);
    if (out_thread == NULL || err_thread == NULL) {
        TerminateJobObject(job, 1U);
        st = tj_error_set(&result->error, TJ_ERR_INTERNAL, (int32_t)GetLastError(), "CreateThread failed for pipe drain");
        goto cleanup_threads;
    }

    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        TerminateJobObject(job, 1U);
        st = tj_error_set(&result->error, TJ_ERR_SPAWN_FAILED, (int32_t)GetLastError(), "ResumeThread failed");
        goto cleanup_threads;
    }

    DWORD timeout_ms = INFINITE;
    if (policy->limits.wall_seconds != TJ_LIMIT_UNSET) {
        uint64_t ms64 = policy->limits.wall_seconds * 1000ULL;
        timeout_ms = (ms64 >= (uint64_t)INFINITE) ? (INFINITE - 1U) : (DWORD)ms64;
    }

    HANDLE wait_objs[2U + TJ_CANARY_MAX_FILES];
    wait_objs[0] = pi.hProcess;
    wait_objs[1] = abort_event;
    for (size_t i = 0U; i < canary_file_count; ++i) {
        wait_objs[2U + i] = canary_files[i].event;
    }
    DWORD wait_count = (DWORD)(2U + canary_file_count);
    DWORD wait_rc = WaitForMultipleObjects(wait_count, wait_objs, FALSE, timeout_ms);
    DWORD exit_code = 1U;
    if (wait_rc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else if (wait_rc == WAIT_TIMEOUT) {
        result->timed_out = true;
    } else if (wait_rc >= WAIT_OBJECT_0 + 2U && wait_rc < WAIT_OBJECT_0 + wait_count) {
        size_t cidx = (size_t)(wait_rc - (WAIT_OBJECT_0 + 2U));
        result->canary_triggered = true;
        snprintf(result->canary_detail, sizeof(result->canary_detail), "canary file accessed: %.*s", 220, canary_files[cidx].canon_path);
    }
    if (!result->canary_triggered || policy->canary.kill_on_trigger) {
        TerminateJobObject(job, 1U);
        if (canary_file_count > 0U) {
            cleanup_win32_canary_files(canary_files, canary_file_count);
            canary_file_count = 0U;
        }
    } else {
        cleanup_win32_canary_files(canary_files, canary_file_count);
        canary_file_count = 0U;
        WaitForSingleObject(pi.hProcess, timeout_ms);
        TerminateJobObject(job, 1U);
    }
    if (wait_rc != WAIT_OBJECT_0) {
        WaitForSingleObject(pi.hProcess, 5000U);
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }

    if (WaitForSingleObject(out_thread, 5000U) == WAIT_TIMEOUT) {
        while (WaitForSingleObject(out_thread, 100U) == WAIT_TIMEOUT) { CancelSynchronousIo(out_thread); }
    }
    if (WaitForSingleObject(err_thread, 5000U) == WAIT_TIMEOUT) {
        while (WaitForSingleObject(err_thread, 100U) == WAIT_TIMEOUT) { CancelSynchronousIo(err_thread); }
    }

    result->wall_time_ms = monotonic_ms_win() - start_ms;
    result->stdout_data = out_ctx.buf;
    result->stdout_len = out_ctx.len;
    result->stderr_data = err_ctx.buf;
    result->stderr_len = err_ctx.len;

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jinfo;
    if (QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &jinfo, sizeof(jinfo), NULL)) {
        result->peak_memory_bytes = (uint64_t)jinfo.PeakJobMemoryUsed;
    }

    result->exit_code = (int32_t)exit_code;

    if (!result->canary_triggered && (out_ctx.canary_hit || err_ctx.canary_hit)) {
        result->canary_triggered = true;
        const char *ename = out_ctx.canary_hit ? out_ctx.canary_env_name : err_ctx.canary_env_name;
        snprintf(result->canary_detail, sizeof(result->canary_detail), "canary env token leaked in output: %.*s", 200, ename);
    }
    if (result->canary_triggered) {
        st = tj_error_set(&result->error, TJ_ERR_CANARY_TRIGGERED, 0, "%s", result->canary_detail);
    } else if (result->timed_out) {
        st = tj_error_set(&result->error, TJ_ERR_TIMEOUT, 0, "execution exceeded wall time limit");
    } else if (out_ctx.limit_hit || err_ctx.limit_hit) {
        st = tj_error_set(&result->error, TJ_ERR_RESOURCE_LIMIT, 0, "child output exceeded max_output_bytes");
    } else if (out_ctx.oom_hit || err_ctx.oom_hit) {
        st = tj_error_set(&result->error, TJ_ERR_OOM, 0, "out of memory capturing child output");
    } else if (result->exit_code == 0) {
        st = TJ_OK;
    } else {
        st = tj_error_set(&result->error, TJ_ERR_CHILD_FAILED, 0, "child exited with code %d", result->exit_code);
    }

cleanup_threads:
    if (out_thread != NULL) {
        while (WaitForSingleObject(out_thread, 100U) == WAIT_TIMEOUT) { CancelSynchronousIo(out_thread); }
        close_handle_safe(&out_thread);
    }
    if (err_thread != NULL) {
        while (WaitForSingleObject(err_thread, 100U) == WAIT_TIMEOUT) { CancelSynchronousIo(err_thread); }
        close_handle_safe(&err_thread);
    }
    close_handle_safe(&stdout_rd);
    close_handle_safe(&stderr_rd);
    if (result->stdout_data == NULL && out_ctx.buf != NULL) { free(out_ctx.buf); }
    if (result->stderr_data == NULL && err_ctx.buf != NULL) { free(err_ctx.buf); }

cleanup:
    if (cs_init) { DeleteCriticalSection(&out_lock); }
    close_handle_safe(&abort_event);
    close_handle_safe(&pi.hThread);
    close_handle_safe(&pi.hProcess);
    close_handle_safe(&job);
    close_handle_safe(&stdin_rd);
    close_handle_safe(&stdin_wr);
    close_handle_safe(&stdout_rd);
    close_handle_safe(&stdout_wr);
    close_handle_safe(&stderr_rd);
    close_handle_safe(&stderr_wr);
    if (attr_list != NULL) {
        if (attr_init) { DeleteProcThreadAttributeList(attr_list); }
        HeapFree(GetProcessHeap(), 0U, attr_list);
    }
    cleanup_win32_canary_files(canary_files, canary_file_count);
    revoke_all_acl_records(acl_records, acl_record_count, package_sid);
    free(acl_records);
    tj_canary_env_state_free(&canary_env);
    if (package_sid != NULL) { FreeSid(package_sid); }
    if (cap_sids != NULL) {
        for (DWORD i = 0U; i < cap_sid_count; ++i) { LocalFree(cap_sids[i]); }
        LocalFree(cap_sids);
    }
    if (cap_grp_sids != NULL) {
        for (DWORD i = 0U; i < cap_grp_count; ++i) { LocalFree(cap_grp_sids[i]); }
        LocalFree(cap_grp_sids);
    }
    if (profile_created) { DeleteAppContainerProfile(container_name); }
    if (env_block != NULL) { tj_free_zeroed(env_block, env_wchars * sizeof(wchar_t)); }
    free(workdir_w);
    free(cmdline_w);
    free(prog_w);
    result->status = st;
    tj_status_t wst = tj_workspace_finish(raw_policy, &ws_ctx, result);
    if (wst != TJ_OK && result->status == TJ_OK) { result->status = wst; }
    tj_workspace_ctx_free(&ws_ctx);
    return result->status;
}
