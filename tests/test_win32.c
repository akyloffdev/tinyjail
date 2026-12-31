#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "tj_core.h"

#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

static int child_probe_main(int argc, char **argv) {
    const char *mode = argv[2];
    if (strcmp(mode, "ok") == 0) {
        fputs("probe_ok\n", stdout);
        fflush(stdout);
        return 0;
    }
    if (strcmp(mode, "read-forbidden") == 0 && argc >= 4) {
        HANDLE h = CreateFileA(argv[3], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return 10; }
        return (GetLastError() == ERROR_ACCESS_DENIED) ? 0 : 11;
    }
    if (strcmp(mode, "write-ro") == 0 && argc >= 4) {
        HANDLE h = CreateFileA(argv[3], GENERIC_WRITE, 0U, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return 12; }
        return (GetLastError() == ERROR_ACCESS_DENIED) ? 0 : 13;
    }
    if (strcmp(mode, "net-none") == 0) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { return 0; }
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) { WSACleanup(); return 0; }
        struct sockaddr_in addr;
        ZeroMemory(&addr, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(80U);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
        int werr = WSAGetLastError();
        closesocket(s);
        WSACleanup();
        return (rc == SOCKET_ERROR && werr == WSAEACCES) ? 0 : 14;
    }
    if (strcmp(mode, "env-leak") == 0) {
        if (getenv("AWS_SECRET_ACCESS_KEY") != NULL) { return 15; }
        if (getenv("TJ_ALLOWED_ENV") == NULL) { return 16; }
        return 0;
    }
    if (strcmp(mode, "handle-leak") == 0 && argc >= 4) {
        uintptr_t raw = (uintptr_t)_strtoui64(argv[3], NULL, 10);
        HANDLE leaked = (HANDLE)raw;
        char buf[8];
        DWORD read_n = 0U;
        if (ReadFile(leaked, buf, (DWORD)sizeof(buf), &read_n, NULL)) { return 17; }
        return (GetLastError() == ERROR_INVALID_HANDLE) ? 0 : 18;
    }
    if (strcmp(mode, "no-child") == 0) {
        wchar_t self_w[TJ_PATH_MAX_LEN];
        if (GetModuleFileNameW(NULL, self_w, TJ_PATH_MAX_LEN) == 0U) { return 19; }
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        ZeroMemory(&pi, sizeof(pi));
        wchar_t cmd[TJ_PATH_MAX_LEN + 32];
        swprintf(cmd, TJ_PATH_MAX_LEN + 32U, L"\"%ls\" --child-probe ok", self_w);
        if (CreateProcessW(self_w, cmd, NULL, NULL, FALSE, 0U, NULL, NULL, &si, &pi)) {
            TerminateProcess(pi.hProcess, 1U);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 20;
        }
        return 0;
    }
    if (strcmp(mode, "timeout") == 0) {
        Sleep(5000U);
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

static void run_probe(const char *self_exe, const char *mode, const char *arg3, const tj_path_rule_t *rules, size_t rule_count, tj_limits_t limits, bool strict_lpac, tj_result_t *out) {
    const char *argv_buf[5] = { self_exe, "--child-probe", mode, arg3, NULL };
    size_t argc_val = (arg3 != NULL) ? 4U : 3U;

    tj_policy_t policy;
    tj_policy_init(&policy);
    policy.program = self_exe;
    policy.argv = argv_buf;
    policy.argc = argc_val;
    policy.path_rules = rules;
    policy.path_rule_count = rule_count;
    policy.limits = limits;
    policy.strict_lpac = strict_lpac;

    const char *allow[] = { "TJ_ALLOWED_ENV" };
    policy.env_allow = allow;
    policy.env_allow_count = 1U;

    tj_run(&policy, out);
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--child-probe") == 0) {
        return child_probe_main(argc, argv);
    }

    char self_exe[TJ_PATH_MAX_LEN];
    DWORD slen = GetModuleFileNameA(NULL, self_exe, TJ_PATH_MAX_LEN);
    if (slen == 0U || slen >= TJ_PATH_MAX_LEN) { return 1; }

    char self_dir[TJ_PATH_MAX_LEN];
    memcpy(self_dir, self_exe, slen + 1U);
    char *last_slash = strrchr(self_dir, '\\');
    if (last_slash != NULL) { *last_slash = '\0'; }

    char tmp_base[TJ_PATH_MAX_LEN];
    DWORD tlen = GetTempPathA(TJ_PATH_MAX_LEN, tmp_base);
    if (tlen == 0U || tlen >= TJ_PATH_MAX_LEN) { return 1; }
    char tmp_dir[TJ_PATH_MAX_LEN + 64U];
    snprintf(tmp_dir, sizeof(tmp_dir), "%stj_win32_test_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    if (_mkdir(tmp_dir) != 0) { return 1; }

    char ro_dir[TJ_PATH_MAX_LEN + 128U];
    char secret_file[TJ_PATH_MAX_LEN * 2U];
    snprintf(ro_dir, sizeof(ro_dir), "%s\\ro", tmp_dir);
    snprintf(secret_file, sizeof(secret_file), "%s\\secret.txt", tmp_dir);

    int rc = 1;
    if (_mkdir(ro_dir) != 0) { goto cleanup; }
    FILE *sfp = fopen(secret_file, "wb");
    if (sfp == NULL) { goto cleanup; }
    fputs("TOP_SECRET", sfp);
    fclose(sfp);

    SetEnvironmentVariableA("AWS_SECRET_ACCESS_KEY", "leak_value_123");
    SetEnvironmentVariableA("TJ_ALLOWED_ENV", "safe_value_456");

    tj_limits_t def_lim = { 0 };
    tj_result_t res;
    tj_path_rule_t base_rules[2] = {
        { .path = self_dir, .access = TJ_PATH_READ_EXEC },
        { .path = ro_dir, .access = TJ_PATH_READ_EXEC }
    };

    run_probe(self_exe, "ok", NULL, base_rules, 1U, def_lim, true, &res);
    if (res.status != TJ_OK || res.exit_code != 0 || res.stdout_data == NULL || strstr(res.stdout_data, "probe_ok") == NULL) {
        fprintf(stderr, "ok probe failed: status=%d msg=%s\n", (int)res.status, res.error.message);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "read-forbidden", secret_file, base_rules, 1U, def_lim, true, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "read-forbidden probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    char ro_target[TJ_PATH_MAX_LEN * 2U];
    snprintf(ro_target, sizeof(ro_target), "%s\\x.txt", ro_dir);
    run_probe(self_exe, "write-ro", ro_target, base_rules, 2U, def_lim, true, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "write-ro probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "net-none", NULL, base_rules, 1U, def_lim, true, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "net-none probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    run_probe(self_exe, "env-leak", NULL, base_rules, 1U, def_lim, true, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "env-leak probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE leaked = CreateFileA(secret_file, GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (leaked != INVALID_HANDLE_VALUE) {
        char hstr[64];
        snprintf(hstr, sizeof(hstr), "%llu", (unsigned long long)(uintptr_t)leaked);
        run_probe(self_exe, "handle-leak", hstr, base_rules, 1U, def_lim, true, &res);
        CloseHandle(leaked);
        bool handle_blocked = (res.status == TJ_OK && res.exit_code == 0) ||
            (res.status == TJ_ERR_CHILD_FAILED && (uint32_t)res.exit_code == 0xC0000008U);
        if (!handle_blocked) {
            fprintf(stderr, "handle-leak probe failed: status=%d exit=%d (0x%08X)\n", (int)res.status, res.exit_code, (unsigned int)res.exit_code);
            tj_result_free(&res); goto cleanup;
        }
        tj_result_free(&res);
    }

    run_probe(self_exe, "no-child", NULL, base_rules, 1U, def_lim, true, &res);
    if (res.status != TJ_OK || res.exit_code != 0) {
        fprintf(stderr, "no-child probe failed: status=%d exit=%d\n", (int)res.status, res.exit_code);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_limits_t timeout_lim = { .wall_seconds = 1U };
    run_probe(self_exe, "timeout", NULL, base_rules, 1U, timeout_lim, true, &res);
    if (res.status != TJ_ERR_TIMEOUT || !res.timed_out) {
        fprintf(stderr, "timeout probe failed: status=%d\n", (int)res.status);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_limits_t out_lim = { .max_output_bytes = 1024U };
    run_probe(self_exe, "output-cap", NULL, base_rules, 1U, out_lim, true, &res);
    if (res.status != TJ_ERR_RESOURCE_LIMIT || res.stdout_len > 1024U) {
        fprintf(stderr, "output-cap probe failed: status=%d len=%zu\n", (int)res.status, res.stdout_len);
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_policy_t port_pol;
    tj_policy_init(&port_pol);
    const char *argv_p[2] = { self_exe, NULL };
    uint16_t tports[1] = { 443U };
    port_pol.program = self_exe;
    port_pol.argv = argv_p;
    port_pol.argc = 1U;
    port_pol.net_mode = TJ_NET_ALLOW_PORTS;
    port_pol.tcp_connect_ports = tports;
    port_pol.tcp_connect_port_count = 1U;
    if (tj_run(&port_pol, &res) != TJ_ERR_UNSUPPORTED_OS || res.status != TJ_ERR_UNSUPPORTED_OS) {
        fprintf(stderr, "expected fail-closed for per-port net on Windows\n");
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_policy_t unsup_pol;
    tj_policy_init(&unsup_pol);
    unsup_pol.program = self_exe;
    unsup_pol.argv = argv_p;
    unsup_pol.argc = 1U;
    unsup_pol.limits.fsize_bytes = 4096U;
    if (tj_run(&unsup_pol, &res) != TJ_ERR_UNSUPPORTED_OS || res.status != TJ_ERR_UNSUPPORTED_OS) {
        fprintf(stderr, "expected fail-closed for fsize_bytes on Windows\n");
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_policy_init(&unsup_pol);
    unsup_pol.program = self_exe;
    unsup_pol.argv = argv_p;
    unsup_pol.argc = 1U;
    unsup_pol.limits.max_fds = 64U;
    if (tj_run(&unsup_pol, &res) != TJ_ERR_UNSUPPORTED_OS || res.status != TJ_ERR_UNSUPPORTED_OS) {
        fprintf(stderr, "expected fail-closed for max_fds on Windows\n");
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    tj_policy_init(&unsup_pol);
    unsup_pol.program = self_exe;
    unsup_pol.argv = argv_p;
    unsup_pol.argc = 1U;
    unsup_pol.tty_mode = TJ_TTY_DIRECT_NO_TIOCSTI;
    if (tj_run(&unsup_pol, &res) != TJ_ERR_UNSUPPORTED_OS || res.status != TJ_ERR_UNSUPPORTED_OS) {
        fprintf(stderr, "expected fail-closed for TJ_TTY_DIRECT_NO_TIOCSTI on Windows\n");
        tj_result_free(&res); goto cleanup;
    }
    tj_result_free(&res);

    rc = 0;

cleanup:
    DeleteFileA(secret_file);
    RemoveDirectoryA(ro_dir);
    RemoveDirectoryA(tmp_dir);
    return rc;
}
