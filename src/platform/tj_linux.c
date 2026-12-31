#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "core/audit.h"
#include "core/canary.h"
#include "core/env.h"
#include "core/error.h"
#include "core/path.h"
#include "core/workspace.h"
#include "platform/platform.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1U
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER 36
#endif
#ifndef PR_GET_CHILD_SUBREAPER
#define PR_GET_CHILD_SUBREAPER 37
#endif
#define TJ_PTRACE_GET_SYSCALL_INFO 0x420e
#define TJ_PTRACE_SYSCALL_INFO_ENTRY 1
#define TJ_PTRACE_SYSCALL_INFO_EXIT 2
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20)
#endif
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

#define TJ_LL_CREATE_RULESET_VERSION (1U << 0)
#define TJ_LL_RULE_PATH_BENEATH 1U
#define TJ_LL_RULE_NET_PORT 2U

#define TJ_LL_FS_EXECUTE (1ULL << 0)
#define TJ_LL_FS_WRITE_FILE (1ULL << 1)
#define TJ_LL_FS_READ_FILE (1ULL << 2)
#define TJ_LL_FS_READ_DIR (1ULL << 3)
#define TJ_LL_FS_REMOVE_DIR (1ULL << 4)
#define TJ_LL_FS_REMOVE_FILE (1ULL << 5)
#define TJ_LL_FS_MAKE_CHAR (1ULL << 6)
#define TJ_LL_FS_MAKE_DIR (1ULL << 7)
#define TJ_LL_FS_MAKE_REG (1ULL << 8)
#define TJ_LL_FS_MAKE_SOCK (1ULL << 9)
#define TJ_LL_FS_MAKE_FIFO (1ULL << 10)
#define TJ_LL_FS_MAKE_BLOCK (1ULL << 11)
#define TJ_LL_FS_MAKE_SYM (1ULL << 12)
#define TJ_LL_FS_REFER (1ULL << 13)
#define TJ_LL_FS_TRUNCATE (1ULL << 14)
#define TJ_LL_FS_IOCTL_DEV (1ULL << 15)
#define TJ_LL_FS_RESOLVE_UNIX (1ULL << 16)

#define TJ_LL_NET_BIND_TCP (1ULL << 0)
#define TJ_LL_NET_CONNECT_TCP (1ULL << 1)
#define TJ_LL_NET_BIND_UDP (1ULL << 2)
#define TJ_LL_NET_CONNECT_SEND_UDP (1ULL << 3)

#define TJ_LL_SCOPE_ABSTRACT_UNIX (1ULL << 0)
#define TJ_LL_SCOPE_SIGNAL (1ULL << 1)

#define TJ_LL_FS_FILE_ONLY_MASK (TJ_LL_FS_EXECUTE | TJ_LL_FS_WRITE_FILE | TJ_LL_FS_READ_FILE | TJ_LL_FS_TRUNCATE | TJ_LL_FS_IOCTL_DEV)
#define TJ_LL_FS_READ_RIGHTS (TJ_LL_FS_READ_FILE | TJ_LL_FS_READ_DIR)
#define TJ_LL_FS_EXEC_RIGHTS (TJ_LL_FS_READ_FILE | TJ_LL_FS_READ_DIR | TJ_LL_FS_EXECUTE)
#define TJ_LL_FS_WRITE_RIGHTS (TJ_LL_FS_READ_FILE | TJ_LL_FS_READ_DIR | TJ_LL_FS_WRITE_FILE | TJ_LL_FS_REMOVE_DIR | TJ_LL_FS_REMOVE_FILE | TJ_LL_FS_MAKE_DIR | TJ_LL_FS_MAKE_REG | TJ_LL_FS_MAKE_SYM | TJ_LL_FS_MAKE_FIFO | TJ_LL_FS_REFER | TJ_LL_FS_TRUNCATE)

#if defined(__x86_64__)
#define TJ_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define TJ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#define TJ_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__riscv) && (__riscv_xlen == 64)
#define TJ_AUDIT_ARCH AUDIT_ARCH_RISCV64
#else
#error "Unsupported Linux architecture for seccomp-bpf"
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define TJ_ARG_LO(idx) ((uint32_t)(offsetof(struct seccomp_data, args) + (size_t)(idx) * 8U))
#define TJ_ARG_HI(idx) ((uint32_t)(offsetof(struct seccomp_data, args) + (size_t)(idx) * 8U + 4U))
#else
#define TJ_ARG_LO(idx) ((uint32_t)(offsetof(struct seccomp_data, args) + (size_t)(idx) * 8U + 4U))
#define TJ_ARG_HI(idx) ((uint32_t)(offsetof(struct seccomp_data, args) + (size_t)(idx) * 8U))
#endif

typedef struct tj_ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
} tj_ll_ruleset_attr_t;

typedef struct tj_ll_net_port_attr {
    uint64_t allowed_access;
    uint64_t port;
} tj_ll_net_port_attr_t;

typedef struct tj_child_err {
    tj_status_t status;
    int32_t os_err;
} tj_child_err_t;

typedef struct tj_bpf_vec {
    struct sock_filter insns[256];
    size_t len;
} tj_bpf_vec_t;

typedef struct tj_linux_canary_file {
    char canon_path[TJ_PATH_MAX_LEN];
    int wd;
    bool created;
} tj_linux_canary_file_t;

typedef struct tj_ptrace_syscall_info {
    uint8_t op;
    uint8_t pad[3];
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t stack_pointer;
    union {
        struct {
            uint64_t nr;
            uint64_t args[6];
        } entry;
        struct {
            int64_t rval;
            uint8_t is_error;
        } exit;
        struct {
            uint64_t nr;
            uint64_t args[6];
            uint32_t ret_data;
        } seccomp;
    };
} tj_ptrace_syscall_info_t;

#define TJ_MAX_TRACEES 128U
#define TJ_TRACKED_SOCK_FDS 64U

typedef struct tj_tracee_state {
    pid_t pid;
    bool active;
    bool in_syscall;
    uint64_t nr;
    uint64_t args[6];
    tj_audit_kind_t pending_kind;
    uint16_t pending_port;
    char pending_target[512];
    int sock_fds[TJ_TRACKED_SOCK_FDS];
    int sock_types[TJ_TRACKED_SOCK_FDS];
} tj_tracee_state_t;

static int ll_query_abi(void) {
    long rc = syscall(__NR_landlock_create_ruleset, NULL, (size_t)0U, TJ_LL_CREATE_RULESET_VERSION);
    if (rc < 0) { return -1; }
    return (int)rc;
}

static int ll_create_ruleset(const tj_ll_ruleset_attr_t *attr, size_t size) {
    return (int)syscall(__NR_landlock_create_ruleset, attr, size, 0U);
}

static int ll_add_path_rule(int ruleset_fd, uint64_t allowed_access, int32_t parent_fd) {
    unsigned char packed[12];
    memcpy(packed, &allowed_access, sizeof(allowed_access));
    memcpy(packed + sizeof(allowed_access), &parent_fd, sizeof(parent_fd));
    return (int)syscall(__NR_landlock_add_rule, ruleset_fd, TJ_LL_RULE_PATH_BENEATH, packed, 0U);
}

static int ll_add_net_rule(int ruleset_fd, uint64_t allowed_access, uint16_t port) {
    tj_ll_net_port_attr_t rule = { .allowed_access = allowed_access, .port = (uint64_t)port };
    return (int)syscall(__NR_landlock_add_rule, ruleset_fd, TJ_LL_RULE_NET_PORT, &rule, 0U);
}

static int ll_restrict_self(int ruleset_fd) {
    return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, 0U);
}

static bool bpf_emit(tj_bpf_vec_t *vec, struct sock_filter insn) {
    if (vec->len >= sizeof(vec->insns) / sizeof(vec->insns[0])) { return false; }
    vec->insns[vec->len++] = insn;
    return true;
}

static bool bpf_deny_syscall(tj_bpf_vec_t *vec, uint32_t nr, uint32_t action) {
    struct sock_filter cmp = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0U, 1U);
    struct sock_filter ret = BPF_STMT(BPF_RET | BPF_K, action);
    return bpf_emit(vec, cmp) && bpf_emit(vec, ret);
}

static tj_status_t build_seccomp_filter(const tj_policy_t *policy, int ll_abi, tj_bpf_vec_t *vec, tj_error_t *err) {
    vec->len = 0U;
    const uint32_t kill_act = SECCOMP_RET_KILL_PROCESS;
    const uint32_t eperm_act = SECCOMP_RET_ERRNO | (uint32_t)(EPERM & 0xFFFF);
    const uint32_t enosys_act = SECCOMP_RET_ERRNO | (uint32_t)(ENOSYS & 0xFFFF);
    const uint32_t eafno_act = SECCOMP_RET_ERRNO | (uint32_t)(EAFNOSUPPORT & 0xFFFF);

    if (!bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch))) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)TJ_AUDIT_ARCH, 1U, 0U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, kill_act)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)))) {
        return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
    }

#ifdef __x86_64__
    if (!bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0U, 1U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, kill_act))) {
        return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
    }
#endif

    static const uint32_t blocked_eperm[] = {
#ifdef __NR_ptrace
        __NR_ptrace,
#endif
#ifdef __NR_process_vm_readv
        __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
        __NR_process_vm_writev,
#endif
#ifdef __NR_pidfd_open
        __NR_pidfd_open,
#endif
#ifdef __NR_pidfd_getfd
        __NR_pidfd_getfd,
#endif
#ifdef __NR_kcmp
        __NR_kcmp,
#endif
#ifdef __NR_userfaultfd
        __NR_userfaultfd,
#endif
#ifdef __NR_perf_event_open
        __NR_perf_event_open,
#endif
#ifdef __NR_bpf
        __NR_bpf,
#endif
#ifdef __NR_io_uring_setup
        __NR_io_uring_setup,
#endif
#ifdef __NR_io_uring_enter
        __NR_io_uring_enter,
#endif
#ifdef __NR_io_uring_register
        __NR_io_uring_register,
#endif
#ifdef __NR_mount
        __NR_mount,
#endif
#ifdef __NR_umount2
        __NR_umount2,
#endif
#ifdef __NR_pivot_root
        __NR_pivot_root,
#endif
#ifdef __NR_chroot
        __NR_chroot,
#endif
#ifdef __NR_open_tree
        __NR_open_tree,
#endif
#ifdef __NR_move_mount
        __NR_move_mount,
#endif
#ifdef __NR_fsopen
        __NR_fsopen,
#endif
#ifdef __NR_fsconfig
        __NR_fsconfig,
#endif
#ifdef __NR_fsmount
        __NR_fsmount,
#endif
#ifdef __NR_fspick
        __NR_fspick,
#endif
#ifdef __NR_mount_setattr
        __NR_mount_setattr,
#endif
#ifdef __NR_unshare
        __NR_unshare,
#endif
#ifdef __NR_setns
        __NR_setns,
#endif
#ifdef __NR_keyctl
        __NR_keyctl,
#endif
#ifdef __NR_add_key
        __NR_add_key,
#endif
#ifdef __NR_request_key
        __NR_request_key,
#endif
#ifdef __NR_init_module
        __NR_init_module,
#endif
#ifdef __NR_finit_module
        __NR_finit_module,
#endif
#ifdef __NR_delete_module
        __NR_delete_module,
#endif
#ifdef __NR_kexec_load
        __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
#ifdef __NR_reboot
        __NR_reboot,
#endif
#ifdef __NR_syslog
        __NR_syslog,
#endif
#ifdef __NR_acct
        __NR_acct,
#endif
#ifdef __NR_swapon
        __NR_swapon,
#endif
#ifdef __NR_swapoff
        __NR_swapoff,
#endif
#ifdef __NR_quotactl
        __NR_quotactl,
#endif
#ifdef __NR_quotactl_fd
        __NR_quotactl_fd,
#endif
#ifdef __NR_vhangup
        __NR_vhangup,
#endif
#ifdef __NR_setsid
        __NR_setsid,
#endif
#ifdef __NR_setpgid
        __NR_setpgid,
#endif
    };

    const size_t blocked_count = sizeof(blocked_eperm) / sizeof(blocked_eperm[0]);
    for (size_t i = 0U; i < blocked_count; ++i) {
        if (!bpf_deny_syscall(vec, blocked_eperm[i], eperm_act)) {
            return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
        }
    }

    if (!policy->limits.allow_child_procs) {
#ifdef __NR_fork
        if (!bpf_deny_syscall(vec, __NR_fork, eperm_act)) { return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow"); }
#endif
#ifdef __NR_vfork
        if (!bpf_deny_syscall(vec, __NR_vfork, eperm_act)) { return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow"); }
#endif
#ifdef __NR_clone3
        if (!bpf_deny_syscall(vec, __NR_clone3, enosys_act)) { return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow"); }
#endif
#ifdef __NR_clone
        if (!bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0U, 4U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(0))) ||
            !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x00010000U, 1U, 0U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, eperm_act)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)))) {
            return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
        }
#endif
    }

    bool allow_unix_socket = (policy->ipc_mode == TJ_IPC_HOST_ALLOWED) || (policy->ipc_mode == TJ_IPC_ISOLATED && ll_abi >= 9);

#ifdef __NR_ioctl
    uint32_t tiocsti_cmd = 0x5412U;
    uint32_t tioclinux_cmd = 0x541CU;
#ifdef TIOCSTI
    tiocsti_cmd = (uint32_t)TIOCSTI;
#endif
#ifdef TIOCLINUX
    tioclinux_cmd = (uint32_t)TIOCLINUX;
#endif
    if (!bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0U, 5U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(1))) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, tiocsti_cmd, 1U, 0U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, tioclinux_cmd, 0U, 1U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, eperm_act)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)))) {
        return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
    }
#endif

#ifdef __NR_socketpair
    if (allow_unix_socket) {
        if (!bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 0U, 4U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(0))) ||
            !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX, 1U, 0U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, eafno_act)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)))) {
            return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
        }
    } else {
        if (!bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 0U, 8U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(0))) ||
            !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX, 0U, 4U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(1))) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0FU)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 2U, 0U)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, eperm_act)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, eafno_act)) ||
            !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)))) {
            return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
        }
    }
#endif

#ifdef __NR_socket
    bool allow_inet = (policy->net_mode != TJ_NET_NONE);
    bool allow_dgram_inet = (policy->net_mode == TJ_NET_FULL) || (policy->net_mode == TJ_NET_ALLOW_PORTS && ll_abi >= 10 && policy->udp_port_count > 0U);

    if (!bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0U, 11U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(0))) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX, 0U, 1U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, allow_unix_socket ? SECCOMP_RET_ALLOW : eperm_act)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET, 1U, 0U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET6, 0U, 5U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, TJ_ARG_LO(1))) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0FU)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 1U, 0U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_DGRAM, allow_dgram_inet ? 0U : 1U, 1U)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, allow_inet ? SECCOMP_RET_ALLOW : eperm_act)) ||
        !bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, eafno_act))) {
        return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
    }
#endif

    if (!bpf_emit(vec, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW))) {
        return tj_error_set(err, TJ_ERR_INTERNAL, 0, "seccomp BPF buffer overflow");
    }
    return TJ_OK;
}

static tj_status_t add_landlock_path(int ruleset_fd, uint64_t handled_fs, const char *canon_path, tj_path_access_t access, tj_error_t *err) {
    int fd = open(canon_path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "failed to open Landlock path: %s", canon_path);
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        tj_close_fd_safe(&fd);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, saved, "fstat failed on Landlock path: %s", canon_path);
    }

    uint64_t rights = 0U;
    if (access == TJ_PATH_READ) { rights = TJ_LL_FS_READ_RIGHTS; }
    else if (access == TJ_PATH_READ_EXEC) { rights = TJ_LL_FS_EXEC_RIGHTS; }
    else if (access == TJ_PATH_READ_WRITE) { rights = TJ_LL_FS_WRITE_RIGHTS; }
    else {
        tj_close_fd_safe(&fd);
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid path access mode");
    }

    if (!S_ISDIR(st.st_mode)) { rights &= TJ_LL_FS_FILE_ONLY_MASK; }
    rights &= handled_fs;
    if (rights == 0U) {
        tj_close_fd_safe(&fd);
        return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, 0, "empty Landlock access mask for path: %s", canon_path);
    }

    int rc = ll_add_path_rule(ruleset_fd, rights, (int32_t)fd);
    int saved = errno;
    tj_close_fd_safe(&fd);
    if (rc != 0) {
        return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, saved, "landlock_add_rule failed for path: %s", canon_path);
    }
    return TJ_OK;
}

static tj_status_t build_landlock_ruleset(const tj_policy_t *policy, const char *canon_program, int ll_abi, int *out_ruleset_fd, tj_error_t *err) {
    *out_ruleset_fd = -1;
    if (ll_abi < 1) {
        return tj_error_set(err, TJ_ERR_UNSUPPORTED_OS, 0, "Linux Landlock LSM is unavailable (requires Linux 5.13+ with Landlock enabled)");
    }

    uint64_t handled_fs = (1ULL << 13) - 1ULL;
    if (ll_abi >= 2) { handled_fs |= TJ_LL_FS_REFER; }
    if (ll_abi >= 3) { handled_fs |= TJ_LL_FS_TRUNCATE; }
    if (ll_abi >= 5) { handled_fs |= TJ_LL_FS_IOCTL_DEV; }
    if (ll_abi >= 9 && policy->ipc_mode != TJ_IPC_HOST_ALLOWED) { handled_fs |= TJ_LL_FS_RESOLVE_UNIX; }

    uint64_t handled_net = 0U;
    if (policy->net_mode == TJ_NET_NONE) {
        if (ll_abi >= 4) { handled_net |= TJ_LL_NET_BIND_TCP | TJ_LL_NET_CONNECT_TCP; }
        if (ll_abi >= 10) { handled_net |= TJ_LL_NET_BIND_UDP | TJ_LL_NET_CONNECT_SEND_UDP; }
    } else if (policy->net_mode == TJ_NET_ALLOW_PORTS) {
        if (ll_abi < 4) {
            return tj_error_set(err, TJ_ERR_UNSUPPORTED_OS, 0, "TCP port filtering requires Landlock ABI >= 4 (Linux 6.7+)");
        }
        handled_net |= TJ_LL_NET_BIND_TCP | TJ_LL_NET_CONNECT_TCP;
        if (policy->udp_port_count > 0U) {
            if (ll_abi < 10) {
                return tj_error_set(err, TJ_ERR_UNSUPPORTED_OS, 0, "UDP port filtering requires Landlock ABI >= 10 (Linux 7.2+)");
            }
            handled_net |= TJ_LL_NET_BIND_UDP | TJ_LL_NET_CONNECT_SEND_UDP;
        } else if (ll_abi >= 10) {
            handled_net |= TJ_LL_NET_BIND_UDP | TJ_LL_NET_CONNECT_SEND_UDP;
        }
    }

    uint64_t scoped = 0U;
    if (ll_abi >= 6 && policy->ipc_mode != TJ_IPC_HOST_ALLOWED) {
        scoped |= TJ_LL_SCOPE_ABSTRACT_UNIX | TJ_LL_SCOPE_SIGNAL;
    }

    tj_ll_ruleset_attr_t attr = { .handled_access_fs = handled_fs, .handled_access_net = handled_net, .scoped = scoped };
    size_t attr_size = (ll_abi >= 6) ? sizeof(attr) : ((ll_abi >= 4) ? offsetof(tj_ll_ruleset_attr_t, scoped) : offsetof(tj_ll_ruleset_attr_t, handled_access_net));

    int rfd = ll_create_ruleset(&attr, attr_size);
    if (rfd < 0) {
        return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, errno, "landlock_create_ruleset failed");
    }

    tj_status_t pst = add_landlock_path(rfd, handled_fs, canon_program, TJ_PATH_READ_EXEC, err);
    if (pst != TJ_OK) { tj_close_fd_safe(&rfd); return pst; }

    for (size_t i = 0U; i < policy->path_rule_count; ++i) {
        if (policy->path_rules == NULL || policy->path_rules[i].path == NULL) {
            tj_close_fd_safe(&rfd);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in path_rules");
        }
        char canon_rule[TJ_PATH_MAX_LEN];
        tj_status_t cst = tj_path_canonicalize(policy->path_rules[i].path, TJ_PATH_FLAG_MUST_EXIST, canon_rule, sizeof(canon_rule), err);
        if (cst != TJ_OK) { tj_close_fd_safe(&rfd); return cst; }
        tj_status_t ast = add_landlock_path(rfd, handled_fs, canon_rule, policy->path_rules[i].access, err);
        if (ast != TJ_OK) { tj_close_fd_safe(&rfd); return ast; }
    }

    for (size_t i = 0U; i < policy->canary.file_path_count; ++i) {
        if (policy->canary.file_paths == NULL || policy->canary.file_paths[i] == NULL) {
            tj_close_fd_safe(&rfd);
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in canary.file_paths");
        }
        char canon_canary[TJ_PATH_MAX_LEN];
        tj_status_t cst = tj_path_canonicalize(policy->canary.file_paths[i], TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_FILE | TJ_PATH_FLAG_NO_SYMLINKS, canon_canary, sizeof(canon_canary), err);
        if (cst != TJ_OK) { tj_close_fd_safe(&rfd); return cst; }
        tj_status_t ast = add_landlock_path(rfd, handled_fs, canon_canary, TJ_PATH_READ, err);
        if (ast != TJ_OK) { tj_close_fd_safe(&rfd); return ast; }
    }

    if (policy->net_mode == TJ_NET_ALLOW_PORTS) {
        for (size_t i = 0U; i < policy->tcp_connect_port_count; ++i) {
            if (ll_add_net_rule(rfd, TJ_LL_NET_CONNECT_TCP, policy->tcp_connect_ports[i]) != 0) {
                int saved = errno;
                tj_close_fd_safe(&rfd);
                return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, saved, "failed adding TCP connect port rule");
            }
        }
        for (size_t i = 0U; i < policy->tcp_bind_port_count; ++i) {
            if (ll_add_net_rule(rfd, TJ_LL_NET_BIND_TCP, policy->tcp_bind_ports[i]) != 0) {
                int saved = errno;
                tj_close_fd_safe(&rfd);
                return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, saved, "failed adding TCP bind port rule");
            }
        }
        if (policy->udp_port_count > 0U) {
            if (ll_add_net_rule(rfd, TJ_LL_NET_BIND_UDP, 0U) != 0) {
                int saved = errno;
                tj_close_fd_safe(&rfd);
                return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, saved, "failed adding UDP ephemeral bind rule");
            }
            for (size_t i = 0U; i < policy->udp_port_count; ++i) {
                if (ll_add_net_rule(rfd, TJ_LL_NET_BIND_UDP | TJ_LL_NET_CONNECT_SEND_UDP, policy->udp_ports[i]) != 0) {
                    int saved = errno;
                    tj_close_fd_safe(&rfd);
                    return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, saved, "failed adding UDP port rule");
                }
            }
        }
    }

    *out_ruleset_fd = rfd;
    return TJ_OK;
}

static void close_fds_except(int keep_fd, rlim_t max_fd_hint) {
    unsigned int kfd = (keep_fd >= 0) ? (unsigned int)keep_fd : 3U;
    if (kfd > 3U) {
        long rc1 = syscall(__NR_close_range, 3U, kfd - 1U, 0U);
        long rc2 = syscall(__NR_close_range, kfd + 1U, ~0U, 0U);
        if (rc1 == 0 && rc2 == 0) { return; }
    } else {
        long rc = syscall(__NR_close_range, kfd + 1U, ~0U, 0U);
        if (rc == 0) { return; }
    }
    int limit = (max_fd_hint > 65536U || max_fd_hint < 1024U) ? 65536 : (int)max_fd_hint;
    for (int fd = 3; fd < limit; ++fd) {
        if (fd != keep_fd) { close(fd); }
    }
}

static bool apply_child_rlimits(const tj_limits_t *lim) {
    struct rlimit core_lim = { 0U, 0U };
    if (setrlimit(RLIMIT_CORE, &core_lim) != 0) { return false; }

    if (lim->memory_bytes != TJ_LIMIT_UNSET) {
        struct rlimit mem_lim = { (rlim_t)lim->memory_bytes, (rlim_t)lim->memory_bytes };
        if (setrlimit(RLIMIT_AS, &mem_lim) != 0) { return false; }
    }
    if (lim->cpu_seconds != TJ_LIMIT_UNSET) {
        struct rlimit cpu_lim = { (rlim_t)lim->cpu_seconds, (rlim_t)lim->cpu_seconds };
        if (setrlimit(RLIMIT_CPU, &cpu_lim) != 0) { return false; }
    }
    if (lim->fsize_bytes != TJ_LIMIT_UNSET) {
        struct rlimit fs_lim = { (rlim_t)lim->fsize_bytes, (rlim_t)lim->fsize_bytes };
        if (setrlimit(RLIMIT_FSIZE, &fs_lim) != 0) { return false; }
    }
    if (lim->max_fds != TJ_LIMIT_UNSET) {
        struct rlimit fd_lim = { (rlim_t)lim->max_fds, (rlim_t)lim->max_fds };
        if (setrlimit(RLIMIT_NOFILE, &fd_lim) != 0) { return false; }
    }
    if (lim->max_procs != TJ_LIMIT_UNSET) {
        struct rlimit proc_lim = { (rlim_t)lim->max_procs, (rlim_t)lim->max_procs };
        if (setrlimit(RLIMIT_NPROC, &proc_lim) != 0) { return false; }
    }
    return true;
}

static void write_child_err_and_exit(int err_fd, tj_status_t status, int32_t os_err) {
    tj_child_err_t pkt = { .status = status, .os_err = os_err };
    ssize_t unused = write(err_fd, &pkt, sizeof(pkt));
    (void)unused;
    close(err_fd);
    _exit(127);
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0U; }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static tj_status_t append_output_chunk(char **buf, size_t *len, size_t *cap, const char *chunk, size_t chunk_len) {
    if (*len + chunk_len + 1U > *cap) {
        size_t new_cap = (*cap == 0U) ? 4096U : *cap * 2U;
        while (new_cap < *len + chunk_len + 1U) {
            if (new_cap > SIZE_MAX / 2U) { return TJ_ERR_OOM; }
            new_cap *= 2U;
        }
        char *grown = (char *)realloc(*buf, new_cap);
        if (grown == NULL) { return TJ_ERR_OOM; }
        *buf = grown;
        *cap = new_cap;
    }
    memcpy(*buf + *len, chunk, chunk_len);
    *len += chunk_len;
    (*buf)[*len] = '\0';
    return TJ_OK;
}

static void set_nonblock_fd(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) { fcntl(fd, F_SETFL, flags | O_NONBLOCK); }
}

static void cleanup_linux_canary_files(tj_linux_canary_file_t *files, size_t count, int *ifd) {
    tj_close_fd_safe(ifd);
    for (size_t i = 0U; i < count; ++i) {
        if (files[i].created && files[i].canon_path[0] != '\0') {
            unlink(files[i].canon_path);
        }
    }
}

static tj_status_t prepare_linux_canary_files(const tj_policy_t *policy, tj_linux_canary_file_t *files, size_t *out_count, int *out_ifd, tj_error_t *err) {
    *out_count = 0U;
    *out_ifd = -1;
    if (policy->canary.file_path_count == 0U) { return TJ_OK; }
    if (policy->canary.file_path_count > TJ_CANARY_MAX_FILES || policy->canary.file_paths == NULL) {
        return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "invalid canary file count");
    }

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) {
        return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, errno, "inotify_init1 failed");
    }

    for (size_t i = 0U; i < policy->canary.file_path_count; ++i) {
        if (policy->canary.file_paths[i] == NULL) {
            cleanup_linux_canary_files(files, *out_count, &ifd);
            *out_count = 0U;
            return tj_error_set(err, TJ_ERR_INVALID_ARG, 0, "null entry in canary.file_paths");
        }
        tj_status_t cst = tj_path_canonicalize(policy->canary.file_paths[i], TJ_PATH_FLAG_NO_SYMLINKS, files[i].canon_path, sizeof(files[i].canon_path), err);
        if (cst != TJ_OK) {
            cleanup_linux_canary_files(files, *out_count, &ifd);
            *out_count = 0U;
            return cst;
        }

        int fd = open(files[i].canon_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            char tok[TJ_CANARY_TOKEN_LEN + 1U];
            tj_status_t tst = tj_canary_random_token(tok, sizeof(tok), err);
            if (tst != TJ_OK) {
                tj_close_fd_safe(&fd);
                unlink(files[i].canon_path);
                cleanup_linux_canary_files(files, *out_count, &ifd);
                *out_count = 0U;
                return tst;
            }
            char content[128];
            int clen = snprintf(content, sizeof(content), "TINYJAIL_CANARY_SECRET=%s\n", tok);
            tj_secure_zero(tok, sizeof(tok));
            if (clen > 0) {
                ssize_t wr = write(fd, content, (size_t)clen);
                (void)wr;
            }
            tj_secure_zero(content, sizeof(content));
            tj_close_fd_safe(&fd);
            files[i].created = true;
        } else if (errno == EEXIST) {
            struct stat st;
            if (lstat(files[i].canon_path, &st) != 0 || !S_ISREG(st.st_mode)) {
                cleanup_linux_canary_files(files, *out_count, &ifd);
                *out_count = 0U;
                return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "canary file is not a regular file");
            }
            files[i].created = false;
        } else {
            int saved = errno;
            cleanup_linux_canary_files(files, *out_count, &ifd);
            *out_count = 0U;
            return tj_error_set(err, TJ_ERR_IO, saved, "failed creating canary file");
        }

        files[i].wd = inotify_add_watch(ifd, files[i].canon_path, IN_OPEN | IN_ACCESS | IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF);
        if (files[i].wd < 0) {
            int saved = errno;
            if (files[i].created) { unlink(files[i].canon_path); }
            cleanup_linux_canary_files(files, *out_count, &ifd);
            *out_count = 0U;
            return tj_error_set(err, TJ_ERR_SANDBOX_SETUP, saved, "inotify_add_watch failed for canary file");
        }
        *out_count = i + 1U;
    }

    *out_ifd = ifd;
    return TJ_OK;
}

static const char *linux_syscall_name(uint64_t nr) {
    switch (nr) {
#ifdef __NR_open
        case __NR_open: return "open";
#endif
        case __NR_openat: return "openat";
#ifdef __NR_openat2
        case __NR_openat2: return "openat2";
#endif
        case __NR_execve: return "execve";
#ifdef __NR_execveat
        case __NR_execveat: return "execveat";
#endif
#ifdef __NR_newfstatat
        case __NR_newfstatat: return "newfstatat";
#endif
#ifdef __NR_statx
        case __NR_statx: return "statx";
#endif
        case __NR_faccessat: return "faccessat";
        case __NR_mkdirat: return "mkdirat";
        case __NR_unlinkat: return "unlinkat";
        case __NR_renameat: return "renameat";
#ifdef __NR_renameat2
        case __NR_renameat2: return "renameat2";
#endif
#ifdef __NR_socket
        case __NR_socket: return "socket";
#endif
#ifdef __NR_socketpair
        case __NR_socketpair: return "socketpair";
#endif
#ifdef __NR_connect
        case __NR_connect: return "connect";
#endif
#ifdef __NR_bind
        case __NR_bind: return "bind";
#endif
#ifdef __NR_sendto
        case __NR_sendto: return "sendto";
#endif
        case __NR_ptrace: return "ptrace";
        case __NR_clone: return "clone";
#ifdef __NR_fork
        case __NR_fork: return "fork";
#endif
#ifdef __NR_vfork
        case __NR_vfork: return "vfork";
#endif
        case __NR_setsid: return "setsid";
        case __NR_setpgid: return "setpgid";
        case __NR_ioctl: return "ioctl";
        default: return "syscall";
    }
}

static tj_tracee_state_t *find_or_add_tracee(tj_tracee_state_t *table, pid_t pid) {
    tj_tracee_state_t *free_slot = NULL;
    for (size_t i = 0U; i < TJ_MAX_TRACEES; ++i) {
        if (table[i].active && table[i].pid == pid) { return &table[i]; }
        if (!table[i].active && free_slot == NULL) { free_slot = &table[i]; }
    }
    if (free_slot != NULL) {
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->pid = pid;
        free_slot->active = true;
        for (size_t i = 0U; i < TJ_TRACKED_SOCK_FDS; ++i) { free_slot->sock_fds[i] = -1; }
    }
    return free_slot;
}

static void record_tracee_sock_fd(tj_tracee_state_t *st, int fd, int sock_type) {
    if (st == NULL || fd < 0) { return; }
    for (size_t i = 0U; i < TJ_TRACKED_SOCK_FDS; ++i) {
        if (st->sock_fds[i] == fd || st->sock_fds[i] < 0) {
            st->sock_fds[i] = fd;
            st->sock_types[i] = sock_type;
            return;
        }
    }
}

static int lookup_tracee_sock_fd(const tj_tracee_state_t *st, int fd) {
    if (st == NULL || fd < 0) { return SOCK_STREAM; }
    for (size_t i = 0U; i < TJ_TRACKED_SOCK_FDS; ++i) {
        if (st->sock_fds[i] == fd) { return st->sock_types[i]; }
    }
    return SOCK_STREAM;
}

static bool ptrace_read_bytes(pid_t pid, uintptr_t remote_addr, void *out_buf, size_t len) {
    if (remote_addr == 0U || len == 0U) { return false; }
    unsigned char *dst = (unsigned char *)out_buf;
    size_t copied = 0U;
    while (copied < len) {
        uintptr_t cur = remote_addr + copied;
        uintptr_t aligned = cur & ~(uintptr_t)(sizeof(long) - 1U);
        size_t skip = (size_t)(cur - aligned);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)aligned, NULL);
        if (word == -1L && errno != 0) { return false; }
        unsigned char bytes[sizeof(long)];
        memcpy(bytes, &word, sizeof(word));
        for (size_t i = skip; i < sizeof(long) && copied < len; ++i) {
            dst[copied++] = bytes[i];
        }
    }
    return true;
}

static bool ptrace_read_cstr(pid_t pid, uintptr_t remote_addr, char *out_buf, size_t out_cap) {
    if (remote_addr == 0U || out_cap < 2U) { return false; }
    size_t pos = 0U;
    while (pos + 1U < out_cap) {
        uintptr_t cur = remote_addr + pos;
        uintptr_t aligned = cur & ~(uintptr_t)(sizeof(long) - 1U);
        size_t skip = (size_t)(cur - aligned);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)aligned, NULL);
        if (word == -1L && errno != 0) { out_buf[pos] = '\0'; return pos > 0U; }
        unsigned char bytes[sizeof(long)];
        memcpy(bytes, &word, sizeof(word));
        for (size_t i = skip; i < sizeof(long) && pos + 1U < out_cap; ++i) {
            out_buf[pos] = (char)bytes[i];
            if (bytes[i] == 0U) { return true; }
            ++pos;
        }
    }
    out_buf[pos] = '\0';
    return true;
}

static void resolve_tracee_path(pid_t pid, int dirfd, const char *raw_path, char *out_target, size_t out_cap) {
    int max_out = (out_cap > 1U) ? (int)(out_cap - 1U) : 0;
    if (raw_path[0] == '/') {
        tj_error_t ignored;
        if (tj_path_normalize_lexical(raw_path, TJ_PATH_FLAG_ALLOW_TRAVERSAL, out_target, out_cap, &ignored) != TJ_OK) {
            snprintf(out_target, out_cap, "%.*s", max_out, raw_path);
        }
        return;
    }
    char proc_link[64];
    if (dirfd == AT_FDCWD) {
        snprintf(proc_link, sizeof(proc_link), "/proc/%ld/cwd", (long)pid);
    } else {
        snprintf(proc_link, sizeof(proc_link), "/proc/%ld/fd/%d", (long)pid, dirfd);
    }
    char base[TJ_PATH_MAX_LEN];
    ssize_t blen = readlink(proc_link, base, sizeof(base) - 1U);
    if (blen <= 0) {
        snprintf(out_target, out_cap, "%.*s", max_out, raw_path);
        return;
    }
    base[(size_t)blen] = '\0';
    char combined[TJ_PATH_MAX_LEN * 2U + 2U];
    snprintf(combined, sizeof(combined), "%s/%s", base, raw_path);
    tj_error_t ignored;
    if (tj_path_normalize_lexical(combined, TJ_PATH_FLAG_ALLOW_TRAVERSAL, out_target, out_cap, &ignored) != TJ_OK) {
        snprintf(out_target, out_cap, "%.*s", max_out, combined);
    }
}

static void decode_tracee_sockaddr(pid_t pid, tj_tracee_state_t *ts, int sockfd, uintptr_t addr_ptr, uint64_t addrlen, bool is_bind) {
    ts->pending_target[0] = '\0';
    ts->pending_port = 0U;
    ts->pending_kind = is_bind ? TJ_AUDIT_NET_BIND : TJ_AUDIT_NET_CONNECT;

    if (addr_ptr == 0U || addrlen < sizeof(sa_family_t)) { return; }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    size_t to_read = (addrlen > sizeof(ss)) ? sizeof(ss) : (size_t)addrlen;
    if (!ptrace_read_bytes(pid, addr_ptr, &ss, to_read)) { return; }

    int sock_type = lookup_tracee_sock_fd(ts, sockfd);
    if (ss.ss_family == AF_INET && to_read >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&ss;
        char ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &s4->sin_addr, ip, sizeof(ip)) == NULL) { snprintf(ip, sizeof(ip), "0.0.0.0"); }
        ts->pending_port = ntohs(s4->sin_port);
        ts->pending_kind = (sock_type == SOCK_DGRAM) ? TJ_AUDIT_NET_UDP : (is_bind ? TJ_AUDIT_NET_BIND : TJ_AUDIT_NET_CONNECT);
        snprintf(ts->pending_target, sizeof(ts->pending_target), "%s:%u", ip, (unsigned int)ts->pending_port);
    } else if (ss.ss_family == AF_INET6 && to_read >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&ss;
        char ip[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip)) == NULL) { snprintf(ip, sizeof(ip), "::"); }
        ts->pending_port = ntohs(s6->sin6_port);
        ts->pending_kind = (sock_type == SOCK_DGRAM) ? TJ_AUDIT_NET_UDP : (is_bind ? TJ_AUDIT_NET_BIND : TJ_AUDIT_NET_CONNECT);
        snprintf(ts->pending_target, sizeof(ts->pending_target), "[%s]:%u", ip, (unsigned int)ts->pending_port);
    } else if (ss.ss_family == AF_UNIX) {
        const struct sockaddr_un *su = (const struct sockaddr_un *)&ss;
        ts->pending_kind = TJ_AUDIT_IPC;
        size_t path_off = offsetof(struct sockaddr_un, sun_path);
        if (to_read > path_off + 1U && su->sun_path[0] == '\0') {
            snprintf(ts->pending_target, sizeof(ts->pending_target), "@%.*s", (int)(to_read - path_off - 1U), su->sun_path + 1);
        } else if (to_read > path_off) {
            snprintf(ts->pending_target, sizeof(ts->pending_target), "unix:%.*s", (int)(to_read - path_off), su->sun_path);
        }
    }
}

static void handle_tracee_entry(tj_tracee_state_t *ts, uint64_t nr, const uint64_t args[6]) {
    ts->in_syscall = true;
    ts->nr = nr;
    memcpy(ts->args, args, sizeof(ts->args));
    ts->pending_kind = TJ_AUDIT_SYSCALL;
    ts->pending_port = 0U;
    ts->pending_target[0] = '\0';

    char raw_path[TJ_PATH_MAX_LEN];
    if (nr == __NR_openat) {
        uint64_t oflags = args[2];
        ts->pending_kind = ((oflags & (uint64_t)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0U) ? TJ_AUDIT_FS_WRITE : TJ_AUDIT_FS_READ;
        if (ptrace_read_cstr(ts->pid, (uintptr_t)args[1], raw_path, sizeof(raw_path))) {
            resolve_tracee_path(ts->pid, (int)args[0], raw_path, ts->pending_target, sizeof(ts->pending_target));
        }
    } else if (nr == __NR_execve) {
        ts->pending_kind = TJ_AUDIT_FS_EXEC;
        if (ptrace_read_cstr(ts->pid, (uintptr_t)args[0], raw_path, sizeof(raw_path))) {
            resolve_tracee_path(ts->pid, AT_FDCWD, raw_path, ts->pending_target, sizeof(ts->pending_target));
        }
#ifdef __NR_open
    } else if (nr == __NR_open) {
        uint64_t oflags = args[1];
        ts->pending_kind = ((oflags & (uint64_t)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0U) ? TJ_AUDIT_FS_WRITE : TJ_AUDIT_FS_READ;
        if (ptrace_read_cstr(ts->pid, (uintptr_t)args[0], raw_path, sizeof(raw_path))) {
            resolve_tracee_path(ts->pid, AT_FDCWD, raw_path, ts->pending_target, sizeof(ts->pending_target));
        }
#endif
#ifdef __NR_openat2
    } else if (nr == __NR_openat2) {
        uint64_t how_flags = 0U;
        if (ptrace_read_bytes(ts->pid, (uintptr_t)args[2], &how_flags, sizeof(how_flags))) {
            ts->pending_kind = ((how_flags & (uint64_t)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0U) ? TJ_AUDIT_FS_WRITE : TJ_AUDIT_FS_READ;
        } else {
            ts->pending_kind = TJ_AUDIT_FS_READ;
        }
        if (ptrace_read_cstr(ts->pid, (uintptr_t)args[1], raw_path, sizeof(raw_path))) {
            resolve_tracee_path(ts->pid, (int)args[0], raw_path, ts->pending_target, sizeof(ts->pending_target));
        }
#endif
#ifdef __NR_newfstatat
    } else if (nr == __NR_newfstatat || nr == __NR_faccessat) {
        ts->pending_kind = TJ_AUDIT_FS_READ;
        if (ptrace_read_cstr(ts->pid, (uintptr_t)args[1], raw_path, sizeof(raw_path))) {
            resolve_tracee_path(ts->pid, (int)args[0], raw_path, ts->pending_target, sizeof(ts->pending_target));
        }
#endif
    } else if (nr == __NR_mkdirat || nr == __NR_unlinkat || nr == __NR_renameat
#ifdef __NR_renameat2
        || nr == __NR_renameat2
#endif
    ) {
        ts->pending_kind = TJ_AUDIT_FS_WRITE;
        if (ptrace_read_cstr(ts->pid, (uintptr_t)args[1], raw_path, sizeof(raw_path))) {
            resolve_tracee_path(ts->pid, (int)args[0], raw_path, ts->pending_target, sizeof(ts->pending_target));
        }
#ifdef __NR_connect
    } else if (nr == __NR_connect) {
        decode_tracee_sockaddr(ts->pid, ts, (int)args[0], (uintptr_t)args[1], args[2], false);
#endif
#ifdef __NR_bind
    } else if (nr == __NR_bind) {
        decode_tracee_sockaddr(ts->pid, ts, (int)args[0], (uintptr_t)args[1], args[2], true);
#endif
#ifdef __NR_sendto
    } else if (nr == __NR_sendto && args[4] != 0U) {
        decode_tracee_sockaddr(ts->pid, ts, (int)args[0], (uintptr_t)args[4], args[5], false);
#endif
#ifdef __NR_socket
    } else if (nr == __NR_socket) {
        if ((int)args[0] == AF_UNIX) {
            ts->pending_kind = TJ_AUDIT_IPC;
            snprintf(ts->pending_target, sizeof(ts->pending_target), "AF_UNIX");
        } else {
            ts->pending_kind = (((int)args[1] & 0x0F) == SOCK_DGRAM) ? TJ_AUDIT_NET_UDP : TJ_AUDIT_NET_CONNECT;
            snprintf(ts->pending_target, sizeof(ts->pending_target), "domain=%d type=%d", (int)args[0], (int)args[1] & 0x0F);
        }
#endif
    }
}

static void handle_tracee_exit(tj_tracee_state_t *ts, int64_t rval, bool is_err, tj_result_t *result) {
    if (!ts->in_syscall) { return; }
    ts->in_syscall = false;
#ifdef __NR_socket
    if (ts->nr == __NR_socket && !is_err && rval >= 0) {
        record_tracee_sock_fd(ts, (int)rval, (int)ts->args[1] & 0x0F);
        return;
    }
#endif
    if (is_err || rval < 0) {
        int32_t err_no = (int32_t)(-rval);
        if (err_no == EACCES || err_no == EPERM || err_no == EAFNOSUPPORT || err_no == EROFS) {
            const char *sname = linux_syscall_name(ts->nr);
            const char *tgt = (ts->pending_target[0] != '\0') ? ts->pending_target : sname;
            tj_audit_record_event(result, ts->pending_kind, err_no, ts->pending_port, true, sname, tgt);
        }
    }
}

static bool poll_inotify_canary(int ifd, const tj_linux_canary_file_t *files, size_t count, tj_result_t *result) {
    if (ifd < 0) { return false; }
    char evbuf[4096];
    for (;;) {
        ssize_t nr = read(ifd, evbuf, sizeof(evbuf));
        if (nr <= 0) { break; }
        size_t off = 0U;
        while (off + sizeof(struct inotify_event) <= (size_t)nr) {
            struct inotify_event ev;
            memcpy(&ev, evbuf + off, sizeof(ev));
            for (size_t i = 0U; i < count; ++i) {
                if (files[i].wd == ev.wd) {
                    result->canary_triggered = true;
                    snprintf(result->canary_detail, sizeof(result->canary_detail), "canary file accessed: %.*s", 220, files[i].canon_path);
                    return true;
                }
            }
            off += sizeof(struct inotify_event) + (size_t)ev.len;
        }
    }
    return false;
}

tj_status_t tj_run(const tj_policy_t *raw_policy, tj_result_t *result) {
    if (raw_policy == NULL || result == NULL) { return TJ_ERR_INVALID_ARG; }
    tj_result_init(result);
    if (raw_policy->program == NULL || raw_policy->program[0] == '\0' || raw_policy->argv == NULL || raw_policy->argv[0] == NULL) {
        result->status = tj_error_set(&result->error, TJ_ERR_INVALID_ARG, 0, "program and argv[0] are required");
        return result->status;
    }
    if (raw_policy->net_mode == TJ_NET_ALLOW_PORTS &&
        ((raw_policy->tcp_connect_port_count > 0U && raw_policy->tcp_connect_ports == NULL) ||
         (raw_policy->tcp_bind_port_count > 0U && raw_policy->tcp_bind_ports == NULL) ||
         (raw_policy->udp_port_count > 0U && raw_policy->udp_ports == NULL))) {
        result->status = tj_error_set(&result->error, TJ_ERR_INVALID_ARG, 0, "null port array with non-zero port count");
        return result->status;
    }

    tj_workspace_ctx_t ws_ctx;
    tj_policy_t eff_policy;
    tj_path_rule_t ws_rules[256];
    tj_status_t st = tj_workspace_prepare(raw_policy, &ws_ctx, &eff_policy, ws_rules, 256U, &result->error);
    if (st != TJ_OK) { result->status = st; return st; }
    const tj_policy_t *policy = &eff_policy;

    char canon_program[TJ_PATH_MAX_LEN];
    st = tj_path_canonicalize(policy->program, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_FILE, canon_program, sizeof(canon_program), &result->error);
    if (st != TJ_OK) { tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }

    char canon_workdir[TJ_PATH_MAX_LEN];
    canon_workdir[0] = '\0';
    if (policy->working_dir != NULL && policy->working_dir[0] != '\0') {
        st = tj_path_canonicalize(policy->working_dir, TJ_PATH_FLAG_MUST_EXIST | TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_NO_SYMLINKS, canon_workdir, sizeof(canon_workdir), &result->error);
        if (st != TJ_OK) { tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }
    }

    tj_linux_canary_file_t canary_files[TJ_CANARY_MAX_FILES];
    memset(canary_files, 0, sizeof(canary_files));
    size_t canary_file_count = 0U;
    int canary_ifd = -1;
    st = prepare_linux_canary_files(policy, canary_files, &canary_file_count, &canary_ifd, &result->error);
    if (st != TJ_OK) { tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }

    int ll_abi = ll_query_abi();
    int ruleset_fd = -1;
    st = build_landlock_ruleset(policy, canon_program, ll_abi, &ruleset_fd, &result->error);
    if (st != TJ_OK) { cleanup_linux_canary_files(canary_files, canary_file_count, &canary_ifd); tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }

    tj_bpf_vec_t bpf;
    st = build_seccomp_filter(policy, ll_abi, &bpf, &result->error);
    if (st != TJ_OK) { tj_close_fd_safe(&ruleset_fd); cleanup_linux_canary_files(canary_files, canary_file_count, &canary_ifd); tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }

    tj_env_t clean_env;
    tj_canary_env_state_t canary_env;
    memset(&canary_env, 0, sizeof(canary_env));
    st = tj_env_build(policy, NULL, &clean_env, &result->error);
    if (st != TJ_OK) { tj_close_fd_safe(&ruleset_fd); cleanup_linux_canary_files(canary_files, canary_file_count, &canary_ifd); tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }
    st = tj_canary_prepare_env(policy, &clean_env, &canary_env, &result->error);
    if (st != TJ_OK) { tj_env_free(&clean_env); tj_close_fd_safe(&ruleset_fd); cleanup_linux_canary_files(canary_files, canary_file_count, &canary_ifd); tj_workspace_ctx_free(&ws_ctx); result->status = st; return st; }

    int stdin_pipe[2] = { -1, -1 };
    int stdout_pipe[2] = { -1, -1 };
    int stderr_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    if (pipe2(stdout_pipe, O_CLOEXEC) != 0 || pipe2(stderr_pipe, O_CLOEXEC) != 0 || pipe2(err_pipe, O_CLOEXEC) != 0) {
        st = tj_error_set(&result->error, TJ_ERR_IO, errno, "pipe2 failed");
        goto cleanup_pipes;
    }
    if (policy->tty_mode == TJ_TTY_PIPED && pipe2(stdin_pipe, O_CLOEXEC) != 0) {
        st = tj_error_set(&result->error, TJ_ERR_IO, errno, "stdin pipe2 failed");
        goto cleanup_pipes;
    }

    struct rlimit cur_nofile = { 1024U, 1024U };
    if (getrlimit(RLIMIT_NOFILE, &cur_nofile) != 0) { cur_nofile.rlim_cur = 4096U; }

    int prev_subreaper = 0;
    bool has_prev_subreaper = (prctl(PR_GET_CHILD_SUBREAPER, &prev_subreaper, 0, 0, 0) == 0);
    if (has_prev_subreaper) { prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); }

    pid_t expected_ppid = getpid();
    uint64_t start_ms = monotonic_ms();
    pid_t child_pid = fork();
    if (child_pid < 0) {
        st = tj_error_set(&result->error, TJ_ERR_SPAWN_FAILED, errno, "fork failed");
        if (has_prev_subreaper) { prctl(PR_SET_CHILD_SUBREAPER, prev_subreaper, 0, 0, 0); }
        goto cleanup_pipes;
    }

    if (child_pid == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != expected_ppid) { _exit(127); }
        if (setpgid(0, 0) != 0) { write_child_err_and_exit(err_pipe[1], TJ_ERR_SANDBOX_SETUP, errno); }
        if (policy->audit_mode == TJ_AUDIT_NONE) {
            if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) { write_child_err_and_exit(err_pipe[1], TJ_ERR_SANDBOX_SETUP, errno); }
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) { write_child_err_and_exit(err_pipe[1], TJ_ERR_SANDBOX_SETUP, errno); }

        if (canon_workdir[0] != '\0' && chdir(canon_workdir) != 0) {
            write_child_err_and_exit(err_pipe[1], TJ_ERR_PATH_INVALID, errno);
        }
        if (!apply_child_rlimits(&policy->limits)) {
            write_child_err_and_exit(err_pipe[1], TJ_ERR_RESOURCE_LIMIT, errno);
        }

        if (policy->tty_mode == TJ_TTY_PIPED) {
            if (dup2(stdin_pipe[0], STDIN_FILENO) < 0) { write_child_err_and_exit(err_pipe[1], TJ_ERR_IO, errno); }
        }
        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0 || dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
            write_child_err_and_exit(err_pipe[1], TJ_ERR_IO, errno);
        }
        tj_close_fd_safe(&stdin_pipe[0]);
        tj_close_fd_safe(&stdin_pipe[1]);
        tj_close_fd_safe(&stdout_pipe[0]);
        tj_close_fd_safe(&stdout_pipe[1]);
        tj_close_fd_safe(&stderr_pipe[0]);
        tj_close_fd_safe(&stderr_pipe[1]);
        tj_close_fd_safe(&err_pipe[0]);

        if (ll_restrict_self(ruleset_fd) != 0) {
            int saved = errno;
            tj_close_fd_safe(&ruleset_fd);
            write_child_err_and_exit(err_pipe[1], TJ_ERR_SANDBOX_SETUP, saved);
        }
        tj_close_fd_safe(&ruleset_fd);

        close_fds_except(err_pipe[1], cur_nofile.rlim_cur);

        if (policy->audit_mode == TJ_AUDIT_TRACE) {
            if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
                write_child_err_and_exit(err_pipe[1], TJ_ERR_UNSUPPORTED_OS, errno);
            }
        }

        struct sock_fprog prog = { .len = (unsigned short)bpf.len, .filter = bpf.insns };
        if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
            write_child_err_and_exit(err_pipe[1], TJ_ERR_SANDBOX_SETUP, errno);
        }

        execve(canon_program, (char *const *)policy->argv, clean_env.entries);
        write_child_err_and_exit(err_pipe[1], TJ_ERR_SPAWN_FAILED, errno);
    }

    tj_close_fd_safe(&ruleset_fd);
    tj_close_fd_safe(&stdin_pipe[0]);
    tj_close_fd_safe(&stdin_pipe[1]);
    tj_close_fd_safe(&stdout_pipe[1]);
    tj_close_fd_safe(&stderr_pipe[1]);
    tj_close_fd_safe(&err_pipe[1]);

    tj_child_err_t child_err;
    ssize_t err_n = 0;
    do {
        err_n = read(err_pipe[0], &child_err, sizeof(child_err));
    } while (err_n < 0 && errno == EINTR);
    tj_close_fd_safe(&err_pipe[0]);

    if (err_n == (ssize_t)sizeof(child_err)) {
        kill(-child_pid, SIGKILL);
        int tmp_wstatus = 0;
        while (waitpid(child_pid, &tmp_wstatus, 0) < 0 && errno == EINTR) {}
        while (waitpid(-child_pid, NULL, WNOHANG) > 0) {}
        if (has_prev_subreaper) { prctl(PR_SET_CHILD_SUBREAPER, prev_subreaper, 0, 0, 0); }
        st = tj_error_set(&result->error, child_err.status, child_err.os_err, "child confinement or exec failed: %s", strerror(child_err.os_err));
        goto cleanup_pipes;
    }

    tj_tracee_state_t tracees[TJ_MAX_TRACEES];
    memset(tracees, 0, sizeof(tracees));
    int main_wstatus = 0;
    bool main_reaped = false;
    bool audit_tracing = (policy->audit_mode == TJ_AUDIT_TRACE);

    if (audit_tracing) {
        int init_ws = 0;
        pid_t wr = waitpid(child_pid, &init_ws, 0);
        if (wr != child_pid || !WIFSTOPPED(init_ws)) {
            kill(-child_pid, SIGKILL);
            while (waitpid(-child_pid, NULL, WNOHANG) > 0) {}
            if (has_prev_subreaper) { prctl(PR_SET_CHILD_SUBREAPER, prev_subreaper, 0, 0, 0); }
            st = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, errno, "ptrace initial attach failed");
            goto cleanup_pipes;
        }
        unsigned long opts = (unsigned long)(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL);
        if (ptrace(PTRACE_SETOPTIONS, child_pid, 0, (void *)(uintptr_t)opts) != 0) {
            int saved = errno;
            kill(-child_pid, SIGKILL);
            while (waitpid(-child_pid, NULL, WNOHANG) > 0) {}
            if (has_prev_subreaper) { prctl(PR_SET_CHILD_SUBREAPER, prev_subreaper, 0, 0, 0); }
            st = tj_error_set(&result->error, TJ_ERR_UNSUPPORTED_OS, saved, "ptrace PTRACE_SETOPTIONS failed");
            goto cleanup_pipes;
        }
        find_or_add_tracee(tracees, child_pid);
        ptrace(PTRACE_SYSCALL, child_pid, 0, 0);
    }

    set_nonblock_fd(stdout_pipe[0]);
    set_nonblock_fd(stderr_pipe[0]);

    size_t out_cap = 0U;
    size_t err_cap = 0U;
    bool output_limit_hit = false;
    bool oom_hit = false;
    tj_canary_stream_tail_t out_tail;
    tj_canary_stream_tail_t err_tail;
    memset(&out_tail, 0, sizeof(out_tail));
    memset(&err_tail, 0, sizeof(err_tail));
    uint64_t deadline_ms = (policy->limits.wall_seconds != TJ_LIMIT_UNSET) ? (start_ms + policy->limits.wall_seconds * 1000ULL) : 0ULL;

    while (stdout_pipe[0] >= 0 || stderr_pipe[0] >= 0 || (audit_tracing && !main_reaped)) {
        if (audit_tracing) {
            for (;;) {
                int tws = 0;
                pid_t tpid = waitpid(-child_pid, &tws, __WALL | WNOHANG);
                if (tpid <= 0) { break; }
                if (WIFEXITED(tws) || WIFSIGNALED(tws)) {
                    tj_tracee_state_t *ts = find_or_add_tracee(tracees, tpid);
                    if (ts != NULL) { ts->active = false; }
                    if (tpid == child_pid) { main_wstatus = tws; main_reaped = true; }
                    continue;
                }
                if (WIFSTOPPED(tws)) {
                    int sig = WSTOPSIG(tws);
                    tj_tracee_state_t *ts = find_or_add_tracee(tracees, tpid);
                    if (sig == (SIGTRAP | 0x80)) {
                        tj_ptrace_syscall_info_t sinfo;
                        memset(&sinfo, 0, sizeof(sinfo));
                        if (ptrace(TJ_PTRACE_GET_SYSCALL_INFO, tpid, (void *)(uintptr_t)sizeof(sinfo), &sinfo) >= 0 && ts != NULL) {
                            if (sinfo.op == TJ_PTRACE_SYSCALL_INFO_ENTRY) {
                                handle_tracee_entry(ts, sinfo.entry.nr, sinfo.entry.args);
                            } else if (sinfo.op == TJ_PTRACE_SYSCALL_INFO_EXIT) {
                                handle_tracee_exit(ts, sinfo.exit.rval, sinfo.exit.is_error != 0U, result);
                            }
                        }
                        ptrace(PTRACE_SYSCALL, tpid, 0, 0);
                    } else if (sig == SIGTRAP || sig == SIGSTOP) {
                        ptrace(PTRACE_SYSCALL, tpid, 0, 0);
                    } else {
                        ptrace(PTRACE_SYSCALL, tpid, 0, (void *)(uintptr_t)sig);
                    }
                }
            }
            if (main_reaped && stdout_pipe[0] < 0 && stderr_pipe[0] < 0) { break; }
        }

        struct pollfd pfds[3];
        nfds_t nfds = 0U;
        if (canary_ifd >= 0) { pfds[nfds++] = (struct pollfd){ .fd = canary_ifd, .events = POLLIN, .revents = 0 }; }
        if (stdout_pipe[0] >= 0) { pfds[nfds++] = (struct pollfd){ .fd = stdout_pipe[0], .events = POLLIN, .revents = 0 }; }
        if (stderr_pipe[0] >= 0) { pfds[nfds++] = (struct pollfd){ .fd = stderr_pipe[0], .events = POLLIN, .revents = 0 }; }

        int timeout_ms = audit_tracing ? 5 : -1;
        if (deadline_ms > 0ULL) {
            uint64_t now = monotonic_ms();
            if (now >= deadline_ms) {
                result->timed_out = true;
                kill(-child_pid, SIGKILL);
                break;
            }
            uint64_t rem = deadline_ms - now;
            int rem_i = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
            if (timeout_ms < 0 || rem_i < timeout_ms) { timeout_ms = rem_i; }
        }
        if (nfds == 0U) {
            int sleep_ms = (timeout_ms > 0) ? timeout_ms : 5;
            if (poll(NULL, 0U, sleep_ms) < 0 && errno == EINTR) { continue; }
            if (deadline_ms > 0ULL && monotonic_ms() >= deadline_ms) {
                result->timed_out = true;
                kill(-child_pid, SIGKILL);
                break;
            }
            continue;
        }

        int prc = poll(pfds, nfds, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) { continue; }
            break;
        }
        if (prc == 0) {
            if (audit_tracing && (deadline_ms == 0ULL || monotonic_ms() < deadline_ms)) { continue; }
            result->timed_out = true;
            kill(-child_pid, SIGKILL);
            break;
        }

        for (nfds_t i = 0U; i < nfds; ++i) {
            if (pfds[i].revents == 0) { continue; }
            if (pfds[i].fd == canary_ifd) {
                if (!result->canary_triggered && poll_inotify_canary(canary_ifd, canary_files, canary_file_count, result)) {
                    if (policy->canary.kill_on_trigger) {
                        kill(-child_pid, SIGKILL);
                        break;
                    }
                    tj_close_fd_safe(&canary_ifd);
                }
                continue;
            }
            char buf[4096];
            ssize_t r = read(pfds[i].fd, buf, sizeof(buf));
            if (r > 0) {
                size_t chunk_len = (size_t)r;
                if (policy->limits.max_output_bytes != TJ_LIMIT_UNSET) {
                    size_t used = result->stdout_len + result->stderr_len;
                    if (used >= policy->limits.max_output_bytes || chunk_len > policy->limits.max_output_bytes - used) {
                        size_t avail = (used < policy->limits.max_output_bytes) ? (size_t)(policy->limits.max_output_bytes - used) : 0U;
                        if (avail > 0U) {
                            if (pfds[i].fd == stdout_pipe[0]) {
                                append_output_chunk(&result->stdout_data, &result->stdout_len, &out_cap, buf, avail);
                            } else {
                                append_output_chunk(&result->stderr_data, &result->stderr_len, &err_cap, buf, avail);
                            }
                        }
                        output_limit_hit = true;
                        kill(-child_pid, SIGKILL);
                        break;
                    }
                }
                const char *matched_env = NULL;
                tj_canary_stream_tail_t *tail_ptr = (pfds[i].fd == stdout_pipe[0]) ? &out_tail : &err_tail;
                if (!result->canary_triggered && tj_canary_scan_output(&canary_env, tail_ptr, buf, chunk_len, &matched_env)) {
                    result->canary_triggered = true;
                    snprintf(result->canary_detail, sizeof(result->canary_detail), "canary env token leaked in output: %.*s", 200, matched_env);
                    if (policy->canary.kill_on_trigger) {
                        kill(-child_pid, SIGKILL);
                        break;
                    }
                }
                tj_status_t ast = (pfds[i].fd == stdout_pipe[0])
                    ? append_output_chunk(&result->stdout_data, &result->stdout_len, &out_cap, buf, chunk_len)
                    : append_output_chunk(&result->stderr_data, &result->stderr_len, &err_cap, buf, chunk_len);
                if (ast != TJ_OK) {
                    oom_hit = true;
                    kill(-child_pid, SIGKILL);
                    break;
                }
            } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                if (pfds[i].fd == stdout_pipe[0]) { tj_close_fd_safe(&stdout_pipe[0]); }
                else { tj_close_fd_safe(&stderr_pipe[0]); }
            }
        }
        if (output_limit_hit || oom_hit || (result->canary_triggered && policy->canary.kill_on_trigger)) { break; }
    }

    if (!result->canary_triggered) {
        poll_inotify_canary(canary_ifd, canary_files, canary_file_count, result);
    }

    tj_close_fd_safe(&stdout_pipe[0]);
    tj_close_fd_safe(&stderr_pipe[0]);

    int wstatus = main_wstatus;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    pid_t wrc = main_reaped ? child_pid : -1;
    if (!main_reaped) {
        do {
            wrc = wait4(child_pid, &wstatus, 0, &ru);
        } while (wrc < 0 && errno == EINTR);
    }

    kill(-child_pid, SIGKILL);
    while (waitpid(-child_pid, NULL, WNOHANG) > 0) {}
    if (has_prev_subreaper) { prctl(PR_SET_CHILD_SUBREAPER, prev_subreaper, 0, 0, 0); }

    result->wall_time_ms = monotonic_ms() - start_ms;
    if (ru.ru_maxrss > 0) { result->peak_memory_bytes = (uint64_t)ru.ru_maxrss * 1024ULL; }

    if (result->canary_triggered) {
        st = tj_error_set(&result->error, TJ_ERR_CANARY_TRIGGERED, 0, "%s", result->canary_detail);
    } else if (wrc < 0) {
        st = tj_error_set(&result->error, TJ_ERR_INTERNAL, errno, "wait4 failed");
    } else if (result->timed_out) {
        st = tj_error_set(&result->error, TJ_ERR_TIMEOUT, 0, "execution exceeded wall time limit");
    } else if (output_limit_hit) {
        st = tj_error_set(&result->error, TJ_ERR_RESOURCE_LIMIT, 0, "child output exceeded max_output_bytes");
    } else if (oom_hit) {
        st = tj_error_set(&result->error, TJ_ERR_OOM, 0, "out of memory capturing child output");
    } else if (WIFEXITED(wstatus)) {
        result->exit_code = WEXITSTATUS(wstatus);
        if (result->exit_code == 0) {
            st = TJ_OK;
        } else {
            st = tj_error_set(&result->error, TJ_ERR_CHILD_FAILED, 0, "child exited with code %d", result->exit_code);
        }
    } else if (WIFSIGNALED(wstatus)) {
        result->term_signal = WTERMSIG(wstatus);
        st = tj_error_set(&result->error, TJ_ERR_CHILD_FAILED, 0, "child terminated by signal %d", result->term_signal);
    } else {
        st = tj_error_set(&result->error, TJ_ERR_INTERNAL, 0, "unexpected wait status");
    }

cleanup_pipes:
    tj_close_fd_safe(&ruleset_fd);
    tj_close_fd_safe(&stdin_pipe[0]);
    tj_close_fd_safe(&stdin_pipe[1]);
    tj_close_fd_safe(&stdout_pipe[0]);
    tj_close_fd_safe(&stdout_pipe[1]);
    tj_close_fd_safe(&stderr_pipe[0]);
    tj_close_fd_safe(&stderr_pipe[1]);
    tj_close_fd_safe(&err_pipe[0]);
    tj_close_fd_safe(&err_pipe[1]);
    cleanup_linux_canary_files(canary_files, canary_file_count, &canary_ifd);
    tj_canary_env_state_free(&canary_env);
    tj_env_free(&clean_env);
    result->status = st;
    tj_status_t wst = tj_workspace_finish(raw_policy, &ws_ctx, result);
    if (wst != TJ_OK && result->status == TJ_OK) { result->status = wst; }
    tj_workspace_ctx_free(&ws_ctx);
    return result->status;
}
