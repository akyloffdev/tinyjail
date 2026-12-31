#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "platform/platform.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef O_PATH
#define O_PATH 010000000
#endif
#define TJ_FICLONE 0x40049409UL

extern char **environ;

int32_t tj_plat_current_os_error(void) {
    return (int32_t)errno;
}

void tj_plat_secure_zero(void *ptr, size_t len) {
    volatile unsigned char *bytes = (volatile unsigned char *)ptr;
    for (size_t i = 0U; i < len; ++i) { bytes[i] = 0U; }
}

void tj_plat_close_fd_safe(int *fd) {
    int saved_errno = errno;
    close(*fd);
    errno = saved_errno;
    *fd = -1;
}

char tj_plat_path_native_sep(void) { return '/'; }
bool tj_plat_path_is_sep(char ch) { return ch == '/'; }
bool tj_plat_path_char_eq(char a, char b) { return a == b; }
bool tj_plat_path_is_root(const char *canon) { return canon[0] == '/' && canon[1] == '\0'; }
size_t tj_plat_path_min_cap(void) { return 2U; }

tj_status_t tj_plat_path_parse_prefix(const char *path, char prefix[4], size_t *prefix_len, size_t *start_idx, bool *is_abs, tj_error_t *err) {
    (void)err;
    if (path[0] == '/') {
        prefix[0] = '/';
        *prefix_len = 1U;
        *start_idx = 1U;
        *is_abs = true;
    }
    return TJ_OK;
}

tj_status_t tj_plat_path_validate_segment(const char *seg, size_t len, tj_error_t *err) {
    (void)seg; (void)len; (void)err;
    return TJ_OK;
}

tj_status_t tj_plat_path_validate_rel_subpath(const char *rel_subpath, tj_error_t *err) {
    if (strchr(rel_subpath, '\\') != NULL) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "backslash rejected in POSIX relative subpath");
    }
    return TJ_OK;
}

static tj_status_t fd_to_canonical_path(int fd, char *out_buf, size_t out_cap, tj_error_t *err) {
    char proc_path[64];
    int n = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (n < 0 || (size_t)n >= sizeof(proc_path)) {
        return tj_error_set(err, TJ_ERR_INTERNAL, 0, "failed to format /proc/self/fd path");
    }
    ssize_t link_len = readlink(proc_path, out_buf, out_cap - 1U);
    if (link_len < 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "readlink on /proc/self/fd failed"); }
    if ((size_t)link_len >= out_cap - 1U) { return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "canonical path exceeds buffer"); }
    out_buf[(size_t)link_len] = '\0';
    return TJ_OK;
}

static tj_status_t check_fd_type(int fd, uint32_t flags, tj_error_t *err) {
    if ((flags & (TJ_PATH_FLAG_REQUIRE_DIR | TJ_PATH_FLAG_REQUIRE_FILE)) == 0U) { return TJ_OK; }
    struct stat st;
    if (fstat(fd, &st) != 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "fstat failed during path validation"); }
    if ((flags & TJ_PATH_FLAG_REQUIRE_DIR) != 0U && !S_ISDIR(st.st_mode)) { return tj_error_set(err, TJ_ERR_PATH_INVALID, ENOTDIR, "path is not a directory"); }
    if ((flags & TJ_PATH_FLAG_REQUIRE_FILE) != 0U && !S_ISREG(st.st_mode)) { return tj_error_set(err, TJ_ERR_PATH_INVALID, EINVAL, "path is not a regular file"); }
    return TJ_OK;
}

static tj_status_t walk_no_symlinks_from_fd(int start_fd, const char *rel_or_tail, size_t start_idx, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    int cur_fd = start_fd;
    size_t len = strlen(rel_or_tail);
    size_t idx = start_idx;
    bool leaf_missing = false;
    char tail_seg[NAME_MAX + 1];
    tail_seg[0] = '\0';

    while (idx < len) {
        while (idx < len && rel_or_tail[idx] == '/') { ++idx; }
        if (idx >= len) { break; }
        size_t start = idx;
        while (idx < len && rel_or_tail[idx] != '/') { ++idx; }
        size_t seg_len = idx - start;
        if (seg_len > NAME_MAX) {
            tj_close_fd_safe(&cur_fd);
            return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "path component exceeds NAME_MAX");
        }
        bool is_last = true;
        for (size_t k = idx; k < len; ++k) {
            if (rel_or_tail[k] != '/') { is_last = false; break; }
        }
        char seg[NAME_MAX + 1];
        memcpy(seg, rel_or_tail + start, seg_len);
        seg[seg_len] = '\0';

        tj_status_t vst = tj_path_validate_segment(seg, seg_len, flags, err);
        if (vst != TJ_OK) { tj_close_fd_safe(&cur_fd); return vst; }
        if (strcmp(seg, ".") == 0) { continue; }

        int next_fd = openat(cur_fd, seg, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int saved = errno;
            if (saved == ENOENT && is_last && (flags & TJ_PATH_FLAG_MUST_EXIST) == 0U && (flags & TJ_PATH_FLAG_REQUIRE_DIR) == 0U) {
                memcpy(tail_seg, seg, seg_len + 1U);
                leaf_missing = true;
                break;
            }
            tj_close_fd_safe(&cur_fd);
            if (saved == ELOOP) { return tj_error_set(err, TJ_ERR_PATH_INVALID, saved, "symlink encountered in strict path"); }
            return tj_error_set(err, TJ_ERR_PATH_INVALID, saved, "failed to resolve path component");
        }
        struct stat st;
        if (fstat(next_fd, &st) != 0) {
            int saved = errno;
            tj_close_fd_safe(&next_fd);
            tj_close_fd_safe(&cur_fd);
            return tj_error_set(err, TJ_ERR_PATH_INVALID, saved, "fstat failed on path component");
        }
        if (S_ISLNK(st.st_mode)) {
            tj_close_fd_safe(&next_fd);
            tj_close_fd_safe(&cur_fd);
            return tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "symlink encountered in strict path");
        }
        if (!is_last && !S_ISDIR(st.st_mode)) {
            tj_close_fd_safe(&next_fd);
            tj_close_fd_safe(&cur_fd);
            return tj_error_set(err, TJ_ERR_PATH_INVALID, ENOTDIR, "intermediate path component is not a directory");
        }
        tj_close_fd_safe(&cur_fd);
        cur_fd = next_fd;
    }

    if (!leaf_missing) {
        tj_status_t tst = check_fd_type(cur_fd, flags, err);
        if (tst != TJ_OK) { tj_close_fd_safe(&cur_fd); return tst; }
    }

    char resolved_dir[TJ_PATH_MAX_LEN];
    tj_status_t pst = fd_to_canonical_path(cur_fd, resolved_dir, sizeof(resolved_dir), err);
    tj_close_fd_safe(&cur_fd);
    if (pst != TJ_OK) { return pst; }

    if (!leaf_missing) {
        size_t rlen = strlen(resolved_dir);
        if (rlen >= out_cap) { return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "output buffer too small"); }
        memcpy(out_buf, resolved_dir, rlen + 1U);
        return TJ_OK;
    }

    int written = (strcmp(resolved_dir, "/") == 0)
        ? snprintf(out_buf, out_cap, "/%s", tail_seg)
        : snprintf(out_buf, out_cap, "%s/%s", resolved_dir, tail_seg);
    if (written < 0 || (size_t)written >= out_cap) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "canonical path exceeds output buffer");
    }
    return TJ_OK;
}

tj_status_t tj_plat_path_canonicalize(const char *raw_path, uint32_t flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    char abs_input[TJ_PATH_MAX_LEN];
    if (raw_path[0] == '/') {
        size_t rlen = strlen(raw_path);
        if (rlen >= sizeof(abs_input)) { return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "path exceeds maximum length"); }
        memcpy(abs_input, raw_path, rlen + 1U);
    } else {
        char cwd[TJ_PATH_MAX_LEN];
        if (getcwd(cwd, sizeof(cwd)) == NULL) { return tj_error_set(err, TJ_ERR_IO, errno, "getcwd failed"); }
        int n = (strcmp(cwd, "/") == 0)
            ? snprintf(abs_input, sizeof(abs_input), "/%s", raw_path)
            : snprintf(abs_input, sizeof(abs_input), "%s/%s", cwd, raw_path);
        if (n < 0 || (size_t)n >= sizeof(abs_input)) { return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "combined path exceeds maximum length"); }
    }

    if ((flags & TJ_PATH_FLAG_NO_SYMLINKS) != 0U) {
        int root_fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (root_fd < 0) { return tj_error_set(err, TJ_ERR_IO, errno, "failed to open root directory"); }
        return walk_no_symlinks_from_fd(root_fd, abs_input, 1U, flags, out_buf, out_cap, err);
    }

    char lex_buf[TJ_PATH_MAX_LEN];
    tj_status_t lst = tj_path_normalize_lexical(abs_input, flags, lex_buf, sizeof(lex_buf), err);
    if (lst != TJ_OK) { return lst; }

    int fd = open(abs_input, O_PATH | O_CLOEXEC);
    if (fd >= 0) {
        tj_status_t tst = check_fd_type(fd, flags, err);
        if (tst != TJ_OK) { tj_close_fd_safe(&fd); return tst; }
        tj_status_t fst = fd_to_canonical_path(fd, out_buf, out_cap, err);
        tj_close_fd_safe(&fd);
        return fst;
    }

    int open_err = errno;
    if (open_err == ENOENT) {
        struct stat lst_st;
        if (lstat(abs_input, &lst_st) == 0 && S_ISLNK(lst_st.st_mode)) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "dangling symlink rejected");
        }
    }
    if (open_err != ENOENT || (flags & TJ_PATH_FLAG_MUST_EXIST) != 0U || (flags & TJ_PATH_FLAG_REQUIRE_DIR) != 0U) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, open_err, "failed to resolve path");
    }

    const char *slash = strrchr(lex_buf, '/');
    if (slash == NULL) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "invalid normalized path"); }
    char parent[TJ_PATH_MAX_LEN];
    size_t parent_len = (slash == lex_buf) ? 1U : (size_t)(slash - lex_buf);
    memcpy(parent, lex_buf, parent_len);
    parent[parent_len] = '\0';
    const char *leaf = slash + 1;
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "invalid leaf segment");
    }

    int pfd = open(parent, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "parent directory does not exist"); }
    char canon_parent[TJ_PATH_MAX_LEN];
    tj_status_t pst = fd_to_canonical_path(pfd, canon_parent, sizeof(canon_parent), err);
    tj_close_fd_safe(&pfd);
    if (pst != TJ_OK) { return pst; }

    int written = (strcmp(canon_parent, "/") == 0)
        ? snprintf(out_buf, out_cap, "/%s", leaf)
        : snprintf(out_buf, out_cap, "%s/%s", canon_parent, leaf);
    if (written < 0 || (size_t)written >= out_cap) {
        return tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "canonical path exceeds buffer");
    }
    return TJ_OK;
}

tj_status_t tj_plat_path_resolve_confined(const char *root_canonical, const char *norm_rel, uint32_t strict_flags, char *out_buf, size_t out_cap, tj_error_t *err) {
    int root_fd = open(root_canonical, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "confined root directory does not exist"); }
    return walk_no_symlinks_from_fd(root_fd, norm_rel, 0U, strict_flags, out_buf, out_cap, err);
}

bool tj_plat_env_key_equal(const char *a, const char *b, size_t len) {
    return memcmp(a, b, len) == 0;
}

bool tj_plat_env_is_valid_char(char ch, size_t index) {
    unsigned char uc = (unsigned char)ch;
    if (index == 0U) { return isalpha(uc) || ch == '_'; }
    return isalnum(uc) || ch == '_';
}

const char *tj_plat_env_lookup_host(const char *name, char *scratch, size_t scratch_cap) {
    (void)scratch; (void)scratch_cap;
    if (environ == NULL || name == NULL) { return NULL; }
    size_t nlen = strlen(name);
    for (size_t i = 0U; environ[i] != NULL; ++i) {
        const char *entry = environ[i];
        if (strlen(entry) > nlen && entry[nlen] == '=' && memcmp(entry, name, nlen) == 0) { return entry + nlen + 1U; }
    }
    return NULL;
}

char tj_plat_env_path_sep(void) { return ':'; }
const char *tj_plat_env_default_path(void) { return "/usr/local/bin:/usr/bin:/bin"; }
bool tj_plat_env_is_abs_path_segment(const char *seg, size_t len) { return len > 0U && seg[0] == '/'; }

const char *const *tj_plat_env_baseline_keys(size_t *out_count) {
    static const char *const keys[] = { "TERM", "LANG", "LC_ALL", "LC_CTYPE" };
    *out_count = sizeof(keys) / sizeof(keys[0]);
    return keys;
}

tj_status_t tj_plat_random_bytes(unsigned char *out_buf, size_t len, tj_error_t *err) {
    size_t got = 0U;
    while (got < len) {
#ifdef __NR_getrandom
        long rc = syscall(__NR_getrandom, out_buf + got, len - got, 0U);
        if (rc > 0) { got += (size_t)rc; continue; }
        if (rc < 0 && errno == EINTR) { continue; }
        if (rc < 0 && errno != ENOSYS) { return tj_error_set(err, TJ_ERR_INTERNAL, errno, "getrandom failed"); }
#endif
        int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (ufd < 0) { return tj_error_set(err, TJ_ERR_INTERNAL, errno, "open /dev/urandom failed"); }
        while (got < len) {
            ssize_t r = read(ufd, out_buf + got, len - got);
            if (r > 0) { got += (size_t)r; continue; }
            if (r < 0 && errno == EINTR) { continue; }
            int saved = errno;
            tj_close_fd_safe(&ufd);
            return tj_error_set(err, TJ_ERR_INTERNAL, saved, "read /dev/urandom failed");
        }
        tj_close_fd_safe(&ufd);
    }
    return TJ_OK;
}

FILE *tj_plat_fopen_write_nofollow(const char *canon_path, tj_error_t *err) {
    int fd = open(canon_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { tj_error_set(err, TJ_ERR_IO, errno, "failed opening policy output file"); return NULL; }
    FILE *fp = fdopen(fd, "wb");
    if (fp == NULL) {
        int saved = errno;
        close(fd);
        tj_error_set(err, TJ_ERR_IO, saved, "fdopen failed");
        return NULL;
    }
    return fp;
}

static tj_status_t hash_and_copy_linux(int src_dir_fd, const char *name, int dst_dir_fd, bool do_copy, uint64_t *out_size, uint64_t *out_hash, tj_error_t *err) {
    int sfd = openat(src_dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "failed opening workspace file safely: %s", name); }
    struct stat st;
    if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int saved = errno;
        tj_close_fd_safe(&sfd);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, saved, "non-regular or symlink file rejected in workspace: %s", name);
    }

    int dfd = -1;
    bool cow_done = false;
    if (do_copy) {
        mode_t mode = (mode_t)(st.st_mode & 0777U);
        if (mode == 0U) { mode = 0600U; }
        dfd = openat(dst_dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (dfd < 0) {
            int saved = errno;
            tj_close_fd_safe(&sfd);
            return tj_error_set(err, TJ_ERR_IO, saved, "failed creating scratch file: %s", name);
        }
        if (ioctl(dfd, TJ_FICLONE, sfd) == 0) { cow_done = true; }
    }

    uint64_t h = 14695981039346656037ULL;
    uint64_t total = 0U;
    unsigned char buf[16384];
    for (;;) {
        ssize_t nr = read(sfd, buf, sizeof(buf));
        if (nr < 0) {
            if (errno == EINTR) { continue; }
            int saved = errno;
            tj_close_fd_safe(&sfd);
            tj_close_fd_safe(&dfd);
            return tj_error_set(err, TJ_ERR_IO, saved, "read failed in workspace");
        }
        if (nr == 0) { break; }
        total += (uint64_t)nr;
        h = tj_ws_fnv1a_step(h, buf, (size_t)nr);
        if (do_copy && !cow_done) {
            size_t off = 0U;
            while (off < (size_t)nr) {
                ssize_t nw = write(dfd, buf + off, (size_t)nr - off);
                if (nw < 0) {
                    if (errno == EINTR) { continue; }
                    int saved = errno;
                    tj_close_fd_safe(&sfd);
                    tj_close_fd_safe(&dfd);
                    return tj_error_set(err, TJ_ERR_IO, saved, "write failed in scratch copy");
                }
                off += (size_t)nw;
            }
        }
    }
    tj_close_fd_safe(&sfd);
    tj_close_fd_safe(&dfd);
    *out_size = total;
    *out_hash = h;
    return TJ_OK;
}

static tj_status_t walk_linux_dir(int src_dir_fd, int dst_dir_fd, const char *rel_prefix, bool do_copy, uint32_t depth, tj_ws_manifest_entry_t **list, size_t *count, size_t *cap, tj_error_t *err) {
    if (depth > TJ_WS_MAX_DEPTH) { return tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "workspace directory depth limit exceeded"); }
    int dup_fd = openat(src_dir_fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dup_fd < 0) { return tj_error_set(err, TJ_ERR_IO, errno, "failed opening directory for workspace walk"); }
    DIR *dir = fdopendir(dup_fd);
    if (dir == NULL) { int saved = errno; close(dup_fd); return tj_error_set(err, TJ_ERR_IO, saved, "fdopendir failed"); }

    tj_status_t st = TJ_OK;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) { continue; }
        char rel[TJ_PATH_MAX_LEN * 2U];
        int rn = (rel_prefix[0] == '\0')
            ? snprintf(rel, sizeof(rel), "%.*s", 512, ent->d_name)
            : snprintf(rel, sizeof(rel), "%.*s/%.*s", (int)(TJ_PATH_MAX_LEN - 1U), rel_prefix, 512, ent->d_name);
        if (rn < 0 || (size_t)rn >= TJ_PATH_MAX_LEN) { st = tj_error_set(err, TJ_ERR_PATH_INVALID, ENAMETOOLONG, "relative path exceeds limit"); break; }

        struct stat lst;
        if (fstatat(src_dir_fd, ent->d_name, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
            st = tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "fstatat failed on workspace entry");
            break;
        }
        if (S_ISLNK(lst.st_mode)) {
            st = tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "symlink rejected in ephemeral workspace: %.*s", 180, rel);
            break;
        }
        if (S_ISDIR(lst.st_mode)) {
            int sub_src = openat(src_dir_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub_src < 0) { st = tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "failed opening subdirectory safely"); break; }
            int sub_dst = -1;
            if (do_copy) {
                mode_t dmode = (mode_t)((lst.st_mode & 0777U) | 0700U);
                if (mkdirat(dst_dir_fd, ent->d_name, dmode) != 0) {
                    int saved = errno; close(sub_src); st = tj_error_set(err, TJ_ERR_IO, saved, "mkdirat failed in scratch workspace"); break;
                }
                sub_dst = openat(dst_dir_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (sub_dst < 0) {
                    int saved = errno; close(sub_src); st = tj_error_set(err, TJ_ERR_IO, saved, "failed opening scratch subdir"); break;
                }
            }
            st = tj_ws_add_manifest_entry(list, count, cap, rel, 0U, 0U, true, err);
            if (st == TJ_OK) { st = walk_linux_dir(sub_src, sub_dst, rel, do_copy, depth + 1U, list, count, cap, err); }
            close(sub_src);
            if (sub_dst >= 0) { close(sub_dst); }
            if (st != TJ_OK) { break; }
        } else if (S_ISREG(lst.st_mode)) {
            uint64_t fsize = 0U, fhash = 0U;
            st = hash_and_copy_linux(src_dir_fd, ent->d_name, dst_dir_fd, do_copy, &fsize, &fhash, err);
            if (st != TJ_OK) { break; }
            st = tj_ws_add_manifest_entry(list, count, cap, rel, fsize, fhash, false, err);
            if (st != TJ_OK) { break; }
        } else {
            st = tj_error_set(err, TJ_ERR_PATH_INVALID, 0, "special file rejected in ephemeral workspace: %.*s", 180, rel);
            break;
        }
    }
    closedir(dir);
    return st;
}

static tj_status_t remove_tree_linux(int dir_fd, uint32_t depth, tj_error_t *err) {
    if (depth > TJ_WS_MAX_DEPTH) { return TJ_ERR_PATH_INVALID; }
    int dup_fd = openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dup_fd < 0) { return TJ_ERR_IO; }
    DIR *dir = fdopendir(dup_fd);
    if (dir == NULL) { close(dup_fd); return TJ_ERR_IO; }

    tj_status_t st = TJ_OK;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) { continue; }
        struct stat lst;
        if (fstatat(dir_fd, ent->d_name, &lst, AT_SYMLINK_NOFOLLOW) != 0) { continue; }
        if (S_ISDIR(lst.st_mode)) {
            int sub = openat(dir_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub < 0 && errno == EACCES) {
                fchmodat(dir_fd, ent->d_name, 0700U, 0);
                sub = openat(dir_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
            if (sub >= 0) { st = remove_tree_linux(sub, depth + 1U, err); close(sub); }
            if (unlinkat(dir_fd, ent->d_name, AT_REMOVEDIR) != 0) {
                if (errno == EACCES) { fchmodat(dir_fd, ent->d_name, 0700U, 0); if (unlinkat(dir_fd, ent->d_name, AT_REMOVEDIR) != 0) { st = TJ_ERR_IO; } }
                else { st = TJ_ERR_IO; }
            }
        } else {
            if (unlinkat(dir_fd, ent->d_name, 0) != 0) {
                if (errno == EACCES) { fchmodat(dir_fd, ".", 0700U, 0); if (unlinkat(dir_fd, ent->d_name, 0) != 0) { st = TJ_ERR_IO; } }
                else { st = TJ_ERR_IO; }
            }
        }
    }
    closedir(dir);
    return st;
}

tj_status_t tj_plat_ws_prepare_scratch(const char *host_workdir, char *scratch_dir, size_t scratch_cap, tj_ws_manifest_entry_t **manifest, size_t *count, size_t *cap, tj_error_t *err) {
    char tmpl[] = "/tmp/tinyjail_ws_XXXXXX";
    char *mk = mkdtemp(tmpl);
    if (mk == NULL) { return tj_error_set(err, TJ_ERR_IO, errno, "mkdtemp failed for scratch workspace"); }
    snprintf(scratch_dir, scratch_cap, "%s", mk);

    int sfd = open(host_workdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int dfd = open(scratch_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0 || dfd < 0) {
        int saved = errno;
        if (sfd >= 0) { close(sfd); }
        if (dfd >= 0) { close(dfd); }
        tj_workspace_discard(scratch_dir, err);
        return tj_error_set(err, TJ_ERR_IO, saved, "failed opening workspace directories");
    }
    tj_status_t st = walk_linux_dir(sfd, dfd, "", true, 0U, manifest, count, cap, err);
    close(sfd);
    close(dfd);
    if (st != TJ_OK) { tj_workspace_discard(scratch_dir, err); return st; }
    return TJ_OK;
}

tj_status_t tj_plat_ws_scan_scratch(const char *scratch_dir, tj_ws_manifest_entry_t **manifest, size_t *count, size_t *cap, tj_error_t *err) {
    int dfd = open(scratch_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) { return tj_error_set(err, TJ_ERR_IO, errno, "failed opening scratch workspace for diff"); }
    tj_status_t st = walk_linux_dir(dfd, -1, "", false, 0U, manifest, count, cap, err);
    close(dfd);
    return st;
}

tj_status_t tj_plat_ws_delete_file(const char *dst_path, tj_error_t *err) {
    struct stat lst;
    if (lstat(dst_path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
            return tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "unsafe target file during delete commit");
        }
        if (unlink(dst_path) != 0) { return tj_error_set(err, TJ_ERR_IO, errno, "unlink failed during commit"); }
    }
    return TJ_OK;
}

tj_status_t tj_plat_ws_ensure_parent_dirs(const char *canon_target, const char *norm_rel, tj_error_t *err) {
    char buf[TJ_PATH_MAX_LEN];
    snprintf(buf, sizeof(buf), "%.*s", (int)(sizeof(buf) - 1U), norm_rel);
    char *last = strrchr(buf, '/');
    if (last == NULL) { return TJ_OK; }
    *last = '\0';

    int cur = open(canon_target, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur < 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "failed opening commit target root"); }

    char *p = buf;
    while (*p != '\0') {
        while (*p == '/') { ++p; }
        if (*p == '\0') { break; }
        char *sep = strchr(p, '/');
        if (sep != NULL) { *sep = '\0'; }
        if (mkdirat(cur, p, 0700) != 0 && errno != EEXIST) {
            int saved = errno; tj_close_fd_safe(&cur);
            return tj_error_set(err, TJ_ERR_IO, saved, "failed creating commit parent directory");
        }
        int next = openat(cur, p, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            int saved = errno; tj_close_fd_safe(&cur);
            return tj_error_set(err, TJ_ERR_PATH_INVALID, saved, "symlink or invalid directory in commit target");
        }
        struct stat st;
        if (fstat(next, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            tj_close_fd_safe(&next); tj_close_fd_safe(&cur);
            return tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "unsafe target directory during commit");
        }
        tj_close_fd_safe(&cur);
        cur = next;
        if (sep == NULL) { break; }
        p = sep + 1;
    }
    tj_close_fd_safe(&cur);
    return TJ_OK;
}

tj_status_t tj_plat_ws_commit_file(const char *src_path, const char *dst_path, tj_error_t *err) {
    int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) { return tj_error_set(err, TJ_ERR_PATH_INVALID, errno, "failed opening scratch file for commit"); }
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "unsafe scratch file during commit");
    }
    struct stat dlst;
    if (lstat(dst_path, &dlst) == 0 && (S_ISLNK(dlst.st_mode) || !S_ISREG(dlst.st_mode))) {
        close(sfd);
        return tj_error_set(err, TJ_ERR_PATH_INVALID, ELOOP, "unsafe destination file during commit");
    }
    mode_t mode = (mode_t)(sst.st_mode & 0777U);
    if (mode == 0U) { mode = 0600U; }
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (dfd < 0) { int saved = errno; close(sfd); return tj_error_set(err, TJ_ERR_IO, saved, "failed opening destination file for commit"); }
    unsigned char buf[16384];
    for (;;) {
        ssize_t nr = read(sfd, buf, sizeof(buf));
        if (nr < 0) { if (errno == EINTR) { continue; } int saved = errno; close(sfd); close(dfd); return tj_error_set(err, TJ_ERR_IO, saved, "read failed during commit"); }
        if (nr == 0) { break; }
        size_t off = 0U;
        while (off < (size_t)nr) {
            ssize_t nw = write(dfd, buf + off, (size_t)nr - off);
            if (nw < 0) { if (errno == EINTR) { continue; } int saved = errno; close(sfd); close(dfd); return tj_error_set(err, TJ_ERR_IO, saved, "write failed during commit"); }
            off += (size_t)nw;
        }
    }
    close(sfd);
    close(dfd);
    return TJ_OK;
}

tj_status_t tj_plat_ws_remove_tree(const char *canon_dir, tj_error_t *err) {
    int fd = open(canon_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { return tj_error_set(err, TJ_ERR_IO, errno, "failed opening scratch dir for discard"); }
    tj_status_t st = remove_tree_linux(fd, 0U, err);
    close(fd);
    if (rmdir(canon_dir) != 0 && st == TJ_OK) { return tj_error_set(err, TJ_ERR_IO, errno, "rmdir failed for scratch dir"); }
    return st;
}
