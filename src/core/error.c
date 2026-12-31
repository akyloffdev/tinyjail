#include "core/error.h"
#include "platform/platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

void tj_error_clear(tj_error_t *err) {
    if (err == NULL) { return; }
    err->status = TJ_OK;
    err->os_error = 0;
    err->message[0] = '\0';
}

tj_status_t tj_error_set(tj_error_t *err, tj_status_t status, int32_t os_error, const char *fmt, ...) {
    if (err == NULL) { return status; }
    err->status = status;
    err->os_error = os_error;
    if (fmt == NULL) {
        snprintf(err->message, sizeof(err->message), "%s", tj_status_string(status));
        return status;
    }
    va_list args;
    va_start(args, fmt);
    int written = vsnprintf(err->message, sizeof(err->message), fmt, args);
    va_end(args);
    if (written < 0) {
        snprintf(err->message, sizeof(err->message), "%s", tj_status_string(status));
    }
    return status;
}

int32_t tj_current_os_error(void) {
    return tj_plat_current_os_error();
}

void tj_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) { return; }
    tj_plat_secure_zero(ptr, len);
}

void tj_free_zeroed(void *ptr, size_t len) {
    if (ptr == NULL) { return; }
    tj_secure_zero(ptr, len);
    free(ptr);
}

void tj_close_fd_safe(int *fd) {
    if (fd == NULL || *fd < 0) { return; }
    tj_plat_close_fd_safe(fd);
}
