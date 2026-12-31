#ifndef TJ_CORE_ERROR_H
#define TJ_CORE_ERROR_H

#include "tinyjail/tinyjail.h"

#include <stddef.h>
#include <stdint.h>

void tj_error_clear(tj_error_t *err);
tj_status_t tj_error_set(tj_error_t *err, tj_status_t status, int32_t os_error, const char *fmt, ...);
int32_t tj_current_os_error(void);
void tj_secure_zero(void *ptr, size_t len);
void tj_free_zeroed(void *ptr, size_t len);
void tj_close_fd_safe(int *fd);

#endif
