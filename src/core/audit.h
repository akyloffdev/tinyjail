#ifndef TJ_CORE_AUDIT_H
#define TJ_CORE_AUDIT_H

#include "core/error.h"

#include <stdbool.h>
#include <stdint.h>

tj_status_t tj_audit_record_event(tj_result_t *result, tj_audit_kind_t kind, int32_t os_error, uint16_t port, bool blocked, const char *syscall_name, const char *target);
const char *tj_audit_kind_string(tj_audit_kind_t kind);

#endif
