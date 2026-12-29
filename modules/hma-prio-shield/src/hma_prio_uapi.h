/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HMA_PRIO_UAPI_H
#define HMA_PRIO_UAPI_H

#include <linux/types.h>

#define HMA_PRIO_GENL_NAME      "hma_prio_ctl"
#define HMA_PRIO_GENL_VERSION   1

/* Android per-user application UID range: [user*100000 + 10000, +19999] */
#define HMA_USER_RANGE          100000U
#define HMA_FIRST_APP_ID        10000U
#define HMA_APP_ID_COUNT        10000U
#define HMA_ISOLATED_FIRST_ID   90000U
#define HMA_ISOLATED_LAST_ID    99999U
#define HMA_BITMAP_BYTES        (HMA_APP_ID_COUNT / 8U) /* 1250 bytes */

/*
 * Capacity: 2048 distinct scoped callers x 10,000 target AppIDs = 20,480,000
 * rules (comfortably exceeding 2000 x 2000 = 4,000,000) in ~2.6 MB RAM.
 */
#define HMA_MAX_CALLERS         2048U
#define HMA_MAX_EXTRA_USERS     15U /* User 0 is embedded inline; +15 extra users = 16 total */
#define HMA_ROW_WIRE_BYTES      (4U + HMA_BITMAP_BYTES) /* 1254 bytes */
#define HMA_MAX_ROWS_PER_MSG    40U /* 40 * 1254 = 50,160 bytes < 64KB nlattr limit */

/* Hook bitmask reported in status */
#define HMA_HOOK_GETPRIO        (1U << 0)
#define HMA_HOOK_SETPRIO        (1U << 1)
#define HMA_HOOK_IOPRIO_GET     (1U << 2)
#define HMA_HOOK_IOPRIO_SET     (1U << 3)
#define HMA_HOOKS_ALL           (HMA_HOOK_GETPRIO | HMA_HOOK_SETPRIO | HMA_HOOK_IOPRIO_GET | HMA_HOOK_IOPRIO_SET)

/* Isolated process (90000..99999) handling mode */
#define HMA_ISOLATED_OFF        0U /* Opt-out: do not apply union bitmap to isolated processes */
#define HMA_ISOLATED_UNION      1U /* Default: apply per-user HMA hidden-target union bitmap */

enum hma_prio_cmd {
	HMA_PRIO_CMD_UNSPEC = 0,
	HMA_PRIO_CMD_BEGIN,     /* Start a fresh staging transaction */
	HMA_PRIO_CMD_ADD_ROWS,  /* Append packed [u32 caller_uid + 1250B bitmap] rows */
	HMA_PRIO_CMD_COMMIT,    /* Atomically swap staging table live via RCU */
	HMA_PRIO_CMD_CLEAR,     /* Atomically clear active policy (disable filtering) */
	HMA_PRIO_CMD_STATUS,    /* Query live stats and hook health */
	__HMA_PRIO_CMD_MAX,
};
#define HMA_PRIO_CMD_MAX (__HMA_PRIO_CMD_MAX - 1)

enum hma_prio_attr {
	HMA_PRIO_ATTR_UNSPEC = 0,
	HMA_PRIO_ATTR_TX_ID,         /* u32: transaction ID */
	HMA_PRIO_ATTR_EXPECTED_ROWS, /* u32: required exact unique caller count */
	HMA_PRIO_ATTR_ROWS_BLOB,     /* binary: N * HMA_ROW_WIRE_BYTES */
	HMA_PRIO_ATTR_GEN_STR,       /* string: HMA generation tag (e.g. g123_456) */
	HMA_PRIO_ATTR_ENABLED,       /* u8: 1 if active policy loaded */
	HMA_PRIO_ATTR_HOOKS_MASK,    /* u32: bitmask of active kretprobes */
	HMA_PRIO_ATTR_CALLER_COUNT,  /* u32: active scoped callers */
	HMA_PRIO_ATTR_MAX_CALLERS,   /* u32: compile-time max callers */
	HMA_PRIO_ATTR_HIDDEN_PAIRS,  /* u64: total hidden (caller, target) pairs */
	HMA_PRIO_ATTR_HIT_GETPRIO,   /* u64: intercepted getpriority count */
	HMA_PRIO_ATTR_HIT_SETPRIO,   /* u64: intercepted setpriority count */
	HMA_PRIO_ATTR_HIT_IOPRIO,    /* u64: intercepted ioprio_get/set count */
	HMA_PRIO_ATTR_ISOLATED_MODE, /* u8: HMA_ISOLATED_OFF (0) or HMA_ISOLATED_UNION (1) */
	HMA_PRIO_ATTR_MISSED,        /* four native-endian u32 kretprobe nmissed snapshots */
	__HMA_PRIO_ATTR_MAX,
};
#define HMA_PRIO_ATTR_MAX (__HMA_PRIO_ATTR_MAX - 1)

#endif /* HMA_PRIO_UAPI_H */
