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
#define HMA_SANDBOX_FIRST_ID    20000U
#define HMA_SANDBOX_LAST_ID     29999U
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

/* Package & APK tracking limits */
#define HMA_MAX_PACKAGES        8192U
#define HMA_MAX_APKS            8192U
#define HMA_PKG_NAME_MAX        192U
#define HMA_MAX_APKS_PER_MSG    1024U /* 1024 * 16 = 16,384 bytes */
#define HMA_MAX_PKG_BLOB_BYTES  49152U
#define HMA_DIR_DETAIL_MAX      192U
#define HMA_DEGRADE_REASON_MAX  192U
#define HMA_MAX_DIR_USERS       64U
#define HMA_MAX_DIRSTAT_PARENTS 256U
#define HMA_MAX_DIRSTAT_BLOB    49152U
#define HMA_MAX_DIRSTAT_TOTAL_ENTRIES 65536U

/* Wire record for APK/lib inode -> owning app_id (0..9999) */
struct hma_apk_wire {
	__u32 dev;    /* stat() st_dev encoding: (minor & 0xff) | (major << 8) | ((minor & ~0xff) << 12) */
	__u32 app_id; /* 0..9999 (uid % 100000 - 10000) */
	__u64 ino;    /* inode number */
};

/* Wire record for deleting an APK/lib inode during incremental patch */
struct hma_apk_del_wire {
	__u32 dev;
	__u32 reserved;
	__u64 ino;
};

/* Sparse per-parent directory subdir counts by app_id (exact st_nlink guard) */
struct hma_dirstat_parent_hdr {
	__u32 dev;   /* stat() st_dev encoding matching hma_encode_dev() */
	__u32 count; /* number of immediately following struct hma_dirstat_entry items */
	__u64 ino;   /* parent directory inode number */
};

struct hma_dirstat_entry {
	__u16 app_id;    /* 0..9999 */
	__u16 dir_count; /* >0: top-level subdirs under this parent owned by app_id */
};

/* Hook bitmask reported in status (bits 0..3 remain 0xf for HMA-OSS ACK compatibility) */
#define HMA_HOOK_GETPRIO        (1U << 0)
#define HMA_HOOK_SETPRIO        (1U << 1)
#define HMA_HOOK_IOPRIO_GET     (1U << 2)
#define HMA_HOOK_IOPRIO_SET     (1U << 3)
#define HMA_HOOKS_ALL           (HMA_HOOK_GETPRIO | HMA_HOOK_SETPRIO | HMA_HOOK_IOPRIO_GET | HMA_HOOK_IOPRIO_SET)

/* Extended kernel feature hooks (bits 4..7) */
#define HMA_HOOK_COMMIT_CREDS   (1U << 4) /* Birth-tag & isolated process owner tracking */
#define HMA_HOOK_VFS_OPEN       (1U << 5) /* APK/lib open attribution for isolated processes */
#define HMA_HOOK_LOOKUP         (1U << 6) /* Data/user_de/ART/Android/cgroup path hiding */
#define HMA_HOOK_DIR_GUARD      (1U << 7) /* Directory getattr metadata & readdir filtering */

/* Independent capability degradation bits */
#define HMA_DEG_GETPRIO         (1U << 0)
#define HMA_DEG_SETPRIO         (1U << 1)
#define HMA_DEG_IOPRIO_GET      (1U << 2)
#define HMA_DEG_IOPRIO_SET      (1U << 3)
#define HMA_DEG_COMMIT_CREDS    (1U << 4)
#define HMA_DEG_VFS_OPEN        (1U << 5)
#define HMA_DEG_LOOKUP          (1U << 6)
#define HMA_DEG_DO_FILP_OPEN    (1U << 7)
#define HMA_DEG_DIR_GUARD       (1U << 8)

/* Isolated process (90000..99999) handling mode */
#define HMA_ISOLATED_OFF        0U /* Opt-out: do not apply union fallback to untagged isolated processes */
#define HMA_ISOLATED_UNION      1U /* Default: exact tag first, union bitmap fallback when untagged */

/* Query result codes for HMA_PRIO_CMD_QUERY */
#define HMA_QUERY_VISIBLE       0U
#define HMA_QUERY_HIDDEN        1U
#define HMA_QUERY_UNSCOPED      2U
#define HMA_QUERY_PKG_NOT_FOUND 3U

/* Directory guard category indices in HMA_PRIO_ATTR_DIR_CATS[4] */
#define HMA_DIR_CAT_STAT        0U
#define HMA_DIR_CAT_DATA        1U
#define HMA_DIR_CAT_EXT         2U
#define HMA_DIR_CAT_CGROUP      3U
#define HMA_DIR_CAT_COUNT       4U

enum hma_prio_cmd {
	HMA_PRIO_CMD_UNSPEC = 0,
	HMA_PRIO_CMD_BEGIN,       /* Start a fresh staging transaction */
	HMA_PRIO_CMD_ADD_ROWS,    /* Append packed [u32 caller_uid + 1250B bitmap] rows */
	HMA_PRIO_CMD_COMMIT,      /* Atomically swap staging table (and optional joint pkg table) live via RCU */
	HMA_PRIO_CMD_CLEAR,       /* Atomically clear active policy (disable filtering) */
	HMA_PRIO_CMD_STATUS,      /* Query live stats, directory breakdown, and degradation status */
	HMA_PRIO_CMD_PKG_BEGIN,   /* Start staging package->app_id table (optionally bound to TX_ID) */
	HMA_PRIO_CMD_PKG_ADD,     /* Append packed [u32 app_id][u16 len][name] entries */
	HMA_PRIO_CMD_PKG_COMMIT,  /* Atomically swap standalone package table live via RCU */
	HMA_PRIO_CMD_APK_BEGIN,   /* Start staging (dev, ino)->app_id APK table */
	HMA_PRIO_CMD_APK_ADD,     /* Append struct hma_apk_wire array */
	HMA_PRIO_CMD_APK_COMMIT,  /* Atomically swap APK table live via RCU */
	HMA_PRIO_CMD_DIR_REFRESH, /* Scan/prune/attach VFS parent directory guards & return detail */
	HMA_PRIO_CMD_APK_PATCH,   /* Incremental copy-on-write add/delete patch on active APK table */
	HMA_PRIO_CMD_QUERY,       /* Standalone rule query for caller UID + target UID/package */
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
	HMA_PRIO_ATTR_HOOKS_MASK,    /* u32: bitmask of active kprobes/kretprobes/guards */
	HMA_PRIO_ATTR_CALLER_COUNT,  /* u32: active scoped callers */
	HMA_PRIO_ATTR_MAX_CALLERS,   /* u32: compile-time max callers */
	HMA_PRIO_ATTR_HIDDEN_PAIRS,  /* u64: total hidden (caller, target) pairs */
	HMA_PRIO_ATTR_HIT_GETPRIO,   /* u64: intercepted getpriority count */
	HMA_PRIO_ATTR_HIT_SETPRIO,   /* u64: intercepted setpriority count */
	HMA_PRIO_ATTR_HIT_IOPRIO,    /* u64: intercepted ioprio_get/set count */
	HMA_PRIO_ATTR_ISOLATED_MODE, /* u8: HMA_ISOLATED_OFF (0) or HMA_ISOLATED_UNION (1) */
	HMA_PRIO_ATTR_MISSED,        /* four native-endian u32 kretprobe nmissed snapshots */
	HMA_PRIO_ATTR_PKG_BLOB,      /* binary: packed [u32 app_id][u16 len][name] records */
	HMA_PRIO_ATTR_APK_BLOB,      /* binary: N * sizeof(struct hma_apk_wire) */
	HMA_PRIO_ATTR_PKG_COUNT,     /* u32: active tracked packages */
	HMA_PRIO_ATTR_APK_COUNT,     /* u32: active tracked APK/lib inodes */
	HMA_PRIO_ATTR_DIR_COUNT,     /* u32: active VFS parent guards */
	HMA_PRIO_ATTR_HIT_DIR,       /* u64: hidden directory/path lookup/open/readdir count */
	HMA_PRIO_ATTR_HIT_STAT,      /* u64: adjusted directory getattr metadata count */
	HMA_PRIO_ATTR_TAG_NAMED,     /* u64: isolated processes attributed via APK/birth tag */
	/* v1.0.19 extensions */
	HMA_PRIO_ATTR_APK_DEL_BLOB,  /* binary: N * sizeof(struct hma_apk_del_wire) */
	HMA_PRIO_ATTR_DIR_CATS,      /* four native-endian u32 counts: [stat, data, ext, cgroup] */
	HMA_PRIO_ATTR_DIR_ADDED,     /* u32: guards attached during last dir refresh */
	HMA_PRIO_ATTR_DIR_PRUNED,    /* u32: stale guards pruned during last dir refresh */
	HMA_PRIO_ATTR_DIR_ERRORS,    /* u32: errors during last dir refresh */
	HMA_PRIO_ATTR_DIR_DETAIL,    /* string: summary of dir refresh errors/status */
	HMA_PRIO_ATTR_DEGRADE_MASK,  /* u32: HMA_DEG_* capability degradation bitmask */
	HMA_PRIO_ATTR_DEGRADE_REASON,/* string: human-readable degraded capabilities */
	HMA_PRIO_ATTR_QUERY_CALLER,  /* u32: raw caller UID to query */
	HMA_PRIO_ATTR_QUERY_TARGET,  /* u32: optional target UID to query */
	HMA_PRIO_ATTR_QUERY_PKG,     /* string: optional target package name to query */
	HMA_PRIO_ATTR_QUERY_RESULT,  /* u8: HMA_QUERY_* */
	HMA_PRIO_ATTR_QUERY_RESOLVED,/* u32: resolved effective caller UID */
	HMA_PRIO_ATTR_QUERY_HIDDEN_COUNT, /* u32: caller hidden target count */
	HMA_PRIO_ATTR_QUERY_APP_ID,  /* u32: resolved target app_id (0..9999 or HMA_INVALID_SLOT) */
	HMA_PRIO_ATTR_APK_DIR_COUNT, /* u32: actual distinct APK install dirs tracked under /data/app */
	HMA_PRIO_ATTR_DATA_DIR_COUNT,/* u32: actual distinct app data dirs tracked under /data/{data,user,user_de} */
	HMA_PRIO_ATTR_USER_IDS,      /* binary: optional array of u32 Android user IDs from userspace */
	HMA_PRIO_ATTR_APK_DIR_STATS, /* binary: packed hma_dirstat_parent_hdr + hma_dirstat_entry[] for /data/app */
	HMA_PRIO_ATTR_DATA_DIR_STATS,/* binary: packed hma_dirstat_parent_hdr + hma_dirstat_entry[] per data parent */
	__HMA_PRIO_ATTR_MAX,
};
#define HMA_PRIO_ATTR_MAX (__HMA_PRIO_ATTR_MAX - 1)

#endif /* HMA_PRIO_UAPI_H */
