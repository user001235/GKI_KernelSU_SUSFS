/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HMA_PRIO_POLICY_H
#define HMA_PRIO_POLICY_H

#include <linux/compiler.h>
#include <linux/rcupdate.h>
#include <linux/types.h>
#include "hma_prio_uapi.h"

#define HMA_BITMAP_WORDS   ((HMA_APP_ID_COUNT + 63U) / 64U) /* 157 u64 words */
#define HMA_INVALID_SLOT   0xFFFFU
#define HMA_GEN_STR_MAX    64U

/* Cache-line aligned row to prevent false sharing across cores */
struct hma_caller_row {
	u32 caller_uid;
	u32 hidden_count;
	u64 bits[HMA_BITMAP_WORDS];
} __aligned(64);

struct hma_user_index {
	u32 user_id;
	u32 has_isolated_union;
	u16 slots[HMA_APP_ID_COUNT]; /* O(1) lookup: app_id -> row index */
	u64 isolated_union_bits[HMA_BITMAP_WORDS];
};

struct hma_policy_table {
	struct rcu_head rcu;
	u32 capacity;
	u32 caller_count;
	u32 extra_user_count;
	u8 isolated_mode;
	u64 total_pairs;
	char generation[HMA_GEN_STR_MAX];
	/* User 0 index embedded inline: eliminates 1 pointer dereference on 99.9% of calls */
	struct hma_user_index user0;
	struct hma_user_index *extra_users[HMA_MAX_EXTRA_USERS];
	struct hma_caller_row rows[];
};

struct hma_policy_table *hma_policy_alloc(u32 capacity, const char *generation,
					  u8 isolated_mode);
void hma_policy_free(struct hma_policy_table *tbl);
int hma_policy_add_row(struct hma_policy_table *tbl, u32 caller_uid,
		       const u8 *bitmap_bytes);
void hma_policy_finalize(struct hma_policy_table *tbl);

/*
 * Resolve a raw task UID + optional birth tag (app_index + 1, 0 = untagged)
 * into an effective caller UID:
 *   - Regular app (10000..19999): kept as-is
 *   - SDK sandbox (20000..29999): mapped to owning app (10000 + uid%10000)
 *   - Isolated process (90000..99999): if tagged (>0), mapped to exact owner
 *     app UID in the same Android user; otherwise kept as isolated UID so the
 *     policy table can apply ISOLATED_UNION fallback when enabled.
 */
static __always_inline u32
hma_policy_resolve_caller(u32 raw_uid, u32 tag)
{
	u32 user_id, app_raw;

	if (unlikely(raw_uid > 0x7FFFFFFFU))
		return raw_uid;
	if (likely(raw_uid < HMA_USER_RANGE)) {
		user_id = 0;
		app_raw = raw_uid;
	} else {
		user_id = raw_uid / HMA_USER_RANGE;
		app_raw = raw_uid % HMA_USER_RANGE;
	}

	if (likely(app_raw >= HMA_FIRST_APP_ID &&
		   app_raw < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT))
		return raw_uid;

	if (app_raw >= HMA_SANDBOX_FIRST_ID && app_raw <= HMA_SANDBOX_LAST_ID)
		return user_id * HMA_USER_RANGE + HMA_FIRST_APP_ID +
		       (app_raw - HMA_SANDBOX_FIRST_ID);

	if (app_raw >= HMA_ISOLATED_FIRST_ID && app_raw <= HMA_ISOLATED_LAST_ID &&
	    tag >= 1U && tag <= HMA_APP_ID_COUNT)
		return user_id * HMA_USER_RANGE + HMA_FIRST_APP_ID + (tag - 1U);

	return raw_uid;
}

static __always_inline const struct hma_user_index *
hma_policy_user_index(const struct hma_policy_table *tbl, u32 user_id)
{
	u32 i;

	if (likely(user_id == 0))
		return &tbl->user0;
	for (i = 0; i < tbl->extra_user_count; ++i) {
		if (tbl->extra_users[i]->user_id == user_id)
			return tbl->extra_users[i];
	}
	return NULL;
}

/*
 * Fast O(1) check whether a resolved caller UID has any rules (regular or
 * isolated union) in the active policy table.
 */
static __always_inline bool
hma_policy_caller_active(const struct hma_policy_table *tbl, u32 caller_uid)
{
	u32 caller_user, caller_app_raw;
	const struct hma_user_index *uidx;

	if (unlikely(!tbl || !tbl->caller_count || caller_uid > 0x7FFFFFFFU))
		return false;

	if (likely(caller_uid < HMA_USER_RANGE)) {
		caller_user = 0;
		caller_app_raw = caller_uid;
		uidx = &tbl->user0;
	} else {
		caller_user = caller_uid / HMA_USER_RANGE;
		caller_app_raw = caller_uid % HMA_USER_RANGE;
		uidx = hma_policy_user_index(tbl, caller_user);
		if (!uidx)
			return false;
	}

	if (likely(caller_app_raw >= HMA_FIRST_APP_ID &&
		   caller_app_raw < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT))
		return uidx->slots[caller_app_raw - HMA_FIRST_APP_ID] != HMA_INVALID_SLOT;

	if (tbl->isolated_mode == HMA_ISOLATED_UNION &&
	    caller_app_raw >= HMA_ISOLATED_FIRST_ID &&
	    caller_app_raw <= HMA_ISOLATED_LAST_ID)
		return uidx->has_isolated_union != 0;

	return false;
}

/*
 * Return hidden target count for caller (for directory st_nlink metadata guard).
 * Returns 0 if caller is unscoped or untagged isolated.
 */
static __always_inline u32
hma_policy_caller_hidden_count(const struct hma_policy_table *tbl, u32 caller_uid)
{
	u32 caller_user, caller_app_raw;
	const struct hma_user_index *uidx;
	u16 slot;

	if (unlikely(!tbl || !tbl->caller_count || caller_uid > 0x7FFFFFFFU))
		return 0;

	if (likely(caller_uid < HMA_USER_RANGE)) {
		caller_user = 0;
		caller_app_raw = caller_uid;
		uidx = &tbl->user0;
	} else {
		caller_user = caller_uid / HMA_USER_RANGE;
		caller_app_raw = caller_uid % HMA_USER_RANGE;
		uidx = hma_policy_user_index(tbl, caller_user);
		if (!uidx)
			return 0;
	}

	if (likely(caller_app_raw >= HMA_FIRST_APP_ID &&
		   caller_app_raw < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT)) {
		slot = uidx->slots[caller_app_raw - HMA_FIRST_APP_ID];
		return slot == HMA_INVALID_SLOT ? 0 : tbl->rows[slot].hidden_count;
	}
	return 0;
}

/* Per-parent exact directory count map keyed by parent (dev, ino) */
struct hma_dirstat_parent {
	u64 ino;
	u32 dev;
	u32 count;
	u32 offset;
};

struct hma_dirstat_map {
	u32 parent_count;
	u32 entry_count;
	struct hma_dirstat_parent *parents;
	struct hma_dirstat_entry *entries;
};

void hma_dirstat_free(struct hma_dirstat_map *map);
int hma_dirstat_clone(struct hma_dirstat_map *dst, const struct hma_dirstat_map *src);
int hma_dirstat_append_blob(struct hma_dirstat_map *map, const u8 *blob, u32 blob_len);

/*
 * Return exact hidden subdirectory count for caller under a specific parent
 * directory (dev, ino). Handles both per-user/per-parent isolation and
 * sharedUserId (multiple package dirs owning the same app_id).
 */
static __always_inline u32
hma_policy_caller_hidden_dirstat(const struct hma_policy_table *tbl,
				 u32 caller_uid, const struct hma_dirstat_map *map,
				 u32 dev, u64 ino)
{
	u32 caller_user, caller_app_raw, i, count = 0;
	const struct hma_user_index *uidx;
	const struct hma_dirstat_parent *p = NULL;
	const u64 *bits;
	u16 slot;

	if (unlikely(!tbl || !tbl->caller_count || !map || !map->parent_count ||
		     !map->parents || !map->entries || caller_uid > 0x7FFFFFFFU))
		return 0;

	for (i = 0; i < map->parent_count; ++i) {
		if (map->parents[i].dev == dev && map->parents[i].ino == ino) {
			p = &map->parents[i];
			break;
		}
	}
	if (!p || !p->count)
		return 0;

	if (likely(caller_uid < HMA_USER_RANGE)) {
		caller_user = 0;
		caller_app_raw = caller_uid;
		uidx = &tbl->user0;
	} else {
		caller_user = caller_uid / HMA_USER_RANGE;
		caller_app_raw = caller_uid % HMA_USER_RANGE;
		uidx = hma_policy_user_index(tbl, caller_user);
		if (!uidx)
			return 0;
	}

	if (likely(caller_app_raw >= HMA_FIRST_APP_ID &&
		   caller_app_raw < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT)) {
		slot = uidx->slots[caller_app_raw - HMA_FIRST_APP_ID];
		if (slot == HMA_INVALID_SLOT)
			return 0;
		bits = tbl->rows[slot].bits;
		for (i = 0; i < p->count; ++i) {
			const struct hma_dirstat_entry *e = &map->entries[p->offset + i];

			if (e->app_id < HMA_APP_ID_COUNT &&
			    (bits[e->app_id >> 6] & (1ULL << (e->app_id & 63U))))
				count += e->dir_count;
		}
		return count;
	}
	return 0;
}

/*
 * Always-inlined O(1) lock-free lookup on the syscall hot path.
 * User 0 path executes zero divisions, zero cross-TU calls, and zero extra
 * pointer indirections.
 */
static __always_inline bool
hma_policy_is_hidden(const struct hma_policy_table *tbl,
		     u32 caller_uid, u32 target_uid)
{
	u32 caller_user, caller_app_raw, target_app;
	const struct hma_user_index *uidx;
	bool is_isolated;
	u16 slot;

	if (unlikely(!tbl || !tbl->caller_count))
		return false;

	/* Zero-division, zero-indirection fast path for Android User 0 */
	if (likely(caller_uid < HMA_USER_RANGE && target_uid < HMA_USER_RANGE)) {
		target_app = target_uid - HMA_FIRST_APP_ID;
		if (unlikely(target_app >= HMA_APP_ID_COUNT))
			return false;
		uidx = &tbl->user0;
		caller_app_raw = caller_uid;
	} else {
		u32 target_user;

		if (unlikely(caller_uid > 0x7FFFFFFFU || target_uid > 0x7FFFFFFFU))
			return false;
		caller_user = caller_uid / HMA_USER_RANGE;
		target_user = target_uid / HMA_USER_RANGE;
		if (caller_user != target_user)
			return false;
		target_app = (target_uid % HMA_USER_RANGE) - HMA_FIRST_APP_ID;
		if (unlikely(target_app >= HMA_APP_ID_COUNT))
			return false;
		caller_app_raw = caller_uid % HMA_USER_RANGE;
		uidx = hma_policy_user_index(tbl, caller_user);
		if (!uidx)
			return false;
	}

	if (likely(caller_app_raw >= HMA_FIRST_APP_ID &&
		   caller_app_raw < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT)) {
		is_isolated = false;
	} else if (tbl->isolated_mode == HMA_ISOLATED_UNION &&
		   caller_app_raw >= HMA_ISOLATED_FIRST_ID &&
		   caller_app_raw <= HMA_ISOLATED_LAST_ID) {
		is_isolated = true;
	} else {
		return false;
	}

	if (unlikely(is_isolated))
		return uidx->has_isolated_union &&
		       ((uidx->isolated_union_bits[target_app >> 6] &
			 (1ULL << (target_app & 63U))) != 0);

	slot = uidx->slots[caller_app_raw - HMA_FIRST_APP_ID];
	if (slot == HMA_INVALID_SLOT)
		return false;

	return (tbl->rows[slot].bits[target_app >> 6] &
		(1ULL << (target_app & 63U))) != 0;
}

/*
 * Check whether target_app_id (0..9999) is hidden from caller_uid in caller's
 * own Android user (used for package-name directory hiding where the package
 * name maps to an app_id).
 */
static __always_inline bool
hma_policy_is_hidden_app(const struct hma_policy_table *tbl,
			 u32 caller_uid, u32 target_app_id)
{
	u32 user_id;

	if (unlikely(target_app_id >= HMA_APP_ID_COUNT || caller_uid > 0x7FFFFFFFU))
		return false;
	user_id = likely(caller_uid < HMA_USER_RANGE) ? 0 : (caller_uid / HMA_USER_RANGE);
	return hma_policy_is_hidden(tbl, caller_uid,
				    user_id * HMA_USER_RANGE + HMA_FIRST_APP_ID + target_app_id);
}

/* --- RCU Package Name -> AppID (0..9999) open-addressed hash table --- */
struct hma_pkg_entry {
	u32 hash;
	u32 app_id; /* 0..9999 */
	u16 name_len;
	u16 occupied;
	u32 name_off;
};

struct hma_pkg_table {
	struct rcu_head rcu;
	u32 count;
	u32 data_dir_count;
	struct hma_dirstat_map dir_stats;
	u32 mask;       /* power-of-2 slots - 1 */
	u32 str_used;
	u32 str_cap;
	char *strings;
	struct hma_pkg_entry entries[];
};

struct hma_pkg_table *hma_pkg_table_alloc(u32 capacity);
void hma_pkg_table_free(struct hma_pkg_table *tbl);
int hma_pkg_table_add(struct hma_pkg_table *tbl, const char *name, u16 len, u32 app_id);
bool hma_pkg_table_lookup(const struct hma_pkg_table *tbl, const char *name, u32 len, u32 *out_app_id);

/* --- RCU APK/lib (dev, ino) -> AppID (0..9999) open-addressed hash table --- */
struct hma_apk_entry {
	u64 ino;
	u32 dev;
	u32 app_id; /* 0..9999; HMA_INVALID_SLOT when empty */
};

struct hma_apk_table {
	struct rcu_head rcu;
	u32 count;
	u32 dir_count;
	struct hma_dirstat_map dir_stats;
	u32 mask; /* power-of-2 slots - 1 */
	struct hma_apk_entry entries[];
};

struct hma_apk_table *hma_apk_table_alloc(u32 capacity);
void hma_apk_table_free(struct hma_apk_table *tbl);
int hma_apk_table_add(struct hma_apk_table *tbl, u32 dev, u64 ino, u32 app_id);
bool hma_apk_table_lookup(const struct hma_apk_table *tbl, u32 dev, u64 ino, u32 *out_app_id);
struct hma_apk_table *hma_apk_table_clone_patch(const struct hma_apk_table *base,
						const struct hma_apk_del_wire *dels,
						u32 del_count,
						const struct hma_apk_wire *adds,
						u32 add_count,
						int *err_out);

#endif /* HMA_PRIO_POLICY_H */
