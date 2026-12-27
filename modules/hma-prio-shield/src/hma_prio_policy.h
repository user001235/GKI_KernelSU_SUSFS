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
	u32 i;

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
		if (caller_user == 0) {
			uidx = &tbl->user0;
		} else {
			uidx = NULL;
			for (i = 0; i < tbl->extra_user_count; ++i) {
				if (tbl->extra_users[i]->user_id == caller_user) {
					uidx = tbl->extra_users[i];
					break;
				}
			}
			if (!uidx)
				return false;
		}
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

#endif /* HMA_PRIO_POLICY_H */
