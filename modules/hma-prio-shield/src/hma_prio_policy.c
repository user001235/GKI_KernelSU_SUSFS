// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_policy.c - Compact O(1) per-caller 10,000-bit AppID matrix.
 *
 * User 0's index is embedded directly inside struct hma_policy_table to
 * eliminate pointer chasing on the hot path; additional Android users
 * (work profile / dual apps) allocate on demand up to HMA_MAX_EXTRA_USERS.
 */

#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include "hma_prio_policy.h"

static inline bool hma_is_app_uid(u32 uid)
{
	u32 app_id;

	if (likely(uid < HMA_USER_RANGE))
		return uid >= HMA_FIRST_APP_ID &&
		       uid < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT;
	if (uid > 0x7FFFFFFFU)
		return false;
	app_id = uid % HMA_USER_RANGE;
	return app_id >= HMA_FIRST_APP_ID &&
	       app_id < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT;
}

static struct hma_user_index *hma_get_or_alloc_user(struct hma_policy_table *tbl,
						    u32 user_id)
{
	u32 i;
	struct hma_user_index *idx;

	if (user_id == 0)
		return &tbl->user0;

	for (i = 0; i < tbl->extra_user_count; ++i) {
		if (tbl->extra_users[i]->user_id == user_id)
			return tbl->extra_users[i];
	}
	if (tbl->extra_user_count >= HMA_MAX_EXTRA_USERS)
		return NULL;

	idx = kvzalloc(sizeof(*idx), GFP_KERNEL);
	if (!idx)
		return NULL;
	idx->user_id = user_id;
	memset(idx->slots, 0xFF, sizeof(idx->slots)); /* HMA_INVALID_SLOT */
	tbl->extra_users[tbl->extra_user_count++] = idx;
	return idx;
}

struct hma_policy_table *hma_policy_alloc(u32 capacity, const char *generation,
					  u8 isolated_mode)
{
	struct hma_policy_table *tbl;
	size_t bytes;

	if (capacity == 0 || capacity > HMA_MAX_CALLERS)
		capacity = HMA_MAX_CALLERS;

	bytes = struct_size(tbl, rows, capacity);
	tbl = kvzalloc(bytes, GFP_KERNEL);
	if (!tbl)
		return NULL;

	tbl->capacity = capacity;
	tbl->isolated_mode = (isolated_mode == HMA_ISOLATED_UNION) ? HMA_ISOLATED_UNION : HMA_ISOLATED_OFF;
	tbl->user0.user_id = 0;
	memset(tbl->user0.slots, 0xFF, sizeof(tbl->user0.slots));
	if (generation && generation[0])
		strscpy(tbl->generation, generation, sizeof(tbl->generation));
	return tbl;
}

void hma_policy_free(struct hma_policy_table *tbl)
{
	u32 i;

	if (!tbl)
		return;
	for (i = 0; i < tbl->extra_user_count; ++i)
		kvfree(tbl->extra_users[i]);
	kvfree(tbl);
}

int hma_policy_add_row(struct hma_policy_table *tbl, u32 caller_uid,
		       const u8 *bitmap_bytes)
{
	struct hma_user_index *uidx;
	struct hma_caller_row *row;
	u32 user_id, app_idx, slot, w;
	u32 count = 0;

	if (!tbl || !bitmap_bytes || !hma_is_app_uid(caller_uid))
		return -EINVAL;

	user_id = caller_uid / HMA_USER_RANGE;
	app_idx = (caller_uid % HMA_USER_RANGE) - HMA_FIRST_APP_ID;

	uidx = hma_get_or_alloc_user(tbl, user_id);
	if (!uidx)
		return -ENOSPC;

	slot = uidx->slots[app_idx];
	if (slot == HMA_INVALID_SLOT) {
		if (tbl->caller_count >= tbl->capacity)
			return -ENOSPC;
		slot = tbl->caller_count++;
		uidx->slots[app_idx] = (u16)slot;
	} else {
		/* Replacing an existing caller row within the same transaction */
		tbl->total_pairs -= tbl->rows[slot].hidden_count;
	}

	row = &tbl->rows[slot];
	row->caller_uid = caller_uid;
	memset(row->bits, 0, sizeof(row->bits));
	memcpy(row->bits, bitmap_bytes, HMA_BITMAP_BYTES);

	/* Never hide a caller from itself even if userspace sent a dirty bit */
	row->bits[app_idx >> 6] &= ~(1ULL << (app_idx & 63U));

	/* Clear trailing unused bits beyond HMA_APP_ID_COUNT (10000 % 64 = 16) */
	row->bits[HMA_BITMAP_WORDS - 1] &= (1ULL << (HMA_APP_ID_COUNT & 63U)) - 1ULL;

	for (w = 0; w < HMA_BITMAP_WORDS; ++w)
		count += hweight64(row->bits[w]);

	row->hidden_count = count;
	tbl->total_pairs += count;
	return 0;
}

static void hma_clear_union(struct hma_user_index *uidx)
{
	uidx->has_isolated_union = 0;
	memset(uidx->isolated_union_bits, 0, sizeof(uidx->isolated_union_bits));
}

void hma_policy_finalize(struct hma_policy_table *tbl)
{
	u32 u, r, w;

	if (!tbl)
		return;

	hma_clear_union(&tbl->user0);
	for (u = 0; u < tbl->extra_user_count; ++u)
		hma_clear_union(tbl->extra_users[u]);

	if (tbl->isolated_mode != HMA_ISOLATED_UNION)
		return;

	for (r = 0; r < tbl->caller_count; ++r) {
		u32 user_id = tbl->rows[r].caller_uid / HMA_USER_RANGE;
		struct hma_user_index *uidx = NULL;

		if (user_id == 0) {
			uidx = &tbl->user0;
		} else {
			for (u = 0; u < tbl->extra_user_count; ++u) {
				if (tbl->extra_users[u]->user_id == user_id) {
					uidx = tbl->extra_users[u];
					break;
				}
			}
		}
		if (!uidx || !tbl->rows[r].hidden_count)
			continue;

		uidx->has_isolated_union = 1;
		for (w = 0; w < HMA_BITMAP_WORDS; ++w)
			uidx->isolated_union_bits[w] |= tbl->rows[r].bits[w];
	}
}
