// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_policy.c - Compact O(1) per-caller 10,000-bit AppID matrix,
 * plus RCU open-addressed hash tables for package->app_id and APK (dev,ino)->app_id.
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

/* --- Per-parent exact directory subdir count map (for st_nlink guard) --- */

void hma_dirstat_free(struct hma_dirstat_map *map)
{
	if (!map)
		return;
	kvfree(map->parents);
	kvfree(map->entries);
	map->parents = NULL;
	map->entries = NULL;
	map->parent_count = 0;
	map->entry_count = 0;
}

int hma_dirstat_clone(struct hma_dirstat_map *dst, const struct hma_dirstat_map *src)
{
	if (!dst)
		return -EINVAL;
	dst->parents = NULL;
	dst->entries = NULL;
	dst->parent_count = 0;
	dst->entry_count = 0;
	if (!src || !src->parent_count)
		return 0;

	dst->parents = kvzalloc((size_t)src->parent_count * sizeof(*dst->parents), GFP_KERNEL);
	if (!dst->parents)
		return -ENOMEM;
	memcpy(dst->parents, src->parents, (size_t)src->parent_count * sizeof(*dst->parents));
	dst->parent_count = src->parent_count;

	if (src->entry_count) {
		dst->entries = kvzalloc((size_t)src->entry_count * sizeof(*dst->entries), GFP_KERNEL);
		if (!dst->entries) {
			hma_dirstat_free(dst);
			return -ENOMEM;
		}
		memcpy(dst->entries, src->entries, (size_t)src->entry_count * sizeof(*dst->entries));
		dst->entry_count = src->entry_count;
	}
	return 0;
}

static bool hma_dirstat_has_parent(const struct hma_dirstat_parent *parents, u32 count,
				   u32 dev, u64 ino)
{
	u32 i;

	for (i = 0; i < count; ++i) {
		if (parents[i].dev == dev && parents[i].ino == ino)
			return true;
	}
	return false;
}

int hma_dirstat_append_blob(struct hma_dirstat_map *map, const u8 *blob, u32 blob_len)
{
	struct hma_dirstat_parent *new_parents = NULL;
	struct hma_dirstat_entry *new_entries = NULL;
	u32 off = 0, add_parents = 0, add_entries = 0;
	u32 total_parents, total_entries, p_idx, e_idx;

	if (!map)
		return -EINVAL;
	if (!blob_len)
		return 0;
	if (!blob)
		return -EINVAL;

	/* Pass 1: validate entire blob before mutating map */
	while (off < blob_len) {
		struct hma_dirstat_parent_hdr hdr;
		u32 i, prev_app = 0;

		if (blob_len - off < sizeof(hdr))
			return -EINVAL;
		memcpy(&hdr, blob + off, sizeof(hdr));
		off += sizeof(hdr);

		if (hdr.ino == 0 || hdr.count > HMA_APP_ID_COUNT)
			return -EINVAL;
		if (hdr.count > (blob_len - off) / sizeof(struct hma_dirstat_entry))
			return -EINVAL;
		if (add_parents >= HMA_MAX_DIRSTAT_PARENTS ||
		    map->parent_count > HMA_MAX_DIRSTAT_PARENTS - add_parents - 1U)
			return -ENOSPC;
		if (hma_dirstat_has_parent(map->parents, map->parent_count, hdr.dev, hdr.ino))
			return -EINVAL;
		if (add_entries > HMA_MAX_DIRSTAT_TOTAL_ENTRIES - hdr.count ||
		    map->entry_count > HMA_MAX_DIRSTAT_TOTAL_ENTRIES - add_entries - hdr.count)
			return -ENOSPC;

		for (i = 0; i < hdr.count; ++i) {
			struct hma_dirstat_entry e;

			memcpy(&e, blob + off + i * sizeof(e), sizeof(e));
			if (e.app_id >= HMA_APP_ID_COUNT || e.dir_count == 0)
				return -EINVAL;
			if (i > 0 && e.app_id <= prev_app)
				return -EINVAL;
			prev_app = e.app_id;
		}
		off += hdr.count * sizeof(struct hma_dirstat_entry);
		add_parents++;
		add_entries += hdr.count;
	}
	if (!add_parents)
		return 0;

	total_parents = map->parent_count + add_parents;
	total_entries = map->entry_count + add_entries;

	new_parents = kvzalloc((size_t)total_parents * sizeof(*new_parents), GFP_KERNEL);
	if (!new_parents)
		return -ENOMEM;
	if (total_entries) {
		new_entries = kvzalloc((size_t)total_entries * sizeof(*new_entries), GFP_KERNEL);
		if (!new_entries) {
			kvfree(new_parents);
			return -ENOMEM;
		}
	}

	if (map->parent_count)
		memcpy(new_parents, map->parents,
		       (size_t)map->parent_count * sizeof(*new_parents));
	if (map->entry_count)
		memcpy(new_entries, map->entries,
		       (size_t)map->entry_count * sizeof(*new_entries));

	/* Pass 2: populate and reject intra-blob duplicate parents */
	off = 0;
	p_idx = map->parent_count;
	e_idx = map->entry_count;
	while (off < blob_len) {
		struct hma_dirstat_parent_hdr hdr;

		memcpy(&hdr, blob + off, sizeof(hdr));
		off += sizeof(hdr);
		if (hma_dirstat_has_parent(new_parents, p_idx, hdr.dev, hdr.ino)) {
			kvfree(new_parents);
			kvfree(new_entries);
			return -EINVAL;
		}
		new_parents[p_idx].dev = hdr.dev;
		new_parents[p_idx].ino = hdr.ino;
		new_parents[p_idx].count = hdr.count;
		new_parents[p_idx].offset = e_idx;
		p_idx++;
		if (hdr.count) {
			memcpy(new_entries + e_idx, blob + off,
			       (size_t)hdr.count * sizeof(*new_entries));
			e_idx += hdr.count;
			off += hdr.count * sizeof(*new_entries);
		}
	}

	kvfree(map->parents);
	kvfree(map->entries);
	map->parents = new_parents;
	map->entries = new_entries;
	map->parent_count = total_parents;
	map->entry_count = total_entries;
	return 0;
}

/* --- Package Name -> AppID hash table --- */

static u32 hma_pow2_slots(u32 capacity, u32 min_slots, u32 max_slots)
{
	u32 slots = min_slots;

	while (slots < capacity * 2U && slots < max_slots)
		slots <<= 1;
	return slots;
}

static inline u32 hma_fnv1a(const char *s, u32 len)
{
	u32 h = 2166136261U;
	u32 i;

	for (i = 0; i < len; ++i) {
		h ^= (u8)s[i];
		h *= 16777619U;
	}
	return h ? h : 1U;
}

struct hma_pkg_table *hma_pkg_table_alloc(u32 capacity)
{
	struct hma_pkg_table *tbl;
	u32 slots;
	u32 str_cap;

	if (capacity == 0 || capacity > HMA_MAX_PACKAGES)
		capacity = HMA_MAX_PACKAGES;
	slots = hma_pow2_slots(capacity, 64U, 32768U);
	str_cap = capacity * HMA_PKG_NAME_MAX;
	if (str_cap < 4096U)
		str_cap = 4096U;
	if (str_cap > HMA_MAX_PACKAGES * HMA_PKG_NAME_MAX)
		str_cap = HMA_MAX_PACKAGES * HMA_PKG_NAME_MAX;

	tbl = kvzalloc(struct_size(tbl, entries, slots), GFP_KERNEL);
	if (!tbl)
		return NULL;
	tbl->strings = kvzalloc(str_cap, GFP_KERNEL);
	if (!tbl->strings) {
		kvfree(tbl);
		return NULL;
	}
	tbl->mask = slots - 1U;
	tbl->str_cap = str_cap;
	return tbl;
}

void hma_pkg_table_free(struct hma_pkg_table *tbl)
{
	if (!tbl)
		return;
	hma_dirstat_free(&tbl->dir_stats);
	kvfree(tbl->strings);
	kvfree(tbl);
}

int hma_pkg_table_add(struct hma_pkg_table *tbl, const char *name, u16 len, u32 app_id)
{
	u32 h, idx, probe;

	if (!tbl || !name || len == 0 || len >= HMA_PKG_NAME_MAX || app_id >= HMA_APP_ID_COUNT)
		return -EINVAL;
	if (tbl->count >= HMA_MAX_PACKAGES)
		return -ENOSPC;

	h = hma_fnv1a(name, len);
	idx = h & tbl->mask;
	for (probe = 0; probe <= tbl->mask; ++probe) {
		struct hma_pkg_entry *e = &tbl->entries[(idx + probe) & tbl->mask];

		if (!e->occupied) {
			if (tbl->str_used + len + 1U > tbl->str_cap)
				return -ENOSPC;
			memcpy(tbl->strings + tbl->str_used, name, len);
			tbl->strings[tbl->str_used + len] = '\0';
			e->hash = h;
			e->app_id = app_id;
			e->name_len = len;
			e->name_off = tbl->str_used;
			e->occupied = 1;
			tbl->str_used += len + 1U;
			tbl->count++;
			return 0;
		}
		if (e->hash == h && e->name_len == len &&
		    memcmp(tbl->strings + e->name_off, name, len) == 0) {
			e->app_id = app_id;
			return 0;
		}
	}
	return -ENOSPC;
}

bool hma_pkg_table_lookup(const struct hma_pkg_table *tbl, const char *name, u32 len,
			  u32 *out_app_id)
{
	u32 h, idx, probe;

	if (unlikely(!tbl || !tbl->count || !name || len == 0 || len >= HMA_PKG_NAME_MAX))
		return false;

	h = hma_fnv1a(name, len);
	idx = h & tbl->mask;
	for (probe = 0; probe <= tbl->mask; ++probe) {
		const struct hma_pkg_entry *e = &tbl->entries[(idx + probe) & tbl->mask];

		if (!e->occupied)
			return false;
		if (e->hash == h && e->name_len == len &&
		    memcmp(tbl->strings + e->name_off, name, len) == 0) {
			if (out_app_id)
				*out_app_id = e->app_id;
			return true;
		}
	}
	return false;
}

/* --- APK/lib (dev, ino) -> AppID hash table --- */

static inline u32 hma_apk_hash(u32 dev, u64 ino)
{
	u64 x = ino ^ ((u64)dev * 0x9e3779b97f4a7c15ULL);

	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdULL;
	x ^= x >> 33;
	return (u32)x;
}

struct hma_apk_table *hma_apk_table_alloc(u32 capacity)
{
	struct hma_apk_table *tbl;
	u32 slots, i;

	if (capacity == 0 || capacity > HMA_MAX_APKS)
		capacity = HMA_MAX_APKS;
	slots = hma_pow2_slots(capacity, 64U, 32768U);

	tbl = kvzalloc(struct_size(tbl, entries, slots), GFP_KERNEL);
	if (!tbl)
		return NULL;
	for (i = 0; i < slots; ++i)
		tbl->entries[i].app_id = HMA_INVALID_SLOT;
	tbl->mask = slots - 1U;
	return tbl;
}

void hma_apk_table_free(struct hma_apk_table *tbl)
{
	if (!tbl)
		return;
	kvfree(tbl->dir_stats.parents);
	kvfree(tbl->dir_stats.entries);
	kvfree(tbl);
}

int hma_apk_table_add(struct hma_apk_table *tbl, u32 dev, u64 ino, u32 app_id)
{
	u32 idx, probe;

	if (!tbl || ino == 0 || app_id >= HMA_APP_ID_COUNT)
		return -EINVAL;
	if (tbl->count >= HMA_MAX_APKS)
		return -ENOSPC;

	idx = hma_apk_hash(dev, ino) & tbl->mask;
	for (probe = 0; probe <= tbl->mask; ++probe) {
		struct hma_apk_entry *e = &tbl->entries[(idx + probe) & tbl->mask];

		if (e->app_id == HMA_INVALID_SLOT) {
			e->dev = dev;
			e->ino = ino;
			e->app_id = app_id;
			tbl->count++;
			return 0;
		}
		if (e->dev == dev && e->ino == ino) {
			e->app_id = app_id;
			return 0;
		}
	}
	return -ENOSPC;
}

bool hma_apk_table_lookup(const struct hma_apk_table *tbl, u32 dev, u64 ino,
			  u32 *out_app_id)
{
	u32 idx, probe;

	if (unlikely(!tbl || !tbl->count || ino == 0))
		return false;

	idx = hma_apk_hash(dev, ino) & tbl->mask;
	for (probe = 0; probe <= tbl->mask; ++probe) {
		const struct hma_apk_entry *e = &tbl->entries[(idx + probe) & tbl->mask];

		if (e->app_id == HMA_INVALID_SLOT)
			return false;
		if (e->dev == dev && e->ino == ino) {
			if (out_app_id)
				*out_app_id = e->app_id;
			return true;
		}
	}
	return false;
}

static bool hma_apk_is_deleted(const struct hma_apk_del_wire *dels, u32 del_count,
			       u32 dev, u64 ino)
{
	u32 i;

	for (i = 0; i < del_count; ++i) {
		if (dels[i].dev == dev && dels[i].ino == ino)
			return true;
	}
	return false;
}

struct hma_apk_table *hma_apk_table_clone_patch(const struct hma_apk_table *base,
						const struct hma_apk_del_wire *dels,
						u32 del_count,
						const struct hma_apk_wire *adds,
						u32 add_count,
						int *err_out)
{
	struct hma_apk_table *next;
	u32 est = add_count;
	u32 i, base_slots;
	int rc = 0;

	if (base)
		est += base->count;
	if (est > HMA_MAX_APKS)
		est = HMA_MAX_APKS;
	if (est < 64U)
		est = 64U;

	next = hma_apk_table_alloc(est);
	if (!next) {
		if (err_out)
			*err_out = -ENOMEM;
		return NULL;
	}

	if (base) {
		base_slots = base->mask + 1U;
		for (i = 0; i < base_slots; ++i) {
			const struct hma_apk_entry *e = &base->entries[i];

			if (e->app_id == HMA_INVALID_SLOT)
				continue;
			if (del_count && hma_apk_is_deleted(dels, del_count, e->dev, e->ino))
				continue;
			rc = hma_apk_table_add(next, e->dev, e->ino, e->app_id);
			if (rc)
				goto fail;
		}
	}

	for (i = 0; i < add_count; ++i) {
		rc = hma_apk_table_add(next, adds[i].dev, adds[i].ino, adds[i].app_id);
		if (rc)
			goto fail;
	}

	if (err_out)
		*err_out = 0;
	return next;

fail:
	hma_apk_table_free(next);
	if (err_out)
		*err_out = rc;
	return NULL;
}
