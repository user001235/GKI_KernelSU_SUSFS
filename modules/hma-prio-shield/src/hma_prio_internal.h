/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HMA_PRIO_INTERNAL_H
#define HMA_PRIO_INTERNAL_H

#include <linux/types.h>
#include "hma_prio_policy.h"

/* Core active RCU tables (defined in hma_prio_main.c) */
extern struct hma_policy_table __rcu *g_active_policy;
extern struct hma_pkg_table __rcu *g_active_pkgs;
extern struct hma_apk_table __rcu *g_active_apks;

/* Tag / isolated process owner attribution (hma_prio_tag.c) */
u32 hma_tag_current(void);
bool hma_tag_is_pending(void);
u32 hma_tag_hooks_mask(void);
u32 hma_tag_degrade_mask(void);
u64 hma_tag_named_count(void);
u32 hma_encode_dev(dev_t s_dev);
int hma_tag_init(void);
void hma_tag_exit(void);

/* Effective caller UID for current task (incorporating birth tag & SDK sandbox) */
static __always_inline u32 hma_current_effective_uid(void)
{
	return hma_policy_resolve_caller(__kuid_val(current_uid()),
					 hma_tag_current());
}

/* Directory refresh detailed outcome (hma_prio_dir.c) */
struct hma_dir_refresh_report {
	u32 added;
	u32 pruned;
	u32 errors;
	u32 total;
	u32 cats[HMA_DIR_CAT_COUNT];
	char detail[HMA_DIR_DETAIL_MAX];
};

/* Directory hiding, metadata guard & readdir filtering (hma_prio_dir.c) */
int hma_dir_init(void);
void hma_dir_exit(void);
void hma_dir_refresh(struct hma_dir_refresh_report *rep, const u32 *extra_uids, u32 extra_count);
void hma_dir_get_last_report(struct hma_dir_refresh_report *rep);
void hma_dir_get_cats(u32 cats[HMA_DIR_CAT_COUNT]);
u32 hma_dir_hooks_mask(void);
u32 hma_dir_degrade_mask(void);
u32 hma_dir_guard_count(void);
u64 hma_dir_hit_count(void);
u64 hma_stat_hit_count(void);

#endif /* HMA_PRIO_INTERNAL_H */
