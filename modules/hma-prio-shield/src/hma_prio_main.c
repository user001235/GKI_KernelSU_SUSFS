// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_main.c - Kernel-level HMA-OSS scoped priority & directory UID shield (GKI 6.6).
 *
 * Performance-tuned hot path:
 *   - __read_mostly RCU policy/pkg/apk pointers (isolated from mutex/staging cache lines)
 *   - Per-CPU hit counters (this_cpu_inc: zero cross-core cache-line bouncing)
 *   - Always-inlined O(1) lookup with inline User 0 index & exact isolated birth-tag attribution
 *   - Non-hidden calls return 1 from entry_handler (return probe never armed)
 */

#include <asm/ptrace.h>
#include <linux/cache.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/ioprio.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/workqueue.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/resource.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include <net/genetlink.h>

#include "hma_prio_internal.h"

#define HMA_NONEXISTENT_UID  0x7FFFFFFEU

struct hma_prio_probe_ctx {
	struct pt_regs *uregs;
	unsigned long saved_who;
};

struct hma_prio_pcpu_stats {
	u64 getprio;
	u64 setprio;
	u64 ioprio;
};

enum hma_stat_kind {
	HMA_STAT_GETPRIO = 0,
	HMA_STAT_SETPRIO = 1,
	HMA_STAT_IOPRIO  = 2,
};

/* Hot-path read-mostly state isolated from control-plane mutex/staging */
struct hma_policy_table __rcu *g_active_policy __read_mostly;
struct hma_pkg_table __rcu *g_active_pkgs __read_mostly;
struct hma_apk_table __rcu *g_active_apks __read_mostly;
static u32 g_hooks_mask __read_mostly;
static u32 g_degrade_mask __read_mostly;
static DEFINE_PER_CPU(struct hma_prio_pcpu_stats, g_pcpu_stats);

/* Cold control-plane state */
static struct hma_policy_table *g_staging_policy;
static u32 g_staging_tx_id;
static u32 g_next_tx_id = 1;
static DEFINE_MUTEX(g_policy_lock);

static struct hma_pkg_table *g_joint_pkgs;
static u32 g_joint_tx_id;
static struct hma_pkg_table *g_staging_pkgs;
static struct hma_apk_table *g_staging_apks;
static DEFINE_MUTEX(g_aux_lock);

/* Only an uncommitted transaction can arm this timer. */
#define HMA_TX_IDLE (30 * HZ)
static unsigned long g_staging_deadline;
static void hma_expire_staging(struct work_struct *work);
static DECLARE_DELAYED_WORK(g_staging_gc, hma_expire_staging);

static void hma_drop_staging_locked(void)
{
	lockdep_assert_held(&g_policy_lock);
	cancel_delayed_work(&g_staging_gc);
	hma_policy_free(g_staging_policy);
	g_staging_policy = NULL;
	g_staging_tx_id = 0;
	if (g_joint_pkgs) {
		hma_pkg_table_free(g_joint_pkgs);
		g_joint_pkgs = NULL;
	}
	g_joint_tx_id = 0;
}

static void hma_refresh_staging_locked(void)
{
	lockdep_assert_held(&g_policy_lock);
	g_staging_deadline = jiffies + HMA_TX_IDLE;
	mod_delayed_work(system_wq, &g_staging_gc, HMA_TX_IDLE);
}

static int hma_check_staging_locked(u32 tx_id)
{
	lockdep_assert_held(&g_policy_lock);
	if (!g_staging_policy || g_staging_tx_id != tx_id)
		return -ESTALE;
	if (time_after_eq(jiffies, g_staging_deadline)) {
		hma_drop_staging_locked();
		return -ETIMEDOUT;
	}
	return 0;
}

static void hma_expire_staging(struct work_struct *work)
{
	mutex_lock(&g_policy_lock);
	/* A queued callback may race a newer BEGIN or ADD_ROWS. */
	if (g_staging_policy && time_after_eq(jiffies, g_staging_deadline))
		hma_drop_staging_locked();
	mutex_unlock(&g_policy_lock);
}

static void hma_policy_rcu_free(struct rcu_head *rcu)
{
	struct hma_policy_table *tbl = container_of(rcu, struct hma_policy_table, rcu);

	hma_policy_free(tbl);
}

static void hma_pkg_rcu_free(struct rcu_head *rcu)
{
	struct hma_pkg_table *tbl = container_of(rcu, struct hma_pkg_table, rcu);

	hma_pkg_table_free(tbl);
}

static void hma_apk_rcu_free(struct rcu_head *rcu)
{
	struct hma_apk_table *tbl = container_of(rcu, struct hma_apk_table, rcu);

	hma_apk_table_free(tbl);
}

static __always_inline bool hma_should_hide_uid(u32 target_uid)
{
	const struct hma_policy_table *tbl;
	u32 caller_uid;
	bool hidden;

	if (unlikely(!rcu_access_pointer(g_active_policy)))
		return false;

	if (target_uid < HMA_FIRST_APP_ID || target_uid > 0x7FFFFFFFU)
		return false;

	caller_uid = hma_current_effective_uid();
	if (caller_uid < HMA_FIRST_APP_ID || caller_uid == target_uid)
		return false;

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	hidden = hma_policy_is_hidden(tbl, caller_uid, target_uid);
	rcu_read_unlock();
	return hidden;
}

static __always_inline int hma_prio_entry_common(struct kretprobe_instance *ri,
						 struct pt_regs *regs,
						 unsigned int expected_which,
						 enum hma_stat_kind stat_kind)
{
#ifdef CONFIG_ARM64
	struct pt_regs *uregs = (struct pt_regs *)regs->regs[0];
	unsigned int which;
	u32 who;

	if (unlikely(!uregs))
		return 1;

	which = (unsigned int)uregs->regs[0];
	if (which != expected_which)
		return 1;

	who = (u32)uregs->regs[1];
	if (who == 0 || !hma_should_hide_uid(who))
		return 1;

	{
		struct hma_prio_probe_ctx *ctx =
			(struct hma_prio_probe_ctx *)ri->data;

		ctx->uregs = uregs;
		ctx->saved_who = uregs->regs[1];
		uregs->regs[1] = HMA_NONEXISTENT_UID;
	}

	if (stat_kind == HMA_STAT_GETPRIO)
		this_cpu_inc(g_pcpu_stats.getprio);
	else if (stat_kind == HMA_STAT_SETPRIO)
		this_cpu_inc(g_pcpu_stats.setprio);
	else
		this_cpu_inc(g_pcpu_stats.ioprio);

	return 0; /* Arm return probe to restore x1 */
#else
	(void)ri;
	(void)regs;
	(void)expected_which;
	(void)stat_kind;
	return 1;
#endif
}

static int hma_prio_ret_handler(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	struct hma_prio_probe_ctx *ctx =
		(struct hma_prio_probe_ctx *)ri->data;

	if (likely(ctx->uregs))
		ctx->uregs->regs[1] = ctx->saved_who;
#else
	(void)ri;
	(void)regs;
#endif
	return 0;
}

static int entry_getprio(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return hma_prio_entry_common(ri, regs, PRIO_USER, HMA_STAT_GETPRIO);
}

static int entry_setprio(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return hma_prio_entry_common(ri, regs, PRIO_USER, HMA_STAT_SETPRIO);
}

static int entry_ioprio(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return hma_prio_entry_common(ri, regs, IOPRIO_WHO_USER, HMA_STAT_IOPRIO);
}

static struct kretprobe g_kp_getprio = {
	.kp.symbol_name = "__arm64_sys_getpriority",
	.entry_handler  = entry_getprio,
	.handler        = hma_prio_ret_handler,
	.data_size      = sizeof(struct hma_prio_probe_ctx),
	.maxactive      = 64,
};

static struct kretprobe g_kp_setprio = {
	.kp.symbol_name = "__arm64_sys_setpriority",
	.entry_handler  = entry_setprio,
	.handler        = hma_prio_ret_handler,
	.data_size      = sizeof(struct hma_prio_probe_ctx),
	.maxactive      = 64,
};

static struct kretprobe g_kp_ioprio_get = {
	.kp.symbol_name = "__arm64_sys_ioprio_get",
	.entry_handler  = entry_ioprio,
	.handler        = hma_prio_ret_handler,
	.data_size      = sizeof(struct hma_prio_probe_ctx),
	.maxactive      = 64,
};

static struct kretprobe g_kp_ioprio_set = {
	.kp.symbol_name = "__arm64_sys_ioprio_set",
	.entry_handler  = entry_ioprio,
	.handler        = hma_prio_ret_handler,
	.data_size      = sizeof(struct hma_prio_probe_ctx),
	.maxactive      = 64,
};

/* --- Generic Netlink Control Plane (CAP_NET_ADMIN / root only) --- */

static const struct nla_policy hma_prio_nl_policy[HMA_PRIO_ATTR_MAX + 1] = {
	[HMA_PRIO_ATTR_TX_ID]         = { .type = NLA_U32 },
	[HMA_PRIO_ATTR_EXPECTED_ROWS] = { .type = NLA_U32 },
	[HMA_PRIO_ATTR_ROWS_BLOB]     = { .type = NLA_BINARY,
					  .len = HMA_MAX_ROWS_PER_MSG * HMA_ROW_WIRE_BYTES },
	[HMA_PRIO_ATTR_GEN_STR]       = { .type = NLA_NUL_STRING,
					  .len = HMA_GEN_STR_MAX - 1 },
	[HMA_PRIO_ATTR_ISOLATED_MODE] = { .type = NLA_U8 },
	[HMA_PRIO_ATTR_PKG_BLOB]      = { .type = NLA_BINARY,
					  .len = HMA_MAX_PKG_BLOB_BYTES },
	[HMA_PRIO_ATTR_APK_BLOB]      = { .type = NLA_BINARY,
					  .len = HMA_MAX_APKS_PER_MSG * sizeof(struct hma_apk_wire) },
	[HMA_PRIO_ATTR_APK_DEL_BLOB]  = { .type = NLA_BINARY,
					  .len = HMA_MAX_APKS_PER_MSG * sizeof(struct hma_apk_del_wire) },
	[HMA_PRIO_ATTR_QUERY_CALLER]  = { .type = NLA_U32 },
	[HMA_PRIO_ATTR_QUERY_TARGET]  = { .type = NLA_U32 },
	[HMA_PRIO_ATTR_QUERY_PKG]     = { .type = NLA_NUL_STRING,
					  .len = HMA_PKG_NAME_MAX - 1 },
	[HMA_PRIO_ATTR_APK_DIR_COUNT] = { .type = NLA_U32 },
	[HMA_PRIO_ATTR_DATA_DIR_COUNT]= { .type = NLA_U32 },
	[HMA_PRIO_ATTR_USER_IDS]      = { .type = NLA_BINARY,
					  .len = HMA_MAX_DIR_USERS * sizeof(u32) },
	[HMA_PRIO_ATTR_APK_DIR_STATS] = { .type = NLA_BINARY,
					  .len = HMA_MAX_DIRSTAT_BLOB },
	[HMA_PRIO_ATTR_DATA_DIR_STATS]= { .type = NLA_BINARY,
					  .len = HMA_MAX_DIRSTAT_BLOB },
};

static struct genl_family hma_prio_genl_family;

static int cmd_begin(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;
	u32 expected;
	const char *gen = "";
	u8 isolated_mode = HMA_ISOLATED_UNION;
	struct hma_policy_table *next;
	u32 tx_id;
	int rc;

	if (!info->attrs[HMA_PRIO_ATTR_EXPECTED_ROWS])
		return -EINVAL;
	expected = nla_get_u32(info->attrs[HMA_PRIO_ATTR_EXPECTED_ROWS]);
	if (expected == 0 || expected > HMA_MAX_CALLERS)
		return -EINVAL;
	if (info->attrs[HMA_PRIO_ATTR_GEN_STR])
		gen = nla_data(info->attrs[HMA_PRIO_ATTR_GEN_STR]);
	if (info->attrs[HMA_PRIO_ATTR_ISOLATED_MODE])
		isolated_mode = nla_get_u8(info->attrs[HMA_PRIO_ATTR_ISOLATED_MODE]);
	if (isolated_mode != HMA_ISOLATED_OFF && isolated_mode != HMA_ISOLATED_UNION)
		return -EINVAL;

	next = hma_policy_alloc(expected, gen, isolated_mode);
	if (!next)
		return -ENOMEM;

	mutex_lock(&g_policy_lock);
	hma_policy_free(g_staging_policy);
	g_staging_policy = next;
	if (g_joint_pkgs) {
		hma_pkg_table_free(g_joint_pkgs);
		g_joint_pkgs = NULL;
	}
	g_joint_tx_id = 0;
	tx_id = g_next_tx_id++;
	if (tx_id == 0)
		tx_id = g_next_tx_id++;
	g_staging_tx_id = tx_id;
	hma_refresh_staging_locked();
	mutex_unlock(&g_policy_lock);

	reply = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!reply) {
		rc = -ENOMEM;
		goto abort;
	}
	hdr = genlmsg_put_reply(reply, info, &hma_prio_genl_family, 0,
				HMA_PRIO_CMD_BEGIN);
	if (!hdr || nla_put_u32(reply, HMA_PRIO_ATTR_TX_ID, tx_id)) {
		nlmsg_free(reply);
		rc = -EMSGSIZE;
		goto abort;
	}
	genlmsg_end(reply, hdr);
	rc = genlmsg_reply(reply, info);
	if (!rc)
		return 0;
abort:
	mutex_lock(&g_policy_lock);
	if (g_staging_tx_id == tx_id)
		hma_drop_staging_locked();
	mutex_unlock(&g_policy_lock);
	return rc;
}

static int cmd_add_rows(struct sk_buff *skb, struct genl_info *info)
{
	u32 tx_id;
	const u8 *blob;
	int blob_len, offset, rc = 0;

	if (!info->attrs[HMA_PRIO_ATTR_TX_ID] ||
	    !info->attrs[HMA_PRIO_ATTR_ROWS_BLOB])
		return -EINVAL;

	tx_id = nla_get_u32(info->attrs[HMA_PRIO_ATTR_TX_ID]);
	blob = nla_data(info->attrs[HMA_PRIO_ATTR_ROWS_BLOB]);
	blob_len = nla_len(info->attrs[HMA_PRIO_ATTR_ROWS_BLOB]);
	if (blob_len <= 0 || (blob_len % HMA_ROW_WIRE_BYTES) != 0)
		return -EINVAL;

	mutex_lock(&g_policy_lock);
	rc = hma_check_staging_locked(tx_id);
	if (rc) {
		mutex_unlock(&g_policy_lock);
		return rc;
	}
	for (offset = 0; offset < blob_len; offset += HMA_ROW_WIRE_BYTES) {
		u32 caller_uid;

		memcpy(&caller_uid, blob + offset, sizeof(caller_uid));
		rc = hma_policy_add_row(g_staging_policy, caller_uid,
					blob + offset + sizeof(caller_uid));
		if (rc)
			break;
	}
	if (rc)
		hma_drop_staging_locked();
	else
		hma_refresh_staging_locked();
	mutex_unlock(&g_policy_lock);
	return rc;
}

static int cmd_commit(struct sk_buff *skb, struct genl_info *info)
{
	struct hma_policy_table *old, *next;
	struct hma_pkg_table *old_pkg = NULL, *next_pkg = NULL;
	u32 tx_id;
	int rc;

	if (!info->attrs[HMA_PRIO_ATTR_TX_ID])
		return -EINVAL;
	tx_id = nla_get_u32(info->attrs[HMA_PRIO_ATTR_TX_ID]);

	mutex_lock(&g_policy_lock);
	rc = hma_check_staging_locked(tx_id);
	if (rc) {
		mutex_unlock(&g_policy_lock);
		return rc;
	}
	if (g_staging_policy->caller_count != g_staging_policy->capacity) {
		hma_drop_staging_locked();
		mutex_unlock(&g_policy_lock);
		return -EINVAL;
	}
	cancel_delayed_work(&g_staging_gc);
	next = g_staging_policy;
	hma_policy_finalize(next);
	g_staging_policy = NULL;
	g_staging_tx_id = 0;
	if (g_joint_pkgs && g_joint_tx_id == tx_id) {
		next_pkg = g_joint_pkgs;
		g_joint_pkgs = NULL;
	}
	g_joint_tx_id = 0;
	old = rcu_dereference_protected(g_active_policy,
					lockdep_is_held(&g_policy_lock));
	if (next_pkg) {
		mutex_lock(&g_aux_lock);
		old_pkg = rcu_dereference_protected(g_active_pkgs,
						    lockdep_is_held(&g_aux_lock));
		rcu_assign_pointer(g_active_pkgs, next_pkg);
		rcu_assign_pointer(g_active_policy, next);
		mutex_unlock(&g_aux_lock);
	} else {
		rcu_assign_pointer(g_active_policy, next);
	}
	mutex_unlock(&g_policy_lock);

	if (old)
		call_rcu(&old->rcu, hma_policy_rcu_free);
	if (old_pkg)
		call_rcu(&old_pkg->rcu, hma_pkg_rcu_free);
	return 0;
}

/* Drop cached and uncommitted auxiliary data on explicit clear as well as exit. */
static void hma_clear_aux(void)
{
	struct hma_pkg_table *old_pkg;
	struct hma_apk_table *old_apk;

	mutex_lock(&g_aux_lock);
	hma_pkg_table_free(g_staging_pkgs);
	g_staging_pkgs = NULL;
	hma_apk_table_free(g_staging_apks);
	g_staging_apks = NULL;
	old_pkg = rcu_dereference_protected(g_active_pkgs, lockdep_is_held(&g_aux_lock));
	rcu_assign_pointer(g_active_pkgs, NULL);
	old_apk = rcu_dereference_protected(g_active_apks, lockdep_is_held(&g_aux_lock));
	rcu_assign_pointer(g_active_apks, NULL);
	mutex_unlock(&g_aux_lock);

	if (old_pkg)
		call_rcu(&old_pkg->rcu, hma_pkg_rcu_free);
	if (old_apk)
		call_rcu(&old_apk->rcu, hma_apk_rcu_free);
}

static int cmd_clear(struct sk_buff *skb, struct genl_info *info)
{
	struct hma_policy_table *old;

	mutex_lock(&g_policy_lock);
	hma_drop_staging_locked();
	old = rcu_dereference_protected(g_active_policy,
					lockdep_is_held(&g_policy_lock));
	rcu_assign_pointer(g_active_policy, NULL);
	mutex_unlock(&g_policy_lock);

	if (old)
		call_rcu(&old->rcu, hma_policy_rcu_free);
	hma_clear_aux();
	return 0;
}

static int cmd_pkg_begin(struct sk_buff *skb, struct genl_info *info)
{
	u32 expected = HMA_MAX_PACKAGES;
	struct hma_pkg_table *next;
	bool joint = info->attrs[HMA_PRIO_ATTR_TX_ID] != NULL;
	u32 tx_id = joint ? nla_get_u32(info->attrs[HMA_PRIO_ATTR_TX_ID]) : 0;

	if (info->attrs[HMA_PRIO_ATTR_EXPECTED_ROWS]) {
		expected = nla_get_u32(info->attrs[HMA_PRIO_ATTR_EXPECTED_ROWS]);
		if (expected > HMA_MAX_PACKAGES)
			return -EINVAL;
	}
	next = hma_pkg_table_alloc(expected ? expected : 64U);
	if (!next)
		return -ENOMEM;
	if (info->attrs[HMA_PRIO_ATTR_DATA_DIR_COUNT])
		next->data_dir_count = nla_get_u32(info->attrs[HMA_PRIO_ATTR_DATA_DIR_COUNT]);
	if (info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS]) {
		int stats_len = nla_len(info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS]);
		int stats_rc;

		if (stats_len < 0) {
			hma_pkg_table_free(next);
			return -EINVAL;
		}
		stats_rc = hma_dirstat_append_blob(&next->dir_stats,
						   nla_data(info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS]),
						   (u32)stats_len);
		if (stats_rc) {
			hma_pkg_table_free(next);
			return stats_rc;
		}
	}

	if (joint) {
		int rc;

		mutex_lock(&g_policy_lock);
		rc = hma_check_staging_locked(tx_id);
		if (rc) {
			mutex_unlock(&g_policy_lock);
			hma_pkg_table_free(next);
			return rc;
		}
		hma_pkg_table_free(g_joint_pkgs);
		g_joint_pkgs = next;
		g_joint_tx_id = tx_id;
		hma_refresh_staging_locked();
		mutex_unlock(&g_policy_lock);
		return 0;
	}

	mutex_lock(&g_aux_lock);
	hma_pkg_table_free(g_staging_pkgs);
	g_staging_pkgs = next;
	mutex_unlock(&g_aux_lock);
	return 0;
}

static int hma_pkg_parse_blob(struct hma_pkg_table *dst, const u8 *blob, int blob_len)
{
	int off = 0, rc = 0;

	while (off < blob_len) {
		u32 app_id;
		u16 nlen;

		if (off + 6 > blob_len)
			return -EINVAL;
		memcpy(&app_id, blob + off, 4);
		memcpy(&nlen, blob + off + 4, 2);
		off += 6;
		if (nlen == 0 || nlen >= HMA_PKG_NAME_MAX || off + nlen > blob_len)
			return -EINVAL;
		rc = hma_pkg_table_add(dst, (const char *)(blob + off), nlen, app_id);
		if (rc)
			return rc;
		off += nlen;
	}
	return 0;
}

static int cmd_pkg_add(struct sk_buff *skb, struct genl_info *info)
{
	const u8 *blob = NULL, *stats_blob = NULL;
	int blob_len = 0, stats_len = 0, rc = 0;
	bool joint = info->attrs[HMA_PRIO_ATTR_TX_ID] != NULL;
	u32 tx_id = joint ? nla_get_u32(info->attrs[HMA_PRIO_ATTR_TX_ID]) : 0;

	if (!info->attrs[HMA_PRIO_ATTR_PKG_BLOB] &&
	    !info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS])
		return -EINVAL;
	if (info->attrs[HMA_PRIO_ATTR_PKG_BLOB]) {
		blob = nla_data(info->attrs[HMA_PRIO_ATTR_PKG_BLOB]);
		blob_len = nla_len(info->attrs[HMA_PRIO_ATTR_PKG_BLOB]);
		if (blob_len <= 0)
			return -EINVAL;
	}
	if (info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS]) {
		stats_blob = nla_data(info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS]);
		stats_len = nla_len(info->attrs[HMA_PRIO_ATTR_DATA_DIR_STATS]);
		if (stats_len < 0)
			return -EINVAL;
	}

	if (joint) {
		mutex_lock(&g_policy_lock);
		rc = hma_check_staging_locked(tx_id);
		if (!rc && (!g_joint_pkgs || g_joint_tx_id != tx_id))
			rc = -ESTALE;
		if (!rc && blob_len > 0)
			rc = hma_pkg_parse_blob(g_joint_pkgs, blob, blob_len);
		if (!rc && stats_len > 0)
			rc = hma_dirstat_append_blob(&g_joint_pkgs->dir_stats,
						     stats_blob, (u32)stats_len);
		if (rc)
			hma_drop_staging_locked();
		else
			hma_refresh_staging_locked();
		mutex_unlock(&g_policy_lock);
		return rc;
	}

	mutex_lock(&g_aux_lock);
	if (!g_staging_pkgs) {
		mutex_unlock(&g_aux_lock);
		return -ESTALE;
	}
	if (blob_len > 0)
		rc = hma_pkg_parse_blob(g_staging_pkgs, blob, blob_len);
	if (!rc && stats_len > 0)
		rc = hma_dirstat_append_blob(&g_staging_pkgs->dir_stats,
					     stats_blob, (u32)stats_len);
	if (rc) {
		hma_pkg_table_free(g_staging_pkgs);
		g_staging_pkgs = NULL;
	}
	mutex_unlock(&g_aux_lock);
	return rc;
}

static int cmd_pkg_commit(struct sk_buff *skb, struct genl_info *info)
{
	struct hma_pkg_table *old, *next;

	mutex_lock(&g_aux_lock);
	if (!g_staging_pkgs) {
		mutex_unlock(&g_aux_lock);
		return -ESTALE;
	}
	next = g_staging_pkgs;
	g_staging_pkgs = NULL;
	old = rcu_dereference_protected(g_active_pkgs, lockdep_is_held(&g_aux_lock));
	rcu_assign_pointer(g_active_pkgs, next);
	mutex_unlock(&g_aux_lock);

	if (old)
		call_rcu(&old->rcu, hma_pkg_rcu_free);
	return 0;
}

static int cmd_apk_begin(struct sk_buff *skb, struct genl_info *info)
{
	u32 expected = HMA_MAX_APKS;
	struct hma_apk_table *next;

	if (info->attrs[HMA_PRIO_ATTR_EXPECTED_ROWS]) {
		expected = nla_get_u32(info->attrs[HMA_PRIO_ATTR_EXPECTED_ROWS]);
		if (expected > HMA_MAX_APKS)
			return -EINVAL;
	}
	next = hma_apk_table_alloc(expected ? expected : 64U);
	if (!next)
		return -ENOMEM;
	if (info->attrs[HMA_PRIO_ATTR_APK_DIR_COUNT])
		next->dir_count = nla_get_u32(info->attrs[HMA_PRIO_ATTR_APK_DIR_COUNT]);
	if (info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]) {
		int stats_len = nla_len(info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]);
		int stats_rc;

		if (stats_len < 0) {
			hma_apk_table_free(next);
			return -EINVAL;
		}
		stats_rc = hma_dirstat_append_blob(&next->dir_stats,
						   nla_data(info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]),
						   (u32)stats_len);
		if (stats_rc) {
			hma_apk_table_free(next);
			return stats_rc;
		}
	}

	mutex_lock(&g_aux_lock);
	hma_apk_table_free(g_staging_apks);
	g_staging_apks = next;
	mutex_unlock(&g_aux_lock);
	return 0;
}

static int cmd_apk_add(struct sk_buff *skb, struct genl_info *info)
{
	const struct hma_apk_wire *recs;
	int blob_len, count, i, rc = 0;

	if (!info->attrs[HMA_PRIO_ATTR_APK_BLOB])
		return -EINVAL;
	blob_len = nla_len(info->attrs[HMA_PRIO_ATTR_APK_BLOB]);
	if (blob_len <= 0 || (blob_len % sizeof(*recs)) != 0)
		return -EINVAL;
	recs = nla_data(info->attrs[HMA_PRIO_ATTR_APK_BLOB]);
	count = blob_len / sizeof(*recs);

	mutex_lock(&g_aux_lock);
	if (!g_staging_apks) {
		mutex_unlock(&g_aux_lock);
		return -ESTALE;
	}
	for (i = 0; i < count; ++i) {
		rc = hma_apk_table_add(g_staging_apks, recs[i].dev, recs[i].ino, recs[i].app_id);
		if (rc)
			break;
	}
	if (rc) {
		hma_apk_table_free(g_staging_apks);
		g_staging_apks = NULL;
	}
	mutex_unlock(&g_aux_lock);
	return rc;
}

static int cmd_apk_commit(struct sk_buff *skb, struct genl_info *info)
{
	struct hma_apk_table *old, *next;

	mutex_lock(&g_aux_lock);
	if (!g_staging_apks) {
		mutex_unlock(&g_aux_lock);
		return -ESTALE;
	}
	next = g_staging_apks;
	g_staging_apks = NULL;
	old = rcu_dereference_protected(g_active_apks, lockdep_is_held(&g_aux_lock));
	rcu_assign_pointer(g_active_apks, next);
	mutex_unlock(&g_aux_lock);

	if (old)
		call_rcu(&old->rcu, hma_apk_rcu_free);
	return 0;
}

static void hma_format_degrade_reason(u32 deg, char *buf, size_t cap)
{
	static const struct {
		u32 bit;
		const char *name;
	} items[] = {
		{ HMA_DEG_GETPRIO,      "getpriority" },
		{ HMA_DEG_SETPRIO,      "setpriority" },
		{ HMA_DEG_IOPRIO_GET,   "ioprio_get" },
		{ HMA_DEG_IOPRIO_SET,   "ioprio_set" },
		{ HMA_DEG_COMMIT_CREDS, "commit_creds" },
		{ HMA_DEG_VFS_OPEN,     "vfs_open" },
		{ HMA_DEG_LOOKUP,       "filename_lookup" },
		{ HMA_DEG_DO_FILP_OPEN, "do_filp_open" },
		{ HMA_DEG_DIR_GUARD,    "dir_guard" },
	};
	size_t i, off = 0;

	if (!cap)
		return;
	buf[0] = '\0';
	if (!deg) {
		strscpy(buf, "none", cap);
		return;
	}
	for (i = 0; i < ARRAY_SIZE(items); ++i) {
		if (!(deg & items[i].bit))
			continue;
		if (off && off + 1 < cap)
			buf[off++] = ',';
		if (off < cap)
			off += (size_t)scnprintf(buf + off, cap - off, "%s", items[i].name);
	}
}

static int cmd_apk_patch(struct sk_buff *skb, struct genl_info *info)
{
	const struct hma_apk_wire *adds = NULL;
	const struct hma_apk_del_wire *dels = NULL;
	u32 add_count = 0, del_count = 0;
	struct hma_apk_table *old, *next;
	int rc = 0;

	if (info->attrs[HMA_PRIO_ATTR_APK_BLOB]) {
		int len = nla_len(info->attrs[HMA_PRIO_ATTR_APK_BLOB]);

		if (len < 0 || (len % sizeof(*adds)) != 0)
			return -EINVAL;
		adds = nla_data(info->attrs[HMA_PRIO_ATTR_APK_BLOB]);
		add_count = (u32)(len / sizeof(*adds));
	}
	if (info->attrs[HMA_PRIO_ATTR_APK_DEL_BLOB]) {
		int len = nla_len(info->attrs[HMA_PRIO_ATTR_APK_DEL_BLOB]);

		if (len < 0 || (len % sizeof(*dels)) != 0)
			return -EINVAL;
		dels = nla_data(info->attrs[HMA_PRIO_ATTR_APK_DEL_BLOB]);
		del_count = (u32)(len / sizeof(*dels));
	}
	if (!add_count && !del_count &&
	    !info->attrs[HMA_PRIO_ATTR_APK_DIR_COUNT] &&
	    !info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS])
		return 0;
	if (info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS] &&
	    nla_len(info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]) < 0)
		return -EINVAL;

	mutex_lock(&g_aux_lock);
	old = rcu_dereference_protected(g_active_apks, lockdep_is_held(&g_aux_lock));
	next = hma_apk_table_clone_patch(old, dels, del_count, adds, add_count, &rc);
	if (!next) {
		mutex_unlock(&g_aux_lock);
		return rc ? rc : -ENOMEM;
	}
	if (info->attrs[HMA_PRIO_ATTR_APK_DIR_COUNT])
		next->dir_count = nla_get_u32(info->attrs[HMA_PRIO_ATTR_APK_DIR_COUNT]);
	else if (old)
		next->dir_count = old->dir_count;
	if (info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]) {
		int stats_len = nla_len(info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]);

		rc = hma_dirstat_append_blob(&next->dir_stats,
					     nla_data(info->attrs[HMA_PRIO_ATTR_APK_DIR_STATS]),
					     (u32)stats_len);
		if (rc) {
			hma_apk_table_free(next);
			mutex_unlock(&g_aux_lock);
			return rc;
		}
	} else if (old) {
		rc = hma_dirstat_clone(&next->dir_stats, &old->dir_stats);
		if (rc) {
			hma_apk_table_free(next);
			mutex_unlock(&g_aux_lock);
			return rc;
		}
	}
	rcu_assign_pointer(g_active_apks, next);
	mutex_unlock(&g_aux_lock);

	if (old)
		call_rcu(&old->rcu, hma_apk_rcu_free);
	return 0;
}

static int cmd_dir_refresh(struct sk_buff *skb, struct genl_info *info)
{
	struct hma_dir_refresh_report rep;
	struct sk_buff *reply;
	void *hdr;
	const u32 *extra_uids = NULL;
	u32 extra_count = 0;

	if (info->attrs[HMA_PRIO_ATTR_USER_IDS]) {
		int len = nla_len(info->attrs[HMA_PRIO_ATTR_USER_IDS]);

		if (len < 0 || (len % sizeof(u32)) != 0)
			return -EINVAL;
		extra_uids = nla_data(info->attrs[HMA_PRIO_ATTR_USER_IDS]);
		extra_count = (u32)(len / sizeof(u32));
	}

	hma_dir_refresh(&rep, extra_uids, extra_count);

	reply = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &hma_prio_genl_family, 0,
				HMA_PRIO_CMD_DIR_REFRESH);
	if (!hdr) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	if (nla_put_u32(reply, HMA_PRIO_ATTR_DIR_COUNT, rep.total) ||
	    nla_put(reply, HMA_PRIO_ATTR_DIR_CATS, sizeof(rep.cats), rep.cats) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_ADDED, rep.added) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_PRUNED, rep.pruned) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_ERRORS, rep.errors) ||
	    nla_put_string(reply, HMA_PRIO_ATTR_DIR_DETAIL, rep.detail)) {
		genlmsg_cancel(reply, hdr);
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static int cmd_query(struct sk_buff *skb, struct genl_info *info)
{
	u32 raw_caller, resolved, target_uid = 0, hidden_count = 0, app_id = HMA_INVALID_SLOT;
	u8 result = HMA_QUERY_UNSCOPED;
	bool has_target = false;
	const char *pkg_name = NULL;
	const struct hma_policy_table *tbl;
	const struct hma_pkg_table *pkgs;
	struct sk_buff *reply;
	void *hdr;

	if (!info->attrs[HMA_PRIO_ATTR_QUERY_CALLER])
		return -EINVAL;
	raw_caller = nla_get_u32(info->attrs[HMA_PRIO_ATTR_QUERY_CALLER]);
	if (info->attrs[HMA_PRIO_ATTR_QUERY_TARGET]) {
		target_uid = nla_get_u32(info->attrs[HMA_PRIO_ATTR_QUERY_TARGET]);
		has_target = true;
	}
	if (info->attrs[HMA_PRIO_ATTR_QUERY_PKG])
		pkg_name = nla_data(info->attrs[HMA_PRIO_ATTR_QUERY_PKG]);

	resolved = hma_policy_resolve_caller(raw_caller, 0);

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	if (tbl) {
		hidden_count = hma_policy_caller_hidden_count(tbl, resolved);
		if (pkg_name && pkg_name[0]) {
			pkgs = rcu_dereference(g_active_pkgs);
			if (hma_pkg_table_lookup(pkgs, pkg_name, (u32)strlen(pkg_name), &app_id)) {
				result = hma_policy_is_hidden_app(tbl, resolved, app_id)
					 ? HMA_QUERY_HIDDEN : HMA_QUERY_VISIBLE;
			} else {
				result = HMA_QUERY_PKG_NOT_FOUND;
			}
		} else if (has_target) {
			if (target_uid <= 0x7FFFFFFFU) {
				u32 t_off = target_uid % HMA_USER_RANGE;

				if (t_off >= HMA_FIRST_APP_ID &&
				    t_off < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT)
					app_id = t_off - HMA_FIRST_APP_ID;
			}
			result = hma_policy_is_hidden(tbl, resolved, target_uid)
				 ? HMA_QUERY_HIDDEN : HMA_QUERY_VISIBLE;
		} else {
			result = hma_policy_caller_active(tbl, resolved)
				 ? HMA_QUERY_VISIBLE : HMA_QUERY_UNSCOPED;
		}
	}
	rcu_read_unlock();

	reply = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &hma_prio_genl_family, 0,
				HMA_PRIO_CMD_QUERY);
	if (!hdr) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	if (nla_put_u8(reply, HMA_PRIO_ATTR_QUERY_RESULT, result) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_QUERY_RESOLVED, resolved) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_QUERY_HIDDEN_COUNT, hidden_count) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_QUERY_APP_ID, app_id)) {
		genlmsg_cancel(reply, hdr);
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static int cmd_status(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;
	u8 enabled = 0, isolated_mode = HMA_ISOLATED_OFF;
	u32 callers = 0, pkg_count = 0, apk_count = 0, apk_dir_count = 0, data_dir_count = 0;
	struct hma_dir_refresh_report dir_rep;
	u32 dir_count;
	u32 hooks = g_hooks_mask | hma_tag_hooks_mask() | hma_dir_hooks_mask();
	u32 deg = g_degrade_mask | hma_tag_degrade_mask() | hma_dir_degrade_mask();
	char deg_reason[HMA_DEGRADE_REASON_MAX];
	const u32 missed[] = {
		READ_ONCE(g_kp_getprio.nmissed),
		READ_ONCE(g_kp_setprio.nmissed),
		READ_ONCE(g_kp_ioprio_get.nmissed),
		READ_ONCE(g_kp_ioprio_set.nmissed),
	};
	u64 pairs = 0;
	u64 hits_get = 0, hits_set = 0, hits_io = 0;
	u64 hits_dir = hma_dir_hit_count();
	u64 hits_stat = hma_stat_hit_count();
	u64 tag_named = hma_tag_named_count();
	char gen[HMA_GEN_STR_MAX] = "";
	const struct hma_policy_table *tbl;
	const struct hma_pkg_table *pkgs;
	const struct hma_apk_table *apks;
	int cpu;

	hma_dir_get_last_report(&dir_rep);
	dir_count = dir_rep.total;
	hma_format_degrade_reason(deg, deg_reason, sizeof(deg_reason));

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	if (tbl) {
		enabled = 1;
		isolated_mode = tbl->isolated_mode;
		callers = tbl->caller_count;
		pairs = tbl->total_pairs;
		strscpy(gen, tbl->generation, sizeof(gen));
	}
	pkgs = rcu_dereference(g_active_pkgs);
	if (pkgs) {
		pkg_count = pkgs->count;
		data_dir_count = pkgs->data_dir_count;
	}
	apks = rcu_dereference(g_active_apks);
	if (apks) {
		apk_count = apks->count;
		apk_dir_count = apks->dir_count;
	}
	rcu_read_unlock();

	for_each_possible_cpu(cpu) {
		const struct hma_prio_pcpu_stats *st = per_cpu_ptr(&g_pcpu_stats, cpu);

		hits_get += READ_ONCE(st->getprio);
		hits_set += READ_ONCE(st->setprio);
		hits_io  += READ_ONCE(st->ioprio);
	}

	reply = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &hma_prio_genl_family, 0,
				HMA_PRIO_CMD_STATUS);
	if (!hdr) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	if (nla_put_u8(reply, HMA_PRIO_ATTR_ENABLED, enabled) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_HOOKS_MASK, hooks) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_CALLER_COUNT, callers) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_MAX_CALLERS, HMA_MAX_CALLERS) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_HIDDEN_PAIRS, pairs,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_HIT_GETPRIO, hits_get,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_HIT_SETPRIO, hits_set,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_HIT_IOPRIO, hits_io,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put_u8(reply, HMA_PRIO_ATTR_ISOLATED_MODE, isolated_mode) ||
	    nla_put(reply, HMA_PRIO_ATTR_MISSED, sizeof(missed), missed) ||
	    nla_put_string(reply, HMA_PRIO_ATTR_GEN_STR, gen) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_PKG_COUNT, pkg_count) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_APK_COUNT, apk_count) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_COUNT, dir_count) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_HIT_DIR, hits_dir,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_HIT_STAT, hits_stat,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, HMA_PRIO_ATTR_TAG_NAMED, tag_named,
			      HMA_PRIO_ATTR_UNSPEC) ||
	    nla_put(reply, HMA_PRIO_ATTR_DIR_CATS, sizeof(dir_rep.cats), dir_rep.cats) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_ADDED, dir_rep.added) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_PRUNED, dir_rep.pruned) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DIR_ERRORS, dir_rep.errors) ||
	    nla_put_string(reply, HMA_PRIO_ATTR_DIR_DETAIL, dir_rep.detail) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DEGRADE_MASK, deg) ||
	    nla_put_string(reply, HMA_PRIO_ATTR_DEGRADE_REASON, deg_reason) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_APK_DIR_COUNT, apk_dir_count) ||
	    nla_put_u32(reply, HMA_PRIO_ATTR_DATA_DIR_COUNT, data_dir_count)) {
		genlmsg_cancel(reply, hdr);
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static const struct genl_ops hma_prio_ops[] = {
	{ .cmd = HMA_PRIO_CMD_BEGIN,       .flags = GENL_ADMIN_PERM, .doit = cmd_begin },
	{ .cmd = HMA_PRIO_CMD_ADD_ROWS,    .flags = GENL_ADMIN_PERM, .doit = cmd_add_rows },
	{ .cmd = HMA_PRIO_CMD_COMMIT,      .flags = GENL_ADMIN_PERM, .doit = cmd_commit },
	{ .cmd = HMA_PRIO_CMD_CLEAR,       .flags = GENL_ADMIN_PERM, .doit = cmd_clear },
	{ .cmd = HMA_PRIO_CMD_STATUS,      .flags = GENL_ADMIN_PERM, .doit = cmd_status },
	{ .cmd = HMA_PRIO_CMD_PKG_BEGIN,   .flags = GENL_ADMIN_PERM, .doit = cmd_pkg_begin },
	{ .cmd = HMA_PRIO_CMD_PKG_ADD,     .flags = GENL_ADMIN_PERM, .doit = cmd_pkg_add },
	{ .cmd = HMA_PRIO_CMD_PKG_COMMIT,  .flags = GENL_ADMIN_PERM, .doit = cmd_pkg_commit },
	{ .cmd = HMA_PRIO_CMD_APK_BEGIN,   .flags = GENL_ADMIN_PERM, .doit = cmd_apk_begin },
	{ .cmd = HMA_PRIO_CMD_APK_ADD,     .flags = GENL_ADMIN_PERM, .doit = cmd_apk_add },
	{ .cmd = HMA_PRIO_CMD_APK_COMMIT,  .flags = GENL_ADMIN_PERM, .doit = cmd_apk_commit },
	{ .cmd = HMA_PRIO_CMD_DIR_REFRESH, .flags = GENL_ADMIN_PERM, .doit = cmd_dir_refresh },
	{ .cmd = HMA_PRIO_CMD_APK_PATCH,   .flags = GENL_ADMIN_PERM, .doit = cmd_apk_patch },
	{ .cmd = HMA_PRIO_CMD_QUERY,       .flags = GENL_ADMIN_PERM, .doit = cmd_query },
};

/* Registration precedes directory initialization. Reject requests until
 * initialization has finished, including during a failed module load.
 */
static bool g_ready;

static int hma_require_ready(const struct genl_split_ops *ops, struct sk_buff *skb,
			     struct genl_info *info)
{
	return smp_load_acquire(&g_ready) ? 0 : -EAGAIN;
}

static struct genl_family hma_prio_genl_family = {
	.name     = HMA_PRIO_GENL_NAME,
	.version  = HMA_PRIO_GENL_VERSION,
	.maxattr  = HMA_PRIO_ATTR_MAX,
	.policy   = hma_prio_nl_policy,
	.module   = THIS_MODULE,
	.pre_doit = hma_require_ready,
	.ops      = hma_prio_ops,
	.n_ops    = ARRAY_SIZE(hma_prio_ops),
};

static int __init hma_prio_init(void)
{
	int rc;

	rc = register_kretprobe(&g_kp_getprio);
	if (rc) {
		pr_err("hma_prio_shield: register __arm64_sys_getpriority failed (%d)\n", rc);
		return rc;
	}
	g_hooks_mask |= HMA_HOOK_GETPRIO;

	if (register_kretprobe(&g_kp_setprio) == 0) {
		g_hooks_mask |= HMA_HOOK_SETPRIO;
	} else {
		g_degrade_mask |= HMA_DEG_SETPRIO;
		pr_warn("hma_prio_shield: __arm64_sys_setpriority hook unavailable\n");
	}

	if (register_kretprobe(&g_kp_ioprio_get) == 0) {
		g_hooks_mask |= HMA_HOOK_IOPRIO_GET;
	} else {
		g_degrade_mask |= HMA_DEG_IOPRIO_GET;
		pr_warn("hma_prio_shield: __arm64_sys_ioprio_get hook unavailable\n");
	}

	if (register_kretprobe(&g_kp_ioprio_set) == 0) {
		g_hooks_mask |= HMA_HOOK_IOPRIO_SET;
	} else {
		g_degrade_mask |= HMA_DEG_IOPRIO_SET;
		pr_warn("hma_prio_shield: __arm64_sys_ioprio_set hook unavailable\n");
	}

	hma_tag_init();

	rc = genl_register_family(&hma_prio_genl_family);
	if (rc) {
		pr_err("hma_prio_shield: genl_register_family failed (%d)\n", rc);
		hma_tag_exit();
		if (g_hooks_mask & HMA_HOOK_IOPRIO_SET)
			unregister_kretprobe(&g_kp_ioprio_set);
		if (g_hooks_mask & HMA_HOOK_IOPRIO_GET)
			unregister_kretprobe(&g_kp_ioprio_get);
		if (g_hooks_mask & HMA_HOOK_SETPRIO)
			unregister_kretprobe(&g_kp_setprio);
		unregister_kretprobe(&g_kp_getprio);
		g_hooks_mask = 0;
		return rc;
	}

	/* Install VFS parent guards last so genl init failure never rolls them back. */
	rc = hma_dir_init();
	if (rc) {
		pr_err("hma_prio_shield: hma_dir_init failed (%d)\n", rc);
		genl_unregister_family(&hma_prio_genl_family);
		hma_tag_exit();
		if (g_hooks_mask & HMA_HOOK_IOPRIO_SET)
			unregister_kretprobe(&g_kp_ioprio_set);
		if (g_hooks_mask & HMA_HOOK_IOPRIO_GET)
			unregister_kretprobe(&g_kp_ioprio_get);
		if (g_hooks_mask & HMA_HOOK_SETPRIO)
			unregister_kretprobe(&g_kp_setprio);
		unregister_kretprobe(&g_kp_getprio);
		g_hooks_mask = 0;
		return rc;
	}

	smp_store_release(&g_ready, true);
	pr_info("hma_prio_shield: loaded (hooks=0x%x, max_callers=%u, dirs=%u)\n",
		g_hooks_mask | hma_tag_hooks_mask() | hma_dir_hooks_mask(),
		HMA_MAX_CALLERS, hma_dir_guard_count());
	return 0;
}

static void __exit hma_prio_exit(void)
{
	struct hma_policy_table *old_pol;

	smp_store_release(&g_ready, false);
	genl_unregister_family(&hma_prio_genl_family);
	cancel_delayed_work_sync(&g_staging_gc);

	hma_dir_exit();
	hma_tag_exit();

	if (g_hooks_mask & HMA_HOOK_IOPRIO_SET)
		unregister_kretprobe(&g_kp_ioprio_set);
	if (g_hooks_mask & HMA_HOOK_IOPRIO_GET)
		unregister_kretprobe(&g_kp_ioprio_get);
	if (g_hooks_mask & HMA_HOOK_SETPRIO)
		unregister_kretprobe(&g_kp_setprio);
	if (g_hooks_mask & HMA_HOOK_GETPRIO)
		unregister_kretprobe(&g_kp_getprio);

	mutex_lock(&g_policy_lock);
	hma_drop_staging_locked();
	old_pol = rcu_dereference_protected(g_active_policy,
					    lockdep_is_held(&g_policy_lock));
	rcu_assign_pointer(g_active_policy, NULL);
	mutex_unlock(&g_policy_lock);

	if (old_pol)
		call_rcu(&old_pol->rcu, hma_policy_rcu_free);
	hma_clear_aux();
	rcu_barrier();
	pr_info("hma_prio_shield: unloaded\n");
}

module_init(hma_prio_init);
module_exit(hma_prio_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("HMA-OSS Local Kernel Shield");
MODULE_DESCRIPTION("RCU O(1) HMA-OSS scoped priority & directory UID shield (2048x10000)");
MODULE_VERSION("1.0.19");
