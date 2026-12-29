// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_main.c - Kernel-level HMA-OSS scoped priority UID shield (GKI 6.6).
 *
 * Performance-tuned hot path:
 *   - __read_mostly RCU policy pointer (isolated from mutex/staging cache lines)
 *   - Per-CPU hit counters (this_cpu_inc: zero cross-core cache-line bouncing)
 *   - Always-inlined O(1) lookup with inline User 0 index & zero divisions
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

#include "hma_prio_policy.h"
#include "hma_prio_uapi.h"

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
static struct hma_policy_table __rcu *g_active_policy __read_mostly;
static u32 g_hooks_mask __read_mostly;
static DEFINE_PER_CPU(struct hma_prio_pcpu_stats, g_pcpu_stats);

/* Cold control-plane state */
static struct hma_policy_table *g_staging_policy;
static u32 g_staging_tx_id;
static u32 g_next_tx_id = 1;
static DEFINE_MUTEX(g_policy_lock);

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

static __always_inline bool hma_should_hide_uid(u32 target_uid)
{
	const struct hma_policy_table *tbl;
	u32 caller_uid;
	bool hidden;

	if (unlikely(!rcu_access_pointer(g_active_policy)))
		return false;

	if (target_uid < HMA_FIRST_APP_ID || target_uid > 0x7FFFFFFFU)
		return false;

	caller_uid = __kuid_val(current_uid());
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
	old = rcu_dereference_protected(g_active_policy,
					lockdep_is_held(&g_policy_lock));
	rcu_assign_pointer(g_active_policy, next);
	mutex_unlock(&g_policy_lock);

	if (old)
		call_rcu(&old->rcu, hma_policy_rcu_free);
	return 0;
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
	return 0;
}

static int cmd_status(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;
	u8 enabled = 0, isolated_mode = HMA_ISOLATED_OFF;
	u32 callers = 0;
	const u32 missed[] = {
		READ_ONCE(g_kp_getprio.nmissed),
		READ_ONCE(g_kp_setprio.nmissed),
		READ_ONCE(g_kp_ioprio_get.nmissed),
		READ_ONCE(g_kp_ioprio_set.nmissed),
	};
	u64 pairs = 0;
	u64 hits_get = 0, hits_set = 0, hits_io = 0;
	char gen[HMA_GEN_STR_MAX] = "";
	const struct hma_policy_table *tbl;
	int cpu;

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	if (tbl) {
		enabled = 1;
		isolated_mode = tbl->isolated_mode;
		callers = tbl->caller_count;
		pairs = tbl->total_pairs;
		strscpy(gen, tbl->generation, sizeof(gen));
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
	    nla_put_u32(reply, HMA_PRIO_ATTR_HOOKS_MASK, g_hooks_mask) ||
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
	    nla_put_string(reply, HMA_PRIO_ATTR_GEN_STR, gen)) {
		genlmsg_cancel(reply, hdr);
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static const struct genl_ops hma_prio_ops[] = {
	{
		.cmd   = HMA_PRIO_CMD_BEGIN,
		.flags = GENL_ADMIN_PERM,
		.doit  = cmd_begin,
	},
	{
		.cmd   = HMA_PRIO_CMD_ADD_ROWS,
		.flags = GENL_ADMIN_PERM,
		.doit  = cmd_add_rows,
	},
	{
		.cmd   = HMA_PRIO_CMD_COMMIT,
		.flags = GENL_ADMIN_PERM,
		.doit  = cmd_commit,
	},
	{
		.cmd   = HMA_PRIO_CMD_CLEAR,
		.flags = GENL_ADMIN_PERM,
		.doit  = cmd_clear,
	},
	{
		.cmd   = HMA_PRIO_CMD_STATUS,
		.flags = GENL_ADMIN_PERM,
		.doit  = cmd_status,
	},
};

static struct genl_family hma_prio_genl_family = {
	.name     = HMA_PRIO_GENL_NAME,
	.version  = HMA_PRIO_GENL_VERSION,
	.maxattr  = HMA_PRIO_ATTR_MAX,
	.policy   = hma_prio_nl_policy,
	.module   = THIS_MODULE,
	.ops      = hma_prio_ops,
	.n_ops    = ARRAY_SIZE(hma_prio_ops),
};

static int __init hma_prio_init(void)
{
	int rc;

	if (register_kretprobe(&g_kp_getprio) == 0)
		g_hooks_mask |= HMA_HOOK_GETPRIO;
	else
		pr_warn("hma_prio_shield: failed to hook __arm64_sys_getpriority\n");

	if (register_kretprobe(&g_kp_setprio) == 0)
		g_hooks_mask |= HMA_HOOK_SETPRIO;
	else
		pr_warn("hma_prio_shield: failed to hook __arm64_sys_setpriority\n");

	if (register_kretprobe(&g_kp_ioprio_get) == 0)
		g_hooks_mask |= HMA_HOOK_IOPRIO_GET;
	else
		pr_warn("hma_prio_shield: failed to hook __arm64_sys_ioprio_get\n");

	if (register_kretprobe(&g_kp_ioprio_set) == 0)
		g_hooks_mask |= HMA_HOOK_IOPRIO_SET;
	else
		pr_warn("hma_prio_shield: failed to hook __arm64_sys_ioprio_set\n");

	/* Publish control commands last. A failed init must never queue work. */
	rc = (g_hooks_mask & HMA_HOOK_GETPRIO) ?
		genl_register_family(&hma_prio_genl_family) : -ENODEV;
	if (rc) {
		if (g_hooks_mask & HMA_HOOK_GETPRIO)
			unregister_kretprobe(&g_kp_getprio);
		if (g_hooks_mask & HMA_HOOK_SETPRIO)
			unregister_kretprobe(&g_kp_setprio);
		if (g_hooks_mask & HMA_HOOK_IOPRIO_GET)
			unregister_kretprobe(&g_kp_ioprio_get);
		if (g_hooks_mask & HMA_HOOK_IOPRIO_SET)
			unregister_kretprobe(&g_kp_ioprio_set);
		return rc;
	}

	pr_info("hma_prio_shield: loaded (hooks=0x%x, max_callers=%u)\n",
		g_hooks_mask, HMA_MAX_CALLERS);
	return 0;
}

static void __exit hma_prio_exit(void)
{
	struct hma_policy_table *old;

	genl_unregister_family(&hma_prio_genl_family);
	cancel_delayed_work_sync(&g_staging_gc);

	if (g_hooks_mask & HMA_HOOK_GETPRIO)
		unregister_kretprobe(&g_kp_getprio);
	if (g_hooks_mask & HMA_HOOK_SETPRIO)
		unregister_kretprobe(&g_kp_setprio);
	if (g_hooks_mask & HMA_HOOK_IOPRIO_GET)
		unregister_kretprobe(&g_kp_ioprio_get);
	if (g_hooks_mask & HMA_HOOK_IOPRIO_SET)
		unregister_kretprobe(&g_kp_ioprio_set);

	mutex_lock(&g_policy_lock);
	hma_policy_free(g_staging_policy);
	g_staging_policy = NULL;
	old = rcu_dereference_protected(g_active_policy,
					lockdep_is_held(&g_policy_lock));
	rcu_assign_pointer(g_active_policy, NULL);
	mutex_unlock(&g_policy_lock);

	/* Wait for all active readers AND all queued call_rcu() callbacks before unmap */
	synchronize_rcu();
	rcu_barrier();
	hma_policy_free(old);
	pr_info("hma_prio_shield: unloaded\n");
}

module_init(hma_prio_init);
module_exit(hma_prio_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("HMA-OSS Local Kernel Shield");
MODULE_DESCRIPTION("RCU O(1) HMA-OSS scoped priority UID shield (2048x10000)");
MODULE_VERSION("1.0.16");
