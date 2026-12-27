// SPDX-License-Identifier: GPL-2.0
/*
 * cpuclock_shield.c - Minimal, POSIX CPU clock side-channel shield
 *
 * Target: Android GKI 6.6 (arm64, CONFIG_KPROBES=y, CONFIG_CFI_CLANG=y, CONFIG_MODVERSIONS=y)
 *
 * v1.1.0 Upgrades:
 *   - Replaced 16-entry exempt_uids array with a 10,000-bit RCU double-buffered
 *     Android AppID bitmap (AppID 10000..19999, 1.25 KB per table).
 *   - Supports O(1) lock-free lookup for hundreds of system apps (including
 *     system apps updated in /data/app) and automatically covers multi-user /
 *     dual-app instances via app_id = uid % 100000.
 *   - Added atomic multi-chunk staging protocol ("begin" / "+u1,u2,..." / "commit")
 *     on /sys/module/cpuclock_shield/parameters/exempt_uids so large lists sync
 *     with zero unexempted window and no PAGE_SIZE truncation.
 */

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/cache.h>
#include <linux/ctype.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/posix-timers.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#define MODULE_TAG        "cpuclock_shield"
#define AID_USER_OFFSET   100000U
#define AID_APP_START     10000U
#define AID_APP_END       19999U
#define APPID_BITMAP_BITS (AID_APP_END - AID_APP_START + 1U) /* 10000 bits = 1250 bytes */

/*
 * Guaranteed-invalid dynamic CPU clocks:
 *   - BOGUS_CPUCLOCK: PID = 0x0fffffff, WHICH = 3 (CPUCLOCK_MAX). Safe inside
 *     posix_cpu_* (already dispatched to clock_posix_cpu -> -EINVAL).
 *   - BOGUS_TIMER_CPUCLOCK: PID = 0x0fffffff, WHICH = CPUCLOCK_PROF (0). Used
 *     by sys_timer_create so clockid_to_kclock() does NOT match CLOCKFD (3) and
 *     route to clock_posix_dynamic (-EOPNOTSUPP instead of -EINVAL).
 */
#ifndef CLOCKFD
#define CLOCKFD 3
#endif
#ifndef CLOCKFD_MASK
#define CLOCKFD_MASK (CPUCLOCK_PERTHREAD_MASK | CPUCLOCK_CLOCK_MASK)
#endif
#define BOGUS_CPUCLOCK       ((clockid_t)(((~0x0fffffffU) << 3) | CPUCLOCK_MAX))
#define BOGUS_TIMER_CPUCLOCK ((clockid_t)(((~0x0fffffffU) << 3) | CPUCLOCK_PROF))

/* Runtime-tunable parameters (root-only 0600 to prevent unprivileged probing) */
static bool enabled = true;
module_param(enabled, bool, 0600);
MODULE_PARM_DESC(enabled, "Enable or disable POSIX CPU clock shielding (default: 1)");

/* Userspace requires extended commit semantics before starting a batch. */
static unsigned int policy_abi = 2;
module_param(policy_abi, uint, 0400);
static unsigned int uid_min = AID_APP_START;

MODULE_PARM_DESC(uid_min, "Minimum Android AppID (uid % 100000) to shield (default: 10000)");

/*
 * Double-buffered RCU-swapped exempt AppID bitmap + staging buffer:
 *   - Zero dynamic allocation on hot path, O(1) test_bit() lookup.
 *   - Readers always see either the complete old bitmap or the complete new bitmap.
 */
struct exempt_bitmap {
	DECLARE_BITMAP(bits, APPID_BITMAP_BITS);
	u32 count;
	u32 minimum;
};

static struct exempt_bitmap exempt_tables[2] = { { .minimum = AID_APP_START } };
static struct exempt_bitmap staging_table;
static struct exempt_bitmap __rcu *active_exempt = &exempt_tables[0];
static DEFINE_MUTEX(exempt_write_lock);
static bool stage_invalid, stage_open;

static int parse_csv_into_bitmap(const char *csv, struct exempt_bitmap *dst)
{
	char *kbuf, *s, *tok;
	int err = 0;

	kbuf = kstrdup(csv, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	s = strim(kbuf);
	while ((tok = strsep(&s, ", \t\n\r")) != NULL) {
		unsigned int raw_uid;
		u32 app_id;

		if (!*tok)
			continue;
		err = kstrtouint(tok, 10, &raw_uid);
		if (err)
			break;

		app_id = raw_uid % AID_USER_OFFSET;
		if (app_id >= AID_APP_START && app_id <= AID_APP_END) {
			u32 idx = app_id - AID_APP_START;

			if (!test_bit(idx, dst->bits)) {
				__set_bit(idx, dst->bits);
				dst->count++;
			}
		}
	}

	kfree(kbuf);
	return err;
}

static void publish_staging_locked(unsigned int minimum)
{
	struct exempt_bitmap *cur, *next;

	cur = rcu_dereference_protected(active_exempt,
					lockdep_is_held(&exempt_write_lock));
	/* Avoid a grace period when a package event leaves the bitmap unchanged. */
	if (cur->minimum == minimum && cur->count == staging_table.count &&
	    !memcmp(cur->bits, staging_table.bits, sizeof(cur->bits)))
		return;
	next = (cur == &exempt_tables[0]) ? &exempt_tables[1] : &exempt_tables[0];

	bitmap_copy(next->bits, staging_table.bits, APPID_BITMAP_BITS);
	next->count = staging_table.count;
	next->minimum = minimum;
	WRITE_ONCE(uid_min, minimum);

	rcu_assign_pointer(active_exempt, next);
	synchronize_rcu();
}

/* Preserve the standalone uid_min parameter. The hot path reads only the
 * immutable RCU snapshot. A standalone write cancels any pending batch. */
static int minimum_set(const char *val, const struct kernel_param *kp)
{
	struct exempt_bitmap *cur;
	unsigned int minimum;

	if (!val || kstrtouint(val, 0, &minimum) || minimum >= AID_USER_OFFSET)
		return -EINVAL;
	mutex_lock(&exempt_write_lock);
	cur = rcu_dereference_protected(active_exempt,
					lockdep_is_held(&exempt_write_lock));
	stage_open = false;
	staging_table = *cur;
	publish_staging_locked(minimum);
	mutex_unlock(&exempt_write_lock);
	return 0;
}

static int minimum_get(char *buffer, const struct kernel_param *kp)
{
	struct exempt_bitmap *bm;
	unsigned int minimum;

	rcu_read_lock();
	bm = rcu_dereference(active_exempt);
	minimum = bm->minimum;
	rcu_read_unlock();
	return scnprintf(buffer, PAGE_SIZE, "%u\n", minimum);
}

static const struct kernel_param_ops minimum_ops = {
	.set = minimum_set,
	.get = minimum_get,
};
module_param_cb(uid_min, &minimum_ops, &uid_min, 0600);

/*
 * Custom param handler for exempt_uids:
 *   - "begin"        : clear staging bitmap (active bitmap untouched)
 *   - "+u1,u2,..."   : append AppIDs into staging bitmap (active bitmap untouched)
 *   - "commit"       : atomically swap staging bitmap into active_exempt via RCU
 *   - "" / "clear"   : atomically clear active_exempt to 0
 *   - "u1,u2,..."    : single-shot atomic replace (backward-compatible)
 */
static int exempt_uids_set(const char *val, const struct kernel_param *kp)
{
	char *kbuf, *s;
	int err = 0;
	unsigned int expected, minimum;
	char *arg, *num;

	mutex_lock(&exempt_write_lock);

	if (!val) {
		stage_open = false;
		bitmap_zero(staging_table.bits, APPID_BITMAP_BITS);
		staging_table.count = 0;
		stage_invalid = false;
		publish_staging_locked(uid_min);
		mutex_unlock(&exempt_write_lock);
		return 0;
	}

	kbuf = kstrdup(val, GFP_KERNEL);
	if (!kbuf) {
		stage_open = false;
		mutex_unlock(&exempt_write_lock);
		return -ENOMEM;
	}

	s = strim(kbuf);
	if (!*s || strcmp(s, "clear") == 0) {
		stage_open = false;
		bitmap_zero(staging_table.bits, APPID_BITMAP_BITS);
		staging_table.count = 0;
		stage_invalid = false;
		publish_staging_locked(uid_min);
	} else if (strcmp(s, "begin") == 0) {
		stage_open = true;
		bitmap_zero(staging_table.bits, APPID_BITMAP_BITS);
		staging_table.count = 0;
		stage_invalid = false;
	} else if (!strcmp(s, "commit") || !strncmp(s, "commit ", 7) || !strncmp(s, "commit\t", 7)) {
		/* commit [count [minimum]] publishes both fields at once. */
		minimum = uid_min;
		arg = s[6] ? skip_spaces(s + 7) : NULL;
		if (!stage_open || stage_invalid) {
			err = -EINVAL;
			goto out;
		}
		if (arg) {
			num = strsep(&arg, " \t");
			if (kstrtouint(num, 10, &expected) ||
			    expected != staging_table.count ||
			    (arg && (kstrtouint(skip_spaces(arg), 10, &minimum) ||
				     minimum >= AID_USER_OFFSET))) {
				err = -EINVAL;
				goto out;
			}
		}
		publish_staging_locked(minimum);
		stage_open = false;
		bitmap_zero(staging_table.bits, APPID_BITMAP_BITS);
		staging_table.count = 0;
	} else if (s[0] == '+') {
		if (!stage_open || stage_invalid) {
			err = -EINVAL;
			goto out;
		}
		err = parse_csv_into_bitmap(s + 1, &staging_table);
		if (err)
			stage_invalid = true;
	} else {
		/* Single-shot atomic replace */
		stage_open = false;
		bitmap_zero(staging_table.bits, APPID_BITMAP_BITS);
		staging_table.count = 0;
		err = parse_csv_into_bitmap(s, &staging_table);
		stage_invalid = !!err;
		if (!err)
			publish_staging_locked(uid_min);
	}

out:
	kfree(kbuf);
	mutex_unlock(&exempt_write_lock);
	return err;
}

static int exempt_uids_get(char *buffer, const struct kernel_param *kp)
{
	struct exempt_bitmap *bm;
	unsigned long bit;
	int len = 0;
	bool first = true;

	rcu_read_lock();
	bm = rcu_dereference(active_exempt);
	for_each_set_bit(bit, bm->bits, APPID_BITMAP_BITS) {
		if (len >= PAGE_SIZE - 16) {
			len += scnprintf(buffer + len, PAGE_SIZE - len, ",...");
			break;
		}
		len += scnprintf(buffer + len, PAGE_SIZE - len, "%s%lu",
				 first ? "" : ",", bit + AID_APP_START);
		first = false;
	}
	rcu_read_unlock();

	len += scnprintf(buffer + len, PAGE_SIZE - len, "\n");
	return len;
}

static const struct kernel_param_ops exempt_uids_ops = {
	.set = exempt_uids_set,
	.get = exempt_uids_get,
};
module_param_cb(exempt_uids, &exempt_uids_ops, NULL, 0600);
MODULE_PARM_DESC(exempt_uids, "Exempt AppID bitmap (CSV replace, or begin / +CSV / commit [count [minimum]])");

static int exempt_count_get(char *buffer, const struct kernel_param *kp)
{
	struct exempt_bitmap *bm;
	u32 cnt;

	rcu_read_lock();
	bm = rcu_dereference(active_exempt);
	cnt = bm->count;
	rcu_read_unlock();

	return scnprintf(buffer, PAGE_SIZE, "%u\n", cnt);
}

static const struct kernel_param_ops exempt_count_ops = {
	.get = exempt_count_get,
};
module_param_cb(exempt_count, &exempt_count_ops, NULL, 0400);
MODULE_PARM_DESC(exempt_count, "Number of active exempt AppIDs in the bitmap");

/* Counters are sharded by the current task's kernel PID, not by policy.
 * Each shard has its own cache line. No per-CPU exported symbols, no
 * allocations, and no counter sampling; readers sum every shard. */
#define CLOCK_STAT_SHARDS 32U
struct clock_stat_shard {
	atomic64_t count;
} ____cacheline_aligned_in_smp;
static struct clock_stat_shard blocked_total[CLOCK_STAT_SHARDS];

static inline unsigned int clock_stat_index(unsigned int pid)
{
	return pid & (CLOCK_STAT_SHARDS - 1);
}

static inline void count_blocked_clock(void)
{
	atomic64_inc(&blocked_total[clock_stat_index((unsigned int)current->pid)].count);
}

static u64 read_blocked_total(void)
{
	u64 total = 0;
	unsigned int i;

	for (i = 0; i < CLOCK_STAT_SHARDS; i++)
		total += (u64)atomic64_read(&blocked_total[i].count);
	return total;
}

static int blocked_count_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%lld\n",
			 (long long)read_blocked_total());
}

static const struct kernel_param_ops blocked_count_ops = {
	.get = blocked_count_get,
};
module_param_cb(blocked_count, &blocked_count_ops, NULL, 0400);
MODULE_PARM_DESC(blocked_count, "Total number of blocked external POSIX CPU clock queries");

/* SDK sandbox IDs are separate identities. Inheritance is explicit and off
 * by default. Isolated/zygote UIDs have no arithmetic owner mapping. */
static bool inherit_sdk_sandbox;
module_param(inherit_sdk_sandbox, bool, 0600);
MODULE_PARM_DESC(inherit_sdk_sandbox, "Opt-in SDK sandbox policy inheritance (default 0)");

static inline u32 rule_appid(u32 app_id)
{
	if (app_id >= 20000U && app_id <= 29999U && READ_ONCE(inherit_sdk_sandbox))
		return app_id - 10000U;
	return app_id;
}

static __always_inline bool is_appid_exempt(u32 app_id)
{
	struct exempt_bitmap *bm;
	bool exempt;
	u32 mapped = rule_appid(app_id);

	rcu_read_lock();
	bm = rcu_dereference(active_exempt);
	exempt = app_id < bm->minimum ||
		 (mapped >= AID_APP_START && mapped <= AID_APP_END &&
		  test_bit(mapped - AID_APP_START, bm->bits));
	rcu_read_unlock();
	return exempt;
}

/*
 * Returns true if the caller is a non-exempt third-party app attempting to
 * access a POSIX CPU clock belonging to any task outside its own thread group.
 */
static bool should_block_clock(clockid_t clk)
{
	u32 uid, app_id;
	pid_t target_pid;
	pid_t self_tgid;
	pid_t self_pid;
	struct pid *p;
	struct task_struct *t;
	bool same_group;

	/* Positive clock IDs never enter the UID or PID policy path. */
	if (clk >= 0)
		return false;

	if (unlikely(!READ_ONCE(enabled)))
		return false;

	if (unlikely(!in_task()))
		return false;

	target_pid = CPUCLOCK_PID(clk);
	if (target_pid <= 0)
		return false;

	/*
	 * Normalize to Android AppID (uid % 100000):
	 *   - app_id < uid_min (default 10000) -> root/system/shell across all users -> allow
	 *   - app_id in exempt bitmap (system apps incl. /data/app updates + user exemptions) -> allow
	 */
	uid = __kuid_val(current_uid());
	app_id = uid % AID_USER_OFFSET;
	if (unlikely(is_appid_exempt(app_id)))
		return false;

	self_tgid = task_tgid_vnr(current);
	if (target_pid == self_tgid)
		return false;

	self_pid = task_pid_vnr(current);
	if (target_pid == self_pid)
		return false;

	rcu_read_lock();
	p = find_vpid(target_pid);
	t = p ? pid_task(p, PIDTYPE_PID) : NULL;
	same_group = t && same_thread_group(current, t);
	rcu_read_unlock();

	return !same_group;
}

static int __kprobes clk_arg0_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
	clockid_t clk = (clockid_t)(s32)regs->regs[0];

	if (unlikely(should_block_clock(clk))) {
		regs->regs[0] = (u64)(s64)(s32)BOGUS_CPUCLOCK;
		count_blocked_clock();
	}
	return 0;
}

static int __kprobes sys_timer_create_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *u_regs = (struct pt_regs *)regs->regs[0];
	clockid_t clk;

	if (unlikely(!u_regs))
		return 0;

	clk = (clockid_t)(s32)u_regs->regs[0];
	/* Dynamic FD clocks (FD_TO_CLOCKID) have low 3 bits == CLOCKFD; leave untouched. */
	if ((clk & CLOCKFD_MASK) == CLOCKFD)
		return 0;
	if (unlikely(should_block_clock(clk))) {
		u_regs->regs[0] = (u64)(s64)(s32)BOGUS_TIMER_CPUCLOCK;
		count_blocked_clock();
	}
	return 0;
}

struct shield_probe {
	struct kprobe kp;
	bool registered;
	bool required;
};

static struct shield_probe probes[] = {
	{
		.kp = {
			.symbol_name = "posix_cpu_clock_get",
			.pre_handler = clk_arg0_pre_handler,
		},
		.required = true,
	},
	{
		.kp = {
			.symbol_name = "posix_cpu_clock_getres",
			.pre_handler = clk_arg0_pre_handler,
		},
		.required = true,
	},
	{
		.kp = {
			.symbol_name = "posix_cpu_clock_set",
			.pre_handler = clk_arg0_pre_handler,
		},
		.required = false,
	},
	{
		.kp = {
			.symbol_name = "posix_cpu_nsleep",
			.pre_handler = clk_arg0_pre_handler,
		},
		.required = false,
	},
	{
		.kp = {
			.symbol_name = "__arm64_sys_timer_create",
			.pre_handler = sys_timer_create_pre_handler,
		},
		.required = false,
	},
	{
		.kp = {
			.symbol_name = "__arm64_compat_sys_timer_create",
			.pre_handler = sys_timer_create_pre_handler,
		},
		.required = false,
	},
};

static int active_probes_get(char *buffer, const struct kernel_param *kp)
{
	int i, len = 0;

	for (i = 0; i < ARRAY_SIZE(probes); i++)
		len += scnprintf(buffer + len, PAGE_SIZE - len, "%s %s\n",
				 probes[i].kp.symbol_name,
				 READ_ONCE(probes[i].registered) ? "ACTIVE" : "SKIPPED");
	return len;
}

static const struct kernel_param_ops active_probes_ops = {
	.get = active_probes_get,
};
module_param_cb(active_probes, &active_probes_ops, NULL, 0400);

static int probe_stats_get(char *buffer, const struct kernel_param *kp)
{
	int i, len = 0;

	for (i = 0; i < ARRAY_SIZE(probes); i++)
		len += scnprintf(buffer + len, PAGE_SIZE - len,
				"%s %s required=%d nmissed=%lu\n",
				probes[i].kp.symbol_name,
				READ_ONCE(probes[i].registered) ? "ACTIVE" : "SKIPPED",
				probes[i].required,
				READ_ONCE(probes[i].registered) ?
					(unsigned long)READ_ONCE(probes[i].kp.nmissed) : 0UL);
	return len;
}
static const struct kernel_param_ops probe_stats_ops = {
	.get = probe_stats_get,
};
module_param_cb(probe_stats, &probe_stats_ops, NULL, 0400);

static int __init cpuclock_shield_init(void)
{
	int i, ret;
	int active = 0;

	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		ret = register_kprobe(&probes[i].kp);
		if (ret < 0) {
			if (probes[i].required) {
				pr_err(MODULE_TAG ": failed to register required kprobe %s (%d)\n",
				       probes[i].kp.symbol_name, ret);
				goto err_unwind;
			}
			pr_warn(MODULE_TAG ": optional kprobe %s skipped (%d)\n",
				probes[i].kp.symbol_name, ret);
			continue;
		}
		probes[i].registered = true;
		active++;
	}

	pr_info(MODULE_TAG ": v1.2.5 loaded (%d/%zu probes active, uid_min=%u, enabled=%d)\n",
		active, ARRAY_SIZE(probes), uid_min, enabled);
	return 0;

err_unwind:
	while (--i >= 0) {
		if (probes[i].registered) {
			unregister_kprobe(&probes[i].kp);
			probes[i].registered = false;
		}
	}
	return ret;
}

static void __exit cpuclock_shield_exit(void)
{
	int i;

	for (i = ARRAY_SIZE(probes) - 1; i >= 0; i--) {
		if (probes[i].registered) {
			unregister_kprobe(&probes[i].kp);
			probes[i].registered = false;
		}
	}
	pr_info(MODULE_TAG ": unloaded (blocked_total=%lld)\n",
		(long long)read_blocked_total());
}

module_init(cpuclock_shield_init);
module_exit(cpuclock_shield_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("cpuclock_shield");
MODULE_DESCRIPTION("Minimal POSIX CPU clock side-channel shield with O(1) system-app AppID bitmap for Android GKI 6.6");
MODULE_VERSION("1.2.5");
