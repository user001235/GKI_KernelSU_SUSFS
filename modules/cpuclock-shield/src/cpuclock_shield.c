// SPDX-License-Identifier: GPL-2.0
/*
 * cpuclock_shield.c - Minimal, zero-crash-risk POSIX CPU clock side-channel shield
 *
 * Target: Android GKI 6.6 (arm64, CONFIG_KPROBES=y, CONFIG_CFI_CLANG=y, CONFIG_MODVERSIONS=y)
 *
 * Design:
 *   Hooks all dynamic POSIX CPU clock entry points via plain kprobe
 *   pre_handlers (no kretprobes, no control-flow hijacking, no user-memory
 *   access, no internal struct-offset dereferences, no sleeping):
 *     1. posix_cpu_clock_get(const clockid_t clock, struct timespec64 *tp)
 *     2. posix_cpu_clock_getres(const clockid_t which_clock, struct timespec64 *tp)
 *     3. posix_cpu_clock_set(const clockid_t clock, const struct timespec64 *tp)
 *     4. posix_cpu_nsleep(const clockid_t which_clock, int flags, const struct timespec64 *rqtp)
 *     5. __arm64_sys_timer_create(const struct pt_regs *regs)
 *     6. __arm64_compat_sys_timer_create(const struct pt_regs *regs) [optional]
 *
 *   Only ARM64 AAPCS64 register x0 (or pt_regs->regs[0] at offset 0 for
 *   timer_create syscalls) is inspected/rewritten, and all PID/TGID lookups
 *   go through exported kernel helpers (__task_pid_nr_ns, find_vpid, pid_task),
 *   avoiding any internal struct layout dependency across 6.6.x kernels.
 *
 *   When a non-exempt third-party app (uid >= uid_min) passes a dynamic CPU
 *   clock (clock < 0) referring to any PID outside its own thread group
 *   (including external processes and forked child processes), the pre_handler
 *   rewrites the clockid_t argument to BOGUS_CPUCLOCK (an impossible PID +
 *   CPUCLOCK_MAX). The kernel's own validation path then immediately returns
 *   -EINVAL (which Android Bionic translates to ESRCH for clock_getcpuclockid),
 *   preventing external PID enumeration and cross-process CPU usage probing
 *   with zero crash risk.
 */

#include <linux/atomic.h>
#include <linux/cred.h>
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
#include <linux/string.h>
#include <linux/types.h>

#define MODULE_TAG "cpuclock_shield"
#define MAX_EXEMPT_UIDS 16

/*
 * Guaranteed-invalid dynamic CPU clock:
 *   - PID = 0x0fffffff (far above PID_MAX_LIMIT = 4194304)
 *   - WHICH = 3 (CPUCLOCK_MAX, fails kernel's first check immediately -> -EINVAL)
 */
#define BOGUS_CPUCLOCK ((clockid_t)(((~(s32)0x0fffffff) << 3) | CPUCLOCK_MAX))

/* Runtime-tunable parameters (root-only 0600 to prevent unprivileged probing) */
static bool enabled = true;
module_param(enabled, bool, 0600);
MODULE_PARM_DESC(enabled, "Enable or disable POSIX CPU clock shielding (default: 1)");

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0600);
MODULE_PARM_DESC(uid_min, "Minimum app UID to shield (default: 10000 / AID_APP_START)");

/*
 * Double-buffered RCU-swapped exempt UID table:
 *   - Zero dynamic allocation, zero transient empty-list window during updates.
 *   - Readers always see either the complete old table or the complete new table.
 */
struct exempt_table {
	int count;
	unsigned int uids[MAX_EXEMPT_UIDS];
};

static struct exempt_table exempt_tables[2];
static struct exempt_table __rcu *active_exempt = &exempt_tables[0];
static DEFINE_MUTEX(exempt_write_lock);

/*
 * Custom param handler for exempt_uids:
 *   - Rejects overlong input with -E2BIG instead of silently truncating.
 *   - Writing an empty string / newline cleanly clears the exempt list to 0.
 *   - Publishes updates atomically via RCU double-buffer swap + synchronize_rcu().
 */
static int exempt_uids_set(const char *val, const struct kernel_param *kp)
{
	unsigned int tmp[MAX_EXEMPT_UIDS];
	int n = 0;
	char buf[256];
	char *s, *tok;
	struct exempt_table *cur, *next;

	if (val) {
		if (strscpy(buf, val, sizeof(buf)) < 0)
			return -E2BIG;

		s = strim(buf);
		if (*s) {
			while ((tok = strsep(&s, ",")) != NULL) {
				unsigned int uid_val;
				int err;

				tok = strim(tok);
				if (!*tok)
					continue;
				if (n >= MAX_EXEMPT_UIDS)
					return -ENOSPC;
				err = kstrtouint(tok, 10, &uid_val);
				if (err)
					return err;
				tmp[n++] = uid_val;
			}
		}
	}

	mutex_lock(&exempt_write_lock);
	cur = rcu_dereference_protected(active_exempt,
					lockdep_is_held(&exempt_write_lock));
	next = (cur == &exempt_tables[0]) ? &exempt_tables[1] : &exempt_tables[0];

	if (n > 0)
		memcpy(next->uids, tmp, n * sizeof(tmp[0]));
	next->count = n;

	rcu_assign_pointer(active_exempt, next);
	synchronize_rcu();
	mutex_unlock(&exempt_write_lock);
	return 0;
}

static int exempt_uids_get(char *buffer, const struct kernel_param *kp)
{
	struct exempt_table *tbl;
	int i, len = 0;

	rcu_read_lock();
	tbl = rcu_dereference(active_exempt);
	for (i = 0; i < tbl->count; i++) {
		len += scnprintf(buffer + len, PAGE_SIZE - len, "%s%u",
				 i ? "," : "", tbl->uids[i]);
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
MODULE_PARM_DESC(exempt_uids, "Comma-separated list of up to 16 exempt app UIDs (empty clears list)");

static atomic64_t blocked_total = ATOMIC64_INIT(0);

static int blocked_count_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%lld\n",
			 (long long)atomic64_read(&blocked_total));
}

static const struct kernel_param_ops blocked_count_ops = {
	.get = blocked_count_get,
};
module_param_cb(blocked_count, &blocked_count_ops, NULL, 0400);
MODULE_PARM_DESC(blocked_count, "Total number of blocked external POSIX CPU clock queries");

static __always_inline bool is_uid_exempt(u32 uid)
{
	struct exempt_table *tbl;
	int i;

	rcu_read_lock();
	tbl = rcu_dereference(active_exempt);
	for (i = 0; i < tbl->count; i++) {
		if (tbl->uids[i] == uid) {
			rcu_read_unlock();
			return true;
		}
	}
	rcu_read_unlock();
	return false;
}

/*
 * Returns true if the caller is a non-exempt third-party app attempting to
 * access a POSIX CPU clock belonging to any task outside its own thread group.
 *
 * Executed in atomic kprobe context: strictly lock-free (RCU read-side only),
 * no allocations, no user-memory access, no sleeping.
 */
static bool should_block_clock(clockid_t clk)
{
	u32 uid;
	pid_t target_pid;
	pid_t self_tgid;
	pid_t self_pid;
	struct pid *p;
	struct task_struct *t;
	bool same_group;

	if (unlikely(!READ_ONCE(enabled)))
		return false;

	if (unlikely(!current || !in_task()))
		return false;

	/* Only dynamic POSIX CPU clocks (negative clockid_t) carry a PID. */
	if (clk >= 0)
		return false;

	/*
	 * PID == 0 means current process / current thread (e.g. PROCESS_CLOCK,
	 * THREAD_CLOCK, or clock_getcpuclockid(0, ...)). Always allow.
	 */
	target_pid = CPUCLOCK_PID(clk);
	if (target_pid <= 0)
		return false;

	/*
	 * Use inline __kuid_val(current_uid()) to avoid extra symbol
	 * dependencies (e.g. from_kuid_munged) and keep KMI compatibility.
	 */
	uid = __kuid_val(current_uid());
	if (uid < READ_ONCE(uid_min))
		return false;

	if (unlikely(is_uid_exempt(uid)))
		return false;

	/* Fast path: self TGID or self TID (via exported __task_pid_nr_ns). */
	self_tgid = task_tgid_vnr(current);
	if (target_pid == self_tgid)
		return false;

	self_pid = task_pid_vnr(current);
	if (target_pid == self_pid)
		return false;

	/*
	 * Allow both process-wide and per-thread CPU clock queries targeting
	 * any sibling thread in the SAME thread group (TGID). Any external
	 * process — including forked child processes or non-existent PIDs —
	 * has t == NULL or task_tgid_vnr(t) != self_tgid and is blocked.
	 *
	 * Uses task_tgid_vnr(t) (__task_pid_nr_ns) instead of reading
	 * t->signal directly, avoiding task_struct offset dependencies.
	 */
	rcu_read_lock();
	p = find_vpid(target_pid);
	t = p ? pid_task(p, PIDTYPE_PID) : NULL;
	same_group = (t != NULL && task_tgid_vnr(t) == self_tgid);
	rcu_read_unlock();

	return !same_group;
}

/*
 * Pre-handler for functions whose 1st argument (arm64 x0) is clockid_t:
 *   - posix_cpu_clock_get
 *   - posix_cpu_clock_getres
 *   - posix_cpu_clock_set
 *   - posix_cpu_nsleep
 */
static int __kprobes clk_arg0_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
	clockid_t clk = (clockid_t)(s32)regs->regs[0];

	if (unlikely(should_block_clock(clk))) {
		/* Sign-extend 32-bit bogus clockid_t into arm64 x0 register */
		regs->regs[0] = (u64)(s64)(s32)BOGUS_CPUCLOCK;
		atomic64_inc(&blocked_total);
	}
	return 0;
}

/*
 * Pre-handler for arm64 timer_create syscall wrappers:
 *   - __arm64_sys_timer_create(const struct pt_regs *regs)
 *   - __arm64_compat_sys_timer_create(const struct pt_regs *regs)
 *
 * Avoids dereferencing struct k_itimer (whose internal layout can vary across
 * 6.6.x configs). Instead reads/rewrites u_regs->regs[0] (which_clock), which
 * is always at offset 0 of struct pt_regs on arm64 and is overwritten by the
 * syscall return value (-EINVAL) on return anyway.
 */
static int __kprobes sys_timer_create_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *u_regs = (struct pt_regs *)regs->regs[0];
	clockid_t clk;

	if (unlikely(!u_regs))
		return 0;

	clk = (clockid_t)(s32)u_regs->regs[0];
	if (unlikely(should_block_clock(clk))) {
		u_regs->regs[0] = (u64)(s64)(s32)BOGUS_CPUCLOCK;
		atomic64_inc(&blocked_total);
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

	pr_info(MODULE_TAG ": loaded (%d/%zu probes active, uid_min=%u, enabled=%d)\n",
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
		(long long)atomic64_read(&blocked_total));
}

module_init(cpuclock_shield_init);
module_exit(cpuclock_shield_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("cpuclock_shield");
MODULE_DESCRIPTION("Minimal POSIX CPU clock side-channel shield for Android GKI 6.6");
MODULE_VERSION("1.0.5");
