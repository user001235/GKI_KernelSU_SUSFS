// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_tag.c - Per-task birth identity & APK-open isolated process attribution.
 *
 * Uses free high bits of task_thread_info(t)->flags (bits 40..53 = app_id + 1,
 * bit 55 = pending isolated child awaiting its first tracked APK/lib open).
 * All hooks use standard unloadable kprobes (commit_creds + vfs_open) with
 * zero kernel text patching and zero inode->i_fop mutation.
 */

#include <asm/ptrace.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/thread_info.h>
#include <linux/uidgid.h>

#include "hma_prio_internal.h"

#define HMA_TAG_SHIFT       40
#define HMA_TAG_MASK        0x3FFFUL
#define HMA_TAG_PENDING     (1UL << 55)
#define HMA_TAG_BITS        (HMA_TAG_MASK << HMA_TAG_SHIFT)
#define HMA_TAG_CLEAR       (HMA_TAG_BITS | HMA_TAG_PENDING)
#define HMA_TAG_SET(v)      (((unsigned long)(v)) << HMA_TAG_SHIFT)

static u32 g_tag_hooks_mask __read_mostly;
static u32 g_tag_degrade_mask __read_mostly;
static DEFINE_PER_CPU(u64, g_tag_named_pcpu);

u32 hma_encode_dev(dev_t s_dev)
{
	const u32 major = (u32)(s_dev >> 20) & 0xfffU;
	const u32 minor = (u32)s_dev & 0xfffffU;

	return (minor & 0xffU) | (major << 8) | ((minor & ~0xffU) << 12);
}

static inline unsigned long hma_ti_flags(struct task_struct *t)
{
	return READ_ONCE(task_thread_info(t)->flags);
}

static inline u32 hma_ti_tag(struct task_struct *t)
{
	return (u32)((hma_ti_flags(t) >> HMA_TAG_SHIFT) & HMA_TAG_MASK);
}

u32 hma_tag_current(void)
{
	return hma_ti_tag(current);
}

bool hma_tag_is_pending(void)
{
	return (hma_ti_flags(current) & HMA_TAG_PENDING) != 0;
}

static bool hma_ti_set_tag_one(struct task_struct *t, u32 tag, bool overwrite)
{
	unsigned long *p = (unsigned long *)&task_thread_info(t)->flags;
	unsigned long old, next;

	do {
		old = READ_ONCE(*p);
		if (!overwrite && (old & HMA_TAG_BITS))
			return false;
		next = (old & ~HMA_TAG_CLEAR) | HMA_TAG_SET(tag);
		if (next == old)
			return true;
	} while (cmpxchg(p, old, next) != old);
	return true;
}

static bool hma_ti_mark_pending_one(struct task_struct *t, bool overwrite)
{
	unsigned long *p = (unsigned long *)&task_thread_info(t)->flags;
	unsigned long old, next;

	do {
		old = READ_ONCE(*p);
		if (!overwrite && (old & HMA_TAG_BITS))
			return false;
		next = (old & ~HMA_TAG_CLEAR) | HMA_TAG_PENDING;
		if (next == old)
			return true;
	} while (cmpxchg(p, old, next) != old);
	return true;
}

static void hma_ti_set_tag_group(struct task_struct *t, u32 tag, bool overwrite)
{
	struct task_struct *thread;

	hma_ti_set_tag_one(t, tag, overwrite);
	rcu_read_lock();
	for_each_thread(t, thread) {
		if (thread != t)
			hma_ti_set_tag_one(thread, tag, overwrite);
	}
	rcu_read_unlock();
}

static void hma_ti_mark_pending_group(struct task_struct *t, bool overwrite)
{
	struct task_struct *thread;

	hma_ti_mark_pending_one(t, overwrite);
	rcu_read_lock();
	for_each_thread(t, thread) {
		if (thread != t)
			hma_ti_mark_pending_one(thread, overwrite);
	}
	rcu_read_unlock();
}

static void hma_tag_name_pending(u32 app_id)
{
	struct task_struct *thread;
	const u32 tag = app_id + 1U;
	bool named_self = false;

	if (app_id >= HMA_APP_ID_COUNT)
		return;

	rcu_read_lock();
	for_each_thread(current, thread) {
		unsigned long *p = (unsigned long *)&task_thread_info(thread)->flags;
		unsigned long old, next;

		do {
			old = READ_ONCE(*p);
			if (!(old & HMA_TAG_PENDING) || (old & HMA_TAG_BITS))
				break;
			next = (old & ~HMA_TAG_CLEAR) | HMA_TAG_SET(tag);
		} while (cmpxchg(p, old, next) != old);

		if (thread == current && hma_ti_tag(current) == tag)
			named_self = true;
	}
	rcu_read_unlock();

	if (named_self)
		this_cpu_inc(g_tag_named_pcpu);
}

static void hma_tag_prime(void)
{
	struct task_struct *task, *thread;

	rcu_read_lock();
	for_each_process(task) {
		for_each_thread(task, thread) {
			const struct cred *cred = __task_cred(thread);
			u32 off;

			if (!cred)
				continue;
			off = __kuid_val(cred->fsuid) % HMA_USER_RANGE;
			if (off >= HMA_FIRST_APP_ID && off <= HMA_SANDBOX_LAST_ID &&
			    hma_ti_tag(thread) == 0) {
				u32 app = off % HMA_APP_ID_COUNT;

				hma_ti_set_tag_one(thread, app + 1U, false);
			}
		}
	}
	rcu_read_unlock();
}

/* kprobe pre_handler on commit_creds(struct cred *new) */
static int kp_commit_creds_pre(struct kprobe *p, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	const struct cred *new_cred = (const struct cred *)regs->regs[0];
	const struct cred *old_cred;
	u32 old_uid, new_uid, old_off, new_off;

	if (unlikely(!new_cred))
		return 0;
	old_cred = current_cred();
	if (unlikely(!old_cred))
		return 0;

	old_uid = __kuid_val(old_cred->uid);
	new_uid = __kuid_val(new_cred->uid);
	if (likely(old_uid == new_uid))
		return 0;

	old_off = old_uid % HMA_USER_RANGE;
	new_off = new_uid % HMA_USER_RANGE;

	if (new_off >= HMA_ISOLATED_FIRST_ID && new_off <= HMA_ISOLATED_LAST_ID) {
		/*
		 * Direct zygote/root drop into isolated UID: mark pending so the
		 * first tracked APK/lib open attributes the thread group.
		 * Children forked from an app_zygote keep their inherited tag.
		 */
		if (old_off < HMA_FIRST_APP_ID)
			hma_ti_mark_pending_group(current, old_uid == 0U);
		return 0;
	}

	if (old_off < HMA_FIRST_APP_ID &&
	    new_off >= HMA_FIRST_APP_ID && new_off <= HMA_SANDBOX_LAST_ID) {
		if (hma_ti_tag(current) != 0 && old_uid != 0U)
			return 0;
		hma_ti_set_tag_group(current, (new_off % HMA_APP_ID_COUNT) + 1U, true);
	}
#else
	(void)p;
	(void)regs;
#endif
	return 0;
}

/* kprobe pre_handler on vfs_open(const struct path *path, struct file *file) */
static int kp_vfs_open_pre(struct kprobe *p, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	const struct path *path;
	const struct inode *inode;
	const struct hma_apk_table *apks;
	u32 dev, app_id;

	/* Fast path: single bit test, zero locks for 99.999% of opens */
	if (likely(!hma_tag_is_pending()))
		return 0;

	path = (const struct path *)regs->regs[0];
	if (unlikely(!path || !path->dentry))
		return 0;
	inode = d_backing_inode(path->dentry);
	if (unlikely(!inode || !inode->i_sb || !S_ISREG(inode->i_mode)))
		return 0;

	dev = hma_encode_dev(inode->i_sb->s_dev);

	rcu_read_lock();
	apks = rcu_dereference(g_active_apks);
	if (hma_apk_table_lookup(apks, dev, inode->i_ino, &app_id)) {
		rcu_read_unlock();
		hma_tag_name_pending(app_id);
		return 0;
	}
	rcu_read_unlock();
#else
	(void)p;
	(void)regs;
#endif
	return 0;
}

static struct kprobe g_kp_commit_creds = {
	.symbol_name = "commit_creds",
	.pre_handler = kp_commit_creds_pre,
};

static struct kprobe g_kp_vfs_open = {
	.symbol_name = "vfs_open",
	.pre_handler = kp_vfs_open_pre,
};

u32 hma_tag_hooks_mask(void)
{
	return READ_ONCE(g_tag_hooks_mask);
}

u32 hma_tag_degrade_mask(void)
{
	return READ_ONCE(g_tag_degrade_mask);
}

u64 hma_tag_named_count(void)
{
	u64 total = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		total += READ_ONCE(*per_cpu_ptr(&g_tag_named_pcpu, cpu));
	return total;
}

int hma_tag_init(void)
{
	u32 mask = 0, deg = 0;

	hma_tag_prime();

	if (register_kprobe(&g_kp_commit_creds) == 0) {
		mask |= HMA_HOOK_COMMIT_CREDS;
	} else {
		deg |= HMA_DEG_COMMIT_CREDS;
		pr_warn("hma_prio_shield: commit_creds kprobe unavailable\n");
	}

	if (register_kprobe(&g_kp_vfs_open) == 0) {
		mask |= HMA_HOOK_VFS_OPEN;
	} else {
		deg |= HMA_DEG_VFS_OPEN;
		pr_warn("hma_prio_shield: vfs_open kprobe unavailable\n");
	}

	WRITE_ONCE(g_tag_hooks_mask, mask);
	WRITE_ONCE(g_tag_degrade_mask, deg);
	return 0;
}

static void hma_tag_clear_all(void)
{
	struct task_struct *task, *thread;

	rcu_read_lock();
	for_each_process(task) {
		for_each_thread(task, thread) {
			unsigned long *p = (unsigned long *)&task_thread_info(thread)->flags;
			unsigned long old, next;

			do {
				old = READ_ONCE(*p);
				if ((old & HMA_TAG_CLEAR) == 0UL)
					break;
				next = old & ~HMA_TAG_CLEAR;
			} while (cmpxchg(p, old, next) != old);
		}
	}
	rcu_read_unlock();
}

void hma_tag_exit(void)
{
	u32 mask = READ_ONCE(g_tag_hooks_mask);

	WRITE_ONCE(g_tag_hooks_mask, 0);
	if (mask & HMA_HOOK_VFS_OPEN)
		unregister_kprobe(&g_kp_vfs_open);
	if (mask & HMA_HOOK_COMMIT_CREDS)
		unregister_kprobe(&g_kp_commit_creds);
	hma_tag_clear_all();
}
