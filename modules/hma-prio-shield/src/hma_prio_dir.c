// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_dir.c - HMA-scoped directory hiding, metadata guard & readdir filter.
 *
 * Covers:
 *   1. Internal app data dirs: /data/data/<pkg>, /data/user/<n>/<pkg>
 *   2. Device-encrypted data dirs: /data/user_de/<n>/<pkg>
 *   3. ART profiles dirs: /data/misc/profiles/cur/<n>/<pkg>, /data/misc/profiles/ref[/<n>]/<pkg>
 *   4. External storage dirs: Android/{data,obb,media}/<pkg> (exempting AID_MEDIA_RW)
 *   5. Cgroup UID dirs: uid_<UID> under /sys/fs/cgroup*, /acct, /dev/{cpuctl,memcg,blkio,stune,freezer}
 *   6. Directory metadata guard: st_nlink/st_size/st_blocks scaling on /data/app, /data/data,
 *      /data/user/<n>, /data/user_de/<n>, /data/misc/profiles/{cur/<n>,ref}
 *   7. Directory readdir (iterate_shared) filtering on external storage and cgroup UID parents
 *
 * Pure kretprobes (filename_lookup, do_filp_open) + cleanly restorable per-parent
 * inode->i_op / inode->i_fop wrappers. No zero-width char normalization, no raw text patching.
 */

#include <asm/ptrace.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "hma_prio_internal.h"

#define HMA_AID_MEDIA_RW      1023U
#define HMA_MAX_PARENT_GUARDS 128U
#define HMA_MAX_OPS_POOL      64U
#define HMA_DIR_SCAN_MAX      64U
#define HMA_PATH_BUF_MAX      160U

enum hma_parent_kind {
	HMA_PARENT_STAT_ONLY = 0, /* /data/app: getattr metadata adjustment only */
	HMA_PARENT_DATA_DIR  = 1, /* /data/data, /data/user/<n>, user_de, profiles: getattr metadata */
	HMA_PARENT_EXT_PKG   = 2, /* Android/{data,obb,media}: readdir package filter */
	HMA_PARENT_CGROUP    = 3, /* /sys/fs/cgroup*, /acct, /dev/cpuctl*: readdir uid_ filter */
};

/*
 * Immutable op-table wrappers: callbacks recover orig_iop/orig_fop/kind via
 * container_of() without ever reading g_guards[], completely eliminating races
 * with hma_dir_refresh() / hma_retire_guard_locked() / slot reuse.
 */
struct hma_iop_wrapper {
	struct inode_operations ops;
	const struct inode_operations *orig_iop;
	struct hma_iop_wrapper *next;
	u8 kind;
};

struct hma_fop_wrapper {
	struct file_operations ops;
	const struct file_operations *orig_fop;
	struct hma_fop_wrapper *next;
	u8 kind;
};

struct hma_parent_guard {
	struct inode *inode;
	struct hma_iop_wrapper *iop_wrap;
	struct hma_fop_wrapper *fop_wrap;
	u8 kind;
	u8 active;
	char path[HMA_PATH_BUF_MAX];
};

struct hma_lookup_ctx {
	struct path *path;
	u32 caller_uid;
	char name[HMA_PATH_BUF_MAX];
};

struct hma_open_ctx {
	u32 caller_uid;
	bool preserve_success;
	char name[HMA_PATH_BUF_MAX];
};

struct hma_put_work {
	struct work_struct work;
	struct path path;
};

static struct hma_parent_guard g_guards[HMA_MAX_PARENT_GUARDS];
static u32 g_guard_count;
static DEFINE_MUTEX(g_guard_lock);
static DEFINE_MUTEX(g_refresh_lock);
static u32 g_dir_hooks_mask __read_mostly;
static u32 g_dir_degrade_mask __read_mostly;
static bool g_lookup_registered;
static bool g_open_registered;
static struct workqueue_struct *g_put_wq;
static bool g_iop_pinned;
static struct hma_iop_wrapper *g_iop_pool;
static struct hma_fop_wrapper *g_fop_pool;
static u32 g_iop_pool_count;
static u32 g_fop_pool_count;
static struct hma_dir_refresh_report g_last_report;
static u32 g_cat_counts[HMA_DIR_CAT_COUNT];
static atomic_t g_getattr_inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_getattr_wq);
static DEFINE_PER_CPU(u64, g_dir_hits_pcpu);
static DEFINE_PER_CPU(u64, g_stat_hits_pcpu);

static void hma_deferred_path_put(struct work_struct *work)
{
	struct hma_put_work *w = container_of(work, struct hma_put_work, work);

	path_put(&w->path);
	kfree(w);
}

static bool hma_defer_path_put(struct path *p)
{
	struct hma_put_work *w;

	w = kmalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return false;
	INIT_WORK(&w->work, hma_deferred_path_put);
	w->path = *p;
	/* Transfer ownership only after the work item was accepted. */
	if (unlikely(!g_put_wq)) {
		kfree(w);
		return false;
	}
	queue_work(g_put_wq, &w->work);
	p->mnt = NULL;
	p->dentry = NULL;
	return true;
}

static inline bool hma_ascii_ieq(const char *a, u32 len, const char *lower)
{
	u32 i;

	for (i = 0; i < len; ++i) {
		char c = a[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		if (c != lower[i])
			return false;
	}
	return lower[len] == '\0';
}

static inline bool hma_is_digits(const char *s, u32 len)
{
	u32 i;

	if (len == 0 || len > 10)
		return false;
	for (i = 0; i < len; ++i) {
		if (s[i] < '0' || s[i] > '9')
			return false;
	}
	return true;
}

static bool hma_parse_cgroup_uid(const char *name, u32 len, u32 *out_uid)
{
	u64 val = 0;
	u32 i;

	if (len < 5 || len > 14 || memcmp(name, "uid_", 4) != 0)
		return false;
	for (i = 4; i < len; ++i) {
		if (name[i] < '0' || name[i] > '9')
			return false;
		val = val * 10ULL + (u64)(name[i] - '0');
		if (val > 0x7FFFFFFFULL)
			return false;
	}
	*out_uid = (u32)val;
	return true;
}

static bool hma_is_cgroup_parent_name(const char *name, u32 len)
{
	return (len == 6 && memcmp(name, "cgroup", 6) == 0) ||
	       (len == 4 && memcmp(name, "apps", 4) == 0) ||
	       (len == 6 && memcmp(name, "system", 6) == 0) ||
	       (len == 4 && memcmp(name, "acct", 4) == 0) ||
	       (len == 6 && memcmp(name, "cpuctl", 6) == 0) ||
	       (len == 5 && memcmp(name, "memcg", 5) == 0) ||
	       (len == 5 && memcmp(name, "blkio", 5) == 0) ||
	       (len == 5 && memcmp(name, "stune", 5) == 0) ||
	       (len == 7 && memcmp(name, "freezer", 7) == 0);
}

static bool hma_is_hidden_pkg_rcu(u32 caller_uid, const char *name, u32 len)
{
	const struct hma_policy_table *tbl;
	const struct hma_pkg_table *pkgs;
	u32 app_id;

	tbl = rcu_dereference(g_active_policy);
	pkgs = rcu_dereference(g_active_pkgs);
	if (!hma_pkg_table_lookup(pkgs, name, len, &app_id))
		return false;
	return hma_policy_is_hidden_app(tbl, caller_uid, app_id);
}

static bool hma_is_hidden_uid_rcu(u32 caller_uid, u32 target_uid)
{
	const struct hma_policy_table *tbl = rcu_dereference(g_active_policy);

	return hma_policy_is_hidden(tbl, caller_uid, target_uid);
}

/*
 * Locklessly snapshot a single dentry's (name, len, parent) under RCU using
 * d_seq retry + NUL-bounded copy so concurrent d_move()/rename() can never
 * expose a torn (name, len) pair or read past the string terminator.
 */
static bool hma_snapshot_dentry_rcu(const struct dentry *d, char *buf,
				    u32 buf_cap, u32 *out_len,
				    const struct dentry **out_parent,
				    unsigned int *out_seq)
{
	int tries;

	if (unlikely(!d))
		return false;

	for (tries = 0; tries < 3; ++tries) {
		unsigned int seq = raw_seqcount_begin(&d->d_seq);
		const unsigned char *name = READ_ONCE(d->d_name.name);
		u32 len = READ_ONCE(d->d_name.len);
		const struct dentry *parent = READ_ONCE(d->d_parent);
		u32 k = 0;

		if (unlikely(!name))
			return false;
		if (buf && buf_cap) {
			u32 limit = len < buf_cap ? len : buf_cap;

			while (k < limit && name[k] != '\0') {
				buf[k] = (char)name[k];
				++k;
			}
		}
		if (!read_seqcount_retry(&d->d_seq, seq)) {
			if (buf && buf_cap && k < len && k < buf_cap)
				return false;
			if (out_len)
				*out_len = len;
			if (out_parent)
				*out_parent = parent;
			if (out_seq)
				*out_seq = seq;
			return true;
		}
	}
	return false; /* Concurrent rename in progress: fail safe */
}

/*
 * Check a resolved dentry chain against all HMA-protected directory families.
 * Runs under RCU read lock (atomic-safe) with d_seq consistency checks.
 */
static bool hma_chain_seqs_valid(const struct dentry *const *chain,
				 const unsigned int *seqs, int depth)
{
	int k;

	for (k = 0; k < depth; ++k) {
		if (read_seqcount_retry(&chain[k]->d_seq, seqs[k]))
			return false;
	}
	return true;
}

static bool hma_dentry_is_hidden(const struct dentry *dentry, u32 caller_uid)
{
	const struct dentry *chain[12];
	unsigned int seqs[12];
	int attempt, depth, i;
	bool media_exempt = false;
	bool media_checked = false;
	char pkg_buf[HMA_PKG_NAME_MAX];
	char p1_buf[16], p2_buf[16], p3_buf[16];

	if (unlikely(!dentry || !dentry->d_sb))
		return false;

	for (attempt = 0; attempt < 2; ++attempt) {
		const struct dentry *cur = dentry;
		bool hidden = false;
		bool chain_ok = true;

		depth = 0;
		while (cur && depth < 12) {
			const struct dentry *parent = NULL;
			unsigned int seq = 0;

			if (!hma_snapshot_dentry_rcu(cur, NULL, 0, NULL, &parent, &seq)) {
				chain_ok = false;
				break;
			}
			chain[depth] = cur;
			seqs[depth] = seq;
			depth++;
			if (!parent || parent == cur)
				break;
			cur = parent;
		}
		if (!chain_ok)
			continue;

		/* 1. Cgroup UID directory check: <cgroup_parent>/uid_<UID>[/...] */
		if (dentry->d_sb->s_magic == CGROUP_SUPER_MAGIC ||
		    dentry->d_sb->s_magic == CGROUP2_SUPER_MAGIC ||
		    dentry->d_sb->s_magic == TMPFS_MAGIC) {
			for (i = 0; i + 1 < depth; ++i) {
				u32 nlen = 0, plen = 0, uid;

				if (!hma_snapshot_dentry_rcu(chain[i], p1_buf, sizeof(p1_buf), &nlen, NULL, NULL))
					continue;
				if (nlen < 5 || nlen > 14 || !hma_parse_cgroup_uid(p1_buf, nlen, &uid))
					continue;
				if (!hma_snapshot_dentry_rcu(chain[i + 1], p2_buf, sizeof(p2_buf), &plen, NULL, NULL))
					continue;
				if (plen <= sizeof(p2_buf) &&
				    hma_is_cgroup_parent_name(p2_buf, plen) &&
				    hma_is_hidden_uid_rcu(caller_uid, uid)) {
					hidden = true;
					break;
				}
			}
		}

		/* 2. Package directory checks along the dentry chain */
		for (i = 0; !hidden && i + 2 < depth; ++i) {
			u32 p1_len = 0, p2_len = 0, p3_len = 0, pkg_len = 0;
			bool matched_ext = false, matched_internal = false;

			if (!hma_snapshot_dentry_rcu(chain[i + 1], p1_buf, sizeof(p1_buf), &p1_len, NULL, NULL) ||
			    p1_len == 0 || p1_len > sizeof(p1_buf))
				continue;
			if (!hma_snapshot_dentry_rcu(chain[i + 2], p2_buf, sizeof(p2_buf), &p2_len, NULL, NULL) ||
			    p2_len == 0 || p2_len > sizeof(p2_buf))
				continue;

			/* Android/{data,obb,media}/<pkg> */
			if (p2_len == 7 && hma_ascii_ieq(p2_buf, 7, "android") &&
			    ((p1_len == 4 && hma_ascii_ieq(p1_buf, 4, "data")) ||
			     (p1_len == 3 && hma_ascii_ieq(p1_buf, 3, "obb")) ||
			     (p1_len == 5 && hma_ascii_ieq(p1_buf, 5, "media")))) {
				matched_ext = true;
			} else if (p1_len == 4 && memcmp(p1_buf, "data", 4) == 0 &&
				   p2_len == 4 && memcmp(p2_buf, "data", 4) == 0) {
				matched_internal = true;
			} else if (p1_len == 3 && memcmp(p1_buf, "ref", 3) == 0 &&
				   p2_len == 8 && memcmp(p2_buf, "profiles", 8) == 0) {
				matched_internal = true;
			} else if (i + 3 < depth && hma_is_digits(p1_buf, p1_len)) {
				if (hma_snapshot_dentry_rcu(chain[i + 3], p3_buf, sizeof(p3_buf), &p3_len, NULL, NULL) &&
				    p3_len > 0 && p3_len <= sizeof(p3_buf)) {
					if ((p3_len == 4 && memcmp(p3_buf, "data", 4) == 0 &&
					     ((p2_len == 4 && memcmp(p2_buf, "user", 4) == 0) ||
					      (p2_len == 7 && memcmp(p2_buf, "user_de", 7) == 0))) ||
					    (p3_len == 8 && memcmp(p3_buf, "profiles", 8) == 0 &&
					     ((p2_len == 3 && memcmp(p2_buf, "cur", 3) == 0) ||
					      (p2_len == 3 && memcmp(p2_buf, "ref", 3) == 0))))
						matched_internal = true;
				}
			}

			if (!matched_ext && !matched_internal)
				continue;

			if (matched_ext) {
				if (!media_checked) {
					media_exempt = in_group_p(KGIDT_INIT(HMA_AID_MEDIA_RW)) != 0;
					media_checked = true;
				}
				if (media_exempt)
					continue;
			}

			if (!hma_snapshot_dentry_rcu(chain[i], pkg_buf, sizeof(pkg_buf), &pkg_len, NULL, NULL) ||
			    pkg_len == 0 || pkg_len >= HMA_PKG_NAME_MAX)
				continue;
			if (hma_is_hidden_pkg_rcu(caller_uid, pkg_buf, pkg_len)) {
				hidden = true;
				break;
			}
		}

		/* Validate whole-chain consistency before accepting the result. */
		if (hma_chain_seqs_valid(chain, seqs, depth))
			return hidden;
	}

	return false;
}

/*
 * Path-string fallback used strictly to close EACCES/EPERM -> ENOENT oracles
 * when the kernel denied traversal before producing a leaf dentry.
 */
static bool hma_pathstr_is_hidden(const char *path, u32 caller_uid)
{
	const char *seg[12];
	u32 slen[12];
	int n = 0, i;
	const char *p = path;

	if (!path || path[0] != '/')
		return false;

	while (*p && n < 12) {
		while (*p == '/')
			++p;
		if (!*p)
			break;
		seg[n] = p;
		while (*p && *p != '/')
			++p;
		slen[n] = (u32)(p - seg[n]);
		n++;
	}

	/* Cgroup UID dir: /sys/fs/cgroup/[apps|system/]uid_<UID>, /acct/uid_<UID>, /dev/<cg>/uid_<UID> */
	for (i = 1; i < n; ++i) {
		u32 uid;

		if (hma_parse_cgroup_uid(seg[i], slen[i], &uid) &&
		    hma_is_cgroup_parent_name(seg[i - 1], slen[i - 1])) {
			if (hma_is_hidden_uid_rcu(caller_uid, uid))
				return true;
		}
	}

	/* /data/data/<pkg> */
	if (n >= 3 && slen[0] == 4 && memcmp(seg[0], "data", 4) == 0 &&
	    slen[1] == 4 && memcmp(seg[1], "data", 4) == 0) {
		if (hma_is_hidden_pkg_rcu(caller_uid, seg[2], slen[2]))
			return true;
	}
	/* /data/user/<n>/<pkg> or /data/user_de/<n>/<pkg> */
	if (n >= 4 && slen[0] == 4 && memcmp(seg[0], "data", 4) == 0 &&
	    ((slen[1] == 4 && memcmp(seg[1], "user", 4) == 0) ||
	     (slen[1] == 7 && memcmp(seg[1], "user_de", 7) == 0)) &&
	    hma_is_digits(seg[2], slen[2])) {
		if (hma_is_hidden_pkg_rcu(caller_uid, seg[3], slen[3]))
			return true;
	}
	/* /data/misc/profiles/ref/<pkg> and /data/misc/profiles/{cur,ref}/<n>/<pkg> */
	if (n >= 5 && slen[0] == 4 && memcmp(seg[0], "data", 4) == 0 &&
	    slen[1] == 4 && memcmp(seg[1], "misc", 4) == 0 &&
	    slen[2] == 8 && memcmp(seg[2], "profiles", 8) == 0) {
		if (slen[3] == 3 && memcmp(seg[3], "ref", 3) == 0) {
			if (hma_is_digits(seg[4], slen[4]) && n >= 6) {
				if (hma_is_hidden_pkg_rcu(caller_uid, seg[5], slen[5]))
					return true;
			} else if (hma_is_hidden_pkg_rcu(caller_uid, seg[4], slen[4])) {
				return true;
			}
		} else if (slen[3] == 3 && memcmp(seg[3], "cur", 3) == 0 &&
			   n >= 6 && hma_is_digits(seg[4], slen[4])) {
			if (hma_is_hidden_pkg_rcu(caller_uid, seg[5], slen[5]))
				return true;
		}
	}
	/* .../Android/{data,obb,media}/<pkg> */
	for (i = 0; i + 2 < n; ++i) {
		if (hma_ascii_ieq(seg[i], slen[i], "android") &&
		    (hma_ascii_ieq(seg[i + 1], slen[i + 1], "data") ||
		     hma_ascii_ieq(seg[i + 1], slen[i + 1], "obb") ||
		     hma_ascii_ieq(seg[i + 1], slen[i + 1], "media"))) {
			if (!in_group_p(KGIDT_INIT(HMA_AID_MEDIA_RW)) &&
			    hma_is_hidden_pkg_rcu(caller_uid, seg[i + 2], slen[i + 2]))
				return true;
		}
	}

	return false;
}

static bool hma_caller_scoped_fast(u32 *out_caller)
{
	const struct hma_policy_table *tbl;
	u32 caller;
	bool active;

	if (unlikely(!rcu_access_pointer(g_active_policy)))
		return false;

	caller = hma_current_effective_uid();
	if (caller < HMA_FIRST_APP_ID)
		return false;

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	active = hma_policy_caller_active(tbl, caller);
	rcu_read_unlock();
	if (!active)
		return false;

	*out_caller = caller;
	return true;
}

/* kretprobe on filename_lookup(int dfd, struct filename *name, unsigned flags, struct path *path, struct path *root) */
static int entry_filename_lookup(struct kretprobe_instance *ri, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	struct hma_lookup_ctx *ctx = (struct hma_lookup_ctx *)ri->data;
	const struct filename *fname = (const struct filename *)regs->regs[1];
	struct path *path = (struct path *)regs->regs[3];
	u32 caller;

	if (IS_ERR_OR_NULL(path) || IS_ERR_OR_NULL(fname) ||
	    !hma_caller_scoped_fast(&caller))
		return 1;

	ctx->path = path;
	ctx->caller_uid = caller;
	if (!IS_ERR_OR_NULL(fname->name))
		strscpy(ctx->name, fname->name, sizeof(ctx->name));
	else
		ctx->name[0] = '\0';
	return 0;
#else
	(void)ri;
	(void)regs;
	return 1;
#endif
}

static int ret_filename_lookup(struct kretprobe_instance *ri, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	struct hma_lookup_ctx *ctx = (struct hma_lookup_ctx *)ri->data;
	long ret = (long)regs->regs[0];
	bool hide = false;

	rcu_read_lock();
	if (ret == 0 && ctx->path && ctx->path->dentry)
		hide = hma_dentry_is_hidden(ctx->path->dentry, ctx->caller_uid);
	else if ((ret == -EACCES || ret == -EPERM) && ctx->name[0])
		hide = hma_pathstr_is_hidden(ctx->name, ctx->caller_uid);
	rcu_read_unlock();

	if (hide) {
		if (ret == 0 && ctx->path && ctx->path->dentry) {
			if (!hma_defer_path_put(ctx->path))
				return 0; /* OOM: fail safe without leaking ref */
		}
		regs->regs[0] = (unsigned long)(-ENOENT);
		this_cpu_inc(g_dir_hits_pcpu);
	}
#else
	(void)ri;
	(void)regs;
#endif
	return 0;
}

/*
 * Linux 6.6 fs/internal.h: the first field of struct open_flags is
 * int open_flag. This is a kernel argument valid for the call only.
 * do_dentry_open clears creation and truncation flags on the returned file.
 * Save only the decision, never the pointer. Unknown intent is conservative.
 */
static inline bool hma_preserve_open_success(const void *options)
{
	int flags;

	if (!options)
		return true;
	memcpy(&flags, options, sizeof(flags));
	return (flags & (O_CREAT | O_TRUNC | O_ACCMODE)) != 0;
}

/* kretprobe on do_filp_open(int dfd, struct filename *pathname, const struct open_flags *op) */
static int entry_do_filp_open(struct kretprobe_instance *ri, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	struct hma_open_ctx *ctx = (struct hma_open_ctx *)ri->data;
	const struct filename *fname = (const struct filename *)regs->regs[1];
	u32 caller;

	if (IS_ERR_OR_NULL(fname) || !hma_caller_scoped_fast(&caller))
		return 1;

	ctx->caller_uid = caller;
	{
		const void *op = (const void *)regs->regs[2];
		ctx->preserve_success = hma_preserve_open_success(IS_ERR(op) ? NULL : op);
	}
	if (!IS_ERR_OR_NULL(fname->name))
		strscpy(ctx->name, fname->name, sizeof(ctx->name));
	else
		ctx->name[0] = '\0';
	return 0;
#else
	(void)ri;
	(void)regs;
	return 1;
#endif
}

static int ret_do_filp_open(struct kretprobe_instance *ri, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
	struct hma_open_ctx *ctx = (struct hma_open_ctx *)ri->data;
	struct file *filp = (struct file *)regs->regs[0];
	bool hide = false;

	/* Never report failure after a successful mutating open. */
	if (!IS_ERR_OR_NULL(filp) &&
	    (ctx->preserve_success || (filp->f_mode & (FMODE_CREATED | FMODE_WRITE))))
		return 0;

	rcu_read_lock();
	if (!IS_ERR_OR_NULL(filp) && filp->f_path.dentry) {
		/*
		 * Only hide a successful open when it was strictly read-only
		 * (no O_CREAT/O_TRUNC/O_WRONLY/O_RDWR) so we never return
		 * -ENOENT after a file creation or truncation already happened.
		 */
		if ((filp->f_flags & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR)) == 0)
			hide = hma_dentry_is_hidden(filp->f_path.dentry, ctx->caller_uid);
	} else if (IS_ERR(filp) &&
		   (PTR_ERR(filp) == -EACCES || PTR_ERR(filp) == -EPERM) &&
		   ctx->name[0]) {
		hide = hma_pathstr_is_hidden(ctx->name, ctx->caller_uid);
	}
	rcu_read_unlock();

	if (hide) {
		if (!IS_ERR_OR_NULL(filp))
			fput(filp); /* fput is atomic-safe (defers __fput to task_work/wq) */
		regs->regs[0] = (unsigned long)ERR_PTR(-ENOENT);
		this_cpu_inc(g_dir_hits_pcpu);
	}
#else
	(void)ri;
	(void)regs;
#endif
	return 0;
}

static struct kretprobe g_kp_filename_lookup = {
	.kp.symbol_name = "filename_lookup",
	.entry_handler  = entry_filename_lookup,
	.handler        = ret_filename_lookup,
	.data_size      = sizeof(struct hma_lookup_ctx),
	.maxactive      = 128,
};

static struct kretprobe g_kp_do_filp_open = {
	.kp.symbol_name = "do_filp_open",
	.entry_handler  = entry_do_filp_open,
	.handler        = ret_do_filp_open,
	.data_size      = sizeof(struct hma_open_ctx),
	.maxactive      = 128,
};

/* --- Per-parent VFS metadata (getattr) & readdir (iterate_shared) guards --- */

static u64 hma_stat_scale_u64(u64 value, u64 visible, u64 entries)
{
	if (!entries || !value)
		return value;
	if (value > (~0ULL - entries / 2ULL) / entries)
		return value;
	return div_u64(value * visible + entries / 2ULL, entries);
}

static void hma_stat_adjust(struct inode *inode, struct kstat *stat, u8 kind)
{
	const struct hma_policy_table *tbl;
	const struct hma_apk_table *apks;
	const struct hma_pkg_table *pkgs;
	u32 caller, hidden = 0, entries, visible, dev;
	u64 ino;

	if (!inode || !inode->i_sb || stat->nlink <= 2)
		return;
	caller = hma_current_effective_uid();
	if (caller < HMA_FIRST_APP_ID)
		return;

	dev = hma_encode_dev(inode->i_sb->s_dev);
	ino = (u64)inode->i_ino;

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	if (kind == HMA_PARENT_STAT_ONLY) {
		apks = rcu_dereference(g_active_apks);
		if (apks)
			hidden = hma_policy_caller_hidden_dirstat(tbl, caller,
								  &apks->dir_stats, dev, ino);
	} else {
		pkgs = rcu_dereference(g_active_pkgs);
		if (pkgs)
			hidden = hma_policy_caller_hidden_dirstat(tbl, caller,
								  &pkgs->dir_stats, dev, ino);
	}
	rcu_read_unlock();

	if (!hidden)
		return;

	entries = (u32)stat->nlink - 2U;
	if (hidden > entries)
		hidden = entries;
	visible = entries - hidden;
	stat->nlink -= hidden;

	if (stat->size > 0)
		stat->size = (loff_t)hma_stat_scale_u64((u64)stat->size, visible, entries);
	if (stat->blocks > 0) {
		u64 blocks = hma_stat_scale_u64((u64)stat->blocks, visible, entries);

		if (visible && !blocks)
			blocks = 1;
		stat->blocks = (blkcnt_t)blocks;
	}
	this_cpu_inc(g_stat_hits_pcpu);
}

/* Called ONLY under g_guard_lock; VFS callbacks never read g_guards[]. */
static struct hma_parent_guard *hma_find_guard_locked(const struct inode *inode)
{
	u32 i;

	for (i = 0; i < g_guard_count && i < HMA_MAX_PARENT_GUARDS; ++i) {
		if (g_guards[i].active && g_guards[i].inode == inode)
			return &g_guards[i];
	}
	return NULL;
}

static int hma_parent_getattr(struct mnt_idmap *idmap, const struct path *path,
			      struct kstat *stat, u32 request_mask, unsigned int flags)
{
	struct inode *inode = (path && path->dentry) ? d_inode(path->dentry) : NULL;
	const struct inode_operations *cur_iop;
	const struct inode_operations *orig_iop = NULL;
	u8 kind = HMA_PARENT_DATA_DIR;
	bool wrapped = false;
	int ret;

	atomic_inc(&g_getattr_inflight);
	cur_iop = inode ? READ_ONCE(inode->i_op) : NULL;
	if (cur_iop) {
		if (cur_iop->getattr == hma_parent_getattr) {
			const struct hma_iop_wrapper *w =
				container_of(cur_iop, struct hma_iop_wrapper, ops);
			orig_iop = w->orig_iop;
			kind = w->kind;
			wrapped = true;
		} else {
			orig_iop = cur_iop;
		}
	}
	if (!orig_iop || !orig_iop->getattr) {
		ret = -EOPNOTSUPP;
	} else {
		ret = orig_iop->getattr(idmap, path, stat, request_mask, flags);
		if (ret == 0 && wrapped)
			hma_stat_adjust(inode, stat, kind);
	}
	if (atomic_dec_and_test(&g_getattr_inflight))
		wake_up(&g_getattr_wq);
	return ret;
}

struct hma_readdir_ctx {
	struct dir_context ctx;
	struct dir_context *orig;
	u32 caller_uid;
	u8 kind;
};

static bool hma_filldir_filter(struct dir_context *ctx, const char *name, int namelen,
			       loff_t offset, u64 ino, unsigned int d_type)
{
	struct hma_readdir_ctx *w = container_of(ctx, struct hma_readdir_ctx, ctx);
	bool hide = false;

	if (namelen > 0 && !(namelen == 1 && name[0] == '.') &&
	    !(namelen == 2 && name[0] == '.' && name[1] == '.')) {
		rcu_read_lock();
		if (w->kind == HMA_PARENT_CGROUP) {
			u32 uid;

			if (hma_parse_cgroup_uid(name, (u32)namelen, &uid))
				hide = hma_is_hidden_uid_rcu(w->caller_uid, uid);
		} else if (w->kind == HMA_PARENT_EXT_PKG) {
			hide = hma_is_hidden_pkg_rcu(w->caller_uid, name, (u32)namelen);
		}
		rcu_read_unlock();
	}

	if (hide) {
		this_cpu_inc(g_dir_hits_pcpu);
		return true; /* Skip hidden entry and continue iteration */
	}
	return w->orig->actor(w->orig, name, namelen, offset, ino, d_type);
}

static int hma_parent_iterate_shared(struct file *file, struct dir_context *ctx)
{
	const struct hma_fop_wrapper *wrap;
	const struct file_operations *orig_fop;
	u32 caller;
	int ret;

	if (!file || !file->f_op || file->f_op->iterate_shared != hma_parent_iterate_shared)
		return -ENOTDIR;

	wrap = container_of(file->f_op, struct hma_fop_wrapper, ops);
	orig_fop = wrap->orig_fop;
	if (!orig_fop || !orig_fop->iterate_shared)
		return -ENOTDIR;

	if (!hma_caller_scoped_fast(&caller))
		return orig_fop->iterate_shared(file, ctx);

	if (wrap->kind == HMA_PARENT_EXT_PKG &&
	    in_group_p(KGIDT_INIT(HMA_AID_MEDIA_RW)))
		return orig_fop->iterate_shared(file, ctx);

	{
		struct hma_readdir_ctx w = {
			.ctx = {
				.actor = hma_filldir_filter,
				.pos   = ctx->pos,
			},
			.orig       = ctx,
			.caller_uid = caller,
			.kind       = wrap->kind,
		};

		ret = orig_fop->iterate_shared(file, &w.ctx);
		ctx->pos = w.ctx.pos;
		return ret;
	}
}

static void hma_record_dir_err(struct hma_dir_refresh_report *rep,
			       const char *pathname, int err)
{
	if (!rep)
		return;
	rep->errors++;
	if (!rep->detail[0])
		snprintf(rep->detail, sizeof(rep->detail),
			 "%s:%d", pathname ? pathname : "?", err);
}

static struct hma_iop_wrapper *hma_find_iop_pool_locked(const struct inode_operations *orig, u8 kind)
{
	struct hma_iop_wrapper *w;

	for (w = g_iop_pool; w; w = w->next) {
		if (w->orig_iop == orig && w->kind == kind)
			return w;
	}
	return NULL;
}

static struct hma_fop_wrapper *hma_find_fop_pool_locked(const struct file_operations *orig, u8 kind)
{
	struct hma_fop_wrapper *w;

	for (w = g_fop_pool; w; w = w->next) {
		if (w->orig_fop == orig && w->kind == kind)
			return w;
	}
	return NULL;
}

static void hma_retire_guard_locked(struct hma_parent_guard *g,
				    struct hma_dir_refresh_report *rep)
{
	if (!g->inode)
		return;
	g->active = 0;
	inode_lock(g->inode);
	if (g->iop_wrap &&
	    READ_ONCE(g->inode->i_op) == &g->iop_wrap->ops)
		WRITE_ONCE(g->inode->i_op, g->iop_wrap->orig_iop);
	if (g->fop_wrap &&
	    READ_ONCE(g->inode->i_fop) == &g->fop_wrap->ops)
		WRITE_ONCE(g->inode->i_fop, g->fop_wrap->orig_fop);
	inode_unlock(g->inode);

	/*
	 * Wrapper objects are owned by the deduplicated g_iop_pool / g_fop_pool
	 * (reused across remounts, zero per-retire allocation, freed only on exit).
	 */
	iput(g->inode);
	g->inode = NULL;
	g->iop_wrap = NULL;
	g->fop_wrap = NULL;
	g->path[0] = '\0';
	if (rep)
		rep->pruned++;
}

static void hma_prune_stale_guards(struct hma_dir_refresh_report *rep)
{
	u32 i, n;

	mutex_lock(&g_guard_lock);
	n = g_guard_count;
	for (i = 0; i < n; ++i) {
		struct hma_parent_guard *g = &g_guards[i];
		struct path path;
		struct inode *cur_inode = NULL;
		bool stale = false;
		int rc;

		if (!g->active || !g->inode)
			continue;
		if (g->inode->i_nlink == 0) {
			stale = true;
		} else {
			rc = kern_path(g->path, LOOKUP_FOLLOW, &path);
			if (rc == 0) {
				cur_inode = d_backing_inode(path.dentry);
				if (!cur_inode || !S_ISDIR(cur_inode->i_mode) || cur_inode != g->inode)
					stale = true;
				path_put(&path);
			} else if (rc == -ENOENT || rc == -ENOTDIR) {
				/* Only definitive gone-path errors retire a live guard; ignore transient lookup errors. */
				stale = true;
			}
		}
		if (stale)
			hma_retire_guard_locked(g, rep);
	}
	mutex_unlock(&g_guard_lock);
}

static void hma_recompute_cats_locked(u32 cats[HMA_DIR_CAT_COUNT], u32 *total_out)
{
	u32 i, n = g_guard_count, total = 0;

	memset(cats, 0, sizeof(u32) * HMA_DIR_CAT_COUNT);
	for (i = 0; i < n; ++i) {
		if (!g_guards[i].active || !g_guards[i].inode)
			continue;
		if (g_guards[i].kind < HMA_DIR_CAT_COUNT)
			cats[g_guards[i].kind]++;
		total++;
	}
	if (total_out)
		*total_out = total;
}

static void hma_guard_add_path(const char *pathname, u8 kind, bool optional,
			       struct hma_dir_refresh_report *rep)
{
	struct path path;
	struct inode *inode;
	struct hma_parent_guard *g;
	struct hma_iop_wrapper *iop_wrap = NULL;
	struct hma_fop_wrapper *fop_wrap = NULL;
	u32 idx, i;
	int rc;

	rc = kern_path(pathname, LOOKUP_FOLLOW, &path);
	if (rc != 0) {
		if (!optional && rc != -ENOENT && rc != -EAGAIN &&
		    rc != -EINTR && rc != -EBUSY && rc != -ESTALE)
			hma_record_dir_err(rep, pathname, rc);
		return;
	}
	inode = d_backing_inode(path.dentry);
	if (!inode || !S_ISDIR(inode->i_mode)) {
		path_put(&path);
		return;
	}

	mutex_lock(&g_guard_lock);
	if (hma_find_guard_locked(inode)) {
		mutex_unlock(&g_guard_lock);
		path_put(&path);
		return;
	}
	/* Reuse a previously pruned slot before consuming a new one. */
	idx = g_guard_count;
	for (i = 0; i < g_guard_count; ++i) {
		if (!g_guards[i].active && !g_guards[i].inode) {
			idx = i;
			break;
		}
	}
	if (idx >= HMA_MAX_PARENT_GUARDS) {
		hma_record_dir_err(rep, pathname, -ENOSPC);
		mutex_unlock(&g_guard_lock);
		path_put(&path);
		return;
	}
	if (!igrab(inode)) {
		if (!optional)
			hma_record_dir_err(rep, pathname, -EBUSY);
		mutex_unlock(&g_guard_lock);
		path_put(&path);
		return;
	}

	if ((kind == HMA_PARENT_STAT_ONLY || kind == HMA_PARENT_DATA_DIR) &&
	    inode->i_op && inode->i_op->getattr &&
	    inode->i_op->getattr != hma_parent_getattr) {
		iop_wrap = hma_find_iop_pool_locked(inode->i_op, kind);
		if (!iop_wrap) {
			/*
			 * vfs_getattr_nosec() reads inode->i_op outside RCU. Pin the module
			 * once any wrapper is published so live rmmod cannot unmap
			 * hma_parent_getattr() or free iop_wrap while a caller holds it.
			 */
			if (g_iop_pool_count >= HMA_MAX_OPS_POOL) {
				hma_record_dir_err(rep, pathname, -ENOSPC);
			} else if (g_iop_pinned || try_module_get(THIS_MODULE)) {
				iop_wrap = kmalloc(sizeof(*iop_wrap), GFP_KERNEL);
				if (iop_wrap) {
					g_iop_pinned = true;
					iop_wrap->ops = *inode->i_op;
					iop_wrap->ops.getattr = hma_parent_getattr;
					iop_wrap->orig_iop = inode->i_op;
					iop_wrap->kind = kind;
					iop_wrap->next = g_iop_pool;
					g_iop_pool = iop_wrap;
					g_iop_pool_count++;
				} else {
					if (!g_iop_pinned) {
						/* No callback was published. Drop only this attempt's reference. */
						module_put(THIS_MODULE);
					}
					hma_record_dir_err(rep, pathname, -ENOMEM);
				}
			}
		}
	}
	if ((kind == HMA_PARENT_EXT_PKG || kind == HMA_PARENT_CGROUP) &&
	    inode->i_fop && inode->i_fop->iterate_shared &&
	    inode->i_fop->iterate_shared != hma_parent_iterate_shared) {
		fop_wrap = hma_find_fop_pool_locked(inode->i_fop, kind);
		if (!fop_wrap) {
			if (g_fop_pool_count >= HMA_MAX_OPS_POOL) {
				hma_record_dir_err(rep, pathname, -ENOSPC);
			} else {
				fop_wrap = kmalloc(sizeof(*fop_wrap), GFP_KERNEL);
				if (fop_wrap) {
					fop_wrap->ops = *inode->i_fop;
					fop_wrap->ops.owner = THIS_MODULE;
					fop_wrap->ops.iterate_shared = hma_parent_iterate_shared;
					fop_wrap->orig_fop = inode->i_fop;
					fop_wrap->kind = kind;
					fop_wrap->next = g_fop_pool;
					g_fop_pool = fop_wrap;
					g_fop_pool_count++;
				} else {
					hma_record_dir_err(rep, pathname, -ENOMEM);
				}
			}
		}
	}

	if (!iop_wrap && !fop_wrap) {
		iput(inode);
		mutex_unlock(&g_guard_lock);
		path_put(&path);
		return;
	}

	g = &g_guards[idx];
	g->inode = inode;
	g->kind = kind;
	g->iop_wrap = iop_wrap;
	g->fop_wrap = fop_wrap;
	strscpy(g->path, pathname, sizeof(g->path));
	g->active = 1;
	if (idx == g_guard_count)
		g_guard_count = idx + 1U;

	inode_lock(inode);
	if (iop_wrap)
		WRITE_ONCE(inode->i_op, &iop_wrap->ops);
	if (fop_wrap)
		WRITE_ONCE(inode->i_fop, &fop_wrap->ops);
	inode_unlock(inode);

	if (rep)
		rep->added++;

	mutex_unlock(&g_guard_lock);
	path_put(&path);
}

static void hma_append_unique_uid(u32 *out_uids, u32 *count, u32 cap, u32 uid)
{
	u32 j;

	if (*count >= cap)
		return;
	for (j = 0; j < *count; ++j) {
		if (out_uids[j] == uid)
			return;
	}
	out_uids[(*count)++] = uid;
}

static u32 hma_collect_user_ids(u32 *out_uids, u32 cap,
				const u32 *extra_uids, u32 extra_count)
{
	static const u32 common_users[] = { 0U, 10U, 11U, 12U, 999U };
	const struct hma_policy_table *tbl;
	u32 count = 0, i;

	for (i = 0; i < extra_count; ++i)
		hma_append_unique_uid(out_uids, &count, cap, extra_uids[i]);

	rcu_read_lock();
	tbl = rcu_dereference(g_active_policy);
	if (tbl) {
		for (i = 0; i < tbl->extra_user_count; ++i)
			hma_append_unique_uid(out_uids, &count, cap,
					      tbl->extra_users[i]->user_id);
	}
	rcu_read_unlock();

	for (i = 0; i < ARRAY_SIZE(common_users); ++i)
		hma_append_unique_uid(out_uids, &count, cap, common_users[i]);

	return count;
}

static void hma_scan_user_subdirs(const char *root, u8 kind, bool all_optional,
				  const u32 *uids, u32 uid_count,
				  struct hma_dir_refresh_report *rep)
{
	char buf[HMA_PATH_BUF_MAX];
	u32 i;

	for (i = 0; i < uid_count; ++i) {
		snprintf(buf, sizeof(buf), "%s/%u", root, uids[i]);
		hma_guard_add_path(buf, kind, all_optional || uids[i] != 0U, rep);
	}
}

static void hma_scan_storage_users(const u32 *uids, u32 uid_count,
				   struct hma_dir_refresh_report *rep)
{
	static const char *const subdirs[] = { "data", "obb", "media" };
	static const char *const fuse_roots[] = {
		"/mnt/user", "/mnt/pass_through", "/mnt/installer", "/mnt/androidwritable",
	};
	static const char *const rt_roots[] = {
		"/mnt/runtime/default/emulated", "/mnt/runtime/read/emulated",
		"/mnt/runtime/write/emulated",   "/mnt/runtime/full/emulated",
	};
	char buf[HMA_PATH_BUF_MAX];
	u32 i;
	size_t d, r;

	for (i = 0; i < uid_count; ++i) {
		for (d = 0; d < ARRAY_SIZE(subdirs); ++d) {
			snprintf(buf, sizeof(buf), "/data/media/%u/Android/%s",
				 uids[i], subdirs[d]);
			hma_guard_add_path(buf, HMA_PARENT_EXT_PKG, true, rep);

			snprintf(buf, sizeof(buf), "/storage/emulated/%u/Android/%s",
				 uids[i], subdirs[d]);
			hma_guard_add_path(buf, HMA_PARENT_EXT_PKG, true, rep);

			for (r = 0; r < ARRAY_SIZE(fuse_roots); ++r) {
				snprintf(buf, sizeof(buf), "%s/%u/emulated/%u/Android/%s",
					 fuse_roots[r], uids[i], uids[i], subdirs[d]);
				hma_guard_add_path(buf, HMA_PARENT_EXT_PKG, true, rep);
			}
			for (r = 0; r < ARRAY_SIZE(rt_roots); ++r) {
				snprintf(buf, sizeof(buf), "%s/%u/Android/%s",
					 rt_roots[r], uids[i], subdirs[d]);
				hma_guard_add_path(buf, HMA_PARENT_EXT_PKG, true, rep);
			}
		}
	}
}

void hma_dir_refresh(struct hma_dir_refresh_report *rep, const u32 *extra_uids, u32 extra_count)
{
	static const char *const cgroup_dirs[] = {
		"/sys/fs/cgroup", "/sys/fs/cgroup/apps", "/sys/fs/cgroup/system",
		"/acct", "/dev/cpuctl", "/dev/memcg", "/dev/blkio",
		"/dev/stune", "/dev/freezer",
	};
	struct hma_dir_refresh_report local_rep;
	u32 uids[HMA_DIR_SCAN_MAX];
	u32 uid_count, total = 0;
	size_t i;

	memset(&local_rep, 0, sizeof(local_rep));
	mutex_lock(&g_refresh_lock);

	hma_prune_stale_guards(&local_rep);

	uid_count = hma_collect_user_ids(uids, ARRAY_SIZE(uids), extra_uids, extra_count);

	/* Directory metadata (st_nlink/st_size/st_blocks) guards */
	hma_guard_add_path("/data/app", HMA_PARENT_STAT_ONLY, false, &local_rep);
	hma_guard_add_path("/data/data", HMA_PARENT_DATA_DIR, false, &local_rep);
	hma_scan_user_subdirs("/data/user", HMA_PARENT_DATA_DIR, false, uids, uid_count, &local_rep);
	hma_scan_user_subdirs("/data/user_de", HMA_PARENT_DATA_DIR, false, uids, uid_count, &local_rep);
	hma_scan_user_subdirs("/data/misc/profiles/cur", HMA_PARENT_DATA_DIR, true, uids, uid_count, &local_rep);
	hma_guard_add_path("/data/misc/profiles/ref", HMA_PARENT_DATA_DIR, true, &local_rep);

	/* External storage & Cgroup UID readdir guards */
	hma_scan_storage_users(uids, uid_count, &local_rep);
	for (i = 0; i < ARRAY_SIZE(cgroup_dirs); ++i)
		hma_guard_add_path(cgroup_dirs[i], HMA_PARENT_CGROUP, i != 0, &local_rep);

	mutex_lock(&g_guard_lock);
	hma_recompute_cats_locked(local_rep.cats, &total);
	local_rep.total = total;
	memcpy(g_cat_counts, local_rep.cats, sizeof(g_cat_counts));
	if (!local_rep.detail[0])
		snprintf(local_rep.detail, sizeof(local_rep.detail),
			 "added=%u pruned=%u errors=%u",
			 local_rep.added, local_rep.pruned, local_rep.errors);
	g_last_report = local_rep;
	if (total > 0) {
		WRITE_ONCE(g_dir_hooks_mask, READ_ONCE(g_dir_hooks_mask) | HMA_HOOK_DIR_GUARD);
		WRITE_ONCE(g_dir_degrade_mask, READ_ONCE(g_dir_degrade_mask) & ~HMA_DEG_DIR_GUARD);
	} else {
		WRITE_ONCE(g_dir_hooks_mask, READ_ONCE(g_dir_hooks_mask) & ~HMA_HOOK_DIR_GUARD);
		WRITE_ONCE(g_dir_degrade_mask, READ_ONCE(g_dir_degrade_mask) | HMA_DEG_DIR_GUARD);
	}
	mutex_unlock(&g_guard_lock);
	mutex_unlock(&g_refresh_lock);

	if (rep)
		*rep = local_rep;
}

void hma_dir_get_last_report(struct hma_dir_refresh_report *rep)
{
	if (!rep)
		return;
	mutex_lock(&g_guard_lock);
	*rep = g_last_report;
	mutex_unlock(&g_guard_lock);
}

void hma_dir_get_cats(u32 cats[HMA_DIR_CAT_COUNT])
{
	if (!cats)
		return;
	mutex_lock(&g_guard_lock);
	memcpy(cats, g_cat_counts, sizeof(g_cat_counts));
	mutex_unlock(&g_guard_lock);
}

u32 hma_dir_hooks_mask(void)
{
	return READ_ONCE(g_dir_hooks_mask);
}

u32 hma_dir_degrade_mask(void)
{
	return READ_ONCE(g_dir_degrade_mask);
}

u32 hma_dir_guard_count(void)
{
	u32 total = 0;

	mutex_lock(&g_guard_lock);
	total = g_last_report.total;
	mutex_unlock(&g_guard_lock);
	return total;
}

u64 hma_dir_hit_count(void)
{
	u64 total = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		total += READ_ONCE(*per_cpu_ptr(&g_dir_hits_pcpu, cpu));
	return total;
}

u64 hma_stat_hit_count(void)
{
	u64 total = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		total += READ_ONCE(*per_cpu_ptr(&g_stat_hits_pcpu, cpu));
	return total;
}

int hma_dir_init(void)
{
	u32 mask = 0, deg = 0;

	g_put_wq = alloc_workqueue("hma_prio_put", WQ_UNBOUND, 0);
	if (!g_put_wq)
		return -ENOMEM;

	if (register_kretprobe(&g_kp_filename_lookup) == 0) {
		g_lookup_registered = true;
	} else {
		deg |= HMA_DEG_LOOKUP;
		pr_warn("hma_prio_shield: filename_lookup kretprobe unavailable\n");
	}

	if (register_kretprobe(&g_kp_do_filp_open) == 0) {
		g_open_registered = true;
	} else {
		deg |= HMA_DEG_DO_FILP_OPEN;
		pr_warn("hma_prio_shield: do_filp_open kretprobe unavailable\n");
	}

	if (g_lookup_registered || g_open_registered)
		mask |= HMA_HOOK_LOOKUP;
	WRITE_ONCE(g_dir_hooks_mask, mask);
	WRITE_ONCE(g_dir_degrade_mask, deg);

	hma_dir_refresh(NULL, NULL, 0);
	return 0;
}

void hma_dir_exit(void)
{
	struct hma_iop_wrapper *iw, *next_iw;
	struct hma_fop_wrapper *fw, *next_fw;
	u32 i, n;

	if (g_open_registered) {
		unregister_kretprobe(&g_kp_do_filp_open);
		g_open_registered = false;
	}
	if (g_lookup_registered) {
		unregister_kretprobe(&g_kp_filename_lookup);
		g_lookup_registered = false;
	}
	if (g_put_wq) {
		destroy_workqueue(g_put_wq);
		g_put_wq = NULL;
	}

	mutex_lock(&g_guard_lock);
	n = g_guard_count;
	for (i = 0; i < n; ++i) {
		struct hma_parent_guard *g = &g_guards[i];

		if (!g->inode)
			continue;
		WRITE_ONCE(g->active, 0);
		inode_lock(g->inode);
		if (g->iop_wrap &&
		    READ_ONCE(g->inode->i_op) == &g->iop_wrap->ops)
			WRITE_ONCE(g->inode->i_op, g->iop_wrap->orig_iop);
		if (g->fop_wrap &&
		    READ_ONCE(g->inode->i_fop) == &g->fop_wrap->ops)
			WRITE_ONCE(g->inode->i_fop, g->fop_wrap->orig_fop);
		inode_unlock(g->inode);
	}
	mutex_unlock(&g_guard_lock);

	if (n > 0) {
		synchronize_rcu();
		wait_event(g_getattr_wq, atomic_read(&g_getattr_inflight) == 0);
		synchronize_rcu();
	}

	mutex_lock(&g_guard_lock);
	for (i = 0; i < n; ++i) {
		struct hma_parent_guard *g = &g_guards[i];

		if (g->inode)
			iput(g->inode);
	}
	iw = g_iop_pool;
	g_iop_pool = NULL;
	g_iop_pool_count = 0;
	while (iw) {
		next_iw = iw->next;
		kfree(iw);
		iw = next_iw;
	}
	fw = g_fop_pool;
	g_fop_pool = NULL;
	g_fop_pool_count = 0;
	while (fw) {
		next_fw = fw->next;
		kfree(fw);
		fw = next_fw;
	}
	memset(g_guards, 0, sizeof(g_guards));
	memset(g_cat_counts, 0, sizeof(g_cat_counts));
	memset(&g_last_report, 0, sizeof(g_last_report));
	smp_store_release(&g_guard_count, 0);
	WRITE_ONCE(g_dir_hooks_mask, 0);
	WRITE_ONCE(g_dir_degrade_mask, 0);
	mutex_unlock(&g_guard_lock);
}

MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
