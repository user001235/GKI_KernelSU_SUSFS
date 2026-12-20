// SPDX-License-Identifier: GPL-2.0
/*
 * Path Shield 4.0.3 - final filesystem errno normalization + optional path rules.
 * Android GKI 6.6 arm64, with separate AArch32 syscall table coverage.
 *
 * The default profile only normalizes final -EACCES/-EPERM/-ENOTDIR.
 * Explicit custom prefixes restore the v3.5.3 getname_flags policy.
 * No rules are installed by default; directory data and open FDs are unchanged.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/limits.h>

#define MODULE_TAG          "path_shield"
#define PROC_ENTRY_NAME     "path_shield"
#define MAX_PATH_CHECK      PATH_MAX
#define MAX_RULES_COUNT     512
#define PATH_RULE_BUCKET_BITS  7
#define PATH_RULE_BUCKETS      (1U << PATH_RULE_BUCKET_BITS)
#define PATH_RULE_LINEAR_MAX   8
#define PATH_HASH_INIT         2166136261U
#define AID_USER_OFFSET     100000U
#define AID_APP_START       10000U
#define AID_APP_END         19999U
#define APPID_BITMAP_BITS   (AID_APP_END - AID_APP_START + 1U)
#define PROC_WRITE_MAX_LEN  (PATH_MAX + 64)
#define KRETPROBE_MAXACT_HI 512
#define KRETPROBE_MAXACT_LO 128

/* ---------------- 模块启动参数 ---------------- */

static bool enabled = true;
module_param(enabled, bool, 0644);
MODULE_PARM_DESC(enabled, "Master switch (1=enabled, 0=disabled)");

static bool global_eacces = true;
module_param(global_eacces, bool, 0644);
MODULE_PARM_DESC(global_eacces, "Convert final filesystem EACCES/EPERM/ENOTDIR to ENOENT for target UIDs");

/*
 * uid_mode:
 *   0 = 仅普通 Android 应用 (uid % 100000 >= 10000，含多用户与双开，默认最安全)
 *   1 = 自定义 UID 范围 [min_uid, max_uid] (max_uid==0 表示无上限)
 *   2 = 所有非 root 进程 (uid != 0，仅建议调试用)
 */
static int uid_mode = 0;
module_param(uid_mode, int, 0644);
MODULE_PARM_DESC(uid_mode, "UID filter mode: 0=Android apps(>=10000), 1=range, 2=all non-root");

static unsigned int min_uid = 10000;
module_param(min_uid, uint, 0644);
MODULE_PARM_DESC(min_uid, "Minimum UID when uid_mode=1");

static unsigned int max_uid = 0;
module_param(max_uid, uint, 0644);
MODULE_PARM_DESC(max_uid, "Maximum UID when uid_mode=1 (0=unlimited)");

static atomic64_t stat_eacces_rewritten = ATOMIC64_INIT(0);
static atomic64_t stat_eperm_rewritten = ATOMIC64_INIT(0);
static atomic64_t stat_enotdir_rewritten = ATOMIC64_INIT(0);

static atomic64_t stat_getname_masked = ATOMIC64_INIT(0);

struct path_rule {
	struct list_head list; /* preserve display/insertion order */
	struct hlist_node hash_node;
	struct rcu_head rcu;
	size_t len;
	u32 hash;
	char prefix[];
};

struct exempt_bitmap {
	DECLARE_BITMAP(bits, APPID_BITMAP_BITS);
	u32 count;
};

static LIST_HEAD(hide_list);
static struct hlist_head hide_buckets[PATH_RULE_BUCKETS];
static struct exempt_bitmap exempt_tables[2];
static struct exempt_bitmap exempt_staging;
static struct exempt_bitmap __rcu *active_exempt = &exempt_tables[0];
static DEFINE_MUTEX(cfg_mutex);

static int hide_count;
/* Optional rule provider; does not alter the 125-candidate errno profile. */
static struct kretprobe custom_path_probe;
static bool custom_path_registered;
static int custom_path_reg_error;

static bool stage_invalid;

static size_t normalize_path_inplace(const char *src, char *dst, size_t dst_size)
{
	size_t si = 0, di = 0;

	if (!src || !dst || dst_size < 2)
		return 0;

	while (src[si] != '\0' && di < dst_size - 1) {
		char c = src[si];

		if (c == '/') {
			while (src[si + 1] == '/')
				si++;

			if (src[si + 1] == '.' &&
			    (src[si + 2] == '/' || src[si + 2] == '\0')) {
				si += 2;
				if (di == 0)
					dst[di++] = '/';
				continue;
			}

			if (di == 0 || dst[di - 1] != '/')
				dst[di++] = '/';
			si++;
		} else {
			dst[di++] = c;
			si++;
		}
	}

	if (src[si] && di == dst_size - 1) {
		dst[di] = '\0';
		return di;
	}

	while (di > 1 && dst[di - 1] == '/')
		di--;

	dst[di] = '\0';
	return di;
}

/* ---------------- UID 过滤与豁免判断 ---------------- */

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

static __always_inline bool is_appid_exempt_rcu(u32 app_id)
{
	struct exempt_bitmap *bm;
	bool found = false;

	if (app_id < AID_APP_START || app_id > AID_APP_END)
		return false;

	rcu_read_lock();
	bm = rcu_dereference(active_exempt);
	if (bm)
		found = test_bit(app_id - AID_APP_START, bm->bits);
	rcu_read_unlock();

	return found;
}

static __always_inline bool is_target_process(void)
{
	u32 uid;
	u32 app_id;

	if (!READ_ONCE(enabled))
		return false;

	if (unlikely(current->flags & PF_KTHREAD))
		return false;

	uid = __kuid_val(current_uid());

	/* 永远放行 root (uid == 0) */
	if (uid == 0 || __kuid_val(current_euid()) == 0)
		return false;

	app_id = uid % AID_USER_OFFSET;
	if (unlikely(is_appid_exempt_rcu(rule_appid(app_id))))
		return false;

	switch (READ_ONCE(uid_mode)) {
	case 0:
		return app_id >= AID_APP_START;
	case 1: {
		u32 lo = READ_ONCE(min_uid);
		u32 hi = READ_ONCE(max_uid);

		if (uid < lo)
			return false;
		if (hi != 0 && uid > hi)
			return false;
		return true;
	}
	case 2:
		return true;
	default:
		return app_id >= AID_APP_START;
	}
}

/* Hash is only a candidate selector. Every hit is verified byte-for-byte
 * and at a component boundary. Colliding prefixes never change the result. */
static inline u32 path_hash_step(u32 hash, unsigned char byte)
{
	return (hash ^ byte) * 16777619U;
}

static u32 path_prefix_hash(const char *path, size_t len)
{
	u32 hash = PATH_HASH_INIT;
	size_t i;

	for (i = 0; i < len; i++)
		hash = path_hash_step(hash, (unsigned char)path[i]);
	return hash;
}

static inline unsigned int path_rule_bucket(u32 hash)
{
	return hash & (PATH_RULE_BUCKETS - 1);
}

static inline bool path_rule_matches(const struct path_rule *r,
				     const char *path, size_t len)
{
	return r->len <= len &&
		(r->len == len || path[r->len] == '/') &&
		!memcmp(path, r->prefix, r->len);
}

static bool match_hide_prefix_rcu(const char *norm_path, size_t len)
{
	struct path_rule *r;
	bool matched = false;
	u32 hash = PATH_HASH_INIT;
	size_t i;

	/* Config accepts only absolute prefixes. Keep relative paths unchanged. */
	if (!norm_path || !len || norm_path[0] != '/')
		return false;

	rcu_read_lock();
	/* Tiny tables are faster without hashing. Both indexes are updated
	 * under cfg_mutex, with the count published after the two link changes. */
	if (smp_load_acquire(&hide_count) <= PATH_RULE_LINEAR_MAX) {
		list_for_each_entry_rcu(r, &hide_list, list) {
			if (path_rule_matches(r, norm_path, len)) {
				matched = true;
				break;
			}
		}
		goto out;
	}

	/* A matching rule must end at slash or NUL. Incremental hashing visits
	 * every such prefix without rehashing a path from the beginning. */
	for (i = 0; i <= len; i++) {
		if (i > 1 && (i == len || norm_path[i] == '/')) {
			hlist_for_each_entry_rcu(r, &hide_buckets[path_rule_bucket(hash)],
						 hash_node) {
				if (r->hash == hash && r->len == i &&
				    path_rule_matches(r, norm_path, len)) {
					matched = true;
					goto out;
				}
			}
		}
		if (i == len)
			break;
		hash = path_hash_step(hash, (unsigned char)norm_path[i]);
	}
out:
	rcu_read_unlock();
	return matched;
}

static int normalize_rule(const char *raw, char **result, size_t *len)
{
	char *norm;

	if (!raw || raw[0] != '/')
		return -EINVAL;
	if (strnlen(raw, MAX_PATH_CHECK) >= MAX_PATH_CHECK)
		return -ENAMETOOLONG;
	norm = kmalloc(MAX_PATH_CHECK, GFP_KERNEL);
	if (!norm)
		return -ENOMEM;
	*len = normalize_path_inplace(raw, norm, MAX_PATH_CHECK);
	if (*len <= 1 || *len >= MAX_PATH_CHECK) {
		kfree(norm);
		return -EINVAL;
	}
	*result = norm;
	return 0;
}

static int add_hide_rule_locked(const char *raw_prefix)
{
	struct path_rule *r, *new_rule;
	char *norm;
	size_t len;
	int ret;

	ret = normalize_rule(raw_prefix, &norm, &len);
	if (ret)
		return ret;
	if (hide_count >= MAX_RULES_COUNT) {
		ret = -ENOSPC;
		goto out;
	}
	list_for_each_entry(r, &hide_list, list) {
		if (r->len == len && !memcmp(r->prefix, norm, len)) {
			ret = -EEXIST;
			goto out;
		}
	}
	new_rule = kzalloc(sizeof(*new_rule) + len + 1, GFP_KERNEL);
	if (!new_rule) {
		ret = -ENOMEM;
		goto out;
	}
	memcpy(new_rule->prefix, norm, len + 1);
	new_rule->len = len;
	new_rule->hash = path_prefix_hash(norm, len);
	hlist_add_head_rcu(&new_rule->hash_node,
			   &hide_buckets[path_rule_bucket(new_rule->hash)]);
	list_add_tail_rcu(&new_rule->list, &hide_list);
	smp_store_release(&hide_count, hide_count + 1);
	ret = 0;
out:
	kfree(norm);
	return ret;
}

static int del_hide_rule_locked(const char *raw_prefix)
{
	struct path_rule *r;
	char *norm;
	size_t len;
	int ret;

	ret = normalize_rule(raw_prefix, &norm, &len);
	if (ret)
		return ret;
	ret = -ENOENT;
	list_for_each_entry(r, &hide_list, list) {
		if (r->len == len && !memcmp(r->prefix, norm, len)) {
			hlist_del_rcu(&r->hash_node);
			list_del_rcu(&r->list);
			smp_store_release(&hide_count, hide_count - 1);
			kfree_rcu(r, rcu);
			ret = 0;
			break;
		}
	}
	kfree(norm);
	return ret;
}

static void clear_hide_rules_locked(void)
{
	struct path_rule *r, *tmp;

	list_for_each_entry_safe(r, tmp, &hide_list, list) {
		hlist_del_rcu(&r->hash_node);
		list_del_rcu(&r->list);
		kfree_rcu(r, rcu);
	}
	smp_store_release(&hide_count, 0);
}

/* Normalize only the three selected errors; leave every other result intact. */
static long shield_errno(long result, bool apply)
{
	if (apply && (result == -EACCES || result == -EPERM || result == -ENOTDIR))
		return -ENOENT;
	return result;
}

enum probe_kind {
	PROBE_PATH, PROBE_FD_META, PROBE_DIR, PROBE_FD_ONE,
	PROBE_FD_PAIR01, PROBE_FD_PAIR02, PROBE_KIND_COUNT
};
enum probe_abi { ABI_NATIVE, ABI_COMPAT, ABI_BOTH };

struct managed_probe {
	struct kretprobe rp;
	const char *sym;
	enum probe_abi abi;
	enum probe_kind kind;
	bool high_freq;
	bool configured;
	bool registered;
	bool attempted;
	int reg_error;
};

struct fd_snapshot {
	unsigned int fd;
	unsigned long file_cookie, inode_cookie;
};
struct fd_probe_data {
	struct fd_snapshot fds[2];
	unsigned int count;
};

static bool probe_init_done;
static bool registration_complete;
static atomic64_t stat_fd_scope_skipped = ATOMIC64_INIT(0);

static __always_inline bool should_apply(void)
{
	return smp_load_acquire(&probe_init_done) &&
		READ_ONCE(registration_complete) && READ_ONCE(global_eacces) && is_target_process();
}

/*
 * Generic data syscalls also serve sockets, pipes and device nodes. Inspect
 * the descriptor class without retaining a file reference across the syscall.
 * At an error return, revalidate identity. Ambiguous/changed descriptors keep
 * their original errno. Never filter successful I/O or inspect its buffers.
 */
static bool snapshot_fd(unsigned int fd, struct fd_snapshot *out)
{
	struct file *f;
	struct inode *inode;
	bool ok = false;

	f = fget(fd);
	if (!f)
		return false;
	inode = file_inode(f);
	if (inode && (S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode))) {
		out->fd = fd;
		out->file_cookie = (unsigned long)f;
		out->inode_cookie = (unsigned long)inode;
		ok = true;
	}
	fput(f);
	return ok;
}

static bool same_fd(const struct fd_snapshot *saved)
{
	struct fd_snapshot now;

	return snapshot_fd(saved->fd, &now) &&
		now.file_cookie == saved->file_cookie &&
		now.inode_cookie == saved->inode_cookie;
}

static int direct_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return should_apply() ? 0 : 1;
}

static int scoped_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct managed_probe *mp;
	struct kretprobe *rp;
	struct fd_probe_data *data = (void *)ri->data;
	const struct pt_regs *args;
	unsigned int second;

	if (!should_apply())
		return 1;
	rp = get_kretprobe(ri);
	if (!rp)
		return 1;
	mp = container_of(rp, struct managed_probe, rp);
	/* arm64 and compat syscall wrappers both receive struct pt_regs *. */
	args = (const struct pt_regs *)regs->regs[0];
	if (!args)
		return 1;

	data->count = 1;
	if (!snapshot_fd((unsigned int)args->regs[0], &data->fds[0]))
		return 1;
	if (mp->kind == PROBE_FD_PAIR01 || mp->kind == PROBE_FD_PAIR02) {
		second = mp->kind == PROBE_FD_PAIR01 ? 1 : 2;
		if (!snapshot_fd((unsigned int)args->regs[second], &data->fds[1]))
			return 1;
		data->count = 2;
	}
	return 0;
}

static int direct_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	long orig = (long)regs->regs[0];
	long result;

	if (shield_errno(orig, true) == orig)
		return 0;
	result = shield_errno(orig, should_apply());
	if (result != orig) {
		regs->regs[0] = (unsigned long)result;
		switch (orig) {
		case -EACCES:
			atomic64_inc(&stat_eacces_rewritten);
			break;
		case -EPERM:
			atomic64_inc(&stat_eperm_rewritten);
			break;
		case -ENOTDIR:
			atomic64_inc(&stat_enotdir_rewritten);
			break;
		}
	}
	return 0;
}

static int scoped_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	const struct fd_probe_data *data = (const void *)ri->data;
	unsigned int i;
	long orig = (long)regs->regs[0];

	if (shield_errno(orig, true) == orig || !should_apply())
		return 0;
	if (data->count < 1 || data->count > ARRAY_SIZE(data->fds))
		return 0;
	for (i = 0; i < data->count; i++) {
		if (!same_fd(&data->fds[i])) {
			atomic64_inc(&stat_fd_scope_skipped);
			return 0;
		}
	}
	return direct_return(ri, regs);
}

#define PROBE(symbol, ab, type, hot, cfg) \
	{ .sym = "__arm64_" #symbol, .abi = ab, .kind = PROBE_##type, \
	  .high_freq = hot, .configured = cfg }

/*
 * Source: android15-6.6 arch/arm64/include/uapi/asm/unistd.h plus
 * asm-generic/unistd.h (native), arch/arm64/include/asm/unistd32.h (compat).
 * ABI_BOTH uses a single probe for the exact same shared wrapper.
 */
static struct managed_probe probes[] = {
	/* PATH */
	PROBE(sys_openat, ABI_NATIVE, PATH, 1, true),
	PROBE(sys_openat2, ABI_BOTH, PATH, 0, true),
	PROBE(sys_newfstatat, ABI_NATIVE, PATH, 1, true),
	PROBE(sys_statx, ABI_BOTH, PATH, 1, true),
	PROBE(sys_faccessat, ABI_BOTH, PATH, 1, true),
	PROBE(sys_faccessat2, ABI_BOTH, PATH, 1, true),
	PROBE(sys_readlinkat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_chdir, ABI_BOTH, PATH, 0, true),
	PROBE(sys_statfs, ABI_NATIVE, PATH, 0, true),
	PROBE(sys_inotify_add_watch, ABI_BOTH, PATH, 0, IS_ENABLED(CONFIG_INOTIFY_USER)),
	PROBE(sys_truncate, ABI_NATIVE, PATH, 0, true),
	PROBE(sys_mkdirat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_unlinkat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_renameat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_renameat2, ABI_BOTH, PATH, 0, true),
	PROBE(sys_linkat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_symlinkat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_fchmodat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_fchmodat2, ABI_BOTH, PATH, 0, true),
	PROBE(sys_fchownat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_utimensat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_mknodat, ABI_BOTH, PATH, 0, true),
	PROBE(sys_execve, ABI_NATIVE, PATH, 0, true),
	PROBE(sys_execveat, ABI_NATIVE, PATH, 0, true),
	PROBE(sys_getxattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_lgetxattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_listxattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_llistxattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_setxattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_lsetxattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_removexattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_lremovexattr, ABI_BOTH, PATH, 0, true),
	PROBE(sys_getcwd, ABI_BOTH, PATH, 0, true),
	PROBE(sys_chroot, ABI_BOTH, PATH, 0, true),
	PROBE(sys_name_to_handle_at, ABI_BOTH, PATH, 0, IS_ENABLED(CONFIG_FHANDLE)),
	PROBE(sys_open_by_handle_at, ABI_NATIVE, PATH, 0, IS_ENABLED(CONFIG_FHANDLE)),
	PROBE(sys_fanotify_mark, ABI_NATIVE, PATH, 0, IS_ENABLED(CONFIG_FANOTIFY)),
	PROBE(compat_sys_open, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_creat, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_link, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_unlink, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_execve, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_mknod, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_chmod, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_lchown16, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_access, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_rename, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_mkdir, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_rmdir, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_ustat, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_symlink, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_readlink, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_truncate, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_statfs, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_newstat, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_newlstat, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_chown16, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_aarch32_truncate64, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_stat64, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_lstat64, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_lchown, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_chown, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_aarch32_statfs64, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_utimes_time32, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_openat, ABI_COMPAT, PATH, 1, true),
	PROBE(sys_futimesat_time32, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_fstatat64, ABI_COMPAT, PATH, 0, true),
	PROBE(sys_utimensat_time32, ABI_COMPAT, PATH, 0, true),
	PROBE(compat_sys_fanotify_mark, ABI_COMPAT, PATH, 0, IS_ENABLED(CONFIG_FANOTIFY)),
	PROBE(compat_sys_open_by_handle_at, ABI_COMPAT, PATH, 0, IS_ENABLED(CONFIG_FHANDLE)),
	PROBE(compat_sys_execveat, ABI_COMPAT, PATH, 0, true),
	/* FD_META */
	PROBE(sys_newfstat, ABI_NATIVE, FD_META, 1, true),
	PROBE(sys_fstatfs, ABI_NATIVE, FD_META, 0, true),
	PROBE(sys_fchmod, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_fchown, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_ftruncate, ABI_NATIVE, FD_META, 0, true),
	PROBE(sys_fgetxattr, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_flistxattr, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_fsetxattr, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_fremovexattr, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_fchdir, ABI_BOTH, FD_META, 0, true),
	PROBE(sys_syncfs, ABI_BOTH, FD_META, 0, true),
	PROBE(compat_sys_ftruncate, ABI_COMPAT, FD_META, 0, true),
	PROBE(sys_fchown16, ABI_COMPAT, FD_META, 0, true),
	PROBE(compat_sys_fstatfs, ABI_COMPAT, FD_META, 0, true),
	PROBE(compat_sys_newfstat, ABI_COMPAT, FD_META, 0, true),
	PROBE(compat_sys_aarch32_ftruncate64, ABI_COMPAT, FD_META, 0, true),
	PROBE(sys_fstat64, ABI_COMPAT, FD_META, 0, true),
	PROBE(compat_sys_aarch32_fstatfs64, ABI_COMPAT, FD_META, 0, true),
	/* DIR */
	PROBE(sys_getdents64, ABI_BOTH, DIR, 1, true),
	PROBE(compat_sys_getdents, ABI_COMPAT, DIR, 1, true),
	/* FD_ONE */
	PROBE(sys_read, ABI_BOTH, FD_ONE, 1, true),
	PROBE(sys_write, ABI_BOTH, FD_ONE, 1, true),
	PROBE(sys_readv, ABI_BOTH, FD_ONE, 1, true),
	PROBE(sys_writev, ABI_BOTH, FD_ONE, 1, true),
	PROBE(sys_pread64, ABI_NATIVE, FD_ONE, 1, true),
	PROBE(sys_pwrite64, ABI_NATIVE, FD_ONE, 1, true),
	PROBE(sys_preadv, ABI_NATIVE, FD_ONE, 1, true),
	PROBE(sys_pwritev, ABI_NATIVE, FD_ONE, 1, true),
	PROBE(sys_preadv2, ABI_NATIVE, FD_ONE, 1, true),
	PROBE(sys_pwritev2, ABI_NATIVE, FD_ONE, 1, true),
	PROBE(sys_lseek, ABI_NATIVE, FD_ONE, 0, true),
	PROBE(sys_flock, ABI_BOTH, FD_ONE, 0, true),
	PROBE(sys_fsync, ABI_BOTH, FD_ONE, 0, true),
	PROBE(sys_fdatasync, ABI_BOTH, FD_ONE, 0, true),
	PROBE(sys_fallocate, ABI_NATIVE, FD_ONE, 0, true),
	PROBE(sys_sync_file_range, ABI_NATIVE, FD_ONE, 0, true),
	PROBE(sys_fadvise64_64, ABI_NATIVE, FD_ONE, 0, true),
	PROBE(sys_readahead, ABI_NATIVE, FD_ONE, 0, true),
	PROBE(sys_cachestat, ABI_BOTH, FD_ONE, 0, IS_ENABLED(CONFIG_CACHESTAT_SYSCALL)),
	PROBE(compat_sys_lseek, ABI_COMPAT, FD_ONE, 0, true),
	PROBE(sys_llseek, ABI_COMPAT, FD_ONE, 0, true),
	PROBE(compat_sys_aarch32_pread64, ABI_COMPAT, FD_ONE, 1, true),
	PROBE(compat_sys_aarch32_pwrite64, ABI_COMPAT, FD_ONE, 1, true),
	PROBE(compat_sys_aarch32_readahead, ABI_COMPAT, FD_ONE, 0, true),
	PROBE(compat_sys_aarch32_fadvise64_64, ABI_COMPAT, FD_ONE, 0, true),
	PROBE(compat_sys_aarch32_sync_file_range2, ABI_COMPAT, FD_ONE, 0, true),
	PROBE(compat_sys_aarch32_fallocate, ABI_COMPAT, FD_ONE, 0, true),
	PROBE(compat_sys_preadv, ABI_COMPAT, FD_ONE, 1, true),
	PROBE(compat_sys_pwritev, ABI_COMPAT, FD_ONE, 1, true),
	PROBE(compat_sys_preadv2, ABI_COMPAT, FD_ONE, 1, true),
	PROBE(compat_sys_pwritev2, ABI_COMPAT, FD_ONE, 1, true),
	/* FD_PAIR01 */
	PROBE(sys_sendfile64, ABI_BOTH, FD_PAIR01, 0, true),
	PROBE(compat_sys_sendfile, ABI_COMPAT, FD_PAIR01, 0, true),
	/* FD_PAIR02 */
	PROBE(sys_copy_file_range, ABI_BOTH, FD_PAIR02, 0, true),
};
#undef PROBE

static const char * const kind_names[] = {
	[PROBE_PATH] = "path", [PROBE_FD_META] = "fd_meta",
	[PROBE_DIR] = "directory", [PROBE_FD_ONE] = "fd_data",
	[PROBE_FD_PAIR01] = "fd_pair01", [PROBE_FD_PAIR02] = "fd_pair02",
};
static const char * const abi_names[] = {
	[ABI_NATIVE] = "aarch64", [ABI_COMPAT] = "aarch32",
	[ABI_BOTH] = "shared",
};

static bool probe_applicable(const struct managed_probe *mp)
{
	return mp->configured &&
		(mp->abi != ABI_COMPAT || IS_ENABLED(CONFIG_COMPAT));
}

static bool probe_scoped(const struct managed_probe *mp)
{
	return mp->kind == PROBE_FD_ONE ||
		mp->kind == PROBE_FD_PAIR01 || mp->kind == PROBE_FD_PAIR02;
}

static void publish_exempt_staging_locked(void)
{
	struct exempt_bitmap *cur, *next;

	cur = rcu_dereference_protected(active_exempt, lockdep_is_held(&cfg_mutex));
	/* Avoid a grace period when a package event leaves the bitmap unchanged. */
	if (cur->count == exempt_staging.count &&
	    !memcmp(cur->bits, exempt_staging.bits, sizeof(cur->bits)))
		return;
	next = (cur == &exempt_tables[0]) ? &exempt_tables[1] : &exempt_tables[0];

	bitmap_copy(next->bits, exempt_staging.bits, APPID_BITMAP_BITS);
	next->count = exempt_staging.count;

	rcu_assign_pointer(active_exempt, next);
	synchronize_rcu();
}

static void exempt_begin_locked(void)
{
	bitmap_zero(exempt_staging.bits, APPID_BITMAP_BITS);
	exempt_staging.count = 0;
}

static int exempt_stage_csv_locked(const char *csv)
{
	char *kbuf, *s, *tok;
	int err = 0;

	if (!csv)
		return 0;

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

			if (!test_bit(idx, exempt_staging.bits)) {
				__set_bit(idx, exempt_staging.bits);
				exempt_staging.count++;
			}
		}
	}

	kfree(kbuf);
	return err;
}

static int add_exempt_uid_locked(u32 uid)
{
	u32 app_id = uid % AID_USER_OFFSET;
	struct exempt_bitmap *cur;

	if (app_id < AID_APP_START || app_id > AID_APP_END)
		return 0;

	cur = rcu_dereference_protected(active_exempt, lockdep_is_held(&cfg_mutex));
	bitmap_copy(exempt_staging.bits, cur->bits, APPID_BITMAP_BITS);
	exempt_staging.count = cur->count;

	if (test_bit(app_id - AID_APP_START, exempt_staging.bits))
		return -EEXIST;

	__set_bit(app_id - AID_APP_START, exempt_staging.bits);
	exempt_staging.count++;
	publish_exempt_staging_locked();
	return 0;
}

static int del_exempt_uid_locked(u32 uid)
{
	u32 app_id = uid % AID_USER_OFFSET;
	struct exempt_bitmap *cur;

	if (app_id < AID_APP_START || app_id > AID_APP_END)
		return -ENOENT;

	cur = rcu_dereference_protected(active_exempt, lockdep_is_held(&cfg_mutex));
	bitmap_copy(exempt_staging.bits, cur->bits, APPID_BITMAP_BITS);
	exempt_staging.count = cur->count;

	if (!test_bit(app_id - AID_APP_START, exempt_staging.bits))
		return -ENOENT;

	__clear_bit(app_id - AID_APP_START, exempt_staging.bits);
	exempt_staging.count--;
	publish_exempt_staging_locked();
	return 0;
}

static void clear_exempt_uids_locked(void)
{
	bitmap_zero(exempt_staging.bits, APPID_BITMAP_BITS);
	exempt_staging.count = 0;
	publish_exempt_staging_locked();
}

static bool custom_paths_ready(void)
{
	return smp_load_acquire(&probe_init_done) &&
		READ_ONCE(registration_complete) && READ_ONCE(custom_path_registered);
}

static bool should_apply_custom_path(void)
{
	return smp_load_acquire(&hide_count) > 0 &&
		custom_paths_ready() && is_target_process();
}

static int getname_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return should_apply_custom_path() ? 0 : 1;
}

static int getname_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct filename *fname = (struct filename *)regs->regs[0];
	char *norm_buf = (char *)ri->data;
	size_t len;

	/* Recheck the live enable/UID/rule policy at return, as with errno probes. */
	if (!should_apply_custom_path() || IS_ERR_OR_NULL(fname) ||
	    !fname->name || fname->name[0] != '/')
		return 0;

	len = normalize_path_inplace(fname->name, norm_buf, MAX_PATH_CHECK);
	if (match_hide_prefix_rcu(norm_buf, len)) {
		/* Preserve the v3.5.3 absolute-string masking behavior. */
		char *writable = (char *)fname->name;

		if (writable[0] != '\0' && writable[1] != '\0') {
			writable[0] = '/';
			writable[1] = 0x7f;
			writable[2] = '\0';
			atomic64_inc(&stat_getname_masked);
		}
	}
	return 0;
}

/* ---------------- /proc/path_shield 控制接口 ---------------- */

static struct proc_dir_entry *proc_entry = NULL;

static int path_shield_proc_show(struct seq_file *m, void *v)
{
	struct path_rule *r;
	struct exempt_bitmap *bm;
	unsigned long bit;
	u32 shown = 0, total_ex = 0;
	unsigned int group_total[PROBE_KIND_COUNT] = { 0 };
	unsigned int group_active[PROBE_KIND_COUNT] = { 0 };
	unsigned int abi_total[3] = { 0 }, abi_active[3] = { 0 };
	unsigned int act = 0, expected = 0;
	unsigned long long missed = 0, entry_missed = 0;
	bool ready = smp_load_acquire(&probe_init_done);
	int i;

	seq_puts(m, "=== path_shield LKM v4.0.3 ===\npolicy: errno_and_custom_paths\nerrno_mask: EACCES EPERM ENOTDIR\n");
	seq_printf(m, "custom_path_state: %s\n",
		   !ready ? "PENDING" : READ_ONCE(custom_path_registered) ? "ACTIVE" : "UNAVAILABLE");
	seq_printf(m, "custom_path_probe: getname_flags errno=%d nmissed=%d entry_nmissed=%lu\n",
		   READ_ONCE(custom_path_reg_error),
		   READ_ONCE(custom_path_registered) ? READ_ONCE(custom_path_probe.nmissed) : 0,
		   READ_ONCE(custom_path_registered) ? READ_ONCE(custom_path_probe.kp.nmissed) : 0UL);
	seq_printf(m, "rule_limit:      %u (max_path=%u)\n", MAX_RULES_COUNT, MAX_PATH_CHECK - 1);
	seq_printf(m, "custom_paths_enabled: %d\n", custom_paths_ready() &&
		   READ_ONCE(enabled) && smp_load_acquire(&hide_count) > 0);
	seq_printf(m, "getname_masked: %lld\n", (long long)atomic64_read(&stat_getname_masked));
	seq_printf(m, "compat_enabled:  %d\n", IS_ENABLED(CONFIG_COMPAT));
	seq_printf(m, "sdk_sandbox_inherit: %d\n", READ_ONCE(inherit_sdk_sandbox));
	seq_printf(m, "enabled:         %d\n", READ_ONCE(enabled));
	seq_printf(m, "effective_enabled: %d\n", ready && READ_ONCE(registration_complete) &&
		   READ_ONCE(enabled) && READ_ONCE(global_eacces));
	seq_printf(m, "global_eacces:   %d\n", READ_ONCE(global_eacces));
	seq_printf(m, "uid_mode:        %d (0=apps>=10000, 1=range, 2=non-root)\n",
		   READ_ONCE(uid_mode));
	seq_printf(m, "uid_range:       %u..%u (0=unlimited)\n",
		   READ_ONCE(min_uid), READ_ONCE(max_uid));
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		struct managed_probe *mp = &probes[i];

		if (!probe_applicable(mp))
			continue;
		expected++;
		group_total[mp->kind]++;
		abi_total[mp->abi]++;
		if (READ_ONCE(mp->registered)) {
			act++;
			group_active[mp->kind]++;
			abi_active[mp->abi]++;
			missed += READ_ONCE(mp->rp.nmissed);
			entry_missed += READ_ONCE(mp->rp.kp.nmissed);
		}
	}
	seq_printf(m, "coverage:        %u/%u active (%zu candidates), total_nmissed=%llu\n",
		   act, expected, ARRAY_SIZE(probes), missed);
	seq_printf(m, "entry_nmissed:   %llu\n", entry_missed);
	seq_printf(m, "registration_state: %s\n",
		   !ready ? "PENDING" : act == expected ? "COMPLETE" : "DEGRADED");
	seq_puts(m, "group_coverage: ");
	for (i = 0; i < PROBE_KIND_COUNT; i++)
		seq_printf(m, " %s=%u/%u", kind_names[i], group_active[i], group_total[i]);
	seq_puts(m, "\nabi_coverage: ");
	for (i = 0; i < ARRAY_SIZE(abi_total); i++)
		seq_printf(m, " %s=%u/%u", abi_names[i], abi_active[i], abi_total[i]);
	seq_printf(m, "\nstats:           eacces->enoent=%lld, eperm->enoent=%lld, enotdir->enoent=%lld, fd_scope_changed=%lld\n",
		   (long long)atomic64_read(&stat_eacces_rewritten),
		   (long long)atomic64_read(&stat_eperm_rewritten),
		   (long long)atomic64_read(&stat_enotdir_rewritten),
		   (long long)atomic64_read(&stat_fd_scope_skipped));

	seq_puts(m, "\n[active_gates]\n");
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		struct managed_probe *mp = &probes[i];
		bool attempted = smp_load_acquire(&mp->attempted);
		bool active = READ_ONCE(mp->registered);

		seq_printf(m, "  %-39s : %s abi=%s group=%s nmissed=%d entry_nmissed=%lu errno=%d\n",
			   mp->sym, !probe_applicable(mp) ? "N/A" :
			   !attempted ? "PENDING" : active ? "ACTIVE" : "SKIPPED",
			   abi_names[mp->abi], kind_names[mp->kind],
			   active ? READ_ONCE(mp->rp.nmissed) : 0,
			   active ? READ_ONCE(mp->rp.kp.nmissed) : 0UL,
			   attempted ? READ_ONCE(mp->reg_error) : 0);
	}

	mutex_lock(&cfg_mutex);
	seq_printf(m, "\n[hide_prefixes (%d)]\n", hide_count);
	list_for_each_entry(r, &hide_list, list)
		seq_printf(m, "  %s\n", r->prefix);
	mutex_unlock(&cfg_mutex);

	rcu_read_lock();
	bm = rcu_dereference(active_exempt);
	total_ex = bm ? bm->count : 0;
	seq_printf(m, "\n[exempt_appids (%u)]\n  ", total_ex);
	if (bm && total_ex > 0) {
		for_each_set_bit(bit, bm->bits, APPID_BITMAP_BITS) {
			if (shown >= 64) {
				seq_printf(m, "... (+%u more)", total_ex - shown);
				break;
			}
			seq_printf(m, "%s%lu", shown ? "," : "", bit + AID_APP_START);
			shown++;
		}
	} else {
		seq_puts(m, "(none)");
	}
	rcu_read_unlock();
	seq_putc(m, '\n');

	seq_puts(m, "\n[commands]\n"
		    "  enable <0|1>          global_eacces <0|1>\n"
		    "  uid_mode <0|1|2>     uid_range <min> <max>\n"
		    "  add </path/prefix>   del </path/prefix>   clear\n"
		    "  exempt <uid>         unexempt <uid>        clear_exempt\n"
		    "  exempt_begin         exempt_add_csv <csv>  exempt_commit\n"
		    "  reset_stats\n");
	return 0;
}

static int path_shield_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, path_shield_proc_show, NULL);
}

static ssize_t path_shield_proc_write(struct file *file, const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	char *kbuf;
	char *cmd, *arg;
	size_t len;
	long val;
	unsigned int uid_val;
	int ret = 0;

	if (__kuid_val(current_euid()) != 0)
		return -EPERM;

	if (count == 0)
		return 0;

	if (count > PROC_WRITE_MAX_LEN)
		return -E2BIG;

	len = count;
	kbuf = kmalloc(len + 1, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	if (copy_from_user(kbuf, ubuf, len)) {
		kfree(kbuf);
		return -EFAULT;
	}
	kbuf[len] = '\0';

	cmd = strim(kbuf);
	if (cmd[0] == '\0' || cmd[0] == '#') {
		kfree(kbuf);
		return count;
	}

	arg = strchr(cmd, ' ');
	if (arg) {
		*arg = '\0';
		arg = skip_spaces(arg + 1);
	}

	if (strcmp(cmd, "enable") == 0 && arg) {
		if (kstrtol(arg, 10, &val)) {
			ret = -EINVAL;
			goto out_free;
		}
		if (val && !READ_ONCE(registration_complete)) {
			ret = -EOPNOTSUPP;
			goto out_free;
		}
		WRITE_ONCE(enabled, val != 0);
	} else if (strcmp(cmd, "global_eacces") == 0 && arg) {
		if (kstrtol(arg, 10, &val)) {
			ret = -EINVAL;
			goto out_free;
		}
		WRITE_ONCE(global_eacces, val != 0);
	} else if ((strcmp(cmd, "include_eperm") == 0 ||
		    strcmp(cmd, "include_enotdir") == 0) && arg) {
		/* Fixed three-error profile; older individual switches are obsolete. */
		if (kstrtol(arg, 10, &val))
			ret = -EINVAL;
		else if (val != 1)
			ret = -EOPNOTSUPP;
	} else if (strcmp(cmd, "uid_mode") == 0 && arg) {
		if (kstrtol(arg, 10, &val) || val < 0 || val > 2) {
			ret = -EINVAL;
			goto out_free;
		}
		WRITE_ONCE(uid_mode, (int)val);
	} else if (strcmp(cmd, "uid_range") == 0 && arg) {
		unsigned int lo = 0, hi = 0;

		if (sscanf(arg, "%u %u", &lo, &hi) != 2 || (hi && hi < lo)) {
			ret = -EINVAL;
			goto out_free;
		}
		WRITE_ONCE(min_uid, lo);
		WRITE_ONCE(max_uid, hi);
	} else if (strcmp(cmd, "add") == 0 && arg) {
		if (!custom_paths_ready()) {
			ret = -EOPNOTSUPP;
			goto out_free;
		}
		mutex_lock(&cfg_mutex);
		ret = add_hide_rule_locked(arg);
		mutex_unlock(&cfg_mutex);
		if (ret == -EEXIST)
			ret = 0;
	} else if (strcmp(cmd, "del") == 0 && arg) {
		mutex_lock(&cfg_mutex);
		ret = del_hide_rule_locked(arg);
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "clear") == 0) {
		mutex_lock(&cfg_mutex);
		clear_hide_rules_locked();
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt") == 0 && arg) {
		if (kstrtouint(arg, 10, &uid_val)) {
			ret = -EINVAL;
			goto out_free;
		}
		mutex_lock(&cfg_mutex);
		ret = add_exempt_uid_locked(uid_val);
		mutex_unlock(&cfg_mutex);
		if (ret == -EEXIST)
			ret = 0;
	} else if (strcmp(cmd, "unexempt") == 0 && arg) {
		if (kstrtouint(arg, 10, &uid_val)) {
			ret = -EINVAL;
			goto out_free;
		}
		mutex_lock(&cfg_mutex);
		ret = del_exempt_uid_locked(uid_val);
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "clear_exempt") == 0) {
		mutex_lock(&cfg_mutex);
		clear_exempt_uids_locked();
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt_begin") == 0) {
		mutex_lock(&cfg_mutex);
		exempt_begin_locked();
		stage_invalid = false;
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt_add_csv") == 0 && arg) {
		mutex_lock(&cfg_mutex);
		ret = exempt_stage_csv_locked(arg);
		if (ret)
			stage_invalid = true;
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt_commit") == 0) {
		mutex_lock(&cfg_mutex);
		if (stage_invalid || (arg && (kstrtouint(arg, 10, &uid_val) ||
		    uid_val != exempt_staging.count)))
			ret = -EINVAL;
		else
			publish_exempt_staging_locked();
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "reset_stats") == 0) {
		atomic64_set(&stat_eacces_rewritten, 0);
		atomic64_set(&stat_eperm_rewritten, 0);
		atomic64_set(&stat_enotdir_rewritten, 0);
		atomic64_set(&stat_getname_masked, 0);
		atomic64_set(&stat_fd_scope_skipped, 0);
	} else {
		ret = -EINVAL;
	}

out_free:
	kfree(kbuf);
	return ret < 0 ? ret : count;
}

static const struct proc_ops path_shield_proc_ops = {
	.proc_open    = path_shield_proc_open,
	.proc_read    = seq_read,
	.proc_write   = path_shield_proc_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static void unregister_probes(void)
{
	int i;

	smp_store_release(&probe_init_done, false);
	if (READ_ONCE(custom_path_registered)) {
		unregister_kretprobe(&custom_path_probe);
		WRITE_ONCE(custom_path_registered, false);
	}
	for (i = ARRAY_SIZE(probes) - 1; i >= 0; i--) {
		if (probes[i].registered) {
			unregister_kretprobe(&probes[i].rp);
			WRITE_ONCE(probes[i].registered, false);
		}
	}
}

static int __init path_shield_init(void)
{
	unsigned int expected = 0, active = 0;
	int i, j, ret;

	BUILD_BUG_ON(MAX_PATH_CHECK > KRETPROBE_MAX_DATA_SIZE);
	BUILD_BUG_ON(sizeof(struct fd_probe_data) > KRETPROBE_MAX_DATA_SIZE);
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		struct managed_probe *mp = &probes[i];

		if (!probe_applicable(mp))
			continue;
		expected++;
		mp->rp.kp.symbol_name = mp->sym;
		mp->rp.maxactive = mp->high_freq ? KRETPROBE_MAXACT_HI : KRETPROBE_MAXACT_LO;
		if (probe_scoped(mp)) {
			mp->rp.data_size = sizeof(struct fd_probe_data);
			mp->rp.entry_handler = scoped_entry;
			mp->rp.handler = scoped_return;
		} else {
			mp->rp.data_size = 0;
			mp->rp.entry_handler = direct_entry;
			mp->rp.handler = direct_return;
		}
		ret = register_kretprobe(&mp->rp);
		/* Do not count aliases to the same entry address twice. */
		if (!ret) {
			for (j = 0; j < i; j++) {
				if (probes[j].registered &&
				    probes[j].rp.kp.addr == mp->rp.kp.addr) {
					unregister_kretprobe(&mp->rp);
					ret = -EADDRINUSE;
					break;
				}
			}
		}
		WRITE_ONCE(mp->reg_error, ret);
		WRITE_ONCE(mp->registered, ret == 0);
		smp_store_release(&mp->attempted, true);
		if (ret)
			pr_warn(MODULE_TAG ": register %s failed: %d\n", mp->sym, ret);
		else
			active++;
	}
	if (!active) {
		pr_err(MODULE_TAG ": no applicable probes registered\n");
		unregister_probes();
		return -ENODEV;
	}
	/* Rule support is optional. A failed getname probe must not disable the
	 * original errno profile when no custom rules are requested. */
	custom_path_probe.kp.symbol_name = "getname_flags";
	custom_path_probe.maxactive = KRETPROBE_MAXACT_LO;
	custom_path_probe.data_size = MAX_PATH_CHECK;
	custom_path_probe.entry_handler = getname_entry_handler;
	custom_path_probe.handler = getname_ret_handler;
	ret = register_kretprobe(&custom_path_probe);
	WRITE_ONCE(custom_path_reg_error, ret);
	WRITE_ONCE(custom_path_registered, ret == 0);
	if (ret)
		pr_warn(MODULE_TAG ": optional getname_flags registration failed: %d\n", ret);

	proc_entry = proc_create(PROC_ENTRY_NAME, 0600, NULL, &path_shield_proc_ops);
	if (!proc_entry) {
		unregister_probes();
		return -ENOMEM;
	}
	WRITE_ONCE(registration_complete, active == expected);
	if (active != expected)
		WRITE_ONCE(enabled, false);
	smp_store_release(&probe_init_done, true);
	if (active != expected)
		pr_warn(MODULE_TAG ": DEGRADED: %u/%u probes registered; disabled; inspect /proc/%s\n",
			active, expected, PROC_ENTRY_NAME);
	pr_info(MODULE_TAG ": v4.0.3 loaded: %u/%u applicable errno gates, custom path provider=%d\n",
		active, expected, READ_ONCE(custom_path_registered));
	return 0;
}

static void __exit path_shield_exit(void)
{
	WRITE_ONCE(enabled, false);
	smp_store_release(&probe_init_done, false);
	if (proc_entry) {
		proc_remove(proc_entry);
		proc_entry = NULL;
	}
	unregister_probes();
	mutex_lock(&cfg_mutex);
	clear_hide_rules_locked();
	clear_exempt_uids_locked();
	mutex_unlock(&cfg_mutex);
	synchronize_rcu();
	pr_info(MODULE_TAG ": v4.0.3 unloaded\n");
}

module_init(path_shield_init);
module_exit(path_shield_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Android GKI Privacy Lab");
MODULE_DESCRIPTION("Android GKI 6.6 filesystem errno normalization and optional custom paths");
MODULE_VERSION("4.0.3");
