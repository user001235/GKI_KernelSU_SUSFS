// SPDX-License-Identifier: GPL-2.0
/*
 * path_shield.c (v3.5.3 - VFS/LSM 统一总闸门 + ENOTDIR->ENOENT + O(1) AppID 位图版)
 * Target: Android GKI 6.6 (arm64, Clang/LLVM, kCFI, 无受保护符号依赖)
 *
 * 设计理念：
 * 1. 17 个 VFS/LSM 文件系统权限总闸门：统一将命中 UID 范围进程的 -EACCES（可选 -EPERM）
 *    改写为 -ENOENT，覆盖全部文件系统操作且不误伤网络/内存/Binder。
 * 2. 31 个核心路径系统调用 ENOTDIR 闸门（默认开启，可在 rules.conf 通过 include_enotdir 开关）：
 *    当 App 往目标路径后拼 "/x" 触发 -ENOTDIR 时，统一改写为 -ENOENT，堵死“文件/目录类型反推”。
 * 3. 可选 getname_flags 前置隐藏：仅在配置了自定义 add 前缀时启用；不撤销已打开的文件描述符。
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
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/rculist.h>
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
#define APPID_BITMAP_BITS   (AID_APP_END - AID_APP_START + 1U) /* 10000 bits = 1250 bytes */
#define PROC_WRITE_MAX_LEN  (PATH_MAX + 64)
#define KRETPROBE_MAXACT_HI 512
#define KRETPROBE_MAXACT_LO 128

/* ---------------- 模块启动参数 ---------------- */

static bool enabled = true;
module_param(enabled, bool, 0644);
MODULE_PARM_DESC(enabled, "Master switch (1=enabled, 0=disabled)");

static bool global_eacces = true;
module_param(global_eacces, bool, 0644);
MODULE_PARM_DESC(global_eacces, "Convert all VFS/LSM -EACCES to -ENOENT for target UIDs");

static bool include_eperm = false;
module_param(include_eperm, bool, 0644);
MODULE_PARM_DESC(include_eperm, "Also convert VFS/LSM -EPERM to -ENOENT (default: 0)");

static bool include_enotdir = true;
module_param(include_enotdir, bool, 0644);
MODULE_PARM_DESC(include_enotdir, "Also convert path syscall -ENOTDIR to -ENOENT (default: 1)");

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

/* ---------------- 统计计数器 ---------------- */

static atomic64_t stat_eacces_rewritten  = ATOMIC64_INIT(0);
static atomic64_t stat_enotdir_rewritten = ATOMIC64_INIT(0);
static atomic64_t stat_getname_masked    = ATOMIC64_INIT(0);

/* ---------------- RCU 保护的规则表（自定义强制隐藏前缀 / 豁免 UID） ---------------- */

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

static int hide_count = 0;

static bool stage_invalid;

/* ---------------- 路径规范化（仅用于可选自定义前缀隐藏，无堆分配） ---------------- */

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
	if (uid == 0)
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

/* ---------------- arm64 返回值寄存器读写 ---------------- */

static __always_inline long get_arm64_ret(struct pt_regs *regs)
{
#if defined(CONFIG_ARM64)
	return (long)regs->regs[0];
#else
	return (long)regs_return_value(regs);
#endif
}

static __always_inline void set_arm64_ret(struct pt_regs *regs, long val)
{
#if defined(CONFIG_ARM64)
	regs->regs[0] = (u64)val;
#else
	regs_set_return_value(regs, (unsigned long)val);
#endif
}

/* ---------------- 1. VFS / LSM 权限总闸门回调（EACCES / 可选 EPERM -> ENOENT） ---------------- */

static int vfs_gate_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (!READ_ONCE(global_eacces) || !is_target_process())
		return 1;
	return 0;
}

static int vfs_gate_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	/* arm64 上 VFS/LSM 函数返回 32 位 int (w0)，必须截断为 32 位有符号 int 比较 */
	int ret = (int)get_arm64_ret(regs);

	if (ret == -EACCES || (ret == -EPERM && READ_ONCE(include_eperm))) {
		set_arm64_ret(regs, -ENOENT);
		atomic64_inc(&stat_eacces_rewritten);
	}
	return 0;
}

/* ---------------- 2. 核心路径系统调用回调（ENOTDIR -> ENOENT） ---------------- */

static int enotdir_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (!READ_ONCE(include_enotdir) || !is_target_process())
		return 1;
	return 0;
}

static int enotdir_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	long ret = get_arm64_ret(regs);

	if (ret == -ENOTDIR) {
		set_arm64_ret(regs, -ENOENT);
		atomic64_inc(&stat_enotdir_rewritten);
	}
	return 0;
}

/* ---------------- 3. 可选：getname_flags 自定义路径前缀强制隐藏 ---------------- */

static int getname_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (smp_load_acquire(&hide_count) <= 0 || !is_target_process())
		return 1;
	return 0;
}

static int getname_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct filename *fname = (struct filename *)get_arm64_ret(regs);
	/* getname_flags accepts at most PATH_MAX bytes including NUL. */
	char *norm_buf = (char *)ri->data;
	size_t len;

	if (IS_ERR_OR_NULL(fname) || !fname->name || fname->name[0] != '/')
		return 0;

	len = normalize_path_inplace(fname->name, norm_buf, MAX_PATH_CHECK);
	if (match_hide_prefix_rcu(norm_buf, len)) {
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

/* ---------------- 探针表 ---------------- */

enum probe_kind {
	PROBE_VFS_EACCES = 0,
	PROBE_SYS_ENOTDIR,
	PROBE_VFS_GETNAME,
};

struct managed_probe {
	const char *sym;
	enum probe_kind kind;
	bool required;
	bool high_freq;
	bool registered;
	bool attempted;
	int reg_error;
	struct kretprobe rp;
};

static bool probe_init_done;

static struct managed_probe probes[] = {
	/* 1. 核心 VFS/LSM 文件系统权限总闸门（EACCES -> ENOENT） */
	{ .sym = "inode_permission",           .kind = PROBE_VFS_EACCES, .required = true, .high_freq = true },
	{ .sym = "security_inode_getattr",     .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_file_open",         .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_readlink",    .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_follow_link", .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_getxattr",    .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_listxattr",   .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_sb_statfs",         .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_setattr",     .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_setxattr",    .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_removexattr", .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_unlink",      .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_rmdir",       .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_rename",      .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_link",        .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_mkdir",       .kind = PROBE_VFS_EACCES  },
	{ .sym = "security_inode_symlink",     .kind = PROBE_VFS_EACCES  },

	/* 2. 全量 31 个 arm64 路径系统调用 ENOTDIR 闸门（ENOTDIR -> ENOENT，不被 ThinLTO 内联） */
	{ .sym = "__arm64_sys_openat",            .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_openat2",           .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_newfstatat",        .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_statx",             .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_faccessat",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_faccessat2",        .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_readlinkat",        .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_chdir",             .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_statfs",            .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_inotify_add_watch", .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_truncate",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_mkdirat",           .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_unlinkat",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_renameat2",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_linkat",            .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_symlinkat",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_fchmodat",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_fchmodat2",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_fchownat",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_utimensat",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_mknodat",           .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_execve",            .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_execveat",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_getxattr",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_lgetxattr",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_listxattr",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_llistxattr",        .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_setxattr",          .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_lsetxattr",         .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_removexattr",       .kind = PROBE_SYS_ENOTDIR },
	{ .sym = "__arm64_sys_lremovexattr",      .kind = PROBE_SYS_ENOTDIR },

	/* 3. 可选：自定义前缀强制隐藏（仅用户传入的绝对路径字符串） */
	{ .sym = "getname_flags",              .kind = PROBE_VFS_GETNAME },
};

/* A configuration write must not report success for a feature with no
 * registered provider. Keep partial groups usable and report their state. */
static bool probe_kind_active(enum probe_kind kind)
{
	int i;

	if (!smp_load_acquire(&probe_init_done))
		return false;

	for (i = 0; i < ARRAY_SIZE(probes); i++)
		if (probes[i].kind == kind && READ_ONCE(probes[i].registered))
			return true;
	return false;
}

/* ---------------- 规则管理辅助函数 ---------------- */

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

/* ---------------- /proc/path_shield 控制接口 ---------------- */

static struct proc_dir_entry *proc_entry = NULL;

static int path_shield_proc_show(struct seq_file *m, void *v)
{
	struct path_rule *r;
	struct exempt_bitmap *bm;
	unsigned long bit;
	u32 shown = 0, total_ex = 0;
	int i;

	seq_puts(m, "=== path_shield LKM v3.5.3 (VFS/LSM + ENOTDIR + AppID Bitmap) ===\n");
	seq_printf(m, "compat_enabled:  %d\n", IS_ENABLED(CONFIG_COMPAT));
	seq_printf(m, "rule_limit:      %u (max_path=%u)\n", MAX_RULES_COUNT, MAX_PATH_CHECK - 1);
	seq_printf(m, "sdk_sandbox_inherit: %d\n", READ_ONCE(inherit_sdk_sandbox));
	seq_printf(m, "enabled:         %d\n", READ_ONCE(enabled) ? 1 : 0);
	seq_printf(m, "global_eacces:   %d\n", READ_ONCE(global_eacces) ? 1 : 0);
	seq_printf(m, "include_eperm:   %d\n", READ_ONCE(include_eperm) ? 1 : 0);
	seq_printf(m, "include_enotdir: %d\n", READ_ONCE(include_enotdir) ? 1 : 0);
	seq_printf(m, "uid_mode:        %d (0=apps>=10000, 1=range, 2=non-root)\n",
		   READ_ONCE(uid_mode));
	seq_printf(m, "uid_range:       %u..%u (0=unlimited)\n",
		   READ_ONCE(min_uid), READ_ONCE(max_uid));
	{
		int act = 0;
		int vfs_total = 0, vfs_active = 0;
		int syscall_total = 0, syscall_active = 0;
		int path_total = 0, path_active = 0;
		long long missed_sum = 0;
		unsigned long long missed_entry = 0;
		bool ready = smp_load_acquire(&probe_init_done);

		for (i = 0; i < ARRAY_SIZE(probes); i++) {
			bool registered = READ_ONCE(probes[i].registered);

			switch (probes[i].kind) {
			case PROBE_VFS_EACCES:
				vfs_total++;
				vfs_active += registered;
				break;
			case PROBE_SYS_ENOTDIR:
				syscall_total++;
				syscall_active += registered;
				break;
			case PROBE_VFS_GETNAME:
				path_total++;
				path_active += registered;
				break;
			}
			if (registered) {
				act++;
				missed_sum += READ_ONCE(probes[i].rp.nmissed);
				missed_entry += READ_ONCE(probes[i].rp.kp.nmissed);
			}
		}
		seq_printf(m, "coverage:        %d/%zu active, total_nmissed=%lld\n",
			   act, ARRAY_SIZE(probes), missed_sum);
		seq_printf(m, "entry_nmissed:   %llu\n", missed_entry);
		seq_printf(m, "registration_state: %s\n",
			   !ready ? "PENDING" :
			   act == ARRAY_SIZE(probes) ? "COMPLETE" : "DEGRADED");
		seq_printf(m, "group_coverage:  vfs=%d/%d syscall=%d/%d getname=%d/%d\n",
			   vfs_active, vfs_total, syscall_active, syscall_total,
			   path_active, path_total);
		seq_printf(m, "security_path_config: %d\n",
			   IS_ENABLED(CONFIG_SECURITY_PATH));
	}
	seq_printf(m, "stats:           eacces->enoent=%lld, enotdir->enoent=%lld, getname_masked=%lld\n",
		   (long long)atomic64_read(&stat_eacces_rewritten),
		   (long long)atomic64_read(&stat_enotdir_rewritten),
		   (long long)atomic64_read(&stat_getname_masked));

	seq_puts(m, "\n[active_gates]\n");
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		bool attempted = smp_load_acquire(&probes[i].attempted);
		bool active = READ_ONCE(probes[i].registered);

		seq_printf(m, "  %-28s : %s (nmissed=%d) entry_nmissed=%lu required=%d errno=%d\n",
			   probes[i].sym, !attempted ? "PENDING" : active ? "ACTIVE" : "SKIPPED",
			   active ? READ_ONCE(probes[i].rp.nmissed) : 0,
			   active ? READ_ONCE(probes[i].rp.kp.nmissed) : 0UL,
			   probes[i].required, attempted ? READ_ONCE(probes[i].reg_error) : -EINPROGRESS);
	}

	seq_printf(m, "\n[hide_prefixes (%d)]\n", READ_ONCE(hide_count));
	rcu_read_lock();
	list_for_each_entry_rcu(r, &hide_list, list)
		seq_printf(m, "  %s\n", r->prefix);
	rcu_read_unlock();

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
		    "  enable <0|1>          global_eacces <0|1>   include_eperm <0|1>\n"
		    "  include_enotdir <0|1> uid_mode <0|1|2>      uid_range <min> <max>\n"
		    "  add </path/prefix>    del </path/prefix>    clear\n"
		    "  exempt <uid>          unexempt <uid>        clear_exempt\n"
		    "  exempt_begin          exempt_add_csv <csv>  exempt_commit\n"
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
		WRITE_ONCE(enabled, val != 0);
	} else if (strcmp(cmd, "global_eacces") == 0 && arg) {
		if (kstrtol(arg, 10, &val)) {
			ret = -EINVAL;
			goto out_free;
		}
		WRITE_ONCE(global_eacces, val != 0);
	} else if (strcmp(cmd, "include_eperm") == 0 && arg) {
		if (kstrtol(arg, 10, &val)) {
			ret = -EINVAL;
			goto out_free;
		}
		WRITE_ONCE(include_eperm, val != 0);
	} else if (strcmp(cmd, "include_enotdir") == 0 && arg) {
		if (kstrtol(arg, 10, &val)) {
			ret = -EINVAL;
			goto out_free;
		}
		WRITE_ONCE(include_enotdir, val != 0);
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
		if (!probe_kind_active(PROBE_VFS_GETNAME)) {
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
		atomic64_set(&stat_enotdir_rewritten, 0);
		atomic64_set(&stat_getname_masked, 0);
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

/* ---------------- 模块初始化与安全卸载 ---------------- */

static int __init path_shield_init(void)
{
	int i, ret, active_cnt = 0;

	proc_entry = proc_create(PROC_ENTRY_NAME, 0600, NULL, &path_shield_proc_ops);
	if (!proc_entry) {
		pr_err(MODULE_TAG ": failed to create /proc/%s\n", PROC_ENTRY_NAME);
		return -ENOMEM;
	}

	BUILD_BUG_ON(MAX_PATH_CHECK > KRETPROBE_MAX_DATA_SIZE);
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		/* register_kretprobe resolves the symbol and reports any failure. */
		memset(&probes[i].rp, 0, sizeof(probes[i].rp));
		probes[i].rp.kp.symbol_name = probes[i].sym;
		probes[i].rp.maxactive = probes[i].high_freq ? KRETPROBE_MAXACT_HI : KRETPROBE_MAXACT_LO;
		probes[i].rp.data_size = 0;

		switch (probes[i].kind) {
		case PROBE_VFS_EACCES:
			probes[i].rp.entry_handler = vfs_gate_entry_handler;
			probes[i].rp.handler = vfs_gate_ret_handler;
			break;
		case PROBE_SYS_ENOTDIR:
			probes[i].rp.entry_handler = enotdir_entry_handler;
			probes[i].rp.handler = enotdir_ret_handler;
			break;
		case PROBE_VFS_GETNAME:
			/* Per-instance scratch, not 4K on the kernel stack. */
			probes[i].rp.data_size = MAX_PATH_CHECK;
			probes[i].rp.entry_handler = getname_entry_handler;
			probes[i].rp.handler = getname_ret_handler;
			break;
		}

		ret = register_kretprobe(&probes[i].rp);
		WRITE_ONCE(probes[i].reg_error, ret);
		if (ret < 0) {
			WRITE_ONCE(probes[i].registered, false);
			smp_store_release(&probes[i].attempted, true);
			if (probes[i].required) {
				pr_err(MODULE_TAG ": required kretprobe(%s) failed: %d, aborting\n",
				       probes[i].sym, ret);
				goto err_unwind;
			}
			pr_warn(MODULE_TAG ": register_kretprobe(%s) failed: %d (skipped)\n",
				probes[i].sym, ret);
		} else {
			WRITE_ONCE(probes[i].registered, true);
			smp_store_release(&probes[i].attempted, true);
			active_cnt++;
		}
	}

	if (active_cnt == 0) {
		pr_err(MODULE_TAG ": no kretprobes could be registered, aborting load\n");
		goto err_unwind;
	}

	smp_store_release(&probe_init_done, true);
	if (active_cnt != ARRAY_SIZE(probes))
		pr_warn(MODULE_TAG ": probe coverage degraded: %d/%zu registered; see /proc/%s\n",
			active_cnt, ARRAY_SIZE(probes), PROC_ENTRY_NAME);

	pr_info(MODULE_TAG ": v3.5.3 loaded (%d/%zu gates active, enabled=%d, eacces=%d, enotdir=%d, uid_mode=%d)\n",
		active_cnt, ARRAY_SIZE(probes),
		enabled ? 1 : 0, global_eacces ? 1 : 0, include_enotdir ? 1 : 0, uid_mode);
	return 0;

err_unwind:
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		if (probes[i].registered) {
			unregister_kretprobe(&probes[i].rp);
			WRITE_ONCE(probes[i].registered, false);
		}
	}
	if (proc_entry) {
		proc_remove(proc_entry);
		proc_entry = NULL;
	}
	mutex_lock(&cfg_mutex);
	clear_hide_rules_locked();
	mutex_unlock(&cfg_mutex);
	return -ENODEV;
}

static void __exit path_shield_exit(void)
{
	int i;

	if (proc_entry) {
		proc_remove(proc_entry);
		proc_entry = NULL;
	}

	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		if (probes[i].registered) {
			unregister_kretprobe(&probes[i].rp);
			WRITE_ONCE(probes[i].registered, false);
		}
	}

	mutex_lock(&cfg_mutex);
	clear_hide_rules_locked();
	clear_exempt_uids_locked();
	mutex_unlock(&cfg_mutex);

	synchronize_rcu();

	pr_info(MODULE_TAG ": v3.5.3 unloaded cleanly\n");
}

module_init(path_shield_init);
module_exit(path_shield_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Android GKI Privacy Lab");
MODULE_DESCRIPTION("Android GKI 6.6 arm64 Unified VFS/LSM EACCES & ENOTDIR Shield LKM v3.5 AppID Bitmap");
MODULE_VERSION("3.5.3");
