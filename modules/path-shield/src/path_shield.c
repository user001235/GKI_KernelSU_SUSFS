// SPDX-License-Identifier: GPL-2.0
/*
 * path_shield.c (v3.1.0 Final - VFS/LSM 统一总闸门纯净版)
 * Target: Android GKI 6.6 (arm64, Clang/LLVM, kCFI, 无受保护符号依赖)
 *
 * 设计理念：
 * 直接在 Linux VFS/LSM 全部文件系统权限判定总闸门出口拦截，
 * 将命中 UID 过滤范围的进程收到的 -EACCES（可选含 -EPERM）统一改写为 -ENOENT：
 *   - 核心 VFS 总闸门：inode_permission (EXPORT_SYMBOL，覆盖所有目录遍历与访问的 DAC+SELinux)
 *   - 读/查属性 LSM 闸门：security_inode_getattr / security_file_open / security_inode_readlink /
 *     security_inode_follow_link / security_inode_getxattr / security_inode_listxattr / security_sb_statfs
 *   - 写/改属性 LSM 闸门：security_inode_setattr / security_inode_setxattr / security_inode_removexattr /
 *     security_inode_unlink / security_inode_rmdir / security_inode_rename / security_inode_link /
 *     security_inode_mkdir / security_inode_symlink
 *   - 可选自定义前缀强制隐藏：getname_flags（仅在配置 add 前缀时启用，零 fd 泄露）
 *
 * 审计加固要点：
 * 1. arm64 32 位返回值截断：上述 VFS/LSM 函数均返回 32 位 int (w0)，在 x0 中负数高位可能被零扩展，
 *    必须转为 32 位有符号 int 再与 -EACCES 比较。
 * 2. 零 GKI 受保护符号：使用内联宏 __kuid_val() 替代 from_kuid_munged / init_user_ns，无需签名即可加载。
 * 3. 100% 仅作用于文件系统，不拦截 socket/mmap/Binder 等非文件系统调用；永远放行 root 与内核线程。
 * 4. 安全卸载：先摘除 /proc 节点与全部探针，再经 synchronize_rcu() 释放内存，无竞态 Panic。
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

#define MODULE_TAG          "path_shield"
#define PROC_ENTRY_NAME     "path_shield"
#define MAX_PATH_CHECK      256
#define MAX_RULES_COUNT     128
#define MAX_EXEMPT_UIDS     128
#define KRETPROBE_MAXACT    256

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

static atomic64_t stat_eacces_rewritten = ATOMIC64_INIT(0);
static atomic64_t stat_getname_masked   = ATOMIC64_INIT(0);

/* ---------------- RCU 保护的规则表（自定义强制隐藏前缀 / 豁免 UID） ---------------- */

struct path_rule {
	struct list_head list;
	struct rcu_head rcu;
	size_t len;
	char prefix[MAX_PATH_CHECK];
};

struct uid_exempt_node {
	struct list_head list;
	struct rcu_head rcu;
	u32 uid;
};

static LIST_HEAD(hide_list);
static LIST_HEAD(exempt_uid_list);
static DEFINE_MUTEX(cfg_mutex);

static int hide_count   = 0;
static int exempt_count = 0;

/* ---------------- 动态符号探测（register_kprobe 技巧） ---------------- */

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
static kallsyms_lookup_name_t ksym_lookup = NULL;

static int resolve_kallsyms_lookup_name(void)
{
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
	};
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0)
		return ret;

	ksym_lookup = (kallsyms_lookup_name_t)kp.addr;
	unregister_kprobe(&kp);
	return ksym_lookup ? 0 : -ENOENT;
}

static bool symbol_exists(const char *name)
{
	if (!ksym_lookup)
		return true;
	return ksym_lookup(name) != 0;
}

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

	while (di > 1 && dst[di - 1] == '/')
		di--;

	dst[di] = '\0';
	return di;
}

/* ---------------- UID 过滤与豁免判断 ---------------- */

static bool is_uid_exempt_rcu(u32 uid)
{
	struct uid_exempt_node *node;
	bool found = false;

	if (READ_ONCE(exempt_count) <= 0)
		return false;

	rcu_read_lock();
	list_for_each_entry_rcu(node, &exempt_uid_list, list) {
		if (node->uid == uid) {
			found = true;
			break;
		}
	}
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

	if (unlikely(is_uid_exempt_rcu(uid)))
		return false;

	switch (READ_ONCE(uid_mode)) {
	case 0:
		app_id = uid % 100000;
		return app_id >= 10000;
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
		return (uid % 100000) >= 10000;
	}
}

static bool match_hide_prefix_rcu(const char *norm_path)
{
	struct path_rule *r;
	bool matched = false;

	if (!norm_path || norm_path[0] == '\0')
		return false;

	rcu_read_lock();
	list_for_each_entry_rcu(r, &hide_list, list) {
		if (strncmp(norm_path, r->prefix, r->len) == 0) {
			char next = norm_path[r->len];

			if (next == '\0' || next == '/') {
				matched = true;
				break;
			}
		}
	}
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

/* ---------------- VFS / LSM 权限总闸门统一回调 ---------------- */

static int vfs_gate_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	/* 非目标进程或已关闭全局转换时直接跳过 return handler，几乎零开销 */
	if (!READ_ONCE(global_eacces) || !is_target_process())
		return 1;
	return 0;
}

static int vfs_gate_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	/*
	 * arm64 调用约定：所有 VFS/LSM 权限函数均返回 32 位 int (w0)，
	 * 负数 -EACCES (-13) 在 x0 中高位可能为零扩展 (0x00000000fffffff3)，
	 * 必须先转为 32 位有符号 int 再比较。
	 */
	int ret = (int)get_arm64_ret(regs);

	if (ret == -EACCES || (READ_ONCE(include_eperm) && ret == -EPERM)) {
		set_arm64_ret(regs, -ENOENT);
		atomic64_inc(&stat_eacces_rewritten);
	}
	return 0;
}

/* ---------------- 可选：getname_flags 自定义路径前缀强制隐藏 ---------------- */

static int getname_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (READ_ONCE(hide_count) <= 0 || !is_target_process())
		return 1;
	return 0;
}

static int getname_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct filename *fname = (struct filename *)get_arm64_ret(regs);
	char norm_buf[MAX_PATH_CHECK];

	if (IS_ERR_OR_NULL(fname) || !fname->name)
		return 0;

	normalize_path_inplace(fname->name, norm_buf, sizeof(norm_buf));
	if (match_hide_prefix_rcu(norm_buf)) {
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

/* ---------------- VFS / LSM 全覆盖探针表（100% 仅文件系统，零非文件误伤） ---------------- */

struct managed_probe {
	const char *sym;
	bool is_getname;
	bool registered;
	struct kretprobe rp;
};

static struct managed_probe probes[] = {
	/* 1. 核心 VFS 权限总入口 */
	{ .sym = "inode_permission",           .is_getname = false },

	/* 2. 读/查属性/遍历符号链接 LSM 闸门 */
	{ .sym = "security_inode_getattr",     .is_getname = false },
	{ .sym = "security_file_open",         .is_getname = false },
	{ .sym = "security_inode_readlink",    .is_getname = false },
	{ .sym = "security_inode_follow_link", .is_getname = false },
	{ .sym = "security_inode_getxattr",    .is_getname = false },
	{ .sym = "security_inode_listxattr",   .is_getname = false },
	{ .sym = "security_sb_statfs",         .is_getname = false },

	/* 3. 写/删/改属性探测 LSM 闸门（堵死 rename/unlink/mkdir/setattr/xattr 探测） */
	{ .sym = "security_inode_setattr",     .is_getname = false },
	{ .sym = "security_inode_setxattr",    .is_getname = false },
	{ .sym = "security_inode_removexattr", .is_getname = false },
	{ .sym = "security_inode_unlink",      .is_getname = false },
	{ .sym = "security_inode_rmdir",       .is_getname = false },
	{ .sym = "security_inode_rename",      .is_getname = false },
	{ .sym = "security_inode_link",        .is_getname = false },
	{ .sym = "security_inode_mkdir",       .is_getname = false },
	{ .sym = "security_inode_symlink",     .is_getname = false },

	/* 4. 可选：自定义前缀强制隐藏（零 fd 泄露） */
	{ .sym = "getname_flags",              .is_getname = true  },
};

/* ---------------- 规则管理辅助函数 ---------------- */

static int add_hide_rule_locked(const char *raw_prefix)
{
	struct path_rule *r, *new_rule;
	char norm[MAX_PATH_CHECK];
	size_t len;

	if (!raw_prefix || raw_prefix[0] != '/')
		return -EINVAL;

	len = normalize_path_inplace(raw_prefix, norm, sizeof(norm));
	if (len == 0 || len >= MAX_PATH_CHECK)
		return -ENAMETOOLONG;
	if (len == 1 && norm[0] == '/')
		return -EINVAL;

	if (hide_count >= MAX_RULES_COUNT)
		return -ENOSPC;

	list_for_each_entry(r, &hide_list, list) {
		if (r->len == len && strncmp(r->prefix, norm, len) == 0)
			return -EEXIST;
	}

	new_rule = kzalloc(sizeof(*new_rule), GFP_KERNEL);
	if (!new_rule)
		return -ENOMEM;

	memcpy(new_rule->prefix, norm, len + 1);
	new_rule->len = len;
	list_add_tail_rcu(&new_rule->list, &hide_list);
	WRITE_ONCE(hide_count, hide_count + 1);
	return 0;
}

static int del_hide_rule_locked(const char *raw_prefix)
{
	struct path_rule *r;
	char norm[MAX_PATH_CHECK];
	size_t len;

	if (!raw_prefix)
		return -EINVAL;

	len = normalize_path_inplace(raw_prefix, norm, sizeof(norm));
	list_for_each_entry(r, &hide_list, list) {
		if (r->len == len && strncmp(r->prefix, norm, len) == 0) {
			list_del_rcu(&r->list);
			WRITE_ONCE(hide_count, hide_count - 1);
			kfree_rcu(r, rcu);
			return 0;
		}
	}
	return -ENOENT;
}

static void clear_hide_rules_locked(void)
{
	struct path_rule *r, *tmp;

	list_for_each_entry_safe(r, tmp, &hide_list, list) {
		list_del_rcu(&r->list);
		kfree_rcu(r, rcu);
	}
	WRITE_ONCE(hide_count, 0);
}

static int add_exempt_uid_locked(u32 uid)
{
	struct uid_exempt_node *node, *new_node;

	if (exempt_count >= MAX_EXEMPT_UIDS)
		return -ENOSPC;

	list_for_each_entry(node, &exempt_uid_list, list) {
		if (node->uid == uid)
			return -EEXIST;
	}

	new_node = kzalloc(sizeof(*new_node), GFP_KERNEL);
	if (!new_node)
		return -ENOMEM;

	new_node->uid = uid;
	list_add_tail_rcu(&new_node->list, &exempt_uid_list);
	WRITE_ONCE(exempt_count, exempt_count + 1);
	return 0;
}

static int del_exempt_uid_locked(u32 uid)
{
	struct uid_exempt_node *node;

	list_for_each_entry(node, &exempt_uid_list, list) {
		if (node->uid == uid) {
			list_del_rcu(&node->list);
			WRITE_ONCE(exempt_count, exempt_count - 1);
			kfree_rcu(node, rcu);
			return 0;
		}
	}
	return -ENOENT;
}

static void clear_exempt_uids_locked(void)
{
	struct uid_exempt_node *node, *tmp;

	list_for_each_entry_safe(node, tmp, &exempt_uid_list, list) {
		list_del_rcu(&node->list);
		kfree_rcu(node, rcu);
	}
	WRITE_ONCE(exempt_count, 0);
}

/* ---------------- /proc/path_shield 控制接口 ---------------- */

static struct proc_dir_entry *proc_entry = NULL;

static int path_shield_proc_show(struct seq_file *m, void *v)
{
	struct path_rule *r;
	struct uid_exempt_node *u;
	int i;

	seq_puts(m, "=== path_shield LKM v3.1.0 Final (VFS/LSM Unified Gate) ===\n");
	seq_printf(m, "enabled:        %d\n", READ_ONCE(enabled) ? 1 : 0);
	seq_printf(m, "global_eacces:  %d\n", READ_ONCE(global_eacces) ? 1 : 0);
	seq_printf(m, "include_eperm:  %d\n", READ_ONCE(include_eperm) ? 1 : 0);
	seq_printf(m, "uid_mode:       %d (0=apps>=10000, 1=range, 2=non-root)\n",
		   READ_ONCE(uid_mode));
	seq_printf(m, "uid_range:      %u..%u (0=unlimited)\n",
		   READ_ONCE(min_uid), READ_ONCE(max_uid));
	seq_printf(m, "stats:          eacces->enoent=%lld, getname_masked=%lld\n",
		   (long long)atomic64_read(&stat_eacces_rewritten),
		   (long long)atomic64_read(&stat_getname_masked));

	seq_puts(m, "\n[active_gates]\n");
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		seq_printf(m, "  %-28s : %s (nmissed=%d)\n",
			   probes[i].sym,
			   probes[i].registered ? "ACTIVE" : "SKIPPED",
			   probes[i].registered ? probes[i].rp.nmissed : 0);
	}

	seq_printf(m, "\n[hide_prefixes (%d)]\n", READ_ONCE(hide_count));
	rcu_read_lock();
	list_for_each_entry_rcu(r, &hide_list, list)
		seq_printf(m, "  %s\n", r->prefix);
	rcu_read_unlock();

	seq_printf(m, "\n[exempt_uids (%d)]\n", READ_ONCE(exempt_count));
	rcu_read_lock();
	list_for_each_entry_rcu(u, &exempt_uid_list, list)
		seq_printf(m, "  %u\n", u->uid);
	rcu_read_unlock();

	seq_puts(m, "\n[commands]\n"
		    "  enable <0|1>         global_eacces <0|1>   include_eperm <0|1>\n"
		    "  uid_mode <0|1|2>     uid_range <min> <max>\n"
		    "  add </path/prefix>   del </path/prefix>    clear\n"
		    "  exempt <uid>         unexempt <uid>        clear_exempt\n"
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
	char kbuf[MAX_PATH_CHECK + 32];
	char *cmd, *arg;
	size_t len;
	long val;
	unsigned int uid_val;
	int ret = 0;

	if (__kuid_val(current_euid()) != 0)
		return -EPERM;

	if (count == 0)
		return 0;

	len = min(count, sizeof(kbuf) - 1);
	if (copy_from_user(kbuf, ubuf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	cmd = strim(kbuf);
	if (cmd[0] == '\0' || cmd[0] == '#')
		return count;

	arg = strchr(cmd, ' ');
	if (arg) {
		*arg = '\0';
		arg = skip_spaces(arg + 1);
	}

	if (strcmp(cmd, "enable") == 0 && arg) {
		if (kstrtol(arg, 10, &val))
			return -EINVAL;
		WRITE_ONCE(enabled, val != 0);
	} else if (strcmp(cmd, "global_eacces") == 0 && arg) {
		if (kstrtol(arg, 10, &val))
			return -EINVAL;
		WRITE_ONCE(global_eacces, val != 0);
	} else if (strcmp(cmd, "include_eperm") == 0 && arg) {
		if (kstrtol(arg, 10, &val))
			return -EINVAL;
		WRITE_ONCE(include_eperm, val != 0);
	} else if (strcmp(cmd, "uid_mode") == 0 && arg) {
		if (kstrtol(arg, 10, &val) || val < 0 || val > 2)
			return -EINVAL;
		WRITE_ONCE(uid_mode, (int)val);
	} else if (strcmp(cmd, "uid_range") == 0 && arg) {
		unsigned int lo = 0, hi = 0;

		if (sscanf(arg, "%u %u", &lo, &hi) != 2)
			return -EINVAL;
		WRITE_ONCE(min_uid, lo);
		WRITE_ONCE(max_uid, hi);
	} else if (strcmp(cmd, "add") == 0 && arg) {
		mutex_lock(&cfg_mutex);
		ret = add_hide_rule_locked(arg);
		mutex_unlock(&cfg_mutex);
		if (ret < 0 && ret != -EEXIST)
			return ret;
	} else if (strcmp(cmd, "del") == 0 && arg) {
		mutex_lock(&cfg_mutex);
		ret = del_hide_rule_locked(arg);
		mutex_unlock(&cfg_mutex);
		if (ret < 0)
			return ret;
	} else if (strcmp(cmd, "clear") == 0) {
		mutex_lock(&cfg_mutex);
		clear_hide_rules_locked();
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt") == 0 && arg) {
		if (kstrtouint(arg, 10, &uid_val))
			return -EINVAL;
		mutex_lock(&cfg_mutex);
		ret = add_exempt_uid_locked(uid_val);
		mutex_unlock(&cfg_mutex);
		if (ret < 0 && ret != -EEXIST)
			return ret;
	} else if (strcmp(cmd, "unexempt") == 0 && arg) {
		if (kstrtouint(arg, 10, &uid_val))
			return -EINVAL;
		mutex_lock(&cfg_mutex);
		ret = del_exempt_uid_locked(uid_val);
		mutex_unlock(&cfg_mutex);
		if (ret < 0)
			return ret;
	} else if (strcmp(cmd, "clear_exempt") == 0) {
		mutex_lock(&cfg_mutex);
		clear_exempt_uids_locked();
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "reset_stats") == 0) {
		atomic64_set(&stat_eacces_rewritten, 0);
		atomic64_set(&stat_getname_masked, 0);
	} else {
		return -EINVAL;
	}

	return count;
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

	resolve_kallsyms_lookup_name();

	proc_entry = proc_create(PROC_ENTRY_NAME, 0600, NULL, &path_shield_proc_ops);
	if (!proc_entry) {
		pr_err(MODULE_TAG ": failed to create /proc/%s\n", PROC_ENTRY_NAME);
		return -ENOMEM;
	}

	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		if (!symbol_exists(probes[i].sym)) {
			pr_info(MODULE_TAG ": symbol %s not present (possibly LTO-inlined), skipping\n",
				probes[i].sym);
			continue;
		}

		memset(&probes[i].rp, 0, sizeof(probes[i].rp));
		probes[i].rp.kp.symbol_name = probes[i].sym;
		probes[i].rp.maxactive = KRETPROBE_MAXACT;
		probes[i].rp.data_size = 0;

		if (probes[i].is_getname) {
			probes[i].rp.entry_handler = getname_entry_handler;
			probes[i].rp.handler = getname_ret_handler;
		} else {
			probes[i].rp.entry_handler = vfs_gate_entry_handler;
			probes[i].rp.handler = vfs_gate_ret_handler;
		}

		ret = register_kretprobe(&probes[i].rp);
		if (ret < 0) {
			pr_warn(MODULE_TAG ": register_kretprobe(%s) failed: %d (skipped)\n",
				probes[i].sym, ret);
			probes[i].registered = false;
		} else {
			probes[i].registered = true;
			active_cnt++;
		}
	}

	if (active_cnt == 0) {
		pr_err(MODULE_TAG ": no kretprobes could be registered, aborting load\n");
		proc_remove(proc_entry);
		proc_entry = NULL;
		return -ENODEV;
	}

	pr_info(MODULE_TAG ": v3.1.0 loaded (%d/%zu gates active, global_eacces=%d, uid_mode=%d)\n",
		active_cnt, ARRAY_SIZE(probes), global_eacces ? 1 : 0, uid_mode);
	return 0;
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
			probes[i].registered = false;
		}
	}

	mutex_lock(&cfg_mutex);
	clear_hide_rules_locked();
	clear_exempt_uids_locked();
	mutex_unlock(&cfg_mutex);

	synchronize_rcu();

	pr_info(MODULE_TAG ": v3.1.0 unloaded cleanly\n");
}

module_init(path_shield_init);
module_exit(path_shield_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Android GKI Privacy Lab");
MODULE_DESCRIPTION("Android GKI 6.6 arm64 Unified VFS/LSM EACCES-to-ENOENT Shield LKM v3.1 Final");
MODULE_VERSION("3.1.0");
