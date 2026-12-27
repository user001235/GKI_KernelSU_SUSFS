// SPDX-License-Identifier: GPL-2.0
/*
 * Path Shield 4.0.6 - final filesystem syscall errno normalization.
 * Android GKI 6.6 arm64, with separate AArch32 syscall table coverage.
 *
 * No LSM decisions, path resolution, directory data, FD contents, credentials
 * or successful syscall results are changed. Only final -EACCES, -EPERM or
 * -ENOTDIR from the existing filesystem syscall scope become -ENOENT.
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
#include <linux/magic.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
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
#define AID_USER_OFFSET     100000U
#define AID_APP_START       10000U
#define AID_APP_END         19999U
#define APPID_BITMAP_BITS   (AID_APP_END - AID_APP_START + 1U)
#define PROC_WRITE_MAX_LEN  4096
#define KRETPROBE_MAXACT_HI 1024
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
module_param(min_uid, uint, 0444);
MODULE_PARM_DESC(min_uid, "Minimum UID when uid_mode=1");

static unsigned int max_uid = 0;
module_param(max_uid, uint, 0444);
MODULE_PARM_DESC(max_uid, "Maximum UID when uid_mode=1 (0=unlimited)");

static bool strict_compat = true;
module_param(strict_compat, bool, 0444);
MODULE_PARM_DESC(strict_compat, "Require all AArch32 compat probes for activation (load only, default: 1)");

static u64 uid_range_packed;

static inline void sync_uid_range_packed(u32 lo, u32 hi)
{
	WRITE_ONCE(uid_range_packed, ((u64)lo << 32) | (u64)hi);
}

static atomic64_t stat_eacces_rewritten = ATOMIC64_INIT(0);
static atomic64_t stat_eperm_rewritten = ATOMIC64_INIT(0);
static atomic64_t stat_enotdir_rewritten = ATOMIC64_INIT(0);

struct exempt_bitmap {
	DECLARE_BITMAP(bits, APPID_BITMAP_BITS);
	u32 count;
};

static struct exempt_bitmap exempt_tables[2];
static struct exempt_bitmap exempt_staging;
static struct exempt_bitmap __rcu *active_exempt = &exempt_tables[0];
static DEFINE_MUTEX(cfg_mutex);

static bool stage_invalid, stage_open;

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
		u64 packed = READ_ONCE(uid_range_packed);
		u32 lo = (u32)(packed >> 32);
		u32 hi = (u32)packed;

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
	bool aliased;
	bool attempted;
	int reg_error;
};

struct fd_snapshot {
	unsigned int fd;
	unsigned long file_cookie, inode_cookie;
	unsigned long ino;
	u32 gen;
};
struct fd_probe_data {
	struct fd_snapshot fds[2];
	unsigned int count;
};

static bool probe_init_done;
static bool registration_complete; /* all required entries available */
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

	/* Pin the file only during this snapshot. Never follow an unpinned
	 * dentry or inspect a mutable filename from the probe. */
	f = fget(fd);
	if (!f)
		return false;
	inode = file_inode(f);
	if (inode && (S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode))) {
		/* Include anonymous shmem and unlinked tmpfs files in the exclusion. */
		if (S_ISREG(inode->i_mode) && inode->i_sb &&
		    inode->i_sb->s_magic == TMPFS_MAGIC && !READ_ONCE(inode->i_nlink))
			goto put;
		out->fd = fd;
		out->file_cookie = (unsigned long)f;
		out->inode_cookie = (unsigned long)inode;
		out->ino = READ_ONCE(inode->i_ino);
		out->gen = READ_ONCE(inode->i_generation);
		ok = true;
	}
put:
	fput(f);
	return ok;
}

static bool same_fd(const struct fd_snapshot *saved)
{
	struct fd_snapshot now;

	return snapshot_fd(saved->fd, &now) &&
		now.file_cookie == saved->file_cookie &&
		now.inode_cookie == saved->inode_cookie &&
		now.ino == saved->ino &&
		now.gen == saved->gen;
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

static int commit_exempt_locked(const char *arg)
{
	u32 expected;

	if (!stage_open || stage_invalid ||
	    (arg && (kstrtouint(arg, 10, &expected) || expected != exempt_staging.count)))
		return -EINVAL;
	publish_exempt_staging_locked();
	exempt_begin_locked();
	stage_open = false;
	return 0;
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
	struct exempt_bitmap *bm;
	unsigned long bit;
	u32 shown = 0, total_ex = 0;
	u64 range = READ_ONCE(uid_range_packed);
	unsigned int group_total[PROBE_KIND_COUNT] = { 0 };
	unsigned int group_active[PROBE_KIND_COUNT] = { 0 };
	unsigned int abi_total[3] = { 0 }, abi_active[3] = { 0 };
	unsigned int act = 0, expected = 0;
	unsigned long long missed = 0, entry_missed = 0;
	bool ready = smp_load_acquire(&probe_init_done);
	int i;

	seq_puts(m, "=== path_shield LKM v4.0.6 ===\npolicy: errno_only\nerrno_mask: EACCES EPERM ENOTDIR\n");
	seq_printf(m, "compat_enabled:  %d\n", IS_ENABLED(CONFIG_COMPAT));
	seq_printf(m, "sdk_sandbox_inherit: %d\n", READ_ONCE(inherit_sdk_sandbox));
	seq_printf(m, "enabled:         %d\n", READ_ONCE(enabled));
	seq_printf(m, "effective_enabled: %d\n", ready && READ_ONCE(registration_complete) &&
		   READ_ONCE(enabled) && READ_ONCE(global_eacces));
	seq_printf(m, "global_eacces:   %d\n", READ_ONCE(global_eacces));
	seq_printf(m, "uid_mode:        %d (0=apps>=10000, 1=range, 2=non-root)\n",
		   READ_ONCE(uid_mode));
	seq_printf(m, "uid_range:       %u..%u (0=unlimited)\n",
		   (u32)(range >> 32), (u32)range);
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		struct managed_probe *mp = &probes[i];

		if (!probe_applicable(mp))
			continue;
		if (READ_ONCE(mp->aliased))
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
		   !ready ? "PENDING" : !READ_ONCE(registration_complete) ? "DEGRADED" :
		   act == expected ? "COMPLETE" : "PARTIAL");
	seq_printf(m, "strict_compat: %d\n", strict_compat);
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
			   !attempted ? "PENDING" : READ_ONCE(mp->aliased) ? "ALIASED" :
			   active ? "ACTIVE" : "SKIPPED",
			   abi_names[mp->abi], kind_names[mp->kind],
			   active ? READ_ONCE(mp->rp.nmissed) : 0,
			   active ? READ_ONCE(mp->rp.kp.nmissed) : 0UL,
			   attempted ? READ_ONCE(mp->reg_error) : 0);
	}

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

	arg = cmd;
	while (*arg && *arg != ' ' && *arg != '\t')
		arg++;
	if (*arg) {
		*arg = '\0';
		arg = skip_spaces(arg + 1);
	} else {
		arg = NULL;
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

		char *first = strsep(&arg, " \t");

		if (!arg || kstrtouint(first, 10, &lo) ||
		    kstrtouint(skip_spaces(arg), 10, &hi) || (hi && hi < lo)) {
			ret = -EINVAL;
			goto out_free;
		}
		mutex_lock(&cfg_mutex);
		WRITE_ONCE(min_uid, lo);
		WRITE_ONCE(max_uid, hi);
		sync_uid_range_packed(lo, hi);
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt") == 0 && arg) {
		if (kstrtouint(arg, 10, &uid_val)) {
			ret = -EINVAL;
			goto out_free;
		}
		mutex_lock(&cfg_mutex);
		stage_open = false;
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
		stage_open = false;
		ret = del_exempt_uid_locked(uid_val);
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "clear_exempt") == 0) {
		mutex_lock(&cfg_mutex);
		stage_open = false;
		clear_exempt_uids_locked();
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt_begin") == 0 && !arg) {
		mutex_lock(&cfg_mutex);
		exempt_begin_locked();
		stage_open = true;
		stage_invalid = false;
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt_add_csv") == 0) {
		mutex_lock(&cfg_mutex);
		ret = (!arg || !stage_open || stage_invalid) ? -EINVAL :
			exempt_stage_csv_locked(arg);
		if (ret)
			stage_invalid = true;
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "exempt_commit") == 0) {
		mutex_lock(&cfg_mutex);
		ret = commit_exempt_locked(arg);
		mutex_unlock(&cfg_mutex);
	} else if (strcmp(cmd, "reset_stats") == 0) {
		atomic64_set(&stat_eacces_rewritten, 0);
		atomic64_set(&stat_eperm_rewritten, 0);
		atomic64_set(&stat_enotdir_rewritten, 0);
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
	unsigned int req_expected = 0, req_active = 0;
	int i, j, ret;

	BUILD_BUG_ON(sizeof(struct fd_probe_data) > KRETPROBE_MAX_DATA_SIZE);
	if (max_uid && max_uid < min_uid)
		return -EINVAL;
	sync_uid_range_packed(min_uid, max_uid);
	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		struct managed_probe *mp = &probes[i];
		bool is_required;
		bool is_alias = false;

		if (!probe_applicable(mp))
			continue;
		is_required = (mp->abi != ABI_COMPAT) || READ_ONCE(strict_compat);
		expected++;
		if (is_required)
			req_expected++;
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
		/* Do not count aliases to the same entry address twice, and do not degrade on aliases. */
		if (!ret) {
			for (j = 0; j < i; j++) {
				if (probes[j].registered &&
				    probes[j].rp.kp.addr == mp->rp.kp.addr) {
					unregister_kretprobe(&mp->rp);
					/* A shared address only covers an equivalent handler. */
					if (probes[j].kind == mp->kind ||
					    (!probe_scoped(&probes[j]) && !probe_scoped(mp)))
						is_alias = true;
					else
						ret = -EADDRINUSE;
					break;
				}
			}
		}
		WRITE_ONCE(mp->aliased, is_alias);
		WRITE_ONCE(mp->reg_error, is_alias ? 0 : ret);
		WRITE_ONCE(mp->registered, !is_alias && ret == 0);
		smp_store_release(&mp->attempted, true);
		if (is_alias) {
			expected--;
			if (is_required)
				req_expected--;
			pr_info(MODULE_TAG ": probe %s aliases existing gate; deduplicated\n", mp->sym);
		} else if (ret) {
			pr_warn(MODULE_TAG ": register %s failed: %d (required=%d)\n",
				mp->sym, ret, is_required);
		} else {
			active++;
			if (is_required)
				req_active++;
		}
	}
	if (!active) {
		pr_err(MODULE_TAG ": no applicable probes registered\n");
		unregister_probes();
		return -ENODEV;
	}
	proc_entry = proc_create(PROC_ENTRY_NAME, 0600, NULL, &path_shield_proc_ops);
	if (!proc_entry) {
		unregister_probes();
		return -ENOMEM;
	}
	WRITE_ONCE(registration_complete, req_expected > 0 && req_active == req_expected);
	if (!READ_ONCE(registration_complete))
		WRITE_ONCE(enabled, false);
	smp_store_release(&probe_init_done, true);
	if (!READ_ONCE(registration_complete))
		pr_warn(MODULE_TAG ": DEGRADED: %u/%u required (%u/%u total) probes registered; disabled; inspect /proc/%s\n",
			req_active, req_expected, active, expected, PROC_ENTRY_NAME);
	pr_info(MODULE_TAG ": v4.0.6 loaded: %u/%u applicable gates (%u/%u required), errno_only\n",
		active, expected, req_active, req_expected);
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
	clear_exempt_uids_locked();
	mutex_unlock(&cfg_mutex);
	synchronize_rcu();
	pr_info(MODULE_TAG ": v4.0.6 unloaded\n");
}

module_init(path_shield_init);
module_exit(path_shield_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Android GKI Privacy Lab");
MODULE_DESCRIPTION("Android GKI 6.6 filesystem syscall EACCES/EPERM/ENOTDIR errno normalization");
MODULE_VERSION("4.0.6");
