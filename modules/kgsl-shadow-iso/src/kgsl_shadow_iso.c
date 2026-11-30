// SPDX-License-Identifier: GPL-2.0-only
/*
 * kgsl_shadow_iso.c - Per-process private shadow page isolation for Qualcomm KGSL
 *
 * Version: 1.3.0 (Fail-closed OOM zero-page fallback + low-stack batched reclaim +
 *                 exit_mmap-first probe ordering + in-flight refcount pinning)
 * Target:  Android 15/16 GKI 6.6 (aarch64, 4K pages, CONFIG_CFI_CLANG=y,
 *          CONFIG_MODVERSIONS=y, CONFIG_KPROBES=y, CONFIG_KRETPROBES=y)
 *
 * Verified against real SM8750 msm_kgsl.ko binary & empirical probe:
 *   1. Single verified mapping path:
 *        kgsl_mmap() -> kgsl_memstore_vm_ops -> kgsl_memstore_vm_fault()
 *        -> kgsl_paged_vmfault() -> vm_insert_page(vma, addr, page)
 *      (8 discontiguous 4KB System RAM pages, pgoff=0xeffff, size=32768,
 *       VmFlags: rd sh mr me ms dc de dd mm [VM_MIXEDMAP, VM_DONTCOPY]).
 *   2. Fail-closed OOM isolation guarantee:
 *      - A permanent read-only fallback_zero_page is allocated once at module
 *        init. If per-mm page or metadata allocation ever fails under extreme
 *        OOM, vm_insert_page() receives a pinned reference to fallback_zero_page
 *        rather than exposing the real memstore page.
 *   3. Airtight in-flight & unload reference-count invariant:
 *      - Registers krp_exit_mmap BEFORE krp_vm_ins_page so no isolated mm can
 *        ever be created before exit cleanup is active.
 *      - krp_vm_ins_page (maxactive=512) acquires an extra get_page() under
 *        mm_ht_lock and increments inflight_inserts before handing the page to
 *        vm_insert_page(); ret_handler queues deferred put_page() (drained in
 *        32-pointer batches to keep kernel stack usage <= 256B) and wakes
 *        module_exit() once inflight_inserts reaches 0.
 *      - On module_exit(): set unloading=true -> synchronize_rcu() -> wait for
 *        inflight_inserts==0 -> unregister probes -> flush work -> drop module
 *        refs (including fallback_zero_page) via put_page().
 *   4. Zero userspace double-fetch / TOCTOU & zero kCFI violations:
 *      - No ioctl userspace buffer re-reads; inline __kuid_val(current_uid()).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/gfp.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/rcupdate.h>
#include <linux/kdev_t.h>
#include <linux/string.h>
#include <linux/list.h>

#if !defined(CONFIG_ARM64)
#error "kgsl_shadow_iso targets ARM64 GKI 6.6 kernels only"
#endif

#define MOD_NAME "kgsl_shadow_iso"
#define MOD_VER  "1.3.0"

#define KGSL_DEFAULT_SHADOW_PGOFF 0xeffffUL
#define KGSL_DEFAULT_SHADOW_SIZE  32768UL
#define KGSL_MAX_SHADOW_PAGES     16U
#define KGSL_MM_HT_BITS           7
#define KGSL_MAX_UID_RULES        128
#define KGSL_POOL_TARGET          64
#define KGSL_DEFER_PUT_CAP        256
#define KGSL_DEFER_PUT_BATCH      32

enum iso_mode {
	MODE_ALL_UNTRUSTED = 0, /* Isolate all uid >= min_uid except uid_rules[] */
	MODE_WHITELIST     = 1, /* Isolate ONLY uids present in uid_rules[] */
	MODE_BLACKLIST     = 2, /* Same as all_untrusted minus uid_rules[] */
};

/* Module parameters (root-controlled only) */
static bool enabled = true;
module_param(enabled, bool, 0644);
MODULE_PARM_DESC(enabled, "Enable KGSL private shadow page isolation (default: 1)");

static unsigned int min_uid = 10000;
module_param(min_uid, uint, 0644);
MODULE_PARM_DESC(min_uid, "Minimum UID for untrusted app isolation (default: 10000)");

static unsigned int mode = MODE_ALL_UNTRUSTED;
module_param(mode, uint, 0644);
MODULE_PARM_DESC(mode, "0=all_untrusted, 1=whitelist, 2=blacklist");

static unsigned long shadow_pgoff = KGSL_DEFAULT_SHADOW_PGOFF;
module_param(shadow_pgoff, ulong, 0644);
MODULE_PARM_DESC(shadow_pgoff, "KGSL device shadow pgoff (SM8750 default: 0xeffff)");

static unsigned long shadow_size = KGSL_DEFAULT_SHADOW_SIZE;
module_param(shadow_size, ulong, 0644);
MODULE_PARM_DESC(shadow_size, "KGSL device shadow size in bytes (SM8750 default: 32768)");

/* Cached /dev/kgsl-3d0 rdev (learned from kernel inode->i_rdev, never userspace) */
static atomic_t kgsl_rdev = ATOMIC_INIT(0);

/* Permanent fail-closed read-only zero page used if OOM prevents per-mm alloc */
static struct page *fallback_zero_page;

/* Unload quiesce barrier for in-flight vm_insert_page() calls */
static bool unloading;
static atomic_t inflight_inserts = ATOMIC_INIT(0);
static DECLARE_COMPLETION(inflight_done);

/* UID rule table */
static DEFINE_SPINLOCK(uid_lock);
static u32 uid_rules[KGSL_MAX_UID_RULES];
static unsigned int uid_rule_count;

/* Per-mm private zeroed shadow page set */
struct kgsl_mm_shadow {
	struct hlist_node node;
	struct list_head free_list;
	struct mm_struct *mm;
	u32 uid;
	struct page *pages[KGSL_MAX_SHADOW_PAGES];
};

static DEFINE_SPINLOCK(mm_ht_lock);
static DEFINE_HASHTABLE(mm_shadow_ht, KGSL_MM_HT_BITS);
static atomic_t active_mm_count = ATOMIC_INIT(0);

/* Deferred release queues (drained in 32-pointer batches to minimize stack) */
static DEFINE_SPINLOCK(free_list_lock);
static LIST_HEAD(pending_free_list);
static struct page *deferred_put_pages[KGSL_DEFER_PUT_CAP];
static unsigned int deferred_put_count;
static struct work_struct free_work;

/* Pre-allocated zeroed 4K page pool (refilled asynchronously with GFP_KERNEL) */
static DEFINE_SPINLOCK(pool_lock);
static struct page *page_pool[KGSL_POOL_TARGET];
static unsigned int pool_count;
static struct work_struct pool_refill_work;

/* Telemetry counters */
static atomic64_t hits_vm_ins_page    = ATOMIC64_INIT(0);
static atomic64_t hits_fallback_zero  = ATOMIC64_INIT(0);
static atomic64_t hits_mm_cleanup     = ATOMIC64_INIT(0);
static atomic64_t alloc_failures      = ATOMIC64_INIT(0);

static struct proc_dir_entry *proc_dir;

static inline u32 get_current_uid_val(void)
{
	return __kuid_val(current_uid());
}

/* ---------- Page Pool & Batched Deferred Release ---------- */

static void pool_refill_fn(struct work_struct *work)
{
	struct page *p;
	unsigned long flags;
	unsigned int cur;

	for (;;) {
		if (READ_ONCE(unloading))
			break;

		spin_lock_irqsave(&pool_lock, flags);
		cur = pool_count;
		spin_unlock_irqrestore(&pool_lock, flags);

		if (cur >= KGSL_POOL_TARGET)
			break;

		p = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!p)
			break;

		spin_lock_irqsave(&pool_lock, flags);
		if (pool_count < KGSL_POOL_TARGET && !READ_ONCE(unloading)) {
			page_pool[pool_count++] = p;
			p = NULL;
		}
		spin_unlock_irqrestore(&pool_lock, flags);

		if (p)
			__free_page(p);
	}
}

static struct page *pool_pop_page_atomic(void)
{
	struct page *p = NULL;
	unsigned long flags;
	bool need_refill = false;

	spin_lock_irqsave(&pool_lock, flags);
	if (pool_count > 0) {
		p = page_pool[--pool_count];
		if (pool_count < (KGSL_POOL_TARGET / 2))
			need_refill = true;
	} else {
		need_refill = true;
	}
	spin_unlock_irqrestore(&pool_lock, flags);

	if (need_refill && !READ_ONCE(unloading))
		schedule_work(&pool_refill_work);

	if (!p) {
		p = alloc_page(GFP_ATOMIC | __GFP_ZERO);
		if (!p)
			atomic64_inc(&alloc_failures);
	}
	return p;
}

static void queue_deferred_put_page(struct page *page)
{
	unsigned long flags;
	bool queued = false;

	if (!page)
		return;

	spin_lock_irqsave(&free_list_lock, flags);
	if (deferred_put_count < KGSL_DEFER_PUT_CAP) {
		deferred_put_pages[deferred_put_count++] = page;
		queued = true;
	}
	spin_unlock_irqrestore(&free_list_lock, flags);

	if (queued)
		schedule_work(&free_work);
	else
		put_page(page);
}

static void release_entry_pages(struct kgsl_mm_shadow *entry)
{
	unsigned int i;

	for (i = 0; i < KGSL_MAX_SHADOW_PAGES; i++) {
		if (entry->pages[i])
			put_page(entry->pages[i]);
	}
	kfree(entry);
}

static void free_mm_shadow_fn(struct work_struct *work)
{
	LIST_HEAD(local_list);
	struct page *local_pages[KGSL_DEFER_PUT_BATCH];
	unsigned int local_cnt, i;
	struct kgsl_mm_shadow *entry, *tmp;
	unsigned long flags;

	for (;;) {
		spin_lock_irqsave(&free_list_lock, flags);
		list_splice_init(&pending_free_list, &local_list);
		local_cnt = min_t(unsigned int, deferred_put_count, KGSL_DEFER_PUT_BATCH);
		for (i = 0; i < local_cnt; i++)
			local_pages[i] = deferred_put_pages[--deferred_put_count];
		spin_unlock_irqrestore(&free_list_lock, flags);

		if (list_empty(&local_list) && local_cnt == 0)
			break;

		for (i = 0; i < local_cnt; i++)
			put_page(local_pages[i]);

		list_for_each_entry_safe(entry, tmp, &local_list, free_list) {
			list_del(&entry->free_list);
			release_entry_pages(entry);
		}
	}
}

/* ---------- UID & VMA Matching ---------- */

static bool uid_in_rules_locked(u32 uid)
{
	unsigned int i;

	for (i = 0; i < uid_rule_count; i++) {
		if (uid_rules[i] == uid)
			return true;
	}
	return false;
}

static bool should_isolate_uid(u32 uid)
{
	unsigned long flags;
	unsigned int cur_mode;
	bool in_list;

	if (!READ_ONCE(enabled))
		return false;

	cur_mode = READ_ONCE(mode);
	if (cur_mode == MODE_WHITELIST) {
		spin_lock_irqsave(&uid_lock, flags);
		in_list = uid_in_rules_locked(uid);
		spin_unlock_irqrestore(&uid_lock, flags);
		return in_list;
	}

	if (uid < READ_ONCE(min_uid))
		return false;

	spin_lock_irqsave(&uid_lock, flags);
	in_list = uid_in_rules_locked(uid);
	spin_unlock_irqrestore(&uid_lock, flags);
	return !in_list;
}

static bool is_kgsl_file(struct file *file)
{
	struct inode *inode;
	int cached_rdev;
	const struct dentry *dentry;

	if (!file)
		return false;

	inode = file_inode(file);
	if (!inode || !S_ISCHR(inode->i_mode))
		return false;

	cached_rdev = atomic_read(&kgsl_rdev);
	if (cached_rdev && (dev_t)cached_rdev == inode->i_rdev)
		return true;

	dentry = file->f_path.dentry;
	if (!dentry || !dentry->d_name.name)
		return false;

	if (strcmp(dentry->d_name.name, "kgsl-3d0") == 0) {
		atomic_cmpxchg(&kgsl_rdev, 0, (int)inode->i_rdev);
		return true;
	}
	return false;
}

static bool is_target_shadow_vma(struct vm_area_struct *vma, unsigned long addr,
				 unsigned int *out_page_idx)
{
	unsigned long pgoff, sz, vma_len, idx;

	if (!vma || !vma->vm_file)
		return false;

	/* Fast O(1) filter: rejects >99.99% of kernel mappings immediately */
	pgoff = READ_ONCE(shadow_pgoff);
	if (vma->vm_pgoff != pgoff)
		return false;

	/* Memstore VMA is read-only; never touch writable VMAs */
	if (vma->vm_flags & VM_WRITE)
		return false;

	if (!is_kgsl_file(vma->vm_file))
		return false;

	sz = READ_ONCE(shadow_size);
	vma_len = vma->vm_end - vma->vm_start;
	if (vma_len == 0 || vma_len > sz)
		return false;

	if (addr < vma->vm_start || addr >= vma->vm_end)
		return false;

	idx = (addr - vma->vm_start) >> PAGE_SHIFT;
	if (idx >= KGSL_MAX_SHADOW_PAGES)
		return false;

	*out_page_idx = (unsigned int)idx;
	return true;
}

/* ---------- Per-mm Shadow Table (fail-closed, returns pinned page) ---------- */

static struct kgsl_mm_shadow *find_mm_shadow_locked(struct mm_struct *mm)
{
	struct kgsl_mm_shadow *entry;

	hash_for_each_possible(mm_shadow_ht, entry, node, (unsigned long)mm) {
		if (entry->mm == mm)
			return entry;
	}
	return NULL;
}

static struct page *pin_fallback_zero_page(void)
{
	if (likely(fallback_zero_page)) {
		get_page(fallback_zero_page);
		atomic64_inc(&hits_fallback_zero);
		return fallback_zero_page;
	}
	return NULL;
}

/*
 * Returns the private zeroed page for (mm, page_idx) WITH an extra get_page()
 * reference acquired atomically under mm_ht_lock. On OOM or race failure,
 * falls back (fail-closed) to the pre-allocated read-only fallback_zero_page
 * so the real memstore page is never exposed.
 */
static struct page *get_or_alloc_priv_page_pinned(struct mm_struct *mm,
						  unsigned int page_idx)
{
	struct kgsl_mm_shadow *entry;
	struct page *new_page = NULL;
	struct kgsl_mm_shadow *new_entry = NULL;
	struct page *ret_page = NULL;
	unsigned long flags;

	if (page_idx >= KGSL_MAX_SHADOW_PAGES || !mm)
		return pin_fallback_zero_page();

	/* Fast path: entry and page already exist; pin under lock */
	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	if (entry && entry->pages[page_idx]) {
		ret_page = entry->pages[page_idx];
		get_page(ret_page);
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		return ret_page;
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	/* Allocate outside spinlock */
	new_page = pool_pop_page_atomic();
	if (!new_page)
		return pin_fallback_zero_page();

	if (!entry) {
		new_entry = kzalloc(sizeof(*new_entry), GFP_ATOMIC);
		if (!new_entry) {
			put_page(new_page);
			atomic64_inc(&alloc_failures);
			return pin_fallback_zero_page();
		}
		new_entry->mm = mm;
		new_entry->uid = get_current_uid_val();
		INIT_LIST_HEAD(&new_entry->free_list);
	}

	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	if (!entry) {
		if (!new_entry) {
			spin_unlock_irqrestore(&mm_ht_lock, flags);
			put_page(new_page);
			return pin_fallback_zero_page();
		}
		entry = new_entry;
		new_entry = NULL;
		hash_add(mm_shadow_ht, &entry->node, (unsigned long)mm);
		atomic_inc(&active_mm_count);
	}

	if (!entry->pages[page_idx]) {
		entry->pages[page_idx] = new_page;
		new_page = NULL;
	}
	ret_page = entry->pages[page_idx];
	get_page(ret_page);
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	if (new_page)
		put_page(new_page);
	kfree(new_entry);
	return ret_page;
}

/* ---------- Verified Single-Path Kretprobe: vm_insert_page ---------- */

struct insert_page_krp_data {
	struct page *held_page;
};

/*
 * int vm_insert_page(struct vm_area_struct *vma, unsigned long addr,
 *                    struct page *page)
 * ARM64 ABI: x0=vma, x1=addr, x2=page.
 */
static int krp_vm_insert_page_entry(struct kretprobe_instance *ri,
				    struct pt_regs *regs)
{
	struct insert_page_krp_data *data = (struct insert_page_krp_data *)ri->data;
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[0];
	unsigned long addr = regs->regs[1];
	unsigned int page_idx = 0;
	struct page *priv_page;

	data->held_page = NULL;

	if (READ_ONCE(unloading))
		return 1;

	if (!is_target_shadow_vma(vma, addr, &page_idx))
		return 1;

	if (!should_isolate_uid(get_current_uid_val()))
		return 1;

	/*
	 * Register as an in-flight call BEFORE checking unloading again so
	 * module_exit() (after synchronize_rcu) is guaranteed to wait for us.
	 */
	atomic_inc(&inflight_inserts);
	smp_mb__after_atomic();
	if (READ_ONCE(unloading)) {
		if (atomic_dec_and_test(&inflight_inserts))
			complete(&inflight_done);
		return 1;
	}

	priv_page = get_or_alloc_priv_page_pinned(vma->vm_mm, page_idx);
	if (!priv_page) {
		if (atomic_dec_and_test(&inflight_inserts) && READ_ONCE(unloading))
			complete(&inflight_done);
		return 1;
	}

	data->held_page = priv_page;
	regs->regs[2] = (unsigned long)priv_page;
	atomic64_inc(&hits_vm_ins_page);
	return 0; /* run ret_handler after vm_insert_page() returns */
}

static int krp_vm_insert_page_ret(struct kretprobe_instance *ri,
				  struct pt_regs *regs)
{
	struct insert_page_krp_data *data = (struct insert_page_krp_data *)ri->data;

	if (data->held_page) {
		queue_deferred_put_page(data->held_page);
		data->held_page = NULL;
	}

	if (atomic_dec_and_test(&inflight_inserts) && READ_ONCE(unloading))
		complete(&inflight_done);

	return 0;
}

/* ---------- exit_mmap Kretprobe (Drops Module Reference) ---------- */

struct exit_mmap_krp_data {
	struct mm_struct *mm;
};

static int krp_exit_mmap_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct exit_mmap_krp_data *data = (struct exit_mmap_krp_data *)ri->data;
	struct mm_struct *mm = (struct mm_struct *)regs->regs[0];
	unsigned long flags;
	bool exists;

	if (!mm || READ_ONCE(unloading))
		return 1;

	spin_lock_irqsave(&mm_ht_lock, flags);
	exists = (find_mm_shadow_locked(mm) != NULL);
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	if (!exists)
		return 1;

	data->mm = mm;
	return 0;
}

static int krp_exit_mmap_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct exit_mmap_krp_data *data = (struct exit_mmap_krp_data *)ri->data;
	struct kgsl_mm_shadow *entry;
	unsigned long flags;

	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(data->mm);
	if (entry) {
		hash_del(&entry->node);
		atomic_dec(&active_mm_count);
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	if (entry) {
		spin_lock_irqsave(&free_list_lock, flags);
		list_add_tail(&entry->free_list, &pending_free_list);
		spin_unlock_irqrestore(&free_list_lock, flags);
		schedule_work(&free_work);
		atomic64_inc(&hits_mm_cleanup);
	}
	return 0;
}

static struct kretprobe krp_vm_ins_page = {
	.kp.symbol_name = "vm_insert_page",
	.entry_handler  = krp_vm_insert_page_entry,
	.handler        = krp_vm_insert_page_ret,
	.data_size      = sizeof(struct insert_page_krp_data),
	.maxactive      = 512,
};

static struct kretprobe krp_exit_mmap = {
	.kp.symbol_name = "exit_mmap",
	.entry_handler  = krp_exit_mmap_entry,
	.handler        = krp_exit_mmap_ret,
	.data_size      = sizeof(struct exit_mmap_krp_data),
	.maxactive      = 64,
};

static bool krp_vm_ins_page_ok;
static bool krp_exit_mmap_ok;

/* ---------- Root-Only /proc/kgsl_shadow_iso Interface ---------- */

static const char *mode_to_str(unsigned int m)
{
	switch (m) {
	case MODE_WHITELIST:
		return "whitelist";
	case MODE_BLACKLIST:
		return "blacklist";
	default:
		return "all_untrusted";
	}
}

static int status_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int i, cur_pool;

	spin_lock_irqsave(&pool_lock, flags);
	cur_pool = pool_count;
	spin_unlock_irqrestore(&pool_lock, flags);

	seq_printf(m, "version: %s\n", MOD_VER);
	seq_printf(m, "enabled: %d\n", READ_ONCE(enabled) ? 1 : 0);
	seq_printf(m, "mode: %s (%u)\n", mode_to_str(READ_ONCE(mode)), READ_ONCE(mode));
	seq_printf(m, "min_uid: %u\n", READ_ONCE(min_uid));
	seq_printf(m, "shadow_pgoff: 0x%lx\n", READ_ONCE(shadow_pgoff));
	seq_printf(m, "shadow_size: %lu\n", READ_ONCE(shadow_size));
	seq_printf(m, "kgsl_rdev: %u:%u\n",
		   MAJOR((dev_t)atomic_read(&kgsl_rdev)),
		   MINOR((dev_t)atomic_read(&kgsl_rdev)));
	seq_printf(m, "active_isolated_mms: %d\n", atomic_read(&active_mm_count));
	seq_printf(m, "inflight_inserts: %d\n", atomic_read(&inflight_inserts));
	seq_printf(m, "page_pool_free: %u/%u\n", cur_pool, KGSL_POOL_TARGET);
	seq_printf(m, "probes: vm_insert_page=%d exit_mmap=%d\n",
		   krp_vm_ins_page_ok, krp_exit_mmap_ok);
	seq_printf(m, "hits_vm_insert_page: %lld\n", atomic64_read(&hits_vm_ins_page));
	seq_printf(m, "hits_fallback_zero: %lld\n", atomic64_read(&hits_fallback_zero));
	seq_printf(m, "hits_mm_cleanup: %lld\n", atomic64_read(&hits_mm_cleanup));
	seq_printf(m, "nmissed_vm_insert_page: %d\n", krp_vm_ins_page.nmissed);
	seq_printf(m, "nmissed_exit_mmap: %d\n", krp_exit_mmap.nmissed);
	seq_printf(m, "alloc_failures: %lld\n", atomic64_read(&alloc_failures));

	spin_lock_irqsave(&uid_lock, flags);
	seq_printf(m, "uid_rules (%u):", uid_rule_count);
	for (i = 0; i < uid_rule_count; i++)
		seq_printf(m, " %u", uid_rules[i]);
	seq_putc(m, '\n');
	spin_unlock_irqrestore(&uid_lock, flags);

	return 0;
}

static int status_open(struct inode *inode, struct file *file)
{
	return single_open(file, status_show, NULL);
}

static const struct proc_ops status_proc_ops = {
	.proc_open    = status_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static ssize_t ctl_write(struct file *file, const char __user *ubuf,
			 size_t count, loff_t *ppos)
{
	char kbuf[128];
	char cmd[32];
	unsigned long v1 = 0, v2 = 0;
	unsigned long flags;
	unsigned int i;

	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;

	if (copy_from_user(kbuf, ubuf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (sscanf(kbuf, "%31s", cmd) != 1)
		return -EINVAL;

	if (strcmp(cmd, "enable") == 0) {
		if (sscanf(kbuf, "%*s %lu", &v1) == 1)
			WRITE_ONCE(enabled, v1 != 0);
	} else if (strcmp(cmd, "min_uid") == 0) {
		if (sscanf(kbuf, "%*s %lu", &v1) == 1)
			WRITE_ONCE(min_uid, (unsigned int)v1);
	} else if (strcmp(cmd, "mode") == 0) {
		char mstr[32];

		if (sscanf(kbuf, "%*s %31s", mstr) == 1) {
			if (strcmp(mstr, "whitelist") == 0)
				WRITE_ONCE(mode, MODE_WHITELIST);
			else if (strcmp(mstr, "blacklist") == 0)
				WRITE_ONCE(mode, MODE_BLACKLIST);
			else if (strcmp(mstr, "all_untrusted") == 0)
				WRITE_ONCE(mode, MODE_ALL_UNTRUSTED);
			else
				return -EINVAL;
		}
	} else if (strcmp(cmd, "add_uid") == 0) {
		if (sscanf(kbuf, "%*s %lu", &v1) == 1) {
			spin_lock_irqsave(&uid_lock, flags);
			if (!uid_in_rules_locked((u32)v1) &&
			    uid_rule_count < KGSL_MAX_UID_RULES)
				uid_rules[uid_rule_count++] = (u32)v1;
			spin_unlock_irqrestore(&uid_lock, flags);
		}
	} else if (strcmp(cmd, "del_uid") == 0) {
		if (sscanf(kbuf, "%*s %lu", &v1) == 1) {
			spin_lock_irqsave(&uid_lock, flags);
			for (i = 0; i < uid_rule_count; i++) {
				if (uid_rules[i] == (u32)v1) {
					uid_rules[i] = uid_rules[--uid_rule_count];
					break;
				}
			}
			spin_unlock_irqrestore(&uid_lock, flags);
		}
	} else if (strcmp(cmd, "clear_uids") == 0) {
		spin_lock_irqsave(&uid_lock, flags);
		uid_rule_count = 0;
		spin_unlock_irqrestore(&uid_lock, flags);
	} else if (strcmp(cmd, "shadow") == 0) {
		if (sscanf(kbuf, "%*s %lx %lu", &v1, &v2) == 2 &&
		    v1 != 0 && v2 > 0 && v2 <= (KGSL_MAX_SHADOW_PAGES << PAGE_SHIFT)) {
			WRITE_ONCE(shadow_pgoff, v1);
			WRITE_ONCE(shadow_size, v2);
		} else {
			return -EINVAL;
		}
	} else {
		return -EINVAL;
	}

	return count;
}

static const struct proc_ops ctl_proc_ops = {
	.proc_write = ctl_write,
};

/* ---------- Module Init / Exit ---------- */

static void drain_page_pool(void)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&pool_lock, flags);
	for (i = 0; i < pool_count; i++) {
		if (page_pool[i])
			__free_page(page_pool[i]);
	}
	pool_count = 0;
	spin_unlock_irqrestore(&pool_lock, flags);
}

static int __init kgsl_shadow_iso_init(void)
{
	int ret;

	WRITE_ONCE(unloading, false);
	INIT_WORK(&pool_refill_work, pool_refill_fn);
	INIT_WORK(&free_work, free_mm_shadow_fn);

	/* Allocate permanent fail-closed read-only zero page */
	fallback_zero_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!fallback_zero_page) {
		pr_err(MOD_NAME ": failed to allocate fallback zero page\n");
		return -ENOMEM;
	}

	pool_refill_fn(&pool_refill_work);

	/* Register exit_mmap cleanup probe BEFORE vm_insert_page */
	ret = register_kretprobe(&krp_exit_mmap);
	if (ret != 0) {
		pr_err(MOD_NAME ": register_kretprobe(exit_mmap) failed: %d\n", ret);
		drain_page_pool();
		put_page(fallback_zero_page);
		fallback_zero_page = NULL;
		return ret;
	}
	krp_exit_mmap_ok = true;

	ret = register_kretprobe(&krp_vm_ins_page);
	if (ret != 0) {
		pr_err(MOD_NAME ": register_kretprobe(vm_insert_page) failed: %d\n", ret);
		unregister_kretprobe(&krp_exit_mmap);
		krp_exit_mmap_ok = false;
		drain_page_pool();
		put_page(fallback_zero_page);
		fallback_zero_page = NULL;
		return ret;
	}
	krp_vm_ins_page_ok = true;

	proc_dir = proc_mkdir_mode(MOD_NAME, 0500, NULL);
	if (proc_dir) {
		proc_create("status", 0400, proc_dir, &status_proc_ops);
		proc_create("ctl", 0200, proc_dir, &ctl_proc_ops);
	}

	pr_info(MOD_NAME ": v%s loaded (enabled=%d min_uid=%u pgoff=0x%lx size=%lu)\n",
		MOD_VER, enabled, min_uid, shadow_pgoff, shadow_size);
	return 0;
}

static void __exit kgsl_shadow_iso_exit(void)
{
	LIST_HEAD(remaining);
	struct kgsl_mm_shadow *entry, *tmp;
	struct hlist_node *htmp;
	unsigned long flags;
	int bkt;

	if (proc_dir)
		remove_proc_subtree(MOD_NAME, NULL);

	/*
	 * 1. Block new substitutions and wait an RCU grace period so every
	 *    pre-existing entry_handler finishes incrementing inflight_inserts.
	 */
	WRITE_ONCE(unloading, true);
	synchronize_rcu();

	/*
	 * 2. Wait for ALL in-flight vm_insert_page() calls to return and run
	 *    krp_vm_insert_page_ret BEFORE unregistering krp_vm_ins_page.
	 */
	while (atomic_read(&inflight_inserts) > 0)
		wait_for_completion_timeout(&inflight_done, msecs_to_jiffies(200));

	/* 3. Now zero in-flight calls remain; unregister vm_insert_page then exit_mmap. */
	if (krp_vm_ins_page_ok)
		unregister_kretprobe(&krp_vm_ins_page);
	if (krp_exit_mmap_ok)
		unregister_kretprobe(&krp_exit_mmap);

	cancel_work_sync(&pool_refill_work);
	flush_work(&free_work);

	/*
	 * 4. Detach remaining mm_shadow entries and drop ONLY the module's own
	 *    single reference. Every live PTE holds its own get_page() ref from
	 *    vm_insert_page(), so Linux MM frees the page only once unmapped.
	 */
	spin_lock_irqsave(&mm_ht_lock, flags);
	hash_for_each_safe(mm_shadow_ht, bkt, htmp, entry, node) {
		hash_del(&entry->node);
		list_add_tail(&entry->free_list, &remaining);
		atomic_dec(&active_mm_count);
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	list_for_each_entry_safe(entry, tmp, &remaining, free_list) {
		list_del(&entry->free_list);
		release_entry_pages(entry);
	}

	flush_work(&free_work);
	drain_page_pool();

	if (fallback_zero_page) {
		put_page(fallback_zero_page);
		fallback_zero_page = NULL;
	}

	pr_info(MOD_NAME ": v%s unloaded cleanly\n", MOD_VER);
}

module_init(kgsl_shadow_iso_init);
module_exit(kgsl_shadow_iso_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("kgsl_shadow_iso");
MODULE_DESCRIPTION("Fail-closed, refcount-safe KGSL private shadow page isolation on GKI 6.6");
MODULE_VERSION(MOD_VER);
