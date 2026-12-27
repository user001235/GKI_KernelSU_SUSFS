// SPDX-License-Identifier: GPL-2.0-only
/*
 * kgsl_shadow_iso.c - Per-process private shadow page isolation for Qualcomm KGSL
 *
 * Version: 1.7.8 (O(1) RCU AppID bitmap for system-app exemption + Adaptive 4ms->250ms sync +
 *                 init timer_ready gate + fail-closed OOM zero-page fallback)
 * Target:  Android 15/16 GKI 6.6 (aarch64, 4K pages, CONFIG_CFI_CLANG=y,
 *          CONFIG_MODVERSIONS=y, CONFIG_KPROBES=y, CONFIG_KRETPROBES=y)
 *
 * Key guarantees:
 *   1. Verified single mapping path on SM8750 msm_kgsl.ko:
 *        kgsl_mmap() -> kgsl_memstore_vm_ops -> kgsl_memstore_vm_fault()
 *        -> kgsl_paged_vmfault() -> vm_insert_page(vma, addr, page)
 *   2. Adaptive sync (4ms active -> 250ms idle floor):
 *      - Only copies each isolated process's own 40B drawctxt_id slots when
 *        memcmp detects actual timestamp change (avoids dirtying cache lines).
 *      - Backs off from sync_interval_ms (4ms) up to 250ms (4 Hz) while tracked
 *        contexts exist so late-retiring fenced GPU jobs are never missed, and
 *        stops once no owned slot has an allocated destination page.
 *      - Both kick_sync_timer() and sync_timer_fn() use timer_reduce(), so a
 *        concurrent GPU submit pulling expiry to 4ms can NEVER be overwritten
 *        back to 250ms by an overlapping timer callback.
 *   3. Bounded 32-slot timer/fault batches, complete synchronous own-slot
 *      refresh on every memstore fault, emergency reserves, and policy
 *      snapshots pinned at the first memstore fault.
 *   4. Lifecycle and teardown:
 *      - timer_ready is enabled ONLY after all probes finish registering.
 *      - Cached orig_shadow_pages[] hold explicit get_page() refs released ONLY
 *        after del_timer_sync() during module_exit().
 *      - krp_vm_ins_page (maxactive=512) pins the target page under mm_ht_lock
 *        for the full in-flight call; module_exit() quiesces via unloading=true
 *        -> synchronize_rcu() -> wait inflight_inserts==0 -> unregister probes
 *        -> del_timer_sync() -> flush work -> drop module refs.
 *      - Permanent read-only fallback_zero_page guarantees fail-closed isolation
 *        even under extreme OOM.
 *      - Kernel-stack kdata only,
 *        inline __kuid_val(current_uid()).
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
#include <linux/sched/mm.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/gfp.h>
#include <linux/workqueue.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/rcupdate.h>
#include <linux/kdev_t.h>
#include <linux/string.h>
#include <linux/list.h>
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/mutex.h>

#if !defined(CONFIG_ARM64)
#error "kgsl_shadow_iso targets ARM64 GKI 6.6 kernels only"
#endif

#define MOD_NAME "kgsl_shadow_iso"
#define MOD_VER  "1.7.8"

#define KGSL_DEFAULT_SHADOW_PGOFF 0xeffffUL
#define KGSL_DEFAULT_SHADOW_SIZE  32768UL
#define KGSL_MEMSTORE_SLOT_SIZE   40U
#define KGSL_MAX_SHADOW_PAGES     16U
#define KGSL_MM_HT_BITS           7
#define KGSL_AID_USER_OFFSET      100000U
#define KGSL_AID_APP_START        10000U
#define KGSL_AID_APP_END          19999U
#define KGSL_APPID_BITMAP_BITS    (KGSL_AID_APP_END - KGSL_AID_APP_START + 1U)
#define KGSL_CTL_MAX_LEN          4096
#define KGSL_CTX_BITS ((KGSL_MAX_SHADOW_PAGES * PAGE_SIZE) / KGSL_MEMSTORE_SLOT_SIZE)
#define KGSL_POOL_TARGET          64
#define KGSL_EMERGENCY_TARGET     8
#define KGSL_ENTRY_POOL_TARGET    16
#define KGSL_SYNC_BATCH           32
#define KGSL_DEFER_PUT_CAP        256
#define KGSL_DEFER_PUT_BATCH      32

#define KGSL_IDLE_FAST_TICKS      12U  /* ~48ms fast tail after last GPU activity */
#define KGSL_IDLE_MAX_MS          250U /* 4 Hz floor when idle: guarantees late-retiring fenced jobs sync */

/* Kernel-side ioctl struct layouts verified against SM8750 msm_kgsl.ko */
struct kgsl_drawctxt_create_k {
	u32 flags;
	u32 drawctxt_id;
};

struct kgsl_drawctxt_destroy_k {
	u32 drawctxt_id;
};

enum iso_mode {
	MODE_ALL_UNTRUSTED = 0, /* Isolate all uid >= min_uid except uid_rules[] */
	MODE_WHITELIST     = 1, /* Isolate ONLY uids present in uid_rules[] */
	MODE_BLACKLIST     = 2, /* Same as all_untrusted minus uid_rules[] */
};

/* Module parameters (root-controlled only) */
static bool enabled = true;
module_param(enabled, bool, 0444);
MODULE_PARM_DESC(enabled, "Enable KGSL private shadow page isolation (default: 1)");

static unsigned int min_uid = 10000;
module_param(min_uid, uint, 0444);
MODULE_PARM_DESC(min_uid, "Minimum UID for untrusted app isolation (default: 10000)");

static unsigned int mode = MODE_ALL_UNTRUSTED;
module_param(mode, uint, 0444);
MODULE_PARM_DESC(mode, "0=all_untrusted, 1=whitelist, 2=blacklist");

static bool sync_own_ctx = true;
module_param(sync_own_ctx, bool, 0444);
MODULE_PARM_DESC(sync_own_ctx, "Sync only each app's own drawctxt 40B slots (default: 1)");

static unsigned int sync_interval_ms = 4;
module_param(sync_interval_ms, uint, 0444);
MODULE_PARM_DESC(sync_interval_ms, "Active own-context sync interval in ms (default: 4)");

static unsigned long shadow_pgoff = KGSL_DEFAULT_SHADOW_PGOFF;
static unsigned long shadow_size = KGSL_DEFAULT_SHADOW_SIZE;
static bool geometry_frozen;

/* Preserve the load-time parameters and same-value writes. Changing geometry
 * of a live mapping cannot be made safe by changing two independent scalars. */
static int geometry_set(const char *val, const struct kernel_param *kp)
{
	unsigned long value, *target = kp->arg;
	int ret = kstrtoul(val, 0, &value);

	if (ret)
		return ret;
	if (!value || (target == &shadow_size &&
		       value > (KGSL_MAX_SHADOW_PAGES << PAGE_SHIFT)))
		return -EINVAL;
	if (READ_ONCE(geometry_frozen) && value != READ_ONCE(*target))
		return -EBUSY;
	WRITE_ONCE(*target, value);
	return 0;
}

static const struct kernel_param_ops geometry_ops = {
	.set = geometry_set,
	.get = param_get_ulong,
};
module_param_cb(shadow_pgoff, &geometry_ops, &shadow_pgoff, 0644);
MODULE_PARM_DESC(shadow_pgoff, "KGSL memstore pgoff (load-time geometry)");
module_param_cb(shadow_size, &geometry_ops, &shadow_size, 0644);
MODULE_PARM_DESC(shadow_size, "KGSL memstore size in bytes (load-time geometry)");

/* Cached /dev/kgsl-3d0 rdev (learned from kernel inode->i_rdev, never userspace) */
static atomic_t kgsl_rdev = ATOMIC_INIT(0);

/* Cached real KGSL memstore pages with explicit get_page() refs */
static DEFINE_SPINLOCK(orig_pages_lock);
static struct page *orig_shadow_pages[KGSL_MAX_SHADOW_PAGES];
static bool memstore_changed;
static atomic64_t memstore_change_hits = ATOMIC64_INIT(0);

/* Permanent fail-closed read-only zero page used if OOM prevents per-mm alloc */
static struct page *fallback_zero_page;

/* Lifecycle & unload quiesce barriers */
static bool timer_ready;
static bool unloading;
static atomic_t inflight_inserts = ATOMIC_INIT(0);
static DECLARE_COMPLETION(inflight_done);

/* Adaptive demand-driven sync timer */
static struct timer_list sync_timer;
static atomic_t sync_idle_ticks = ATOMIC_INIT(0);

/* Double-buffered RCU AppID bitmap (10000..19999, 1.25KB/table, O(1) lock-free lookup) */
struct kgsl_appid_bitmap {
	DECLARE_BITMAP(bits, KGSL_APPID_BITMAP_BITS);
	u32 count;
	bool enabled;
	u32 mode;
	u32 min_uid;
};

static struct kgsl_appid_bitmap uid_tables[2];
static struct kgsl_appid_bitmap uid_staging, uid_direct;
static struct kgsl_appid_bitmap __rcu *active_uid_bm = &uid_tables[0];
static DEFINE_MUTEX(uid_write_mutex);
static bool stage_invalid, stage_open;

/* Per-mm private zeroed shadow page set + owned drawctxt IDs */
struct kgsl_mm_shadow {
	struct hlist_node node;
	struct list_head free_list;
	struct mm_struct *mm;
	u32 uid;
	struct page *pages[KGSL_MAX_SHADOW_PAGES];
	DECLARE_BITMAP(owned_ctx, KGSL_CTX_BITS);
	bool policy_pinned; /* first memstore fault, not first context create */
	bool isolated;
	bool fallback_used;
	unsigned int owned_ctx_count;
	unsigned int syncable_ctx_count;
};

static DEFINE_SPINLOCK(mm_ht_lock);
static DECLARE_BITMAP(syncable_ctx, KGSL_CTX_BITS);
/* One memstore slot has one current tracked owner. Epoch is a module-local
 * cookie, not a claim about the driver's private generation or context limit. */
struct ctx_owner {
	struct kgsl_mm_shadow *entry;
	u64 epoch;
};
static struct ctx_owner ctx_owners[KGSL_CTX_BITS];
static u64 next_ctx_epoch;
static atomic64_t reused_ctxs = ATOMIC64_INIT(0);
static atomic64_t stale_destroy_rets = ATOMIC64_INIT(0);
static struct delayed_work reap_work;
static atomic64_t reaped_mms = ATOMIC64_INIT(0);
static atomic64_t invalid_ctxs = ATOMIC64_INIT(0);
static atomic64_t destroy_errors = ATOMIC64_INIT(0);
static DEFINE_HASHTABLE(mm_shadow_ht, KGSL_MM_HT_BITS);
static atomic_t active_mm_count  = ATOMIC_INIT(0);
static atomic_t active_ctx_count = ATOMIC_INIT(0);
static atomic_t active_sync_ctx_count = ATOMIC_INIT(0);
static atomic_t active_private_mm_count = ATOMIC_INIT(0);
static atomic_t pending_policy_mm_count = ATOMIC_INIT(0);
static atomic_t fallback_mm_count = ATOMIC_INIT(0);
static atomic64_t policy_updates = ATOMIC64_INIT(0);
static atomic64_t timer_callbacks = ATOMIC64_INIT(0);
static atomic64_t emergency_allocs = ATOMIC64_INIT(0);
static atomic64_t policy_alloc_failures = ATOMIC64_INIT(0);

/* Deferred release queues (drained in 32-pointer batches to keep stack <= 256B) */
static DEFINE_SPINLOCK(free_list_lock);
static LIST_HEAD(pending_free_list);
static struct page *deferred_put_pages[KGSL_DEFER_PUT_CAP];
static unsigned int deferred_put_count;
static bool free_work_queued;
static struct work_struct free_work;

/* Pre-allocated zeroed 4K page pool (refilled asynchronously with GFP_KERNEL) */
static DEFINE_SPINLOCK(pool_lock);
static struct page *page_pool[KGSL_POOL_TARGET];
static unsigned int pool_count;
static struct page *emergency_pool[KGSL_EMERGENCY_TARGET];
static unsigned int emergency_count;
static struct kgsl_mm_shadow *entry_pool[KGSL_ENTRY_POOL_TARGET];
static unsigned int entry_pool_count;
static struct work_struct pool_refill_work;

/* Probe registration flags */
static bool krp_vm_ins_page_ok;
static bool krp_exit_mmap_ok;
static bool krp_drawctxt_create_ok;
static bool krp_drawctxt_destroy_ok;
static bool kp_gpu_cmd_ok;

static bool isolation_ready(void)
{
	return !READ_ONCE(memstore_changed) &&
		READ_ONCE(krp_vm_ins_page_ok) && READ_ONCE(krp_exit_mmap_ok) &&
		(!READ_ONCE(sync_own_ctx) ||
		 (READ_ONCE(krp_drawctxt_create_ok) && READ_ONCE(krp_drawctxt_destroy_ok)));
}

/* Telemetry counters */
static atomic64_t hits_vm_ins_page   = ATOMIC64_INIT(0);
static atomic64_t hits_fallback_zero = ATOMIC64_INIT(0);
static atomic64_t hits_ctx_create    = ATOMIC64_INIT(0);
static atomic64_t hits_ctx_destroy   = ATOMIC64_INIT(0);
static atomic64_t hits_gpu_kick      = ATOMIC64_INIT(0);
static atomic64_t hits_timer_sync    = ATOMIC64_INIT(0);
static atomic64_t hits_timer_idle    = ATOMIC64_INIT(0);
static atomic64_t hits_mm_cleanup    = ATOMIC64_INIT(0);
static atomic64_t alloc_failures     = ATOMIC64_INIT(0);
static atomic64_t fallback_untracked_events = ATOMIC64_INIT(0);
static atomic64_t deferred_put_inline    = ATOMIC64_INIT(0);

static struct proc_dir_entry *proc_dir;

static inline u32 get_current_uid_val(void)
{
	return __kuid_val(current_uid());
}

static inline unsigned long ms_to_delay_jiffies(unsigned int ms)
{
	if (ms < 1)
		ms = 1;
	else if (ms > KGSL_IDLE_MAX_MS)
		ms = KGSL_IDLE_MAX_MS;
	return max_t(unsigned long, 1UL, msecs_to_jiffies(ms));
}

static void kick_sync_timer(void)
{
	unsigned int base_ms;

	if (!READ_ONCE(timer_ready) || READ_ONCE(unloading) ||
	    READ_ONCE(memstore_changed) || !READ_ONCE(sync_own_ctx))
		return;

	if (atomic_read(&active_sync_ctx_count) <= 0)
		return;

	atomic_set(&sync_idle_ticks, 0);
	base_ms = READ_ONCE(sync_interval_ms);
	if (base_ms < 1)
		base_ms = 1;
	else if (base_ms > 100)
		base_ms = 100;

	/* Pull forward any backed-off timer to base_ms immediately without delaying earlier expiries */
	timer_reduce(&sync_timer, jiffies + ms_to_delay_jiffies(base_ms));
}

/* Detect a different physical page for an already cached index. Without
 * driver generation metadata we cannot mix the two sets of memstore pages. */
static void cache_orig_shadow_page(unsigned int page_idx, struct page *orig_page)
{
	struct page *cached;
	unsigned long flags;

	if (!orig_page || page_idx >= KGSL_MAX_SHADOW_PAGES)
		return;
	cached = READ_ONCE(orig_shadow_pages[page_idx]);
	if (likely(cached == orig_page))
		return;
	spin_lock_irqsave(&orig_pages_lock, flags);
	cached = orig_shadow_pages[page_idx];
	if (cached && cached != orig_page) {
		if (!READ_ONCE(memstore_changed)) {
			WRITE_ONCE(memstore_changed, true);
			atomic64_inc(&memstore_change_hits);
			pr_warn_ratelimited(MOD_NAME ": memstore changed; reboot required\n");
		}
	} else if (!cached && !READ_ONCE(memstore_changed) && !READ_ONCE(unloading)) {
		get_page(orig_page);
		WRITE_ONCE(orig_shadow_pages[page_idx], orig_page);
	}
	spin_unlock_irqrestore(&orig_pages_lock, flags);
}

static void release_orig_shadow_pages(void)
{
	struct page *to_put[KGSL_MAX_SHADOW_PAGES];
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&orig_pages_lock, flags);
	for (i = 0; i < KGSL_MAX_SHADOW_PAGES; i++) {
		to_put[i] = orig_shadow_pages[i];
		WRITE_ONCE(orig_shadow_pages[i], NULL);
	}
	spin_unlock_irqrestore(&orig_pages_lock, flags);

	for (i = 0; i < KGSL_MAX_SHADOW_PAGES; i++) {
		if (to_put[i])
			put_page(to_put[i]);
	}
}

/* ---------- Page Pool & Batched Deferred Release ---------- */

/* Refill the emergency and metadata reserves before the ordinary page pool.
 * Reclaimable allocation stays in workqueue context, never in a probe. */
static void pool_refill_fn(struct work_struct *work)
{
	struct page *p;
	struct kgsl_mm_shadow *e;
	unsigned long flags;
	bool need_emergency, need_entry, need_page, progress;

	for (;;) {
		if (READ_ONCE(unloading))
			break;
		spin_lock_irqsave(&pool_lock, flags);
		need_emergency = emergency_count < KGSL_EMERGENCY_TARGET;
		need_entry = entry_pool_count < KGSL_ENTRY_POOL_TARGET;
		need_page = pool_count < KGSL_POOL_TARGET;
		spin_unlock_irqrestore(&pool_lock, flags);
		progress = false;
		if (need_entry) {
			e = kzalloc(sizeof(*e), GFP_KERNEL);
			if (e) {
				spin_lock_irqsave(&pool_lock, flags);
				if (!READ_ONCE(unloading) && entry_pool_count < KGSL_ENTRY_POOL_TARGET) {
					entry_pool[entry_pool_count++] = e;
					e = NULL;
					progress = true;
				}
				spin_unlock_irqrestore(&pool_lock, flags);
				kfree(e);
			}
		}
		if (need_emergency || need_page) {
			p = alloc_page(GFP_KERNEL | __GFP_ZERO);
			if (p) {
				spin_lock_irqsave(&pool_lock, flags);
				if (!READ_ONCE(unloading)) {
					if (emergency_count < KGSL_EMERGENCY_TARGET) {
						emergency_pool[emergency_count++] = p;
						p = NULL;
						progress = true;
					} else if (pool_count < KGSL_POOL_TARGET) {
						page_pool[pool_count++] = p;
						p = NULL;
						progress = true;
					}
				}
				spin_unlock_irqrestore(&pool_lock, flags);
				if (p)
					__free_page(p);
			}
		}
		if (!progress)
			break;
	}
}

static struct kgsl_mm_shadow *pool_pop_entry_atomic(void)
{
	struct kgsl_mm_shadow *e;
	unsigned long flags;
	bool refill = false;

	/* Use ordinary atomic allocation first, preserve the metadata reserve. */
	e = kzalloc(sizeof(*e), GFP_ATOMIC);
	if (e)
		return e;
	spin_lock_irqsave(&pool_lock, flags);
	if (entry_pool_count)
		e = entry_pool[--entry_pool_count];
	refill = entry_pool_count < KGSL_ENTRY_POOL_TARGET;
	spin_unlock_irqrestore(&pool_lock, flags);
	if (refill && !READ_ONCE(unloading))
		schedule_work(&pool_refill_work);
	if (!e)
		atomic64_inc(&alloc_failures);
	return e;
}

static struct page *pool_pop_page_atomic(void)
{
	struct page *p = NULL;
	unsigned long flags;
	bool need_refill = false;

	spin_lock_irqsave(&pool_lock, flags);
	if (pool_count)
		p = page_pool[--pool_count];
	need_refill = pool_count < KGSL_POOL_TARGET / 2 ||
		      emergency_count < KGSL_EMERGENCY_TARGET;
	spin_unlock_irqrestore(&pool_lock, flags);

	if (!p)
		p = alloc_page(GFP_ATOMIC | __GFP_ZERO);
	if (!p) {
		spin_lock_irqsave(&pool_lock, flags);
		if (emergency_count)
			p = emergency_pool[--emergency_count];
		spin_unlock_irqrestore(&pool_lock, flags);
		if (p)
			atomic64_inc(&emergency_allocs);
		else
			atomic64_inc(&alloc_failures);
		need_refill = true;
	}
	if (need_refill && !READ_ONCE(unloading))
		schedule_work(&pool_refill_work);
	return p;
}

static bool arm_free_work_locked(void)
{
	if (free_work_queued)
		return false;
	free_work_queued = true;
	return true;
}

static void queue_deferred_put_page(struct page *page)
{
	unsigned long flags;
	bool queued = false, start = false;

	if (!page)
		return;

	spin_lock_irqsave(&free_list_lock, flags);
	if (deferred_put_count < KGSL_DEFER_PUT_CAP) {
		deferred_put_pages[deferred_put_count++] = page;
		queued = true;
		start = arm_free_work_locked();
	}
	spin_unlock_irqrestore(&free_list_lock, flags);

	if (start)
		schedule_work(&free_work);
	if (!queued) {
		atomic64_inc(&deferred_put_inline);
		put_page(page);
	}
}

static void release_entry_pages(struct kgsl_mm_shadow *entry)
{
	unsigned int i;

	for (i = 0; i < KGSL_MAX_SHADOW_PAGES; i++) {
		if (entry->pages[i])
			put_page(entry->pages[i]);
	}
	mmdrop(entry->mm);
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
		if (list_empty(&local_list) && local_cnt == 0) {
			free_work_queued = false;
			spin_unlock_irqrestore(&free_list_lock, flags);
			break;
		}
		spin_unlock_irqrestore(&free_list_lock, flags);

		for (i = 0; i < local_cnt; i++)
			put_page(local_pages[i]);

		list_for_each_entry_safe(entry, tmp, &local_list, free_list) {
			list_del(&entry->free_list);
			release_entry_pages(entry);
		}
	}
}

/* ---------- Own-Context 40B Slot Sync (dirty-check + cross-page split) ---------- */

/* Geometry is immutable after init. Bound bitmap traversal to the number
 * of complete slots in the configured memstore, not the largest allocation. */
static inline unsigned int configured_slot_limit(void)
{
	return min_t(unsigned long, READ_ONCE(shadow_size) /
		     KGSL_MEMSTORE_SLOT_SIZE, KGSL_CTX_BITS);
}

static inline bool sync_slot_chunk_locked(struct kgsl_mm_shadow *entry,
					   unsigned int page_idx, unsigned int off,
					   unsigned int len, bool zero_out)
{
	struct page *dst_page = entry->pages[page_idx];
	u8 *dst_va;
	struct page *src_page;
	const u8 *src_va;

	if (!dst_page)
		return false;

	dst_va = (u8 *)page_address(dst_page) + off;
	if (zero_out) {
		memset(dst_va, 0, len);
		return true;
	}

	src_page = READ_ONCE(orig_shadow_pages[page_idx]);
	if (!src_page)
		return false;

	src_va = (const u8 *)page_address(src_page) + off;
	if (!memcmp(dst_va, src_va, len))
		return false;

	memcpy(dst_va, src_va, len);
	return true;
}

/* Caller has checked slot ID against configured_slot_limit(). The slot
 * is 40 bytes and a page >= 4 KiB: it spans at most two pages. */
static inline bool sync_slot_copy_locked(struct kgsl_mm_shadow *entry, u32 id,
					  bool zero_out)
{
	unsigned long off = (unsigned long)id * KGSL_MEMSTORE_SLOT_SIZE;
	unsigned int page_idx = (unsigned int)(off >> PAGE_SHIFT);
	unsigned int page_off = (unsigned int)(off & (PAGE_SIZE - 1));
	unsigned int first;
	bool changed;

	/* Keep the original reset guard on every individual slot. */
	if (!zero_out && READ_ONCE(memstore_changed))
		return false;

	if (likely(page_off <= PAGE_SIZE - KGSL_MEMSTORE_SLOT_SIZE))
		return sync_slot_chunk_locked(entry, page_idx, page_off,
					      KGSL_MEMSTORE_SLOT_SIZE, zero_out);

	first = PAGE_SIZE - page_off;
	changed = sync_slot_chunk_locked(entry, page_idx, page_off, first, zero_out);
	changed |= sync_slot_chunk_locked(entry, page_idx + 1, 0,
					  KGSL_MEMSTORE_SLOT_SIZE - first, zero_out);
	return changed;
}

static bool sync_single_slot_locked(struct kgsl_mm_shadow *entry, u32 ctx_id,
				    bool zero_out)
{
	if (ctx_id >= configured_slot_limit())
		return false;

	return sync_slot_copy_locked(entry, ctx_id, zero_out);
}

/* All membership changes are serialized by mm_ht_lock. A slot is eligible
 * only when its current owner has at least one mapped chunk. */
static inline bool slot_has_mapping(struct kgsl_mm_shadow *entry, u32 id)
{
	unsigned long start = (unsigned long)id * KGSL_MEMSTORE_SLOT_SIZE;
	unsigned int first = start >> PAGE_SHIFT;
	unsigned int last = (start + KGSL_MEMSTORE_SLOT_SIZE - 1) >> PAGE_SHIFT;

	return entry->pages[first] || (first != last && entry->pages[last]);
}

static void set_syncable_locked(struct kgsl_mm_shadow *entry, u32 id, bool ready)
{
	bool old = test_bit(id, syncable_ctx);

	if (old == ready)
		return;
	if (ready) {
		__set_bit(id, syncable_ctx);
		entry->syncable_ctx_count++;
		atomic_inc(&active_sync_ctx_count);
	} else {
		__clear_bit(id, syncable_ctx);
		entry->syncable_ctx_count--;
		atomic_dec(&active_sync_ctx_count);
	}
}

/* Include slots crossing either edge, but no slots disjoint from this page. */
static inline unsigned int page_first_slot(unsigned int page_idx)
{
	return ((unsigned long)page_idx << PAGE_SHIFT) / KGSL_MEMSTORE_SLOT_SIZE;
}

static inline unsigned int page_end_slot(unsigned int page_idx)
{
	unsigned long end = ((unsigned long)page_idx + 1) << PAGE_SHIFT;
	return min_t(unsigned long, (end + KGSL_MEMSTORE_SLOT_SIZE - 1) /
		     KGSL_MEMSTORE_SLOT_SIZE, configured_slot_limit());
}

/* A newly installed page can make additional owned slots eligible.
 * Mark only the intersection; the subsequent fault sync still services
 * ALL of this mm's mapped slots before returning to the original driver. */
static void mark_fault_page_syncable_locked(struct kgsl_mm_shadow *entry,
					   unsigned int page_idx)
{
	unsigned long id = page_first_slot(page_idx);
	unsigned int end = page_end_slot(page_idx), added = 0;

	if (!READ_ONCE(sync_own_ctx) || READ_ONCE(memstore_changed) ||
	    !entry->owned_ctx_count)
		return;
	for_each_set_bit_from(id, entry->owned_ctx, end) {
		if (!test_bit(id, syncable_ctx)) {
			__set_bit(id, syncable_ctx);
			added++;
		}
	}
	/* New-page membership is installed under one lock; publish the counter
	 * once instead of performing an atomic RMW for every eligible slot. */
	if (added) {
		entry->syncable_ctx_count += added;
		atomic_add(added, &active_sync_ctx_count);
	}
}

/* Limit a lock hold to at most 32 owned slot visits. Small entries complete
 * in the first lock hold; large entries continue in the SAME fault call.
 * No deferred sync or timer wait is introduced by page-local eligibility. */
static unsigned long sync_owned_batch_locked(struct kgsl_mm_shadow *entry,
					     unsigned long id)
{
	unsigned int limit = configured_slot_limit(), n;

	if (!READ_ONCE(sync_own_ctx) || READ_ONCE(memstore_changed) ||
	    READ_ONCE(unloading) || !entry->syncable_ctx_count)
		return limit;
	for (n = 0; n < KGSL_SYNC_BATCH && id < limit; n++, id++) {
		id = find_next_bit(entry->owned_ctx, limit, id);
		if (id >= limit)
			break;
		if (test_bit(id, syncable_ctx))
			sync_slot_copy_locked(entry, id, false);
	}
	return id;
}

/* A slot is considered only while its current owner is locked. Drop the
 * lock between bounded batches; no entry pointer survives an unlock. */
static bool sync_mapped_slots(void)
{
	unsigned long id = 0, flags;
	unsigned int limit = configured_slot_limit(), n;
	struct kgsl_mm_shadow *entry;
	bool changed = false;

	while (id < limit) {
		spin_lock_irqsave(&mm_ht_lock, flags);
		for (n = 0; n < KGSL_SYNC_BATCH; n++, id++) {
			id = find_next_bit(syncable_ctx, limit, id);
			if (id >= limit)
				break;
			entry = ctx_owners[id].entry;
			if (entry && atomic_read(&entry->mm->mm_users) > 0)
				changed |= sync_slot_copy_locked(entry, id, false);
		}
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		if (READ_ONCE(memstore_changed) || READ_ONCE(unloading))
			break;
	}
	return changed;
}

static void sync_timer_fn(struct timer_list *t)
{
	unsigned int idle_cnt, next_ms, base_ms;
	bool any_changed;

	if (!READ_ONCE(timer_ready) || READ_ONCE(unloading) ||
	    READ_ONCE(memstore_changed) || !READ_ONCE(sync_own_ctx) ||
	    atomic_read(&active_sync_ctx_count) <= 0)
		return;

	atomic64_inc(&timer_callbacks);
	any_changed = sync_mapped_slots();

	base_ms = READ_ONCE(sync_interval_ms);
	if (base_ms < 1)
		base_ms = 1;
	else if (base_ms > 100)
		base_ms = 100;

	if (any_changed) {
		atomic64_inc(&hits_timer_sync);
		atomic_set(&sync_idle_ticks, 0);
		next_ms = base_ms;
	} else {
		idle_cnt = (unsigned int)atomic_inc_return(&sync_idle_ticks);
		if (idle_cnt <= KGSL_IDLE_FAST_TICKS) {
			next_ms = base_ms;
		} else {
			unsigned int shift = min_t(unsigned int,
						   idle_cnt - KGSL_IDLE_FAST_TICKS, 6U);
			next_ms = min_t(unsigned int, base_ms << shift, KGSL_IDLE_MAX_MS);
			if (next_ms >= KGSL_IDLE_MAX_MS)
				atomic64_inc(&hits_timer_idle);
		}
	}

	if (READ_ONCE(timer_ready) && !READ_ONCE(unloading) &&
	    !READ_ONCE(memstore_changed) && READ_ONCE(sync_own_ctx) && atomic_read(&active_sync_ctx_count) > 0)
		timer_reduce(&sync_timer, jiffies + ms_to_delay_jiffies(next_ms));
}

/* ---------- UID & VMA Matching ---------- */

/* SDK sandbox IDs are separate identities. Inheritance is explicit and off
 * by default. Isolated/zygote UIDs have no arithmetic owner mapping. */
static bool inherit_sdk_sandbox;
module_param(inherit_sdk_sandbox, bool, 0400);
MODULE_PARM_DESC(inherit_sdk_sandbox, "Opt-in SDK sandbox policy inheritance (default 0)");

static inline u32 rule_appid(u32 app_id)
{
	if (app_id >= 20000U && app_id <= 29999U && READ_ONCE(inherit_sdk_sandbox))
		return app_id - 10000U;
	return app_id;
}

/* Whole-policy RCU snapshot: readers see old or new mode, threshold, enable
 * and bitmap together. The inactive buffer is reused after a grace period. */
static void publish_uid_policy_locked(struct kgsl_appid_bitmap *candidate)
{
	struct kgsl_appid_bitmap *cur, *next;

	cur = rcu_dereference_protected(active_uid_bm,
					lockdep_is_held(&uid_write_mutex));
	if (cur->count == candidate->count && cur->enabled == candidate->enabled &&
	    cur->mode == candidate->mode && cur->min_uid == candidate->min_uid &&
	    !memcmp(cur->bits, candidate->bits, sizeof(cur->bits)))
		return;
	next = (cur == &uid_tables[0]) ? &uid_tables[1] : &uid_tables[0];
	*next = *candidate;
	rcu_assign_pointer(active_uid_bm, next);
	WRITE_ONCE(enabled, next->enabled);
	WRITE_ONCE(mode, next->mode);
	WRITE_ONCE(min_uid, next->min_uid);
	atomic64_inc(&policy_updates);
	synchronize_rcu();
}

static void snapshot_uid_direct_locked(void)
{
	uid_direct = *rcu_dereference_protected(active_uid_bm,
					lockdep_is_held(&uid_write_mutex));
}

static int stage_uids_csv_locked(const char *csv)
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

		app_id = raw_uid % KGSL_AID_USER_OFFSET;
		if (app_id >= KGSL_AID_APP_START && app_id <= KGSL_AID_APP_END) {
			u32 idx = app_id - KGSL_AID_APP_START;

			if (!test_bit(idx, uid_staging.bits)) {
				__set_bit(idx, uid_staging.bits);
				uid_staging.count++;
			}
		}
	}

	kfree(kbuf);
	return err;
}

static inline bool uid_policy_matches(const struct kgsl_appid_bitmap *bm, u32 uid)
{
	u32 app_id = uid % KGSL_AID_USER_OFFSET;
	u32 rule = rule_appid(app_id);
	bool match = rule >= KGSL_AID_APP_START && rule <= KGSL_AID_APP_END &&
		test_bit(rule - KGSL_AID_APP_START, bm->bits);

	return bm->mode == MODE_WHITELIST ? match :
	       app_id >= bm->min_uid && !match;
}

static bool should_track_uid(u32 uid)
{
	struct kgsl_appid_bitmap *bm;
	bool match;

	rcu_read_lock();
	bm = rcu_dereference(active_uid_bm);
	match = uid_policy_matches(bm, uid);
	rcu_read_unlock();
	return match;
}

static bool should_isolate_uid(u32 uid)
{
	struct kgsl_appid_bitmap *bm;
	bool isolate;

	if (!isolation_ready())
		return false;
	rcu_read_lock();
	bm = rcu_dereference(active_uid_bm);
	isolate = bm->enabled && uid_policy_matches(bm, uid);
	rcu_read_unlock();
	return isolate;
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

/* ---------- Per-mm Shadow Table ---------- */

static struct kgsl_mm_shadow *find_mm_shadow_locked(struct mm_struct *mm)
{
	struct kgsl_mm_shadow *entry;

	hash_for_each_possible(mm_shadow_ht, entry, node, (unsigned long)mm) {
		if (entry->mm == mm)
			return entry;
	}
	return NULL;
}

static void sync_remaining_mm_slots(struct mm_struct *mm, unsigned long id)
{
	unsigned int limit = configured_slot_limit();
	struct kgsl_mm_shadow *entry;
	unsigned long flags;

	while (id < limit && !READ_ONCE(memstore_changed) && !READ_ONCE(unloading)) {
		spin_lock_irqsave(&mm_ht_lock, flags);
		entry = find_mm_shadow_locked(mm);
		if (!entry || !entry->isolated)
			id = limit;
		else
			id = sync_owned_batch_locked(entry, id);
		spin_unlock_irqrestore(&mm_ht_lock, flags);
	}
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

/* Only published entries take a structural mm reference. Never pin mm_users.
 * This prevents address reuse even if an exit_mmap return probe is missed.
 * Final mmdrop runs in process context, outside mm_ht_lock.
 */
static void publish_mm_locked(struct kgsl_mm_shadow *entry)
{
	mmgrab(entry->mm);
	atomic_inc(&pending_policy_mm_count);
	hash_add(mm_shadow_ht, &entry->node, (unsigned long)entry->mm);
	if (atomic_inc_return(&active_mm_count) == 1)
		schedule_delayed_work(&reap_work, 60 * HZ);
}

/* Pending contexts may be created while disabled, or under a now obsolete
 * policy. If the FIRST mapping is pass-through, discard this bookkeeping.
 * No private pages exist yet. Detach uses the same ownership cleanup. */
static void clear_owned_ctx_locked(struct kgsl_mm_shadow *entry)
{
	unsigned long id;

	for_each_set_bit(id, entry->owned_ctx, configured_slot_limit()) {
		if (ctx_owners[id].entry == entry) {
			set_syncable_locked(entry, id, false);
			ctx_owners[id].entry = NULL;
		}
	}
	atomic_sub((int)entry->owned_ctx_count, &active_ctx_count);
	bitmap_zero(entry->owned_ctx, KGSL_CTX_BITS);
	entry->owned_ctx_count = 0;
}

static void pin_mm_policy_locked(struct kgsl_mm_shadow *entry, u32 uid)
{
	if (entry->policy_pinned)
		return;
	entry->uid = uid;
	entry->isolated = should_isolate_uid(uid);
	entry->policy_pinned = true;
	atomic_dec(&pending_policy_mm_count);
	if (entry->isolated)
		atomic_inc(&active_private_mm_count);
	else
		clear_owned_ctx_locked(entry);
}

static void detach_mm_locked(struct kgsl_mm_shadow *entry)
{
	clear_owned_ctx_locked(entry);
	hash_del(&entry->node);
	atomic_dec(&active_mm_count);
	if (!entry->policy_pinned)
		atomic_dec(&pending_policy_mm_count);
	else if (entry->isolated)
		atomic_dec(&active_private_mm_count);
	if (entry->fallback_used)
		atomic_dec(&fallback_mm_count);
}

/* A deferrable backstop for missed exits. Scan one bucket per lock hold. */
static void reap_dead_mm_fn(struct work_struct *work)
{
	struct kgsl_mm_shadow *entry, *tmp;
	struct hlist_node *next;
	unsigned int bkt;
	unsigned long flags;
	LIST_HEAD(dead);

	for (bkt = 0; bkt < HASH_SIZE(mm_shadow_ht); bkt++) {
		spin_lock_irqsave(&mm_ht_lock, flags);
		hlist_for_each_entry_safe(entry, next, &mm_shadow_ht[bkt], node) {
			if (atomic_read(&entry->mm->mm_users))
				continue;
			detach_mm_locked(entry);
			list_add_tail(&entry->free_list, &dead);
			atomic64_inc(&reaped_mms);
		}
		spin_unlock_irqrestore(&mm_ht_lock, flags);
	}
	list_for_each_entry_safe(entry, tmp, &dead, free_list) {
		list_del(&entry->free_list);
		release_entry_pages(entry);
	}
	if (!READ_ONCE(unloading) && atomic_read(&active_mm_count) > 0)
		schedule_delayed_work(&reap_work, 60 * HZ);
}

static void drop_slot_locked(u32 id)
{
	struct kgsl_mm_shadow *entry = ctx_owners[id].entry;

	if (!entry)
		return;
	sync_single_slot_locked(entry, id, true);
	set_syncable_locked(entry, id, false);
	ctx_owners[id].entry = NULL;
	if (test_bit(id, entry->owned_ctx)) {
		__clear_bit(id, entry->owned_ctx);
		entry->owned_ctx_count--;
		atomic_dec(&active_ctx_count);
	}
}

static bool epoch_matches(u64 expected, u64 actual)
{
	return expected && expected == actual;
}

static u64 next_epoch_locked(u32 id)
{
	if (!++next_ctx_epoch)
		++next_ctx_epoch;
	ctx_owners[id].epoch = next_ctx_epoch;
	return next_ctx_epoch;
}

static void mm_add_owned_ctx(struct mm_struct *mm, u32 ctx_id)
{
	struct kgsl_mm_shadow *entry, *fresh = NULL;
	unsigned long flags;
	u64 epoch;
	bool need_kick = false;

	if (!mm || READ_ONCE(unloading) || READ_ONCE(memstore_changed))
		return;
	if (ctx_id >= configured_slot_limit()) {
		atomic64_inc(&invalid_ctxs);
		return;
	}
	spin_lock_irqsave(&mm_ht_lock, flags);
	if (ctx_owners[ctx_id].entry) {
		drop_slot_locked(ctx_id);
		atomic64_inc(&reused_ctxs);
	}
	epoch = next_epoch_locked(ctx_id);
	entry = find_mm_shadow_locked(mm);
	if (!entry) {
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		fresh = pool_pop_entry_atomic();
		if (!fresh)
			return;
		fresh->mm = mm;
		fresh->uid = get_current_uid_val();
		INIT_LIST_HEAD(&fresh->free_list);
		spin_lock_irqsave(&mm_ht_lock, flags);
		/* A newer create may have completed while allocating. */
		if (!epoch_matches(epoch, ctx_owners[ctx_id].epoch) ||
		    READ_ONCE(unloading) || READ_ONCE(memstore_changed)) {
			spin_unlock_irqrestore(&mm_ht_lock, flags);
			kfree(fresh);
			return;
		}
		entry = find_mm_shadow_locked(mm);
		if (!entry) {
			entry = fresh;
			fresh = NULL;
			publish_mm_locked(entry);
		}
	}
	if (entry->policy_pinned && !entry->isolated) {
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		kfree(fresh);
		return;
	}
	ctx_owners[ctx_id].entry = entry;
	if (!test_bit(ctx_id, entry->owned_ctx)) {
		__set_bit(ctx_id, entry->owned_ctx);
		entry->owned_ctx_count++;
		atomic_inc(&active_ctx_count);
	}
	if (entry->isolated && READ_ONCE(sync_own_ctx) && slot_has_mapping(entry, ctx_id)) {
		set_syncable_locked(entry, ctx_id, true);
		sync_single_slot_locked(entry, ctx_id, false);
	}
	/* Match the 1.7.2 wake condition for eligible creates, even if
	 * their own memstore page has not been installed yet. */
	need_kick = atomic_read(&active_sync_ctx_count) > 0 &&
		(entry->isolated || should_track_uid(entry->uid));
	spin_unlock_irqrestore(&mm_ht_lock, flags);
	kfree(fresh);
	if (need_kick)
		kick_sync_timer();
}

static u64 current_ctx_epoch(struct mm_struct *mm, u32 id)
{
	u64 epoch = 0;
	unsigned long flags;

	if (!mm || id >= KGSL_CTX_BITS)
		return 0;
	spin_lock_irqsave(&mm_ht_lock, flags);
	if (ctx_owners[id].entry && ctx_owners[id].entry->mm == mm)
		epoch = ctx_owners[id].epoch;
	spin_unlock_irqrestore(&mm_ht_lock, flags);
	return epoch;
}

static bool mm_del_owned_ctx(struct mm_struct *mm, u32 id, u64 epoch)
{
	unsigned long flags;
	bool removed = false;

	if (!mm || id >= KGSL_CTX_BITS || !epoch)
		return false;
	spin_lock_irqsave(&mm_ht_lock, flags);
	if (ctx_owners[id].entry && ctx_owners[id].entry->mm == mm &&
	    epoch_matches(epoch, ctx_owners[id].epoch)) {
		drop_slot_locked(id);
		removed = true;
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);
	return removed;
}

/* Preserve contexts created before the first memstore fault, including
 * during disabled startup. Pin only when the first mapping is attempted.
 * Once pinned, do not mix private and original pages in an existing mm. */
static int mm_mapping_policy(struct mm_struct *mm, u32 uid, bool *isolated)
{
	struct kgsl_mm_shadow *entry, *fresh = NULL;
	unsigned long flags;

	if (!mm)
		return -EINVAL;
	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	if (!entry) {
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		fresh = pool_pop_entry_atomic();
		if (!fresh)
			return -ENOMEM;
		fresh->mm = mm;
		fresh->uid = uid;
		INIT_LIST_HEAD(&fresh->free_list);
		spin_lock_irqsave(&mm_ht_lock, flags);
		entry = find_mm_shadow_locked(mm);
		if (!entry) {
			entry = fresh;
			fresh = NULL;
			publish_mm_locked(entry);
		}
	}
	pin_mm_policy_locked(entry, uid);
	*isolated = entry->isolated;
	spin_unlock_irqrestore(&mm_ht_lock, flags);
	kfree(fresh);
	return 0;
}

/* The last-resort shared page must never be changed in-place: it can already
 * be mapped in other mms. Flag affected sessions so userspace can reopen KGSL
 * or restart the app. A subsequent fault may allocate a real private page. */
static struct page *fallback_for_mm(struct mm_struct *mm)
{
	struct kgsl_mm_shadow *entry;
	unsigned long flags;

	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	if (entry) {
		if (!entry->fallback_used) {
			entry->fallback_used = true;
			atomic_inc(&fallback_mm_count);
		}
	} else {
		atomic64_inc(&fallback_untracked_events);
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);
	return pin_fallback_zero_page();
}

static struct page *get_or_alloc_priv_page_pinned(struct mm_struct *mm,
						  unsigned int page_idx)
{
	struct kgsl_mm_shadow *entry;
	struct page *new_page, *ret_page;
	unsigned long flags, next_id;

	if (page_idx >= KGSL_MAX_SHADOW_PAGES || !mm)
		return fallback_for_mm(mm);
	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	if (entry && entry->isolated && entry->pages[page_idx]) {
		ret_page = entry->pages[page_idx];
		next_id = sync_owned_batch_locked(entry, 0);
		get_page(ret_page);
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		/* The page and caller's mm remain live, but not the entry pointer. */
		sync_remaining_mm_slots(mm, next_id);
		kick_sync_timer();
		return ret_page;
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	new_page = pool_pop_page_atomic();
	if (!new_page)
		return fallback_for_mm(mm);
	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	if (!entry || !entry->isolated) {
		spin_unlock_irqrestore(&mm_ht_lock, flags);
		put_page(new_page);
		return fallback_for_mm(mm);
	}
	if (!entry->pages[page_idx]) {
		entry->pages[page_idx] = new_page;
		new_page = NULL;
		mark_fault_page_syncable_locked(entry, page_idx);
	}
	/* Re-synchronize ALL currently mapped owned slots before mapping the
	 * faulted page, as in 1.7.2. Do not wait for a backed-off timer. */
	next_id = sync_owned_batch_locked(entry, 0);
	ret_page = entry->pages[page_idx];
	get_page(ret_page);
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	if (new_page)
		put_page(new_page);
	sync_remaining_mm_slots(mm, next_id);
	kick_sync_timer();
	return ret_page;
}

/* ---------- Verified Single-Path Kretprobe: vm_insert_page ---------- */

struct insert_page_krp_data {
	struct page *held_page;
};

static int krp_vm_insert_page_entry(struct kretprobe_instance *ri,
				    struct pt_regs *regs)
{
	struct insert_page_krp_data *data = (struct insert_page_krp_data *)ri->data;
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[0];
	unsigned long addr = regs->regs[1];
	struct page *orig_page = (struct page *)regs->regs[2];
	unsigned int page_idx = 0;
	struct page *priv_page;
	bool isolated;
	int policy_ret;

	data->held_page = NULL;

	if (READ_ONCE(unloading))
		return 1;

	if (!is_target_shadow_vma(vma, addr, &page_idx))
		return 1;

	/* Cache real memstore page with explicit get_page() ref */
	cache_orig_shadow_page(page_idx, orig_page);

	if (!isolation_ready())
		return 1;
	policy_ret = mm_mapping_policy(vma->vm_mm, get_current_uid_val(), &isolated);
	if (policy_ret) {
		atomic64_inc(&policy_alloc_failures);
		isolated = should_isolate_uid(get_current_uid_val());
	}
	if (!isolated)
		return 1;

	atomic_inc(&inflight_inserts);
	smp_mb__after_atomic();
	if (READ_ONCE(unloading)) {
		if (atomic_dec_and_test(&inflight_inserts))
			complete(&inflight_done);
		return 1;
	}

	priv_page = policy_ret ? fallback_for_mm(vma->vm_mm) :
		get_or_alloc_priv_page_pinned(vma->vm_mm, page_idx);
	if (!priv_page) {
		if (atomic_dec_and_test(&inflight_inserts) && READ_ONCE(unloading))
			complete(&inflight_done);
		return 1;
	}

	if (!isolation_ready() || READ_ONCE(unloading)) {
		queue_deferred_put_page(priv_page);
		if (atomic_dec_and_test(&inflight_inserts) && READ_ONCE(unloading))
			complete(&inflight_done);
		return 1;
	}
	data->held_page = priv_page;
	regs->regs[2] = (unsigned long)priv_page;
	atomic64_inc(&hits_vm_ins_page);
	return 0;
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

/* ---------- Kernel-Side Drawctxt & GPU Command Kick Probes ---------- */

struct drawctxt_create_krp_data {
	struct kgsl_drawctxt_create_k *kdata;
};

static int krp_drawctxt_create_entry(struct kretprobe_instance *ri,
				     struct pt_regs *regs)
{
	struct drawctxt_create_krp_data *data =
		(struct drawctxt_create_krp_data *)ri->data;

	data->kdata = NULL;
	if (READ_ONCE(unloading) || READ_ONCE(memstore_changed) ||
	    !READ_ONCE(sync_own_ctx))
		return 1;

	data->kdata = (struct kgsl_drawctxt_create_k *)regs->regs[2];
	return data->kdata ? 0 : 1;
}

static int krp_drawctxt_create_ret(struct kretprobe_instance *ri,
				   struct pt_regs *regs)
{
	struct drawctxt_create_krp_data *data =
		(struct drawctxt_create_krp_data *)ri->data;
	long ret = regs_return_value(regs);

	if (ret == 0 && data->kdata && current->mm && !READ_ONCE(unloading)) {
		u32 ctx_id = READ_ONCE(data->kdata->drawctxt_id);

		if (READ_ONCE(krp_drawctxt_destroy_ok)) {
			mm_add_owned_ctx(current->mm, ctx_id);
			atomic64_inc(&hits_ctx_create);
		}
	}
	return 0;
}

struct destroy_data {
	u32 id;
	u64 epoch;
};

static int krp_destroy_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct kgsl_drawctxt_destroy_k *kdata =
		(struct kgsl_drawctxt_destroy_k *)regs->regs[2];
	struct destroy_data *d = (struct destroy_data *)ri->data;

	/* Existing records also need cleanup after a policy change. */
	if (READ_ONCE(unloading) || !kdata || !current->mm ||
	    !atomic_read(&active_ctx_count))
		return 1;
	d->id = READ_ONCE(kdata->drawctxt_id);
	d->epoch = current_ctx_epoch(current->mm, d->id);
	return d->epoch ? 0 : 1;
}

static int krp_destroy_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct destroy_data *d = (struct destroy_data *)ri->data;

	if (READ_ONCE(unloading))
		return 0;
	if ((int)regs_return_value(regs)) {
		atomic64_inc(&destroy_errors);
		return 0;
	}
	if (mm_del_owned_ctx(current->mm, d->id, d->epoch))
		atomic64_inc(&hits_ctx_destroy);
	else
		atomic64_inc(&stale_destroy_rets);
	return 0;
}

/*
 * Demand wake: preserve the legacy UID eligibility path on idle submits
 * (including submissions using another mm's shared GPU fd). Also wake for
 * an existing private session whose live policy was changed since mapping.
 * The steady-state fast path does no UID lookup or mm table locking.
 */
static bool gpu_submit_needs_wake(struct mm_struct *mm, u32 uid)
{
	struct kgsl_mm_shadow *entry;
	unsigned long flags;
	bool needed;

	if (should_isolate_uid(uid))
		return true;
	if (!mm)
		return false;
	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(mm);
	needed = entry && entry->isolated && entry->syncable_ctx_count;
	spin_unlock_irqrestore(&mm_ht_lock, flags);
	return needed;
}

static int kp_gpu_cmd_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!READ_ONCE(timer_ready) || READ_ONCE(unloading) ||
	    READ_ONCE(memstore_changed) || !READ_ONCE(sync_own_ctx) ||
	    atomic_read(&active_sync_ctx_count) <= 0)
		return 0;
	if (timer_pending(&sync_timer) && !atomic_read(&sync_idle_ticks))
		return 0;
	if (gpu_submit_needs_wake(current->mm, get_current_uid_val())) {
		atomic64_inc(&hits_gpu_kick);
		kick_sync_timer();
	}
	return 0;
}

/* ---------- exit_mmap: detach and defer the final mm/page puts ---------- */

struct exit_mmap_krp_data {
	struct mm_struct *mm;
};

static int krp_exit_mmap_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct exit_mmap_krp_data *data = (struct exit_mmap_krp_data *)ri->data;
	struct mm_struct *mm = (struct mm_struct *)regs->regs[0];
	unsigned long flags;
	bool exists;

	if (!mm || READ_ONCE(unloading) || !atomic_read(&active_mm_count))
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
	bool start;

	spin_lock_irqsave(&mm_ht_lock, flags);
	entry = find_mm_shadow_locked(data->mm);
	if (entry) {
		detach_mm_locked(entry);
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	if (entry) {
		spin_lock_irqsave(&free_list_lock, flags);
		list_add_tail(&entry->free_list, &pending_free_list);
		start = arm_free_work_locked();
		spin_unlock_irqrestore(&free_list_lock, flags);
		if (start)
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

static struct kretprobe krp_drawctxt_create = {
	.kp.symbol_name = "kgsl_ioctl_drawctxt_create",
	.entry_handler  = krp_drawctxt_create_entry,
	.handler        = krp_drawctxt_create_ret,
	.data_size      = sizeof(struct drawctxt_create_krp_data),
	.maxactive      = 256,
};

static struct kretprobe krp_drawctxt_destroy = {
	.kp.symbol_name = "kgsl_ioctl_drawctxt_destroy",
	.entry_handler = krp_destroy_entry,
	.handler = krp_destroy_ret,
	.data_size = sizeof(struct destroy_data),
	.maxactive = 256,
};

static struct kprobe kp_gpu_cmd = {
	.symbol_name = "kgsl_ioctl_gpu_command",
	.pre_handler = kp_gpu_cmd_pre,
};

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
	unsigned int cur_pool, cur_emergency, cur_entries;
	bool cur_enabled;
	u32 cur_mode, cur_min_uid;
	struct kgsl_appid_bitmap *bm;
	unsigned long bit;
	u32 shown = 0, total_rules = 0;

	spin_lock_irqsave(&pool_lock, flags);
	cur_pool = pool_count;
	cur_emergency = emergency_count;
	cur_entries = entry_pool_count;
	spin_unlock_irqrestore(&pool_lock, flags);
	rcu_read_lock();
	bm = rcu_dereference(active_uid_bm);
	cur_enabled = bm->enabled;
	cur_mode = bm->mode;
	cur_min_uid = bm->min_uid;

	seq_printf(m, "version: %s\n", MOD_VER);
	seq_printf(m, "isolation_ready: %d\n", isolation_ready());
	seq_printf(m, "effective_enabled: %d\n", cur_enabled && isolation_ready());
	seq_printf(m, "memstore_changed: %d (events=%lld; reboot needed if 1)\n",
		   READ_ONCE(memstore_changed), atomic64_read(&memstore_change_hits));
	seq_printf(m, "context_id_reuses: %lld\n", atomic64_read(&reused_ctxs));
	seq_printf(m, "stale_destroy_returns: %lld\n", atomic64_read(&stale_destroy_rets));
	seq_printf(m, "sdk_sandbox_inherit: %d\n", READ_ONCE(inherit_sdk_sandbox));
	seq_printf(m, "configured_slot_capacity: %lu\n",
		   READ_ONCE(shadow_size) / KGSL_MEMSTORE_SLOT_SIZE);
	seq_printf(m, "enabled: %d\n", cur_enabled ? 1 : 0);
	seq_printf(m, "mode: %s (%u)\n", mode_to_str(cur_mode), cur_mode);
	seq_printf(m, "min_uid: %u\n", cur_min_uid);
	seq_printf(m, "policy_scope: first_memstore_fault (restart apps with existing mappings to apply)\n");
	seq_printf(m, "policy_updates: %lld\n", atomic64_read(&policy_updates));
	seq_printf(m, "sync_own_ctx: %d (interval_ms=%u, timer_active=%d)\n",
		   READ_ONCE(sync_own_ctx) ? 1 : 0, READ_ONCE(sync_interval_ms),
		   timer_pending(&sync_timer) ? 1 : 0);
	seq_printf(m, "shadow_pgoff: 0x%lx\n", READ_ONCE(shadow_pgoff));
	seq_printf(m, "shadow_size: %lu\n", READ_ONCE(shadow_size));
	seq_printf(m, "kgsl_rdev: %u:%u\n",
		   MAJOR((dev_t)atomic_read(&kgsl_rdev)),
		   MINOR((dev_t)atomic_read(&kgsl_rdev)));
	seq_printf(m, "active_isolated_mms: %d (owned_ctxs=%d)\n",
		   atomic_read(&active_private_mm_count), atomic_read(&active_ctx_count));
	seq_printf(m, "tracked_mms: %d\n", atomic_read(&active_mm_count));
	seq_printf(m, "pending_policy_mms: %d\n", atomic_read(&pending_policy_mm_count));
	seq_printf(m, "syncable_ctxs: %d\n", atomic_read(&active_sync_ctx_count));
	seq_printf(m, "timer_callbacks: %lld\n", atomic64_read(&timer_callbacks));
	seq_printf(m, "fallback_mms: %d (restart affected app if needed)\n",
		   atomic_read(&fallback_mm_count));
	seq_printf(m, "inflight_inserts: %d\n", atomic_read(&inflight_inserts));
	seq_printf(m, "page_pool_free: %u/%u\n", cur_pool, KGSL_POOL_TARGET);
	seq_printf(m, "emergency_pool_free: %u/%u (used=%lld)\n",
		   cur_emergency, KGSL_EMERGENCY_TARGET, atomic64_read(&emergency_allocs));
	seq_printf(m, "entry_pool_free: %u/%u\n", cur_entries, KGSL_ENTRY_POOL_TARGET);
	seq_printf(m, "probes: vm_insert_page=%d exit_mmap=%d ctx_create=%d ctx_destroy=%d gpu_cmd=%d\n",
		   krp_vm_ins_page_ok, krp_exit_mmap_ok,
		   krp_drawctxt_create_ok, krp_drawctxt_destroy_ok, kp_gpu_cmd_ok);
	seq_printf(m, "hits_vm_insert_page: %lld\n", atomic64_read(&hits_vm_ins_page));
	seq_printf(m, "hits_fallback_zero: %lld\n", atomic64_read(&hits_fallback_zero));
	seq_printf(m, "hits_ctx_create: %lld\n", atomic64_read(&hits_ctx_create));
	seq_printf(m, "hits_ctx_destroy: %lld\n", atomic64_read(&hits_ctx_destroy));
	seq_printf(m, "hits_gpu_kick: %lld\n", atomic64_read(&hits_gpu_kick));
	seq_printf(m, "hits_timer_sync: %lld (idle_250ms_ticks=%lld)\n",
		   atomic64_read(&hits_timer_sync), atomic64_read(&hits_timer_idle));
	seq_printf(m, "hits_mm_cleanup: %lld\n", atomic64_read(&hits_mm_cleanup));
	seq_printf(m, "nmissed_vm_insert_page: %d\n", krp_vm_ins_page.nmissed);
	seq_printf(m, "nmissed_exit_mmap: %d\n", krp_exit_mmap.nmissed);
	seq_printf(m, "reaped_mms: %lld\n", atomic64_read(&reaped_mms));
	seq_printf(m, "invalid_ctxs: %lld\n", atomic64_read(&invalid_ctxs));
	seq_printf(m, "destroy_errors: %lld\n", atomic64_read(&destroy_errors));
	seq_printf(m, "nmissed_ctx_create: %d\n", krp_drawctxt_create.nmissed);
	seq_printf(m, "nmissed_ctx_destroy: %d\n", krp_drawctxt_destroy.nmissed);
	seq_printf(m, "alloc_failures: %lld\n", atomic64_read(&alloc_failures));
	seq_printf(m, "policy_alloc_failures: %lld\n", atomic64_read(&policy_alloc_failures));
	seq_printf(m, "fallback_untracked_events: %lld\n", atomic64_read(&fallback_untracked_events));
	seq_printf(m, "deferred_put_inline: %lld\n", atomic64_read(&deferred_put_inline));

	total_rules = bm ? bm->count : 0;
	seq_printf(m, "uid_rules (%u):", total_rules);
	if (bm && total_rules > 0) {
		for_each_set_bit(bit, bm->bits, KGSL_APPID_BITMAP_BITS) {
			if (shown >= 64) {
				seq_printf(m, " ...(+%u)", total_rules - shown);
				break;
			}
			seq_printf(m, " %lu", bit + KGSL_AID_APP_START);
			shown++;
		}
	}
	seq_putc(m, '\n');
	rcu_read_unlock();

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

/* Root-only exact policy readback. Keep the human-readable status bounded.
 * One RCU snapshot covers both the header and the strictly ordered AppIDs. */
static int policy_show(struct seq_file *m, void *v)
{
	struct kgsl_appid_bitmap *bm;
	unsigned long bit;

	rcu_read_lock();
	bm = rcu_dereference(active_uid_bm);
	seq_printf(m, "policy %s %u %u %u\n", mode_to_str(bm->mode),
		   bm->min_uid, bm->enabled ? 1 : 0, bm->count);
	for_each_set_bit(bit, bm->bits, KGSL_APPID_BITMAP_BITS)
		seq_printf(m, "%lu\n", bit + KGSL_AID_APP_START);
	rcu_read_unlock();
	return 0;
}

static int policy_open(struct inode *inode, struct file *file)
{
	return single_open(file, policy_show, NULL);
}

static const struct proc_ops policy_proc_ops = {
	.proc_open = policy_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int parse_mode(const char *str, u32 *out)
{
	if (!strcmp(str, "all_untrusted"))
		*out = MODE_ALL_UNTRUSTED;
	else if (!strcmp(str, "whitelist"))
		*out = MODE_WHITELIST;
	else if (!strcmp(str, "blacklist"))
		*out = MODE_BLACKLIST;
	else
		return -EINVAL;
	return 0;
}

/* Legacy "uids_commit [count]" remains valid. The new form commits all
 * policy fields with the bitmap in one RCU publication. */
static int commit_policy_locked(char *arg)
{
	struct kgsl_appid_bitmap *cur;
	char *count, *m, *min, *en;
	unsigned int value, new_mode, new_min, new_en;

	if (!stage_open || stage_invalid)
		return -EINVAL;
	cur = rcu_dereference_protected(active_uid_bm,
					lockdep_is_held(&uid_write_mutex));
	new_mode = cur->mode;
	new_min = cur->min_uid;
	new_en = cur->enabled;
	if (arg) {
		while (*arg == ' ' || *arg == '\t')
			arg++;
		count = strsep(&arg, " \t");
		if (kstrtouint(count, 10, &value) || value != uid_staging.count)
			return -EINVAL;
		if (arg) {
			while (*arg == ' ' || *arg == '\t')
				arg++;
			if (*arg) {
				m = strsep(&arg, " \t");
				while (arg && (*arg == ' ' || *arg == '\t'))
					arg++;
				min = strsep(&arg, " \t");
				while (arg && (*arg == ' ' || *arg == '\t'))
					arg++;
				en = strsep(&arg, " \t");
				while (arg && (*arg == ' ' || *arg == '\t'))
					arg++;
				if (!m || !min || !en || (arg && *arg) || parse_mode(m, &new_mode) ||
				    kstrtouint(min, 10, &new_min) || new_min >= KGSL_AID_USER_OFFSET ||
				    kstrtouint(en, 10, &new_en) || new_en > 1)
					return -EINVAL;
			}
		}
	}
	uid_staging.mode = new_mode;
	uid_staging.min_uid = new_min;
	uid_staging.enabled = new_en;
	publish_uid_policy_locked(&uid_staging);
	stage_open = false;
	return 0;
}

static ssize_t ctl_write(struct file *file, const char __user *ubuf,
			 size_t count, loff_t *ppos)
{
	char *kbuf, *cmd, *arg;
	unsigned long v1 = 0, v2 = 0;
	u32 val;
	int ret = 0;

	if (count == 0 || count > KGSL_CTL_MAX_LEN)
		return -EINVAL;

	kbuf = kmalloc(count + 1, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	if (copy_from_user(kbuf, ubuf, count)) {
		kfree(kbuf);
		return -EFAULT;
	}
	kbuf[count] = '\0';

	cmd = strim(kbuf);
	if (!*cmd || cmd[0] == '#')
		goto out_free;

	arg = cmd;
	while (*arg && *arg != ' ' && *arg != '\t')
		arg++;
	if (*arg) {
		*arg = '\0';
		arg = skip_spaces(arg + 1);
	} else {
		arg = NULL;
	}

	if ((!strcmp(cmd, "enable") || !strcmp(cmd, "min_uid") ||
	     !strcmp(cmd, "mode")) && arg) {
		mutex_lock(&uid_write_mutex);
		snapshot_uid_direct_locked();
		if (!strcmp(cmd, "mode"))
			ret = parse_mode(arg, &uid_direct.mode);
		else if (kstrtouint(arg, 10, &val))
			ret = -EINVAL;
		else if (!strcmp(cmd, "enable")) {
			if (val > 1)
				ret = -EINVAL;
			else
				uid_direct.enabled = val;
		} else if (val >= KGSL_AID_USER_OFFSET)
			ret = -EINVAL;
		else
			uid_direct.min_uid = val;
		if (!ret)
			publish_uid_policy_locked(&uid_direct);
		mutex_unlock(&uid_write_mutex);
	} else if (strcmp(cmd, "sync_own_ctx") == 0 && arg) {
		/* Existing pages keep their original sync semantics; reboot for a
		 * different mode rather than zeroing a GPU's live timestamps. */
		if (kstrtouint(arg, 10, &val) || val > 1)
			ret = -EINVAL;
		else if (val != READ_ONCE(sync_own_ctx))
			ret = -EBUSY;
	} else if (strcmp(cmd, "sync_interval_ms") == 0 && arg) {
		if (kstrtouint(arg, 10, &val) || val < 1 || val > 100)
			ret = -EINVAL;
		else if (val != READ_ONCE(sync_interval_ms)) {
			WRITE_ONCE(sync_interval_ms, val);
			kick_sync_timer();
		}
	} else if ((!strcmp(cmd, "add_uid") || !strcmp(cmd, "del_uid")) && arg) {
		if (kstrtouint(arg, 10, &val)) {
			ret = -EINVAL;
		} else {
			u32 app_id = val % KGSL_AID_USER_OFFSET;

			if (app_id < KGSL_AID_APP_START || app_id > KGSL_AID_APP_END) {
				ret = -EINVAL;
			} else {
				u32 bit = app_id - KGSL_AID_APP_START;
				bool add = !strcmp(cmd, "add_uid");

				mutex_lock(&uid_write_mutex);
				snapshot_uid_direct_locked();
				if (add && !test_bit(bit, uid_direct.bits)) {
					__set_bit(bit, uid_direct.bits);
					uid_direct.count++;
				} else if (!add && test_bit(bit, uid_direct.bits)) {
					__clear_bit(bit, uid_direct.bits);
					uid_direct.count--;
				}
				publish_uid_policy_locked(&uid_direct);
				mutex_unlock(&uid_write_mutex);
			}
		}
	} else if (strcmp(cmd, "clear_uids") == 0) {
		mutex_lock(&uid_write_mutex);
		snapshot_uid_direct_locked();
		bitmap_zero(uid_direct.bits, KGSL_APPID_BITMAP_BITS);
		uid_direct.count = 0;
		publish_uid_policy_locked(&uid_direct);
		mutex_unlock(&uid_write_mutex);
	} else if (strcmp(cmd, "uids_begin") == 0) {
		mutex_lock(&uid_write_mutex);
		bitmap_zero(uid_staging.bits, KGSL_APPID_BITMAP_BITS);
		uid_staging.count = 0;
		stage_invalid = false;
		stage_open = true;
		mutex_unlock(&uid_write_mutex);
	} else if (strcmp(cmd, "uids_add_csv") == 0 && arg) {
		mutex_lock(&uid_write_mutex);
		ret = stage_open ? stage_uids_csv_locked(arg) : -EINVAL;
		if (ret)
			stage_invalid = true;
		mutex_unlock(&uid_write_mutex);
	} else if (strcmp(cmd, "uids_commit") == 0) {
		mutex_lock(&uid_write_mutex);
		ret = commit_policy_locked(arg);
		mutex_unlock(&uid_write_mutex);
	} else if (strcmp(cmd, "shadow") == 0 && arg) {
		if (sscanf(arg, "%lx %lu", &v1, &v2) == 2 &&
		    v1 != 0 && v2 > 0 && v2 <= (KGSL_MAX_SHADOW_PAGES << PAGE_SHIFT)) {
			/* Live maps and cached sources use load-time geometry. */
			if (v1 != READ_ONCE(shadow_pgoff) || v2 != READ_ONCE(shadow_size))
				ret = -EBUSY;
		} else {
			ret = -EINVAL;
		}
	} else {
		ret = -EINVAL;
	}

out_free:
	kfree(kbuf);
	return ret < 0 ? ret : count;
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
	for (i = 0; i < emergency_count; i++)
		__free_page(emergency_pool[i]);
	emergency_count = 0;
	for (i = 0; i < entry_pool_count; i++)
		kfree(entry_pool[i]);
	entry_pool_count = 0;
	spin_unlock_irqrestore(&pool_lock, flags);
}

static void cleanup_remaining_entries(void)
{
	LIST_HEAD(remaining);
	struct kgsl_mm_shadow *entry, *tmp;
	struct hlist_node *htmp;
	unsigned long flags;
	unsigned int bkt;

	spin_lock_irqsave(&mm_ht_lock, flags);
	hash_for_each_safe(mm_shadow_ht, bkt, htmp, entry, node) {
		detach_mm_locked(entry);
		list_add_tail(&entry->free_list, &remaining);
	}
	spin_unlock_irqrestore(&mm_ht_lock, flags);

	list_for_each_entry_safe(entry, tmp, &remaining, free_list) {
		list_del(&entry->free_list);
		release_entry_pages(entry);
	}
}

static int __init kgsl_shadow_iso_init(void)
{
	int ret;

	if (mode > MODE_BLACKLIST || min_uid >= KGSL_AID_USER_OFFSET ||
	    sync_interval_ms < 1 || sync_interval_ms > 100)
		return -EINVAL;
	uid_tables[0].enabled = enabled;
	uid_tables[0].mode = mode;
	uid_tables[0].min_uid = min_uid;
	WRITE_ONCE(timer_ready, false);
	WRITE_ONCE(unloading, false);
	INIT_WORK(&pool_refill_work, pool_refill_fn);
	INIT_WORK(&free_work, free_mm_shadow_fn);
	INIT_DEFERRABLE_WORK(&reap_work, reap_dead_mm_fn);
	timer_setup(&sync_timer, sync_timer_fn, 0);
	WRITE_ONCE(geometry_frozen, true);

	fallback_zero_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!fallback_zero_page) {
		pr_err(MOD_NAME ": failed to allocate fallback zero page\n");
		return -ENOMEM;
	}

	pool_refill_fn(&pool_refill_work);

	/* 1. Register exit_mmap cleanup probe FIRST */
	ret = register_kretprobe(&krp_exit_mmap);
	if (ret != 0) {
		pr_err(MOD_NAME ": register_kretprobe(exit_mmap) failed: %d\n", ret);
		goto err_pool;
	}
	krp_exit_mmap_ok = true;

	/* 2. Register destroy before create so early pending contexts can be
	 * observed without an extra gap in the cleanup path. */
	if (register_kretprobe(&krp_drawctxt_destroy) == 0)
		krp_drawctxt_destroy_ok = true;
	else
		pr_warn(MOD_NAME ": kgsl_ioctl_drawctxt_destroy probe skipped\n");

	if (register_kretprobe(&krp_drawctxt_create) == 0)
		krp_drawctxt_create_ok = true;
	else
		pr_warn(MOD_NAME ": kgsl_ioctl_drawctxt_create probe skipped\n");

	if (register_kprobe(&kp_gpu_cmd) == 0)
		kp_gpu_cmd_ok = true;
	else
		pr_warn(MOD_NAME ": kgsl_ioctl_gpu_command kick probe skipped\n");

	/* 3. Register vm_insert_page interception probe */
	ret = register_kretprobe(&krp_vm_ins_page);
	if (ret != 0) {
		pr_err(MOD_NAME ": register_kretprobe(vm_insert_page) failed: %d\n", ret);
		goto err_probes;
	}
	krp_vm_ins_page_ok = true;

	if (READ_ONCE(sync_own_ctx) && !isolation_ready())
		pr_warn(MOD_NAME ": own-context probes unavailable; mapping isolation inactive\n");

	/* 4. Enable sync timer only after probe registration is complete. */
	smp_wmb();
	WRITE_ONCE(timer_ready, true);
	kick_sync_timer();

	proc_dir = proc_mkdir_mode(MOD_NAME, 0500, NULL);
	if (!proc_dir || !proc_create("status", 0400, proc_dir, &status_proc_ops) ||
	    !proc_create("policy", 0400, proc_dir, &policy_proc_ops) ||
	    !proc_create("ctl", 0200, proc_dir, &ctl_proc_ops)) {
		pr_err(MOD_NAME ": control nodes unavailable; disabling isolation\n");
		mutex_lock(&uid_write_mutex);
		snapshot_uid_direct_locked();
		uid_direct.enabled = false;
		publish_uid_policy_locked(&uid_direct);
		mutex_unlock(&uid_write_mutex);
		if (proc_dir)
			remove_proc_subtree(MOD_NAME, NULL);
		proc_dir = NULL;
	}

	pr_info(MOD_NAME ": v%s loaded (enabled=%d min_uid=%u sync_own_ctx=%d pgoff=0x%lx size=%lu)\n",
		MOD_VER, enabled, min_uid, sync_own_ctx, shadow_pgoff, shadow_size);
	return 0;

err_probes:
	WRITE_ONCE(unloading, true);
	synchronize_rcu();
	if (kp_gpu_cmd_ok) {
		unregister_kprobe(&kp_gpu_cmd);
		kp_gpu_cmd_ok = false;
	}
	if (krp_drawctxt_create_ok) {
		unregister_kretprobe(&krp_drawctxt_create);
		krp_drawctxt_create_ok = false;
	}
	if (krp_drawctxt_destroy_ok) {
		unregister_kretprobe(&krp_drawctxt_destroy);
		krp_drawctxt_destroy_ok = false;
	}
	if (krp_exit_mmap_ok) {
		unregister_kretprobe(&krp_exit_mmap);
		krp_exit_mmap_ok = false;
	}
	del_timer_sync(&sync_timer);
	cancel_delayed_work_sync(&reap_work);
	cancel_work_sync(&pool_refill_work);
	cleanup_remaining_entries();
	flush_work(&free_work);
	release_orig_shadow_pages();
err_pool:
	drain_page_pool();
	put_page(fallback_zero_page);
	fallback_zero_page = NULL;
	return ret;
}

static void __exit kgsl_shadow_iso_exit(void)
{
	if (proc_dir)
		remove_proc_subtree(MOD_NAME, NULL);

	/* 1. Stop new activity & quiesce pre-existing entry_handlers */
	WRITE_ONCE(timer_ready, false);
	WRITE_ONCE(unloading, true);
	synchronize_rcu();

	/* 2. Wait for all in-flight vm_insert_page() calls to finish */
	while (atomic_read(&inflight_inserts) > 0)
		wait_for_completion_timeout(&inflight_done, msecs_to_jiffies(200));

	/* 3. Unregister all probes in reverse order */
	if (krp_vm_ins_page_ok)
		unregister_kretprobe(&krp_vm_ins_page);
	if (kp_gpu_cmd_ok)
		unregister_kprobe(&kp_gpu_cmd);
	if (krp_drawctxt_create_ok)
		unregister_kretprobe(&krp_drawctxt_create);
	if (krp_drawctxt_destroy_ok)
		unregister_kretprobe(&krp_drawctxt_destroy);
	if (krp_exit_mmap_ok)
		unregister_kretprobe(&krp_exit_mmap);

	/* 4. Quiesce sync timer BEFORE releasing cached orig_shadow_pages[] */
	del_timer_sync(&sync_timer);

	cancel_delayed_work_sync(&reap_work);
	cancel_work_sync(&pool_refill_work);
	flush_work(&free_work);

	/* 5. Drop module's refs on per-mm pages, orig_shadow_pages[], and pool */
	cleanup_remaining_entries();
	flush_work(&free_work);
	release_orig_shadow_pages();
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
MODULE_DESCRIPTION("Demand-driven, fail-closed KGSL private shadow page isolation on GKI 6.6");
MODULE_VERSION(MOD_VER);
