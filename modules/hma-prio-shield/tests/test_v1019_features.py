"""Targeted host tests for v1.0.19 features (ASan/UBSan)."""
from pathlib import Path
import subprocess as sp
import tempfile

src = Path(__file__).resolve().parents[1]

# 1. Test hma_apk_table_clone_patch with ASan/UBSan
policy_c = (src / "src/hma_prio_policy.c").read_text()
apk_section = policy_c[policy_c.index("/* --- APK/lib (dev, ino) -> AppID hash table --- */"):]

stub = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "hma_prio_uapi.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
struct rcu_head { int unused; };
#define GFP_KERNEL 0
#define unlikely(x) (x)
#define HMA_INVALID_SLOT 0xFFFFU
static inline void *kvzalloc(size_t n, int f) { (void)f; return calloc(1, n); }
static inline void kvfree(void *p) { free(p); }
#define struct_size(p, member, n) (sizeof(*(p)) + (size_t)(n) * sizeof((p)->member[0]))
struct hma_apk_entry { u64 ino; u32 dev; u32 app_id; };
struct hma_apk_table { struct rcu_head rcu; u32 count; u32 mask; struct hma_apk_entry entries[]; };
static u32 hma_pow2_slots(u32 capacity, u32 min_slots, u32 max_slots) {
    u32 slots = min_slots;
    while (slots < capacity * 2U && slots < max_slots) slots <<= 1;
    return slots;
}
"""

main_c = r"""
int main(void) {
    struct hma_apk_table *t0 = hma_apk_table_alloc(64);
    assert(t0);
    assert(hma_apk_table_add(t0, 1, 100, 10) == 0);
    assert(hma_apk_table_add(t0, 1, 200, 20) == 0);
    assert(hma_apk_table_add(t0, 2, 300, 30) == 0);
    assert(t0->count == 3);

    struct hma_apk_del_wire dels[] = { { .dev = 1, .reserved = 0, .ino = 200 } };
    struct hma_apk_wire adds[] = {
        { .dev = 1, .app_id = 11, .ino = 100 }, /* upsert */
        { .dev = 3, .app_id = 40, .ino = 400 }, /* insert */
    };
    int err = -1;
    struct hma_apk_table *t1 = hma_apk_table_clone_patch(t0, dels, 1, adds, 2, &err);
    assert(t1 && err == 0 && t1->count == 3);

    /* Base table must remain untouched (RCU copy-on-write invariant) */
    u32 out = 0;
    assert(hma_apk_table_lookup(t0, 1, 100, &out) && out == 10);
    assert(hma_apk_table_lookup(t0, 1, 200, &out) && out == 20);
    assert(!hma_apk_table_lookup(t0, 3, 400, &out));

    /* Patched table reflects delete + upsert + insert */
    assert(hma_apk_table_lookup(t1, 1, 100, &out) && out == 11);
    assert(!hma_apk_table_lookup(t1, 1, 200, &out));
    assert(hma_apk_table_lookup(t1, 2, 300, &out) && out == 30);
    assert(hma_apk_table_lookup(t1, 3, 400, &out) && out == 40);

    /* Patching NULL base creates a fresh table */
    struct hma_apk_table *t2 = hma_apk_table_clone_patch(NULL, NULL, 0, adds, 2, &err);
    assert(t2 && err == 0 && t2->count == 2);

    hma_apk_table_free(t0);
    hma_apk_table_free(t1);
    hma_apk_table_free(t2);
    return 0;
}
"""

with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    (d / "apk_patch.c").write_text(stub + apk_section + main_c)
    sp.run(
        [
            "gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-no-pie",
            "-I" + str(src / "src"),
            str(d / "apk_patch.c"), "-o", str(d / "apk_patch"),
        ],
        check=True,
    )
    sp.run([str(d / "apk_patch")], check=True)
    print("PASS hma_apk_table_clone_patch copy-on-write (ASan/UBSan)")

# 2. Verify all 12 feature symbols exist in source
uapi = (src / "src/hma_prio_uapi.h").read_text()
for tok in [
    "HMA_PRIO_CMD_APK_PATCH",
    "HMA_PRIO_CMD_QUERY",
    "HMA_PRIO_ATTR_APK_DEL_BLOB",
    "HMA_PRIO_ATTR_DIR_CATS",
    "HMA_PRIO_ATTR_DIR_ADDED",
    "HMA_PRIO_ATTR_DIR_PRUNED",
    "HMA_PRIO_ATTR_DIR_ERRORS",
    "HMA_PRIO_ATTR_DIR_DETAIL",
    "HMA_PRIO_ATTR_DEGRADE_MASK",
    "HMA_PRIO_ATTR_DEGRADE_REASON",
    "HMA_PRIO_ATTR_QUERY_CALLER",
    "HMA_PRIO_ATTR_QUERY_RESULT",
]:
    assert tok in uapi, tok

main_src = (src / "src/hma_prio_main.c").read_text()
for tok in ["g_joint_pkgs", "cmd_apk_patch", "cmd_query", "hma_format_degrade_reason"]:
    assert tok in main_src, tok

dir_src = (src / "src/hma_prio_dir.c").read_text()
for tok in ["hma_prune_stale_guards", "hma_retire_guard_locked", "g_iop_pool", "g_fop_pool", "g_dir_degrade_mask", "hma_dir_get_cats"]:
    assert tok in dir_src, tok

sync_src = (src / "userspace/hma_prio_sync.cpp").read_text()
for tok in [
    "pushPolicyAndPackages",
    "pushApksIncremental",
    "PkgDirCacheEntry",
    "readMountinfoHash",
    "wdUserDe",
    "scheduleAuxDebounce",
    "updateModulePropDescription",
    "queryRule",
    "degradeReason",
]:
    assert tok in sync_src, tok

print("PASS v1.0.19 marker strings found (source presence only, no integration claim)")

# 3. Compile and execute actual hma_prio_main.c control-plane + status + joint-tx + query under ASan/UBSan
main_c_src = (src / "src/hma_prio_main.c").read_text()
# Extract from hma_prio_pcpu_stats / globals down to hma_prio_ops (covers hma_should_hide_uid, cmd_begin..cmd_status)
slice_start = main_c_src.index("struct hma_prio_probe_ctx {")
slice_end = main_c_src.index("static const struct genl_ops hma_prio_ops[]")
main_slice = main_c_src[slice_start:slice_end]

kstub = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "hma_prio_uapi.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
struct rcu_head { int unused; };
struct work_struct { int unused; };
struct pt_regs { unsigned long regs[8]; };
struct kretprobe_instance;
struct kretprobe { struct { const char *symbol_name; } kp; int (*entry_handler)(struct kretprobe_instance*,struct pt_regs*); int (*handler)(struct kretprobe_instance*,struct pt_regs*); size_t data_size; int maxactive; u32 nmissed; };
struct kretprobe_instance { char data[64]; };
struct sk_buff { int put_calls; u32 last_dir_count; u32 last_apk_dirs; u32 last_data_dirs; char last_deg_reason[HMA_DEGRADE_REASON_MAX]; u8 last_query_result; };
struct nlattr { u32 u32val; u8 u8val; int len; unsigned char buf[256]; };
struct genl_info { struct nlattr *attrs[HMA_PRIO_ATTR_MAX + 1]; };
struct nla_policy { int type; int len; };
struct genl_family { int unused; };
#define __rcu
#define __read_mostly
#ifndef __always_inline
#define __always_inline inline
#endif
#define likely(x) (x)
#define unlikely(x) (x)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define GFP_KERNEL 0
#define NLMSG_GOODSIZE 4096
#define HZ 100
#define PRIO_USER 2
#define IOPRIO_WHO_USER 3
#define HMA_GEN_STR_MAX 64U
#define HMA_INVALID_SLOT 0xFFFFU
#define NLA_U32 1
#define NLA_U8 2
#define NLA_BINARY 3
#define NLA_NUL_STRING 4
#define DEFINE_MUTEX(x) int x
#define DECLARE_DELAYED_WORK(x, f) int x
#define DEFINE_PER_CPU(type, name) type name
#define per_cpu_ptr(p, c) (p)
#define this_cpu_inc(x) ((x)++)
#define for_each_possible_cpu(c) for ((c) = 0; (c) < 1; ++(c))
#define READ_ONCE(x) (x)
#define mutex_lock(x) ((void)(x))
#define mutex_unlock(x) ((void)(x))
#define lockdep_assert_held(x) ((void)(x))
#define lockdep_is_held(x) 1
#define rcu_read_lock() do {} while (0)
#define rcu_read_unlock() do {} while (0)
#define rcu_access_pointer(p) (p)
#define rcu_dereference(p) (p)
#define rcu_dereference_protected(p, c) (p)
#define rcu_assign_pointer(p, v) ((p) = (v))
#define call_rcu(rh, fn) fn(rh)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define cancel_delayed_work(x) ((void)(x))
#define mod_delayed_work(w, x, t) ((void)(x))
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
static unsigned long jiffies = 1000;
static int scnprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int n = vsnprintf(buf, size, fmt, ap); va_end(ap);
    return n < 0 ? 0 : (n >= (int)size ? (int)size - 1 : n);
}
static size_t strscpy(char *dst, const char *src, size_t size) {
    if (!size) return 0;
    size_t n = strlen(src); if (n >= size) n = size - 1;
    memcpy(dst, src, n); dst[n] = '\0'; return n;
}
struct hma_policy_table { struct rcu_head rcu; u32 capacity, caller_count; u8 isolated_mode; u64 total_pairs; char generation[HMA_GEN_STR_MAX]; };
struct hma_pkg_table { struct rcu_head rcu; u32 count; u32 data_dir_count; char last_name[64]; u32 last_app_id; };
struct hma_apk_table { struct rcu_head rcu; u32 count; u32 dir_count; };
struct hma_dir_refresh_report { u32 added, pruned, errors, total; u32 cats[HMA_DIR_CAT_COUNT]; char detail[HMA_DIR_DETAIL_MAX]; };
static struct hma_policy_table *hma_policy_alloc(u32 cap, const char *g, u8 m) {
    struct hma_policy_table *t = calloc(1, sizeof(*t)); t->capacity = cap; t->isolated_mode = m; strscpy(t->generation, g, sizeof(t->generation)); return t;
}
static void hma_policy_free(struct hma_policy_table *t) { free(t); }
static int hma_policy_add_row(struct hma_policy_table *t, u32 uid, const u8 *b) { (void)uid; (void)b; if (t->caller_count >= t->capacity) return -ENOSPC; t->caller_count++; return 0; }
static void hma_policy_finalize(struct hma_policy_table *t) { (void)t; }
static u32 hma_policy_resolve_caller(u32 raw, u32 tag) { (void)tag; return raw; }
static bool hma_policy_caller_active(const struct hma_policy_table *t, u32 c) { (void)c; return t && t->caller_count > 0; }
static u32 hma_policy_caller_hidden_count(const struct hma_policy_table *t, u32 c) { (void)c; return t ? 3 : 0; }
static bool hma_policy_is_hidden(const struct hma_policy_table *t, u32 c, u32 tg) { (void)c; return t && tg == 10002; }
static bool hma_policy_is_hidden_app(const struct hma_policy_table *t, u32 c, u32 a) { (void)c; return t && a == 2; }
static struct hma_pkg_table *hma_pkg_table_alloc(u32 cap) { (void)cap; return calloc(1, sizeof(struct hma_pkg_table)); }
static void hma_pkg_table_free(struct hma_pkg_table *t) { free(t); }
static int hma_pkg_table_add(struct hma_pkg_table *t, const char *n, u16 l, u32 a) {
    t->count++; if (l < sizeof(t->last_name)) { memcpy(t->last_name, n, l); t->last_name[l] = 0; } t->last_app_id = a; return 0;
}
static bool hma_pkg_table_lookup(const struct hma_pkg_table *t, const char *n, u32 l, u32 *out) {
    if (t && t->count && l == strlen(t->last_name) && memcmp(t->last_name, n, l) == 0) { if (out) *out = t->last_app_id; return true; }
    return false;
}
static struct hma_apk_table *hma_apk_table_alloc(u32 cap) { (void)cap; return calloc(1, sizeof(struct hma_apk_table)); }
static void hma_apk_table_free(struct hma_apk_table *t) { free(t); }
static int hma_apk_table_add(struct hma_apk_table *t, u32 d, u64 i, u32 a) { (void)d; (void)i; (void)a; t->count++; return 0; }
static struct hma_apk_table *hma_apk_table_clone_patch(const struct hma_apk_table *b, const struct hma_apk_del_wire *d, u32 dc, const struct hma_apk_wire *a, u32 ac, int *e) {
    (void)d; (void)a; struct hma_apk_table *n = calloc(1, sizeof(*n)); n->count = (b ? b->count : 0) + ac - (dc ? 1 : 0); if (e) *e = 0; return n;
}
static u32 hma_current_effective_uid(void) { return 10001; }
static u32 hma_tag_hooks_mask(void) { return HMA_HOOK_COMMIT_CREDS; }
static u32 hma_dir_hooks_mask(void) { return HMA_HOOK_DIR_GUARD; }
static u32 hma_tag_degrade_mask(void) { return 0; }
static u32 hma_dir_degrade_mask(void) { return HMA_DEG_DO_FILP_OPEN; }
static u64 hma_dir_hit_count(void) { return 0; }
static u64 hma_stat_hit_count(void) { return 0; }
static u64 hma_tag_named_count(void) { return 0; }
static void hma_dir_refresh(struct hma_dir_refresh_report *r, const u32 *u, u32 c) { (void)u; (void)c; memset(r, 0, sizeof(*r)); r->total = 7; r->cats[0] = 1; r->cats[1] = 2; r->cats[2] = 2; r->cats[3] = 2; strscpy(r->detail, "added=7 pruned=0 errors=0", sizeof(r->detail)); }
static void hma_dir_get_last_report(struct hma_dir_refresh_report *r) { hma_dir_refresh(r, NULL, 0); }
static u32 nla_get_u32(const struct nlattr *a) { return a->u32val; }
static u8 nla_get_u8(const struct nlattr *a) { return a->u8val; }
static void *nla_data(const struct nlattr *a) { return (void *)a->buf; }
static int nla_len(const struct nlattr *a) { return a->len; }
static struct sk_buff g_last_reply;
static struct sk_buff *genlmsg_new(size_t s, int f) { (void)s; (void)f; return calloc(1, sizeof(struct sk_buff)); }
static void *genlmsg_put_reply(struct sk_buff *s, struct genl_info *i, struct genl_family *f, int fl, u8 cmd) { (void)i; (void)f; (void)fl; (void)cmd; return s; }
static void genlmsg_end(struct sk_buff *s, void *h) { (void)s; (void)h; }
static void genlmsg_cancel(struct sk_buff *s, void *h) { (void)s; (void)h; }
static void nlmsg_free(struct sk_buff *s) { free(s); }
static int genlmsg_reply(struct sk_buff *s, struct genl_info *i) { (void)i; g_last_reply = *s; free(s); return 0; }
static int nla_put_u8(struct sk_buff *s, int t, u8 v) { s->put_calls++; if (t == HMA_PRIO_ATTR_QUERY_RESULT) s->last_query_result = v; return 0; }
static int nla_put_u32(struct sk_buff *s, int t, u32 v) { s->put_calls++; if (t == HMA_PRIO_ATTR_DIR_COUNT) s->last_dir_count = v; if (t == HMA_PRIO_ATTR_APK_DIR_COUNT) s->last_apk_dirs = v; if (t == HMA_PRIO_ATTR_DATA_DIR_COUNT) s->last_data_dirs = v; return 0; }
static int nla_put_u64_64bit(struct sk_buff *s, int t, u64 v, int p) { (void)t; (void)v; (void)p; s->put_calls++; return 0; }
static int nla_put(struct sk_buff *s, int t, int l, const void *d) { (void)t; (void)l; (void)d; s->put_calls++; return 0; }
static int nla_put_string(struct sk_buff *s, int t, const char *v) { s->put_calls++; if (t == HMA_PRIO_ATTR_DEGRADE_REASON) strscpy(s->last_deg_reason, v, sizeof(s->last_deg_reason)); return 0; }
"""

kmain = r"""
int main(void) {
    struct genl_info info = {0};
    struct nlattr a_exp = { .u32val = 1 }, a_tx = {0}, a_rows = { .len = HMA_ROW_WIRE_BYTES };
    struct nlattr a_pkg = {0}, a_caller = { .u32val = 10001 }, a_qpkg = {0};

    /* 1. Joint policy + package transaction */
    info.attrs[HMA_PRIO_ATTR_EXPECTED_ROWS] = &a_exp;
    assert(cmd_begin(NULL, &info) == 0);
    a_tx.u32val = g_staging_tx_id;
    info.attrs[HMA_PRIO_ATTR_TX_ID] = &a_tx;
    info.attrs[HMA_PRIO_ATTR_ROWS_BLOB] = &a_rows;
    assert(cmd_add_rows(NULL, &info) == 0);

    struct nlattr a_ddir = { .u32val = 42 };
    info.attrs[HMA_PRIO_ATTR_DATA_DIR_COUNT] = &a_ddir;
    assert(cmd_pkg_begin(NULL, &info) == 0);
    assert(g_joint_pkgs != NULL && g_joint_tx_id == a_tx.u32val);
    u32 app_id = 2; u16 nlen = 7;
    memcpy(a_pkg.buf, &app_id, 4); memcpy(a_pkg.buf + 4, &nlen, 2); memcpy(a_pkg.buf + 6, "com.foo", 7);
    a_pkg.len = 13;
    info.attrs[HMA_PRIO_ATTR_PKG_BLOB] = &a_pkg;
    assert(cmd_pkg_add(NULL, &info) == 0);
    assert(cmd_commit(NULL, &info) == 0);
    assert(g_active_policy != NULL && g_active_pkgs != NULL && g_active_pkgs->count == 1);
    assert(g_joint_pkgs == NULL && g_joint_tx_id == 0);

    /* 2. cmd_status populates dir_rep, dir_count, deg_reason cleanly */
    memset(&g_last_reply, 0, sizeof(g_last_reply));
    assert(cmd_status(NULL, &info) == 0);
    assert(g_last_reply.last_dir_count == 7);
    assert(g_last_reply.last_data_dirs == 42);
    assert(strcmp(g_last_reply.last_deg_reason, "do_filp_open") == 0);

    /* 3. cmd_query resolves package name from jointly committed pkg table */
    memset(&info, 0, sizeof(info));
    info.attrs[HMA_PRIO_ATTR_QUERY_CALLER] = &a_caller;
    strcpy((char *)a_qpkg.buf, "com.foo");
    info.attrs[HMA_PRIO_ATTR_QUERY_PKG] = &a_qpkg;
    assert(cmd_query(NULL, &info) == 0);
    assert(g_last_reply.last_query_result == HMA_QUERY_HIDDEN);

    /* Cleanup */
    assert(cmd_clear(NULL, &info) == 0);
    return 0;
}
"""

with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    (d / "kmain_check.c").write_text(kstub + main_slice + kmain)
    sp.run(
        [
            "gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-unused-const-variable",
            "-fsanitize=address,undefined", "-no-pie",
            "-I" + str(src / "src"),
            str(d / "kmain_check.c"), "-o", str(d / "kmain_check"),
        ],
        check=True,
    )
    sp.run([str(d / "kmain_check")], check=True)
    print("PASS hma_prio_main.c control-plane compile, joint-tx, cmd_status & cmd_query (ASan/UBSan)")
