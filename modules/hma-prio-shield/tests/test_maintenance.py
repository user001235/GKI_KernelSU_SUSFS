"""Host-only tests. No KSU, kernel insertion, real network messages or root."""
import os, tempfile, subprocess as sp, sys
from pathlib import Path

src = Path(sys.argv[1] if len(sys.argv)>1 else ".").resolve()
k = (src/'src/hma_prio_main.c').read_text()
ksu = src/'ksu_module'
assert 'MODULE_VERSION("1.0.19")' in k
assert 'version=v1.0.19\n' in (ksu/'module.prop').read_text()
assert k.index('genl_unregister_family(') < k.index('cancel_delayed_work_sync(') < k.index('rcu_barrier();')
for script in ksu.glob('*.sh'):
    sp.run(['sh','-n',script],check=True)
sp.run(['g++','-std=c++17','-Werror','-Wall','-Wextra','-fsyntax-only','-I'+str(src/'src'),src/'userspace/hma_prio_sync.cpp'],check=True)
print('PASS versions, teardown order, shell syntax, C++17 syntax')
def write_exe(p, content):
    p.write_text(content)
    p.chmod(0o755)
def test_boot(name, expected, prior=None, token=None, ko=True, sync=True, result=0, completed=1, loads=0, retry=False):
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        (d/'bin').mkdir()
        if ko: (d/'hma_prio_shield.ko').write_text('test')
        if sync: write_exe(d/'bin/hma_prio_sync','#!/bin/sh\nexit 88\n')
        if token: (d/token).touch()
        if prior is not None: (d/'.boot_pending').write_text(prior+'\n')
        write_exe(d/'bb','''#!/bin/sh
case "$1" in
uname) echo 6.6.test ;;
lsmod|sleep) exit 0 ;;
setsid) echo launched > daemon-started; exit 0 ;;
insmod) echo load >> calls; exit "$RESULT" ;;
grep|rm|cat) exec "$@" ;;
*) exit 93 ;;
esac
''')
        write_exe(d/'getprop','#!/bin/sh\necho "$COMPLETED"\n')
        script=(ksu/'service.sh').read_text().replace('/data/adb/ksu/bin/busybox',str(d/'bb')).replace('/dev/.hma_prio_sync.pid',str(d/'pid')).replace('-ge 300','-ge 3')
        # Wait for the fake child only, so temporary files cannot outlive the harness.
        script=script.replace('2>&1 &', '2>&1 &\nwait')
        (d/'service.sh').write_text(script)
        env=dict(os.environ,PATH=td+':/usr/bin:/bin',RESULT=str(result),COMPLETED=str(completed))
        rc=sp.run(['sh',d/'service.sh'],env=env,cwd=d,timeout=5).returncode
        marker = d/'.boot_pending'
        def check_files(expected_loads):
            assert (marker.read_text() if marker.exists() else None) == (prior+'\n' if prior is not None else None), name
            assert (d/'disable').exists() == (token=='disable'), name
            assert (d/'remove').exists() == (token=='remove'), name
            calls=(d/'calls').read_text().splitlines() if (d/'calls').exists() else []
            assert calls==['load']*expected_loads, (name,calls)
        assert rc==expected,(name,rc)
        check_files(loads)
        if retry:
            assert not (d/'pid').exists()
            env.update(COMPLETED='1',RESULT='0')
            sp.run(['sh',d/'service.sh'],env=env,cwd=d,timeout=5,check=True)
            check_files(loads+1)
            import time
            for _ in range(100):
                if (d/'daemon-started').exists(): break
                time.sleep(.01)
            assert (d/'daemon-started').exists()
            assert not (d/'pid').exists()  # shell must not overwrite the lock owner's PID
        print('PASS',name)
for name in ('service.sh','action.sh'):
    contents=(ksu/name).read_text()
    assert '.boot_pending' not in contents and '$MARKER' not in contents
assert 'versionCode=119\n' in (ksu/'module.prop').read_text()
test_boot('successful boot',0,loads=1)
test_boot('previous boot marker ignored',0,prior='old',loads=1)
test_boot('empty legacy marker ignored',0,prior='',loads=1)
test_boot('current boot marker ignored',0,prior='current',loads=1)
test_boot('module disabled',0,token='disable')
test_boot('legacy marker and disable',0,prior='old',token='disable')
test_boot('removal pending',0,token='remove')
test_boot('missing KO',1,ko=False)
test_boot('missing executable',1,sync=False)
test_boot('loader returned error then retry',1,result=1,loads=1,retry=True)
test_boot('boot timeout then retry',1,completed=0,loads=1,retry=True)
# Execute actual control-flow code with fake table records, fake time and synchronous stubs.
stub=r"""
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "hma_prio_uapi.h"
typedef uint32_t u32;
typedef uint8_t u8;
struct work_struct {int unused;};
struct sk_buff {int unused;};
struct attr {unsigned value; int len; unsigned char buf[HMA_ROW_WIRE_BYTES * 2];};
struct genl_info {struct attr *attrs[HMA_PRIO_ATTR_MAX+1];};
struct hma_policy_table {unsigned caller_count,capacity,rcu;};
static struct hma_policy_table *g_active_policy;
static unsigned long jiffies;
static int locked,timer,reply_error,allocs;
#define HZ 100
#define DEFINE_MUTEX(x) int x
#define DECLARE_DELAYED_WORK(x,f) int x
#define mutex_lock(x) do {assert(!locked);locked=1;}while(0)
#define mutex_unlock(x) do {assert(locked);locked=0;}while(0)
#define lockdep_assert_held(x) assert(locked)
#define mod_delayed_work(w,x,t) do {timer=1;}while(0)
#define cancel_delayed_work(x) do {timer=0;}while(0)
#define time_after_eq(a,b) ((long)((a)-(b)) >= 0)
#define nla_get_u32(x) ((x)->value)
#define nla_get_u8(x) ((x)->value)
#define nla_data(x) ((void*)(x)->buf)
#define nla_len(x) ((x)->len)
#define genlmsg_new(a,b) calloc(1,sizeof(struct sk_buff))
#define genlmsg_put_reply(s,...) (s)
#define nla_put_u32(...) 0
#define nlmsg_free(s) free(s)
#define genlmsg_end(s,h) ((void)0)
#define genlmsg_reply(s,i) (free(s),reply_error)
#define rcu_dereference_protected(x,y) (x)
#define rcu_assign_pointer(x,y) ((x)=(y))
struct hma_pkg_table {unsigned rcu;};
struct hma_apk_table {unsigned rcu;};
static struct hma_pkg_table *g_active_pkgs;
static struct hma_apk_table *g_active_apks;
static void hma_pkg_table_free(struct hma_pkg_table *p){free(p);}
static void hma_apk_table_free(struct hma_apk_table *p){free(p);}
#include <stddef.h>
#define container_of(ptr,type,field) ((type *)((char *)(ptr)-offsetof(type,field)))
#define rcu_head hma_mock_rcu
#define call_rcu(a,b) b((struct rcu_head *)(a))
struct rcu_head {unsigned unused;};
#define hma_policy_finalize(x) ((void)0)
static struct hma_policy_table *hma_policy_alloc(u32 n,const char *g,u8 m) {
 struct hma_policy_table *p=calloc(1,sizeof(*p)); p->capacity=n; allocs++; return p;
}
static void hma_policy_free(struct hma_policy_table *p) {if(p)allocs--; free(p);}
static int hma_policy_add_row(struct hma_policy_table *p,u32 uid,const u8 *data) {
 if(p->caller_count>=p->capacity) return -ENOSPC;
 p->caller_count++;return 0;
}
"""
cases=r"""
int main(void) {
 struct genl_info info={0};
 struct attr count={.value=1},tx={0},blob={.len=HMA_ROW_WIRE_BYTES};
 assert(cmd_begin(NULL,&info)==-EINVAL);
 info.attrs[HMA_PRIO_ATTR_EXPECTED_ROWS]=&count;
 info.attrs[HMA_PRIO_ATTR_TX_ID]=&tx;
 info.attrs[HMA_PRIO_ATTR_ROWS_BLOB]=&blob;
 reply_error=-EIO;
 assert(cmd_begin(NULL,&info)==-EIO && !allocs);
 reply_error=0;
 assert(cmd_begin(NULL,&info)==0 && timer);
 tx.value=g_staging_tx_id;
 assert(cmd_add_rows(NULL,&info)==0);
 assert(cmd_commit(NULL,&info)==0 && !timer && allocs==1);
 struct hma_policy_table *active=g_active_policy;
 assert(cmd_begin(NULL,&info)==0);
 assert(cmd_commit(NULL,&info)==-ESTALE && g_staging_policy);
 tx.value=g_staging_tx_id;
 assert(cmd_commit(NULL,&info)==-EINVAL && g_active_policy==active && allocs==1);
 assert(cmd_begin(NULL,&info)==0);
 tx.value=g_staging_tx_id;
 blob.len*=2;
 assert(cmd_add_rows(NULL,&info)==-ENOSPC && allocs==1);
 blob.len/=2;
 assert(cmd_begin(NULL,&info)==0);
 tx.value=g_staging_tx_id;
 jiffies+=HMA_TX_IDLE-1;
 assert(cmd_add_rows(NULL,&info)==0);
 jiffies++;
 hma_expire_staging(NULL);
 assert(allocs==2);
 jiffies+=HMA_TX_IDLE;
 hma_expire_staging(NULL);
 assert(allocs==1 && g_active_policy==active);
 jiffies=ULONG_MAX-10;
 assert(cmd_begin(NULL,&info)==0);
 tx.value=g_staging_tx_id;
 jiffies+=HMA_TX_IDLE;
 assert(cmd_commit(NULL,&info)==-ETIMEDOUT && allocs==1);
 assert(cmd_begin(NULL,&info)==0);
 g_active_pkgs=calloc(1,sizeof(*g_active_pkgs));
 g_staging_pkgs=calloc(1,sizeof(*g_staging_pkgs));
 g_active_apks=calloc(1,sizeof(*g_active_apks));
 g_staging_apks=calloc(1,sizeof(*g_staging_apks));
 assert(cmd_clear(NULL,&info)==0);
 assert(!g_active_pkgs && !g_active_apks && !g_staging_pkgs && !g_staging_apks);
 assert(cmd_clear(NULL,&info)==0);
 assert(!timer && !locked && !allocs && !g_active_policy && !g_staging_policy);
 return 0;
}
"""
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    unit=stub+k[k.index('static struct hma_policy_table *g_staging_policy;'):k.index('static __always_inline bool hma_should_hide_uid')]+k[k.index('static int cmd_begin('):k.index('static int cmd_pkg_begin(')]+cases
    (d/'tx.c').write_text(unit)
    sp.run(['gcc','-std=gnu11','-O1','-fsanitize=undefined,address','-no-pie','-I'+str(src/'src'),d/'tx.c','-o',d/'tx'],check=True)
    sp.run([d/'tx'],check=True)
    print('PASS transaction lifecycle with stubbed kernel APIs and ASan/UBSan')
# The generated translation unit uses only synthetic STATUS replies.
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    cpp=(src/'userspace/hma_prio_sync.cpp').read_text()
    start=cpp.index('        MsgBuf req{};')
    end=cpp.index('    template <typename T>',start)
    simulated=r"""
        if (!replyOut || cmd != HMA_PRIO_CMD_STATUS) abort();
        replyOut->len = NLMSG_HDRLEN + GENL_HDRLEN;
        const uint32_t counts[] = {11, 22, 33, 44};
        const int mode=std::atoi(std::getenv("TEST_MODE"));
        if (mode!=5) {
            uint8_t zero=0;
            uint32_t calls=0, hooks=15;
            uint64_t pairs=0;
            appendAttr(*replyOut,HMA_PRIO_ATTR_ENABLED,&zero,1);
            appendAttr(*replyOut,HMA_PRIO_ATTR_ISOLATED_MODE,&zero,1);
            appendAttr(*replyOut,HMA_PRIO_ATTR_HOOKS_MASK,&hooks,4);
            appendAttr(*replyOut,HMA_PRIO_ATTR_CALLER_COUNT,&calls,4);
            appendAttr(*replyOut,HMA_PRIO_ATTR_HIDDEN_PAIRS,&pairs,8);
        }
        if (mode)
            appendAttr(*replyOut, HMA_PRIO_ATTR_MISSED, counts, mode==2 ? 4 : sizeof(counts));
        if(mode==6) appendAttr(*replyOut,HMA_PRIO_ATTR_ENABLED,counts,1);
        if(mode==7) {
            appendAttr(*replyOut,HMA_PRIO_ATTR_UNSPEC,nullptr,0);
            appendAttr(*replyOut,HMA_PRIO_ATTR_UNSPEC,nullptr,0);
        }
        if(mode==4) replyOut->len++;
        else appendAttr(*replyOut, HMA_PRIO_ATTR_GEN_STR, "abc", mode==3 ? 3 : 4);
        return true;
    }
"""
    cpp=cpp[:start]+simulated+cpp[end:]
    cpp=cpp[:cpp.index('int main(int argc,')]+'int main(){GenlClient client;return client.printStatus()?0:1;}\n'
    (d/'status.cpp').write_text(cpp)
    sp.run(['g++','-std=c++17','-O1','-fsanitize=address,undefined','-no-pie','-I'+str(src/'src'),d/'status.cpp','-o',d/'status'],check=True)
    for mode,val in enumerate(('unavailable','getprio=11 setprio=22 ioprio_get=33 ioprio_set=44','unavailable',None,None)):
        r=sp.run([d/'status'],env=dict(os.environ,TEST_MODE=str(mode)),capture_output=True,text=True)
        assert r.returncode==int(val is None) and not r.stderr and (val is None or val in r.stdout),(mode,r)
    print('PASS 5 synthetic STATUS cases (old format, current format, short counters, unterminated string, trailing byte)')

    r=sp.run([d/'status'],env=dict(os.environ,TEST_MODE='5'),capture_output=True,text=True)
    assert r.returncode==1 and 'diagnostic only' in r.stdout
    print('PASS incomplete status is diagnostic only and returns nonzero')
    for mode,code in [('6',1),('7',0)]:
        r=sp.run([d/'status'],env=dict(os.environ,TEST_MODE=mode),capture_output=True,text=True)
        assert r.returncode==code and not r.stderr
    print('PASS duplicate effective attribute rejected, repeated alignment padding accepted')

# Verify new v1.0.18 caller resolution (SDK sandbox + isolated birth tag) and RCU pkg/apk hash tables.
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    ext=r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
struct rcu_head { int unused; };
#ifndef __always_inline
#define __always_inline inline
#endif
#define __aligned(x) __attribute__((aligned(x)))
#define likely(x) (x)
#define unlikely(x) (x)
#define GFP_KERNEL 0
#define EINVAL 22
#define ENOMEM 12
#define ENOSPC 28
#define struct_size(p, member, n) (sizeof(*(p)) + (size_t)(n) * sizeof((p)->member[0]))
static inline void *kvzalloc(size_t n, int flags) { (void)flags; return calloc(1, n); }
static inline void kvfree(const void *p) { free((void *)p); }
static inline unsigned int hweight64(u64 w) { return (unsigned int)__builtin_popcountll(w); }
static inline size_t strscpy(char *dst, const char *src, size_t size) {
    size_t len = strlen(src);
    if (size == 0) return 0;
    if (len >= size) len = size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
    return len;
}
#include "hma_prio_uapi.h"
#include "hma_prio_policy.h"
"""
    pol_src = (src/'src/hma_prio_policy.c').read_text()
    pol_body = pol_src[pol_src.index('static inline bool hma_is_app_uid'):]
    main_ext = r"""
int main(void) {
    /* 1. Caller resolution: regular, SDK sandbox, tagged isolated, untagged isolated */
    assert(hma_policy_resolve_caller(10123, 0) == 10123);
    assert(hma_policy_resolve_caller(20123, 0) == 10123);
    assert(hma_policy_resolve_caller(120123, 0) == 110123);
    assert(hma_policy_resolve_caller(99042, 124) == 10123); /* tag = app_idx(123) + 1 */
    assert(hma_policy_resolve_caller(199042, 124) == 110123);
    assert(hma_policy_resolve_caller(99042, 0) == 99042);

    /* 2. Policy hidden count + isolated exact vs union fallback */
    struct hma_policy_table *tbl = hma_policy_alloc(4, "g1_1", HMA_ISOLATED_UNION);
    assert(tbl);
    u8 bits[HMA_BITMAP_BYTES];
    memset(bits, 0, sizeof(bits));
    bits[0] = (1u << 5) | (1u << 6); /* hide app 10005, 10006 from 10001 */
    assert(hma_policy_add_row(tbl, 10001, bits) == 0);
    hma_policy_finalize(tbl);
    assert(hma_policy_caller_hidden_count(tbl, 10001) == 2);
    assert(hma_policy_caller_hidden_count(tbl, 10002) == 0);
    assert(hma_policy_is_hidden_app(tbl, hma_policy_resolve_caller(99001, 2), 5));
    assert(!hma_policy_is_hidden_app(tbl, hma_policy_resolve_caller(99001, 3), 5)); /* owner 10002 not scoped */
    assert(hma_policy_is_hidden_app(tbl, hma_policy_resolve_caller(99001, 0), 5));  /* untagged falls back to union */
    hma_policy_free(tbl);

    /* 3. Package name -> app_id RCU hash table */
    struct hma_pkg_table *pkgs = hma_pkg_table_alloc(16);
    assert(pkgs);
    assert(hma_pkg_table_add(pkgs, "com.example.hidden", 18, 5) == 0);
    assert(hma_pkg_table_add(pkgs, "com.example.other", 17, 42) == 0);
    u32 out = 0;
    assert(hma_pkg_table_lookup(pkgs, "com.example.hidden", 18, &out) && out == 5);
    assert(hma_pkg_table_lookup(pkgs, "com.example.other", 17, &out) && out == 42);
    assert(!hma_pkg_table_lookup(pkgs, "com.example.missing", 19, &out));
    hma_pkg_table_free(pkgs);

    /* 4. APK (dev, ino) -> app_id RCU hash table */
    struct hma_apk_table *apks = hma_apk_table_alloc(16);
    assert(apks);
    assert(hma_apk_table_add(apks, 0xfd01u, 123456789ULL, 123) == 0);
    assert(hma_apk_table_lookup(apks, 0xfd01u, 123456789ULL, &out) && out == 123);
    assert(!hma_apk_table_lookup(apks, 0xfd01u, 987654321ULL, &out));
    hma_apk_table_free(apks);
    return 0;
}
"""
    (d/'ext.c').write_text(ext + pol_body + main_ext)
    # Strip kernel headers from hma_prio_policy.h via local wrapper dir
    inc = d / 'linux'
    inc.mkdir()
    for h in ('compiler.h', 'rcupdate.h', 'types.h'):
        (inc / h).write_text('#pragma once\n')
    sp.run(['gcc','-std=gnu11','-O1','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-no-pie',
            '-I'+str(d),'-I'+str(src/'src'),d/'ext.c','-o',d/'ext'],check=True)
    sp.run([d/'ext'],check=True)
    print('PASS v1.0.18 caller resolution, hidden count, package & APK RCU hash tables (ASan/UBSan)')
