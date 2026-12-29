"""Host-only tests. No KSU, kernel insertion, real network messages or root."""
import os, tempfile, subprocess as sp, sys
from pathlib import Path

src = Path(sys.argv[1] if len(sys.argv)>1 else ".").resolve()
k = (src/'src/hma_prio_main.c').read_text()
ksu = src/'ksu_module'
assert 'MODULE_VERSION("1.0.16")' in k
assert 'version=v1.0.16\n' in (ksu/'module.prop').read_text()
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
lsmod|sleep|setsid) exit 0 ;;
insmod) echo load >> calls; exit "$RESULT" ;;
grep|rm|cat) exec "$@" ;;
*) exit 93 ;;
esac
''')
        write_exe(d/'getprop','#!/bin/sh\necho "$COMPLETED"\n')
        script=(ksu/'service.sh').read_text().replace('/data/adb/ksu/bin/busybox',str(d/'bb')).replace('/dev/.hma_prio_sync.pid',str(d/'pid')).replace('-ge 300','-ge 3')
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
            assert (d/'pid').exists()
        print('PASS',name)
for name in ('service.sh','action.sh'):
    contents=(ksu/name).read_text()
    assert '.boot_pending' not in contents and '$MARKER' not in contents
assert 'versionCode=116\n' in (ksu/'module.prop').read_text()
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
#define call_rcu(a,b) hma_policy_free(old)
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
 assert(cmd_clear(NULL,&info)==0);
 assert(!timer && !locked && !allocs && !g_active_policy && !g_staging_policy);
 return 0;
}
"""
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    unit=stub+k[k.index('static struct hma_policy_table *g_staging_policy;'):k.index('static void hma_policy_rcu_free')]+k[k.index('static int cmd_begin('):k.index('static int cmd_status(')]+cases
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
        if (mode)
            appendAttr(*replyOut, HMA_PRIO_ATTR_MISSED, counts, mode==2 ? 4 : sizeof(counts));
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
