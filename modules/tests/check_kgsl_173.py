"""Host regressions for KGSL v1.7.3 policy transitions and watcher restart.
This runs extracted pure/control helpers, not a kernel or GPU simulation.
"""
from pathlib import Path
import os, shutil, subprocess as sp, tempfile, time
from check_perf import compile_run, extract, define

ROOT=Path(__file__).resolve().parents[1]

def check_policy(tmp):
    kg=(ROOT/'kgsl-shadow-iso/src/kgsl_shadow_iso.c').read_text()
    code=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
typedef uint32_t u32;
enum iso_mode { MODE_ALL_UNTRUSTED, MODE_WHITELIST, MODE_BLACKLIST };
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v,x) ((v)=(x))
#define rcu_dereference(p) (p)
#define rcu_dereference_protected(p,q) (p)
#define rcu_assign_pointer(p,v) ((p)=(v))
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define atomic64_inc(v) (++*(v))
#define test_bit(i,b) ((b)[i])
static unsigned int grace_periods;
#define synchronize_rcu() (++grace_periods)
static bool ready=true;
static bool isolation_ready(void) {return ready;}
static bool inherit_sdk_sandbox;
static bool enabled;
static u32 mode, min_uid;
static unsigned long policy_updates;
static int kstrtouint(const char *s, unsigned base, unsigned *out) {
    char *end; unsigned long v;
    if(!s || !*s || *s=='-')return -EINVAL;
    errno=0; v=strtoul(s,&end,base);
    if(errno || *end || v>UINT_MAX)return -EINVAL;
    *out=v; return 0;
}
'''
    for name in ('KGSL_AID_USER_OFFSET','KGSL_AID_APP_START','KGSL_AID_APP_END','KGSL_APPID_BITMAP_BITS'):
        code+=define(kg,name)
    code+=r'''
struct kgsl_appid_bitmap {
    bool bits[KGSL_APPID_BITMAP_BITS];
    u32 count;
    bool enabled;
    u32 mode, min_uid;
};
static struct kgsl_appid_bitmap uid_tables[2], uid_staging, uid_direct;
static struct kgsl_appid_bitmap *active_uid_bm=&uid_tables[0];
static bool stage_invalid, stage_open;
'''
    code+=extract(kg,'static inline u32 rule_appid','/* Whole-policy RCU snapshot')
    code+=extract(kg,'static void publish_uid_policy_locked','static int stage_uids_csv_locked')
    code+=extract(kg,'static bool should_isolate_uid','static bool is_kgsl_file')
    code+=extract(kg,'static int parse_mode','static ssize_t ctl_write')
    code+=r'''
struct mm_struct {int key, refs;};
struct kgsl_mm_shadow {struct mm_struct *mm;u32 uid;bool isolated;int free_list,node;};
static struct kgsl_mm_shadow *table[8];
static int mm_ht_lock, active_mm_count, active_private_mm_count, reap_work;
static bool fail_alloc;
#define HZ 250
#define spin_lock_irqsave(l,f) do {(void)(l);(f)=0;} while(0)
#define spin_unlock_irqrestore(l,f) do {(void)(l);(void)(f);} while(0)
#define mmgrab(p) (++(p)->refs)
#define atomic_inc(p) (++*(p))
#define atomic_inc_return(p) (++*(p))
#define hash_add(ht,n,k) (table[entry->mm->key]=entry)
#define schedule_delayed_work(w,d) ((void)(w),(void)(d))
#define INIT_LIST_HEAD(p) (*(p)=0)
#define kfree(p) free(p)
static struct kgsl_mm_shadow *find_mm_shadow_locked(struct mm_struct *mm) {return table[mm->key];}
static struct kgsl_mm_shadow *pool_pop_entry_atomic(void) {
    return fail_alloc?NULL:calloc(1,sizeof(struct kgsl_mm_shadow));
}
'''
    code+=extract(kg,'static void publish_mm_locked','static void detach_mm_locked')
    code+=extract(kg,'static int mm_mapping_policy','/* The last-resort')
    code+=r'''
static int commit(const char *s) { char arg[100]; strcpy(arg,s); return commit_policy_locked(arg); }
int main(void) {
    bool isolate;
    struct mm_struct a={0,0}, b={1,0}, c={2,0}, d={3,0}, e={4,0};
    uid_tables[0].enabled=true;uid_tables[0].min_uid=10000;
    assert(mm_mapping_policy(&a,10000,&isolate)==0 && isolate);
    assert(mm_mapping_policy(&b,1000,&isolate)==0 && !isolate);
    assert(active_mm_count==2 && active_private_mm_count==1);
    uid_staging.bits[1]=true; uid_staging.count=1; stage_open=true;
    assert(commit("1 nonsense 10000 1")==-EINVAL);
    assert(commit("0 whitelist 10000 1")==-EINVAL);
    assert(commit("1 whitelist 100000 1")==-EINVAL);
    assert(commit("1 whitelist 10000 2")==-EINVAL);
    assert(grace_periods==0 && active_uid_bm==&uid_tables[0]);
    assert(commit("1 whitelist 10000 1")==0);
    assert(grace_periods==1 && policy_updates==1 && !stage_open);
    assert(active_uid_bm->mode==MODE_WHITELIST && active_uid_bm->enabled);
    assert(!should_isolate_uid(10000) && should_isolate_uid(10001));
    assert(mm_mapping_policy(&a,10000,&isolate)==0 && isolate);
    assert(mm_mapping_policy(&b,10001,&isolate)==0 && !isolate);
    assert(mm_mapping_policy(&c,10000,&isolate)==0 && !isolate);
    assert(mm_mapping_policy(&d,10001,&isolate)==0 && isolate);
    assert(active_mm_count==4 && active_private_mm_count==2);
    /* Disabled policy applies to new mm only; direct update cannot overwrite
       an in-progress staging bitmap. */
    stage_open=true;
    snapshot_uid_direct_locked();uid_direct.enabled=false;
    publish_uid_policy_locked(&uid_direct);
    assert(uid_staging.count==1 && uid_staging.bits[1]);
    assert(mm_mapping_policy(&d,10001,&isolate)==0 && isolate);
    fail_alloc=true;
    assert(mm_mapping_policy(&e,10001,&isolate)==-ENOMEM && !table[4]);
    fail_alloc=false;
    assert(mm_mapping_policy(&e,10001,&isolate)==0 && !isolate);
    assert(commit("1 whitelist 10000 0")==0);
    assert(grace_periods==2 && policy_updates==2); /* no-op commit */
    for(unsigned i=0;i<5;i++){assert(table[i]->mm->refs==1);free(table[i]);}
    puts("KGSL atomic policy, immutable existing sessions, invalid/no-op commit and metadata OOM PASS");
}
'''
    compile_run(tmp,'kgsl_policy',code)

def check_daemon(tmp):
    d=tmp/'watcher';shutil.copytree(ROOT/'kgsl-shadow-iso/ksu_module',d)
    logs=d/'logs';logs.mkdir()
    (logs/'.watcher-active').write_text('test-generation\n')
    calls=d/'calls'; refresh=d/'refresh'
    bb=d/'bb'
    bb.write_text('''#!/bin/sh
case "$1" in
sleep) exec sleep 0.03 ;;
inotifyd)
  echo call >> "$TEST_CALLS"
  [ -e "$TEST_CALLS.first" ] || { touch "$TEST_CALLS.first"; exit 1; }
  exec sleep 60 ;;
esac
exec "$@"
''')
    bb.chmod(0o755)
    (d/'watcher_cb.sh').write_text('#!/bin/sh\necho refresh >> "$TEST_REFRESH"\n')
    env=dict(os.environ,BB=str(bb),TEST_CALLS=str(calls),TEST_REFRESH=str(refresh))
    p=sp.Popen(['sh',d/'watcher_daemon.sh','test-generation'],env=env,
               stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    try:
        for _ in range(200):
            if calls.exists() and len(calls.read_text().splitlines())>=2 and refresh.exists():
                break
            time.sleep(0.02)
        else:
            raise AssertionError('watcher failed to restart and refresh after exit')
        assert 'inotifyd exited; restarting' in (logs/'boot.log').read_text()
        (logs/'.watcher-active').unlink()
        p.terminate()
        assert p.wait(timeout=3)==0
    finally:
        if p.poll() is None:
            p.kill();p.wait()
    print("KGSL watcher supervisor restart, initial refresh and stop PASS")

def check_legacy_retry(tmp):
    d=tmp/'legacy';shutil.copytree(ROOT/'kgsl-shadow-iso/ksu_module',d)
    logs=d/'logs';logs.mkdir()
    (logs/'.watcher-active').write_text('legacy-generation\n')
    bb=d/'bb'
    bb.write_text("""#!/bin/sh
case "$1" in
flock) exit 1 ;;
sleep) exec sleep 0.02 ;;
esac
exec "$@"
""")
    bb.chmod(0o755)
    (d/'sync_exempt.sh').write_text("""#!/bin/sh
mkdir "$TEST_DIR/busy" || { touch "$TEST_DIR/concurrent"; exit 1; }
echo call >> "$TEST_DIR/calls"
n=$(wc -l < "$TEST_DIR/calls")
sleep 0.02
rmdir "$TEST_DIR/busy"
[ "$n" -ge 7 ]
""")
    env=dict(os.environ,BB=str(bb),TEST_DIR=str(d))
    sp.run(['sh',d/'watcher_cb.sh','y','/data/system','packages.list'],env=env,check=True)
    # Retry after more than the old five-failure limit without any new event.
    for _ in range(300):
        if (d/'calls').exists() and len((d/'calls').read_text().splitlines())>=7 and not (logs/'.refresh-lock.legacy-generation').exists():
            break
        time.sleep(0.02)
    else:
        raise AssertionError('legacy watcher did not recover')
    assert not (d/'concurrent').exists()
    assert not (logs/'.refresh-pending.legacy-generation').exists()
    (logs/'.watcher-active').unlink()
    print("KGSL legacy BusyBox retry after six consecutive failures PASS")

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)
        check_policy(tmp)
        check_daemon(tmp)
        check_legacy_retry(tmp)
