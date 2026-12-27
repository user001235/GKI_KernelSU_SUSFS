"""Host regressions for the three GKI modules. No device, root or network needed."""
from pathlib import Path
import os, re, shutil, subprocess as sp, tempfile, time

ROOT = Path(__file__).resolve().parents[1]
def run(*args, **kw):
    return sp.run(args, check=True, **kw)

def put(p, text):
    p.write_text(text)
    p.chmod(0o755)

# Model procfs's one-command write and separate authoritative kernel snapshot.
# stdout is redirected by the real shell script, and errors return nonzero.
KGSL_CTL_FIXTURE = r'''
import os, pathlib, sys
p=pathlib.Path(os.environ['STATUS'])
policy=p.parent/'policy'
staged=p.parent/'staged'
interval=p.parent/'interval'
command=pathlib.Path(next(x[3:] for x in sys.argv[1:] if x.startswith('if='))).read_text()
assert command.endswith('\n') and len(command.encode()) <= 4096
sys.stdout.write(command)
args=command.strip().split()
kind=args[0]
if os.environ.get('FAIL_CTL')==kind:
    print('simulated proc write failure',file=sys.stderr)
    sys.exit(1)
if kind=='uids_begin':
    staged.write_text('')
elif kind=='uids_add_csv':
    with staged.open('a') as f:
        f.write(args[1].replace(',','\n')+'\n')
elif kind=='sync_interval_ms':
    interval.write_text(args[1])
elif kind=='uids_commit':
    if os.environ.get('DROP_COMMIT')=='1':
        sys.exit(0)
    assert len(args)==5
    ids=sorted(set(map(int,staged.read_text().split())))
    n,mode,min_uid,enabled=args[1:]
    assert len(ids)==int(n)
    policy.write_text(f'policy {mode} {min_uid} {enabled} {n}\n'+''.join(f'{i}\n' for i in ids))
    effective='0' if os.environ.get('BAD_EFFECTIVE')=='1' else enabled
    ready=os.environ.get('READY','1')
    if ready=='0': effective='0'
    index={'all_untrusted':0,'whitelist':1,'blacklist':2}[mode]
    p.write_text(f'version: 1.7.8\nisolation_ready: {ready}\neffective_enabled: {effective}\nmode: {mode} ({index})\nenabled: {enabled}\nmin_uid: {min_uid}\nshadow_pgoff: 0xeffff\nshadow_size: 32768\nsync_own_ctx: 1 (interval_ms={interval.read_text()}, timer_active=0)\nuid_rules ({n}):\n')
'''

def check_sync(src, tmp):
    cpu = src.name == 'cpuclock-shield'
    kg = src.name == 'kgsl-shadow-iso'
    d = tmp / src.name
    shutil.copytree(src / 'ksu_module', d)
    (d/'logs').mkdir(exist_ok=True)
    bb = d / 'bb'
    put(bb, """#!/bin/sh
case "$1" in
sleep) exec sleep 0.03 ;;
grep) if [ "$PATH_FIXTURE" = 1 ] && [ "$2" = -Fxq ] && [ "$4" = "$PROC" ]; then
    last=$(cat "$PROC")
    case "$last" in
      "exempt_commit "*) [ "$3" = "[exempt_appids (${last#* })]" ]; exit $?;;
      *) exit 1;;
    esac
    fi ;;
dd) if [ -n "$KGSL_CTL_FIXTURE" ] && [ "$CTL" != /dev/full ]; then
    shift; exec python3 "$KGSL_CTL_FIXTURE" "$@"
    fi ;;
--list) echo flock; exit 0 ;;
flock) if [ "$2" = --help ]; then echo 'Usage: flock'; exit; fi ;;
esac
exec "$@"
""")
    put(d/'cmd', '#!/bin/sh\ncat "$INPUT"\n')
    pkg = d/'list'
    pkg.write_text("com.test 112345 x\ncom.example 12346 x\n")
    ctl = d/'ctl'
    ctl.touch()
    (d/'exempt_uids').touch()
    (d/'policy_abi').write_text('2')
    (d/'uid_min').write_text('10000')
    status = d/'status'
    status.write_text(("version: 1.7.8\nisolation_ready: 1\neffective_enabled: 0\n" if kg else "")+"mode: all_untrusted (0)\nenabled: " + ("0" if kg else "1")+"\n")
    if kg:
        (d/'policy').write_text('policy all_untrusted 10000 0 0\n')
        put(d/'ctl_fixture.py', KGSL_CTL_FIXTURE)
    inp = d/'input'
    env = dict(os.environ, PATH=str(d)+':'+os.environ['PATH'], BB=str(bb),
               INPUT=str(inp), PARAM_DIR=str(d), PROC=str(ctl), CTL=str(ctl),
               STATUS=str(status), PKG_LIST=str(pkg), PKG_LIST_FILE=str(pkg))
    if kg:
        env.update(KGSL_CTL_FIXTURE=str(d/'ctl_fixture.py'))
    if not kg and not cpu:
        env.update(PATH_FIXTURE='1')
    def sync(ok=True, mode='live', **overrides):
        result = sp.run(['sh',d/'sync_exempt.sh',mode],env=dict(env,**overrides))
        assert (result.returncode == 0) == ok, (src, mode, result)
    target = d/'exempt_uids' if cpu else ctl
    cache = d/'logs/sys_appids.cache'
    for n in [1,199,200,201,401,1000]:
        inp.write_text(''.join(f'package:x{i} uid:{10000+i},{110000+i}\n' for i in range(n))+
                       'package:outside uid:9999,20000\n')
        (d/'exempt_count').write_text(str(n)+'\n')
        sync()
        if not kg:
            assert target.read_text().strip() == (f'commit {n} 10000' if cpu else f'exempt_commit {n}')
        else:
            assert target.read_text().strip() == f'uids_commit {n} all_untrusted 10000 1'
        if kg or cpu:
            assert len(cache.read_text().splitlines()) == n
    old = target.read_bytes()
    inp.write_text('invalid\n')
    sync(False)
    assert old == target.read_bytes()
    if kg or cpu:
        sync(mode='cache')
        before = cache.read_bytes()
        inp.write_text('package:changed uid:10000\n')
        if cpu:
            sync(False)
        else:
            sync_failed_write(d,env)
        assert before == cache.read_bytes()
        cache.write_text('12345\ncorrupt\n')
        sync(False,mode='cache')
    if kg:
        # Simulate real write errors and a false-success write, including
        # an equal-sized but different active rule set.
        inp.write_text('package:a uid:10000\npackage:b uid:10001\n')
        sync()
        before=(d/'policy').read_bytes()
        cache_before=cache.read_bytes()
        inp.write_text('package:a uid:10002\npackage:b uid:10003\n')
        for failure in ('uids_add_csv','uids_commit'):
            sync(False,FAIL_CTL=failure)
            assert (d/'policy').read_bytes()==before
            assert cache.read_bytes()==cache_before
            assert 'control write '+failure+' failed' in (d/'logs/boot.log').read_text()
        sync(False,DROP_COMMIT='1')
        assert (d/'policy').read_bytes()==before
        assert cache.read_bytes()==cache_before
        assert 'policy readback mismatch' in (d/'logs/boot.log').read_text()
        sync(False,BAD_EFFECTIVE='1')
        assert cache.read_bytes()==cache_before
        assert 'effective state/interval readback mismatch' in (d/'logs/boot.log').read_text()
        sync()
        assert sp.run(['sh',d/'sync_exempt.sh','live'],env=dict(env,READY='0')).returncode==3
        assert 'isolation_ready=0' in (d/'logs/boot.log').read_text()
        conf=d/'config.conf'
        oldconf=conf.read_bytes()
        conf.write_text('MODE=invalid\n')
        r=sp.run(['sh',d/'action.sh'],env=env,capture_output=True,text=True)
        assert r.returncode and 'rc=2' in r.stdout and '策略已提交' not in r.stdout
        conf.write_bytes(oldconf)
        sync() # idempotent re-submit
        assert (d/'policy').read_text()=='policy all_untrusted 10000 1 2\n10002\n10003\n'
        assert cache.read_text()=='10002\n10003\n'
        print('KGSL rc=3, invalid config rc=2, real /dev/full write rejection, staged/commit errors, false success, equal-count mismatch, effective readback and no-op PASS')
        (d/'config.conf').write_text('MODE=whitelist\nTARGET_PACKAGES="com.test com.example"\n')
        sync()
        assert 'rules=2,' in (d/'logs/boot.log').read_text().splitlines()[-1]
        # Atomic full policy, old pause marker removed only on success.
        status.write_text("version: 1.7.8\nmode: whitelist (1)\nenabled: 0\nshadow_pgoff: 0xeffff\nshadow_size: 32768\nsync_own_ctx: 1\n")
        mark=d/'logs/.sync-paused'
        mark.touch()
        sync()
        assert ctl.read_text().strip() == 'uids_commit 2 whitelist 10000 1' and not mark.exists()
        old=ctl.read_bytes()
        with (d/'config.conf').open('a') as f:
            f.write('SYNC_OWN_CTX=0\n')
        sync(False)
        assert ctl.read_bytes()==old
        with (d/'config.conf').open('a') as f:
            f.write('SYNC_OWN_CTX=1\nSHADOW_SIZE=16384\n')
        sync(False)
        assert ctl.read_bytes()==old
        status.write_text("version: 1.7.4\n")
        sync(False)
        assert ctl.read_bytes()==old
    (d/'logs/.watcher-active').write_text('test-generation\n')
    # Hold the query open so a second change arrives after the snapshot.
    put(d/'sync_exempt.sh', '''#!/bin/sh
echo pass >> "$INPUT.calls"
sleep 0.20
''')
    def event(name):
        run('sh',d/'watcher_cb.sh','y','/data/system',name,env=env)
    def wait_calls(n):
        for _ in range(150):
            calls=d/'input.calls'
            if calls.exists() and len(calls.read_text().splitlines())>=n:
                return
            time.sleep(0.02)
        raise AssertionError(('lost package event',d,n))
    event('other')
    assert not (d/'input.calls').exists()
    event('packages.list')
    wait_calls(1)
    event('packages.list')
    wait_calls(2)
    time.sleep(0.25)
    # A failed query must be retried without a new package event.
    put(d/'sync_exempt.sh', """#!/bin/sh
echo pass >> "$INPUT.calls"
if [ ! -f "$INPUT.failed" ]; then
    touch "$INPUT.failed"
    exit 1
fi
exit 0
""")
    event('packages.list')
    wait_calls(4)
    time.sleep(0.15)
    assert not (d/'logs/.refresh-pending').exists()
    if kg: assert not list((d/'logs').glob('.refresh-pending.*'))
    # Stop marker cancels pending retry work.
    (d/'logs/.watcher-active').unlink()
    event('packages.list')
    time.sleep(0.15)
    assert len((d/'input.calls').read_text().splitlines()) == 4
    print(src.name,'sync and watcher PASS')

def sync_failed_write(d,env):
    assert sp.run(['sh',d/'sync_exempt.sh','live'],env=dict(env,CTL='/dev/full'),stderr=sp.DEVNULL).returncode != 0

def check_c(tmp):
    def read(folder):
        return next((ROOT/folder/'src').glob('*.c')).read_text()
    path,kg,cpu=map(read,['path-shield','kgsl-shadow-iso','cpuclock-shield'])
    def extract(s,a,b):
        return s[s.index(a):s.index(b,s.index(a))]
    def define(s,name):
        return re.search('^#define '+name+r'\s+.*$',s,re.M)[0]+'\n'
    code = r'''
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <assert.h>
#include <string.h>
#include <sys/types.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint8_t u8;
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define likely(x) (x)
#define unlikely(x) (x)
#define CPUCLOCK_MAX 3
#define CPUCLOCK_PROF 0
#define PAGE_SIZE 4096
#define PAGE_SHIFT 12
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
struct page { u8 bytes[PAGE_SIZE]; };
#define page_address(p) ((p)->bytes)
static unsigned long shadow_size=32768;
static bool memstore_changed;
'''
    code+=define(cpu,'BOGUS_CPUCLOCK')
    code+=define(cpu,'BOGUS_TIMER_CPUCLOCK')
    for name in ('KGSL_MEMSTORE_SLOT_SIZE','KGSL_MAX_SHADOW_PAGES','KGSL_CTX_BITS'):
        code+=define(kg,name)
    code+='''
struct kgsl_mm_shadow { struct page *pages[KGSL_MAX_SHADOW_PAGES]; };
struct page *orig_shadow_pages[KGSL_MAX_SHADOW_PAGES];
'''

    code+=extract(path,'static long shield_errno','enum probe_kind')
    code+=extract(kg,'static inline unsigned int configured_slot_limit','/* All membership')
    code+=extract(cpu,'static bool inherit_sdk_sandbox;', 'module_param(inherit_sdk_sandbox')
    code+=extract(cpu,'static inline u32 rule_appid', 'static __always_inline bool is_appid_exempt')
    code+=extract(kg,'static bool epoch_matches','static u64 next_epoch_locked')
    code+=r'''
#include <stdlib.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#define AID_USER_OFFSET 100000U
#define AID_APP_START 10000U
#define AID_APP_END 19999U
#define APPID_BITMAP_BITS 10000U
#define kstrdup(s,g) strdup(s)
#define kfree free
#define mutex_lock(l) ((void)0)
#define mutex_unlock(l) ((void)0)
#define bitmap_zero(x,n) memset(x,0,sizeof(x))
#define test_bit(i,x) ((x)[(i)])
#define __set_bit(i,x) ((x)[(i)]=1)
static bool stage_invalid, stage_open;
static unsigned uid_min=10000;
static char *skip_spaces(char *s){while(isspace((unsigned char)*s))s++;return s;}
#define rcu_dereference_protected(a,b) (a)
#define rcu_dereference(a) (a)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define scnprintf snprintf
#include <stdio.h>
#define rcu_assign_pointer(a,b) ((a)=(b))
#define synchronize_rcu() ((void)0)
#define bitmap_copy(a,b,n) memcpy(a,b,n)
struct kernel_param {int dummy;};
struct exempt_bitmap { unsigned char bits[10000]; unsigned count, minimum; };
static struct exempt_bitmap staging_table, exempt_tables[2], *active_exempt=exempt_tables;
#define active (*active_exempt)
static int kstrtouint(const char *s,int base,unsigned *out){
    char *end;
    unsigned long n=strtoul(s,&end,base);
    if(*end || s==end || n>UINT_MAX)return -EINVAL;
    *out=n; return 0;
}
static char *strim(char *s){
    while(isspace((unsigned char)*s))s++;
    size_t n=strlen(s);
    while(n && isspace((unsigned char)s[n-1])) s[--n]=0;
    return s;
}
#define send_cmd(s) exempt_uids_set(s,NULL)
'''
    code+=extract(cpu,'static int parse_csv_into_bitmap','static const struct kernel_param_ops minimum_ops')
    code+=extract(cpu,'static int exempt_uids_set','static int exempt_uids_get')
    code+=r'''
struct kretprobe_instance {void *data;};
struct pt_regs {int err;};
#define regs_return_value(r) ((r)->err)
#define atomic64_inc(p) (++*(p))
static bool unloading;
static struct fake_task { void *mm; } task, *current=&task;
static int hits_ctx_destroy, destroy_errors, stale_destroy_rets;
static bool mm_del_owned_ctx(void *mm, u32 id, u64 epoch) { return id==24 && epoch_matches(epoch,7); }
'''
    code+=extract(kg,'struct destroy_data {','static int krp_destroy_entry')
    code+=extract(kg,'static int krp_destroy_ret','/*\n * Demand wake')
    code+=r'''
int main(void) {
    assert(!send_cmd("10005,110005") && active.count==1);
    assert(!send_cmd("begin"));
    assert(!send_cmd("+10008,10009"));
    assert(send_cmd("commit 3") && active.bits[5] && active.count==1);
    assert(!send_cmd("commit 2") && active.count==2 && active.bits[8]);
    assert(!send_cmd("begin"));
    assert(send_cmd("+10010,bad"));
    assert(send_cmd("commit") && active.count==2 && active.bits[8]);
    assert(!send_cmd("begin") && !send_cmd("+10001,10002,10003"));
    assert(!send_cmd("commit") && active.count==3);
    assert(send_cmd("commit") && send_cmd("+10001") && active.count==3);
    assert(!send_cmd("begin") && !send_cmd("+10005"));
    assert(send_cmd("commit 1 100000") && active.count==3 && uid_min==10000);
    assert(!send_cmd("commit\t1\t12345") && active.minimum==12345 && active.bits[5]);
    char buf[PAGE_SIZE];
    assert(minimum_get(buf,NULL)>0 && !strcmp(buf,"12345\n"));
    assert(!send_cmd("begin") && !send_cmd("commit 0 11000") && active.count==0 && active.minimum==11000);
    assert(!send_cmd("begin") && !minimum_set("10000",NULL) && send_cmd("commit"));
    assert(!send_cmd("clear") && active.count==0);
    struct destroy_data d={24,7};
    struct kretprobe_instance ri={&d};
    struct pt_regs r={-1};
    krp_destroy_ret(&ri,&r);
    assert(destroy_errors==1 && !hits_ctx_destroy);
    r.err=0; krp_destroy_ret(&ri,&r);
    assert(destroy_errors==1 && hits_ctx_destroy==1);
    d.epoch=6; krp_destroy_ret(&ri,&r);
    assert(hits_ctx_destroy==1 && stale_destroy_rets==1);
    d.epoch=0; krp_destroy_ret(&ri,&r);
    assert(hits_ctx_destroy==1 && stale_destroy_rets==2);
    assert(rule_appid(23456)==23456 && rule_appid(99001)==99001);
    inherit_sdk_sandbox=true;
    assert(rule_appid(20000)==10000 && rule_appid(29999)==19999);
    assert(rule_appid(19999)==19999 && rule_appid(30000)==30000);
    assert(rule_appid(99001)==99001 && rule_appid(1000)==1000);
    assert((uint32_t)BOGUS_CPUCLOCK == 0x80000003U);
    assert((uint32_t)BOGUS_TIMER_CPUCLOCK == 0x80000000U);
    for (long err=-4095;err<=4095;err++) {
        assert(shield_errno(err,false)==err);
        assert(shield_errno(err,true)==((err==-EACCES || err==-EPERM || err==-ENOTDIR) ? -ENOENT : err));
    }
    struct kgsl_mm_shadow entry = {0};
    struct page a[8], b[8];
    memset(a,0x7b,sizeof a); memset(b,0,sizeof b);
    for(int i=0;i<8;i++){entry.pages[i]=&b[i];orig_shadow_pages[i]=&a[i];}
    assert(KGSL_CTX_BITS>=819);
    for(u32 i=0;i<819;i++){
        assert(sync_single_slot_locked(&entry,i,false));
        assert(!sync_single_slot_locked(&entry,i,false));
        for(unsigned j=i*40;j<(i+1)*40;j++) assert(b[j/4096].bytes[j%4096]==0x7b);
        assert(sync_single_slot_locked(&entry,i,true));
    }
    memstore_changed=true;
    assert(!sync_single_slot_locked(&entry,7,false));
    assert(!sync_single_slot_locked(&entry,819,false));
    memstore_changed=false;
    assert(!sync_single_slot_locked(&entry,819,false));
    assert(!sync_single_slot_locked(&entry,UINT32_MAX,false));
    for(int i=0;i<8;i++)for(int j=0;j<4096;j++)assert(!b[i].bytes[j]);
    return 0;
}
'''
    (tmp/'check.c').write_text(code)
    run('cc','-Wall','-Werror','-fsanitize=undefined','-fno-sanitize-recover=all',tmp/'check.c','-o',tmp/'check')
    run(tmp/'check')
    print('clock encoding, bitmap transactions, UID mapping, context epoch, memstore guard, 819 GPU slots PASS')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        check_c(tmp)
        for name in ['cpuclock-shield','kgsl-shadow-iso','path-shield']:
            for script in (ROOT/name/'ksu_module').glob('*.sh'):
                run('sh','-n',script)
            check_sync(ROOT/name,tmp)
