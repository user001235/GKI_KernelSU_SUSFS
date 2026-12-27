"""Differential host tests of the performance changes; not a kernel/device benchmark."""
from pathlib import Path
import re
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
def src(name):
    return next((ROOT/name/'src').glob('*.c')).read_text()
def extract(s,a,b):
    i=s.index(a)
    return s[i:s.index(b,i)]
def define(s,n):
    return re.search(r'^#define\s+'+n+r'\s+.*$',s,re.M)[0]+'\n'
def compile_run(tmp,name,code,sanitize=True):
    p=tmp/(name+'.c')
    p.write_text(code)
    args=['cc','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-O2','-pthread']
    if sanitize: args+=['-fsanitize=undefined','-fno-sanitize-recover=all']
    sp.run(args+[str(p),'-o',str(tmp/name)],check=True)
    sp.run([str(tmp/name)],check=True)
COMMON=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <stdatomic.h>
#include <pthread.h>
typedef uint32_t u32;
typedef uint8_t u8;
typedef uint64_t u64;
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p,v) (*(p)=(v))
#define likely(x) (x)
#define unlikely(x) (x)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
static u32 rng=0x35d6b321;
static inline u32 rnd(void) { rng^=rng<<13; rng^=rng>>17; rng^=rng<<5; return rng; }
'''
def check_path_upgrade(tmp):
    """Run both config readers against a simulated proc file, never the host kernel."""
    source = ROOT / 'path-shield' / 'ksu_module'
    d = tmp / 'upgrade'
    d.mkdir()
    (d/'path_shield.ko').touch()
    (d/'modules').write_text('path_shield 123\n')
    (d/'sync_exempt.sh').write_text('exit 0\n')
    (d/'watcher_lib.sh').write_text('retry_live_sync() { :; }\nstart_watcher() { :; }\n')
    bb = d/'bb'
    bb.write_text('#!/bin/sh\ncase "$1" in uname) echo 6.6.1;; sleep) :;; insmod) exit 1;; *) exec "$@";; esac\n')
    bb.chmod(0o755)
    conf = b'  add /private-test/one\r\nuid_mode 0\ndel\t/private-test/two\nclear\nexempt_pkg test.app\nenable 1\nadd /private-test/end'
    (d/'rules.conf').write_bytes(conf)
    for name in ('action.sh', 'service.sh'):
        script = (source/name).read_text().replace('/data/adb/ksu/bin/busybox', '$MODDIR/bb')
        script = script.replace('/proc/path_shield', '$MODDIR/status').replace('/proc/modules', '"$MODDIR/modules"')
        script = script.replace('$(getprop sys.boot_completed)', '1').replace('> "$PROC"', '>> "$MODDIR/writes"')
        (d/name).write_text(script)
        for policy, expected, state, strict, version in [
            ('errno_only',0,'COMPLETE',1,'4.0.6'), ('errno_and_custom_paths',1,'COMPLETE',1,'4.0.6'),
            ('errno_only',1,'DEGRADED',1,'4.0.6'), ('errno_only',1,'PARTIAL',1,'4.0.6'),
            ('errno_only',0,'PARTIAL',0,'4.0.6'), ('errno_only',1,'COMPLETE',1,'4.0.4')]:
            (d/'status').write_text(f'=== path_shield LKM v{version} ===\npolicy: {policy}\nerrno_mask: EACCES EPERM ENOTDIR\nregistration_state: {state}\nstrict_compat: {strict}\n')
            (d/'writes').write_text('')
            result = sp.run(['sh', d/name], capture_output=True, text=True, timeout=10)
            assert result.returncode == expected, (name, result)
            written = (d/'writes').read_text().splitlines()
            assert written == (['enable 0'] if expected else ['enable 0', 'uid_mode 0', 'enable 1']), written
            output = result.stdout + result.stderr
            if name == 'service.sh':
                output += (d/'logs/service.log').read_text()
            assert '/private-test/' not in output
            assert (d/'rules.conf').read_bytes() == conf
    print('Path Shield legacy config, incompatible policy, old KO, COMPLETE/PARTIAL/DEGRADED PASS')

def check_path(tmp):
    p=src('path-shield')
    assert 'policy: errno_only' in p
    for removed in ('getname_flags', 'custom_paths', 'hide_rule', 'strcmp(cmd, "add")',
                    'strcmp(cmd, "del")', 'strcmp(cmd, "clear")'):
        assert removed not in p, removed
    check_path_upgrade(tmp)
    rows=re.findall(r'^\s*PROBE\((\w+), (ABI_\w+), (\w+), [01], .+\),$',p,re.M)
    assert len(rows)==125 and len({r[0] for r in rows})==125
    assert sum(a!='ABI_COMPAT' for _,a,_ in rows)==70
    assert sum(a!='ABI_NATIVE' for _,a,_ in rows)==103
    assert sum(a=='ABI_BOTH' for _,a,_ in rows)==48
    kinds=dict((sym,kind) for sym,_,kind in rows)
    for sym in ('sys_openat','compat_sys_openat','sys_statx','compat_sys_newstat'):
        assert kinds[sym]=='PATH'
    assert kinds['sys_getdents64']==kinds['compat_sys_getdents']=='DIR'
    assert kinds['sys_newfstat']==kinds['compat_sys_newfstat']=='FD_META'
    assert kinds['sys_read']==kinds['sys_write']=='FD_ONE'
    assert kinds['sys_sendfile64']==kinds['compat_sys_sendfile']=='FD_PAIR01'
    assert kinds['sys_copy_file_range']=='FD_PAIR02'
    for excluded in ('security_', 'sys_ioctl','sys_fcntl','sys_mount','sys_mmap','sys_splice','sys_socket','sys_io_uring'):
        assert not any(sym.startswith(excluded) for sym,_,_ in rows)
    assert 'getname_ret_handler' not in p and 'vfs_gate_ret_handler' not in p
    code=COMMON+r'''
#include <sys/stat.h>
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#ifndef __always_inline
#define __always_inline inline
#endif
#define container_of(p,t,m) ((t*)((char*)(p)-offsetof(t,m)))
#define ATOMIC64_INIT(v) (v)
typedef long long atomic64_t;
static void atomic64_inc(atomic64_t *v) { ++*v; }
struct pt_regs { unsigned long regs[31]; };
struct kretprobe { int dummy; };
struct kretprobe_instance { struct kretprobe *rp; unsigned char *data; };
static struct kretprobe *get_kretprobe(struct kretprobe_instance *ri) { return ri->rp; }
#define TMPFS_MAGIC 0x01021994
struct super_block { unsigned long s_magic; };
struct inode { unsigned int i_mode; struct super_block *i_sb; unsigned i_nlink; unsigned long i_ino; u32 i_generation; };
struct file { struct inode *inode; };
static struct file *fdtable[16];
static unsigned int refs;
static struct file *fget(unsigned int fd) {
    struct file *f=fd<ARRAY_SIZE(fdtable)?fdtable[fd]:NULL;
    if (f) refs++;
    return f;
}
static void fput(struct file *f) { assert(refs); refs--; }
static struct inode *file_inode(struct file *f) { return f->inode; }
static bool global_eacces=true, target=true;
static bool is_target_process(void) { return target; }
static atomic64_t stat_eacces_rewritten, stat_eperm_rewritten, stat_enotdir_rewritten;
#define IS_ENABLED(c) (c)
static bool config_compat;
#define CONFIG_COMPAT config_compat
'''
    code+=extract(p,'static long shield_errno','#define PROBE(symbol')
    code+=extract(p,'static bool probe_applicable','static void publish_exempt_staging_locked')
    code+=r'''
static long run_return(struct kretprobe_instance *ri, struct pt_regs *r,
                       long val, bool scoped) {
    r->regs[0]=(unsigned long)val;
    if (scoped) scoped_return(ri,r); else direct_return(ri,r);
    return (long)r->regs[0];
}
int main(void) {
    struct inode reg={.i_mode=S_IFREG}, dir={.i_mode=S_IFDIR}, sock={.i_mode=S_IFSOCK}, pipe={.i_mode=S_IFIFO}, dev={.i_mode=S_IFCHR};
    struct file a={&reg}, b={&dir}, c={&sock}, d={&pipe}, e={&dev}, replacement={&reg};
    struct managed_probe mp={.kind=PROBE_FD_ONE,.configured=true,.abi=ABI_COMPAT};
    struct fd_probe_data data={0};
    struct kretprobe_instance ri={&mp.rp,(unsigned char*)&data};
    struct pt_regs args={0}, r={0};
    fdtable[2]=&a;fdtable[3]=&b;fdtable[4]=&c;fdtable[5]=&d;fdtable[6]=&e;
    assert(!probe_applicable(&mp)); config_compat=true; assert(probe_applicable(&mp));
    mp.configured=false; assert(!probe_applicable(&mp)); mp.configured=true;
    assert(probe_scoped(&mp)); mp.kind=PROBE_PATH; assert(!probe_scoped(&mp));
    assert(direct_entry(&ri,&r));
    probe_init_done=true; assert(direct_entry(&ri,&r));
    registration_complete=true; assert(!direct_entry(&ri,&r));
    unsigned int cases=0;
    for (int flags=0;flags<8;flags++) {
        target=flags&1;global_eacces=flags&2;registration_complete=flags&4;
        bool apply=flags==7;
        for (long val=-4095;val<=4095;val++) {
            long expected=(apply && (val==-EACCES || val==-EPERM || val==-ENOTDIR))?-ENOENT:val;
            assert(run_return(&ri,&r,val,false)==expected);
            assert(shield_errno(val,apply)==expected);
            cases++;
        }
        assert(run_return(&ri,&r,LONG_MAX,false)==LONG_MAX);
        assert(run_return(&ri,&r,LONG_MIN,false)==LONG_MIN);
        assert(!!direct_entry(&ri,&r)==!apply);
    }
    target=global_eacces=registration_complete=true;
    for (unsigned k=0;k<20000;k++) {
        long val=(long)(int32_t)rnd();
        assert(shield_errno(val,true)==((val==-EACCES || val==-EPERM || val==-ENOTDIR)?-ENOENT:val));
    }
    mp.kind=PROBE_FD_ONE;
    args.regs[0]=2;r.regs[0]=(unsigned long)&args;
    assert(!scoped_entry(&ri,&r)&&data.count==1&&!refs);
    assert(run_return(&ri,&r,-EACCES,true)==-ENOENT&&!refs);
    assert(run_return(&ri,&r,123,true)==123&&!refs);
    assert(run_return(&ri,&r,-ENOTDIR,true)==-ENOENT&&!refs);
    assert(run_return(&ri,&r,-EPERM,true)==-ENOENT&&!refs);
    assert(run_return(&ri,&r,-EINVAL,true)==-EINVAL&&!refs);
    assert(run_return(&ri,&r,-ENOENT,true)==-ENOENT&&!refs);
    assert(stat_eacces_rewritten==2 && stat_eperm_rewritten==2 && stat_enotdir_rewritten==2);
    fdtable[2]=&replacement;
    assert(run_return(&ri,&r,-EACCES,true)==-EACCES&&!refs);
    assert(run_return(&ri,&r,-EPERM,true)==-EPERM&&!refs);
    assert(run_return(&ri,&r,-ENOTDIR,true)==-ENOTDIR&&!refs);
    assert(stat_fd_scope_skipped==3);
    fdtable[2]=&a;
    for (unsigned fd=4;fd<=7;fd++) {
        args.regs[0]=fd;r.regs[0]=(unsigned long)&args;
        assert(scoped_entry(&ri,&r)&&!refs);
    }
    mp.kind=PROBE_FD_PAIR01;
    args.regs[0]=2;args.regs[1]=4;r.regs[0]=(unsigned long)&args;
    assert(scoped_entry(&ri,&r)&&!refs);
    args.regs[1]=3;r.regs[0]=(unsigned long)&args;
    assert(!scoped_entry(&ri,&r)&&data.count==2&&!refs);
    assert(run_return(&ri,&r,-EACCES,true)==-ENOENT&&!refs);
    mp.kind=PROBE_FD_PAIR02;
    args.regs[1]=4;args.regs[2]=3;r.regs[0]=(unsigned long)&args;
    assert(!scoped_entry(&ri,&r)&&data.count==2&&!refs);
    fdtable[3]=NULL;
    assert(run_return(&ri,&r,-EACCES,true)==-EACCES&&!refs);
    assert(stat_fd_scope_skipped==4);
    target=false;assert(run_return(&ri,&r,-EACCES,true)==-EACCES&&!refs);
    assert(run_return(&ri,&r,-EPERM,true)==-EPERM&&!refs);
    assert(run_return(&ri,&r,-ENOTDIR,true)==-ENOTDIR&&!refs);
    assert(stat_eacces_rewritten==3 && stat_eperm_rewritten==2 && stat_enotdir_rewritten==2);
    struct super_block tmpfs={TMPFS_MAGIC};
    struct fd_snapshot saved;
    reg.i_sb=&tmpfs;reg.i_nlink=0;
    assert(!snapshot_fd(2,&saved)&&!refs);
    reg.i_nlink=1;
    assert(snapshot_fd(2,&saved)&&same_fd(&saved)&&!refs);
    reg.i_generation++;assert(!same_fd(&saved)&&!refs);
    reg.i_generation--;reg.i_ino++;assert(!same_fd(&saved)&&!refs);
    assert(!snapshot_fd(999,&saved)&&!refs);
    printf("Path final errno: %u exhaustive scoped decisions, 20000 randomized values, FD scope and registration checks PASS\n",cases);
}
'''
    compile_run(tmp,'path',code)

def extra(tmp):
    p=src('path-shield')
    assert 'files_lookup_fd_rcu' not in p and '__KERNEL__' not in p
    assert 'strict_compat = true' in p and 'strict_compat, bool, 0444' in p
    assert 'io_uring_disabled' not in (ROOT/'path-shield/ksu_module/service.sh').read_text()
    code=COMMON+r'''
#define WRITE_ONCE(x,y) ((x)=(y))
static bool stage_open,stage_invalid;
struct bitmap {unsigned count;};
static struct bitmap exempt_staging,live;
static void exempt_begin_locked(void){exempt_staging.count=0;}
static void publish_exempt_staging_locked(void){live=exempt_staging;}
static int kstrtouint(const char*s,unsigned base,unsigned*out){
    char *end; unsigned long x=strtoul(s,&end,base);
    if(s==end||*end||x>UINT_MAX)return -EINVAL;
    *out=x;return 0;
}
'''
    code+=extract(p,'static u64 uid_range_packed;', 'static atomic64_t stat_eacces')
    code+=extract(p,'static int commit_exempt_locked','static int add_exempt_uid_locked')
    code+=r'''
int main(void){
    live.count=10; assert(commit_exempt_locked(NULL)&&live.count==10);
    stage_open=true;exempt_staging.count=3;
    assert(commit_exempt_locked("2")&&live.count==10);
    assert(!commit_exempt_locked("3")&&live.count==3);
    assert(commit_exempt_locked(NULL)&&live.count==3);
    stage_open=true;stage_invalid=true;assert(commit_exempt_locked("0")&&live.count==3);
    stage_invalid=false;assert(!commit_exempt_locked("0")&&!live.count);
    sync_uid_range_packed(10000,19999);
    assert(uid_range_packed==((10000ULL<<32)|19999));
    sync_uid_range_packed(1,0);assert(uid_range_packed==(1ULL<<32));
}
'''
    compile_run(tmp,'batch',code)
    print('Batch commit guard, packed UID range, default strict mode and sysctl removal PASS')

def check_kgsl(tmp):
    kg=src('kgsl-shadow-iso')
    code=COMMON+r'''
#define PAGE_SHIFT 12
#define PAGE_SIZE (1U<<PAGE_SHIFT)
struct page {u8 bytes[PAGE_SIZE];};
#define page_address(p) ((p)->bytes)
static unsigned long shadow_size=32768;
static bool memstore_changed;
static bool sync_own_ctx=true;
'''
    for n in ('KGSL_MEMSTORE_SLOT_SIZE','KGSL_MAX_SHADOW_PAGES','KGSL_CTX_BITS','KGSL_SYNC_BATCH'): code+=define(kg,n)
    code+=r'''
struct kgsl_mm_shadow {
    struct page *pages[KGSL_MAX_SHADOW_PAGES];
    bool owned_ctx[KGSL_CTX_BITS];
    unsigned owned_ctx_count, syncable_ctx_count;
    bool has_pages;
    bool isolated;
    struct mm_struct {int mm_users;} *mm;
};
struct ctx_owner {struct kgsl_mm_shadow *entry;};
static struct ctx_owner ctx_owners[KGSL_CTX_BITS];
static struct page *orig_shadow_pages[KGSL_MAX_SHADOW_PAGES];
static bool syncable_ctx[KGSL_CTX_BITS];
static int active_sync_ctx_count;
static bool unloading;
static struct kgsl_mm_shadow *fake_entry;
static struct kgsl_mm_shadow *find_mm_shadow_locked(struct mm_struct *mm) {
    return fake_entry && fake_entry->mm==mm?fake_entry:NULL;
}
static unsigned locked, batch_slots, max_batch_slots;
static int mm_ht_lock;
#define spin_lock_irqsave(l,f) do {(void)(l);(f)=0;assert(!locked++);batch_slots=0;} while(0)
#define spin_unlock_irqrestore(l,f) do {(void)(l);(void)(f);assert(locked--==1);if(batch_slots>max_batch_slots)max_batch_slots=batch_slots;} while(0)
#define atomic_read(p) (*(p))
#define atomic_inc(p) (++*(p))
#define atomic_dec(p) (--*(p))
#define atomic_add(v,p) (*(p)+=(v))
#define test_bit(i,b) ((b)[i])
#define __set_bit(i,b) ((b)[i]=true)
#define __clear_bit(i,b) ((b)[i]=false)
#define for_each_set_bit(i,b,n) for((i)=0;(i)<(n);(i)++) if((b)[i])
#define for_each_set_bit_from(i,b,n) for(;(i)<(n);(i)++) if((b)[i])
static unsigned long find_next_bit(bool *bits, unsigned n, unsigned long from) {
    while(from<n && !bits[from])from++;
    if(from<n)batch_slots++;
    return from;
}
'''
    code+=extract(kg,'static inline unsigned int configured_slot_limit','/* All membership')
    code+=extract(kg,'/* All membership changes','static void sync_timer_fn')
    code+=extract(kg,'static void sync_remaining_mm_slots','static struct page *pin_fallback_zero_page')
    code+=r'''
/* Previous version's loop, including split chunks and zero-on-destroy. */
static bool legacy(struct kgsl_mm_shadow *e,u32 id,bool zero) {
    unsigned long off=(unsigned long)id*KGSL_MEMSTORE_SLOT_SIZE;
    unsigned remain=KGSL_MEMSTORE_SLOT_SIZE;
    bool changed=false;
    if((!zero && memstore_changed)||off+KGSL_MEMSTORE_SLOT_SIZE>shadow_size)return false;
    while(remain) {
        unsigned page=off>>PAGE_SHIFT,poff=off&(PAGE_SIZE-1),n=min_t(unsigned,remain,PAGE_SIZE-poff);
        if(page>=KGSL_MAX_SHADOW_PAGES)break;
        if(e->pages[page]) {
            u8 *d=page_address(e->pages[page])+poff;
            if(zero){memset(d,0,n);changed=true;}
            else if(orig_shadow_pages[page]){
                const u8 *s=page_address(orig_shadow_pages[page])+poff;
                if(memcmp(d,s,n)){memcpy(d,s,n);changed=true;}
            }
        }
        off+=n;remain-=n;
    }
    return changed;
}
static bool legacy_all(struct kgsl_mm_shadow *e) {
    unsigned long id;
    bool changed=false;
    if(!sync_own_ctx||memstore_changed||!e->has_pages||!e->owned_ctx_count)return false;
    for_each_set_bit(id,e->owned_ctx,KGSL_CTX_BITS) changed|=legacy(e,id,false);
    return changed;
}
static struct page a[KGSL_MAX_SHADOW_PAGES], b[KGSL_MAX_SHADOW_PAGES], origin[KGSL_MAX_SHADOW_PAGES];
static struct kgsl_mm_shadow x,y;
static void complete_fault(struct kgsl_mm_shadow *e,unsigned page,bool first) {
    unsigned long flags,next;
    spin_lock_irqsave(&mm_ht_lock,flags);
    if(first)mark_fault_page_syncable_locked(e,page);
    next=sync_owned_batch_locked(e,0);
    spin_unlock_irqrestore(&mm_ht_lock,flags);
    sync_remaining_mm_slots(e->mm,next);
}
int main(void) {
    static const unsigned sizes[]={1,39,40,4095,4096,4097,32767,32768,65535,65536};
    unsigned operations=0,faults=0;
    for(unsigned round=0;round<160;round++){
        shadow_size=round<10?sizes[round]:1+rnd()%65536;
        memset(&x,0,sizeof x);memset(&y,0,sizeof y);
        memset(syncable_ctx,0,sizeof syncable_ctx); memset(ctx_owners,0,sizeof ctx_owners);
        active_sync_ctx_count=0;
        static struct mm_struct mm={1}; y.mm=&mm; y.isolated=true; fake_entry=&y;
        for(unsigned i=0;i<KGSL_MAX_SHADOW_PAGES;i++){
            memset(a[i].bytes,(int)rnd(),PAGE_SIZE);
            b[i]=a[i]; memset(origin[i].bytes,(int)rnd(),PAGE_SIZE);
            orig_shadow_pages[i]=rnd()%4?&origin[i]:NULL;
            if(rnd()%4 || round==7){x.pages[i]=&a[i];y.pages[i]=&b[i];}
        }
        for(unsigned i=0;i<KGSL_CTX_BITS;i++){
            bool zero=(rnd()%5)==0;
            memstore_changed=(rnd()%17)==0;
            if(rnd()%4==0 || round==7){x.owned_ctx[i]=y.owned_ctx[i]=true;x.owned_ctx_count++;y.owned_ctx_count++;}
            assert(legacy(&x,i,zero)==sync_single_slot_locked(&y,i,zero));operations++;
        }
        assert(!memcmp(a,b,sizeof a));
        assert(!sync_single_slot_locked(&y,UINT32_MAX,false));
        memstore_changed=false;
        x.has_pages=y.has_pages=true;
        /* Simulate pages installed in order. A source write on an already
           mapped unrelated page must be copied during this fault, not later
           in the timer. Compare against the complete 1.7.2 sync at EVERY
           intermediate fault (including repeat faults). */
        bool planned[KGSL_MAX_SHADOW_PAGES];
        for(unsigned page=0;page<KGSL_MAX_SHADOW_PAGES;page++){
            planned[page]=y.pages[page]!=NULL;
            x.pages[page]=y.pages[page]=NULL;
        }
        for(unsigned page=0;page<KGSL_MAX_SHADOW_PAGES;page++) if(planned[page]){
            x.pages[page]=&a[page]; y.pages[page]=&b[page];
            for(unsigned i=0;i<KGSL_MAX_SHADOW_PAGES;i++) memset(origin[i].bytes,(int)rnd(),PAGE_SIZE);
            legacy_all(&x);
            complete_fault(&y,page,true); faults++;
            assert(!memcmp(a,b,sizeof a));
            for(unsigned i=0;i<KGSL_MAX_SHADOW_PAGES;i++) memset(origin[i].bytes,(int)rnd(),PAGE_SIZE);
            legacy_all(&x);
            complete_fault(&y,page,false); faults++;
            assert(!memcmp(a,b,sizeof a));
            assert(max_batch_slots<=KGSL_SYNC_BATCH);
        }
        unsigned eligible=0;
        for(unsigned id=0;id<configured_slot_limit();id++) {
            bool expect=y.owned_ctx[id] && slot_has_mapping(&y,id);
            assert(syncable_ctx[id]==expect);
            if(expect) {eligible++;ctx_owners[id].entry=&y;}
        }
        assert(active_sync_ctx_count==(int)eligible && y.syncable_ctx_count==eligible);
        /* Mutate source after faults; periodic sync must match the legacy
           full scan exactly, with at most KGSL_SYNC_BATCH slots per lock. */
        for(unsigned i=0;i<KGSL_MAX_SHADOW_PAGES;i++) memset(origin[i].bytes,(int)rnd(),PAGE_SIZE);
        assert(legacy_all(&x)==sync_mapped_slots());
        assert(!memcmp(a,b,sizeof a));
        assert(max_batch_slots<=KGSL_SYNC_BATCH);
        /* Context removal clears eligibility and never double decrements. */
        for(unsigned id=0;id<configured_slot_limit();id++) if(syncable_ctx[id]){
            set_syncable_locked(&y,id,false);set_syncable_locked(&y,id,false);
        }
        assert(!active_sync_ctx_count && !y.syncable_ctx_count);
    }
    shadow_size=32768;
    assert(configured_slot_limit()==819);
    /* Deterministic disjoint fault: page 1 has NO owned slots. It must still
       refresh page 0, where the GPU wrote a newer timestamp. */
    memset(&x,0,sizeof x); memset(&y,0,sizeof y);
    memset(a,0,sizeof a);memset(b,0,sizeof b);memset(origin,0,sizeof origin);
    memset(syncable_ctx,0,sizeof syncable_ctx);
    active_sync_ctx_count=0;
    static struct mm_struct mm2={1}; y.mm=&mm2;y.isolated=true;fake_entry=&y;
    x.has_pages=y.has_pages=true;
    orig_shadow_pages[0]=&origin[0];
    x.pages[0]=&a[0];y.pages[0]=&b[0];
    x.owned_ctx[0]=y.owned_ctx[0]=true;x.owned_ctx_count=y.owned_ctx_count=1;
    complete_fault(&y,0,true);
    origin[0].bytes[0]=0x7f;
    x.pages[1]=&a[1];y.pages[1]=&b[1];
    legacy_all(&x);complete_fault(&y,1,true);
    assert(b[0].bytes[0]==0x7f && !memcmp(a,b,sizeof a));
    assert(max_batch_slots<=KGSL_SYNC_BATCH);
    /* Model an interleaving at the first fault batch boundary: a new slot
       behind the cursor gets its creation-time copy, while a destroyed slot
       ahead of the cursor is zeroed and never recopied by the next batch. */
    memset(&x,0,sizeof x);memset(&y,0,sizeof y);
    memset(a,0,sizeof a);memset(b,0,sizeof b);memset(origin,0,sizeof origin);
    memset(syncable_ctx,0,sizeof syncable_ctx);active_sync_ctx_count=0;
    y.mm=&mm2;y.isolated=true;fake_entry=&y;x.has_pages=y.has_pages=true;
    for(unsigned page=0;page<2;page++){
        x.pages[page]=&a[page];y.pages[page]=&b[page];
        orig_shadow_pages[page]=&origin[page];memset(origin[page].bytes,0xaa,PAGE_SIZE);
    }
    for(unsigned id=1;id<=96;id++){x.owned_ctx[id]=y.owned_ctx[id]=true;x.owned_ctx_count++;y.owned_ctx_count++;}
    mark_fault_page_syncable_locked(&y,0);mark_fault_page_syncable_locked(&y,1);
    unsigned long flags,cursor;
    spin_lock_irqsave(&mm_ht_lock,flags);cursor=sync_owned_batch_locked(&y,0);spin_unlock_irqrestore(&mm_ht_lock,flags);
    assert(cursor==33);
    x.owned_ctx[0]=y.owned_ctx[0]=true;x.owned_ctx_count++;y.owned_ctx_count++;
    set_syncable_locked(&y,0,true);sync_single_slot_locked(&y,0,false);
    x.owned_ctx[80]=y.owned_ctx[80]=false;x.owned_ctx_count--;y.owned_ctx_count--;
    set_syncable_locked(&y,80,false);sync_single_slot_locked(&x,80,true);sync_single_slot_locked(&y,80,true);
    legacy_all(&x);sync_remaining_mm_slots(y.mm,cursor);
    assert(!memcmp(a,b,sizeof a));
    assert(max_batch_slots<=KGSL_SYNC_BATCH && !syncable_ctx[80] && syncable_ctx[0]);
    printf("KGSL legacy equivalence: %u slot operations, %u full synchronous faults; disjoint pages, cross-page, inter-batch create/destroy and <=32 slots/lock PASS\n",operations,faults);
}
'''
    compile_run(tmp,'kgsl',code)
def check_cpu(tmp):
    c=src('cpuclock-shield')
    code=COMMON+r'''
#define ____cacheline_aligned_in_smp __attribute__((aligned(64)))
typedef _Atomic uint64_t atomic64_t;
#define atomic64_inc(p) ((void)atomic_fetch_add_explicit(p,1,memory_order_relaxed))
#define atomic64_read(p) atomic_load_explicit(p,memory_order_relaxed)
struct task_struct {int pid,group;};
static _Thread_local struct task_struct task;
#define current (&task)
'''
    code+=extract(c,'#define CLOCK_STAT_SHARDS','static int blocked_count_get')
    code+=r'''
typedef int32_t s32;
#define AID_USER_OFFSET 100000U
#define CPUCLOCK_PID(clk) ((pid_t)~((clk)>>3))
#define PIDTYPE_PID 0
static bool enabled, task_context, inherit_sdk_sandbox;
static u32 uid_min, fake_uid;
static int in_task(void){return task_context;}
#define current_uid() fake_uid
#define __kuid_val(x) (x)
static int task_tgid_vnr(struct task_struct *t){return t->group;}
static int task_pid_vnr(struct task_struct *t){return t->pid;}
struct pid {int n;};
static struct pid target;
static struct task_struct other;
static struct pid *find_vpid(int n){target.n=n;return n==404?NULL:&target;}
static struct task_struct *pid_task(struct pid *p,int type){
    if(p->n==405)return NULL;
    other.pid=p->n;other.group=p->n==103?current->group:999;return &other;
}
static bool same_thread_group(struct task_struct *a,struct task_struct *b){return a->group==b->group;}
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define AID_APP_START 10000U
#define AID_APP_END 19999U
#define rcu_dereference(x) (x)
#define test_bit(n,x) ((x)[n])
struct exempt_bitmap {bool bits[10000];u32 minimum;};
static struct exempt_bitmap snapshot={.bits={[1]=true,[9999]=true}}, *active_exempt=&snapshot;
static bool legacy_exempt(u32 n){return n==10001||n==19999;}
'''
    code+=extract(c,'static inline u32 rule_appid','/*\n * Returns true if the caller')
    code+=extract(c,'static bool should_block_clock','static int __kprobes clk_arg0_pre_handler')
    code+=r'''
static bool old_clock(clockid_t clk) {
    if(!enabled||!task_context||clk>=0)return false;
    int id=CPUCLOCK_PID(clk);
    if(id<=0)return false;
    u32 appid=fake_uid%AID_USER_OFFSET;
    if(appid<uid_min||legacy_exempt(rule_appid(appid)))return false;
    if(id==current->group||id==current->pid)return false;
    struct pid *p=find_vpid(id);struct task_struct *t=p?pid_task(p,PIDTYPE_PID):NULL;
    return !(t&&same_thread_group(current,t));
}
#define THREADS 8
#define EVENTS 250000
static atomic64_t global_total;
static void *worker(void *arg){
    unsigned n=(unsigned)(uintptr_t)arg;
    task.pid=12345+(n&255U);
    if(n&256U) {
        for(unsigned i=0;i<EVENTS;i++)atomic64_inc(&global_total);
    } else {
        for(unsigned i=0;i<EVENTS;i++)count_blocked_clock();
    }
    return NULL;
}
static u64 now_ns(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return (u64)t.tv_sec*1000000000ULL+t.tv_nsec;
}
static void batch(unsigned old) {
    pthread_t t[THREADS];
    for(unsigned i=0;i<THREADS;i++)assert(!pthread_create(&t[i],NULL,worker,(void*)(uintptr_t)(old|i)));
    for(unsigned i=0;i<THREADS;i++)assert(!pthread_join(t[i],NULL));
}
int main(void){
    assert(sizeof(struct clock_stat_shard)>=64);
    u64 a=now_ns();batch(256);u64 b=now_ns();batch(0);u64 c=now_ns();
    assert(atomic64_read(&global_total)==THREADS*EVENTS);
    assert(read_blocked_total()==THREADS*EVENTS);
    printf("CPU 8-thread host counter benchmark: old %.1f ns/event; new %.1f ns/event\n",(b-a)/(double)(THREADS*EVENTS),(c-b)/(double)(THREADS*EVENTS));
    for(unsigned i=0;i<1000;i++){task.pid=i*32;count_blocked_clock();}
    assert(read_blocked_total()==THREADS*EVENTS+1000);
    printf("CPU statistics: %llu increments retained across threads and shard collisions PASS\n",(unsigned long long)read_blocked_total());
    unsigned comparisons=0;
    static const u32 uids[]={0,1000,9999,10000,10001,19999,20001,29999,99000,110001,199999,220001};
    static const int ids[]={0,1,101,102,103,104,404,405,4194304};
    task.pid=102;task.group=101;
    for(unsigned flags=0;flags<8;flags++){
        enabled=flags&1;task_context=flags&2;inherit_sdk_sandbox=flags&4;
        for(unsigned m=0;m<4;m++){
            snapshot.minimum=uid_min=m*10000;
            for(unsigned i=0;i<sizeof(uids)/sizeof(uids[0]);i++){
                fake_uid=uids[i];
                for(unsigned j=0;j<sizeof(ids)/sizeof(ids[0]);j++){
                    for(unsigned t=0;t<8;t++){
                        clockid_t clk=(clockid_t)((~(u32)ids[j]<<3)|t);
                        assert(old_clock(clk)==should_block_clock(clk));comparisons++;
                    }
                }
                for(int clk=0;clk<16;clk++){assert(old_clock(clk)==should_block_clock(clk));comparisons++;}
            }
        }
    }
    printf("CPU legacy decisions: %u cases across PID groups, UIDs, clock encodings and flags PASS\n",comparisons);
}
'''
    compile_run(tmp,'cpu',code)
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)
        check_path(tmp);extra(tmp);check_kgsl(tmp);check_cpu(tmp)
