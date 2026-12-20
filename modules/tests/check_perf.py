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
def check_path(tmp):
    p=src('path-shield')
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
    assert 'getname_ret_handler' in p and 'vfs_gate_ret_handler' not in p
    assert 'custom_path_probe.kp.symbol_name = "getname_flags"' in p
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
struct inode { unsigned int i_mode; };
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
    struct inode reg={S_IFREG}, dir={S_IFDIR}, sock={S_IFSOCK}, pipe={S_IFIFO}, dev={S_IFCHR};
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
    printf("Path final errno: %u exhaustive scoped decisions, 20000 randomized values, FD scope and registration checks PASS\n",cases);
}
'''
    compile_run(tmp,'path',code)
def check_custom_path_rules(tmp):
    p=src('path-shield')
    code=COMMON+r'''
#define max(a,b) ((a)>(b)?(a):(b))
#define PATH_MAX 4096
#define GFP_KERNEL 0
#define kmalloc(n,g) malloc(n)
#define kzalloc(n,g) calloc(1,n)
#define kfree free
#define kfree_rcu(p,f) free(p)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
struct list_head {struct list_head *next,*prev;};
struct hlist_node {struct hlist_node *next,**pprev;};
struct hlist_head {struct hlist_node *first;};
struct rcu_head {void *dummy;};
#define container_of(p,t,m) ((t*)((char*)(p)-offsetof(t,m)))
#define LIST_HEAD(n) struct list_head n={&(n),&(n)}
#define list_for_each_entry(r,h,m) \
    for(struct list_head *x=(h)->next;x!=(h)&&((r=container_of(x,struct path_rule,m)),true);x=x->next)
#define list_for_each_entry_rcu list_for_each_entry
#define list_for_each_entry_safe(r,t,h,m) \
    for(struct list_head *x=(h)->next,*nx=x->next;x!=(h)&&((r=container_of(x,struct path_rule,m)),(t=nx!=(h)?container_of(nx,struct path_rule,m):NULL),(void)t,true);x=nx,nx=x->next)
#define hlist_for_each_entry_rcu(r,h,m) \
    for(struct hlist_node *x=(h)->first;x&&((r=container_of(x,struct path_rule,m)),true);x=x->next)
static void list_add_tail_rcu(struct list_head *n,struct list_head *h) {
    n->next=h; n->prev=h->prev; h->prev->next=n; h->prev=n;
}
static void list_del_rcu(struct list_head *n) {n->prev->next=n->next; n->next->prev=n->prev;}
static void hlist_add_head_rcu(struct hlist_node *n,struct hlist_head *h) {
    n->next=h->first; n->pprev=&h->first;
    if(n->next) n->next->pprev=&n->next;
    h->first=n;
}
static void hlist_del_rcu(struct hlist_node *n) {
    *n->pprev=n->next; if(n->next)n->next->pprev=n->pprev;
}
'''
    for n in ('MAX_PATH_CHECK','MAX_RULES_COUNT','PATH_RULE_BUCKET_BITS','PATH_RULE_BUCKETS','PATH_RULE_LINEAR_MAX','PATH_HASH_INIT'):
        code+=define(p,n)
    code+=extract(p,'struct path_rule {','struct exempt_bitmap {')
    code+=extract(p,'static LIST_HEAD(hide_list);','static struct exempt_bitmap exempt_tables')
    code+='static int hide_count;\n'
    code+=extract(p,'static size_t normalize_path_inplace','/* ---------------- UID')
    code+=extract(p,'static inline u32 path_hash_step','static int normalize_rule')
    code+=extract(p,'static int normalize_rule','/* Normalize only the three selected errors')
    code+=r'''
static bool probe_init_done, registration_complete, custom_path_registered, target;
static bool is_target_process(void) { return target; }
struct kretprobe_instance { void *data; };
struct pt_regs { unsigned long regs[31]; };
struct filename { const char *name; };
static unsigned stat_getname_masked;
#define atomic64_inc(p) (++*(p))
#define IS_ERR_OR_NULL(x) (!(x) || (uintptr_t)(x)>=(uintptr_t)-4095)
'''
    code+=extract(p,'static bool custom_paths_ready','/* ---------------- /proc/path_shield')
    code+=r'''
static bool old_match(const char *norm) {
    struct path_rule *r;
    if (!norm || !*norm) return false;
    list_for_each_entry(r,&hide_list,list)
        if (!strncmp(norm,r->prefix,r->len) && (!norm[r->len] || norm[r->len]=='/'))
            return true;
    return false;
}
static unsigned checked;
static void compare(const char *raw) {
    char n[PATH_MAX];
    size_t len=normalize_path_inplace(raw,n,sizeof n);
    assert(old_match(n)==match_hide_prefix_rcu(n,len));
    checked++;
}
static char rules[512][80];
static void queries(unsigned n) {
    char p[160];
    for(unsigned i=0;i<2000;i++) {
        unsigned k=rnd()%512;
        switch(rnd()%8) {
            case 0: snprintf(p,sizeof p,"%s",rules[k]); break;
            case 1: snprintf(p,sizeof p,"%s//./child",rules[k]); break;
            case 2: snprintf(p,sizeof p,"%sx",rules[k]); break;
            case 3: snprintf(p,sizeof p,"/%s",rules[k]); break;
            case 4: snprintf(p,sizeof p,"%s/../other",rules[k]); break;
            case 5: snprintf(p,sizeof p,"/share/empty/%u",rnd()); break;
            case 6: snprintf(p,sizeof p,"relative/%s",rules[k]); break;
            default: snprintf(p,sizeof p,"/"); break;
        }
        compare(p);
    }
    for(unsigned k=0;k<n;k++) {
        compare(rules[k]);
        snprintf(p,sizeof p,"%s/child",rules[k]); compare(p);
        snprintf(p,sizeof p,"%s-no-boundary",rules[k]); compare(p);
    }
}
static u64 now_ns(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return (u64)t.tv_sec*1000000000ULL+t.tv_nsec;
}
int main(void) {
    char longpath[4096], child[4096];
    for(unsigned i=0;i<512;i++)
        snprintf(rules[i],sizeof rules[i],"/data/group%u/app_%03u",i%11,i);
    assert(add_hide_rule_locked("/")==-EINVAL);
    assert(add_hide_rule_locked("relative")==-EINVAL);
    char scratch[PATH_MAX], input[PATH_MAX];
    struct filename fname={.name=input};
    struct kretprobe_instance ri={.data=scratch};
    struct pt_regs regs={.regs={(unsigned long)&fname}};
    assert(getname_entry_handler(&ri,&regs)==1);
    assert(!add_hide_rule_locked("/sample/private"));
    for (unsigned flags=0;flags<16;flags++) {
        probe_init_done=flags&1; registration_complete=flags&2;
        custom_path_registered=flags&4; target=flags&8;
        strcpy(input,"/sample/private/file");
        assert(!!getname_entry_handler(&ri,&regs)==(flags!=15));
        getname_ret_handler(&ri,&regs);
        assert(flags==15 ? input[0]=='/' && input[1]==0x7f && input[2]==0 :
               !strcmp(input,"/sample/private/file"));
    }
    strcpy(input,"/sample/private-other"); getname_ret_handler(&ri,&regs);
    assert(!strcmp(input,"/sample/private-other"));
    strcpy(input,"relative/sample/private"); getname_ret_handler(&ri,&regs);
    assert(!strcmp(input,"relative/sample/private"));
    assert(stat_getname_masked==1);
    regs.regs[0]=(unsigned long)-EFAULT; getname_ret_handler(&ri,&regs);
    assert(stat_getname_masked==1);
    clear_hide_rules_locked();
    assert(getname_entry_handler(&ri,&regs)==1);
    for(unsigned i=0;i<512;i++) {
        assert(!add_hide_rule_locked(rules[i]));
        if(i==0 || i==6 || i==7 || i==8 || i==9 || i==127 || i==255 || i==511)
            queries(i+1);
    }
    assert(hide_count==512 && add_hide_rule_locked("/overflow")==-ENOSPC);
    /* Same-bucket collisions and shared prefixes are deliberately common. */
    unsigned collisions=0,bucket_counts[PATH_RULE_BUCKETS]={0};
    for(unsigned i=0;i<512;i++) bucket_counts[path_rule_bucket(path_prefix_hash(rules[i],strlen(rules[i])))]++;
    for(unsigned i=0;i<PATH_RULE_BUCKETS;i++) if(bucket_counts[i]>1) collisions++;
    assert(collisions>0);
    /* Mixed exact/prefix/miss workloads, without RCU & syscall overhead. */
    char probes[1024][96];
    size_t lens[1024];
    for(unsigned i=0;i<1024;i++) {
        if(i%3==0) snprintf(probes[i],sizeof probes[i],"%s/child",rules[i%512]);
        else if(i%3==1) snprintf(probes[i],sizeof probes[i],"%sx",rules[i%512]);
        else snprintf(probes[i],sizeof probes[i],"/absent/path/%u",i);
        lens[i]=strlen(probes[i]);
    }
    volatile unsigned sink=0;
    u64 a=now_ns();
    for(unsigned k=0;k<100;k++) for(unsigned i=0;i<1024;i++) sink+=old_match(probes[i]);
    u64 b=now_ns();
    for(unsigned k=0;k<100;k++) for(unsigned i=0;i<1024;i++) sink+=match_hide_prefix_rcu(probes[i],lens[i]);
    u64 c=now_ns();
    assert(sink==2*100*342);
    printf("Path 512-rule host benchmark (102400 each): old %.1f ns/query; new %.1f ns/query\n",
           (b-a)/102400.0,(c-b)/102400.0);
    /* Remove in both indexes, including both sides of the hybrid threshold. */
    for(unsigned i=0;i<512;i++) {
        assert(!del_hide_rule_locked(rules[i]));
        compare(rules[i]);
        if(i==0 || i==32 || i==503 || i==504 || i==511) queries(512);
    }
    assert(hide_count==0);
    memset(longpath,'a',sizeof longpath); longpath[0]='/'; longpath[4095]=0;
    assert(!add_hide_rule_locked(longpath));
    compare(longpath);
    strcpy(child,longpath); child[4094]='b'; compare(child);
    assert(add_hide_rule_locked(longpath)==-EEXIST);
    assert(!add_hide_rule_locked("/foo//./bar/"));
    assert(add_hide_rule_locked("/foo/bar")==-EEXIST);
    assert(!add_hide_rule_locked("/foo/bar/child"));
    assert(!add_hide_rule_locked("/\303\251/\377"));
    for(unsigned i=0;i<10;i++)assert(!add_hide_rule_locked(rules[i]));
    /* Same complete 32-bit hash and same length, but different strings. */
    const char *ha="/hash/03mc3l1oib",*hb="/hash/3rgsf7bxe6";
    assert(strlen(ha)==strlen(hb) && path_prefix_hash(ha,strlen(ha))==path_prefix_hash(hb,strlen(hb)));
    assert(!add_hide_rule_locked(ha));
    compare(ha);compare(hb);
    assert(match_hide_prefix_rcu(ha,strlen(ha)));
    assert(!match_hide_prefix_rcu(hb,strlen(hb)));
    compare(longpath); compare(child);
    compare("/\303\251/\377/child");
    compare("/foo/bar/child"); compare("/foo/barx");
    assert(!del_hide_rule_locked("/foo//bar/"));
    compare("/foo/bar"); compare("/foo/bar/child");
    clear_hide_rules_locked();
    assert(hide_count==0);
    for(unsigned i=0;i<PATH_RULE_BUCKETS;i++) assert(!hide_buckets[i].first);
    assert(hide_list.next==&hide_list);
    printf("Path legacy equivalence: %u comparisons, collisions, mixed mutations PASS\n",checked);
}
'''
    compile_run(tmp,'custom_path_rules',code)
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
    for n in ('KGSL_MEMSTORE_SLOT_SIZE','KGSL_MAX_SHADOW_PAGES','KGSL_CTX_BITS'): code+=define(kg,n)
    code+=r'''
struct kgsl_mm_shadow {
    struct page *pages[KGSL_MAX_SHADOW_PAGES];
    bool owned_ctx[KGSL_CTX_BITS];
    unsigned owned_ctx_count;
    bool has_pages;
};
static struct page *orig_shadow_pages[KGSL_MAX_SHADOW_PAGES];
#define for_each_set_bit(i,b,n) for((i)=0;(i)<(n);(i)++) if((b)[i])
'''
    code+=extract(kg,'static inline unsigned int configured_slot_limit','/* All membership')
    code+=extract(kg,'static bool sync_entry_all_owned_locked','static void sync_timer_fn')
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
int main(void) {
    static const unsigned sizes[]={1,39,40,4095,4096,4097,32767,32768,65535,65536};
    unsigned operations=0;
    for(unsigned round=0;round<160;round++){
        shadow_size=round<10?sizes[round]:1+rnd()%65536;
        memset(&x,0,sizeof x);memset(&y,0,sizeof y);
        for(unsigned i=0;i<KGSL_MAX_SHADOW_PAGES;i++){
            memset(a[i].bytes,(int)rnd(),PAGE_SIZE);
            b[i]=a[i]; memset(origin[i].bytes,(int)rnd(),PAGE_SIZE);
            orig_shadow_pages[i]=rnd()%4?&origin[i]:NULL;
            if(rnd()%4){x.pages[i]=&a[i];y.pages[i]=&b[i];}
        }
        for(unsigned i=0;i<KGSL_CTX_BITS;i++){
            bool zero=(rnd()%5)==0;
            memstore_changed=(rnd()%17)==0;
            if(rnd()%4==0){x.owned_ctx[i]=y.owned_ctx[i]=true;x.owned_ctx_count++;y.owned_ctx_count++;}
            assert(legacy(&x,i,zero)==sync_single_slot_locked(&y,i,zero));operations++;
        }
        assert(!memcmp(a,b,sizeof a));
        assert(!sync_single_slot_locked(&y,UINT32_MAX,false));
        memstore_changed=false;
        x.has_pages=y.has_pages=true;
        assert(legacy_all(&x)==sync_entry_all_owned_locked(&y));
        assert(!memcmp(a,b,sizeof a));
    }
    shadow_size=32768;
    assert(configured_slot_limit()==819);
    printf("KGSL legacy equivalence: %u slot operations; partial pages, 10+ geometries, reset guard and full bitmap scan PASS\n",operations);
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
static bool is_appid_exempt(u32 n){return n==10001||n==19999;}
'''
    code+=extract(c,'static inline u32 rule_appid','static __always_inline bool is_appid_exempt')
    code+=extract(c,'static bool should_block_clock','static int __kprobes clk_arg0_pre_handler')
    code+=r'''
static bool old_clock(clockid_t clk) {
    if(!enabled||!task_context||clk>=0)return false;
    int id=CPUCLOCK_PID(clk);
    if(id<=0)return false;
    u32 appid=fake_uid%AID_USER_OFFSET;
    if(appid<uid_min||is_appid_exempt(rule_appid(appid)))return false;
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
            uid_min=m*10000;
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
        check_path(tmp);check_custom_path_rules(tmp);check_kgsl(tmp);check_cpu(tmp)
