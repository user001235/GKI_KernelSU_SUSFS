#!/usr/bin/env python3
"""Execute the exact C mask parser/getter in a portable host harness.

Only kernel bitmap operations/locks are stubbed. This is not a kernel build.
"""
import pathlib
import subprocess
import tempfile
import random
root = pathlib.Path(__file__).resolve().parents[1]
src = (root / 'src/uid_network_guard.c').read_text()
start = src.index('static int set_policy(')
end = src.index('static int get_denied_total(')
parser = src[start:end]+src[src.index("static void check_query("):src.index("static int __init guard_init(")]
assert all(x not in src for x in ["NF_DROP","netfilter","nf_register_net_hooks","sk_buff"])

prefix = r'''
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdbool.h>
#define READ_ONCE(v) (v)
#define FIRST_APP_UID 10000U
static int denied_total;
#define atomic64_inc(p) (++*(p))
#define NUM_APP_UIDS 10000
#define BITS_TO_LONGS(n) (((n)+63)/64)
#define kcalloc(n,s,f) calloc(n,s)
#define kfree(p) free(p)
#define WRITE_ONCE(v,x) ((v)=(x))
static int enabled;
static int bitmap_empty(unsigned long *p,int n) {
 for(int i=0;i<BITS_TO_LONGS(n);i++) if(p[i]) return 0;
 return 1;
}
#define MASK_CHARS 2500
#define BIT(n) (1UL << (n))
#define DECLARE_BITMAP(name, n) unsigned long name[((n)+63)/64]
#define bitmap_zero(p,n) memset(p,0,((n)+63)/64*sizeof(unsigned long))
#define bitmap_copy(a,b,n) memcpy(a,b,((n)+63)/64*sizeof(unsigned long))
#define __set_bit(i,p) ((p)[(i)/64] |= BIT((i)%64))
#define test_bit(i,p) (((p)[(i)/64] >> ((i)%64)) & 1UL)
#define write_lock_bh(x) ((void)0)
#define write_unlock_bh(x) ((void)0)
#define read_lock_bh(x) ((void)0)
#define read_unlock_bh(x) ((void)0)
struct kernel_param {};
static DECLARE_BITMAP(blocked, NUM_APP_UIDS);
'''
suffix = r'''
int main(void) {
 char input[MASK_CHARS+2], out[MASK_CHARS+2], previous[MASK_CHARS+2];
 while(fgets(input,sizeof(input),stdin)) {
   if(strlen(input) != MASK_CHARS+1 || input[MASK_CHARS] != '\n') return 10;
   get_policy(previous,NULL);
   int ret = set_policy(input,NULL);
   get_policy(out,NULL);
   if(ret==0) {
     if(strcmp(out,input)) return 11;
     if(enabled != (strspn(input,"0")!=MASK_CHARS)) return 13;
     for(unsigned uid=9999;uid<=20000;uid++) {
       int d=0, was=denied_total, expected=0;
       if(uid>=10000 && uid<20000) {
         char c=input[(uid-10000)/4];
         expected=((c>='a'?c-'a'+10:c-'0')>>((uid-10000)%4))&1;
       }
       check_query(NULL,uid,&d);
       if(d!=expected || denied_total!=was+expected) return 14;
     }
     printf("%s",out);
   } else {
     if(ret!=-EINVAL || strcmp(out,previous)) return 12;
     puts("EINVAL");
   }
 }
 return 0;
}
'''
rng=random.Random(17)
cases=['0'*2500, '91'+'0'*2497+'8', 'f'*2500]
for _ in range(100):
    digits=[0]*2500
    for uid in rng.sample(range(10000),500):
        digits[uid//4] |= 1<<(uid%4)
    cases.append(''.join(format(i,'x') for i in digits))
cases += ['g'+'0'*2499, '0'*2499+'G']
expected=[x if all(c in '0123456789abcdef' for c in x) else 'EINVAL' for x in cases]
with tempfile.TemporaryDirectory() as d:
    c=pathlib.Path(d)/'harness.c'; binary=pathlib.Path(d)/'harness'
    c.write_text(prefix+parser+suffix)
    subprocess.run(['gcc','-std=gnu11','-O2','-Wall','-Wextra','-Wno-unused-parameter',str(c),'-o',str(binary)],check=True)
    result=subprocess.run([str(binary)],input='\n'.join(cases)+'\n',text=True,capture_output=True,check=True)
    assert result.stdout.splitlines()==expected, 'round trip or rejection mismatch'
print(f'PASS: actual C parser/getter, {len(cases)} vectors, including 100 randomized masks and invalid writes preserving old policy')
