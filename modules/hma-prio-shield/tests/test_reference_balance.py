"""Exercise allocation-failure ownership on a host. No module loading or callbacks."""
from pathlib import Path
import subprocess as sp
import tempfile

source=(Path(__file__).resolve().parents[1]/'src/hma_prio_dir.c').read_text()
start=source.index('else if (g_iop_pinned || try_module_get(THIS_MODULE))') + 5
end=source.index('\n\t\t}', start)
branch=source[start:end]
stub=r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
struct stub_ops { int getattr; };
struct stub_wrap { struct stub_ops ops; const struct stub_ops *orig_iop; struct stub_wrap *next; unsigned char kind; };
static struct stub_wrap *g_iop_pool;
static unsigned g_iop_pool_count;
struct stub_inode { const struct stub_ops *i_op; };
static struct stub_ops orig_ops = { .getattr = 7 };
static struct stub_inode dummy_inode = { .i_op = &orig_ops };
static struct stub_inode *inode = &dummy_inode;
static struct stub_wrap storage;
static bool g_iop_pinned;
static int refs, acquired, released, errs;
static unsigned char kind = 1;
static void *rep = NULL;
static const char *pathname = "/data/app";
#define THIS_MODULE 0
#define GFP_KERNEL 0
#define hma_parent_getattr 1
#define kmalloc(n,gfp) (can_allocate ? &storage : NULL)
#define try_module_get(mod) (can_acquire ? (++acquired, ++refs, true) : false)
#define module_put(mod) do { assert(refs > 0); --refs; ++released; } while (0)
static void hma_record_dir_err(void *r, const char *p, int e) { (void)r; (void)p; (void)e; ++errs; }
static bool attempt(bool can_acquire, bool can_allocate) {
    struct stub_wrap *iop_wrap=NULL;
"""
cases=r"""
    return iop_wrap!=NULL;
}
int main(void) {
    assert(!attempt(false,true));
    assert(!refs && !acquired && !released && !g_iop_pinned);
    for (int n=0; n<100; ++n) {
        assert(!attempt(true,false));
        assert(!refs && !g_iop_pinned);
    }
    assert(acquired==100 && released==100 && errs==100);
    assert(attempt(true,true));
    assert(g_iop_pinned && refs==1);
    assert(!attempt(true,false));
    assert(attempt(true,true));
    assert(refs==1 && acquired==101 && released==100);
    return 0;
}
"""
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    (d/'check.c').write_text(stub+branch+cases)
    sp.run(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','check.c','-o','check'],cwd=d,check=True)
    sp.run([d/'check'],cwd=d,check=True)
    print('PASS denied reference, 100 failed allocations balanced, existing reference unchanged')
