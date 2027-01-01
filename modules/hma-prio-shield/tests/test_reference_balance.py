"""Exercise allocation-failure ownership on a host. No module loading or callbacks."""
from pathlib import Path
import subprocess as sp
import tempfile

source=(Path(__file__).resolve().parents[1]/'src/hma_prio_dir.c').read_text()
start=source.index('if (g_iop_pinned || try_module_get(THIS_MODULE))')
end=source.index('\n\t}', start)
branch=source[start:end]
stub=r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
struct stub_ops { int getattr; };
static struct stub_ops storage;
static bool g_iop_pinned;
static int refs, acquired, released;
#define THIS_MODULE 0
#define hma_parent_getattr 1
#define kmemdup(p,n,gfp) (can_allocate ? &storage : NULL)
#define try_module_get(mod) (can_acquire ? (++acquired, ++refs, true) : false)
#define module_put(mod) do { assert(refs > 0); --refs; ++released; } while (0)
static bool attempt(bool can_acquire, bool can_allocate) {
    struct stub_ops *fake_iop=NULL;
'''
cases=r'''
    return fake_iop!=NULL;
}
int main(void) {
    assert(!attempt(false,true));
    assert(!refs && !acquired && !released && !g_iop_pinned);
    for (int n=0; n<100; ++n) {
        assert(!attempt(true,false));
        assert(!refs && !g_iop_pinned);
    }
    assert(acquired==100 && released==100);
    assert(attempt(true,true));
    assert(g_iop_pinned && refs==1);
    assert(!attempt(true,false));
    assert(attempt(true,true));
    assert(refs==1 && acquired==101 && released==100);
    return 0;
}
'''
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    (d/'check.c').write_text(stub+branch+cases)
    sp.run(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','check.c','-o','check'],cwd=d,check=True)
    sp.run([d/'check'],cwd=d,check=True)
    print('PASS denied reference, 100 failed allocations balanced, existing reference unchanged')
