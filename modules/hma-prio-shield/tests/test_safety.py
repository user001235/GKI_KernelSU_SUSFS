"""Exercise file-safety decisions and the startup gate off device, without loading a module."""
import os, fcntl, tempfile, subprocess as sp
from pathlib import Path
root=Path(__file__).resolve().parents[1]
src=(root/'src/hma_prio_dir.c').read_text()
main=(root/'src/hma_prio_main.c').read_text()
guard=src[src.index('static inline bool hma_preserve_open_success'):src.index('/* kretprobe on do_filp_open')]
gate=main[main.index('static bool g_ready;'):main.index('static struct genl_family hma_prio_genl_family = {')]
assert '.pre_doit = hma_require_ready' in main
assert main.index('rc = hma_dir_init();') < main.index('smp_store_release(&g_ready, true);')
assert main.index('smp_store_release(&g_ready, false);') < main.rindex('genl_unregister_family(')
assert 'ctx->preserve_success = hma_preserve_open_success(' in src
ret=src[src.index('static int ret_do_filp_open'):]
assert ret.index('ctx->preserve_success') < ret.index('rcu_read_lock();')
stub=r"""
#include <stdbool.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
struct genl_split_ops;
struct sk_buff;
struct genl_info;
#define smp_load_acquire(p) (*(p))
"""
cases=r"""
int main(void) {
    int flags[]={O_CREAT,O_TRUNC,O_RDWR,O_WRONLY,O_CREAT|O_TRUNC,O_RDWR|O_TRUNC};
    int read_flags[]={O_RDONLY,O_RDONLY|O_DIRECTORY,O_RDONLY|O_NONBLOCK};
    assert(hma_preserve_open_success(NULL));
    for(unsigned i=0;i<sizeof(flags)/sizeof(*flags);i++) assert(hma_preserve_open_success(&flags[i]));
    for(unsigned i=0;i<sizeof(read_flags)/sizeof(*read_flags);i++) assert(!hma_preserve_open_success(&read_flags[i]));
    assert(hma_require_ready(NULL,NULL,NULL)==-EAGAIN);
    g_ready=true;
    assert(hma_require_ready(NULL,NULL,NULL)==0);
    g_ready=false;
    assert(hma_require_ready(NULL,NULL,NULL)==-EAGAIN);
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    (d/'safety.c').write_text(stub+guard+gate+cases)
    sp.run(['gcc','-std=gnu11','-Wall','-Werror','safety.c','-o','safety'],cwd=d,check=True)
    sp.run([d/'safety'],cwd=d,check=True)
    print('PASS 10 open-intent cases and three command-readiness states')
    sample=d/'test-only'
    for flags in [os.O_RDONLY|os.O_CREAT,os.O_RDONLY|os.O_TRUNC]:
        if flags & os.O_TRUNC: sample.write_text('temporary sample')
        fd=os.open(sample,flags,0o600)
        try:
            assert sample.exists() and os.fstat(fd).st_size==0
            assert not (fcntl.fcntl(fd,fcntl.F_GETFL) & (os.O_CREAT|os.O_TRUNC))
        finally:
            os.close(fd)
    print('PASS Linux temporary file created/truncated while returned F_GETFL omits both intent flags')
