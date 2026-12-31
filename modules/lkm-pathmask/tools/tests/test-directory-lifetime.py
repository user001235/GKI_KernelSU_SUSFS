"""Host-only lifetime checks. Real callbacks are extracted from source.
Kernel primitives and all matching decisions are replaced by inert fixtures.
"""
from pathlib import Path
import subprocess
import tempfile

src = (Path(__file__).resolve().parents[2] / "kernel/src/pathmask.c").read_text()

def extract(signature):
    start = src.index(signature)
    return src[start:src.index("\n}", start) + 2]

fixture = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
typedef uint64_t u64;
struct super_block { dev_t s_dev; };
struct inode { struct super_block *i_sb; u64 i_ino; mode_t i_mode; };
struct file { struct inode *node; int f_path; };
struct pm_query { int dummy; };
struct linux_dirent64 { u64 d_ino; unsigned short d_reclen; char d_name[6]; };
struct getdents_cb_data {
    struct linux_dirent64 *dirent;
    unsigned int fd, len;
    dev_t dir_dev;
    u64 dir_ino;
    int ids;
};
struct kretprobe_instance { void *data; };
struct pt_regs { long regs[1]; };
enum fault { NORMAL, CLOSED, NOT_DIR, BAD_DEV, BAD_INO, MAIN_OOM, BAD_ACCESS,
             COPY_FAIL, PATH_OOM, PATH_ERR, PATH_NULL, NO_HELPER, NO_PATH,
             NO_PARENT_REQUEST, SHORT_RESULT, END };
static enum fault fault;
static struct super_block sb = {1};
static struct inode inode = {&sb, 7, S_IFDIR};
static struct file directory = {&inode, 1};
static int refs, gets_count, puts_count, pages, rcu, paths, allocs, live, visits;
static bool pm_has_path_only_targets, pm_has_unparented_targets, pm_d_path;
#define TARGET_TEXT_LEN 256
#define READ_ONCE(x) (x)
#define file_inode(f) ((f)->node)
#define IS_ERR_OR_NULL(p) (!(p) || (p)==(char *)(intptr_t)-1)
#define GFP_ATOMIC 0
#define access_ok(a,n) (fault != BAD_ACCESS)
#define pagefault_disable() do { assert(!pages); pages=1; } while(0)
#define pagefault_enable() do { assert(pages); pages=0; } while(0)
#define rcu_read_lock() do { assert(!rcu && !refs && !pages); rcu=1; } while(0)
#define rcu_read_unlock() do { assert(rcu); rcu=0; } while(0)
#define pm_prepare_query(q,i,flag) ((void)(q))
#define pm_match_inode(q,d,i,flag) false
#define raw_copy_to_user(dst,src,n) (abort(), 0UL)
#define pr_warn_ratelimited(...) abort()
static struct file *fget(unsigned int fd) {
    assert(!rcu && !pages && fd == 8);
    gets_count++;
    if (fault == CLOSED) return NULL;
    refs++;
    return &directory;
}
static void fput(struct file *f) {
    assert(f == &directory && refs == 1 && !rcu && !pages);
    refs--; puts_count++;
}
static void *kmalloc(size_t size, int flags) {
    assert(!rcu && !pages && !flags);
    allocs++;
    if ((allocs == 1 && fault == MAIN_OOM) || (allocs == 2 && fault == PATH_OOM)) return NULL;
    live++;
    return malloc(size);
}
static void kfree(void *ptr) {
    assert(!rcu && !pages);
    if (ptr) live--;
    free(ptr);
}
static int raw_copy_from_user(void *dst, const void *in, size_t size) {
    assert(pages && !rcu);
    if (fault == COPY_FAIL) return 1;
    memcpy(dst,in,size);
    return 0;
}
static char *pm_invoke_d_path(int *path, char *buf, int size) {
    assert(!rcu && !pages && refs == 1 && path == &directory.f_path);
    assert(buf && size == TARGET_TEXT_LEN*2 && !paths);
    paths++;
    if (fault == PATH_ERR) return (char *)(intptr_t)-1;
    if (fault == PATH_NULL) return NULL;
    return strcpy(buf+size-3,"/x");
}
static bool pm_match_path_only_dirent(const struct pm_query *q, dev_t dev, u64 ino,
                                      const char *name, const char *path) {
    assert(rcu && q && dev==1 && ino==7 && name[0]=='x');
    if (fault == NORMAL) assert(path && !strcmp(path,"/x"));
    else assert(path == NULL);
    visits++;
    return false;
}
"""
fixture += "\n".join(extract(sig) for sig in (
    "static struct file *pm_get_directory_file(",
    "static bool pm_get_directory(",
    "static int getdents_exit(",
))
fixture += r"""
int main(void) {
    dev_t dev; u64 ino;
    assert(pm_get_directory(8,&dev,&ino) && dev==1 && ino==7 && refs==0);
    for (fault=NORMAL; fault<END; ++fault) {
        struct linux_dirent64 data[2] = {{1,sizeof(data[0]),"x"},{2,sizeof(data[0]),"x"}};
        struct getdents_cb_data d = {data,8,sizeof(data),1,7,0};
        struct kretprobe_instance ri = {&d};
        struct pt_regs regs = {{sizeof(data)}};
        refs=gets_count=puts_count=pages=rcu=paths=allocs=live=visits=0;
        inode.i_mode = fault == NOT_DIR ? S_IFREG : S_IFDIR;
        if (fault == BAD_DEV) d.dir_dev++;
        if (fault == BAD_INO) d.dir_ino++;
        if (fault == SHORT_RESULT) regs.regs[0] = 0;
        pm_has_path_only_targets = fault != NO_PATH;
        pm_has_unparented_targets = fault != NO_PARENT_REQUEST;
        pm_d_path = fault != NO_HELPER;
        assert(getdents_exit(&ri,&regs)==0);
        assert(!refs && !live && !pages && !rcu);
        assert(gets_count==(fault!=SHORT_RESULT));
        assert(puts_count==(gets_count && fault!=CLOSED));
        assert(paths==(fault==NORMAL || fault==PATH_ERR || fault==PATH_NULL));
        assert(visits==((fault==NORMAL || fault==PATH_OOM || fault==PATH_ERR ||
                         fault==PATH_NULL || fault==NO_HELPER || fault==NO_PARENT_REQUEST) ? 2 : 0));
    }
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    c = Path(tmp) / "lifetime.c"
    exe = c.with_suffix("")
    c.write_text(fixture)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    "-no-pie", str(c), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print("PASS directory lifetime: host ASan/UBSan, 15 cases and identity wrapper")
