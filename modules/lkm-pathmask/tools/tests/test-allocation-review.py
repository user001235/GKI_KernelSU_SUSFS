"""Host-only sanity checks for the two growth helpers. No kernel code is loaded."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2] / "kernel/src"
prelude = """
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static int fail_alloc;
#define kvcalloc(n,s,flags) (fail_alloc ? NULL : calloc((n),(s)))
#define kvfree(p) free(p)
"""
test = """
int main(void)
{
    unsigned *p = resize(NULL, 0, 2, sizeof(*p));
    assert(p && !p[0] && !p[1]);
    p[0] = 11;
    p[1] = 22;
    assert(!resize(p, 2, 0, sizeof(*p)));
    assert(!resize(p, 2, 1, sizeof(*p)));
    assert(!resize(p, 2, SIZE_MAX, sizeof(*p)));
    fail_alloc = 1;
    assert(!resize(p, 2, 4, sizeof(*p)));
    fail_alloc = 0;
    assert(p[0] == 11 && p[1] == 22);
    unsigned *q = resize(p, 2, 4, sizeof(*p));
    assert(q && q[0] == 11 && q[1] == 22 && !q[2] && !q[3]);
    free(q);
}
"""
with TemporaryDirectory() as tmp:
    for filename, name in (("pathmask.c","pm_kvrealloc_array"), ("clockguard.c","cg_kvrealloc_array")):
        source = (root / filename).read_text()
        start = source.index("static void *" + name + "(")
        body = source[start:source.index("\n}", start) + 2]
        path = Path(tmp) / "host.c"
        path.write_text(prelude + body + test.replace("resize", name))
        exe = Path(tmp) / "host"
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-fsanitize=address,undefined",
                        "-fno-omit-frame-pointer","-no-pie",str(path),"-o",str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
        print("PASS host ASan + UBSan:", name)

# Run the shipped parser and cleanup functions with only the filesystem and
# allocator boundaries replaced. A failure in the middle must not be masked by
# an earlier success or by a subsequent valid entry.
def definition(source, signature):
    start = source.index(signature)
    return source[start:source.index("\n}", start) + 2]

source = (root / "pathmask.c").read_text()
fixture = r"""
#define _GNU_SOURCE
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <assert.h>
#define kfree free
#define kvfree free
#define kstrdup(value, flags) (fail_dup ? NULL : strdup(value))
#define strim(x) (x)
static unsigned int target_count, target_cap, deny_uid_count, deny_uid_cap;
static void *targets, *pm_target_ino_ht, *deny_uid_list;
static int fail_dup, indexed, attempts;
static char *pm_app_hide_path;
static void pm_build_target_indices(void) { indexed++; }
static int add_target_path(const char *item) {
    attempts++;
    if (!strcmp(item,"oom")) return -ENOMEM;
    if (!strcmp(item,"invalid")) return -EINVAL;
    target_count++;
    return 0;
}
"""
fixture += "\n".join(definition(source, sig) for sig in (
    "static int resolve_target_paths(",
    "static void pm_free_init_allocs(",
    "static int pm_set_app_hide_path_str_locked(",
))
fixture += r"""
int main(void) {
    pm_target_ino_ht = malloc(32);
    targets = malloc(16);
    deny_uid_list = malloc(8);
    target_cap = 64;
    deny_uid_count = 1;
    deny_uid_cap = 4;
    assert(resolve_target_paths("good,oom,third") == -ENOMEM);
    assert(target_count == 1 && !indexed && attempts == 2);
    pm_free_init_allocs();
    pm_free_init_allocs();
    assert(!targets && !pm_target_ino_ht && !deny_uid_list);
    assert(!target_count && !target_cap && !deny_uid_count && !deny_uid_cap);
    assert(resolve_target_paths("oom,good") == -ENOMEM && !indexed);
    assert(resolve_target_paths("") == -ENOENT);
    assert(!pm_set_app_hide_path_str_locked("old"));
    fail_dup = 1;
    assert(resolve_target_paths("good") == -ENOMEM && !indexed);
    assert(pm_set_app_hide_path_str_locked("new") == -ENOMEM);
    assert(!strcmp(pm_app_hide_path,"old"));
    assert(!pm_set_app_hide_path_str_locked("") && !pm_app_hide_path);
    fail_dup = 0;
    assert(!resolve_target_paths("invalid,good") && indexed == 1 && target_count == 1);
    pm_free_init_allocs();
}
"""
with TemporaryDirectory() as tmp:
    path = Path(tmp) / "failure.c"
    path.write_text(fixture)
    exe = path.with_suffix("")
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    "-no-pie", str(path), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
    print("PASS host ASan + UBSan: partial OOM, duplicate cleanup, string preservation")
