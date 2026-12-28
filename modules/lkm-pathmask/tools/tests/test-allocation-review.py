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
