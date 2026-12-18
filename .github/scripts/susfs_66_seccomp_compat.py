#!/usr/bin/env python3
"""Repair the known SUSFS seccomp release mismatch on Android 15 GKI 6.6."""

import re
import sys
from pathlib import Path


def compact(source):
    """Ignore comments and formatting when checking the known C statements."""
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)
    return re.sub(r"\s+", "", source)


def fix_seccomp(kernel_source, ksu_source):
    # Match the actual release contract, not just LINUX_VERSION_CODE:
    # Android GKI backports the PF_EXITING check and takes sighand->siglock.
    release = re.search(
        r"(?ms)^void[ \t]+seccomp_filter_release\s*\(\s*"
        r"struct\s+task_struct\s*\*\s*tsk\s*\)\s*\{(?P<body>.*?)^\}",
        kernel_source,
    )
    if not release or not compact(release["body"]).startswith(
        "structseccomp_filter*orig;"
        "if(WARN_ON((tsk->flags&PF_EXITING)==0))return;"
        "spin_lock_irq(&tsk->sighand->siglock);"
    ):
        return ksu_source

    # Only repair the known unconditional 6.6 branch emitted by the SUSFS
    # enable patch. Leave older 5.11 branches and upstream runtime selection
    # (NEED_BACKPORT_COMPAT) alone.
    disable = re.search(
        r"(?ms)^(?:static[ \t]+)?void[ \t]+disable_seccomp\s*"
        r"\(\s*void\s*\)\s*\{(?P<body>.*?)^\}",
        ksu_source,
    )
    if not disable:
        return ksu_source
    body = disable["body"]
    code = compact(body)
    if (
        "memcpy(fake,current,sizeof(*fake));" not in code
        or "seccomp_filter_release(fake);" not in code
    ):
        return ksu_source

    branches = list(re.finditer(
        r"(?ms)^#elif[ \t]+LINUX_VERSION_CODE[ \t]*>=[ \t]*"
        r"KERNEL_VERSION\([ \t]*6,[ \t]*6,[ \t]*0[ \t]*\)[ \t]*\n"
        r"(?P<body>.*?)(?=^#(?:elif|else|endif)\b)",
        body,
    ))
    if len(branches) != 1:
        return ksu_source
    branch = branches[0]
    if compact(branch["body"]) != "fake->flags|=PF_EXITING;fake->sighand=NULL;":
        return ksu_source

    flag = re.search(
        r"(?m)^([ \t]*)fake->flags[ \t]*\|=[ \t]*PF_EXITING;[ \t]*$",
        branch["body"],
    )
    if not flag:
        return ksu_source
    indent = flag[1]
    replacement = (
        f"{indent}// This GKI release path locks sighand->siglock; retain the copied sighand.\n"
        f"{indent}fake->flags |= PF_EXITING;\n"
    )
    start = disable.start("body") + branch.start("body")
    end = disable.start("body") + branch.end("body")
    return ksu_source[:start] + replacement + ksu_source[end:]


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: susfs_66_seccomp_compat.py <kernel/seccomp.c> <app_profile.c>")
    kernel, ksu = map(Path, sys.argv[1:])
    original = ksu.read_text()
    fixed = fix_seccomp(kernel.read_text(), original)
    if fixed != original:
        ksu.write_text(fixed)
        print("[*] Android 15 GKI 6.6: applied SUSFS seccomp release compatibility fix")


if __name__ == "__main__":
    main()
