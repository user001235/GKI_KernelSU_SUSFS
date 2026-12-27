#!/usr/bin/env python3
"""Apply SUSFS enablement, adapting only the known KernelSU #4128 drift."""

import difflib
import os
import re
import subprocess
import sys
from pathlib import Path


STATUS_FILE = "kernel/feature/selinux_hide.c"
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)\n")
OLD_STATUS_OPEN = """static int my_sel_open_handle_status(struct inode *inode, struct file *filp)
{
    if (likely(current_uid().val >= 10000 && ksu_selinux_hide_enabled)) {
        void *data = fake_status;
        if (data) {
            filp->private_data = data;
            return 0;
        }
    }

    int ret = orig_sel_open_handle_status(inode, filp);
    if (static_branch_unlikely(&fake_status_initialize_key) && !ret && !fake_status) {
        initialize_fake_status();
    }
    return ret;
}
"""
FIXED_STATUS_OPEN = OLD_STATUS_OPEN.replace(
    "{\n    if (likely", "{\n    int ret = orig_sel_open_handle_status(inode, filp);\n"
    "    if (ret)\n        return ret;\n\n    if (likely", 1
).replace(
    "    int ret = orig_sel_open_handle_status(inode, filp);\n    if (static_branch",
    "    if (static_branch", 1
).replace(" && !ret && !fake_status", " && !fake_status").replace(
    "    return ret;\n}", "    return 0;\n}"
)


def adapt_status_open_lock(patch):
    """Update one removal hunk's preimage; keep its resulting C code identical.

    SUSFS replaces the entire KSU function-table hook with in-tree hooks. KSU
    #4128 moved the original open call ahead of the fake-page early return so
    its status mutex is taken. Match that fixed source instead of reverting it.
    """
    lines = patch.splitlines(keepends=True)
    result = []
    target = False
    changed = 0
    shift = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("diff --git "):
            target = line == f"diff --git a/{STATUS_FILE} b/{STATUS_FILE}\n"
            shift = 0
        header = HUNK.fullmatch(line) if target else None
        if header is None:
            result.append(line)
            i += 1
            continue
        end = i + 1
        while end < len(lines) and lines[end].startswith((" ", "+", "-", "\\")):
            end += 1
        body = lines[i + 1:end]
        old = "".join(item[1:] for item in body if item[0] in " -")
        new = "".join(item[1:] for item in body if item[0] in " +")
        old_start, old_count, new_start, new_count = (
            int(header[1]), int(header[2] or 1),
            int(header[3]), int(header[4] or 1),
        )
        if len(old.splitlines()) != old_count or len(new.splitlines()) != new_count:
            return None
        previous_shift = shift
        if OLD_STATUS_OPEN in old:
            # Only the rewritten hunk must have newline-terminated C. Preserve
            # unrelated EOF markers elsewhere in the file verbatim.
            if any(item.startswith("\\") for item in body):
                return None
            if old.count(OLD_STATUS_OPEN) != 1 or "my_sel_open_handle_status" in new:
                return None
            old = old.replace(OLD_STATUS_OPEN, FIXED_STATUS_OPEN, 1)
            shift += len(FIXED_STATUS_OPEN.splitlines()) - len(OLD_STATUS_OPEN.splitlines())
            changed += 1
            # One full-context hunk preserves every postimage statement.
            diff = list(difflib.unified_diff(
                old.splitlines(keepends=True), new.splitlines(keepends=True),
                n=max(len(old.splitlines()), len(new.splitlines())),
            ))
            body = diff[3:]
        result.append(
            f"@@ -{old_start + previous_shift},{len(old.splitlines())} "
            f"+{new_start},{new_count} @@{header[5]}\n"
        )
        result.extend(body)
        i = end
    return "".join(result) if changed == 1 else None


def run_patch(root, patch, *, dry_run=True, reverse=False):
    # GNU patch --batch can silently switch directions *per file*, even with
    # --reverse. A mixed partially applied tree can then pass its reverse test.
    # Git applies a single direction to the whole patch; without --reject it
    # also refuses the entire application if any hunk does not match.
    command = ["git", "apply", "-p1", "--verbose", "--whitespace=nowarn",
               "--no-ignore-whitespace"]
    if dry_run:
        command.append("--check")
    if reverse:
        command.append("--reverse")

    # A source snapshot may be nested under the workflow checkout without its
    # own .git. Do not let Git discover the enclosing repo and silently skip
    # patch paths outside the current subdirectory.
    root = Path(root).resolve()
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX"):
        env.pop(name, None)
    env["GIT_CEILING_DIRECTORIES"] = str(root.parent)
    env["LC_ALL"] = "C"
    result = subprocess.run(command, input=patch, text=True, encoding="utf-8",
                            capture_output=True, cwd=root, env=env)
    if result.returncode == 0 and "Skipped patch" in result.stdout + result.stderr:
        result.returncode = 1
        result.stderr += "ERROR: Git skipped a patch path; refusing partial application\n"
    return result


def apply_enable(root, upstream, vendored):
    root = Path(root).resolve()
    if not (root / STATUS_FILE).is_file():
        raise RuntimeError(f"missing KernelSU source: {root / STATUS_FILE}")
    reject = next(root.rglob("*.rej"), None)
    if reject:
        raise RuntimeError(f"existing patch reject must be resolved first: {reject}")
    candidates = [(str(upstream), Path(upstream).read_text(encoding="utf-8"))]
    if Path(vendored).is_file():
        candidates.append((str(vendored), Path(vendored).read_text(encoding="utf-8")))
    failures = []
    # Prefer the selected upstream, including its known lock adaptation, over
    # an older vendored patch. Probe the entire patch before touching the tree.
    # Only a checkout containing the exact #4128 wrapper can need the adapter.
    # For an already fully patched checkout, the original patch's postimage is
    # identical, so its strict reverse check is sufficient.
    source = (root / STATUS_FILE).read_text(encoding="utf-8")
    attempts = (False, True) if source.count(FIXED_STATUS_OPEN) == 1 else (False,)
    for name, original in candidates:
        for compatible in attempts:
            patch = adapt_status_open_lock(original) if compatible else original
            if patch is None:
                continue
            check = run_patch(root, patch)
            if check.returncode:
                if not compatible and run_patch(root, patch, reverse=True).returncode == 0:
                    return False
                failures.append(f"{name} (lock compatibility={compatible}):\n"
                                f"{check.stdout}{check.stderr}")
                continue
            applied = run_patch(root, patch, dry_run=False)
            if applied.returncode or next(root.rglob("*.rej"), None):
                raise RuntimeError(f"SUSFS enable patch failed:\n{applied.stdout}{applied.stderr}")
            return compatible
    raise RuntimeError("no SUSFS enable patch applies cleanly; checkout unchanged\n"
                       + "\n".join(failures))


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: apply_susfs_ksu_enable.py <KernelSU> <upstream.patch> <vendored.patch>")
    try:
        compatible = apply_enable(*map(Path, sys.argv[1:]))
    except (OSError, RuntimeError) as error:
        sys.exit(f"ERROR: {error}")
    if compatible:
        print("[*] Applied SUSFS enable patch with KernelSU #4128 status-open lock compatibility")


if __name__ == "__main__":
    main()
