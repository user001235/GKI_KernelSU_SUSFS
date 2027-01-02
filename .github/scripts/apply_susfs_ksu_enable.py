#!/usr/bin/env python3
"""Apply SUSFS enablement with narrowly scoped, verified compatibility adapters."""

import difflib
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path


STATUS_FILE = "kernel/feature/selinux_hide.c"
# The 07b2a144 SUSFS enable patch was synced to KernelSU a142d896.
# KernelSU a3958a6a (32786) subsequently changed the SELinux callback
# implementation and original-type metadata preimage. SUSFS already replaces
# those paths with its own in-tree implementation; the verified replacement
# sections have exactly the same postimage blobs as the original sections.
# Match each section and its current source independently, so a future
# upstream fix for one file is preserved. Never patch unknown source drift.
SELINUX_SYNC_COMPAT = {
    STATUS_FILE: (
        "c5f3599308ed568890503045fda52fee60572538e946e50a134cccfbb9954d77",
        "1cd5931ee3d6ee87e92483ba07f623687941486e295d87c2baab1effbeeec453",
    ),
    "kernel/selinux/rules.c": (
        "4e1e2f8c6aeb1d6e3c8625c1af567674ff495c0de7a7392628b38861d343a20c",
        "3700f963d961d24ca941778fefc8e6014b38ea619e250d3c3d3aea844a437a9b",
    ),
}
SELINUX_SYNC_PATCH = (
    Path(__file__).resolve().parent.parent / "patches" / "susfs-ksu"
    / "compat-a3958a6a-07b2a144.patch"
)
SELINUX_SYNC_PATCH_SHA256 = "5b217432ea293c6aa69f281288f418ca3be27e1971248e260b434cdbfb4e661b"

# KernelSU 0a032391 rewrote my_inode_setxattr(), which the 8fc85e31
# enable patch removes along with the other function-table hooks. Adapt
# only that reviewed source/patch pair, preserving the SUSFS postimage
# a9ed3bb197ade4cb9497f6d725d851dae49e20a2 byte for byte.
SELINUX_SETXATTR_COMPAT = {
    STATUS_FILE: (
        "34df406b24cd89003f9707056216ebe13ab208cf6c2377d038011a96e469ed9d",
        "71ce64004fc6c8c139f5227d4044697f5b6ea6eb7d381a3aae541918c89be00a",
    ),
}
SELINUX_SETXATTR_PATCH = (
    Path(__file__).resolve().parent.parent / "patches" / "susfs-ksu"
    / "compat-0a032391-8fc85e31.patch"
)
SELINUX_SETXATTR_PATCH_SHA256 = "e11057feca45464ada1a6e90a89e1da0e5bf8014f2e2009e6e330ebf08c76086"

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


def patch_sections(patch):
    """Split Git file sections without changing any bytes or line endings."""
    return re.split(r"(?=^diff --git )", patch, flags=re.M)


def file_section_matches(section, path):
    return section.startswith(f"diff --git a/{path} b/{path}\n")


def adapt_reviewed_sections(root, patch, signatures, asset, asset_sha256):
    """Substitute only reviewed sections whose exact preimages are present."""
    sections = patch_sections(patch)
    matched = {}
    for path, (section_sha256, source_sha256) in signatures.items():
        indices = [i for i, section in enumerate(sections)
                   if file_section_matches(section, path)]
        source = root / path
        if len(indices) != 1 or not source.is_file():
            continue
        index = indices[0]
        if hashlib.sha256(sections[index].encode("utf-8")).hexdigest() != section_sha256:
            continue
        if hashlib.sha256(source.read_bytes()).hexdigest() != source_sha256:
            continue
        matched[path] = index
    if not matched:
        return None

    replacement = asset.read_bytes()
    if hashlib.sha256(replacement).hexdigest() != asset_sha256:
        raise RuntimeError("SELinux compatibility patch checksum mismatch")
    replacements = patch_sections(replacement.decode("utf-8"))
    for path, index in matched.items():
        matches = [section for section in replacements if file_section_matches(section, path)]
        if len(matches) != 1:
            raise RuntimeError(f"missing or duplicate SELinux compatibility section: {path}")
        sections[index] = matches[0]
    return "".join(sections)


def adapt_selinux_sync(root, patch):
    return adapt_reviewed_sections(root, patch, SELINUX_SYNC_COMPAT,
                                   SELINUX_SYNC_PATCH, SELINUX_SYNC_PATCH_SHA256)


def adapt_selinux_setxattr(root, patch):
    return adapt_reviewed_sections(root, patch, SELINUX_SETXATTR_COMPAT,
                                   SELINUX_SETXATTR_PATCH, SELINUX_SETXATTR_PATCH_SHA256)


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


def apply_enable(root, upstream, vendored, *, report=None):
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
    # Prefer an unchanged upstream first, then known compatibility adapters,
    # then the vendored fallback. Always validate the *entire* patch in one
    # direction before changing the checkout.
    source = (root / STATUS_FILE).read_text(encoding="utf-8")
    for name, original in candidates:
        attempts = [(None, lambda: original)]
        if source.count(FIXED_STATUS_OPEN) == 1:
            attempts.append(("KernelSU #4128 status-open lock",
                             lambda: adapt_status_open_lock(original)))
        attempts.append(("KernelSU a3958a6a / SUSFS 07b2a144 SELinux sync",
                         lambda: adapt_selinux_sync(root, original)))
        attempts.append(("KernelSU 0a032391 / SUSFS 8fc85e31 setxattr sync",
                         lambda: adapt_selinux_setxattr(root, original)))
        for compatibility, get_patch in attempts:
            patch = get_patch()
            if patch is None:
                continue
            check = run_patch(root, patch)
            if check.returncode:
                if compatibility is None and run_patch(root, patch, reverse=True).returncode == 0:
                    return False
                failures.append(f"{name} (compatibility={compatibility or 'none'}):\n"
                                f"{check.stdout}{check.stderr}")
                continue
            applied = run_patch(root, patch, dry_run=False)
            if applied.returncode or next(root.rglob("*.rej"), None):
                raise RuntimeError(f"SUSFS enable patch failed:\n{applied.stdout}{applied.stderr}")
            if compatibility and report:
                report(f"[*] Applied SUSFS enable patch with {compatibility} compatibility")
            return compatibility is not None
    raise RuntimeError("no SUSFS enable patch applies cleanly; checkout unchanged\n"
                       + "\n".join(failures))


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: apply_susfs_ksu_enable.py <KernelSU> <upstream.patch> <vendored.patch>")
    try:
        apply_enable(*map(Path, sys.argv[1:]), report=print)
    except (OSError, RuntimeError) as error:
        sys.exit(f"ERROR: {error}")


if __name__ == "__main__":
    main()
