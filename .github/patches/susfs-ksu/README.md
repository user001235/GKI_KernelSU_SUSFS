# Conditional KernelSU status-open lock compatibility

The SUSFS action uses `.github/scripts/apply_susfs_ksu_enable.py` to apply
`10_enable_susfs_for_ksu.patch`. It tries the selected SUSFS upstream patch
unchanged, then its known lock adaptation if needed. Only when neither fits
does it try the existing vendored fallback in the same order. Each candidate must
pass an exact, whole-patch `git apply --check` before any source is written.
Git uses one direction for all files and rejects the full application if any
hunk fails. No rejects or fuzzy context matching are enabled.

KernelSU commit `28e7f5edcb1cf5b8384b6b6fcb6f8ab9792591ca` (#4128,
"Restore locking when opening SELinux status file") moves the original
status-open call ahead of the fake-page early return. SUSFS commit
`07b2a14499589df95de0cec1acb9d65054ba118e` still removes the old version of
that wrapper, so its sixth `selinux_hide.c` hunk fails.

If an original candidate fails and the source contains the exact fixed
KernelSU wrapper, the helper adapts only the exact known
wrapper-removal preimage to match #4128 and dry-runs again. The hunk's
resulting C code is unchanged: SUSFS replaces the KSU function-table hook
with its in-tree hooks. No source rollback or removal of mutex operations
is performed. The SUSFS `sel_open_handle_status()` in-tree hook still calls
`selinux_kernel_status_page()` before its fake-page branch.

When upstream already fits, compatibility is skipped silently. Re-running
after a complete application is also silent and leaves file mtimes intact. The
reverse check requires the postimage of every changed file. Mixed applied
and unapplied hunks cannot be accepted as already applied (GNU patch's
batch-mode direction guessing previously allowed this).
The helper also isolates Git repository discovery from enclosing checkouts
so every path is checked even in a standalone source snapshot.
Unrecognized drift or existing rejects stops the build; a failed candidate
does not partially apply. The upstream and vendored patch files are read-only.

Regression tests: `python3 .github/scripts/test_apply_susfs_ksu_enable.py`.
The existing Android 15 GKI 6.6 seccomp compatibility guard still runs after
the enable patch and is independent of this patch-application repair.
