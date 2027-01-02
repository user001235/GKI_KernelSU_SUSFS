# Conditional KernelSU / SUSFS enable compatibility

The SUSFS action uses `.github/scripts/apply_susfs_ksu_enable.py` to apply
`10_enable_susfs_for_ksu.patch`. It tries the selected SUSFS upstream patch
unchanged, then its known compatibility adaptations if needed. Only when none fits
does it try the existing vendored fallback in the same order. Each candidate must
pass an exact, whole-patch `git apply --check` before any source is written.
Git uses one direction for all files and rejects the full application if any
hunk fails. No rejects or fuzzy context matching are enabled.

## KernelSU 0a032391 setxattr update (2027-01-02)

Build #71 failed in the SUSFS enable step after KernelSU advanced from
`c5c380d6d0037110946be1458ee9d5e4589143d2` to
`0a032391a20567214ac2630fb7ac93df147ef9b2`. The SUSFS revision stayed at
`8fc85e317215bab4a067d496b4d1ab2545920d34`. All ten selected release-kernel
jobs stopped before compilation; the HMA module was not reached.

The KernelSU update rewrites `my_inode_setxattr()` in
`kernel/feature/selinux_hide.c`. The SUSFS enable patch removes that wrapper,
so its old source context no longer matches. The new
`compat-0a032391-8fc85e31.patch` substitutes only that file's section after
matching both the complete source and upstream section SHA-256. Its own
checksum is verified before use. Unknown source or patch changes are not adapted.

The new section keeps the exact SUSFS output blob
`a9ed3bb197ade4cb9497f6d725d851dae49e20a2`, including its missing final newline.
It adjusts the removal preimage; it introduces no new runtime implementation.
A fixed upstream patch still takes priority and skips compatibility silently.

Validation:

- 34 enable-helper regression tests, including real-source blob fixtures,
  checksum rejection, unknown drift, whole-patch failure and silent reapplication.
- 5 existing GKI 6.6 seccomp compatibility tests.
- Whole-patch tests on both exact KernelSU revisions with the real SUSFS
  `8fc85e31` patch: old source applies unchanged; new source uses compatibility.
  Both final kernel snapshots are byte-identical across 159 files, with 31
  modified by the enable patch. Reapplication preserves all contents and mtimes.
- Full target GKI compilation and device verification remain to be run.
  Kernel builds remain manually triggered.

## Earlier SELinux sync and status-open lock compatibility

The reviewed `a3958a6a` / `07b2a144` adapter remains available for the earlier
SELinux callback and original-type metadata changes. It matches each file's
source and patch section independently, preserving a future upstream fix to
either file. Its output blobs match the corresponding SUSFS sections exactly.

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
