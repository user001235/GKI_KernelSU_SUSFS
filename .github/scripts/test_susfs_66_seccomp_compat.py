#!/usr/bin/env python3
"""Regression fixtures for the Android 15 GKI 6.6 SUSFS release mismatch."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from susfs_66_seccomp_compat import fix_seccomp


GKI = """void seccomp_filter_release(struct task_struct *tsk)
{
    struct seccomp_filter *orig;

    if (WARN_ON((tsk->flags & PF_EXITING) == 0))
        return;
    spin_lock_irq(&tsk->sighand->siglock);
    orig = tsk->seccomp.filter;
    spin_unlock_irq(&tsk->sighand->siglock);
}
"""

OLD_KERNEL = """void seccomp_filter_release(struct task_struct *tsk)
{
    if (WARN_ON(tsk->sighand != NULL))
        return;
}
"""

BAD_BRANCH = """#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
    // Satisfy both variants of the sanity check.
    fake->flags |= PF_EXITING;
    fake->sighand = NULL;
"""

GOOD_BRANCH = """#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
    fake->flags |= PF_EXITING;
"""

RUNTIME_BRANCH = """#elif NEED_BACKPORT_COMPAT
    if (has_call_to_spin_lock) {
        fake->flags |= PF_EXITING;
    } else {
        fake->sighand = NULL;
    }
"""

KSU = """static void disable_seccomp(void)
{
    struct task_struct *fake;
    memcpy(fake, current, sizeof(*fake));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
    fake->flags |= PF_EXITING;
""" + BAD_BRANCH + """#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
    fake->sighand = NULL;
#endif
    seccomp_filter_release(fake);
}
"""


class SeccompCompatTest(unittest.TestCase):
    def test_known_conflict(self):
        fixed = fix_seccomp(GKI, KSU)
        self.assertNotEqual(fixed, KSU)
        self.assertEqual(fixed.count("fake->sighand = NULL;"), 1)
        self.assertIn(GOOD_BRANCH.splitlines()[0], fixed)
        self.assertIn("retain the copied sighand", fixed)
        self.assertEqual(fix_seccomp(GKI, fixed), fixed)

    def test_healthy_upstream(self):
        for branch in (GOOD_BRANCH, RUNTIME_BRANCH):
            source = KSU.replace(BAD_BRANCH, branch)
            self.assertEqual(fix_seccomp(GKI, source), source)

    def test_other_kernel_contract(self):
        self.assertEqual(fix_seccomp(OLD_KERNEL, KSU), KSU)

    def test_different_or_guarded_code_is_untouched(self):
        source = KSU.replace("    fake->sighand = NULL;\n",
                             "    if (some_condition)\n        fake->sighand = NULL;\n", 1)
        self.assertEqual(fix_seccomp(GKI, source), source)
        source = KSU.replace("disable_seccomp", "unrelated")
        self.assertEqual(fix_seccomp(GKI, source), source)

    def test_cli_silent_and_idempotent(self):
        script = Path(__file__).with_name("susfs_66_seccomp_compat.py")
        with tempfile.TemporaryDirectory() as tmp:
            kernel, ksu = Path(tmp) / "seccomp.c", Path(tmp) / "app_profile.c"
            kernel.write_text(GKI)
            ksu.write_text(KSU)
            args = [sys.executable, str(script), str(kernel), str(ksu)]
            first = subprocess.run(args, check=True, capture_output=True, text=True)
            self.assertIn("applied SUSFS seccomp", first.stdout)
            fixed, mtime = ksu.read_bytes(), ksu.stat().st_mtime_ns
            second = subprocess.run(args, check=True, capture_output=True, text=True)
            self.assertEqual((second.stdout, second.stderr), ("", ""))
            self.assertEqual(ksu.read_bytes(), fixed)
            self.assertEqual(ksu.stat().st_mtime_ns, mtime)


if __name__ == "__main__":
    unittest.main()
