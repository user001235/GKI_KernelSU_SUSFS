#!/usr/bin/env python3
"""Regression tests for conditional SUSFS / KernelSU compatibility."""

import difflib
import hashlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from apply_susfs_ksu_enable import (
    FIXED_STATUS_OPEN, OLD_STATUS_OPEN, STATUS_FILE,
    SELINUX_SYNC_PATCH, SELINUX_SYNC_PATCH_SHA256,
    SELINUX_SETXATTR_PATCH, SELINUX_SETXATTR_PATCH_SHA256,
    patch_sections, file_section_matches,
    adapt_status_open_lock, apply_enable,
)


BEFORE = "/* status hook */\n" + OLD_STATUS_OPEN + "\nint untouched;\n"
AFTER = "/* status hook */\nvoid ksu_selinux_hide_handle_second_stage(void)\n{\n"
AFTER += "    initialize_fake_status();\n}\n\nint untouched;\n"


def make_patch(old=BEFORE, new=AFTER, path=STATUS_FILE):
    return f"diff --git a/{path} b/{path}\n" + "".join(difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=1000,
    ))


class EnableCompatTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "ksu"
        self.source = self.root / STATUS_FILE
        self.source.parent.mkdir(parents=True)
        self.source.write_text(BEFORE.replace(OLD_STATUS_OPEN, FIXED_STATUS_OPEN))
        self.upstream = Path(self.tmp.name) / "upstream.patch"
        self.vendored = Path(self.tmp.name) / "vendored.patch"
        self.upstream.write_text(make_patch())

    def apply(self):
        return apply_enable(self.root, self.upstream, self.vendored)

    def test_known_lock_drift(self):
        original_patch = self.upstream.read_bytes()
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), AFTER)
        self.assertEqual(self.upstream.read_bytes(), original_patch)
        self.assertFalse(list(self.root.rglob("*.rej")))
        self.assertFalse(list(self.root.rglob("*.orig")))

    def test_fixed_upstream_wins_and_never_calls_adapter(self):
        # Distinct outputs show that the upstream patch, not the fallback, won.
        fixed = self.source.read_text()
        self.upstream.write_text(make_patch(fixed, AFTER + "/* upstream */\n"))
        self.vendored.write_text(make_patch(fixed, AFTER + "/* fallback */\n"))
        with mock.patch("apply_susfs_ksu_enable.adapt_status_open_lock",
                        side_effect=AssertionError("compatibility invoked")):
            self.assertFalse(self.apply())
        self.assertEqual(self.source.read_text(), AFTER + "/* upstream */\n")

    def test_older_ksu_needs_no_compatibility(self):
        self.source.write_text(BEFORE)
        self.assertFalse(self.apply())
        self.assertEqual(self.source.read_text(), AFTER)

    def test_vendored_clean_fallback(self):
        self.upstream.write_text(make_patch().replace("int untouched;", "int different;"))
        self.vendored.write_text(make_patch(self.source.read_text(), AFTER))
        self.assertFalse(self.apply())
        self.assertEqual(self.source.read_text(), AFTER)

    def test_adaptable_upstream_wins_over_older_clean_fallback(self):
        fixed = self.source.read_text()
        self.upstream.write_text(make_patch(BEFORE, AFTER + "/* current upstream */\n"))
        self.vendored.write_text(make_patch(fixed, AFTER + "/* older fallback */\n"))
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), AFTER + "/* current upstream */\n")

    def test_vendored_compatibility_fallback(self):
        self.upstream.write_text(make_patch().replace("int untouched;", "int different;"))
        self.vendored.write_text(make_patch())
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), AFTER)

    def test_unrelated_drift_stops_before_any_write(self):
        # A later file fails; the earlier matching file must remain unchanged.
        other = self.root / "kernel/other.c"
        other.write_text("int actual;\n")
        self.upstream.write_text(make_patch() + make_patch(
            "int expected;\n", "int changed;\n", "kernel/other.c"))
        initial = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(initial, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_mixed_files_are_not_mistaken_for_already_applied(self):
        # GNU patch --batch --reverse used to reverse the first file and
        # automatically switch to forward on the second, returning success.
        self.source.write_text(AFTER)
        other = self.root / "kernel/other.c"
        other.write_text("int expected;\n")
        self.upstream.write_text(make_patch() + make_patch(
            "int expected;\n", "int changed;\n", "kernel/other.c"))
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_text(), AFTER)
        self.assertEqual(other.read_text(), "int expected;\n")
        # Check the opposite ordering as well, with a known fixed KSU wrapper.
        fixed = BEFORE.replace(OLD_STATUS_OPEN, FIXED_STATUS_OPEN)
        self.source.write_text(fixed)
        other.write_text("int changed;\n")
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_text(), fixed)
        self.assertEqual(other.read_text(), "int changed;\n")

    def test_mixed_hunks_in_one_file_are_rejected(self):
        bridge = "int middle;\n" * 20
        old = BEFORE + bridge + "int tail;\n"
        new = AFTER + bridge + "int replaced_tail;\n"
        self.upstream.write_text(f"diff --git a/{STATUS_FILE} b/{STATUS_FILE}\n" + "".join(
            difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                 fromfile=f"a/{STATUS_FILE}", tofile=f"b/{STATUS_FILE}", n=3)))
        mixed = AFTER + bridge + "int tail;\n"
        self.source.write_text(mixed)
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_text(), mixed)

    def test_nested_snapshot_does_not_skip_paths(self):
        # git apply normally filters paths by current prefix inside a repo.
        # An untracked source snapshot must be treated as its own target root.
        subprocess.run(["git", "init", "-q", str(self.root.parent)], check=True)
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), AFTER)
        self.assertFalse(self.apply())

    def test_real_checkout_does_not_modify_the_index(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "add", STATUS_FILE], cwd=self.root, check=True)
        index = self.root / ".git/index"
        before = index.read_bytes()
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), AFTER)
        self.assertEqual(index.read_bytes(), before)
        self.assertFalse(self.apply())

    def test_unrelated_code_does_not_trigger_adapter(self):
        self.source.write_text(self.source.read_text().replace("return 0;", "return -EINVAL;"))
        with mock.patch("apply_susfs_ksu_enable.adapt_status_open_lock",
                        side_effect=AssertionError("compatibility invoked")):
            with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
                self.apply()

    def test_unknown_status_open_change_is_not_overwritten(self):
        self.source.write_text(self.source.read_text().replace("return 0;", "return -EINVAL;"))
        initial = self.source.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_bytes(), initial)

    def test_already_applied_is_silent_and_keeps_mtime(self):
        script = Path(__file__).with_name("apply_susfs_ksu_enable.py")
        args = [sys.executable, str(script), str(self.root), str(self.upstream), str(self.vendored)]
        first = subprocess.run(args, capture_output=True, text=True, check=True)
        self.assertIn("#4128", first.stdout)
        before = self.source.stat().st_mtime_ns
        second = subprocess.run(args, capture_output=True, text=True, check=True)
        self.assertEqual((second.stdout, second.stderr), ("", ""))
        self.assertEqual(self.source.stat().st_mtime_ns, before)

    def test_preexisting_reject_is_not_ignored(self):
        self.source.with_suffix(".c.rej").write_text("unresolved")
        initial = self.source.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "existing patch reject"):
            self.apply()
        self.assertEqual(self.source.read_bytes(), initial)

    def test_adapter_leaves_fixed_unknown_or_other_file_alone(self):
        self.assertIsNone(adapt_status_open_lock(make_patch(self.source.read_text())))
        self.assertIsNone(adapt_status_open_lock(make_patch(path="kernel/other.c")))
        self.assertIsNone(adapt_status_open_lock(make_patch().replace("return ret;", "return -1;")))
        self.assertIsNone(adapt_status_open_lock(make_patch() + make_patch()))

    def test_adapter_refuses_to_rewrite_a_retained_wrapper(self):
        self.assertIsNone(adapt_status_open_lock(make_patch(BEFORE, BEFORE + "int added;\n")))

    def test_adapter_keeps_later_hunks_valid(self):
        # Real SUSFS patches also have later hunks in selinux_hide.c.
        old = BEFORE + "int middle;\n" * 20 + "int tail;\n"
        new = AFTER + "int middle;\n" * 20 + "int replaced_tail;\n"
        self.upstream.write_text(f"diff --git a/{STATUS_FILE} b/{STATUS_FILE}\n" + "".join(
            difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                 fromfile=f"a/{STATUS_FILE}", tofile=f"b/{STATUS_FILE}", n=3)))
        self.source.write_text(old.replace(OLD_STATUS_OPEN, FIXED_STATUS_OPEN))
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), new)

    def test_adapter_preserves_an_unrelated_eof_marker(self):
        # Upstream also deletes code at EOF without a final newline.
        old = BEFORE + "int middle;\n" * 20 + "int tail;"
        new = AFTER + "int middle;\n" * 20 + "int replaced_tail;\n"
        diff = list(difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile=f"a/{STATUS_FILE}", tofile=f"b/{STATUS_FILE}", n=3))
        text = f"diff --git a/{STATUS_FILE} b/{STATUS_FILE}\n"
        text += "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                        for line in diff)
        self.upstream.write_text(text)
        self.source.write_text(old.replace(OLD_STATUS_OPEN, FIXED_STATUS_OPEN))
        self.assertTrue(self.apply())
        self.assertEqual(self.source.read_text(), new)


class SelinuxSyncCompatTest(unittest.TestCase):
    RULES = "kernel/selinux/rules.c"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder = Path(self.tmp.name)
        self.root = folder / "ksu"
        self.upstream = folder / "upstream.patch"
        self.vendored = folder / "vendored.patch"
        self.compat = folder / "compat.patch"
        self.before = {
            STATUS_FILE: "int status_current;\n",
            self.RULES: "int rules_current;\n",
        }
        self.old = {path: data.replace("_current", "_old") for path, data in self.before.items()}
        self.after = {path: data.replace("_current", "_patched") for path, data in self.before.items()}
        self.original = {path: make_patch(self.old[path], self.after[path], path)
                         for path in self.before}
        self.replacement = {path: make_patch(self.before[path], self.after[path], path)
                            for path in self.before}
        for path, data in self.before.items():
            source = self.root / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(data)
        self.upstream.write_text("".join(self.original.values()))
        self.compat.write_text("".join(self.replacement.values()))
        signatures = {
            path: (self.digest(self.original[path]), self.digest(data))
            for path, data in self.before.items()
        }
        patcher = mock.patch.multiple(
            "apply_susfs_ksu_enable",
            SELINUX_SYNC_COMPAT=signatures,
            SELINUX_SYNC_PATCH=self.compat,
            SELINUX_SYNC_PATCH_SHA256=self.digest(self.compat.read_text()),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def digest(value):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def snapshot(self):
        return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

    def apply(self, **kwargs):
        return apply_enable(self.root, self.upstream, self.vendored, **kwargs)

    def test_both_sections_and_already_applied(self):
        original = self.upstream.read_bytes()
        reports = []
        self.assertTrue(self.apply(report=reports.append))
        self.assertEqual(len(reports), 1)
        self.assertIn("a3958a6a", reports[0])
        self.assertEqual(self.upstream.read_bytes(), original)
        for path, value in self.after.items():
            self.assertEqual((self.root / path).read_text(), value)
        before = self.snapshot()
        self.assertFalse(self.apply(report=reports.append))
        self.assertEqual(len(reports), 1)
        self.assertEqual(self.snapshot(), before)

    def test_clean_upstream_never_reads_adapter(self):
        self.upstream.write_text("".join(self.replacement.values()))
        with mock.patch("apply_susfs_ksu_enable.adapt_selinux_sync",
                        side_effect=AssertionError("compatibility invoked")):
            self.assertFalse(self.apply())

    def test_compatible_upstream_wins_over_vendored(self):
        self.vendored.write_text("".join(
            make_patch(self.before[path], value + "int fallback;\n", path)
            for path, value in self.after.items()))
        self.assertTrue(self.apply())
        for path, value in self.after.items():
            self.assertEqual((self.root / path).read_text(), value)

    def test_partial_upstream_fix_is_preserved(self):
        updated = self.after[STATUS_FILE] + "int upstream_fix;\n"
        self.upstream.write_text(make_patch(self.before[STATUS_FILE], updated, STATUS_FILE)
                                 + self.original[self.RULES])
        self.assertTrue(self.apply())
        self.assertEqual((self.root / STATUS_FILE).read_text(), updated)
        self.assertEqual((self.root / self.RULES).read_text(), self.after[self.RULES])

    def test_unknown_source_refuses_whole_patch(self):
        (self.root / self.RULES).write_text("int unknown;\n")
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.snapshot(), before)

    def test_unknown_patch_section_refuses_whole_patch(self):
        self.upstream.write_text(self.original[STATUS_FILE]
                                 + self.original[self.RULES].replace("_patched", "_other"))
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.snapshot(), before)

    def test_later_unrelated_conflict_refuses_all_writes(self):
        other = self.root / "kernel/other.c"
        other.write_text("int actual;\n")
        self.upstream.write_text(self.upstream.read_text()
                                 + make_patch("int expected;\n", "int changed;\n", "kernel/other.c"))
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.snapshot(), before)

    def test_changed_compatibility_asset_is_rejected(self):
        self.compat.write_text(self.compat.read_text() + "# corrupted\n")
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            self.apply()
        self.assertEqual(self.snapshot(), before)


class CompatAssetTest(unittest.TestCase):
    def test_reviewed_patch_asset_checksum(self):
        self.assertEqual(hashlib.sha256(SELINUX_SYNC_PATCH.read_bytes()).hexdigest(),
                         SELINUX_SYNC_PATCH_SHA256)


class SetxattrCompatTest(unittest.TestCase):
    """Exercise the actual 0a032391 source and SUSFS target, without network."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder = Path(self.tmp.name)
        self.root = folder / "ksu"
        self.source = self.root / STATUS_FILE
        self.source.parent.mkdir(parents=True)
        asset = SELINUX_SETXATTR_PATCH.read_text()
        self.assertEqual(hashlib.sha256(asset.encode()).hexdigest(),
                         SELINUX_SETXATTR_PATCH_SHA256)
        # The reviewed asset contains one full-file hunk. Recover both real
        # blobs, including the SUSFS target's missing final newline.
        lines = asset.splitlines(keepends=True)
        start = next(i for i, line in enumerate(lines) if line.startswith("@@ "))
        self.assertEqual(sum(line.startswith("@@ ") for line in lines), 1)
        before, after = [], []
        previous = None
        for line in lines[start + 1:]:
            if line.startswith("\\ No newline"):
                if previous in " -":
                    before[-1] = before[-1].removesuffix("\n")
                if previous in " +":
                    after[-1] = after[-1].removesuffix("\n")
                continue
            self.assertIn(line[0], " +-")
            if line[0] in " -":
                before.append(line[1:])
            if line[0] in " +":
                after.append(line[1:])
            previous = line[0]
        self.before, self.after = "".join(before), "".join(after)
        self.assertEqual(self.blob(self.before), "72cdcb4f21a750d5bdf091878c0ef3c5131b7322")
        self.assertEqual(self.blob(self.after), "a9ed3bb197ade4cb9497f6d725d851dae49e20a2")
        self.source.write_bytes(self.before.encode())
        # The previous compatibility asset already contains the exact current
        # upstream section; only Git's index hash abbreviation differs.
        original = next(section for section in patch_sections(SELINUX_SYNC_PATCH.read_text())
                        if file_section_matches(section, STATUS_FILE))
        self.original = re.sub(
            r"^index ([0-9a-f]{8})[0-9a-f]*\.\.([0-9a-f]{8})[0-9a-f]* ",
            r"index \1..\2 ", original, flags=re.M)
        self.assertEqual(hashlib.sha256(self.original.encode()).hexdigest(),
                         "34df406b24cd89003f9707056216ebe13ab208cf6c2377d038011a96e469ed9d")
        self.upstream = folder / "upstream.patch"
        self.upstream.write_text(self.original)
        self.vendored = folder / "missing.patch"

    @staticmethod
    def blob(text):
        data = text.encode()
        return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()

    def apply(self, **kwargs):
        return apply_enable(self.root, self.upstream, self.vendored, **kwargs)

    def test_real_source_postimage_and_silent_repeat(self):
        reports = []
        self.assertTrue(self.apply(report=reports.append))
        self.assertEqual(self.source.read_bytes(), self.after.encode())
        self.assertIn("0a032391", reports[0])
        self.assertEqual(self.upstream.read_text(), self.original)
        mtime = self.source.stat().st_mtime_ns
        self.assertFalse(self.apply(report=reports.append))
        self.assertEqual(len(reports), 1)
        self.assertEqual(self.source.stat().st_mtime_ns, mtime)
        self.assertFalse(list(self.root.rglob("*.rej")))
        self.assertFalse(list(self.root.rglob("*.orig")))

    def test_fixed_upstream_wins_without_any_adapter(self):
        updated = self.after + "\n/* later upstream fix */\n"
        self.upstream.write_text(make_patch(self.before, updated))
        with mock.patch("apply_susfs_ksu_enable.adapt_selinux_setxattr",
                        side_effect=AssertionError("compatibility invoked")):
            self.assertFalse(self.apply())
        self.assertEqual(self.source.read_text(), updated)

    def test_unknown_source_refuses_all_writes(self):
        data = self.before + "/* unknown change */\n"
        self.source.write_text(data)
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_text(), data)

    def test_unknown_upstream_section_refuses_all_writes(self):
        self.upstream.write_text(self.original.replace(
            "+bool ksu_selinux_hide_enabled", "+bool unknown_upstream_change"))
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_text(), self.before)

    def test_unrelated_file_conflict_refuses_all_writes(self):
        other = self.root / "kernel/other.c"
        other.write_text("int actual;\n")
        self.upstream.write_text(self.original + make_patch(
            "int expected;\n", "int changed;\n", "kernel/other.c"))
        with self.assertRaisesRegex(RuntimeError, "checkout unchanged"):
            self.apply()
        self.assertEqual(self.source.read_text(), self.before)
        self.assertEqual(other.read_text(), "int actual;\n")

    def test_changed_asset_is_rejected_before_writing(self):
        with mock.patch("apply_susfs_ksu_enable.SELINUX_SETXATTR_PATCH_SHA256", "invalid"):
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                self.apply()
        self.assertEqual(self.source.read_text(), self.before)



if __name__ == "__main__":
    unittest.main()
