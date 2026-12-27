#!/usr/bin/env python3
"""Exercise the HMA external-module Makefile with Kleaf's make contract."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


MAKEFILE = Path(__file__).resolve().parents[2] / "modules/hma-prio-shield/src/Makefile"
KERNEL_MAKEFILE = """\
.PHONY: modules modules_install clean
modules modules_install clean:
\t@printf '%s\\n' '$@' '$(CURDIR)' '$(M)' '$(O)' '$(ARCH)' '$(LLVM)' '$(LLVM_IAS)' '$(INSTALL_MOD_PATH)' '$(INSTALL_MOD_DIR)' '$(CONFIG_MODULE_SIG)' '$(CONFIG_MODULE_SIG_ALL)' > '$(RECORD)'
"""


class HmaKbuildTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.module = self.root / "module"
        self.kernel = self.root / "gki"
        self.host = self.root / "host"
        self.out = self.root / "out"
        self.staging = self.root / "staging"
        self.record = self.root / "record"
        for directory in (self.module, self.kernel, self.host, self.out, self.staging):
            directory.mkdir()
        shutil.copyfile(MAKEFILE, self.module / "Makefile")
        (self.kernel / "Makefile").write_text(KERNEL_MAKEFILE)
        # A CI-machine kernel must never be touched in the Kleaf case.
        (self.host / "Makefile").write_text("$(error attempted to use host kernel)\n")
        self.env = os.environ.copy()
        for name in ("KERNEL_SRC", "KDIR", "M", "O", "ARCH", "LLVM", "LLVM_IAS",
                     "MAKEFLAGS", "MFLAGS", "CONFIG_MODULE_SIG", "CONFIG_MODULE_SIG_ALL",
                     "INSTALL_MOD_PATH", "INSTALL_MOD_DIR"):
            self.env.pop(name, None)

    def make(self, *args, check=True, env=None):
        return subprocess.run(["make", "--no-print-directory", f"RECORD={self.record}", *args],
                              cwd=self.module, env=self.env if env is None else env,
                              text=True, capture_output=True, check=check)

    def test_kleaf_prefers_target_kernel_and_preserves_args(self):
        env = self.env | {"KERNEL_SRC": str(self.kernel), "KDIR": str(self.host),
                          "M": "../module", "O": str(self.out)}
        for target, kernel_target in (("all", "modules"), ("modules", "modules"),
                                      ("modules_install", "modules_install"), ("clean", "clean")):
            self.make(target, "ARCH=arm64", "LLVM=/toolchain/bin/", "LLVM_IAS=1",
                      f"INSTALL_MOD_PATH={self.staging}", "INSTALL_MOD_DIR=extra",
                      "CONFIG_MODULE_SIG=y", "CONFIG_MODULE_SIG_ALL=y", env=env)
            self.assertEqual(self.record.read_text().splitlines(), [
                kernel_target, str(self.kernel), "../module", str(self.out), "arm64",
                "/toolchain/bin/", "1", str(self.staging), "extra", "y", "y"])

    def test_standalone_uses_explicit_target_and_output(self):
        self.make(f"KDIR={self.kernel}", f"O={self.out}")
        self.assertEqual(self.record.read_text().splitlines()[:7], [
            "modules", str(self.kernel), str(self.module), str(self.out), "arm64", "1", "1"])

    def test_missing_kernel_fails_without_host_fallback(self):
        result = self.make(check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Set KDIR", result.stderr)
        self.assertFalse(self.record.exists())


if __name__ == "__main__":
    unittest.main()
