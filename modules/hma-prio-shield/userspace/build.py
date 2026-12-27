"""Build the zero-dependency ARM64 hma_prio_sync daemon binary with NDK r27c."""
from pathlib import Path
import os
import subprocess
import sys

root = Path(__file__).resolve().parent.parent


def locate_toolchain() -> Path:
    explicit = os.environ.get("NDK_TOOLCHAIN")
    if explicit:
        return Path(explicit)
    home = os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK_ROOT")
    if not home:
        raise SystemExit("Set ANDROID_NDK_HOME or NDK_TOOLCHAIN to Android NDK r27c")
    host = (
        "windows-x86_64"
        if os.name == "nt"
        else ("darwin-x86_64" if sys.platform == "darwin" else "linux-x86_64")
    )
    return Path(home) / "toolchains/llvm/prebuilt" / host


toolchain = locate_toolchain()
exe = ".exe" if os.name == "nt" else ""
clang = toolchain / f"bin/clang++{exe}"
llvm_strip = toolchain / f"bin/llvm-strip{exe}"

out_dir = root / "ksu_module/bin"
out_dir.mkdir(parents=True, exist_ok=True)
target = out_dir / "hma_prio_sync"

cmd = [
    str(clang),
    "--target=aarch64-linux-android29",
    "--sysroot=" + str(toolchain / "sysroot"),
    "-std=c++17",
    "-O2",
    "-flto",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-fno-exceptions",
    "-fno-rtti",
    "-fdata-sections",
    "-ffunction-sections",
    "-static-libstdc++",
    "-Wl,--gc-sections",
    "-I" + str(root / "src"),
    str(root / "userspace/hma_prio_sync.cpp"),
    "-o",
    str(target),
]
subprocess.run(cmd, check=True)
if llvm_strip.exists():
    subprocess.run([str(llvm_strip), "--strip-all", str(target)], check=True)
print(f"Built {target}: {target.stat().st_size} bytes")
