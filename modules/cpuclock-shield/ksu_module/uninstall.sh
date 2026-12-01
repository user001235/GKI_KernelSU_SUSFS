#!/system/bin/sh
# POSIX CPU Clock Shield - KernelSU uninstall cleanup
BB="/data/adb/ksu/bin/busybox"

if "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
    rmmod cpuclock_shield 2>/dev/null || true
fi
