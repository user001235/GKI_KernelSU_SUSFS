#!/system/bin/sh
# POSIX CPU Clock Shield v1.2.2 - KernelSU uninstall cleanup
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PIDFILE="$MODDIR/logs/watcher.pid"

. "$MODDIR/watcher_lib.sh" && stop_watcher

if "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
    rmmod cpuclock_shield 2>/dev/null || true
fi
