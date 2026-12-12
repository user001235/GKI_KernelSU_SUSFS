#!/system/bin/sh
# POSIX CPU Clock Shield v1.1.0 - KernelSU uninstall cleanup
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PIDFILE="$MODDIR/logs/watcher.pid"

if [ -r "$PIDFILE" ]; then
    OLD_PID=$("$BB" cat "$PIDFILE" 2>/dev/null)
    [ -n "$OLD_PID" ] && "$BB" kill "$OLD_PID" 2>/dev/null || true
    "$BB" rm -f "$PIDFILE"
fi

if "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
    rmmod cpuclock_shield 2>/dev/null || true
fi
