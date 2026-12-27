#!/system/bin/sh
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PIDFILE="/dev/.hma_prio_sync.pid"

is_sync_pid() {
    [ -n "$1" ] && [ -r "/proc/$1/cmdline" ] && \
        $BB tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | $BB grep -q 'hma_prio_sync'
}

if [ -f "$PIDFILE" ]; then
    PID="$($BB cat "$PIDFILE" 2>/dev/null)"
    if is_sync_pid "$PID"; then
        $BB kill "$PID" 2>/dev/null
    fi
    $BB rm -f "$PIDFILE"
fi
[ -x "$MODDIR/bin/hma_prio_sync" ] && "$MODDIR/bin/hma_prio_sync" clear 2>/dev/null
$BB rmmod hma_prio_shield 2>/dev/null || true
