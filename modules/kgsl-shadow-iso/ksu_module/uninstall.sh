#!/system/bin/sh
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PIDFILE="$MODDIR/logs/watcher.pid"
CTL="/proc/kgsl_shadow_iso/ctl"

if [ -r "$PIDFILE" ]; then
    OLD_PID=$("$BB" cat "$PIDFILE" 2>/dev/null)
    [ -n "$OLD_PID" ] && "$BB" kill "$OLD_PID" 2>/dev/null || true
    "$BB" rm -f "$PIDFILE"
fi

[ -w "$CTL" ] && "$BB" printf 'enable 0\n' > "$CTL" 2>/dev/null || true
"$BB" rm -rf "$MODDIR/logs"
