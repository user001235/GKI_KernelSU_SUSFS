#!/system/bin/sh
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PIDFILE="$MODDIR/logs/watcher.pid"
CTL="/proc/kgsl_shadow_iso/ctl"

. "$MODDIR/watcher_lib.sh" && stop_watcher

[ -w "$CTL" ] && "$BB" printf 'enable 0\n' > "$CTL" 2>/dev/null || true
"$BB" rm -rf "$MODDIR/logs"
