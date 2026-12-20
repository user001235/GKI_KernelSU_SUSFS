#!/system/bin/sh
# A PID file can survive a reboot. Only signal this module's own watcher.
stop_watcher() {
    [ -r "$PIDFILE" ] || return 0
    old=$("$BB" cat "$PIDFILE" 2>/dev/null)
    "$BB" rm -f "$PIDFILE"
    case "$old" in ''|*[!0-9]*) return 0 ;; esac
    [ "$old" -gt 1 ] || return 0
    [ -r "/proc/$old/cmdline" ] || return 0
    args=$("$BB" tr '\000' '\n' < "/proc/$old/cmdline") || return 0
    printf '%s\n' "$args" | "$BB" grep -Fxq "$MODDIR/watcher_cb.sh" || return 0
    printf '%s\n' "$args" | "$BB" grep -Fxq inotifyd || return 0
    "$BB" kill "$old" 2>/dev/null || true
}
start_watcher() {
    stop_watcher
    "$BB" chmod 0755 "$MODDIR/watcher_cb.sh" || return 1
    "$BB" inotifyd "$MODDIR/watcher_cb.sh" /data/system:wy >/dev/null 2>&1 &
    child=$!
    echo "$child" > "$PIDFILE" || return 1
    "$BB" sleep 1
    kill -0 "$child" 2>/dev/null
}
