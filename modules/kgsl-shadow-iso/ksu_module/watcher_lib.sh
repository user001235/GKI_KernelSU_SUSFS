#!/system/bin/sh
# Validate stale PID files; stop by generation before signalling.
stop_watcher() {
    "$BB" rm -f "$MODDIR/logs/.watcher-active" "$MODDIR/logs/.refresh-pending" "$MODDIR/logs/.refresh-pending."* "$MODDIR/logs/.refresh-flock."*
    "$BB" rm -rf "$MODDIR/logs/.refresh-lock."* 2>/dev/null || true
    [ -r "$PIDFILE" ] || return 0
    old=$("$BB" cat "$PIDFILE" 2>/dev/null)
    "$BB" rm -f "$PIDFILE"
    case "$old" in ''|*[!0-9]*) return 0 ;; esac
    [ "$old" -gt 1 ] || return 0
    [ -r "/proc/$old/cmdline" ] || return 0
    args=$("$BB" tr '\000' '\n' < "/proc/$old/cmdline") || return 0
    if printf '%s\n' "$args" | "$BB" grep -Fxq "$MODDIR/watcher_daemon.sh"; then
        "$BB" kill "$old" 2>/dev/null || true
    elif printf '%s\n' "$args" | "$BB" grep -Fxq "$MODDIR/watcher_cb.sh" &&
         printf '%s\n' "$args" | "$BB" grep -Eq '^(inotifyd|.*/inotifyd)$'; then
        "$BB" kill "$old" 2>/dev/null || true
    fi
}
start_watcher() {
    stop_watcher
    "$BB" mkdir -p "$MODDIR/logs" || return 1
    WATCHER_GENERATION_SEQ=$((${WATCHER_GENERATION_SEQ:-0} + 1))
    generation="$$.$("$BB" date +%s).$WATCHER_GENERATION_SEQ"
    printf '%s\n' "$generation" > "$MODDIR/logs/.watcher-active" || return 1
    "$BB" chmod 0755 "$MODDIR/watcher_cb.sh" || return 1
    BB="$BB" sh "$MODDIR/watcher_daemon.sh" "$generation" </dev/null >/dev/null 2>&1 &
    child=$!
    echo "$child" > "$PIDFILE" || { "$BB" kill "$child" 2>/dev/null; return 1; }
    "$BB" sleep 1
    if ! kill -0 "$child" 2>/dev/null; then
        stop_watcher
        return 1
    fi
}
