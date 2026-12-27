#!/system/bin/sh
# A PID file can survive a reboot. Only signal this module's own watcher.
stop_watcher() {
    "$BB" rm -f "$MODDIR/logs/.watcher-active" "$MODDIR/logs/.refresh-pending"
    [ -r "$PIDFILE" ] || return 0
    old=$("$BB" cat "$PIDFILE" 2>/dev/null)
    "$BB" rm -f "$PIDFILE"
    case "$old" in ''|*[!0-9]*) return 0 ;; esac
    [ "$old" -gt 1 ] || return 0
    [ -r "/proc/$old/cmdline" ] || return 0
    args=$("$BB" tr '\000' '\n' < "/proc/$old/cmdline") || return 0
    printf '%s\n' "$args" | "$BB" grep -Fxq "$MODDIR/watcher_cb.sh" || return 0
    printf '%s\n' "$args" | "$BB" grep -Eq '^(inotifyd|.*/inotifyd)$' || return 0
    "$BB" kill "$old" 2>/dev/null || true
}
start_watcher() {
    stop_watcher
    "$BB" mkdir -p "$MODDIR/logs" || return 1
    # Each start has a unique generation; previous retry loops must exit.
    WATCHER_GENERATION_SEQ=$((${WATCHER_GENERATION_SEQ:-0} + 1))
    printf '%s.%s.%s\n' "$$" "$("$BB" date +%s)" "$WATCHER_GENERATION_SEQ" > "$MODDIR/logs/.watcher-active" || return 1
    "$BB" chmod 0755 "$MODDIR/watcher_cb.sh" || return 1
    "$BB" inotifyd "$MODDIR/watcher_cb.sh" /data/system:wy >/dev/null 2>&1 &
    child=$!
    echo "$child" > "$PIDFILE" || return 1
    "$BB" sleep 1
    if ! kill -0 "$child" 2>/dev/null; then
        stop_watcher
        return 1
    fi
}

# Allow PMS to recover from temporary startup/query failures.
retry_live_sync() {
    local attempt=1 delay=2 rc=0
    while true; do
        rc=0
        sh "$MODDIR/sync_exempt.sh" live || rc=$?
        [ "$rc" -eq 0 ] && return 0
        [ "$rc" -eq 2 ] && return 2
        [ "$attempt" -lt 4 ] || return 1
        "$BB" sleep "$delay"
        attempt=$((attempt + 1))
        delay=$((delay * 2))
    done
}
