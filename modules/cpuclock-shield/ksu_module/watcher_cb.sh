#!/system/bin/sh
# Retain a failed refresh until it succeeds, even without another package event.
[ "$3" = packages.list ] || exit 0
MODDIR=${0%/*}
BB=${BB:-/data/adb/ksu/bin/busybox}
PENDING="$MODDIR/logs/.refresh-pending"
ACTIVE="$MODDIR/logs/.watcher-active"
generation=$("$BB" cat "$ACTIVE" 2>/dev/null) || exit 0
[ -n "$generation" ] || exit 0
running() {
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] &&
    [ "$("$BB" cat "$ACTIVE" 2>/dev/null)" = "$generation" ]
}
running || exit 0
: > "$PENDING" || exit 1
(
    exec 9>"$MODDIR/logs/.refresh-flock" || exit 1
    use_flock=0
    # Select by installed applets. Contention must never select a different lock.
    applets=$("$BB" --list 2>/dev/null) || exit 1
    [ -n "$applets" ] || exit 1
    flock_rc=0
    printf '%s\n' "$applets" | "$BB" grep -Fxq flock || flock_rc=$?
    [ "$flock_rc" -le 1 ] || exit 1
    if [ "$flock_rc" -eq 0 ]; then
        use_flock=1
    fi
    delay=3
    failures=0
    while running && [ -f "$PENDING" ]; do
        if [ "$use_flock" = 1 ]; then
            "$BB" flock -n 9 || exit 0
        fi
        if running && [ -f "$PENDING" ]; then
            "$BB" sleep 2
            running || exit 0
            "$BB" rm -f "$PENDING" || exit 1
            rc=0
            sh "$MODDIR/sync_exempt.sh" live 9>&- || rc=$?
            if [ "$rc" -eq 0 ]; then
                delay=3
                failures=0
            elif [ "$rc" -eq 2 ]; then
                # Permanent ABI/version mismatch: only a new package event can retry.
                delay=3
                failures=0
            else
                running || exit 0
                : > "$PENDING" || exit 1
                failures=$((failures + 1))
                # Limit workers on legacy BusyBox builds without flock; leave
                # the pending marker for the next package event.
                [ "$use_flock" = 1 ] || [ "$failures" -lt 5 ] || exit 1
                "$BB" sleep "$delay"
                delay=$((delay * 2))
                [ "$delay" -le 60 ] || delay=60
            fi
        fi
        [ "$use_flock" = 0 ] || "$BB" flock -u 9 || exit 1
    done
) </dev/null >/dev/null 2>&1 &
exit 0
