#!/system/bin/sh
# Coalesce package events. A dedicated worker (its own PID) owns the retry lock.
MODDIR=${0%/*}
BB=${BB:-/data/adb/ksu/bin/busybox}
ACTIVE="$MODDIR/logs/.watcher-active"
if [ "$1" = "--worker" ]; then
    generation="$2"
else
    [ "$3" = packages.list ] || exit 0
    generation=$("$BB" cat "$ACTIVE" 2>/dev/null) || exit 0
fi
case "$generation" in ''|*[!a-zA-Z0-9._-]*) exit 0 ;; esac
PENDING="$MODDIR/logs/.refresh-pending.$generation"
running() {
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] &&
    [ "$("$BB" cat "$ACTIVE" 2>/dev/null)" = "$generation" ]
}
running || exit 0
if [ "$1" != "--worker" ]; then
    : > "$PENDING" || exit 1
    BB="$BB" sh "$0" --worker "$generation" </dev/null >/dev/null 2>&1 &
    exit 0
fi

# Generation-specific locks let a restarted supervisor refresh even if the
# previous generation is still finishing a slow package query. The separate
# sync_exempt transaction lock serializes writes to the kernel policy.
lockdir="$MODDIR/logs/.refresh-lock.$generation"
use_flock=0
held=0
unlock() {
    [ "$held" -eq 1 ] || return 0
    held=0
    if [ "$use_flock" -eq 1 ]; then
        "$BB" flock -u 9 || true
    else
        "$BB" rm -rf "$lockdir" 2>/dev/null || true
    fi
}
trap 'unlock' EXIT
trap 'unlock; exit 0' INT TERM HUP
# Select by installed applets. Contention must never select a different lock.
applets=$("$BB" --list 2>/dev/null) || exit 1
[ -n "$applets" ] || exit 1
flock_rc=0
printf '%s\n' "$applets" | "$BB" grep -Fxq flock || flock_rc=$?
[ "$flock_rc" -le 1 ] || exit 1
if [ "$flock_rc" -eq 0 ]; then
    use_flock=1
    exec 9>"$MODDIR/logs/.refresh-flock.$generation" || exit 1
    "$BB" flock -n 9 || exit 0
else
    # Legacy BusyBox fallback. Only one worker retries indefinitely.
    if ! "$BB" mkdir "$lockdir" 2>/dev/null; then
        old=$("$BB" cat "$lockdir/pid" 2>/dev/null) || exit 0
        case "$old" in ''|*[!0-9]*) exit 0 ;; esac
        kill -0 "$old" 2>/dev/null && exit 0
        "$BB" rm -rf "$lockdir" 2>/dev/null || exit 0
        "$BB" mkdir "$lockdir" 2>/dev/null || exit 0
    fi
    echo "$$" > "$lockdir/pid" || { "$BB" rm -rf "$lockdir"; exit 1; }
fi
held=1
delay=3
while running && [ -f "$PENDING" ]; do
    "$BB" sleep 2
    running || exit 0
    "$BB" rm -f "$PENDING" || exit 1
    rc=0
    KGSL_REFRESH_GENERATION="$generation" sh "$MODDIR/sync_exempt.sh" live 9>&- || rc=$?
    if [ "$rc" -eq 0 ]; then
        delay=3
    elif [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then
        # Permanent configuration/reboot-required error: wait for next event
        # or Action; a time-based retry cannot change the configuration.
        break
    else
        running || exit 0
        : > "$PENDING" || exit 1
        "$BB" sleep "$delay"
        delay=$((delay * 2))
        [ "$delay" -le 60 ] || delay=60
    fi
done
# Close the release-versus-notification race. A callback arriving after
# release can acquire the lock itself; if it arrived earlier we retry.
unlock
if running && [ -f "$PENDING" ]; then
    exec sh "$0" --worker "$generation"
fi
exit 0
