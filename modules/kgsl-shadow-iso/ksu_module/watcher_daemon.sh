#!/system/bin/sh
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
generation="$1"
ACTIVE="$MODDIR/logs/.watcher-active"
LOGFILE="$MODDIR/logs/boot.log"
child=
sleep_pid=
running() {
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] &&
        [ -n "$generation" ] && [ "$("$BB" cat "$ACTIVE" 2>/dev/null)" = "$generation" ]
}
onstop() {
    [ -z "$sleep_pid" ] || { "$BB" kill "$sleep_pid" 2>/dev/null || true; wait "$sleep_pid" 2>/dev/null; }
    [ -z "$child" ] || { "$BB" kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null; }
    exit 0
}
trap 'onstop' INT TERM HUP
delay=2
while running; do
    started=$("$BB" date +%s)
    "$BB" inotifyd "$MODDIR/watcher_cb.sh" /data/system:wy >/dev/null 2>&1 &
    child=$!
    # Refresh after the watch is installed. Cover changes during startup and
    # the restart gap, even when no new package event arrives.
    "$BB" sleep 1
    if running && kill -0 "$child" 2>/dev/null; then
        BB="$BB" sh "$MODDIR/watcher_cb.sh" y /data/system packages.list
        wait "$child"
        child=
    else
        running || onstop
        wait "$child" 2>/dev/null
        child=
    fi
    running || onstop
    now=$("$BB" date +%s)
    [ "$((now - started))" -lt 60 ] || delay=2
    "$BB" printf '[%s] inotifyd exited; restarting in %ss\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$delay" >> "$LOGFILE"
    "$BB" sleep "$delay" &
    sleep_pid=$!
    wait "$sleep_pid" 2>/dev/null
    sleep_pid=
    delay=$((delay * 2))
    [ "$delay" -le 60 ] || delay=60
done
onstop
