#!/system/bin/sh
# A new event during the live query requests one more pass.
[ "$3" = packages.list ] || exit 0
MODDIR=${0%/*}
BB=${BB:-/data/adb/ksu/bin/busybox}
PENDING="$MODDIR/logs/.refresh-pending"
: > "$PENDING" || exit 1
(
    exec 9>"$MODDIR/logs/.refresh-flock" || exit 1
    use_flock=0
    if "$BB" flock --help 2>&1 | "$BB" grep -q 'Usage: flock'; then
        use_flock=1
    fi
    while [ -f "$PENDING" ]; do
        if [ "$use_flock" = 1 ]; then
            "$BB" flock -n 9 || exit 0
        fi
        if [ -f "$PENDING" ]; then
            "$BB" sleep 2
            "$BB" rm -f "$PENDING" || exit 1
            sh "$MODDIR/sync_exempt.sh" live 9>&- || {
                "$BB" sleep 3
                sh "$MODDIR/sync_exempt.sh" live 9>&- || exit 1
            }
        fi
        [ "$use_flock" = 0 ] || "$BB" flock -u 9 || exit 1
    done
) </dev/null >/dev/null 2>&1 &
exit 0
