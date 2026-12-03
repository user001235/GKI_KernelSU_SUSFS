#!/system/bin/sh
# watcher_cb.sh - inotifyd 回调：仅在 /data/system/packages.list 变更时热刷新 path_shield 位图
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
LOCKDIR="$MODDIR/logs/.sync.lock"

[ "$3" = "packages.list" ] || exit 0
"$BB" mkdir "$LOCKDIR" 2>/dev/null || exit 0
(
    "$BB" sleep 2
    sh "$MODDIR/sync_exempt.sh"
    "$BB" rmdir "$LOCKDIR" 2>/dev/null || true
) &
exit 0
