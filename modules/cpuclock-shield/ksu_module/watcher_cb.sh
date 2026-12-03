#!/system/bin/sh
# watcher_cb.sh - inotifyd 回调：仅在 /data/system/packages.list 变更时触发系统应用位图热刷新
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
LOCKDIR="$MODDIR/logs/.sync.lock"

# 参数: $1=事件, $2=目录, $3=文件名
[ "$3" = "packages.list" ] || exit 0

# 防抖互斥：2 秒内多次写包列表只同步一次
"$BB" mkdir "$LOCKDIR" 2>/dev/null || exit 0
(
    "$BB" sleep 2
    sh "$MODDIR/sync_exempt.sh" live
    "$BB" rmdir "$LOCKDIR" 2>/dev/null || true
) &
exit 0
