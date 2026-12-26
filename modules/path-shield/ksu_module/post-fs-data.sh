#!/system/bin/sh
# post-fs-data.sh
# 防变砖设计：不在早期启动阶段加载 LKM，仅确保配置目录与日志路径可用。
# 实际 insmod 延迟到 service.sh 等待 sys.boot_completed=1 后执行。

MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"

[ -x "$BB" ] || exit 0
"$BB" mkdir -p "$MODDIR/logs"
exit 0
