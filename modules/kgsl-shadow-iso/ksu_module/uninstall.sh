#!/system/bin/sh
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
"$BB" rm -rf "$MODDIR/logs"
