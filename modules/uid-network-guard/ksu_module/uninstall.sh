#!/system/bin/sh
MODDIR=${0%/*}
/data/adb/ksu/bin/busybox sh "$MODDIR/guard.sh" off >/dev/null 2>&1 || :
settings delete global uid_network_guard_v1 >/dev/null 2>&1 || :
rmmod uid_network_guard >/dev/null 2>&1 || :
rm -rf /data/adb/uid_network_guard
