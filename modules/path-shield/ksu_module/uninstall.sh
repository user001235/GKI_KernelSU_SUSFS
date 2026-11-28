#!/system/bin/sh
# uninstall.sh - 卸载模块前安全 rmmod，防止残留内核探针

BB="/data/adb/ksu/bin/busybox"

if "$BB" grep -q '^path_shield ' /proc/modules 2>/dev/null; then
    "$BB" rmmod path_shield 2>/dev/null
fi
exit 0
