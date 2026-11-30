#!/system/bin/sh
# KernelSU Manager Action button: reload config.conf & print live isolation status.

MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
STATUS="/proc/kgsl_shadow_iso/status"

echo "=== KGSL Shadow Page Isolation ==="
if [ ! -r "$STATUS" ]; then
    echo "Status: NOT LOADED"
    [ -f "$MODDIR/logs/boot.log" ] && "$BB" cat "$MODDIR/logs/boot.log"
    exit 1
fi

"$BB" sh "$MODDIR/service.sh"
"$BB" cat "$STATUS"
