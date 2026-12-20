#!/system/bin/sh
# KernelSU Manager Action button (v1.7.2): 热刷新系统应用位图与配置并打印运行状态
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
STATUS="${STATUS:-/proc/kgsl_shadow_iso/status}"
CTL="${CTL:-/proc/kgsl_shadow_iso/ctl}"
CONF="$MODDIR/config.conf"

echo "=== KGSL Shadow Page Isolation (v1.7.2) ==="
if [ ! -r "$STATUS" ]; then
    echo "Status: NOT LOADED"
    [ -f "$MODDIR/logs/boot.log" ] && "$BB" cat "$MODDIR/logs/boot.log"
    exit 1
fi

ENABLED=1
[ -f "$CONF" ] && . "$CONF"

if sh "$MODDIR/sync_exempt.sh" live; then
    "$BB" printf 'enable %s\n' "$ENABLED" > "$CTL" 2>/dev/null || exit 1
    echo "[+] 已热刷新配置与系统应用放行位图"
    if [ "$ENABLED" = 1 ] && "$BB" grep -q '^isolation_ready: 0' "$STATUS"; then
        echo "[!] 已设置配置，但隔离当前未就绪；请检查探针及 memstore_changed 状态"
        "$BB" cat "$STATUS"
        exit 1
    fi
else
    echo "[!] 同步失败，已保持停用 (enable 0) 以防误伤系统应用"
    "$BB" printf 'enable 0\n' > "$CTL" 2>/dev/null || exit 1
    exit 1
fi
"$BB" cat "$STATUS"
