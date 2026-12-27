#!/system/bin/sh
# KernelSU Manager Action button (v1.7.8): 热刷新系统应用位图与配置并打印运行状态
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
STATUS="${STATUS:-/proc/kgsl_shadow_iso/status}"
CTL="${CTL:-/proc/kgsl_shadow_iso/ctl}"
CONF="$MODDIR/config.conf"

echo "=== KGSL Shadow Page Isolation (v1.7.8) ==="
if [ ! -r "$STATUS" ]; then
    echo "Status: NOT LOADED"
    [ -f "$MODDIR/logs/boot.log" ] && "$BB" cat "$MODDIR/logs/boot.log"
    exit 1
fi

ENABLED=1
[ -f "$CONF" ] && . "$CONF"

SYNC_RC=0
sh "$MODDIR/sync_exempt.sh" live || SYNC_RC=$?
if [ "$SYNC_RC" -eq 0 ]; then
    echo "[+] 配置与系统应用放行位图已原子更新；已有 KGSL 映射的应用重启后应用新策略"
elif [ "$SYNC_RC" -eq 3 ]; then
    echo "[!] 策略已提交并读回一致，但 isolation_ready=0；请检查探针或 memstore_changed（物理页发生变化时请重启手机）"
    "$BB" cat "$STATUS"
    exit 1
else
    echo "[!] 同步失败或读回校验异常（rc=$SYNC_RC），请查看当前内核状态和 boot.log。变更 SYNC_OWN_CTX 或影子页几何需重启。"
    "$BB" cat "$STATUS"
    exit 1
fi
if "$BB" awk '/^nmissed_[^:]+:[[:space:]]*[1-9]/ {found=1} END {exit !found}' "$STATUS"; then
    echo "[!] 警告：检测到非零 kretprobe nmissed，建议检查下方计数"
fi
"$BB" cat "$STATUS"
