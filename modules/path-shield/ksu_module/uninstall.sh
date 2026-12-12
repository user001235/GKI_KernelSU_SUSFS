#!/system/bin/sh
# uninstall.sh (v3.4.2) - 停止 inotifyd 监听、停用拦截并安全卸载模块
MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"
PROC="/proc/path_shield"
PIDFILE="$MODDIR/logs/watcher.pid"

if [ -r "$PIDFILE" ]; then
    OLD_PID=$("$BB" cat "$PIDFILE" 2>/dev/null)
    [ -n "$OLD_PID" ] && "$BB" kill "$OLD_PID" 2>/dev/null || true
    "$BB" rm -f "$PIDFILE"
fi

[ -w "$PROC" ] && echo "enable 0" > "$PROC" 2>/dev/null

if "$BB" grep -q '^path_shield ' /proc/modules 2>/dev/null; then
    TRY=1
    while [ "$TRY" -le 3 ]; do
        RM_OUT=$("$BB" rmmod path_shield 2>&1)
        if [ $? -eq 0 ]; then
            echo "[+] path_shield 已安全卸载"
            exit 0
        fi
        "$BB" sleep 1
        TRY=$((TRY + 1))
    done
    echo "[!] rmmod path_shield 失败（已先通过 enable 0 停用，重启后将彻底移除）: $RM_OUT" >&2
fi
exit 0
