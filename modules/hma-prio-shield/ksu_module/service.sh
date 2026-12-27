#!/system/bin/sh
# HMA 优先级 UID 内核护盾启动脚本（纯 KernelSU 路径）
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
KO="$MODDIR/hma_prio_shield.ko"
SYNC_BIN="$MODDIR/bin/hma_prio_sync"
CONF="$MODDIR/config.conf"
LOG="$MODDIR/sync.log"
# PID 文件放在 /dev（tmpfs），重启自动清空，绝不跨重启残留
PIDFILE="/dev/.hma_prio_sync.pid"

is_sync_pid() {
    [ -n "$1" ] && [ -r "/proc/$1/cmdline" ] && \
        $BB tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | $BB grep -q 'hma_prio_sync'
}

# 仅校验 6.6.* 内核版本，兼容 6.6.x 无签名 .ko 跨小版本复用
KVER="$($BB uname -r)"
case "$KVER" in
    6.6.*) ;;
    *)
        echo "[hma_prio_shield] 不支持的内核版本: $KVER（需要 6.6.*）" > "$LOG"
        exit 0
        ;;
esac

# 加载无签名内核模块（若尚未加载）
if [ -f "$KO" ] && ! $BB lsmod | $BB grep -q '^hma_prio_shield '; then
    $BB insmod "$KO" >> "$LOG" 2>&1 || {
        echo "[hma_prio_shield] insmod 失败" >> "$LOG"
        exit 1
    }
fi

# 等待系统启动完成（HMA-OSS 在 system_server 就绪后发布 uid_scope/active）
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 60 ]; do
    $BB sleep 1
    i=$((i + 1))
done

ISOLATED_UNION=0
[ -f "$CONF" ] && . "$CONF"

# 启动基于 inotify 事件驱动的 HMA 规则同步守护进程
if [ -f "$SYNC_BIN" ]; then
    [ -x "$SYNC_BIN" ] || $BB chmod 755 "$SYNC_BIN" 2>/dev/null
fi
if [ -x "$SYNC_BIN" ]; then
    if [ -f "$PIDFILE" ]; then
        OLD_PID="$($BB cat "$PIDFILE" 2>/dev/null)"
        if is_sync_pid "$OLD_PID"; then
            $BB kill "$OLD_PID" 2>/dev/null
        fi
        $BB rm -f "$PIDFILE"
    fi
    EXTRA_FLAG=""
    [ "$ISOLATED_UNION" = "1" ] && EXTRA_FLAG="--isolated-union"
    $BB setsid "$SYNC_BIN" $EXTRA_FLAG --daemon </dev/null >>"$LOG" 2>&1 &
    echo "$!" > "$PIDFILE"
fi
