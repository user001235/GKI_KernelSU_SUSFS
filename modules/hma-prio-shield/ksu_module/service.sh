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
    case "$1" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    [ "/proc/$1/exe" -ef "$MODDIR/bin/hma_prio_sync" ] || return 1
    "$BB" tr '\000' '\n' < "/proc/$1/cmdline" 2>/dev/null | "$BB" grep -qx -- '--daemon'
}

# Version gate only. The kernel loader checks the module ABI.
[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
[ -x "$BB" ] || { echo "KernelSU BusyBox missing" >> "$LOG"; exit 1; }
KVER="$($BB uname -r)"
case "$KVER" in
    6.6.*) ;;
    *)
        echo "[hma_prio_shield] 不支持的内核版本: $KVER（需要 6.6.*）" > "$LOG"
        exit 0
        ;;
esac

if [ ! -s "$KO" ] || [ ! -s "$SYNC_BIN" ] || [ ! -x "$SYNC_BIN" ]; then
    echo "缺少 KO 或可执行的同步程序，停止加载" >> "$LOG"
    exit 1
fi
if [ -f "$PIDFILE" ] && is_sync_pid "$("$BB" cat "$PIDFILE")"; then
    echo "同步进程已运行，跳过重复启动" >> "$LOG"
    exit 0
fi
if ! "$BB" lsmod | "$BB" grep -q '^hma_prio_shield '; then
    "$BB" insmod "$KO" >> "$LOG" 2>&1 || {
        echo "[hma_prio_shield] insmod 失败" >> "$LOG"
        exit 1
    }
fi

# 仅等待本次开机完成。超时不改变模块启用状态。
i=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    if [ "$i" -ge 300 ]; then
        echo "等待开机完成超时，本次不启动同步进程" >> "$LOG"
        exit 1
    fi
    "$BB" sleep 1
    i=$((i + 1))
done
[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0

ISOLATED_UNION=1
[ -f "$CONF" ] && . "$CONF"

# 启动基于 inotify 事件驱动的 HMA 规则同步守护进程
EXTRA_FLAG=""
[ "$ISOLATED_UNION" = "1" ] && EXTRA_FLAG="--isolated-union"
HMA_ISOLATED_UNION="$ISOLATED_UNION" $BB setsid "$SYNC_BIN" $EXTRA_FLAG --daemon </dev/null >>"$LOG" 2>&1 &
echo "$!" > "$PIDFILE"
