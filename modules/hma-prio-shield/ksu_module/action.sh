#!/system/bin/sh
# KernelSU Action：守护进程存活时发 SIGHUP 立即同步；若已退出则完全脱离终端重新拉起守护进程
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
SYNC_BIN="$MODDIR/bin/hma_prio_sync"
CONF="$MODDIR/config.conf"
LOG="$MODDIR/sync.log"
PIDFILE="/dev/.hma_prio_sync.pid"

is_sync_pid() {
    case "$1" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    [ "/proc/$1/exe" -ef "$MODDIR/bin/hma_prio_sync" ] || return 1
    "$BB" tr '\000' '\n' < "/proc/$1/cmdline" 2>/dev/null | "$BB" grep -qx -- '--daemon'
}

if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
    echo "模块已禁用或待移除，停止操作"
    exit 1
fi

if [ ! -f "$SYNC_BIN" ]; then
    echo "错误：未找到同步程序 $SYNC_BIN"
    exit 1
fi
[ -x "$SYNC_BIN" ] || $BB chmod 755 "$SYNC_BIN" 2>/dev/null
if [ ! -x "$SYNC_BIN" ]; then
    echo "错误：同步程序无执行权限 $SYNC_BIN"
    exit 1
fi

ISOLATED_UNION=1
[ -f "$CONF" ] && . "$CONF"
EXTRA_FLAG=""
[ "$ISOLATED_UNION" = "1" ] && EXTRA_FLAG="--isolated-union"

if [ -f "$PIDFILE" ]; then
    PID="$($BB cat "$PIDFILE" 2>/dev/null)"
else
    PID=""
fi

if is_sync_pid "$PID"; then
    if ! $BB kill -HUP "$PID" 2>/dev/null; then
        echo "错误：向同步守护进程($PID)发送 SIGHUP 失败"
        exit 1
    fi
    $BB sleep 1
    if ! is_sync_pid "$PID"; then
        $BB rm -f "$PIDFILE"
        echo "错误：同步守护进程($PID)在触发同步后已退出，请检查 $LOG"
        "$SYNC_BIN" status 2>&1 || true
        exit 1
    fi
else
    $BB rm -f "$PIDFILE"
    HMA_ISOLATED_UNION="$ISOLATED_UNION" $BB setsid "$SYNC_BIN" $EXTRA_FLAG --daemon </dev/null >>"$LOG" 2>&1 &
    NEW_PID="$!"
    echo "$NEW_PID" > "$PIDFILE"
    $BB sleep 1
    if ! is_sync_pid "$NEW_PID"; then
        $BB rm -f "$PIDFILE"
        echo "错误：同步守护进程启动失败，请检查 $LOG"
        "$SYNC_BIN" status 2>&1 || true
        exit 1
    fi
fi

"$SYNC_BIN" status
