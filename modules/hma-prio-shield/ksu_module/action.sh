#!/system/bin/sh
# Action 仅按对应请求的回执报告结果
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

INSTALLED="$("$BB" sed -n 's/^version=//p' "$MODDIR/module.prop")"
RUNNING="$("$BB" cat /sys/module/hma_prio_shield/version 2>/dev/null)"
echo "安装包 ${INSTALLED:-未知}  运行 KO ${RUNNING:-未知}"
if [ -n "$RUNNING" ] && [ "${INSTALLED#v}" != "${RUNNING#v}" ]; then
    echo "版本不同，更新 KO 后需要完整重启"
fi
PID="$("$BB" cat "$PIDFILE" 2>/dev/null)"
if ! is_sync_pid "$PID"; then
    "$BB" setsid "$SYNC_BIN" --config "$CONF" --daemon </dev/null >>"$LOG" 2>&1 &
fi
"$SYNC_BIN" refresh
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "刷新命令返回码 $rc"
fi
echo "当前内核状态"
"$SYNC_BIN" status || {
    echo "状态查询失败或回执不完整，请查看上方输出和 sync.log"
    exit 1
}
exit "$rc"
