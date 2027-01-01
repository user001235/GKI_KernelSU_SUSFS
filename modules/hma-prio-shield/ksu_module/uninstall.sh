#!/system/bin/sh
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PIDFILE="/dev/.hma_prio_sync.pid"

is_sync_pid() {
    case "$1" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    [ "/proc/$1/exe" -ef "$MODDIR/bin/hma_prio_sync" ] || return 1
    "$BB" tr '\000' '\n' < "/proc/$1/cmdline" 2>/dev/null | "$BB" grep -qx -- '--daemon'
}

PID="$("$BB" cat "$PIDFILE" 2>/dev/null)"
if is_sync_pid "$PID"; then
    "$BB" kill "$PID" 2>/dev/null || ! is_sync_pid "$PID" || exit 1
    i=0
    while is_sync_pid "$PID" && [ "$i" -lt 100 ]; do
        "$BB" sleep 0.1
        i=$((i+1))
    done
    if is_sync_pid "$PID"; then
        echo "守护进程未退出，跳过并发清理，完整重启后生效"
        exit 1
    fi
fi
modules=$("$BB" lsmod) || { echo "无法读取模块列表，未执行卸载"; exit 1; }
if printf '%s\n' "$modules" | "$BB" grep -q '^hma_prio_shield '; then
    "$MODDIR/bin/hma_prio_sync" clear || {
        echo "规则清空未确认，未执行模块卸载" >&2
        exit 1
    }
    "$BB" rmmod hma_prio_shield || {
        echo "内核模块卸载失败。规则已清空，模块仍可能驻留，请保留上方错误信息。"
        echo "如模块被引用，请在停用该模块后正常重启，勿强制卸载。"
        exit 1
    }
    echo "规则已清空，内核模块已卸载"
fi
