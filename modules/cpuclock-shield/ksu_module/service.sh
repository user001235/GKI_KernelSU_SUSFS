#!/system/bin/sh
# service.sh - 等待 PMS 就绪后拉取完整系统应用列表（含 /data/app 更新）并启动 inotifyd 事件监听
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/config.conf"
PARAM_DIR="/sys/module/cpuclock_shield/parameters"
PIDFILE="$MODDIR/logs/watcher.pid"
LOG_TAG="cpuclock_shield"

log_i() {
    log -t "$LOG_TAG" "$1" 2>/dev/null || true
}

WAIT_SEC=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    "$BB" sleep 1
    WAIT_SEC=$((WAIT_SEC + 1))
    [ "$WAIT_SEC" -ge 120 ] && exit 0
done
"$BB" sleep 3

[ -d "$PARAM_DIR" ] || exit 0

ENABLED=1
EXEMPT_SYSTEM_APPS=1
[ -f "$CONF" ] && . "$CONF"

# 1. 实时查询 cmd package list packages -s -U 并原子同步内核位图
if sh "$MODDIR/sync_exempt.sh" live; then
    printf '%s\n' "$ENABLED" > "$PARAM_DIR/enabled" 2>/dev/null || true
else
    log_i "ERROR: live sync failed; keeping enabled=0 for safety"
    printf '0\n' > "$PARAM_DIR/enabled" 2>/dev/null || true
    exit 0
fi

# 2. 启动事件驱动 inotifyd 监听 /data/system 目录（仅响应 packages.list 变更，零轮询省电）
if [ "$EXEMPT_SYSTEM_APPS" = "1" ]; then
    if [ -r "$PIDFILE" ]; then
        OLD_PID=$("$BB" cat "$PIDFILE" 2>/dev/null)
        [ -n "$OLD_PID" ] && "$BB" kill "$OLD_PID" 2>/dev/null || true
    fi
    "$BB" inotifyd "$MODDIR/watcher_cb.sh" /data/system:wy >/dev/null 2>&1 &
    echo "$!" > "$PIDFILE"
    log_i "started inotifyd watcher on /data/system (pid=$!)"
fi
exit 0
