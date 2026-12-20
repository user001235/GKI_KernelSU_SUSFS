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
    printf '%s\n' "$ENABLED" > "$PARAM_DIR/enabled" 2>/dev/null || exit 1
else
    log_i "ERROR: live sync failed; keeping enabled=0 for safety"
    printf '0\n' > "$PARAM_DIR/enabled" 2>/dev/null || exit 1
    exit 0
fi

. "$MODDIR/watcher_lib.sh" || exit 1
[ "$EXEMPT_SYSTEM_APPS" = 1 ] || [ -n "$EXEMPT_PKGS" ] || { stop_watcher; exit 0; }
start_watcher || { log_i "ERROR: watcher startup failed"; exit 1; }
log_i "inotifyd active (pid=$child)"
exit 0
