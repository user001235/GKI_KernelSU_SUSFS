#!/system/bin/sh
# KernelSU service.sh (v1.6.0): 等待 PMS 就绪后实时同步系统应用位图并启动 inotifyd 监听
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/config.conf"
CTL="/proc/kgsl_shadow_iso/ctl"
PIDFILE="$MODDIR/logs/watcher.pid"
LOGFILE="$MODDIR/logs/boot.log"

log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 120 ]; do
    "$BB" sleep 1
    i=$((i + 1))
done
"$BB" sleep 3

if [ ! -w "$CTL" ]; then
    log "service.sh: $CTL unavailable (module not loaded?)"
    exit 0
fi

ENABLED=1
MODE="all_untrusted"
EXEMPT_SYSTEM_APPS=1
[ -f "$CONF" ] && . "$CONF"

if sh "$MODDIR/sync_exempt.sh" live; then
    "$BB" printf 'enable %s\n' "$ENABLED" > "$CTL" 2>/dev/null || true
    log "service.sh: live sync applied, enable=$ENABLED"
else
    "$BB" printf 'enable 0\n' > "$CTL" 2>/dev/null || true
    log "service.sh: ERROR live sync failed, keeping enable=0"
    exit 0
fi

# 启动事件驱动 inotifyd 监听 /data/system:wy（仅响应 packages.list 变更）
if [ -r "$PIDFILE" ]; then
    OLD_PID=$("$BB" cat "$PIDFILE" 2>/dev/null)
    [ -n "$OLD_PID" ] && "$BB" kill "$OLD_PID" 2>/dev/null || true
fi
"$BB" inotifyd "$MODDIR/watcher_cb.sh" /data/system:wy >/dev/null 2>&1 &
echo "$!" > "$PIDFILE"
log "service.sh: started inotifyd watcher on /data/system (pid=$!)"
