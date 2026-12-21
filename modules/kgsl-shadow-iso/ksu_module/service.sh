#!/system/bin/sh
# KernelSU service.sh (v1.7.4): 尽早启动监听，PMS 暂未就绪时由工作器重试
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/config.conf"
CTL="/proc/kgsl_shadow_iso/ctl"
PIDFILE="$MODDIR/logs/watcher.pid"
LOGFILE="$MODDIR/logs/boot.log"

log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

# post-fs-data loads the KO and may already have installed a valid cache.
# Start the supervisor at late-start rather than delaying until boot_completed.
# Only a successful, validated PMS query can publish a replacement policy.
if [ ! -w "$CTL" ]; then
    log "service.sh: $CTL unavailable (module not loaded?)"
    exit 0
fi

if ! "$BB" grep -q '^version: 1\.7\.4$' /proc/kgsl_shadow_iso/status 2>/dev/null; then
    log "service.sh: reboot required to load KGSL v1.7.4"
    exit 0
fi

. "$MODDIR/watcher_lib.sh" || exit 1
# Supervisor restarts a failed inotifyd and schedules a live refresh after
# each restart. No package event is required for the initial sync/retry.
i=0
while ! start_watcher; do
    i=$((i + 1))
    [ "$i" -lt 4 ] || { log "ERROR: watcher supervisor startup failed"; exit 1; }
    "$BB" sleep "$((i * 2))"
done
log "inotifyd supervisor active (pid=$child); initial live refresh queued"
exit 0
