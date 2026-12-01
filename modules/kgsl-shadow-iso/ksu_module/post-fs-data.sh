#!/system/bin/sh
# KernelSU post-fs-data.sh: 早期加载 kgsl_shadow_iso.ko

MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
KO="$MODDIR/kgsl_shadow_iso.ko"
CONF="$MODDIR/config.conf"
LOGDIR="$MODDIR/logs"
LOGFILE="$LOGDIR/boot.log"

"$BB" mkdir -p "$LOGDIR"
log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

: > "$LOGFILE"
log "post-fs-data start (v1.4.0)"

ENABLED=1
MODE="all_untrusted"
MIN_UID=10000
SYNC_OWN_CTX=1
SYNC_INTERVAL_MS=4
SHADOW_PGOFF="0xeffff"
SHADOW_SIZE=32768

[ -f "$CONF" ] && . "$CONF"

case "$MODE" in
    whitelist) MODE_NUM=1 ;;
    blacklist) MODE_NUM=2 ;;
    *)         MODE_NUM=0 ;;
esac

if [ ! -f "$KO" ]; then
    log "ERROR: $KO not found"
    exit 0
fi

if "$BB" grep -q '^kgsl_shadow_iso ' /proc/modules 2>/dev/null; then
    log "kgsl_shadow_iso already loaded"
    exit 0
fi

OUT="$(insmod "$KO" \
    enabled="$ENABLED" \
    mode="$MODE_NUM" \
    min_uid="$MIN_UID" \
    sync_own_ctx="$SYNC_OWN_CTX" \
    sync_interval_ms="$SYNC_INTERVAL_MS" \
    shadow_pgoff="$SHADOW_PGOFF" \
    shadow_size="$SHADOW_SIZE" 2>&1)"
RC=$?

if [ "$RC" -eq 0 ]; then
    log "insmod OK (enabled=$ENABLED mode=$MODE min_uid=$MIN_UID sync_own_ctx=$SYNC_OWN_CTX interval=${SYNC_INTERVAL_MS}ms pgoff=$SHADOW_PGOFF size=$SHADOW_SIZE)"
else
    log "insmod FAILED (rc=$RC): $OUT"
fi
