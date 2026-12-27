#!/system/bin/sh
# KernelSU post-fs-data.sh (v1.7.8): 早期以 enabled=0 加载，仅在缓存同步明确成功后才启用
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
KO="$MODDIR/kgsl_shadow_iso.ko"
CONF="$MODDIR/config.conf"
CTL="${CTL:-/proc/kgsl_shadow_iso/ctl}"
LOGDIR="$MODDIR/logs"
LOGFILE="$LOGDIR/boot.log"

"$BB" mkdir -p "$LOGDIR"
log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

: > "$LOGFILE"
log "post-fs-data start (v1.7.8)"

KVER=$("$BB" uname -r 2>/dev/null)
IS_66=0
case "$KVER" in
    6.6.*) IS_66=1 ;;
esac
if [ "$IS_66" -eq 0 ] && "$BB" grep -q 'Linux version 6\.6\.' /proc/version 2>/dev/null; then
    IS_66=1
fi
if [ "$IS_66" -eq 0 ]; then
    log "skip: kernel is not 6.6.x (uname=$KVER)"
    exit 0
fi

ENABLED=1
MODE="all_untrusted"
MIN_UID=10000
EXEMPT_SYSTEM_APPS=1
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

if ! "$BB" grep -q '^kgsl_shadow_iso ' /proc/modules 2>/dev/null; then
    OUT="$(insmod "$KO" \
        enabled=0 \
        mode="$MODE_NUM" \
        min_uid="$MIN_UID" \
        sync_own_ctx="$SYNC_OWN_CTX" \
        sync_interval_ms="$SYNC_INTERVAL_MS" \
        shadow_pgoff="$SHADOW_PGOFF" \
        shadow_size="$SHADOW_SIZE" 2>&1)"
    RC=$?
    if [ "$RC" -eq 0 ]; then
        "$BB" rm -f "$LOGDIR/.sync-paused"
        log "insmod OK (enabled=0 init, mode=$MODE min_uid=$MIN_UID)"
    else
        log "insmod FAILED (rc=$RC): $OUT"
        exit 0
    fi
fi

if [ -w "$CTL" ]; then
    if sh "$MODDIR/sync_exempt.sh" cache; then
        log "cache policy committed (enable=$ENABLED); current KGSL sessions retain their original policy"
    else
        rc=$?
        if [ "$rc" = 3 ]; then
            log "cache committed but isolation not ready; check status"
        else
            log "cache sync failed (rc=$rc); check policy and status"
        fi
        # The new KO is loaded with enabled=0; do not replace a previously committed policy.
    fi
fi
