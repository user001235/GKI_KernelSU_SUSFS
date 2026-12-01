#!/system/bin/sh
# KernelSU service.sh: 开机后解析包名 UID 并下发至 /proc/kgsl_shadow_iso/ctl

MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/config.conf"
CTL="/proc/kgsl_shadow_iso/ctl"
LOGFILE="$MODDIR/logs/boot.log"

log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 90 ]; do
    "$BB" sleep 1
    i=$((i + 1))
done

if [ ! -w "$CTL" ]; then
    log "service.sh: $CTL unavailable (module not loaded?)"
    exit 0
fi

ENABLED=1
MODE="all_untrusted"
MIN_UID=10000
SYNC_OWN_CTX=1
SYNC_INTERVAL_MS=4
SHADOW_PGOFF="0xeffff"
SHADOW_SIZE=32768
TARGET_PACKAGES=""
EXEMPT_PACKAGES=""

[ -f "$CONF" ] && . "$CONF"

"$BB" printf 'clear_uids\n' > "$CTL"
"$BB" printf 'min_uid %s\n' "$MIN_UID" > "$CTL"
"$BB" printf 'sync_interval_ms %s\n' "$SYNC_INTERVAL_MS" > "$CTL"
"$BB" printf 'sync_own_ctx %s\n' "$SYNC_OWN_CTX" > "$CTL"
"$BB" printf 'shadow %s %s\n' "${SHADOW_PGOFF#0x}" "$SHADOW_SIZE" > "$CTL"
"$BB" printf 'mode %s\n' "$MODE" > "$CTL"
"$BB" printf 'enable %s\n' "$ENABLED" > "$CTL"

if [ "$MODE" = "whitelist" ]; then
    PKG_LIST="$TARGET_PACKAGES"
else
    PKG_LIST="$EXEMPT_PACKAGES"
fi

ADDED=0
if [ -n "$PKG_LIST" ] && [ -r /data/system/packages.list ]; then
    for pkg in $PKG_LIST; do
        uid="$("$BB" awk -v p="$pkg" '$1 == p { print $2; exit }' /data/system/packages.list)"
        if [ -n "$uid" ]; then
            "$BB" printf 'add_uid %s\n' "$uid" > "$CTL"
            ADDED=$((ADDED + 1))
            log "service.sh: rule $MODE -> $pkg (uid=$uid)"
        else
            log "service.sh: package not found in packages.list: $pkg"
        fi
    done
fi

log "service.sh: applied config (mode=$MODE, sync_own_ctx=$SYNC_OWN_CTX, rules=$ADDED)"
