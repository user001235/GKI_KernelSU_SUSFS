#!/system/bin/sh
# POSIX CPU Clock Shield - KernelSU post-fs-data loader (loads on any 6.6.x kernel)
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
KO="$MODDIR/ko/cpuclock_shield.ko"
CONF="$MODDIR/config.conf"
PARAM_DIR="/sys/module/cpuclock_shield/parameters"
LOG_TAG="cpuclock_shield"

log_i() {
    log -t "$LOG_TAG" "$1" 2>/dev/null || true
}

# Only load on Linux 6.6.x kernels (supports both real /proc/version and uname)
KVER=$("$BB" uname -r 2>/dev/null)
IS_66=0
case "$KVER" in
    6.6.*) IS_66=1 ;;
esac
if [ "$IS_66" -eq 0 ] && "$BB" grep -q 'Linux version 6\.6\.' /proc/version 2>/dev/null; then
    IS_66=1
fi
if [ "$IS_66" -eq 0 ]; then
    log_i "skip: kernel is not 6.6.x (uname=$KVER)"
    exit 0
fi

[ -f "$KO" ] || {
    log_i "ko not found: $KO"
    exit 0
}

ENABLED=1
UID_MIN=10000
EXEMPT_PKGS=""
EXEMPT_UIDS=""
[ -f "$CONF" ] && . "$CONF"

# Resolve EXEMPT_PKGS -> UID list from /data/system/packages.list
RESOLVED_UIDS="$EXEMPT_UIDS"
if [ -n "$EXEMPT_PKGS" ] && [ -r /data/system/packages.list ]; then
    for pkg in $EXEMPT_PKGS; do
        uid=$("$BB" awk -v p="$pkg" '$1 == p { print $2; exit }' /data/system/packages.list 2>/dev/null)
        if [ -n "$uid" ]; then
            if [ -n "$RESOLVED_UIDS" ]; then
                RESOLVED_UIDS="${RESOLVED_UIDS},${uid}"
            else
                RESOLVED_UIDS="$uid"
            fi
        fi
    done
fi

# Deduplicate comma-separated UID list (max 16)
CLEAN_UIDS=""
if [ -n "$RESOLVED_UIDS" ]; then
    CLEAN_UIDS=$(printf '%s\n' "$RESOLVED_UIDS" | "$BB" tr ',' '\n' | "$BB" grep -E '^[0-9]+$' | "$BB" sort -nu | "$BB" head -n 16 | "$BB" paste -sd ',' -)
fi

# Load module if not already loaded
if ! "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
    INSMOD_ARGS="enabled=${ENABLED} uid_min=${UID_MIN}"
    if [ -n "$CLEAN_UIDS" ]; then
        INSMOD_ARGS="${INSMOD_ARGS} exempt_uids=${CLEAN_UIDS}"
    fi
    # shellcheck disable=SC2086
    if insmod "$KO" $INSMOD_ARGS 2>/dev/null || "$BB" insmod "$KO" $INSMOD_ARGS 2>/dev/null; then
        log_i "loaded cpuclock_shield.ko on 6.6 kernel ($INSMOD_ARGS)"
    else
        log_i "insmod failed for $KO (check dmesg | grep cpuclock_shield)"
    fi
elif [ -d "$PARAM_DIR" ]; then
    # Module already loaded: always sync enabled, uid_min, AND exempt_uids (including empty -> clear)
    SYNC_OK=1
    printf '%s\n' "$ENABLED" > "$PARAM_DIR/enabled" 2>/dev/null || SYNC_OK=0
    printf '%s\n' "$UID_MIN" > "$PARAM_DIR/uid_min" 2>/dev/null || SYNC_OK=0
    printf '%s\n' "$CLEAN_UIDS" > "$PARAM_DIR/exempt_uids" 2>/dev/null || SYNC_OK=0
    if [ "$SYNC_OK" -eq 1 ]; then
        log_i "re-applied config to loaded module (enabled=$ENABLED uid_min=$UID_MIN exempt_uids=${CLEAN_UIDS:-<empty>})"
    else
        log_i "failed to re-apply one or more parameters to $PARAM_DIR"
        exit 1
    fi
fi
