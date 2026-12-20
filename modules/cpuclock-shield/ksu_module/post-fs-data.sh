#!/system/bin/sh
# POSIX CPU Clock Shield v1.2.0 - KernelSU post-fs-data loader (严格失败保护)
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
KO="$MODDIR/ko/cpuclock_shield.ko"
CONF="$MODDIR/config.conf"
PARAM_DIR="${PARAM_DIR:-/sys/module/cpuclock_shield/parameters}"
LOG_TAG="cpuclock_shield"

log_i() {
    log -t "$LOG_TAG" "$1" 2>/dev/null || true
}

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
EXEMPT_SYSTEM_APPS=1
[ -f "$CONF" ] && . "$CONF"

if ! "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
    if insmod "$KO" enabled=0 uid_min="$UID_MIN" 2>/dev/null || "$BB" insmod "$KO" enabled=0 uid_min="$UID_MIN" 2>/dev/null; then
        log_i "loaded cpuclock_shield.ko (enabled=0 init, uid_min=$UID_MIN)"
    else
        log_i "insmod failed for $KO"
        exit 0
    fi
fi

# 仅当 cache 同步明确成功时才按 config.conf 启用；否则强制保持 enabled=0 待 service.sh 拉取实时 PMS 列表
if [ -d "$PARAM_DIR" ]; then
    if sh "$MODDIR/sync_exempt.sh" cache; then
        printf '%s\n' "$ENABLED" > "$PARAM_DIR/enabled" 2>/dev/null || exit 1
    else
        log_i "cache sync unavailable/failed; keeping enabled=0 until service.sh live sync succeeds"
        printf '0\n' > "$PARAM_DIR/enabled" 2>/dev/null || exit 1
    fi
fi
