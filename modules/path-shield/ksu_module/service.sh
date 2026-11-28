#!/system/bin/sh
# service.sh - 开机完成后安全加载 path_shield.ko 并下发 rules.conf（兼容 CRLF，支持 exempt_pkg）

MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"
KO="$MODDIR/path_shield.ko"
CONF="$MODDIR/rules.conf"
LOG="$MODDIR/logs/service.log"
PROC="/proc/path_shield"
PKG_LIST="/data/system/packages.list"

log() {
    echo "$("$BB" date '+%Y-%m-%d %H:%M:%S') [path_shield] $1" >> "$LOG"
}

apply_conf() {
    [ -f "$CONF" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(echo "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$trimmed" ] && continue
        case "$trimmed" in
            \#*) continue ;;
            exempt_pkg\ *)
                pkg=$(echo "$trimmed" | "$BB" awk '{print $2}')
                if [ -n "$pkg" ] && [ -r "$PKG_LIST" ]; then
                    uid=$("$BB" awk -v p="$pkg" '$1 == p {print $2; exit}' "$PKG_LIST")
                    if [ -n "$uid" ]; then
                        echo "exempt $uid" > "$PROC" 2>>"$LOG" && log "INFO: exempted $pkg (uid=$uid)"
                    else
                        log "WARN: exempt_pkg not installed: $pkg"
                    fi
                fi
                ;;
            *)
                if ! echo "$trimmed" > "$PROC" 2>>"$LOG"; then
                    log "WARN: failed to apply rule: $trimmed"
                fi
                ;;
        esac
    done < "$CONF"
}

"$BB" mkdir -p "$MODDIR/logs"
: > "$LOG"

WAIT_SEC=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    "$BB" sleep 1
    WAIT_SEC=$((WAIT_SEC + 1))
    if [ "$WAIT_SEC" -ge 120 ]; then
        log "WARN: boot_completed timeout, aborting insmod for safety"
        exit 0
    fi
done
"$BB" sleep 3

if [ ! -f "$KO" ]; then
    log "ERROR: $KO not found. Please compile path_shield.ko for $(uname -r) first."
    exit 0
fi

if ! "$BB" grep -q '^path_shield ' /proc/modules 2>/dev/null; then
    INSMOD_OUT=$("$BB" insmod "$KO" 2>&1)
    INSMOD_RET=$?
    if [ "$INSMOD_RET" -ne 0 ]; then
        log "ERROR: insmod failed (ret=$INSMOD_RET, kernel=$(uname -r)): $INSMOD_OUT"
        exit 0
    fi
    log "INFO: loaded $KO on kernel $(uname -r)"
else
    log "INFO: path_shield already loaded"
fi

if [ ! -w "$PROC" ]; then
    log "ERROR: $PROC not writable"
    exit 0
fi

apply_conf
log "INFO: applied rules from $CONF"
exit 0
