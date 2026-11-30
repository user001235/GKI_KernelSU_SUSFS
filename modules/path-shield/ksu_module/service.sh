#!/system/bin/sh
# service.sh - 零空窗安全加载：先以 enabled=0 加载，全部规则与豁免写入成功后再开启总开关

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

# 1. 先以 enabled=0 静默加载，消除“先拦截、后加豁免”的空窗期
if ! "$BB" grep -q '^path_shield ' /proc/modules 2>/dev/null; then
    INSMOD_OUT=$("$BB" insmod "$KO" enabled=0 2>&1)
    INSMOD_RET=$?
    if [ "$INSMOD_RET" -ne 0 ]; then
        log "ERROR: insmod failed (ret=$INSMOD_RET, kernel=$(uname -r)): $INSMOD_OUT"
        exit 0
    fi
    log "INFO: loaded $KO (enabled=0) on kernel $(uname -r)"
else
    echo "enable 0" > "$PROC" 2>>"$LOG"
    log "INFO: path_shield already loaded, paused for config apply"
fi

if [ ! -w "$PROC" ]; then
    log "ERROR: $PROC not writable"
    exit 0
fi

# 2. 先下发所有非 enable 的规则与豁免，最后再下发 enable 开关
FINAL_ENABLE="1"
FAIL_CNT=0

if [ -f "$CONF" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(echo "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$trimmed" ] && continue
        case "$trimmed" in
            \#*) continue ;;
            enable\ *)
                FINAL_ENABLE=$(echo "$trimmed" | "$BB" awk '{print $2}')
                ;;
            exempt_pkg\ *)
                pkg=$(echo "$trimmed" | "$BB" awk '{print $2}')
                if [ -n "$pkg" ] && [ -r "$PKG_LIST" ]; then
                    uid=$("$BB" awk -v p="$pkg" '$1 == p {print $2; exit}' "$PKG_LIST")
                    if [ -n "$uid" ]; then
                        if err=$(echo "exempt $uid" 2>&1 > "$PROC"); then
                            log "INFO: exempted $pkg (uid=$uid)"
                        else
                            FAIL_CNT=$((FAIL_CNT + 1))
                            log "ERROR: failed exempt $pkg (uid=$uid): $err"
                        fi
                    else
                        log "WARN: exempt_pkg not installed: $pkg"
                    fi
                fi
                ;;
            *)
                if ! err=$(echo "$trimmed" 2>&1 > "$PROC"); then
                    FAIL_CNT=$((FAIL_CNT + 1))
                    log "ERROR: failed rule [$trimmed]: $err"
                fi
                ;;
        esac
    done < "$CONF"
fi

# 3. 全部规则就绪后，再统一开启/设置总开关
if ! err=$(echo "enable $FINAL_ENABLE" 2>&1 > "$PROC"); then
    FAIL_CNT=$((FAIL_CNT + 1))
    log "ERROR: failed to set enable $FINAL_ENABLE: $err"
fi

if [ "$FAIL_CNT" -gt 0 ]; then
    log "WARN: config applied with $FAIL_CNT error(s), enable=$FINAL_ENABLE"
else
    log "INFO: config applied cleanly (0 errors), enable=$FINAL_ENABLE"
fi
exit 0
