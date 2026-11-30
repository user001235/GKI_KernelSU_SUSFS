#!/system/bin/sh
# service.sh - 零空窗 + 失败保护（Fail-Safe）：任一规则写入失败则保持停用 enable 0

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

# 2. 先下发所有非 enable 的规则与豁免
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
else
    FAIL_CNT=$((FAIL_CNT + 1))
    log "ERROR: config file not found: $CONF"
fi

# 3. 失败保护：只要有任意规则写入失败，强制保持停用 (enable 0)，绝不启用半残配置
if [ "$FAIL_CNT" -gt 0 ]; then
    echo "enable 0" > "$PROC" 2>>"$LOG"
    log "ERROR: $FAIL_CNT rule(s) failed; keeping module disabled (enable=0) for safety"
    exit 0
fi

if ! err=$(echo "enable $FINAL_ENABLE" 2>&1 > "$PROC"); then
    log "ERROR: failed to set enable $FINAL_ENABLE: $err"
    exit 0
fi

log "INFO: config applied cleanly (0 errors), enable=$FINAL_ENABLE"
exit 0
