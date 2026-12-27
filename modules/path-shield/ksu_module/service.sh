#!/system/bin/sh
# service.sh (v4.0.6) - 失败保护 + 自动放行系统应用（含 /data/app 更新）+ inotifyd 监听
MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"
KO="$MODDIR/path_shield.ko"
CONF="$MODDIR/rules.conf"
LOG="$MODDIR/logs/service.log"
PROC="/proc/path_shield"
PIDFILE="$MODDIR/logs/watcher.pid"

log() {
    echo "$("$BB" date '+%Y-%m-%d %H:%M:%S') [path_shield] $1" >> "$LOG"
}

"$BB" mkdir -p "$MODDIR/logs"
: > "$LOG"

# 仅在 Linux 6.6.x 内核加载
KVER=$("$BB" uname -r 2>/dev/null)
IS_66=0
case "$KVER" in
    6.6.*) IS_66=1 ;;
esac
if [ "$IS_66" -eq 0 ] && "$BB" grep -q 'Linux version 6\.6\.' /proc/version 2>/dev/null; then
    IS_66=1
fi
if [ "$IS_66" -eq 0 ]; then
    log "WARN: kernel is not 6.6.x (uname=$KVER), skipping insmod"
    exit 0
fi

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
    INSMOD_OUT=$("$BB" insmod "$KO" enabled=0 2>&1)
    INSMOD_RET=$?
    if [ "$INSMOD_RET" -ne 0 ]; then
        log "ERROR: insmod failed (ret=$INSMOD_RET, kernel=$(uname -r)): $INSMOD_OUT"
        exit 0
    fi
    log "INFO: loaded $KO (enabled=0) on kernel $(uname -r)"
else
    if [ ! -w "$PROC" ]; then
        log "ERROR: $PROC not writable"
        exit 0
    fi
    echo "enable 0" > "$PROC" 2>>"$LOG" || exit 1
    log "INFO: path_shield already loaded, paused for config apply"
fi

if [ ! -w "$PROC" ]; then
    log "ERROR: $PROC not writable"
    exit 0
fi

# Refuse to enable an old KO or a partially registered profile.
if ! "$BB" grep -Fxq '=== path_shield LKM v4.0.6 ===' "$PROC" ||
   ! "$BB" grep -q '^policy: errno_only$' "$PROC" ||
   ! "$BB" grep -q '^errno_mask: EACCES EPERM ENOTDIR$' "$PROC"; then
    log "ERROR: old path_shield.ko loaded; restart with v4.0.6"
    exit 1
fi
if "$BB" grep -q '^registration_state: PARTIAL$' "$PROC" &&
   "$BB" grep -q '^strict_compat: 0$' "$PROC"; then
    log "WARN: partial compat registration (strict_compat=0)"
elif ! "$BB" grep -q '^registration_state: COMPLETE$' "$PROC"; then
    log "ERROR: incomplete probe registration; module remains disabled; inspect $PROC"
    "$BB" cat "$PROC" >> "$LOG"
    exit 1
fi

FINAL_ENABLE="1"
FAIL_CNT=0

IGNORED_PATH_RULES=0
if [ -f "$CONF" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(printf '%s\n' "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$trimmed" ] && continue
        case "$trimmed" in
            add|del|clear|add[[:space:]]*|del[[:space:]]*|clear[[:space:]]*)
                IGNORED_PATH_RULES=$((IGNORED_PATH_RULES + 1))
                continue
                ;;
            \#*|exempt_system_apps\ *|exempt_pkg\ *|exempt\ *) continue ;;
            include_eperm\ *|include_enotdir\ *)
                log "WARN: obsolete individual errno option ignored: $trimmed"
                ;;
            enable\ *)
                FINAL_ENABLE=$(echo "$trimmed" | "$BB" awk '{print $2}')
                ;;
            *)
                if ! err=$(printf '%s\n' "$trimmed" 2>&1 > "$PROC"); then
                    FAIL_CNT=$((FAIL_CNT + 1))
                    log "ERROR: failed rule [$trimmed]: $err"
                fi
                ;;
        esac
    done < "$CONF"
    if [ "$IGNORED_PATH_RULES" -gt 0 ]; then
        log "INFO: ignored $IGNORED_PATH_RULES obsolete path rule(s)"
    fi
else
    FAIL_CNT=$((FAIL_CNT + 1))
    log "ERROR: config file not found: $CONF"
fi

. "$MODDIR/watcher_lib.sh" || exit 1
if ! retry_live_sync; then
    FAIL_CNT=$((FAIL_CNT + 1))
fi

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

start_watcher || { log "ERROR: watcher startup failed"; exit 1; }
log "inotifyd active (pid=$child)"
exit 0
