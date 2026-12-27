#!/system/bin/sh
# sync_exempt.sh (v4.0.6) - 带信号安全事务锁与分批校验的系统应用 AppID 位图同步脚本
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
CONF="$MODDIR/rules.conf"
PROC="${PROC:-/proc/path_shield}"
PKG_LIST="${PKG_LIST:-/data/system/packages.list}"
LOG="$MODDIR/logs/service.log"

TMP_IDS="$MODDIR/logs/.ps_appids.tmp.$$"
SORTED="$MODDIR/logs/.ps_appids.sorted.$$"
CHUNKS="$MODDIR/logs/.ps_appids.chunks.$$"
PARSED="$MODDIR/logs/.ps_appids.parsed.$$"
SYS_TMP="$MODDIR/logs/.ps_sys.tmp.$$"

log() {
    echo "$("$BB" date '+%Y-%m-%d %H:%M:%S') [path_shield] $1" >> "$LOG"
}

[ -w "$PROC" ] || exit 1
"$BB" mkdir -p "$MODDIR/logs"

LOCKDIR="$MODDIR/logs/.tx.lock"
LOCK_HELD=0
cleanup_tx() {
    "$BB" rm -f "$MODDIR/logs/.ps_cmd.$$" "$TMP_IDS" "$SORTED" "$CHUNKS" "$PARSED" "$SYS_TMP" 2>/dev/null || true
    if [ "$LOCK_HELD" -eq 1 ]; then
        LOCK_HELD=0
        "$BB" rm -rf "$LOCKDIR" 2>/dev/null || true
    fi
}
on_tx_signal() {
    cleanup_tx
    exit 143
}
acquire_tx_lock() {
    local waited=0
    # Select by installed applets. Contention must never select a different lock.
    applets=$("$BB" --list 2>/dev/null) || exit 1
    [ -n "$applets" ] || exit 1
    flock_rc=0
    printf '%s\n' "$applets" | "$BB" grep -Fxq flock || flock_rc=$?
    [ "$flock_rc" -le 1 ] || exit 1
    if [ "$flock_rc" -eq 0 ]; then
        exec 8>"$MODDIR/logs/.tx-flock" || return 1
        until "$BB" flock -n 8; do
            waited=$((waited + 1))
            [ "$waited" -lt 150 ] || return 1
            "$BB" sleep 0.1 2>/dev/null || "$BB" sleep 1
        done
        trap 'cleanup_tx' EXIT
        trap 'on_tx_signal' INT TERM HUP
        return 0
    fi
    while ! "$BB" mkdir "$LOCKDIR" 2>/dev/null; do
        if [ -r "$LOCKDIR/pid" ]; then
            local lpid=$("$BB" cat "$LOCKDIR/pid" 2>/dev/null)
            if [ -n "$lpid" ] && ! kill -0 "$lpid" 2>/dev/null; then
                "$BB" rm -rf "$LOCKDIR" 2>/dev/null || true
                continue
            fi
        fi
        waited=$((waited + 1))
        [ "$waited" -ge 150 ] && return 1
        "$BB" sleep 0.1 2>/dev/null || "$BB" sleep 1
    done
    LOCK_HELD=1
    echo "$$" > "$LOCKDIR/pid"
    trap 'cleanup_tx' EXIT
    trap 'on_tx_signal' INT TERM HUP
    return 0
}

acquire_tx_lock || {
    log "ERROR: sync_exempt lock timeout"
    exit 1
}

EXEMPT_SYS=1
: > "$TMP_IDS" || exit 1

if [ -f "$CONF" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(echo "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        case "$trimmed" in
            exempt_system_apps\ *)
                EXEMPT_SYS=$(echo "$trimmed" | "$BB" awk '{print $2}')
                ;;
            exempt_pkg\ *)
                pkg=$(echo "$trimmed" | "$BB" awk '{print $2}')
                if [ -n "$pkg" ] && [ -r "$PKG_LIST" ]; then
                    uid=$("$BB" awk -v p="$pkg" '$1 == p {print $2; exit}' "$PKG_LIST")
                    [ -n "$uid" ] && echo $((uid % 100000)) >> "$TMP_IDS"
                fi
                ;;
            exempt\ *)
                uid=$(echo "$trimmed" | "$BB" awk '{print $2}')
                case "$uid" in
                    *[!0-9]*|"") ;;
                    *) echo $((uid % 100000)) >> "$TMP_IDS" ;;
                esac
                ;;
        esac
    done < "$CONF"
fi

if [ "$EXEMPT_SYS" = "1" ]; then
    SYS_OK=0
    TRY=1
    while [ "$TRY" -le 3 ]; do
        SYS_RAW=$(cmd package list packages -s -u -U 2>/dev/null)
        CMD_RC=$?
        if [ "$CMD_RC" -eq 0 ] && [ -n "$SYS_RAW" ]; then
            if printf '%s\n' "$SYS_RAW" | "$BB" awk '
                {
                    for (i = 1; i <= NF; i++) {
                        if (substr($i, 1, 4) == "uid:") {
                            u = substr($i, 5)
                            n = split(u, arr, ",")
                            for (j = 1; j <= n; j++) {
                                if (arr[j] ~ /^[0-9]+$/) {
                                    aid = arr[j] % 100000
                                    if (aid >= 10000 && aid <= 19999) print aid
                                }
                            }
                        }
                    }
                }' > "$PARSED" &&
               "$BB" sort -nu "$PARSED" > "$SYS_TMP" && [ -s "$SYS_TMP" ]; then
                "$BB" cat "$SYS_TMP" >> "$TMP_IDS" || exit 1
                "$BB" rm -f "$SYS_TMP"
                SYS_OK=1
                break
            fi
        fi
        "$BB" rm -f "$SYS_TMP"
        TRY=$((TRY + 1))
        [ "$TRY" -le 3 ] && "$BB" sleep 1
    done

    if [ "$SYS_OK" -ne 1 ]; then
        log "ERROR: cmd package list packages -s -u -U failed; aborting commit"
        exit 1
    fi
fi

"$BB" awk '/^[0-9]+$/ && $1 >= 10000 && $1 <= 19999 { print $1 }' "$TMP_IDS" > "$PARSED" || exit 1
"$BB" sort -nu "$PARSED" > "$SORTED" || exit 1
CNT=$("$BB" wc -l < "$SORTED") || exit 1

if [ "$EXEMPT_SYS" = "1" ] && [ "$CNT" -eq 0 ]; then
    log "ERROR: computed 0 exempt AppIDs while exempt_system_apps=1; aborting commit"
    exit 1
fi

# 先生成并校验分批命令文件，再写入内核
if [ "$CNT" -gt 0 ]; then
    if ! "$BB" awk '
        {
            buf = (buf == "" ? $1 : buf "," $1)
            cnt++
            if (cnt == 200) {
                print "exempt_add_csv " buf
                buf = ""
                cnt = 0
            }
        }
        END {
            if (buf != "") print "exempt_add_csv " buf
        }' "$SORTED" > "$CHUNKS" || [ ! -s "$CHUNKS" ]; then
        log "ERROR: failed to build chunked AppID payload; aborting before touching kernel"
        exit 1
    fi
fi

write_batch() {
    printf '%s\n' "$1" > "$MODDIR/logs/.ps_cmd.$$" &&
        "$BB" dd if="$MODDIR/logs/.ps_cmd.$$" bs=4096 count=1 > "$PROC" 2>>"$LOG"
}
FAIL=0
write_batch exempt_begin || FAIL=1
CHUNKS_WRITTEN=0
if [ "$FAIL" -eq 0 ] && [ "$CNT" -gt 0 ]; then
    while IFS= read -r cmdline; do
        [ -z "$cmdline" ] && continue
        if ! write_batch "$cmdline"; then
            FAIL=1
            break
        fi
        CHUNKS_WRITTEN=$((CHUNKS_WRITTEN + 1))
    done < "$CHUNKS"
    [ "$CHUNKS_WRITTEN" -eq $(((CNT + 199) / 200)) ] || FAIL=1
fi
if [ "$FAIL" -eq 0 ]; then
    write_batch "exempt_commit $CNT" || FAIL=1
fi
if [ "$FAIL" -eq 0 ]; then
    if ! "$BB" grep -Fxq "[exempt_appids ($CNT)]" "$PROC" 2>/dev/null; then
        log "ERROR: exempt_appids readback mismatch after commit (expected=$CNT)"
        FAIL=1
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    log "INFO: synced $CNT exempt AppID(s) (exempt_system_apps=$EXEMPT_SYS)"
    exit 0
else
    log "ERROR: failed to sync exempt AppIDs to $PROC"
    exit 1
fi
