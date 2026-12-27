#!/system/bin/sh
# sync_exempt.sh (v1.7.8) - 原子发布位图与策略；配置不完整时保留上一次成功结果
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
CONF="$MODDIR/config.conf"
CTL="${CTL:-/proc/kgsl_shadow_iso/ctl}"
STATUS="${STATUS:-/proc/kgsl_shadow_iso/status}"
POLICY="${POLICY:-${STATUS%/*}/policy}"
CACHE="$MODDIR/logs/sys_appids.cache"
PKG_LIST_FILE="${PKG_LIST_FILE:-/data/system/packages.list}"
LOGFILE="$MODDIR/logs/boot.log"

TMP_IDS="$MODDIR/logs/.kgsl_appids.tmp.$$"
SORTED="$MODDIR/logs/.kgsl_appids.sorted.$$"
CHUNKS="$MODDIR/logs/.kgsl_appids.chunks.$$"
PARSED="$MODDIR/logs/.kgsl_appids.parsed.$$"
SYS_TMP="$CACHE.new.$$"
EXPECTED="$MODDIR/logs/.kgsl_policy.expected.$$"
ACTUAL="$MODDIR/logs/.kgsl_policy.actual.$$"
STATE="$MODDIR/logs/.kgsl_status.$$"
COMMAND_FILE="$MODDIR/logs/.kgsl_command.$$"
WRITE_ERR="$MODDIR/logs/.kgsl_write_error.$$"

log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

[ -w "$CTL" ] || exit 1
"$BB" mkdir -p "$MODDIR/logs"
if [ ! -r "$STATUS" ] || ! "$BB" grep -q '^version: 1\.7\.8$' "$STATUS"; then
    log "ERROR: please reboot to load v1.7.8 KO"
    exit 2
fi
if [ ! -r "$POLICY" ]; then
    log "ERROR: kernel policy readback unavailable"
    exit 1
fi

LOCKDIR="$MODDIR/logs/.tx.lock"
LOCK_HELD=0
cleanup_tx() {
    "$BB" rm -f "$TMP_IDS" "$SORTED" "$CHUNKS" "$PARSED" "$SYS_TMP" "$EXPECTED" "$ACTUAL" "$STATE" "$COMMAND_FILE" "$WRITE_ERR" 2>/dev/null || true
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
    # A kernel-owned lock disappears automatically on SIGKILL or reboot.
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
    log "sync_exempt: lock timeout"
    exit 1
}

ENABLED=1
MODE="all_untrusted"
MIN_UID=10000
EXEMPT_SYSTEM_APPS=1
SYNC_OWN_CTX=1
SYNC_INTERVAL_MS=4
SHADOW_PGOFF="0xeffff"
SHADOW_SIZE=32768
TARGET_PACKAGES=""
EXEMPT_PACKAGES=""

[ -f "$CONF" ] && . "$CONF"
case "$MODE" in all_untrusted|whitelist|blacklist) ;; *) log "invalid MODE"; exit 2 ;; esac
case "$ENABLED:$SYNC_OWN_CTX" in 0:0|0:1|1:0|1:1) ;; *) log "invalid enable/sync flags"; exit 2 ;; esac
case "$MIN_UID" in ''|*[!0-9]*) exit 2 ;; esac
case "$SYNC_INTERVAL_MS" in ''|*[!0-9]*) exit 2 ;; esac
[ "$MIN_UID" -lt 100000 ] || exit 2
[ "$SYNC_INTERVAL_MS" -ge 1 ] && [ "$SYNC_INTERVAL_MS" -le 100 ] || exit 2

SYNC_MODE="${1:-live}"
: > "$TMP_IDS" || exit 1

if [ "$MODE" = "whitelist" ]; then
    PKG_LIST="$TARGET_PACKAGES"
else
    PKG_LIST="$EXEMPT_PACKAGES"
    if [ "$EXEMPT_SYSTEM_APPS" = "1" ]; then
        if [ "$SYNC_MODE" = "live" ]; then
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
                        SYS_OK=1
                        break
                    fi
                    "$BB" rm -f "$SYS_TMP"
                fi
                TRY=$((TRY + 1))
                [ "$TRY" -le 3 ] && "$BB" sleep 1
            done

            if [ "$SYS_OK" -ne 1 ]; then
                log "sync_exempt(live): ERROR cmd package failed; aborting"
                exit 1
            fi
            "$BB" cat "$SYS_TMP" >> "$TMP_IDS" || exit 1
        else
            if [ ! -s "$CACHE" ]; then
                log "sync_exempt(cache): WARN sys_appids.cache missing/empty; aborting"
                exit 1
            fi
            "$BB" awk '!/^[0-9]+$/ || $1 < 10000 || $1 > 19999 { exit 1 }
                {print $1}' "$CACHE" >> "$TMP_IDS" || exit 1
        fi
    fi
fi

if [ -n "$PKG_LIST" ]; then
    [ -r "$PKG_LIST_FILE" ] || exit 1
    "$BB" awk -v wanted="$PKG_LIST" '
        BEGIN { n=split(wanted,p,/[[:space:]]+/); for(i=1;i<=n;i++) keep[p[i]]=1 }
        ($1 in keep) && $2 ~ /^[0-9]+$/ {
            aid = $2 % 100000
            if (aid >= 10000 && aid <= 19999) print aid
        }' "$PKG_LIST_FILE" >> "$TMP_IDS" || exit 1
fi

"$BB" awk '/^[0-9]+$/ && $1 >= 10000 && $1 <= 19999 { print $1 }' "$TMP_IDS" > "$PARSED" || exit 1
"$BB" sort -nu "$PARSED" > "$SORTED" || exit 1
CNT=$("$BB" awk 'END {print NR+0}' "$SORTED") || exit 1
# Emit canonical decimal numbers, including on BusyBox builds with padded wc output.
MIN_UID=$("$BB" awk -v n="$MIN_UID" 'BEGIN {printf "%.0f", n+0}') || exit 1
SYNC_INTERVAL_MS=$("$BB" awk -v n="$SYNC_INTERVAL_MS" 'BEGIN {printf "%.0f", n+0}') || exit 1

if [ "$MODE" != "whitelist" ] && [ "$EXEMPT_SYSTEM_APPS" = "1" ] && [ "$CNT" -eq 0 ]; then
    log "sync_exempt($SYNC_MODE): ERROR computed 0 exempt AppIDs while EXEMPT_SYSTEM_APPS=1; aborting"
    exit 1
fi

# 在写入任何内核控制命令之前先生成并校验分批命令文件
if [ "$CNT" -gt 0 ]; then
    if ! "$BB" awk '
        {
            buf = (buf == "" ? $1 : buf "," $1)
            cnt++
            if (cnt == 200) {
                print "uids_add_csv " buf
                buf = ""
                cnt = 0
            }
        }
        END {
            if (buf != "") print "uids_add_csv " buf
        }' "$SORTED" > "$CHUNKS" || [ ! -s "$CHUNKS" ]; then
        log "sync_exempt($SYNC_MODE): ERROR failed to build chunked payload; aborting before touching kernel"
        exit 1
    fi
fi

# Geometry and sync mode are immutable after load. Validate before any changes.
if [ -r "$STATUS" ]; then
    CUR_PGOFF=$("$BB" awk '/^shadow_pgoff:/ {print $2; exit}' "$STATUS")
    CUR_SIZE=$("$BB" awk '/^shadow_size:/ {print $2; exit}' "$STATUS")
    CUR_SYNC=$("$BB" awk '/^sync_own_ctx:/ {print $2; exit}' "$STATUS")
    if [ -n "$CUR_PGOFF" ] && [ -n "$CUR_SIZE" ]; then
        if [ "$((CUR_PGOFF))" -ne "$((SHADOW_PGOFF))" ] || [ "$CUR_SIZE" != "$SHADOW_SIZE" ]; then
            log "ERROR: shadow geometry changed; reboot to apply"
            exit 2
        fi
    fi
    if [ -n "$CUR_SYNC" ] && [ "$CUR_SYNC" != "$SYNC_OWN_CTX" ]; then
        log "ERROR: sync mode changed; reboot to apply"
        exit 2
    fi
fi

# Do not use BusyBox printf directly on procfs: some versions report 0
# when the final buffered write fails (also reproducible with /dev/full).
# Stage in a regular file and use one 4096-byte dd block: a proc command
# must not be split by a multi-buffer copy. dd reports write syscall errors.
write_ctl() {
    local command="$1" kind="${1%% *}" rc=0 actual_len
    "$BB" printf '%s\n' "$command" > "$COMMAND_FILE" || return 1
    actual_len=$("$BB" wc -c < "$COMMAND_FILE") || return 1
    if [ "$actual_len" -ne $((${#command} + 1)) ] ||
       [ "$actual_len" -gt 4096 ]; then
        log "sync_exempt($SYNC_MODE): ERROR invalid control command length ($kind)"
        return 1
    fi
    "$BB" dd if="$COMMAND_FILE" bs=4096 count=1 > "$CTL" 2> "$WRITE_ERR" || rc=$?
    if [ "$rc" -ne 0 ]; then
        "$BB" cat "$WRITE_ERR" >> "$LOGFILE" 2>/dev/null
        log "sync_exempt($SYNC_MODE): ERROR control write $kind failed (rc=$rc)"
        return 1
    fi
    return 0
}

# Exact readback from the same RCU policy snapshot: even equal-sized but
# different rule sets are detected. A successful no-op is also valid.
{ "$BB" printf 'policy %s %s %s %s\n' "$MODE" "$MIN_UID" "$ENABLED" "$CNT" &&
  "$BB" cat "$SORTED"; } > "$EXPECTED" || exit 1

FAIL=0
write_ctl "sync_own_ctx $SYNC_OWN_CTX" || FAIL=1
[ "$FAIL" -eq 0 ] && { write_ctl "shadow ${SHADOW_PGOFF#0x} $SHADOW_SIZE" || FAIL=1; }
[ "$FAIL" -eq 0 ] && { write_ctl "sync_interval_ms $SYNC_INTERVAL_MS" || FAIL=1; }

if [ "$FAIL" -eq 0 ]; then
    write_ctl "uids_begin" || FAIL=1
fi
CHUNKS_WRITTEN=0
if [ "$FAIL" -eq 0 ] && [ "$CNT" -gt 0 ]; then
    while IFS= read -r cmdline; do
        [ -z "$cmdline" ] && continue
        if ! write_ctl "$cmdline"; then
            FAIL=1
            break
        fi
        CHUNKS_WRITTEN=$((CHUNKS_WRITTEN + 1))
    done < "$CHUNKS"
    [ "$CHUNKS_WRITTEN" -eq $(((CNT + 199) / 200)) ] || FAIL=1
fi
if [ "$FAIL" -eq 0 ] && [ -n "${KGSL_REFRESH_GENERATION:-}" ]; then
    # A stopped/restarted watcher must not publish an old query.
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] &&
        [ "$("$BB" cat "$MODDIR/logs/.watcher-active" 2>/dev/null)" = "$KGSL_REFRESH_GENERATION" ] || FAIL=1
fi
if [ "$FAIL" -eq 0 ]; then
    write_ctl "uids_commit $CNT $MODE $MIN_UID $ENABLED" || FAIL=1
fi
if [ "$FAIL" -eq 0 ]; then
    if ! "$BB" cat "$POLICY" > "$ACTUAL" ||
       ! "$BB" cmp -s "$EXPECTED" "$ACTUAL"; then
        log "sync_exempt($SYNC_MODE): ERROR policy readback mismatch (expected mode=$MODE rules=$CNT enabled=$ENABLED)"
        FAIL=1
    elif ! "$BB" cat "$STATUS" > "$STATE"; then
        log "sync_exempt($SYNC_MODE): ERROR failed to read status after commit"
        FAIL=1
    else
        STATE_RC=0
        "$BB" awk -v enabled="$ENABLED" -v interval="$SYNC_INTERVAL_MS" '
            /^isolation_ready:/ {r=$2; have_r=1}
            /^effective_enabled:/ {e=$2; have_e=1}
            /^sync_own_ctx:/ {
                for(i=1;i<=NF;i++) if($i ~ /^\(interval_ms=/) {
                    x=$i; sub(/^\(interval_ms=/,"",x); sub(/,$/,"",x)
                    t=x; have_t=1
                }
            }
            END {
                if (!(have_e && have_t) || t != interval) exit 1
                if (e == enabled) exit 0
                if (have_r && r == 0 && enabled == 1 && e == 0) exit 3
                exit 1
            }
        ' "$STATE" || STATE_RC=$?
        if [ "$STATE_RC" -eq 3 ]; then
            if [ -s "$SYS_TMP" ]; then
                "$BB" mv -f "$SYS_TMP" "$CACHE" || log "WARN: policy committed but cache update failed"
            fi
            log "sync_exempt($SYNC_MODE): WARN policy committed and verified, but isolation_ready=0 (check probes or memstore_changed)"
            exit 3
        elif [ "$STATE_RC" -ne 0 ]; then
            log "sync_exempt($SYNC_MODE): ERROR policy committed but effective state/interval readback mismatch"
            FAIL=1
        fi
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    if [ -s "$SYS_TMP" ]; then
        "$BB" mv -f "$SYS_TMP" "$CACHE" || log "WARN: policy committed but cache update failed"
    fi
    "$BB" rm -f "$MODDIR/logs/.sync-paused" || true
    log "sync_exempt($SYNC_MODE): ok (mode=$MODE, rules=$CNT, exempt_sys=$EXEMPT_SYSTEM_APPS, enabled=$ENABLED, readback=verified)"
    exit 0
else
    log "sync_exempt($SYNC_MODE): FAILED"
    exit 1
fi
