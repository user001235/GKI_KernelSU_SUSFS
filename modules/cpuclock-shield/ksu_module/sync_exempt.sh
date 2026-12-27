#!/system/bin/sh
# sync_exempt.sh (v1.2.5) - 带信号安全事务锁与分批校验的系统应用 AppID 位图同步脚本
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
CONF="$MODDIR/config.conf"
CACHE="$MODDIR/logs/sys_appids.cache"
PARAM_DIR="${PARAM_DIR:-/sys/module/cpuclock_shield/parameters}"
PKG_LIST="${PKG_LIST:-/data/system/packages.list}"
LOG_TAG="cpuclock_shield"

TMP_IDS="$MODDIR/logs/.appids.tmp.$$"
SORTED="$MODDIR/logs/.appids.sorted.$$"
CHUNKS="$MODDIR/logs/.appids.chunks.$$"
PARSED="$MODDIR/logs/.appids.parsed.$$"
SYS_TMP="$CACHE.new.$$"

log_i() {
    log -t "$LOG_TAG" "$1" 2>/dev/null || true
}

[ -d "$PARAM_DIR" ] || exit 1
[ "$("$BB" cat "$PARAM_DIR/policy_abi" 2>/dev/null)" = 2 ] || {
    log_i "policy ABI mismatch, reboot with CPU Clock v1.2.5"
    exit 2
}
"$BB" mkdir -p "$MODDIR/logs"

LOCKDIR="$MODDIR/logs/.tx.lock"
LOCK_HELD=0
cleanup_tx() {
    "$BB" rm -f "$MODDIR/logs/.cpu-cmd.$$" "$TMP_IDS" "$SORTED" "$CHUNKS" "$PARSED" "$SYS_TMP" 2>/dev/null || true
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
    log_i "sync failed: lock timeout"
    exit 1
}

ENABLED=1
UID_MIN=10000
EXEMPT_SYSTEM_APPS=1
EXEMPT_PKGS=""
EXEMPT_UIDS=""
[ -f "$CONF" ] && . "$CONF"

MODE="${1:-live}"
: > "$TMP_IDS" || exit 1

if [ "$EXEMPT_SYSTEM_APPS" = "1" ]; then
    if [ "$MODE" = "live" ]; then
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
            log_i "ERROR: cmd package list packages -s -u -U failed; aborting sync"
            exit 1
        fi
        "$BB" cat "$SYS_TMP" >> "$TMP_IDS" || exit 1
    else
        if [ ! -s "$CACHE" ]; then
            log_i "WARN: sys_appids.cache missing/empty in cache mode; aborting sync"
            exit 1
        fi
        "$BB" awk '!/^[0-9]+$/ || $1 < 10000 || $1 > 19999 { exit 1 }
                {print $1}' "$CACHE" >> "$TMP_IDS" || exit 1
    fi
fi

if [ -n "$EXEMPT_PKGS" ]; then
    [ -r "$PKG_LIST" ] || exit 1
    "$BB" awk -v wanted="$EXEMPT_PKGS" '
        BEGIN { n=split(wanted,p,/[[:space:]]+/); for(i=1;i<=n;i++) keep[p[i]]=1 }
        ($1 in keep) && $2 ~ /^[0-9]+$/ {
            aid = $2 % 100000
            if (aid >= 10000 && aid <= 19999) print aid
        }' "$PKG_LIST" >> "$TMP_IDS" || exit 1
fi

if [ -n "$EXEMPT_UIDS" ]; then
    printf '%s\n' "$EXEMPT_UIDS" | "$BB" tr ', ' '\n\n' | "$BB" awk '
        /^[0-9]+$/ {
            aid = $1 % 100000
            if (aid >= 10000 && aid <= 19999) print aid
        }' >> "$TMP_IDS" || exit 1
fi

"$BB" sort -nu "$TMP_IDS" > "$SORTED" || exit 1
TOTAL=$("$BB" wc -l < "$SORTED") || exit 1

if [ "$EXEMPT_SYSTEM_APPS" = "1" ] && [ "$TOTAL" -eq 0 ]; then
    log_i "ERROR: computed 0 exempt AppIDs while EXEMPT_SYSTEM_APPS=1; aborting"
    exit 1
fi

# 在触碰内核节点之前先完成分批文件生成并严格校验返回码与非空性
if [ "$TOTAL" -gt 0 ]; then
    if ! "$BB" awk '
        {
            buf = (buf == "" ? $1 : buf "," $1)
            cnt++
            if (cnt == 200) {
                print "+" buf
                buf = ""
                cnt = 0
            }
        }
        END {
            if (buf != "") print "+" buf
        }' "$SORTED" > "$CHUNKS" || [ ! -s "$CHUNKS" ]; then
        log_i "ERROR: failed to build chunked AppID payload; aborting before touching kernel"
        exit 1
    fi
fi

case "$UID_MIN" in ''|*[!0-9]*) log_i "invalid UID_MIN"; exit 1 ;; esac
[ "$UID_MIN" -lt 100000 ] || exit 1
# dd reports a failed kernel write even on shells that ignore printf flush errors.
write_batch() {
    printf '%s\n' "$1" > "$MODDIR/logs/.cpu-cmd.$$" &&
        "$BB" dd if="$MODDIR/logs/.cpu-cmd.$$" bs=4096 count=1 > "$PARAM_DIR/exempt_uids" 2>/dev/null
}
write_batch begin || exit 1
CHUNKS_WRITTEN=0
if [ "$TOTAL" -gt 0 ]; then
    while IFS= read -r chunk; do
        [ -n "$chunk" ] || continue
        write_batch "$chunk" || exit 1
        CHUNKS_WRITTEN=$((CHUNKS_WRITTEN + 1))
    done < "$CHUNKS"
fi
[ "$CHUNKS_WRITTEN" -eq $(((TOTAL + 199) / 200)) ] || exit 1
if write_batch "commit $TOTAL $UID_MIN"; then
    ACTUAL_CNT=$("$BB" cat "$PARAM_DIR/exempt_count") || exit 1
    ACTUAL_MIN=$("$BB" cat "$PARAM_DIR/uid_min") || exit 1
    [ "$ACTUAL_CNT" = "$TOTAL" ] && [ "$ACTUAL_MIN" -eq "$UID_MIN" ] || {
        log_i "policy readback mismatch count=$ACTUAL_CNT/$TOTAL minimum=$ACTUAL_MIN/$UID_MIN"
        exit 1
    }
    if [ -s "$SYS_TMP" ]; then
        "$BB" mv -f "$SYS_TMP" "$CACHE" || exit 1
    fi
    log_i "sync($MODE) ok: exempt_count=$ACTUAL_CNT uid_min=$UID_MIN"
    exit 0
else
    log_i "sync($MODE) failed!"
    exit 1
fi
