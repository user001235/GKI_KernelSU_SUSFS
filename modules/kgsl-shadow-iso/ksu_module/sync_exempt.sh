#!/system/bin/sh
# sync_exempt.sh (v1.7.3) - 原子发布位图与策略；配置不完整时保留上一次成功结果
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
CONF="$MODDIR/config.conf"
CTL="${CTL:-/proc/kgsl_shadow_iso/ctl}"
STATUS="${STATUS:-/proc/kgsl_shadow_iso/status}"
CACHE="$MODDIR/logs/sys_appids.cache"
PKG_LIST_FILE="${PKG_LIST_FILE:-/data/system/packages.list}"
LOGFILE="$MODDIR/logs/boot.log"

TMP_IDS="$MODDIR/logs/.kgsl_appids.tmp.$$"
SORTED="$MODDIR/logs/.kgsl_appids.sorted.$$"
CHUNKS="$MODDIR/logs/.kgsl_appids.chunks.$$"
PARSED="$MODDIR/logs/.kgsl_appids.parsed.$$"
SYS_TMP="$CACHE.new.$$"

log() {
    "$BB" printf '[%s] %s\n' "$("$BB" date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOGFILE"
}

[ -w "$CTL" ] || exit 1
"$BB" mkdir -p "$MODDIR/logs"
if [ -r "$STATUS" ] && ! "$BB" grep -q '^version: 1\.7\.3$' "$STATUS"; then
    log "ERROR: please reboot to load v1.7.3 KO"
    exit 2
fi

LOCKDIR="$MODDIR/logs/.tx.lock"
LOCK_HELD=0
cleanup_tx() {
    "$BB" rm -f "$TMP_IDS" "$SORTED" "$CHUNKS" "$PARSED" "$SYS_TMP" 2>/dev/null || true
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
    if "$BB" flock --help 2>&1 | "$BB" grep -q 'Usage: flock'; then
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
CNT=$("$BB" wc -l < "$SORTED") || exit 1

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

FAIL=0
"$BB" printf 'sync_own_ctx %s\n' "$SYNC_OWN_CTX" > "$CTL" || FAIL=1
[ "$FAIL" -eq 0 ] && { "$BB" printf 'shadow %s %s\n' "${SHADOW_PGOFF#0x}" "$SHADOW_SIZE" > "$CTL" || FAIL=1; }
[ "$FAIL" -eq 0 ] && { "$BB" printf 'sync_interval_ms %s\n' "$SYNC_INTERVAL_MS" > "$CTL" || FAIL=1; }

if [ "$FAIL" -eq 0 ]; then
    "$BB" printf 'uids_begin\n' > "$CTL" || FAIL=1
fi
CHUNKS_WRITTEN=0
if [ "$FAIL" -eq 0 ] && [ "$CNT" -gt 0 ]; then
    while IFS= read -r cmdline; do
        [ -z "$cmdline" ] && continue
        if ! "$BB" printf '%s\n' "$cmdline" > "$CTL"; then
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
    "$BB" printf 'uids_commit %s %s %s %s\n' "$CNT" "$MODE" "$MIN_UID" "$ENABLED" > "$CTL" || FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
    if [ -s "$SYS_TMP" ]; then
        "$BB" mv -f "$SYS_TMP" "$CACHE" || log "WARN: policy committed but cache update failed"
    fi
    "$BB" rm -f "$MODDIR/logs/.sync-paused" || true
    log "sync_exempt($SYNC_MODE): ok (mode=$MODE, rules=$CNT, exempt_sys=$EXEMPT_SYSTEM_APPS)"
    exit 0
else
    log "sync_exempt($SYNC_MODE): FAILED"
    exit 1
fi
