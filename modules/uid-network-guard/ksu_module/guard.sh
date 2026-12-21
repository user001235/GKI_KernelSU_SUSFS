#!/system/bin/sh
# Run via KernelSU BusyBox sh. One serialized writer for UI and package changes.
set -eu
umask 077
MODDIR=${0%/*}
BASE=/data/adb/uid_network_query_v3
SYS=/sys/module/uid_network_guard/parameters
BB=/data/adb/ksu/bin/busybox
KEY=uid_network_query_v3
[ "${1:-}" = query-v3 ] || { echo '请使用 0.3.1 查询管理器' >&2; exit 15; }
shift
mode=${1:-list}
run_awk() {
    if "$BB" awk 'BEGIN {exit 0}' </dev/null 2>/dev/null; then
        "$BB" awk "$@"
    else
        awk "$@"
    fi
}
mkdir -p "$BASE"
bootid=$(cat /proc/sys/kernel/random/boot_id)
test -n "$bootid"
# BusyBox builds can omit flock. Atomic mkdir works on all supported shells.
lock="$BASE/write.$bootid"
tries=0
while ! mkdir "$lock" 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -ge 12 ]; then
        echo '规则写入忙，请稍后重试。如进程异常退出，请重启以清除锁。' >&2
        exit 14
    fi
    sleep 1
done
work=$lock
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
cfg="$BASE/config"
current=off
if [ -s "$cfg" ]; then
    if [ "$(head -n 1 "$cfg")" = "$bootid" ]; then current=on; fi
    tail -n +2 "$cfg" > "$work/saved"
else
    : > "$work/saved"
fi
pending="$BASE/off.pending"
valid() {
    [ "${#1}" = 2500 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1;; esac
}
clear_policy() {
    # Persist intent before changing either layer. Never restore a restriction
    # after the user requested allow-all, even if one layer is unavailable.
    : > "$pending"
    echo off > "$work/new"
    cat "$work/saved" >> "$work/new"
    mv -f "$work/new" "$cfg"
    zero=$(run_awk 'BEGIN {for(i=0;i<2500;i++)printf "0"}')
    valid "$zero" || exit 8
    native=missing
    if [ -e "$SYS/query_mask" ]; then
        native=failed
        if printf '%s\n' "$zero" > "$SYS/query_mask" &&
            actual=$(cat "$SYS/query_mask") && [ "$actual" = "$zero" ]; then native=ok; fi
    fi
    framework=failed
    for attempt in 1 2; do
        settings delete global "$KEY" >/dev/null 2>&1 || :
        if value=$(settings get global "$KEY") && [ "$value" = null ]; then framework=ok; break; fi
        # Invalid marker is inactive for all boot counts, even if delete is unavailable.
        settings put global "$KEY" off >/dev/null 2>&1 || :
        if value=$(settings get global "$KEY") && [ "$value" = off ]; then framework=ok; break; fi
    done
    if [ "$native" = failed ] || [ "$framework" != ok ]; then
        echo "全放行尚未完成，内核=$native 框架=$framework，请重试或重启" >&2
        exit 10
    fi
    rm -f "$pending"
    if [ "$native" = missing ]; then echo OK_NO_KO; else echo OK; fi
    exit 0
}
case "$mode" in
    list) ;;
    off) clear_policy ;;
    retry) [ -e "$pending" ] || exit 0; clear_policy ;;
    sync) if [ -e "$pending" ]; then clear_policy; fi
          [ "$current" = on ] || exit 0 ;;
    on) [ ! -e "$pending" ] || { echo '请先完成全放行' >&2; exit 16; }
        IFS= read -r expected; cat > "$work/saved" ;;
    *) exit 2 ;;
esac
[ -r "$SYS/query_mask" ] || { echo '未加载 UID Network Guard KO' >&2; exit 5; }
old=$(cat "$SYS/query_mask")
valid "$old" || exit 5
printf '%s\n' "$bootid" > "$work/new"
cat "$work/saved" >> "$work/new"
cmd package list packages -s -U --user 0 > "$work/system"
cmd package list packages -3 -U --user 0 > "$work/third"
cmd package query-services --components --user 0 -a android.net.VpnService > "$work/vpn"
: > "$work/rows"
mask=$(run_awk -v cfg="$work/new" -v vpn="$work/vpn" -v sys="$work/system" \
    -v third="$work/third" -v rows="$work/rows" -v removed="$work/removed" -v mode="$mode" \
    -f "$MODDIR/policy.awk" "$work/new" "$work/vpn" "$work/system" "$work/third") || {
    echo '系统应用或 VPN 清单校验失败，已保留原规则' >&2; exit 6; }
if [ "$mode" = list ]; then
    boot=$(settings get global boot_count 2>/dev/null) || boot=unknown
    mirror=$(settings get global "$KEY" 2>/dev/null) || mirror=unknown
    if [ -e "$pending" ]; then current=drift
    elif [ "$current" = on ]; then
        [ "$mirror" = "$boot:$old" ] || current=drift
    else
        case "$old" in *[!0]*) current=drift;; esac
        case "$mirror" in null|off) ;; "$boot:"*|unknown) current=drift;; esac
    fi
    echo "STATE $current $(cat "$SYS/denied_queries") $old"
    cat "$work/rows"
    exit 0
fi
if [ "$mode" = on ] && [ "$mask" != "$expected" ]; then
    echo '应用清单已变化，请刷新后重新确认' >&2; exit 7
fi
if [ -e "$work/removed" ]; then : > "$work/saved"; clear_policy; fi
valid "$mask" || exit 8
boot=$(settings get global boot_count)
case "$boot" in ''|*[!0-9]*) exit 11;; esac
prev=$(settings get global "$KEY")
rollback() {
    printf '%s\n' "$old" > "$SYS/query_mask" || echo 'KO 回滚失败' >&2
    if [ "$prev" = null ]; then settings delete global "$KEY" >/dev/null || :
    else settings put global "$KEY" "$prev" || echo '框架规则回滚失败' >&2; fi
    rm -rf "$work"
}
trap rollback EXIT
printf '%s\n' "$mask" > "$SYS/query_mask"
[ "$(cat "$SYS/query_mask")" = "$mask" ] || exit 12
settings put global "$KEY" "$boot:$mask"
[ "$(settings get global "$KEY")" = "$boot:$mask" ] || exit 13
mv -f "$work/new" "$cfg"
trap 'rm -rf "$work"' EXIT
echo OK
