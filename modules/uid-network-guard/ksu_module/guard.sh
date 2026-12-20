#!/system/bin/sh
# Run via KernelSU BusyBox sh. One serialized writer for UI and package changes.
set -eu
umask 077
MODDIR=${0%/*}
BASE=/data/adb/uid_network_query_v3
SYS=/sys/module/uid_network_guard/parameters
BB=/data/adb/ksu/bin/busybox
KEY=uid_network_query_v3
[ "${1:-}" = query-v3 ] || { echo '请使用 0.3.0 查询管理器' >&2; exit 15; }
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
case "$mode" in
    list|off) ;;
    sync) [ "$current" = on ] || exit 0 ;;
    on) IFS= read -r expected; cat > "$work/saved" ;;
    *) exit 2 ;;
esac
[ -r "$SYS/query_mask" ] || { echo '未加载 UID Network Guard KO' >&2; exit 5; }
old=$(cat "$SYS/query_mask")
valid() {
    [ "${#1}" = 2500 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1;; esac
}
valid "$old" || exit 5
printf '%s\n' "$bootid" > "$work/new"
cat "$work/saved" >> "$work/new"
if [ "$mode" = off ]; then
    mask=$(run_awk 'BEGIN {for(i=0;i<2500;i++)printf "0"}')
else
    cmd package list packages -s -U --user 0 > "$work/system"
    cmd package list packages -3 -U --user 0 > "$work/third"
    cmd package query-services --components --user 0 -a android.net.VpnService > "$work/vpn"
    : > "$work/rows"
    mask=$(run_awk -v cfg="$work/new" -v vpn="$work/vpn" -v sys="$work/system" \
        -v third="$work/third" -v rows="$work/rows" -v removed="$work/removed" -v mode="$mode" \
        -f "$MODDIR/policy.awk" "$work/new" "$work/vpn" "$work/system" "$work/third") || {
        echo '系统应用或 VPN 清单校验失败，已保留原规则' >&2; exit 6; }
    if [ "$mode" = list ]; then
        echo "STATE $current $(cat "$SYS/denied_queries") $old"
        cat "$work/rows"
        exit 0
    fi
    if [ "$mode" = on ] && [ "$mask" != "$expected" ]; then
        echo '应用清单已变化，请刷新后重新确认' >&2; exit 7
    fi
    if [ -e "$work/removed" ]; then mode=off; : > "$work/saved"; fi
fi
valid "$mask" || exit 8
if [ "$mode" = off ]; then
    echo off > "$work/new"
    cat "$work/saved" >> "$work/new"
    # Recovery does not depend on a working package scan or Settings provider.
    printf '%s\n' "$mask" > "$SYS/query_mask"
    [ "$(cat "$SYS/query_mask")" = "$mask" ] || exit 9
    mv -f "$work/new" "$cfg"
    settings delete global "$KEY" >/dev/null
    [ "$(settings get global "$KEY")" = null ] || exit 10
    echo OK
    exit 0
fi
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
