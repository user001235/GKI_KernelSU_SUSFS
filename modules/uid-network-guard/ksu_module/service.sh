#!/system/bin/sh
MODDIR=${0%/*}
BB=/data/adb/ksu/bin/busybox
BASE=/data/adb/uid_network_query_v3
if [ ! -d /sys/module/uid_network_guard ]; then
    insmod "$MODDIR/uid_network_guard.ko" || { log -p e -t UidNetworkGuard 'KO load failed'; exit 1; }
fi
[ -r /sys/module/uid_network_guard/parameters/query_mask ] || { log -p e -t UidNetworkGuard 'Incompatible KO, reboot with 0.3.1'; exit 1; }
[ -x "$BB" ] || { log -p e -t UidNetworkGuard 'KernelSU BusyBox missing'; exit 1; }
bootid=$(cat /proc/sys/kernel/random/boot_id) || exit 1
# Check cheap file metadata only. Rescan PMS on changes and retry failed scans.
(
    last=''
    while [ -e "$MODDIR/module.prop" ] && [ -d /sys/module/uid_network_guard ]; do
        if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
            "$BB" sh "$MODDIR/guard.sh" query-v3 off >/dev/null && break
        elif [ -e "$BASE/off.pending" ]; then
            "$BB" sh "$MODDIR/guard.sh" query-v3 retry >/dev/null || log -p w -t UidNetworkGuard 'Allow-all retry pending'
            last=''
        elif [ -s "$BASE/config" ] && [ "$("$BB" head -n 1 "$BASE/config")" = "$bootid" ]; then
            stamp=$("$BB" stat -c '%i:%s:%Y' /data/system/packages.list /data/system/users/0/package-restrictions.xml 2>/dev/null)
            if [ -z "$stamp" ] || [ "$last" != "$stamp" ]; then
                if "$BB" sh "$MODDIR/guard.sh" query-v3 sync >/dev/null; then last=$stamp
                else log -p w -t UidNetworkGuard 'Package refresh failed, retrying'; fi
            fi
        else
            last=''
        fi
        sleep 15
    done
) </dev/null >/dev/null 2>&1 &
