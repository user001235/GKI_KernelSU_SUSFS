#!/system/bin/sh
# Loading alone activates no restrictions. No policy is restored at boot.
MODDIR=${0%/*}
if [ ! -d /sys/module/uid_network_guard ]; then
    insmod "$MODDIR/uid_network_guard.ko" || { log -p e -t UidNetworkGuard 'KO load failed'; exit 1; }
fi
