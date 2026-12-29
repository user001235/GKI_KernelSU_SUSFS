#!/system/bin/sh
[ -s "$MODPATH/bin/hma_prio_sync" ] || abort "缺少同步程序"
[ -s "$MODPATH/hma_prio_shield.ko" ] || abort "缺少 KO"
set_perm "$MODPATH/bin/hma_prio_sync" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
