#!/system/bin/sh
[ -s "$MODPATH/bin/hma_prio_sync" ] || abort "缺少同步程序"
[ -s "$MODPATH/hma_prio_shield.ko" ] || abort "缺少 KO"
set_perm "$MODPATH/bin/hma_prio_sync" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

# Preserve the existing local preference during a staged KernelSU update.
old=/data/adb/modules/hma_prio_shield/config.conf
if [ -f "$old" ] && [ ! -L "$old" ] && [ ! "$old" -ef "$MODPATH/config.conf" ]; then
    cp "$old" "$MODPATH/config.conf" || abort "保留原配置失败"
fi
set_perm "$MODPATH/config.conf" 0 0 0644
