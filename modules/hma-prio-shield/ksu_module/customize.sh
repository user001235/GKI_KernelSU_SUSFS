#!/system/bin/sh
# 仅设置可执行权限，不做任何内核版本或签名拦截
set_perm "$MODPATH/bin/hma_prio_sync" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
