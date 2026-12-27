#!/system/bin/sh
# KernelSU customize.sh for kgsl_shadow_iso
# Uses /data/adb/ksu/bin/busybox directly (no Magisk/APatch fallbacks).

BB="/data/adb/ksu/bin/busybox"
OLD_CONF="/data/adb/modules/kgsl_shadow_iso/config.conf"

ui_print "=========================================="
ui_print "  KGSL Shadow Page Isolation (GKI 6.6)"
ui_print "=========================================="

# 1. Architecture check
if [ "$ARCH" != "arm64" ]; then
    abort "! Unsupported architecture: $ARCH (arm64 required)"
fi

# 2. Check real kernel version via /proc/version (safe even when SUSFS spoofs uname -r)
KVER="$("$BB" cat /proc/version 2>/dev/null)"
ui_print "- Real /proc/version:"
ui_print "  $("$BB" printf '%s' "$KVER" | "$BB" cut -c1-80)"

case "$KVER" in
    *"Linux version 6.6."*)
        ui_print "- Kernel 6.6 verified."
        ;;
    *)
        abort "! Unsupported kernel: Linux 6.6 required."
        ;;
esac

# 3. Verify KGSL device node
if [ -c /dev/kgsl-3d0 ]; then
    ui_print "- Found /dev/kgsl-3d0"
else
    ui_print "! Warning: /dev/kgsl-3d0 not present at install time."
fi

# 4. Verify LKM binary exists
if [ ! -f "$MODPATH/kgsl_shadow_iso.ko" ]; then
    abort "! Missing kgsl_shadow_iso.ko in package. Build via GitHub Actions first."
fi

# 5. Preserve user config.conf on upgrade
if [ -f "$OLD_CONF" ]; then
    ui_print "- Preserving existing config.conf"
    "$BB" cp -af "$OLD_CONF" "$MODPATH/config.conf"
fi

# 6. Prepare log dir & permissions
"$BB" mkdir -p "$MODPATH/logs"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/sync_exempt.sh" 0 0 0755
set_perm "$MODPATH/watcher_cb.sh" 0 0 0755
set_perm "$MODPATH/watcher_daemon.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/verify_kgsl_iso.sh" 0 0 0755
set_perm "$MODPATH/kgsl_shadow_iso.ko" 0 0 0644
set_perm "$MODPATH/config.conf" 0 0 0644

ui_print "- Installation complete. Reboot to load kgsl_shadow_iso.ko."
