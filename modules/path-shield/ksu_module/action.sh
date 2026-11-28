#!/system/bin/sh
# action.sh - KernelSU 管理器“操作”按钮：热重载 rules.conf（兼容 CRLF，支持 exempt_pkg）

MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/rules.conf"
PROC="/proc/path_shield"
PKG_LIST="/data/system/packages.list"

if [ ! -e "$PROC" ]; then
    echo "[!] path_shield 模块尚未加载，请查看 $MODDIR/logs/service.log"
    exit 1
fi

echo "clear" > "$PROC" 2>/dev/null
echo "clear_exempt" > "$PROC" 2>/dev/null

if [ -f "$CONF" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(echo "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$trimmed" ] && continue
        case "$trimmed" in
            \#*) continue ;;
            exempt_pkg\ *)
                pkg=$(echo "$trimmed" | "$BB" awk '{print $2}')
                if [ -n "$pkg" ] && [ -r "$PKG_LIST" ]; then
                    uid=$("$BB" awk -v p="$pkg" '$1 == p {print $2; exit}' "$PKG_LIST")
                    if [ -n "$uid" ]; then
                        echo "exempt $uid" > "$PROC" 2>/dev/null
                        echo "[+] 已豁免包名: $pkg (uid=$uid)"
                    fi
                fi
                ;;
            *)
                echo "$trimmed" > "$PROC" 2>/dev/null
                ;;
        esac
    done < "$CONF"
    echo "[+] 已重新载入规则配置: $CONF"
fi

echo ""
"$BB" cat "$PROC"
exit 0
