#!/system/bin/sh
# action.sh - 零空窗 + 失败保护热重载：任一规则写入失败则保持停用 (enable 0) 并返回失败

MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/rules.conf"
PROC="/proc/path_shield"
PKG_LIST="/data/system/packages.list"

if [ ! -w "$PROC" ]; then
    echo "[!] path_shield 模块尚未加载或 $PROC 不可写，请查看 $MODDIR/logs/service.log"
    exit 1
fi

FAIL_CNT=0
FINAL_ENABLE="1"

write_proc() {
    if ! err=$(echo "$1" 2>&1 > "$PROC"); then
        echo "[!] 写入失败 [$1]: $err"
        FAIL_CNT=$((FAIL_CNT + 1))
        return 1
    fi
    return 0
}

# 1. 先暂停拦截，避免清空豁免到重加豁免之间的空窗期
write_proc "enable 0"
write_proc "clear"
write_proc "clear_exempt"

# 2. 逐条应用配置并精确校验结果
if [ -f "$CONF" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(echo "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$trimmed" ] && continue
        case "$trimmed" in
            \#*) continue ;;
            enable\ *)
                FINAL_ENABLE=$(echo "$trimmed" | "$BB" awk '{print $2}')
                ;;
            exempt_pkg\ *)
                pkg=$(echo "$trimmed" | "$BB" awk '{print $2}')
                if [ -n "$pkg" ] && [ -r "$PKG_LIST" ]; then
                    uid=$("$BB" awk -v p="$pkg" '$1 == p {print $2; exit}' "$PKG_LIST")
                    if [ -n "$uid" ]; then
                        write_proc "exempt $uid" && echo "[+] 已豁免包名: $pkg (uid=$uid)"
                    else
                        echo "[i] 未安装豁免包名（已跳过）: $pkg"
                    fi
                fi
                ;;
            *)
                write_proc "$trimmed"
                ;;
        esac
    done < "$CONF"
else
    echo "[!] 未找到配置文件: $CONF"
    FAIL_CNT=$((FAIL_CNT + 1))
fi

# 3. 失败保护：只要有任意规则写入失败，保持停用 (enable 0) 并返回非 0，不启用不完整配置
if [ "$FAIL_CNT" -gt 0 ]; then
    echo "enable 0" > "$PROC" 2>/dev/null
    echo ""
    "$BB" cat "$PROC"
    echo ""
    echo "[!] 有 $FAIL_CNT 条规则写入失败，已保持停用 (enable 0) 以防半残配置生效，请修正 rules.conf 后重试！"
    exit 1
fi

write_proc "enable $FINAL_ENABLE"

echo ""
"$BB" cat "$PROC"
echo ""

if [ "$FAIL_CNT" -gt 0 ]; then
    echo "[!] 开启总开关失败，模块仍处于停用状态！"
    exit 1
fi

echo "[+] 已全部成功重载配置: $CONF"
exit 0
