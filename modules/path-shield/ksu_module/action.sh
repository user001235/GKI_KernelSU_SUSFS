#!/system/bin/sh
# action.sh (v4.0.2) - 失败保护热重载（含系统应用位图刷新）
MODDIR=${0%/*}
BB="/data/adb/ksu/bin/busybox"
CONF="$MODDIR/rules.conf"
PROC="/proc/path_shield"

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

write_proc "enable 0" || exit 1
if ! "$BB" grep -q '^policy: errno_only$' "$PROC" ||
   ! "$BB" grep -q '^errno_mask: EACCES EPERM ENOTDIR$' "$PROC" ||
   ! "$BB" grep -q '^diagnostic_mask: EEXIST EISDIR ENOTEMPTY EBUSY EOVERFLOW$' "$PROC"; then
    echo "[!] 当前仍是旧版 KO，请重启加载 v4.0.2。"
    exit 1
fi
if ! "$BB" grep -q '^registration_state: COMPLETE$' "$PROC"; then
    "$BB" cat "$PROC"
    echo "[!] 探针注册不完整，保持原内核返回。"
    exit 1
fi

if [ -f "$CONF" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(echo "$line" | "$BB" tr -d '\r' | "$BB" sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$trimmed" ] && continue
        case "$trimmed" in
            \#*|exempt_system_apps\ *|exempt_pkg\ *|exempt\ *) continue ;;
            include_eperm\ *|include_enotdir\ *|add\ *|del\ *|clear)
                echo "[!] 忽略旧版规则: $trimmed"
                ;;
            enable\ *)
                FINAL_ENABLE=$(echo "$trimmed" | "$BB" awk '{print $2}')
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

if ! sh "$MODDIR/sync_exempt.sh"; then
    echo "[!] 系统应用与手动豁免位图同步失败"
    FAIL_CNT=$((FAIL_CNT + 1))
fi

if [ "$FAIL_CNT" -gt 0 ]; then
    echo "enable 0" > "$PROC" 2>/dev/null
    echo ""
    "$BB" cat "$PROC"
    echo ""
    echo "[!] 有 $FAIL_CNT 条规则写入失败，已保持停用 (enable 0) 以防半残配置生效，请修正 rules.conf 后重试！"
    exit 1
fi

write_proc "enable $FINAL_ENABLE" || exit 1
echo ""
"$BB" cat "$PROC"
echo ""
echo "[+] 已全部成功重载配置与系统应用豁免位图: $CONF"
exit 0
