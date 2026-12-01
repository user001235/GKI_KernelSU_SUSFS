#!/system/bin/sh
# POSIX CPU Clock Shield - KernelSU Action button
MODDIR="${0%/*}"
BB="/data/adb/ksu/bin/busybox"
PARAM_DIR="/sys/module/cpuclock_shield/parameters"
CONF="$MODDIR/config.conf"

if ! "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
    echo "[!] cpuclock_shield 模块未加载，正在尝试加载..."
    sh "$MODDIR/post-fs-data.sh"
    if ! "$BB" grep -q '^cpuclock_shield ' /proc/modules 2>/dev/null; then
        echo "[x] 加载失败，请运行: dmesg | grep -i cpuclock_shield"
        exit 1
    fi
fi

if [ ! -r "$PARAM_DIR/enabled" ] || [ ! -w "$PARAM_DIR/enabled" ]; then
    echo "[x] 内核参数节点不可读写: $PARAM_DIR/enabled"
    exit 1
fi

CUR_ENABLED=$("$BB" cat "$PARAM_DIR/enabled" 2>/dev/null)
CUR_UID_MIN=$("$BB" cat "$PARAM_DIR/uid_min" 2>/dev/null)
CUR_EXEMPT=$("$BB" cat "$PARAM_DIR/exempt_uids" 2>/dev/null)
CUR_BLOCKED=$("$BB" cat "$PARAM_DIR/blocked_count" 2>/dev/null)

case "$CUR_ENABLED" in
    Y|y|1)
        TARGET_VAL=0
        EXPECT_REGEX='^(N|n|0)$'
        NEW_STATE="已暂停 (0)"
        ;;
    N|n|0)
        TARGET_VAL=1
        EXPECT_REGEX='^(Y|y|1)$'
        NEW_STATE="已启用 (1)"
        ;;
    *)
        echo "[x] 无法识别当前内核状态: '${CUR_ENABLED}'"
        exit 1
        ;;
esac

if ! printf '%s\n' "$TARGET_VAL" > "$PARAM_DIR/enabled" 2>/dev/null; then
    echo "[x] 写入内核参数失败: $PARAM_DIR/enabled (保持原状态: ${CUR_ENABLED})"
    exit 1
fi

ACTUAL_ENABLED=$("$BB" cat "$PARAM_DIR/enabled" 2>/dev/null)
if ! printf '%s\n' "$ACTUAL_ENABLED" | "$BB" grep -Eq "$EXPECT_REGEX"; then
    echo "[x] 内核状态回读校验失败: 期望=${TARGET_VAL}, 实际='${ACTUAL_ENABLED}'（未修改配置文件）"
    exit 1
fi

if [ -f "$CONF" ]; then
    SAVE_OK=1
    if "$BB" grep -q '^ENABLED=' "$CONF"; then
        "$BB" sed -i "s/^ENABLED=.*/ENABLED=${TARGET_VAL}/" "$CONF" 2>/dev/null || SAVE_OK=0
    else
        printf '\nENABLED=%s\n' "$TARGET_VAL" >> "$CONF" 2>/dev/null || SAVE_OK=0
    fi
    SAVED_VAL=$("$BB" awk -F= '/^ENABLED=/{v=$2} END{print v}' "$CONF" 2>/dev/null)
    if [ "$SAVE_OK" -ne 1 ] || [ "$SAVED_VAL" != "$TARGET_VAL" ]; then
        echo "[x] 内核已即时切换为 ${NEW_STATE}，但保存配置失败: $CONF (当前配置 ENABLED=${SAVED_VAL:-未知}，重启后将恢复旧配置)"
        exit 1
    fi
fi

echo "========================================"
echo "POSIX CPU Clock Shield 状态切换成功"
echo "----------------------------------------"
echo "当前状态   : $NEW_STATE (内核实测: $ACTUAL_ENABLED)"
echo "拦截 UID≥  : ${CUR_UID_MIN:-10000}"
echo "豁免 UID   : ${CUR_EXEMPT:-无}"
echo "累计拦截数 : ${CUR_BLOCKED:-0}"
echo "========================================"
