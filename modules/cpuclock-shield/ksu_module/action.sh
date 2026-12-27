#!/system/bin/sh
# POSIX CPU Clock Shield v1.2.5 - KernelSU Action button（严格失败保护：同步失败时拒绝启用）
MODDIR="${0%/*}"
BB="${BB:-/data/adb/ksu/bin/busybox}"
PARAM_DIR="${PARAM_DIR:-/sys/module/cpuclock_shield/parameters}"
CONF="$MODDIR/config.conf"

if [ ! -r "$MODDIR/watcher_lib.sh" ]; then
    echo "[x] 监听库文件缺失: $MODDIR/watcher_lib.sh"
    exit 1
fi
if [ -e "$CONF" ] && [ ! -r "$CONF" ]; then
    echo "[x] 配置文件不可读"
    exit 1
fi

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

# 准备启用 (1) 前，必须先实时同步系统应用位图成功；若同步失败则绝不启用，防止误伤系统 App
if [ "$TARGET_VAL" -eq 1 ]; then
    if ! sh "$MODDIR/sync_exempt.sh" live; then
        echo "[x] 同步系统应用放行位图失败（PMS 查询失败或无结果），已拒绝启用以防误伤系统应用！"
        exit 1
    fi
fi

if ! printf '%s\n' "$TARGET_VAL" > "$PARAM_DIR/enabled" 2>/dev/null; then
    echo "[x] 写入内核参数失败: $PARAM_DIR/enabled"
    exit 1
fi

ACTUAL_ENABLED=$("$BB" cat "$PARAM_DIR/enabled" 2>/dev/null)
if ! printf '%s\n' "$ACTUAL_ENABLED" | "$BB" grep -Eq "$EXPECT_REGEX"; then
    echo "[x] 内核状态回读校验失败: 期望=${TARGET_VAL}, 实际='${ACTUAL_ENABLED}'"
    exit 1
fi

# Always report partial success after the kernel has changed state.
CONF_TMP="$CONF.tmp.$$"
trap '"$BB" rm -f "$CONF_TMP"' EXIT
save_config() {
    if [ -r "$CONF" ]; then
        "$BB" awk -v value="$TARGET_VAL" '
            /^[[:space:]]*ENABLED=/ { if (!seen++) print "ENABLED=" value; next }
            { print }
            END { if (!seen) print "ENABLED=" value }
        ' "$CONF" > "$CONF_TMP" || return 1
    else
        printf 'ENABLED=%s\n' "$TARGET_VAL" > "$CONF_TMP" || return 1
    fi
    "$BB" mv -f "$CONF_TMP" "$CONF"
}
save_config || {
    echo "[!] 内核状态已变更，但配置保存失败，重启后可能恢复旧值"
    exit 1
}
EXEMPT_SYSTEM_APPS=1
EXEMPT_PKGS=""
. "$CONF"
PIDFILE="$MODDIR/logs/watcher.pid"
. "$MODDIR/watcher_lib.sh"
if [ "$TARGET_VAL" = 1 ] && { [ "$EXEMPT_SYSTEM_APPS" = 1 ] || [ -n "$EXEMPT_PKGS" ]; }; then
    start_watcher || {
        echo "[!] 已启用并保存，但监听启动失败，应用变更后需手动刷新"
        exit 1
    }
else
    stop_watcher
fi

CUR_UID_MIN=$("$BB" cat "$PARAM_DIR/uid_min" 2>/dev/null)
CUR_EXEMPT_CNT=$("$BB" cat "$PARAM_DIR/exempt_count" 2>/dev/null)
CUR_BLOCKED=$("$BB" cat "$PARAM_DIR/blocked_count" 2>/dev/null)

echo "========================================"
echo "POSIX CPU Clock Shield v1.2.5 状态切换成功"
echo "----------------------------------------"
echo "当前状态     : $NEW_STATE (内核实测: $ACTUAL_ENABLED)"
echo "拦截 AppID ≥ : ${CUR_UID_MIN:-10000}"
echo "已放行 AppID : ${CUR_EXEMPT_CNT:-0} 个（含系统分区及 /data/app 更新的系统应用）"
echo "累计拦截数   : ${CUR_BLOCKED:-0}"
echo "========================================"
