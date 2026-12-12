#!/usr/bin/env bash
# pack_ksu.sh - 将编译好的 path_shield.ko 与 KernelSU 模块文件打包为可刷入的 ZIP
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KO_PATH="${1:-$ROOT_DIR/src/path_shield.ko}"
OUT_ZIP="${2:-$ROOT_DIR/path_shield_lkm_ksu.zip}"

if [ ! -f "$KO_PATH" ]; then
    echo "ERROR: 未找到内核模块 $KO_PATH，请先编译生成 path_shield.ko"
    exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -r "$ROOT_DIR/ksu_module/." "$STAGE_DIR/"
cp "$KO_PATH" "$STAGE_DIR/path_shield.ko"
chmod 0755 "$STAGE_DIR"/*.sh
chmod 0644 "$STAGE_DIR/module.prop" "$STAGE_DIR/rules.conf" "$STAGE_DIR/path_shield.ko"

rm -f "$OUT_ZIP"
(cd "$STAGE_DIR" && zip -r9 "$OUT_ZIP" .)

echo "[+] 已生成 KernelSU 可刷入模块: $OUT_ZIP"
