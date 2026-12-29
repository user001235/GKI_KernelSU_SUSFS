# hma-prio-shield — 专为 `user001235/GKI_KernelSU_SUSFS` (Kleaf GKI 6.6) 打造的 HMA 优先级 UID 内核护盾

可直接放入 `user001235/GKI_KernelSU_SUSFS` 的 `modules/hma-prio-shield/` 目录，与仓库内现有的 `path-shield`、`kgsl-shadow-iso`、`cpuclock-shield` 采用完全一致的 **Kleaf (`BUILD.bazel`) + GitHub Actions** 构建与打包方式。

## 目录结构（与本仓库完全对齐）

```text
modules/hma-prio-shield/
├── src/
│   ├── BUILD.bazel          # Kleaf kernel_module(name = "hma_prio_shield_lkm")
│   ├── Kbuild               # obj-m := hma_prio_shield.o
│   ├── Makefile             # Kleaf / out-of-tree make 构建入口
│   ├── hma_prio_uapi.h      # Generic Netlink UAPI (2048x10000)
│   ├── hma_prio_policy.h    # RCU 无锁 O(1) 紧凑位图矩阵声明
│   ├── hma_prio_policy.c    # User 0 零除法快路径 + RCU 位图矩阵实现
│   └── hma_prio_main.c      # 4 路 kretprobe + Generic Netlink 控制面
├── userspace/
│   ├── build.py             # NDK r27c 编译脚本
│   ├── hma_prio_sync.cpp    # 零依赖 inotify 同步守护进程
│   └── tests/policy_logic_test.cpp
└── ksu_module/
    ├── bin/hma_prio_sync    # 构建产物，源码包不含此文件
    ├── module.prop
    ├── service.sh
    ├── action.sh
    ├── config.conf
    ├── customize.sh         # 安装时修复同步程序和脚本的执行权限
    └── uninstall.sh
```

## 接入 `user001235/GKI_KernelSU_SUSFS` 的最小改动（供 GPT 直接集成）

`Makefile` 优先使用 Kleaf 提供的 `KERNEL_SRC`、`M`、`O` 和工具链参数；
独立编译时必须指定匹配的 GKI 内核 `KDIR`（分离输出目录时同时提供 `O`）。
模块签名、符号版本和安装路径由目标内核构建流程管理，不使用编译机的内核头文件。

### 1. `.github/actions/build-kernel/action.yml`
参照 `build_cpuclock_shield` 新增：
- **inputs**：
  ```yaml
    build_hma_prio_shield:
      description: 'Also build the HMA Priority UID Shield external module with Kleaf'
      required: false
      default: 'false'
  ```
- **outputs**：
  ```yaml
    hma_prio_shield_ko:
      description: 'Absolute path of the HMA Priority UID Shield module when built'
      value: ${{ steps.kleaf.outputs.hma_prio_shield_ko }}
  ```
- **kleaf step env & targets**：
  ```yaml
        env:
          BUILD_HMA_PRIO_SHIELD: ${{ inputs.build_hma_prio_shield }}
  ```
  ```bash
        if [ "$BUILD_HMA_PRIO_SHIELD" = "true" ]; then
          mkdir -p hma_prio_shield
          cp -r "$GITHUB_WORKSPACE/modules/hma-prio-shield/src/." hma_prio_shield/
          TARGETS+=(//hma_prio_shield:hma_prio_shield_lkm)
        fi
  ```
  构建完成后输出路径：
  ```bash
        if [ "$BUILD_HMA_PRIO_SHIELD" = "true" ]; then
          ko="$PWD/bazel-bin/hma_prio_shield/hma_prio_shield_lkm/hma_prio_shield.ko"
          if [ ! -s "$ko" ]; then
            echo "::error::Kleaf did not produce $ko"
            exit 1
          fi
          echo "hma_prio_shield_ko=$ko" >> "$GITHUB_OUTPUT"
        fi
  ```

### 2. `.github/workflows/build.yml`
382 分支已接入 NDK r27c：在打包步骤前安装工具链，并将安装路径作为
`ANDROID_NDK_HOME` 传给 `userspace/build.py`。同步程序每次由当前源码重建，
不再保存或打包仓库中的旧版预编译二进制。构建产物为
`hma_prio_shield.ko` 和 `hma_prio_shield_ksu_v1.0.16.zip`。

1. 在 `uses: ./.github/actions/build-kernel` 的 `with:` 中增加：
   ```yaml
   build_hma_prio_shield: ${{ inputs.version == 'android15-6.6' && inputs.os_patch_level == 'lts' && inputs.root_flavor == 'kernelsu' }}
   ```
2. 参照 `Verify and pack KGSL Shadow Page Isolation` 增加打包与上传步骤：
   ```yaml
      - name: Verify and pack HMA Priority UID Shield
        if: steps.kernel-build.outputs.hma_prio_shield_ko != ''
        shell: bash
        env:
          HMA_PRIO_SHIELD_KO: ${{ steps.kernel-build.outputs.hma_prio_shield_ko }}
        run: |
          set -euo pipefail
          expected_release="6.6.$SUBLEVEL"
          kernel_release=$(LC_ALL=C strings AnyKernel3/Image | awk '/^Linux version / && !found {print $3; found = 1}')
          vermagic=$(modinfo -F vermagic "$HMA_PRIO_SHIELD_KO")
          if [[ "$kernel_release" != "$expected_release" && "$kernel_release" != "$expected_release"[-+]* ]] ||
             [[ "${vermagic%% *}" != "$kernel_release" ]]; then
            echo "::error::HMA Priority Shield vermagic '$vermagic' must match kernel image release '$kernel_release'."
            exit 1
          fi
          artifact_dir="$RUNNER_TEMP/hma-prio-shield"
          stage=$(mktemp -d)
          trap 'rm -rf "$stage"' EXIT
          mkdir -p "$artifact_dir"
          install -m 0644 "$HMA_PRIO_SHIELD_KO" "$artifact_dir/hma_prio_shield.ko"
          python3 modules/hma-prio-shield/userspace/build.py
          test -s modules/hma-prio-shield/ksu_module/bin/hma_prio_sync
          cp -r modules/hma-prio-shield/ksu_module/. "$stage/"
          install -m 0644 "$artifact_dir/hma_prio_shield.ko" "$stage/hma_prio_shield.ko"
          chmod 0755 "$stage"/*.sh "$stage/bin/hma_prio_sync"
          chmod 0644 "$stage/module.prop" "$stage/config.conf"
          (cd "$stage" && zip -qr9 "$artifact_dir/hma_prio_shield_ksu_v1.0.16.zip" .)

      - name: Upload HMA Priority UID Shield artifacts
        if: steps.kernel-build.outputs.hma_prio_shield_ko != ''
        uses: actions/upload-artifact@v7
        with:
          name: ${{ steps.extract.outputs.file_name }}-HmaPrioShield
          path: ${{ runner.temp }}/hma-prio-shield/
          if-no-files-found: error
   ```
