# HMA Prio Shield 1.0.19 R4_b17_v4

本目录接入用户上传的 `hma_prio_shield_v1.0.19_R4_b17_v4_src.zip`，用于
`user001235/GKI_KernelSU_SUSFS` 的 `gki-6.6-382-modules-v2` 分支。
上传包内的 27 个文件原样同步；模块版本保留 `v1.0.19`、`versionCode=119`。

## 本次接入

上传包内 27 个文件逐字节同步，包含内核、用户态、脚本和测试。
v4 移除用户态同步程序对 `module.prop` 描述的动态改写，
同步和退出过程均保留模块描述原文。
KernelSU 执行按钮仍调用 `refresh` 和 `status`，显示刷新结果与当前内核状态。
后台规则同步和 v3 的目录监听修复继续保留。
模块自带版本仍为 `v1.0.19`、`versionCode=119`。

上传包的 `tests/test_sync.py` 仍有 `user_de` 路径重复替换问题。
接入保留上传文件原文，前一轮已单独验证该目录的动态增删和连续替换。
完整目标内核编译与设备运行验证仍待执行。

## 保留的 GKI 6.6 兼容更新

- 内核侧取消 `iterate_dir()` 目录扫描；常见 Android 用户 ID、用户态发现的 ID
  和当前策略中的用户 ID 合并去重后，用于刷新目录保护。
- 同步程序扫描 `/data/user`、`/data/user_de` 和 `/data/misc/profiles/cur`，通过
  新增的 `HMA_PRIO_ATTR_USER_IDS` 属性提交最多 64 个 Android 用户 ID。
- 声明 `VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver` 命名空间，
  配合 GKI 6.6 的 VFS 符号导出要求。
- 内核与同步程序使用同一份更新后的 UAPI，并在同一次构建中配套打包。

## 构建与打包

现有 `.github/actions/build-kernel/action.yml` 将 `src/` 复制到内核工作区的
`hma_prio_shield/`，通过 `//hma_prio_shield:hma_prio_shield_lkm` 构建独立 KO。
`BUILD.bazel` 和 `Kbuild` 均包含四个编译单元：

| 文件 | 职责 |
| --- | --- |
| `hma_prio_main.c` | 优先级接口与 Generic Netlink 控制面 |
| `hma_prio_policy.c` | 规则、包名与 APK 索引 |
| `hma_prio_tag.c` | 隔离进程归属跟踪 |
| `hma_prio_dir.c` | 目录规则与元数据处理 |

`Makefile` 优先使用 Kleaf 提供的 `KERNEL_SRC`、`M`、`O` 及目标工具链；
签名、符号版本和安装路径沿用目标内核设置。独立调用 make 时指定匹配的
`KDIR`，分离输出目录时同时指定 `O`。

`.github/workflows/build.yml` 在 `android15-6.6`、`lts`、`kernelsu` 组合下
启用该模块。打包前校验 KO 的 vermagic 与内核 Image 中的 release 一致，
再使用 NDK r27c 从当前 `userspace/hma_prio_sync.cpp` 重建同步程序。
构建产物为：

- `hma_prio_shield.ko`
- `hma_prio_shield_ksu_v1.0.19-R4-b17-v4.zip`

ZIP 包含 `ksu_module/` 内的脚本、配置、同步程序和当前 KO。
`customize.sh` 在 KernelSU 分阶段升级时保留原 `config.conf`。

## 本地检查

在仓库根目录检查外置模块构建包装：

```sh
python3 .github/scripts/test_hma_prio_kbuild.py
```

在本模块目录逐个运行上传包内的宿主机回归脚本：

```sh
for test in tests/test_*.py; do
    python3 "$test" || exit 1
done
g++ -std=c++17 -Wall -Wextra -Werror -Isrc userspace/tests/policy_logic_test.cpp -o /tmp/hma-policy-test
/tmp/hma-policy-test
```

这些检查使用宿主机编译器和模拟数据。完整 KO 编译由目标 GKI Kleaf 流程执行；
内核构建继续由用户手动启动。
