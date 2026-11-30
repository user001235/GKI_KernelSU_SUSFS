# KGSL Shadow Page Isolation v1.2.0 (Android GKI 6.6 LKM + KernelSU)

基于实机 `kgsl_shadow_report.txt` 与真实 `msm_kgsl.ko` 反汇编验证的**安全精简版** SM8750 `/dev/kgsl-3d0` memstore 私有影子页隔离方案。

## v1.2.0 安全架构变更（消除内核审计隐患）

1. **单一已证实映射路径 + 原生引用计数安全**：
   - 反汇编实机 `msm_kgsl.ko` 证实，SM8750 离散 memstore 缺页路径为 `kgsl_memstore_vm_fault → kgsl_paged_vmfault → vm_insert_page(vma, addr, page)`。
   - v1.2.0 移除所有不走页引用计数的特殊 PFN Hook（`vmf_insert_pfn_prot`/`remap_pfn_range_notrack`），**仅拦截 `vm_insert_page`**。
   - 每一页由 `vm_insert_page` 内部自动 `get_page()` 持有 PTE 引用，本模块仅持有 1 份自身引用并在 `exit_mmap` 或 `module_exit` 时通过 `put_page()` 释放自身那 1 份——Linux MM 从机制上保证只要还有任何 PTE 指向该页，物理页绝不会被提前释放（即使运行中 `rmmod` 也不会 UAF）。
2. **彻底消除 `ioctl` 用户态二次读取（Zero TOCTOU）**：
   - 完全移除 `vfs_ioctl` 的 `copy_from_user_nofault` 用户态缓冲区重读，普通应用无法通过并发篡改缓冲区污染 `shadow_pgoff`/`shadow_size` 或伪造上下文槽位。
   - 几何参数仅由模块加载参数与 `0500/0200` root 独占的 `/proc/kgsl_shadow_iso/ctl` 控制。
3. **Kleaf 构建与安装检查**
   - `pr-356` 上的 Android 15 GKI 6.6 LTS / KernelSU / 4 KB 构建使用同一个 Kleaf 内核目标编译 KGSL 和 Path Shield。补丁版本从 LTS 内核源码的 `Makefile` 读取。
   - CI 核对 KGSL 模块的 vermagic 和同次编译的内核镜像版本，并在 `*-KGSLShadowIso` 中上传 `kgsl_shadow_iso.ko` 和 `kgsl_shadow_iso_ksu_v1.2.0.zip`。
   - `customize.sh` 通过 KernelSU 的 BusyBox 检查设备架构和 Linux 6.6 版本。

## 实机验证

刷入并重启后，在 MT 管理器终端以 root 运行：

```sh
sh /data/adb/modules/kgsl_shadow_iso/verify_kgsl_iso.sh
```

确认 `UID=0` 仍可读到真实 memstore 槽位、`UID=10000` 显示 `non_zero_slots=0 active_300ms=[]` 且 `/proc/kgsl_shadow_iso/status` 中 `hits_vm_insert_page` 递增即可。
