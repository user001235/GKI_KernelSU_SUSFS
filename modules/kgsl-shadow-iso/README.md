# KGSL 私有影子页隔离 v1.4.0 (Android GKI 6.6 LKM + KernelSU)

基于实机 `kgsl_shadow_report.txt`、真实 `msm_kgsl.ko` 反汇编与实机 tombstone 定位结果打磨的 **SM8750 `/dev/kgsl-3d0` memstore 私有影子页隔离**完整工程。

## v1.4.0 核心升级

1. **内核态自上下文槽位同步（根治 Skia Vulkan 帧回调堆积闪退，零 TOCTOU）**：
   - 钩住 `msm_kgsl` 的 `kgsl_ioctl_drawctxt_create` 与 `kgsl_ioctl_drawctxt_destroy`（第 3 参数 `x2` 为驱动内核栈副本，**不重读任何用户态缓冲区**），精准记录每个隔离进程自己创建的 `drawctxt_id`。
   - 从 `vm_insert_page` 入口记录原始 memstore 物理页，并通过轻量 4ms 定时器（仅在存在隔离进程时运行，空闲零唤醒）**只同步每个进程自己的 40 字节槽位**（支持 40B 跨 4KB 页边界拆分）到其私有影子页；系统与其他应用的槽位（如 slot 2）恒为 0。
2. **保留全部 v1.3.0 内核并发与安全加固**：
   - `exit_mmap` 先于 `vm_insert_page` 注册；`vm_insert_page` `kretprobe` (`maxactive=512`) 在途 `get_page()` 锁引用 + `synchronize_rcu()` 卸载等待屏障；OOM 只读 `fallback_zero_page` fail-closed 兜底；延迟释放每批 32 个指针控栈；`Kbuild` 移除 `-Wextra` 兼容 GKI `-Werror`。
3. **全中文模块介绍与配置说明**：
   - `ksu_module/module.prop` 与 `ksu_module/config.conf` 均提供清晰中文说明，支持默认全局第三方隔离、白名单指定包名、黑名单放行以及 `SYNC_OWN_CTX` 开关。

## pr-356 构建

选择 Android 15 GKI 6.6 LTS、KernelSU 和 4 KB 页，Kleaf 会同时构建 Path Shield 和 KGSL。CI 核对 KGSL 的 vermagic 与当次内核版本，并将 `kgsl_shadow_iso.ko` 和 `kgsl_shadow_iso_ksu_v1.4.0.zip` 上传到 `*-KGSLShadowIso`。
