# KGSL 私有影子页隔离 v1.6.2 (Android GKI 6.6 LKM + KernelSU)

基于实机 `kgsl_shadow_report.txt`、真实 `msm_kgsl.ko` 反汇编与实机 tombstone 定位结果打磨的 **SM8750 `/dev/kgsl-3d0` memstore 私有影子页隔离**完整工程。

## v1.6.2 核心特性

默认按 AppID 放行系统应用，包括更新到 /data/app 的系统应用。

1. **内核态自上下文自适应同步（零 TOCTOU、无竞态）**：
   - 钩住 `msm_kgsl` 的 `kgsl_ioctl_drawctxt_create` / `kgsl_ioctl_drawctxt_destroy`（第 3 参数 `x2` 为驱动内核栈副本，不重读用户态缓冲区）与 `kgsl_ioctl_gpu_command`。
   - 仅将每个隔离进程自己的 40 字节 `drawctxt_id` 槽位（含 40B 跨 4KB 页拆分）经 `memcmp` 脏检查后同步到其私有影子页；系统与其他应用的槽位（如 slot 2）恒为 0。
   - **活跃 4ms → 空闲指数退避至 250ms（4Hz）**：存在受跟踪上下文时空闲降频至 250ms（保证等待外部 fence 延迟完成的 GPU 任务绝不漏同步），无活跃上下文时彻底停表；新 GPU 提交与定时器回调统一使用 `timer_reduce()`，杜绝并发提交被回调拉回 250ms 的竞态。
2. **全链路引用计数与并发卸载安全**：
   - `timer_ready` 启动门控（全部探针注册完成后才允许启表）；缓存的 `orig_shadow_pages[]` 持有显式 `get_page()` 引用并在 `del_timer_sync()` 之后释放。
   - `exit_mmap` 先于 `vm_insert_page` 注册；`vm_insert_page` `kretprobe` (`maxactive=512`) 在途 `get_page()` 锁引用 + `synchronize_rcu()` 卸载等待屏障；OOM 只读 `fallback_zero_page` fail-closed 兜底；延迟释放每批 32 个指针控栈。
3. **Kleaf 与独立构建双兼容 + 全中文配置**：
   - `src/Makefile` 原生支持 Kleaf (`KERNEL_SRC` / `M=`) 与独立编译，`src/Kbuild` 已移除 `-Wextra`，模块不签名，`customize.sh` 仅核对 Linux 6.6 内核并直连 `/data/adb/ksu/bin/busybox`。

## pr-356 构建

选择 Android 15 GKI 6.6 LTS、KernelSU 和 4 KB 页，Kleaf 会随内核构建 Path Shield、KGSL 和 CPU Clock Shield。CI 核对 KGSL 的 vermagic 与当次内核版本，并将 `kgsl_shadow_iso.ko` 和 `kgsl_shadow_iso_ksu_v1.6.2.zip` 上传到 `*-KGSLShadowIso`。
