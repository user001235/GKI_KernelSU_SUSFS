# KGSL 私有影子页隔离 v1.7.3（Android GKI 6.6 LKM + KernelSU）

面向 SM8750、4 KiB 页和已核对的 msm_kgsl memstore ABI，默认 32768 字节、819 个完整 40 字节槽位。保留 v1.7.2 的五个探针、AppID 规则、自身上下文同步、跨页处理、引用计数、上下文 epoch 与 memstore 变化检测。

## v1.7.3 性能和稳定性

- **有页才同步**：区分所有已跟踪上下文与具有实际影子页的可同步槽位；无可同步槽位时停止定时器，提交快路径先检查定时器状态。
- **限批锁持有**：每批最多处理 32 个有效槽位，批间释放全局自旋锁。上下文拥有者与页引用只在锁内访问，避免在解锁后访问失效对象。维持 4ms 活跃、指数退避至 250ms 的同步周期及 timer_reduce。
- **缺页按范围同步**：只访问与当前页相交的自身槽位，含页首/页尾的跨页槽位。没有变化的数据不重复复制。
- **延迟回收合并**：生产者只在工作队列从空闲变为待处理时调度释放工作，保留批量释放与卸载清理。
- **低内存保护**：64 页常规池、8 页紧急储备、16 个元数据储备；仅在普通分配失败时使用紧急储备。极端内存不足仍可能使用不可写的共享零页；已映射的零页不强制换 PTE，受影响的应用需重新映射或重启。状态包含 fallback_mms、hits_fallback_zero、policy_alloc_failures 与储备计数。
- **原子策略更新**：启用、模式、最小 UID 与豁免位图一次 RCU 发布；更新失败保留上一成功策略。每个 mm 在首次 KGSL 使用时固定其映射策略，运行中的应用重启后才应用新策略，以避免新旧页混用。SYNC_OWN_CTX 和影子页几何为加载时参数，变更须重启手机；同步间隔可独立热调。
- **开机恢复**：PMS 或首次查询失败后由事件刷新重试；watcher supervisor 在 inotifyd 异常退出时退避重启并重新查询名单。无效或必须重启的配置不进行无意义的周期重试。

## 构建与验证

选择 Android 15 GKI 6.6 LTS、KernelSU 和 4 KiB 页，由 Kleaf 随内核构建 Path Shield、KGSL、CPU Clock Shield。CI 校验模块 vermagic 并上传 `kgsl_shadow_iso.ko` 与 `kgsl_shadow_iso_ksu_v1.7.3.zip` 到 `*-KGSLShadowIso`。

主机回归：
- `python3 modules/tests/check_perf.py`（槽位、跨页、局部同步、批次上限）
- `python3 modules/tests/check_three.py`（三模块的规则事务与监听）
- `python3 modules/tests/check_kgsl_173.py`（新旧策略、错误提交、低内存元数据分配和监听器重启）

在设备上读取 `/proc/kgsl_shadow_iso/status`：观察 syncable_ctxs、timer_callbacks、fallback_mms、emergency_pool_free 和各探针状态；实际开销及 GPU fence 兼容性需要真机测试。本次没有生成内核或 KO。
