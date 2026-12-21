# KGSL 私有影子页隔离 v1.7.4（Android GKI 6.6 LKM + KernelSU）

面向 SM8750、4 KiB 页和已核对的 msm_kgsl memstore ABI，默认 32768 字节、819 个完整 40 字节槽位。保留原有五个探针、AppID 规则、自身上下文同步、跨页处理、引用计数、上下文 epoch、内存储备与 memstore 变化检测。

## v1.7.4：完整同步优先

- **缺页恢复当次完整刷新**：任意目标 memstore 页的缺页都立即同步该 mm 已映射的全部自身槽位，含与缺页不相交的页，不等待定时器下一跳。用全局可同步位图排除未分配目标页的槽位；新分配页只登记交集，重复缺页无需重复登记。
- **定时器与缺页均限批**：每次同步锁内至多访问 32 个槽位；批间释放全局锁，下一批重新定位当前进程条目和槽位归属。缺页的大批量同步在同一次回调中完成，保持锁内数据访问和页引用安全。
- **恢复 1.7.2 唤醒语义**：已隔离的 UID 在空闲后提交 GPU 工作时恢复快速同步；即使当前提交 mm 尚无本地影子页也允许旧版 UID 路径唤醒。另外保留已固定为私有策略的会话唤醒。活跃且定时器已经运行时快速返回，只有实际存在可同步槽位时才启表；保留 4ms 活跃至 250ms 空闲的自适应周期。
- **提前观察上下文**：即使启动名单尚未启用，也记录先创建的上下文；直到首次 memstore 缺页才确定该 mm 的策略。先注册销毁探针，再注册创建探针。若首次映射选择直通，清理临时记账。
- **开机同步提前**：late-start service 直接启动监听器，不固定等待 boot_completed 和额外三秒；只有成功、校验过的包管理查询才替换已有策略，暂时失败继续重试。

## 保留 v1.7.3 的稳定性设计

- 位图、模式、最小 UID 和启用状态一次 RCU 发布；失败保留上一次策略。已有 memstore 映射的进程重启后才应用新策略，避免混用原始页与私有页。SYNC_OWN_CTX、影子页几何仍须重启手机后变更。首次安装没有可用缓存且 PMS 尚未成功同步时，已经建立映射的应用也需要重启。
- 64 页常规池、8 页紧急储备、16 个元数据储备。极端 OOM 下共享备用零页仍需应用重新映射或重启，不强行改写 GPU 已映射的用户 PTE。保留延迟释放合并与 watcher 失败恢复。
- 周期同步仍遵从原模块的 GPU 异步时间戳和 4～250ms 设置；v1.7.4 消除 v1.7.3 按页刷新、过窄 wake 条件导致的额外等待，而非把周期轮询变为 GPU 完成时的硬件同步。

## 构建与验证

选择 Android 15 GKI 6.6 LTS、KernelSU 和 4 KiB 页，由 Kleaf 随内核构建 Path Shield、KGSL、CPU Clock Shield。CI 核对 vermagic 并上传 `kgsl_shadow_iso.ko` 与 `kgsl_shadow_iso_ksu_v1.7.4.zip`。

- `python3 modules/tests/check_perf.py`：262080 次槽位操作、3838 次完整同步缺页、非相交页、跨页、批间创建及删除的顺序模型、两类同步 32 槽锁内批次。
- `python3 modules/tests/check_three.py`：三模块规则事务与监听。
- `python3 modules/tests/check_kgsl_173.py`（沿用扩展后的回归测试）：启动期上下文、首次缺页策略、旧 epoch、跨 mm 唤醒、原子提交、元数据 OOM、监听器重启。

设备上读取 `/proc/kgsl_shadow_iso/status`，关注 pending_policy_mms、syncable_ctxs、timer_callbacks、fallback_mms、emergency_pool_free 与探针统计。上述测试为宿主模型/回归，不是内核编译或实机 GPU 基准。
