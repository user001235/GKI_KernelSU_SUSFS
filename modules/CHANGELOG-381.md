# GKI #381 三模块迁移与 KGSL v1.7.3

- 上游基线：908a66ce83d57816af1290dfb7085e66d3fd3881（WildKernels PR #381，含 #380），保留原 SUSFS pre-patch 修复。
- 迁移来源：604227d691c9ce9e85a95ec54a494cc0c84e0787（原 gki-6.6-378-modules-v2）。
- Path Shield v4.0.4、CPU Clock Shield v1.2.2 与现有 seccomp 兼容脚本/测试逐文件保留；不恢复已删除的 UID Network Query Guard 或自定义路径功能。
- KGSL Shadow ISO v1.7.3：实际可同步槽位位图、32 槽锁内批次、缺页按范围同步、GPU 提交快速返回、释放工作合并、低内存储备与诊断、每 mm 固定策略、RCU 整体提交、监听器监督与重试。
- 保留原 Kleaf 目标、6.6 LTS + KernelSU 构建门控、KGSL 4K 门控、NoMount 与 kallsyms 编译兼容保护，以及 vermagic 核对、KernelSU ZIP 打包和 artifact 上传。
- 已执行两套既有宿主模块回归、v1.7.3 新增的策略/监听器回归、五项 seccomp fixture、脚本及 YAML 结构检查。没有触发完整内核编译，也没有做真机 GPU 性能测试。
- 运行时策略发布只改变新 KGSL 会话；已有应用需重启。SYNC_OWN_CTX/影子页几何改动需重启手机。在极端 OOM 下已映射零页需应用重新映射或重启，不强行重映射 GPU 的现有用户 PTE。
- 构建工作流将 GITHUB_TOKEN 的 contents/actions 权限由 write 收紧为 read，checkout 关闭凭证持久化。构建、只读 artifact API 查询以及 upload-artifact 步骤保留；不改上游其他工作流。

## KGSL Shadow ISO 1.7.4 — 完整同步优先

- 恢复 1.7.2 任意 memstore 缺页时的全部映射自身槽位同步；保留可同步槽位位图、跨页处理、脏检查。重复缺页不重复登记位图，新页登记的计数合并更新。
- 定时器和缺页同步均按最多 32 个槽位分批持锁；缺页的余批在同一次回调全部完成，不等定时器。批间重新查找 mm，维护页 pin 和所属上下文生命周期。
- 恢复旧版 UID 唤醒条件，并保留现存私有会话的唤醒；定时器已处于活跃周期时快速返回，无可同步槽位则不启表。
- 先注册销毁探针，记录首次映射前已创建的上下文，包括开机策略未启用时。策略固定点从首次 context create 调整为首次 memstore 缺页；已映射会话仍需应用重启后变更。late-start 监听提前启动，失败继续保留已提交策略并重试。
- 回归通过：262080 次槽位操作、3838 次完整同步缺页、跨页/不相交页、跨批生命周期、唤醒范围、启动期和旧 epoch、三模块脚本与 5 项 seccomp fixture。未启动完整内核编译或实机运行。

## KGSL Shadow ISO 1.7.5 — 控制事务真实校验

- 修复 BusyBox printf 对 procfs 写入错误可能返回成功的问题：普通文件暂存、单块 dd 写入、失败记录命令类别和错误输出。
- 新增只对 root 可读的 policy 完整策略快照；精确对比规则、启用状态、模式及阈值，另核验 effective_enabled 与同步周期。仅在读回验证后更新缓存并报告成功。
- 新增真 /dev/full、分批与提交失败、模拟虚假成功、相同计数不同名单、状态不一致及幂等提交回归。其余模块、GPU 同步及 seccomp 不改。
- 未进行完整内核编译或设备测试；已映射会话仍须重启对应应用。
