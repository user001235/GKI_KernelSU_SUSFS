# GKI #381 三模块迁移与 KGSL v1.7.3

- 上游基线：908a66ce83d57816af1290dfb7085e66d3fd3881（WildKernels PR #381，含 #380），保留原 SUSFS pre-patch 修复。
- 迁移来源：604227d691c9ce9e85a95ec54a494cc0c84e0787（原 gki-6.6-378-modules-v2）。
- Path Shield v4.0.4、CPU Clock Shield v1.2.2 与现有 seccomp 兼容脚本/测试逐文件保留；不恢复已删除的 UID Network Query Guard 或自定义路径功能。
- KGSL Shadow ISO v1.7.3：实际可同步槽位位图、32 槽锁内批次、缺页按范围同步、GPU 提交快速返回、释放工作合并、低内存储备与诊断、每 mm 固定策略、RCU 整体提交、监听器监督与重试。
- 保留原 Kleaf 目标、6.6 LTS + KernelSU 构建门控、KGSL 4K 门控、NoMount 与 kallsyms 编译兼容保护，以及 vermagic 核对、KernelSU ZIP 打包和 artifact 上传。
- 已执行两套既有宿主模块回归、v1.7.3 新增的策略/监听器回归、五项 seccomp fixture、脚本及 YAML 结构检查。没有触发完整内核编译，也没有做真机 GPU 性能测试。
- 运行时策略发布只改变新 KGSL 会话；已有应用需重启。SYNC_OWN_CTX/影子页几何改动需重启手机。在极端 OOM 下已映射零页需应用重新映射或重启，不强行重映射 GPU 的现有用户 PTE。
- 构建工作流将 GITHUB_TOKEN 的 contents/actions 权限由 write 收紧为 read，checkout 关闭凭证持久化。构建、只读 artifact API 查询以及 upload-artifact 步骤保留；不改上游其他工作流。
