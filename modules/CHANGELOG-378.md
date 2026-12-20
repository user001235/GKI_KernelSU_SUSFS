# GKI #378 三模块迁移
- 上游基线：124cf3ddc4c02a4bd28381921f3709ea6cd1021b（WildKernels PR #378）
- 迁移前提交：88730f87c8200709329e8c8cbc339c33ebd3b7ec；保留原 Git 历史和分支，仅在原模块分支合并 #378。
- 三模块源码及全部 KSU 配置/脚本/测试逐文件 SHA 校验一致：Path Shield 3.5.2、KGSL Shadow ISO 1.7.2、CPU Clock Shield 1.2.2。
- 在 #378 构建流程中接入原 Kleaf 目标、输出与 vermagic 校验/打包/上传。默认条件保持 Android 15 6.6 LTS + KernelSU，KGSL 另需 4K 页。
- Seccomp 兼容脚本与原回归测试逐字节保留；仅在 Android 15 6.6 的 KernelSU+SUSFS 启用补丁成功应用后运行，已兼容时静默。#378 vendored enable patch 的 6.6 路径已保留 sighand，guard 不强行改写它；旧形态发生已知冲突时仍按原规则修复。
- 保留原 6.6 NoMount unused-variable 和 kallsyms iterator 条件式编译保护。未恢复上游删除的 SUSFS 旧适配脚本或禁用上游 BPF 步骤；#378 其他文件保持原样。
- 已完成 YAML/脚本语法、构建接口连通、5 项 Seccomp fixture、两套主机模块回归；未运行完整内核编译或真机测试。

## Path Shield 3.5.3 — 运行状态与配置校验
- 保留原 49 个候选探针及其回调策略，不新增目录项改写、任意已打开 FD 干预或设备/内存权限返回值改写。
- /proc/path_shield 新增 registration_state、group_coverage、security_path_config、入口 nmissed，以及逐探针注册 errno 和 required。启动日志明确提示降级注册；仍保留原已生效探针，不因可选探针失败使现有功能全部停用。
- 自定义路径规则在 getname_flags 没有注册时返回明确的 EOPNOTSUPP，避免无效配置显示成功。原路径匹配算法不变。
- 已核对 Android 15 6.6 上游的 AArch32、LSM 定义；兼容入口、真实路径解析、可读父目录列表和已建立的 FD/映射的权限隔离未扩展到本次模块。根据目标机实际符号和授权模型进一步验证。
- 通过 check_three.py、check_perf.py、service.sh 语法和探针数检查；未运行完整内核编译或实机加载。
