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

## Path Shield 4.0.0 — 只转换最终文件系统 EACCES
- 设计由用户确认：只处理目标 UID 的最终 `-EACCES -> -ENOENT`；不改 DAC、SELinux/LSM 决策、路径解析、成功返回值、目录项、FD 数据或其他错误码。移除旧的内部权限钩子、ENOTDIR/EPERM 转换与强制路径前缀规则（旧配置命令明确忽略或拒绝）。
- 对照 Android common android15-6.6 的原生与兼容 syscall 表：125 个唯一候选符号（70 个原生入口、103 个兼容入口，其中 48 个共享；兼容独有 55 个），按路径 71、FD 元数据 18、目录枚举 2、单 FD 数据 31、双 FD 数据 3 分类。CONFIG_COMPAT、INOTIFY_USER、FANOTIFY、FHANDLE、CACHESTAT_SYSCALL 控制不适用项，避免将关闭的功能计入缺陷。
- 文件类型混合的同步 I/O 仅适用于普通文件或目录；进入时保存 FD 文件/ inode 标识，EACCES 返回时重新校验，此间不持有额外文件引用。发现 FD 换绑/关闭时保留真实 errno；并发 FD 关闭后又复用同一标识极端竞态仍需设备压力测试。fget/fput 存在额外开销。设备、套接字、管道、通用 ioctl/fcntl 控制、内存映射、异步 I/O 完成、挂载管理、splice/vmsplice/tee 不在此同步文件操作范围内。
- 注册结果逐项记录 ABI、组别、errno、两类 nmissed；未启用的可选内核功能显示 N/A。任何适用候选入口注册失败均令策略保持停用，且 /proc/path_shield 保留诊断；启用前须 COMPLETE。root 与原 AppID/系统应用豁免保留。升级时旧 KO 不予开启。
- 测试：check_three.py、check_perf.py（65,528 组穷举错误码/开关组合、20,000 组随机值，FD 类型及换绑模拟）、脚本语法、实际原生/兼容表符号与 ABI 去重核对；KGSL 与 CPUClock 源码及 Seccomp 补丁未改动。
- 编译接入仍使用原 Kleaf 目标和打包流程；未触发完整内核编译或真机运行。实际注册与漏触发查看 `su -c 'cat /proc/path_shield'`，若 DEGRADED 请先定位逐项 errno。

## Path Shield 4.0.1 — 三错误统一返回 ENOENT
- 按用户更新要求，将原有 125 个文件系统候选入口最终的 `-EACCES`、`-EPERM`、`-ENOTDIR` 都归一为 `-ENOENT`。直接与 FD 范围回调共用同一错误判断，保留 FD 类型/身份检查、UID 豁免、严格注册门控、真实权限决策、成功返回及其余错误值。非文件系统范围不扩展。
- 保留原 `global_eacces` 总开关名称兼容旧配置；三类转换作为固定模式，单独旧开关仍由启动脚本忽略。/proc/path_shield 显示 errno_mask 与逐类转换次数，reset_stats 同步清零三类计数。加载/热重载检查新 errno_mask，避免旧 4.0.0 KO 被误当作新版。
- 回归测试通过：65,528 组穷举、20,000 组随机结果、三类计数与 FD 范围模拟、三模块主机回归、脚本语法检查。不触发完整内核编译或真机加载。

## Path Shield 4.0.2 — 正常文件操作错误的只读诊断
- 增加 EEXIST、EISDIR、ENOTEMPTY、EBUSY、EOVERFLOW 五种最终错误的聚合计数；这五项直接保留原始返回值，避免干扰文件重名、目录检查、资源忙及元数据溢出的正常处理。原有三错误转换逻辑、125 个候选探针和注册完整性门控不变。
- 计数沿用原 UID/FD 范围检查；不记录文件名、路径、进程 ID、用户 ID 或文件内容。FD 身份变化时跳过该次观察。/proc/path_shield 新增 diagnostic_mask 与 diagnostics，并纳入 reset_stats。启动/热重载校验新版诊断能力。
- 通过主机回归（65,528 组穷举，20,000 个随机结果、五项原始结果保持与范围检查）及脚本语法。未执行内核编译或真机运行。
