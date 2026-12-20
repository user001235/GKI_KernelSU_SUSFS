# GKI 6.6 #365 三模块更新

基线为 8a44f3eb8b8e938820b234e1c6a2773119e10882。使用 Android 15 / 6.6 / LTS / KernelSU / 4 KB 编译全部三个模块，安装同次构建的模块和内核。原分支及 Seccomp 补丁不变。

- Path Shield 3.5.0 保留 17 + 31 + 1 个目标和原实例池。注册时由内核解析符号，去掉冗余的临时 kallsyms 查询。拒绝超出 255 字节的规范化规则和反向 UID 范围，处理注册失败的规则释放及 Action 最后一步失败。
- KGSL Shadow ISO 1.7.0 改为驱动销毁成功后清理上下文。位图跟踪配置范围内的完整 40 字节槽，默认 32768 字节容纳 819 个槽位（含槽 0）。同步只遍历有页且有上下文的进程。通过 mmgrab/mmdrop 固定 mm 结构，保留 exit_mmap 清理，增加可延迟的 60 秒回收检查。卸载前同步取消检查。保留 4–250 ms 同步、预分配页池及 OOM 回退。
- CPU Clock Shield 1.2.0 使用无符号移位，保留时钟编码和 6 个候选目标。同线程组判断直接比较内核线程组。可通过 /sys/module/cpuclock_shield/parameters/active_probes 查看注册结果。
- 三套 AppID 发布支持在原 commit 命令后附加预期数量。数量不一致或分块解析失败时拒绝发布。相同位图跳过 RCU 切换。刷新期间的新事件会触发后续同步。可用时使用 BusyBox flock，否则使用原目录事务锁。启动和卸载前核对监听进程身份。KGSL 修复安装后回调执行权限，时钟模块补上只用手动包名时的监听。

## 测试和验收

在仓库根目录运行 python3 modules/tests/check_three.py。需要 Linux 主机、cc、UBSan、Python 3 和常用命令。测试从 C 文件提取函数，用模拟内核接口检查边界和失败路径，用模拟包管理器及临时文件运行同步脚本。该测试不加载模块。

编译后检查三个产物的 vermagic、modinfo 版本与加载日志。对照 /proc/path_shield、/proc/kgsl_shadow_iso/status 和时钟模块 active_probes 检查实际注册情况。重点观察 KGSL 的 nmissed_*、reaped_mms、invalid_ctxs、destroy_errors 和 alloc_failures。连续运行、退出多个 GPU 应用，检查进程和上下文计数有无持续增长，检查长时间游戏时的帧时间和驱动日志。测试升级前保存自定义配置。

## 使用边界

事务校验保护 AppID 位图，不覆盖所有配置项的整体回滚。KGSL 已建立映射的进程需要重启应用才能完整应用映射策略变化。驱动 ABI、并发回收及实际性能须在目标机验证。旧版恢复时使用备份分支对应的内核和三套模块。
