# POSIX CPU Clock Shield v1.2.5

同步要求 policy_abi=2。begin、+CSV、commit COUNT MIN 共同发布阈值与名单。


该模块限制普通 App 通过 POSIX CPU 时钟查询其他进程的 CPU 时间。默认从 AppID 10000 开始应用规则。系统应用（包括更新到 /data/app 的系统应用）、手动豁免应用和同线程组的请求交由内核原有逻辑处理。

## 构建与安装

仓库的 Android 15 GKI 6.6 LTS KernelSU 构建会同时使用 Kleaf 编译该外部模块。工作流校验模块的 `vermagic` 与同次构建的内核版本一致，并单独上传 `cpuclock_shield.ko` 和 KernelSU 安装包。模块包应与同次构建的内核配套使用。

`config.conf` 可设置启用状态、UID 下限和豁免名单。修改名单后重启生效。KernelSU Action 按钮切换启用状态并显示拦截计数。日志标签为 `cpuclock_shield`，模块加载时会记录已注册的探针数。
