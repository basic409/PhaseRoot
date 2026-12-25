# 可观测语义契约（Observability Contract）

本契约规定 PhaseRoot/SVE 允许改变什么、禁止改变什么。验收标准不是“检测器命中变少”，而是：**相对同机原厂基线，不新增任何未声明差异**。

## 1. 三类外部可观察面

| 类别 | 范围 | 强制语义 |
| --- | --- | --- |
| `PASS_THROUGH` | `/system/bin/{dumpsys,screencap,settings,wm,cmd,service,id,getprop}`、`/dev/kgsl-3d0` 的 capability/sysfs/mmap、`uname`、`/proc/self/{status,maps,mountinfo,attr/current}`、PackageManager、普通文件权限 | 与 SVE-off 同机基线逐字段一致；原厂返回什么错误码、stdout、stderr、退出码就返回什么 |
| `NATIVE_DENIAL` | 仅限明确隔离的跨应用资源：`/data/adb` 管理树、其他进程 `/proc/<pid>`、AppOps/设置事务限制的跨应用观察 | 必须返回 Android 原生错误或原生 AppOps 拒绝；lookup/stat/open/read/ioctl/mmap 等方法之间必须一致，不得“成功返回伪数据”或单方法拦截 |
| `PRIVATE_STATE` | 内部账本、策略表、密钥、缓存 | 只能位于已有受保护状态树（如 `/data/adb/phaseroot`）或自身私有目录；不得在 `/data/local/tmp`、PATH、环境变量、socket 名或日志中新增公共固定路径 |

## 2. 禁止实现方式

- 按检测器关键字硬编码响应。
- 按调用方 `argv[0]` 把系统工具冒充为 `su` 或返回固定 `SU:OK`。
- 成功返回全零、空对象或假结构体来掩盖能力查询。
- 只拦截同一资源的某个方法（例如 stat 成功但 open EACCES，或 O_RDONLY 与 execve 看到不同文件）。
- 模块自行修改系统工具 exec 目标、KGSL capability、公共 PATH、全局属性、包可见性或公共固定路径。
- 为了消除一个检测点而关闭原厂系统能力或全局禁用系统包/管理器组件。

## 3. 当前 PhaseRoot 分层

- **系统工具**：始终原生执行。窗口/录屏等跨应用观察由 `prctl privacy` 的 AppOps 与 secure settings 事务负责，自动适配 OEM/Android 版本。
- **KGSL**：仅保留按 tgid 的跨进程 context/timeline ownership 过滤；`DEVICE_SHADOW`、sysfs、memstore mmap 完全透传原驱动。非高通、未知 ioctl shape、非活跃 SVE UID 一律 fail-open 到原生逻辑。
- **管理树与 `/proc`**：TREE_DENY 只驱动 `/data/adb` 与 `/proc/<pid>` 隔离，不用于触发 CLI/KGSL 行为模拟。
- **su 模拟**：仅通过 `su` 路径重定向到无权限 `pr-sve`，不冒充其他系统工具。`--decoy-su`/legacy TABLE_VIEW 属显式兼容模式，不计入默认隐蔽配置；其 `su` 语义可能被真实 UID 对照识别，contract 必须标为 `legacy_divergence`。
- **shim**：旧版 `/data/local/tmp/.pr_sve_shim` 已退役，安装/升级时安全清理；`--shim-dir`/`--no-shim` 仅为 deprecated no-op。

## 4. 验收门禁

同机采集三份 PhaseProbe JSON：`SVE_OFF.json`、`SVE_ON.json`、`SVE_RESTORED.json`，运行：

```powershell
python scripts\sve_observability_contract.py --off SVE_OFF.json --on SVE_ON.json --restored SVE_RESTORED.json --mode default --report contract-report.json
```

门禁规则：

1. `OFF` 与 `RESTORED` 的每个探针 status/evidence 必须完全一致。
2. `ON` 中所有 `PASS_THROUGH` 探针必须与 `OFF` 一致；未知/新增探针默认按严格比较，不因检测器升级而忽略。
3. `ON` 中出现新的 `DETECTED`/`CONTRADICTORY`、新路径、环境变量、errno 分裂或 synthetic-success，脚本 exit 1。
4. `--mode legacy-decoy` 只允许已登记在契约中的 `PR-4` legacy su 差异，并必须标记为显式模式，不能通过默认配置。
5. 单模块与累计模块验证使用同一脚本；任何模块造成 `PASS_THROUGH` 变化时报告具体探针/字段/模块，修模块资源层，不在脚本里加例外。

## 5. 稳定性与兼容性矩阵

- Android 12–15 / OEM 差异：只依赖原生工具退出码与 AppOps/设置事务，不硬编码 OEM 输出。
- SoC：Qualcomm 走明确 ioctl shape 的 ownership 过滤；非 Qualcomm 与未知 shape 全透传。
- UID：`uid < 10000`、allowlisted、未在 SVE 表的 UID 全部 fail-open；multi-user UID 使用 `uid >= 10000` 与 appId 规则。
- 生命周期：安装、重复安装、旧版升级、enable/disable、重启恢复、回滚均幂等；缺失状态/入口不得误放行，也不得创建新公共路径。
