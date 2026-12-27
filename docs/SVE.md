# Subject View Emulation (SVE)

> 本文说明 PhaseRoot 的 Subject View Emulation (SVE) 架构设计，涵盖三张主体表、SVE 入口 `pr-sve`、声明式合成视图、路径归一化与隔离边界。命令行操作见 [USAGE.md](USAGE.md)。

> 相关文档：[系统架构](ARCHITECTURE.md) · [密钥与鉴权架构](KEY_ARCHITECTURE.md) · [模块接口规范](MODULE_INTERFACE.md) · [使用手册](USAGE.md)

---

## 1. 设计目标

PhaseRoot 的隐蔽策略不是全局隐藏，而是**按 UID 分档收敛**：已授权主体正常使用管理面；未授权应用既不能获得 root，也不应因看到管理目录或进程环境而触发检测或误报。为此内核提供三张相互解耦的主体表：

| 表 | 内核容量 | 含义 | 保守侧 |
| --- | --- | --- | --- |
| `allow.uids` | 64 槽 | 允许执行 `su` 并获得临时提权的主体 | 不在表内 |
| `view.uids` | 16 槽（Page 2 位图扩展后 **10,240** App UID + 80 溢出槽） | 重定向至 SVE 入口并接收合成视图的主体 | 不在表内 |
| `tree.deny` | 16 槽（Page 2 位图扩展后 **10,240** App UID + 80 溢出槽） | 禁止访问真实管理树 `/data/adb`、并对 `/proc` 实施隔离的主体 | 在表内 |

要点：

- 三张表独立维护：`shell`（uid 2000）可被授权 `su`，但可同时列入 `tree.deny`，使普通终端进程看不到模块配置；
- `uid 0` 永不作为主体写入任何表（写命令返回 `-EINVAL`）；
- 当 writable scratch 容量 ≥ 11,776 B 时，内核自动启用 Page 2 `SveUidExtTable`（主用户 `10000..=20239` 走 O(1) 原子位图，多用户/平台 UID 走 16+64 溢出槽，并附带 128 槽受保护 PID/TID 扩展表与 **4,096-bit** 原子布隆过滤器，与 Page 0 主表 53 槽合计 **181 槽**）；小 scratch 内核回退至 16 槽；
- 受保护 PID/TID 变更经 `pid_lock` 串行化，用户态 `sync_sve_kernel_ext` 基于 `<state>/run/sve.synced.pids` 执行先增后删增量同步，并且**先填表、后置位**：首次开启时先写入全部受保护 PID/TID，再一次性写入 `SVE_FEAT_PID_CLOCK` 特性位；关闭时先清特性位、再清表，避免“钩子已生效而表仍为空”的可见窗口；
- 跨进程系统调用钩子覆盖 `clock_gettime`、`clock_getres`、`kill`、`tgkill`、`pidfd_open`、`getpgid`、`getsid`、`sched_getaffinity`、`sched_getscheduler`、`sched_getparam`、`sched_rr_get_interval`、`sched_getattr`、`prlimit64`、`rt_sigqueueinfo`，并新增中心化 `find_task_by_vpid` 钩子：对活跃 SVE 主体隐藏的 PID/TID 在任务查找层直接返回 `NULL`，使 `getpriority`/`setpriority`、`ioprio_*`、`process_vm_*`、`kcmp`、`ptrace`、`perf_event_open` 等所有走该查找路径的系统调用自然返回各自的“无此进程”errno（统一经 `rust_pid_check` 判定，同进程工作线程 TID 自豁免）；`rt_sigqueueinfo` 仅在信号号合法（1..64）时隐藏，非法信号保持原厂 `-EINVAL`；
- 已退役 `binder_transaction` OEM 守卫钩子：该钩子即使特性默认关闭也会常驻 `.text`，是已被外部探针（PhaseProbe MK-10）证实的可检测指纹；`SVE_FEAT_OEM_BINDER` 位仅为旧配置兼容保留且不再生效；
- `normalize_filename_into` 在 `dfd >= 0` 且（非 root 或可写打开）时解析相对路径，覆盖 root 可写 `openat(keystore_dirfd, basename)` 场景；`AT_FDCWD` 不做 `cwd` 解析。
- 冷启动重放改为 16 KiB（32 × 512 B）流式解析，彻底消除 512 B / 64 UID 截断；
- 每次变更均走 [ARCHITECTURE.md](ARCHITECTURE.md#8-主体两阶段提交与启动对账) 所述的两阶段提交与回执机制。

---

## 2. 路由与 SVE 入口

内核在 `filename` 查找 `su` 路径（如 `/product/bin/su`、`/system/bin/su` 等编译期名字集）时按调用者 `uid` 分流：

```text
调用者请求 /product/bin/su
        │
        ├─ uid ∈ allow.uids  ──▶ 重定向至授权入口 /data/local/tmp/.pr_su（PHASE_SU 判定）
        │
        └─ 其它 uid          ──▶ 重定向至 SVE 入口 /data/local/tmp/.pr_sve
                                  · 以调用者自身凭据运行
                                  · 不携带任何密钥，不触碰内核会话通道
                                  · 不访问 /data/adb 管理树
                                  · 按常见探针形态（which / stat / --version 等）返回与原厂设备一致的 ENOENT 或输出
```

SVE 入口仅作为兼容性外壳，不是提权通道：若调用方按真实权限深入访问受保护对象，仍会收到内核的真实拒绝结果。

---

## 3. 声明式合成视图树

当 `tree.deny` 主体或 SVE 路径访问视图根目录（默认 `/data/local/tmp/.pr_sve_view`）时，看到的是由清单声明并校验过的合成树，而非管理树副本。

### 3.1 清单与体积限制

- 视图源目录默认 `<state>/view.d`，目录中若存在 `fixtures.list`，每行格式为：

  ```text
  相对路径 <TAB> sha256 <TAB> 字节数
  ```

- 存在清单但不可读、格式非法或校验失败时**阻断发布**；没有清单时**只发布内置合成骨架**，不拷贝操作者目录内容。
- 硬限制：单文件 ≤ 64 KiB、总量 ≤ 512 KiB、最多 256 项、最大路径深度 8；任何符号链接、未声明对象或越界路径都会导致整次发布失败（「不能解释的目录，一个字节都不公开」）。

### 3.2 两道凭据护栏

1. **视图源不得位于状态目录内**（如 `/data/adb/phaseroot` 下），否则等价于公开 `secrets` 或账本；
2. 清单不得声明凭据类文件名（`secrets`、`pass.*`、`*.key`、`*.pem`、`*.jks`）。

两者均为硬错误，不可通过参数关闭。

### 3.3 原子发布顺序

1. 将清单校验通过的条目构建到 staging 目录；
2. 使用自检同款 `tree_matches_record` 校验 staging 内容与摘要；
3. 记录切换前快照，再原子切换线上目录（`view.published` 先落 staging 后 rename，避免树与记录不一致）；
4. 切换失败须证明已还原上一代；
5. `prctl sve install` 强制**先发布视图，再切换入口**，杜绝入口存在而背后视图缺失的空窗。旧版 `.pr_sve_shim` 在安装/升级时安全清理，不再创建。

---

## 4. 多维度隐蔽收敛

### 4.1 路径归一化与变体防护

内核路径匹配（[pathrules.rs](../crates/kernel-stub/src/pathrules.rs)）在比较前统一归一化：

- 折叠连续分隔符（`//`）、去除单点段（`/.`）；
- **多层 `/proc/<pid>/root` 折叠**，防止绕过前缀判断访问 `/data/adb` 或目标文件；
- 超长路径中的 `..` 采用无损回退处理，不做危险截断；
- 汇编预过滤放行多层 `/`、`.` 前缀与含 `..` 路径，交由内核归一化裁决；
- `vold.rc` 重定向严格限定 `tgid == 1 && uid == 0`（仅内核 `init`），未认证的 `.pr_bootstrap` 引导口已移除。

### 4.2 `/proc` 目录粒度隔离

对不受信主体（`uid >= 10000` 且位于 `tree.deny`），内核按目录粒度隔离 `/proc`：

| 路径 | 不受信主体行为 |
| --- | --- |
| `/proc`（目录本身 / `readdir`） | 返回 `-ENOENT` |
| `/proc/<pid>`（`pid` ≠ 自身） | 返回 `-ENOENT` |
| `/proc/self`、`/proc/thread-self` 及下层 | 正常放行 |
| 其它路径 | 不受此规则影响 |

必须采用**目录粒度**的原因：只过滤条目会导致 `readdir` 可见但 `open` 被拒（或反之），形成可交叉验证的异常；整目录拒绝则两个方向一致。`shell`（2000）与 `root`（0）属于受信主体，不受此隔离影响。

### 4.3 GPU 与进程观测隔离

除 `/proc` 外，内核层还包含：

- **系统工具始终原生执行**：`dumpsys`、`screencap`、`settings`、`wm`、`cmd`、`service` 不再按 `__FMODE_EXEC` 重定向到 `.pr_sve`，因此不存在只读 ELF 与 execve 的语义分裂，OEM/Android 版本差异由原厂二进制处理；
- **内部路径与产物收敛**：非 root 调用方访问 `/metadata/vendor-helper`（`init.rc` 托管目录）与 `/data/local/tmp/.pr_*` / `.prs.*`（指纹、备份、日志、锁与临时文件）一律返回 `-ENOENT`；`anon_inode_getfd` 句柄名使用中性 `sync_file`；
- **冷启动 `sve.ext` 重放与 PID/TID 增量同步**：`prctl` 同步原子写入 `#pr-table v1` 格式的 `/data/adb/phaseroot/sve.ext`，内核 `boottrigger` 在冷启动阶段自动恢复 `SVE_FEAT_*` 开关；`SveRuntimeExt` + Page 2 `SveUidExtTable` 合计提供 **181** 个受保护 PID/TID 槽（53 + 128）与 4,096-bit 原子 Bloom 过滤器，同时覆盖守护进程/模块主 PID 及其工作线程 TID；
- **KGSL 全进程归属追踪**：开启 `SVE_FEAT_KGSL` 后，对全部进程的 `DRAWCTXT`/`TIMELINE` 创建与销毁维护 `KgslTable`（512 槽）归属；仅对活跃 SVE 主体执行跨进程阻断（`owner != 0 && owner != tgid`），包含 `WAITTIMESTAMP_CTXTID`（`0x34`）与 `READTIMESTAMP_CTXTID`（`0x36`），未记录的历史 ID 与能力/sysfs/mmap 查询透传原驱动，避免热开启导致渲染异常；
- **shim 已退役**：默认不再创建 `/data/local/tmp/.pr_sve_shim`，旧版目录在升级时安全删除；`--shim-dir` / `--no-shim` 仅为兼容参数（deprecated no-op）；
- 进程名 / init 服务命名收敛，且不监听任何网络端口；
- release 内核组件默认静默，不输出诊断或审计内核日志（`diag-klog` / `audit-klog` 仅为显式调试特性），并接入双 ABI `slow_avc_audit` 审计抑制钩子。

### 4.4 框架通道收紧（`prctl privacy`）

截屏、剪贴板、无障碍与通知监听不在 VFS 上，内核钩子无法覆盖，由 `prctl privacy` 通过 root 通道借用 Android `appops` 与 `settings` 收敛：

| 通道 | 处理手段 | 读回判据 |
| --- | --- | --- |
| `MediaProjection` 截屏/录屏 | `appops set <pkg> PROJECT_MEDIA ignore` | `appops get` 为 `ignore` |
| 剪贴板读取 | `appops set <pkg> READ_CLIPBOARD ignore` | `appops get` 为 `ignore` |
| 无障碍节点树 | 从 `enabled_accessibility_services` 移除该包组件 | 读回不含该包 |
| 通知内容 | 从 `enabled_notification_listeners` 移除该包 | 读回不含该包 |

实现纪律：

- **先快照后修改**：原值写入 `<state>/privacy/<uid>.state`；`apply` 幂等，`revert` 按快照逐项还原并删除快照；
- **逐项读回**：识别 `appops get` 的 `Default mode: X` 与 `OP: X` 两种输出形态，任何不符计入 `unconfirmed`；
- **失败不猜**：写失败或读回不符时保留快照与原值，等待下次 `reconcile` 或 `revert`。

---

## 5. 常用命令

```sh
# 管理树拒绝表（与 su 授权解耦）
prctl tree deny  --uid 10319 --secrets <SECRETS> --state <STATE>
prctl tree allow --uid 10319 --secrets <SECRETS> --state <STATE>

# 视图主体单条设置与对账
prctl sve feed   --uid 10319 --secrets <SECRETS> --state <STATE>
prctl sve clean  --uid 10319 --secrets <SECRETS> --state <STATE>
prctl sve reconcile --uid 10319 --secrets <SECRETS> --state <STATE>
prctl sve tables --state <STATE>

# 发布合成视图并安装 SVE 入口（先视图、后入口；旧 shim 目录自动清理）
prctl sve install --bin /data/local/tmp/new-pr-sve \
                  --entry-path /data/local/tmp/.pr_sve \
                  --root-tree /data/local/tmp/.pr_sve_view \
                  --view-src <STATE>/view.d \
                  --state <STATE>
prctl sve status --state <STATE>
prctl sve verify --state <STATE>

# 框架通道隐私收紧
prctl privacy status    --uid 10319 --state <STATE>
prctl privacy apply     --uid 10319 --state <STATE>
prctl privacy revert    --uid 10319 --state <STATE>
prctl privacy reconcile --state <STATE>
```

`sve verify` 为四态判定：`PASS` / `FAIL` / `SKIP` / `ERROR`（`ERROR` 不算通过）。`release_ready=true` 要求必测项全部 `PASS`、存在真实应用（uid ≥ 10000）正例，且存在预先核对对象上的实测拒绝；`--declare-unprobed` 仅允许用于无包名的平台主体（如 shell 2000），有包名的应用会被直接判为 `FAIL`。

---

## 6. 边界与残余风险

1. **SVE 不是强沙箱隔离**：不依赖非特权 user namespace，深度探测或直接按 ACL 读取仅 root 可读对象会返回真实拒绝；SVE 用于确保未授权主体在常规探测下看到与原厂一致的运行表面。
2. **`/proc` 隔离范围**：仅覆盖 VFS 进程维度；`/proc/net/*` 等全局节点与 Binder / SurfaceFlinger 层不在内核钩子范围内。
3. **框架通道依赖包名与 root**：`prctl privacy` 仅作用于已安装且有包名的应用，且依赖 root 通道可用；窗口/无障碍/剪贴板/通知之外的通道（如传感器、位置、系统截图层）未覆盖。
4. **全局命名空间边界**：守护进程名、init 服务名、入口路径、SELinux 标签与内核代码洞对已持有 root 或可分析 `boot.img` 的主体可见。
5. **已打开的文件描述符**：SVE 入口与合成树作用于路径与进程探针，不对进程已持有的 fd 做伪造。
