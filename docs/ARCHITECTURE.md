# PhaseRoot 系统架构

本文描述 PhaseRoot 的分层结构、内核载荷与钩子、协议与命令字、状态布局、策略与派生表、主体两阶段提交、启动对账及模块运行时，并记录当前已知的架构边界。

相关文档：[密钥与鉴权架构](KEY_ARCHITECTURE.md) · [模块接口规范](MODULE_INTERFACE.md) · [Subject View Emulation (SVE)](SVE.md) · [使用手册](USAGE.md)

---

## 1. 分层与请求路径

```text
            ┌────────────────────────────── 宿主侧（std） ──────────────────────────────┐
boot.img ──▶│ patch-engine：解析 → 符号/偏移推导 → 载荷装配 → 注入 → 重打包          │──▶ patched.img
            └───────────────────────────────────────────────────────────────────────────┘
                                        │ 同一份 shared-abi 契约
            ┌────────────────────────────── 设备侧 ────────────────────────────────────┐
            │ kernel-stub（EL1, no_std）   pr-su（入口）   pr-daemon（判定/变更）      │
            │ prctl（CLI）                 pr-sve（SVE 入口）   Manager（Kotlin）        │
            └───────────────────────────────────────────────────────────────────────────┘
```

### 一次 `su` 请求的生命周期

```text
调用方 ──execve("/product/bin/su")──▶ 内核 filename 钩子
                                        │ uid ∈ allow.uids ?
                        ┌───────────────┴────────────────┐
                       是                               否
                        ▼                                ▼
        重定向到 /data/local/tmp/.pr_su      重定向到 /data/local/tmp/.pr_sve
                        │                                │
                 PHASE_SU（允许表判定）             以调用者凭据运行
                 fail-closed，-EPERM 即无 root      （无密钥、无通道、无管理树）
                        │
                 看门狗确认接管 → 执行命令 → 还原 cred
```

**守护进程不在 `su` 决策路径上**：入口只发起一次 `PHASE_SU`，判定完全在内核允许表；未通过时输出与无 root 设备逐字一致的提示（退出码 `127`）。`pr-daemon` 负责三件事：

1. 提供带 MAC 与事务号的 `ADMIN` 变更通道；
2. 持有用户私钥，通过 `prctl auth request` 为 Manager 应答授权请求；
3. 将已批准的规则持久化为 `policy.json` 与派生表。

两条硬约束：规则受理、运行期下发、守护可服务、操作完成与撤销各自有独立回执，单个退出码不能替代；入口内嵌的公钥只用于指纹比对与安装绑定，拿到入口二进制不等于拿到授权。

---

## 2. Crate 职责

| Crate | 运行位置 | 职责 | 关键入口 |
| --- | --- | --- | --- |
| `shared-abi` | 三端共用 | 512 B 配置块、偏移/符号槽、私有命令字、CRC、errno | [config.rs](../crates/shared-abi/src/config.rs) · [offsets.rs](../crates/shared-abi/src/offsets.rs) · [ioctl.rs](../crates/shared-abi/src/ioctl.rs) |
| `crypto-kern` | EL1 | `no_std`、零分配的 HMAC-SHA256 与常量时间比较 | [lib.rs](../crates/crypto-kern/src/lib.rs) |
| `crypto-host` | 宿主 | 口令派生、配置装配与校验工具 | [lib.rs](../crates/crypto-host/src/lib.rs) |
| `patch-engine` | 宿主 | boot 镜像解析、kallsyms/ksymtab、结构偏移推导、空洞与注入点筛选、注入、init.rc 产物 | [main.rs](../crates/patch-engine/src/main.rs) · [inject.rs](../crates/patch-engine/src/inject.rs) |
| `kernel-stub` | EL1 | 跳板、握手状态机、命令分发、su 重定向与 SVE、管理树与 `/proc` 规则、启动重放、init.rc 重定向 | [lib.rs](../crates/kernel-stub/src/lib.rs) · [handshake.rs](../crates/kernel-stub/src/handshake.rs) · [boottrigger.rs](../crates/kernel-stub/src/boottrigger.rs) |
| `pr-keys` | 宿主/设备 | Argon2id 派生、P-256 签名、ECIES 封装、对称封装与指纹 | [lib.rs](../crates/pr-keys/src/lib.rs) |
| `pr-daemon` | 设备（aarch64） | 持有私钥、挑战应答、策略解析、ADMIN 鉴权、账本绑定与开机慢段调度 | [main.rs](../crates/pr-daemon/src/main.rs) · [rules.rs](../crates/pr-daemon/src/rules.rs) · [ledger.rs](../crates/pr-daemon/src/ledger.rs) |
| `pr-cli` | 设备/宿主 | `prctl`（策略/模块/自检/启动阶段）、`pr-su`（`PHASE_SU` + 看门狗）、`pr-sve`（SVE 入口） | [main.rs](../crates/pr-cli/src/main.rs) · [su_bin.rs](../crates/pr-cli/src/su_bin.rs) · [sve.rs](../crates/pr-cli/src/sve.rs) |
| `pr-jni` | Android | 零依赖 `no_std` JNI 的 6 参数 raw syscall 桥（独立 workspace） | [lib.rs](../crates/pr-jni/src/lib.rs) |

`kernel-stub` 面向 `aarch64-unknown-none-softfloat` 构建；其它目标保留最小实现，使宿主侧 `cargo test --workspace` 与 `clippy` 可直接运行。

---

## 3. 宿主侧构建管线：`boot.img → patched.img`

1. **解析**：`BootImage::parse` 解析 header v3/v4、内核与 ramdisk 段；`Compression::detect` 识别 `gzip/lz4(legacy+frame)/zstd`。
2. **符号与偏移**：`kallsyms`/`ksymtab` 还原符号；`insn::derive` 从锚点函数推导 16 个 `OffsetSlot` 字段偏移（`TaskCred`…`FileSecurity`）；`survey`/`typehash` 做交叉校验。
3. **注入点筛选**：`entry::screen` 在候选 syscall 序言中筛出可安全替换前两条指令的位置（默认落在 `__arm64_sys_reboot`）；`hole` 定位可执行代码洞，`scratch` 定位可写暂存区。
4. **载荷装配**：`assemble` 将 512 B `PatchConfig` 写入载荷配置槽（`PatchConfig::SIGNATURE` 必须唯一命中）；`blob::build_blob` 生成扁平 blob。
5. **注入与重打包**：`inject` 写入跳板与重定位序言，并将可写 `State` 放入镜像尾部对齐填充区；`patch` 串起完整流程生成 `patched.img`。

宿主诊断子命令（只读输入、不修改原镜像）：`info` / `layout` / `image-map` / `symbols` / `kallsyms` / `offsets` / `survey` / `entries` / `dis` / `holes` / `scratch` / `typehash` / `assemble` / `inject` / `patch`。

---

## 4. 内核载荷与钩子

### 4.1 两段式布局

- `.text` 代码洞位于 `[_stext, _etext)`，被 `map_kernel()` 映射为只读可执行（`PAGE_KERNEL_ROX`），因此**可写状态不能放在代码洞中**。
- 可写 `State` 位于镜像尾部对齐填充区 `[init_pg_end, _end)`，该段以 `PAGE_KERNEL` 可写映射并保持保留。
- 冷启动后该区域不保证清零；首次命中时载荷将代码洞内的只读 `State::new()` 模板拷贝至可写区，并校验 `magic ^ cookie` 哨兵。`init_lock: AtomicU32` 保证初始化原子完成。

### 4.2 跳板 `__stub_slot`

- 首条指令为 `bti c`；入口通过 `ldr x16, [x0]` 读取 `regs->regs[0]` 作为 token，与配置中的 `fast_fail_key` 异或比对：不匹配直接 `ret x10` 返回原函数（**不建栈帧、不改参数寄存器**）。
- 使用 `ret`（而非 `br`）回到 resume 点：在 `CONFIG_ARM64_BTI_KERNEL` 下 `br` 到非 `bti j` 指令会触发 panic，`ret` 不受 BTI 约束。
- 命中路径保存 `x0–x15`、`NZCV`、`x10`（resume PC）与 `x18`（SCS 指针），调用 `stub_hit(resume_pc, pt_regs, token, saved_x18)` 后逆序恢复。
- CI 对载荷产物执行机器断言：text ≤ 28 KiB、`.data`/`.bss` 为 0、`__stub_slot` 位于偏移 0、无未定义外部符号与 GOT 重定位、无自指绝对地址、包含握手与 HMAC 符号、无 FP/SIMD、无 `paciasp/autiasp`、含 `daif` 与 `x18` 保存恢复、签名常量唯一命中。

### 4.3 握手与会话

```text
phase 0  regs[1]=0  初始化 State（首次）、占用槽、派生 nonce          → 返回 63 位 challenge
phase 1  regs[1]=1  regs[2..6] 携带 32 B 响应，常量时间比对          → 0 拒绝 / anon_inode fd
phase 2  regs[1]=2  已建会话上分发命令（跳过 ioctl kretprobe）        → 命令返回值
phase 3  regs[1]=3  允许表内 uid 的凭据提升（su 通道）                → 0 / -EPERM
```

nonce/response 的构造、TTL、槽位与会话绑定校验详见 [KEY_ARCHITECTURE.md](KEY_ARCHITECTURE.md)。

### 4.4 命令字（`0x4B00` 私有空间）

`ioctl` 直接按 `u32` 匹配（不沿用 `_IO*` 宏编码）：

| 命令 | 值 | 语义 | 状态 |
| --- | --- | --- | --- |
| `GrantSession` | `0x4B01` | 返回已建会话 id | 已实现 |
| `ExecTransientSu` | `0x4B02` | 临时切换当前线程 `cred` | 已实现 |
| `RegisterModProc` | `0x4B03` | 为 L0 模块进程授予受限能力 | 已实现 |
| `CommitVfsMap` | `0x4B04` | 提交 L1 虚拟路径映射 | 返回 `-ENOSYS` |
| `SetHideTarget` | `0x4B05` | 配置保持原生视图的进程 | 返回 `-ENOSYS` |
| `RevokeAll` | `0x4B06` | 撤销全部会话与临时权限 | 已实现 |
| `RevokeSession` | `0x4B07` | 撤销单个会话 | 已实现 |
| `SetPolicyUid` | `0x4B08` | 允许表：低 32 位 uid，高 32 位 allow | 已实现 |
| `PatchBootState` | `0x4B09` | 历史保留命令 | 返回 `-ENOSYS` |
| `SetViewUid` | `0x4B0A` | 视图表：低 32 位 uid，高 32 位 on | 已实现 |
| `SetTreeUid` | `0x4B0B` | 管理树拒绝表：低 32 位 uid，高 32 位 on | 已实现 |
| `QuerySubject` | `0x4B0C` | 回读表成员：高 32 位表号，低 32 位 uid → `1/0/负 errno` | 已实现 |
| `ReloadAvcRules` | `0x4B0D` | 从 `/data/adb/phaseroot/avc.allow` 热重载跨域无状态 AVC 放行 | 已实现 |

约定：`uid 0` 永不作为主体（写命令返回 `-EINVAL`）；表满返回 `-ENOMEM`；未知命令返回 `-ENOTTY`。

`RegisterModProc` 的 `arg` 位域：低 40 位为 `CAP_FULL_SET` 内的能力位，bit61 `TRUSTED_AVC`（无状态放行 AVC 拒绝），bit62 `KEEP_UID`（保留原 uid/gid），bit63 `KERNEL_SID`（显式切换内核 SID，默认关闭）。

---

## 5. 状态布局

| 结构 | 容量 / 大小 | 说明 |
| --- | --- | --- |
| `PatchConfig` | 512 B | `entry_id:u16`、`flags:u16`、`fast_fail_key:u64`、`verify_key:[u8;32]`、`priv_dir_hash:[u8;16]`、hook/scratch 描述符与 CRC 密封 |
| `OffsetSlot` | 16 槽 | `TaskCred` 至 `FileSecurity`；缺失槽返回 `OFF_INVALID`，调用方 fail-closed |
| `SymSlot` | 见 `offsets.rs` | 以**内核镜像基址**为基准的 RVA（避免两段 KASLR 各自滑动） |
| `Slot`（握手） | 16 槽 | `ST_FREE` / `ST_ISSUED`；验证后立即清空（单次使用） |
| `Session` | 16 槽 | `SESS_FREE` / `SESS_PENDING` / `SESS_OPEN`；保存 `orig_uid/gid/caps/osid/sid/securebits/seccomp` 供还原 |
| `FileOps` | `0x108` B | `[AtomicU64; 33]`；运行期在可写区构造：`unlocked_ioctl=0x48`、`compat_ioctl=0x50`、`release=0x78` |
| 允许表 | 64 槽 | `allowed_uids` |
| 视图表 | 16 槽 | `emulated_uids` |
| 树拒绝表 | 16 槽 | `tree_denied_uids` |
| 门控标志 | u64 集合 | `allow_applied` / `view_applied` / `tree_applied` / `tree_unavailable` |
| KGSL 归属表 | 512 槽 | `KGSL_OWNER_SLOTS`（仅跨进程 context/timeline ownership 过滤；sysfs/能力查询透传） |

`allow_applied` 的意义：**空表不等于未重放**。撤销最后一条授权后表同样为空，只有尚未建立过表的那次启动才允许读取派生表，已建立的空表即最终决定。

---

## 6. 钩子与路径归一化

| 钩子 | 判定 | 行为 |
| --- | --- | --- |
| `su` 查找 | 调用者 uid ∈ 允许表 | 重定向至真实入口 `/data/local/tmp/.pr_su` |
| `su` 查找 | 不在允许表 | 重定向至 SVE 入口 `/data/local/tmp/.pr_sve`，并登记视图表 |
| 管理树访问 | uid ∈ 树拒绝表 | 拒绝访问；`tree_unavailable` 时按保守侧回答 |
| `init` 打开 boot 脚本 | `tgid==1 && uid==0`，路径逐字节等于目标且只读 | 重定向至 staging 的 init.rc；backing 查找失败则用原指针重跑原函数 |
| `/proc` 访问 | `uid >= 10000` 且 ∈ 树拒绝表 | 目录粒度隔离：`/proc` 与 `/proc/<other>` 返回 `-ENOENT`，允许 `/proc/self` 与 `/proc/thread-self` |
| 首次 `/data` 下 `open` | `allow_applied == 0` | 触发一次性重放（临时 root cred + `TRUSTED_AVC` securebit，读三张主体表后恢复） |

路径匹配由 [pathrules.rs](../crates/kernel-stub/src/pathrules.rs) 统一归一化：折叠重复 `/`、去除 `.` 段、支持多层 `/proc/<pid>/root` 折叠，超长路径含 `..` 时安全回退；`vold.rc` 重定向严格限定于 `init (tgid==1, uid==0)`，未认证引导口已移除。详见 [SVE.md](SVE.md)。

重放约束：无堆分配、不睡眠、单次读上限 512 B（最多 4 轮续读）、失败仅打印一行提示并安静返回、所有出口均执行 `revert_creds`。

派生表格式与闸门：

- 首行必须为 `#pr-table v1 gen=N`；无表头的文件（旧版本、手改或迁移中断）**不是重放源**。
- `/data/adb/phaseroot/replay.block` 存在时禁止任何重放；发布新表成功后才清除闸门。
- 触发路径打开的所有文件均登记在跳过表中，防止钩子递归。

---

## 7. 策略与派生表

`policy.json`（root-only，`/data/adb/phaseroot/policy.json`）为规则数组：

| 字段 | 含义 |
| --- | --- |
| `uid` | 主体 uid（0 永不授权） |
| `package` | 包名 |
| `allowed` | 允许 / 拒绝 |
| `caps_mask` | 能力掩码，默认 `0x0000_01FF_FFFF_FFFF`（`CAP_LAST_CAP=40`） |
| `updated_at` | Unix 秒 |
| `user_id` / `sig_token` / `sig_certs` / `kind` | 授权时的身份绑定；`kind` ∈ `app`（需签名绑定）或 `system`（内置登记的平台主体） |

身份核验规则：`allow` 前必须经包管理器校验 uid 与签名证书集；查询失败、uid 不匹配或无签名（且未显式 `--system`）一律拒绝写入。平台主体仅接受内置登记表（`com.android.shell`、`com.android.settings`、`com.android.bluetooth`），夹具需设置 `PHASEROOT_ALLOW_TEST_SUBJECTS=1`。

派生表（`allow.uids`、`view.uids`、`tree.deny`）以「表头 + 十进制 uid 行」生成，只含有效主体且排除 uid 0。

三份账本与一份影子：

| 文件 | 写入者 | 语义 |
| --- | --- | --- |
| `pending-runtime` | CLI / Manager | 尚未确认落地的运行态变更（每行 uid） |
| `policy-journal` | CLI / Manager | `uid|package|desired|stage|at[|txn]`，`stage` ∈ `intent/remove-intent/runtime-pending/recovered` |
| `subject.txn` | 主体事务层 | 未闭合的两阶段提交意图 |
| `runtime-shadow` | CLI / 守护 | 上一次成功对齐的运行期快照，供 `boot-stage` 对账 |

守护发布派生表时受三份账本约束（[ledger.rs](../crates/pr-daemon/src/ledger.rs)）：三账本合并为排除集合，发布集合 = 允许规则 − 排除集合；任一账本存在但不可读或超限时**拒绝发布并保留上一次的表**，仅文件不存在按空处理。

跨进程写者互斥：守护的 `set_rule` 与 CLI 直写路径均先获取 `<state>/policy.lock` 排他锁，再在读快照—写文档—发布派生表全过程中持锁；CLI 的 ADMIN 回写同样取该锁。

---

## 8. 主体两阶段提交与启动对账

三张主体表（allow / view / tree deny）各有「磁盘半」与「内核半」，提交顺序固定为 **意图 → 磁盘 → 内核 → 回执**，磁盘半以回读判定而非返回码：

- 保守侧：allow 与 view 的保守侧为不在表内，tree deny 的保守侧为在表内。
- 未闭合主体在确认前只允许朝保守方向移动，反向授予返回 `Refused`。
- `RuntimeOutcome` 区分 `Confirmed`、`Unverified`（内核不支持回读）、`Refused`（内核拒绝）与 `Mismatch{observed}`（写入被接受但回读相反）。
- 闭合要求 `subject.gen`、清除意图与写入回执同属一次事务；保留最近 32 条回执于 `subject.receipts`。

| 内核半 | 磁盘半 | 返回 | 记录 |
| --- | --- | --- | --- |
| 回读为预期 | 保持新内容，写 gen + 回执 | `Ok(disk=committed, runtime=confirmed)` | 意图清除 |
| 内核拒绝 | 回读确认还原为旧内容 | `Err(Refused)` | 意图清除，回执 `rolled_back/refused` |
| 内核拒绝且还原失败 | 改为保守内容 | `Err(Unconfirmed)` | `phase=conservative` |
| 写被接受但回读相反 | 改为保守内容 | `Err(Unconfirmed)` | `phase=mismatch` |
| 不支持回读 | 改为保守内容 | `Ok(runtime=unverified)` | `phase=runtime_unknown` |
| 终态记录写失败 | 已提交 | `Err(Unconfirmed)` | `phase=receipt_pending`，按 txn 对账 |

### 启动阶段与慢段归属

`boot.sh` 由内核重定向的 init oneshot 执行，只跑快段并立即退出：入口权限自愈（`entry repair`）→ 表迁移 → 守护启动（最多重试 3 次）→ 三个 `boot-stage` 记录 → 一次对账尝试。

因为 init 会在 oneshot 退出时回收进程组与 cgroup，等待框架就绪的慢段由 `pr-daemon`（自身 `setsid` 并写入 `cgroup.procs` 逃逸）派生 `prctl boot late-phase` 完成：轮询 `pm` 就绪（≤ 300 次 × 2 s）→ 重放 `boot-completed` → `privacy reconcile`。

`prctl mod boot-stage` 的兜底顺序：

1. 置起闸门 `replay.block`（`boot_updating`），防止并发懒重放读到半更新表；
2. 将无表头旧表迁移为带表头格式；
3. 将未闭合的 view / tree deny 记录按保守侧重写；
4. 计算 `blocked`（账本不可读、策略不可核验、主体记录不可读或闸门失败）；
5. 未阻断时发布 `allow.uids`（排除未确认主体），发布成功才清除闸门；
6. **内核对账**：对每个应授权主体调用 `0x4B0C` 查询，缺失即补发；对 `runtime-shadow` 中有而策略中已撤销的主体执行撤销，并重写影子；旧内核不支持查询时计入 `unsupported`；
7. **身份复核（仅 `boot-completed`）**：逐条重校验 `allowed` 应用规则的 uid / 证书集 / token，失败即撤销运行期授权并写入 `pending-runtime`；平台主体（`kind=system`）跳过。

`prctl` 直写策略遵循相同链路：准备 → 身份校验 → 写 `pending-runtime` → 写 journal 意图 → 优先走守护 `ADMIN` → 下发内核 → 回读 `policy.json` → 清 pending。仅在守护 `NotStarted` 时允许回退直写文件；若子进程结果为 `Unknown` 则禁止回退。

---

## 9. 设备画像与可移植性

设备相关路径一律通过 `prctl device profile` 探测，不硬编码：

| 字段 | 探测顺序 |
| --- | --- |
| `su_entry` | `product/bin/su` → `system/bin/su` → `system/xbin/su` → `system/sbin/su` → `vendor/bin/su` → `odm/bin/su` → `su/bin/su` → `debug_ramdisk/su` |
| `tmp_dir` | `data/local/tmp` → `data/misc/phase-tmp` → `dev/shm` |
| `init_rc` | `system/etc/init/vold.rc` → `vendor/etc/init/vendor.rc` → `system/etc/init/hw/init.rc`（`EACCES` 亦计为存在） |
| `bin_dir` | `system/bin` → `system_ext/bin` → `product/bin` → `vendor/bin` → `odm/bin` → runtime apex |
| `backing` / `backing_emulation` | 由 `tmp_dir` 推出（`.pr_su` / `.pr_sve`） |
| `tools.pm/appops/settings` | 按目录查找，缺失时回退 `cmd <tool>` |

内核载荷编译期内置的名字集需覆盖目标机型实际路径；若新机型使用其它路径，需在重编镜像前扩展名字集（纯字符串比较，不改变 ABI）。

---

## 10. Manager 桥

`DirectKernelBridgeClient` 采用零端口、零守护的直连内核模式：

- 由用户私钥派生 `(entry_id, fast_fail_key, verify_key)`，`entry_id` 映射到 `mincore` / `msync` / `capget` / `getpriority` 四个冷门 syscall；
- 握手与命令固定在同一专用工作线程执行（绑定键为线程级 `start_time`），随后以 `PHASE_DISPATCH=2` 直接下发 `0x4B0x`；
- 策略变更优先经 `prctl policy allow|deny|revoke`（走守护 `ADMIN`），并按三态判定 CLI 启动结果：

| 状态 | 触发 | 允许回退 |
| --- | --- | --- |
| `NotStarted(reason)` | 二进制缺失、密钥不可用、`exec` 未成功 | 允许直写 `policy.json` |
| `Completed(rc, out, err)` | 子进程结束并取得退出码与输出 | 不回退，按 rc 判定 |
| `Unknown(reason, cause)` | 已创建但读写输出或等待退出失败、超时 | 不回退，保留原事务继续确认 |

- 模块与启动阶段通过子进程调用 `prctl mod ...` 并解析 JSON；`bootStage` 判定键与 `prctl` 的 `boot_stage_json` 一致；
- 口令由 `PassphraseVault`（Android Keystore 包裹）保存在应用侧，仅用于本地启动守护。

---

## 11. 模块运行时与内核无关性

模块以**用户态进程**运行，不进入内核、不使用 overlayfs 或修改 sepolicy。核心约束：

- 目录限定 `/data/adb/phaseroot/modules/<id>/`；`/data/adb/modules` 仅用于 `foreign-list` 盘点，不执行外来脚本；
- 清单 `module.prop` 以 `id/name/version/...` 描述元数据，结合 `provides` / `requires` 做能力拓扑；
- 通过 `RegisterModProc` 下发受限能力集，`secontext` + `trusted_avc` / `avc_allow` 控制 SELinux 域切换与无状态放行；
- 分阶段（`post-fs-data` / `service` / `boot-completed`）拉起，以 `<boot_id>` 标记保证每阶段至多执行一次。

完整清单字段、能力表、注册表快照与 WebUI 桥见 [MODULE_INTERFACE.md](MODULE_INTERFACE.md)。

---

## 12. 架构不变量

改动以下任一约定都会改变安全结论，必须同步更新文档与回归测试：

- 跳板 miss 路径不建栈帧、不改参数寄存器；命中路径保存并恢复 `x10`、`x18`、`NZCV`。
- 内核永不接受 `uid 0` 作为主体；表满返回 `-ENOMEM`，未知命令返回 `-ENOTTY`。
- 运行期确认只能来自内核回读，不能仅凭 `ioctl` 返回 0。
- 主体表与账本的读失败绝不等于空：解析错误、坏行或不可读均阻断或报错，仅文件不存在按空处理。
- 凭据类文件以 `0600` 一次性创建，无先写 `0644` 再改权的窗口。
- 未闭合提交在确认前只允许向保守侧移动。
- 派生表缺少 `#pr-table` 表头不得作为重放源；`replay.block` 存在时不重放。
- 视图发布失败不得留下半棵树，也不得让入口指向不存在的树。
- SVE 入口不得携带密钥、不得触达内核通道。
