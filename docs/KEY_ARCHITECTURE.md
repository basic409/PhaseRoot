# 密钥与鉴权架构

本文说明 PhaseRoot 的密钥派生、设备配置块、EL1 握手会话、`ADMIN` 鉴权通道与信任边界。所有参数与标签均与源码一致，供审计与移植参考。

相关文档：[系统架构](ARCHITECTURE.md) · [主体视图仿真与隔离（SVE）](SVE.md) · [安全模型](../SECURITY.md) · [使用手册](USAGE.md)

---

## 1. 双密钥树总览

PhaseRoot 将**授权签名能力**与**内核握手能力**分为两条独立派生链路，避免单一材料同时暴露在用户态与 boot 镜像中：

```mermaid
flowchart TB
    Pass["用户口令 (stdin / KeyStore Vault)"]
    Salt["32 字节设备盐 (salt.bin, 0600)"]
    Argon["Argon2id (m=19 MiB, t=3, p=1)"]
    Master["32 字节主密钥"]

    Pass --> Argon
    Salt --> Argon
    Argon --> Master

    subgraph UserTree["用户态密钥树 (pr-keys / Manager)"]
        Master --> HK1["HKDF-SHA256"]
        HK1 -->|"info = phaseroot:v1:sign"| P256["P-256 ECDSA 私钥 (常驻内存, 不落盘明文)"]
        HK1 -->|"info = phaseroot:v1:ecdh"| ECDH["P-256 ECDH 协商密钥 (ECIES 封装)"]
        HK1 -->|"info = phaseroot:v1:entry-seal"| Seal["AES-256-GCM 封装密钥"]
        P256 --> Pub["P-256 公钥 (内嵌入口 / keys/pub.hex)"]
    end

    subgraph KernelTree["内核握手密钥树 (crypto-host / PatchConfig)"]
        Master --> HK2["HKDF-SHA256"]
        HK2 -->|"label = phaseroot/entry-id/v1"| EntryId["entry_id (2 B)"]
        HK2 -->|"label = phaseroot/fast-fail-key/v1"| Ffk["fast_fail_key (8 B)"]
        HK2 -->|"verify label"| Vk["verify_key (32 B)"]
        HK2 -->|"priv-dir label"| Pdh["priv_dir_hash (16 B)"]
        EntryId --> Cfg["512 B PatchConfig (写入并封入 boot.img)"]
        Ffk --> Cfg
        Vk --> Cfg
        Pdh --> Cfg
    end

    Ffk -.->|"HKDF-SHA256: PhaseRoot:AdminAuth:v1 / admin_mac_key"| AdminMac["ADMIN MAC Key"]

    classDef input fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc
    classDef kdf fill:#1e293b,stroke:#60a5fa,stroke-width:1.5px,color:#f8fafc
    classDef userKey fill:#3730a3,stroke:#a5b4fc,stroke-width:1.5px,color:#eef2ff
    classDef kernKey fill:#0f766e,stroke:#5eead4,stroke-width:1.5px,color:#f0fdfa
    classDef artifact fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe

    class Pass,Salt input
    class Argon,Master,HK1,HK2 kdf
    class P256,ECDH,Seal,Pub userKey
    class EntryId,Ffk,Vk,Pdh,AdminMac kernKey
    class Cfg artifact

    style UserTree fill:none,stroke:#6366f1,stroke-width:1.5px,stroke-dasharray:5 3
    style KernelTree fill:none,stroke:#0ea5e9,stroke-width:1.5px,stroke-dasharray:5 3
```

### 1.1 材料职责对照

| 材料 | 派生产物 / 来源 | 存放位置 | 持有者 |
| --- | --- | --- | --- |
| 口令 + 32 B 盐 | Argon2id 32 B 根密钥 | 口令不落盘；盐位于 `keys/salt.bin`（`0600`） | 操作者输入 / Manager `PassphraseVault` |
| P-256 签名私钥 | `HKDF-SHA256(info="phaseroot:v1:sign")` | 仅内存（`KeyMaterial` 不可 `Clone`） | `pr-daemon`（运行期）、离线 `prctl keygen/sign` |
| 公钥与指纹 | SEC1 压缩/未压缩公钥；指纹为 SHA-256 前 8 字节 hex | 内嵌入口二进制；`keys/pub.hex` | `pr-su`、`pr-daemon`、`prctl doctor` |
| `PatchConfig`（512 B） | 见下表 | `boot.img` 内核配置槽 | `kernel-stub`、`prctl --secrets`、`pr-daemon --secrets` |
| `fast_fail_key`（8 B） | `HKDF-SHA256` 标签 `phaseroot/fast-fail-key/v1` | `PatchConfig` | `kernel-stub`、`prctl`、`pr-daemon` |
| `verify_key`（32 B） | `HKDF-SHA256` | `PatchConfig` | `kernel-stub`、`prctl`、`pr-daemon` |
| `ADMIN` MAC Key | `HKDF-SHA256(ikm=fast_fail_key, salt=b"PhaseRoot:AdminAuth:v1", info=b"admin_mac_key")` | 运行期内存 | `pr-daemon`（仅在可信 `--secrets` 就绪后启用）、`prctl` |
| 封装口令密文 | `AES-256-GCM`（KEK = `verify_key`） | `<state>/pass.sealed`（`0600`） | `prctl daemon seal` / `daemon start --sealed` |

### 1.2 512 B `PatchConfig` 布局

`PatchConfig` 由 [crates/shared-abi/src/config.rs](../crates/shared-abi/src/config.rs) 定义，包含：

- `entry_id: u16`、`flags: u16`、`KDF_PROFILE_HOST_ARGON2_V1`
- `fast_fail_key: u64`
- `verify_key: [u8; 32]`
- `priv_dir_hash: [u8; 16]`
- hook 入口/暂存区描述符与 `PatchConfig::SIGNATURE`
- 末尾 CRC 密封（`patch-engine` 装配时校验签名常量唯一命中）

`entry_id` 通过确定性池映射到四个冷门系统调用（`mincore`、`msync`、`capget`、`getpriority`），既避开 libc 常用路径，也避免在握手前触发文件路径钩子造成递归。

---

## 2. KDF 固定参数

| 项 | 值 |
| --- | --- |
| KDF | Argon2id |
| 内存 `m` | `19_456` KiB（19 MiB） |
| 迭代 `t` | `3` |
| 并行度 `p` | `1` |
| 盐长 `SALT_LEN` | 精确 `32` 字节（长度不符直接拒绝） |
| 根密钥长度 | 32 字节 |
| 域分离标签（`pr-keys`） | `phaseroot:v1:sign`、`phaseroot:v1:ecdh`、`phaseroot:v1:entry-seal` |
| 入口封装格式 | `SEAL_MAGIC = b"PRK1"`、`SEAL_VERSION = 1`、`AES-256-GCM` |
| 域分离标签（`crypto-host`） | `phaseroot/entry-id/v1`、`phaseroot/fast-fail-key/v1`、`phaseroot/verify-key/v1`、`phaseroot/priv-dir-hash/v1` |
| 域分离标签（Manager 直连） | `PhaseRoot:KernelSecrets:v1` + 子标签 `entry_id` / `fast_fail_key` / `verify_key` |

同一口令与 32 字节盐在两侧派生一致，但不构成共享存储：P-256 私钥从不写入 `PatchConfig`，`boot.img` 被提取也不会暴露签名私钥。

### 2.1 内存与传递约束

- `pr-keys` 的 `KeyMaterial` 不实现 `Clone`，`Debug` 输出固定为 `KeyMaterial([REDACTED])`；`crypto-host` 的 `Secrets` 实现 `ZeroizeOnDrop`，`Debug` 输出 `[REDACTED]`。
- 口令仅通过 stdin（`--key64-stdin` / `prctl keygen` / `prctl daemon seal`）或临时 `--pass-file` 传入，不进入进程 argv。
- 守护不提供「将明文口令持久化为 `0600` 文件」的无人值守模式；需要自动启动时必须使用 `prctl daemon seal`，以 `verify_key` 为 KEK 加密为 `pass.sealed`，启动时解封后经 stdin 交给守护。
- `sha2` / `hmac` 当前版本不提供 `zeroize` feature，摘要中间状态由上层对象生命周期控制（详见根 [Cargo.toml](../Cargo.toml) 说明）。

---

## 3. EL1 两阶段握手与会话绑定

内核载荷不依赖文件路径或共享内存，而是通过 token 与寄存器完成挑战—应答：

### 3.1 协议阶段（`regs[1]` 区分）

| 阶段 | 请求 | 内核动作 | 响应 |
| --- | --- | --- | --- |
| `0` | `regs[1]=0` | 首次命中初始化 `State`；占用空闲 `Slot`（16 槽）；派生 nonce | 返回 63 位 `challenge`（非零） |
| `1` | `regs[1]=1` + `regs[2..6]` 携带 32 B 响应 | 常量时间比对响应；通过后立即清除握手槽（单次使用）并创建 `anon_inode` fd 会话 | `0`（拒绝）或会话 fd / id |
| `2` | `regs[1]=2`（建会话后的分发） | 校验会话绑定并跳过 `ioctl` kretprobe，分派 `0x4B0x` 命令 | 命令返回值 / `-errno` |
| `3` | `regs[1]=3` | 允许表内 uid 的凭据提升（`PHASE_SU`） | `0` / `-EPERM` |

### 3.2 密码学构造

```text
nonce     = HMAC-SHA256(verify_key, "phaseroot/nonce/v1" || le64(seq) || le64(CNTVCT_EL0) || binding)
challenge = first_8_bytes(nonce) & ~(1 << 63)，若为 0 则置 1
response  = HMAC-SHA256(verify_key, "phaseroot/response/v1" || le64(challenge) || le32(uid))
```

- **域分离**：nonce 与 response 使用不同前缀，防止挑战被直接复用为应答。
- **常量时间比较**：内核使用 `subtle` 常量时间比较，不泄露前缀匹配长度。
- **TTL**：`1 << 24` 个 `CNTVCT_EL0` tick（19.2 MHz 下约 0.87 s）；计数器回绕按过期处理（fail-closed）。
- **单次使用**：16 个握手槽在验证后立即清空，不保留可重放挑战。

### 3.3 会话绑定 `SessionBinding(start_time, uid)`

- 会话记录 `(start_time, uid)`，`tgid` 槽保留为 0（`TaskStartTime` 为线程级，因此仅完成握手的线程可使用会话）。
- 每次 `unlocked_ioctl` 都重新读取当前任务的 `start_time` 与 `uid` 与绑定比对，挡住：
  - `SCM_RIGHTS` 跨进程传 fd；
  - `fork` 继承 fd；
  - `execve` 后沿用旧句柄；
  - PID 复用碰撞。
- 16 个会话槽记录原始 `orig_uid/gid/caps/osid/sid/securebits/seccomp`，执行结束或 `RevokeSession`/`RevokeAll` 时精确还原；`FileOps` 以 `[AtomicU64; 33]` 在可写区动态构造，含 `unlocked_ioctl`（`0x48`）、`compat_ioctl`（`0x50`）与 `release`（`0x78`）。

---

## 4. `ADMIN` 鉴权通道

`ADMIN` 用于策略变更、模块/账本类写操作以及 Manager 侧经 `prctl` 触发的受控写入。

### 4.1 通信与鉴权约束

| 维度 | 约束 |
| --- | --- |
| Socket 权限 | 目录 `0700`，socket 文件 `0600` |
| 对端身份 | `SO_PEERCRED` 强制校验 `uid == 0` |
| 启用条件 | 守护仅在 `--secrets` 可信（root 属主、`0600`）时启用 `ADMIN`，否则 fail-closed |
| 请求格式 | `ADMIN <txn> <op> [<arg>...] ts=<unix_secs> mac=<hex>` |
| MAC 算法 | `HMAC-SHA256(admin_mac_key, "<txn>|<op>|<ts>|<arg1>|...")` |
| 时间窗 | `MAX_CLOCK_SKEW_SECS = 300` 秒，超窗拒绝 |
| 参数规范化 | `txn` 严格字符集校验；布尔参数仅接受 `"0"` / `"1"`；拒绝空参数或控制字符 |
| 防重放 | 持久化最近 512 条回执与 `#min_ts=<u64>` 水位，重放或过期事务直接拒绝 |
| 资源上限 | `MAX_CONCURRENT_CONNS = 32`，单连接 IO 超时 5 秒 |
| 敏感文件访问 | `daemon.conf`、`--pass-file`、`admin-receipts.log` 使用 `O_NOFOLLOW` + `fstat` 校验属主与权限位 |

### 4.2 回执与失败策略

- 每个变更操作返回含 `txn` 的回执（如 `OK <uid> gen=<n> txn=<id>`），`txn` 回写到 local 记录，供崩溃或超时后继续确认。
- CLI 只有在子进程 `NotStarted` 时才允许回退直写 `policy.json`；`Completed` 按返回码判定，`Unknown` 禁止回退。
- 守护对派生表的发布受三份账本过滤，与 CLI 共用 `<state>/policy.lock` 排他锁和同一 `subject.gen` 语义。

---

## 5. 信任边界与分发原则

| 构件 | 运行身份 | 持有的密钥材料 | 能力上限 |
| --- | --- | --- | --- |
| `kernel-stub`（EL1） | 内核态 | `PatchConfig`（`fast_fail_key`、`verify_key`） | 仅响应持有匹配 token 与 HMAC 的请求；不读取业务规则 |
| `pr-su`（入口） | 调用者 | 无（仅内嵌公钥指纹） | 发起一次 `PHASE_SU`；判定在内核允许表，无权即返回 `-EPERM` |
| `pr-daemon` | root 用户态 | P-256 私钥（内存）、`ADMIN` MAC Key、`verify_key` | 持有私钥与 `ADMIN` 通道；服务口仅限 `0600` + peer `uid=0` |
| `prctl` | root / 调用者 | 仅在操作显式传入 `--secrets` 时加载 | 下发变更需 `--secrets`；校验入口与策略状态 |
| `pr-sve`（仿真入口） | 调用者自身 uid | **无** | 无内核通道、不读管理树；仅按探测形态返回合成视图 |
| Manager | 应用 uid | Android Keystore 包裹口令（用户输入派生） | 不内置密钥；通过 `ADMIN` 或内核直连发起请求 |
| `boot.img` | 静态信任根 | 含 `PatchConfig` 派生材料 | 可提取 `fast_fail_key` / `verify_key`，因此能改写或提取 boot 镜像的主体不在防护范围内 |

核心结论：**入口、视图仿真层与 Manager 均不持有签名私钥**。真正决定权限的两点只有「内核允许表」与「守护侧持有私钥的授权应答」；拿到入口二进制不等于拿到授权，重建 boot 镜像则在威胁模型之外。
