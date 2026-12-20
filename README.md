<div align="center">

# PhaseRoot

**面向 Android GKI 的内核载荷与用户态模块运行时**

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](#)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

把 root 判定收进内核允许表，把隐蔽性与模块生态留在用户态。

[核心优势](#核心优势) · [系统架构](#系统架构) · [核心设计](#核心设计) · [快速开始](#快速开始) · [文档导航](#文档导航)

</div>

---

## 核心优势

- **内核态单点判定**：`su` 是否可用完全由内核允许表决定，不依赖常驻守护进程，缺失槽位或非法状态一律 fail-closed；未授权请求返回与 stock 设备一致的结果。
- **密钥与判定分离**：入口 `pr-su`、仿真入口 `pr-sve` 与 Manager 均不持有 P-256 签名私钥；内核握手、变更通道与密文封装各自使用独立派生密钥。
- **按 UID 的隐蔽收敛**：`allow.uids` / `view.uids` / `tree.deny` 三张主体表相互解耦；面向未授权应用提供声明式合成视图与 `/proc` 目录级隔离，不靠全局掩耳盗铃。
- **两阶段事务与开机对账**：每张主体表都具备磁盘半与内核半的回读确认、三份账本过滤与 `boot-completed` 身份复核，防止撤销被状态漂移"复活"。
- **可移植模块运行时（ABI v2）**：原生支持 SELinux 域切换、无状态 AVC 放行与能力拓扑协商，可直接承接 Zygisk / LSPosed / TEESimulator 类模块，而不必把具体业务写进内核。
- **零端口直连与可复现构建**：Manager 通过 4 个冷门系统调用与专用工作线程直连内核会话；`patch-engine` 支持离线解析、偏移推导、注入与一键重打包。

## 系统架构

```mermaid
flowchart TB
    subgraph Host["离线构建侧 · Host (std)"]
        PE["patch-engine<br/>镜像解析 · 偏移推导 · 载荷注入"]
    end

    subgraph Userspace["设备用户态 · Userspace"]
        direction LR
        MGR["Manager (Kotlin)<br/>零端口直连 · WebUI 桥"]
        CLI["prctl<br/>策略 · 模块 · 启动 · 诊断"]
        DM["pr-daemon<br/>P-256 私钥 · ADMIN · 账本"]
        SU["pr-su<br/>真实 su 入口"]
        SVE["pr-sve<br/>仿真入口 (无密钥)"]
        CLI <-->|"ADMIN (HMAC + txn) / 派生表"| DM
    end

    subgraph Kernel["内核态 · EL1 (no_std)"]
        KS["kernel-stub<br/>__stub_slot 跳板 · 两阶段 HMAC 握手 · 钩子引擎 · 三张内核表"]
    end

    PE -.->|"512 B PatchConfig (boot.img)"| KS
    MGR -->|"4 syscall 直连 / CLI"| KS
    CLI -->|"HMAC 握手 · 0x4B0x"| KS
    SU -->|"PHASE_SU (允许表判定)"| KS
    SVE -.->|"调用者凭据 · 仅合成视图"| KS

    classDef host fill:#1d4ed8,stroke:#93c5fd,stroke-width:1.5px,color:#ffffff
    classDef ctrl fill:#1e293b,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc
    classDef auth fill:#3730a3,stroke:#a5b4fc,stroke-width:1.5px,color:#eef2ff
    classDef entry fill:#0f766e,stroke:#5eead4,stroke-width:1.5px,color:#f0fdfa
    classDef kern fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe

    class PE host
    class MGR,CLI ctrl
    class DM auth
    class SU,SVE entry
    class KS kern

    style Host fill:none,stroke:#3b82f6,stroke-width:1.5px,stroke-dasharray:5 3
    style Userspace fill:none,stroke:#64748b,stroke-width:1.5px,stroke-dasharray:5 3
    style Kernel fill:none,stroke:#0ea5e9,stroke-width:1.5px
```

| 目录 | 说明 |
| --- | --- |
| `crates/kernel-stub` | EL1 内核载荷：`__stub_slot` 跳板、两阶段握手、su/管理树/`/proc`/init.rc 钩子与启动重放 |
| `crates/shared-abi` | 三端共享契约：512 B `PatchConfig`、偏移/符号槽、`0x4B00` 命令字 |
| `crates/patch-engine` | 宿主构建引擎：镜像解析、符号/偏移推导、注入点筛选与重打包 |
| `crates/crypto-kern` / `crypto-host` / `pr-keys` | 零分配内核 HMAC、口令派生、P-256 签名封装与指纹 |
| `crates/pr-daemon` / `pr-cli` | 守护进程与 `prctl` / `pr-su` / `pr-sve` 多入口二进制 |
| `android/` · `module/` · `scripts/` | Manager 应用、TEESimulator 兼容模块示例与构建/运维脚本 |

## 核心设计

### 密钥与鉴权体系

口令与 32 字节设备盐经 Argon2id（19 MiB / t=3 / p=1）派生根密钥后，分流为两条独立密钥树：用户态 P-256 签名私钥仅驻留内存；内核握手材料（`entry_id`、`fast_fail_key`、`verify_key`、`priv_dir_hash`）封入 512 B `PatchConfig` 写入 boot 镜像。EL1 握手采用两阶段寄存器 HMAC-SHA256 挑战—应答，配合 `CNTVCT_EL0` 短 TTL、单次握手槽与 `(start_time, uid)` 会话绑定；`ADMIN` 通道另以 `fast_fail_key` 派生 MAC 密钥，叠加 root peer、±300 s 时钟窗、512 条持久化回执与 `O_NOFOLLOW` 文件校验。

完整派生标签、握手公式与信任边界见 **[密钥与鉴权架构](docs/KEY_ARCHITECTURE.md)**。

### 模块接口（ABI v2）

模块运行在用户态（`/data/adb/phaseroot/modules/<id>/`），通过 `module.prop` 声明能力、SELinux 域、`avc_allow` 与注入元数据；宿主机通过 `RegisterModProc` 与 `0x4B0D` 热重载提供域切换、无状态 AVC 放行与 cgroup 逃逸。外部加载器可按拓扑顺序解析 `provides`/`requires`，并从 `prctl mod registry`（`schema_version: 2`）读取统一的模块与策略快照；模块 WebUI 通过 `prctl mod stage-webroot` 以私有权限暂存后注入 `window.ksu`。

清单字段、能力表与移植示例见 **[模块接口规范](docs/MODULE_INTERFACE.md)**。

### 主体视图仿真与隔离（SVE）

三张主体表按 UID 解耦：允许 `su` 不代表可见管理树。未授权查找 `su` 时，内核将其透明重定向至无密钥、无内核通道的 `pr-sve`；管理树与 `/proc` 的访问控制基于归一化路径与目录粒度拒绝，避免 `readdir`/`lookup` 结论不一致。主体视图仿真（Subject View Emulation，SVE）对外展示的视图由 `fixtures.list` 声明并原子发布到合成树，同时对路径变体、多层 `/proc/<pid>/root` 与框架隐私通道（`prctl privacy`）做收敛。

三张表语义、视图护栏与隔离边界见 **[主体视图仿真与隔离（SVE）](docs/SVE.md)**。

## 快速开始

### 1. 宿主门禁与测试

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. 交叉构建载荷与设备侧二进制

```sh
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub
cargo build --release -p pr-cli --bins --features dev-entry --target aarch64-unknown-linux-musl
```

### 3. 生成凭据并打补丁镜像

```sh
# 生成 512 B PatchConfig（0600），包含 entry_id / fast_fail_key / verify_key
./target/release/prctl keygen --out <SECRETS>

# 离线解析 boot.img 并注入载荷
./target/release/patch-engine patch boot.img --out out/boot-patched.img --secrets <SECRETS>
```

刷写、开机守护配置、策略下发与排障详见 **[使用手册](docs/USAGE.md)**，QEMU 无设备验收见同文档 §11.9。

## 文档导航

| 文档 | 内容 |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 系统分层、内核两段式布局、命令字、状态布局、两阶段提交与启动对账 |
| [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md) | 双密钥树、KDF 参数、EL1 握手会话、`ADMIN` 通道与信任边界 |
| [docs/MODULE_INTERFACE.md](docs/MODULE_INTERFACE.md) | 模块 ABI v2、`module.prop`、能力协商、注册表快照与 WebUI 桥 |
| [docs/SVE.md](docs/SVE.md) | 主体视图仿真（Subject View Emulation）、三张主体表、合成视图发布、路径归一化与隔离边界 |
| [docs/USAGE.md](docs/USAGE.md) | `prctl` / `pr-daemon` 命令参考、部署、迁移与故障排查 |
| [SECURITY.md](SECURITY.md) | 安全模型、攻击面处置、检测面现状与未闭合项 |
| [module/teesim/](module/teesim/) | TEESimulator 兼容模块示例 |

## 边界与许可证

- **实验性项目**：宿主侧分析、APK 构建与真机兼容性记录彼此独立，不构成对所有机型与 Android 版本的兼容承诺。
- **不承诺绕过硬件证明**：bootloader 真实状态无法骗过 TEE / Play Integrity；能提取或改写 `boot.img`、或持有本机 root 的主体不在防护范围内。
- **许可协议**：本项目采用 `GPL-2.0-only` 许可，详见 [LICENSE-GPL-2.0](LICENSE-GPL-2.0)。
