<div align="center">

# PhaseRoot

**全新一代 Android Root 实现方式**

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](#)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

不止是换皮 Root——从内核判定、运行表面到端内直刷，全链路重新设计。

[核心优势](#核心优势) · [系统架构](#系统架构) · [核心设计](#核心设计) · [快速开始](#快速开始) · [文档导航](#文档导航)

</div>

---

## 核心优势

- **全新无痕架构，天生低存在感**：不改 `init_boot` / ramdisk、不挂载外部 `.ko` 内核模块、不常驻监听端口。将极简执行单元直接融入原厂 `boot.img`，开机即原生隐身。
- **原厂级表面一致与按需隔离（SVE）**：授权表、视图表与管理树完全解耦。未授权应用看到的运行表面与未 Root 设备一致，无 `su` 残留、无全局挂载污染。
- **零源码广谱适配，主流 GKI 机型通吃**：内置离线镜像解析与自动偏移推导引擎，直接基于原厂 `boot.img` 完成解析与注入，广泛覆盖 GKI `5.10` / `5.15` / `6.1` / `6.6` 骁龙与天玑多品牌机型。
- **端内一键修补、直刷与无痛迁移**：无需电脑与反复 Fastboot。应用内即可完成原厂备份、密钥修补、分区直刷、刷后回读校验与多模式重启；支持从 KernelSU 等方案平滑迁移并自动清理残留。
- **独立密钥鉴权与默认安全基线**：每台设备由独立口令派生凭据，内核级单点判定、防重放且默认 fail-closed；高风险开发入口在发布构建中默认关闭。
- **极简内核 + 现代用户态模块生态（ABI v2）**：内核保持极简稳定，用户态原生承接现代模块、SELinux 域策略与独立安全 WebUI。

## 系统架构

```mermaid
flowchart TB
    subgraph Host["离线构建 · Host"]
        PE("patch-engine<br/>镜像解析 · 偏移推导 · 载荷注入")
    end

    subgraph Userspace["设备用户态 · Userspace"]
        direction LR
        MGR("Manager (Kotlin)<br/>直连通道 · WebUI 桥 · 端内直刷")
        CLI("prctl<br/>策略 · 模块 · 诊断")
        DM("pr-daemon<br/>私钥 · ADMIN · 账本")
        SU("pr-su<br/>真实入口")
        SVE("pr-sve<br/>仿真入口 · 无密钥")
        CLI <-->|"ADMIN / 派生表"| DM
    end

    subgraph Kernel["内核态 · EL1"]
        KS("kernel-stub (no_std)<br/>跳板 · HMAC 握手 · 钩子引擎 · 三张内核表")
    end

    PE -.->|"PatchConfig (boot.img)"| KS
    MGR -->|"4 syscall 直连"| KS
    CLI -->|"HMAC · 0x4B0x"| KS
    SU -->|"PHASE_SU"| KS
    SVE -.->|"调用者凭据"| KS

    classDef box fill:#161b22,stroke:#475569,stroke-width:1.2px,color:#e6edf3
    classDef core fill:#0d1117,stroke:#3b82f6,stroke-width:2px,color:#f8fafc

    class PE,MGR,CLI,DM,SU,SVE box
    class KS core

    style Host fill:none,stroke:#475569,stroke-width:1px,stroke-dasharray:4 4
    style Userspace fill:none,stroke:#475569,stroke-width:1px,stroke-dasharray:4 4
    style Kernel fill:none,stroke:#475569,stroke-width:1px,stroke-dasharray:4 4
```

| 目录 | 说明 |
| --- | --- |
| `crates/kernel-stub` | EL1 内核载荷：`__stub_slot` 跳板、两阶段握手、su/管理树/`/proc`/init.rc 钩子与启动重放 |
| `crates/shared-abi` | 三端共享契约：512 B `PatchConfig`（含动态载荷版本与指纹）、偏移/符号槽、`0x4B00` 命令字 |
| `crates/patch-engine` | 离线镜像引擎：多 GKI 解析、符号/偏移推导、注入点筛选、重打包与 KernelSU ramdisk 清理 |
| `crates/crypto-kern` / `crypto-host` / `pr-keys` | 零分配内核 HMAC、口令派生、P-256 签名封装与指纹 |
| `crates/pr-daemon` / `pr-cli` | 授权守护进程与 `prctl` / `pr-su` / `pr-sve` 多入口二进制 |
| `android/` · `scripts/` | Manager 应用与构建/运维脚本 |

## 核心设计

### 密钥与鉴权体系

口令与设备盐派生根密钥后分流为两条独立密钥树：用户态签名私钥仅驻留内存；内核握手材料封入 512 B `PatchConfig` 随 `boot.img` 注入。EL1 握手采用两阶段寄存器 HMAC-SHA256 挑战—应答、短 TTL 单次握手槽与 `(start_time, uid)` 会话绑定；`ADMIN` 通道叠加 root peer 校验、时钟窗与持久化回执防重放。

完整派生标签、握手公式与信任边界见 **[密钥与鉴权架构](docs/KEY_ARCHITECTURE.md)**。

### 模块接口（ABI v2）

模块运行在用户态（`/data/adb/phaseroot/modules/<id>/`），通过 `module.prop` 声明能力、SELinux 域、`avc_allow` 与注入元数据；宿主机提供域切换、无状态 AVC 放行与 cgroup 逃逸。外部加载器可按拓扑顺序解析 `provides`/`requires`，并通过 `prctl mod stage-webroot` 安全承载独立 WebUI。

清单字段、能力表与移植示例见 **[模块接口规范](docs/MODULE_INTERFACE.md)**。

### 主体视图仿真与隔离（SVE）

允许 `su` 不代表可见管理树。三张主体表按 UID 完全解耦：未授权查找 `su` 时，内核将其透明重定向至无密钥、无内核通道的 `pr-sve`；管理树与 `/proc` 的访问控制基于归一化路径与目录粒度拒绝，保证 `readdir`/`lookup` 结论一致。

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
cargo build --release --locked -p pr-cli --bins --target aarch64-unknown-linux-musl
```

### 3. 生成凭据并打补丁镜像

```sh
# 生成 512 B PatchConfig（0600），包含 entry_id / fast_fail_key / verify_key
./target/release/prctl keygen --out <SECRETS>

# 离线解析 boot.img 并注入载荷（--payload-version 动态写入当前版本号）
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
| [TEESimulator-PhaseRoot](https://github.com/basic409/TEESimulator-PhaseRoot) | TEESimulator PhaseRoot 下游分支（独立仓库，内置中英双语 WebUI） |

## 边界与许可证

- **实验性项目**：宿主侧分析、APK 构建与真机兼容性记录彼此独立，不构成对所有机型与 Android 版本的兼容承诺。
- **不承诺绕过硬件证明**：bootloader 真实状态无法骗过 TEE / Play Integrity；能提取或改写 `boot.img`、或持有本机 root 的主体不在防护范围内。
- **许可协议**：本项目采用 `GPL-2.0-only` 许可，详见 [LICENSE-GPL-2.0](LICENSE-GPL-2.0)。
