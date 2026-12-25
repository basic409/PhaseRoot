<div align="center">

# PhaseRoot

**面向 AArch64 GKI 的无痕内核 Root 与用户态模块架构**

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](docs/MODULE_INTERFACE.md)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

直接修补原厂 `boot.img`，不改动 `init_boot` / ramdisk，不加载外部 `.ko` 内核模块。

[特性概览](#特性概览) · [安装与迁移](#安装与迁移) · [系统架构](#系统架构) · [核心机制](#核心机制) · [从源码构建](#从源码构建) · [文档导航](#文档导航)

</div>

---

## 特性概览

- **原厂 `boot.img` 直修**：内置离线镜像解析与符号偏移推导引擎，直接基于原厂 `boot.img` 完成修补；不改动 `init_boot` / ramdisk、不挂载外部 `.ko`、无常驻监听端口，适配 GKI `5.10` / `5.15` / `6.1` / `6.6`。
- **Subject View Emulation (SVE)**：授权表、视图表与管理树按 UID 解耦。未授权应用看到的运行表面与原厂系统一致，无 `su` 暴露与全局挂载污染。
- **独立密钥鉴权**：由设备密钥与设备盐派生双密钥树；EL1 握手采用两阶段 HMAC-SHA256 挑战—应答与防重放校验，默认 fail-closed，发布构建关闭高风险调试入口。
- **应用内刷写与内核迁移**：Manager 内置原厂分区备份、镜像修补、内核刷写、SHA-256 回读校验与多模式重启，支持从 KernelSU 等方案直接迁移并清理旧 Root 残留。
- **用户态模块生态（ABI v2）**：内核仅保留最小判定与钩子层，模块运行在用户态，支持细粒度能力掩码、SELinux 域策略、依赖拓扑解析与独立安全 WebUI。

---

## 安装与迁移

### 1. 已有 Root（从 KernelSU 等方案迁移）

1. 在仓库 Releases 页面下载并安装最新的 PhaseRoot Manager APK。
2. 打开应用，检测到现有 Root 通道后点击首页 **开始内核迁移**（或右上角 **内核刷写**）。
3. 设置设备密钥（用于派生内核密钥，重启后连接需使用同一密钥），点击刷写。
4. 应用将自动备份原厂 `boot` 分区、修补并刷写镜像、执行 SHA-256 回读校验，完成后按提示重启；重启后可在应用内按需清理旧 Root 残留。

### 2. 无 Root 设备（镜像修补 + Fastboot）

1. 准备与当前系统版本一致的原厂 `boot.img`。
2. 在 Manager 首页进入 **内核连接与修补 → 镜像修补**，选择 `boot.img` 并创建密钥文件，生成修补后的镜像并导出。
3. 通过 Fastboot 刷入导出镜像并重启：

```sh
fastboot flash boot boot-patched.img
fastboot reboot
```

4. 重启进入系统后，打开 Manager 使用同一密钥完成内核连接。

---

## 系统架构

```mermaid
flowchart TB
    subgraph Host["离线修补 · Host / In-App"]
        PE("patch-engine<br/>镜像解析 · 偏移推导 · 内核修补")
    end

    subgraph Userspace["用户态 · Userspace"]
        direction LR
        MGR("Manager (Kotlin)<br/>直连通道 · WebUI 桥 · 内核刷写")
        CLI("prctl<br/>策略 · 模块 · 诊断")
        DM("pr-daemon<br/>私钥 · ADMIN · 账本")
        SU("pr-su<br/>授权入口")
        SVE("pr-sve<br/>SVE 入口 · 无密钥")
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

### 仓库结构

| 路径 | 职责 |
| --- | --- |
| `crates/kernel-stub` | EL1 `no_std` 内核组件：`__stub_slot` 跳板、两阶段握手、`su`/管理树/`/proc`/`init.rc` 钩子与启动重放 |
| `crates/shared-abi` | 三端共享 ABI：512 B `PatchConfig`（含版本与指纹）、偏移/符号槽、`0x4B00` 控制命令字 |
| `crates/patch-engine` | 离线镜像引擎：GKI 镜像解析、符号与结构体偏移推导、注入点筛选、重打包与 KernelSU ramdisk 清理 |
| `crates/crypto-kern` / `crypto-host` / `pr-keys` | 零分配内核 HMAC、密钥派生、P-256 签名封装与密钥指纹 |
| `crates/pr-daemon` / `pr-cli` | 授权守护进程与 `prctl` / `pr-su` / `pr-sve` 用户态二进制 |
| `android/` · `scripts/` | PhaseRoot Manager 客户端（Kotlin / Jetpack Compose）与构建运维脚本 |

---

## 核心机制

### 密钥与鉴权

密钥与设备盐派生根密钥后分流为两条独立密钥树：用户态签名私钥仅驻留内存，内核握手材料封装在 512 B `PatchConfig` 中随 `boot.img` 写入。EL1 握手采用两阶段寄存器 HMAC-SHA256 挑战—应答、短 TTL 单次握手槽与 `(start_time, uid)` 会话绑定；`ADMIN` 通道叠加 root peer 校验、时间窗与持久化回执防重放。详见 **[密钥与鉴权架构](docs/KEY_ARCHITECTURE.md)**。

### Subject View Emulation (SVE)

允许 `su` 不代表可见管理树。三张主体表按 UID 完全解耦：未授权进程查找 `su` 时，内核透明重定向至无密钥、无内核通道的 `pr-sve`；系统工具（`dumpsys`/`screencap`/`settings`/`wm`/`cmd`/`service`）始终原生执行，不参与 exec 重定向；管理树与 `/proc` 的访问控制基于归一化路径执行目录粒度拒绝，确保 `readdir` 与 `lookup` 行为一致。旧版 `.pr_sve_shim` 已退役并在升级时清理。详见 **[SVE 设计说明](docs/SVE.md)**。

### 用户态模块接口（ABI v2）

模块部署在 `/data/adb/phaseroot/modules/<id>/`，通过 `module.prop` 声明能力掩码、SELinux 域、`avc_allow` 与元数据；宿主负责域切换、无状态 AVC 放行与 cgroup 逃逸。加载器按拓扑顺序解析 `provides` / `requires`，并通过 `prctl mod stage-webroot` 安全承载独立 WebUI。详见 **[模块接口规范](docs/MODULE_INTERFACE.md)**。

---

## 从源码构建

### 1. 代码检查与单元测试

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. 交叉编译内核与设备侧二进制

```sh
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub
cargo build --release --locked -p pr-cli --bins --target aarch64-unknown-linux-musl
```

### 3. 命令行生成密钥并修补 `boot.img`

```sh
# 生成 512 B PatchConfig（权限 0600）
./target/release/prctl keygen --out <SECRETS>

# 解析并修补原厂 boot.img
./target/release/patch-engine patch boot.img --out out/boot-patched.img --secrets <SECRETS>
```

完整的部署步骤、守护进程配置、策略下发、排障方法及 QEMU 无设备验收（见 [docs/USAGE.md §11.1](docs/USAGE.md)）详见 **[使用手册](docs/USAGE.md)**。

---

## 文档导航

| 文档 | 说明 |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 系统分层、内核两段式布局、控制命令字、两阶段提交与启动对账 |
| [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md) | 双密钥树、KDF 参数、EL1 握手会话、`ADMIN` 通道与信任边界 |
| [docs/MODULE_INTERFACE.md](docs/MODULE_INTERFACE.md) | Module ABI v2、`module.prop` 规范、能力协商、注册表快照与 WebUI 桥 |
| [docs/SVE.md](docs/SVE.md) | Subject View Emulation (SVE)、三张主体表、路径归一化与隔离边界 |
| [docs/USAGE.md](docs/USAGE.md) | `prctl` / `pr-daemon` 命令参考、部署、迁移与故障排查 |
| [PhaseTEE](https://github.com/basic409/PhaseTEE) | PhaseRoot L0 原生 TEE 证明模拟与抗检测修复模块（独立仓库，内置中英双语 WebUI） |

---

## 安全边界与许可协议

- **实验性项目**：宿主侧分析、Manager 构建与真机验证记录相互独立，不构成对所有机型与 Android 版本的通用兼容承诺。
- **不承诺绕过硬件证明**：Bootloader 真实解锁状态无法绕过 TEE / Play Integrity 硬件级校验；能够提取/改写 `boot.img` 或已持有本机 root 的攻击者不在防护范围内。
- **许可协议**：本项目采用 `GPL-2.0-only` 开源协议，详见 [LICENSE-GPL-2.0](LICENSE-GPL-2.0)。
