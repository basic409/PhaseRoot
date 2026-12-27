<div align="center">

# PhaseRoot

**面向 AArch64 GKI 的离线指令级 EL1 内核 Root**

[简体中文](README.md) | [English](README_EN.md)

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI%205.10--6.18-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](docs/MODULE_INTERFACE.md)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

不加载外部 `.ko`，不修改 `init_boot` / ramdisk，无需重编译内核。PhaseRoot 通过对原厂 `boot.img` 的离线解析与 Rust `no_std` EL1 载荷，提供独立的 Root 控制面。

[核心特性](#核心特性) · [安装与迁移](#安装与迁移) · [工作原理](#工作原理) · [从源码构建](#从源码构建) · [文档导航](#文档导航)

</div>

---

## 核心特性

PhaseRoot 不是 Magisk / KernelSU 的分支，而是一套独立的内核 Root 方案：**离线修补原厂 `boot.img`，在 EL1 建立最小控制面，把策略、密钥与账本留在用户态。**

- **Subject View Emulation（SVE）**：按 UID 隔离“谁可以提权、谁看到什么”。未授权应用看不到管理目录与内部进程，常见探测接口返回与原厂一致的结果；系统工具保持原生执行。
- **无端口直连鉴权**：Manager 直接通过系统调用与内核握手，不监听任何网络端口；签名密钥只驻留内存，`ADMIN` 操作带防重放回执，默认 fail-closed。
- **离线指令级 EL1 载荷**：无 `.ko`、不改 ramdisk、无常驻内核线程。`patch-engine` 解析原厂 `boot.img`，自动适配 GKI 5.10–6.18 的 CFI / BTI 与结构偏移，并支持精确 `unpatch` 回滚。
- **最小内核改动面**：不改写 SELinux `policydb`。仅以受信任凭据标记配合 AVC 钩子放行授权操作，并抑制多余的 `avc: denied` 日志。
- **用户态策略与账本**：授权表、SVE 配置、模块管理与审计记录均由用户态维护，内核只保留必要的运行时状态。

> 想了解位图容量、PID/TID 隐藏、冷启动重放等实现细节，请直接阅读 [docs/SVE.md](docs/SVE.md) 与 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 安装与迁移

### 已有 Root（如 KernelSU）

1. 从仓库 Releases 下载并安装最新 PhaseRoot Manager APK。
2. 打开应用，按首页提示进入 **内核迁移** 或 **内核刷写**。
3. 设置设备密钥（重启后需使用同一密钥连接），开始刷写。应用会自动备份原厂 `boot` 分区、离线修补、刷入并执行 SHA-256 回读校验。
4. 重启后按需清理旧 Root 残留。

### 无 Root 设备

1. 准备与当前系统版本一致的原厂 `boot.img`。
2. 在 Manager 的 **内核连接与修补 → 镜像修补** 中选择 `boot.img`，创建密钥并导出修补后的镜像。
3. 通过 Fastboot 刷入并重启：

```sh
fastboot flash boot boot-patched.img
fastboot reboot
```

4. 进入系统后打开 Manager，用同一密钥完成连接。

---

## 工作原理

```mermaid
flowchart LR
    subgraph Host["离线修补"]
        PE("patch-engine<br/>解析 · 推导 · 注入")
    end

    subgraph Userspace["用户态"]
        MGR("Manager") --- CLI("prctl / pr-su / pr-sve")
        CLI --- DM("pr-daemon<br/>密钥 · 策略 · 账本")
    end

    subgraph Kernel["内核 EL1"]
        KS("kernel-stub<br/>跳板 · 握手 · SVE 钩子")
    end

    PE -->|"PatchConfig"| KS
    MGR -->|"直连 syscall"| KS
    CLI -->|"HMAC"| KS
```

- **`patch-engine`**：离线解析 `boot.img`，推导符号与结构偏移，将 `kernel-stub` 注入可执行代码空洞，并生成可回滚的修补镜像。
- **`kernel-stub`**：位于 EL1 的最小运行时，负责握手、路径与进程视图控制、SELinux 放行等内核侧逻辑。
- **用户态组件**：Manager 负责交互与刷写，`pr-daemon` 持有内存密钥并维护授权账本，`prctl` 等命令行工具负责策略、SVE 与模块管理。

仓库按职责分为 `crates/`（Rust 内核载荷、修补引擎、用户态工具）、`android/`（Manager）、`docs/`（文档）与 `scripts/`（构建与校验）。

---

## 从源码构建

```sh
# 检查与测试
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 交叉编译内核载荷与设备侧二进制
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub
cargo build --release --locked -p pr-cli --bins --target aarch64-unknown-linux-musl

# 生成密钥并修补 boot.img
./target/release/prctl keygen --out <SECRETS>
./target/release/patch-engine patch boot.img --out out/boot-patched.img --secrets <SECRETS>
```

更完整的部署、守护进程配置、排障与 QEMU 冒烟流程见 **[使用手册](docs/USAGE.md)**。

---

## 文档导航

| 文档 | 说明 |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 系统分层、内核双段布局、控制命令字与启动对账 |
| [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md) | 双密钥树、KDF 参数、EL1 握手、`ADMIN` 通道与信任边界 |
| [docs/SVE.md](docs/SVE.md) | Subject View Emulation（SVE）设计、主体表与隔离边界 |
| [docs/MODULE_INTERFACE.md](docs/MODULE_INTERFACE.md) | Module ABI v2、`module.prop` 规范与 WebUI 桥 |
| [docs/OBSERVABILITY_CONTRACT.md](docs/OBSERVABILITY_CONTRACT.md) | SVE OFF/ON/RESTORED 可观测语义契约与门禁 |
| [docs/USAGE.md](docs/USAGE.md) | `prctl` / `pr-daemon` 命令参考、部署、迁移与排障 |
| [PhaseTEE](https://github.com/basic409/PhaseTEE) | PhaseRoot L0 原生 TEE 证明模拟模块（独立仓库） |

---

## 安全边界与许可协议

- **实验性项目**：宿主侧分析、Manager 构建与真机验证记录相互独立，不构成对所有机型与 Android 版本的通用兼容承诺。
- **不承诺绕过硬件证明**：Bootloader 真实解锁状态无法绕过 TEE / Play Integrity 硬件级校验；能够提取或改写 `boot.img`、或已持有本机 root 的攻击者不在防护范围内。
- **许可协议**：本项目采用 `GPL-2.0-only` 开源协议，详见 [LICENSE-GPL-2.0](LICENSE-GPL-2.0)。
