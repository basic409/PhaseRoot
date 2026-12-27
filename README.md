<div align="center">

# PhaseRoot

**面向 AArch64 GKI 的全新离线指令级 EL1 内核 Root 实现**

[简体中文](README.md) | [English](README_EN.md)

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI%205.10--6.18-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](docs/MODULE_INTERFACE.md)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

不加载外部 `.ko`，不修改 `init_boot` / ramdisk，无需内核源码重编译 —— 以纯离线指令级推导与 Rust `no_std` 双段载荷在原厂 `boot.img` 内构建独立 EL1 控制面。

[核心优势](#核心优势) · [安装与迁移](#安装与迁移) · [系统架构](#系统架构) · [从源码构建](#从源码构建) · [文档导航](#文档导航)

</div>

---

## 核心优势

PhaseRoot 不是 Magisk / KernelSU 的变种，而是一种独立的内核 Root 实现范式：**离线修补原厂 `boot.img`，在 EL1 建立最小控制面，把策略、密钥与账本留在用户态。**

- **Subject View Emulation (SVE) 主体视图隔离**：按 UID 隔离“谁可以提权、谁看到什么”。未授权应用看不到管理目录与内部进程，常见探测接口返回与原厂一致的结果；系统工具保持原生执行。实现细节见 [docs/SVE.md](docs/SVE.md)。
- **独立双密钥树与无端口直连鉴权**：Manager 直接通过系统调用与内核握手，不监听任何网络端口；签名密钥仅驻留内存，`ADMIN` 通道带 root peer 校验与防重放回执，默认 fail-closed。详见 [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md)。
- **纯离线指令级 EL1 内核载荷**：无 `.ko`、不改 `init_boot`/ramdisk、无常驻内核线程。`patch-engine` 解析原厂 `boot.img`，自动适配 GKI 5.10–6.18 的 CFI / BTI 与结构偏移，并支持精确 `unpatch` 回滚。
- **最小内核面与无状态 SELinux 放行**：不改写 `policydb`。通过受信任凭据标记配合 AVC 钩子放行授权操作并抑制 `avc: denied` 日志，策略、账本与模块运行期完全收口至用户态。

---

## 安装与迁移

### 1. 已有 Root（从 KernelSU 等方案迁移）

1. 在仓库 Releases 页面下载并安装最新 PhaseRoot Manager APK。
2. 打开应用，检测到现有 Root 通道后点击首页 **开始内核迁移**（或右上角 **内核刷写**）。
3. 设置设备密钥（用于派生内核密钥，重启后连接需使用同一密钥），点击刷写。
4. 应用自动备份原厂 `boot` 分区、离线修补并刷写镜像、执行 SHA-256 回读校验；重启后可按需清理旧 Root 残留。

### 2. 无 Root 设备（镜像修补 + Fastboot）

1. 准备与当前系统版本一致的原厂 `boot.img`。
2. 在 Manager 首页进入 **内核连接与修补 → 镜像修补**，选择 `boot.img` 并创建密钥文件，导出修补后的镜像。
3. 通过 Fastboot 刷入并重启：

```sh
fastboot flash boot boot-patched.img
fastboot reboot
```

4. 进入系统后打开 Manager 使用同一密钥完成内核连接。

---

## 系统架构

```mermaid
flowchart TB
    subgraph Host["离线修补 · Host / In-App"]
        PE("patch-engine<br/>镜像解析 · 指令级偏移推导 · 精确 unpatch")
    end

    subgraph Userspace["用户态 · Userspace"]
        direction LR
        MGR("Manager (Kotlin)<br/>4 syscall 直连 · WebUI 桥 · 内核刷写")
        CLI("prctl<br/>策略 · SVE · 模块 · 诊断")
        DM("pr-daemon<br/>内存私钥 · ADMIN · 账本")
        SU("pr-su<br/>授权入口")
        SVE("pr-sve<br/>SVE 入口 · 无密钥")
        CLI <-->|"ADMIN / 派生表"| DM
    end

    subgraph Kernel["内核态 · EL1 (no_std)"]
        KS("kernel-stub<br/>__stub_slot 跳板 · HMAC 握手 · SVE 钩子 · 双段状态区")
    end

    PE -.->|"512 B PatchConfig (boot.img)"| KS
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

```text
PhaseRoot/
├── crates/
│   ├── kernel-stub/          # EL1 no_std 载荷：跳板、HMAC 握手、SVE 钩子、boottrigger、modblock
│   ├── shared-abi/           # 三端共享 ABI：512 B PatchConfig、偏移/符号槽、0x4B00 控制命令字
│   ├── patch-engine/         # 离线镜像引擎：kallsyms/ksymtab、偏移推导、CFI/BTI/ROX、unpatch
│   ├── crypto-kern/          # 内核零分配 HMAC-SHA256 与常量时间比较
│   ├── crypto-host/          # 主机侧密钥派生与 Argon2id/HKDF 工具
│   ├── pr-keys/              # P-256 签名封装、指纹与零化密钥材料
│   ├── pr-daemon/            # 授权守护进程：内存私钥、ADMIN 校验与回执账本
│   ├── pr-cli/               # 设备侧二进制：prctl / pr-su / pr-sve / 探针工具
│   └── pr-jni/               # Manager 原生 syscall 桥接库
├── android/                  # PhaseRoot Manager 客户端（Kotlin / Jetpack Compose）
├── docs/                     # 架构、密钥、模块 ABI v2、SVE、使用手册与可观测契约
├── scripts/                  # 发布打包、文档链接检查、检测面与契约验证脚本
├── tools/                    # QEMU 无设备冒烟与 initramfs 辅助工具
└── .github/                  # CI / Release APK 流水线与版本发布说明
```

---

## 从源码构建

### 1. 代码检查与单元测试

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. 交叉编译内核载荷与设备侧二进制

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

完整部署步骤、守护进程配置、策略下发、排障与 QEMU 冒烟验证详见 **[使用手册](docs/USAGE.md)**。

---

## 文档导航

| 文档 | 说明 |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 系统分层、内核双段布局、控制命令字、两阶段提交与启动对账 |
| [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md) | 双密钥树、KDF 参数、EL1 握手会话、`ADMIN` 通道与信任边界 |
| [docs/SVE.md](docs/SVE.md) | Subject View Emulation (SVE)、主体表扩容、冷启动重放与隔离边界 |
| [docs/MODULE_INTERFACE.md](docs/MODULE_INTERFACE.md) | Module ABI v2、`module.prop` 规范、能力协商与独立 WebUI 桥 |
| [docs/OBSERVABILITY_CONTRACT.md](docs/OBSERVABILITY_CONTRACT.md) | SVE OFF/ON/RESTORED 可观测语义契约与门禁 |
| [docs/USAGE.md](docs/USAGE.md) | `prctl` / `pr-daemon` 命令参考、部署、迁移与故障排查 |
| [PhaseTEE](https://github.com/basic409/PhaseTEE) | PhaseRoot L0 原生 TEE 证明模拟模块（独立仓库，内置双语 WebUI） |

---

## 安全边界与许可协议

- **实验性项目**：宿主侧分析、Manager 构建与真机验证记录相互独立，不构成对所有机型与 Android 版本的通用兼容承诺。
- **不承诺绕过硬件证明**：Bootloader 真实解锁状态无法绕过 TEE / Play Integrity 硬件级校验；能够提取/改写 `boot.img` 或已持有本机 root 的攻击者不在防护范围内。
- **许可协议**：本项目采用 `GPL-2.0-only` 开源协议，详见 [LICENSE-GPL-2.0](LICENSE-GPL-2.0)。
