<div align="center">

# PhaseRoot

**Offline Instruction-Level EL1 Kernel Root for AArch64 GKI**

[简体中文](README.md) | [English](README_EN.md)

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI%205.10--6.18-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](docs/MODULE_INTERFACE.md)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

No external `.ko` modules. No `init_boot` / ramdisk modifications. No kernel rebuild. PhaseRoot parses the stock `boot.img` offline and injects a Rust `no_std` EL1 payload to provide an independent root control plane.

[Core Features](#core-features) · [Install & Migrate](#install--migrate) · [How It Works](#how-it-works) · [Build from Source](#build-from-source) · [Documentation](#documentation)

</div>

---

## Core Features

PhaseRoot is not a Magisk or KernelSU fork. It is a standalone kernel root approach: **patch the stock `boot.img` offline, keep a minimal control plane in EL1, and leave policy, keys and ledgers in userspace.**

- **Subject View Emulation (SVE)**: Per-UID isolation for who may elevate and what they can see. Unauthorized apps cannot see the management tree or internal processes, and common probe interfaces return results consistent with a stock device; system tools keep running natively.
- **Portless Direct Authentication**: Manager talks to EL1 directly over system calls with no listening network ports. The signing key stays in memory, and `ADMIN` operations carry replay-protected receipts (fail-closed by default).
- **Offline Instruction-Level EL1 Payload**: No `.ko`, no ramdisk changes, no persistent kernel threads. `patch-engine` parses the stock `boot.img`, adapts to CFI / BTI and struct layouts across GKI 5.10–6.18, and supports exact `unpatch` rollback.
- **Minimal Kernel Footprint**: No SELinux `policydb` rewriting. A trusted-credential marker plus AVC hooks allow authorized operations and suppress unnecessary `avc: denied` log leaks.
- **Userspace Policy and Ledgers**: Allowlists, SVE configuration, module management and audit records live in userspace; the kernel keeps only the runtime state it needs.

> For implementation details such as bitmap capacities, PID/TID hiding and cold-boot replay, see [docs/SVE.md](docs/SVE.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Install & Migrate

### Already Rooted (e.g. KernelSU)

1. Download and install the latest PhaseRoot Manager APK from Releases.
2. Open the app and follow the prompt on the Home screen to start **Kernel Migration** or **Kernel Flashing**.
3. Set a device key (reuse the same key to reconnect after reboot) and start flashing. The app backs up the stock `boot` partition, patches and flashes offline, then verifies SHA-256 readback.
4. After reboot, clean up legacy root artifacts if needed.

### Unrooted Device

1. Prepare the stock `boot.img` matching your current firmware build.
2. In Manager, open **Kernel Connection & Patch → Patch Image**, select `boot.img`, create a key and export the patched image.
3. Flash and reboot:

```sh
fastboot flash boot boot-patched.img
fastboot reboot
```

4. Open Manager after booting and connect with the same key.

---

## How It Works

```mermaid
flowchart LR
    subgraph Host["Offline Patch"]
        PE("patch-engine<br/>parse · derive · inject")
    end

    subgraph Userspace["Userspace"]
        MGR("Manager") --- CLI("prctl / pr-su / pr-sve")
        CLI --- DM("pr-daemon<br/>keys · policy · ledger")
    end

    subgraph Kernel["Kernel EL1"]
        KS("kernel-stub<br/>trampolines · handshake · SVE hooks")
    end

    PE -->|"PatchConfig"| KS
    MGR -->|"direct syscalls"| KS
    CLI -->|"HMAC"| KS
```

- **`patch-engine`**: Parses `boot.img` offline, derives symbol and struct offsets, injects `kernel-stub` into an executable code cave, and produces a reversible patched image.
- **`kernel-stub`**: The minimal EL1 runtime handling the handshake, path and process view controls, SELinux allow decisions and other kernel-side logic.
- **Userspace components**: Manager handles UI and flashing; `pr-daemon` holds the in-memory key and authorization ledger; CLI tools such as `prctl` manage policy, SVE and modules.

The repository is organized by responsibility: `crates/` (Rust kernel payload, patch engine and userspace tools), `android/` (Manager), `docs/` and `scripts/` (build and verification).

---

## Build from Source

```sh
# Format, lint and test
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Cross-compile kernel payload and device binaries
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub
cargo build --release --locked -p pr-cli --bins --target aarch64-unknown-linux-musl

# Generate a key and patch boot.img
./target/release/prctl keygen --out <SECRETS>
./target/release/patch-engine patch boot.img --out out/boot-patched.img --secrets <SECRETS>
```

For deployment, daemon setup, troubleshooting and QEMU smoke testing, see **[docs/USAGE.md](docs/USAGE.md)**.

---

## Documentation

| Document | Description |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System layering, two-segment kernel layout, control commands and boot reconciliation |
| [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md) | Dual key trees, KDF parameters, EL1 handshake, `ADMIN` channel and trust boundaries |
| [docs/SVE.md](docs/SVE.md) | Subject View Emulation (SVE) design, subject tables and isolation boundaries |
| [docs/MODULE_INTERFACE.md](docs/MODULE_INTERFACE.md) | Module ABI v2, `module.prop` spec and WebUI bridge |
| [docs/OBSERVABILITY_CONTRACT.md](docs/OBSERVABILITY_CONTRACT.md) | SVE OFF/ON/RESTORED observability contract and verification gate |
| [docs/USAGE.md](docs/USAGE.md) | `prctl` / `pr-daemon` command reference, deployment, migration and troubleshooting |
| [PhaseTEE](https://github.com/basic409/PhaseTEE) | PhaseRoot L0 native TEE attestation simulation module (separate repo) |

---

## Security Boundaries & License

- **Experimental Project**: Host-side analysis, Manager builds and device test records are independent and do not guarantee universal compatibility across all devices or Android versions.
- **Hardware Attestation**: An unlocked bootloader cannot bypass hardware-backed TEE / Play Integrity checks. Attackers able to extract or rewrite `boot.img`, or already holding local root, are out of scope.
- **License**: Released under `GPL-2.0-only`. See [LICENSE-GPL-2.0](LICENSE-GPL-2.0).
