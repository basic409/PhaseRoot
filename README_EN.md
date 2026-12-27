<div align="center">

# PhaseRoot

**A Novel Offline Instruction-Level EL1 Kernel Root Architecture for AArch64 GKI**

[简体中文](README.md) | [English](README_EN.md)

[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Target](https://img.shields.io/badge/Target-AArch64%20%7C%20GKI%205.10--6.18-blue)](#)
[![ABI](https://img.shields.io/badge/Module%20ABI-v2-2ea44f)](docs/MODULE_INTERFACE.md)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-lightgrey)](LICENSE-GPL-2.0)

No external `.ko` modules. No `init_boot` / ramdisk modifications. No kernel source rebuilds. PhaseRoot establishes a standalone EL1 control plane inside stock `boot.img` via offline instruction-level derivation and a Rust `no_std` two-segment payload.

[Core Advantages](#core-advantages) · [Install & Migrate](#install--migrate) · [Architecture](#architecture) · [Build from Source](#build-from-source) · [Documentation](#documentation)

</div>

---

## Core Advantages

PhaseRoot is a new kernel-level root implementation. Key features:

- **Subject View Emulation (SVE)**: UID-decoupled allowlist, view table, and management-tree deny table present unauthorized subjects with a path and process view consistent with the stock baseline, while system tools continue to run natively. See [docs/SVE.md](docs/SVE.md).
- **Independent Dual Key Trees & Portless Direct Authentication**: The signing private key stays in memory only; Manager talks directly to EL1 via system calls with no listening network ports. The handshake uses HMAC-SHA256 challenge-response with replay-protected receipts and is fail-closed by default. See [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md).
- **Pure Offline Instruction-Level EL1 Kernel Payload**: No `.ko`, no `init_boot`/ramdisk modifications, and no persistent kernel threads. `patch-engine` parses the stock `boot.img`, adapts to CFI/BTI and struct layouts across GKI 5.10–6.18, and supports exact `unpatch` rollback.
- **Minimal Kernel Footprint & Stateless SELinux Allowance**: No `policydb` rewriting. Trusted-credential markers and AVC hooks allow authorized operations while suppressing audit logs; policy, ledgers, and module runtime stay in userspace.

---

## Install & Migrate

### 1. Already Rooted (Migrate from KernelSU, etc.)

1. Download and install the latest PhaseRoot Manager APK from GitHub Releases.
2. Open the app; when an existing root channel is detected, tap **Start Kernel Migration** on the Home screen.
3. Set the device passphrase (used to derive the kernel key; keep it to reconnect after reboot) and tap Flash.
4. Manager backs up the stock `boot` partition, patches and flashes the image offline, verifies SHA-256 readback, and prompts to reboot. Legacy root artifacts can be cleaned up afterward inside the app.

### 2. Unrooted Device (Image Patch + Fastboot)

1. Obtain the stock `boot.img` matching your current firmware build.
2. Open Manager → **Kernel Connection & Patch → Patch Image**, pick `boot.img`, create a key file, and export the patched image.
3. Flash via Fastboot and reboot:

```sh
fastboot flash boot boot-patched.img
fastboot reboot
```

4. After booting, open Manager and connect with the same key.

---

## Architecture

```mermaid
flowchart TB
    subgraph Host["Offline Patch · Host / In-App"]
        PE("patch-engine<br/>Image Parser · Offset Derivation · Exact unpatch")
    end

    subgraph Userspace["Userspace"]
        direction LR
        MGR("Manager (Kotlin)<br/>4-Syscall Direct · WebUI Bridge · Flasher")
        CLI("prctl<br/>Policy · SVE · Modules · Diagnostics")
        DM("pr-daemon<br/>In-Memory Key · ADMIN · Ledger")
        SU("pr-su<br/>Authorized Entry")
        SVE("pr-sve<br/>SVE Entry · Keyless")
        CLI <-->|"ADMIN / Derived Tables"| DM
    end

    subgraph Kernel["Kernel · EL1 (no_std)"]
        KS("kernel-stub<br/>__stub_slot Trampoline · HMAC · SVE Hooks · Two-Segment State")
    end

    PE -.->|"512 B PatchConfig (boot.img)"| KS
    MGR -->|"4 syscalls direct"| KS
    CLI -->|"HMAC · 0x4B0x"| KS
    SU -->|"PHASE_SU"| KS
    SVE -.->|"Caller creds"| KS

    classDef box fill:#161b22,stroke:#475569,stroke-width:1.2px,color:#e6edf3
    classDef core fill:#0d1117,stroke:#3b82f6,stroke-width:2px,color:#f8fafc

    class PE,MGR,CLI,DM,SU,SVE box
    class KS core

    style Host fill:none,stroke:#475569,stroke-width:1px,stroke-dasharray:4 4
    style Userspace fill:none,stroke:#475569,stroke-width:1px,stroke-dasharray:4 4
    style Kernel fill:none,stroke:#475569,stroke-width:1px,stroke-dasharray:4 4
```

### Repository Layout

```text
PhaseRoot/
├── crates/
│   ├── kernel-stub/          # EL1 no_std payload: trampolines, HMAC, SVE hooks, boottrigger, modblock
│   ├── shared-abi/           # Shared ABI: 512 B PatchConfig, slot enums, 0x4B00 control commands
│   ├── patch-engine/         # Offline patcher: kallsyms/ksymtab, offset derivation, CFI/BTI/ROX, unpatch
│   ├── crypto-kern/          # Zero-alloc kernel HMAC-SHA256 & constant-time compare
│   ├── crypto-host/          # Host-side key derivation (Argon2id / HKDF)
│   ├── pr-keys/              # P-256 signing wrapper, fingerprints & zeroizing key material
│   ├── pr-daemon/            # Authorization daemon: in-memory key, ADMIN auth & receipt ledger
│   ├── pr-cli/               # Device binaries: prctl / pr-su / pr-sve / probe utilities
│   └── pr-jni/               # Native syscall bridge library for Manager
├── android/                  # PhaseRoot Manager app (Kotlin / Jetpack Compose)
├── docs/                     # Architecture, key design, Module ABI v2, SVE, usage & observability contract
├── scripts/                  # Release bundle, doc-link checker, detection-surface & contract gates
├── tools/                    # QEMU deviceless smoke test & initramfs helpers
└── .github/                  # CI / Release APK workflows & release notes
```

---

## Build from Source

### 1. Format, Lint & Unit Tests

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. Cross-Compile Kernel Payload & Device Binaries

```sh
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub
cargo build --release --locked -p pr-cli --bins --target aarch64-unknown-linux-musl
```

### 3. Generate Secrets & Patch `boot.img`

```sh
# Generate 512 B PatchConfig (mode 0600)
./target/release/prctl keygen --out <SECRETS>

# Parse and patch stock boot.img
./target/release/patch-engine patch boot.img --out out/boot-patched.img --secrets <SECRETS>
```

For deployment, daemon setup, policy management, troubleshooting, and QEMU smoke testing, see **[docs/USAGE.md](docs/USAGE.md)**.

---

## Documentation

| Document | Description |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System layering, two-segment kernel layout, control commands & reconciliation |
| [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md) | Dual key trees, KDF parameters, EL1 handshake, `ADMIN` channel & trust boundaries |
| [docs/SVE.md](docs/SVE.md) | Subject View Emulation (SVE), expanded subject tables, cold-boot replay & isolation |
| [docs/MODULE_INTERFACE.md](docs/MODULE_INTERFACE.md) | Module ABI v2, `module.prop` spec, capability negotiation & WebUI bridge |
| [docs/OBSERVABILITY_CONTRACT.md](docs/OBSERVABILITY_CONTRACT.md) | SVE OFF/ON/RESTORED observability contract & verification gate |
| [docs/USAGE.md](docs/USAGE.md) | `prctl` / `pr-daemon` command reference, deployment, migration & troubleshooting |
| [PhaseTEE](https://github.com/basic409/PhaseTEE) | PhaseRoot L0 native TEE attestation simulation module (separate repo, bilingual WebUI) |

---

## Security Boundaries & License

- **Experimental Project**: Host-side analysis, Manager builds, and device test records are independent and do not guarantee universal compatibility across all devices or Android versions.
- **Hardware Attestation**: Unlocked bootloader state cannot bypass hardware-backed TEE / Play Integrity checks; attackers able to extract/rewrite `boot.img` or already holding root are out of scope.
- **License**: Released under `GPL-2.0-only`. See [LICENSE-GPL-2.0](LICENSE-GPL-2.0).
