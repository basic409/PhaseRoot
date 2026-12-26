// SPDX-License-Identifier: GPL-2.0-only
//! PhaseRoot cross-layer shared ABI.
//!
//! This crate is the sole binary contract shared across the offline patch engine
//! (`patch-engine`), the kernel payload (`kernel-stub`), and the userspace runtime
//! (`pr-cli`). No component may redefine structs of the same name.
//!
//! Constraints (see `docs/SPEC.md` §3):
//! - All structs use `#[repr(C)]`, with sizes and field offsets locked by static assertions in tests.
//! - Serialization is always explicit little-endian; do not rely on endianness assumptions via `mem::transmute`.
//! - `no_std` without `alloc`: the kernel side reuses the exact same code directly.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod crc32;
pub mod errno;
pub mod ioctl;
pub mod offsets;

pub use config::{HookDescriptor, PatchConfig, PatchError, PatchFlags, MAGIC, SIZE, VERSION};
pub use errno::Errno;
pub use ioctl::{SessionBinding, StubIoctl};

/// Runtime state layout size on 64-bit devices; any change requires an ABI review.
/// Bumped with `FileOps` expanded from 33 to 44 slots (0x160 bytes) for Linux 6.9–6.18+
/// `struct file_operations` compatibility (`fop_flags`, `uring_cmd`, etc.).
pub const RUNTIME_STATE_BYTES: usize = 3272;
