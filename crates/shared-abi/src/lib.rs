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
/// Bumped with the stateless cross-domain AVC allowlist (16 pairs x 8 bytes): the injector sizes
/// the writable scratch region from this value, so the payload and the image must be rebuilt together.
pub const RUNTIME_STATE_BYTES: usize = 3184;
