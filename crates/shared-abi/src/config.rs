// SPDX-License-Identifier: GPL-2.0-only
//! `PatchConfig`: 512-byte configuration block written into the kernel read-only section during offline patching.

use crate::crc32::crc32_ieee;

/// Config block magic, ASCII `PRK1` (stored little-endian).
pub const MAGIC: u32 = 0x5052_4B31;

/// Current format version.
pub const VERSION: u16 = 1;

/// Fixed config block length in bytes.
pub const SIZE: usize = 512;

/// Number of symbol offset slots.
pub const SYM_SLOTS: usize = 32;

/// Number of struct offset slots.
pub const OFF_SLOTS: usize = 32;

/// Sentinel marking an invalid offset slot.
pub const OFF_INVALID: u16 = 0xFFFF;

/// Magic byte prepended to the masked `__block_modules` slot (XORed with stream byte 0).
pub const BLOCK_MODULES_MAGIC: u8 = 0x5A;

/// Deterministic mask byte for `__block_modules` slot at byte index `idx`, keyed by `fast_fail_key`.
///
/// Both `patch-engine` and `kernel-stub` use this exact function so the module blacklist is never
/// stored as plaintext in the patched kernel image.
pub const fn block_modules_mask_byte(key: u64, idx: usize) -> u8 {
    ((key >> ((idx & 7) * 8)) as u8) ^ (idx as u8).wrapping_mul(31).wrapping_add(0xA5)
}

/// Payload start offset after the header (`magic..crc32`, 12 bytes excluded from self-check).
const BODY_START: usize = 12;

/// Feature flag bits. Unknown bits must be ignored by implementations for forward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchFlags(pub u16);

impl PatchFlags {
    /// Enable L1 path redirection.
    pub const L1_VFS: Self = Self(1 << 0);
    /// Allow L2 modules to inject minimal policy rules at boot.
    pub const L2_SEPOLICY: Self = Self(1 << 1);
    /// Allow persistent cred mode (restricted to explicitly authorized shell / L0 services).
    pub const PERSIST_CRED: Self = Self(1 << 2);
    /// Linux <= 6.3 SELinux ABI: `avc_denied` and `security_context_str_to_sid` take `&selinux_state` as argument 0.
    pub const SELINUX_STATE_ARG: Self = Self(1 << 3);
    /// Bitmask of defined flags; non-zero `flags & !KNOWN` indicates an image from a newer version.
    pub const KNOWN: u16 =
        Self::L1_VFS.0 | Self::L2_SEPOLICY.0 | Self::PERSIST_CRED.0 | Self::SELINUX_STATE_ARG.0;

    /// Check whether all bits in `other` are set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Config block validation failure reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchError {
    /// Input length does not equal [`SIZE`].
    BadLength,
    /// Magic mismatch (not a PhaseRoot image).
    BadMagic,
    /// Unsupported format version.
    BadVersion,
    /// Header `size` field does not match [`SIZE`].
    BadSize,
    /// CRC-32 verification failed (image tampered or truncated).
    BadCrc,
}

impl PatchError {
    /// Convert to a negative Linux errno for direct kernel return.
    pub const fn as_errno(self) -> i32 {
        crate::errno::Errno::EINVAL.as_i32()
    }
}

impl core::fmt::Display for PatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::BadLength => "length is not SIZE",
            Self::BadMagic => "magic mismatch",
            Self::BadVersion => "unsupported version",
            Self::BadSize => "size field does not match SIZE",
            Self::BadCrc => "CRC-32 check failed",
        };
        f.write_str(s)
    }
}

impl core::error::Error for PatchError {}

/// Entry hook descriptor: information needed by the trampoline to replay displaced instructions.
///
/// The trampoline is position-independent static assembly and cannot inline entry-specific
/// encodings; the offline engine writes the two displaced instructions here for runtime replay.
///
/// Layout (24 B, little-endian):
///
/// | Offset | Field | Type | Description |
/// | --- | --- | --- | --- |
/// | 0x00 | `entry_rva` | `u64` | Entry address (RVA relative to kernel image base) |
/// | 0x08 | `displaced0` | `u32` | Raw encoding of the first displaced instruction |
/// | 0x0C | `displaced1` | `u32` | Raw encoding of the second displaced instruction |
/// | 0x10 | `resume_rva` | `u64` | Resume address (`entry_rva + 8`) |
///
/// Both `displaced0` and `displaced1` must be replayed in original order: `adr x10, #8` and
/// `b <stub>` overwrite a full 8 bytes at entry, so the `+4` stack adjustment
/// (`sub sp,sp,#imm` / `stp x29,x30,[sp,#-16]!`) will never run after jumping back to `entry + 8`.
///
/// `paciasp` replay order is a hard constraint (`docs/SPEC.md` §10.1): `paciasp` signs `x30`
/// using the current `sp` as modifier, so the trampoline must first tear down its own stack
/// frame to restore the entry `sp`, then replay `displaced0` -> `displaced1`, and finally
/// `ret x10`.
///
/// Neither displaced instruction may read `x10` (checked offline by `entry::reads_x10`), since
/// `+0` overwrites `x10` with the resume address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HookDescriptor {
    /// Entry address (RVA relative to kernel image base). 0 means unconfigured.
    pub entry_rva: u64,
    /// Raw encoding of the first displaced instruction.
    pub displaced0: u32,
    /// Raw encoding of the second displaced instruction.
    pub displaced1: u32,
    /// Resume address (`entry_rva + 8`).
    pub resume_rva: u64,
}

impl HookDescriptor {
    /// Serialized byte length.
    pub const SIZE: usize = 24;

    /// Whether configured (`entry_rva != 0`).
    pub const fn is_configured(&self) -> bool {
        self.entry_rva != 0
    }

    /// Serialize to 24 little-endian bytes.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let e = self.entry_rva.to_le_bytes();
        let d0 = self.displaced0.to_le_bytes();
        let d1 = self.displaced1.to_le_bytes();
        let r = self.resume_rva.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], d0[0], d0[1], d0[2], d0[3], d1[0],
            d1[1], d1[2], d1[3], r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
        ]
    }

    /// Parse from 24 little-endian bytes.
    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            entry_rva: u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            displaced0: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            displaced1: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            resume_rva: u64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
        }
    }
}

/// Writable scratch region descriptor for runtime handshake state.
///
/// The text code hole is mapped `PAGE_KERNEL_ROX` (read-only executable) and cannot hold mutable
/// state. Writable state is placed in the tail alignment padding `[init_pg_end, _end)`, which
/// lies within `[_data, _end)` mapped `PAGE_KERNEL` and permanently reserved via `memblock_reserve`.
///
/// Contents at power-on are unspecified (not guaranteed zero); the payload initializes it on
/// first use from a read-only template.
///
/// Layout (16 B, little-endian):
///
/// | Offset | Field | Type | Description |
/// | --- | --- | --- | --- |
/// | 0x00 | `scratch_rva` | `u64` | Scratch start RVA relative to kernel image base (0 = unconfigured) |
/// | 0x08 | `scratch_size` | `u64` | Scratch capacity in bytes (0 = unconfigured) |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScratchDescriptor {
    /// Scratch region start RVA.
    pub scratch_rva: u64,
    /// Scratch region capacity in bytes.
    pub scratch_size: u64,
}

impl ScratchDescriptor {
    /// Serialized byte length.
    pub const SIZE: usize = 16;

    /// Whether configured.
    pub const fn is_configured(&self) -> bool {
        self.scratch_rva != 0 && self.scratch_size != 0
    }

    /// Serialize to 16 little-endian bytes.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let r = self.scratch_rva.to_le_bytes();
        let s = self.scratch_size.to_le_bytes();
        [
            r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }

    /// Parse from 16 little-endian bytes.
    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            scratch_rva: u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            scratch_size: u64::from_le_bytes([
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
            ]),
        }
    }
}

/// Offset of `HookDescriptor` inside `reserved`.
const HOOK_AT: usize = 0;

/// Offset of `ScratchDescriptor` inside `reserved` (immediately following `HookDescriptor`).
const SCRATCH_AT: usize = HookDescriptor::SIZE;

/// Offset inside `reserved` for the expected kCFI hash at `anon_inode_getfd - 4` (4 B, LE).
const ANON_INODE_GETFD_HASH_AT: usize = SCRATCH_AT + ScratchDescriptor::SIZE;

/// Offset inside `reserved` for the `__stub_slot` placement RVA (8 B, LE; used by auxiliary hooks to recover `kernel_base`).
const STUB_RVA_AT: usize = ANON_INODE_GETFD_HASH_AT + 4;

/// Offset inside `reserved` for the `call_usermodehelper` RVA (8 B, LE).
///
/// Used by the early-boot trigger: the payload cannot create files or processes itself, but the
/// kernel can run one userspace helper once the data partition is up.
const UMH_RVA_AT: usize = STUB_RVA_AT + 8;

/// Offset inside `reserved` for the `printk` RVA (8 B, LE); diagnostic logging only.
const PRINTK_RVA_AT: usize = UMH_RVA_AT + 8;

/// Offset inside reserved for filp_open / kernel_read / filp_close RVAs (3 x 8 B, LE).
const FILEIO_RVA_AT: usize = PRINTK_RVA_AT + 8;

/// Offset inside reserved for prepare_kernel_cred / put_cred RVAs (2 x 8 B, LE).
const CRED_RVA_AT: usize = FILEIO_RVA_AT + 24;

/// Offset inside `reserved` for the KDF profile tag (1 B).
const KDF_PROFILE_AT: usize = CRED_RVA_AT + 16;

/// Offset inside `reserved` for the 2-byte payload version (`u16` LE, 0 = legacy/unrecorded).
///
/// Stores the Manager `versionCode` that patched the image so HomeScreen can flag an image update
/// whenever the app version and flashed image payload version diverge.
const PAYLOAD_VERSION_AT: usize = 110;

/// Offset inside `reserved` for the 8-byte kernel-stub SHA-256 fingerprint (LE `u64`).
///
/// Stores the first 8 bytes (big-endian) of `SHA-256(stub.bin)` so the Manager can
/// determine whether the installed kernel payload matches the APK's bundled `stub.bin`.
const STUB_FP_AT: usize = 112;

/// KDF profile not recorded (legacy config block).
pub const KDF_PROFILE_LEGACY: u8 = 0;
/// Manager-compatible PBKDF2-HMAC-SHA256 + HKDF-like HMAC expansion (`prctl key config`).
pub const KDF_PROFILE_MANAGER_PBKDF2_V1: u8 = 1;
/// Host-side Argon2id + HKDF expansion (`crypto-host::derive_secrets`).
pub const KDF_PROFILE_HOST_ARGON2_V1: u8 = 2;

/// Per-device configuration block embedded in the kernel read-only section.
///
/// Layout (total [`SIZE`] = 512 B, `align(8)`):
///
/// | Offset | Field | Length |
/// | --- | --- | --- |
/// | 0x000 | `magic` | 4 |
/// | 0x004 | `version` | 2 |
/// | 0x006 | `size` | 2 |
/// | 0x008 | `crc32` | 4 |
/// | 0x00C | `entry_id` | 2 |
/// | 0x00E | `flags` | 2 |
/// | 0x010 | `fast_fail_key` | 8 |
/// | 0x018 | `verify_key` | 32 |
/// | 0x038 | `priv_dir_hash` | 16 |
/// | 0x048 | `sym_addrs` | 256 |
/// | 0x148 | `offsets` | 64 |
/// | 0x188 | `reserved` | 120 |
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchConfig {
    /// Magic number; must equal [`MAGIC`].
    pub magic: u32,
    /// Format version; must equal [`VERSION`].
    pub version: u16,
    /// Total struct size; must equal [`SIZE`].
    pub size: u16,
    /// CRC-32 covering bytes `0x00C..0x200`.
    pub crc32: u32,
    /// Selected cold-path entry index (one per device).
    pub entry_id: u16,
    /// Feature bits; see [`PatchFlags`].
    pub flags: u16,
    /// 64-bit constant compared in the entry trampoline fast-fail path.
    pub fast_fail_key: u64,
    /// Handshake HMAC key (derived, never the master key).
    pub verify_key: [u8; 32],
    /// Private storage directory name seed.
    pub priv_dir_hash: [u8; 16],
    /// Symbol table: **RVAs relative to the kernel image base**, not absolute addresses.
    ///
    /// Referenced against the kernel image base (same coordinate space as `__ksymtab`
    /// `value_offset`), **not** the stub placement address, so KASLR slides in module memory
    /// cannot break resolution. At runtime the trampoline recovers `kernel_base` by subtracting
    /// the offline RVA from `resume_pc`.
    pub sym_addrs: [i64; SYM_SLOTS],
    /// Struct field offset table; [`OFF_INVALID`] marks an unused slot.
    pub offsets: [u16; OFF_SLOTS],
    /// Reserved bytes (zero-filled beyond structured descriptors).
    ///
    /// The leading 120 bytes carry the descriptors accessed through this struct's accessor methods:
    /// [`HookDescriptor`] (0..24), [`ScratchDescriptor`] (24..40), the `anon_inode_getfd` kCFI
    /// hash (40..44), `stub_rva` (44..52), `call_usermodehelper` (52..60), `printk` (60..68),
    /// the file I/O triple (68..92), the cred-helper pair (92..108), `kdf_profile` (108),
    /// zero padding (109..112), and `stub_fingerprint` (112..120).
    pub reserved: [u8; 120],
}

impl Default for PatchConfig {
    /// Identical to [`PatchConfig::placeholder`] so there is a single initialization point.
    fn default() -> Self {
        Self::placeholder()
    }
}

impl PatchConfig {
    /// 8-byte placeholder signature: `magic`(4) || `version`(2) || `size`(2), little-endian.
    ///
    /// Used by the offline injector to locate `__patch_config` inside the kernel payload. Must
    /// match uniquely (see `patch_engine::inject::find_config_slot`).
    pub const SIGNATURE: [u8; 8] = [
        (MAGIC & 0xFF) as u8,
        ((MAGIC >> 8) & 0xFF) as u8,
        ((MAGIC >> 16) & 0xFF) as u8,
        ((MAGIC >> 24) & 0xFF) as u8,
        (VERSION & 0xFF) as u8,
        ((VERSION >> 8) & 0xFF) as u8,
        ((SIZE as u16) & 0xFF) as u8,
        (((SIZE as u16) >> 8) & 0xFF) as u8,
    ];

    /// Placeholder config block compiled into the kernel payload: valid header, `offsets` filled
    /// with [`OFF_INVALID`], and zeroed `sym_addrs`/remaining fields.
    ///
    /// Cannot use `mem::zeroed()` because an all-zero block cannot be located via
    /// [`PatchConfig::SIGNATURE`] and fails [`PatchConfig::validate`]. The injector locates it
    /// by signature and overwrites it in place with a sealed config.
    pub const fn placeholder() -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            size: SIZE as u16,
            crc32: 0,
            entry_id: 0,
            flags: 0,
            fast_fail_key: 0,
            verify_key: [0; 32],
            priv_dir_hash: [0; 16],
            sym_addrs: [0; SYM_SLOTS],
            offsets: [OFF_INVALID; OFF_SLOTS],
            reserved: [0; 120],
        }
    }

    /// Recompute header fields and CRC-32. Must be called before serialization.
    pub fn seal(&mut self) {
        self.magic = MAGIC;
        self.version = VERSION;
        self.size = SIZE as u16;
        let raw = self.encode_body();
        self.crc32 = crc32_ieee(&raw);
    }

    /// Validate magic, version, size, and CRC-32.
    pub fn validate(&self) -> Result<(), PatchError> {
        if self.magic != MAGIC {
            return Err(PatchError::BadMagic);
        }
        if self.version != VERSION {
            return Err(PatchError::BadVersion);
        }
        if self.size as usize != SIZE {
            return Err(PatchError::BadSize);
        }
        if crc32_ieee(&self.encode_body()) != self.crc32 {
            return Err(PatchError::BadCrc);
        }
        Ok(())
    }

    /// Serialize into the fixed 512-byte little-endian layout.
    pub fn to_bytes(&self) -> [u8; SIZE] {
        let mut out = [0u8; SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.size.to_le_bytes());
        out[8..12].copy_from_slice(&self.crc32.to_le_bytes());
        out[BODY_START..SIZE].copy_from_slice(&self.encode_body());
        out
    }

    /// Parse and validate from a 512-byte little-endian slice.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, PatchError> {
        let Ok(raw): Result<&[u8; SIZE], _> = raw.try_into() else {
            return Err(PatchError::BadLength);
        };
        let mut cfg = Self {
            magic: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            version: u16::from_le_bytes([raw[4], raw[5]]),
            size: u16::from_le_bytes([raw[6], raw[7]]),
            crc32: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            ..Self::default()
        };
        let mut body = [0u8; SIZE - BODY_START];
        for (i, dst) in body.iter_mut().enumerate() {
            if let Some(b) = raw.get(BODY_START + i) {
                *dst = *b;
            }
        }
        cfg.decode_body(&body);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Extra runtime admission checks before a device uses a v1 config. Offline parsing can still
    /// inspect unconfigured images. CRC checks layout/transfer integrity only, not key presence
    /// or provenance.
    pub fn from_runtime_bytes(raw: &[u8]) -> Option<Self> {
        let cfg = Self::from_bytes(raw).ok()?;
        if cfg.fast_fail_key == 0 || cfg.verify_key == [0; 32] {
            return None;
        }
        Some(cfg)
    }

    /// Resolve a symbol slot to its runtime virtual address given `kernel_base`.
    ///
    /// Slots store **RVAs relative to the kernel image base** (same coordinate space as
    /// `__ksymtab`/`kallsyms`), so runtime VA = `kernel_base + rva`. Returns `None` if the slot
    /// is unfilled (0).
    pub fn symbol_va(&self, index: usize, kernel_base: u64) -> Option<u64> {
        let off = *self.sym_addrs.get(index)?;
        if off == 0 {
            return None;
        }
        Some((kernel_base as i64).wrapping_add(off) as u64)
    }

    /// Read a struct offset slot; `None` means invalid/unset.
    pub fn offset_of_slot(&self, index: usize) -> Option<u16> {
        let v = *self.offsets.get(index)?;
        (v != OFF_INVALID).then_some(v)
    }

    /// Read the entry hook descriptor.
    ///
    /// Used by the trampoline to replay the two displaced instructions before returning;
    /// `entry_rva == 0` means unconfigured and must be treated as no-takeover.
    pub fn hook(&self) -> HookDescriptor {
        let mut b = [0u8; HookDescriptor::SIZE];
        for (i, dst) in b.iter_mut().enumerate() {
            if let Some(v) = self.reserved.get(HOOK_AT + i) {
                *dst = *v;
            }
        }
        HookDescriptor::from_bytes(&b)
    }

    /// Write the entry hook descriptor.
    pub fn set_hook(&mut self, hook: &HookDescriptor) {
        let bytes = hook.to_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(HOOK_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read the writable scratch region descriptor.
    ///
    /// Used by the payload to locate runtime handshake state; `scratch_rva == 0` means
    /// unconfigured and must fail-closed.
    pub fn scratch(&self) -> ScratchDescriptor {
        let mut b = [0u8; ScratchDescriptor::SIZE];
        for (i, dst) in b.iter_mut().enumerate() {
            if let Some(v) = self.reserved.get(SCRATCH_AT + i) {
                *dst = *v;
            }
        }
        ScratchDescriptor::from_bytes(&b)
    }

    /// Write the writable scratch region descriptor.
    pub fn set_scratch(&mut self, scratch: &ScratchDescriptor) {
        let bytes = scratch.to_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(SCRATCH_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read the expected kCFI hash at `anon_inode_getfd - 4` (0 means unconfigured).
    pub fn anon_inode_getfd_hash(&self) -> u32 {
        match (
            self.reserved.get(ANON_INODE_GETFD_HASH_AT),
            self.reserved.get(ANON_INODE_GETFD_HASH_AT + 1),
            self.reserved.get(ANON_INODE_GETFD_HASH_AT + 2),
            self.reserved.get(ANON_INODE_GETFD_HASH_AT + 3),
        ) {
            (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) => u32::from_le_bytes([b0, b1, b2, b3]),
            _ => 0,
        }
    }

    /// Write the expected kCFI hash at `anon_inode_getfd - 4`.
    pub fn set_anon_inode_getfd_hash(&mut self, hash: u32) {
        let bytes = hash.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(ANON_INODE_GETFD_HASH_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read the `__stub_slot` placement RVA (0 means unconfigured).
    pub fn stub_rva(&self) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(STUB_RVA_AT + i) {
                *dst = b;
            }
        }
        u64::from_le_bytes(bytes)
    }

    /// Write the `__stub_slot` placement RVA.
    pub fn set_stub_rva(&mut self, rva: u64) {
        let bytes = rva.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(STUB_RVA_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read the `call_usermodehelper` RVA (0 means unconfigured).
    pub fn usermodehelper_rva(&self) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(UMH_RVA_AT + i) {
                *dst = b;
            }
        }
        u64::from_le_bytes(bytes)
    }

    /// Write the `call_usermodehelper` RVA.
    pub fn set_usermodehelper_rva(&mut self, rva: u64) {
        let bytes = rva.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(UMH_RVA_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read the `printk` RVA (0 means unconfigured).
    pub fn printk_rva(&self) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(PRINTK_RVA_AT + i) {
                *dst = b;
            }
        }
        u64::from_le_bytes(bytes)
    }

    /// Write the `printk` RVA.
    pub fn set_printk_rva(&mut self, rva: u64) {
        let bytes = rva.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(PRINTK_RVA_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read one of the kernel file-I/O symbols by index (0=filp_open, 1=kernel_read, 2=filp_close).
    pub fn fileio_rva(&self, idx: usize) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(FILEIO_RVA_AT + idx * 8 + i) {
                *dst = b;
            }
        }
        u64::from_le_bytes(bytes)
    }

    /// Write one of the kernel file-I/O symbol RVAs.
    pub fn set_fileio_rva(&mut self, idx: usize, rva: u64) {
        let bytes = rva.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(FILEIO_RVA_AT + idx * 8 + i) {
                *dst = *b;
            }
        }
    }

    /// Read one of the credential helper RVAs (0=prepare_kernel_cred, 1=put_cred).
    pub fn cred_rva(&self, idx: usize) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(CRED_RVA_AT + idx * 8 + i) {
                *dst = b;
            }
        }
        u64::from_le_bytes(bytes)
    }

    /// Write one of the credential helper RVAs.
    pub fn set_cred_rva(&mut self, idx: usize, rva: u64) {
        let bytes = rva.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(CRED_RVA_AT + idx * 8 + i) {
                *dst = *b;
            }
        }
    }

    /// Read the KDF profile tag (`KDF_PROFILE_LEGACY`, `KDF_PROFILE_MANAGER_PBKDF2_V1`, or `KDF_PROFILE_HOST_ARGON2_V1`).
    pub fn kdf_profile(&self) -> u8 {
        self.reserved
            .get(KDF_PROFILE_AT)
            .copied()
            .unwrap_or(KDF_PROFILE_LEGACY)
    }

    /// Write the KDF profile tag.
    pub fn set_kdf_profile(&mut self, profile: u8) {
        if let Some(dst) = self.reserved.get_mut(KDF_PROFILE_AT) {
            *dst = profile;
        }
    }

    /// Read the 8-byte kernel-stub fingerprint (first 8 bytes of `SHA-256(stub.bin)`, big-endian).
    ///
    /// Returns `0` for legacy images patched before this field existed.
    pub fn stub_fingerprint(&self) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(STUB_FP_AT + i) {
                *dst = b;
            }
        }
        u64::from_le_bytes(bytes)
    }

    /// Write the 8-byte kernel-stub fingerprint.
    pub fn set_stub_fingerprint(&mut self, fp: u64) {
        let bytes = fp.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(STUB_FP_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Read the 2-byte payload version (`u16` LE; 0 = legacy/unrecorded).
    pub fn payload_version(&self) -> u16 {
        let mut bytes = [0u8; 2];
        for (i, dst) in bytes.iter_mut().enumerate() {
            if let Some(&b) = self.reserved.get(PAYLOAD_VERSION_AT + i) {
                *dst = b;
            }
        }
        u16::from_le_bytes(bytes)
    }

    /// Write the 2-byte payload version.
    pub fn set_payload_version(&mut self, ver: u16) {
        let bytes = ver.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if let Some(dst) = self.reserved.get_mut(PAYLOAD_VERSION_AT + i) {
                *dst = *b;
            }
        }
    }

    /// Scratch region start RVA; returns `None` if unconfigured.
    pub fn scratch_rva(&self) -> Option<u64> {
        let s = self.scratch();
        (s.scratch_rva != 0).then_some(s.scratch_rva)
    }

    fn encode_body(&self) -> [u8; SIZE - BODY_START] {
        let mut b = [0u8; SIZE - BODY_START];
        let eid = self.entry_id.to_le_bytes();
        let flg = self.flags.to_le_bytes();
        let ffk = self.fast_fail_key.to_le_bytes();
        b[0] = eid[0];
        b[1] = eid[1];
        b[2] = flg[0];
        b[3] = flg[1];
        for (i, v) in ffk.iter().enumerate() {
            b[4 + i] = *v;
        }
        for (i, v) in self.verify_key.iter().enumerate() {
            b[12 + i] = *v;
        }
        for (i, v) in self.priv_dir_hash.iter().enumerate() {
            b[44 + i] = *v;
        }
        for (i, v) in self.sym_addrs.iter().enumerate() {
            let at = 60 + i * 8;
            let bytes = v.to_le_bytes();
            for (j, byte) in bytes.iter().enumerate() {
                if let Some(dst) = b.get_mut(at + j) {
                    *dst = *byte;
                }
            }
        }
        for (i, v) in self.offsets.iter().enumerate() {
            let at = 316 + i * 2;
            let bytes = v.to_le_bytes();
            if let Some(d0) = b.get_mut(at) {
                *d0 = bytes[0];
            }
            if let Some(d1) = b.get_mut(at + 1) {
                *d1 = bytes[1];
            }
        }
        for (i, v) in self.reserved.iter().enumerate() {
            if let Some(dst) = b.get_mut(380 + i) {
                *dst = *v;
            }
        }
        b
    }

    fn decode_body(&mut self, b: &[u8; SIZE - BODY_START]) {
        self.entry_id = u16::from_le_bytes([b[0], b[1]]);
        self.flags = u16::from_le_bytes([b[2], b[3]]);
        self.fast_fail_key = u64::from_le_bytes([b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11]]);
        for (i, dst) in self.verify_key.iter_mut().enumerate() {
            *dst = b[12 + i];
        }
        for (i, dst) in self.priv_dir_hash.iter_mut().enumerate() {
            *dst = b[44 + i];
        }
        for (i, slot) in self.sym_addrs.iter_mut().enumerate() {
            let at = 60 + i * 8;
            *slot = i64::from_le_bytes([
                b[at],
                b[at + 1],
                b[at + 2],
                b[at + 3],
                b[at + 4],
                b[at + 5],
                b[at + 6],
                b[at + 7],
            ]);
        }
        for (i, slot) in self.offsets.iter_mut().enumerate() {
            let at = 316 + i * 2;
            *slot = u16::from_le_bytes([b[at], b[at + 1]]);
        }
        for (i, dst) in self.reserved.iter_mut().enumerate() {
            *dst = b[380 + i];
        }
    }
}
