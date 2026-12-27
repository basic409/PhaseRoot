// SPDX-License-Identifier: GPL-2.0-only
//! Install-time key derivation.
//!
//! Flow (see `docs/SPEC.md` §2):
//! `Master Key` --Argon2id(m=19456,t=3,p=1)--> 32 B root key --HKDF-SHA256--> individual fields.
//!
//! The root key and intermediate derivation values live only in process memory and are zeroized
//! before returning.

#![deny(missing_docs)]

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

/// Argon2id memory cost in KiB (19 MiB), matching the OWASP 2024 minimum tier.
pub const ARGON2_M_COST: u32 = 19_456;
/// Argon2id iteration count.
pub const ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism degree.
pub const ARGON2_P_COST: u32 = 1;

/// Size of the app-direct entry candidate pool; `entry_id` is `10..10 + this`.
///
/// The app-direct pool (mincore/msync/capget/getpriority) is the only pool a fresh install may
/// use: the default pool contains `openat`, and an entry that is itself a path syscall re-enters
/// the payload hook while it reads the allow table - measured on device as "the table reports
/// applied but the su hook still denies". `patch-engine` already switches to this pool when the
/// stored id is >= 10.
pub const ENTRY_CANDIDATES: u16 = 4;

/// Derivation failure reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeriveError {
    /// Invalid Argon2 parameters (compile-time constant error; should not occur in practice).
    BadParams,
    /// Argon2 computation failed (insufficient memory or invalid salt length).
    Argon2Failed,
    /// HKDF output length out of bounds.
    HkdfFailed,
}

impl core::fmt::Display for DeriveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::BadParams => "invalid argon2 parameters",
            Self::Argon2Failed => "argon2 computation failed",
            Self::HkdfFailed => "hkdf output out of range",
        };
        f.write_str(s)
    }
}

impl std::error::Error for DeriveError {}

/// Per-device derived secrets corresponding to the key fields in [`shared_abi::PatchConfig`].
///
/// Deliberately **does not implement `Copy`**: this struct contains `verify_key`, and casual
/// copying would leave unzeroized copies scattered on the stack.
///
/// Zeroization must use `#[derive(ZeroizeOnDrop)]`: a hand-written empty
/// `impl ZeroizeOnDrop for Secrets {}` is a **false fix** because `ZeroizeOnDrop` is a marker
/// trait that does not generate a `Drop` implementation, leaving `verify_key` and
/// `priv_dir_hash` unzeroized on drop.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Secrets {
    /// Cold-path entry index (`0..ENTRY_CANDIDATES`).
    pub entry_id: u16,
    /// Constant compared in the entry trampoline fast-fail check.
    pub fast_fail_key: u64,
    /// Handshake HMAC key.
    pub verify_key: [u8; 32],
    /// Private directory name seed.
    pub priv_dir_hash: [u8; 16],
}

impl core::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secrets([REDACTED])")
    }
}

impl Secrets {
    /// Write the derived secrets into the config block and seal it (recomputing CRC-32).
    pub fn seal_into(&self, cfg: &mut shared_abi::PatchConfig) {
        cfg.entry_id = self.entry_id;
        cfg.fast_fail_key = self.fast_fail_key;
        cfg.verify_key = self.verify_key;
        cfg.priv_dir_hash = self.priv_dir_hash;
        cfg.set_kdf_profile(shared_abi::config::KDF_PROFILE_HOST_ARGON2_V1);
        cfg.seal();
    }
}

/// Derive all device-specific parameters from the master key and device salt.
///
/// - `master`: user-supplied master key, recommended >= 12 bytes, upper limit 1 KiB.
/// - `salt`: per-device unique salt (recommended 16-32 random bytes, stored with the image, non-secret).
pub fn derive_secrets(master: &[u8], salt: &[u8]) -> Result<Secrets, DeriveError> {
    if master.is_empty() || salt.len() < 8 {
        return Err(DeriveError::Argon2Failed);
    }

    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .map_err(|_| DeriveError::BadParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut root = zeroize::Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(master, salt, root.as_mut())
        .map_err(|_| DeriveError::Argon2Failed)?;

    let hk = Hkdf::<Sha256>::new(Some(salt), &root[..]);

    let mut entry_buf = zeroize::Zeroizing::new([0u8; 2]);
    hk.expand(b"phaseroot/entry-id/v1", entry_buf.as_mut())
        .map_err(|_| DeriveError::HkdfFailed)?;

    let mut fail_buf = zeroize::Zeroizing::new([0u8; 8]);
    hk.expand(b"phaseroot/fast-fail-key/v1", fail_buf.as_mut())
        .map_err(|_| DeriveError::HkdfFailed)?;

    let mut verify_key = zeroize::Zeroizing::new([0u8; 32]);
    hk.expand(b"phaseroot/verify-key/v1", verify_key.as_mut())
        .map_err(|_| DeriveError::HkdfFailed)?;

    let mut priv_dir_hash = zeroize::Zeroizing::new([0u8; 16]);
    hk.expand(b"phaseroot/priv-dir/v1", priv_dir_hash.as_mut())
        .map_err(|_| DeriveError::HkdfFailed)?;

    let mut fast_fail_key = u64::from_le_bytes(*fail_buf);
    if fast_fail_key == 0 {
        // 0 means "unconfigured" in the stub and must never occur.
        fast_fail_key = 1;
    }

    Ok(Secrets {
        // 10..=13 selects the app-direct pool in `patch-engine`; deriving 0..=3 would land on
        // `openat` and make the payload re-enter its own hook while establishing the allow table.
        entry_id: 10 + (u16::from_le_bytes(*entry_buf) % ENTRY_CANDIDATES),
        fast_fail_key,
        verify_key: *verify_key,
        priv_dir_hash: *priv_dir_hash,
    })
}

/// Convenience helper: directly produce a sealed [`shared_abi::PatchConfig`].
pub fn build_config(
    master: &[u8],
    salt: &[u8],
    flags: shared_abi::PatchFlags,
) -> Result<shared_abi::PatchConfig, DeriveError> {
    let secrets = derive_secrets(master, salt)?;
    let mut cfg = shared_abi::PatchConfig {
        flags: flags.0,
        ..Default::default()
    };
    secrets.seal_into(&mut cfg);
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_abi::{PatchConfig, PatchFlags};

    const MASTER: &[u8] = b"correct horse battery staple";
    const SALT: &[u8] = b"device-salt-0123456789";

    #[test]
    fn derivation_is_deterministic() {
        let a = derive_secrets(MASTER, SALT).unwrap();
        let b = derive_secrets(MASTER, SALT).unwrap();
        assert_eq!(a, b);
        assert!(a.fast_fail_key != 0);
        // The id must select the app-direct pool: `0..ENTRY_CANDIDATES` would land on `openat`, and an
        // entry that is itself a path syscall re-enters the payload hook while it reads its tables.
        assert!(a.entry_id >= 10 && a.entry_id < 10 + ENTRY_CANDIDATES);
    }

    #[test]
    fn different_master_or_salt_yields_different_secrets() {
        let base = derive_secrets(MASTER, SALT).unwrap();
        let other_master = derive_secrets(b"correct horse battery stapl3", SALT).unwrap();
        let other_salt = derive_secrets(MASTER, b"device-salt-9876543210").unwrap();

        assert_ne!(base.verify_key, other_master.verify_key);
        assert_ne!(base.verify_key, other_salt.verify_key);
        assert_ne!(base.fast_fail_key, other_master.fast_fail_key);
        assert_ne!(base.priv_dir_hash, other_salt.priv_dir_hash);
    }

    #[test]
    fn weak_inputs_are_rejected() {
        assert_eq!(derive_secrets(b"", SALT), Err(DeriveError::Argon2Failed));
        assert_eq!(
            derive_secrets(MASTER, b"short"),
            Err(DeriveError::Argon2Failed)
        );
    }

    #[test]
    fn built_config_is_valid_and_carries_secrets() {
        let cfg = build_config(MASTER, SALT, PatchFlags::L1_VFS).unwrap();
        assert_eq!(cfg.validate(), Ok(()));
        assert_eq!(cfg.flags, PatchFlags::L1_VFS.0);
        assert_eq!(core::mem::size_of::<PatchConfig>(), shared_abi::SIZE);

        let raw = cfg.to_bytes();
        let back = PatchConfig::from_bytes(&raw).unwrap();
        assert_eq!(back, cfg);
        assert_ne!(back.verify_key, [0u8; 32]);
    }
}
