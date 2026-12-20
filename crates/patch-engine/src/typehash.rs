// SPDX-License-Identifier: GPL-2.0-only
//! Dual-path extraction and cross-verification of indirect call type hashes.
//!
//! # Why this is needed
//!
//! The payload constructs its own function table (`file_operations`), and the kernel
//! invokes our callbacks indirectly through it. Before each indirect call site, the kernel
//! emits a type-check sequence that reads the type hash at **entry - 4 bytes** of the target
//! function and compares it against an expected value; a mismatch triggers an exception.
//!
//! Therefore, the 4 bytes immediately preceding each payload callback entry must hold
//! the correct hash value.
//!
//! # Hashes are not cross-version constants
//!
//! Each hash is determined by the **C type signature of the function pointer**: functions
//! with the same signature share the same value, while different compiler versions produce
//! different values. It must be extracted offline per image and **never hardcoded**.
//!
//! # Dual-path extraction (Round 13 Audit Q1.2)
//!
//! | Path | Method | Measured on local image |
//! | --- | --- | --- |
//! | 1 | `movz`/`movk w17` immediate at call sites | `unlocked_ioctl` = `0xe01408cd` |
//! | 2 | 4 bytes before entry of known same-signature functions | `compat_ptr_ioctl`/`vfs_ioctl`/`kvm_vm_ioctl`/`posix_clock_ioctl` all equal `0xe01408cd` |
//!
//! Both paths match identically on the local image. **Any mismatch is rejected** (fail-closed).
//!
//! # Signature -> reference functions
//!
//! Each target signature requires at least one known same-signature kernel function
//! as a Path 2 reference:

use crate::kallsyms::Kallsyms;

/// Type hash to extract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeHash {
    /// `long (*)(struct file *, unsigned int, unsigned long)`
    UnlockedIoctl,
    /// `int (*)(struct inode *, struct file *)`
    Release,
}

impl TypeHash {
    /// Human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnlockedIoctl => "unlocked_ioctl",
            Self::Release => "release",
        }
    }

    /// Known **same-signature** reference functions (for Path 2: reading the 4 bytes before entry).
    ///
    /// Functions with the same signature share the same type hash, so any single match
    /// suffices; when multiple exist, they are verified to agree with one another.
    pub const fn reference_functions(self) -> &'static [&'static str] {
        match self {
            Self::UnlockedIoctl => &[
                "compat_ptr_ioctl",
                "vfs_ioctl",
                "kvm_vm_ioctl",
                "posix_clock_ioctl",
            ],
            Self::Release => &["single_release", "kvm_vm_release"],
        }
    }

    /// Host functions whose bodies contain **indirect calls of this signature**
    /// (for Path 1: reading the expected immediate at those call sites).
    ///
    /// This may differ from [`Self::reference_functions`]: `single_release` itself
    /// implements the `release` signature, but its body does not perform an indirect
    /// call of that signature; the actual call sites live in `fput` / `__fput` /
    /// `do_dentry_open` (which load `f_op->release` and execute `blr`).
    pub const fn call_site_hosts(self) -> &'static [&'static str] {
        match self {
            Self::UnlockedIoctl => &["compat_ptr_ioctl", "vfs_ioctl", "do_vfs_ioctl"],
            Self::Release => &["__fput", "fput", "do_dentry_open", "finish_open"],
        }
    }

    /// Minimum number of reference functions that must exist: at least 1,
    /// otherwise Path 2 verification cannot be performed.
    pub const fn min_references(self) -> usize {
        1
    }
}

/// Reason for type-hash extraction failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// None of the reference functions were resolved; Path 2 verification is impossible.
    NoReference {
        /// Target signature name.
        target: &'static str,
    },
    /// Reference functions disagreed on the 4 bytes preceding their entries.
    ReferenceMismatch {
        /// Target signature name.
        target: &'static str,
        /// Values found for each reference function.
        found: Vec<(String, u32)>,
    },
    /// Path 1 (call-site immediate) and Path 2 (pre-entry 4 bytes) disagreed.
    CrossCheckMismatch {
        /// Target signature name.
        target: &'static str,
        /// Value extracted from Path 1.
        from_call_site: u32,
        /// Value extracted from Path 2.
        from_entry: u32,
    },
    /// No indirect call sites found (no data for Path 1).
    NoCallSite {
        /// Target signature name.
        target: &'static str,
    },
}

impl core::fmt::Display for HashError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoReference { target } => {
                write!(f, "{target}: no same-signature reference function resolved, so the pre-entry check is impossible")
            }
            Self::ReferenceMismatch { target, found } => write!(
                f,
                "{target}: the 4 bytes before the reference function entry do not match: {}",
                found
                    .iter()
                    .map(|(n, h)| format!("{n}=0x{h:08x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::CrossCheckMismatch {
                target,
                from_call_site,
                from_entry,
            } => write!(
                f,
                "{target}: the two extraction paths disagree: call site 0x{from_call_site:08x}, pre-entry 0x{from_entry:08x}"
            ),
            Self::NoCallSite { target } => {
                write!(f, "{target}: no indirect call site found, so path 1 cannot be checked")
            }
        }
    }
}

impl std::error::Error for HashError {}

fn rd_u32(payload: &[u8], off: usize) -> Option<u32> {
    let b = payload.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Path 2: read the 4 bytes immediately before each reference function entry.
///
/// Requires all present reference functions to yield the **same value**
/// (same signature shares one hash).
pub fn hash_from_entries(
    payload: &[u8],
    ks: &Kallsyms,
    target: TypeHash,
) -> Result<u32, HashError> {
    let mut found: Vec<(String, u32)> = Vec::new();
    for &name in target.reference_functions() {
        let Some(addr) = ks.value_of(name) else {
            continue;
        };
        let Ok(a) = usize::try_from(addr) else {
            continue;
        };
        if a < 4 || a >= payload.len() {
            continue;
        }
        let Some(h) = rd_u32(payload, a - 4) else {
            continue;
        };
        found.push((name.to_owned(), h));
    }
    if found.len() < target.min_references() {
        return Err(HashError::NoReference {
            target: target.name(),
        });
    }
    // Same-signature functions must yield the exact same hash.
    if found.iter().any(|(_, h)| *h != found[0].1) {
        return Err(HashError::ReferenceMismatch {
            target: target.name(),
            found,
        });
    }
    Ok(found[0].1)
}

/// Path 1: extract the expected hash from call sites **invoking this signature**.
///
/// Scanning the entire image for the globally most frequent hash is wrong—that picks
/// up unrelated signatures (on the local image, the global top hash is `0xa488ebfc`
/// with 216 sites, whereas `unlocked_ioctl` has only 132).
///
/// Instead, scan the bodies of functions listed in [`TypeHash::call_site_hosts`] for
/// kCFI check sequences (`ldur w16,[xR,#-4]` -> `movz`/`movk`/`movn w17` ->
/// `cmp w16,w17` -> `brk`) and extract the expected hash. These functions load
/// `f_op-><member>` and execute `blr`, so the hash there belongs to the target signature.
///
/// Returns `(hash, hit_count)`; if multiple hosts yield different hashes, the most
/// frequent one is returned (callers should cross-check with Path 2 and reject mismatches).
pub fn hash_from_call_sites(
    payload: &[u8],
    ks: &Kallsyms,
    target: TypeHash,
) -> Option<(u32, usize)> {
    let mut counts: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for &name in target.call_site_hosts() {
        let Some(addr) = ks.value_of(name).and_then(|a| usize::try_from(a).ok()) else {
            continue;
        };
        for h in scan_body_kcfi(payload, addr) {
            *counts.entry(h).or_insert(0) += 1;
        }
    }
    counts.into_iter().max_by_key(|(_, c)| *c)
}

/// Scan **all** kCFI check sequences within a function body (`0x400` bytes starting at `addr`).
fn scan_body_kcfi(payload: &[u8], addr: usize) -> Vec<u32> {
    const LDUR_W16_MASK: u32 = 0xFFFF_FC1F;
    const LDUR_W16_OP: u32 = 0xB85F_C010;
    const MOV_WIDE_MASK: u32 = 0xFFC0_001F;
    const MOVZ_W17: u32 = 0x5280_0011;
    const MOVK_W17: u32 = 0x7280_0011;
    const MOVN_W17: u32 = 0x1280_0011;
    const CMP_W16_W17: u32 = 0x6B11_021F;
    const BRK_MASK: u32 = 0xFFFF_F000;
    const BRK_OP: u32 = 0xD430_4000;

    let end = addr.saturating_add(0x400).min(payload.len());
    let mut out = Vec::new();
    let mut p = addr;
    while p + 0x20 <= end {
        let Some(w) = rd_u32(payload, p) else { break };
        if w & LDUR_W16_MASK != LDUR_W16_OP {
            p += 4;
            continue;
        }
        let mut w17: Option<u32> = None;
        let mut saw_cmp = false;
        let mut q = p + 4;
        let mut hit = None;
        for _ in 0..8 {
            let Some(x) = rd_u32(payload, q) else { break };
            if x & MOV_WIDE_MASK == MOVZ_W17 {
                let imm = (x >> 5) & 0xFFFF;
                let sh = ((x >> 21) & 0x3) * 16;
                w17 = Some(imm << sh);
            } else if x & MOV_WIDE_MASK == MOVK_W17 {
                let imm = (x >> 5) & 0xFFFF;
                let sh = ((x >> 21) & 0x3) * 16;
                let base = w17.unwrap_or(0);
                w17 = Some((base & !(0xFFFFu32 << sh)) | (imm << sh));
            } else if x & MOV_WIDE_MASK == MOVN_W17 {
                let imm = (x >> 5) & 0xFFFF;
                let sh = ((x >> 21) & 0x3) * 16;
                w17 = Some(!(imm << sh));
            } else if x == CMP_W16_W17 {
                saw_cmp = true;
            } else if x & BRK_MASK == BRK_OP {
                if saw_cmp {
                    hit = w17;
                }
                break;
            }
            q += 4;
        }
        if let Some(h) = hit {
            out.push(h);
        }
        p += 4;
    }
    out
}

/// Dual-path extraction with cross-verification.
///
/// Returns the type hash; rejects any mismatch between the two paths.
pub fn extract_type_hash(
    payload: &[u8],
    ks: &Kallsyms,
    target: TypeHash,
) -> Result<u32, HashError> {
    let from_entry = hash_from_entries(payload, ks, target)?;
    let Some((from_call_site, _count)) = hash_from_call_sites(payload, ks, target) else {
        return Err(HashError::NoCallSite {
            target: target.name(),
        });
    };
    if from_call_site != from_entry {
        return Err(HashError::CrossCheckMismatch {
            target: target.name(),
            from_call_site,
            from_entry,
        });
    }
    Ok(from_entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(p: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]])
    }

    /// Write a kCFI check sequence for the given hash.
    fn write_kcfi(buf: &mut [u8], at: usize, hash: u32) {
        buf[at..at + 4].copy_from_slice(&0xB85F_C010u32.to_le_bytes()); // ldur w16,[x8,#-4]
        buf[at + 4..at + 8].copy_from_slice(&(0x5280_0011 | ((hash & 0xFFFF) << 5)).to_le_bytes());
        buf[at + 8..at + 12]
            .copy_from_slice(&(0x72A0_0011 | (((hash >> 16) & 0xFFFF) << 5)).to_le_bytes());
        buf[at + 12..at + 16].copy_from_slice(&CMP_W16_W17.to_le_bytes());
        buf[at + 16..at + 20].copy_from_slice(&0xD430_4500u32.to_le_bytes()); // brk
    }

    const CMP_W16_W17: u32 = 0x6B11_021F;

    #[test]
    fn entry_hash_reads_four_bytes_before_function() {
        // Path 2: 4 bytes immediately before function entry.
        let mut buf = vec![0u8; 0x1000];
        buf[0x100 - 4..0x100].copy_from_slice(&0xe014_08cdu32.to_le_bytes());
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x100)]);
        assert_eq!(
            hash_from_entries(&buf, &ks, TypeHash::UnlockedIoctl),
            Ok(0xe014_08cd)
        );
    }

    #[test]
    fn reference_functions_must_agree() {
        // Same-signature reference functions must produce the same hash.
        let mut buf = vec![0u8; 0x1000];
        buf[0x100 - 4..0x100].copy_from_slice(&0xe014_08cdu32.to_le_bytes());
        buf[0x200 - 4..0x200].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x100), ("vfs_ioctl", 0x200)]);
        assert!(matches!(
            hash_from_entries(&buf, &ks, TypeHash::UnlockedIoctl),
            Err(HashError::ReferenceMismatch { .. })
        ));
    }

    #[test]
    fn no_reference_function_fails() {
        let buf = vec![0u8; 0x1000];
        let ks = Kallsyms::from_pairs(&[("unrelated", 0x100)]);
        assert!(matches!(
            hash_from_entries(&buf, &ks, TypeHash::UnlockedIoctl),
            Err(HashError::NoReference { .. })
        ));
    }

    #[test]
    fn call_site_extraction_finds_most_frequent_hash() {
        // Path 1: most frequent hash across call sites.
        let mut buf = vec![0u8; 0x2000];
        write_kcfi(&mut buf, 0x100, 0xe014_08cd);
        write_kcfi(&mut buf, 0x200, 0xe014_08cd);
        write_kcfi(&mut buf, 0x300, 0x8f07_ca55);
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x0)]);
        let (h, c) = hash_from_call_sites(&buf, &ks, TypeHash::UnlockedIoctl)
            .expect("should find a call site");
        assert_eq!(h, 0xe014_08cd);
        assert_eq!(c, 2);
    }

    #[test]
    fn cross_check_accepts_matching_hashes() {
        let mut buf = vec![0u8; 0x2000];
        buf[0x100 - 4..0x100].copy_from_slice(&0xe014_08cdu32.to_le_bytes());
        write_kcfi(&mut buf, 0x400, 0xe014_08cd);
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x100)]);
        assert_eq!(
            extract_type_hash(&buf, &ks, TypeHash::UnlockedIoctl),
            Ok(0xe014_08cd)
        );
    }

    #[test]
    fn cross_check_rejects_mismatch() {
        // Disagreement between Path 1 and Path 2 must be rejected.
        let mut buf = vec![0u8; 0x2000];
        buf[0x100 - 4..0x100].copy_from_slice(&0xe014_08cdu32.to_le_bytes());
        // Single call site with a hash different from pre-entry -> highest frequency is it -> mismatch.
        write_kcfi(&mut buf, 0x400, 0xdead_beef);
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x100)]);
        assert!(matches!(
            extract_type_hash(&buf, &ks, TypeHash::UnlockedIoctl),
            Err(HashError::CrossCheckMismatch { .. })
        ));
    }

    #[test]
    fn no_call_site_fails() {
        let mut buf = vec![0u8; 0x2000];
        buf[0x100 - 4..0x100].copy_from_slice(&0xe014_08cdu32.to_le_bytes());
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x100)]);
        assert!(matches!(
            extract_type_hash(&buf, &ks, TypeHash::UnlockedIoctl),
            Err(HashError::NoCallSite { .. })
        ));
    }

    #[test]
    fn movz_and_movn_forms_are_decoded() {
        // All three encodings must be recognized (`movz` for zero-extended half, `movn` for bitwise-inverted).
        let mut buf = vec![0u8; 0x2000];
        // movn w17,#0 -> 0xFFFFFFFF; then movk low half 0x08cd -> 0xFFFF08cd
        buf[0x100..0x104].copy_from_slice(&0xB85F_C010u32.to_le_bytes());
        buf[0x104..0x108].copy_from_slice(&0x1280_0011u32.to_le_bytes()); // movn w17,#0
        buf[0x108..0x10c].copy_from_slice(&(0x7280_0011u32 | (0x08cdu32 << 5)).to_le_bytes());
        buf[0x10c..0x110].copy_from_slice(&CMP_W16_W17.to_le_bytes());
        buf[0x110..0x114].copy_from_slice(&0xD430_4500u32.to_le_bytes());
        let ks = Kallsyms::from_pairs(&[("compat_ptr_ioctl", 0x0)]);
        let (h, _) =
            hash_from_call_sites(&buf, &ks, TypeHash::UnlockedIoctl).expect("should find one");
        assert_eq!(h, 0xffff_08cd);
        let _ = rd(&buf, 0);
    }
}
