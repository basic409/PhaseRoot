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
            Self::Release => &[
                "single_release",
                "kvm_vm_release",
                "seq_release",
                "simple_attr_release",
            ],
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
    /// No CFI scheme or valid indirect-call type information was found.
    NoCfiScheme,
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
            Self::NoCfiScheme => f.write_str("no kCFI or jump-table CFI metadata found"),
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
    // `vfs_ioctl` on 5.10/5.15 calls `f_op->unlocked_ioctl` via jump-table CFI; on
    // some 6.1 vendor kernels `vfs_ioctl` lacks an inline kCFI site while `compat_ptr_ioctl`
    // has it. Require at least one reference function to agree (min_references = 1).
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
/// Count kCFI type hashes found across all call-site hosts of `target`.
fn call_site_hash_counts(
    payload: &[u8],
    ks: &Kallsyms,
    target: TypeHash,
) -> std::collections::BTreeMap<u32, usize> {
    let mut counts: std::collections::BTreeMap<u32, usize> = std::collections::BTreeMap::new();
    for &name in target.call_site_hosts() {
        let Some(addr) = ks.value_of(name).and_then(|a| usize::try_from(a).ok()) else {
            continue;
        };
        for h in scan_body_kcfi(payload, addr) {
            *counts.entry(h).or_insert(0) += 1;
        }
    }
    counts
}

/// Returns `(hash, hit_count)`; if multiple hosts yield different hashes, the most
/// frequent one is returned (callers should cross-check with Path 2 and reject mismatches).
pub fn hash_from_call_sites(
    payload: &[u8],
    ks: &Kallsyms,
    target: TypeHash,
) -> Option<(u32, usize)> {
    call_site_hash_counts(payload, ks, target)
        .into_iter()
        .max_by_key(|(_, c)| *c)
}

/// Scan **all** kCFI check sequences within a function body (`0x800` bytes starting at `addr`).
fn scan_body_kcfi(payload: &[u8], addr: usize) -> Vec<u32> {
    const LDUR_W16_MASK: u32 = 0xFFFF_FC1F;
    const MOV_WIDE_MASK: u32 = 0xFFC0_001F;
    const MOVZ_W17: u32 = 0x5280_0011;
    const MOVK_W17: u32 = 0x7280_0011;
    const MOVN_W17: u32 = 0x1280_0011;
    const CMP_W16_W17: u32 = 0x6B11_021F;
    const BRK_MASK: u32 = 0xFFFF_801F;
    const BRK_OP: u32 = 0xD430_0000;

    let end = addr.saturating_add(0x800).min(payload.len());
    let mut out = Vec::new();
    let mut p = addr;
    while p + 0x20 <= end {
        let Some(w) = rd_u32(payload, p) else { break };
        // kCFI check: `ldur w16, [xR, #-4]` (Rn in bits 9..5, Rt == w16).
        if w & LDUR_W16_MASK != 0xB85F_C010 {
            p += 4;
            continue;
        }
        let mut w17: Option<u32> = None;
        let mut saw_cmp = false;
        let mut q = p + 4;
        let mut hit = None;
        for _ in 0..12 {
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
    let counts = call_site_hash_counts(payload, ks, target);
    if counts.is_empty() {
        return Err(HashError::NoCallSite {
            target: target.name(),
        });
    }
    // A host such as `__fput` can perform multiple indirect calls with different signatures
    // (e.g. `release` and `fasync`), so accept `from_entry` whenever it appears at any call
    // site and fail closed only when it is absent.
    if counts.contains_key(&from_entry) {
        return Ok(from_entry);
    }
    let from_call_site = counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(h, _)| h)
        .unwrap_or(0);
    Err(HashError::CrossCheckMismatch {
        target: target.name(),
        from_call_site,
        from_entry,
    })
}

/// CFI scheme detected for indirect callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfiScheme {
    /// Linux kCFI (`__kcfi_typeid_*` 4-byte prefix + inline `ldur w16,[x,#-4]` check).
    Kcfi {
        /// `unlocked_ioctl` 32-bit kCFI hash.
        unlocked_ioctl: u32,
        /// `release` 32-bit kCFI hash.
        release: u32,
    },
    /// LLVM Jump-Table CFI (5.10/5.15 `__cfi_slowpath` / `__cfi_slowpath_diag`).
    JumpTable {
        /// Slowpath symbol hooked to allow our callbacks (`__cfi_slowpath[_diag]`).
        slowpath_sym: &'static str,
        /// `unlocked_ioctl` 64-bit CFI type ID.
        unlocked_ioctl: u64,
        /// `release` 64-bit CFI type ID.
        release: u64,
    },
    /// Kernel has no indirect-call CFI metadata.
    None,
}

/// Decode `movz`/`movk`/`movn` 64-bit immediate into `val`, if `insn` writes `rd`.
fn apply_mov_wide64(insn: u32, rd: u32, val: &mut u64, seen: &mut bool) -> bool {
    let opc = (insn >> 29) & 0x3;
    // 64-bit MOVN/MOVZ/MOVK share bit31=1 and bits28..23=100101 (0x9280_0000),
    // differing only in opc (bits 30..29).
    let is_wide = (insn & 0x9f80_0000) == 0x9280_0000;
    if !is_wide || (insn & 0x1f) != rd {
        return false;
    }
    let hw = ((insn >> 21) & 0x3) * 16;
    let imm = (((insn >> 5) & 0xffff) as u64) << hw;
    match opc {
        2 => {
            // MOVZ
            *val = imm;
            *seen = true;
        }
        3 => {
            // MOVK
            if !*seen {
                *val = 0;
                *seen = true;
            }
            *val = (*val & !(0xffffu64 << hw)) | imm;
        }
        0 => {
            // MOVN
            *val = !imm;
            *seen = true;
        }
        _ => return false,
    }
    true
}

/// Decode a 64-bit type ID loaded into `x0` immediately preceding a `BL slowpath_rva`.
fn jump_table_type_id_at_bl(payload: &[u8], bl_pc: usize, slowpath_rva: usize) -> Option<u64> {
    let start = bl_pc.saturating_sub(16 * 4);
    let mut val = 0u64;
    let mut seen = false;
    let mut pc = start;
    while pc < bl_pc {
        let insn = rd_u32(payload, pc)?;
        apply_mov_wide64(insn, 0, &mut val, &mut seen);
        pc += 4;
    }
    let bl = rd_u32(payload, bl_pc)?;
    if (bl & 0xfc00_0000) != 0x9400_0000 {
        return None;
    }
    let mut imm = (bl & 0x03ff_ffff) as i64;
    if imm & (1 << 25) != 0 {
        imm -= 1 << 26;
    }
    let tgt = (bl_pc as i64 + (imm << 2)) as usize;
    (seen && tgt == slowpath_rva).then_some(val)
}

/// Follow a `b.hs` jump-table slowpath target from `bhs_pc` and extract its 64-bit type ID.
fn jump_table_id_from_bhs(payload: &[u8], bhs_pc: usize, slowpath_rva: usize) -> Option<u64> {
    let w = rd_u32(payload, bhs_pc)?;
    // B.cond with cond == HS/CS (0x2)
    if (w & 0xff00_001f) != 0x5400_0002 {
        return None;
    }
    let mut imm = ((w >> 5) & 0x7ffff) as i64;
    if imm & 0x40000 != 0 {
        imm -= 0x80000;
    }
    let target = (bhs_pc as i64 + (imm << 2)) as usize;
    // The kernel puts the slowpath body *after* the function epilogue and ret; walk
    // forward (skipping nested inline blocks) until the `BL slowpath` call, bounded to 256 insns.
    for i in 0..256usize {
        let pc = target.checked_add(i * 4)?;
        let insn = rd_u32(payload, pc)?;
        if (insn & 0xfc00_0000) == 0x9400_0000 {
            if let Some(id) = jump_table_type_id_at_bl(payload, pc, slowpath_rva) {
                return Some(id);
            }
        }
    }
    None
}

/// Scan a function body for LLVM jump-table CFI type IDs targeting `slowpath_rva`.
///
/// Stops at the first unconditional `RET` (end of the main body) so an inlined tail
/// helper in the next function cannot be misattributed to this one.
fn scan_body_jump_table(payload: &[u8], addr: usize, slowpath_rva: usize) -> Vec<u64> {
    let end = addr.saturating_add(0x400).min(payload.len());
    let mut out = Vec::new();
    let mut pc = addr;
    while pc + 4 <= end {
        let Some(w) = rd_u32(payload, pc) else { break };
        if w == 0xd65f_03c0 {
            break;
        }
        if (w & 0xffe0_0000) == 0x93c0_0000 {
            let imms = (w >> 10) & 0x3f;
            if (1..=16).contains(&imms) {
                for step in 1..=4usize {
                    let bhs_pc = pc + step * 4;
                    if let Some(w2) = rd_u32(payload, bhs_pc) {
                        if (w2 & 0xff00_001f) == 0x5400_0002 {
                            if let Some(id) = jump_table_id_from_bhs(payload, bhs_pc, slowpath_rva)
                            {
                                out.push(id);
                            }
                            break;
                        }
                    }
                }
            }
        }
        pc += 4;
    }
    out
}

/// Scan `__fput` for jump-table CFI sites invoking `f_op->release` (excluding `fasync` and
/// single-arg indirect calls).
fn scan_fput_release_jt(payload: &[u8], addr: usize, slowpath_rva: usize) -> Vec<u64> {
    let end = addr.saturating_add(0x500).min(payload.len());
    let mut out = Vec::new();
    let mut pc = addr;
    while pc + 4 <= end {
        let Some(w) = rd_u32(payload, pc) else { break };
        if w == 0xd65f_03c0 {
            break;
        }
        if (w & 0xffe0_0000) == 0x93c0_0000 && (1..=16).contains(&((w >> 10) & 0x3f)) {
            let mut bhs_pc = None;
            for step in 1..=4usize {
                let p = pc + step * 4;
                if let Some(w2) = rd_u32(payload, p) {
                    if (w2 & 0xff00_001f) == 0x5400_0002 {
                        bhs_pc = Some(p);
                        break;
                    }
                }
            }
            if let Some(bhs_pc) = bhs_pc {
                if let Some(id) = jump_table_id_from_bhs(payload, bhs_pc, slowpath_rva) {
                    // Look at the inline branch region after b.hs for `mov w0,#-1` (fasync) and
                    // `blr`. `release(inode, file)` passes 2 arguments (x0 and x1) before `blr`;
                    // `fasync(fd, file, on)` has `mov w0,#-1` (`0x1280_0000`).
                    let mut is_fasync = false;
                    let mut sets_x0 = false;
                    let mut sets_x1 = false;
                    let mut found_blr = false;
                    for i in 1..=12usize {
                        let p = bhs_pc + i * 4;
                        let Some(insn) = rd_u32(payload, p) else {
                            break;
                        };
                        if insn == 0x1280_0000 {
                            is_fasync = true;
                        }
                        // mov x0, xN (ORR x0, xzr, xN)
                        if (insn & 0xffe0_ffff) == 0xaa00_03e0 {
                            sets_x0 = true;
                        }
                        // mov x1, xN (ORR x1, xzr, xN)
                        if (insn & 0xffe0_ffff) == 0xaa00_03e1 {
                            sets_x1 = true;
                        }
                        if (insn & 0xffff_fc1f) == 0xd63f_0000 {
                            found_blr = true;
                            break;
                        }
                    }
                    if found_blr && !is_fasync && sets_x0 && sets_x1 {
                        out.push(id);
                    }
                }
            }
        }
        pc += 4;
    }
    out
}

/// Detect the kernel's indirect-call CFI scheme and extract callback type hashes/IDs.
pub fn detect_cfi_scheme(payload: &[u8], ks: &Kallsyms) -> Result<CfiScheme, HashError> {
    // 1. Try strict dual-path kCFI first.
    let ioctl_res = extract_type_hash(payload, ks, TypeHash::UnlockedIoctl);
    let release_res = extract_type_hash(payload, ks, TypeHash::Release);
    if let (Ok(unlocked_ioctl), Ok(release)) = (&ioctl_res, &release_res) {
        return Ok(CfiScheme::Kcfi {
            unlocked_ioctl: *unlocked_ioctl,
            release: *release,
        });
    }

    // 2. Fall back to LLVM Jump-Table CFI (`__cfi_slowpath_diag` on 5.15, `__cfi_slowpath` on 5.10).
    let slowpath = ks
        .value_of("__cfi_slowpath_diag")
        .map(|v| ("__cfi_slowpath_diag", v))
        .or_else(|| ks.value_of("__cfi_slowpath").map(|v| ("__cfi_slowpath", v)));
    if let Some((slowpath_sym, slowpath_rva)) = slowpath {
        let slow_rva = slowpath_rva as usize;
        let mut ioctl_ids = Vec::new();
        for name in ["compat_ptr_ioctl", "vfs_ioctl"] {
            if let Some(a) = ks.value_of(name).and_then(|v| usize::try_from(v).ok()) {
                ioctl_ids.extend(scan_body_jump_table(payload, a, slow_rva));
            }
        }
        let Some(&unlocked_ioctl) = ioctl_ids.first() else {
            return Err(HashError::NoCallSite {
                target: TypeHash::UnlockedIoctl.name(),
            });
        };
        if ioctl_ids.iter().any(|&id| id != unlocked_ioctl) {
            return Err(HashError::ReferenceMismatch {
                target: TypeHash::UnlockedIoctl.name(),
                found: ioctl_ids
                    .iter()
                    .map(|&id| ("jump_table".to_string(), id as u32))
                    .collect(),
            });
        }
        let mut rel_ids = Vec::new();
        if let Some(a) = ks.value_of("__fput").and_then(|v| usize::try_from(v).ok()) {
            rel_ids.extend(scan_fput_release_jt(payload, a, slow_rva));
        }
        rel_ids.sort_unstable();
        rel_ids.dedup();
        let release = match rel_ids.as_slice() {
            [id] => *id,
            [] => {
                return Err(HashError::NoCallSite {
                    target: TypeHash::Release.name(),
                })
            }
            _ => {
                return Err(HashError::ReferenceMismatch {
                    target: TypeHash::Release.name(),
                    found: rel_ids
                        .iter()
                        .map(|&id| ("__fput".to_string(), id as u32))
                        .collect(),
                })
            }
        };
        return Ok(CfiScheme::JumpTable {
            slowpath_sym,
            unlocked_ioctl,
            release,
        });
    }

    // No jump-table CFI either: surface a kCFI cross-check mismatch instead of silently
    // returning `None` (fail closed).
    if let Err(e @ HashError::CrossCheckMismatch { .. }) = ioctl_res {
        return Err(e);
    }
    if let Err(e @ HashError::CrossCheckMismatch { .. }) = release_res {
        return Err(e);
    }

    Ok(CfiScheme::None)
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

    #[test]
    fn detects_none_when_no_cfi_present() {
        let buf = vec![0u8; 0x1000];
        let ks = Kallsyms::from_pairs(&[("_stext", 0x100)]);
        assert_eq!(detect_cfi_scheme(&buf, &ks), Ok(CfiScheme::None));
    }

    #[test]
    fn detects_jump_table_cfi_and_extracts_ids() {
        // Build a tiny synthetic kernel with __cfi_slowpath and one jump-table site in
        // compat_ptr_ioctl and __fput.
        let mut buf = vec![0u8; 0x2000];
        let slow = 0x1800usize;
        let ioctl_fn = 0x100usize;
        let fput_fn = 0x600usize;
        let put = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        // helper to emit extr + cmp + b.hs + slowpath (movz/movk x0 + bl slow)
        let emit_jt = |b: &mut [u8], at: usize, id: u64, slow_rva: usize| {
            put(b, at, 0x93c9_0d29); // extr x9, x9, #0x20
            put(b, at + 4, 0xf100_093f); // cmp x9, #0
            let bhs_pc = at + 8;
            let slow_tgt = at + 0x20;
            let imm = ((slow_tgt as i64 - bhs_pc as i64) >> 2) as u32;
            put(b, bhs_pc, 0x5400_0002 | ((imm & 0x7ffff) << 5)); // b.hs slow
                                                                  // Inline: mov x0, x19; mov x1, x19; blr x8
            put(b, at + 12, 0xaa13_03e0);
            put(b, at + 16, 0xaa13_03e1);
            put(b, at + 20, 0xd63f_0100);
            // Slowpath: movz x0, lo; movk x0, mid; bl slow_rva
            let lo = (id & 0xffff) as u32;
            let h1 = ((id >> 16) & 0xffff) as u32;
            let h2 = ((id >> 32) & 0xffff) as u32;
            let h3 = ((id >> 48) & 0xffff) as u32;
            put(b, slow_tgt, 0xd280_0000 | (lo << 5));
            put(b, slow_tgt + 4, 0xf2a0_0000 | (h1 << 5));
            put(b, slow_tgt + 8, 0xf2c0_0000 | (h2 << 5));
            put(b, slow_tgt + 12, 0xf2e0_0000 | (h3 << 5));
            let bl_pc = slow_tgt + 16;
            let bl_imm = ((slow_rva as i64 - bl_pc as i64) >> 2) as u32;
            put(b, bl_pc, 0x9400_0000 | (bl_imm & 0x03ff_ffff));
        };
        // Keep functions 0x400 bytes apart so their scan windows don't overlap.
        emit_jt(&mut buf, ioctl_fn, 0x1122_3344_5566_7788, slow);
        emit_jt(&mut buf, fput_fn, 0xaabb_ccdd_eeff_0011, slow);
        let ks = Kallsyms::from_pairs(&[
            ("compat_ptr_ioctl", ioctl_fn as u64),
            ("__fput", fput_fn as u64),
            ("__cfi_slowpath", slow as u64),
        ]);
        assert_eq!(
            detect_cfi_scheme(&buf, &ks),
            Ok(CfiScheme::JumpTable {
                slowpath_sym: "__cfi_slowpath",
                unlocked_ioctl: 0x1122_3344_5566_7788,
                release: 0xaabb_ccdd_eeff_0011,
            })
        );
    }
}
