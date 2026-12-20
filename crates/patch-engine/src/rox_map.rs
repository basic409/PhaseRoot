// SPDX-License-Identifier: GPL-2.0-only
//! Boot-time ROX mapping for the `HoleKind::RodataTail` code cave.
//!
//! On kernels whose `.text` ends immediately with hypervisor code (no trailing zero
//! pages before `__start_rodata`, e.g. OnePlus 13 / SM8750 GKI), the payload lands in
//! the zero alignment padding at the tail of `.rodata` (`[swapper_pg_end, __init_begin)`).
//! `map_kernel()` initially maps `[__start_rodata, __inittext_begin)` as read-only
//! non-executable, and `mark_rodata_ro()` later sets the range
//! `[__start_rodata, __init_begin)` to ROX.
//!
//! To keep the payload executable across all boot phases without changing page permissions
//! at runtime:
//!
//! 1. A tiny `init_rox_trampoline` is placed in the zero tail of `.init.text`
//!    (`[__inittext_begin, __inittext_end)`, which is always mapped executable during init).
//! 2. `map_kernel()`'s `map_kernel_segment(__start_rodata, __init_begin, ...)` call is
//!    redirected to the trampoline, which calls `map_kernel_segment` with `PXN` set (`| 1`),
//!    then calls `__create_pgd_mapping_locked` on `[hole_start, __init_begin)` with
//!    `PAGE_KERNEL_ROX` and clears `PXN`.
//! 3. `mark_rodata_ro()`'s `ADRP __init_begin` is retargeted to `hole_start` so the later
//!    `set_memory_ro`/`set_memory_nx` cycle never downgrades the payload's mapping.

use crate::hole::{Hole, HoleKind, PAGE};
use crate::inject::ExtraHookPatch;
use crate::insn::fn_end;
use crate::kallsyms::Kallsyms;

/// Size of the emitted init ROX trampoline in bytes (27 instructions).
pub const TRAMPOLINE_SIZE: usize = 27 * 4;

/// Minimum zero tail inside `.init.text` needed to host the trampoline.
pub const MIN_INITTEXT_TAIL: usize = 128;

/// Failure reasons when planning the boot-time ROX mapping patches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoxMapError {
    /// Required symbol is missing from kallsyms.
    MissingSymbol {
        /// Symbol name.
        name: &'static str,
    },
    /// The hole is not a `RodataTail` cave.
    WrongHoleKind,
    /// `__create_pgd_mapping_locked` could not be uniquely cross-identified.
    AmbiguousCreatePgd {
        /// Candidate addresses found.
        candidates: Vec<usize>,
    },
    /// `map_kernel` has no unique `BL map_kernel_segment` call mapping `__start_rodata..__init_begin`.
    MissingMapKernelCall,
    /// `mark_rodata_ro` has no unique `ADRP __init_begin` instruction.
    MissingMarkRodataAdrp,
    /// No zero slot of at least 128 bytes at the tail of `.init.text`.
    MissingInitTextSlot,
    /// `kimage_voffset` is not 8-byte aligned for a 64-bit load.
    MisalignedVoffset {
        /// `kimage_voffset` RVA.
        rva: usize,
    },
    /// A relative branch or ADRP target is out of range.
    BranchOutOfRange {
        /// Description of the patch site.
        what: &'static str,
    },
}

impl core::fmt::Display for RoxMapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingSymbol { name } => write!(f, "rox-map: missing symbol {name}"),
            Self::WrongHoleKind => f.write_str("rox-map: hole is not a rodata-tail cave"),
            Self::AmbiguousCreatePgd { candidates } => write!(
                f,
                "rox-map: cannot uniquely identify __create_pgd_mapping_locked (candidates: {:?})",
                candidates
                    .iter()
                    .map(|c| format!("0x{c:x}"))
                    .collect::<Vec<_>>()
            ),
            Self::MissingMapKernelCall => {
                f.write_str("rox-map: map_kernel has no unique map_kernel_segment call for rodata")
            }
            Self::MissingMarkRodataAdrp => {
                f.write_str("rox-map: mark_rodata_ro has no unique ADRP __init_begin")
            }
            Self::MissingInitTextSlot => {
                f.write_str("rox-map: no zero tail slot >= 128 B in .init.text")
            }
            Self::MisalignedVoffset { rva } => {
                write!(f, "rox-map: kimage_voffset 0x{rva:x} is not 8-byte aligned")
            }
            Self::BranchOutOfRange { what } => {
                write!(f, "rox-map: {what} target is out of range")
            }
        }
    }
}

impl std::error::Error for RoxMapError {}

fn read_u32(payload: &[u8], at: usize) -> Option<u32> {
    let s = payload.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_adrp(pc: usize, insn: u32) -> usize {
    let immlo = ((insn >> 29) & 3) as i64;
    let immhi = ((insn >> 5) & 0x7ffff) as i64;
    let mut imm = (immhi << 2) | immlo;
    if imm & (1 << 20) != 0 {
        imm -= 1 << 21;
    }
    ((pc as i64 & !0xfff) + (imm << 12)) as usize
}

fn encode_adrp(pc: usize, target: usize, rd: u32) -> Option<u32> {
    let diff = target as i64 - (pc as i64 & !0xfff);
    if diff & 0xfff != 0 {
        return None;
    }
    let pages = diff >> 12;
    if !(-(1 << 20)..(1 << 20)).contains(&pages) {
        return None;
    }
    let immlo = ((pages & 3) as u32) << 29;
    let immhi = (((pages >> 2) & 0x7ffff) as u32) << 5;
    Some(0x9000_0000 | immlo | immhi | (rd & 0x1f))
}

fn decode_adr(pc: usize, insn: u32) -> usize {
    let immlo = ((insn >> 29) & 3) as i64;
    let immhi = ((insn >> 5) & 0x7ffff) as i64;
    let mut imm = (immhi << 2) | immlo;
    if imm & (1 << 20) != 0 {
        imm -= 1 << 21;
    }
    (pc as i64 + imm) as usize
}

fn is_adrp(insn: u32) -> bool {
    (insn & 0x9f00_0000) == 0x9000_0000
}

fn is_adr(insn: u32) -> bool {
    (insn & 0x9f00_0000) == 0x1000_0000
}

fn is_add_imm64(insn: u32) -> bool {
    (insn & 0xff80_0000) == 0x9100_0000
}

fn is_mov_x(insn: u32) -> bool {
    (insn & 0xffc0_03e0) == 0xaa00_03e0
}

fn decode_bl_target(pc: usize, insn: u32) -> Option<usize> {
    if (insn & 0xfc00_0000) != 0x9400_0000 {
        return None;
    }
    let mut imm = (insn & 0x03ff_ffff) as i64;
    if imm & (1 << 25) != 0 {
        imm -= 1 << 26;
    }
    Some((pc as i64 + (imm << 2)) as usize)
}

fn encode_bl(pc: usize, target: usize) -> Option<u32> {
    let diff = target as i64 - pc as i64;
    if diff & 3 != 0 {
        return None;
    }
    let off = diff >> 2;
    if !(-(1 << 25)..(1 << 25)).contains(&off) {
        return None;
    }
    Some(0x9400_0000 | ((off as u32) & 0x03ff_ffff))
}

fn add_imm_value(insn: u32) -> Option<u32> {
    if !is_add_imm64(insn) {
        return None;
    }
    let imm = (insn >> 10) & 0xfff;
    let sh = (insn >> 22) & 1;
    Some(imm << (sh * 12))
}

fn rd_of(insn: u32) -> usize {
    (insn & 0x1f) as usize
}

fn rn_of(insn: u32) -> usize {
    ((insn >> 5) & 0x1f) as usize
}

fn rm_of(insn: u32) -> usize {
    ((insn >> 16) & 0x1f) as usize
}

/// Find `__create_pgd_mapping_locked` by matching the `BL` in `update_mapping_prot`
/// preceded by `mov x5, xzr` against `BL` targets called from `map_kernel_segment`.
fn find_create_pgd_locked(
    payload: &[u8],
    ks: &Kallsyms,
    update_prot: usize,
    map_kernel_segment: usize,
) -> Result<usize, RoxMapError> {
    let next = |addr: usize| ks.next_code_symbol(addr);
    let scan_bls = |start: usize| -> Vec<usize> {
        let end = fn_end(payload, &next, start).min(payload.len());
        let mut out = Vec::new();
        let mut pc = start;
        while pc + 4 <= end {
            if let Some(insn) = read_u32(payload, pc) {
                if let Some(tgt) = decode_bl_target(pc, insn) {
                    out.push(tgt);
                }
            }
            pc += 4;
        }
        out
    };
    let mks = scan_bls(map_kernel_segment);

    // Collect BL targets in update_mapping_prot preceded within 8 insns by `mov x5, xzr` (0xaa1f03e5).
    let upd_end = fn_end(payload, &next, update_prot).min(payload.len());
    let mut preferred = Vec::new();
    let mut pc = update_prot;
    while pc + 4 <= upd_end {
        if let Some(insn) = read_u32(payload, pc) {
            if let Some(tgt) = decode_bl_target(pc, insn) {
                let window_start = pc.saturating_sub(8 * 4).max(update_prot);
                let mut has_x5_zero = false;
                let mut p = window_start;
                while p < pc {
                    if read_u32(payload, p) == Some(0xaa1f_03e5) {
                        has_x5_zero = true;
                        break;
                    }
                    p += 4;
                }
                if has_x5_zero && mks.contains(&tgt) {
                    preferred.push(tgt);
                }
            }
        }
        pc += 4;
    }
    preferred.sort_unstable();
    preferred.dedup();
    if preferred.len() == 1 {
        return Ok(preferred[0]);
    }

    // Fallback: intersect BL targets, excluding common mutex/printk helpers by symbol name.
    let excluded_names = [
        "mutex_lock",
        "mutex_unlock",
        "_raw_spin_lock",
        "_raw_spin_unlock",
        "_printk",
        "printk",
        "__stack_chk_fail",
    ];
    let excluded: Vec<usize> = excluded_names
        .iter()
        .filter_map(|n| ks.value_of(n).map(|v| v as usize))
        .collect();
    let upd = scan_bls(update_prot);
    let mut common: Vec<usize> = upd
        .into_iter()
        .filter(|t| mks.contains(t) && !excluded.contains(t))
        .collect();
    common.sort_unstable();
    common.dedup();
    if common.len() == 1 {
        Ok(common[0])
    } else {
        Err(RoxMapError::AmbiguousCreatePgd {
            candidates: if common.is_empty() { preferred } else { common },
        })
    }
}

/// Locate the unique `BL map_kernel_segment` inside `map_kernel` whose arguments are
/// `x1 = __start_rodata` and `x2 = __init_begin`.
fn find_map_kernel_rodata_call(
    payload: &[u8],
    ks: &Kallsyms,
    map_kernel: usize,
    map_kernel_segment: usize,
    rodata: usize,
    init_begin: usize,
) -> Result<usize, RoxMapError> {
    let next = |addr: usize| ks.next_code_symbol(addr);
    let end = fn_end(payload, &next, map_kernel).min(payload.len());
    let mut regs: [Option<usize>; 31] = [None; 31];
    let mut hits = Vec::new();
    let mut pc = map_kernel;
    while pc + 4 <= end {
        let Some(insn) = read_u32(payload, pc) else {
            break;
        };
        let rd = rd_of(insn);
        if is_adrp(insn) && rd < 31 {
            regs[rd] = Some(decode_adrp(pc, insn));
        } else if is_adr(insn) && rd < 31 {
            regs[rd] = Some(decode_adr(pc, insn));
        } else if let Some(imm) = add_imm_value(insn) {
            let rn = rn_of(insn);
            if rd < 31 && rn < 31 {
                regs[rd] = regs[rn].map(|v| v.wrapping_add(imm as usize));
            }
        } else if is_mov_x(insn) && rd < 31 {
            let rm = rm_of(insn);
            regs[rd] = if rm < 31 { regs[rm] } else { None };
        } else if let Some(tgt) = decode_bl_target(pc, insn) {
            if tgt == map_kernel_segment && regs[1] == Some(rodata) && regs[2] == Some(init_begin) {
                hits.push(pc);
            }
            // AAPCS64: BL clobbers caller-saved x0..x18; callee-saved x19..x28 survive.
            for r in regs.iter_mut().take(19) {
                *r = None;
            }
        }
        pc += 4;
    }
    if hits.len() == 1 {
        Ok(hits[0])
    } else {
        Err(RoxMapError::MissingMapKernelCall)
    }
}

/// Locate the unique `ADRP xR, __init_begin` inside `mark_rodata_ro`, verifying that
/// `mark_rodata_ro` calls `update_mapping_prot`.
fn find_mark_rodata_adrp(
    payload: &[u8],
    ks: &Kallsyms,
    mark_rodata_ro: usize,
    init_begin: usize,
    update_mapping_prot: usize,
) -> Result<(usize, u32), RoxMapError> {
    let next = |addr: usize| ks.next_code_symbol(addr);
    let end = fn_end(payload, &next, mark_rodata_ro).min(payload.len());
    let mut hits = Vec::new();
    let mut calls_update_prot = false;
    let mut pc = mark_rodata_ro;
    while pc + 4 <= end {
        let Some(insn) = read_u32(payload, pc) else {
            break;
        };
        if is_adrp(insn) && decode_adrp(pc, insn) == init_begin {
            hits.push((pc, rd_of(insn) as u32));
        }
        if decode_bl_target(pc, insn) == Some(update_mapping_prot) {
            calls_update_prot = true;
        }
        pc += 4;
    }
    if hits.len() == 1 && calls_update_prot {
        Ok(hits[0])
    } else {
        Err(RoxMapError::MissingMarkRodataAdrp)
    }
}

/// Find a zero tail slot of `>= MIN_INITTEXT_TAIL` bytes at the end of `.init.text`.
fn find_inittext_slot(
    payload: &[u8],
    ks: &Kallsyms,
    inittext_begin: usize,
    inittext_end: usize,
) -> Result<usize, RoxMapError> {
    if inittext_end <= inittext_begin || inittext_end > payload.len() {
        return Err(RoxMapError::MissingInitTextSlot);
    }
    if inittext_end - inittext_begin < TRAMPOLINE_SIZE {
        return Err(RoxMapError::MissingInitTextSlot);
    }
    let slot = (inittext_end - TRAMPOLINE_SIZE) & !0xf;
    if slot < inittext_begin || slot + TRAMPOLINE_SIZE > inittext_end {
        return Err(RoxMapError::MissingInitTextSlot);
    }
    if !payload[slot..inittext_end].iter().all(|&b| b == 0) {
        return Err(RoxMapError::MissingInitTextSlot);
    }
    for sym in ks.symbols() {
        let v = sym.value as usize;
        if v >= slot && v < inittext_end {
            return Err(RoxMapError::MissingInitTextSlot);
        }
    }
    Ok(slot)
}

/// Emit the 27-instruction `init_rox_trampoline` at `slot`.
#[allow(clippy::too_many_arguments)]
fn encode_init_trampoline(
    slot: usize,
    map_kernel_segment: usize,
    create_pgd: usize,
    voffset_page: usize,
    voffset_off: u32,
    hole_pages: u32,
) -> Result<[u32; 27], RoxMapError> {
    let bl_mks =
        encode_bl(slot + 9 * 4, map_kernel_segment).ok_or(RoxMapError::BranchOutOfRange {
            what: "trampoline->map_kernel_segment",
        })?;
    let adrp_voff =
        encode_adrp(slot + 10 * 4, voffset_page, 8).ok_or(RoxMapError::BranchOutOfRange {
            what: "trampoline->kimage_voffset",
        })?;
    let ldr_voff = 0xf940_0108u32 | (((voffset_off & 0xfff) >> 3) << 10);
    let sub_x2 = 0xd140_0282u32 | ((hole_pages & 0xfff) << 10);
    let bl_pgd = encode_bl(slot + 21 * 4, create_pgd).ok_or(RoxMapError::BranchOutOfRange {
        what: "trampoline->__create_pgd_mapping_locked",
    })?;

    Ok([
        0xd503_233f, // paciasp
        0xa9bc_7bfd, // stp x29, x30, [sp, #-0x40]!
        0xa901_53f3, // stp x19, x20, [sp, #0x10]
        0xa902_5bf5, // stp x21, x22, [sp, #0x20]
        0x9100_03fd, // mov x29, sp
        0xaa00_03f3, // mov x19, x0
        0xaa02_03f4, // mov x20, x2
        0xaa03_03f5, // mov x21, x3
        0x3200_00a5, // orr w5, w5, #1  (NO_BLOCK_MAPPINGS -> 4 KiB PTEs)
        bl_mks,      // bl map_kernel_segment
        adrp_voff,   // adrp x8, page(kimage_voffset)
        ldr_voff,    // ldr x8, [x8, #off(kimage_voffset)]
        sub_x2,      // sub x2, x20, #(hole_pages), lsl #12
        0xcb08_0041, // sub x1, x2, x8  (phys = virt - kimage_voffset)
        0xcb02_0283, // sub x3, x20, x2  (size = __init_begin - hole_start)
        0xd2e0_0509, // movz x9, #0x28, lsl #48  (PTE_PXN | PTE_DBM)
        0x8a29_02a4, // bic x4, x21, x9  (clear PXN + DBM)
        0xb279_0084, // orr x4, x4, #0x80  (PAGE_KERNEL_ROX)
        0xaa13_03e0, // mov x0, x19
        0xaa1f_03e5, // mov x5, xzr
        0x5280_0066, // mov w6, #3
        bl_pgd,      // bl __create_pgd_mapping_locked
        0xa942_5bf5, // ldp x21, x22, [sp, #0x20]
        0xa941_53f3, // ldp x19, x20, [sp, #0x10]
        0xa8c4_7bfd, // ldp x29, x30, [sp], #0x40
        0xd503_23bf, // autiasp
        0xd65f_03c0, // ret
    ])
}

/// Plan the three atomic patches needed to make a `HoleKind::RodataTail` cave ROX across
/// `map_kernel()` and `mark_rodata_ro()`.
///
/// Returns `(trampoline_rva, patches)`:
/// - `init_rox_trampoline` at the tail of `.init.text` (27 instructions)
/// - `map_kernel` call site `BL map_kernel_segment` -> `BL init_rox_trampoline`
/// - `mark_rodata_ro` `ADRP __init_begin` -> `ADRP hole.start`
pub fn plan_rodata_rox_patches(
    payload: &[u8],
    ks: &Kallsyms,
    hole: &Hole,
) -> Result<(usize, Vec<ExtraHookPatch>), RoxMapError> {
    if hole.kind != HoleKind::RodataTail {
        return Err(RoxMapError::WrongHoleKind);
    }
    let get = |name: &'static str| -> Result<usize, RoxMapError> {
        ks.value_of(name)
            .map(|v| v as usize)
            .ok_or(RoxMapError::MissingSymbol { name })
    };
    let map_kernel = get("map_kernel")?;
    let map_kernel_segment = get("map_kernel_segment")?;
    let mark_rodata_ro = get("mark_rodata_ro")?;
    let update_mapping_prot = get("update_mapping_prot")?;
    let voffset = get("kimage_voffset")?;
    let rodata = get("__start_rodata")?;
    let init_begin = ks
        .value_of("__init_begin")
        .or_else(|| ks.value_of("__inittext_begin"))
        .map(|v| v as usize)
        .ok_or(RoxMapError::MissingSymbol {
            name: "__init_begin",
        })?;
    let inittext_begin = get("__inittext_begin")?;
    let inittext_end = get("__inittext_end")?;
    if voffset % 8 != 0 {
        return Err(RoxMapError::MisalignedVoffset { rva: voffset });
    }
    if hole.end != init_begin || !hole.len().is_multiple_of(PAGE) {
        return Err(RoxMapError::WrongHoleKind);
    }

    let create_pgd = find_create_pgd_locked(payload, ks, update_mapping_prot, map_kernel_segment)?;
    let call_site = find_map_kernel_rodata_call(
        payload,
        ks,
        map_kernel,
        map_kernel_segment,
        rodata,
        init_begin,
    )?;
    let (adrp_site, adrp_rd) =
        find_mark_rodata_adrp(payload, ks, mark_rodata_ro, init_begin, update_mapping_prot)?;
    let slot = find_inittext_slot(payload, ks, inittext_begin, inittext_end)?;

    let voffset_off = (voffset & 0xfff) as u32;
    let hole_pages = (hole.len() / PAGE) as u32;
    if hole_pages == 0 || hole_pages > 0xfff {
        return Err(RoxMapError::WrongHoleKind);
    }
    let insns = encode_init_trampoline(
        slot,
        map_kernel_segment,
        create_pgd,
        voffset & !0xfff,
        voffset_off,
        hole_pages,
    )?;

    let call_bl = encode_bl(call_site, slot).ok_or(RoxMapError::BranchOutOfRange {
        what: "map_kernel->init_rox_trampoline",
    })?;
    let mark_adrp =
        encode_adrp(adrp_site, hole.start, adrp_rd).ok_or(RoxMapError::BranchOutOfRange {
            what: "mark_rodata_ro->hole",
        })?;

    let patches = vec![
        ExtraHookPatch {
            name: "init_rox_trampoline".to_string(),
            at: slot,
            expect: vec![0u32; insns.len()],
            patch: insns.to_vec(),
        },
        ExtraHookPatch {
            name: "map_kernel(rodata_rox)".to_string(),
            at: call_site,
            expect: vec![read_u32(payload, call_site).unwrap_or(0)],
            patch: vec![call_bl],
        },
        ExtraHookPatch {
            name: "mark_rodata_ro(range)".to_string(),
            at: adrp_site,
            expect: vec![read_u32(payload, adrp_site).unwrap_or(0)],
            patch: vec![mark_adrp],
        },
    ];
    Ok((slot, patches))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adrp_roundtrip_preserves_target() {
        let pc = 0x3ad34;
        let target = 0x1ce0000;
        let insn = encode_adrp(pc, target, 8).expect("in range");
        assert_eq!(decode_adrp(pc, insn), target);
        assert_eq!(rd_of(insn), 8);
    }

    #[test]
    fn bl_roundtrip() {
        let pc = 0x1ceb8ac;
        let target = 0x1ce0000;
        let bl = encode_bl(pc, target).unwrap();
        assert_eq!(decode_bl_target(pc, bl), Some(target));
    }

    #[test]
    fn plans_end_to_end_rodata_rox_patches() {
        // Synthetic layout with map_kernel_segment, update_mapping_prot, map_kernel,
        // mark_rodata_ro, kimage_voffset, and .init.text trailing zero tail.
        let mut buf = vec![0u8; 0x40000];
        let put = |buf: &mut [u8], at: usize, insn: u32| {
            buf[at..at + 4].copy_from_slice(&insn.to_le_bytes());
        };
        let mks = 0x10000usize;
        let upd = 0x10100usize;
        let cpg = 0x10200usize;
        let mk = 0x10300usize;
        let mrr = 0x10500usize;
        let voff = 0x11000usize;
        let hole_start = 0x20000usize;
        let init_begin = 0x24000usize;
        let inittext_begin = 0x24000usize;
        let inittext_end = 0x25000usize;

        // update_mapping_prot: mov x5, xzr; bl cpg
        put(&mut buf, upd, 0xaa1f_03e5);
        put(&mut buf, upd + 4, encode_bl(upd + 4, cpg).unwrap());
        // map_kernel_segment: bl cpg
        put(&mut buf, mks + 0x10, encode_bl(mks + 0x10, cpg).unwrap());
        // map_kernel: adrp x1, rodata; add x1,x1,#0; adr x2, init_begin; bl mks
        put(&mut buf, mk, encode_adrp(mk, 0x20000, 1).unwrap());
        put(&mut buf, mk + 4, 0x9100_0021);
        put(
            &mut buf,
            mk + 8,
            0x1000_0002
                | (((((init_begin as i64 - (mk + 8) as i64) as u32 >> 2) & 0x7ffff) << 5)
                    & 0x003f_ffe0),
        );
        put(&mut buf, mk + 12, encode_bl(mk + 12, mks).unwrap());
        // mark_rodata_ro: adrp x8, init_begin; bl upd
        put(&mut buf, mrr, encode_adrp(mrr, init_begin, 8).unwrap());
        put(&mut buf, mrr + 4, encode_bl(mrr + 4, upd).unwrap());

        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x10000),
            ("__start_rodata", 0x20000),
            ("__init_begin", init_begin as u64),
            ("__inittext_begin", inittext_begin as u64),
            ("__inittext_end", inittext_end as u64),
            ("map_kernel_segment", mks as u64),
            ("update_mapping_prot", upd as u64),
            ("map_kernel", mk as u64),
            ("mark_rodata_ro", mrr as u64),
            ("kimage_voffset", voff as u64),
        ]);
        let hole = Hole {
            start: hole_start,
            end: init_begin,
            bound_symbol: "__init_begin",
            kind: HoleKind::RodataTail,
        };
        let (slot, patches) = plan_rodata_rox_patches(&buf, &ks, &hole).expect("should plan");
        assert_eq!(slot, (inittext_end - TRAMPOLINE_SIZE) & !0xf);
        assert_eq!(patches.len(), 3);
        assert_eq!(patches[0].at, slot);
        assert_eq!(patches[1].at, mk + 12);
        assert_eq!(patches[2].at, mrr);
        assert_eq!(decode_bl_target(mk + 12, patches[1].patch[0]), Some(slot));
        assert_eq!(decode_adrp(mrr, patches[2].patch[0]), hole_start);
    }

    #[test]
    fn trampoline_instructions_decode_as_expected() {
        let insns =
            encode_init_trampoline(0x209ff00, 0x1cebd2c, 0x3a330, 0x1664000, 0xa38, 10).unwrap();
        assert_eq!(insns[0], 0xd503_233f);
        assert_eq!(insns[8], 0x3200_00a5);
        assert_eq!(
            decode_bl_target(0x209ff00 + 9 * 4, insns[9]),
            Some(0x1cebd2c)
        );
        assert_eq!(decode_adrp(0x209ff00 + 10 * 4, insns[10]), 0x1664000);
        assert_eq!(
            insns[11],
            0xf940_0108 | (((0xa38u32 >> 3) << 10) & 0x003f_fc00)
        );
        assert_eq!(insns[12], 0xd140_0282 | (10 << 10));
        assert_eq!(insns[26], 0xd65f_03c0);
        assert_eq!(
            decode_bl_target(0x209ff00 + 21 * 4, insns[21]),
            Some(0x3a330)
        );
    }
}
