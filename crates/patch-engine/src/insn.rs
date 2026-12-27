// SPDX-License-Identifier: GPL-2.0-only
//! **Instruction-level** derivation of kernel struct field offsets.
//!
//! The target `boot.img` ships with neither BTF nor DWARF (see `docs/SPEC.md` §10.8),
//! so member offsets of `task_struct` / `cred` / `file` / `file_operations` must be
//! recovered directly from disassembly.
//!
//! # Provenance chain model
//!
//! Each register tracks a [`Provenance`] describing where the object it points to came from:
//!
//! * **Root**: [`Root::Task`] (`mrs xN, SP_EL0`, current task) or [`Root::Arg`] (entry
//!   arguments `x0`–`x7`, caller-supplied object pointers).
//! * **Chain**: sequence of `ldr` offsets traversed from the root to the current register.
//!
//! Every memory access can thus be described as "(root, hop count, offset)". Slot matching
//! reduces to selecting `(root, depth, width, read/write)` instead of guessing fixed bases.
//! Actual rule shapes in `rules()` (depth counted from root; `chain.len() == 0` means
//! reading the root directly):
//!
//! | Slot | Shape | Adjudication |
//! | --- | --- | --- |
//! | `TaskCred` | `Task`, 0 hops, 64-bit load | 4 anchors agree |
//! | `TaskRealCred` | `Task`, 0 hops, 64-bit load | `OffsetFrom{TaskCred, 8}` |
//! | `TaskStartTime` | `StoreAfterCall("ktime_get")` | — |
//! | `TaskComm` | `AddImm(Arg(2))` | `StaticBytes{init_task, "swapper"}` |
//! | `CredUid` | `Task`, 1 hop, 32-bit load | directional `geteuid == uid + 0x10` check |
//! | `CredCapEff` | `Arg(0)`, 0 hops, 64-bit load | `StaticU64{init_cred, CAP_FULL_SET}` |
//! | `CredSecurity` | `Arg(0)`, 0 hops, 64-bit load | `init_cred+off == 0` |
//! | `FileFop` | `ChainHead{FopUnlockedIoctl}` | 2 anchors agree |
//! | `FilePriv` | `Arg(0)`, 0 hops, 64-bit store | — |
//! | `FopUnlockedIoctl` | `Arg(0)`, 1 hop, 64-bit load + kCFI | — |
//! | `FopRelease` | `Arg(0)`, 1 hop, 64-bit load + kCFI | `ExcludeW0MinusOne` |
//!
//! # Verification requirements
//!
//! * **Ambiguity fails**: multiple candidate offsets within one anchor are never resolved by
//!   voting; [`Adjudicate`] is attempted first, and failure to isolate a unique answer errors.
//! * **Cross-validation**: a slot must agree across `min_sources` independent functions.
//! * **Natural alignment** and **reasonable range** (`<= 0x2000`).
//! * **Cross-slot invariants**: `task_struct->cred` and `real_cred` must differ by exactly 8;
//!   `geteuid` must read exactly `uid + 0x10` (**directional**, never `abs_diff`—if
//!   `__randomize_layout` reorders fields so `euid < uid`, it must be rejected).
//! * **Fail-closed static anchors**: unresolved `init_task` / `init_cred` is an error; never
//!   silently skip an independent evidence chain.
//! * **No ordering-based adjudication**: `struct cred` / `struct file` /
//!   `struct file_operations` carry `__randomize_layout`, so offset ordering is unreliable
//!   under `CONFIG_RANDSTRUCT` (hence `FopRelease` uses call semantics, not `Smallest`).
//!
//! # kCFI validates structure only, never hardcoded hashes
//!
//! Every indirect call site follows a fixed sequence (`ldur w16,[x<rt>,#-4]` ->
//! `movz`/`movk`/`movn w17` building a 32-bit constant -> `cmp w16,w17` -> `brk #0x82xx` ->
//! `blr x<rt>`). Type hashes depend on Clang version and function prototype and **change
//! across kernels**, so we only verify the **instruction sequence structure** and require
//! hashes extracted from multiple call sites of the same slot to agree. The 4 measured
//! hashes in `notes/OFFSETS.md` serve only as regression baselines.

use std::collections::BTreeMap;

use shared_abi::offsets::{OffsetSlot, OFFSET_SLOT_COUNT};

/// **Maximum** scan window (bytes) for an anchor function body.
///
/// The actual upper bound is truncated by the next code symbol in `kallsyms` (see [`fn_end`]);
/// this constant is a safety cap against unbounded scans on malformed symbol tables.
/// `0x4000` (16 KiB) leaves ample headroom for large functions like `copy_process` (~0xc00).
const MAX_WINDOW: usize = 0x4000;

/// Upper bound of reasonable struct field offsets.
const MAX_REASONABLE_OFFSET: u16 = 0x2000;

/// `ldr xT,[xN,#imm]`: `(insn & 0xFFC0_0000) == 0xF940_0000`, `imm = imm12 * 8`.
const LDR_X_MASK: u32 = 0xFFC0_0000;
const LDR_X_OP: u32 = 0xF940_0000;

/// `str xT,[xN,#imm]`: `0xF900_0000`, `imm = imm12 * 8`.
const STR_X_MASK: u32 = 0xFFC0_0000;
const STR_X_OP: u32 = 0xF900_0000;

/// `ldr wT,[xN,#imm]`: `0xB940_0000`, `imm = imm12 * 4`.
const LDR_W_MASK: u32 = 0xFFC0_0000;
const LDR_W_OP: u32 = 0xB940_0000;

/// `ldrsw xT,[xN,#imm]`: `0xB980_0000`, `imm = imm12 * 4`.
const LDRSW_MASK: u32 = 0xFFC0_0000;
const LDRSW_OP: u32 = 0xB980_0000;

/// `mrs xA, SP_EL0`: `(insn & 0xFFFF_FFE0) == 0xD538_4100`.
const MRS_SP_EL0_MASK: u32 = 0xFFFF_FFE0;
const MRS_SP_EL0_OP: u32 = 0xD538_4100;

/// `orr xD, xzr, xM` (`mov xD, xM`): `(insn & 0xFFC0_03E0) == 0xAA00_03E0`.
const MOV_MASK: u32 = 0xFFC0_03E0;
const MOV_OP: u32 = 0xAA00_03E0;

/// `add xD, xN, #imm{, lsl #12}`: `(insn & 0xFF80_0000) == 0x9100_0000`.
///
/// Mask **must leave bit 22 (`sh`) open**: real kernels emit `add xD, xN, #imm, lsl #12`,
/// and locking `sh == 0` would miss them and turn the shift branch into dead code.
const ADD_IMM_MASK: u32 = 0xFF80_0000;
const ADD_IMM_OP: u32 = 0x9100_0000;

/// `add xD, xN, xM{, lsl #s}` shifted register: `(insn & 0xFF20_0000) == 0x8B00_0000`.
const ADD_REG_SHIFTED_MASK: u32 = 0xFF20_0000;
const ADD_REG_SHIFTED_OP: u32 = 0x8B00_0000;

/// `add xD, xN, wM{, uxtw/sxtw #s}` extended register: `(insn & 0xFFE0_0000) == 0x8B20_0000`.
const ADD_REG_EXT_MASK: u32 = 0xFFE0_0000;
const ADD_REG_EXT_OP: u32 = 0x8B20_0000;

/// `ldar xT, [xN]` (acquire 64-bit load, no offset): `(insn & 0xFFFF_FC00) == 0xC8DF_FC00`.
const LDAR_X_MASK: u32 = 0xFFFF_FC00;
const LDAR_X_OP: u32 = 0xC8DF_FC00;

/// `ldapr xT, [xN]` (ARMv8.3 RCpc acquire 64-bit load): `(insn & 0xFFFF_FC00) == 0xF8BF_C000`.
const LDAPR_X_MASK: u32 = 0xFFFF_FC00;
const LDAPR_X_OP: u32 = 0xF8BF_C000;

/// `ret` instruction (`ret` / `ret x30`).
const RET_X30: u32 = 0xD65F_03C0;

/// `bl #imm26`: `(insn & 0xFC00_0000) == 0x9400_0000`.
const BL_MASK: u32 = 0xFC00_0000;
const BL_OP: u32 = 0x9400_0000;

/// `ldur w16,[xR,#-4]` (kCFI type hash load): `(insn & 0xFFFF_FC1F) == 0xB85F_C010`.
///
/// Mask fixes `Rt == w16` and `simm9 == -4`; the caller checks `Rn` separately (must match
/// the register holding the target function pointer) to prevent false matches on nearby `ldur`.
const KCFI_LDUR_MASK: u32 = 0xFFFF_FC1F;
const KCFI_LDUR_OP: u32 = 0xB85F_C010;

/// Mask and opcodes for `movz` / `movk` / `movn` writing `w17`.
///
/// Clang chooses `movz` (zero low half), `movk` (keep existing bits), or `movn` (bitwise NOT)
/// based on the hash bit pattern; matching only `movk` falsely fails with `NoKcfiSequence`.
///
/// Mask `0xFFC0_001F` fixes opcode and `Rd == w17` while **leaving `hw` (bits 22:21) open**—
/// `0xFFE0_001F` would lock the low bit of `hw`, missing `movk w17,#imm,lsl #16` (`72bc0291`).
const MOV_WIDE_MASK: u32 = 0xFFC0_001F;
const MOVZ_W17_OP: u32 = 0x5280_0011;
const MOVK_W17_OP: u32 = 0x7280_0011;
const MOVN_W17_OP: u32 = 0x1280_0011;

/// `cmp w16, w17`.
const CMP_W16_W17: u32 = 0x6B11_021F;

/// `brk #0x8000..#0x83ff` (full ARM64 kCFI range, Clang 16–20+).
const BRK_MASK: u32 = 0xFFFF_801F;
const BRK_OP: u32 = 0xD430_0000;

/// `blr xR`.
const BLR_MASK: u32 = 0xFFFF_FC1F;
const BLR_OP: u32 = 0xD63F_0000;

/// Reason why offset derivation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsnError {
    /// Anchor function address is outside payload bounds.
    AnchorOutOfRange {
        /// Anchor symbol name.
        name: String,
        /// Anchor address.
        addr: u64,
    },
    /// No anchor matched for a slot.
    NoEvidence {
        /// Slot name.
        slot: &'static str,
        /// Whether at least one anchor was scanned (distinguishes unresolved anchors from shape mismatches).
        anchor_hit: bool,
    },
    /// Multiple candidate offsets found within a single function (ambiguity fails; no voting).
    Ambiguous {
        /// Slot name.
        slot: &'static str,
        /// Anchor symbol name.
        anchor: String,
        /// All candidate offsets found in that function.
        candidates: Vec<u16>,
    },
    /// Only one function provided evidence, below the cross-validation threshold.
    SingleSource {
        /// Slot name.
        slot: &'static str,
        /// The sole evidence source.
        anchor: String,
        /// Derived offset.
        offset: u16,
    },
    /// Multiple functions produced conflicting offsets.
    Conflict {
        /// Slot name.
        slot: &'static str,
        /// Offsets reported by each anchor.
        found: Vec<(String, u16)>,
    },
    /// Offset does not satisfy natural alignment.
    Unaligned {
        /// Slot name.
        slot: &'static str,
        /// Derived offset.
        offset: u16,
        /// Required alignment.
        align: u16,
    },
    /// Offset exceeds reasonable bounds.
    OutOfRange {
        /// Slot name.
        slot: &'static str,
        /// Derived offset.
        offset: u16,
    },
    /// Cross-slot invariant failed.
    Constraint {
        /// Constraint description.
        what: String,
    },
    /// kCFI type hashes extracted from different call sites of the same slot disagree.
    KcfiHashMismatch {
        /// Slot name.
        slot: &'static str,
        /// Hashes extracted at each call site.
        found: Vec<u32>,
    },
    /// Indirect call site lacks a kCFI check sequence (present on every indirect call in this kernel).
    NoKcfiSequence {
        /// Slot name.
        slot: &'static str,
        /// Anchor symbol name.
        anchor: String,
    },
    /// Static data cross-validation failed.
    StaticMismatch {
        /// Slot name.
        slot: &'static str,
        /// Explanation.
        what: String,
    },
}

impl core::fmt::Display for InsnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AnchorOutOfRange { name, addr } => {
                write!(f, "anchor {name} address 0x{addr:x} is outside the payload")
            }
            Self::NoEvidence { slot, anchor_hit } => write!(
                f,
                "slot {slot} matched no anchor at all (anchors: {})",
                if *anchor_hit {
                    "scanned but the shape did not match"
                } else {
                    "none resolved"
                }
            ),
            Self::Ambiguous {
                slot,
                anchor,
                candidates,
            } => write!(
                f,
                "slot {slot} has several candidate offsets inside {anchor} {candidates:x?} (ambiguity is failure)"
            ),
            Self::SingleSource {
                slot,
                anchor,
                offset,
            } => write!(
                f,
                "slot {slot} has only one source {anchor} (0x{offset:x}), which does not satisfy cross-verification"
            ),
            Self::Conflict { slot, found } => write!(
                f,
                "slot {slot} anchors contradict each other:{}",
                found
                    .iter()
                    .map(|(a, o)| format!("{a}=0x{o:x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Unaligned {
                slot,
                offset,
                align,
            } => write!(f, "slot {slot} offset 0x{offset:x} is not {align}-byte aligned"),
            Self::OutOfRange { slot, offset } => {
                write!(f, "slot {slot} offset 0x{offset:x} is out of the plausible range")
            }
            Self::Constraint { what } => write!(f, "a hard constraint between slots does not hold: {what}"),
            Self::KcfiHashMismatch { slot, found } => {
                write!(f, "slot {slot} has an inconsistent kCFI type hash: {found:x?}")
            }
            Self::NoKcfiSequence { slot, anchor } => {
                write!(f, "slot {slot}: the indirect call site in {anchor} lacks the kCFI check sequence")
            }
            Self::StaticMismatch { slot, what } => {
                write!(f, "slot {slot} failed static-data cross-verification: {what}")
            }
        }
    }
}

impl std::error::Error for InsnError {}

/// Provenance root of an object held in a register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Root {
    /// `mrs xN, SP_EL0` — current `task_struct`.
    Task,
    /// Entry argument registers `x0`–`x7` (caller-supplied object pointers).
    Arg(u8),
}

/// Provenance of a register: root plus the chain of `ldr` offsets traversed so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    /// Origin root.
    pub root: Root,
    /// Sequence of offsets from root to the current object; length equals hop count.
    pub chain: Vec<u16>,
}

/// Memory access width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    /// 64-bit.
    X,
    /// 32-bit.
    W,
}

/// A single observed memory access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// Origin root.
    pub root: Root,
    /// Offset chain from root to the accessed object (excluding this access's offset).
    pub chain: Vec<u16>,
    /// Offset of this access.
    pub offset: u16,
    /// Access width.
    pub width: Width,
    /// Whether this access is a store.
    pub is_store: bool,
    /// Instruction address (payload offset).
    pub at: usize,
    /// Target register (`Rt` of `ldr` / `str`).
    pub rt: u8,
}

fn rd_u32(payload: &[u8], off: usize) -> Option<u32> {
    let b = payload.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decode `(Rn, Rt, imm)` from an unsigned-immediate `ldr`/`str`.
fn decode_mem(insn: u32, scale: u32) -> (u8, u8, u16) {
    let rn = ((insn >> 5) & 0x1F) as u8;
    let rt = (insn & 0x1F) as u8;
    let imm = (((insn >> 10) & 0xFFF) * scale) as u16;
    (rn, rt, imm)
}

/// Decode the target address (payload offset) of a `bl` instruction.
fn decode_bl(insn: u32, at: usize) -> Option<usize> {
    if insn & BL_MASK != BL_OP {
        return None;
    }
    let mut imm = (insn & 0x03FF_FFFF) as i64;
    if imm & 0x0200_0000 != 0 {
        imm -= 0x0400_0000;
    }
    let target = at as i64 + imm * 4;
    usize::try_from(target).ok()
}

/// Return whether an instruction overwrites **only** a single destination register `Rd` (bits 4:0).
///
/// Covers common forms not explicitly modeled here that overwrite `Rd`. Missing any of them
/// leaves stale provenance in the register and generates false observations.
///
/// **Excludes** `ldp` (two destination registers) and `stp` (writes memory only, no register
/// clobber): those must be handled separately via [`ldp_targets`] / caller logic, or we would
/// miss clearing `Rt2` or wrongly clear `stp`'s source register.
///
/// Mask note: `movz`/`movn`/`movk` have `sf` at bit 31, so the mask **must leave it open**
/// (`0x7F80_0000`, not `0xFF80_0000`) to cover 64-bit `movz xD`.
fn clobbers_rd(insn: u32) -> bool {
    const FAMILIES: &[(u32, u32)] = &[
        (0x9F00_0000, 0x9000_0000), // adrp
        // movz / movn / movk: leave sf (bit 31) open to cover both wD and xD.
        (0x7F80_0000, 0x5280_0000),
        (0x7F80_0000, 0x1280_0000),
        (0x7F80_0000, 0x7280_0000),
        (0xFF80_0000, 0xD100_0000), // sub imm
        (0xFF80_0000, 0x9100_0000), // add imm
        (0xFFE0_0000, 0x8B00_0000), // add reg
        (0xFFE0_0000, 0xCB00_0000), // sub reg
        (0x7F80_0000, 0x5300_0000), // ubfm
        (0x7F80_0000, 0x1300_0000), // sbfm
        (0x7F80_0000, 0x3300_0000), // bfm
        (0xFFE0_0000, 0xAA00_0000), // orr reg
        (0xFFE0_0000, 0x8A00_0000), // and reg
        (0xFFE0_0000, 0xCA00_0000), // eor reg
        (0x7FE0_0000, 0x1A80_0000), // csel family
        (0xFFE0_0000, 0x9B00_0000), // madd/msub
    ];
    FAMILIES.iter().any(|&(mask, op)| insn & mask == op)
}

/// Detect `ldp` (load pair) and return `(Rt, Rt2)`.
///
/// `ldp` overwrites **two** registers at once; the single-`Rd` `clobbers_rd` model would miss `Rt2`.
///
/// Uses a skeleton mask (`0x3E00_0000` / `0x2800_0000`, fixing `[29:27] == 101` and `[26] == 0`
/// while leaving `opc` bits 31:30 and addressing mode bits 25:23 open to cover all 6 32/64-bit
/// `ldp` variants) plus a separate check for `L` (bit 22 == 1) to exclude `stp` (`L == 0`).
fn ldp_targets(insn: u32) -> Option<(u8, u8)> {
    const SKELETON_MASK: u32 = 0x3E00_0000;
    const SKELETON_OP: u32 = 0x2800_0000;
    const L_BIT: u32 = 1 << 22;
    if insn & SKELETON_MASK != SKELETON_OP || insn & L_BIT == 0 {
        return None;
    }
    let rt = (insn & 0x1F) as u8;
    let rt2 = ((insn >> 10) & 0x1F) as u8;
    Some((rt, rt2))
}

/// Perform linear provenance tracking over `[start, end)` to collect all memory accesses.
///
/// `x0`–`x7` start as [`Root::Arg`] at entry; `mrs xN, SP_EL0` yields [`Root::Task`].
///
/// Propagation and invalidation rules (**every instruction writing a destination register
/// must clear or update its provenance**, otherwise stale provenance creates false hits):
///
/// * `mrs` -> `Task` with empty chain;
/// * `mov xD, xM` -> copy provenance; `xM == xzr` clears it;
/// * `add xD, xN, #imm{, lsl #12}` -> propagate provenance without appending offset (address-of, not deref);
/// * `ldr xT,[xN,#imm]` -> record access, set `xT` provenance = `xN` provenance + `imm`;
/// * `ldr wT,[xN,#imm]` -> record access only, **and clear `xT`** (32-bit value is not a pointer);
/// * `str xT,[xN,#imm]` -> record access only;
/// * `bl` -> clear `x0`–`x17` (caller-saved registers overwritten by the call);
/// * any other `Rd`-writing instruction -> clear `Rd`.
fn trace(payload: &[u8], start: usize, end: usize) -> Vec<Access> {
    let mut out = Vec::new();
    let mut prov: [Option<Provenance>; 32] = std::array::from_fn(|i| {
        (i < 8).then(|| Provenance {
            root: Root::Arg(i as u8),
            chain: Vec::new(),
        })
    });
    // Snapshot of callee-saved registers x19..x28 (index 0..10) holding tracked provenance.
    // Clang PGO/outlining (e.g. 6.6.77 seq_open / __fput) places an early-return epilogue
    // (`ldp x20, x19, [sp, #...]; ret`) before the happy path; restoring the snapshot at
    // `ret` prevents those epilogue `ldp`s from erasing provenance for the subsequent body.
    let mut saved_callee: [Option<Provenance>; 10] = std::array::from_fn(|_| None);
    // Track `add xD, xN, #imm` so a following `ldar xT, [xD]` (e.g. `get_task_cred` on 5.10/5.15)
    // records the field access at `imm` instead of only propagating base provenance.
    let mut pending_add_imm: [Option<(Provenance, u16)>; 32] = std::array::from_fn(|_| None);
    let end = end.min(payload.len());
    let mut p = start;
    while p + 4 <= end {
        let Some(insn) = rd_u32(payload, p) else {
            break;
        };
        if insn == RET_X30 {
            for (i, slot) in prov.iter_mut().enumerate().skip(19).take(10) {
                if let Some(saved) = saved_callee[i - 19].clone() {
                    *slot = Some(saved);
                }
            }
            for slot in pending_add_imm.iter_mut() {
                *slot = None;
            }
        } else if insn & MRS_SP_EL0_MASK == MRS_SP_EL0_OP {
            prov[(insn & 0x1F) as usize] = Some(Provenance {
                root: Root::Task,
                chain: Vec::new(),
            });
            pending_add_imm[(insn & 0x1F) as usize] = None;
        } else if insn & BL_MASK == BL_OP {
            // Calls clobber all caller-saved registers (x0–x17); clear them to avoid stale provenance.
            for slot in prov.iter_mut().take(18) {
                *slot = None;
            }
            for slot in pending_add_imm.iter_mut().take(18) {
                *slot = None;
            }
        } else if insn & MOV_MASK == MOV_OP {
            let rm = ((insn >> 16) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            // `mov xD, xzr` (rm == 31) clears provenance.
            prov[rd] = if rm == 31 { None } else { prov[rm].clone() };
            pending_add_imm[rd] = if rm == 31 {
                None
            } else {
                pending_add_imm[rm].clone()
            };
            if (19..29).contains(&rd) && prov[rd].is_some() {
                saved_callee[rd - 19] = prov[rd].clone();
            }
        } else if insn & ADD_IMM_MASK == ADD_IMM_OP {
            // `add xD, xN, #imm` takes an address rather than dereferencing: it still points
            // into the same object, so propagate `xN`'s provenance without appending an offset.
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            let imm12 = ((insn >> 10) & 0xFFF) as u16;
            let sh = (insn >> 22) & 1;
            prov[rd] = prov[rn].clone();
            pending_add_imm[rd] = if sh == 0 && imm12 != 0 {
                prov[rn].clone().map(|base| (base, imm12))
            } else {
                None
            };
            if (19..29).contains(&rd) && prov[rd].is_some() {
                saved_callee[rd - 19] = prov[rd].clone();
            }
        } else if (insn & ADD_REG_SHIFTED_MASK == ADD_REG_SHIFTED_OP)
            || (insn & ADD_REG_EXT_MASK == ADD_REG_EXT_OP)
        {
            // `add xD, xN, xM{, lsl/sxtw/uxtw}` (e.g. `cap_capable` indexing `cap[]`):
            // propagate base provenance without appending an offset.
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            prov[rd] = prov[rn].clone();
            pending_add_imm[rd] = None;
            if (19..29).contains(&rd) && prov[rd].is_some() {
                saved_callee[rd - 19] = prov[rd].clone();
            }
        } else if (insn & LDAR_X_MASK == LDAR_X_OP) || (insn & LDAPR_X_MASK == LDAPR_X_OP) {
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rt = (insn & 0x1F) as u8;
            if let Some((base, imm)) = pending_add_imm[rn].clone() {
                out.push(Access {
                    root: base.root,
                    chain: base.chain.clone(),
                    offset: imm,
                    width: Width::X,
                    is_store: false,
                    at: p,
                    rt,
                });
                let mut chain = base.chain;
                chain.push(imm);
                prov[rt as usize] = Some(Provenance {
                    root: base.root,
                    chain,
                });
            } else {
                prov[rt as usize] = None;
            }
            pending_add_imm[rt as usize] = None;
        } else if insn & LDR_X_MASK == LDR_X_OP {
            let (rn, rt, imm) = decode_mem(insn, 8);
            if let Some(base) = prov[rn as usize].clone() {
                out.push(Access {
                    root: base.root,
                    chain: base.chain.clone(),
                    offset: imm,
                    width: Width::X,
                    is_store: false,
                    at: p,
                    rt,
                });
                let mut chain = base.chain;
                chain.push(imm);
                prov[rt as usize] = Some(Provenance {
                    root: base.root,
                    chain,
                });
            } else {
                // Base provenance unknown -> destination is no longer a trackable pointer.
                prov[rt as usize] = None;
            }
            pending_add_imm[rt as usize] = None;
        } else if insn & STR_X_MASK == STR_X_OP {
            let (rn, rt, imm) = decode_mem(insn, 8);
            if let Some(base) = prov[rn as usize].clone() {
                out.push(Access {
                    root: base.root,
                    chain: base.chain,
                    offset: imm,
                    width: Width::X,
                    is_store: true,
                    at: p,
                    rt,
                });
            }
        } else if insn & LDR_W_MASK == LDR_W_OP || insn & LDRSW_MASK == LDRSW_OP {
            let (rn, rt, imm) = decode_mem(insn, 4);
            if let Some(base) = prov[rn as usize].clone() {
                out.push(Access {
                    root: base.root,
                    chain: base.chain,
                    offset: imm,
                    width: Width::W,
                    is_store: false,
                    at: p,
                    rt,
                });
            }
            // 32-bit value is not a pointer: clear so subsequent `ldr x?,[xT,#imm]` won't misread it.
            prov[rt as usize] = None;
            pending_add_imm[rt as usize] = None;
        } else if let Some((rt, rt2)) = ldp_targets(insn) {
            // `ldp` overwrites **two** registers; clearing only `Rt` leaves stale provenance in `Rt2`.
            prov[rt as usize] = None;
            prov[rt2 as usize] = None;
            pending_add_imm[rt as usize] = None;
            pending_add_imm[rt2 as usize] = None;
        } else if clobbers_rd(insn) {
            let rd = (insn & 0x1F) as usize;
            prov[rd] = None;
            pending_add_imm[rd] = None;
        }
        p += 4;
    }
    out
}

/// Scan forward from `at` (a `ldr xRt, [xN, #imm]` loading an indirect call target)
/// to detect LLVM Jump-Table CFI (Linux 5.10/5.15: `-fsanitize=cfi` / `-fsanitize=kcfi` jump table).
///
/// Pattern before `blr x<rt>`:
///   `adrp x9, __cfi_jt_page`; `add x9, x9, #lo12`; `sub x9, x<rt>, x9`; `extr x9, x9, x9, #12`
///   `cmp x9, #imm`; `b.hs <slowpath>`
/// Slowpath loads 64-bit `type_id` into `x0` (`movz`/`movk`) and calls `bl __cfi_slowpath[_diag]`.
///
/// Returns `Some(type_id)` when a jump-table check sequence is found before `blr x<rt>`.
fn jt_cfi_id_after(payload: &[u8], at: usize, rt: u8, fn_end: usize) -> Option<u64> {
    let limit = at.saturating_add(0x40).min(fn_end).min(payload.len());
    let mut p = at + 4;
    let mut saw_sub_ror = false;
    let mut slowpath_target: Option<usize> = None;
    while p + 4 <= limit {
        let insn = rd_u32(payload, p)?;
        // `blr x<rt>` -> stop scanning; no jump-table CFI before this call.
        if (insn & BLR_MASK) == BLR_OP && ((insn >> 5) & 0x1F) as u8 == rt {
            break;
        }
        // `extr xD, xD, xD, #imm` (ror #imm): `(insn & 0xFFE0_0000) == 0x93C0_0000`.
        if (insn & 0xFFE0_0000) == 0x93C0_0000 {
            let rd = (insn & 0x1F) as usize;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rm = ((insn >> 16) & 0x1F) as usize;
            let imms = (insn >> 10) & 0x3F;
            if rd == rn && rn == rm && (1..=16).contains(&imms) {
                saw_sub_ror = true;
            }
        }
        // `b.hs` / `b.cs` (cond = 0b000010 = 2): `(insn & 0xFF00_001F) == 0x5400_0002`.
        if saw_sub_ror && (insn & 0xFF00_001F) == 0x5400_0002 {
            let imm = ((insn >> 5) & 0x7FFFF) as i64;
            let signed = if imm & (1 << 18) != 0 {
                imm - (1 << 19)
            } else {
                imm
            };
            let target = (p as i64 + signed * 4) as usize;
            if target >= at && target < fn_end && target < payload.len() {
                slowpath_target = Some(target);
                break;
            }
        }
        p += 4;
    }
    let target = slowpath_target?;
    // Parse the slowpath block to assemble 64-bit x0 type_id.
    let slow_end = target.saturating_add(0x40).min(fn_end).min(payload.len());
    let mut q = target;
    let mut x0: Option<u64> = None;
    while q + 4 <= slow_end {
        let w = rd_u32(payload, q)?;
        // `movz x0, #imm, lsl #shift`: `(w & 0xFF80_001F) == 0xD280_0000`
        if (w & 0xFF80_001F) == 0xD280_0000 {
            let imm = ((w >> 5) & 0xFFFF) as u64;
            let sh = ((w >> 21) & 3) * 16;
            x0 = Some(imm << sh);
        } else if (w & 0xFF80_001F) == 0xF280_0000 {
            // `movk x0, #imm, lsl #shift`
            let imm = ((w >> 5) & 0xFFFF) as u64;
            let sh = ((w >> 21) & 3) * 16;
            let base = x0.unwrap_or(0);
            x0 = Some((base & !(0xFFFFu64 << sh)) | (imm << sh));
        } else if (w & 0xFF80_001F) == 0x9280_0000 {
            // `movn x0, #imm, lsl #shift`
            let imm = ((w >> 5) & 0xFFFF) as u64;
            let sh = ((w >> 21) & 3) * 16;
            x0 = Some(!(imm << sh));
        } else if w & BL_MASK == BL_OP {
            // Reached `bl __cfi_slowpath[_diag]` with x0 = type_id.
            return x0;
        } else if w == RET_X30 {
            break;
        }
        q += 4;
    }
    None
}

/// Scan forward from `at` for a kCFI check sequence and return the extracted type hash.
///
/// Sequence structure (does **not** check a specific hash value—hashes depend on Clang
/// version and prototype): `ldur w16,[x<rt>,#-4]` -> `movz`/`movk`/`movn w17` building a
/// 32-bit constant -> `cmp w16,w17` -> `brk #0x82xx`.
///
/// `rt` must match exactly: `ldur`'s base must be the register holding the target pointer,
/// with `Rt == w16` and `simm9 == -4`, preventing false matches on unrelated `ldur`+`movk`.
///
/// Supports all three `w17` materialization forms (`movz`, `movk`, `movn`); matching only
/// `movk` falsely triggers [`InsnError::NoKcfiSequence`] across compiler versions.
fn kcfi_hash_after(payload: &[u8], at: usize, rt: u8) -> Option<u32> {
    let end = at.saturating_add(0x40).min(payload.len());
    let mut p = at;
    // Current materialized value of `w17`; `None` until initialized.
    let mut w17: Option<u32> = None;
    let mut saw_ldur = false;
    let mut saw_cmp = false;
    while p + 4 <= end {
        let insn = rd_u32(payload, p)?;
        if insn & KCFI_LDUR_MASK == KCFI_LDUR_OP {
            // Base register must be the exact register holding the function pointer.
            if ((insn >> 5) & 0x1F) as u8 != rt {
                return None;
            }
            saw_ldur = true;
        } else if insn & MOV_WIDE_MASK == MOVZ_W17_OP {
            let imm16 = (insn >> 5) & 0xFFFF;
            let shift = ((insn >> 21) & 0x3) * 16;
            w17 = Some(imm16 << shift);
        } else if insn & MOV_WIDE_MASK == MOVK_W17_OP {
            let imm16 = (insn >> 5) & 0xFFFF;
            let shift = ((insn >> 21) & 0x3) * 16;
            let base = w17.unwrap_or(0);
            w17 = Some((base & !(0xFFFFu32 << shift)) | (imm16 << shift));
        } else if insn & MOV_WIDE_MASK == MOVN_W17_OP {
            let imm16 = (insn >> 5) & 0xFFFF;
            let shift = ((insn >> 21) & 0x3) * 16;
            w17 = Some(!(imm16 << shift));
        } else if insn == CMP_W16_W17 {
            saw_cmp = true;
        } else if insn & BRK_MASK == BRK_OP {
            let hash = w17?;
            return (saw_ldur && saw_cmp).then_some(hash);
        } else if insn & BLR_MASK == BLR_OP {
            // Reached the indirect call without seeing `brk`: not a kCFI-protected call site.
            return None;
        }
        p += 4;
    }
    None
}

/// Matching shape for a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape {
    /// Memory access chain: `root` + `depth` hops + width + load/store.
    Access {
        /// Origin root.
        root: Root,
        /// Hop count (`chain.len()`).
        depth: usize,
        /// Access width.
        width: Width,
        /// Whether a store is required.
        is_store: bool,
    },
    /// Memory access chain matching either 32-bit (`Width::W`, Linux 5.10–6.1 `kernel_cap_t.cap[]`)
    /// or 64-bit (`Width::X`, Linux 6.3+ `u64 val`) load at the same root/depth.
    AccessEitherWidth {
        /// Origin root.
        root: Root,
        /// Hop count (`chain.len()`).
        depth: usize,
        /// Whether a store is required.
        is_store: bool,
    },
    /// `add xD, xN, #imm`: address-of rather than dereference (e.g., `task_struct->comm`).
    AddImm {
        /// Origin root.
        root: Root,
    },
    /// `str x0,[xR,#imm]` immediately following `bl <callee>` (timestamp store site).
    StoreAfterCall {
        /// Candidate callee symbol names (first matching callee with hits wins).
        callees: &'static [&'static str],
    },
    /// Derived from the **first offset** of another slot's 2-hop chain: `file->f_op` is the
    /// first hop of `f_op->unlocked_ioctl` / `f_op->release`.
    ///
    /// 1-hop candidates mix with adjacent fields like `f_count`/`f_flags`/`f_path.dentry`,
    /// whereas the first hop of a kCFI-filtered 2-hop chain is unique and unambiguous.
    ChainHead {
        /// Slot providing the chain (must have kCFI filtering).
        from: OffsetSlot,
    },
}

/// Cross-slot **adjudication** rules for disambiguating multiple candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adjudicate {
    /// Candidate whose offset differs from settled slot `from` by exactly `delta`.
    OffsetFrom {
        /// Reference slot.
        from: OffsetSlot,
        /// Required offset delta.
        delta: u16,
    },
    /// Candidate where `base + off` in static data equals `expect`.
    StaticU64 {
        /// Static object symbol name.
        base: &'static str,
        /// Expected u64 value.
        expect: u64,
    },
    /// Candidate where `base + off` in static data matches `expect` bytes.
    StaticBytes {
        /// Static object symbol name.
        base: &'static str,
        /// Expected byte sequence.
        expect: &'static [u8],
    },
    /// Exclude candidates whose call sets `w0 = -1` (`f_op->fasync` call semantics).
    ///
    /// In `__fput`, `release` and `fasync` share identical shapes and `struct file_operations`
    /// has `__randomize_layout`, so offset ordering is unreliable (`Smallest` fails silently
    /// under `CONFIG_RANDSTRUCT`). Reliable discriminator: `fasync(-1, file, 0)` sets
    /// `mov w0, #-1` (`movn w0,#0`) and `w2 = 0` before the call.
    ExcludeW0MinusOne,
    /// Target field is shifted left by 32 bits into the return value (`tgid << 32` in `bpf_get_current_pid_tgid`).
    ShiftedLeft32,
    /// Candidate that is the majority offset across the rule's anchors (rejects a stray false positive
    /// when all other anchors agree on a single offset).
    Majority,
    /// Candidate where `*(u64*)(base + off) == (*(u64*)(ref_base + ref_slot) - ref_target_rva) + target_rva`.
    StaticSymPtr {
        /// Static struct base symbol name (e.g. `init_task`).
        base: &'static str,
        /// Reference static struct base symbol name (e.g. `init_task`).
        ref_base: &'static str,
        /// Settled slot holding the pointer offset inside `ref_base` (e.g. `TaskCred`).
        ref_slot: OffsetSlot,
        /// Symbol pointed to by `ref_base + ref_slot` (e.g. `init_cred`).
        ref_target: &'static str,
        /// Target symbol expected at `base + off` (e.g. `init_fs`).
        target: &'static str,
    },
}

/// Anchor rule for a single slot.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Target slot.
    pub slot: OffsetSlot,
    /// Matching shape.
    pub shape: Shape,
    /// Minimum number of independent anchor functions that must agree.
    pub min_sources: usize,
    /// Whether matched sites must be followed by a kCFI check sequence.
    pub needs_kcfi: bool,
    /// Required natural alignment.
    pub align: u16,
    /// Anchor function symbol names.
    pub anchors: &'static [&'static str],
    /// Cross-slot adjudication when a single anchor yields multiple candidates.
    pub adjudicate: Option<Adjudicate>,
}

/// Anchor rule table for offset derivation.
///
/// All anchors must be resolvable via `kallsyms` (exported or not); addresses are verified
/// against the reference kernel.
///
/// Convergence strategy (Round 9 Review Q1): function-boundary truncation + structural
/// constraints + `init_task`/`init_cred` static adjudication. `TaskCred`/`TaskRealCred` use
/// "delta 8 + equal static pointers"; `FileFop` uses kCFI 2-hop chain head; `CredUid` uses
/// `geteuid - getuid == 0x10`; `CredCapEff`/`CredSecurity`/`TaskComm` use static data.
pub fn rules() -> Vec<Rule> {
    use OffsetSlot::*;
    use Shape::*;
    vec![
        Rule {
            slot: TaskCred,
            shape: Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 2,
            needs_kcfi: false,
            align: 8,
            anchors: &[
                "override_creds",
                "capable",
                "capable_wrt_inode_uidgid",
                "__arm64_sys_getuid",
                "__arm64_sys_geteuid",
                "__arm64_sys_getgid",
            ],
            adjudicate: Some(Adjudicate::Majority),
        },
        Rule {
            slot: TaskRealCred,
            shape: Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["revert_creds", "get_task_cred", "prepare_creds"],
            // Once `cred` is settled, the candidate 8 bytes away is `real_cred`.
            adjudicate: Some(Adjudicate::OffsetFrom {
                from: TaskCred,
                delta: 8,
            }),
        },
        Rule {
            slot: TaskStartTime,
            shape: StoreAfterCall {
                callees: &["ktime_get", "ktime_get_with_offset", "ktime_get_ns"],
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            // `copy_process`'s `p->start_time = ktime_get_ns()` is the sole assignment site;
            // no second independent writer exists, so single-source is expected.
            anchors: &["copy_process"],
            adjudicate: None,
        },
        Rule {
            slot: TaskComm,
            shape: AddImm { root: Root::Arg(2) },
            min_sources: 1,
            needs_kcfi: false,
            align: 1,
            // `__get_task_comm` (5.10–6.6) uses `Arg(2)`; `__set_task_comm`/`set_task_comm`
            // (6.12+) use `Arg(0)`. `init_task+off == "swapper"` eliminates unrelated offsets.
            anchors: &["__get_task_comm", "__set_task_comm", "set_task_comm"],
            adjudicate: Some(Adjudicate::StaticBytes {
                base: "init_task",
                expect: b"swapper",
            }),
        },
        Rule {
            slot: CredUid,
            shape: Access {
                root: Root::Task,
                depth: 1,
                width: Width::W,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 4,
            // Only `getuid` reads `cred->uid`; `geteuid` reads `euid` (+0x10),
            // and both cross-verify via `euid - uid == 0x10` in `derive`.
            anchors: &["__arm64_sys_getuid"],
            adjudicate: None,
        },
        Rule {
            slot: CredCapEff,
            shape: AccessEitherWidth {
                root: Root::Arg(0),
                depth: 0,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            // `cap_capable`'s `ldr x8,[x0,#0x40]` (6.3+) or `add x8,x0,w8,sxtw#2; ldr w8,[x8,#0x38]` (5.10-6.1)
            // tests the cap bit; `init_cred` static data adjudicates the exact offset.
            anchors: &["cap_capable"],
            // `init_cred+off == CAP_FULL_SET` eliminates `user_ns` and other pointer fields.
            adjudicate: Some(Adjudicate::StaticU64 {
                base: "init_cred",
                expect: 0x0000_01ff_ffff_ffff,
            }),
        },
        Rule {
            slot: CredSecurity,
            shape: Access {
                root: Root::Arg(0),
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            // `capable` is too noisy (1-hop loads everywhere); use functions taking `struct cred *`
            // directly as arg 0 to operate on `cred->security`.
            anchors: &["security_cred_free", "security_prepare_creds"],
            adjudicate: None,
        },
        Rule {
            slot: FileFop,
            shape: ChainHead {
                from: FopUnlockedIoctl,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            // Derived from the first offset of the 2-hop `f_op->unlocked_ioctl` chain in `compat_ptr_ioctl`;
            // cross-validated by the `f_op->release` chain in `__fput`.
            anchors: &["compat_ptr_ioctl", "__fput"],
            adjudicate: None,
        },
        Rule {
            slot: FilePriv,
            shape: Access {
                root: Root::Arg(0),
                depth: 0,
                width: Width::X,
                is_store: true,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["anon_inode_getfile", "seq_open"],
            adjudicate: None,
        },
        Rule {
            slot: FopUnlockedIoctl,
            shape: Access {
                root: Root::Arg(0),
                depth: 1,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: true,
            align: 8,
            anchors: &["compat_ptr_ioctl"],
            adjudicate: None,
        },
        Rule {
            slot: FopRelease,
            shape: Access {
                root: Root::Arg(0),
                depth: 1,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: true,
            align: 8,
            anchors: &["__fput"],
            // In `__fput`, `release` (0x78) and `fasync` (0x88) have identical access shapes.
            // `struct file_operations` carries `__randomize_layout`, so **offset ordering cannot be relied upon**
            // (`Smallest` silently picks the wrong one on `CONFIG_RANDSTRUCT` kernels). Use call semantics instead:
            // `fasync` is preceded by `mov w0, #-1`.
            adjudicate: Some(Adjudicate::ExcludeW0MinusOne),
        },
        Rule {
            slot: TaskSeccompMode,
            shape: Access {
                root: Root::Task,
                depth: 0,
                width: Width::W,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 4,
            anchors: &["prctl_get_seccomp"],
            adjudicate: None,
        },
        Rule {
            slot: TaskMm,
            shape: Access {
                root: Root::Arg(0),
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["get_task_mm"],
            adjudicate: None,
        },
        Rule {
            slot: TaskTgid,
            shape: Access {
                root: Root::Task,
                depth: 0,
                width: Width::W,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 4,
            anchors: &["bpf_get_current_pid_tgid"],
            adjudicate: Some(Adjudicate::ShiftedLeft32),
        },
        Rule {
            slot: FileCred,
            shape: Access {
                root: Root::Arg(0),
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["file_ns_capable", "file_cred"],
            adjudicate: None,
        },
        Rule {
            slot: FileSecurity,
            shape: Access {
                root: Root::Arg(0),
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &[
                "security_file_free",
                "security_file_alloc",
                "selinux_file_permission",
                "selinux_file_open",
            ],
            adjudicate: Some(Adjudicate::Majority),
        },
        Rule {
            slot: TaskFs,
            shape: Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["__arm64_sys_umask", "__arm64_sys_getcwd"],
            adjudicate: Some(Adjudicate::StaticSymPtr {
                base: "init_task",
                ref_base: "init_task",
                ref_slot: TaskCred,
                ref_target: "init_cred",
                target: "init_fs",
            }),
        },
    ]
}

/// Compute the upper scan bound for an anchor function.
///
/// `kallsyms` has already reconstructed all kernel symbols sorted by ascending address (including local `t` symbols),
/// so "the first **code** symbol address strictly greater than `start`" is the upper bound of the current function.
/// This is much more reliable than a fixed window: `__arm64_sys_getuid` and `__arm64_sys_geteuid` are only 36 B apart,
/// and `override_creds` and `revert_creds` are only 120 B apart; a fixed `0x2000` window would scan across both.
///
/// `next_symbol` returns the next code symbol address; implementations should skip alias symbols at the same address
/// as `start` (taking the first symbol with `value > start` and type `T`/`t`/`W`/`w`).
///
/// Clamped with `MAX_WINDOW` via `min` as a fallback to prevent unbounded scans if the symbol table is malformed.
pub fn fn_end(payload: &[u8], next_symbol: &dyn Fn(usize) -> Option<usize>, start: usize) -> usize {
    let cap = start.saturating_add(MAX_WINDOW).min(payload.len());
    match next_symbol(start) {
        Some(next) if next > start && next < cap => next,
        _ => cap,
    }
}

/// Result of scanning a single anchor: candidate offsets -> evidence addresses, plus extracted kCFI hashes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AnchorScan {
    /// Candidate offset -> evidence address within the payload.
    pub candidates: BTreeMap<u16, usize>,
    /// kCFI type hashes extracted at hit sites (non-empty only for `needs_kcfi` rules).
    pub kcfi_hashes: Vec<u32>,
    /// Candidate offset -> kCFI hash extracted at that candidate's hit site.
    ///
    /// After adjudication, keep only the selected candidate's hash: other `f_op` members in the same function have their own type hashes.
    pub kcfi_by_candidate: BTreeMap<u16, u32>,
    /// Candidate offset -> LLVM Jump-Table CFI type ID (Linux 5.10/5.15 `__cfi_slowpath[_diag]`).
    pub jt_cfi_by_candidate: BTreeMap<u16, u64>,
}

/// Scan a single anchor function and return all candidate offsets.
///
/// Shared by `survey` and `derive_one` — duplicating scan logic across both would cause `survey`
/// to miss `needs_kcfi` filtering and output a candidate set inconsistent with `derive`.
///
/// `end` is the upper scan bound, computed by the caller via [`fn_end`].
fn scan_anchor(
    payload: &[u8],
    rule: &Rule,
    start: usize,
    end: usize,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> AnchorScan {
    scan_anchor_for(payload, rule, "", start, end, resolve)
}

fn scan_anchor_for(
    payload: &[u8],
    rule: &Rule,
    anchor: &str,
    start: usize,
    end: usize,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> AnchorScan {
    let mut scan = AnchorScan::default();
    match &rule.shape {
        Shape::Access {
            root,
            depth,
            width,
            is_store,
        } => {
            let effective_root =
                if rule.slot == OffsetSlot::TaskRealCred && anchor == "get_task_cred" {
                    Root::Arg(0)
                } else {
                    *root
                };
            for acc in trace(payload, start, end) {
                if acc.root != effective_root
                    || acc.chain.len() != *depth
                    || acc.width != *width
                    || acc.is_store != *is_store
                {
                    continue;
                }
                if acc.offset == 0 || acc.offset > MAX_REASONABLE_OFFSET {
                    continue;
                }
                if rule.needs_kcfi {
                    // **Filter semantics**: besides function pointers, a function also performs other 2-hop dereferences
                    // (e.g., `f_path.dentry->d_inode` in `__fput`), which do not carry CFI.
                    // Aborting immediately would make any complex function fail; skip them here, and if none
                    // remain after scanning the entire function, the caller reports `NoKcfiSequence`.
                    match kcfi_hash_after(payload, acc.at, acc.rt) {
                        Some(h) => {
                            scan.kcfi_hashes.push(h);
                            scan.kcfi_by_candidate.entry(acc.offset).or_insert(h);
                        }
                        None => match jt_cfi_id_after(payload, acc.at, acc.rt, end) {
                            Some(id) => {
                                scan.jt_cfi_by_candidate.entry(acc.offset).or_insert(id);
                            }
                            None => continue,
                        },
                    }
                }
                scan.candidates.entry(acc.offset).or_insert(acc.at);
            }
        }
        Shape::AccessEitherWidth {
            root,
            depth,
            is_store,
        } => {
            for acc in trace(payload, start, end) {
                if acc.root != *root || acc.chain.len() != *depth || acc.is_store != *is_store {
                    continue;
                }
                if acc.offset == 0 || acc.offset > MAX_REASONABLE_OFFSET {
                    continue;
                }
                scan.candidates.entry(acc.offset).or_insert(acc.at);
            }
        }
        Shape::AddImm { root } => {
            let effective_root = if rule.slot == OffsetSlot::TaskComm
                && matches!(anchor, "__set_task_comm" | "set_task_comm")
            {
                Root::Arg(0)
            } else {
                *root
            };
            let mut prov: [Option<Root>; 32] =
                std::array::from_fn(|i| (i < 8).then_some(Root::Arg(i as u8)));
            let mut p = start;
            while p + 4 <= end {
                let Some(insn) = rd_u32(payload, p) else {
                    break;
                };
                if insn & MRS_SP_EL0_MASK == MRS_SP_EL0_OP {
                    prov[(insn & 0x1F) as usize] = Some(Root::Task);
                } else if insn & BL_MASK == BL_OP {
                    for slot in prov.iter_mut().take(18) {
                        *slot = None;
                    }
                } else if insn & MOV_MASK == MOV_OP {
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    let rd = (insn & 0x1F) as usize;
                    prov[rd] = if rm == 31 { None } else { prov[rm] };
                } else if insn & ADD_IMM_MASK == ADD_IMM_OP {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rd = (insn & 0x1F) as usize;
                    // Consistent with `trace`: `add` propagates provenance without changing the root.
                    prov[rd] = prov[rn];
                    // `imm12` is a raw byte offset (unlike `ldr`/`str` which scale by 8/4),
                    // shifted left by 12 bits when `sh` is set.
                    let imm12 = (insn >> 10) & 0xFFF;
                    let imm = (imm12 << (if insn & (1 << 22) != 0 { 12 } else { 0 })) as u16;
                    if prov[rn] == Some(effective_root) && imm != 0 && imm <= MAX_REASONABLE_OFFSET
                    {
                        scan.candidates.entry(imm).or_insert(p);
                    }
                } else if (insn & ADD_REG_SHIFTED_MASK == ADD_REG_SHIFTED_OP)
                    || (insn & ADD_REG_EXT_MASK == ADD_REG_EXT_OP)
                {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rd = (insn & 0x1F) as usize;
                    prov[rd] = prov[rn];
                } else if let Some((rt, rt2)) = ldp_targets(insn) {
                    // Consistent with `trace`: `ldp` clears both target registers.
                    prov[rt as usize] = None;
                    prov[rt2 as usize] = None;
                } else if clobbers_rd(insn) {
                    prov[(insn & 0x1F) as usize] = None;
                }
                p += 4;
            }
        }
        Shape::StoreAfterCall { callees } => {
            for &callee in *callees {
                let Some(callee_addr) = resolve(callee).and_then(|a| usize::try_from(a).ok())
                else {
                    continue;
                };
                let mut p = start;
                while p + 4 <= end {
                    let Some(insn) = rd_u32(payload, p) else {
                        break;
                    };
                    if decode_bl(insn, p) == Some(callee_addr) {
                        // Track `x0` across optional `mov xD, x0` (Clang 18–20 reordering) until
                        // the timestamp store `str xD, [xR, #imm]` within 48 bytes.
                        let mut holds_ts = [false; 32];
                        holds_ts[0] = true;
                        let mut q = p + 4;
                        while q + 4 <= end && q <= p + 48 {
                            let Some(next) = rd_u32(payload, q) else {
                                break;
                            };
                            if next & STR_X_MASK == STR_X_OP {
                                let (_rn, rt, imm) = decode_mem(next, 8);
                                if holds_ts[rt as usize] && imm != 0 && imm <= MAX_REASONABLE_OFFSET
                                {
                                    scan.candidates.entry(imm).or_insert(q);
                                    break;
                                }
                            } else if next & MOV_MASK == MOV_OP {
                                let rm = ((next >> 16) & 0x1F) as usize;
                                let rd = (next & 0x1F) as usize;
                                holds_ts[rd] = rm != 31 && holds_ts[rm];
                            } else if next & BL_MASK == BL_OP
                                || (next & BLR_MASK == BLR_OP)
                                || next == RET_X30
                            {
                                break;
                            } else if clobbers_rd(next) {
                                holds_ts[(next & 0x1F) as usize] = false;
                            }
                            q += 4;
                        }
                    }
                    p += 4;
                }
                if !scan.candidates.is_empty() {
                    break;
                }
            }
        }
        Shape::ChainHead { from } => {
            // Derive from the **first offset** of another slot's 2-hop chain: candidate = `chain[0]` at hit site.
            // Requiring CFI on the second hop guarantees this chain traverses a function-pointer table,
            // preventing unrelated 2-hop chains like `file->f_path.dentry->d_inode` from being mistaken for `f_op`.
            let Some(chain_rule) = rules().into_iter().find(|r| r.slot == *from) else {
                return scan;
            };
            let Shape::Access { depth: 1, .. } = chain_rule.shape else {
                return scan;
            };
            for acc in trace(payload, start, end) {
                if acc.chain.len() != 1 {
                    continue;
                }
                if !chain_rule.needs_kcfi {
                    // 2-hop chain without CFI filtering: candidate set is unreliable, skip.
                    continue;
                }
                if kcfi_hash_after(payload, acc.at, acc.rt).is_none()
                    && jt_cfi_id_after(payload, acc.at, acc.rt, end).is_none()
                {
                    continue;
                }
                let head = acc.chain[0];
                if head != 0 && head <= MAX_REASONABLE_OFFSET {
                    scan.candidates.entry(head).or_insert(acc.at);
                }
            }
        }
    }
    scan
}

/// Candidate offsets collected for one anchor.
pub type AnchorCandidates = Vec<(String, Vec<u16>)>;

/// Output of `survey`: slot name + per-anchor candidate sets.
pub type Survey = Vec<(&'static str, AnchorCandidates)>;

/// Ambiguity-reporting mode: collects all candidates for every slot in every anchor without failing on ambiguity.
///
/// Used for diagnostics and generating audit materials; production paths must use `derive`.
///
/// `next_symbol` provides the next code symbol address to bound the scan window (see [`fn_end`]).
pub fn survey(
    payload: &[u8],
    resolve: &dyn Fn(&str) -> Option<u64>,
    next_symbol: &dyn Fn(usize) -> Option<usize>,
) -> Survey {
    let mut out = Vec::new();
    for rule in rules() {
        let slot_name = shared_abi::offsets::SLOT_NAMES[rule.slot.index()];
        let mut per_anchor = Vec::new();
        for &anchor in rule.anchors {
            let Some(start) = resolve(anchor).and_then(|a| usize::try_from(a).ok()) else {
                continue;
            };
            if start >= payload.len() {
                continue;
            }
            let end = fn_end(payload, next_symbol, start);
            let scan = scan_anchor_for(payload, &rule, anchor, start, end, resolve);
            let cands: Vec<u16> = scan.candidates.keys().copied().collect();
            if !cands.is_empty() {
                per_anchor.push((anchor.to_owned(), cands));
            }
        }
        out.push((slot_name, per_anchor));
    }
    out
}

/// Derivation result for a single slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// Derived offset.
    pub offset: u16,
    /// Anchors providing evidence (`function name`, evidence address within payload).
    pub evidence: Vec<(String, usize)>,
    /// If this slot is invoked indirectly, kCFI hashes extracted at each call site (must all agree).
    pub kcfi_hashes: Vec<u32>,
}

/// Derivation results for all slots, indexed by slot ID.
pub type DerivedOffsets = [Option<Derived>; OFFSET_SLOT_COUNT];

/// Derive a single slot.
///
/// `settled` holds the offset table of already-resolved slots for [`Adjudicate::OffsetFrom`];
/// `adjudicate` uses settled slots or static data to pick a unique solution among multiple candidates.
fn derive_one(
    payload: &[u8],
    rule: &Rule,
    resolve: &dyn Fn(&str) -> Option<u64>,
    next_symbol: &dyn Fn(usize) -> Option<usize>,
    settled: &[Option<u16>; OFFSET_SLOT_COUNT],
) -> Result<Derived, InsnError> {
    let slot_name = shared_abi::offsets::SLOT_NAMES[rule.slot.index()];
    let mut found: BTreeMap<u16, Vec<(String, usize)>> = BTreeMap::new();
    let mut hashes: Vec<u32> = Vec::new();
    let mut any_anchor = false;

    for &anchor in rule.anchors {
        let Some(addr) = resolve(anchor) else {
            continue;
        };
        let Ok(start) = usize::try_from(addr) else {
            return Err(InsnError::AnchorOutOfRange {
                name: anchor.to_owned(),
                addr,
            });
        };
        if start >= payload.len() {
            return Err(InsnError::AnchorOutOfRange {
                name: anchor.to_owned(),
                addr,
            });
        }

        let end = fn_end(payload, next_symbol, start);
        let mut scan = scan_anchor_for(payload, rule, anchor, start, end, resolve);

        if rule.needs_kcfi && scan.candidates.is_empty() {
            // Scanned the entire function with no CFI-guarded hit: wrong anchor selected.
            return Err(InsnError::NoKcfiSequence {
                slot: slot_name,
                anchor: anchor.to_owned(),
            });
        }
        any_anchor = true;

        if matches!(rule.adjudicate, Some(Adjudicate::Majority)) && scan.candidates.len() > 1 {
            // Defer to majority voting after all anchors of this rule are scanned.
            for (off, at) in &scan.candidates {
                found
                    .entry(*off)
                    .or_default()
                    .push((anchor.to_owned(), *at));
            }
            continue;
        }

        // Cross-slot / static-data adjudication whenever configured (handles both single wrong-field
        // candidates like `cred->user_ns` and multiple candidates like `f_op->fasync`).
        if !scan.candidates.is_empty() {
            if let Some(adj) = &rule.adjudicate {
                if matches!(adj, Adjudicate::Majority) {
                    // Single-candidate anchor passes through directly.
                } else {
                    let survivors = adjudicate(payload, adj, &scan.candidates, resolve, settled);
                    match survivors.as_slice() {
                        [one] => {
                            let off = *one;
                            let at = scan.candidates[&off];
                            scan.candidates.clear();
                            scan.candidates.insert(off, at);
                            scan.kcfi_hashes = scan
                                .kcfi_by_candidate
                                .get(&off)
                                .copied()
                                .into_iter()
                                .collect();
                        }
                        [] => {
                            scan.candidates.clear();
                            scan.kcfi_hashes.clear();
                        }
                        _ => {
                            return Err(InsnError::Ambiguous {
                                slot: slot_name,
                                anchor: anchor.to_owned(),
                                candidates: survivors,
                            });
                        }
                    }
                }
            }
        }
        hashes.extend_from_slice(&scan.kcfi_hashes);

        // Ambiguity is a hard failure: do not vote if multiple candidates remain after adjudication.
        if scan.candidates.len() > 1 {
            return Err(InsnError::Ambiguous {
                slot: slot_name,
                anchor: anchor.to_owned(),
                candidates: scan.candidates.keys().copied().collect(),
            });
        }
        if let Some((off, at)) = scan.candidates.into_iter().next() {
            found.entry(off).or_default().push((anchor.to_owned(), at));
        }
    }

    if found.is_empty() {
        return Err(InsnError::NoEvidence {
            slot: slot_name,
            anchor_hit: any_anchor,
        });
    }
    if found.len() > 1 && matches!(rule.adjudicate, Some(Adjudicate::Majority)) {
        // Majority vote across anchors (e.g. override_creds has a false-positive candidate
        // while capable / capable_wrt_inode_uidgid / getuid all agree on the true offset).
        let mut best: Option<(u16, usize)> = None;
        let mut tie = false;
        for (&off, ev) in &found {
            let n = ev.len();
            match best {
                None => best = Some((off, n)),
                Some((_, bn)) if n > bn => {
                    best = Some((off, n));
                    tie = false;
                }
                Some((_, bn)) if n == bn => tie = true,
                _ => {}
            }
        }
        if let Some((win, _)) = best {
            if !tie {
                found.retain(|&off, _| off == win);
            }
        }
    }
    if found.len() > 1 {
        return Err(InsnError::Conflict {
            slot: slot_name,
            found: found
                .iter()
                .flat_map(|(o, v)| v.iter().map(move |(a, _)| (a.clone(), *o)))
                .collect(),
        });
    }
    let (offset, evidence) = found
        .into_iter()
        .next()
        .expect("exactly one offset was just confirmed");
    if evidence.len() < rule.min_sources {
        return Err(InsnError::SingleSource {
            slot: slot_name,
            anchor: evidence[0].0.clone(),
            offset,
        });
    }
    if rule.align > 1 && offset % rule.align != 0 {
        return Err(InsnError::Unaligned {
            slot: slot_name,
            offset,
            align: rule.align,
        });
    }
    if rule.needs_kcfi && hashes.len() > 1 && hashes.iter().any(|h| *h != hashes[0]) {
        return Err(InsnError::KcfiHashMismatch {
            slot: slot_name,
            found: hashes,
        });
    }

    Ok(Derived {
        offset,
        evidence,
        kcfi_hashes: hashes,
    })
}

/// Returns whether `v` is a contiguous full-capability bitmask (`(1 << n) - 1`, `n` in 41..=48),
/// accepting current 41-bit Linux `CAP_FULL_SET` (`0x1ff_ffff_ffff`) and future GKI 6.18+ additions.
fn is_valid_cap_full_set(v: u64) -> bool {
    (41u32..=48).any(|n| v == (1u64 << n) - 1)
}

/// Scans `init_task + [0x100..MAX_REASONABLE_OFFSET)` for a unique `"swapper\0"` / `"swapper/0\0"`
/// fallback when `__get_task_comm` / `__set_task_comm` are fully inlined (GKI 6.12/6.18+).
fn scan_init_task_comm(payload: &[u8], init_task: usize) -> Option<u16> {
    let mut hits = Vec::new();
    let max_off = (MAX_REASONABLE_OFFSET as usize).min(payload.len().saturating_sub(init_task));
    for off in 0x100..max_off {
        let at = init_task + off;
        let is_swapper = payload.get(at..at + 8).is_some_and(|b| b == b"swapper\0")
            || payload
                .get(at..at + 10)
                .is_some_and(|b| b == b"swapper/0\0");
        if is_swapper {
            // Require leading NUL or non-printable byte so we don't match mid-string.
            if off == 0 || payload.get(at - 1).is_some_and(|&b| b == 0) {
                hits.push(off as u16);
            }
        }
    }
    if hits.len() == 1 {
        Some(hits[0])
    } else {
        None
    }
}

/// Filter candidate offsets per [`Adjudicate`]; returns all surviving offsets.
fn adjudicate(
    payload: &[u8],
    adj: &Adjudicate,
    candidates: &BTreeMap<u16, usize>,
    resolve: &dyn Fn(&str) -> Option<u64>,
    settled: &[Option<u16>; OFFSET_SLOT_COUNT],
) -> Vec<u16> {
    match adj {
        Adjudicate::OffsetFrom { from, delta } => {
            let Some(base) = settled[from.index()] else {
                return Vec::new();
            };
            candidates
                .keys()
                .copied()
                .filter(|&c| c.abs_diff(base) == *delta)
                .collect()
        }
        Adjudicate::StaticU64 { base, expect } => {
            let Some(addr) = resolve(base).and_then(|a| usize::try_from(a).ok()) else {
                return Vec::new();
            };
            candidates
                .keys()
                .copied()
                .filter(|&c| {
                    payload
                        .get(addr + c as usize..addr + c as usize + 8)
                        .and_then(|b| <[u8; 8]>::try_from(b).ok())
                        .map(|b| {
                            let v = u64::from_le_bytes(b);
                            if *expect == 0x0000_01ff_ffff_ffff {
                                is_valid_cap_full_set(v)
                            } else {
                                v == *expect
                            }
                        })
                        .unwrap_or(false)
                })
                .collect()
        }
        Adjudicate::StaticBytes { base, expect } => {
            let Some(addr) = resolve(base).and_then(|a| usize::try_from(a).ok()) else {
                return Vec::new();
            };
            candidates
                .keys()
                .copied()
                .filter(|&c| {
                    payload
                        .get(addr + c as usize..addr + c as usize + expect.len())
                        .map(|b| b == *expect)
                        .unwrap_or(false)
                })
                .collect()
        }
        Adjudicate::ExcludeW0MinusOne => candidates
            .iter()
            .filter(|(_, at)| !is_fasync_call(payload, **at, Root::Arg(0)))
            .map(|(off, _)| *off)
            .collect(),
        Adjudicate::ShiftedLeft32 => candidates
            .iter()
            .filter(|(_, at)| is_shifted_left_32(payload, **at))
            .map(|(off, _)| *off)
            .collect(),
        Adjudicate::StaticSymPtr {
            base,
            ref_base,
            ref_slot,
            ref_target,
            target,
        } => {
            let Some(base_addr) = resolve(base).and_then(|a| usize::try_from(a).ok()) else {
                return Vec::new();
            };
            let Some(ref_base_addr) = resolve(ref_base).and_then(|a| usize::try_from(a).ok())
            else {
                return Vec::new();
            };
            let Some(ref_target_rva) = resolve(ref_target) else {
                return Vec::new();
            };
            let Some(target_rva) = resolve(target) else {
                return Vec::new();
            };
            let Some(ref_off) = settled[ref_slot.index()] else {
                return Vec::new();
            };
            let read_u64 = |addr: usize, off: u16| -> Option<u64> {
                let b = payload.get(addr + off as usize..addr + off as usize + 8)?;
                Some(u64::from_le_bytes(b.try_into().ok()?))
            };
            let Some(ref_ptr) = read_u64(ref_base_addr, ref_off) else {
                return Vec::new();
            };
            let link_base = ref_ptr.wrapping_sub(ref_target_rva);
            let expect = link_base.wrapping_add(target_rva);
            candidates
                .keys()
                .copied()
                .filter(|&c| read_u64(base_addr, c) == Some(expect))
                .collect()
        }
        Adjudicate::Majority => Vec::new(),
    }
}

/// Determine whether `ldr wT, ...` at `at` is merged via `lsl #32` within the next 32 bytes (distinguishes `tgid` from `pid` in `bpf_get_current_pid_tgid`).
fn is_shifted_left_32(payload: &[u8], at: usize) -> bool {
    let Some(ldr) = rd_u32(payload, at) else {
        return false;
    };
    let rt = ldr & 0x1F;
    let end = at.saturating_add(32).min(payload.len());
    let mut p = at + 4;
    while p + 4 <= end {
        let Some(insn) = rd_u32(payload, p) else {
            break;
        };
        // `orr xD, xN, xM, lsl #32`: shift=00 (bits 23:22), N=0 (bit 21), imm6=32 (bits 15:10 = 0x20), Rm=rt.
        if (insn & 0xFFE0_FC00) == 0xAA00_8000 && ((insn >> 16) & 0x1F) == rt {
            return true;
        }
        // `lsl xD, xN, #32` = `ubfm xD, xN, #32, #31` (`0xD360_7C00`).
        if (insn & 0xFFFF_FC00) == 0xD360_7C00 && ((insn >> 5) & 0x1F) == rt {
            return true;
        }
        p += 4;
    }
    false
}

/// Scan **forward** from `at` (the `ldr x?,[x?,#imm]` that loads the function pointer) to the
/// `blr` of this indirect call, determining whether this is a `f_op->fasync(-1, file, 0)` call site.
///
/// **Direction**: `at` stored in `candidates` is the `ldr` address. On real devices, `__fput`'s `fasync` chain is:
/// `ldr @0x3bec80` -> `cbz` -> `mov w0,#-1 @0x3bec88` (`at + 8`) -> `mov x1,x19` ->
/// `mov w2,wzr` -> kCFI -> `blr @0x3becac` (`at + 44`). Argument setup happens **after** `ldr`;
/// scanning backward would never find it.
///
/// **Criterion is OR (complementary), not AND**: `f_op->fasync` takes 3 arguments and `f_op->release` takes 2;
/// neither sets both `w0 = -1` and `w2 = 0` accidentally. Using AND would miss `fasync` if the compiler
/// routes `file` through an intermediate register or clears `w2` early, preventing convergence.
///
/// * **Feature A**: `w0` is set to `-1`. Covers `movn w0,#0` (`0x1280_0000`),
///   `movn x0,#0` (`0x9280_0000`), and `sub w0,wzr,#1` (`0x5100_07E0`).
/// * **Feature B** (fallback when `-1` uses an unconventional encoding): `w2` is zeroed
///   (`mov w2,wzr` = `0x2A1F_03E2` or `movz w2,#0` = `0x5280_0002`)
///   **and** `x1`'s provenance is `file` (in `mov x1, xN` before the call, `xN` holds `file`).
///
/// Scan limit is 64 bytes; stops at `bl` / `blr` / `ret`.
fn is_fasync_call(payload: &[u8], at: usize, file_root: Root) -> bool {
    const MOVN_W0_ZERO: u32 = 0x1280_0000;
    const MOVN_X0_ZERO: u32 = 0x9280_0000;
    // `sub w0, wzr, #1` (`0x5100_07E0`): legal alternative encoding for `-1`.
    //
    // The previously used `orr w0, wzr, #-1` (`0x3200_7FE0`) is an **illegal reserved encoding**:
    // `orr` bitmask immediates require `imms != 0x3F` (all-ones cannot be encoded via 64-bit element rotation),
    // so compilers never emit it and matching it is dead code.
    const SUB_W0_WZR_1: u32 = 0x5100_07E0;
    const MOV_W2_WZR: u32 = 0x2A1F_03E2;
    const MOVZ_W2_ZERO: u32 = 0x5280_0002;
    const BL_MASK: u32 = 0xFC00_0000;
    const BL_OP: u32 = 0x9400_0000;
    const BLR_MASK: u32 = 0xFFFF_FC1F;
    const BLR_OP: u32 = 0xD63F_0000;
    const RET: u32 = 0xD65F_03C0;

    let end = at.saturating_add(64).min(payload.len());
    let mut p = at + 4;
    let mut w2_zero = false;
    // Feature B needs the provenance root of `x1`. Do **not** hardcode `rm < 8`: on real devices `__fput` uses
    // `mov x1, x19` (`x19` is callee-saved), so `rm < 8` would prevent Feature B from ever matching.
    // Track whether `x1` currently holds `file` via propagation, covering both entry args and callee-saved registers.
    let mut x1_holds_file = false;
    // Register -> whether it holds `file`. Initialized for entry arg per `file_root`; all others false.
    let mut holds_file = [false; 32];
    if let Root::Arg(i) = file_root {
        if (i as usize) < 8 {
            holds_file[i as usize] = true;
        }
    }
    while p + 4 <= end {
        let Some(insn) = rd_u32(payload, p) else {
            break;
        };
        // Reached a call site or function boundary: stop.
        if insn & BLR_MASK == BLR_OP || insn & BL_MASK == BL_OP || insn == RET {
            break;
        }
        // Feature A: `w0` is set to -1.
        if insn == MOVN_W0_ZERO || insn == MOVN_X0_ZERO || insn == SUB_W0_WZR_1 {
            return true;
        }
        // Both components of Feature B.
        if insn == MOV_W2_WZR || insn == MOVZ_W2_ZERO {
            w2_zero = true;
        }
        if insn & MOV_MASK == MOV_OP {
            let rm = ((insn >> 16) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            // `mov xD, xM` propagates "holds file"; `mov xD, xzr` clears it.
            holds_file[rd] = rm != 31 && holds_file[rm];
            if rd == 1 {
                x1_holds_file = holds_file[1];
            }
        } else if clobbers_rd(insn) {
            // Any other instruction writing `Rd` clobbers provenance: `x1` no longer holds `file`.
            let rd = (insn & 0x1F) as usize;
            holds_file[rd] = false;
            if rd == 1 {
                x1_holds_file = false;
            }
        }
        p += 4;
    }
    w2_zero && x1_holds_file
}

/// Topologically sort rules by `Adjudicate::OffsetFrom` dependencies (dependencies first).
///
/// Returns `(ordered_rules, is_acyclic)`. Returns `false` on a cyclic dependency so the caller
/// fails explicitly instead of silently evaluating in original order (which would read empty `settled` entries).
///
/// **Cannot use `settled` / `out` to check readiness**: sorting happens before any `derive_one` call,
/// when both are all `None`. Must track enqueued slots with a local `scheduled` array.
fn schedule(rules: &[Rule]) -> (Vec<&Rule>, bool) {
    let mut ordered: Vec<&Rule> = Vec::with_capacity(rules.len());
    let mut scheduled = [false; OFFSET_SLOT_COUNT];
    let mut pending: Vec<&Rule> = rules.iter().collect();
    while !pending.is_empty() {
        let mut progressed = false;
        pending.retain(|rule| {
            let ready = match &rule.adjudicate {
                Some(Adjudicate::OffsetFrom { from, .. }) => scheduled[from.index()],
                Some(Adjudicate::StaticSymPtr { ref_slot, .. }) => scheduled[ref_slot.index()],
                _ => true,
            };
            if ready {
                scheduled[rule.slot.index()] = true;
                ordered.push(rule);
                progressed = true;
                false
            } else {
                true
            }
        });
        if !progressed {
            // Remaining rules have cyclic (or self) dependencies: let the caller report an error.
            ordered.extend(pending.iter().copied());
            return (ordered, false);
        }
    }
    (ordered, true)
}

/// Derive all 11 `OffsetSlot` values and perform cross-slot strong constraints and static data checks.
///
/// `resolve` maps a symbol name to a payload address (using [`crate::kallsyms::Kallsyms::value_of`]);
/// `next_symbol` returns the next code symbol address (using
/// [`crate::kallsyms::Kallsyms::next_code_symbol`]) to bound anchor scans.
pub fn derive(
    payload: &[u8],
    resolve: &dyn Fn(&str) -> Option<u64>,
    next_symbol: &dyn Fn(usize) -> Option<usize>,
) -> Result<DerivedOffsets, InsnError> {
    let mut out: DerivedOffsets = std::array::from_fn(|_| None);
    let mut settled: [Option<u16>; OFFSET_SLOT_COUNT] = [None; OFFSET_SLOT_COUNT];

    let all = rules();
    let (ordered, acyclic) = schedule(&all);
    if !acyclic {
        return Err(InsnError::Constraint {
            what: "the rule table OffsetFrom dependencies contain a cycle and cannot be ordered"
                .to_string(),
        });
    }

    for rule in ordered {
        let optional_slot = matches!(
            rule.slot,
            OffsetSlot::TaskComm
                | OffsetSlot::FileCred
                | OffsetSlot::FileSecurity
                | OffsetSlot::TaskFs
        );
        match derive_one(payload, rule, resolve, next_symbol, &settled) {
            Ok(d) => {
                settled[rule.slot.index()] = Some(d.offset);
                out[rule.slot.index()] = Some(d);
            }
            Err(InsnError::NoEvidence { .. }) if rule.slot == OffsetSlot::TaskComm => {
                if let Some(init_task) = resolve("init_task").and_then(|a| usize::try_from(a).ok())
                {
                    if let Some(off) = scan_init_task_comm(payload, init_task) {
                        settled[rule.slot.index()] = Some(off);
                        out[rule.slot.index()] = Some(Derived {
                            offset: off,
                            evidence: vec![(
                                "init_task(static)".to_string(),
                                init_task + off as usize,
                            )],
                            kcfi_hashes: Vec::new(),
                        });
                    }
                }
            }
            Err(InsnError::NoEvidence { .. }) if optional_slot => {
                // Optional auxiliary slots (FileCred/FileSecurity) may remain unset (`OFF_INVALID`)
                // on kernels where the anchor symbol was inlined or renamed.
            }
            Err(e) => return Err(e),
        }
    }

    let get = |s: OffsetSlot| {
        out[s.index()]
            .as_ref()
            .expect("the rule table covers every slot")
            .offset
    };

    // Strong constraint 1: `task_struct->cred` and `real_cred` are adjacent pointers; their delta must be exactly 8.
    let cred = get(OffsetSlot::TaskCred);
    let real = get(OffsetSlot::TaskRealCred);
    if cred.abs_diff(real) != 8 {
        return Err(InsnError::Constraint {
            what: format!("task_struct->cred=0x{cred:x} and real_cred=0x{real:x} differ by something other than 8"),
        });
    }

    // Strong constraint 2: the relative ordering of `uid`/`gid`/`suid`/`sgid`/`euid` in `struct cred`
    // is fixed across all Linux versions, with `euid` at `uid + 0x10`. Cross-validate via `geteuid`.
    //
    // **fail-closed**: if `geteuid` cannot be resolved or does not yield exactly 1 candidate, fail the check —
    // silently skipping would drop an independent evidence chain.
    let geteuid = resolve("__arm64_sys_geteuid")
        .and_then(|a| usize::try_from(a).ok())
        .ok_or_else(|| InsnError::Constraint {
            what: "__arm64_sys_geteuid unresolved, so cred->uid cannot be cross-verified"
                .to_string(),
        })?;
    let euid_rule = Rule {
        slot: OffsetSlot::CredUid,
        shape: Shape::Access {
            root: Root::Task,
            depth: 1,
            width: Width::W,
            is_store: false,
        },
        min_sources: 1,
        needs_kcfi: false,
        align: 4,
        anchors: &["__arm64_sys_geteuid"],
        adjudicate: None,
    };
    let end = fn_end(payload, next_symbol, geteuid);
    let scan = scan_anchor(payload, &euid_rule, geteuid, end, resolve);
    let found: Vec<u16> = scan.candidates.keys().copied().collect();
    let [euid_off] = found.as_slice() else {
        return Err(InsnError::Constraint {
            what: format!(
                "__arm64_sys_geteuid should yield exactly one 32-bit cred-relative read, got {}: {found:x?}",
                found.len()
            ),
        });
    };
    let uid = get(OffsetSlot::CredUid);
    // **Directional** check: `euid` must be exactly `uid + 0x10`; do not use `abs_diff`,
    // which would accept `euid < uid` (which could happen if `__randomize_layout` reordered fields).
    if *euid_off != uid.wrapping_add(0x10) {
        return Err(InsnError::Constraint {
            what: format!(
                "cred->uid=0x{uid:x} but geteuid reads 0x{euid_off:x}; euid should be uid + 0x10"
            ),
        });
    }

    // Strong constraint 3: static `init_task` / `init_cred` data — a second evidence source
    // completely independent of instruction scanning.
    //
    // **fail-closed**: if either symbol fails to resolve, return an error rather than skipping silently.
    let read_u64 = |base: usize, off: u16| -> Option<u64> {
        let b = payload.get(base + off as usize..base + off as usize + 8)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    };
    let init_task = resolve("init_task")
        .and_then(|a| usize::try_from(a).ok())
        .ok_or_else(|| InsnError::StaticMismatch {
            slot: "init_task",
            what: "symbol unresolved, so the static anchor cannot be verified".to_string(),
        })?;
    let init_cred = resolve("init_cred")
        .and_then(|a| usize::try_from(a).ok())
        .ok_or_else(|| InsnError::StaticMismatch {
            slot: "init_cred",
            what: "symbol unresolved, so the static anchor cannot be verified".to_string(),
        })?;

    // `init_task+cred` and `+real_cred` both point to `init_cred` initially;
    // `init_task+comm` is `"swapper"`.
    //
    // **All fail-closed**: out-of-bounds (`read_u64` / `get` returning `None`) is an error;
    // never skip silently — doing so would abandon an independent evidence chain.
    {
        let a = read_u64(init_task, cred).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskCred.index()],
            what: format!("init_task+0x{cred:x} is out of bounds and cannot be read"),
        })?;
        let b = read_u64(init_task, real).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskRealCred.index()],
            what: format!("init_task+0x{real:x} is out of bounds and cannot be read"),
        })?;
        if a != b || a == 0 {
            return Err(InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskCred.index()],
                what: format!(
                    "init_task+0x{cred:x}=0x{a:x} does not match init_task+0x{real:x}=0x{b:x}"
                ),
            });
        }
        if let Some(comm_d) = out[OffsetSlot::TaskComm.index()].as_ref() {
            let comm = comm_d.offset as usize;
            let bytes = payload
                .get(init_task + comm..init_task + comm + 7)
                .ok_or_else(|| InsnError::StaticMismatch {
                    slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskComm.index()],
                    what: format!("init_task+0x{comm:x} is out of bounds and cannot be read"),
                })?;
            if bytes != b"swapper" {
                return Err(InsnError::StaticMismatch {
                    slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskComm.index()],
                    what: format!("init_task+0x{comm:x} is not \"swapper\", got {bytes:?}"),
                });
            }
        }
        let mm_off = get(OffsetSlot::TaskMm);
        let init_mm = read_u64(init_task, mm_off).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskMm.index()],
            what: format!("init_task+0x{mm_off:x} is out of bounds and cannot be read"),
        })?;
        if init_mm != 0 {
            return Err(InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskMm.index()],
                what: format!(
                    "init_task+0x{mm_off:x}=0x{init_mm:x} should be 0 (a kernel thread has no mm)"
                ),
            });
        }
        let tgid_off = get(OffsetSlot::TaskTgid) as usize;
        let tgid_bytes = payload
            .get(init_task + tgid_off..init_task + tgid_off + 4)
            .ok_or_else(|| InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskTgid.index()],
                what: format!("init_task+0x{tgid_off:x} is out of bounds and cannot be read"),
            })?;
        let init_tgid = u32::from_le_bytes(tgid_bytes.try_into().unwrap());
        if init_tgid != 0 {
            return Err(InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::TaskTgid.index()],
                what: format!("init_task+0x{tgid_off:x}={init_tgid} should be 0"),
            });
        }
    }

    // `init_cred` capability group: three adjacent full capability values (`permitted`/`effective`/`bset`),
    // with `cap_effective` in the middle; `security` is statically 0 (populated at runtime by `security_init()`).
    {
        let cap_eff = get(OffsetSlot::CredCapEff);
        let v = read_u64(init_cred, cap_eff).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredCapEff.index()],
            what: format!("init_cred+0x{cap_eff:x} is out of bounds and cannot be read"),
        })?;
        if !is_valid_cap_full_set(v) {
            return Err(InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredCapEff.index()],
                what: format!(
                    "init_cred+0x{cap_eff:x}=0x{v:x} is not a valid full capability mask"
                ),
            });
        }
        // `cap_permitted` and `cap_bset` must equal `cap_effective`, with `cap_effective` between them.
        let prev_off = cap_eff
            .checked_sub(8)
            .ok_or_else(|| InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredCapEff.index()],
                what: format!("cap_effective=0x{cap_eff:x} < 8, so the preceding capability group does not exist"),
            })?;
        let prev = read_u64(init_cred, prev_off).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredCapEff.index()],
            what: format!("init_cred+0x{prev_off:x} is out of bounds and cannot be read"),
        })?;
        let next = read_u64(init_cred, cap_eff + 8).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredCapEff.index()],
            what: format!(
                "init_cred+0x{:x} is out of bounds and cannot be read",
                cap_eff + 8
            ),
        })?;
        if prev != v || next != v {
            return Err(InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredCapEff.index()],
                what: format!(
                    "init_cred+0x{prev_off:x}/+0x{:x} does not match cap_effective=0x{v:x}",
                    cap_eff + 8
                ),
            });
        }
        let security = get(OffsetSlot::CredSecurity);
        let v = read_u64(init_cred, security).ok_or_else(|| InsnError::StaticMismatch {
            slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredSecurity.index()],
            what: format!("init_cred+0x{security:x} is out of bounds and cannot be read"),
        })?;
        if v != 0 {
            return Err(InsnError::StaticMismatch {
                slot: shared_abi::offsets::SLOT_NAMES[OffsetSlot::CredSecurity.index()],
                what: format!("init_cred+0x{security:x}=0x{v:x} should be 0 (statically initialised to empty)"),
            });
        }
    }

    // Derive `fs_struct.pwd` and `fs_struct.lock` from `set_fs_pwd(struct fs *fs, const struct path *path)`.
    {
        let (fs_pwd, fs_lock) = derive_fs_struct_offsets(payload, resolve, next_symbol);
        if let Some(d) = fs_pwd {
            out[OffsetSlot::FsPwd.index()] = Some(d);
        }
        if let Some(d) = fs_lock {
            out[OffsetSlot::FsLock.index()] = Some(d);
        }
    }

    Ok(out)
}

/// Derive `fs_struct.pwd` and `fs_struct.lock` from `set_fs_pwd(struct fs *fs, const struct path *path)`.
///
/// On AArch64 kernels 5.10–6.6+, `set_fs_pwd` takes `struct fs *` in `x0`, acquires `&fs->lock`
/// via `add xD, xFS, #imm` (either calling `_raw_spin_lock` or inlining qspinlock), and swaps
/// `fs->pwd` (16-byte `struct path`) via `ldp`/`stp` at `[xFS, #imm]`.
fn derive_fs_struct_offsets(
    payload: &[u8],
    resolve: &dyn Fn(&str) -> Option<u64>,
    next_symbol: &dyn Fn(usize) -> Option<usize>,
) -> (Option<Derived>, Option<Derived>) {
    let Some(addr) = resolve("set_fs_pwd") else {
        return (None, None);
    };
    let Ok(start) = usize::try_from(addr) else {
        return (None, None);
    };
    if start >= payload.len() {
        return (None, None);
    }
    let end = fn_end(payload, next_symbol, start);

    // Track whether a register holds `struct fs *` (entry `x0`).
    let mut is_fs = [false; 32];
    is_fs[0] = true;

    let mut lock_cands: BTreeMap<u16, usize> = BTreeMap::new();
    let mut pwd_cands: BTreeMap<u16, usize> = BTreeMap::new();

    let mut p = start;
    while p + 4 <= end {
        let Some(insn) = rd_u32(payload, p) else {
            break;
        };
        if insn == RET_X30 {
            break;
        } else if insn & BL_MASK == BL_OP {
            for r in is_fs.iter_mut().take(18) {
                *r = false;
            }
        } else if insn & MOV_MASK == MOV_OP {
            let rm = ((insn >> 16) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            is_fs[rd] = rm != 31 && is_fs[rm];
        } else if insn & ADD_IMM_MASK == ADD_IMM_OP {
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            let imm12 = ((insn >> 10) & 0xFFF) as u16;
            let sh = (insn >> 22) & 1;
            if is_fs[rn] && sh == 0 && imm12 > 0 && imm12 <= 0x20 && imm12 & 3 == 0 {
                lock_cands.entry(imm12).or_insert(p);
            }
            is_fs[rd] = is_fs[rn];
        } else if let Some((rt, rt2)) = ldp_targets(insn) {
            is_fs[rt as usize] = false;
            is_fs[rt2 as usize] = false;
        } else if (insn & 0xFF80_0000) == 0xA900_0000 {
            // 64-bit signed-offset `stp`/`ldp xT1, xT2, [xN, #imm]`.
            let rn = ((insn >> 5) & 0x1F) as usize;
            if is_fs[rn] {
                let imm7 = ((insn >> 15) & 0x7F) as i16;
                let signed = if imm7 & 0x40 != 0 { imm7 - 0x80 } else { imm7 };
                let imm = signed * 8;
                if (0x10..=0x80).contains(&imm) && imm & 7 == 0 {
                    pwd_cands.entry(imm as u16).or_insert(p);
                }
            }
        } else if clobbers_rd(insn) {
            is_fs[(insn & 0x1F) as usize] = false;
        }
        p += 4;
    }

    let fs_lock = if lock_cands.len() == 1 {
        let (&off, &at) = lock_cands.iter().next().unwrap();
        Some(Derived {
            offset: off,
            evidence: vec![("set_fs_pwd".to_string(), at)],
            kcfi_hashes: Vec::new(),
        })
    } else {
        None
    };

    let min_pwd = fs_lock
        .as_ref()
        .map_or(0x10, |d| d.offset.saturating_add(8));
    let fs_pwd = if pwd_cands.len() == 1 {
        let (&off, &at) = pwd_cands.iter().next().unwrap();
        if off >= min_pwd {
            Some(Derived {
                offset: off,
                evidence: vec![("set_fs_pwd".to_string(), at)],
                kcfi_hashes: Vec::new(),
            })
        } else {
            None
        }
    } else {
        None
    };

    (fs_pwd, fs_lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test fixtures provide no symbol table: upper scan bound falls back to MAX_WINDOW.
    fn no_next(_: usize) -> Option<usize> {
        None
    }

    /// Empty table of settled slots for adjudication.
    const NO_SETTLED: [Option<u16>; OFFSET_SLOT_COUNT] = [None; OFFSET_SLOT_COUNT];

    fn emit(buf: &mut [u8], at: usize, insn: u32) {
        buf[at..at + 4].copy_from_slice(&insn.to_le_bytes());
    }

    /// `mrs xN, SP_EL0`
    fn mrs_sp_el0(n: u8) -> u32 {
        0xD538_4100 | n as u32
    }

    /// `ldr xT,[xN,#imm]`
    fn ldr_x(rt: u8, rn: u8, imm: u16) -> u32 {
        0xF940_0000 | (((imm / 8) as u32) << 10) | ((rn as u32) << 5) | rt as u32
    }

    /// `ldr wT,[xN,#imm]`
    fn ldr_w(rt: u8, rn: u8, imm: u16) -> u32 {
        0xB940_0000 | (((imm / 4) as u32) << 10) | ((rn as u32) << 5) | rt as u32
    }

    /// `str xT,[xN,#imm]`
    fn str_x(rt: u8, rn: u8, imm: u16) -> u32 {
        0xF900_0000 | (((imm / 8) as u32) << 10) | ((rn as u32) << 5) | rt as u32
    }

    /// `mov xD, xM`
    fn mov_x(rd: u8, rm: u8) -> u32 {
        0xAA00_03E0 | ((rm as u32) << 16) | rd as u32
    }

    /// `add xD, xN, #imm`.
    ///
    /// `imm12` is a **raw** byte count, unlike `ldr`/`str` which scale by 8 or 4.
    /// On device, `add x1, x19, #0x830` encodes as `9120c261` (`sh=0`, `imm12=0x830`).
    fn add_imm(rd: u8, rn: u8, imm: u16) -> u32 {
        let (imm12, sh) = if imm < 4096 {
            (imm as u32, 0u32)
        } else {
            ((imm as u32) >> 12, 1u32)
        };
        0x9100_0000 | (sh << 22) | (imm12 << 10) | ((rn as u32) << 5) | rd as u32
    }

    /// `bl #off` (byte offset relative to current instruction; must be 4-byte aligned).
    fn bl(off: i32) -> u32 {
        0x9400_0000 | ((off / 4) as u32 & 0x03FF_FFFF)
    }

    #[test]
    fn task_relative_load_is_rooted_at_sp_el0() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, ldr_x(8, 1, 0x820));
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].root, Root::Task);
        assert!(acc[0].chain.is_empty());
        assert_eq!(acc[0].offset, 0x820);
        assert_eq!(acc[0].width, Width::X);
    }

    #[test]
    fn entry_arguments_are_rooted_at_arg() {
        let mut buf = vec![0u8; 0x100];
        // No mrs: x0 is treated as an entry argument.
        emit(&mut buf, 0x00, ldr_x(8, 0, 0xc0));
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].root, Root::Arg(0));
        assert_eq!(acc[0].offset, 0xc0);
    }

    #[test]
    fn chained_load_records_depth_and_propagates() {
        // compat_ptr_ioctl pattern: ldr x8,[x0,#0xc0] ; ldr x8,[x8,#0x48]
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, ldr_x(8, 0, 0xc0));
        emit(&mut buf, 0x04, ldr_x(8, 8, 0x48));
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 2);
        assert_eq!(acc[0].chain, Vec::<u16>::new());
        assert_eq!(acc[0].offset, 0xc0);
        assert_eq!(acc[1].chain, vec![0xc0]);
        assert_eq!(acc[1].offset, 0x48);
    }

    #[test]
    fn mov_propagates_and_mov_from_zr_clears() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, mov_x(2, 1));
        emit(&mut buf, 0x08, ldr_x(8, 2, 0x818));
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].root, Root::Task);
        assert_eq!(acc[0].offset, 0x818);

        let mut buf2 = vec![0u8; 0x100];
        emit(&mut buf2, 0x00, mrs_sp_el0(1));
        emit(&mut buf2, 0x04, mov_x(3, 31)); // mov x3, xzr
        emit(&mut buf2, 0x08, ldr_x(8, 3, 0x818));
        assert!(trace(&buf2, 0, 0x40).is_empty());
    }

    #[test]
    fn word_load_uses_scale_four_and_does_not_become_pointer() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, mrs_sp_el0(8));
        emit(&mut buf, 0x04, ldr_x(8, 8, 0x820));
        emit(&mut buf, 0x08, ldr_w(9, 8, 0x08));
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 2);
        assert_eq!(acc[1].width, Width::W);
        assert_eq!(acc[1].offset, 0x08);
        assert_eq!(acc[1].chain, vec![0x820]);
    }

    #[test]
    fn add_imm_does_not_change_provenance() {
        // After `add x1, x19, #0x830`, x1 should still have the same provenance (taking an address is not dereferencing).
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, mov_x(19, 2));
        emit(&mut buf, 0x04, add_imm(1, 19, 0x830));
        emit(&mut buf, 0x08, ldr_x(8, 1, 0x10));
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].root, Root::Arg(2));
        assert!(acc[0].chain.is_empty());
    }

    /// Real-device `compat_ptr_ioctl` kCFI sequence, type hash `0xe01408cd`.
    fn write_kcfi(buf: &mut [u8], at: usize, reg: u8, hash: u32) {
        emit(buf, at, 0xB85F_C000 | ((reg as u32) << 5) | 16);
        emit(buf, at + 4, 0x7280_0000 | ((hash & 0xFFFF) << 5) | 17);
        emit(
            buf,
            at + 8,
            0x72A0_0000 | (((hash >> 16) & 0xFFFF) << 5) | 17,
        );
        emit(buf, at + 12, CMP_W16_W17);
        emit(buf, at + 16, 0xD430_4500);
        emit(buf, at + 20, 0xD63F_0000 | ((reg as u32) << 5));
    }

    #[test]
    fn extracts_kcfi_hash_from_structural_sequence() {
        let mut buf = vec![0u8; 0x100];
        write_kcfi(&mut buf, 0x20, 8, 0xe014_08cd);
        assert_eq!(kcfi_hash_after(&buf, 0x20, 8), Some(0xe014_08cd));
        // Clang 18–20 alternate kCFI `brk #0x8028` encoding.
        emit(&mut buf, 0x20 + 16, 0xD430_0500);
        assert_eq!(kcfi_hash_after(&buf, 0x20, 8), Some(0xe014_08cd));
    }

    #[test]
    fn valid_cap_full_set_accepts_41_to_48_bit_masks() {
        assert!(is_valid_cap_full_set(0x0000_01ff_ffff_ffff));
        assert!(is_valid_cap_full_set(0x0000_03ff_ffff_ffff));
        assert!(is_valid_cap_full_set(0x0000_ffff_ffff_ffff));
        assert!(!is_valid_cap_full_set(0));
        assert!(!is_valid_cap_full_set(0x0000_00ff_ffff_ffff));
        assert!(!is_valid_cap_full_set(0x0000_01ff_ffff_fffe));
    }

    #[test]
    fn scan_init_task_comm_finds_unique_swapper_fallback() {
        let mut buf = vec![0u8; 0x1000];
        let at = 0x830;
        buf[at..at + 10].copy_from_slice(b"swapper/0\0");
        assert_eq!(scan_init_task_comm(&buf, 0), Some(0x830));
    }

    #[test]
    fn rejects_call_without_kcfi_sequence() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD63F_0100); // blr x8
        assert_eq!(kcfi_hash_after(&buf, 0x20, 8), None);
    }

    #[test]
    fn ambiguity_within_one_anchor_fails() {
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, ldr_x(8, 1, 0x820));
        emit(&mut buf, 0x08, ldr_x(9, 1, 0x818));
        let rule = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["f"],
            adjudicate: None,
        };
        let resolve = |n: &str| (n == "f").then_some(0u64);
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::Ambiguous { .. })
        ));
    }

    #[test]
    fn two_anchors_with_same_offset_cross_validate() {
        let mut buf = vec![0u8; GAP * 3];
        emit(&mut buf, 0x000, mrs_sp_el0(1));
        emit(&mut buf, 0x004, ldr_x(8, 1, 0x820));
        emit(&mut buf, GAP, mrs_sp_el0(1));
        emit(&mut buf, GAP + 4, ldr_x(8, 1, 0x820));
        let rule = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 2,
            needs_kcfi: false,
            align: 8,
            anchors: &["a", "b"],
            adjudicate: None,
        };
        let resolve = |n: &str| match n {
            "a" => Some(0u64),
            "b" => Some(GAP as u64),
            _ => None,
        };
        let d =
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED).expect("both anchors agree");
        assert_eq!(d.offset, 0x820);
        assert_eq!(d.evidence.len(), 2);
    }

    #[test]
    fn single_source_fails_when_two_required() {
        let mut buf = vec![0u8; 0x400];
        emit(&mut buf, 0x000, mrs_sp_el0(1));
        emit(&mut buf, 0x004, ldr_x(8, 1, 0x820));
        let rule = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 2,
            needs_kcfi: false,
            align: 8,
            anchors: &["a", "b"],
            adjudicate: None,
        };
        let resolve = |n: &str| (n == "a").then_some(0u64);
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::SingleSource { .. })
        ));
    }

    /// Spacing between two anchors in fixtures: must exceed [`MAX_WINDOW`], otherwise instructions
    /// from anchor a would fall into anchor b's window and single-anchor `Ambiguous` would mask cross-anchor `Conflict`.
    const GAP: usize = MAX_WINDOW * 2;

    #[test]
    fn conflicting_offsets_across_anchors_fail() {
        let mut buf = vec![0u8; GAP * 3];
        emit(&mut buf, 0x000, mrs_sp_el0(1));
        emit(&mut buf, 0x004, ldr_x(8, 1, 0x820));
        emit(&mut buf, GAP, mrs_sp_el0(1));
        emit(&mut buf, GAP + 4, ldr_x(8, 1, 0x830));
        let rule = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 2,
            needs_kcfi: false,
            align: 8,
            anchors: &["a", "b"],
            adjudicate: None,
        };
        let resolve = |n: &str| match n {
            "a" => Some(0u64),
            "b" => Some(GAP as u64),
            _ => None,
        };
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::Conflict { .. })
        ));
    }

    #[test]
    fn unaligned_offset_fails() {
        // 4-byte-width slot requiring 8-byte alignment -> 0x0c must be rejected.
        let mut buf = vec![0u8; 0x400];
        emit(&mut buf, 0x000, mrs_sp_el0(1));
        emit(&mut buf, 0x004, ldr_x(8, 1, 0x820));
        emit(&mut buf, 0x008, ldr_w(9, 8, 0x0c));
        let rule = Rule {
            slot: OffsetSlot::CredUid,
            shape: Shape::Access {
                root: Root::Task,
                depth: 1,
                width: Width::W,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: None,
        };
        let resolve = |_: &str| Some(0u64);
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::Unaligned { .. })
        ));
    }

    #[test]
    fn missing_kcfi_sequence_fails() {
        let mut buf = vec![0u8; 0x400];
        emit(&mut buf, 0x000, ldr_x(8, 0, 0xc0));
        emit(&mut buf, 0x004, ldr_x(8, 8, 0x48));
        emit(&mut buf, 0x008, 0xD63F_0100); // blr x8, without kCFI
        let rule = Rule {
            slot: OffsetSlot::FopUnlockedIoctl,
            shape: Shape::Access {
                root: Root::Arg(0),
                depth: 1,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: true,
            align: 8,
            anchors: &["a"],
            adjudicate: None,
        };
        let resolve = |_: &str| Some(0u64);
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::NoKcfiSequence { .. })
        ));
    }

    #[test]
    fn kcfi_hash_mismatch_across_call_sites_fails() {
        let mut buf = vec![0u8; 0x400];
        emit(&mut buf, 0x000, ldr_x(8, 0, 0xc0));
        emit(&mut buf, 0x004, ldr_x(8, 8, 0x48));
        write_kcfi(&mut buf, 0x008, 8, 0xe014_08cd);
        emit(&mut buf, 0x100, ldr_x(8, 0, 0xc0));
        emit(&mut buf, 0x104, ldr_x(8, 8, 0x48));
        write_kcfi(&mut buf, 0x108, 8, 0xdead_beef);
        let rule = Rule {
            slot: OffsetSlot::FopUnlockedIoctl,
            shape: Shape::Access {
                root: Root::Arg(0),
                depth: 1,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: true,
            align: 8,
            anchors: &["a", "b"],
            adjudicate: None,
        };
        let resolve = |n: &str| match n {
            "a" => Some(0u64),
            "b" => Some(0x100u64),
            _ => None,
        };
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::KcfiHashMismatch { .. })
        ));
    }

    #[test]
    fn store_after_call_finds_timestamp_write() {
        // bl ktime_get ; str x0,[x20,#0x758]
        let mut buf = vec![0u8; 0x400];
        emit(&mut buf, 0x00, bl(0x100));
        emit(&mut buf, 0x04, str_x(0, 20, 0x758));
        let rule = Rule {
            slot: OffsetSlot::TaskStartTime,
            shape: Shape::StoreAfterCall {
                callees: &["ktime_get"],
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["copy_process"],
            adjudicate: None,
        };
        let resolve = |n: &str| match n {
            "copy_process" => Some(0u64),
            "ktime_get" => Some(0x100u64),
            _ => None,
        };
        let d = derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED)
            .expect("should find the timestamp write site");
        assert_eq!(d.offset, 0x758);
    }

    #[test]
    fn add_imm_shape_finds_comm_offset() {
        // __get_task_comm pattern: mov x19, x2 ; add x1, x19, #0x830
        let mut buf = vec![0u8; 0x400];
        emit(&mut buf, 0x00, mov_x(19, 2));
        emit(&mut buf, 0x04, add_imm(1, 19, 0x830));
        let rule = Rule {
            slot: OffsetSlot::TaskComm,
            shape: Shape::AddImm { root: Root::Arg(2) },
            min_sources: 1,
            needs_kcfi: false,
            align: 1,
            anchors: &["__get_task_comm"],
            adjudicate: None,
        };
        let resolve = |_: &str| Some(0u64);
        let d = derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED)
            .expect("should find the comm address");
        assert_eq!(d.offset, 0x830);
    }

    #[test]
    fn fn_end_truncates_at_next_code_symbol() {
        // A fixed `0x2000` window would scan into adjacent functions: `__arm64_sys_getuid` and
        // `__arm64_sys_geteuid` are only 36 B apart. The upper bound must stop at the next code symbol.
        let payload = vec![0u8; 0x8000];
        let next = |addr: usize| (addr == 0x1000).then_some(0x1024usize);
        assert_eq!(fn_end(&payload, &next, 0x1000), 0x1024);
        // No next symbol from symbol table: fall back to `MAX_WINDOW`.
        assert_eq!(fn_end(&payload, &no_next, 0x1000), 0x1000 + MAX_WINDOW);
        // Next symbol beyond window: still capped at `MAX_WINDOW`.
        let far = |_: usize| Some(0x9000usize);
        assert_eq!(fn_end(&payload, &far, 0x1000), 0x1000 + MAX_WINDOW);
        // Same-address alias (`next == start`) does not count as a boundary.
        let alias = |_: usize| Some(0x1000usize);
        assert_eq!(fn_end(&payload, &alias, 0x1000), 0x1000 + MAX_WINDOW);
    }

    #[test]
    fn bl_clobbers_caller_saved_registers() {
        // `bl` clobbers x0-x17; without clearing them, stale provenance would produce false observations after the call.
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, bl(0x40)); // bl 0x44
        emit(&mut buf, 0x08, ldr_x(8, 1, 0x820)); // x1 was clobbered by the call
        assert!(trace(&buf, 0, 0x40).is_empty());

        // Without `bl`, the same sequence should still produce an observation.
        let mut buf2 = vec![0u8; 0x200];
        emit(&mut buf2, 0x00, mrs_sp_el0(1));
        emit(&mut buf2, 0x04, ldr_x(8, 1, 0x820));
        assert_eq!(trace(&buf2, 0, 0x40).len(), 1);
    }

    #[test]
    fn word_load_clears_destination_provenance() {
        // `ldr wT` result is not a pointer; failing to clear `xT` would make a subsequent `ldr x?,[xT,#imm]` treat it as an object.
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, ldr_x(8, 1, 0x820)); // x8 = task->cred
        emit(&mut buf, 0x08, ldr_w(8, 8, 0x08)); // w8 = cred->uid (clears x8 provenance)
        emit(&mut buf, 0x0c, ldr_x(9, 8, 0x40)); // must not produce an observation
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 2);
        assert!(acc.iter().all(|a| a.rt != 9));
    }

    #[test]
    fn adrp_clobbers_destination_provenance() {
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        // `adrp x1, #0`: `Rd` is in bits 4:0 (not bits 9:5, which is `Rn`).
        emit(&mut buf, 0x04, 0x9000_0000 | 1);
        emit(&mut buf, 0x08, ldr_x(8, 1, 0x820));
        assert!(trace(&buf, 0, 0x40).is_empty());
    }

    #[test]
    fn offset_from_adjudication_picks_the_only_match() {
        // `TaskRealCred` candidates {0x818, 0x820}, `cred` settled at 0x820 -> pick 0x818 (delta 8).
        let mut cands = BTreeMap::new();
        cands.insert(0x818u16, 0x10usize);
        cands.insert(0x820u16, 0x20usize);
        let mut settled: [Option<u16>; OFFSET_SLOT_COUNT] = [None; OFFSET_SLOT_COUNT];
        settled[OffsetSlot::TaskCred.index()] = Some(0x820);
        let adj = Adjudicate::OffsetFrom {
            from: OffsetSlot::TaskCred,
            delta: 8,
        };
        let pick = adjudicate(&[], &adj, &cands, &|_| None, &settled);
        assert_eq!(pick, vec![0x818]);
    }

    #[test]
    fn static_u64_adjudication_matches_cap_full_set() {
        let mut payload = vec![0u8; 0x100];
        payload[0x40..0x48].copy_from_slice(&0x0000_01ff_ffff_ffffu64.to_le_bytes());
        let mut cands = BTreeMap::new();
        cands.insert(0x40u16, 0x10usize);
        cands.insert(0x90u16, 0x20usize);
        let adj = Adjudicate::StaticU64 {
            base: "init_cred",
            expect: 0x0000_01ff_ffff_ffff,
        };
        let resolve = |n: &str| (n == "init_cred").then_some(0u64);
        let pick = adjudicate(&payload, &adj, &cands, &resolve, &NO_SETTLED);
        assert_eq!(pick, vec![0x40]);
    }

    #[test]
    fn adjudication_with_no_match_returns_none() {
        let mut cands = BTreeMap::new();
        cands.insert(0x620u16, 0x10usize);
        let mut settled: [Option<u16>; OFFSET_SLOT_COUNT] = [None; OFFSET_SLOT_COUNT];
        settled[OffsetSlot::TaskCred.index()] = Some(0x820);
        let adj = Adjudicate::OffsetFrom {
            from: OffsetSlot::TaskCred,
            delta: 8,
        };
        assert!(adjudicate(&[], &adj, &cands, &|_| None, &settled).is_empty());
    }

    #[test]
    fn kcfi_hash_requires_matching_base_register() {
        // `ldur w16,[x8,#-4]` while the target pointer is in x9: not the same call site, must reject.
        let mut buf = vec![0u8; 0x100];
        write_kcfi(&mut buf, 0x20, 8, 0xe014_08cd);
        assert_eq!(kcfi_hash_after(&buf, 0x20, 9), None);
        assert_eq!(kcfi_hash_after(&buf, 0x20, 8), Some(0xe014_08cd));
    }

    #[test]
    fn kcfi_hash_accepts_movz_and_movn_forms() {
        // Clang chooses movz / movk / movn based on hash bit patterns; matching only movk would false-fail across versions.
        // movz w17,#0x08cd ; movk w17,#0xe014,lsl #16
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, 0xB85F_C110); // ldur w16,[x8,#-4]
        emit(&mut buf, 0x04, 0x5280_0000 | (0x08cd << 5) | 17); // movz w17,#0x8cd
        emit(&mut buf, 0x08, 0x72A0_0000 | (0xe014 << 5) | 17); // movk w17,#0xe014,lsl16
        emit(&mut buf, 0x0c, CMP_W16_W17);
        emit(&mut buf, 0x10, 0xD430_4500);
        assert_eq!(kcfi_hash_after(&buf, 0x00, 8), Some(0xe014_08cd));

        // movn w17,#0x0,lsl #16 -> upper half all 1s; then movk lower half.
        let mut buf2 = vec![0u8; 0x100];
        emit(&mut buf2, 0x00, 0xB85F_C110);
        emit(&mut buf2, 0x04, 0x1280_0011); // movn w17,#0
        emit(&mut buf2, 0x08, 0x7280_0000 | (0x08cd << 5) | 17); // movk w17,#0x8cd
        emit(&mut buf2, 0x0c, CMP_W16_W17);
        emit(&mut buf2, 0x10, 0xD430_4500);
        assert_eq!(kcfi_hash_after(&buf2, 0x00, 8), Some(0xffff_08cd));
    }

    #[test]
    fn add_imm_with_shift_is_decoded() {
        // `add x1, x19, #0x830, lsl #12` (`sh=1`) must be recognized; locking `sh` in the mask would miss it.
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x00, mov_x(19, 2));
        emit(
            &mut buf,
            0x04,
            0x9100_0000 | (1 << 22) | (0x83 << 10) | (19 << 5) | 1,
        );
        let acc = trace(&buf, 0, 0x40);
        // `add` propagates provenance without emitting a memory access; assert it does not falsely clear provenance.
        assert!(acc.is_empty());
    }

    #[test]
    fn movz_x_clears_destination_provenance() {
        // `movz` has `sf` at bit 31: locking `sf == 0` in the mask would miss all 64-bit `movz xD`,
        // leaving stale provenance in `xD` to produce false observations.
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, 0xD280_0020); // movz x0, #1
        emit(&mut buf, 0x08, ldr_x(8, 0, 0x820));
        assert!(trace(&buf, 0, 0x40).is_empty());

        // 32-bit form must also clear provenance.
        let mut buf2 = vec![0u8; 0x200];
        emit(&mut buf2, 0x00, mrs_sp_el0(1));
        emit(&mut buf2, 0x04, 0x5280_0020); // movz w0, #1
        emit(&mut buf2, 0x08, ldr_x(8, 0, 0x820));
        assert!(trace(&buf2, 0, 0x40).is_empty());

        // 64-bit forms of `movn` / `movk` must also clear provenance.
        for insn in [0x9280_0000u32, 0xF280_0020] {
            let mut b = vec![0u8; 0x200];
            emit(&mut b, 0x00, mrs_sp_el0(1));
            emit(&mut b, 0x04, insn);
            emit(&mut b, 0x08, ldr_x(8, 0, 0x820));
            assert!(trace(&b, 0, 0x40).is_empty(), "insn 0x{insn:08x}");
        }
    }

    #[test]
    fn ldp_clears_both_target_registers() {
        // `ldp xT1, xT2, [...]` overwrites two registers at once; clearing only `Rt` leaves stale provenance in `Rt2`.
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        emit(&mut buf, 0x04, mov_x(2, 1));
        // ldp x8, x9, [sp, #16]
        emit(
            &mut buf,
            0x08,
            0xA940_0000 | (16 << 15) | (9 << 10) | (31 << 5) | 8,
        );
        emit(&mut buf, 0x0c, ldr_x(10, 8, 0x820)); // x8 should be cleared
        emit(&mut buf, 0x10, ldr_x(11, 9, 0x820)); // x9 should be cleared
        assert!(trace(&buf, 0, 0x40).is_empty());
    }

    #[test]
    fn stp_does_not_clear_source_registers() {
        // `stp` only writes memory and does not modify registers; misclassifying it as a clobber would wipe valid provenance.
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x00, mrs_sp_el0(1));
        // stp x1, x2, [sp, #-16]! (pre-index writeback form)
        emit(&mut buf, 0x04, 0xA980_0000 | (2 << 10) | (31 << 5) | 1);
        emit(&mut buf, 0x08, ldr_x(8, 1, 0x820)); // x1 provenance must remain intact
        let acc = trace(&buf, 0, 0x40);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].offset, 0x820);
        assert_eq!(acc[0].root, Root::Task);
    }

    #[test]
    fn ldp_targets_rejects_stp_and_accepts_all_ldp_forms() {
        // All 6 ldp forms (32/64-bit x no-wb/post-index/pre-index) must be recognized.
        for base in [
            0x2940_0000u32, // ldp w, no-wb
            0xA940_0000,    // ldp x, no-wb
            0x28C0_0000,    // ldp w, post-index
            0xA8C0_0000,    // ldp x, post-index
            0x29C0_0000,    // ldp w, pre-index
            0xA9C0_0000,    // ldp x, pre-index
        ] {
            assert!(
                ldp_targets(base | (9 << 10) | 8).is_some(),
                "ldp 0x{base:08x} should be recognised"
            );
        }
        // Corresponding stp forms must all be excluded.
        for base in [
            0x2900_0000u32, // stp w, no-wb
            0xA900_0000,    // stp x, no-wb
            0x2880_0000,    // stp w, post-index
            0xA880_0000,    // stp x, post-index
            0x2980_0000,    // stp w, pre-index
            0xA980_0000,    // stp x, pre-index
        ] {
            assert_eq!(
                ldp_targets(base | (9 << 10) | 8),
                None,
                "stp 0x{base:08x} must be excluded"
            );
        }
        // Other instructions must not be matched (including SIMD ldp q0,q1).
        for insn in [
            0xF940_0420u32, // ldr x0,[x1,#8]
            0xF900_0420,    // str x0,[x1,#8]
            0xB85F_C110,    // ldur w16,[x8,#-4]
            0xD538_4101,    // mrs x1, sp_el0
            0x9120_C261,    // add x1,x19,#0x830
            0xAA01_03E2,    // mov x2,x1
            0x9400_0000,    // bl
            0xD65F_03C0,    // ret
            0xD503_201F,    // nop
            0x4C40_7000,    // ldp q0,q1 (SIMD)
            0x4CC0_7000,    // ldp q0,q1 (SIMD, pre-index)
        ] {
            assert_eq!(
                ldp_targets(insn),
                None,
                "0x{insn:08x} must not be mistaken for ldp"
            );
        }
        // (Rt, Rt2) decoded correctly.
        assert_eq!(
            ldp_targets(0xA940_0000 | (9 << 10) | (31 << 5) | 8),
            Some((8, 9))
        );
    }

    #[test]
    fn schedule_orders_dependency_before_dependent() {
        // In the rule table `TaskRealCred` depends on `TaskCred`; must sort properly even if reversed.
        let dep = Rule {
            slot: OffsetSlot::TaskRealCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: Some(Adjudicate::OffsetFrom {
                from: OffsetSlot::TaskCred,
                delta: 8,
            }),
        };
        let base = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: None,
        };
        // Dependent first (reverse order) must still sort into the right order.
        let rules = [dep.clone(), base.clone()];
        let (ordered, acyclic) = schedule(&rules);
        assert!(acyclic);
        assert_eq!(ordered[0].slot, OffsetSlot::TaskCred);
        assert_eq!(ordered[1].slot, OffsetSlot::TaskRealCred);
        // Forward order also holds.
        let rules2 = [base, dep];
        let (ordered2, acyclic2) = schedule(&rules2);
        assert!(acyclic2);
        assert_eq!(ordered2[0].slot, OffsetSlot::TaskCred);
    }

    #[test]
    fn schedule_handles_two_level_chain() {
        // A <- B <- C three-level chain, rules supplied in completely reversed order.
        let mk = |slot: OffsetSlot, from: Option<OffsetSlot>| Rule {
            slot,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: from.map(|from| Adjudicate::OffsetFrom { from, delta: 8 }),
        };
        let a = mk(OffsetSlot::TaskCred, None);
        let b = mk(OffsetSlot::TaskRealCred, Some(OffsetSlot::TaskCred));
        let c = mk(OffsetSlot::CredUid, Some(OffsetSlot::TaskRealCred));
        let rules = [c, b, a];
        let (ordered, acyclic) = schedule(&rules);
        assert!(acyclic);
        let pos = |s: OffsetSlot| ordered.iter().position(|r| r.slot == s).unwrap();
        assert!(pos(OffsetSlot::TaskCred) < pos(OffsetSlot::TaskRealCred));
        assert!(pos(OffsetSlot::TaskRealCred) < pos(OffsetSlot::CredUid));
    }

    #[test]
    fn schedule_reports_cyclic_dependency() {
        let mk = |slot: OffsetSlot, from: OffsetSlot| Rule {
            slot,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: Some(Adjudicate::OffsetFrom { from, delta: 8 }),
        };
        let a = mk(OffsetSlot::TaskCred, OffsetSlot::TaskRealCred);
        let b = mk(OffsetSlot::TaskRealCred, OffsetSlot::TaskCred);
        let rules = [a, b];
        let (_, acyclic) = schedule(&rules);
        assert!(!acyclic, "mutual dependencies must report a cycle");
    }

    /// Laid out in **real-device order**: candidate `at` is the `ldr`, with argument setup **after** it.
    ///
    /// Real-device `__fput` `fasync` chain (starting at `0x3bec7c`):
    /// `ldr x8,[x19,#0xc0]` -> `ldr x8,[x8,#0x88]` (**candidate at**) -> `cbz` ->
    /// `mov w0,#-1` -> `mov x1,x19` -> `mov w2,wzr` -> kCFI -> `blr x8`.
    /// Older tests placed `movn` **before** `at`, opposite to real devices, masking a scan-direction bug.
    fn write_fasync_chain(buf: &mut [u8], at: usize) {
        emit(buf, at, ldr_x(8, 8, 0x88)); // candidate at: f_op->fasync
        emit(buf, at + 4, 0xB4FF_F268); // cbz x8, ...
        emit(buf, at + 8, 0x1280_0000); // mov w0, #-1
        emit(buf, at + 12, mov_x(1, 0)); // mov x1, x0 (file)
        emit(buf, at + 16, 0x2A1F_03E2); // mov w2, wzr
        write_kcfi(buf, at + 20, 8, 0x0259_E934);
    }

    /// Real-device `release` chain: `mov x0,xN` / `mov x1,xN` followed directly by kCFI + `blr`, without `mov w0,#-1`.
    fn write_release_chain(buf: &mut [u8], at: usize) {
        emit(buf, at, ldr_x(8, 8, 0x78)); // candidate at: f_op->release
        emit(buf, at + 4, 0xB400_0148); // cbz x8, ...
        emit(buf, at + 8, mov_x(0, 2)); // mov x0, x2 (inode)
        emit(buf, at + 12, mov_x(1, 0)); // mov x1, x0 (file)
        write_kcfi(buf, at + 16, 8, 0x8F07_CA55);
    }

    #[test]
    fn exclude_w0_minus_one_picks_release_over_fasync() {
        let mut payload = vec![0u8; 0x200];
        write_release_chain(&mut payload, 0x40);
        write_fasync_chain(&mut payload, 0x80);
        let mut cands = BTreeMap::new();
        cands.insert(0x78u16, 0x40usize);
        cands.insert(0x88u16, 0x80usize);
        let pick = adjudicate(
            &payload,
            &Adjudicate::ExcludeW0MinusOne,
            &cands,
            &|_| None,
            &NO_SETTLED,
        );
        assert_eq!(
            pick,
            vec![0x78],
            "the release chain has no mov w0,#-1, so it must be selected"
        );
    }

    #[test]
    fn fasync_detection_scans_forward_not_backward() {
        // Scan direction regression: argument setup follows `at`; scanning backward would never find it.
        let mut payload = vec![0u8; 0x200];
        write_fasync_chain(&mut payload, 0x40);
        assert!(is_fasync_call(&payload, 0x40, Root::Arg(0)));
        // Moving `mov w0,#-1` before `at` must not match (proves scanning is indeed forward).
        let mut backward = vec![0u8; 0x200];
        emit(&mut backward, 0x30, 0x1280_0000);
        emit(&mut backward, 0x40, ldr_x(8, 8, 0x88));
        assert!(!is_fasync_call(&backward, 0x40, Root::Arg(0)));
    }

    #[test]
    fn fasync_detection_accepts_alternative_minus_one_encodings() {
        // Feature A covers three legal encodings of `-1`.
        //
        // `orr w0, wzr, #-1` (`0x3200_7FE0`) is **not** included: it is an illegal reserved ARM64
        // encoding (`orr` bitmask immediates require `imms != 0x3F`, since all-ones cannot be formed
        // by rotating a 64-bit element), so compilers never emit it. The legal alternative is `sub w0, wzr, #1`.
        for insn in [0x1280_0000u32, 0x9280_0000, 0x5100_07E0] {
            let mut payload = vec![0u8; 0x100];
            emit(&mut payload, 0x20, ldr_x(8, 8, 0x88));
            emit(&mut payload, 0x24, insn);
            emit(&mut payload, 0x28, 0xD63F_0100); // blr x8
            assert!(
                is_fasync_call(&payload, 0x20, Root::Arg(0)),
                "0x{insn:08x} should be judged as -1"
            );
        }
    }

    #[test]
    fn fasync_feature_b_works_with_callee_saved_registers() {
        // Real-device `__fput` uses `mov x1, x19` (`x19` is callee-saved).
        // The original implementation hardcoded `rm < 8`, so Feature B **never** matched in such functions
        // and relied solely on Feature A; unit tests using `mov x1, x0` masked this issue.
        let mut payload = vec![0u8; 0x100];
        emit(&mut payload, 0x20, ldr_x(8, 8, 0x88)); // candidate at
        emit(&mut payload, 0x24, mov_x(19, 0)); // mov x19, x0 (file -> callee-saved)
        emit(&mut payload, 0x28, mov_x(1, 19)); // mov x1, x19
        emit(&mut payload, 0x2c, 0x2A1F_03E2); // mov w2, wzr
        emit(&mut payload, 0x30, 0xD63F_0100); // blr x8
        assert!(
            is_fasync_call(&payload, 0x20, Root::Arg(0)),
            "feature B must hit when file travels in a callee-saved register"
        );

        // Propagation chain broken mid-way: after x19 is overwritten, x1 no longer holds file.
        let mut payload2 = vec![0u8; 0x100];
        emit(&mut payload2, 0x20, ldr_x(8, 8, 0x88));
        emit(&mut payload2, 0x24, mov_x(19, 0));
        emit(&mut payload2, 0x28, 0xD280_0000 | 19); // movz x19, #0 (clears provenance)
        emit(&mut payload2, 0x2c, mov_x(1, 19));
        emit(&mut payload2, 0x30, 0x2A1F_03E2);
        emit(&mut payload2, 0x34, 0xD63F_0100);
        assert!(
            !is_fasync_call(&payload2, 0x20, Root::Arg(0)),
            "feature B must not hit once the source is corrupted"
        );
    }

    #[test]
    fn fasync_detection_falls_back_to_w2_zero_and_x1_file() {
        // Feature B: fallback when `-1` uses an unconventional encoding, relying on `w2 == 0` and `x1` from file.
        let mut payload = vec![0u8; 0x100];
        emit(&mut payload, 0x20, ldr_x(8, 8, 0x88));
        emit(&mut payload, 0x24, mov_x(1, 0)); // mov x1, x0 (x0 = file)
        emit(&mut payload, 0x28, 0x2A1F_03E2); // mov w2, wzr
        emit(&mut payload, 0x2c, 0xD63F_0100);
        assert!(is_fasync_call(&payload, 0x20, Root::Arg(0)));

        // Only `w2 == 0` without `x1` coming from file: insufficient to classify.
        let mut payload2 = vec![0u8; 0x100];
        emit(&mut payload2, 0x20, ldr_x(8, 8, 0x88));
        emit(&mut payload2, 0x24, 0x2A1F_03E2);
        emit(&mut payload2, 0x28, 0xD63F_0100);
        assert!(!is_fasync_call(&payload2, 0x20, Root::Arg(0)));
    }

    #[test]
    fn fasync_detection_stops_at_call_boundary() {
        // Stops at `bl` / `blr` / `ret` and does not scan past the call site.
        let mut payload = vec![0u8; 0x100];
        emit(&mut payload, 0x20, ldr_x(8, 8, 0x88));
        emit(&mut payload, 0x24, 0x9400_0000); // bl (movn appears only after it)
        emit(&mut payload, 0x28, 0x1280_0000);
        assert!(!is_fasync_call(&payload, 0x20, Root::Arg(0)));
    }

    #[test]
    fn anchor_out_of_range_fails() {
        let buf = vec![0u8; 0x100];
        let rule = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: None,
        };
        let resolve = |_: &str| Some(0x1000u64);
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::AnchorOutOfRange { .. })
        ));
    }

    #[test]
    fn no_evidence_when_shape_never_matches() {
        let buf = vec![0u8; 0x400];
        let rule = Rule {
            slot: OffsetSlot::TaskCred,
            shape: Shape::Access {
                root: Root::Task,
                depth: 0,
                width: Width::X,
                is_store: false,
            },
            min_sources: 1,
            needs_kcfi: false,
            align: 8,
            anchors: &["a"],
            adjudicate: None,
        };
        let resolve = |_: &str| Some(0u64);
        assert!(matches!(
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED),
            Err(InsnError::NoEvidence { .. })
        ));
    }

    #[test]
    fn ldrsw_derives_task_seccomp_mode_offset() {
        let mut buf = vec![0u8; 64];
        emit(&mut buf, 0, 0xd538_4108); // mrs x8, SP_EL0
        emit(&mut buf, 4, 0xb988_e900); // ldrsw x0, [x8, #0x8e8]
        emit(&mut buf, 8, 0xd65f_03c0); // ret
        let rule = rules()
            .into_iter()
            .find(|r| r.slot == OffsetSlot::TaskSeccompMode)
            .expect("TaskSeccompMode rule");
        let resolve = |name: &str| (name == "prctl_get_seccomp").then_some(0u64);
        let derived =
            derive_one(&buf, &rule, &resolve, &no_next, &NO_SETTLED).expect("should derive 0x8e8");
        assert_eq!(derived.offset, 0x8e8);
    }

    #[test]
    fn derives_task_fs_and_fs_pwd_lock_offsets() {
        // TaskFs via StaticSymPtr adjudication against init_task/init_fs.
        let mut buf = vec![0u8; 0x1000];
        emit(&mut buf, 0x00, mrs_sp_el0(8));
        emit(&mut buf, 0x04, ldr_x(9, 8, 0x620)); // unrelated task field
        emit(&mut buf, 0x08, ldr_x(10, 8, 0x858)); // TaskFs
        emit(&mut buf, 0x0c, RET_X30);
        // Place init_task at 0x200: +TaskCred(0x820) -> init_cred VA 0xffffffc0_8001_0000,
        // +TaskFs(0x858) -> init_fs VA 0xffffffc0_8002_0000.
        buf[0x200 + 0x820..0x200 + 0x828].copy_from_slice(&0xffff_ffc0_8001_0000u64.to_le_bytes());
        buf[0x200 + 0x858..0x200 + 0x860].copy_from_slice(&0xffff_ffc0_8002_0000u64.to_le_bytes());
        let resolve = |name: &str| match name {
            "__arm64_sys_umask" => Some(0u64),
            "init_task" => Some(0x200u64),
            "init_cred" => Some(0x0001_0000u64),
            "init_fs" => Some(0x0002_0000u64),
            _ => None,
        };
        let mut settled = NO_SETTLED;
        settled[OffsetSlot::TaskCred.index()] = Some(0x820);
        let rule = rules()
            .into_iter()
            .find(|r| r.slot == OffsetSlot::TaskFs)
            .expect("TaskFs rule");
        let derived = derive_one(&buf, &rule, &resolve, &no_next, &settled)
            .expect("should derive TaskFs=0x858");
        assert_eq!(derived.offset, 0x858);

        // FsLock / FsPwd from set_fs_pwd(struct fs *fs, ...).
        let mut fs_buf = vec![0u8; 0x200];
        emit(&mut fs_buf, 0x00, mov_x(19, 0)); // mov x19, x0 (fs)
        emit(&mut fs_buf, 0x04, add_imm(8, 19, 0x4)); // &fs->lock
                                                      // ldp x8, x9, [x19, #0x28]
        let ldp_28 = 0xA940_0000 | ((0x28 / 8) << 15) | (9 << 10) | (19 << 5) | 8;
        emit(&mut fs_buf, 0x08, ldp_28);
        // stp x8, x9, [x19, #0x28]
        let stp_28 = 0xA900_0000 | ((0x28 / 8) << 15) | (9 << 10) | (19 << 5) | 8;
        emit(&mut fs_buf, 0x0c, stp_28);
        emit(&mut fs_buf, 0x10, RET_X30);
        let fs_resolve = |name: &str| (name == "set_fs_pwd").then_some(0u64);
        let (pwd, lock) = derive_fs_struct_offsets(&fs_buf, &fs_resolve, &no_next);
        assert_eq!(lock.expect("FsLock").offset, 0x4);
        assert_eq!(pwd.expect("FsPwd").offset, 0x28);
    }
}
