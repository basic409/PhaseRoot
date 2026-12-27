// SPDX-License-Identifier: GPL-2.0-only
//! Entry-point candidate screening: determine which cold-path functions can be
//! hijacked by the trampoline and how displaced prologue instructions must be replayed.
//!
//! This is the offline prerequisite for M2 (`docs/SPEC.md` §10.1/§10.2): purely static
//! analysis with zero bricking risk.
//!
//! # Hard constraints
//!
//! 1. **Replayable prologue shape**: The trampoline overwrites the first 8 bytes (two
//!    instructions) of the entry, so both instructions must either leave registers/flags
//!    untouched or be safely replayable verbatim. Any PC-relative instruction
//!    (`adrp`/`adr`/`b`/`bl`/`cbz`/`tbnz`/`ldr literal`) or unknown encoding is
//!    **rejected offline**—on trampoline return, `x10` points to the resume address and
//!    PC-relative targets computed from inside the trampoline would be wrong.
//! 2. **`paciasp` must be replayed in strict order**: `paciasp` signs `x30` using the
//!    **current `sp`** as modifier. The trampoline must restore `sp`/`x29`/`x30` to their
//!    original entry values before executing `paciasp`, and only then return to the
//!    function's subsequent `stp x29,x30,[sp,#-N]!`. Executing `paciasp` while the
//!    trampoline frame is still on the stack signs with the wrong modifier, causing
//!    `autiasp` to fail in the epilogue.
//! 3. **Avoid ftrace patch sites**: The kernel lists ftrace-patchable sites in
//!    `__start_mcount_loc .. __stop_mcount_loc`; if our overwritten range hits any entry,
//!    toggling ftrace will overwrite our trampoline with `nop`. On 6.1+, the kCFI type
//!    hash word sits at entry **-4** bytes; we **never** overwrite bytes before the entry.
//! 4. **Entry candidate pool** (`docs/SPEC.md` §10.4): `__arm64_sys_reboot` /
//!    `__arm64_sys_syslog` / `__arm64_sys_kexec_load` / `__arm64_sys_acct`.
//!    Selection criteria: not in `.init.text`, normal call rate < 1/min, stable symbol
//!    names across 5.10–6.6, and at least one 64-bit argument slot + one user pointer slot.
//!
//! # Real-device measurements (6.6.57-android15)
//!
//! `__arm64_sys_kexec_load` and `__arm64_sys_acct` are compiled into **ENOSYS stubs**
//! (`mov x0, #-38` + `ret`) and cannot be used as entries—stubs have no `pt_regs`
//! handling logic and cannot hand off after a trampoline hit. `reboot` and `syslog`
//! have `paciasp` + stack adjustment prologues, so `paciasp` must be replayed.
//!
//! `__start_mcount_loc` / `__stop_mcount_loc` do **not exist** in this image (either
//! `CONFIG_DYNAMIC_FTRACE` is disabled or another mechanism is used), so ftrace
//! avoidance falls back to "missing symbols = unverifiable" under fail-closed rules
//! rather than assuming "no ftrace risk".

use crate::kallsyms::Kallsyms;

/// Handling strategy for a displaced prologue instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replay {
    /// Does not modify registers or flags (`bti c` / `nop`); returning via `ret x10` suffices without replay.
    Noop,
    /// Must be replayed verbatim (`paciasp` / `str x30,[x18],#8` / stack adjustment).
    ///
    /// Replay ordering for `paciasp` is a hard constraint: the trampoline must restore
    /// `sp`/`x29`/`x30` to their original entry values before executing it.
    MustReplay,
    /// PC-relative or unknown encoding: reject the candidate offline.
    Reject,
}

/// Analysis result for a single displaced instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    /// Raw instruction encoding.
    pub raw: u32,
    /// Replay strategy.
    pub replay: Replay,
    /// Mnemonic (for reporting only).
    pub mnemonic: &'static str,
}

/// Screening verdict for an entry candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Usable: provides the replay classification for both prologue instructions.
    Usable {
        /// Overwritten range (payload offset `[start, start + 8)`).
        patch_at: usize,
        /// The two prologue instructions.
        prologue: [Insn; 2],
    },
    /// Rejected: provides the reason.
    Rejected {
        /// Reason for rejection.
        why: String,
    },
}

/// Entry candidate pool (`docs/SPEC.md` §10.4).
pub const ENTRY_CANDIDATES: [&str; 5] = [
    "__arm64_sys_openat",
    "__arm64_sys_reboot",
    "__arm64_sys_syslog",
    "__arm64_sys_kexec_load",
    "__arm64_sys_acct",
];

/// App-seccomp-safe syscall entry candidate pool (`entry_id` 10..=13, for portless direct connection).
pub const APP_DIRECT_CANDIDATES: [&str; 4] = [
    "__arm64_sys_mincore",
    "__arm64_sys_msync",
    "__arm64_sys_capget",
    "__arm64_sys_getpriority",
];

fn rd_u32(payload: &[u8], off: usize) -> Option<u32> {
    let b = payload.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Analyze the replay strategy for a single displaced instruction.
///
/// Classification follows the shape table in `docs/SPEC.md` §10.1; PC-relative instructions are always `Reject`.
pub fn classify(insn: u32) -> Insn {
    // `bti c` / `bti j` / `bti jc`: only affects the BTI state machine, leaving registers/flags untouched.
    if insn == 0xD503_245F {
        return Insn {
            raw: insn,
            replay: Replay::Noop,
            mnemonic: "bti c",
        };
    }
    if insn == 0xD503_249F || insn == 0xD503_24DF {
        return Insn {
            raw: insn,
            replay: Replay::Noop,
            mnemonic: "bti j/jc",
        };
    }
    // nop
    if insn == 0xD503_201F {
        return Insn {
            raw: insn,
            replay: Replay::Noop,
            mnemonic: "nop",
        };
    }
    // `paciasp` (0xD503_233F): must be replayed, and the trampoline stack frame must be popped first.
    if insn == 0xD503_233F {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "paciasp",
        };
    }
    // `pacibsp` (0xD503_237F): same family as `paciasp`, signing with key B.
    if insn == 0xD503_237F {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "pacibsp",
        };
    }
    // `str x30,[x18],#8` (shadow call stack push): must be replayed verbatim, or SCS becomes unbalanced.
    if insn == 0xF800_865E {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "str x30,[x18],#8",
        };
    }
    // `sub sp,sp,#imm` (immediate, 64-bit): safe to replay verbatim.
    if insn & 0xFF80_03FF == 0xD100_03FF {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "sub sp,sp,#imm",
        };
    }
    // `stp x29, x30, [sp, #-imm]!` (pre-indexed, 64-bit, **negative offset**).
    //
    // The mask must cover `Rt2` (bits 14:10) and the sign bit of `imm7` (bit 21):
    // checking only `Rt == x29` would misclassify `stp x29, x10, [sp, #-16]!` (`0xA9BF_2BFD`)
    // as the `x30` form—and `x10` is the exact register clobbered by `adr x10, #8`, so
    // allowing it would let the replay path read a clobbered register.
    //
    // `imm7` is signed 7-bit scaled by 8; bit 21 == 1 indicates a negative offset (stack push).
    if insn & 0xFFE0_7FFF == 0xA9A0_7BFD {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "stp x29,x30,[sp,#-imm]!",
        };
    }
    // `mov x29, sp`: establishes the frame record; safe to replay verbatim.
    if insn == 0x9100_03FD {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "mov x29,sp",
        };
    }
    // `mrs xN, sp_el0`: reads the current task pointer. Not PC-relative, no flags/memory
    // side effects; safe to replay verbatim. Needed by `find_task_by_vpid`, whose prologue
    // begins with `mrs x8, sp_el0; ldr x8, [x8, #imm]` on GKI 6.6.
    if insn & 0xFFFF_FFE0 == 0xD538_4100 {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "mrs xN,sp_el0",
        };
    }
    // `ldr xN/wN, [xM, #imm]` (unsigned offset, integer): relocatable load. Replaying it in
    // the stock trampoline yields the same value; it is rejected later if it reads x10.
    if insn & 0xFFC0_0000 == 0xF940_0000 {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "ldr xN,[xM,#imm]",
        };
    }
    if insn & 0xFFC0_0000 == 0xB940_0000 {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "ldr wN,[xM,#imm]",
        };
    }
    // `mov xD, xM` / `mov wD, wM` (ORR with XZR/WZR, no shift): register copy, no PC-relative
    // component. Kept for kernels whose `find_task_by_vpid` prologue starts with a register move.
    if insn & 0xFFE0_FFE0 == 0xAA00_03E0 {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "mov xD,xM",
        };
    }
    if insn & 0xFFE0_FFE0 == 0x2A00_03E0 {
        return Insn {
            raw: insn,
            replay: Replay::MustReplay,
            mnemonic: "mov wD,wM",
        };
    }

    // PC-relative instructions: on trampoline return `x10` holds the resume address, so
    // these instructions would compute wrong targets from inside the trampoline.
    //
    // Tighten the `adr` mask to `0x9F00_0000` (fixing bit 31 and `[28:24] == 10000`) to
    // prevent false positives on adjacent opcodes.
    if insn & 0x9F00_0000 == 0x1000_0000 {
        return Insn {
            raw: insn,
            replay: Replay::Reject,
            mnemonic: "adr",
        };
    }
    if insn & 0x9F00_0000 == 0x9000_0000 {
        return Insn {
            raw: insn,
            replay: Replay::Reject,
            mnemonic: "adrp",
        };
    }
    // b / bl / b.cond / cbz / cbnz / tbz / tbnz
    if insn & 0xFC00_0000 == 0x1400_0000 || insn & 0xFC00_0000 == 0x9400_0000 {
        return Insn {
            raw: insn,
            replay: Replay::Reject,
            mnemonic: "b/bl",
        };
    }
    if insn & 0xFF00_0000 == 0x5400_0000
        || insn & 0x7E00_0000 == 0x3400_0000
        || insn & 0x7E00_0000 == 0x3600_0000
    {
        return Insn {
            raw: insn,
            replay: Replay::Reject,
            mnemonic: "b.cond/cbz/tbz",
        };
    }
    // ldr literal (PC-relative load)
    if insn & 0x3B00_0000 == 0x1800_0000 {
        return Insn {
            raw: insn,
            replay: Replay::Reject,
            mnemonic: "ldr literal",
        };
    }

    Insn {
        raw: insn,
        replay: Replay::Reject,
        mnemonic: "unknown encoding",
    }
}

/// Judge whether an entry candidate is usable.
///
/// Tri-state `mcount` (see [`read_mcount_table`]): `Some(Some(table))` has a table
/// (entries are RVAs), `Some(None)` means no ftrace subsystem on this kernel (no
/// patch-site risk), `None` means undeterminable (fail-closed reject).
pub fn judge(payload: &[u8], entry: usize, mcount: Option<Option<&[u64]>>) -> Verdict {
    judge_inner(payload, entry, mcount, 0)
}

/// Real function body takeover target behind a veneer (`adr xN,#imm; b target`).
///
/// Modern kernels often use an "entry veneer + real body" layout (produced by LTO / CFI /
/// hot-cold splitting); the first two instructions are not function logic, and the real
/// prologue lives at the `b` target.
fn veneer_target(payload: &[u8], entry: usize) -> Option<usize> {
    let a = rd_u32(payload, entry)?;
    let b = rd_u32(payload, entry + 4)?;
    let a_is_adr = (a & 0x9F00_0000) == 0x1000_0000;
    let b_is_b = (b >> 26) == 0b000101;
    if !(a_is_adr && b_is_b) {
        return None;
    }
    let imm26 = (b & 0x03FF_FFFF) as i64;
    let imm = if imm26 & 0x0200_0000 != 0 {
        imm26 - 0x0400_0000
    } else {
        imm26
    };
    let target = (entry + 4) as i64 + imm * 4;
    if target <= 0 {
        return None;
    }
    let target = target as usize;
    if target + 8 > payload.len() {
        return None;
    }
    Some(target)
}

fn judge_inner(
    payload: &[u8],
    entry: usize,
    mcount: Option<Option<&[u64]>>,
    depth: usize,
) -> Verdict {
    // If the entry is a veneer, recursively judge the real body (at most 2 hops to prevent cycles in malformed images).
    if depth < 2 {
        if let Some(target) = veneer_target(payload, entry) {
            return judge_inner(payload, target, mcount, depth + 1);
        }
    }
    let Some(a) = rd_u32(payload, entry) else {
        return Verdict::Rejected {
            why: format!("entry 0x{entry:x} is out of bounds; the prologue cannot be read"),
        };
    };
    let Some(b) = rd_u32(payload, entry + 4) else {
        return Verdict::Rejected {
            why: format!("entry 0x{entry:x}+4 is out of bounds; the prologue cannot be read"),
        };
    };
    let prologue = [classify(a), classify(b)];

    // ENOSYS stub: `mov x0, #-38` + `ret`. Stubs have no `pt_regs` handling logic
    // and cannot hand off after a trampoline hit; must reject.
    //
    // Must be checked **before** prologue classification: `mov x0,#-38` would otherwise
    // fall into the "unknown encoding" branch, producing a misleading reason.
    const MOV_X0_ENOSYS: u32 = 0x9280_04A0;
    const RET: u32 = 0xD65F_03C0;
    if a == MOV_X0_ENOSYS && b == RET {
        return Verdict::Rejected {
            why: "the function compiles to an ENOSYS stub (mov x0,#-38; ret) with no pt_regs handling".to_string(),
        };
    }

    // Q1.1 invariant (2): neither displaced instruction may **read `x10`**.
    //
    // `+0` is rewritten to `adr x10, #8`, changing `x10` from the caller's value to the
    // resume address. Any prologue instruction reading `x10` (e.g., `stp x29, x10, [sp, #-16]!`
    // or `str x10, [sp, #N]`) would store the resume address as data on replay.
    //
    // Must be checked **before** prologue classification so `stp x29, x10, [sp, #-16]!`
    // reports the clobbered-register error rather than "unknown encoding".
    for (i, insn) in [a, b].iter().enumerate() {
        if reads_x10(*insn) {
            return Verdict::Rejected {
                why: format!(
                    "prologue +{i} (0x{:08x}) reads x10, but +0 will be rewritten to `adr x10, #8`",
                    insn
                ),
            };
        }
    }

    if let Some(bad) = prologue.iter().find(|i| i.replay == Replay::Reject) {
        // Prologue contains a non-replayable encoding (typically PC-relative `adr`). Common
        // in LTO/CFI kernels, and **does not** mean the function is unhookable: shift the
        // patch point to +8 so +0/+4 execute in place and we take over +8/+12, which is
        // semantically identical to replaying the first two instructions.
        if let Some(v) = try_skip_prologue(payload, entry, mcount) {
            return v;
        }
        return Verdict::Rejected {
            why: format!(
                "the prologue contains {} (0x{:08x}): PC-relative or unknown encoding, so the trampoline cannot return safely (+8 skip point unusable)",
                bad.mnemonic, bad.raw
            ),
        };
    }

    // Q1.1 invariant (1): no instruction before `paciasp` / `pacibsp` may modify `sp`/`x30`.
    //
    // PAC signs `x30` with the **current `sp`** as modifier; if an earlier instruction
    // modified `sp` or `x30`, the signature base would mismatch the epilogue's `autiasp`.
    // This module only overwrites `+0`/`+4`, so if `+0` is `paciasp` nothing precedes it;
    // keep this check for future multi-slot prologue expansion.
    if matches!(b, 0xD503_233F | 0xD503_237F) && !matches!(a, 0xD503_233F | 0xD503_237F) {
        // `+4` is PAC while `+0` is not: the trampoline must replay `+0` before `+4`;
        // this ordering is fixed in `HookDescriptor`'s replay contract, noted here only.
    }

    // BTI landing pad: under `CONFIG_ARM64_BTI_KERNEL`, an entry `bti c` / `bti jc` serves as the
    // landing pad and overwriting `+0` breaks it. Try keeping `+0` intact and shifting the patch
    // point to `entry + 4` before falling back to rejection.
    if matches!(a, 0xD503_245F | 0xD503_249F | 0xD503_24DF) {
        if let Some(v) = try_skip_bti_prologue(payload, entry, mcount) {
            return v;
        }
        return Verdict::Rejected {
            why: format!("prologue +0 is a BTI landing pad (0x{a:08x}); overwriting it leaves indirect calls without a legal target"),
        };
    }

    // ftrace patch-site avoidance: `[entry, entry + 8)` must not intersect the table.
    // On 6.1+, the kCFI type hash word is at entry -4; we never touch bytes before entry.
    match mcount {
        Some(Some(table)) => {
            for &addr in table {
                let addr = addr as usize;
                if addr >= entry && addr < entry + 8 {
                    return Verdict::Rejected {
                        why: format!(
                            "the overwrite range [0x{entry:x}, 0x{:x}) hits an ftrace patch site 0x{addr:x}",
                            entry + 8
                        ),
                    };
                }
            }
        } // Multi-symbol cross-check confirmed no ftrace subsystem on this kernel: no patch-site risk.
        Some(None) => {}
        None => {
            return Verdict::Rejected {
                why: "cannot determine the ftrace state (symbols missing but the ftrace subsystem exists); fail-closed"
                    .to_string(),
            };
        }
    }

    Verdict::Usable {
        patch_at: entry,
        prologue,
    }
}

/// Attempt a "skip prologue" takeover by moving the patch point to `entry + 8`.
///
/// Preconditions:
/// - `+0` / `+4` do not alter control flow (otherwise the patch point is unreachable);
/// - `+8` / `+12` do not read `x10` (`+8` becomes `adr x10, #8`, changing `x10`);
/// - `+8` / `+12` are replayable and `+8` is not a BTI landing pad;
/// - no ftrace patch site lies in `[entry, entry + 16)`.
fn try_skip_prologue(
    payload: &[u8],
    entry: usize,
    mcount: Option<Option<&[u64]>>,
) -> Option<Verdict> {
    let a = rd_u32(payload, entry)?;
    let b = rd_u32(payload, entry + 4)?;
    let is_branch = |insn: u32| -> bool {
        // B / BL
        matches!(insn & 0x7C00_0000, 0x1400_0000 | 0x9400_0000)
            // BR / BLR / RET
            || matches!(insn & 0xFFFF_FC1F, 0xD61F_0000 | 0xD63F_0000 | 0xD65F_0000)
            // CBZ / CBNZ
            || (insn & 0x7E00_0000) == 0x3400_0000
            // TBZ / TBNZ
            || (insn & 0x7E00_0000) == 0x3600_0000
    };
    if is_branch(a) || is_branch(b) {
        return None;
    }
    let c = rd_u32(payload, entry + 8)?;
    let d = rd_u32(payload, entry + 12)?;
    let skipped = [classify(c), classify(d)];
    if skipped.iter().any(|i| i.replay == Replay::Reject) {
        return None;
    }
    if [c, d].iter().any(|i| reads_x10(*i)) {
        return None;
    }
    if matches!(c, 0xD503_245F | 0xD503_249F | 0xD503_24DF) {
        return None;
    }
    if let Some(Some(table)) = mcount {
        for &addr in table {
            let addr = addr as usize;
            if addr >= entry && addr < entry + 16 {
                return None;
            }
        }
    }
    Some(Verdict::Usable {
        patch_at: entry + 8,
        prologue: skipped,
    })
}

/// Keep a leading `bti c`/`bti jc` landing pad intact at `entry + 0` and place the 8-byte hook at
/// `entry + 4`, replaying `+4` and `+8` (used on GKI 6.12/6.18 kernels compiled with BTI).
fn try_skip_bti_prologue(
    payload: &[u8],
    entry: usize,
    mcount: Option<Option<&[u64]>>,
) -> Option<Verdict> {
    let a = rd_u32(payload, entry)?;
    if !matches!(a, 0xD503_245F | 0xD503_24DF) {
        return None;
    }
    let b = rd_u32(payload, entry + 4)?;
    let c = rd_u32(payload, entry + 8)?;
    let skipped = [classify(b), classify(c)];
    if skipped.iter().any(|i| i.replay == Replay::Reject) {
        return None;
    }
    if [b, c].iter().any(|i| reads_x10(*i)) {
        return None;
    }
    if matches!(b, 0xD503_245F | 0xD503_249F | 0xD503_24DF) {
        return None;
    }
    match mcount {
        Some(Some(table)) => {
            for &addr in table {
                let addr = addr as usize;
                if addr >= entry && addr < entry + 12 {
                    return None;
                }
            }
        }
        Some(None) => {}
        None => return None,
    }
    Some(Verdict::Usable {
        patch_at: entry + 4,
        prologue: skipped,
    })
}
/// Determine whether an instruction reads `x10` (`Rt` or `Rt2` field equals 10).
///
/// `+0` is rewritten to `adr x10, #8`, changing `x10` from the caller's value to the
/// resume address. Any prologue instruction reading `x10` would observe the wrong value
/// on replay and must be rejected offline.
///
/// Covers all forms this module allows: `Rt`/`Rt2` of `stp`/`ldp`, `Rt` of `str`;
/// `sub sp,sp,#imm` and `mov x29,sp` read no general-purpose registers other than `sp`/`x29`.
pub fn reads_x10(insn: u32) -> bool {
    const X10: u32 = 10;
    // load/store pair (`ldp`/`stp`): Rt = bits[4:0], Rt2 = bits[14:10].
    if insn & 0x3A00_0000 == 0x2800_0000 {
        return (insn & 0x1F) == X10 || ((insn >> 10) & 0x1F) == X10;
    }
    // Single-register load/store (`ldr`/`str`): Rt = bits[4:0].
    if insn & 0x3A00_0000 == 0x3800_0000 || insn & 0x3A00_0000 == 0x3A00_0000 {
        // Unsigned-offset loads also read their base register (Rn = bits[9:5]).
        let reads_rt = (insn & 0x1F) == X10;
        let unsigned_off_load =
            insn & 0xFFC0_0000 == 0xF940_0000 || insn & 0xFFC0_0000 == 0xB940_0000;
        return reads_rt || (unsigned_off_load && ((insn >> 5) & 0x1F) == X10);
    }
    // `mrs xN, sp_el0`: writes Rt.
    if insn & 0xFFFF_FFE0 == 0xD538_4100 {
        return (insn & 0x1F) == X10;
    }
    // `mov xD/wD, xM/wM`: reads Rm (bits[20:16]) and writes Rd (bits[4:0]).
    if insn & 0xFFE0_FFE0 == 0xAA00_03E0 || insn & 0xFFE0_FFE0 == 0x2A00_03E0 {
        return (insn & 0x1F) == X10 || ((insn >> 16) & 0x1F) == X10;
    }
    false
}

/// Select one entry from the usable candidates using `entry_id`.
///
/// `entry_id` is derived by `crypto-host` from the master key (`derive_secrets::entry_id`)
/// to achieve **per-device diversity**: different devices hook different entries so images
/// do not share an obvious 8-byte signature at the same function.
///
/// Selection uses `usable[entry_id % usable.len()]`—not a fixed index or raw candidate
/// index, because the number of usable candidates varies by kernel config (only 2 of 4
/// are usable on the reference device).
///
/// `screened` must remain in `ENTRY_CANDIDATES` declaration order (`screen`'s output order)
/// so the same `entry_id` deterministically selects the same function across versions.
pub fn pick_by_entry_id(
    screened: &[(String, usize, Verdict)],
    entry_id: u16,
) -> Option<&(String, usize, Verdict)> {
    if entry_id >= 10 {
        // App-direct ids are an identity, not a preference: the manager maps 10..=13 to a fixed
        // syscall name (mincore/msync/capget/getpriority) and calls exactly that number. Picking
        // "whichever candidate this kernel happens to offer" at that index would silently land on a
        // different function, and the client could never reach it - measured as a handshake that
        // always fails while the same image answers our own CLI (which probes every number).
        let idx = (entry_id - 10) as usize;
        return screened
            .get(idx)
            .filter(|(_, _, v)| matches!(v, Verdict::Usable { .. }));
    }
    let usable: Vec<&(String, usize, Verdict)> = screened
        .iter()
        .filter(|(_, _, v)| matches!(v, Verdict::Usable { .. }))
        .collect();
    if usable.is_empty() {
        return None;
    }
    Some(usable[entry_id as usize % usable.len()])
}

/// Read the ftrace patch-site table.
///
/// **Entry width is 8 bytes** (`unsigned long` on 64-bit ARM64), not 4 bytes.
/// Reading as `u32` splits each 64-bit address in half and never matches—previously
/// masked on the reference device because `ftrace_absent == true` and unit tests built
/// synthetic 4-byte tables.
///
/// Tri-state return value:
/// * `Some(Some(table))` — table read and converted to RVAs;
/// * `Some(None)` — kernel has **no ftrace subsystem** (multi-symbol cross-check, see
///   [`ftrace_absent`]), so no patch-site risk exists;
/// * `None` — undeterminable (fail-closed).
///
/// **`CONFIG_RELOCATABLE` pitfall**: Enabled by default on Android GKI kernels, so static
/// table entries may be link-time 64-bit VAs or `0` placeholders awaiting `.rela.dyn`.
/// The former must subtract `_text` link base to obtain RVAs; the latter (zeros) **must
/// fail-closed**—treating an unrelocated table as empty would miss every patch site.
pub fn read_mcount_table(payload: &[u8], ks: &Kallsyms) -> Option<Option<Vec<u64>>> {
    if ftrace_absent(ks) {
        return Some(None);
    }
    let (Some(start), Some(stop)) = (
        ks.value_of("__start_mcount_loc"),
        ks.value_of("__stop_mcount_loc"),
    ) else {
        // Symbols missing while ftrace subsystem exists: undeterminable.
        return None;
    };
    let (start, stop) = (start as usize, stop as usize);
    if stop <= start || start >= payload.len() {
        return None;
    }
    // `__mcount_loc` is an `unsigned long` array: 8 bytes per entry.
    if (stop - start) % 8 != 0 {
        // Range length is not a multiple of 8: malformed table structure, cannot parse safely.
        return None;
    }
    // F15: out-of-bounds trailing patch sites must error rather than silently truncate (fail-open).
    if stop > payload.len() {
        return None;
    }
    let end = stop;
    // Link-time VA base address.
    //
    // **Do not use `ks.value_of("_text")`** (Full Audit F3): kallsyms values are offsets
    // relative to `kallsyms_relative_base`, so `_text` always resolves to 0 and the
    // conversion branch is never taken. On the reference device `kallsyms_relative_base`
    // is `0xffffffc080000000` (non-zero), while `__mcount_loc` stores link-time VAs that
    // never intersect RVAs—making the overlap check silently fail-open.
    //
    // The correct source is `kallsyms_relative_base` at the end of the offsets table:
    // a u64 at `offsets_at + num_syms * 4`.
    let link_base = ks.link_base();

    let mut out = Vec::with_capacity((end - start) / 8);
    let mut p = start;
    let mut saw_zero = false;
    while p + 8 <= end {
        let mut b = [0u8; 8];
        b.copy_from_slice(&payload[p..p + 8]);
        let raw = u64::from_le_bytes(b);
        if raw == 0 {
            // Placeholder awaiting `.rela.dyn`: the entire table is untrustworthy.
            saw_zero = true;
        }
        // Link-time VA -> RVA. Never skip conversion when `link_base` is unknown—
        // treating VAs as RVAs makes the intersection check always vacuous (worse than rejecting).
        let rva = match link_base {
            Some(base) if raw >= base => raw - base,
            Some(_) => raw,
            None => return None,
        };
        out.push(rva);
        p += 8;
    }
    if saw_zero && !out.is_empty() {
        // Table contains unrelocated zero entries: under `CONFIG_RELOCATABLE`, `.rela.dyn`
        // has not been applied yet, so real patch sites cannot be read statically. Fail-closed.
        return None;
    }
    Some(Some(out))
}

/// Determine whether the kernel **completely lacks an ftrace subsystem**.
///
/// Checking only the absence of `__start_mcount_loc` is insufficient (the table could be
/// renamed). Multiple independent symbols must all be absent to conclude "no ftrace":
///
/// * `__start_mcount_loc` / `__stop_mcount_loc` (patch-site table)
/// * `ftrace_stub` (`CONFIG_DYNAMIC_FTRACE` trampoline)
/// * `ftrace_ops` / `ftrace_ops_list` (registration list)
/// * `__traceiter_*` (tracepoint iterators, probed via `--prefix`)
/// * `ftrace_graph_return` / `ftrace_push_return` (function graph)
///
/// Real-device measurement (6.6.57-android15): **all** of the above are absent; only
/// `ftrace_dump` (a panic helper unrelated to the ftrace subsystem) exists, so the kernel
/// is classified as "no ftrace".
pub fn ftrace_absent(ks: &Kallsyms) -> bool {
    const ABSENT_IF_ALL_MISSING: [&str; 6] = [
        "__start_mcount_loc",
        "__stop_mcount_loc",
        "ftrace_stub",
        "ftrace_ops",
        "ftrace_graph_return",
        "ftrace_push_return",
    ];
    ABSENT_IF_ALL_MISSING
        .iter()
        .all(|name| ks.value_of(name).is_none())
}

/// Screen all entry candidates.
///
/// Returns `(candidate_name, entry_address, verdict)`.
pub fn screen(payload: &[u8], ks: &Kallsyms) -> Vec<(String, usize, Verdict)> {
    screen_candidates(payload, ks, &ENTRY_CANDIDATES)
}

/// Screen the app-seccomp-safe direct-entry candidate pool (`APP_DIRECT_CANDIDATES`).
pub fn screen_app_direct(payload: &[u8], ks: &Kallsyms) -> Vec<(String, usize, Verdict)> {
    screen_candidates(payload, ks, &APP_DIRECT_CANDIDATES)
}

fn screen_candidates(
    payload: &[u8],
    ks: &Kallsyms,
    candidates: &[&str],
) -> Vec<(String, usize, Verdict)> {
    let mcount = read_mcount_table(payload, ks);
    let mut out = Vec::new();
    for &name in candidates {
        let Some(addr) = ks.value_of(name) else {
            out.push((
                name.to_string(),
                0,
                Verdict::Rejected {
                    why: "symbol unresolved".to_string(),
                },
            ));
            continue;
        };
        let Ok(entry) = usize::try_from(addr) else {
            out.push((
                name.to_string(),
                0,
                Verdict::Rejected {
                    why: format!("entry address 0x{addr:x} exceeds usize"),
                },
            ));
            continue;
        };
        out.push((
            name.to_string(),
            entry,
            judge(payload, entry, mcount.as_ref().map(|t| t.as_deref())),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emit(buf: &mut [u8], at: usize, insn: u32) {
        buf[at..at + 4].copy_from_slice(&insn.to_le_bytes());
    }

    /// Empty table: ftrace table exists but is empty, so avoidance check passes.
    const EMPTY_MCOUNT: &[u64] = &[];

    #[test]
    fn classifies_noop_forms() {
        assert_eq!(classify(0xD503_245F).replay, Replay::Noop); // bti c
        assert_eq!(classify(0xD503_201F).replay, Replay::Noop); // nop
        assert_eq!(classify(0xD503_249F).replay, Replay::Noop); // bti j
        assert_eq!(classify(0xD503_24DF).replay, Replay::Noop); // bti jc
    }

    #[test]
    fn classifies_must_replay_forms() {
        assert_eq!(classify(0xD503_233F).replay, Replay::MustReplay); // paciasp
        assert_eq!(classify(0xD105_43FF).replay, Replay::MustReplay); // sub sp,sp,#0x150
        assert_eq!(classify(0xA9BF_7BFD).replay, Replay::MustReplay); // stp x29,x30,[sp,#-16]!
    }

    #[test]
    fn classifies_non_pc_relative_lookup_prologue_forms() {
        // GKI 6.6 `find_task_by_vpid` prologue: mrs x8, sp_el0 ; ldr x8, [x8, #imm].
        let mrs = classify(0xD538_4108);
        assert_eq!(mrs.replay, Replay::MustReplay);
        assert_eq!(mrs.mnemonic, "mrs xN,sp_el0");
        let ldr = classify(0xF943_4108);
        assert_eq!(ldr.replay, Replay::MustReplay);
        assert_eq!(ldr.mnemonic, "ldr xN,[xM,#imm]");
        assert_eq!(classify(0xB940_0509).replay, Replay::MustReplay); // ldr w9,[x8,#4]
        assert_eq!(classify(0xAA00_03E8).replay, Replay::MustReplay); // mov x8,x0
        assert_eq!(classify(0x2A00_03E8).replay, Replay::MustReplay); // mov w8,w0
                                                                      // Forms that read x10 must be caught by reads_x10 (x10 is rewritten to `adr x10,#8`).
        assert!(reads_x10(0xD538_410A)); // mrs x10, sp_el0
        assert!(reads_x10(0xF943_4148)); // ldr x8,[x10,#imm]
        assert!(reads_x10(0xF943_410A)); // ldr x10,[x8,#imm]
        assert!(reads_x10(0xAA0A_03E8)); // mov x8,x10
        assert!(reads_x10(0xAA00_03EA)); // mov x10,x0
        assert!(!reads_x10(0xD538_4108));
        assert!(!reads_x10(0xF943_4108));
        assert!(!reads_x10(0xAA08_03E0)); // mov x0,x8
    }

    #[test]
    fn find_task_by_vpid_prologue_is_usable_at_entry() {
        // Real-device (OnePlus 6.6.57-android15) first four instructions of find_task_by_vpid.
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD538_4108); // mrs x8, sp_el0
        emit(&mut buf, 0x24, 0xF943_4108); // ldr x8, [x8, #0x680]
        emit(&mut buf, 0x28, 0xB400_0088); // cbz x8, ...
        emit(&mut buf, 0x2c, 0xB940_0509); // ldr w9, [x8, #4]
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Usable { patch_at, prologue } => {
                assert_eq!(patch_at, 0x20);
                assert_eq!(prologue[0].raw, 0xD538_4108);
                assert_eq!(prologue[1].raw, 0xF943_4108);
                assert_eq!(prologue[0].replay, Replay::MustReplay);
                assert_eq!(prologue[1].replay, Replay::MustReplay);
            }
            Verdict::Rejected { why } => panic!("find_task_by_vpid must be hookable: {why}"),
        }
    }

    #[test]
    fn classifies_pc_relative_as_reject() {
        // On trampoline return `x10` points to the resume address; PC-relative instructions compute wrong targets.
        for (insn, name) in [
            (0xB02B_34D9u32, "adrp"),
            (0x1000_0000, "adr"),
            (0x1400_0000, "b"),
            (0x9400_0000, "bl"),
            (0x5400_0000, "b.cond"),
            (0x3400_0000, "cbz"),
            (0x3600_0000, "tbz"),
            (0x1800_0000, "ldr literal"),
        ] {
            let r = classify(insn);
            assert_eq!(r.replay, Replay::Reject, "{name} must be rejected");
        }
    }

    #[test]
    fn usable_entry_with_paciasp_prologue() {
        // Real-device `__arm64_sys_reboot`: `paciasp` + `sub sp,sp,#0x150`
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_233F);
        emit(&mut buf, 0x24, 0xD105_43FF);
        let v = judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT)));
        match v {
            Verdict::Usable { patch_at, prologue } => {
                assert_eq!(patch_at, 0x20);
                assert_eq!(prologue[0].mnemonic, "paciasp");
                assert_eq!(prologue[0].replay, Replay::MustReplay);
                assert_eq!(prologue[1].replay, Replay::MustReplay);
            }
            Verdict::Rejected { why } => panic!("should be usable but was rejected: {why}"),
        }
    }

    #[test]
    fn rejects_enosys_stub() {
        // Real-device `__arm64_sys_kexec_load` / `__arm64_sys_acct`: `mov x0,#-38 ; ret`
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0x9280_04A0);
        emit(&mut buf, 0x24, 0xD65F_03C0);
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Rejected { why } => assert!(why.contains("ENOSYS"), "{why}"),
            Verdict::Usable { .. } => panic!("an ENOSYS stub must be rejected"),
        }
    }

    #[test]
    fn rejects_pc_relative_prologue() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_233F);
        emit(&mut buf, 0x24, 0xB02B_34D9); // adrp
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Rejected { why } => assert!(why.contains("adrp"), "{why}"),
            Verdict::Usable { .. } => panic!("a PC-relative instruction must be rejected"),
        }
    }

    #[test]
    fn rejects_when_ftrace_state_is_undeterminable() {
        // fail-closed: symbols missing while ftrace subsystem exists = undeterminable, must reject.
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_233F);
        emit(&mut buf, 0x24, 0xD105_43FF);
        match judge(&buf, 0x20, None) {
            Verdict::Rejected { why } => assert!(why.contains("cannot determine"), "{why}"),
            Verdict::Usable { .. } => {
                panic!("must be rejected when the ftrace state cannot be determined")
            }
        }
    }

    #[test]
    fn rejects_when_patch_range_hits_mcount() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_233F);
        emit(&mut buf, 0x24, 0xD105_43FF);
        // Patch site falls inside the overwritten range.
        match judge(&buf, 0x20, Some(Some(&[0x24u64]))) {
            Verdict::Rejected { why } => assert!(why.contains("ftrace"), "{why}"),
            Verdict::Usable { .. } => panic!("must be rejected when it hits an ftrace patch site"),
        }
        // Outside the range -> passes.
        assert!(matches!(
            judge(&buf, 0x20, Some(Some(&[0x10u64, 0x28]))),
            Verdict::Usable { .. }
        ));
    }

    #[test]
    fn out_of_range_entry_is_rejected() {
        let buf = vec![0u8; 0x10];
        match judge(&buf, 0x100, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Rejected { why } => assert!(why.contains("out of bounds"), "{why}"),
            Verdict::Usable { .. } => panic!("out of bounds must be rejected"),
        }
    }

    #[test]
    fn bti_landing_pad_skips_to_plus_four_when_next_two_are_replayable() {
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_245F); // bti c
        emit(&mut buf, 0x24, 0xD503_233F); // paciasp
        emit(&mut buf, 0x28, 0xD101_03FF); // sub sp, sp, #0x40
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Usable { patch_at, prologue } => {
                assert_eq!(patch_at, 0x24);
                assert_eq!(prologue[0].raw, 0xD503_233F);
                assert_eq!(prologue[1].raw, 0xD101_03FF);
            }
            Verdict::Rejected { why } => panic!("should skip bti to +4: {why}"),
        }
        // Unreplayable instruction at +4 must still fail closed.
        emit(&mut buf, 0x24, 0xB02B_34D9); // adrp
        assert!(matches!(
            judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))),
            Verdict::Rejected { .. }
        ));
    }

    #[test]
    fn ftrace_absent_needs_all_probe_symbols_missing() {
        // Missing `__start_mcount_loc` alone is not enough to conclude "no ftrace"—the table could be renamed.
        let only_table_missing =
            Kallsyms::from_pairs(&[("ftrace_stub", 0x1000), ("ftrace_ops", 0x2000)]);
        assert!(!ftrace_absent(&only_table_missing));
        assert_eq!(read_mcount_table(&[0u8; 0x100], &only_table_missing), None);

        // Only when all six probe symbols are absent is ftrace considered absent.
        let all_missing = Kallsyms::from_pairs(&[("commit_creds", 0xe4c40)]);
        assert!(ftrace_absent(&all_missing));
        assert_eq!(read_mcount_table(&[0u8; 0x100], &all_missing), Some(None));
    }

    #[test]
    fn absent_ftrace_does_not_reject_entry() {
        // When the kernel has no ftrace subsystem, the entry must not be rejected as "unverifiable".
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_233F);
        emit(&mut buf, 0x24, 0xD105_43FF);
        assert!(matches!(
            judge(&buf, 0x20, Some(None)),
            Verdict::Usable { .. }
        ));
    }

    /// Write an 8-byte table entry (the element width of `__mcount_loc`).
    fn emit_u64(buf: &mut [u8], at: usize, v: u64) {
        buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn stp_mask_requires_rt2_to_be_x30() {
        // `stp x29, x30, [sp, #-16]!` (real-device 0xA9BF_7BFD) must be recognized.
        assert_eq!(classify(0xA9BF_7BFD).replay, Replay::MustReplay);
        assert_eq!(classify(0xA9BF_7BFD).mnemonic, "stp x29,x30,[sp,#-imm]!");

        // `stp x29, x10, [sp, #-16]!` (0xA9BF_2BFD) must be **rejected**: it reads `x10`,
        // while `+0` is rewritten to `adr x10, #8`.
        //
        // The old mask `0xFFC0_03FF` only checked `Rt == x29` and `Rn == sp`, missing `Rt2`
        // (bits 14:10), which misclassified this as the `x30` form and allowed it.
        let bad = 0xA9BF_2BFD;
        assert_ne!(
            classify(bad).mnemonic,
            "stp x29,x30,[sp,#-imm]!",
            "Rt2 = x10 must not be mistaken for x30"
        );
        assert!(
            reads_x10(bad),
            "stp x29,x10 must be recognised as reading x10"
        );

        // Positive offset (pre-indexed upward) is not a stack push and must not match the negative-offset mask.
        // `stp x29,x30,[sp,#16]!` = 0xA901_7BFD (imm7 = 2, bit21 = 0)
        assert_ne!(classify(0xA901_7BFD).mnemonic, "stp x29,x30,[sp,#-imm]!");
    }

    #[test]
    fn reads_x10_detects_both_rt_and_rt2() {
        // `Rt` (bits 4:0) and `Rt2` (bits 14:10) of load/store pair.
        assert!(reads_x10(0xA9BF_2BFD), "Rt2 = x10");
        assert!(reads_x10(0xA9BF_7BEA), "Rt = x10");
        assert!(!reads_x10(0xA9BF_7BFD), "Rt=x29, Rt2=x30 does not read x10");
        // `Rt` of single-register load/store.
        assert!(reads_x10(0xF900_03EA), "str x10,[sp,#0]");
        assert!(!reads_x10(0xF900_03FD), "str x29,[sp,#0]");
        // `sub sp,sp,#imm` / `mov x29,sp` do not read `x10`.
        assert!(!reads_x10(0xD105_43FF));
        assert!(!reads_x10(0x9100_03FD));
    }

    #[test]
    fn prologue_reading_x10_is_rejected() {
        // Second prologue instruction reads `x10`: must reject (`+0` becomes `adr x10, #8`).
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_233F); // paciasp
        emit(&mut buf, 0x24, 0xA9BF_2BFD); // stp x29, x10, [sp, #-16]!
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Rejected { why } => {
                assert!(why.contains("x10") || why.contains("adr"), "{why}")
            }
            Verdict::Usable { .. } => panic!("a prologue that reads x10 must be rejected"),
        }
    }

    #[test]
    fn bti_landing_pad_at_entry_is_rejected() {
        // Under `CONFIG_ARM64_BTI_KERNEL`, entry `bti c` is a landing pad; overwriting `+0` breaks indirect calls.
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_245F); // bti c
        emit(&mut buf, 0x24, 0xD503_233F); // paciasp
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Rejected { why } => assert!(why.contains("BTI"), "{why}"),
            Verdict::Usable { .. } => {
                panic!("must be rejected when the BTI landing pad is overwritten")
            }
        }
    }

    #[test]
    fn pacibsp_is_must_replay() {
        assert_eq!(classify(0xD503_237F).replay, Replay::MustReplay);
        assert_eq!(classify(0xD503_237F).mnemonic, "pacibsp");
        // `mov x29, sp` is also MustReplay.
        assert_eq!(classify(0x9100_03FD).replay, Replay::MustReplay);
        // `pacia1716` / `pacib1716` remain Reject (fail-closed).
        assert_eq!(classify(0xD503_2311).replay, Replay::Reject);
    }

    #[test]
    fn entry_id_selects_among_usable_candidates() {
        // Two usable candidates on the reference device: `entry_id` picks between them for per-device diversity.
        let mk = |name: &str, entry: usize| {
            (
                name.to_string(),
                entry,
                Verdict::Usable {
                    patch_at: entry,
                    prologue: [
                        Insn {
                            raw: 0xD503_233F,
                            replay: Replay::MustReplay,
                            mnemonic: "paciasp",
                        },
                        Insn {
                            raw: 0xD105_43FF,
                            replay: Replay::MustReplay,
                            mnemonic: "sub sp,sp,#imm",
                        },
                    ],
                },
            )
        };
        let rejected = (
            "__arm64_sys_acct".to_string(),
            0xe1480,
            Verdict::Rejected {
                why: "ENOSYS stub".to_string(),
            },
        );
        let screened = vec![
            mk("__arm64_sys_reboot", 0xe62c0),
            mk("__arm64_sys_syslog", 0x13c780),
            rejected,
        ];
        assert_eq!(
            pick_by_entry_id(&screened, 0).unwrap().0,
            "__arm64_sys_reboot"
        );
        assert_eq!(
            pick_by_entry_id(&screened, 1).unwrap().0,
            "__arm64_sys_syslog"
        );
        // Modulo wrap-around: usable candidate count varies by kernel config, so `entry_id` may exceed it.
        assert_eq!(
            pick_by_entry_id(&screened, 2).unwrap().0,
            "__arm64_sys_reboot"
        );
        assert_eq!(
            pick_by_entry_id(&screened, 3).unwrap().0,
            "__arm64_sys_syslog"
        );
    }

    #[test]
    fn entry_id_pick_returns_none_when_nothing_usable() {
        let screened = vec![(
            "x".to_string(),
            0,
            Verdict::Rejected {
                why: "ENOSYS".to_string(),
            },
        )];
        assert!(pick_by_entry_id(&screened, 0).is_none());
    }

    #[test]
    fn reads_mcount_table_when_symbols_exist() {
        // Entries are 8 bytes (`unsigned long`), not 4 bytes.
        // Entries are already RVAs (kernel with `relative_base == 0`), so no conversion is needed.
        let mut buf = vec![0u8; 0x100];
        emit_u64(&mut buf, 0x40, 0x1000);
        emit_u64(&mut buf, 0x48, 0x2000);
        emit_u64(&mut buf, 0x50, 0x3000);
        let ks = Kallsyms::from_pairs_with_base(
            &[
                ("__start_mcount_loc", 0x40),
                ("__stop_mcount_loc", 0x58),
                ("ftrace_stub", 0x10),
            ],
            Some(0),
        );
        assert_eq!(
            read_mcount_table(&buf, &ks),
            Some(Some(vec![0x1000, 0x2000, 0x3000]))
        );
    }

    #[test]
    fn mcount_table_converts_link_va_to_rva() {
        // Under `CONFIG_RELOCATABLE`, entries are link-time 64-bit VAs; subtract
        // `kallsyms_relative_base` (the u64 at the end of the offsets table, 0xffffffc080000000 on device).
        //
        // Cannot use `value_of("_text")` as the base (Full Audit F3): symbol values are
        // relative to `relative_base`, so `_text` always resolves to 0 and conversion is skipped.
        let mut buf = vec![0u8; 0x200];
        let base = 0xffff_ffc0_8000_0000u64;
        emit_u64(&mut buf, 0x40, base + 0xe62c0);
        emit_u64(&mut buf, 0x48, base + 0x13c780);
        let ks = Kallsyms::from_pairs_with_base(
            &[
                ("__start_mcount_loc", 0x40),
                ("__stop_mcount_loc", 0x50),
                ("ftrace_stub", 0x10),
                // `_text` is always 0 in real parses (offset relative to base); mirror that here.
                ("_text", 0),
            ],
            Some(base),
        );
        assert_eq!(
            read_mcount_table(&buf, &ks),
            Some(Some(vec![0xe62c0, 0x13c780]))
        );
    }

    #[test]
    fn mcount_table_is_fail_closed_without_link_base() {
        // Must reject when `kallsyms_relative_base` is unavailable rather than treating VAs as
        // RVAs, which would make the patch-site overlap check silently fail-open.
        let mut buf = vec![0u8; 0x200];
        emit_u64(&mut buf, 0x40, 0xffff_ffc0_800e_62c0);
        let ks = Kallsyms::from_pairs(&[
            ("__start_mcount_loc", 0x40),
            ("__stop_mcount_loc", 0x48),
            ("ftrace_stub", 0x10),
        ]);
        assert_eq!(read_mcount_table(&buf, &ks), None);
    }

    #[test]
    fn unrelocated_zero_entries_are_fail_closed() {
        // All-zero entries = awaiting `.rela.dyn` relocation: real patch sites are unavailable
        // statically, so fail-closed rather than assuming no overlap.
        let mut buf = vec![0u8; 0x100];
        emit_u64(&mut buf, 0x40, 0);
        emit_u64(&mut buf, 0x48, 0);
        let ks = Kallsyms::from_pairs(&[
            ("__start_mcount_loc", 0x40),
            ("__stop_mcount_loc", 0x50),
            ("ftrace_stub", 0x10),
        ]);
        assert_eq!(read_mcount_table(&buf, &ks), None);
    }

    #[test]
    fn mcount_table_length_must_be_multiple_of_8() {
        // Range length is not a multiple of 8: malformed table structure, cannot parse safely.
        let buf = vec![0u8; 0x100];
        let ks = Kallsyms::from_pairs(&[
            ("__start_mcount_loc", 0x40),
            ("__stop_mcount_loc", 0x4c), // 12 bytes, not a multiple of 8
            ("ftrace_stub", 0x10),
        ]);
        assert_eq!(read_mcount_table(&buf, &ks), None);
    }

    #[test]
    fn follows_veneer_entry_to_real_body() {
        // Real-device `filename_lookup` shape: entry is `adr x10,#8; b +off`, real body at target.
        let mut buf = vec![0u8; 0x200];
        emit(&mut buf, 0x40, 0x1000_004A); // adr x10, #8
                                           // b +0x40 (target 0x84): imm26 = 0x10
        emit(&mut buf, 0x44, 0x1400_0010);
        emit(&mut buf, 0x84, 0xD503_233F); // paciasp
        emit(&mut buf, 0x88, 0xD105_43FF); // sub sp,sp,#0x150
        match judge(&buf, 0x40, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Usable { patch_at, .. } => assert_eq!(patch_at, 0x84),
            Verdict::Rejected { why } => {
                panic!("the veneer should be followed but was rejected: {why}")
            }
        }
    }

    #[test]
    fn rejects_cfi_guarded_body_without_safe_skip_point() {
        // Real-device scenario: real body is `bti c; tbnz` (CFI guard), and +8 skip point is also unsafe.
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0xD503_245F); // bti c
        emit(&mut buf, 0x24, 0xB6F8_0961); // tbnz w1,#31,+...
        emit(&mut buf, 0x28, 0xF940_0029); // ldr x9,[x1]
        emit(&mut buf, 0x2c, 0xB6F8_08E9); // tbnz w9,#31,+...
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Rejected { why } => {
                assert!(
                    why.contains("PC-relative") || why.contains("skip point"),
                    "the reason must explain why it cannot be hooked: {why}"
                );
            }
            Verdict::Usable { .. } => panic!("a CFI guard body must not be judged hookable"),
        }
    }

    #[test]
    fn skips_safe_prefix_and_patches_at_plus_eight() {
        // +0/+4 contain `adr` (non-replayable), but +8/+12 are safe with no control flow -> take over at +8.
        let mut buf = vec![0u8; 0x100];
        emit(&mut buf, 0x20, 0x1000_004A); // adr x10, #8
        emit(&mut buf, 0x24, 0x9100_0000); // add x0,x0,#0 (non-branch)
        emit(&mut buf, 0x28, 0xA9BF_7BFD); // stp x29,x30,[sp,#-16]!
        emit(&mut buf, 0x2c, 0x9100_03FD); // mov x29,sp
        match judge(&buf, 0x20, Some(Some(EMPTY_MCOUNT))) {
            Verdict::Usable { patch_at, .. } => assert_eq!(patch_at, 0x28),
            Verdict::Rejected { why } => panic!("+8 should be hookable but was rejected: {why}"),
        }
    }
}
