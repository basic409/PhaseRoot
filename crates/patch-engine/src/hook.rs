// SPDX-License-Identifier: GPL-2.0-only
//! Entry patching: wire the trampoline into a screened entry candidate.
//!
//! `entry::screen` only **judges** whether an entry is usable, and `inject` only **appends**
//! the stub to the kernel image—this module bridges the two by rewriting the first 8 bytes
//! of the entry to jump to the stub and letting the trampoline return to resume execution.
//!
//! # Rewrite pattern
//!
//! The first 8 bytes (two instructions) of the entry are replaced with:
//!
//! ```text
//! +0: adr  x10, #8          ; x10 = resume address (= entry + 8), used by trampoline to ret back
//! +4: b    <stub>           ; unconditional branch to the trampoline placed in the kernel
//! ```
//!
//! `adr x10, #8` encodes as `0x1000_004A` (`imm21 = 8`). `mov`/`ldr` cannot be used here
//! because the resume address must be computed PC-relatively to stay valid under KASLR.
//!
//! # Strict ordering constraint for `paciasp` replay
//!
//! Both usable entries on the local image begin with `paciasp` (`0xD503_233F`), which signs
//! `x30` using the **current `sp`** as modifier. The trampoline's hit path builds its own
//! stack frame, so `sp` is no longer the original value from target-function entry; replaying
//! `paciasp` directly would sign with the wrong modifier and fail `autiasp` at the epilogue.
//!
//! **`displaced1` must also be replayed**: `adr x10, #8` and `b <stub>` overwrite a full
//! **8 bytes** at the entry, clobbering the `+4` instruction (`sub sp,sp,#imm` /
//! `stp x29,x30,[sp,#-16]!`), which the original function will never execute after jumping
//! back to `entry + 8`. Replaying only `displaced0` would leave `sp` unadjusted and corrupt
//! the stack frame.
//!
//! Therefore, before returning, the trampoline **must** execute in this exact order:
//!
//! 1. Tear down its own stack frame and restore `x0`–`x15`, `NZCV`, and `x18`;
//! 2. Restore `x29`/`x30` and `sp` so `sp` matches its original value at target-function entry;
//! 3. **Then** execute `displaced0` (if `paciasp`, it signs with the original `sp`) followed
//!    by `displaced1` (stack adjustment);
//! 4. `ret x10` back to `entry + 8`, resuming the original function at its third instruction.
//!
//! The trampoline needs the two displaced instructions and resume address saved before
//! building its stack frame. This module produces a [`HookPatch`], which the injector writes
//! alongside the stub into the config block for the trampoline to read at runtime—the
//! trampoline itself is position-independent static assembly and cannot hardcode entry encodings.
//!
//! # Range constraint
//!
//! `b` has a ±128 MiB range. On the local image, both entries are ~34 MiB from the stub
//! placement `0x2340000`, well within range; exceeding it returns [`HookError::BranchOutOfRange`]
//! instead of silently truncating.

use crate::entry::{Replay, Verdict};

/// Reason for entry-patching failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    /// Entry candidate failed screening (`entry::judge` rejected it).
    NotUsable {
        /// Entry symbol name.
        name: String,
        /// Rejection reason.
        why: String,
    },
    /// Distance from entry to stub exceeds the ±128 MiB range of `b`.
    BranchOutOfRange {
        /// Entry address.
        entry: usize,
        /// Stub placement address.
        stub: usize,
        /// Distance in bytes.
        distance: i64,
    },
    /// Entry or stub address is not 4-byte aligned, so `adr` / `b` cannot be encoded.
    Misaligned {
        /// Which address is misaligned.
        what: &'static str,
        /// Address value.
        addr: usize,
    },
    /// Entry overlaps with the stub region.
    Overlap {
        /// Entry address.
        entry: usize,
        /// Stub placement address.
        stub: usize,
        /// Stub length.
        stub_len: usize,
    },
}

impl core::fmt::Display for HookError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotUsable { name, why } => write!(f, "entry {name} is unusable: {why}"),
            Self::BranchOutOfRange {
                entry,
                stub,
                distance,
            } => write!(
                f,
                "the {distance}-byte distance from entry 0x{entry:x} to stub 0x{stub:x} exceeds the +/-128 MiB range of b"
            ),
            Self::Misaligned { what, addr } => {
                write!(f, "{what} address 0x{addr:x} is not 4-byte aligned")
            }
            Self::Overlap {
                entry,
                stub,
                stub_len,
            } => write!(
                f,
                "entry 0x{entry:x} falls inside the stub range [0x{stub:x}, 0x{:x})",
                stub + stub_len
            ),
        }
    }
}

impl std::error::Error for HookError {}

/// A planned entry patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPatch {
    /// Entry symbol name.
    pub name: String,
    /// Entry address (RVA within payload).
    pub entry: usize,
    /// Stub placement address (RVA within payload).
    pub stub: usize,
    /// Two instructions to write into the first 8 bytes of the entry.
    pub insns: [u32; 2],
    /// Two displaced original instructions (must be replayed before the trampoline returns).
    pub displaced: [u32; 2],
    /// Resume address (`entry + 8`), used by the trampoline to `ret` back.
    pub resume: usize,
    /// Whether the displaced instructions include `paciasp` (determines trampoline return order).
    pub needs_paciasp: bool,
}

/// `adr x10, #8`: loads `entry + 8` into `x10`.
///
/// `adr` uses a 21-bit PC-relative byte offset: `imm21 = 8` -> `immlo = 0`,
/// `immhi = 2`, encoding `0x1000_004A`.
pub const ADR_X10_IMM8: u32 = 0x1000_004A;

/// Encode `b <target>` (byte offset of `target` relative to the **current instruction PC**).
///
/// Range is ±128 MiB; returns `None` if unaligned or out of range.
pub fn encode_b(pc: usize, target: usize) -> Option<u32> {
    let off = (target as i64).checked_sub(pc as i64)?;
    if off % 4 != 0 {
        return None;
    }
    let imm26 = off / 4;
    // `b` uses a signed 26-bit immediate: [-2^25, 2^25), corresponding to ±128 MiB.
    if !(-(1 << 25)..(1 << 25)).contains(&imm26) {
        return None;
    }
    Some(0x1400_0000 | ((imm26 as u32) & 0x03FF_FFFF))
}

/// Plan a patch for a screened entry candidate.
///
/// `verdict` must come from [`crate::entry::judge`]; `stub` is the stub placement
/// address computed by the injector (RVA within the payload).
pub fn plan_hook(
    name: &str,
    verdict: &Verdict,
    stub: usize,
    stub_len: usize,
) -> Result<HookPatch, HookError> {
    let (entry, prologue) = match verdict {
        Verdict::Usable { patch_at, prologue } => (*patch_at, *prologue),
        Verdict::Rejected { why } => {
            return Err(HookError::NotUsable {
                name: name.to_string(),
                why: why.clone(),
            })
        }
    };

    if entry % 4 != 0 {
        return Err(HookError::Misaligned {
            what: "entry",
            addr: entry,
        });
    }
    if !stub.is_multiple_of(4) {
        return Err(HookError::Misaligned {
            what: "stub",
            addr: stub,
        });
    }
    // Entry must not overlap with the stub range.
    if entry + 8 > stub && entry < stub + stub_len {
        return Err(HookError::Overlap {
            entry,
            stub,
            stub_len,
        });
    }

    // `b` sits at `entry + 4`, targeting `stub`.
    let Some(branch) = encode_b(entry + 4, stub) else {
        return Err(HookError::BranchOutOfRange {
            entry,
            stub,
            distance: stub as i64 - (entry + 4) as i64,
        });
    };

    Ok(HookPatch {
        name: name.to_string(),
        entry,
        stub,
        insns: [ADR_X10_IMM8, branch],
        displaced: [prologue[0].raw, prologue[1].raw],
        resume: entry + 8,
        needs_paciasp: prologue
            .iter()
            .any(|i| i.replay == Replay::MustReplay && i.raw == 0xD503_233F),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Insn;

    const STUB: usize = 0x234_0000;
    const STUB_LEN: usize = 0x1000;

    fn usable(entry: usize, first: u32, second: u32) -> Verdict {
        Verdict::Usable {
            patch_at: entry,
            prologue: [
                Insn {
                    raw: first,
                    replay: Replay::MustReplay,
                    mnemonic: "paciasp",
                },
                Insn {
                    raw: second,
                    replay: Replay::MustReplay,
                    mnemonic: "sub sp,sp,#imm",
                },
            ],
        }
    }

    #[test]
    fn adr_x10_imm8_encoding_is_correct() {
        // adr x10, #8: immlo=0, immhi=2, Rd=10.
        const IMM_LO: u32 = 8 & 0x3;
        const IMM_HI: u32 = (8 >> 2) & 0x7_FFFF;
        assert_eq!(
            ADR_X10_IMM8,
            0x1000_0000 | (IMM_LO << 29) | (IMM_HI << 5) | 10
        );
        // Immediate must be exactly 8 (jump to `entry + 8` to resume).
        const _: () = assert!(IMM_LO == 0 && IMM_HI == 2);
    }

    #[test]
    fn encodes_b_within_range() {
        // Local image reboot: entry 0xe62c0 -> stub 0x2340000, distance ~34 MiB.
        let b = encode_b(0xe62c0 + 4, STUB).expect("should be in range");
        // Decode back to verify.
        let imm26 = (b & 0x03FF_FFFF) as i64;
        let off = if imm26 & 0x0200_0000 != 0 {
            (imm26 - 0x0400_0000) * 4
        } else {
            imm26 * 4
        };
        assert_eq!(0xe62c0 + 4 + off as usize, STUB);
    }

    #[test]
    fn rejects_branch_out_of_range() {
        // Distance exceeds 128 MiB.
        let entry = 0x1000;
        let far = entry + (1 << 27) + 0x100;
        assert!(encode_b(entry + 4, far).is_none());
        // Negative direction is equally bounded.
        assert!(encode_b(1 << 28, 0x1000).is_none());
    }

    #[test]
    fn rejects_unaligned_branch_target() {
        assert!(encode_b(0x1000, 0x1002).is_none());
    }

    #[test]
    fn plans_hook_for_reboot() {
        let v = usable(0xe62c0, 0xD503_233F, 0xD105_43FF);
        let patch = plan_hook("__arm64_sys_reboot", &v, STUB, STUB_LEN).expect("should succeed");
        assert_eq!(patch.entry, 0xe62c0);
        assert_eq!(patch.insns[0], ADR_X10_IMM8);
        assert_eq!(patch.resume, 0xe62c8);
        assert_eq!(patch.displaced, [0xD503_233F, 0xD105_43FF]);
        assert!(
            patch.needs_paciasp,
            "the reboot prologue contains paciasp, which must be replayed"
        );
    }

    #[test]
    fn plans_hook_for_syslog() {
        let v = usable(0x13c780, 0xD503_233F, 0xA9BF_7BFD);
        let patch = plan_hook("__arm64_sys_syslog", &v, STUB, STUB_LEN).expect("should succeed");
        assert_eq!(patch.entry, 0x13c780);
        assert!(patch.needs_paciasp);
    }

    #[test]
    fn rejects_entry_marked_unusable() {
        let v = Verdict::Rejected {
            why: "ENOSYS stub".to_string(),
        };
        assert!(matches!(
            plan_hook("__arm64_sys_acct", &v, STUB, STUB_LEN),
            Err(HookError::NotUsable { .. })
        ));
    }

    #[test]
    fn rejects_overlap_with_stub() {
        // Entry falls within the stub range.
        let v = usable(STUB + 0x100, 0xD503_233F, 0xD105_43FF);
        assert!(matches!(
            plan_hook("x", &v, STUB, STUB_LEN),
            Err(HookError::Overlap { .. })
        ));
    }

    #[test]
    fn rejects_misaligned_entry() {
        let v = usable(0xe62c2, 0xD503_233F, 0xD105_43FF);
        assert!(matches!(
            plan_hook("x", &v, STUB, STUB_LEN),
            Err(HookError::Misaligned { what: "entry", .. })
        ));
    }

    #[test]
    fn noop_prologue_does_not_need_paciasp() {
        let v = Verdict::Usable {
            patch_at: 0x1000,
            prologue: [
                Insn {
                    raw: 0xD503_245F,
                    replay: Replay::Noop,
                    mnemonic: "bti c",
                },
                Insn {
                    raw: 0xD503_201F,
                    replay: Replay::Noop,
                    mnemonic: "nop",
                },
            ],
        };
        let patch = plan_hook("x", &v, STUB, STUB_LEN).expect("should succeed");
        assert!(!patch.needs_paciasp);
    }
}
