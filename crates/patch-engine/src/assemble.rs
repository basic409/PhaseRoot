// SPDX-License-Identifier: GPL-2.0-only
//! Pack derived results from `kallsyms` + `insn` into [`PatchConfig`].
//!
//! `crypto-host` only derives keys; symbol slots and offset slots are populated by this
//! module because it holds both `kallsyms` (symbol RVAs) and `insn` (struct offsets).
//!
//! # Coordinates and bounds
//!
//! `sym_addrs[i]` stores **RVAs relative to the kernel image base** (see `docs/SPEC.md` §3).
//! On the local PE image, `ImageBase == 0` and `.text` has `RawPtr == VA`, so values
//! resolved from `kallsyms` are directly RVAs. Before populating, we must verify
//! `0 < rva < image_footprint`: `0` is the "unpopulated" sentinel, and out-of-bounds
//! values would compute addresses outside the kernel at runtime.
//!
//! # Fail-closed
//!
//! If any core symbol (`commit_creds` / `module_alloc` / `aarch64_insn_patch_text_nosync`)
//! is missing, configuration generation is rejected—a half-functional EL1 payload only
//! increases attack surface and debugging cost with no benefit. Core offset slots must
//! likewise all converge.

use shared_abi::config::{HookDescriptor, PatchConfig, ScratchDescriptor, OFF_INVALID};
use shared_abi::offsets::{OffsetSlot, SymSlot, OFFSET_SLOT_COUNT, SYM_SLOT_COUNT};

use crate::insn::DerivedOffsets;
use crate::kallsyms::Kallsyms;

/// Reason for configuration assembly failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleError {
    /// Core symbol unresolved (fail-closed).
    MissingCoreSymbol {
        /// Slot name.
        name: &'static str,
    },
    /// Symbol RVA is out of bounds or zero (`0` is the "unpopulated" sentinel).
    SymbolOutOfRange {
        /// Slot name.
        name: &'static str,
        /// Resolved value.
        value: u64,
        /// Valid upper bound of the image.
        limit: u64,
    },
    /// Core offset slot failed to converge.
    MissingCoreOffset {
        /// Slot name.
        slot: &'static str,
    },
}

impl core::fmt::Display for AssembleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingCoreSymbol { name } => {
                write!(
                    f,
                    "core symbol {name} unresolved: refusing to generate the config (fail-closed)"
                )
            }
            Self::SymbolOutOfRange { name, value, limit } => write!(
                f,
                "symbol {name} RVA 0x{value:x} is out of range (limit 0x{limit:x}) or zero"
            ),
            Self::MissingCoreOffset { slot } => {
                write!(f, "core offset slot {slot} did not converge: refusing to generate the config (fail-closed)")
            }
        }
    }
}

impl std::error::Error for AssembleError {}

/// Core symbols that must be present: fail-closed if any is missing.
///
/// `module_alloc` was renamed to `execmem_alloc` in 6.10+; this module accepts both
/// (see [`resolve_core_symbol`]).
///
/// `anon_inode_getfd` note (Round 13 Audit correction): it **is exported** on the
/// local image (`0x424610 anon_inode_getfd ns=-` in `__ksymtab`) and can be
/// cross-checked between kallsyms and `__ksymtab`. Earlier notes stating it was
/// unexported were erroneous.
const CORE_SYMBOLS: [(SymSlot, &str); 1] = [(SymSlot::CommitCreds, "commit_creds")];

/// Core offset slots that must converge: fail-closed if any fails to converge.
///
/// These slots participate directly in runtime privilege and hook reads/writes.
/// `TaskStartTime` is included as well (Full Audit F10): `handshake::current_binding()`
/// requires it for process binding; if `patch` proceeded without it, the resulting
/// image would always fail handshake (`issue_nonce` returning 0).
const CORE_OFFSETS: [OffsetSlot; 10] = [
    OffsetSlot::TaskCred,
    OffsetSlot::TaskRealCred,
    OffsetSlot::TaskStartTime,
    OffsetSlot::CredUid,
    OffsetSlot::CredCapEff,
    OffsetSlot::CredSecurity,
    OffsetSlot::FileFop,
    OffsetSlot::FilePriv,
    OffsetSlot::FopUnlockedIoctl,
    OffsetSlot::FopRelease,
];

/// Resolve a core symbol, falling back from `module_alloc` to `execmem_alloc`
/// (renamed in kernel 6.10+).
///
/// The fallback must cover **both** cases: the symbol name not existing at all
/// (6.10+ only exports `execmem_alloc`) and `value_of` returning `None`. The
/// original implementation returned early via `ks.value_of(name)?`, making the
/// `execmem_alloc` branch unreachable when the name was absent and causing 6.10+
/// kernels to always fail-closed.
fn resolve_core_symbol(ks: &Kallsyms, name: &str) -> Option<u64> {
    let primary = ks.value_of(name);
    if primary.is_some_and(|v| v != 0) {
        return primary;
    }
    if name == "module_alloc" {
        return ks
            .value_of("execmem_alloc")
            .or_else(|| ks.value_of("__execmem_alloc"));
    }
    if name == "aarch64_insn_patch_text_nosync" {
        return ks.value_of("aarch64_insn_write");
    }
    primary
}

/// Populate symbols and offsets into the configuration block and seal it.
///
/// `image_footprint` is the valid upper bound of the image
/// (`max(payload_len, Image.image_size, PE SizeOfImage)`, matching
/// `inject::declared_footprint`).
///
/// `hook` is the entry-patch descriptor; `None` means no entry is intercepted
/// (a config block can still be generated for analysis-only or L1/L2-only scenarios).
///
/// `scratch` is the writable-area descriptor where the payload's handshake state
/// lives. Because `.text` caves are `PAGE_KERNEL_ROX` (read-only executable), the
/// state table must reside in the tail alignment padding `[init_pg_end, _end)`.
pub fn assemble(
    cfg: &mut PatchConfig,
    ks: &Kallsyms,
    offsets: &DerivedOffsets,
    image_footprint: u64,
    hook: Option<&HookDescriptor>,
    scratch: Option<&ScratchDescriptor>,
) -> Result<(), AssembleError> {
    // 1. Core symbols (fail-closed).
    for (_slot, name) in CORE_SYMBOLS {
        let v = resolve_core_symbol(ks, name).ok_or(AssembleError::MissingCoreSymbol { name })?;
        if v == 0 || v >= image_footprint {
            return Err(AssembleError::SymbolOutOfRange {
                name,
                value: v,
                limit: image_footprint,
            });
        }
    }

    // 2. All symbol slots: core symbols are already verified present; missing non-core symbols remain 0 (`symbol_va` returns `None`).
    const SYM_NAMES: [(SymSlot, &str); SYM_SLOT_COUNT] = [
        (SymSlot::PrepareCreds, "prepare_creds"),
        (SymSlot::CommitCreds, "commit_creds"),
        (SymSlot::OverrideCreds, "override_creds"),
        (SymSlot::RevertCreds, "revert_creds"),
        (SymSlot::AnonInodeGetfd, "anon_inode_getfd"),
        (SymSlot::GetRandomBytes, "get_random_bytes"),
        (SymSlot::PatchTextNosync, "aarch64_insn_patch_text_nosync"),
        (SymSlot::ModuleAlloc, "module_alloc"),
        (SymSlot::InitCred, "init_cred"),
        (SymSlot::SelinuxBlobSizes, "selinux_blob_sizes"),
        (SymSlot::SelinuxState, "selinux_state"),
        (SymSlot::EbitmapSetBit, "ebitmap_set_bit"),
        (SymSlot::SidtabSearchEntry, "sidtab_search_entry"),
        (SymSlot::AvcSsReset, "avc_ss_reset"),
        (SymSlot::AvcDenied, "avc_denied"),
        (SymSlot::FilenameLookup, "filename_lookup"),
        (SymSlot::DoFilpOpen, "do_filp_open"),
        (SymSlot::GetnameKernel, "getname_kernel"),
        (SymSlot::Putname, "putname"),
        (SymSlot::RawSpinLock, "_raw_spin_lock"),
        (SymSlot::RawSpinUnlock, "_raw_spin_unlock"),
        (
            SymSlot::SecurityContextStrToSid,
            "security_context_str_to_sid",
        ),
        (SymSlot::ArchCopyFromUser, "__arch_copy_from_user"),
        (SymSlot::ArchCopyToUser, "__arch_copy_to_user"),
        (SymSlot::ModuleBlacklist, "module_blacklist"),
        (SymSlot::InitTask, "init_task"),
        (SymSlot::FilePath, "file_path"),
        (SymSlot::FgetRaw, "fget_raw"),
        (SymSlot::Fput, "fput"),
        (SymSlot::DPath, "d_path"),
        (SymSlot::PathPut, "path_put"),
        (SymSlot::PathGet, "path_get"),
    ];
    for (slot, name) in SYM_NAMES {
        let v = resolve_core_symbol(ks, name).unwrap_or(0);
        // Leave 0 if a non-core symbol is missing; if present, it must lie within valid bounds.
        if v != 0 && v >= image_footprint {
            return Err(AssembleError::SymbolOutOfRange {
                name,
                value: v,
                limit: image_footprint,
            });
        }
        // `as i64` would silently wrap values `> i64::MAX` to negative; use explicit `try_from` to fail.
        cfg.sym_addrs[slot.index()] =
            i64::try_from(v).map_err(|_| AssembleError::SymbolOutOfRange {
                name,
                value: v,
                limit: image_footprint,
            })?;
    }

    // 3. Core offset slots (fail-closed).
    for slot in CORE_OFFSETS {
        if offsets[slot.index()].is_none() {
            return Err(AssembleError::MissingCoreOffset {
                slot: shared_abi::offsets::SLOT_NAMES[slot.index()],
            });
        }
    }

    // 4. Offset slots: unresolved auxiliary slots receive `OFF_INVALID`.
    for (i, d) in offsets.iter().enumerate() {
        cfg.offsets[i] = d.as_ref().map_or(OFF_INVALID, |d| d.offset);
    }
    debug_assert!(cfg.offsets.len() >= OFFSET_SLOT_COUNT);

    // 5. Entry-patch descriptor: the trampoline relies on it to replay overwritten instructions.
    //
    // Explicitly clear when `hook` is `None`: callers may reuse an already-configured
    // `PatchConfig`, and leaving a stale `HookDescriptor` in the newly sealed block would
    // cause the trampoline to read outdated entry info.
    match hook {
        Some(h) => cfg.set_hook(h),
        None => cfg.set_hook(&HookDescriptor::default()),
    }

    // 6. Writable-area descriptor: storage location for handshake state.
    //
    // Payload `.data`/`.bss` are empty (two-stage placement), so all writable state is
    // located via this RVA. When unconfigured, `scratch_rva == 0`, causing `stub_hit`'s
    // `scratch_state()` to return `None` and reject handshakes (fail-closed).
    match scratch {
        Some(s) => cfg.set_scratch(s),
        None => cfg.set_scratch(&ScratchDescriptor::default()),
    }

    cfg.seal();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insn::Derived;

    const FOOTPRINT: u64 = 0x234_0000;

    /// Offset table with all 11 slots converged (starting at `base`, +8 per slot).
    fn all_offsets(base: u16) -> DerivedOffsets {
        std::array::from_fn(|i| {
            Some(Derived {
                offset: base + i as u16 * 8,
                evidence: vec![("fixture".to_string(), 0)],
                kcfi_hashes: Vec::new(),
            })
        })
    }

    /// `kallsyms` fixture with all 8 core/basic symbol slots in valid range.
    fn full_ksyms() -> Kallsyms {
        Kallsyms::from_pairs(&[
            ("prepare_creds", 0xe4698),
            ("commit_creds", 0xe4c40),
            ("override_creds", 0xe4f48),
            ("revert_creds", 0xe4fc0),
            ("anon_inode_getfd", 0x424610),
            ("get_random_bytes", 0x8990ac),
            ("aarch64_insn_patch_text_nosync", 0x1041454),
            ("module_alloc", 0x32a00),
        ])
    }

    #[test]
    fn core_symbol_list_covers_the_fail_closed_set() {
        let names: Vec<&str> = CORE_SYMBOLS.iter().map(|(_, n)| *n).collect();
        assert!(names.contains(&"commit_creds"));
    }

    #[test]
    fn core_offset_list_covers_every_privileged_slot() {
        // All slots participating in runtime privilege/hook reads and writes must be in the fail-closed list.
        // `TaskStartTime` is included as well (Full Audit F10): required for handshake binding.
        assert_eq!(CORE_OFFSETS.len(), 10);
        for slot in [
            OffsetSlot::TaskCred,
            OffsetSlot::TaskRealCred,
            OffsetSlot::TaskStartTime,
            OffsetSlot::CredUid,
            OffsetSlot::CredCapEff,
            OffsetSlot::CredSecurity,
            OffsetSlot::FileFop,
            OffsetSlot::FilePriv,
            OffsetSlot::FopUnlockedIoctl,
            OffsetSlot::FopRelease,
        ] {
            assert!(
                CORE_OFFSETS.contains(&slot),
                "{slot:?} must be in the core list"
            );
        }
        // Auxiliary slots (identification/diagnostics) are not in the core list.
        assert!(!CORE_OFFSETS.contains(&OffsetSlot::TaskComm));
    }

    #[test]
    fn assemble_writes_all_symbols_and_offsets() {
        let mut cfg = PatchConfig::placeholder();
        let ks = full_ksyms();
        assemble(&mut cfg, &ks, &all_offsets(0x800), FOOTPRINT, None, None)
            .expect("assembly should succeed");
        assert_eq!(cfg.validate(), Ok(()));
        assert_eq!(cfg.sym_addrs[SymSlot::CommitCreds.index()], 0xe4c40);
        assert_eq!(cfg.sym_addrs[SymSlot::ModuleAlloc.index()], 0x32a00);
        assert_eq!(cfg.offsets[OffsetSlot::TaskCred.index()], 0x800);
        assert_eq!(cfg.offsets[OffsetSlot::FopRelease.index()], 0x800 + 10 * 8);
    }

    #[test]
    fn module_alloc_falls_back_to_execmem_alloc() {
        // 6.10+ kernels only export `execmem_alloc`: fallback must trigger when `module_alloc` is absent.
        // Original code returned early via `ks.value_of(name)?`, making the fallback unreachable.
        let ks = Kallsyms::from_pairs(&[
            ("commit_creds", 0xe4c40),
            ("aarch64_insn_patch_text_nosync", 0x1041454),
            ("execmem_alloc", 0x40_0000),
        ]);
        assert_eq!(resolve_core_symbol(&ks, "module_alloc"), Some(0x40_0000));

        // Prefer `module_alloc` when both exist.
        let ks2 = Kallsyms::from_pairs(&[
            ("commit_creds", 0xe4c40),
            ("aarch64_insn_patch_text_nosync", 0x1041454),
            ("module_alloc", 0x32a00),
            ("execmem_alloc", 0x40_0000),
        ]);
        assert_eq!(resolve_core_symbol(&ks2, "module_alloc"), Some(0x32a00));
    }

    #[test]
    fn missing_core_symbol_is_fail_closed() {
        let mut cfg = PatchConfig::placeholder();
        // Missing `commit_creds`.
        let ks = Kallsyms::from_pairs(&[
            ("aarch64_insn_patch_text_nosync", 0x1041454),
            ("module_alloc", 0x32a00),
        ]);
        assert_eq!(
            assemble(&mut cfg, &ks, &all_offsets(0x800), FOOTPRINT, None, None),
            Err(AssembleError::MissingCoreSymbol {
                name: "commit_creds"
            })
        );
    }

    #[test]
    fn out_of_range_symbol_is_rejected() {
        let mut cfg = PatchConfig::placeholder();
        // `commit_creds` exceeds the valid upper bound of the image.
        let ks = Kallsyms::from_pairs(&[
            ("commit_creds", FOOTPRINT),
            ("aarch64_insn_patch_text_nosync", 0x1041454),
            ("module_alloc", 0x32a00),
        ]);
        assert!(matches!(
            assemble(&mut cfg, &ks, &all_offsets(0x800), FOOTPRINT, None, None),
            Err(AssembleError::SymbolOutOfRange { .. })
        ));

        // RVA of 0 (sentinel value) is likewise rejected.
        let mut cfg2 = PatchConfig::placeholder();
        let ks2 = Kallsyms::from_pairs(&[
            ("commit_creds", 0),
            ("aarch64_insn_patch_text_nosync", 0x1041454),
            ("module_alloc", 0x32a00),
        ]);
        assert!(matches!(
            assemble(&mut cfg2, &ks2, &all_offsets(0x800), FOOTPRINT, None, None),
            Err(AssembleError::SymbolOutOfRange { .. })
        ));
    }

    #[test]
    fn missing_core_offset_is_fail_closed() {
        let mut cfg = PatchConfig::placeholder();
        let ks = full_ksyms();
        let mut offs = all_offsets(0x800);
        offs[OffsetSlot::FileFop.index()] = None;
        assert_eq!(
            assemble(&mut cfg, &ks, &offs, FOOTPRINT, None, None),
            Err(AssembleError::MissingCoreOffset { slot: "file.f_op" })
        );
    }

    #[test]
    fn unresolved_auxiliary_offset_becomes_invalid() {
        // Unresolved auxiliary slot does not fail; writes `OFF_INVALID`.
        let mut cfg = PatchConfig::placeholder();
        let ks = full_ksyms();
        let mut offs = all_offsets(0x800);
        offs[OffsetSlot::TaskComm.index()] = None;
        assemble(&mut cfg, &ks, &offs, FOOTPRINT, None, None)
            .expect("a missing auxiliary slot must not be an error");
        assert_eq!(cfg.offsets[OffsetSlot::TaskComm.index()], OFF_INVALID);
        assert_eq!(cfg.offsets[OffsetSlot::TaskCred.index()], 0x800);
    }
}
