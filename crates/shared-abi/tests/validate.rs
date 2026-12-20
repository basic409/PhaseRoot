// SPDX-License-Identifier: GPL-2.0-only
//! Value-range validation for `PatchConfig`: version/length mismatches, unknown feature bits,
//! and invalid slots must all have well-defined behavior rather than "best-effort" handling.

use shared_abi::config::{PatchConfig, PatchError, PatchFlags, OFF_INVALID};
use shared_abi::errno::Errno;
use shared_abi::offsets::{
    OffsetSlot, SymSlot, OFFSET_SLOT_COUNT, SLOT_NAMES, SYM_NAMES, SYM_SLOT_COUNT,
};

#[test]
fn rejects_bad_version_and_size() {
    let mut cfg = PatchConfig::placeholder();
    cfg.seal();

    let mut wrong_version = cfg;
    wrong_version.version = 99;
    assert_eq!(wrong_version.validate(), Err(PatchError::BadVersion));

    let mut wrong_size = cfg;
    wrong_size.size = 1024;
    assert_eq!(wrong_size.validate(), Err(PatchError::BadSize));

    let mut wrong_magic = cfg;
    wrong_magic.magic = 0;
    assert_eq!(wrong_magic.validate(), Err(PatchError::BadMagic));

    let raw = cfg.to_bytes();
    assert_eq!(
        PatchConfig::from_bytes(&raw[..511]),
        Err(PatchError::BadLength)
    );
    assert_eq!(PatchConfig::from_bytes(&raw), Ok(cfg));
}

#[test]
fn unknown_flag_bits_survive_round_trip() {
    // When an older parser reads a newer image, unknown bits must be preserved verbatim rather than stripped.
    let mut cfg = PatchConfig::placeholder();
    cfg.flags = PatchFlags::L1_VFS.0 | (1 << 9);
    cfg.seal();
    let back = PatchConfig::from_bytes(&cfg.to_bytes()).unwrap();
    assert_eq!(back.flags & PatchFlags::KNOWN, PatchFlags::L1_VFS.0);
    assert_ne!(back.flags & !PatchFlags::KNOWN, 0);
    assert!(PatchFlags(PatchFlags::L1_VFS.0 | (1 << 9)).contains(PatchFlags::L1_VFS));
    assert!(!PatchFlags(1 << 9).contains(PatchFlags::L1_VFS));
}

#[test]
fn runtime_requires_both_v1_fields_even_when_crc_is_valid() {
    for (selector, key, admitted) in [
        (0, [0; 32], false),
        (7, [0; 32], false),
        (0, [9; 32], false),
        (7, [9; 32], true),
    ] {
        let mut cfg = PatchConfig::placeholder();
        cfg.fast_fail_key = selector;
        cfg.verify_key = key;
        cfg.seal();
        let mut raw = cfg.to_bytes();
        assert!(PatchConfig::from_bytes(&raw).is_ok());
        assert_eq!(PatchConfig::from_runtime_bytes(&raw).is_some(), admitted);
        raw[12] ^= 1;
        assert!(PatchConfig::from_runtime_bytes(&raw).is_none());
    }
}

#[test]
fn offset_slots_report_invalid_and_oob() {
    let mut cfg = PatchConfig::placeholder();
    assert_eq!(cfg.offset_of_slot(OffsetSlot::TaskCred.index()), None);
    cfg.offsets[OffsetSlot::TaskCred.index()] = 0x40;
    assert_eq!(cfg.offset_of_slot(OffsetSlot::TaskCred.index()), Some(0x40));
    cfg.offsets[OffsetSlot::TaskStartTime.index()] = OFF_INVALID;
    assert_eq!(cfg.offset_of_slot(OffsetSlot::TaskStartTime.index()), None);
    assert_eq!(cfg.offset_of_slot(usize::MAX), None);
}

#[test]
fn symbol_slots_are_relative_offsets() {
    let mut cfg = PatchConfig::placeholder();
    assert_eq!(cfg.symbol_va(SymSlot::CommitCreds.index(), 0x1000), None);
    cfg.sym_addrs[SymSlot::CommitCreds.index()] = 0x200;
    assert_eq!(
        cfg.symbol_va(SymSlot::CommitCreds.index(), 0x1000),
        Some(0x1200)
    );
    assert_eq!(cfg.symbol_va(usize::MAX, 0x1000), None);
}

#[test]
fn placeholder_is_findable_and_invalid_until_sealed() {
    // The injector locates the slot by signature; an unsealed placeholder must be rejected by `validate()`.
    let raw = PatchConfig::placeholder().to_bytes();
    assert_eq!(&raw[..8], &PatchConfig::SIGNATURE);
    assert_eq!(PatchConfig::from_bytes(&raw), Err(PatchError::BadCrc));
}

#[test]
fn names_and_errno_are_consistent() {
    assert_eq!(SLOT_NAMES.len(), OFFSET_SLOT_COUNT);
    assert_eq!(SYM_NAMES.len(), SYM_SLOT_COUNT);
    assert_eq!(PatchError::BadCrc.as_errno(), -Errno::EINVAL.as_i32().abs());
    assert!(PatchError::BadMagic.as_errno() < 0);
}
