// SPDX-License-Identifier: GPL-2.0-only
//! Binary layout lock: any field addition, removal, or modification must fail here first.

use core::mem::{offset_of, size_of};
use shared_abi::config::{OFF_INVALID, SYM_SLOTS};
use shared_abi::ioctl::GrantSessionReq;
use shared_abi::{
    Errno, HookDescriptor, PatchConfig, PatchError, PatchFlags, SessionBinding, StubIoctl, MAGIC,
    SIZE,
};

#[test]
fn patch_config_is_512_bytes_aligned_8() {
    assert_eq!(size_of::<PatchConfig>(), SIZE);
    assert_eq!(size_of::<PatchConfig>(), 512);
    assert_eq!(core::mem::align_of::<PatchConfig>(), 8);
}

#[test]
fn patch_config_field_offsets_match_spec() {
    assert_eq!(offset_of!(PatchConfig, magic), 0x000);
    assert_eq!(offset_of!(PatchConfig, version), 0x004);
    assert_eq!(offset_of!(PatchConfig, size), 0x006);
    assert_eq!(offset_of!(PatchConfig, crc32), 0x008);
    assert_eq!(offset_of!(PatchConfig, entry_id), 0x00C);
    assert_eq!(offset_of!(PatchConfig, flags), 0x00E);
    assert_eq!(offset_of!(PatchConfig, fast_fail_key), 0x010);
    assert_eq!(offset_of!(PatchConfig, verify_key), 0x018);
    assert_eq!(offset_of!(PatchConfig, priv_dir_hash), 0x038);
    assert_eq!(offset_of!(PatchConfig, sym_addrs), 0x048);
    assert_eq!(offset_of!(PatchConfig, offsets), 0x148);
    assert_eq!(offset_of!(PatchConfig, reserved), 0x188);
}

#[test]
fn hook_descriptor_round_trips_through_reserved() {
    // The trampoline relies on this to replay displaced instructions; encoding must be little-endian
    // and match the first 24 bytes of `reserved`.
    let hook = HookDescriptor {
        entry_rva: 0xe62c0,
        displaced0: 0xD503_233F, // paciasp
        displaced1: 0xD105_43FF, // sub sp,sp,#0x150
        resume_rva: 0xe62c8,
    };
    assert!(hook.is_configured());

    let mut cfg = PatchConfig::placeholder();
    cfg.set_hook(&hook);
    assert_eq!(cfg.hook(), hook);

    // `reserved` is covered by CRC-32; must re-`seal()` after writing, otherwise `from_bytes` rejects it.
    cfg.seal();
    assert_eq!(cfg.validate(), Ok(()));

    // After serialization it must land at the start of `reserved`, and the full round-trip must preserve all fields.
    let raw = cfg.to_bytes();
    assert_eq!(&raw[0x188..0x188 + HookDescriptor::SIZE], &hook.to_bytes());
    let back = PatchConfig::from_bytes(&raw).unwrap();
    assert_eq!(back.hook(), hook);

    // When unconfigured, `entry_rva == 0`; the trampoline must treat this as "do not intercept".
    let empty = PatchConfig::placeholder();
    assert!(!empty.hook().is_configured());
    assert_eq!(empty.hook(), HookDescriptor::default());
}

#[test]
fn hook_descriptor_is_24_bytes() {
    assert_eq!(HookDescriptor::SIZE, 24);
    assert_eq!(HookDescriptor::default().to_bytes(), [0u8; 24]);
    // Must not exceed the 120-byte `reserved` area: compile-time assertion fails immediately on layout drift.
    const _: () = assert!(HookDescriptor::SIZE <= 120);
}

#[test]
fn default_config_is_sealable_and_valid() {
    let mut cfg = PatchConfig {
        entry_id: 2,
        flags: PatchFlags::L1_VFS.0,
        ..PatchConfig::default()
    };
    cfg.seal();
    assert_eq!(cfg.validate(), Ok(()));
    assert_eq!(cfg.entry_id, 2);
}

#[test]
fn roundtrip_preserves_every_field() {
    let mut cfg = PatchConfig {
        entry_id: 3,
        flags: PatchFlags::PERSIST_CRED.0,
        fast_fail_key: 0xDEAD_BEEF_CAFE_1234,
        verify_key: [0xA5; 32],
        priv_dir_hash: [0x5A; 16],
        ..PatchConfig::default()
    };
    cfg.sym_addrs[0] = -0x1200;
    cfg.sym_addrs[7] = 0x40_0000;
    cfg.offsets[0] = 0x18;
    cfg.seal();

    let raw = cfg.to_bytes();
    let back = PatchConfig::from_bytes(&raw).expect("parse failed");
    assert_eq!(back, cfg);
    assert_eq!(back.fast_fail_key, 0xDEAD_BEEF_CAFE_1234);
    assert_eq!(back.sym_addrs[SYM_SLOTS - 1], 0);
    assert_eq!(back.offsets[1], OFF_INVALID);
}

#[test]
fn tampered_payload_is_rejected_by_crc() {
    let mut cfg = PatchConfig::default();
    cfg.seal();
    let mut raw = cfg.to_bytes();
    // Mutate one symbol offset without recomputing CRC.
    raw[0x48] ^= 0x01;
    assert_eq!(PatchConfig::from_bytes(&raw), Err(PatchError::BadCrc));
}

#[test]
fn bad_magic_and_length_are_rejected() {
    let mut cfg = PatchConfig::default();
    cfg.seal();
    let mut raw = cfg.to_bytes();
    raw[0] = 0;
    assert_eq!(PatchConfig::from_bytes(&raw), Err(PatchError::BadMagic));
    assert_eq!(
        PatchConfig::from_bytes(&raw[..511]),
        Err(PatchError::BadLength)
    );
}

#[test]
fn symbol_va_resolves_against_kernel_base() {
    // Symbol slots store RVAs relative to the kernel image base (same coordinate space as
    // `__ksymtab` / `kallsyms`), NOT relative to the stub placement—if M2 moves the payload into
    // module memory, the stub placement and kernel `_text` KASLR slides are independent, so
    // basing off the stub would crash.
    let mut cfg = PatchConfig::default();
    cfg.sym_addrs[0] = 0x8000;
    cfg.sym_addrs[1] = -0x10;
    cfg.sym_addrs[2] = 0;

    assert_eq!(
        cfg.symbol_va(0, 0xFFFF_0000_0000_0000),
        Some(0xFFFF_0000_0000_8000)
    );
    assert_eq!(cfg.symbol_va(1, 0x1_0000), Some(0xFFF0));
    assert_eq!(cfg.symbol_va(2, 0x1_0000), None);
    assert_eq!(cfg.symbol_va(SYM_SLOTS, 0x1_0000), None);

    // Real device `boot.img`: kernel image base `0xffffffc080000000`, `commit_creds` RVA = 0xe4c40.
    cfg.sym_addrs[1] = 0xe4c40;
    assert_eq!(
        cfg.symbol_va(1, 0xffff_ffc0_8000_0000),
        Some(0xffff_ffc0_800e_4c40)
    );
}

#[test]
fn ioctl_command_words_are_stable() {
    assert_eq!(StubIoctl::GrantSession as u32, 0x4B01);
    assert_eq!(StubIoctl::ExecTransientSu as u32, 0x4B02);
    assert_eq!(StubIoctl::RegisterModProc as u32, 0x4B03);
    assert_eq!(StubIoctl::CommitVfsMap as u32, 0x4B04);
    assert_eq!(StubIoctl::SetHideTarget as u32, 0x4B05);
    assert_eq!(StubIoctl::RevokeAll as u32, 0x4B06);
    assert_eq!(StubIoctl::RevokeSession as u32, 0x4B07);
    assert_eq!(StubIoctl::SetPolicyUid as u32, 0x4B08);
    assert_eq!(StubIoctl::PatchBootState as u32, 0x4B09);

    assert_eq!(StubIoctl::from_raw(0x4B07), Ok(StubIoctl::RevokeSession));
    assert_eq!(StubIoctl::from_raw(0x4B09), Ok(StubIoctl::PatchBootState));
    assert_eq!(StubIoctl::from_raw(0x1234), Err(Errno::EINVAL));
}

#[test]
fn session_binding_rejects_foreign_and_reused_pid() {
    let b = SessionBinding {
        session_id: 1,
        tgid: 4242,
        start_time: 1_000,
        uid: 10_123,
    };
    assert!(b.matches(4242, 1_000, 10_123));
    assert!(
        !b.matches(4243, 1_000, 10_123),
        "a process with a different parent chain is not the same session"
    );
    assert!(
        !b.matches(4242, 1_001, 10_123),
        "PID reuse must be rejected"
    );
    assert!(!b.matches(4242, 1_000, 0), "uid mismatch must be rejected");
}

#[test]
fn errno_encoding_is_negative() {
    assert_eq!(Errno::EPERM.as_i32(), -1);
    assert_eq!(Errno::EINVAL.as_i32(), -22);
    assert_eq!(Errno::EBADF.as_i32(), -9);
    assert_eq!(Errno::EACCES.as_i32(), -13);
    assert_eq!(size_of::<GrantSessionReq>(), 40);
    assert_eq!(MAGIC, 0x5052_4B31);
}

#[test]
fn anon_inode_getfd_hash_round_trips_and_is_crc_protected() {
    let mut cfg = PatchConfig::placeholder();
    assert_eq!(cfg.anon_inode_getfd_hash(), 0);
    cfg.set_anon_inode_getfd_hash(0xbfed_0884);
    assert_eq!(cfg.anon_inode_getfd_hash(), 0xbfed_0884);
    cfg.seal();

    let mut raw = cfg.to_bytes();
    assert_eq!(&raw[0x188 + 40..0x188 + 44], &0xbfed_0884u32.to_le_bytes());
    let back = PatchConfig::from_bytes(&raw).expect("round-trip");
    assert_eq!(back.anon_inode_getfd_hash(), 0xbfed_0884);

    raw[0x188 + 40] ^= 1;
    assert_eq!(PatchConfig::from_bytes(&raw), Err(PatchError::BadCrc));
}

#[test]
fn kdf_profile_round_trips_and_is_crc_protected() {
    let mut cfg = PatchConfig::placeholder();
    assert_eq!(cfg.kdf_profile(), shared_abi::config::KDF_PROFILE_LEGACY);
    cfg.set_kdf_profile(shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1);
    cfg.seal();
    let mut raw = cfg.to_bytes();
    assert_eq!(
        raw[0x188 + 108],
        shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1
    );
    let back = PatchConfig::from_bytes(&raw).expect("round-trip");
    assert_eq!(
        back.kdf_profile(),
        shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1
    );
    raw[0x188 + 108] ^= 1;
    assert_eq!(PatchConfig::from_bytes(&raw), Err(PatchError::BadCrc));
}

#[test]
fn stub_fingerprint_round_trips_and_is_crc_protected() {
    let mut cfg = PatchConfig::placeholder();
    assert_eq!(cfg.stub_fingerprint(), 0);
    cfg.set_stub_fingerprint(0x0123_4567_89ab_cdef);
    assert_eq!(cfg.stub_fingerprint(), 0x0123_4567_89ab_cdef);
    assert_eq!(cfg.payload_version(), 0);
    cfg.set_payload_version(4);
    assert_eq!(cfg.payload_version(), 4);
    cfg.seal();

    let mut raw = cfg.to_bytes();
    assert_eq!(
        &raw[0x188 + 112..0x188 + 120],
        &0x0123_4567_89ab_cdefu64.to_le_bytes()
    );
    assert_eq!(&raw[0x188 + 110..0x188 + 112], &4u16.to_le_bytes());
    let back = PatchConfig::from_bytes(&raw).expect("round-trip");
    assert_eq!(back.stub_fingerprint(), 0x0123_4567_89ab_cdef);
    assert_eq!(back.payload_version(), 4);

    raw[0x188 + 112] ^= 1;
    assert_eq!(PatchConfig::from_bytes(&raw), Err(PatchError::BadCrc));

    let mut raw_ver = cfg.to_bytes();
    raw_ver[0x188 + 110] ^= 1;
    assert_eq!(PatchConfig::from_bytes(&raw_ver), Err(PatchError::BadCrc));
}
