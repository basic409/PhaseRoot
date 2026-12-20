// SPDX-License-Identifier: GPL-2.0-only
//! Real-image regression tests.
//!
//! All existing unit tests use synthetic fixtures, which only prove "the parser follows
//! our assumed rules"; only a real-device image proves "our assumed rules are right".
//! This file locks in the measured baseline using `boot.img` at the workspace root
//! (6.6.57-android15 GKI, 100,663,296 B).
//!
//! # Why `#[ignore]` by default
//!
//! The image is 96 MiB and parsing `kallsyms` (107,912 symbols) takes several seconds;
//! running it on every `cargo test` noticeably slows iteration. CI runs it separately
//! via `cargo test --workspace -- --ignored`, or locally on demand:
//!
//! ```sh
//! cargo test -p patch-engine --test real_image -- --ignored --nocapture
//! ```
//!
//! When the image is absent, tests `eprintln!` and skip rather than failing—`boot.img`
//! is not checked into the repo (large and potentially device-licensed) and is typically
//! absent in CI.
//!
//! # Source of baseline values
//!
//! All values come from the measured records in `notes/OFFSETS.md`. **They are regression
//! baselines only and must never enter `patch-engine` production logic**—production code
//! must not contain any hardcoded offset or address constants.

use std::path::Path;

use patch_engine::bootimg::BootImage;
use patch_engine::image::Compression;
use patch_engine::kallsyms::Kallsyms;
use patch_engine::ksymtab::Ksymtab;

/// Read `boot.img` from the workspace root; returns `None` if missing.
fn load_boot_img() -> Option<(Vec<u8>, BootImage<'static>)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("boot.img");
    let Ok(data) = std::fs::read(&path) else {
        eprintln!("skipping: {} does not exist", path.display());
        return None;
    };
    // `BootImage` borrows `data`; use `Box::leak` so it lives for the test process (one-off).
    let leaked: &'static [u8] = Box::leak(data.into_boxed_slice());
    let img = BootImage::parse(leaked).ok()?;
    Some((leaked.to_vec(), img))
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn boot_image_layout_matches_measured_baseline() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    assert_eq!(img.header.header_version, 4, "boot header v4");
    assert_eq!(
        img.header.kernel_size, 36_313_600,
        "kernel is uncompressed ARM64"
    );
    assert_eq!(img.payload_start(), 0x1000);
    // `init_boot.img` has `kernel_size == 0`; this image carries a kernel payload.
    assert!(!img.kernel.is_empty());
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn ksymtab_parses_single_span_of_8433_symbols() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab should parse");
    assert_eq!(tab.spans().len(), 1, "single span");
    assert_eq!(tab.len(), 8433, "exported symbol count");
    let (lo, hi) = tab.spans()[0];
    assert_eq!((lo, hi), (0x166_6250, 0x167_ed90));
    // Exactly 2 exported data symbols are not 4-byte aligned (`hex_asc` / `hex_asc_upper`).
    let unaligned = tab.entries().iter().filter(|e| e.value % 4 != 0).count();
    assert_eq!(unaligned, 2, "exactly two unaligned exported symbols");
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn kallsyms_layout_matches_measured_baseline() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms should parse");
    let lay = ks.layout();
    assert_eq!(lay.offsets_at, 0x148_08b0, "kallsyms_offsets");
    assert_eq!(lay.token_index_at, 0x148_06b0, "kallsyms_token_index");
    assert_eq!(lay.token_table_at, 0x148_0320, "kallsyms_token_table");
    assert_eq!(lay.markers_at, 0x147_fc88, "kallsyms_markers");
    assert_eq!(lay.marker_count, 422, "markers entry count");
    assert_eq!(lay.names_at, 0x131_0a48, "kallsyms_names (8-byte aligned)");
    assert_eq!(lay.symbol_count, 107_912, "num_syms");
    // First two symbols must be `_text` / `_stext` (ARM64 symbols #0 and #1).
    // If ULEB128 two-byte prefix handling breaks, symbol #0 shifts to a tracepoint or similar.
    assert_eq!(ks.symbols()[0].name, "_text");
    assert_eq!(ks.symbols()[1].name, "_stext");
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn kallsyms_cross_validates_against_ksymtab() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    // `Kallsyms::parse` already runs full cross-validation internally; assert it succeeds here.
    let ks = Kallsyms::parse(img.kernel, &tab).expect("the 8433/8433 cross-check should pass");
    // Spot-check several exported symbols: kallsyms values must match `__ksymtab`.
    for (name, want) in [
        ("prepare_creds", 0xe4698u64),
        ("override_creds", 0xe4f48),
        ("revert_creds", 0xe4fc0),
        ("anon_inode_getfd", 0x424610),
        ("get_random_bytes", 0x8990ac),
    ] {
        assert_eq!(ks.value_of(name), Some(want), "{name}");
        assert_eq!(
            tab.lookup(name).map(|s| s.value),
            Some(want),
            "{name} ksymtab"
        );
    }
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn unexported_core_symbols_resolve_from_kallsyms() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms");
    // These three are core symbols but **unexported**, so they can only be resolved via kallsyms.
    assert!(tab.lookup("commit_creds").is_none(), "not exported");
    assert!(
        tab.lookup("aarch64_insn_patch_text_nosync").is_none(),
        "not exported"
    );
    assert!(tab.lookup("module_alloc").is_none(), "not exported");
    assert_eq!(ks.value_of("commit_creds"), Some(0xe4c40));
    assert_eq!(
        ks.value_of("aarch64_insn_patch_text_nosync"),
        Some(0x1041454)
    );
    assert_eq!(ks.value_of("module_alloc"), Some(0x32a00));
    // Duplicate symbol name: `dev_open` has one local `t` and one global `T`.
    let all = ks.all_named("dev_open");
    assert_eq!(all.len(), 2, "dev_open should have two entries");
    assert!(all.iter().any(|s| s.value == 0xb790cc && s.kind == 't'));
    assert!(all.iter().any(|s| s.value == 0xd6e780 && s.kind == 'T'));
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn all_eleven_offsets_derive_to_measured_values() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms");
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);

    let derived = patch_engine::insn::derive(img.kernel, &resolve, &next_symbol)
        .expect("all 14 slots should converge");
    let want = [
        0x820u16, // TaskCred
        0x818,    // TaskRealCred
        0x758,    // TaskStartTime
        0x830,    // TaskComm
        0x08,     // CredUid
        0x40,     // CredCapEff
        0x80,     // CredSecurity
        0xc0,     // FileFop
        0xd8,     // FilePriv
        0x48,     // FopUnlockedIoctl
        0x78,     // FopRelease
        0x8e8,    // TaskSeccompMode
        0x5a0,    // TaskMm
        0x61c,    // TaskTgid
    ];
    for (i, expected) in want.iter().enumerate() {
        let got = derived[i].as_ref().unwrap_or_else(|| {
            panic!(
                "slot {} did not converge",
                shared_abi::offsets::SLOT_NAMES[i]
            )
        });
        assert_eq!(
            got.offset,
            *expected,
            "{}",
            shared_abi::offsets::SLOT_NAMES[i]
        );
    }
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn entry_candidates_screen_to_two_usable() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms");
    let results = patch_engine::entry::screen(img.kernel, &ks);

    let usable: Vec<_> = results
        .iter()
        .filter(|(_, _, v)| matches!(v, patch_engine::Verdict::Usable { .. }))
        .map(|(n, _, _)| n.as_str())
        .collect();
    assert_eq!(
        usable,
        vec!["__arm64_sys_reboot", "__arm64_sys_syslog"],
        "2 of the 4 candidates on this host are usable"
    );
    // Both ENOSYS stubs must be rejected.
    for name in ["__arm64_sys_kexec_load", "__arm64_sys_acct"] {
        let (_, _, v) = results.iter().find(|(n, _, _)| n == name).unwrap();
        match v {
            patch_engine::Verdict::Rejected { why } => {
                assert!(why.contains("ENOSYS"), "{name}: {why}")
            }
            patch_engine::Verdict::Usable { .. } => panic!("{name} must be rejected"),
        }
    }
    // Both usable entries start with `paciasp`; replay ordering is a hard constraint.
    for name in ["__arm64_sys_reboot", "__arm64_sys_syslog"] {
        let (_, _, v) = results.iter().find(|(n, _, _)| n == name).unwrap();
        if let patch_engine::Verdict::Usable { prologue, .. } = v {
            assert_eq!(
                prologue[0].raw, 0xD503_233F,
                "{name} first instruction is paciasp"
            );
        }
    }
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn hook_patch_encodes_adr_and_branch() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms");
    let stub = 0x234_0000usize;

    for (name, entry) in [
        ("__arm64_sys_reboot", 0xe62c0usize),
        ("__arm64_sys_syslog", 0x13c780),
    ] {
        let mcount = patch_engine::entry::read_mcount_table(img.kernel, &ks);
        let v =
            patch_engine::entry::judge(img.kernel, entry, mcount.as_ref().map(|t| t.as_deref()));
        let p = patch_engine::plan_hook(name, &v, stub, 0x1000)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(p.insns[0], 0x1000_004A, "adr x10, #8");
        assert_eq!(p.resume, entry + 8);
        assert!(p.needs_paciasp, "{name} prologue contains paciasp");
        assert_eq!(p.displaced[0], 0xD503_233F);
        // Target of `b` must land exactly on the stub.
        let imm26 = (p.insns[1] & 0x03FF_FFFF) as i64;
        let off = if imm26 & 0x0200_0000 != 0 {
            (imm26 - 0x0400_0000) * 4
        } else {
            imm26 * 4
        };
        assert_eq!(entry + 4 + off as usize, stub, "the b target of {name}");
    }
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn assemble_produces_valid_config_with_hook() {
    let Some((_, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms");
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);
    let derived = patch_engine::insn::derive(img.kernel, &resolve, &next_symbol).expect("derive");

    let hook = shared_abi::HookDescriptor {
        entry_rva: 0xe62c0,
        displaced0: 0xD503_233F,
        displaced1: 0xD105_43FF,
        resume_rva: 0xe62c8,
    };
    let mut cfg = shared_abi::PatchConfig::placeholder();
    patch_engine::assemble(&mut cfg, &ks, &derived, 0x234_0000, Some(&hook), None)
        .expect("assemble should succeed");
    assert_eq!(cfg.validate(), Ok(()));

    // 512 B round-trip.
    let raw = cfg.to_bytes();
    assert_eq!(raw.len(), 512);
    let back = shared_abi::PatchConfig::from_bytes(&raw).expect("from_bytes");
    assert_eq!(back.hook(), hook);
    assert_eq!(
        back.sym_addrs[shared_abi::offsets::SymSlot::CommitCreds.index()],
        0xe4c40
    );
    assert_eq!(
        back.offsets[shared_abi::offsets::OffsetSlot::TaskCred.index()],
        0x820
    );
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn one_shot_patch_rewrites_entry_and_keeps_everything_else() {
    let Some((data, img)) = load_boot_img() else {
        return;
    };
    let tab = Ksymtab::parse(img.kernel).expect("__ksymtab");
    let ks = Kallsyms::parse(img.kernel, &tab).expect("kallsyms");
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);
    let derived = patch_engine::insn::derive(img.kernel, &resolve, &next_symbol).expect("derive");

    let stub = 0x234_0000usize;
    // Build blob from kernel-stub static library; skip if missing.
    let audit_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/stub-audit");
    let blob = if audit_dir.join("stub.elf").is_file() && audit_dir.join("stub.bin").is_file() {
        patch_engine::load_prebuilt_blob(&audit_dir).expect("blob")
    } else {
        let lib = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/aarch64-unknown-none-softfloat/release/libkernel_stub.a");
        let link = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kernel-stub/link.ld");
        if !lib.is_file() {
            eprintln!(
                "skipping: {} does not exist(build kernel-stub first)",
                lib.display()
            );
            return;
        }
        let work =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/phaseroot-real-image-test");
        patch_engine::build_blob(&lib, &link, &work).expect("blob")
    };

    // Pick syslog via `entry_id = 1` to verify per-device diversity.
    let screened = patch_engine::entry::screen(img.kernel, &ks);
    let (name, _entry, verdict) = patch_engine::entry::pick_by_entry_id(&screened, 1)
        .expect("there should be a usable entry");
    assert_eq!(name, "__arm64_sys_syslog");
    let hook = patch_engine::plan_hook(name, verdict, stub, blob.len()).expect("hook");
    assert_eq!(hook.entry, 0x13c780);

    // Consistent with `patch`: locate replay slot first, then write displaced original instructions.
    let mut blob = blob;
    let (slot0, slot1) = patch_engine::blob::find_replay_slot(&blob).expect("replay slot");
    patch_engine::blob::write_replay_slot(&mut blob, hook.displaced).expect("fill replay slot");

    let hd = shared_abi::HookDescriptor {
        entry_rva: hook.entry as u64,
        displaced0: hook.displaced[0],
        displaced1: hook.displaced[1],
        resume_rva: hook.resume as u64,
    };
    let mut cfg = shared_abi::PatchConfig::placeholder();
    patch_engine::assemble(&mut cfg, &ks, &derived, 0x234_0000, Some(&hd), None).expect("assemble");

    let (out, plan) = patch_engine::inject(&img, &data, &blob, &cfg.to_bytes(), 4096, Some(&hook))
        .expect("inject");
    assert_eq!(out.len(), data.len(), "partition length unchanged");
    assert_eq!(plan.stub_offset, stub);

    // Entry is rewritten to `adr x10, #8` + `b <stub>`.
    let at = 0x1000 + hook.entry;
    let w0 = u32::from_le_bytes(out[at..at + 4].try_into().unwrap());
    let w1 = u32::from_le_bytes(out[at + 4..at + 8].try_into().unwrap());
    assert_eq!(w0, 0x1000_004A, "adr x10, #8");
    assert_eq!(w1, hook.insns[1], "b <stub>");
    // Original instruction is no longer `paciasp`.
    assert_ne!(w0, 0xD503_233F);

    // The other candidate entry remains untouched (per-device diversity: only one patched).
    let other = 0x1000 + 0xe62c0;
    assert_eq!(
        &out[other..other + 8],
        &data[other..other + 8],
        "reboot was not selected and must stay verbatim"
    );

    // Trampoline replay slot: the two displaced original instructions must be written here.
    //
    // The first 8 bytes of the entry were overwritten with `adr x10,#8` + `b <stub>`, so
    // the original function will no longer execute them; omitting replay unbalances the
    // stack frame and missing `paciasp` breaks epilogue `autiasp` authentication.
    //
    // `slot0`/`slot1` were located **before** filling (after filling, the `nop` anchors are gone).
    let blob_lo = 0x1000 + stub;
    let blob_hi = blob_lo + blob.len();
    let r0 = u32::from_le_bytes(
        out[blob_lo + slot0..blob_lo + slot0 + 4]
            .try_into()
            .unwrap(),
    );
    let r1 = u32::from_le_bytes(
        out[blob_lo + slot1..blob_lo + slot1 + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(r0, hook.displaced[0], "replay slot 0 must be paciasp");
    assert_eq!(
        r1, hook.displaced[1],
        "replay slot 1 must be the stack adjustment"
    );
    assert_eq!(
        r0, 0xD503_233F,
        "the entry prologue starts with paciasp on this host"
    );
    // `HookDescriptor` and the replay slot must match byte-for-byte (trampoline and config are two independent paths).
    assert_eq!(hd.displaced0, r0);
    assert_eq!(hd.displaced1, r1);

    // Only the header and entry may differ outside the blob range.
    let outside: Vec<usize> = (0..data.len())
        .filter(|&i| data[i] != out[i] && (i < blob_lo || i >= blob_hi))
        .collect();
    // `kernel_size` (0x8..0xc) + `image_size` (0x1012) + PE `SizeOfImage` (0x1092)
    // + 8-byte entry = 13 bytes.
    assert_eq!(
        outside.len(),
        13,
        "differences outside the blob: {outside:x?}"
    );
    assert!(outside
        .iter()
        .all(|&i| i < 0x1100 || (at..at + 8).contains(&i)));
}

#[test]
#[ignore = "requires boot.img (96 MiB) at the workspace root"]
fn init_boot_img_has_no_kernel_payload() {
    // `init_boot.img` has `kernel_size == 0`; the injector rejects it by design.
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("init_boot.img");
    let Ok(data) = std::fs::read(&path) else {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    };
    let img = BootImage::parse(&data).expect("init_boot.img should parse");
    assert_eq!(img.header.kernel_size, 0, "carries only a ramdisk");
    assert!(img.kernel.is_empty());
    assert!(!img.ramdisk.is_empty());
    // ramdisk is LZ4 legacy.
    assert!(matches!(
        Compression::detect(img.ramdisk),
        Compression::Lz4Legacy
    ));
}
