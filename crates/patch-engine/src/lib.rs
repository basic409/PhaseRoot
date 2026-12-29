// SPDX-License-Identifier: GPL-2.0-only
//! Offline patch engine: `boot.img` unpack/repack, kernel payload scanning, and stub injection.
//!
//! This crate performs **offline** host-side work only and therefore uses `std`.
//! Not a single line of this crate may ever run inside the kernel.

#![deny(missing_docs)]

pub mod assemble;
pub mod blob;
pub mod bootimg;
pub mod entry;
pub mod hole;
pub mod hook;
pub mod image;
pub mod initrc;
pub mod inject;
pub mod insn;
pub mod kallsyms;
pub mod ksu_ramdisk;
pub mod ksymtab;
pub mod pe;
pub mod rox_map;
pub mod scan;
pub mod scratch;
pub mod selinux_abi;
pub mod typehash;
pub mod unpatch;

pub use assemble::{assemble, AssembleError};
pub use blob::{
    binary_size, build_blob, find_hash_slots, find_hook_symbols, find_replay_slot,
    load_prebuilt_blob, valid_block_modules, write_block_modules, write_block_modules_masked,
    write_cfi_allow_ids, write_hash_slots, write_orig_trampoline, write_replay_slot, BlobError,
    HookElfOffsets, BLOCK_MODULES_CAP, BLOCK_MODULES_MAX_LEN, DEFAULT_BLOCK_MODULES,
};
pub use bootimg::{BootError, BootHeader, BootImage};
pub use entry::{screen, Replay, Verdict};
pub use hole::{find_hole, verify_hole, Hole, HoleError, HoleKind};
pub use hook::{plan_hook, HookError, HookPatch};
pub use image::{DecompressError, ImageHeader};
pub use inject::{
    apply_extra_hooks, find_config_slot, inject, inject_into_hole, plan, ExtraHookPatch,
    InjectError, InjectPlan, DEFAULT_ALIGN,
};
pub use insn::{derive, Derived, DerivedOffsets, InsnError};
pub use kallsyms::{KallSym, Kallsyms, KallsymsError, KallsymsLayout};
pub use ksu_ramdisk::{
    detect_apatch_kernel, detect_ksu_gki_in_kallsyms, detect_ksu_gki_kernel, inspect_ksu_boot,
    restore_ksu_boot, unpatch_apatch_kernel, ApatchKernelInfo, CpioArchive, CpioEntry,
    KsuInspectReport, KsuRamdiskError, KsuRestoreReport,
};
pub use ksymtab::{Ksymtab, KsymtabError, SymEntry};
pub use pe::PeImage;
pub use scratch::{find_scratch, verify_scratch, Scratch, ScratchError};
pub use selinux_abi::{detect_selinux_abi, AvcDeniedShape, SelinuxKernelAbi};
pub use typehash::{detect_cfi_scheme, extract_type_hash, CfiScheme, HashError, TypeHash};
pub use unpatch::{
    find_patch_config, unpatch_boot_image, unpatch_kernel, UnpatchError, UnpatchReport,
};
