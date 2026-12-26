// SPDX-License-Identifier: GPL-2.0-only
//! Minimal PhaseRoot EL1 kernel payload.
//!
//! Produces usable code only for `aarch64-unknown-none` as a position-independent `staticlib`,
//! injected offline by `patch-engine`. All exported symbols are GOT-free PIC (see
//! `docs/SPEC.md` §4). On non-aarch64 hosts this crate stays minimal so `cargo test --workspace`
//! and `cargo clippy --workspace` succeed.
//!
//! Core components:
//! 1. `global_asm!` zero-memory-access trampoline (fast-fail miss path builds no stack frame);
//! 2. `stub_hit`: Rust state-machine entry invoked on fast-fail hit;
//! 3. `stub_validate_config`: verifies config parsing and pulls `shared-abi` into link checks;
//! 4. Bare-metal `mem*` helpers (weak symbols) where no libc exists in kernel context.

#![cfg_attr(all(target_arch = "aarch64", not(test)), no_std)]
#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

pub mod boottrigger;
#[cfg(target_arch = "aarch64")]
pub mod handshake;
pub mod initrc;
/// Load-time kernel module blacklist enforcement (anti-root vendor modules).
pub mod modblock;
/// Single-file redirect that serves the staged `init.rc` to init (pid 1) only.
///
/// The pure admission policy is host-testable; the kernel entry points are `aarch64`-only.
/// Path rules for the management tree (host-testable).
pub mod pathrules;
#[cfg(target_arch = "aarch64")]
pub mod trampoline;

#[cfg(any(target_arch = "aarch64", test))]
use shared_abi::PatchConfig;

/// Pure-logic portion of the handshake protocol (host-testable).
///
/// State tables, nonce derivation, binding serialization, and TTL checks are hardware-independent;
/// only reading current task fields and `CNTVCT_EL0` requires ARM64 instructions. Keeping this in
/// a separate module lets host `cargo test` cover it while `handshake` remains `aarch64`-only.
pub mod protocol;

/// Configuration block overwritten in place by `patch-engine` during offline injection.
///
/// Must be [`PatchConfig::placeholder`] rather than all zeros so the injector can locate it via
/// [`PatchConfig::SIGNATURE`] and `validate` does not silently fail. The trampoline references
/// this symbol via `adrp`+`add`, so the injector must patch these 512 bytes in place inside the
/// payload rather than appending them.
#[cfg(target_arch = "aarch64")]
#[link_section = ".rodata.stub"]
#[no_mangle]
pub static __patch_config: PatchConfig = PatchConfig::placeholder();

/// Byte offset of `fast_fail_key` inside the inline config block.
///
/// The fast path reads individual fields straight out of `__patch_config` instead of copying the
/// whole block, so these positions are part of the contract with the injector; the host test
/// `fast_config_offsets_match_the_serialized_layout` pins them against the serialized form.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_MAGIC_AT: usize = core::mem::offset_of!(PatchConfig, magic);

/// Byte offset of `version` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_VERSION_AT: usize = core::mem::offset_of!(PatchConfig, version);

/// Byte offset of `size` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_SIZE_AT: usize = core::mem::offset_of!(PatchConfig, size);

/// Byte offset of `flags` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_FLAGS_AT: usize = core::mem::offset_of!(PatchConfig, flags);

/// Byte offset of `fast_fail_key` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_FAST_FAIL_KEY_AT: usize = core::mem::offset_of!(PatchConfig, fast_fail_key);

/// Byte offset of `sym_addrs` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_SYM_ADDRS_AT: usize = core::mem::offset_of!(PatchConfig, sym_addrs);

/// Byte offset of `offsets` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_OFFSETS_AT: usize = core::mem::offset_of!(PatchConfig, offsets);

/// Byte offset of `ScratchDescriptor::scratch_rva` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_SCRATCH_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 24;

/// Byte offset of `ScratchDescriptor::scratch_size` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_SCRATCH_SIZE_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 32;

/// Byte offset of the `__stub_slot` placement RVA inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_STUB_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 44;

/// Byte offset of `printk` RVA inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_PRINTK_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 60;

/// Byte offset of `filp_open`/`kernel_read`/`filp_close` RVAs inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_FILEIO_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 68;

/// Byte offset of `prepare_kernel_cred`/`put_cred` RVAs inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_CRED_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 92;

/// Copy the config block onto the stack via `read_volatile` and parse it.
///
/// **Critical to prevent LLVM dead-code elimination of the handshake state machine** (Audit F2):
/// `__patch_config` is an immutable `static` with no interior mutability, so without
/// `read_volatile` LLVM constant-folds all field reads to placeholder values (`OFF_INVALID`),
/// eliminating `handshake`/`crypto_kern`/`hmac`. Copying to the stack also keeps all subsequent
/// accesses stack-relative with no GOT indirection.
///
/// # Safety
///
/// Must only be called at EL1 with a valid `SP_EL1` and sufficient stack space (>= 512 B).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn config_snapshot() -> Option<PatchConfig> {
    use shared_abi::config::{MAGIC, SIZE, VERSION};
    const BODY_START: usize = 12;
    let src = &raw const __patch_config as *const u64;
    let mut cfg = core::mem::MaybeUninit::<PatchConfig>::uninit();
    let dst = cfg.as_mut_ptr() as *mut u64;
    let words = SIZE / 8;
    let mut i = 0usize;
    while i < words {
        // SAFETY: `__patch_config` is 8-byte aligned and `SIZE` is a multiple of 8.
        let value = unsafe { core::ptr::read_volatile(src.add(i)) };
        unsafe { dst.add(i).write(value) };
        i += 1;
    }
    // SAFETY: all `SIZE` bytes of `PatchConfig` (`#[repr(C, align(8))]`, no padding gaps) are initialized.
    let raw = unsafe { core::slice::from_raw_parts(cfg.as_ptr() as *const u8, SIZE) };
    let cfg = unsafe { cfg.assume_init() };
    let body = raw.get(BODY_START..SIZE)?;
    if cfg.magic != MAGIC
        || cfg.version != VERSION
        || cfg.size as usize != SIZE
        || shared_abi::crc32::crc32_ieee(body) != cfg.crc32
        || cfg.fast_fail_key == 0
        || cfg.verify_key == [0; 32]
    {
        return None;
    }
    Some(cfg)
}

/// Reads one little-endian 2-byte field of the inline config block.
///
/// # Safety
///
/// `at` must be 2-byte aligned and `at + 2 <= shared_abi::config::SIZE`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn read_config_u16(at: usize) -> u16 {
    let src = &raw const __patch_config as *const u8;
    // SAFETY: caller guarantees 2-byte alignment and in-bounds offset.
    unsafe { core::ptr::read_volatile(src.add(at).cast::<u16>()) }
}

/// Reads one little-endian 4-byte field of the inline config block.
///
/// # Safety
///
/// `at` must be 4-byte aligned and `at + 4 <= shared_abi::config::SIZE`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn read_config_u32(at: usize) -> u32 {
    let src = &raw const __patch_config as *const u8;
    // SAFETY: caller guarantees 4-byte alignment and in-bounds offset.
    unsafe { core::ptr::read_volatile(src.add(at).cast::<u32>()) }
}

/// Reads one little-endian 8-byte field of the inline config block.
///
/// Two 32-bit volatile loads instead of one 64-bit load: `stub_rva` sits at `reserved + 44`, which is
/// only 4-byte aligned, and a 64-bit read through an under-aligned pointer is undefined behaviour
/// even where the hardware tolerates it.
///
/// # Safety
///
/// `at` must be 4-byte aligned and `at + 8 <= shared_abi::config::SIZE`.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn read_config_u64(at: usize) -> u64 {
    // SAFETY: the caller guarantees 4-byte alignment and that both halves are inside the static.
    let lo = unsafe { read_config_u32(at) };
    // SAFETY: same as above; `at + 4` is 4-byte aligned as well.
    let hi = unsafe { read_config_u32(at + 4) };
    u64::from(lo) | (u64::from(hi) << 32)
}

/// Zero-copy validity check of the inline config header.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn fast_config_ready() -> bool {
    use shared_abi::config::{MAGIC, SIZE, VERSION};
    // SAFETY: offsets are fixed within the 512-byte static and aligned per field.
    let (magic, version, size, key) = unsafe {
        (
            read_config_u32(CFG_MAGIC_AT),
            read_config_u16(CFG_VERSION_AT),
            read_config_u16(CFG_SIZE_AT),
            read_config_u64(CFG_FAST_FAIL_KEY_AT),
        )
    };
    magic == MAGIC && version == VERSION && size as usize == SIZE && key != 0
}

/// Reads `fast_fail_key` directly from the inline config block.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_fail_key() -> u64 {
    // SAFETY: fixed aligned offset inside the 512-byte static.
    unsafe { read_config_u64(CFG_FAST_FAIL_KEY_AT) }
}

/// Reads `flags` directly from the inline config block.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_flags() -> u16 {
    // SAFETY: fixed aligned offset inside the 512-byte static.
    unsafe { read_config_u16(CFG_FLAGS_AT) }
}

/// Reads `stub_rva` directly from the inline config block.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_stub_rva() -> u64 {
    // SAFETY: fixed 4-byte aligned offset inside the 512-byte static.
    unsafe { read_config_u64(CFG_STUB_RVA_AT) }
}

/// Reads `(scratch_rva, scratch_size)` directly from the inline config block.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_scratch() -> (u64, u64) {
    // SAFETY: fixed aligned offsets inside the 512-byte static.
    unsafe {
        (
            read_config_u64(CFG_SCRATCH_RVA_AT),
            read_config_u64(CFG_SCRATCH_SIZE_AT),
        )
    }
}
/// Reads one struct offset slot directly from the inline config block.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_offset(slot: shared_abi::offsets::OffsetSlot) -> Option<usize> {
    // SAFETY: `OFFSET_SLOT_COUNT <= OFF_SLOTS` and each slot is 2-byte aligned inside the static.
    let v = unsafe { read_config_u16(CFG_OFFSETS_AT + slot.index() * 2) };
    (v != shared_abi::config::OFF_INVALID).then_some(v as usize)
}

/// Reads a symbol slot RVA directly from the inline config block and resolves it against `kernel_base`.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_sym_va(slot: shared_abi::offsets::SymSlot, kernel_base: u64) -> Option<u64> {
    // SAFETY: `SYM_SLOT_COUNT <= SYM_SLOTS` and each slot is 8-byte aligned inside the static.
    let off = unsafe { read_config_u64(CFG_SYM_ADDRS_AT + slot.index() * 8) as i64 };
    if off == 0 {
        return None;
    }
    Some((kernel_base as i64).wrapping_add(off) as u64)
}

/// Reads `printk` RVA directly from the inline config block.
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_printk_rva() -> u64 {
    // SAFETY: fixed 4-byte aligned offset inside the 512-byte static.
    unsafe { read_config_u64(CFG_PRINTK_RVA_AT) }
}

/// Reads one of the 3 file-I/O symbol RVAs (`0=filp_open, 1=kernel_read, 2=filp_close`).
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_fileio_rva(idx: usize) -> u64 {
    if idx >= 3 {
        return 0;
    }
    // SAFETY: `idx < 3` stays within the 24-byte file-I/O triple and is 4-byte aligned.
    unsafe { read_config_u64(CFG_FILEIO_RVA_AT + idx * 8) }
}

/// Reads one of the 2 cred helper RVAs (`0=prepare_kernel_cred, 1=put_cred`).
#[cfg(target_arch = "aarch64")]
pub(crate) fn fast_cred_rva(idx: usize) -> u64 {
    if idx >= 2 {
        return 0;
    }
    // SAFETY: `idx < 2` stays within the 16-byte cred pair and is 4-byte aligned.
    unsafe { read_config_u64(CFG_CRED_RVA_AT + idx * 8) }
}
/// Whether the live `State` exists and every subject table has already been established this boot,
/// or a throttled replay is currently in flight / within its backoff window.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn state_gates_closed_or_throttled(bypass_throttle: bool) -> bool {
    if !fast_config_ready() {
        return false;
    }
    // SAFETY: offsets lie inside the 512-byte static and are aligned.
    let key = fast_fail_key();
    let (scratch_rva, scratch_size) = fast_scratch();
    let stub_rva = fast_stub_rva();
    if scratch_rva == 0
        || !scratch_rva.is_multiple_of(4096)
        || scratch_size < protocol::State::SIZE as u64
    {
        return false;
    }
    let Some(base) = handshake::stub_kernel_base_from(stub_rva) else {
        return false;
    };
    let Some(ptr) = base.checked_add(scratch_rva) else {
        return false;
    };
    // SAFETY: `ptr` is the page-aligned start of the permanently reserved writable tail region.
    let st = unsafe { &*(ptr as *const protocol::State) };
    let now = handshake::read_cntvct();
    if !st.is_initialized(key)
        || st.kernel_base() != base
        || now < st.boot_cntvct.load(core::sync::atomic::Ordering::Acquire)
    {
        return false;
    }
    if st.allow_applied() && st.view_applied() && st.tree_applied() {
        let ext_ok = if scratch_size >= SVE_EXT_OFFSET + protocol::SveRuntimeExt::SIZE as u64 {
            match ptr.checked_add(SVE_EXT_OFFSET) {
                Some(ext_ptr) => {
                    // SAFETY: `ext_ptr` lies inside the permanently reserved writable tail region.
                    unsafe { &*(ext_ptr as *const protocol::SveRuntimeExt) }.ext_applied()
                }
                None => false,
            }
        } else {
            true
        };
        if ext_ok {
            return true;
        }
    }
    if bypass_throttle {
        return false;
    }
    if scratch_size >= REPLAY_CTL_OFFSET + protocol::BootReplayCtl::SIZE as u64 {
        let Some(ctl_ptr) = ptr.checked_add(REPLAY_CTL_OFFSET) else {
            return false;
        };
        // SAFETY: `ctl_ptr` lies inside the permanently reserved writable tail region.
        let ctl = unsafe { &*(ctl_ptr as *const protocol::BootReplayCtl) };
        return ctl.is_throttled_or_busy(now);
    }
    false
}

/// Return value of `stub_hit` (two registers, `x0` / `x1` in AAPCS64).
///
/// Cannot use a `(u64, u64)` tuple because Rust rejects unspecified tuple layouts in
/// `extern "C"` signatures (`improper_ctypes_definitions`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StubHitRet {
    /// Value written back to `regs[0]`.
    pub value: u64,
    /// Takeover flag (non-zero makes the trampoline skip the stock function body).
    pub takeover: u64,
}

/// State machine entry invoked on trampoline fast-fail hit.
///
/// Arguments: `resume_pc` is the stock resume address (`entry + 8`), `pt_regs_ptr` points to
/// `pt_regs`, and `saved_x18` preserves the platform register.
///
/// Phase dispatch uses `regs[1]` as the phase selector and `regs[2..6]` as arguments (phase 2
/// passes the 32-byte response directly in registers, avoiding `copy_from_user`).
///
/// Returns `(value, takeover)`: when `takeover != 0`, the trampoline returns directly to
/// `invoke_syscall` via `ret x30` so `value` becomes the syscall return value; when `0`, the
/// trampoline replays the displaced prologue instructions and resumes via `ret x10`.
///
/// # Safety
///
/// Must only be called from `__stub_slot` assembly at EL1 with a valid `SP_EL1`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn stub_hit(
    resume_pc: u64,
    pt_regs_ptr: u64,
    _token: u64,
    saved_x18: u64,
) -> StubHitRet {
    const EPERM: u64 = (-1i64) as u64;

    // Stack snapshot: prevents the compiler from constant-folding config reads to placeholders.
    // SAFETY: Called from `__stub_slot` at EL1 with valid `SP_EL1` and sufficient stack frame.
    let Some(cfg) = (unsafe { config_snapshot() }) else {
        return StubHitRet {
            value: EPERM,
            takeover: 1,
        };
    };

    // Writable state resides in `[init_pg_end, _end)` (tail alignment padding), since the code
    // hole is mapped `PAGE_KERNEL_ROX` (read-only executable).
    //
    // `kernel_base = resume_pc - hook.resume_rva`.
    let Some(state_ptr) = scratch_state(&cfg, resume_pc) else {
        return StubHitRet {
            value: EPERM,
            takeover: 1,
        };
    };
    // SAFETY: `state_ptr` is derived from `scratch_rva` in the writable `memblock_reserve` region.
    let state = unsafe { &*(state_ptr as *const protocol::State) };

    // Read `regs[1..6]`: phase selector plus four arguments (`pt_regs.regs[]` starts at offset 0).
    // SAFETY: `pt_regs_ptr` is a valid kernel pointer passed in `x0`; indices 1..6 are in bounds.
    let regs = pt_regs_ptr as *const u64;
    let phase = unsafe { core::ptr::read_volatile(regs.add(1)) };
    let mut args = [0u64; 4];
    for (i, a) in args.iter_mut().enumerate() {
        // SAFETY: `regs[2 + i]` is within `pt_regs.regs[0..31]`.
        *a = unsafe { core::ptr::read_volatile(regs.add(2 + i)) };
    }

    // Recover runtime kernel base: `resume_pc - hook.resume_rva`.
    let hook = cfg.hook();
    let kernel_base = if hook.resume_rva != 0 && resume_pc >= hook.resume_rva {
        resume_pc - hook.resume_rva
    } else {
        return StubHitRet {
            value: EPERM,
            takeover: 1,
        };
    };
    // The canonical base is the one `scratch_state` used to locate `State` (`&__stub_slot -
    // stub_rva`); the resume-derived value is only a fallback for a config that does not carry
    // `stub_rva`. Overwriting a recorded base would make `locate_live_state` (which derives the base
    // from the payload placement) disagree with this instance and deny every auxiliary hook.
    if state.kernel_base() == 0 {
        state.set_kernel_base(kernel_base);
    }

    let out = handshake::handle(&cfg, state, kernel_base, saved_x18, phase, args);

    // Force volatile reads so LLVM cannot eliminate write-only state fields and the state machine.
    // SAFETY: `last_nonce` and `last_granted` are valid fields inside the writable `State`.
    let observed = unsafe {
        state.last_nonce.as_ptr().read_volatile() ^ state.last_granted.as_ptr().read_volatile()
    };
    core::hint::black_box(observed);
    let _ = resume_pc;

    // P0-5: A hit proves possession of `fast_fail_key`; always take over and return the result or
    // negative errno rather than falling through to the stock syscall with `fast_fail_key`.
    StubHitRet {
        value: out,
        takeover: 1,
    }
}

/// Byte offset of [`protocol::BootReplayCtl`] inside writable scratch region page 0 tail.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const REPLAY_CTL_OFFSET: u64 = 3832;

/// Byte offset of [`protocol::SveRuntimeExt`] inside writable scratch region page 0 tail.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const SVE_EXT_OFFSET: u64 = 3856;

/// Byte offset of [`protocol::KgslTable`] inside writable scratch region (page 1).
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const KGSL_TABLE_OFFSET: u64 = 4096;

/// Byte offset of [`protocol::SveUidExtTable`] inside writable scratch region (page 2).
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const SVE_UID_EXT_OFFSET: u64 = 8192;

const _: () = assert!(
    protocol::State::SIZE as u64 <= modblock::MOD_BLOCK_OFFSET
        && modblock::MOD_BLOCK_OFFSET + core::mem::size_of::<modblock::ModBlockState>() as u64
            <= REPLAY_CTL_OFFSET
        && REPLAY_CTL_OFFSET + protocol::BootReplayCtl::SIZE as u64 <= SVE_EXT_OFFSET
        && SVE_EXT_OFFSET + protocol::SveRuntimeExt::SIZE as u64 <= KGSL_TABLE_OFFSET
        && KGSL_TABLE_OFFSET + protocol::KgslTable::SIZE as u64 <= SVE_UID_EXT_OFFSET
);

/// Shared `State` initializer/locator used by both `scratch_state` and `boottrigger::replay_state`.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn init_or_get_state(kernel_base: u64) -> Option<&'static protocol::State> {
    let key = fast_fail_key();
    let (scratch_rva, scratch_size) = fast_scratch();
    if key == 0
        || scratch_rva == 0
        || !scratch_rva.is_multiple_of(4096)
        || scratch_size < protocol::State::SIZE as u64
    {
        return None;
    }
    let ptr = kernel_base.checked_add(scratch_rva)?;
    // SAFETY: `ptr` is page-aligned inside the permanently reserved writable tail region.
    unsafe {
        let st = ptr as *mut protocol::State;
        let now = handshake::read_cntvct();
        let stale = !(*st).is_initialized(key)
            || (*st).kernel_base() != kernel_base
            || !handshake::fops_matches_live(&*st)
            || now
                < (*st)
                    .boot_cntvct
                    .load(core::sync::atomic::Ordering::Acquire);
        if stale {
            let lock_tag: u32 = ((key as u32) ^ ((key >> 32) as u32) ^ (kernel_base as u32)) | 1;
            let prev = (*st)
                .init_lock
                .swap(lock_tag, core::sync::atomic::Ordering::AcqRel);
            if prev == lock_tag {
                for _ in 0..10_000 {
                    core::hint::spin_loop();
                    if (*st).is_initialized(key)
                        && (*st).kernel_base() == kernel_base
                        && handshake::fops_matches_live(&*st)
                    {
                        return Some(&*st);
                    }
                }
                return None;
            }
            let still_stale = !(*st).is_initialized(key)
                || (*st).kernel_base() != kernel_base
                || !handshake::fops_matches_live(&*st)
                || now
                    < (*st)
                        .boot_cntvct
                        .load(core::sync::atomic::Ordering::Acquire);
            if still_stale {
                (*st).magic.store(0, core::sync::atomic::Ordering::Release);
                protocol::State::zero_except_init_lock(st);
                if scratch_size >= REPLAY_CTL_OFFSET + protocol::BootReplayCtl::SIZE as u64 {
                    core::ptr::write_bytes(
                        (ptr + REPLAY_CTL_OFFSET) as *mut protocol::BootReplayCtl,
                        0,
                        1,
                    );
                }
                if scratch_size >= SVE_EXT_OFFSET + protocol::SveRuntimeExt::SIZE as u64 {
                    core::ptr::write_bytes(
                        (ptr + SVE_EXT_OFFSET) as *mut protocol::SveRuntimeExt,
                        0,
                        1,
                    );
                }
                if scratch_size >= KGSL_TABLE_OFFSET + protocol::KgslTable::SIZE as u64 {
                    core::ptr::write_bytes(
                        (ptr + KGSL_TABLE_OFFSET) as *mut protocol::KgslTable,
                        0,
                        1,
                    );
                }
                if scratch_size >= SVE_UID_EXT_OFFSET + protocol::SveUidExtTable::SIZE as u64 {
                    core::ptr::write_bytes(
                        (ptr + SVE_UID_EXT_OFFSET) as *mut protocol::SveUidExtTable,
                        0,
                        1,
                    );
                }
                (*st)
                    .nonce_seq
                    .store(1, core::sync::atomic::Ordering::Relaxed);
                (*st)
                    .session_seq
                    .store(1, core::sync::atomic::Ordering::Relaxed);
                if !handshake::init_state(&*st) {
                    (*st)
                        .init_lock
                        .store(0, core::sync::atomic::Ordering::Release);
                    return None;
                }
                (*st).set_kernel_base(kernel_base);
                (*st)
                    .boot_cntvct
                    .store(now, core::sync::atomic::Ordering::Release);
                (*st).mark_initialized(key);
            }
            (*st)
                .init_lock
                .store(0, core::sync::atomic::Ordering::Release);
        }
        Some(&*st)
    }
}

/// Locate the `State` instance in the writable scratch region, initializing it if needed.
///
/// Returns `None` (fail-closed) if `scratch_rva` is unconfigured or misaligned. Recovers
/// `kernel_base = resume_pc - hook.resume_rva`.
#[cfg(target_arch = "aarch64")]
fn scratch_state(cfg: &PatchConfig, resume_pc: u64) -> Option<u64> {
    let hook = cfg.hook();
    let base = match handshake::stub_kernel_base(cfg) {
        Some(b) => b,
        None => {
            if hook.resume_rva == 0 || resume_pc < hook.resume_rva {
                return None;
            }
            resume_pc - hook.resume_rva
        }
    };
    let st = unsafe { init_or_get_state(base) }?;
    Some(st as *const protocol::State as u64)
}

/// Locate [`protocol::BootReplayCtl`] inside page 0 tail.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn locate_replay_ctl(
    kernel_base: u64,
) -> Option<&'static protocol::BootReplayCtl> {
    let (scratch_rva, scratch_size) = fast_scratch();
    if scratch_rva == 0
        || !scratch_rva.is_multiple_of(4096)
        || scratch_size < REPLAY_CTL_OFFSET + protocol::BootReplayCtl::SIZE as u64
    {
        return None;
    }
    let ctl_ptr = kernel_base
        .checked_add(scratch_rva)?
        .checked_add(REPLAY_CTL_OFFSET)?;
    Some(unsafe { &*(ctl_ptr as *const protocol::BootReplayCtl) })
}

/// Locate [`protocol::SveRuntimeExt`] inside page 0 tail.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) unsafe fn locate_sve_ext(kernel_base: u64) -> Option<&'static protocol::SveRuntimeExt> {
    let (scratch_rva, scratch_size) = fast_scratch();
    if scratch_rva == 0
        || !scratch_rva.is_multiple_of(4096)
        || scratch_size < SVE_EXT_OFFSET + protocol::SveRuntimeExt::SIZE as u64
    {
        return None;
    }
    let ext_ptr = kernel_base
        .checked_add(scratch_rva)?
        .checked_add(SVE_EXT_OFFSET)?;
    Some(unsafe { &*(ext_ptr as *const protocol::SveRuntimeExt) })
}

/// Locate [`protocol::SveUidExtTable`] inside page 2 (returns `None` on small-scratch kernels).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) unsafe fn locate_sve_uid_ext(
    kernel_base: u64,
) -> Option<&'static protocol::SveUidExtTable> {
    let (scratch_rva, scratch_size) = fast_scratch();
    if scratch_rva == 0
        || !scratch_rva.is_multiple_of(4096)
        || scratch_size < SVE_UID_EXT_OFFSET + protocol::SveUidExtTable::SIZE as u64
    {
        return None;
    }
    let ext_ptr = kernel_base
        .checked_add(scratch_rva)?
        .checked_add(SVE_UID_EXT_OFFSET)?;
    Some(unsafe { &*(ext_ptr as *const protocol::SveUidExtTable) })
}

/// Read-only state locator for auxiliary hooks: verifies `kernel_base` recovered from
/// `__stub_slot` as well as `State` magic and live fops pointers; fails closed (`None`) if not
/// yet initialized.
///
/// # Safety
///
/// Must only be called from payload hooks running in EL1 kernel context.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) unsafe fn locate_live_state() -> Option<(&'static protocol::State, u64)> {
    let key = fast_fail_key();
    let (scratch_rva, scratch_size) = fast_scratch();
    if key == 0
        || scratch_rva == 0
        || !scratch_rva.is_multiple_of(4096)
        || scratch_size < protocol::State::SIZE as u64
    {
        return None;
    }
    // `kernel_base = &__stub_slot - stub_rva`; shared with the stateless init.rc redirect, which
    // must work before any handshake has initialized `State`.
    let kernel_base = handshake::stub_kernel_base_from(fast_stub_rva())?;
    let state_ptr = kernel_base.checked_add(scratch_rva)?;
    // SAFETY: `state_ptr` points to the permanently reserved writable tail region, aligned for `State`.
    let st = unsafe { &*(state_ptr as *const protocol::State) };
    if !st.is_initialized(key) || st.kernel_base() != kernel_base {
        return None;
    }
    // SAFETY: `st` magic and `kernel_base` match the live boot instance.
    if unsafe { !handshake::fops_matches_live(st) } {
        if !unsafe { handshake::init_state(st) } {
            return None;
        }
        if unsafe { !handshake::fops_matches_live(st) } {
            return None;
        }
    }
    Some((st, kernel_base))
}

/// Validate runtime admission of the inline config block; returns 0 on success.
///
/// Also creates a real link-time reference from `kernel-stub` into `shared-abi` so CI link
/// assertions cover the cross-crate call graph.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn stub_validate_config() -> u32 {
    // SAFETY: Same calling preconditions as other payload entries; reads fixed-size inline config.
    u32::from(unsafe { config_snapshot() }.is_none())
}

/// Bare-metal panic handler: halt waiting for interrupts without printing or allocating.
#[cfg(all(target_arch = "aarch64", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        // SAFETY: `wfe` is always valid at EL1 and touches no memory.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack, preserves_flags)) };
    }
}

#[cfg(test)]
mod tests {
    use shared_abi::{config::SIZE, PatchConfig};

    /// Host tests verify crate metadata only; actual trampoline behavior is verified on device/QEMU.
    #[test]
    fn config_block_matches_declared_size() {
        let raw = PatchConfig::default().to_bytes();
        assert_eq!(raw.len(), SIZE);
    }

    /// The boot trigger's fast path reads individual fields straight out of the inline block, so
    /// their byte positions are a contract between the payload and the injector.
    #[test]
    fn fast_config_offsets_match_the_serialized_layout() {
        use shared_abi::config::ScratchDescriptor;
        let mut cfg = PatchConfig {
            fast_fail_key: 0x0102_0304_0506_0708,
            ..PatchConfig::default()
        };
        cfg.set_scratch(&ScratchDescriptor {
            scratch_rva: 0x1122_3344_5566_7788,
            scratch_size: 0x0099_AABB_CCDD_EEFF,
        });
        cfg.set_stub_rva(0xDEAD_BEEF_CAFE_1234);
        let raw = cfg.to_bytes();
        assert_eq!(raw.len(), SIZE);
        assert_eq!(
            raw.get(crate::CFG_FAST_FAIL_KEY_AT..crate::CFG_FAST_FAIL_KEY_AT + 8),
            Some(&0x0102_0304_0506_0708u64.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_SCRATCH_RVA_AT..crate::CFG_SCRATCH_RVA_AT + 8),
            Some(&0x1122_3344_5566_7788u64.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_SCRATCH_SIZE_AT..crate::CFG_SCRATCH_SIZE_AT + 8),
            Some(&0x0099_AABB_CCDD_EEFFu64.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_STUB_RVA_AT..crate::CFG_STUB_RVA_AT + 8),
            Some(&0xDEAD_BEEF_CAFE_1234u64.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_MAGIC_AT..crate::CFG_MAGIC_AT + 4),
            Some(&shared_abi::config::MAGIC.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_VERSION_AT..crate::CFG_VERSION_AT + 2),
            Some(&shared_abi::config::VERSION.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_SIZE_AT..crate::CFG_SIZE_AT + 2),
            Some(&(SIZE as u16).to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_FLAGS_AT..crate::CFG_FLAGS_AT + 2),
            Some(&0u16.to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_SYM_ADDRS_AT..crate::CFG_SYM_ADDRS_AT + 8),
            Some(&cfg.sym_addrs[0].to_le_bytes()[..])
        );
        assert_eq!(
            raw.get(crate::CFG_OFFSETS_AT..crate::CFG_OFFSETS_AT + 2),
            Some(&cfg.offsets[0].to_le_bytes()[..])
        );
        // Every fast-path field must be readable through 2/4/8-byte aligned volatile loads and sit
        // fully inside the block.
        for (at, align, width) in [
            (crate::CFG_MAGIC_AT, 4usize, 4usize),
            (crate::CFG_VERSION_AT, 2, 2),
            (crate::CFG_SIZE_AT, 2, 2),
            (crate::CFG_FLAGS_AT, 2, 2),
            (crate::CFG_FAST_FAIL_KEY_AT, 4, 8),
            (crate::CFG_SYM_ADDRS_AT, 4, 8),
            (crate::CFG_OFFSETS_AT, 2, 2),
            (crate::CFG_SCRATCH_RVA_AT, 4, 8),
            (crate::CFG_SCRATCH_SIZE_AT, 4, 8),
            (crate::CFG_STUB_RVA_AT, 4, 8),
            (crate::CFG_PRINTK_RVA_AT, 4, 8),
            (crate::CFG_FILEIO_RVA_AT, 4, 8),
            (crate::CFG_CRED_RVA_AT, 4, 8),
        ] {
            assert_eq!(at % align, 0, "offset {at} is not {align}-byte aligned");
            assert!(at + width <= SIZE, "offset {at} is out of bounds");
        }
    }
}
