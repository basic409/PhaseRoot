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
pub const CFG_FAST_FAIL_KEY_AT: usize = core::mem::offset_of!(PatchConfig, fast_fail_key);

/// Byte offset of `ScratchDescriptor::scratch_rva` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_SCRATCH_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 24;

/// Byte offset of `ScratchDescriptor::scratch_size` inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_SCRATCH_SIZE_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 32;

/// Byte offset of the `__stub_slot` placement RVA inside the inline config block.
#[cfg(any(target_arch = "aarch64", test))]
pub const CFG_STUB_RVA_AT: usize = core::mem::offset_of!(PatchConfig, reserved) + 44;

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
pub unsafe fn config_snapshot() -> Option<PatchConfig> {
    let src = &raw const __patch_config as *const u8;
    let mut raw = [0u8; shared_abi::config::SIZE];
    // Word-at-a-time volatile copy: the block is `repr(C, align(8))` and its size is a multiple of
    // 8, so this is 64 loads instead of 512 for the same guarantee. Every byte is still read through
    // `read_volatile`, which is what stops LLVM from constant-folding the block into the placeholder
    // values it was compiled with (see the doc comment above).
    let (words, tail) = raw.as_chunks_mut::<8>();
    for (i, word) in words.iter_mut().enumerate() {
        // SAFETY: `__patch_config` is a crate static valid for `SIZE` bytes and 8-byte aligned;
        // `i * 8 + 8 <= SIZE` because `words` is the 8-byte prefix of `raw`.
        let value = unsafe { core::ptr::read_volatile(src.add(i * 8).cast::<u64>()) };
        *word = value.to_ne_bytes();
    }
    let tail_at = words.len() * 8;
    for (i, byte) in tail.iter_mut().enumerate() {
        // SAFETY: same static; the tail starts at `tail_at` and ends at `SIZE`.
        *byte = unsafe { core::ptr::read_volatile(src.add(tail_at + i)) };
    }
    PatchConfig::from_runtime_bytes(&raw)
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
unsafe fn read_config_u64(at: usize) -> u64 {
    let src = &raw const __patch_config as *const u8;
    // SAFETY: the caller guarantees 4-byte alignment and that both halves are inside the static.
    let lo = unsafe { core::ptr::read_volatile(src.add(at).cast::<u32>()) };
    // SAFETY: same as above; `at + 4` is 4-byte aligned as well.
    let hi = unsafe { core::ptr::read_volatile(src.add(at + 4).cast::<u32>()) };
    u64::from(lo) | (u64::from(hi) << 32)
}

/// Whether the live `State` exists and every subject table has already been established this boot.
///
/// The boot trigger runs on every open under `/data`, and in the steady state of a boot it has
/// nothing to do. Answering that question here costs four field reads instead of a 512-byte config
/// snapshot plus the state-locating work, which is the dominant per-open cost otherwise.
///
/// It deliberately checks only what it can check without the config block: magic, the recorded
/// kernel base, the CNTVCT generation, and the three per-table gates. `file_operations` freshness is
/// not re-checked here; `locate_live_state` does that at every decision point and repairs the cached
/// pointers in place, so a stale table is never used for a decision just because this returned true.
#[cfg(target_arch = "aarch64")]
pub(crate) fn state_gates_closed() -> bool {
    // SAFETY: the four offsets lie inside the 512-byte static and are 8-byte aligned (pinned by
    // `fast_config_offsets_match_the_serialized_layout`).
    let (key, scratch_rva, scratch_size, stub_rva) = unsafe {
        (
            read_config_u64(CFG_FAST_FAIL_KEY_AT),
            read_config_u64(CFG_SCRATCH_RVA_AT),
            read_config_u64(CFG_SCRATCH_SIZE_AT),
            read_config_u64(CFG_STUB_RVA_AT),
        )
    };
    if key == 0
        || scratch_rva == 0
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
    st.is_initialized(key)
        && st.kernel_base() == base
        && !(handshake::read_cntvct() < st.boot_cntvct.load(core::sync::atomic::Ordering::Acquire))
        && st.allow_applied()
        && st.view_applied()
        && st.tree_applied()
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

/// Locate the `State` instance in the writable scratch region, initializing it if needed.
///
/// Returns `None` (fail-closed) if `scratch_rva` is unconfigured or misaligned. Recovers
/// `kernel_base = resume_pc - hook.resume_rva`.
#[cfg(target_arch = "aarch64")]
fn scratch_state(cfg: &PatchConfig, resume_pc: u64) -> Option<u64> {
    // Verify `scratch_rva` is configured, page-aligned and large enough to hold `State`.
    //
    // `0` means unconfigured and must be rejected *before* the alignment test: zero is a multiple of
    // 4096, and taking it would place the state at the kernel image base and zero 3 KiB of it.
    let scratch = cfg.scratch();
    if scratch.scratch_rva == 0 || !scratch.scratch_rva.is_multiple_of(4096) {
        return None;
    }
    if scratch.scratch_size < protocol::State::SIZE as u64 {
        return None;
    }
    let rva = scratch.scratch_rva;
    // Canonical base: the payload's own placement (`__stub_slot - stub_rva`). The earlier
    // resume-derived base (`resume_pc - resume_rva`) is only a fallback: the boot-time replay
    // cannot know the entry's resume_pc, and if the two derivations disagreed the replay would
    // write a *different* State than the handshake reads.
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
    let ptr = base.checked_add(rva)?;

    // Once initialized: verify magic, kernel_base, live fops, and non-rolled-back CNTVCT.
    unsafe {
        let st = ptr as *mut protocol::State;
        let now = handshake::read_cntvct();
        let stale = !(*st).is_initialized(cfg.fast_fail_key)
            || (*st).kernel_base() != base
            || !handshake::fops_matches_live(cfg, &*st)
            || now
                < (*st)
                    .boot_cntvct
                    .load(core::sync::atomic::Ordering::Acquire);
        if stale {
            let lock_tag: u32 =
                ((cfg.fast_fail_key as u32) ^ ((cfg.fast_fail_key >> 32) as u32) ^ (base as u32))
                    | 1;
            let prev = (*st)
                .init_lock
                .swap(lock_tag, core::sync::atomic::Ordering::AcqRel);
            if prev == lock_tag {
                for _ in 0..10_000 {
                    core::hint::spin_loop();
                    if (*st).is_initialized(cfg.fast_fail_key)
                        && (*st).kernel_base() == base
                        && handshake::fops_matches_live(cfg, &*st)
                    {
                        return Some(ptr);
                    }
                }
                return None;
            }
            // Re-check stale after acquiring the SMP lock; another CPU may have finished.
            let still_stale = !(*st).is_initialized(cfg.fast_fail_key)
                || (*st).kernel_base() != base
                || !handshake::fops_matches_live(cfg, &*st)
                || now
                    < (*st)
                        .boot_cntvct
                        .load(core::sync::atomic::Ordering::Acquire);
            if still_stale {
                (*st).magic.store(0, core::sync::atomic::Ordering::Release);
                protocol::State::zero_except_init_lock(st);
                if scratch.scratch_size >= KGSL_TABLE_OFFSET + protocol::KgslTable::SIZE as u64 {
                    core::ptr::write_bytes(
                        (ptr + KGSL_TABLE_OFFSET) as *mut protocol::KgslTable,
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
                if !handshake::init_state(cfg, &*st) {
                    (*st)
                        .init_lock
                        .store(0, core::sync::atomic::Ordering::Release);
                    return None;
                }
                (*st).set_kernel_base(base);
                (*st)
                    .boot_cntvct
                    .store(now, core::sync::atomic::Ordering::Release);
                (*st).mark_initialized(cfg.fast_fail_key);
            }
            (*st)
                .init_lock
                .store(0, core::sync::atomic::Ordering::Release);
        }
    }
    Some(ptr)
}

/// Byte offset of [`protocol::KgslTable`] inside the writable scratch region (page 1).
#[cfg(target_arch = "aarch64")]
pub(crate) const KGSL_TABLE_OFFSET: u64 = 4096;

/// Locate the live `State` and the KGSL ownership table at `scratch_rva + 4096`.
///
/// Returns `None` if the scratch region is too small for the ownership table or the payload
/// `State` has not been initialized yet.
///
/// # Safety
///
/// Must only be called from payload hooks running in EL1 kernel context.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn locate_kgsl_table(
    cfg: &PatchConfig,
) -> Option<(&'static protocol::State, &'static protocol::KgslTable, u64)> {
    let scratch = cfg.scratch();
    if scratch.scratch_rva == 0
        || !scratch.scratch_rva.is_multiple_of(4096)
        || scratch.scratch_size < KGSL_TABLE_OFFSET + protocol::KgslTable::SIZE as u64
    {
        return None;
    }
    let (state, kernel_base) = unsafe { locate_live_state(cfg) }?;
    let table_ptr = kernel_base
        .checked_add(scratch.scratch_rva)?
        .checked_add(KGSL_TABLE_OFFSET)?;
    // SAFETY: `table_ptr` lies inside the page-aligned permanently reserved writable scratch region.
    let table = unsafe { &*(table_ptr as *const protocol::KgslTable) };
    Some((state, table, kernel_base))
}

/// Read-only state locator for auxiliary hooks: verifies `kernel_base` recovered from
/// `__stub_slot` as well as `State` magic and live fops pointers; fails closed (`None`) if not
/// yet initialized.
///
/// # Safety
///
/// Must only be called from payload hooks running in EL1 kernel context.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn locate_live_state(
    cfg: &PatchConfig,
) -> Option<(&'static protocol::State, u64)> {
    let scratch = cfg.scratch();
    if scratch.scratch_rva == 0
        || !scratch.scratch_rva.is_multiple_of(4096)
        || scratch.scratch_size < protocol::State::SIZE as u64
    {
        return None;
    }
    // `kernel_base = &__stub_slot - stub_rva`; shared with the stateless init.rc redirect, which
    // must work before any handshake has initialized `State`.
    let kernel_base = handshake::stub_kernel_base(cfg)?;
    let state_ptr = kernel_base.checked_add(scratch.scratch_rva)?;
    // SAFETY: `state_ptr` points to the permanently reserved writable tail region, aligned for `State`.
    let st = unsafe { &*(state_ptr as *const protocol::State) };
    if !st.is_initialized(cfg.fast_fail_key) || st.kernel_base() != kernel_base {
        return None;
    }
    // SAFETY: `st` magic and `kernel_base` match the live boot instance.
    if unsafe { !handshake::fops_matches_live(cfg, st) } {
        if !unsafe { handshake::init_state(cfg, st) } {
            return None;
        }
        if unsafe { !handshake::fops_matches_live(cfg, st) } {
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
        // Every fast-path field must be readable through two 32-bit loads (4-byte aligned) and sit
        // fully inside the block.
        for at in [
            crate::CFG_FAST_FAIL_KEY_AT,
            crate::CFG_SCRATCH_RVA_AT,
            crate::CFG_SCRATCH_SIZE_AT,
            crate::CFG_STUB_RVA_AT,
        ] {
            assert_eq!(at % 4, 0, "offset {at} is not 4-byte aligned");
            assert!(at + 8 <= SIZE, "offset {at} is out of bounds");
        }
    }
}
