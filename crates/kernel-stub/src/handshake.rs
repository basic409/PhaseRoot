// SPDX-License-Identifier: GPL-2.0-only
//! EL1 handshake state machine: two-phase challenge-response.
//!
//! Pure logic (state slots, nonce derivation, binding, TTL) lives in [`crate::protocol`] and is
//! host-testable. This module contains only the ARM64-specific parts: reading current task fields,
//! reading `CNTVCT_EL0`, accessing writable `State`, and wiring the phases together.
//!
//! # Two-Segment Placement (Round 13 Audit Prerequisite)
//!
//! The `.text` code cave is `PAGE_KERNEL_ROX` (read-only executable), mapped by `map_kernel()`
//! with `kernel_exec_prot()` across `[_stext, _etext)`. Writable state must therefore reside in
//! the **image-tail alignment padding** `[init_pg_end, _end)` (target device `0x2336000..0x2340000`,
//! 40 KiB): `[_data, _end)` is mapped writable via `PAGE_KERNEL` and permanently reserved by
//! `memblock_reserve`.
//!
//! **Initial DRAM contents are unspecified after boot** (not guaranteed zero), so the payload
//! initializes it on first use by copying the read-only `State::new()` template from the cave.
//!
//! # Two-Phase Protocol
//!
//! | Phase | `regs[1]` | Payload action | Returned `regs[0]` |
//! | --- | --- | --- | --- |
//! | 1 | `0` | Init `State` (first hit), claim slot, derive nonce | `nonce` (64-bit) |
//! | 2 | `1` | Assemble 32-byte tag from `regs[2..6]`, constant-time verify | `0` reject / fd |
//!
//! The 32-byte phase-2 response is passed directly in `regs[2..6]`, avoiding user pointers
//! (and thus `copy_from_user` page faults or TOCTOU races).
//!
//! # `execve` Boundary
//!
//! `tgid` and `start_time` remain **unchanged** across `execve`, so binding alone does not block
//! "phase 1 -> `execve` -> phase 2". Two additional defenses mitigate this: strict single-use
//! consumption (slot cleared immediately on verification) and a short TTL
//! ([`crate::protocol::NONCE_TTL_TICKS`]).
//!
//! # Thread-Level Binding (Current)
//!
//! `tgid` is not among the 11 `OffsetSlot`s, so the binding key is `(start_time, uid)`.
//! Because `start_time` is per-**thread**, only the handshaking thread can use the handle—other
//! threads in the same process are rejected. This is an intentional zero-new-offset tradeoff;
//! userspace runs handshake and ioctl calls on a dedicated thread.

#[cfg(target_arch = "aarch64")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;

use crypto_kern::TAG_LEN;
use shared_abi::offsets::{OffsetSlot, SymSlot};
use shared_abi::PatchConfig;

use crate::protocol::{self, Binding, State, ST_ISSUED};

/// Phase numbers passed in `regs[1]`: Phase 1 (issue challenge nonce).
pub const PHASE_ISSUE: u64 = 0;
/// Phase 2: verify HMAC response and grant anonymous fd.
pub const PHASE_VERIFY: u64 = 1;
/// Phase 3: dispatch command on an established session (bypasses `ioctl_kretprobe`).
pub const PHASE_DISPATCH: u64 = 2;
/// Phase 4: credential elevation for an allowlisted UID (su channel).
pub const PHASE_SU: u64 = 3;

/// Failure return value for phase 1 (0 indicates failure).
pub const RET_FAIL: u64 = 0;

/// Reads the caller binding triple from the current task.
///
/// `cfg` must be a stack snapshot from [`crate::config_snapshot`]—reading an immutable `static`
/// directly lets LLVM constant-fold fields to placeholder values, making `offset_of_slot()`
/// always return `OFF_INVALID` and dead-code-eliminating the entire handshake (prior audit F2).
///
/// `TaskStartTime`, `TaskCred`, and `CredUid` offsets are derived offline; returns `None`
/// (fail-closed) if any slot is invalid.
fn current_binding(cfg: &PatchConfig) -> Option<Binding> {
    let start_time_off = cfg.offset_of_slot(OffsetSlot::TaskStartTime.index())? as usize;
    let cred_off = cfg.offset_of_slot(OffsetSlot::TaskCred.index())? as usize;
    let uid_off = cfg.offset_of_slot(OffsetSlot::CredUid.index())? as usize;

    // SAFETY: All three offsets are derived from the target image and statically verified
    // (`TaskCred` vs `TaskRealCred` delta is 8; `init_task+0x820` points to `init_cred`);
    // current task pointer from `mrs xN, SP_EL0` is always valid at EL1.
    // Both reads are single `read_volatile` loads within bounds.
    let (start_time, cred) = unsafe { (read_task_u64(start_time_off), read_task_u64(cred_off)) };
    if cred == 0 {
        return None;
    }
    // SAFETY: `cred` is non-null and `uid_off` was validated via `offset_of_slot`;
    // `cred->uid` is at +0x08, single 32-bit read within bounds.
    let uid = unsafe { read_u32_at(cred, uid_off) };
    Some(Binding {
        tgid: 0,
        start_time,
        uid,
    })
}

/// Reads a `u64` field from the current `task_struct`.
///
/// # Safety
///
/// Caller must ensure `off` is an offline-verified `task_struct` field offset.
unsafe fn read_task_u64(off: usize) -> u64 {
    let task: u64;
    // SAFETY: `mrs xN, SP_EL0` is always valid at EL1 and touches no memory.
    unsafe {
        core::arch::asm!("mrs {}, sp_el0", out(reg) task, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: `task` is the current task pointer (kernel linear map, always valid); `off` is caller-verified.
    unsafe { core::ptr::read_volatile((task as *const u8).add(off) as *const u64) }
}

/// Reads a `u32` at `base + off`.
///
/// # Safety
///
/// `base` must be a valid kernel object pointer and `off` an offline-verified field offset.
pub(crate) unsafe fn read_u32_at(base: u64, off: usize) -> u32 {
    // SAFETY: Caller guarantees pointer and offset validity; single 32-bit in-bounds read.
    unsafe { core::ptr::read_volatile((base as *const u8).add(off) as *const u32) }
}

/// Reads a `u64` at `base + off`.
///
/// # Safety
///
/// `base` must be a valid kernel object pointer and `off` an offline-verified field offset.
pub(crate) unsafe fn read_u64_at(base: u64, off: usize) -> u64 {
    // SAFETY: Caller guarantees pointer and offset validity; single 64-bit in-bounds read.
    unsafe { core::ptr::read_volatile((base as *const u8).add(off) as *const u64) }
}

/// Writes a `u32` at `base + off`.
///
/// # Safety
///
/// `base` must be a valid writable kernel object pointer and `off` an offline-verified field offset.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn write_u32_at(base: u64, off: usize, val: u32) {
    // SAFETY: Caller guarantees pointer and offset validity; single 32-bit in-bounds write.
    unsafe { core::ptr::write_volatile((base as *mut u8).add(off) as *mut u32, val) }
}

/// Writes a `u64` at `base + off`.
///
/// # Safety
///
/// `base` must be a valid writable kernel object pointer and `off` an offline-verified field offset.
#[cfg(target_arch = "aarch64")]
unsafe fn write_u64_at(base: u64, off: usize, val: u64) {
    // SAFETY: Caller guarantees pointer and offset validity; single 64-bit in-bounds write.
    unsafe { core::ptr::write_volatile((base as *mut u8).add(off) as *mut u64, val) }
}

/// Reads `CNTVCT_EL0` (virtual counter).
pub fn read_cntvct() -> u64 {
    let v: u64;
    // SAFETY: `mrs xN, CNTVCT_EL0` is always valid at EL1 and touches no memory.
    unsafe {
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags));
    }
    v
}

/// Phase 1: issues a challenge nonce.
///
/// Returns the 63-bit positive challenge word; `0` indicates failure (no free slot, invalid
/// config/offsets, or uninitialized writable state).
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn issue_nonce(cfg: &PatchConfig, state: *const State) -> u64 {
    // SAFETY: Caller guarantees `state` is valid (obtained from `scratch_state`).
    let state = unsafe { &*state };
    if cfg.fast_fail_key == 0 || cfg.verify_key == [0; 32] {
        return RET_FAIL;
    }
    let Some(binding) = current_binding(cfg) else {
        return RET_FAIL;
    };
    let seq = state.next_seq();
    let now = read_cntvct();
    let Some(nonce) = protocol::derive_nonce(&cfg.verify_key, seq, now, &binding) else {
        return RET_FAIL;
    };
    let challenge = protocol::challenge_word(&nonce);

    if state.claim_nonce_slot(&binding, now, challenge) {
        state.record(challenge, false);
        return challenge;
    }
    // The table can be full of issues that were never verified. Expiry is otherwise only noticed by
    // `verify_response` for the binding that owns the slot, so without this sweep 16 abandoned
    // phase-1 calls would keep phase 1 failing until the next `State` re-initialization.
    state.reap_expired_slots(now);
    if state.claim_nonce_slot(&binding, now, challenge) {
        state.record(challenge, false);
        return challenge;
    }
    RET_FAIL
}

/// Phase 2: verifies the HMAC response.
///
/// `response` is computed by the caller using `verify_key`:
/// `HMAC-SHA256(verify_key, "phaseroot/response/v1" || le64(challenge) || le32(uid))`.
///
/// On success, **claims a session entry** and returns its index (for subsequent `grant_fd`);
/// returns `None` on rejection or if the session table is full. In all cases the handshake slot
/// is cleared immediately (single-use consumption).
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn verify_response(
    cfg: &PatchConfig,
    state: *const State,
    response: &[u8; TAG_LEN],
) -> Option<usize> {
    // SAFETY: Caller guarantees `state` is valid.
    let state = unsafe { &*state };
    if cfg.fast_fail_key == 0 || cfg.verify_key == [0; 32] {
        return None;
    }
    let binding = current_binding(cfg)?;
    let now = read_cntvct();

    for slot in state.slots.iter() {
        if slot.state.load(Ordering::Acquire) != ST_ISSUED {
            continue;
        }
        // Check caller binding (blocks fd passing, PID reuse, and execve UID-switch replay).
        if !slot.binding_matches(&binding) {
            continue;
        }
        // TTL check: clear immediately on expiration with no second chance.
        if protocol::is_expired(slot.issued_at.load(Ordering::Acquire), now) {
            slot.clear();
            continue;
        }

        let challenge = slot.load_challenge();
        let Some(expected) = protocol::expected_response(&cfg.verify_key, challenge, binding.uid)
        else {
            // Deriving the expected tag failed (HMAC input rejected). The slot is single-use, so it
            // must be freed here: returning through `?` would leave it `ISSUED` and burn one of the
            // 16 slots until its TTL expires.
            slot.clear();
            return None;
        };
        // Constant-time compare; **clear slot immediately** regardless of outcome (single-use).
        //
        // Grant state is never kept on the slot (prior audit F6): doing so has no reclamation path
        // and exhausts all 16 slots until reboot. Active grants live in the separate session table.
        let ok = crypto_kern::ct_eq(&expected, response);
        slot.clear();
        state.record(0, ok);
        if !ok {
            return None;
        }
        // Reject if session table is full: never issue a handle without backing state.
        let (idx, _id) = state.claim_session(&binding)?;
        return Some(idx);
    }
    None
}

/// Grants a private anonymous fd (follow-up step after phase-2 verification succeeds).
///
/// Invokes `anon_inode_getfd(name, &fops, priv, O_RDWR|O_CLOEXEC)` and returns the fd to
/// `regs[0]`. Rolls back the session entry on failure.
///
/// # Safety
///
/// - `state` must point to an initialized `State` in the writable region
/// - `kernel_base` must be the live kernel image base
/// - `session_idx` must be a valid index returned by `verify_response`
/// - Must not panic (hits infinite `wfe` loop)
#[cfg(target_arch = "aarch64")]
pub unsafe fn grant_fd(
    cfg: &PatchConfig,
    state: *const State,
    kernel_base: u64,
    saved_x18: u64,
    session_idx: usize,
) -> i64 {
    // SAFETY: Caller guarantees `state` is valid.
    let state = unsafe { &*state };

    let Some(addr) = cfg.symbol_va(SymSlot::AnonInodeGetfd.index(), kernel_base) else {
        state.rollback_session(session_idx);
        return -1; // -EPERM
    };

    // kCFI self-check: read target entry - 4 bytes and compare with expected hash (0 skips check).
    let expected = cfg.anon_inode_getfd_hash();
    if expected != 0 {
        // SAFETY: `addr` comes from `symbol_va` in kernel `.text`; `addr - 4` holds the kCFI type hash.
        let actual_hash = unsafe { core::ptr::read_volatile((addr - 4) as *const u32) };
        if actual_hash != expected {
            state.rollback_session(session_idx);
            return -1; // -EPERM
        }
    }

    // Build `file_operations` pointer from `state.fops`.
    let fops = &state.fops as *const protocol::FileOps as u64;

    // Build `name` pointer in payload read-only data (use a generic stock name with no project signature).
    let name = c"sync_file".as_ptr() as u64;

    // Build `priv` pointer to the session entry.
    let Some(sess) = state.sessions.get(session_idx) else {
        // Unreachable with an index from `verify_response`, but never leave a claimed entry behind.
        state.rollback_session(session_idx);
        return -1;
    };
    let priv_ptr = sess as *const protocol::Session as u64;

    // Call `anon_inode_getfd(name, fops, priv, 0x80002)`.
    // SAFETY: Target address comes from config, args are valid, and `saved_x18` is the stock SCS pointer.
    let fd = unsafe {
        extern "C" {
            fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
        }
        call_kernel(addr, saved_x18, name, fops, priv_ptr, 0x80002)
    };

    if fd < 0 {
        // Roll back the session entry on failure.
        state.rollback_session(session_idx);
    }
    fd
}

/// Handshake entry dispatcher keyed on `phase` (`regs[1]`).
///
/// `args` holds `regs[2..6]` (used in phase 2 to reconstruct the 32-byte response tag).
/// The return value is written back to `regs[0]` via `invoke_syscall` -> `syscall_set_return_value`.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn handle(
    cfg: &PatchConfig,
    state: *const State,
    kernel_base: u64,
    saved_x18: u64,
    phase: u64,
    args: [u64; 4],
) -> u64 {
    const EPERM: u64 = (-1i64) as u64;
    const EINVAL: u64 = (-22i64) as u64;
    let _ = saved_x18;

    match phase {
        PHASE_ISSUE => {
            let out = issue_nonce(cfg, state);
            if out == RET_FAIL {
                EPERM
            } else {
                out
            }
        }
        PHASE_VERIFY => {
            // 32-byte tag = 4 u64 arguments unpacked little-endian (no slice indexing, zero panic).
            let mut response = [0u8; TAG_LEN];
            for (chunk, a) in response.as_chunks_mut::<8>().0.iter_mut().zip(args.iter()) {
                let bytes = a.to_le_bytes();
                for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                    *dst = *src;
                }
            }
            match verify_response(cfg, state, &response) {
                Some(idx) => {
                    // Phase 2 verified: grant private anonymous fd.
                    #[cfg(target_arch = "aarch64")]
                    unsafe {
                        grant_fd(cfg, state, kernel_base, saved_x18, idx) as u64
                    }
                    #[cfg(not(target_arch = "aarch64"))]
                    {
                        let _ = (state, kernel_base, idx);
                        EPERM
                    }
                }
                None => EPERM,
            }
        }
        PHASE_DISPATCH => {
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: Caller guarantees `state` is valid.
                let st = unsafe { &*state };
                let Some(sess) = st.find_session_by_id(args[0]) else {
                    return EPERM;
                };
                let Some(binding) = current_binding(cfg) else {
                    return EPERM;
                };
                if !sess.binding_matches(&binding) {
                    return EPERM;
                }
                // SAFETY: `cfg`/`st`/`sess` are validated; `saved_x18` comes from the entry trampoline.
                unsafe { dispatch_cmd(cfg, st, sess, saved_x18, args[1] as u32, args[2]) as u64 }
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let _ = (state, kernel_base, args);
                EPERM
            }
        }
        PHASE_SU => {
            #[cfg(target_arch = "aarch64")]
            {
                if cfg.fast_fail_key == 0 || cfg.verify_key == [0; 32] {
                    return EPERM;
                }
                // SAFETY: Caller guarantees `state` is valid.
                let st = unsafe { &*state };
                let Some(binding) = current_binding(cfg) else {
                    return EPERM;
                };
                if !st.is_uid_allowed(binding.uid) {
                    return EPERM;
                }
                // SAFETY: `cfg` validated, `st` valid, UID authorized; `saved_x18` from entry trampoline.
                unsafe { elevate_authorized_uid(cfg, st, kernel_base, saved_x18) as u64 }
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let _ = (state, kernel_base, saved_x18, args);
                EPERM
            }
        }
        _ => EINVAL,
    }
}

// ============================================================================
// Callback bodies (invoked from assembly stubs in trampoline.rs)
// ============================================================================

/// Validates and resolves `(State, Session)` references from `struct file *`
/// (dynamic offsets + bounds check).
///
/// # Safety
///
/// If non-null, `file` must point to a valid kernel `struct file`.
#[cfg(target_arch = "aarch64")]
unsafe fn resolve_session_from_file(
    file: *const u8,
) -> Option<(&'static State, &'static protocol::Session)> {
    if file.is_null() {
        return None;
    }
    let fop_off = crate::fast_offset(OffsetSlot::FileFop)?;
    let priv_off = crate::fast_offset(OffsetSlot::FilePriv)?;
    // SAFETY: `file` is non-null and offsets come from the validated config block.
    let fop_ptr = unsafe { read_u64_at(file as u64, fop_off) };
    // SAFETY: Same as above.
    let priv_data = unsafe { read_u64_at(file as u64, priv_off) };
    if fop_ptr == 0 || priv_data == 0 {
        return None;
    }
    let state_addr = (fop_ptr as usize).checked_sub(core::mem::offset_of!(State, fops))?;
    if state_addr % core::mem::align_of::<State>() != 0 {
        return None;
    }
    // SAFETY: `fop_ptr` points to `State::fops`; recover `State` base and verify sentinel magic.
    let state = unsafe { &*(state_addr as *const State) };
    if !state.is_initialized(crate::fast_fail_key()) {
        return None;
    }
    let base = state.sessions.as_ptr() as usize;
    let elem = core::mem::size_of::<protocol::Session>();
    let end = base.checked_add(elem * protocol::SESSION_COUNT)?;
    let p = priv_data as usize;
    if p < base || p >= end || !(p - base).is_multiple_of(elem) {
        return None;
    }
    // SAFETY: `priv_data` is verified to lie inside `state.sessions` and be `Session`-aligned.
    Some((state, unsafe { &*(p as *const protocol::Session) }))
}

/// Credential profile parameters (grouped in a struct to satisfy clippy's argument-count limit).
#[cfg(target_arch = "aarch64")]
struct CredProfile {
    caps_mask: u64,
    keep_uid: bool,
    want_kernel_sid: bool,
    /// Set the trusted AVC marker bit on `cred->securebits` (replaces the old global TGID table).
    trusted_avc: bool,
}

#[cfg(target_arch = "aarch64")]
const TIF_SECCOMP_BIT: u64 = 1u64 << 11;
#[cfg(target_arch = "aarch64")]
const ORIG_TIF_SECCOMP_FLAG: u32 = 1u32 << 31;

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) unsafe fn current_task_ptr() -> u64 {
    let task: u64;
    // SAFETY: `mrs xN, SP_EL0` is always valid at EL1 and touches no memory.
    unsafe {
        core::arch::asm!("mrs {}, sp_el0", out(reg) task, options(nomem, nostack, preserves_flags));
    }
    task
}

/// Atomically updates the current task's `TIF_SECCOMP` and `seccomp.mode` (without touching `seccomp.filter`).
///
/// Clears `TIF_SECCOMP` when `clear_tif == true`; sets it otherwise.
/// Returns the prior packed state (low 16 bits = `seccomp.mode`, bit 31 = `TIF_SECCOMP` flag).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn update_current_seccomp(clear_tif: bool, new_mode: u32) -> u32 {
    let Some(seccomp_off) = crate::fast_offset(OffsetSlot::TaskSeccompMode) else {
        return 0;
    };
    let task = unsafe { current_task_ptr() };
    let flags_atom = unsafe { &*(task as *const AtomicU64) };
    let old_flags = if clear_tif {
        flags_atom.fetch_and(!TIF_SECCOMP_BIT, Ordering::AcqRel)
    } else {
        flags_atom.fetch_or(TIF_SECCOMP_BIT, Ordering::AcqRel)
    };
    let old_mode = unsafe { read_u32_at(task, seccomp_off) };
    if old_mode != new_mode {
        unsafe { write_u32_at(task, seccomp_off, new_mode) };
    }
    (old_mode & 0xFFFF)
        | if (old_flags & TIF_SECCOMP_BIT) != 0 {
            ORIG_TIF_SECCOMP_FLAG
        } else {
            0
        }
}

/// Applies the specified `cred` profile (shared by `ExecTransientSu`, `RegisterModProc`, and su channel).
///
/// When `sess` is `None`, original credentials are not saved (one-way elevation).
#[cfg(target_arch = "aarch64")]
unsafe fn apply_cred_profile(
    cfg: &PatchConfig,
    state: &State,
    sess: Option<&protocol::Session>,
    kernel_base: u64,
    saved_x18: u64,
    profile: CredProfile,
) -> i64 {
    let caps_mask = profile.caps_mask;
    let keep_uid = profile.keep_uid;
    let want_kernel_sid = profile.want_kernel_sid;
    let trusted_avc = profile.trusted_avc;
    if kernel_base == 0 {
        return -1;
    }
    let Some(prepare_creds) = cfg.symbol_va(SymSlot::PrepareCreds.index(), kernel_base) else {
        return -1;
    };
    let Some(commit_creds) = cfg.symbol_va(SymSlot::CommitCreds.index(), kernel_base) else {
        return -1;
    };
    let Some(task_cred_off) = cfg.offset_of_slot(OffsetSlot::TaskCred.index()) else {
        return -1;
    };
    let Some(uid_off) = cfg.offset_of_slot(OffsetSlot::CredUid.index()) else {
        return -1;
    };
    let Some(cap_eff_off) = cfg.offset_of_slot(OffsetSlot::CredCapEff.index()) else {
        return -1;
    };
    let task_cred_off = task_cred_off as usize;
    let uid_off = uid_off as usize;
    let cap_eff_off = cap_eff_off as usize;
    if cap_eff_off < 8 {
        return -1;
    }
    // `cred->securebits` sits at `CredUid + 32` (after the 8 x 32-bit uid/gid slots) and its own
    // four bytes must end at or below `cap_effective`: a weaker check lets the marker write land on
    // top of `cap_inheritable`/`cap_effective` on a device whose offset table disagrees with ours.
    let secbits_off = protocol::cred_securebits_offset(uid_off, cap_eff_off);
    // If trusted AVC was requested, we must be able to write the marker—otherwise silently claiming
    // trust without setting the bit is worse than failing.
    if trusted_avc && secbits_off.is_none() {
        return -22; // -EINVAL
    }

    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }

    // Kernel-domain SID is a **device constant** (read from `init_cred.security`), independent of
    // whether the caller switches to it. Always record it unconditionally: `with_redirected_filename`
    // uses `override_creds(init_cred)` for `/product/bin/su` redirection, and the `avc_denied` hook
    // relies on `state.kernel_sid()` to allow the kernel domain. Recording only when `want_kernel_sid`
    // is true would leave `kernel_sid() == 0` on caller-domain elevations, causing redirected lookups
    // to fail with EACCES.
    let kernel_sid_ctx = (|| -> Option<(usize, usize, u32)> {
        let cred_sec_off = cfg.offset_of_slot(OffsetSlot::CredSecurity.index())? as usize;
        let init_cred_va = cfg.symbol_va(SymSlot::InitCred.index(), kernel_base)?;
        let blob_sizes_va = cfg.symbol_va(SymSlot::SelinuxBlobSizes.index(), kernel_base)?;
        // SAFETY: `blob_sizes_va` points to `selinux_blob_sizes.lbs_cred` (first i32).
        let lbs_cred = unsafe { read_u32_at(blob_sizes_va, 0) } as i32;
        if !(0..=0x1000).contains(&lbs_cred) {
            return None;
        }
        // SAFETY: `init_cred + cred_sec_off` is the `init_cred.security` pointer.
        let init_sec = unsafe { read_u64_at(init_cred_va, cred_sec_off) };
        if init_sec == 0 {
            return None;
        }
        // SAFETY: First 8 bytes of `task_security_struct` are `(osid, sid)`.
        let target_sid = unsafe { read_u32_at(init_sec, (lbs_cred as usize) + 4) };
        if target_sid == 0 {
            return None;
        }
        Some((cred_sec_off, lbs_cred as usize, target_sid))
    })();
    // Only switch the new `cred`'s SID to the kernel domain when explicitly requested.
    let sec_ctx = if want_kernel_sid {
        kernel_sid_ctx
    } else {
        None
    };

    let save_orig = sess.is_some_and(|s| s.elevated.load(Ordering::Acquire) == 0);
    if let Some(sess) = sess.filter(|s| s.elevated.load(Ordering::Acquire) == 0) {
        // SAFETY: `task_cred_off` is validated; current task is always valid at EL1.
        let cur_cred = unsafe { read_task_u64(task_cred_off) };
        if cur_cred == 0 {
            return -1;
        }
        // SAFETY: `cur_cred` is non-null; all offsets were derived offline.
        unsafe {
            sess.orig_uid
                .store(read_u32_at(cur_cred, uid_off), Ordering::Release);
            sess.orig_gid
                .store(read_u32_at(cur_cred, uid_off + 4), Ordering::Release);
            if let Some(secbits_off) = secbits_off {
                sess.orig_securebits
                    .store(read_u32_at(cur_cred, secbits_off), Ordering::Release);
            }
            sess.orig_cap_prm
                .store(read_u64_at(cur_cred, cap_eff_off - 8), Ordering::Release);
            sess.orig_cap_eff
                .store(read_u64_at(cur_cred, cap_eff_off), Ordering::Release);
            sess.orig_cap_bset
                .store(read_u64_at(cur_cred, cap_eff_off + 8), Ordering::Release);
            if let Some((cred_sec_off, lbs_cred, _)) = sec_ctx {
                let cur_sec = read_u64_at(cur_cred, cred_sec_off);
                if cur_sec != 0 {
                    sess.orig_osid
                        .store(read_u32_at(cur_sec, lbs_cred), Ordering::Release);
                    sess.orig_sid
                        .store(read_u32_at(cur_sec, lbs_cred + 4), Ordering::Release);
                }
            }
        }
    }

    // SAFETY: `prepare_creds()` takes no arguments and returns a newly allocated `struct cred *`.
    let new_cred = unsafe { call_kernel(prepare_creds, saved_x18, 0, 0, 0, 0) } as u64;
    if new_cred == 0 {
        return -12; // -ENOMEM
    }
    // `prepare_creds()` copied the old `cred`'s securebits into `new_cred`. Rewrite per policy:
    // clear `SECURE_NOROOT` (otherwise `execve` strips `CapEff` to 0) and optionally set the
    // trusted AVC marker (inherited across `fork`/`execve`, cleared on `commit_creds`/exit).
    if let Some(secbits_off) = secbits_off {
        let cur = unsafe { read_u32_at(new_cred, secbits_off) };
        unsafe {
            write_u32_at(
                new_cred,
                secbits_off,
                protocol::elevated_securebits(cur, keep_uid, trusted_avc),
            )
        };
    }
    // SAFETY: `new_cred` is exclusively owned by this thread.
    unsafe {
        if !keep_uid {
            for off in [0usize, 4, 8, 12, 16, 20, 24, 28] {
                write_u32_at(new_cred, uid_off + off, 0);
            }
        }
        if cap_eff_off >= 16 {
            write_u64_at(new_cred, cap_eff_off - 16, caps_mask); // cap_inheritable
            write_u64_at(new_cred, cap_eff_off + 16, caps_mask); // cap_ambient
        }
        write_u64_at(new_cred, cap_eff_off - 8, caps_mask); // cap_permitted
        write_u64_at(new_cred, cap_eff_off, caps_mask); // cap_effective
        write_u64_at(new_cred, cap_eff_off + 8, caps_mask); // cap_bset
        if let Some((cred_sec_off, lbs_cred, target_sid)) = sec_ctx {
            let new_sec = read_u64_at(new_cred, cred_sec_off);
            if new_sec != 0 {
                write_u32_at(new_sec, lbs_cred, target_sid);
                write_u32_at(new_sec, lbs_cred + 4, target_sid);
            }
        }
    }
    if let Some((_, _, target_sid)) = kernel_sid_ctx {
        // Record `init_cred`'s kernel SID for the stateless `avc_denied + 0x24` hook
        // without modifying `selinux_state.policy->policydb`.
        state.set_kernel_sid(target_sid);
    }
    // SAFETY: `commit_creds(new_cred)` takes ownership of the refcount and updates the current task.
    let rc = unsafe { call_kernel(commit_creds, saved_x18, new_cred, 0, 0, 0) };
    if rc != 0 {
        return rc;
    }
    let packed = unsafe { update_current_seccomp(true, 0) };
    if save_orig {
        if let Some(s) = sess {
            s.orig_seccomp.store(packed, Ordering::Release);
        }
    }
    if let Some(sess) = sess {
        if !keep_uid {
            sess.uid.store(0, Ordering::Release);
        }
        sess.elevated.store(1, Ordering::Release);
    }
    0
}

/// Transient privilege elevation/restoration (`StubIoctl::ExecTransientSu = 0x4B02`).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn exec_transient_su(
    cfg: &PatchConfig,
    state: &State,
    sess: &protocol::Session,
    saved_x18: u64,
    mode: u64,
) -> i64 {
    match mode {
        0 => unsafe {
            apply_cred_profile(
                cfg,
                state,
                Some(sess),
                state.kernel_base(),
                saved_x18,
                CredProfile {
                    caps_mask: shared_abi::ioctl::CAP_FULL_SET,
                    keep_uid: false,
                    // Preserve caller's SELinux domain: `service_manager` permissions are enforced
                    // in userspace by `servicemanager` based on caller SID, so switching to
                    // `u:r:kernel:s0` breaks access to services like `package`. Kernel-side
                    // denials are allowed by the `avc_denied` hook via the securebits marker.
                    want_kernel_sid: false,
                    trusted_avc: true,
                },
            )
        },
        1 => {
            if sess.elevated.load(Ordering::Acquire) == 0 {
                return 0;
            }
            let kernel_base = state.kernel_base();
            if kernel_base == 0 {
                return -1;
            }
            let Some(prepare_creds) = cfg.symbol_va(SymSlot::PrepareCreds.index(), kernel_base)
            else {
                return -1;
            };
            let Some(commit_creds) = cfg.symbol_va(SymSlot::CommitCreds.index(), kernel_base)
            else {
                return -1;
            };
            let Some(uid_off) = cfg.offset_of_slot(OffsetSlot::CredUid.index()) else {
                return -1;
            };
            let Some(cap_eff_off) = cfg.offset_of_slot(OffsetSlot::CredCapEff.index()) else {
                return -1;
            };
            let uid_off = uid_off as usize;
            let cap_eff_off = cap_eff_off as usize;
            if cap_eff_off < 8 {
                return -1;
            }

            extern "C" {
                fn call_kernel(
                    target: u64,
                    saved_x18: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                ) -> i64;
            }

            let orig_uid = sess.orig_uid.load(Ordering::Acquire);
            let orig_gid = sess.orig_gid.load(Ordering::Acquire);
            let orig_secbits = sess.orig_securebits.load(Ordering::Acquire);
            let orig_prm = sess.orig_cap_prm.load(Ordering::Acquire);
            let orig_eff = sess.orig_cap_eff.load(Ordering::Acquire);
            let orig_bset = sess.orig_cap_bset.load(Ordering::Acquire);
            let orig_osid = sess.orig_osid.load(Ordering::Acquire);
            let orig_sid = sess.orig_sid.load(Ordering::Acquire);
            let orig_seccomp = sess.orig_seccomp.load(Ordering::Acquire);

            // SAFETY: `prepare_creds()` allocates a new `struct cred`.
            let new_cred = unsafe { call_kernel(prepare_creds, saved_x18, 0, 0, 0, 0) } as u64;
            if new_cred == 0 {
                return -12; // -ENOMEM
            }
            // SAFETY: Restore original uid/gid/securebits/caps and original SELinux SID.
            unsafe {
                for off in [0usize, 8, 16, 24] {
                    write_u32_at(new_cred, uid_off + off, orig_uid);
                }
                for off in [4usize, 12, 20, 28] {
                    write_u32_at(new_cred, uid_off + off, orig_gid);
                }
                if let Some(secbits_off) = protocol::cred_securebits_offset(uid_off, cap_eff_off) {
                    write_u32_at(
                        new_cred,
                        secbits_off,
                        protocol::restored_securebits(orig_secbits),
                    );
                }
                if cap_eff_off >= 16 {
                    write_u64_at(new_cred, cap_eff_off - 16, 0);
                    write_u64_at(new_cred, cap_eff_off + 16, 0);
                }
                write_u64_at(new_cred, cap_eff_off - 8, orig_prm);
                write_u64_at(new_cred, cap_eff_off, orig_eff);
                write_u64_at(new_cred, cap_eff_off + 8, orig_bset);
                if orig_sid != 0 {
                    if let Some(cred_sec_off) = cfg.offset_of_slot(OffsetSlot::CredSecurity.index())
                    {
                        if let Some(blob_sizes_va) =
                            cfg.symbol_va(SymSlot::SelinuxBlobSizes.index(), kernel_base)
                        {
                            let lbs_cred = read_u32_at(blob_sizes_va, 0) as i32;
                            if (0..=0x1000).contains(&lbs_cred) {
                                let new_sec = read_u64_at(new_cred, cred_sec_off as usize);
                                if new_sec != 0 {
                                    write_u32_at(new_sec, lbs_cred as usize, orig_osid);
                                    write_u32_at(new_sec, (lbs_cred as usize) + 4, orig_sid);
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: `commit_creds(new_cred)` updates the current task.
            let rc = unsafe { call_kernel(commit_creds, saved_x18, new_cred, 0, 0, 0) };
            if rc != 0 {
                return rc;
            }
            if orig_seccomp != 0 {
                let _ = unsafe {
                    update_current_seccomp(
                        (orig_seccomp & ORIG_TIF_SECCOMP_FLAG) == 0,
                        orig_seccomp & 0xFFFF,
                    )
                };
            }
            sess.orig_seccomp.store(0, Ordering::Release);
            sess.uid.store(orig_uid, Ordering::Release);
            sess.elevated.store(0, Ordering::Release);
            0
        }
        _ => -22, // -EINVAL
    }
}

/// Grants a restricted capability set to an L0 native module process (`StubIoctl::RegisterModProc = 0x4B03`).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn register_mod_proc(
    cfg: &PatchConfig,
    state: &State,
    sess: &protocol::Session,
    saved_x18: u64,
    arg: u64,
) -> i64 {
    if (arg & !shared_abi::ioctl::MOD_PROC_KNOWN_FLAGS) != 0 {
        return -22; // -EINVAL
    }
    let caps_mask = arg & shared_abi::ioctl::CAP_FULL_SET;
    if caps_mask == 0 {
        return -22; // -EINVAL
    }
    let keep_uid = (arg & shared_abi::ioctl::MOD_PROC_KEEP_UID) != 0;
    let want_kernel_sid = (arg & shared_abi::ioctl::MOD_PROC_KERNEL_SID) != 0;
    let want_trusted_avc = (arg & shared_abi::ioctl::MOD_PROC_TRUSTED_AVC) != 0;
    let rc = unsafe {
        apply_cred_profile(
            cfg,
            state,
            Some(sess),
            state.kernel_base(),
            saved_x18,
            CredProfile {
                caps_mask,
                keep_uid,
                want_kernel_sid,
                trusted_avc: want_trusted_avc,
            },
        )
    };
    if rc != 0 {
        return rc;
    }
    // Trusted AVC is written to `cred->securebits` by `apply_cred_profile`: inherited across
    // fork/execve, reclaimed with `cred`, with no global slot table, leaks, or TGID tracking.
    0
}

/// Switches credentials to uid 0 + full capability set for a **policy-authorized** UID (phase 4 / su channel).
///
/// Unlike [`apply_cred_profile`], no session object is passed and original credentials are not
/// saved (no restore); all eight 32-bit `uid`/`gid` slots are zeroed. The caller must verify
/// the UID via [`State::is_uid_allowed`] first, otherwise this would grant unconditional root.
///
/// # Safety
///
/// `cfg` must have passed `validate()` and `saved_x18` must come from the entry trampoline's
/// saved context, otherwise `call_kernel` will violate the kernel calling convention.
#[cfg(target_arch = "aarch64")]
unsafe fn elevate_authorized_uid(
    cfg: &PatchConfig,
    state: &State,
    kernel_base: u64,
    saved_x18: u64,
) -> i64 {
    // SAFETY: Caller guarantees `cfg` and `saved_x18` preconditions; `sess = None` skips saving orig creds.
    unsafe {
        apply_cred_profile(
            cfg,
            state,
            None,
            kernel_base,
            saved_x18,
            CredProfile {
                caps_mask: shared_abi::ioctl::CAP_FULL_SET,
                keep_uid: false,
                // Do **not** switch `cred->security` to `u:r:kernel:s0`: under the loaded policy,
                // `binder call` -> `u:r:servicemanager:s0` and `service_manager find` ->
                // `u:object_r:package_service:s0` are denied, and `servicemanager` enforces this
                // in userspace by caller SID where the kernel `avc_denied` hook cannot intervene.
                // Preserving the caller's domain (e.g., `u:r:shell:s0`) passes userspace checks,
                // while kernel-side denials are allowed via the securebits marker.
                want_kernel_sid: false,
                trusted_avc: true,
            },
        )
    }
}

/// Combined subject-table capacity (primary 16 + optional 128-slot page-2 overflow).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) unsafe fn state_table_capacity(kernel_base: u64) -> usize {
    if unsafe { crate::locate_sve_uid_ext(kernel_base) }.is_some() {
        16 + protocol::SVE_UID_EXT_SLOTS
    } else {
        16
    }
}

/// Checks membership in table `1` (allow), `2` (view), or `3` (tree deny), including page-2 overflow.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) unsafe fn state_table_contains(
    state: &State,
    kernel_base: u64,
    table: u8,
    uid: u32,
) -> bool {
    match table {
        1 => state.is_uid_allowed(uid),
        2 => {
            state.is_emulated_uid(uid)
                || unsafe { crate::locate_sve_uid_ext(kernel_base) }
                    .is_some_and(|ext| ext.is_emulated_uid(uid))
        }
        3 => {
            state.is_tree_denied(uid)
                || unsafe { crate::locate_sve_uid_ext(kernel_base) }
                    .is_some_and(|ext| ext.is_tree_denied(uid))
        }
        _ => false,
    }
}

/// Updates table `1` (allow), `2` (view), or `3` (tree deny), spilling `2`/`3` into page-2 overflow.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) unsafe fn state_table_set(
    state: &State,
    kernel_base: u64,
    table: u8,
    uid: u32,
    on: bool,
) -> bool {
    if uid == 0 {
        return false;
    }
    if table == 1 {
        return state.set_policy_uid(uid, on);
    }
    let ext = unsafe { crate::locate_sve_uid_ext(kernel_base) };
    let ok = if on {
        let already = unsafe { state_table_contains(state, kernel_base, table, uid) };
        already
            || (table == 2 && state.set_view_uid(uid, true))
            || (table != 2 && state.set_tree_denied(uid, true))
            || ext.is_some_and(|e| {
                if table == 2 {
                    e.set_view_uid(uid, true)
                } else {
                    e.set_tree_denied(uid, true)
                }
            })
    } else {
        if table == 2 {
            let _ = state.set_view_uid(uid, false);
            if let Some(e) = ext {
                let _ = e.set_view_uid(uid, false);
            }
        } else {
            let _ = state.set_tree_denied(uid, false);
            if let Some(e) = ext {
                let _ = e.set_tree_denied(uid, false);
            }
        }
        true
    };
    if ok {
        if table == 2 {
            state.mark_view_applied();
        } else {
            state.mark_tree_applied();
        }
    }
    ok
}

/// Unified command dispatcher (shared by `cb_unlocked_ioctl` and `PHASE_DISPATCH`).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn dispatch_cmd(
    cfg: &PatchConfig,
    state: &State,
    sess: &protocol::Session,
    saved_x18: u64,
    cmd: u32,
    arg: u64,
) -> i64 {
    match cmd {
        0x4B01 => sess.session_id.load(Ordering::Acquire) as i64,
        0x4B02 => unsafe { exec_transient_su(cfg, state, sess, saved_x18, arg) },
        0x4B03 => unsafe { register_mod_proc(cfg, state, sess, saved_x18, arg) },
        0x4B04 => -38, // -ENOSYS
        0x4B05 => {
            let op = (arg >> 32) as u32;
            let val = (arg & 0xFFFF_FFFF) as u32;
            let Some(ext) = (unsafe { crate::locate_sve_ext(state.kernel_base()) }) else {
                return -38; // -ENOSYS
            };
            match op {
                0 => {
                    if val == 0 {
                        ext.clear_hidden_pids();
                    } else {
                        ext.set_hidden_pid(val, false);
                    }
                    0
                }
                1 => {
                    if val == 0 {
                        -22 // -EINVAL
                    } else if ext.set_hidden_pid(val, true) {
                        0
                    } else {
                        -12 // -ENOMEM
                    }
                }
                2 => {
                    ext.set_feat_flags(val & protocol::SVE_FEAT_KNOWN_MASK);
                    0
                }
                3 => ext.feat_flags() as i64,
                4 => ext.hidden_pid_count() as i64,
                5 => unsafe { state_table_capacity(state.kernel_base()) as i64 },
                _ => -22, // -EINVAL
            }
        }
        0x4B06 => {
            state.revoke_all();
            if let Some(ext) = unsafe { crate::locate_sve_uid_ext(state.kernel_base()) } {
                ext.clear_all();
            }
            0
        }
        0x4B07 => {
            if arg == 0 {
                sess.release();
                0
            } else if state.revoke_session_by_id(arg) {
                0
            } else {
                -2 // -ENOENT
            }
        }
        0x4B08 => {
            let uid = (arg & 0xFFFF_FFFF) as u32;
            let allowed = (arg >> 32) != 0;
            if uid == 0 {
                -22 // -EINVAL: uid 0 is never allowed in the policy table
            } else {
                // A single-subject delta says nothing about the rest of the table: reconcile the
                // whole table from its derived file first, but only if it was never established.
                unsafe { crate::boottrigger::ensure_table(state, saved_x18, 1) };
                if state.set_policy_uid(uid, allowed) {
                    0
                } else {
                    -12 // -ENOMEM: allowlist table full
                }
            }
        }
        0x4B0A => {
            let uid = (arg & 0xFFFF_FFFF) as u32;
            let on = (arg >> 32) != 0;
            if uid == 0 {
                -22 // -EINVAL: uid 0 is never a view subject
            } else {
                unsafe { crate::boottrigger::ensure_table(state, saved_x18, 2) };
                if unsafe { state_table_set(state, state.kernel_base(), 2, uid, on) } {
                    0
                } else {
                    -12 // -ENOMEM: view table full
                }
            }
        }
        0x4B0B => {
            let uid = (arg & 0xFFFF_FFFF) as u32;
            let denied = (arg >> 32) != 0;
            if uid == 0 {
                -22 // -EINVAL: root always sees the tree
            } else {
                unsafe { crate::boottrigger::ensure_table(state, saved_x18, 3) };
                if unsafe { state_table_set(state, state.kernel_base(), 3, uid, denied) } {
                    0
                } else {
                    -12 // -ENOMEM: table full
                }
            }
        }
        // Read back one subject table: arg = (table << 32) | uid.
        0x4B0C => {
            let uid = (arg & 0xFFFF_FFFF) as u32;
            let table = (arg >> 32) as u32;
            if uid == 0 || !matches!(table, 1..=3) {
                -22 // -EINVAL
            } else {
                i64::from(unsafe {
                    state_table_contains(state, state.kernel_base(), table as u8, uid)
                })
            }
        }
        // Retired boot-state write operation: ENOSYS.
        0x4B09 => -38,
        // Reload stateless cross-domain AVC allowlist from `/data/adb/phaseroot/avc.allow`.
        0x4B0D => unsafe { reload_avc_rules(cfg, state, saved_x18) },
        _ => -25, // -ENOTTY
    }
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if matches!(b, b' ' | b'\t' | b'\r') {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if matches!(b, b' ' | b'\t' | b'\r') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Parses one line of `/data/adb/phaseroot/avc.allow` (`src->dst` or `src dst`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_avc_allow_pair(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let valid_ctx = |s: &[u8]| {
        !s.is_empty()
            && s.len() <= 95
            && s.starts_with(b"u:")
            && s.iter().all(|&b| (0x21..=0x7E).contains(&b))
    };
    let trimmed = trim_ws(line);
    if trimmed.is_empty() || trimmed.starts_with(b"#") {
        return None;
    }
    let (l, r) = if let Some(pos) = trimmed.windows(2).position(|w| w == b"->") {
        let l = trim_ws(trimmed.get(..pos)?);
        let r = trim_ws(trimmed.get(pos + 2..)?);
        (l, r)
    } else {
        let sep = trimmed.iter().position(|&b| matches!(b, b' ' | b'\t'))?;
        let l = trimmed.get(..sep)?;
        let r = trim_ws(trimmed.get(sep..)?);
        (l, r)
    };
    if valid_ctx(l) && valid_ctx(r) {
        Some((l, r))
    } else {
        None
    }
}

/// Resolves one SELinux context string to a kernel SID, adapting to both Linux <= 6.3
/// (`security_context_str_to_sid(state, str, sid, gfp)`) and Linux >= 6.4
/// (`security_context_str_to_sid(str, sid, gfp)`).
#[cfg(target_arch = "aarch64")]
unsafe fn resolve_selinux_sid(
    ctx_to_sid_va: u64,
    selinux_state_va: u64,
    saved_x18: u64,
    ctx: &[u8],
) -> u32 {
    let mut buf = [0u8; 96];
    let Some(dst) = buf.get_mut(..ctx.len()) else {
        return 0;
    };
    dst.copy_from_slice(ctx);
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    const GFP_KERNEL: u64 = 0x0cc0;
    let mut sid: u32 = 0;
    let (a0, a1, a2, a3) = if selinux_state_va != 0 {
        (
            selinux_state_va,
            buf.as_ptr() as u64,
            &mut sid as *mut u32 as u64,
            GFP_KERNEL,
        )
    } else {
        (
            buf.as_ptr() as u64,
            &mut sid as *mut u32 as u64,
            GFP_KERNEL,
            0,
        )
    };
    let rc = unsafe { call_kernel(ctx_to_sid_va, saved_x18, a0, a1, a2, a3) };
    if rc == 0 {
        sid
    } else {
        0
    }
}

/// Reloads `/data/adb/phaseroot/avc.allow` into `state.avc_allow_rules` using `security_context_str_to_sid`.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn reload_avc_rules(cfg: &PatchConfig, state: &State, saved_x18: u64) -> i64 {
    let kernel_base = state.kernel_base();
    if kernel_base == 0 {
        return -1;
    }
    let Some(ctx_to_sid_va) = cfg.symbol_va(SymSlot::SecurityContextStrToSid.index(), kernel_base)
    else {
        return -38; // -ENOSYS
    };
    let use_state_arg = shared_abi::PatchFlags(crate::fast_flags())
        .contains(shared_abi::PatchFlags::SELINUX_STATE_ARG);
    let selinux_state_va = if use_state_arg {
        let Some(va) = cfg.symbol_va(SymSlot::SelinuxState.index(), kernel_base) else {
            return -38; // -ENOSYS
        };
        va
    } else {
        0
    };
    let mut buf = [0u8; 2048];
    let n = unsafe {
        crate::boottrigger::read_uids_file(
            kernel_base,
            saved_x18,
            b"/data/adb/phaseroot/avc.allow\0",
            &mut buf,
        )
    };
    if n == -2 || n == 0 {
        state.replace_avc_allow_rules(&[]);
        return 0;
    }
    if n < 0 {
        return n;
    }
    let mut packed = [0u64; protocol::AVC_ALLOW_SLOTS];
    let mut count = 0usize;
    let data = buf.get(..n as usize).unwrap_or(&buf);
    for line in data.split(|&b| b == b'\n') {
        if count >= protocol::AVC_ALLOW_SLOTS {
            break;
        }
        let Some((sctx, tctx)) = parse_avc_allow_pair(line) else {
            continue;
        };
        let mut sids = [0u32; 2];
        for (i, ctx) in [sctx, tctx].into_iter().enumerate() {
            let sid =
                unsafe { resolve_selinux_sid(ctx_to_sid_va, selinux_state_va, saved_x18, ctx) };
            if let Some(slot) = sids.get_mut(i) {
                *slot = sid;
            }
        }
        let ssid = sids[0];
        let tsid = sids[1];
        if ssid == 0 || tsid == 0 {
            continue;
        }
        let val = ((ssid as u64) << 32) | (tsid as u64);
        if packed.get(..count).is_some_and(|s| !s.contains(&val)) {
            if let Some(slot) = packed.get_mut(count) {
                *slot = val;
                count += 1;
            }
        }
    }
    state.replace_avc_allow_rules(packed.get(..count).unwrap_or(&[]));
    count as i64
}

/// Minimum valid kernel upper-half VA (covers 39-bit and 48-bit VA), excluding user pointers and `ERR_PTR`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn is_valid_kernel_ptr(ptr: u64) -> bool {
    protocol::is_valid_kernel_ptr(ptr)
}

/// Reads the current task's `mm` pointer (`0` for kernel threads).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn current_mm() -> Option<u64> {
    let off = crate::fast_offset(OffsetSlot::TaskMm)?;
    // SAFETY: `TaskMm` offset was derived and verified offline.
    Some(unsafe { read_task_u64(off) })
}

/// Reads the current task's `tgid` (`task_struct->tgid`).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn current_tgid() -> Option<u32> {
    let tgid_off = crate::fast_offset(OffsetSlot::TaskTgid)?;
    let task = unsafe { current_task_ptr() };
    if !is_valid_kernel_ptr(task) {
        return None;
    }
    // SAFETY: `TaskTgid` offset was derived and verified offline.
    Some(unsafe { read_u32_at(task, tgid_off) })
}

/// Reads the current task's `uid` (`cred->uid`).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub(crate) fn current_uid() -> Option<u32> {
    let cred_off = crate::fast_offset(OffsetSlot::TaskCred)?;
    let uid_off = crate::fast_offset(OffsetSlot::CredUid)?;
    // SAFETY: `TaskCred` and `CredUid` offsets were verified offline.
    let cred = unsafe { read_task_u64(cred_off) };
    if !is_valid_kernel_ptr(cred) {
        return None;
    }
    Some(unsafe { read_u32_at(cred, uid_off) })
}

/// Reads the current task's `cred->securebits` (`CredUid + 32`).
///
/// Used by the `avc_denied` hook to check the trusted AVC marker; returns `None` if offsets are
/// unavailable or the `cred` pointer is invalid (callers must fail-closed).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn current_securebits() -> Option<u32> {
    let cred_off = crate::fast_offset(OffsetSlot::TaskCred)?;
    let uid_off = crate::fast_offset(OffsetSlot::CredUid)?;
    let cap_eff_off = crate::fast_offset(OffsetSlot::CredCapEff)?;
    // Same derivation the elevation path uses to write the marker: reading it through a weaker rule
    // would report trust from a byte the writer never touched.
    let secbits_off = protocol::cred_securebits_offset(uid_off, cap_eff_off)?;
    // SAFETY: `TaskCred`/`CredUid` offsets were verified offline.
    let cred = unsafe { read_task_u64(cred_off) };
    if !is_valid_kernel_ptr(cred) {
        return None;
    }
    Some(unsafe { read_u32_at(cred, secbits_off) })
}

/// Reads the current task's SELinux `sid`.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn current_sid(kernel_base: u64) -> Option<u32> {
    let cred_off = crate::fast_offset(OffsetSlot::TaskCred)?;
    let cred_sec_off = crate::fast_offset(OffsetSlot::CredSecurity)?;
    let blob_sizes_va = crate::fast_sym_va(SymSlot::SelinuxBlobSizes, kernel_base)?;
    // SAFETY: `blob_sizes_va` points to `selinux_blob_sizes.lbs_cred`.
    let lbs_cred = unsafe { read_u32_at(blob_sizes_va, 0) } as i32;
    if !(0..=0x1000).contains(&lbs_cred) {
        return None;
    }
    // SAFETY: Read current `cred` and `cred->security`.
    let cred = unsafe { read_task_u64(cred_off) };
    if !is_valid_kernel_ptr(cred) {
        return None;
    }
    let sec = unsafe { read_u64_at(cred, cred_sec_off) };
    if !is_valid_kernel_ptr(sec) {
        return None;
    }
    Some(unsafe { read_u32_at(sec, (lbs_cred as usize) + 4) })
}

/// Auxiliary hook return struct (maps to AArch64 `x0 = handled`, `x1 = value`).
#[repr(C)]
pub struct HookOutcome {
    /// Whether the hook takes over the return value (`1` = return `value`; `0` = restore and fall back to stock).
    pub handled: u64,
    /// Return value or negative errno written to `x0` when `handled == 1`.
    pub value: i64,
}

/// Compares a kernel C string against a fixed target path (exact match including trailing `\0`).
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn cstr_eq(ptr: u64, target: &[u8]) -> bool {
    // Tolerate callers passing a NUL-terminated slice: trailing NUL is checked once below.
    // Otherwise `p[target.len()] == 0` would require two consecutive NULs, which is almost always
    // false in kernel memory (the original cause of F6 backing-path match failure).
    let target = match target.split_last() {
        Some((0, rest)) => rest,
        _ => target,
    };
    if !is_valid_kernel_ptr(ptr) {
        return false;
    }
    let p = ptr as *const u8;
    for (i, &want) in target.iter().enumerate() {
        // SAFETY: `ptr` passed upper-half validation; inspect byte-by-byte until mismatch or `\0`.
        let b = unsafe { core::ptr::read_volatile(p.add(i)) };
        if b != want {
            return false;
        }
    }
    // SAFETY: Check that the byte immediately following the prefix is a NUL terminator.
    unsafe { core::ptr::read_volatile(p.add(target.len())) == 0 }
}

/// Prefix match (without trailing NUL check): used for whole-subtree visibility checks.
///
/// # Safety
///
/// `ptr` must pass `is_valid_kernel_ptr`; `prefix` is a fixed byte slice.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn cstr_starts_with(ptr: u64, prefix: &[u8]) -> bool {
    if !is_valid_kernel_ptr(ptr) {
        return false;
    }
    let p = ptr as *const u8;
    for (i, &want) in prefix.iter().enumerate() {
        // SAFETY: Byte-by-byte volatile read, returning immediately on mismatch.
        let b = unsafe { core::ptr::read_volatile(p.add(i)) };
        if b != want {
            return false;
        }
    }
    true
}

/// Root management tree prefix: visible only to root or authorized sessions.
///
/// Letting unprivileged apps enumerate or stat this tree exposes the root management layer;
/// unauthorized callers must see `-ENOENT`.
#[cfg(target_arch = "aarch64")]
const ROOT_TREE_PREFIX: &[u8] = b"/data/adb";

/// Calls kernel `file_path(filp, buf, buflen)` and returns the resolved NUL-free slice.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn file_path_into(
    kernel_base: u64,
    saved_x18: u64,
    filp: u64,
    buf: &mut [u8],
) -> Option<&[u8]> {
    let file_path_va = crate::fast_sym_va(SymSlot::FilePath, kernel_base)?;
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let start = buf.as_mut_ptr() as u64;
    let ret =
        unsafe { call_kernel(file_path_va, saved_x18, filp, start, buf.len() as u64, 0) } as u64;
    if ret < start || ret >= start + buf.len() as u64 {
        return None;
    }
    let tail = buf.get((ret - start) as usize..)?;
    let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    tail.get(..len)
}

/// Resolves a relative path against a live `dirfd` (`>= 0`) for unprivileged userspace tasks.
///
/// Always pairs `fget_raw` with `fput` on every exit path.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn resolve_dirfd_path(
    dfd: i32,
    rel_ptr: u64,
    saved_x18: u64,
    out: &mut [u8; crate::pathrules::MAX_NORM_PATH],
) -> Option<crate::pathrules::Normalized> {
    if dfd < 0 || current_uid().is_none_or(|u| u == 0) || current_mm().is_none_or(|m| m == 0) {
        return None;
    }
    let kb = stub_kernel_base_from(crate::fast_stub_rva())?;
    let fget_raw = crate::fast_sym_va(SymSlot::FgetRaw, kb)?;
    let fput = crate::fast_sym_va(SymSlot::Fput, kb)?;
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let filp = unsafe { call_kernel(fget_raw, saved_x18, dfd as u32 as u64, 0, 0, 0) } as u64;
    if !is_valid_kernel_ptr(filp) {
        return None;
    }
    let mut dir_buf = [0u8; 256];
    let mut joined = [0u8; crate::pathrules::MAX_NORM_PATH];
    let ok = unsafe { file_path_into(kb, saved_x18, filp, &mut dir_buf) }.is_some_and(|dir| {
        let mut pos = dir.len();
        if pos + 2 >= joined.len() {
            return false;
        }
        if let Some(dst) = joined.get_mut(..pos) {
            dst.copy_from_slice(dir);
        }
        if pos > 0 && dir.last() != Some(&b'/') {
            if let Some(s) = joined.get_mut(pos) {
                *s = b'/';
                pos += 1;
            }
        }
        let mut k = 0usize;
        while let Some(d) = joined.get_mut(pos) {
            if pos + 1 >= crate::pathrules::MAX_NORM_PATH {
                break;
            }
            let b = unsafe { core::ptr::read_volatile((rel_ptr as *const u8).add(k)) };
            *d = b;
            if b == 0 {
                return true;
            }
            pos += 1;
            k += 1;
        }
        false
    });
    let _ = unsafe { call_kernel(fput, saved_x18, filp, 0, 0, 0) };
    ok.then(|| unsafe { crate::pathrules::normalize_path_into(joined.as_ptr() as u64, out) })
}

/// Normalizes `name_ptr`, resolving against `dfd` first when relative and `dfd >= 0`.
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn normalize_filename_into(
    dfd: u64,
    name_ptr: u64,
    saved_x18: u64,
    out: &mut [u8; crate::pathrules::MAX_NORM_PATH],
) -> crate::pathrules::Normalized {
    let first = unsafe { core::ptr::read_volatile(name_ptr as *const u8) };
    if first != b'/' && (dfd as i32) >= 0 {
        if let Some(n) = unsafe { resolve_dirfd_path(dfd as i32, name_ptr, saved_x18, out) } {
            return n;
        }
    }
    unsafe { crate::pathrules::normalize_path_into(name_ptr, out) }
}

/// Shared admission check for emulated-UID `/data/adb` lookups/opens.
///
/// Kept out of [`check_su_access`] and [`apply_su_access`] so the normal hook stack frames never
/// allocate `MAX_NORM_PATH` or [`ViewPath`].
#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn apply_emulated_tree_access(
    dfd: u64,
    filename: u64,
    kernel_base: u64,
    saved_x18: u64,
    orig_va: u64,
    a0: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    is_open: bool,
) -> HookOutcome {
    if !is_valid_kernel_ptr(filename) {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    }
    let name_ptr = unsafe { read_u64_at(filename, 0) };
    if !is_valid_kernel_ptr(name_ptr) {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    }
    let mut norm = [0u8; crate::pathrules::MAX_NORM_PATH];
    let normalized = unsafe { normalize_filename_into(dfd, name_ptr, saved_x18, &mut norm) };
    let norm_text = normalized.text(&norm);
    if normalized.truncated {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    }
    let Some(tail) = crate::pathrules::tree_tail_offset(ROOT_TREE_PREFIX, norm_text) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let mut path = ViewPath::empty();
    let Some(len) =
        crate::pathrules::build_view_path_from_tail(SVE_VIEW_ROOT, norm_text, tail, &mut path.buf)
    else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    path.len = len;
    unsafe {
        redirect_file_call(
            kernel_base,
            saved_x18,
            path.as_slice(),
            orig_va,
            a0,
            a2,
            a3,
            a4,
            is_open,
            true,
        )
    }
}
// Standard su paths (`/product/bin/su`, `/system/bin/su`, `/system/xbin/su`, etc.) are matched on
// normalized paths in `crate::pathrules` via inline comparisons so `.rodata` never receives
// relocatable fat pointers.
/// Physical backing path for `su` when redirected for authorized callers.
///
/// **Must be reachable by the caller.** Paths under `/data/adb` do not work: SELinux denies
/// `shell` and app domains search access to `adb_data_file` even with 0711 DAC permissions
/// (uid 2000 still gets `Permission denied` on `stat`/`execve`). `/data/local/tmp` is labeled
/// `shell_data_file` and is reachable by callers.
#[cfg(target_arch = "aarch64")]
const BACKING_SU_CSTR: &[u8] = b"/data/local/tmp/.pr_su\0";

/// Physical backing for the emulation entry: the emulation entry served in place of a denial.
///
/// Kept strictly apart from the real backing so the two can never be confused: an unauthorized subject
/// gets the emulation entry, an authorized one gets the real entry, and neither backing is reachable by name.
#[cfg(target_arch = "aarch64")]
const SVE_SU_CSTR: &[u8] = b"/data/local/tmp/.pr_sve\0";

/// Root of the fake management tree served to emulation subjects in place of /data/adb.
///
/// An emulation subject that browses the management tree sees this directory: nothing in it is real,
/// no key material lives there, and writable opens stay refused by the same guard that protects the su
/// alias. It exists so that "no root" and "root whose tree is empty" stop being distinguishable.
#[cfg(target_arch = "aarch64")]
const SVE_VIEW_ROOT: &[u8] = b"/data/local/tmp/.pr_sve_view";

/// Capacity of the rewritten emulation path: root + the caller suffix + NUL.
#[cfg(target_arch = "aarch64")]
const MAX_VIEW_PATH: usize = 200;

/// Stack-resident rewritten path (kernel context allocates nothing).
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct ViewPath {
    buf: [u8; MAX_VIEW_PATH],
    len: usize,
}

#[cfg(target_arch = "aarch64")]
impl ViewPath {
    /// Unbuilt path; as_slice is then empty and callers must not redirect with it.
    const fn empty() -> Self {
        Self {
            buf: [0u8; MAX_VIEW_PATH],
            len: 0,
        }
    }

    /// The rewritten path, NUL included.
    fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

/// Common admission result before intercepting the su path.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
enum SuAccess {
    PassThrough,
    Deny,
    /// Refuse with `-EACCES` (e.g. write open of keystore SQLite files by a `trusted_avc` root task).
    DenyAccess,
    Redirect(u64),
    /// Serve the emulation entry: the caller is unauthorized, so it sees a working su entry
    /// instead of a denial, while every privileged path stays closed to it.
    Emulate(u64),
    /// Serve the caller path from the view tree: the subject is recorded as a view subject,
    /// so the management tree answers with plausible content instead of a denial.
    EmulateTree(u64),
}
/// Unified `struct filename *` inspection and caller UID authorization check (shared by lookup/open).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn check_su_access(dfd: u64, filename_ptr: u64, writable: bool, saved_x18: u64) -> SuAccess {
    if !is_valid_kernel_ptr(filename_ptr) {
        return SuAccess::PassThrough;
    }
    // SAFETY: First 8 bytes of `struct filename` are `const char *name`.
    let name_ptr = unsafe { read_u64_at(filename_ptr, 0) };
    if !is_valid_kernel_ptr(name_ptr) {
        return SuAccess::PassThrough;
    }
    let mut norm = [0u8; crate::pathrules::MAX_NORM_PATH];
    let normalized = unsafe { normalize_filename_into(dfd, name_ptr, saved_x18, &mut norm) };
    let norm_text = normalized.text(&norm);
    let stripped = crate::pathrules::strip_proc_root(norm_text);
    let tmp_kind = if normalized.truncated {
        0
    } else {
        crate::pathrules::classify_tmp_path(stripped)
    };
    let is_target = !normalized.truncated && crate::pathrules::is_su_target_path(stripped);
    let is_real_backing = tmp_kind == 1;
    let is_sve_backing = tmp_kind == 2;
    let is_backing = is_real_backing || is_sve_backing;
    let tree_tail = crate::pathrules::tree_tail_offset(ROOT_TREE_PREFIX, norm_text);

    // Non-target / non-backing / non-tree fast path: check only hidden/decoy/initrc, keystore, kgsl, /proc/<pid>.
    if !is_target && !is_backing && tree_tail.is_none() {
        let is_hidden_tmp = tmp_kind == 4
            || (!normalized.truncated && crate::pathrules::is_hidden_initrc_artifact(stripped));
        let is_decoy_dir = tmp_kind == 3;
        let is_keystore = writable
            && !normalized.truncated
            && (crate::pathrules::is_protected_keystore_db_path(stripped)
                || crate::pathrules::is_protected_keystore_relative_path(norm_text));
        let is_kgsl_sysfs =
            !normalized.truncated && crate::pathrules::is_kgsl_sysfs_telemetry_path(stripped);
        let proc_pid = if !normalized.truncated && !is_kgsl_sysfs && !is_hidden_tmp && !is_decoy_dir
        {
            crate::pathrules::parse_proc_pid_path(stripped)
        } else {
            None
        };
        if !is_hidden_tmp && !is_decoy_dir && !is_keystore && !is_kgsl_sysfs && proc_pid.is_none() {
            return SuAccess::PassThrough;
        }
        let Some(uid) = current_uid() else {
            return SuAccess::PassThrough;
        };
        if is_keystore && uid == 0 {
            let trusted_avc = current_securebits().is_some_and(protocol::securebits_trusted_avc);
            let trusted_kernel_sid = if trusted_avc {
                false
            } else if let Some((state, kernel_base)) = unsafe { crate::locate_live_state() } {
                let ksid = state.kernel_sid();
                ksid != 0
                    && current_mm().is_some_and(|mm| mm != 0)
                    && unsafe { current_sid(kernel_base) } == Some(ksid)
            } else {
                false
            };
            if trusted_avc || trusted_kernel_sid {
                return SuAccess::DenyAccess;
            }
        }
        if is_hidden_tmp && uid != 0 {
            return SuAccess::Deny;
        }
        if (is_decoy_dir || is_kgsl_sysfs || proc_pid.is_some()) && uid != 0 {
            let live = unsafe { crate::locate_live_state() };
            if is_decoy_dir {
                match live {
                    Some((state, kernel_base))
                        if unsafe { state_table_contains(state, kernel_base, 2, uid) } => {}
                    _ => return SuAccess::Deny,
                }
            }
            if let Some((state, kernel_base)) = live {
                if unsafe { is_sve_subject(state, kernel_base, uid) } {
                    if let Some(ext) = unsafe { crate::locate_sve_ext(kernel_base) } {
                        if is_kgsl_sysfs && ext.has_feat(protocol::SVE_FEAT_KGSL) {
                            return SuAccess::DenyAccess;
                        }
                        if let Some(pid) = proc_pid {
                            if ext.has_feat(protocol::SVE_FEAT_PID_CLOCK)
                                && ext.is_hidden_pid(pid)
                                && current_tgid() != Some(pid)
                            {
                                return SuAccess::Deny;
                            }
                        }
                    }
                }
            }
        }
        return SuAccess::PassThrough;
    }

    if !is_target && !is_backing && tree_tail.is_some() {
        let Some(uid) = current_uid() else {
            return SuAccess::DenyAccess;
        };
        // Root (including init) always sees `/data/adb`, even before State is initialized.
        if uid == 0 {
            return SuAccess::PassThrough;
        }
        let Some((state, kernel_base)) = (unsafe { crate::locate_live_state() }) else {
            return SuAccess::DenyAccess;
        };
        if state.is_uid_allowed(uid)
            && state.tree_applied()
            && !unsafe { state_table_contains(state, kernel_base, 3, uid) }
            && !state.tree_unavailable()
        {
            return SuAccess::PassThrough;
        }
        if !unsafe { state_table_contains(state, kernel_base, 2, uid) } {
            // Preserve stock `0700 root:root` semantics for `/data/adb`: exact stat/access on
            // the directory itself passes through to stock VFS (returning EACCES/0 consistently
            // for both abs and dirfd), while any child lookup returns EACCES matching stock.
            if tree_tail == Some(norm_text.len()) && uid >= 10000 {
                return SuAccess::PassThrough;
            }
            return SuAccess::DenyAccess;
        }
        return SuAccess::EmulateTree(kernel_base);
    }
    // Diagnostic instrumentation (see boottrigger::su_diag): tags every branch so a single boot
    // pins down where the first su is rejected.
    let (state, kernel_base) = match unsafe { crate::locate_live_state() } {
        Some(v) => {
            unsafe { crate::boottrigger::su_diag(saved_x18, 1, 0) };
            v
        }
        None => match unsafe { crate::boottrigger::ensure_state() } {
            Some(v) => {
                unsafe {
                    crate::boottrigger::su_diag(
                        saved_x18,
                        6,
                        v.0 as *const protocol::State as u64 as i64,
                    )
                };
                v
            }
            None => {
                unsafe { crate::boottrigger::su_diag(saved_x18, 2, 0) };
                return SuAccess::Deny;
            }
        },
    };
    let Some(uid) = current_uid() else {
        unsafe { crate::boottrigger::su_diag(saved_x18, 3, 0) };
        return SuAccess::Deny;
    };
    // The backing path itself must also be invisible to unprivileged callers.
    if is_backing && uid != 0 {
        unsafe { crate::boottrigger::su_diag(saved_x18, 4, uid as i64) };
        return SuAccess::Deny;
    }
    // The emulation entry is served **as itself**.
    if is_sve_backing {
        return SuAccess::PassThrough;
    }
    if uid != 0 && !state.is_uid_allowed(uid) && !state.allow_applied() {
        // The boot trigger may have written a different State instance, or simply not run yet.
        // Repopulate the very table this decision is reading so the first su after a reboot works.
        let ctl = unsafe { crate::locate_replay_ctl(kernel_base) };
        let entered = ctl.is_none_or(protocol::BootReplayCtl::try_enter_immediate);
        if entered {
            let applied = unsafe { crate::boottrigger::replay_into(state, saved_x18) };
            if let Some(ctl) = ctl {
                ctl.leave();
            }
            unsafe { crate::boottrigger::su_diag(saved_x18, 7, applied as i64) };
        }
    }
    if uid == 0 || state.is_uid_allowed(uid) {
        unsafe { crate::boottrigger::su_diag(saved_x18, 5, uid as i64) };
        SuAccess::Redirect(kernel_base)
    } else if unsafe { state_table_contains(state, kernel_base, 2, uid) } {
        // Subject explicitly served a controlled view: it gets a working entry that grants nothing.
        unsafe { crate::boottrigger::note_su_emulation(saved_x18, uid) };
        SuAccess::Emulate(kernel_base)
    } else {
        unsafe {
            crate::boottrigger::note_su_deny(
                saved_x18,
                uid,
                crate::boottrigger::allowlist_is_empty(state),
            )
        };
        SuAccess::Deny
    }
}

/// Recovers the runtime kernel base from the payload's own placement:
/// `kernel_base = &__stub_slot - cfg.stub_rva()`.
///
/// Unlike [`crate::locate_live_state`] this needs **no** initialized handshake `State`, which is
/// exactly what the early-boot `init.rc` redirect requires: init parses its boot script long before
/// any userspace handshake can run. Returns `None` when `stub_rva` is unconfigured.
#[cfg(target_arch = "aarch64")]
pub(crate) fn stub_kernel_base(cfg: &PatchConfig) -> Option<u64> {
    stub_kernel_base_from(cfg.stub_rva())
}

/// Same recovery for a caller that already read `stub_rva` without a full config snapshot.
#[cfg(target_arch = "aarch64")]
pub(crate) fn stub_kernel_base_from(stub_rva: u64) -> Option<u64> {
    if stub_rva == 0 {
        return None;
    }
    let stub_va: u64;
    // SAFETY: `adr` computes `__stub_slot` relative to PC without touching memory.
    unsafe {
        core::arch::asm!(
            "adr {0}, __stub_slot",
            out(reg) stub_va,
            options(nomem, nostack, preserves_flags)
        );
    }
    stub_va.checked_sub(stub_rva)
}

/// Uses `init_cred` / temporary trusted root cred to traverse restricted directories (when
/// `use_creds` is true), calls the stock entry with the substituted `struct filename *`, then
/// symmetrically reverts credentials and releases the `getname_kernel` allocation.
///
/// Non-generic so all callers share one compiled copy (saves >1 KiB of `.text`).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn redirect_file_call(
    kernel_base: u64,
    saved_x18: u64,
    backing_cstr: &[u8],
    orig_va: u64,
    a0: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    is_open: bool,
    use_creds: bool,
) -> HookOutcome {
    let Some(getname_kernel) = crate::fast_sym_va(SymSlot::GetnameKernel, kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(putname) = crate::fast_sym_va(SymSlot::Putname, kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
        fn call_kernel5(
            target: u64,
            saved_x18: u64,
            a0: u64,
            a1: u64,
            a2: u64,
            a3: u64,
            a4: u64,
        ) -> i64;
    }
    let kpath = backing_cstr.as_ptr() as u64;
    // SAFETY: `getname_kernel` and `backing_cstr` are valid in kernel space and NUL-terminated.
    let new_fname = unsafe { call_kernel(getname_kernel, saved_x18, kpath, 0, 0, 0) } as u64;
    if !is_valid_kernel_ptr(new_fname) {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    }
    if !use_creds {
        let ret = if is_open {
            unsafe { call_kernel(orig_va, saved_x18, a0, new_fname, a2, 0) }
        } else {
            unsafe { call_kernel5(orig_va, saved_x18, a0, new_fname, a2, a3, a4) }
        };
        let _ = unsafe { call_kernel(putname, saved_x18, new_fname, 0, 0, 0) };
        return HookOutcome {
            handled: 1,
            value: ret,
        };
    }
    let Some(init_cred) = crate::fast_sym_va(SymSlot::InitCred, kernel_base) else {
        let _ = unsafe { call_kernel(putname, saved_x18, new_fname, 0, 0, 0) };
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(override_creds) = crate::fast_sym_va(SymSlot::OverrideCreds, kernel_base) else {
        let _ = unsafe { call_kernel(putname, saved_x18, new_fname, 0, 0, 0) };
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(revert_creds) = crate::fast_sym_va(SymSlot::RevertCreds, kernel_base) else {
        let _ = unsafe { call_kernel(putname, saved_x18, new_fname, 0, 0, 0) };
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    // Travel under a temporary trusted root cred, not `init_cred`: the kernel domain is denied the
    // backing paths, and until an elevation records a kernel SID our `avc_denied` hook cannot allow
    // that denial, so the redirect would fail with -EACCES on the first su of a boot. `init_cred`
    // stays the fallback when the helper cred cannot be built.
    let put_cred = crate::fast_cred_rva(1);
    let trusted = if put_cred != 0 {
        unsafe { crate::boottrigger::prepare_trusted_cred(kernel_base, saved_x18) }
    } else {
        0
    };
    let travel_cred = if trusted != 0 { trusted } else { init_cred };
    // SAFETY: Temporarily `override_creds` for traversal, then symmetrically `revert_creds`.
    let old_cred = unsafe { call_kernel(override_creds, saved_x18, travel_cred, 0, 0, 0) } as u64;
    let ret = if is_open {
        let file_ret = unsafe { call_kernel(orig_va, saved_x18, a0, new_fname, a2, 0) };
        unsafe { restore_opened_file_cred(kernel_base, file_ret as u64, travel_cred, old_cred) };
        file_ret
    } else {
        unsafe { call_kernel5(orig_va, saved_x18, a0, new_fname, a2, a3, a4) }
    };
    if old_cred != 0 {
        let _ = unsafe { call_kernel(revert_creds, saved_x18, old_cred, 0, 0, 0) };
    }
    let _ = unsafe { call_kernel(putname, saved_x18, new_fname, 0, 0, 0) };
    // Drop our own reference to the temporary cred last: `revert_creds` already released the one
    // `override_creds` took, and a returned file holds its own if the callback re-pointed it.
    if trusted != 0 {
        let _ = unsafe { call_kernel(kernel_base + put_cred, saved_x18, trusted, 0, 0, 0) };
    }
    HookOutcome {
        handled: 1,
        value: ret,
    }
}

/// Reassigns a `struct file *` temporarily opened under `init_cred` back to the caller's
/// `old_cred` and SELinux SID so authorized non-kernel-domain processes do not trigger
/// `avc: denied { use } tclass=fd`.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn restore_opened_file_cred(
    kernel_base: u64,
    file: u64,
    init_cred: u64,
    old_cred: u64,
) {
    use core::sync::atomic::AtomicI64;
    const FILE_CRED_FALLBACK_OFF: usize = 0x80;
    const FILE_SECURITY_FALLBACK_OFF: usize = 0xd0;

    if !is_valid_kernel_ptr(file) || !is_valid_kernel_ptr(old_cred) || old_cred == init_cred {
        return;
    }
    let file_cred_off = crate::fast_offset(OffsetSlot::FileCred).unwrap_or(FILE_CRED_FALLBACK_OFF);
    let cred_matches = unsafe { read_u64_at(file, file_cred_off) } == init_cred;
    let file_sec_off = crate::fast_offset(OffsetSlot::FileSecurity);
    if let (Some(cred_sec_off), Some(blob_sizes_va)) = (
        crate::fast_offset(OffsetSlot::CredSecurity),
        crate::fast_sym_va(SymSlot::SelinuxBlobSizes, kernel_base),
    ) {
        // SAFETY: First 8 bytes of `selinux_blob_sizes` are `(lbs_cred, lbs_file)`.
        let lbs_cred = unsafe { read_u32_at(blob_sizes_va, 0) } as i32;
        let lbs_file = unsafe { read_u32_at(blob_sizes_va, 4) } as i32;
        if (0..=0x1000).contains(&lbs_cred) && (0..=0x1000).contains(&lbs_file) {
            let file_sec = if let Some(off) = file_sec_off {
                unsafe { read_u64_at(file, off) }
            } else if cred_matches {
                let cand = unsafe { read_u64_at(file, FILE_SECURITY_FALLBACK_OFF) };
                let init_sec = unsafe { read_u64_at(init_cred, cred_sec_off) };
                if is_valid_kernel_ptr(cand) && is_valid_kernel_ptr(init_sec) {
                    let init_sid = unsafe { read_u32_at(init_sec, (lbs_cred as usize) + 4) };
                    let cand_sid = unsafe { read_u32_at(cand, lbs_file as usize) };
                    if init_sid != 0 && cand_sid == init_sid {
                        cand
                    } else {
                        0
                    }
                } else {
                    0
                }
            } else {
                0
            };
            let old_sec = unsafe { read_u64_at(old_cred, cred_sec_off) };
            if is_valid_kernel_ptr(old_sec) && is_valid_kernel_ptr(file_sec) {
                let caller_sid = unsafe { read_u32_at(old_sec, (lbs_cred as usize) + 4) };
                if caller_sid != 0 {
                    unsafe {
                        write_u32_at(file_sec, lbs_file as usize, caller_sid);
                        write_u32_at(file_sec, (lbs_file as usize) + 4, caller_sid);
                    }
                }
            }
        }
    }
    // `alloc_empty_file` stores `f_cred` at `+0x80` and `cred+0` holds `usage`.
    // Linux 6.6 uses 64-bit `atomic_long_t`; Linux 5.10/5.15/6.1 use 32-bit `atomic_t`
    // (distinguished by `CredUid` offset: 8 vs 4).
    if cred_matches {
        match crate::fast_offset(OffsetSlot::CredUid) {
            Some(4) => {
                let old_u32 = unsafe { &*(old_cred as *const core::sync::atomic::AtomicI32) };
                let init_u32 = unsafe { &*(init_cred as *const core::sync::atomic::AtomicI32) };
                old_u32.fetch_add(1, Ordering::Release);
                unsafe { write_u64_at(file, file_cred_off, old_cred) };
                protocol::drop_shared_refcount_i32(init_u32);
            }
            Some(off) if off >= 8 => {
                let old_usage = unsafe { &*(old_cred as *const AtomicI64) };
                let init_usage = unsafe { &*(init_cred as *const AtomicI64) };
                old_usage.fetch_add(1, Ordering::Release);
                unsafe { write_u64_at(file, file_cred_off, old_cred) };
                protocol::drop_shared_refcount(init_usage);
            }
            _ => {}
        }
    }
}

/// Shared three-condition AVC bypass predicate used by both `rust_avc_denied` and
/// `rust_slow_avc_audit` so the allow and audit-suppression decisions can never drift apart.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn is_avc_bypassed(state: &protocol::State, kernel_base: u64, ssid: u32, tsid: u32) -> bool {
    // Condition 1: current `cred->securebits` carries the trusted AVC marker (`MOD_PROC_TRUSTED_AVC` /
    // `PHASE_SU` / `ExecTransientSu`). Lives on `cred`, inherited across fork/execve, and cleared on
    // `commit_creds` or task exit.
    let trusted_cred = current_securebits().is_some_and(protocol::securebits_trusted_avc);
    // Condition 2: userspace task explicitly switched to the kernel SID (`MOD_PROC_KERNEL_SID`).
    let trusted_kernel_sid = if trusted_cred {
        false
    } else {
        let ksid = state.kernel_sid();
        ksid != 0
            && current_mm().is_some_and(|mm| mm != 0)
            && unsafe { current_sid(kernel_base) } == Some(ksid)
    };
    // Condition 3: stateless cross-domain allowlist entry (`(ssid, tsid)` in `state.avc_allow_rules`).
    let allowed_pair = !trusted_cred && !trusted_kernel_sid && state.is_avc_allowed(ssid, tsid);
    trusted_cred || trusted_kernel_sid || allowed_pair
}

/// Stateless `avc_denied + 0x24` allow hook (leaves `policydb` completely untouched).
///
/// Allow conditions (when `AVC_STRICT` is not set):
/// 1. Current `cred->securebits` carries `TRUSTED_AVC_SECUREBIT`; or
/// 2. Userspace process (`current->mm != 0`) whose current SID matches the recorded kernel SID; or
/// 3. `(ssid, tsid)` matches an entry in `state.avc_allow_rules`.
///    Also sets `*avd |= requested` on allow to suppress slow-path audit logging in `avc_has_perm`.
///
/// # Safety
///
/// Called only by `__stub_avc_denied` at EL1 with IRQs masked; `avd` must be null or a valid
/// writable `struct av_decision *`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_avc_denied(
    ssid: u32,
    tsid: u32,
    _tclass: u16,
    requested: u32,
    flags: u32,
    avd: *mut u32,
) -> i32 {
    const EACCES: i32 = -13;
    const AVC_STRICT: u32 = 1;
    if (flags & AVC_STRICT) != 0 {
        return EACCES;
    }
    let Some((state, kernel_base)) = (unsafe { crate::locate_live_state() }) else {
        return EACCES;
    };
    if unsafe { is_avc_bypassed(state, kernel_base, ssid, tsid) } {
        if !avd.is_null() {
            // SAFETY: `avd` is the caller's local `struct av_decision`; `+0` is the `allowed` field.
            unsafe {
                let allowed = core::ptr::read_volatile(avd);
                core::ptr::write_volatile(avd, allowed | requested);
            }
        }
        0
    } else {
        EACCES
    }
}

/// Audit suppression hook at `slow_avc_audit`. Returns non-zero to suppress this audit record.
///
/// Adapts argument layout across Linux <= 6.3 (`arg0 = &selinux_state, arg1 = ssid, arg2 = tsid`)
/// and Linux >= 6.4 (`arg0 = ssid, arg1 = tsid`). Shares [`is_avc_bypassed`] with `rust_avc_denied`.
///
/// # Safety
///
/// Called only by `__stub_slow_avc_audit` at EL1 with IRQs masked.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_slow_avc_audit(
    a0: u64,
    a1: u64,
    a2: u64,
    _a3: u64,
    _a4: u64,
    saved_x18: u64,
) -> u64 {
    let _ = saved_x18;
    let Some((state, kernel_base)) = (unsafe { crate::locate_live_state() }) else {
        return 0;
    };
    let use_state_arg = shared_abi::PatchFlags(crate::fast_flags())
        .contains(shared_abi::PatchFlags::SELINUX_STATE_ARG);
    let (ssid, tsid) = if use_state_arg {
        (a1 as u32, a2 as u32)
    } else {
        (a0 as u32, a1 as u32)
    };
    if unsafe { is_avc_bypassed(state, kernel_base, ssid, tsid) } {
        1
    } else {
        0
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn apply_su_access(
    filename: u64,
    writable: bool,
    saved_x18: u64,
    orig_va: u64,
    a0: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    is_open: bool,
) -> HookOutcome {
    let decision = unsafe { check_su_access(a0, filename, writable, saved_x18) };
    let (kernel_base, backing) = match decision {
        SuAccess::PassThrough => {
            return HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        SuAccess::Deny => {
            return HookOutcome {
                handled: 1,
                value: -2,
            }
        }
        SuAccess::DenyAccess => {
            return HookOutcome {
                handled: 1,
                value: -13,
            }
        }
        SuAccess::Redirect(base) => (base, BACKING_SU_CSTR),
        SuAccess::Emulate(base) => (base, SVE_SU_CSTR),
        SuAccess::EmulateTree(base) => {
            return unsafe {
                apply_emulated_tree_access(
                    a0, filename, base, saved_x18, orig_va, a0, a2, a3, a4, is_open,
                )
            };
        }
    };
    if is_open && writable {
        return HookOutcome {
            handled: 1,
            value: -13,
        };
    }
    unsafe {
        redirect_file_call(
            kernel_base,
            saved_x18,
            backing,
            orig_va,
            a0,
            a2,
            a3,
            a4,
            is_open,
            true,
        )
    }
}

/// Fast pass-through for our own kernel-side replay file opens running under a trusted root cred.
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn is_root_internal_replay_open(filename: u64) -> bool {
    if !is_valid_kernel_ptr(filename) {
        return false;
    }
    let name_ptr = unsafe { read_u64_at(filename, 0) };
    if !is_valid_kernel_ptr(name_ptr) {
        return false;
    }
    unsafe { crate::boottrigger::is_internal_replay_path(name_ptr) && current_uid() == Some(0) }
}

/// `filename_lookup` hook: hides (`-ENOENT`) or redirects `/product/bin/su` and related paths by UID.
///
/// # Safety
///
/// Called only by `__stub_filename_lookup` at EL1; `saved_x18` must be the stock SCS pointer
/// and `orig_va` must point to `__orig_filename_lookup`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_filename_lookup(
    dfd: u64,
    filename: u64,
    flags: u64,
    path: u64,
    root: u64,
    saved_x18: u64,
    orig_va: u64,
) -> HookOutcome {
    if unsafe { is_root_internal_replay_open(filename) } {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }
    if let Some(outcome) = unsafe {
        crate::initrc::intercept_lookup(dfd, filename, flags, path, root, saved_x18, orig_va)
    } {
        return outcome;
    }
    unsafe {
        apply_su_access(
            filename, false, saved_x18, orig_va, dfd, flags, path, root, false,
        )
    }
}

/// `do_filp_open` hook: symmetrically controls open/exec visibility of `/product/bin/su` alongside `filename_lookup`.
///
/// # Safety
///
/// Called only by `__stub_do_filp_open` at EL1; `saved_x18` must be the stock SCS pointer
/// and `orig_va` must point to `__orig_do_filp_open`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_do_filp_open(
    dfd: u64,
    pathname: u64,
    op: u64,
    saved_x18: u64,
    orig_va: u64,
) -> HookOutcome {
    if unsafe { is_root_internal_replay_open(pathname) } {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }
    unsafe { crate::boottrigger::maybe_trigger(pathname, saved_x18) };
    if let Some(outcome) =
        unsafe { crate::initrc::intercept_filp_open(dfd, pathname, op, saved_x18, orig_va) }
    {
        return outcome;
    }
    const WRITABLE_OPEN_MASK: u32 = 0x3 | 0x40 | 0x200 | 0x400 | 0x400000;
    let writable =
        is_valid_kernel_ptr(op) && (unsafe { read_u32_at(op, 0) } & WRITABLE_OPEN_MASK) != 0;
    unsafe { apply_su_access(pathname, writable, saved_x18, orig_va, dfd, op, 0, 0, true) }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn live_sve_ctx(
    req_feat: u32,
) -> Option<(
    &'static protocol::State,
    &'static protocol::SveRuntimeExt,
    u64,
)> {
    let (state, kernel_base) = unsafe { crate::locate_live_state() }?;
    let ext = unsafe { crate::locate_sve_ext(kernel_base) }?;
    if req_feat != 0 && !ext.has_feat(req_feat) {
        return None;
    }
    let uid = current_uid()?;
    if !unsafe { is_sve_subject(state, kernel_base, uid) } {
        return None;
    }
    Some((state, ext, kernel_base))
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn is_sve_subject(state: &protocol::State, kernel_base: u64, uid: u32) -> bool {
    uid >= 10000
        && !state.is_uid_allowed(uid)
        && (unsafe { state_table_contains(state, kernel_base, 3, uid) }
            || unsafe { state_table_contains(state, kernel_base, 2, uid) })
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn copy_user_bytes(kernel_base: u64, saved_x18: u64, user_ptr: u64, dst: &mut [u8]) -> bool {
    if user_ptr == 0 || (user_ptr & (1u64 << 55)) != 0 {
        return false;
    }
    let Some(copy_fn) = crate::fast_sym_va(SymSlot::ArchCopyFromUser, kernel_base) else {
        return false;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let rc = unsafe {
        call_kernel(
            copy_fn,
            saved_x18,
            dst.as_mut_ptr() as u64,
            user_ptr,
            dst.len() as u64,
            0,
        )
    };
    rc == 0
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn copy_u32_user(kernel_base: u64, saved_x18: u64, user_ptr: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    unsafe { copy_user_bytes(kernel_base, saved_x18, user_ptr, &mut b) }
        .then(|| u32::from_le_bytes(b))
}

/// Exact-command KGSL cross-process GPU ownership & perfcounter guard (runtime feature-gated).
///
/// Tracks `CREATE`/`DESTROY` for **all** processes while `SVE_FEAT_KGSL` is enabled so ownership
/// is accurate across SurfaceFlinger and every app. Enforcement applies only to SVE subjects, and
/// untracked IDs (`owner == 0`) pass through to the stock driver to avoid breaking contexts created
/// before SVE was toggled on.
///
/// # Safety
///
/// Called only by `__stub_vfs_ioctl` at EL1 with `filp` (`struct file *`), `cmd`, `arg`,
/// `saved_x18`, and `orig_va` (`__orig_vfs_ioctl`).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_vfs_ioctl(
    filp: u64,
    cmd: u64,
    arg: u64,
    saved_x18: u64,
    orig_va: u64,
) -> HookOutcome {
    let pass = HookOutcome {
        handled: 0,
        value: 0,
    };
    if !is_valid_kernel_ptr(filp) {
        return pass;
    }
    let kind = match cmd as u32 {
        0xC008_0913 => 1u8, // DRAWCTXT_CREATE
        0xC010_0958 => 2u8, // TIMELINE_CREATE
        0x4004_0914 => 3u8, // DRAWCTXT_DESTROY
        0x4004_095D => 4u8, // TIMELINE_DESTROY
        0xC018_0938 | 0x4010_0939 | 0xC018_093A | 0xC010_093B | 0xC018_094B => 5u8,
        0x4020_0933 => 6u8,               // TIMESTAMP_EVENT (context_id @ +8)
        0xC018_095A | 0xC018_095C => 7u8, // TIMELINE_FENCE_GET / QUERY (timeline_id @ +8)
        0x400C_0934 | 0xC00C_0936 => 8u8, // WAITTIMESTAMP_CTXTID / READTIMESTAMP_CTXTID (context_id @ +0)
        _ => return pass,
    };
    let Some((state, kernel_base)) = (unsafe { crate::locate_live_state() }) else {
        return pass;
    };
    let Some(ext) = (unsafe { crate::locate_sve_ext(kernel_base) }) else {
        return pass;
    };
    if !ext.has_feat(protocol::SVE_FEAT_KGSL) {
        return pass;
    }
    let mut path_buf = [0u8; 64];
    let Some(path) = (unsafe { file_path_into(kernel_base, saved_x18, filp, &mut path_buf) })
    else {
        return pass;
    };
    if !path.starts_with(b"/dev/kgsl") {
        return pass;
    }
    let (scratch_rva, scratch_size) = crate::fast_scratch();
    if scratch_size < crate::KGSL_TABLE_OFFSET + protocol::KgslTable::SIZE as u64 {
        return pass;
    }
    let Some(table_ptr) = kernel_base
        .checked_add(scratch_rva)
        .and_then(|v| v.checked_add(crate::KGSL_TABLE_OFFSET))
    else {
        return pass;
    };
    let table = unsafe { &*(table_ptr as *const protocol::KgslTable) };
    let Some(tgid) = current_tgid() else {
        return pass;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    match kind {
        1 | 2 => {
            let ret = unsafe { call_kernel(orig_va, saved_x18, filp, cmd, arg, 0) };
            if ret == 0 && arg != 0 {
                let is_tl = kind == 2;
                let off = if is_tl { 8u64 } else { 4u64 };
                if let Some(id) =
                    unsafe { copy_u32_user(kernel_base, saved_x18, arg.wrapping_add(off)) }
                {
                    table.set_owner(is_tl, id, tgid);
                }
            }
            HookOutcome {
                handled: 1,
                value: ret,
            }
        }
        3 | 4 => {
            let id = unsafe { copy_u32_user(kernel_base, saved_x18, arg) };
            let ret = unsafe { call_kernel(orig_va, saved_x18, filp, cmd, arg, 0) };
            if ret == 0 {
                if let Some(id) = id {
                    table.clear_owner(kind == 4, id, tgid);
                }
            }
            HookOutcome {
                handled: 1,
                value: ret,
            }
        }
        _ => {
            let Some(uid) = current_uid() else {
                return pass;
            };
            if !unsafe { is_sve_subject(state, kernel_base, uid) } {
                return pass;
            }
            if kind == 5 {
                return HookOutcome {
                    handled: 1,
                    value: -13, // -EACCES
                };
            }
            let is_tl = kind == 7;
            let off = if kind == 8 { 0u64 } else { 8u64 };
            let err = if is_tl { -19 } else { -22 };
            let Some(id) =
                (unsafe { copy_u32_user(kernel_base, saved_x18, arg.wrapping_add(off)) })
            else {
                return pass;
            };
            let owner = table.owner_of(is_tl, id);
            if owner != 0 && owner != tgid {
                HookOutcome {
                    handled: 1,
                    value: err,
                }
            } else {
                pass
            }
        }
    }
}

/// Dynamic cross-PID `clock_gettime` consistency guard (runtime feature-gated).
///
/// Returns `-EINVAL` (`-22`) for protected PIDs when `SVE_FEAT_PID_CLOCK` is enabled and the
/// caller is an SVE subject querying another PID, matching `/proc/<pid>` hiding (`-ENOENT`).
///
/// # Safety
///
/// Called only by `__stub_clock_gettime` at EL1.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_clock_gettime(target_pid: u64) -> i64 {
    let pid = target_pid as u32;
    if pid == 0 {
        return 0;
    }
    let Some((_state, ext, _base)) = (unsafe { live_sve_ctx(protocol::SVE_FEAT_PID_CLOCK) }) else {
        return 0;
    };
    if !ext.is_hidden_pid(pid) || current_tgid() == Some(pid) {
        return 0;
    }
    -22 // -EINVAL (matches Linux get_pid_task failure for non-existent PIDs)
}

/// Descriptor-verified OEM Binder extension guard (Oplus/OnePlus/Realme, Nubia/RedMagic, ZUI).
///
/// # Safety
///
/// Called only by `__stub_binder_transaction` at EL1 with a kernel-range `struct binder_transaction_data *`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_binder_transaction(tr: u64, saved_x18: u64) {
    if !is_valid_kernel_ptr(tr) {
        return;
    }
    let Some((_state, _ext, kernel_base)) =
        (unsafe { live_sve_ctx(protocol::SVE_FEAT_OEM_BINDER) })
    else {
        return;
    };
    // `struct binder_transaction_data`: target.handle @ +0, data_size @ +32, data.ptr.buffer @ +48.
    let data_size = unsafe { read_u64_at(tr, 32) };
    if !(24..=8192).contains(&data_size) {
        return;
    }
    let buf_ptr = unsafe { read_u64_at(tr, 48) };
    let mut head = [0u8; 96];
    let copy_len = (data_size as usize).min(head.len());
    let Some(dst) = head.get_mut(..copy_len) else {
        return;
    };
    if !unsafe { copy_user_bytes(kernel_base, saved_x18, buf_ptr, dst) } {
        return;
    };
    if crate::pathrules::parcel_has_oem_vendor_descriptor(dst) {
        // Invalidate target handle so the stock binder driver returns BR_FAILED_REPLY safely.
        unsafe { write_u32_at(tr, 0, 0xFFFF_FFFF) };
    }
}

/// `unlocked_ioctl` callback body.
///
/// Signature: `long (*)(struct file *, unsigned int, unsigned long)` (assembly stub forwards `saved_x18`).
///
/// # Safety
///
/// - `file` must be a valid `struct file *` passed by the kernel
/// - Must not panic (hits infinite `wfe` loop)
#[no_mangle]
pub unsafe extern "C" fn cb_unlocked_ioctl(
    file: *const u8,
    cmd: u32,
    arg: u64,
    saved_x18: u64,
) -> i64 {
    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return -1; // -EPERM
    };
    // SAFETY: `file` is passed by the kernel.
    let Some((state, sess)) = (unsafe { resolve_session_from_file(file) }) else {
        return -25; // -ENOTTY
    };
    let Some(binding) = current_binding(&cfg) else {
        return -1; // -EPERM
    };
    if !sess.binding_matches(&binding) {
        return -1; // -EPERM
    }

    // Dispatch command word.
    // SAFETY: `cfg`/`state`/`sess` are validated; `saved_x18` comes from the entry assembly stub.
    unsafe { dispatch_cmd(&cfg, state, sess, saved_x18, cmd, arg) }
}

/// `release` callback body.
///
/// Signature: `int (*)(struct inode *, struct file *)`
///
/// # Safety
///
/// - `file` must be a valid `struct file *`
/// - Must not panic
#[no_mangle]
pub unsafe extern "C" fn cb_release(_inode: *const u8, file: *const u8) -> i32 {
    // SAFETY: `file` is passed by the kernel.
    if let Some((_state, sess)) = unsafe { resolve_session_from_file(file) } {
        sess.release();
    }
    0
}

/// Initializes a writable `State` instance by populating its `fops` callback addresses.
///
/// # Safety
///
/// `st` must point to a zero-initialized `State` instance in the writable region.
#[cfg(target_arch = "aarch64")]
pub unsafe fn init_state(st: &State) -> bool {
    let Some(ioctl_off) = crate::fast_offset(OffsetSlot::FopUnlockedIoctl) else {
        return false;
    };
    let Some(release_off) = crate::fast_offset(OffsetSlot::FopRelease) else {
        return false;
    };
    if !ioctl_off.is_multiple_of(8)
        || ioctl_off + 16 > protocol::FileOps::SIZE
        || !release_off.is_multiple_of(8)
        || release_off + 8 > protocol::FileOps::SIZE
    {
        return false;
    }

    // SAFETY: `st` is initialized, `fops` is writable, and offsets are validated.
    unsafe {
        let fops = &st.fops;

        let ioctl_addr: u64;
        core::arch::asm!(
            "adr {0}, callback_unlocked_ioctl",
            out(reg) ioctl_addr,
            options(nomem, nostack, preserves_flags)
        );
        fops.set(ioctl_off, ioctl_addr);
        // `compat_ioctl` immediately follows `unlocked_ioctl` (+8) with the same signature and kCFI hash.
        fops.set(ioctl_off + 8, ioctl_addr);

        let release_addr: u64;
        core::arch::asm!(
            "adr {0}, callback_release",
            out(reg) release_addr,
            options(nomem, nostack, preserves_flags)
        );
        fops.set(release_off, release_addr);

        // `owner` must be 0 (otherwise the kernel calls `try_module_get`).
        fops.set(protocol::FileOps::OWNER, 0);
    }
    true
}

/// Verifies that the callback addresses cached in writable `State::fops` match the current boot's
/// live KASLR addresses.
///
/// Across a warm or abnormal reboot, DRAM in `[init_pg_end, _end)` may retain the previous boot's
/// `magic` and stale KASLR function pointers; this check forces `State` re-initialization whenever
/// cached pointers go stale.
///
/// # Safety
///
/// `st` must point to a readable `State` instance in the writable region.
#[cfg(target_arch = "aarch64")]
pub unsafe fn fops_matches_live(st: &State) -> bool {
    let Some(ioctl_off) = crate::fast_offset(OffsetSlot::FopUnlockedIoctl) else {
        return false;
    };
    let Some(release_off) = crate::fast_offset(OffsetSlot::FopRelease) else {
        return false;
    };
    if !ioctl_off.is_multiple_of(8)
        || ioctl_off + 16 > protocol::FileOps::SIZE
        || !release_off.is_multiple_of(8)
        || release_off + 8 > protocol::FileOps::SIZE
    {
        return false;
    }

    let ioctl_addr: u64;
    let release_addr: u64;
    // SAFETY: `adr` only computes PC-relative symbol addresses without touching memory.
    unsafe {
        core::arch::asm!(
            "adr {0}, callback_unlocked_ioctl",
            out(reg) ioctl_addr,
            options(nomem, nostack, preserves_flags)
        );
        core::arch::asm!(
            "adr {0}, callback_release",
            out(reg) release_addr,
            options(nomem, nostack, preserves_flags)
        );
        let fops = &st.fops;
        fops.get(ioctl_off) == ioctl_addr
            && fops.get(ioctl_off + 8) == ioctl_addr
            && fops.get(release_off) == release_addr
            && fops.get(protocol::FileOps::OWNER) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::parse_avc_allow_pair;

    #[test]
    fn parse_avc_allow_pair_accepts_arrow_and_whitespace() {
        assert_eq!(
            parse_avc_allow_pair(b"u:r:keystore:s0->u:object_r:adb_data_file:s0"),
            Some((
                b"u:r:keystore:s0".as_slice(),
                b"u:object_r:adb_data_file:s0".as_slice()
            ))
        );
        assert_eq!(
            parse_avc_allow_pair(b"  u:r:keystore:s0   u:object_r:adb_data_file:s0 \r"),
            Some((
                b"u:r:keystore:s0".as_slice(),
                b"u:object_r:adb_data_file:s0".as_slice()
            ))
        );
        assert_eq!(parse_avc_allow_pair(b"# comment"), None);
        assert_eq!(parse_avc_allow_pair(b"   "), None);
        assert_eq!(
            parse_avc_allow_pair(b"bad->u:object_r:adb_data_file:s0"),
            None
        );
        assert_eq!(parse_avc_allow_pair(b"u:r:keystore:s0->bad"), None);
    }
}
