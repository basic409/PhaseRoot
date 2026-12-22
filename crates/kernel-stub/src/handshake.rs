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
    if cfg.validate().is_err() {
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
    if cfg.validate().is_err() {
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

    // Build `name` pointer in payload read-only data (use a generic name with no project signature).
    let name = c"anon_fd".as_ptr() as u64;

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
                if cfg.validate().is_err() {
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
    cfg: &PatchConfig,
    file: *const u8,
) -> Option<(&'static State, &'static protocol::Session)> {
    if file.is_null() {
        return None;
    }
    let fop_off = cfg.offset_of_slot(OffsetSlot::FileFop.index())? as usize;
    let priv_off = cfg.offset_of_slot(OffsetSlot::FilePriv.index())? as usize;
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
    if !state.is_initialized(cfg.fast_fail_key) {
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
unsafe fn update_current_seccomp(cfg: &PatchConfig, clear_tif: bool, new_mode: u32) -> u32 {
    let Some(seccomp_off) = cfg.offset_of_slot(OffsetSlot::TaskSeccompMode.index()) else {
        return 0;
    };
    let task = unsafe { current_task_ptr() };
    let flags_atom = unsafe { &*(task as *const AtomicU64) };
    let old_flags = if clear_tif {
        flags_atom.fetch_and(!TIF_SECCOMP_BIT, Ordering::AcqRel)
    } else {
        flags_atom.fetch_or(TIF_SECCOMP_BIT, Ordering::AcqRel)
    };
    let old_mode = unsafe { read_u32_at(task, seccomp_off as usize) };
    if old_mode != new_mode {
        unsafe { write_u32_at(task, seccomp_off as usize, new_mode) };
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
    let packed = unsafe { update_current_seccomp(cfg, true, 0) };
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
                        cfg,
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

/// Unified command dispatcher (shared by `cb_unlocked_ioctl` and `PHASE_DISPATCH`).
#[cfg(target_arch = "aarch64")]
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
        0x4B04..=0x4B05 => -38, // -ENOSYS
        0x4B06 => {
            state.revoke_all();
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
                unsafe { crate::boottrigger::ensure_table(cfg, state, saved_x18, 1) };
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
                unsafe { crate::boottrigger::ensure_table(cfg, state, saved_x18, 2) };
                if state.set_view_uid(uid, on) {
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
                unsafe { crate::boottrigger::ensure_table(cfg, state, saved_x18, 3) };
                if state.set_tree_denied(uid, denied) {
                    0
                } else {
                    -12 // -ENOMEM: table full
                }
            }
        }
        // Read back one subject table: arg = (table << 32) | uid.
        //
        // 1 = su allowlist, 2 = controlled view, 3 = tree deny. Returns 1 when the uid is in the
        // table, 0 when it is not, -EINVAL for an unknown table or uid 0.
        //
        // The operator side needs this for its two-phase commit: a return code from the write only
        // says the kernel accepted the call, and "runtime confirmed" has to mean the table actually
        // reads back the way the caller intended.
        0x4B0C => {
            let uid = (arg & 0xFFFF_FFFF) as u32;
            let table = (arg >> 32) as u32;
            match state.table_membership(table, uid) {
                Some(true) => 1,
                Some(false) => 0,
                None => -22, // -EINVAL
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
unsafe fn reload_avc_rules(cfg: &PatchConfig, state: &State, saved_x18: u64) -> i64 {
    let kernel_base = state.kernel_base();
    if kernel_base == 0 {
        return -1;
    }
    let Some(ctx_to_sid_va) = cfg.symbol_va(SymSlot::SecurityContextStrToSid.index(), kernel_base)
    else {
        return -38; // -ENOSYS
    };
    let use_state_arg =
        shared_abi::PatchFlags(cfg.flags).contains(shared_abi::PatchFlags::SELINUX_STATE_ARG);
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
            cfg,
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
            sids[i] =
                unsafe { resolve_selinux_sid(ctx_to_sid_va, selinux_state_va, saved_x18, ctx) };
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
const KERNEL_VA_MIN: u64 = 0xFFFF_0000_0000_0000;
/// Start of `ERR_PTR` range (`MAX_ERRNO = 4095`).
#[cfg(target_arch = "aarch64")]
const KERNEL_ERR_MIN: u64 = 0xFFFF_FFFF_FFFF_F000;

/// Returns whether a kernel pointer falls in the upper half and is not an `ERR_PTR`.
#[cfg(target_arch = "aarch64")]
pub(crate) fn is_valid_kernel_ptr(ptr: u64) -> bool {
    (KERNEL_VA_MIN..KERNEL_ERR_MIN).contains(&ptr)
}

/// Reads the current task's `mm` pointer (`0` for kernel threads).
#[cfg(target_arch = "aarch64")]
fn current_mm(cfg: &PatchConfig) -> Option<u64> {
    let off = cfg.offset_of_slot(OffsetSlot::TaskMm.index())? as usize;
    // SAFETY: `TaskMm` offset was derived and verified offline.
    Some(unsafe { read_task_u64(off) })
}

/// Reads the current task's `tgid` (`task_struct->tgid`).
#[cfg(target_arch = "aarch64")]
pub(crate) fn current_tgid(cfg: &PatchConfig) -> Option<u32> {
    let tgid_off = cfg.offset_of_slot(OffsetSlot::TaskTgid.index())? as usize;
    let task = unsafe { current_task_ptr() };
    if !is_valid_kernel_ptr(task) {
        return None;
    }
    // SAFETY: `TaskTgid` offset was derived and verified offline.
    Some(unsafe { read_u32_at(task, tgid_off) })
}

/// Copies `dst.len()` bytes from a userspace pointer using `__arch_copy_from_user` with PAN/UAO safe
/// IRQ unmasking (`call_kernel`). Returns `true` iff the entire copy succeeded (architecture copy
/// returned 0 bytes remaining).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn copy_user_bytes(
    cfg: &PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
    user_ptr: u64,
    dst: &mut [u8],
) -> bool {
    if user_ptr == 0 || (user_ptr & (1u64 << 55)) != 0 {
        return false;
    }
    let Some(copy_fn) = cfg.symbol_va(SymSlot::ArchCopyFromUser.index(), kernel_base) else {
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

/// Copies `src` to user memory via `__arch_copy_to_user` (PAN-safe, sleep-safe).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn copy_to_user_bytes(
    cfg: &PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
    user_ptr: u64,
    src: &[u8],
) -> bool {
    if user_ptr == 0 || (user_ptr & (1u64 << 55)) != 0 {
        return false;
    }
    let Some(copy_fn) = cfg.symbol_va(SymSlot::ArchCopyToUser.index(), kernel_base) else {
        return false;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let rc = unsafe {
        call_kernel(
            copy_fn,
            saved_x18,
            user_ptr,
            src.as_ptr() as u64,
            src.len() as u64,
            0,
        )
    };
    rc == 0
}

/// Whether `uid` is an active SVE subject (non-root, not allowlisted, and explicitly configured
/// for SVE via the tree-deny or emulation table). KGSL isolation and property/ioctl enforcement
/// must apply only to these subjects, never to ordinary apps.
#[cfg(target_arch = "aarch64")]
#[inline]
fn is_sve_subject(state: &protocol::State, uid: u32) -> bool {
    uid >= 10000
        && !state.is_uid_allowed(uid)
        && (state.is_tree_denied(uid) || state.is_emulated_uid(uid))
}

/// `ksys_mmap_pgoff` guard for KGSL global memstore shadow offset (`0xeffff000`).
///
/// # Safety
///
/// Called only by `__stub_mmap_pgoff` at EL1.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_mmap_kgsl_shadow() -> HookOutcome {
    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    };
    let Some(uid) = current_uid(&cfg) else {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    };
    if uid < 10000 {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }
    let Some((state, _kernel_base)) = (unsafe { crate::locate_live_state(&cfg) }) else {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    };
    if !is_sve_subject(state, uid) {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }
    HookOutcome {
        handled: 1,
        value: -1,
    }
}

/// Reads the current task's `uid` (`cred->uid`).
#[cfg(target_arch = "aarch64")]
pub(crate) fn current_uid(cfg: &PatchConfig) -> Option<u32> {
    let cred_off = cfg.offset_of_slot(OffsetSlot::TaskCred.index())? as usize;
    let uid_off = cfg.offset_of_slot(OffsetSlot::CredUid.index())? as usize;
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
fn current_securebits(cfg: &PatchConfig) -> Option<u32> {
    let cred_off = cfg.offset_of_slot(OffsetSlot::TaskCred.index())? as usize;
    let uid_off = cfg.offset_of_slot(OffsetSlot::CredUid.index())? as usize;
    let cap_eff_off = cfg.offset_of_slot(OffsetSlot::CredCapEff.index())? as usize;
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
unsafe fn current_sid(cfg: &PatchConfig, kernel_base: u64) -> Option<u32> {
    let cred_off = cfg.offset_of_slot(OffsetSlot::TaskCred.index())? as usize;
    let cred_sec_off = cfg.offset_of_slot(OffsetSlot::CredSecurity.index())? as usize;
    let blob_sizes_va = cfg.symbol_va(SymSlot::SelinuxBlobSizes.index(), kernel_base)?;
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

/// Binder transaction codes used by the vendor zero-permission oracles.
///
/// A zero-permission app can call these on the activity/window extension interfaces and read back root
/// process names, PIDs, CPU usage, floating-window rectangles and layer names. Denying them for isolated
/// subjects closes the largest detection surface without touching any user-space code page.
#[allow(dead_code)]
pub(crate) const DENIED_BINDER_CODES: [u32; 5] = [48, 128, 19, 67, 58];

/// Pure: whether a transaction code is one of the vendor oracle entry points.
#[allow(dead_code)]
pub(crate) fn binder_code_is_denied(code: u32) -> bool {
    DENIED_BINDER_CODES.contains(&code)
}

/// Handles one `binder_transaction` call.
///
/// NOTE: Matching raw Binder transaction codes globally without an interface descriptor breaks
/// core Android system services (`IActivityManager`, `IWindowManager`, etc.) and causes
/// `DeadSystemException` on app startup, so this hook intentionally passes transactions through.
///
/// # Safety
///
/// Called from the assembly trampoline with ABI register arguments; performs no memory dereference.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_binder_transaction(tr: u64, reply: u64, _saved_x18: u64) {
    let _ = (tr, reply, _saved_x18);
}

/// Common admission result before intercepting the su path.
///
/// The `ViewPath` payload makes this the largest value on the hook's stack, and it cannot be boxed:
/// the hook runs in kernel context where the payload allocates nothing.
#[cfg(target_arch = "aarch64")]
#[allow(clippy::large_enum_variant)]
enum SuAccess {
    PassThrough,
    Deny,
    /// Deny open with `-EACCES` (used for global GPU telemetry nodes for unauthorized subjects).
    DenyEacces,
    Redirect(u64),
    /// Serve the emulation entry: the caller is unauthorized, so it sees a working su entry
    /// instead of a denial, while every privileged path stays closed to it.
    Emulate(u64),
    /// Serve the caller path from the view tree: the subject is recorded as a view subject,
    /// so the management tree answers with plausible content instead of a denial.
    EmulateTree(u64, ViewPath),
}
/// Unified `struct filename *` inspection and caller UID authorization check (shared by lookup/open).
#[cfg(target_arch = "aarch64")]
unsafe fn check_su_access(
    filename_ptr: u64,
    cfg_out: &mut Option<PatchConfig>,
    saved_x18: u64,
    is_exec_open: bool,
) -> SuAccess {
    if !is_valid_kernel_ptr(filename_ptr) {
        return SuAccess::PassThrough;
    }
    // SAFETY: First 8 bytes of `struct filename` are `const char *name`.
    let name_ptr = unsafe { read_u64_at(filename_ptr, 0) };
    // The name is a kernel C string: every comparison and the normalizer walk it byte by byte, so a
    // pointer outside the kernel half (a corrupted `struct filename`, a decoy) must not be followed.
    if !is_valid_kernel_ptr(name_ptr) {
        return SuAccess::PassThrough;
    }
    // Normalize once; every path match below runs on the normalized form so `/./`, `//`, and
    // `/proc/<pid>/root/` padding cannot slip past a target/backing/tree/confinement match.
    let mut norm = [0u8; crate::pathrules::MAX_NORM_PATH];
    let normalized = unsafe { crate::pathrules::normalize_path_into(name_ptr, &mut norm) };
    let norm_text = normalized.text(&norm);
    let is_target = !normalized.truncated && crate::pathrules::is_su_target_path(norm_text);
    let is_real_backing =
        !normalized.truncated && crate::pathrules::is_real_backing_path(norm_text);
    let is_sve_backing = !normalized.truncated && crate::pathrules::is_sve_backing_path(norm_text);
    let is_backing = is_real_backing || is_sve_backing;
    // Hide the entire `/data/adb/**` management tree from unauthorized subjects (`-ENOENT`).
    let tree_tail = crate::pathrules::tree_tail_offset(ROOT_TREE_PREFIX, norm_text);
    if !is_target && !is_backing && tree_tail.is_some() {
        let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
            return SuAccess::Deny;
        };
        let Some((state, _)) = (unsafe { crate::locate_live_state(&cfg) }) else {
            return SuAccess::Deny;
        };
        let Some(uid) = current_uid(&cfg) else {
            return SuAccess::Deny;
        };
        // Decoupled from su authorization: an allowed identity still has to be granted tree access,
        // and an operator can strip a convenient-but-wide identity (a shell) with tree deny.
        // Conservative when the deny table could not be established: the table restricts by
        // inclusion, so a missing entry would otherwise read as "unrestricted".
        if uid == 0
            || (state.is_uid_allowed(uid)
                && !state.is_tree_denied(uid)
                && !state.tree_unavailable())
        {
            return SuAccess::PassThrough;
        }
        // Recorded emulation subject: answer with the fake tree. Keyed on the UID rather than the
        // task: the emulation entry runs the subject command in a child process, and the emulation must survive
        // that exec for the tree to look real from inside the session.
        if !state.is_emulated_uid(uid) {
            unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 9, uid as i64) };
            return SuAccess::Deny;
        }
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 8, uid as i64) };
        let Some(kernel_base) = stub_kernel_base(&cfg) else {
            return SuAccess::Deny;
        };
        let mut path = ViewPath::empty();
        let Some(tail) = tree_tail else {
            return SuAccess::Deny;
        };
        // A truncated normalization describes only a prefix of the caller path, so it cannot be
        // rebuilt into a faithful view path: refuse instead of serving a shortened one.
        if normalized.truncated {
            return SuAccess::Deny;
        }
        let Some(len) = crate::pathrules::build_view_path_from_tail(
            SVE_VIEW_ROOT,
            norm_text,
            tail,
            &mut path.buf,
        ) else {
            return SuAccess::Deny;
        };
        path.len = len;
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 10, len as i64) };
        // Publish the config to the caller: without it the hook cannot perform the redirect at all and
        // would answer with a plain denial (measured: the tree looked absent for exactly this reason).
        *cfg_out = Some(cfg);
        return SuAccess::EmulateTree(kernel_base, path);
    }
    if !is_target && !is_backing {
        // SVE-only gates: KGSL global GPU telemetry (DenyEacces on open) and observation CLIs
        // (redirect execve to the SVE emulation entry). Ordinary unauthorized apps are untouched.
        let is_kgsl =
            !normalized.truncated && crate::pathrules::is_kgsl_global_telemetry_path(norm_text);
        let is_confined = is_exec_open
            && !normalized.truncated
            && crate::pathrules::is_confined_tool_path(norm_text);
        if is_kgsl || is_confined {
            if let Some(cfg) = unsafe { crate::config_snapshot() } {
                if let Some(uid) = current_uid(&cfg) {
                    if uid >= 10000 {
                        if let Some((state, kernel_base)) =
                            unsafe { crate::locate_live_state(&cfg) }
                        {
                            if is_sve_subject(state, uid) {
                                if is_kgsl {
                                    return SuAccess::DenyEacces;
                                }
                                unsafe {
                                    crate::boottrigger::note_sve_confine(&cfg, saved_x18, uid, 3)
                                };
                                *cfg_out = Some(cfg);
                                return SuAccess::Emulate(kernel_base);
                            }
                        }
                    }
                }
            }
        }
        // Platform observation tools pass through untouched for non-SVE apps so they get
        // authentic stock Android behavior (stat/ELF/real ENOENT/EACCES), while /product/bin/su
        // and /data/adb remain hidden (`-ENOENT`).
        return SuAccess::PassThrough;
    }
    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return SuAccess::Deny;
    };
    // Diagnostic instrumentation (see boottrigger::su_diag): tags every branch so a single boot
    // pins down where the first su is rejected.
    let (state, kernel_base) = match unsafe { crate::locate_live_state(&cfg) } {
        Some(v) => {
            unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 1, 0) };
            v
        }
        None => match unsafe { crate::boottrigger::ensure_state(&cfg) } {
            Some(v) => {
                unsafe {
                    crate::boottrigger::su_diag(
                        &cfg,
                        saved_x18,
                        6,
                        v.0 as *const protocol::State as u64 as i64,
                    )
                };
                v
            }
            None => {
                unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 2, 0) };
                return SuAccess::Deny;
            }
        },
    };
    let Some(uid) = current_uid(&cfg) else {
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 3, 0) };
        return SuAccess::Deny;
    };
    // The backing path itself must also be invisible to unprivileged callers.
    //
    // Do **not** use a global depth counter to detect our own nested lookup: hooks run concurrently
    // on arbitrary CPUs, so an unprivileged app on CPU B calling stat while CPU A is redirecting
    // would see depth > 0 and bypass hiding.
    //
    // Instead check credentials: `with_redirected_filename` wraps the lookup in
    // `override_creds(init_cred)`, so nested lookups always see uid == 0, unprivileged apps see
    // uid != 0, and real root is already allowed to see it.
    if is_backing && uid != 0 {
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 4, uid as i64) };
        return SuAccess::Deny;
    }
    // The emulation entry is served **as itself**. Re-redirecting it would resolve to the real backing and the
    // emulation would hand out a privileged entry; measured directly: reading /data/local/tmp/.pr_sve
    // returned the real entry's bytes before this branch existed.
    if is_sve_backing {
        return SuAccess::PassThrough;
    }
    if uid != 0 && !state.is_uid_allowed(uid) && !state.allow_applied() {
        // The boot trigger may have written a different State instance, or simply not run yet.
        // Repopulate the very table this decision is reading so the first su after a reboot works.
        //
        // The condition is "this table was never established", not "the table is empty": an owner
        // who revoked the last grant leaves the table empty on purpose, and reading the derived file
        // there would hand the revoked subject its authorization straight back.
        let applied = unsafe { crate::boottrigger::replay_into(&cfg, state, saved_x18) };
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 7, applied as i64) };
    }
    if uid == 0 || state.is_uid_allowed(uid) {
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 5, uid as i64) };
        *cfg_out = Some(cfg);
        SuAccess::Redirect(kernel_base)
    } else if state.is_emulated_uid(uid) {
        // Subject explicitly served a controlled view: it gets a working entry that grants nothing.
        // The kernel decides on its own table; the emulation entry is unprivileged and is never
        // trusted to persist anything.
        unsafe { crate::boottrigger::note_su_emulation(&cfg, saved_x18, uid) };
        *cfg_out = Some(cfg);
        SuAccess::Emulate(kernel_base)
    } else {
        unsafe {
            crate::boottrigger::note_su_deny(
                &cfg,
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

/// Uses `init_cred` to traverse restricted directories, invokes `call_orig`, then symmetrically
/// reverts credentials and releases the `getname_kernel` allocation.
///
/// The callback receives `(new_fname, init_cred, old_cred)` so it can sanitize returned kernel
/// objects (e.g., restoring `file->f_cred` and `file->f_security`) before `revert_creds`.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn with_redirected_filename(
    cfg: &PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
    backing_cstr: &[u8],
    call_orig: impl FnOnce(u64, u64, u64) -> i64,
) -> HookOutcome {
    let Some(getname_kernel) = cfg.symbol_va(SymSlot::GetnameKernel.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(putname) = cfg.symbol_va(SymSlot::Putname.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(init_cred) = cfg.symbol_va(SymSlot::InitCred.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(override_creds) = cfg.symbol_va(SymSlot::OverrideCreds.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(revert_creds) = cfg.symbol_va(SymSlot::RevertCreds.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let kpath = backing_cstr.as_ptr() as u64;
    // SAFETY: `getname_kernel` and `backing_cstr` are valid in kernel space and NUL-terminated
    // (callers pass a `b"...\\0"` constant such as `BACKING_SU_CSTR` or `initrc::BACKING_CSTR`).
    let new_fname = unsafe { call_kernel(getname_kernel, saved_x18, kpath, 0, 0, 0) } as u64;
    if !is_valid_kernel_ptr(new_fname) {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    }
    // Travel under a temporary trusted root cred, not `init_cred`: the kernel domain is denied the
    // backing paths, and until an elevation records a kernel SID our `avc_denied` hook cannot allow
    // that denial, so the redirect would fail with -EACCES on the first su of a boot. `init_cred`
    // stays the fallback when the helper cred cannot be built.
    let put_cred = cfg.cred_rva(1);
    let trusted = if put_cred != 0 {
        unsafe { crate::boottrigger::prepare_trusted_cred(cfg, kernel_base, saved_x18) }
    } else {
        0
    };
    let travel_cred = if trusted != 0 { trusted } else { init_cred };
    // SAFETY: Temporarily `override_creds` for traversal, then symmetrically `revert_creds`.
    let old_cred = unsafe { call_kernel(override_creds, saved_x18, travel_cred, 0, 0, 0) } as u64;
    let ret = call_orig(new_fname, travel_cred, old_cred);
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

/// Same as [`with_redirected_filename`] but **without** the `init_cred` traversal.
///
/// Needed for backings that live on always-mounted filesystems (rootfs): the credential switch
/// only exists to cross restricted directories, and it is the part most likely to be unavailable
/// in very early boot contexts. Callers use this as a second attempt before giving up.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn with_plain_filename(
    cfg: &PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
    backing_cstr: &[u8],
    call_orig: impl FnOnce(u64) -> i64,
) -> HookOutcome {
    let Some(getname_kernel) = cfg.symbol_va(SymSlot::GetnameKernel.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    let Some(putname) = cfg.symbol_va(SymSlot::Putname.index(), kernel_base) else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let kpath = backing_cstr.as_ptr() as u64;
    // SAFETY: backing_cstr is a NUL-terminated kernel string constant.
    let new_fname = unsafe { call_kernel(getname_kernel, saved_x18, kpath, 0, 0, 0) } as u64;
    if !is_valid_kernel_ptr(new_fname) {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    }
    let ret = call_orig(new_fname);
    let _ = unsafe { call_kernel(putname, saved_x18, new_fname, 0, 0, 0) };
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
    cfg: &PatchConfig,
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
    let file_cred_off = cfg
        .offset_of_slot(OffsetSlot::FileCred.index())
        .map_or(FILE_CRED_FALLBACK_OFF, |v| v as usize);
    let cred_matches = unsafe { read_u64_at(file, file_cred_off) } == init_cred;
    let file_sec_off = cfg
        .offset_of_slot(OffsetSlot::FileSecurity.index())
        .map(|v| v as usize);
    if let (Some(cred_sec_off), Some(blob_sizes_va)) = (
        cfg.offset_of_slot(OffsetSlot::CredSecurity.index()),
        cfg.symbol_va(SymSlot::SelinuxBlobSizes.index(), kernel_base),
    ) {
        // SAFETY: First 8 bytes of `selinux_blob_sizes` are `(lbs_cred, lbs_file)`.
        let lbs_cred = unsafe { read_u32_at(blob_sizes_va, 0) } as i32;
        let lbs_file = unsafe { read_u32_at(blob_sizes_va, 4) } as i32;
        if (0..=0x1000).contains(&lbs_cred) && (0..=0x1000).contains(&lbs_file) {
            let file_sec = if let Some(off) = file_sec_off {
                unsafe { read_u64_at(file, off) }
            } else if cred_matches {
                let cand = unsafe { read_u64_at(file, FILE_SECURITY_FALLBACK_OFF) };
                let init_sec = unsafe { read_u64_at(init_cred, cred_sec_off as usize) };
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
            let old_sec = unsafe { read_u64_at(old_cred, cred_sec_off as usize) };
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
        match cfg.offset_of_slot(OffsetSlot::CredUid.index()) {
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
    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return EACCES;
    };
    let Some((state, kernel_base)) = (unsafe { crate::locate_live_state(&cfg) }) else {
        return EACCES;
    };
    // Condition 1: current `cred->securebits` carries the trusted AVC marker (`MOD_PROC_TRUSTED_AVC` /
    // `PHASE_SU` / `ExecTransientSu`). Lives on `cred`, inherited across fork/execve, and cleared on
    // `commit_creds` or task exit.
    let trusted_cred = current_securebits(&cfg).is_some_and(protocol::securebits_trusted_avc);
    // Condition 2: userspace task explicitly switched to the kernel SID (`MOD_PROC_KERNEL_SID`).
    let trusted_kernel_sid = if trusted_cred {
        false
    } else {
        let ksid = state.kernel_sid();
        ksid != 0
            && current_mm(&cfg).is_some_and(|mm| mm != 0)
            && unsafe { current_sid(&cfg, kernel_base) } == Some(ksid)
    };
    // Condition 3: stateless cross-domain allowlist entry (`(ssid, tsid)` in `state.avc_allow_rules`).
    let allowed_pair = !trusted_cred && !trusted_kernel_sid && state.is_avc_allowed(ssid, tsid);
    if trusted_cred || trusted_kernel_sid || allowed_pair {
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
/// Applies to **trusted subjects** (`cred->securebits` has `TRUSTED_AVC_SECUREBIT`) and
/// stateless cross-domain allowlist pairs (`state.is_avc_allowed(ssid, tsid)`): our own operations
/// emit no `avc: denied`, while denials for all other tasks are audited normally.
///
/// # Safety
///
/// Called only by `__stub_slow_avc_audit` at EL1 with IRQs masked.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_slow_avc_audit(
    ssid: u64,
    tsid: u64,
    _tclass: u64,
    _requested: u64,
    _result: u64,
    saved_x18: u64,
) -> u64 {
    let _ = saved_x18;
    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return 0;
    };
    if current_securebits(&cfg).is_some_and(protocol::securebits_trusted_avc) {
        return 1;
    }
    if let Some((state, _)) = unsafe { crate::locate_live_state(&cfg) } {
        if state.is_avc_allowed(ssid as u32, tsid as u32) {
            return 1;
        }
    }
    0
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
    // Boot-time allowlist replay may be triggered by a lookup (stat/access) rather than an open.
    unsafe { crate::boottrigger::maybe_trigger(filename, saved_x18) };
    // Single-file redirect for init's own boot script (pid 1 only). `None` means "not this
    // lookup": fall through to the su policy below, then to the stock function.
    if let Some(outcome) = unsafe {
        crate::initrc::intercept_lookup(dfd, filename, flags, path, root, saved_x18, orig_va)
    } {
        return outcome;
    }
    let mut cfg_slot = None;
    let decision = unsafe { check_su_access(filename, &mut cfg_slot, saved_x18, false) };
    let (kernel_base, backing) = match &decision {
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
        // `filename_lookup` (stat/access): pass through so stock lookup semantics are preserved;
        // actual `open` is refused with -EACCES in `rust_do_filp_open`.
        SuAccess::DenyEacces => {
            return HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        SuAccess::Redirect(base) => (*base, BACKING_SU_CSTR),
        SuAccess::Emulate(base) => (*base, SVE_SU_CSTR),
        SuAccess::EmulateTree(base, path) => (*base, path.as_slice()),
    };
    let Some(cfg) = cfg_slot else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    extern "C" {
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
    let outcome = unsafe {
        with_redirected_filename(&cfg, kernel_base, saved_x18, backing, |new_fname, _, _| {
            call_kernel5(orig_va, saved_x18, dfd, new_fname, flags, path, root)
        })
    };
    if matches!(decision, SuAccess::EmulateTree(_, _)) {
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 11, outcome.value) };
    }
    outcome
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
    // One-shot early-boot trigger: fire once the data partition is up.
    unsafe { crate::boottrigger::maybe_trigger(pathname, saved_x18) };
    // Same redirect as `rust_filename_lookup`: init may `stat` and `open` the boot script.
    if let Some(outcome) =
        unsafe { crate::initrc::intercept_filp_open(dfd, pathname, op, saved_x18, orig_va) }
    {
        return outcome;
    }
    let mut cfg_slot = None;
    let is_exec_open = is_valid_kernel_ptr(op) && (unsafe { read_u32_at(op, 0) } & 0x20) != 0; // __FMODE_EXEC
    let decision = unsafe { check_su_access(pathname, &mut cfg_slot, saved_x18, is_exec_open) };
    let (kernel_base, backing) = match &decision {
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
        SuAccess::DenyEacces => {
            return HookOutcome {
                handled: 1,
                value: -13, // -EACCES
            };
        }
        SuAccess::Redirect(base) => (*base, BACKING_SU_CSTR),
        SuAccess::Emulate(base) => (*base, SVE_SU_CSTR),
        SuAccess::EmulateTree(base, path) => (*base, path.as_slice()),
    };
    let Some(cfg) = cfg_slot else {
        return HookOutcome {
            handled: 1,
            value: -2,
        };
    };
    // Disallow write/truncate/create through the virtual alias; allow only read-only and exec opens.
    const WRITABLE_OPEN_MASK: u32 = 0x3 | 0x40 | 0x200; // WRONLY/RDWR | O_CREAT | O_TRUNC
    if is_valid_kernel_ptr(op) && (unsafe { read_u32_at(op, 0) } & WRITABLE_OPEN_MASK) != 0 {
        return HookOutcome {
            handled: 1,
            value: -13, // -EACCES
        };
    }
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let outcome = unsafe {
        with_redirected_filename(
            &cfg,
            kernel_base,
            saved_x18,
            backing,
            |new_fname, init_cred, old_cred| {
                let file_ret = call_kernel(orig_va, saved_x18, dfd, new_fname, op, 0);
                restore_opened_file_cred(&cfg, kernel_base, file_ret as u64, init_cred, old_cred);
                file_ret
            },
        )
    };
    if matches!(decision, SuAccess::EmulateTree(_, _)) {
        unsafe { crate::boottrigger::su_diag(&cfg, saved_x18, 11, outcome.value) };
    }
    outcome
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn le32(b: &[u8], off: usize) -> u32 {
    // SAFETY: Caller guarantees `off + 4 <= b.len()`.
    unsafe { core::ptr::read_unaligned(b.as_ptr().add(off) as *const u32) }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn le64(b: &[u8], off: usize) -> u64 {
    // SAFETY: Caller guarantees `off + 8 <= b.len()`.
    unsafe { core::ptr::read_unaligned(b.as_ptr().add(off) as *const u64) }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn check_timeline_array(
    cfg: &PatchConfig,
    table: &protocol::KgslTable,
    kernel_base: u64,
    saved_x18: u64,
    tgid: u32,
    arr_ptr: u64,
    count: u32,
    stride: u32,
) -> i64 {
    if count == 0 {
        return 0;
    }
    if count > 64 || stride < 16 || arr_ptr == 0 {
        return -22;
    }
    for i in 0..count {
        let elem_ptr = arr_ptr.wrapping_add((i as u64).wrapping_mul(stride as u64));
        let mut ebuf = [0u8; 12];
        if !unsafe { copy_user_bytes(cfg, kernel_base, saved_x18, elem_ptr, &mut ebuf) } {
            return -22;
        }
        let tl_id = unsafe { le32(&ebuf, 8) };
        if !table.is_tl_owned_by(tl_id, tgid) {
            return -19;
        }
    }
    0
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn check_syncpoint_list(
    cfg: &PatchConfig,
    table: &protocol::KgslTable,
    kernel_base: u64,
    saved_x18: u64,
    tgid: u32,
    list_ptr: u64,
    count: u32,
    type_first: bool,
    stride: u32,
) -> i64 {
    if count == 0 {
        return 0;
    }
    if count > 32 || list_ptr == 0 || !(24..=256).contains(&stride) {
        return -22;
    }
    for i in 0..count {
        let elem_ptr = list_ptr.wrapping_add((i as u64).wrapping_mul(stride as u64));
        let mut sp = [0u8; 24];
        if !unsafe { copy_user_bytes(cfg, kernel_base, saved_x18, elem_ptr, &mut sp) } {
            return -22;
        }
        let (sp_type, priv_ptr) = if type_first {
            (unsafe { le32(&sp, 0) }, unsafe { le64(&sp, 8) })
        } else {
            (unsafe { le32(&sp, 16) }, unsafe { le64(&sp, 0) })
        };
        if sp_type == 0 {
            let mut cb = [0u8; 4];
            if !unsafe { copy_user_bytes(cfg, kernel_base, saved_x18, priv_ptr, &mut cb) } {
                return -22;
            }
            let cid = unsafe { le32(&cb, 0) };
            if !table.is_ctx_owned_by(cid, tgid) {
                return -22;
            }
        } else if sp_type == 2 {
            let mut tb = [0u8; 16];
            if !unsafe { copy_user_bytes(cfg, kernel_base, saved_x18, priv_ptr, &mut tb) } {
                return -22;
            }
            let arr = unsafe { le64(&tb, 0) };
            let cnt = unsafe { le32(&tb, 8) };
            let st = unsafe { le32(&tb, 12) };
            let rc = unsafe {
                check_timeline_array(cfg, table, kernel_base, saved_x18, tgid, arr, cnt, st)
            };
            if rc != 0 {
                return rc;
            }
        }
    }
    0
}

/// `vfs_ioctl` entry hook: enforces cross-process KGSL GPU ownership isolation for unprivileged
/// subjects (`uid >= 10000 && !allowlisted`).
///
/// # Safety
///
/// Called only by `__stub_vfs_ioctl` at EL1 with `regs` (`struct pt_regs *`), `cmd`
/// (`regs->regs[1]`), `arg` (`regs->regs[2]`), plus `saved_x18` (stock SCS pointer) and
/// `orig_va` (`__orig_vfs_ioctl` = `__arm64_sys_ioctl`).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn rust_vfs_ioctl(
    regs: u64,
    cmd: u64,
    arg: u64,
    saved_x18: u64,
    orig_va: u64,
) -> HookOutcome {
    const EACCES: i64 = -13;
    const ENODEV: i64 = -19;
    const EINVAL: i64 = -22;

    let nr = (cmd & 0xFF) as u8;
    let ioc_dir = (cmd >> 30) & 3;
    let ioc_size = (cmd >> 16) & 0x3FFF;
    // Fast-path drop every ioctl that does not participate in KGSL ownership or enforcement
    // (all draw/submit/alloc/sync hot-path ioctls return immediately without touching memory).
    let is_track_only = matches!(nr, 0x13 | 0x14 | 0x58 | 0x5d);
    let is_enforce = matches!(
        nr,
        0x02 | 0x33 | 0x38..=0x3b | 0x3d | 0x4a | 0x4b | 0x57 | 0x59..=0x5c
    );
    if !is_track_only && !is_enforce {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }
    // Validate KGSL ioctl _IOC_DIR/_IOC_SIZE so non-KGSL drivers sharing magic 0x09 (e.g. md)
    // bypass immediately instead of triggering enforcement or struct misparsing.
    let kgsl_shape_ok = match nr {
        0x02 => ioc_dir == 3 && ioc_size >= 24,
        0x13 | 0x58 => ioc_dir == 3 && ioc_size >= 8,
        0x14 | 0x5d => ioc_dir != 0 && ioc_size >= 4,
        0x33 | 0x5a | 0x5c => ioc_dir != 0 && ioc_size >= 12,
        0x59 => ioc_dir != 0 && ioc_size >= 32,
        0x5b => ioc_dir != 0 && ioc_size >= 16,
        0x4a => ioc_dir != 0 && ioc_size >= 0x38,
        0x3d => ioc_dir != 0 && ioc_size >= 0x28,
        0x57 => ioc_dir != 0 && ioc_size >= 40,
        0x38..=0x3b | 0x4b => ioc_dir != 0 && ioc_size >= 8,
        _ => false,
    };
    if !kgsl_shape_ok {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }

    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    };
    let Some(uid) = current_uid(&cfg) else {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    };
    let Some((state, table, kernel_base)) = (unsafe { crate::locate_kgsl_table(&cfg) }) else {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    };
    let enforce = is_sve_subject(state, uid);
    if !enforce && !is_track_only {
        return HookOutcome {
            handled: 0,
            value: 0,
        };
    }
    let Some(tgid) = current_tgid(&cfg) else {
        return if enforce {
            HookOutcome {
                handled: 1,
                value: EACCES,
            }
        } else {
            HookOutcome {
                handled: 0,
                value: 0,
            }
        };
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }

    match nr {
        // DEVICE_GETPROPERTY (0x02): hide KGSL_PROP_DEVICE_SHADOW (type == 2) so unprivileged apps
        // cannot locate the global 32 KiB memstore page shared across all GPU processes.
        0x02 => {
            let mut prop = [0u8; 24];
            if !unsafe { copy_user_bytes(&cfg, kernel_base, saved_x18, arg, &mut prop) } {
                return HookOutcome {
                    handled: 0,
                    value: 0,
                };
            }
            let ptype = unsafe { le32(&prop, 0) };
            if ptype != 2 {
                return HookOutcome {
                    handled: 0,
                    value: 0,
                };
            }
            if enforce {
                let val_ptr = unsafe { le64(&prop, 8) };
                let sz = unsafe { le64(&prop, 16) };
                if val_ptr != 0 && sz >= 24 {
                    let zeros = [0u8; 24];
                    unsafe { copy_to_user_bytes(&cfg, kernel_base, saved_x18, val_ptr, &zeros) };
                }
                return HookOutcome {
                    handled: 1,
                    value: 0,
                };
            }
            HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        // DRAWCTXT_CREATE (0x13) / TIMELINE_CREATE (0x58):
        // call orig, then record ownership from arg+4 (drawctxt) or arg+8 (timeline).
        0x13 | 0x58 => {
            let ret = unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
            if ret == 0 && arg != 0 {
                let is_tl = nr == 0x58;
                let off = if is_tl { 8u64 } else { 4u64 };
                let mut idb = [0u8; 4];
                if unsafe {
                    copy_user_bytes(
                        &cfg,
                        kernel_base,
                        saved_x18,
                        arg.wrapping_add(off),
                        &mut idb,
                    )
                } {
                    table.set_owner(is_tl, unsafe { le32(&idb, 0) }, tgid);
                }
            }
            HookOutcome {
                handled: 1,
                value: ret,
            }
        }
        // DRAWCTXT_DESTROY (0x14) / TIMELINE_DESTROY (0x5d):
        // pre-read id at arg+0, call orig, then clear ownership if ret == 0.
        0x14 | 0x5d => {
            let mut idb = [0u8; 4];
            let ok = unsafe { copy_user_bytes(&cfg, kernel_base, saved_x18, arg, &mut idb) };
            let ret = unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
            if ret == 0 && ok {
                table.clear_owner(nr == 0x5d, unsafe { le32(&idb, 0) }, tgid);
            }
            HookOutcome {
                handled: 1,
                value: ret,
            }
        }
        // Perfcounter (0x38..=0x3b) & preemption counters (0x4b): deny unprivileged non-allowlisted.
        0x38..=0x3b | 0x4b => HookOutcome {
            handled: 1,
            value: EACCES,
        },
        // TIMESTAMP_EVENT (0x33, ctx_id @ arg+8) / TIMELINE_QUERY (0x5a) & FENCE_GET (0x5c) (tl_id @ arg+8).
        0x33 | 0x5a | 0x5c => {
            let is_ctx = nr == 0x33;
            let err = if is_ctx { EINVAL } else { ENODEV };
            let mut idb = [0u8; 4];
            if !unsafe {
                copy_user_bytes(&cfg, kernel_base, saved_x18, arg.wrapping_add(8), &mut idb)
            } {
                return HookOutcome {
                    handled: 1,
                    value: err,
                };
            }
            if !table.is_owned_by(!is_ctx, unsafe { le32(&idb, 0) }, tgid) {
                return HookOutcome {
                    handled: 1,
                    value: err,
                };
            }
            HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        // TIMELINE_WAIT (0x59, array @ arg+16) / TIMELINE_SIGNAL (0x5b, array @ arg+0):
        // both 16-byte headers { arr_ptr: u64, count: u32, stride: u32 }.
        0x59 | 0x5b => {
            let off = if nr == 0x59 { 16u64 } else { 0u64 };
            let mut hdr = [0u8; 16];
            if !unsafe {
                copy_user_bytes(
                    &cfg,
                    kernel_base,
                    saved_x18,
                    arg.wrapping_add(off),
                    &mut hdr,
                )
            } {
                return HookOutcome {
                    handled: 1,
                    value: EINVAL,
                };
            }
            let arr_ptr = unsafe { le64(&hdr, 0) };
            let count = unsafe { le32(&hdr, 8) };
            let stride = unsafe { le32(&hdr, 12) };
            let rc = unsafe {
                check_timeline_array(
                    &cfg,
                    table,
                    kernel_base,
                    saved_x18,
                    tgid,
                    arr_ptr,
                    count,
                    stride,
                )
            };
            if rc != 0 {
                return HookOutcome {
                    handled: 1,
                    value: rc,
                };
            }
            HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        // GPU_COMMAND (0x4a: synclist @ arg+0x28, count @ +0x30) /
        // SUBMIT_COMMANDS (0x3d: synclist @ arg+0x18, count @ +0x20).
        0x4a | 0x3d => {
            let (off, type_first) = if nr == 0x4a {
                (0x28u64, false)
            } else {
                (0x18u64, true)
            };
            let mut buf = [0u8; 16];
            if !unsafe {
                copy_user_bytes(
                    &cfg,
                    kernel_base,
                    saved_x18,
                    arg.wrapping_add(off),
                    &mut buf,
                )
            } {
                return HookOutcome {
                    handled: 1,
                    value: EINVAL,
                };
            }
            let synclist = unsafe { le64(&buf, 0) };
            let count = if type_first {
                unsafe { le32(&buf, 8) }
            } else {
                unsafe { le32(&buf, 12) }
            };
            let stride = if type_first {
                24u32
            } else {
                unsafe { le32(&buf, 8) }
            };
            if count == 0 {
                return HookOutcome {
                    handled: 0,
                    value: 0,
                };
            }
            let rc = unsafe {
                check_syncpoint_list(
                    &cfg,
                    table,
                    kernel_base,
                    saved_x18,
                    tgid,
                    synclist,
                    count,
                    type_first,
                    stride,
                )
            };
            if rc != 0 {
                return HookOutcome {
                    handled: 1,
                    value: rc,
                };
            }
            HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        // GPU_AUX_COMMAND (0x57): flags @ +0x0, cmdlist @ +0x8, numcmds @ +0x14,
        // cmdsize @ +0x10, synclist @ +0x18, numsynclist @ +0x24, syncsize @ +0x20.
        0x57 => {
            let mut buf = [0u8; 40];
            if !unsafe { copy_user_bytes(&cfg, kernel_base, saved_x18, arg, &mut buf) } {
                return HookOutcome {
                    handled: 1,
                    value: EINVAL,
                };
            }
            let flags = unsafe { le64(&buf, 0) };
            let cmdlist = unsafe { le64(&buf, 8) };
            let cmdsize = unsafe { le32(&buf, 16) };
            let numcmds = unsafe { le32(&buf, 20) };
            let synclist = unsafe { le64(&buf, 24) };
            let syncsize = unsafe { le32(&buf, 32) };
            let numsynclist = unsafe { le32(&buf, 36) };
            if (flags & 0x400) != 0 && numsynclist != 0 {
                let rc1 = unsafe {
                    check_syncpoint_list(
                        &cfg,
                        table,
                        kernel_base,
                        saved_x18,
                        tgid,
                        synclist,
                        numsynclist,
                        false,
                        syncsize,
                    )
                };
                if rc1 != 0 {
                    return HookOutcome {
                        handled: 1,
                        value: rc1,
                    };
                }
            }
            if numcmds != 0 {
                let rc2 = unsafe {
                    check_syncpoint_list(
                        &cfg,
                        table,
                        kernel_base,
                        saved_x18,
                        tgid,
                        cmdlist,
                        numcmds,
                        false,
                        cmdsize,
                    )
                };
                if rc2 != 0 {
                    return HookOutcome {
                        handled: 1,
                        value: rc2,
                    };
                }
            }
            HookOutcome {
                handled: 0,
                value: 0,
            }
        }
        _ => HookOutcome {
            handled: 0,
            value: 0,
        },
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
    let Some((state, sess)) = (unsafe { resolve_session_from_file(&cfg, file) }) else {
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
    if let Some(cfg) = unsafe { crate::config_snapshot() } {
        // SAFETY: `file` is passed by the kernel.
        if let Some((_state, sess)) = unsafe { resolve_session_from_file(&cfg, file) } {
            sess.release();
        }
    }
    0
}

/// Initializes a writable `State` instance by populating its `fops` callback addresses.
///
/// # Safety
///
/// `st` must point to a zero-initialized `State` instance in the writable region.
#[cfg(target_arch = "aarch64")]
pub unsafe fn init_state(cfg: &PatchConfig, st: &State) -> bool {
    let Some(ioctl_off) = cfg.offset_of_slot(OffsetSlot::FopUnlockedIoctl.index()) else {
        return false;
    };
    let Some(release_off) = cfg.offset_of_slot(OffsetSlot::FopRelease.index()) else {
        return false;
    };
    let ioctl_off = ioctl_off as usize;
    let release_off = release_off as usize;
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
pub unsafe fn fops_matches_live(cfg: &PatchConfig, st: &State) -> bool {
    let Some(ioctl_off) = cfg.offset_of_slot(OffsetSlot::FopUnlockedIoctl.index()) else {
        return false;
    };
    let Some(release_off) = cfg.offset_of_slot(OffsetSlot::FopRelease.index()) else {
        return false;
    };
    let ioctl_off = ioctl_off as usize;
    let release_off = release_off as usize;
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
