// SPDX-License-Identifier: GPL-2.0-only
//! Pure logic of the handshake protocol (host-testable).
//!
//! The entire `handshake` module is `aarch64`-only (it reads `SP_EL0` / `CNTVCT_EL0`),
//! so host-side `cargo test` cannot cover it. Hardware-independent logic is isolated here:
//! state slots, nonce derivation, binding serialization, domain separation constants, and TTL checks.
//!
//! Hardware reads in `handshake` invoke the pure functions in this module.
//!
//! # Two-Segment Placement (Round 13 Audit Prerequisite)
//!
//! The `.text` code cave lies inside `[_stext, _etext)`, which `map_kernel()` maps with
//! `kernel_exec_prot()`—`PAGE_KERNEL_ROX` (**read-only executable**) by default. Placing the
//! state table inside the code cave would trigger a Permission Fault on the very first
//! `fetch_add` or CAS.
//!
//! Writable state must therefore live in the **image-tail alignment padding** `[init_pg_end, _end)`
//! (on target device `0x2336000..0x2340000`, 40 KiB): `[_data, _end)` is mapped writable with
//! `PAGE_KERNEL` and permanently reserved via `memblock_reserve`.
//!
//! Consequently, this module holds **no static mutable state**—all mutable state lives in `State`,
//! passed in by the caller as `&State`. Initial data values act as a read-only template alongside
//! code in the cave and are copied to the writable region on first use. Host unit tests can thus
//! run directly by constructing a `State`.

use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use crypto_kern::{hmac_sha256, TAG_LEN};

/// State table capacity (fixed, zero dynamic allocation).
pub const SLOT_COUNT: usize = 16;

/// Slot state: free.
pub const ST_FREE: u32 = 0;
/// Slot state: nonce issued, awaiting verification.
pub const ST_ISSUED: u32 = 1;
/// Slot state: claimed for filling, payload not yet published.
///
/// Only the claiming thread may observe or write the payload in this state; every reader treats it
/// as "not issued" (see [`Slot::claim_with`]).
pub const ST_PENDING: u32 = 2;

/// Nonce TTL in `CNTVCT_EL0` ticks.
///
/// `CNTVCT_EL0` frequency is reported by `CNTFRQ_EL0` (typically 19.2 / 24 / 25 MHz).
/// 2^24 ticks is ~0.87 s at 19.2 MHz—plenty for two back-to-back syscalls, yet short
/// enough to render "phase 1 -> long suspension -> phase 2" attacks impractical.
/// Independent of exact frequency: `CNTFRQ_EL0` only scales wall duration, not correctness.
pub const NONCE_TTL_TICKS: u64 = 1 << 24;

/// Domain separation prefix for nonce derivation (obfuscated in `.rodata`).
///
/// Must differ from [`RESPONSE_DOMAIN`] so HMAC tags cannot be replayed across phases.
pub const NONCE_DOMAIN: &[u8] = &crate::obf::encode(b"phaseroot/nonce/v1");
/// Domain separation prefix for response verification (obfuscated in `.rodata`).
pub const RESPONSE_DOMAIN: &[u8] = &crate::obf::encode(b"phaseroot/response/v1");

/// Caller binding triple.
///
/// `tgid` is not among the 11 `OffsetSlot`s (offline derivation covers only fields required by
/// privileged paths), so the effective binding key is `(start_time, uid)`: `start_time` is the
/// thread start timestamp in `CLOCK_MONOTONIC` nanoseconds, with negligible collision probability
/// on a single device. `tgid` is reserved as 0 for future `OffsetSlot` expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// Thread group ID (currently always 0; see type-level docs).
    pub tgid: u32,
    /// `task_struct->start_time`.
    pub start_time: u64,
    /// `cred->uid`.
    pub uid: u32,
}

impl Binding {
    /// Serializes to 24 little-endian bytes for HMAC input.
    pub fn to_bytes(&self) -> [u8; 24] {
        let t = self.tgid.to_le_bytes();
        let s = self.start_time.to_le_bytes();
        let u = self.uid.to_le_bytes();
        [
            t[0], t[1], t[2], t[3], s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], u[0], u[1],
            u[2], u[3], 0, 0, 0, 0, 0, 0, 0, 0,
        ]
    }
}

/// Derives a nonce.
///
/// ```text
/// nonce = HMAC-SHA256(verify_key, "phaseroot/nonce/v1" || seq || cntvct || binding)
/// ```
///
/// - `seq` increases monotonically, preventing collisions within a boot cycle;
/// - `cntvct` supplies timing entropy;
/// - `verify_key` is a 32-byte secret, preventing prediction without the key;
/// - fixed domain separation prefix prevents cross-phase tag collision.
pub fn derive_nonce(
    verify_key: &[u8; 32],
    seq: u64,
    cntvct: u64,
    binding: &Binding,
) -> Option<[u8; TAG_LEN]> {
    let mut domain = [0u8; 18];
    crate::obf::unmask(NONCE_DOMAIN, &mut domain);
    let seq_b = seq.to_le_bytes();
    let now_b = cntvct.to_le_bytes();
    let bind_b = binding.to_bytes();
    let res = hmac_sha256(verify_key, &[&domain, &seq_b, &now_b, &bind_b]).ok();
    crate::obf::volatile_zero(&mut domain);
    res
}

/// Extracts a positive 63-bit challenge value (`1..=i64::MAX as u64`) from the 32-byte nonce.
///
/// Always non-zero (`0` is `RET_FAIL`) with bit 63 cleared (avoiding negative Linux errno overlap).
pub fn challenge_word(nonce: &[u8; TAG_LEN]) -> u64 {
    let v = u64::from_le_bytes([
        nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7],
    ]) & 0x7FFF_FFFF_FFFF_FFFF;
    if v == 0 {
        1
    } else {
        v
    }
}

/// Computes the expected phase-2 response tag.
///
/// ```text
/// response = HMAC-SHA256(verify_key, "phaseroot/response/v1" || le64(challenge) || le32(uid))
/// ```
pub fn expected_response(verify_key: &[u8; 32], challenge: u64, uid: u32) -> Option<[u8; TAG_LEN]> {
    let mut domain = [0u8; 21];
    crate::obf::unmask(RESPONSE_DOMAIN, &mut domain);
    let ch_b = challenge.to_le_bytes();
    let uid_b = uid.to_le_bytes();
    let res = hmac_sha256(verify_key, &[&domain, &ch_b, &uid_b]).ok();
    crate::obf::volatile_zero(&mut domain);
    res
}

/// Returns whether a nonce has expired.
///
/// `now < issued` (counter wraparound) is always treated as expired (fail-closed).
pub fn is_expired(issued: u64, now: u64) -> bool {
    now < issued || now.saturating_sub(issued) > NONCE_TTL_TICKS
}

/// A single handshake slot (all fields in `.bss`, `#[repr(C)]` for stable layout).
#[repr(C)]
pub struct Slot {
    /// State word: `ST_FREE` / `ST_ISSUED`.
    ///
    /// **No `ST_GRANTED`** (full audit F6): grant state must not live on the slot—otherwise
    /// there is no reclamation path and `issue_nonce` returns `None` forever after 16 handshakes.
    /// After verification, `clear()` frees the slot immediately for reuse.
    pub state: AtomicU32,
    /// Binding: thread group ID (currently always 0; see [`Binding`]).
    pub tgid: AtomicU32,
    /// Binding: `cred->uid` (prevents replay after `execve` changes UID; full audit F8).
    pub uid: AtomicU32,
    /// Alignment padding.
    pub pad: AtomicU32,
    /// Binding: `task_struct->start_time` (prevents PID reuse).
    pub start_time: AtomicU64,
    /// `CNTVCT_EL0` timestamp when the nonce was issued (for TTL).
    pub issued_at: AtomicU64,
    /// Nonce split into 4-byte atomic words to avoid non-atomic writes in `.bss`.
    pub nonce: [AtomicU32; TAG_LEN / 4],
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

impl Slot {
    /// All-zero slot (`const`, suitable for static arrays).
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(ST_FREE),
            tgid: AtomicU32::new(0),
            uid: AtomicU32::new(0),
            pad: AtomicU32::new(0),
            start_time: AtomicU64::new(0),
            issued_at: AtomicU64::new(0),
            nonce: [const { AtomicU32::new(0) }; TAG_LEN / 4],
        }
    }

    /// Loads the nonce bytes.
    pub fn load_nonce(&self) -> [u8; TAG_LEN] {
        let mut out = [0u8; TAG_LEN];
        for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.nonce.iter()) {
            let bytes = w.load(Ordering::Acquire).to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                *dst = *src;
            }
        }
        out
    }

    /// Stores the 64-bit challenge (low 32 bits in `nonce[0]`, high 32 bits in `nonce[1]`, rest zeroed).
    pub fn store_challenge(&self, challenge: u64) {
        self.nonce[0].store(challenge as u32, Ordering::Release);
        self.nonce[1].store((challenge >> 32) as u32, Ordering::Release);
        for w in self.nonce.iter().skip(2) {
            w.store(0, Ordering::Release);
        }
    }

    /// Loads the 64-bit challenge.
    pub fn load_challenge(&self) -> u64 {
        let lo = u64::from(self.nonce[0].load(Ordering::Acquire));
        let hi = u64::from(self.nonce[1].load(Ordering::Acquire));
        lo | (hi << 32)
    }

    /// Stores the caller binding triple.
    pub fn store_binding(&self, b: &Binding) {
        self.tgid.store(b.tgid, Ordering::Release);
        self.uid.store(b.uid, Ordering::Release);
        self.start_time.store(b.start_time, Ordering::Release);
    }

    /// Checks whether the binding triple matches the current caller (blocks fd passing, PID reuse, UID switch).
    pub fn binding_matches(&self, b: &Binding) -> bool {
        self.tgid.load(Ordering::Acquire) == b.tgid
            && self.uid.load(Ordering::Acquire) == b.uid
            && self.start_time.load(Ordering::Acquire) == b.start_time
    }

    /// Clears the slot (called after verification succeeds or fails to guarantee single-use).
    pub fn clear(&self) {
        self.tgid.store(0, Ordering::Release);
        self.uid.store(0, Ordering::Release);
        self.start_time.store(0, Ordering::Release);
        self.issued_at.store(0, Ordering::Release);
        for w in self.nonce.iter() {
            w.store(0, Ordering::Release);
        }
        self.state.store(ST_FREE, Ordering::Release);
    }

    /// Claims a free slot for filling (`free -> pending`). Returns `true` when this thread owns it.
    ///
    /// The payload must be written with [`Slot::publish`] and only then becomes observable: a
    /// concurrent `verify_response` never sees `ST_ISSUED` with a half-written binding, challenge, or
    /// timestamp. Hooks run on arbitrary CPUs, so publishing before filling is a check-then-use race.
    pub fn begin_fill(&self) -> bool {
        self.state
            .compare_exchange(ST_FREE, ST_PENDING, Ordering::Acquire, Ordering::Acquire)
            .is_ok()
    }

    /// Writes the payload and publishes it (`pending -> issued`, release).
    ///
    /// The caller must own the slot (see [`Slot::begin_fill`]). The release store pairs with the
    /// acquire load in `verify_response`, so every field written above is visible to the reader that
    /// observes `ST_ISSUED`.
    pub fn publish(&self, b: &Binding, issued_at: u64, challenge: u64) {
        self.store_binding(b);
        self.issued_at.store(issued_at, Ordering::Release);
        self.store_challenge(challenge);
        self.state.store(ST_ISSUED, Ordering::Release);
    }

    /// Claims a free slot and publishes a complete payload in one step.
    pub fn claim_with(&self, b: &Binding, issued_at: u64, challenge: u64) -> bool {
        if !self.begin_fill() {
            return false;
        }
        self.publish(b, issued_at, challenge);
        true
    }

    /// Frees an expired issued slot for reuse (`issued -> free`).
    ///
    /// Only the state word is CASed: the stale payload is unreachable because every reader keys on
    /// `ST_ISSUED`, and the next claimer overwrites all of it. Writing the fields here would race
    /// with a claimer that already won the slot on another CPU and wipe its fresh payload.
    ///
    /// Residual window: expiry is inspected before the CAS, so a slot that is cleared and re-claimed
    /// by a third CPU in between can be freed again here. The consequence is a lost nonce (phase 1
    /// is retried, phase 2 rejects), never a grant; closing it needs a generation counter, and `State`
    /// has no spare word (its size is fixed by `shared_abi::RUNTIME_STATE_BYTES`).
    pub fn reap_if_expired(&self, now: u64) -> bool {
        self.state.load(Ordering::Acquire) == ST_ISSUED
            && is_expired(self.issued_at.load(Ordering::Acquire), now)
            && self
                .state
                .compare_exchange(ST_ISSUED, ST_FREE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    /// Revokes an issued slot (`issued -> free`) without touching the payload.
    ///
    /// Same reasoning as [`Slot::reap_if_expired`]: a concurrent claimer may already own the slot, so
    /// the revocation is a single CAS on the state word and nothing else.
    pub fn revoke(&self) -> bool {
        self.state
            .compare_exchange(ST_ISSUED, ST_FREE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Session table capacity (one entry per open handle).
pub const SESSION_COUNT: usize = 16;

/// Session state: free.
pub const SESS_FREE: u32 = 0;
/// Session state: claiming or final clearing in progress (fields exclusively owned).
pub const SESS_PENDING: u32 = 1;
/// Session state: active (handle open). Upper bits hold the in-flight ioctl refcount.
pub const SESS_OPEN: u32 = 2;
/// Session state: revocation requested while ioctls are in flight; last exiting caller clears.
pub const SESS_CLOSING: u32 = 3;
/// Low 2-bit mask selecting the lifecycle state.
pub const SESS_STATE_MASK: u32 = 3;
/// Increment representing one in-flight `dispatch_cmd` invocation.
const SESS_INFLIGHT_ONE: u32 = 4;

/// An established session corresponding to an open handle.
///
/// **Separate from [`Slot`]** (Round 13 audit Q3.2): `Slot` is cleared immediately after
/// verification (single-use to avoid leaking all 16 slots), whereas a session lives until
/// the handle is closed. `anon_inode_getfd`'s `priv` pointer points to this entry.
///
/// The `release` callback may execute in **another task's context** (whichever task drops
/// the last reference), so `release` only performs cleanup and **never checks binding**.
#[repr(C)]
pub struct Session {
    /// State word: `SESS_FREE` / `SESS_PENDING` / `SESS_OPEN`.
    pub state: AtomicU32,
    /// Binding: thread group ID (currently always 0; see [`Binding`]).
    pub tgid: AtomicU32,
    /// Binding: `cred->uid`.
    pub uid: AtomicU32,
    /// Transient elevation state (0 = normal, 1 = elevated).
    pub elevated: AtomicU32,
    /// Binding: `task_struct->start_time` (prevents PID reuse).
    pub start_time: AtomicU64,
    /// Monotonically increasing session ID (for audit/log correlation).
    pub session_id: AtomicU64,
    /// Original `uid` before elevation (for restoration).
    pub orig_uid: AtomicU32,
    /// Original `gid` before elevation (for restoration).
    pub orig_gid: AtomicU32,
    /// Original `cap_permitted` before elevation.
    pub orig_cap_prm: AtomicU64,
    /// Original `cap_effective` before elevation.
    pub orig_cap_eff: AtomicU64,
    /// Original `cap_bset` before elevation.
    pub orig_cap_bset: AtomicU64,
    /// Original `cred_security->osid` before elevation.
    pub orig_osid: AtomicU32,
    /// Original `cred_security->sid` before elevation.
    pub orig_sid: AtomicU32,
    /// Original `cred->securebits` before elevation.
    pub orig_securebits: AtomicU32,
    /// Original seccomp state before elevation (low 16 bits = `seccomp.mode`, bit 31 = `TIF_SECCOMP`).
    pub orig_seccomp: AtomicU32,
}

impl Session {
    /// All-zero session (`const`).
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(SESS_FREE),
            tgid: AtomicU32::new(0),
            uid: AtomicU32::new(0),
            elevated: AtomicU32::new(0),
            start_time: AtomicU64::new(0),
            session_id: AtomicU64::new(0),
            orig_uid: AtomicU32::new(0),
            orig_gid: AtomicU32::new(0),
            orig_cap_prm: AtomicU64::new(0),
            orig_cap_eff: AtomicU64::new(0),
            orig_cap_bset: AtomicU64::new(0),
            orig_osid: AtomicU32::new(0),
            orig_sid: AtomicU32::new(0),
            orig_securebits: AtomicU32::new(0),
            orig_seccomp: AtomicU32::new(0),
        }
    }

    /// Claims a free session entry and stores the binding (two-phase commit).
    ///
    /// Phase 1: CAS from `FREE` to `PENDING` (blocks concurrent `claim`s on this slot).
    /// Phase 2: populate fields, then release-store `OPEN`.
    ///
    /// Returns `true` on success; `false` if already taken.
    /// Atomically clears every data field except `state` (caller must hold `SESS_PENDING`).
    #[inline(never)]
    fn clear_fields_atomic(&self) {
        self.tgid.store(0, Ordering::Relaxed);
        self.uid.store(0, Ordering::Relaxed);
        self.elevated.store(0, Ordering::Relaxed);
        self.start_time.store(0, Ordering::Relaxed);
        self.session_id.store(0, Ordering::Relaxed);
        self.orig_uid.store(0, Ordering::Relaxed);
        self.orig_gid.store(0, Ordering::Relaxed);
        self.orig_cap_prm.store(0, Ordering::Relaxed);
        self.orig_cap_eff.store(0, Ordering::Relaxed);
        self.orig_cap_bset.store(0, Ordering::Relaxed);
        self.orig_osid.store(0, Ordering::Relaxed);
        self.orig_sid.store(0, Ordering::Relaxed);
        self.orig_securebits.store(0, Ordering::Relaxed);
        self.orig_seccomp.store(0, Ordering::Relaxed);
    }

    /// Claims a free session slot and binds it to `b` with `session_id`.
    pub fn claim(&self, b: &Binding, session_id: u64) -> bool {
        if self
            .state
            .compare_exchange(
                SESS_FREE,
                SESS_PENDING,
                Ordering::Acquire,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        self.clear_fields_atomic();
        self.tgid.store(b.tgid, Ordering::Relaxed);
        self.uid.store(b.uid, Ordering::Relaxed);
        self.start_time.store(b.start_time, Ordering::Relaxed);
        self.session_id.store(session_id, Ordering::Relaxed);
        self.orig_uid.store(b.uid, Ordering::Relaxed);
        self.state.store(SESS_OPEN, Ordering::Release);
        true
    }

    /// Rolls back a session entry (called when `anon_inode_getfd` fails).
    pub fn rollback(&self) {
        self.release();
    }

    /// Checks whether the session binding matches the current caller.
    pub fn binding_matches(&self, b: &Binding) -> bool {
        (self.state.load(Ordering::Acquire) & SESS_STATE_MASK) == SESS_OPEN
            && self.tgid.load(Ordering::Acquire) == b.tgid
            && self.uid.load(Ordering::Acquire) == b.uid
            && self.start_time.load(Ordering::Acquire) == b.start_time
    }

    /// Acquires one in-flight ioctl reference if the session is `SESS_OPEN` and matches `b`.
    pub fn try_acquire(&self, b: &Binding) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & SESS_STATE_MASK) != SESS_OPEN {
                return false;
            }
            let Some(next) = cur.checked_add(SESS_INFLIGHT_ONE) else {
                return false;
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(obs) => cur = obs,
            }
        }
        if self.tgid.load(Ordering::Acquire) == b.tgid
            && self.uid.load(Ordering::Acquire) == b.uid
            && self.start_time.load(Ordering::Acquire) == b.start_time
        {
            true
        } else {
            self.release_inflight();
            false
        }
    }

    /// Shared transition loop for `release` (`is_inflight = false`) and `release_inflight` (`true`).
    #[inline(never)]
    fn release_step(&self, is_inflight: bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let next = if is_inflight {
                if cur < SESS_INFLIGHT_ONE {
                    return;
                }
                if cur == (SESS_CLOSING | SESS_INFLIGHT_ONE) {
                    SESS_PENDING
                } else {
                    cur - SESS_INFLIGHT_ONE
                }
            } else {
                if (cur & SESS_STATE_MASK) != SESS_OPEN {
                    return;
                }
                if cur == SESS_OPEN {
                    SESS_PENDING
                } else {
                    (cur & !SESS_STATE_MASK) | SESS_CLOSING
                }
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    if next == SESS_PENDING {
                        self.clear_fields_atomic();
                        self.state.store(SESS_FREE, Ordering::Release);
                    }
                    return;
                }
                Err(obs) => cur = obs,
            }
        }
    }

    /// Drops one in-flight ioctl reference; last caller exiting a `SESS_CLOSING` session clears it.
    pub fn release_inflight(&self) {
        self.release_step(true);
    }

    /// Releases or marks closing the session entry without spinning (safe under self-revoke).
    pub fn release(&self) {
        self.release_step(false);
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// Device-specific layout of `struct file_operations` (**never apply a generic table**).
///
/// Derived from the target device image by `patch-engine::insn` (`notes/OFFSETS.md`):
/// `unlocked_ioctl` = `0x48`, `release` = `0x78`, `compat_ioctl` = `0x50`.
///
/// Must be **constructed at runtime in writable memory** (Round 13 audit Q1.1): `.data`/`.bss`
/// inside the code cave are read-only pages, and manual PC-relative math fails because table
/// entries must be **absolute addresses** while the cave has no boot-time relocations. Callback
/// addresses are computed at runtime via PC-relative `adr` and written here.
///
/// **Table size is 0x108 bytes** (Round 14 audit bug 4): actual kernel `sizeof(struct file_operations)`
/// is 264 bytes (`pipefifo_fops`/`memory_fops`/`null_fops` all span 0x108 to the next symbol).
/// Sizing it to only 0x80 bytes would cause `f_op->fsync` to read `nonce_seq`, `fasync` to read
/// `session_seq`, and `lock` to read `last_nonce`—an `fsync(fd)` or `fcntl(fd, F_SETFL, O_ASYNC)`
/// would then jump to those values as function pointers.
#[repr(C)]
pub struct FileOps {
    /// Raw table storage (8-byte aligned, covering the first 0x160 bytes of `struct file_operations`).
    pub raw: [AtomicU64; 44],
}

impl FileOps {
    /// Table size (first 0x160 bytes of `struct file_operations`, covering Linux 5.10–6.18+).
    pub const SIZE: usize = 0x160;

    /// `owner` slot offset (must be 0).
    pub const OWNER: usize = 0x00;
    /// `unlocked_ioctl` slot offset.
    pub const UNLOCKED_IOCTL: usize = 0x48;
    /// `compat_ioctl` slot offset.
    pub const COMPAT_IOCTL: usize = 0x50;
    /// `release` slot offset.
    pub const RELEASE: usize = 0x78;

    /// All-zero table (`const`).
    pub const fn new() -> Self {
        Self {
            raw: [const { AtomicU64::new(0) }; 44],
        }
    }

    /// Writes a slot entry atomically.
    ///
    /// # Safety
    ///
    /// `off` must be a multiple of 8 and `< Self::SIZE`; `value` must be a valid function pointer or 0.
    pub unsafe fn set(&self, off: usize, value: u64) {
        if let Some(slot) = self.raw.get(off / 8) {
            slot.store(value, Ordering::Release);
        }
    }

    /// Reads a slot entry atomically.
    pub fn get(&self, off: usize) -> u64 {
        self.raw
            .get(off / 8)
            .map_or(0, |s| s.load(Ordering::Acquire))
    }
}

impl Default for FileOps {
    fn default() -> Self {
        Self::new()
    }
}

/// Backoff window in `CNTVCT_EL0` ticks between boot-replay retries when `/data` is not ready yet.
///
/// `1 << 26` ticks is ~3.5 s at 19.2 MHz and ~2.7 s at 25 MHz, avoiding per-open storms on a
/// factory-reset `/data` while still retrying promptly once `/data/adb/phaseroot/*` becomes visible.
pub const REPLAY_BACKOFF_TICKS: u64 = 1 << 26;

/// Boot-replay throttle and single-flight gate stored in the writable scratch tail.
#[repr(C, align(8))]
pub struct BootReplayCtl {
    /// `CNTVCT_EL0` timestamp before which throttled `/data/` opens skip replay (`0` = immediate).
    pub next_try_cntvct: AtomicU64,
    /// Non-zero while a replay pass is currently executing on any CPU (`0` = idle).
    pub busy: AtomicU32,
    /// Alignment padding.
    pub pad: AtomicU32,
}

impl BootReplayCtl {
    /// Size of this control block in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// All-zero control block (`const`).
    pub const fn new() -> Self {
        Self {
            next_try_cntvct: AtomicU64::new(0),
            busy: AtomicU32::new(0),
            pad: AtomicU32::new(0),
        }
    }

    /// Returns whether a throttled replay attempt must be skipped right now.
    pub fn is_throttled_or_busy(&self, now: u64) -> bool {
        if self.busy.load(Ordering::Acquire) != 0 {
            return true;
        }
        let next = self.next_try_cntvct.load(Ordering::Acquire);
        next != 0 && now < next && next.saturating_sub(now) <= REPLAY_BACKOFF_TICKS
    }

    /// Tries to enter a throttled replay pass at counter time `now`.
    pub fn try_enter_throttled(&self, now: u64) -> bool {
        if self.is_throttled_or_busy(now) {
            return false;
        }
        if self
            .busy
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.next_try_cntvct
            .store(now.saturating_add(REPLAY_BACKOFF_TICKS), Ordering::Release);
        true
    }

    /// Tries to enter an immediate replay pass (bypassing backoff, for explicit `su` entry opens).
    pub fn try_enter_immediate(&self) -> bool {
        self.busy
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Releases the single-flight ownership acquired by [`Self::try_enter_throttled`] or
    /// [`Self::try_enter_immediate`].
    pub fn leave(&self) {
        self.busy.store(0, Ordering::Release);
    }
}

impl Default for BootReplayCtl {
    fn default() -> Self {
        Self::new()
    }
}

/// Complete mutable state of the handshake state machine.
///
/// **Not stored in the payload's `.data`/`.bss`** (which are read-only executable pages):
/// the caller allocates an instance in the writable region (`[init_pg_end, _end)`) and passes
/// a reference. Initial values act as a read-only template in the cave and are copied to the
/// writable region on first use.
///
/// Fixed `#[repr(C)]` layout; the injector verifies writable region capacity against [`State::SIZE`].
#[repr(C)]
pub struct State {
    /// Sentinel magic: `MAGIC ^ cookie` (cookie generated per-build by the injector).
    /// Zero when uninitialized; `MAGIC ^ cookie` once initialized.
    /// XORed rather than stored verbatim to avoid a static magic byte pattern in memory.
    pub magic: AtomicU64,
    /// Handshake slot table (16 entries, cleared immediately after verification).
    pub slots: [Slot; SLOT_COUNT],
    /// Session table (16 entries, alive until handle close).
    pub sessions: [Session; SESSION_COUNT],
    /// Runtime-constructed `file_operations` (passed as `fops` to `anon_inode_getfd`).
    pub fops: FileOps,
    /// Monotonically increasing nonce sequence number.
    pub nonce_seq: AtomicU64,
    /// Monotonically increasing session ID.
    pub session_seq: AtomicU64,
    /// Most recently issued nonce (low 64 bits).
    pub last_nonce: AtomicU64,
    /// Most recent verification result (0 = rejected, 1 = granted).
    pub last_granted: AtomicU64,
    /// Runtime-reconstructed kernel image base (used by ioctl callbacks to resolve symbols).
    pub kernel_base: AtomicU64,
    /// Kernel-domain SELinux policy readiness flag (0 = uninitialized, 1 = ready).
    pub sepolicy_ready: AtomicU64,
    /// `CNTVCT_EL0` reading at initialization (counter reset/rollback across warm reboot triggers re-init).
    pub boot_cntvct: AtomicU64,
    /// Allowlist of application UIDs permitted to use the su channel (0 = free slot).
    pub allowed_uids: [AtomicU32; POLICY_UID_SLOTS],
    /// Captured built-in privileged kernel domain SID (`0` = not yet captured) for stateless `avc_denied` allow.
    pub kernel_sid: AtomicU32,
    /// Subject UIDs being served the su emulation this boot (0 = free slot).
    ///
    /// An unauthorized subject that reaches the su entry gets the emulation entry instead of a denial, and this
    /// table is how the kernel remembers that decision: the subject keeps a plausible root-shaped view
    /// instead of a visible refusal, while nothing on the privileged path changes.
    pub emulated_uids: [AtomicU32; EMULATED_SLOTS],
    /// Subjects denied the real management tree even though they may use the su channel (0 = free).
    ///
    /// Tree visibility is deliberately decoupled from su authorization: an operator identity that is
    /// convenient for running su (a shell) should not also hand every process of that uid the module
    /// list, and a detector that runs there has no business reading the framework at all.
    pub tree_denied_uids: [AtomicU32; TREE_DENY_SLOTS],
    /// SMP initialization mutex tag for stale/init State zeroing (0 = unlocked).
    pub init_lock: AtomicU32,
    /// Whether the su allowlist has been authoritatively established this boot (0 = not yet).
    ///
    /// This is the lazy-replay gate, and it exists because an **empty table is not a gate**: the
    /// operator revoking the last grant leaves the table empty, exactly like a boot on which the
    /// replay has not run yet. Re-reading the derived allowlist in that first state is how a stale
    /// file resurrects an authorization the owner just revoked. Only the never-applied state may
    /// read the file; once the table has been established, an empty table is a decision, not a gap.
    pub allow_applied: AtomicU64,
    /// Whether the controlled-view table has been established this boot (0 = not yet).
    pub view_applied: AtomicU64,
    /// Whether the tree-deny table has been established this boot (0 = not yet).
    pub tree_applied: AtomicU64,
    /// Whether the tree-deny table could not be established this boot (nonzero = unavailable).
    ///
    /// The tree-deny table restricts by *inclusion*: a subject missing from it is treated as
    /// unrestricted. So "the table could not be read" is not a neutral state - it silently widens
    /// access. This flag lets the access check answer conservatively instead.
    pub tree_unavailable: AtomicU64,
    /// Stateless cross-domain AVC allowlist: packed `(ssid << 32) | tsid` pairs (`0` = free).
    pub avc_allow_rules: [AtomicU64; AVC_ALLOW_SLOTS],
}

/// Maximum number of stateless cross-domain `(ssid, tsid)` AVC allowlist pairs.
pub const AVC_ALLOW_SLOTS: usize = 16;

/// Number of KGSL GPU context/timeline ownership slots (context IDs 1..=200, timelines 1..=255).
pub const KGSL_OWNER_SLOTS: usize = 512;

/// Runtime SVE kernel extension feature flag: KGSL exact-cmd + sysfs telemetry isolation.
pub const SVE_FEAT_KGSL: u32 = 1 << 0;
/// Runtime SVE kernel extension feature flag: protected-PID cross-syscall consistency
/// (`/proc/<pid>`, `clock_gettime/getres`, `kill/tgkill`, `pidfd_open`, `getpgid/getsid`,
/// the `sched_*` query family, `prlimit64`, `rt_sigqueueinfo` and the central `find_task_by_vpid`
/// lookup).
pub const SVE_FEAT_PID_CLOCK: u32 = 1 << 1;
/// Removed feature bit: the `binder_transaction` OEM guard hook was removed because it was an
/// always-installed, detector-visible fingerprint (MK-10) for a default-off capability. The bit
/// stays in the ABI mask so older `sve.conf` / `sve.ext` files remain parseable; setting it is inert.
pub const SVE_FEAT_OEM_BINDER: u32 = 1 << 2;
/// Bitmask of all known runtime SVE kernel extension feature flags.
pub const SVE_FEAT_KNOWN_MASK: u32 = SVE_FEAT_KGSL | SVE_FEAT_PID_CLOCK | SVE_FEAT_OEM_BINDER;

/// Capacity of the primary protected-PID/TID table inside [`SveRuntimeExt`].
pub const HIDDEN_PID_SLOTS: usize = 53;

/// Number of `AtomicU64` words in the page-2 4,096-bit PID/TID Bloom filter (`512 B`).
pub const PID_BLOOM_WORDS: usize = 64;

/// Start of the primary-user Android app UID range covered by the O(1) bitmap.
pub const APP_UID_BASE: u32 = 10_000;

/// Number of `AtomicU64` words in each O(1) app UID bitmap (`160 * 64 = 10,240` UIDs).
pub const APP_UID_BITMAP_WORDS: usize = 160;

/// Total number of primary-user Android app UIDs covered by the O(1) bitmap (`10000..=20239`).
pub const APP_UID_BITMAP_BITS: usize = APP_UID_BITMAP_WORDS * 64;

/// Capacity of each overflow UID table (multi-user / clone / platform UIDs) inside [`SveUidExtTable`].
pub const SVE_UID_OVERFLOW_SLOTS: usize = 64;

/// Capacity of the extended protected-PID/TID table inside [`SveUidExtTable`].
pub const HIDDEN_PID_EXT_SLOTS: usize = 128;

/// Atomically zeroes every slot in an `AtomicU32` slice.
#[inline(never)]
pub(crate) fn zero_u32_slice(slots: &[AtomicU32]) {
    for s in slots.iter() {
        s.store(0, Ordering::Release);
    }
}

/// Atomically zeroes every slot in an `AtomicU64` slice.
#[inline(never)]
pub(crate) fn zero_u64_slice(slots: &[AtomicU64]) {
    for s in slots.iter() {
        s.store(0, Ordering::Release);
    }
}

/// Linear membership scan shared by all fixed-capacity `AtomicU32` tables (`0` = empty slot).
#[inline(never)]
pub(crate) fn u32_table_contains(slots: &[AtomicU32], val: u32) -> bool {
    val != 0 && slots.iter().any(|s| s.load(Ordering::Acquire) == val)
}

/// Shared add/remove helper for fixed-capacity `AtomicU32` tables (`0` = empty slot).
#[inline(never)]
pub(crate) fn u32_table_update(slots: &[AtomicU32], val: u32, on: bool) -> bool {
    if val == 0 {
        return false;
    }
    if on {
        if u32_table_contains(slots, val) {
            return true;
        }
        for s in slots.iter() {
            if s.compare_exchange(0, val, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
        false
    } else {
        for s in slots.iter() {
            let _ = s.compare_exchange(val, 0, Ordering::AcqRel, Ordering::Acquire);
        }
        true
    }
}

/// Unified O(1) bitmap read/write helper for primary-user Android app UIDs (`10000..=20239`).
/// When `write == false`, returns whether the bit is set; when `write == true`, returns whether
/// `uid` fell inside the bitmap range.
#[inline(never)]
pub(crate) fn bitmap_op(words: &[AtomicU64], uid: u32, write: bool, on: bool) -> bool {
    let Some(idx) = uid.checked_sub(APP_UID_BASE) else {
        return false;
    };
    let Some(w) = words.get((idx / 64) as usize) else {
        return false;
    };
    let mask = 1u64 << (idx & 63);
    if !write {
        return (w.load(Ordering::Acquire) & mask) != 0;
    }
    if on {
        w.fetch_or(mask, Ordering::AcqRel);
    } else {
        w.fetch_and(!mask, Ordering::AcqRel);
    }
    true
}

/// Tests or sets `pid` inside the 4,096-bit page-2 PID/TID Bloom filter.
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn bloom4k_op(words: &[AtomicU64; PID_BLOOM_WORDS], pid: u32, set: bool) -> bool {
    if pid == 0 {
        return false;
    }
    let (b1, b2) = (
        (pid.wrapping_mul(0x9E37_79B1) >> 20) as usize,
        (pid.wrapping_mul(0x85EB_CA6B) >> 20) as usize,
    );
    let m1 = 1u64 << (b1 & 63);
    let m2 = 1u64 << (b2 & 63);
    let (Some(w1), Some(w2)) = (words.get(b1 / 64), words.get(b2 / 64)) else {
        return false;
    };
    if set {
        w1.fetch_or(m1, Ordering::AcqRel);
        w2.fetch_or(m2, Ordering::AcqRel);
        true
    } else {
        (w1.load(Ordering::Acquire) & m1) != 0 && (w2.load(Ordering::Acquire) & m2) != 0
    }
}

/// Compact runtime state for SVE kernel extensions, placed at page-0 tail (`scratch_rva + 3856`)
/// between [`BootReplayCtl`] and page 1 ([`KgslTable`]). Total size is strictly `240 B`.
#[repr(C, align(8))]
pub struct SveRuntimeExt {
    /// Bitmask of enabled `SVE_FEAT_*` features (`0` = all disabled).
    pub feat_flags: AtomicU32,
    /// Cold-boot `sve.ext` replay gate (`0` = not yet established, `1` = established).
    pub ext_applied: AtomicU32,
    /// Cached `struct file_operations *` of `/dev/kgsl*` for O(1) `vfs_ioctl` device checks.
    pub kgsl_fops: AtomicU64,
    /// 64-bit Bloom filter (also acts as non-empty fast gate when page-2 4,096-bit Bloom is active).
    pub hidden_pid_bloom: AtomicU64,
    /// Bounded spin lock serializing PID/TID mutations and Bloom rebuilds (`0` = unlocked).
    pub pid_lock: AtomicU32,
    /// Protected PIDs/TIDs hidden consistently from `/proc/<pid>` and cross-PID probes (`0` = free).
    pub hidden_pids: [AtomicU32; HIDDEN_PID_SLOTS],
}

const _: () = assert!(SveRuntimeExt::SIZE == 240);

impl SveRuntimeExt {
    /// Size of this extension block in bytes (240 B).
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Empty default extension block.
    pub const fn new() -> Self {
        Self {
            feat_flags: AtomicU32::new(0),
            ext_applied: AtomicU32::new(0),
            kgsl_fops: AtomicU64::new(0),
            hidden_pid_bloom: AtomicU64::new(0),
            pid_lock: AtomicU32::new(0),
            hidden_pids: [const { AtomicU32::new(0) }; HIDDEN_PID_SLOTS],
        }
    }

    /// Computes the 2-bit Bloom filter mask for `pid`.
    #[inline]
    pub const fn pid_bloom_mask(pid: u32) -> u64 {
        let h = pid.wrapping_mul(0x9E37_79B1);
        (1u64 << (h >> 26)) | (1u64 << ((h >> 20) & 63))
    }

    /// Fast O(1) Bloom check: returns `false` when `pid` is definitely not protected.
    #[inline]
    pub fn bloom_might_contain(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let b = self.hidden_pid_bloom.load(Ordering::Acquire);
        if b == 0 {
            return false;
        }
        let m = Self::pid_bloom_mask(pid);
        (b & m) == m
    }

    /// Returns whether any protected PID/TID is currently registered in the Bloom filter.
    #[inline]
    pub fn has_hidden_pids(&self) -> bool {
        self.hidden_pid_bloom.load(Ordering::Acquire) != 0
    }

    /// Sets the Bloom filter mask verbatim (used when rebuilding after removal).
    pub fn set_bloom(&self, mask: u64) {
        self.hidden_pid_bloom.store(mask, Ordering::Release);
    }

    /// Adds bits for `pid` into the Bloom filter.
    pub fn or_bloom(&self, pid: u32) {
        if pid != 0 {
            self.hidden_pid_bloom
                .fetch_or(Self::pid_bloom_mask(pid), Ordering::AcqRel);
        }
    }

    /// Returns the cached `/dev/kgsl*` `struct file_operations *` (`0` = not yet cached).
    #[inline]
    pub fn kgsl_fops(&self) -> u64 {
        self.kgsl_fops.load(Ordering::Acquire)
    }

    /// Caches the verified `/dev/kgsl*` `struct file_operations *`.
    pub fn set_kgsl_fops(&self, ptr: u64) {
        self.kgsl_fops.store(ptr, Ordering::Release);
    }

    /// Replaces the enabled feature bitmask (masked to [`SVE_FEAT_KNOWN_MASK`]) and closes the
    /// cold-boot replay gate.
    pub fn set_feat_flags(&self, flags: u32) {
        self.feat_flags
            .store(flags & SVE_FEAT_KNOWN_MASK, Ordering::Release);
        self.mark_ext_applied();
    }

    /// Returns whether `sve.ext` has been authoritatively established this boot.
    pub fn ext_applied(&self) -> bool {
        self.ext_applied.load(Ordering::Acquire) != 0
    }

    /// Marks `sve.ext` as authoritatively established this boot (idempotent).
    pub fn mark_ext_applied(&self) {
        self.ext_applied.store(1, Ordering::Release);
    }

    /// Returns the currently enabled feature bitmask.
    pub fn feat_flags(&self) -> u32 {
        self.feat_flags.load(Ordering::Acquire) & SVE_FEAT_KNOWN_MASK
    }

    /// Returns whether a feature bit is currently enabled.
    pub fn has_feat(&self, bit: u32) -> bool {
        (self.feat_flags.load(Ordering::Acquire) & bit) != 0
    }

    /// Recomputes the Bloom filter bitmask across the primary `hidden_pids` table.
    pub fn primary_bloom_mask(&self) -> u64 {
        let mut mask = 0u64;
        for slot in self.hidden_pids.iter() {
            let p = slot.load(Ordering::Acquire);
            if p != 0 {
                mask |= Self::pid_bloom_mask(p);
            }
        }
        mask
    }

    /// Returns whether `pid` is currently protected (`pid == 0` is always `false`).
    pub fn is_hidden_pid(&self, pid: u32) -> bool {
        self.bloom_might_contain(pid) && u32_table_contains(&self.hidden_pids, pid)
    }

    /// Adds or removes `pid` in the primary table and updates the Bloom filter.
    #[cfg(test)]
    pub fn set_hidden_pid(&self, pid: u32, hide: bool) -> bool {
        let ok = u32_table_update(&self.hidden_pids, pid, hide);
        if ok {
            if hide {
                self.or_bloom(pid);
            } else {
                self.set_bloom(self.primary_bloom_mask());
            }
        }
        ok
    }

    /// Clears all protected PID slots and resets the Bloom filter to zero.
    #[cfg(test)]
    pub fn clear_hidden_pids(&self) {
        zero_u32_slice(&self.hidden_pids);
        self.hidden_pid_bloom.store(0, Ordering::Release);
    }

    /// Returns the number of active protected PID entries.
    pub fn hidden_pid_count(&self) -> usize {
        self.hidden_pids
            .iter()
            .filter(|slot| slot.load(Ordering::Acquire) != 0)
            .count()
    }
}

impl Default for SveRuntimeExt {
    fn default() -> Self {
        Self::new()
    }
}

/// Page-2 SVE extension tables (`scratch_rva + 8192`, total `4,096 B`).
///
/// Combines O(1) atomic bitmaps covering all primary-user Android app UIDs (`10000..=20239`),
/// 64-slot overflow arrays for multi-user/clone/platform UIDs, 128 extended protected PID/TID
/// slots (53 + 128 = 181 total), and a 4,096-bit Bloom filter (~0.72% false-positive rate at
/// full 181-entry capacity). Automatically enabled on kernels with >= 12,288 B scratch.
#[repr(C, align(8))]
pub struct SveUidExtTable {
    /// O(1) `tree.deny` bitmap for primary-user app UIDs (`10000..=20239`).
    pub tree_app_bitmap: [AtomicU64; APP_UID_BITMAP_WORDS],
    /// O(1) `view.uids` bitmap for primary-user app UIDs (`10000..=20239`).
    pub view_app_bitmap: [AtomicU64; APP_UID_BITMAP_WORDS],
    /// Overflow `tree.deny` UIDs outside the primary bitmap (0 = free slot).
    pub tree_overflow_uids: [AtomicU32; SVE_UID_OVERFLOW_SLOTS],
    /// Overflow `view.uids` UIDs outside the primary bitmap (0 = free slot).
    pub view_overflow_uids: [AtomicU32; SVE_UID_OVERFLOW_SLOTS],
    /// Extended protected PID/TID slots (0 = free slot).
    pub hidden_pids_ext: [AtomicU32; HIDDEN_PID_EXT_SLOTS],
    /// 4,096-bit Bloom filter covering primary (53) and extended (128) protected PID/TID slots.
    pub pid_bloom: [AtomicU64; PID_BLOOM_WORDS],
}

const _: () = assert!(SveUidExtTable::SIZE == 4096);

impl SveUidExtTable {
    /// Size of the page-2 extension table block in bytes (4,096 B).
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Empty page-2 extension table.
    pub const fn new() -> Self {
        Self {
            tree_app_bitmap: [const { AtomicU64::new(0) }; APP_UID_BITMAP_WORDS],
            view_app_bitmap: [const { AtomicU64::new(0) }; APP_UID_BITMAP_WORDS],
            tree_overflow_uids: [const { AtomicU32::new(0) }; SVE_UID_OVERFLOW_SLOTS],
            view_overflow_uids: [const { AtomicU32::new(0) }; SVE_UID_OVERFLOW_SLOTS],
            hidden_pids_ext: [const { AtomicU32::new(0) }; HIDDEN_PID_EXT_SLOTS],
            pid_bloom: [const { AtomicU64::new(0) }; PID_BLOOM_WORDS],
        }
    }

    /// Whether `uid` is present in the page-2 `tree.deny` (`is_view=false`) or `view.uids` (`is_view=true`) table.
    #[inline(never)]
    pub fn contains_uid(&self, is_view: bool, uid: u32) -> bool {
        if uid == 0 {
            return false;
        }
        let (bm, ov) = if is_view {
            (&self.view_app_bitmap, &self.view_overflow_uids)
        } else {
            (&self.tree_app_bitmap, &self.tree_overflow_uids)
        };
        if (APP_UID_BASE..APP_UID_BASE + APP_UID_BITMAP_BITS as u32).contains(&uid) {
            bitmap_op(bm, uid, false, false)
        } else {
            u32_table_contains(ov, uid)
        }
    }

    /// Adds or removes `uid` in the page-2 `tree.deny` (`is_view=false`) or `view.uids` (`is_view=true`) table.
    #[inline(never)]
    pub fn set_uid(&self, is_view: bool, uid: u32, on: bool) -> bool {
        if uid == 0 {
            return false;
        }
        let (bm, ov) = if is_view {
            (&self.view_app_bitmap, &self.view_overflow_uids)
        } else {
            (&self.tree_app_bitmap, &self.tree_overflow_uids)
        };
        if bitmap_op(bm, uid, true, on) {
            true
        } else {
            u32_table_update(ov, uid, on)
        }
    }

    /// Whether `uid` is present in the page-2 `tree.deny` bitmap or overflow table.
    #[inline(always)]
    pub fn is_tree_denied(&self, uid: u32) -> bool {
        self.contains_uid(false, uid)
    }

    /// Adds or removes `uid` in the page-2 `tree.deny` bitmap or overflow table.
    #[inline(always)]
    pub fn set_tree_denied(&self, uid: u32, denied: bool) -> bool {
        self.set_uid(false, uid, denied)
    }

    /// Whether `uid` is present in the page-2 `view.uids` bitmap or overflow table.
    #[inline(always)]
    pub fn is_emulated_uid(&self, uid: u32) -> bool {
        self.contains_uid(true, uid)
    }

    /// Adds or removes `uid` in the page-2 `view.uids` bitmap or overflow table.
    #[inline(always)]
    pub fn set_view_uid(&self, uid: u32, on: bool) -> bool {
        self.set_uid(true, uid, on)
    }

    /// Whether `pid` is present in the extended protected PID/TID table.
    pub fn is_hidden_pid(&self, pid: u32) -> bool {
        u32_table_contains(&self.hidden_pids_ext, pid)
    }

    /// Adds or removes `pid` in the extended protected PID/TID table.
    pub fn set_hidden_pid(&self, pid: u32, hide: bool) -> bool {
        u32_table_update(&self.hidden_pids_ext, pid, hide)
    }

    /// Clears every entry in the extended protected PID/TID table.
    pub fn clear_hidden_pids(&self) {
        zero_u32_slice(&self.hidden_pids_ext);
    }

    /// Computes the Bloom filter bitmask across the extended protected PID/TID table.
    pub fn ext_bloom_mask(&self) -> u64 {
        let mut mask = 0u64;
        for s in self.hidden_pids_ext.iter() {
            let p = s.load(Ordering::Acquire);
            if p != 0 {
                mask |= SveRuntimeExt::pid_bloom_mask(p);
            }
        }
        mask
    }

    /// Number of active entries in the extended protected PID/TID table.
    pub fn hidden_pid_count(&self) -> usize {
        self.hidden_pids_ext
            .iter()
            .filter(|s| s.load(Ordering::Acquire) != 0)
            .count()
    }

    /// Clears every UID entry in both bitmaps and both overflow tables.
    pub fn clear_all(&self) {
        zero_u64_slice(&self.tree_app_bitmap);
        zero_u64_slice(&self.view_app_bitmap);
        zero_u32_slice(&self.tree_overflow_uids);
        zero_u32_slice(&self.view_overflow_uids);
    }
}

impl Default for SveUidExtTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Cross-process KGSL GPU ownership table (stored at `scratch_rva + 4096`, outside `State`).
///
/// Each entry records the owning process `tgid` for a KGSL draw context or timeline id
/// (`0` = unowned/free). Tracking and enforcement close the cross-process slot-probing vector
/// where unprivileged callers check every context slot 1..=200 to observe parasitic overlays.
#[repr(C)]
pub struct KgslTable {
    /// `drawctxt_id -> owner tgid` (0 = unowned).
    pub ctx_owner: [AtomicU32; KGSL_OWNER_SLOTS],
    /// `timeline_id -> owner tgid` (0 = unowned).
    pub tl_owner: [AtomicU32; KGSL_OWNER_SLOTS],
}

impl KgslTable {
    /// Size of the ownership table in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// All-zero table.
    pub const fn new() -> Self {
        Self {
            ctx_owner: [const { AtomicU32::new(0) }; KGSL_OWNER_SLOTS],
            tl_owner: [const { AtomicU32::new(0) }; KGSL_OWNER_SLOTS],
        }
    }

    /// Records `tgid` as owner of context or timeline `id` (`is_tl` selects timeline table).
    pub fn set_owner(&self, is_tl: bool, id: u32, tgid: u32) {
        let arr = if is_tl {
            &self.tl_owner
        } else {
            &self.ctx_owner
        };
        if id > 0 && (id as usize) < KGSL_OWNER_SLOTS && tgid != 0 {
            if let Some(slot) = arr.get(id as usize) {
                slot.store(tgid, Ordering::Release);
            }
        }
    }

    /// Clears context or timeline `id` ownership only when currently held by `tgid`.
    pub fn clear_owner(&self, is_tl: bool, id: u32, tgid: u32) {
        let arr = if is_tl {
            &self.tl_owner
        } else {
            &self.ctx_owner
        };
        if id > 0 && (id as usize) < KGSL_OWNER_SLOTS && tgid != 0 {
            if let Some(slot) = arr.get(id as usize) {
                let _ = slot.compare_exchange(tgid, 0, Ordering::AcqRel, Ordering::Acquire);
            }
        }
    }

    /// Returns whether context or timeline `id` is owned by `tgid`.
    pub fn is_owned_by(&self, is_tl: bool, id: u32, tgid: u32) -> bool {
        let arr = if is_tl {
            &self.tl_owner
        } else {
            &self.ctx_owner
        };
        id > 0
            && (id as usize) < KGSL_OWNER_SLOTS
            && tgid != 0
            && arr
                .get(id as usize)
                .is_some_and(|s| s.load(Ordering::Acquire) == tgid)
    }

    /// Returns the recorded owner `tgid` for context or timeline `id`, or `0` if untracked.
    pub fn owner_of(&self, is_tl: bool, id: u32) -> u32 {
        let arr = if is_tl {
            &self.tl_owner
        } else {
            &self.ctx_owner
        };
        if id == 0 || (id as usize) >= KGSL_OWNER_SLOTS {
            return 0;
        }
        arr.get(id as usize)
            .map_or(0, |s| s.load(Ordering::Acquire))
    }

    /// Records `tgid` as owner of context `id`.
    pub fn set_ctx_owner(&self, id: u32, tgid: u32) {
        self.set_owner(false, id, tgid);
    }

    /// Clears context `id` ownership only when currently held by `tgid`.
    pub fn clear_ctx_owner(&self, id: u32, tgid: u32) {
        self.clear_owner(false, id, tgid);
    }

    /// Returns whether context `id` is owned by `tgid`.
    pub fn is_ctx_owned_by(&self, id: u32, tgid: u32) -> bool {
        self.is_owned_by(false, id, tgid)
    }

    /// Records `tgid` as owner of timeline `id`.
    pub fn set_tl_owner(&self, id: u32, tgid: u32) {
        self.set_owner(true, id, tgid);
    }

    /// Clears timeline `id` ownership only when currently held by `tgid`.
    pub fn clear_tl_owner(&self, id: u32, tgid: u32) {
        self.clear_owner(true, id, tgid);
    }

    /// Returns whether timeline `id` is owned by `tgid`.
    pub fn is_tl_owned_by(&self, id: u32, tgid: u32) -> bool {
        self.is_owned_by(true, id, tgid)
    }
}

impl Default for KgslTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of UID allowlist slots for the su channel (0 = free slot).
pub const POLICY_UID_SLOTS: usize = 64;

/// Number of subjects that can be served the su emulation at once (0 = free slot).
///
/// Small on purpose: entries are per-boot and only ever describe unprivileged subjects probing the su
/// entry, so the table is a bounded diagnostic record rather than a policy store.
pub const EMULATED_SLOTS: usize = 16;
/// Subjects that can be denied the real management tree at once.
const TREE_DENY_SLOTS: usize = 16;

/// "Trusted AVC" marker bit in `cred->securebits`.
///
/// Linux only defines bits up to bit 9 (`SECURE_CAP_NOAUDIT_LOCKED`); bit 24 is unused and
/// never cleared by the kernel. `PR_SET_SECUREBITS` rejects unknown bits, so userspace can
/// neither forge nor clear this marker. It is inherited across `fork`/`execve` with `cred`,
/// invalidated on `commit_creds`, and disappears naturally on process exit—replacing the old
/// global `State::trusted_tgids` table (which leaked slots and was not inherited by children).
pub const TRUSTED_AVC_SECUREBIT: u32 = 1 << 24;

/// `SECURE_NOROOT` (commonly inherited by Android processes): strips root's `CapEff` to 0 on `execve`.
pub const SECURE_NOROOT: u32 = 1;

/// Returns whether `cred->securebits` carries the trusted AVC marker.
pub const fn securebits_trusted_avc(securebits: u32) -> bool {
    (securebits & TRUSTED_AVC_SECUREBIT) != 0
}

/// Computes the `cred->securebits` value to write upon elevation.
///
/// Clears all bits when `keep_uid == false` (otherwise Android's inherited `SECURE_NOROOT`
/// strips `CapEff` to 0 on `execve`); preserves original bits when `keep_uid == true` while
/// stripping any stale marker from a previous elevation.
pub const fn elevated_securebits(orig: u32, keep_uid: bool, trusted_avc: bool) -> u32 {
    let base = if keep_uid {
        orig & !TRUSTED_AVC_SECUREBIT
    } else {
        0
    };
    if trusted_avc {
        base | TRUSTED_AVC_SECUREBIT
    } else {
        base
    }
}

/// Computes the `cred->securebits` value to write back on restore (`ExecTransientSu` mode 1).
///
/// Unconditionally clears the trusted marker so restore always revokes trusted AVC privileges.
pub const fn restored_securebits(orig: u32) -> u32 {
    orig & !TRUSTED_AVC_SECUREBIT
}

/// Drops one reference from a shared kernel refcount without ever letting it reach zero.
///
/// Used when a `struct file` is re-pointed from a temporary credential to the caller's credential:
/// the temporary one loses the reference the file held, while the one the caller still holds stays.
///
/// The test for another holder **cannot** be a separate load: two CPUs dropping their reference at
/// the same time both observe `2 > 1`, both decrement, and the second decrement frees a credential
/// the other holder is still using. A CAS loop makes the test and the decrement one operation. It
/// can leave the count one too high, which merely delays the free of a credential the kernel keeps
/// for the whole boot.
///
/// Returns whether a reference was dropped.
pub fn drop_shared_refcount(usage: &AtomicI64) -> bool {
    let mut cur = usage.load(Ordering::Acquire);
    loop {
        if cur <= 1 {
            return false;
        }
        match usage.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

/// 32-bit variant of [`drop_shared_refcount`] for Linux 5.10/5.15/6.1 `atomic_t` `cred.usage`.
pub fn drop_shared_refcount_i32(usage: &AtomicI32) -> bool {
    let mut cur = usage.load(Ordering::Acquire);
    loop {
        if cur <= 1 {
            return false;
        }
        match usage.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

/// Byte offset of `cred->securebits`, derived from the uid and capability offsets.
///
/// `securebits` is the `u32` that follows the eight 32-bit `uid`/`gid` slots (`CredUid + 32`), and
/// its own four bytes must end at or below `cap_effective`. Anything else means the offset table
/// does not describe a `struct cred` this payload understands, and the caller must fail closed
/// instead of writing four bytes into the capability set.
///
/// Every user of the marker (elevation, restore, the `avc_denied` check, and the boot trigger's
/// credential helper) derives the offset here: a second, weaker copy of this rule is how a marker
/// write ends up overlapping `cap_inheritable` on a device with an unexpected layout.
pub fn cred_securebits_offset(uid_off: usize, cap_eff_off: usize) -> Option<usize> {
    let at = uid_off.checked_add(32)?;
    (at.checked_add(4)? <= cap_eff_off).then_some(at)
}

/// Start of the ARM64 `ERR_PTR` range (`MAX_ERRNO = 4095`).
pub const KERNEL_ERR_MIN: u64 = 0xFFFF_FFFF_FFFF_F000;

/// Returns whether `ptr` is a valid ARM64 TTBR1 kernel pointer (including MTE-tagged
/// `CONFIG_KASAN_HW_TAGS` pointers whose top byte is `0xF0..=0xFE`) and not an `ERR_PTR`.
pub const fn is_valid_kernel_ptr(ptr: u64) -> bool {
    (ptr & (1u64 << 55)) != 0
        && (ptr >> 60) == 0xF
        && (ptr | 0xFF00_0000_0000_0000) < KERNEL_ERR_MIN
}

/// Sentinel magic constant (Round 14 audit bug 3) used to detect whether `State` is initialized.
/// Uninitialized: `magic == 0`; initialized: `magic == MAGIC ^ cookie`.
pub const MAGIC: u64 = 0x5068_6173_6552_6F6F; // "PhaseRoo"

#[cfg(target_pointer_width = "64")]
const _: () = assert!(State::SIZE == shared_abi::RUNTIME_STATE_BYTES);

impl State {
    /// Total struct size (checked by the injector against writable region capacity).
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// All-zero initial state (`const`, usable as a read-only template).
    ///
    /// `magic == 0` indicates uninitialized; initialized state uses `MAGIC ^ fast_fail_key`.
    pub const fn new() -> Self {
        Self {
            magic: AtomicU64::new(0),
            slots: [const { Slot::new() }; SLOT_COUNT],
            sessions: [const { Session::new() }; SESSION_COUNT],
            fops: FileOps::new(),
            nonce_seq: AtomicU64::new(1),
            session_seq: AtomicU64::new(1),
            last_nonce: AtomicU64::new(0),
            last_granted: AtomicU64::new(0),
            kernel_base: AtomicU64::new(0),
            sepolicy_ready: AtomicU64::new(0),
            boot_cntvct: AtomicU64::new(0),
            allowed_uids: [const { AtomicU32::new(0) }; POLICY_UID_SLOTS],
            kernel_sid: AtomicU32::new(0),
            emulated_uids: [const { AtomicU32::new(0) }; EMULATED_SLOTS],
            tree_denied_uids: [const { AtomicU32::new(0) }; TREE_DENY_SLOTS],
            init_lock: AtomicU32::new(0),
            allow_applied: AtomicU64::new(0),
            view_applied: AtomicU64::new(0),
            tree_applied: AtomicU64::new(0),
            tree_unavailable: AtomicU64::new(0),
            avc_allow_rules: [const { AtomicU64::new(0) }; AVC_ALLOW_SLOTS],
        }
    }

    /// Zeroes the entire `State` except `init_lock` while keeping the init lock held.
    ///
    /// # Safety
    ///
    /// `st` must point to the writable, properly aligned `protocol::State` scratch region.
    pub unsafe fn zero_except_init_lock(st: *mut Self) {
        let lock_off = core::mem::offset_of!(Self, init_lock);
        let base = st as *mut u8;
        // SAFETY: `lock_off` is inside `Self`; zero [0..lock_off) and (lock_off+4..SIZE), leaving lock intact.
        unsafe {
            core::ptr::write_bytes(base, 0, lock_off);
            core::ptr::write_bytes(base.add(lock_off + 4), 0, Self::SIZE - (lock_off + 4));
        }
    }

    /// Replaces the stateless cross-domain AVC allowlist atomically per slot (capped at [`AVC_ALLOW_SLOTS`]).
    pub fn replace_avc_allow_rules(&self, packed: &[u64]) {
        for (i, slot) in self.avc_allow_rules.iter().enumerate() {
            let val = packed.get(i).copied().unwrap_or(0);
            slot.store(val, Ordering::Release);
        }
    }

    /// Returns whether `(ssid, tsid)` is explicitly allowed by the stateless cross-domain table.
    pub fn is_avc_allowed(&self, ssid: u32, tsid: u32) -> bool {
        if ssid == 0 || tsid == 0 {
            return false;
        }
        let needle = ((ssid as u64) << 32) | (tsid as u64);
        self.avc_allow_rules
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == needle)
    }

    /// Records that the tree-deny table could not be established (idempotent).
    pub fn mark_tree_unavailable(&self) {
        self.tree_unavailable.store(1, Ordering::Release);
    }

    /// Records that the tree-deny table is established and trustworthy again.
    pub fn clear_tree_unavailable(&self) {
        self.tree_unavailable.store(0, Ordering::Release);
    }

    /// Whether tree access must be answered conservatively because the deny table is unknown.
    pub fn tree_unavailable(&self) -> bool {
        self.tree_unavailable.load(Ordering::Acquire) != 0
    }

    /// Records that the su allowlist has been established this boot (idempotent).
    pub fn mark_allow_applied(&self) {
        self.allow_applied.store(1, Ordering::Release);
    }

    /// Whether the su allowlist has already been established this boot.
    pub fn allow_applied(&self) -> bool {
        self.allow_applied.load(Ordering::Acquire) != 0
    }

    /// Records that the controlled-view table has been established this boot (idempotent).
    pub fn mark_view_applied(&self) {
        self.view_applied.store(1, Ordering::Release);
    }

    /// Whether the controlled-view table has already been established this boot.
    pub fn view_applied(&self) -> bool {
        self.view_applied.load(Ordering::Acquire) != 0
    }

    /// Records that the tree-deny table has been established this boot (idempotent).
    pub fn mark_tree_applied(&self) {
        self.tree_applied.store(1, Ordering::Release);
    }

    /// Whether the tree-deny table has already been established this boot.
    pub fn tree_applied(&self) -> bool {
        self.tree_applied.load(Ordering::Acquire) != 0
    }

    /// Reads back one subject table for the operator side two-phase commit.
    ///
    /// Returns None for an unknown table id or for uid 0 (root is never a subject). The operator
    /// side uses this as the runtime half of a commit: an ioctl return code alone only says the
    /// write was accepted, not that the table now reads the way the caller intended.
    pub fn table_membership(&self, table: u32, uid: u32) -> Option<bool> {
        if uid == 0 {
            return None;
        }
        match table {
            1 => Some(self.is_uid_allowed(uid)),
            2 => Some(self.is_emulated_uid(uid)),
            3 => Some(self.is_tree_denied(uid)),
            _ => None,
        }
    }

    /// Records the trusted kernel-domain SID (`0` is ignored).
    pub fn set_kernel_sid(&self, sid: u32) {
        if sid != 0 {
            self.kernel_sid.store(sid, Ordering::Release);
        }
    }

    /// Reads the trusted kernel-domain SID (`0` means not yet set).
    pub fn kernel_sid(&self) -> u32 {
        self.kernel_sid.load(Ordering::Acquire)
    }

    /// Remembers that uid is being served the su emulation (idempotent).
    ///
    /// Returns false when the table is full: the emulation then merely stops being observable, it never
    /// widens what the subject may do.
    pub fn mark_emulated_uid(&self, uid: u32) -> bool {
        u32_table_update(&self.emulated_uids, uid, true)
    }

    /// Adds or removes a subject in the controlled-view table.
    ///
    /// Returns false when a new subject cannot be recorded because the table is full.
    pub fn set_view_uid(&self, uid: u32, on: bool) -> bool {
        let ok = u32_table_update(&self.emulated_uids, uid, on);
        if ok {
            self.mark_view_applied();
        }
        ok
    }

    /// Whether uid is currently recorded as an emulation subject.
    pub fn is_emulated_uid(&self, uid: u32) -> bool {
        u32_table_contains(&self.emulated_uids, uid)
    }

    /// Records the runtime kernel image base.
    pub fn set_kernel_base(&self, base: u64) {
        self.kernel_base.store(base, Ordering::Release);
    }

    /// Reads the runtime kernel image base.
    pub fn kernel_base(&self) -> u64 {
        self.kernel_base.load(Ordering::Acquire)
    }

    /// Grants or revokes su-channel authorization for a UID.
    ///
    /// `uid == 0` is always rejected (returns `false`).
    pub fn set_policy_uid(&self, uid: u32, allowed: bool) -> bool {
        let ok = u32_table_update(&self.allowed_uids, uid, allowed);
        if ok {
            // An explicit runtime write is itself an authoritative statement about this table:
            // it must close the lazy-replay gate, or the next su would read the derived file and
            // re-grant exactly what this call just revoked.
            self.mark_allow_applied();
        }
        ok
    }

    /// Returns whether a UID is authorized to use the su channel (`uid == 0` is always `false`).
    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        u32_table_contains(&self.allowed_uids, uid)
    }

    /// Whether uid is currently denied the real management tree.
    pub fn is_tree_denied(&self, uid: u32) -> bool {
        u32_table_contains(&self.tree_denied_uids, uid)
    }

    /// Adds or removes uid in the tree-deny table; false when a new entry cannot be recorded.
    pub fn set_tree_denied(&self, uid: u32, denied: bool) -> bool {
        let ok = u32_table_update(&self.tree_denied_uids, uid, denied);
        if ok {
            self.mark_tree_applied();
        }
        ok
    }

    /// Revokes all active sessions, handshake slots, and allowlisted UIDs.
    pub fn revoke_all(&self) {
        for s in self.sessions.iter() {
            s.release();
        }
        for sl in self.slots.iter() {
            // CAS-only revocation: a slot another CPU is filling right now must not have its fresh
            // payload zeroed from here (see `Slot::revoke`).
            sl.revoke();
        }
        zero_u32_slice(&self.tree_denied_uids);
        zero_u32_slice(&self.allowed_uids);
        zero_u32_slice(&self.emulated_uids);
    }

    /// Revokes a single session by session ID.
    pub fn revoke_session_by_id(&self, id: u64) -> bool {
        for s in self.sessions.iter() {
            if (s.state.load(Ordering::Acquire) & SESS_STATE_MASK) == SESS_OPEN
                && s.session_id.load(Ordering::Acquire) == id
            {
                s.release();
                return true;
            }
        }
        false
    }

    /// Finds an open session by session ID.
    pub fn find_session_by_id(&self, id: u64) -> Option<&Session> {
        self.sessions.iter().find(|s| {
            (s.state.load(Ordering::Acquire) & SESS_STATE_MASK) == SESS_OPEN
                && s.session_id.load(Ordering::Acquire) == id
        })
    }

    /// Returns whether `State` has been initialized (`magic == MAGIC ^ fast_fail_key`).
    pub fn is_initialized(&self, fast_fail_key: u64) -> bool {
        self.magic.load(Ordering::Acquire) == MAGIC ^ fast_fail_key
    }

    /// Marks `State` as initialized.
    pub fn mark_initialized(&self, fast_fail_key: u64) {
        self.magic.store(MAGIC ^ fast_fail_key, Ordering::Release);
    }

    /// Returns the next monotonic nonce sequence number.
    pub fn next_seq(&self) -> u64 {
        self.nonce_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Claims a handshake slot and publishes a complete nonce payload.
    ///
    /// Returns `false` when every slot is taken. `issue_nonce` retries once after
    /// [`State::reap_expired_slots`] so a caller that issues nonces without verifying cannot wedge
    /// the channel for the rest of the boot.
    pub fn claim_nonce_slot(&self, b: &Binding, issued_at: u64, challenge: u64) -> bool {
        for slot in self.slots.iter() {
            if slot.claim_with(b, issued_at, challenge) {
                return true;
            }
        }
        false
    }

    /// Frees every issued slot whose nonce has expired; returns how many were reclaimed.
    ///
    /// Expiry is otherwise only noticed by `verify_response` for the caller that owns the binding,
    /// so 16 abandoned issues would leave phase 1 failing until reboot.
    pub fn reap_expired_slots(&self, now: u64) -> usize {
        let mut reclaimed = 0usize;
        for slot in self.slots.iter() {
            if slot.reap_if_expired(now) {
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Claims a session slot, returning `(index, session_id)`, or `None` if the table is full.
    pub fn claim_session(&self, b: &Binding) -> Option<(usize, u64)> {
        let id = self.session_seq.fetch_add(1, Ordering::Relaxed);
        for (i, s) in self.sessions.iter().enumerate() {
            if s.claim(b, id) {
                return Some((i, id));
            }
        }
        None
    }

    /// Rolls back a session slot (called when `anon_inode_getfd` fails).
    ///
    /// Only clears and transitions to `FREE` when currently `OPEN`, avoiding clobbering
    /// a slot freshly claimed by another thread.
    pub fn rollback_session(&self, idx: usize) {
        if let Some(s) = self.sessions.get(idx) {
            s.rollback();
        }
    }

    /// Records the last issued nonce and verification result (anti-DCE anchor + debug observability).
    pub fn record(&self, nonce: u64, granted: bool) {
        self.last_nonce.store(nonce, Ordering::Release);
        self.last_granted
            .store(u64::from(granted), Ordering::Release);
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn session_is_independent_of_slot_lifecycle() {
        // Round 13 audit Q3.2: `Slot` is cleared right after verification; sessions must outlive it until close.
        let st = State::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        // Issue -> clear slot (handshake complete).
        assert!(st.slots[0].claim_with(&bind, 1, 2));
        st.slots[0].clear();
        assert_eq!(st.slots[0].state.load(Ordering::Acquire), ST_FREE);

        // Session is established independently of slot clearing.
        let Some((idx, id)) = st.claim_session(&bind) else {
            panic!("should be able to establish a session");
        };
        assert_eq!(idx, 0);
        assert!(id >= 1);
        if let Some(sess) = st.sessions.get(idx) {
            assert!(sess.binding_matches(&bind));
        }

        // Released when handle closes.
        if let Some(sess) = st.sessions.get(idx) {
            sess.release();
            assert_eq!(sess.state.load(Ordering::Acquire), SESS_FREE);
            assert!(!sess.binding_matches(&bind));
        }
    }

    #[test]
    fn session_table_full_returns_none() {
        let st = State::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        for _ in 0..SESSION_COUNT {
            assert!(st.claim_session(&bind).is_some());
        }
        // Table full: cannot claim another session.
        assert!(st.claim_session(&bind).is_none());
        // Releasing one entry allows claiming again.
        st.sessions[0].release();
        assert!(st.claim_session(&bind).is_some());
    }

    #[test]
    fn session_binding_check_rejects_foreign_caller() {
        // Re-checked on every `unlocked_ioctl`: blocks fd passing, PID reuse, and UID changes.
        let s = Session::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        assert!(s.claim(&bind, 1));
        assert!(s.binding_matches(&bind));
        assert!(!s.binding_matches(&Binding { uid: 1001, ..bind }));
        assert!(!s.binding_matches(&Binding {
            start_time: 0x5678,
            ..bind
        }));
        // After release, no caller matches.
        s.release();
        assert!(!s.binding_matches(&bind));
    }

    #[test]
    fn slot_reuse_after_clear_prevents_leak() {
        // Full audit F6: keeping granted state on the slot causes `issue_nonce` to return 0 forever
        // after 16 handshakes. `clear()` must immediately free the slot for reuse.
        let s = Slot::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        // Repeatedly issue -> clear 32 times; the slot must remain claimable every time.
        for i in 0..32 {
            assert!(
                s.claim_with(&bind, 999, i as u64 + 1),
                "claim {i} failed (slot leak)"
            );
            s.clear();
        }
        assert_eq!(s.state.load(Ordering::Acquire), ST_FREE);
    }

    #[test]
    fn binding_matches_detects_uid_change() {
        // Full audit F8: `Slot` previously lacked a `uid` field, leaving `execve` UID-switch
        // replays protected only by TTL and single-use consumption.
        let s = Slot::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        s.store_binding(&bind);
        assert!(s.binding_matches(&bind));
        // UID mismatch must fail.
        let other_uid = Binding { uid: 1001, ..bind };
        assert!(!s.binding_matches(&other_uid));
        // start_time mismatch (PID reuse) must fail.
        let other_start = Binding {
            start_time: 0x5678,
            ..bind
        };
        assert!(!s.binding_matches(&other_start));
    }

    #[test]
    fn state_is_usable_as_readonly_template() {
        // Initial data values act as a read-only template in the cave and are copied to writable
        // memory on first use. `new()` must be `const` and zero-initialized (`nonce_seq` starts at 1).
        //
        // Use `static` rather than `const`: `State` contains `AtomicU64` (interior mutability),
        // which clippy flags on `const` items as creating a fresh copy on every use.
        static TEMPLATE: State = State::new();
        assert_eq!(TEMPLATE.nonce_seq.load(Ordering::Acquire), 1);
        assert_eq!(TEMPLATE.last_nonce.load(Ordering::Acquire), 0);
        assert_eq!(TEMPLATE.last_granted.load(Ordering::Acquire), 0);
        assert!(TEMPLATE
            .slots
            .iter()
            .all(|s| s.state.load(Ordering::Acquire) == ST_FREE));
        // Sequence numbers increase monotonically.
        let st = State::new();
        assert_eq!(st.next_seq(), 1);
        assert_eq!(st.next_seq(), 2);
    }

    #[test]
    fn session_rollback_clears_open_slot() {
        // `claim` returns in OPEN state (PENDING is transient inside `claim`).
        let st = State::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        let Some((idx, _id)) = st.claim_session(&bind) else {
            panic!("should be able to claim");
        };
        // State is now OPEN.
        if let Some(sess) = st.sessions.get(idx) {
            assert_eq!(sess.state.load(Ordering::Acquire), SESS_OPEN);
            assert_eq!(sess.uid.load(Ordering::Acquire), 1000);
        }
        // Simulate `anon_inode_getfd` failure and roll back.
        st.rollback_session(idx);
        // After rollback, state returns to FREE and fields are zeroed.
        if let Some(sess) = st.sessions.get(idx) {
            assert_eq!(sess.state.load(Ordering::Acquire), SESS_FREE);
            assert_eq!(sess.uid.load(Ordering::Acquire), 0);
        }
        // Slot can be claimed again after rollback.
        let Some((idx2, _id2)) = st.claim_session(&bind) else {
            panic!("should be able to claim again after rollback");
        };
        assert_eq!(idx2, idx);
    }

    #[test]
    fn slot_starts_free_and_clears_to_zero() {
        let s = Slot::new();
        assert_eq!(s.state.load(Ordering::Acquire), ST_FREE);
        s.state.store(ST_ISSUED, Ordering::Release);
        s.tgid.store(42, Ordering::Release);
        s.start_time.store(0x1234, Ordering::Release);
        s.issued_at.store(999, Ordering::Release);
        s.store_challenge(0x1234_5678_9ABC_DEF0);
        assert_eq!(s.load_challenge(), 0x1234_5678_9ABC_DEF0);
        s.clear();
        assert_eq!(s.load_challenge(), 0);
        assert_eq!(s.state.load(Ordering::Acquire), ST_FREE);
        assert_eq!(s.tgid.load(Ordering::Acquire), 0);
        assert_eq!(s.start_time.load(Ordering::Acquire), 0);
        assert_eq!(s.issued_at.load(Ordering::Acquire), 0);
        assert_eq!(s.load_nonce(), [0u8; TAG_LEN]);
    }

    #[test]
    fn challenge_round_trips_through_atomic_words() {
        let s = Slot::new();
        s.store_challenge(0x7EAD_BEEF_CAFE_BABE);
        assert_eq!(s.load_challenge(), 0x7EAD_BEEF_CAFE_BABE);
    }

    #[test]
    fn claim_with_publishes_issued_only_with_a_complete_payload() {
        let s = Slot::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        assert!(s.claim_with(&bind, 555, 0xABCD));
        assert_eq!(s.state.load(Ordering::Acquire), ST_ISSUED);
        // The payload is complete as soon as `ISSUED` is observable: no reader can see the state
        // without the binding, timestamp, and challenge it describes.
        assert!(s.binding_matches(&bind));
        assert_eq!(s.issued_at.load(Ordering::Acquire), 555);
        assert_eq!(s.load_challenge(), 0xABCD);
        // Single-use: a second claim must fail.
        assert!(!s.claim_with(&bind, 556, 0xABCE));
        s.clear();
        assert!(
            s.claim_with(&bind, 557, 0xABCF),
            "can claim again after clearing"
        );
    }

    #[test]
    fn begin_fill_owns_the_slot_without_publishing_it() {
        // A slot that is being filled is invisible to `verify_response` (which keys on `ISSUED`),
        // so a concurrent verifier cannot observe a half-written payload.
        let s = Slot::new();
        assert!(s.begin_fill());
        assert_eq!(s.state.load(Ordering::Acquire), ST_PENDING);
        assert_ne!(s.state.load(Ordering::Acquire), ST_ISSUED);
        // A second filler cannot take the same slot.
        assert!(!s.begin_fill());
        s.publish(
            &Binding {
                tgid: 0,
                start_time: 7,
                uid: 2000,
            },
            9,
            0x77,
        );
        assert_eq!(s.state.load(Ordering::Acquire), ST_ISSUED);
        assert_eq!(s.load_challenge(), 0x77);
    }

    #[test]
    fn expired_issues_are_reclaimed_so_the_table_cannot_wedge() {
        // Regression: expiry was only noticed by `verify_response` for the owning binding, so a
        // caller that issued 16 nonces without verifying left phase 1 failing until reboot.
        let st = State::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        let issued = 1000u64;
        for i in 0..SLOT_COUNT {
            assert!(st.claim_nonce_slot(&bind, issued, i as u64 + 1));
        }
        // Full table, nothing expired yet: the issue path reports failure.
        assert!(!st.claim_nonce_slot(&bind, issued, 0x99));
        assert_eq!(st.reap_expired_slots(issued + NONCE_TTL_TICKS), 0);
        // Past the TTL every slot is reclaimable, and the next issue succeeds again.
        let later = issued + NONCE_TTL_TICKS + 1;
        assert_eq!(st.reap_expired_slots(later), SLOT_COUNT);
        assert!(st.claim_nonce_slot(&bind, later, 0x99));
        let issued = st
            .slots
            .iter()
            .filter(|s| s.state.load(Ordering::Acquire) == ST_ISSUED)
            .count();
        assert_eq!(issued, 1, "exactly one slot should be re-occupied");
    }

    #[test]
    fn revoke_all_frees_issued_slots_without_touching_a_slot_being_filled() {
        let st = State::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        assert!(st.slots[0].claim_with(&bind, 1, 0x11));
        assert!(st.slots[1].begin_fill());
        st.revoke_all();
        assert_eq!(st.slots[0].state.load(Ordering::Acquire), ST_FREE);
        // The slot owned by a concurrent filler keeps its ownership: revoking it from here would
        // race with the payload write.
        assert_eq!(st.slots[1].state.load(Ordering::Acquire), ST_PENDING);
    }

    #[test]
    fn release_is_idempotent_and_never_clobbers_a_concurrent_claim() {
        // A revoke frees the entry while its handle is still open, so `close` runs `release` a
        // second time. Between the two, the entry may be claimed again: the stale release must not
        // free it while the new owner is still filling it (state `PENDING`).
        let s = Session::new();
        let b = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 1000,
        };
        assert!(s.claim(&b, 7));
        s.release();
        assert_eq!(s.state.load(Ordering::Acquire), SESS_FREE);
        // Second release on a free entry is a no-op.
        s.release();
        assert_eq!(s.state.load(Ordering::Acquire), SESS_FREE);

        // A claim in progress owns the entry: `release` must leave it alone.
        assert!(s.claim(&b, 8));
        assert!(s
            .state
            .compare_exchange(
                SESS_OPEN,
                SESS_PENDING,
                Ordering::Acquire,
                Ordering::Acquire
            )
            .is_ok());
        s.release();
        assert_eq!(s.state.load(Ordering::Acquire), SESS_PENDING);
        assert_eq!(s.session_id.load(Ordering::Acquire), 8);
    }

    #[test]
    fn binding_serializes_to_24_bytes() {
        let b = Binding {
            tgid: 0x1122_3344,
            start_time: 0xDEAD_BEEF_CAFE_BABE,
            uid: 0x0BAD_F00D,
        };
        let bytes = b.to_bytes();
        assert_eq!(bytes.len(), 24);
        assert_eq!(&bytes[0..4], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&bytes[4..12], &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
        assert_eq!(&bytes[12..16], &0x0BAD_F00Du32.to_le_bytes());
        // Trailing 8 bytes are padding and must be 0 for deterministic HMAC input.
        assert_eq!(&bytes[16..24], &[0u8; 8]);
    }

    #[test]
    fn nonce_and_response_domains_are_separated() {
        assert_ne!(NONCE_DOMAIN, RESPONSE_DOMAIN);
        let mut nd = [0u8; 18];
        let mut rd = [0u8; 21];
        crate::obf::unmask(NONCE_DOMAIN, &mut nd);
        crate::obf::unmask(RESPONSE_DOMAIN, &mut rd);
        assert!(nd.starts_with(b"phaseroot/"));
        assert!(rd.starts_with(b"phaseroot/"));
    }

    #[test]
    fn nonce_derivation_is_deterministic_and_input_sensitive() {
        let key = [0x5Au8; 32];
        let bind = Binding {
            tgid: 0,
            start_time: 0x1000,
            uid: 0,
        };
        let a = derive_nonce(&key, 1, 2, &bind).unwrap();
        let b = derive_nonce(&key, 1, 2, &bind).unwrap();
        assert_eq!(a, b, "same input must produce the same output");
        // Changing sequence number must change output.
        assert_ne!(a, derive_nonce(&key, 2, 2, &bind).unwrap());
        // Changing timestamp must change output.
        assert_ne!(a, derive_nonce(&key, 1, 3, &bind).unwrap());
        // Changing binding must change output.
        let bind2 = Binding {
            tgid: 0,
            start_time: 0x2000,
            uid: 0,
        };
        assert_ne!(a, derive_nonce(&key, 1, 2, &bind2).unwrap());
        // Changing key must change output.
        assert_ne!(a, derive_nonce(&[0x5Bu8; 32], 1, 2, &bind).unwrap());
    }

    #[test]
    fn response_verification_rejects_wrong_tag() {
        let key = [0x5Au8; 32];
        let bind = Binding {
            tgid: 0,
            start_time: 0x1000,
            uid: 0,
        };
        let nonce = derive_nonce(&key, 1, 2, &bind).unwrap();
        let ch = challenge_word(&nonce);
        let good = expected_response(&key, ch, bind.uid).unwrap();
        assert!(crypto_kern::ct_eq(&good, &good));
        let mut bad = good;
        bad[31] ^= 1;
        assert!(!crypto_kern::ct_eq(&good, &bad));
        // Changing UID must fail verification.
        let other = expected_response(&key, ch, 1000).unwrap();
        assert!(!crypto_kern::ct_eq(&good, &other));
    }

    #[test]
    fn response_known_answer_vector_matches_userspace_client() {
        let key = [0x11u8; 32];
        let ch = 0x0123_4567_89AB_CDEFu64;
        let uid = 1000u32;
        let got = expected_response(&key, ch, uid).unwrap();
        let want: [u8; TAG_LEN] = [
            0x1e, 0x28, 0x74, 0x72, 0xe7, 0xeb, 0x89, 0x24, 0x24, 0x3e, 0x97, 0x27, 0xfc, 0x15,
            0x89, 0xd0, 0x5f, 0xc4, 0x60, 0xda, 0x4d, 0xa3, 0x8c, 0xca, 0xe9, 0x0a, 0xb6, 0x1f,
            0x16, 0x12, 0x62, 0x0e,
        ];
        assert_eq!(got, want);
        // `challenge_word` clears bit 63 and maps all-zero input to 1.
        assert_eq!(challenge_word(&[0u8; TAG_LEN]), 1);
        assert_eq!(challenge_word(&[0xFFu8; TAG_LEN]), 0x7FFF_FFFF_FFFF_FFFF);
    }

    #[test]
    fn nonce_and_response_tags_are_domain_separated() {
        // With the same key, nonce, and binding, tags for the two phases must differ.
        let key = [0x5Au8; 32];
        let bind = Binding {
            tgid: 0,
            start_time: 0x1000,
            uid: 0,
        };
        let nonce = derive_nonce(&key, 1, 2, &bind).unwrap();
        let response = expected_response(&key, challenge_word(&nonce), bind.uid).unwrap();
        assert_ne!(
            nonce, response,
            "domain separation broken: a tag can be replayed across phases"
        );
    }

    #[test]
    fn ttl_window_is_bounded_and_fail_closed_on_wraparound() {
        const _: () = assert!(NONCE_TTL_TICKS > 0 && NONCE_TTL_TICKS < u64::MAX / 2);
        assert!(
            !is_expired(1000, 1000),
            "a freshly issued nonce is not expired"
        );
        assert!(
            !is_expired(1000, 1000 + NONCE_TTL_TICKS),
            "not expired inside the TTL window"
        );
        assert!(
            is_expired(1000, 1001 + NONCE_TTL_TICKS),
            "expired past the TTL window"
        );
        // Counter wraparound must be treated as expired (fail-closed).
        assert!(is_expired(1000, 999), "now < issued is always expired");
    }

    #[test]
    fn slot_table_is_statically_sized_under_one_page() {
        assert_eq!(SLOT_COUNT, 16);
        let total = State::SIZE;
        assert!(total <= 4096, "State is {total} B, over 4 KiB");
        assert!(total >= SLOT_COUNT * core::mem::size_of::<Slot>());
    }

    #[test]
    fn revoke_session_and_revoke_all_clear_sessions() {
        let st = State::new();
        let bind = Binding {
            tgid: 0,
            start_time: 0x1234,
            uid: 2000,
        };
        let (i1, id1) = st.claim_session(&bind).unwrap();
        let (i2, id2) = st.claim_session(&bind).unwrap();
        assert!(st.revoke_session_by_id(id1));
        assert!(!st.revoke_session_by_id(id1));
        assert_eq!(st.sessions[i1].state.load(Ordering::Acquire), SESS_FREE);
        assert_eq!(st.sessions[i2].state.load(Ordering::Acquire), SESS_OPEN);
        st.revoke_all();
        assert_eq!(st.sessions[i2].state.load(Ordering::Acquire), SESS_FREE);
        let _ = id2;
    }

    #[test]
    fn state_init_sentinel_rejects_nonzero_garbage_and_persists_once_marked() {
        let st = State::new();
        let key = 0x1122_3344_5566_7788u64;
        // Simulate non-zero random DRAM residue after power-on.
        st.magic.store(0xDEAD_BEEF_CAFE_BABEu64, Ordering::Release);
        assert!(!st.is_initialized(key));

        st.mark_initialized(key);
        assert!(st.is_initialized(key));
        assert!(!st.is_initialized(key ^ 1));
    }

    #[test]
    fn kernel_sid_lifecycle() {
        let st = State::new();
        assert_eq!(st.kernel_sid(), 0);
        st.set_kernel_sid(0);
        assert_eq!(st.kernel_sid(), 0);
        st.set_kernel_sid(42);
        assert_eq!(st.kernel_sid(), 42);

        // Trusted AVC is no longer a global slot: `revoke_all` does not (and cannot) clear markers
        // already written to `cred`; they are cleared only by `ExecTransientSu` mode 1 or task exit.
        st.revoke_all();
        assert_eq!(st.kernel_sid(), 42);
    }

    #[test]
    fn securebits_marker_round_trip() {
        assert!(!securebits_trusted_avc(0));
        assert!(securebits_trusted_avc(TRUSTED_AVC_SECUREBIT));
        assert!(!securebits_trusted_avc(SECURE_NOROOT));

        // Without `keep_uid`: zero all bits (including `SECURE_NOROOT`), then set marker if requested.
        assert_eq!(elevated_securebits(SECURE_NOROOT, false, false), 0);
        assert_eq!(
            elevated_securebits(SECURE_NOROOT, false, true),
            TRUSTED_AVC_SECUREBIT
        );

        // With `keep_uid`: preserve original bits but strip any stale marker first.
        assert_eq!(
            elevated_securebits(SECURE_NOROOT, true, false),
            SECURE_NOROOT
        );
        assert_eq!(
            elevated_securebits(SECURE_NOROOT | TRUSTED_AVC_SECUREBIT, true, false),
            SECURE_NOROOT
        );
        assert_eq!(
            elevated_securebits(SECURE_NOROOT, true, true),
            SECURE_NOROOT | TRUSTED_AVC_SECUREBIT
        );

        // Restore path unconditionally clears the marker.
        assert_eq!(
            restored_securebits(SECURE_NOROOT | TRUSTED_AVC_SECUREBIT),
            SECURE_NOROOT
        );
        assert_eq!(restored_securebits(0), 0);
    }

    #[test]
    fn shared_refcount_is_never_dropped_below_one() {
        let usage = AtomicI64::new(3);
        assert!(drop_shared_refcount(&usage));
        assert_eq!(usage.load(Ordering::Acquire), 2);
        assert!(drop_shared_refcount(&usage));
        assert_eq!(usage.load(Ordering::Acquire), 1);
        // The last reference is not ours to drop.
        assert!(!drop_shared_refcount(&usage));
        assert_eq!(usage.load(Ordering::Acquire), 1);
        // A counter already at zero (a bug elsewhere) must not wrap around.
        let zero = AtomicI64::new(0);
        assert!(!drop_shared_refcount(&zero));
        assert_eq!(zero.load(Ordering::Acquire), 0);
    }

    #[test]
    fn shared_refcount_i32_is_never_dropped_below_one() {
        let usage = AtomicI32::new(2);
        assert!(drop_shared_refcount_i32(&usage));
        assert_eq!(usage.load(Ordering::Acquire), 1);
        assert!(!drop_shared_refcount_i32(&usage));
        assert_eq!(usage.load(Ordering::Acquire), 1);
        let zero = AtomicI32::new(0);
        assert!(!drop_shared_refcount_i32(&zero));
        assert_eq!(zero.load(Ordering::Acquire), 0);
    }

    #[test]
    fn concurrent_refcount_drops_cannot_underflow() {
        // Regression: the old path was a load-then-decrement, so two CPUs dropping at once both saw
        // `> 1` and both decremented; the second one freed a credential still in use.
        use std::sync::Arc;
        let usage = Arc::new(AtomicI64::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let usage = Arc::clone(&usage);
            handles.push(std::thread::spawn(move || {
                let _ = drop_shared_refcount(&usage);
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        // Exactly seven drops can succeed: the counter never passes through zero.
        assert_eq!(usage.load(Ordering::Acquire), 1);
    }

    #[test]
    fn securebits_offset_leaves_room_for_its_own_four_bytes() {
        // `struct cred`: eight 32-bit uid/gid slots, then securebits, then the capability set.
        assert_eq!(cred_securebits_offset(40, 80), Some(72));
        // Exactly abutting cap_effective is still writable.
        assert_eq!(cred_securebits_offset(40, 76), Some(72));
        // One byte of overlap: writing the marker would corrupt cap_inheritable/cap_effective.
        assert_eq!(cred_securebits_offset(40, 75), None);
        // A uid slot too close to the end of the address space must not wrap into a valid offset.
        assert_eq!(cred_securebits_offset(usize::MAX - 8, usize::MAX), None);
    }

    #[test]
    fn avc_allow_rules_replace_match_and_clear() {
        let state = State::new();
        assert!(!state.is_avc_allowed(0, 100));
        assert!(!state.is_avc_allowed(100, 0));
        assert!(!state.is_avc_allowed(42, 99));

        let rules = [(42u64 << 32) | 99u64, (7u64 << 32) | 8u64];
        state.replace_avc_allow_rules(&rules);
        assert!(state.is_avc_allowed(42, 99));
        assert!(state.is_avc_allowed(7, 8));
        assert!(!state.is_avc_allowed(99, 42));
        assert!(!state.is_avc_allowed(42, 100));

        // Replacing with an empty slice revokes all rules.
        state.replace_avc_allow_rules(&[]);
        assert!(!state.is_avc_allowed(42, 99));
        assert!(!state.is_avc_allowed(7, 8));

        // Capacity is capped cleanly at AVC_ALLOW_SLOTS.
        let mut many = [0u64; AVC_ALLOW_SLOTS + 4];
        for (i, slot) in many.iter_mut().enumerate() {
            *slot = ((100u64 + i as u64) << 32) | (200u64 + i as u64);
        }
        state.replace_avc_allow_rules(&many);
        assert!(state.is_avc_allowed(100, 200));
        assert!(state.is_avc_allowed(
            100 + (AVC_ALLOW_SLOTS as u32 - 1),
            200 + (AVC_ALLOW_SLOTS as u32 - 1)
        ));
        assert!(!state.is_avc_allowed(100 + AVC_ALLOW_SLOTS as u32, 200 + AVC_ALLOW_SLOTS as u32));
        const { assert!(State::SIZE <= 4096) };
    }

    #[test]
    fn kgsl_table_tracks_ownership_and_rejects_foreign_or_invalid_ids() {
        let tb = KgslTable::new();
        assert_eq!(KgslTable::SIZE, 4096);
        // Zero / out-of-bounds ids fail closed.
        assert!(!tb.is_ctx_owned_by(0, 1000));
        assert!(!tb.is_ctx_owned_by(KGSL_OWNER_SLOTS as u32, 1000));
        tb.set_ctx_owner(0, 1000);
        tb.set_ctx_owner(KGSL_OWNER_SLOTS as u32, 1000);
        assert!(!tb.is_ctx_owned_by(0, 1000));
        assert!(!tb.is_ctx_owned_by(KGSL_OWNER_SLOTS as u32, 1000));
        // Set / match / foreign mismatch.
        tb.set_ctx_owner(20, 1000);
        assert!(tb.is_ctx_owned_by(20, 1000));
        assert!(!tb.is_ctx_owned_by(20, 1001));
        // Non-owner clear is ignored; owner clear succeeds.
        tb.clear_ctx_owner(20, 1001);
        assert!(tb.is_ctx_owned_by(20, 1000));
        tb.clear_ctx_owner(20, 1000);
        assert!(!tb.is_ctx_owned_by(20, 1000));
        // Timeline table behaves identically.
        tb.set_tl_owner(7, 1000);
        assert!(tb.is_tl_owned_by(7, 1000));
        assert!(!tb.is_tl_owned_by(7, 1001));
        tb.clear_tl_owner(7, 1001);
        assert!(tb.is_tl_owned_by(7, 1000));
        tb.clear_tl_owner(7, 1000);
        assert!(!tb.is_tl_owned_by(7, 1000));
        // Zero tgid never owns.
        tb.set_ctx_owner(5, 0);
        assert!(!tb.is_ctx_owned_by(5, 0));
        assert_eq!(tb.owner_of(false, 5), 0);
        tb.set_ctx_owner(9, 2222);
        assert_eq!(tb.owner_of(false, 9), 2222);
        assert_eq!(tb.owner_of(false, 0), 0);
        assert_eq!(tb.owner_of(false, KGSL_OWNER_SLOTS as u32), 0);
        tb.set_tl_owner(11, 3333);
        assert_eq!(tb.owner_of(true, 11), 3333);
    }

    #[test]
    fn sve_runtime_ext_features_and_hidden_pids() {
        const { assert!(SveRuntimeExt::SIZE == 240) };
        const { assert!(FileOps::SIZE == 0x160) };
        let ext = SveRuntimeExt::new();
        assert_eq!(ext.feat_flags(), 0);
        assert!(!ext.ext_applied());
        assert!(!ext.has_feat(SVE_FEAT_KGSL));
        ext.set_feat_flags(SVE_FEAT_KGSL | SVE_FEAT_PID_CLOCK | 0xFFFF_0000);
        assert!(ext.ext_applied());
        assert_eq!(ext.feat_flags(), SVE_FEAT_KGSL | SVE_FEAT_PID_CLOCK);
        assert!(ext.has_feat(SVE_FEAT_KGSL));
        assert!(ext.has_feat(SVE_FEAT_PID_CLOCK));
        assert!(!ext.has_feat(SVE_FEAT_OEM_BINDER));

        assert!(!ext.set_hidden_pid(0, true));
        assert!(!ext.is_hidden_pid(0));
        assert!(ext.set_hidden_pid(1234, true));
        assert!(ext.set_hidden_pid(1234, true));
        assert!(ext.is_hidden_pid(1234));
        assert_eq!(ext.hidden_pid_count(), 1);
        assert!(ext.set_hidden_pid(5678, true));
        assert_eq!(ext.hidden_pid_count(), 2);
        assert!(ext.set_hidden_pid(1234, false));
        assert!(!ext.is_hidden_pid(1234));
        assert!(ext.is_hidden_pid(5678));
        ext.clear_hidden_pids();
        assert_eq!(ext.hidden_pid_count(), 0);
        assert!(!ext.is_hidden_pid(5678));
    }

    #[test]
    fn sve_uid_ext_table_bitmap_overflow_and_pids() {
        const { assert!(SveUidExtTable::SIZE == 4096) };
        let ext = SveUidExtTable::new();
        assert!(!ext.set_tree_denied(0, true));
        assert!(!ext.set_view_uid(0, true));
        for uid in [10_000u32, 10_300, 15_555, 20_239] {
            assert!(ext.set_tree_denied(uid, true));
            assert!(ext.set_view_uid(uid, true));
            assert!(ext.is_tree_denied(uid));
            assert!(ext.is_emulated_uid(uid));
        }
        assert!(!ext.is_tree_denied(9_999));
        assert!(!ext.is_tree_denied(20_240));
        assert!(ext.set_tree_denied(9_999, true));
        assert!(ext.is_tree_denied(9_999));
        for i in 0..(SVE_UID_OVERFLOW_SLOTS as u32 - 1) {
            assert!(ext.set_tree_denied(20_240 + i, true));
        }
        assert!(!ext.set_tree_denied(99910300, true));
        assert!(ext.set_tree_denied(9_999, false));
        assert!(!ext.is_tree_denied(9_999));
        assert!(ext.set_tree_denied(99910300, true));
        assert!(ext.is_tree_denied(99910300));
        for i in 0..HIDDEN_PID_EXT_SLOTS as u32 {
            assert!(ext.set_hidden_pid(30_000 + i, true));
        }
        assert!(!ext.set_hidden_pid(99_999, true));
        assert_eq!(ext.hidden_pid_count(), HIDDEN_PID_EXT_SLOTS);
        assert!(ext.is_hidden_pid(30_000));
        assert_ne!(ext.ext_bloom_mask(), 0);
        for p in 1000u32..(1000 + 181) {
            assert!(bloom4k_op(&ext.pid_bloom, p, true));
            assert!(bloom4k_op(&ext.pid_bloom, p, false));
        }
        let fp = (2000u32..4000u32)
            .filter(|&p| bloom4k_op(&ext.pid_bloom, p, false))
            .count();
        assert!(fp < 100, "4096-bit bloom FP too high: {fp}/2000");
        ext.clear_all();
        assert!(!ext.is_tree_denied(10_300));
        assert!(!ext.is_tree_denied(99910300));
        assert!(!ext.is_emulated_uid(20_239));
        ext.clear_hidden_pids();
        assert_eq!(ext.hidden_pid_count(), 0);
        assert_eq!(ext.ext_bloom_mask(), 0);
    }

    #[test]
    fn session_inflight_refcount_defers_release_and_prevents_self_revoke_deadlock() {
        let s = Session::new();
        let b = Binding {
            tgid: 0,
            start_time: 0xABCD,
            uid: 1000,
        };
        assert!(s.claim(&b, 42));
        assert!(s.try_acquire(&b));
        assert!(!s.try_acquire(&Binding { uid: 999, ..b }));
        s.release();
        assert_eq!(
            s.state.load(Ordering::Acquire) & SESS_STATE_MASK,
            SESS_CLOSING
        );
        assert_eq!(s.uid.load(Ordering::Acquire), 1000);
        assert_eq!(s.session_id.load(Ordering::Acquire), 42);
        assert!(!s.try_acquire(&b));
        s.release_inflight();
        assert_eq!(s.state.load(Ordering::Acquire), SESS_FREE);
        assert_eq!(s.uid.load(Ordering::Acquire), 0);
        assert_eq!(s.session_id.load(Ordering::Acquire), 0);
    }

    #[test]
    fn sve_runtime_ext_bloom_filter_and_kgsl_fops() {
        const { assert!(SveRuntimeExt::SIZE == 240) };
        let ext = SveRuntimeExt::new();
        assert!(!ext.has_hidden_pids());
        assert!(!ext.bloom_might_contain(1234));
        assert_eq!(ext.kgsl_fops(), 0);
        ext.set_kgsl_fops(0xFFFF_8000_0123_4000);
        assert_eq!(ext.kgsl_fops(), 0xFFFF_8000_0123_4000);
        for p in 100u32..(100 + HIDDEN_PID_SLOTS as u32) {
            assert!(ext.set_hidden_pid(p, true));
            assert!(ext.bloom_might_contain(p));
            assert!(ext.is_hidden_pid(p));
        }
        assert!(ext.has_hidden_pids());
        assert_eq!(ext.hidden_pid_count(), HIDDEN_PID_SLOTS);
        assert!(ext.set_hidden_pid(100, false));
        assert!(!ext.is_hidden_pid(100));
        assert!(ext.is_hidden_pid(101));
        ext.clear_hidden_pids();
        assert!(!ext.has_hidden_pids());
        assert_eq!(ext.hidden_pid_count(), 0);
    }

    #[test]
    fn boot_replay_ctl_throttles_and_serializes_replay() {
        assert_eq!(BootReplayCtl::SIZE, 16);
        let ctl = BootReplayCtl::new();
        let t0 = 1_000_000u64;
        assert!(!ctl.is_throttled_or_busy(t0));
        assert!(ctl.try_enter_throttled(t0));
        // While in flight, concurrent callers see busy.
        assert!(ctl.is_throttled_or_busy(t0));
        assert!(!ctl.try_enter_throttled(t0));
        assert!(!ctl.try_enter_immediate());
        ctl.leave();
        // Inside the backoff window, throttled entry is refused.
        assert!(ctl.is_throttled_or_busy(t0 + 100));
        assert!(!ctl.try_enter_throttled(t0 + 100));
        // Immediate entry bypasses the backoff window.
        assert!(ctl.try_enter_immediate());
        ctl.leave();
        // Once the backoff expires, throttled entry succeeds again.
        let t1 = t0 + REPLAY_BACKOFF_TICKS;
        assert!(!ctl.is_throttled_or_busy(t1));
        assert!(ctl.try_enter_throttled(t1));
        ctl.leave();
        // Counter rollback across warm reboot does not permanently wedge replay.
        assert!(!ctl.is_throttled_or_busy(0));
        assert!(ctl.try_enter_throttled(0));
        ctl.leave();
    }

    #[test]
    fn kernel_ptr_validation_accepts_mte_tags_and_rejects_user_and_err_ptrs() {
        // Untagged TTBR1 kernel VAs.
        assert!(is_valid_kernel_ptr(0xFFFF_8000_0000_0000));
        assert!(is_valid_kernel_ptr(0xFFFF_FF80_1234_5678));
        assert!(is_valid_kernel_ptr(0xFFFF_FFFF_FFFF_EFFF));
        // MTE-tagged kernel slab pointers (top byte 0xF0..=0xFE).
        assert!(is_valid_kernel_ptr(0xF3FF_8000_1234_5678));
        assert!(is_valid_kernel_ptr(0xFEFF_FF80_1234_5678));
        assert!(is_valid_kernel_ptr(0xF0FF_FFFF_FFFF_EFFF));
        // ERR_PTRs (untagged and tagged lookalikes) must be rejected.
        assert!(!is_valid_kernel_ptr(KERNEL_ERR_MIN));
        assert!(!is_valid_kernel_ptr((-2i64) as u64));
        assert!(!is_valid_kernel_ptr(0xF0FF_FFFF_FFFF_FFFE));
        assert!(!is_valid_kernel_ptr(0xFEFF_FFFF_FFFF_F000));
        // User pointers (even with top-byte tags) and NULL must be rejected.
        assert!(!is_valid_kernel_ptr(0));
        assert!(!is_valid_kernel_ptr(0x0000_007F_1234_5678));
        assert!(!is_valid_kernel_ptr(0xB400_007F_1234_5678));
        assert!(!is_valid_kernel_ptr(0xF400_007F_1234_5678));
    }
}
