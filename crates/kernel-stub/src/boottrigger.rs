// SPDX-License-Identifier: GPL-2.0-only
//! One-shot early-boot trigger.
//!
//! Fires on the first open of any path under /data/ while the su-channel allowlist is still empty,
//! which proves the data partition is mounted (a fixed filename proved too early on device). Userspace assistance is a dead end: call_usermodehelper returns 0,
//! but the helper runs in the kernel domain where SELinux (dontaudit) silently refuses every
//! write to adb_data_file / shell_data_file.
//!
//! The kernel itself can still read a file. So the trigger replays the su-channel UID allowlist from
//! /data/adb/phaseroot/allow.uids ("2000\n10315\n", one decimal UID per line) straight into the
//! writable State via filp_open / kernel_read / filp_close, executed under a temporary root cred
//! (prepare_kernel_cred(NULL)) whose securebits carry protocol::TRUSTED_AVC_SECUREBIT: init_cred
//! alone is not enough, because the kernel domain itself is denied adb_data_file reads (err=13 on
//! device), while our stateless avc_denied hook allows any denial raised for a trusted cred.
//!
//! Constraints honored here: no heap allocation, no sleeping, one bounded 512-byte read, and every
//! failure path (missing symbols, missing file, short read, full table) returns quietly after a
//! single printk line. revert_creds runs on all exits.

// Host builds compile this module only to run its unit tests; the code paths themselves are
// aarch64-only, so the constants and helpers they use read as dead there. The real check is the
// aarch64 clippy run in CI.
#![cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]

#[cfg(any(target_arch = "aarch64", test))]
use core::sync::atomic::Ordering;

#[cfg(any(target_arch = "aarch64", test))]
use shared_abi::offsets::OffsetSlot;
#[cfg(target_arch = "aarch64")]
use shared_abi::offsets::SymSlot;
#[cfg(any(target_arch = "aarch64", test))]
use shared_abi::PatchConfig;

#[cfg(target_arch = "aarch64")]
use crate::handshake;
#[cfg(any(target_arch = "aarch64", test))]
use crate::protocol;

/// Diagnostic tracing: development builds only.
///
/// A trace that announces the framework is itself evidence: anything able to read the kernel ring
/// buffer can read it, and a detector that is allowed on the device is exactly such a caller.
/// Release payloads therefore emit no diagnostics at all; build with the `diag-klog` feature to
/// get them back. Decision auditing is deliberately separate and stays on (see kaudit).
pub const DIAG: bool = cfg!(feature = "diag-klog");

/// Decision auditing through printk: off unless the build asks for it.
///
/// The durable policy record is the manager journal and the state tables say who is what; one ring
/// buffer line per decision is extra exposure for anyone who can read the kernel log, so release
/// payloads stay silent. Build with the audit-klog feature when tracing a specific incident.
pub const AUDIT: bool = cfg!(feature = "audit-klog");

/// Writes one diagnostic line; a no-op unless DIAG is enabled.
#[cfg(target_arch = "aarch64")]
unsafe fn kdiag(cfg: &PatchConfig, kernel_base: u64, saved_x18: u64, fmt: &[u8], arg: i64) {
    if !DIAG {
        return;
    }
    unsafe { klog(cfg, kernel_base, saved_x18, fmt, arg) };
}
/// Diagnostic logging through printk (no-op when the symbol is unavailable).
#[cfg(target_arch = "aarch64")]
unsafe fn klog(cfg: &PatchConfig, kernel_base: u64, saved_x18: u64, fmt: &[u8], arg: i64) {
    let rva = cfg.printk_rva();
    if rva == 0 {
        return;
    }
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let _ = unsafe {
        call_kernel(
            kernel_base + rva,
            saved_x18,
            fmt.as_ptr() as u64,
            arg as u64,
            0,
            0,
        )
    };
}

/// Path of the controlled-view subject list replayed at boot (NUL-terminated kernel string).
///
/// Same one-UID-per-line text format as the allowlist: the operator writes it with the CLI, and the
/// kernel restores the view policy by itself, so a fed subject keeps its view across a reboot.
#[cfg(target_arch = "aarch64")]
const VIEW_UIDS_PATH: &[u8] = b"/data/adb/phaseroot/view.uids\0";

/// Path of the tree-deny list replayed at boot (NUL-terminated kernel string).
///
/// Same one-UID-per-line format: the operator records which identities are convenient for su but must
/// not hand every process of that uid the module list.
const TREE_DENY_PATH: &[u8] = b"/data/adb/phaseroot/tree.deny\0";

/// Path of the UID allowlist replayed at boot (NUL-terminated kernel string).
#[cfg(target_arch = "aarch64")]
const ALLOW_UIDS_PATH: &[u8] = b"/data/adb/phaseroot/allow.uids\0";

/// Hard cap on the number of bytes read from the allowlist file (single-shot budget).
#[cfg(target_arch = "aarch64")]
/// Replay guard written by the operator side while any revocation is unconfirmed.
///
/// While this file exists the kernel must not rebuild any subject table from its derived file: the
/// derived file is a snapshot of a policy whose revocation has not been confirmed, and replaying it
/// is how an accepted revocation comes back.
const REPLAY_BLOCK_PATH: &[u8] = b"/data/adb/phaseroot/replay.block\0";

/// Header every derived table carries. A file without it was not written by the current publisher
/// (an older build, a hand edit, a half-finished migration) and is not a replay source.
///
/// The version is part of the header on purpose: `#pr-table v2` describes a format this parser does
/// not understand, and accepting it by its prefix alone is how a newer writer's file gets replayed
/// through a v1 reader.
pub(crate) const TABLE_HEADER: &[u8] = b"#pr-table v1";

const MAX_READ_BYTES: usize = 512;

/// Upper bound on kernel_read iterations (a partial read is resumed, never looped forever).
#[cfg(target_arch = "aarch64")]
const MAX_READ_ROUNDS: u32 = 4;

/// -ENOSYS: a required kernel symbol is missing from the config block.
#[cfg(target_arch = "aarch64")]
const ENOSYS: i64 = -38;

/// -EIO: open returned something that is neither a valid pointer nor an ERR_PTR.
#[cfg(target_arch = "aarch64")]
const EIO: i64 = -5;

/// Maximum number of UID entries replayed into State (matches the su-channel table size).
const MAX_REPLAY_UIDS: usize = crate::protocol::POLICY_UID_SLOTS;

/// Stack-resident UID list parsed from the allowlist file.
///
/// Fixed capacity, no allocation: the parser writes in place and stops at MAX_REPLAY_UIDS entries,
/// which is exactly the number of slots the kernel table holds.
#[derive(Clone, Copy)]
struct UidList {
    uids: [u32; MAX_REPLAY_UIDS],
    len: usize,
}

impl UidList {
    /// Empty list.
    const fn new() -> Self {
        Self {
            uids: [0; MAX_REPLAY_UIDS],
            len: 0,
        }
    }

    /// Filled prefix of the backing array.
    fn as_slice(&self) -> &[u32] {
        self.uids.get(..self.len).unwrap_or_default()
    }

    /// Appends one validated UID, skipping duplicates and silently overflowing past capacity.
    fn push_token(&mut self, value: u64, overflow: bool) {
        // uid 0 is rejected by the kernel table itself; drop it here so the counter stays truthful.
        if overflow || value == 0 || value > u64::from(u32::MAX) {
            return;
        }
        let uid = value as u32;
        if self.as_slice().contains(&uid) {
            return;
        }
        if let Some(slot) = self.uids.get_mut(self.len) {
            *slot = uid;
            self.len += 1;
        }
    }
}

/// Parses the allow.uids text format without allocating.
///
/// One decimal UID per line; any non-digit byte terminates a token, so CRLF, blank lines, and
/// trailing whitespace are tolerated. '#' starts a comment that runs to the next newline (or to the
/// end of the buffer). Out-of-range values (> u32::MAX) and 0 are dropped, duplicates are collapsed,
/// and at most MAX_REPLAY_UIDS entries are kept.
#[cfg(any(target_arch = "aarch64", test))]
fn parse_uid_list(text: &[u8]) -> UidList {
    let mut list = UidList::new();
    let mut cur: u64 = 0;
    let mut in_number = false;
    let mut overflow = false;
    let mut in_comment = false;
    for &b in text {
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            continue;
        }
        match b {
            b'0'..=b'9' => {
                in_number = true;
                // Saturating arithmetic: a 30-digit run must not become a panic in kernel context.
                cur = cur.saturating_mul(10).saturating_add(u64::from(b - b'0'));
                if cur > u64::from(u32::MAX) {
                    overflow = true;
                }
            }
            b'#' if !in_number => in_comment = true,
            _ => {
                if in_number {
                    list.push_token(cur, overflow);
                    cur = 0;
                    in_number = false;
                    overflow = false;
                }
                if b == b'#' {
                    in_comment = true;
                }
            }
        }
    }
    if in_number {
        list.push_token(cur, overflow);
    }
    list
}

/// Locates the writable State, initializing it if this is the first use of the boot.
///
/// Mirrors the first-use initialization in crate::scratch_state (magic / kernel base / live fops /
/// CNTVCT staleness checks) but recovers the kernel base from the payload's own placement via
/// handshake::stub_kernel_base, which -- unlike scratch_state -- needs no resume_pc and therefore
/// works from the do_filp_open hook. Returns None (fail-closed) when scratch_rva is unusable or the
/// State cannot be initialized.
/// Initializes the writable State from the payload's own placement, without needing a handshake.
///
/// The su decision path uses this when locate_live_state cannot see an initialized state yet
/// (first boot before any handshake): otherwise the very first su after a reboot would be denied
/// even though the allowlist replay already ran.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn ensure_state(cfg: &PatchConfig) -> Option<(&'static protocol::State, u64)> {
    let base = handshake::stub_kernel_base(cfg)?;
    let st = unsafe { replay_state(cfg, base) }?;
    Some((st, base))
}

#[cfg(target_arch = "aarch64")]
unsafe fn replay_state(cfg: &PatchConfig, kernel_base: u64) -> Option<&'static protocol::State> {
    let scratch = cfg.scratch();
    if scratch.scratch_rva == 0 || !scratch.scratch_rva.is_multiple_of(4096) {
        return None;
    }
    if scratch.scratch_size < protocol::State::SIZE as u64 {
        return None;
    }
    let ptr = kernel_base.checked_add(scratch.scratch_rva)?;
    // SAFETY: `ptr` is page-aligned inside the permanently reserved writable tail region.
    unsafe {
        let st = ptr as *mut protocol::State;
        let now = handshake::read_cntvct();
        let stale = !(*st).is_initialized(cfg.fast_fail_key)
            || (*st).kernel_base() != kernel_base
            || !handshake::fops_matches_live(cfg, &*st)
            || now < (*st).boot_cntvct.load(Ordering::Acquire);
        if stale {
            let lock_tag: u32 = ((cfg.fast_fail_key as u32)
                ^ ((cfg.fast_fail_key >> 32) as u32)
                ^ (kernel_base as u32))
                | 1;
            let prev = (*st).init_lock.swap(lock_tag, Ordering::AcqRel);
            if prev == lock_tag {
                for _ in 0..10_000 {
                    core::hint::spin_loop();
                    if (*st).is_initialized(cfg.fast_fail_key)
                        && (*st).kernel_base() == kernel_base
                        && handshake::fops_matches_live(cfg, &*st)
                    {
                        return Some(&*st);
                    }
                }
                return None;
            }
            let still_stale = !(*st).is_initialized(cfg.fast_fail_key)
                || (*st).kernel_base() != kernel_base
                || !handshake::fops_matches_live(cfg, &*st)
                || now < (*st).boot_cntvct.load(Ordering::Acquire);
            if still_stale {
                (*st).magic.store(0, Ordering::Release);
                protocol::State::zero_except_init_lock(st);
                if scratch.scratch_size
                    >= crate::KGSL_TABLE_OFFSET + protocol::KgslTable::SIZE as u64
                {
                    core::ptr::write_bytes(
                        (ptr + crate::KGSL_TABLE_OFFSET) as *mut protocol::KgslTable,
                        0,
                        1,
                    );
                }
                (*st).nonce_seq.store(1, Ordering::Relaxed);
                (*st).session_seq.store(1, Ordering::Relaxed);
                if !handshake::init_state(cfg, &*st) {
                    (*st).init_lock.store(0, Ordering::Release);
                    return None;
                }
                (*st).set_kernel_base(kernel_base);
                (*st).boot_cntvct.store(now, Ordering::Release);
                (*st).mark_initialized(cfg.fast_fail_key);
            }
            (*st).init_lock.store(0, Ordering::Release);
        }
        Some(&*st)
    }
}

/// Diagnostic: logs which branch of the su decision ran (grep dmesg for `su diag`).
///
/// Temporary instrumentation for the "first su after a reboot is denied" defect: it makes the
/// silent `Deny` branches distinguishable without a debugger on the device.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn su_diag(cfg: &PatchConfig, saved_x18: u64, code: u8, val: i64) {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return;
    };
    // Direct literals per branch: a match returning &[u8] would emit fat pointers into .rodata,
    // which the payload verifier rejects (see the inline su-path comparison in handshake.rs).
    match code {
        1 => unsafe { kdiag(cfg, base, saved_x18, b"su diag locate-hit\0", 0) },
        2 => unsafe { kdiag(cfg, base, saved_x18, b"su diag no-state\0", 0) },
        3 => unsafe { kdiag(cfg, base, saved_x18, b"su diag no-uid\0", 0) },
        4 => unsafe { kdiag(cfg, base, saved_x18, b"su diag backing-uid=%d\0", val) },
        5 => unsafe { kdiag(cfg, base, saved_x18, b"su diag ok uid=%d\0", val) },
        6 => unsafe { kdiag(cfg, base, saved_x18, b"su diag ensure st=%p\0", val) },
        7 => unsafe { kdiag(cfg, base, saved_x18, b"su diag replay=%d\0", val) },
        8 => unsafe { kdiag(cfg, base, saved_x18, b"access: view served uid=%d\0", val) },
        9 => unsafe { kdiag(cfg, base, saved_x18, b"sve view miss=%d\0", val) },
        10 => unsafe { kdiag(cfg, base, saved_x18, b"sve view path=%d\0", val) },
        11 => unsafe { kdiag(cfg, base, saved_x18, b"sve view ret=%d\0", val) },
        _ => {}
    }
}

/// Prepares a temporary root credential carrying the trusted-AVC securebit.
///
/// The redirects run their nested lookup under a substitute credential. `init_cred` carries the
/// kernel domain SID, and the kernel domain is denied the backing paths outright
/// (`adb_data_file`, `metadata_file`, `shell_data_file`): on a fresh boot, before any elevation
/// has recorded a kernel SID, `rust_avc_denied` answers that denial with -EACCES, so the very first
/// `su` fails even though the allowlist authorized it.
///
/// A freshly prepared root cred that inherits the caller's namespaces and carries the trusted marker
/// takes the `trusted_cred` branch of that hook instead. The caller must `override_creds` it, then
/// `revert_creds` it and `put_cred` it, each exactly once.
///
/// Returns 0 when the kernel helpers are unavailable or the allocation failed.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn prepare_trusted_cred(
    cfg: &PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
) -> u64 {
    let prep_cred_rva = cfg.cred_rva(0);
    if prep_cred_rva == 0 {
        return 0;
    }
    let Some(secbits_off) = cred_securebits_offset(cfg) else {
        return 0;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let task = unsafe { handshake::current_task_ptr() };
    let cred = unsafe { call_kernel(kernel_base + prep_cred_rva, saved_x18, task, 0, 0, 0) } as u64;
    if !handshake::is_valid_kernel_ptr(cred) {
        return 0;
    }
    // SAFETY: `cred` is a freshly allocated cred owned by this thread; securebits is a plain 4-byte
    // field, so one aligned read-modify-write is enough.
    unsafe {
        let bits = handshake::read_u32_at(cred, secbits_off);
        handshake::write_u32_at(cred, secbits_off, bits | protocol::TRUSTED_AVC_SECUREBIT);
    }
    cred
}

/// Audit trail: records that an unauthorized subject was served the su emulation.
///
/// The emulation entry runs with the caller's own credentials, so this kernel-side line is the reliable record of
/// who probed the entry; the recorded task group lives in the emulation table of the live state.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn note_su_emulation(cfg: &shared_abi::PatchConfig, saved_x18: u64, uid: u32) {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return;
    };
    if !AUDIT {
        return;
    }
    unsafe {
        klog(
            cfg,
            base,
            saved_x18,
            b"access: emulated entry uid=%d\0",
            uid as i64,
        )
    };
}

/// Audit trail: records one privacy-confinement decision (class 1 = /proc/<pid>, class 2 = raw fb).
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn note_sve_confine(
    cfg: &shared_abi::PatchConfig,
    saved_x18: u64,
    uid: u32,
    class: u32,
) {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return;
    };
    if !AUDIT {
        return;
    }
    if class == 3 {
        unsafe {
            klog(
                cfg,
                base,
                saved_x18,
                b"access: observation tool denied uid=%d\0",
                uid as i64,
            )
        };
        return;
    }
    if class == 1 {
        unsafe {
            klog(
                cfg,
                base,
                saved_x18,
                b"access: proc denied uid=%d\0",
                uid as i64,
            )
        };
    } else {
        unsafe {
            klog(
                cfg,
                base,
                saved_x18,
                b"access: raw fb denied uid=%d\0",
                uid as i64,
            )
        };
    }
}

/// Returns whether the su-channel allowlist still holds no UIDs (this boot has not replayed).
///
/// The empty table is the boot trigger's idempotence key: replay runs only while every slot is 0,
/// and each successful write makes the gate close permanently for the rest of the boot.
/// Diagnostic: logs why the su decision denied (uid + whether the table was empty).
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn note_su_deny(
    cfg: &shared_abi::PatchConfig,
    saved_x18: u64,
    uid: u32,
    empty: bool,
) {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return;
    };
    if !AUDIT {
        return;
    }
    let msg: &[u8] = if empty {
        b"access: su denied uid=%d table=empty\0"
    } else {
        b"access: su denied uid=%d table=present\0"
    };
    unsafe { klog(cfg, base, saved_x18, msg, uid as i64) };
    let _ = &msg;
}

/// Diagnostics only: whether the allowlist currently holds no subject.
///
/// This is **not** the replay gate any more. An empty table is ambiguous (nothing established yet
/// versus an owner who revoked the last grant), so the gate is the per-table applied marker; this
/// helper only feeds the audit line that distinguishes the two states in a log.
/// Whether a derived table may be used as a replay source.
///
/// The header check is the whole trust boundary: only a file the current single writer produced
/// carries it, so a stale or hand-written list cannot restore an authorization on its own.
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn table_is_trusted(text: &[u8]) -> bool {
    text.starts_with(TABLE_HEADER)
}

#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn allowlist_is_empty(state: &protocol::State) -> bool {
    state
        .allowed_uids
        .iter()
        .all(|slot| slot.load(Ordering::Acquire) == 0)
}

/// Byte offset of cred->securebits: it follows the eight 32-bit uid/gid slots (CredUid + 32) and
/// must stay inside the cred structure (below cap_effective). Same derivation the su channel uses
/// when it sets or checks the trusted marker.
#[cfg(any(target_arch = "aarch64", test))]
fn cred_securebits_offset(cfg: &PatchConfig) -> Option<usize> {
    let uid_off = cfg.offset_of_slot(OffsetSlot::CredUid.index())? as usize;
    let cap_eff_off = cfg.offset_of_slot(OffsetSlot::CredCapEff.index())? as usize;
    // Single derivation, shared with the elevation and `avc_denied` paths: a second, weaker copy of
    // this rule is how the marker write ends up overlapping the capability set.
    protocol::cred_securebits_offset(uid_off, cap_eff_off)
}

/// Reconciles every subject table that has not been established yet this boot.
///
/// Each table is reconciled independently and only while it has never been established: the derived
/// file may only be read in that first state. Once a table has been established, an empty table is
/// a decision (the owner revoked the last subject), not a gap, and re-reading the file there is how
/// a stale allowlist would resurrect a revoked grant.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn replay_into(
    cfg: &shared_abi::PatchConfig,
    state: &protocol::State,
    saved_x18: u64,
) -> usize {
    let mut applied = 0usize;
    if !state.allow_applied() {
        applied += unsafe { replay_allow_into(cfg, state, saved_x18) };
    }
    if !state.view_applied() {
        applied += unsafe { replay_view_into(cfg, state, saved_x18) };
    }
    if !state.tree_applied() {
        applied += unsafe { replay_tree_into(cfg, state, saved_x18) };
    }
    applied
}

/// Establishes one table from its derived file before a runtime delta is applied to it.
///
/// A single-subject runtime write says nothing about the other subjects of the same table, so the
/// write path reconciles the whole table first: otherwise an operator revoking one subject before
/// the boot replay ran would silently keep every other recorded subject out of its table for the
/// rest of that boot.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn ensure_table(
    cfg: &shared_abi::PatchConfig,
    state: &protocol::State,
    saved_x18: u64,
    table: u32,
) -> usize {
    match table {
        1 if !state.allow_applied() => unsafe { replay_allow_into(cfg, state, saved_x18) },
        2 if !state.view_applied() => unsafe { replay_view_into(cfg, state, saved_x18) },
        3 if !state.tree_applied() => unsafe { replay_tree_into(cfg, state, saved_x18) },
        _ => 0,
    }
}

/// Reads one derived UID file into `buf` through the trusted temporary credential.
///
/// Returns None when the file could not be read at all; an empty file is a successful read of an
/// empty list (see read_uids_file).
/// Whether a replay is currently forbidden by the operator-side guard.
///
/// The file's existence is the signal; its content is for the operator. A read error means "no
/// file", which is the normal, unblocked state.
#[cfg(target_arch = "aarch64")]
unsafe fn replay_blocked(cfg: &shared_abi::PatchConfig, kernel_base: u64, saved_x18: u64) -> bool {
    let mut buf = [0u8; 32];
    let n = unsafe { read_uids_file(cfg, kernel_base, saved_x18, REPLAY_BLOCK_PATH, &mut buf) };
    if n == -2 {
        // -ENOENT: the guard file does not exist, which is the normal, unblocked state.
        return false;
    }
    // Everything else blocks, including "exists but empty" (0) and any read failure: a guard whose
    // state cannot be read is not evidence that there is no guard.
    true
}

#[cfg(target_arch = "aarch64")]
unsafe fn read_list<'a>(
    cfg: &shared_abi::PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
    path: &[u8],
    buf: &'a mut [u8],
) -> Option<&'a [u8]> {
    // SAFETY: EL1 hook context, stack buffer bounded by MAX_READ_BYTES.
    let bytes = unsafe { read_uids_file(cfg, kernel_base, saved_x18, path, buf) };
    if bytes < 0 {
        return None;
    }
    if bytes as usize >= buf.len() {
        // The buffer filled up: the file is longer than this reader can vouch for, so the snapshot
        // is incomplete. A partial list is not a smaller decision, it is an unknown one.
        return None;
    }
    buf.get(..bytes as usize)
}

#[cfg(target_arch = "aarch64")]
unsafe fn replay_allow_into(
    cfg: &shared_abi::PatchConfig,
    state: &protocol::State,
    saved_x18: u64,
) -> usize {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return 0;
    };
    if unsafe { replay_blocked(cfg, base, saved_x18) } {
        // The operator side is holding an unconfirmed revocation: rebuild nothing this boot.
        state.mark_allow_applied();
        return 0;
    }
    let mut buf = [0u8; MAX_READ_BYTES];
    let text = unsafe { read_list(cfg, base, saved_x18, ALLOW_UIDS_PATH, &mut buf) };
    let Some(text) = text else {
        // The file could not be read at all. During early boot that is normal: /data is not decrypted
        // yet, so the read fails with ENOENT even though the table exists. Closing the gate here is
        // what made the first su after a reboot permanently denied - the attempt was recorded as
        // "table established" while the table was empty, and no later caller ever retried. Leave it
        // unapplied instead; the next caller retries, and the cost is one failed open per attempt.
        return 0;
    };
    let trusted = table_is_trusted(text);
    if !trusted {
        // Fail closed: the table was never published or is malformed/untrusted.
        state.mark_allow_applied();
        return 0;
    }

    let list = parse_uid_list(text);
    let mut applied = 0usize;
    for uid in list.as_slice() {
        if state.set_policy_uid(*uid, true) {
            applied += 1;
        }
    }
    state.mark_allow_applied();
    applied
}

/// Reads tree.deny and applies it to the given state (no gate).
///
/// Deliberately decoupled from the allowlist: an identity that is convenient for running su must
/// not automatically read the framework tree, so the two tables are persisted and replayed apart.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn replay_tree_into(
    cfg: &shared_abi::PatchConfig,
    state: &protocol::State,
    saved_x18: u64,
) -> usize {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return 0;
    };
    if unsafe { replay_blocked(cfg, base, saved_x18) } {
        // No replay: the deny table stays unknown, and unknown must not read as "unrestricted".
        state.mark_tree_applied();
        state.mark_tree_unavailable();
        return 0;
    }
    let mut buf = [0u8; MAX_READ_BYTES];
    let Some(text) = (unsafe { read_list(cfg, base, saved_x18, TREE_DENY_PATH, &mut buf) }) else {
        // Missing, unreadable or longer than the reader can vouch for: the deny set is unknown, and
        // unknown must not read as "unrestricted". Stay on the conservative side.
        state.mark_tree_applied();
        state.mark_tree_unavailable();
        return 0;
    };
    if !table_is_trusted(text) {
        state.mark_tree_applied();
        state.mark_tree_unavailable();
        return 0;
    }
    let list = parse_uid_list(text);
    let mut applied = 0usize;
    // A denial that could not be recorded (kernel table full, short write) would silently lift the
    // restriction for that subject, so a partial table is reported as unavailable, not as applied.
    let mut complete = true;
    for uid in list.as_slice() {
        if state.set_tree_denied(*uid, true) {
            applied += 1;
        } else {
            complete = false;
        }
    }
    state.mark_tree_applied();
    if complete {
        state.clear_tree_unavailable();
    } else {
        state.mark_tree_unavailable();
    }
    applied
}

/// Reads view.uids and applies it to the given state (no gate): each UID is served the controlled view.
///
/// Deliberately separate from the allowlist: a view is an operator policy decision, so it has to
/// survive a reboot even when no manager is around to re-apply it.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn replay_view_into(
    cfg: &shared_abi::PatchConfig,
    state: &protocol::State,
    saved_x18: u64,
) -> usize {
    let Some(base) = handshake::stub_kernel_base(cfg) else {
        return 0;
    };
    if unsafe { replay_blocked(cfg, base, saved_x18) } {
        state.mark_view_applied();
        return 0;
    }
    let mut buf = [0u8; MAX_READ_BYTES];
    let Some(text) = (unsafe { read_list(cfg, base, saved_x18, VIEW_UIDS_PATH, &mut buf) }) else {
        return 0;
    };
    if !table_is_trusted(text) {
        state.mark_view_applied();
        return 0;
    }
    let list = parse_uid_list(text);
    let mut applied = 0usize;
    for uid in list.as_slice() {
        if state.set_view_uid(*uid, true) {
            applied += 1;
        }
    }
    state.mark_view_applied();
    applied
}

/// Opens /data/adb/phaseroot/allow.uids under a trusted temporary root cred and reads at most buf.len()
/// bytes.
///
/// Returns the number of bytes written into buf (> 0) or a negative errno. Every failure is logged
/// here with its reason, so the caller only has to act on the result: revert_creds and put_cred run
/// on all paths, after the file is closed and before returning.
///
/// # Safety
///
/// Must run at EL1 from the do_filp_open hook with a valid saved_x18 SCS pointer.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn read_uids_file(
    cfg: &PatchConfig,
    kernel_base: u64,
    saved_x18: u64,
    path: &[u8],
    buf: &mut [u8],
) -> i64 {
    let filp = cfg.fileio_rva(0);
    let kread = cfg.fileio_rva(1);
    let fclose = cfg.fileio_rva(2);
    if filp == 0 || kread == 0 || fclose == 0 {
        unsafe { kdiag(cfg, kernel_base, saved_x18, b"no fileio symbols\0", 0) };
        return ENOSYS;
    }
    let prep_cred_rva = cfg.cred_rva(0);
    let put_cred_rva = cfg.cred_rva(1);
    if prep_cred_rva == 0 || put_cred_rva == 0 {
        unsafe { kdiag(cfg, kernel_base, saved_x18, b"no cred helpers\0", 0) };
        return ENOSYS;
    }
    let Some(override_creds) = cfg.symbol_va(SymSlot::OverrideCreds.index(), kernel_base) else {
        unsafe { kdiag(cfg, kernel_base, saved_x18, b"no override_creds\0", 0) };
        return ENOSYS;
    };
    let Some(revert_creds) = cfg.symbol_va(SymSlot::RevertCreds.index(), kernel_base) else {
        unsafe { kdiag(cfg, kernel_base, saved_x18, b"no revert_creds\0", 0) };
        return ENOSYS;
    };
    let Some(secbits_off) = cred_securebits_offset(cfg) else {
        unsafe { kdiag(cfg, kernel_base, saved_x18, b"no securebits off\0", 0) };
        return ENOSYS;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }

    // A temporary root cred instead of init_cred: init_cred carries the kernel domain SID, and the
    // kernel domain is denied adb_data_file / metadata_file reads outright (observed err=13 on
    // device). The temporary cred inherits the same SID, but we mark it trusted so our stateless
    // avc_denied hook allows the denial instead. prepare_kernel_cred allocates with GFP_KERNEL, which
    // is fine here: do_filp_open runs in process context, never in an atomic section.
    // SAFETY: NULL asks for a cred derived from init_cred; the result is exclusively ours.
    // Some vendor kernels reject NULL here; pass the current task instead (the helper only uses it
    // for namespace/group inheritance, which is fine for a temporary root credential).
    let task = unsafe { handshake::current_task_ptr() };
    let cred = unsafe { call_kernel(kernel_base + prep_cred_rva, saved_x18, task, 0, 0, 0) } as u64;
    if !handshake::is_valid_kernel_ptr(cred) {
        unsafe {
            klog(
                cfg,
                kernel_base,
                saved_x18,
                b"cred prep failed ptr=%p\0",
                cred as i64,
            )
        };
        return -12; // -ENOMEM
    }
    // SAFETY: cred is a freshly allocated struct cred owned by this thread; securebits is a plain
    // 4-byte field, so a single aligned read-modify-write is sufficient.
    unsafe {
        let bits = handshake::read_u32_at(cred, secbits_off);
        handshake::write_u32_at(cred, secbits_off, bits | protocol::TRUSTED_AVC_SECUREBIT);
    }

    // SAFETY: override_creds takes its own reference; it is dropped by revert_creds below.
    let old_cred = unsafe { call_kernel(override_creds, saved_x18, cred, 0, 0, 0) } as u64;
    // SAFETY: path is a NUL-terminated kernel string supplied by this module; O_RDONLY is 0.
    let file =
        unsafe { call_kernel(kernel_base + filp, saved_x18, path.as_ptr() as u64, 0, 0, 0) } as u64;

    let mut total: i64 = 0;
    let mut err: i64 = 0;
    if handshake::is_valid_kernel_ptr(file) {
        let mut pos: i64 = 0;
        let mut rounds = 0u32;
        while rounds < MAX_READ_ROUNDS {
            rounds += 1;
            let done = total as usize;
            let Some(want) = buf.len().checked_sub(done) else {
                break;
            };
            if want == 0 {
                break;
            }
            let dst = unsafe { buf.as_mut_ptr().add(done) } as u64;
            let pos_ptr = &mut pos as *mut i64 as u64;
            // SAFETY: file is a live struct file * opened above; dst is inside buf
            // (done + want == buf.len()); pos is a stack loff_t.
            let n = unsafe {
                call_kernel(
                    kernel_base + kread,
                    saved_x18,
                    file,
                    dst,
                    want as u64,
                    pos_ptr,
                )
            };
            if n <= 0 {
                // 0 is EOF; a negative value is an errno for the first round only.
                if n < 0 && total == 0 {
                    err = n;
                }
                break;
            }
            match total.checked_add(n) {
                Some(next) if next as usize <= buf.len() => total = next,
                // A driver that claims more than we asked for: keep what we trust and stop.
                _ => break,
            }
            if (n as usize) < want {
                break;
            }
        }
        // SAFETY: same live struct file *; filp_close drops the reference (id unused).
        let _ = unsafe { call_kernel(kernel_base + fclose, saved_x18, file, 0, 0, 0) };
    } else {
        let raw = file as i64;
        err = if raw < 0 { raw } else { EIO };
    }
    if old_cred != 0 {
        // SAFETY: symmetrically restores the caller's credentials, exactly once, on every path.
        let _ = unsafe { call_kernel(revert_creds, saved_x18, old_cred, 0, 0, 0) };
    }
    // Drop the prepare_kernel_cred reference exactly once, on every path. It runs after revert_creds
    // (which releases the reference override_creds took) and after filp_close (the open file held its
    // own reference through f_cred), so the last put is ours alone.
    let _ = unsafe { call_kernel(kernel_base + put_cred_rva, saved_x18, cred, 0, 0, 0) };

    if total == 0 {
        if err == 0 && handshake::is_valid_kernel_ptr(file) {
            // Opened successfully and reached EOF immediately: a legitimately empty file. This has
            // to be distinguishable from a failure, because "the derived list is empty" is a
            // decision that must close the replay gate, while "the file did not open" must leave it
            // open for a later attempt.
            return 0;
        }
        let err = if err == 0 { -2 } else { err }; // -ENOENT: exists but yielded no bytes.
        unsafe { kdiag(cfg, kernel_base, saved_x18, b"read failed err=%d\0", -err) };
        return err;
    }
    total
}

/// Runs the allowlist replay once per boot.
///
/// # Safety
///
/// Must be called at EL1 from the do_filp_open hook with a valid struct filename *.
#[cfg(target_arch = "aarch64")]
/// Runs the boot-time table replay and, in recovery builds, the one-shot entry repair.
///
/// # Safety
///
/// Must be called at EL1 from the file hooks with a valid struct filename *.
/// Runs the boot-time table replay.
///
/// # Safety
///
/// Must be called at EL1 from the file hooks with a valid struct filename *.
pub unsafe fn maybe_trigger(filename_ptr: u64, saved_x18: u64) {
    if !handshake::is_valid_kernel_ptr(filename_ptr) {
        return;
    }
    // SAFETY: first field of struct filename is const char *name.
    let name_ptr = unsafe { handshake::read_u64_at(filename_ptr, 0) };
    if !handshake::is_valid_kernel_ptr(name_ptr) {
        return;
    }
    // Cheap pre-check before paying for the 512-byte config snapshot on every open: any /data path
    // proves the data partition is mounted. No fixed filename is matched any more -- the trigger used
    // to key on /data/system/packages.xml, which is opened before /data/adb/phaseroot/allow.uids
    // becomes visible (observed err=2 on device).
    // Fire on /data/ opens (the partition is up) *and* on the su entry lookup: the state can be
    // re-initialized by the normal handshake path, which wipes the allowlist, so the first su
    // after that must be able to rebuild it before its own allow check runs.
    let is_data = unsafe { handshake::cstr_starts_with(name_ptr, b"/data/") };
    let is_entry = unsafe { handshake::cstr_eq(name_ptr, b"/product/bin/su") };
    if !is_data && !is_entry {
        return;
    }
    // Never fire for our own nested open: while the read is in flight the table is still empty, so
    // filp_open("/data/adb/phaseroot/allow.uids") would re-enter this hook and recurse forever.
    if unsafe { handshake::cstr_eq(name_ptr, ALLOW_UIDS_PATH) }
        || unsafe { handshake::cstr_eq(name_ptr, VIEW_UIDS_PATH) }
        || unsafe { handshake::cstr_eq(name_ptr, TREE_DENY_PATH) }
        || unsafe { handshake::cstr_eq(name_ptr, REPLAY_BLOCK_PATH) }
    {
        // Every file this trigger reads must be on this list. The guard file is read by the replay
        // itself, so leaving it out made the hook re-enter its own open: measured on device as a
        // boot that never reached init.
        return;
    }
    // Steady state: every subject table has been established this boot, so there is nothing to do.
    // Answering that here costs four field reads; doing it after the snapshot below would charge the
    // 512-byte config copy to every open under /data for the whole boot.
    if crate::state_gates_closed() {
        if is_entry && DIAG {
            if let Some(cfg) = unsafe { crate::config_snapshot() } {
                if let Some(kernel_base) = handshake::stub_kernel_base(&cfg) {
                    unsafe { kdiag(&cfg, kernel_base, saved_x18, b"mt entry present\0", 0) };
                }
            }
        }
        return;
    }
    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return;
    };
    let Some(kernel_base) = handshake::stub_kernel_base(&cfg) else {
        return;
    };
    let Some(state) = (unsafe { replay_state(&cfg, kernel_base) }) else {
        unsafe { kdiag(&cfg, kernel_base, saved_x18, b"no state\0", 0) };
        return;
    };
    // Diagnostic: only the su entry lookup logs, so this cannot storm the log.
    if is_entry {
        unsafe {
            kdiag(
                &cfg,
                kernel_base,
                saved_x18,
                b"mt entry st=%p\0",
                state as *const protocol::State as u64 as i64,
            )
        };
    }
    // Idempotence gate: once every table has been established this boot, every later /data open is
    // a no-op and stays silent (no printk storm from the thousands of /data opens per boot).
    //
    // The gate is the per-table applied marker, not the emptiness of the allowlist: a table the
    // operator emptied on purpose must not be re-read from its derived file.
    if state.allow_applied() && state.view_applied() && state.tree_applied() {
        if is_entry {
            unsafe { kdiag(&cfg, kernel_base, saved_x18, b"mt entry present\0", 0) };
        }
        return;
    }
    if is_entry {
        unsafe { kdiag(&cfg, kernel_base, saved_x18, b"mt entry pending\0", 0) };
    }
    // Diagnostic: prove the hook reached the replay code (grep dmesg for this line).
    unsafe { kdiag(&cfg, kernel_base, saved_x18, b"filp hit\0", 0) };

    let replayed = unsafe { replay_into(&cfg, state, saved_x18) };
    unsafe {
        kdiag(
            &cfg,
            kernel_base,
            saved_x18,
            b"replay n=%d\0",
            replayed as i64,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::{parse_uid_list, table_is_trusted, MAX_REPLAY_UIDS};

    #[test]
    fn only_a_header_carrying_table_is_a_replay_source() {
        assert!(table_is_trusted(b"#pr-table v1\n2000\n"));
        assert!(table_is_trusted(b"#pr-table v1\n"));
        assert!(table_is_trusted(b"#pr-table v1 gen=53\n2000\n"));
        // A file from an older writer (or a hand edit) has no header and must not restore anything.
        assert!(!table_is_trusted(b"2000\n10315\n"));
        assert!(!table_is_trusted(b""));
        // A different format version is not this parser's input, and neither is a lookalike.
        assert!(!table_is_trusted(b"#pr-table v2 gen=7\n2000\n"));
        assert!(!table_is_trusted(b"#pr-tableX v1\n2000\n"));
    }

    #[test]
    fn parses_the_documented_one_uid_per_line_format() {
        let list = parse_uid_list(b"2000\n10315\n");
        assert_eq!(list.as_slice(), &[2000, 10315]);
    }

    #[test]
    fn tolerates_crlf_blanks_and_missing_trailing_newline() {
        let list = parse_uid_list(b"\r\n2000\r\n\r\n  10315 \r\n\n7");
        assert_eq!(list.as_slice(), &[2000, 10315, 7]);
    }

    #[test]
    fn comment_lines_are_ignored_to_the_next_newline() {
        let list = parse_uid_list(b"# header 999\n2000 # trailing\n#10315\n42\n");
        assert_eq!(list.as_slice(), &[2000, 42]);
    }

    #[test]
    fn rejects_zero_and_out_of_range_values() {
        // 0 is dropped, u32::MAX is kept, u32::MAX + 1 and a 20-digit run overflow, and "0x10"
        // is two tokens ("0" dropped, "10" kept) because hex notation is not part of the format.
        let list = parse_uid_list(b"0\n4294967295\n4294967296\n99999999999999999999\n0x10\n");
        assert_eq!(list.as_slice(), &[u32::MAX, 10]);
    }

    #[test]
    fn collapses_duplicates_and_caps_at_the_table_size() {
        let mut text = Vec::new();
        for i in 0..(MAX_REPLAY_UIDS + 20) {
            text.extend_from_slice(format!("{}\n", 200_000 + i).as_bytes());
        }
        // A duplicate of the first entry must not consume another slot.
        text.extend_from_slice(b"200000\n");
        let list = parse_uid_list(&text);
        assert_eq!(list.as_slice().len(), MAX_REPLAY_UIDS);
        assert_eq!(list.as_slice().first(), Some(&200_000));
        assert_eq!(
            list.as_slice().last(),
            Some(&(200_000 + MAX_REPLAY_UIDS as u32 - 1))
        );
    }

    /// Guards the in-place zeroing used by the kernel-side State initializer: the read-only
    /// template must be "all zero except the two sequence counters", otherwise skipping the
    /// 2896-byte copy would leave the live State subtly wrong.
    #[test]
    fn state_template_is_zero_except_sequence_counters() {
        use crate::protocol::State;
        let tmpl = State::new();
        let base = (&tmpl as *const State) as usize;
        let seq_offsets = [
            (&tmpl.nonce_seq as *const _ as usize) - base,
            (&tmpl.session_seq as *const _ as usize) - base,
        ];
        // SAFETY: tmpl is a live, fully initialized State; the slice covers exactly its bytes.
        let bytes = unsafe { core::slice::from_raw_parts(base as *const u8, State::SIZE) };
        for (i, byte) in bytes.iter().enumerate() {
            match seq_offsets
                .iter()
                .find(|off| (**off..**off + 8).contains(&i))
            {
                Some(off) => {
                    // Little-endian 1: first byte 1, remaining seven 0.
                    let want = [1u8, 0, 0, 0, 0, 0, 0, 0]
                        .get(i - off)
                        .copied()
                        .unwrap_or(0);
                    assert_eq!(*byte, want, "sequence counter byte {i} differs");
                }
                None => assert_eq!(*byte, 0, "State::new() byte {i} must be zero"),
            }
        }
    }

    /// Pins the cred->securebits derivation: eight 32-bit uid/gid slots, inside the struct, and
    /// rejected when cap_effective would overlap it or when the uid slot is unset.
    #[test]
    fn securebits_offset_follows_the_uid_slots_and_stays_below_cap_effective() {
        use super::cred_securebits_offset;
        use shared_abi::offsets::OffsetSlot;
        use shared_abi::PatchConfig;
        let mut cfg = PatchConfig::default();
        let uid = OffsetSlot::CredUid.index();
        let cap = OffsetSlot::CredCapEff.index();
        // Array slots are indexed through get_mut: the crate forbids panicking index syntax.
        if let Some(slot) = cfg.offsets.get_mut(uid) {
            *slot = 40;
        }
        if let Some(slot) = cfg.offsets.get_mut(cap) {
            *slot = 80;
        }
        assert_eq!(cred_securebits_offset(&cfg), Some(72));
        // cap_effective too close: the 4-byte marker would overlap the capability set.
        if let Some(slot) = cfg.offsets.get_mut(cap) {
            *slot = 74;
        }
        assert_eq!(cred_securebits_offset(&cfg), None);
        // Unset uid slot (OFF_INVALID) fails closed.
        let mut cfg = PatchConfig::default();
        if let Some(slot) = cfg.offsets.get_mut(uid) {
            *slot = 40;
        }
        assert_eq!(cred_securebits_offset(&cfg), None);
    }

    /// The boot trigger fires only while the table is empty; a single landed UID must close the gate
    /// for the rest of the boot, and a full revoke must reopen it.
    #[test]
    fn allowlist_gate_closes_on_first_replay_and_reopens_after_revoke() {
        use super::allowlist_is_empty;
        use crate::protocol::State;
        let st = State::new();
        assert!(allowlist_is_empty(&st));
        assert!(st.set_policy_uid(2000, true));
        assert!(!allowlist_is_empty(&st));
        assert!(!st.set_policy_uid(0, true)); // uid 0 never enters the table
        assert!(!allowlist_is_empty(&st));
        assert!(st.set_policy_uid(2000, false));
        assert!(allowlist_is_empty(&st));
    }

    #[test]
    fn empty_or_garbage_input_yields_no_entries() {
        assert!(parse_uid_list(b"").as_slice().is_empty());
        assert!(parse_uid_list(b"#only a comment\n\n   ")
            .as_slice()
            .is_empty());
        assert!(parse_uid_list(b"abc-def").as_slice().is_empty());
    }
}
