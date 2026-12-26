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
#[cfg(test)]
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

/// Writes one diagnostic line; compiled to a no-op unless `diag-klog` is enabled.
#[cfg(all(target_arch = "aarch64", feature = "diag-klog"))]
unsafe fn kdiag(kernel_base: u64, saved_x18: u64, fmt: &[u8], arg: i64) {
    unsafe { klog(kernel_base, saved_x18, fmt, arg) };
}

/// No-op stub when `diag-klog` is disabled so release builds drop all diagnostic format strings.
#[cfg(all(target_arch = "aarch64", not(feature = "diag-klog")))]
#[inline(always)]
unsafe fn kdiag(_kernel_base: u64, _saved_x18: u64, _fmt: &[u8], _arg: i64) {}
/// Diagnostic logging through printk (no-op when the symbol is unavailable).
#[cfg(target_arch = "aarch64")]
unsafe fn klog(kernel_base: u64, saved_x18: u64, fmt: &[u8], arg: i64) {
    let rva = crate::fast_printk_rva();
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

/// Path of the SVE kernel extension feature flags replayed at boot (NUL-terminated kernel string).
#[cfg(target_arch = "aarch64")]
const SVE_EXT_PATH: &[u8] = b"/data/adb/phaseroot/sve.ext\0";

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
pub(crate) unsafe fn ensure_state() -> Option<(&'static protocol::State, u64)> {
    let base = handshake::stub_kernel_base_from(crate::fast_stub_rva())?;
    let st = unsafe { crate::init_or_get_state(base) }?;
    Some((st, base))
}

/// Returns whether `name_ptr` points to one of the kernel-side replay files.
///
/// # Safety
///
/// `name_ptr` must be a validated kernel string pointer.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn is_internal_replay_path(name_ptr: u64) -> bool {
    unsafe {
        handshake::cstr_eq(name_ptr, ALLOW_UIDS_PATH)
            || handshake::cstr_eq(name_ptr, VIEW_UIDS_PATH)
            || handshake::cstr_eq(name_ptr, TREE_DENY_PATH)
            || handshake::cstr_eq(name_ptr, SVE_EXT_PATH)
            || handshake::cstr_eq(name_ptr, REPLAY_BLOCK_PATH)
    }
}

/// Diagnostic: logs which branch of the su decision ran (grep dmesg for `su diag`).
///
/// Compiled to a no-op unless `diag-klog` is enabled.
#[cfg(all(target_arch = "aarch64", feature = "diag-klog"))]
pub(crate) unsafe fn su_diag(saved_x18: u64, code: u8, val: i64) {
    let Some(base) = handshake::stub_kernel_base_from(crate::fast_stub_rva()) else {
        return;
    };
    // Direct literals per branch: a match returning &[u8] would emit fat pointers into .rodata,
    // which the payload verifier rejects (see the inline su-path comparison in handshake.rs).
    match code {
        1 => unsafe { kdiag(base, saved_x18, b"su diag locate-hit\0", 0) },
        2 => unsafe { kdiag(base, saved_x18, b"su diag no-state\0", 0) },
        3 => unsafe { kdiag(base, saved_x18, b"su diag no-uid\0", 0) },
        4 => unsafe { kdiag(base, saved_x18, b"su diag backing-uid=%d\0", val) },
        5 => unsafe { kdiag(base, saved_x18, b"su diag ok uid=%d\0", val) },
        6 => unsafe { kdiag(base, saved_x18, b"su diag ensure st=%p\0", val) },
        7 => unsafe { kdiag(base, saved_x18, b"su diag replay=%d\0", val) },
        8 => unsafe { kdiag(base, saved_x18, b"access: view served uid=%d\0", val) },
        9 => unsafe { kdiag(base, saved_x18, b"sve view miss=%d\0", val) },
        10 => unsafe { kdiag(base, saved_x18, b"sve view path=%d\0", val) },
        11 => unsafe { kdiag(base, saved_x18, b"sve view ret=%d\0", val) },
        _ => {}
    }
}

/// No-op stub when `diag-klog` is disabled.
#[cfg(all(target_arch = "aarch64", not(feature = "diag-klog")))]
#[inline(always)]
pub(crate) unsafe fn su_diag(_saved_x18: u64, _code: u8, _val: i64) {}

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
pub(crate) unsafe fn prepare_trusted_cred(kernel_base: u64, saved_x18: u64) -> u64 {
    let prep_cred_rva = crate::fast_cred_rva(0);
    if prep_cred_rva == 0 {
        return 0;
    }
    let Some(secbits_off) = cred_securebits_offset_fast() else {
        return 0;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    // Prefer `&init_task` so the cloned cred always carries uid 0 even when a non-root process
    // triggers replay; fall back to `current` only when legacy configs leave slot 25 empty.
    let task = crate::fast_sym_va(SymSlot::InitTask, kernel_base)
        .unwrap_or_else(|| unsafe { handshake::current_task_ptr() });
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
pub(crate) unsafe fn note_su_emulation(saved_x18: u64, uid: u32) {
    if !AUDIT {
        return;
    }
    let Some(base) = handshake::stub_kernel_base_from(crate::fast_stub_rva()) else {
        return;
    };
    unsafe {
        klog(
            base,
            saved_x18,
            b"access: emulated entry uid=%d\0",
            uid as i64,
        )
    };
}

/// Returns whether the su-channel allowlist still holds no UIDs (this boot has not replayed).
///
/// The empty table is the boot trigger's idempotence key: replay runs only while every slot is 0,
/// and each successful write makes the gate close permanently for the rest of the boot.
/// Diagnostic: logs why the su decision denied (uid + whether the table was empty).
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn note_su_deny(saved_x18: u64, uid: u32, empty: bool) {
    if !AUDIT {
        return;
    }
    let Some(base) = handshake::stub_kernel_base_from(crate::fast_stub_rva()) else {
        return;
    };
    let msg: &[u8] = if empty {
        b"access: su denied uid=%d table=empty\0"
    } else {
        b"access: su denied uid=%d table=present\0"
    };
    unsafe { klog(base, saved_x18, msg, uid as i64) };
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
#[cfg(test)]
fn cred_securebits_offset(cfg: &PatchConfig) -> Option<usize> {
    let uid_off = cfg.offset_of_slot(OffsetSlot::CredUid.index())? as usize;
    let cap_eff_off = cfg.offset_of_slot(OffsetSlot::CredCapEff.index())? as usize;
    // Single derivation, shared with the elevation and `avc_denied` paths: a second, weaker copy of
    // this rule is how the marker write ends up overlapping the capability set.
    protocol::cred_securebits_offset(uid_off, cap_eff_off)
}

/// Zero-copy `cred->securebits` offset derivation for `aarch64` kernel paths.
#[cfg(target_arch = "aarch64")]
fn cred_securebits_offset_fast() -> Option<usize> {
    let uid_off = crate::fast_offset(OffsetSlot::CredUid)?;
    let cap_eff_off = crate::fast_offset(OffsetSlot::CredCapEff)?;
    protocol::cred_securebits_offset(uid_off, cap_eff_off)
}

/// Reconciles every subject table that has not been established yet this boot.
///
/// Each table is reconciled independently and only while it has never been established: the derived
/// file may only be read in that first state. Once a table has been established, an empty table is
/// a decision (the owner revoked the last subject), not a gap, and re-reading the file there is how
/// a stale allowlist would resurrect a revoked grant.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn replay_into(state: &protocol::State, saved_x18: u64) -> usize {
    let Some(base) = handshake::stub_kernel_base_from(crate::fast_stub_rva()) else {
        return 0;
    };
    if unsafe { replay_blocked(base, saved_x18) } {
        if !state.allow_applied() {
            state.mark_allow_applied();
        }
        if !state.view_applied() {
            state.mark_view_applied();
        }
        if !state.tree_applied() {
            state.mark_tree_applied();
            state.mark_tree_unavailable();
        }
        if let Some(ext) = unsafe { crate::locate_sve_ext(base) } {
            if !ext.ext_applied() {
                ext.mark_ext_applied();
            }
        }
        return 0;
    }
    let mut applied = 0usize;
    if !state.allow_applied() {
        applied += unsafe { replay_table_unblocked(base, state, saved_x18, 1, ALLOW_UIDS_PATH) };
    }
    if !state.view_applied() {
        applied += unsafe { replay_table_unblocked(base, state, saved_x18, 2, VIEW_UIDS_PATH) };
    }
    if !state.tree_applied() {
        applied += unsafe { replay_table_unblocked(base, state, saved_x18, 3, TREE_DENY_PATH) };
    }
    if let Some(ext) = unsafe { crate::locate_sve_ext(base) } {
        if !ext.ext_applied() {
            let _ = unsafe { replay_table_unblocked(base, state, saved_x18, 4, SVE_EXT_PATH) };
        }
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
pub(crate) unsafe fn ensure_table(state: &protocol::State, saved_x18: u64, table: u32) -> usize {
    let Some(base) = handshake::stub_kernel_base_from(crate::fast_stub_rva()) else {
        return 0;
    };
    if unsafe { replay_blocked(base, saved_x18) } {
        return 0;
    }
    match table {
        1 if !state.allow_applied() => unsafe {
            replay_table_unblocked(base, state, saved_x18, 1, ALLOW_UIDS_PATH)
        },
        2 if !state.view_applied() => unsafe {
            replay_table_unblocked(base, state, saved_x18, 2, VIEW_UIDS_PATH)
        },
        3 if !state.tree_applied() => unsafe {
            replay_table_unblocked(base, state, saved_x18, 3, TREE_DENY_PATH)
        },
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
unsafe fn replay_blocked(kernel_base: u64, saved_x18: u64) -> bool {
    let mut buf = [0u8; 32];
    let n = unsafe { read_uids_file(kernel_base, saved_x18, REPLAY_BLOCK_PATH, &mut buf) };
    if n == -2 {
        // -ENOENT: the guard file does not exist, which is the normal, unblocked state.
        return false;
    }
    // Everything else blocks, including "exists but empty" (0) and any read failure: a guard whose
    // state cannot be read is not evidence that there is no guard.
    true
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn replay_table_unblocked(
    kernel_base: u64,
    state: &protocol::State,
    saved_x18: u64,
    kind: u8,
    path: &[u8],
) -> usize {
    let mark_done = |unavail: bool| match kind {
        1 => state.mark_allow_applied(),
        2 => state.mark_view_applied(),
        3 => {
            state.mark_tree_applied();
            if unavail {
                state.mark_tree_unavailable();
            } else {
                state.clear_tree_unavailable();
            }
        }
        _ => {
            if let Some(ext) = unsafe { crate::locate_sve_ext(kernel_base) } {
                ext.mark_ext_applied();
            }
        }
    };
    let mut buf = [0u8; MAX_READ_BYTES];
    // SAFETY: EL1 hook context, stack buffer bounded by MAX_READ_BYTES.
    let bytes = unsafe { read_uids_file(kernel_base, saved_x18, path, &mut buf) };
    if bytes == -2 {
        // Clean /data or early boot before phaseroot files exist: leave the gate open so a later
        // retry (throttled by BootReplayCtl) can establish it once /data is mounted.
        return 0;
    }
    if bytes < 0 || bytes as usize >= buf.len() {
        if kind >= 3 {
            mark_done(true);
        }
        return 0;
    }
    let Some(text) = buf.get(..bytes as usize) else {
        if kind >= 3 {
            mark_done(true);
        }
        return 0;
    };
    if !table_is_trusted(text) {
        mark_done(true);
        return 0;
    }
    let list = parse_uid_list(text);
    if kind == 4 {
        if let Some(ext) = unsafe { crate::locate_sve_ext(kernel_base) } {
            let flags = list.as_slice().first().copied().unwrap_or(0);
            ext.set_feat_flags(flags);
        }
        return 0;
    }
    let mut applied = 0usize;
    let mut complete = true;
    for uid in list.as_slice() {
        let ok = unsafe { handshake::state_table_set(state, kernel_base, kind, *uid, true) };
        if ok {
            applied += 1;
        } else {
            complete = false;
        }
    }
    mark_done(!complete);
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
    kernel_base: u64,
    saved_x18: u64,
    path: &[u8],
    buf: &mut [u8],
) -> i64 {
    let filp = crate::fast_fileio_rva(0);
    let kread = crate::fast_fileio_rva(1);
    let fclose = crate::fast_fileio_rva(2);
    if filp == 0 || kread == 0 || fclose == 0 {
        unsafe { kdiag(kernel_base, saved_x18, b"no fileio symbols\0", 0) };
        return ENOSYS;
    }
    let prep_cred_rva = crate::fast_cred_rva(0);
    let put_cred_rva = crate::fast_cred_rva(1);
    if prep_cred_rva == 0 || put_cred_rva == 0 {
        unsafe { kdiag(kernel_base, saved_x18, b"no cred helpers\0", 0) };
        return ENOSYS;
    }
    let Some(override_creds) = crate::fast_sym_va(SymSlot::OverrideCreds, kernel_base) else {
        unsafe { kdiag(kernel_base, saved_x18, b"no override_creds\0", 0) };
        return ENOSYS;
    };
    let Some(revert_creds) = crate::fast_sym_va(SymSlot::RevertCreds, kernel_base) else {
        unsafe { kdiag(kernel_base, saved_x18, b"no revert_creds\0", 0) };
        return ENOSYS;
    };
    let Some(secbits_off) = cred_securebits_offset_fast() else {
        unsafe { kdiag(kernel_base, saved_x18, b"no securebits off\0", 0) };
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
    // Prefer `&init_task` so the cloned cred is guaranteed uid 0 regardless of which process
    // triggered boot replay; fall back to `current` only when legacy configs omit slot 25.
    let task = crate::fast_sym_va(SymSlot::InitTask, kernel_base)
        .unwrap_or_else(|| unsafe { handshake::current_task_ptr() });
    let cred = unsafe { call_kernel(kernel_base + prep_cred_rva, saved_x18, task, 0, 0, 0) } as u64;
    if !handshake::is_valid_kernel_ptr(cred) {
        unsafe { kdiag(kernel_base, saved_x18, b"cred prep failed\0", 0) };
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
        unsafe { kdiag(kernel_base, saved_x18, b"read failed err=%d\0", -err) };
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
#[cfg(target_arch = "aarch64")]
#[inline(never)]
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
    if unsafe { is_internal_replay_path(name_ptr) } {
        return;
    }
    // Steady state: every subject table has been established this boot, or a throttled replay is
    // active/in backoff, so there is nothing to do.
    if crate::state_gates_closed_or_throttled(is_entry) {
        return;
    }
    let Some((state, kernel_base)) = (unsafe { ensure_state() }) else {
        return;
    };
    // Idempotence gate: once every table (and sve.ext when available) has been established this
    // boot, every later /data open is a no-op and stays silent.
    let ext_done = unsafe { crate::locate_sve_ext(kernel_base) }
        .is_none_or(protocol::SveRuntimeExt::ext_applied);
    if state.allow_applied() && state.view_applied() && state.tree_applied() && ext_done {
        return;
    }
    let ctl = unsafe { crate::locate_replay_ctl(kernel_base) };
    if let Some(ctl) = ctl {
        let entered = if is_entry {
            ctl.try_enter_immediate()
        } else {
            ctl.try_enter_throttled(handshake::read_cntvct())
        };
        if !entered {
            return;
        }
    }
    let replayed = unsafe { replay_into(state, saved_x18) };
    if let Some(ctl) = ctl {
        ctl.leave();
    }
    if is_entry {
        unsafe { kdiag(kernel_base, saved_x18, b"replay n=%d\0", replayed as i64) };
    }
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

    #[test]
    fn sve_ext_flags_reuse_table_parser_and_mask_unknown_bits() {
        use crate::protocol::{SVE_FEAT_KGSL, SVE_FEAT_KNOWN_MASK, SVE_FEAT_PID_CLOCK};
        assert!(!table_is_trusted(b"3\n"));
        assert!(table_is_trusted(b"#pr-table v1\n"));
        assert_eq!(
            parse_uid_list(b"#pr-table v1\n0\n")
                .as_slice()
                .first()
                .copied()
                .unwrap_or(0),
            0
        );
        assert_eq!(
            parse_uid_list(b"#pr-table v1\n3\n")
                .as_slice()
                .first()
                .copied()
                .unwrap_or(0)
                & SVE_FEAT_KNOWN_MASK,
            SVE_FEAT_KGSL | SVE_FEAT_PID_CLOCK
        );
        assert_eq!(
            parse_uid_list(b"#pr-table v1\n65535\n")
                .as_slice()
                .first()
                .copied()
                .unwrap_or(0)
                & SVE_FEAT_KNOWN_MASK,
            SVE_FEAT_KNOWN_MASK
        );
    }
}
