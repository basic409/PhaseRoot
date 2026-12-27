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

/// Shared state directory prefix for kernel-side replay/policy files (obfuscated).
#[cfg(target_arch = "aarch64")]
const STATE_DIR_PREFIX_ENC: &[u8] = &crate::obf::encode(b"/data/adb/phaseroot/");

/// Encoded filenames of replay/policy files.
#[cfg(target_arch = "aarch64")]
const VIEW_UIDS_PATH_ENC: &[u8] = &crate::obf::encode(b"view.uids\0");
#[cfg(target_arch = "aarch64")]
const TREE_DENY_PATH_ENC: &[u8] = &crate::obf::encode(b"tree.deny\0");
#[cfg(target_arch = "aarch64")]
const ALLOW_UIDS_PATH_ENC: &[u8] = &crate::obf::encode(b"allow.uids\0");
#[cfg(target_arch = "aarch64")]
const SVE_EXT_PATH_ENC: &[u8] = &crate::obf::encode(b"sve.ext\0");
#[cfg(target_arch = "aarch64")]
const REPLAY_BLOCK_PATH_ENC: &[u8] = &crate::obf::encode(b"replay.block\0");
#[cfg(target_arch = "aarch64")]
const SU_ENTRY_PATH_ENC: &[u8] = &crate::obf::encode(b"/product/bin/su");
#[cfg(target_arch = "aarch64")]
const DATA_PREFIX_ENC: &[u8] = &crate::obf::encode(b"/data/");

/// Header every derived table carries. A file without it was not written by the current publisher
/// (an older build, a hand edit, a half-finished migration) and is not a replay source.
///
/// The version is part of the header on purpose: `#pr-table v2` describes a format this parser does
/// not understand, and accepting it by its prefix alone is how a newer writer's file gets replayed
/// through a v1 reader.
#[cfg(test)]
pub(crate) const TABLE_HEADER: &[u8] = b"#pr-table v1";
/// Obfuscated `#pr-table v1` header.
pub(crate) const TABLE_HEADER_ENC: &[u8] = &crate::obf::encode(b"#pr-table v1");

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

/// Maximum number of streaming `kernel_read` rounds during boot replay (32 * 512 B = 16 KiB).
#[cfg(target_arch = "aarch64")]
const MAX_STREAM_READ_ROUNDS: u32 = 32;

/// Streaming chunk-safe parser for `#pr-table v1` UID files.
///
/// Reuses zero heap and O(1) stack so arbitrarily large UID lists (2,500+ entries across 16 KiB)
/// replay cleanly across 512-byte read boundaries without truncating mid-number.
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) struct StreamUidParser {
    cur: u64,
    in_number: bool,
    overflow: bool,
    in_comment: bool,
    header_matched: u8,
    header_checked: bool,
    trusted: bool,
}

#[cfg(any(target_arch = "aarch64", test))]
impl StreamUidParser {
    pub(crate) const fn new() -> Self {
        Self {
            cur: 0,
            in_number: false,
            overflow: false,
            in_comment: false,
            header_matched: 0,
            header_checked: false,
            trusted: false,
        }
    }

    pub(crate) fn is_untrusted(&self) -> bool {
        self.header_checked && !self.trusted
    }

    pub(crate) fn feed_byte(&mut self, b: u8) -> Option<u32> {
        if !self.header_checked {
            let want = TABLE_HEADER_ENC
                .get(self.header_matched as usize)
                .copied()
                .map(|e| e ^ crate::obf::mask_byte(self.header_matched as usize));
            if want == Some(b) {
                self.header_matched += 1;
                if self.header_matched as usize == TABLE_HEADER_ENC.len() {
                    self.header_checked = true;
                    self.trusted = true;
                    self.in_comment = true;
                }
            } else {
                self.header_checked = true;
                self.trusted = false;
            }
            return None;
        }
        if !self.trusted {
            return None;
        }
        if self.in_comment {
            self.in_comment = b != b'\n';
            return None;
        }
        if b == b'\n' {
            let out =
                (!self.overflow && self.in_number && self.cur != 0).then_some(self.cur as u32);
            self.cur = 0;
            self.in_number = false;
            self.overflow = false;
            return out;
        }
        let d = b.wrapping_sub(b'0');
        if d <= 9 {
            if !self.overflow {
                self.in_number = true;
                self.cur = self.cur.saturating_mul(10).saturating_add(u64::from(d));
                if self.cur > u64::from(u32::MAX) {
                    self.overflow = true;
                }
            }
            return None;
        }
        if b == b'#' {
            // Comments only start after optional whitespace, never mid-token.
            if !self.in_number && !self.overflow {
                self.in_comment = true;
            } else {
                self.overflow = true;
            }
            return None;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            return None;
        }
        // Any other byte (e.g. 'x' in "0x10") marks the entire line invalid.
        self.overflow = true;
        None
    }

    pub(crate) fn finish_byte(&mut self) -> Option<u32> {
        if !self.header_checked {
            self.header_checked = true;
            self.trusted = false;
            return None;
        }
        let out = (self.trusted && self.in_number && !self.overflow && self.cur != 0)
            .then_some(self.cur as u32);
        self.cur = 0;
        self.in_number = false;
        self.overflow = false;
        out
    }

    #[cfg(test)]
    pub(crate) fn feed(&mut self, chunk: &[u8], mut on_uid: impl FnMut(u32)) {
        for &b in chunk {
            if let Some(uid) = self.feed_byte(b) {
                on_uid(uid);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn finish(&mut self, mut on_uid: impl FnMut(u32)) {
        if let Some(uid) = self.finish_byte() {
            on_uid(uid);
        }
    }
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
    if !unsafe { crate::obf::starts_with(name_ptr, STATE_DIR_PREFIX_ENC) } {
        return false;
    }
    let tail = name_ptr + STATE_DIR_PREFIX_ENC.len() as u64;
    unsafe {
        crate::obf::eq(tail, ALLOW_UIDS_PATH_ENC)
            || crate::obf::eq(tail, VIEW_UIDS_PATH_ENC)
            || crate::obf::eq(tail, TREE_DENY_PATH_ENC)
            || crate::obf::eq(tail, SVE_EXT_PATH_ENC)
            || crate::obf::eq(tail, REPLAY_BLOCK_PATH_ENC)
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
#[inline(never)]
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
#[cfg(test)]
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
        for k in 1..=4u8 {
            unsafe { mark_table_done(base, state, k, k == 3) };
        }
        return 0;
    }
    let mut applied = 0usize;
    if !state.allow_applied() {
        applied +=
            unsafe { replay_table_unblocked(base, state, saved_x18, 1, ALLOW_UIDS_PATH_ENC) };
    }
    if !state.view_applied() {
        applied += unsafe { replay_table_unblocked(base, state, saved_x18, 2, VIEW_UIDS_PATH_ENC) };
    }
    if !state.tree_applied() {
        applied += unsafe { replay_table_unblocked(base, state, saved_x18, 3, TREE_DENY_PATH_ENC) };
    }
    if let Some(ext) = unsafe { crate::locate_sve_ext(base) } {
        if !ext.ext_applied() {
            let _ = unsafe { replay_table_unblocked(base, state, saved_x18, 4, SVE_EXT_PATH_ENC) };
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
            replay_table_unblocked(base, state, saved_x18, 1, ALLOW_UIDS_PATH_ENC)
        },
        2 if !state.view_applied() => unsafe {
            replay_table_unblocked(base, state, saved_x18, 2, VIEW_UIDS_PATH_ENC)
        },
        3 if !state.tree_applied() => unsafe {
            replay_table_unblocked(base, state, saved_x18, 3, TREE_DENY_PATH_ENC)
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
    let n = unsafe { read_uids_file(kernel_base, saved_x18, REPLAY_BLOCK_PATH_ENC, &mut buf) };
    if n == -2 {
        // -ENOENT: the guard file does not exist, which is the normal, unblocked state.
        return false;
    }
    // Everything else blocks, including "exists but empty" (0) and any read failure: a guard whose
    // state cannot be read is not evidence that there is no guard.
    true
}

/// Handle returned by [`open_trusted_file`] for symmetric close/revert/put cleanup.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn read_trusted_file(
    kernel_base: u64,
    saved_x18: u64,
    path_enc: &[u8],
    buf: &mut [u8],
    max_rounds: u32,
    mut replay: Option<&mut ReplayCtx<'_>>,
) -> i64 {
    let filp = crate::fast_fileio_rva(0);
    let kread_rva = crate::fast_fileio_rva(1);
    let fclose_rva = crate::fast_fileio_rva(2);
    let prep_cred_rva = crate::fast_cred_rva(0);
    let put_cred_rva = crate::fast_cred_rva(1);
    if filp == 0 || kread_rva == 0 || fclose_rva == 0 || prep_cred_rva == 0 || put_cred_rva == 0 {
        return ENOSYS;
    }
    let (Some(override_creds), Some(revert_creds)) = (
        crate::fast_sym_va(SymSlot::OverrideCreds, kernel_base),
        crate::fast_sym_va(SymSlot::RevertCreds, kernel_base),
    ) else {
        return ENOSYS;
    };
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    let cred = unsafe { prepare_trusted_cred(kernel_base, saved_x18) };
    if cred == 0 {
        return -12;
    }
    let old_cred = unsafe { call_kernel(override_creds, saved_x18, cred, 0, 0, 0) } as u64;
    let mut full_path = [0u8; 48];
    let n = crate::obf::unmask(STATE_DIR_PREFIX_ENC, &mut full_path);
    if let Some(rest) = full_path.get_mut(n..) {
        crate::obf::unmask(path_enc, rest);
    }
    let file = unsafe {
        call_kernel(
            kernel_base + filp,
            saved_x18,
            full_path.as_ptr() as u64,
            0,
            0,
            0,
        )
    } as u64;
    crate::obf::volatile_zero(&mut full_path);
    let mut total: i64 = 0;
    let mut err: i64 = 0;
    if handshake::is_valid_kernel_ptr(file) {
        let mut pos: i64 = 0;
        let kread_va = kernel_base + kread_rva;
        for _ in 0..max_rounds {
            let (dst, want) = if replay.is_some() {
                (buf.as_mut_ptr() as u64, buf.len())
            } else {
                let done = total as usize;
                let Some(w) = buf.len().checked_sub(done) else {
                    break;
                };
                if w == 0 {
                    break;
                }
                (unsafe { buf.as_mut_ptr().add(done) } as u64, w)
            };
            let n = unsafe {
                call_kernel(
                    kread_va,
                    saved_x18,
                    file,
                    dst,
                    want as u64,
                    &mut pos as *mut i64 as u64,
                )
            };
            if n <= 0 {
                if n < 0 && total == 0 {
                    err = n;
                }
                break;
            }
            let got = (n as usize).min(want);
            total = total.saturating_add(got as i64);
            if let Some(ctx) = replay.as_deref_mut() {
                if let Some(chunk) = buf.get(..got) {
                    for &b in chunk {
                        if let Some(uid) = ctx.parser.feed_byte(b) {
                            unsafe { ctx.apply_uid(uid) };
                        }
                    }
                    if ctx.parser.is_untrusted() {
                        break;
                    }
                }
            } else if got < want {
                break;
            }
        }
        let _ = unsafe { call_kernel(kernel_base + fclose_rva, saved_x18, file, 0, 0, 0) };
    } else {
        let raw = file as i64;
        err = if raw < 0 { raw } else { EIO };
    }
    if old_cred != 0 {
        let _ = unsafe { call_kernel(revert_creds, saved_x18, old_cred, 0, 0, 0) };
    }
    let _ = unsafe { call_kernel(kernel_base + put_cred_rva, saved_x18, cred, 0, 0, 0) };
    if total == 0 && err != 0 {
        err
    } else {
        total
    }
}

#[cfg(target_arch = "aarch64")]
struct ReplayCtx<'a> {
    kernel_base: u64,
    state: &'a protocol::State,
    kind: u8,
    parser: StreamUidParser,
    applied: usize,
    complete: bool,
    ext_seen: bool,
    ext_flags: u32,
}

#[cfg(target_arch = "aarch64")]
impl ReplayCtx<'_> {
    #[inline(never)]
    unsafe fn apply_uid(&mut self, uid: u32) {
        if self.kind == 4 {
            if !self.ext_seen {
                self.ext_flags = uid;
                self.ext_seen = true;
            }
        } else if unsafe {
            handshake::state_table_set(self.state, self.kernel_base, self.kind, uid, true)
        } {
            self.applied += 1;
        } else {
            self.complete = false;
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn mark_table_done(kernel_base: u64, state: &protocol::State, kind: u8, unavail: bool) {
    match kind {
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
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn replay_table_unblocked(
    kernel_base: u64,
    state: &protocol::State,
    saved_x18: u64,
    kind: u8,
    path_enc: &[u8],
) -> usize {
    let mut ctx = ReplayCtx {
        kernel_base,
        state,
        kind,
        parser: StreamUidParser::new(),
        applied: 0,
        complete: true,
        ext_seen: false,
        ext_flags: 0,
    };
    let mut buf = [0u8; MAX_READ_BYTES];
    let total = unsafe {
        read_trusted_file(
            kernel_base,
            saved_x18,
            path_enc,
            &mut buf,
            MAX_STREAM_READ_ROUNDS,
            Some(&mut ctx),
        )
    };
    let mut applied = 0usize;
    if total < 0 {
        if total != -2 && kind >= 3 {
            unsafe { mark_table_done(kernel_base, state, kind, true) };
        }
    } else if total == 0 {
        unsafe { mark_table_done(kernel_base, state, kind, false) };
    } else {
        if let Some(uid) = ctx.parser.finish_byte() {
            unsafe { ctx.apply_uid(uid) };
        }
        if kind == 4 && !ctx.parser.is_untrusted() {
            if let Some(ext) = unsafe { crate::locate_sve_ext(kernel_base) } {
                ext.set_feat_flags(ctx.ext_flags);
            }
        } else {
            unsafe {
                mark_table_done(
                    kernel_base,
                    state,
                    kind,
                    ctx.parser.is_untrusted() || !ctx.complete,
                )
            };
            if !ctx.parser.is_untrusted() {
                applied = ctx.applied;
            }
        }
    }
    crate::obf::volatile_zero(&mut buf);
    applied
}

/// Opens a file under a trusted temporary root cred and reads at most `buf.len()` bytes.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn read_uids_file(
    kernel_base: u64,
    saved_x18: u64,
    path_enc: &[u8],
    buf: &mut [u8],
) -> i64 {
    unsafe { read_trusted_file(kernel_base, saved_x18, path_enc, buf, MAX_READ_ROUNDS, None) }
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
    let is_data = unsafe { crate::obf::starts_with(name_ptr, DATA_PREFIX_ENC) };
    let is_entry = unsafe { crate::obf::eq(name_ptr, SU_ENTRY_PATH_ENC) };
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
    use super::{table_is_trusted, StreamUidParser};

    fn parse_stream_chunks(chunks: &[&[u8]]) -> (Vec<u32>, bool) {
        let mut p = StreamUidParser::new();
        let mut out = Vec::new();
        for c in chunks {
            p.feed(c, |u| out.push(u));
        }
        p.finish(|u| out.push(u));
        (out, p.is_untrusted())
    }

    #[test]
    fn only_a_header_carrying_table_is_a_replay_source() {
        assert!(table_is_trusted(b"#pr-table v1\n2000\n"));
        assert!(table_is_trusted(b"#pr-table v1\n"));
        assert!(table_is_trusted(b"#pr-table v1 gen=53\n2000\n"));
        assert!(!table_is_trusted(b"2000\n10315\n"));
        assert!(!table_is_trusted(b""));
        assert!(!table_is_trusted(b"#pr-table v2 gen=7\n2000\n"));
        assert!(!table_is_trusted(b"#pr-tableX v1\n2000\n"));
    }

    #[test]
    fn stream_parser_handles_chunk_boundaries_and_large_lists() {
        let (uids, bad) =
            parse_stream_chunks(&[b"#pr-tab", b"le v1 gen=3\n103", b"00\n2000\r\n10", b"400"]);
        assert!(!bad);
        assert_eq!(uids, vec![10300, 2000, 10400]);

        // Over 180 UIDs (> 1024 bytes) streamed in 512-byte chunks without truncation.
        let mut body = String::from("#pr-table v1\n");
        for i in 0..180u32 {
            body.push_str(&format!("{}\n", 10_000 + i));
        }
        assert!(body.len() > 1024);
        let bytes = body.as_bytes();
        let mut p = StreamUidParser::new();
        let mut got = Vec::new();
        for chunk in bytes.chunks(512) {
            p.feed(chunk, |u| got.push(u));
        }
        p.finish(|u| got.push(u));
        assert!(!p.is_untrusted());
        assert_eq!(got.len(), 180);
        assert_eq!(got.first(), Some(&10_000));
        assert_eq!(got.last(), Some(&10_179));
    }

    #[test]
    fn stream_parser_rejects_bad_headers_and_invalid_values() {
        let (uids, bad) = parse_stream_chunks(&[b"2000\n10315\n"]);
        assert!(bad);
        assert!(uids.is_empty());

        let (uids, bad) = parse_stream_chunks(&[
            b"#pr-table v1\n# comment 999\n0\n4294967295\n4294967296\n99999999999999999999\n0x10\n",
        ]);
        assert!(!bad);
        assert_eq!(uids, vec![u32::MAX]);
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
        assert!(parse_stream_chunks(&[b"#pr-table v1\n"]).0.is_empty());
        assert!(
            parse_stream_chunks(&[b"#pr-table v1\n#only a comment\n\n   "])
                .0
                .is_empty()
        );
        assert!(parse_stream_chunks(&[b"#pr-table v1\nabc-def"])
            .0
            .is_empty());
    }

    #[test]
    fn sve_ext_flags_reuse_table_parser_and_mask_unknown_bits() {
        use crate::protocol::{SVE_FEAT_KGSL, SVE_FEAT_KNOWN_MASK, SVE_FEAT_PID_CLOCK};
        assert!(!table_is_trusted(b"3\n"));
        assert!(table_is_trusted(b"#pr-table v1\n"));
        assert_eq!(
            parse_stream_chunks(&[b"#pr-table v1\n0\n"])
                .0
                .first()
                .copied()
                .unwrap_or(0),
            0
        );
        assert_eq!(
            parse_stream_chunks(&[b"#pr-table v1\n3\n"])
                .0
                .first()
                .copied()
                .unwrap_or(0)
                & SVE_FEAT_KNOWN_MASK,
            SVE_FEAT_KGSL | SVE_FEAT_PID_CLOCK
        );
        assert_eq!(
            parse_stream_chunks(&[b"#pr-table v1\n65535\n"])
                .0
                .first()
                .copied()
                .unwrap_or(0)
                & SVE_FEAT_KNOWN_MASK,
            SVE_FEAT_KNOWN_MASK
        );
    }
}
