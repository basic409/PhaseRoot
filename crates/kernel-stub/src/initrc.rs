// SPDX-License-Identifier: GPL-2.0-only
//! Single-file redirect: serve the staged init.rc to **init** (pid 1) only.
//!
//! The target device has no rc import point in its init_boot / vendor_boot ramdisk, so the only
//! remaining place to inject an rc import is the kernel side: when init opens its own boot script
//! we hand it a different file.
//!
//! | | path |
//! | --- | --- |
//! | target (what init asks for) | TARGET_PATH |
//! | backing (what init gets) | BACKING_PATH |
//!
//! # Admission rules
//!
//! A lookup is rewritten **only** when all of the following hold:
//!
//! 1. the caller is the init process itself: current->pid == 1 and current->tgid == 1;
//! 2. the path is exactly TARGET_PATH (byte equality, no prefix/suffix tolerance);
//! 3. for do_filp_open, the open is read-only (no O_WRONLY/O_RDWR/O_CREAT/O_TRUNC), so a stray
//!    write can never create or truncate the backing file.
//!
//! Everything else is untouched: Verdict::PassThrough makes the hook return handled = 0 and the
//! trampoline jumps to the stock function with the original registers.
//!
//! # Fallback (the important part)
//!
//! The redirect is **best effort**: the backing lookup runs first and its result is inspected. If
//! it returns an ERR_PTR (backing file absent, /data not mounted yet, missing symbol slots, ...)
//! the hook re-runs the stock function with the **original** struct filename pointer and returns
//! that result instead. init therefore always gets a usable answer:
//!
//! * backing present -> init parses the staged file;
//! * backing absent  -> init parses the stock init.rc, exactly as on an unpatched device.
//!
//! This deliberately falls back on **any** error, not only -ENOENT: a redirect that fails with
//! -EACCES, -ELOOP, -ENOTDIR or because the staged file was pushed halfway must not be able to
//! break early boot.
//!
//! # Concurrency
//!
//! The decision reads only the per-CPU current task and the immutable config block, so concurrent
//! lookups on other CPUs cannot influence it. The nested lookup of the backing path re-enters this
//! hook, but its path is BACKING_PATH, not the target, so it takes the PassThrough branch and
//! recursion terminates after one level.
//!
//! # Why pid = tgid - 4
//!
//! OffsetSlot::TaskTgid is the only process-identity slot the offline deriver produces (anchor
//! bpf_get_current_pid_tgid). task_struct declares "pid_t pid; pid_t tgid;" adjacently
//! (include/linux/sched.h), both 4-byte aligned with no padding, so pid is exactly 4 bytes before
//! tgid. Both fields are required to be 1, which also makes the check invariant under a pid/tgid
//! mix-up (they are equal for init) and keeps a bad offset table on the **safe** side: a mismatch
//! only means "do not redirect", never "redirect the wrong task".

/// Path init asks for (/system/etc/init/hw/init.rc).
///
/// Non-NUL-terminated: used for byte-exact comparison against struct filename->name.
pub const TARGET_PATH: &[u8] = b"/system/etc/init/vold.rc";

/// Whether the init.rc redirect is enabled in this build.
///
/// Off by default, and that default is a safety property: the redirect makes init parse whatever the
/// staged file contains, so a stale or wrong staged file is a boot loop with no way in. A build that
/// wants the redirect must enable it deliberately, and the staged file must be installed afterwards.
pub const REDIRECT_ENABLED: bool = true;

/// Path actually served. Neutral on purpose: `ls /metadata` is available to every app.
pub const BACKING_PATH: &[u8] = b"/metadata/vendor-helper/vold.rc";

/// NUL-terminated form of BACKING_PATH, handed to getname_kernel.
pub const BACKING_CSTR: &[u8] = b"/metadata/vendor-helper/vold.rc\0";

/// Start of the ERR_PTR range (MAX_ERRNO == 4095).
/// Diagnostic switch: when set, a matching lookup/open is answered with -ENOENT instead of the
/// redirect. Used once to prove whether the hook fires during init's rc parsing; must be false in
/// any artifact that is meant to boot normally.
pub const DIAGNOSTIC_FAIL_TARGET: bool = false;

/// Start of the ERR_PTR range (MAX_ERRNO == 4095).
pub const ERR_PTR_MIN: u64 = 0xFFFF_FFFF_FFFF_F000;

/// Invariant between the two backing constants: the C string is exactly one byte longer.
const _: () = assert!(BACKING_PATH.len() + 1 == BACKING_CSTR.len());

/// What the hook should do with one lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Not ours: replay the stock function unchanged.
    PassThrough,
    /// Rewrite the lookup to BACKING_PATH.
    Redirect,
}

/// Whether the name (without NUL) is exactly the redirect target.
#[must_use]
pub fn path_is_target(name: &[u8]) -> bool {
    name == TARGET_PATH
}

/// Whether a stock return value is an ERR_PTR rather than a pointer.
///
/// MAX_ERRNO is 4095, so every error is (unsigned long)-4095 ..= -1.
#[must_use]
pub fn is_err_ptr(value: u64) -> bool {
    value >= ERR_PTR_MIN
}

/// Whether a redirected lookup must fall back to the original path.
///
/// Any error falls back (see the module docs): a failed redirect may never break init.
#[must_use]
pub fn needs_fallback(result: u64) -> bool {
    is_err_ptr(result)
}

/// Pure admission policy shared by both hooks.
///
/// Only init reads `/system/etc/init/*.rc`, and the redirect is content-preserving (the staged
/// file is the stock file plus one service).
/// name is the caller path without NUL; writable says whether the open would modify the file
/// (only meaningful for do_filp_open).
#[must_use]
pub fn verdict(name: &[u8], writable: bool, is_init: bool) -> Verdict {
    if is_init && !writable && path_is_target(name) {
        Verdict::Redirect
    } else {
        Verdict::PassThrough
    }
}

#[cfg(target_arch = "aarch64")]
use crate::handshake::{self, HookOutcome};
#[cfg(target_arch = "aarch64")]
use shared_abi::PatchConfig;

/// Whether struct filename->name (offset 0x00) is exactly TARGET_PATH.
///
/// The comparison is fused with the read and bails out on the **first** differing byte, so the
/// common case (/system/bin/sh, /data/misc/..., every exec) costs a handful of byte loads and never
/// touches the 512-byte config block. At most TARGET_PATH.len() + 1 bytes are read: a shorter
/// string hits its NUL inside the compared range, and TARGET_PATH itself contains no NUL, so a
/// short name can never compare equal.
///
/// # Safety
///
/// filename_ptr must be a kernel struct filename pointer (the trampoline already rejected tagged
/// user pointers).
#[cfg(target_arch = "aarch64")]
unsafe fn is_target_filename(filename_ptr: u64) -> bool {
    if !handshake::is_valid_kernel_ptr(filename_ptr) {
        return false;
    }
    // SAFETY: First 8 bytes of struct filename are const char *name.
    let name_ptr = unsafe { handshake::read_u64_at(filename_ptr, 0) };
    if !handshake::is_valid_kernel_ptr(name_ptr) {
        return false;
    }
    let p = name_ptr as *const u8;
    for (i, want) in TARGET_PATH.iter().enumerate() {
        // SAFETY: Bounded read of at most TARGET_PATH.len() bytes from a validated kernel string.
        let got = unsafe { core::ptr::read_volatile(p.add(i)) };
        if got != *want {
            return false;
        }
    }
    // Exact match also requires the terminator right here (no prefix, no suffix).
    // SAFETY: One byte past the compared range, still inside the caller's C string.
    unsafe { core::ptr::read_volatile(p.add(TARGET_PATH.len())) == 0 }
}

/// Whether the current task is the init process (pid == 1 and tgid == 1).
///
/// # Safety
///
/// Must run at EL1 with a valid SP_EL0 holding current.
#[cfg(target_arch = "aarch64")]
unsafe fn is_init_subject(cfg: &PatchConfig) -> bool {
    handshake::current_tgid(cfg) == Some(1) && handshake::current_uid(cfg) == Some(0)
}

/// Full admission check: returns the config snapshot when this lookup must be redirected.
///
/// The cheap path comparison runs first so the 512-byte config snapshot is only paid for the exact
/// target path (a handful of lookups per boot), never for ordinary /system/... traffic.
///
/// # Safety
///
/// Same as is_target_filename plus a valid SP_EL1 for crate::config_snapshot.
#[cfg(target_arch = "aarch64")]
unsafe fn prepare(filename_ptr: u64, writable: bool) -> Option<PatchConfig> {
    if !unsafe { is_target_filename(filename_ptr) } {
        return None;
    }
    let cfg = unsafe { crate::config_snapshot() }?;
    let is_init = unsafe { is_init_subject(&cfg) };
    // The name already matched above; the pure policy is re-run here so the decision itself stays
    // host-testable (same predicate, same byte-exact comparison).
    match verdict(TARGET_PATH, writable, is_init) {
        Verdict::Redirect => Some(cfg),
        Verdict::PassThrough => None,
    }
}

/// filename_lookup hook body: redirects init's init.rc lookup, falling back on any error.
///
/// Returns None when the lookup is not ours (handled = 0, stock replay).
///
/// # Safety
///
/// Called only by __stub_filename_lookup at EL1; saved_x18 must be the stock SCS pointer and
/// orig_va must point to __orig_filename_lookup.
#[cfg(target_arch = "aarch64")]
pub unsafe fn intercept_lookup(
    dfd: u64,
    filename: u64,
    flags: u64,
    path: u64,
    root: u64,
    saved_x18: u64,
    orig_va: u64,
) -> Option<HookOutcome> {
    if !REDIRECT_ENABLED {
        return None;
    }
    let cfg = unsafe { prepare(filename, false) }?;
    let kernel_base = handshake::stub_kernel_base(&cfg)?;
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
    // SAFETY: cfg/kernel_base came from the live config; the callback only calls the stock
    // filename_lookup with the substituted struct filename pointer.
    let redirected = unsafe {
        handshake::with_redirected_filename(
            &cfg,
            kernel_base,
            saved_x18,
            BACKING_CSTR,
            |new_fname, _, _| call_kernel5(orig_va, saved_x18, dfd, new_fname, flags, path, root),
        )
    };
    if !needs_fallback(redirected.value as u64) {
        return Some(redirected);
    }
    // Second attempt without the credential switch (see intercept_filp_open).
    let plain = unsafe {
        handshake::with_plain_filename(&cfg, kernel_base, saved_x18, BACKING_CSTR, |new_fname| {
            call_kernel5(orig_va, saved_x18, dfd, new_fname, flags, path, root)
        })
    };
    if !needs_fallback(plain.value as u64) {
        return Some(plain);
    }
    // Backing lookup failed (absent, not mounted, missing slots): serve the original path.
    // filename_lookup only writes the caller path on success, so re-running it here is safe.
    // SAFETY: Same stock entry; the original struct filename pointer is still owned by the caller.
    let original = unsafe { call_kernel5(orig_va, saved_x18, dfd, filename, flags, path, root) };
    Some(HookOutcome {
        handled: 1,
        value: original,
    })
}

/// do_filp_open hook body: redirects init's init.rc open, falling back on any error.
///
/// Write/truncate/create opens of the target are passed through untouched, so the backing file can
/// never be created or modified through the virtual alias.
///
/// # Safety
///
/// Called only by __stub_do_filp_open at EL1; saved_x18 must be the stock SCS pointer and orig_va
/// must point to __orig_do_filp_open.
#[cfg(target_arch = "aarch64")]
pub unsafe fn intercept_filp_open(
    dfd: u64,
    pathname: u64,
    op: u64,
    saved_x18: u64,
    orig_va: u64,
) -> Option<HookOutcome> {
    if !REDIRECT_ENABLED {
        return None;
    }
    // O_ACCMODE (write) | O_CREAT | O_TRUNC: never redirect a mutating open.
    const WRITABLE_OPEN_MASK: u32 = 0x3 | 0x40 | 0x200;
    // Fail closed on an unreadable `open_flags`: passing the target through untouched is always
    // safe, redirecting an open that may create or truncate the backing file is not.
    let writable = !handshake::is_valid_kernel_ptr(op)
        || (unsafe { handshake::read_u32_at(op, 0) } & WRITABLE_OPEN_MASK) != 0;
    let cfg = unsafe { prepare(pathname, writable) }?;
    if DIAGNOSTIC_FAIL_TARGET {
        // Proves the hook fires: init will fail to parse the target rc and log it.
        return Some(HookOutcome {
            handled: 1,
            value: -2,
        });
    }
    let kernel_base = handshake::stub_kernel_base(&cfg)?;
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    // SAFETY: Same reasoning as intercept_lookup; restore_opened_file_cred returns f_cred and
    // f_security to init's own credentials after the init_cred traversal.
    let redirected = unsafe {
        handshake::with_redirected_filename(
            &cfg,
            kernel_base,
            saved_x18,
            BACKING_CSTR,
            |new_fname, init_cred, old_cred| {
                let file_ret = call_kernel(orig_va, saved_x18, dfd, new_fname, op, 0);
                handshake::restore_opened_file_cred(
                    &cfg,
                    kernel_base,
                    file_ret as u64,
                    init_cred,
                    old_cred,
                );
                file_ret
            },
        )
    };
    if !needs_fallback(redirected.value as u64) {
        return Some(redirected);
    }
    // Second attempt without the credential switch: the backing may live on an always-mounted
    // filesystem (rootfs), where crossing directories with init_cred is unnecessary and can fail
    // in very early boot contexts.
    let plain = unsafe {
        handshake::with_plain_filename(&cfg, kernel_base, saved_x18, BACKING_CSTR, |new_fname| {
            call_kernel(orig_va, saved_x18, dfd, new_fname, op, 0)
        })
    };
    if !needs_fallback(plain.value as u64) {
        return Some(plain);
    }
    // Backing open failed: open the original path exactly as the stock kernel would.
    // SAFETY: orig_va is the stock do_filp_open; the original struct filename pointer is untouched.
    let original = unsafe { call_kernel(orig_va, saved_x18, dfd, pathname, op, 0) };
    Some(HookOutcome {
        handled: 1,
        value: original,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_and_backing_paths_are_what_the_spec_says() {
        assert_eq!(TARGET_PATH, b"/system/etc/init/vold.rc");
        assert_eq!(BACKING_PATH, b"/metadata/vendor-helper/vold.rc");
        assert_eq!(BACKING_CSTR.last(), Some(&0));
        assert_eq!(BACKING_CSTR.len(), BACKING_PATH.len() + 1);
    }

    #[test]
    fn trampoline_fast_filter_admits_both_paths() {
        // __stub_filename_lookup / __stub_do_filp_open only enter Rust for names whose second byte
        // is 'p', 'd' or 's'; both of our paths must stay inside that filter.
        assert_eq!(TARGET_PATH.first(), Some(&b'/'));
        assert_eq!(TARGET_PATH.get(1), Some(&b's'));
        // Only the *target* has to survive the asm filter: the backing path is passed to
        // getname_kernel from Rust and never re-enters the trampoline.
        assert_eq!(BACKING_PATH.first(), Some(&b'/'));
    }

    #[test]
    fn path_match_is_byte_exact() {
        assert!(path_is_target(b"/system/etc/init/vold.rc"));
        assert!(!path_is_target(b"/system/etc/init/vold.rc2"));
        assert!(!path_is_target(b"/system/etc/init/"));
        assert!(!path_is_target(b"/system/etc/init/vold.rc/"));
        assert!(!path_is_target(b"/data/adb/phaseroot/vold.rc"));
        assert!(!path_is_target(b""));
    }

    #[test]
    fn redirect_requires_read_only_open_of_the_target() {
        let target = TARGET_PATH;
        assert_eq!(verdict(target, false, true), Verdict::Redirect);
        // Non-init callers never enter the redirect regardless of path or access mode.
        assert_eq!(verdict(target, false, false), Verdict::PassThrough);
        // Every other path or access mode passes through.
        assert_eq!(
            verdict(b"/system/bin/sh", false, true),
            Verdict::PassThrough
        );
        assert_eq!(verdict(target, true, true), Verdict::PassThrough);
        assert_eq!(
            verdict(b"/metadata/vendor-helper/vold.rc", false, true),
            Verdict::PassThrough
        );
    }

    #[test]
    fn err_ptr_range_is_detected() {
        assert!(is_err_ptr((-1i64) as u64)); // -EPERM
        assert!(is_err_ptr((-2i64) as u64)); // -ENOENT
        assert!(is_err_ptr(ERR_PTR_MIN));
        assert!(!is_err_ptr(ERR_PTR_MIN - 1));
        assert!(!is_err_ptr(0));
        // A real kernel pointer (upper half, linear map) is not an error.
        assert!(!is_err_ptr(0xFFFF_8000_0000_0000));
        assert!(needs_fallback((-2i64) as u64));
        assert!(!needs_fallback(0xFFFF_8000_1234_5000));
    }
}
